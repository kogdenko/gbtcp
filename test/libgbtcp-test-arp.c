// SPDX-License-Identifier: LGPL-2.1-only

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <common/allocator.h>
#include <common/arp.h>
#include <common/smp.h>
#include <common/subr.h>

#define TEST_NOW (1000 * GT_NSEC_PER_SEC)
#define TEST_REACHABLE_TIME (30 * GT_NSEC_PER_SEC)

static const struct gt_eth_addr test_addr = { { 0x02, 0x00, 0x00, 0x00, 0x00,
						0x01 } };
static const struct gt_eth_addr test_addr2 = { { 0x02, 0x00, 0x00, 0x00, 0x00,
						 0x02 } };
static const struct gt_eth_addr test_bcast = { { 0xff, 0xff, 0xff, 0xff, 0xff,
						 0xff } };
static const struct gt_ip4_addr test_next_hop = { .as_u8 = { 10, 0, 0, 2 } };
static const struct gt_ip4_addr test_ip = { .as_u8 = { 10, 0, 0, 1 } };

static int test_n_flushes;
// The state lookups see at the flush
static int test_flush_state;

static void
test_flush(struct gt_arp_entry *e)
{
	test_n_flushes++;
	test_flush_state = gt_smp_load_acquire(e->ae_state);
}

static void
test_entry_init(struct gt_arp_entry *e, int state)
{
	gt_arp_entry_init(e, &test_next_hop, 0, &test_addr);
	gt_arp_entry_set_state(NULL, e, state, TEST_NOW);
	test_n_flushes = 0;
	test_flush_state = -1;
}

static void
test_advert_init(struct gt_arp_advert *adv, const struct gt_eth_addr *addr,
		 u8 is_reply)
{
	adv->arpa_af = AF_INET;
	adv->arpa_next_hop = test_next_hop;
	adv->arpa_addr = *addr;
	adv->arpa_advert = is_reply;
	adv->arpa_solicited = is_reply;
	adv->arpa_override = is_reply;
}

static void
test_update(struct gt_arp_entry *e, const struct gt_arp_advert *adv, u64 now)
{
	gt_arp_entry_update(NULL, e, adv, now, TEST_REACHABLE_TIME, test_flush);
}

static void
test_assert_addr(struct gt_arp_entry *e, const struct gt_eth_addr *addr)
{
	struct gt_eth_addr x;

	x = gt_arp_entry_get_addr(e);
	assert_memory_equal(&x, addr, sizeof(x));
}

static void
test_reachable_time(void **state)
{
	u64 min, max;

	min = TEST_REACHABLE_TIME / 2;
	max = TEST_REACHABLE_TIME + TEST_REACHABLE_TIME / 2;
	assert_int_equal(gt_arp_reachable_time(0), min);
	assert_int_equal(gt_arp_reachable_time(UINT64_MAX), max);
	assert_in_range(gt_arp_reachable_time(UINT64_MAX / 2), min, max);
}

static void
test_entry_expired(void **state)
{
	struct gt_arp_entry e;

	test_entry_init(&e, GT_ARP_REACHABLE);
	assert_int_equal(e.ae_confirmed, TEST_NOW);
	assert_false(gt_arp_entry_is_expired(&e, TEST_NOW + TEST_REACHABLE_TIME,
					     TEST_REACHABLE_TIME));
	assert_true(gt_arp_entry_is_expired(
		&e, TEST_NOW + TEST_REACHABLE_TIME + 1, TEST_REACHABLE_TIME));

	// Added by hand, it never expires
	e.ae_admin = 1;
	assert_false(
		gt_arp_entry_is_expired(&e, UINT64_MAX, TEST_REACHABLE_TIME));
}

// The queued packets go out before lookups see the entry resolved
static void
test_incomplete_reply(void **state)
{
	struct gt_arp_entry e;
	struct gt_arp_advert adv;

	test_entry_init(&e, GT_ARP_INCOMPLETE);
	e.ae_n_probes = 2;
	test_advert_init(&adv, &test_addr2, 1);
	test_update(&e, &adv, TEST_NOW);
	assert_int_equal(test_n_flushes, 1);
	assert_int_equal(test_flush_state, GT_ARP_INCOMPLETE);
	assert_int_equal(e.ae_state, GT_ARP_REACHABLE);
	assert_int_equal(e.ae_n_probes, 0);
	test_assert_addr(&e, &test_addr2);
}

static void
test_incomplete_request(void **state)
{
	struct gt_arp_entry e;
	struct gt_arp_advert adv;

	test_entry_init(&e, GT_ARP_INCOMPLETE);
	test_advert_init(&adv, &test_addr2, 0);
	test_update(&e, &adv, TEST_NOW);
	assert_int_equal(test_n_flushes, 1);
	assert_int_equal(test_flush_state, GT_ARP_INCOMPLETE);
	assert_int_equal(e.ae_state, GT_ARP_STALE);
	test_assert_addr(&e, &test_addr2);
}

// A request from a known neighbor changes nothing, unless it moved
static void
test_reachable_request(void **state)
{
	struct gt_arp_entry e;
	struct gt_arp_advert adv;

	test_entry_init(&e, GT_ARP_REACHABLE);
	test_advert_init(&adv, &test_addr, 0);
	test_update(&e, &adv, TEST_NOW);
	assert_int_equal(e.ae_state, GT_ARP_REACHABLE);

	test_advert_init(&adv, &test_addr2, 0);
	test_update(&e, &adv, TEST_NOW);
	assert_int_equal(e.ae_state, GT_ARP_STALE);
	test_assert_addr(&e, &test_addr2);
	assert_int_equal(test_n_flushes, 0);
}

static void
test_stale_reply(void **state)
{
	struct gt_arp_entry e;
	struct gt_arp_advert adv;

	test_entry_init(&e, GT_ARP_STALE);
	test_advert_init(&adv, &test_addr2, 1);
	test_update(&e, &adv, TEST_NOW + 1);
	assert_int_equal(e.ae_state, GT_ARP_REACHABLE);
	assert_int_equal(e.ae_confirmed, TEST_NOW + 1);
	test_assert_addr(&e, &test_addr2);
	assert_int_equal(test_n_flushes, 0);
}

// Out of its reachable time, the entry goes stale before the advertisement
// counts
static void
test_expired_request(void **state)
{
	struct gt_arp_entry e;
	struct gt_arp_advert adv;

	test_entry_init(&e, GT_ARP_REACHABLE);
	test_advert_init(&adv, &test_addr, 0);
	test_update(&e, &adv, TEST_NOW + TEST_REACHABLE_TIME + 1);
	assert_int_equal(e.ae_state, GT_ARP_STALE);
}

static void
test_fill_request(void **state)
{
	int len;
	u8 buf[64];
	struct eth_hdr *eh;
	struct arp_hdr *ah;
	struct arp_stat arps;

	memset(buf, 0, sizeof(buf));
	memset(&arps, 0, sizeof(arps));
	eh = (struct eth_hdr *)buf;
	ah = (struct arp_hdr *)(eh + 1);
	len = gt_arp_fill_request(eh, &test_addr, &test_ip, &test_next_hop);
	assert_int_equal(len, sizeof(*eh) + sizeof(*ah));
	assert_int_equal(eh->eh_type, ETH_TYPE_ARP_BE);
	assert_memory_equal(&eh->eh_saddr, &test_addr, sizeof(test_addr));
	assert_memory_equal(&eh->eh_daddr, &test_bcast, sizeof(test_bcast));
	assert_int_equal(ah->ah_op, ARP_OP_REQUEST_BE);
	assert_memory_equal(&ah->ah_data.aip_sha, &test_addr,
			    sizeof(test_addr));
	assert_int_equal(ah->ah_data.aip_sip, test_ip.as_u32);
	assert_int_equal(ah->ah_data.aip_tip, test_next_hop.as_u32);
	assert_int_equal(gt_arp_input_check(&arps, ah, sizeof(*ah)), 0);
}

static void
test_fill_reply(void **state)
{
	int len;
	u8 req_buf[64], buf[64];
	struct eth_hdr *eh;
	struct arp_hdr *req, *ah;

	memset(req_buf, 0, sizeof(req_buf));
	memset(buf, 0, sizeof(buf));
	req = (struct arp_hdr *)((struct eth_hdr *)req_buf + 1);
	gt_arp_fill_request((struct eth_hdr *)req_buf, &test_addr2,
			    &test_next_hop, &test_ip);

	eh = (struct eth_hdr *)buf;
	ah = (struct arp_hdr *)(eh + 1);
	len = gt_arp_fill_reply(eh, &test_addr, req);
	assert_int_equal(len, sizeof(*eh) + sizeof(*ah));
	assert_memory_equal(&eh->eh_saddr, &test_addr, sizeof(test_addr));
	assert_memory_equal(&eh->eh_daddr, &test_addr2, sizeof(test_addr2));
	assert_int_equal(ah->ah_op, ARP_OP_REPLY_BE);
	assert_memory_equal(&ah->ah_data.aip_sha, &test_addr,
			    sizeof(test_addr));
	assert_memory_equal(&ah->ah_data.aip_tha, &test_addr2,
			    sizeof(test_addr2));
	assert_int_equal(ah->ah_data.aip_sip, test_ip.as_u32);
	assert_int_equal(ah->ah_data.aip_tip, test_next_hop.as_u32);
}

static void
test_input_check(void **state)
{
	u8 buf[64];
	struct arp_hdr *ah;
	struct arp_stat arps;

	memset(&arps, 0, sizeof(arps));
	ah = (struct arp_hdr *)((struct eth_hdr *)buf + 1);
	gt_arp_fill_request((struct eth_hdr *)buf, &test_addr, &test_ip,
			    &test_next_hop);

	assert_int_equal(gt_arp_input_check(&arps, ah, sizeof(*ah) - 1),
			 -EINVAL);
	assert_int_equal(arps.arps_toosmall, 1);

	ah->ah_hrd = hton16(ARP_HRD_ETH + 1);
	assert_int_equal(gt_arp_input_check(&arps, ah, sizeof(*ah)), -EINVAL);
	assert_int_equal(arps.arps_badhrd, 1);
	ah->ah_hrd = ARP_HRD_ETH_BE;

	ah->ah_data.aip_sip = 0xffffffff;
	assert_int_equal(gt_arp_input_check(&arps, ah, sizeof(*ah)), -EINVAL);
	assert_int_equal(arps.arps_badaddr, 1);
	ah->ah_data.aip_sip = test_ip.as_u32;

	assert_int_equal(gt_arp_input_check(&arps, ah, sizeof(*ah)), 0);
}

static void
test_advert(void **state)
{
	u8 buf[64];
	struct arp_hdr *ah;
	struct gt_arp_advert adv;

	ah = (struct arp_hdr *)((struct eth_hdr *)buf + 1);
	gt_arp_fill_request((struct eth_hdr *)buf, &test_addr, &test_ip,
			    &test_next_hop);
	gt_arp_advert_init(&adv, ah);
	assert_false(adv.arpa_advert);
	assert_false(adv.arpa_solicited);
	assert_false(adv.arpa_override);
	assert_int_equal(adv.arpa_next_hop.as_u32, test_ip.as_u32);
	assert_memory_equal(&adv.arpa_addr, &test_addr, sizeof(test_addr));

	ah->ah_op = ARP_OP_REPLY_BE;
	gt_arp_advert_init(&adv, ah);
	assert_true(adv.arpa_advert);
	assert_true(adv.arpa_solicited);
	assert_true(adv.arpa_override);
}

// What the owner of the table was asked to do
struct test_ops_calls {
	int toc_alloc;
	int toc_free;
	int toc_queue;
	int toc_flush;
	int toc_send;
	int toc_probe;
	void *toc_pkt;
};

static struct test_ops_calls test_calls;
static struct gt_arp_table test_table;
static int test_pkt;

static struct gt_arp_entry *
test_ops_alloc(void)
{
	test_calls.toc_alloc++;
	return calloc(1, sizeof(struct gt_arp_entry));
}

static void
test_ops_free(struct gt_arp_entry *e)
{
	test_calls.toc_free++;
	free(e);
}

static void
test_ops_queue(struct gt_arp_entry *e, void *pkt)
{
	test_calls.toc_queue++;
	test_calls.toc_pkt = pkt;
}

static void
test_ops_flush(struct gt_arp_entry *e)
{
	test_calls.toc_flush++;
}

static void
test_ops_send(struct gt_arp_entry *e, void *pkt)
{
	test_calls.toc_send++;
	test_calls.toc_pkt = pkt;
}

// As the owner would: one more probe for each time its timer is set
static void
test_ops_probe(struct gt_arp_entry *e)
{
	test_calls.toc_probe++;
	e->ae_n_probes++;
}

static const struct gt_arp_ops test_ops = {
	.ao_alloc = test_ops_alloc,
	.ao_free = test_ops_free,
	.ao_queue = test_ops_queue,
	.ao_flush = test_ops_flush,
	.ao_send = test_ops_send,
	.ao_probe = test_ops_probe,
};

static int
setup_table(void **state)
{
	struct gt_allocator *alloc;

	memset(&test_calls, 0, sizeof(test_calls));
	alloc = gt_get_user_allocator();
	// Reachable for the shortest time: 15 seconds
	assert_int_equal(gt_arp_table_init(&test_table, alloc, 0), 0);
	return 0;
}

static int
teardown_table(void **state)
{
	int i;
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	for (i = 0; i < test_table.at_htable.ht_size; ++i) {
		b = test_table.at_htable.ht_array + i;
		while (!gt_dlist_is_empty(&b->htb_head)) {
			e = GT_DLIST_FIRST(&b->htb_head, struct gt_arp_entry,
					   ae_list);
			GT_DLIST_REMOVE(e, ae_list);
			free(e);
		}
	}
	gt_arp_table_deinit(&test_table);
	return 0;
}

static void
test_table_resolve(const struct gt_ip4_addr *next_hop, u64 now)
{
	gt_arp_resolve(NULL, &test_table, &test_ops, next_hop, &test_pkt, now);
}

static void
test_table_reply(const struct gt_ip4_addr *next_hop,
		 const struct gt_eth_addr *addr, u64 now)
{
	struct gt_arp_advert adv;

	test_advert_init(&adv, addr, 1);
	adv.arpa_next_hop = *next_hop;
	gt_arp_update(NULL, &test_table, &test_ops, &adv, now);
}

// A next hop other than test_next_hop that falls in its bucket
static struct gt_ip4_addr
test_table_neighbor(void)
{
	u32 h;
	struct gt_ip4_addr a;
	struct gt_htable_bucket *b;

	h = gt_arp_hash(test_next_hop.as_u32);
	b = gt_htable_bucket_get(&test_table.at_htable, h);
	a = test_next_hop;
	do {
		a.as_u8[3]++;
		h = gt_arp_hash(a.as_u32);
	} while (gt_htable_bucket_get(&test_table.at_htable, h) != b);
	return a;
}

// Queued while asked, then the reply sends what was queued, and lookups send
static void
test_table_new_entry(void **state)
{
	struct gt_arp_entry *e;

	test_table_resolve(&test_next_hop, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 1);
	assert_int_equal(test_calls.toc_queue, 1);
	assert_ptr_equal(test_calls.toc_pkt, &test_pkt);
	assert_int_equal(test_calls.toc_probe, 1);
	assert_null(gt_arp_lookup(&test_table, &test_next_hop, TEST_NOW));

	// Still asked: queued again, not asked twice
	test_table_resolve(&test_next_hop, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 1);
	assert_int_equal(test_calls.toc_queue, 2);
	assert_int_equal(test_calls.toc_probe, 1);

	test_table_reply(&test_next_hop, &test_addr, TEST_NOW);
	assert_int_equal(test_calls.toc_flush, 1);
	e = gt_arp_lookup(&test_table, &test_next_hop, TEST_NOW);
	assert_non_null(e);
	assert_int_equal(e->ae_state, GT_ARP_REACHABLE);
	test_assert_addr(e, &test_addr);

	test_table_resolve(&test_next_hop, TEST_NOW);
	assert_int_equal(test_calls.toc_send, 1);
	assert_int_equal(test_calls.toc_queue, 2);
}

// Out of its reachable time, the entry still sends, and asks again
static void
test_table_expired(void **state)
{
	u64 later;
	struct gt_arp_entry *e;

	test_table_resolve(&test_next_hop, TEST_NOW);
	test_table_reply(&test_next_hop, &test_addr, TEST_NOW);
	later = TEST_NOW + test_table.at_reachable_time + 1;
	assert_null(gt_arp_lookup(&test_table, &test_next_hop, later));

	test_table_resolve(&test_next_hop, later);
	assert_int_equal(test_calls.toc_send, 1);
	assert_int_equal(test_calls.toc_probe, 2);
	e = gt_arp_lookup(&test_table, &test_next_hop, later);
	assert_non_null(e);
	assert_int_equal(e->ae_state, GT_ARP_PROBE);
}

// A stale entry goes when another one of its bucket is resolved
static void
test_table_stale_cleanup(void **state)
{
	struct gt_ip4_addr neighbor;
	struct gt_arp_advert adv;

	neighbor = test_table_neighbor();
	// Told by a request: stale
	test_advert_init(&adv, &test_addr2, 0);
	adv.arpa_next_hop = neighbor;
	gt_arp_update(NULL, &test_table, &test_ops, &adv, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 1);

	test_table_resolve(&test_next_hop, TEST_NOW);
	assert_int_equal(test_calls.toc_free, 1);
	assert_int_equal(test_calls.toc_alloc, 2);
}

// Asked up to GT_ARP_MAX_UNICAST_SOLICIT times, then given up
static void
test_table_timeout(void **state)
{
	int i;
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	test_table_resolve(&test_next_hop, TEST_NOW);
	b = gt_htable_bucket_get(&test_table.at_htable,
				 gt_arp_hash(test_next_hop.as_u32));
	e = GT_DLIST_FIRST(&b->htb_head, struct gt_arp_entry, ae_list);
	for (i = 1; i < GT_ARP_MAX_UNICAST_SOLICIT; ++i) {
		gt_arp_timeout(NULL, &test_table, &test_ops, e, TEST_NOW);
		assert_int_equal(test_calls.toc_probe, i + 1);
	}
	gt_arp_timeout(NULL, &test_table, &test_ops, e, TEST_NOW);
	assert_int_equal(test_calls.toc_free, 1);
	assert_true(gt_dlist_is_empty(&b->htb_head));
}

// Resolved meanwhile: the timer finds nothing to do
static void
test_table_timeout_reachable(void **state)
{
	struct gt_arp_entry *e;

	test_table_resolve(&test_next_hop, TEST_NOW);
	test_table_reply(&test_next_hop, &test_addr, TEST_NOW);
	e = gt_arp_lookup(&test_table, &test_next_hop, TEST_NOW);
	assert_non_null(e);
	gt_arp_timeout(NULL, &test_table, &test_ops, e, TEST_NOW);
	assert_int_equal(test_calls.toc_probe, 1);
	assert_int_equal(test_calls.toc_free, 0);
}

static void
test_table_add_del(void **state)
{
	struct gt_arp_entry *e;

	assert_int_equal(gt_arp_add(NULL, &test_table, &test_ops,
				    &test_next_hop, &test_addr, TEST_NOW),
			 0);
	// Added by hand: never expires
	e = gt_arp_lookup(&test_table, &test_next_hop, UINT64_MAX);
	assert_non_null(e);
	assert_true(e->ae_admin);
	test_assert_addr(e, &test_addr);

	assert_int_equal(gt_arp_add(NULL, &test_table, &test_ops,
				    &test_next_hop, &test_addr2, TEST_NOW),
			 0);
	assert_int_equal(test_calls.toc_alloc, 1);

	assert_int_equal(gt_arp_del(NULL, &test_table, &test_ops,
				    &test_next_hop, TEST_NOW),
			 0);
	assert_int_equal(test_calls.toc_free, 1);
	assert_null(gt_arp_lookup(&test_table, &test_next_hop, TEST_NOW));
	assert_int_equal(gt_arp_del(NULL, &test_table, &test_ops,
				    &test_next_hop, TEST_NOW),
			 -ENOENT);
}

// Only a request tells of an unknown neighbor, and never a multicast one
static void
test_table_update_unknown(void **state)
{
	struct gt_eth_addr mcast;
	struct gt_arp_advert adv;

	test_table_reply(&test_next_hop, &test_addr, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 0);

	mcast = test_addr;
	mcast.eth_u8[0] |= 0x01;
	test_advert_init(&adv, &mcast, 0);
	gt_arp_update(NULL, &test_table, &test_ops, &adv, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 0);

	test_advert_init(&adv, &test_addr, 0);
	gt_arp_update(NULL, &test_table, &test_ops, &adv, TEST_NOW);
	assert_int_equal(test_calls.toc_alloc, 1);
	// Stale: a lookup can not send to it yet
	assert_null(gt_arp_lookup(&test_table, &test_next_hop, TEST_NOW));
}

int
main(int argc, char **argv)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_reachable_time),
		cmocka_unit_test(test_entry_expired),
		cmocka_unit_test(test_incomplete_reply),
		cmocka_unit_test(test_incomplete_request),
		cmocka_unit_test(test_reachable_request),
		cmocka_unit_test(test_stale_reply),
		cmocka_unit_test(test_expired_request),
		cmocka_unit_test(test_fill_request),
		cmocka_unit_test(test_fill_reply),
		cmocka_unit_test(test_input_check),
		cmocka_unit_test(test_advert),
		cmocka_unit_test_setup_teardown(test_table_new_entry,
						setup_table, teardown_table),
		cmocka_unit_test_setup_teardown(test_table_expired, setup_table,
						teardown_table),
		cmocka_unit_test_setup_teardown(test_table_stale_cleanup,
						setup_table, teardown_table),
		cmocka_unit_test_setup_teardown(test_table_timeout, setup_table,
						teardown_table),
		cmocka_unit_test_setup_teardown(test_table_timeout_reachable,
						setup_table, teardown_table),
		cmocka_unit_test_setup_teardown(test_table_add_del, setup_table,
						teardown_table),
		cmocka_unit_test_setup_teardown(test_table_update_unknown,
						setup_table, teardown_table),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
