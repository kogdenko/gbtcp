// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <gbtcp/common/arp.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/sys.h>

#define GT_ARP_REACHABLE_TIME (30 * GT_NSEC_PER_SEC)
#define GT_ARP_MIN_RANDOM_FACTOR 0.5
#define GT_ARP_MAX_RANDOM_FACTOR 1.5

const char *
gt_arp_state_str(int state)
{
	switch (state) {
	case GT_ARP_NONE:
		return "NONE";
	case GT_ARP_INCOMPLETE:
		return "INCOMPLETE";
	case GT_ARP_REACHABLE:
		return "REACHABLE";
	case GT_ARP_STALE:
		return "STALE";
	case GT_ARP_PROBE:
		return "PROBE";
	default:
		return "???";
	}
}

u32
gt_arp_hash(u32 key)
{
	u32 hash_val;

	// Linux algorithm
	hash_val = key;
	hash_val ^= (hash_val >> 16);
	hash_val ^= (hash_val >> 8);
	hash_val ^= (hash_val >> 4);
	return hash_val;
}

u64
gt_arp_reachable_time(u64 random)
{
	double x, min, max;

	min = GT_ARP_REACHABLE_TIME * GT_ARP_MIN_RANDOM_FACTOR;
	max = GT_ARP_REACHABLE_TIME * GT_ARP_MAX_RANDOM_FACTOR;
	x = random;
	x = min + (max - min) * x / (double)(UINT64_MAX);
	assert(x >= min);
	assert(x <= max);
	return x;
}

void
gt_arp_entry_init(struct gt_arp_entry *e, const struct gt_ip4_addr *next_hop,
		  u8 admin, const struct gt_eth_addr *addr)
{
	e->ae_next_hop = *next_hop;
	e->ae_state = GT_ARP_NONE;
	e->ae_admin = admin;
	e->ae_n_probes = 0;
	e->ae_confirmed = 0;
	e->ae_addr = 0;
	if (addr != NULL) {
		gt_arp_entry_set_addr(e, addr);
	}
}

struct gt_eth_addr
gt_arp_entry_get_addr(struct gt_arp_entry *e)
{
	u64 x;
	struct gt_eth_addr addr;

	x = GT_READ_ONCE(e->ae_addr);
	memcpy(&addr, &x, sizeof(addr));
	return addr;
}

void
gt_arp_entry_set_addr(struct gt_arp_entry *e, const struct gt_eth_addr *addr)
{
	u64 x;

	x = 0;
	memcpy(&x, addr, sizeof(*addr));
	GT_WRITE_ONCE(e->ae_addr, x);
}

void
gt_arp_entry_set_state(struct gt_logger *logger, struct gt_arp_entry *e,
		       int state, u64 now)
{
	gt_logger_info(logger, "Set arp entry state; state=%s->%s, next_hop=%s",
		       gt_arp_state_str(e->ae_state), gt_arp_state_str(state),
		       gt_logf_ipaddr(AF_INET, &e->ae_next_hop));
	if (state == GT_ARP_REACHABLE) {
		GT_WRITE_ONCE(e->ae_confirmed, now);
		e->ae_n_probes = 0;
	}
	// Last: lookups read the address and ae_confirmed without the lock once
	// they see the state
	gt_smp_store_release(e->ae_state, state);
}

u8
gt_arp_entry_is_expired(struct gt_arp_entry *e, u64 now, u64 reachable_time)
{
	if (GT_READ_ONCE(e->ae_admin)) {
		return 0;
	}
	return now - GT_READ_ONCE(e->ae_confirmed) > reachable_time;
}

// RFC-4861
// 7.2.5.  Receipt of Neighbor Advertisements
// Appendix C: State Machine for the Reachability State
//
// The queued packets go out once the address is known, before lookups can see
// a state that lets them send their own
void
gt_arp_entry_update(struct gt_logger *logger, struct gt_arp_entry *e,
		    const struct gt_arp_advert *adv, u64 now,
		    u64 reachable_time, gt_arp_flush_f flush_fn)
{
	u8 same_addr;
	struct gt_eth_addr addr;

	addr = gt_arp_entry_get_addr(e);
	same_addr = !memcmp(&addr, &adv->arpa_addr, sizeof(addr));
	if (e->ae_state == GT_ARP_REACHABLE &&
	    gt_arp_entry_is_expired(e, now, reachable_time)) {
		gt_arp_entry_set_state(logger, e, GT_ARP_STALE, now);
	}
	if (adv->arpa_advert == 0) {
		if (e->ae_state == GT_ARP_INCOMPLETE) {
			gt_arp_entry_set_addr(e, &adv->arpa_addr);
			(*flush_fn)(e);
			same_addr = 0;
		}
		if (same_addr == 0) {
			gt_arp_entry_set_addr(e, &adv->arpa_addr);
			gt_arp_entry_set_state(logger, e, GT_ARP_STALE, now);
		}
	} else if (e->ae_state == GT_ARP_INCOMPLETE) {
		gt_arp_entry_set_addr(e, &adv->arpa_addr);
		(*flush_fn)(e);
		if (adv->arpa_solicited) {
			gt_arp_entry_set_state(logger, e, GT_ARP_REACHABLE,
					       now);
		} else {
			gt_arp_entry_set_state(logger, e, GT_ARP_STALE, now);
		}
	} else if (adv->arpa_override == 0) {
		if (same_addr) {
			if (adv->arpa_solicited) {
				gt_arp_entry_set_state(logger, e,
						       GT_ARP_REACHABLE, now);
			}
		} else {
			if (e->ae_state == GT_ARP_REACHABLE) {
				gt_arp_entry_set_state(logger, e, GT_ARP_STALE,
						       now);
			}
		}
	} else {
		gt_arp_entry_set_addr(e, &adv->arpa_addr);
		if (adv->arpa_solicited) {
			gt_arp_entry_set_state(logger, e, GT_ARP_REACHABLE,
					       now);
		} else {
			// override == 1 && solicited == 0
			if (same_addr == 0) {
				gt_arp_entry_set_state(logger, e, GT_ARP_STALE,
						       now);
			}
		}
	}
}

static u32
gt_arp_entry_hash(void *udata)
{
	struct gt_arp_entry *e;

	e = udata;
	return gt_arp_hash(e->ae_next_hop.as_u32);
}

int
gt_arp_table_init(struct gt_arp_table *t, struct gt_allocator *alloc,
		  u64 random)
{
	int rc;

	rc = gt_htable_init(&t->at_htable, alloc, 32, gt_arp_entry_hash,
			    GT_HTABLE_POWOF2);
	if (rc) {
		return rc;
	}
	t->at_reachable_time = gt_arp_reachable_time(random);
	return 0;
}

void
gt_arp_table_deinit(struct gt_arp_table *t)
{
	gt_htable_deinit(&t->at_htable);
}

static struct gt_htable_bucket *
gt_arp_bucket(struct gt_arp_table *t, const struct gt_ip4_addr *next_hop)
{
	return gt_htable_bucket_get(&t->at_htable,
				    gt_arp_hash(next_hop->as_u32));
}

static struct gt_arp_entry *
gt_arp_get(struct gt_htable_bucket *b, const struct gt_ip4_addr *next_hop)
{
	struct gt_arp_entry *e;

	GT_DLIST_FOREACH(e, &b->htb_head, ae_list) {
		if (e->ae_next_hop.as_u32 == next_hop->as_u32) {
			return e;
		}
	}
	return NULL;
}

static struct gt_arp_entry *
gt_arp_new(const struct gt_arp_ops *ops, struct gt_htable_bucket *b,
	   const struct gt_ip4_addr *next_hop, u8 admin,
	   const struct gt_eth_addr *addr)
{
	struct gt_arp_entry *e;

	e = (*ops->ao_alloc)();
	if (e == NULL) {
		return NULL;
	}
	gt_arp_entry_init(e, next_hop, admin, addr);
	gt_dlist_insert_tail_rcu(&b->htb_head, &e->ae_list);
	return e;
}

static void
gt_arp_free(struct gt_logger *logger, const struct gt_arp_ops *ops,
	    struct gt_arp_entry *e, u64 now)
{
	gt_dlist_remove_rcu(&e->ae_list);
	gt_arp_entry_set_state(logger, e, GT_ARP_NONE, now);
	(*ops->ao_free)(e);
}

struct gt_arp_entry *
gt_arp_lookup(struct gt_arp_table *t, const struct gt_ip4_addr *next_hop,
	      u64 now)
{
	int state;
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	b = gt_arp_bucket(t, next_hop);
	GT_DLIST_FOREACH_RCU(e, &b->htb_head, ae_list) {
		state = gt_smp_load_acquire(e->ae_state);
		// What gt_arp_resolve() has to clean up first
		if (state == GT_ARP_REACHABLE &&
		    gt_arp_entry_is_expired(e, now, t->at_reachable_time)) {
			return NULL;
		}
		if (e->ae_next_hop.as_u32 != next_hop->as_u32) {
			if (state == GT_ARP_STALE) {
				return NULL;
			}
		} else if (state == GT_ARP_REACHABLE || state == GT_ARP_PROBE) {
			return e;
		} else {
			return NULL;
		}
	}
	return NULL;
}

void
gt_arp_resolve(struct gt_logger *logger, struct gt_arp_table *t,
	       const struct gt_arp_ops *ops, const struct gt_ip4_addr *next_hop,
	       void *pkt, u64 now)
{
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e, *tmp;

	b = gt_arp_bucket(t, next_hop);
	GT_HTABLE_BUCKET_LOCK(b);
	GT_DLIST_FOREACH_SAFE(e, &b->htb_head, ae_list, tmp) {
		if (e->ae_state == GT_ARP_REACHABLE &&
		    gt_arp_entry_is_expired(e, now, t->at_reachable_time)) {
			gt_arp_entry_set_state(logger, e, GT_ARP_STALE, now);
		}
		if (e->ae_next_hop.as_u32 != next_hop->as_u32) {
			if (e->ae_state == GT_ARP_STALE) {
				gt_arp_free(logger, ops, e, now);
			}
		} else {
			if (e->ae_state == GT_ARP_INCOMPLETE) {
				(*ops->ao_queue)(e, pkt);
			} else {
				(*ops->ao_send)(e, pkt);
				if (e->ae_state == GT_ARP_STALE) {
					gt_arp_entry_set_state(
						logger, e, GT_ARP_PROBE, now);
					(*ops->ao_probe)(e);
				}
			}
			goto out;
		}
	}
	e = gt_arp_new(ops, b, next_hop, 0, NULL);
	if (e != NULL) {
		gt_arp_entry_set_state(logger, e, GT_ARP_INCOMPLETE, now);
		(*ops->ao_queue)(e, pkt);
		(*ops->ao_probe)(e);
	}
out:
	GT_HTABLE_BUCKET_UNLOCK(b);
}

void
gt_arp_update(struct gt_logger *logger, struct gt_arp_table *t,
	      const struct gt_arp_ops *ops, const struct gt_arp_advert *adv,
	      u64 now)
{
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	gt_logger_info(logger, "Update arp entry; next_hop=%s",
		       gt_logf_ipaddr(AF_INET, &adv->arpa_next_hop));
	// A multicast sender address is bogus
	if (adv->arpa_addr.eth_u8[0] & 0x01) {
		return;
	}
	b = gt_arp_bucket(t, &adv->arpa_next_hop);
	GT_HTABLE_BUCKET_LOCK(b);
	e = gt_arp_get(b, &adv->arpa_next_hop);
	if (e != NULL) {
		gt_arp_entry_update(logger, e, adv, now, t->at_reachable_time,
				    ops->ao_flush);
	} else if (adv->arpa_advert == 0) {
		e = gt_arp_new(ops, b, &adv->arpa_next_hop, 0, &adv->arpa_addr);
		if (e != NULL) {
			gt_arp_entry_set_state(logger, e, GT_ARP_STALE, now);
		}
	}
	GT_HTABLE_BUCKET_UNLOCK(b);
}

int
gt_arp_add(struct gt_logger *logger, struct gt_arp_table *t,
	   const struct gt_arp_ops *ops, const struct gt_ip4_addr *next_hop,
	   const struct gt_eth_addr *addr, u64 now)
{
	int rc;
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	rc = 0;
	b = gt_arp_bucket(t, next_hop);
	GT_HTABLE_BUCKET_LOCK(b);
	e = gt_arp_get(b, next_hop);
	if (e != NULL) {
		GT_WRITE_ONCE(e->ae_admin, 1);
	} else {
		e = gt_arp_new(ops, b, next_hop, 1, addr);
		if (e == NULL) {
			rc = -ENOMEM;
		} else {
			gt_arp_entry_set_state(logger, e, GT_ARP_REACHABLE,
					       now);
		}
	}
	GT_HTABLE_BUCKET_UNLOCK(b);
	return rc;
}

int
gt_arp_del(struct gt_logger *logger, struct gt_arp_table *t,
	   const struct gt_arp_ops *ops, const struct gt_ip4_addr *next_hop,
	   u64 now)
{
	int rc;
	struct gt_htable_bucket *b;
	struct gt_arp_entry *e;

	b = gt_arp_bucket(t, next_hop);
	GT_HTABLE_BUCKET_LOCK(b);
	e = gt_arp_get(b, next_hop);
	if (e == NULL) {
		rc = -ENOENT;
	} else {
		rc = 0;
		gt_arp_free(logger, ops, e, now);
	}
	GT_HTABLE_BUCKET_UNLOCK(b);
	return rc;
}

// Nothing stops the timer when the entry becomes REACHABLE, as
// gt_arp_entry_update() does not tell: then this finds nothing to do
void
gt_arp_timeout(struct gt_logger *logger, struct gt_arp_table *t,
	       const struct gt_arp_ops *ops, struct gt_arp_entry *e, u64 now)
{
	struct gt_htable_bucket *b;

	b = gt_arp_bucket(t, &e->ae_next_hop);
	GT_HTABLE_BUCKET_LOCK(b);
	if (e->ae_state == GT_ARP_INCOMPLETE || e->ae_state == GT_ARP_PROBE) {
		if (e->ae_n_probes >= GT_ARP_MAX_UNICAST_SOLICIT) {
			gt_arp_free(logger, ops, e, now);
		} else {
			(*ops->ao_probe)(e);
		}
	}
	GT_HTABLE_BUCKET_UNLOCK(b);
}

int
gt_arp_fill_request(struct eth_hdr *eh, const struct gt_eth_addr *sha,
		    const struct gt_ip4_addr *sip,
		    const struct gt_ip4_addr *tip)
{
	struct arp_hdr *ah;

	ah = (struct arp_hdr *)(eh + 1);
	eh->eh_type = ETH_TYPE_ARP_BE;
	eh->eh_saddr = *sha;
	memset(&eh->eh_daddr, 0xff, sizeof(eh->eh_daddr));
	ah->ah_hrd = ARP_HRD_ETH_BE;
	ah->ah_pro = ETH_TYPE_IP4_BE;
	ah->ah_hlen = ETHADDR_LEN;
	ah->ah_plen = 4;
	ah->ah_op = ARP_OP_REQUEST_BE;
	ah->ah_data.aip_sha = *sha;
	ah->ah_data.aip_tha = eh->eh_daddr;
	ah->ah_data.aip_tip = tip->as_u32;
	ah->ah_data.aip_sip = sip->as_u32;
	return sizeof(*eh) + sizeof(*ah);
}

int
gt_arp_fill_reply(struct eth_hdr *eh, const struct gt_eth_addr *sha,
		  const struct arp_hdr *req)
{
	struct arp_hdr *ah;

	ah = (struct arp_hdr *)(eh + 1);
	eh->eh_type = ETH_TYPE_ARP_BE;
	eh->eh_saddr = *sha;
	eh->eh_daddr = req->ah_data.aip_sha;
	ah->ah_hrd = ARP_HRD_ETH_BE;
	ah->ah_pro = ETH_TYPE_IP4_BE;
	ah->ah_hlen = sizeof(struct gt_eth_addr);
	ah->ah_plen = sizeof(be32_t);
	ah->ah_op = ARP_OP_REPLY_BE;
	ah->ah_data.aip_sha = *sha;
	ah->ah_data.aip_sip = req->ah_data.aip_tip;
	ah->ah_data.aip_tha = req->ah_data.aip_sha;
	ah->ah_data.aip_tip = req->ah_data.aip_sip;
	return sizeof(*eh) + sizeof(*ah);
}

int
gt_arp_input_check(struct arp_stat *arps, const void *data, int len)
{
	struct gt_ip4_addr sip, tip;
	const struct arp_hdr *ah;

	if (len < sizeof(struct arp_hdr)) {
		arps->arps_toosmall++;
		return -EINVAL;
	}
	ah = data;
	if (ah->ah_hrd != ARP_HRD_ETH_BE) {
		arps->arps_badhrd++;
		return -EINVAL;
	}
	if (ah->ah_pro != ETH_TYPE_IP4_BE) {
		arps->arps_badpro++;
		return -EINVAL;
	}
	if (ah->ah_hlen != sizeof(struct gt_eth_addr)) {
		arps->arps_badhlen++;
		return -EINVAL;
	}
	if (ah->ah_plen != sizeof(be32_t)) {
		arps->arps_badplen++;
		return -EINVAL;
	}
	tip.as_u32 = ah->ah_data.aip_tip;
	sip.as_u32 = ah->ah_data.aip_sip;
	if (gt_ip4_addr_is_loopback(&tip) || gt_ip4_addr_is_broadcast(&tip) ||
	    gt_ip4_addr_is_loopback(&sip) || gt_ip4_addr_is_broadcast(&sip)) {
		arps->arps_badaddr++;
		return -EINVAL;
	}
	return 0;
}

// A reply stands for a solicited advertisement that overrides, a request for
// the sender's address alone
void
gt_arp_advert_init(struct gt_arp_advert *adv, const struct arp_hdr *ah)
{
	u8 is_reply;

	is_reply = ah->ah_op == ARP_OP_REPLY_BE;
	adv->arpa_af = AF_INET;
	adv->arpa_advert = is_reply;
	adv->arpa_solicited = is_reply;
	adv->arpa_override = is_reply;
	adv->arpa_next_hop.as_u32 = ah->ah_data.aip_sip;
	adv->arpa_addr = ah->ah_data.aip_sha;
}
