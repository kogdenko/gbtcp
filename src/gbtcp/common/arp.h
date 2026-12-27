// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_ARP_H
#define GBTCP_COMMON_ARP_H

#include <gbtcp/common/htable.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/common/ip_addr.h>

#define GT_ARP_RETRANS_TIMER GT_NSEC_PER_SEC
#define GT_ARP_MAX_UNICAST_SOLICIT 3

struct gt_allocator;
struct gt_logger;

enum gt_arp_state {
	GT_ARP_NONE = 0,
	GT_ARP_INCOMPLETE,
	GT_ARP_REACHABLE,
	GT_ARP_STALE,
	GT_ARP_PROBE
};

#define ARP_STAT_DECLARE(n) uint64_t arps_##n;
struct arp_stat {
	GT_X_ARP_STAT(ARP_STAT_DECLARE)
};
#undef ARP_STAT_DECLARE

// What an ARP packet tells about its sender, put as a neighbor advertisement
struct gt_arp_advert {
	u8 arpa_af;
	struct gt_ip4_addr arpa_next_hop;
	struct gt_eth_addr arpa_addr;
	u8 arpa_advert;
	u8 arpa_solicited;
	u8 arpa_override;
};

// The neighbor, as the owner of the table embeds it. Lookups read the state
// with gt_smp_load_acquire(), and then the rest without the lock
struct gt_arp_entry {
	// In its bucket. Lookups walk it with no lock, so the owner frees an
	// entry only once they are done: see gt_arp_ops
	struct gt_dlist ae_list;
	struct gt_ip4_addr ae_next_hop;
	short ae_state;
	short ae_admin;
	short ae_n_probes;
	u64 ae_confirmed;
	// MAC address in the low 6 bytes. Lookups read it without the lock, so
	// it is only accessed whole: see gt_arp_entry_get_addr()
	u64 ae_addr;
};

// Sends the packets queued while the address was unknown
typedef void (*gt_arp_flush_f)(struct gt_arp_entry *e);

struct gt_arp_table {
	struct gt_htable at_htable;
	u64 at_reachable_time;
};

// What only the owner of the table can do with an entry. One thread writes
// the table, and only it calls these: from the functions that take them
struct gt_arp_ops {
	// A zeroed entry, embedded in the owner's own
	struct gt_arp_entry *(*ao_alloc)(void);
	// Out of the table, but lookups may still see it
	void (*ao_free)(struct gt_arp_entry *e);
	// Keeps a copy of the packet until the address is known
	void (*ao_queue)(struct gt_arp_entry *e, void *pkt);
	// Sends what ao_queue() kept
	gt_arp_flush_f ao_flush;
	// Sends the packet to the entry's address
	void (*ao_send)(struct gt_arp_entry *e, void *pkt);
	// Asks the neighbor for its address, unless it is being asked already
	void (*ao_probe)(struct gt_arp_entry *e);
};

const char *gt_arp_state_str(int state);
u32 gt_arp_hash(u32 key);
// Spreads the reachable time around 30 seconds, `random` being uniform over
// all of u64
u64 gt_arp_reachable_time(u64 random);

void gt_arp_entry_init(struct gt_arp_entry *e,
		       const struct gt_ip4_addr *next_hop, u8 admin,
		       const struct gt_eth_addr *addr);
struct gt_eth_addr gt_arp_entry_get_addr(struct gt_arp_entry *e);
void gt_arp_entry_set_addr(struct gt_arp_entry *e,
			   const struct gt_eth_addr *addr);
void gt_arp_entry_set_state(struct gt_logger *logger, struct gt_arp_entry *e,
			    int state, u64 now);
u8 gt_arp_entry_is_expired(struct gt_arp_entry *e, u64 now, u64 reachable_time);
void gt_arp_entry_update(struct gt_logger *logger, struct gt_arp_entry *e,
			 const struct gt_arp_advert *adv, u64 now,
			 u64 reachable_time, gt_arp_flush_f flush_fn);

// `random` is uniform over all of u64: see gt_arp_reachable_time()
int gt_arp_table_init(struct gt_arp_table *t, struct gt_allocator *alloc,
		      u64 random);
void gt_arp_table_deinit(struct gt_arp_table *t);

// For any thread, with no lock: the entry to send to right away, or NULL for
// the writer to resolve
struct gt_arp_entry *gt_arp_lookup(struct gt_arp_table *t,
				   const struct gt_ip4_addr *next_hop, u64 now);

// For the one thread that writes the table, taking the bucket locks. A
// packet the lookup could not send ends up queued, sent, or dropped
void gt_arp_resolve(struct gt_logger *logger, struct gt_arp_table *t,
		    const struct gt_arp_ops *ops,
		    const struct gt_ip4_addr *next_hop, void *pkt, u64 now);
void gt_arp_update(struct gt_logger *logger, struct gt_arp_table *t,
		   const struct gt_arp_ops *ops,
		   const struct gt_arp_advert *adv, u64 now);
// Added by hand: never expires
int gt_arp_add(struct gt_logger *logger, struct gt_arp_table *t,
	       const struct gt_arp_ops *ops, const struct gt_ip4_addr *next_hop,
	       const struct gt_eth_addr *addr, u64 now);
int gt_arp_del(struct gt_logger *logger, struct gt_arp_table *t,
	       const struct gt_arp_ops *ops, const struct gt_ip4_addr *next_hop,
	       u64 now);
// The owner's probe timer of the entry expired: asks again, or gives up
void gt_arp_timeout(struct gt_logger *logger, struct gt_arp_table *t,
		    const struct gt_arp_ops *ops, struct gt_arp_entry *e,
		    u64 now);

// Return the length of the packet from the Ethernet header on
int gt_arp_fill_request(struct eth_hdr *eh, const struct gt_eth_addr *sha,
			const struct gt_ip4_addr *sip,
			const struct gt_ip4_addr *tip);
int gt_arp_fill_reply(struct eth_hdr *eh, const struct gt_eth_addr *sha,
		      const struct arp_hdr *req);

// Checks an ARP packet for IP4 over Ethernet from its ARP header on, counting
// what is wrong with it: 0 if nothing, else -EINVAL
int gt_arp_input_check(struct arp_stat *arps, const void *data, int len);
void gt_arp_advert_init(struct gt_arp_advert *adv, const struct arp_hdr *ah);

#endif // GBTCP_COMMON_ARP_H
