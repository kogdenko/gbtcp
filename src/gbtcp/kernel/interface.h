// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_INTERFACE_H
#define GBTCP_INTERFACE_H

#include <gbtcp/common/bitset.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/dev.h>
#include <gbtcp/kernel/subr.h>

#define GT_SW_INTERFACE_NR_QUEUES_MAX 32

struct gt_interface;
struct route_if_addr;
struct gt_worker;

#define GT_INTERFACE_FOREACH(ifp) \
	GT_DLIST_FOREACH(ifp, &gt_kernel_main->interface_head, if_list)

#define GT_INTERFACE_FOREACH_SAFE(ifp, tmp) \
	GT_DLIST_FOREACH_SAFE(ifp, &gt_kernel_main->interface_head, if_list, \
			      tmp)

#define GT_INTERFACE_FOREACH_RCU(ifp) \
	GT_DLIST_FOREACH_RCU(ifp, &gt_kernel_main->interface_head, if_list)

struct gt_ifqueue {
	// Pending while ifq_owner != ifq_target; see gt_ifqueue_transition().
	struct gt_deferred_entry ifq_deferred_entry;

	struct gt_interface *ifq_interface;

	int ifq_index;

	u32 ifq_target;
	u32 ifq_owner;

	struct dev ifq_dev;
};

// A worker's counters of an interface, on a cache line together: counter64_t
// would give each a line of its own, 8Kb apart, in the same set of the L1 cache
// and with the same low bits of the address, which stalls the next update
struct gt_interface_stats {
	u64 ifs_rx_pkts;
	u64 ifs_rx_bytes;
	u64 ifs_rx_drop;
	u64 ifs_tx_pkts;
	u64 ifs_tx_bytes;
	u64 ifs_tx_drop;
} __attribute__((aligned(GT_L1_CACHE_BYTES)));

#define gt_get_interface_stats(ifp) ((ifp)->if_stats + gt_get_worker_index())

struct gt_interface {
	// First field: the RCU-free queue node (gt_free_rcu). if_list can't
	// double as one: workers may still be walking it when the interface is
	// freed.
	struct gt_dlist if_rcu;
	struct gt_dlist if_list;
	int if_index;
	u32 if_flags;
	int if_mtu;
	u32 if_nr_queues;
	struct gt_ifqueue if_queues[GT_SW_INTERFACE_NR_QUEUES_MAX];
	// Workers that failed to attach one of the queues: the scheduler offers
	// them no more, until they are gone
	gt_bitset_word_t if_refused_workers[GT_BITSET_WORD_ARRAY_SIZE(
		GT_NR_WORKERS_MAX)];
	struct route_if_addrs *if_addrs;
	struct gt_eth_addr if_hwaddr;
	struct gt_rss if_rss;
	struct gt_dlist if_routes;

	u8 if_dying;

	u32 if_ref_count;

	u8 if_dev_io;

	// `eth0^`: the host rings of `eth0`, Linux's side of the port. It has
	// the if_index of `eth0`, so the index and this flag together name an
	// interface.
	u8 if_is_host;
	// The other side of the port: the host interface of a phy, the phy of a
	// host interface. Workers read it locklessly, and use what they read
	// until a grace period ends.
	struct gt_interface *if_pair;

	struct gt_interface_stats if_stats[GT_NR_WORKERS_MAX];

	// Room for the `^` of a host interface
	char if_name[IFNAMSIZ + 1];
};

// Called in the controller. On a delete, workers may still be using the
// interface they read: it's freed after a grace period
struct gt_interface_notify {
	struct gt_dlist ifn_list;
	void (*ifn_fn)(u8 is_add, struct gt_interface *ifp);
};

void gt_interface_subsys_init(void);

struct gt_interface *gt_interface_get_by_index(int ifindex, u8 is_host);
struct gt_interface *gt_interface_find(const char *ifname);

void gt_interface_flush_addresses(struct gt_interface *ifp);
void gt_interface_flush_routes(struct gt_interface *ifp);

int gt_interface_add(const char *ifname, u8 dev_io, struct gt_interface **ifpp);
void gt_interface_del(struct gt_interface *ifp);

void gt_interface_set_flags(struct gt_interface *ifp, u32 flags);

int gt_interface_tx_begin(struct gt_interface *ifp, struct dev_pkt *pkt,
			  int flags);
void gt_interface_tx_commit(struct gt_interface *ifp, struct dev_pkt *pkt);
// Sends pkt, as received, out a queue of this worker: see dev_tx_move().
// -ENODEV if it has none
int gt_interface_tx_move(struct gt_interface *ifp, struct dev_pkt *pkt);

void gt_interface_notify_add(struct gt_interface_notify *ifn);
void gt_interface_notify_del(struct gt_interface_notify *ifn);

void gt_worker_detach_ifqueues(u32 worker_index);

typedef void (*gt_ifqueue_sched_f)(struct gt_interface *ifp,
				   struct gt_worker **pidlest,
				   struct gt_worker **pbusiest);

void gt_arm_ifqueue_sched(void);

void gt_ifqueue_sched_fair(struct gt_interface *ifp, struct gt_worker **pidlest,
			   struct gt_worker **pbusiest);

void gt_set_ifqueue_sched(gt_ifqueue_sched_f fn);

#endif // GBTCP_INTERFACE_H
