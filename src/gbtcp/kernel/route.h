// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_ROUTE_H
#define GBTCP_ROUTE_H

#include <gbtcp/common/ip_addr.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/lptree.h>
#include <gbtcp/kernel/arp.h>
#include <gbtcp/common/dev.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/kernel/subr.h>

#define EPHEMERAL_PORT_MIN 10000
#define EPHEMERAL_PORT_MAX 65535
#define NEPHEMERAL_PORTS (EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN + 1)

struct route_if_addr {
	// First field: the RCU-free queue node (gt_free_rcu). ria_list can't
	// double as one: workers may still be walking it when the address is
	// freed.
	struct gt_dlist ria_rcu;
	struct gt_dlist ria_list;
	// In gt_kernel_main->route_addr_hash: see route_ifaddr_get()
	struct gt_dlist ria_hash_list;
	struct gt_ip_addr ria_addr;
	int ria_ref_cnt;
	// Free-running; see route_ifaddr_next_port()
	u32 ria_ephemeral_next;
};

// The addresses of an interface, or the source addresses of a route, best
// first. Workers read it without locks, so it is never changed in place but
// replaced as a whole. NULL when empty.
struct route_if_addrs {
	// First field: the RCU-free queue node (gt_free_rcu).
	struct gt_dlist rias_rcu;
	int rias_n;
	struct route_if_addr *rias_addrs[];
};

struct route_entry_long {
	// First field: its lpr_list doubles as the RCU-free queue node
	// (gt_free_rcu) once the route is deleted.
	struct lptree_rule rtl_rule;
	struct gt_dlist rtl_list;
	u8 rtl_af;
	struct gt_interface *rtl_ifp;
	struct gt_ip_addr rtl_via;
	struct route_if_addrs *rtl_srcs;
};

struct route_entry {
	u8 rt_af;
	u_char rt_pfx;
	struct gt_ip_addr rt_dst;
	struct gt_ip_addr rt_via;
	struct gt_interface *rt_ifp;
	struct route_if_addr *rt_ifa;
};

int route_if_addrs_count(const struct route_if_addrs *);

int gt_route_subsys_init(void);
void gt_route_subsys_deinit(void);

//struct gt_interface *route_if_get_by_ifname(const char *, int, int);

struct route_if_addr *route_ifaddr_get(u8, const struct gt_ip_addr *);
struct route_if_addr *route_ifaddr_get4(be32_t);
int route_ifaddr_add(struct route_if_addr **ifap, struct gt_interface *ifp,
		     const struct gt_ip_addr *addr);
int route_ifaddr_del(struct gt_interface *, const struct gt_ip_addr *);

int route_get(u8 af, struct gt_ip_addr *, struct route_entry *);
int route_get4(be32_t, struct route_entry *);
int route_add(struct route_entry *a);
int gt_route_del(const struct gt_ip_addr *dst, int pfx);
void route_del(struct route_entry_long *route);

#ifdef __linux__
int netlink_link_del(const char *);
int netlink_link_get_flags(int);
int netlink_link_up(int, const char *, int);
#endif

#endif // GBTCP_ROUTE_H
