// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/vector.h>
#include <gbtcp/common/api.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/worker.h>

#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_kernel_main, route_logger), \
			 ##__VA_ARGS__)
#define gt_info(...) \
	gt_logger_info(gt_get_logger(gt_kernel_main, route_logger), \
		       ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_kernel_main, route_logger), \
		      ##__VA_ARGS__)

#include <gbtcp/kernel/ip.pb-c.h>

static int route_src_compar(const void *a, const void *b, void *);

static int route_set_srcs(struct route_entry_long *);

static void
route_foreach_set_srcs(struct gt_interface *ifp)
{
	struct route_entry_long *route;

	GT_DLIST_FOREACH(route, &ifp->if_routes, rtl_list) {
		route_set_srcs(route);
	}
}

// Workers read address arrays without locks: free the old one after a grace
// period.
static void
route_if_addrs_replace(struct route_if_addrs **paddrs,
		       struct route_if_addrs *addrs)
{
	struct route_if_addrs *old;

	old = *paddrs;
	gt_rcu_assign_pointer(*paddrs, addrs);
	if (old != NULL) {
		gt_free_rcu(&old->rias_rcu);
	}
}

static struct route_if_addrs *
route_if_addrs_alloc(int n)
{
	struct route_if_addrs *addrs;

	addrs = gt_kmalloc(sizeof(*addrs) + n * sizeof(addrs->rias_addrs[0]),
			   0);
	if (addrs != NULL) {
		addrs->rias_n = n;
	}
	return addrs;
}

int
route_if_addrs_count(const struct route_if_addrs *addrs)
{
	return addrs == NULL ? 0 : addrs->rias_n;
}

static struct gt_dlist *
route_addr_bucket(u8 af, const struct gt_ip_addr *addr)
{
	u32 h;

	if (af == AF_INET) {
		h = addr->ip4.as_u32;
	} else {
		h = addr->ip6.as_u32[0] ^ addr->ip6.as_u32[1] ^
		    addr->ip6.as_u32[2] ^ addr->ip6.as_u32[3];
	}
	h ^= (h >> 16);
	h ^= (h >> 8);
	return gt_kernel_main->route_addr_hash +
	       (h & (GT_ROUTE_ADDR_HASH_SIZE - 1));
}

int
route_ifaddr_add(struct route_if_addr **ifap, struct gt_interface *ifp,
		 const struct gt_ip_addr *addr)
{
	int i, n, rc;
	struct route_if_addr *ifa, *tmp;
	struct route_if_addrs *old, *addrs;

	old = ifp->if_addrs;
	n = route_if_addrs_count(old);
	for (i = 0; i < n; ++i) {
		tmp = old->rias_addrs[i];
		if (gt_ip_addr_equal(AF_INET, addr, &tmp->ria_addr)) {
			rc = -EEXIST;
			goto err;
		}
	}
	addrs = route_if_addrs_alloc(n + 1);
	if (addrs == NULL) {
		rc = -ENOMEM;
		goto err;
	}
	ifa = route_ifaddr_get(AF_INET, addr);
	if (ifa == NULL) {
		ifa = gt_kmalloc(sizeof(*ifa), 0);
		if (ifa == NULL) {
			gt_kfree_internal(addrs);
			rc = -ENOMEM;
			goto err;
		}
		ifa->ria_addr = *addr;
		ifa->ria_ref_cnt = 0;
		ifa->ria_ephemeral_next = rand32() % NEPHEMERAL_PORTS;
		gt_dlist_insert_tail_rcu(&gt_kernel_main->route_addr_head,
					 &ifa->ria_list);
		gt_dlist_insert_tail_rcu(route_addr_bucket(AF_INET, addr),
					 &ifa->ria_hash_list);
	}
	ifa->ria_ref_cnt++;
	if (n) {
		memcpy(addrs->rias_addrs, old->rias_addrs, n * sizeof(ifa));
	}
	addrs->rias_addrs[n] = ifa;
	route_if_addrs_replace(&ifp->if_addrs, addrs);
	route_foreach_set_srcs(ifp);
	if (ifap != NULL) {
		*ifap = ifa;
	}
	gt_info("Address '%s' added", gt_logf_ipaddr(AF_INET, addr));
	return 0;
err:
	gt_err("Failed to add address '%s' (%s)", gt_logf_ipaddr(AF_INET, addr),
	       strerror(-rc));
	return rc;
}

int
route_ifaddr_del(struct gt_interface *ifp, const struct gt_ip_addr *addr)
{
	int i, n;
	struct route_if_addr *ifa;
	struct route_if_addrs *old, *addrs;

	ifa = route_ifaddr_get(AF_INET, addr);
	old = ifp->if_addrs;
	n = route_if_addrs_count(old);
	for (i = 0; i < n; ++i) {
		if (old->rias_addrs[i] == ifa) {
			break;
		}
	}
	if (ifa == NULL || i == n) {
		gt_err("Failed to delete address '%s' (Address not found)",
		       gt_logf_ipaddr(AF_INET, addr));
		return -ENOENT;
	}
	if (n == 1) {
		addrs = NULL;
	} else {
		addrs = route_if_addrs_alloc(n - 1);
		if (addrs == NULL) {
			gt_err("Failed to delete address '%s' (%s)",
			       gt_logf_ipaddr(AF_INET, addr), strerror(ENOMEM));
			return -ENOMEM;
		}
		memcpy(addrs->rias_addrs, old->rias_addrs, i * sizeof(ifa));
		memcpy(addrs->rias_addrs + i, old->rias_addrs + i + 1,
		       (n - 1 - i) * sizeof(ifa));
	}
	route_if_addrs_replace(&ifp->if_addrs, addrs);
	route_foreach_set_srcs(ifp);
	ifa->ria_ref_cnt--;
	if (ifa->ria_ref_cnt == 0) {
		// Workers may still be using it: route_get() hands it out
		gt_dlist_remove_rcu(&ifa->ria_list);
		gt_dlist_remove_rcu(&ifa->ria_hash_list);
		gt_free_rcu(&ifa->ria_rcu);
	}
	gt_notice("Address '%s' deleted", gt_logf_ipaddr(AF_INET, addr));
	return 0;
}

static int
route_src_compar(const void *a, const void *b, void *arg)
{
	uint32_t ax, bx, *next_hop;
	struct route_if_addr *ifa_a, *ifa_b;

	next_hop = arg;
	ifa_a = *((struct route_if_addr **)a);
	ifa_b = *((struct route_if_addr **)b);
	ax = (*next_hop - ntoh32(ifa_b->ria_addr.ip4.as_u32));
	bx = (*next_hop - ntoh32(ifa_a->ria_addr.ip4.as_u32));
	return ax - bx;
}

// On ENOMEM the route is left with no sources rather than with stale ones,
// which may point to a deleted address.
static int
route_set_srcs(struct route_entry_long *route)
{
	int n;
	uint32_t next_hop;
	struct route_if_addrs *addrs, *srcs;

	addrs = route->rtl_ifp->if_addrs;
	n = route_if_addrs_count(addrs);
	srcs = NULL;
	if (n) {
		srcs = route_if_addrs_alloc(n);
		if (srcs != NULL) {
			memcpy(srcs->rias_addrs, addrs->rias_addrs,
			       n * sizeof(srcs->rias_addrs[0]));
			if (route->rtl_via.ip4.as_u32) {
				next_hop = ntoh32(route->rtl_via.ip4.as_u32);
			} else {
				next_hop = route->rtl_rule.lpr_key;
			}
			gt_qsort_r(srcs->rias_addrs, n,
				   sizeof(srcs->rias_addrs[0]),
				   route_src_compar, &next_hop);
		}
	}
	route_if_addrs_replace(&route->rtl_srcs, srcs);
	return n && srcs == NULL ? -ENOMEM : 0;
}

static void
route_free(struct route_entry_long *route)
{
	if (route->rtl_srcs != NULL) {
		gt_kfree_internal(route->rtl_srcs);
	}
	gt_kfree_internal(route);
}

int
route_add(struct route_entry *a)
{
	int rc;
	uint32_t key;
	struct lptree_rule *rule;
	struct route_entry_long *route;

	assert(a->rt_af == AF_INET);
	assert(a->rt_ifp != NULL);

	key = ntoh32(a->rt_dst.ip4.as_u32);
	if (a->rt_pfx > 32) {
		return -EINVAL;
	}
	if (a->rt_pfx == 0) {
		route = gt_kernel_main->route_default;
	} else {
		route = NULL;
	}
	if (route != NULL) {
		return -EEXIST;
	}
	route = gt_kmalloc(sizeof(struct route_entry_long), GT_MF_ZERO);
	if (route == NULL) {
		return -ENOMEM;
	}
	rule = (struct lptree_rule *)route;
	rule->lpr_type = LPTREE_RULE;
	rule->lpr_key = key;
	rule->lpr_depth = a->rt_pfx;
	route->rtl_af = a->rt_af;
	route->rtl_ifp = a->rt_ifp;
	route->rtl_via = a->rt_via;
	route_set_srcs(route);
	// Workers look routes up without locks: publish only a complete one
	if (a->rt_pfx == 0) {
		gt_rcu_assign_pointer(gt_kernel_main->route_default, route);
	} else {
		rc = lptree_add(&gt_kernel_main->route_lptree, rule, key,
				a->rt_pfx);
		if (rc) {
			route_free(route);
			return rc;
		}
	}
	GT_DLIST_INSERT_HEAD(&route->rtl_ifp->if_routes, route, rtl_list);
	return 0;
}

_Static_assert(offsetof(struct route_entry_long, rtl_rule.lpr_list) == 0,
	       "gt_free_rcu() needs the list at the start of the route");

void
route_del(struct route_entry_long *route)
{
	int pfx;
	struct gt_ip_addr dst;
	struct lptree_rule *rule;

	rule = &route->rtl_rule;
	dst.ip4.as_u32 = hton32(rule->lpr_key);
	pfx = rule->lpr_depth;
	GT_DLIST_REMOVE(route, rtl_list);
	// Unpublish first, free after a grace period: workers may still be
	// using the route.
	if (route == gt_kernel_main->route_default) {
		gt_rcu_assign_pointer(gt_kernel_main->route_default, NULL);
	} else {
		lptree_del(&gt_kernel_main->route_lptree, rule);
	}
	if (route->rtl_srcs != NULL) {
		gt_free_rcu(&route->rtl_srcs->rias_rcu);
	}
	gt_free_rcu(&rule->lpr_list);
	gt_notice("Route to '%s/%d' deteled", gt_logf_ipaddr(AF_INET, &dst),
		  pfx);
}

int
gt_route_del(const struct gt_ip_addr *dst, int pfx)
{
	int rc;
	struct lptree_rule *rule;
	struct route_entry_long *route;

	if (pfx > 32) {
		rc = -EINVAL;
		goto err;
	}
	if (pfx == 0) {
		route = gt_kernel_main->route_default;
	} else {
		rule = lptree_get(&gt_kernel_main->route_lptree,
				  ntoh32(dst->ip4.as_u32), pfx);
		route = (struct route_entry_long *)rule;
	}
	if (route == NULL) {
		rc = -ESRCH;
		goto err;
	}
	route_del(route);
	return 0;
err:
	gt_err("Failed to delete route to %s/%d (%s)",
	       gt_logf_ipaddr(AF_INET, dst), pfx, strerror(-rc));
	return rc;
}

static Gt__Ip4Address *
gt_api_ip4_address_create(struct gt_api_conn *cp, be32_t a)
{
	Gt__Ip4Address *res;

	res = gt_pbc_alloc(cp, sizeof(*res));
	if (res == NULL) {
		return NULL;
	}
	gt__ip4_address__init(res);
	res->ip4_u32 = a;
	return res;
}

static int
gt_ip_route_details_set(struct gt_api_conn *cp, Gt__IpRouteDetails *rp,
			struct route_entry_long *route)
{
	rp->dev = gt_pbc_strdup(cp, route->rtl_ifp->if_name);
	if (rp->dev == NULL) {
		return -ENOMEM;
	}

	// The prefix lives in the lptree rule the route is allocated as, in
	// host order, because that is what the lookup keys on.
	rp->dst =
		gt_api_ip4_address_create(cp, hton32(route->rtl_rule.lpr_key));
	if (rp->dst == NULL) {
		return -ENOMEM;
	}
	rp->pfx = route->rtl_rule.lpr_depth;

	rp->via = gt_api_ip4_address_create(cp, route->rtl_via.ip4.as_u32);
	if (rp->via == NULL) {
		return -ENOMEM;
	}

	return 0;
}

// Every route hangs off the interface it goes out of, the default route
// included -- that one is not in the lptree (gt_kernel_main->route_default
// holds it), so walking the interfaces is the only listing that misses
// nothing.
static int
gt_ip_route_dump_api_handler(struct gt_api_conn *cp, Gt__IpRouteDump *rq)
{
	int rc;
	struct gt_interface *ifp;
	struct route_entry_long *route;
	Gt__IpRouteDetails *rp;

	GT_INTERFACE_FOREACH(ifp) {
		GT_DLIST_FOREACH(route, &ifp->if_routes, rtl_list) {
			rp = gt_api_alloc_details(cp, rp, ip_route);
			if (rp == NULL) {
				return -ENOMEM;
			}

			rc = gt_ip_route_details_set(cp, rp, route);
			if (rc) {
				gt_api_free_details(cp, rp, ip_route);
				return rc;
			}

			gt_api_send_details(cp, rp, ip_route);
		}
	}

	return 0;
}

GT_API_SERVER_DEFINE_HANDLER(ip_route_dump, gt_ip_route_dump_api_handler);

static int
gt_ip_route_show_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	char *s;
	be32_t dst4;
	char dst[INET_ADDRSTRLEN], via[INET_ADDRSTRLEN];
	struct gt_interface *ifp;
	struct route_entry_long *route;

	s = NULL;
	GT_INTERFACE_FOREACH(ifp) {
		GT_DLIST_FOREACH(route, &ifp->if_routes, rtl_list) {
			dst4 = hton32(route->rtl_rule.lpr_key);
			inet_ntop(AF_INET, &dst4, dst, sizeof(dst));
			gt_cli_str_printf(ctx, &s, "%s/%d dev %s", dst,
					  route->rtl_rule.lpr_depth,
					  ifp->if_name);
			if (route->rtl_via.ip4.as_u32 != 0) {
				inet_ntop(AF_INET, &route->rtl_via.ip4, via,
					  sizeof(via));
				gt_cli_str_printf(ctx, &s, " via %s", via);
			}
			gt_cli_str_printf(ctx, &s, "\n");
		}
	}

	gt_cli_output(ctx, s);

	return 0;
}

static int
gt_ip_addr_add(const char *ifname, const struct gt_ip_addr *addr)
{
	struct gt_interface *ifp;

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return -ENOENT;
	}

	return route_ifaddr_add(NULL, ifp, addr);
}

static int
gt_ip_address_add_api_handler(struct gt_api_conn *cp, Gt__IpAddressAdd *rq)
{
	int rc;
	struct gt_ip_addr addr;
	Gt__IpAddressAddReply *rp;

	if (rq->address == NULL) {
		return -EINVAL;
	}

	// ip4_u32 is in network order, as in IpRouteDetails
	memset(&addr, 0, sizeof(addr));
	addr.ip4.as_u32 = rq->address->ip4_u32;

	rc = gt_ip_addr_add(rq->dev, &addr);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, ip_address_add);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_address_add);
}

GT_API_SERVER_DEFINE_HANDLER(ip_address_add, gt_ip_address_add_api_handler);

static int
gt_ip_addr_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	const char *ifname;
	struct gt_ip_addr *addr;
	struct gt_cli_arg *arg;

	ifname = NULL;
	addr = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "address")) {
			addr = arg->arg_value;
		}
	}

	assert(ifname != NULL);
	assert(addr != NULL);

	return gt_ip_addr_add(ifname, addr);
}

static int
gt_ip_addr_flush_cli_handler(void *ctx, struct gt_dlist *arg_head,
			     void *udata)
{
	const char *ifname;
	struct gt_cli_arg *arg;
	struct gt_interface *ifp;

	ifname = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		}
	}

	assert(ifname != NULL);

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return 0;
	}

	gt_interface_flush_addresses(ifp);
	return 0;
}

static int
gt_ip_route_add(const char *ifname, const struct gt_ip_addr *dst, u8 pfx,
		const struct gt_ip_addr *via)
{
	struct route_entry rt;

	memset(&rt, 0, sizeof(rt));

	rt.rt_ifp = gt_interface_find(ifname);
	if (rt.rt_ifp == NULL) {
		return -ENOENT;
	}

	rt.rt_af = AF_INET;
	rt.rt_pfx = pfx;
	rt.rt_dst = *dst;
	if (via != NULL) {
		rt.rt_via = *via;
	}
	rt.rt_ifa = NULL;

	return route_add(&rt);
}

static int
gt_ip_route_add_api_handler(struct gt_api_conn *cp, Gt__IpRouteAdd *rq)
{
	int rc;
	struct gt_ip_addr dst, via;
	Gt__IpRouteAddReply *rp;

	if (rq->dst == NULL || rq->pfx > 32) {
		return -EINVAL;
	}

	// ip4_u32 is in network order, as in IpRouteDetails
	memset(&dst, 0, sizeof(dst));
	dst.ip4.as_u32 = rq->dst->ip4_u32;
	memset(&via, 0, sizeof(via));
	if (rq->via != NULL) {
		via.ip4.as_u32 = rq->via->ip4_u32;
	}

	rc = gt_ip_route_add(rq->dev, &dst, rq->pfx, &via);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, ip_route_add);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_route_add);
}

GT_API_SERVER_DEFINE_HANDLER(ip_route_add, gt_ip_route_add_api_handler);

static void
gt_ip_forwarding_set(u8 enable)
{
	GT_WRITE_ONCE(gt_kernel_main->ip_forwarding, enable);
	gt_notice("IP forwarding %s", enable ? "enabled" : "disabled");
}

static int
gt_ip_forwarding_set_api_handler(struct gt_api_conn *cp,
				 Gt__IpForwardingSet *rq)
{
	Gt__IpForwardingSetReply *rp;

	gt_ip_forwarding_set(rq->enable);

	rp = gt_api_alloc_reply(cp, rp, ip_forwarding_set);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_forwarding_set);
}

GT_API_SERVER_DEFINE_HANDLER(ip_forwarding_set,
			     gt_ip_forwarding_set_api_handler);

static int
gt_ip_forwarding_set_cli_handler(void *ctx, struct gt_dlist *arg_head,
				 void *udata)
{
	u8 enable, disable;
	struct gt_cli_arg *arg;

	enable = disable = 0;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "enable")) {
			enable = 1;
		} else if (!strcmp(arg->arg_name, "disable")) {
			disable = 1;
		}
	}

	if (enable == disable) {
		return -EINVAL;
	}

	gt_ip_forwarding_set(enable);
	return 0;
}

static int
gt_ip_route_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	const char *ifname;
	struct gt_ip_addr *via;
	struct gt_ip_prefix *prefix;
	struct gt_cli_arg *arg;

	ifname = NULL;
	prefix = NULL;
	via = NULL;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "prefix")) {
			prefix = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "via")) {
			via = arg->arg_value;
		}
	}

	assert(ifname != NULL);
	assert(prefix != NULL);

	return gt_ip_route_add(ifname, &prefix->addr, prefix->len, via);
}

static int
gt_ip_route_flush_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	const char *ifname;
	struct gt_cli_arg *arg;
	struct gt_interface *ifp;

	ifname = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		}
	}

	GT_ASSERT(ifname != NULL);

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return 0;
	}

	gt_interface_flush_routes(ifp);
	return 0;
}

int
gt_route_subsys_init(void)
{
	int i, rc;

	gt_klogger_init(&gt_kernel_main->route_logger, "route");
	gt_kernel_main->route_default = NULL;
	gt_dlist_init(&gt_kernel_main->interface_head);
	gt_dlist_init(&gt_kernel_main->route_addr_head);
	for (i = 0; i < GT_ARRAY_SIZE(gt_kernel_main->route_addr_hash); ++i) {
		gt_dlist_init(gt_kernel_main->route_addr_hash + i);
	}
	rc = lptree_init(&gt_kernel_main->route_lptree, gt_get_kern_allocator(),
			 gt_free_rcu);
	if (rc) {
		goto err;
	}

	gt_main_api_reg_req_handler(ip_route_dump);

	gt_main_api_reg_req_handler(ip_address_add);
	gt_main_cli_register_command("ip address add",
				     gt_ip_addr_add_cli_handler, NULL,
				     "<dev string> <address ip4-address>");

	gt_main_cli_register_command("ip address flush",
				     gt_ip_addr_flush_cli_handler, NULL,
				     "<dev string>");

	gt_main_api_reg_req_handler(ip_route_add);
	gt_main_cli_register_command(
		"ip route add", gt_ip_route_add_cli_handler, NULL,
		"<dev string> <prefix ip4-prefix> [via ip4-address]");

	gt_main_api_reg_req_handler(ip_forwarding_set);
	gt_main_cli_register_command("ip forwarding set",
				     gt_ip_forwarding_set_cli_handler, NULL,
				     "[enable] [disable]");

	gt_main_cli_register_command("ip route flush",
				     gt_ip_route_flush_cli_handler, NULL,
				     "<dev string>");

	gt_main_cli_register_command("ip route show",
				     gt_ip_route_show_cli_handler, NULL, "");

	gt_interface_subsys_init();

	return 0;
err:
	gt_route_subsys_deinit();
	return rc;
}

void
gt_route_subsys_deinit(void)
{
	lptree_deinit(&gt_kernel_main->route_lptree);
}

struct route_if_addr *
route_ifaddr_get(u8 af, const struct gt_ip_addr *addr)
{
	struct route_if_addr *ifa;

	GT_DLIST_FOREACH_RCU(ifa, route_addr_bucket(af, addr), ria_hash_list) {
		if (af == AF_INET ?
		    ifa->ria_addr.ip4.as_u32 == addr->ip4.as_u32 :
		    gt_ip_addr_equal(af, &ifa->ria_addr, addr)) {
			return ifa;
		}
	}
	return NULL;
}

struct route_if_addr *
route_ifaddr_get4(be32_t a4)
{
	struct gt_ip_addr a;
	struct route_if_addr *ifa;

	a.ip4.as_u32 = a4;
	ifa = route_ifaddr_get(AF_INET, &a);
	return ifa;
}

int
route_get(u8 af, struct gt_ip_addr *src, struct route_entry *g)
{
	int i;
	uint32_t key;
	struct lptree_rule *rule;
	struct route_entry_long *route;
	struct route_if_addrs *srcs;
	struct route_if_addr *ifa;

	assert(af == AF_INET);
	g->rt_af = AF_INET;
	if (gt_ip4_addr_is_loopback(&g->rt_dst.ip4)) {
		return -ENETUNREACH;
	}
	key = ntoh32(g->rt_dst.ip4.as_u32);
	rule = lptree_search(&gt_kernel_main->route_lptree, key);
	route = (struct route_entry_long *)rule;
	if (route == NULL) {
		route = gt_rcu_dereference(gt_kernel_main->route_default);
		if (route == NULL) {
			return -ENETUNREACH;
		}
	}
	srcs = gt_rcu_dereference(route->rtl_srcs);
	if (route_if_addrs_count(srcs) == 0) {
		return -EADDRNOTAVAIL;
	}
	g->rt_via = route->rtl_via;
	g->rt_ifp = route->rtl_ifp;
	g->rt_ifa = NULL;
	// The preferred source if the route has it: found by hash, then its
	// pointer among the route's, not each address compared
	if (src != NULL && !gt_ip_addr_is_zero(af, src)) {
		ifa = route_ifaddr_get(af, src);
		for (i = 0; ifa != NULL && i < srcs->rias_n; ++i) {
			if (srcs->rias_addrs[i] == ifa) {
				g->rt_ifa = ifa;
				return 0;
			}
		}
	}
	if (g->rt_ifa == NULL) {
		g->rt_ifa = srcs->rias_addrs[0];
	}
	return 0;
}

int
route_get4(be32_t pref_src_ip4, struct route_entry *route)
{
	int rc;
	struct gt_ip_addr src;

	src.ip4.as_u32 = pref_src_ip4;
	rc = route_get(AF_INET, &src, route);
	return rc;
}
