// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/api.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/kernel/handoff.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/kernel/gbtcp.pb-c.h>
#include <gbtcp/kernel/ip.pb-c.h>

#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_kernel_main, infra_logger), \
			 ##__VA_ARGS__)
#define gt_warning(...) \
	gt_logger_warning(gt_get_logger(gt_kernel_main, infra_logger), \
			  ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_kernel_main, infra_logger), \
		      ##__VA_ARGS__)

#define gt_interface_is_up(ifp) GT_FLAG_ISSET(ifp->if_flags, IFF_UP)

static struct gt_deferred_entry gt_ifqueue_sched_entry;

static void gt_interface_ref(struct gt_interface *ifp);
static void gt_interface_unref(struct gt_interface *ifp);
static void gt_ifqueue_run_pending(struct gt_deferred_entry *de);
static void gt_run_ifqueue_sched(struct gt_deferred_entry *de);

static struct gt_ifqueue *
gt_ifqueue_get(struct gt_interface *ifp, int queue_index)
{
	assert(queue_index >= 0 && queue_index < GT_SW_INTERFACE_NR_QUEUES_MAX);
	return ifp->if_queues + queue_index;
}

static void
gt_ifqueue_set_pending(struct gt_ifqueue *q)
{
	gt_deferred_add(&gt_current_thread.trd_fd_context,
			&q->ifq_deferred_entry, gt_ifqueue_run_pending);
}

static void
gt_ifqueue_clear_pending(struct gt_ifqueue *q)
{
	gt_deferred_cancel(&q->ifq_deferred_entry);
}

static void
gt_ifqueue_set_owner(struct gt_ifqueue *ifq, u32 worker_index)
{
	if (ifq->ifq_owner == worker_index) {
		return;
	}

	GT_ASSERT(ifq->ifq_owner == ~0U || worker_index == ~0U);

	GT_WRITE_ONCE(ifq->ifq_owner, worker_index);
	if (worker_index == ~0U) {
		gt_interface_unref(ifq->ifq_interface);
	} else {
		gt_interface_ref(ifq->ifq_interface);
	}
}

static void
gt_ifqueue_set_target(struct gt_ifqueue *q, u32 worker_index)
{
	if (q->ifq_target != worker_index) {
		if (worker_index != ~0U) {
			gt_notice(
				"Bind interface `%s` queue `%d` to worker `%u`",
				q->ifq_interface->if_name, q->ifq_index,
				worker_index);
		}

		GT_WRITE_ONCE(q->ifq_target, worker_index);

		gt_arm_ifqueue_sched();
	}

	if (q->ifq_owner != q->ifq_target) {
		gt_ifqueue_set_pending(q);
	}
}

static u32
gt_ifqueue_pick_target(struct gt_interface *ifp)
{
	struct gt_worker *wrk;

	if (gt_kernel_main->ifqueue_sched == NULL) {
		wrk = gt_get_worker(0);
	} else {
		(*gt_kernel_main->ifqueue_sched)(ifp, &wrk, NULL);
	}

	return wrk->wrk_index;
}

// Moves the queue to its target now, not in the deferred pass. A worker that
// refuses the queue hands it to worker 0, which makes it pending again
static void
gt_ifqueue_bind(struct gt_ifqueue *q)
{
	while (gt_deferred_is_pending(&q->ifq_deferred_entry)) {
		gt_ifqueue_clear_pending(q);
		gt_ifqueue_run_pending(&q->ifq_deferred_entry);
	}
}

// Done once it returns: the caller may send through the queue next
static int
gt_ifqueue_pin(struct gt_interface *ifp, u32 queue_index, u32 worker_index)
{
	struct gt_ifqueue *q;
	struct gt_worker *wrk;

	if (gt_kernel_main->ifqueue_sched != NULL) {
		return -EBUSY;
	}
	if (worker_index >= GT_NR_WORKERS_MAX) {
		return -EINVAL;
	}
	wrk = gt_super->workers + worker_index;
	if (!wrk->wrk_inited) {
		return -ESRCH;
	}
	if (queue_index >= ifp->if_nr_queues) {
		return -EINVAL;
	}
	if (!gt_interface_is_up(ifp)) {
		return -ENETDOWN;
	}

	q = ifp->if_queues + queue_index;
	gt_ifqueue_set_target(q, worker_index);
	gt_ifqueue_bind(q);
	if (q->ifq_owner != worker_index) {
		return -EIO;
	}
	return 0;
}

static int
gt_ifqueue_exec_phase(struct gt_worker *wrk, struct gt_ifqueue *ifq, u8 attach)
{
	int rc;
	struct gt_api_conn *cp;
	Gt__WorkerQueueOwner *rq;
	Gt__WorkerQueueOwnerReply *rp;

	GT_ASSERT(!gt_deferred_is_pending(&ifq->ifq_deferred_entry));

	if (wrk->wrk_index == 0) {
		if (attach) {
			rc = gt_worker_attach_queue(ifq);
			return rc;
		} else {
			gt_worker_detach_queue(ifq);
			return 0;
		}
	}

	GT_ASSERT(wrk->wrk_inited);
	cp = gt_main_thread.workers[wrk->wrk_index].mwrk_conn;
	GT_ASSERT(!gt_api_conn_is_busy(cp));

	rq = gt_api_alloc_request(cp, rq, worker_queue_owner);
	GT_ASSERT(rq != NULL);
	rq->ifindex = ifq->ifq_interface->if_index;
	rq->host = ifq->ifq_interface->if_is_host;
	rq->queue_index = ifq->ifq_index;
	rq->own = attach;

	rc = gt_kapi_exec_request(cp, rp, rq, worker_queue_owner,
				  GT_API_EXEC_TIMEOUT);

	if (rc == 0) {
		gt_api_free_reply(cp, rp, worker_queue_owner);
	}

	return rc;
}

static int
gt_ifqueue_transition(struct gt_ifqueue *ifq)
{
	int rc;
	u32 owner;
	u8 attach;
	struct gt_api_conn *cp;
	struct gt_worker *wrk;

	if (ifq->ifq_owner != ~0U) {
		// Phase 1: detach the queue from owner.
		wrk = gt_get_worker(ifq->ifq_owner);
		attach = 0;
	} else {
		// Phase 2: attach the queue to the target.
		wrk = gt_get_worker(ifq->ifq_target);
		attach = 1;
	}

	rc = gt_ifqueue_exec_phase(wrk, ifq, attach);
	if (rc == 0) {
		owner = attach ? wrk->wrk_index : ~0U;
		gt_ifqueue_set_owner(ifq, owner);
		return 0;
	}

	if (attach) {
		gt_warning("Failed to bind `%s` queue %d to worker %u (%s)",
			   ifq->ifq_interface->if_name, ifq->ifq_index,
			   wrk->wrk_index, strerror(-rc));
	} else {
		gt_warning(
			"Failed to release `%s` queue %d from worker %u (%s)",
			ifq->ifq_interface->if_name, ifq->ifq_index,
			wrk->wrk_index, strerror(-rc));
	}

	if (wrk->wrk_index == 0) {
		return rc;
	}

	cp = gt_main_thread.workers[wrk->wrk_index].mwrk_conn;
	if (cp == NULL || !gt_api_conn_is_opened(cp)) {
		gt_worker_destroy(wrk);
		return rc;
	}

	// The worker replied, so its process lives on with the queues it has:
	// destroying it here would tear its devices from under it
	if (attach) {
		gt_bitset_set(ifq->ifq_interface->if_refused_workers,
			      wrk->wrk_index);
		gt_ifqueue_set_target(ifq, 0);
	} else {
		gt_ifqueue_set_target(ifq, ifq->ifq_owner);
	}

	return rc;
}

static void
gt_interface_ref(struct gt_interface *ifp)
{
	ifp->if_ref_count++;
}

static void
gt_interface_unref(struct gt_interface *ifp)
{
	assert(ifp->if_ref_count > 0);

	ifp->if_ref_count--;
	if (ifp->if_ref_count == 0) {
		assert(ifp->if_dying);
		gt_interface_del(ifp);
	}
}

static void
gt_interface_init_queues(struct gt_interface *ifp)
{
	u32 i;
	struct gt_ifqueue *q;

	for (i = 0; i < GT_SW_INTERFACE_NR_QUEUES_MAX; ++i) {
		q = ifp->if_queues + i;
		gt_deferred_init(&q->ifq_deferred_entry);
		q->ifq_interface = ifp;
		q->ifq_index = i;
		q->ifq_owner = ~0U;
		GT_WRITE_ONCE(q->ifq_target, ~0U);
	}
}

static void
gt_interface_ifqueue_sched(struct gt_interface *ifp)
{
	int i;
	struct gt_worker *idlest, *busiest;
	struct gt_ifqueue *q;

	if (!gt_interface_is_up(ifp)) {
		return;
	}

	(*gt_kernel_main->ifqueue_sched)(ifp, &idlest, &busiest);

	if (busiest == NULL || idlest->wrk_index == 0 || idlest == busiest) {
		return;
	}

	for (i = 0; i < ifp->if_nr_queues; ++i) {
		q = ifp->if_queues + i;
		if (q->ifq_target == busiest->wrk_index) {
			gt_ifqueue_set_target(q, idlest->wrk_index);
			return;
		}
	}
}

// Workers may still be using the pair they read: gt_interface_del() frees an
// interface after a grace period
static void
gt_interface_unpair(struct gt_interface *ifp)
{
	struct gt_interface *pair;

	pair = ifp->if_pair;
	if (pair != NULL) {
		GT_WRITE_ONCE(pair->if_pair, NULL);
		GT_WRITE_ONCE(ifp->if_pair, NULL);
	}
}

static int
gt_ip_link_details_set(struct gt_api_conn *cp, Gt__IpLinkDetails *rp,
		       struct gt_interface *ifp)
{
	int i;
	struct gt_interface_stats *stats;

	rp->dev = gt_pbc_strdup(cp, ifp->if_name);
	if (rp->dev == NULL) {
		return -ENOMEM;
	}

	rp->ifindex = ifp->if_index;
	rp->host = ifp->if_is_host;
	rp->flags = ifp->if_flags;
	rp->nr_queues = ifp->if_nr_queues;

	rp->hwaddr = gt_api_eth_addr_create(cp, &ifp->if_hwaddr);
	if (rp->hwaddr == NULL) {
		return -ENOMEM;
	}

	rp->rx_pkts = 0;
	rp->rx_drop = 0;
	rp->rx_bytes = 0;
	rp->tx_pkts = 0;
	rp->tx_drop = 0;
	rp->tx_bytes = 0;
	for (i = 0; i < GT_ARRAY_SIZE(ifp->if_stats); ++i) {
		stats = ifp->if_stats + i;
		rp->rx_pkts += stats->ifs_rx_pkts;
		rp->rx_drop += stats->ifs_rx_drop;
		rp->rx_bytes += stats->ifs_rx_bytes;
		rp->tx_pkts += stats->ifs_tx_pkts;
		rp->tx_drop += stats->ifs_tx_drop;
		rp->tx_bytes += stats->ifs_tx_bytes;
	}

	return 0;
}

static int
gt_ip_link_dump_api_handler(struct gt_api_conn *cp, Gt__IpLinkDump *rq)
{
	int rc;
	struct gt_interface *ifp;
	Gt__IpLinkDetails *rp;

	GT_INTERFACE_FOREACH(ifp) {
		rp = gt_api_alloc_details(cp, rp, ip_link);
		if (rp == NULL) {
			return -ENOMEM;
		}

		rc = gt_ip_link_details_set(cp, rp, ifp);
		if (rc) {
			gt_api_free_details(cp, rp, ip_link);
			return rc;
		}

		gt_api_send_details(cp, rp, ip_link);
	}

	return 0;
}

GT_API_SERVER_DEFINE_HANDLER(ip_link_dump, gt_ip_link_dump_api_handler);

// Opens the queues now: until then, what comes to the interface goes to the
// Linux stack, so `ip link add` is done only after that
static void
gt_interface_bind_queues(struct gt_interface *ifp)
{
	int i;

	for (i = 0; i < ifp->if_nr_queues; ++i) {
		gt_ifqueue_bind(ifp->if_queues + i);
	}
}

static int
gt_ip_link_add(const char *ifname, u8 dev_io)
{
	int rc;
	struct gt_interface *ifp;

	rc = gt_interface_add(ifname, dev_io, &ifp);
	if (rc < 0 && rc != -EEXIST) {
		return rc;
	}

	gt_interface_bind_queues(ifp);
	return 0;
}

static int
gt_ip_link_add_api_handler(struct gt_api_conn *cp, Gt__IpLinkAdd *rq)
{
	int rc;
	Gt__IpLinkAddReply *rp;

	if (!gt_dev_io_is_supported(rq->io)) {
		return -EINVAL;
	}

	rc = gt_ip_link_add(rq->dev, rq->io);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, ip_link_add);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_link_add);
}

GT_API_SERVER_DEFINE_HANDLER(ip_link_add, gt_ip_link_add_api_handler);

static void
gt_interface_kill(struct gt_interface *ifp)
{
	struct gt_interface_notify *ifn;

	if (ifp->if_dying) {
		return;
	}
	ifp->if_dying = 1;

	// Nothing crosses the port any more, either way
	gt_interface_unpair(ifp);

	GT_DLIST_FOREACH(ifn, &gt_kernel_main->interface_notify_head,
			 ifn_list) {
		(*ifn->ifn_fn)(0, ifp);
	}

	gt_interface_set_flags(ifp, ifp->if_flags & ~IFF_UP);

	gt_interface_unref(ifp);
}

static int
gt_ip_link_del(const char *ifname)
{
	struct gt_interface *ifp;

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return 0;
	}

	// Linux's side of the port goes with it
	if (!ifp->if_is_host && ifp->if_pair != NULL) {
		gt_interface_kill(ifp->if_pair);
	}
	gt_interface_kill(ifp);

	return 0;
}

static int
gt_ip_link_del_api_handler(struct gt_api_conn *cp, Gt__IpLinkDel *rq)
{
	int rc;
	Gt__IpLinkDelReply *rp;

	rc = gt_ip_link_del(rq->dev);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, ip_link_del);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_link_del);
}

GT_API_SERVER_DEFINE_HANDLER(ip_link_del, gt_ip_link_del_api_handler);

static int
gt_ip_link_set_up(const char *ifname, u8 up)
{
	u32 flags;
	struct gt_interface *ifp;

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return -ENODEV;
	}

	flags = ifp->if_flags;
	if (up) {
		GT_FLAG_SET(flags, IFF_UP);
	} else {
		GT_FLAG_CLR(flags, IFF_UP);
	}
	gt_interface_set_flags(ifp, flags);
	return 0;
}

static int
gt_ip_link_set_pin(const char *ifname, u32 queue_index, u32 worker_index)
{
	struct gt_interface *ifp;

	ifp = gt_interface_find(ifname);
	if (ifp == NULL) {
		return -ENODEV;
	}
	return gt_ifqueue_pin(ifp, queue_index, worker_index);
}

static int
gt_ip_link_set_api_handler(struct gt_api_conn *cp, Gt__IpLinkSet *rq)
{
	int rc;
	Gt__IpLinkSetReply *rp;

	if (rq->pin) {
		rc = gt_ip_link_set_pin(rq->dev, rq->queue, rq->worker);
	} else {
		rc = gt_ip_link_set_up(rq->dev, rq->up);
	}
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, ip_link_set);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, ip_link_set);
}

GT_API_SERVER_DEFINE_HANDLER(ip_link_set, gt_ip_link_set_api_handler);

static int
gt_ip_link_del_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	const char *ifname;
	struct gt_cli_arg *arg;

	ifname = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		}
	}

	assert(ifname != NULL);

	return gt_ip_link_del(ifname);
}

static int
gt_ip_link_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	int rc;
	const char *ifname;
	enum gt_dev_io io;
	struct gt_cli_arg *arg;

	ifname = NULL;
	io = GT_DEFAULT_DEV_IO;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "io")) {
			rc = gt_dev_io_from_str(arg->arg_value);
			if (rc < 0) {
				return rc;
			}
			io = rc;
		}
	}

	assert(ifname != NULL);

	return gt_ip_link_add(ifname, io);
}

static int
gt_ip_link_set_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	u8 up, down, pin;
	u32 worker_index, queue_index;
	const char *ifname;
	struct gt_cli_arg *arg;

	ifname = NULL;
	up = down = pin = 0;
	worker_index = queue_index = ~0U;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "dev")) {
			ifname = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "up")) {
			up = 1;
		} else if (!strcmp(arg->arg_name, "down")) {
			down = 1;
		} else if (!strcmp(arg->arg_name, "pin")) {
			pin = 1;
		} else if (!strcmp(arg->arg_name, "worker")) {
			worker_index = *(u32 *)arg->arg_value;
		} else if (!strcmp(arg->arg_name, "queue")) {
			queue_index = *(u32 *)arg->arg_value;
		}
	}

	assert(ifname != NULL);

	if (pin) {
		if (up || down) {
			return -EINVAL;
		}
		if (queue_index == ~0U || worker_index == ~0U) {
			return -EINVAL;
		}
		return gt_ip_link_set_pin(ifname, queue_index, worker_index);
	}

	if (up == down) {
		return -EINVAL;
	}

	return gt_ip_link_set_up(ifname, up);
}

static int
gt_ip_link_show_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	char *s;
	struct gt_interface *ifp;

	s = NULL;

	GT_INTERFACE_FOREACH(ifp) {
		gt_cli_str_printf(ctx, &s, "%s\n", ifp->if_name);
	}

	gt_cli_output(ctx, s);

	return 0;
}

void
gt_interface_subsys_init(void)
{
	gt_main_api_reg_req_handler(ip_link_dump);

	gt_main_api_reg_req_handler(ip_link_add);
	gt_main_cli_register_command("ip link add", gt_ip_link_add_cli_handler,
				     NULL, "<dev string> [io string]");

	gt_main_api_reg_req_handler(ip_link_del);
	gt_main_cli_register_command("ip link del", gt_ip_link_del_cli_handler,
				     NULL, "<dev string>");

	gt_main_cli_register_command("ip link show",
				     gt_ip_link_show_cli_handler, NULL, "");

	gt_main_api_reg_req_handler(ip_link_set);
	gt_main_cli_register_command("ip link set", gt_ip_link_set_cli_handler,
				     NULL,
				     "<dev string> [up] [down] [pin]"
				     " [queue u32] [worker u32]");
}

// Workers call it too, so it walks the list as an RCU reader.
struct gt_interface *
gt_interface_get_by_index(int ifindex, u8 is_host)
{
	struct gt_interface *ifp;

	GT_INTERFACE_FOREACH_RCU(ifp) {
		if (ifp->if_index == ifindex && ifp->if_is_host == is_host) {
			return ifp;
		}
	}
	return NULL;
}

struct gt_interface *
gt_interface_find(const char *ifname)
{
	struct gt_interface *ifp;

	GT_INTERFACE_FOREACH(ifp) {
		if (!strcmp(ifp->if_name, ifname)) {
			return ifp;
		}
	}
	return NULL;
}

void
gt_interface_flush_addresses(struct gt_interface *ifp)
{
	while (route_if_addrs_count(ifp->if_addrs)) {
		if (route_ifaddr_del(ifp,
				     &ifp->if_addrs->rias_addrs[0]->ria_addr)) {
			break;
		}
	}
}

void
gt_interface_flush_routes(struct gt_interface *ifp)
{
	struct route_entry_long *route;

	while (!gt_dlist_is_empty(&ifp->if_routes)) {
		route = GT_DLIST_FIRST(&ifp->if_routes, struct route_entry_long,
				       rtl_list);
		route_del(route);
	}
}

// `eth0^` is the host interface of `eth0`: its phy, which must be there
// already, and is netmap's, as the host rings are
static int
gt_interface_get_phy(const char *ifname, struct gt_interface **phyp)
{
	int len;
	char phy_name[IFNAMSIZ];
	struct gt_interface *phy;

	*phyp = NULL;
	len = strlen(ifname);
	if (len < 2 || ifname[len - 1] != '^') {
		return 0;
	}
	if (len > sizeof(phy_name)) {
		return -ENAMETOOLONG;
	}
	memcpy(phy_name, ifname, len - 1);
	phy_name[len - 1] = '\0';

	phy = gt_interface_find(phy_name);
	if (phy == NULL || phy->if_dying) {
		return -ENODEV;
	}
	if (phy->if_dev_io != GT_DEV_IO_NETMAP) {
		return -ENOTSUP;
	}
	if (phy->if_pair != NULL) {
		return -EEXIST;
	}
	*phyp = phy;
	return 0;
}

int
gt_interface_add(const char *ifname, u8 dev_io, struct gt_interface **ifpp)
{
	int rc;
	u32 flags;
	struct gt_interface *ifp, *phy;
	struct gt_interface_notify *ifn;

	if (ifpp != NULL) {
		*ifpp = NULL;
	}
	ifp = gt_interface_find(ifname);
	if (ifp != NULL) {
		if (ifp->if_dying) {
			return -EBUSY;
		}
		if (ifpp != NULL) {
			*ifpp = ifp;
		}
		return -EEXIST;
	}
	rc = gt_interface_get_phy(ifname, &phy);
	if (rc < 0) {
		goto err;
	}
	ifp = gt_kmemalign(sizeof(*ifp), GT_L1_CACHE_BYTES, 0);
	if (ifp == NULL) {
		rc = -ENOMEM;
		goto err;
	}
	memset(ifp, 0, sizeof(*ifp));
	gt_dlist_init(&ifp->if_routes);

	ifp->if_ref_count = 1;

	gt_interface_init_queues(ifp);

	ifp->if_mtu = 1500;

	gt_strzcpy(ifp->if_name, ifname, sizeof(ifp->if_name));

	if (phy != NULL) {
		// The same Linux interface, seen from its stack: one queue opens
		// all of the host rings
		ifp->if_is_host = 1;
		ifp->if_hwaddr = phy->if_hwaddr;
		flags = phy->if_flags;
		ifp->if_index = phy->if_index;
		dev_io = phy->if_dev_io;
		ifp->if_nr_queues = 1;
	} else {
		flags = 0;
		gt_get_ifhwaddr(&ifp->if_hwaddr, &flags, ifp->if_name);

		rc = gt_sys_if_nametoindex(gt_infra_logger(), ifname);
		ifp->if_index = rc;
	}

	gt_dlist_insert_head_rcu(&gt_kernel_main->interface_head,
				 &ifp->if_list);

	ifp->if_dev_io = dev_io;

	if (phy == NULL) {
		rc = gt_get_ifchannels(ifname);
		if (rc < 0) {
			goto err;
		}
		ifp->if_nr_queues = rc;

		if (ifp->if_nr_queues > 1) {
			gt_read_rss_key(ifp->if_name, &ifp->if_rss);
		}
	} else {
		GT_WRITE_ONCE(ifp->if_pair, phy);
		GT_WRITE_ONCE(phy->if_pair, ifp);
	}
	gt_interface_set_flags(ifp, flags);

	GT_DLIST_FOREACH(ifn, &gt_kernel_main->interface_notify_head,
			 ifn_list) {
		(*ifn->ifn_fn)(1, ifp);
	}

	if (ifpp != NULL) {
		*ifpp = ifp;
	}
	gt_notice("Interface `%s` added", ifname);
	return 0;

err:
	gt_err("Failed to add interface `%s` (%s)", ifname, strerror(-rc));
	gt_interface_del(ifp);
	return rc;
}

void
gt_interface_del(struct gt_interface *ifp)
{
	u32 i;
	struct gt_ifqueue *q;

	if (ifp == NULL) {
		return;
	}

	gt_interface_unpair(ifp);

	// Workers may still be on the interface: gt_interface_get_by_index()
	// hands it out. Unlink it so they can walk on, and free it after a grace
	// period.
	gt_dlist_remove_rcu(&ifp->if_list);

	gt_interface_flush_routes(ifp);
	gt_interface_flush_addresses(ifp);

	for (i = 0; i < GT_SW_INTERFACE_NR_QUEUES_MAX; ++i) {
		q = ifp->if_queues + i;
		gt_ifqueue_clear_pending(q);
	}

	gt_free_rcu(&ifp->if_rcu);
}

void
gt_interface_set_flags(struct gt_interface *ifp, u32 flags)
{
	int i;
	u8 was_up, is_up;
	u32 target;

	was_up = gt_interface_is_up(ifp);
	ifp->if_flags = flags;
	is_up = gt_interface_is_up(ifp);

	if (is_up == was_up) {
		return;
	}

	// A dying interface must not take queues again.
	if (is_up && ifp->if_dying) {
		return;
	}

	for (i = 0; i < ifp->if_nr_queues; ++i) {
		if (is_up) {
			target = gt_ifqueue_pick_target(ifp);
		} else {
			target = ~0U;
		}
		gt_ifqueue_set_target(ifp->if_queues + i, target);
	}
}

int
gt_interface_tx_begin(struct gt_interface *ifp, struct dev_pkt *pkt, int flags)
{
	int i, rc;
	u32 worker_index;
	struct gt_ifqueue *q;

	worker_index = gt_get_worker_index();

	rc = -ENODEV;
	for (i = 0; i < ifp->if_nr_queues; ++i) {
		q = gt_ifqueue_get(ifp, i);

		// Ownership first.
		if (GT_READ_ONCE(q->ifq_owner) != worker_index) {
			continue;
		}

		if (dev_is_inited(&q->ifq_dev)) {
			rc = dev_tx_begin(&q->ifq_dev, pkt);
			if (rc == 0) {
				pkt->pkt_worker_index = worker_index;
				break;
			}
		}
	}

	if (rc == -ENODEV && (flags & TX_CAN_REDIRECT)) {
		rc = gt_handoff_tx_begin(ifp, pkt);
	}

	return rc;
}

void
gt_interface_tx_commit(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	u32 worker_index;
	struct gt_interface_stats *stats;

	worker_index = gt_get_worker_index();
	if (pkt->pkt_worker_index == worker_index) {
		stats = ifp->if_stats + worker_index;
		stats->ifs_tx_pkts++;
		stats->ifs_tx_bytes += pkt->pkt_len;
		dev_tx_commit(pkt);
	} else {
		gt_handoff_tx_commit(ifp, GT_HANDOFF_OUTPUT, pkt);
	}
}

int
gt_interface_tx_move(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	int i, rc;
	u32 worker_index;
	struct gt_ifqueue *q;
	struct gt_interface_stats *stats;

	worker_index = gt_get_worker_index();

	rc = -ENODEV;
	for (i = 0; i < ifp->if_nr_queues; ++i) {
		q = gt_ifqueue_get(ifp, i);
		if (GT_READ_ONCE(q->ifq_owner) != worker_index ||
		    !dev_is_inited(&q->ifq_dev)) {
			continue;
		}
		rc = dev_tx_move(&q->ifq_dev, pkt);
		if (rc == 0) {
			stats = ifp->if_stats + worker_index;
			stats->ifs_tx_pkts++;
			stats->ifs_tx_bytes += pkt->pkt_len;
			break;
		}
	}
	return rc;
}

void
gt_interface_notify_add(struct gt_interface_notify *ifn)
{
	GT_DLIST_INSERT_TAIL(&gt_kernel_main->interface_notify_head, ifn,
			     ifn_list);
}

void
gt_interface_notify_del(struct gt_interface_notify *ifn)
{
	GT_DLIST_REMOVE(ifn, ifn_list);
}

void
gt_worker_detach_ifqueues(u32 worker_index)
{
	int i;
	u32 target;
	struct gt_interface *ifp, *tmp;
	struct gt_ifqueue *q;

	GT_INTERFACE_FOREACH_SAFE(ifp, tmp)
	{
		gt_interface_ref(ifp);
		gt_bitset_clr(ifp->if_refused_workers, worker_index);

		for (i = 0; i < ifp->if_nr_queues; ++i) {
			q = gt_ifqueue_get(ifp, i);

			if (q->ifq_target == worker_index) {
				target = gt_ifqueue_pick_target(ifp);
			} else {
				target = q->ifq_target;
			}

			if (q->ifq_owner == worker_index ||
			    (q->ifq_owner == ~0U &&
			     q->ifq_target == worker_index)) {
				memset(&q->ifq_dev, 0, sizeof(q->ifq_dev));
			}

			// Died with the process, no reply is coming.
			if (q->ifq_owner == worker_index) {
				gt_ifqueue_set_owner(q, ~0U);
			}

			gt_ifqueue_set_target(q, target);
		}

		gt_interface_unref(ifp);
	}
}

static void
gt_ifqueue_run_pending(struct gt_deferred_entry *de)
{
	struct gt_interface *ifp;
	struct gt_ifqueue *q;

	q = container_of(de, struct gt_ifqueue, ifq_deferred_entry);
	ifp = q->ifq_interface;
	gt_interface_ref(ifp);

	while (q->ifq_owner != q->ifq_target) {
		if (gt_ifqueue_transition(q)) {
			break;
		}
	}

	gt_interface_unref(ifp);
}

// Moves at most one queue per interface; the move changes a target, which
// queues the next pass, until the scheduler has nothing left to move.
static void
gt_run_ifqueue_sched(struct gt_deferred_entry *de)
{
	struct gt_interface *ifp;

	if (gt_kernel_main->ifqueue_sched != NULL) {
		GT_INTERFACE_FOREACH(ifp) {
			gt_interface_ifqueue_sched(ifp);
		}
	}
}

void
gt_arm_ifqueue_sched(void)
{
	gt_deferred_add(&gt_current_thread.trd_fd_context,
			&gt_ifqueue_sched_entry, gt_run_ifqueue_sched);
}

void
gt_ifqueue_sched_fair(struct gt_interface *ifp, struct gt_worker **pidlest,
		      struct gt_worker **pbusiest)
{
	u8 refused;
	u32 idlest_weight, busiest_weight, weight, current_weight;
	struct gt_worker *wrk, *idlest, *busiest, *current;

	current = gt_get_worker(0);
	current_weight = gt_worker_get_nr_ifqueues(ifp, 0);

	idlest = busiest = NULL;
	idlest_weight = busiest_weight = 0;

	GT_WORKER_FOREACH(wrk) {
		// Use current only as the fallback.
		if (wrk != current && wrk->wrk_inited) {
			weight = gt_worker_get_nr_ifqueues(ifp, wrk->wrk_index);
			refused = gt_bitset_get(ifp->if_refused_workers,
						wrk->wrk_index);
			if (!refused &&
			    (idlest == NULL || idlest_weight > weight)) {
				idlest = wrk;
				idlest_weight = weight;
			}
			if (busiest == NULL || busiest_weight < weight) {
				busiest = wrk;
				busiest_weight = weight;
			}
		}
	}
	if (idlest == NULL) {
		idlest = current;
	}

	if (busiest == NULL || current_weight > 0) {
		busiest = current;
		busiest_weight = current_weight;
	} else if (busiest_weight <= idlest_weight + 1 &&
		   busiest->wrk_start_time >= idlest->wrk_start_time) {
		// Don't preempt.
		busiest = idlest;
		busiest_weight = idlest_weight;
	}

	if (pidlest != NULL) {
		*pidlest = idlest;
	}
	if (pbusiest != NULL) {
		*pbusiest = busiest_weight > 0 ? busiest : NULL;
	}
}

void
gt_set_ifqueue_sched(gt_ifqueue_sched_f fn)
{
	gt_kernel_main->ifqueue_sched = fn;
	gt_arm_ifqueue_sched();
}
