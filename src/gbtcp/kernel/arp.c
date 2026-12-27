// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/kernel/arp.h>
#include <gbtcp/kernel/handoff.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/arp.h>
#include <gbtcp/common/htable.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/worker.h>

#define gt_arp_logger() gt_get_logger(gt_kernel_main, arp_logger)

#define gt_notice(...) gt_logger_notice(gt_arp_logger(), ##__VA_ARGS__)
#define gt_info(...) gt_logger_info(gt_arp_logger(), ##__VA_ARGS__)
#define gt_err(...) gt_logger_err(gt_arp_logger(), ##__VA_ARGS__)

#define gt_arp_table() (&gt_kernel_main->arp_table)

#include <gbtcp/kernel/ip.pb-c.h>

// Only the main thread creates, changes and frees entries: from its own arena,
// which a worker's exit does not take, and with the timer on its own wheel.
// Workers only look them up, and hand it the rest: see arp_resolve() and
// gt_arp_input()
struct gt_karp_entry {
	// First field: the RCU-free queue node (gt_free_rcu). ae_list can't
	// double as one: gt_arp_lookup() may still be walking it when the entry
	// is freed.
	struct gt_dlist kae_rcu;
	struct gt_arp_entry kae_entry;
	struct gt_ktimer kae_timer;
	struct dev_pkt *kae_incomplete_q;
};

// The packet gt_arp_resolve() passes on to the ops
struct arp_tx {
	struct gt_interface *atx_ifp;
	struct dev_pkt *atx_pkt;
};

static struct gt_karp_entry *
arp_kentry(struct gt_arp_entry *e)
{
	return container_of(e, struct gt_karp_entry, kae_entry);
}

static struct gt_ip4_addr
route_get_next_hop4(struct route_entry *r)
{
	if (r->rt_via.ip4.as_u32) {
		return r->rt_via.ip4;
	} else {
		return r->rt_dst.ip4;
	}
}

static void
arp_send(struct gt_arp_entry *e, struct gt_interface *ifp, struct dev_pkt *pkt)
{
	struct eth_hdr *eh;

	eh = (struct eth_hdr *)pkt->pkt_data;
	eh->eh_type = ETH_TYPE_IP4_BE;
	eh->eh_saddr = ifp->if_hwaddr;
	eh->eh_daddr = gt_arp_entry_get_addr(e);
	gt_interface_tx_commit(ifp, pkt);
}

static struct gt_arp_entry *
arp_ops_alloc(void)
{
	struct gt_karp_entry *e;

	e = gt_kmalloc(sizeof(*e), GT_MF_ZERO);
	if (e == NULL) {
		return NULL;
	}
	gt_ktimer_init(&e->kae_timer);
	return &e->kae_entry;
}

static void
arp_ops_free(struct gt_arp_entry *ae)
{
	struct gt_karp_entry *e;

	e = arp_kentry(ae);
	gt_kfree_internal(e->kae_incomplete_q);
	e->kae_incomplete_q = NULL;
	gt_ktimer_cancel(&e->kae_timer);
	gt_free_rcu(&e->kae_rcu);
}

static void
arp_ops_queue(struct gt_arp_entry *ae, void *udata)
{
	struct dev_pkt *cp, *pkt;
	struct gt_karp_entry *e;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	e = arp_kentry(ae);
	pkt = ((struct arp_tx *)udata)->atx_pkt;
	if (e->kae_incomplete_q != NULL) {
		cp = e->kae_incomplete_q;
		e->kae_incomplete_q = NULL;
		arps->arps_dropped++;
	} else {
		cp = gt_kmalloc(DEV_PKT_SIZE_MAX, 0);
		if (cp == NULL) {
			arps->arps_dropped++;
			return;
		}
	}
	cp->pkt_len = pkt->pkt_len;
	cp->pkt_data = (uint8_t *)cp + sizeof(*cp);
	memcpy(cp->pkt_data, pkt->pkt_data, pkt->pkt_len);
	e->kae_incomplete_q = cp;
}

static void
arp_ops_flush(struct gt_arp_entry *ae)
{
	int rc;
	struct gt_ip4_addr next_hop;
	struct ip4_hdr *ih;
	struct route_entry route;
	struct dev_pkt pkt, *x;
	struct gt_karp_entry *e;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	e = arp_kentry(ae);
	x = e->kae_incomplete_q;
	e->kae_incomplete_q = NULL;
	if (x == NULL) {
		return;
	}
	ih = (struct ip4_hdr *)(((struct eth_hdr *)x->pkt_data) + 1);
	route.rt_dst.ip4.as_u32 = ih->ih_daddr;
	rc = route_get(AF_INET, NULL, &route);
	if (rc) {
		goto err;
	}
	next_hop = route_get_next_hop4(&route);
	if (ae->ae_next_hop.as_u32 != next_hop.as_u32) {
		goto err;
	}
	rc = gt_interface_tx_begin(route.rt_ifp, &pkt, TX_CAN_REDIRECT);
	if (rc) {
		gt_get_interface_stats(route.rt_ifp)->ifs_tx_drop++;
		goto err;
	} else {
		memcpy(pkt.pkt_data, x->pkt_data, x->pkt_len);
		pkt.pkt_len = x->pkt_len;
		arp_send(ae, route.rt_ifp, &pkt);
	}
	gt_kfree_internal(x);
	return;
err:
	gt_kfree_internal(x);
	arps->arps_dropped++;
}

static void
arp_ops_send(struct gt_arp_entry *ae, void *udata)
{
	struct arp_tx *tx;

	tx = udata;
	assert(arp_kentry(ae)->kae_incomplete_q == NULL);
	arp_send(ae, tx->atx_ifp, tx->atx_pkt);
}

static void
arp_ops_probe(struct gt_arp_entry *ae)
{
	int rc, len;
	struct route_entry route;
	struct dev_pkt pkt;
	struct gt_karp_entry *e;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	e = arp_kentry(ae);
	if (gt_ktimer_is_running(&e->kae_timer)) {
		return;
	}
	ae->ae_n_probes++;
	gt_ktimer_set_fn(&e->kae_timer, GT_ARP_RETRANS_TIMER,
			 gt_kernel_main->main_timer_fn);
	route.rt_dst.ip4 = ae->ae_next_hop;
	rc = route_get(AF_INET, NULL, &route);
	if (rc) {
		return;
	}
	rc = gt_interface_tx_begin(route.rt_ifp, &pkt, TX_CAN_REDIRECT);
	if (rc) {
		gt_get_interface_stats(route.rt_ifp)->ifs_tx_drop++;
		return;
	}
	len = gt_arp_fill_request((struct eth_hdr *)pkt.pkt_data,
				  &route.rt_ifp->if_hwaddr,
				  &route.rt_ifa->ria_addr.ip4,
				  &ae->ae_next_hop);
	pkt.pkt_len = len;
	gt_interface_tx_commit(route.rt_ifp, &pkt);
	arps->arps_txrequests++;
}

static const struct gt_arp_ops arp_ops = {
	.ao_alloc = arp_ops_alloc,
	.ao_free = arp_ops_free,
	.ao_queue = arp_ops_queue,
	.ao_flush = arp_ops_flush,
	.ao_send = arp_ops_send,
	.ao_probe = arp_ops_probe,
};

static int
gt_arp_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	int rc;
	struct gt_ip_addr *host;
	struct gt_eth_addr *hwaddr;
	struct gt_cli_arg *arg;

	host = NULL;
	hwaddr = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "host")) {
			host = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "hwaddr")) {
			hwaddr = arg->arg_value;
		}
	}

	assert(host != NULL);
	assert(hwaddr != NULL);

	rc = arp_add(&host->ip4, hwaddr);
	return rc;
}

static int
gt_arp_add_api_handler(struct gt_api_conn *cp, Gt__ArpAdd *rq)
{
	int rc;
	struct gt_ip4_addr host;
	struct gt_eth_addr hwaddr;
	Gt__ArpAddReply *rp;

	if (rq->host == NULL || rq->hwaddr == NULL ||
	    rq->hwaddr->eth_bytes.len != sizeof(hwaddr)) {
		return -EINVAL;
	}

	// ip4_u32 is in network order, as in IpRouteDetails
	host.as_u32 = rq->host->ip4_u32;
	memcpy(hwaddr.eth_u8, rq->hwaddr->eth_bytes.data, sizeof(hwaddr));

	rc = arp_add(&host, &hwaddr);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, arp_add);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, arp_add);
}

GT_API_SERVER_DEFINE_HANDLER(arp_add, gt_arp_add_api_handler);

int
gt_arp_init(void)
{
	int rc;

	gt_klogger_init(&gt_kernel_main->arp_logger, "arp");
	rc = gt_arp_table_init(gt_arp_table(), gt_get_kern_allocator(),
			       rand64());
	if (rc) {
		return rc;
	}

	gt_main_api_reg_req_handler(arp_add);
	gt_main_cli_register_command("arp add", gt_arp_add_cli_handler, NULL,
				     "<host ip4-address> <hwaddr eth-address>");

	return 0;
}

void
gt_arp_deinit(void)
{
	gt_arp_table_deinit(gt_arp_table());
}

int
service_init_arp(struct gt_worker *s)
{
	// ARP entries and incomplete-queue packets are allocated on demand from
	// the thread's arena (trd_arena); no per-service pools anymore.
	GT_UNUSED(s);
	return 0;
}

void
service_deinit_arp(struct gt_worker *s)
{
	GT_UNUSED(s);
}

void
gt_kernel_module_timer(struct gt_ktimer *timer)
{
	struct gt_karp_entry *e;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	arps->arps_timeouts++;
	e = container_of(timer, struct gt_karp_entry, kae_timer);
	gt_arp_timeout(gt_arp_logger(), gt_arp_table(), &arp_ops, &e->kae_entry,
		       gt_get_time());
}

void
arp_resolve(struct route_entry *r, struct dev_pkt *pkt)
{
	struct gt_ip4_addr next_hop;
	struct gt_arp_entry *e;
	struct arp_tx tx;

	next_hop = route_get_next_hop4(r);
	e = gt_arp_lookup(gt_arp_table(), &next_hop, gt_get_time());
	if (e != NULL) {
		arp_send(e, r->rt_ifp, pkt);
		return;
	}

	// See struct gt_karp_entry
	if (gt_get_worker_index() != 0) {
		gt_handoff_resolve(r->rt_ifp, pkt);
		return;
	}

	tx.atx_ifp = r->rt_ifp;
	tx.atx_pkt = pkt;
	gt_arp_resolve(gt_arp_logger(), gt_arp_table(), &arp_ops, &next_hop,
		       &tx, gt_get_time());
	// Unless it was sent, the slot goes back: copied to the queue, or dropped
	dev_tx_abort(pkt);
}

void
arp_resolve_handoff(void *data, int len)
{
	int rc;
	struct ip4_hdr *ih;
	struct route_entry route;
	struct dev_pkt pkt;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	// The worker's route may be gone by now: look again, as for the queue
	ih = (struct ip4_hdr *)(((struct eth_hdr *)data) + 1);
	route.rt_dst.ip4.as_u32 = ih->ih_daddr;
	rc = route_get(AF_INET, NULL, &route);
	if (rc) {
		arps->arps_dropped++;
		return;
	}
	rc = gt_interface_tx_begin(route.rt_ifp, &pkt, TX_CAN_REDIRECT);
	if (rc) {
		gt_get_interface_stats(route.rt_ifp)->ifs_tx_drop++;
		return;
	}
	memcpy(pkt.pkt_data, data, len);
	pkt.pkt_len = len;
	arp_resolve(&route, &pkt);
}

int
arp_add(const struct gt_ip4_addr *next_hop, struct gt_eth_addr *addr)
{
	return gt_arp_add(gt_arp_logger(), gt_arp_table(), &arp_ops, next_hop,
			  addr, gt_get_time());
}

int
arp_del(const struct gt_ip4_addr *next_hop)
{
	return gt_arp_del(gt_arp_logger(), gt_arp_table(), &arp_ops, next_hop,
			  gt_get_time());
}

void
arp_reply(struct gt_interface *ifp, struct arp_hdr *ah)
{
	int rc;
	struct dev_pkt pkt;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	// gt_interface_tx_begin()
	// GT_TX_FLAG_HANDOFF
	rc = gt_interface_tx_begin(ifp, &pkt, TX_CAN_REDIRECT);
	if (rc) {
		gt_get_interface_stats(ifp)->ifs_tx_drop++;
		arps->arps_txrepliesdropped++;
		return;
	}
	pkt.pkt_len = gt_arp_fill_reply((struct eth_hdr *)pkt.pkt_data,
					&ifp->if_hwaddr, ah);
	arps->arps_txreplies++;
	gt_interface_tx_commit(ifp, &pkt);
}

int
gt_arp_input(struct gt_interface *ifp, void *dat, int datlen)
{
	int i, n;
	struct gt_ip4_addr sip, tip;
	struct route_if_addr *ifa;
	struct route_if_addrs *addrs;
	struct arp_hdr *ah;
	struct gt_arp_advert adv;
	struct gt_worker *cur_wrk;
	struct arp_stat *arps;

	// See struct gt_karp_entry: the main thread gets the packet, worker 0
	if (gt_get_worker_index() != 0) {
		return 0;
	}

	cur_wrk = gt_get_current_worker();
	arps = &cur_wrk->wrk_arp_stat;

	arps->arps_received++;
	if (gt_arp_input_check(arps, dat, datlen)) {
		return IN_DROP;
	}
	ah = (struct arp_hdr *)dat;
	tip.as_u32 = ah->ah_data.aip_tip;
	sip.as_u32 = ah->ah_data.aip_sip;
	ifa = route_ifaddr_get4(tip.as_u32);
	if (ifa == NULL) {
		return IN_DROP;
	}
	addrs = gt_rcu_dereference(ifp->if_addrs);
	n = route_if_addrs_count(addrs);
	for (i = 0; i < n; ++i) {
		if (ifa == addrs->rias_addrs[i]) {
			break;
		}
	}
	if (i == n) {
		arps->arps_filtered++;
		return IN_DROP;
	}
	if (sip.as_u32 == 0) {
		// IP4 duplicate address detection
		return IN_DROP;
	}
	switch (ah->ah_op) {
	case ARP_OP_REQUEST_BE:
		arps->arps_rxrequests++;
		arp_reply(ifp, ah);
		break;
	case ARP_OP_REPLY_BE:
		arps->arps_rxreplies++;
		break;
	default:
		arps->arps_badop++;
		return IN_OK;
	}
	gt_arp_advert_init(&adv, ah);
	gt_arp_update(gt_arp_logger(), gt_arp_table(), &arp_ops, &adv,
		      gt_get_time());
	return IN_OK;
}
