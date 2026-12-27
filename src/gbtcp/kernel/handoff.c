// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/kernel/handoff.h>
#include <gbtcp/kernel/arp.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/netlink.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/worker.h>

#define gt_debug(...) \
	gt_logger_debug(gt_get_logger(gt_kernel_main, infra_logger), \
			##__VA_ARGS__)
#define gt_info(...) \
	gt_logger_info(gt_get_logger(gt_kernel_main, infra_logger), \
		       ##__VA_ARGS__)
#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_kernel_main, infra_logger), \
			 ##__VA_ARGS__)
#define gt_warning(...) \
	gt_logger_warning(gt_get_logger(gt_kernel_main, infra_logger), \
			  ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_kernel_main, infra_logger), \
		      ##__VA_ARGS__)

#define GT_HANDOFF_ETH_TYPE 0x0101

struct gt_handoff_msg {
	uint16_t msg_type;
	uint16_t msg_ifindex;
	be16_t msg_orig_type;
	struct gt_eth_addr msg_orig_saddr;
	struct gt_eth_addr msg_orig_daddr;
	// With msg_ifindex, names the interface: see gt_interface::if_is_host
	u8 msg_is_host;
};

static void
gt_worker_rx(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	// gt_kernel_main isn't valid yet during the attach handshake, and
	// gt_kernel_main alone doesn't catch a not-yet-synced sibling thread
	// either — see the same guard (and why) in gt_worker_tx() (node.c). No
	// rx traffic reaches a worker before it's synced, but stay consistent
	// regardless.
	if (gt_kernel_main == NULL || gt_current_thread.trd_nr_modules == 0) {
		return;
	}

	gt_pipeline_rx(ifp, pkt);
}

static int
gt_do_handoff(struct gt_interface *ifp, int msg_type, u32 worker_index,
	      const void *data, int len)
{
	int rc;
	struct dev_pkt pkt;

	rc = dev_tx_begin(&gt_current_thread.trd_handoff, &pkt);
	if (rc == 0) {
		memcpy(pkt.pkt_data, data, len);
		pkt.pkt_len = len;
		pkt.pkt_worker_index = worker_index;
		gt_handoff_tx_commit(ifp, msg_type, &pkt);
	}
	return rc;
}

void
gt_handoff_input(struct gt_interface *ifp, u32 worker_index, const void *data,
		 int len)
{
	int rc;

	rc = gt_do_handoff(ifp, GT_HANDOFF_INPUT, worker_index, data, len);
	if (rc) {
		gt_get_interface_stats(ifp)->ifs_rx_drop++;
	}
}

void
service_rssq_rx(struct dev_pkt *pkt)
{
	struct gt_interface *ifp;
	struct gt_interface_stats *stats;

	ifp = pkt->pkt_dev->dev_ifp;
	// As received: the nodes may change it
	stats = gt_get_interface_stats(ifp);
	stats->ifs_rx_pkts++;
	stats->ifs_rx_bytes += pkt->pkt_len;

	gt_worker_rx(ifp, pkt);
}

static void
gt_worker_handoff_rx(struct dev_pkt *pkt)
{
	int rc;
	u32 dst_worker_index;
	struct eth_hdr *eh;
	struct gt_interface *ifp;
	struct gt_handoff_msg *msg;
	struct dev_pkt tx_pkt;

	if (pkt->pkt_len < sizeof(*eh)) {
		// TODO: counter
	}
	eh = (struct eth_hdr *)pkt->pkt_data;
	if (eh->eh_type != GT_HANDOFF_ETH_TYPE) {
		return;
	}
	if (pkt->pkt_len < sizeof(*msg) + sizeof(*eh)) {
		// TODO: counter
		return;
	}
	dst_worker_index = eh->eh_daddr.eth_u8[5];
	if (dst_worker_index != gt_get_worker_index()) {
		// TODO: counter
		return;
	}
	msg = (struct gt_handoff_msg *)(pkt->pkt_data + pkt->pkt_len -
					sizeof(*msg));
	ifp = gt_interface_get_by_index(msg->msg_ifindex, msg->msg_is_host);
	if (ifp == NULL) {
		return;
	}
	eh->eh_type = msg->msg_orig_type;
	eh->eh_saddr = msg->msg_orig_saddr;
	eh->eh_daddr = msg->msg_orig_daddr;
	pkt->pkt_len -= sizeof(*msg);
	switch (msg->msg_type) {
	case GT_HANDOFF_INPUT:
		// As the worker that got it would have, but here
		gt_worker_rx(ifp, pkt);
		break;
	case GT_HANDOFF_OUTPUT:
		rc = gt_interface_tx_begin(ifp, &tx_pkt, 0);
		if (rc == 0) {
			memcpy(tx_pkt.pkt_data, pkt->pkt_data, pkt->pkt_len);
			tx_pkt.pkt_len = pkt->pkt_len;
			gt_interface_tx_commit(ifp, &tx_pkt);
		} else {
			gt_get_interface_stats(ifp)->ifs_tx_drop++;
		}
		break;
	case GT_HANDOFF_RESOLVE:
		if (gt_get_worker_index() == 0) {
			arp_resolve_handoff(pkt->pkt_data, pkt->pkt_len);
		}
		break;
	}
}

#if GT_HAVE_VALE
int
gt_main_handoff_init(struct gt_worker *s)
{
	return 0;
}

void
gt_main_handoff_deinit(struct gt_worker *s)
{
}

int
gt_worker_handoff_init(void)
{
	int rc;
	char ifname[IFNAMSIZ];

	snprintf(ifname, sizeof(ifname), "vale_gt:%d", gt_get_worker_index());
	rc = gt_kdev_init(&gt_current_thread.trd_handoff, GT_DEFAULT_DEV_IO,
			  ifname, DEV_QUEUE_NONE, gt_worker_handoff_rx);
	return rc;
}
#else // GT_HAVE_VALE
static void
gt_handoff_switch(struct dev_pkt *pkt)
{
	int rc;
	u32 dst_worker_index, src_worker_index;
	struct eth_hdr *eh;
	struct dev_pkt tx_pkt;
	struct gt_worker *s;
	struct gt_main_worker *mwrk;

	if (pkt->pkt_len < sizeof(*eh)) {
		// TODO: counter
		return;
	}
	eh = (struct eth_hdr *)pkt->pkt_data;
	if (eh->eh_type != GT_HANDOFF_ETH_TYPE) {
		return;
	}
	mwrk = container_of(pkt->pkt_dev, struct gt_main_worker,
			    mwrk_handoff_peer);
	src_worker_index = mwrk - gt_main_thread.workers;
	dst_worker_index = eh->eh_daddr.eth_u8[5];
	// wrk_inited is both "taken" and "usable" — a slot is never published
	// half-built (gt_worker_add_api_handler()).
	if (dst_worker_index >= GT_NR_WORKERS_MAX ||
	    !gt_get_worker(dst_worker_index)->wrk_inited) {
		// TODO: counter
		return;
	}
	if (dst_worker_index == src_worker_index) {
		return;
	}
	if (dst_worker_index == gt_get_worker_index()) {
		gt_worker_handoff_rx(pkt);
		return;
	}
	s = gt_super->workers + dst_worker_index;
	if (!s->wrk_inited) {
		return;
	}
	mwrk = gt_main_thread.workers + dst_worker_index;
	rc = dev_tx_begin(&mwrk->mwrk_handoff_peer, &tx_pkt);
	if (rc == 0) {
		memcpy(tx_pkt.pkt_data, pkt->pkt_data, pkt->pkt_len);
		tx_pkt.pkt_len = pkt->pkt_len;
		dev_tx_commit(&tx_pkt);
	}
}

#define SERVICE_VETHF "gtv%c%d"

int
gt_main_handoff_init(struct gt_worker *s)
{
	int i, rc, added, ifindex, flags;
	char ifname[2][IFNAMSIZ];
	struct gt_main_worker *mwrk;

	added = 0;
	snprintf(ifname[0], IFNAMSIZ, SERVICE_VETHF, 's', s->wrk_index);
	snprintf(ifname[1], IFNAMSIZ, SERVICE_VETHF, 'c', s->wrk_index);
	rc = netlink_veth_add(ifname[0], ifname[1]);
	if (rc < 0) {
		goto err;
	}
	added = 1;
	for (i = 0; i < GT_ARRAY_SIZE(ifname); ++i) {
		rc = gt_sys_if_nametoindex(gt_infra_logger(), ifname[i]);
		if (rc < 0) {
			goto err;
		}
		ifindex = rc;
		rc = netlink_link_get_flags(ifindex);
		if (rc < 0) {
			goto err;
		}
		flags = rc;
		rc = netlink_link_up(ifindex, ifname[i], flags);
		if (rc < 0) {
			goto err;
		}
	}
	mwrk = gt_main_thread.workers + s->wrk_index;
	rc = gt_kdev_init(&mwrk->mwrk_handoff_peer, GT_DEFAULT_DEV_IO,
			  ifname[1], 0, gt_handoff_switch);
	if (rc < 0) {
		goto err;
	}
	return rc;
err:
	gt_err("Failed to create device for redirecting packets (%s)",
	       strerror(-rc));
	if (added) {
		netlink_link_del(ifname[1]);
	}
	return rc;
}

void
gt_main_handoff_deinit(struct gt_worker *s)
{
	char peer[IFNAMSIZ];
	struct gt_main_worker *mwrk;

	mwrk = gt_main_thread.workers + s->wrk_index;
	gt_dev_deinit(&mwrk->mwrk_handoff_peer, false);
	snprintf(peer, sizeof(peer), SERVICE_VETHF, 'c', s->wrk_index);
	netlink_link_del(peer);
}

int
gt_worker_handoff_init(void)
{
	int rc;
	char ifname[IFNAMSIZ];

	snprintf(ifname, sizeof(ifname), SERVICE_VETHF, 's',
		 gt_get_worker_index());
	rc = gt_kdev_init(&gt_current_thread.trd_handoff, GT_DEFAULT_DEV_IO,
			  ifname, 0, gt_worker_handoff_rx);
	return rc;
}
#endif // GT_HAVE_VALE

void
gt_worker_handoff_deinit(void)
{
	gt_dev_deinit(&gt_current_thread.trd_handoff, false);
}

int
gt_handoff_tx_begin(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	int i, n, rc;
	u32 s[GT_SW_INTERFACE_NR_QUEUES_MAX];
	struct gt_ifqueue *q;
	struct gt_thread *cur_trd;

	// Round robin between workers which can send packet.
	n = 0;
	for (i = 0; i < ifp->if_nr_queues; ++i) {
		q = ifp->if_queues + i;
		s[n] = GT_READ_ONCE(q->ifq_target);
		if (s[n] != ~0U) {
			n++;
		}
	}
	if (n == 0) {
		return -ENODEV;
	}
	cur_trd = &gt_current_thread;
	rc = dev_tx_begin(&cur_trd->trd_handoff, pkt);
	if (rc) {
		return rc;
	}
	if (cur_trd->trd_handoff_next >= n) {
		cur_trd->trd_handoff_next = 0;
	}
	pkt->pkt_worker_index = s[cur_trd->trd_handoff_next];
	cur_trd->trd_handoff_next++;
	return 0;
}

void
gt_handoff_resolve(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	int rc;

	if (pkt->pkt_dev == &gt_current_thread.trd_handoff) {
		// Redirected already: only its way changes
		pkt->pkt_worker_index = 0;
		gt_handoff_tx_commit(ifp, GT_HANDOFF_RESOLVE, pkt);
	} else {
		rc = gt_do_handoff(ifp, GT_HANDOFF_RESOLVE, 0, pkt->pkt_data,
				   pkt->pkt_len);
		dev_tx_abort(pkt);
		if (rc) {
			gt_get_interface_stats(ifp)->ifs_tx_drop++;
		}
	}
}

void
gt_handoff_tx_commit(struct gt_interface *ifp, int msg_type,
		     struct dev_pkt *pkt)
{
	struct eth_hdr *eh;
	struct gt_handoff_msg *msg;

	msg = (struct gt_handoff_msg *)((u_char *)pkt->pkt_data + pkt->pkt_len);
	eh = (struct eth_hdr *)pkt->pkt_data;
	msg->msg_orig_type = eh->eh_type;
	msg->msg_orig_saddr = eh->eh_saddr;
	msg->msg_orig_daddr = eh->eh_daddr;
	eh->eh_type = GT_HANDOFF_ETH_TYPE;
	memset(eh->eh_saddr.eth_u8, 0, sizeof(eh->eh_saddr));
	memset(eh->eh_daddr.eth_u8, 0, sizeof(eh->eh_daddr));
	eh->eh_saddr.eth_u8[5] = gt_get_worker_index();
	assert(pkt->pkt_worker_index < GT_NR_WORKERS_MAX);
	eh->eh_daddr.eth_u8[5] = pkt->pkt_worker_index;
	msg->msg_type = msg_type;
	msg->msg_ifindex = ifp->if_index;
	msg->msg_is_host = ifp->if_is_host;
	pkt->pkt_len += sizeof(*msg);
	dev_tx_commit(pkt);
}
