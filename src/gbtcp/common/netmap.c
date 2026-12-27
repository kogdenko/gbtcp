// SPDX-License-Identifier: LGPL-2.1-only

#define NETMAP_WITH_LIBS
#include <net/netmap_user.h>

#include <gbtcp/common/dev.h>
#include <gbtcp/common/log.h>

#define gt_notice(...) gt_logger_notice(dev->dev_logger, ##__VA_ARGS__)
#define gt_err(...) gt_logger_err(dev->dev_logger, ##__VA_ARGS__)

#define NETMAP_PFX "netmap:"
#define NETMAP_DEV_NAMSIZ (IFNAMSIZ + 32)
// For a dev that forwards without a copy: fewer syscalls here and in the
// sender. l2fwd loses up to 15% without it. The socket path mustn't get it:
// without any drops, and for a reason not known yet, test_server_aio loses 25%
#define NETMAP_RX_BURST_FORWARD (2 * DEV_RX_BURST_SIZE)

#define DEV_FOREACH_TXRING(txr, dev) \
	for (int GT_UNIQ_VAR(i) = (dev)->dev_nmd->first_tx_ring; \
	     GT_UNIQ_VAR(i) <= (dev)->dev_nmd->last_tx_ring && \
	     ((txr = NETMAP_TXRING((dev)->dev_nmd->nifp, GT_UNIQ_VAR(i))), 1); \
	     ++GT_UNIQ_VAR(i))

#define DEV_FOREACH_TXRING_CONTINUE(i, txr, dev) \
	for (; i <= (dev)->dev_nmd->last_tx_ring && \
	       ((txr = NETMAP_TXRING((dev)->dev_nmd->nifp, i)), 1); \
	     ++i)

#define DEV_FOREACH_RXRING(rxr, dev) \
	for (int GT_UNIQ_VAR(i) = (dev)->dev_nmd->first_rx_ring; \
	     GT_UNIQ_VAR(i) <= (dev)->dev_nmd->last_rx_ring && \
	     ((rxr = NETMAP_RXRING((dev)->dev_nmd->nifp, GT_UNIQ_VAR(i))), 1); \
	     ++GT_UNIQ_VAR(i))

static int netmap_dev_init(struct dev *);
static void netmap_dev_deinit(struct dev *, u8);
static int netmap_dev_rx(struct dev *);
static void *netmap_dev_tx_begin(struct dev *, struct dev_pkt *);

static void
netmap_dev_tx_abort(struct dev_pkt *dev)
{
}

static void netmap_dev_tx_commit(struct dev_pkt *);
static int netmap_dev_tx_move(struct dev *, struct dev_pkt *);

static void
netmap_dev_tx_flush(struct dev *dev)
{
}

const struct dev_ops netmap_dev_ops = {
	.dev_init_op = netmap_dev_init,
	.dev_deinit_op = netmap_dev_deinit,
	.dev_rx_op = netmap_dev_rx,
	.dev_tx_begin_op = netmap_dev_tx_begin,
	.dev_tx_abort_op = netmap_dev_tx_abort,
	.dev_tx_commit_op = netmap_dev_tx_commit,
	.dev_tx_move_op = netmap_dev_tx_move,
	.dev_tx_flush_op = netmap_dev_tx_flush,
};

static const char *
netmap_dev_name(struct dev *dev, char *buf)
{
	if (dev->dev_queue_index == DEV_QUEUE_NONE) {
		gt_strzcpy(buf, dev->dev_ifname, NETMAP_DEV_NAMSIZ);
	} else if (dev->dev_queue_index == DEV_QUEUE_HOST) {
		snprintf(buf, NETMAP_DEV_NAMSIZ, "%s%s^", NETMAP_PFX,
			 dev->dev_ifname);
	} else {
		snprintf(buf, NETMAP_DEV_NAMSIZ, "%s%s-%d", NETMAP_PFX,
			 dev->dev_ifname, dev->dev_queue_index);
	}
	return buf;
}

static int
netmap_dev_init(struct dev *dev)
{
	int rc, flags;
	char dev_name[NETMAP_DEV_NAMSIZ];
	struct nmreq nmr;

	memset(&nmr, 0, sizeof(nmr));
	flags = 0;
	netmap_dev_name(dev, dev_name);
	gt_notice("Create netmap device '%s'", dev_name);
	dev->dev_nmd = nm_open(dev_name, &nmr, flags, NULL);
	if (dev->dev_nmd != NULL) {
		assert(dev->dev_nmd->nifp != NULL);
		dev->dev_fd = dev->dev_nmd->fd;
		dev->dev_txr = NETMAP_TXRING(dev->dev_nmd->nifp,
					     dev->dev_nmd->first_tx_ring);
		nmr = dev->dev_nmd->req;
		dev->dev_mem_id = nmr.nr_arg2;
		gt_notice("Netmap device '%s' created %u/%u (rx/tx) slots, "
			  "memory %u", dev_name, nmr.nr_rx_slots,
			  nmr.nr_tx_slots, dev->dev_mem_id);
		return dev->dev_nmd->fd;
	} else {
		rc = -errno;
		assert(rc);
		gt_err("nm_open('%s') failed (%s)", dev_name, strerror(-rc));
		return rc;
	}
}

static void
netmap_dev_deinit(struct dev *dev, u8 cloexec)
{
	char dev_name[NETMAP_DEV_NAMSIZ];

	gt_notice("Destroy netmap device '%s'", netmap_dev_name(dev, dev_name));
	assert(dev->dev_nmd != NULL);
	nm_close(dev->dev_nmd);
	if (!cloexec) {
		dev->dev_nmd = NULL;
	}
}

static int
netmap_dev_rx(struct dev *dev)
{
	int i, n, rc, cur, burst;
	struct netmap_ring *rxr;
	struct netmap_slot *slot;
	struct dev_pkt pkt;

	burst = DEV_RX_BURST_SIZE;
	if (dev->dev_rx_forwards) {
		burst = NETMAP_RX_BURST_FORWARD;
		dev->dev_rx_forwards = 0;
	}
	rc = 0;
	pkt.pkt_dev = dev;
	DEV_FOREACH_RXRING(rxr, dev) {
		n = nm_ring_space(rxr);
		if (n > burst) {
			n = burst;
			rc = -EAGAIN;
		}
		cur = nm_ring_next(rxr, rxr->cur);
		MEM_PREFETCH(NETMAP_BUF(rxr, (rxr->slot + cur)->buf_idx));
		cur = rxr->cur;
		for (i = 0; i < n; ++i) {
			slot = rxr->slot + cur;
			pkt.pkt_slot = slot;
			pkt.pkt_data = (u8 *)NETMAP_BUF(rxr, slot->buf_idx);
			pkt.pkt_len = slot->len;
			(*dev->dev_fn)(&pkt);
			cur = nm_ring_next(rxr, cur);
		}
		rxr->head = rxr->cur = cur;
	}
	return rc;
}

static struct netmap_ring *
netmap_dev_get_txr(struct dev *dev)
{
	struct netmap_ring *txr;

	if (!nm_ring_empty(dev->dev_txr)) {
		return dev->dev_txr;
	}
	DEV_FOREACH_TXRING(txr, dev) {
		if (!nm_ring_empty(txr)) {
			dev->dev_txr = txr;
			return txr;
		}
	}
	return NULL;
}

static void *
netmap_dev_tx_begin(struct dev *dev, struct dev_pkt *pkt)
{
	struct netmap_ring *txr;
	struct netmap_slot *slot;

	txr = netmap_dev_get_txr(dev);
	if (txr == NULL) {
		return NULL;
	}
	pkt->pkt_ring = txr;
	slot = txr->slot + txr->cur;
	return NETMAP_BUF(txr, slot->buf_idx);
}

static void
netmap_dev_tx_commit(struct dev_pkt *pkt)
{
	struct netmap_slot *dst;
	struct netmap_ring *txr;

	txr = pkt->pkt_ring;
	assert(txr != NULL);
	dst = txr->slot + txr->cur;
	dst->len = pkt->pkt_len;
	txr->head = txr->cur = nm_ring_next(txr, txr->cur);
}

// The slots trade their buffers. Buffer indexes are of the netmap memory, not
// of the port: they're valid in every port on it, opened apart or not
static int
netmap_dev_tx_move(struct dev *dev, struct dev_pkt *rx_pkt)
{
	uint32_t buf_idx;
	struct netmap_ring *txr;
	struct netmap_slot *ts, *rs;

	if (dev->dev_mem_id != rx_pkt->pkt_dev->dev_mem_id) {
		return -EXDEV;
	}
	txr = netmap_dev_get_txr(dev);
	if (txr == NULL) {
		// Before a drop: the other side may have taken some since the
		// last poll. Up to 4% more get through
		ioctl(dev->dev_fd, NIOCTXSYNC, NULL);
		txr = netmap_dev_get_txr(dev);
		if (txr == NULL) {
			return -ENOBUFS;
		}
	}
	ts = txr->slot + txr->cur;
	rs = rx_pkt->pkt_slot;
	buf_idx = ts->buf_idx;
	ts->buf_idx = rs->buf_idx;
	rs->buf_idx = buf_idx;
	ts->flags |= NS_BUF_CHANGED;
	rs->flags |= NS_BUF_CHANGED;
	ts->len = rx_pkt->pkt_len;
	txr->head = txr->cur = nm_ring_next(txr, txr->cur);
	rx_pkt->pkt_dev->dev_rx_forwards = 1;
	return 0;
}
