// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <string.h>

#include <gbtcp/common/dev.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>

static int
dev_rxtx(void *udata, short revents)
{
	int rc;
	struct dev *dev;

	dev = udata;
	if (revents & POLLOUT) {
		dev->dev_tx_throttled = 0;
		gt_fd_clear(dev->dev_fd_ctx, dev->dev_event, POLLOUT);
	}
	if (revents & POLLIN) {
		rc = (*dev->dev_ops->dev_rx_op)(dev);
	} else {
		rc = 0;
	}
	return rc;
}

const char *
gt_dev_io_to_str(int dev_io)
{
	switch (dev_io) {
#if GT_HAVE_NETMAP
	case GT_DEV_IO_NETMAP:
		return "netmap";
#endif // GT_HAVE_NETMAP
#if GT_HAVE_XDP
	case GT_DEV_IO_XDP:
		return "xdp";
#endif // GT_HAVE_XDP
	default:
		return NULL;
	}
}

int
gt_dev_io_from_str(const char *s)
{
#if GT_HAVE_NETMAP
	if (!strcmp(s, "netmap")) {
		return GT_DEV_IO_NETMAP;
	}
#endif // GT_HAVE_NETMAP
#if GT_HAVE_XDP
	if (!strcmp(s, "xdp")) {
		return GT_DEV_IO_XDP;
	}
#endif // GT_HAVE_XDP
	return -EINVAL;
}

u8
gt_dev_io_is_supported(int io)
{
	switch (io) {
	case GT_DEV_IO_NETMAP:
		return GT_HAVE_NETMAP;
	case GT_DEV_IO_XDP:
		return GT_HAVE_XDP;
	default:
		return 0;
	}
}

static const struct dev_ops *
gt_dev_io_ops(u8 io)
{
#if GT_HAVE_NETMAP
	if (io == GT_DEV_IO_NETMAP) {
		return &netmap_dev_ops;
	}
#endif // GT_HAVE_NETMAP
#if GT_HAVE_XDP
	if (io == GT_DEV_IO_XDP) {
		return &xdp_dev_ops;
	}
#endif // GT_HAVE_XDP
	assert(0);
	return NULL;
}

int
gt_dev_init(struct gt_logger *logger, struct gt_fd_context *fd_ctx,
	    struct gt_dlist *dev_head, struct dev *dev, u8 io,
	    const char *ifname, int queue_index, dev_f dev_fn)
{
	int rc, fd;

	memset(dev, 0, sizeof(*dev));
	gt_strzcpy(dev->dev_ifname, ifname, sizeof(dev->dev_ifname));
	rc = gt_sys_if_nametoindex(logger, dev->dev_ifname);
	dev->dev_ifindex = rc; // TODO: ifindex to XDP
	dev->dev_queue_index = queue_index;
	dev->dev_fd = -1;
	dev->dev_fd_ctx = fd_ctx;
	dev->dev_logger = logger;
	dev->dev_ops = gt_dev_io_ops(io);
	rc = (*dev->dev_ops->dev_init_op)(dev);
	if (rc < 0) {
		return rc;
	}
	fd = rc;
	gt_sys_fcntl(logger, fd, F_SETFD, FD_CLOEXEC);
	rc = gt_fd_add(fd_ctx, fd, dev, dev_rxtx, &dev->dev_event);
	if (rc) {
		(*dev->dev_ops->dev_deinit_op)(dev, 0);
		return rc;
	}
	dev->dev_fd = fd;
	dev->dev_fn = dev_fn;
	GT_DLIST_INSERT_TAIL(dev_head, dev, dev_list);
	dev_rx_on(dev);
	return 0;
}

int
gt_dev_deinit(struct dev *dev, u8 cloexec)
{
	if (dev_is_inited(dev)) {
		if (!cloexec) {
			GT_DLIST_REMOVE(dev, dev_list);
			gt_fd_del(dev->dev_fd_ctx, dev->dev_event);
			dev->dev_event = NULL;
			dev->dev_fn = NULL;
			dev->dev_fd = -1;
		}
		(*dev->dev_ops->dev_deinit_op)(dev, cloexec);
		return 0;
	} else {
		return -EINVAL;
	}
}

void
dev_rx_on(struct dev *dev)
{
	if (dev->dev_event != NULL) {
		gt_fd_set(dev->dev_fd_ctx, dev->dev_event, POLLIN);
	}
}

void
dev_rx_off(struct dev *dev)
{
	if (dev->dev_event != NULL) {
		gt_fd_clear(dev->dev_fd_ctx, dev->dev_event, POLLIN);
	}
}

static void
dev_tx_throttle(struct dev *dev)
{
	dev->dev_tx_throttled = 1;
	gt_fd_set(dev->dev_fd_ctx, dev->dev_event, POLLOUT);
}

int
dev_tx_begin(struct dev *dev, struct dev_pkt *pkt)
{
	void *buf;

	pkt->pkt_data = NULL;
	if (!dev_is_inited(dev)) {
		return -ENODEV;
	}
	if (dev->dev_tx_throttled) {
		return -ENOBUFS;
	}
	buf = (*dev->dev_ops->dev_tx_begin_op)(dev, pkt);
	if (buf == NULL) {
		dev_tx_throttle(dev);
		return -ENOBUFS;
	} else {
		pkt->pkt_len = 0;
		pkt->pkt_dev = dev;
		pkt->pkt_data = buf;
		return 0;
	}
}

void
dev_tx_abort(struct dev_pkt *pkt)
{
	if (pkt->pkt_data != NULL) {
		(*pkt->pkt_dev->dev_ops->dev_tx_abort_op)(pkt);
		pkt->pkt_data = NULL;
	}
}

void
dev_tx_commit(struct dev_pkt *pkt)
{
	assert(pkt->pkt_len != 0);
	assert(pkt->pkt_data != NULL);
	(*pkt->pkt_dev->dev_ops->dev_tx_commit_op)(pkt);
	pkt->pkt_data = NULL;
}

int
dev_tx_move(struct dev *dev, struct dev_pkt *rx_pkt)
{
	int rc;
	const struct dev_ops *ops;

	ops = dev->dev_ops;
	if (ops != rx_pkt->pkt_dev->dev_ops || ops->dev_tx_move_op == NULL) {
		return -EXDEV;
	}
	if (dev->dev_tx_throttled) {
		return -ENOBUFS;
	}
	rc = (*ops->dev_tx_move_op)(dev, rx_pkt);
	if (rc == -ENOBUFS) {
		dev_tx_throttle(dev);
	}
	return rc;
}

void
dev_tx_flush(struct gt_dlist *dev_head)
{
	struct dev *dev;

	GT_DLIST_FOREACH(dev, dev_head, dev_list) {
		(*dev->dev_ops->dev_tx_flush_op)(dev);
	}
}
