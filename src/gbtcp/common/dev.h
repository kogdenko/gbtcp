// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_DEV_H
#define GBTCP_COMMON_DEV_H

#include <gbtcp/config.h>
#include <gbtcp/common/list.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/types.h>

#define TX_CAN_REDIRECT (1 << 0)

#define DEV_RX_BURST_SIZE 256
#define DEV_TX_BURST_SIZE 64
#define DEV_PKT_SIZE_MAX 2048
#define DEV_QUEUE_HOST (-1)
#define DEV_QUEUE_NONE (-2)

// The system must periodically read from netmap RX rings,
// otherwise packets will be dropped.
#define GT_DEV_TIMEOUT_MIN (20 * GT_NSEC_PER_USEC)
#define GT_DEV_TIMEOUT_MAX (60 * GT_NSEC_PER_USEC)

// Values of `DevIo` in ip.proto
enum gt_dev_io {
	GT_DEV_IO_NETMAP,
	GT_DEV_IO_XDP,
	GT_DEV_IO_MAX
};

#if GT_HAVE_NETMAP
#define GT_DEFAULT_DEV_IO GT_DEV_IO_NETMAP
#else
#define GT_DEFAULT_DEV_IO GT_DEV_IO_XDP
#endif // GT_HAVE_NETMAP

#define dev_is_inited(dev) ((dev)->dev_fn != NULL)

struct dev;
struct dev_pkt;
struct gt_fd_context;
struct gt_interface;
struct gt_logger;
struct netmap_slot;

// A received packet: valid until it returns
typedef void (*dev_f)(struct dev_pkt *);

struct dev_ops {
	int (*dev_init_op)(struct dev *);
	void (*dev_deinit_op)(struct dev *, u8);
	int (*dev_rx_op)(struct dev *);
	void *(*dev_tx_begin_op)(struct dev *, struct dev_pkt *);
	void (*dev_tx_abort_op)(struct dev_pkt *);
	void (*dev_tx_commit_op)(struct dev_pkt *);
	// Optional
	int (*dev_tx_move_op)(struct dev *, struct dev_pkt *);
	void (*dev_tx_flush_op)(struct dev *);
};

#if GT_HAVE_NETMAP
extern const struct dev_ops netmap_dev_ops;
#endif // GT_HAVE_NETMAP
#if GT_HAVE_XDP
extern const struct dev_ops xdp_dev_ops;
#endif // GT_HAVE_XDP

struct dev {
	union {
		struct nm_desc *dev_nmd;
		struct xdp_queue *dev_xdp_queue;
	};
	// netmap: tx stays on this ring until it's full
	struct netmap_ring *dev_txr;
	struct gt_fd *dev_event;
	// Where dev_event is polled: the context of the thread that inited it
	struct gt_fd_context *dev_fd_ctx;
	struct gt_logger *dev_logger;
	const struct dev_ops *dev_ops;
	u_char dev_tx_throttled;
	// netmap: the last rx burst had a packet for dev_tx_move()
	u8 dev_rx_forwards;
	// netmap: the allocator of the buffers
	u16 dev_mem_id;
	dev_f dev_fn;
	struct gt_dlist dev_list;
	struct gt_interface *dev_ifp;
	int dev_fd;
	int dev_queue_index;
	int dev_ifindex;
	char dev_ifname[IFNAMSIZ];
};

struct dev_pkt {
	struct dev *pkt_dev;
	u16 pkt_len;
	// tx: the worker that began it
	u32 pkt_worker_index;
	u8 *pkt_data;
	union {
		// tx: the slot is the ring's cur
		struct netmap_ring *pkt_ring;
		// rx
		struct netmap_slot *pkt_slot;
		u32 pkt_idx;
	};
};

const char *gt_dev_io_to_str(int io);
int gt_dev_io_from_str(const char *s);
u8 gt_dev_io_is_supported(int io);

// Polls the dev in fd_ctx and links it on dev_head
int gt_dev_init(struct gt_logger *logger, struct gt_fd_context *fd_ctx,
		struct gt_dlist *dev_head, struct dev *dev, u8 io,
		const char *ifname, int queue_index, dev_f dev_fn);
int gt_dev_deinit(struct dev *, u8);

void dev_rx_on(struct dev *);
void dev_rx_off(struct dev *);
int dev_tx_begin(struct dev *, struct dev_pkt *);
void dev_tx_abort(struct dev_pkt *);
void dev_tx_commit(struct dev_pkt *);
// Instead of a copy: the frame of rx_pkt goes out dev in its buffer, and the rx
// slot gets another one back, so rx_pkt is done with. -EXDEV unless the devs
// share the memory, -ENOBUFS if dev is full
int dev_tx_move(struct dev *dev, struct dev_pkt *rx_pkt);
void dev_tx_flush(struct gt_dlist *dev_head);

#endif // GBTCP_COMMON_DEV_H
