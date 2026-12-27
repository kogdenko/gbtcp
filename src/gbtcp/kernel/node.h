// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_NODE_H
#define GBTCP_NODE_H

#include <gbtcp/kernel/module.h>

#define GT_PACKET_NODE_NAME_MAX 32
#define GT_PACKET_NODE_NR_NEXTS_MAX 8
#define GT_PACKET_NR_NODES_MAX 32

#define GT_PACKET_NODE_CONSUME -1
#define GT_PACKET_NODE_CONTINUE -2

#define GT_PACKET_NODE_NONE 0xff

struct gt_packet_node {
	char pnd_name[GT_PACKET_NODE_NAME_MAX];
	struct gt_worker_func pnd_fn;
	u8 pnd_nr_nexts;
	u8 pnd_nexts[GT_PACKET_NODE_NR_NEXTS_MAX];
	u8 pnd_continue;
};

struct gt_packet_node_reg {
	const char *name;
	const struct gt_worker_func *fn;
	const char *const *nexts;
	int nr_nexts;
	const char *before;
};

#define GT_PACKET_NODE_REGISTER(...) \
	gt_packet_node_register(&(struct gt_packet_node_reg){ __VA_ARGS__ })

int gt_packet_node_register(const struct gt_packet_node_reg *reg);

void gt_pipeline_rx(struct gt_interface *ifp, struct dev_pkt *pkt);

int gt_add_tx_callback(const struct gt_worker_func *fn);

void gt_worker_tx(void);

#endif // GBTCP_NODE_H
