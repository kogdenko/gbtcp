// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_HANDOFF_H
#define GBTCP_HANDOFF_H

#include <gbtcp/common/types.h>

#define GT_HANDOFF_INPUT 0
#define GT_HANDOFF_OUTPUT 1
// An outgoing packet for the main thread to resolve: see arp_resolve()
#define GT_HANDOFF_RESOLVE 3

struct gt_interface;
struct gt_worker;
struct dev_pkt;

void service_rssq_rx(struct dev_pkt *pkt);

int gt_main_handoff_init(struct gt_worker *s);
void gt_main_handoff_deinit(struct gt_worker *s);
int gt_worker_handoff_init(void);
void gt_worker_handoff_deinit(void);

// A received packet for another worker to run through the pipeline again
void gt_handoff_input(struct gt_interface *ifp, u32 worker_index,
		      const void *data, int len);

int gt_handoff_tx_begin(struct gt_interface *ifp, struct dev_pkt *pkt);
void gt_handoff_tx_commit(struct gt_interface *ifp, int msg_type,
			  struct dev_pkt *pkt);
// Takes the packet, begun on whatever device
void gt_handoff_resolve(struct gt_interface *ifp, struct dev_pkt *pkt);

#endif // GBTCP_HANDOFF_H
