// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_RING_H
#define GBTCP_RING_H

#include <gbtcp/common/types.h>

// Single-consumer and single-producer
struct gt_ring_ss {
	void **ring_buf;
	u32 ring_head;
	u32 ring_tail;
	u32 ring_size;
};

void gt_ring_ss_init(struct gt_ring_ss *r, void **buf, u32 size);
u32 gt_ring_ss_push(struct gt_ring_ss *r, void **src, u32 n);
u32 gt_ring_ss_pop(struct gt_ring_ss *r, void **dst, u32 n);

#endif // GBTCP_RING_H
