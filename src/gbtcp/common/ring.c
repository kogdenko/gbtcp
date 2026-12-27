// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <string.h>

#include <gbtcp/common/ring.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/subr.h>

void
gt_ring_ss_init(struct gt_ring_ss *r, void **buf, u32 size)
{
	assert(size > 0 && GT_IS_POW2(size));
	r->ring_buf = buf;
	r->ring_size = size;
	r->ring_head = r->ring_tail = 0;
}

u32
gt_ring_ss_push(struct gt_ring_ss *r, void **src, u32 n)
{
	u32 head, i, j, tail, size, mask, count;

	size = r->ring_size;
	mask = size - 1;
	head = r->ring_head;
	tail = gt_smp_load_acquire(r->ring_tail);
	count = GT_MIN(n, size - (head - tail));

	i = head & mask;

	if (i + count <= size) {
		memcpy(r->ring_buf + i, src, count * sizeof(void *));
	} else {
		j = size - i;
		memcpy(r->ring_buf + i, src, j * sizeof(void *));
		memcpy(r->ring_buf, src + j, (count - j) * sizeof(void *));
	}

	gt_smp_store_release(r->ring_head, head + count);

	return count;
}

u32
gt_ring_ss_pop(struct gt_ring_ss *r, void **dst, u32 n)
{
	u32 head, i, j, tail, size, mask, count;

	size = r->ring_size;
	mask = size - 1;
	tail = r->ring_tail;
	head = gt_smp_load_acquire(r->ring_head);
	count = GT_MIN(n, head - tail);

	i = tail & mask;

	if (i + count <= size) {
		memcpy(dst, r->ring_buf + i, count * sizeof(void *));
	} else {
		j = size - i;
		memcpy(dst, r->ring_buf + i, j * sizeof(void *));
		memcpy(dst + j, r->ring_buf, (count - j) * sizeof(void *));
	}

	gt_smp_store_release(r->ring_tail, tail + count);

	return count;
}
