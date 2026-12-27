// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_TIMER_H
#define GBTCP_COMMON_TIMER_H

#include <gbtcp/common/list.h>
#include <gbtcp/common/subr.h>

#define GT_TIMER_RING_MAX 16
#define GT_TIMER_RING_SHIFT 12
#define GT_TIMER_RING_SIZE (1llu << GT_TIMER_RING_SHIFT) // 4096
#define GT_TIMER_RING_MASK (GT_TIMER_RING_SIZE - 1llu)
#define GT_TIMER_SEG_SIZE_MIN (1llu << 24) // ~16 ms in ns
#define GT_TIMER_EXPIRE_MIN GT_TIMER_SEG_SIZE_MIN
#define GT_TIMER_EXPIRE_MAX (48 * GT_SEC_PER_HOUR * GT_NSEC_PER_SEC)

struct gt_allocator;

// What a timer does when it fires is up to the code that embeds it: the wheel
// hands every expired timer to the gt_timer_call_f passed in
struct gt_timer {
	struct gt_dlist tm_link;
	u8 tm_ring_id;
};

typedef void (*gt_timer_call_f)(struct gt_timer *timer);

struct gt_timer_ring {
	u64 tmr_seg_shift;
	u64 tmr_pos;
	int tmr_n_timers;
	struct gt_dlist tmr_seg[GT_TIMER_RING_SIZE];
};

struct gt_timer_wheel {
	u64 tmw_last_time;
	int tmw_n_rings;
	struct gt_timer_ring *tmw_ring;
	struct gt_dlist tmw_zero_timer_head;
};

int gt_timer_wheel_init(struct gt_timer_wheel *tmw, struct gt_allocator *alloc,
			u64 now);
void gt_timer_wheel_deinit(struct gt_timer_wheel *tmw,
			   struct gt_allocator *alloc);
u8 gt_timer_wheel_is_empty(struct gt_timer_wheel *tmw);
// How long the owner may wait before the next gt_timer_wheel_run(): not at all
// while a timer set to expire 0 is pending
u64 gt_timer_wheel_timeout(struct gt_timer_wheel *tmw);
// Calls the timers set to expire 0 on every run, and the ones due on the rings
// once per GT_TIMER_EXPIRE_MIN
void gt_timer_wheel_run(struct gt_timer_wheel *tmw, u64 now,
			gt_timer_call_f call_fn);
void gt_timer_wheel_migrate(struct gt_timer_wheel *dst,
			    struct gt_timer_wheel *src);

void gt_timer_init(struct gt_timer *timer);
u8 gt_timer_is_running(struct gt_timer *timer);
// Expire 0 fires on the next run, one shorter than GT_TIMER_EXPIRE_MIN on the
// next tick of the rings
void gt_timer_set(struct gt_timer_wheel *tmw, struct gt_timer *timer,
		  u64 expire);
void gt_timer_cancel(struct gt_timer_wheel *tmw, struct gt_timer *timer);

#endif // GBTCP_COMMON_TIMER_H
