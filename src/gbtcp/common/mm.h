// SPDX-License-Identifier: GPL-2.0

#ifndef GBTCP_COMMON_MM_H
#define GBTCP_COMMON_MM_H

#include <stddef.h>

#include <gbtcp/common/list.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/types.h>

#define GT_MBUF_MAGIC 0xfeed

#define GT_ALLOC_ORDER_LOW 6

#define GT_PAGE_MBUF_SIZE gt_roundup_pow2(sizeof(struct gt_page_mbuf))
#define GT_PAGE_MBUF_ORDER gt_log2(GT_PAGE_MBUF_SIZE)

#define GT_PAGE_SIZE_MIN (4 * 1024) // 4Kb
#define GT_PAGE_SIZE_MAX (2 * 1024 * 1024) // 2Mb

#define GT_BUDDY_ORDER_MAX (gt_log2(GT_PAGE_SIZE_MAX) - GT_ALLOC_ORDER_LOW)

#define GT_NR_ARENAS_MAX_ORDER 14
#define GT_NR_ARENAS_MAX ((1 << GT_NR_ARENAS_MAX_ORDER) - 1)

struct gt_logger;
struct gt_mbuf;

struct gt_buddy {
	struct gt_dlist bud_freelist[GT_BUDDY_ORDER_MAX + 1];
	u32 bud_nr_free[GT_BUDDY_ORDER_MAX + 1];
	unsigned long bud_allocated_size;
	u8 bud_order_low;
	u8 bud_order_high;
};

struct gt_heap {
	u8 *hp_base_addr;
	unsigned long hp_size;

	struct gt_spinlock hp_lock;
	unsigned long hp_page_size;
	u8 hp_page_order;
	unsigned long hp_n_pages;
	unsigned long hp_pages;

	struct gt_buddy hp_buddy;
	struct gt_mbuf *hp_buddy_buf;
};

struct gt_arena {
	struct gt_heap *arn_heap;
	u16 arn_id;

	struct gt_buddy arn_buddy;
};

struct gt_mbuf_header {
	u8 mbh_status;
	u8 mbh_order;
	u8 mbh_root_order;
	u8 mbh_pad;
	u16 mbh_owner;
	u16 mbh_magic;
};

_Static_assert(sizeof(struct gt_mbuf_header) == sizeof(u64),
	       "mbuf header must be 8 bytes");
_Static_assert(offsetof(struct gt_mbuf_header, mbh_magic) ==
		       sizeof(struct gt_mbuf_header) - sizeof(u16),
	       "magic must be the last field");

struct gt_mbuf {
	struct gt_mbuf_header mb_hdr;
	struct gt_dlist mb_list;
};

struct gt_page_mbuf {
	struct gt_mbuf mbuf;
	unsigned long size;
};

// Keeps the heap and the arena id rather than the arena itself: an arena lives
// in its thread's TLS, while a slab may sit in the shared heap and be torn down
// by another thread, as the controller does for a dead worker
struct gt_slab {
	struct gt_heap *slab_heap;
	u16 slab_owner;
	u32 slab_obj_size;
	unsigned long slab_nr_used;
	unsigned long slab_nr_free;
	struct gt_dlist slab_freelist;
	struct gt_dlist slab_pages;
};

void gt_buddy_init(struct gt_buddy *buddy, int order_low, int order_high);
void gt_buddy_add_memory(struct gt_buddy *buddy, void *ptr, unsigned long size,
			 u16 arena_id);
void *gt_buddy_alloc(struct gt_buddy *buddy, unsigned long size,
		     unsigned long align, u8 flags);
void *gt_buddy_realloc(struct gt_buddy *buddy, void *ptr, unsigned long size,
		       u8 flags);
void gt_buddy_free(struct gt_buddy *buddy, void *ptr);

// The calls go to the logger given, which can be NULL: see gt_logger_printf()
int gt_heap_create(struct gt_logger *logger, struct gt_heap **pheap,
		   const char *path, unsigned long size,
		   unsigned long page_size, unsigned long hdr_size,
		   u16 n_arenas);

int gt_heap_attach(struct gt_logger *logger, struct gt_heap **pheap,
		   const char *path);

u8 gt_heap_is_attached(struct gt_heap *heap);

void gt_heap_detach(struct gt_logger *logger, struct gt_heap *heap);

void gt_heap_reclaim_arena(struct gt_heap *heap, u16 arena_id);

// The share of the heap's pages that are free, in percent. Without the heap
// lock: a hint, it may be off by the allocations in flight
unsigned int gt_heap_free_percent(struct gt_heap *heap);
unsigned long gt_heap_nr_free_pages(struct gt_heap *heap);

void gt_arena_init(struct gt_arena *arena, struct gt_heap *heap, u16 id);
void gt_arena_deinit(struct gt_arena *arena);

void *gt_arena_alloc(struct gt_arena *arena, unsigned long size, u8 flags);
void *gt_arena_memalign(struct gt_arena *arena, unsigned long size,
			unsigned long align, u8 flags);
void *gt_arena_realloc(struct gt_arena *arena, void *ptr, unsigned long size,
		       u8 flags);
void gt__arena_free(struct gt_arena *arena, void *ptr);

#define gt_arena_free(arena, p) \
	({ \
		typeof(&(p)) p_ = &(p); \
		gt__arena_free(arena, *p_); \
		*p_ = NULL; \
	})

void gt_slab_init(struct gt_slab *slab, struct gt_arena *arena, u32 obj_size,
		  u32 align);
void gt_slab_deinit(struct gt_slab *slab);
void *gt_slab_alloc(struct gt_slab *slab);
void gt_slab_free(struct gt_slab *slab, void *obj);

// Objects the slab can give without taking a page from the heap
static inline unsigned long
gt_slab_nr_free(struct gt_slab *slab)
{
	return slab->slab_nr_free;
}

#endif // GBTCP_COMMON_MM_H
