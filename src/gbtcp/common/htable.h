// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_HTABLE_H
#define GBTCP_COMMON_HTABLE_H

#include <sys/types.h>

#include <gbtcp/common/list.h>

#define GT_HTABLE_POWOF2 (1 << 0)

struct gt_htable;
struct gt_allocator;

typedef struct gt_dlist gt_htable_entry_t;

typedef uint32_t (*gt_htable_f)(void *);

typedef int (*gt_htable_handler_f)(struct gt_htable *t, struct gt_dlist *slot,
				   void *udata);

struct gt_htable_bucket {
	struct gt_spinlock htb_lock;
	struct gt_dlist htb_head;
};

struct gt_htable {
	int ht_size;
	int ht_mask;
	int ht_flags;
	gt_htable_f ht_fn;
	struct gt_htable_bucket *ht_array;
	struct gt_allocator *ht_alc; // backing allocator for ht_array
};

struct gt_htable_iterator {
	uint bucket_index;
	uint slot_index;
};

#if 0
#define GT_HTABLE_BUCKET_LOCK(b) UNUSED(b)
#define GT_HTABLE_BUCKET_UNLOCK(b) UNUSED(b)
#else // 1
#define GT_HTABLE_BUCKET_LOCK(b) gt_spinlock_lock(&(b)->htb_lock)
#define GT_HTABLE_BUCKET_UNLOCK(b) gt_spinlock_unlock(&(b)->htb_lock)
#endif //

void gt_htable_bucket_init(struct gt_htable_bucket *);
int gt_htable_init(struct gt_htable *, struct gt_allocator *, int, gt_htable_f,
		   int);
void gt_htable_deinit(struct gt_htable *);
struct gt_htable_bucket *gt_htable_bucket_get(struct gt_htable *, uint32_t);

int gt_htable_iterate(struct gt_htable *t, struct gt_htable_iterator *it,
		      gt_htable_handler_f handler, void *udata);

#endif // GBTCP_COMMON_HTABLE_H
