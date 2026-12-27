// SPDX-License-Identifier: GPL-2.0

#ifndef GBTCP_COMMON_ALLOCATOR_H
#define GBTCP_COMMON_ALLOCATOR_H

#include <gbtcp/common/mm.h>
#include <gbtcp/common/types.h>
#include <gbtcp/common/vector.h>

#define GT_MF_ZERO (1 << 0)
#define GT_MF_NOFAIL (1 << 1)

struct gt_allocator {
	void *(*alloc_malloc)(struct gt_allocator *alloc, unsigned long size,
			      u8 flags);
	void *(*alloc_memalign)(struct gt_allocator *alloc, unsigned long size,
				unsigned long align, u8 flags);
	void (*alloc_free)(struct gt_allocator *alloc, void *ptr);
	void *(*alloc_realloc)(struct gt_allocator *alloc, void *ptr,
			       unsigned long size, u8 flags);
};

void *gt_malloc(struct gt_allocator *alloc, unsigned long size, u8 flags);
void *gt_memalign(struct gt_allocator *alloc, unsigned long size,
		  unsigned long align, u8 flags);
void *gt_realloc(struct gt_allocator *alloc, void *ptr, unsigned long size,
		 u8 flags);
void gt_free_internal(struct gt_allocator *alloc, void *ptr);
#define gt_free(alloc, p) \
	({ \
		typeof(&(p)) p_ = &(p); \
		gt_free_internal(alloc, *p_); \
		*p_ = NULL; \
	})

void *gt_memdup(struct gt_allocator *alloc, const void *ptr,
		unsigned long size);
char *gt_strdup(struct gt_allocator *alloc, const char *s);
char *gt_strndup(struct gt_allocator *alloc, const char *s, unsigned long n);

#define GT_BUMP_ALLOCATOR_ALIGN (2 * sizeof(unsigned long))

struct gt_bump_allocator {
	struct gt_allocator bpa_base;
	u8 *bpa_buf;
	unsigned long bpa_size;
	unsigned long bpa_mark;
	// Offset of the most recent block
	unsigned long bpa_last;
};

void gt_bump_allocator_init(struct gt_bump_allocator *alloc, void *buf,
			    unsigned long size);
void gt_bump_allocator_reset(struct gt_bump_allocator *alloc);

struct gt_buddy_allocator {
	struct gt_allocator ba_base;
	struct gt_buddy ba_buddy;
};

struct gt_allocator *gt_get_user_allocator(void);

void gt_buddy_allocator_init(struct gt_buddy_allocator *alc, void *mem,
			     unsigned long size);

#endif // GBTCP_COMMON_ALLOCATOR_H
