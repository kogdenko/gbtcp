// SPDX-License-Identifier: GPL-2.0

#include <assert.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>

void *
gt_malloc(struct gt_allocator *alloc, unsigned long size, u8 flags)
{
	return (*alloc->alloc_malloc)(alloc, size, flags);
}

void *
gt_memalign(struct gt_allocator *alloc, unsigned long size, unsigned long align,
	    u8 flags)
{
	return (*alloc->alloc_memalign)(alloc, size, align, flags);
}

void *
gt_realloc(struct gt_allocator *alloc, void *ptr, unsigned long size, u8 flags)
{
	return (*alloc->alloc_realloc)(alloc, ptr, size, flags);
}

void
gt_free_internal(struct gt_allocator *alloc, void *ptr)
{
	if (ptr != NULL) {
		(*alloc->alloc_free)(alloc, ptr);
	}
}

void *
gt_memdup(struct gt_allocator *alloc, const void *ptr, unsigned long size)
{
	void *cp;

	// gt_arena_alloc() only guarantees 4-byte alignment; duplicated structs
	// need natural alignment.
	cp = gt_memalign(alloc, size, sizeof(void *), 0);
	if (cp != NULL) {
		memcpy(cp, ptr, size);
	}
	return cp;
}

char *
gt_strdup(struct gt_allocator *alloc, const char *s)
{
	return gt_memdup(alloc, s, strlen(s) + 1);
}

char *
gt_strndup(struct gt_allocator *alloc, const char *s, unsigned long n)
{
	unsigned long len;
	char *cp;

	len = strnlen(s, n);
	cp = gt_memalign(alloc, len + 1, sizeof(void *), 0);
	if (cp != NULL) {
		memcpy(cp, s, len);
		cp[len] = '\0';
	}
	return cp;
}

static void *
gt_bump_allocator_memalign(struct gt_allocator *alloc, unsigned long size,
			   unsigned long align, u8 flags)
{
	unsigned long addr, off;
	struct gt_bump_allocator *a;

	a = container_of(alloc, struct gt_bump_allocator, bpa_base);

	assert(align && GT_IS_POW2(align));

	if (size == 0) {
		return NULL;
	}

	addr = GT_ALIGN((unsigned long)a->bpa_buf + a->bpa_mark, align);
	off = addr - (unsigned long)a->bpa_buf;
	if (off > a->bpa_size || size > a->bpa_size - off) {
		if (GT_FLAG_ISSET(flags, GT_MF_NOFAIL)) {
			gt_die("No Memory");
		}
		return NULL;
	}
	a->bpa_mark = off + size;
	a->bpa_last = off;

	if (GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset((void *)addr, 0, size);
	}

	return (void *)addr;
}

static void *
gt_bump_allocator_malloc(struct gt_allocator *alloc, unsigned long size,
			 u8 flags)
{
	return gt_bump_allocator_memalign(alloc, size, GT_BUMP_ALLOCATOR_ALIGN,
					  flags);
}

static void *
gt_bump_allocator_realloc(struct gt_allocator *alloc, void *ptr,
			  unsigned long size, u8 flags)
{
	unsigned long off, n;
	void *new_ptr;
	struct gt_bump_allocator *a;

	a = container_of(alloc, struct gt_bump_allocator, bpa_base);

	assert(!GT_FLAG_ISSET(flags, GT_MF_ZERO));

	if (ptr == NULL) {
		return gt_bump_allocator_malloc(alloc, size, flags);
	}
	if (size == 0) {
		return NULL;
	}

	// The most recent block has nothing after it, so it grows in place
	off = (unsigned long)ptr - (unsigned long)a->bpa_buf;
	if (off == a->bpa_last && size <= a->bpa_size - off) {
		a->bpa_mark = off + size;
		return ptr;
	}

	n = GT_MIN(size, a->bpa_mark - off);
	new_ptr = gt_bump_allocator_malloc(alloc, size, flags);
	if (new_ptr != NULL) {
		memcpy(new_ptr, ptr, n);
	}
	return new_ptr;
}

static void
gt_bump_allocator_free(struct gt_allocator *alloc, void *ptr)
{
	GT_UNUSED(alloc);
	GT_UNUSED(ptr);
}

void
gt_bump_allocator_init(struct gt_bump_allocator *alloc, void *buf,
		       unsigned long size)
{
	alloc->bpa_base.alloc_malloc = gt_bump_allocator_malloc;
	alloc->bpa_base.alloc_memalign = gt_bump_allocator_memalign;
	alloc->bpa_base.alloc_free = gt_bump_allocator_free;
	alloc->bpa_base.alloc_realloc = gt_bump_allocator_realloc;
	alloc->bpa_buf = buf;
	alloc->bpa_size = size;
	gt_bump_allocator_reset(alloc);
}

void
gt_bump_allocator_reset(struct gt_bump_allocator *alloc)
{
	alloc->bpa_mark = 0;
	// No block yet
	alloc->bpa_last = ~0ul;
}

static void *
gt_buddy_allocator_malloc(struct gt_allocator *alc, unsigned long size,
			  u8 flags)
{
	struct gt_buddy_allocator *a;

	a = container_of(alc, struct gt_buddy_allocator, ba_base);
	return gt_buddy_alloc(&a->ba_buddy, size, 0, flags);
}

static void *
gt_buddy_allocator_memalign(struct gt_allocator *alc, unsigned long size,
			    unsigned long align, u8 flags)
{
	struct gt_buddy_allocator *a;

	a = container_of(alc, struct gt_buddy_allocator, ba_base);
	return gt_buddy_alloc(&a->ba_buddy, size, align, flags);
}

static void
gt_buddy_allocator_free(struct gt_allocator *alc, void *ptr)
{
	struct gt_buddy_allocator *a;

	a = container_of(alc, struct gt_buddy_allocator, ba_base);
	if (ptr != NULL) {
		gt_buddy_free(&a->ba_buddy, ptr);
	}
}

static void *
gt_buddy_allocator_realloc(struct gt_allocator *alc, void *ptr,
			   unsigned long size, u8 flags)
{
	struct gt_buddy_allocator *a;

	a = container_of(alc, struct gt_buddy_allocator, ba_base);
	return gt_buddy_realloc(&a->ba_buddy, ptr, size, flags);
}

void
gt_buddy_allocator_init(struct gt_buddy_allocator *alc, void *mem,
			unsigned long size)
{
	int order_high;

	alc->ba_base.alloc_malloc = gt_buddy_allocator_malloc;
	alc->ba_base.alloc_memalign = gt_buddy_allocator_memalign;
	alc->ba_base.alloc_free = gt_buddy_allocator_free;
	alc->ba_base.alloc_realloc = gt_buddy_allocator_realloc;

	order_high = gt_log2(size);
	if (order_high > GT_ALLOC_ORDER_LOW + GT_BUDDY_ORDER_MAX) {
		order_high = GT_ALLOC_ORDER_LOW + GT_BUDDY_ORDER_MAX;
	}

	assert(GT_IS_ALIGNED((unsigned long)mem, gt_pow2(order_high)));

	gt_buddy_init(&alc->ba_buddy, GT_ALLOC_ORDER_LOW, order_high);
	gt_buddy_add_memory(&alc->ba_buddy, mem, size, GT_NR_ARENAS_MAX);
}

static void *
gt_user_allocator_memalign(struct gt_allocator *alc, unsigned long size,
			   unsigned long align, u8 flags)
{
	int rc;
	void *ptr;

	GT_UNUSED(alc);

	if (size == 0) {
		return NULL;
	}

	rc = posix_memalign(&ptr, align, size);
	if (rc) {
		return NULL;
	}
	if (GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset(ptr, 0, size);
	}
	return ptr;
}

static void *
gt_user_allocator_malloc(struct gt_allocator *alc, unsigned long size, u8 flags)
{
	return gt_user_allocator_memalign(alc, size, GT_L1_CACHE_BYTES, flags);
}

static void
gt_user_allocator_free(struct gt_allocator *alc, void *ptr)
{
	GT_UNUSED(alc);

	free(ptr);
}

static void *
gt_user_allocator_realloc(struct gt_allocator *alc, void *ptr,
			  unsigned long size, u8 flags)
{
	GT_UNUSED(alc);

	assert(!GT_FLAG_ISSET(flags, GT_MF_ZERO));

	if (size == 0) {
		return NULL;
	}
	return realloc(ptr, size);
}

static struct gt_allocator gt_user_allocator = {
	.alloc_malloc = gt_user_allocator_malloc,
	.alloc_memalign = gt_user_allocator_memalign,
	.alloc_free = gt_user_allocator_free,
	.alloc_realloc = gt_user_allocator_realloc,
};

struct gt_allocator *
gt_get_user_allocator(void)
{
	return &gt_user_allocator;
}
