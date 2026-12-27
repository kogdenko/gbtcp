// SPDX-License-Identifier: GPL-2.0

#include <errno.h>
#include <limits.h>
#include <string.h>

#include <gbtcp/common/mm.h>
#include <gbtcp/common/allocator.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>

#define GT_MBUF_FREE 0
#define GT_MBUF_ALLOCATED 1
// Duplicate header for allocating aligned memory
#define GT_MBUF_PADDING 2

// Mapping-address hint for the file-backed heap.
#ifdef __linux__
#ifdef __i386__
// On x86 32-bit systems, allocate shared memory outside the area where the
// process stores its heap/stack, to avoid shared memory attach failures.
#define GT_HEAP_HINT ((void *)0x80000000)
#else // __i386__
#define GT_HEAP_HINT NULL
#endif // __i386__
#else // __linux__
#ifdef __LP64__
// FreeBSD places the shared libraries and mmap()s of non-PIE programs in a
// small window above 0x800000000, so a heap mapped there by gbtcpd likely
// overlaps something in the application, and the application fails to attach.
// Map it far away, 1TB below the top of the user space (and the stack)
#define GT_HEAP_HINT ((void *)0x7f0000000000UL)
#else // __LP64__
#define GT_HEAP_HINT NULL
#endif // __LP64__
#endif // __linux__

#define GT_IS_PAGE_ALIGNED(heap, ptr) \
	GT_IS_ALIGNED((unsigned long)(ptr), (heap)->hp_page_size)

#define GT_HEAP_LOCK gt_spinlock_lock(&heap->hp_lock)
#define GT_HEAP_UNLOCK gt_spinlock_unlock(&heap->hp_lock)

#define mb_magic mb_hdr.mbh_magic
#define mb_status mb_hdr.mbh_status
#define mb_order mb_hdr.mbh_order
#define mb_root_order mb_hdr.mbh_root_order
#define mb_owner mb_hdr.mbh_owner

static void
gt_zero_on_grow(void *ptr, unsigned long old_size, unsigned long new_size,
		u8 flags)
{
	if (new_size > old_size && GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset((u8 *)ptr + old_size, 0, new_size - old_size);
	}
}

static struct gt_mbuf *
gt_mbuf_get(void *ptr)
{
	u32 size;
	struct gt_mbuf_header *mh;
	struct gt_mbuf *m;

	mh = (struct gt_mbuf_header *)((u8 *)ptr - sizeof(*mh));
	assert(mh->mbh_magic == GT_MBUF_MAGIC);

	size = gt_pow2(mh->mbh_order);
	m = (struct gt_mbuf *)GT_PTR_ALIGN_DOWN(mh, size);
	assert(&m->mb_hdr == mh || mh->mbh_status == GT_MBUF_PADDING);
	assert(m->mb_magic == GT_MBUF_MAGIC);
	assert(m->mb_order == mh->mbh_order);
	assert(m->mb_status == GT_MBUF_ALLOCATED);
	return m;
}

static unsigned long
gt_mbuf_get_payload_size(void *ptr)
{
	struct gt_mbuf *m;

	m = gt_mbuf_get(ptr);

	return gt_pow2(m->mb_order) - ((u8 *)ptr - (u8 *)m);
}

static void
gt_mbuf_init(struct gt_mbuf *m, int order, int root_order, u16 arena_id)
{
	assert(order <= root_order);
	m->mb_magic = GT_MBUF_MAGIC;
	m->mb_order = order;
	m->mb_root_order = root_order;
	m->mb_status = GT_MBUF_ALLOCATED;
	m->mb_owner = arena_id;
}

static u8
gt_buddy_order_index(struct gt_buddy *buddy, u8 order)
{
	assert(order >= buddy->bud_order_low);
	assert(order <= buddy->bud_order_high);

	return order - buddy->bud_order_low;
}

static void
gt_mbuf_free(struct gt_buddy *buddy, struct gt_mbuf *m)
{
	int i;

	assert(m->mb_status == GT_MBUF_ALLOCATED);

	i = gt_buddy_order_index(buddy, m->mb_order);
	GT_DLIST_INSERT_HEAD(buddy->bud_freelist + i, m, mb_list);
	buddy->bud_nr_free[i]++;
	m->mb_status = GT_MBUF_FREE;
}

static void
gt_mbuf_alloc(struct gt_buddy *buddy, struct gt_mbuf *m)
{
	int i;

	assert(m->mb_status == GT_MBUF_FREE);

	i = gt_buddy_order_index(buddy, m->mb_order);
	assert(buddy->bud_nr_free[i] > 0);

	GT_DLIST_REMOVE(m, mb_list);
	buddy->bud_nr_free[i]--;
	m->mb_status = GT_MBUF_ALLOCATED;
}

typedef int (*gt_mbuf_f)(struct gt_mbuf_header *mh, void *udata);

static int
gt__mbuf_foreach(void *ptr, unsigned long size, gt_mbuf_f fn, void *udata)
{
	int rc;
	u8 *a, *end;
	struct gt_mbuf_header *mh;

	a = ptr;
	end = a + size;

	while (a < end) {
		mh = (struct gt_mbuf_header *)a;

		assert(mh->mbh_magic == GT_MBUF_MAGIC);
		assert(a + gt_pow2(mh->mbh_order) <= end);

		if (mh->mbh_status == GT_MBUF_ALLOCATED) {
			rc = (*fn)(mh, udata);
			if (rc) {
				return rc;
			}
		}

		a += gt_pow2(mh->mbh_order);
	}

	return 0;
}

static int
gt_mbuf_foreach(struct gt_heap *heap, gt_mbuf_f fn, void *udata)
{
	unsigned long size;

	size = (unsigned long)heap->hp_n_pages << GT_PAGE_MBUF_ORDER;

	return gt__mbuf_foreach(heap->hp_buddy_buf, size, fn, udata);
}

// Buddy allocator
// Shrink an allocated block down to `order` by splitting it in half repeatedly
// and releasing the right halves, so the data keeps its address
static void
gt_buddy_shrink(struct gt_buddy *buddy, struct gt_mbuf *m, int order)
{
	u32 size;
	struct gt_mbuf *b;

	assert(m->mb_order >= order);

	while (m->mb_order > order) {
		m->mb_order--;
		size = gt_pow2(m->mb_order);

		b = (struct gt_mbuf *)((u8 *)m + size);
		gt_mbuf_init(b, m->mb_order, m->mb_root_order, m->mb_owner);
		gt_mbuf_free(buddy, b);
	}
}

void
gt_buddy_init(struct gt_buddy *buddy, int order_low, int order_high)
{
	int i;

	assert(order_low <= order_high);
	assert(order_high - order_low <= GT_BUDDY_ORDER_MAX);

	for (i = 0; i < GT_ARRAY_SIZE(buddy->bud_freelist); ++i) {
		gt_dlist_init(buddy->bud_freelist + i);
		buddy->bud_nr_free[i] = 0;
	}

	buddy->bud_allocated_size = 0;
	buddy->bud_order_low = order_low;
	buddy->bud_order_high = order_high;
}

// Donate [ptr, ptr + size) to `buddy` as the largest aligned blocks that fit
// inside it, so merging never runs past either end.
void
gt_buddy_add_memory(struct gt_buddy *buddy, void *ptr, unsigned long size,
		    u16 arena_id)
{
	int order;
	unsigned long a, e;
	struct gt_mbuf *m;

	a = (unsigned long)ptr;
	e = a + size;

	while (a < e) {
		order = buddy->bud_order_low;
		while (order + 1 <= buddy->bud_order_high &&
		       GT_IS_ALIGNED(a, gt_pow2(order + 1)) &&
		       a + gt_pow2(order + 1) <= e) {
			order++;
		}

		m = (struct gt_mbuf *)a;
		gt_mbuf_init(m, order, order, arena_id);
		gt_mbuf_free(buddy, m);

		a += gt_pow2(order);
	}
}

// A block is the left buddy of its pair if it's aligned to the parent's
// size (size << 1).
static u8
gt_buddy_is_left(struct gt_mbuf *m, unsigned long size)
{
	return GT_IS_ALIGNED((unsigned long)m, size << 1);
}

static struct gt_mbuf *
gt_buddy_merge(struct gt_buddy *buddy, struct gt_mbuf *m)
{
	u32 size;
	struct gt_mbuf *b;

	while (m->mb_order < m->mb_root_order) {
		size = gt_pow2(m->mb_order);

		if (gt_buddy_is_left(m, size)) {
			b = (struct gt_mbuf *)((u8 *)m + size);
		} else {
			b = (struct gt_mbuf *)((u8 *)m - size);
		}

		assert(b->mb_magic == GT_MBUF_MAGIC);

		if (b->mb_status == GT_MBUF_FREE &&
		    b->mb_order == m->mb_order) {
			gt_mbuf_alloc(buddy, b);
		} else {
			break;
		}

		if (m > b) {
			m = b;
		}
		m->mb_order++;
	}

	return m;
}

static struct gt_mbuf *
gt__buddy_alloc(struct gt_buddy *buddy, int order)
{
	int i, n;
	struct gt_dlist *head;
	struct gt_mbuf *m;

	if (order < buddy->bud_order_low) {
		order = buddy->bud_order_low;
	}

	m = NULL;
	n = buddy->bud_order_high - buddy->bud_order_low;
	for (i = order - buddy->bud_order_low; i <= n; ++i) {
		head = buddy->bud_freelist + i;
		if (!gt_dlist_is_empty(head)) {
			m = GT_DLIST_FIRST(head, struct gt_mbuf, mb_list);
			break;
		}
	}

	if (m == NULL) {
		return NULL;
	}

	gt_mbuf_alloc(buddy, m);
	gt_buddy_shrink(buddy, m, order);

	buddy->bud_allocated_size += gt_pow2(m->mb_order);

	return m;
}

void *
gt_buddy_alloc(struct gt_buddy *buddy, unsigned long size, unsigned long align,
	       u8 flags)
{
	int order;
	unsigned long mb_size;
	void *ptr;
	struct gt_mbuf *m;
	struct gt_mbuf_header *pad;

	if (align == 0) {
		align = sizeof(struct gt_mbuf_header);
	}
	assert(GT_IS_POW2(align));

	mb_size = gt_roundup_pow2(size + align);
	order = gt_log2(mb_size);

	m = gt__buddy_alloc(buddy, order);
	if (m == NULL) {
		return NULL;
	}

	mb_size = gt_pow2(m->mb_order);

	if (align == sizeof(struct gt_mbuf_header)) {
		ptr = (struct gt_mbuf_header *)m + 1;
	} else {
		ptr = (u8 *)m + align;
		assert(GT_IS_ALIGNED((unsigned long)ptr, align));
		assert((u8 *)ptr + size <= (u8 *)m + mb_size);

		pad = (struct gt_mbuf_header *)ptr - 1;

		pad->mbh_magic = GT_MBUF_MAGIC;
		pad->mbh_order = m->mb_order;
		pad->mbh_root_order = m->mb_root_order;
		pad->mbh_status = GT_MBUF_PADDING;
		pad->mbh_owner = m->mb_owner;
	}

	if (GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset(ptr, 0, size);
	}

	return ptr;
}

// Grow an allocated block up to `order` by absorbing the free buddies on its
// right, so the data keeps its address.
static u8
gt_buddy_expand(struct gt_buddy *buddy, struct gt_mbuf *m, int order)
{
	int i;
	u32 size;
	struct gt_mbuf *b;

	assert(m->mb_status == GT_MBUF_ALLOCATED);

	for (i = m->mb_order; i < order; ++i) {
		if (i == m->mb_root_order) {
			return 0;
		}

		size = gt_pow2(i);

		// Only the left buddy can grow in place: merging into the right
		// one would move the block to the buddy's address
		if (!gt_buddy_is_left(m, size)) {
			return 0;
		}

		b = (struct gt_mbuf *)((u8 *)m + size);
		assert(b->mb_magic == GT_MBUF_MAGIC);

		if (b->mb_status != GT_MBUF_FREE || b->mb_order != i) {
			return 0;
		}
	}

	while (m->mb_order < order) {
		size = gt_pow2(m->mb_order);

		b = (struct gt_mbuf *)((u8 *)m + size);
		gt_mbuf_alloc(buddy, b);

		m->mb_order++;
	}

	return 1;
}

static void *
gt_buddy_resize(struct gt_buddy *buddy, void *ptr, unsigned long size, u8 flags)
{
	int order;
	unsigned long hdr_size, mb_size, old_mb_size, old_size;
	struct gt_mbuf *m;
	struct gt_mbuf_header *pad;

	m = gt_mbuf_get(ptr);

	hdr_size = (u8 *)ptr - (u8 *)m;

	old_mb_size = gt_pow2(m->mb_order);
	old_size = old_mb_size - hdr_size;

	mb_size = gt_roundup_pow2(size + hdr_size);

	order = gt_log2(mb_size);
	if (order < buddy->bud_order_low) {
		order = buddy->bud_order_low;
	}

	if (order > buddy->bud_order_high) {
		return NULL;
	}

	if (order > m->mb_order) {
		if (!gt_buddy_expand(buddy, m, order)) {
			return NULL;
		}
	} else {
		// A no-op when the order does not change
		gt_buddy_shrink(buddy, m, order);
	}

	assert(m->mb_order == order);

	if (hdr_size != sizeof(struct gt_mbuf_header)) {
		// Keep the duplicate header in sync with the new block size
		pad = (struct gt_mbuf_header *)ptr - 1;
		assert(pad->mbh_status == GT_MBUF_PADDING);
		pad->mbh_order = m->mb_order;
	}

	mb_size = gt_pow2(m->mb_order);
	assert(buddy->bud_allocated_size + mb_size >= old_mb_size);
	buddy->bud_allocated_size += mb_size - old_mb_size;

	gt_zero_on_grow(ptr, old_size, size, flags);

	return ptr;
}

static void
gt__buddy_free(struct gt_buddy *buddy, struct gt_mbuf *m)
{
	unsigned long size;

	assert(buddy->bud_allocated_size > 0);

	size = gt_pow2(m->mb_order);

	assert(buddy->bud_allocated_size >= size);
	buddy->bud_allocated_size -= size;

	m = gt_buddy_merge(buddy, m);
	gt_mbuf_free(buddy, m);
}

void
gt_buddy_free(struct gt_buddy *buddy, void *ptr)
{
	struct gt_mbuf *m;

	m = gt_mbuf_get(ptr);
	gt__buddy_free(buddy, m);
}

void *
gt_buddy_realloc(struct gt_buddy *buddy, void *ptr, unsigned long size,
		 u8 flags)
{
	unsigned long old_size;
	void *new_ptr;

	if (size == 0) {
		return NULL;
	}

	if (ptr == NULL) {
		return gt_buddy_alloc(buddy, size, 0, flags);
	}

	new_ptr = gt_buddy_resize(buddy, ptr, size, flags);
	if (new_ptr != NULL) {
		return new_ptr;
	}

	old_size = gt_mbuf_get_payload_size(ptr);

	new_ptr = gt_buddy_alloc(buddy, size, 0, flags);
	if (new_ptr == NULL) {
		return NULL;
	}

	memcpy(new_ptr, ptr, GT_MIN(old_size, size));
	gt_buddy_free(buddy, ptr);

	return new_ptr;
}

// Page allocator
static unsigned long
gt_heap_get_pageindex(struct gt_heap *heap, void *ptr)
{
	unsigned long pageindex, off;

	off = (unsigned long)ptr - heap->hp_pages;
	pageindex = off >> heap->hp_page_order;
	assert(pageindex < heap->hp_n_pages);
	return pageindex;
}

static struct gt_mbuf *
gt_heap_pageindex_to_mbuf(struct gt_heap *heap, unsigned long pageindex)
{
	u8 *slot;

	slot = (u8 *)heap->hp_buddy_buf + (pageindex << GT_PAGE_MBUF_ORDER);

	return (struct gt_mbuf *)slot;
}

static unsigned long
gt_heap_mbuf_to_pageindex(struct gt_heap *heap, struct gt_mbuf *m)
{
	unsigned long pageindex;

	pageindex = ((u8 *)m - (u8 *)heap->hp_buddy_buf) >> GT_PAGE_MBUF_ORDER;

	assert(pageindex < heap->hp_n_pages);

	return pageindex;
}

static void
gt_heap_buddy_init(struct gt_heap *heap)
{
	int order_high;
	unsigned long size, nr_pages_pow2;

	nr_pages_pow2 = gt_roundup_pow2(heap->hp_n_pages);
	order_high = GT_PAGE_MBUF_ORDER + gt_log2(nr_pages_pow2);
	if (order_high > GT_PAGE_MBUF_ORDER + GT_BUDDY_ORDER_MAX) {
		order_high = GT_PAGE_MBUF_ORDER + GT_BUDDY_ORDER_MAX;
	}

	gt_buddy_init(&heap->hp_buddy, GT_PAGE_MBUF_ORDER, order_high);

	size = heap->hp_n_pages << GT_PAGE_MBUF_ORDER;

	gt_buddy_add_memory(&heap->hp_buddy, heap->hp_buddy_buf, size,
			    GT_NR_ARENAS_MAX);
}

static void *
gt_heap_alloc(struct gt_heap *heap, unsigned long size, u16 owner, u8 flags)
{
	int order;
	unsigned long n_pages, pageindex;
	void *ptr;
	struct gt_mbuf *m;

	n_pages = gt_roundup_pow2(GT_DIV_ROUND_UP(size, heap->hp_page_size));
	order = GT_PAGE_MBUF_ORDER + gt_log2(n_pages);

	GT_HEAP_LOCK;

	m = gt__buddy_alloc(&heap->hp_buddy, order);
	if (m == NULL) {
		GT_HEAP_UNLOCK;

		if (GT_FLAG_ISSET(flags, GT_MF_NOFAIL)) {
			gt_die("Failed to allocate %lu pages", n_pages);
		}
		return NULL;
	}

	m->mb_owner = owner;
	((struct gt_page_mbuf *)m)->size = size;

	GT_HEAP_UNLOCK;

	pageindex = gt_heap_mbuf_to_pageindex(heap, m);

	ptr = (void *)(heap->hp_pages + (pageindex << heap->hp_page_order));

	if (GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset(ptr, 0, size);
	}

	return ptr;
}

static void
gt_heap_free(struct gt_heap *heap, void *ptr)
{
	unsigned long pageindex;
	struct gt_mbuf *m;

	pageindex = gt_heap_get_pageindex(heap, ptr);

	GT_HEAP_LOCK;

	m = gt_heap_pageindex_to_mbuf(heap, pageindex);

	gt__buddy_free(&heap->hp_buddy, m);

	GT_HEAP_UNLOCK;
}

int
gt_heap_create(struct gt_logger *logger, struct gt_heap **pheap,
	       const char *path, unsigned long size, unsigned long page_size,
	       unsigned long hdr_size, u16 n_arenas)
{
	int rc, fd, page_order;
	unsigned long pages, n_pages, n_pages_pow2;
	unsigned long buddy_buf, buddy_buf_size, base, end;
	char tmp_path[PATH_MAX];
	struct gt_heap *heap;

	assert(hdr_size >= sizeof(struct gt_heap));

	*pheap = NULL;

	if (page_size < GT_PAGE_SIZE_MIN || page_size > GT_PAGE_SIZE_MAX ||
	    !GT_IS_POW2(page_size)) {
		return -EINVAL;
	}
	page_order = gt_log2(page_size);

	// Build under a temporary name and rename() into place once the heap
	// is fully initialized.
	rc = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
	if (rc < 0 || rc >= (int)sizeof(tmp_path)) {
		return -ENAMETOOLONG;
	}

	size = GT_ROUND_UP(size, GT_SYS_PAGE_SIZE);

	// O_TRUNC + ftruncate() zeroing the heap
	rc = gt_sys_open(logger, tmp_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
	if (rc < 0) {
		return rc;
	}
	fd = rc;

	rc = gt_sys_ftruncate(logger, fd, size);
	if (rc) {
		goto err;
	}
	rc = gt_sys_mmap(logger, (void **)&heap, GT_HEAP_HINT, size,
			 PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (rc) {
		goto err;
	}

	base = (unsigned long)heap;
	end = base + size;

	pages = GT_ROUND_UP(base + hdr_size, page_size);
	while (1) {
		// Too small to fit a single page next to the header and the
		// page buddy
		if (pages + page_size > end) {
			gt_sys_munmap(logger, heap, size);
			rc = -EINVAL;
			goto err;
		}
		n_pages = (end - pages) / page_size;
		n_pages_pow2 = gt_roundup_pow2(n_pages);
		buddy_buf_size = n_pages_pow2 << GT_PAGE_MBUF_ORDER;
		buddy_buf = GT_ROUND_UP(base + hdr_size, buddy_buf_size);
		if (buddy_buf + buddy_buf_size <= pages) {
			break;
		}
		pages += page_size;
	}

	assert(n_pages > 0);
	assert(n_arenas <= GT_NR_ARENAS_MAX);
	assert(GT_IS_ALIGNED(pages, page_size));

	gt_spinlock_init(&heap->hp_lock);

	heap->hp_page_size = page_size;
	heap->hp_page_order = page_order;
	heap->hp_pages = pages;
	heap->hp_buddy_buf = (void *)buddy_buf;
	heap->hp_n_pages = n_pages;

	gt_heap_buddy_init(heap);

	heap->hp_base_addr = (u8 *)base;
	heap->hp_size = size;

	rc = gt_sys_rename(logger, tmp_path, path);
	if (rc < 0) {
		gt_sys_munmap(logger, heap, size);
		goto err;
	}

	// The mapping outlives the fd.
	gt_sys_close(logger, fd);
	*pheap = heap;
	return 0;

err:
	gt_sys_close(logger, fd);
	gt_sys_unlink(logger, tmp_path);
	return rc;
}

int
gt_heap_attach(struct gt_logger *logger, struct gt_heap **pheap,
	       const char *path)
{
	int rc, fd;
	unsigned long size;
	void *addr, *tmp;
	struct gt_heap *heap;

	*pheap = NULL;

	rc = gt_sys_open(logger, path, O_RDWR, 0666);
	if (rc < 0) {
		return rc;
	}
	fd = rc;

	// Bootstrap: map just the heap itself to learn where the full mapping
	// must live, then remap the whole heap at that address.
	rc = gt_sys_mmap(logger, &tmp, NULL, sizeof(*heap), PROT_READ,
			 MAP_SHARED, fd, 0);
	if (rc) {
		goto out;
	}
	heap = tmp;
	addr = heap->hp_base_addr;
	size = heap->hp_size;
	gt_sys_munmap(logger, tmp, sizeof(*heap));

	// MAP_FIXED would silently replace whatever this process already has
	// mapped there. Kernels before 4.17 don't know MAP_FIXED_NOREPLACE and
	// take addr as a hint, so check where the heap actually landed.
	rc = gt_sys_mmap(logger, &tmp, addr, size, PROT_READ | PROT_WRITE,
			 MAP_SHARED | MAP_FIXED_NOREPLACE, fd, 0);
#ifndef __linux__
	// FreeBSD fails MAP_FIXED | MAP_EXCL over a mapping with ENOMEM
	if (rc == -ENOMEM) {
		rc = -EEXIST;
	}
#endif
	if (rc) {
		goto out;
	}
	if (tmp != addr) {
		gt_sys_munmap(logger, tmp, size);
		rc = -EEXIST;
		goto out;
	}

	*pheap = tmp;

out:
	gt_sys_close(logger, fd);
	return rc;
}

u8
gt_heap_is_attached(struct gt_heap *heap)
{
	return heap->hp_base_addr == (u8 *)heap;
}

void
gt_heap_detach(struct gt_logger *logger, struct gt_heap *heap)
{
	assert(gt_heap_is_attached(heap));
	gt_sys_munmap(logger, heap->hp_base_addr, heap->hp_size);
}

struct gt_heap_reclaim_data {
	u16 arena_id;
	struct gt_dlist head;
};

static int
gt_heap_reclaim_mbuf(struct gt_mbuf_header *mh, void *udata)
{
	struct gt_mbuf *m;
	struct gt_heap_reclaim_data *data;

	data = udata;

	if (mh->mbh_owner == data->arena_id) {
		m = (struct gt_mbuf *)mh;
		GT_DLIST_INSERT_HEAD(&data->head, m, mb_list);
	}

	return 0;
}

void
gt_heap_reclaim_arena(struct gt_heap *heap, u16 arena_id)
{
	struct gt_heap_reclaim_data data;
	struct gt_mbuf *m;

	data.arena_id = arena_id;
	gt_dlist_init(&data.head);

	GT_HEAP_LOCK;

	gt_mbuf_foreach(heap, gt_heap_reclaim_mbuf, &data);

	while (!gt_dlist_is_empty(&data.head)) {
		m = GT_DLIST_FIRST(&data.head, struct gt_mbuf, mb_list);
		GT_DLIST_REMOVE(m, mb_list);
		gt__buddy_free(&heap->hp_buddy, m);
	}

	GT_HEAP_UNLOCK;
}

unsigned long
gt_heap_nr_free_pages(struct gt_heap *heap)
{
	unsigned long used;

	// The heap's buddy allocates page mbufs: one per page
	used = GT_READ_ONCE(heap->hp_buddy.bud_allocated_size) >>
	       GT_PAGE_MBUF_ORDER;
	if (used >= heap->hp_n_pages) {
		return 0;
	}
	return heap->hp_n_pages - used;
}

unsigned int
gt_heap_free_percent(struct gt_heap *heap)
{
	return 100 * gt_heap_nr_free_pages(heap) / heap->hp_n_pages;
}

void
gt_arena_init(struct gt_arena *arena, struct gt_heap *heap, u16 id)
{
	assert(heap != NULL);

	arena->arn_heap = heap;
	arena->arn_id = id;

	gt_buddy_init(&arena->arn_buddy, GT_ALLOC_ORDER_LOW,
		      heap->hp_page_order);
}

void
gt_arena_deinit(struct gt_arena *arena)
{
	int i;
	struct gt_dlist *head;
	struct gt_buddy *buddy;
	struct gt_mbuf *m;

	buddy = &arena->arn_buddy;

	// Memory leak detection
	assert(buddy->bud_allocated_size == 0);

	i = gt_buddy_order_index(buddy, arena->arn_heap->hp_page_order);
	head = buddy->bud_freelist + i;

	while (!gt_dlist_is_empty(head)) {
		m = GT_DLIST_FIRST(head, struct gt_mbuf, mb_list);
		gt_mbuf_alloc(&arena->arn_buddy, m);
		gt_heap_free(arena->arn_heap, m);
	}
}

void *
gt_arena_alloc(struct gt_arena *arena, unsigned long size, u8 flags)
{
	return gt_arena_memalign(arena, size, sizeof(struct gt_mbuf_header),
				 flags);
}

void *
gt_arena_memalign(struct gt_arena *arena, unsigned long size,
		  unsigned long align, u8 flags)
{
	unsigned long mb_size;
	void *ptr;
	struct gt_heap *heap;
	struct gt_mbuf *m;

	heap = arena->arn_heap;

	assert(align >= sizeof(struct gt_mbuf_header));
	assert(GT_IS_POW2(align));
	assert(align <= heap->hp_page_size);

	if (size == 0) {
		return NULL;
	}

	mb_size = gt_roundup_pow2(size + align);

	if (mb_size >= heap->hp_page_size) {
		ptr = gt_heap_alloc(heap, size, arena->arn_id, flags);
	} else {
		ptr = gt_buddy_alloc(&arena->arn_buddy, size, align, flags);
		if (ptr != NULL) {
			return ptr;
		}

		// No suitable free block: take a page from the heap,
		// give it to the buddy allocator and retry
		m = gt_heap_alloc(heap, heap->hp_page_size, arena->arn_id,
				  flags & ~GT_MF_ZERO);
		if (m == NULL) {
			return NULL;
		}

		gt_mbuf_init(m, heap->hp_page_order, heap->hp_page_order,
			     arena->arn_id);
		gt_mbuf_free(&arena->arn_buddy, m);

		ptr = gt_buddy_alloc(&arena->arn_buddy, size, align, flags);
	}

	return ptr;
}

void *
gt_arena_realloc(struct gt_arena *arena, void *ptr, unsigned long size,
		 u8 flags)
{
	int n, order;
	unsigned long mb_size, old_size, pageindex;
	void *new_ptr;
	struct gt_heap *heap;
	struct gt_mbuf *m;

	if (ptr == NULL) {
		return gt_arena_alloc(arena, size, flags);
	}

	if (size == 0) {
		return NULL;
	}

	heap = arena->arn_heap;

	if (GT_IS_PAGE_ALIGNED(heap, ptr)) {
		pageindex = gt_heap_get_pageindex(heap, ptr);
		m = gt_heap_pageindex_to_mbuf(heap, pageindex);
		assert(m->mb_owner == arena->arn_id);

		old_size = ((struct gt_page_mbuf *)m)->size;

		n = GT_DIV_ROUND_UP(size, heap->hp_page_size);
		order = GT_PAGE_MBUF_ORDER + gt_log2(gt_roundup_pow2(n));

		mb_size = gt_roundup_pow2(size + sizeof(struct gt_mbuf_header));
		if (mb_size > heap->hp_page_size && order == m->mb_order) {
			gt_zero_on_grow(ptr, old_size, size, flags);

			((struct gt_page_mbuf *)m)->size = size;

			return ptr;
		}
	} else {
		assert(gt_mbuf_get(ptr)->mb_owner == arena->arn_id);

		old_size = gt_mbuf_get_payload_size(ptr);

		new_ptr = gt_buddy_resize(&arena->arn_buddy, ptr, size, flags);
		if (new_ptr != NULL) {
			return new_ptr;
		}
	}

	new_ptr = gt_arena_alloc(arena, size, flags);
	if (new_ptr == NULL) {
		return NULL;
	}

	memcpy(new_ptr, ptr, GT_MIN(old_size, size));
	gt_arena_free(arena, ptr);

	return new_ptr;
}

void
gt__arena_free(struct gt_arena *arena, void *ptr)
{
	int i;
	unsigned long pageindex;
	struct gt_dlist *head;
	struct gt_buddy *buddy;
	struct gt_heap *heap;
	struct gt_mbuf *m;

	if (ptr == NULL) {
		return;
	}

	heap = arena->arn_heap;
	buddy = &arena->arn_buddy;

	if (GT_IS_PAGE_ALIGNED(heap, ptr)) {
		pageindex = gt_heap_get_pageindex(heap, ptr);
		m = gt_heap_pageindex_to_mbuf(heap, pageindex);
	} else {
		m = gt_mbuf_get(ptr);
	}

	if (m->mb_owner != arena->arn_id) {
		return;
	}

	if (GT_IS_PAGE_ALIGNED(heap, ptr)) {
		gt_heap_free(heap, ptr);
	} else {
		gt_buddy_free(buddy, ptr);

		// A fully-merged page is unused. Release it back, but keep
		// one page cached to avoid frequent page (de)allocation.
		i = gt_buddy_order_index(buddy, heap->hp_page_order);
		if (buddy->bud_nr_free[i] >= 2) {
			head = buddy->bud_freelist + i;
			m = GT_DLIST_FIRST(head, struct gt_mbuf, mb_list);
			gt_mbuf_alloc(buddy, m);
			gt_heap_free(heap, m);
		}
	}
}

// Slab allocator
// Objects of one size cut out of whole heap pages. A free object holds the
// free list node itself. Pages stay with the slab until gt_slab_deinit().
// The slab tracks its pages through their heap mbufs, which are unused while a
// page is allocated, so a page keeps all of its room for objects. Reclaiming
// the arena takes the slab pages too, after that the slab is gone
void
gt_slab_init(struct gt_slab *slab, struct gt_arena *arena, u32 obj_size,
	     u32 align)
{
	assert(arena != NULL);

	if (align < sizeof(void *)) {
		align = sizeof(void *);
	}
	assert(GT_IS_POW2(align));

	// Heap pages are page aligned, so a stride that is a multiple of align
	// keeps every object aligned
	obj_size = GT_MAX(obj_size, sizeof(struct gt_dlist));
	obj_size = GT_ROUND_UP(obj_size, align);
	assert(obj_size <= arena->arn_heap->hp_page_size);

	slab->slab_heap = arena->arn_heap;
	slab->slab_owner = arena->arn_id;
	slab->slab_obj_size = obj_size;
	slab->slab_nr_used = 0;
	slab->slab_nr_free = 0;
	gt_dlist_init(&slab->slab_freelist);
	gt_dlist_init(&slab->slab_pages);
}

void
gt_slab_deinit(struct gt_slab *slab)
{
	struct gt_heap *heap;
	struct gt_mbuf *m;

	// Memory leak detection
	assert(slab->slab_nr_used == 0);

	heap = slab->slab_heap;

	GT_HEAP_LOCK;

	while (!gt_dlist_is_empty(&slab->slab_pages)) {
		m = GT_DLIST_FIRST(&slab->slab_pages, struct gt_mbuf, mb_list);
		GT_DLIST_REMOVE(m, mb_list);
		gt__buddy_free(&heap->hp_buddy, m);
	}

	GT_HEAP_UNLOCK;

	// Every free object lived in those pages
	gt_dlist_init(&slab->slab_freelist);
	slab->slab_nr_free = 0;
}

// Take a page from the heap and cut it into objects, in address order
static int
gt_slab_grow(struct gt_slab *slab)
{
	u8 *page, *obj, *end;
	struct gt_heap *heap;
	struct gt_mbuf *m;

	heap = slab->slab_heap;

	page = gt_heap_alloc(heap, heap->hp_page_size, slab->slab_owner, 0);
	if (page == NULL) {
		return -ENOMEM;
	}

	m = gt_heap_pageindex_to_mbuf(heap, gt_heap_get_pageindex(heap, page));
	GT_DLIST_INSERT_HEAD(&slab->slab_pages, m, mb_list);

	end = page + heap->hp_page_size;
	for (obj = page; obj + slab->slab_obj_size <= end;
	     obj += slab->slab_obj_size) {
		gt_dlist_insert_tail(&slab->slab_freelist,
				     (struct gt_dlist *)obj);
		slab->slab_nr_free++;
	}

	return 0;
}

void *
gt_slab_alloc(struct gt_slab *slab)
{
	struct gt_dlist *obj;

	if (gt_dlist_is_empty(&slab->slab_freelist)) {
		if (gt_slab_grow(slab)) {
			return NULL;
		}
	}

	obj = slab->slab_freelist.dls_next;
	gt_dlist_remove(obj);
	slab->slab_nr_used++;
	slab->slab_nr_free--;

	return obj;
}

void
gt_slab_free(struct gt_slab *slab, void *obj)
{
	unsigned long pageindex, offset;
	struct gt_heap *heap;
	struct gt_mbuf *m;

	if (obj == NULL) {
		return;
	}

	heap = slab->slab_heap;

	// The object must start a slot on a page this arena owns
	pageindex = gt_heap_get_pageindex(heap, obj);
	m = gt_heap_pageindex_to_mbuf(heap, pageindex);
	assert(m->mb_owner == slab->slab_owner);
	offset = (unsigned long)obj & (heap->hp_page_size - 1);
	assert(offset % slab->slab_obj_size == 0);

	assert(slab->slab_nr_used > 0);
	slab->slab_nr_used--;
	slab->slab_nr_free++;

	// LIFO: the next allocation gets the object that is still in cache
	gt_dlist_insert_head(&slab->slab_freelist, obj);
}
