// SPDX-License-Identifier: LGPL-2.1-only

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <common/allocator.h>
#include <common/mm.h>
#include <common/sys.h>
#include <common/vector.h>

// Fixed in bytes, not pages: with big pages it still holds the few page runs
// the tests take, with small ones every block of the random walk
#define TEST_HEAP_SIZE (32 * 1024 * 1024)

#define TEST_PAGE_SIZE (2 * 1024 * 1024)

// Deliberately larger than struct gt_heap, so a test can check that the room
// the caller reserved for its own header comes up zeroed too
#define TEST_HDR_SIZE (sizeof(struct gt_heap) + GT_SYS_PAGE_SIZE)

// Number of blocks juggled by the realloc tests
#define TEST_N_BLOCKS 64

#define TEST_BUMP_SIZE 256

struct test_arena {
	struct gt_heap *heap;
	struct gt_arena arena;
};

static char test_path[PATH_MAX - 8];
static char test_tmp_path[PATH_MAX];

static u8 test_bump_mem[TEST_BUMP_SIZE + 1] __attribute__((aligned(64)));

static int
setup(void **state)
{
	unlink(test_path);
	unlink(test_tmp_path);
	return 0;
}

static int
teardown(void **state)
{
	unlink(test_path);
	unlink(test_tmp_path);
	return 0;
}

static int
setup_arena(void **state)
{
	struct test_arena *tc;

	unlink(test_path);
	unlink(test_tmp_path);

	tc = malloc(sizeof(*tc));
	assert_non_null(tc);

	assert_int_equal(gt_heap_create(NULL, &tc->heap, test_path,
					TEST_HEAP_SIZE, TEST_PAGE_SIZE,
					sizeof(struct gt_heap), 1),
			 0);
	gt_arena_init(&tc->arena, tc->heap, 0);

	*state = tc;
	return 0;
}

static int
teardown_arena(void **state)
{
	struct test_arena *tc;

	tc = *state;

	// Asserts that every block the test made was given back
	gt_arena_deinit(&tc->arena);
	gt_heap_detach(NULL, tc->heap);
	free(tc);

	unlink(test_path);
	unlink(test_tmp_path);
	return 0;
}

// The heap keeps no free-page counter: the page buddy's own accounting is the
// only record. It counts mirror bytes, and one mirror slot is one page
static int
free_pages(struct gt_heap *heap)
{
	return heap->hp_n_pages -
	       (int)(heap->hp_buddy.bud_allocated_size >> GT_PAGE_MBUF_ORDER);
}

static void
fill_pattern(void *ptr, unsigned long size, u8 seed)
{
	unsigned long i;
	u8 *p;

	p = ptr;
	for (i = 0; i < size; ++i) {
		p[i] = (u8)(seed + i);
	}
}

static void
check_pattern(void *ptr, unsigned long size, u8 seed)
{
	unsigned long i;
	u8 *p;

	p = ptr;
	for (i = 0; i < size; ++i) {
		if (p[i] != (u8)(seed + i)) {
			fail_msg("data lost at %lu of %lu: %u != %u", i, size,
				 p[i], (u8)(seed + i));
		}
	}
}

static void
check_zeroed(void *ptr, unsigned long size, const char *what)
{
	unsigned long i;
	u8 *p;

	p = ptr;
	for (i = 0; i < size; ++i) {
		if (p[i] != 0) {
			fail_msg("%s not zeroed at %lu of %lu: %u", what, i,
				 size, p[i]);
		}
	}
}

static void
test_heap_create_basic(void **state)
{
	struct gt_heap *heap;
	struct stat st;

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_HEAP_SIZE,
					TEST_PAGE_SIZE, sizeof(struct gt_heap),
					1),
			 0);

	assert_non_null(heap);

	// Heap identity is persisted for attach()
	assert_int_equal((uintptr_t)heap->hp_base_addr, (uintptr_t)heap);
	assert_int_equal(heap->hp_size, TEST_HEAP_SIZE);
	assert_int_equal(heap->hp_page_size, TEST_PAGE_SIZE);
	assert_int_equal(gt_pow2(heap->hp_page_order), TEST_PAGE_SIZE);

	// Page memory starts on a page boundary after the header
	assert_int_equal(heap->hp_pages % heap->hp_page_size, 0);
	assert_true(heap->hp_pages > (uintptr_t)heap);

	// All pages are free; page count matches the room after the header
	assert_true(heap->hp_n_pages > 0);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);
	assert_int_equal(heap->hp_n_pages, ((uintptr_t)heap->hp_base_addr +
					    TEST_HEAP_SIZE - heap->hp_pages) /
						   heap->hp_page_size);

	// Backing file is renamed into place and has the full size
	assert_int_equal(stat(test_path, &st), 0);
	assert_int_equal(st.st_size, TEST_HEAP_SIZE);
	assert_int_equal(access(test_tmp_path, F_OK), -1);

	// The mapping is writable end to end
	memset((void *)heap->hp_pages, 0xa5,
	       (size_t)heap->hp_n_pages * heap->hp_page_size);

	gt_heap_detach(NULL, heap);
}

static void
test_heap_create_bad_path(void **state)
{
	struct gt_heap *heap;

	assert_true(gt_heap_create(NULL, &heap, "/nonexistent-dir/heap",
				   TEST_HEAP_SIZE, TEST_PAGE_SIZE,
				   sizeof(struct gt_heap), 1) < 0);
	assert_null(heap);
}

// A page size outside [GT_PAGE_SIZE_MIN, GT_PAGE_SIZE_MAX] or not a power of
// two is refused before anything is created on disk; the limits themselves
// are valid
static void
test_heap_create_page_size(void **state)
{
	int i;
	struct gt_heap *heap;
	unsigned long bad[] = {
		0,
		3 * GT_PAGE_SIZE_MIN,
		GT_PAGE_SIZE_MIN / 2,
		GT_PAGE_SIZE_MAX * 2,
	};
	unsigned long good[] = {
		GT_PAGE_SIZE_MIN,
		GT_PAGE_SIZE_MAX,
	};

	for (i = 0; i < GT_ARRAY_SIZE(bad); ++i) {
		assert_int_equal(gt_heap_create(NULL, &heap, test_path,
						TEST_HEAP_SIZE, bad[i],
						sizeof(struct gt_heap), 1),
				 -EINVAL);
		assert_null(heap);
		assert_int_equal(access(test_tmp_path, F_OK), -1);
		assert_int_equal(access(test_path, F_OK), -1);
	}

	for (i = 0; i < GT_ARRAY_SIZE(good); ++i) {
		assert_int_equal(gt_heap_create(NULL, &heap, test_path,
						TEST_HEAP_SIZE, good[i],
						sizeof(struct gt_heap), 1),
				 0);
		assert_int_equal(heap->hp_page_size, good[i]);
		gt_heap_detach(NULL, heap);
	}
}

// A heap with no room for a single page after its header is refused, and
// leaves nothing behind on disk
static void
test_heap_create_too_small(void **state)
{
	struct gt_heap *heap;

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_PAGE_SIZE,
					TEST_PAGE_SIZE, sizeof(struct gt_heap),
					1),
			 -EINVAL);
	assert_null(heap);
	assert_int_equal(access(test_tmp_path, F_OK), -1);
	assert_int_equal(access(test_path, F_OK), -1);
}

static u8 mock_mmap_enabled;

// gt_sys_mmap() calls libc's mmap() directly, so the test interposes it: an
// executable's definition comes first in symbol lookup
void *
mmap(void *addr, size_t size, int prot, int flags, int fd, off_t offset)
{
	static __typeof__(mmap) *libc_mmap;

	if (mock_mmap_enabled) {
		check_expected(size);
		errno = mock_type(int);
		return MAP_FAILED;
	}
	if (libc_mmap == NULL) {
		libc_mmap = dlsym(RTLD_NEXT, "mmap");
		assert_non_null(libc_mmap);
	}
	return (*libc_mmap)(addr, size, prot, flags, fd, offset);
}

static void
test_heap_create_mmap_fail(void **state)
{
	struct gt_heap *heap;

	mock_mmap_enabled = 1;
	expect_value(mmap, size, TEST_HEAP_SIZE);
	will_return(mmap, ENOMEM);

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_HEAP_SIZE,
					TEST_PAGE_SIZE, sizeof(struct gt_heap),
					1),
			 -ENOMEM);
	mock_mmap_enabled = 0;

	assert_null(heap);

	// The temporary file must not leak and the final path must not appear
	assert_int_equal(access(test_tmp_path, F_OK), -1);
	assert_int_equal(access(test_path, F_OK), -1);
}

// A crashed run can leave a full-size .tmp file behind. Nothing memsets the
// heap, so gt_heap_create() has to open that file with O_TRUNC: ftruncate()
// then grows it from empty and the whole mapping reads as zeroes. Without the
// O_TRUNC the stale bytes show through and every page comes up dirty
static void
test_heap_create_stale_tmpfile(void **state)
{
	int fd;
	u8 *garbage;
	struct gt_heap *heap;

	garbage = malloc(TEST_HEAP_SIZE);
	assert_non_null(garbage);
	memset(garbage, 0xff, TEST_HEAP_SIZE);

	fd = open(test_tmp_path, O_CREAT | O_RDWR, 0666);
	assert_true(fd >= 0);
	assert_int_equal(write(fd, garbage, TEST_HEAP_SIZE), TEST_HEAP_SIZE);
	assert_int_equal(close(fd), 0);
	free(garbage);

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_HEAP_SIZE,
					TEST_PAGE_SIZE, TEST_HDR_SIZE, 1),
			 0);
	assert_non_null(heap);

	// Pages come out of gt_heap_alloc() untouched unless GT_MF_ZERO is
	// asked for, so they have to be clean already
	check_zeroed((void *)heap->hp_pages,
		     (unsigned long)heap->hp_n_pages << heap->hp_page_order,
		     "page memory");

	// The caller's header area past struct gt_heap is nobody's to write
	check_zeroed((u8 *)heap + sizeof(*heap), TEST_HDR_SIZE - sizeof(*heap),
		     "caller header");

	gt_heap_detach(NULL, heap);
}

// The heap has to come back at the creator's address. If the process already
// has something mapped inside that range, attaching must fail and leave it
// alone instead of mapping the heap over it
static void
test_heap_attach_occupied(void **state)
{
	u8 *addr, *other;
	struct gt_heap *heap;

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_HEAP_SIZE,
					TEST_PAGE_SIZE, sizeof(struct gt_heap),
					1),
			 0);
	addr = heap->hp_base_addr;
	gt_heap_detach(NULL, heap);

	other = mmap(addr + TEST_HEAP_SIZE / 2, GT_SYS_PAGE_SIZE,
		     PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	assert_ptr_equal(other, addr + TEST_HEAP_SIZE / 2);
	fill_pattern(other, GT_SYS_PAGE_SIZE, 0x77);

	assert_int_equal(gt_heap_attach(NULL, &heap, test_path), -EEXIST);
	assert_null(heap);
	check_pattern(other, GT_SYS_PAGE_SIZE, 0x77);

	assert_int_equal(munmap(other, GT_SYS_PAGE_SIZE), 0);

	// With the range free again the heap lands where it was created
	assert_int_equal(gt_heap_attach(NULL, &heap, test_path), 0);
	assert_ptr_equal(heap, addr);
	assert_int_equal(heap->hp_size, TEST_HEAP_SIZE);
	gt_heap_detach(NULL, heap);
}

// Walk a block up and down the whole slab range. Data must survive every step,
// and the block must mostly grow where it stands instead of being copied
static void
test_realloc_grow_shrink(void **state)
{
	int n_in_place;
	unsigned long size, prev;
	void *ptr, *new_ptr;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	n_in_place = 0;
	prev = 8;
	ptr = gt_arena_alloc(arena, prev, 0);
	assert_non_null(ptr);
	fill_pattern(ptr, prev, 0x11);

	for (size = 16; size < 4 * heap->hp_page_size; size *= 2) {
		new_ptr = gt_arena_realloc(arena, ptr, size, 0);
		assert_non_null(new_ptr);
		check_pattern(new_ptr, prev, 0x11);
		n_in_place += (new_ptr == ptr);
		ptr = new_ptr;
		fill_pattern(ptr, size, 0x11);
		prev = size;
	}

	for (size /= 2; size >= 8; size /= 2) {
		new_ptr = gt_arena_realloc(arena, ptr, size, 0);
		assert_non_null(new_ptr);
		check_pattern(new_ptr, GT_MIN(size, prev), 0x11);
		n_in_place += (new_ptr == ptr);
		ptr = new_ptr;
		prev = size;
	}

	assert_true(n_in_place > 0);

	gt_arena_free(arena, ptr);
}

// With every neighbour taken, expansion has to fail and fall back to copying;
// freeing every second block then opens a right buddy to grow into
static void
test_realloc_fragmented(void **state)
{
	int i;
	void *p[TEST_N_BLOCKS], *new_ptr;
	struct gt_arena *arena;

	arena = &((struct test_arena *)*state)->arena;

	for (i = 0; i < TEST_N_BLOCKS; ++i) {
		p[i] = gt_arena_alloc(arena, 64, 0);
		assert_non_null(p[i]);
		fill_pattern(p[i], 64, (u8)i);
	}

	for (i = 0; i < TEST_N_BLOCKS; ++i) {
		new_ptr = gt_arena_realloc(arena, p[i], 200, 0);
		assert_non_null(new_ptr);
		check_pattern(new_ptr, 64, (u8)i);
		p[i] = new_ptr;
		fill_pattern(p[i], 200, (u8)i);
	}

	for (i = 0; i < TEST_N_BLOCKS; ++i) {
		check_pattern(p[i], 200, (u8)i);
	}

	for (i = 1; i < TEST_N_BLOCKS; i += 2) {
		gt_arena_free(arena, p[i]);
	}
	for (i = 0; i < TEST_N_BLOCKS; i += 2) {
		new_ptr = gt_arena_realloc(arena, p[i], 500, 0);
		assert_non_null(new_ptr);
		check_pattern(new_ptr, 200, (u8)i);
		p[i] = new_ptr;
	}
	for (i = 0; i < TEST_N_BLOCKS; i += 2) {
		gt_arena_free(arena, p[i]);
	}
}

// An aligned block carries a duplicate header that realloc must keep in sync
// with the block order, otherwise gt_arena_free() lands on the wrong block.
// Note that a block only keeps its alignment while it is not moved: a block
// that gets copied comes back from gt_arena_alloc() with the default alignment
static void
test_realloc_aligned(void **state)
{
	int moved;
	unsigned long align, size;
	void *ptr, *new_ptr;
	struct gt_arena *arena;

	arena = &((struct test_arena *)*state)->arena;

	for (align = 64; align <= 1024; align *= 2) {
		ptr = gt_arena_memalign(arena, 32, align, 0);
		assert_non_null(ptr);
		assert_int_equal((uintptr_t)ptr & (align - 1), 0);
		fill_pattern(ptr, 32, 0x33);

		// Shrinking stays inside the block: the alignment already
		// reserves more room than the new size needs
		new_ptr = gt_arena_realloc(arena, ptr, 8, 0);
		assert_ptr_equal(new_ptr, ptr);
		check_pattern(ptr, 8, 0x33);

		moved = 0;
		for (size = 64; size <= 4096; size *= 2) {
			new_ptr = gt_arena_realloc(arena, ptr, size, 0);
			assert_non_null(new_ptr);
			check_pattern(new_ptr, 8, 0x33);

			if (new_ptr != ptr) {
				moved = 1;
			}

			// Like realloc(3), the alignment is lost as soon as the
			// data moves to another block
			if (!moved) {
				assert_int_equal(
					(uintptr_t)new_ptr & (align - 1), 0);
			}

			ptr = new_ptr;
		}

		gt_arena_free(arena, ptr);
	}
}

static void
test_realloc_zero_flag(void **state)
{
	int i;
	u8 *ptr;
	struct gt_arena *arena;

	arena = &((struct test_arena *)*state)->arena;

	ptr = gt_arena_alloc(arena, 64, GT_MF_ZERO);
	assert_non_null(ptr);
	memset(ptr, 0xff, 64);

	ptr = gt_arena_realloc(arena, ptr, 512, GT_MF_ZERO);
	assert_non_null(ptr);

	for (i = 0; i < 64; ++i) {
		assert_int_equal(ptr[i], 0xff);
	}

	// The grown tail is zeroed whether the block moved or not. Bytes
	// between the old request and the old block size carry no guarantee:
	// only the block size is remembered, not the requested size
	for (i = 128; i < 512; ++i) {
		assert_int_equal(ptr[i], 0);
	}

	gt_arena_free(arena, ptr);
}

static void
test_realloc_edge_cases(void **state)
{
	void *ptr;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	// NULL behaves like malloc()
	ptr = gt_arena_realloc(arena, NULL, 100, 0);
	assert_non_null(ptr);

	// Zero size fails and keeps the old block, like realloc(3) on error
	assert_null(gt_arena_realloc(arena, ptr, 0, 0));
	gt_arena_free(arena, ptr);

	// Page-backed block: shrink within the same pages, grow, then fall
	// back into a slab
	ptr = gt_arena_alloc(arena, heap->hp_page_size, 0);
	assert_non_null(ptr);
	fill_pattern(ptr, 1000, 0x55);

	ptr = gt_arena_realloc(arena, ptr, heap->hp_page_size - 8, 0);
	assert_non_null(ptr);
	check_pattern(ptr, 1000, 0x55);

	ptr = gt_arena_realloc(arena, ptr, 2 * heap->hp_page_size, 0);
	assert_non_null(ptr);
	check_pattern(ptr, 1000, 0x55);

	ptr = gt_arena_realloc(arena, ptr, 128, 0);
	assert_non_null(ptr);
	check_pattern(ptr, 128, 0x55);

	gt_arena_free(arena, ptr);
}

// Reclaiming a dead arena walks the mirror array as a tree of blocks, so every
// page the arena owned has to come back even though it freed nothing itself
static void
test_heap_reclaim_arena(void **state)
{
	int i;
	void *p[4];
	struct gt_heap *heap;
	struct gt_arena a0, a1;

	assert_int_equal(gt_heap_create(NULL, &heap, test_path, TEST_HEAP_SIZE,
					TEST_PAGE_SIZE, sizeof(struct gt_heap),
					2),
			 0);

	gt_arena_init(&a0, heap, 0);
	gt_arena_init(&a1, heap, 1);

	// A mix of orders, plus a small allocation that pulls a page into the
	// arena's own slab buddy
	p[0] = gt_arena_alloc(&a1, heap->hp_page_size, 0);
	p[1] = gt_arena_alloc(&a1, 4 * heap->hp_page_size, 0);
	p[2] = gt_arena_alloc(&a1, 64, 0);
	p[3] = gt_arena_alloc(&a0, heap->hp_page_size, 0);

	for (i = 0; i < 4; ++i) {
		assert_non_null(p[i]);
	}

	assert_int_equal(free_pages(heap), heap->hp_n_pages - 7);

	// Only arena 1 loses its pages
	gt_heap_reclaim_arena(heap, 1);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 1);

	gt_arena_free(&a0, p[3]);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);

	// Like a worker slot being reused, the reclaimed arena starts over
	gt_arena_init(&a1, heap, 1);
	gt_arena_deinit(&a1);
	gt_arena_deinit(&a0);
	gt_heap_detach(NULL, heap);
}

// The page allocator is a buddy: runs are power-of-two sized, aligned to their
// own size, and have to merge all the way back up when everything is released
static void
test_page_buddy(void **state)
{
	int n;
	void *ptr, **p;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	// A block is aligned to its own size in page-index space. In absolute
	// terms that is only page alignment, since hp_pages itself is page aligned
	// - which is all gt_arena_memalign() ever asks of a page-backed block
	ptr = gt_arena_alloc(arena, 4 * heap->hp_page_size, 0);
	assert_non_null(ptr);
	assert_int_equal((uintptr_t)ptr % heap->hp_page_size, 0);
	assert_int_equal(((uintptr_t)ptr - heap->hp_pages) %
				 (4 * heap->hp_page_size),
			 0);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 4);
	gt_arena_free(arena, ptr);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);

	// A run rounds up to a power-of-two number of pages
	ptr = gt_arena_alloc(arena, 3 * heap->hp_page_size, 0);
	assert_non_null(ptr);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 4);
	gt_arena_free(arena, ptr);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);

	// Break the whole heap down into single pages, then give them all back
	p = malloc(heap->hp_n_pages * sizeof(*p));
	assert_non_null(p);

	for (n = 0; n < heap->hp_n_pages; ++n) {
		p[n] = gt_arena_alloc(arena, heap->hp_page_size, 0);
		assert_non_null(p[n]);
	}

	assert_int_equal(free_pages(heap), 0);
	assert_null(gt_arena_alloc(arena, heap->hp_page_size, 0));

	// The index carries the decrement on purpose: gt_arena_free() must
	// evaluate its argument exactly once
	while (n > 0) {
		gt_arena_free(arena, p[--n]);
	}

	free(p);

	assert_int_equal(free_pages(heap), heap->hp_n_pages);

	// Only a full merge back to the top can serve this again
	ptr = gt_arena_alloc(arena, 4 * heap->hp_page_size, 0);
	assert_non_null(ptr);
	gt_arena_free(arena, ptr);
}

// The page buddy's orders count page slots, not bytes of a page, so a run is
// not limited to what the slab order range can describe: the biggest
// power-of-two run the heap holds comes out in one piece
static void
test_page_buddy_large_run(void **state)
{
	unsigned long n;
	void *ptr;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	n = gt_roundup_pow2(heap->hp_n_pages) / 2;

	ptr = gt_arena_alloc(arena, n * heap->hp_page_size, 0);
	assert_non_null(ptr);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - n);
	gt_arena_free(arena, ptr);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);
}

// A slab hands out a heap page in address order, takes the next page only once
// the first one is used up, and gives a freed object out again first
static void
test_slab_alloc_free(void **state)
{
	unsigned long i, n;
	u8 *first, *obj, *prev;
	struct gt_slab slab;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	gt_slab_init(&slab, arena, 24, 0);
	assert_int_equal(slab.slab_obj_size, 24);
	n = heap->hp_page_size / slab.slab_obj_size;
	assert_int_equal(gt_slab_nr_free(&slab), 0);

	first = gt_slab_alloc(&slab);
	assert_non_null(first);
	assert_int_equal(gt_slab_nr_free(&slab), n - 1);
	assert_int_equal((uintptr_t)first % heap->hp_page_size, 0);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 1);
	fill_pattern(first, slab.slab_obj_size, 0);

	prev = first;
	for (i = 1; i < n; ++i) {
		obj = gt_slab_alloc(&slab);
		assert_ptr_equal(obj, prev + slab.slab_obj_size);
		fill_pattern(obj, slab.slab_obj_size, (u8)i);
		prev = obj;
	}
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 1);
	assert_int_equal(gt_slab_nr_free(&slab), 0);

	obj = gt_slab_alloc(&slab);
	assert_non_null(obj);
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 2);
	assert_int_equal(gt_slab_nr_free(&slab), n - 1);

	gt_slab_free(&slab, NULL);
	gt_slab_free(&slab, first);
	assert_int_equal(gt_slab_nr_free(&slab), n);
	assert_ptr_equal(gt_slab_alloc(&slab), first);
	assert_int_equal(gt_slab_nr_free(&slab), n - 1);

	// Handing objects out never touched the ones in use
	for (i = 1; i < n; ++i) {
		check_pattern(first + i * slab.slab_obj_size,
			      slab.slab_obj_size, (u8)i);
	}

	for (i = 0; i < n; ++i) {
		gt_slab_free(&slab, first + i * slab.slab_obj_size);
	}
	gt_slab_free(&slab, obj);
	assert_int_equal(slab.slab_nr_used, 0);
	assert_int_equal(gt_slab_nr_free(&slab), 2 * n);

	// Both pages go back to the heap
	gt_slab_deinit(&slab);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);
	assert_int_equal(gt_slab_nr_free(&slab), 0);
}

// Counts the heap's pages, whoever has them
static void
test_heap_free_percent(void **state)
{
	unsigned long i, n;
	void **pages;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;
	n = heap->hp_n_pages;

	assert_int_equal(gt_heap_free_percent(heap), 100);

	pages = calloc(n, sizeof(*pages));
	assert_non_null(pages);
	for (i = 0; i < n; ++i) {
		pages[i] = gt_arena_alloc(arena, heap->hp_page_size, 0);
		assert_non_null(pages[i]);
		assert_int_equal(gt_heap_free_percent(heap),
				 100 * (n - i - 1) / n);
		assert_int_equal(gt_heap_nr_free_pages(heap), n - i - 1);
	}
	assert_null(gt_arena_alloc(arena, heap->hp_page_size, 0));
	assert_int_equal(gt_heap_free_percent(heap), 0);

	for (i = 0; i < n; ++i) {
		gt__arena_free(arena, pages[i]);
	}
	free(pages);
	assert_int_equal(gt_heap_free_percent(heap), 100);
}

// The stride is the object size rounded up to the alignment, and never less
// than a free list node, so every object comes out aligned on a slot boundary
static void
test_slab_align(void **state)
{
	int i, j;
	unsigned long offset;
	u8 *p[4];
	struct gt_slab slab;
	struct gt_arena *arena;
	struct gt_heap *heap;
	static const struct {
		u32 obj_size;
		u32 align;
		u32 stride;
	} cases[] = {
		{ 1, 0, sizeof(struct gt_dlist) },
		// Alignment below a pointer's is raised to it
		{ 20, 4, 24 },
		{ 64, 64, 64 },
		{ 100, 64, 128 },
		{ 100, 4096, 4096 },
	};

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	for (i = 0; i < GT_ARRAY_SIZE(cases); ++i) {
		gt_slab_init(&slab, arena, cases[i].obj_size, cases[i].align);
		assert_int_equal(slab.slab_obj_size, cases[i].stride);

		// Enough to cross into a second page when a page holds a
		// single object
		for (j = 0; j < GT_ARRAY_SIZE(p); ++j) {
			p[j] = gt_slab_alloc(&slab);
			assert_non_null(p[j]);

			offset = (uintptr_t)p[j] & (heap->hp_page_size - 1);
			assert_int_equal(offset % cases[i].stride, 0);
			assert_int_equal((uintptr_t)p[j] %
						 GT_MAX(cases[i].align,
							sizeof(void *)),
					 0);
		}

		for (j = 0; j < GT_ARRAY_SIZE(p); ++j) {
			gt_slab_free(&slab, p[j]);
		}
		gt_slab_deinit(&slab);
	}

	assert_int_equal(free_pages(heap), heap->hp_n_pages);
}

// With one object per page the slab runs dry together with the heap, and
// gt_slab_deinit() gives every page back
static void
test_slab_page_sized(void **state)
{
	unsigned long n;
	void **p;
	struct gt_slab slab;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	gt_slab_init(&slab, arena, heap->hp_page_size, 0);
	assert_int_equal(slab.slab_obj_size, heap->hp_page_size);

	p = malloc(heap->hp_n_pages * sizeof(*p));
	assert_non_null(p);

	for (n = 0; n < heap->hp_n_pages; ++n) {
		p[n] = gt_slab_alloc(&slab);
		assert_non_null(p[n]);
		assert_int_equal((uintptr_t)p[n] % heap->hp_page_size, 0);
	}
	assert_int_equal(free_pages(heap), 0);
	assert_null(gt_slab_alloc(&slab));

	// A freed object comes back without the heap
	gt_slab_free(&slab, p[0]);
	assert_ptr_equal(gt_slab_alloc(&slab), p[0]);

	for (n = 0; n < heap->hp_n_pages; ++n) {
		gt_slab_free(&slab, p[n]);
	}
	free(p);

	gt_slab_deinit(&slab);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);
}

// Slab pages belong to the arena, so reclaiming a dead arena brings them back
// even though its slab never gave them up
static void
test_slab_reclaim(void **state)
{
	struct gt_slab slab;
	struct gt_arena *arena;
	struct gt_heap *heap;

	arena = &((struct test_arena *)*state)->arena;
	heap = ((struct test_arena *)*state)->heap;

	gt_slab_init(&slab, arena, 64, 0);
	assert_non_null(gt_slab_alloc(&slab));
	assert_int_equal(free_pages(heap), heap->hp_n_pages - 1);

	gt_heap_reclaim_arena(heap, arena->arn_id);
	assert_int_equal(free_pages(heap), heap->hp_n_pages);
}

// Random walk of malloc/realloc/free, so teardown checks the counters against
// a mixed history
static void
test_realloc_random(void **state)
{
	int i, j;
	unsigned long size, sizes[TEST_N_BLOCKS];
	void *p[TEST_N_BLOCKS], *new_ptr;
	struct gt_arena *arena;

	arena = &((struct test_arena *)*state)->arena;

	memset(p, 0, sizeof(p));
	memset(sizes, 0, sizeof(sizes));
	srand(12345);

	for (i = 0; i < 10000; ++i) {
		j = rand() % TEST_N_BLOCKS;
		size = 1 + rand() % 8192;

		if (p[j] == NULL) {
			p[j] = gt_arena_alloc(arena, size, 0);
			assert_non_null(p[j]);
		} else {
			new_ptr = gt_arena_realloc(arena, p[j], size, 0);
			assert_non_null(new_ptr);
			check_pattern(new_ptr, GT_MIN(size, sizes[j]), (u8)j);
			p[j] = new_ptr;
		}

		fill_pattern(p[j], size, (u8)j);
		sizes[j] = size;

		if ((rand() % 4) == 0) {
			gt_arena_free(arena, p[j]);
			sizes[j] = 0;
		}
	}

	for (j = 0; j < TEST_N_BLOCKS; ++j) {
		if (p[j] != NULL) {
			check_pattern(p[j], sizes[j], (u8)j);
			gt_arena_free(arena, p[j]);
		}
	}
}

// The buffer starts one byte off a 64 byte boundary, so blocks only come out
// aligned if the allocator aligns the address rather than the offset
static void
test_bump_alloc(void **state)
{
	unsigned long mark;
	u8 *buf, *first, *p, *q;
	struct gt_allocator *a;
	struct gt_bump_allocator bump;

	buf = test_bump_mem + 1;
	gt_bump_allocator_init(&bump, buf, TEST_BUMP_SIZE);
	a = &bump.bpa_base;

	first = gt_malloc(a, 10, 0);
	assert_non_null(first);
	assert_true(GT_IS_ALIGNED((uintptr_t)first, GT_BUMP_ALLOCATOR_ALIGN));
	assert_true(first >= buf);

	q = gt_malloc(a, 10, 0);
	assert_non_null(q);
	assert_true(GT_IS_ALIGNED((uintptr_t)q, GT_BUMP_ALLOCATOR_ALIGN));
	assert_true(q >= first + 10);

	p = gt_memalign(a, 8, 64, 0);
	assert_non_null(p);
	assert_true(GT_IS_ALIGNED((uintptr_t)p, 64));
	assert_true(p >= q + 10);

	// Freeing gives nothing back
	gt_free(a, q);
	q = gt_malloc(a, 10, 0);
	assert_non_null(q);
	assert_true(q >= p + 8);

	assert_null(gt_malloc(a, 0, 0));

	// A block that does not fit leaves the mark alone
	mark = bump.bpa_mark;
	assert_null(gt_malloc(a, TEST_BUMP_SIZE, 0));
	assert_int_equal(bump.bpa_mark, mark);

	// Reset starts over from the same place
	gt_bump_allocator_reset(&bump);
	assert_ptr_equal(gt_malloc(a, 10, 0), first);

	// The whole buffer fits exactly, then nothing more
	gt_bump_allocator_reset(&bump);
	assert_ptr_equal(gt_memalign(a, TEST_BUMP_SIZE, 1, 0), buf);
	assert_null(gt_memalign(a, 1, 1, 0));

	memset(test_bump_mem, 0xff, sizeof(test_bump_mem));
	gt_bump_allocator_reset(&bump);
	p = gt_malloc(a, 32, GT_MF_ZERO);
	assert_non_null(p);
	check_zeroed(p, 32, "bump block");
}

static void
test_bump_str_printf(void **state)
{
	char *s, *res;
	struct gt_allocator *a;
	struct gt_bump_allocator bump;

	gt_bump_allocator_init(&bump, test_bump_mem, TEST_BUMP_SIZE);
	a = &bump.bpa_base;

	// A fresh string is measured first, so it costs a single block
	s = NULL;
	res = gt_str_printf(a, &s, "(sa_family=%d, sa_len=%d)", 1, 2);
	assert_ptr_equal(res, s);
	assert_string_equal(s, "(sa_family=1, sa_len=2)");
	assert_true(bump.bpa_mark - ((u8 *)s - test_bump_mem) <=
		    3 * (strlen(s) + 1) / 2);

	res = gt_str_printf(a, &s, " %s", "tail");
	assert_string_equal(res, " tail");
	assert_string_equal(s, "(sa_family=1, sa_len=2) tail");

	// Out of space with no string yet: nothing to truncate into
	s = NULL;
	assert_null(gt_str_printf(a, &s, "%*s", TEST_BUMP_SIZE, ""));
	assert_null(s);

	// Out of space with a string: keep what fits into its capacity. The
	// rest of the buffer goes to another block, so s can't grow in place
	gt_bump_allocator_reset(&bump);
	s = NULL;
	gt_str_printf(a, &s, "abc");
	assert_int_equal(gt_vec_reserve(a, s, 8), 0);
	assert_non_null(gt_memalign(a, bump.bpa_size - bump.bpa_mark, 1, 0));
	res = gt_str_printf(a, &s, "defgh");
	assert_string_equal(res, "defg");
	assert_string_equal(s, "abcdefg");
	assert_int_equal(gt_str_len(s), 7);
}

// In the C locale a wide character past ASCII has no multibyte form, so
// vsnprintf() fails. glibc has already written the output before the bad
// character by then, over the string's NUL: the string must come out unchanged
static void
test_str_printf_encoding_error(void **state)
{
	char *s;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	s = NULL;
	gt_str_printf(alloc, &s, "abc");
	gt_str_printf(alloc, &s, "xyz%ls", L"\x100");
	assert_string_equal(s, "abc");
	assert_int_equal(gt_str_len(s), 3);
	gt_str_free(alloc, s);

	assert_null(gt_str_printf(alloc, &s, "%ls", L"\x100"));
	assert_null(s);
}

// Empty output is not a failure: a fresh string still comes back as ""
static void
test_str_printf_empty(void **state)
{
	char *s, *res;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	s = NULL;
	res = gt_str_printf(alloc, &s, "%s", "");
	assert_non_null(res);
	assert_ptr_equal(res, s);
	assert_string_equal(s, "");
	assert_int_equal(gt_str_len(s), 0);

	res = gt_str_printf(alloc, &s, "%s", "");
	assert_string_equal(res, "");
	assert_int_equal(gt_str_len(s), 0);
	gt_str_free(alloc, s);
}

static void
test_bump_str_add(void **state)
{
	char *s;
	struct gt_allocator *a;
	struct gt_bump_allocator bump;

	gt_bump_allocator_init(&bump, test_bump_mem, TEST_BUMP_SIZE);
	a = &bump.bpa_base;

	s = NULL;
	assert_int_equal(gt_str_addcstr(a, &s, "abc"), 0);
	assert_int_equal(gt_str_addchar(a, &s, '|'), 0);
	assert_string_equal(s, "abc|");
	assert_int_equal(gt_str_len(s), 4);

	// Out of space with no string yet: nothing stored, no crash
	bump.bpa_mark = bump.bpa_size;
	s = NULL;
	assert_int_not_equal(gt_str_addcstr(a, &s, "abc"), 0);
	assert_null(s);
	assert_int_not_equal(gt_str_addchar(a, &s, 'x'), 0);
	assert_null(s);
}

// The most recent block grows where it stands, up to the buffer end. Any other
// block moves, and keeps its data
static void
test_bump_realloc(void **state)
{
	u8 *p, *q, *r;
	struct gt_allocator *a;
	struct gt_bump_allocator bump;

	gt_bump_allocator_init(&bump, test_bump_mem, TEST_BUMP_SIZE);
	a = &bump.bpa_base;

	// NULL allocates
	p = gt_realloc(a, NULL, 10, 0);
	assert_non_null(p);
	fill_pattern(p, 10, 0x11);
	assert_ptr_equal(gt_realloc(a, p, 40, 0), p);
	assert_int_equal(bump.bpa_mark, p - test_bump_mem + 40);
	check_pattern(p, 10, 0x11);

	q = gt_malloc(a, 10, 0);
	assert_non_null(q);
	assert_true(q >= p + 40);
	fill_pattern(q, 10, 0x22);

	// p is not the most recent block any more: it moves
	fill_pattern(p, 40, 0x11);
	r = gt_realloc(a, p, 50, 0);
	assert_non_null(r);
	assert_ptr_not_equal(r, p);
	check_pattern(r, 40, 0x11);
	check_pattern(q, 10, 0x22);

	// Up to the buffer end in place, not a byte more, and a failure keeps
	// the block as it was
	assert_ptr_equal(
		gt_realloc(a, r, TEST_BUMP_SIZE - (r - test_bump_mem), 0), r);
	assert_int_equal(bump.bpa_mark, TEST_BUMP_SIZE);
	assert_null(
		gt_realloc(a, r, TEST_BUMP_SIZE - (r - test_bump_mem) + 1, 0));
	check_pattern(r, 40, 0x11);

	assert_null(gt_realloc(a, r, 0, 0));
}

static void
test_user_realloc(void **state)
{
	u8 *p;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	p = gt_realloc(alloc, NULL, 16, 0);
	assert_non_null(p);
	fill_pattern(p, 16, 0x33);
	p = gt_realloc(alloc, p, 4096, 0);
	assert_non_null(p);
	check_pattern(p, 16, 0x33);
	gt_free(alloc, p);
}

// A string that is the most recent block grows where it stands: appends leave
// no dead copies behind, only the room the vector keeps to grow
static void
test_bump_str_grow_in_place(void **state)
{
	int i;
	char *s, *first, *t;
	struct gt_allocator *a;
	struct gt_bump_allocator bump;

	gt_bump_allocator_init(&bump, test_bump_mem, TEST_BUMP_SIZE);
	a = &bump.bpa_base;

	s = NULL;
	gt_str_addcstr(a, &s, "POLLIN");
	first = s;
	for (i = 0; i < 3; ++i) {
		gt_str_addchar(a, &s, '|');
		gt_str_addcstr(a, &s, "POLLOUT");
	}
	gt_str_printf(a, &s, "|0x%x", 0x400);
	assert_ptr_equal(s, first);
	assert_string_equal(s, "POLLIN|POLLOUT|POLLOUT|POLLOUT|0x400");
	assert_true(bump.bpa_mark - ((u8 *)s - test_bump_mem) <=
		    3 * (strlen(s) + 1) / 2);

	// Once another block follows it, the string moves to grow past its
	// capacity
	t = NULL;
	gt_str_addcstr(a, &t, "x");
	assert_true(gt_vec_capacity(s) < strlen(s) + 1 + 40);
	gt_str_addcstr(a, &s, "|0123456789012345678901234567890123456789");
	assert_ptr_not_equal(s, first);
	assert_string_equal(s, "POLLIN|POLLOUT|POLLOUT|POLLOUT|0x400"
			       "|0123456789012345678901234567890123456789");
	assert_string_equal(t, "x");
}

int
main(int argc, char **argv)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_heap_create_basic, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_heap_create_bad_path,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_heap_create_page_size,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_heap_create_too_small,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_heap_create_mmap_fail,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_heap_create_stale_tmpfile,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_heap_attach_occupied,
						setup, teardown),
		cmocka_unit_test_setup_teardown(test_realloc_grow_shrink,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_realloc_fragmented,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_realloc_aligned,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_realloc_zero_flag,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_realloc_edge_cases,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_page_buddy, setup_arena,
						teardown_arena),
		cmocka_unit_test_setup_teardown(test_page_buddy_large_run,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_heap_reclaim_arena, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_slab_alloc_free,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_slab_align, setup_arena,
						teardown_arena),
		cmocka_unit_test_setup_teardown(test_heap_free_percent,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_slab_page_sized,
						setup_arena, teardown_arena),
		cmocka_unit_test_setup_teardown(test_slab_reclaim, setup_arena,
						teardown_arena),
		cmocka_unit_test_setup_teardown(test_realloc_random,
						setup_arena, teardown_arena),
		cmocka_unit_test(test_bump_alloc),
		cmocka_unit_test(test_bump_str_printf),
		cmocka_unit_test(test_str_printf_encoding_error),
		cmocka_unit_test(test_str_printf_empty),
		cmocka_unit_test(test_bump_str_add),
		cmocka_unit_test(test_bump_realloc),
		cmocka_unit_test(test_user_realloc),
		cmocka_unit_test(test_bump_str_grow_in_place),
	};

	snprintf(test_path, sizeof(test_path), "/tmp/gbtcp-test-mm.%d.heap",
		 (int)getpid());
	snprintf(test_tmp_path, sizeof(test_tmp_path), "%s.tmp", test_path);

	return cmocka_run_group_tests(tests, NULL, NULL);
}
