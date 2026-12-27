// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>

#include <gbtcp/common/htable.h>
#include <gbtcp/common/allocator.h>

void
gt_htable_bucket_init(struct gt_htable_bucket *b)
{
	gt_dlist_init(&b->htb_head);
	gt_spinlock_init(&b->htb_lock);
}

static void
gt_htable_free_array(struct gt_htable *t)
{
	gt_free(t->ht_alc, t->ht_array);
}

static int
gt_htable_resize(struct gt_htable *t, int size)
{
	int i;
	void *ptr;
	int new_size, new_mask;

	if (t->ht_flags & GT_HTABLE_POWOF2) {
		new_size = gt_roundup_pow2(size);
		new_mask = new_size - 1;
	} else {
		new_size = size;
		new_mask = 0;
	}
	ptr = gt_malloc(t->ht_alc, new_size * sizeof(struct gt_htable_bucket),
			0);
	if (ptr == NULL) {
		return -ENOMEM;
	}
	gt_htable_free_array(t);
	t->ht_array = ptr;
	t->ht_size = new_size;
	t->ht_mask = new_mask;
	for (i = 0; i < t->ht_size; ++i) {
		gt_htable_bucket_init(t->ht_array + i);
	}
	return 0;
}

int
gt_htable_init(struct gt_htable *t, struct gt_allocator *alc, int size,
	       gt_htable_f fn, int flags)
{
	int rc;

	t->ht_flags = flags;
	t->ht_fn = fn;
	t->ht_array = NULL;
	t->ht_alc = alc;
	rc = gt_htable_resize(t, size);
	return rc;
}

void
gt_htable_deinit(struct gt_htable *t)
{
	gt_htable_free_array(t);
}

struct gt_htable_bucket *
gt_htable_bucket_get(struct gt_htable *t, uint32_t h)
{
	int i;

	if (t->ht_flags & GT_HTABLE_POWOF2) {
		i = h & t->ht_mask;
	} else {
		i = h % t->ht_size;
	}
	return t->ht_array + i;
}

int
gt_htable_iterate(struct gt_htable *t, struct gt_htable_iterator *it,
		  gt_htable_handler_f handler, void *udata)
{
	int rc;
	uint slot_index;
	struct gt_dlist *slot;
	struct gt_htable_bucket *b;

	for (; it->bucket_index < t->ht_size; ++it->bucket_index) {
		b = t->ht_array + it->bucket_index;
		slot_index = 0;
		gt_dlist_foreach(slot, &b->htb_head) {
			if (it->slot_index == slot_index) {
				it->slot_index++;
				rc = (*handler)(t, slot, udata);
				return rc;
			}
			slot_index = 0;
		}
	}
	return -EAGAIN;
}
