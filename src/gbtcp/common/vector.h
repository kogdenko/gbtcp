// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_VECTOR_H
#define GBTCP_VECTOR_H

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <gbtcp/common/subr.h>

struct gt_allocator;

#define GT_VEC_MAGIC 0x76ec

struct gt_vec_header {
	unsigned long vh_size;
	unsigned long vh_capacity;
	u8 vh_pad[sizeof(unsigned long) - sizeof(u16)];
	u16 vh_magic;
};

_Static_assert(sizeof(struct gt_vec_header) == 3 * sizeof(unsigned long),
	       "vector header must be 3 words");
_Static_assert(offsetof(struct gt_vec_header, vh_magic) ==
		       sizeof(struct gt_vec_header) - sizeof(u16),
	       "magic must be the last field");

#define gt_vec_get_header(v) (((struct gt_vec_header *)(v)) - 1)

#define gt_vec_add3(a, v, e, n) \
	({ \
		int rc_; \
\
		rc_ = gt_vec_resize(a, v, gt_vec_size(v) + n, 0); \
		if (rc_ == 0) { \
			memcpy((v) + gt_vec_size(v) - n, e, n * sizeof(*v)); \
		} \
		rc_; \
	})

#define gt_vec_add(a, v, e) \
	({ \
		int rc_; \
\
		rc_ = gt_vec_resize(a, v, gt_vec_size(v) + 1, 0); \
		if (rc_ == 0) { \
			(v)[gt_vec_size(v) - 1] = (e); \
		} \
		rc_; \
	})

#define gt_vec_del(a, v, index) \
	({ \
		(v)[index] = (v)[gt_vec_size(v) - 1]; \
		gt__vec_resize(a, v, sizeof(*(v)), gt_vec_size(v) - 1, 0); \
	})

#define gt_vec_size(v) ((v) == NULL ? 0ul : gt_vec_get_header(v)->vh_size)
#define gt_vec_is_empty(v) (!gt_vec_size(v))
#define gt_vec_capacity(v) \
	((v) == NULL ? 0ul : gt_vec_get_header(v)->vh_capacity)

#define gt_vec_reserve(a, v, capacity) \
	({ \
		int rc_; \
		typeof((v)) new_v_; \
\
		new_v_ = gt__vec_reserve(a, v, sizeof(*(v)), capacity); \
		if (new_v_ == NULL && (capacity) > 0) { \
			rc_ = -ENOMEM; \
		} else { \
			rc_ = 0; \
			(v) = new_v_; \
		} \
		rc_; \
	})

#define gt_vec_resize(a, v, size, flags) \
	({ \
		int rc_; \
		typeof(v) new_v_; \
\
		new_v_ = gt__vec_resize(a, v, sizeof(*(v)), size, flags); \
		if (new_v_ == NULL && (size) > 0) { \
			rc_ = -ENOMEM; \
		} else { \
			rc_ = 0; \
			(v) = new_v_; \
		} \
		rc_; \
	})

#define gt_vec_copy(a, dst, src) \
	({ \
		int rc_; \
\
		rc_ = gt_vec_resize(a, dst, gt_vec_size(src), 0); \
		if (rc_ == 0) { \
			memcpy(dst, src, gt_vec_size(src) * sizeof(*(dst))); \
		} \
		rc_; \
	})

#define GT_VEC_FOREACH(e, v) \
	for (int i = 0; (i < gt_vec_size(v) && (e = (v)[i])); ++i)

#define GT_VEC_FOREACH_PTR(pe, v) for (pe = v; pe < (v) + gt_vec_size(v); ++pe)

#define GT_VEC_FOREACH_INDEX(i, v) for (i = 0; i < gt_vec_size(v); ++i)

void *gt__vec_reserve(struct gt_allocator *a, void *v, unsigned long szof,
		      unsigned long size);

void *gt__vec_resize(struct gt_allocator *a, void *v, unsigned long szof,
		     unsigned long size, u8 flags);

void gt__vec_pop_front(struct gt_allocator *a, void *v, unsigned long n,
		       unsigned long szof);
#define gt_vec_pop_front(a, v, n) gt__vec_pop_front(a, v, n, sizeof(*(v)))

void gt__vec_free(struct gt_allocator *a, void *v);

#define gt_vec_free(a, v) \
	({ \
		typeof(&(v)) v_ = &(v); \
		if (*v_ != NULL) { \
			gt__vec_free(a, *v_); \
			*v_ = NULL; \
		} \
	})

unsigned long gt_str_len(char *s);

int gt_str_addcstr(struct gt_allocator *a, char **s, const char *cstr);

int gt_str_addchar(struct gt_allocator *a, char **s, char ch);

// Appends to *s and returns where the appended text starts. Out of memory, the
// text is truncated to what *s can already hold. On a vsnprintf() error nothing
// is appended. If *s is still NULL and nothing could be stored, NULL is returned
char *gt_str_vprintf(struct gt_allocator *a, char **s, const char *format,
		     va_list ap);

char *gt_str_printf(struct gt_allocator *a, char **s, const char *format, ...)
	__attribute__((format(printf, 3, 4)));

#define gt_str_free(a, s) gt_vec_free(a, s)

#endif
