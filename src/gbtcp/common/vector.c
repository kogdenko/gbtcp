// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/vector.h>

void *
gt__vec_reserve(struct gt_allocator *a, void *v, unsigned long szof,
		unsigned long new_cap)
{
	unsigned long cap, max_cap;
	struct gt_vec_header *vh, *vh2;

	cap = gt_vec_capacity(v);

	if (new_cap <= cap) {
		return v;
	}

	if (v == NULL) {
		vh = NULL;
	} else {
		vh = gt_vec_get_header(v);
		assert(vh->vh_magic == GT_VEC_MAGIC);
	}

	max_cap = GT_MAX(new_cap, 3 * cap / 2);
	vh2 = gt_realloc(a, vh, sizeof(*vh2) + max_cap * szof, 0);
	if (vh2 == NULL && max_cap > new_cap) {
		// Short of memory: settle for no room to grow
		max_cap = new_cap;
		vh2 = gt_realloc(a, vh, sizeof(*vh2) + max_cap * szof, 0);
	}
	if (vh2 == NULL) {
		return NULL;
	}

	if (vh == NULL) {
		vh2->vh_size = 0;
		vh2->vh_magic = GT_VEC_MAGIC;
	}
	vh2->vh_capacity = max_cap;

	return vh2 + 1;
}

void *
gt__vec_resize(struct gt_allocator *a, void *v, unsigned long szof,
	       unsigned long new_size, u8 flags)
{
	void *v2;
	unsigned long size;
	struct gt_vec_header *vh;

	size = gt_vec_size(v);

	v2 = gt__vec_reserve(a, v, szof, new_size);
	if (v2 == NULL) {
		return NULL;
	}

	if (new_size > size && GT_FLAG_ISSET(flags, GT_MF_ZERO)) {
		memset((u8 *)v2 + size * szof, 0, (new_size - size) * szof);
	}

	vh = gt_vec_get_header(v2);
	if (vh != NULL) {
		vh->vh_size = new_size;
	}

	return v2;
}

void
gt__vec_pop_front(struct gt_allocator *a, void *v, unsigned long n,
		  unsigned long szof)
{
	unsigned long size;

	if (n == 0) {
		return;
	}

	size = gt_vec_size(v);

	assert(n <= size);

	memmove(v, (u8 *)v + n * szof, (size - n) * szof);

	gt__vec_resize(a, v, szof, size - n, 0);
}

void
gt__vec_free(struct gt_allocator *a, void *v)
{
	struct gt_vec_header *vh;

	if (v != NULL) {
		vh = gt_vec_get_header(v);
		assert(vh->vh_magic == GT_VEC_MAGIC);
		gt_free_internal(a, vh);
	}
}

unsigned long
gt_str_len(char *s)
{
	unsigned long size;

	size = gt_vec_size(s);
	return size ? size - 1 : 0;
}

static int
gt_str_add3(struct gt_allocator *a, char **s, const char *data,
	    unsigned long size)
{
	int rc;
	unsigned long len, cap, count;

	len = gt_str_len(*s);

	rc = 0;
	count = size;

	rc = gt_vec_resize(a, *s, len + size + 1, 0);
	if (rc) {
		cap = gt_vec_capacity(*s);
		if (cap == len) {
			// No room even for the terminating NUL
			return rc;
		}
		rc = gt_vec_resize(a, *s, cap, 0);
		assert(rc == 0);
		count = cap - len - 1;
	}

	memcpy(*s + len, data, count);
	(*s)[len + count] = '\0';
	return rc;
}

int
gt_str_addcstr(struct gt_allocator *a, char **s, const char *cstr)
{
	unsigned long len;

	len = strlen(cstr);
	return gt_str_add3(a, s, cstr, len);
}

int
gt_str_addchar(struct gt_allocator *a, char **s, char ch)
{
	return gt_str_add3(a, s, &ch, 1);
}

char *
gt_str_vprintf(struct gt_allocator *a, char **s, const char *format, va_list ap)
{
	int rc, count;
	unsigned long len, cap;
	va_list cp;

	len = gt_str_len(*s);
	cap = gt_vec_capacity(*s);

	va_copy(cp, ap);
	count = vsnprintf(*s + len, cap - len, format, cp);
	va_end(cp);
	if (count < 0) {
		// vsnprintf() may have written part of the output before failing
		if (*s != NULL) {
			(*s)[len] = '\0';
		}
		return *s + len;
	}

	if (count >= cap - len) {
		rc = gt_vec_reserve(a, *s, len + count + 1);
		if (rc) {
			if (cap == len) {
				return *s + len;
			}
			count = cap - len - 1;
			(*s)[len + count] = '\0';
		} else {
			vsnprintf(*s + len, count + 1, format, ap);
		}
	}

	rc = gt_vec_resize(a, *s, len + count + 1, 0);
	assert(rc == 0);

	return *s + len;
}

char *
gt_str_printf(struct gt_allocator *a, char **s, const char *format, ...)
{
	char *res;
	va_list ap;

	va_start(ap, format);
	res = gt_str_vprintf(a, s, format, ap);
	va_end(ap);

	return res;
}
