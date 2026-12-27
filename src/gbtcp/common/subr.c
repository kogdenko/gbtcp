// SPDX-License-Identifier: LGPL-2.1-only

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>

void
gt_assertion_failed(const char *expr, const char *file, int line)
{
	gt_logger__printf(NULL, LOG_CRIT, __func__, 0,
			  "Assertion '%s' failed at %s:%d", expr, file, line);
	fprintf(stderr, "%s:%d: Assertion '%s' failed\n", file, line, expr);
	abort();
}

char *
gt_strzcpy(char *dest, const char *src, size_t n)
{
	size_t i;

	for (i = 0; i < n - 1; ++i) {
		if (src[i] == '\0') {
			break;
		}
		dest[i] = src[i];
	}
	dest[i] = '\0';
	return dest;
}

u8
gt_strendswith(const char *s, const char *suf)
{
	size_t len, n;

	len = strlen(s);
	n = strlen(suf);

	return len >= n && memcmp(s + len - n, suf, n) == 0;
}

const char *
gt_basename(const char *path)
{
	char *p;

	p = strrchr(path, '/');
	return p == NULL ? path : p + 1;
}
