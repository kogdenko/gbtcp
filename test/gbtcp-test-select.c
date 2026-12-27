// SPDX-License-Identifier: LGPL-2.1-only

#include <sys/select.h>

#include "subr.h"

// An fd both readable and writable is 2 bits, so select() returns 2
static void
test_select_count(void **state)
{
	int rc, s[2];
	fd_set r, w;
	struct timeval tv;

	assert_return_code(socketpair(AF_UNIX, SOCK_STREAM, 0, s), errno);
	assert_int_equal(write(s[1], "x", 1), 1);
	FD_ZERO(&r);
	FD_ZERO(&w);
	FD_SET(s[0], &r);
	FD_SET(s[0], &w);
	tv.tv_sec = 1;
	tv.tv_usec = 0;
	rc = select(s[0] + 1, &r, &w, NULL, &tv);
	assert_int_equal(rc, 2);
	assert_true(FD_ISSET(s[0], &r));
	assert_true(FD_ISSET(s[0], &w));
	close(s[0]);
	close(s[1]);
}

// An fd asked for writing only never shows up in the read set, even on HUP
static void
test_select_write_only_hup(void **state)
{
	int rc, p[2], s[2];
	fd_set r, w;
	struct timeval tv;

	assert_return_code(pipe(p), errno);
	assert_return_code(socketpair(AF_UNIX, SOCK_STREAM, 0, s), errno);
	close(s[1]);
	FD_ZERO(&r);
	FD_ZERO(&w);
	FD_SET(p[0], &r);
	FD_SET(s[0], &w);
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	rc = select((p[0] > s[0] ? p[0] : s[0]) + 1, &r, &w, NULL, &tv);
	printf("write-only HUP: rc=%d, w=%d\n", rc, FD_ISSET(s[0], &w));
	assert_return_code(rc, errno);
	assert_false(FD_ISSET(s[0], &r));
	assert_false(FD_ISSET(p[0], &r));
	assert_int_equal(rc, FD_ISSET(s[0], &w) ? 1 : 0);
	close(p[0]);
	close(p[1]);
	close(s[0]);
}

// A closed fd fails the call with EBADF and leaves the sets unchanged
static void
test_select_ebadf(void **state)
{
	int rc, fd, p[2];
	fd_set r;
	struct timeval tv;

	assert_return_code(pipe(p), errno);
	fd = p[0];
	close(p[0]);
	close(p[1]);
	FD_ZERO(&r);
	FD_SET(fd, &r);
	tv.tv_sec = 0;
	tv.tv_usec = 0;
	rc = select(fd + 1, &r, NULL, NULL, &tv);
	printf("closed fd: rc=%d, errno=%s\n", rc, strerror(errno));
	assert_int_equal(rc, -1);
	assert_int_equal(errno, EBADF);
	assert_true(FD_ISSET(fd, &r));
}

int
main(int argc, char **argv)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_select_count),
		cmocka_unit_test(test_select_write_only_hup),
		cmocka_unit_test(test_select_ebadf),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
