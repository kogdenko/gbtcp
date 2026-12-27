// SPDX-License-Identifier: LGPL-2.1-only

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __linux__
#include <sched.h>
#include <sys/epoll.h>
#endif

#include <common/ip_addr.h>
#include <common/log.h>
#include <kernel/worker.h>

// gt_get_logger() gives a logger only to a thread attached to a worker
static struct gt_worker test_worker;

// The clock of the rate limits, the same for all threads
static u64 test_now;

static void
test_attach(void)
{
	gt_current_thread.trd_worker = &test_worker;
}

static void
test_detach(void)
{
	gt_current_thread.trd_worker = NULL;
}

static void
test_log_add_addr(void **state)
{
	struct gt_ip_addr ip;
	struct sockaddr sa;
	struct sockaddr_in sin;
	struct sockaddr_un sun;
	char expected[64];

	GT_LOG_ARGS_DEFINE;
	ip.ip4.as_u32 = htonl(0x0a000001);
	assert_string_equal(gt_logf_ipaddr(AF_INET, &ip), "10.0.0.1");
	memset(&ip, 0, sizeof(ip));
	ip.ip6.as_u8[15] = 1;
	assert_string_equal(gt_logf_ipaddr(AF_INET6, &ip), "::1");

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(0xc0a80001);
	sin.sin_port = htons(8080);
	assert_string_equal(gt_logf_sockaddr((struct sockaddr *)&sin,
					     sizeof(sin)),
			    "192.168.0.1:8080");

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strcpy(sun.sun_path, "/var/run/gbtcp.sock");
	assert_string_equal(gt_logf_sockaddr((struct sockaddr *)&sun,
					     sizeof(sun)),
			    "/var/run/gbtcp.sock");
	assert_string_equal(gt_logf_sockaddr_un(&sun, sizeof(sa_family_t)), "");

	// AF_INET6 is 10 on Linux, 28 on FreeBSD
	memset(&sa, 0, sizeof(sa));
	sa.sa_family = AF_INET6;
	snprintf(expected, sizeof(expected), "(sa_family=%d, sa_len=7)",
		 AF_INET6);
	assert_string_equal(gt_logf_sockaddr(&sa, 7), expected);
}

// A known value comes out by name, anything else in hex
static void
test_log_add_names(void **state)
{
	struct ifreq ifr;
	struct timespec ts;

	GT_LOG_ARGS_DEFINE;
	assert_string_equal(gt_logf_socket_domain(AF_INET), "AF_INET");
	assert_string_equal(gt_logf_socket_domain(12345), "0x3039");
	assert_string_equal(gt_logf_socket_type(SOCK_STREAM), "SOCK_STREAM");
	assert_string_equal(gt_logf_socket_type(77), "0x4d");
	assert_string_equal(gt_logf_shutdown_how(SHUT_RDWR), "SHUT_RDWR");
	assert_string_equal(gt_logf_fcntl_cmd(F_GETFL), "F_GETFL");
	assert_string_equal(gt_logf_sockopt_level(SOL_SOCKET), "SOL_SOCKET");
	assert_string_equal(gt_logf_sockopt_optname(SOL_SOCKET, SO_REUSEADDR),
			    "SO_REUSEADDR");
	assert_string_equal(gt_logf_sigprocmask_how(SIG_BLOCK), "SIG_BLOCK");
	assert_string_equal(gt_logf_sighandler(SIG_IGN), "SIG_IGN");
	assert_string_equal(gt_logf_sighandler((void *)0x1234), "0x1234");

	assert_string_equal(gt_logf_ioctl_req(FIONBIO, 0), "FIONBIO");
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "eth0");
	assert_string_equal(gt_logf_ioctl_req(SIOCGIFFLAGS, (uintptr_t)&ifr),
			    "SIOCGIFFLAGS('eth0')");
	assert_string_equal(gt_logf_ioctl_req(0x1234, 0), "0x1234");

	assert_string_equal(gt_logf_ppoll_timeout(NULL), "inf");
	ts.tv_sec = 1;
	ts.tv_nsec = 5;
	assert_string_equal(gt_logf_ppoll_timeout(&ts), "sec=1, nsec=5");

#ifdef __linux__
	assert_string_equal(gt_logf_epoll_op(EPOLL_CTL_ADD), "EPOLL_CTL_ADD");
#endif
}

// Flags come out by name, '|'-separated, and the bits without a name in hex
static void
test_log_add_flags(void **state)
{
	struct pollfd pfds[3];

	GT_LOG_ARGS_DEFINE;
	assert_string_equal(gt_logf_socket_flags(SOCK_NONBLOCK | SOCK_CLOEXEC),
			    "SOCK_NONBLOCK|SOCK_CLOEXEC");
	assert_string_equal(gt_logf_socket_flags(SOCK_NONBLOCK | 0x1),
			    "SOCK_NONBLOCK|0x1");
	assert_string_equal(gt_logf_socket_flags(0x1), "0x1");
	assert_string_equal(gt_logf_socket_flags(0), "");

	assert_string_equal(gt_logf_poll_events(POLLIN | POLLOUT),
			    "POLLIN|POLLOUT");
	assert_string_equal(gt_logf_poll_events(0), "");

	pfds[0].fd = 3;
	pfds[0].events = POLLIN;
	pfds[0].revents = 0;
	pfds[1].fd = 4;
	pfds[1].events = POLLIN | POLLOUT;
	pfds[1].revents = POLLIN;
	pfds[2].fd = 5;
	pfds[2].events = 0x400;
	pfds[2].revents = 0;
	assert_string_equal(gt_logf_pollfds_events(pfds, 3),
			    "{fd=3:POLLIN},{fd=4:POLLIN|POLLOUT},{fd=5:0x400}");
	assert_string_equal(gt_logf_pollfds_revents(pfds, 3), "{fd=4:POLLIN}");
	assert_string_equal(gt_logf_pollfds_events(pfds, 0), "");

#ifdef __linux__
	assert_string_equal(gt_logf_poll_events(POLLRDHUP), "POLLRDHUP");
	assert_string_equal(gt_logf_epoll_event_events(EPOLLIN | EPOLLOUT),
			    "EPOLLIN|EPOLLOUT");
	assert_string_equal(gt_logf_clone_flags(CLONE_VM | CLONE_FS),
			    "CLONE_FS|CLONE_VM");
#endif
}

// The strings of one log line are on the stack, and must not overlap
static void
test_log_args_stack(void **state)
{
	const char *a, *b;

	GT_LOG_ARGS_DEFINE;
	a = gt_logf_printf("first");
	b = gt_logf_printf("second");
	assert_string_equal(a, "first");
	assert_string_equal(b, "second");
	assert_true(a >= gt_log_args_buf_ &&
		    a < gt_log_args_buf_ + sizeof(gt_log_args_buf_));
	assert_true(b >= gt_log_args_buf_ &&
		    b < gt_log_args_buf_ + sizeof(gt_log_args_buf_));
}

// Each destination has its own level, and a line is enabled if either takes
// it. syslog_level is -1 here, so nothing reaches the real syslog
static void
test_logger_levels(void **state)
{
	int fds[2], saved_stderr;
	char buf[128];
	ssize_t n;
	struct gt_logger logger;

	gt_kernel_main = calloc(1, sizeof(*gt_kernel_main));
	assert_non_null(gt_kernel_main);
	memset(&logger, 0, sizeof(logger));
	strcpy(logger.log_name, "test");
	logger.log_level = LOG_WARNING;
	logger.syslog_level = LOG_EMERG;

	// No logger: default levels
	assert_true(gt_logger_is_enabled(NULL, LOG_NOTICE));
	assert_false(gt_logger_is_enabled(NULL, LOG_INFO));

	assert_true(gt_logger_is_enabled(&logger, LOG_WARNING));
	assert_false(gt_logger_is_enabled(&logger, LOG_NOTICE));
	logger.syslog_level = LOG_NOTICE;
	assert_true(gt_logger_is_enabled(&logger, LOG_NOTICE));
	assert_false(gt_logger_is_enabled(&logger, LOG_INFO));
	logger.syslog_level = LOG_EMERG;

	assert_int_equal(pipe(fds), 0);
	fflush(stderr);
	saved_stderr = dup(STDERR_FILENO);
	assert_true(saved_stderr >= 0);
	assert_true(dup2(fds[1], STDERR_FILENO) >= 0);
	gt_logger_warning(&logger, "to %s", gt_logf_printf("stderr"));
	gt_logger_notice(&logger, "dropped");
	fflush(stderr);
	dup2(saved_stderr, STDERR_FILENO);
	close(saved_stderr);
	close(fds[1]);
	n = read(fds[0], buf, sizeof(buf) - 1);
	close(fds[0]);
	free(gt_kernel_main);
	gt_kernel_main = NULL;

	assert_true(n >= 0);
	buf[n] = '\0';
	assert_string_equal(buf, "test: to stderr\n");
}

// A logger needs no kernel, and has the monotonic time. A kernel logger has the
// time of gt_super, and is on the kernel's list until deinit
static void
test_logger_init(void **state)
{
	struct gt_logger logger;

	assert_null(gt_kernel_main);
	gt_logger_init(&logger, "test");
	assert_string_equal(logger.log_name, "test");
	assert_int_equal(logger.log_level, LOG_NOTICE);
	assert_int_equal(logger.log_ratelimit.rlc_rate, 0);
	assert_null(logger.log_time);

	gt_super = calloc(1, sizeof(*gt_super));
	assert_non_null(gt_super);
	gt_kernel_main = calloc(1, sizeof(*gt_kernel_main));
	assert_non_null(gt_kernel_main);
	gt_dlist_init(&gt_kernel_main->logger_head);
	gt_klogger_init(&logger, "test");
	assert_ptr_equal(logger.log_time, &gt_super->time);
	assert_ptr_equal(GT_DLIST_FIRST(&gt_kernel_main->logger_head,
					struct gt_logger, log_link),
			 &logger);
	gt_klogger_deinit(&logger);
	assert_true(gt_dlist_is_empty(&gt_kernel_main->logger_head));
	free(gt_kernel_main);
	gt_kernel_main = NULL;
	free(gt_super);
	gt_super = NULL;
}

// A gt_sys_*() call logs to the logger it's given
static void
test_sys_logger(void **state)
{
	int fds[2], saved_stderr;
	char buf[256];
	ssize_t n;
	struct gt_logger logger;

	gt_logger_init(&logger, "test");
	logger.syslog_level = LOG_EMERG;

	assert_int_equal(pipe(fds), 0);
	fflush(stderr);
	saved_stderr = dup(STDERR_FILENO);
	assert_true(saved_stderr >= 0);
	assert_true(dup2(fds[1], STDERR_FILENO) >= 0);
	assert_int_equal(gt_sys_dup(&logger, -1), -EBADF);
	logger.log_level = LOG_CRIT;
	assert_int_equal(gt_sys_dup(&logger, -1), -EBADF);
	fflush(stderr);
	dup2(saved_stderr, STDERR_FILENO);
	close(saved_stderr);
	close(fds[1]);
	n = read(fds[0], buf, sizeof(buf) - 1);
	close(fds[0]);

	assert_true(n > 0);
	buf[n] = '\0';
	assert_string_equal(buf,
			    "test: dup(fd:-1) failed (Bad file descriptor)\n");
}

static void
test_get_logger(void **state)
{
	test_attach();
	assert_null(gt_get_logger(gt_kernel_main, infra_logger));
	gt_kernel_main = calloc(1, sizeof(*gt_kernel_main));
	assert_non_null(gt_kernel_main);
	assert_ptr_equal(gt_get_logger(gt_kernel_main, infra_logger),
			 &gt_kernel_main->infra_logger);

	// An unattached thread must not touch main: the heap can go away
	test_detach();
	assert_null(gt_get_logger(gt_kernel_main, infra_logger));
	free(gt_kernel_main);
	gt_kernel_main = NULL;
}

static void
test_logf_hexdump_ascii(void **state)
{
	char expected[128];

	GT_LOG_ARGS_DEFINE;
	assert_string_equal(gt_logf_hexdump_ascii("", 0), "");

	// The second line is short: its hex is padded so the text lines up
	snprintf(expected, sizeof(expected), "%s\n580a%37sX.",
		 "3031 3233 3435 3637 3839 6162 6364 6566  0123456789abcdef",
		 "");
	assert_string_equal(gt_logf_hexdump_ascii("0123456789abcdefX\n", 18),
			    expected);
}

// More than the log buffer holds: whole lines, as many as fit
static void
test_logf_hexdump_ascii_big(void **state)
{
	const char *s;
	static u8 big[4 * GT_LOG_ARGS_BUF_SIZE];

	GT_LOG_ARGS_DEFINE;
	s = gt_logf_hexdump_ascii(big, sizeof(big));
	assert_non_null(s);
	assert_true(strlen(s) < GT_LOG_ARGS_BUF_SIZE);
	assert_int_equal(strlen(s) % 58, 57);

	// No room left for even one line
	assert_null(gt_logf_hexdump_ascii(big, sizeof(big)));
}

static void
test_ratelimit(void **state)
{
	u32 suppressed;
	struct gt_ratelimit_state rl;
	struct gt_ratelimit_config rlc;

	memset(&rl, 0, sizeof(rl));
	rlc.rlc_rate = 2;
	rlc.rlc_interval = GT_NSEC_PER_SEC;
	test_now = 10 * GT_NSEC_PER_SEC;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 0);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);

	// The last nanosecond of the window
	test_now += GT_NSEC_PER_SEC - 1;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);

	// The first event let out takes the suppressed count
	test_now++;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 3);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 0);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);

	// One event in every 5 seconds
	memset(&rl, 0, sizeof(rl));
	rlc.rlc_rate = 1;
	rlc.rlc_interval = 5 * GT_NSEC_PER_SEC;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	test_now += 5 * GT_NSEC_PER_SEC - 1;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);
	test_now++;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 1);

	// A zero rate means no limit
	memset(&rl, 0, sizeof(rl));
	rlc.rlc_rate = 0;
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 0);
	test_now = 0;
}

// Another thread holds the state: the event is suppressed, even with budget
// left, and counted
static void
test_ratelimit_contended(void **state)
{
	u32 suppressed;
	struct gt_ratelimit_state rl;
	struct gt_ratelimit_config rlc;

	memset(&rl, 0, sizeof(rl));
	rlc.rlc_rate = 2;
	rlc.rlc_interval = GT_NSEC_PER_SEC;
	test_now = 10 * GT_NSEC_PER_SEC;
	gt_spinlock_lock(&rl.rls_lock);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 0);
	gt_spinlock_unlock(&rl.rls_lock);
	assert_int_equal(gt_ratelimit(&rl, &rlc, &test_now, &suppressed), 1);
	assert_int_equal(suppressed, 1);
	test_now = 0;
}

// One call site for the numbered lines of test_logger_ratelimit
static void
logger_rl_line(struct gt_logger *logger, int i)
{
	gt_logger_warning(logger, "line %d", i);
}

// Another call site of the same logger
static void
logger_rl_other(struct gt_logger *logger)
{
	gt_logger_warning(logger, "other");
}

// The budget of the window is spent already, and it's the caller's too
static void *
logger_rl_thread(void *logger)
{
	logger_rl_line(logger, 9);
	return NULL;
}

// Not attached: gt_get_logger() gives it no logger, so no limit applies
static void *
logger_rl_unattached_thread(void *arg)
{
	int i;

	for (i = 10; i < 13; ++i) {
		logger_rl_line(NULL, i);
	}
	return NULL;
}

// The limit is per logger: every call site and every thread of the logger
// takes from the same budget
static void
test_logger_ratelimit(void **state)
{
	int i, fds[2], saved_stderr;
	char buf[2048];
	ssize_t n;
	pthread_t t;
	struct gt_logger logger;

	gt_kernel_main = calloc(1, sizeof(*gt_kernel_main));
	assert_non_null(gt_kernel_main);
	memset(&logger, 0, sizeof(logger));
	strcpy(logger.log_name, "test");
	logger.log_level = LOG_WARNING;
	logger.syslog_level = LOG_EMERG;
	logger.log_ratelimit.rlc_interval = GT_NSEC_PER_SEC;
	logger.log_time = &test_now;
	test_now = 10 * GT_NSEC_PER_SEC;

	assert_int_equal(pipe(fds), 0);
	fflush(stderr);
	saved_stderr = dup(STDERR_FILENO);
	assert_true(saved_stderr >= 0);
	assert_true(dup2(fds[1], STDERR_FILENO) >= 0);
	// No limit by default
	for (i = 0; i < 3; ++i) {
		logger_rl_line(&logger, i);
	}
	logger.log_ratelimit.rlc_rate = 2;
	for (i = 3; i < 6; ++i) {
		logger_rl_line(&logger, i);
	}
	logger_rl_other(&logger);
	test_now += GT_NSEC_PER_SEC;
	for (i = 6; i < 9; ++i) {
		logger_rl_line(&logger, i);
	}
	assert_int_equal(pthread_create(&t, NULL, logger_rl_thread, &logger),
			 0);
	assert_int_equal(pthread_join(t, NULL), 0);
	assert_int_equal(
		pthread_create(&t, NULL, logger_rl_unattached_thread, NULL), 0);
	assert_int_equal(pthread_join(t, NULL), 0);
	// The other thread's line is in the count
	test_now += GT_NSEC_PER_SEC;
	logger_rl_line(&logger, 13);
	fflush(stderr);
	dup2(saved_stderr, STDERR_FILENO);
	close(saved_stderr);
	close(fds[1]);
	n = read(fds[0], buf, sizeof(buf) - 1);
	close(fds[0]);
	free(gt_kernel_main);
	gt_kernel_main = NULL;
	test_now = 0;

	assert_true(n > 0);
	buf[n] = '\0';
	// Without a logger there is no name
	assert_string_equal(buf, "test: line 0\ntest: line 1\ntest: line 2\n"
				 "test: line 3\ntest: line 4\n"
				 "test: line 6 (suppressed 2)\ntest: line 7\n"
				 "line 10\nline 11\nline 12\n"
				 "test: line 13 (suppressed 2)\n");
}

// One call site for every line of test_dbg_rl
static void
dbg_rl_line(int i)
{
	gt_dbg_rl(2, "line %d", i);
}

// Another call site, so a budget of its own
static void
dbg_rl_other(void)
{
	gt_dbg_rl(2, "other");
}

// The call site's budget of the window is spent already, by the caller
static void *
dbg_rl_thread(void *arg)
{
	dbg_rl_line(5);
	return NULL;
}

// On the monotonic time, not the test's: everything here is in one window,
// unless the test stalls for a second. The next window is test_ratelimit's
static void
test_dbg_rl(void **state)
{
	int i, fds[2], saved_stdout;
	char buf[2048];
	ssize_t n;
	pthread_t t;

	assert_int_equal(pipe(fds), 0);
	fflush(stdout);
	saved_stdout = dup(STDOUT_FILENO);
	assert_true(saved_stdout >= 0);
	assert_true(dup2(fds[1], STDOUT_FILENO) >= 0);
	for (i = 0; i < 5; ++i) {
		dbg_rl_line(i);
	}
	dbg_rl_other();
	assert_int_equal(pthread_create(&t, NULL, dbg_rl_thread, NULL), 0);
	assert_int_equal(pthread_join(t, NULL), 0);
	fflush(stdout);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);
	close(fds[1]);
	n = read(fds[0], buf, sizeof(buf) - 1);
	close(fds[0]);

	assert_true(n > 0);
	buf[n] = '\0';
	assert_non_null(strstr(buf, "line 0\n"));
	assert_non_null(strstr(buf, "line 1\n"));
	assert_null(strstr(buf, "line 2"));
	assert_null(strstr(buf, "line 4"));
	assert_non_null(strstr(buf, "other\n"));
	assert_null(strstr(buf, "line 5"));
}

// The argument takes close to the whole log buffer of the macro: the line still
// comes out whole
static void
test_dbg_exhausted(void **state)
{
	int fds[2], saved_stdout;
	char buf[2 * GT_LOG_ARGS_BUF_SIZE], big[GT_LOG_ARGS_BUF_SIZE - 64];
	ssize_t n;

	// The rest goes to alignment and the vector header
	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';

	assert_int_equal(pipe(fds), 0);
	fflush(stdout);
	saved_stdout = dup(STDOUT_FILENO);
	assert_true(saved_stdout >= 0);
	assert_true(dup2(fds[1], STDOUT_FILENO) >= 0);
	gt_dbg("%s", gt_logf_printf("%s", big));
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);
	close(fds[1]);
	n = read(fds[0], buf, sizeof(buf) - 1);
	close(fds[0]);

	assert_true(n > 0);
	buf[n] = '\0';
	assert_ptr_equal(strchr(buf, '\n'), buf + n - 1);
	assert_non_null(strstr(buf, "test_dbg_exhausted"));
	buf[n - 1] = '\0';
	assert_ptr_equal(strstr(buf, big), buf + n - 1 - strlen(big));
}

// Out of log buffer: NULL instead of a string, and the earlier strings of the
// line stay intact
static void
test_log_add_exhausted(void **state)
{
	int i;
	const char *first;
	struct pollfd pfd;

	GT_LOG_ARGS_DEFINE;
	first = gt_logf_printf("first");
	for (i = 0; i < GT_LOG_ARGS_BUF_SIZE; ++i) {
		if (gt_logf_printf("%d", i) == NULL) {
			break;
		}
	}
	assert_true(i < GT_LOG_ARGS_BUF_SIZE);

	assert_null(gt_logf_printf("more"));
	assert_null(gt_logf_socket_flags(SOCK_NONBLOCK));
	pfd.fd = 3;
	pfd.events = POLLIN;
	assert_null(gt_logf_pollfds_events(&pfd, 1));
	assert_null(gt_logf_socket_domain(AF_INET));
	assert_string_equal(first, "first");
}

int
main(int argc, char **argv)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_log_add_addr),
		cmocka_unit_test(test_log_add_names),
		cmocka_unit_test(test_log_add_flags),
		cmocka_unit_test(test_log_args_stack),
		cmocka_unit_test(test_log_add_exhausted),
		cmocka_unit_test(test_logger_levels),
		cmocka_unit_test(test_logger_init),
		cmocka_unit_test(test_sys_logger),
		cmocka_unit_test(test_get_logger),
		cmocka_unit_test(test_logf_hexdump_ascii),
		cmocka_unit_test(test_logf_hexdump_ascii_big),
		cmocka_unit_test(test_ratelimit),
		cmocka_unit_test(test_ratelimit_contended),
		cmocka_unit_test(test_dbg_rl),
		cmocka_unit_test(test_dbg_exhausted),
		cmocka_unit_test(test_logger_ratelimit),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
