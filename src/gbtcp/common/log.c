// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <gbtcp/common/format.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/vector.h>

// Coarse is enough for windows of a second, and cheaper: Linux's jiffies
#ifdef CLOCK_MONOTONIC_COARSE
#define GT_LOG_CLOCK CLOCK_MONOTONIC_COARSE
#else
#define GT_LOG_CLOCK CLOCK_MONOTONIC
#endif

void
gt_logger_init(struct gt_logger *logger, const char *name)
{
	memset(logger, 0, sizeof(*logger));

	logger->log_level = GT_DEFAULT_LOG_LEVEL;
	logger->syslog_level = GT_DEFAULT_LOG_LEVEL;

	logger->log_ratelimit.rlc_interval = GT_NSEC_PER_SEC;
	gt_spinlock_init(&logger->log_ratelimit_state.rls_lock);

	snprintf(logger->log_name, sizeof(logger->log_name), "%s", name);
}

static int
gt_logger_stderr_is_enabled(struct gt_logger *logger, int level)
{
	int thresh;

	if (logger == NULL) {
		thresh = GT_DEFAULT_LOG_LEVEL;
	} else {
		thresh = logger->log_level;
	}
	return level <= thresh;
}

static int
gt_logger_syslog_is_enabled(struct gt_logger *logger, int level)
{
	int thresh;

	if (logger == NULL) {
		thresh = GT_DEFAULT_LOG_LEVEL;
	} else {
		thresh = logger->syslog_level;
	}
	return level <= thresh;
}

int
gt_logger_is_enabled(struct gt_logger *logger, int level)
{
	return gt_logger_stderr_is_enabled(logger, level) ||
	       gt_logger_syslog_is_enabled(logger, level);
}

int
gt_ratelimit(struct gt_ratelimit_state *rl,
	     const struct gt_ratelimit_config *rlc, const u64 *time,
	     u32 *psuppressed)
{
	int rc;
	u64 now;
	struct timespec ts;

	if (rlc->rlc_rate == 0) {
		*psuppressed = 0;
		return 1;
	}

	if (!gt_spinlock_trylock(&rl->rls_lock)) {
		gt_atomic_fetch_add_relaxed(rl->rls_suppressed, 1);
		return 0;
	}

	if (time == NULL) {
		clock_gettime(GT_LOG_CLOCK, &ts);
		now = ts.tv_sec * GT_NSEC_PER_SEC + ts.tv_nsec;
	} else {
		now = GT_READ_ONCE(*time);
	}
	if (now - rl->rls_start >= rlc->rlc_interval) {
		rl->rls_start = now;
		rl->rls_permitted = 0;
	}
	if (rl->rls_permitted >= rlc->rlc_rate) {
		gt_atomic_fetch_add_relaxed(rl->rls_suppressed, 1);
		rc = 0;
	} else {
		rl->rls_permitted++;
		*psuppressed =
			gt_atomic_exchange_relaxed(rl->rls_suppressed, 0);
		rc = 1;
	}
	gt_spinlock_unlock(&rl->rls_lock);
	return rc;
}

int
gt_logger_ratelimit(struct gt_logger *logger, u32 *psuppressed)
{
	if (logger == NULL) {
		*psuppressed = 0;
		return 1;
	} else {
		return gt_ratelimit(&logger->log_ratelimit_state,
				    &logger->log_ratelimit, logger->log_time,
				    psuppressed);
	}
}

static unsigned long
gt_log_vline(struct gt_allocator *a, char **s, u32 suppressed,
	     const char *format, va_list ap)
{
	unsigned long len;

	gt_str_vprintf(a, s, format, ap);
	if (suppressed) {
		gt_str_printf(a, s, " (suppressed %u)", suppressed);
	}
	gt_str_addchar(a, s, '\n');
	len = gt_str_len(*s);
	assert(len);
	(*s)[len - 1] = '\n';

	return len;
}

void
gt_logger__printf(struct gt_logger *logger, int level, const char *func,
		  u32 suppressed, const char *format, ...)
{
	char *s, buf[GT_LOG_LINE_BUF_SIZE];
	va_list ap;
	unsigned long len;
	struct gt_allocator *a;
	struct gt_bump_allocator ba;

	gt_bump_allocator_init(&ba, buf, sizeof(buf));
	a = &ba.bpa_base;
	s = NULL;
	if (logger != NULL) {
		gt_str_printf(a, &s, "%s: ", logger->log_name);
	}
	va_start(ap, format);
	len = gt_log_vline(a, &s, suppressed, format, ap);
	va_end(ap);
	if (gt_logger_syslog_is_enabled(logger, level)) {
		syslog(level, "%.*s", (int)(len - 1), s);
	}
	if (gt_logger_stderr_is_enabled(logger, level)) {
		gt_sys_write_all_safe(STDERR_FILENO, s, len);
	}
}

int
gt_dbg_ratelimit(struct gt_ratelimit_state *rl, u32 rate, u32 *psuppressed)
{
	struct gt_ratelimit_config rlc;

	rlc.rlc_rate = rate;
	rlc.rlc_interval = GT_NSEC_PER_SEC;
	return gt_ratelimit(rl, &rlc, NULL, psuppressed);
}

void
gt__dbg(const char *file, u32 line, const char *func, u32 suppressed,
	const char *format, ...)
{
	char *s, buf[GT_LOG_LINE_BUF_SIZE];
	va_list ap;
	unsigned long len;
	struct gt_allocator *a;
	struct gt_bump_allocator ba;

	gt_bump_allocator_init(&ba, buf, sizeof(buf));
	a = &ba.bpa_base;
	s = NULL;
	gt_str_printf(a, &s, "%-6u:%-6u: %-20s: %-4u: %-20s: ", getpid(),
		      gt_gettid(), file, line, func);
	va_start(ap, format);
	len = gt_log_vline(a, &s, suppressed, format, ap);
	va_end(ap);
	gt_sys_write_all_safe(STDOUT_FILENO, s, len);
}

const char *
gt__logf_printf(struct gt_allocator *alloc, const char *format, ...)
{
	char *s;
	va_list ap;

	s = NULL;
	va_start(ap, format);
	gt_str_vprintf(alloc, &s, format, ap);
	va_end(ap);
	return s;
}

const char *
gt__logf_ipaddr(struct gt_allocator *alloc, u8 af, const void *ip)
{
	char *s, *res;

	s = NULL;
	res = gt_format_ip_addr(alloc, &s, af, ip);
	return res;
}

const char *
gt__logf_sockaddr_un(struct gt_allocator *alloc, const struct sockaddr_un *a,
		     int sa_len)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sockaddr_un(alloc, &s, a, sa_len);
	return res;
}

const char *
gt__logf_sockaddr(struct gt_allocator *alloc, const struct sockaddr *a,
		  int sa_len)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sockaddr(alloc, &s, a, sa_len);
	return res;
}

const char *
gt__logf_tcp_flags(struct gt_allocator *alloc, int proto, u8 tcp_flags)
{
	char *s, *res;

	s = NULL;
	res = gt_format_tcp_flags(alloc, &s, proto, tcp_flags);
	return res;
}

const char *
gt__logf_socket_domain(struct gt_allocator *alloc, int domain)
{
	char *s, *res;

	s = NULL;
	res = gt_format_socket_domain(alloc, &s, domain);
	return res;
}

const char *
gt__logf_socket_type(struct gt_allocator *alloc, int type)
{
	char *s, *res;

	s = NULL;
	res = gt_format_socket_type(alloc, &s, type);
	return res;
}

const char *
gt__logf_socket_flags(struct gt_allocator *alloc, int flags)
{
	char *s, *res;

	s = NULL;
	res = gt_format_socket_flags(alloc, &s, flags);
	return res;
}

const char *
gt__logf_shutdown_how(struct gt_allocator *alloc, int how)
{
	char *s, *res;

	s = NULL;
	res = gt_format_shutdown_how(alloc, &s, how);
	return res;
}

const char *
gt__logf_fcntl_cmd(struct gt_allocator *alloc, int cmd)
{
	char *s, *res;

	s = NULL;
	res = gt_format_fcntl_cmd(alloc, &s, cmd);
	return res;
}

const char *
gt__logf_ioctl_req(struct gt_allocator *alloc, unsigned long req,
		   unsigned long arg)
{
	char *s, *res;

	s = NULL;
	res = gt_format_ioctl_req(alloc, &s, req, arg);
	return res;
}

const char *
gt__logf_sockopt_level(struct gt_allocator *alloc, int level)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sockopt_level(alloc, &s, level);
	return res;
}

const char *
gt__logf_sockopt_optname(struct gt_allocator *alloc, int level, int optname)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sockopt_optname(alloc, &s, level, optname);
	return res;
}

const char *
gt__logf_ppoll_timeout(struct gt_allocator *alloc,
		       const struct timespec *timeout)
{
	char *s, *res;

	s = NULL;
	res = gt_format_ppoll_timeout(alloc, &s, timeout);
	return res;
}

const char *
gt__logf_poll_events(struct gt_allocator *alloc, short events)
{
	char *s, *res;

	s = NULL;
	res = gt_format_poll_events(alloc, &s, events);
	return res;
}

const char *
gt__logf_pollfds_events(struct gt_allocator *alloc, struct pollfd *pfds,
			int nr_pfds)
{
	char *s, *res;

	s = NULL;
	res = gt_format_pollfds_events(alloc, &s, pfds, nr_pfds);
	return res;
}

const char *
gt__logf_pollfds_revents(struct gt_allocator *alloc, struct pollfd *pfds,
			 int nr_pfds)
{
	char *s, *res;

	s = NULL;
	res = gt_format_pollfds_revents(alloc, &s, pfds, nr_pfds);
	return res;
}

const char *
gt__logf_sighandler(struct gt_allocator *alloc, void *handler)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sighandler(alloc, &s, handler);
	return res;
}

const char *
gt__logf_sigprocmask_how(struct gt_allocator *alloc, int how)
{
	char *s, *res;

	s = NULL;
	res = gt_format_sigprocmask_how(alloc, &s, how);
	return res;
}

const char *
gt__logf_hexdump_ascii(struct gt_allocator *alloc, const void *data,
		       unsigned long count)
{
	char *s, *res;

	s = NULL;
	res = gt_format_hexdump_ascii(alloc, &s, data, count);
	return res;
}

#ifdef __linux__
const char *
gt__logf_clone_flags(struct gt_allocator *alloc, int flags)
{
	char *s, *res;

	s = NULL;
	res = gt_format_clone_flags(alloc, &s, flags);
	return res;
}

const char *
gt__logf_epoll_op(struct gt_allocator *alloc, int op)
{
	char *s, *res;

	s = NULL;
	res = gt_format_epoll_op(alloc, &s, op);
	return res;
}

const char *
gt__logf_epoll_event_events(struct gt_allocator *alloc, short events)
{
	char *s, *res;

	s = NULL;
	res = gt_format_epoll_event_events(alloc, &s, events);
	return res;
}
#endif /* __linux__ */
