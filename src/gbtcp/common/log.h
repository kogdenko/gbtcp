// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_LOG_H
#define GBTCP_COMMON_LOG_H

#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <syslog.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/list.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/types.h>

#define GT_DEFAULT_LOG_LEVEL LOG_NOTICE

#define GT_LOG_ARGS_BUF_SIZE 1024

#define GT_LOG_ARGS_DEFINE \
	char gt_log_args_buf_[GT_LOG_ARGS_BUF_SIZE]; \
	struct gt_bump_allocator gt_log_args_; \
\
	gt_bump_allocator_init(&gt_log_args_, gt_log_args_buf_, \
			       sizeof(gt_log_args_buf_))

#define GT_LOG_ARGS (&gt_log_args_.bpa_base)

#define GT_LOG_LINE_BUF_SIZE (2 * GT_LOG_ARGS_BUF_SIZE)

struct gt_ratelimit_config {
	u32 rlc_rate;
	u64 rlc_interval;
};

struct gt_ratelimit_state {
	struct gt_spinlock rls_lock;
	u32 rls_permitted;
	u32 rls_suppressed;
	u64 rls_start;
};

struct gt_logger {
	struct gt_dlist log_link;
	char log_name[16];
	u8 log_level;
	u8 syslog_level;
	struct gt_ratelimit_config log_ratelimit;
	struct gt_ratelimit_state log_ratelimit_state;
	// The clock of the rate limit, in nanoseconds.
	const u64 *log_time;
};

// A NULL logger gets the default levels and no rate limit
#if 0
#define gt_logger_printf(logger, level, format, ...) \
	if (0) { \
		GT_LOG_ARGS_DEFINE; \
		gt_logger__printf(logger, level, __func__, 0, format, \
				  ##__VA_ARGS__); \
	}
#else
#define gt_logger_printf(logger, level, format, ...) \
	({ \
		u32 suppressed_; \
\
		if (gt_logger_is_enabled(logger, level) && \
		    gt_logger_ratelimit(logger, &suppressed_)) { \
			GT_LOG_ARGS_DEFINE; \
			gt_logger__printf(logger, level, __func__, \
					  suppressed_, format, ##__VA_ARGS__); \
		} \
	})
#endif

#define gt_logger_debug(logger, ...) \
	gt_logger_printf(logger, LOG_DEBUG, __VA_ARGS__)

#define gt_logger_info(logger, ...) \
	gt_logger_printf(logger, LOG_INFO, __VA_ARGS__)

#define gt_logger_notice(logger, ...) \
	gt_logger_printf(logger, LOG_NOTICE, __VA_ARGS__)

#define gt_logger_warning(logger, ...) \
	gt_logger_printf(logger, LOG_WARNING, __VA_ARGS__)

#define gt_logger_err(logger, ...) \
	gt_logger_printf(logger, LOG_ERR, __VA_ARGS__)

#define gt_dbg(format, ...) \
	({ \
		GT_LOG_ARGS_DEFINE; \
		gt__dbg(__FILE__, __LINE__, __func__, 0, format, \
			##__VA_ARGS__); \
	})

// Each call site has a state of its own, as Linux's printk_ratelimited() does.
// It's a static of the caller, so not for common code: that is without state
#define gt_dbg_rl(rate, format, ...) \
	({ \
		static struct gt_ratelimit_state rl_; \
		u32 suppressed_; \
\
		if (gt_dbg_ratelimit(&rl_, rate, &suppressed_)) { \
			GT_LOG_ARGS_DEFINE; \
			gt__dbg(__FILE__, __LINE__, __func__, suppressed_, \
				format, ##__VA_ARGS__); \
		} \
	})

#define gt_die(format, ...) \
	({ \
		GT_LOG_ARGS_DEFINE; \
		gt_logger__printf(NULL, LOG_CRIT, __func__, 0, format, \
				  ##__VA_ARGS__); \
		abort(); \
	})

void gt_logger_init(struct gt_logger *logger, const char *name);

int gt_logger_is_enabled(struct gt_logger *logger, int level);

// Returns 0 if the event must be suppressed. Otherwise *psuppressed takes the
// number of events suppressed since the last one that wasn't. time is the
// clock, in nanoseconds, NULL is CLOCK_MONOTONIC_COARSE
int gt_ratelimit(struct gt_ratelimit_state *rl,
		 const struct gt_ratelimit_config *rlc, const u64 *time,
		 u32 *psuppressed);

int gt_logger_ratelimit(struct gt_logger *logger, u32 *psuppressed);

void gt_logger__printf(struct gt_logger *logger, int level, const char *func,
		       u32 suppressed, const char *format, ...)
	__attribute__((format(printf, 5, 6)));

int gt_dbg_ratelimit(struct gt_ratelimit_state *rl, u32 rate, u32 *psuppressed);

void gt__dbg(const char *file, u32 line, const char *func, u32 suppressed,
	     const char *format, ...) __attribute__((format(printf, 5, 6)));

const char *gt__logf_printf(struct gt_allocator *alloc, const char *format, ...)
	__attribute__((format(printf, 2, 3)));
#define gt_logf_printf(...) gt__logf_printf(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_ipaddr(struct gt_allocator *alloc, u8 af, const void *ip);
#define gt_logf_ipaddr(...) gt__logf_ipaddr(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sockaddr_un(struct gt_allocator *alloc,
				 const struct sockaddr_un *a, int sa_len);
#define gt_logf_sockaddr_un(...) gt__logf_sockaddr_un(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sockaddr(struct gt_allocator *alloc,
			      const struct sockaddr *a, int sa_len);
#define gt_logf_sockaddr(...) gt__logf_sockaddr(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_tcp_flags(struct gt_allocator *alloc, int proto,
			       u8 tcp_flags);
#define gt_logf_tcp_flags(...) gt__logf_tcp_flags(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_socket_domain(struct gt_allocator *alloc, int domain);
#define gt_logf_socket_domain(...) \
	gt__logf_socket_domain(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_socket_type(struct gt_allocator *alloc, int type);
#define gt_logf_socket_type(...) gt__logf_socket_type(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_socket_flags(struct gt_allocator *alloc, int flags);
#define gt_logf_socket_flags(...) \
	gt__logf_socket_flags(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_shutdown_how(struct gt_allocator *alloc, int how);
#define gt_logf_shutdown_how(...) \
	gt__logf_shutdown_how(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_fcntl_cmd(struct gt_allocator *alloc, int cmd);
#define gt_logf_fcntl_cmd(...) gt__logf_fcntl_cmd(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_ioctl_req(struct gt_allocator *alloc, unsigned long req,
			       unsigned long arg);
#define gt_logf_ioctl_req(...) gt__logf_ioctl_req(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sockopt_level(struct gt_allocator *alloc, int level);
#define gt_logf_sockopt_level(...) \
	gt__logf_sockopt_level(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sockopt_optname(struct gt_allocator *alloc, int level,
				     int optname);
#define gt_logf_sockopt_optname(...) \
	gt__logf_sockopt_optname(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_ppoll_timeout(struct gt_allocator *alloc,
				   const struct timespec *timeout);
#define gt_logf_ppoll_timeout(...) \
	gt__logf_ppoll_timeout(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_poll_events(struct gt_allocator *alloc, short events);
#define gt_logf_poll_events(...) gt__logf_poll_events(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_pollfds_events(struct gt_allocator *alloc,
				    struct pollfd *pfds, int nr_pfds);
#define gt_logf_pollfds_events(...) \
	gt__logf_pollfds_events(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_pollfds_revents(struct gt_allocator *alloc,
				     struct pollfd *pfds, int nr_pfds);
#define gt_logf_pollfds_revents(...) \
	gt__logf_pollfds_revents(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sighandler(struct gt_allocator *alloc, void *handler);
#define gt_logf_sighandler(...) gt__logf_sighandler(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_sigprocmask_how(struct gt_allocator *alloc, int how);
#define gt_logf_sigprocmask_how(...) \
	gt__logf_sigprocmask_how(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_hexdump_ascii(struct gt_allocator *alloc, const void *data,
				   unsigned long count);
#define gt_logf_hexdump_ascii(...) \
	gt__logf_hexdump_ascii(GT_LOG_ARGS, __VA_ARGS__)

#ifdef __linux__
const char *gt__logf_clone_flags(struct gt_allocator *alloc, int flags);
#define gt_logf_clone_flags(...) gt__logf_clone_flags(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_epoll_op(struct gt_allocator *alloc, int op);
#define gt_logf_epoll_op(...) gt__logf_epoll_op(GT_LOG_ARGS, __VA_ARGS__)

const char *gt__logf_epoll_event_events(struct gt_allocator *alloc,
					short events);
#define gt_logf_epoll_event_events(...) \
	gt__logf_epoll_event_events(GT_LOG_ARGS, __VA_ARGS__)
#else // __linux__
#endif // __linux__

#endif // GBTCP_COMMON_LOG_H
