// SPDX-License-Identifier: LGPL-2.1-only

#include <link.h>

#include <gbtcp/common/log.h>
#include <gbtcp/kernel/subr.h>
#include <gbtcp/socket/syscall.h>

static u8
gt_is_in_gbtcp(void)
{
	return gt_in_gbtcp != 0;
}

#define GT_PRELOAD_FLAG_FD_ARG (1 << 0)
#define GT_PRELOAD_FLAG_FD_RET (1 << 1)
#define GT_PRELOAD_FLAG_PASSTHRU (1 << 2)

// The libc functions the preload passes calls through to. Only the preload
// resolves them with dlsym(): gbtcp itself calls libc directly and gets here.
// clang-format off
#define GT_PRELOAD_LIBC__X(_) \
	_(fork) \
	_(socket) \
	_(bind) \
	_(connect) \
	_(listen) \
	_(accept4) \
	_(shutdown) \
	_(close) \
	_(read) \
	_(readv) \
	_(recv) \
	_(recvfrom) \
	_(recvmsg) \
	_(write) \
	_(writev) \
	_(send) \
	_(sendto) \
	_(sendmsg) \
	_(fcntl) \
	_(ioctl) \
	_(getsockopt) \
	_(setsockopt) \
	_(getsockname) \
	_(getpeername) \
	_(ppoll) \
	_(sleep) \
	_(sigprocmask)

#ifdef __linux__
#define GT_PRELOAD_LIBC_X(_) \
	GT_PRELOAD_LIBC__X(_) \
	_(clone) \
	_(epoll_create1) \
	_(epoll_ctl) \
	_(epoll_pwait)
#else
#define GT_PRELOAD_LIBC_X(_) \
	GT_PRELOAD_LIBC__X(_) \
	_(kqueue) \
	_(kevent)
#endif
// clang-format on

#define GT_PRELOAD_LIBC_DECLARATION(name) \
	static __typeof__(name) *gt_preload_libc_##name##_fn;

GT_PRELOAD_LIBC_X(GT_PRELOAD_LIBC_DECLARATION);

#define GT_PRELOAD_LIBC_DLSYM(name) \
	if (gt_preload_libc_##name##_fn == NULL) { \
		gt_preload_libc_##name##_fn = dlsym(RTLD_NEXT, #name); \
		assert(gt_preload_libc_##name##_fn != NULL); \
	}

// Can be called before constructor, so we must resolve symbol via `dlsym` here
#define GT_PRELOAD_SYS_CALL(fn, ...) \
	({ \
		GT_PRELOAD_LIBC_DLSYM(fn); \
		(*gt_preload_libc_##fn##_fn)(__VA_ARGS__); \
	})

// gt_die() calls libc itself (logging): mark it as gbtcp code, so that the
// preload passes those calls through instead of failing the caller check again
#define gt_preload_die(format, ...) \
	({ \
		gt_in_gbtcp++; \
		gt_die(format, ##__VA_ARGS__); \
	})

#ifndef NDEBUG
struct gt_preload_text {
	unsigned long pt_start;
	unsigned long pt_end;
};

// Code of the gbtcp libraries, the preload aside. Filled by the constructor
static struct gt_preload_text gt_preload_gbtcp_text[8];
static int gt_preload_gbtcp_text_n;

static int
gt_preload_find_gbtcp_text(struct dl_phdr_info *info, size_t size, void *udata)
{
	int i;
	const char *name;
	struct gt_preload_text *t;
	__typeof__(info->dlpi_phdr) ph;

	name = strrchr(info->dlpi_name, '/');
	name = name == NULL ? info->dlpi_name : name + 1;
	if (strncmp(name, "libgbtcp-", 9) != 0 ||
	    strncmp(name, "libgbtcp-preload", 16) == 0) {
		return 0;
	}
	for (i = 0; i < info->dlpi_phnum; ++i) {
		ph = info->dlpi_phdr + i;
		if (ph->p_type != PT_LOAD || (ph->p_flags & PF_X) == 0) {
			continue;
		}
		if (gt_preload_gbtcp_text_n ==
		    GT_ARRAY_SIZE(gt_preload_gbtcp_text)) {
			return 1;
		}
		t = gt_preload_gbtcp_text + gt_preload_gbtcp_text_n++;
		t->pt_start = info->dlpi_addr + ph->p_vaddr;
		t->pt_end = t->pt_start + ph->p_memsz;
	}
	return 0;
}

// A call routed into gbtcp must come from the application.
static void
gt_preload_check_caller(const char *fn, void *ret)
{
	int i;
	unsigned long addr;
	struct gt_preload_text *t;

	addr = (unsigned long)ret;
	for (i = 0; i < gt_preload_gbtcp_text_n; ++i) {
		t = gt_preload_gbtcp_text + i;
		if (addr >= t->pt_start && addr < t->pt_end) {
			gt_preload_die("%s() called while already inside gbtcp",
				       fn);
		}
	}
}

#define GT_PRELOAD_CHECK_CALLER(fn) \
	gt_preload_check_caller(#fn, __builtin_return_address(0))
#else // NDEBUG
#define GT_PRELOAD_CHECK_CALLER(fn)
#endif // NDEBUG

#define GT_PRELOAD_HANDLE_ERROR(fn, flags, ...) \
	({ \
		int fd_; \
		ssize_t rc_; \
\
		rc_ = -1; \
		if (gt_errno == ENOTSUP && \
		    GT_FLAG_ISSET(flags, GT_PRELOAD_FLAG_FD_RET)) { \
			rc_ = GT_PRELOAD_SYS_CALL(fn, ##__VA_ARGS__); \
			if (rc_ > GT_FIRST_FD) { \
				fd_ = rc_; \
				GT_PRELOAD_SYS_CALL(close, fd_); \
				gt_preload_set_errno(ENFILE); \
				rc_ = -1; \
			} \
		} else { \
			gt_preload_set_errno(gt_errno); \
		} \
		rc_; \
	})

#define GT_PRELOAD_CALL(fn, fd, flags, ...) \
	({ \
		ssize_t rc; \
\
		if (GT_FLAG_ISSET(flags, GT_PRELOAD_FLAG_PASSTHRU) || \
		    gt_is_in_gbtcp() || \
		    (GT_FLAG_ISSET(flags, GT_PRELOAD_FLAG_FD_ARG) && \
		     fd < GT_FIRST_FD)) { \
			rc = GT_PRELOAD_SYS_CALL(fn, ##__VA_ARGS__); \
		} else { \
			GT_PRELOAD_CHECK_CALLER(fn); \
			rc = gt_##fn(__VA_ARGS__); \
			if (rc == -1) { \
				rc = GT_PRELOAD_HANDLE_ERROR(fn, flags, \
							     ##__VA_ARGS__); \
			} \
		} \
		rc; \
	})

#define gt_preload_fork fork
#define gt_preload_vfork vfork
#define gt_preload_socket socket
#define gt_preload_bind bind
#define gt_preload_connect connect
#define gt_preload_listen listen
#define gt_preload_accept accept
#define gt_preload_accept4 accept4
#define gt_preload_shutdown shutdown
#define gt_preload_close close
#define gt_preload_read read
#define gt_preload_readv readv
#define gt_preload_recv recv
#define gt_preload_recvfrom recvfrom
#define gt_preload_recvmsg recvmsg
#define gt_preload_write write
#define gt_preload_writev writev
#define gt_preload_send send
#define gt_preload_sendto sendto
#define gt_preload_sendmsg sendmsg
#define gt_preload_fcntl fcntl
#define gt_preload_ioctl ioctl
#define gt_preload_getsockopt getsockopt
#define gt_preload_setsockopt setsockopt
#define gt_preload_getsockname getsockname
#define gt_preload_getpeername getpeername
#define gt_preload_ppoll ppoll
#define gt_preload_poll poll
#define gt_preload_pselect pselect
#define gt_preload_select select
#define gt_preload_sleep sleep
#define gt_preload_sigprocmask sigprocmask
#define gt_preload_sigsuspend sigsuspend

#ifdef __linux__
#define gt_preload_clone clone
#define gt_preload_epoll_create1 epoll_create1
#define gt_preload_epoll_create epoll_create
#define gt_preload_epoll_ctl epoll_ctl
#define gt_preload_epoll_pwait epoll_pwait
#define gt_preload_epoll_wait epoll_wait
#else // __linux__
#define gt_preload_rfork rfork
#define gt_preload_kevent kevent
#define gt_preload_kqueue kqueue
#endif // __linux__

__attribute__((constructor)) static void
gt_preload_constructor(void)
{
	GT_PRELOAD_LIBC_X(GT_PRELOAD_LIBC_DLSYM);
#ifndef NDEBUG
	dl_iterate_phdr(gt_preload_find_gbtcp_text, NULL);
#endif // NDEBUG
}

static void
gt_preload_set_errno(int e)
{
	errno = e;
}

pid_t
gt_preload_fork(void)
{
	int rc;

	rc = GT_PRELOAD_CALL(fork, 0, 0);
	return rc;
}

pid_t
gt_preload_vfork(void)
{
	assert(0);
	errno = EINVAL;
	return -1;
}

int
gt_preload_socket(int domain, int type, int protocol)
{
	int rc, pf;

	pf = GT_PRELOAD_FLAG_FD_RET;
	if (domain != AF_INET) {
		GT_FLAG_SET(pf, GT_PRELOAD_FLAG_PASSTHRU);
	}
	rc = GT_PRELOAD_CALL(socket, 0, pf, domain, type, protocol);
	return rc;
}

int
gt_preload_bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(bind, fd, GT_PRELOAD_FLAG_FD_ARG, fd, addr,
			     addrlen);
	return rc;
}

int
gt_preload_connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(connect, fd, GT_PRELOAD_FLAG_FD_ARG, fd, addr,
			     addrlen);
	return rc;
}

int
gt_preload_listen(int fd, int backlog)
{
	int rc;

	rc = GT_PRELOAD_CALL(listen, fd, GT_PRELOAD_FLAG_FD_ARG, fd, backlog);
	return rc;
}

int
gt_preload_accept(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = gt_preload_accept4(fd, addr, addrlen, 0);
	return rc;
}

int
gt_preload_accept4(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	int rc;

	rc = GT_PRELOAD_CALL(accept4, fd,
			     GT_PRELOAD_FLAG_FD_ARG | GT_PRELOAD_FLAG_FD_RET,
			     fd, addr, addrlen, flags);
	return rc;
}

int
gt_preload_shutdown(int fd, int how)
{
	int rc;

	rc = GT_PRELOAD_CALL(shutdown, fd, GT_PRELOAD_FLAG_FD_ARG, fd, how);
	return rc;
}

int
gt_preload_close(int fd)
{
	int rc;

	rc = GT_PRELOAD_CALL(close, fd, GT_PRELOAD_FLAG_FD_ARG, fd);
	return rc;
}

ssize_t
gt_preload_read(int fd, void *buf, size_t count)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(read, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, count);
	return rc;
}

ssize_t
gt_preload_readv(int fd, const struct iovec *iov, int iovcnt)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(readv, fd, GT_PRELOAD_FLAG_FD_ARG, fd, iov,
			     iovcnt);
	return rc;
}

ssize_t
gt_preload_recv(int fd, void *buf, size_t len, int flags)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(recv, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, len,
			     flags);
	return rc;
}

ssize_t
gt_preload_recvfrom(int fd, void *buf, size_t len, int flags,
		    struct sockaddr *src_addr, socklen_t *addrlen)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(recvfrom, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, len,
			     flags, src_addr, addrlen);
	return rc;
}

ssize_t
gt_preload_recvmsg(int fd, struct msghdr *msg, int flags)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(recvmsg, fd, GT_PRELOAD_FLAG_FD_ARG, fd, msg,
			     flags);
	return rc;
}

ssize_t
gt_preload_write(int fd, const void *buf, size_t count)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(write, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, count);
	return rc;
}

ssize_t
gt_preload_writev(int fd, const struct iovec *iov, int iovcnt)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(writev, fd, GT_PRELOAD_FLAG_FD_ARG, fd, iov,
			     iovcnt);
	return rc;
}

ssize_t
gt_preload_send(int fd, const void *buf, size_t len, int flags)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(send, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, len,
			     flags);
	return rc;
}

ssize_t
gt_preload_sendto(int fd, const void *buf, size_t len, int flags,
		  const struct sockaddr *dest_addr, socklen_t addrlen)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(sendto, fd, GT_PRELOAD_FLAG_FD_ARG, fd, buf, len,
			     flags, dest_addr, addrlen);
	return rc;
}

ssize_t
gt_preload_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	ssize_t rc;

	rc = GT_PRELOAD_CALL(sendmsg, fd, GT_PRELOAD_FLAG_FD_ARG, fd, msg,
			     flags);
	return rc;
}

int
gt_preload_fcntl(int fd, int cmd, ...)
{
	int rc;
	unsigned long arg;
	va_list ap;

	va_start(ap, cmd);
	arg = va_arg(ap, unsigned long);
	va_end(ap);
	rc = GT_PRELOAD_CALL(fcntl, fd, GT_PRELOAD_FLAG_FD_ARG, fd, cmd, arg);
	return rc;
}

int
gt_preload_ioctl(int fd, unsigned long request, ...)
{
	int rc;
	va_list ap;
	unsigned long arg;

	va_start(ap, request);
	arg = va_arg(ap, unsigned long);
	va_end(ap);
	rc = GT_PRELOAD_CALL(ioctl, fd, GT_PRELOAD_FLAG_FD_ARG, fd, request,
			     arg);
	return rc;
}

int
gt_preload_ppoll(struct pollfd *pfds, nfds_t npfds, const struct timespec *to,
		 const sigset_t *sigmask)
{
	int rc;

	rc = GT_PRELOAD_CALL(ppoll, 0, 0, pfds, npfds, to, sigmask);
	return rc;
}

int
gt_preload_poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	int rc;
	struct timespec ts;

	if (timeout < 0) {
		rc = gt_preload_ppoll(fds, nfds, NULL, NULL);
	} else {
		ts.tv_sec = timeout / 1000;
		ts.tv_nsec = (timeout - ts.tv_sec * 1000) * 1000000;
		rc = gt_preload_ppoll(fds, nfds, &ts, NULL);
	}
	return rc;
}

// The poll events that put an fd into each set of select(). As in the Linux
// kernel
#define GT_PRELOAD_SELECT_IN (POLLIN | POLLHUP | POLLERR)
#define GT_PRELOAD_SELECT_OUT (POLLOUT | POLLERR)
#define GT_PRELOAD_SELECT_EX POLLPRI

int
gt_preload_pselect(int n, fd_set *rfds, fd_set *wfds, fd_set *efds,
		   const struct timespec *timeout, const sigset_t *sigmask)
{
	int i, rc, fd, npfds;
	struct pollfd *pfd, pfds[FD_SETSIZE];

	if (n < 0) {
		gt_preload_set_errno(EINVAL);
		return -1;
	}
	npfds = 0;
	for (fd = 0; fd < GT_MIN(n, FD_SETSIZE); ++fd) {
		pfd = pfds + npfds;
		pfd->fd = fd;
		pfd->events = 0;
		pfd->revents = 0;
		if (rfds != NULL && FD_ISSET(fd, rfds)) {
			pfd->events |= POLLIN;
		}
		if (wfds != NULL && FD_ISSET(fd, wfds)) {
			pfd->events |= POLLOUT;
		}
		if (efds != NULL && FD_ISSET(fd, efds)) {
			pfd->events |= POLLPRI;
		}
		if (pfd->events) {
			npfds++;
		}
	}
	rc = gt_preload_ppoll(pfds, npfds, timeout, sigmask);
	if (rc < 0) {
		return rc;
	}
	for (i = 0; i < npfds; ++i) {
		if (pfds[i].revents & POLLNVAL) {
			gt_preload_set_errno(EBADF);
			return -1;
		}
	}
	// Not before: on error the sets must be left unchanged
	if (rfds != NULL) {
		FD_ZERO(rfds);
	}
	if (wfds != NULL) {
		FD_ZERO(wfds);
	}
	if (efds != NULL) {
		FD_ZERO(efds);
	}
	// select() returns the number of bits set in all the sets
	rc = 0;
	for (i = 0; i < npfds; ++i) {
		pfd = pfds + i;
		if ((pfd->events & POLLIN) &&
		    (pfd->revents & GT_PRELOAD_SELECT_IN)) {
			FD_SET(pfd->fd, rfds);
			rc++;
		}
		if ((pfd->events & POLLOUT) &&
		    (pfd->revents & GT_PRELOAD_SELECT_OUT)) {
			FD_SET(pfd->fd, wfds);
			rc++;
		}
		if ((pfd->events & POLLPRI) &&
		    (pfd->revents & GT_PRELOAD_SELECT_EX)) {
			FD_SET(pfd->fd, efds);
			rc++;
		}
	}
	return rc;
}

int
gt_preload_select(int nfds, fd_set *readfds, fd_set *writefds,
		  fd_set *exceptfds, struct timeval *tv)
{
	int rc;
	struct timespec *ts, ts_buf;

	if (tv == NULL) {
		ts = NULL;
	} else {
		ts = &ts_buf;
		ts->tv_sec = tv->tv_sec;
		ts->tv_nsec = tv->tv_usec * 1000;
	}
	rc = gt_preload_pselect(nfds, readfds, writefds, exceptfds, ts, NULL);
	return rc;
}

unsigned int
gt_preload_sleep(unsigned int seconds)
{
	int rc;

	rc = GT_PRELOAD_CALL(sleep, 0, 0, seconds);
	return rc;
}

int
gt_preload_getsockopt(int fd, int level, int optname, void *optval,
		      socklen_t *optlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(getsockopt, fd, GT_PRELOAD_FLAG_FD_ARG, fd, level,
			     optname, optval, optlen);
	return rc;
}

int
gt_preload_setsockopt(int fd, int level, int optname, const void *optval,
		      socklen_t optlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(setsockopt, fd, GT_PRELOAD_FLAG_FD_ARG, fd, level,
			     optname, optval, optlen);
	return rc;
}

int
gt_preload_getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(getsockname, fd, GT_PRELOAD_FLAG_FD_ARG, fd, addr,
			     addrlen);
	return rc;
}

int
gt_preload_getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = GT_PRELOAD_CALL(getpeername, fd, GT_PRELOAD_FLAG_FD_ARG, fd, addr,
			     addrlen);
	return rc;
}

int
gt_preload_sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
	int rc;

	rc = GT_PRELOAD_CALL(sigprocmask, 0, 0, how, set, oldset);
	return rc;
}

int
gt_preload_sigsuspend(const sigset_t *mask)
{
	return gt_preload_ppoll(NULL, 0, NULL, mask);
}

#ifdef __linux__
int
gt_preload_clone(int (*fn)(void *), void *child_stack, int flags, void *arg,
		 ...)
{
	int rc;
	void *ptid, *tls, *ctid;
	va_list ap;

	va_start(ap, arg);
	ptid = va_arg(ap, void *);
	tls = va_arg(ap, void *);
	ctid = va_arg(ap, void *);
	va_end(ap);
	rc = GT_PRELOAD_CALL(clone, 0, 0, fn, child_stack, flags, arg, ptid,
			     tls, ctid);
	return rc;
}

int
gt_preload_epoll_create1(int flags)
{
	int rc;

	rc = GT_PRELOAD_CALL(epoll_create1, 0, GT_PRELOAD_FLAG_FD_RET, flags);
	return rc;
}

int
gt_preload_epoll_create(int size)
{
	int rc;

	rc = gt_preload_epoll_create1(EPOLL_CLOEXEC);
	return rc;
}

int
gt_preload_epoll_ctl(int ep_fd, int op, int fd, struct epoll_event *event)
{
	int rc;

	rc = GT_PRELOAD_CALL(epoll_ctl, ep_fd, GT_PRELOAD_FLAG_FD_ARG, ep_fd,
			     op, fd, event);
	return rc;
}

int
gt_preload_epoll_pwait(int ep_fd, struct epoll_event *events, int maxevents,
		       int timeout, const sigset_t *sigmask)
{
	int rc;

	rc = GT_PRELOAD_CALL(epoll_pwait, ep_fd, GT_PRELOAD_FLAG_FD_ARG, ep_fd,
			     events, maxevents, timeout, sigmask);
	return rc;
}

int
gt_preload_epoll_wait(int ep_fd, struct epoll_event *events, int maxevents,
		      int timeout)
{
	int rc;

	rc = gt_preload_epoll_pwait(ep_fd, events, maxevents, timeout, NULL);
	return rc;
}

#else // __linux__
pid_t
gt_preload_rfork(int flags)
{
	assert(0);
	gt_preload_set_errno(EINVAL);
	return -1;
}

int
gt_preload_kqueue(void)
{
	int rc;

	rc = GT_PRELOAD_CALL(kqueue, 0, GT_PRELOAD_FLAG_FD_RET);
	return rc;
}

int
gt_preload_kevent(int kq, const struct kevent *changelist, int nchanges,
		  struct kevent *eventlist, int nevents,
		  const struct timespec *timeout)
{
	int rc;

	rc = GT_PRELOAD_CALL(kevent, kq, GT_PRELOAD_FLAG_FD_ARG, kq, changelist,
			     nchanges, eventlist, nevents, timeout);
	return rc;
}
#endif // __linux__
