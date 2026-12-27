// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_SYSCALL_H
#define GBTCP_SYSCALL_H

#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <netinet/tcp.h>
#include <sys/epoll.h>
#else
#include <sys/event.h>
#include <sys/time.h>
#endif

#include <gbtcp/kernel/subr.h>
#include <gbtcp/socket/file.h>

#define GT_SYSCALL_RETURN(rc) \
	if (rc < 0) { \
		gt_errno = -rc; \
		return -1; \
	} else { \
		return rc; \
	}

// Non-zero while this thread executes gbtcp code. gbtcp calls libc functions
// directly (read(), ppoll(), ...), so in a preloaded application they reach
// the preload, which passes them through to libc while this is set. Held by
// gt_syscall_lock(). Zeroed while the application's aio callbacks run
// (file_aio_call()), so a count: gt_* calls from a callback nest the lock
extern __thread int gt_in_gbtcp;

int gt_syscall_lock(void);
void gt_syscall_unlock(void);

extern __thread int gt_errno;

pid_t gt_fork(void);
int gt_socket(int, int, int);
int gt_connect(int, const struct sockaddr *, socklen_t);
int gt_bind(int, const struct sockaddr *, socklen_t);
int gt_listen(int, int);
int gt_accept4(int, struct sockaddr *, socklen_t *, int);
int gt_shutdown(int, int);
int gt_close(int);
ssize_t gt_read(int, void *, size_t);
ssize_t gt_readv(int, const struct iovec *, int);
ssize_t gt_recv(int, void *, size_t, int);
ssize_t gt_recvfrom(int, void *, size_t, int, struct sockaddr *, socklen_t *);
ssize_t gt_recvmsg(int, struct msghdr *, int);
ssize_t gt_write(int, const void *, size_t);
ssize_t gt_writev(int, const struct iovec *, int);
ssize_t gt_send(int, const void *, size_t, int);
ssize_t gt_sendto(int, const void *, size_t, int, const struct sockaddr *,
		  socklen_t);
ssize_t gt_sendmsg(int, const struct msghdr *, int);
int gt_getsockopt(int, int, int, void *, socklen_t *);
int gt_setsockopt(int, int, int, const void *, socklen_t);
int gt_getsockname(int, struct sockaddr *, socklen_t *);
int gt_getpeername(int, struct sockaddr *, socklen_t *);
int gt_fcntl(int, int, uintptr_t);
int gt_ioctl(int, unsigned long, uintptr_t);
int gt_poll(struct pollfd *, nfds_t, int);
int gt_ppoll(struct pollfd *, nfds_t, const struct timespec *,
	     const sigset_t *);
unsigned int gt_sleep(unsigned int);
int gt_sigprocmask(int, const sigset_t *, sigset_t *);

int gt_aio_cancel(int);
int gt_aio_set(int, gt_aio_f);
ssize_t gt_aio_recvfrom(int, struct iovec *, int, struct sockaddr *,
			socklen_t *);
ssize_t gt_recvdrain(int, size_t);
int gt_sysctl(const char *, char *, const char *);
int gt_get_version(char *, int);

#ifdef __linux__
int gt_clone(int (*)(void *), void *, int, void *, void *, void *, void *);
int gt_epoll_create1(int);
int gt_epoll_ctl(int, int, int, struct epoll_event *);
int gt_epoll_pwait(int, struct epoll_event *, int, int, const sigset_t *);
#else // __linux__
int gt_kqueue(void);
int gt_kevent(int, const struct kevent *, int, struct kevent *, int,
	      const struct timespec *);
#endif // __linux__

#endif
