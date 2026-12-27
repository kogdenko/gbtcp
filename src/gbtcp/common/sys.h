// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_SYS_H
#define GBTCP_COMMON_SYS_H

#include <assert.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/ethtool.h>
#include <linux/netlink.h>
#include <linux/perf_event.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#else
#include <net/if_dl.h>
#include <pthread_np.h>
#include <sched.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#endif

// FreeBSD: MAP_EXCL makes MAP_FIXED fail instead of replacing a mapping
#if !defined(MAP_FIXED_NOREPLACE) && defined(MAP_EXCL)
#define MAP_FIXED_NOREPLACE (MAP_FIXED | MAP_EXCL)
#endif

#include <gbtcp/config.h>
#include <gbtcp/common/types.h>

struct gt_logger;

// No logging, so the logger itself can use them
long gt_sys_write_safe(int fd, const void *buf, unsigned long count);
long gt_sys_write_all_safe(int fd, const void *buf, unsigned long count);

// The calls go to the logger given, which can be NULL: see gt_logger_printf()
int gt_sys_fork(struct gt_logger *logger);
int gt_sys_open(struct gt_logger *logger, const char *path, int flags,
		mode_t mode);
int gt_sys_fopen(struct gt_logger *logger, FILE **file, const char *path,
		 const char *mode);
int gt_sys_opendir(struct gt_logger *logger, DIR **pdir, const char *name);
#define gt_sys_closedir closedir
int gt_sys_fstat(struct gt_logger *logger, int fd, struct stat *buf);
int gt_sys_getgrnam(struct gt_logger *logger, const char *name,
		    struct group **pgroup);
int gt_sys_chown(struct gt_logger *logger, const char *path, uid_t owner,
		 gid_t group);
int gt_sys_fchown(struct gt_logger *logger, int fd, uid_t owner, gid_t group);
int gt_sys_chmod(struct gt_logger *logger, const char *path, mode_t mode);
int gt_sys_fchmod(struct gt_logger *logger, int fd, mode_t mode);
int gt_sys_ftruncate(struct gt_logger *logger, int fd, long off);
int gt_sys_realpath(struct gt_logger *logger, const char *path,
		    char *resolved_path);
int gt_sys_symlink(struct gt_logger *logger, const char *oldpath,
		   const char *newpath);
int gt_sys_unlink(struct gt_logger *logger, const char *path);
int gt_sys_rename(struct gt_logger *logger, const char *oldpath,
		  const char *newpath);
int gt_sys_pipe(struct gt_logger *logger, int pipefd[2]);
int gt_sys_socket(struct gt_logger *logger, int domain, int type, int protocol);
int gt_sys_socketpair(struct gt_logger *logger, int domain, int type,
		      int protocol, int sv[2]);
int gt_sys_connect(struct gt_logger *logger, int fd,
		   const struct sockaddr *addr, socklen_t addrlen);
int gt_sys_bind(struct gt_logger *logger, int fd, const struct sockaddr *addr,
		socklen_t addrlen);
int gt_sys_listen(struct gt_logger *logger, int fd, int backlog);
int gt_sys_accept4(struct gt_logger *logger, int fd, struct sockaddr *addr,
		   socklen_t *addrlen, int flags);
int gt_sys_shutdown(struct gt_logger *logger, int fd, int how);
int gt_sys_close(struct gt_logger *logger, int fd);
long gt_sys_read(struct gt_logger *logger, int fd, void *buf,
		 unsigned long count);
long gt_sys_recv(struct gt_logger *logger, int fd, void *buf, unsigned long len,
		 int flags);
long gt_sys_recvmsg(struct gt_logger *logger, int fd, struct msghdr *msg,
		    int flags);
long gt_sys_write(struct gt_logger *logger, int fd, const void *buf,
		  unsigned long count);
long gt_sys_write_all(struct gt_logger *logger, int fd, const void *buf,
		      unsigned long count);
long gt_sys_send(struct gt_logger *logger, int fd, const void *buf,
		 unsigned long len, int flags);
long gt_sys_send_all(struct gt_logger *logger, int fd, const void *buf,
		     unsigned long len, int flags);
long gt_sys_sendto(struct gt_logger *logger, int fd, const void *buf,
		   unsigned long len, int flags,
		   const struct sockaddr *dest_addr, socklen_t addrlen);
long gt_sys_sendmsg(struct gt_logger *logger, int fd, const struct msghdr *msg,
		    int flags);
int gt_sys_dup(struct gt_logger *logger, int fd);
int gt_sys_getsockopt(struct gt_logger *logger, int fd, int level, int optname,
		      void *optval, socklen_t *optlen);
int gt_sys_setsockopt(struct gt_logger *logger, int fd, int level, int optname,
		      void *optval, socklen_t optlen);
int gt_sys_getpeername(struct gt_logger *logger, int fd, struct sockaddr *addr,
		       socklen_t *addrlen);
int gt_sys_fcntl(struct gt_logger *logger, int fd, int cmd, unsigned long arg);
int gt_sys_fcntl_setfl_nonblock(struct gt_logger *logger, int fd,
				int *old_flags);
int gt_sys_ioctl(struct gt_logger *logger, int fd, unsigned long req,
		 unsigned long arg);
long gt_sys_syscall(struct gt_logger *logger, long number, unsigned long a1,
		    unsigned long a2, unsigned long a3, unsigned long a4,
		    unsigned long a5, unsigned long a6);
int gt_sys_flock(struct gt_logger *logger, int fd, int operation);
int gt_sys_ppoll(struct gt_logger *logger, struct pollfd *fds, nfds_t nfds,
		 const struct timespec *to, const sigset_t *sigmask);
int gt_sys_connect_timed(struct gt_logger *logger, int fd,
			 const struct sockaddr *addr, socklen_t addrlen,
			 u64 *to);
long gt_sys_read_timed(struct gt_logger *logger, int fd, void *buf,
		       unsigned long count, u64 *to);
long gt_sys_read_all(struct gt_logger *logger, int fd, void *buf,
		     unsigned long count, u64 *to);
int gt_sys_signal(struct gt_logger *logger, int signum, void **pres,
		  void (*handler)(int));
int gt_sys_sigaction(struct gt_logger *logger, int signum,
		     const struct sigaction *act, struct sigaction *oldact);
int gt_sys_sigprocmask(struct gt_logger *logger, int how, const sigset_t *set,
		       sigset_t *oldset);
int gt_sys_kill(struct gt_logger *logger, int pid, int sig);
int gt_sys_waitpid(struct gt_logger *logger, pid_t pid, int *status,
		   int options);
int gt_sys_daemon(struct gt_logger *logger, int nochdir, int noclose);
void *gt_sys_malloc(struct gt_logger *logger, unsigned long size);
char *gt_sys_strdup(struct gt_logger *logger, const char *s);
char *gt_sys_strndup(struct gt_logger *logger, const char *s, unsigned long n);
void gt_sys_free(void *ptr);
#define gt_sys_free_safe(ptr) \
	({ \
		gt_sys_free(ptr); \
		ptr = NULL; \
	})

int gt_sys_posix_memalign(struct gt_logger *logger, void **memptr,
			  unsigned long alignment, unsigned long size);
int gt_sys_mmap(struct gt_logger *logger, void **res, void *addr,
		unsigned long size, int prot, int flags, int fd, long offset);
int gt_sys_munmap(struct gt_logger *logger, void *ptr, unsigned long size);
int gt_sys_mprotect(struct gt_logger *logger, void *ptr, unsigned long size,
		    int prot);
int gt_sys_getifaddrs(struct gt_logger *logger, struct ifaddrs **ifap);
int gt_sys_if_indextoname(struct gt_logger *logger, int ifindex, char *ifname);
int gt_sys_if_nametoindex(struct gt_logger *logger, const char *ifname);

#ifdef __linux__
int gt_sys_epoll_create1(struct gt_logger *logger, int flags);
int gt_sys_epoll_pwait(struct gt_logger *logger, int ep_fd,
		       struct epoll_event *events, int maxevents, int timeout,
		       const sigset_t *sigmask);
int gt_sys_epoll_ctl(struct gt_logger *logger, int ep_fd, int op, int fd,
		     struct epoll_event *event);
int gt_sys_clone(struct gt_logger *logger, int (*fn)(void *), void *child_stack,
		 int flags, void *arg, void *ptid, void *tls, void *ctid);
#else // __linux__
int gt_sys_kqueue(struct gt_logger *logger);
int gt_sys_kevent(struct gt_logger *logger, int kq,
		  const struct kevent *changelist, int nchanges,
		  struct kevent *eventlist, int nevents,
		  const struct timespec *timeout);
#endif // __linux__

#endif // GBTCP_COMMON_SYS_H
