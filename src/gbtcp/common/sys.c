// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>

long
gt_sys_write_safe(int fd, const void *buf, unsigned long count)
{
	long rc;

restart:
	rc = write(fd, buf, count);
	if (rc == -1) {
		rc = -errno;
		if (rc == -EINTR) {
			goto restart;
		}
	}

	return rc;
}

long
gt_sys_write_all_safe(int fd, const void *buf, unsigned long count)
{
	long rc;
	unsigned long off;

	for (off = 0; off < count; off += rc) {
		rc = gt_sys_write_safe(fd, (const u8 *)buf + off, count - off);
		if (rc < 0) {
			return rc;
		}
	}
	return 0;
}

// To the logger of the caller
#define gt_debug(...) gt_logger_debug(logger, ##__VA_ARGS__)
#define gt_info(...) gt_logger_info(logger, ##__VA_ARGS__)
#define gt_notice(...) gt_logger_notice(logger, ##__VA_ARGS__)
#define gt_err(...) gt_logger_err(logger, ##__VA_ARGS__)

// Calls func on the rest of buf until all of count is done. Returns 0, or the
// first error
#define GT_DO_ALL(func, logger, fd, buf, count, ...) \
	({ \
		long rc, ret, off; \
\
		ret = 0; \
		for (off = 0; off < count; off += rc) { \
			rc = func(logger, fd, (u8 *)buf + off, count - off, \
				  ##__VA_ARGS__); \
			if (rc < 0) { \
				ret = rc; \
				break; \
			} \
		} \
		ret; \
	})

int
gt_sys_fork(struct gt_logger *logger)
{
	int rc;

	rc = fork();
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("fork() failed (%s)", strerror(-rc));
	} else {
		gt_notice("fork() return pid:%d", rc);
	}
	return rc;
}

int
gt_sys_open(struct gt_logger *logger, const char *path, int flags, mode_t mode)
{
	int rc;

restart:
	rc = open(path, flags, mode);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else {
			gt_err("open('%s') failed (%s)", path, strerror(-rc));
		}
	} else {
		gt_info("open('%s') return fd=%d", path, rc);
	}
	return rc;
}

int
gt_sys_fopen(struct gt_logger *logger, FILE **file, const char *path,
	     const char *mode)
{
	int rc;

	*file = fopen(path, mode);
	if (*file == NULL) {
		rc = -errno;
		assert(rc);
		gt_err("fopen('%s', '%s') failed (%s)", path, mode,
		       strerror(-rc));
	} else {
		rc = 0;
		gt_info("fopen(%s', '%s') return file:%p", path, mode, *file);
	}
	return rc;
}

int
gt_sys_opendir(struct gt_logger *logger, DIR **pdir, const char *name)
{
	int rc;

	*pdir = opendir(name);
	if (*pdir == NULL) {
		rc = -errno;
		assert(rc);
		gt_err("opendir('%s') failed (%s)", name, strerror(-rc));
	} else {
		rc = 0;
		gt_info("opendir('%s') return dir:%p", name, *pdir);
	}
	return rc;
}

/*int
gt_sys_stat(const char *path, struct stat *buf)
{
	int rc;

	rc = stat(path, buf);
	if (rc == -1) {
		rc = -errno;
		assert(errno);
		gt_err("failed; path:'%s' (%s)", path, strerror(-rc));
	} else {
		gt_info("ok; path:'%s'", path);
	}
	return rc;
}*/

int
gt_sys_fstat(struct gt_logger *logger, int fd, struct stat *buf)
{
	int rc;

	rc = fstat(fd, buf);
	if (rc == -1) {
		rc = -errno;
		assert(errno);
		gt_err("fstat(fd:%d') failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("fstat(fd:%d) ok", fd);
	}
	return rc;
}

int
gt_sys_getgrnam(struct gt_logger *logger, const char *name,
		struct group **pgroup)
{
	int rc;

restart:
	rc = 0;
	*pgroup = getgrnam(name);
	if (*pgroup == NULL) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else {
			gt_err("getgrnam('%s') failed (%s)", name,
			       strerror(-rc));
		}
	} else {
		gt_info("getgrnam('%s') ok", name);
	}
	return rc;
}

int
gt_sys_chown(struct gt_logger *logger, const char *path, uid_t owner,
	     gid_t group)
{
	int rc;

	rc = chown(path, owner, group);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("chown('%s', uid:%d, gid:%d) failed (%s)", path, owner,
		       group, strerror(-rc));
	} else {
		gt_info("chown('%s', uid:%d, gid:%d) ok", path, owner, group);
	}
	return rc;
}

int
gt_sys_fchown(struct gt_logger *logger, int fd, uid_t owner, gid_t group)
{
	int rc;

	rc = fchown(fd, owner, group);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("fchown(fd:%d, uid:%d, gid:%d) failed (%s)", fd, owner,
		       group, strerror(-rc));
	} else {
		gt_info("fchown(fd:%d, uid:%d, gid:%d) ok", fd, owner, group);
	}
	return rc;
}

int
gt_sys_chmod(struct gt_logger *logger, const char *path, mode_t mode)
{
	int rc;

	rc = chmod(path, mode);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("chmod('%s', '%o') failed (%s)", path, mode,
		       strerror(-rc));
	} else {
		gt_info("chmod('%s', '%o') ok", path, mode);
	}
	return rc;
}

int
gt_sys_fchmod(struct gt_logger *logger, int fd, mode_t mode)
{
	int rc;

	rc = fchmod(fd, mode);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("fchmod(fd:%d, '%o') failed (%s)", fd, mode,
		       strerror(-rc));
	} else {
		gt_info("fchmod(fd:%d, '%o') ok", fd, mode);
	}
	return rc;
}

int
gt_sys_ftruncate(struct gt_logger *logger, int fd, long off)
{
	int rc;

restart:
	rc = ftruncate(fd, off);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else {
			gt_err("ftruncate(fd:%d, %ld) failed (%s)", fd, off,
			       strerror(-rc));
		}
	} else {
		gt_info("ftruncate(fd:%d, %ld) ok", fd, off);
	}
	return rc;
}

int
gt_sys_realpath(struct gt_logger *logger, const char *path, char *resolved_path)
{
	int rc;
	char *res;

	res = realpath(path, resolved_path);
	if (res == NULL) {
		rc = -errno;
		assert(rc);
		gt_err("realpath('%s') failed (%s)", path, strerror(-rc));
	} else {
		rc = 0;
		gt_info("realpath('%s') return '%s'", path, resolved_path);
	}
	return rc;
}

int
gt_sys_symlink(struct gt_logger *logger, const char *oldpath,
	       const char *newpath)
{
	int rc;

	rc = symlink(oldpath, newpath);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("symlink('%s', '%s') failed (%s)", oldpath, newpath,
		       strerror(-rc));
	} else {
		gt_info("symlink('%s', '%s') ok", oldpath, newpath);
	}
	return rc;
}

int
gt_sys_unlink(struct gt_logger *logger, const char *path)
{
	int rc;
	struct stat st;

	rc = lstat(path, &st);
	if (rc == 0) {
		if (S_ISREG(st.st_mode) || S_ISSOCK(st.st_mode)) {
			rc = unlink(path);
		} else {
			rc = -1;
			errno = EPERM;
		}
	}
	if (rc == -1) {
		rc = -errno;
		assert(rc);
	}
	if (rc < 0 && rc != -ENOENT) {
		gt_err("unlink('%s') failed (%s)", path, strerror(-rc));
	} else {
		gt_info("unlink('%s') ok (%s)", path, strerror(-rc));
	}
	return rc;
}

int
gt_sys_rename(struct gt_logger *logger, const char *oldpath,
	      const char *newpath)
{
	int rc;

	rc = rename(oldpath, newpath);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("rename('%s', '%s') failed (%s)", oldpath, newpath,
		       strerror(-rc));
	} else {
		gt_info("rename('%s', '%s') ok", oldpath, newpath);
	}
	return rc;
}

int
gt_sys_pipe(struct gt_logger *logger, int pipefd[2])
{
	int rc;

	rc = pipe(pipefd);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("pipe() failed (%s)", strerror(-rc));
	} else {
		gt_info("pipe() return rfd:%d, wfd:%d", pipefd[0], pipefd[1]);
	}
	return rc;
}

int
gt_sys_socket(struct gt_logger *logger, int domain, int type, int protocol)
{
	int rc, type_noflags, flags;

	flags = SOCK_TYPE_FLAGS(type);
	type_noflags = SOCK_TYPE_NOFLAGS(type);
	rc = socket(domain, type, protocol);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		gt_err("socket('%s', '%s', '%s') failed (%s)",
		       gt_logf_socket_domain(domain),
		       gt_logf_socket_type(type_noflags),
		       gt_logf_socket_flags(flags), strerror(-rc));
	} else {
		gt_info("socket('%s', '%s', '%s') return fd:%d",
			gt_logf_socket_domain(domain),
			gt_logf_socket_type(type_noflags),
			gt_logf_socket_flags(flags), rc);
	}
	return rc;
}

int
gt_sys_socketpair(struct gt_logger *logger, int domain, int type, int protocol,
		  int sv[2])
{
	int rc, type_noflags, flags;

	flags = SOCK_TYPE_FLAGS(type);
	type_noflags = SOCK_TYPE_NOFLAGS(type);
	rc = socketpair(domain, type, protocol, sv);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		gt_err("socketpair('%s', '%s', '%s') failed (%s)",
		       gt_logf_socket_domain(domain),
		       gt_logf_socket_type(type_noflags),
		       gt_logf_socket_flags(flags), strerror(-rc));
	} else {
		gt_info("socketpair('%s', '%s', '%s') return fd:%d, fd:%d",
			gt_logf_socket_domain(domain),
			gt_logf_socket_type(type_noflags),
			gt_logf_socket_flags(flags), sv[0], sv[1]);
	}
	return rc;
}

int
gt_sys_connect(struct gt_logger *logger, int fd, const struct sockaddr *addr,
	       socklen_t addrlen)
{
	int rc;

	rc = connect(fd, addr, addrlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
	}
	if (rc < 0 && rc != -EINPROGRESS) {
		gt_err("connect(fd=%d, '%s') failed (%s)", fd,
		       gt_logf_sockaddr(addr, addrlen), strerror(-rc));
	} else {
		gt_info("connect(fd=%d, '%s') ok", fd,
			gt_logf_sockaddr(addr, addrlen));
	}
	return rc;
}

int
gt_sys_bind(struct gt_logger *logger, int fd, const struct sockaddr *addr,
	    socklen_t addrlen)
{
	int rc;

	rc = bind(fd, addr, addrlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		gt_err("bind(fd:%d, '%s') failed (%s)", fd,
		       gt_logf_sockaddr(addr, addrlen), strerror(-rc));
	} else {
		gt_info("bind(fd:%d, '%s') ok", fd,
			gt_logf_sockaddr(addr, addrlen));
	}
	return rc;
}

int
gt_sys_listen(struct gt_logger *logger, int fd, int backlog)
{
	int rc;

	rc = listen(fd, backlog);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		gt_err("listen(fd:%d, %d) failed (%s)", fd, backlog,
		       strerror(-rc));
	} else {
		gt_info("listen(fd:%d, %d) ok", fd, backlog);
	}
	return rc;
}

int
gt_sys_accept4(struct gt_logger *logger, int fd, struct sockaddr *addr,
	       socklen_t *addrlen, int flags)
{
	int rc;

	rc = accept4(fd, addr, addrlen, flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc != -EAGAIN) {
			gt_err("accept(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("accept(fd:%d) return newfd:%d", fd, rc);
	}
	return rc;
}

int
gt_sys_shutdown(struct gt_logger *logger, int fd, int how)
{
	int rc;

	rc = shutdown(fd, how);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("shutdown(fd:%d, '%s') failed (%s)", fd,
		       gt_logf_shutdown_how(how), strerror(-rc));
	} else {
		gt_info("shutdown(fd:%d, '%s') ok", fd,
			gt_logf_shutdown_how(how));
	}
	return rc;
}

int
gt_sys_close(struct gt_logger *logger, int fd)
{
	int rc;

	if (fd < 0) {
		return 0;
	}
	rc = close(fd);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		//gt_err("close(fd:%d) failed (%s)", fd, strerror(-rc));
	} else {
		//gt_info("close(fd:%d) ok", fd);
	}
	return rc;
}

long
gt_sys_read(struct gt_logger *logger, int fd, void *buf, unsigned long count)
{
	long rc;

restart:
	rc = read(fd, buf, count);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc != -EAGAIN) {
			gt_err("read(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("read(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

#if 0
gt_sys_readv
#endif

long
gt_sys_recv(struct gt_logger *logger, int fd, void *buf, unsigned long len,
	    int flags)
{
	long rc;

restart:
	rc = recv(fd, buf, len, flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc != -EAGAIN) {
			gt_err("recv(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("recv(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

#if 0
gt_sys_recvfrom
#endif

long
gt_sys_recvmsg(struct gt_logger *logger, int fd, struct msghdr *msg, int flags)
{
	long rc;

restart:
	rc = recvmsg(fd, msg, flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc != -EAGAIN) {
			gt_err("recvmsg(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("recvmsg(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

long
gt_sys_write(struct gt_logger *logger, int fd, const void *buf,
	     unsigned long count)
{
	long rc;

restart:
	rc = write(fd, buf, count);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc == -EAGAIN) {
			gt_err("write(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("write(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

long
gt_sys_write_all(struct gt_logger *logger, int fd, const void *buf,
		 unsigned long count)
{
	long rc;

	rc = GT_DO_ALL(gt_sys_write, logger, fd, buf, count);
	return rc;
}

long
gt_sys_send(struct gt_logger *logger, int fd, const void *buf,
	    unsigned long len, int flags)
{
	long rc;

restart:
	rc = send(fd, buf, len, flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc != -EAGAIN) {
			gt_err("send(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("send(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

long
gt_sys_send_all(struct gt_logger *logger, int fd, const void *buf,
		unsigned long len, int flags)
{
	long rc;

	rc = GT_DO_ALL(gt_sys_send, logger, fd, buf, len, flags);
	return rc;
}

long
gt_sys_sendto(struct gt_logger *logger, int fd, const void *buf,
	      unsigned long len, int flags, const struct sockaddr *dest_addr,
	      socklen_t addrlen)
{
	long rc;

restart:
	rc = sendto(fd, buf, len, flags, dest_addr, addrlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else if (rc != -EAGAIN) {
			gt_err("sendto(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("sendto(fd:%d) return %ld", fd, rc);
	}
	return rc;
}

long
gt_sys_sendmsg(struct gt_logger *logger, int fd, const struct msghdr *msg,
	       int flags)
{
	long rc;

restart:
	rc = sendmsg(fd, msg, flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
	}
	if (rc < 0 && rc != -EPIPE) {
		if (rc == -EINTR) {
			goto restart;
		}
		gt_err("sendmsg(fd:%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("sendmsg(fd:%d) return %ld (%s)", fd, rc,
			strerror(-rc));
	}
	return rc;
}

#if 0
gt_sys_sendfile
#endif

int
gt_sys_dup(struct gt_logger *logger, int fd)
{
	int rc;

	rc = dup(fd);
	if (rc == -1) {
		rc = -errno;
		assert(rc < 0);
		gt_err("dup(fd:%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("dup(fd:%d) return newfd:%d", fd, rc);
	}
	return rc;
}

#if 0
gt_sys_dup2
#endif

int
gt_sys_getsockopt(struct gt_logger *logger, int fd, int level, int optname,
		  void *optval, socklen_t *optlen)
{
	int rc;

	rc = getsockopt(fd, level, optname, optval, optlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("getsockopt(fd:%d, '%s', '%s') failed (%s)", fd,
		       gt_logf_sockopt_level(level),
		       gt_logf_sockopt_optname(level, optname), strerror(-rc));
	} else {
		gt_info("getsockopt(fd:%d, '%s', '%s') ok", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname));
	}
	return rc;
}

int
gt_sys_setsockopt(struct gt_logger *logger, int fd, int level, int optname,
		  void *optval, socklen_t optlen)
{
	int rc;

	rc = setsockopt(fd, level, optname, optval, optlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("setsockopt(fd:%d, '%s', '%s') failed (%s)", fd,
		       gt_logf_sockopt_level(level),
		       gt_logf_sockopt_optname(level, optname), strerror(-rc));
	} else {
		gt_info("setsockopt(fd:%d, '%s', '%s') ok", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname));
	}
	return rc;
}

int
gt_sys_getpeername(struct gt_logger *logger, int fd, struct sockaddr *addr,
		   socklen_t *addrlen)
{
	int rc;

	assert(addr != NULL);
	assert(addrlen != NULL);
	rc = getpeername(fd, addr, addrlen);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("getpeername(fd:%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("getpeername(fd:%d) return '%s'", fd,
			gt_logf_sockaddr(addr, *addrlen));
	}
	return rc;
}

#if 0
gt_sys_getsockname
#endif

int
gt_sys_fcntl(struct gt_logger *logger, int fd, int cmd, unsigned long arg)
{
	int rc;

	rc = fcntl(fd, cmd, arg);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("fcntl(fd:%d, '%s') failed (%s)", fd,
		       gt_logf_fcntl_cmd(cmd), strerror(-rc));
	} else {
		gt_info("fcntl(fd:%d, '%s') ok", fd, gt_logf_fcntl_cmd(cmd));
	}
	return rc;
}

int
gt_sys_ioctl(struct gt_logger *logger, int fd, unsigned long req,
	     unsigned long arg)
{
	int rc;

	rc = ioctl(fd, req, arg);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("ioctl(fd:%d, '%s') failed (%s)", fd,
		       gt_logf_ioctl_req(req, arg), strerror(-rc));
	} else {
		gt_info("ioctl(fd:%d, '%s') ok", fd,
			gt_logf_ioctl_req(req, arg));
	}
	return rc;
}

int
gt_sys_flock(struct gt_logger *logger, int fd, int operation)
{
	int rc;

restart:
	rc = flock(fd, operation);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else {
			gt_err("flock(fd:%d) failed (%s)", fd, strerror(-rc));
		}
	} else {
		gt_info("flock(fd:%d) ok", fd);
	}
	return rc;
}

int
gt_sys_ppoll(struct gt_logger *logger, struct pollfd *fds, nfds_t nfds,
	     const struct timespec *to, const sigset_t *sigmask)
{
	int rc;

	rc = ppoll(fds, nfds, to, sigmask);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			gt_info("ppoll() interrupted (%s)", strerror(-rc));
		} else {
			gt_err("ppoll() failed (%s)", strerror(-rc));
		}
	} else {
		if (nfds) {
			gt_debug("ppoll() return '%s'",
				 gt_logf_pollfds_revents(fds, nfds));
		}
	}
	return rc;
}

int
gt_sys_fcntl_setfl_nonblock(struct gt_logger *logger, int fd, int *old_flags)
{
	int rc, flags;

	rc = gt_sys_fcntl(logger, fd, F_GETFL, 0);
	if (rc < 0) {
		return rc;
	}
	flags = rc;
	if (old_flags != NULL) {
		*old_flags = flags;
	}
	if (flags & O_NONBLOCK) {
		return 0;
	}
	flags |= O_NONBLOCK;
	rc = gt_sys_fcntl(logger, fd, F_SETFL, flags);
	return rc;
}

static int
fcntl_setfl_nonblock_rollback(struct gt_logger *logger, int fd, int old_flags)
{
	int rc;

	rc = 0;
	if (!(old_flags & O_NONBLOCK)) {
		rc = gt_sys_fcntl(logger, fd, F_SETFL, old_flags & ~O_NONBLOCK);
	}
	return rc;
}

// CLOCK_MONOTONIC, in nanoseconds: the thread's clock is the kernel's
static u64
monotonic_nanoseconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * GT_NSEC_PER_SEC + ts.tv_nsec;
}

static struct timespec *
nanoseconds_to_timespec(struct timespec *ts, uint64_t t)
{
	if (t < GT_NSEC_PER_SEC) {
		ts->tv_sec = 0;
		ts->tv_nsec = t;
	} else {
		ts->tv_sec = t / GT_NSEC_PER_SEC;
		ts->tv_nsec = t % GT_NSEC_PER_SEC;
	}
	return ts;
}

int
gt_sys_connect_timed(struct gt_logger *logger, int fd,
		     const struct sockaddr *addr, socklen_t addrlen, u64 *to)
{
	int rc, errnum, flags;
	uint64_t t, elapsed;
	socklen_t opt_len;
	struct timespec ts;
	struct pollfd pfd;

	if (to == NULL) {
		rc = gt_sys_connect(logger, fd, addr, addrlen);
		return rc;
	}
	rc = gt_sys_fcntl_setfl_nonblock(logger, fd, &flags);
	if (rc) {
		return rc;
	}
	do {
		rc = gt_sys_connect(logger, fd, addr, addrlen);
		errnum = -rc;
	} while (addr->sa_family == AF_UNIX && errnum == EAGAIN);
	fcntl_setfl_nonblock_rollback(logger, fd, flags);
	if (errnum == 0) {
		return 0;
	} else if (errnum != EINPROGRESS) {
		return -errnum;
	} else if (*to == 0) {
		errnum = ETIMEDOUT;
		goto out;
	}
	pfd.events = POLLOUT;
	pfd.fd = fd;

restart:
	t = monotonic_nanoseconds();
	nanoseconds_to_timespec(&ts, *to);
	rc = gt_sys_ppoll(logger, &pfd, 1, &ts, NULL);
	elapsed = GT_MIN(*to, monotonic_nanoseconds() - t);
	*to -= elapsed;
	switch (rc) {
	case 0:
		*to = 0;
		errnum = ETIMEDOUT;
		break;
	case 1:
		opt_len = sizeof(errnum);
		rc = gt_sys_getsockopt(logger, fd, SOL_SOCKET, SO_ERROR,
				       &errnum, &opt_len);
		if (rc) {
			return rc;
		}
		break;
	case -EINTR:
		if (*to) {
			goto restart;
		} else {
			errnum = ETIMEDOUT;
			break;
		}
	default:
		errnum = -rc;
		break;
	}
out:
	if (errnum) {
		gt_err("connect_timed() failed; fd=%d, addr=%s (%s)", fd,
		       gt_logf_sockaddr(addr, addrlen), strerror(errnum));
	}
	return -errnum;
}

long
gt_sys_read_timed(struct gt_logger *logger, int fd, void *buf,
		  unsigned long count, u64 *to)
{
	int flags;
	long rc;
	uint64_t t, elapsed;
	struct timespec ts;
	struct pollfd pfd;

	if (to == NULL) {
		rc = gt_sys_read(logger, fd, buf, count);
		return rc;
	}

	flags = 0;
	rc = gt_sys_fcntl_setfl_nonblock(logger, fd, &flags);
	if (rc < 0) {
		return rc;
	}
	pfd.events = POLLIN;
	pfd.fd = fd;

restart:
	t = monotonic_nanoseconds();
	nanoseconds_to_timespec(&ts, *to);
	rc = gt_sys_ppoll(logger, &pfd, 1, &ts, NULL);
	elapsed = GT_MIN(*to, monotonic_nanoseconds() - t);
	*to -= elapsed;

	switch (rc) {
	case 0:
		*to = 0;
		rc = -ETIMEDOUT;
		break;

	case 1:
		rc = gt_sys_read(logger, fd, buf, count);
		if (rc == -EAGAIN) {
			goto restart;
		}
		break;

	case -EINTR:
		goto restart;

	default:
		break;
	}

	fcntl_setfl_nonblock_rollback(logger, fd, flags);
	if (rc < 0) {
		gt_err("read_timed() failed, fd=%d (%s)", fd, strerror(-rc));
	}
	return rc;
}

long
gt_sys_read_all(struct gt_logger *logger, int fd, void *buf,
		unsigned long count, u64 *to)
{
	long rc;

	rc = GT_DO_ALL(gt_sys_read_timed, logger, fd, buf, count, to);
	return rc;
}

int
gt_sys_signal(struct gt_logger *logger, int signum, void **pres,
	      void (*handler)(int))
{
	int rc;
	void (*res)(int);

	res = signal(signum, handler);
	if (res == SIG_ERR) {
		rc = -errno;
		assert(rc);
		gt_err("signal(%d, '%s') failed (%s)", signum,
		       gt_logf_sighandler(handler), strerror(-rc));
	} else {
		rc = 0;
		gt_info("signal(%d, '%s') ok", signum,
			gt_logf_sighandler(handler));
	}
	if (pres != NULL) {
		*pres = res;
	}
	return rc;
}

int
gt_sys_sigaction(struct gt_logger *logger, int signum,
		 const struct sigaction *act, struct sigaction *oldact)
{
	int rc;

	rc = sigaction(signum, act, oldact);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("sigaction(%d) failed (%s)", signum, strerror(-rc));
	} else {
		gt_info("sigaction(%d) ok", signum);
	}
	return rc;
}

int
gt_sys_sigprocmask(struct gt_logger *logger, int how, const sigset_t *set,
		   sigset_t *oldset)
{
	int rc;

	// gt_fmt_sigprocmask_now()

	rc = sigprocmask(how, set, oldset);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("sigprocmask('%s') failed (%s)",
		       gt_logf_sigprocmask_how(how), strerror(-rc));
	} else {
		gt_info("sigprocmask('%s') ok", gt_logf_sigprocmask_how(how));
	}
	return rc;
}

long
gt_sys_syscall(struct gt_logger *logger, long number, unsigned long a1,
	       unsigned long a2, unsigned long a3, unsigned long a4,
	       unsigned long a5, unsigned long a6)
{
	long rc;

	rc = syscall(number, a1, a2, a3, a4, a5, a6);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
#ifdef __linux__
		// perf may be blocked by perf_event_paranoid or seccomp,
		// callers fall back
		if (number == SYS_perf_event_open) {
			gt_info("syscall(perf_event_open) failed (%s)",
				strerror(-rc));
			return rc;
		}
#endif // __linux__
		gt_err("syscall(%ld) failed (%s)", number, strerror(-rc));
	} else {
		gt_info("syscall(%ld) return %ld", number, rc);
	}
	return rc;
}

int
gt_sys_kill(struct gt_logger *logger, int pid, int sig)
{
	int rc;

	rc = kill(pid, sig);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("kill(pid:%d, %d) failed (%s)", pid, sig, strerror(-rc));
	} else {
		gt_info("kill(pid:%d, %d) ok", pid, sig);
	}
	return rc;
}

int
gt_sys_waitpid(struct gt_logger *logger, pid_t pid, int *status, int options)
{
	int rc;

	rc = waitpid(pid, status, options);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("waitpid(pid:%d) failed (%s)", (int)pid, strerror(-rc));
	} else {
		gt_info("waitpid(pid:%d) ok", (int)pid);
	}
	return rc;
}

int
gt_sys_daemon(struct gt_logger *logger, int nochdir, int noclose)
{
	int rc;

	rc = daemon(nochdir, noclose);
	if (rc < 0) {
		rc = -errno;
		assert(rc);
		gt_err("daemon() failed (%s)", strerror(-rc));
	} else {
		gt_notice("daemon() ok");
	}
	return rc;
}

void *
gt_sys_malloc(struct gt_logger *logger, unsigned long size)
{
	void *ptr;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	ptr = gt_malloc(alloc, size, 0);
	if (ptr == NULL) {
		gt_err("malloc(%lu) failed", size);
	} else {
		gt_info("malloc(%lu) return %p", size, ptr);
	}
	return ptr;
}

char *
gt_sys_strdup(struct gt_logger *logger, const char *s)
{
	char *cp;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	cp = gt_strdup(alloc, s);
	if (cp == NULL) {
		gt_err("strdup('%s') failed", s);
	} else {
		gt_info("strdup('%s') return %p", s, cp);
	}
	return cp;
}

char *
gt_sys_strndup(struct gt_logger *logger, const char *s, unsigned long n)
{
	char *cp;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	cp = gt_strndup(alloc, s, n);
	if (cp == NULL) {
		gt_err("strndup('%.*s', %lu) failed", (int)n, s, n);
	} else {
		gt_info("strndup('%.*s', %lu) return %p", (int)n, s, n, cp);
	}
	return cp;
}

void
gt_sys_free(void *ptr)
{
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	gt_free(alloc, ptr);
}

int
gt_sys_posix_memalign(struct gt_logger *logger, void **memptr,
		      unsigned long alignment, unsigned long size)
{
	struct gt_allocator *alloc;

	assert(alignment >= GT_L1_CACHE_BYTES);
	alloc = gt_get_user_allocator();
	*memptr = gt_memalign(alloc, size, alignment, 0);
	if (*memptr == NULL) {
		gt_err("posix_memalign(%lu, %lu) failed", alignment, size);
		return -ENOMEM;
	}
	gt_info("posix_memalign(%lu, %lu) return %p", alignment, size,
		*memptr);
	return 0;
}

int
gt_sys_mmap(struct gt_logger *logger, void **res, void *addr,
	    unsigned long size, int prot, int flags, int fd, long offset)
{
	int rc;
	void *ptr;

	ptr = mmap(addr, size, prot, flags, fd, offset);
	if (ptr == MAP_FAILED) {
		rc = -errno;
		assert(rc);
		gt_err("mmap(fd:%d, %lu) failed (%s)", fd, size, strerror(-rc));
	} else {
		rc = 0;
		gt_info("mmap(fd:%d, %lu) return %p", fd, size, ptr);
		if (res != NULL) {
			*res = ptr;
		}
	}
	return rc;
}

int
gt_sys_munmap(struct gt_logger *logger, void *ptr, unsigned long size)
{
	int rc;

	rc = munmap(ptr, size);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		//gt_err("munmap(%p, %lu) failed (%s)", ptr, size, strerror(-rc));
	} else {
		//gt_info("munmap(%p, %lu) ok", ptr, size);
	}
	return rc;
}

int
gt_sys_mprotect(struct gt_logger *logger, void *ptr, unsigned long size,
		int prot)
{
	int rc;

	rc = mprotect(ptr, size, prot);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("mprotect(%p, %lu, 0x%x) failed (%s)", ptr, size, prot,
		       strerror(-rc));
	} else {
		gt_info("mprotect(%p, %lu, 0x%x) ok", ptr, size, prot);
	}
	return rc;
}

int
gt_sys_getifaddrs(struct gt_logger *logger, struct ifaddrs **ifap)
{
	int rc;

	rc = getifaddrs(ifap);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("getifaddrs() failed (%s)", strerror(-rc));
		return rc;
	} else {
		gt_info("getifaddrs() ok");
	}
	return 0;
}

int
gt_sys_if_indextoname(struct gt_logger *logger, int ifindex, char *ifname)
{
	int rc;
	char *s;

	s = if_indextoname(ifindex, ifname);
	if (s == NULL) {
		rc = -errno;
		assert(rc);
		gt_err("if_indextoname(%d) failed (%s)", ifindex,
		       strerror(-rc));
	} else {
		rc = 0;
		assert(s == ifname);
		gt_info("if_indextoname(%d) return '%s'", ifindex, ifname);
	}
	return rc;
}

int
gt_sys_if_nametoindex(struct gt_logger *logger, const char *ifname)
{
	int rc;

	rc = if_nametoindex(ifname);
	if (rc == 0) {
		rc = -errno;
		assert(rc);
		gt_err("if_nametoindex('%s') failed (%s)", ifname,
		       strerror(-rc));
	} else {
		gt_info("if_nametoindex('%s') return %d", ifname, rc);
	}
	return rc;
}

#ifdef __linux__
int
gt_sys_epoll_create1(struct gt_logger *logger, int flags)
{
	int rc;

	rc = epoll_create1(flags);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("epoll_create1() failed (%s)", strerror(-rc));
	} else {
		gt_info("epoll_create1() return ep_fd:%d", rc);
	}
	return rc;
}

int
gt_sys_epoll_pwait(struct gt_logger *logger, int ep_fd,
		   struct epoll_event *events, int maxevents, int timeout,
		   const sigset_t *sigmask)
{
	int rc;

restart:
	rc = epoll_pwait(ep_fd, events, maxevents, timeout, sigmask);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		if (rc == -EINTR) {
			goto restart;
		} else {
			gt_err("epoll_pwait(ep_fd:%d) failed (%s)", ep_fd,
			       strerror(-rc));
		}
	} else {
		gt_debug("epoll_pwait(ep_fd:%d) ok", ep_fd);
	}
	return rc;
}

int
gt_sys_epoll_ctl(struct gt_logger *logger, int ep_fd, int op, int fd,
		 struct epoll_event *event)
{
	int rc;

	rc = epoll_ctl(ep_fd, op, fd, event);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("epoll_ctl(ep_fd:%d, 0x%x, fd=%d) failed (%s)", ep_fd,
		       op, fd, strerror(-rc));
	} else {
		gt_info("epoll_ctl(ep_fd:%d, 0x%x, fd=%d) ok", ep_fd, op, fd);
	}
	return rc;
}

int
gt_sys_clone(struct gt_logger *logger, int (*fn)(void *), void *child_stack,
	     int flags, void *arg, void *ptid, void *tls, void *ctid)
{
	int rc;

	rc = clone(fn, child_stack, flags, arg, ptid, tls, ctid);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("clone(%s) failed (%s)", gt_logf_clone_flags(flags),
		       strerror(-rc));
	} else {
		gt_info("clone(%s) ok", gt_logf_clone_flags(flags));
	}
	return rc;
}
#else // __linux__
int
gt_sys_kqueue(struct gt_logger *logger)
{
	int rc;

	rc = kqueue();
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_err("kqueue() failed (%s)", strerror(-rc));
	} else {
		gt_info("kqueue() return kq_fd:%d", rc);
	}
	return rc;
}

int
gt_sys_kevent(struct gt_logger *logger, int kq, const struct kevent *changelist,
	      int nchanges, struct kevent *eventlist, int nevents,
	      const struct timespec *timeout)
{
	int rc;

	rc = kevent(kq, changelist, nchanges, eventlist, nevents, timeout);
	if (rc == -1) {
		rc = -errno;
		assert(rc);
		gt_debug("kevent(kq_fd:%d) failed (%s)", kq, strerror(-rc));
	} else {
		gt_debug("kevent(kq_fd:%d) ok", kq);
	}
	return rc;
}
#endif // __linux__
