// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/api.h>
#include <gbtcp/kernel/worker.h>
#include <gbtcp/socket/epoll.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/kernel/poll.h>
#include <gbtcp/socket/socket.h>
#include <gbtcp/socket/syscall.h>

#define gt_debug(...) \
	gt_logger_debug(gt_get_logger(gt_so_main, so_logger), ##__VA_ARGS__)
#define gt_info(...) \
	gt_logger_info(gt_get_logger(gt_so_main, so_logger), ##__VA_ARGS__)
#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_so_main, so_logger), ##__VA_ARGS__)
#define gt_warning(...) \
	gt_logger_warning(gt_get_logger(gt_so_main, so_logger), ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_so_main, so_logger), ##__VA_ARGS__)

static __thread int gt_syscall_lock_count; // Keep as __thread
__thread int gt_errno; // Keep as __thread
__thread int gt_in_gbtcp; // Keep as __thread

#define GT_SYSCALL_LOCK \
	({ \
		int rc; \
		rc = gt_syscall_lock(); \
		if (rc) { \
			GT_SYSCALL_RETURN(rc); \
		} \
	})

#define GT_SYSCALL_UNLOCK gt_syscall_unlock()

static int
service_peer_recv(int fd)
{
	int rc, msg;
	uint64_t to;

	to = 4 * GT_NSEC_PER_SEC;
	rc = gt_sys_read_timed(gt_so_logger(), fd, &msg, sizeof(msg), &to);
	// The wait left the thread's clock behind
	gt_thread_read_time();
	if (rc == 0) {
		gt_err("Service peer closed");
		return -EPIPE;
	} else if (rc == sizeof(msg)) {
		if (msg >= 0) {
			if (msg > 0) {
				gt_err("Service peer error (%s)",
				       strerror(msg));
			}
			return msg;
		} else {
			rc = msg;
			gt_err("Service peer failed (%s)", strerror(-rc));
			return rc;
		}
	} else if (rc > 0) {
		gt_err("Service peer truncated (%d) reply ", rc);
		return -EINVAL;
	} else {
		return rc;
	}
}

int
gt_syscall_lock(void)
{
	int rc;

	// Set before the init below: it is gbtcp code calling libc too
	gt_in_gbtcp++;
	if (gt_syscall_lock_count == 0) {
		if (gt_get_worker_index_safe() == ~0U) {
			rc = gt_thread_init(0);
			if (rc) {
				gt_in_gbtcp--;
				return -EHOSTUNREACH;
			}
		}
		if (gt_so_main == NULL) {
			// The socket module may not have been loaded yet when
			// this worker attached (the controller's play file
			// runs after its API server starts accepting): the
			// worker_module_load fanout can already be sitting
			// unread on the conn — and without pumping here it
			// never lands, because every syscall of a socketless
			// worker bails right below (and the controller wedges
			// in its fanout exec waiting for the reply).
			gt_kwait(1, 0);
			if (gt_so_main == NULL) {
				gt_in_gbtcp--;
				return -EACCES;
			}
		}
	}

	gt_syscall_lock_count++;
	return 0;
}

void
gt_syscall_unlock(void)
{
	u32 worker_index;

	worker_index = gt_get_worker_index_safe();
	assert(gt_syscall_lock_count > 0);
	gt_syscall_lock_count--;
	if (gt_syscall_lock_count == 0) {
		if (worker_index != ~0U) {
			gt_kwait(0, 0);
		}
	}
	// Cleared after gt_kwait(): it is gbtcp code calling libc too
	gt_in_gbtcp--;
}

static void
service_in_parent(int pipe_fd[2])
{
	gt_sys_close(gt_so_logger(), pipe_fd[1]);
	// Wait to service_in_child() done
	service_peer_recv(pipe_fd[0]);
	gt_sys_close(gt_so_logger(), pipe_fd[0]);
}

// The child's copy of a listening socket: the same backlog. 0 would be the
// default, 32, whatever listen() asked for
/*static*/ int
service_dup_so(struct gt_file *oldso, int backlog)
{
	int rc, fd, flags;
	socklen_t addrlen;
	struct sockaddr_in addr;
	struct gt_file *newso;

	fd = file_get_fd(oldso);
	flags = oldso->fl_blocked ? SOCK_NONBLOCK : 0;
	rc = gt_so_socket6(&newso, fd, AF_INET, SOCK_STREAM, flags, 0);
	if (rc < 0) {
		return rc;
	}
	addrlen = sizeof(addr);
	gt_so_getsockname(oldso, (struct sockaddr *)&addr, &addrlen);
	rc = gt_so_bind(newso, &addr);
	if (rc) {
		goto err;
	}
	rc = gt_so_listen(newso, backlog);
	if (rc) {
		goto err;
	}
	newso->fl_blocked = oldso->fl_blocked;
	gt_info("service: Duplicate socket, fd=%d", fd);
	return 0;
err:
	gt_warning("service: Failed to duplicate socket, fd=%d (%s)", fd,
		   strerror(-rc));
	gt_so_close(newso);
	return rc;
}

//if (so->so_worker_index == parent_worker_index &&
//		so->so_ipproto == SO_IPPROTO_TCP &&
//		so->so_state == GT_TCPS_LISTEN) {
//	break;
//}

// Duplicate only listen sockets
struct child_foreach_binded_socket_udata {
	u32 parent_worker_index;
	int duplicated;
};

static int
child_foreach_binded_socket(struct gt_file *fp, void *udata_raw)
{
	int rc, proto;
	socklen_t optlen;
	struct tcp_info tcpi;
	struct child_foreach_binded_socket_udata *udata;

	udata = udata_raw;
	if (fp->fl_worker_index != udata->parent_worker_index) {
		return 0;
	}
	optlen = sizeof(proto);
	rc = gt_so_getsockopt(fp, SOL_SOCKET, SO_PROTOCOL, &proto, &optlen);
	if (rc) {
		return 0;
	}
	if (proto != IPPROTO_TCP) {
		return 0;
	}
	optlen = sizeof(tcpi);
	memset(&tcpi, 0, sizeof(tcpi));
	rc = gt_so_getsockopt(fp, IPPROTO_TCP, TCP_INFO, &tcpi, &optlen);
	if (rc) {
		return 0;
	}
	if (tcpi.tcpi_state != GT_TCPS_LISTEN) {
		return 0;
	}
	if (gt_get_worker_index() == udata->parent_worker_index) {
		return 1;
	}
	rc = service_dup_so(fp, tcpi.gt_tcpi_backlog);
	if (rc == 0) {
		udata->duplicated++;
	}
	return 0;
}

static void
service_in_child0(int peer_fd)
{
	int rc, msg;
	struct dev *dev;
	struct child_foreach_binded_socket_udata udata;

	GT_DLIST_FOREACH(dev, &gt_current_thread.trd_dev_head, dev_list) {
		gt_dev_deinit(dev, true);
	}

	udata.parent_worker_index = gt_get_worker_index();
	udata.duplicated = 0;
	rc = gt_foreach_binded_socket(child_foreach_binded_socket, &udata);
	gt_thread_deinit();

	msg = 0;
	gt_sys_send_all(gt_so_logger(), peer_fd, &msg, sizeof(msg),
			MSG_NOSIGNAL);

	if (!rc) {
		return;
	}

	rc = gt_thread_init(0);
	if (rc) {
		return;
	}

	gt_foreach_binded_socket(child_foreach_binded_socket, &udata);
	if (!udata.duplicated) {
		gt_thread_deinit();
	}
}

static void
service_in_child(int pipe_fd[2])
{
	gt_notice("child process started");

	gt_sys_close(gt_so_logger(), pipe_fd[0]);
	service_in_child0(pipe_fd[1]);
	gt_sys_close(gt_so_logger(), pipe_fd[1]);
}

static int
gt_worker_fork(void)
{
	int rc, pipe_fd[2];

	gt_notice("service: fork()");
	rc = gt_sys_socketpair(gt_so_logger(), AF_UNIX, SOCK_STREAM, 0,
			       pipe_fd);
	if (rc) {
		return rc;
	}
	rc = gt_sys_fork(gt_so_logger());
	if (rc == 0) {
		service_in_child(pipe_fd);
	} else if (rc > 0) {
		service_in_parent(pipe_fd);
	} else {
		gt_sys_close(gt_so_logger(), pipe_fd[0]);
		gt_sys_close(gt_so_logger(), pipe_fd[1]);
	}
	return rc;
}

#ifdef __linux__
static int (*service_clone_fn)(void *);
static int service_clone_pipe_fd[2];

static int
service_clone_in_child(void *arg)
{
	service_in_child(service_clone_pipe_fd);
	// Unlike fork(), this child never returns through the intercepting
	// wrapper, so no trailing GT_SYSCALL_UNLOCK will run: drop the lock count
	// inherited from the cloning thread. The same goes for gt_in_gbtcp:
	// the application runs from here on.
	gt_syscall_lock_count = 0;
	gt_in_gbtcp = 0;
	return (*service_clone_fn)(arg);
}

// x86_64 and arm64 ABIs require 16-byte stack alignment
#define GT_STACK_ALIGNMENT 16

struct gt_syscall_data {
	int (*fn)(void *);
	void *arg;
};

static int
service_thread_start(void *udata)
{
	int rc;
	struct gt_syscall_data data;

	data = *(struct gt_syscall_data *)udata;
	// A new thread runs gbtcp code outside of any intercepted call here,
	// so its libc calls must pass through the preload.
	gt_in_gbtcp++;
	gt_thread_init(0);
	gt_in_gbtcp--;

	rc = (*data.fn)(data.arg);

	gt_in_gbtcp++;
	gt_thread_deinit();
	gt_in_gbtcp--;

	return rc;
}

static int
gt__clone(int (*fn)(void *), void *child_stack, int flags, void *arg,
	  void *ptid, void *tls, void *ctid)
{
	int rc, clone_vm, clone_files, clone_thread;
	struct gt_syscall_data *down, *data;

	clone_vm = flags & CLONE_VM;
	clone_files = flags & CLONE_FILES;
	clone_thread = flags & CLONE_THREAD;
	gt_notice("clone('%s')", gt_logf_clone_flags(flags));
	if (clone_vm) {
		if (clone_files == 0 || clone_thread == 0) {
			return -EINVAL;
		}
	} else {
		if (clone_files || clone_thread) {
			return -EINVAL;
		}
	}

	if (clone_vm) {
		// Pass on top of the child's stack: it grows down,
		// so the child's frames start below them.
		if (child_stack == NULL) {
			return -EINVAL;
		}
		down = (struct gt_syscall_data *)child_stack - 1;
		data = GT_PTR_ALIGN_DOWN(down, GT_STACK_ALIGNMENT);
		data->fn = fn;
		data->arg = arg;
		rc = gt_sys_clone(gt_so_logger(), service_thread_start,
				  data, flags, data, ptid, tls, ctid);
	} else {
		service_clone_fn = fn;
		rc = gt_sys_socketpair(gt_so_logger(), AF_UNIX, SOCK_STREAM, 0,
				       service_clone_pipe_fd);
		if (rc) {
			return rc;
		}
		rc = gt_sys_clone(gt_so_logger(), service_clone_in_child,
				  child_stack, flags, arg, ptid, tls, ctid);
		if (rc < 0) {
			gt_sys_close(gt_so_logger(), service_clone_pipe_fd[0]);
			gt_sys_close(gt_so_logger(), service_clone_pipe_fd[1]);
		} else {
			service_in_parent(service_clone_pipe_fd);
		}
	}
	return rc;
}
#endif // __linux__

pid_t
gt_fork(void)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_notice("gt_fork() enter");
	rc = gt_worker_fork();
	if (rc < 0) {
		gt_err("gt_fork() failed (%s)", strerror(-rc));
	} else {
		gt_notice("gt_fork() return pid=%d", rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_socket(int domain, int type, int proto)
{
	int rc, flags, type_noflags;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	flags = SOCK_TYPE_FLAGS(type);
	type_noflags = SOCK_TYPE_NOFLAGS(type);
	gt_debug("gt_socket('%s', '%s') enter",
		 gt_logf_socket_type(type_noflags),
		 gt_logf_socket_flags(flags));
	rc = gt_so_socket(&fp, domain, type_noflags, flags, proto);
	if (rc < 0) {
		gt_info("gt_socket('%s', '%s') failed (%s)",
			gt_logf_socket_type(type_noflags),
			gt_logf_socket_flags(flags), strerror(-rc));
	} else {
		gt_info("gt_socket(%s, %s) return fd:%d",
			gt_logf_socket_type(type_noflags),
			gt_logf_socket_flags(flags), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_connect_locked(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc, error;
	socklen_t optlen;
	const struct sockaddr_in *faddr_in;
	struct sockaddr_in laddr_in;
	struct gt_file *fp;

	if (addr->sa_family != AF_INET) {
		return -EAFNOSUPPORT;
	}
	if (addrlen < sizeof(*faddr_in)) {
		return -EINVAL;
	}
	rc = gt_so_get(fd, &fp);
	if (rc) {
		return rc;
	}
	faddr_in = (const struct sockaddr_in *)addr;
	rc = gt_so_connect(fp, faddr_in, &laddr_in);
restart:
	if (rc == -EINPROGRESS && fp->fl_blocked) {
		file_wait(fp, POLLOUT);
		rc = gt_so_get(fd, &fp);
		if (rc == 0) {
			optlen = sizeof(error);
			rc = gt_so_getsockopt(fp, SOL_SOCKET, SO_ERROR, &error,
					      &optlen);
			assert(rc == 0 && "so_getsockopt");
			rc = -error;
			goto restart;
		}
	}
	return rc;
}

int
gt_connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_connect(fd=%d, '%s') enter", fd,
		 gt_logf_sockaddr(addr, addrlen));
	rc = gt_connect_locked(fd, addr, addrlen);
	if (rc < 0) {
		gt_info("gt_connect(fd=%d, '%s') failed (%s)", fd,
			gt_logf_sockaddr(addr, addrlen), strerror(-rc));
	} else {
		gt_info("gt_connect(fd=%d, '%s') ok", fd,
			gt_logf_sockaddr(addr, addrlen));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

static int
gt_bind_locked(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc;
	const struct sockaddr_in *addr_in;
	struct gt_file *fp;

	if (addr->sa_family != AF_INET) {
		return -EAFNOSUPPORT;
	}
	if (addrlen < sizeof(*addr_in)) {
		return -EINVAL;
	}
	rc = gt_so_get(fd, &fp);
	if (rc) {
		return rc;
	}
	addr_in = (const struct sockaddr_in *)addr;
	rc = gt_so_bind(fp, addr_in);
	return rc;
}

int
gt_bind(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_bind(fd=%d, '%s') enter", fd,
		 gt_logf_sockaddr(addr, addrlen));
	rc = gt_bind_locked(fd, addr, addrlen);
	if (rc < 0) {
		gt_info("gt_bind(fd=%d, '%s') failed (%s)", fd,
			gt_logf_sockaddr(addr, addrlen), strerror(-rc));
	} else {
		gt_info("gt_bind(fd=%d, '%s') ok", fd,
			gt_logf_sockaddr(addr, addrlen));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_listen(int fd, int backlog)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_listen(lfd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_listen(fp, backlog);
	}
	if (rc < 0) {
		gt_info("gt_listen(lfd=%d) failed (%s)", fd, strerror(rc));
	} else {
		gt_info("gt_listen(lfd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_accept4_locked(int lfd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	int rc;
	struct gt_file *fp, *lfp;

	rc = gt_so_get(lfd, &lfp);
	if (rc) {
		return rc;
	}
restart:
	rc = gt_so_accept(&fp, lfp, addr, addrlen, flags);
	if (rc == -EAGAIN && lfp->fl_blocked) {
		file_wait(lfp, POLLIN);
		rc = gt_so_get(lfd, &lfp);
		if (rc == 0) {
			goto restart;
		}
	}
	return rc;
}

int
gt_accept4(int lfd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_accept4(lfd=%d, '%s') enter", lfd,
		 gt_logf_socket_flags(flags));
	rc = gt_accept4_locked(lfd, addr, addrlen, flags);
	if (rc < 0) {
		gt_info("gt_accept4(lfd=%d, '%s') failed (%s)", lfd,
			gt_logf_socket_flags(flags), strerror(-rc));
	} else {
		gt_info("gt_accept4(lfd=%d, '%s') return fd=%d", lfd,
			gt_logf_socket_flags(flags), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_shutdown(int fd, int how)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_shutdown(fd=%d, '%s') enter", fd,
		 gt_logf_shutdown_how(how));
	rc = -ENOTSUP;
	if (rc < 0) {
		gt_info("gt_shutdown(fd=%d, '%s') failed (%s)", fd,
			gt_logf_shutdown_how(how), strerror(-rc));
	} else {
		gt_info("gt_shutdown(fd=%d, '%s') ok", fd,
			gt_logf_shutdown_how(how));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_close(int fd)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_close(fd=%d) enter", fd);
	rc = file_get(fd, &fp);
	if (rc == 0) {
		file_close(fp);
	}
	if (rc < 0) {
		gt_info("gt_close(fd=%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("gt_close(fd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_read(int fd, void *buf, size_t count)
{
	int rc;

	rc = gt_recvfrom(fd, buf, count, 0, NULL, NULL);
	return rc;
}

ssize_t
gt_recvfrom_locked(int fd, const struct iovec *iov, int iovcnt, int flags,
		   struct sockaddr *addr, socklen_t *addrlen)
{
	ssize_t rc;
	struct gt_file *fp;

	rc = gt_so_get(fd, &fp);
	if (rc) {
		return rc;
	}
restart:
	rc = gt_so_recvfrom(fp, iov, iovcnt, flags, addr, addrlen);
	if (rc == -EAGAIN && fp->fl_blocked) {
		file_wait(fp, POLLIN);
		rc = gt_so_get(fd, &fp);
		if (rc == 0) {
			goto restart;
		}
	}
	return rc;
}

ssize_t
gt_readv(int fd, const struct iovec *iov, int iovcnt)
{
	ssize_t rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_readv(fd=%d, %d) enter", fd, iovec_accum_len(iov, iovcnt));
	rc = gt_recvfrom_locked(fd, iov, iovcnt, 0, NULL, NULL);
	if (rc < 0) {
		gt_info("gt_readv(fd=%d, %d) failed (%s)", fd,
			iovec_accum_len(iov, iovcnt), strerror(-rc));
	} else {
		gt_info("gt_readv(fd=%d, %d) return %zd", fd,
			iovec_accum_len(iov, iovcnt), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_recv(int fd, void *buf, size_t len, int flags)
{
	ssize_t rc;

	rc = gt_recvfrom(fd, buf, len, flags, NULL, NULL);
	return rc;
}

ssize_t
gt_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr,
	    socklen_t *addrlen)
{
	ssize_t rc;
	struct iovec iov;

	iov.iov_base = buf;
	iov.iov_len = len;
	GT_SYSCALL_LOCK;
	gt_debug("gt_recvfrom(fd=%d, %zu) enter", fd, len);
	rc = gt_recvfrom_locked(fd, &iov, 1, flags, addr, addrlen);
	if (rc < 0) {
		gt_info("gt_recvfrom(fd=%d, %zu) failed (%s)", fd, len,
			strerror(-rc));
	} else {
		gt_info("gt_recvfrom(fd=%d, %zu) return %zd", fd, len, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_recvmsg(int fd, struct msghdr *msg, int flags)
{
	ssize_t rc;
	int iovcnt;
	struct iovec *iov;
	socklen_t *addrlen;

	GT_SYSCALL_LOCK;
	iov = msg->msg_iov;
	iovcnt = msg->msg_iovlen;
	gt_debug("gt_recvmsg(fd=%d, %d) enter", fd,
		 iovec_accum_len(iov, iovcnt));
	// Like the kernel, leave msg_namelen untouched if msg_name is NULL
	addrlen = msg->msg_name == NULL ? NULL : &msg->msg_namelen;
	rc = gt_recvfrom_locked(fd, iov, iovcnt, flags, msg->msg_name,
				addrlen);
	if (rc < 0) {
		gt_info("gt_recvmsg(fd=%d, %d) failed (%s)", fd,
			iovec_accum_len(iov, iovcnt), strerror(-rc));
	} else {
		// No ancillary data
		msg->msg_controllen = 0;
		msg->msg_flags = 0;
		gt_info("gt_recvmsg(fd=%d, %d) return %zd", fd,
			iovec_accum_len(iov, iovcnt), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_write(int fd, const void *buf, size_t count)
{
	ssize_t rc;

	rc = gt_send(fd, buf, count, 0);
	return rc;
}

int
gt_send_locked(int fd, const struct iovec *iov, int iovcnt, int flags,
	       const struct sockaddr *dest_addr, socklen_t addrlen)
{
	int rc;
	const struct sockaddr_in *nam;
	struct gt_file *fp;

	rc = gt_so_get(fd, &fp);
	if (rc) {
		return rc;
	}

	if (addrlen >= sizeof(*nam)) {
		if (dest_addr->sa_family != AF_INET) {
			return -EINVAL;
		}
	} else if (addrlen != 0) {
		return -EINVAL;
	} else {
		dest_addr = NULL;
	}

restart:
	rc = gt_so_sendto(fp, iov, iovcnt, flags,
			  (const struct sockaddr_in *)dest_addr);
	if (rc == -EAGAIN && fp->fl_blocked) {
		file_wait(fp, POLLOUT);
		rc = gt_so_get(fd, &fp);
		if (rc == 0) {
			goto restart;
		}
	}
	return rc;
}

ssize_t
gt_writev(int fd, const struct iovec *iov, int iovcnt)
{
	ssize_t rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_writev(fd=%d, %d) enter", fd,
		 iovec_accum_len(iov, iovcnt));
	rc = gt_send_locked(fd, iov, iovcnt, 0, NULL, 0);
	if (rc < 0) {
		gt_info("gt_writev(fd=%d, %d) failed (%s)", fd,
			iovec_accum_len(iov, iovcnt), strerror(-rc));
	} else {
		gt_info("gt_writev(fd=%d, %d) return %zd", fd,
			iovec_accum_len(iov, iovcnt), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_send(int fd, const void *buf, size_t cnt, int flags)
{
	ssize_t rc;

	rc = gt_sendto(fd, buf, cnt, flags, NULL, 0);
	return rc;
}

ssize_t
gt_sendto(int fd, const void *buf, size_t len, int flags,
	  const struct sockaddr *dest_addr, socklen_t addrlen)
{
	ssize_t rc;
	struct iovec iov;

	iov.iov_base = (void *)buf;
	iov.iov_len = len;
	GT_SYSCALL_LOCK;
	gt_debug("gt_sendto(fd=%d, %zu) enter", fd, len);
	rc = gt_send_locked(fd, &iov, 1, flags, dest_addr, addrlen);
	if (rc < 0) {
		gt_info("gt_sendto(fd=%d, %zu) failed (%s)", fd, len,
			strerror(-rc));
	} else {
		gt_info("gt_sendto(fd=%d, %zu) return %zd", fd, len, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_sendmsg(int fd, const struct msghdr *msg, int flags)
{
	ssize_t rc;
	int iovcnt;
	struct iovec *iov;
	socklen_t addrlen;

	GT_SYSCALL_LOCK;
	iov = msg->msg_iov;
	iovcnt = msg->msg_iovlen;
	gt_debug("gt_sendmsg(fd=%d, %d) enter", fd,
		 iovec_accum_len(iov, iovcnt));
	// msg_flags is ignored by the kernel on send
	if (msg->msg_controllen != 0) {
		rc = -ENOTSUP;
	} else {
		// Like the kernel, ignore msg_namelen if msg_name is NULL
		addrlen = msg->msg_name == NULL ? 0 : msg->msg_namelen;
		rc = gt_send_locked(fd, iov, iovcnt, flags, msg->msg_name,
				    addrlen);
	}
	if (rc < 0) {
		gt_info("gt_sendmsg(fd=%d, %d) failed (%s)", fd,
			iovec_accum_len(iov, iovcnt), strerror(-rc));
	} else {
		gt_info("gt_sendmsg(fd=%d, %d) returns %zd", fd,
			iovec_accum_len(iov, iovcnt), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_getsockopt(fd=%d, '%s', '%s') enter", fd,
		 gt_logf_sockopt_level(level),
		 gt_logf_sockopt_optname(level, optname));
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_getsockopt(fp, level, optname, optval, optlen);
	}
	if (rc < 0) {
		gt_info("gt_getsockopt(fd=%d, '%s', '%s') failed (%s)", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname), strerror(-rc));
	} else if (level == SOL_SOCKET && optname == SO_ERROR &&
		   *optlen >= sizeof(int)) {
		gt_info("gt_getsockopt(fd=%d, '%s', '%s') return error (%s)",
			fd, gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname),
			strerror(*(int *)optval));
	} else {
		gt_info("gt_getsockopt(fd=%d, '%s', '%s') ok", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_setsockopt(int fd, int level, int optname, const void *optval,
	      socklen_t optlen)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_setsockopt(fd=%d, '%s', '%s') enter", fd,
		 gt_logf_sockopt_level(level),
		 gt_logf_sockopt_optname(level, optname));
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_setsockopt(fp, level, optname, optval, optlen);
	}
	if (rc < 0) {
		gt_info("gt_setsockopt(fd=%d, '%s', '%s') failed (%s)", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname), strerror(-rc));
	} else {
		gt_info("gt_setsockopt(fd=%d, '%s', '%s') ok", fd,
			gt_logf_sockopt_level(level),
			gt_logf_sockopt_optname(level, optname));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_getsockname(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_getsockname(fp, addr, addrlen);
	}
	if (rc < 0) {
		gt_info("gt_getsockname(fd=%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("gt_getsockname(fd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_getpeername(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_getpeername(fp, addr, addrlen);
	}
	if (rc < 0) {
		gt_info("gt_getpeername(fd=%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("gt_getpeername(fd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_fcntl(int fd, int cmd, uintptr_t arg)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_fcntl(fd=%d, '%s') enter", fd, gt_logf_fcntl_cmd(cmd));
	rc = file_get(fd, &fp);
	if (rc == 0) {
		rc = file_fcntl(fp, cmd, arg);
	}
	if (rc < 0) {
		gt_info("gt_fcntl(fd=%d, '%s') failed (%s)", fd,
			gt_logf_fcntl_cmd(cmd), strerror(-rc));
	} else {
		gt_info("gt_fcntl(fd=%d, '%s') return 0x%x", fd,
			gt_logf_fcntl_cmd(cmd), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_ioctl(int fd, unsigned long req, uintptr_t arg)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_ioctl(fd=%d, '%s') enter", fd,
		 gt_logf_ioctl_req(req, arg));
	rc = file_get(fd, &fp);
	if (rc == 0) {
		rc = file_ioctl(fp, req, arg);
	}
	if (rc < 0) {
		gt_info("gt_ioctl(fd=%d, '%s') failed (%s)", fd,
			gt_logf_ioctl_req(req, arg), strerror(-rc));
	} else {
		gt_info("gt_ioctl(fd=%d, '%s') return 0x%x", fd,
			gt_logf_ioctl_req(req, arg), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms)
{
	int rc;
	u64 to;

	if (timeout_ms == -1) {
		to = UINT64_MAX;
	} else {
		to = timeout_ms * GT_NSEC_PER_MSEC;
	}
	GT_SYSCALL_LOCK;
	gt_debug("gt_poll(to=%d, '%s') enter", timeout_ms,
		 gt_logf_pollfds_events(fds, nfds));
	rc = gt__poll(fds, nfds, to, NULL);
	if (rc < 0) {
		gt_debug("gt_poll(to=%d, '%s') failed (%s)", timeout_ms,
			 gt_logf_pollfds_events(fds, nfds), strerror(-rc));
	} else {
		gt_debug("gt_poll(to=%d, '%s') return %d, '%s'", timeout_ms,
			 gt_logf_pollfds_events(fds, nfds), rc,
			 gt_logf_pollfds_revents(fds, nfds));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout,
	 const sigset_t *sigmask)
{
	int rc;
	uint64_t to;

	if (timeout == NULL) {
		to = UINT64_MAX;
	} else {
		to = GT_NSEC_PER_SEC * timeout->tv_sec + timeout->tv_nsec;
	}
	GT_SYSCALL_LOCK;
	gt_debug("gt_ppoll(to=%s, '%s')", gt_logf_ppoll_timeout(timeout),
		 gt_logf_pollfds_events(fds, nfds));
	rc = gt__poll(fds, nfds, to, sigmask);
	if (rc < 0) {
		gt_debug("gt_ppoll(to=%s, '%s') failed (%s)",
			 gt_logf_ppoll_timeout(timeout),
			 gt_logf_pollfds_events(fds, nfds), strerror(-rc));
	} else {
		gt_debug("gt_ppoll(to=%s, '%s') return %d, '%s'",
			 gt_logf_ppoll_timeout(timeout),
			 gt_logf_pollfds_events(fds, nfds), rc,
			 gt_logf_pollfds_revents(fds, rc));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

unsigned int
gt_sleep(unsigned int seconds)
{
	int rc;
	unsigned int left;
	uint64_t start;

	GT_SYSCALL_LOCK;
	start = gt_thread_get_time();
	rc = gt__poll(NULL, 0, seconds * GT_NSEC_PER_SEC, NULL);
	if (rc < 0) {
		left = seconds -
		       (gt_thread_get_time() - start) / GT_NSEC_PER_SEC;
	} else {
		left = 0;
	}
	GT_SYSCALL_UNLOCK;
	return left;
}

int
gt_sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_sigprocmask('%s') enter", gt_logf_sigprocmask_how(how));
	rc = gt_worker_sigprocmask(how, set, oldset);
	if (rc < 0) {
		gt_warning("gt_sigprocmask('%s') failed (%s)",
			   gt_logf_sigprocmask_how(how), strerror(-rc));
	} else {
		gt_info("gt_sigprocmask('%s') ok",
			gt_logf_sigprocmask_how(how));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_aio_cancel(int fd)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_aio_cancel(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		file_aio_cancel(&fp->fl_aio);
	}
	if (rc < 0) {
		gt_info("gt_aio_cancel(fd=%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("gt_aio_cancel(fd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_aio_set(int fd, gt_aio_f fn)
{
	int rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_aio_set(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		file_aio_add(fp, &fp->fl_aio, fn);
	}
	if (rc < 0) {
		gt_info("gt_aio(set(fd=%d) failed (%s)", fd, strerror(-rc));
	} else {
		gt_info("gt_aio_set(fd=%d) ok", fd);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_aio_recvfrom(int fd, struct iovec *iov, int flags, struct sockaddr *addr,
		socklen_t *addrlen)
{
	ssize_t rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_aio_recvfrom(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_aio_recvfrom(fp, iov, flags, addr, addrlen);
	}
	if (rc < 0) {
		gt_info("gt_aio_recvfrom(fd=%d) failed (%s)", fd,
			strerror(-rc));
	} else {
		gt_info("gt_aio_recvfrom(fd=%d) return %zd", fd, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

ssize_t
gt_recvdrain(int fd, size_t cnt)
{
	ssize_t rc;
	struct gt_file *fp;

	GT_SYSCALL_LOCK;
	gt_debug("gt_aio_recvfrain(fd=%d) enter", fd);
	rc = gt_so_get(fd, &fp);
	if (rc == 0) {
		rc = gt_so_recvdrain(fp, cnt);
	}
	if (rc < 0) {
		gt_info("gt_aio_recvdrain(fd=%d) failed (%s)", fd,
			strerror(-rc));
	} else {
		gt_info("gt_aio_recvdrain(fd=%d) returns %zd", fd, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

#ifdef __linux__
int
gt_clone(int (*fn)(void *), void *child_stack, int flags, void *arg, void *ptid,
	 void *tls, void *ctid)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_notice("gt_clone('%s') enter", gt_logf_clone_flags(flags));
	rc = gt__clone(fn, child_stack, flags, arg, ptid, tls, ctid);
	if (rc < 0) {
		gt_err("gt_clone('%s') failed (%s)", gt_logf_clone_flags(flags),
		       strerror(-rc));
	} else {
		gt_notice("gt_clone('%s') return pid=%d",
			  gt_logf_clone_flags(flags), rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_epoll_create1(int flags)
{
	int rc, fd;

	GT_SYSCALL_LOCK;
	gt_debug("gt_epoll_create1() enetr");
	rc = gt_sys_epoll_create1(gt_so_logger(), EPOLL_CLOEXEC);
	if (rc >= 0) {
		fd = rc;
		rc = u_epoll_create(fd);
		if (rc < 0) {
			gt_sys_close(gt_so_logger(), fd);
		}
	}
	if (rc < 0) {
		gt_info("gt_epoll_create1() failed (%s)", strerror(-rc));
	} else {
		gt_info("gt_epoll_create1() return ep_fd=%d", rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_epoll_ctl(int ep_fd, int op, int fd, struct epoll_event *event)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_epoll_ctl(ep_fd=%d, '%s', fd=%d, '%s') enter", ep_fd,
		 gt_logf_epoll_op(op), fd,
		 gt_logf_epoll_event_events(event->events));
	rc = u_epoll_ctl(ep_fd, op, fd, event);
	if (rc) {
		gt_info("gt_epoll_ctl(ep_fd=%d, '%s', fd=%d, '%s') failed (%s)",
			ep_fd, gt_logf_epoll_op(op), fd,
			gt_logf_epoll_event_events(event->events),
			strerror(-rc));
	} else {
		gt_info("gt_epoll_ctl(ep_fd=%d, '%s', fd=%d, '%s') ok (%s)",
			ep_fd, gt_logf_epoll_op(op), fd,
			gt_logf_epoll_event_events(event->events),
			strerror(-rc));
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_epoll_pwait(int ep_fd, struct epoll_event *events, int maxevents,
	       int timeout_ms, const sigset_t *sigmask)
{
	int rc;
	uint64_t to;

	if (timeout_ms == -1) {
		to = UINT64_MAX;
	} else {
		to = timeout_ms * GT_NSEC_PER_MSEC;
	}
	GT_SYSCALL_LOCK;
	gt_debug("gt_epoll_pwait(ep_fd=%d) enter", ep_fd);
	rc = u_epoll_pwait(ep_fd, events, maxevents, to, sigmask);
	if (rc < 0) {
		gt_debug("gt_epoll_pwait(ep_fd=%d) failed (%s)", ep_fd,
			 strerror(-rc));
	} else {
		gt_debug("gt_epoll_pwait(ep_fd=%d) return %d", ep_fd, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}
#else // __linux__
int
gt_kqueue(void)
{
	int rc, fd;

	GT_SYSCALL_LOCK;
	gt_debug("gt_kqueue() enter");
	rc = kqueue();
	if (rc == -1) {
		rc = -errno;
		assert(rc);
	} else {
		fd = rc;
		rc = u_epoll_create(fd);
		if (rc < 0) {
			close(fd);
		}
	}
	if (rc < 0) {
		gt_info("gt_kqueue() failed (%s)", strerror(-rc));
	} else {
		gt_info("gt_kqueue() return kq_fd=%d", rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}

int
gt_kevent(int kq_fd, const struct kevent *changelist, int nchanges,
	  struct kevent *eventlist, int nevents, const struct timespec *timeout)
{
	int rc;

	GT_SYSCALL_LOCK;
	gt_debug("gt_kevent(kq_fd=%d)", kq_fd);
	rc = u_kevent(kq_fd, changelist, nchanges, eventlist, nevents, timeout);
	if (rc < 0) {
		gt_debug("gt_kevent(kq_fd=%d) failed (%s)", kq_fd,
			 strerror(-rc));
	} else {
		gt_debug("gt_kevent(kq_fd=%d) return %d", kq_fd, rc);
	}
	GT_SYSCALL_UNLOCK;
	GT_SYSCALL_RETURN(rc);
}
#endif // __linux__
