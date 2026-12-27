// SPDX-License-Identifier: LGPL-2.1-only

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/ioctl.h>
#ifdef __linux__
#include <sched.h>
#include <sys/epoll.h>
#endif // __linux__

#include <gbtcp/common/format.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/vector.h>

// Appends the name of the flag to *s if it is set in rem, and clears it there.
// Expects alloc, s, rem and first in scope
#define GT_FORMAT_FLAG(flag) \
	if (GT_FLAG_ISSET(rem, flag)) { \
		if (!first) { \
			gt_str_addchar(alloc, s, '|'); \
		} \
		gt_str_addcstr(alloc, s, #flag); \
		first = 0; \
		GT_FLAG_CLR(rem, flag); \
	}

// clang-format off
#define GT_TCP_FLAG_X(x) \
	x(GT_TCPF_FIN, 'F') \
	x(GT_TCPF_SYN, 'S') \
	x(GT_TCPF_RST, 'R') \
	x(GT_TCPF_PSH, 'P') \
	x(GT_TCPF_ACK, '.') \
	x(GT_TCPF_URG, 'U')
// clang-format on

// Expects alloc, s and tcp_flags in scope
#define GT_FORMAT_TCP_FLAG(val, name) \
	if (GT_FLAG_ISSET(tcp_flags, val)) { \
		gt_str_addchar(alloc, s, name); \
	}

static const char *
socket_domain_str(int domain)
{
	switch (domain) {
	case AF_LOCAL:
		return "AF_LOCAL";
	case AF_INET:
		return "AF_INET";
	case AF_INET6:
		return "AF_INET6";
	default:
		return NULL;
	}
}

#ifdef __linux__
static const char *
socket_type_str_os(int type)
{
	switch (type) {
	case SOCK_PACKET:
		return "SOCK_PACKET";
	default:
		return NULL;
	}
}
#else /* __linux__ */
static const char *
socket_type_str_os(int type)
{
	return NULL;
}
#endif /* __linux__ */

static const char *
socket_type_str(int type)
{
	const char *s;

	switch (type) {
	case SOCK_STREAM:
		return "SOCK_STREAM";
	case SOCK_DGRAM:
		return "SOCK_DGRAM";
	case SOCK_SEQPACKET:
		return "SOCK_SEQPACKET";
	case SOCK_RAW:
		return "SOCK_RAW";
	case SOCK_RDM:
		return "SOCK_DRM";
	default:
		s = socket_type_str_os(type);
		return s;
	}
}

static const char *
sockopt_level_str(int level)
{
	switch (level) {
	case IPPROTO_TCP:
		return "IPPROTO_TCP";
	case SOL_SOCKET:
		return "SOL_SOCKET";
	default:
		return NULL;
	}
}

static const char *
sockopt_optname_str(int level, int optname)
{
	switch (level) {
	case IPPROTO_TCP:
		switch (optname) {
		case TCP_MAXSEG:
			return "TCP_MAXSEG";
		case TCP_NODELAY:
			return "TCP_NODELAY";
		case TCP_KEEPIDLE:
			return "TCP_KEEPIDLE";
		case TCP_KEEPINTVL:
			return "TCP_KEEPINTVL";
		case TCP_KEEPCNT:
			return "TCP_KEEPCNT";
		case GT_TCP_CORK:
			return "TCP_CORK";
		}
		break;
	case SOL_SOCKET:
		switch (optname) {
		case SO_ERROR:
			return "SO_ERROR";
		case SO_RCVBUF:
			return "SO_RCVBUF";
		case SO_SNDBUF:
			return "SO_SNDBUF";
		case SO_REUSEADDR:
			return "SO_REUSEADDR";
		case SO_REUSEPORT:
			return "SO_REUSEPORT";
		case SO_KEEPALIVE:
			return "SO_KEEPALIVE";
		case SO_LINGER:
			return "SO_LINGER";
		}
		break;
	}
	return NULL;
}

static const char *
fcntl_cmd_str(int cmd)
{
	switch (cmd) {
	case F_GETFD:
		return "F_GETFD";
	case F_SETFD:
		return "F_SETFD";
	case F_GETFL:
		return "F_GETFL";
	case F_SETFL:
		return "F_SETFL";
	default:
		return NULL;
	}
}

static const char *
shutdown_how_str(int how)
{
	switch (how) {
	case SHUT_RD:
		return "SHUT_RD";
	case SHUT_WR:
		return "SHUT_WR";
	case SHUT_RDWR:
		return "SHUT_RDWR";
	default:
		return NULL;
	}
}

static const char *
sighandler_str(void *fn)
{
	if (fn == SIG_ERR) {
		return "SIG_ERR";
	} else if (fn == SIG_IGN) {
		return "SIG_IGN";
	} else if (fn == SIG_DFL) {
		return "SIG_DFL";
	} else {
		return NULL;
	}
}

static const char *
sigprocmask_how_str(int how)
{
	switch (how) {
	case SIG_BLOCK:
		return "SIG_BLOCK";
	case SIG_UNBLOCK:
		return "SIG_UNBLOCK";
	case SIG_SETMASK:
		return "SIG_SETMASK";
	default:
		return NULL;
	}
}

#ifdef __linux__
static const char *
epoll_op_str(int op)
{
	switch (op) {
	case EPOLL_CTL_ADD:
		return "EPOLL_CTL_ADD";
	case EPOLL_CTL_MOD:
		return "EPOLL_CTL_MOD";
	case EPOLL_CTL_DEL:
		return "EPOLL_CTL_DEL";
	default:
		return NULL;
	}
}
#endif /* __linux__ */

// Where the text appended to *s from len starts. *s is allocated if it is
// still NULL, so that nothing appended is ""
static char *
gt_format_result(struct gt_allocator *alloc, char **s, unsigned long len)
{
	gt_str_addcstr(alloc, s, "");
	return *s == NULL ? NULL : *s + len;
}

static char *
gt_format_name(struct gt_allocator *alloc, char **s, const char *name,
	       int value)
{
	if (name != NULL) {
		return gt_str_printf(alloc, s, "%s", name);
	} else {
		return gt_str_printf(alloc, s, "0x%x", value);
	}
}

// The bits left in rem have no name
static void
gt_format_flag_end(struct gt_allocator *alloc, char **s, int first, int rem)
{
	if (rem) {
		if (!first) {
			gt_str_addchar(alloc, s, '|');
		}
		gt_str_printf(alloc, s, "0x%x", rem);
	}
}

char *
gt_format_ip_addr(struct gt_allocator *alloc, char **s, u8 af,
		  const struct gt_ip_addr *addr)
{
	char buf[INET6_ADDRSTRLEN];

	assert(af == AF_INET || af == AF_INET6);
	inet_ntop(af, addr, buf, sizeof(buf));
	return gt_str_printf(alloc, s, "%s", buf);
}

static char *
gt_format_sockaddr_in(struct gt_allocator *alloc, char **s,
		      const struct sockaddr_in *a)
{
	char buf[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &a->sin_addr, buf, sizeof(buf));
	return gt_str_printf(alloc, s, "%s:%hu", buf, ntoh16(a->sin_port));
}

char *
gt_format_sockaddr_un(struct gt_allocator *alloc, char **s,
		      const struct sockaddr_un *a, int sa_len)
{
	int len;

	if (sa_len > sizeof(sa_family_t)) {
		len = sa_len - sizeof(sa_family_t);
	} else {
		len = 0;
	}
	return gt_str_printf(alloc, s, "%.*s", len, a->sun_path);
}

char *
gt_format_sockaddr(struct gt_allocator *alloc, char **s,
		   const struct sockaddr *a, int sa_len)
{
	const struct sockaddr_un *a_un;
	const struct sockaddr_in *a_in;

	switch (a->sa_family) {
	case AF_INET:
		if (sa_len < sizeof(struct sockaddr_in)) {
			break;
		}
		a_in = (const struct sockaddr_in *)a;
		return gt_format_sockaddr_in(alloc, s, a_in);

	case AF_UNIX:
		a_un = (const struct sockaddr_un *)a;
		return gt_format_sockaddr_un(alloc, s, a_un, sa_len);

	default:
		break;
	}

	return gt_str_printf(alloc, s, "(sa_family=%d, sa_len=%d)",
			     a->sa_family, sa_len);
}

char *
gt_format_tcp_flags(struct gt_allocator *alloc, char **s, int proto,
		    u8 tcp_flags)
{
	unsigned long len;

	if (proto == IPPROTO_UDP) {
		return gt_str_printf(alloc, s, "UDP");
	}
	len = gt_str_len(*s);
	GT_TCP_FLAG_X(GT_FORMAT_TCP_FLAG);
	return gt_format_result(alloc, s, len);
}

char *
gt_format_socket_domain(struct gt_allocator *alloc, char **s, int domain)
{
	return gt_format_name(alloc, s, socket_domain_str(domain), domain);
}

char *
gt_format_socket_type(struct gt_allocator *alloc, char **s, int type)
{
	return gt_format_name(alloc, s, socket_type_str(type), type);
}

char *
gt_format_socket_flags(struct gt_allocator *alloc, char **s, int flags)
{
	int rem, first;
	unsigned long len;

	len = gt_str_len(*s);
	first = 1;
	rem = flags;
	GT_FORMAT_FLAG(SOCK_NONBLOCK);
	GT_FORMAT_FLAG(SOCK_CLOEXEC);
	gt_format_flag_end(alloc, s, first, rem);
	return gt_format_result(alloc, s, len);
}

char *
gt_format_shutdown_how(struct gt_allocator *alloc, char **s, int how)
{
	return gt_format_name(alloc, s, shutdown_how_str(how), how);
}

char *
gt_format_fcntl_cmd(struct gt_allocator *alloc, char **s, int cmd)
{
	return gt_format_name(alloc, s, fcntl_cmd_str(cmd), cmd);
}

char *
gt_format_ioctl_req(struct gt_allocator *alloc, char **s, unsigned long req,
		    unsigned long arg)
{
	switch (req) {
	case FIONBIO:
		return gt_str_printf(alloc, s, "FIONBIO");
	case SIOCGIFFLAGS:
		return gt_str_printf(alloc, s, "SIOCGIFFLAGS('%s')",
				     ((struct ifreq *)arg)->ifr_name);
	default:
		return gt_str_printf(alloc, s, "0x%lx", req);
	}
}

char *
gt_format_sockopt_level(struct gt_allocator *alloc, char **s, int level)
{
	return gt_format_name(alloc, s, sockopt_level_str(level), level);
}

char *
gt_format_sockopt_optname(struct gt_allocator *alloc, char **s, int level,
			  int optname)
{
	return gt_format_name(alloc, s, sockopt_optname_str(level, optname),
			      optname);
}

char *
gt_format_ppoll_timeout(struct gt_allocator *alloc, char **s,
			const struct timespec *timeout)
{
	if (timeout == NULL) {
		return gt_str_printf(alloc, s, "inf");
	} else {
		return gt_str_printf(alloc, s, "sec=%ld, nsec=%ld",
				     timeout->tv_sec, timeout->tv_nsec);
	}
}

char *
gt_format_poll_events(struct gt_allocator *alloc, char **s, short events)
{
	int rem, first;
	unsigned long len;

	len = gt_str_len(*s);
	first = 1;
	rem = events;
	GT_FORMAT_FLAG(POLLIN);
	GT_FORMAT_FLAG(POLLPRI);
	GT_FORMAT_FLAG(POLLOUT);
	GT_FORMAT_FLAG(POLLHUP);
	GT_FORMAT_FLAG(POLLERR);
	GT_FORMAT_FLAG(POLLNVAL);
	GT_FORMAT_FLAG(POLLRDNORM);
	GT_FORMAT_FLAG(POLLRDBAND);
	GT_FORMAT_FLAG(POLLWRNORM);
	GT_FORMAT_FLAG(POLLWRBAND);
#ifdef __linux__
	GT_FORMAT_FLAG(POLLRDHUP);
#endif // __linux__
	gt_format_flag_end(alloc, s, first, rem);
	return gt_format_result(alloc, s, len);
}

static void
gt_format_pollfd(struct gt_allocator *alloc, char **s, int n, int fd,
		 short events)
{
	gt_str_printf(alloc, s, "%s{fd=%d:", n ? "," : "", fd);
	gt_format_poll_events(alloc, s, events);
	gt_str_addchar(alloc, s, '}');
}

char *
gt_format_pollfds_events(struct gt_allocator *alloc, char **s,
			 struct pollfd *pfds, unsigned int nr_pfds)
{
	unsigned int i;
	unsigned long len;

	len = gt_str_len(*s);
	for (i = 0; i < nr_pfds; ++i) {
		gt_format_pollfd(alloc, s, i, pfds[i].fd, pfds[i].events);
	}
	return gt_format_result(alloc, s, len);
}

char *
gt_format_pollfds_revents(struct gt_allocator *alloc, char **s,
			  struct pollfd *pfds, unsigned int nr_pfds)
{
	unsigned int i, n;
	unsigned long len;

	len = gt_str_len(*s);
	n = 0;
	for (i = 0; i < nr_pfds; ++i) {
		if (pfds[i].revents) {
			gt_format_pollfd(alloc, s, n, pfds[i].fd,
					 pfds[i].revents);
			n++;
		}
	}
	return gt_format_result(alloc, s, len);
}

char *
gt_format_sighandler(struct gt_allocator *alloc, char **s, void *handler)
{
	const char *name;

	name = sighandler_str(handler);
	if (name != NULL) {
		return gt_str_printf(alloc, s, "%s", name);
	} else {
		return gt_str_printf(alloc, s, "%p", handler);
	}
}

char *
gt_format_sigprocmask_how(struct gt_allocator *alloc, char **s, int how)
{
	return gt_format_name(alloc, s, sigprocmask_how_str(how), how);
}

// Whole lines, as many as fit: NULL if not even one does
char *
gt_format_hexdump_ascii(struct gt_allocator *alloc, char **s, const void *data,
			unsigned long count)
{
	static const char hex[] = "0123456789abcdef";
	int n;
	char line[64];
	const u8 *p;
	unsigned long i, j, len, start;

	start = gt_str_len(*s);
	p = data;
	for (i = 0; i < count; i += 16) {
		n = 0;
		if (i) {
			line[n++] = '\n';
		}
		for (j = i; j < i + 16; ++j) {
			if (j < count) {
				line[n++] = hex[p[j] >> 4];
				line[n++] = hex[p[j] & 0xf];
			} else {
				line[n++] = ' ';
				line[n++] = ' ';
			}
			if (j % 2) {
				line[n++] = ' ';
			}
		}
		line[n++] = ' ';
		for (j = i; j < i + 16 && j < count; ++j) {
			line[n++] = isprint(p[j]) ? p[j] : '.';
		}
		line[n] = '\0';

		len = gt_str_len(*s);
		gt_str_addcstr(alloc, s, line);
		if (gt_str_len(*s) != len + n) {
			// Drop the part of the line that fit
			if (*s != NULL) {
				gt_vec_resize(alloc, *s, len + 1, 0);
				(*s)[len] = '\0';
			}
			break;
		}
	}

	if (count && gt_str_len(*s) == start) {
		return NULL;
	}
	return gt_format_result(alloc, s, start);
}

#ifdef __linux__
char *
gt_format_clone_flags(struct gt_allocator *alloc, char **s, int flags)
{
	int rem, first;
	unsigned long len;

	len = gt_str_len(*s);
	first = 1;
	rem = flags;
	GT_FORMAT_FLAG(CLONE_CHILD_CLEARTID);
	GT_FORMAT_FLAG(CLONE_CHILD_SETTID);
	GT_FORMAT_FLAG(CLONE_FILES);
	GT_FORMAT_FLAG(CLONE_FS);
	GT_FORMAT_FLAG(CLONE_IO);
	GT_FORMAT_FLAG(CLONE_NEWIPC);
	GT_FORMAT_FLAG(CLONE_NEWNET);
	GT_FORMAT_FLAG(CLONE_NEWNS);
	GT_FORMAT_FLAG(CLONE_NEWPID);
	GT_FORMAT_FLAG(CLONE_NEWUSER);
	GT_FORMAT_FLAG(CLONE_NEWUTS);
	GT_FORMAT_FLAG(CLONE_PARENT);
	GT_FORMAT_FLAG(CLONE_PARENT_SETTID);
	GT_FORMAT_FLAG(CLONE_PTRACE);
	GT_FORMAT_FLAG(CLONE_SETTLS);
	GT_FORMAT_FLAG(CLONE_SIGHAND);
	GT_FORMAT_FLAG(CLONE_SYSVSEM);
	GT_FORMAT_FLAG(CLONE_THREAD);
	GT_FORMAT_FLAG(CLONE_UNTRACED);
	GT_FORMAT_FLAG(CLONE_VFORK);
	GT_FORMAT_FLAG(CLONE_VM);
	// TODO: signal  to string
	gt_format_flag_end(alloc, s, first, rem);
	return gt_format_result(alloc, s, len);
}

char *
gt_format_epoll_op(struct gt_allocator *alloc, char **s, int op)
{
	return gt_format_name(alloc, s, epoll_op_str(op), op);
}

char *
gt_format_epoll_event_events(struct gt_allocator *alloc, char **s, short events)
{
	int rem, first;
	unsigned long len;

	len = gt_str_len(*s);
	first = 1;
	rem = events;
	GT_FORMAT_FLAG(EPOLLIN);
	GT_FORMAT_FLAG(EPOLLOUT);
	GT_FORMAT_FLAG(EPOLLRDHUP);
	GT_FORMAT_FLAG(EPOLLPRI);
	GT_FORMAT_FLAG(EPOLLERR);
	GT_FORMAT_FLAG(EPOLLHUP);
	GT_FORMAT_FLAG(EPOLLET);
	GT_FORMAT_FLAG(EPOLLONESHOT);
	GT_FORMAT_FLAG(EPOLLWAKEUP);
	gt_format_flag_end(alloc, s, first, rem);
	return gt_format_result(alloc, s, len);
}
#endif /* __linux__ */
