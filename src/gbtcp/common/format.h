// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_FORMAT_H
#define GBTCP_COMMON_FORMAT_H

#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/types.h>

struct gt_ip_addr;

char *gt_format_ip_addr(struct gt_allocator *alloc, char **s, u8 af,
			const struct gt_ip_addr *addr);
char *gt_format_sockaddr_un(struct gt_allocator *alloc, char **s,
			    const struct sockaddr_un *a, int sa_len);
char *gt_format_sockaddr(struct gt_allocator *alloc, char **s,
			 const struct sockaddr *a, int sa_len);
char *gt_format_tcp_flags(struct gt_allocator *alloc, char **s, int proto,
			  u8 tcp_flags);
char *gt_format_socket_domain(struct gt_allocator *alloc, char **s, int domain);
char *gt_format_socket_type(struct gt_allocator *alloc, char **s, int type);
char *gt_format_socket_flags(struct gt_allocator *alloc, char **s, int flags);
char *gt_format_shutdown_how(struct gt_allocator *alloc, char **s, int how);
char *gt_format_fcntl_cmd(struct gt_allocator *alloc, char **s, int cmd);
char *gt_format_ioctl_req(struct gt_allocator *alloc, char **s,
			  unsigned long req, unsigned long arg);
char *gt_format_sockopt_level(struct gt_allocator *alloc, char **s, int level);
char *gt_format_sockopt_optname(struct gt_allocator *alloc, char **s, int level,
				int optname);
char *gt_format_ppoll_timeout(struct gt_allocator *alloc, char **s,
			      const struct timespec *timeout);
char *gt_format_poll_events(struct gt_allocator *alloc, char **s, short events);
char *gt_format_pollfds_events(struct gt_allocator *alloc, char **s,
			       struct pollfd *pfds, unsigned int nr_pfds);
char *gt_format_pollfds_revents(struct gt_allocator *alloc, char **s,
				struct pollfd *pfds, unsigned int nr_pfds);
char *gt_format_sighandler(struct gt_allocator *alloc, char **s, void *handler);
char *gt_format_sigprocmask_how(struct gt_allocator *alloc, char **s, int how);
char *gt_format_hexdump_ascii(struct gt_allocator *alloc, char **s,
			      const void *data, unsigned long count);

#ifdef __linux__
char *gt_format_clone_flags(struct gt_allocator *alloc, char **s, int flags);
char *gt_format_epoll_op(struct gt_allocator *alloc, char **s, int op);
char *gt_format_epoll_event_events(struct gt_allocator *alloc, char **s,
				   short events);
#endif // __linux__

#endif // GBTCP_COMMON_FORMAT_H
