// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_SOCKET_H
#define GBTCP_SOCKET_H

#include <gbtcp/socket/file.h>
#include <gbtcp/common/htable.h>
#include <gbtcp/common/ip_addr.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/mm.h>
#include <gbtcp/kernel/module.h>

struct gt_api_conn;
struct route_entry;
struct gt_interface;
struct gt_packet_metadata;
struct dev_pkt;
struct gt_worker;
struct gt_ktimer;

// TCP_INFO of a listening socket, as Linux: the backlog and the connections
// waiting for accept(). FreeBSD's struct tcp_info has the fields as
// __tcpi_sacked and __tcpi_unacked
#ifdef __linux__
#define gt_tcpi_backlog tcpi_sacked
#define gt_tcpi_completeq_len tcpi_unacked
#else
#define gt_tcpi_backlog __tcpi_sacked
#define gt_tcpi_completeq_len __tcpi_unacked
#endif

#define GT_SO_HASH(faddr, lport, fport) \
	((faddr).as_u32 ^ ((faddr).as_u32 >> 16) ^ ntoh16((lport) ^ (fport)))

struct gt_so_ops {
	int (*so_struct_size)(void);
	int (*so_get_err)(struct gt_file *);
	short (*so_get_events)(struct gt_file *);
	int (*so_nread)(struct gt_file *);
	int (*so_tx_flush)(void);
	int (*so_socket)(struct gt_file **, int, int, int, int);
	int (*so_connect)(struct gt_file *, const struct sockaddr_in *);
	int (*so_listen)(struct gt_file *, int);
	int (*so_accept)(struct gt_file **, struct gt_file *);
	int (*so_close)(struct gt_file *);
	void (*so_abort)(struct gt_file *);
	int (*so_recvfrom)(struct gt_file *, const struct iovec *, int, int,
			   struct sockaddr *, socklen_t *);
	int (*so_aio_recvfrom)(struct gt_file *, struct iovec *, int,
			       struct sockaddr *, socklen_t *);
	int (*so_recvdrain)(struct gt_file *, int);
	int (*so_sendto)(struct gt_file *, const struct iovec *, int, int,
			 const struct sockaddr_in *);
	int (*so_ioctl)(struct gt_file *, unsigned long, uintptr_t);
	int (*so_getsockopt)(struct gt_file *, int, int, void *, socklen_t *);
	int (*so_setsockopt)(struct gt_file *, int, int, const void *,
			     socklen_t);
	int (*so_getpeername)(struct gt_file *, struct sockaddr *, socklen_t *);
	// A good IPv4 packet for one of our addresses, or for everyone: see
	// gt_socket_ip4_input_node()
	int (*so_ip4_input)(struct gt_packet_metadata *);
};

#define GT_SO_IMPL_NAME_MAX 16

struct gt_sock {
	struct gt_file sobase_file;
	struct gt_dlist sobase_connect_list;
	struct gt_dlist sobase_bind_list;
	// In its worker's sow_bind_head as well: see gt_so_lookup_binded()
	struct gt_dlist sobase_wbind_list;
	struct gt_ip4_addr sobase_laddr;
	struct gt_ip4_addr sobase_faddr;
	be16_t sobase_lport;
	be16_t sobase_fport;
	uint8_t sobase_proto;
};

struct gt_socket_worker {
	struct gt_dlist sow_tx_pending_head;
	// The worker's binded sockets, of every port. A port's list in
	// tbl_binded has a listener a worker with SO_REUSEPORT: a SYN
	// would read them all, the other workers' cache lines
	struct gt_dlist sow_bind_head;
	struct gt_file **sow_file_table;
	struct gt_dlist sow_file_head;
	struct gt_slab sow_file_slab;
	struct gt_slab sow_sockbuf_slab;
	u32 sow_file_max;
	u32 sow_file_cur;
	// Good only in the worker's process; another one goes by sow_impl_name
	const struct gt_so_ops *impl;
	char sow_impl_name[GT_SO_IMPL_NAME_MAX];
};

struct gt_so_main {
	u8 so_module_id;

	struct gt_logger so_logger;

	u64 tcp_fin_timeout;
	u64 tcp_time_wait_timeout;
	struct gt_htable tbl_connected;
	struct gt_htable tbl_binded;
	char so_impl_name[GT_SO_IMPL_NAME_MAX];

	// The handles for gt_socket_ip4_input_node, the ip4-socket-input node,
	// and gt_socket_module_tx, added to gt_kernel_main->tx_callbacks, both
	// from gt_socket_module_postinit(). Filled once by
	// gt_socket_module_init() in the controller.
	struct gt_worker_func so_ip4_input_fn;
	struct gt_worker_func so_tx_fn;

	// Registered handles for the gbtcp TCP implementation's individual
	// timer callbacks (see gbtcp/socket.c). Resolved via
	// GT_WORKER_FUNC_EXEC() when the timer fires. Filled once
	// by gt_socket_module_init() in the controller; gt_so_main lives in
	// shm, so every worker later reads back the same values.
	struct gt_worker_func so_timer_delack_fn;
	struct gt_worker_func so_timer_rexmit_fn;
	struct gt_worker_func so_timer_persist_fn;
	struct gt_worker_func so_timer_fin_fn;
	struct gt_worker_func so_timer_time_wait_fn;

	// Same idea for the bsd44 TCP implementation's timer callbacks (see
	// bsd44/tcp_timer.c), indexed by the TCPT_* constants also used as
	// tp->t_timer[] indices (bsd44/tcp_timer.h: TCPT_NTIMERS == 5).
	struct gt_worker_func so_bsd44_timer_fn[5];

	struct gt_socket_worker so_workers[GT_NR_WORKERS_MAX];
};

extern struct gt_so_main *gt_so_main;
#define gt_so_logger() gt_get_logger(gt_so_main, so_logger)

int gt_socket_module_init(u8 module_id, void **puser);
int gt_socket_module_postinit(void *mod);
void gt_socket_module_deinit(void *user);
void gt_socket_module_worker_start(void *);
void gt_socket_module_worker_stop(void);
void gt_socket_module_tx(void);
int gt_socket_ip4_input_node(struct dev_pkt *pkt,
			     struct gt_packet_metadata *pmd);
int gt_socket_module_worker_init(struct gt_worker *s, int pid, int tid,
				 struct gt_api_conn *cp);
void gt_socket_module_worker_deinit(u32 worker_index);

int gt_set_sockaddr(struct sockaddr *, socklen_t *, struct gt_ip4_addr, be16_t);

int gt_so_route(struct gt_ip4_addr, struct gt_ip4_addr, struct route_entry *);

typedef int (*gt_foreach_socket_f)(struct gt_file *, void *);
int gt_foreach_binded_socket(gt_foreach_socket_f, void *);

void gt_so_rmfrom_binded(struct gt_sock *);

void gt_so_addto_connected(struct gt_sock *, uint32_t *);
void gt_so_rmfrom_connected(struct gt_sock *);

struct gt_sock *gt_so_lookup_connected(struct gt_htable_bucket *, int,
				       struct gt_ip4_addr, struct gt_ip4_addr,
				       be16_t, be16_t);

int gt_so_lookup(struct gt_sock **, int, struct gt_ip4_addr, struct gt_ip4_addr,
		 be16_t, be16_t);

void gt_so_base_init(struct gt_sock *);

int gt_so_struct_size(void);

int gt_so_get(int, struct gt_file **);

int gt_so_get_err(struct gt_file *);

short gt_so_get_events(struct gt_file *);

int gt_so_nread(struct gt_file *);

void gt_so_tx_flush(void);

int gt_so_socket6(struct gt_file **, int, int, int, int, int);

int gt_so_connect(struct gt_file *, const struct sockaddr_in *,
		  struct sockaddr_in *);

int gt_so_bind(struct gt_file *, const struct sockaddr_in *);
int gt_so_bind_ephemeral(struct gt_sock *, struct gt_ip4_addr, be16_t);

int gt_so_listen(struct gt_file *, int);

int gt_so_accept(struct gt_file **, struct gt_file *, struct sockaddr *,
		 socklen_t *, int);

void gt_so_close(struct gt_file *);
// For a dead worker's socket, in whatever state: its arena is reclaimed right
// after, so nothing of the socket may stay linked anywhere
void gt_so_abort(struct gt_file *);

int gt_so_recvfrom(struct gt_file *, const struct iovec *, int, int,
		   struct sockaddr *, socklen_t *);

int gt_so_aio_recvfrom(struct gt_file *, struct iovec *, int, struct sockaddr *,
		       socklen_t *);

int gt_so_recvdrain(struct gt_file *, int);

int gt_so_sendto(struct gt_file *, const struct iovec *, int, int,
		 const struct sockaddr_in *);

int gt_so_ioctl(struct gt_file *, unsigned long, uintptr_t);

int gt_so_getsockopt(struct gt_file *, int, int, void *, socklen_t *);

int gt_so_setsockopt(struct gt_file *, int, int, const void *, socklen_t);

int gt_so_getsockname(struct gt_file *, struct sockaddr *, socklen_t *);

int gt_so_getpeername(struct gt_file *, struct sockaddr *, socklen_t *);

#define gt_so_socket(fpp, domain, type, flags, ipproto) \
	gt_so_socket6(fpp, 0, domain, type, flags, ipproto)

#endif // GBTCP_SOCKET_H
