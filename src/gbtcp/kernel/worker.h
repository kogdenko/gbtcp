// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_WORKER_H
#define GBTCP_WORKER_H

#include <semaphore.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/mm.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/kernel.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/subr.h>

#define GT_WORKER_CONN_POOL_SIZE (64 * 1024)

#define GT_WORK_DIR_DEFAULT "/var/run"
#define GT_MAIN_HEAP_SIZE_DEFAULT (256 * 1024 * 1024) // 256Mb
#define GT_MAIN_HEAP_PAGE_SIZE_DEFAULT (2 * 1024 * 1024) // 2Mb

#define gt_thread_get_time() gt_current_thread.trd_tsc_nsec

#define gt_main_api_reg_req_handler(snake_case) \
	gt_api_reg_req_handler(&gt_main_thread.conn, snake_case)

#define gt_main_api_reg_dump_handler(snake_case, on_send, on_free) \
	gt_api_reg_dump_handler(&gt_main_thread.conn, snake_case, on_send, \
				on_free)

#define gt_main_api_unreg_req_handler(snake_case) \
	gt_api_unreg_req_handler(&gt_main_thread.conn, snake_case)

#define gt_main_cli_register_command(path, command_fn, udata, \
				     arg_description) \
	gt_cli_register_command(&gt_main_thread.cli, path, command_fn, udata, \
				arg_description)

#define gt_main_cli_register_arg_type(arg_type_name, parse_fn, free_fn) \
	gt_cli_register_arg_type(&gt_main_thread.cli, arg_type_name, \
				 parse_fn, free_fn)

#define gt_get_current_worker() \
	((struct gt_worker *)gt_current_thread.trd_worker)
#define gt_get_worker_index_safe() \
	(gt_get_current_worker() == NULL ? ~0U : \
					   gt_get_current_worker()->wrk_index)
#define gt_get_worker_index() gt_get_current_worker()->wrk_index
#define gt_get_worker(worker_index) \
	({ \
		assert((u32)(worker_index) < \
		       GT_ARRAY_SIZE(gt_super->workers)); \
		gt_super->workers + (worker_index); \
	})

// A logger lives in shm with the rest of main: only a thread attached to a
// worker may use it, as the heap stays mapped while one is (see
// gt_super_detach()). Any other thread gets NULL
#define gt_get_logger(main, field) \
	({ \
		typeof(main) main_; \
\
		main_ = gt_get_current_worker() == NULL ? NULL : \
							  GT_READ_ONCE(main); \
		main_ == NULL ? NULL : &main_->field; \
	})

#define gt_dev_logger() gt_get_logger(gt_kernel_main, dev_logger)
#define gt_infra_logger() gt_get_logger(gt_kernel_main, infra_logger)
#define gt_inet_logger() gt_get_logger(gt_kernel_main, inet_logger)
#define gt_route_logger() gt_get_logger(gt_kernel_main, route_logger)

#define GT_WORKER_FOREACH(wrk) \
	for ((wrk) = gt_super->workers; \
	     (wrk) != gt_super->workers + GT_ARRAY_SIZE(gt_super->workers); \
	     (wrk)++)

struct gt_process {
	struct gt_spinlock pc_lock;
	int pc_inited;
	int pc_nr_threads;

	// struct gt_bfd, on the kernel allocator
	struct gt_dlist pc_bfd_head;

	struct gt_process_module process_modules_buf[GT_MODULE_COUNT_MAX];
};

struct gt_thread {
	u64 trd_tsc_nsec;
	u64 trd_tsc_tick;
	u64 trd_hz;

	u8 trd_inited;

	sigset_t trd_sigprocmask;
	u8 trd_sigprocmask_set;

	struct gt_worker *trd_worker;

	struct gt_arena trd_arena;
	struct gt_kern_allocator trd_kern_allocator;

	struct gt_api_conn *trd_conn;

	struct gt_fd_context trd_fd_context;
	u64 trd_fd_drain_time;
	u64 trd_fd_drain_timeout;
	// A poll found something ready: this many next ones don't wait, as more
	// is likely to come
	u16 trd_fd_busy;

	struct gt_dlist trd_dev_head;
	struct dev trd_handoff;
	u8 trd_handoff_next;

	struct gt_worker_module trd_modules_buf[GT_MODULE_COUNT_MAX];
	struct gt_dlist trd_module_head;
	int trd_nr_modules;
	// The handlers of the packet nodes, as they get used: the lookup costs
	// too much for each packet. Valid until a module is unloaded
	gt_module_packet_node_f trd_packet_node_fns[GT_PACKET_NR_NODES_MAX];

	int trd_rcu_max;
	struct gt_dlist trd_rcu_active_head;
	struct gt_dlist trd_rcu_shadow_head;
	u32 trd_rcu[GT_NR_WORKERS_MAX];

	struct gt_buddy_allocator trd_conn_allocator;
	u8 trd_conn_buf[GT_WORKER_CONN_POOL_SIZE]
		__attribute__((aligned(GT_WORKER_CONN_POOL_SIZE)));
};

_Static_assert(offsetof(struct gt_thread, trd_conn_buf) ==
		       GT_WORKER_CONN_POOL_SIZE,
	       "struct gt_thread outgrew the padding before trd_conn_buf");

// Per-worker state only the controller (gbtcpd) uses; kept out of shared
// memory.
struct gt_main_worker {
	struct gt_api_conn *mwrk_conn;
#if !GT_HAVE_VALE
	struct dev mwrk_handoff_peer;
#endif
};

// A worker that gbtcpd runs as its own thread (`worker add`). gbtcpd
// allocates it, then waits for the thread to attach on `wt_fd`, its end of
// the worker's conn
struct gt_worker_thread {
	pthread_t wt_thread;
	sem_t wt_attached;
	int wt_fd;
	u32 wt_worker_index;
	int wt_rc;
	u8 wt_done;
};

struct gt_main_thread {
	int pid_file_fd;
	struct gt_api_conn conn;
	struct gt_main_worker workers[GT_NR_WORKERS_MAX];
	struct gt_worker_thread worker_threads[GT_NR_WORKERS_MAX];
	int nr_worker_threads;
	struct gt_cli cli;
	struct gt_cli_client cli_client;
	u8 cli_inited;
	char work_dir[PATH_MAX];
};

struct gt_worker {
	u8 wrk_inited;

	u32 wrk_index;
	u32 wrk_epoch;
	struct gt_timer_wheel wrk_timer_wheel;

	struct tcp_stat wrk_tcp_stat;
	struct udp_stat wrk_udp_stat;
	struct ip_stat wrk_ip_stat;
	struct icmp_stat wrk_icmp_stat;
	struct arp_stat wrk_arp_stat;

	u32 wrk_pid;
	u32 wrk_tid;

	u64 wrk_start_time;
};

struct gt_super {
	struct gt_heap heap;

	u64 time;
	u64 hz;

	struct gt_worker workers[GT_NR_WORKERS_MAX];

	struct gt_main_module modules[GT_MODULE_COUNT_MAX];
	struct gt_dlist module_head;
	char *module_directory;
};

_Static_assert(offsetof(struct gt_super, heap) == 0,
	       "heap must be the first field of struct gt_super");

extern struct gt_process gt_current_process;
extern __thread struct gt_thread gt_current_thread;
extern struct gt_main_thread gt_main_thread;
extern struct gt_super *gt_super;

int gt_thread_init(u8 is_main);
void gt_thread_deinit(void);

u64 gt_get_time(void);
void gt_thread_read_time(void);

int gt_main_thread_init(const char *work_dir, unsigned long heap_size,
			unsigned long heap_page_size, u8 interactive);
void gt_main_thread_deinit(void);
void gt_main_thread_poll(void);

void gt_worker_destroy(struct gt_worker *wrk);

int gt_worker_attach_queue(struct gt_ifqueue *q);
void gt_worker_detach_queue(struct gt_ifqueue *q);

u32 gt_worker_get_nr_ifqueues(struct gt_interface *ifp, u32 worker_index);

u8 gt_worker_rss_is_symmetric(struct gt_interface *ifp, be32_t laddr,
			      be32_t faddr, be16_t lport, be16_t fport);

int gt_worker_sigprocmask(int, const sigset_t *, sigset_t *);

#endif // GBTCP_WORKER_H
