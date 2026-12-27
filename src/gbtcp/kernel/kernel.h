// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_KERNEL_H
#define GBTCP_KERNEL_H

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/arp.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/backtrace.h>
#include <gbtcp/common/dev.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/htable.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/lptree.h>
#include <gbtcp/common/mm.h>
#include <gbtcp/common/timer.h>
#include <gbtcp/common/vector.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/subr.h>

struct route_entry_long;

struct gt_kern_allocator {
	struct gt_allocator ka_base;
	struct gt_arena *ka_arena;
};

void gt_kern_allocator_init(struct gt_kern_allocator *ka,
			    struct gt_arena *arena);
void gt_kern_allocator_deinit(struct gt_kern_allocator *ka);

// Active arena: the running thread's arena, set up when it attaches to a worker
// slot. The controller takes a slot too; calling this unattached is a bug.
// Prefer the gt_kmalloc() family below over allocating from it directly.
struct gt_arena *gt_get_worker_arena(void);

void *gt_kmalloc(unsigned long size, u8 flags);
void *gt_kmemalign(unsigned long size, unsigned long align, u8 flags);
void *gt_krealloc(void *ptr, unsigned long size, u8 flags);
void *gt_kmemdup(const void *ptr, size_t size);
char *gt_kstrdup(const char *s);
char *gt_kstrndup(const char *s, size_t n);
void gt_kfree_internal(void *ptr);
#define gt_kfree(p) \
	({ \
		typeof(&(p)) p_ = &(p); \
		gt_kfree_internal(*p_); \
		*p_ = NULL; \
	})

struct gt_allocator *gt_get_kern_allocator(void);

#define gt_kvec_add(v, e) gt_vec_add(gt_get_kern_allocator(), v, e)
#define gt_kvec_add3(v, e, n) gt_vec_add3(gt_get_kern_allocator(), v, e, n)
#define gt_kvec_del(v, index) gt_vec_del(gt_get_kern_allocator(), v, index)
#define gt_kvec_reserve(v, capacity) \
	gt_vec_reserve(gt_get_kern_allocator(), v, capacity)
#define gt_kvec_resize(v, size, flags) \
	gt_vec_resize(gt_get_kern_allocator(), v, size, flags)
#define gt_kvec_copy(dst, src) gt_vec_copy(gt_get_kern_allocator(), dst, src)
#define gt_kvec_pop_front(v, n) gt_vec_pop_front(gt_get_kern_allocator(), v, n)
#define gt_kvec_free(v) gt_vec_free(gt_get_kern_allocator(), v)

#define gt_kstr_addcstr(s, cstr) \
	gt_str_addcstr(gt_get_kern_allocator(), s, cstr)
#define gt_kstr_addchar(s, ch) gt_str_addchar(gt_get_kern_allocator(), s, ch)
#define gt_kstr_vprintf(s, format, ap) \
	gt_str_vprintf(gt_get_kern_allocator(), s, format, ap)
#define gt_kstr_printf(s, ...) \
	gt_str_printf(gt_get_kern_allocator(), s, __VA_ARGS__)
#define gt_kstr_free(s) gt_str_free(gt_get_kern_allocator(), s)

// Runs on the current worker's wheel. The function is a gt_worker_func, not a
// pointer: the timer lives in shm and may fire in another process
struct gt_ktimer {
	struct gt_timer ktm_timer;
	struct gt_worker_func ktm_fn;
};

void gt_ktimer_init(struct gt_ktimer *timer);
u8 gt_ktimer_is_running(struct gt_ktimer *timer);
void gt_ktimer_set_fn(struct gt_ktimer *timer, u64 expire,
		      struct gt_worker_func fn);
void gt_ktimer_cancel(struct gt_ktimer *timer);

// Polled and flushed by the current thread
int gt_kdev_init(struct dev *dev, u8 io, const char *ifname, int queue_index,
		 dev_f dev_fn);
void gt_kdev_tx_flush(void);

// Linked on the current process's bfd list
int gt_kbfd_open(struct gt_bfd **pbfd, const char *path, u8 filetype);
int gt_kbfd_close(struct gt_bfd *bfd);

// The kernel's nodes of the rx pipeline; they count into the current worker's
// stats
int gt_ethernet_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);
int gt_arp_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);
int gt_ip4_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);
int gt_ip4_lookup_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);
int gt_ethernet_output_node(struct dev_pkt *pkt,
			    struct gt_packet_metadata *pmd);
int gt_handoff_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);
int gt_drop_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);

int gt_kpoll_wait(struct gt_fd_poll *p, const sigset_t *sigmask,
		  u8 *pthrottled);
void gt_kwait(int force, u64 to);

// FIXME: Remove this constant
#define GT_API_EXEC_TIMEOUT (5 * GT_NSEC_PER_SEC)

#define gt_kapi_exec_request(cp, rp, rq, snake_case, timeout) \
	gt_kapi__exec_request( \
		cp, #snake_case, (void **)&(rp), \
		(gt_pb2_unpack_f)gt__##snake_case##_reply__unpack, rq, \
		(gt_pb2_get_packed_size_f)gt__##snake_case##__get_packed_size, \
		(gt_pb2_pack_f)gt__##snake_case##__pack, \
		(gt_pb2_free_unpacked_f)gt__##snake_case##__free_unpacked, \
		timeout)

// Whatever arrived behind the reply is left undispatched (see
// gt_api_conn_process()) and queued on the thread's deferred list, so it runs
// only after the caller has acted on the reply -- until then the peer is only
// half through the handshake this exec is part of.
int gt_kapi__exec_request(struct gt_api_conn *cp, const char *snake_case,
			  void **rp, gt_pb2_unpack_f rep_unpack, void *rq,
			  gt_pb2_get_packed_size_f get_packed_size,
			  gt_pb2_pack_f req_pack,
			  gt_pb2_free_unpacked_f req_free_unpacked,
			  u64 timeout);

struct gt_kernel_main {
	u8 main_module_id;

	// Every struct gt_logger, including the ones of other modules
	struct gt_dlist logger_head;
	struct gt_logger dev_logger;
	struct gt_logger infra_logger;
	struct gt_logger arp_logger;
	struct gt_logger inet_logger;
	struct gt_logger route_logger;

	// struct gt_inet_stat: the counters get_stat looks up by name
	struct gt_dlist inet_stat_head;

	// route
	struct lptree route_lptree;
	struct gt_dlist interface_head;
	struct route_entry_long *route_default;
	struct gt_dlist route_addr_head;
	// The same addresses by hash: every packet looks its addresses up, and
	// a host has dozens (the tests one a tester thread)
#define GT_ROUTE_ADDR_HASH_SIZE 256
	struct gt_dlist route_addr_hash[GT_ROUTE_ADDR_HASH_SIZE];
	// Off by default, as on a host: what isn't for our addresses goes to the
	// host stack, which may own other addresses on the same interface
	u8 ip_forwarding;

	// struct gt_interface_notify, in registration order. See interface.h.
	struct gt_dlist interface_notify_head;

	struct gt_arp_table arp_table;

	// Registered handle for the ARP entry timer (arp.c), resolved via
	// GT_WORKER_FUNC_EXEC() when the timer fires. Filled once
	// by gt_kernel_module_init() in the controller; gt_kernel_main lives in
	// shm, so every worker later reads back the same value.
	struct gt_worker_func main_timer_fn;

	// Registered handle for the kernel module's own tx flush callback
	// (gt_kernel_module_tx), added to tx_callbacks below from
	// gt_kernel_module_postinit(). Filled once by gt_kernel_module_init().
	struct gt_worker_func main_tx_fn;

	// The rx pipeline: see struct gt_packet_node. The kernel's nodes come
	// first, registered by gt_kernel_module_init(). A module registers
	// their handlers in module_init and its nodes from module_postinit, for
	// the same reason as the tx callbacks below.
	u8 nr_packet_nodes;
	struct gt_packet_node packet_nodes[GT_PACKET_NR_NODES_MAX];
	// Where packets enter: ethernet-input, or what was put in front of it
	u8 input_graph;

	// Tx flush handlers, in registration (== load) order. A module
	// registers its handler in module_init (GT_WORKER_FUNC_REGISTER(...,
	// tx, ...)) but only appends it here from module_postinit, via
	// gt_add_tx_callback(). Lives here rather than in struct gt_super
	// because gt_kernel_main is already the general cross-module anchor
	// (e.g. every gt_debug/gt_notice call goes through
	// gt_kernel_main->infra_logger). Deferring the append to postinit
	// (which runs after gt__module_load's fan-out has loaded the module on
	// every currently-attached worker) is what makes a config-driven
	// "module load" safe: no worker can observe an entry in this list
	// before it has already resolved that module locally. gt_worker_tx()
	// (node.c) walks this in REVERSE, so the LAST-loaded module runs first
	// — e.g. socket (loaded after kernel) must push its queued packets into
	// the device queue before kernel's dev_tx_flush() drains it, so socket
	// has to run first despite kernel having registered first. Every entry
	// is called.
	int n_tx_callbacks;
	struct gt_worker_func tx_callbacks[GT_MODULE_COUNT_MAX];

	gt_ifqueue_sched_f ifqueue_sched;
};

// Lives in shm. Dereference it only from a thread attached to a worker, or
// under GT_PROCESS_LOCK: the last thread to detach unmaps the heap
// (gt_super_detach())
extern struct gt_kernel_main *gt_kernel_main;

// gt_logger_init(), with the rate limit on the time of gt_super, and the logger
// goes on the list of gt_kernel_main, where `log set` finds it by name
void gt_klogger_init(struct gt_logger *logger, const char *name);
void gt_klogger_deinit(struct gt_logger *logger);

int gt_kernel_module_init(u8 module_id, void **puser);
int gt_kernel_module_postinit(void *mod);
void gt_kernel_module_deinit(void *user);
int gt_kernel_module_worker_init(struct gt_worker *s, int pid, int tid,
				 struct gt_api_conn *cp);
void gt_kernel_module_worker_deinit(u32);
void gt_kernel_module_worker_start(void *);
void gt_kernel_module_worker_stop(void);
void gt_kernel_module_timer(struct gt_ktimer *);
void gt_kernel_module_tx(void);

#endif // GBTCP_KERNEL_H
