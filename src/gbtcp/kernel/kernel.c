// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/api.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/kernel/arp.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/dev.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/handoff.h>
#include <gbtcp/kernel/kernel.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/kernel/inet.pb-c.h>

struct gt_kernel_main *gt_kernel_main;

static void *
gt_kern_allocator_malloc(struct gt_allocator *alc, unsigned long size, u8 flags)
{
	struct gt_kern_allocator *a;

	a = container_of(alc, struct gt_kern_allocator, ka_base);
	return gt_arena_alloc(a->ka_arena, size, flags);
}

static void *
gt_kern_allocator_memalign(struct gt_allocator *alc, unsigned long size,
			   unsigned long align, u8 flags)
{
	struct gt_kern_allocator *a;

	a = container_of(alc, struct gt_kern_allocator, ka_base);
	return gt_arena_memalign(a->ka_arena, size, align, flags);
}

static void
gt_kern_allocator_free(struct gt_allocator *a, void *ptr)
{
	struct gt_kern_allocator *ka;

	ka = container_of(a, struct gt_kern_allocator, ka_base);
	gt__arena_free(ka->ka_arena, ptr);
}

static void *
gt_kern_allocator_realloc(struct gt_allocator *alc, void *ptr,
			  unsigned long size, u8 flags)
{
	struct gt_kern_allocator *a;

	a = container_of(alc, struct gt_kern_allocator, ka_base);
	return gt_arena_realloc(a->ka_arena, ptr, size, flags);
}

void
gt_kern_allocator_init(struct gt_kern_allocator *ka, struct gt_arena *arena)
{
	ka->ka_base.alloc_malloc = gt_kern_allocator_malloc;
	ka->ka_base.alloc_memalign = gt_kern_allocator_memalign;
	ka->ka_base.alloc_free = gt_kern_allocator_free;
	ka->ka_base.alloc_realloc = gt_kern_allocator_realloc;
	ka->ka_arena = arena;
}

void
gt_kern_allocator_deinit(struct gt_kern_allocator *ka)
{
	ka->ka_arena = NULL;
}

struct gt_allocator *
gt_get_kern_allocator(void)
{
	return &gt_current_thread.trd_kern_allocator.ka_base;
}

struct gt_arena *
gt_get_worker_arena(void)
{
	// Every service thread claims its slot before its first allocation:
	// workers in gt_thread_init(), the controller by attaching right
	// after gt_super_create().
	assert(gt_get_worker_index_safe() != ~0U);
	return &gt_current_thread.trd_arena;
}

void *
gt_kmalloc(unsigned long size, u8 flags)
{
	return gt_arena_alloc(gt_get_worker_arena(), size, flags);
}

void *
gt_kmemalign(unsigned long size, unsigned long align, u8 flags)
{
	return gt_arena_memalign(gt_get_worker_arena(), size, align, flags);
}

void *
gt_krealloc(void *ptr, unsigned long size, u8 flags)
{
	return gt_arena_realloc(gt_get_worker_arena(), ptr, size, flags);
}

void *
gt_kmemdup(const void *ptr, size_t size)
{
	void *cp;

	cp = gt_kmemalign(size, sizeof(void *), 0);
	if (cp != NULL) {
		memcpy(cp, ptr, size);
	}
	return cp;
}

char *
gt_kstrdup(const char *s)
{
	return gt_kmemdup(s, strlen(s) + 1);
}

char *
gt_kstrndup(const char *s, size_t n)
{
	size_t len;
	char *cp;

	len = strnlen(s, n);
	cp = gt_kmemalign(len + 1, sizeof(void *), 0);
	if (cp != NULL) {
		memcpy(cp, s, len);
		cp[len] = '\0';
	}
	return cp;
}

void
gt_kfree_internal(void *ptr)
{
	gt__arena_free(gt_get_worker_arena(), ptr);
}

static struct gt_timer_wheel *
gt_ktimer_wheel(void)
{
	return &gt_get_worker(gt_get_worker_index())->wrk_timer_wheel;
}

void
gt_ktimer_init(struct gt_ktimer *timer)
{
	gt_timer_init(&timer->ktm_timer);
}

u8
gt_ktimer_is_running(struct gt_ktimer *timer)
{
	return gt_timer_is_running(&timer->ktm_timer);
}

void
gt_ktimer_set_fn(struct gt_ktimer *timer, u64 expire, struct gt_worker_func fn)
{
	timer->ktm_fn = fn;
	gt_timer_set(gt_ktimer_wheel(), &timer->ktm_timer, expire);
}

void
gt_ktimer_cancel(struct gt_ktimer *timer)
{
	gt_timer_cancel(gt_ktimer_wheel(), &timer->ktm_timer);
}

static void
gt_ktimer_call(struct gt_timer *timer)
{
	struct gt_ktimer *ktimer;

	ktimer = container_of(timer, struct gt_ktimer, ktm_timer);
	GT_WORKER_FUNC_EXEC(&ktimer->ktm_fn, timer, ktimer);
}

int
gt_kdev_init(struct dev *dev, u8 io, const char *ifname, int queue_index,
	     dev_f dev_fn)
{
	return gt_dev_init(gt_dev_logger(), &gt_current_thread.trd_fd_context,
			   &gt_current_thread.trd_dev_head, dev, io, ifname,
			   queue_index, dev_fn);
}

void
gt_kdev_tx_flush(void)
{
	dev_tx_flush(&gt_current_thread.trd_dev_head);
}

int
gt_kbfd_open(struct gt_bfd **pbfd, const char *path, u8 filetype)
{
	return gt_bfd_open(gt_get_kern_allocator(),
			   &gt_current_process.pc_bfd_head, pbfd, path,
			   filetype);
}

int
gt_kbfd_close(struct gt_bfd *bfd)
{
	return gt_bfd_close(gt_get_kern_allocator(), bfd);
}

// A forwarder that sleeps once it empties the ring wakes up slowly, and its
// sender stalls in turn: l2fwd lost 20% that way
#define GT_KPOLL_BUSY_POLLS 64

int
gt_kpoll_wait(struct gt_fd_poll *p, const sigset_t *sigmask, u8 *pthrottled)
{
	int rc;
	u8 throttled;
	u32 worker_index;
	u64 t0, t1, to_max;
	struct timespec to;
	struct gt_worker *wrk;

	if (p->fdp_ctx->fdc_is_waiting) {
		return -EAGAIN;
	}

	to_max = GT_TIMER_EXPIRE_MIN;
	worker_index = gt_get_worker_index_safe();
	if (worker_index != ~0) {
		gt_worker_tx();
		wrk = gt_get_worker(worker_index);
		to_max = gt_timer_wheel_timeout(&wrk->wrk_timer_wheel);
	}
	// More is likely ready. Without a timeout, the kernel doesn't read the
	// clock or put the thread to sleep either
	if (gt_current_thread.trd_fd_busy) {
		to_max = 0;
	}

	gt_fd_poll_prepare(p, to_max, &to);

	gt_rcu_quiescent_state();
	if (worker_index != ~0) {
		gt_rcu_check();
	}
	t0 = gt_thread_get_time();

	rc = gt_fd_poll_wait(gt_infra_logger(), p, &to, sigmask);
	if (rc > 0) {
		gt_current_thread.trd_fd_busy = GT_KPOLL_BUSY_POLLS;
	} else if (gt_current_thread.trd_fd_busy) {
		gt_current_thread.trd_fd_busy--;
	}

	gt_thread_read_time();
	t1 = gt_thread_get_time();

	worker_index = gt_get_worker_index_safe();
	if (worker_index != ~0) {
		wrk = gt_get_worker(worker_index);
		gt_timer_wheel_run(&wrk->wrk_timer_wheel, gt_get_time(),
				   gt_ktimer_call);
	}

	if (rc < 0) {
		gt_fd_poll_release(p);
		return rc;
	}

	// Leave only the caller's own pfds that fired
	rc -= gt_fd_poll_dispatch(p, t1 - t0, &throttled);
	assert(rc >= 0);
	if (!throttled) {
		gt_current_thread.trd_fd_drain_time = t1;
	}
	if (pthrottled != NULL) {
		*pthrottled = throttled;
	}
	return rc;
}

void
gt_kwait(int force, u64 to)
{
	int throttled;
	u8 poll_throttled;
	u64 elapsed;
	struct gt_fd_poll p;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;

	if (!force) {
		elapsed = gt_thread_get_time() - cur_trd->trd_fd_drain_time;
		if (elapsed < cur_trd->trd_fd_drain_timeout) {
			return;
		}
	}
	throttled = 0;
	gt_fd_poll_init(&p, &cur_trd->trd_fd_context);
	p.fdp_to = to;
	while (1) {
		poll_throttled = 0;
		gt_kpoll_wait(&p, &cur_trd->trd_sigprocmask, &poll_throttled);
		if (poll_throttled) {
			throttled = 1;
		} else {
			break;
		}
	}

	// Timeout adjustment (slow start algorithm)
	if (throttled) {
		cur_trd->trd_fd_drain_timeout >>= 1;
		if (cur_trd->trd_fd_drain_timeout < GT_DEV_TIMEOUT_MIN) {
			cur_trd->trd_fd_drain_timeout = GT_DEV_TIMEOUT_MIN;
		}
	} else if (cur_trd->trd_fd_drain_timeout < GT_DEV_TIMEOUT_MAX) {
		cur_trd->trd_fd_drain_timeout += GT_NSEC_PER_USEC;
	}
}

static int
gt_kapi_exec_wait(struct gt_api_conn *cp, struct gt_api_exec_context *ctx,
		  u64 timeout)
{
	int rc;
	u64 t, to, elapsed;
	struct pollfd pfd;
	struct timespec ts;

	to = timeout;

	while (!ctx->done) {
		if (to == 0) {
			gt_api_conn_close(cp);
			return -ETIMEDOUT;
		}

		pfd.fd = cp->cn_fd;
		pfd.events = cp->cn_event->fd_events;
		pfd.revents = 0;

		ts.tv_sec = to / GT_NSEC_PER_SEC;
		ts.tv_nsec = to % GT_NSEC_PER_SEC;

		t = gt_thread_get_time();
		rc = gt_sys_ppoll(gt_infra_logger(), &pfd, 1, &ts,
				  &gt_current_thread.trd_sigprocmask);
		gt_thread_read_time();
		elapsed = GT_MIN(to, gt_thread_get_time() - t);
		to -= elapsed;

		if (rc <= 0 || pfd.revents == 0) {
			continue;
		}

		gt_api_exec_process(cp, pfd.revents);
	}

	return 0;
}

int
gt_kapi__exec_request(struct gt_api_conn *cp, const char *snake_case, void **rp,
		      gt_pb2_unpack_f rep_unpack, void *rq,
		      gt_pb2_get_packed_size_f get_packed_size,
		      gt_pb2_pack_f req_pack,
		      gt_pb2_free_unpacked_f req_free_unpacked, u64 timeout)
{
	int rc;
	struct gt_api_exec_context ctx;

	rc = gt_api_exec_start(cp, &ctx, snake_case, rep_unpack, rq,
			       get_packed_size, req_pack, req_free_unpacked);
	if (rc) {
		return rc;
	}

	rc = gt_kapi_exec_wait(cp, &ctx, timeout);

	return gt_api_exec_finish(cp, &ctx, rc, rp);
}

// clang-format off
static const char *log_level_names[] = {
	[LOG_EMERG] = "emerg",
	[LOG_ALERT] = "alert",
	[LOG_CRIT] = "crit",
	[LOG_ERR] = "err",
	[LOG_WARNING] = "warning",
	[LOG_NOTICE] = "notice",
	[LOG_INFO] = "info",
	[LOG_DEBUG] = "debug",
};
// clang-format on

static struct gt_logger *
gt_logger_find(const char *name)
{
	struct gt_logger *logger;

	GT_DLIST_FOREACH(logger, &gt_kernel_main->logger_head, log_link) {
		if (!strcmp(logger->log_name, name)) {
			return logger;
		}
	}
	return NULL;
}

static void *
gt_log_level_parse(struct gt_allocator *alloc, const char *s)
{
	int level;

	for (level = 0; level < GT_ARRAY_SIZE(log_level_names); ++level) {
		if (!strcmp(log_level_names[level], s)) {
			return gt_memdup(alloc, &level, sizeof(level));
		}
	}
	return NULL;
}

static int
gt_log_set_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	int level, syslog_level, have_rate, have_interval;
	u32 rate, interval;
	const char *name;
	struct gt_cli_arg *arg;
	struct gt_logger *logger;

	name = NULL;
	level = -1;
	syslog_level = -1;
	have_rate = have_interval = 0;
	rate = interval = 0;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "name")) {
			name = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "level")) {
			level = *(int *)arg->arg_value;
		} else if (!strcmp(arg->arg_name, "syslog-level")) {
			syslog_level = *(int *)arg->arg_value;
		} else if (!strcmp(arg->arg_name, "ratelimit")) {
			rate = *(u32 *)arg->arg_value;
			have_rate = 1;
		} else if (!strcmp(arg->arg_name, "ratelimit-interval")) {
			interval = *(u32 *)arg->arg_value;
			have_interval = 1;
		}
	}

	assert(name != NULL);
	if (level < 0 && syslog_level < 0 && !have_rate && !have_interval) {
		return -EINVAL;
	}

	if (have_interval && interval == 0) {
		return -EINVAL;
	}

	logger = gt_logger_find(name);
	if (logger == NULL) {
		return -ENOENT;
	}
	if (level >= 0) {
		logger->log_level = level;
	}
	if (syslog_level >= 0) {
		logger->syslog_level = syslog_level;
	}
	if (have_rate) {
		logger->log_ratelimit.rlc_rate = rate;
	}
	if (have_interval) {
		logger->log_ratelimit.rlc_interval = interval * GT_NSEC_PER_SEC;
	}

	return 0;
}

static void
gt_log_subsys_init(void)
{
	openlog(NULL, LOG_PID, LOG_DAEMON);

	gt_dlist_init(&gt_kernel_main->logger_head);

	gt_main_cli_register_arg_type("log-level", gt_log_level_parse,
				      gt_free_internal);
	gt_main_cli_register_command("log set", gt_log_set_cli_handler, NULL,
				     "<name string> [level log-level] "
				     "[syslog-level log-level] [ratelimit u32] "
				     "[ratelimit-interval u32]");
}

void
gt_klogger_init(struct gt_logger *logger, const char *name)
{
	gt_logger_init(logger, name);
	// Shared by all the processes, as the rate limit is. A kernel logger is
	// used attached only (see gt_get_logger()), so gt_super is there
	logger->log_time = &gt_super->time;
	GT_DLIST_INSERT_TAIL(&gt_kernel_main->logger_head, logger, log_link);
}

void
gt_klogger_deinit(struct gt_logger *logger)
{
	GT_DLIST_REMOVE(logger, log_link);
}

struct gt_inet_stat {
	struct gt_dlist link;
	char *proto_name;
	char *stat_name;
	uintptr_t off;
};

static int
gt_inet_add_stat(const char *proto, const char *name, uintptr_t off)
{
	struct gt_inet_stat *stat;

	stat = gt_kmalloc(sizeof(*stat), 0);
	if (stat == NULL) {
		return -ENOMEM;
	}
	stat->proto_name = gt_kstrdup(proto);
	stat->stat_name = gt_kstrdup(name);
	if (stat->proto_name == NULL || stat->stat_name == NULL) {
		gt_kfree(stat->proto_name);
		gt_kfree(stat->stat_name);
		gt_kfree(stat);
		return -ENOMEM;
	}
	stat->off = off;

	GT_DLIST_INSERT_HEAD(&gt_kernel_main->inet_stat_head, stat, link);
	return 0;
}

static int
gt_inet_add_tcp_stats(void)
{
	int i, rc, off;
	char name[64];

#define GT_INET_ADD_TCP_STAT(x) \
	rc = gt_inet_add_stat("tcp", #x, \
			      field_off(struct gt_worker, \
					wrk_tcp_stat.tcps_##x)); \
	if (rc) { \
		return rc; \
	}
	GT_X_TCP_STAT(GT_INET_ADD_TCP_STAT)
#undef GT_INET_ADD_TCP_STAT
	for (i = 0; i < GT_TCPS_MAX_STATES; ++i) {
		snprintf(name, sizeof(name), "states.%d", i);
		off = field_off(struct gt_worker, wrk_tcp_stat.tcps_states[i]);
		rc = gt_inet_add_stat("tcp", name, off);
		if (rc) {
			return rc;
		}
	}
	return 0;
}

static int
gt_inet_add_udp_stats(void)
{
	int rc;

#define GT_INET_ADD_UDP_STAT(x) \
	rc = gt_inet_add_stat("udp", #x, \
			      field_off(struct gt_worker, \
					wrk_udp_stat.udps_##x)); \
	if (rc) { \
		return rc; \
	}
	GT_X_UDP_STAT(GT_INET_ADD_UDP_STAT)
#undef GT_INET_ADD_UDP_STAT
	return 0;
}

static int
gt_inet_add_ip_stats(void)
{
	int rc;

#define GT_INET_ADD_IP_STAT(x) \
	rc = gt_inet_add_stat("ip", #x, \
			      field_off(struct gt_worker, \
					wrk_ip_stat.ips_##x)); \
	if (rc) { \
		return rc; \
	}
	GT_X_IP_STAT(GT_INET_ADD_IP_STAT)
#undef GT_INET_ADD_IP_STAT
	return 0;
}

static int
gt_inet_add_arp_stats(void)
{
	int rc;

#define GT_INET_ADD_ARP_STAT(x) \
	rc = gt_inet_add_stat("arp", #x, \
			      field_off(struct gt_worker, \
					wrk_arp_stat.arps_##x)); \
	if (rc) { \
		return rc; \
	}
	GT_X_ARP_STAT(GT_INET_ADD_ARP_STAT)
#undef GT_INET_ADD_ARP_STAT
	return 0;
}

static int
gt_get_stat_api_handler(struct gt_api_conn *cp, Gt__GetStat *rq)
{
	u64 accum, *ptr;
	struct gt_inet_stat *stat, *f;
	struct gt_worker *s;
	Gt__GetStatReply *rp;

	f = NULL;
	GT_DLIST_FOREACH(stat, &gt_kernel_main->inet_stat_head, link) {
		if (!strcmp(stat->proto_name, rq->proto_name) &&
		    !strcmp(stat->stat_name, rq->stat_name)) {
			f = stat;
			break;
		}
	}

	if (f == NULL) {
		return 0;
	}

	rp = gt_api_alloc_reply(cp, rp, get_stat);
	if (rp == NULL) {
		return -ENOMEM;
	}

	accum = 0;
	GT_WORKER_FOREACH(s) {
		ptr = (u64 *)((u_char *)s + f->off);
		accum += *ptr;
		if (rq->zero) {
			*ptr = 0;
		}
	}

	rp->counter = accum;

	return gt_api_send_reply(cp, rp, get_stat);
}

GT_API_SERVER_DEFINE_HANDLER(get_stat, gt_get_stat_api_handler);

static int
gt_inet_init(void)
{
	int rc;

	gt_dlist_init(&gt_kernel_main->inet_stat_head);

	gt_klogger_init(&gt_kernel_main->inet_logger, "inet");

	rc = gt_inet_add_tcp_stats();
	if (rc) {
		return rc;
	}
	rc = gt_inet_add_udp_stats();
	if (rc) {
		return rc;
	}
	rc = gt_inet_add_ip_stats();
	if (rc) {
		return rc;
	}
	rc = gt_inet_add_arp_stats();
	if (rc) {
		return rc;
	}

	gt_main_api_reg_req_handler(get_stat);

	return 0;
}

// Routes on a packet that isn't for any of our addresses. 0: not ours to
// route, 1: taken (sent, queued or dropped).
static u8
gt_ip4_forward(struct gt_interface *ifp, struct gt_packet_metadata *pmd)
{
	int rc, len;
	struct gt_ip4_addr daddr;
	struct ip4_hdr *ih;
	struct route_entry route;
	struct dev_pkt pkt;

	if (!GT_READ_ONCE(gt_kernel_main->ip_forwarding)) {
		return 0;
	}
	// Not a broadcast, nor what a promiscuous device picked up. Only Linux
	// is at the other end of a host interface: what it sends there, to
	// whatever neighbor it resolved, is for us to route.
	if (!ifp->if_is_host &&
	    memcmp(&pmd->pmd_eh->eh_daddr, &ifp->if_hwaddr,
		   sizeof(ifp->if_hwaddr))) {
		return 0;
	}
	ih = pmd->pmd_ih;
	daddr.as_u32 = ih->ih_daddr;
	if (gt_ip4_addr_is_multicast(&daddr) ||
	    gt_ip4_addr_is_broadcast(&daddr)) {
		return 0;
	}
	if (route_ifaddr_get4(daddr.as_u32) != NULL) {
		return 0;
	}
	// Not routable: as with forwarding off
	route.rt_dst.ip4 = daddr;
	rc = route_get(AF_INET, NULL, &route);
	if (rc) {
		return 0;
	}
	// TODO: ICMP time exceeded
	if (ih->ih_ttl <= 1) {
		pmd->pmd_ips->ips_cantforward++;
		return 1;
	}
	// TODO: fragment, or ICMP fragmentation needed
	if (ntoh16(ih->ih_total_len) > route.rt_ifp->if_mtu) {
		pmd->pmd_ips->ips_cantfrag++;
		return 1;
	}
	rc = gt_interface_tx_begin(route.rt_ifp, &pkt, TX_CAN_REDIRECT);
	if (rc) {
		gt_get_interface_stats(route.rt_ifp)->ifs_tx_drop++;
		return 1;
	}
	// Ethernet padding stays behind
	len = sizeof(struct eth_hdr) + ntoh16(ih->ih_total_len);
	memcpy(pkt.pkt_data, pmd->pmd_eh, len);
	pkt.pkt_len = len;
	gt_ip4_decrease_ttl((struct ip4_hdr *)(pkt.pkt_data +
					       sizeof(struct eth_hdr)));
	pmd->pmd_ips->ips_forward++;
	// Fills the Ethernet header in
	arp_resolve(&route, &pkt);
	return 1;
}

enum {
	GT_ETHERNET_INPUT_NEXT_IP4,
	GT_ETHERNET_INPUT_NEXT_ARP,
	GT_ETHERNET_INPUT_NEXT_DROP,
};

static const char *const gt_ethernet_input_nexts[] = {
	[GT_ETHERNET_INPUT_NEXT_IP4] = "ip4-input",
	[GT_ETHERNET_INPUT_NEXT_ARP] = "arp-input",
	[GT_ETHERNET_INPUT_NEXT_DROP] = "drop",
};

int
gt_ethernet_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	if (pmd->pmd_rem < sizeof(struct eth_hdr)) {
		return GT_ETHERNET_INPUT_NEXT_DROP;
	}
	pmd->pmd_eh = (struct eth_hdr *)pmd->pmd_cur;
	GT_INET_PARSER_SHIFT(pmd, sizeof(struct eth_hdr));

	switch (pmd->pmd_eh->eh_type) {
	case ETH_TYPE_IP4_BE:
		return GT_ETHERNET_INPUT_NEXT_IP4;
	case ETH_TYPE_ARP_BE:
		return GT_ETHERNET_INPUT_NEXT_ARP;
	default:
		return GT_ETHERNET_INPUT_NEXT_DROP;
	}
}

enum {
	GT_ARP_INPUT_NEXT_HANDOFF,
	GT_ARP_INPUT_NEXT_DROP,
};

static const char *const gt_arp_input_nexts[] = {
	[GT_ARP_INPUT_NEXT_HANDOFF] = "handoff",
	[GT_ARP_INPUT_NEXT_DROP] = "drop",
};

int
gt_arp_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	int rc;

	rc = gt_arp_input(pmd->pmd_ifp, pmd->pmd_cur, pmd->pmd_rem);
	if (rc == IN_OK) {
		return GT_PACKET_NODE_CONSUME;
	} else if (rc == IN_DROP) {
		return GT_ARP_INPUT_NEXT_DROP;
	} else {
		// Worker 0's: see gt_arp_input()
		pmd->pmd_worker_index = rc;
		return GT_ARP_INPUT_NEXT_HANDOFF;
	}
}

enum {
	GT_IP4_INPUT_NEXT_LOOKUP,
	GT_IP4_INPUT_NEXT_DROP,
};

static const char *const gt_ip4_input_nexts[] = {
	[GT_IP4_INPUT_NEXT_LOOKUP] = "ip4-lookup",
	[GT_IP4_INPUT_NEXT_DROP] = "drop",
};

int
gt_ip4_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	struct gt_worker *cur_wrk;

	cur_wrk = gt_get_current_worker();
	pmd->pmd_ips = &cur_wrk->wrk_ip_stat;
	pmd->pmd_udps = &cur_wrk->wrk_udp_stat;
	pmd->pmd_tcps = &cur_wrk->wrk_tcp_stat;
	pmd->pmd_icmps = &cur_wrk->wrk_icmp_stat;
	// A bad header is counted
	if (gt_ip4_input_hdr(pmd)) {
		return GT_IP4_INPUT_NEXT_DROP;
	}
	return GT_IP4_INPUT_NEXT_LOOKUP;
}

enum {
	GT_IP4_LOOKUP_NEXT_DROP,
};

static const char *const gt_ip4_lookup_nexts[] = {
	[GT_IP4_LOOKUP_NEXT_DROP] = "drop",
};

int
gt_ip4_lookup_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	if (gt_ip4_forward(pmd->pmd_ifp, pmd)) {
		return GT_PACKET_NODE_CONSUME;
	}
	return GT_IP4_LOOKUP_NEXT_DROP;
}

enum {
	GT_ETHERNET_OUTPUT_NEXT_DROP,
};

static const char *const gt_ethernet_output_nexts[] = {
	[GT_ETHERNET_OUTPUT_NEXT_DROP] = "drop",
};

// The frame goes out pmd_out_ifp as it is: in the buffer it came in, if the
// devs share the memory
int
gt_ethernet_output_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	int rc;
	struct gt_interface *ifp;
	struct dev_pkt tx_pkt;

	ifp = pmd->pmd_out_ifp;
	rc = gt_interface_tx_move(ifp, pkt);
	if (rc == 0) {
		return GT_PACKET_NODE_CONSUME;
	}
	// No room: dropped, as a switch would. Left on its rx ring instead, it
	// would hold up everything behind it there, and two such forwarders
	// facing each other could wait on each other forever
	if (rc != -ENOBUFS) {
		rc = gt_interface_tx_begin(ifp, &tx_pkt, TX_CAN_REDIRECT);
	}
	if (rc) {
		gt_get_interface_stats(ifp)->ifs_tx_drop++;
		return GT_ETHERNET_OUTPUT_NEXT_DROP;
	}
	memcpy(tx_pkt.pkt_data, pkt->pkt_data, pkt->pkt_len);
	tx_pkt.pkt_len = pkt->pkt_len;
	gt_interface_tx_commit(ifp, &tx_pkt);
	return GT_PACKET_NODE_CONSUME;
}

int
gt_handoff_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	gt_handoff_input(pmd->pmd_ifp, pmd->pmd_worker_index, pkt->pkt_data,
			 pkt->pkt_len);
	return GT_PACKET_NODE_CONSUME;
}

int
gt_drop_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	return GT_PACKET_NODE_CONSUME;
}

static int
gt_kernel_packet_nodes_init(u8 module_id)
{
	int rc;
	struct gt_worker_func fn;

	// No worker has the module yet, so a node is registered right after
	// its handler. Each after its nexts. fn is copied into the node.
	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_drop_node, &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "drop",
		.fn = &fn);
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_handoff_node,
				     &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "handoff",
		.fn = &fn);
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node,
				     gt_ethernet_output_node, &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "ethernet-output",
		.fn = &fn,
		.nexts = gt_ethernet_output_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_ethernet_output_nexts));
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_ip4_lookup_node,
				     &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "ip4-lookup",
		.fn = &fn,
		.nexts = gt_ip4_lookup_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_ip4_lookup_nexts));
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_ip4_input_node,
				     &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "ip4-input",
		.fn = &fn,
		.nexts = gt_ip4_input_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_ip4_input_nexts));
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_arp_input_node,
				     &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "arp-input",
		.fn = &fn,
		.nexts = gt_arp_input_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_arp_input_nexts));
	if (rc < 0) {
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node,
				     gt_ethernet_input_node, &fn);
	if (rc) {
		return rc;
	}
	rc = GT_PACKET_NODE_REGISTER(
		.name = "ethernet-input",
		.fn = &fn,
		.nexts = gt_ethernet_input_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_ethernet_input_nexts));
	if (rc < 0) {
		return rc;
	}
	// A frame from any device, host rings too
	gt_kernel_main->input_graph = rc;
	return 0;
}

int
gt_kernel_module_init(u8 module_id, void **puser)
{
	int rc;

	gt_kernel_main = gt_kmalloc(sizeof(*gt_kernel_main), 0);
	if (gt_kernel_main == NULL) {
		return -ENOMEM;
	}
	memset(gt_kernel_main, 0, sizeof(*gt_kernel_main));
	*puser = gt_kernel_main;
	gt_kernel_main->main_module_id = module_id;
	gt_log_subsys_init();
	gt_klogger_init(&gt_kernel_main->dev_logger, "dev");
	gt_klogger_init(&gt_kernel_main->infra_logger, "infra");
	gt_dlist_init(&gt_kernel_main->interface_notify_head);

	rc = gt_inet_init();
	if (rc) {
		return rc;
	}

	rc = gt_route_subsys_init();
	if (rc) {
		return rc;
	}

	rc = gt_arp_init();
	assert(rc == 0);

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, gt_kernel_module_timer,
				     &gt_kernel_main->main_timer_fn);
	if (rc) {
		return rc;
	}

	rc = gt_kernel_packet_nodes_init(module_id);
	if (rc) {
		return rc;
	}

	return GT_WORKER_FUNC_REGISTER(module_id, tx, gt_kernel_module_tx,
				       &gt_kernel_main->main_tx_fn);
}

int
gt_kernel_module_postinit(void *mod)
{
	return gt_add_tx_callback(&gt_kernel_main->main_tx_fn);
}

void
gt_kernel_module_deinit(void *user)
{
	assert(user == gt_kernel_main);
	gt_kernel_main = NULL;
}

int
gt_kernel_module_worker_init(struct gt_worker *s, int pid, int tid,
			     struct gt_api_conn *cp)
{
	int rc;

	assert(s->wrk_pid == pid);
	assert(s->wrk_tid == tid);

	rc = gt_timer_wheel_init(&s->wrk_timer_wheel, gt_get_kern_allocator(),
				 gt_get_time());
	if (rc) {
		return rc;
	}
	rc = gt_main_handoff_init(s);
	if (rc) {
		return rc;
	}
	return service_init_arp(s);
}

void
gt_kernel_module_worker_deinit(u32 worker_index)
{
	struct gt_worker *s;

	s = gt_get_worker(worker_index);

	// Its timers went to worker 0 in gt_worker_destroy()
	gt_timer_wheel_deinit(&s->wrk_timer_wheel, gt_get_kern_allocator());

	gt_main_handoff_deinit(s);
	service_deinit_arp(s);
}

void
gt_kernel_module_worker_start(void *m)
{
	int rc;

	rc = gt_worker_handoff_init();
	assert(rc == 0);

	gt_kernel_main = m;
}

void
gt_kernel_module_worker_stop(void)
{
	if (gt_get_worker_index_safe() != ~0U &&
	    gt_get_current_worker()->wrk_pid == getpid()) {
		gt_worker_handoff_deinit();
	}
}

void
gt_kernel_module_tx(void)
{
	gt_kdev_tx_flush();
}
