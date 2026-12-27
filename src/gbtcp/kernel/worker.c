// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/api.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/vector.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/backtrace.h>
#include <gbtcp/common/dev.h>
#include <gbtcp/kernel/handoff.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/pid.h>
#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/subr.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/kernel/api.pb-c.h>
#include <gbtcp/kernel/gbtcp.pb-c.h>

#define GT_PID_FILE_PATH "/var/run/gbtcp.pid"

#define GT_MAIN_HEAP_NAME "gbtcp.shm"

#define gt_debug(...) \
	gt_logger_debug(gt_get_logger(gt_kernel_main, infra_logger), \
			##__VA_ARGS__)
#define gt_info(...) \
	gt_logger_info(gt_get_logger(gt_kernel_main, infra_logger), \
		       ##__VA_ARGS__)
#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_kernel_main, infra_logger), \
			 ##__VA_ARGS__)
#define gt_warning(...) \
	gt_logger_warning(gt_get_logger(gt_kernel_main, infra_logger), \
			  ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_kernel_main, infra_logger), \
		      ##__VA_ARGS__)

#define GT_PROCESS_LOCK gt_spinlock_lock(&gt_current_process.pc_lock)
#define GT_PROCESS_UNLOCK gt_spinlock_unlock(&gt_current_process.pc_lock);

struct gt_process gt_current_process;
__thread struct gt_thread gt_current_thread;
struct gt_super *gt_super;

struct gt_main_thread gt_main_thread = {
	.pid_file_fd = -1,
};

static void
gt_sighandler(int signum)
{
	gt_print_backtrace(&gt_current_process.pc_bfd_head, STDERR_FILENO);

	// Reset handler to default
	gt_sys_signal(gt_infra_logger(), signum, NULL, SIG_DFL);

	raise(signum); // Exit

	_exit(128 + signum);
}

static int
gt_get_heap_path(char *path, const char *work_dir)
{
	int rc;

	rc = snprintf(path, PATH_MAX, "%s/%s", work_dir, GT_MAIN_HEAP_NAME);
	if (rc < 0 || rc >= PATH_MAX) {
		return -ENAMETOOLONG;
	}
	return 0;
}

static int
gt_super_create(const char *path, unsigned long size, unsigned long page_size)
{
	int rc;
	struct gt_heap *heap;
	struct gt_thread *cur_trd;

	assert(gt_super == NULL);
	cur_trd = &gt_current_thread;

	rc = gt_heap_create(gt_infra_logger(), &heap, path, size, page_size,
			    sizeof(*gt_super), GT_NR_WORKERS_MAX);
	if (rc) {
		gt_err("failed to create heap '%s' of size %lu, page size %lu (%s)",
		       path, size, page_size, strerror(-rc));
		return rc;
	}
	gt_super = container_of(heap, struct gt_super, heap);

	gt_super->time = gt_thread_get_time();
	gt_super->hz = cur_trd->trd_hz;
	gt_dlist_init(&gt_super->module_head);

	return 0;
}

static int
gt_super_attach(void)
{
	int rc;
	char path[PATH_MAX];
	struct gt_heap *heap;

	if (gt_super != NULL) {
		return 0;
	}

	// Workers don't know the work-dir gbtcpd was given
	rc = gt_get_heap_path(path, GT_WORK_DIR_DEFAULT);
	if (rc) {
		return rc;
	}
	rc = gt_heap_attach(gt_infra_logger(), &heap, path);
	if (rc == 0) {
		gt_super = container_of(heap, struct gt_super, heap);
	}
	return rc;
}

static void
gt_super_detach(void)
{
	struct gt_heap *heap;

	if (gt_super != NULL) {
		heap = &gt_super->heap;
		gt_super = NULL;
		// gt_kernel_main lives in the heap
		gt_kernel_main = NULL;
		gt_heap_detach(gt_infra_logger(), heap);
	}
}

static void
gt_free_worker(struct gt_worker *wrk)
{
	gt_heap_reclaim_arena(&gt_super->heap, wrk->wrk_index);

	GT_WRITE_ONCE(wrk->wrk_epoch, 0);

	gt_main_thread.workers[wrk->wrk_index].mwrk_conn = NULL;
	wrk->wrk_start_time = 0;
	wrk->wrk_pid = 0;
	wrk->wrk_tid = 0;
	wrk->wrk_inited = 0;
}

static int
gt_alloc_worker(u32 pid, u32 tid, struct gt_api_conn *cp,
		struct gt_worker **pwrk)
{
	int rc;
	struct gt_worker *w, *wrk;

	wrk = NULL;
	GT_WORKER_FOREACH(w) {
		if (!w->wrk_inited) {
			wrk = w;
			break;
		}
	}
	if (wrk == NULL) {
		return -ENOSPC;
	}

	wrk->wrk_pid = pid;
	wrk->wrk_tid = tid;
	wrk->wrk_index = wrk - gt_super->workers;

	GT_WRITE_ONCE(wrk->wrk_epoch, 1);

	gt_main_thread.workers[wrk->wrk_index].mwrk_conn = cp;
	wrk->wrk_start_time = gt_get_time();

	rc = gt_main_modules_worker_init(wrk, pid, tid, cp);
	if (rc) {
		gt_free_worker(wrk);
		return rc;
	}

	gt_arm_ifqueue_sched();

	*pwrk = wrk;
	return 0;
}

static int
gt_worker_module_load_api_handler(struct gt_api_conn *cp,
				  Gt__WorkerModuleLoad *rq)
{
	Gt__WorkerModuleLoadReply *rp;

	rp = gt_api_alloc_reply(cp, rp, worker_module_load);
	if (rp == NULL) {
		return -ENOMEM;
	}

	gt_worker_module_load(rq->name);

	return gt_api_send_reply(cp, rp, worker_module_load);
}

GT_API_SERVER_DEFINE_HANDLER(worker_module_load,
			     gt_worker_module_load_api_handler)

static int
gt_worker_queue_owner_api_handler(struct gt_api_conn *cp,
				  Gt__WorkerQueueOwner *rq)
{
	int rc;
	struct gt_interface *ifp;
	struct gt_ifqueue *q;
	Gt__WorkerQueueOwnerReply *rp;

	ifp = gt_interface_get_by_index(rq->ifindex, rq->host);
	if (ifp == NULL) {
		return -ESRCH;
	}
	if (rq->queue_index >= ifp->if_nr_queues) {
		return -ESRCH;
	}
	q = ifp->if_queues + rq->queue_index;

	if (rq->own) {
		rc = gt_worker_attach_queue(q);
		if (rc < 0) {
			return rc;
		}
	} else {
		gt_worker_detach_queue(q);
	}

	rp = gt_api_alloc_reply(cp, rp, worker_queue_owner);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, worker_queue_owner);
}

GT_API_SERVER_DEFINE_HANDLER(worker_queue_owner,
			     gt_worker_queue_owner_api_handler)

static void
gt_worker_detach(void)
{
	u32 pid;
	struct gt_api_conn *cp;
	struct gt_thread *cur_trd;
	struct gt_worker *cur_wrk;

	cur_trd = &gt_current_thread;
	cp = cur_trd->trd_conn;
	cur_trd->trd_conn = NULL;

	if (cp != NULL) {
		gt_api_conn_close(cp);
		gt_api_conn_free(cp);
	}

	// A fork child must not unload its parent's modules.
	pid = getpid();
	cur_wrk = gt_get_current_worker();
	if (cur_wrk != NULL && cur_wrk->wrk_pid == pid) {
		gt_worker_modules_unload();
		// The last thread frees the process bfds while it has an arena
		if (gt_current_process.pc_nr_threads == 1) {
			gt_bfd_deinit(gt_get_kern_allocator(),
				      &gt_current_process.pc_bfd_head);
		}
	}

	cur_trd->trd_worker = NULL;
	gt_kern_allocator_deinit(&cur_trd->trd_kern_allocator);

	gt_fd_context_init(&cur_trd->trd_fd_context);
}

static void
gt_thread_set_worker(struct gt_worker *wrk)
{
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	cur_trd->trd_worker = wrk;
	gt_arena_init(&cur_trd->trd_arena, &gt_super->heap, wrk->wrk_index);
	gt_kern_allocator_init(&cur_trd->trd_kern_allocator,
			       &cur_trd->trd_arena);
}

static int
gt_main_worker_attach(void)
{
	int rc;
	struct gt_worker *wrk;

	rc = gt_alloc_worker(getpid(), gt_gettid(), NULL, &wrk);
	if (rc) {
		return rc;
	}
	GT_ASSERT(wrk->wrk_index == 0);
	wrk->wrk_inited = 1;
	gt_thread_set_worker(wrk);
	return 0;
}

// The conn gbtcpd sends the worker its requests on: `fd` is our end of it,
// -1 to connect to gbtcpd. Takes `fd`
static int
gt_worker_open_conn(int fd)
{
	int rc;
	struct gt_buddy_allocator *bud_allocator;
	struct gt_api_conn *cp;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;

	bud_allocator = &cur_trd->trd_conn_allocator;
	gt_buddy_allocator_init(bud_allocator, cur_trd->trd_conn_buf,
				sizeof(cur_trd->trd_conn_buf));

	cp = gt_api_conn_alloc(&bud_allocator->ba_base,
			       &cur_trd->trd_fd_context);
	if (cp == NULL) {
		if (fd >= 0) {
			gt_sys_close(gt_infra_logger(), fd);
		}
		return -ENOMEM;
	}
	cur_trd->trd_conn = cp;
	if (fd < 0) {
		rc = gt_api_client_connect(cp, GT_API_SOCK_PATH);
		if (rc) {
			gt_warning("Failed to connect to gbtcpd");
			return rc;
		}
	} else {
		rc = gt_api_client_open(cp, fd);
		if (rc) {
			return rc;
		}
	}

	rc = gt_api_reg_req_handler(cp, worker_module_load);
	if (rc) {
		return rc;
	}
	return gt_api_reg_req_handler(cp, worker_queue_owner);
}

// The worker's modules are loaded: from now on it serves gbtcpd
static void
gt_worker_attach_done(void)
{
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;

	// The kernel module's worker_start has just set gt_kernel_main
	gt_api_conn_set_logger(cur_trd->trd_conn, gt_infra_logger());

	// TODO: asynchronious worker communication
	gt_deferred_call(&cur_trd->trd_fd_context);
}

// A thread of an application: gbtcpd allocates its worker on worker_add
static int
gt_worker_attach(void)
{
	int i, rc;
	struct gt_api_conn *cp;
	struct gt_worker *wrk;
	Gt__WorkerAdd *rq;
	Gt__WorkerAddReply *rp;

	rc = gt_worker_open_conn(-1);
	if (rc) {
		goto err;
	}
	cp = gt_current_thread.trd_conn;

	rq = gt_api_alloc_request(cp, rq, worker_add);
	if (rq == NULL) {
		rc = -ENOMEM;
		goto err;
	}

	rq->pid = getpid();
	rq->tid = gt_gettid();

	rc = gt_kapi_exec_request(cp, rp, rq, worker_add, GT_API_EXEC_TIMEOUT);
	if (rc) {
		goto err;
	}

	if (rp->worker_index >= GT_ARRAY_SIZE(gt_super->workers)) {
		gt_api_free_reply(cp, rp, worker_add);
		rc = -EINVAL;
		goto err;
	}
	wrk = gt_get_worker(rp->worker_index);
	gt_thread_set_worker(wrk);

	for (i = 0; i < rp->n_modules; ++i) {
		rc = gt_worker_module_load(rp->modules[i]);
		if (rc) {
			break;
		}
	}

	gt_api_free_reply(cp, rp, worker_add);
	if (rc) {
		goto err;
	}

	gt_worker_attach_done();
	return 0;

err:
	gt_worker_detach();
	return rc;
}

// A thread of gbtcpd: its worker is allocated already. gbtcpd waits for
// this, so nothing here may need gbtcpd
static int
gt_worker_thread_attach(struct gt_worker_thread *wt)
{
	int rc;
	struct gt_main_module *mod;
	struct gt_worker *wrk;

	rc = gt_worker_open_conn(wt->wt_fd);
	wt->wt_fd = -1;
	if (rc) {
		goto err;
	}

	wrk = gt_get_worker(wt->wt_worker_index);
	// gbtcpd allocated it before the thread had one
	wrk->wrk_tid = gt_gettid();
	gt_thread_set_worker(wrk);

	GT_DLIST_FOREACH(mod, &gt_super->module_head, mod_list) {
		rc = gt_worker_module_load(mod->mod_name);
		if (rc) {
			goto err;
		}
	}

	gt_worker_attach_done();
	return 0;

err:
	gt_worker_detach();
	return rc;
}

// On the kernel allocator: opened once the process's first thread is attached
static void
gt_process_bfd_open(void)
{
	char pathbuf[PATH_MAX];
	char *path;
	Dl_info info;

	if (dladdr(gt_thread_init, &info) != 0) {
		gt_kbfd_open(NULL, info.dli_fname, GT_BFD_SHARED_LIBRARY);
	}
	path = gt_get_executable_path(pathbuf, sizeof(pathbuf));
	if (path != NULL) {
		gt_kbfd_open(NULL, path, GT_BFD_EXECUTABLE);
	}
}

static void
gt_thread_deinit_locked(void)
{
	struct gt_thread *cur_trd;
	struct gt_process *cur_proc;

	cur_proc = &gt_current_process;
	cur_trd = &gt_current_thread;

	gt_worker_detach();

	if (cur_trd->trd_sigprocmask_set) {
		cur_trd->trd_sigprocmask_set = 0;
		gt_sys_sigprocmask(gt_infra_logger(), SIG_SETMASK,
				   &cur_trd->trd_sigprocmask, NULL);
	}

	if (cur_trd->trd_inited) {
		cur_trd->trd_inited = 0;
		cur_proc->pc_nr_threads--;
	}

	if (cur_proc->pc_nr_threads == 0 && cur_proc->pc_inited) {
		gt_super_detach();
		// Anything left is in another arena, e.g. a fork child's view
		// of its parent's bfds: drop it, don't free it
		gt_dlist_init(&cur_proc->pc_bfd_head);
		cur_proc->pc_inited = 0;
	}
}

// `wt`: a worker thread of gbtcpd, NULL for any other thread
static int
gt__thread_init(u8 is_main, struct gt_worker_thread *wt)
{
	int rc;
	u64 hz;
	sigset_t sigprocmask_block;
	struct gt_process *cur_proc;
	struct gt_thread *cur_trd;

	cur_proc = &gt_current_process;
	cur_trd = &gt_current_thread;

	GT_PROCESS_LOCK;
	if (cur_trd->trd_inited) {
		GT_PROCESS_UNLOCK;
		return 0;
	}

	if (!cur_proc->pc_inited) {
		cur_proc->pc_inited = 1;
		srand48(rdtsc() ^ getpid());

		gt_bfd_init(&cur_proc->pc_bfd_head);

		gt_sys_signal(gt_infra_logger(), SIGABRT, NULL, gt_sighandler);
		gt_sys_signal(gt_infra_logger(), SIGSEGV, NULL, gt_sighandler);
		if (!is_main) {
			rc = gt_super_attach();
			if (rc) {
				goto err;
			}
		}
	}

	if (is_main) {
		hz = gt_get_hz();
	} else {
		hz = gt_super->hz;
	}

	sigfillset(&sigprocmask_block);
	sigdelset(&sigprocmask_block, SIGSEGV);
	sigdelset(&sigprocmask_block, SIGABRT);

	cur_trd->trd_hz = hz;

	rc = gt_sys_sigprocmask(gt_infra_logger(), SIG_BLOCK,
				&sigprocmask_block, &cur_trd->trd_sigprocmask);
	if (rc) {
		goto err;
	}
	cur_trd->trd_sigprocmask_set = 1;

	cur_trd->trd_worker = NULL;
	cur_trd->trd_conn = NULL;
	cur_trd->trd_handoff_next = 0;
	cur_trd->trd_fd_drain_time = 0;
	cur_trd->trd_fd_drain_timeout = GT_DEV_TIMEOUT_MIN;
	gt_fd_context_init(&cur_trd->trd_fd_context);
	gt_dlist_init(&cur_trd->trd_dev_head);
	cur_trd->trd_nr_modules = 0;
	memset(cur_trd->trd_modules_buf, 0, sizeof(cur_trd->trd_modules_buf));
	gt_dlist_init(&cur_trd->trd_module_head);
	cur_trd->trd_rcu_max = -1;
	gt_dlist_init(&cur_trd->trd_rcu_active_head);
	gt_dlist_init(&cur_trd->trd_rcu_shadow_head);
	memset(cur_trd->trd_rcu, 0, sizeof(cur_trd->trd_rcu));
	cur_trd->trd_inited = 1;
	cur_proc->pc_nr_threads++;

	if (!is_main) {
		if (wt == NULL) {
			rc = gt_worker_attach();
		} else {
			rc = gt_worker_thread_attach(wt);
		}
		if (rc) {
			goto err;
		}
		if (cur_proc->pc_nr_threads == 1) {
			gt_process_bfd_open();
		}
	}

	GT_PROCESS_UNLOCK;
	return 0;

err:
	gt_thread_deinit_locked();
	GT_PROCESS_UNLOCK;
	return rc;
}

int
gt_thread_init(u8 is_main)
{
	return gt__thread_init(is_main, NULL);
}

void
gt_thread_deinit(void)
{
	GT_PROCESS_LOCK;
	gt_thread_deinit_locked();
	GT_PROCESS_UNLOCK;
}

u64
gt_get_time(void)
{
	return GT_READ_ONCE(gt_super->time);
}

void
gt_thread_read_time(void)
{
	u64 ticks, hz;
	double dt;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	hz = cur_trd->trd_hz;
	assert(hz != 0);

	ticks = rdtsc();
	if (cur_trd->trd_tsc_tick == 0) {
		cur_trd->trd_tsc_tick = ticks;
	}

	// After a suspend, the TSC can be lower than it was before
	if (ticks > cur_trd->trd_tsc_tick) {
		dt = ticks - cur_trd->trd_tsc_tick;
		cur_trd->trd_tsc_nsec += dt * GT_NSEC_PER_SEC / hz;
	}

	cur_trd->trd_tsc_tick = ticks;
}

static int
gt_module_load_api_handler(struct gt_api_conn *cp, Gt__ModuleLoad *rq)
{
	int rc;
	Gt__ModuleLoadReply *rp;

	rc = gt_module_load(rq->name);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, module_load);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, module_load);
}

GT_API_SERVER_DEFINE_HANDLER(module_load, gt_module_load_api_handler)

static int
gt_module_load_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	const char *name;
	struct gt_cli_arg *arg;

	name = NULL;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "name")) {
			name = arg->arg_value;
		}
	}

	assert(name != NULL);

	return gt_module_load(name);
}

GT_CLI_SERVER_DEFINE_HANDLERS(&gt_main_thread.cli)

GT_CLI_CLIENT_DEFINE_READLINE(main, &gt_main_thread.cli_client)

// struct gt_eth_addr is the kernel's, so the type is registered here
static void *
gt_cli_parse_eth_address(struct gt_allocator *alloc, const char *s)
{
	int rc;
	struct gt_eth_addr addr;

	rc = eth_addr_aton(&addr, s);
	if (rc == 0) {
		return gt_memdup(alloc, &addr, sizeof(addr));
	} else {
		return NULL;
	}
}

static int
gt_worker_show_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	u32 i;
	char *s;
	struct gt_worker *w;
	struct gt_interface *ifp;
	struct gt_ifqueue *q;

	s = NULL;
	GT_WORKER_FOREACH(w) {
		if (!w->wrk_inited) {
			continue;
		}
		gt_cli_str_printf(ctx, &s, "Worker %d\n", w->wrk_index);
		gt_cli_str_printf(ctx, &s, "  pid: %d\n", w->wrk_pid);
		gt_cli_str_printf(ctx, &s, "  tid: %d\n", w->wrk_tid);
		GT_INTERFACE_FOREACH(ifp) {
			for (i = 0; i < ifp->if_nr_queues; ++i) {
				q = ifp->if_queues + i;
				if (q->ifq_owner == w->wrk_index) {
					gt_cli_str_printf(ctx, &s,
							  "  queue: %s %d\n",
							  ifp->if_name,
							  q->ifq_index);
				}
			}
		}
	}
	gt_cli_output(ctx, s);
	return 0;
}

static int
service_conn_close(struct gt_api_conn *cp)
{
	struct gt_worker *s;

	s = gt_api_conn_get_udata(cp);
	if (s != NULL) {
		gt_worker_destroy(s);
	}
	return 0;
}

static Gt__WorkerAddReply *
gt_worker_add_create_reply(struct gt_api_conn *cp, struct gt_worker *wrk)
{
	int n;
	struct gt_main_module *mod;
	Gt__WorkerAddReply *rp;

	rp = gt_api_alloc_reply(cp, rp, worker_add);
	if (rp == NULL) {
		return NULL;
	}
	rp->worker_index = wrk->wrk_index;

	n = 0;
	GT_DLIST_FOREACH(mod, &gt_super->module_head, mod_list) {
		n++;
	}
	if (n) {
		rp->modules = gt_pbc_alloc(cp, n * sizeof(*rp->modules));
		if (rp->modules == NULL) {
			goto err;
		}
		GT_DLIST_FOREACH(mod, &gt_super->module_head, mod_list) {
			rp->modules[rp->n_modules] =
				gt_pbc_strdup(cp, mod->mod_name);
			if (rp->modules[rp->n_modules] == NULL) {
				goto err;
			}
			rp->n_modules++;
		}
	}

	return rp;

err:
	gt_api_free_reply(cp, rp, worker_add);
	return NULL;
}

static int
gt_worker_add_api_handler(struct gt_api_conn *cp, Gt__WorkerAdd *rq)
{
	int rc;
	struct gt_worker *wrk;
	Gt__WorkerAddReply *rp;

	rc = gt_alloc_worker(rq->pid, rq->tid, cp, &wrk);
	if (rc) {
		return rc;
	}

	rp = gt_worker_add_create_reply(cp, wrk);
	if (rp == NULL) {
		gt_worker_destroy(wrk);
		return -ENOMEM;
	}

	gt_api_conn_set_udata(cp, wrk);
	gt_api_conn_set_close_handler(cp, service_conn_close);
	rc = gt_api_send_reply(cp, rp, worker_add);
	if (rc == 0) {
		wrk->wrk_inited = 1;
	}

	return rc;
}

GT_API_SERVER_DEFINE_HANDLER(worker_add, gt_worker_add_api_handler)

static void *
gt_worker_thread_start(void *udata)
{
	int rc;
	struct gt_worker_thread *wt;

	wt = udata;

	rc = gt__thread_init(0, wt);
	// Failed before the attach took it
	if (wt->wt_fd >= 0) {
		gt_sys_close(NULL, wt->wt_fd);
		wt->wt_fd = -1;
	}
	wt->wt_rc = rc;
	sem_post(&wt->wt_attached);
	if (rc) {
		return NULL;
	}

	while (!GT_READ_ONCE(wt->wt_done)) {
		gt_thread_read_time();
		gt_kwait(1, GT_TIMER_EXPIRE_MIN);
	}

	gt_thread_deinit();
	return NULL;
}

// Returns once the thread is attached. Its worker has no worker_add: it is
// allocated here, with a conn on a socketpair. `cpu` NULL: the thread runs
// where gbtcpd does
static int
gt_worker_thread_create(const u32 *cpu, u32 *pworker_index)
{
	int rc, fds[2];
	cpu_set_t cpumask;
	pthread_attr_t attr;
	struct gt_api_conn *cp;
	struct gt_main_thread *trd;
	struct gt_worker *wrk;
	struct gt_worker_thread *wt;

	trd = &gt_main_thread;
	if (trd->nr_worker_threads == GT_ARRAY_SIZE(trd->worker_threads)) {
		return -ENOSPC;
	}
	if (cpu != NULL && *cpu >= CPU_SETSIZE) {
		return -EINVAL;
	}
	wt = trd->worker_threads + trd->nr_worker_threads;

	rc = gt_sys_socketpair(gt_infra_logger(), AF_UNIX,
			       SOCK_STREAM | SOCK_CLOEXEC, 0, fds);
	if (rc) {
		return rc;
	}
	rc = gt_api_server_adopt(&trd->conn, fds[0], &cp);
	if (rc) {
		gt_sys_close(gt_infra_logger(), fds[1]);
		return rc;
	}
	// The thread fills in its tid
	rc = gt_alloc_worker(getpid(), 0, cp, &wrk);
	if (rc) {
		gt_sys_close(gt_infra_logger(), fds[1]);
		gt_api_conn_close(cp);
		gt_api_conn_free(cp);
		return rc;
	}

	wt->wt_done = 0;
	wt->wt_fd = fds[1];
	wt->wt_worker_index = wrk->wrk_index;
	sem_init(&wt->wt_attached, 0, 0);

	pthread_attr_init(&attr);
	if (cpu != NULL) {
		CPU_ZERO(&cpumask);
		CPU_SET(*cpu, &cpumask);
		pthread_attr_setaffinity_np(&attr, sizeof(cpumask), &cpumask);
	}
	rc = -pthread_create(&wt->wt_thread, &attr, gt_worker_thread_start, wt);
	pthread_attr_destroy(&attr);
	if (rc) {
		gt_err("pthread_create(cpu=%d) failed (%s)",
		       cpu == NULL ? -1 : (int)*cpu, strerror(-rc));
		gt_sys_close(gt_infra_logger(), wt->wt_fd);
		goto err;
	}

	while (sem_wait(&wt->wt_attached) && errno == EINTR) {
	}
	rc = wt->wt_rc;
	if (rc) {
		gt_err("worker %u thread failed to attach (%s)", wrk->wrk_index,
		       strerror(-rc));
		pthread_join(wt->wt_thread, NULL);
		goto err;
	}

	wrk->wrk_inited = 1;
	gt_api_conn_set_udata(cp, wrk);
	gt_api_conn_set_close_handler(cp, service_conn_close);
	trd->nr_worker_threads++;

	gt_notice("worker %u thread started, cpu %d", wrk->wrk_index,
		  cpu == NULL ? -1 : (int)*cpu);
	*pworker_index = wrk->wrk_index;
	return 0;

err:
	sem_destroy(&wt->wt_attached);
	gt_worker_destroy(wrk);
	gt_api_conn_free(cp);
	return rc;
}

static void
gt_worker_threads_stop(void)
{
	int i;
	struct gt_main_thread *trd;
	struct gt_worker_thread *wt;

	trd = &gt_main_thread;
	for (i = 0; i < trd->nr_worker_threads; ++i) {
		GT_WRITE_ONCE(trd->worker_threads[i].wt_done, 1);
	}
	for (i = 0; i < trd->nr_worker_threads; ++i) {
		wt = trd->worker_threads + i;
		pthread_join(wt->wt_thread, NULL);
		sem_destroy(&wt->wt_attached);
	}
	trd->nr_worker_threads = 0;
}

static int
gt_worker_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	int rc;
	u32 worker_index;
	const u32 *cpu;
	char *s;
	struct gt_cli_arg *arg;

	cpu = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "cpu")) {
			cpu = arg->arg_value;
		}
	}

	rc = gt_worker_thread_create(cpu, &worker_index);
	if (rc) {
		return rc;
	}

	s = NULL;
	gt_cli_str_printf(ctx, &s, "Worker %u\n", worker_index);
	gt_cli_output(ctx, s);
	return 0;
}

static int
gt_worker_thread_add_api_handler(struct gt_api_conn *cp,
				 Gt__WorkerThreadAdd *rq)
{
	int rc;
	u32 worker_index;
	Gt__WorkerThreadAddReply *rp;

	rc = gt_worker_thread_create(rq->pin ? &rq->cpu : NULL,
				     &worker_index);
	if (rc) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, worker_thread_add);
	if (rp == NULL) {
		return -ENOMEM;
	}
	rp->worker_index = worker_index;

	return gt_api_send_reply(cp, rp, worker_thread_add);
}

GT_API_SERVER_DEFINE_HANDLER(worker_thread_add,
			     gt_worker_thread_add_api_handler)

// Only the heap gt_main_thread_init() created
static void
gt_main_heap_unlink(void)
{
	char path[PATH_MAX];

	if (gt_super != NULL &&
	    gt_get_heap_path(path, gt_main_thread.work_dir) == 0) {
		gt_sys_unlink(gt_infra_logger(), path);
	}
}

static int
gt_api_echo_api_handler(struct gt_api_conn *cp, Gt__ApiEcho *rq)
{
	Gt__ApiEchoReply *rp;

	rp = gt_api_alloc_reply(cp, rp, api_echo);
	if (rp == NULL) {
		return -ENOMEM;
	}

	rp->data = gt_pbc_strdup(cp, rq->data);
	if (rp->data == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, api_echo);
}

GT_API_SERVER_DEFINE_HANDLER(api_echo, gt_api_echo_api_handler)

struct gt_api_echo_data {
	u32 i, n;
	char *string;
};

static int
gt_api_echo_details_send(struct gt_api_conn *cp)
{
	int rc;
	struct gt_api_echo_data *e;
	Gt__ApiEchoDetails *rp;

	e = gt_api_conn_get_udata(cp);

	for (; e->i < e->n; ++e->i) {
		rp = gt_api_alloc_details(cp, rp, api_echo);
		if (rp == NULL) {
			return -ENOMEM;
		}

		rp->data = gt_pbc_strdup(cp, e->string);
		if (rp->data == NULL) {
			return -ENOMEM;
		}

		rc = gt_api_send_details(cp, rp, api_echo);
		if (rc) {
			return rc;
		}
	}

	return 0;
}

static int
gt_api_echo_details_done(struct gt_api_conn *cp)
{
	struct gt_api_echo_data *e;

	e = gt_api_conn_get_udata(cp);
	if (e != NULL) {
		gt_pbc_free(cp, e->string);
		gt_api_free(cp, e);
	}

	return 0;
}

static int
gt_api_echo_dump_api_handler(struct gt_api_conn *cp, Gt__ApiEchoDump *rq)
{
	struct gt_api_echo_data *e;

	e = gt_memalign(cp->cn_pbc_allocator.our_allocator, sizeof(*e),
			GT_L1_CACHE_BYTES, 0);
	if (e == NULL) {
		return -ENOMEM;
	}
	e->string = gt_pbc_strdup(cp, rq->data);
	if (e->string == NULL) {
		gt_api_free(cp, e);
		return -ENOMEM;
	}

	e->i = 0;
	e->n = rq->n_details;

	gt_api_conn_set_udata(cp, e);

	return gt_api_echo_details_send(cp);
}

GT_API_SERVER_DEFINE_HANDLER(api_echo_dump, gt_api_echo_dump_api_handler)

int
gt_main_thread_init(const char *work_dir, unsigned long heap_size,
		    unsigned long heap_page_size, u8 interactive)
{
	int rc, pid;
	char heap_path[PATH_MAX];
	struct gt_main_thread *trd;

	trd = &gt_main_thread;
	pid = getpid();
	rc = gt_pid_file_acquire(GT_PID_FILE_PATH, pid);
	if (rc < 0) {
		goto err;
	}
	trd->pid_file_fd = rc;

	rc = gt_thread_init(1);
	if (rc) {
		goto err;
	}

	rc = gt_get_heap_path(heap_path, work_dir);
	if (rc) {
		goto err;
	}
	gt_strzcpy(trd->work_dir, work_dir, sizeof(trd->work_dir));

	rc = gt_super_create(heap_path, heap_size, heap_page_size);
	if (rc) {
		goto err;
	}

	rc = gt_main_worker_attach();
	if (rc) {
		goto err;
	}
	gt_process_bfd_open();

	gt_api_server_init(&trd->conn, gt_get_kern_allocator(),
			   &gt_current_thread.trd_fd_context);
	gt_main_api_reg_req_handler(api_echo);
	gt_main_api_reg_dump_handler(api_echo_dump, gt_api_echo_details_send,
				     gt_api_echo_details_done);
	gt_cli_init(&trd->cli, gt_get_kern_allocator());
	gt_main_cli_register_arg_type("eth-address", gt_cli_parse_eth_address,
				      gt_free_internal);
	gt_main_api_reg_req_handler(cli_completion);
	gt_main_api_reg_req_handler(cli_command_dump);

	gt_set_module_directory();

	rc = gt_module_load("kernel");
	if (rc) {
		goto err;
	}
	gt_api_conn_set_logger(&trd->conn, gt_infra_logger());

	rc = gt_api_server_start(&trd->conn);
	if (rc) {
		goto err;
	}

	if (interactive) {
		trd->cli_inited = 1;
		gt_cli_client_init(&trd->cli_client, gt_get_kern_allocator(),
				   &gt_current_thread.trd_fd_context,
				   gt_infra_logger());
		gt_cli_client_readline_init(&trd->cli_client, main);
	}

	gt_main_cli_register_command("worker show", gt_worker_show_cli_handler,
				     NULL, "[verbose]");

	gt_main_cli_register_command("worker add", gt_worker_add_cli_handler,
				     NULL, "[cpu u32]");

	gt_main_cli_register_command("module load", gt_module_load_cli_handler,
				     NULL, "<name string>");

	gt_main_api_reg_req_handler(worker_add);
	gt_main_api_reg_req_handler(worker_thread_add);
	gt_main_api_reg_req_handler(module_load);

	gt_notice("main thread initialized, work-dir '%s'", trd->work_dir);
	return 0;

err:
	gt_err("main thread initialization failed: %s", strerror(-rc));
	gt_main_thread_deinit();
	return rc;
}

void
gt_main_thread_deinit(void)
{
	struct gt_main_thread *trd;

	trd = &gt_main_thread;

	// They use the heap and the API server
	gt_worker_threads_stop();

	if (trd->cli_inited) {
		trd->cli_inited = 0;
		gt_cli_client_deinit(&trd->cli_client);
	}

	// The API server is up once the main thread has its worker
	if (gt_get_current_worker() != NULL) {
		gt_api_server_deinit(&trd->conn);
		gt_main_modules_unload();
	}

	// Before gt_thread_deinit() detaches the heap
	gt_main_heap_unlink();

	gt_thread_deinit();

	if (trd->pid_file_fd >= 0) {
		gt_sys_unlink(gt_infra_logger(), GT_PID_FILE_PATH);
		gt_sys_close(gt_infra_logger(), trd->pid_file_fd);
		trd->pid_file_fd = -1;
	}
}

void
gt_main_thread_poll(void)
{
	gt_thread_read_time();
	GT_WRITE_ONCE(gt_super->time, gt_thread_get_time());
	gt_kwait(1, GT_TIMER_EXPIRE_MIN);
}

void
gt_worker_destroy(struct gt_worker *wrk)
{
	struct gt_api_conn *cp;

	GT_ASSERT(gt_get_worker_index() == 0);

	if (wrk->wrk_pid == 0) {
		return;
	}

	cp = gt_main_thread.workers[wrk->wrk_index].mwrk_conn;
	if (cp != NULL) {
		gt_main_thread.workers[wrk->wrk_index].mwrk_conn = NULL;
		gt_api_conn_set_udata(cp, NULL);
		gt_api_conn_close(cp);
	}

	wrk->wrk_inited = 0;
	gt_worker_detach_ifqueues(wrk->wrk_index);
	// The modules tear down the dead worker's objects from here, on this
	// thread's wheel: its timers have to be there first
	if (wrk->wrk_index != 0) {
		gt_timer_wheel_migrate(&gt_get_worker(0)->wrk_timer_wheel,
				       &wrk->wrk_timer_wheel);
	}
	gt_main_modules_worker_deinit(wrk);
	gt_free_worker(wrk);
}

int
gt_worker_attach_queue(struct gt_ifqueue *q)
{
	int rc, len, queue_index;
	char ifname[IFNAMSIZ];
	struct dev *dev;
	struct gt_interface *ifp;

	ifp = q->ifq_interface;
	dev = &q->ifq_dev;
	if (!dev_is_inited(dev)) {
		if (ifp->if_is_host) {
			// `eth0^` opens the host rings of `eth0`
			len = strlen(ifp->if_name) - 1;
			memcpy(ifname, ifp->if_name, len);
			ifname[len] = '\0';
			queue_index = DEV_QUEUE_HOST;
		} else {
			gt_strzcpy(ifname, ifp->if_name, sizeof(ifname));
			queue_index = q->ifq_index;
		}
		rc = gt_kdev_init(dev, ifp->if_dev_io, ifname, queue_index,
				  service_rssq_rx);
		if (rc < 0) {
			return rc;
		}
		dev->dev_ifp = ifp;
	}
	return 0;
}

void
gt_worker_detach_queue(struct gt_ifqueue *q)
{
	gt_dev_deinit(&q->ifq_dev, false);
}

u32
gt_worker_get_nr_ifqueues(struct gt_interface *ifp, u32 worker_index)
{
	u32 i, nr_ifqueues;
	struct gt_ifqueue *q;

	nr_ifqueues = 0;
	for (i = 0; i < ifp->if_nr_queues; ++i) {
		q = ifp->if_queues + i;
		if (GT_READ_ONCE(q->ifq_target) == worker_index) {
			nr_ifqueues++;
		}
	}

	return nr_ifqueues;
}

u8
gt_worker_rss_is_symmetric(struct gt_interface *ifp, be32_t laddr, be32_t faddr,
			   be16_t lport, be16_t fport)
{
	u32 h, n, queue_index;
	struct gt_rss *rss;
	struct gt_ifqueue *q;

	n = ifp->if_nr_queues;
	rss = &ifp->if_rss;
	if (n == 1 || rss->rss_key_size == 0) {
		return 1;
	}

	if (gt_worker_get_nr_ifqueues(ifp, gt_get_worker_index()) == 0) {
		return 1;
	}

	h = gt_rss_hash4(laddr, faddr, lport, fport, rss->rss_key,
			 rss->rss_key_size);
	queue_index = gt_rss_get_queue(h, n, rss->rss_indir_table,
				       rss->rss_indir_table_size);
	q = ifp->if_queues + queue_index;

	return GT_READ_ONCE(q->ifq_target) == gt_get_worker_index();
}

int
gt_worker_sigprocmask(int how, const sigset_t *set, sigset_t *oldset)
{
	int sig;
	sigset_t new_mask, *mask;

	mask = &gt_current_thread.trd_sigprocmask;

	if (set == NULL) {
		if (oldset != NULL) {
			*oldset = *mask;
		}
		return 0;
	}

	switch (how) {
	case SIG_BLOCK:
		sigorset(&new_mask, mask, set);
		break;

	case SIG_UNBLOCK:
		new_mask = *mask;
		for (sig = 1; sig < NSIG; ++sig) {
			if (sigismember(set, sig) == 1) {
				sigdelset(&new_mask, sig);
			}
		}
		break;

	case SIG_SETMASK:
		new_mask = *set;
		break;

	default:
		return -EINVAL;
	}

	// The kernel silently refuses to block these.
	sigdelset(&new_mask, SIGKILL);
	sigdelset(&new_mask, SIGSTOP);

	// After set is read: oldset may point to it.
	if (oldset != NULL) {
		*oldset = *mask;
	}
	*mask = new_mask;

	return 0;
}
