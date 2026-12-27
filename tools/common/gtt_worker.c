// SPDX-License-Identifier: LGPL-2.1-only

#include "gtt_subr.h"
#include "gtt_pid.h"
#include "gtt_worker.h"

static int master_done;
static struct gtt_worker *gtt_workers[CPU_SETSIZE];
static int worker_num;
// Started workers: gtt_workers[0..worker_started)
static int worker_started;

// Workers stop on their own, between two waits. Killed, a worker process or
// thread may hold a gbtcp lock in shared memory: it would stay locked for
// gbtcpd and the other workers
static void
gtt_stop_workers(void)
{
	int i, rc, wstatus;
	struct gtt_worker *worker;

	for (i = 0; i < worker_started; ++i) {
		gtt_workers[i]->wrk_done = 1;
	}
	for (i = 0; i < worker_started; ++i) {
		worker = gtt_workers[i];
		if (worker->wrk_pid) {
			rc = waitpid(worker->wrk_pid, &wstatus, 0);
			if (rc == -1) {
				gtt_errorf(errno, "waitpid(pid=%d) failed",
					   worker->wrk_pid);
			}
		} else {
			pthread_join(worker->wrk_pthread, NULL);
		}
	}
	worker_started = 0;
}

static struct gtt_worker *
gtt_alloc_worker(void)
{
	struct gtt_worker *worker;

	worker = mmap(NULL, sizeof(*worker), PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (worker == MAP_FAILED) {
		gtt_die(errno,
			"mmap(%zu, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS) failed",
			sizeof(*worker));
	} else {
		worker->wrk_pid = 0;
		worker->wrk_reqs = 0;
		worker->wrk_conns = 0;
		worker->wrk_concurrency = 0;
		worker->wrk_cpu = 0;
	}
	return worker;
}

void
gtt_free_worker(struct gtt_worker *worker)
{
	munmap(worker, sizeof(*worker));
}

static int
gtt_alloc_workers(gtt_cpuset_t *worker_cpus)
{
	int i;
	struct gtt_worker *worker;

	worker_num = 0;
	for (i = 0; i < CPU_SETSIZE; ++i) {
		if (CPU_ISSET(i, worker_cpus)) {
			worker = gtt_alloc_worker();
			worker->wrk_cpu = i;
			gtt_workers[worker_num++] = worker;
		}
	}
	return worker_num;
}

static void
gtt_master_quit(void)
{
	master_done = true;
}

static void
gtt_master_loop(int report_num, unsigned int (*sleep_fn)(unsigned int))
{
	int i, j;

	unsigned long long reqs, reqs_prev;
	double rps;
	suseconds_t usec;
	struct timeval tv, tv2;

	gettimeofday(&tv, NULL);
	reqs_prev = 0;
	for (j = 0; j < report_num; ++j) {
		if (master_done) {
			break;
		}
		(*sleep_fn)(1);
		gettimeofday(&tv2, NULL);
		reqs = 0;
		for (i = 0; i < worker_num; ++i) {
			reqs += gtt_workers[i]->wrk_reqs;
		}
		usec = 1000000 * (tv2.tv_sec - tv.tv_sec) +
		       (tv2.tv_usec - tv.tv_usec);
		rps = 1000000.0 * (reqs - reqs_prev) / usec;
		printf("%d\n", (int)rps);
		tv = tv2;
		reqs_prev = reqs;
	}
	master_done = 1;
}

static void
gtt_sigusr1(int signum)
{
	gtt_master_quit();
}

/*static void
sigchld(int signum)
{
	int i, rc, pid, wstatus;

	wstatus = 0;
	rc = wait(&wstatus);
	if (rc >= 0) {
		pid = rc;
		for (i = 0; i < worker_num; ++i) {
			if (gtt_workers[i]->wrk_pid == pid) {
				errorf(errno, "Worker %d terminated", pid);
				gtt_workers[i]->wrk_pid = 0;
				master_quit();
				return;
			}
		}
	}
}*/

void
gtt_start_master(gtt_cpuset_t *worker_cpus, int concurrency, const char *pname,
		 int port, int report_num, void *(*worker_loop_fn)(void *),
		 pid_t (*fork_fn)(void), unsigned int (*sleep_fn)(unsigned int))
{
	int i, rc, pid, pid_file_fd, concurrency_per_worker;
	struct gtt_worker *worker;
	char pid_file_path[PATH_MAX];

	pid_file_fd = -1;
	if (port) {
		gtt_pid_file_get_path(pid_file_path, pname, port);
		pid_file_fd = gtt_pid_file_open(pid_file_path);
		pid = getpid();
		rc = gtt_pid_file_acquire(pid_file_fd, pid);
		if (rc < 0) {
			gtt_die(0, "%s already listen on port %d", pname, port);
		}
	}
	gtt_alloc_workers(worker_cpus);
	if (worker_num == 0) {
		gtt_die(0, "No workers specified");
	}
	if (concurrency < worker_num) {
		concurrency = worker_num;
	}
	concurrency_per_worker = concurrency / worker_num;
	signal(SIGUSR1, gtt_sigusr1);
	//	signal(SIGCHLD, sigchld);
	for (i = 0; i < worker_num; ++i) {
		worker = gtt_workers[i];
		worker->wrk_concurrency = concurrency_per_worker;
		if (fork_fn == NULL) {
			rc = pthread_create(&worker->wrk_pthread, NULL,
					    worker_loop_fn, worker);
			if (rc) {
				gtt_stop_workers();
				gtt_die(rc, "pthread_create() failed");
			}
			gtt_set_affinity2(worker->wrk_pthread, worker->wrk_cpu);
		} else {
			rc = (*fork_fn)();
			if (rc == -1) {
				gtt_stop_workers();
				gtt_die(errno, "fork() failed");
			} else if (rc == 0) {
				gtt_set_affinity(worker->wrk_cpu);
				(*worker_loop_fn)(worker);
				exit(EXIT_SUCCESS);
			} else {
				worker->wrk_pid = rc;
			}
		}
		worker_started++;
	}
	gtt_master_loop(report_num, sleep_fn);
	gtt_stop_workers();
	if (port) {
		close(pid_file_fd);
	}
}
