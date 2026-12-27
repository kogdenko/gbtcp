// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_TOOLS_COMMON_WORKER_H
#define GBTCP_TOOLS_COMMON_WORKER_H

#include <pthread.h>

// A worker loop looks at wrk_done at least that often
#define GTT_WORKER_WAIT_MS 100

struct gtt_worker {
	pthread_t wrk_pthread;
	int wrk_pid;
	unsigned long long wrk_reqs;
	int wrk_conns;
	int wrk_concurrency;
	int wrk_cpu;
	// Set by the master: the worker loop returns
	volatile int wrk_done;
};

void gtt_start_master(gtt_cpuset_t *worker_cpus, int, const char *, int, int,
		      void *(*)(void *), pid_t (*)(void),
		      unsigned int (*)(unsigned int));

#endif // GBTCP_TOOLS_COMMON_WORKER_H
