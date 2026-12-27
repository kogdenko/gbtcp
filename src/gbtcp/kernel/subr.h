// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_SUBR_H
#define GBTCP_SUBR_H

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <gbtcp/config.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/common/pb.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/types.h>

#ifdef __linux__
#define GT_POLLRDHUP POLLRDHUP
#define gt_qsort_r qsort_r
#else // __linux__
#define GT_POLLRDHUP 0
typedef cpuset_t cpu_set_t;
void gt_qsort_r(void *, size_t, size_t,
		int (*compar)(const void *, const void *, void *), void *);
#endif // __linux__

#define GT_NR_WORKERS_MAX 128

#define RSS_KEY_SIZE 40

typedef void *(*malloc_f)(size_t);
typedef void (*free_f)(void *);

struct counter64_per_service {
	uint64_t cntps_value;
	u_char cntps_pad[GT_L1_CACHE_BYTES - sizeof(u64)];
};

typedef struct counter64 {
	struct counter64_per_service cnt_per_service[GT_NR_WORKERS_MAX];
} counter64_t;

struct gt_rss {
	u8 *rss_key;
	u32 rss_key_size;
	u32 *rss_indir_table;
	u32 rss_indir_table_size;
};

struct profiler {
	const char *prf_name;
	int prf_hits;
	uint64_t prf_tsc;
	uint64_t prf_last_print_tsc;
	uint64_t prf_spended;
};

#define GT_DIE_NOMEM gt_die("Memory allocation failed")

#define PRF_INIT(x) static struct profiler prf_##x = { .prf_name = #x };
#define PRF_ENTER(x) profiler_enter(&prf_##x)
#define PRF_LEAVE(x) profiler_leave(&prf_##x)

#define D_TRUE 1
#define D_FALSE 0

int eth_addr_aton(struct gt_eth_addr *, const char *);
int eth_addr_is_mcast(const u8 *);
int eth_addr_is_ucast(const u8 *);
int eth_addr_is_bcast(const u8 *);

void eth_addr_make_ip6_mcast(struct gt_eth_addr *, const u_char *);

GT_PB_TYPEDEF(Gt__EthAddress);

struct gt_api_conn;

Gt__EthAddress_t *gt_api_eth_addr_create(struct gt_api_conn *cp,
					 struct gt_eth_addr *a);

// TODO:
#if 0
#define counter64_add(c, v)
#else // 1
#define counter64_add(c, v) \
	((c)->cnt_per_service[gt_get_worker_index()].cntps_value += (v))
#endif //1

#define counter64_inc(c) counter64_add(c, 1)
uint64_t counter64_get(struct counter64 *);

void profiler_enter(struct profiler *);
void profiler_leave(struct profiler *);

size_t strzlen(const char *);
char *strltrim(const char *);
char *strtrim(char *);
int strtrimcpy(char *, const char *, int);
int strsplit(const char *, const char *, struct iovec *, int);

char *gt_get_executable_path(char *buf, size_t size);

u32 gt_toeplitz_hash(const u_char *data, int cnt, const u8 *key, u32 key_size);
u32 gt_rss_hash4(be32_t laddr, be32_t faddr, be16_t lport, be16_t fport,
		 u8 *key, u32 key_size);
u32 gt_rss_get_queue(u32 h, u32 n_queues, u32 *indir, u32 indir_size);

int fchgrp(int, struct stat *, const char *);

int gt_read_rss_key(const char *ifname, struct gt_rss *rss);

int gt_get_ifchannels(const char *ifname);


int gt_get_ifhwaddr(struct gt_eth_addr *hwaddr, u32 *flags, const char *ifname);

uint64_t rdtsc(void);

uint64_t gt_get_hz(void);

int gt_set_affinity(int);

uint64_t rand64(void);
uint32_t rand32(void);

// to string
const char *tcp_state_str(int tcp_state);

int iovec_accum_len(const struct iovec *, int);

#endif // GBTCP_SUBR_H
