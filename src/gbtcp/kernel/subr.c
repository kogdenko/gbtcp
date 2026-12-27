// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/kernel/subr.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/kernel/inet.pb-c.h>

#define gt_info(...) \
	gt_logger_info(gt_get_logger(gt_kernel_main, infra_logger), \
		       ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_kernel_main, infra_logger), \
		      ##__VA_ARGS__)

union tsc {
	u64 tsc_64;
	struct {
		u32 lo_32;
		u32 hi_32;
	};
};

u8 gt_freebsd_rss_key[RSS_KEY_SIZE] = {
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67,
	0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb,
	0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30,
	0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

int
eth_addr_aton(struct gt_eth_addr *a, const char *s)
{
	int rc;
	struct gt_eth_addr x;

	rc = sscanf(s, "%02hhx:%02hhx:%02hhx:%02hhx:%02hhx:%02hhx",
		    x.eth_u8 + 0, x.eth_u8 + 1, x.eth_u8 + 2, x.eth_u8 + 3,
		    x.eth_u8 + 4, x.eth_u8 + 5);
	if (rc == 6) {
		*a = x;
		return 0;
	} else {
		return -EINVAL;
	}
}

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
int
eth_addr_is_mcast(const u_char *addr)
{
	return 0x01 & (addr >> ((sizeof(addr) * 8) - 8));
}
#else // __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
int
eth_addr_is_mcast(const u_char *addr)
{
	return 0x01 & addr[0];
}
#endif // __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__

int
eth_addr_is_ucast(const u8 *addr)
{
	return !eth_addr_is_mcast(addr);
}

int
eth_addr_is_bcast(const u8 *addr)
{
	static u8 bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	return !memcmp(addr, bcast, sizeof(bcast));
}

void
eth_addr_make_ip6_mcast(struct gt_eth_addr *addr, const u_char *ip6)
{
	addr->eth_u8[0] = 0x33;
	addr->eth_u8[1] = 0x33;
	addr->eth_u8[2] = ip6[12];
	addr->eth_u8[3] = ip6[13];
	addr->eth_u8[4] = ip6[14];
	addr->eth_u8[5] = ip6[15];
}

Gt__EthAddress *
gt_api_eth_addr_create(struct gt_api_conn *cp, struct gt_eth_addr *a)
{
	Gt__EthAddress *res;

	res = gt_pbc_alloc(cp, sizeof(*res));
	if (res == NULL) {
		return NULL;
	}
	gt__eth_address__init(res);
	res->eth_bytes.data = gt_pbc_alloc(cp, sizeof(*a));
	if (res->eth_bytes.data == NULL) {
		gt_pbc_free(cp, res);
		return NULL;
	}
	memcpy(res->eth_bytes.data, a->eth_u8, sizeof(*a));
	res->eth_bytes.len = sizeof(*a);
	return res;
}

uint64_t
counter64_get(struct counter64 *c)
{
	int i;
	uint64_t accum;

	accum = 0;
	for (i = 0; i < GT_ARRAY_SIZE(c->cnt_per_service); ++i) {
		accum += c->cnt_per_service[i].cntps_value;
	}
	return accum;
}

void
profiler_enter(struct profiler *p)
{
	assert(p->prf_tsc == 0);
	p->prf_tsc = rdtsc();
}

void
profiler_leave(struct profiler *p)
{
	uint64_t t, dt, elapsed;
	double avg;

	assert(p->prf_tsc != 0);
	t = rdtsc();
	dt = t - p->prf_tsc;
	p->prf_spended += dt;
	p->prf_hits++;
	elapsed = t - p->prf_last_print_tsc;
	if (elapsed > 3000000000ull) {
		p->prf_last_print_tsc = t;
		avg = (double)p->prf_spended / p->prf_hits;
		printf("profile <%-10s>: %llu tsc (%.3f%%) (%d hits)\n",
		       p->prf_name, (unsigned long long)(avg),
		       100 * ((double)p->prf_spended) / elapsed, p->prf_hits);
		p->prf_spended = 0;
		p->prf_hits = 0;
	}
	p->prf_tsc = 0;
}

size_t
strzlen(const char *s)
{
	if (s == NULL) {
		return 0;
	} else {
		return strlen(s);
	}
}

char *
strltrim(const char *s)
{
	char *p;

	for (p = (char *)s; *p != '\0'; ++p) {
		if (!isspace(*p)) {
			break;
		}
	}
	return p;
}

char *
strrtrim(char *s)
{
	int i, len;

	len = strlen(s);
	for (i = len - 1; i >= 0; --i) {
		if (!isspace(s[i])) {
			break;
		}
	}
	s[i + 1] = '\0';
	return s;
}

char *
strtrim(char *s)
{
	char *trimmed;

	trimmed = strltrim(s);
	trimmed = strrtrim(trimmed);
	return trimmed;
}

int
strtrimcpy(char *dst, const char *src, int count)
{
	int i, len;
	const char *x;

	x = strltrim(src);
	len = 0;
	for (i = 0; x[i] != '\0'; ++i) {
		if (i < count) {
			dst[i] = x[i];
		}
		if (!isspace(x[i])) {
			len = i + 1;
		}
	}
	if (len < count) {
		dst[len] = '\0';
	}
	return len;
}

int
strsplit(const char *str, const char *delim, struct iovec *iovec, int iovcnt)
{
	int n, len;
	const char *p, *x;

	n = 0;
	p = str;
	while (1) {
		for (x = p; *x != '\0'; ++x) {
			if (strchr(delim, *x) != NULL) {
				break;
			}
		}
		len = x - p;
		if (len) {
			if (n < iovcnt) {
				iovec[n].iov_base = (void *)p;
				iovec[n].iov_len = len;
			}
			n++;
		}
		if (*x == '\0') {
			return n;
		}
		p = x + 1;
	}
}

#ifdef __linux__
char *
gt_get_executable_path(char *buf, size_t size)
{
	ssize_t len;

	len = readlink("/proc/self/exe", buf, size - 1);
	if (len < 0) {
		return NULL;
	} else {
		buf[len] = '\0';
		return buf;
	}
}
#else
char *
gt_get_executable_path(char *buf, size_t size)
{
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;

	if (sysctl(mib, 4, buf, &size, NULL, 0) == -1) {
		buf[0] = '\0';
	}

	return buf;
}
#endif

u32
gt_toeplitz_hash(const u_char *data, int cnt, const u8 *key, u32 key_size)
{
	u32 h, v;
	int i, b;

	h = 0;
	v = (key[0] << 24) + (key[1] << 16) + (key[2] << 8) + key[3];
	//	gt_dbg("v=%x", v);
	for (i = 0; i < cnt; i++) {
		for (b = 0; b < 8; ++b) {
			if (data[i] & (1 << (7 - b))) {
				h ^= v;
			}
			v <<= 1;
			if ((i + 4) < key_size &&
			    (key[i + 4] & (1 << (7 - b)))) {
				v |= 1;
			}
		}
	}

	return h;
}

u32
gt_rss_hash4(be32_t laddr, be32_t faddr, be16_t lport, be16_t fport, u8 *key,
	     u32 key_size)
{
	int off;
	u32 h;
	u8 data[12];

	off = 0;
	*(be32_t *)(data + off) = faddr;
	off += 4;
	*(be32_t *)(data + off) = laddr;
	off += 4;
	*(be16_t *)(data + off) = fport;
	off += 2;
	*(be16_t *)(data + off) = lport;
	off += 2;
	h = gt_toeplitz_hash(data, off, key, key_size);
	return h;
}

u32
gt_rss_get_queue(u32 hash, u32 nr_queues, u32 *indir, u32 indir_size)
{
	if (indir_size == 0) {
		return hash % nr_queues;
	} else {
		return indir[hash & (indir_size - 1)];
	}
}

int
fchgrp(int fd, struct stat *buf, const char *group_name)
{
	int rc;
	struct group *group;

	rc = gt_sys_getgrnam(gt_infra_logger(), group_name, &group);
	if (rc == 0) {
		rc = gt_sys_fstat(gt_infra_logger(), fd, buf);
		if (rc == 0 && buf->st_gid != group->gr_gid) {
			rc = gt_sys_fchown(gt_infra_logger(), fd, -1,
					   group->gr_gid);
		}
	}
	return rc;
}

#ifdef __linux__
int
gt_read_rss_key(const char *ifname, struct gt_rss *rss)
{
	int fd, rc, size, off;
	struct ifreq ifr;
	struct ethtool_rxfh rxfh, *rxfh2;

	memset(rss, 0, sizeof(*rss));
	rxfh2 = NULL;

	rc = fd = gt_sys_socket(gt_infra_logger(), AF_INET, SOCK_DGRAM, 0);
	if (rc < 0) {
		goto err;
	}

	memset(&ifr, 0, sizeof(ifr));
	gt_strzcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	memset(&rxfh, 0, sizeof(rxfh));
	rxfh.cmd = ETHTOOL_GRSSH;
	ifr.ifr_data = (void *)&rxfh;
	rc = gt_sys_ioctl(gt_infra_logger(), fd, SIOCETHTOOL, (uintptr_t)&ifr);
	if (rc < 0) {
		goto err;
	}

	size = (sizeof(rxfh) + rxfh.key_size +
		rxfh.indir_size * sizeof(rxfh.rss_config[0]));
	rxfh2 = malloc(size);
	if (rxfh2 == NULL) {
		rc = -ENOMEM;
		goto err;
	}
	memset(rxfh2, 0, size);

	rxfh2->cmd = ETHTOOL_GRSSH;
	rxfh2->indir_size = rxfh.indir_size;
	rxfh2->key_size = rxfh.key_size;
	ifr.ifr_data = (void *)rxfh2;
	rc = gt_sys_ioctl(gt_infra_logger(), fd, SIOCETHTOOL, (uintptr_t)&ifr);
	if (rc < 0) {
		goto err;
	}

	assert(sizeof(*rss->rss_indir_table) == sizeof(rxfh2->rss_config[0]));
	off = rxfh2->indir_size * sizeof(u32);
	rss->rss_indir_table_size = rxfh2->indir_size;
	rss->rss_indir_table = gt_kmemdup((u8 *)rxfh2->rss_config, off);
	if (rss->rss_indir_table == NULL) {
		rc = -ENOMEM;
		goto err;
	}
	rss->rss_key_size = rxfh2->key_size;
	rss->rss_key =
		gt_kmemdup((u8 *)rxfh2->rss_config + off, rss->rss_key_size);
	if (rss->rss_key == NULL) {
		gt_kfree(rss->rss_indir_table);
		rc = -ENOMEM;
		goto err;
	}

	free(rxfh2);
	gt_sys_close(gt_infra_logger(), fd);

	return 0;

err:
	free(rxfh2);
	if (fd >= 0) {
		gt_sys_close(gt_infra_logger(), fd);
	}
	rss->rss_key_size = 0;
	rss->rss_indir_table_size = 0;
	return rc;
}

int
gt_get_ifchannels(const char *ifname)
{
	int rc, fd;
	struct ifreq req;
	struct ethtool_channels cmd;

	fd = -1;
	rc = gt_sys_socket(gt_infra_logger(), AF_INET, SOCK_DGRAM, IPPROTO_IP);
	if (rc < 0) {
		goto err;
	}
	fd = rc;
	gt_strzcpy(req.ifr_name, ifname, sizeof(req.ifr_name));
	req.ifr_data = (void *)&cmd;
	cmd.cmd = ETHTOOL_GCHANNELS;
	rc = gt_sys_ioctl(gt_infra_logger(), fd, SIOCETHTOOL,
			  (uintptr_t)(&req));
	if (rc < 0) {
		goto err;
	}
	gt_sys_close(gt_infra_logger(), fd);
	return cmd.combined_count + cmd.rx_count;
err:
	gt_err("Failed to get ETHTOOL_GCHANNELS from `%s` (%s)", ifname,
	       strerror(-rc));
	gt_sys_close(gt_infra_logger(), fd);
	return rc;
}

int
gt_get_ifhwaddr(struct gt_eth_addr *hwaddr, u32 *flags, const char *ifname)
{
	int rc, fd;
	struct ifreq ifr;

	rc = gt_sys_socket(gt_infra_logger(), AF_INET, SOCK_DGRAM, 0);
	if (rc < 0) {
		return rc;
	}
	fd = rc;

	gt_strzcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));

	rc = gt_sys_ioctl(gt_infra_logger(), fd, SIOCGIFHWADDR,
			  (uintptr_t)(void *)&ifr);
	close(fd);
	if (rc) {
		return rc;
	}

	memcpy(hwaddr->eth_u8, ifr.ifr_hwaddr.sa_data, sizeof(hwaddr->eth_u8));
	// TODO: Get flags
	*flags = IFF_UP;

	return 0;
}
#else // __linux__
int
gt_get_ifchannels(const char *ifname)
{
	// TODO: Get number of channels (use netmap)
	return 1;
}

// TODO: Read the key from the driver; no indirection table, so the queue is
// hash % nr_queues
int
gt_read_rss_key(const char *ifname, struct gt_rss *rss)
{
	memset(rss, 0, sizeof(*rss));
	rss->rss_key = gt_kmemdup(gt_freebsd_rss_key, RSS_KEY_SIZE);
	if (rss->rss_key == NULL) {
		return -ENOMEM;
	}
	rss->rss_key_size = RSS_KEY_SIZE;
	return 0;
}

int
gt_get_ifhwaddr(struct gt_eth_addr *hwaddr, u32 *flags, const char *ifname)
{
	int rc;
	struct sockaddr_dl *addr;
	struct ifaddrs *ifap, *ifa;

	rc = getifaddrs(&ifap);
	if (rc) {
		return rc;
	}

	rc = -ESRCH;
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr->sa_family == AF_LINK &&
		    !strcmp(ifa->ifa_name, ifname)) {
			addr = (struct sockaddr_dl *)ifa->ifa_addr;

			memcpy(hwaddr->eth_u8, LLADDR(addr), 6);
			*flags = ifa->ifa_flags;
			rc = 0;

			break;
		}
	}

	freeifaddrs(ifap);
	return rc;
}

struct qsort_data {
	int (*compar)(const void *, const void *, void *);
	void *arg;
};

static int
qsort_compar(void *udata, const void *a1, const void *a2)
{
	struct qsort_data *data;

	data = udata;
	return (*data->compar)(a1, a2, data->arg);
}

void
gt_qsort_r(void *base, size_t nmemb, size_t size,
	   int (*compar)(const void *, const void *, void *), void *arg)
{
	struct qsort_data data;

	data.compar = compar;
	data.arg = arg;
	qsort_r(base, nmemb, size, &data, qsort_compar);
}
#endif // __linux__

u64
rdtsc(void)
{
	union tsc tsc;

	asm volatile("rdtsc" : "=a"(tsc.lo_32), "=d"(tsc.hi_32));
	return tsc.tsc_64;
}

// Also returns IA32_TSC_AUX, which the OS sets to a per-CPU value
static u64
rdtscp(u32 *aux)
{
	union tsc tsc;

	asm volatile("rdtscp" : "=a"(tsc.lo_32), "=d"(tsc.hi_32), "=c"(*aux));
	return tsc.tsc_64;
}

#ifdef CLOCK_MONOTONIC_RAW
#define GT_HZ_CLOCK CLOCK_MONOTONIC_RAW
#else
#define GT_HZ_CLOCK CLOCK_MONOTONIC
#endif

static u64
gt_timespec_to_ns(struct timespec *ts)
{
	return ts->tv_sec * GT_NSEC_PER_SEC + ts->tv_nsec;
}

// The TSCs of different CPUs need not agree, so a sample is only good if both
// reads come from the same CPU. Otherwise t1 - t0 can even be negative, and
// the u64 conversion of the result then yields 0
static u64
gt__estimate_hz(void)
{
	int rc;
	u32 cpu0, cpu1;
	u64 t0, t1, ns;
	struct timespec ts, rem, a, b;

	ts.tv_sec = 0;
	ts.tv_nsec = 10 * GT_NSEC_PER_MSEC;
	clock_gettime(GT_HZ_CLOCK, &a);
	t0 = rdtscp(&cpu0);

restart:
	rc = nanosleep(&ts, &rem);
	if (rc == -1) {
		if (errno == EINTR) {
			memcpy(&ts, &rem, sizeof(ts));
			goto restart;
		} else {
			return 0;
		}
	}

	t1 = rdtscp(&cpu1);
	clock_gettime(GT_HZ_CLOCK, &b);
	ns = gt_timespec_to_ns(&b) - gt_timespec_to_ns(&a);
	if (cpu0 != cpu1 || t1 <= t0 || ns == 0) {
		return 0;
	}

	return (double)(t1 - t0) * GT_NSEC_PER_SEC / ns;
}

// A migration during the sleep only costs a retry
static u64
gt_estimate_hz(void)
{
	int i;
	u64 hz;

	for (i = 0; i < 10; ++i) {
		hz = gt__estimate_hz();
		if (hz != 0) {
			return hz;
		}
	}
	return 0;
}

#ifdef __linux__
// The kernel publishes its own calibrated TSC to nanoseconds conversion
// in the perf mmap page: ns = (cyc * time_mult) >> time_shift.
static u64
gt__get_hz(void)
{
	int rc, fd;
	u64 hz;
	long page_size;
	struct perf_event_attr attr;
	struct perf_event_mmap_page *pc;

	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.type = PERF_TYPE_SOFTWARE;
	attr.config = PERF_COUNT_SW_DUMMY;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	fd = gt_sys_syscall(gt_infra_logger(), SYS_perf_event_open,
			    (uintptr_t)&attr, 0, -1, -1, PERF_FLAG_FD_CLOEXEC,
			    0);
	if (fd < 0) {
		return 0;
	}
	page_size = sysconf(_SC_PAGESIZE);
	rc = gt_sys_mmap(gt_infra_logger(), (void **)&pc, NULL, page_size,
			 PROT_READ, MAP_SHARED, fd, 0);
	gt_sys_close(gt_infra_logger(), fd);
	if (rc) {
		return 0;
	}
	if (pc->cap_user_time && pc->time_mult != 0 && pc->time_shift < 64) {
		hz = (double)GT_NSEC_PER_SEC * (1ull << pc->time_shift) /
		     pc->time_mult;
	} else {
		hz = 0;
		gt_info("perf: TSC rate not published (cap_user_time:%d, "
			"time_mult:%u, time_shift:%u)",
			(int)pc->cap_user_time, pc->time_mult, pc->time_shift);
	}
	gt_sys_munmap(gt_infra_logger(), pc, page_size);
	return hz;
}
#else // __linux__
static u64
gt__get_hz(void)
{
	int rc;
	uint64_t hz;
	size_t len;

	len = sizeof(hz);
	rc = sysctlbyname("machdep.tsc_freq", &hz, &len, NULL, 0);
	if (rc == -1 || len != sizeof(hz)) {
		return 0;
	}
	return hz;
}
#endif // __linux__

u64
gt_get_hz(void)
{
	u64 hz;

	hz = gt__get_hz();
	if (hz == 0) {
		hz = gt_estimate_hz();
	}
	assert(hz != 0);
	return hz;
}

int
gt_set_affinity(int cpu_id)
{
	int rc;
	cpu_set_t cpumask;

	CPU_ZERO(&cpumask);
	CPU_SET(cpu_id, &cpumask);
	rc = pthread_setaffinity_np(pthread_self(), sizeof(cpumask), &cpumask);
	if (rc != 0) {
		gt_err("pthread_setaffinity_np(self, %d) failed (%s)", cpu_id,
		       strerror(rc));
	}
	return -rc;
}

uint64_t
rand64(void)
{
	uint64_t x, y;

	x = lrand48();
	x <<= 32;
	y = lrand48();
	return x | y;
}

uint32_t
rand32(void)
{
	return lrand48();
}

const char *
tcp_state_str(int tcp_state)
{
	switch (tcp_state) {
	case GT_TCPS_CLOSED:
		return "CLOSED";
	case GT_TCPS_LISTEN:
		return "LISTEN";
	case GT_TCPS_SYN_SENT:
		return "SYN_SENT";
	case GT_TCPS_SYN_RCVD:
		return "SYN_RCVD";
	case GT_TCPS_ESTABLISHED:
		return "ESTABLISHED";
	case GT_TCPS_CLOSE_WAIT:
		return "CLOSE_WAIT";
	case GT_TCPS_LAST_ACK:
		return "LAST_ACK";
	case GT_TCPS_FIN_WAIT_1:
		return "FIN_WAIT_1";
	case GT_TCPS_FIN_WAIT_2:
		return "FIN_WAIT_2";
	case GT_TCPS_CLOSING:
		return "CLOSING";
	case GT_TCPS_TIME_WAIT:
		return "TIME_WAIT";
	default:
		return NULL;
	}
}

int
iovec_accum_len(const struct iovec *iov, int iovcnt)
{
	int i, accum_len;

	accum_len = 0;
	for (i = 0; i < iovcnt; ++i) {
		accum_len += iov[i].iov_len;
	}
	return accum_len;
}
