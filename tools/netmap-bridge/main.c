// SPDX-License-Identifier: LGPL-2.1-only

// Forwards between two netmap ports both ways, as netmap's bridge does, but
// for several pairs, each by a thread of its own:
// netmap-bridge -i vetha-0 -i vethb-0 -a 0 -- -i vetha-1 -i vethb-1 -a 1

#define NETMAP_WITH_LIBS
#include <net/netmap_user.h>

#include <tools/common/gtt_subr.h>

#define BRIDGE_PORT_NAMSIZ (IFNAMSIZ + 32)

// Bounds the time to notice a signal: it interrupts the poll of one thread
#define BRIDGE_POLL_MS 100

struct bridge {
	pthread_t br_thread;
	int br_cpu;
	// The ports share the memory: the slots swap their buffers
	int br_zerocopy;
	int br_nr_ports;
	char br_names[2][BRIDGE_PORT_NAMSIZ];
	struct nm_desc *br_ports[2];
	// Packets from br_ports[i] to the other port. Read once the thread is done
	unsigned long long br_pkts[2];
};

static volatile sig_atomic_t done;

static void
usage(void)
{
	printf("netmap-bridge [-h] -i <port> -i <port> [-a <cpu>] "
	       "[-- -i <port> -i <port> [-a <cpu>]]...\n"
	       "Forwards between two netmap ports both ways.\n"
	       "Options:\n"
	       "-h:  Print this help\n"
	       "-i:  netmap port: all the rings (eth0) or one (eth0-1); "
	       "`netmap:` may be omitted\n"
	       "-a:  Pin the thread to this cpu (default: not pinned)\n"
	       "--:  Starts the next pair\n");
}

static void
sig_handler(int signum)
{
	done = 1;
}

static u_int
bridge_move_ring(struct netmap_ring *rxr, struct netmap_ring *txr,
		 int zerocopy)
{
	u_int i, n, rx_space, tx_space, j, k;
	uint32_t buf_idx;
	struct netmap_slot *rs, *ts;

	rx_space = nm_ring_space(rxr);
	tx_space = nm_ring_space(txr);
	n = rx_space < tx_space ? rx_space : tx_space;
	j = rxr->head;
	k = txr->head;
	for (i = 0; i < n; ++i) {
		rs = rxr->slot + j;
		ts = txr->slot + k;
		ts->len = rs->len;
		if (zerocopy) {
			buf_idx = ts->buf_idx;
			ts->buf_idx = rs->buf_idx;
			rs->buf_idx = buf_idx;
			ts->flags |= NS_BUF_CHANGED;
			rs->flags |= NS_BUF_CHANGED;
		} else {
			nm_pkt_copy(NETMAP_BUF(rxr, rs->buf_idx),
				    NETMAP_BUF(txr, ts->buf_idx), rs->len);
		}
		ts->flags = (ts->flags & ~NS_MOREFRAG) |
			    (rs->flags & NS_MOREFRAG);
		j = nm_ring_next(rxr, j);
		k = nm_ring_next(txr, k);
	}
	rxr->head = rxr->cur = j;
	txr->head = txr->cur = k;
	return n;
}

// From the rx rings of port i to the tx rings of the other one
static u_int
bridge_move(struct bridge *br, int i)
{
	u_int n, ri, ti;
	struct nm_desc *src, *dst;
	struct netmap_ring *rxr, *txr;

	src = br->br_ports[i];
	dst = br->br_ports[1 - i];
	n = 0;
	ri = src->first_rx_ring;
	ti = dst->first_tx_ring;
	while (ri <= src->last_rx_ring && ti <= dst->last_tx_ring) {
		rxr = NETMAP_RXRING(src->nifp, ri);
		txr = NETMAP_TXRING(dst->nifp, ti);
		if (nm_ring_empty(rxr)) {
			ri++;
		} else if (nm_ring_empty(txr)) {
			ti++;
		} else {
			n += bridge_move_ring(rxr, txr, br->br_zerocopy);
		}
	}
	return n;
}

static u_int
bridge_rx_space(struct nm_desc *port)
{
	u_int i, n;

	n = 0;
	for (i = port->first_rx_ring; i <= port->last_rx_ring; ++i) {
		n += nm_ring_space(NETMAP_RXRING(port->nifp, i));
	}
	return n;
}

static void *
bridge_loop(void *udata)
{
	int i, rc;
	struct bridge *br;
	struct pollfd pfds[2];

	br = udata;
	for (i = 0; i < 2; ++i) {
		pfds[i].fd = br->br_ports[i]->fd;
	}
	while (!done) {
		// Wait for packets on a port with none to forward, and for
		// room on the other port of one with some: poll() syncs the
		// rings
		for (i = 0; i < 2; ++i) {
			pfds[i].events = 0;
			pfds[i].revents = 0;
		}
		for (i = 0; i < 2; ++i) {
			if (bridge_rx_space(br->br_ports[i])) {
				pfds[1 - i].events |= POLLOUT;
			} else {
				pfds[i].events |= POLLIN;
			}
		}
		rc = poll(pfds, 2, BRIDGE_POLL_MS);
		if (rc <= 0) {
			continue;
		}
		for (i = 0; i < 2; ++i) {
			if (pfds[1 - i].revents & POLLOUT) {
				br->br_pkts[i] += bridge_move(br, i);
			}
		}
	}
	return NULL;
}

static void
bridge_add_port(struct bridge *br, int nr_bridges, const char *name)
{
	if (br->br_nr_ports == 2) {
		gtt_die(0, "Pair %d: More than two ports", nr_bridges);
	}
	if (strchr(name, ':') == NULL) {
		snprintf(br->br_names[br->br_nr_ports], BRIDGE_PORT_NAMSIZ,
			 "netmap:%s", name);
	} else {
		snprintf(br->br_names[br->br_nr_ports], BRIDGE_PORT_NAMSIZ,
			 "%s", name);
	}
	br->br_nr_ports++;
}

static int
bridge_parse_cpu(const char *s)
{
	long cpu;
	char *endptr;

	cpu = strtol(s, &endptr, 10);
	if (*s == '\0' || *endptr != '\0' || cpu < 0 || cpu >= CPU_SETSIZE) {
		gtt_die(0, "-a: Invalid cpu '%s'", s);
	}
	return cpu;
}

// Returns the number of pairs
static int
bridge_parse_args(struct bridge *bridges, int argc, char **argv)
{
	int i, nr_bridges;
	const char *opt;
	struct bridge *br;

	nr_bridges = 0;
	br = bridges;
	br->br_cpu = -1;
	for (i = 1; i < argc; ++i) {
		opt = argv[i];
		if (!strcmp(opt, "-h")) {
			usage();
			exit(EXIT_SUCCESS);
		} else if (!strcmp(opt, "--")) {
			if (br->br_nr_ports < 2) {
				gtt_die(0, "Pair %d: Less than two ports",
					nr_bridges);
			}
			br = bridges + ++nr_bridges;
			br->br_cpu = -1;
		} else if (!strcmp(opt, "-i") || !strcmp(opt, "-a")) {
			if (i + 1 == argc) {
				gtt_die(0, "%s: Requires an argument", opt);
			}
			if (opt[1] == 'i') {
				bridge_add_port(br, nr_bridges, argv[++i]);
			} else {
				br->br_cpu = bridge_parse_cpu(argv[++i]);
			}
		} else {
			usage();
			gtt_die(0, "Invalid argument '%s'", opt);
		}
	}
	if (br->br_nr_ports < 2) {
		gtt_die(0, "Pair %d: Less than two ports", nr_bridges);
	}
	return nr_bridges + 1;
}

int
main(int argc, char **argv)
{
	int i, j, rc, nr_bridges;
	struct nm_desc *first, *parent;
	struct bridge *br, *bridges;
	struct sigaction sa;

	// Fewer pairs than arguments
	bridges = gtt_xmalloc(argc * sizeof(*bridges));
	memset(bridges, 0, argc * sizeof(*bridges));
	nr_bridges = bridge_parse_args(bridges, argc, argv);

	// A port reuses the mapping of its parent if they share the memory:
	// the first port of a pair is the parent of the second one, so that
	// the pair forwards without a copy
	first = NULL;
	for (i = 0; i < nr_bridges; ++i) {
		br = bridges + i;
		for (j = 0; j < 2; ++j) {
			parent = j == 0 ? first : br->br_ports[0];
			br->br_ports[j] = nm_open(br->br_names[j], NULL,
						  parent ? NM_OPEN_NO_MMAP : 0,
						  parent);
			if (br->br_ports[j] == NULL) {
				gtt_die(errno, "nm_open('%s') failed",
					br->br_names[j]);
			}
			if (first == NULL) {
				first = br->br_ports[j];
			}
		}
		br->br_zerocopy = br->br_ports[0]->mem == br->br_ports[1]->mem;
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sig_handler;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	for (i = 0; i < nr_bridges; ++i) {
		br = bridges + i;
		rc = pthread_create(&br->br_thread, NULL, bridge_loop, br);
		if (rc) {
			gtt_die(rc, "pthread_create() failed");
		}
		if (br->br_cpu >= 0) {
			rc = gtt_set_affinity2(br->br_thread, br->br_cpu);
			if (rc < 0) {
				exit(EXIT_FAILURE);
			}
		}
		printf("Pair %d: %s <-> %s, cpu ", i, br->br_names[0],
		       br->br_names[1]);
		if (br->br_cpu >= 0) {
			printf("%d", br->br_cpu);
		} else {
			printf("any");
		}
		printf(", %s\n", br->br_zerocopy ? "zerocopy" : "copy");
	}
	printf("Ready\n");
	// A test reads it from a pipe
	fflush(stdout);

	for (i = 0; i < nr_bridges; ++i) {
		br = bridges + i;
		pthread_join(br->br_thread, NULL);
		for (j = 0; j < 2; ++j) {
			printf("Pair %d: %s -> %s: %llu packets\n", i,
			       br->br_names[j], br->br_names[1 - j],
			       br->br_pkts[j]);
		}
	}

	// A parent unmaps the memory: it goes after the ports that reuse it
	for (i = nr_bridges - 1; i >= 0; --i) {
		for (j = 1; j >= 0; --j) {
			nm_close(bridges[i].br_ports[j]);
		}
	}
	free(bridges);
	return EXIT_SUCCESS;
}
