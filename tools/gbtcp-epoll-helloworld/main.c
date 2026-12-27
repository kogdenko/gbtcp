// SPDX-License-Identifier: LGPL-2.1-only

#include <kernel/subr.h>

#include <sys/resource.h>

#include <tools/common/gtt_subr.h>
#include <tools/common/gtt_worker.h>

#define PROG_NAME "gbtcp-epoll-helloworld"

union connection {
	__extension__ struct {
		uint32_t conn_fd;
		uint32_t conn_state;
	};
	uint64_t conn_u64;
};

static int g_lflag;
static int g_dflag;
static struct sockaddr_in g_addr;
static int g_Cflag;
static int g_backlog = 128;
static char g_http[512];
static int g_http_len;
static __thread char g_buf[2048];

static void on_event(struct gtt_worker *, int, const union connection *, short);

static void
set_so_debug(int fd)
{
	int opt;
	socklen_t optlen;

	opt = 1;
	optlen = sizeof(opt);
	setsockopt(fd, SOL_SOCKET, SO_DEBUG, &opt, optlen);
}

static int
x_socket(int domain, int type, int protocol)
{
	int rc;

	rc = socket(domain, type, protocol);
	if (rc == -1) {
		assert(errno);
		gtt_die(errno, "socket(domain=0x%x, type=0x%x) failed", domain,
			type);
	}
	return rc;
}

static void
connect_failed(int errnum, struct sockaddr_in *addr)
{
	gtt_errorf(errnum, "connect(%s:%hu) failed", inet_ntoa(addr->sin_addr),
		   ntohs(addr->sin_port));
}

static int
x_connect(int fd, struct sockaddr_in *addr)
{
	int rc;

	rc = connect(fd, (struct sockaddr *)addr, sizeof(*addr));
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		if (rc != -EINPROGRESS) {
			connect_failed(-rc, addr);
		}
	}
	return rc;
}

static int
x_getsockopt(int sockfd, int level, int optname, void *optval,
	     socklen_t *optlen)
{
	int rc;

	rc = getsockopt(sockfd, level, optname, optval, optlen);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		gtt_errorf(-rc, "getsokopt() failed");
	}

	return rc;
}

static int
x_listen(int fd, int backlog)
{
	int rc;

	rc = listen(fd, backlog);
	if (rc == -1) {
		assert(errno);
		gtt_die(errno, "listen(fd=%d, backlog=%d) failed", fd, backlog);
	}
	return rc;
}

static int
x_bind(int fd, struct sockaddr_in *addr)
{
	int rc;

	rc = bind(fd, (struct sockaddr *)addr, sizeof(*addr));
	if (rc == -1) {
		assert(errno);
		gtt_die(errno, "bind(fd=%d, addr=%s, port=%hu) failed", fd,
			inet_ntoa(addr->sin_addr), ntohs(addr->sin_port));
	}
	return rc;
}

static int
x_accept4(int fd, int flags)
{
	int rc;

	rc = accept4(fd, NULL, NULL, flags);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		if (errno != EAGAIN) {
			gtt_die(-rc, "accept4(fd=%d, 0x%x) failed", fd, flags);
		}
	}
	return rc;
}

static int
x_setsockopt(int fd, int level, int optname, const void *optval,
	     socklen_t optlen)
{
	int rc;

	rc = setsockopt(fd, level, optname, optval, optlen);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		gtt_die(-rc, "setsockopt(fd=%d, %d, %d) failed", fd, level,
			optname);
	}
	return rc;
}

#ifdef __linux__
static int
event_queue_create(void)
{
	int rc;

	rc = epoll_create1(0);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		gtt_die(-rc, "epoll_create1() failed");
	}
	return rc;
}

// Returns -ENOMEM when the stack is out of memory, under overload: the caller
// drops the connection. Dies on the other errors
static int
event_queue_ctl(int eq_fd, int is_new, const union connection *cp, int write)
{
	int rc;
	struct epoll_event event;

	event.events = EPOLLRDHUP;
	event.events |= EPOLLET;
	event.events |= write ? EPOLLOUT : EPOLLIN;
	event.data.u64 = cp->conn_u64;
	rc = epoll_ctl(eq_fd, is_new ? EPOLL_CTL_ADD : EPOLL_CTL_MOD,
		       cp->conn_fd, &event);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		if (rc == -ENOMEM) {
			return rc;
		}
		gtt_die(-rc, "epoll_ctl(%s, events=0x%x, fd=%d) failed",
			is_new ? "EPOLL_CTL_ADD" : "EPOLL_CTL_MOD",
			event.events, cp->conn_fd);
	}
	return 0;
}

static void
event_queue_wait(struct gtt_worker *worker, int eq_fd, int to_ms)
{
	int i, n;
	short revents;
	struct epoll_event *e, events[128];
	union connection conn;

	n = epoll_wait(eq_fd, events, GTT_ARRAY_SIZE(events), to_ms);
	for (i = 0; i < n; ++i) {
		e = events + i;
		revents = 0;
		assert(e->events);
		if (e->events & EPOLLIN) {
			revents |= POLLIN;
		}
		if (e->events & EPOLLOUT) {
			revents |= POLLOUT;
		}
		if (e->events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
			revents |= POLLERR;
		}
		assert(revents);
		conn.conn_u64 = e->data.u64;
		on_event(worker, eq_fd, &conn, revents);
	}
}
#else // __linux__
static int
event_queue_create(void)
{
	int rc;

	rc = kqueue();
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		gtt_die(-rc, "kqueue() failed");
	}
	return rc;
}

static int
event_queue_ctl(int eq_fd, int is_new, const union connection *cp, int write)
{
	int rc, n;
	struct kevent e[2];
	void *udata;

	// Unlike epoll_ctl(MOD) a filter doesn't replace the other one
	n = 0;
	udata = (void *)(uintptr_t)cp->conn_state;
	if (!is_new) {
		EV_SET(&e[n++], cp->conn_fd, write ? EVFILT_READ : EVFILT_WRITE,
		       EV_DELETE, 0, 0, udata);
	}
	EV_SET(&e[n++], cp->conn_fd, write ? EVFILT_WRITE : EVFILT_READ,
	       EV_ADD, 0, 0, udata);
	rc = kevent(eq_fd, e, n, NULL, 0, NULL);
	if (rc == -1) {
		assert(errno);
		rc = -errno;
		if (rc == -ENOMEM) {
			return rc;
		}
		gtt_die(-rc, "kevent(fd=%d, %s) failed", cp->conn_fd,
			write ? "EVFILT_WRITE" : "EVFILT_READ");
	}
	return 0;
}

static void
event_queue_wait(struct gtt_worker *worker, int eq_fd, int to_ms)
{
	int i, n;
	short revents;
	struct timespec ts;
	union connection conn;
	struct kevent *e, eventlist[128];

	ts.tv_sec = 0;
	ts.tv_nsec = to_ms * 1000 * 1000;
	n = kevent(eq_fd, NULL, 0, eventlist, GT_ARRAY_SIZE(eventlist), &ts);
	for (i = 0; i < n; ++i) {
		e = eventlist + i;
		revents = 0;
		// Filters are values, not bits
		if (e->filter == EVFILT_READ) {
			revents |= POLLIN;
		} else if (e->filter == EVFILT_WRITE) {
			revents |= POLLOUT;
		}
		if (e->flags & (EV_ERROR | EV_EOF)) {
			revents |= POLLERR;
		}
		conn.conn_fd = e->ident;
		conn.conn_state = (uintptr_t)e->udata;
		on_event(worker, eq_fd, &conn, revents);
	}
}
#endif // __linux__

#define STATE_LISTEN 33
#define STATE_SERVER 44
#define STATE_CONNECT 55
#define STATE_CLIENT 66

static void
server(int eq_fd)
{
	int fd, o;
	union connection conn;

	fd = x_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (g_dflag) {
		set_so_debug(fd);
	}
	o = 1;
	x_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &o, sizeof(o));
	x_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &o, sizeof(o));
	x_bind(fd, &g_addr);
	x_listen(fd, g_backlog);
	conn.conn_u64 = 0;
	conn.conn_fd = fd;
	conn.conn_state = STATE_LISTEN;
	if (event_queue_ctl(eq_fd, 1, &conn, 0) < 0) {
		gtt_die(ENOMEM, "Can't wait for connections");
	}
}

// Returns -ENOMEM if the stack is out of memory: no more connections now
static int
client(struct gtt_worker *worker, int eq_fd)
{
	int rc, fd, write;
	union connection conn;

	fd = x_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (g_dflag) {
		set_so_debug(fd);
	}
	conn.conn_u64 = 0;
	conn.conn_fd = fd;
	rc = x_connect(fd, &g_addr);
	if (rc == 0) {
		rc = gtt_write_record(fd, g_http, g_http_len);
		if (rc < 0) {
			close(fd);
			return 0;
		}
		conn.conn_state = STATE_CLIENT;
		write = 0;
	} else {
		if (rc != -EINPROGRESS) {
			printf("rc=%d\n", rc);
		}
		assert(rc == -EINPROGRESS);
		conn.conn_state = STATE_CONNECT;
		write = 1;
	}
	if (event_queue_ctl(eq_fd, 1, &conn, write) < 0) {
		close(fd);
		return -ENOMEM;
	}
	worker->wrk_conns++;
	return 0;
}

static void
clientn(struct gtt_worker *worker, int eq_fd)
{
	while (worker->wrk_conns < worker->wrk_concurrency) {
		if (client(worker, eq_fd) < 0) {
			break;
		}
	}
}

static void
on_event(struct gtt_worker *worker, int eq_fd, const union connection *cp,
	 short revents)
{
	int rc, fd, fin, len, listen_fd, closed, errnum;
	socklen_t optlen;
	union connection new_conn;

	switch (cp->conn_state) {
	case STATE_LISTEN:
		listen_fd = cp->conn_fd;
		while (1) {
			rc = x_accept4(listen_fd, SOCK_NONBLOCK);
			if (rc < 0) {
				break;
			}
			fd = rc;
			if (g_dflag) {
				set_so_debug(fd);
			}
			new_conn.conn_fd = fd;
			new_conn.conn_state = STATE_SERVER;
			if (event_queue_ctl(eq_fd, 1, &new_conn, 0) < 0) {
				close(fd);
				continue;
			}
			worker->wrk_conns++;
		}
		break;

	case STATE_SERVER:
		fin = 0;
		len = 0;
		assert(revents & (POLLIN | POLLERR));
		if (revents & POLLIN) {
			rc = gtt_read_record(cp->conn_fd, g_buf, sizeof(g_buf),
					     &len);
			if (rc <= 0) {
				fin = 1;
			}
			if (len > 0) {
				rc = gtt_write_record(cp->conn_fd, g_http,
						      g_http_len);
				if (rc < 0) {
					fin = 1;
				}
			}
		}
		if (revents & POLLERR) {
			fin = 1;
		}
		if (g_Cflag || fin) {
			close(cp->conn_fd);
			worker->wrk_reqs++;
			worker->wrk_conns--;
		}
		break;

	case STATE_CONNECT:
		if (revents & POLLERR) {
			optlen = sizeof(errnum);
			rc = x_getsockopt(cp->conn_fd, SOL_SOCKET, SO_ERROR,
					  &errnum, &optlen);
			if (rc < 0) {
				errnum = 0;
			}
			connect_failed(errnum, &g_addr);
			rc = -EINVAL;
		} else {
			rc = gtt_write_record(cp->conn_fd, g_http, g_http_len);
		}
		if (rc < 0) {
			close(cp->conn_fd);
			worker->wrk_conns--;
			clientn(worker, eq_fd);
		} else {
			new_conn = *cp;
			new_conn.conn_state = STATE_CLIENT;
			if (event_queue_ctl(eq_fd, 0, &new_conn, 0) < 0) {
				close(cp->conn_fd);
				worker->wrk_conns--;
				clientn(worker, eq_fd);
			}
		}
		break;

	case STATE_CLIENT:
		closed = 0;
		if (revents & POLLIN) {
			rc = gtt_read_record(cp->conn_fd, g_buf, sizeof(g_buf),
					     &len);
			if (rc <= 0) {
				closed = 1;
			}
		}
		if (revents & POLLERR) {
			closed = 1;
		}

		if (g_Cflag || closed) {
			close(cp->conn_fd);
			worker->wrk_reqs++;
			worker->wrk_conns--;
			clientn(worker, eq_fd);
		}
		break;

	default:
		assert(0);
	}
}

static void *
worker_loop(void *udata)
{
	int eq_fd;
	struct gtt_worker *worker;

	worker = udata;
	eq_fd = event_queue_create();
	if (g_lflag) {
		server(eq_fd);
	} else {
		clientn(worker, eq_fd);
	}
	while (!worker->wrk_done) {
		event_queue_wait(worker, eq_fd, GTT_WORKER_WAIT_MS);
	}
	return NULL;
}

static void
usage(void)
{
	printf("Usage: %s [options] {-a cpus} -l [address]\n"
	       "       %s [options] {-a cpus} {address}\n"
	       "\n"
	       "\tOptions:\n"
	       "\t-h              Print this help\n"
	       "\t-v              Show version\n"
	       "\t-d              Enable SO_DEBUG on all sockets\n"
	       "\t-p port         Port number (default: 80)\n"
	       "\t-l              Listen incoming connections\n"
	       "\t-b backlog      Listen backlog (default: 128)\n"
	       "\t-c concurrency  Number of parallel connections (default: 1)\n"
	       "\t-C              Close connection after data transmit\n"
	       "\t-a cpus         Workers cpu affinity\n"
	       "\t-t              Use threads to start workers (instead of processes)\n"
	       "\t-S              Send stop signal to master process\n",
	       PROG_NAME, PROG_NAME);
}

// On the host's stack each connection is a file: the soft limit (often 1024)
// would fail accept4() with EMFILE. gbtcp's files don't count
static void
raise_nofile_limit(void)
{
	struct rlimit rl;

	if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
		rl.rlim_cur = rl.rlim_max;
		setrlimit(RLIMIT_NOFILE, &rl);
	}
}

int
main(int argc, char **argv)
{
	int rc, opt, nflag, tflag, port;
	int concurrency;
	char hostname[32];
	gtt_cpuset_t worker_cpus;

	tflag = 0;
	CPU_ZERO(&worker_cpus);
	concurrency = 0;
	assert(sizeof(union connection) == sizeof(uint64_t));
	nflag = 0;
	port = 80;
	while ((opt = getopt(argc, argv, "hvdp:lb:c:n:Ca:t")) != -1) {
		switch (opt) {
		case 'h':
			usage();
			return EXIT_SUCCESS;
		case 'v':
			printf("version: 0.5.1\n");
			return 0;
		case 'd':
			g_dflag = 1;
			break;
		case 'p':
			port = strtoul(optarg, NULL, 10);
			break;
		case 'l':
			g_lflag = 1;
			break;
		case 'b':
			g_backlog = strtoul(optarg, NULL, 10);
			break;
		case 'c':
			concurrency = strtoul(optarg, NULL, 10);
			if (concurrency < 1) {
				concurrency = 1;
			}
			break;
		case 'n':
			nflag = strtoul(optarg, NULL, 10);
			break;
		case 'C':
			g_Cflag = 1;
			break;
		case 'a':
			rc = gtt_cpuset_from_string(&worker_cpus, optarg);
			if (rc < 0) {
				gtt_die(-rc, "-a: Invalid cpu list");
			}
			break;
		case 't':
			tflag = 1;
			break;
		default:
			usage();
			return EXIT_FAILURE;
		}
	}
	if (nflag == 0) {
		nflag = INT_MAX;
	}
	raise_nofile_limit();
	g_addr.sin_family = AF_INET;
	g_addr.sin_port = htons(port);
	g_addr.sin_addr.s_addr = INADDR_ANY;
	if (g_lflag) {
		g_http_len = snprintf(g_http, sizeof(g_http),
				      "HTTP/1.0 200 OK\r\n"
				      "Server: %s\r\n"
				      "Content-Type: text/html\r\n"
				      "Connection: close\r\n"
				      "Content-Length: 2\r\n"
				      "\r\n"
				      "Hi",
				      PROG_NAME);
	} else {
		rc = gethostname(hostname, sizeof(hostname));
		if (rc) {
			gtt_die(errno, "gethostname() failed");
		}
		g_http_len = snprintf(g_http, sizeof(g_http),
				      "GET / HTTP/1.0\r\n"
				      "Host: %s\r\n"
				      "User-Agent: %s\r\n"
				      "\r\n",
				      hostname, PROG_NAME);
	}
	if (optind < argc) {
		rc = inet_aton(argv[optind], &g_addr.sin_addr);
		if (rc != 1) {
			gtt_die(0, "Invalid address: '%s'", argv[optind]);
		}
	} else {
		if (g_lflag == 0) {
			usage();
			gtt_die(0, "Address or '-l' flag must be specified");
		}
	}
	gtt_start_master(&worker_cpus, concurrency, PROG_NAME,
			 g_lflag ? port : 0, nflag, worker_loop,
			 tflag ? NULL : fork, sleep);
	return 0;
}
