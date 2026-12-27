// SPDX-License-Identifier: LGPL-2.1-only

#include <tools/common/gtt_subr.h>
#include <tools/common/gtt_worker.h>
#include <socket/syscall.h>

#define PROG_NAME "gbtcp-aio-helloworld"

static int g_fd;
static int http_len;
static const char *http = "HTTP/1.0 200 OK\r\n"
			  "Server: " PROG_NAME "\r\n"
			  "Content-Type: text/html\r\n"
			  "Connection: close\r\n"
			  "Content-Length: 2\r\n"
			  "\r\n"
			  "Hi";

static void
read_handler(void *unused, int fd, short revents)
{
	int rc;
	struct iovec iov;

	if (revents & POLLIN) {
		rc = gt_aio_recvfrom(fd, &iov, 0, NULL, NULL);
		if (rc > 0) {
			gt_recvdrain(fd, rc);
			iov.iov_base = (char *)http;
			iov.iov_len = http_len;
			gt_send(fd, http, http_len, MSG_NOSIGNAL);
			gt_close(fd);
			return;
		}
		// EOF before the request: the client closed, wrk does it when it
		// stops. Unclosed, the socket would hold the client's port
		if (rc == 0 || gt_errno != EAGAIN) {
			gt_close(fd);
			return;
		}
	}
	if (revents & (POLLERR | POLLHUP)) {
		gt_close(fd);
	}
}

static void
accept_handler(void *unused, int fd, short revents)
{
	int rc, new_fd;

	rc = gt_accept4(fd, NULL, NULL, 0);
	if (rc > 0) {
		new_fd = rc;
		gt_aio_set(new_fd, read_handler);
	}
}

static void *
worker_loop(void *udata)
{
	struct gtt_worker *worker;

	worker = udata;
	gtt_set_affinity(worker->wrk_cpu);
	gt_aio_set(g_fd, accept_handler);
	while (!worker->wrk_done) {
		gt_poll(NULL, 0, GTT_WORKER_WAIT_MS);
	}
	return NULL;
}

static void
usage(void)
{
}

int
main(int argc, char **argv)
{
	int rc, fd, opt, port;
	struct sockaddr_in a;
	gtt_cpuset_t worker_cpus;

	port = 80;
	http_len = strlen(http);
	CPU_ZERO(&worker_cpus);
	while ((opt = getopt(argc, argv, "hp:la:")) != -1) {
		switch (opt) {
		case 'h':
			usage();
			return EXIT_SUCCESS;
		case 'p':
			port = strtoul(optarg, NULL, 10);
			break;
		case 'a':
			rc = gtt_cpuset_from_string(&worker_cpus, optarg);
			if (rc < 0) {
				gtt_die(-rc, "-a: Invalid cpu list");
			}
			break;
		}
	}
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = 0;
	a.sin_port = htons(port);
	rc = gt_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	if (rc < 0) {
		gtt_die(-rc, "gt_socket() failed");
	}
	fd = rc;
	rc = gt_bind(fd, (struct sockaddr *)&a, sizeof(a));
	if (rc < 0) {
		gtt_die(-rc, "gt_bind() failed");
	}
	rc = gt_listen(fd, 0);
	if (rc < 0) {
		gtt_die(-rc, "gt_listen() failed");
	}
	g_fd = fd;
	gtt_start_master(&worker_cpus, 0, PROG_NAME, port, INT_MAX, worker_loop,
			 gt_fork, gt_sleep);
	return EXIT_SUCCESS;
}
