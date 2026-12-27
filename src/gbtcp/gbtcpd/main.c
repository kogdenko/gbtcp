// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/cli.h>
#include <gbtcp/kernel/subr.h>
#include <gbtcp/kernel/worker.h>

static void
gt_print_usage(void)
{
	printf("gbtcpd [-h] [-a <cpu>] [-d] [-w <work-dir>] [-s <heap-size>]\n"
	       "       [-p <heap-page-size>]\n"
	       "Options:\n"
	       "-h:  Print this help\n"
	       "-a:  Set affinity (default: 0)\n"
	       "-d:  Daemonize\n"
	       "-w:  Directory of the heap (default: " GT_WORK_DIR_DEFAULT ")\n"
	       "-s:  Size of the heap (default: %luM)\n"
	       "-p:  Page size of the heap, a power of two from %luK to %luM\n"
	       "     (default: %luM)\n"
	       "Sizes take an optional K, M or G suffix\n",
	       (unsigned long)GT_MAIN_HEAP_SIZE_DEFAULT >> 20,
	       (unsigned long)GT_PAGE_SIZE_MIN >> 10,
	       (unsigned long)GT_PAGE_SIZE_MAX >> 20,
	       (unsigned long)GT_MAIN_HEAP_PAGE_SIZE_DEFAULT >> 20);
}

// A byte count with an optional K, M or G suffix
static int
gt_parse_size(const char *s, unsigned long *psize)
{
	int shift;
	unsigned long size;
	char *endptr;
	const char *unit;
	static const char units[] = "KMG";

	// strtoul() would take leading spaces and a minus sign
	if (!isdigit((unsigned char)*s)) {
		return -EINVAL;
	}

	errno = 0;
	size = strtoul(s, &endptr, 10);
	if (errno) {
		return -errno;
	}

	shift = 0;
	if (*endptr != '\0') {
		unit = strchr(units, toupper((unsigned char)*endptr));
		if (unit == NULL || endptr[1] != '\0') {
			return -EINVAL;
		}
		shift = 10 * (unit - units + 1);
	}

	if (size > (ULONG_MAX >> shift)) {
		return -ERANGE;
	}

	*psize = size << shift;
	return 0;
}

static u8 gt_done;

static void
gt_shutdown_handler(int signum)
{
	gt_done = 1;
}

int
main(int argc, char **argv)
{
	int rc, opt, daemonize, affinity;
	unsigned long heap_size, heap_page_size;
	const char *work_dir;

	daemonize = 0;
	affinity = 0;
	work_dir = GT_WORK_DIR_DEFAULT;
	heap_size = GT_MAIN_HEAP_SIZE_DEFAULT;
	heap_page_size = GT_MAIN_HEAP_PAGE_SIZE_DEFAULT;
	while ((opt = getopt(argc, argv, "ha:dw:s:p:")) != -1) {
		switch (opt) {
		case 'h':
			gt_print_usage();
			return 0;

		case 'a':
			affinity = strtoul(optarg, NULL, 10);
			break;

		case 'd':
			daemonize = 1;
			break;

		case 'w':
			work_dir = optarg;
			break;

		case 's':
			if (gt_parse_size(optarg, &heap_size)) {
				fprintf(stderr, "Invalid heap size '%s'\n",
					optarg);
				return EXIT_FAILURE;
			}
			break;

		case 'p':
			if (gt_parse_size(optarg, &heap_page_size)) {
				fprintf(stderr, "Invalid heap page size '%s'\n",
					optarg);
				return EXIT_FAILURE;
			}
			break;
		}
	}

	if (daemonize) {
		rc = gt_sys_daemon(gt_infra_logger(), 1, 1);
		assert(rc == 0);
		if (rc) {
			return EXIT_FAILURE;
		}
	}

	rc = gt_main_thread_init(work_dir, heap_size, heap_page_size,
				 !daemonize);
	if (rc) {
		return EXIT_FAILURE;
	}

	// Signals are blocked outside of ppoll() since gt_thread_init(), so the
	// handlers only interrupt the wait in gt_main_thread_poll()
	gt_sys_signal(gt_infra_logger(), SIGTERM, NULL, gt_shutdown_handler);
	gt_sys_signal(gt_infra_logger(), SIGINT, NULL, gt_shutdown_handler);

	if (affinity != -1) {
		gt_set_affinity(affinity);
	}

	// The interactive CLI is done on EOF or `quit`
	while (!gt_done && !gt_main_thread.cli_client.clc_done) {
		gt_main_thread_poll();
	}

	gt_main_thread_deinit();
	return 0;
}
