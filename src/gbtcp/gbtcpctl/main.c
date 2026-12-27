// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/vector.h>

static struct gt_fd_context gt_fd_ctx;
static struct gt_cli_client gt_client;

GT_CLI_CLIENT_DEFINE_READLINE(ctl, &gt_client)

static int
gt_wait(void)
{
	int rc;

	rc = gt_fd_wait(NULL, &gt_fd_ctx, GT_NSEC_PER_SEC, NULL);
	// A signal that has a handler (readline's) only cuts the wait short
	if (rc < 0 && rc != -EINTR) {
		return rc;
	}
	return 0;
}

static int
gt_wait_idle(void)
{
	int rc;

	rc = 0;
	while (rc == 0 && gt_cli_client_is_busy(&gt_client)) {
		rc = gt_wait();
	}
	return rc;
}

// The command is the arguments
static int
gt_run_args(int argc, char **argv)
{
	int i, rc;
	char *input;
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	input = NULL;
	for (i = 1; i < argc; ++i) {
		if (input != NULL) {
			gt_str_addchar(alloc, &input, ' ');
		}
		gt_str_addcstr(alloc, &input, argv[i]);
	}

	rc = gt_cli_execute_command(&gt_client, input);
	gt_str_free(alloc, input);
	if (rc) {
		return rc;
	}

	return gt_wait_idle();
}

// Without a terminal, readline would echo every line it reads ahead of the
// replies: read a line only once the one before it is done
static int
gt_run_stdin(void)
{
	int rc;
	ssize_t len;
	size_t size;
	char *line;

	rc = 0;
	while (rc == 0 && !gt_client.clc_done) {
		line = NULL;
		size = 0;
		len = getline(&line, &size, stdin);
		if (len < 0) {
			free(line);
			break;
		}
		if (len > 0 && line[len - 1] == '\n') {
			line[len - 1] = '\0';
		}

		// Takes the line
		gt_cli_client_input(&gt_client, line);
		rc = gt_wait_idle();
	}

	return rc;
}

int
main(int argc, char **argv)
{
	int rc, ret;
	struct gt_allocator *alloc;

	gt_fd_context_init(&gt_fd_ctx);

	ret = 0;
	alloc = gt_get_user_allocator();
	rc = gt_cli_client_init(&gt_client, alloc, &gt_fd_ctx, NULL);
	if (rc) {
		ret = 1;
		goto out;
	}

	rc = gt_cli_client_connect(&gt_client);
	if (rc) {
		ret = 2;
		goto out;
	}

	if (argc > 1) {
		rc = gt_run_args(argc, argv);
	} else if (!isatty(STDIN_FILENO)) {
		rc = gt_run_stdin();
	} else {
		rc = gt_cli_client_readline_init(&gt_client, ctl);
		if (rc) {
			ret = 1;
			goto out;
		}

		while (rc == 0 && !gt_client.clc_done) {
			rc = gt_wait();
		}
	}
	if (rc) {
		ret = 2;
	}

	gt_cli_client_deinit(&gt_client);
	if (gt_client.clc_interactive) {
		printf("\n");
	}
out:
	return ret;
}
