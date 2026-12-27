// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_CLI_H
#define GBTCP_COMMON_CLI_H

#include <gbtcp/common/fd.h>
#include <gbtcp/common/ip_addr.h>
#include <gbtcp/common/list.h>
#include <gbtcp/common/vector.h>

// API handlers take no user pointer: the program serving the CLI defines them
// around its gt_cli, then registers them with gt_api_reg_req_handler(cp,
// cli_completion) and gt_api_reg_req_handler(cp, cli_command_dump)
#define GT_CLI_SERVER_DEFINE_HANDLERS(cli) \
	static int gt__cli_completion_api_handler(struct gt_api_conn *cp, \
						  void *buf, u32 len) \
	{ \
		return gt_cli_completion_api_handler(cli, cp, buf, len); \
	} \
\
	static int gt__cli_command_dump_api_handler(struct gt_api_conn *cp, \
						    void *buf, u32 len) \
	{ \
		return gt_cli_command_dump_api_handler(cli, cp, buf, len); \
	}

// Neither do readline's callbacks: the program that owns the terminal defines
// them around its gt_cli_client, then hands them over with
// gt_cli_client_readline_init(client, name)
#define GT_CLI_CLIENT_DEFINE_READLINE(name, client) \
	static void gt__##name##_cli_input(char *input) \
	{ \
		gt_cli_client_input(client, input); \
	} \
\
	static char **gt__##name##_cli_completion(const char *text, \
						  int start, int end) \
	{ \
		return gt_cli_client_completion(client, text, start, end); \
	}

#define gt_cli_client_readline_init(client, name) \
	gt_cli__client_readline_init(client, gt__##name##_cli_input, \
				     gt__##name##_cli_completion)

struct gt_cli_context;
struct gt_cli_arg_desc;
struct gt_allocator;
struct gt_api_conn;
struct gt_logger;

struct gt_cli_arg {
	struct gt_dlist arg_link;

	const char *arg_name;
	void *arg_value;

	// Internal use
	struct gt_cli_arg_desc *arg_desc;
};

typedef int (*gt_cli_command_f)(void *ctx, struct gt_dlist *arg_head,
				void *udata);
typedef void *(*gt_cli_arg_parse_f)(struct gt_allocator *alloc,
				    const char *s);
typedef void (*gt_cli_arg_free_f)(struct gt_allocator *alloc, void *arg);

typedef void (*gt_cli_input_f)(char *input);
typedef char **(*gt_cli_completion_f)(const char *text, int start, int end);

struct gt_cli_node {
	char *nd_name;
	struct gt_cli_arg_desc *nd_args;

	struct gt_dlist nd_link;

	struct gt_dlist nd_child_link;
	struct gt_dlist nd_children;
	struct gt_cli_node *nd_parent;

	gt_cli_command_f nd_command_fn;
	void *nd_udata;
};

// Server side: the commands and the argument types they take
struct gt_cli {
	struct gt_allocator *cli_allocator;
	struct gt_cli_node cli_root;
	struct gt_dlist cli_arg_type_head;
};

// Client side: the terminal, a script, or a single command, talking to the
// server
struct gt_cli_client {
	struct gt_allocator *clc_allocator;
	struct gt_api_conn *clc_conn;
	struct gt_fd *clc_stdin_fd;
	struct gt_deferred_entry clc_deferred;
	// Lines waiting for the command in flight
	char **clc_lines;
	// The command in flight, without readline
	char *clc_input;
	char *clc_cache_path;
	char *clc_cache_input;
	char *clc_cache_match;
	u8 clc_interactive;
	u8 clc_printed;
	u8 clc_eof;
	// Set on `quit`, or on EOF once the lines before it have run
	u8 clc_done;
};

void gt_cli_init(struct gt_cli *cli, struct gt_allocator *alloc);

int gt_cli_register_command(struct gt_cli *cli, const char *path,
			    gt_cli_command_f command_fn, void *udata,
			    const char *arg_description);

int gt_cli_register_arg_type(struct gt_cli *cli, const char *arg_type_name,
			     gt_cli_arg_parse_f parse_fn,
			     gt_cli_arg_free_f free_fn);

int gt_cli_completion_api_handler(struct gt_cli *cli, struct gt_api_conn *cp,
				  void *buf, u32 len);
int gt_cli_command_dump_api_handler(struct gt_cli *cli, struct gt_api_conn *cp,
				    void *buf, u32 len);

void gt_cli_output3(struct gt_cli_context *ctx, u32 marker, char *output);
#define gt_cli_output(ctx, output) gt_cli_output3(ctx, ~0, output)

void gt_cli_printf3(struct gt_cli_context *ctx, u32 marker, const char *format,
		    ...) __attribute__((format(printf, 3, 4)));
#define gt_cli_printf(ctx, format, ...) \
	gt_cli_printf3(ctx, ~0, format, ##__VA_ARGS__)

struct gt_allocator *gt_cli_get_allocator(void *ctx);

#define gt_cli_str_addchar(ctx, s, ch) \
	gt_str_addchar(gt_cli_get_allocator(ctx), s, ch)
#define gt_cli_str_addcstr(ctx, s, cstr) \
	gt_str_addcstr(gt_cli_get_allocator(ctx), s, cstr)
#define gt_cli_str_printf(ctx, s, ...) \
	gt_str_printf(gt_cli_get_allocator(ctx), s, __VA_ARGS__)
#define gt_cli_str_free(ctx, s) gt_str_free(gt_cli_get_allocator(ctx), s)

int gt_cli_client_init(struct gt_cli_client *client, struct gt_allocator *alloc,
		       struct gt_fd_context *fd_ctx, struct gt_logger *logger);
int gt_cli__client_readline_init(struct gt_cli_client *client,
				 gt_cli_input_f input_fn,
				 gt_cli_completion_f completion_fn);
void gt_cli_client_deinit(struct gt_cli_client *client);
int gt_cli_client_connect(struct gt_cli_client *client);
u8 gt_cli_client_is_busy(struct gt_cli_client *client);
// Takes a line from malloc(3), or NULL on EOF: from readline, or from a caller
// reading the lines itself
void gt_cli_client_input(struct gt_cli_client *client, char *input);
char **gt_cli_client_completion(struct gt_cli_client *client, const char *text,
				int start, int end);
// Sends a command, if none is in flight; the replies come as the fds are
// waited on
int gt_cli_execute_command(struct gt_cli_client *client, char *input);

#endif // GBTCP_COMMON_CLI_H
