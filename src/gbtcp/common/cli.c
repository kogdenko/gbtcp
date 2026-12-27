// SPDX-License-Identifier: LGPL-2.1-only

#include <stdio.h>
#include <stdlib.h>
#include <readline/history.h>
#include <readline/readline.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/cli.pb-c.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/list.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/vector.h>

#define GT_CLI_BUF_SIZE 8192

#define GT_CLI_REQUIRED (1 << 1)

#define GT_CLI_PROMPT "gbtcp> "

// GT_API_SERVER_DEFINE_HANDLER(), with the gt_cli the request is for
#define GT_CLI_DEFINE_API_HANDLER(snake_case, handler) \
	int gt_##snake_case##_api_handler(struct gt_cli *cli, \
					  struct gt_api_conn *cp, void *buf, \
					  u32 len) \
	{ \
		int rc; \
		void *rq; \
\
		rq = gt__##snake_case##__unpack( \
			&cp->cn_pbc_allocator.protobuf_allocator, len, buf); \
		if (rq == NULL) { \
			return -EINVAL; \
		} \
\
		rc = (*handler)(cli, cp, rq); \
		gt__##snake_case##__free_unpacked( \
			rq, &cp->cn_pbc_allocator.protobuf_allocator); \
\
		return rc; \
	}

struct gt_cli_arg_type {
	struct gt_dlist link;
	const char *name;
	gt_cli_arg_parse_f parse_fn;
	gt_cli_arg_free_f free_fn;
};

struct gt_cli_arg_desc {
	char *arg_name;

	u32 arg_flags;

	u8 arg_is_present;

	struct gt_cli_arg_type *arg_type;
};

struct gt_cli_context {
	struct gt_api_conn *client;
	void (*output)(struct gt_cli_context *ctx, u32 marker, char *output);
};

struct gt_allocator *
gt_cli_get_allocator(void *ctx)
{
	struct gt_cli_context *c = ctx;

	return c->client->cn_pbc_allocator.our_allocator;
}

static void
gt_cli_node_init(struct gt_cli_node *node)
{
	gt_dlist_init(&node->nd_children);
	node->nd_parent = NULL;
	node->nd_command_fn = NULL;
	node->nd_args = NULL;
}

static struct gt_cli_node *
gt_cli_get_child(struct gt_cli_node *parent, const char *name)
{
	size_t len;
	struct gt_cli_node *node, *child;

	child = NULL;
	len = strlen(name);

	GT_DLIST_FOREACH(node, &parent->nd_children, nd_child_link) {
		if (!strncmp(node->nd_name, name, len)) {
			if (child != NULL) {
				return NULL;
			}
			child = node;
		}
	}

	return child;
}

static void
gt_cli_del_branch(struct gt_cli *cli, struct gt_cli_node *branch)
{
	struct gt_cli_arg_desc *arg;
	struct gt_cli_node *child;

	while (gt_dlist_is_empty(&branch->nd_children)) {
		child = GT_DLIST_FIRST(&branch->nd_children, struct gt_cli_node,
				       nd_child_link);
		gt_cli_del_branch(cli, child);
	}

	GT_DLIST_REMOVE(branch, nd_child_link);
	gt_free_internal(cli->cli_allocator, branch->nd_name);

	GT_VEC_FOREACH_PTR(arg, branch->nd_args) {
		gt_free_internal(cli->cli_allocator, arg->arg_name);
	}
	gt_vec_free(cli->cli_allocator, branch->nd_args);

	gt_free_internal(cli->cli_allocator, branch);
}

static void
gt_cli_node_path_r(struct gt_cli *cli, char **res, struct gt_cli_node *node)
{
	if (node == &cli->cli_root) {
		return;
	}

	gt_cli_node_path_r(cli, res, node->nd_parent);
	if (*res != NULL) {
		gt_str_addchar(cli->cli_allocator, res, ' ');
	}
	gt_str_addcstr(cli->cli_allocator, res, node->nd_name);
}

static char *
gt_cli_node_path(struct gt_cli *cli, struct gt_cli_node *node)
{
	char *path;

	path = NULL;
	gt_cli_node_path_r(cli, &path, node);
	return path;
}

static void
gt_get_leafs(struct gt_dlist *leaf_head, struct gt_cli_node *parent)
{
	struct gt_cli_node *node;

	if (parent->nd_command_fn != NULL) {
		GT_DLIST_INSERT_HEAD(leaf_head, parent, nd_link);
	}

	GT_DLIST_FOREACH(node, &parent->nd_children, nd_child_link) {
		gt_get_leafs(leaf_head, node);
	}
}

static void
gt_cli_arg_help(void *ctx, struct gt_cli_arg_desc *arg, char **s)
{
	u8 required;

	required = GT_FLAG_ISSET(arg->arg_flags, GT_CLI_REQUIRED);

	gt_cli_str_addchar(ctx, s, ' ');

	gt_cli_str_addchar(ctx, s, required ? '<' : '[');
	gt_cli_str_addcstr(ctx, s, arg->arg_name);
	if (arg->arg_type != NULL) {
		gt_cli_str_printf(ctx, s, " <%s>", arg->arg_type->name);
	}
	gt_cli_str_addchar(ctx, s, required ? '>' : ']');
}

static void
gt_cli_output_help(struct gt_cli *cli, struct gt_cli_context *ctx,
		   struct gt_cli_node *node)
{
	int len;
	char *path, *s;
	struct gt_dlist leaf_head;
	struct gt_cli_arg_desc *arg;
	struct gt_cli_node *leaf;

	gt_dlist_init(&leaf_head);
	gt_get_leafs(&leaf_head, node);

	len = 0;
	GT_DLIST_FOREACH(leaf, &leaf_head, nd_link) {
		path = gt_cli_node_path(cli, leaf);
		len = GT_MAX(len, gt_str_len(path));
		gt_str_free(cli->cli_allocator, path);
	}

	GT_DLIST_FOREACH(leaf, &leaf_head, nd_link) {
		s = NULL;
		path = gt_cli_node_path(cli, leaf);
		if (path != NULL) {
			gt_cli_str_printf(ctx, &s, "%-*s", len, path);
		}

		GT_VEC_FOREACH_PTR(arg, leaf->nd_args) {
			gt_cli_arg_help(ctx, arg, &s);
		}
		gt_cli_str_addchar(ctx, &s, '\n');

		gt_str_free(cli->cli_allocator, path);
		gt_cli_output(ctx, s);
	}
}

struct gt_cli_node *
gt_cli_new_node(struct gt_cli *cli, const char *name,
		struct gt_cli_node *parent)
{
	struct gt_cli_node *node;

	node = gt_memalign(cli->cli_allocator, sizeof(*node), sizeof(void *),
			   0);
	if (node == NULL) {
		return NULL;
	}

	node->nd_name = gt_strdup(cli->cli_allocator, name);
	if (node->nd_name == NULL) {
		gt_free_internal(cli->cli_allocator, node);
		return NULL;
	}

	gt_cli_node_init(node);

	node->nd_parent = parent;
	GT_DLIST_INSERT_HEAD(&parent->nd_children, node, nd_child_link);

	return node;
}

static struct gt_cli_arg_desc *
gt_cli_get_arg(struct gt_cli_arg_desc *args, const char *name)
{
	struct gt_cli_arg_desc *arg;

	GT_VEC_FOREACH_PTR(arg, args) {
		if (!strcmp(arg->arg_name, name)) {
			return arg;
		}
	}

	return NULL;
}

static struct gt_cli_arg_type *
gt_cli_get_arg_type(struct gt_cli *cli, const char *arg_type_name)
{
	struct gt_cli_arg_type *arg_type;

	GT_DLIST_FOREACH(arg_type, &cli->cli_arg_type_head, link) {
		if (!strcmp(arg_type->name, arg_type_name)) {
			return arg_type;
		}
	}

	return NULL;
}

static void *
gt_cli_parse_string(struct gt_allocator *alloc, const char *s)
{
	return gt_strdup(alloc, s);
}

static void *
gt_cli_parse_u32(struct gt_allocator *alloc, const char *s)
{
	u32 res;
	unsigned long long d;
	char *endptr;

	d = strtoull(s, &endptr, 10);
	if (*endptr != '\0' || d > UINT32_MAX) {
		return NULL;
	} else {
		res = d;
		return gt_memdup(alloc, &res, sizeof(res));
	}
}

static void *
gt_cli_parse_ip4_address(struct gt_allocator *alloc, const char *s)
{
	int rc;
	struct gt_ip_addr addr;

	rc = gt_ip_addr_parse(AF_INET, &addr, s);
	if (rc == 0) {
		return gt_memdup(alloc, &addr, sizeof(addr));
	} else {
		return NULL;
	}
}

static void *
gt_cli_parse_ip4_prefix(struct gt_allocator *alloc, const char *s)
{
	int rc;
	long len;
	char buf[128];
	char *sep, *endptr;
	struct gt_ip_prefix pfx;

	gt_strzcpy(buf, s, sizeof(buf));
	sep = strchr(buf, '/');
	if (sep == NULL) {
		pfx.len = 32;
	} else {
		*sep = '\0';
		len = strtoul(sep + 1, &endptr, 10);
		if (len > 32) {
			return NULL;
		}
		pfx.len = len;
	}

	rc = gt_ip_addr_parse(AF_INET, &pfx.addr, buf);
	if (rc == 0) {
		return gt_memdup(alloc, &pfx, sizeof(pfx));
	} else {
		return NULL;
	}
}

static char *
gt_cli_skip_spaces(char *s)
{
	while (*s != '\0' && strchr(" \r\n\t", *s) != NULL) {
		++s;
	}
	return s;
}

char *
gt_cli_get_token(char *s, char **token)
{
	char *e;

	e = s = gt_cli_skip_spaces(s);
	while (isalnum(*e) || *e == '-' || *e == '_') {
		++e;
	}

	*token = e == s ? NULL : s;

	return e;
}

static char *
gt_cli_parse_arg(struct gt_cli *cli, char *s, struct gt_cli_arg_desc *arg)
{
	char left, *nam, *nam_end, *val, *val_end;

	s = gt_cli_skip_spaces(s);
	if (*s == '\0') {
		return s;
	}

	if (strchr("<[", *s) == NULL) {
		return NULL;
	}
	left = *s;
	++s;

	s = gt_cli_get_token(s, &nam);
	if (nam == NULL) {
		return NULL;
	}
	nam_end = s;

	s = gt_cli_get_token(s, &val);
	val_end = s;

	s = gt_cli_skip_spaces(s);
	if (left == '[' && *s == ']') {
		arg->arg_flags = 0;
	} else if (left == '<' && *s == '>') {
		arg->arg_flags = GT_CLI_REQUIRED;
	} else {
		return NULL;
	}

	if (val != NULL) {
		*val_end = '\0';
		arg->arg_type = gt_cli_get_arg_type(cli, val);
		if (arg->arg_type == NULL) {
			return NULL;
		}
	}

	arg->arg_name = gt_strndup(cli->cli_allocator, nam, nam_end - nam);

	return s + 1;
}

int
gt_cli_node_parse_arg_description(struct gt_cli *cli, struct gt_cli_node *node,
				  const char *desc)
{
	int rc;
	char buf[GT_CLI_BUF_SIZE], *s;
	struct gt_cli_arg_desc arg;

	gt_strzcpy(buf, desc, sizeof(buf));
	s = buf;

	do {
		arg.arg_name = NULL;
		arg.arg_type = NULL;
		arg.arg_is_present = 0;

		s = gt_cli_parse_arg(cli, s, &arg);
		if (s == NULL) {
			return -EINVAL;
		}

		if (arg.arg_name == NULL) {
			break;
		}

		rc = gt_vec_add(cli->cli_allocator, node->nd_args, arg);
		if (rc) {
			gt_free_internal(cli->cli_allocator, arg.arg_name);
			return rc;
		}
	} while (*s != '\0');

	return 0;
}

int
gt_cli_register_command(struct gt_cli *cli, const char *path,
			gt_cli_command_f command_fn, void *udata,
			const char *arg_description)
{
	int rc;
	char *s;
	char buf[GT_CLI_BUF_SIZE];
	struct gt_cli_node *parent, *node, *branch;

	branch = NULL;
	parent = node = &cli->cli_root;
	gt_strzcpy(buf, path, sizeof(buf));

	for (s = strtok(buf, " "); s != NULL; s = strtok(NULL, " ")) {
		node = gt_cli_get_child(parent, s);
		if (node == NULL) {
			node = gt_cli_new_node(cli, s, parent);
			if (node == NULL) {
				rc = -ENOMEM;
				goto err;
			}

			if (branch != NULL) {
				branch = node;
			}
		}

		parent = node;
	}

	if (node->nd_command_fn != NULL) {
		rc = -EEXIST;
		goto err;
	}

	if (!gt_dlist_is_empty(&node->nd_children)) {
		rc = -EBUSY;
		goto err;
	}

	node->nd_command_fn = command_fn;
	node->nd_udata = udata;
	rc = gt_cli_node_parse_arg_description(cli, node, arg_description);
	if (rc) {
		goto err;
	}

	return 0;

err:
	if (branch != NULL) {
		gt_cli_del_branch(cli, branch);
	}
	return rc;
}

int
gt_cli_register_arg_type(struct gt_cli *cli, const char *arg_type_name,
			 gt_cli_arg_parse_f parse_fn, gt_cli_arg_free_f free_fn)
{
	struct gt_cli_arg_type *arg_type;

	arg_type = gt_cli_get_arg_type(cli, arg_type_name);
	if (arg_type != NULL) {
		return -EEXIST;
	}

	arg_type = gt_memalign(cli->cli_allocator, sizeof(*arg_type),
			       sizeof(void *), 0);
	if (arg_type == NULL) {
		return -ENOMEM;
	}

	arg_type->name = arg_type_name;

	arg_type->parse_fn = parse_fn;
	arg_type->free_fn = free_fn;

	GT_DLIST_INSERT_TAIL(&cli->cli_arg_type_head, arg_type, link);

	return 0;
}

static int
gt_cli_completion(struct gt_cli *cli, struct gt_api_conn *cp, char *path,
		  char *input, char ***res)
{
	int len;
	char *s, **matches;
	struct gt_cli_arg_desc *arg;
	struct gt_cli_node *parent, *node;

	*res = NULL;
	parent = &cli->cli_root;

	for (s = strtok(path, " "); s != NULL; s = strtok(NULL, " ")) {
		node = gt_cli_get_child(parent, s);
		if (node == NULL) {
			break;
		}
		parent = node;
	}

	matches = NULL;
	len = strlen(input);

	GT_DLIST_FOREACH(node, &parent->nd_children, nd_child_link) {
		if (!strncmp(node->nd_name, input, len)) {
			s = gt_pbc_strdup(cp, node->nd_name);
			if (s != NULL) {
				gt_vec_add(cp->cn_pbc_allocator.our_allocator,
					   matches, s);
			}
		}
	}

	GT_VEC_FOREACH_PTR(arg, parent->nd_args) {
		if (!strncmp(arg->arg_name, input, len)) {
			s = gt_pbc_strdup(cp, arg->arg_name);
			if (s != NULL) {
				gt_vec_add(cp->cn_pbc_allocator.our_allocator,
					   matches, s);
			}
		}
	}

	*res = matches;
	return 0;
}

static void
gt_cli_Invalid_input(struct gt_cli_context *ctx, u32 marker)
{
	gt_cli_printf3(ctx, marker, "Invalid input detected at '^' marker\n");
}

static void
gt_cli_Incomplete_command(struct gt_cli_context *ctx)
{
	gt_cli_printf(ctx, "Incomplete command\n");
}

static void
gt_cli_Error(struct gt_cli_context *ctx, u32 errnum)
{
	gt_cli_printf(ctx, "Error: %s\n", strerror(errnum));
}

static int
gt_cli_command3(struct gt_cli *cli, struct gt_cli_context *ctx,
		const char *input, char *input_buf)
{
	int rc;
	char *s;
	struct gt_dlist arg_head;
	struct gt_cli_arg_desc *arg;
	struct gt_cli_arg *a;
	struct gt_cli_node *node, *child;

	gt_dlist_init(&arg_head);
	node = &cli->cli_root;

	for (s = strtok(input_buf, " "); s != NULL; s = strtok(NULL, " ")) {
		if (!strcmp(s, "?")) {
			gt_cli_output_help(cli, ctx, node);
			return 0;
		}

		if (node->nd_command_fn != NULL) {
			break;
		}

		child = gt_cli_get_child(node, s);
		if (child == NULL) {
			break;
		}

		node = child;
	}

	if (node->nd_command_fn == NULL) {
		if (s == NULL) {
			gt_cli_Incomplete_command(ctx);
		} else {
			gt_cli_Invalid_input(ctx, s - input_buf);
		}
		return 0;
	}

	for (; s != NULL; s = strtok(NULL, " ")) {
		arg = gt_cli_get_arg(node->nd_args, s);
		if (arg == NULL) {
			gt_cli_Invalid_input(ctx, s - input_buf);
			return 0;
		}

		a = gt_memalign(cli->cli_allocator, sizeof(*a), sizeof(void *),
				0);
		if (a == NULL) {
			gt_cli_Error(ctx, ENOMEM);
			goto out;
		}

		a->arg_name = arg->arg_name;
		a->arg_desc = arg;
		arg->arg_is_present = 1;
		a->arg_value = NULL;
		GT_DLIST_INSERT_TAIL(&arg_head, a, arg_link);

		if (arg->arg_type != NULL) {
			s = strtok(NULL, " ");
			if (s == NULL) {
				gt_cli_Incomplete_command(ctx);
				goto out;
			}

			a->arg_value = (*arg->arg_type->parse_fn)(
				cli->cli_allocator, s);
			if (a->arg_value == NULL) {
				gt_cli_Invalid_input(ctx, s - input_buf);
				goto out;
			}
		}
	}

	GT_VEC_FOREACH_PTR(arg, node->nd_args) {
		if (GT_FLAG_ISSET(arg->arg_flags, GT_CLI_REQUIRED) &&
		    arg->arg_is_present == 0) {
			gt_cli_printf(ctx, "Missing \"%s\" argument\n",
				      arg->arg_name);
			goto out;
		}
	}

	rc = (node->nd_command_fn)(ctx, &arg_head, node->nd_udata);
	if (rc < 0) {
		gt_cli_Error(ctx, -rc);
	}

out:
	while (!gt_dlist_is_empty(&arg_head)) {
		a = GT_DLIST_FIRST(&arg_head, struct gt_cli_arg, arg_link);
		GT_DLIST_REMOVE(a, arg_link);

		arg = a->arg_desc;
		arg->arg_is_present = 0;
		if (a->arg_value != NULL) {
			(*arg->arg_type->free_fn)(cli->cli_allocator,
						  a->arg_value);
		}
		gt_free_internal(cli->cli_allocator, a);
	}

	return 0;
}

static int
gt_cli_command(struct gt_cli *cli, struct gt_cli_context *ctx,
	       const char *input)
{
	int rc;
	char *input_buf;

	input_buf = gt_strdup(cli->cli_allocator, input);
	if (input_buf == NULL) {
		return -ENOMEM;
	}
	rc = gt_cli_command3(cli, ctx, input, input_buf);
	gt_free_internal(cli->cli_allocator, input_buf);
	return rc;
}

static void
gt__cli_output3(struct gt_cli_context *ctx, u32 marker, char *output)
{
	Gt__CliCommandDetails *rp;

	rp = gt_api_alloc_details(ctx->client, rp, cli_command);
	if (rp == NULL) {
		return;
	}

	rp->output = output;
	rp->marker = marker;

	gt_api_send_details(ctx->client, rp, cli_command);
}

void
gt_cli_output3(struct gt_cli_context *ctx, u32 marker, char *output)
{
	(*ctx->output)(ctx, marker, output);
}

void
gt_cli_printf3(struct gt_cli_context *ctx, u32 marker, const char *format, ...)
{
	va_list ap;
	char *s;

	s = NULL;
	va_start(ap, format);
	gt_str_vprintf(gt_cli_get_allocator(ctx), &s, format, ap);
	va_end(ap);

	gt_cli_output3(ctx, marker, s);
}

static int
gt_cli_completion_handler(struct gt_cli *cli, struct gt_api_conn *cp,
			  Gt__CliCompletion *rq)
{
	int rc;
	char **matches;
	Gt__CliCompletionReply *rp;

	rc = gt_cli_completion(cli, cp, rq->path, rq->input, &matches);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, cli_completion);
	if (rp == NULL) {
		return -ENOMEM;
	}

	rp->n_matches = gt_vec_size(matches);
	rp->matches = matches;

	return gt_api_send_reply(cp, rp, cli_completion);
}

GT_CLI_DEFINE_API_HANDLER(cli_completion, gt_cli_completion_handler)

static int
gt_cli_command_dump_handler(struct gt_cli *cli, struct gt_api_conn *cp,
			    Gt__CliCommandDump *rq)
{
	int rc;
	struct gt_cli_context context;

	context.output = gt__cli_output3;
	context.client = cp;

	rc = gt_cli_command(cli, &context, rq->input);
	return rc;
}

GT_CLI_DEFINE_API_HANDLER(cli_command_dump, gt_cli_command_dump_handler)

static int
gt_test_echo_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	u32 i, n;
	char *data, *tmp;
	struct gt_cli_arg *arg;

	n = 1;
	data = "";

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "data")) {
			data = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "n")) {
			n = *(u32 *)arg->arg_value;
		}
	}

	for (i = 0; i < n; ++i) {
		tmp = NULL;
		gt_cli_str_printf(ctx, &tmp, "%s\n", data);
		gt_cli_output(ctx, tmp);
	}

	return 0;
}

void
gt_cli_init(struct gt_cli *cli, struct gt_allocator *alloc)
{
	cli->cli_allocator = alloc;

	gt_cli_node_init(&cli->cli_root);

	gt_dlist_init(&cli->cli_arg_type_head);

	gt_cli_register_arg_type(cli, "string", gt_cli_parse_string,
				 gt_free_internal);
	gt_cli_register_arg_type(cli, "u32", gt_cli_parse_u32,
				 gt_free_internal);
	gt_cli_register_arg_type(cli, "ip4-address", gt_cli_parse_ip4_address,
				 gt_free_internal);
	gt_cli_register_arg_type(cli, "ip4-prefix", gt_cli_parse_ip4_prefix,
				 gt_free_internal);

	gt_cli_register_command(cli, "test echo", gt_test_echo_cli_handler,
				NULL, "<data string> [n u32]");
}

// Client side
static void
gt_cli_client_print_error(int rc)
{
	if (rc < 0) {
		fprintf(stderr, "Transport error: %s\n", strerror(-rc));
	} else {
		fprintf(stderr, "Command failed: %s\n", strerror(rc));
	}
}

static void
gt_cli_client_line(struct gt_cli_client *client, char *input)
{
	if (strlen(input) == 0) {
		return;
	}

	if (client->clc_interactive) {
		add_history(input);
	}

	if (!strcmp(input, "quit") || !strcmp(input, "exit") ||
	    !strcmp(input, "q")) {
		client->clc_done = 1;
	} else {
		gt_cli_execute_command(client, input);
	}
}

// The conn takes one command at a time: the lines that come while one runs
// wait for it, and so does EOF
static void
gt_cli_client_next(struct gt_cli_client *client)
{
	char *input;

	while (!client->clc_done && !gt_cli_client_is_busy(client) &&
	       !gt_vec_is_empty(client->clc_lines)) {
		input = client->clc_lines[0];
		gt_vec_pop_front(client->clc_allocator, client->clc_lines, 1);
		gt_cli_client_line(client, input);
		gt_sys_free(input);
	}

	if (client->clc_eof && !gt_cli_client_is_busy(client) &&
	    gt_vec_is_empty(client->clc_lines)) {
		client->clc_done = 1;
	}
}

static void
gt_cli_client_next_deferred(struct gt_deferred_entry *de)
{
	struct gt_cli_client *client;

	client = container_of(de, struct gt_cli_client, clc_deferred);
	gt_cli_client_next(client);
}

// A reply handler runs with the conn still busy: the next line has to wait
// until the reply is done with
static void
gt_cli_client_defer_next(struct gt_cli_client *client)
{
	gt_deferred_add(client->clc_conn->cn_fd_ctx, &client->clc_deferred,
			gt_cli_client_next_deferred);
}

void
gt_cli_client_input(struct gt_cli_client *client, char *input)
{
	int rc;

	if (input == NULL) {
		// EOF
		client->clc_eof = 1;
		if (client->clc_stdin_fd != NULL) {
			gt_fd_clear(client->clc_conn->cn_fd_ctx,
				    client->clc_stdin_fd, POLLIN);
		}
	} else {
		rc = gt_vec_add(client->clc_allocator, client->clc_lines, input);
		if (rc) {
			gt_sys_free(input);
		}
	}

	gt_cli_client_next(client);
}

static int
gt_cli_stdin_handler(void *udata, short events)
{
	rl_callback_read_char();
	return 0;
}

int
gt_cli_client_init(struct gt_cli_client *client, struct gt_allocator *alloc,
		   struct gt_fd_context *fd_ctx, struct gt_logger *logger)
{
	// Runs both attached (the controller's own interactive CLI, passing
	// gt_get_kern_allocator()) and unattached (gbtcpctl, passing
	// gt_get_user_allocator()) — the caller is the one who knows which side
	// it's on.
	client->clc_conn = gt_api_conn_alloc(alloc, fd_ctx);
	if (client->clc_conn == NULL) {
		return -ENOMEM;
	}
	gt_api_conn_set_logger(client->clc_conn, logger);
	client->clc_allocator = alloc;
	client->clc_stdin_fd = NULL;
	gt_deferred_init(&client->clc_deferred);
	client->clc_lines = NULL;
	client->clc_input = NULL;
	client->clc_cache_path = NULL;
	client->clc_cache_input = NULL;
	client->clc_cache_match = NULL;
	client->clc_interactive = 0;
	client->clc_printed = 0;
	client->clc_eof = 0;
	client->clc_done = 0;

	return 0;
}

int
gt_cli__client_readline_init(struct gt_cli_client *client,
			     gt_cli_input_f input_fn,
			     gt_cli_completion_f completion_fn)
{
	int rc;
	struct gt_fd_context *fd_ctx;

	fd_ctx = client->clc_conn->cn_fd_ctx;

	rl_initialize();

	rl_attempted_completion_function = completion_fn;
	rl_completion_append_character = '\0';
	rl_bind_key('\t', rl_complete);

	rl_callback_handler_install(GT_CLI_PROMPT, input_fn);
	client->clc_interactive = 1;

	rc = gt_fd_add(fd_ctx, STDIN_FILENO, NULL, gt_cli_stdin_handler,
		       &client->clc_stdin_fd);
	if (rc == 0) {
		gt_fd_set(fd_ctx, client->clc_stdin_fd, POLLIN);
	}

	return rc;
}

void
gt_cli_client_deinit(struct gt_cli_client *client)
{
	char **line;

	gt_deferred_cancel(&client->clc_deferred);
	GT_VEC_FOREACH_PTR(line, client->clc_lines) {
		gt_sys_free(*line);
	}
	gt_vec_free(client->clc_allocator, client->clc_lines);
	gt_sys_free_safe(client->clc_input);

	if (client->clc_interactive) {
		rl_deprep_terminal();
	}
}

int
gt_cli_client_connect(struct gt_cli_client *client)
{
	int rc;

	if (gt_api_conn_is_opened(client->clc_conn)) {
		return 0;
	}

	rc = gt_api_client_connect(client->clc_conn, GT_API_SOCK_PATH);
	if (rc < 0) {
		gt_cli_client_print_error(rc);
	}

	return rc;
}

u8
gt_cli_client_is_busy(struct gt_cli_client *client)
{
	return gt_api_conn_is_busy(client->clc_conn);
}

static int
gt_cli_completion_reply(struct gt_api_conn *cp, void *udata, u32 errnum,
			void *rp0)
{
	int i, j, len, rows, cols;
	struct gt_cli_client *client;
	Gt__CliCompletionReply *rp;

	client = udata;
	rp = rp0;

	// A line may have come while the completion was in flight
	gt_cli_client_defer_next(client);

	if (rp == NULL || rp->n_matches == 0) {
		return 0;
	}

	if (rp->n_matches == 1) {
		client->clc_cache_match = strdup(rp->matches[0]);
	}

	len = 0;
	for (i = 0; i < rp->n_matches; ++i) {
		len = GT_MAX(len, strlen(rp->matches[i]));
	}

	len += 2;

	rl_get_screen_size(&rows, &cols);

	for (i = 0, j = 0; i < rp->n_matches; ++i) {
		if (j == 0) {
			printf("\n");
		}
		j++;
		if (j == cols / len) {
			j = 0;
		}

		printf("%-*s", len, rp->matches[i]);
	}

	printf("\n");
	rl_on_new_line();
	rl_redisplay();

	return 0;
}

char **
gt_cli_client_completion(struct gt_cli_client *client, const char *text,
			 int start, int end)
{
	int rc;
	char **res;
	Gt__CliCompletion *rq;
	char *path, *input;
	struct gt_logger *logger;
	struct gt_api_conn *cp;

	cp = client->clc_conn;
	logger = cp->cn_logger;

	rl_attempted_completion_over = 1;

	rc = gt_cli_client_connect(client);
	if (rc) {
		return NULL;
	}

	path = gt_sys_strndup(logger, rl_line_buffer, start);
	if (path == NULL) {
		return NULL;
	}
	input = gt_sys_strndup(logger, text, end - start);
	if (input == NULL) {
		gt_sys_free(path);
		return NULL;
	}

	if (client->clc_cache_path != NULL &&
	    client->clc_cache_input != NULL &&
	    client->clc_cache_match != NULL &&
	    !strcmp(path, client->clc_cache_path) &&
	    !strcmp(input, client->clc_cache_input)) {
		gt_sys_free(path);
		gt_sys_free(input);

		// readline frees the returned array and its elements with
		// free(): they must come from the system allocator.
		res = gt_sys_malloc(logger, 2 * sizeof(char *));
		if (res == NULL) {
			return NULL;
		}

		res[0] = gt_sys_strdup(logger, client->clc_cache_match);
		if (res[0] == NULL) {
			gt_sys_free(res);
			return NULL;
		}
		res[1] = NULL;
		return res;
	}

	gt_sys_free_safe(client->clc_cache_path);
	gt_sys_free_safe(client->clc_cache_input);
	gt_sys_free_safe(client->clc_cache_match);
	client->clc_cache_path = path;
	client->clc_cache_input = input;

	if (gt_api_conn_is_busy(cp)) {
		// A completion is already in flight (tab hit again before the
		// reply landed); the conn takes one request at a time, so
		// this one is dropped rather than queued.
		return NULL;
	}

	rq = gt_api_alloc_request(cp, rq, cli_completion);
	if (rq == NULL) {
		return NULL;
	}

	rq->path = gt_pbc_strdup(cp, client->clc_cache_path);
	rq->input = gt_pbc_strdup(cp, client->clc_cache_input);
	if (rq->path == NULL || rq->input == NULL) {
		gt_api_free_request(cp, rq, cli_completion);
		return NULL;
	}

	rc = gt_api_send_request(cp, rq, cli_completion,
				 gt_cli_completion_reply, client);
	if (rc < 0) {
		gt_cli_client_print_error(rc);
	}

	return NULL;
}

static void
gt_cli_print_marker(struct gt_cli_client *client, u32 marker)
{
	u32 off;
	int i, rows, cols;

	if (client->clc_interactive) {
		// Under the input, which follows the prompt
		rl_get_screen_size(&rows, &cols);

		off = sizeof(GT_CLI_PROMPT) - 1 + marker;
		if (off > cols) {
			return;
		}
	} else {
		// Nothing shows the input but this
		if (client->clc_input == NULL) {
			return;
		}
		fprintf(stdout, "%s\n", client->clc_input);

		off = marker;
	}

	for (i = 0; i < off; ++i) {
		fprintf(stdout, " ");
	}
	fprintf(stdout, "^\n");
}

static int
gt_cli_command_details(struct gt_api_conn *cp, void *udata, u32 errnum,
		       void *rp0)
{
	struct gt_cli_client *client;
	Gt__CliCommandDetails *rp;

	client = udata;
	rp = rp0;
	if (rp != NULL && strlen(rp->output)) {
		if (client->clc_interactive && client->clc_printed == 0) {
			rl_set_prompt("");
			rl_redisplay();
		}

		if (rp->marker != ~0) {
			gt_cli_print_marker(client, rp->marker);
		}

		fprintf(stdout, "%s", rp->output);
		fflush(stdout);

		client->clc_printed = 1;
	}

	if (errnum != 0 && errnum != EAGAIN) {
		gt_cli_client_print_error(errnum);
	}

	if (errnum) {
		// The last reply: the command is done
		if (client->clc_interactive && client->clc_printed) {
			rl_set_prompt(GT_CLI_PROMPT);
			rl_redisplay();
		}
		client->clc_printed = 0;
		gt_sys_free_safe(client->clc_input);
		gt_cli_client_defer_next(client);
	}

	return 0;
}

int
gt_cli_execute_command(struct gt_cli_client *client, char *input)
{
	int rc;
	Gt__CliCommandDump *rq;
	struct gt_api_conn *cp;

	cp = client->clc_conn;

	if (gt_api_conn_is_busy(cp)) {
		return -EBUSY;
	}

	rc = gt_cli_client_connect(client);
	if (rc) {
		return rc;
	}

	rq = gt_api_alloc_dump(cp, rq, cli_command);
	if (rq == NULL) {
		return -ENOMEM;
	}

	rq->input = gt_pbc_strdup(cp, input);
	if (rq->input == NULL) {
		gt_api_free_dump(cp, rq, cli_command);
		return -ENOMEM;
	}

	rc = gt_api_send_dump(cp, rq, cli_command, gt_cli_command_details,
			      client);
	if (rc) {
		gt_cli_client_print_error(rc);
		return rc;
	}

	if (!client->clc_interactive) {
		// For the marker: without a prompt, no line on the screen has it
		client->clc_input = gt_sys_strdup(cp->cn_logger, input);
	}

	return 0;
}
