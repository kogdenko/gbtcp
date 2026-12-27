// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/l2fwd/l2fwd.h>

#include <gbtcp/common/mm.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/worker.h>

#define gt_notice(...) \
	gt_logger_notice(gt_get_logger(gt_l2fwd_main, l2fwd_logger), \
			 ##__VA_ARGS__)
#define gt_err(...) \
	gt_logger_err(gt_get_logger(gt_l2fwd_main, l2fwd_logger), ##__VA_ARGS__)

struct gt_l2fwd_main *gt_l2fwd_main;

enum {
	GT_L2FWD_NEXT_OUTPUT,
	GT_L2FWD_NEXT_DROP,
};

static const char *const gt_l2fwd_nexts[] = {
	[GT_L2FWD_NEXT_OUTPUT] = "ethernet-output",
	[GT_L2FWD_NEXT_DROP] = "drop",
};

static struct gt_l2fwd_pair *
gt_l2fwd_get_pair(int in_ifindex)
{
	int i;
	struct gt_l2fwd_pair *pair;

	for (i = 0; i < gt_l2fwd_main->l2fwd_n_pairs; ++i) {
		pair = gt_l2fwd_main->l2fwd_pairs + i;
		if (pair->l2fwd_in_ifindex == in_ifindex) {
			return pair;
		}
	}
	return NULL;
}

// An out interface may be added after its pair, and deleted before it
static void
gt_l2fwd_on_interface(u8 is_add, struct gt_interface *ifp)
{
	int i;
	struct gt_l2fwd_pair *pair;

	if (ifp->if_is_host) {
		return;
	}
	for (i = 0; i < gt_l2fwd_main->l2fwd_n_pairs; ++i) {
		pair = gt_l2fwd_main->l2fwd_pairs + i;
		if (pair->l2fwd_out_ifindex != ifp->if_index) {
			continue;
		}
		if (is_add) {
			GT_WRITE_ONCE(pair->l2fwd_out_ifp, ifp);
		} else if (pair->l2fwd_out_ifp == ifp) {
			GT_WRITE_ONCE(pair->l2fwd_out_ifp, NULL);
		}
	}
}

static struct gt_interface_notify gt_l2fwd_notify = {
	.ifn_fn = gt_l2fwd_on_interface,
};

static int
gt_l2fwd_add_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	int rc, in_ifindex, out_ifindex;
	const char *in_ifname, *out_ifname;
	struct gt_cli_arg *arg;
	struct gt_interface *out_ifp;
	struct gt_l2fwd_pair *pair;

	in_ifname = NULL;
	out_ifname = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "in")) {
			in_ifname = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "out")) {
			out_ifname = arg->arg_value;
		}
	}

	assert(in_ifname != NULL);
	assert(out_ifname != NULL);

	if (gt_l2fwd_main->l2fwd_n_pairs == GT_L2FWD_PAIR_MAX) {
		return -ENOSPC;
	}

	rc = gt_sys_if_nametoindex(gt_l2fwd_logger(), in_ifname);
	if (rc < 0) {
		return rc;
	}
	in_ifindex = rc;

	rc = gt_sys_if_nametoindex(gt_l2fwd_logger(), out_ifname);
	if (rc < 0) {
		return rc;
	}
	out_ifindex = rc;

	out_ifp = gt_interface_get_by_index(out_ifindex, 0);
	if (out_ifp != NULL && out_ifp->if_dying) {
		out_ifp = NULL;
	}

	pair = gt_l2fwd_main->l2fwd_pairs + gt_l2fwd_main->l2fwd_n_pairs;
	pair->l2fwd_in_ifindex = in_ifindex;
	pair->l2fwd_out_ifindex = out_ifindex;
	pair->l2fwd_out_ifp = out_ifp;
	gt_l2fwd_main->l2fwd_n_pairs++;

	gt_notice("Forward %s -> %s", in_ifname, out_ifname);

	return 0;
}

int
gt_l2fwd_module_init(u8 module_id, void **puser)
{
	int rc;
	struct gt_l2fwd_main *mod;

	mod = gt_kmalloc(sizeof(*mod), 0);
	if (mod == NULL) {
		return -ENOMEM;
	}
	memset(mod, 0, sizeof(*mod));

	gt_l2fwd_main = mod;
	mod->l2fwd_module_id = module_id;
	mod->l2fwd_n_pairs = 0;

	gt_klogger_init(&mod->l2fwd_logger, "l2fwd");

	gt_main_cli_register_command("l2fwd add", gt_l2fwd_add_cli_handler,
				     NULL, "<in string> <out string>");

	// Before anything that fails: deinit takes it off
	gt_interface_notify_add(&gt_l2fwd_notify);

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, gt_l2fwd_node,
				     &mod->l2fwd_node_fn);
	if (rc) {
		gt_l2fwd_module_deinit(mod);
		return rc;
	}

	*puser = mod;
	return 0;
}

int
gt_l2fwd_module_postinit(void *mod)
{
	int rc;

	rc = GT_PACKET_NODE_REGISTER(
		.name = "l2fwd",
		.fn = &gt_l2fwd_main->l2fwd_node_fn,
		.nexts = gt_l2fwd_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_l2fwd_nexts),
		.before = "ethernet-input");
	if (rc < 0) {
		return rc;
	}
	return 0;
}

void
gt_l2fwd_module_deinit(void *user)
{
	struct gt_l2fwd_main *mod;

	mod = user;
	gt_interface_notify_del(&gt_l2fwd_notify);
	gt_klogger_deinit(&mod->l2fwd_logger);
	gt_kfree_internal(mod);
}

void
gt_l2fwd_module_worker_start(void *m)
{
	gt_l2fwd_main = m;
}

void
gt_l2fwd_module_worker_stop(void)
{
	// gt_l2fwd_main is the shared module object used by every service-thread
	// in this process; clearing it on a per-thread detach would break
	// siblings. It is set idempotently in worker_attach.
}

// In front of ethernet-input: a frame from an `in` interface goes out the
// paired one unchanged, the others go on to the stack
int
gt_l2fwd_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	struct gt_l2fwd_pair *pair;

	pair = gt_l2fwd_get_pair(pmd->pmd_ifp->if_index);
	if (pair == NULL) {
		return GT_PACKET_NODE_CONTINUE;
	}

	// Usable until a grace period ends, even if the interface is deleted
	pmd->pmd_out_ifp = GT_READ_ONCE(pair->l2fwd_out_ifp);
	if (pmd->pmd_out_ifp == NULL) {
		return GT_L2FWD_NEXT_DROP;
	}
	return GT_L2FWD_NEXT_OUTPUT;
}
