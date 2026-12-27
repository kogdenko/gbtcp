// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/worker.h>

static int
gt_packet_node_find(const char *name)
{
	int i;
	struct gt_kernel_main *kern;

	kern = gt_kernel_main;

	for (i = 0; i < kern->nr_packet_nodes; ++i) {
		if (!strcmp(kern->packet_nodes[i].pnd_name, name)) {
			return i;
		}
	}
	return -ENOENT;
}

int
gt_packet_node_register(const struct gt_packet_node_reg *reg)
{
	int i, j, rc;
	u8 index;
	struct gt_packet_node *node, *n;
	struct gt_kernel_main *kern;

	kern = gt_kernel_main;

	if (strlen(reg->name) >= GT_PACKET_NODE_NAME_MAX) {
		return -ENAMETOOLONG;
	}
	if (reg->nr_nexts > GT_PACKET_NODE_NR_NEXTS_MAX) {
		return -E2BIG;
	}
	if (gt_packet_node_find(reg->name) >= 0) {
		return -EEXIST;
	}
	if (kern->nr_packet_nodes == GT_ARRAY_SIZE(kern->packet_nodes)) {
		return -ENOSPC;
	}

	index = kern->nr_packet_nodes;
	node = kern->packet_nodes + index;
	for (i = 0; i < reg->nr_nexts; ++i) {
		rc = gt_packet_node_find(reg->nexts[i]);
		if (rc < 0) {
			return rc;
		}
		node->pnd_nexts[i] = rc;
	}
	node->pnd_nr_nexts = reg->nr_nexts;

	node->pnd_continue = GT_PACKET_NODE_NONE;
	if (reg->before != NULL) {
		rc = gt_packet_node_find(reg->before);
		if (rc < 0) {
			return rc;
		}
		node->pnd_continue = rc;
		for (i = 0; i < reg->nr_nexts; ++i) {
			if (node->pnd_nexts[i] == node->pnd_continue) {
				return -EINVAL;
			}
		}
	}
	node->pnd_fn = *reg->fn;
	gt_strzcpy(node->pnd_name, reg->name, sizeof(node->pnd_name));
	kern->nr_packet_nodes++;

	if (reg->before == NULL) {
		return index;
	}

	// Make sure the node is fully initialized before making it reachable
	// through the nexts, continues and input_graph below; otherwise, a
	// worker could follow the new index and run a zeroed pnd_fn.
	gt_smp_wmb();

	for (i = 0; i < kern->nr_packet_nodes; ++i) {
		if (i == index) {
			continue;
		}
		n = kern->packet_nodes + i;
		for (j = 0; j < n->pnd_nr_nexts; ++j) {
			if (n->pnd_nexts[j] == node->pnd_continue) {
				GT_WRITE_ONCE(n->pnd_nexts[j], index);
			}
		}
		if (n->pnd_continue == node->pnd_continue) {
			GT_WRITE_ONCE(n->pnd_continue, index);
		}
	}
	if (kern->input_graph == node->pnd_continue) {
		GT_WRITE_ONCE(kern->input_graph, index);
	}

	return index;
}

void
gt_pipeline_rx(struct gt_interface *ifp, struct dev_pkt *pkt)
{
	int next;
	u8 index;
	gt_module_packet_node_f fn, *fns;
	struct gt_packet_node *node;
	struct gt_packet_metadata pmd;
	struct gt_kernel_main *kern;

	kern = gt_kernel_main;
	fns = gt_current_thread.trd_packet_node_fns;

	gt_packet_metadata_init(&pmd, pkt->pkt_data, pkt->pkt_len);
	pmd.pmd_ifp = ifp;

	index = GT_READ_ONCE(kern->input_graph);
	for (;;) {
		node = kern->packet_nodes + index;
		fn = fns[index];
		if (fn == NULL) {
			fn = gt_worker_func_get(&node->pnd_fn);
			fns[index] = fn;
		}
		next = (*fn)(pkt, &pmd);
		if (next == GT_PACKET_NODE_CONSUME) {
			return;
		}
		if (next == GT_PACKET_NODE_CONTINUE) {
			index = GT_READ_ONCE(node->pnd_continue);
			assert(index != GT_PACKET_NODE_NONE);
		} else {
			assert(next >= 0 && next < node->pnd_nr_nexts);
			index = GT_READ_ONCE(node->pnd_nexts[next]);
		}
	}
}

// Append an already-registered handler to the tx flush callback list. Call
// from module_postinit.
int
gt_add_tx_callback(const struct gt_worker_func *fn)
{
	struct gt_kernel_main *kern;

	kern = gt_kernel_main;

	if (kern->n_tx_callbacks == GT_ARRAY_SIZE(kern->tx_callbacks)) {
		return -ENOSPC;
	}

	kern->tx_callbacks[kern->n_tx_callbacks] = *fn;
	kern->n_tx_callbacks++;
	return 0;
}

void
gt_worker_tx(void)
{
	int i;
	struct gt_kernel_main *kern;

	kern = gt_kernel_main;

	if (kern == NULL || gt_current_thread.trd_nr_modules == 0) {
		return;
	}

	for (i = kern->n_tx_callbacks - 1; i >= 0; --i) {
		GT_WORKER_FUNC_EXEC(&kern->tx_callbacks[i], tx);
	}
}
