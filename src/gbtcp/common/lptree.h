// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_LPTREE_H
#define GBTCP_COMMON_LPTREE_H

#include <gbtcp/common/list.h>
#include <gbtcp/common/types.h>

struct lptree_node;
struct gt_allocator;

// Frees an emptied node, allocated from lpt_allocator, once lptree_search()
// can no longer be walking it. The list at the start of the node is free to
// queue it on
typedef void (*lptree_free_f)(struct gt_dlist *node);

// A child slot in a node holds either a struct lptree_node * or a struct
// lptree_rule *. Both have a u8 type tag at the same offset, right after the
// list that is their first field, so they can be told apart.
#define LPTREE_NODE 1
#define LPTREE_RULE 2

struct lptree_rule {
	// First field: doubles as the RCU-free queue node (gt_free_rcu) once
	// the rule is deleted.
	struct gt_dlist lpr_list;
	u8 lpr_type;
	struct lptree_node *lpr_parent;
	uint32_t lpr_key;
	uint8_t lpr_key_rem;
	uint8_t lpr_depth;
	uint8_t lpr_depth_rem;
};

struct lptree {
	struct lptree_node *lpt_root;
	struct gt_allocator *lpt_allocator;
	lptree_free_f lpt_free;
};

int lptree_init(struct lptree *, struct gt_allocator *, lptree_free_f);
void lptree_deinit(struct lptree *);
struct lptree_rule *lptree_search(struct lptree *, uint32_t);
// The rule itself is not freed: lptree_search() may return it until a grace
// period elapses, so the caller frees it with gt_free_rcu().
void lptree_del(struct lptree *, struct lptree_rule *);
struct lptree_rule *lptree_get(struct lptree *, uint32_t, int);
int lptree_add(struct lptree *, struct lptree_rule *, uint32_t, int);

#endif // GBTCP_COMMON_LPTREE_H
