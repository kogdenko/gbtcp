// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/lptree.h>
#include <gbtcp/common/smp.h>
#include <gbtcp/common/subr.h>

struct lptree_node {
	// First field: doubles as the lpt_free queue node once the node is
	// empty.
	struct gt_dlist lpn_rules;
	u8 lpn_type;
	struct lptree_rule *lpn_hidden;
	struct lptree_node *lpn_parent;
	// One per value of a key byte
	void *lpn_children[UINT8_MAX + 1];
};

_Static_assert(offsetof(struct lptree_node, lpn_type) ==
		       offsetof(struct lptree_rule, lpr_type),
	       "node and rule type tags must be at the same offset");

#define IS_LPTREE_NODE(tree, m) \
	(((struct lptree_node *)(m))->lpn_type == LPTREE_NODE)

static int lptree_node_get_depth(struct lptree_node *node)
	__attribute__((unused));

static int lptree_node_get_id(struct lptree_node *node) __attribute__((unused));

static int
lptree_node_get_depth(struct lptree_node *node)
{
	int depth;
	struct lptree_node *parent;

	depth = 0;
	parent = node;
	while (parent != NULL) {
		depth++;
		parent = parent->lpn_parent;
	}
	return depth;
}

static int
lptree_node_get_id(struct lptree_node *node)
{
	struct lptree_node *parent;
	int i;

	parent = node->lpn_parent;
	if (parent == NULL) {
		return -1;
	} else {
		for (i = 0; i < GT_ARRAY_SIZE(parent->lpn_children); ++i) {
			if (parent->lpn_children[i] == node) {
				return i;
			}
		}
		assert(0);
		return i;
	}
}

static void
lptree_node_init(struct lptree_node *node, struct lptree_node *parent,
		 struct lptree_rule *hidden)
{
	node->lpn_type = LPTREE_NODE;
	memset(node->lpn_children, 0, sizeof(node->lpn_children));
	gt_dlist_init(&node->lpn_rules);
	node->lpn_hidden = hidden;
	node->lpn_parent = parent;
}

// The node is linked into the tree (as the root if `parent` is NULL) only once
// fully initialized: lptree_search() may walk into it right away.
static int
lptree_node_alloc(struct lptree *tree, struct lptree_node *parent, int id,
		  struct lptree_rule *hidden, struct lptree_node **pnode)
{
	struct lptree_node *node;

	node = gt_malloc(tree->lpt_allocator, sizeof(struct lptree_node), 0);
	if (node == NULL) {
		return -ENOMEM;
	}
	lptree_node_init(node, parent, hidden);
	if (parent == NULL) {
		gt_rcu_assign_pointer(tree->lpt_root, node);
	} else {
		gt_rcu_assign_pointer(parent->lpn_children[id], node);
	}
	*pnode = node;
	//dbg("alloc node=%p", *pnode);
	return 0;
}

static void
lptree_node_set_hidden(struct lptree_node *node, struct lptree_rule *hidden)
{
	//dbg("set %d:%d *", lptree_node_get_depth(node), lptree_node_get_id(node));
	gt_rcu_assign_pointer(node->lpn_hidden, hidden);
}

static int
lptree_node_is_empty(struct lptree_node *node)
{
	int i;

	if (!gt_dlist_is_empty(&node->lpn_rules)) {
		return 0;
	}
	for (i = 0; i < GT_ARRAY_SIZE(node->lpn_children); ++i) {
		if (node->lpn_children[i] != NULL) {
			return 0;
		}
	}
	return 1;
}

// lptree_search() may still be walking the node: lpt_free waits for it
static void
lptree_node_free(struct lptree *tree, struct lptree_node *node)
{
	assert(lptree_node_is_empty(node));
	(*tree->lpt_free)(&node->lpn_rules);
}

int
lptree_init(struct lptree *tree, struct gt_allocator *alloc,
	    lptree_free_f free_fn)
{
	tree->lpt_root = NULL;
	tree->lpt_allocator = alloc;
	tree->lpt_free = free_fn;
	return 0;
}

void
lptree_deinit(struct lptree *tree)
{
	tree->lpt_allocator = NULL;
	tree->lpt_free = NULL;
	tree->lpt_root = NULL;
}

struct lptree_rule *
lptree_search(struct lptree *tree, uint32_t key)
{
	int i;
	uint32_t id;
	void *m;
	struct lptree_node *node;
	struct lptree_rule *rule, *hidden, *tmp;

	node = gt_rcu_dereference(tree->lpt_root);
	hidden = NULL;
	if (node == NULL) {
		return NULL;
	}
	for (i = 0; i < 4; ++i) {
		id = (key >> ((3 - i) << 3)) & 0x000000FF;
		//dbg("search %d:%d", i, id);
		m = gt_rcu_dereference(node->lpn_children[id]);
		if (m == NULL) {
			break;
		} else if (IS_LPTREE_NODE(tree, m)) {
			node = (struct lptree_node *)m;
			tmp = gt_rcu_dereference(node->lpn_hidden);
			if (tmp != NULL) {
				hidden = tmp;
			}
		} else {
			rule = (struct lptree_rule *)m;
			return rule;
		}
	}
	return hidden;
}

static int
lptree_node_set(struct lptree *tree, struct lptree_node *parent, int id,
		struct lptree_node **pnode)
{
	int rc;
	void *m;
	struct lptree_rule *rule;

	m = parent->lpn_children[id];
	if (m == NULL) {
		rc = lptree_node_alloc(tree, parent, id, NULL, pnode);
		if (rc) {
			return rc;
		}
	} else if (IS_LPTREE_NODE(tree, m)) {
		*pnode = (struct lptree_node *)m;
		return 0;
	} else {
		rule = (struct lptree_rule *)m;
		rc = lptree_node_alloc(tree, parent, id, rule, pnode);
		if (rc) {
			return rc;
		}
	}
	//dbg("set parent=%p, node=%p, id=%d", parent, *pnode, id);
	return 0;
}

static void
lptree_node_unset(struct lptree_node *node)
{
	int i;
	void *m;
	struct lptree_node *parent;

	parent = node->lpn_parent;
	for (i = 0; i < GT_ARRAY_SIZE(parent->lpn_children); ++i) {
		if (parent->lpn_children[i] == node) {
			if (node->lpn_hidden != NULL) {
				m = node->lpn_hidden;
			} else {
				m = NULL;
			}
			gt_rcu_assign_pointer(parent->lpn_children[i], m);
			//dbg("unset parent=%p, id=%d, m=%p", parent, i, m);
			break;
		}
	}
}

static void
lptree_rule_set(struct lptree *tree, struct lptree_rule *rule)
{
	int i, n;
	uint32_t id;
	void **slot;
	void *m;
	struct lptree_node *node;
	struct lptree_rule *tmp;

	n = 1 << (8 - rule->lpr_depth_rem);
	assert(rule->lpr_key_rem + n <=
	       GT_ARRAY_SIZE(rule->lpr_parent->lpn_children));
	for (i = 0; i < n; ++i) {
		id = rule->lpr_key_rem + i;
		slot = rule->lpr_parent->lpn_children + id;
		//dbg("set %d:%d", lptree_node_get_depth(rule->lpr_parent) + 1, id);
		m = *slot;
		if (m == NULL) {
			gt_rcu_assign_pointer(*slot, rule);
		} else if (IS_LPTREE_NODE(tree, m)) {
			node = (struct lptree_node *)m;
			tmp = node->lpn_hidden;
			if (tmp == NULL || rule->lpr_depth > tmp->lpr_depth) {
				lptree_node_set_hidden(node, rule);
			}
		} else {
			tmp = (struct lptree_rule *)m;
			if (rule->lpr_depth > tmp->lpr_depth) {
				gt_rcu_assign_pointer(*slot, rule);
			}
		}
	}
}

// The deepest rule of `node` that covers child slot `id`, or NULL. The rules
// are sorted by depth, so it is the last one that matches.
static struct lptree_rule *
lptree_node_cover(struct lptree_node *node, uint32_t id)
{
	uint32_t n;
	struct lptree_rule *rule, *cover;

	cover = NULL;
	GT_DLIST_FOREACH(rule, &node->lpn_rules, lpr_list) {
		n = 1 << (8 - rule->lpr_depth_rem);
		if (id >= rule->lpr_key_rem && id < rule->lpr_key_rem + n) {
			cover = rule;
		}
	}
	return cover;
}

// Call with the rule already off lpn_rules. Each slot that holds the rule goes
// straight to the next best rule (a shorter prefix, or NULL) in one store, so
// lptree_search() never misses a route that still covers the address.
static void
lptree_rule_unset(struct lptree *tree, struct lptree_rule *rule)
{
	int i;
	void *m;
	struct lptree_node *node, *parent;

	parent = rule->lpr_parent;
	for (i = 0; i < GT_ARRAY_SIZE(parent->lpn_children); ++i) {
		m = parent->lpn_children[i];
		if (m == NULL) {
			continue;
		}
		if (m == (void *)rule) {
			gt_rcu_assign_pointer(parent->lpn_children[i],
					      lptree_node_cover(parent, i));
		} else if (IS_LPTREE_NODE(tree, m)) {
			node = (struct lptree_node *)m;
			if (node->lpn_hidden == rule) {
				lptree_node_set_hidden(
					node, lptree_node_cover(parent, i));
			}
		}
	}
}

void
lptree_del(struct lptree *tree, struct lptree_rule *rule)
{
	struct lptree_node *node, *parent;

	GT_DLIST_REMOVE(rule, lpr_list);
	node = rule->lpr_parent;
	lptree_rule_unset(tree, rule);
	while (1) {
		parent = node->lpn_parent;
		if (parent != NULL && lptree_node_is_empty(node)) {
			lptree_node_unset(node);
			lptree_node_free(tree, node);
			node = parent;
		} else {
			break;
		}
	}
}

static int
lptree_traverse(struct lptree *tree, struct lptree_rule **prule, uint32_t key,
		int depth)
{
	int i, d, rc;
	uint32_t k, m;
	void *children;
	struct lptree_node *node, *parent;
	struct lptree_rule *rule, *after;

	assert(depth > 0);
	assert(depth <= 32);
	if (tree->lpt_root == NULL) {
		rc = lptree_node_alloc(tree, NULL, 0, NULL, &node);
		if (rc) {
			return rc;
		}
	}
	parent = tree->lpt_root;
	//dbg("traverse root=%p", parent);
	for (i = 0; i < 4; ++i) {
		k = (key >> ((3 - i) << 3)) & 0x000000FF;
		d = depth - (i << 3);
		assert(d);
		assert(k < GT_ARRAY_SIZE(parent->lpn_children));
		if (d > 8) {
			if (*prule == NULL) {
				children = parent->lpn_children[k];
				if (children == NULL) {
					return -ESRCH;
				} else if (IS_LPTREE_NODE(tree, children)) {
					node = (struct lptree_node *)children;
				} else {
					rule = (struct lptree_rule *)children;
					*prule = rule;
					return -EEXIST;
				}
			} else {
				rc = lptree_node_set(tree, parent, k, &node);
				if (rc) {
					return rc;
				}
			}
			parent = node;
		} else {
			m = (0xff << (8 - d));
			k &= m;
			break;
		}
	}
	after = NULL;
	rc = 0;
	GT_DLIST_FOREACH(rule, &parent->lpn_rules, lpr_list) {
		if (rule->lpr_depth == depth && rule->lpr_key == key) {
			if (*prule == NULL) {
				*prule = rule;
			}
			return -EEXIST;
		} else if (depth < rule->lpr_depth) {
			break;
		} else {
			after = rule;
		}
	}
	rule = *prule;
	if (rule == NULL) {
		return -ESRCH;
	}
	rule->lpr_key = key;
	rule->lpr_depth = depth;
	rule->lpr_key_rem = k;
	rule->lpr_depth_rem = d;
	rule->lpr_parent = parent;
	lptree_rule_set(tree, rule);
	if (after == NULL) {
		GT_DLIST_INSERT_HEAD(&parent->lpn_rules, rule, lpr_list);
	} else {
		GT_DLIST_INSERT_AFTER(after, rule, lpr_list);
	}
	return 0;
}

struct lptree_rule *
lptree_get(struct lptree *tree, uint32_t key, int depth)
{
	int rc;
	struct lptree_rule *rule;

	rule = NULL;
	rc = lptree_traverse(tree, &rule, key, depth);
	assert(rc);
	if (rc == -EEXIST) {
		return rule;
	} else {
		return NULL;
	}
}

int
lptree_add(struct lptree *tree, struct lptree_rule *rule, uint32_t key,
	   int depth)
{
	int rc;

	rc = lptree_traverse(tree, &rule, key, depth);
	return rc;
}
