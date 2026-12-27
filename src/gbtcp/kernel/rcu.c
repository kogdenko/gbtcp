// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/kernel/rcu.h>
#include <gbtcp/kernel/worker.h>

static void
gt_rcu_reload(void)
{
	int i;
	struct gt_worker *wrk, *cur_wrk;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	cur_wrk = gt_get_current_worker();

	gt_dlist_splice_tail_init(&cur_trd->trd_rcu_active_head,
				  &cur_trd->trd_rcu_shadow_head);

	gt_smp_mb();

	for (i = 0; i < GT_NR_WORKERS_MAX; ++i) {
		wrk = gt_get_worker(i);
		if (wrk != cur_wrk) {
			cur_trd->trd_rcu[i] = GT_READ_ONCE(wrk->wrk_epoch);
			if (cur_trd->trd_rcu[i]) {
				cur_trd->trd_rcu_max = i;
			}
		}
	}
}

void
gt_free_rcu(struct gt_dlist *node)
{
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	gt_dlist_insert_tail(&cur_trd->trd_rcu_shadow_head, node);
	if (cur_trd->trd_rcu_max < 0) {
		gt_rcu_reload();
	}
}

void
gt_rcu_check(void)
{
	int i, rcu_max;
	u32 epoch;
	struct gt_dlist *head, *node;
	struct gt_worker *wrk;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	if (gt_dlist_is_empty(&cur_trd->trd_rcu_active_head)) {
		return;
	}
	rcu_max = -1;
	for (i = 0; i <= cur_trd->trd_rcu_max; ++i) {
		wrk = gt_get_worker(i);
		if (cur_trd->trd_rcu[i]) {
			epoch = GT_READ_ONCE(wrk->wrk_epoch);
			if (cur_trd->trd_rcu[i] != epoch) {
				cur_trd->trd_rcu[i] = 0;
			} else {
				rcu_max = i;
			}
		}
	}

	cur_trd->trd_rcu_max = rcu_max;
	if (cur_trd->trd_rcu_max < 0) {
		gt_smp_mb();

		head = &cur_trd->trd_rcu_active_head;
		while (!gt_dlist_is_empty(head)) {
			node = head->dls_next;
			gt_dlist_remove(node);
			gt_kfree_internal(node);
		}

		if (!gt_dlist_is_empty(&cur_trd->trd_rcu_shadow_head)) {
			gt_rcu_reload();
		}
	}
}

void
gt_rcu_quiescent_state(void)
{
	u32 epoch;
	struct gt_worker *cur_wrk;

	cur_wrk = gt_get_current_worker();
	if (cur_wrk == NULL) {
		return;
	}
	epoch = cur_wrk->wrk_epoch + 1;
	if (epoch == 0) {
		epoch++;
	}
	gt_smp_store_mb(cur_wrk->wrk_epoch, epoch);
}
