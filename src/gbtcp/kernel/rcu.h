// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_RCU_H
#define GBTCP_RCU_H

struct gt_dlist;

void gt_free_rcu(struct gt_dlist *node);
void gt_rcu_quiescent_state(void);
void gt_rcu_check(void);

#endif // GBTCP_RCU_H
