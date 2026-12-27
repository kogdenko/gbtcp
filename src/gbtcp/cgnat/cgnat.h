// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_CGNAT_H
#define GBTCP_CGNAT_H

#include <gbtcp/common/htable.h>
#include <gbtcp/common/ip_addr.h>
#include <gbtcp/common/log.h>
#include <gbtcp/kernel/module.h>

struct gt_packet_metadata;
struct dev_pkt;

#define CGNAT_HTABLE_SIZE 1024

// 1:1, address only: the inside source `i2o-src` goes out as `o2i-dst`, and
// what comes in for `o2i-dst` goes to `i2o-src`
struct cgnat_static_mapping {
	struct gt_dlist sm_list;
	struct gt_dlist sm_i2o_list;
	struct gt_dlist sm_o2i_list;
	u32 sm_nat_id;
	struct gt_ip4_addr sm_i2o_saddr;
	struct gt_ip4_addr sm_o2i_daddr;
};

struct cgnat_main {
	u8 cgnat_module_id;
	struct gt_logger cgnat_logger;

	// Only the main thread adds mappings; workers look them up in the hash
	// tables: by the source in i2o, by the destination in o2i
	struct gt_dlist cgnat_static_mapping_head;
	struct gt_htable cgnat_i2o_htable;
	struct gt_htable cgnat_o2i_htable;

	// The handle for cgnat_node, registered from
	// gt_cgnat_module_postinit()
	struct gt_worker_func cgnat_node_fn;
};

// Lives in shared memory, pointed at by every worker.
extern struct cgnat_main *cgnat_main;
#define cgnat_logger() gt_get_logger(cgnat_main, cgnat_logger)

int gt_cgnat_module_init(u8 module_id, void **puser);
int gt_cgnat_module_postinit(void *mod);
void gt_cgnat_module_deinit(void *user);
void gt_cgnat_module_worker_start(void *m);
void gt_cgnat_module_worker_stop(void);
int cgnat_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd);

#endif // GBTCP_CGNAT_H
