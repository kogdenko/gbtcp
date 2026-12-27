// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/cgnat/cgnat.h>

#include <gbtcp/common/api.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/cgnat/cgnat.pb-c.h>

#define gt_notice(...) gt_logger_notice(cgnat_logger(), ##__VA_ARGS__)

#define CGNAT_IP4_FRAG_OFF_MASK 0x1fff

struct cgnat_main *cgnat_main;

enum {
	CGNAT_NEXT_DROP,
};

static const char *const cgnat_nexts[] = {
	[CGNAT_NEXT_DROP] = "drop",
};

static u32
cgnat_hash(be32_t addr)
{
	u32 hash_val;

	hash_val = addr;
	hash_val ^= (hash_val >> 16);
	hash_val ^= (hash_val >> 8);
	return hash_val;
}

static struct gt_htable_bucket *
cgnat_bucket(struct gt_htable *t, be32_t addr)
{
	return gt_htable_bucket_get(t, cgnat_hash(addr));
}

static struct cgnat_static_mapping *
cgnat_i2o_lookup(be32_t saddr)
{
	struct gt_htable_bucket *b;
	struct cgnat_static_mapping *sm;

	b = cgnat_bucket(&cgnat_main->cgnat_i2o_htable, saddr);
	GT_DLIST_FOREACH_RCU(sm, &b->htb_head, sm_i2o_list) {
		if (sm->sm_i2o_saddr.as_u32 == saddr) {
			return sm;
		}
	}
	return NULL;
}

static struct cgnat_static_mapping *
cgnat_o2i_lookup(be32_t daddr)
{
	struct gt_htable_bucket *b;
	struct cgnat_static_mapping *sm;

	b = cgnat_bucket(&cgnat_main->cgnat_o2i_htable, daddr);
	GT_DLIST_FOREACH_RCU(sm, &b->htb_head, sm_o2i_list) {
		if (sm->sm_o2i_daddr.as_u32 == daddr) {
			return sm;
		}
	}
	return NULL;
}

static struct cgnat_static_mapping *
cgnat_static_mapping_find(u32 nat_id)
{
	struct cgnat_static_mapping *sm;

	GT_DLIST_FOREACH(sm, &cgnat_main->cgnat_static_mapping_head,
			 sm_list) {
		if (sm->sm_nat_id == nat_id) {
			return sm;
		}
	}
	return NULL;
}

static int
cgnat_static_mapping_add(u32 nat_id, const struct gt_ip4_addr *i2o_saddr,
			    const struct gt_ip4_addr *o2i_daddr)
{
	struct gt_htable_bucket *b;
	struct cgnat_static_mapping *sm;
	struct cgnat_main *mod;

	mod = cgnat_main;

	sm = cgnat_static_mapping_find(nat_id);
	if (sm != NULL) {
		if (sm->sm_i2o_saddr.as_u32 == i2o_saddr->as_u32 &&
		    sm->sm_o2i_daddr.as_u32 == o2i_daddr->as_u32) {
			return 0;
		}
		return -EEXIST;
	}
	// 1:1: neither address can be in another mapping
	if (cgnat_i2o_lookup(i2o_saddr->as_u32) != NULL ||
	    cgnat_o2i_lookup(o2i_daddr->as_u32) != NULL) {
		return -EADDRINUSE;
	}

	sm = gt_kmalloc(sizeof(*sm), 0);
	if (sm == NULL) {
		return -ENOMEM;
	}
	sm->sm_nat_id = nat_id;
	sm->sm_i2o_saddr = *i2o_saddr;
	sm->sm_o2i_daddr = *o2i_daddr;
	GT_DLIST_INSERT_TAIL(&mod->cgnat_static_mapping_head, sm, sm_list);

	b = cgnat_bucket(&mod->cgnat_i2o_htable, i2o_saddr->as_u32);
	gt_dlist_insert_tail_rcu(&b->htb_head, &sm->sm_i2o_list);

	b = cgnat_bucket(&mod->cgnat_o2i_htable, o2i_daddr->as_u32);
	gt_dlist_insert_tail_rcu(&b->htb_head, &sm->sm_o2i_list);

	gt_notice("Static mapping %u added: %s <-> %s", nat_id,
		  gt_logf_ipaddr(AF_INET, i2o_saddr),
		  gt_logf_ipaddr(AF_INET, o2i_daddr));

	return 0;
}

static int
cgnat_static_mapping_add_cli_handler(void *ctx, struct gt_dlist *arg_head,
					void *udata)
{
	u32 nat_id;
	struct gt_ip_addr *i2o_saddr, *o2i_daddr;
	struct gt_cli_arg *arg;

	nat_id = 0;
	i2o_saddr = NULL;
	o2i_daddr = NULL;
	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "nat-id")) {
			nat_id = *(u32 *)arg->arg_value;
		} else if (!strcmp(arg->arg_name, "i2o-src")) {
			i2o_saddr = arg->arg_value;
		} else if (!strcmp(arg->arg_name, "o2i-dst")) {
			o2i_daddr = arg->arg_value;
		}
	}

	assert(i2o_saddr != NULL);
	assert(o2i_daddr != NULL);

	return cgnat_static_mapping_add(nat_id, &i2o_saddr->ip4,
					   &o2i_daddr->ip4);
}

static int
cgnat_static_mapping_add_api_handler(struct gt_api_conn *cp,
					Gt__CgnatStaticMappingAdd *rq)
{
	int rc;
	struct gt_ip4_addr i2o_saddr, o2i_daddr;
	Gt__CgnatStaticMappingAddReply *rp;

	if (rq->i2o_src == NULL || rq->o2i_dst == NULL) {
		return -EINVAL;
	}

	// ip4_u32 is in network order
	i2o_saddr.as_u32 = rq->i2o_src->ip4_u32;
	o2i_daddr.as_u32 = rq->o2i_dst->ip4_u32;

	rc = cgnat_static_mapping_add(rq->nat_id, &i2o_saddr, &o2i_daddr);
	if (rc < 0) {
		return rc;
	}

	rp = gt_api_alloc_reply(cp, rp, cgnat_static_mapping_add);
	if (rp == NULL) {
		return -ENOMEM;
	}

	return gt_api_send_reply(cp, rp, cgnat_static_mapping_add);
}

GT_API_SERVER_DEFINE_HANDLER(cgnat_static_mapping_add,
			     cgnat_static_mapping_add_api_handler);

// RFC 1624, eqn. 3: HC' = ~(~HC + ~m + m'), the addresses being m. Byte order
// doesn't matter as long as the checksum and the addresses share it
static u16
cgnat_cksum_update(u16 cksum, struct ip4_hdr *ih, be32_t saddr,
		      be32_t daddr)
{
	u32 sum;

	sum = (u16)~cksum;
	sum += (u16)~ih->ih_saddr + (u16)~(ih->ih_saddr >> 16);
	sum += (u16)saddr + (u16)(saddr >> 16);
	sum += (u16)~ih->ih_daddr + (u16)~(ih->ih_daddr >> 16);
	sum += (u16)daddr + (u16)(daddr >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (u16)~sum;
}

// In place, for the next node. Only TCP and UDP cover the addresses, through
// the pseudo header, and a fragment past the first has no L4 header.
// Nonzero: the L4 header is cut off
static int
cgnat_translate(struct gt_packet_metadata *pmd, be32_t saddr, be32_t daddr)
{
	u16 cksum;
	struct ip4_hdr *ih;
	struct udp_hdr *uh;
	struct tcp_hdr *th;

	ih = pmd->pmd_ih;
	if (!(ntoh16(ih->ih_frag_off) & CGNAT_IP4_FRAG_OFF_MASK)) {
		switch (pmd->pmd_ipproto) {
		case IPPROTO_TCP:
			if (pmd->pmd_ip_payload_len < sizeof(*th)) {
				return -EINVAL;
			}
			th = (struct tcp_hdr *)pmd->pmd_cur;
			th->th_cksum = cgnat_cksum_update(th->th_cksum, ih,
							     saddr, daddr);
			break;
		case IPPROTO_UDP:
			if (pmd->pmd_ip_payload_len < sizeof(*uh)) {
				return -EINVAL;
			}
			uh = (struct udp_hdr *)pmd->pmd_cur;
			// Zero: sent without one
			if (uh->uh_cksum != 0) {
				cksum = cgnat_cksum_update(uh->uh_cksum, ih,
							      saddr, daddr);
				uh->uh_cksum = cksum ? cksum : 0xffff;
			}
			break;
		}
	}
	ih->ih_cksum = cgnat_cksum_update(ih->ih_cksum, ih, saddr, daddr);
	ih->ih_saddr = saddr;
	ih->ih_daddr = daddr;
	return 0;
}

int
gt_cgnat_module_init(u8 module_id, void **puser)
{
	int rc;
	struct cgnat_main *mod;

	mod = gt_kmalloc(sizeof(*mod), GT_MF_ZERO);
	if (mod == NULL) {
		return -ENOMEM;
	}

	cgnat_main = mod;
	mod->cgnat_module_id = module_id;

	gt_klogger_init(&mod->cgnat_logger, "cgnat");

	gt_dlist_init(&mod->cgnat_static_mapping_head);

	rc = gt_htable_init(&mod->cgnat_i2o_htable, gt_get_kern_allocator(),
			    CGNAT_HTABLE_SIZE, NULL, GT_HTABLE_POWOF2);
	if (rc) {
		goto err;
	}
	rc = gt_htable_init(&mod->cgnat_o2i_htable, gt_get_kern_allocator(),
			    CGNAT_HTABLE_SIZE, NULL, GT_HTABLE_POWOF2);
	if (rc) {
		goto err;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node, cgnat_node,
				     &mod->cgnat_node_fn);
	if (rc) {
		goto err;
	}

	rc = gt_main_api_reg_req_handler(cgnat_static_mapping_add);
	if (rc) {
		goto err;
	}

	gt_main_cli_register_command("cgnat static-mapping add",
				     cgnat_static_mapping_add_cli_handler,
				     NULL,
				     "<nat-id u32> <i2o-src ip4-address> "
				     "<o2i-dst ip4-address>");

	*puser = mod;
	return 0;
err:
	gt_cgnat_module_deinit(mod);
	return rc;
}

int
gt_cgnat_module_postinit(void *mod)
{
	int rc;

	// TODO: a node on the route, as a DPO in VPP. Till then, every IP packet
	// that isn't for the sockets
	rc = GT_PACKET_NODE_REGISTER(
		.name = "cgnat",
		.fn = &cgnat_main->cgnat_node_fn,
		.nexts = cgnat_nexts,
		.nr_nexts = GT_ARRAY_SIZE(cgnat_nexts),
		.before = "ip4-lookup");
	if (rc < 0) {
		return rc;
	}
	return 0;
}

void
gt_cgnat_module_deinit(void *user)
{
	struct cgnat_static_mapping *sm;
	struct cgnat_main *mod;

	mod = user;

	gt_main_api_unreg_req_handler(cgnat_static_mapping_add);

	while (!gt_dlist_is_empty(&mod->cgnat_static_mapping_head)) {
		sm = GT_DLIST_FIRST(&mod->cgnat_static_mapping_head,
				    struct cgnat_static_mapping, sm_list);
		GT_DLIST_REMOVE(sm, sm_list);
		gt_kfree_internal(sm);
	}
	gt_htable_deinit(&mod->cgnat_o2i_htable);
	gt_htable_deinit(&mod->cgnat_i2o_htable);
	gt_klogger_deinit(&mod->cgnat_logger);
	gt_kfree_internal(mod);
}

void
gt_cgnat_module_worker_start(void *m)
{
	cgnat_main = m;
}

void
gt_cgnat_module_worker_stop(void)
{
	// cgnat_main is the shared module object used by every service-thread
	// in this process; clearing it on a per-thread detach would break
	// siblings. It is set idempotently in worker_attach.
}

// After ip4-input. A packet from an i2o-src goes out from its o2i-dst, one for
// an o2i-dst goes to its i2o-src: both at once, when an inside address talks
// to another one through its mapping
int
cgnat_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	be32_t saddr, daddr;
	struct ip4_hdr *ih;
	struct cgnat_static_mapping *i2o, *o2i;

	ih = pmd->pmd_ih;
	saddr = ih->ih_saddr;
	daddr = ih->ih_daddr;

	i2o = cgnat_i2o_lookup(saddr);
	if (i2o != NULL) {
		saddr = i2o->sm_o2i_daddr.as_u32;
	}
	o2i = cgnat_o2i_lookup(daddr);
	if (o2i != NULL) {
		daddr = o2i->sm_i2o_saddr.as_u32;
	}
	if (i2o == NULL && o2i == NULL) {
		return GT_PACKET_NODE_CONTINUE;
	}

	if (cgnat_translate(pmd, saddr, daddr)) {
		return CGNAT_NEXT_DROP;
	}
	return GT_PACKET_NODE_CONTINUE;
}
