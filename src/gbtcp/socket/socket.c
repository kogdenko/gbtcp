// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/api.h>
#include <gbtcp/socket/bsd44/tcp_var.h>
#include <gbtcp/socket/bsd44/uipc_socket.h>
#include <gbtcp/common/cli.h>
#include <gbtcp/kernel/interface.h>
#include <gbtcp/socket/gbtcp/socket.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/node.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/socket/sockbuf.h>
#include <gbtcp/socket/socket.h>
#include <gbtcp/socket/socket.pb-c.h>
#include <gbtcp/kernel/worker.h>

struct gt_so_main *gt_so_main;

static const struct gt_so_ops gt_gbtcp_so_ops = {
	.so_struct_size = gt_gbtcp_so_struct_size,
	.so_get_err = gt_gbtcp_so_get_err,
	.so_get_events = gt_gbtcp_so_get_events,
	.so_nread = gt_gbtcp_so_nread,
	.so_tx_flush = gt_gbtcp_so_tx_flush,
	.so_socket = gt_gbtcp_so_socket,
	.so_connect = gt_gbtcp_so_connect,
	.so_listen = gt_gbtcp_so_listen,
	.so_accept = gt_gbtcp_so_accept,
	.so_close = gt_gbtcp_so_close,
	.so_abort = gt_gbtcp_so_abort,
	.so_recvfrom = gt_gbtcp_so_recvfrom,
	.so_aio_recvfrom = gt_gbtcp_so_aio_recvfrom,
	.so_recvdrain = gt_gbtcp_so_recvdrain,
	.so_sendto = gt_gbtcp_so_sendto,
	.so_ioctl = gt_gbtcp_so_ioctl,
	.so_getsockopt = gt_gbtcp_so_getsockopt,
	.so_setsockopt = gt_gbtcp_so_setsockopt,
	.so_getpeername = gt_gbtcp_so_getpeername,
	.so_ip4_input = gt_gbtcp_so_ip4_input,
};

#if GT_HAVE_BSD44
static const struct gt_so_ops gt_bsd44_so_ops = {
	.so_struct_size = gt_bsd44_so_struct_size,
	.so_get_err = gt_bsd44_so_get_err,
	.so_get_events = gt_bsd44_so_get_events,
	.so_nread = gt_bsd44_so_nread,
	.so_tx_flush = gt_bsd44_so_tx_flush,
	.so_socket = gt_bsd44_so_socket,
	.so_connect = gt_bsd44_so_connect,
	.so_listen = gt_bsd44_so_listen,
	.so_accept = gt_bsd44_so_accept,
	.so_close = gt_bsd44_so_close,
	.so_abort = gt_bsd44_so_abort,
	.so_recvfrom = gt_bsd44_so_recvfrom,
	.so_aio_recvfrom = gt_bsd44_so_aio_recvfrom,
	.so_recvdrain = gt_bsd44_so_recvdrain,
	.so_sendto = gt_bsd44_so_sendto,
	.so_ioctl = gt_bsd44_so_ioctl,
	.so_getsockopt = gt_bsd44_so_getsockopt,
	.so_setsockopt = gt_bsd44_so_setsockopt,
	.so_getpeername = gt_bsd44_so_getpeername,
	.so_ip4_input = gt_bsd44_so_ip4_input,
};
#endif // GT_HAVE_BSD44

static struct gt_sock *
gt_fptoso(struct gt_file *fp)
{
	return container_of(fp, struct gt_sock, sobase_file);
}

Gt__Ip4Address *
gt_api_ip4_address_create(struct gt_api_conn *cp, be32_t a)
{
	Gt__Ip4Address *res;

	res = gt_pbc_alloc(cp, sizeof(*res));
	if (res == NULL) {
		return NULL;
	}
	gt__ip4_address__init(res);
	res->ip4_u32 = a;
	return res;
}

struct gt_socket_details_udata {
	struct gt_api_conn *cp;
	Gt__SocketDetails *rp;
};

static int
gt_socket_details_handler(struct gt_htable *t, struct gt_dlist *slot,
			  void *udata)
{
	int proto;
	socklen_t optlen;
	struct sockaddr_in sockname, peername;
	struct tcp_info tcpi;
	struct gt_file *fp;
	struct gt_sock *so;
	struct gt_worker *s;
	Gt__SocketDetails *rp;
	struct gt_socket_details_udata *u;

	u = udata;

	if (t == &gt_so_main->tbl_binded) {
		so = container_of(slot, struct gt_sock, sobase_bind_list);
	} else {
		so = container_of(slot, struct gt_sock, sobase_connect_list);
	}

	rp = gt_api_alloc_details(u->cp, rp, socket);
	if (rp == NULL) {
		return -ENOMEM;
	}

	fp = &so->sobase_file;
	s = gt_get_worker(fp->fl_worker_index);

	optlen = sizeof(proto);
	gt_so_getsockopt(fp, SOL_SOCKET, SO_PROTOCOL, &proto, &optlen);

	optlen = sizeof(tcpi);
	gt_so_getsockopt(fp, IPPROTO_TCP, TCP_INFO, &tcpi, &optlen);

	optlen = sizeof(sockname);
	gt_so_getsockname(fp, (struct sockaddr *)&sockname, &optlen);

	optlen = sizeof(peername);
	gt_so_getpeername(fp, (struct sockaddr *)&peername, &optlen);

	rp->fd = file_get_fd(fp);
	rp->pid = s->wrk_pid;
	rp->proto = proto;
	rp->tcp_state = tcpi.tcpi_state;
	rp->src_addr =
		gt_api_ip4_address_create(u->cp, sockname.sin_addr.s_addr);
	rp->dst_addr =
		gt_api_ip4_address_create(u->cp, peername.sin_addr.s_addr);
	rp->src_port = ntoh16(sockname.sin_port);
	rp->dst_port = ntoh16(peername.sin_port);

	u->rp = rp;
	return 0;
}

struct gt_socket_dump_data {
	struct gt_htable *hash;
	struct gt_htable_iterator iterator;
};

static int
gt_socket_details_send(struct gt_api_conn *cp)
{
	int rc;
	struct gt_socket_dump_data *e;
	struct gt_socket_details_udata u;

	e = gt_api_conn_get_udata(cp);
	u.cp = cp;

	while (1) {
		rc = gt_htable_iterate(e->hash, &e->iterator,
				       gt_socket_details_handler, &u);
		if (rc) {
			return rc == -EAGAIN ? 0 : rc;
		}

		rc = gt_api_send_details(cp, u.rp, socket);
		if (rc) {
			return rc;
		}
	}
}

static int
gt_socket_dump_api_handler(struct gt_api_conn *cp, Gt__SocketDump *rq)
{
	struct gt_socket_dump_data *data;

	// Freed by gt_api_free_udata().
	data = gt_kmemalign(sizeof(*data), GT_L1_CACHE_BYTES, 0);
	if (data == NULL) {
		return -ENOMEM;
	}

	memset(&data->iterator, 0, sizeof(data->iterator));
	data->hash = rq->listening ? &gt_so_main->tbl_binded :
				     &gt_so_main->tbl_connected;

	gt_api_conn_set_udata(cp, data);

	return gt_socket_details_send(cp);
}

GT_API_SERVER_DEFINE_HANDLER(socket_dump, gt_socket_dump_api_handler)

static uint32_t
gt_so_hash(void *e)
{
	struct gt_sock *so;
	u32 hash;

	so = (struct gt_sock *)e;
	hash = GT_SO_HASH(so->sobase_faddr, so->sobase_lport, so->sobase_fport);
	return hash;
}

/*static const char *
gt_socket_impl_str(int impl)
{
	switch (impl) {
	case GT_IMPL_GBTCP:
		return "gbtcp";
#if GT_HAVE_BSD44
	case GT_IMPL_BSD44:
		return "bsd44";
#endif // HABE_BSD44
	default:
		return "";
	}
}*/

static const struct gt_so_ops *
gt_socket_impl_from_str(const char *s)
{
	if (!strcmp(s, "gbtcp")) {
		return &gt_gbtcp_so_ops;
#if GT_HAVE_BSD44
	} else if (!strcmp(s, "bsd44")) {
		return &gt_bsd44_so_ops;
#endif // GT_HAVE_BSD44
	} else {
		return NULL;
	}
}

static const struct gt_so_ops *
gt_so_impl(void)
{
	return gt_so_main->so_workers[gt_get_worker_index()].impl;
}

enum {
	GT_SO_IP4_INPUT_NEXT_HANDOFF,
	GT_SO_IP4_INPUT_NEXT_DROP,
};

static const char *const gt_so_ip4_input_nexts[] = {
	[GT_SO_IP4_INPUT_NEXT_HANDOFF] = "handoff",
	[GT_SO_IP4_INPUT_NEXT_DROP] = "drop",
};

static int
gt_socket_set_cli_handler(void *ctx, struct gt_dlist *arg_head, void *udata)
{
	struct gt_cli_arg *arg;

	GT_DLIST_FOREACH(arg, arg_head, arg_link) {
		if (!strcmp(arg->arg_name, "impl")) {
			if (gt_socket_impl_from_str(arg->arg_value) == NULL) {
				return -EINVAL;
			}
			strncpy(gt_so_main->so_impl_name, arg->arg_value,
				sizeof(gt_so_main->so_impl_name) - 1);
			return 0;
		}
	}

	GT_BUG("Missing required argument");
	return 0;
}

int
gt_socket_module_init(u8 module_id, void **puser)
{
	int i, rc;
	struct gt_so_main *mod;

	mod = gt_kmalloc(sizeof(*mod), 0);
	if (mod == NULL) {
		return -ENOMEM;
	}
	memset(mod, 0, sizeof(*mod));

	gt_so_main = mod;
	gt_so_main->so_module_id = module_id;

	// Automatic rss placement is opt-in per gt_kernel_main->ifqueue_sched
	// (see interface.h) — the kernel module alone leaves it NULL (manual
	// placement only, via "ip link set placement"). The socket module is
	// what actually wants queues fanned out across workers, so it's the
	// one that installs the scheduler.
	gt_set_ifqueue_sched(gt_ifqueue_sched_fair);

	gt_klogger_init(&mod->so_logger, "socket");

	for (i = 0; i < GT_ARRAY_SIZE(mod->so_workers); ++i) {
		gt_dlist_init(&mod->so_workers[i].sow_tx_pending_head);
		gt_dlist_init(&mod->so_workers[i].sow_bind_head);
	}

	rc = gt_htable_init(&mod->tbl_connected, gt_get_kern_allocator(), 65536,
			    gt_so_hash, GT_HTABLE_POWOF2);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}
	rc = gt_htable_init(&mod->tbl_binded, gt_get_kern_allocator(),
			    EPHEMERAL_PORT_MAX, NULL, 0);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = gt_main_api_reg_dump_handler(socket_dump, gt_socket_details_send,
					  gt_api_free_udata);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	mod->tcp_fin_timeout = GT_SEC_PER_MIN * GT_NSEC_PER_SEC;
	mod->tcp_time_wait_timeout = 0;
	strncpy(mod->so_impl_name, "gbtcp", sizeof(mod->so_impl_name) - 1);

	gt_main_cli_register_command("socket set", gt_socket_set_cli_handler,
				     NULL, "<impl string>");

	rc = GT_WORKER_FUNC_REGISTER(module_id, packet_node,
				     gt_socket_ip4_input_node,
				     &mod->so_ip4_input_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer,
				     gt_gbtcp_tcp_timer_delack,
				     &mod->so_timer_delack_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer,
				     gt_gbtcp_tcp_timer_rexmit,
				     &mod->so_timer_rexmit_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer,
				     gt_gbtcp_tcp_timer_persist,
				     &mod->so_timer_persist_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, gt_gbtcp_tcp_timer_fin,
				     &mod->so_timer_fin_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer,
				     gt_gbtcp_tcp_timer_time_wait,
				     &mod->so_timer_time_wait_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

#if GT_HAVE_BSD44
	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, tcp_REXMT_timo,
				     &mod->so_bsd44_timer_fn[TCPT_REXMT]);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, tcp_PERSIST_timo,
				     &mod->so_bsd44_timer_fn[TCPT_PERSIST]);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, tcp_KEEP_timo,
				     &mod->so_bsd44_timer_fn[TCPT_KEEP]);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, tcp_2MSL_timo,
				     &mod->so_bsd44_timer_fn[TCPT_2MSL]);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	rc = GT_WORKER_FUNC_REGISTER(module_id, timer, tcp_DELACK_timo,
				     &mod->so_bsd44_timer_fn[TCPT_DELACK]);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}
#endif // GT_HAVE_BSD44

	rc = GT_WORKER_FUNC_REGISTER(module_id, tx, gt_socket_module_tx,
				     &mod->so_tx_fn);
	if (rc) {
		gt_socket_module_deinit(mod);
		return rc;
	}

	*puser = mod;
	return 0;
}

int
gt_socket_module_postinit(void *mod)
{
	int rc;

	rc = GT_PACKET_NODE_REGISTER(
		.name = "ip4-socket-input",
		.fn = &gt_so_main->so_ip4_input_fn,
		.nexts = gt_so_ip4_input_nexts,
		.nr_nexts = GT_ARRAY_SIZE(gt_so_ip4_input_nexts),
		.before = "ip4-lookup");
	if (rc < 0) {
		return rc;
	}
	return gt_add_tx_callback(&gt_so_main->so_tx_fn);
}

void
gt_socket_module_deinit(void *user)
{
	struct gt_so_main *so_main;

	so_main = user;

	gt_main_api_unreg_req_handler(socket_dump);

	gt_klogger_deinit(&so_main->so_logger);
	gt_htable_deinit(&so_main->tbl_connected);
	gt_htable_deinit(&so_main->tbl_binded);
	gt_kfree_internal(so_main);
}

int
gt_socket_module_worker_init(struct gt_worker *s, int pid, int tid,
			     struct gt_api_conn *cp)
{
	/*	int rc;
	struct gt_socket_worker *wrk;

	wrk = gt_so_main->so_workers + s->wrk_index;
	wrk->impl = gt_socket_impl_from_str(gt_so_main->so_impl_name);

	rc = init_files(s);
	if (rc) {
		return rc;
	}*/

	return 0;
}

void
gt_socket_module_worker_deinit(u32 worker_index)
{
	struct gt_socket_worker *wrk;

	wrk = gt_so_main->so_workers + worker_index;

	gt_file_table_deinit(worker_index);

	// Its sockets are gone, and with them all the tx it had pending
	GT_ASSERT(gt_dlist_is_empty(&wrk->sow_tx_pending_head));

	// No gt_slab_deinit() for sow_sockbuf_slab: gt_heap_reclaim_arena() takes
	// the pages back right after the modules are deinited
}

// gt_kernel_main->main_worker_index
// gt_is_in_main_thread()
// GT_ASSERT(gt_is_in_main_thread());
// gt_get_main_worker_index()

static void
gt_set_sockaddr_safe(void *addr, struct gt_ip4_addr ip, be16_t port)
{
	struct sockaddr_in *in;

	in = (struct sockaddr_in *)addr;
	in->sin_family = AF_INET;
	in->sin_addr.s_addr = ip.as_u32;
	in->sin_port = port;
}

int
gt_set_sockaddr(struct sockaddr *addr, socklen_t *addrlen,
		struct gt_ip4_addr ip, be16_t port)
{
	struct sockaddr_in in;

	if (addrlen != NULL) {
		if (*addrlen >= sizeof(in)) {
			gt_set_sockaddr_safe(addr, ip, port);
		} else {
			gt_set_sockaddr_safe(&in, ip, port);
			memcpy(addr, &in, *addrlen);
		}
		*addrlen = sizeof(in);
	}
	return 0;
}

int
gt_so_route(struct gt_ip4_addr laddr, struct gt_ip4_addr faddr,
	    struct route_entry *r)
{
	int rc;
	struct gt_worker *cur_wrk;
	struct ip_stat *ips;

	cur_wrk = gt_get_current_worker();
	ips = &cur_wrk->wrk_ip_stat;

	r->rt_dst.ip4 = faddr;
	rc = route_get4(laddr.as_u32, r);
	if (rc) {
		ips->ips_noroute++;
	}
	return rc;
}

int
gt_foreach_binded_socket(gt_foreach_socket_f fn, void *udata)
{
	int rc, lport;
	struct gt_htable_bucket *b;
	struct gt_file *fp;
	struct gt_sock *so;

	for (lport = 0; lport < EPHEMERAL_PORT_MAX; ++lport) {
		b = gt_htable_bucket_get(&gt_so_main->tbl_binded, lport);
		GT_DLIST_FOREACH_RCU(so, &b->htb_head, sobase_bind_list) {
			fp = (struct gt_file *)so;
			rc = (*fn)(fp, udata);
			if (rc != 0) {
				return rc;
			}
		}
	}
	return 0;
}

void
gt_so_rmfrom_binded(struct gt_sock *so)
{
	uint16_t lport;
	struct gt_htable_bucket *b;

	if (so->sobase_bind_list.dls_next != NULL) {
		lport = ntoh16(so->sobase_lport);
		assert(lport < gt_so_main->tbl_binded.ht_size);
		b = gt_htable_bucket_get(&gt_so_main->tbl_binded, lport);

		GT_HTABLE_BUCKET_LOCK(b);
		gt_dlist_remove_rcu(&so->sobase_bind_list);
		gt_dlist_remove_rcu(&so->sobase_wbind_list);
		GT_HTABLE_BUCKET_UNLOCK(b);

		so->sobase_bind_list.dls_next = NULL;
		so->sobase_wbind_list.dls_next = NULL;
	}
}

static struct gt_sock *
gt_so_lookup_binded(struct gt_htable_bucket *b, int proto,
		    struct gt_ip4_addr laddr, struct gt_ip4_addr faddr,
		    be16_t lport, be16_t fport)
{
	u8 local, active, res_active;
	u32 worker_index;
	struct gt_file *file;
	struct gt_sock *so, *res;

	res = NULL;
	res_active = 0;
	worker_index = gt_get_worker_index();

	// The best: the worker's own listener, active. From the worker's list,
	// a socket or two, not the port's, a listener a worker
	GT_DLIST_FOREACH_RCU(so, &gt_so_main->so_workers[worker_index].sow_bind_head,
			     sobase_wbind_list) {
		if (so->sobase_lport == lport && so->sobase_proto == proto &&
		    (so->sobase_laddr.as_u32 == 0 ||
		     so->sobase_laddr.as_u32 == laddr.as_u32) &&
		    !gt_dlist_is_empty(&so->sobase_file.fl_aio_head)) {
			return so;
		}
	}

	GT_DLIST_FOREACH_RCU(so, &b->htb_head, sobase_bind_list) {
		if (so->sobase_proto == proto &&
		    (so->sobase_laddr.as_u32 == 0 ||
		     so->sobase_laddr.as_u32 == laddr.as_u32)) {
			file = &so->sobase_file;
			active = !gt_dlist_is_empty(&file->fl_aio_head);
			local = file->fl_worker_index == worker_index;

			if (res == NULL || (active && !res_active) ||
			    (active == res_active && local)) {
				res = so;
				res_active = active;
				if (active && local) {
					break;
				}
			}
		}
	}

	return res;
}

void
gt_so_addto_connected(struct gt_sock *so, uint32_t *ph)
{
	uint32_t h;
	struct gt_htable_bucket *b;

	h = GT_SO_HASH(so->sobase_faddr, so->sobase_lport, so->sobase_fport);
	b = gt_htable_bucket_get(&gt_so_main->tbl_connected, h);

	GT_HTABLE_BUCKET_LOCK(b);
	gt_dlist_insert_tail_rcu(&b->htb_head, &so->sobase_connect_list);
	GT_HTABLE_BUCKET_UNLOCK(b);

	*ph = h;
}

void
gt_so_rmfrom_connected(struct gt_sock *so)
{
	uint32_t h;
	struct gt_htable_bucket *b;

	if (so->sobase_connect_list.dls_next != NULL) {
		h = GT_SO_HASH(so->sobase_faddr, so->sobase_lport,
			       so->sobase_fport);
		b = gt_htable_bucket_get(&gt_so_main->tbl_connected, h);

		GT_HTABLE_BUCKET_LOCK(b);
		gt_dlist_remove_rcu(&so->sobase_connect_list);
		GT_HTABLE_BUCKET_UNLOCK(b);

		so->sobase_connect_list.dls_next = NULL;
	}
}

struct gt_sock *
gt_so_lookup_connected(struct gt_htable_bucket *b, int proto,
		       struct gt_ip4_addr laddr, struct gt_ip4_addr faddr,
		       be16_t lport, be16_t fport)
{
	struct gt_sock *so;

	GT_DLIST_FOREACH_RCU(so, &b->htb_head, sobase_connect_list) {
		if (so->sobase_proto == proto &&
		    so->sobase_laddr.as_u32 == laddr.as_u32 &&
		    so->sobase_faddr.as_u32 == faddr.as_u32 &&
		    so->sobase_lport == lport && so->sobase_fport == fport) {
			return so;
		}
	}
	return NULL;
}

int
gt_so_lookup(struct gt_sock **sop, int proto, struct gt_ip4_addr laddr,
	     struct gt_ip4_addr faddr, be16_t lport, be16_t fport)
{
	int i;
	u32 h, worker_index;
	struct gt_htable_bucket *b;
	struct gt_sock *so;

	h = GT_SO_HASH(faddr, lport, fport);
	b = gt_htable_bucket_get(&gt_so_main->tbl_connected, h);
	GT_HTABLE_BUCKET_LOCK(b);
	so = gt_so_lookup_connected(b, proto, laddr, faddr, lport, fport);
	if (so == NULL) {
		GT_HTABLE_BUCKET_UNLOCK(b);
		b = NULL;
		i = hton16(lport);
		if (i >= gt_so_main->tbl_binded.ht_size) {
			return IN_DROP;
		}
		b = gt_htable_bucket_get(&gt_so_main->tbl_binded, i);
		so = gt_so_lookup_binded(b, proto, laddr, faddr, lport, fport);
		if (so == NULL) {
			return IN_DROP;
		}
	}
	worker_index = so->sobase_file.fl_worker_index;
	if (b != NULL) {
		GT_HTABLE_BUCKET_UNLOCK(b);
	}
	if (worker_index != gt_get_worker_index()) {
		return worker_index;
	}
	*sop = so;
	return IN_OK;
}

void
gt_so_base_init(struct gt_sock *so)
{
	so->sobase_bind_list.dls_next = NULL;
	so->sobase_wbind_list.dls_next = NULL;
	so->sobase_connect_list.dls_next = NULL;
}

int
gt_so_struct_size(void)
{
	int size, tmp;

	size = tmp = gt_gbtcp_so_ops.so_struct_size();
#if GT_HAVE_BSD44
	tmp = gt_bsd44_so_ops.so_struct_size();
	if (size < tmp) {
		size = tmp;
	}
#endif

	return size;
}

int
gt_so_get(int fd, struct gt_file **fpp)
{
	int rc;
	struct gt_file *fp;

	rc = file_get(fd, &fp);
	if (rc) {
		return rc;
	} else if (fp->fl_type != FILE_SOCK) {
		return -ENOTSOCK;
	} else {
		*fpp = fp;
		return 0;
	}
}

int
gt_so_get_err(struct gt_file *fp)
{
	int rc;

	rc = gt_so_impl()->so_get_err(fp);

	return rc;
}

short
gt_so_get_events(struct gt_file *fp)
{
	short events;

	events = gt_so_impl()->so_get_events(fp);

	return events;
}

int
gt_so_nread(struct gt_file *fp)
{
	int rc;

	rc = gt_so_impl()->so_nread(fp);

	return rc;
}

void
gt_so_tx_flush(void)
{
	int rc;

	rc = gt_so_impl()->so_tx_flush();

	GT_UNUSED(rc);
}

int
gt_so_socket6(struct gt_file **fpp, int fd, int domain, int type, int flags,
	      int ipproto)
{
	int rc, proto;

	if (domain != AF_INET) {
		return -ENOTSUP;
	}

	switch (type) {
	case SOCK_STREAM:
		if (ipproto != 0 && ipproto != IPPROTO_TCP) {
			return -EINVAL;
		}
		proto = IPPROTO_TCP;
		break;

	case SOCK_DGRAM:
		if (ipproto != 0 && ipproto != IPPROTO_UDP) {
			return -EINVAL;
		}
		proto = IPPROTO_UDP;
		return -ENOTSUP;

	default:
		return -ENOTSUP;
	}

	rc = gt_so_impl()->so_socket(fpp, fd, domain, type, proto);

	if (rc < 0) {
		return rc;
	}

	if (flags & SOCK_NONBLOCK) {
		(*fpp)->fl_blocked = 0;
	}

	file_open(*fpp);
	rc = file_get_fd(*fpp);

	return rc;
}

int
gt_so_connect(struct gt_file *fp, const struct sockaddr_in *faddr_in,
	      struct sockaddr_in *laddr_in)
{
	int rc;
	struct gt_sock *so;

	rc = gt_so_impl()->so_connect(fp, faddr_in);

	if (rc == 0) {
		so = gt_fptoso(fp);

		laddr_in->sin_family = AF_INET;
		laddr_in->sin_port = so->sobase_lport;
		laddr_in->sin_addr.s_addr = so->sobase_laddr.as_u32;
	}

	return rc;
}

int
gt_so_bind(struct gt_file *fp, const struct sockaddr_in *addr)
{
	be16_t lport;
	socklen_t optlen;
	struct gt_sock *so;
	struct gt_htable_bucket *b;
	struct gt_socket_worker *w;
	struct tcp_info tcpi;

	so = gt_fptoso(fp);

	optlen = sizeof(struct tcp_info);
	gt_so_getsockopt(fp, IPPROTO_TCP, TCP_INFO, &tcpi, &optlen);
	if (tcpi.tcpi_state != GT_TCPS_CLOSED) {
		return -EINVAL;
	}

	lport = hton16(addr->sin_port);
	if (lport == 0) {
		return -EINVAL;
	}

	if (so->sobase_laddr.as_u32 != 0 || so->sobase_lport != 0) {
		return -EINVAL;
	}

	if (lport >= gt_so_main->tbl_binded.ht_size) {
		return -EADDRNOTAVAIL;
	}

	so->sobase_laddr.as_u32 = addr->sin_addr.s_addr;
	so->sobase_lport = addr->sin_port;

	w = gt_so_main->so_workers + so->sobase_file.fl_worker_index;
	b = gt_htable_bucket_get(&gt_so_main->tbl_binded, lport);
	GT_HTABLE_BUCKET_LOCK(b);
	GT_DLIST_INSERT_TAIL(&b->htb_head, so, sobase_bind_list);
	gt_dlist_insert_tail_rcu(&w->sow_bind_head, &so->sobase_wbind_list);
	GT_HTABLE_BUCKET_UNLOCK(b);

	return 0;
}

// The next ephemeral port to try for a connection from the address. Workers
// call it concurrently; it hands out ports in turn, wrapping around the range.
static u16
route_ifaddr_next_port(struct route_if_addr *ifa)
{
	u32 i;

	i = gt_atomic_fetch_add_relaxed(ifa->ria_ephemeral_next, 1);
	return EPHEMERAL_PORT_MIN + i % NEPHEMERAL_PORTS;
}

int
gt_so_bind_ephemeral(struct gt_sock *so, struct gt_ip4_addr faddr, be16_t fport)
{
	int i, n, rc, eport;
	uint32_t h;
	be16_t lport;
	struct gt_ip4_addr laddr;
	struct gt_sock *tmp;
	struct route_entry r;
	struct gt_htable_bucket *b;

	if (so->sobase_lport) {
		// NOTE: We do not support connect() for already binded socket
		return -ENOTSUP;
	}
	if (so->sobase_fport) {
		return -EALREADY;
	}

	laddr.as_u32 = INADDR_ANY;
	rc = gt_so_route(laddr, faddr, &r);
	if (rc) {
		return rc;
	}
	laddr = r.rt_ifa->ria_addr.ip4;

	n = EPHEMERAL_PORT_MAX - EPHEMERAL_PORT_MIN + 1;
	for (i = 0; i < n; ++i) {
		eport = route_ifaddr_next_port(r.rt_ifa);
		lport = hton16(eport);
		rc = gt_worker_rss_is_symmetric(r.rt_ifp, laddr.as_u32,
						faddr.as_u32, lport, fport);
		if (!rc) {
			continue;
		}
		h = GT_SO_HASH(faddr, lport, fport);
		b = gt_htable_bucket_get(&gt_so_main->tbl_connected, h);
		GT_HTABLE_BUCKET_LOCK(b);
		tmp = gt_so_lookup_connected(b, so->sobase_proto, laddr, faddr,
					     lport, fport);
		if (tmp == NULL) {
			so->sobase_laddr = laddr;
			so->sobase_faddr = faddr;
			so->sobase_lport = lport;
			so->sobase_fport = fport;
			gt_dlist_insert_tail_rcu(&b->htb_head,
						 &so->sobase_connect_list);
			GT_HTABLE_BUCKET_UNLOCK(b);
			return 0;
		}
		GT_HTABLE_BUCKET_UNLOCK(b);
	}

	return -EADDRINUSE;
}

int
gt_so_listen(struct gt_file *fp, int backlog)
{
	int rc;

	rc = gt_so_impl()->so_listen(fp, backlog);

	return rc;
}

int
gt_so_accept(struct gt_file **fpp, struct gt_file *lfp, struct sockaddr *addr,
	     socklen_t *addrlen, int flags)
{
	int rc;
	struct gt_sock *so;

	rc = gt_so_impl()->so_accept(fpp, lfp);

	if (rc == 0) {
		so = gt_fptoso(*fpp);

		gt_set_sockaddr(addr, addrlen, so->sobase_faddr,
				so->sobase_fport);

		file_open(*fpp);

		if (flags & SOCK_NONBLOCK) {
			(*fpp)->fl_blocked = 0;
		}

		rc = file_get_fd(*fpp);
	}

	return rc;
}

void
gt_so_close(struct gt_file *fp)
{
	int rc;

	rc = gt_so_impl()->so_close(fp);

	GT_UNUSED(rc);
}

void
gt_so_abort(struct gt_file *fp)
{
	const struct gt_so_ops *impl;
	struct gt_socket_worker *wrk;

	// Not gt_so_impl(): the controller's may be another implementation
	wrk = gt_so_main->so_workers + fp->fl_worker_index;
	impl = gt_socket_impl_from_str(wrk->sow_impl_name);
	(*impl->so_abort)(fp);
}

int
gt_so_recvfrom(struct gt_file *fp, const struct iovec *iov, int iovcnt,
	       int flags, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = gt_so_impl()->so_recvfrom(fp, iov, iovcnt, flags, addr, addrlen);

	return rc;
}

int
gt_so_aio_recvfrom(struct gt_file *fp, struct iovec *iov, int flags,
		   struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = gt_so_impl()->so_aio_recvfrom(fp, iov, flags, addr, addrlen);

	return rc;
}

int
gt_so_recvdrain(struct gt_file *fp, int len)
{
	int rc;

	rc = gt_so_impl()->so_recvdrain(fp, len);

	return rc;
}

int
gt_so_sendto(struct gt_file *fp, const struct iovec *iov, int iovcnt, int flags,
	     const struct sockaddr_in *dest_addr)
{
	int rc;

	rc = gt_so_impl()->so_sendto(fp, iov, iovcnt, flags, dest_addr);

	if (rc == -EPIPE && (flags & MSG_NOSIGNAL) == 0) {
		raise(SIGPIPE);
	}

	return rc;
}

int
gt_so_ioctl(struct gt_file *fp, unsigned long request, uintptr_t arg)
{
	int rc;

	rc = gt_so_impl()->so_ioctl(fp, request, arg);

	return rc;
}

int
gt_so_getsockopt(struct gt_file *fp, int level, int optname, void *optval,
		 socklen_t *optlen)
{
	int rc;

	rc = gt_so_impl()->so_getsockopt(fp, level, optname, optval, optlen);

	return rc;
}

int
gt_so_setsockopt(struct gt_file *fp, int level, int optname, const void *optval,
		 socklen_t optlen)
{
	int rc;

	rc = gt_so_impl()->so_setsockopt(fp, level, optname, optval, optlen);

	return rc;
}

int
gt_so_getsockname(struct gt_file *fp, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;
	struct gt_sock *so;

	so = gt_fptoso(fp);

	rc = gt_set_sockaddr(addr, addrlen, so->sobase_laddr, so->sobase_lport);

	return rc;
}

int
gt_so_getpeername(struct gt_file *fp, struct sockaddr *addr, socklen_t *addrlen)
{
	int rc;

	rc = gt_so_impl()->so_getpeername(fp, addr, addrlen);

	return rc;
}

// ip4-socket-input, in front of ip4-lookup. What isn't to be routed on goes
// to the sockets: what is for our addresses, broadcast or multicast.
int
gt_socket_ip4_input_node(struct dev_pkt *pkt, struct gt_packet_metadata *pmd)
{
	int rc;
	struct gt_ip4_addr daddr;

	daddr.as_u32 = pmd->pmd_ih->ih_daddr;
	if (route_ifaddr_get4(daddr.as_u32) == NULL &&
	    !gt_ip4_addr_is_multicast(&daddr) &&
	    !gt_ip4_addr_is_broadcast(&daddr)) {
		return GT_PACKET_NODE_CONTINUE;
	}

	rc = gt_so_impl()->so_ip4_input(pmd);
	if (rc == IN_OK) {
		return GT_PACKET_NODE_CONSUME;
	} else if (rc == IN_DROP) {
		return GT_SO_IP4_INPUT_NEXT_DROP;
	} else {
		// The socket is another worker's
		pmd->pmd_worker_index = rc;
		return GT_SO_IP4_INPUT_NEXT_HANDOFF;
	}
}

void
gt_socket_module_worker_start(void *m)
{
	int rc;
	struct gt_socket_worker *wrk;

	gt_so_main = m;
	wrk = gt_so_main->so_workers + gt_get_worker_index();

	gt_slab_init(&wrk->sow_sockbuf_slab, gt_get_worker_arena(),
		     SOCKBUF_CHUNK_SIZE, GT_L1_CACHE_BYTES);

	rc = init_files(wrk);
	if (rc) {
		gt_dbg("FAILED!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		//		return rc;
	}

	wrk->impl = gt_socket_impl_from_str(gt_so_main->so_impl_name);
	gt_strzcpy(wrk->sow_impl_name, gt_so_main->so_impl_name,
		   sizeof(wrk->sow_impl_name));
}

void
gt_socket_module_worker_stop(void)
{
}

void
gt_socket_module_tx(void)
{
	gt_so_tx_flush();
}
