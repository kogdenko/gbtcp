// SPDX-License-Identifier: LGPL-2.1-only

#include <ctype.h>
#include <errno.h>
#include <string.h>

#include <gbtcp/common/allocator.h>
#include <gbtcp/common/api.h>
#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/vector.h>

#define GT_PBC_MAGIC 0xa701

#define GT_API_MSG_TYPE_REQUEST 1
#define GT_API_MSG_TYPE_REPLY 2

#define GT_API_MSG_NAME_SIZE_MAX 128
#define GT_API_BUF_SIZE_MAX 16384

struct gt_api_req_handler {
	struct gt_dlist req_link;
	char req_name[GT_API_MSG_NAME_SIZE_MAX];
	u8 req_is_dump;
	gt_api_request_handler_f req_handler;
	gt_api_callback_f req_send_callback;
	gt_api_callback_f req_free_callback;
};

static int gt_api_conn_handler(void *udata, short events);
static void gt_api_conn_process(struct gt_deferred_entry *de);

struct gt_api_header {
	be32_t ah_payload_size;
	be16_t ah_type;
	be16_t ah_code;
} __attribute__((packed));

#define gt_api_vec_free(cp, v) \
	gt_vec_free((cp)->cn_pbc_allocator.our_allocator, v)
#define gt_api_vec_reserve(cp, v, capacity) \
	gt_vec_reserve((cp)->cn_pbc_allocator.our_allocator, v, capacity)
#define gt_api_vec_resize(cp, v, size, flags) \
	gt_vec_resize((cp)->cn_pbc_allocator.our_allocator, v, size, flags)
#define gt_api_vec_pop_front(cp, v, n) \
	gt_vec_pop_front((cp)->cn_pbc_allocator.our_allocator, v, n)

struct gt_pbc_header {
	u8 ph_pad[sizeof(unsigned long) - sizeof(u16)];
	u16 ph_magic;
};

_Static_assert(sizeof(struct gt_pbc_header) == sizeof(unsigned long),
	       "pbc header must be one word");
_Static_assert(offsetof(struct gt_pbc_header, ph_magic) ==
		       sizeof(struct gt_pbc_header) - sizeof(u16),
	       "pbc magic must be the last field");

static void *
gt__pbc_alloc(void *allocator_data, unsigned long size)
{
	struct gt_allocator *a;
	struct gt_pbc_allocator *pbc_allocator;
	struct gt_pbc_header *hdr;

	pbc_allocator = allocator_data;
	a = pbc_allocator->our_allocator;

	hdr = gt_malloc(a, sizeof(*hdr) + size, 0);
	if (hdr == NULL) {
		return NULL;
	}
	hdr->ph_magic = GT_PBC_MAGIC;
	return hdr + 1;
}

static void
gt__pbc_free(void *allocator_data, void *pointer)
{
	u16 *magic;
	struct gt_allocator *a;
	struct gt_pbc_allocator *pbc_allocator;

	pbc_allocator = allocator_data;
	a = pbc_allocator->our_allocator;

	magic = (u16 *)pointer - 1;
	switch (*magic) {
	case GT_PBC_MAGIC:
		gt_free_internal(a, (struct gt_pbc_header *)pointer - 1);
		break;

	case GT_VEC_MAGIC:
		gt_vec_free(a, pointer);
		break;

	default:
		GT_BUG0;
	}
}

void *
gt_pbc_alloc(struct gt_api_conn *cp, unsigned long size)
{
	return gt__pbc_alloc(&cp->cn_pbc_allocator.protobuf_allocator, size);
}

void
gt_pbc_free(struct gt_api_conn *cp, void *pointer)
{
	gt__pbc_free(&cp->cn_pbc_allocator.protobuf_allocator, pointer);
}

char *
gt_pbc_strdup(struct gt_api_conn *cp, const char *s)
{
	unsigned long size;
	char *dst;

	size = strlen(s) + 1;
	dst = gt_pbc_alloc(cp, size);
	if (dst != NULL) {
		memcpy(dst, s, size);
	}
	return dst;
}

struct gt_api_conn *
gt_api_conn_alloc(struct gt_allocator *a, struct gt_fd_context *fd_ctx)
{
	struct gt_api_conn *cp;

	cp = gt_memalign(a, sizeof(struct gt_api_conn), GT_L1_CACHE_BYTES, 0);
	if (cp != NULL) {
		gt_api_conn_init(cp, a, fd_ctx);
	}
	return cp;
}

void
gt_api_conn_free(struct gt_api_conn *cp)
{
	gt_free_internal(cp->cn_pbc_allocator.our_allocator, cp);
}

void
gt_api_conn_init(struct gt_api_conn *cp, struct gt_allocator *a,
		 struct gt_fd_context *fd_ctx)
{
	ProtobufCAllocator *pba;

	memset(cp, 0, sizeof(*cp));
	cp->cn_fd = -1;
	cp->cn_fd_ctx = fd_ctx;
	cp->cn_pbc_allocator.our_allocator = a;
	gt_dlist_init(&cp->cn_req_handler_head);
	gt_dlist_init(&cp->cn_server.accepted_head);
	gt_deferred_init(&cp->cn_deferred_entry);

	pba = &cp->cn_pbc_allocator.protobuf_allocator;
	pba->alloc = gt__pbc_alloc;
	pba->free = gt__pbc_free;
	pba->allocator_data = &cp->cn_pbc_allocator;
}

void
gt_api_conn_set_logger(struct gt_api_conn *cp, struct gt_logger *logger)
{
	struct gt_api_conn *conn;

	cp->cn_logger = logger;
	GT_DLIST_FOREACH(conn, &cp->cn_server.accepted_head,
			 cn_server.accepted_link) {
		conn->cn_logger = logger;
	}
}

int
gt_api_conn_get_fd(struct gt_api_conn *cp)
{
	return cp->cn_fd;
}

u8
gt_api_conn_is_opened(struct gt_api_conn *cp)
{
	return cp->cn_fd >= 0;
}

u8
gt_api_conn_is_busy(struct gt_api_conn *cp)
{
	return cp->cn_client.reply_handler != NULL;
}

static int
gt_api_conn_open(struct gt_api_conn *cp, int fd, gt_fd_handler_f fn)
{
	int rc;

	assert(cp->cn_fd < 0);
	cp->cn_fd = fd;
	rc = gt_fd_add(cp->cn_fd_ctx, cp->cn_fd, cp, fn, &cp->cn_event);
	if (rc == 0) {
		gt_fd_set(cp->cn_fd_ctx, cp->cn_event, POLLIN);
	}
	return rc;
}

static int
gt_api_conn_send(struct gt_api_conn *cp)
{
	unsigned long size;
	ssize_t rc;

	size = gt_vec_size(cp->cn_sndbuf);
	if (size == 0) {
		return 0;
	}

	if (cp->cn_throttled) {
		return 0;
	}

	rc = gt_sys_send(cp->cn_logger, cp->cn_fd, cp->cn_sndbuf, size,
			 MSG_NOSIGNAL);
	if (rc > 0) {
		gt_api_vec_pop_front(cp, cp->cn_sndbuf, rc);
	}

	if (rc == -EAGAIN || rc < size) {
		cp->cn_throttled = 1;
		gt_fd_set(cp->cn_fd_ctx, cp->cn_event, POLLOUT);
	} else if (rc < 0) {
		return rc;
	}

	return 0;
}

static void
gt_api_server_done(struct gt_api_conn *cp)
{
	if (cp->cn_server.req_handler != NULL) {
		(*cp->cn_server.req_handler->req_free_callback)(cp);
		cp->cn_server.req_handler = NULL;
	}
}

static void
gt_api_conn_free_req_handlers(struct gt_api_conn *cp)
{
	struct gt_api_req_handler *req;

	while (!gt_dlist_is_empty(&cp->cn_req_handler_head)) {
		req = GT_DLIST_FIRST(&cp->cn_req_handler_head,
				     struct gt_api_req_handler, req_link);
		GT_DLIST_REMOVE(req, req_link);
		gt_api_free(cp, req);
	}
}

void
gt_api__conn_close(struct gt_api_conn *cp)
{
	int fd;
	u8 accepted;
	struct gt_logger *logger;
	gt_api_reply_handler_f reply_handler;

	fd = cp->cn_fd;
	if (fd < 0) {
		return;
	}

	cp->cn_fd = -1;

	if (cp->cn_listener != NULL) {
		GT_DLIST_REMOVE(cp, cn_server.accepted_link);
	}

	reply_handler = cp->cn_client.reply_handler;
	if (reply_handler != NULL) {
		cp->cn_client.reply_handler = NULL;
		(*reply_handler)(cp, ECONNRESET, NULL, 0);
	}

	gt_api_server_done(cp);

	if (cp->cn_close_callback != NULL) {
		(*cp->cn_close_callback)(cp);
	}

	gt_deferred_cancel(&cp->cn_deferred_entry);

	gt_sys_close(cp->cn_logger, fd);
	gt_fd_del(cp->cn_fd_ctx, cp->cn_event);
	gt_api_vec_free(cp, cp->cn_rcvbuf);
	gt_api_vec_free(cp, cp->cn_sndbuf);

	gt_api_conn_free_req_handlers(cp);

	accepted = cp->cn_accepted;
	logger = cp->cn_logger;
	gt_api_conn_init(cp, cp->cn_pbc_allocator.our_allocator, cp->cn_fd_ctx);
	cp->cn_accepted = accepted;
	cp->cn_logger = logger;
}

static void
gt_api_conn_drop(struct gt_api_conn *cp)
{
	gt_api_conn_close(cp);
	if (cp->cn_accepted) {
		gt_api_conn_free(cp);
	}
}

void *
gt_api_conn_get_udata(struct gt_api_conn *cp)
{
	return cp->cn_udata;
}

void
gt_api_conn_set_udata(struct gt_api_conn *cp, void *udata)
{
	cp->cn_udata = udata;
}

void
gt_api_conn_set_close_handler(struct gt_api_conn *cp, gt_api_callback_f fn)
{
	cp->cn_close_callback = fn;
}

static int
gt_api_parse_request_name(const char *req_name, int buf_size)
{
	int i;

	for (i = 0; i < buf_size; ++i) {
		if (req_name[i] == '\0') {
			return i + 1;
		} else if (i == GT_API_MSG_NAME_SIZE_MAX) {
			return -EINVAL;
		} else if (!isalnum(req_name[i])) {
			return -EINVAL;
		}
	}

	return -EAGAIN;
}

static int
gt_api_make_request_name(char *dst, const char *src)
{
	int i, len, ch, upper;

	// SnakeCase to camel_case
	upper = 1;
	for (i = 0, len = 0; len < GT_API_MSG_NAME_SIZE_MAX - 1; ++i) {
		ch = src[i];
		if (ch == '_') {
			upper = 1;
		} else if (ch == '\0') {
			break;
		} else {
			dst[len++] = upper ? toupper(ch) : ch;
			upper = 0;
		}
	}

	dst[len] = '\0';

	return len + 1;
}

static int
gt_api_conn_add_request(struct gt_api_conn *cp, u8 **pay, u32 pay_size,
			const char *snake_case)
{
	int rc, off, req_name_size;
	unsigned long req_size;
	char req_name[GT_API_MSG_NAME_SIZE_MAX];
	struct gt_api_header *ah;

	assert(gt_vec_size(cp->cn_sndbuf) == 0);
	req_name_size = gt_api_make_request_name(req_name, snake_case);
	req_size = sizeof(*ah) + req_name_size + pay_size;
	if (req_size > GT_API_BUF_SIZE_MAX) {
		return -EINVAL;
	}

	off = gt_vec_size(cp->cn_sndbuf);
	rc = gt_api_vec_resize(cp, cp->cn_sndbuf, off + req_size, 0);
	if (rc) {
		return -ENOMEM;
	}

	ah = (struct gt_api_header *)((u8 *)cp->cn_sndbuf + off);
	ah->ah_payload_size = hton32(pay_size);
	ah->ah_type = hton16(GT_API_MSG_TYPE_REQUEST);
	ah->ah_code = 0;
	memcpy(ah + 1, req_name, req_name_size);

	if (pay != NULL) {
		*pay = (u8 *)(ah + 1) + req_name_size;
	}
	return 0;
}

static int
gt_api_conn_add_reply(struct gt_api_conn *cp, u8 **pay, u32 pay_size,
		      u32 errnum)
{
	int rc;
	unsigned long off, rpl_size;
	struct gt_api_header *ah;

	rpl_size = sizeof(*ah) + pay_size;
	if (rpl_size > GT_API_BUF_SIZE_MAX) {
		return -EINVAL;
	}

	// ???
	off = gt_vec_size(cp->cn_sndbuf);
	if (pay_size && cp->cn_server.req_handler->req_send_callback != NULL) {
		if (off) {
			assert(cp->cn_throttled);
			return -EAGAIN;
		}
	}

	rc = gt_api_vec_resize(cp, cp->cn_sndbuf, off + rpl_size, 0);
	if (rc) {
		return -ENOMEM;
	}

	ah = (struct gt_api_header *)(cp->cn_sndbuf + off);
	ah->ah_payload_size = hton32(pay_size);
	ah->ah_type = hton16(GT_API_MSG_TYPE_REPLY);
	ah->ah_code = hton16(errnum);

	if (pay != NULL) {
		*pay = (u8 *)(ah + 1);
	}
	return 0;
}

int
gt_api___send_request(struct gt_api_conn *cp, const char *snake_case, void *rq,
		      gt_pb2_get_packed_size_f get_packed_size,
		      gt_pb2_pack_f pack, gt_pb2_free_unpacked_f free_unpacked,
		      gt_api_reply_handler_f handler)
{
	int rc;
	u32 pay_size;
	u8 *pay;

	if (cp->cn_client.reply_handler != NULL) {
		(*free_unpacked)(rq, &cp->cn_pbc_allocator.protobuf_allocator);
		return -EAGAIN;
	}

	pay_size = (*get_packed_size)(rq);
	rc = gt_api_conn_add_request(cp, &pay, pay_size, snake_case);
	if (rc == 0) {
		(*pack)(rq, pay);
		rc = gt_api_conn_send(cp);
	}
	(*free_unpacked)(rq, &cp->cn_pbc_allocator.protobuf_allocator);

	if (rc == 0) {
		cp->cn_client.reply_handler = handler;
		cp->cn_client.is_dump = gt_strendswith(snake_case, "_dump");
	} else {
		gt_api_conn_close(cp);
	}

	return rc;
}

static void
gt_api_send_request_disarm(struct gt_api_conn *cp)
{
	cp->cn_client.handler = NULL;
	cp->cn_client.udata = NULL;
	cp->cn_client.reply_unpack = NULL;
	cp->cn_client.reply_free_unpacked = NULL;
	cp->cn_client.is_exec = 0;
}

static int
gt_api_send_request_handler(struct gt_api_conn *cp, u32 errnum, void *buf,
			    u32 len)
{
	int rc;
	void *rp, *udata;
	ProtobufCAllocator *pba;
	gt_pb2_unpack_f reply_unpack;
	gt_pb2_free_unpacked_f reply_free_unpacked;
	gt_api_handler_f handler;

	handler = cp->cn_client.handler;
	udata = cp->cn_client.udata;
	reply_unpack = cp->cn_client.reply_unpack;
	reply_free_unpacked = cp->cn_client.reply_free_unpacked;

	gt_api_send_request_disarm(cp);

	if (errnum) {
		return (*handler)(cp, udata, errnum, NULL);
	}

	pba = &cp->cn_pbc_allocator.protobuf_allocator;
	rp = (*reply_unpack)(pba, len, buf);
	if (rp == NULL) {
		(*handler)(cp, udata, EINVAL, NULL);
		return -EINVAL;
	}

	rc = (*handler)(cp, udata, 0, rp);
	(*reply_free_unpacked)(rp, pba);
	return rc;
}

static int
gt_api_send_dump_handler(struct gt_api_conn *cp, u32 errnum, void *buf, u32 len)
{
	int rc;
	void *rp, *udata;
	ProtobufCAllocator *pba;
	gt_pb2_unpack_f reply_unpack;
	gt_pb2_free_unpacked_f reply_free_unpacked;
	gt_api_handler_f handler;

	handler = cp->cn_client.handler;
	udata = cp->cn_client.udata;
	reply_unpack = cp->cn_client.reply_unpack;
	reply_free_unpacked = cp->cn_client.reply_free_unpacked;

	if (errnum) {
		gt_api_send_request_disarm(cp);
		return (*handler)(cp, udata, errnum, NULL);
	}

	pba = &cp->cn_pbc_allocator.protobuf_allocator;
	rp = (*reply_unpack)(pba, len, buf);
	if (rp == NULL) {
		cp->cn_client.reply_handler = NULL;
		gt_api_send_request_disarm(cp);
		(*handler)(cp, udata, EINVAL, NULL);
		return -EINVAL;
	}

	rc = (*handler)(cp, udata, 0, rp);
	(*reply_free_unpacked)(rp, pba);
	return rc;
}

int
gt_api__send_request(struct gt_api_conn *cp, const char *snake_case, void *rq,
		     gt_pb2_unpack_f rep_unpack,
		     gt_pb2_get_packed_size_f get_packed_size,
		     gt_pb2_pack_f req_pack,
		     gt_pb2_free_unpacked_f req_free_unpacked,
		     gt_pb2_free_unpacked_f rep_free_unpacked,
		     gt_api_handler_f handler, void *udata)
{
	int rc;
	u8 is_dump;
	gt_api_reply_handler_f trampoline;

	GT_ASSERT(cp->cn_client.reply_handler == NULL);

	cp->cn_client.reply_unpack = rep_unpack;
	cp->cn_client.reply_free_unpacked = rep_free_unpacked;
	cp->cn_client.handler = handler;
	cp->cn_client.udata = udata;

	is_dump = gt_strendswith(snake_case, "_dump");
	if (is_dump) {
		trampoline = gt_api_send_dump_handler;
	} else {
		trampoline = gt_api_send_request_handler;
	}

	rc = gt_api___send_request(cp, snake_case, rq, get_packed_size,
				   req_pack, req_free_unpacked, trampoline);
	if (rc) {
		gt_api_send_request_disarm(cp);
		return rc;
	}

	return 0;
}

static int
gt_api_exec_api_handler(struct gt_api_conn *cp, u32 errnum, void *buf, u32 len)
{
	gt_pb2_unpack_f unpack;
	struct gt_api_exec_context *ctx;

	ctx = cp->cn_client.udata;
	unpack = cp->cn_client.reply_unpack;

	cp->cn_client.udata = NULL;
	cp->cn_client.reply_unpack = NULL;
	cp->cn_client.is_exec = 0;
	ctx->done = 1;

	if (errnum) {
		ctx->rc = -errnum;
		return 0;
	}

	ctx->rp = (*unpack)(&cp->cn_pbc_allocator.protobuf_allocator, len, buf);
	if (ctx->rp == NULL) {
		ctx->rc = -EINVAL;
		return -EINVAL;
	}

	ctx->rc = 0;
	return 0;
}

int
gt_api_exec_start(struct gt_api_conn *cp, struct gt_api_exec_context *ctx,
		  const char *snake_case, gt_pb2_unpack_f rep_unpack, void *rq,
		  gt_pb2_get_packed_size_f get_packed_size,
		  gt_pb2_pack_f req_pack,
		  gt_pb2_free_unpacked_f req_free_unpacked)
{
	int rc;

	// One outstanding request per conn.
	GT_ASSERT(cp->cn_client.reply_handler == NULL);

	ctx->done = 0;
	ctx->rc = 0;
	ctx->rp = NULL;
	cp->cn_client.reply_unpack = rep_unpack;
	cp->cn_client.udata = ctx;
	cp->cn_client.is_exec = 1;

	rc = gt_api___send_request(cp, snake_case, rq, get_packed_size,
				   req_pack, req_free_unpacked,
				   gt_api_exec_api_handler);
	if (rc) {
		// Nothing was sent, so nothing will ever complete this;
		// gt_api___send_request() has already closed the conn.
		gt_api_send_request_disarm(cp);
	}

	return rc;
}

void
gt_api_exec_process(struct gt_api_conn *cp, short revents)
{
	struct gt_dlist stash;

	// Run only what this connection queued.
	gt_deferred_stash(cp->cn_fd_ctx, &stash);
	gt_api_conn_handler(cp, revents);
	gt_deferred_call(cp->cn_fd_ctx);
	gt_deferred_unstash(cp->cn_fd_ctx, &stash);
}

int
gt_api_exec_finish(struct gt_api_conn *cp, struct gt_api_exec_context *ctx,
		   int rc, void **rp)
{
	// Left for the thread's next deferred run, not run here: the caller is
	// about to act on the reply, and only then is the peer whole enough to
	// be asked anything else. A conn that died under the wait cancelled the
	// entry already.
	if (gt_api_conn_is_opened(cp) && !gt_vec_is_empty(cp->cn_rcvbuf)) {
		gt_deferred_add(cp->cn_fd_ctx, &cp->cn_deferred_entry,
				gt_api_conn_process);
	}

	if (rc) {
		return rc;
	}

	if (ctx->rc) {
		return ctx->rc;
	}

	*rp = ctx->rp;
	return 0;
}

int
gt_api_send_reply6(struct gt_api_conn *cp, void *rp, u32 errnum,
		   gt_pb2_get_packed_size_f get_packed_size, gt_pb2_pack_f pack,
		   gt_pb2_free_unpacked_f free_unpacked)
{
	int rc;
	u32 pay_size;
	u8 *pay;

	pay_size = (*get_packed_size)(rp);
	rc = gt_api_conn_add_reply(cp, &pay, pay_size, errnum);
	if (rc == 0) {
		(*pack)(rp, pay);
		rc = gt_api_conn_send(cp);
	}
	(*free_unpacked)(rp, &cp->cn_pbc_allocator.protobuf_allocator);

	if (rc && rc != -EAGAIN) {
		gt_api_conn_close(cp);
	}

	return rc;
}

int
gt_api_free_udata(struct gt_api_conn *cp)
{
	gt_api_free(cp, cp->cn_udata);
	return 0;
}

int
gt_api_nothing(struct gt_api_conn *cp)
{
	return 0;
}

int
gt_api__reg_req_handler(struct gt_api_conn *cp, const char *snake_case,
			gt_api_request_handler_f req_handler,
			gt_api_callback_f send_callback,
			gt_api_callback_f free_callback)

{
	u8 is_dump;
	char req_name[GT_API_MSG_NAME_SIZE_MAX];
	struct gt_api_req_handler *req;

	assert(free_callback != NULL);

	gt_api_make_request_name(req_name, snake_case);

	GT_DLIST_FOREACH(req, &cp->cn_req_handler_head, req_link) {
		if (!strcmp(req->req_name, req_name)) {
			return -EEXIST;
		}
	}

	is_dump = gt_strendswith(snake_case, "_dump");
	if (!is_dump && send_callback != NULL) {
		GT_BUG0;
		return -EINVAL;
	}

	req = gt_memalign(cp->cn_pbc_allocator.our_allocator, sizeof(*req),
			  GT_L1_CACHE_BYTES, 0);
	if (req == NULL) {
		return -ENOMEM;
	}

	req->req_is_dump = is_dump;
	gt_strzcpy(req->req_name, req_name, sizeof(req->req_name));
	req->req_handler = req_handler;
	req->req_send_callback = send_callback;
	req->req_free_callback = free_callback;

	GT_DLIST_INSERT_TAIL(&cp->cn_req_handler_head, req, req_link);

	return 0;
}

int
gt_api__unreg_req_handler(struct gt_api_conn *cp, const char *snake_case)
{
	char req_name[GT_API_MSG_NAME_SIZE_MAX];
	struct gt_api_req_handler *req, *tmp;
	struct gt_api_conn *conn;

	gt_api_make_request_name(req_name, snake_case);

	req = NULL;
	GT_DLIST_FOREACH(tmp, &cp->cn_req_handler_head, req_link) {
		if (!strcmp(tmp->req_name, req_name)) {
			req = tmp;
			break;
		}
	}
	if (req == NULL) {
		return -ESRCH;
	}

	if (cp->cn_server.req_handler == req) {
		return -EBUSY;
	}

	// A close callback may close the other conns.
restart:
	GT_DLIST_FOREACH(conn, &cp->cn_server.accepted_head,
			 cn_server.accepted_link) {
		if (conn->cn_server.req_handler == req) {
			gt_api_conn_close(conn);
			gt_api_conn_free(conn);
			goto restart;
		}
	}

	GT_DLIST_REMOVE(req, req_link);
	gt_api_free(cp, req);

	return 0;
}

static int
gt_api_server_after_handler(struct gt_api_conn *cp, int user_rc)
{
	int rc, errnum;
	u8 send;
	struct gt_api_req_handler *req;

	if (!gt_api_conn_is_opened(cp)) {
		return -ECONNRESET;
	}

	send = rc = 0;
	req = cp->cn_server.req_handler;
	if (req->req_is_dump) {
		if (user_rc == -EAGAIN) {
			return 0;
		}
		errnum = user_rc == 0 ? EAGAIN : -user_rc;
		rc = gt_api_conn_add_reply(cp, NULL, 0, errnum);
		send = 1;
	} else {
		if (user_rc < 0) {
			rc = gt_api_conn_add_reply(cp, NULL, 0, -user_rc);
			send = 1;
		}
	}

	if (send && rc == 0) {
		rc = gt_api_conn_send(cp);
	}

	gt_api_server_done(cp);

	return rc;
}

static struct gt_api_req_handler *
gt_api_conn_find_req_handler(struct gt_api_conn *cp, const char *req_name)
{
	struct gt_api_req_handler *req;

	GT_DLIST_FOREACH(req, &cp->cn_req_handler_head, req_link) {
		if (!strcmp(req->req_name, req_name)) {
			return req;
		}
	}

	if (cp->cn_listener != NULL) {
		return gt_api_conn_find_req_handler(cp->cn_listener, req_name);
	}

	return NULL;
}

static int
gt_api_conn_recv_request(struct gt_api_conn *cp, struct gt_api_header *ah,
			 unsigned long size)
{
	int rc, msg_size;
	u32 pay_size;
	u8 *pay;
	char *req_name;
	struct gt_api_req_handler *req;

	if (cp->cn_server.req_handler != NULL) {
		return -EBUSY;
	}

	pay_size = ntoh32(ah->ah_payload_size);
	if (pay_size >= GT_API_BUF_SIZE_MAX) {
		return -EINVAL;
	}

	req_name = (char *)(ah + 1);
	rc = gt_api_parse_request_name(req_name, size - sizeof(*ah));
	if (rc < 0) {
		return rc;
	}

	msg_size = sizeof(*ah) + rc + pay_size;
	pay = (u8 *)ah + msg_size - pay_size;

	if (size < msg_size) {
		return -EAGAIN;
	}

	req = gt_api_conn_find_req_handler(cp, req_name);
	if (req == NULL) {
		return -ESRCH;
	}

	cp->cn_server.req_handler = req;

	rc = (*req->req_handler)(cp, pay, pay_size);
	assert(rc <= 0);

	rc = gt_api_server_after_handler(cp, rc);
	if (rc) {
		return rc;
	}

	return msg_size;
}

static int
gt_api_conn_recv_reply(struct gt_api_conn *cp, struct gt_api_header *ah,
		       unsigned long size, u8 *stop)
{
	int rc, msg_size;
	u16 errnum;
	u32 pay_size;
	u8 *pay;
	gt_api_reply_handler_f handler;

	if (cp->cn_client.reply_handler == NULL) {
		return -EINVAL;
	}

	pay_size = ntoh32(ah->ah_payload_size);
	if (pay_size >= GT_API_BUF_SIZE_MAX) {
		return -EINVAL;
	}

	errnum = ntoh16(ah->ah_code);

	msg_size = sizeof(*ah) + pay_size;
	pay = (u8 *)(ah + 1);

	if (size < msg_size) {
		return -EAGAIN;
	}

	handler = cp->cn_client.reply_handler;

	*stop = cp->cn_client.is_exec;

	if (cp->cn_client.is_dump == 0) {
		cp->cn_client.reply_handler = NULL;
	}

	rc = (*handler)(cp, errnum, pay, pay_size);
	GT_ASSERT(rc <= 0);
	GT_ASSERT(rc != -EAGAIN);
	if (rc) {
		return rc;
	}

	if (!gt_api_conn_is_opened(cp)) {
		// The handler closed the conn and said nothing about it/
		return -ECONNRESET;
	}

	if (errnum && cp->cn_client.reply_handler == handler) {
		cp->cn_client.reply_handler = NULL;
	}

	return msg_size;
}

static int
gt_api_conn_recv(struct gt_api_conn *cp, unsigned long off, u8 *stop)
{
	unsigned long size;
	u16 type;
	struct gt_api_header *ah;

	size = gt_vec_size(cp->cn_rcvbuf) - off;

	if (size < sizeof(*ah)) {
		return -EAGAIN;
	}

	ah = (struct gt_api_header *)(cp->cn_rcvbuf + off);
	type = ntoh16(ah->ah_type);
	switch (type) {
	case GT_API_MSG_TYPE_REQUEST:
		return gt_api_conn_recv_request(cp, ah, size);

	case GT_API_MSG_TYPE_REPLY:
		return gt_api_conn_recv_reply(cp, ah, size, stop);

	default:
		return -EINVAL;
	}
}

static void
gt_api_conn_process(struct gt_deferred_entry *de)
{
	int rc;
	u8 stop;
	unsigned long off;
	struct gt_api_conn *cp;

	cp = container_of(de, struct gt_api_conn, cn_deferred_entry);

	off = 0;
	while (1) {
		stop = 0;
		rc = gt_api_conn_recv(cp, off, &stop);
		if (rc < 0) {
			if (rc == -EAGAIN) {
				break;
			} else {
				gt_api_conn_drop(cp);
				return;
			}
		}

		off += rc;

		if (stop) {
			break;
		}
	}

	gt_api_vec_pop_front(cp, cp->cn_rcvbuf, off);
}

static int
gt_api_conn_handler(void *udata, short events)
{
	int rc;
	unsigned long size;
	struct gt_api_conn *cp;
	struct gt_api_req_handler *req;

	cp = udata;

	if (GT_FLAG_ISSET(events, POLLOUT)) {
		cp->cn_throttled = 0;
		gt_fd_clear(cp->cn_fd_ctx, cp->cn_event, POLLOUT);

		gt_api_conn_send(cp);

		req = cp->cn_server.req_handler;
		if (cp->cn_throttled == 0 && req != NULL &&
		    req->req_send_callback != NULL) {
			rc = (*req->req_send_callback)(cp);
			rc = gt_api_server_after_handler(cp, rc);
			if (rc) {
				goto err;
			}
		}
	}

	if (!GT_FLAG_ISSET(events, POLLIN)) {
		return 0;
	}

	size = gt_vec_size(cp->cn_rcvbuf);
	if (size == GT_API_BUF_SIZE_MAX) {
		goto err;
	}
	rc = gt_api_vec_reserve(cp, cp->cn_rcvbuf, GT_API_BUF_SIZE_MAX);
	if (rc < 0) {
		goto err;
	}

	rc = gt_sys_read(cp->cn_logger, cp->cn_fd, cp->cn_rcvbuf + size,
			 GT_API_BUF_SIZE_MAX - size);
	if (rc < 0) {
		if (rc == -EAGAIN) {
			return 0;
		} else {
			goto err;
		}
	} else if (rc == 0) {
		goto err;
	}

	gt_api_vec_resize(cp, cp->cn_rcvbuf, size + rc, 0);

	gt_deferred_add(cp->cn_fd_ctx, &cp->cn_deferred_entry,
			gt_api_conn_process);

	return 0;

err:
	gt_api_conn_drop(cp);
	return 0;
}

int
gt_api_server_adopt(struct gt_api_conn *cp, int fd,
		    struct gt_api_conn **pnew_cp)
{
	int rc;
	struct gt_api_conn *new_cp;

	rc = gt_sys_fcntl_setfl_nonblock(cp->cn_logger, fd, NULL);
	if (rc) {
		goto err;
	}

	new_cp = gt_api_conn_alloc(cp->cn_pbc_allocator.our_allocator,
				   cp->cn_fd_ctx);
	if (new_cp == NULL) {
		rc = -ENOMEM;
		goto err;
	}

	new_cp->cn_logger = cp->cn_logger;
	new_cp->cn_listener = cp;
	new_cp->cn_accepted = 1;
	rc = gt_api_conn_open(new_cp, fd, gt_api_conn_handler);
	if (rc) {
		gt_api_conn_free(new_cp);
		goto err;
	}
	GT_DLIST_INSERT_TAIL(&cp->cn_server.accepted_head, new_cp,
			     cn_server.accepted_link);

	if (pnew_cp != NULL) {
		*pnew_cp = new_cp;
	}
	return 0;

err:
	gt_sys_close(cp->cn_logger, fd);
	return rc;
}

static int
gt_api_accept(void *udata, short events)
{
	int rc;
	struct gt_api_conn *cp;

	cp = udata;
	rc = gt_sys_accept4(cp->cn_logger, cp->cn_fd, NULL, NULL,
			    SOCK_NONBLOCK | SOCK_CLOEXEC);
	if (rc >= 0) {
		gt_api_server_adopt(cp, rc, NULL);
	}
	return 0;
}

int
gt_api_client_open(struct gt_api_conn *cp, int fd)
{
	int rc;

	rc = gt_sys_fcntl_setfl_nonblock(cp->cn_logger, fd, NULL);
	if (rc == 0) {
		rc = gt_api_conn_open(cp, fd, gt_api_conn_handler);
	}
	if (rc) {
		gt_sys_close(cp->cn_logger, fd);
	}
	return rc;
}

int
gt_api_client_connect(struct gt_api_conn *cp, const char *sock_path)
{
	int rc, fd;
	u64 to;
	struct sockaddr_un sun;

	rc = gt_sys_socket(cp->cn_logger, AF_UNIX,
			   SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (rc < 0) {
		return rc;
	}
	fd = rc;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	gt_strzcpy(sun.sun_path, sock_path, sizeof(sun.sun_path));

	to = 2 * GT_NSEC_PER_SEC;
	rc = gt_sys_connect_timed(cp->cn_logger, fd,
				  (struct sockaddr *)&sun, sizeof(sun), &to);
	if (rc < 0) {
		gt_sys_close(cp->cn_logger, fd);
		return rc;
	}

	return gt_api_client_open(cp, fd);
}

void
gt_api_server_init(struct gt_api_conn *cp, struct gt_allocator *alc,
		   struct gt_fd_context *fd_ctx)
{
	gt_api_conn_init(cp, alc, fd_ctx);
}

void
gt_api_server_deinit(struct gt_api_conn *cp)
{
	struct gt_api_conn *conn;

	while (!gt_dlist_is_empty(&cp->cn_server.accepted_head)) {
		conn = GT_DLIST_FIRST(&cp->cn_server.accepted_head,
				      struct gt_api_conn,
				      cn_server.accepted_link);
		gt_api_conn_close(conn);
		gt_api_conn_free(conn);
	}

	gt_api_conn_free_req_handlers(cp);

	gt_api_server_stop(cp);
}

void
gt_api_server_stop(struct gt_api_conn *cp)
{
	int fd;

	fd = cp->cn_fd;
	if (fd < 0) {
		return;
	}

	cp->cn_fd = -1;
	gt_sys_close(cp->cn_logger, fd);
	gt_fd_del(cp->cn_fd_ctx, cp->cn_event);
	cp->cn_event = NULL;
	gt_sys_unlink(cp->cn_logger, GT_API_SOCK_PATH);
}

int
gt_api_server_start(struct gt_api_conn *cp)
{
	int rc, fd;
	struct sockaddr_un sun;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	gt_strzcpy(sun.sun_path, GT_API_SOCK_PATH, sizeof(sun.sun_path));

	rc = gt_sys_socket(cp->cn_logger, AF_UNIX,
			   SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (rc < 0) {
		return rc;
	}
	fd = rc;

	gt_sys_unlink(cp->cn_logger, sun.sun_path);
	rc = gt_sys_bind(cp->cn_logger, fd, (const struct sockaddr *)&sun,
			 sizeof(sun));
	if (rc < 0) {
		goto err;
	}

	rc = gt_sys_listen(cp->cn_logger, fd, 5);
	if (rc < 0) {
		goto err;
	}

	rc = gt_sys_fcntl_setfl_nonblock(cp->cn_logger, fd, NULL);
	if (rc) {
		goto err;
	}

	rc = gt_api_conn_open(cp, fd, gt_api_accept);
	if (rc) {
		goto err;
	}

	return 0;

err:
	gt_sys_close(cp->cn_logger, fd);
	return rc;
}
