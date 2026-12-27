// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_API_H
#define GBTCP_COMMON_API_H

#include <protobuf-c/protobuf-c.h>

#include <gbtcp/common/fd.h>
#include <gbtcp/common/list.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/types.h>

#define gt_api_free(cp, p) gt_free((cp)->cn_pbc_allocator.our_allocator, p)

#define gt_api_vec_free(cp, v) \
	gt_vec_free((cp)->cn_pbc_allocator.our_allocator, v)
#define gt_api_vec_reserve(cp, v, capacity) \
	gt_vec_reserve((cp)->cn_pbc_allocator.our_allocator, v, capacity)
#define gt_api_vec_resize(cp, v, size, flags) \
	gt_vec_resize((cp)->cn_pbc_allocator.our_allocator, v, size, flags)
#define gt_api_vec_pop_front(cp, v, n) \
	gt_vec_pop_front((cp)->cn_pbc_allocator.our_allocator, v, n)

#define gt_api_alloc_msg(cp, msg, snake_case) \
	({ \
		if (((msg) = gt_pbc_alloc((cp), sizeof(*(msg)))) != NULL) { \
			gt__##snake_case##__init(msg); \
		} \
		msg; \
	})

#define gt_api_alloc_request(cp, request, snake_case) \
	gt_api_alloc_msg(cp, request, snake_case)

#define gt_api_alloc_dump(cp, dump, snake_case) \
	gt_api_alloc_msg(cp, dump, snake_case##_dump)

#define gt_api_alloc_details(cp, details, snake_case) \
	gt_api_alloc_msg(cp, details, snake_case##_details)

#define gt_api_alloc_reply(cp, reply, snake_case) \
	gt_api_alloc_msg(cp, reply, snake_case##_reply)

#define gt_api_free_msg(cp, msg, snake_case) \
	if (msg != NULL) { \
		gt__##snake_case##__free_unpacked( \
			msg, &(cp)->cn_pbc_allocator.protobuf_allocator); \
	}

#define gt_api_free_request(cp, request, snake_case) \
	gt_api_free_msg(cp, request, snake_case)

#define gt_api_free_dump(cp, dump, snake_case) \
	gt_api_free_msg(cp, dump, snake_case##_dump)

#define gt_api_free_details(cp, details, snake_case) \
	gt_api_free_msg(cp, details, snake_case##_details)

#define gt_api_free_reply(cp, reply, snake_case) \
	gt_api_free_msg(cp, reply, snake_case##_reply)

#define gt_api_send_request(cp, rq, snake_case, handler, udata) \
	gt_api__send_request( \
		cp, #snake_case, rq, \
		(gt_pb2_unpack_f)gt__##snake_case##_reply__unpack, \
		(gt_pb2_get_packed_size_f)gt__##snake_case##__get_packed_size, \
		(gt_pb2_pack_f)gt__##snake_case##__pack, \
		(gt_pb2_free_unpacked_f)gt__##snake_case##__free_unpacked, \
		(gt_pb2_free_unpacked_f) \
			gt__##snake_case##_reply__free_unpacked, \
		handler, udata)

#define gt_api_send_dump(cp, rq, snake_case, handler, udata) \
	gt_api__send_request( \
		cp, #snake_case "_dump", rq, \
		(gt_pb2_unpack_f)gt__##snake_case##_details__unpack, \
		(gt_pb2_get_packed_size_f) \
			gt__##snake_case##_dump__get_packed_size, \
		(gt_pb2_pack_f)gt__##snake_case##_dump__pack, \
		(gt_pb2_free_unpacked_f)gt__##snake_case##_dump__free_unpacked, \
		(gt_pb2_free_unpacked_f) \
			gt__##snake_case##_details__free_unpacked, \
		handler, udata)

#define gt_api_send_reply(cp, rp, snake_case) \
	gt_api_send_reply6(cp, rp, 0, \
			   (gt_pb2_get_packed_size_f) \
				   gt__##snake_case##_reply__get_packed_size, \
			   (gt_pb2_pack_f)gt__##snake_case##_reply__pack, \
			   (gt_pb2_free_unpacked_f) \
				   gt__##snake_case##_reply__free_unpacked)

#define gt_api_send_details(cp, rp, snake_case) \
	gt_api_send_reply6( \
		cp, rp, 0, \
		(gt_pb2_get_packed_size_f) \
			gt__##snake_case##_details__get_packed_size, \
		(gt_pb2_pack_f)gt__##snake_case##_details__pack, \
		(gt_pb2_free_unpacked_f) \
			gt__##snake_case##_details__free_unpacked)

#define gt_api_reg_req_handler(cp, snake_case) \
	gt_api__reg_req_handler(cp, #snake_case, \
				gt__##snake_case##_api_handler, NULL, \
				gt_api_nothing)

#define gt_api_reg_dump_handler(cp, snake_case, on_send, on_free) \
	gt_api__reg_req_handler(cp, #snake_case, \
				gt__##snake_case##_api_handler, on_send, \
				on_free)

// Works for dumps too: the name is all a registration is looked up by.
#define gt_api_unreg_req_handler(cp, snake_case) \
	gt_api__unreg_req_handler(cp, #snake_case)

#define GT_API_SERVER_DEFINE_HANDLER(snake_case, handler) \
	static int gt__##snake_case##_api_handler(struct gt_api_conn *cp, \
						  void *buf, u32 len) \
	{ \
		int rc; \
		void *rq; \
\
		rq = gt__##snake_case##__unpack( \
			&cp->cn_pbc_allocator.protobuf_allocator, len, buf); \
		if (rq == NULL) { \
			return -EINVAL; \
		} \
\
		rc = (*handler)(cp, rq); \
		gt__##snake_case##__free_unpacked( \
			rq, &cp->cn_pbc_allocator.protobuf_allocator); \
\
		return rc; \
	}

struct gt_fd;
struct gt_allocator;
struct gt_logger;
struct gt_api_conn;
struct gt_api_req_handler;

// These must match the signatures of the protobuf-c generated
// *__get_packed_size()/*__pack()/*__unpack() functions, which use `size_t`
typedef size_t (*gt_pb2_get_packed_size_f)(void *message);
typedef size_t (*gt_pb2_pack_f)(const void *message, u8 *out);
typedef void *(*gt_pb2_unpack_f)(ProtobufCAllocator *allocator, size_t len,
				 const u8 *data);
typedef void (*gt_pb2_free_unpacked_f)(void *message,
				       ProtobufCAllocator *allocator);

typedef int (*gt_api_callback_f)(struct gt_api_conn *cp);
typedef int (*gt_api_reply_handler_f)(struct gt_api_conn *cp, u32 errnum,
				      void *buf, u32 len);
typedef int (*gt_api_request_handler_f)(struct gt_api_conn *cp, void *buf,
					u32 len);

typedef int (*gt_api_handler_f)(struct gt_api_conn *cp, void *udata, u32 errnum,
				void *rp);

struct gt_pbc_allocator {
	ProtobufCAllocator protobuf_allocator;
	struct gt_allocator *our_allocator;
};

struct gt_api_conn_client {
	u8 is_dump;
	u8 is_exec;
	gt_api_reply_handler_f reply_handler;
	gt_pb2_unpack_f reply_unpack;
	gt_pb2_free_unpacked_f reply_free_unpacked;
	gt_api_handler_f handler;
	void *udata;
};

struct gt_api_conn_server {
	struct gt_api_req_handler *req_handler;
	struct gt_dlist accepted_head;
	struct gt_dlist accepted_link;
};

struct gt_api_conn {
	int cn_fd;
	struct gt_fd *cn_event;
	struct gt_fd_context *cn_fd_ctx;
	struct gt_logger *cn_logger;

	struct gt_pbc_allocator cn_pbc_allocator;

	struct gt_api_conn *cn_listener;

	u8 cn_accepted;

	u8 cn_throttled;
	u8 *cn_rcvbuf;
	u8 *cn_sndbuf;

	void *cn_udata;

	// TODO: use htable
	// TODO: request timer
	struct gt_dlist cn_req_handler_head;

	gt_api_callback_f cn_close_callback;

	struct gt_deferred_entry cn_deferred_entry;

	struct gt_api_conn_server cn_server;
	struct gt_api_conn_client cn_client;
};

void *gt_pbc_alloc(struct gt_api_conn *cp, unsigned long size);
void gt_pbc_free(struct gt_api_conn *cp, void *pointer);
char *gt_pbc_strdup(struct gt_api_conn *cp, const char *s);

struct gt_api_conn *gt_api_conn_alloc(struct gt_allocator *alc,
				      struct gt_fd_context *fd_ctx);
void gt_api_conn_free(struct gt_api_conn *cp);
void gt_api_conn_init(struct gt_api_conn *cp, struct gt_allocator *alc,
		      struct gt_fd_context *fd_ctx);
// A new conn has no logger. Setting it on a listener also sets it on the
// conns the listener has accepted; conns it accepts later inherit it.
void gt_api_conn_set_logger(struct gt_api_conn *cp, struct gt_logger *logger);

int gt_api_conn_get_fd(struct gt_api_conn *cp);

u8 gt_api_conn_is_opened(struct gt_api_conn *cp);

void gt_api__conn_close(struct gt_api_conn *cp);
#define gt_api_conn_close(cp) ({ gt_api__conn_close(cp); })

u8 gt_api_conn_is_busy(struct gt_api_conn *cp);
void *gt_api_conn_get_udata(struct gt_api_conn *cp);
void gt_api_conn_set_udata(struct gt_api_conn *cp, void *udata);
void gt_api_conn_set_close_handler(struct gt_api_conn *cp,
				   gt_api_callback_f fn);

int gt_api__send_request(struct gt_api_conn *cp, const char *snake_case,
			 void *rq, gt_pb2_unpack_f rep_unpack,
			 gt_pb2_get_packed_size_f get_packed_size,
			 gt_pb2_pack_f req_pack,
			 gt_pb2_free_unpacked_f req_free_unpacked,
			 gt_pb2_free_unpacked_f rep_free_unpacked,
			 gt_api_handler_f handler, void *udata);

struct gt_api_exec_context {
	// Set once nothing below will change again -- what the wait spins on.
	u8 done;

	// The result, once done: 0 with rp holding the unpacked reply, or
	// negative. A peer's own errno and this layer's failures share the
	// one number, which is all any caller here needs; tell them apart by
	// handing the peer's result back separately if that ever changes.
	int rc;
	void *rp;
};

// A blocking request, in three steps: start sends it, the caller waits on the
// conn's fd until ctx->done, passing what it gets to process, and finish
// hands the reply back.
int gt_api_exec_start(struct gt_api_conn *cp, struct gt_api_exec_context *ctx,
		      const char *snake_case, gt_pb2_unpack_f rep_unpack,
		      void *rq, gt_pb2_get_packed_size_f get_packed_size,
		      gt_pb2_pack_f req_pack,
		      gt_pb2_free_unpacked_f req_free_unpacked);
void gt_api_exec_process(struct gt_api_conn *cp, short revents);
int gt_api_exec_finish(struct gt_api_conn *cp, struct gt_api_exec_context *ctx,
		       int rc, void **rp);

int gt_api_send_reply6(struct gt_api_conn *cp, void *rp, u32 errnum,
		       gt_pb2_get_packed_size_f get_packed_size,
		       gt_pb2_pack_f pack,
		       gt_pb2_free_unpacked_f free_unpacked);

int gt_api_free_udata(struct gt_api_conn *cp);
int gt_api_nothing(struct gt_api_conn *cp);

int gt_api__reg_req_handler(struct gt_api_conn *cp, const char *name,
			    gt_api_request_handler_f req_handler,
			    gt_api_callback_f send_callback,
			    gt_api_callback_f free_callback);
int gt_api__unreg_req_handler(struct gt_api_conn *cp, const char *snake_case);

int gt_api_client_connect(struct gt_api_conn *cp, const char *sock_path);
// The end of a connection made other than by connect(), e.g. by
// socketpair(). Takes `fd`, closed on failure
int gt_api_client_open(struct gt_api_conn *cp, int fd);

void gt_api_server_init(struct gt_api_conn *cp, struct gt_allocator *alc,
			struct gt_fd_context *fd_ctx);
void gt_api_server_deinit(struct gt_api_conn *cp);
void gt_api_server_stop(struct gt_api_conn *cp);
// Serves `fd` as if it was accepted. Takes `fd`, closed on failure
int gt_api_server_adopt(struct gt_api_conn *cp, int fd,
			struct gt_api_conn **pnew_cp);

int gt_api_server_start(struct gt_api_conn *cp);

#endif
