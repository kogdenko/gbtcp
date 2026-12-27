// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_FD_H
#define GBTCP_COMMON_FD_H

#include <gbtcp/common/list.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/common/types.h>

typedef int (*gt_fd_handler_f)(void *udata, short revents);

struct gt_fd {
	u16 fd_fd;
	u16 fd_ref_cnt;
	short fd_events;
	u16 fd_id;
	gt_fd_handler_f fd_handler;
	void *fd_udata;
};

struct gt_fd_poll {
	struct gt_fd_context *fdp_ctx;
	u64 fdp_to;
	u16 fdp_nr_pfds;
	u16 fdp_nr_added;
	struct pollfd fdp_pfds[FD_SETSIZE];
	struct gt_fd *fdp_events[FD_SETSIZE];
};

struct gt_fd_context {
	u16 fdc_nr_used;
	u8 fdc_is_waiting;
	struct gt_fd *fdc_used[FD_SETSIZE];
	struct gt_fd fdc_buf[FD_SETSIZE];
	struct gt_dlist fdc_deferred_head;
};

struct gt_deferred_entry;

typedef void (*gt_deferred_f)(struct gt_deferred_entry *de);

struct gt_deferred_entry {
	struct gt_dlist deferred_link;
	gt_deferred_f deferred_fn;
};

void gt_fd_context_init(struct gt_fd_context *ctx);

int gt_fd_add(struct gt_fd_context *ctx, int fd_fd, void *udata,
	      gt_fd_handler_f fn, struct gt_fd **res_fd);
void gt_fd_del(struct gt_fd_context *ctx, struct gt_fd *fd);
void gt_fd_set(struct gt_fd_context *ctx, struct gt_fd *fd, short events);
void gt_fd_clear(struct gt_fd_context *ctx, struct gt_fd *fd, short events);
int gt_fd_is_set(struct gt_fd *fd, short events);

void gt_deferred_init(struct gt_deferred_entry *de);
u8 gt_deferred_is_pending(struct gt_deferred_entry *de);
void gt_deferred_add(struct gt_fd_context *ctx, struct gt_deferred_entry *de,
		     gt_deferred_f fn);
void gt_deferred_cancel(struct gt_deferred_entry *de);
void gt_deferred_call(struct gt_fd_context *ctx);

void gt_deferred_stash(struct gt_fd_context *ctx, struct gt_dlist *stash);
void gt_deferred_unstash(struct gt_fd_context *ctx, struct gt_dlist *stash);

void gt_fd_poll_init(struct gt_fd_poll *p, struct gt_fd_context *ctx);
int gt_fd_poll_add3(struct gt_fd_poll *p, int fd, short events);
#define gt_fd_poll_add(p, pfd) gt_fd_poll_add3(p, (pfd)->fd, (pfd)->events)
void gt_fd_poll_prepare(struct gt_fd_poll *p, u64 to_max, struct timespec *to);
int gt_fd_poll_wait(struct gt_logger *logger, struct gt_fd_poll *p,
		    const struct timespec *to, const sigset_t *sigmask);
void gt_fd_poll_release(struct gt_fd_poll *p);
u16 gt_fd_poll_dispatch(struct gt_fd_poll *p, u64 elapsed, u8 *res_throttled);

int gt_fd_wait(struct gt_logger *logger, struct gt_fd_context *ctx, u64 to,
	       const sigset_t *sigmask);

#endif // GBTCP_COMMON_FD_H
