// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>
#include <string.h>

#include <gbtcp/common/fd.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>
#include <gbtcp/common/sys.h>

void
gt_fd_context_init(struct gt_fd_context *ctx)
{
	ctx->fdc_nr_used = 0;
	ctx->fdc_is_waiting = 0;
	memset(ctx->fdc_buf, 0, sizeof(ctx->fdc_buf));
	gt_dlist_init(&ctx->fdc_deferred_head);
}

int
gt_fd_add(struct gt_fd_context *ctx, int fd_fd, void *udata,
	  gt_fd_handler_f fn, struct gt_fd **res_fd)
{
	int i, id;
	struct gt_fd *fd;

	assert(fd_fd >= 0);
	assert(fd_fd < UINT16_MAX);
	assert(fn != NULL);
	assert(ctx->fdc_nr_used < GT_ARRAY_SIZE(ctx->fdc_used));
	id = -1;
	for (i = 0; i < GT_ARRAY_SIZE(ctx->fdc_buf); ++i) {
		fd = ctx->fdc_buf + i;
		if (fd->fd_ref_cnt) {
			if (fd->fd_handler != NULL && fd->fd_fd == fd_fd) {
				gt_die("Duplicate; fd=%d", fd_fd);
			}
		} else {
			if (id == -1) {
				id = i;
			}
		}
	}
	assert(id != -1);
	fd = ctx->fdc_buf + id;
	memset(fd, 0, sizeof(*fd));
	fd->fd_fd = fd_fd;
	fd->fd_ref_cnt = 1;
	fd->fd_events = 0;
	fd->fd_handler = fn;
	fd->fd_udata = udata;
	fd->fd_id = ctx->fdc_nr_used;
	ctx->fdc_used[fd->fd_id] = fd;
	ctx->fdc_nr_used++;
	*res_fd = fd;
	return 0;
}

static int
gt_fd_unref(struct gt_fd_context *ctx, struct gt_fd *fd)
{
	int ref_cnt;
	struct gt_fd *last;

	assert(fd->fd_ref_cnt > 0);
	fd->fd_ref_cnt--;
	ref_cnt = fd->fd_ref_cnt;
	if (ref_cnt == 0) {
		assert(fd->fd_id < ctx->fdc_nr_used);
		if (fd->fd_id != ctx->fdc_nr_used - 1) {
			last = ctx->fdc_used[ctx->fdc_nr_used - 1];
			ctx->fdc_used[fd->fd_id] = last;
			ctx->fdc_used[fd->fd_id]->fd_id = fd->fd_id;
		}
		ctx->fdc_nr_used--;
	}
	return ref_cnt;
}

void
gt_fd_del(struct gt_fd_context *ctx, struct gt_fd *fd)
{
	if (fd != NULL) {
		assert(fd->fd_handler != NULL);
		assert(fd->fd_id < ctx->fdc_nr_used);
		assert(fd == ctx->fdc_used[fd->fd_id]);
		fd->fd_handler = NULL;
		gt_fd_unref(ctx, fd);
	}
}

void
gt_fd_set(struct gt_fd_context *ctx, struct gt_fd *fd, short events)
{
	assert(events);
	assert((events & ~(POLLIN | POLLOUT)) == 0);
	assert(fd != NULL);
	assert(fd->fd_ref_cnt);
	assert(fd->fd_id < ctx->fdc_nr_used);
	assert(fd == ctx->fdc_used[fd->fd_id]);
	fd->fd_events |= events;
}

void
gt_fd_clear(struct gt_fd_context *ctx, struct gt_fd *fd, short events)
{
	assert(events);
	assert(fd != NULL);
	assert(fd->fd_id < ctx->fdc_nr_used);
	assert(fd == ctx->fdc_used[fd->fd_id]);
	assert((events & ~(POLLIN | POLLOUT)) == 0);
	fd->fd_events &= ~events;
}

int
gt_fd_is_set(struct gt_fd *fd, short events)
{
	return GT_FLAG_ISSET(fd->fd_events, events);
}

void
gt_deferred_init(struct gt_deferred_entry *de)
{
	de->deferred_fn = NULL;
}

u8
gt_deferred_is_pending(struct gt_deferred_entry *de)
{
	return de->deferred_fn != NULL;
}

void
gt_deferred_add(struct gt_fd_context *ctx, struct gt_deferred_entry *de,
		gt_deferred_f fn)
{
	if (de->deferred_fn == NULL) {
		de->deferred_fn = fn;
		GT_DLIST_INSERT_TAIL(&ctx->fdc_deferred_head, de,
				     deferred_link);
	}
}

void
gt_deferred_cancel(struct gt_deferred_entry *de)
{
	if (de->deferred_fn != NULL) {
		GT_DLIST_REMOVE(de, deferred_link);
		de->deferred_fn = NULL;
	}
}

void
gt_deferred_call(struct gt_fd_context *ctx)
{
	gt_deferred_f fn;
	struct gt_dlist *head;
	struct gt_deferred_entry *de;

	head = &ctx->fdc_deferred_head;
	while (!gt_dlist_is_empty(head)) {
		de = GT_DLIST_FIRST(head, struct gt_deferred_entry,
				    deferred_link);
		fn = de->deferred_fn;
		gt_deferred_cancel(de);
		(*fn)(de);
	}
}

void
gt_deferred_stash(struct gt_fd_context *ctx, struct gt_dlist *stash)
{
	gt_dlist_init(stash);
	gt_dlist_splice_tail_init(stash, &ctx->fdc_deferred_head);
}

void
gt_deferred_unstash(struct gt_fd_context *ctx, struct gt_dlist *stash)
{
	struct gt_dlist *head;

	head = &ctx->fdc_deferred_head;
	gt_dlist_splice_tail_init(stash, head);
	gt_dlist_splice_tail_init(head, stash);
}

void
gt_fd_poll_init(struct gt_fd_poll *p, struct gt_fd_context *ctx)
{
	p->fdp_ctx = ctx;
	p->fdp_to = 0;
	p->fdp_nr_added = 0;
	p->fdp_nr_pfds = 0;
}

int
gt_fd_poll_add3(struct gt_fd_poll *p, int fd, short events)
{
	int i;

	i = p->fdp_nr_added;
	if (i == GT_ARRAY_SIZE(p->fdp_pfds)) {
		return -ENFILE;
	}

	p->fdp_nr_added++;
	p->fdp_nr_pfds++;
	p->fdp_pfds[i].fd = fd;
	p->fdp_pfds[i].events = events;
	p->fdp_pfds[i].revents = 0;
	return i;
}

void
gt_fd_poll_prepare(struct gt_fd_poll *p, u64 to_max, struct timespec *to)
{
	int i;
	u64 t;
	struct pollfd *pfd;
	struct gt_fd *fd;
	struct gt_fd_context *ctx;

	ctx = p->fdp_ctx;
	p->fdp_nr_pfds = p->fdp_nr_added;

	for (i = 0; i < ctx->fdc_nr_used; ++i) {
		if (p->fdp_nr_pfds == FD_SETSIZE) {
			break;
		}
		fd = ctx->fdc_used[i];
		if (fd->fd_handler == NULL || fd->fd_events == 0) {
			continue;
		}
		assert(fd->fd_ref_cnt < UINT16_MAX);
		fd->fd_ref_cnt++;
		pfd = p->fdp_pfds + p->fdp_nr_pfds;
		pfd->fd = fd->fd_fd;
		pfd->events = fd->fd_events;
		p->fdp_events[p->fdp_nr_pfds - p->fdp_nr_added] = fd;
		p->fdp_nr_pfds++;
	}

	if (p->fdp_to == 0 || !gt_dlist_is_empty(&ctx->fdc_deferred_head)) {
		t = 0;
	} else {
		t = GT_MIN(p->fdp_to, to_max);
	}
	to->tv_sec = t / GT_NSEC_PER_SEC;
	to->tv_nsec = t % GT_NSEC_PER_SEC;
}

int
gt_fd_poll_wait(struct gt_logger *logger, struct gt_fd_poll *p,
		const struct timespec *to, const sigset_t *sigmask)
{
	return gt_sys_ppoll(logger, p->fdp_pfds, p->fdp_nr_pfds, to, sigmask);
}

// Drops the references gt_fd_poll_prepare() took, calling no handler: for a
// wait that failed and so left revents unset
void
gt_fd_poll_release(struct gt_fd_poll *p)
{
	int i;

	for (i = p->fdp_nr_added; i < p->fdp_nr_pfds; ++i) {
		gt_fd_unref(p->fdp_ctx, p->fdp_events[i - p->fdp_nr_added]);
	}
}

static int
gt_fd_call(struct gt_fd *fd, short revents)
{
	int rc;

	rc = (*fd->fd_handler)(fd->fd_udata, revents);
	return rc;
}

u16
gt_fd_poll_dispatch(struct gt_fd_poll *p, u64 elapsed, u8 *res_throttled)
{
	int i, rc;
	u16 nr_fired;
	u8 throttled;
	struct pollfd *pfd;
	struct gt_fd *fd;
	struct gt_fd_context *ctx;

	ctx = p->fdp_ctx;

	if (elapsed > p->fdp_to) {
		p->fdp_to = 0;
	} else {
		p->fdp_to -= elapsed;
	}

	nr_fired = 0;
	throttled = 0;
	ctx->fdc_is_waiting = 1;
	for (i = p->fdp_nr_added; i < p->fdp_nr_pfds; ++i) {
		fd = p->fdp_events[i - p->fdp_nr_added];
		pfd = p->fdp_pfds + i;
		if (pfd->revents) {
			nr_fired++;
			if (fd->fd_handler != NULL) {
				assert(pfd->fd == fd->fd_fd);
				rc = gt_fd_call(fd, pfd->revents);
				if (rc) {
					assert(rc == -EAGAIN);
					throttled = 1;
				}
			}
			pfd->revents = 0;
		}
		gt_fd_unref(ctx, fd);
	}
	ctx->fdc_is_waiting = 0;

	gt_deferred_call(ctx);

	if (res_throttled != NULL) {
		*res_throttled = throttled;
	}

	return nr_fired;
}

int
gt_fd_wait(struct gt_logger *logger, struct gt_fd_context *ctx, u64 to,
	   const sigset_t *sigmask)
{
	int rc;
	struct timespec ts;
	struct gt_fd_poll p;

	if (ctx->fdc_is_waiting) {
		return -EAGAIN;
	}

	gt_fd_poll_init(&p, ctx);
	p.fdp_to = to;
	gt_fd_poll_prepare(&p, to, &ts);

	rc = gt_fd_poll_wait(logger, &p, &ts, sigmask);
	if (rc < 0) {
		gt_fd_poll_release(&p);
		return rc;
	}

	return gt_fd_poll_dispatch(&p, 0, NULL);
}
