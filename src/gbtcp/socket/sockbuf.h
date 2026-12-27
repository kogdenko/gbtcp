// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_SOCKBUF_H
#define GBTCP_SOCKBUF_H

#include <gbtcp/common/list.h>

#define SOCKBUF_CHUNK_SIZE 2048

struct gt_slab;

// Chunks come from the slab of the socket's worker and go back to it, whichever
// thread frees them
struct sock_buf {
	int sob_max;
	int sob_len;
	struct gt_dlist sob_head;
	struct gt_slab *sob_slab;
};

void sockbuf_init(struct sock_buf *, int, struct gt_slab *);
void sockbuf_free(struct sock_buf *);
int sockbuf_full(struct sock_buf *);
void sockbuf_set_max(struct sock_buf *, int);
int sockbuf_space(struct sock_buf *);
int sockbuf_add(struct sock_buf *, const void *, int);
int sockbuf_readv(struct sock_buf *, const struct iovec *, int, int, int);
int sockbuf_readv4(struct sock_buf *, const struct iovec *, int, int);
int sockbuf_read(struct sock_buf *, void *, int, int);
int sockbuf_read_zerocopy(struct sock_buf *, void **);

int sockbuf_drain(struct sock_buf *, int);
void sockbuf_copy(struct sock_buf *, int, u_char *, int);
int sockbuf_rewrite(struct sock_buf *, const void *, int);

#endif // GBTCP_SOCKBUF_H
