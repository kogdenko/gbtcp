// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_BACKTRACE_H
#define GBTCP_COMMON_BACKTRACE_H

#include <gbtcp/common/list.h>
#include <gbtcp/common/types.h>

struct gt_allocator;
struct gt_bfd;

enum gt_bfd_filetype {
	GT_BFD_UNKNOWN,
	GT_BFD_EXECUTABLE,
	GT_BFD_SHARED_LIBRARY,
};

// The opened bfds are linked on `head`; free them with the allocator they
// were opened with
void gt_bfd_init(struct gt_dlist *head);
void gt_bfd_deinit(struct gt_allocator *alloc, struct gt_dlist *head);

int gt_bfd_open(struct gt_allocator *alloc, struct gt_dlist *head,
		struct gt_bfd **pbfd, const char *path, u8 filetype);

int gt_bfd_close(struct gt_allocator *alloc, struct gt_bfd *bfd);

void gt_print_backtrace(struct gt_dlist *head, int fd);

#endif // GBTCP_COMMON_BACKTRACE_H
