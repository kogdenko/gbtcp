// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_PID_H
#define GBTCP_PID_H

#include <gbtcp/kernel/subr.h>

int gt_pid_file_open(const char *);
int gt_pid_file_lock(int);
int gt_pid_file_read(int);
int gt_pid_file_write(int, int);
int gt_pid_file_acquire(const char *, int);

#endif // GBTCP_PID_H
