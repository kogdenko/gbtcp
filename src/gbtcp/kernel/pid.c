// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/log.h>
#include <gbtcp/common/sys.h>
#include <gbtcp/kernel/pid.h>
#include <gbtcp/kernel/worker.h>

int
gt_pid_file_open(const char *path)
{
	int fd, rc;
	//struct stat buf;

	rc = gt_sys_open(gt_infra_logger(), path, O_CREAT | O_RDWR, 0666);
	if (rc < 0) {
		return rc;
	}
	fd = rc;
	//fchgrp(fd, &buf, GT_GROUP_NAME);
	return fd;
}

int
gt_pid_file_lock(int fd)
{
	int rc;

	rc = gt_sys_flock(gt_infra_logger(), fd, LOCK_EX | LOCK_NB);
	return rc;
}

int
gt_pid_file_read(int fd)
{
	int rc, pid;
	char buf[32];

	rc = gt_sys_read(gt_infra_logger(), fd, buf, sizeof(buf) - 1);
	if (rc < 0) {
		return rc;
	}
	buf[rc] = '\0';
	rc = sscanf(buf, "%d", &pid);
	if (rc != 1 || pid <= 0) {
		return -EINVAL;
	} else {
		return pid;
	}
}

int
gt_pid_file_write(int fd, int pid)
{
	int rc, len;
	char buf[32];

	assert(pid >= 0);
	rc = gt_sys_ftruncate(gt_infra_logger(), fd, 0);
	if (rc < 0) {
		return rc;
	}
	len = snprintf(buf, sizeof(buf), "%d", pid);
	rc = gt_sys_write_all(gt_infra_logger(), fd, buf, len);
	return rc;
}

int
gt_pid_file_acquire(const char *path, int pid)
{
	int rc, fd;

	rc = gt_pid_file_open(path);
	if (rc < 0) {
		return rc;
	}
	fd = rc;
	rc = gt_pid_file_lock(fd);
	if (rc == -EWOULDBLOCK) {
		rc = -EBUSY;
	} else if (rc == 0) {
		rc = gt_pid_file_write(fd, pid);
	}
	if (rc < 0) {
		gt_sys_close(gt_infra_logger(), fd);
		return rc;
	}
	return fd;
}
