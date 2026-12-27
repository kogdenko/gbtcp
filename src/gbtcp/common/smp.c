// SPDX-License-Identifier: LGPL-2.1-only

#include <sys/syscall.h>
#ifndef __linux__
#include <pthread_np.h>
#endif
#include <unistd.h>

#include <gbtcp/common/smp.h>

void
gt_spinlock_init(struct gt_spinlock *sl)
{
	sl->spinlock_locked = 0;
}

#if 1
void
gt_spinlock_lock(struct gt_spinlock *sl)
{
	while (__sync_lock_test_and_set(&sl->spinlock_locked, 1)) {
		while (sl->spinlock_locked) {
			gt_cpu_pause();
		}
	}
}

int
gt_spinlock_trylock(struct gt_spinlock *sl)
{
	return __sync_lock_test_and_set(&sl->spinlock_locked, 1) == 0;
}

void
gt_spinlock_unlock(struct gt_spinlock *sl)
{
	__sync_lock_release(&sl->spinlock_locked);
}

#else
void
gt_spinlock_lock(struct gt_spinlock *sl)
{
}

// return 1 if locked
int
gt_spinlock_trylock(struct gt_spinlock *sl)
{
	return 1;
}

void
gt_spinlock_unlock(struct gt_spinlock *sl)
{
}
#endif // debug

pid_t
gt_gettid(void)
{
#ifdef __linux__
	return syscall(SYS_gettid);
#else
	return pthread_getthreadid_np();
#endif
}
