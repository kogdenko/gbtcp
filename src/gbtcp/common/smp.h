// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_SMP_H
#define GBTCP_SMP_H

#include <sys/types.h>

#include <gbtcp/common/types.h>

#define gt_barrier() __asm__ __volatile__("" : : : "memory")

#if defined(__x86_64__) || defined(__i386__)
#define gt_cpu_pause() __asm__ __volatile__("pause" : : : "memory")
#elif defined(__aarch64__)
#define gt_cpu_pause() __asm__ __volatile__("yield" : : : "memory")
#else
#define gt_cpu_pause() gt_barrier()
#endif

#define gt_smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define gt_smp_rmb() __atomic_thread_fence(__ATOMIC_ACQUIRE)
#define gt_smp_wmb() __atomic_thread_fence(__ATOMIC_RELEASE)

#define GT_READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define GT_WRITE_ONCE(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)

#define gt_atomic_fetch_add_relaxed(x, v) \
	__atomic_fetch_add(&(x), (v), __ATOMIC_RELAXED)
#define gt_atomic_exchange_relaxed(x, v) \
	__atomic_exchange_n(&(x), (v), __ATOMIC_RELAXED)

#define gt_smp_load_acquire(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define gt_smp_store_release(x, v) __atomic_store_n(&(x), (v), __ATOMIC_RELEASE)

// Release store, then a full barrier
#if defined(__x86_64__) || defined(__i386__)
// One locked instruction (xchg) is both on x86
#define gt_smp_store_mb(x, v) \
	((void)__atomic_exchange_n(&(x), (v), __ATOMIC_SEQ_CST))
#else
#define gt_smp_store_mb(x, v) \
	do { \
		gt_smp_store_release(x, v); \
		gt_smp_mb(); \
	} while (0)
#endif

#define gt_rcu_assign_pointer(p, v) gt_smp_store_release(p, v)
#define gt_rcu_dereference(p) __atomic_load_n(&(p), __ATOMIC_CONSUME)

struct gt_spinlock {
	volatile int spinlock_locked;
};

void gt_spinlock_init(struct gt_spinlock *);
void gt_spinlock_lock(struct gt_spinlock *);
int gt_spinlock_trylock(struct gt_spinlock *);
void gt_spinlock_unlock(struct gt_spinlock *);

pid_t gt_gettid(void);

#endif // GBTCP_SMP_H
