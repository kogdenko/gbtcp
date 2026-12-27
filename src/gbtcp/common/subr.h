// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_SUBR_H
#define GBTCP_COMMON_SUBR_H

#include <stddef.h>

#include <gbtcp/common/types.h>

#define GT_L1_CACHE_BYTES 64

#define GT_SYS_PAGE_ORDER 12
#define GT_SYS_PAGE_SIZE (1 << GT_SYS_PAGE_ORDER)

#define GT_SYS_PAGE_MASK (GT_SYS_PAGE_SIZE - 1)

#define GT_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))

#define IP6ADDR_LEN 16

#define GT_NSEC_PER_SEC 1000000000ull
#define GT_NSEC_PER_MSEC 1000000ull
#define GT_NSEC_PER_USEC 1000ull
#define GT_SEC_PER_MIN 60
#define GT_MIN_PER_HOUR 60
#define GT_SEC_PER_HOUR (GT_SEC_PER_MIN * GT_MIN_PER_HOUR)

#ifndef field_off
#define field_off(type, field) ((intptr_t)&((type *)0)->field)
#endif // field_off

#ifndef container_of
#define container_of(ptr, type, field) \
	((type *)((intptr_t)(ptr) - field_off(type, field)))
#endif // container_of

#define GT_UNUSED(x) (void)(x)

#ifdef __32BIT__
#define GT_PTR_STRLEN 10
#else
#define GT_PTR_STRLEN 18
#endif

#define SOCK_TYPE_FLAGS(type) ((type) & (SOCK_NONBLOCK | SOCK_CLOEXEC))
#define SOCK_TYPE_NOFLAGS(type) ((type) & (~(SOCK_NONBLOCK | SOCK_CLOEXEC)))

#ifdef __linux__
#define GT_TCP_CORK TCP_CORK
#else // __linux__
#define GT_TCP_CORK TCP_NOPUSH
#endif // __linux__

#define GT_MIN(a, b) ((a) < (b) ? (a) : (b))
#define GT_MAX(a, b) ((a) > (b) ? (a) : (b))

#define GT_ARRAY_SIZE(a) (sizeof(a) / sizeof(a[0]))

#define GT_STRLN(s) (s), (sizeof(s) - 1)
#define GT_STRSZ(s) (s), sizeof(s)

#define gt_pow2(pow2) (1Ul << (pow2))

#define GT_ALIGN(x, a) _GT_ALIGN_MASK(x, (typeof(x))(a) - 1)
#define _GT_ALIGN_MASK(x, mask) (((x) + (mask)) & ~(mask))
#define GT_PTR_ALIGN(p, a) ((typeof(p))GT_ALIGN((uintptr_t)(p), a))

#define GT_ALIGN_DOWN(x, a) ((x) & ~((typeof(x))(a) - 1))
#define GT_PTR_ALIGN_DOWN(p, a) ((typeof(p))GT_ALIGN_DOWN((uintptr_t)(p), a))
#define GT_IS_ALIGNED(x, a) (((x) & ((typeof(x))(a) - 1)) == 0)

#define GT__ROUND_MASK(x, y) ((__typeof__(x))((y) - 1))
#define GT_ROUND_UP(x, y) ((((x) - 1) | GT__ROUND_MASK(x, y)) + 1)
#define GT_ROUND_DOWN(x, y) ((x) & ~GT__ROUND_MASK(x, y))

#define GT_IS_POW2(x) (((x) & ((x) - 1)) == 0)

#define BSWAP16(x) \
	(((((uint16_t)(x)) & ((uint16_t)0x00FF)) << 8) | \
	 ((((uint16_t)(x)) & ((uint16_t)0xFF00)) >> 8))

#define BSWAP32(x) \
	(((((uint32_t)(x)) & ((uint32_t)0x000000FF)) << 24) | \
	 ((((uint32_t)(x)) & ((uint32_t)0x0000FF00)) << 8) | \
	 ((((uint32_t)(x)) & ((uint32_t)0x00FF0000)) >> 8) | \
	 ((((uint32_t)(x)) & ((uint32_t)0xFF000000)) >> 24))

#define BSWAP64(x) \
	((((uint64_t)BSWAP32(x)) << 32) | \
	 ((uint64_t)BSWAP32(((uint64_t)(x)) >> 32)))

#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define hton16(x) ((uint16_t)(x))
#define hton32(x) ((uint32_t)(x))
#define hton64(x) ((uint64_t)(x))
#define ntoh16(x) ((uint16_t)(x))
#define ntoh32(x) ((uint32_t)(x))
#define ntoh64(x) ((uint64_t)(x))
#else // __BIG_ENDIAN
#define hton16(x) ((uint16_t)BSWAP16(x))
#define hton32(x) ((uint32_t)BSWAP32(x))
#define hton64(x) ((uint64_t)BSWAP64(x))
#define ntoh16(x) ((uint16_t)BSWAP16(x))
#define ntoh32(x) ((uint32_t)BSWAP32(x))
#define ntoh64(x) ((uint64_t)BSWAP64(x))
#endif // __BIG_ENDIAN

#define GT_CAT2_RES(_, res) res
#define GT_CAT2_MED(x, y) GT_CAT2_RES(~, x##y)
#define GT_CAT2(x, y) GT_CAT2_MED(x, y)

#define GT_CAT3_RES(_, res) res
#define GT_CAT3_MED(x, y, z) GT_CAT3_RES(~, x##y##z)
#define GT_CAT3(x, y, z) GT_CAT3_MED(x, y, z)

#define GT_UNIQ_VAR(name) GT_CAT3(name, uniq_var_, __LINE__)

#define MEM_PREFETCH(ptr) __builtin_prefetch(ptr)

#define gt_fallthrough __attribute__((fallthrough))

#define GT_FLAG_SET(mask, flag) ((mask) |= (flag))
#define GT_FLAG_CLR(mask, flag) ((mask) &= ~(flag))
#define GT_FLAG_ISSET(mask, flag) (((mask) & (flag)) ? 1 : 0)

// Count leading zero bits in a 32-bit value; undefined for 0
#define gt_clz32(x) __builtin_clz(x)

// Count leading zero bits in a 64-bit value; undefined for 0
#define gt_clz64(x) __builtin_clzll(x)

// Count trailing zero bits in a 32-bit value; undefined for 0
#define gt_ctz32(x) __builtin_ctz(x)

// Count trailing zero bits in a 64-bit value; undefined for 0
#define gt_ctz64(x) __builtin_ctzll(x)

// Find last set: 1-based position of the most significant set bit, 0 for 0
#define gt_fls(x) ((x) == 0 ? 0ul : 64 - gt_clz64(x))

#define gt_log2(x) ((x) == 0 ? 0ul : gt_fls(x) - 1)

#define gt_roundup_pow2(x) (1ul << gt_fls((x) - 1))

#define gt_rounddown_pow2(x) ((x) == 0 ? 0ul : 1ul << gt_log2(x))

#define GT_ASSERT(expr) \
	({ \
		if (!(expr)) { \
			gt_assertion_failed(#expr, __FILE__, __LINE__); \
		} \
	})

void gt_assertion_failed(const char *expr, const char *file, int line)
	__attribute__((noreturn));

#define GT_BUG(msg) assert(!msg)
#define GT_BUG0 assert(0)

char *gt_strzcpy(char *dest, const char *src, size_t n);
u8 gt_strendswith(const char *s, const char *suffix);
const char *gt_basename(const char *path);

#endif // GBTCP_COMMON_SUBR_H
