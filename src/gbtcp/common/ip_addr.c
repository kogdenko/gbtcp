// SPDX-License-Identifier: LGPL-2.1-only

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <gbtcp/common/ip_addr.h>

u8
gt_ip4_addr_is_loopback(const struct gt_ip4_addr *addr)
{
	return (addr->as_u32 & hton32(0xff000000)) == hton32(0x7f000000);
}

u8
gt_ip4_addr_is_multicast(const struct gt_ip4_addr *addr)
{
	return (addr->as_u32 & hton32(0xf0000000)) == hton32(0xe0000000);
}

u8
gt_ip4_addr_is_broadcast(const struct gt_ip4_addr *addr)
{
	return addr->as_u32 == 0xffffffff;
}

// ::
u8
gt_ip6_addr_is_any(const struct gt_ip6_addr *addr)
{
	return (addr->as_u64[0] | addr->as_u64[1]) == 0;
}

// ::1
u8
gt_ip6_addr_is_loopback(const struct gt_ip6_addr *addr)
{
	return (addr->as_u64[0] | (addr->as_u64[1] ^ hton64(1))) == 0;
}

// ::ffff:0:0/96
u8
gt_ip6_addr_is_v4mapped(const struct gt_ip6_addr *addr)
{
	return (addr->as_u64[0] | (addr->as_u32[2] ^ hton32(0x0000ffff))) == 0;
}

// ::ffff:127.0.0.0/104
u8
gt_ip6_addr_is_v4mapped_loopback(const struct gt_ip6_addr *addr)
{
	struct gt_ip4_addr addr4;

	addr4.as_u32 = addr->as_u32[3];
	return gt_ip6_addr_is_v4mapped(addr) &&
		gt_ip4_addr_is_loopback(&addr4);
}

// 2001:10::/28, ORCHID (RFC 4843)
u8
gt_ip6_addr_is_orchid(const struct gt_ip6_addr *addr)
{
	return (addr->as_u32[0] & hton32(0xfffffff0)) == hton32(0x20010010);
}

// ff00::/8
u8
gt_ip6_addr_is_multicast(const struct gt_ip6_addr *addr)
{
	return (addr->as_u32[0] & hton32(0xff000000)) == hton32(0xff000000);
}

// ff02::1
u8
gt_ip6_addr_is_ll_all_nodes(const struct gt_ip6_addr *addr)
{
	return ((addr->as_u64[0] ^ hton64(0xff02000000000000ull)) |
		(addr->as_u64[1] ^ hton64(1))) == 0;
}

// ff02::2
u8
gt_ip6_addr_is_ll_all_routers(const struct gt_ip6_addr *addr)
{
	return ((addr->as_u64[0] ^ hton64(0xff02000000000000ull)) |
		(addr->as_u64[1] ^ hton64(2))) == 0;
}

// ISATAP interface ID ::0:5efe:a.b.c.d or ::200:5efe:a.b.c.d (RFC 5214)
u8
gt_ip6_addr_is_isatap(const struct gt_ip6_addr *addr)
{
	return (addr->as_u32[2] | hton32(0x02000000)) == hton32(0x02005efe);
}

// ff02::1:ff00:0/104
u8
gt_ip6_addr_is_solict_mult(const struct gt_ip6_addr *addr)
{
	return ((addr->as_u64[0] ^ hton64(0xff02000000000000ull)) |
		((addr->as_u64[1] ^ hton64(0x00000001ff000000ull)) &
		 hton64(0xffffffffff000000ull))) == 0;
}

// ff02::6a, all snoopers (RFC 4286)
u8
gt_ip6_addr_is_all_snoopers(const struct gt_ip6_addr *addr)
{
	return ((addr->as_u64[0] ^ hton64(0xff02000000000000ull)) |
		(addr->as_u64[1] ^ hton64(0x6a))) == 0;
}

static u8
gt_ip6_prefix_equal64_half(u64 a, u64 b, int len)
{
	return len == 0 || ((a ^ b) & hton64(~0ull << (64 - len))) == 0;
}

// Like Linux ipv6_prefix_equal(): the first len bits of a and b are equal
u8
gt_ip6_prefix_equal(const struct gt_ip6_addr *a,
		    const struct gt_ip6_addr *b, int len)
{
	assert(len >= 0 && len <= 128);
	if (len >= 64) {
		if (a->as_u64[0] != b->as_u64[0]) {
			return 0;
		}
		return gt_ip6_prefix_equal64_half(a->as_u64[1], b->as_u64[1],
						  len - 64);
	}
	return gt_ip6_prefix_equal64_half(a->as_u64[0], b->as_u64[0], len);
}

// Like Linux __ipv6_addr_type()
u32
gt__ip6_addr_type(const struct gt_ip6_addr *addr)
{
	u32 type, w0;
	u8 scope;

	w0 = addr->as_u32[0];
	type = GT_IP6_ADDR_UNICAST;
	scope = GT_IP6_ADDR_SCOPE_GLOBAL;
	if ((w0 & hton32(0xe0000000)) != 0 &&
	    (w0 & hton32(0xe0000000)) != hton32(0xe0000000)) {
		// The first 3 bits aren't 000 or 111: global unicast
	} else if ((w0 & hton32(0xff000000)) == hton32(0xff000000)) {
		// ff00::/8
		type = GT_IP6_ADDR_MULTICAST;
		scope = addr->as_u8[1] & 0x0f;
		if (scope == GT_IP6_ADDR_SCOPE_NODELOCAL) {
			type |= GT_IP6_ADDR_LOOPBACK;
		} else if (scope == GT_IP6_ADDR_SCOPE_LINKLOCAL) {
			type |= GT_IP6_ADDR_LINKLOCAL;
		} else if (scope == GT_IP6_ADDR_SCOPE_SITELOCAL) {
			type |= GT_IP6_ADDR_SITELOCAL;
		}
	} else if ((w0 & hton32(0xffc00000)) == hton32(0xfe800000)) {
		// fe80::/10
		type |= GT_IP6_ADDR_LINKLOCAL;
		scope = GT_IP6_ADDR_SCOPE_LINKLOCAL;
	} else if ((w0 & hton32(0xffc00000)) == hton32(0xfec00000)) {
		// fec0::/10
		type |= GT_IP6_ADDR_SITELOCAL;
		scope = GT_IP6_ADDR_SCOPE_SITELOCAL;
	} else if ((w0 & hton32(0xfe000000)) == hton32(0xfc000000)) {
		// fc00::/7, unique local (RFC 4193): global unicast
	} else if (addr->as_u64[0] == 0 && addr->as_u32[2] == 0) {
		if (addr->as_u32[3] == 0) {
			return GT_IP6_ADDR_ANY;
		} else if (addr->as_u32[3] == hton32(1)) {
			// ::1
			type |= GT_IP6_ADDR_LOOPBACK;
			scope = GT_IP6_ADDR_SCOPE_LINKLOCAL;
		} else {
			// ::a.b.c.d, IPv4-compatible
			type |= GT_IP6_ADDR_COMPATV4;
		}
	} else if (addr->as_u64[0] == 0 && addr->as_u32[2] == hton32(0xffff)) {
		// ::ffff:a.b.c.d, IPv4-mapped
		type = GT_IP6_ADDR_MAPPED;
	}
	return type | GT_IP6_ADDR_SCOPE_TYPE(scope);
}

u16
gt_ip6_addr_type(const struct gt_ip6_addr *addr)
{
	return gt__ip6_addr_type(addr) & 0xffff;
}

u8
gt_ip6_addr_scope(const struct gt_ip6_addr *addr)
{
	return gt__ip6_addr_type(addr) & GT_IP6_ADDR_SCOPE_MASK;
}

u8
gt__ip6_addr_src_scope(u32 type)
{
	return type == GT_IP6_ADDR_ANY ?
		GT_IP6_ADDR_SCOPE_INVALID : (type >> 16);
}

u8
gt_ip6_addr_src_scope(const struct gt_ip6_addr *addr)
{
	return gt__ip6_addr_src_scope(gt__ip6_addr_type(addr));
}

u8
gt_ip_addr_is_zero(u8 af, const struct gt_ip_addr *a)
{
	if (af == AF_INET) {
		return a->ip4.as_u32 == 0;
	} else {
		return gt_ip6_addr_is_any(&a->ip6);
	}
}

u8
gt_ip_addr_equal(u8 af, const struct gt_ip_addr *a,
		 const struct gt_ip_addr *b)
{
	if (af == AF_INET) {
		return a->ip4.as_u32 == b->ip4.as_u32;
	} else {
		return !memcmp(&a->ip6, &b->ip6, sizeof(a->ip6));
	}
}

struct gt_ip_addr *
gt_ip_addr_copy(u8 af, struct gt_ip_addr *dst,
		const struct gt_ip_addr *src)
{
	if (af == AF_INET) {
		dst->ip4 = src->ip4;
	} else {
		dst->ip6 = src->ip6;
	}
	return dst;
}

// Like Linux inet_mask_len(): the prefix length of a contiguous mask
u8
gt_ip_addr_mask_len(u8 af, const struct gt_ip_addr *mask)
{
	u32 hmask;
	u64 hi, lo;

	if (af == AF_INET) {
		hmask = ntoh32(mask->ip4.as_u32);
		if (hmask == 0) {
			return 0;
		}
		return 32 - gt_ctz32(hmask);
	} else {
		hi = ntoh64(mask->ip6.as_u64[0]);
		lo = ntoh64(mask->ip6.as_u64[1]);
		if (lo != 0) {
			return 128 - gt_ctz64(lo);
		} else if (hi != 0) {
			return 64 - gt_ctz64(hi);
		} else {
			return 0;
		}
	}
}

int
gt_ip_addr_parse(u8 af, struct gt_ip_addr *dst, const char *src)
{
	int rc;

	rc = inet_pton(af, src, dst);
	if (rc <= 0) {
		return -EINVAL;
	} else {
		return 0;
	}
}
