// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_IP_ADDR_H
#define GBTCP_COMMON_IP_ADDR_H

#include <netinet/in.h>

#include <gbtcp/common/subr.h>

struct gt_ip4_addr {
	__extension__ union {
		u32 as_u32;
		u8 as_u8[4];
	};
};

struct gt_ip6_addr {
	__extension__ union {
		u8 as_u8[IP6ADDR_LEN];
		u32 as_u32[4];
		u64 as_u64[2];
	};
};

struct gt_ip_addr {
	__extension__ union {
		struct gt_ip4_addr ip4;
		struct gt_ip6_addr ip6;
	};
};

struct gt_ip_prefix {
	struct gt_ip_addr addr;
	u8 len;
};

// Returned by gt__ip6_addr_type(): flags | GT_IP6_ADDR_SCOPE_TYPE(scope)
#define GT_IP6_ADDR_ANY 0x0000
#define GT_IP6_ADDR_UNICAST 0x0001
#define GT_IP6_ADDR_MULTICAST 0x0002
#define GT_IP6_ADDR_LOOPBACK 0x0010
#define GT_IP6_ADDR_LINKLOCAL 0x0020
#define GT_IP6_ADDR_SITELOCAL 0x0040
#define GT_IP6_ADDR_COMPATV4 0x0080
#define GT_IP6_ADDR_SCOPE_MASK 0x00f0
#define GT_IP6_ADDR_MAPPED 0x1000

// Outside the 4-bit scope range
#define GT_IP6_ADDR_SCOPE_INVALID 0x10
#define GT_IP6_ADDR_SCOPE_NODELOCAL 0x01
#define GT_IP6_ADDR_SCOPE_LINKLOCAL 0x02
#define GT_IP6_ADDR_SCOPE_SITELOCAL 0x05
#define GT_IP6_ADDR_SCOPE_ORGLOCAL 0x08
#define GT_IP6_ADDR_SCOPE_GLOBAL 0x0e

#define GT_IP6_ADDR_SCOPE_TYPE(scope) ((scope) << 16)

u8 gt_ip4_addr_is_loopback(const struct gt_ip4_addr *addr);
u8 gt_ip4_addr_is_multicast(const struct gt_ip4_addr *addr);
u8 gt_ip4_addr_is_broadcast(const struct gt_ip4_addr *addr);

u8 gt_ip6_addr_is_any(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_loopback(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_v4mapped(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_v4mapped_loopback(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_orchid(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_multicast(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_ll_all_nodes(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_ll_all_routers(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_isatap(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_solict_mult(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_is_all_snoopers(const struct gt_ip6_addr *addr);
u8 gt_ip6_prefix_equal(const struct gt_ip6_addr *a,
		       const struct gt_ip6_addr *b, int len);
u32 gt__ip6_addr_type(const struct gt_ip6_addr *addr);
u16 gt_ip6_addr_type(const struct gt_ip6_addr *addr);
u8 gt_ip6_addr_scope(const struct gt_ip6_addr *addr);
u8 gt__ip6_addr_src_scope(u32 type);
u8 gt_ip6_addr_src_scope(const struct gt_ip6_addr *addr);

u8 gt_ip_addr_is_zero(u8 af, const struct gt_ip_addr *a);
u8 gt_ip_addr_equal(u8 af, const struct gt_ip_addr *a,
		    const struct gt_ip_addr *b);
struct gt_ip_addr *gt_ip_addr_copy(u8 af, struct gt_ip_addr *dst,
				   const struct gt_ip_addr *src);
u8 gt_ip_addr_mask_len(u8 af, const struct gt_ip_addr *mask);
int gt_ip_addr_parse(u8 af, struct gt_ip_addr *dst, const char *src);

#endif // GBTCP_COMMON_IP_ADDR_H
