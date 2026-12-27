// SPDX-License-Identifier: BSD-4-Clause

#include <gbtcp/socket/bsd44/in_pcb.h>
#include <gbtcp/socket/bsd44/ip.h>
#include <gbtcp/socket/bsd44/ip_icmp.h>
#include <gbtcp/socket/bsd44/ip_var.h>
#include <gbtcp/socket/bsd44/socket.h>
#include <gbtcp/socket/bsd44/tcp_var.h>
#include <gbtcp/socket/bsd44/udp_var.h>

/*
 * IP initialization: fill in IP protocol switch table.
 * All protocols not implemented in kernel go to raw IP protocol handler.
 */

/*
 * Ip input routine.  Byte swap header.  Pass to next level.  The header
 * has been checked by gt_ip4_input_hdr(): hlen is its length.
 */
int
ip_input(struct gt_interface *ifp, struct ip4_hdr *ip, int hlen, int eth_flags)
{
	struct gt_worker *cur_wrk;
	struct ip_stat *ips;

	cur_wrk = gt_get_current_worker();
	ips = &cur_wrk->wrk_ip_stat;

	/*
	 * Convert fields to host representation.
	 */
	NTOHS(ip->ih_total_len);
	NTOHS(ip->ih_id);
	NTOHS(ip->ih_frag_off);

	if (ip->ih_frag_off & ~IP_DF) {
		ips->ips_fragments++;
		return IN_DROP;
	}
	ip->ih_total_len -= hlen;
	ips->ips_delivered++;
	switch (ip->ih_proto) {
	case IPPROTO_TCP:
		return tcp_input(ifp, ip, hlen, eth_flags);

	case IPPROTO_UDP:
		//return udp_input(ip, hlen, eth_flags);
		return IN_DROP;

	case IPPROTO_ICMP:
		// TODO: icmp inlut
		//return icmp_input(ip, hlen);

	default:
		return IN_DROP;
	}
}
