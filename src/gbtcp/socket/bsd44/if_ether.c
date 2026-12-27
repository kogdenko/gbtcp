// SPDX-License-Identifier: BSD-4-Clause

#include <gbtcp/socket/bsd44/ip.h>
#include <gbtcp/socket/bsd44/ip_var.h>
#include <gbtcp/socket/bsd44/socket.h>

// Process a received IPv4 packet: ip4-input has checked the header
int
gt_bsd44_so_ip4_input(struct gt_packet_metadata *pmd)
{
	int eth_flags;
	struct eth_hdr *eh;

	eh = pmd->pmd_eh;
	eth_flags = 0;

	if (eth_addr_is_bcast(eh->eh_daddr.eth_u8)) {
		eth_flags |= M_BCAST;
	} else if (eth_addr_is_mcast(eh->eh_daddr.eth_u8)) {
		eth_flags |= M_MCAST;
	}

	return ip_input(pmd->pmd_ifp, pmd->pmd_ih, pmd->pmd_ih_len, eth_flags);
}
