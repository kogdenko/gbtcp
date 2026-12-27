// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_COMMON_INET_H
#define GBTCP_COMMON_INET_H

#include <sys/types.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#ifndef __linux__
#include <netinet/tcp_fsm.h>
#endif

#include <gbtcp/common/subr.h>

#define ETHADDR_STRLEN 18
#define ETHADDR_LEN 6

#define ETH_TYPE_IP4 0x0800
#define ETH_TYPE_IP4_BE hton16(ETH_TYPE_IP4)
#define ETH_TYPE_IP6 0x86DD
#define ETH_TYPE_IP6_BE hton16(ETH_TYPE_IP6)
#define ETH_TYPE_ARP 0x0806
#define ETH_TYPE_ARP_BE hton16(ETH_TYPE_ARP)

#define ARP_HRD_ETH 1
#define ARP_HRD_ETH_BE hton16(ARP_HRD_ETH)

#define ARP_OP_REQUEST 1
#define ARP_OP_REQUEST_BE hton16(ARP_OP_REQUEST)
#define ARP_OP_REPLY 2
#define ARP_OP_REPLY_BE hton16(ARP_OP_REPLY)

struct gt_eth_addr {
	u8 eth_u8[ETHADDR_LEN];
} __attribute__((packed));

struct eth_hdr {
	struct gt_eth_addr eh_daddr;
	struct gt_eth_addr eh_saddr;
	be16_t eh_type;
} __attribute__((packed));

struct arp_ip4 {
	struct gt_eth_addr aip_sha;
	be32_t aip_sip;
	struct gt_eth_addr aip_tha;
	be32_t aip_tip;
} __attribute__((packed));

struct arp_hdr {
	be16_t ah_hrd;
	be16_t ah_pro;
	uint8_t ah_hlen;
	uint8_t ah_plen;
	be16_t ah_op;
	struct arp_ip4 ah_data;
} __attribute__((packed));

#define GT_TCPF_FIN 0x01
#define GT_TCPF_SYN 0x02
#define GT_TCPF_RST 0x04
#define GT_TCPF_PSH 0x08
#define GT_TCPF_ACK 0x10
#define GT_TCPF_URG 0x20

#ifdef __linux__
#define GT_TCPS_CLOSED TCP_CLOSE
#define GT_TCPS_LISTEN TCP_LISTEN
#define GT_TCPS_SYN_SENT TCP_SYN_SENT
#define GT_TCPS_SYN_RCVD TCP_SYN_RECV
#define GT_TCPS_ESTABLISHED TCP_ESTABLISHED
#define GT_TCPS_CLOSE_WAIT TCP_CLOSE_WAIT
#define GT_TCPS_FIN_WAIT_1 TCP_FIN_WAIT1
#define GT_TCPS_CLOSING TCP_CLOSING
#define GT_TCPS_LAST_ACK TCP_LAST_ACK
#define GT_TCPS_FIN_WAIT_2 TCP_FIN_WAIT2
#define GT_TCPS_TIME_WAIT TCP_TIME_WAIT
#define GT_TCPS_MAX_STATES (TCP_CLOSING + 1)
#else // __linux__
#define GT_TCPS_CLOSED TCPS_CLOSED
#define GT_TCPS_LISTEN TCPS_LISTEN
#define GT_TCPS_SYN_SENT TCPS_SYN_SENT
#define GT_TCPS_SYN_RCVD TCPS_SYN_RECEIVED
#define GT_TCPS_ESTABLISHED TCPS_ESTABLISHED
#define GT_TCPS_CLOSE_WAIT TCPS_CLOSE_WAIT
#define GT_TCPS_FIN_WAIT_1 TCPS_FIN_WAIT_1
#define GT_TCPS_CLOSING TCPS_CLOSING
#define GT_TCPS_LAST_ACK TCPS_LAST_ACK
#define GT_TCPS_FIN_WAIT_2 TCPS_FIN_WAIT_2
#define GT_TCPS_TIME_WAIT TCPS_TIME_WAIT
#define GT_TCPS_MAX_STATES TCP_NSTATES
#endif // __linux__

// clang-format off
#define GT_X_TCP_STAT(x) \
	x(sndtotal) \
	x(sndpack) \
	x(sndbyte) \
	x(sndrexmitpack) \
	x(sndrexmitbyte) \
	x(sndacks) \
	x(delack) \
	x(sndurg) \
	x(sndprobe) \
	x(sndwinup) \
	x(sndctrl) \
	x(rcvtotal) \
	x(rcvackpack) \
	x(rcvackbyte) \
	x(rcvdupack) \
	x(rcvacktoomuch) \
	x(rcvpack) \
	x(rcvbyte) \
	x(rcvduppack) \
	x(rcvdupbyte) \
	x(pawsdrop) \
	x(rcvpartduppack) \
	x(rcvpartdupbyte) \
	x(rcvpackafterwin) \
	x(rcvbyteafterwin) \
	x(rcvwinprobe) \
	x(rcvwinupd) \
	x(rcvbadsum) \
	x(rcvbadoff) \
	x(rcvshort) \
	x(rcvoopack) \
	x(rcvoobyte) \
	x(rcvafterclose) \
	x(rcvmemdrop) \
	x(connattempt) \
	x(accepts) \
	x(badsyn) \
	x(listendrop) \
	x(listenmemdrop) \
	x(connects) \
	x(closed) \
	x(drops) \
	x(conndrops) \
	x(rttupdated) \
	x(segstimed) \
	x(rexmttimeo) \
	x(timeoutdrop) \
	x(persisttimeo) \
	x(keeptimeo) \
	x(keepprobe) \
	x(keepdrops) \
	x(predack) \
	x(preddat) \

#define GT_X_UDP_STAT(x) \
	x(ipackets) \
	x(hdrops) \
	x(badlen) \
	x(badsum) \
	x(nosum) \
	x(noport) \
	x(fullsock) \
	x(opackets) \

#define GT_X_IP_STAT(x) \
	x(total) \
	x(badsum) \
	x(toosmall) \
	x(tooshort) \
	x(toolong) \
	x(badhlen) \
	x(badlen) \
	x(badvers) \
	x(fragments) \
	x(fragdropped) \
	x(delivered) \
	x(noproto) \
	x(localout) \
	x(noroute) \
	x(fragmented) \
	x(cantfrag) \
	x(forward) \
	x(cantforward) \

#define GT_X_ICMP_STAT(x) \
	x(badcode) \
	x(tooshort) \
	x(checksum) \
	x(badlen) \
	x(reflect) \
	x(error) \

#define GT_X_ARP_STAT(x) \
	x(txrequests) \
	x(txreplies) \
	x(txrepliesdropped) \
	x(rxrequests) \
	x(rxreplies) \
	x(received) \
	x(dropped) \
	x(filtered) \
	x(timeouts) \
	x(dupips) \
	x(toosmall) \
	x(badhrd) \
	x(badpro) \
	x(badhlen) \
	x(badplen) \
	x(badaddr) \
	x(badop)
// clang-format on

#define GT_IP4_VER 4

#define IP4_MTU_MIN 68

#define IP4_VER_IHL (0x40 | 0x05)
#define IP4_FRAG_MASK 0xFF3F

#define IP4H_FLAG_DF (1 << 6)
#define IP4H_FLAG_MF (1 << 5)

#define IP6_MTU_MIN 1280

#define IP6H_VER_TC_FL 0x60

#define TCP_OPT_EOL 0
#define TCP_OPT_NOP 1
#define TCP_OPT_MSS 2
#define TCP_OPT_WSCALE 3
#define TCP_OPT_SACK_PERMITED 4
#define TCP_OPT_TIMESTAMPS 8
#define TCP_OPT_MAX 9

// What a parser made of a received packet, or the index of the worker to hand
// it to. Taken:
#define IN_OK -1
// To be dropped, a bad one counted:
#define IN_DROP -3

#define GT_INET_PARSER_SHIFT(pmd, size) \
	do { \
		pmd->pmd_cur += size; \
		pmd->pmd_rem -= size; \
	} while (0)

struct ip4_hdr {
	uint8_t ih_ver_ihl;
	uint8_t ih_tos;
	be16_t ih_total_len;
	be16_t ih_id;
	be16_t ih_frag_off;
	uint8_t ih_ttl;
	uint8_t ih_proto;
	uint16_t ih_cksum;
	be32_t ih_saddr;
	be32_t ih_daddr;
} __attribute__((packed));

struct ip6_hdr {
	be32_t ih6_ver_tc_fl;
	be16_t ih6_payload_len;
	uint8_t ih6_next_hdr;
	uint8_t ih6_hop_limit;
	uint8_t ih6_saddr[IP6ADDR_LEN];
	uint8_t ih6_daddr[IP6ADDR_LEN];
} __attribute__((packed));

struct udp_hdr {
	be16_t uh_sport;
	be16_t uh_dport;
	be16_t uh_len;
	uint16_t uh_cksum;
} __attribute__((packed));

struct tcp_hdr {
	be16_t th_sport;
	be16_t th_dport;
	be32_t th_seq;
	be32_t th_ack;
	uint8_t th_data_off;
	uint8_t th_flags;
	be16_t th_win_size;
	uint16_t th_cksum;
	be16_t th_urgent_ptr;
} __attribute__((packed));

struct icmp4_hdr {
	uint8_t icmp_type;
	uint8_t icmp_code;
	uint16_t icmp_cksum;
	union {
		uint32_t icmp_unused;
		struct {
			be16_t icmp_echo_id;
			be16_t icmp_echo_seq;
		} icmp4h_echo;
		struct {
			uint8_t icmp_ppm_ptr;
			uint8_t icmp_ppm_unused[3];
		} icmp4h_ppm; // Parameter Problem Message
		struct {
			be16_t icmp_ptb_unused;
			be16_t icmp_ptb_mtu;
		} icmp4h_ptb; // Packet Too Big
	};
} __attribute__((packed));

struct tcp_opt_ts {
	uint32_t tcp_ts_val;
	uint32_t tcp_ts_ecr;
};

struct tcp_opts {
	int tcp_opt_flags;
	uint16_t tcp_opt_mss;
	uint8_t tcp_opt_wscale;
	struct tcp_opt_ts tcp_opt_ts;
};

#define TCP_STAT_DECLARE(n) uint64_t tcps_##n;
struct tcp_stat {
	GT_X_TCP_STAT(TCP_STAT_DECLARE)
	u64 tcps_states[GT_TCPS_MAX_STATES];
};
#undef TCP_STAT_DECLARE

#define UDP_STAT_DECLARE(n) uint64_t udps_##n;
struct udp_stat {
	GT_X_UDP_STAT(UDP_STAT_DECLARE)
};
#undef UDP_STAT_DECLARE

#define IP_STAT_DECLARE(n) uint64_t ips_##n;
struct ip_stat {
	GT_X_IP_STAT(IP_STAT_DECLARE)
};
#undef IP_STAT_DECLARE

#define ICMP_STAT_DECLARE(n) uint64_t icmps_##n;
struct icmp_stat {
	GT_X_ICMP_STAT(ICMP_STAT_DECLARE)
	uint64_t icmps_inhist[ICMP_MAXTYPE + 1];
};
#undef ICMP_STAT_DECLARE

struct gt_interface;

struct gt_packet_metadata {
	// Where the packet came in
	struct gt_interface *pmd_ifp;
	// Where ethernet-output sends it
	struct gt_interface *pmd_out_ifp;
	// Whom the handoff node gives it to
	u32 pmd_worker_index;
	u_char *pmd_cur;
	int pmd_rem;
	int pmd_errnum;
	struct eth_hdr *pmd_eh;
	struct ip4_hdr *pmd_ih;
	int pmd_ih_len;
	uint16_t pmd_ip_payload_len;
	uint8_t pmd_ipproto;
	uint8_t pmd_emb_ipproto;
	int pmd_th_len;
	short pmd_events;
	uint16_t pmd_tcp_win;
	uint16_t pmd_len;
	uint8_t pmd_tcp_flags;
	uint32_t pmd_tcp_seq;
	uint32_t pmd_tcp_ack;
	struct tcp_opts pmd_tcp_opts;
	union {
		struct udp_hdr *pmd_uh;
		struct tcp_hdr *pmd_th;
		struct icmp4_hdr *pmd_icp;
	};
	struct ip4_hdr *pmd_emb_ih;
	union {
		struct udp_hdr *pmd_emb_uh;
		struct tcp_hdr *pmd_emb_th;
		struct icmp4_hdr *pmd_emb_icp;
	};
	u_char *pmd_payload;
	// Where gt_ip4_input_hdr() and gt_ip4_deliver() count
	struct ip_stat *pmd_ips;
	struct udp_stat *pmd_udps;
	struct tcp_stat *pmd_tcps;
	struct icmp_stat *pmd_icmps;
};

#define IP4_HDR_LEN(ver_ihl) (((ver_ihl) & 0x0f) << 2)
#define IP4_HDR_VER(ver_ihl) (((ver_ihl) & 0xf0) >> 4)

#define TCP_HDR_LEN(data_off) ((data_off & 0xf0) >> 2)

void gt_packet_metadata_init(struct gt_packet_metadata *, void *, int);
// Checks the IP header and moves past it; the caller sets pmd_eh and the stats.
// 0: the packet is good, for gt_ip4_deliver() or to be forwarded.
int gt_ip4_input_hdr(struct gt_packet_metadata *);
// Hands what gt_ip4_input_hdr() passed to the protocol: IN_OK when it has a
// good header for the socket layer
int gt_ip4_deliver(struct gt_packet_metadata *);
void gt_ip4_decrease_ttl(struct ip4_hdr *);
void ip4_set_cksum(struct ip4_hdr *, void *);
int gt_ip4_validate_cksum(struct ip4_hdr *);
int gt_udp_validate_cksum(struct ip4_hdr *, struct udp_hdr *, int);
int gt_tcp_validate_cksum(struct ip4_hdr *, struct tcp_hdr *, int);
int tcp_opts_fill(struct tcp_opts *, void *);
int tcp_opts_len(struct tcp_opts *);

#endif // GBTCP_COMMON_INET_H
