// SPDX-License-Identifier: LGPL-2.1-only

#include <assert.h>
#include <errno.h>
#include <string.h>

#include <gbtcp/common/inet.h>
#include <gbtcp/common/ip_addr.h>
#include <gbtcp/common/log.h>
#include <gbtcp/common/subr.h>

struct ip4_pseudo_hdr {
	be32_t ihp_saddr;
	be32_t ihp_daddr;
	uint8_t ihp_pad;
	uint8_t ihp_proto;
	be16_t ihp_len;
} __attribute__((packed));

struct tcp_opt_info {
	int toi_kind;
	int toi_len;
};

static const struct tcp_opt_info tcp_opt_info[TCP_OPT_MAX] = {
	{ TCP_OPT_MSS, 4 },
	{ TCP_OPT_WSCALE, 3 },
	{ TCP_OPT_SACK_PERMITED, 2 },
	{ TCP_OPT_TIMESTAMPS, 10 },
};

#define IP4_L4_LEN(ih) \
	(ntoh16((ih)->ih_total_len) - IP4_HDR_LEN((ih)->ih_ver_ihl))

void
gt_packet_metadata_init(struct gt_packet_metadata *pmd, void *data, int len)
{
	pmd->pmd_cur = data;
	pmd->pmd_rem = len;
	pmd->pmd_errnum = 0;
	pmd->pmd_ipproto = 0;
	pmd->pmd_emb_ipproto = 0;
}

static uint8_t *
tcp_opt_fill_16(u_char *buf, be16_t v)
{
	*((be16_t *)buf) = v;
	return buf + sizeof(v);
}

static uint8_t *
tcp_opt_fill_32(u_char *buf, be32_t v)
{
	*((be32_t *)buf) = v;
	return buf + sizeof(v);
}

static int
tcp_opt_fill(struct tcp_opts *opts, u_char *buf, int kind)
{
	uint32_t val;
	u_char *ptr, *len;

	ptr = buf;
	*ptr++ = kind;
	len = ptr++;
	switch (kind) {
	case TCP_OPT_MSS:
		ptr = tcp_opt_fill_16(ptr, hton16(opts->tcp_opt_mss));
		break;

	case TCP_OPT_WSCALE:
		*ptr++ = opts->tcp_opt_wscale;
		break;

	case TCP_OPT_TIMESTAMPS:
		val = hton32(opts->tcp_opt_ts.tcp_ts_val);
		ptr = tcp_opt_fill_32(ptr, val);
		val = hton32(opts->tcp_opt_ts.tcp_ts_ecr);
		ptr = tcp_opt_fill_32(ptr, val);
		break;
	}

	*len = ptr - buf;

	return ptr - buf;
}

int
tcp_opts_fill(struct tcp_opts *opts, void *buf)
{
	u_char *ptr;
	int i, kind;

	for (i = 0, ptr = buf; i < GT_ARRAY_SIZE(tcp_opt_info); ++i) {
		kind = tcp_opt_info[i].toi_kind;
		if (opts->tcp_opt_flags & (1 << kind)) {
			ptr += tcp_opt_fill(opts, ptr, kind);
		}
	}
	while ((ptr - (uint8_t *)buf) & 0x3) {
		*ptr++ = TCP_OPT_NOP;
	}
	return ptr - (u_char *)buf;
}

int
tcp_opts_len(struct tcp_opts *opts)
{
	int i, len;

	for (i = 0, len = 0; i < GT_ARRAY_SIZE(tcp_opt_info); ++i) {
		if (opts->tcp_opt_flags & (1 << tcp_opt_info[i].toi_kind)) {
			len += tcp_opt_info[i].toi_len;
		}
	}
	len = GT_ROUND_UP(len, 4);
	return len;
}

static uint64_t
cksum_add(uint64_t sum, uint64_t x)
{
	sum += x;
	if (sum < x) {
		++sum;
	}
	return sum;
}

static uint64_t
cksum_raw(const u_char *b, size_t size)
{
	uint64_t sum;

	sum = 0;
	while (size >= sizeof(uint64_t)) {
		sum = cksum_add(sum, *((uint64_t *)b));
		size -= sizeof(uint64_t);
		b += sizeof(uint64_t);
	}
	if (size >= 4) {
		sum = cksum_add(sum, *((uint32_t *)b));
		size -= sizeof(uint32_t);
		b += sizeof(uint32_t);
	}
	if (size >= 2) {
		sum = cksum_add(sum, *((uint16_t *)b));
		size -= sizeof(uint16_t);
		b += sizeof(uint16_t);
	}
	if (size) {
		assert(size == 1);
		sum = cksum_add(sum, *b);
	}
	return sum;
}

static uint16_t
cksum_reduce(uint64_t sum)
{
	uint64_t mask;
	uint16_t reduced;

	mask = 0xffffffff00000000lu;
	while (sum & mask) {
		sum = cksum_add(sum & ~mask, (sum >> 32) & ~mask);
	}
	mask = 0xffffffffffff0000lu;
	while (sum & mask) {
		sum = cksum_add(sum & ~mask, (sum >> 16) & ~mask);
	}
	reduced = ~((uint16_t)sum);
	if (reduced == 0) {
		reduced = 0xffff;
	}
	return reduced;
}

static uint64_t
ip4_pseudo_calc_cksum(struct ip4_hdr *ih, uint16_t l4_len)
{
	uint64_t sum;
	struct ip4_pseudo_hdr ih_pseudo;

	memset(&ih_pseudo, 0, sizeof(ih_pseudo));
	ih_pseudo.ihp_saddr = ih->ih_saddr;
	ih_pseudo.ihp_daddr = ih->ih_daddr;
	ih_pseudo.ihp_pad = 0;
	ih_pseudo.ihp_proto = ih->ih_proto;
	ih_pseudo.ihp_len = hton16(l4_len);
	sum = cksum_raw((void *)&ih_pseudo, sizeof(ih_pseudo));
	return sum;
}

static uint16_t
ip4_udp_calc_cksum(struct ip4_hdr *ih, void *uh, int l4_len)
{
	uint64_t sum, pseudo_cksum;

	sum = cksum_raw(uh, l4_len);
	pseudo_cksum = ip4_pseudo_calc_cksum(ih, l4_len);
	sum = cksum_add(sum, pseudo_cksum);
	sum = cksum_reduce(sum);
	return sum;
}

static uint16_t
ip4_calc_cksum(struct ip4_hdr *ih)
{
	int ih_len;
	uint64_t sum;
	uint16_t reduce;

	ih_len = IP4_HDR_LEN(ih->ih_ver_ihl);
	sum = cksum_raw((void *)ih, ih_len);
	reduce = cksum_reduce(sum);
	return reduce;
}

void
ip4_set_cksum(struct ip4_hdr *ih, void *l4h)
{
	uint16_t ip4_cksum, udp_cksum;
	struct udp_hdr *uh;
	struct tcp_hdr *th;

	switch (ih->ih_proto) {
	case IPPROTO_UDP:
	case IPPROTO_TCP:
		ip4_cksum = ip4_calc_cksum(ih);
		udp_cksum = ip4_udp_calc_cksum(ih, l4h, IP4_L4_LEN(ih));
		break;
	case IPPROTO_ICMP:
		assert(0);
	default:
		return;
	}

	ih->ih_cksum = ip4_cksum;

	switch (ih->ih_proto) {
	case IPPROTO_UDP:
		uh = l4h;
		uh->uh_cksum = udp_cksum;
		break;
	case IPPROTO_TCP:
		th = l4h;
		th->th_cksum = udp_cksum;
		break;
	case IPPROTO_ICMP:
		assert(0);
		break;
	}
}

// RFC 1624: the TTL is the high byte of its 16-bit word, so the checksum
// takes the decrement as is, without summing the header again
void
gt_ip4_decrease_ttl(struct ip4_hdr *ih)
{
	uint32_t cksum;

	cksum = ih->ih_cksum;
	cksum += hton16(0x0100);
	ih->ih_cksum = cksum + (cksum >= 0xffff);
	ih->ih_ttl--;
}

int
gt_ip4_validate_cksum(struct ip4_hdr *ih)
{
	int valid;
	uint16_t save_cksum, cksum;

	save_cksum = ih->ih_cksum;
	if (save_cksum == 0) {
		save_cksum = 0xffff;
	}
	ih->ih_cksum = 0;

	valid = 1;
	cksum = ip4_calc_cksum(ih);
	if (cksum != save_cksum) {
		gt_dbg("bad ip cksum %hu, %hu", cksum, save_cksum);
		valid = 0;
	}

	ih->ih_cksum = save_cksum;

	return valid;
}

int
gt_udp_validate_cksum(struct ip4_hdr *ih, struct udp_hdr *uh, int l4_len)
{
	int valid;
	uint16_t save_cksum, cksum;

	save_cksum = uh->uh_cksum;
	uh->uh_cksum = 0;

	valid = 1;
	cksum = ip4_udp_calc_cksum(ih, uh, l4_len);
	if (cksum != save_cksum) {
		valid = 0;
	}

	uh->uh_cksum = save_cksum;

	return valid;
}

int
gt_tcp_validate_cksum(struct ip4_hdr *ih, struct tcp_hdr *th, int l4_len)
{
	uint16_t cksum, save_cksum;
	int valid;

	save_cksum = th->th_cksum;
	th->th_cksum = 0;

	valid = 1;
	cksum = ip4_udp_calc_cksum(ih, th, l4_len);
	if (cksum != save_cksum) {
		valid = 0;
	}

	th->th_cksum = save_cksum;

	return valid;
}

static int
tcp_opt_len(int kind)
{
	int i;

	for (i = 0; i < GT_ARRAY_SIZE(tcp_opt_info); ++i) {
		if (tcp_opt_info[i].toi_kind == kind) {
			return tcp_opt_info[i].toi_len;
		}
	}
	return 0;
}

static int
tcp_opts_input(struct tcp_opts *opts, u_char *opts_buf, int opts_len)
{
	int i, len, opt_len;
	u_char *data, kind;
	uint32_t val, ecr;

	opts->tcp_opt_flags = 0;
	if (opts_len & 0x3) {
		return -1;
	}
	i = 0;
	while (i < opts_len) {
		kind = opts_buf[i++];
		if (kind == TCP_OPT_EOL) {
			if (i < opts_len) {
				return -1;
			}
			break;
		} else if (kind == TCP_OPT_NOP) {
			continue;
		}
		if (i == opts_len) {
			return -1;
		}
		len = opts_buf[i++];
		if (len < 2) {
			return -1;
		}
		if (i + len - 2 > opts_len) {
			return -1;
		}
		data = opts_buf + i;
		i += len - 2;
		if (kind >= TCP_OPT_MAX) {
			continue;
		}
		opt_len = tcp_opt_len(kind);
		if (opt_len == 0) {
			continue;
		}
		if (len != opt_len) {
			return -1;
		}
		switch (kind) {
		case TCP_OPT_MSS:
			opts->tcp_opt_mss = ntoh16(*((be16_t *)data));
			break;
		case TCP_OPT_WSCALE:
			opts->tcp_opt_wscale = *data;
			break;
		case TCP_OPT_TIMESTAMPS:
			val = ntoh32(*((be32_t *)data + 0));
			ecr = ntoh32(*((be32_t *)data + 1));
			opts->tcp_opt_ts.tcp_ts_val = val;
			opts->tcp_opt_ts.tcp_ts_ecr = ecr;
			break;
		}
		opts->tcp_opt_flags |= (1 << kind);
	}
	return 0;
}

static int
tcp_input(struct gt_packet_metadata *pmd)
{
	int rc, len, win;
	struct tcp_stat *tcps;

	tcps = pmd->pmd_tcps;

	if (pmd->pmd_rem < sizeof(struct tcp_hdr)) {
		tcps->tcps_rcvshort++;
		return IN_DROP;
	}
	pmd->pmd_th = (struct tcp_hdr *)pmd->pmd_cur;
	pmd->pmd_th_len = TCP_HDR_LEN(pmd->pmd_th->th_data_off);
	if (pmd->pmd_rem < pmd->pmd_th_len) {
		tcps->tcps_rcvshort++;
		return IN_DROP;
	}
	GT_INET_PARSER_SHIFT(pmd, pmd->pmd_th_len);
	win = ntoh16(pmd->pmd_th->th_win_size);
	len = pmd->pmd_ip_payload_len - pmd->pmd_th_len;
	pmd->pmd_tcp_win = win;
	pmd->pmd_len = len;
	pmd->pmd_tcp_flags = pmd->pmd_th->th_flags;
	pmd->pmd_tcp_seq = ntoh32(pmd->pmd_th->th_seq);
	pmd->pmd_tcp_ack = ntoh32(pmd->pmd_th->th_ack);
	pmd->pmd_payload = (u_char *)pmd->pmd_th + pmd->pmd_th_len;
	pmd->pmd_tcp_opts.tcp_opt_flags = 0;
	if (!gt_tcp_validate_cksum(pmd->pmd_ih, pmd->pmd_th,
				   IP4_L4_LEN(pmd->pmd_ih))) {
		tcps->tcps_rcvbadsum++;
		return IN_DROP;
	}
	rc = tcp_opts_input(&pmd->pmd_tcp_opts, (void *)(pmd->pmd_th + 1),
			    pmd->pmd_th_len - sizeof(*pmd->pmd_th));
	if (rc) {
		tcps->tcps_rcvbadoff++;
	}
	return IN_OK;
}

static int
icmp_input(struct gt_packet_metadata *pmd)
{
	int ih_len, type, code;
	struct icmp_stat *icmps;

	icmps = pmd->pmd_icmps;

	if (pmd->pmd_rem < sizeof(struct icmp4_hdr)) {
		icmps->icmps_tooshort++;
		return IN_OK;
	}
	pmd->pmd_icp = (struct icmp4_hdr *)pmd->pmd_cur;
	GT_INET_PARSER_SHIFT(pmd, sizeof(struct icmp4_hdr));
	type = pmd->pmd_icp->icmp_type;
	code = pmd->pmd_icp->icmp_code;
	if (type > ICMP_MAXTYPE) {
		return IN_DROP;
	}
	icmps->icmps_inhist[type]++;
	switch (type) {
	case ICMP_UNREACH:
		switch (code) {
		case ICMP_UNREACH_NET:
		case ICMP_UNREACH_HOST:
		case ICMP_UNREACH_PROTOCOL:
		case ICMP_UNREACH_PORT:
		case ICMP_UNREACH_SRCFAIL:
		case ICMP_UNREACH_NET_UNKNOWN:
		case ICMP_UNREACH_NET_PROHIB:
		case ICMP_UNREACH_TOSNET:
		case ICMP_UNREACH_HOST_UNKNOWN:
		case ICMP_UNREACH_ISOLATED:
		case ICMP_UNREACH_HOST_PROHIB:
		case ICMP_UNREACH_TOSHOST:
			pmd->pmd_errnum = EHOSTUNREACH;
			break;
		case ICMP_UNREACH_NEEDFRAG:
			pmd->pmd_errnum = EMSGSIZE;
			break;
		default:
			icmps->icmps_badcode++;
			return IN_OK;
		}
		break;
	case ICMP_TIMXCEED:
		if (code > 1) {
			icmps->icmps_badcode++;
			return IN_OK;
		}
		// TODO:
		break;
	case ICMP_PARAMPROB:
		if (code > 1) {
			icmps->icmps_badcode++;
			return IN_OK;
		}
		pmd->pmd_errnum = ENOPROTOOPT;
		break;
	case ICMP_SOURCEQUENCH:
		if (code) {
			icmps->icmps_badcode++;
			return IN_OK;
		}
		// TODO:
		break;
	case ICMP_REDIRECT:
		if (code > 3) {
			icmps->icmps_badcode++;
			return IN_OK;
		}
		// TODO:
		return IN_DROP;
	default:
		return IN_DROP;
	}
	pmd->pmd_emb_ih = NULL;
	pmd->pmd_emb_th = NULL;
	if (pmd->pmd_rem < sizeof(*pmd->pmd_emb_ih)) {
		icmps->icmps_badlen++;
		return IN_OK;
	}
	pmd->pmd_emb_ih = (struct ip4_hdr *)pmd->pmd_cur;
	ih_len = IP4_HDR_LEN(pmd->pmd_emb_ih->ih_ver_ihl);
	if (ih_len < sizeof(*pmd->pmd_emb_ih)) {
		icmps->icmps_badlen++;
		return IN_OK;
	}
	GT_INET_PARSER_SHIFT(pmd, ih_len);
	pmd->pmd_emb_ipproto = pmd->pmd_emb_ih->ih_proto;
	switch (pmd->pmd_emb_ipproto) {
	case IPPROTO_UDP:
		if (pmd->pmd_rem < sizeof(*pmd->pmd_emb_uh)) {
			icmps->icmps_badlen++;
			return IN_OK;
		}
		pmd->pmd_emb_uh = (struct udp_hdr *)pmd->pmd_cur;
		return IN_OK;
	case IPPROTO_TCP:
		if (pmd->pmd_rem < sizeof(*pmd->pmd_emb_th)) {
			icmps->icmps_badlen++;
			return IN_DROP;
		}
		pmd->pmd_emb_th = (struct tcp_hdr *)pmd->pmd_cur;
		return IN_OK;
	case IPPROTO_ICMP:
		if (pmd->pmd_rem < sizeof(*pmd->pmd_emb_icp)) {
			icmps->icmps_badlen++;
			return IN_OK;
		}
		pmd->pmd_emb_icp = (struct icmp4_hdr *)pmd->pmd_cur;
		return IN_DROP;
	default:
		return IN_DROP;
	}
}

int
gt_ip4_input_hdr(struct gt_packet_metadata *pmd)
{
	int total_len;
	struct gt_ip4_addr saddr;
	struct ip_stat *ips;

	ips = pmd->pmd_ips;

	ips->ips_total++;
	if (pmd->pmd_rem < sizeof(struct ip4_hdr)) {
		ips->ips_toosmall++;
		return IN_OK;
	}
	pmd->pmd_ih = (struct ip4_hdr *)(pmd->pmd_eh + 1);
	if (pmd->pmd_ih->ih_ttl < 1) {
		return IN_DROP;
	}
	saddr.as_u32 = pmd->pmd_ih->ih_saddr;
	if (gt_ip4_addr_is_multicast(&saddr)) {
		return IN_DROP;
	}
	if (IP4_HDR_VER(pmd->pmd_ih->ih_ver_ihl) != GT_IP4_VER) {
		ips->ips_badvers++;
		return IN_OK;
	}
	pmd->pmd_ih_len = IP4_HDR_LEN(pmd->pmd_ih->ih_ver_ihl);
	if (pmd->pmd_ih_len < sizeof(*pmd->pmd_ih)) {
		ips->ips_badhlen++;
		return IN_OK;
	}
	if (pmd->pmd_rem < pmd->pmd_ih_len) {
		ips->ips_badhlen++;
		return IN_OK;
	}
	GT_INET_PARSER_SHIFT(pmd, pmd->pmd_ih_len);
	total_len = ntoh16(pmd->pmd_ih->ih_total_len);
	if (total_len > 65535) {
		ips->ips_toolong++;
		return IN_OK;
	}
	if (total_len < pmd->pmd_ih_len) {
		ips->ips_badlen++;
		return IN_OK;
	}
	pmd->pmd_ip_payload_len = total_len - pmd->pmd_ih_len;
	if (pmd->pmd_ip_payload_len > pmd->pmd_rem) {
		ips->ips_tooshort++;
		return IN_OK;
	}
	if (!gt_ip4_validate_cksum(pmd->pmd_ih)) {
		ips->ips_badsum++;
		return IN_OK;
	}
	pmd->pmd_ipproto = pmd->pmd_ih->ih_proto;
	return 0;
}

int
gt_ip4_deliver(struct gt_packet_metadata *pmd)
{
	int rc;
	struct udp_stat *udps;
	struct ip_stat *ips;

	udps = pmd->pmd_udps;
	ips = pmd->pmd_ips;

	// No reassembly: a router passes fragments on, but we can't take them
	if (pmd->pmd_ih->ih_frag_off & IP4_FRAG_MASK) {
		//		pmd->pmd_ips->ips_fragments++;
		//		pmd->pmd_ips->ips_fragdropped++;
		return IN_DROP;
	}
	ips->ips_delivered++;
	switch (pmd->pmd_ipproto) {
	case IPPROTO_UDP:
		if (pmd->pmd_rem < sizeof(struct udp_hdr)) {
			udps->udps_badlen++;
			return IN_DROP;
		}
		pmd->pmd_uh = (struct udp_hdr *)pmd->pmd_cur;
		GT_INET_PARSER_SHIFT(pmd, sizeof(struct udp_hdr));
		pmd->pmd_payload = pmd->pmd_cur;
		pmd->pmd_len = pmd->pmd_rem;
		return IN_OK;
	case IPPROTO_TCP:
		rc = tcp_input(pmd);
		break;
	case IPPROTO_ICMP:
		rc = icmp_input(pmd);
		return rc;
	default:
		//		pmd->pmd_ips->ips_noproto++;
		rc = IN_DROP;
		break;
	}
	return rc;
}
