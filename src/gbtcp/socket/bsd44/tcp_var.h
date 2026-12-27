// SPDX-License-Identifier: BSD-4-Clause

/*
 * Kernel variables for tcp.
 */

#ifndef GBTCP_BSD44_TCP_VAR_H
#define GBTCP_BSD44_TCP_VAR_H

#include <gbtcp/socket/bsd44/tcp.h>
#include <gbtcp/socket/bsd44/tcp_timer.h>
#include <gbtcp/socket/bsd44/types.h>
#include <gbtcp/kernel/kernel.h>

struct socket;

/*
 * Tcp control block, one per tcp; fields:
 */
struct tcpcb {
	short t_state; /* state of this connection */
	struct gt_ktimer t_timer[TCPT_NTIMERS]; /* tcp timers */
	short t_rxtshift; /* log(2) of rexmt exp. backoff */
	short t_rxtcur; /* current retransmit value */
	short t_dupacks; /* consecutive dup acks recd */
	u_short t_maxseg; /* maximum segment size */
	char t_force; /* 1 if forcing out a byte */
	u_short t_flags;
#define TF_ACKNOW 0x0001 /* ack peer immediately */
#define TF_DELACK 0x0002 /* ack, but try to delay it */
#define TF_NODELAY 0x0004 /* don't delay packets to coalesce */
#define TF_NOOPT 0x0008 /* don't use tcp options */
#define TF_SENTFIN 0x0010 /* have sent FIN */
#define TF_REQ_SCALE 0x0020 /* have/will request window scaling */
#define TF_RCVD_SCALE 0x0040 /* other side has requested scaling */
#define TF_REQ_TSTMP 0x0080 /* have/will request timestamps */
#define TF_RCVD_TSTMP 0x0100 /* a timestamp was received in SYN */

	/*
 * The following fields are used as in the protocol specification.
 * See RFC783, Dec. 1981, page 21.
 */
	/* send sequence variables */
	tcp_seq snd_una; /* send unacknowledged */
	tcp_seq snd_nxt; /* send next */
	tcp_seq snd_wl1; /* window update seg seq number */
	tcp_seq snd_wl2; /* window update seg ack number */
	u_long snd_wnd; /* send window */
	/* receive sequence variables */
	tcp_seq rcv_nxt; /* receive next */
	/*
 * Additional variables for this implementation.
 */
	/* receive variables */
	tcp_seq rcv_adv; /* advertised window */
	/* retransmit variables */
	tcp_seq snd_max; /* highest sequence number sent;
					 * used to recognize retransmits
					 */
	/* congestion control (for slow start, source quench, retransmit after loss) */
	u_long snd_cwnd; /* congestion-controlled window */
	u_long snd_ssthresh; /* snd_cwnd size threshhold for
					 * for slow start exponential to
					 * linear switch
					 */
	/*
 * transmit timing stuff.  See below for scale of srtt and rttvar.
 * "Variance" is actually smoothed difference.
 */
	uint32_t t_idle; /* inactivity time */
	short t_rtt; /* round trip time */
	tcp_seq t_rtseq; /* sequence number being timed */
	short t_srtt; /* smoothed round-trip time */
	short t_rttvar; /* variance in round-trip time */
	u_long max_sndwnd; /* largest window peer has offered */

#define TCPOOB_HAVEDATA 0x01
#define TCPOOB_HADDATA 0x02
	short t_softerror; /* possible error not yet reported */

	/* RFC 1323 variables */
	u_char snd_scale; /* window scaling for send window */
	u_char rcv_scale; /* window scaling for recv window */
	u_char request_r_scale; /* pending window scaling */
	u_char requested_s_scale;
	uint32_t ts_recent; /* timestamp echo data */
	uint32_t ts_recent_age; /* when last updated */
	tcp_seq last_ack_sent;
};

/*
 * The smoothed round-trip time and estimated variance
 * are stored as fixed point numbers scaled by the values below.
 * For convenience, these scales are also used in smoothing the average
 * (smoothed = (1/scale)sample + ((scale-1)/scale)smoothed).
 * With these scales, srtt has 3 bits to the right of the binary point,
 * and thus an "ALPHA" of 0.875.  rttvar has 2 bits to the right of the
 * binary point, and is smoothed with an ALPHA of 0.75.
 */
#define TCP_RTT_SCALE 8 /* multiplier for srtt; 3 bits frac. */
#define TCP_RTT_SHIFT 3 /* shift for srtt; 3 bits frac. */
#define TCP_RTTVAR_SCALE 4 /* multiplier for rttvar; 2 bits */
#define TCP_RTTVAR_SHIFT 2 /* multiplier for rttvar; 2 bits */

/*
 * The initial retransmission should happen at rtt + 4 * rttvar.
 * Because of the way we do the smoothing, srtt and rttvar
 * will each average +1/2 tick of bias.  When we compute
 * the retransmit timer, we want 1/2 tick of rounding and
 * 1 extra tick because of +-1/2 tick uncertainty in the
 * firing of the timer.  The bias will give us exactly the
 * 1.5 tick we need.  But, because the bias is
 * statistical, we have to test that we don't drop below
 * the minimum feasible timer (which is 2 ticks).
 * This macro assumes that the value of TCP_RTTVAR_SCALE
 * is the same as the multiplier for rttvar.
 */
#define TCP_REXMTVAL(tp) (((tp)->t_srtt >> TCP_RTT_SHIFT) + (tp)->t_rttvar)

extern uint32_t tcp_now; /* for RFC 1323 timestamps */

void tcp_attach(struct socket *);
void tcp_canceltimers(struct tcpcb *);
void tcp_settimer(struct tcpcb *, int, uint64_t);
void tcp_setslowtimer(struct tcpcb *, int, u_short);
void tcp_setdelacktimer(struct tcpcb *);
struct tcpcb *tcp_close(struct tcpcb *);
void tcp_ctlinput(int, int, be32_t, struct ip4_hdr *);
int tcp_ctloutput(int, struct socket *, int, int, const void *, socklen_t *);
struct tcpcb *tcp_drop(struct tcpcb *, int);
void tcp_drain(void);
void tcp_fasttimo(void);
void tcp_init(void);
int tcp_input(struct gt_interface *, struct ip4_hdr *, int, int);
int tcp_mss(struct gt_interface *, struct tcpcb *, u_int);
struct tcpcb *tcp_newtcpcb(struct socket *);
void tcp_notify(struct socket *, int);
void tcp_output(struct tcpcb *);
int tcp_output_real(struct route_entry *r, struct dev_pkt *pkt,
		    struct socket *so);
void tcp_quench(struct socket *, int);
void tcp_respond(struct socket *, struct ip4_hdr *, struct tcp_hdr *, tcp_seq,
		 tcp_seq, int);
void tcp_setpersist(struct tcpcb *);
void tcp_trace(int, int, struct tcpcb *, struct ip4_hdr *, struct tcp_hdr *,
	       int);
struct tcpcb *tcp_usrclosed(struct tcpcb *);
void tcp_template(struct socket *, struct ip4_hdr *, struct tcp_hdr *);
int tcp_connect(struct socket *, const struct sockaddr_in *);
int tcp_send(struct socket *so, const struct iovec *, int);
int tcp_disconnect(struct socket *so);
int tcp_listen(struct socket *so);
void tcp_accept(struct socket *so);
void tcp_rcvseqinit(struct tcpcb *tp, uint32_t irs);
void tcp_sendseqinit(struct tcpcb *, uint32_t h);
void tcp_abort(struct socket *so);
void tcp_shutdown(struct socket *so);

void tcp_2MSL_timo(struct gt_ktimer *);
void tcp_REXMT_timo(struct gt_ktimer *);
void tcp_PERSIST_timo(struct gt_ktimer *);
void tcp_KEEP_timo(struct gt_ktimer *);
void tcp_DELACK_timo(struct gt_ktimer *);

// FreeBSD's <netinet/tcp_fsm.h> has its own, they rely on the order of states
#undef TCPS_HAVERCVDSYN
#undef TCPS_HAVERCVDFIN

#define TCPS_HAVERCVDSYN(s) \
	((s) == GT_TCPS_SYN_RCVD || (s) == GT_TCPS_ESTABLISHED || \
	 (s) == GT_TCPS_CLOSE_WAIT || (s) == GT_TCPS_FIN_WAIT_1 || \
	 (s) == GT_TCPS_CLOSING || (s) == GT_TCPS_LAST_ACK || \
	 (s) == GT_TCPS_FIN_WAIT_2 || (s) == GT_TCPS_TIME_WAIT)

#define TCPS_HAVERCVDFIN(s) ((s) == GT_TCPS_TIME_WAIT)

#endif // GBTCP_BSD44_TCP_VAR_H
