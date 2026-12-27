// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_ARP_H
#define GBTCP_ARP_H

#include <gbtcp/common/ip_addr.h>
#include <gbtcp/kernel/subr.h>

struct arp_hdr;
struct dev_pkt;
struct route_entry;
struct gt_interface;
struct gt_worker;
struct gt_ktimer;

int gt_arp_init(void);
void gt_arp_deinit(void);
int service_init_arp(struct gt_worker *);
void service_deinit_arp(struct gt_worker *);

void arp_resolve(struct route_entry *, struct dev_pkt *);
// The main thread's part of a worker's arp_resolve()
void arp_resolve_handoff(void *data, int len);
int arp_add(const struct gt_ip4_addr *next_hop, struct gt_eth_addr *addr);
int arp_del(const struct gt_ip4_addr *next_hop);
void arp_reply(struct gt_interface *, struct arp_hdr *);
int gt_arp_input(struct gt_interface *, void *, int);

#endif // GBTCP_ARP_H
