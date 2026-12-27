import platform
import socket
import sys

from scapy.all import Ether, IP, UDP, Raw

import singleton

from common import Transport
from framework import Framework, ip4_address
from util import system

# Linux's, not in the socket module
IP_RECVTTL = 12

class TestHost(Framework):
    def setUp(self):
        if singleton.tested_transport != Transport.NETMAP:
            self.skipTest("Only netmap supports host interfaces")
        if platform.system() != "Linux":
            self.skipTest("Configures Linux with `ip`")

        super().setUp()
        self.start_gbtcpd()
        if0 = self.add_veth_pair()
        pg0 = if0.peer
        self.if0 = if0
        self.host = f"{if0.name}^"

        if0.addr = "10.30.0.254"
        if0.network = "10.30.0.0/24"
        pg0.addr = "10.30.0.1"
        host_addr = "10.30.0.253"
        self.linux_addr = "10.30.0.2"
        #   Linux stack               gbtcp                  tester
        #  +-----------+     +---------------------+     +-----------+
        #  |    if0    |     | if0^   route  if0   |     |    pg0    |
        #  |    .2     |<--->| .253  <---->  .254  |<--->|    .1     |
        #  +-----------+     +---------------------+     +-----------+
        #            host rings                   veth wire
        #
        #                          10.30.0.0/24
        self.api.IpLinkAdd(dev=self.host)

        self.config_ip4(if0)
        # pg0 has no address in Linux to answer gbtcp's ARP for
        self.resolve_arp(if0)
        self.api.IpAddressAdd(dev=self.host, address=ip4_address(host_addr))
        self.api.IpRouteAdd(dev=self.host, dst=ip4_address(self.linux_addr),
            pfx=32)

        system(f"ip address add {self.linux_addr}/32 dev {if0.name}")
        system(f"ip route add {if0.network} dev {if0.name}")
        # Through gbtcp, which answers Linux's ARP for host_addr
        system(f"ip route add {pg0.addr}/32 via {host_addr} dev {if0.name}")

    def linux_socket(self):
        so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        so.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
        so.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
        so.settimeout(1)
        so.bind((self.linux_addr, 0))
        return so

    def test_dump(self):
        links = {}
        for details in self.api.IpLinkDump():
            links[details.dev] = details

        phy = links[self.if0.name]
        host = links[self.host]
        self.assertFalse(phy.host)
        self.assertTrue(host.host)
        self.assertEqual(host.ifindex, phy.ifindex)
        self.assertEqual(host.hwaddr.eth_bytes, phy.hwaddr.eth_bytes)

    def test_del(self):
        self.api.IpLinkDel(dev=self.if0.name)

        links = []
        for details in self.api.IpLinkDump():
            links.append(details.dev)

        self.assertNotIn(self.if0.name, links)
        self.assertNotIn(self.host, links)

    def test_route_to_linux(self):
        if0, pg0 = self.if0, self.if0.peer
        port = 1024
        ttl = 64

        payload = b"to linux"
        data = addr = rx_ttl = None
        with self.linux_socket() as so:
            rq = (
                Ether(src=pg0.mac, dst=if0.mac)
                / IP(src=pg0.addr, dst=self.linux_addr, ttl=ttl)
                / UDP(sport=port, dport=so.getsockname()[1])
                / Raw(payload)
            )

            self.send(pg0, [rq])
            try:
                data, ancdata, _, addr = so.recvmsg(64, socket.CMSG_SPACE(4))
            except socket.timeout:
                pass

        self.assertEqual(data, payload, "Not routed to Linux")
        self.assertEqual(addr, (pg0.addr, port))
        for level, type, value in ancdata:
            if level == socket.IPPROTO_IP and type == socket.IP_TTL:
                rx_ttl = int.from_bytes(value, sys.byteorder)
        self.assertEqual(rx_ttl, ttl - 1)

    def test_route_from_linux(self):
        if0, pg0 = self.if0, self.if0.peer

        payload = b"from linux"
        dport = 1025

        with self.linux_socket() as so:
            received = self.wait(pg0,
                started=lambda: so.sendto(payload, (pg0.addr, dport)))

        self.assertTrue(received, "Linux's packet not seen on pg0")
        rp = received[0]
        self.assertEqual(rp[Ether].src, if0.mac)
        self.assertEqual(rp[Ether].dst, pg0.mac)
        self.assertEqual(rp[IP].src, self.linux_addr)
        # Routed, not passed through
        self.assertEqual(rp[IP].ttl, 63)
        self.assertEqual(rp[Raw].load, payload)
