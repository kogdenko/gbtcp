import time
from scapy.all import ARP, Ether, IP, TCP, UDP, Raw

from framework import Framework

class TestIp(Framework):
    def setUp(self):
        super().setUp()
        self.start_gbtcpd()

        self.if0 = self.add_veth_pair()
        self.if0.addr = "10.10.255.254"
        self.if0.peer.addr = "10.10.0.1"
        self.if0.network = "10.10.0.0/16"
        self.config_ip4(self.if0)
        self.resolve_arp(self.if0)

        self.if1 = self.add_veth_pair()
        self.if1.addr = "10.20.255.254"
        self.if1.peer.addr = "10.20.0.1"
        self.if1.network = "10.20.0.0/16"
        self.config_ip4(self.if1)
        self.resolve_arp(self.if1)

    def test_arp_reply(self):
        if0 = self.if0

        rq = (
            Ether(src=if0.peer.mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op="who-has", hwsrc=if0.peer.mac, psrc=if0.peer.addr,
                pdst=if0.addr)
        )
        capture = self.send_and_wait(if0.peer, [rq])

        self.assertEqual(len(capture), 1, "No ARP reply")
        rp = capture[0]
        self.assertEqual(rp[ARP].op, 2) # is-at
        self.assertEqual(rp[ARP].hwsrc, if0.mac)
        self.assertEqual(rp[ARP].psrc, if0.addr)
        self.assertEqual(rp[ARP].pdst, if0.peer.addr)

    def test_forward(self):
        if0 = self.if0
        if1 = self.if1

        payload = b"forward"
        rq = (
            Ether(src=if0.peer.mac, dst=if0.mac)
            / IP(src=if0.peer.addr, dst=if1.peer.addr, ttl=64)
            / UDP(sport=1024, dport=1025)
            / Raw(payload)
        )
        capture = self.send_and_wait(if0.peer, [rq], if1.peer)

        self.assertEqual(len(capture), 1)
        rp = capture[0]
        self.assertEqual(rp[Ether].src, if1.mac)
        self.assertEqual(rp[Ether].dst, if1.peer.mac)
        self.assertEqual(rp[IP].src, if0.peer.addr)
        self.assertEqual(rp[IP].ttl, 63)
        self.assertEqual(rp[UDP].dport, 1025)
        self.assertEqual(rp[Raw].load, payload)

        self.assert_checksums_valid(rp)
