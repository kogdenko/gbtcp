import errno
from scapy.all import Ether, IP, TCP, UDP, Raw

from framework import Framework, ip4_address
from gbtcp.api import APIClient

# Not a gbtcp address: the sockets would take it
O2I_DST = "10.30.0.1"

class TestCgnat(Framework):
    def setUp(self):
        super().setUp()
        self.start_gbtcpd()

        # Inside: if0.peer is the i2o-src
        self.if0 = self.add_veth_pair()
        self.if0.addr = "10.10.255.254"
        self.if0.peer.addr = "10.10.0.1"
        self.if0.network = "10.10.0.0/16"
        self.config_ip4(self.if0)
        self.resolve_arp(self.if0)

        # Outside
        self.if1 = self.add_veth_pair()
        self.if1.addr = "10.20.255.254"
        self.if1.peer.addr = "10.20.0.1"
        self.if1.network = "10.20.0.0/16"
        self.config_ip4(self.if1)
        self.resolve_arp(self.if1)

        self.api.ModuleLoad(name="cgnat")
        self.static_mapping_add(1, self.if0.peer.addr, O2I_DST)

    def static_mapping_add(self, nat_id, i2o_src, o2i_dst):
        self.api.CgnatStaticMappingAdd(nat_id=nat_id,
            i2o_src=ip4_address(i2o_src), o2i_dst=ip4_address(o2i_dst))

    def assert_static_mapping_add_fails(self, code, *args):
        with self.assertRaises(APIClient.ExecFailed) as cm:
            self.static_mapping_add(*args)
        self.assertEqual(cm.exception.code, code)

    def i2o(self, src, l4, **ip):
        if0, if1 = self.if0, self.if1

        rq = (Ether(src=if0.peer.mac, dst=if0.mac) /
              IP(src=src, dst=if1.peer.addr, ttl=64, **ip) / l4)
        capture = self.send_and_wait(if0.peer, [rq], if1.peer)

        self.assertEqual(len(capture), 1, "Not forwarded")
        rp = capture[0]
        self.assertEqual(rp[IP].dst, if1.peer.addr)
        self.assertEqual(rp[IP].ttl, 63)
        self.assert_checksums_valid(rp)
        return rp

    def test_i2o(self):
        payload = b"i2o"
        rp = self.i2o(self.if0.peer.addr,
                      UDP(sport=1024, dport=1025) / Raw(payload))

        self.assertEqual(rp[IP].src, O2I_DST)
        self.assertEqual(rp[UDP].sport, 1024)
        self.assertEqual(rp[Raw].load, payload)

    def test_o2i(self):
        if0, if1 = self.if0, self.if1

        payload = b"o2i"
        rq = (Ether(src=if1.peer.mac, dst=if1.mac) /
              IP(src=if1.peer.addr, dst=O2I_DST, ttl=64) /
              TCP(sport=80, dport=1024, flags="PA", seq=1, ack=1) /
              Raw(payload))
        capture = self.send_and_wait(if1.peer, [rq], if0.peer)

        self.assertEqual(len(capture), 1, "Not forwarded")
        rp = capture[0]
        self.assertEqual(rp[IP].src, if1.peer.addr)
        self.assertEqual(rp[IP].dst, if0.peer.addr)
        self.assertEqual(rp[TCP].dport, 1024)
        self.assertEqual(rp[Raw].load, payload)
        self.assert_checksums_valid(rp)

    def test_udp_without_checksum(self):
        rp = self.i2o(self.if0.peer.addr,
                      UDP(sport=1024, dport=1025, chksum=0) / Raw(b"i2o"))

        self.assertEqual(rp[IP].src, O2I_DST)
        self.assertEqual(rp[UDP].chksum, 0)

    def test_fragment(self):
        # Past the first: no UDP header to fix up
        payload = bytes(range(16))
        rp = self.i2o(self.if0.peer.addr, Raw(payload), proto=17, frag=1)

        self.assertEqual(rp[IP].src, O2I_DST)
        self.assertEqual(rp[IP].frag, 1)
        self.assertEqual(bytes(rp[IP].payload), payload)

    def test_not_mapped(self):
        rp = self.i2o("10.10.0.2", UDP(sport=1024, dport=1025) / Raw(b"i2o"))

        self.assertEqual(rp[IP].src, "10.10.0.2")

    def test_static_mapping_add(self):
        # The same again: nothing changes
        self.static_mapping_add(1, self.if0.peer.addr, O2I_DST)

        self.assert_static_mapping_add_fails(errno.EEXIST, 1, "10.10.0.2",
                                             "10.30.0.2")
        self.assert_static_mapping_add_fails(errno.EADDRINUSE, 2,
                                             self.if0.peer.addr, "10.30.0.2")
        self.assert_static_mapping_add_fails(errno.EADDRINUSE, 2, "10.10.0.2",
                                             O2I_DST)

        self.static_mapping_add(2, "10.10.0.2", "10.30.0.2")
        rp = self.i2o("10.10.0.2", UDP(sport=1024, dport=1025) / Raw(b"i2o"))
        self.assertEqual(rp[IP].src, "10.30.0.2")
