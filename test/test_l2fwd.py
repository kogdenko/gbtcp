from scapy.all import ARP, Ether, IP, UDP, Raw, srp1

from framework import Framework, ip4_address

IF1_ADDR = "10.10.255.254"
PG1_ADDR = "10.10.0.1"

class TestL2fwd(Framework):
    def setUp(self):
        super().setUp()
        self.start_gbtcpd()
        self.if0 = self.add_veth_pair()
        self.if1 = self.add_veth_pair(link=False)

        self.api.ModuleLoad(name="l2fwd")
        # A command that succeeds says nothing
        command = f"l2fwd add in {self.if0.name} out {self.if1.name}"
        self.assertEqual(self.cli(command), [], command)
        # After the pair: the pair learns of its out interface
        self.ip_link_add(self.if1)

    # Not addressed to if0, nor even IP to gbtcp: forwarded as it is
    def forwarded_request(self):
        pg0, pg1 = self.if0.peer, self.if1.peer
        return (Ether(src=pg0.mac, dst=pg1.mac) /
                IP(src="10.30.0.1", dst="10.30.0.2", ttl=64) /
                UDP(sport=1024, dport=1025) / Raw(b"l2fwd"))

    def assert_forwarded(self):
        pg0, pg1 = self.if0.peer, self.if1.peer
        rq = self.forwarded_request()

        seen = self.send_and_wait(pg0, [rq], pg1)

        self.assertTrue(seen, "Not forwarded to pg1")
        self.assertEqual(bytes(seen[0]), bytes(rq))

    def test_forward(self):
        self.assert_forwarded()

    def test_forward_on_worker(self):
        worker = self.add_worker()
        self.pin_queues(worker, [self.if0, self.if1])
        self.assert_forwarded()

    # The pair keeps the out interface it was added for: with that gone the
    # frames are dropped, and once it's back they go out again
    def test_out_deleted(self):
        pg0, pg1 = self.if0.peer, self.if1.peer

        self.api.IpLinkDel(dev=self.if1.name)

        rq = self.forwarded_request()
        seen = self.send_and_wait(pg0, [rq], pg1, timeout=0.5)
        self.assertFalse(seen, "Forwarded to pg1 without if1")

        self.ip_link_add(self.if1)
        self.assert_forwarded()

    def test_other_port_to_stack(self):
        if1, pg0, pg1 = self.if1, self.if0.peer, self.if1.peer

        self.api.IpAddressAdd(dev=if1.name, address=ip4_address(IF1_ADDR))

        rq = (Ether(src=pg1.mac, dst="ff:ff:ff:ff:ff:ff") /
              ARP(op="who-has", hwsrc=pg1.mac, psrc=PG1_ADDR,
                  pdst=IF1_ADDR))
        # if1 isn't an `in` interface: its ARP goes to the stack
        rp = srp1(rq, iface=pg1.name, timeout=1, verbose=0)

        self.assertIsNotNone(rp, "No ARP reply")
        self.assertEqual(rp[ARP].hwsrc, if1.mac)
        self.assertEqual(rp[ARP].psrc, IF1_ADDR)

        seen = self.send_and_wait(pg1, [rq], pg0, timeout=0.5)
        self.assertFalse(seen, "Forwarded to pg0")
