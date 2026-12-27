# SPDX-License-Identifier: LGPL-2.1-only

# pkt-gen -f tx -> tester 0 = tested 0 -> forwarder -> tested 1 = tester 1 ->
# pkt-gen -f rx
# The forwarder is gbtcpd l2fwd, or netmap-bridge for comparison. pkt-gen runs
# on the tester, here or on a remote host: see TestE2e

import platform
import time

import singleton

import application
from application import Application
from common import Mode, Transport
from network import Network
from e2e import TestE2e
from util import start_process, wait_process

# pkt-gen waits for the link before it starts
PKT_GEN_WAIT = 2
# Far more than the rings between the two pkt-gens hold
BLOCKED_PKTS = 1000000
# Ten rings' worth: pkt-gen -R goes slower than asked, and it has 5 seconds
OTHER_WAY_PKTS = 10000
OTHER_WAY_RATE = 200000

class TestL2fwdE2e(TestE2e):
    db_prefix = "l2fwd"

    # A forwarder, a tx and a rx thread for each queue, on cpus of their own.
    # With too few cpus for that, the tester shares them
    def split_cpus(self):
        cpus = singleton.cpus
        n = len(cpus) // 3
        if singleton.tester_address or n == 0:
            return super().split_cpus()
        return cpus[:n], cpus[n:3 * n]

    def setUp(self):
        super().setUp()

        if len(self.interfaces) < 2:
            self.skipTest("Needs two tested interfaces")

        # The tester is netmap pkt-gen
        if singleton.tested_transport != Transport.NETMAP:
            self.skipTest("Needs netmap pkt-gen")

        if application.pkt_gen.is_rubbish(self.interface):
            self.tags.append("rubbish")

        self.n_queues = len(self.tested_cpus)
        n_tester_cpus = 2 * self.n_queues
        if self.n_queues > 1 and self.tester.get_nr_cpus() < n_tester_cpus:
            self.fail(f"{self.n_queues} forwarder cpus need {n_tester_cpus} "
                f"tester cpus, the tester has {self.tester.get_nr_cpus()}")

        self.network = Network()
        self.network.set_interfaces(self.interfaces[:2])
        for iface in self.network.interfaces:
            iface.set_channels(self.tested_cpus)
            # The forwarders leave the frames as they are: they are for the
            # tester's interface
            iface.set_promisc(True)
            self.addCleanup(iface.set_promisc, False)

    def test_forward(self):
        self.benchmark(self.start_forwarder(application.gbtcp_l2fwd))

    def test_netmap_bridge(self):
        if singleton.tested_transport != Transport.NETMAP:
            self.skipTest("netmap-bridge is a netmap application")

        bridge = self.start_forwarder(application.netmap_bridge)
        self.assertTrue(bridge.zerocopy, "netmap-bridge copies the packets")

        self.benchmark(bridge)

    # rate: packets per second, in bursts of 32; 0 for as fast as it can
    def pkt_gen_tx(self, tx, rx, n_pkts, cpu, rate=0):
        cmd = (f"pkt-gen -i netmap:{tx.name}-0 -f tx -c 0 -n {n_pkts} -l 60 "
            f"-S {tx.mac} -D {rx.mac} -a {cpu}")
        if rate:
            cmd += f" -R {rate} -b 32"
        proc = start_process(cmd)
        self.addCleanup(proc.kill)
        return proc

    def pkt_gen_rx(self, rx, n_pkts, cpu):
        proc = start_process(f"pkt-gen -i netmap:{rx.name}-0 -f rx -c 0 "
            f"-n {n_pkts} -a {cpu}")
        self.addCleanup(proc.kill)
        return proc

    def wait_pkt_gen(self, proc):
        wait_process(proc)
        self.assertEqual(proc.returncode, 0)

    # Nobody reads what's forwarded to the second tester's interface: the
    # forwarder drops it, counted, rather than hold back the sender. The other
    # way still goes: slowly, so that its reader keeps up, as the forwarder
    # drops what doesn't fit in the ring
    def test_out_blocked(self):
        if singleton.tester_address:
            self.skipTest("Needs a local tester")
        if singleton.tested_transport != Transport.NETMAP:
            self.skipTest("Needs netmap pkt-gen")
        if platform.system() != "Linux":
            self.skipTest("An unread epair end takes the frames to the host "
                "stack: the out interface never blocks")

        if0, if1 = self.network.interfaces[:2]
        self.start_forwarder(application.gbtcp_l2fwd)
        command = f"l2fwd add in {if1.name} out {if0.name}"
        self.assertEqual(self.cli(command), [], command)

        tx, rx = self.tester.network.interfaces[:2]
        for iface in [tx, rx]:
            iface.set_channels(self.tested_cpus)
        cpus = self.tester.cpus

        blocked = self.pkt_gen_tx(tx, rx, BLOCKED_PKTS, cpus[0])
        self.wait_pkt_gen(blocked)

        # `blocked` is done with cpus[0]. With a single tester cpu the reader
        # and the (slow) sender share it
        reader = self.pkt_gen_rx(tx, OTHER_WAY_PKTS, cpus[0])
        time.sleep(PKT_GEN_WAIT)
        sender = self.pkt_gen_tx(rx, tx, OTHER_WAY_PKTS, cpus[-1],
            OTHER_WAY_RATE)
        self.wait_pkt_gen(sender)
        self.wait_pkt_gen(reader)

        for details in self.api.IpLinkDump():
            if details.dev == if0.name:
                in_details = details
            elif details.dev == if1.name:
                out_details = details
        self.assertGreaterEqual(in_details.rx_pkts, BLOCKED_PKTS)
        self.assertGreater(out_details.tx_drop, 0)
        self.assertEqual(out_details.tx_pkts + out_details.tx_drop,
            in_details.rx_pkts)

    def start_forwarder(self, cls):
        forwarder = Application.create(cls.get_name(), self.network,
            singleton.tested_transport)
        self.do_cooling()
        self.start_tested(forwarder, None, None, 0, self.tested_cpus)
        return forwarder

    def benchmark(self, forwarder):
        self.start_tester(2 * self.n_queues, self.n_queues, Transport.NETMAP,
            application.pkt_gen.get_name(), Mode.CLIENT)

        time.sleep(PKT_GEN_WAIT)
        load = self.measure(self.tested_cpus, self.duration)

        pps, bps, _, _ = self.tester.stop()
        forwarder.stop()

        self.report(forwarder, self.n_queues, load, pps, bps)
