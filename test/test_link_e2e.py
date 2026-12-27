# SPDX-License-Identifier: LGPL-2.1-only

# The infrastructure benchmark: the maximum throughput of the link, with no
# gbtcp in between.
# pkt-gen -f tx -> tester 0 = tested 0 -> pkt-gen -f rx
# The tester sends (here or on a remote host: see TestE2e), the tested side
# receives and measures. One ring for each tested cpu; with `cpu-scaling` the
# rings go up one at a time, from one, until the throughput stops growing: the
# best result is the link's maximum.
#
# Tags: `infra` runs it, with `e2e`; `cpu-scaling` scales the rings

import sys
import time

import singleton

import application
from common import Mode, Transport
from network import Network
from e2e import TestE2e

# pkt-gen waits for the link before it starts
PKT_GEN_WAIT = 2
# Another ring that adds less than this is the link's limit
SCALING_THRESHOLD = 0.05
# Not used: E2eServer.set_parameters() wants a network with the MAC
IP_NETWORK = "10.10.0.0/16"

class TestLinkE2e(TestE2e):
    db_prefix = "link"

    def setUp(self):
        super().setUp()

        if "infra" not in singleton.tags:
            self.skipTest("Tag `infra` not specified")
        if singleton.tested_transport != Transport.NETMAP:
            self.skipTest("Needs netmap pkt-gen")

        if application.pkt_gen.is_rubbish(self.interface):
            self.tags.append("rubbish")

        self.network = Network()
        self.network.set_interface(self.interface)

        # The tester sends to the tested interface's MAC
        self.tester.set_parameters(IP_NETWORK, self.interface.mac)

        # Not more rings than the tester has cpus for
        self.max_queues = min(len(self.tested_cpus),
            self.tester.get_nr_cpus())
        self.cpu_scaling = "cpu-scaling" in singleton.tags

    def test_pkt_gen(self):
        if self.cpu_scaling:
            n_queues_list = range(1, self.max_queues + 1)
        else:
            n_queues_list = [self.max_queues]

        prev_pps = 0
        best = None
        for n_queues in n_queues_list:
            cpus = self.tested_cpus[:n_queues]
            try:
                self.interface.set_channels(cpus)
            except RuntimeError as exc:
                # An epair has a single ring
                if n_queues == 1:
                    raise
                sys.stdout.write(f"{n_queues} rings: {exc}; ")
                if self.cpu_scaling:
                    break
                # No scaling: fall back to the single ring
                n_queues = 1
                cpus = self.tested_cpus[:1]
                self.interface.set_channels(cpus)

            pps, bps = self.run_pkt_gen(cpus)
            if best == None or pps > best[0]:
                best = (pps, bps, n_queues)
            if pps and abs(pps - prev_pps) / pps < SCALING_THRESHOLD:
                break
            prev_pps = pps

        self.assertIsNotNone(best)
        sys.stdout.write(f"max at {best[2]} rings; ")
        sys.stdout.flush()

    def run_pkt_gen(self, cpus):
        n_queues = len(cpus)
        rx = application.pkt_gen_rx(self.network, Transport.NETMAP)

        self.do_cooling()
        self.start_tested(rx, None, None, n_queues, cpus)
        # The receiver is up before the sender starts
        self.start_tester(n_queues, n_queues, Transport.NETMAP,
            application.pkt_gen_tx.get_name(), Mode.CLIENT)

        time.sleep(PKT_GEN_WAIT)
        load = self.measure(cpus, self.duration)

        self.tester.stop()
        rx.stop()
        pps, bps, _, _ = rx.results()

        self.report(rx, n_queues, load, pps, bps)
        return pps, bps
