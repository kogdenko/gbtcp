#!/usr/bin/python
# SPDX-License-Identifier: LGPL-2.1-only

# TODO:
# - CPS, RTPS, BPS
# - Analyze new commit
import shutil
import time

import singleton

from common import (Transport, Impl, Mode, set_notrack, clear_notrack,
    set_listen_backlog, LISTEN_BACKLOG)
from application import Application
import application
from network import Network
from e2e import TestE2e

import gbtcp.config

class TestSocketE2e(TestE2e):
    db_prefix = "socket"

    nginx = application.nginx.get_name()
    con_gen = application.con_gen.get_name()
    trex = application.trex.get_name()
    epoll_helloworld = application.gbtcp_epoll_helloworld.get_name()
    epoll_helloworld_thread = application.gbtcp_epoll_helloworld_thread.get_name()
    aio_helloworld = application.gbtcp_aio_helloworld.get_name()

    def setUp(self):
        super().setUp()

        if "bsd44" in singleton.tags:
            self.tags.append("bsd44")
            if gbtcp.config.GT_HAVE_BSD44 == 0:
                self.skipTest("Compiled without `4.4BSD`")
            self.impl = Impl.BSD44
        else:
            self.impl = Impl.GBTCP

        self.cpu_scaling = "cpu-scaling" in singleton.tags

        # TRex instead of con-gen: a closed loop as con-gen, faster
        self.use_trex = "trex" in singleton.tags
        if self.use_trex:
            self.tags.append("trex")
            # A server address for each of TRex's threads at least: they
            # are fewer than its cpus
            n_servers = self.tester.get_nr_cpus()
        else:
            n_servers = 1

        self.network = Network()
        self.network.set_interface(self.interface)

        ip_network = "10.10.0.0/16"

        self.network.set_ip_network(ip_network, n_servers)

        self.tester.set_parameters(ip_network, self.interface.mac, n_servers)

        mac = self.tester.get_mac()
        self.network.set_gw_mac(mac)

    def _run(self):
        cpus = self.tested_cpus[0:self.n_cpus]

        tested = Application.create(self.tested_app, self.network,
                                    singleton.tested_transport)

        self.interface.set_channels(cpus)

        self.do_cooling()

        if self.mode == Mode.SERVER:
            self.start_tested(tested, self.mode, self.impl, self.concurrency,
                cpus)
            # Wait until tested network interface is up
            time.sleep(2)

        if self.mode == Mode.SERVER:
            tester_mode = Mode.CLIENT
        else:
            tester_mode = Mode.SERVER

        self.start_tester(self.n_cpus, self.concurrency, self.tester_transport,
            self.tester_app, tester_mode)

        if self.mode == Mode.CLIENT:
            # Wait until tester network interface is up
            time.sleep(2)
            self.start_tested(tested, self.mode, self.impl, self.concurrency,
                cpus)

        load = self.measure(cpus, self.duration - 2)

        if self.mode == Mode.CLIENT:
            tested.stop()

        pps, bps, cps, tester_netstat = self.tester.stop()

        if self.mode != Mode.CLIENT:
            tested.stop()

        self.assert_enough_memory(tested.netstat, "")

        self.report(tested, len(cpus), load, pps, bps, cps, tested.netstat,
            tester_netstat)

        return pps

    # Out of memory, gbtcp drops the segments it can't allocate a socket or a
    # buffer for (tcp: rcvmemdrop): a failure whatever the rate. The host's
    # stack has no such counter
    @staticmethod
    def memdrops(netstat):
        tcp = None if netstat == None else netstat.get_table("tcp")
        entry = None if tcp == None else tcp.get_entry("rcvmemdrop")
        return 0 if entry == None else entry.value

    def assert_enough_memory(self, netstat, where):
        drops = self.memdrops(netstat)
        self.assertEqual(drops, 0, f"gbtcp ran out of memory{where}: "
            f"{drops} segments dropped (tcp: rcvmemdrop)")

    # The tester: con-gen on netmap (or XDP), or TRex with tag `trex`
    def _test(self, mode, app):
        if self.use_trex:
            if mode != Mode.SERVER:
                self.skipTest("trex: clients only")
            if not singleton.tester_address and not singleton.trex_dir:
                self.skipTest("trex: no TRex, run scripts/trex_build.py")
            tester_app = self.trex
        else:
            tester_app = self.con_gen
        self.tester_app = tester_app

        if (tester_app == self.con_gen and not singleton.tester_address and
                shutil.which(tester_app) == None):
            self.skipTest(f"Needs `{tester_app}`")

        # The tester is never on the host's stack: con-gen needs netmap
        if singleton.tested_transport != Transport.HOST_STACK:
            self.tester_transport = singleton.tested_transport
        else:
            self.tester_transport = Transport.NETMAP
            set_notrack(self.interface.name)
            self.addCleanup(clear_notrack)
            self.addCleanup(set_listen_backlog(LISTEN_BACKLOG))

        self.mode = mode
        self.tested_app = app

        if self.cpu_scaling:
            n_cpus = range(1, len(self.tested_cpus) + 1)
        else:
            n_cpus = [len(self.tested_cpus)]

        prev_pps = 0

        for self.n_cpus in n_cpus:
            # A few thousand connections keep the server busy, more only
            # queue in it. At 16 cpus, 3000 a cpu ran gbtcp out of memory
            # (SYNs dropped, 1.8M cps) and with a 1G heap still held it to
            # 2.6M, 4096 got 3.9M with TRex; con-gen lost 15-20% at 12-16
            # cpus too and was within 8% up to 8. 300 a cpu left 1 cpu
            # short (145k): the tester splits them among its threads, 30-32
            # on rru
            self.concurrency = 4096

            pps = self._run()

            if abs(pps - prev_pps) / pps < 0.05:
                break
            prev_pps = pps

    def test_congen(self):
        if "infra" not in singleton.tags:
            self.skipTest("Tag `infra` not specified")

        self._test(Mode.CLIENT, self.con_gen)
        return        

    def test_nginx(self):
        self._test(Mode.SERVER, self.nginx)

    def test_server_epoll(self):
        self._test(Mode.SERVER, self.epoll_helloworld)

    def test_server_epoll_threads(self):
        self._test(Mode.SERVER, self.epoll_helloworld_thread)

    def test_client_epoll(self):
        self._test(Mode.CLIENT, self.epoll_helloworld)

    def test_server_aio(self):
        # gt_aio_*() and gt_poll(): gbtcp's own API
        if singleton.tested_transport == Transport.HOST_STACK:
            self.skipTest("host-stack: the aio helloworld runs on gbtcp only")
        self._test(Mode.SERVER, self.aio_helloworld)

    # TODO: repair test
    #def test_client_aio(self):
    #    self._test_fast(Mode.CLIENT, self.aio_helloworld)
