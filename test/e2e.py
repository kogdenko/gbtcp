# SPDX-License-Identifier: LGPL-2.1-only

# The base of the end-to-end benchmarks: the tested application runs here, on
# the tested interfaces; the tester runs on their peers, here or on a remote
# host (see e2e_server.py). The results go to the database, which also holds
# the baseline to compare them to (scripts/plot.py set-baseline).
#
# Tags: `e2e` runs them; `fast` makes the runs and the cooling between them
# shorter

import math
import sys
import time

import numpy

import singleton

from util import log_error, monotonic_ms, kmgt
from common import Interface, Top, Transport, set_cpus_scaling_governor
from framework import Framework
from database import Database
from e2e_server import E2eServer

class TestE2e(Framework):
    # Names the benchmark's tables: see Database
    db_prefix = None

    @classmethod
    def setUpClass(cls):
        cls.database = None
        if singleton.use_database:
            try:
                cls.database = Database(prefix=cls.db_prefix)
            except Exception as ex:
                log_error(ex, "Couldn't connect to database")

    @classmethod
    def tearDownClass(cls):
        cls.database = None

    # The cpus of the tested application and of the tester: half each. A remote
    # tester has cpus of its own
    def split_cpus(self):
        cpus = singleton.cpus
        if singleton.tester_address:
            return cpus, None
        if len(cpus) == 1:
            return cpus, cpus
        m = len(cpus) // 2
        return cpus[:m], cpus[m:2 * m]

    def setUp(self):
        super().setUp()

        if "e2e" not in singleton.tags:
            self.skipTest("Tag `e2e` not specified")

        self.enable_performance_mode()

        # Stored with the results; `fast` goes last: see report()
        self.tags = []
        self.fast = "fast" in singleton.tags
        if self.fast:
            self.cooling = 10
            self.duration = 10
        else:
            self.cooling = 30
            self.duration = 30

        # Assume that last test ended at least 10 seconds ago
        self.start_cooling_time = monotonic_ms() - 10000

        self.interfaces = [Interface.create(name)
            for name in singleton.tested_interfaces]
        self.interface = self.interfaces[0]
        self.tested_cpus, tester_cpus = self.split_cpus()
        set_cpus_scaling_governor(self.tested_cpus)

        if singleton.tester_address:
            self.tester = E2eServer.create_remote(singleton.tester_address)
        else:
            interfaces = [Interface.create(name)
                for name in singleton.tester_interfaces]
            self.tester = E2eServer.create_local(interfaces, tester_cpus)
        # Last of the cleanups
        self.addCleanup(self.tester.close)

    def start_cooling(self):
        self.start_cooling_time = monotonic_ms()

    def do_cooling(self):
        ms = monotonic_ms() - self.start_cooling_time
        if ms < self.cooling * 1000:
            t = int(math.ceil((self.cooling * 1000 - ms) / 1000))
            time.sleep(t)

    # Stopped on cleanup too, in case the test fails first. Added after start():
    # the cleanups run in reverse, so the application stops before the gbtcpd
    # that start() runs: it reads gbtcpd's netstat as it stops
    def start_tested(self, app, mode, impl, concurrency, cpus):
        try:
            started = app.start(self, mode, impl, concurrency, cpus)
        finally:
            self.addCleanup(app.stop)
        self.assertTrue(started, f"Couldn't start `{app.get_name()}`")

    def start_tester(self, n_cpus, concurrency, transport, app_name, mode):
        self.addCleanup(self.tester.abort)
        self.tester.start(n_cpus, concurrency, transport, app_name, mode)

    # The tester measures for `seconds`. Returns the mean load of the cpus
    def measure(self, cpus, seconds):
        top = Top(cpus, seconds)
        self.tester.process(seconds)
        top.join()
        self.start_cooling()
        return int(numpy.mean(top.load))

    # Stores the result, unless the tree has changes, and prints it with the
    # change from the baseline
    def report(self, tested, cpus, load, pps, bps, cps=None,
            tested_netstat=None, tester_netstat=None):
        self.assertGreater(pps, 100000)

        if tested.transport == Transport.HOST_STACK:
            # The host's stack: the result doesn't depend on the commit
            git = ""
            use_database = True
            driver = self.interface.driver.value
        else:
            git = self.git
            use_database = not self.changed
            driver = tested.transport.value + "-" + self.interface.driver.value

        tags = ','.join(self.tags + (["fast"] if self.fast else []))
        test = '_'.join(self._testMethodName.split("_")[1:])

        if self.database != None and use_database:
            test_id = self.database.insert_into_test(tags, test, git, driver,
                cpus, load, pps, bps)
            if tested_netstat != None:
                tested_netstat.insert_into_database(self.database, test_id,
                    True)
            if tester_netstat != None:
                tester_netstat.insert_into_database(self.database, test_id,
                    False)

        s = f"{cpus}cpu: {kmgt(pps)}pps"

        # The host's stack doesn't change with gbtcp's commit
        if singleton.baseline and self.database and git:
            res = self.database.select_pps_from_test(tags, test,
                singleton.baseline, driver, cpus)
            if res != None:
                s += "(%+.2f%%)" % ((pps - res[0]) * 100 / res[0])
            else:
                s += "(no baseline)"
        s += f" {kmgt(bps)}bps"
        if cps != None:
            s += f" {kmgt(cps)}cps"
        s += "; "

        sys.stdout.write(s)
        sys.stdout.flush()
