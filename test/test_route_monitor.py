# SPDX-License-Identifier: LGPL-2.1-only

import errno
import platform
import ipaddress
import socket
import time

import singleton

from gbtcp.api import APIClient

from framework import Framework
import common

IFF_UP = 0x1
IFF_NOARP = 0x80


class TestRouteMonitor(Framework):
    prefix = "10.99.0.0/16"

    def setUp(self):
        super().setUp()
        self.interface = singleton.tested_interface
        self.start_gbtcpd()
        self.api.IpLinkAdd(dev=self.interface, io=self.dev_io())

    def tearDown(self):
        common.set_arp(self.interface, True)
        self.route_del(True)

    def route_add(self):
        common.route_add(self.prefix, self.interface)

    def route_del(self, fault_tollerance=False):
        common.route_del(self.prefix, self.interface, fault_tollerance)

    def load(self):
        self.api.ModuleLoad(name="route_monitor")

    def get_flags(self):
        rp = self.api.IpLinkDump()
        for details in rp:
            if details.dev == self.interface:
                return details.flags
        self.fail(f"'{self.interface}' not in 'ip link dump'")

    def wait_flags(self, mask, want, timeout=5):
        deadline = time.monotonic() + timeout
        while True:
            flags = self.get_flags()
            if bool(flags & mask) == want:
                return flags
            if time.monotonic() > deadline:
                self.fail(f"flags {flags:#x}: bit {mask:#x} still "
                          f"{not want} after {timeout}s")
            time.sleep(0.1)

    def test_01_module_load(self):
        self.load()

    def test_02_module_load_twice(self):
        self.load()
        with self.assertRaises(APIClient.ExecFailed) as cm:
            self.load()
        self.assertEqual(cm.exception.code, errno.EEXIST)

    def test_03_dump_flags(self):
        self.load()
        self.wait_flags(IFF_UP, True)

    def test_04_follow_link_change(self):
        if platform.system() != "Linux":
            self.skipTest("FreeBSD notifies only of IFF_UP changes, "
                "not of IFF_NOARP")
        self.load()
        self.wait_flags(IFF_NOARP, False)

        common.set_arp(self.interface, False)
        flags = self.wait_flags(IFF_NOARP, True)

        self.assertTrue(flags & IFF_UP)

        common.set_arp(self.interface, True)
        self.wait_flags(IFF_NOARP, False)

    def get_routes(self):
        routes = set()
        for details in self.api.IpRouteDump():
            dst = ipaddress.ip_address(socket.ntohl(details.dst.ip4_u32))
            routes.add((f"{dst}/{details.pfx}", details.dev))
        return routes

    def wait_route(self, present, timeout=5):
        want = (self.prefix, self.interface)
        deadline = time.monotonic() + timeout
        while True:
            routes = self.get_routes()
            if (want in routes) == present:
                return routes
            if time.monotonic() > deadline:
                state = "missing" if present else "still there"
                self.fail(f"{want} {state} after {timeout}s, "
                          f"routes: {sorted(routes)}")
            time.sleep(0.1)

    def test_05_flags_not_seen_without_monitor(self):
        common.set_arp(self.interface, False)
        self.assertFalse(self.get_flags() & IFF_NOARP)
        self.load()
        self.wait_flags(IFF_NOARP, True)

    def test_06_follow_route_add(self):
        self.load()
        self.wait_route(False)

        self.route_add()
        self.wait_route(True)

    def test_07_follow_route_del(self):
        self.load()
        self.route_add()
        self.wait_route(True)

        self.route_del()
        self.wait_route(False)

    def test_08_route_not_seen_without_monitor(self):
        self.route_add()
        self.assertNotIn((self.prefix, self.interface), self.get_routes())

        self.load()
        self.wait_route(True)
