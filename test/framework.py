# SPDX-License-Identifier: LGPL-2.1-only

import os
import time
import socket
import signal
import unittest
import git
import singleton
import gbtcp.config

from ipaddress import ip_address, ip_network

from scapy.all import Ether, UDP, conf, sendp, sniff

from gbtcp.api import APIClient

from util import EnvVar, start_process, wait_process
from common import (Mode, Transport, Interface, set_netmap_admode,
    set_netmap_no_timestamp, NETMAP_ADMODE_BEST)

def ip4_address(s):
    return {"ip4_u32": socket.htonl(int(ip_address(s)))}

def eth_address(s):
    return {"eth_bytes": bytes.fromhex(s.replace(":", ""))}


class Framework(unittest.TestCase):
    def __init__(self, methodName='runTest'):
        super().__init__(methodName)

        r = git.Repo(search_parent_directories=True)
        # The full hash: the results in the database are keyed by it
        self.git = r.head.commit.hexsha
        changed = [item.a_path for item in r.index.diff(None)]
        self.changed = len(changed) > 0

    def _get_config(self, network, mode, transport):
        config = ""
        if network != None:
            config += f"ip link add dev {network.interface.name}"
            if transport != None:
                config += f" io {transport.value}"
            config += "\n"
            config += network.config

        if mode != None and network != None:
            if mode == Mode.CLIENT:
                config += "arp add host %s hwaddr %s\n" % (network.server, network.gw_mac)
            else:
                config += "arp add host %s hwaddr %s\n" % (network.first_client, network.gw_mac)

        return config.splitlines()

    def enable_performance_mode(self):
        if singleton.tested_transport != Transport.NETMAP:
            return
        saved = set_netmap_admode(NETMAP_ADMODE_BEST)
        self.addCleanup(set_netmap_admode, saved)
        # The rx rings' timestamps, which gbtcp doesn't use: netmap reads the
        # clock on every rxsync
        saved = set_netmap_no_timestamp("1")
        self.addCleanup(set_netmap_no_timestamp, saved)

    # Not added to gbtcpd
    def create_veth_pair(self):
        pair = Interface.add_pair()
        self.addCleanup(Interface.del_pair, pair)
        tested = Interface.create(pair[0])
        tested.peer = Interface.create(pair[1])
        # The previous test's pairs had the same names: scapy would use their
        # stale ifindexes
        conf.ifaces.reload()
        return tested

    # With link False, gbtcp doesn't take the tested end yet: see ip_link_add()
    def add_veth_pair(self, link=True):
        tested = self.create_veth_pair()
        # Cleanups run in reverse: gbtcpd stops before the pair is deleted
        self.addCleanup(self.stop_gbtcpd, self.gbtcpd)

        if link:
            self.ip_link_add(tested)

        return tested

    # The io of the interfaces gbtcp takes. Tag `host-stack` tests the host's
    # stack: gbtcp takes no interface, the test is skipped
    def dev_io(self):
        if singleton.tested_transport == Transport.HOST_STACK:
            self.skipTest("host-stack: gbtcp takes no interface")
        return f"DEV_IO_{singleton.tested_transport.value.upper()}"

    def ip_link_add(self, iface):
        self.api.IpLinkAdd(dev=iface.name, io=self.dev_io())

    def config_ip4(self, iface):
        net = ip_network(iface.network)
        self.api.IpAddressAdd(dev=iface.name, address=ip4_address(iface.addr))
        self.api.IpRouteAdd(dev=iface.name,
            dst=ip4_address(net.network_address), pfx=net.prefixlen)

    def resolve_arp(self, iface):
        self.api.ArpAdd(host=ip4_address(iface.peer.addr),
            hwaddr=eth_address(iface.peer.mac))

    def send(self, iface, pkts):
        sendp(pkts, iface=iface.name, verbose=0)

    def wait(self, iface, n=1, timeout=1, started=None):
        dst = [iface.mac, "ff:ff:ff:ff:ff:ff"]
        # FreeBSD's BPF also sees what we sent from this interface
        with conf.L2socket(iface=iface.name) as so:
            return sniff(opened_socket=so, count=n, timeout=timeout,
                lfilter=lambda p: p[Ether].dst in dst and
                    p[Ether].src != iface.mac,
                started_callback=started)

    def send_and_wait(self, iface, pkts, wait_iface=None, timeout=1):
        if wait_iface is None:
            wait_iface = iface
        return self.wait(wait_iface, len(pkts), timeout,
            started=lambda: self.send(iface, pkts))

    def assert_checksums_valid(self, p):
        q = p.copy()
        for layer in q.iterpayloads():
            if "chksum" in layer.fields:
                layer.chksum = None

        q = p.__class__(bytes(q))

        for l, r in zip(p.iterpayloads(), q.iterpayloads()):
            if "chksum" not in l.fields:
                continue
            if isinstance(l, UDP) and l.chksum == 0:
                continue
            if l.chksum != r.chksum:
                self.fail(f"{l.name}: bad checksum {l.chksum:#x}, "
                    f"expected {r.chksum:#x}")

    def start_application(self, cmd, preload):
        e = os.environ.copy()
        e[EnvVar.LD_LIBRARY_PATH.value] = singleton.builddir
        if preload:
            e[EnvVar.LD_PRELOAD.value] = singleton.builddir + "/libgbtcp-preload.so"
        return start_process(cmd, e)

    def connect_to_gbtcpd(self):
        err = None
        for tries in range(0, 20):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(gbtcp.config.GT_API_SOCK_PATH)
                sock.settimeout(2)
                return sock
            except Exception as e:
                time.sleep(0.1)
                err = e
        raise err

    # Loads no modules but kernel: a test loads what it needs
    def start_gbtcpd(self, network=None, mode=None, transport=None):
        e = os.environ.copy()
        e[EnvVar.LD_LIBRARY_PATH.value] = singleton.builddir

        assert(transport != Transport.HOST_STACK)

        cmd = f"{singleton.builddir}gbtcpd -a {singleton.main_cpu}"
        proc = start_process(cmd, e)
        self.gbtcpd = proc
        self.addCleanup(self.stop_gbtcpd, proc)

        # Wait for the server to start listening on the socket
        sock = self.connect_to_gbtcpd()
        sock.close()

        self.api = APIClient()
        # Off by default, as on a host: tests route through gbtcp
        self.api.IpForwardingSet(enable=True)

        # A command that succeeds says nothing
        for command in self._get_config(network, mode, transport):
            res = self.cli(command)
            if res:
                self.stop_gbtcpd(proc)
                self.fail(f"`{command}`: {' '.join(res)}")

        return proc

    # Starts a worker thread in gbtcpd: it is attached once this returns
    def add_worker(self, cpu=None):
        if cpu == None:
            rp = self.api.WorkerThreadAdd()
        else:
            rp = self.api.WorkerThreadAdd(pin=True, cpu=cpu)
        return rp.worker_index

    # Refused once the socket module has set its queue scheduler
    def pin_queue(self, worker, iface, queue):
        self.api.IpLinkSet(dev=iface.name, pin=True, queue=queue, worker=worker)

    def pin_queues(self, worker, ifaces):
        nr_queues = {details.dev: details.nr_queues
                     for details in self.api.IpLinkDump()}
        for iface in ifaces:
            for queue in range(nr_queues[iface.name]):
                self.pin_queue(worker, iface, queue)

    @staticmethod
    def stop_gbtcpd(proc):
        proc.send_signal(signal.SIGTERM)
        wait_process(proc)

    def cli(self, s):
        res = []

        rp = self.api.CliCommandDump(input=s)
        for i in range(0, len(rp)):
            res.append(rp[i].output.rstrip())
        return res
