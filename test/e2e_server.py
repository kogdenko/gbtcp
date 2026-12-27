#!/usr/bin/python

# SPDX-License-Identifier: LGPL-2.1-only

import argparse
import os
import sys
import singleton

# Run on the tester as a program: the gbtcp python package, as in run.py
path = os.path.dirname(os.path.abspath(__file__))
singleton.rootdir = os.path.abspath(f"{path}/..")
sys.path.insert(0, f"{singleton.rootdir}/py")
sys.path.insert(0, f"{singleton.rootdir}/py/gbtcp/proto/")

import gbtcp.trex
from application import Application, TrexServer
from common import (mac_address,
    Interface,
    Transport,
    Mode,
    Socket,
    set_cpus_scaling_governor,
    parse_sockaddr_in,
    get_cpus,
    argparse_add_cpus,
    argparse_get_cpus
)
from netstat import Netstat, create as create_netstat
from network import Network

class E2eServer:
    def _rpc(self, timeout, name, l):
        args = []
        args.append(name)
        for arg in list(l.values())[1:]:
            args.append(str(arg))

        if self.sock == None:
            method = getattr(self, "msg_" + args[0])
            return method(args[1:])
        else:
            self.sock.send(args)
            self.sock.set_timeout(timeout)
            return self.sock.recv()

    # set_parameters: the servers are the last `n_servers` hosts of
    # `ip_network`, see Network
    def real_set_parameters(self, ip_network, mac, n_servers):
        self.network.set_ip_network(ip_network, n_servers)
        self.network.set_gw_mac(mac)

    def msg_set_parameters(self, args):
        assert(len(args) == 3)
        mac = mac_address.create(args[1])
        self.real_set_parameters(args[0], mac, int(args[2]))
        return []

    def set_parameters(self, ip_network, mac, n_servers=1):
        res = self._rpc(2, "set_parameters", locals())
        assert(len(res) == 0)

    # get_mac
    def real_get_mac(self):
        return self.network.interface.mac

    def msg_get_mac(self, args):
        mac = self.real_get_mac()
        return [str(mac)]

    def get_mac(self):
        res = self._rpc(2, "get_mac", locals())
        assert(len(res) == 1)
        return mac_address.create(res[0])

    # get_nr_cpus
    def real_get_nr_cpus(self):
        return len(self.cpus)

    def msg_get_nr_cpus(self, args):
        return [str(self.real_get_nr_cpus())]

    def get_nr_cpus(self):
        res = self._rpc(2, "get_nr_cpus", locals())
        assert(len(res) == 1)
        return int(res[0])

    # start
    def real_start(self, n_cpus, concurrency, transport, app_name, mode):
        # A veth or an epair: the tester shares the host with the tested
        if self.network.interface.is_paired:
            cpus = self.cpus[:n_cpus]
        else:
            cpus = self.cpus

        # TRex holds the NIC
        if app_name != "trex":
            TrexServer.shutdown()

        self.app = Application.create(app_name, self.network, transport)
        assert(not self.app.is_gbtcp())
        self.app.start(None, mode, None, concurrency, cpus)

    def msg_start(self, args):
        assert(len(args) == 5)
        self.real_start(int(args[0]), int(args[1]), Transport(args[2]), args[3], Mode(args[4]))
        return []

    # TRex binds the NIC and starts its server first
    def start(self, n_cpus, concurrency, transport, app_name, mode):
        self._rpc(180, "start", locals())

    # process
    def real_process(self, seconds):
        self.app.process(seconds)

    def msg_process(self, args):
        assert(len(args) == 1)
        self.real_process(int(args[0]))
        return []

    def process(self, seconds):
        self._rpc(seconds + 2, "process", locals())

    # stop
    def real_stop(self):
        self.app.stop()
        res = self.app.results()
        self.app = None
        return res

    # The netstat goes as its name and its repr(): create_from_lines() reads
    # that
    def msg_stop(self, args):
        pps, bps, cps, netstat = self.real_stop()
        if hasattr(netstat, "get_name"):
            name = netstat.get_name()
        else:
            name = "-"
        return [str(pps), str(bps), str(cps), name] + repr(netstat).splitlines()

    # The application prints its totals as it stops
    def stop(self):
        args = self._rpc(12, "stop", locals())
        assert(len(args) >= 4)
        netstat = create_netstat(args[3])
        if netstat == None:
            netstat = Netstat()
        netstat.create_from_lines(args[4:])
        return int(args[0]), int(args[1]), int(args[2]), netstat

    # abort: stops the application, if any, without the results. A test's
    # cleanup, in case it fails before stop()
    def real_abort(self):
        if self.app != None:
            self.app.stop()
            self.app = None

    def msg_abort(self, args):
        self.real_abort()
        return []

    def abort(self):
        self._rpc(12, "abort", locals())

    # e2e_server.py serves a client at a time: the next one waits for this. The
    # NIC goes back to the kernel: TRex's server would keep it
    def close(self):
        if self.sock != None:
            self.sock.close()
        else:
            TrexServer.shutdown()

    @classmethod
    def create_local(cls, interfaces, cpus):
        s = E2eServer()
        s.sock = None
        s.app = None
        s.network = Network()
        s.network.set_interfaces(interfaces)
        set_cpus_scaling_governor(cpus)
        s.cpus = cpus
        return s

    @classmethod
    def create_remote(cls, address):
        s = E2eServer()
        s.sock = Socket()
        s.sock.set_timeout(2)
        s.sock.connect(address)
        return s

def process_client(server, sock):
    while True:
        args = sock.recv()
        if len(args) == 0:
            return
        method = getattr(server, "msg_" + args[0])
        print("recv:", args)
        res = method(args[1:])
        print("send:", res)
        sock.send(res)

def main():
    ap = argparse.ArgumentParser()

    cpus = get_cpus()
    
    ap.add_argument('-b', type=parse_sockaddr_in, metavar="ip:port", default="0.0.0.0:14214",
        help="Bind and listen")
    ap.add_argument('-i', type=str, metavar="ifname[,ifname]", required=True,
        help="Specify tester interfaces: l2fwd needs two")
    argparse_add_cpus(ap, cpus)
    ap.add_argument('--smt', action='store_true',
        help="All the hardware threads, not one a core: TRex's load grows "
        "with its threads")
    ap.add_argument('--trex', type=str, metavar="dir",
        default=gbtcp.trex.default_dir(),
        help="TRex directory: the `trex` tester "
        "(default: trex/ of scripts/trex_build.py)")
    ap.add_argument('-v', action='count', default=0, help="Be verbose")

    args = ap.parse_args()

    singleton.log_file = open("/tmp/gbtcp-e2e-server-log.txt", "w",
        encoding="utf-8")
    singleton.verbose = args.v
    singleton.trex_dir = args.trex

    if args.smt:
        cpus = sorted(os.sched_getaffinity(0))
    else:
        cpus = argparse_get_cpus(args, cpus)

    socket = Socket()
    socket.listen(args.b)
    interfaces = [Interface.create(name) for name in args.i.split(',')]

    while True:
        try:
            server = E2eServer.create_local(interfaces, cpus)
            sock = socket.accept()
            try:
                process_client(server, sock)
            finally:
                # Nothing keeps running after the client goes away
                try:
                    server.real_abort()
                finally:
                    TrexServer.shutdown()
        except Exception as exc:
            print(exc)

if __name__ == "__main__":
    sys.exit(main())
