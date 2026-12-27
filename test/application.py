#!/usr/bin/python
# SPDX-License-Identifier: LGPL-2.1-only

import multiprocessing
import grp
import json
import os
import platform
import re
import signal
import singleton
import subprocess
import time

import numpy

from util import (
    log_info,
    monotonic_ms,
    start_process,
    wait_line,
    wait_process,
    system,
    upper_pow2_32,
)
from common import (Transport, Mode, LISTEN_BACKLOG)
from framework import Framework
import netstat
import ifstat

from network import LinuxNetwork, GbtcpNetwork, NoNetwork

class Application:
    class Registered:
        pass

    @staticmethod
    def create(name, network, transport):
        for cls in Application.registered():
            if name == cls.get_name():
                return cls(network, transport)
        return None

    @property
    def pid(self):
        return self.proc.pid

    def set_impl(self, impl):
        if self.transport != Transport.HOST_STACK:
            self.impl = impl

    def __init__(self, network, transport):
        self.transport = transport
        self.network = network
        self.version = None
        self.mode = None
        self.impl = None
        self.proc = None
        self.gbtcpd = None

    def is_running(self):
        return self.proc.poll() == None

    def is_gbtcp(self):
        return self.transport != Transport.HOST_STACK

    def __del__(self):
        if self.proc != None:
            self.stop()

    def get_version(self):
        return self.version

    def create_netstat(self):
        if self.transport == Transport.HOST_STACK:
            return netstat.LinuxNetstat()
        else:
            return netstat.GbtcpNetstat()

    def read_netstat(self):
        if not self.proc:
            return None

        netstat = self.create_netstat()
        netstat.read(self) 
        return netstat

    def create_ifstat(self):
        if self.transport == Transport.HOST_STACK:
            return ifstat.LinuxIfstat()
        else:
            return ifstat.GbtcpIfstat()

    def create_network(self):
        if self.transport == Transport.HOST_STACK:
            return LinuxNetwork(self.network)
        else:
            return GbtcpNetwork(self.network)

    def read_ifstat(self):
        if not self.proc:
            return None

        ifstat = self.create_ifstat()
        ifstat.read(self)
        return ifstat

    def configure_network(self, net, mode, concurrency, cpus):
        net.configure(mode, concurrency, len(cpus))

    def _start(self, cmd, framework=None, net=None, mode=None, impl=None):
        if framework == None:
            self.gbtcpd = None
            self.proc = start_process(cmd)
        else:
            preload = self.transport != Transport.HOST_STACK
            if preload:
                self.gbtcpd = framework.start_gbtcpd(net, mode, self.transport)
                framework.api.ModuleLoad(name="socket")
                # Registered by the socket module
                if impl != None:
                    command = f"socket set impl {impl.value}"
                    framework.assertEqual(framework.cli(command), [], command)
                # FIXME:
                #time.sleep(1)
            self.proc = framework.start_application(cmd, preload)

        self.initial_netstat = self.create_netstat()
        if type(self.initial_netstat) == netstat.LinuxNetstat:
            self.initial_netstat = self.read_netstat()

    # Stops the application whether or not its netstat can be read: a process
    # left behind keeps the port, and the next tests fail
    def stop(self):
        try:
            netstat = self.read_netstat()
            if netstat:
                self.netstat = netstat - self.initial_netstat
        finally:
            if self.proc:
                self._stop()
                wait_process(self.proc)
                self.proc = None
            if self.gbtcpd:
                Framework.stop_gbtcpd(self.gbtcpd)
                self.gbtcpd = None

    def _stop(self):
        self.send_signal(signal.SIGTERM)

    def send_signal(self, signum):
        if self.proc:
            self.proc.send_signal(signum)

    # Read the cumulative TCP `connects` counter (established, including
    # accepts) from the tester. Symmetric across client/server roles.
    # Returns None if the counter can't be read (e.g. the con-gen control
    # socket isn't up yet) so cps degrades to 0 rather than failing the run.
    def read_connects(self):
        try:
            netstat = self.read_netstat()
        except OSError:
            return None
        if netstat is None:
            return None
        tcp = netstat.get_table("tcp")
        if tcp is None:
            return None
        entry = tcp.get_entry("connects")
        if entry is None:
            return None
        return entry.value

    # The tester measures, every second for `seconds`: see results()
    def process(self, seconds):
        ifstat_old = None
        self.ipps = []
        self.opps = []
        self.ibps = []
        self.obps = []

        connects_old = None
        cps_ms_old = None
        for _ in range(0, seconds):
            time.sleep(1)
            ms_new = monotonic_ms()
            ifstat_new = self.read_ifstat()
            assert(ifstat_new)
            if ifstat_old:
                ifstat_rate = (ifstat_new - ifstat_old) / ((ms_new - ms_old) / 1000)
                self.ipps.append(ifstat_rate.ipackets)
                self.ibps.append(ifstat_rate.ibytes)
                self.opps.append(ifstat_rate.opackets)
                self.obps.append(ifstat_rate.obytes)
            else:
                # First successful ifstat read: the tester is up, so its
                # control socket exists. Snapshot the cps baseline here,
                # aligned with the same window pps is measured over.
                connects_old = self.read_connects()
                cps_ms_old = ms_new
            ms_old = ms_new
            ifstat_old = ifstat_new
        connects_new = self.read_connects()
        cps_ms_new = monotonic_ms()
        if (connects_old is None or connects_new is None or
                cps_ms_old is None or cps_ms_new <= cps_ms_old):
            self.cps = 0
        else:
            self.cps = int((connects_new - connects_old) /
                ((cps_ms_new - cps_ms_old) / 1000))

    # Once stopped: pps, bps (in and out), cps and the netstat of the run
    def results(self):
        pps = int(numpy.mean(self.ipps)) + int(numpy.mean(self.opps))
        bps = int(numpy.mean(self.ibps)) + int(numpy.mean(self.obps))
        return pps, bps, self.cps, self.netstat

    @staticmethod
    def registered():
        return Application.Registered.__subclasses__()

class nginx(Application, Application.Registered):
    @staticmethod
    def get_name():
        return "nginx"

    def _stop(self):
        # Gracefully, nginx would wait for its connections: the host's stack
        # can hold an accept queue of them
        if self.transport == Transport.HOST_STACK:
            system("nginx -s stop", True)
        else:
            system("nginx -s quit", True)

    def start(self, framework, mode, impl, concurrency, cpus):
        self.mode = mode
        self.set_impl(impl)

        if mode != Mode.SERVER:
            return False

        worker_cpu_affinity = ""

        n = len(cpus)
        assert(n > 0)

        net = self.create_network()
        self.configure_network(net, mode, concurrency, cpus)

        cpu_count = multiprocessing.cpu_count()
        templ = [ '0' for i in range(0, cpu_count) ]
        for i in cpus:
            templ[cpu_count - 1 - i] = '1'
            worker_cpu_affinity += " " + "".join(templ)
            templ[cpu_count - 1 - i] = '0'

        worker_connections = upper_pow2_32(concurrency)
        if worker_connections < 1024:
            worker_connections = 1024

        # nginx's backlog is 511 by default: the tester's connections at a
        # time overflow it, see LISTEN_BACKLOG. A worker holds its accept
        # queue: with multi_accept it takes the whole queue at once and, out
        # of worker_connections, closes the connections still waiting for
        # their request (a RST for each) to take the new ones
        listen = f"80 reuseport backlog={LISTEN_BACKLOG}"
        worker_connections = max(worker_connections,
            upper_pow2_32(2 * LISTEN_BACKLOG))

        # `user root;` takes group `root`, FreeBSD has `wheel`
        group = grp.getgrgid(0).gr_name
        nginx_conf = "" \
            f"user root {group};\n" \
            "daemon off;\n" \
            "master_process on;\n" \
            "\n" \
            f"worker_processes {n};\n" \
            f"worker_cpu_affinity {worker_cpu_affinity};\n" \
            f"worker_rlimit_nofile {worker_connections};\n" \
            "events {\n"

        if platform.system() == 'Linux':
            nginx_conf += "    use epoll;\n"
        else:
            nginx_conf += "    use kqueue;\n"

        nginx_conf += f"" \
            "    multi_accept on;\n" \
            f"    worker_connections {worker_connections};\n" \
            "}\n" \
            "\n" \
            "http {\n" \
            "    access_log off;\n" \
            "    tcp_nopush on;\n" \
            "    tcp_nodelay on;\n" \
            "    keepalive_timeout 65;\n" \
            "    types_hash_max_size 2048;\n" \
            "    reset_timedout_connection on;\n" \
            "    send_timeout 2;\n" \
            "    client_body_timeout 10;\n" \
            "    include /etc/nginx/conf.d/*.conf;\n" \
            "    server {\n" + \
            f"        listen {listen};\n" + \
            "        server_name  _;\n" \
            "        location / {\n" \
            "            return 200 'Hello world!!!';\n" \
            "        }\n" \
            "    }\n" \
            "}\n"

        nginx_conf_path = singleton.rootdir + "/test/nginx.conf"

        with open(nginx_conf_path, 'w') as f:
            f.write(nginx_conf)

        cmd = "nginx -c %s" % nginx_conf_path
        self._start(cmd, framework, net, mode, impl)
        return True

class gbtcp_base_helloworld(Application):
    # Run workers as threads (-t) instead of processes.
    use_threads = False

    def get_bin_name(self):
        return self.get_name()

    def _stop(self):
        self.send_signal(signal.SIGUSR1)

    def start(self, framework, mode, impl, concurrency, cpus):
        self.mode = mode
        self.set_impl(impl)

        net = self.create_network()
        self.configure_network(net, mode, concurrency, cpus)

        cmd = singleton.builddir + self.get_bin_name()
        cmd += " -a "
        for i in range(len(cpus)):
            if i != 0:
                cmd += ","
            cmd += str(cpus[i])
        if mode == Mode.SERVER:
            cmd += " -l -C"
            # As nginx's: the tester overflows the default
            cmd += f" -b {LISTEN_BACKLOG}"
        else:
            cmd += " -c %d" % concurrency
            cmd += " " + str(net.server)
        if self.use_threads:
            cmd += " -t"

        self._start(cmd, framework, net, mode, impl)
        return True

class gbtcp_epoll_helloworld(gbtcp_base_helloworld, Application.Registered):
    @staticmethod
    def get_name():
        return "gbtcp-epoll-helloworld"

class gbtcp_epoll_helloworld_thread(gbtcp_epoll_helloworld, Application.Registered):
    use_threads = True

    @staticmethod
    def get_name():
        return "gbtcp-epoll-helloworld-thread"

    def get_bin_name(self):
        return gbtcp_epoll_helloworld.get_name()

class gbtcp_aio_helloworld(gbtcp_base_helloworld, Application.Registered):
    @staticmethod
    def get_name():
        return "gbtcp-aio-helloworld"

class con_gen(Application, Application.Registered):
    @staticmethod
    def get_name():
        return "con-gen"

    def is_gbtcp(self):
        return False;

    def create_netstat(self):
        return netstat.CongenNetstat()

    def create_ifstat(self):
        return ifstat.CongenIfstat()

    def start(self, framework, mode, impl, concurrency, cpus):
        self.mode = mode
        net = NoNetwork(self.network)
        # A queue for each cpu: see `-q` below
        net.interface.set_channels(cpus)
        self.configure_network(net, mode, concurrency, cpus)

        cmd = self.get_name()
        cmd += (" --print-report 0 -v -S %s -D %s -N -p 80" %
                (net.interface.mac, str(net.gw_mac)))

        if self.transport == Transport.NETMAP:
            cmd += " --netmap"
        elif self.transport == Transport.XDP:
            cmd += " --xdp"
        elif self.transport == Transport.HOST_STACK:
            cmd += " --pcap"
        else:
            assert(0)

        if mode == Mode.CLIENT:
            cmd += " -d %s" % net.server

            n_cpus = len(cpus)
            for i in range(n_cpus):
                concurrency_per_cpu = concurrency / n_cpus
                if i == 0:
                    concurrency_per_cpu += concurrency % n_cpus
                else:
                    cmd += " --"
                cmd += f" -i {net.interface.name}"
                cmd += f" -q {i}"
                cmd += " -c %d" % concurrency_per_cpu
                cmd += " -a %d" % cpus[i]
                cmd += " -s %s-%s" % (net.clients[i][0], net.clients[i][1])
        else:
            cmd += (" -L -s %s -d %s-%s -c %d" % (
                    net.server,
                    net.first_client, net.last_client,
                    concurrency * 2,
                ))

            n_cpus = len(cpus)
            for i in range(n_cpus):
                if i != 0:
                    cmd += " --"
                cmd += f" -i {net.interface.name}"
                cmd += f" -q {i}"
                cmd += f" -a {cpus[i]}"

        self._start(cmd)
        return True

# The TRex server (t-rex-64 -i --astf) on the tester's interface, the second
# port a dummy. DPDK takes the NIC from the kernel while it runs: nothing else
# can use the interface until shutdown() gives it back. It keeps running from
# test to test: binding the NIC and starting take a while
class TrexServer:
    proc = None
    key = None
    interface = None
    pci = None
    driver = None
    cfg_path = "/tmp/gbtcp-trex.yaml"
    log_path = "/tmp/gbtcp-trex-log.txt"

    # The first two cpus are TRex's master and latency threads, the rest send
    # and receive
    @classmethod
    def start(cls, interface, cpus, dest_mac):
        trex_dir = getattr(singleton, "trex_dir", None)
        if not trex_dir:
            raise RuntimeError("trex: no TRex, run scripts/trex_build.py")
        if interface.is_paired:
            raise RuntimeError("trex: needs a NIC of its own")
        if len(cpus) < 3:
            raise RuntimeError("trex: needs 3 cpus at least")

        key = (interface.name, tuple(cpus), str(dest_mac))
        if cls.proc != None and cls.proc.poll() == None and cls.key == key:
            return
        cls.shutdown()

        device = f"/sys/class/net/{interface.name}/device"
        cls.pci = os.path.basename(os.readlink(device))
        cls.driver = os.path.basename(os.readlink(device + "/driver"))
        cls.interface = interface
        threads = cpus[2:]
        with open(cls.cfg_path, "w") as f:
            f.write("- version: 2\n"
                f"  interfaces: [\"{cls.pci}\", \"dummy\"]\n"
                "  port_info:\n"
                f"    - dest_mac: {dest_mac}\n"
                f"      src_mac: {interface.mac}\n"
                "    - dest_mac: 00:00:00:00:00:00\n"
                "      src_mac: 00:00:00:00:00:00\n"
                "  platform:\n"
                f"    master_thread_id: {cpus[0]}\n"
                f"    latency_thread_id: {cpus[1]}\n"
                "    dual_if:\n"
                "      - socket: 0\n"
                f"        threads: {threads}\n")

        # t-rex-64 is a script that runs from its directory: its own session,
        # shutdown() signals the whole group
        cmd = ["./t-rex-64", "-i", "--astf", "--iom", "0", "--cfg",
            cls.cfg_path, "-c", str(len(threads))]
        log = open(cls.log_path, "w")
        cls.proc = subprocess.Popen(cmd, cwd=trex_dir, stdout=log,
            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            start_new_session=True)
        log.close()
        cls.key = key
        log_info(f"$ cd {trex_dir}; {' '.join(cmd)} & [pid={cls.proc.pid}]")

    # Stops the server and gives the NIC back to its kernel driver, set up
    # again as the tests want it
    @classmethod
    def shutdown(cls):
        if cls.pci == None:
            return
        try:
            if cls.proc != None and cls.proc.poll() == None:
                try:
                    os.killpg(cls.proc.pid, signal.SIGTERM)
                    cls.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(cls.proc.pid, signal.SIGKILL)
                    cls.proc.wait()
                except ProcessLookupError:
                    pass
            if cls.proc != None:
                log_info("$ [pid=%d] Done + %d" % (cls.proc.pid,
                    cls.proc.returncode))
        finally:
            interface, pci, driver = cls.interface, cls.pci, cls.driver
            cls.proc = None
            cls.key = None
            cls.pci = None
            cls.interface = None
            # A script that runs from its directory too
            cmd = ["./dpdk_nic_bind.py", "-b", driver, pci]
            res = subprocess.run(cmd, cwd=singleton.trex_dir,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            log_info(f"$ {' '.join(cmd)} $? = {res.returncode}\n"
                f"{res.stdout}")
            path = f"/sys/class/net/{interface.name}"
            for _ in range(200):
                if os.path.exists(path):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError(f"trex: {interface.name} didn't come back "
                    f"to `{driver}`")
            type(interface).__init__(interface, interface.name,
                interface.driver)

# The HTTP tester with a TCP stack of its own on DPDK: TRex's clients, from
# many addresses, a connection for each request, in a closed loop as con-gen:
# `concurrency` connections at a time, see trex_driver.py. Clients only.
#
# Measures from TRex's counters: the kernel doesn't see the NIC. The client
# counters of the window go to the `trex` table of the netstat
class trex(Application, Application.Registered):
    @staticmethod
    def get_name():
        return "trex"

    def is_gbtcp(self):
        return False

    def create_netstat(self):
        return netstat.TrexNetstat()

    def start(self, framework, mode, impl, concurrency, cpus):
        if mode != Mode.CLIENT:
            raise RuntimeError("trex: clients only")
        self.mode = mode
        net = self.network
        TrexServer.start(net.interface, cpus, net.gw_mac)

        # The system's python: TRex's client brings its own libraries
        cmd = (f"python3 {singleton.rootdir}/test/trex_driver.py"
            f" --trex {singleton.trex_dir} --concurrency {concurrency}"
            f" --clients {net.first_client}-{net.last_client}"
            f" --servers {net.servers[0]}-{net.servers[-1]}")
        self.proc = start_process(cmd)
        if not wait_line(self.proc, "READY", 120):
            self.stop()
            raise RuntimeError("trex: no traffic, see "
                f"{TrexServer.log_path} and {singleton.log_file.name}")
        # The connections ramp up
        time.sleep(1)
        return True

    def _stats(self):
        def stats_lines():
            return [line for line in self.proc.lines
                if line.startswith("STATS ")]

        n = len(stats_lines())
        self.proc.stdin.write("stats\n")
        self.proc.stdin.flush()
        deadline = monotonic_ms() + 10000
        while len(stats_lines()) == n:
            if self.proc.poll() != None or monotonic_ms() > deadline:
                raise RuntimeError("trex: no stats")
            time.sleep(0.05)
        return json.loads(stats_lines()[-1][len("STATS "):])

    def process(self, seconds):
        first = self._stats()
        time.sleep(seconds)
        last = self._stats()

        dt = last["time"] - first["time"]
        packets = (last["opackets"] - first["opackets"] +
            last["ipackets"] - first["ipackets"])
        octets = (last["obytes"] - first["obytes"] +
            last["ibytes"] - first["ibytes"])
        self.pps = int(packets / dt)
        self.bps = int(octets / dt)

        table = netstat.Netstat.Table("trex")
        for name, value in last["client"].items():
            value -= first["client"].get(name, 0)
            table.entries.append(netstat.Netstat.Table.Entry(name, value))
        connects = table.get_entry("tcps_connects")
        self.cps = 0 if connects == None else int(connects.value / dt)
        self.netstat = netstat.TrexNetstat()
        self.netstat.tables.append(table)

    def results(self):
        return self.pps, self.bps, self.cps, self.netstat

    # The server keeps running for the next test
    def stop(self):
        if self.proc == None:
            return
        try:
            if self.proc.poll() == None:
                self.proc.stdin.write("stop\n")
                self.proc.stdin.flush()
        except OSError:
            pass
        wait_process(self.proc)
        self.proc = None

# netmap's tools: no gbtcp and no netstat. They print their totals on SIGINT
class netmap_application(Application):
    def is_gbtcp(self):
        return False

    def create_netstat(self):
        return netstat.Netstat()

    def read_netstat(self):
        return netstat.Netstat()

    def _stop(self):
        self.send_signal(signal.SIGINT)

# The l2fwd tester: sends on the first interface, to the second, and receives
# on the second; the rx side measures
class pkt_gen(netmap_application, Application.Registered):
    # Excludes the CRC: 64 byte frames
    pkt_size = 60
    # Flows for the receiver's RSS: one flow hashes to a single rx ring, and
    # one rx core is the limit (~27 Mpps on mlx5)
    src = "-s 10.0.0.1:1000-10.0.0.1:1999"

    # The rx side prints a report every second, e.g.
    # main_thread [2781] 37.064 Mpps (37.102 Mpkts 17.791 Gbps in 1001029 usec) ...
    report = re.compile(r"main_thread \[\d+\] ([\d.]+) ([KMGT]?)pps "
        r"\([\d.]+ [KMGT]?pkts ([\d.]+) ([KMGT]?)bps")

    units = {"": 1, "K": 10**3, "M": 10**6, "G": 10**9, "T": 10**12}

    @staticmethod
    def get_name():
        return "pkt-gen"

    # On a veth the forwarder gives each tx slot back with another buffer, so
    # pkt-gen writes every packet again, and is slower than the forwarders. -r
    # sends the buffers as they come, with the packets they had before. A NIC
    # keeps the buffers, which pkt-gen writes once: -r would never write them
    @staticmethod
    def is_rubbish(iface):
        return iface.is_paired

    def __init__(self, network, transport):
        super().__init__(network, transport)
        self.tx = []
        self.rx = []

    # `concurrency` rings: tx runs on the first cpus and rx on the last ones. A
    # process for each ring: the threads of `-p` take consecutive cpus, and the
    # next cpu may be a hyperthread of this one
    def start(self, framework, mode, impl, concurrency, cpus):
        assert(self.transport == Transport.NETMAP)
        self.mode = mode
        tx, rx = self.network.interfaces[:2]
        tx_cpus = cpus[:concurrency]
        rx_cpus = cpus[-concurrency:]
        tx.set_channels(tx_cpus)
        rx.set_channels(rx_cpus)
        # pkt-gen pins its thread to (-a) % (-c), and -c is 1 by default:
        # -c 0 (all cpus) or -a always gives cpu 0
        self.rx = [start_process(f"pkt-gen -i netmap:{rx.name}-{ring} -f rx "
            f"-c 0 -a {cpu}") for ring, cpu in enumerate(rx_cpus)]
        rubbish = " -r" if self.is_rubbish(tx) else ""
        self.tx = [start_process(f"pkt-gen -i netmap:{tx.name}-{ring} -f tx "
            f"-c 0 -l {self.pkt_size} {self.src} -S {tx.mac} -D {rx.mac} "
            f"-a {cpu}{rubbish}") for ring, cpu in enumerate(tx_cpus)]
        self.initial_netstat = self.create_netstat()
        return True

    def process(self, seconds):
        time.sleep(seconds)

    def stop(self):
        self.netstat = self.read_netstat()
        for proc in self.tx + self.rx:
            proc.send_signal(signal.SIGINT)
        for proc in self.tx + self.rx:
            wait_process(proc)
        rings = [self.parse_rx(proc.lines) for proc in self.rx]
        log_info(f"pkt-gen: rx rings (pps, bps): {rings}")
        self.pps = sum(ring[0] for ring in rings)
        self.bps = sum(ring[1] for ring in rings)
        self.tx = []
        self.rx = []

    def results(self):
        return self.pps, self.bps, 0, self.netstat

    # The mean pps and bps of a ring over the full seconds of the run
    @classmethod
    def parse_rx(cls, lines):
        pps = []
        bps = []
        for line in lines:
            m = cls.report.search(line)
            if m == None or float(m[1]) == 0:
                continue
            pps.append(float(m[1]) * cls.units[m[2]])
            bps.append(float(m[3]) * cls.units[m[4]])

        # The first and the last seconds caught tx starting and stopping
        pps = pps[1:-1]
        bps = bps[1:-1]
        if not pps:
            return 0, 0
        return int(numpy.mean(pps)), int(numpy.mean(bps))

# The link tester: the sender of pkt-gen <--> pkt-gen. pkt-gen -f tx on the
# first interface's rings, to the peer's MAC (the network's gw_mac); the peer
# receives with pkt_gen_rx and measures
class pkt_gen_tx(netmap_application, Application.Registered):
    @staticmethod
    def get_name():
        return "pkt-gen-tx"

    def __init__(self, network, transport):
        super().__init__(network, transport)
        self.tx = []

    # A ring on each of the first `concurrency` cpus
    def start(self, framework, mode, impl, concurrency, cpus):
        assert(self.transport == Transport.NETMAP)
        self.mode = mode
        tx = self.network.interface
        tx_cpus = cpus[:concurrency]
        tx.set_channels(tx_cpus)
        rubbish = " -r" if pkt_gen.is_rubbish(tx) else ""
        self.tx = [start_process(f"pkt-gen -i netmap:{tx.name}-{ring} -f tx "
            f"-c 0 -l {pkt_gen.pkt_size} {pkt_gen.src} -S {tx.mac} "
            f"-D {self.network.gw_mac} "
            f"-a {cpu}{rubbish}") for ring, cpu in enumerate(tx_cpus)]
        self.initial_netstat = self.create_netstat()
        return True

    def process(self, seconds):
        time.sleep(seconds)

    def stop(self):
        self.netstat = self.read_netstat()
        for proc in self.tx:
            proc.send_signal(signal.SIGINT)
        for proc in self.tx:
            wait_process(proc)
        self.tx = []

    # The receiver measures
    def results(self):
        return 0, 0, 0, self.netstat

# The receiver of pkt-gen <--> pkt-gen: pkt-gen -f rx on the rings of the first
# interface, a ring on each cpu. Not registered: it runs on the tested side
class pkt_gen_rx(netmap_application):
    @staticmethod
    def get_name():
        return "pkt-gen-rx"

    def __init__(self, network, transport):
        super().__init__(network, transport)
        self.rx = []

    def start(self, framework, mode, impl, concurrency, cpus):
        assert(self.transport == Transport.NETMAP)
        self.mode = mode
        rx = self.network.interface
        self.rx = [start_process(f"pkt-gen -i netmap:{rx.name}-{ring} -f rx "
            f"-c 0 -a {cpu}") for ring, cpu in enumerate(cpus)]
        self.initial_netstat = self.create_netstat()
        return True

    def stop(self):
        if not self.rx:
            return
        self.netstat = self.read_netstat()
        for proc in self.rx:
            proc.send_signal(signal.SIGINT)
        for proc in self.rx:
            wait_process(proc)
        rings = [pkt_gen.parse_rx(proc.lines) for proc in self.rx]
        log_info(f"pkt-gen-rx: rings (pps, bps): {rings}")
        self.pps = sum(ring[0] for ring in rings)
        self.bps = sum(ring[1] for ring in rings)
        self.rx = []

    def results(self):
        return self.pps, self.bps, 0, self.netstat

# The reference for l2fwd: it swaps the buffers of the rx and the tx slots, it
# doesn't copy the packets. Forwards between the first two interfaces: a thread
# on each cpu, on the rings of its index
class netmap_bridge(netmap_application, Application.Registered):
    @staticmethod
    def get_name():
        return "netmap-bridge"

    def start(self, framework, mode, impl, concurrency, cpus):
        assert(self.transport == Transport.NETMAP)
        self.mode = mode
        if0, if1 = self.network.interfaces[:2]
        pairs = []
        for ring, cpu in enumerate(cpus):
            pairs.append(f"-i netmap:{if0.name}-{ring} "
                f"-i netmap:{if1.name}-{ring} -a {cpu}")
        self._start(f"{singleton.builddir}netmap-bridge " + " -- ".join(pairs))
        # It tells if it can swap the buffers before it starts to forward
        if not wait_line(self.proc, "Ready"):
            return False
        self.zerocopy = True
        for line in self.proc.lines:
            if line.endswith(", copy"):
                self.zerocopy = False
                break
        return True

# gbtcpd's l2fwd: forwards what the first interface receives out the second: a
# worker on each cpu, on the queues of its index
class gbtcp_l2fwd(Application, Application.Registered):
    @staticmethod
    def get_name():
        return "gbtcp-l2fwd"

    def start(self, framework, mode, impl, concurrency, cpus):
        self.mode = mode
        if0, if1 = self.network.interfaces[:2]
        self.gbtcpd = framework.start_gbtcpd()
        for iface in [if0, if1]:
            framework.ip_link_add(iface)

        framework.api.ModuleLoad(name="l2fwd")
        # A command that succeeds says nothing
        command = f"l2fwd add in {if0.name} out {if1.name}"
        framework.assertEqual(framework.cli(command), [], command)

        for queue, cpu in enumerate(cpus):
            worker = framework.add_worker(cpu)
            for iface in [if0, if1]:
                framework.pin_queue(worker, iface, queue)
        return True
