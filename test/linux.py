# SPDX-License-Identifier: LGPL-2.1-only

import os
import re
import itertools
import multiprocessing

import gbtcp.netmap

from util import (
    Enum,
    system
)

class _Driver(Enum):
    VETH = "veth"
    IXGBE = "ixgbe"
    ICE = "ice"
    MLX5 = "mlx5"

def _get_interface_driver(name):
    cmd = f"ethtool -i {name}"
    rc, out, _ = system(cmd)
    for line in out.splitlines():
        if line.startswith("driver: "):
            return line[8:].strip()
    raise RuntimeError(f"Invalid ethtool driver: '{name}'")

# Locally administered unicast
def _random_mac():
    return "02:" + os.urandom(5).hex(":")

def set_arp(ifname, on):
    system(f"ip link set dev {ifname} arp {'on' if on else 'off'}")

def route_add(prefix, ifname):
    system(f"ip route add {prefix} dev {ifname}")

def route_del(prefix, ifname, fault_tollerance=False):
    system(f"ip route del {prefix} dev {ifname}",
        fault_tollerance=fault_tollerance)

# Returns False if it can't be loaded
# Netfilter's connection tracking off for an interface, while the host's stack is
# under test: with conntrack loaded (libvirt's NAT does it) every connection
# takes an entry for minutes, and the table, full in a second at a benchmark's
# rate, drops the packets ("nf_conntrack: table full")
_NOTRACK_TABLE = "gbtcp_test_notrack"

def set_notrack(ifname):
    clear_notrack()
    t = _NOTRACK_TABLE
    # -300: the raw priority, before conntrack (-200)
    system(f"nft add table ip {t}")
    system(f"nft add chain ip {t} pre {{ type filter hook prerouting "
        "priority -300 ; }")
    system(f"nft add rule ip {t} pre iifname {ifname} notrack")
    system(f"nft add chain ip {t} out {{ type filter hook output "
        "priority -300 ; }")
    system(f"nft add rule ip {t} out oifname {ifname} notrack")

def clear_notrack():
    system(f"nft delete table ip {_NOTRACK_TABLE}", fault_tollerance=True)

# listen() caps the backlog to somaxconn, the SYN_RECV queue is capped by
# tcp_max_syn_backlog too: past them the stack sends SYN cookies or drops the
# SYNs (ListenOverflows). Returns a function restoring the previous values
def set_listen_backlog(backlog):
    names = ["net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog"]
    saved = {}
    for name in names:
        saved[name] = system(f"sysctl -n {name}")[1].strip()
        system(f"sysctl -w {name}={backlog}")

    def restore():
        for name, value in saved.items():
            system(f"sysctl -w {name}={value}", fault_tollerance=True)

    return restore

def load_netmap():
    # The local build of scripts/netmap_build.py, if any, wins
    if gbtcp.netmap.is_built():
        log = []
        try:
            gbtcp.netmap.load(log=log.append)
        except gbtcp.netmap.Error as e:
            print("\n".join(log + [str(e)]))
            return False
        # The tests run pkt-gen from PATH
        os.environ["PATH"] = f"{gbtcp.netmap.BIN_DIR}:" + os.environ["PATH"]
        return True
    rc, _, _ = system("modprobe netmap", fault_tollerance=True)
    return rc == 0

def _set_netmap_parameter(name, value):
    path = f"/sys/module/netmap/parameters/{name}"
    with open(path) as f:
        saved = f.read().strip()
    with open(path, 'w') as f:
        f.write(value)
    return saved

def set_netmap_admode(admode):
    return _set_netmap_parameter("admode", admode)

def set_netmap_no_timestamp(no_timestamp):
    return _set_netmap_parameter("no_timestamp", no_timestamp)

# Pins queue i's irq to cpus[i]. Left alone, the driver spreads them from cpu 0:
# with the tested cpus taken from the last ones, the stack ran on other cores
# than the application, so 8 cpus used 16 cores and 16 cpus did no better.
# Intel names the irqs `<interface>-TxRx-<queue>`, mlx5 `mlx5_comp<queue>@pci:
# <address>`; a driver allocates an irq for each possible queue, the first ones
# are used
def _set_irq_affinity(interface, cpus):
    try:
        pci = os.path.basename(os.readlink(f"/sys/class/net/{interface}/device"))
    except OSError:
        pci = None
    patterns = [re.compile(r".*%s-TxRx-(\d+)$" % re.escape(interface))]
    if pci != None:
        patterns.append(re.compile(r"mlx5_comp(\d+)@pci:%s$" % re.escape(pci)))

    irqs = {}
    with open("/proc/interrupts", 'r') as f:
        lines = f.readlines()
    for line in lines[1:]:
        columns = line.split()
        if not columns or not columns[0].strip(":").isdigit():
            continue
        for p in patterns:
            m = p.match(columns[-1])
            if m != None:
                irqs[int(m.group(1))] = int(columns[0].strip(":"))

    for queue, cpu in enumerate(cpus):
        if queue not in irqs:
            break
        with open("/proc/irq/%d/smp_affinity_list" % irqs[queue], 'w') as f:
            f.write("%d" % cpu)



# One cpu per core: the first hyperthread. A core is (physical id, core id):
# a VM has a socket per cpu, all with core id 0
def get_cpus():
    cpus = {}
    with open("/proc/cpuinfo") as f:
        for block in f.read().split("\n\n"):
            fields = {}
            for line in block.splitlines():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key.strip()] = value.strip()
            if "processor" not in fields:
                continue
            proc = int(fields["processor"])
            core = (fields.get("physical id"), fields.get("core id", proc))
            cpus.setdefault(core, proc)
    return sorted(cpus.values())

def set_cpu_scaling_governor(cpu):
    assert(cpu < multiprocessing.cpu_count())
    path = "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor" % cpu
    # No cpufreq in a VM: nothing to set
    if not os.path.exists(path):
        return
    with open(path, 'w') as f:
        f.write("performance")

class Interface:
    is_paired = False
    @staticmethod
    def create(name):
        driver_name = _get_interface_driver(name)
        driver = None
        for d in _Driver:
            if driver_name.startswith(d.value):
                driver = d
                break

        if driver == None:
            raise RuntimeError(f"Unknown driver: `{driver_name}`")

        for instance in Interface.__subclasses__():
            if driver in instance.supported_drivers:
                interface = instance(name, driver)
                return interface
        raise RuntimeError(f"Driver {driver} is not supported")

    def __init__(self, name, driver):
        self.driver = driver
        self.name = name
        with open("/sys/class/net/%s/address" % name) as f:
            self.mac = f.read().strip()
        self.up()

    def up(self):
        system("ip l s dev %s up" % self.name)

    def set_promisc(self, on):
        system(f"ip l s dev {self.name} promisc {'on' if on else 'off'}")

class ixgbe(Interface):
    supported_drivers = [ _Driver.IXGBE, _Driver.ICE, _Driver.MLX5 ]

    def __init__(self, name, driver):
        Interface.__init__(self, name, driver)
        system("ethtool -K %s rx off tx off" % name)
        system("ethtool -K %s gso off" % name)
        system("ethtool -K %s ntuple on" % name)
        system("ethtool -N %s rx-flow-hash tcp4 sdfn" % name)
        system("ethtool -N %s rx-flow-hash udp4 sdfn" % name)
        system("ethtool -G %s rx 2048 tx 2048" % name)

    def set_channels(self, cpus):
        system("ethtool -L %s combined %d" % (self.name, len(cpus)))
        _set_irq_affinity(self.name, cpus)

class veth(Interface):
    is_paired = True
    supported_drivers = [ _Driver.VETH ]

    # Not `-`: netmap reads it as the ring separator.
    @staticmethod
    def add_pair():
        for n in itertools.count():
            pair = (f"gtest{n}_tested", f"gtest{n}_tester")
            if not any(os.path.exists(f"/sys/class/net/{name}")
                       for name in pair):
                cmd = f"ip link add {pair[0]} address {_random_mac()}"
                cmd += f" type veth peer name {pair[1]} address {_random_mac()}"
                system(cmd)
                return pair

    @staticmethod
    def del_pair(pair):
        system(f"ip link del {pair[0]}")

    def __init__(self, name, driver):
        Interface.__init__(self, name, driver)
        # tx off also turns off TSO, otherwise veth hands what is sent from
        # here to the host stack of the peer and not to its XDP program
        system("ethtool -K %s rx off tx off" % name)
        system("ethtool -K %s gso off" % name)
#       system("ethtool -N %s rx-flow-hash tcp4 sdfn" % name)
#       system("ethtool -N %s rx-flow-hash udp4 sdfn" % name)

    def set_channels(self, cpus):
        n_cpus = len(cpus)
        system("ethtool -L %s rx %d tx %d" % (self.name, n_cpus, n_cpus))
