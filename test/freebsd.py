# SPDX-License-Identifier: LGPL-2.1-only

import sys
import xml.etree.ElementTree as ET

from getmac import get_mac_address

from util import (system,
    Enum
)

class _Driver(Enum):
    EPAIR = "epair"

def _is_thread_group(node):
    if node.tag != 'group':
        return False
    for c in node:
        if c.tag == 'flags':
            for flag in c:
                if flag.attrib['name'] == 'THREAD':
                    return True
    return False

def _group_cpus(node):
    for c in node:
        if c.tag == 'cpu' and c.text:
            return [int(part.strip()) for part in c.text.split(',')]
    return []

# One cpu per core, like linux.get_cpus(): the first cpu of an SMT (THREAD)
# group, all cpus of a leaf group without SMT (a VM has only the top group)
def _collect_cpus(node, cpus):
    groups = [c for c in node.iter('group') if c is not node]
    if _is_thread_group(node):
        tmp = _group_cpus(node)
        if tmp:
            cpus.append(tmp[0])
    elif node.tag == 'group' and not groups:
        cpus.extend(_group_cpus(node))
    else:
        for c in node:
            if c.tag in ('group', 'children', 'groups'):
                _collect_cpus(c, cpus)

def get_cpus():
    xml = system("sysctl -n kern.sched.topology_spec")[1]
    root = ET.fromstring(xml)
    cpus = []
    _collect_cpus(root, cpus)
    return sorted(set(cpus))

def set_arp(ifname, on):
    system(f"ifconfig {ifname} {'arp' if on else '-arp'}")

def route_add(prefix, ifname):
    system(f"route -q add -net {prefix} -interface {ifname}")

def route_del(prefix, ifname, fault_tollerance=False):
    system(f"route -q delete -net {prefix} -interface {ifname}",
        fault_tollerance=fault_tollerance)

# Returns False if it can't be loaded. Not an error if the kernel has it
# built in
def load_netmap():
    rc, _, _ = system("kldload -n netmap", fault_tollerance=True)
    return rc == 0

def _set_netmap_sysctl(name, value):
    saved = system(f"sysctl -n dev.netmap.{name}")[1].strip()
    system(f"sysctl dev.netmap.{name}={value}")
    return saved

def set_netmap_admode(admode):
    return _set_netmap_sysctl("admode", admode)

def set_netmap_no_timestamp(no_timestamp):
    return _set_netmap_sysctl("no_timestamp", no_timestamp)

class EpairInterface:
    # The kernel takes a free unit: `epair<n>a`, `epair<n>b`
    @staticmethod
    def add_pair():
        tested = system("ifconfig epair create")[1].strip()
        pair = (tested, tested[:-1] + "b")
        for name in pair:
            system(f"ifconfig {name} up")
        return pair

    # Destroying one end destroys the other
    @staticmethod
    def del_pair(pair):
        system(f"ifconfig {pair[0]} destroy")

    def __init__(self):
        self.is_paired = True
        self.driver = _Driver.EPAIR

    def set_channels(self, cpus):
        if len(cpus) != 1:
            raise RuntimeError("Epair interface do not support RSS")

    def set_promisc(self, on):
        system(f"ifconfig {self.name} {'promisc' if on else '-promisc'}")

class Interface:
    is_paired = False

    @staticmethod
    def create(name):
        if name.startswith('epair'):
            interface = EpairInterface()
        else:
            raise RuntimeError(f"The '{name}' interface is not supported")

        interface.name = name
        interface.mac = get_mac_address(interface=name)
        return interface
