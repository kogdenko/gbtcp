#!/usr/bin/env python3

import argparse
import atexit
import importlib
import os
import singleton
import sys
import unittest

path = os.path.dirname(os.path.abspath(__file__))

singleton.rootdir = os.path.abspath(f"{path}/..")
path_py = singleton.rootdir + "/py"
sys.path.insert(0, path_py)

path_py_gbtcp_proto = f"{path_py}/gbtcp/proto/"
sys.path.insert(0, path_py_gbtcp_proto)

import gbtcp.config
import gbtcp.trex

from common import (
    get_cpus,
    argparse_add_cpus,
    argparse_get_cpus,
    parse_sockaddr_in,
    Interface,
    Transport,
    load_netmap,
    set_netmap_admode,
    NETMAP_ADMODE_GENERIC
)
from database import Database

def print_suite(suite):
    if hasattr(suite, '__iter__'):
        for x in suite:
            print_suite(x)
    else:
        print(suite.id())

def test_filter(name, pattern):
    after = name
    for p in pattern:
        _, m, after = after.partition(p)
        if not m:
            return False
    return True

def collect_tests(res, loader, suite, pattern):
    if hasattr(suite, '__iter__'):
        for x in suite:
            collect_tests(res, loader, x, pattern)
    else:
        if test_filter(suite.id(), pattern):
            test = loader.loadTestsFromName(suite.id())
            res.addTests(test)

# Check for import errors before test execution
def import_tests(directory):
    for f in os.listdir(directory):
        path = f"{directory}/{f}"
        if not os.path.isfile(path):
            continue
        if not f.startswith("test_") or not f.endswith(".py"):
            continue
        module_name = f[:-3]
        importlib.import_module(module_name)

def parse_args(cpus):
    ap = argparse.ArgumentParser()
    ap.add_argument('-l', '--list', action='store_true', help="Display all tests")
    ap.add_argument("--builddir", type=str, default="./build-debug",
        help="Specify build directory")
    ap.add_argument("--tested-interface", type=str, metavar="ifname[,ifname]",
        help="Specify tested interfaces: l2fwd needs two")
    ap.add_argument("--tester-interface", type=str, metavar="ifname[,ifname]",
        help="Specify tester interfaces, peers of the tested ones")
    ap.add_argument('-f', "--failfast", type=int, default=0, help="Exit after first failure")
    ap.add_argument('--verbose', type=int, default=0, help="Be verbose")
    argparse_add_cpus(ap, cpus)
    ap.add_argument('-p', '--pattern', type=str, help="Filter tests by pattern")
    ap.add_argument("--tags", type=str, help="Filter tests by tags")
    ap.add_argument("--connect", type=parse_sockaddr_in, metavar="ip:port",
        help="Connect to e2e server")
    ap.add_argument("--main-cpu", type=int, metavar="cpu", default=0,
        help="Pin the gbtcpd main thread to this cpu")
    ap.add_argument("--trex", type=str, metavar="dir",
        default=gbtcp.trex.default_dir(),
        help="TRex directory: tag `trex` with a local tester "
        "(default: trex/ of scripts/trex_build.py)")
    return ap.parse_args()

def main():
    log_file_path = "/tmp/gbtcp-testlog.txt"
    if os.path.isfile(log_file_path):
        os.remove(log_file_path)
    singleton.log_file = open(log_file_path, "w", encoding="utf-8") 
    singleton.verbose = 0

    cpus = get_cpus()

    args = parse_args(cpus)

    import_tests(path)

    loader = unittest.defaultTestLoader

    cpus = argparse_get_cpus(args, cpus)

    if args.list:
        print_suite(loader.discover(path))
        return 0

    singleton.use_database = False
    if "release" in args.builddir:
        if Database.exists():
            singleton.use_database = True
        else:
            print("No database: results aren't stored")
    # The benchmarks compare to the baseline in the database: see
    # scripts/plot.py set-baseline
    singleton.baseline = None
    if singleton.use_database:
        singleton.baseline = Database().get_baseline()
        if singleton.baseline == None:
            print("No baseline in the database (scripts/plot.py "
                "set-baseline): no comparison", flush=True)
        else:
            print(f"Baseline: {singleton.baseline}", flush=True)

    if args.tags:
        singleton.tags = [tag.strip() for tag in args.tags.split(",") if tag]
    else:
        singleton.tags = []

    # Whatever the tested transport, gbtcpd opens netmap ports: netmap is the
    # default dev io, for the worker handoff too
    if gbtcp.config.GT_HAVE_NETMAP and not load_netmap():
        print("Can't load the netmap module")
        sys.exit(1)

    if "xdp" in singleton.tags:
        if gbtcp.config.GT_HAVE_XDP == 0:
            print("Compiled without `XDP`")
            sys.exit(1)
        singleton.tested_transport = Transport.XDP
    elif gbtcp.config.GT_HAVE_NETMAP == 0:
        singleton.tested_transport = Transport.XDP
    else:
        singleton.tested_transport = Transport.NETMAP
        saved = set_netmap_admode(NETMAP_ADMODE_GENERIC)
        atexit.register(set_netmap_admode, saved)

    # The tested application on the host's stack: no gbtcpd, no preload. A local
    # tester still runs on netmap
    if "host-stack" in singleton.tags:
        singleton.tested_transport = Transport.HOST_STACK

    # Two links: l2fwd forwards from one to the other
    if (args.tested_interface == None and args.tester_interface == None and
            args.connect == None):
        pairs = []
        for _ in range(2):
            pair = Interface.add_pair()
            atexit.register(Interface.del_pair, pair)
            for name in pair:
                Interface.create(name)
            pairs.append(pair)
        args.tested_interface = ','.join(pair[0] for pair in pairs)
        args.tester_interface = ','.join(pair[1] for pair in pairs)

    if args.tested_interface == None:
        print("Argument `TESTED_INTERFACE` are required")
        sys.exit(1)

    if args.connect:
        singleton.tester_address = args.connect
    else:
        if args.tester_interface == None:
            print("Argument `TESTER_INTERFACE` are required")
            sys.exit(1)

        singleton.tester_address = None

    singleton.cpus = cpus
    singleton.builddir = os.path.realpath(args.builddir) + "/"
    singleton.main_cpu = args.main_cpu
    singleton.trex_dir = args.trex
    singleton.verbose = args.verbose
    singleton.tested_interfaces = args.tested_interface.split(',')
    singleton.tested_interface = singleton.tested_interfaces[0]
    if args.tester_interface == None:
        singleton.tester_interfaces = []
    else:
        singleton.tester_interfaces = args.tester_interface.split(',')
    singleton.tester_interface = next(iter(singleton.tester_interfaces), None)

    runner = unittest.TextTestRunner(verbosity=2, failfast=args.failfast)

    pattern = []
    if args.pattern:
        pattern = [i.strip() for i in args.pattern.split("*") if i]

    if len(pattern) == 0:
        suite = loader.discover(path)
    else:
        suite = unittest.TestSuite()
        collect_tests(suite, loader, loader.discover(path), pattern)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    sys.exit(main())
