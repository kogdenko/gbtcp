# SPDX-License-Identifier: LGPL-2.1-only
"""The local netmap build of scripts/netmap_build.py.

load() loads netmap and the netmap-enabled drivers of the build, replacing
the stock drivers. modprobe can't find them, they aren't installed in
/lib/modules, and modules loaded with insmod don't survive a reboot.
Linux only, needs root.
"""

import fnmatch
import os
import subprocess

ROOTDIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
NETMAP_DIR = os.path.join(ROOTDIR, "netmap")
SRC_DIR = os.path.join(NETMAP_DIR, "src")
BUILD_DIR = os.path.join(NETMAP_DIR, "build")
INCLUDE_DIR = os.path.join(NETMAP_DIR, "include")
BIN_DIR = os.path.join(NETMAP_DIR, "bin")
# The netmap-enabled drivers are built with this --driver-suffix, so that
# they don't clash with the stock ones
DRIVER_SUFFIX = "_gbtcp"


class Error(Exception):
    pass


def is_built(build=BUILD_DIR):
    return os.path.isfile(os.path.join(build, "netmap.ko"))


# Returns the .ko files of the build tree whose module name matches pattern
def find_ko(build=BUILD_DIR, pattern="*"):
    found = []
    for root, dirs, files in os.walk(build, followlinks=True):
        # Not modules to load: configure's scratch dir and the
        # extracted MLNX_EN tarball
        dirs[:] = sorted(d for d in dirs
                if d != "netmap-tmpdir" and not d.startswith("mlnx-en-"))
        for f in sorted(files):
            if f.endswith(".ko") and fnmatch.fnmatch(f[:-3], pattern):
                found.append(os.path.join(root, f))
    return found


def _run(cmd, log):
    if log:
        log(" ".join(cmd))
    proc = subprocess.run(cmd, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        raise Error(f"'{' '.join(cmd)}' failed: {proc.stdout.strip()}")
    return proc.stdout


def _modinfo(ko, field):
    return _run(["modinfo", "-F", field, ko], None).strip()


# /sys/module names use '_' where module names may use '-'
def _sysfs_path(name):
    return "/sys/module/" + name.replace("-", "_")


def is_loaded(name):
    return os.path.isdir(_sysfs_path(name))


class _Loader:
    def __init__(self, build, log):
        self.build = build
        self.log = log

    # Unloading veth deletes every veth interface: refuse to
    def check_veth(self, name):
        if name.startswith("veth") and _run(["ip", "-o", "link", "show",
                "type", "veth"], None).strip():
            raise Error(f"Cannot unload {name}: veth interfaces exist")

    # Unloads the modules using module name
    def unload_holders(self, name):
        try:
            holders = os.listdir(os.path.join(_sysfs_path(name), "holders"))
        except FileNotFoundError:
            return
        for holder in sorted(holders):
            self.unload_tree(holder)

    # Unloads module name and, first, every module using it
    def unload_tree(self, name):
        if not is_loaded(name):
            return
        self.unload_holders(name)
        self.check_veth(name)
        _run(["rmmod", name], self.log)

    # Unloads the stock driver name. modprobe -r also unloads the
    # dependencies only it used, which may have the names of modules of the
    # build tree: MLNX_EN ships its own mlxfw, incompatible with the stock one
    def unload_stock(self, name):
        if not is_loaded(name):
            return
        self.unload_holders(name)
        self.check_veth(name)
        _run(["modprobe", "-r", name], self.log)

    # Loads ko with its dependencies, preferring modules from the build tree
    # to the system ones. A module already loaded is kept
    def load_ko(self, ko):
        if is_loaded(_modinfo(ko, "name")):
            return
        for dep in filter(None, _modinfo(ko, "depends").split(",")):
            dep_ko = find_ko(self.build, dep)
            if dep_ko:
                self.load_ko(dep_ko[0])
            elif not is_loaded(dep):
                _run(["modprobe", dep], self.log)
        _run(["insmod", ko], self.log)


def load(build=BUILD_DIR, force=False, log=None):
    """Loads netmap and the *_gbtcp drivers of the build.

    force: reload the modules that are already loaded, e.g. after a rebuild.
    log: called with each command run. Raises Error on failure.
    """
    netmap_ko = os.path.join(build, "netmap.ko")
    if not os.path.isfile(netmap_ko):
        raise Error(f"{netmap_ko} not found, run scripts/netmap_build.py")
    if os.geteuid() != 0:
        raise Error("Must be run as root")

    loader = _Loader(build, log)
    drivers = find_ko(build, "*" + DRIVER_SUFFIX)
    if force:
        for ko in find_ko(build):
            loader.unload_tree(_modinfo(ko, "name"))

    loader.load_ko(netmap_ko)
    for ko in drivers:
        name = os.path.basename(ko)[:-3]
        # The stock driver binds the same devices (or, for veth, owns the
        # same link type): it has to go first
        loader.unload_stock(name[:-len(DRIVER_SUFFIX)])
        loader.load_ko(ko)
    return [_modinfo(ko, "name") for ko in [netmap_ko] + drivers]
