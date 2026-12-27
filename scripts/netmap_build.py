#!/usr/bin/env python3
"""Builds netmap with netmap-enabled drivers for the running kernel.

netmap isn't packaged. Everything is placed under netmap/ of the source tree:
  src/         netmap sources
  kernel-src/  kernel sources (in-tree drivers only)
  build/       netmap.ko, drivers (named *_gbtcp.ko)
  include/     netmap headers, used by meson.build
  bin/         pkt-gen, bridge

The build dependencies are installed by bootstrap.sh. The modules aren't
loaded: the tests do it, or run scripts/netmap_load.py (-f after a rebuild).
Ubuntu only.
"""

import argparse
import glob
import os
import shutil
import subprocess
import sys

TOPDIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(TOPDIR, "py"))

from gbtcp import netmap

NETMAP_DIR = netmap.NETMAP_DIR
NETMAP_SRC = netmap.SRC_DIR
NETMAP_BUILD = netmap.BUILD_DIR
# Fixes that are not upstream yet: a git format-patch series, applied in
# the order of the names
PATCHES_DIR = os.path.join(TOPDIR, "scripts", "netmap-patches")

DEFAULT_REPO = "https://github.com/luigirizzo/netmap"
DEFAULT_MLNX_EN_VERSION = "24.10-4.1.4.0"
DRIVER_SUFFIX = netmap.DRIVER_SUFFIX

# netmap names the drivers it patches as a single file with .c
SINGLE_FILE_DRIVERS = ("veth", "r8169", "forcedeth", "virtio_net")
# Fetched by netmap's configure. netmap supports mlx5 only through
# Mellanox's out-of-tree MLNX_EN driver
EXTERNAL_DRIVERS = ("mlx5", "e1000e", "igb", "ixgbe", "ixgbevf", "i40e",
        "ice", "virtio_net.c")


class Error(Exception):
    pass


def run(cmd, **kwargs):
    print("$ " + " ".join(cmd), flush=True)
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except subprocess.CalledProcessError as e:
        raise Error(f"'{cmd[0]}' failed with code {e.returncode}") from None


def git(*args, **kwargs):
    return run(["git", "-C", NETMAP_SRC, *args], **kwargs)


def driver_names(drivers):
    # veth is always built: the tests run on veth pairs
    names = []
    for d in ["veth"] + drivers:
        if d in SINGLE_FILE_DRIVERS:
            d += ".c"
        if d not in names:
            names.append(d)
    return names


# Returns the path to the full sources of the running kernel.
# A kernel built locally (not packaged) has them in its build tree. Linux
# headers packages lack the driver .c files netmap has to patch: those are
# downloaded with 'apt-get source'
def fetch_kernel_sources():
    release = os.uname().release
    for d in ("source", "build"):
        tree = os.path.realpath(os.path.join("/lib/modules", release, d))
        if os.path.isfile(os.path.join(tree, "drivers", "net", "veth.c")):
            return tree
    dest = os.path.join(NETMAP_DIR, "kernel-src", release)
    if not os.path.isdir(dest):
        tmp = dest + ".tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        try:
            # The binary package name pins the exact version of the
            # running kernel
            run(["apt-get", "source", f"linux-image-unsigned-{release}"],
                    cwd=tmp)
        except Error:
            shutil.rmtree(tmp, ignore_errors=True)
            raise Error(f"Cannot download the sources of kernel {release} "
                    "with 'apt-get source'.\nEnable the source repositories "
                    "(./bootstrap.sh does it) and retry.")
        os.rename(tmp, dest)
    for tree in sorted(glob.glob(os.path.join(dest, "*", ""))):
        if os.path.isdir(os.path.join(tree, "drivers", "net")):
            return tree.rstrip("/")
    raise Error(f"No kernel source tree in {dest}")


def fetch_netmap(repo):
    if not os.path.isdir(os.path.join(NETMAP_SRC, ".git")):
        run(["git", "clone", repo, NETMAP_SRC])

    patches = sorted(glob.glob(os.path.join(PATCHES_DIR, "*.patch")))
    # Restore the files the patches touch first, so that an updated version
    # of them applies too
    files = set()
    for patch in patches:
        numstat = git("apply", "--numstat", patch, stdout=subprocess.PIPE,
                text=True).stdout
        files.update(line.split("\t")[2] for line in numstat.splitlines())
    if files:
        git("checkout", "--", *sorted(files))
    # A patch may depend on the ones before it: stop at the first one that
    # doesn't apply
    for patch in patches:
        check = subprocess.run(["git", "-C", NETMAP_SRC, "apply", "--check",
                patch], stderr=subprocess.DEVNULL)
        if check.returncode != 0:
            print(f"warning: {patch} doesn't apply to {NETMAP_SRC}, "
                    "skipping it and the patches after it", file=sys.stderr)
            break
        git("apply", "--whitespace=nowarn", patch)


def build(drivers, mlnx_en_version, jobs):
    names = driver_names(drivers)
    # --prefix: the apps, headers and man pages are installed in NETMAP_DIR
    args = ["--apps=pkt-gen,bridge", "--drivers=" + ",".join(names),
            "--driver-suffix=" + DRIVER_SUFFIX, "--prefix=" + NETMAP_DIR,
            "--fail-on-driver-errors"]
    # The others are patched from the kernel tree
    if any(d not in EXTERNAL_DRIVERS for d in names):
        args.append("--kernel-sources=" + fetch_kernel_sources())
    if "mlx5" in names:
        args.append(f"--select-version=mlx5:{mlnx_en_version}")

    # Build out of tree, from scratch: a stale extracted MLNX_EN tree
    # would not be re-extracted and re-patched
    shutil.rmtree(NETMAP_BUILD, ignore_errors=True)
    os.makedirs(NETMAP_BUILD)
    run([os.path.join(NETMAP_SRC, "configure"), *args], cwd=NETMAP_BUILD)
    run(["make", f"-j{jobs}"], cwd=NETMAP_BUILD)

    # Headers go to NETMAP_DIR/include, where meson.build looks first,
    # the apps to NETMAP_DIR/bin
    for d in ("include", "bin", "share"):
        shutil.rmtree(os.path.join(NETMAP_DIR, d), ignore_errors=True)
    run(["make", "-C", NETMAP_BUILD, "install-headers", "install-apps",
            "DESTDIR="])


def main():
    parser = argparse.ArgumentParser(description=__doc__,
            formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("drivers", nargs="?", default="",
            help="netmap-enabled drivers to build besides veth, comma "
            "separated (e.g. mlx5)")
    parser.add_argument("--repo", default=DEFAULT_REPO,
            help=f"netmap git repository, cloned if {NETMAP_SRC} doesn't "
            "exist (default: %(default)s)")
    parser.add_argument("--mlnx-en-version", default=DEFAULT_MLNX_EN_VERSION,
            help="MLNX_EN version used for mlx5 (default: %(default)s)")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count(),
            help="make jobs (default: %(default)s)")
    args = parser.parse_args()

    drivers = [d for d in args.drivers.split(",") if d]
    try:
        fetch_netmap(args.repo)
        build(drivers, args.mlnx_en_version, args.jobs)
    except Error as e:
        print(e, file=sys.stderr)
        return 1

    print(f"netmap built in {NETMAP_BUILD}:")
    for ko in netmap.find_ko():
        print("  " + ko)
    print("To use it now, or after a rebuild: sudo scripts/netmap_load.py -f\n"
          "The tests load it automatically if it isn't loaded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
