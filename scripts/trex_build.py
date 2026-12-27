#!/usr/bin/env python3
"""Installs TRex, the `trex` tester of the tests, in trex/ of the source tree.

TRex isn't packaged, and building it from source (trex-core) needs its own
toolchain: this takes Cisco's release tarball, prebuilt binaries with the
Python client the tests use (automation/trex_control_plane). The tests and
test/e2e_server.py use trex/ by default, --trex names another directory.
Run it on the tester host (rru), as root or the owner of the source tree.
"""

import argparse
import os
import shutil
import subprocess
import sys
import urllib.request

TOPDIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(TOPDIR, "py"))

from gbtcp import trex

TREX_DIR = trex.TREX_DIR
DEFAULT_URL = "https://trex-tgn.cisco.com/trex/release/{version}.tar.gz"


class Error(Exception):
    pass


def run(cmd, **kwargs):
    print("$ " + " ".join(cmd), flush=True)
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except subprocess.CalledProcessError as e:
        raise Error(f"'{cmd[0]}' failed with code {e.returncode}") from None


def download(url, path):
    print(f"Downloading {url}", flush=True)
    tmp = path + ".part"
    try:
        with urllib.request.urlopen(url) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
    except OSError as e:
        os.unlink(tmp) if os.path.exists(tmp) else None
        raise Error(f"Cannot download {url}: {e}") from None
    os.rename(tmp, path)


def install(version, url, tarball, force):
    version_file = os.path.join(TREX_DIR, "VERSION.gbtcp")
    if trex.is_built() and not force:
        try:
            with open(version_file) as f:
                installed = f.read().strip()
        except OSError:
            installed = None
        if installed == version:
            print(f"TRex {version} is already in {TREX_DIR} (-f reinstalls)")
            return
    if tarball is None:
        tarball = os.path.join(TOPDIR, f"trex-{version}.tar.gz")
        if not os.path.isfile(tarball):
            download(url.format(version=version), tarball)
    # The tarball has a single top directory, `v3.08/`
    tmp = TREX_DIR + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    try:
        run(["tar", "-xzf", tarball, "-C", tmp, "--strip-components=1",
                "--no-same-owner"])
    except Error:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if not trex.is_built(tmp):
        shutil.rmtree(tmp, ignore_errors=True)
        raise Error(f"No t-rex-64 in {tarball}")
    with open(os.path.join(tmp, "VERSION.gbtcp"), "w") as f:
        f.write(version + "\n")
    shutil.rmtree(TREX_DIR, ignore_errors=True)
    os.rename(tmp, TREX_DIR)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
            formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", default=trex.DEFAULT_VERSION,
            help="TRex release (default: %(default)s)")
    parser.add_argument("--url", default=DEFAULT_URL,
            help="Release tarball URL, {version} is replaced "
            "(default: %(default)s)")
    parser.add_argument("--tarball", metavar="path",
            help="Use this tarball instead of downloading it")
    parser.add_argument("-f", "--force", action="store_true",
            help="Reinstall even if this version is installed")
    args = parser.parse_args()

    try:
        install(args.version, args.url, args.tarball, args.force)
    except Error as e:
        print(e, file=sys.stderr)
        return 1
    print(f"TRex {args.version} is in {TREX_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
