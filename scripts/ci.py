#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-only
"""Manage the FreeBSD and Ubuntu CI VMs on an Ubuntu host with libvirt/KVM.

  ci.py init                    install libvirt/QEMU and the tools
  ci.py list [--all[=OS,...]]   installed VMs and downloaded images;
                                --all: also the releases not installed
  ci.py install OS-VERSION [--password PW] [--cpus N] [--ram MB] [--disk GB]
  ci.py deinstall OS-VERSION    delete the VM, keep the base image
  ci.py run OS-VERSION [--tags TAGS] [--build TYPE] [--no-failfast]
                                copy this tree to the VM, build it there and
                                run make test-release TAGS=e2e,fast FAILFAST=1
  ci.py console OS-VERSION      the serial console of the VM (exit: Ctrl-])
  ci.py ci COMMIT [--bench fast|slow|none] [--cpus N] [--vms OS-VERSION,...]
          [--baseline NAME|COMMIT]
                                check COMMIT out (pulled if it isn't here),
                                run the tests on all the VMs in parallel, then
                                the TRex benchmarks here, and plot them
                                against the host's stack and the baseline

OS-VERSION is e.g. freebsd-15.1 or ubuntu-24.04. libvirt knows the VM as
gbtcp-OS-VERSION, so that it doesn't clash with the other VMs of the host.

ci.py gets into the VMs with the QEMU guest agent, not over the network: no
sshd runs there. root logs in on the console with --password, or an empty one.
Each VM gets a fixed DHCP lease in the libvirt "default" network
(192.168.122.0/24): the first free address from 192.168.122.2 (.1 is the host).
"""

import argparse
import base64
import concurrent.futures
import ipaddress
import json
import lzma
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

PREFIX = "gbtcp-"
IMG_DIR = "/var/lib/libvirt/images"
NET = "default"
NET_FIRST = ipaddress.ip_address("192.168.122.2")
NET_LAST = ipaddress.ip_address("192.168.122.254")
TOOLS = ["virsh", "virt-install", "qemu-img", "cloud-localds", "openssl"]
PACKAGES = ["qemu-kvm", "qemu-utils", "libvirt-daemon-system",
    "libvirt-clients", "virtinst", "cloud-image-utils", "openssl",
    # dhcp_release
    "dnsmasq-utils"]
# FreeBSD's first boot upgrades the base packages and reboots
AGENT_WAIT = 20 * 60
AGENT_CHANNEL = "org.qemu.guest_agent.0"
# guest-exec gives an empty environment
GUEST_ENV = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/root", "LANG=C.UTF-8", "PYTHONUNBUFFERED=1"]

os.environ["LIBVIRT_DEFAULT_URI"] = "qemu:///system"


def log(msg):
    print(f"==> {msg}", flush=True)


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def run(*cmd, check=True, input=None):
    p = subprocess.run(cmd, input=input, text=True, capture_output=True)
    if check and p.returncode:
        die(f"{' '.join(cmd)}: {p.stderr.strip() or p.stdout.strip()}")
    return p


def virsh(*args, check=True):
    return run("virsh", *args, check=check).stdout


def version_key(v):
    return tuple(int(x) for x in v.split("."))


def http_get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read().decode()


def http_exists(url):
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=15):
            return True
    except (urllib.error.URLError, TimeoutError):
        return False


# An osinfo id virt-install knows: the first of the candidates, else detect
def pick_osinfo(*candidates):
    known = set()
    for line in run("virt-install", "--osinfo", "list", check=False).stdout.splitlines():
        known.update(x.strip() for x in line.split(","))
    for c in candidates:
        if c in known:
            return c
    return "detect=on,require=off"


def yaml_list(items, indent="  "):
    # A JSON string is a YAML scalar: no quoting surprises
    return "".join(f"{indent}- {json.dumps(i)}\n" for i in items)


class FreeBSD:
    name = "freebsd"
    min_version = "14.0"
    # qemu-ga hangs on a request of ~2K over FreeBSD's virtio console: a 1K
    # chunk is 1.4K of JSON
    agent_chunk = 1024
    url = "https://download.freebsd.org/releases/VM-IMAGES"

    def remote_versions(self):
        html = http_get(self.url + "/")
        return {v for v in re.findall(r'href="(\d+\.\d+)-RELEASE/', html)
            if version_key(v) >= version_key(self.min_version)}

    def image(self, v):
        return f"FreeBSD-{v}-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2"

    def image_url(self, v):
        return f"{self.url}/{v}-RELEASE/amd64/Latest/{self.image(v)}.xz"

    def local_images(self):
        return {m.group(1) for f in os.listdir(IMG_DIR)
            if (m := re.fullmatch(
                r"FreeBSD-(\d+\.\d+)-RELEASE-amd64-BASIC-CLOUDINIT-ufs\.qcow2", f))}

    def osinfo(self, v):
        return pick_osinfo(f"freebsd{v}", f"freebsd{v.split('.')[0]}.0",
            "freebsd14.0")

    # The guest agent talks over a virtio console port
    agent_setup = [
        "env ASSUME_ALWAYS_YES=yes pkg install qemu-guest-agent",
        "sysrc -f /boot/loader.conf virtio_console_load=YES",
        "kldload -n virtio_console",
        "sysrc qemu_guest_agent_enable=YES",
        "service qemu-guest-agent start",
    ]
    sshd_off = ["sysrc sshd_enable=NO", "service sshd onestop || true"]
    # rc removes the sentinel after the firstboot scripts, nuageinit's too
    first_boot_wait = "while [ -e /firstboot ]; do sleep 2; done"

    # nuageinit runs runcmd once the network is up
    def user_data(self, pwhash):
        if pwhash:
            cmds = [f"echo '{pwhash}' | pw usermod root -H 0"]
        else:
            cmds = ["pw usermod root -w none"]
        return "runcmd:\n" + yaml_list(cmds + self.agent_setup + self.sshd_off)

    info_cmd = "freebsd-version; uname -a"


class Ubuntu:
    name = "ubuntu"
    agent_chunk = 48 * 1024
    url = "https://cloud-images.ubuntu.com/releases"
    # meson.build needs meson >= 0.58 (22.04 has 0.61), the Python code 3.8
    min_version = "22.04"

    def remote_versions(self):
        html = http_get(self.url + "/")
        return {v for v in re.findall(r'href="(\d+\.\d+)/', html)
            if version_key(v) >= version_key(self.min_version)}

    def image(self, v):
        return f"ubuntu-{v}-server-cloudimg-amd64.img"

    def image_url(self, v):
        return f"{self.url}/{v}/release/{self.image(v)}"

    def local_images(self):
        return {m.group(1) for f in os.listdir(IMG_DIR)
            if (m := re.fullmatch(r"ubuntu-(\d+\.\d+)-server-cloudimg-amd64\.img", f))}

    def osinfo(self, v):
        return pick_osinfo(f"ubuntu{v}", "linux2024", "linux2022")

    agent_setup = [
        "apt-get install -y -q qemu-guest-agent",
        # Started by udev once the channel is there: it is
        "systemctl start qemu-guest-agent",
    ]
    sshd_off = ["systemctl disable --now ssh.socket ssh.service || true"]
    first_boot_wait = "cloud-init status --wait > /dev/null"

    def user_data(self, pwhash):
        if pwhash:
            cmds = [f"usermod -p '{pwhash}' root"]
        else:
            # The console is in /etc/securetty: an empty password works there
            # with nullok_secure (< 20.04) too
            cmds = ["passwd -d root"]
        return ("package_update: true\n"
            "runcmd:\n" + yaml_list(cmds + self.agent_setup + self.sshd_off))

    info_cmd = '. /etc/os-release; echo "$PRETTY_NAME"; uname -a'


DISTROS = {d.name: d for d in (FreeBSD(), Ubuntu())}


# "ubuntu-24.04" or "gbtcp-ubuntu-24.04" -> (Ubuntu, "24.04")
def parse_name(name):
    if name.startswith(PREFIX):
        name = name[len(PREFIX):]
    m = re.fullmatch(r"([a-z]+)-(\d+\.\d+)", name)
    if not m or m.group(1) not in DISTROS:
        die(f"bad name '{name}', expected OS-VERSION with OS one of "
            f"{', '.join(DISTROS)}, e.g. ubuntu-24.04 or freebsd-15.1")
    return DISTROS[m.group(1)], m.group(2)


# What the user sees
def short_name(distro, v):
    return f"{distro.name}-{v}"


# What libvirt sees
def vm_name(distro, v):
    return PREFIX + short_name(distro, v)


def need_tools():
    for t in TOOLS:
        if shutil.which(t) is None:
            die(f"{t} is not installed, run: {sys.argv[0]} init")


# ---------------------------------------------------------------- libvirt
def vm_exists(vm):
    return run("virsh", "dominfo", vm, check=False).returncode == 0


def vm_state(vm):
    return virsh("domstate", vm).strip()


def vm_list():
    return [n for n in virsh("list", "--all", "--name").split() if n]


def net_is_active():
    return re.search(r"Active:\s+yes", virsh("net-info", NET, check=False)) is not None


def net_start():
    if not net_is_active():
        virsh("net-start", NET)


# {name: (mac, ip)} of the DHCP reservations
def net_hosts():
    root = ET.fromstring(virsh("net-dumpxml", NET))
    return {h.get("name"): (h.get("mac"), h.get("ip"))
        for h in root.iter("host") if h.get("ip")}


def host_xml(name, mac, ip):
    return f"<host mac='{mac}' name='{name}' ip='{ip}'/>"


# [(mac, ip, client id or None)] of the unexpired DHCP leases
def net_leases():
    leases = []
    for line in virsh("net-dhcp-leases", NET, check=False).splitlines():
        # Expiry date, time, MAC, protocol, IP/prefix, hostname, client id
        f = line.split()
        if len(f) >= 7 and f[3] == "ipv4":
            leases.append((f[2], f[4].split("/")[0],
                None if f[6] == "-" else f[6]))
    return leases


# dnsmasq doesn't give a reserved address to another MAC while a lease on it
# lasts, deinstall releases the leases, but this skips any left
def net_free_ip():
    used = {ip for _, ip in net_hosts().values()}
    used.update(ip for _, ip, _ in net_leases())
    ip = NET_FIRST
    while ip <= NET_LAST:
        if str(ip) not in used:
            return str(ip)
        ip += 1
    die(f"no free IP addresses left in {NET_FIRST}-{NET_LAST}")


def random_mac():
    return "52:54:00:" + ":".join(f"{random.randrange(256):02x}" for _ in range(3))


# Drop the leases of the MAC: the next VM can have the address right away
def net_release_leases(mac):
    leases = [l for l in net_leases() if l[0] == mac]
    if not leases:
        return
    if shutil.which("dhcp_release") is None:
        print(f"warning: no dhcp_release (run: {sys.argv[0]} init), the lease "
            f"of {mac} lasts until it expires", file=sys.stderr)
        return
    bridge = re.search(r"Bridge:\s+(\S+)", virsh("net-info", NET)).group(1)
    for _, ip, client_id in leases:
        run("dhcp_release", bridge, ip, mac, *([client_id] if client_id else []))
    # libvirt's lease list follows dnsmasq a moment later
    deadline = time.monotonic() + 10
    while any(l[0] == mac for l in net_leases()):
        if time.monotonic() > deadline:
            print(f"warning: the lease of {mac} is still there",
                file=sys.stderr)
            return
        time.sleep(0.2)


# ---------------------------------------------------------------- init
def cmd_init(args):
    log("Installing libvirt / QEMU / virt-install")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    apt = ["apt-get", "-o", "DPkg::Lock::Timeout=900"]
    subprocess.run(apt + ["update", "-q"], env=env, check=True)
    subprocess.run(apt + ["install", "-y", "-q"] + PACKAGES, env=env, check=True)
    run("systemctl", "enable", "--now", "libvirtd")
    if run("virsh", "net-info", NET, check=False).returncode:
        virsh("net-define", "/usr/share/libvirt/networks/default.xml")
    virsh("net-autostart", NET)
    net_start()
    os.makedirs(IMG_DIR, exist_ok=True)
    log("libvirt is ready")


# ---------------------------------------------------------------- list
def cmd_list(args):
    need_tools()
    rows = {} # (os, version) -> available
    for d in DISTROS.values():
        for v in d.local_images():
            rows[(d.name, v)] = None
    vms = vm_list()
    for vm in vms:
        if vm.startswith(PREFIX):
            name = vm[len(PREFIX):]
            m = re.fullmatch(r"([a-z]+)-(\d+\.\d+)", name)
            if m and m.group(1) in DISTROS:
                rows[(m.group(1), m.group(2))] = None

    # A release counts only if it ships the cloud image: check in parallel
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        for name in args.all:
            d = DISTROS[name]
            try:
                remote = d.remote_versions()
            except (urllib.error.URLError, TimeoutError) as e:
                print(f"warning: can't fetch the {name} releases: {e}",
                    file=sys.stderr)
                remote = set()
            for v, ok in zip(remote, pool.map(http_exists,
                    [d.image_url(v) for v in remote])):
                rows[(name, v)] = ok
            for key in rows:
                if key[0] == name and rows[key] is None:
                    rows[key] = False

    hosts = net_hosts()
    table = [("NAME", "AVAILABLE", "BASE-IMG", "STATE", "IP")]
    for (name, v) in sorted(rows, key=lambda k: (k[0], version_key(k[1]))):
        d = DISTROS[name]
        vm = vm_name(d, v)
        avail = rows[(name, v)]
        avail = "-" if avail is None else ("yes" if avail else "no")
        base = "yes" if os.path.isfile(os.path.join(IMG_DIR, d.image(v))) else "no"
        state = vm_state(vm).replace(" ", "-") if vm in vms else "-"
        ip = hosts.get(vm, (None, "-"))[1] if vm in vms else "-"
        table.append((short_name(d, v), avail, base, state, ip))
    cols = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    if not args.all:
        table = [r[:1] + r[2:] for r in table]
        cols = cols[:1] + cols[2:]
    for r in table:
        print("  ".join(c.ljust(w) for c, w in zip(r, cols)).rstrip())


# ---------------------------------------------------------------- install
def download(url, path):
    log(f"Downloading {url}")
    part = path + ".part"
    try:
        with urllib.request.urlopen(url, timeout=60) as r, open(part, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            dec = lzma.LZMADecompressor() if url.endswith(".xz") else None
            got, shown = 0, -1
            while chunk := r.read(1 << 20):
                got += len(chunk)
                f.write(dec.decompress(chunk) if dec else chunk)
                if total and (pct := got * 100 // total) // 10 != shown:
                    shown = pct // 10
                    print(f"    {pct}%", flush=True)
    except urllib.error.HTTPError as e:
        os.unlink(part)
        die(f"{url}: {e} (see: {sys.argv[0]} list --all)")
    os.replace(part, path)


# ---------------------------------------------------------------- guest agent
class AgentError(Exception):
    pass


# The QEMU guest agent of a VM, through virsh qemu-agent-command
class Agent:
    # chunk: raw bytes per guest-file-write
    def __init__(self, vm, chunk):
        self.vm = vm
        self.chunk = chunk

    def call(self, execute, timeout=60, **arguments):
        cmd = {"execute": execute}
        if arguments:
            cmd["arguments"] = arguments
        p = run("virsh", "qemu-agent-command", "--timeout", str(timeout),
            self.vm, json.dumps(cmd), check=False)
        if p.returncode:
            raise AgentError(p.stderr.strip())
        return json.loads(p.stdout)["return"]

    def ping(self):
        try:
            self.call("guest-ping", timeout=5)
            return True
        except AgentError:
            return False

    def wait(self, name):
        log(f"Waiting for the guest agent of {name}")
        deadline = time.monotonic() + AGENT_WAIT
        while not self.ping():
            if time.monotonic() > deadline:
                die(f"the guest agent of {name} doesn't answer")
            time.sleep(5)

    # The host's time: a VM's clock falls behind while the host sleeps, and
    # nothing syncs FreeBSD's. Off by days, TLS refuses the certificates ("not
    # yet valid") and pip and pkg fail. The agent sets the system time, then
    # the hardware clock, with hwclock, which FreeBSD hasn't: that error is
    # left alone if the time is right
    def set_time(self):
        try:
            self.call("guest-set-time", time=time.time_ns())
        except AgentError as e:
            skew = abs(self.call("guest-get-time") - time.time_ns()) / 1e9
            if skew > 60:
                raise AgentError(f"can't set the time ({skew:.0f}s off): {e}")

    def write_file(self, path, data):
        h = self.call("guest-file-open", path=path, mode="w")
        try:
            for off in range(0, len(data), self.chunk):
                chunk = base64.b64encode(data[off:off + self.chunk]).decode()
                self.call("guest-file-write", handle=h, **{"buf-b64": chunk})
        finally:
            self.call("guest-file-close", handle=h)

    def spawn(self, script, capture=False):
        return self.call("guest-exec", path="/bin/sh", arg=["-c", script],
            env=GUEST_ENV, **{"capture-output": capture})["pid"]

    def status(self, pid):
        return self.call("guest-exec-status", pid=pid)

    @staticmethod
    def exit_code(st):
        return st.get("exitcode", 128 + st.get("signal", 0))

    # Runs a short script: (exit code, stdout, stderr)
    def sh(self, script, timeout=600):
        pid = self.spawn(script, capture=True)
        deadline = time.monotonic() + timeout
        while not (st := self.status(pid))["exited"]:
            if time.monotonic() > deadline:
                raise AgentError(f"timed out: {script}")
            time.sleep(0.2)
        out, err = (base64.b64decode(st.get(k, "")).decode(errors="replace")
            for k in ("out-data", "err-data"))
        return self.exit_code(st), out, err

    # Runs a script with its output in `log_path`, which is printed as it
    # grows. Returns the exit code
    def sh_follow(self, script, log_path):
        rc, _, err = self.sh(f": > {log_path}")
        if rc:
            raise AgentError(f"can't create {log_path}: {err.strip()}")
        pid = self.spawn(f"exec >> {log_path} 2>&1; {script}")
        h = self.call("guest-file-open", path=log_path, mode="r")
        try:
            while True:
                st = self.status(pid)
                while True:
                    r = self.call("guest-file-read", handle=h, count=65536)
                    if r["count"] == 0:
                        break
                    sys.stdout.buffer.write(base64.b64decode(r["buf-b64"]))
                sys.stdout.flush()
                if st["exited"]:
                    return self.exit_code(st)
                time.sleep(1)
        finally:
            self.call("guest-file-close", handle=h)


def start_vm(vm, name):
    if vm_state(vm) != "running":
        log(f"Starting {name}")
        virsh("start", vm)


def cmd_install(args):
    distro, v = parse_name(args.name)
    vm = vm_name(distro, v)
    name = short_name(distro, v)
    need_tools()
    if version_key(v) < version_key(distro.min_version):
        die(f"{name} isn't supported: {distro.name} {distro.min_version} "
            "or later")
    net_start()
    if vm_exists(vm):
        die(f"VM {name} already exists (deinstall it first)")

    os.makedirs(IMG_DIR, exist_ok=True)
    base = os.path.join(IMG_DIR, distro.image(v))
    if not os.path.isfile(base):
        download(distro.image_url(v), base)

    # Reserve a fixed IP before the VM first asks for a lease
    if vm in (hosts := net_hosts()):
        mac, ip = hosts[vm]
        log(f"Reusing reservation {ip} for {name} ({mac})")
    else:
        mac, ip = random_mac(), net_free_ip()
        log(f"Reserving {ip} for {name} ({mac})")
        virsh("net-update", NET, "add", "ip-dhcp-host", host_xml(vm, mac, ip),
            "--live", "--config")

    disk = os.path.join(IMG_DIR, vm + ".qcow2")
    seed = os.path.join(IMG_DIR, vm + "-seed.iso")
    log(f"Creating disk {disk} ({args.disk}G, backed by {os.path.basename(base)})")
    if os.path.exists(disk):
        os.unlink(disk)
    run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, disk,
        f"{args.disk}G")

    pwhash = ""
    if args.password:
        pwhash = run("openssl", "passwd", "-6", "-stdin",
            input=args.password).stdout.strip()
    hostname = vm.replace(".", "-")
    log("Building the cloud-init seed ISO")
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "user-data"), "w") as f:
            f.write(f"#cloud-config\nhostname: {hostname}\n")
            f.write(distro.user_data(pwhash))
        with open(os.path.join(tmp, "meta-data"), "w") as f:
            f.write(f"instance-id: {vm}\nlocal-hostname: {hostname}\n")
        run("cloud-localds", seed, os.path.join(tmp, "user-data"),
            os.path.join(tmp, "meta-data"))

    log(f"Defining and starting {name}")
    run("virt-install", "--name", vm, "--vcpus", str(args.cpus),
        "--memory", str(args.ram), "--osinfo", distro.osinfo(v),
        "--disk", f"path={disk},format=qcow2,bus=virtio",
        "--disk", f"path={seed},device=cdrom",
        "--network", f"network={NET},model=virtio,mac={mac}",
        "--channel", f"unix,target.type=virtio,target.name={AGENT_CHANNEL}",
        "--graphics", "none", "--import", "--noautoconsole")
    virsh("autostart", vm)

    agent = Agent(vm, distro.agent_chunk)
    agent.wait(name)
    # The agent starts in the middle of the first boot setup
    log("Waiting for the first boot setup to finish")
    agent.sh(distro.first_boot_wait, timeout=AGENT_WAIT)
    print(agent.sh(distro.info_cmd)[1], end="")
    log(f"Done. Console:  {sys.argv[0]} console {name}")


# ---------------------------------------------------------------- deinstall
def cmd_deinstall(args):
    distro, v = parse_name(args.name)
    vm = vm_name(distro, v)
    name = short_name(distro, v)
    need_tools()
    if vm_exists(vm):
        if vm_state(vm) != "shut off":
            log(f"Stopping {name}")
            virsh("destroy", vm)
        log(f"Undefining {name}")
        virsh("undefine", vm)
    else:
        log(f"VM {name} is not defined")

    if vm in (hosts := net_hosts()):
        mac, ip = hosts[vm]
        log(f"Releasing {ip} ({mac})")
        live = ["--live"] if net_is_active() else []
        virsh("net-update", NET, "delete", "ip-dhcp-host", host_xml(vm, mac, ip),
            *live, "--config")
        net_release_leases(mac)

    for f in (vm + ".qcow2", vm + "-seed.iso"):
        path = os.path.join(IMG_DIR, f)
        if os.path.exists(path):
            log(f"Removing {path}")
            os.unlink(path)
    if os.path.isfile(os.path.join(IMG_DIR, distro.image(v))):
        log(f"Base image {distro.image(v)} is kept")


def parse_oses(value):
    oses = [o.strip() for o in value.split(",") if o.strip()]
    for o in oses:
        if o not in DISTROS:
            raise argparse.ArgumentTypeError(
                f"unknown OS '{o}', expected {','.join(DISTROS)}")
    return oses


# ---------------------------------------------------------------- run
# ci runs `run` from a copy of this script, out of the tree it checks out
TOPDIR = os.environ.get("GBTCP_CI_TOPDIR") or \
    os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
VM_DIR = "/root/ci"

# Runs on the VM, sh of Linux and FreeBSD: $1 tags, $2 build type, $3 failfast
VM_SCRIPT = r"""#!/bin/sh
set -e
TAGS=$1
BUILD=$2
FAILFAST=$3
D=@VM_DIR@
OS=$(uname -s)
step() { echo "==> [$(hostname)] $*"; }

step "Unpacking"
mkdir -p $D/gbtcp_priv
cd $D/gbtcp_priv
# netmap/ is built for the kernel of this VM: keep it
find . -mindepth 1 -maxdepth 1 ! -name netmap -exec rm -rf {} +
tar xzf $D/gbtcp_priv.tar.gz

# pip doesn't install outside of a venv on Ubuntu 24.04
if [ ! -x $D/venv/bin/python3 ]; then
	step "Creating the venv"
	if [ $OS = Linux ]; then
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -q
		apt-get install -y -q python3-venv
	else
		ASSUME_ALWAYS_YES=yes pkg install python3
	fi
	python3 -m venv --system-site-packages $D/venv
fi
. $D/venv/bin/activate

# Again only when bootstrap.sh has changed
sum=$(cksum < bootstrap.sh)
if [ "$sum" != "$(cat $D/bootstrap.sum 2>/dev/null)" ]; then
	step "Bootstrap"
	sh ./bootstrap.sh
	echo "$sum" > $D/bootstrap.sum
fi

# netmap isn't packaged on Linux. Again after a kernel update: insmod refuses
# a module of another kernel ("Invalid module format")
if [ $OS = Linux ]; then
	ko=netmap/build/netmap.ko
	if [ ! -f $ko ] ||
	   [ "$(modinfo -F vermagic $ko | cut -d' ' -f1)" != "$(uname -r)" ]; then
		step "Building netmap for $(uname -r)"
		python3 scripts/netmap_build.py
	fi
fi

step "Configuring"
if ! ./configure.sh > $D/configure.log 2>&1; then
	cat $D/configure.log
	exit 1
fi

step "Building and testing build-$BUILD, tags: $TAGS"
# The rules are in GNUmakefile: FreeBSD's make is BSD make
MAKE=make
if [ $OS = FreeBSD ]; then
	MAKE=gmake
fi
$MAKE test-$BUILD TAGS=$TAGS FAILFAST=$FAILFAST
""".replace("@VM_DIR@", VM_DIR)


# The tree as it is: the tracked and the untracked (not ignored) files, and
# .git, the tests key their results by the commit
# root unpacks it on the VM, as root's: git refuses to read a repository of
# another user ("dubious ownership")
def _as_root(info):
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info


def make_tarball(path):
    files = run("git", "-C", TOPDIR, "ls-files", "-z", "--cached", "--others",
        "--exclude-standard").stdout.split("\0")
    with tarfile.open(path, "w:gz") as tar:
        for f in sorted(set(files)):
            # Deleted, not committed yet
            if f and os.path.lexists(os.path.join(TOPDIR, f)):
                tar.add(os.path.join(TOPDIR, f), arcname=f, recursive=False,
                    filter=_as_root)
        tar.add(os.path.join(TOPDIR, ".git"), arcname=".git", filter=_as_root)


def cmd_run(args):
    distro, v = parse_name(args.name)
    vm = vm_name(distro, v)
    name = short_name(distro, v)
    need_tools()
    if not vm_exists(vm):
        die(f"{name} is not installed (see: {sys.argv[0]} list)")
    start_vm(vm, name)
    agent = Agent(vm, distro.agent_chunk)
    agent.wait(name)
    try:
        agent.set_time()
    except AgentError as e:
        die(f"{name}: guest agent: {e}")

    with tempfile.TemporaryDirectory() as tmp:
        tarball = os.path.join(tmp, "gbtcp_priv.tar.gz")
        log(f"Packing {TOPDIR}")
        make_tarball(tarball)
        with open(tarball, "rb") as f:
            data = f.read()
    log(f"Copying gbtcp_priv.tar.gz ({len(data) / 2**20:.1f}M) to {name}:{VM_DIR}")
    try:
        rc, _, err = agent.sh(f"mkdir -p {VM_DIR}")
        if rc:
            die(f"can't create {VM_DIR} on {name}: {err.strip()}")
        agent.write_file(f"{VM_DIR}/gbtcp_priv.tar.gz", data)
        agent.write_file(f"{VM_DIR}/run.sh", VM_SCRIPT.encode())
        # The output goes as it comes, the exit code is the tests'
        rc = agent.sh_follow(f"sh {VM_DIR}/run.sh {args.tags} {args.build} "
            f"{int(args.failfast)}", f"{VM_DIR}/run.log")
    except AgentError as e:
        die(f"{name}: guest agent: {e}")
    if rc:
        die(f"{name}: failed ({rc})")
    log(f"{name}: passed")


# ---------------------------------------------------------------- ci
CI_DIR = "/var/tmp/gbtcp-ci"
# The benchmarks CI plots: what scripts/plot.py plots by default
BENCH_TEST = "test_socket_e2e"
# scripts/plot.py's
DEFAULT_BASELINE = "baseline"


# The VMs ci.py installed: OS-VERSION
def installed_vms():
    names = []
    for vm in vm_list():
        if vm.startswith(PREFIX):
            name = vm[len(PREFIX):]
            m = re.fullmatch(r"([a-z]+)-(\d+\.\d+)", name)
            if m and m.group(1) in DISTROS:
                names.append(name)
    return sorted(names)


# git as the owner of the tree: root's checkout would leave root's files in
# it, and pull needs the owner's credentials
def git(*args, check=True):
    owner = os.stat(TOPDIR).st_uid
    cmd = ["git", "-C", TOPDIR, *args]
    if owner != 0:
        cmd = ["setpriv", f"--reuid={owner}", f"--regid={os.stat(TOPDIR).st_gid}",
            "--init-groups", "--reset-env", *cmd]
    return run(*cmd, check=check)


# Runs `cmd`, its output to `log_path`, and to stdout too with `echo`
def run_logged(cmd, log_path, echo=True, env=None, cwd=None):
    with open(log_path, "w") as f:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, env=env, cwd=cwd)
        for line in p.stdout:
            f.write(line)
            if echo:
                sys.stdout.write(line)
                sys.stdout.flush()
        return p.wait()


def ci_vms(args, out, script):
    names = args.vms or installed_vms()
    if not names:
        print(f"warning: no VMs (see: {sys.argv[0]} install)", file=sys.stderr)
        return True
    log(f"Testing on {', '.join(names)} in parallel, tags: {args.vm_tags}")
    env = dict(os.environ, GBTCP_CI_TOPDIR=TOPDIR)

    def test(name):
        log_path = os.path.join(out, f"vm-{name}.log")
        rc = run_logged([sys.executable, script, "run", name,
            "--tags", args.vm_tags, "--build", "release"], log_path,
            echo=False, env=env)
        log(f"{name}: {'passed' if rc == 0 else f'FAILED ({rc})'}, "
            f"log: {log_path}")
        return rc == 0

    with concurrent.futures.ThreadPoolExecutor(len(names)) as pool:
        return all(list(pool.map(test, names)))


# The tags the results are stored with: the test's own (trex) and fast
def bench_tags(args):
    return "trex,fast" if args.bench == "fast" else "trex"


# The benchmarks' database, with the mysql client: this script runs without
# the venv. The output, or None. The values in `sql` are hashes, tags and
# baseline names, checked by the callers
def mysql(sql):
    if shutil.which("mysql") is None:
        return None
    p = run("mysql", "-h", "127.0.0.1", "-u", "gbtcp", "-D", "gbtcp", "-N",
        "-e", sql, check=False)
    return p.stdout.strip() if p.returncode == 0 else None


# Whether the database has the benchmarks of `git` ('': the host's stack)
def have_results(git, tags):
    out = mysql(f"select count(*) from socket_test where git = '{git}' and "
        f"tags = '{tags}'")
    return out not in (None, "", "0")


# The commit to compare to: a baseline stored with scripts/plot.py
# set-baseline, or a commit
def resolve_baseline(value):
    if re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        # Before plot.py stored one, the table isn't there: None
        stored = mysql(f"select git from baseline where name = '{value}'")
        if stored:
            value = stored
        elif value == DEFAULT_BASELINE:
            die(f"no `{value}` stored: store one with scripts/plot.py "
                "set-baseline COMMIT, or give --baseline COMMIT")
    p = git("rev-parse", "--verify", "-q", value + "^{commit}", check=False)
    if p.returncode:
        die(f"baseline {value}: no such commit")
    return p.stdout.strip()


# host_stack: the host's stack too, unless its results are there: it doesn't
# change with the commit and the database keeps the first result
def ci_bench(args, out, host_stack=True, prefix=""):
    tags = ["e2e", "trex", "cpu-scaling"]
    if args.bench == "fast":
        tags.append("fast")
    make = ["make", "-C", TOPDIR, "test-release", f"TEST={BENCH_TEST}",
        f"CPU_COUNT={args.cpus}", "FAILFAST=1",
        f"TESTED_INTERFACE={args.tested_interface}", f"CONNECT={args.connect}"]

    runs = [("gbtcp", tags)]
    if not host_stack:
        pass
    elif args.host_stack or not have_results("", bench_tags(args)):
        runs.append(("host-stack", tags + ["host-stack"]))
    else:
        log("host-stack: the results are in the database already "
            "(--host-stack to run it anyway)")

    for name, t in runs:
        log_path = os.path.join(out, f"bench-{prefix}{name}.log")
        log(f"Benchmark {name}, tags: {','.join(t)}, log: {log_path}")
        if run_logged(make + [f"TAGS={','.join(t)}"], log_path):
            return False
    return True


# The plots are reports: one that can't be drawn (no baseline stored, ...) is a
# warning
def ci_plots(args, out, sha, base):
    python = os.path.join(TOPDIR, ".venv/bin/python")
    if not os.access(python, os.X_OK):
        python = sys.executable
    plot = [python, os.path.join(TOPDIR, "scripts/plot.py")]
    tags = ["--tags", bench_tags(args)]
    plots = [("host-stack", ["--log"])]
    if base != sha:
        plots.append(("baseline", ["--baseline", base]))
    for kind, extra in plots:
        png = os.path.join(out, f"{kind}.png")
        p = run(*plot, kind, sha, *tags, *extra, "-o", png, check=False)
        if p.returncode:
            print(f"warning: {kind} plot: "
                f"{p.stderr.strip() or p.stdout.strip()}", file=sys.stderr)
        else:
            log(f"Plot: {png}")


def cmd_ci(args):
    need_tools()
    if args.bench != "none" and not (args.tested_interface and args.connect):
        die("the benchmarks need --tested-interface and --connect "
            "(or --bench none)")
    # The tests store no results of a changed tree
    if git("status", "--porcelain", "--untracked-files=no").stdout.strip():
        die(f"{TOPDIR} has changes: commit or stash them")

    def resolve():
        p = git("rev-parse", "--verify", "-q", args.commit + "^{commit}",
            check=False)
        return None if p.returncode else p.stdout.strip()

    orig = git("symbolic-ref", "-q", "--short", "HEAD", check=False).stdout.strip()
    # Pulls only for a commit the repository hasn't got yet
    sha = resolve()
    if orig and sha == None:
        log(f"{args.commit} isn't here: pulling {orig}")
        if git("pull", "--ff-only", "-q", check=False).returncode:
            print(f"warning: can't pull {orig}, fetching", file=sys.stderr)
            git("fetch", "--all", "-q")
    elif sha == None:
        log(f"{args.commit} isn't here: fetching")
        git("fetch", "--all", "-q")
    if not orig:
        orig = git("rev-parse", "HEAD").stdout.strip()
    if sha == None:
        sha = resolve()
        if sha == None:
            die(f"{args.commit}: no such commit")

    # Checked before the hours of the tests
    base = None
    if args.bench != "none":
        base = resolve_baseline(args.baseline)
        if base == sha:
            print(f"warning: {sha[:12]} is the baseline itself: no baseline "
                "plot", file=sys.stderr)
        log(f"Baseline: {base}")

    out = args.out or os.path.join(CI_DIR, sha[:12])
    os.makedirs(out, exist_ok=True)
    # The VMs run this script's `run`, not the checked out one's
    script = os.path.join(out, "ci.py")
    shutil.copy(os.path.abspath(__file__), script)

    log(f"Checking out {sha}")
    git("checkout", "-q", "--detach", sha)
    try:
        if not ci_vms(args, out, script):
            die("the tests failed on the VMs: no benchmarks")
        if args.bench != "none" and not ci_bench(args, out):
            die("the benchmarks failed")
        # A baseline never benchmarked with these tags: its curves too
        if (base not in (None, sha) and
                not have_results(base, bench_tags(args))):
            log(f"Benchmarking the baseline {base}: no results with tags "
                f"{bench_tags(args)}")
            git("checkout", "-q", "--detach", base)
            if not ci_bench(args, out, host_stack=False, prefix="baseline-"):
                die("the baseline's benchmarks failed")
    finally:
        log(f"Back to {orig}")
        git("checkout", "-q", orig)

    # With the scripts of `orig`: the commit may predate them
    if args.bench != "none":
        ci_plots(args, out, sha, base)
    log(f"{sha[:12]}: passed, results in {out}")


# ---------------------------------------------------------------- console
def cmd_console(args):
    distro, v = parse_name(args.name)
    vm = vm_name(distro, v)
    if not vm_exists(vm):
        die(f"{short_name(distro, v)} is not installed")
    start_vm(vm, short_name(distro, v))
    os.execvp("virsh", ["virsh", "console", vm])


def main():
    ap = argparse.ArgumentParser(description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="install libvirt/QEMU and the tools")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("list", help="list VMs and images")
    p.add_argument("--all", nargs="?", type=parse_oses, default=[],
        const=list(DISTROS), metavar="OS,...",
        help=f"also the releases not installed ({','.join(DISTROS)})")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("install", help="create and start a VM")
    p.add_argument("name", metavar="OS-VERSION", help="e.g. ubuntu-24.04")
    p.add_argument("--password", default="",
        help="root password, for the console (default: empty)")
    p.add_argument("--cpus", type=int, default=4)
    p.add_argument("--ram", type=int, default=4096, metavar="MB")
    p.add_argument("--disk", type=int, default=30, metavar="GB")
    p.set_defaults(fn=cmd_install)

    p = sub.add_parser("deinstall", help="delete a VM (the base image is kept)")
    p.add_argument("name", metavar="OS-VERSION", help="e.g. ubuntu-24.04")
    p.set_defaults(fn=cmd_deinstall)

    p = sub.add_parser("run", help="build this tree on a VM and run the tests")
    p.add_argument("name", metavar="OS-VERSION", help="e.g. ubuntu-24.04")
    p.add_argument("--tags", default="e2e,fast",
        help="test tags (default: e2e,fast)")
    p.add_argument("--build", default="release",
        choices=["debug", "release", "debugoptimized"],
        help="build type (default: release)")
    p.add_argument("--failfast", action=argparse.BooleanOptionalAction,
        default=True, help="stop at the first failure (default: yes)")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("console", help="the serial console of a VM (exit: Ctrl-])")
    p.add_argument("name", metavar="OS-VERSION", help="e.g. ubuntu-24.04")
    p.set_defaults(fn=cmd_console)

    p = sub.add_parser("ci", help="test a commit on the VMs, benchmark it "
        "with TRex and plot it")
    p.add_argument("commit")
    p.add_argument("--bench", default="fast", choices=["fast", "slow", "none"],
        help="TRex benchmarks, tag cpu-scaling, with tag fast or without "
        "(default: fast)")
    p.add_argument("--cpus", type=int, default=8,
        help="the benchmarks' most cpus (default: 8)")
    p.add_argument("--tested-interface", metavar="IF",
        help="the benchmarks' tested interface, TRex's peer")
    p.add_argument("--connect", metavar="IP:PORT",
        help="test/e2e_server.py with TRex on the tester host")
    p.add_argument("--baseline", default=DEFAULT_BASELINE,
        metavar="NAME|COMMIT", help="the commit the plot compares to: a "
        "baseline stored with scripts/plot.py set-baseline, or a commit; "
        "benchmarked too if it has no results (default: %(default)s)")
    p.add_argument("--host-stack", action="store_true",
        help="run the host-stack benchmark even if its results are there")
    p.add_argument("--vms", type=lambda v: [x for x in v.split(",") if x],
        metavar="OS-VERSION,...", help="the VMs (default: all installed)")
    p.add_argument("--vm-tags", default="e2e,fast",
        help="test tags on the VMs (default: e2e,fast)")
    p.add_argument("--out", metavar="DIR",
        help=f"the logs and the plots (default: {CI_DIR}/COMMIT)")
    p.set_defaults(fn=cmd_ci)

    args = ap.parse_args()
    if os.geteuid() != 0:
        die("run as root")
    args.fn(args)


if __name__ == "__main__":
    main()
