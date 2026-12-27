# gbtcp

A userspace TCP/IP stack for Linux and FreeBSD. It runs over netmap (or XDP)
and takes unmodified applications such as nginx through `LD_PRELOAD`.

Status: proof of concept.

![gbtcp vs the host's stack](doc/host-stack.png)

![gbtcp vs the host's stack, log scale](doc/host-stack-log.png)

The plots show commit b415b1c with TRex as the tester and the `fast` runs, on
a linear (top) and a logarithmic (bottom) pps axis.
Solid lines are gbtcp, dashed lines are the host's stack running the same
application. At 8 cpus gbtcp gives 18.5 Mpps with nginx and 34.5 Mpps with the
epoll server, against 1.75 and 1.94 Mpps on the Linux stack. The aio server runs on gbtcp only.
See [Benchmarks](#benchmarks) for the setup and how to redraw the plots.

## Layout

| Path | What |
|------|------|
| `src/gbtcp/kernel` | core: interfaces, routes, ARP, workers, the API (protobuf) |
| `src/gbtcp/socket` | TCP/UDP sockets: the gbtcp and bsd44 implementations |
| `src/gbtcp/preload` | `libgbtcp-preload.so`, the `LD_PRELOAD` shim of the socket calls |
| `src/gbtcp/gbtcpd` | `gbtcpd`, the daemon that owns the NICs and runs the workers |
| `src/gbtcp/gbtcpctl` | `gbtcpctl`, its CLI |
| `src/gbtcp/{l2fwd,cgnat,route_monitor}` | other gbtcpd modules |
| `src/gbtcp/netstat` | `gbtcp-netstat` |
| `tools/` | `gbtcp-epoll-helloworld`, `gbtcp-aio-helloworld` and helpers |
| `py/gbtcp` | the Python API client, netmap and TRex helpers used by the tests and scripts |
| `test/` | the Python tests (`run.py`), the e2e tester server, the results database |
| `scripts/` | netmap/TRex builders, CI (`ci.py`), plots (`plot.py`) |

## Setup

### Dependencies

```sh
python3 -m venv .venv            # on FreeBSD: --system-site-packages, see bootstrap.sh
. .venv/bin/activate
./bootstrap.sh [--mysql]         # system packages + pip packages into the venv
```

`--mysql` also installs a local MySQL server with the `gbtcp` user, which is
where the benchmark results are stored. Without a database, the tests still
run, but they store and compare nothing.

### netmap

On Ubuntu, netmap isn't packaged, so build it with its drivers for the
running kernel. The build goes under `netmap/`:

```sh
scripts/netmap_build.py          # e.g. scripts/netmap_build.py mlx5
scripts/netmap_load.py [-f]      # -f reloads after a rebuild
```

The tests load the modules themselves. After a kernel update, rebuild
netmap, or `insmod` fails with "Invalid module format". On FreeBSD, netmap is
part of the kernel.

### Build

```sh
./configure.sh                   # meson setup of build-debug, build-release, build-debugoptimized
ninja -C build-release
```

Options: `--without-netmap`, `--without-netmap-vale`, `--without-xdp`,
`--without-bsd44` and `--with-lto`. Run `./configure.sh` again after you change
them.

## Running an application

`gbtcpd` owns the interfaces. The application is started with the preload
library and talks to `gbtcpd` over the API socket:

```sh
sudo build-release/gbtcpd -a 0 &           # -a: main thread cpu, -h for the rest
# configure it: interface, address, route, socket module (the tests do it via the API,
# see test/framework.py start_gbtcpd() and test/application.py _start())
sudo LD_LIBRARY_PATH=build-release LD_PRELOAD=build-release/libgbtcp-preload.so \
    nginx -c /etc/nginx.conf
```

Notes:

- `LD_PRELOAD` doesn't work with setuid binaries.
- To run gdb with the preload library: `gdb --args env LD_PRELOAD=... nginx ...`.
- To watch traffic on a netmap port, use
  [netmap-libpcap](https://github.com/luigirizzo/netmap-libpcap), started after
  the application:
  `LD_PRELOAD=libpcap.so... tcpdump -Snni 'netmap:eth2/rt'`.
- For the best numbers, set the cpufreq governor to `performance` (the e2e
  tests do this).

## Tests

All test targets build first, then run the meson unit tests and then the
Python tests as root. Running `make test-help` lists every variable.

```sh
make test-debug                                  # everything that needs no peer
make test-release TAGS=e2e,fast FAILFAST=1       # what the CI VMs run
make test-debug TEST='*socket*'                  # a glob of test names
make test-list                                   # list the Python tests
```

- **Tags:** `e2e`, `fast`, `infra`, `xdp`, `bsd44`, `cpu-scaling`, `trex` and
  `host-stack`. `host-stack` runs the tested application on the host's own
  stack instead of gbtcp, and skips the tests that need gbtcp to take an
  interface.
- **Results:** only `test-release` stores results, only into a database, and
  only from a tree without uncommitted changes to tracked files. Each row is
  keyed by commit, tags, test, driver and cpus.
- **Logs:** the log goes to `/tmp/gbtcp-testlog.txt`.

### End-to-end benchmarks with TRex

The tester runs on a second host, wired back to back with the tested one.
The current setup is:

| Role | Host | NIC | Interface | Software |
|------|------|-----|-----------|----------|
| Tester | rru | Intel E810 | `enp6s0f1` | TRex, installed with `scripts/trex_build.py` |
| Tested | lru, Ryzen 9 5950X | ConnectX-6 Dx (mlx5) | `enp8s0f1np1` | Ubuntu 24.04 |

```sh
# on the tester
sudo .venv/bin/python test/e2e_server.py -i enp6s0f1 --smt

# on the tested host
make test-release TEST=test_socket_e2e TAGS=e2e,trex,cpu-scaling,fast CPU_COUNT=8 \
    TESTED_INTERFACE=enp8s0f1np1 CONNECT=192.168.1.20:14214
```

How the run works:
- **cpu-scaling** goes from 1 to `CPU_COUNT` cpus. It stops early once pps
  grows by less than 5%.
- **Host-stack numbers:** add `host-stack` to `TAGS` to measure the host's
  stack for the same plot. Its rows are stored without a commit, so they're
  measured once.
- **Baseline comparison:** each result is printed against the baseline
  commit stored in the database. If no baseline is stored, there's no
  comparison.

## Benchmarks

`scripts/plot.py` draws what the database holds, without running anything:

```sh
# gbtcp at a commit vs the host's stack (the plots at the top)
.venv/bin/python scripts/plot.py host-stack b415b1c -o doc/host-stack.png
.venv/bin/python scripts/plot.py host-stack b415b1c --log -o doc/host-stack-log.png

# a commit vs the baseline
.venv/bin/python scripts/plot.py set-baseline 15951ca      # store it once
.venv/bin/python scripts/plot.py baseline b415b1c -o baseline.png
.venv/bin/python scripts/plot.py baseline b415b1c --baseline 7dc6e33   # or any commit
.venv/bin/python scripts/plot.py show-baseline
```

- `--tests`: the tests to plot. The default is
  `nginx,server_epoll,server_aio`.
- `--tags`: the tags the results were stored with. The default is
  `trex,fast`; use `trex` for slow runs.
- `-o`: the output file. Without it, the plot opens in a window, or is saved
  as a PNG when there's no display.

## CI

`scripts/ci.py` runs on an Ubuntu host with libvirt/KVM. The test VMs are
reached through the QEMU guest agent:

```sh
sudo scripts/ci.py init                       # libvirt, QEMU, tools
sudo scripts/ci.py install ubuntu-24.04       # also: freebsd-15.1
sudo scripts/ci.py list [--all]
sudo scripts/ci.py run ubuntu-24.04           # copy this tree, build and test on the VM
sudo scripts/ci.py console freebsd-15.1       # serial console, Ctrl-] exits
```

`ci.py ci COMMIT` is the full pipeline:

```sh
sudo scripts/ci.py ci HEAD [--bench fast|slow|none] [--cpus 8] [--baseline NAME|COMMIT]
```

1. **Check out the commit.** It's fetched only when it isn't already in the
   repository, and the original branch is restored at the end. The tree must
   have no uncommitted changes to tracked files.
2. **Test on the VMs.** `make test-release TAGS=e2e,fast` runs on every
   installed VM in parallel.
3. **Benchmark.** If the VMs pass, the TRex benchmark above runs with
   cpu-scaling up to `--cpus`. The host's stack is measured too if it has no
   results yet (`--host-stack` forces it).
4. **Benchmark the baseline if needed.** If the baseline has no results, it's
   checked out and benchmarked too.
5. **Plot.** It draws `host-stack.png` and `baseline.png`.

Logs and plots go to `/var/tmp/gbtcp-ci/<commit>/`, which holds
`vm-<os>.log`, `bench-*.log` and the PNGs.

## Code style

```sh
make fix-codestyle               # clang-format of every .c/.h
```

## License

LGPL-2.1, see [LICENSE](LICENSE).
