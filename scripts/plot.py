#!/usr/bin/python

# SPDX-License-Identifier: LGPL-2.1-only

# Plots the benchmarks run.py stored: pps by the number of cpus (tag
# `cpu-scaling` gives every cpu count), a color for each test.
#   host-stack: gbtcp at a commit (solid) against the host's stack (dashed)
#   baseline:   gbtcp at a commit (solid) against a baseline commit (dashed)
# gbtcp's rows carry the commit and the driver as <transport>-<nic>, the host
# stack's rows no commit and the nic's driver alone. The baselines are named
# commits in the database, `baseline` is the default one
#
# .venv/bin/python scripts/plot.py host-stack 15951ca --log -o host-stack.png
# .venv/bin/python scripts/plot.py set-baseline f808d93
# .venv/bin/python scripts/plot.py baseline 15951ca -o baseline.png
# .venv/bin/python scripts/plot.py baseline 15951ca --baseline 7dc6e33
# .venv/bin/python scripts/plot.py show-baseline

import argparse
import os
import subprocess
import sys

import singleton

# database.py is in test/ and imports common, which needs the gbtcp python
# package
path = os.path.dirname(os.path.abspath(__file__))
singleton.rootdir = os.path.abspath(f"{path}/..")
sys.path.insert(0, singleton.rootdir + "/test")
sys.path.insert(0, singleton.rootdir + "/py")
sys.path.insert(0, singleton.rootdir + "/py/gbtcp/proto/")

import matplotlib
import matplotlib.ticker
from database import Database

DEFAULT_BASELINE = "baseline"

def select(db, tags, test, git, driver):
    cursor = db.execute(f"select cpus, pps from {db.test_table} where "
        "tags = %s and test = %s and git = %s and driver = %s order by cpus",
        (tags, test, git, driver))
    rows = cursor.fetchall()
    cursor.close()
    return [int(r[0]) for r in rows], [int(r[1]) for r in rows]

# The drivers gbtcp ran on at the commit: netmap-mlx5, ...
def select_drivers(db, tags, test, git):
    cursor = db.execute(f"select distinct driver from {db.test_table} where "
        "tags = %s and test = %s and git = %s", (tags, test, git))
    drivers = sorted(r[0] for r in cursor.fetchall())
    cursor.close()
    return drivers

# The commit as the database stores it: it has to have results
def find_git(db, commit):
    found = db.find_git(commit)
    if not found:
        sys.exit(f"`{commit}`: no results in the database")
    if len(found) > 1:
        sys.exit(f"`{commit}` is ambiguous: {', '.join(found)}")
    return found[0]

# A stored baseline's name or a commit
def find_baseline(db, value):
    git = db.get_baseline(value)
    if git != None:
        return git
    if value == DEFAULT_BASELINE:
        sys.exit(f"No `{value}` stored, see: {sys.argv[0]} set-baseline")
    return find_git(db, value)

class Plot:
    def __init__(self, args, tests):
        self.args = args
        # No display: save to a file
        if args.o == None and not os.environ.get("DISPLAY"):
            args.o = f"{args.command}-{'-'.join(tests)}.png"
        if args.o != None:
            matplotlib.use("Agg")
        import matplotlib.pyplot as pyplot
        self.plot = pyplot
        self.plot.figure(figsize=(9, 5.5))
        self.colors = self.plot.rcParams["axes.prop_cycle"].by_key()["color"]
        self.n_colors = 0
        self.xticks = set()

    def next_color(self):
        color = self.colors[self.n_colors % len(self.colors)]
        self.n_colors += 1
        return color

    def draw(self, legend, x, y, color, style):
        self.plot.plot(x, [v / 1e6 for v in y], color=color, linestyle=style,
            marker="o", label=legend)
        self.xticks.update(x)
        print(legend)
        for cpus, pps in zip(x, y):
            print(f"  {cpus:3d} cpu: {pps / 1e6:7.2f} mpps")

    def finish(self, title):
        plot = self.plot
        if self.n_colors == 0:
            sys.exit(f"No results with tags `{self.args.tags}`")
        plot.title(title)
        plot.xlabel("CPUs")
        plot.ylabel("mpps")
        plot.xticks(sorted(self.xticks))
        plot.xlim(left=min(self.xticks))
        if self.args.log:
            plot.yscale("log")
            # 1, 2 and 5 of each power of ten labeled, in plain numbers
            yaxis = plot.gca().yaxis
            yaxis.set_major_locator(matplotlib.ticker.LogLocator(
                subs=(1, 2, 5)))
            yaxis.set_major_formatter(
                matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
        else:
            plot.ylim(bottom=0)
        plot.grid(linestyle="dotted", which="both" if self.args.log else "major")
        plot.legend()
        plot.tight_layout()
        if self.args.o != None:
            plot.savefig(self.args.o)
            print(f"Saved {self.args.o}")
        else:
            plot.show()

def parse_tests(args):
    return [t.strip() for t in args.tests.split(",") if t.strip()]

def cmd_host_stack(db, args):
    git = find_git(db, args.commit)
    tests = parse_tests(args)
    p = Plot(args, tests)
    for test in tests:
        drivers = select_drivers(db, args.tags, test, git)
        if not drivers:
            print(f"{git[:8]}: no `{test}` results with tags `{args.tags}`")
        for driver in drivers:
            color = p.next_color()
            nic = driver.split("-", 1)[-1]
            suffix = f" ({driver})" if len(drivers) > 1 else ""
            p.draw(f"{test} gbtcp{suffix}",
                *select(db, args.tags, test, git, driver), color, "-")
            # The aio helloworld runs on gbtcp only
            x, y = select(db, args.tags, test, "", nic)
            if x:
                p.draw(f"{test} host-stack{suffix}", x, y, color, "--")
    p.finish(f"gbtcp {git[:8]} vs host-stack ({args.tags})")

def cmd_baseline(db, args):
    git = find_git(db, args.commit)
    base = find_baseline(db, args.baseline)
    if base == git:
        sys.exit(f"{git[:8]} is the baseline itself")
    tests = parse_tests(args)
    p = Plot(args, tests)
    for test in tests:
        drivers = select_drivers(db, args.tags, test, git)
        if not drivers:
            print(f"{git[:8]}: no `{test}` results with tags `{args.tags}`")
        for driver in drivers:
            color = p.next_color()
            suffix = f" ({driver})" if len(drivers) > 1 else ""
            p.draw(f"{test} {git[:8]}{suffix}",
                *select(db, args.tags, test, git, driver), color, "-")
            x, y = select(db, args.tags, test, base, driver)
            if x:
                p.draw(f"{test} {base[:8]}{suffix}", x, y, color, "--")
            else:
                print(f"Baseline {base[:8]}: no `{test}` results on {driver} "
                    f"with tags `{args.tags}`")
    p.finish(f"gbtcp {git[:8]} vs baseline {base[:8]} ({args.tags})")

def cmd_set_baseline(db, args):
    # A commit of this repository: its results may come later, CI's first
    # run of it
    try:
        git = subprocess.run(["git", "-C", singleton.rootdir, "rev-parse",
            "--verify", "--quiet", args.commit + "^{commit}"],
            capture_output=True, text=True, check=True).stdout.strip()
    except subprocess.CalledProcessError:
        sys.exit(f"`{args.commit}`: no such commit")
    db.set_baseline(git, args.name)
    print(f"{args.name}: {git}")

def cmd_show_baseline(db, args):
    for name, git, updated in db.get_baselines():
        print(f"{name}: {git} ({updated})")

def main():
    ap = argparse.ArgumentParser(description="Plot the benchmarks: pps by "
        "the number of cpus")
    sub = ap.add_subparsers(dest="command", required=True)

    def add_plot_args(p):
        p.add_argument("commit", help="gbtcp's commit, as stored by run.py "
            "(a prefix will do)")
        p.add_argument("--tests", default="nginx,server_epoll,server_aio",
            help="The tests, comma separated, a color each "
            "(default: %(default)s)")
        p.add_argument("--tags", default="trex,fast",
            help="The tags the tests ran with, as stored, without "
            "`host-stack` and `cpu-scaling` (default: %(default)s)")
        p.add_argument("--log", action="store_true",
            help="A logarithmic pps axis")
        p.add_argument("-o", metavar="file",
            help="Save to the file (png, svg, pdf, ...) instead of showing")

    p = sub.add_parser("host-stack", help="gbtcp against the host's stack")
    add_plot_args(p)
    p.set_defaults(fn=cmd_host_stack)

    p = sub.add_parser("baseline", help="gbtcp against a baseline commit")
    add_plot_args(p)
    p.add_argument("--baseline", default=DEFAULT_BASELINE,
        metavar="name|commit", help="A stored baseline or a commit "
        "(default: %(default)s)")
    p.set_defaults(fn=cmd_baseline)

    p = sub.add_parser("set-baseline", help="store a baseline commit")
    p.add_argument("commit")
    p.add_argument("--name", default=DEFAULT_BASELINE,
        help="(default: %(default)s)")
    p.set_defaults(fn=cmd_set_baseline)

    p = sub.add_parser("show-baseline", help="the stored baselines")
    p.set_defaults(fn=cmd_show_baseline)

    args = ap.parse_args()
    args.fn(Database(), args)

if __name__ == "__main__":
    sys.exit(main())
