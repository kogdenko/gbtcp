#!/usr/bin/env python3

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
        "..", "py"))

from gbtcp import netmap


def main():
    parser = argparse.ArgumentParser(description=__doc__,
            formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-f", "--force", action="store_true",
            help="reload the modules that are already loaded, e.g. after "
            "a rebuild")
    parser.add_argument("build", nargs="?", default=netmap.BUILD_DIR,
            help="netmap build directory (default: %(default)s)")
    args = parser.parse_args()

    try:
        modules = netmap.load(args.build, args.force, log=print)
    except netmap.Error as e:
        print(e, file=sys.stderr)
        return 1
    print("Loaded:")
    for name in modules:
        print("  " + name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
