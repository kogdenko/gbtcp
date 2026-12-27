# SPDX-License-Identifier: LGPL-2.1-only
"""The local TRex of scripts/trex_build.py: the `trex` tester of the tests.

TRex isn't packaged. scripts/trex_build.py unpacks it in trex/ of the source
tree, the tests and test/e2e_server.py use it from there unless --trex
names another directory.
"""

import os

ROOTDIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
TREX_DIR = os.path.join(ROOTDIR, "trex")
DEFAULT_VERSION = "v3.08"


def is_built(trex_dir=TREX_DIR):
    return os.path.isfile(os.path.join(trex_dir, "t-rex-64"))


# The TRex directory to use by default: the local one if it's there
def default_dir():
    return TREX_DIR if is_built() else None
