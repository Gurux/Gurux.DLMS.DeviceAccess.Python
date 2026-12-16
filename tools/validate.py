# --------------------------------------------------------------------------
# Gurux Ltd
#
# Copyright (c) Gurux Ltd.
#
# This file is part of Gurux Device Framework.
#
# Commit: $Format:%H$
# Date:   $Format:%cI$
#
# This software is available under either of the following licenses:
#
# 1. GNU General Public License, version 2 only (GPL-2.0-only).
#    See the LICENSE file included with this distribution.
#
# 2. A commercial license granted by Gurux Ltd under a separate written
#    agreement. Use under this option requires a valid commercial license
#    and is governed by the terms of that agreement.
#
# If you have not obtained a commercial license from Gurux Ltd,
# use of this software is governed by GPL-2.0-only.
#
# Commercial licensing: https://www.gurux.fi/
#
# SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
# --------------------------------------------------------------------------

"""Run tests using isolated copies of the explicitly selected Gurux dependencies."""

import argparse
import compileall
import shutil
import sys
import unittest
from pathlib import Path


def main() -> int:
    """Stage Common casing corrections, compile maintained sources and run tests.

    The dependency source trees are read-only inputs. Only .validation/common
    within this project is written. Returns a conventional process exit status.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--common", required=True, type=Path)
    parser.add_argument("--dlms", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    staged = root / ".validation/common/gurux_common"
    shutil.copytree(
        args.common / "gurux_common",
        staged,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    for old, new in [("Handshake.py", "handshake.py"), ("Parity.py", "parity.py")]:
        source = staged / "io" / old
        if source.exists():
            temporary = staged / "io" / ("staging_" + new)
            source.rename(temporary)
            temporary.rename(staged / "io" / new)
    sys.path[:0] = [
        str(root),
        str(staged.parent),
        str(args.dlms.resolve()),
        str(root / "tests"),
    ]
    compiled = all(
        compileall.compile_dir(str(root / name), quiet=1)
        for name in ("gurux_dlms_device_access", "tests", "tools", "examples")
    )
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if compiled and result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
