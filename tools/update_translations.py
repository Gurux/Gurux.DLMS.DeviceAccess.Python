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

"""Extract package-local gettext literals into a distributable English template."""

import ast
import json
from pathlib import Path


def main() -> int:
    """Write a deterministic POT catalog from literal gettext calls.

    Nonliteral calls are rejected so translatable messages remain extractable.
    Named formatting placeholders stay in complete messages for translators.
    """
    root = Path(__file__).resolve().parents[1] / "gurux_dlms_device_access"
    messages = set()
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_"
            ):
                if (
                    not node.args
                    or not isinstance(node.args[0], ast.Constant)
                    or not isinstance(node.args[0].value, str)
                ):
                    raise ValueError(
                        f"{path}:{node.lineno}: gettext requires a literal"
                    )
                messages.add(node.args[0].value)
    target = root / "locale/gurux_dlms_device_access.pot"
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Gurux DeviceAccess English message template.",
        'msgid ""',
        'msgstr ""',
        '"Content-Type: text/plain; charset=UTF-8\\n"',
        '"MIME-Version: 1.0\\n"',
        '"Content-Transfer-Encoding: 8bit\\n"',
        "",
    ]
    for message in sorted(messages):
        if "{" in message:
            lines.append("#, python-brace-format")
        lines.extend(
            ["msgid " + json.dumps(message, ensure_ascii=False), 'msgstr ""', ""]
        )
    target.write_text("\n".join(lines), encoding="utf-8", newline="\r\n")
    print(f"Extracted {len(messages)} messages into {target.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
