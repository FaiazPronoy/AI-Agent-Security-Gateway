"""Fail if any tracked text file contains an en dash or an em dash.

Usage: python scripts/check_dashes.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

DASHES = (chr(0x2013), chr(0x2014))  # en dash, em dash


def main() -> int:
    files = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True  # noqa: S607
    ).stdout.splitlines()
    found = []
    for name in files:
        try:
            text = Path(name).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if any(dash in line for dash in DASHES):
                found.append(f"{name}:{number}")
    for place in found:
        print(place)
    print(f"{len(found)} line(s) with a long dash")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
