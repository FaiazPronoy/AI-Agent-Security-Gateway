"""Metadata attached to every published result, so each number can be traced and rerun."""

from __future__ import annotations

import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _git(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(root), *args],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def run_metadata(*, seed: int | None, model: str, root: Path | None = None) -> dict[str, Any]:
    base = root or Path(__file__).resolve().parent.parent
    status = _git(base, "status", "--porcelain")
    return {
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
        "machine": {
            "system": platform.system(),
            "release": platform.release(),
            "processor": platform.processor(),
            "python": platform.python_version(),
        },
        "model": model,
        "seed": seed,
        "commit": _git(base, "rev-parse", "HEAD"),
        "dirty": bool(status) if status is not None else None,
    }
