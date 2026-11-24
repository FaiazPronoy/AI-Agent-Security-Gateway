"""Placeholder replaced in M8."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI


def create_api(state: Path) -> FastAPI:
    return FastAPI(title=f"Dhal ({state.name})")
