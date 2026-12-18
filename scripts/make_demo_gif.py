"""Build docs/media/agentgw-demo.gif from real dashboard screenshots.

Usage: python scripts/make_demo_gif.py FRAME_DIR OUTPUT.gif
Needs Pillow, which is a one-off tool and not an AgentGW dependency.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image

HOLD_MS = 2600
WIDTH = 880


def main(frames_dir: Path, output: Path) -> None:
    paths = sorted(frames_dir.glob("frame-*.png"))
    if not paths:
        raise SystemExit(f"no frames in {frames_dir}")
    frames = []
    for path in paths:
        with Image.open(path) as image:
            rgb = image.convert("RGB")
        height = round(rgb.height * WIDTH / rgb.width)
        frames.append(
            rgb.resize((WIDTH, height), Image.Resampling.LANCZOS).quantize(
                colors=96, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE
            )
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        output, save_all=True, append_images=frames[1:], duration=HOLD_MS, loop=0, optimize=True
    )
    print(f"{output}: {len(frames)} frames, {output.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
