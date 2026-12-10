# SPDX-License-Identifier: MIT
"""Watch an LCD live file and redraw the screen in a terminal as frames change.

    python -m rehost.lcd_view lcd.live            follow the newest frame (a "latest frame" file)
    python -m rehost.lcd_view lcd.log --replay    play every frame of a live log, one after another
    python -m rehost.lcd_view lcd.live --once     print the newest frame and exit

Only the standard library is used: no GUI, no Pillow. It redraws in place with ANSI home and clear, and works over SSH.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

from rehost.devices.st7567 import parse_live_frames

HOME_CLEAR = "\x1b[H\x1b[2J"


def read_frames(path: Path) -> list[tuple[int, str, str]]:
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    return parse_live_frames(data)


def render(frame: tuple[int, str, str] | None, *, waiting: str = "", clear: bool = True) -> str:
    head = HOME_CLEAR if clear else ""
    if frame is None:
        return head + (waiting or "waiting for the first LCD frame ...") + "\n"
    number, stamp, body = frame
    return f"{head}LCD frame {number}  {stamp}\n{body}\n"


def follow(path: Path, out: Any, *, interval: float = 0.2, once: bool = False, replay: bool = False,
           delay: float = 1.0, clear: bool = True, max_polls: int | None = None) -> int:
    """Poll ``path`` and print each new frame. Returns the number of frames printed."""
    shown: tuple[int, str, str] | None = None
    printed = 0
    replayed = 0
    polls = 0
    out.write(render(None, clear=clear))
    out.flush()
    while True:
        frames = read_frames(path)
        if replay:
            fresh = frames[replayed:]
            for frame in fresh:
                out.write(render(frame, clear=clear))
                out.flush()
                printed += 1
                if delay > 0 and frame is not fresh[-1]:
                    time.sleep(delay)
            replayed = len(frames)
        elif frames and frames[-1] != shown:
            shown = frames[-1]
            out.write(render(shown, clear=clear))
            out.flush()
            printed += 1
        if once:
            return printed
        polls += 1
        if max_polls is not None and polls >= max_polls:
            return printed
        time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m rehost.lcd_view", description="Show an emulated LCD live in a terminal.")
    ap.add_argument("path", help="the live file or live log written by the LCD model (board-file live: or live_log:)")
    ap.add_argument("--once", action="store_true", help="print the newest frame and exit")
    ap.add_argument("--replay", action="store_true", help="play every frame of a live log in order, then keep following")
    ap.add_argument("--interval", type=float, default=0.2, help="seconds between checks of the file (default 0.2)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between frames when replaying (default 1.0)")
    ap.add_argument("--no-clear", action="store_true", help="do not send ANSI clear and home; print frames one after another")
    a = ap.parse_args(argv)
    try:
        follow(Path(a.path), sys.stdout, interval=a.interval, once=a.once, replay=a.replay, delay=a.delay,
               clear=not a.no_clear)
    except KeyboardInterrupt:
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
