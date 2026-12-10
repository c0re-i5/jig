# SPDX-License-Identifier: MIT
"""Generic ST7567 / ST7565 / UC1701-style 128x64 monochrome graphic LCD controller.

The model is the part, not a board. It knows nothing about STM32. A bus
plugin (or a bit-banged GPIO link) calls ``select`` when chip select changes,
``set_a0`` when the A0/RS (DC) pin changes, ``set_reset`` for the reset pin,
and ``transfer`` for every byte. The part never answers on MISO, so
``transfer`` returns 0xFF.

What it does
------------
* A0 low: the byte is a command. A0 high: the byte is display data.
* Page mode: ``ram[page][column]``, one byte per column, bit 0 on top. Pages
  0..7 are the 64 lines, page 8 is the icon line of the ST7567/ST7565 (kept,
  not drawn). The column address increments after every data byte and stops at
  the last column (it does not wrap). Reading is not supported (no MISO).
* Commands: display on/off (0xAE/0xAF), start line (0x40..0x7F), page address
  (0xB0..0xB8), column address high and low (0x10..0x1F, 0x00..0x0F), ADC
  select (0xA0/0xA1), common output direction (0xC0..0xCF, bit 3), normal and
  reverse (0xA6/0xA7), all points on (0xA4/0xA5), bias (0xA2/0xA3), power
  control (0x28..0x2F), regulator ratio (0x20..0x27), electronic volume
  (0x81 + value), booster ratio (0xF8 + value), static indicator (0xAC + value,
  0xAD), read-modify-write (0xE0/0xEE), reset (0xE2) and NOP (0xE3). Anything
  else is counted in ``unknown_commands`` and ignored.
* The reset pin is active low. A low level puts every register back to its
  power-up value (display off, start line 0, ADC and SHL normal, volume 0x20).
  The 0xE2 command does the same but is not blocked by CS. The RAM contents are
  kept, like the real part.
* ``snapshot()`` returns the display RAM; ``pixels()`` returns what the glass
  shows (ADC, SHL, start line, reverse, all-on and display-off applied);
  ``png()`` / ``save_png()`` encode that as a PNG (no dependencies, zlib only);
  ``text()`` renders it for a terminal with Unicode half blocks.
* A "frame" is counted when CS rises after data was written to the last page.
  With ``dump_dir`` set, a PNG is written for each frame whose picture differs
  from the last dumped one, up to ``dump_max`` files.

Panel wiring is not part of the controller: ``com0`` says whether COM0 is the
top row (``"top"``, the datasheet picture) or the bottom row (``"bottom"``, how
the DOGM128 / MINI12864 style modules are wired, so that 0xC8 is upright).
``column_offset`` is the first visible segment (4 on a 128 wide glass behind a
132 column ST7565 when ADC is reversed).
"""

from __future__ import annotations

import os
import struct
import time
import zlib
from pathlib import Path
from typing import Any

RAM_COLUMNS = 132
RAM_PAGES = 9  # 8 pages of lines plus the icon line

_VARIANTS = {"st7567", "st7565", "uc1701"}
_POWER_UP_VOLUME = 0x20


LIVE_HEADER = "@@LCD frame "
LIVE_END = "@@END"


def write_live_frame(path: str | os.PathLike[str], text: str, number: int, stamp: str, *, log: bool = False) -> None:
    """Write one screen to ``path`` for a viewer.

    With ``log`` false the file holds only the newest frame and is replaced atomically (write a temp file, rename),
    so a reader never sees half a frame. With ``log`` true frames are appended, which keeps the whole history.
    Each frame is a header line ``@@LCD frame N HH:MM:SS``, the picture, and ``@@END``.
    """
    block = f"{LIVE_HEADER}{number} {stamp}\n{text}\n{LIVE_END}\n"
    path = Path(path)
    if path.parent != Path("."):
        path.parent.mkdir(parents=True, exist_ok=True)
    if log:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(block)
        return
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(block, encoding="utf-8")
    os.replace(tmp, path)


def parse_live_frames(data: str) -> list[tuple[int, str, str]]:
    """The complete frames in a live file or log: ``(number, stamp, picture)``. A frame that is still being written is left out."""
    frames: list[tuple[int, str, str]] = []
    pos = 0
    while True:
        start = data.find(LIVE_HEADER, pos)
        if start < 0 or (start > 0 and data[start - 1] != "\n"):
            if start < 0:
                break
            pos = start + 1
            continue
        end = data.find("\n" + LIVE_END, start)
        if end < 0:
            break
        head, _, body = data[start:end].partition("\n")
        parts = head[len(LIVE_HEADER):].split(" ", 1)
        try:
            number = int(parts[0])
        except ValueError:
            number = 0
        frames.append((number, parts[1] if len(parts) > 1 else "", body))
        pos = end + 1
    return frames


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    body = kind + payload
    return struct.pack(">I", len(payload)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def encode_png(rows: list[list[int]], *, scale: int = 1, on: tuple[int, int, int] = (255, 255, 255),
               off: tuple[int, int, int] = (16, 32, 96), border: int = 0) -> bytes:
    """A truecolor PNG of ``rows`` (lists of 0/1), each pixel ``scale`` by ``scale``, with an optional ``off`` border."""
    height = len(rows)
    width = len(rows[0]) if rows else 0
    out_w = (width * scale) + 2 * border * scale
    pad = bytes(off) * (border * scale)
    raw = bytearray()
    blank = b"\x00" + bytes(off) * out_w
    for _ in range(border * scale):
        raw += blank
    for row in rows:
        line = bytearray(b"\x00")
        line += pad
        for value in row:
            line += (bytes(on) if value else bytes(off)) * scale
        line += pad
        raw += bytes(line) * scale
    for _ in range(border * scale):
        raw += blank
    out_h = height * scale + 2 * border * scale
    header = struct.pack(">IIBBBBB", out_w, out_h, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + _png_chunk(b"IEND", b"")
    )


class St7567:
    """A 128x64 page-mode monochrome LCD controller on a SPI-style write-only bus."""

    def __init__(
        self,
        *,
        name: str = "lcd",
        width: int = 128,
        height: int = 64,
        variant: str = "st7567",
        column_offset: int = 0,
        com0: str = "top",
        dump_dir: str | os.PathLike[str] | None = None,
        dump_max: int = 20,
        live_path: str | os.PathLike[str] | None = None,
        live_log: bool = False,
        on_frame: Any = None,
    ) -> None:
        if variant not in _VARIANTS:
            raise ValueError(f"variant must be one of {sorted(_VARIANTS)}")
        if not 8 <= width <= RAM_COLUMNS:
            raise ValueError(f"width must be 8..{RAM_COLUMNS}")
        if height % 8 or not 8 <= height <= 64:
            raise ValueError("height must be a multiple of 8, at most 64")
        if not 0 <= column_offset <= RAM_COLUMNS - width:
            raise ValueError(f"column_offset must be 0..{RAM_COLUMNS - width}")
        if com0 not in ("top", "bottom"):
            raise ValueError("com0 must be 'top' or 'bottom'")
        self.name = name
        self.width = width
        self.height = height
        self.variant = variant
        self.column_offset = column_offset
        self.com0 = com0
        self.dump_dir = Path(dump_dir) if dump_dir is not None else None
        self.dump_max = dump_max
        self.live_path = Path(live_path) if live_path is not None else None
        self.live_log = live_log
        self.on_frame = on_frame
        self.live_frames = 0
        self.ram = [bytearray(RAM_COLUMNS) for _ in range(RAM_PAGES)]
        self.selected = False
        self.a0 = 0
        self.reset_level = 1
        self.frames = 0
        self.frames_dumped = 0
        self.dumped_files: list[str] = []
        self.commands = 0
        self.data_bytes = 0
        self.resets = 0
        self.unknown_commands: dict[int, int] = {}
        self._last_dump: bytes | None = None
        self._wrote_last_page = False
        self._reset_registers()

    # -- bus side -------------------------------------------------------------------------------

    def _reset_registers(self) -> None:
        self.display_on = False
        self.all_on = False
        self.reverse = False
        self.adc_reverse = False
        self.shl_reverse = False
        self.start_line = 0
        self.page_address = 0
        self.column_address = 0
        self.bias = 0
        self.power = 0
        self.regulator = 0
        self.volume = _POWER_UP_VOLUME
        self.booster = 0
        self.indicator = 0
        self.rmw = False
        self._rmw_column = 0
        self._pending: int | None = None

    def select(self, level: int) -> None:
        """Chip select changed. ``level`` is the pin level, so 0 selects the part."""
        selected = not level
        if selected == self.selected:
            return
        self.selected = selected
        if not selected:
            self._pending = None
            if self._wrote_last_page:
                self._wrote_last_page = False
                self._frame_done()

    def set_a0(self, level: int) -> None:
        """The A0/RS (DC) pin: low is a command byte, high is display data."""
        self.a0 = 1 if level else 0

    def set_reset(self, level: int) -> None:
        """The reset pin, active low. The falling edge resets the registers."""
        level = 1 if level else 0
        if level == 0 and self.reset_level == 1:
            self._hardware_reset()
        self.reset_level = level

    def _hardware_reset(self) -> None:
        self.resets += 1
        self._reset_registers()

    def tick(self, steps: int) -> None:
        return None

    def transfer(self, byte: int) -> int:
        byte &= 0xFF
        if not self.selected or self.reset_level == 0:
            return 0xFF
        if self.a0:
            self._data(byte)
        else:
            self._command(byte)
        return 0xFF

    # -- controller -----------------------------------------------------------------------------

    def _data(self, byte: int) -> None:
        self.data_bytes += 1
        if self.page_address < RAM_PAGES:
            self.ram[self.page_address][self.column_address] = byte
            if self.page_address == self.height // 8 - 1:
                self._wrote_last_page = True
        if self.column_address < RAM_COLUMNS - 1:
            self.column_address += 1

    def _command(self, byte: int) -> None:
        self.commands += 1
        pending, self._pending = self._pending, None
        if pending is not None:
            if pending == 0x81:
                self.volume = byte & 0x3F
            elif pending == 0xF8:
                self.booster = byte & 0x03
            elif pending == 0xAC:
                self.indicator = byte & 0x03
            return
        if byte & 0xF0 == 0x00:
            self.column_address = (self.column_address & 0xF0) | (byte & 0x0F)
        elif byte & 0xF0 == 0x10:
            self.column_address = (self.column_address & 0x0F) | ((byte & 0x0F) << 4)
            self.column_address = min(self.column_address, RAM_COLUMNS - 1)
        elif byte & 0xF8 == 0x20:
            self.regulator = byte & 0x07
        elif byte & 0xF8 == 0x28:
            self.power = byte & 0x07
        elif 0x40 <= byte <= 0x7F:
            self.start_line = byte & 0x3F
        elif byte == 0x81 or byte == 0xF8 or byte == 0xAC:
            self._pending = byte
        elif byte == 0xAD:
            self.indicator = 0
        elif byte in (0xA0, 0xA1):
            self.adc_reverse = bool(byte & 1)
        elif byte in (0xA2, 0xA3):
            self.bias = byte & 1
        elif byte in (0xA4, 0xA5):
            self.all_on = bool(byte & 1)
        elif byte in (0xA6, 0xA7):
            self.reverse = bool(byte & 1)
        elif byte in (0xAE, 0xAF):
            self.display_on = bool(byte & 1)
        elif 0xB0 <= byte <= 0xB8:
            self.page_address = byte & 0x0F
        elif byte & 0xF0 == 0xC0:
            self.shl_reverse = bool(byte & 0x08)
        elif byte == 0xE0:
            self.rmw = True
            self._rmw_column = self.column_address
        elif byte == 0xEE:
            self.rmw = False
            self.column_address = self._rmw_column
        elif byte == 0xE2:
            self._hardware_reset()
            self.resets -= 1  # a soft reset is not a pin reset
        elif byte == 0xE3:
            pass
        else:
            self.unknown_commands[byte] = self.unknown_commands.get(byte, 0) + 1

    # -- reading the screen ---------------------------------------------------------------------

    def page(self, index: int) -> bytearray:
        """The raw bytes of display RAM page ``index``, one per column (bit 0 is the top line of the page)."""
        return self.ram[index]

    def snapshot(self) -> bytes:
        """The whole display RAM (9 pages of 132 columns), page after page."""
        return b"".join(bytes(page) for page in self.ram)

    def pixels(self) -> list[list[int]]:
        """What the glass shows: ``height`` rows of ``width`` 0/1 values (1 is a dark/lit pixel)."""
        if not self.display_on:
            return [[0] * self.width for _ in range(self.height)]
        if self.all_on:
            return [[1] * self.width for _ in range(self.height)]
        rows: list[list[int]] = []
        for y in range(self.height):
            com = y if self.com0 == "top" else self.height - 1 - y
            line = (self.height - 1 - com) if self.shl_reverse else com
            ram_line = (line + self.start_line) % self.height
            page, bit = divmod(ram_line, 8)
            row = []
            for x in range(self.width):
                segment = x + self.column_offset
                column = (RAM_COLUMNS - 1 - segment) if self.adc_reverse else segment
                value = (self.ram[page][column] >> bit) & 1
                row.append(value ^ 1 if self.reverse else value)
            rows.append(row)
        return rows

    def png(self, *, scale: int = 4, on: tuple[int, int, int] = (255, 255, 255),
            off: tuple[int, int, int] = (16, 32, 96), border: int = 2) -> bytes:
        return encode_png(self.pixels(), scale=scale, on=on, off=off, border=border)

    def save_png(self, path: str | os.PathLike[str], **kwargs: Any) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(self.png(**kwargs))
        return out

    def text(self, *, border: bool = True) -> str:
        """The screen for a terminal: two pixel rows per text row, drawn with Unicode half blocks."""
        rows = self.pixels()
        lines = []
        glyph = {(0, 0): " ", (1, 0): "\u2580", (0, 1): "\u2584", (1, 1): "\u2588"}
        for y in range(0, len(rows), 2):
            top = rows[y]
            bottom = rows[y + 1] if y + 1 < len(rows) else [0] * len(top)
            lines.append("".join(glyph[(a, b)] for a, b in zip(top, bottom)))
        if border:
            bar = "+" + "-" * self.width + "+"
            lines = [bar] + ["|" + line + "|" for line in lines] + [bar]
        return "\n".join(lines)

    # -- frames ---------------------------------------------------------------------------------

    def _frame_done(self) -> None:
        self.frames += 1
        picture = repr(self.pixels()).encode()
        if picture == self._last_dump:
            return
        self._last_dump = picture
        self.live_frames += 1
        if self.live_path is not None:
            write_live_frame(self.live_path, self.text(), self.live_frames, time.strftime("%H:%M:%S"), log=self.live_log)
        if self.on_frame is not None:
            self.on_frame(self, self.live_frames)
        if self.dump_dir is None or self.frames_dumped >= self.dump_max:
            return
        self.frames_dumped += 1
        path = self.dump_dir / f"frame_{self.frames_dumped:04d}.png"
        self.save_png(path)
        self.dumped_files.append(str(path))

    # -- snapshot -------------------------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "ram": [bytes(page) for page in self.ram],
            "selected": self.selected,
            "a0": self.a0,
            "reset_level": self.reset_level,
            "regs": {
                key: getattr(self, key)
                for key in (
                    "display_on", "all_on", "reverse", "adc_reverse", "shl_reverse", "start_line", "page_address",
                    "column_address", "bias", "power", "regulator", "volume", "booster", "indicator", "rmw",
                )
            },
            "pending": self._pending,
            "wrote_last_page": self._wrote_last_page,
            "counts": {"frames": self.frames, "commands": self.commands, "data": self.data_bytes, "resets": self.resets},
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.ram = [bytearray(page) for page in state["ram"]]
        self.selected = bool(state.get("selected", False))
        self.a0 = int(state.get("a0", 0))
        self.reset_level = int(state.get("reset_level", 1))
        for key, value in dict(state.get("regs", {})).items():
            setattr(self, key, value)
        self._pending = state.get("pending")
        self._wrote_last_page = bool(state.get("wrote_last_page", False))
        counts = dict(state.get("counts", {}))
        self.frames = int(counts.get("frames", 0))
        self.commands = int(counts.get("commands", 0))
        self.data_bytes = int(counts.get("data", 0))
        self.resets = int(counts.get("resets", 0))
