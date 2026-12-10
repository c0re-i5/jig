# SPDX-License-Identifier: MIT
"""Generic SPI NOR flash (the W25Qxx command set).

The model is the part, not a board. It knows nothing about STM32. A bus
plugin calls ``select`` when chip select changes, ``transfer`` for every byte
clocked while the part is selected, and ``tick`` as instructions retire.

Commands (the opcode is the first byte after chip select falls):

====  ===============================  ======================================
0x9F  JEDEC ID                         manufacturer, type, capacity, repeating
0x90  manufacturer / device ID         24-bit address, then the pair
0xAB  release from power-down          3 dummy bytes, then the device ID
0xB9  power-down                       only 0xAB answers afterwards
0x05  read status register 1           bit 0 WIP, bit 1 WEL
0x35  read status register 2           stored value, 0 by default
0x06  write enable                     sets WEL when chip select rises
0x04  write disable                    clears WEL when chip select rises
0x03  read                             address, then a stream
0x0B  fast read                        address, one dummy byte, then a stream
0x02  page program                     bits only go 1 to 0, wraps inside the page
0x20  4 KiB sector erase               address needs to be complete
0xD8  64 KiB block erase               address needs to be complete
0xC7  chip erase                       also 0x60
====  ===============================  ======================================

State changes that real parts make when chip select rises (write enable,
program, erase) are applied at that edge. A program or erase without WEL set
is ignored. After a program or erase, WIP reads set and the part ignores
everything except the two status reads until it is done. WIP clears after
``busy_polls`` status reads that reported it, or after ``busy_instructions``
retired instructions, whichever comes first. A value of 0 for both means the
operation is instantaneous. The default is one status read and 2000
instructions.

Contents are a base image (erased 0xFF unless an image is given) plus a sparse
overlay of 4 KiB pages. A snapshot copies the overlay only, so a multi-megabyte
part stays cheap to snapshot between fuzz iterations.

Persistence is opt-in. With ``persist_path`` set, every program and erase is
also written to that file at the touched range. A snapshot restore does not
undo what already reached the file, so leave it off for fuzzing.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from rehost.errors import ConfigError

logger = logging.getLogger(__name__)

PAGE = 256
SECTOR = 4096
BLOCK = 65536
_OVERLAY_PAGE = SECTOR

_WIP = 0x01
_WEL = 0x02

_ERASE_SIZES = {0x20: SECTOR, 0xD8: BLOCK}


class SpiNor:
    """One SPI NOR part. Not memory mapped."""

    def __init__(
        self,
        *,
        name: str = "spi_nor",
        size: int,
        jedec_id: int = 0xEF4017,
        device_id: int | None = None,
        image: bytes | None = None,
        persist_path: str | os.PathLike[str] | None = None,
        address_bytes: int = 3,
        busy_polls: int = 1,
        busy_instructions: int = 2000,
    ) -> None:
        if size < SECTOR or size % SECTOR:
            raise ConfigError(f"{name}: size must be a multiple of {SECTOR} bytes, got {size}")
        if not 0 <= jedec_id <= 0xFFFFFF:
            raise ConfigError(f"{name}: jedec_id must fit in 24 bits")
        if address_bytes not in (3, 4):
            raise ConfigError(f"{name}: address_bytes must be 3 or 4")
        if busy_polls < 0 or busy_instructions < 0:
            raise ConfigError(f"{name}: busy_polls and busy_instructions must not be negative")
        self.name = name
        self.size = size
        self.jedec_id = jedec_id
        self.device_id = (jedec_id & 0xFF) if device_id is None else device_id & 0xFF
        self.address_bytes = address_bytes
        self.busy_polls = busy_polls
        self.busy_instructions = busy_instructions
        if image is not None and len(image) > size:
            raise ConfigError(f"{name}: image is {len(image)} bytes and the part is {size}")
        self._base = bytes(image) if image is not None else b""
        self._overlay: dict[int, bytearray] = {}
        self.persist_path = Path(persist_path) if persist_path is not None else None
        if self.persist_path is not None:
            self._prepare_persist_file()
        # Bus state.
        self.selected = False
        self.sr2 = 0
        self.wel = False
        self.busy = False
        self._busy_reads = 0
        self._busy_left = 0
        self.powered_down = False
        self._reset_command()

    # --- contents -----------------------------------------------------------------

    def _byte(self, address: int) -> int:
        page = self._overlay.get(address // _OVERLAY_PAGE)
        if page is not None:
            return page[address % _OVERLAY_PAGE]
        if address < len(self._base):
            return self._base[address]
        return 0xFF

    def read_bytes(self, address: int, length: int) -> bytes:
        """Contents for a test or a debugger. No side effects."""
        return bytes(self._byte((address + i) % self.size) for i in range(length))

    def _page_for_write(self, address: int) -> bytearray:
        index = address // _OVERLAY_PAGE
        page = self._overlay.get(index)
        if page is None:
            start = index * _OVERLAY_PAGE
            chunk = self._base[start : start + _OVERLAY_PAGE]
            page = bytearray(chunk) + bytearray(b"\xff" * (_OVERLAY_PAGE - len(chunk)))
            self._overlay[index] = page
        return page

    def _program(self, address: int, byte: int) -> None:
        page = self._page_for_write(address)
        page[address % _OVERLAY_PAGE] &= byte

    def _erase(self, start: int, length: int) -> None:
        end = min(start + length, self.size)
        for index in range(start // _OVERLAY_PAGE, (end + _OVERLAY_PAGE - 1) // _OVERLAY_PAGE):
            self._overlay[index] = bytearray(b"\xff" * _OVERLAY_PAGE)

    # --- persistence --------------------------------------------------------------

    def _prepare_persist_file(self) -> None:
        assert self.persist_path is not None
        if not self.persist_path.exists():
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            self.persist_path.write_bytes(bytes(self._base).ljust(self.size, b"\xff"))
        elif self.persist_path.stat().st_size < self.size:
            with self.persist_path.open("r+b") as handle:
                handle.seek(0, os.SEEK_END)
                handle.write(b"\xff" * (self.size - handle.tell()))

    def _persist(self, start: int, length: int) -> None:
        if self.persist_path is None:
            return
        data = self.read_bytes(start, length)
        with self.persist_path.open("r+b") as handle:
            handle.seek(start)
            handle.write(data)

    # --- bus ----------------------------------------------------------------------

    def _reset_command(self) -> None:
        self._cmd: int | None = None
        self._addr = 0
        self._addr_left = 0
        self._dummy_left = 0
        self._count = 0
        self._program_buf: dict[int, int] = {}
        self._program_base = 0
        self._pending_wel: bool | None = None

    def select(self, level: int) -> None:
        """Chip select changed. ``level`` is the pin level, so 0 selects the part."""
        selected = not level
        if selected == self.selected:
            return
        self.selected = selected
        if selected:
            self._reset_command()
        else:
            self._commit()
            self._reset_command()

    def tick(self, steps: int) -> None:
        if self.busy and self.busy_instructions:
            self._busy_left -= steps
            if self._busy_left <= 0:
                self.busy = False

    def _start_busy(self) -> None:
        if not self.busy_polls and not self.busy_instructions:
            return
        self.busy = True
        self._busy_reads = self.busy_polls
        self._busy_left = self.busy_instructions

    def _status(self) -> int:
        value = _WEL if self.wel else 0
        if self.busy:
            value |= _WIP
            if self.busy_polls:
                self._busy_reads -= 1
                if self._busy_reads <= 0:
                    self.busy = False
        return value

    def transfer(self, byte: int) -> int:
        """Clock one byte while selected. Returns what the part drives on MISO."""
        byte &= 0xFF
        if self._cmd is None:
            return self._opcode(byte)
        cmd = self._cmd
        if self.powered_down and cmd != 0xAB:
            return 0xFF
        if self.busy and cmd not in (0x05, 0x35):
            return 0xFF
        if cmd in (0x03, 0x0B, 0x02, 0x20, 0xD8, 0x90) and self._addr_left:
            self._addr = (self._addr << 8) | byte
            self._addr_left -= 1
            if self._addr_left == 0:
                self._addr_done()
            return 0xFF
        if cmd == 0x0B and self._dummy_left:
            self._dummy_left -= 1
            return 0xFF
        if cmd in (0x03, 0x0B):
            value = self._byte(self._addr % self.size)
            self._addr = (self._addr + 1) % self.size
            return value
        if cmd == 0x02:
            self._program_buf[self._program_base + (self._addr & (PAGE - 1))] = byte
            self._addr = (self._addr & ~(PAGE - 1)) | ((self._addr + 1) & (PAGE - 1))
            return 0xFF
        if cmd == 0x9F:
            value = (self.jedec_id >> (8 * (2 - self._count % 3))) & 0xFF
            self._count += 1
            return value
        if cmd == 0x05:
            return self._status()
        if cmd == 0x35:
            return self.sr2
        if cmd == 0x90:
            order = ((self._addr & 1) + self._count) & 1
            self._count += 1
            return self.device_id if order else (self.jedec_id >> 16) & 0xFF
        if cmd == 0xAB:
            if self._dummy_left:
                self._dummy_left -= 1
                return 0xFF
            return self.device_id
        return 0xFF

    def _opcode(self, byte: int) -> int:
        self._cmd = byte
        self._count = 0
        if self.powered_down and byte != 0xAB:
            return 0xFF
        if byte in (0x03, 0x0B, 0x02, 0x20, 0xD8):
            self._addr_left = self.address_bytes
            self._addr = 0
            if byte == 0x0B:
                self._dummy_left = 1
        elif byte == 0x90:
            self._addr_left = 3
            self._addr = 0
        elif byte == 0xAB:
            self._dummy_left = 3
        elif byte in (0x9F, 0x05, 0x35, 0x06, 0x04, 0xC7, 0x60, 0xB9):
            pass
        else:
            logger.debug("%s: unsupported opcode %#04x ignored", self.name, byte)
        return 0xFF

    def _addr_done(self) -> None:
        if self._cmd == 0x02:
            self._program_base = (self._addr % self.size) & ~(PAGE - 1)
            self._addr = self._addr % self.size

    def _commit(self) -> None:
        """Apply what chip select rising does."""
        cmd = self._cmd
        if cmd is None:
            return
        if cmd == 0xAB:
            self.powered_down = False
            return
        if self.powered_down:
            return
        if cmd == 0xB9:
            self.powered_down = True
            return
        # The part ignores everything but status reads while it is busy.
        if self.busy and cmd not in (0x05, 0x35):
            return
        if cmd == 0x06:
            self.wel = True
        elif cmd == 0x04:
            self.wel = False
        elif cmd == 0x02 and self.wel and self._addr_left == 0 and self._program_buf:
            low = min(self._program_buf)
            high = max(self._program_buf)
            for address, value in self._program_buf.items():
                self._program(address, value)
            self._persist(low, high - low + 1)
            self.wel = False
            self._start_busy()
        elif cmd in _ERASE_SIZES and self.wel and self._addr_left == 0:
            length = _ERASE_SIZES[cmd]
            start = (self._addr % self.size) & ~(length - 1)
            self._erase(start, length)
            self._persist(start, min(length, self.size - start))
            self.wel = False
            self._start_busy()
        elif cmd in (0xC7, 0x60) and self.wel:
            self._erase(0, self.size)
            self._persist(0, self.size)
            self.wel = False
            self._start_busy()

    # --- snapshot -----------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "overlay": {str(index): bytes(page) for index, page in self._overlay.items()},
            "selected": self.selected,
            "wel": self.wel,
            "busy": self.busy,
            "busy_reads": self._busy_reads,
            "busy_left": self._busy_left,
            "powered_down": self.powered_down,
            "sr2": self.sr2,
            "cmd": self._cmd,
            "addr": self._addr,
            "addr_left": self._addr_left,
            "dummy_left": self._dummy_left,
            "count": self._count,
            "program_base": self._program_base,
            "program_buf": {str(address): value for address, value in self._program_buf.items()},
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self._overlay = {
            int(index): bytearray(page) for index, page in dict(state.get("overlay", {})).items()
        }
        self.selected = bool(state.get("selected", False))
        self.wel = bool(state.get("wel", False))
        self.busy = bool(state.get("busy", False))
        self._busy_reads = int(state.get("busy_reads", 0))
        self._busy_left = int(state.get("busy_left", 0))
        self.powered_down = bool(state.get("powered_down", False))
        self.sr2 = int(state.get("sr2", 0))
        self._reset_command()
        cmd = state.get("cmd")
        self._cmd = None if cmd is None else int(cmd)
        self._addr = int(state.get("addr", 0))
        self._addr_left = int(state.get("addr_left", 0))
        self._dummy_left = int(state.get("dummy_left", 0))
        self._count = int(state.get("count", 0))
        self._program_base = int(state.get("program_base", 0))
        self._program_buf = {int(a): int(v) for a, v in dict(state.get("program_buf", {})).items()}
