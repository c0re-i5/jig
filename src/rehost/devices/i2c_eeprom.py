# SPDX-License-Identifier: MIT
"""A 24Cxx-style I2C EEPROM (24C02, 24C32, 24C256, ...).

The part is a slave on an I2C bus. The bus plugin (``stm32_i2c``) calls
:meth:`I2cEeprom.address` when a START is followed by an address byte, then
:meth:`write_byte` or :meth:`read_byte` for every data byte, and
:meth:`stop` for a STOP.

What the part does, as in the Microchip 24Cxx datasheets:

- A write transaction is the address bytes (one or two) followed by data.
  The data is held in a page buffer until the STOP. It is then written, and
  the bytes of one page wrap around inside that page if the master sends more
  than a page (only the last page's worth of bytes survives).
- A read transaction returns bytes from the current address pointer. The
  pointer auto-increments after every read and wraps at the end of the array.
- A write transaction that carries only the address bytes (a "dummy write")
  sets the pointer, so a repeated START and a read give a random read.
- On a STOP after data was received the part starts its internal write cycle
  (tWR). It does not acknowledge its own address until the cycle ends, which
  is what acknowledge polling relies on. The cycle lasts ``write_cycle_polls``
  address attempts or ``write_cycle_instructions`` retired instructions,
  whichever is set. Both default to 0: the write is done at once.
- A device address that does not match gets no answer.

For the parts with a one-byte word address that are larger than 256 bytes
(24C04, 24C08, 24C16) the top bits of the word address ride in the low bits of
the device address.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from rehost.errors import ConfigError

_ERASED = 0xFF


class I2cEeprom:
    def __init__(
        self,
        *,
        name: str = "i2c_eeprom",
        size: int = 4096,
        page_size: int | None = None,
        address: int = 0x50,
        address_bytes: int | None = None,
        image: bytes | None = None,
        persist_path: str | os.PathLike[str] | None = None,
        write_cycle_polls: int = 0,
        write_cycle_instructions: int = 0,
    ) -> None:
        if size < 16 or size & (size - 1):
            raise ConfigError(f"{name}: size must be a power of two of at least 16 bytes, got {size}")
        if not 0 <= address <= 0x7F:
            raise ConfigError(f"{name}: address must be a 7-bit I2C address")
        if address_bytes is None:
            address_bytes = 1 if size <= 2048 else 2
        if address_bytes not in (1, 2):
            raise ConfigError(f"{name}: address_bytes must be 1 or 2")
        if page_size is None:
            page_size = 8 if size <= 256 else 16 if size <= 2048 else 32 if size <= 8192 else 64 if size <= 32768 else 128
        if page_size < 1 or page_size > size or page_size & (page_size - 1):
            raise ConfigError(f"{name}: page_size must be a power of two no larger than the part")
        if write_cycle_polls < 0 or write_cycle_instructions < 0:
            raise ConfigError(f"{name}: write_cycle_polls and write_cycle_instructions must not be negative")
        self.name = name
        self.size = size
        self.page_size = page_size
        self.address_bytes = address_bytes
        self.base_address = address
        # Device address bits that select the high part of the word address (one-byte parts above 256 bytes).
        self._block_bits = 0
        if address_bytes == 1 and size > 256:
            self._block_bits = (size // 256).bit_length() - 1
        if address & ((1 << self._block_bits) - 1):
            raise ConfigError(f"{name}: address {address:#x} must be aligned to {1 << self._block_bits} device addresses")
        self.write_cycle_polls = write_cycle_polls
        self.write_cycle_instructions = write_cycle_instructions
        if image is not None and len(image) > size:
            raise ConfigError(f"{name}: image is {len(image)} bytes and the part is {size}")
        self._data = bytearray(image or b"").ljust(size, bytes([_ERASED]))
        self.persist_path = Path(persist_path) if persist_path is not None else None
        if self.persist_path is not None:
            self._prepare_persist_file()
        # Pointer and bus state.
        self.pointer = 0
        self.busy = False
        self._busy_polls_left = 0
        self._busy_left = 0
        self._page_buf: dict[int, int] = {}
        self._page_base = 0
        self._addr_left = 0
        self._addr_acc = 0
        self._block = 0
        self._writing_data = False
        self._selected = False
        self.stats = {"reads": 0, "writes": 0, "nacks": 0}

    # --- contents -----------------------------------------------------------------

    def read_bytes(self, address: int, length: int) -> bytes:
        """Contents for a test or a debugger. No side effects."""
        return bytes(self._data[(address + i) % self.size] for i in range(length))

    def _prepare_persist_file(self) -> None:
        assert self.persist_path is not None
        if not self.persist_path.exists():
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            self.persist_path.write_bytes(bytes(self._data))

    # --- bus ----------------------------------------------------------------------

    def matches(self, address7: int) -> bool:
        mask = ~((1 << self._block_bits) - 1) & 0x7F
        return (address7 & mask) == self.base_address

    def address(self, address7: int, read: bool) -> bool:
        """The address byte after a START. True when the part acknowledges it."""
        if not self.matches(address7):
            return False
        if self.busy:
            if self._busy_polls_left:
                self._busy_polls_left -= 1
                if self._busy_polls_left == 0 and not self.write_cycle_instructions:
                    self.busy = False
            self.stats["nacks"] += 1
            return False
        if self._block_bits:
            self._block = (address7 & ((1 << self._block_bits) - 1)) << 8
        self._selected = True
        if not read:
            self._addr_left = self.address_bytes
            self._addr_acc = 0
            self._writing_data = False
        return True

    def write_byte(self, byte: int) -> bool:
        """A data byte from the master. Always acknowledged."""
        byte &= 0xFF
        if self._addr_left:
            self._addr_acc = ((self._addr_acc << 8) | byte) & 0xFFFF
            self._addr_left -= 1
            if self._addr_left == 0:
                self.pointer = (self._block | self._addr_acc) % self.size
                self._page_buf = {}
                self._page_base = self.pointer & ~(self.page_size - 1)
            return True
        # Data: hold it until the STOP. The low bits of the pointer wrap inside the page set by the word address,
        # so a page write that runs past the end of its page overwrites the start of the same page.
        offset = self.pointer & (self.page_size - 1)
        self._page_buf[offset] = byte
        self._writing_data = True
        self.pointer = self._page_base | ((offset + 1) % self.page_size)
        return True

    def peek_byte(self) -> int:
        """The byte at the pointer, without moving it."""
        return self._data[self.pointer]

    def advance(self) -> None:
        self.pointer = (self.pointer + 1) % self.size
        self.stats["reads"] += 1

    def read_byte(self) -> int:
        """A data byte to the master. Advances the pointer."""
        value = self._data[self.pointer]
        self.pointer = (self.pointer + 1) % self.size
        self.stats["reads"] += 1
        return value

    def stop(self) -> None:
        """A STOP. Commits a page write and starts the write cycle."""
        if self._writing_data and self._page_buf:
            for offset, byte in self._page_buf.items():
                self._data[(self._page_base + offset) % self.size] = byte
            self.stats["writes"] += 1
            if self.persist_path is not None:
                self.persist_path.write_bytes(bytes(self._data))
            if self.write_cycle_polls or self.write_cycle_instructions:
                self.busy = True
                self._busy_polls_left = self.write_cycle_polls
                self._busy_left = self.write_cycle_instructions
        self._page_buf = {}
        self._writing_data = False
        self._addr_left = 0
        self._selected = False

    def tick(self, steps: int) -> None:
        if self.busy and self.write_cycle_instructions:
            self._busy_left -= steps
            if self._busy_left <= 0:
                self.busy = False

    # --- snapshots ----------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "data": bytes(self._data),
            "pointer": self.pointer,
            "busy": self.busy,
            "busy_polls_left": self._busy_polls_left,
            "busy_left": self._busy_left,
            "page_buf": {str(k): v for k, v in self._page_buf.items()},
            "page_base": self._page_base,
            "addr_left": self._addr_left,
            "addr_acc": self._addr_acc,
            "block": self._block,
            "writing_data": self._writing_data,
            "selected": self._selected,
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self._data = bytearray(state.get("data", bytes(self._data)))
        self.pointer = int(state.get("pointer", 0))
        self.busy = bool(state.get("busy", False))
        self._busy_polls_left = int(state.get("busy_polls_left", 0))
        self._busy_left = int(state.get("busy_left", 0))
        self._page_buf = {int(k): int(v) for k, v in dict(state.get("page_buf", {})).items()}
        self._page_base = int(state.get("page_base", 0))
        self._addr_left = int(state.get("addr_left", 0))
        self._addr_acc = int(state.get("addr_acc", 0))
        self._block = int(state.get("block", 0))
        self._writing_data = bool(state.get("writing_data", False))
        self._selected = bool(state.get("selected", False))
