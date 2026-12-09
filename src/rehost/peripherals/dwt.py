# SPDX-License-Identifier: MIT
"""Cortex-M Data Watchpoint and Trace cycle counter.

``DWT_CTRL`` and ``DWT_CYCCNT`` live at ``0xE0001000``. ``delayMicroseconds``
on the Arduino STM32 core busy-waits on ``CYCCNT``. The counter advances by
the machine's virtual cycle count while ``CYCCNTENA`` (bit 0 of ``CTRL``) is
set. Other DWT words are sticky storage.
"""

from __future__ import annotations

from typing import Any

from rehost.memory import access_mask
from rehost.peripherals.base import Peripheral, extract_field, insert_field
from rehost.peripherals.registry import register

CTRL = 0x00
CYCCNT = 0x04
CYCCNTENA = 1


@register("dwt")
class Dwt(Peripheral):
    config_keys = frozenset({"read_default"})

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.ctrl = 0
        self.cyccnt = 0
        self.words: dict[int, int] = {}
        # CTRL and CYCCNT are the behavior. Any other DWT word keeps the SVD reset.
        for offset, value in self._svd_cells.items():
            if offset in (CTRL, CYCCNT) or value == 0:
                continue
            if offset % 4 == 0 and 0 <= offset <= self.size - 4:
                self.words[offset] = value

    def read(self, offset: int, size: int) -> int:
        self.last_modeled = True
        word = offset & ~3
        if word == CTRL:
            return extract_field(self.ctrl, offset, size, CTRL)
        if word == CYCCNT:
            return extract_field(self.cyccnt, offset, size, CYCCNT)
        if word < 0 or offset + size > self.size or offset + size > word + 4:
            self.last_modeled = False
            return self.read_default & access_mask(size)
        return extract_field(self.words.get(word, 0), offset, size, word)

    def write(self, offset: int, size: int, value: int) -> None:
        word = offset & ~3
        if offset < 0 or offset + size > word + 4 or offset + size > self.size:
            return
        if word == CTRL:
            merged = insert_field(self.ctrl, offset, size, CTRL, value)
            self.ctrl = merged & 0xFFFFFFFF
            return
        if word == CYCCNT:
            merged = insert_field(self.cyccnt, offset, size, CYCCNT, value)
            self.cyccnt = merged & 0xFFFFFFFF
            return
        merged = insert_field(self.words.get(word, 0), offset, size, word, value) & 0xFFFFFFFF
        if merged:
            self.words[word] = merged
        else:
            self.words.pop(word, None)

    def on_instructions(self, steps: int, cycles: int) -> None:
        """Add ``cycles`` to ``CYCCNT`` when the enable bit is set."""
        if steps <= 0 or not (self.ctrl & CYCCNTENA):
            return None
        self.cyccnt = (self.cyccnt + (cycles & 0xFFFFFFFF)) & 0xFFFFFFFF
        return None

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "ctrl": self.ctrl,
            "cyccnt": self.cyccnt,
            "words": {f"{offset:#x}": value for offset, value in sorted(self.words.items())},
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.ctrl = int(state.get("ctrl", 0)) & 0xFFFFFFFF
        self.cyccnt = int(state.get("cyccnt", 0)) & 0xFFFFFFFF
        self.words = {}
        for key, value in dict(state.get("words", {})).items():
            self.words[int(str(key), 0)] = int(value) & 0xFFFFFFFF

    def debug_lines(self) -> list[str]:
        enabled = "on" if self.ctrl & CYCCNTENA else "off"
        return [f"{self.name} cyccnt: {self.cyccnt:#x} ({enabled})"]
