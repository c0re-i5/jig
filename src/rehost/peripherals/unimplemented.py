# SPDX-License-Identifier: MIT
"""MMIO that has no model yet.

Reads log once and return ``read_default``. Writes log once and are ignored.
Use it for a spare window, or set ``mmio: true`` on a region with no
``peripheral`` (the loader selects this plugin).
"""

from __future__ import annotations

from typing import Any

from rehost.memory import access_mask
from rehost.peripherals.base import Peripheral
from rehost.peripherals.registry import register


@register("unimplemented")
class Unimplemented(Peripheral):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.reads = 0
        self.writes = 0
        self._poll_words: dict[int, int] = {}

    def read(self, offset: int, size: int) -> int:
        self.reads += 1
        word = offset & ~3
        if word in self._poll_words and 0 <= offset and offset + size <= word + 4:
            self.last_modeled = True
            from rehost.peripherals.base import extract_field

            return extract_field(self._poll_words[word], offset, size, word)
        self.last_modeled = False
        self.log_unhandled("read", offset, size, None)
        return self.read_default & access_mask(size)

    def accept_poll(self, offset: int, size: int, value: int) -> None:
        from rehost.peripherals.base import insert_field

        word = offset & ~3
        old = self._poll_words.get(word, self.read_default)
        self._poll_words[word] = insert_field(old, offset, size, word, value) & 0xFFFFFFFF

    def write(self, offset: int, size: int, value: int) -> None:
        self.writes += 1
        self.log_unhandled("write", offset, size, value)

    def snapshot_state(self) -> dict[str, Any]:
        state: dict[str, Any] = {"reads": self.reads, "writes": self.writes}
        if self._poll_words:
            state["poll"] = {f"{offset:#x}": value for offset, value in sorted(self._poll_words.items())}
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        self.reads = int(state["reads"])
        self.writes = int(state["writes"])
        self._poll_words = {}
        for key, value in dict(state.get("poll", {})).items():
            self._poll_words[int(str(key), 0)] = int(value) & 0xFFFFFFFF

    def debug_lines(self) -> list[str]:
        return [f"{self.name} unhandled: {self.reads} read(s), {self.writes} write(s)"]
