# SPDX-License-Identifier: MIT
"""MMIO window served by an access-pattern register model.

Hand-written plugins stay in charge of windows they already model. This
plugin is the window an analyst has not modeled: reads and writes are
classified and answered by a shared ``RegisterModel``. Control writes are
latched here so a snapshot restore puts them back. The model itself
(classes, response cache, data hook) is host state and is not restored.
"""

from __future__ import annotations

from typing import Any

from rehost.memory import access_mask
from rehost.peripherals.base import Peripheral
from rehost.peripherals.registry import register


@register("inferred")
class Inferred(Peripheral):
    """One peripheral window driven by ``rehost.regmodel.RegisterModel``."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.model = None
        self.cells: dict[int, int] = {}
        self._pc = 0

    def bind(self, model: Any) -> None:
        """Use ``model`` for every access in this window. Shared across windows."""
        self.model = model

    def note_context(self, pc: int) -> None:
        """Guest PC of the access, Thumb bit clear. The machine calls this."""
        self._pc = pc & ~1
        if self.model is not None:
            self.model.note_pc(self._pc)

    def read(self, offset: int, size: int) -> int:
        address = (self.base + offset) & 0xFFFFFFFF
        if self.model is None:
            value = self.read_default
        else:
            value = self.model.on_read(address, size, self.cells)
        # Modeled, including a default 0. The poll satisfier must not
        # replace a response the model is still searching.
        self.last_modeled = True
        return value & access_mask(size)

    def write(self, offset: int, size: int, value: int) -> None:
        address = (self.base + offset) & 0xFFFFFFFF
        masked = value & access_mask(size)
        if self.model is None:
            self.cells[address] = masked
            return
        self.model.on_write(address, size, masked, self.cells)

    def snapshot_state(self) -> dict[str, Any]:
        return {"cells": {f"{addr:#x}": value for addr, value in sorted(self.cells.items())}}

    def restore_state(self, state: dict[str, Any]) -> None:
        self.cells = {}
        raw = state.get("cells", {}) if isinstance(state, dict) else {}
        if not isinstance(raw, dict):
            return
        for key, value in raw.items():
            self.cells[int(str(key), 0)] = int(value) & 0xFFFFFFFF

    def debug_lines(self) -> list[str]:
        if self.model is None:
            return [f"{self.name} inferred: no model"]
        counts = self.model.summary_counts()
        parts = [f"{name}={counts[name]}" for name in ("control", "status", "data", "hybrid", "unknown")]
        cached = sum(1 for entry in self.model._cache.values() if entry.valid)
        return [f"{self.name} inferred: " + " ".join(parts) + f" cache={cached}"]
