# SPDX-License-Identifier: MIT
"""Cortex-M SysTick at the standard offsets (CTRL, LOAD, VAL, CALIB).

Two clocks share one counter step. A direct ``read`` of ``VAL`` (the original
polling stub) returns the current count and then steps. When a ``Machine``
owns the peripheral it sets ``cpu_clock`` and steps once per instruction
instead, so a handler can run without firmware polling ``VAL``. ``CLKSOURCE``
does not select a second clock; there is no external reference, and an enabled
counter advances on the instruction stream either way. There is no
``tick_every_n_instructions`` divider: firmware that never reads ``VAL``
already observes COUNTFLAG and, with TICKINT, exception 15.

A step that observes 0 reloads from ``LOAD``. That reload is not a wrap:
``COUNTFLAG`` and the SysTick exception fire only on a 1 to 0 countdown.
The machine pends exception 15 for that edge. ``irq_pending`` stays set after
the first such edge so polling tests can observe it. Delivery itself lives in
the NVIC pending bit, which is cleared when the exception is taken.

A write to ``VAL`` clears it and ``COUNTFLAG``, matching the architecture.
``CALIB`` is read-only.
"""

from __future__ import annotations

from typing import Any

from rehost.config import parse_u32
from rehost.peripherals.base import Peripheral, extract_field, insert_field
from rehost.peripherals.registry import register

CTRL = 0x00
LOAD = 0x04
VAL = 0x08
CALIB = 0x0C

ENABLE = 1
TICKINT = 2
COUNTFLAG = 1 << 16


@register("systick")
class SysTick(Peripheral):
    config_keys = frozenset({"read_default", "calib"})

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.calib = parse_u32(self.config.get("calib", 0x00FFFFFF), what=f"{self.name} calib")
        for offset, what in ((CTRL, "CTRL"), (LOAD, "LOAD"), (VAL, "VAL"), (CALIB, "CALIB")):
            self.require_aligned(offset, what=what)
        self.ctrl = 0
        self.load = 0
        self.val = 0
        self.countflag = False
        self.irq_pending = False
        self.cpu_clock = False

    def read(self, offset: int, size: int) -> int:
        word = self._word_for(offset)
        if word is None:
            return self.unhandled_read(offset, size)
        if word == CTRL:
            value = self.ctrl
            if self.countflag:
                value |= COUNTFLAG
                self.countflag = False
            return extract_field(value, offset, size, CTRL)
        if word == LOAD:
            return extract_field(self.load, offset, size, LOAD)
        if word == VAL:
            current = self.val
            if (self.ctrl & ENABLE) and not self.cpu_clock:
                self._step()
            return extract_field(current, offset, size, VAL)
        return extract_field(self.calib, offset, size, CALIB)

    def write(self, offset: int, size: int, value: int) -> None:
        word = self._word_for(offset)
        if word is None or offset + size > word + 4:
            self.log_unhandled("write", offset, size, value)
            return
        if word == CTRL:
            merged = insert_field(self.ctrl, offset, size, CTRL, value)
            self.ctrl = merged & 0x7
            return
        if word == LOAD:
            merged = insert_field(self.load, offset, size, LOAD, value)
            self.load = merged & 0xFFFFFF
            return
        if word == VAL:
            self.val = 0
            self.countflag = False
            return
        # CALIB is read-only.
        return

    def clock_active(self) -> bool:
        """True while the machine is clocking SysTick and its ENABLE bit is set."""
        return bool(self.cpu_clock and (self.ctrl & ENABLE))

    def consume_cpu_tick(self, cycles: int = 1) -> bool:
        """Step ``cycles`` counts if ``Machine`` is clocking this counter.

        One cycle is the historical instruction step. A virtual clock passes
        the dilation (several cycles per retired instruction). Returns True
        when any of those counts raises the SysTick edge. The pending bit
        stays set, so several wraps in one call still deliver one exception.
        ``cycles == 1`` is the original single step.
        """
        if not self.cpu_clock or not (self.ctrl & ENABLE) or cycles <= 0:
            return False
        if cycles == 1:
            return self._step()
        fired = False
        remaining = cycles
        while remaining:
            if self.val == 0:
                # CVR==0 after reset or a CVR write reloads RVR on the next clock.
                self.val = self.load & 0xFFFFFF
                remaining -= 1
                if self.val == 0:
                    return fired
                continue
            if self.val > remaining:
                self.val -= remaining
                return fired
            remaining -= self.val
            self.val = 0
            fired = self._wrap() or fired
        return fired

    def _step(self) -> bool:
        if self.val == 0:
            self.val = self.load & 0xFFFFFF
            return False
        self.val = (self.val - 1) & 0xFFFFFF
        if self.val == 0:
            return self._wrap()
        return False

    def _wrap(self) -> bool:
        self.countflag = True
        if self.ctrl & TICKINT:
            self.irq_pending = True
            return True
        return False

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "ctrl": self.ctrl,
            "load": self.load,
            "val": self.val,
            "countflag": self.countflag,
            "irq_pending": self.irq_pending,
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.ctrl = int(state["ctrl"]) & 0x7
        self.load = int(state["load"]) & 0xFFFFFF
        self.val = int(state["val"]) & 0xFFFFFF
        self.countflag = bool(state["countflag"])
        self.irq_pending = bool(state["irq_pending"])

    def debug_lines(self) -> list[str]:
        return [
            f"{self.name} ctrl: {self.ctrl:#x} load: {self.load:#x} val: {self.val:#x}"
        ]

    def _word_for(self, offset: int) -> int | None:
        for word in (CTRL, LOAD, VAL, CALIB):
            if word <= offset < word + 4 and offset + 0 <= word + 4:
                return word
        return None
