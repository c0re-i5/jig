# SPDX-License-Identifier: MIT
"""Firmware-guided external interrupt delivery.

The guest tells us which lines matter by writing the NVIC enable bits
(ISER / ICER). This policy pends one enabled line when the guest is
waiting, on a deterministic instruction count. It does not know a board
or a firmware image. SysTick and a UART that already has ``rx_irq`` keep
their own models; this only adds lines nothing else pends.

Delivery points, checked from the Python instruction hook and the Python
block hook:

- ``WFI`` / ``WFE``
- an instruction that has already been fetched ``idle_hits`` times
  (a RAM flag spin; the default matches the poll satisfier)
- ``post_config`` retired instructions after the enable write, when the
  guest never reaches either of those

A native block engine that retires a straight-line loop without
re-entering Python does not see that loop. ``WFI`` and ``WFE`` still
come back to Python, because that engine does not step them.

Coverage feedback is host state, like the register model. It is not
inside ``Machine.snapshot``, so ``PersistentHarness`` restores the guest
and keeps the decision. A fire that retires new handler edges is kept
and pended again on the next execution. A fire that faults before the
handler returns is rejected and is not pended again. The schedule for a
given kept and rejected set is the instruction count, so two executions
from the same checkpoint match.

``gate``, when set, is a host predicate checked after a wait is
recognized and before the pend. The device-state scheduler uses it to
hold a line until a phase. ``None`` leaves this policy unchanged.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from rehost.coverage import edge_location
from rehost.errors import BackendError
from rehost.nvic import NUM_EXTERNAL
from rehost.result import STATUS_FAULT

logger = logging.getLogger(__name__)

_WFI = 0xBF30
_WFE = 0xBF20
_EXC_EXTERNAL = 16


class IrqPolicy:
    """Pend enabled external IRQs at wait points. Host state, not guest state."""

    def __init__(self, *, enabled: bool = False, idle_hits: int = 8, post_config: int = 32) -> None:
        self.enabled = bool(enabled)
        self.idle_hits = max(int(idle_hits), 2)
        self.post_config = max(int(post_config), 0)
        self.kept: set[int] = set()
        self.rejected: set[int] = set()
        self.armed: set[int] = set()
        self.events: list[dict[str, Any]] = []
        self.handler_edges: dict[int, int] = {}
        self._fired: set[int] = set()
        self._enabled_now = [False] * NUM_EXTERNAL
        self._enabled_at: dict[int, int] = {}
        self._pc_hits: dict[int, int] = {}
        self._in_handler: set[int] = set()
        self._completed: set[int] = set()
        # Host hooks. Not guest state. ``gate`` returns false to skip a pend
        # the wait would otherwise take. ``on_pend`` sees a pend that happened.
        self.gate: Callable[[], bool] | None = None
        self.on_pend: Callable[[int, str], None] | None = None

    def begin_execution(self) -> None:
        """Clear one execution. Kept and rejected lines survive."""
        self.events.clear()
        self.handler_edges.clear()
        self._fired.clear()
        self.armed.clear()
        self._enabled_now = [False] * NUM_EXTERNAL
        self._enabled_at.clear()
        self._pc_hits.clear()
        self._in_handler.clear()
        self._completed.clear()

    def before_service(self, machine, address: int) -> None:
        """Pend at most one enabled IRQ before the NVIC services this instruction."""
        if not self.enabled:
            return
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        address &= ~1
        self._observe_enables(nvic, machine._instructions)
        if nvic.active:
            return
        hits = self._hit(address)
        if nvic.any_pending() and nvic.select_exception() is not None:
            return
        reason = self._wait_reason(machine, address, hits)
        if reason is None:
            return
        gate = self.gate
        if gate is not None and not gate():
            return
        irq = self._choose(nvic)
        if irq is None:
            return
        machine.inject_irq(irq)
        self._fired.add(irq)
        self.events.append(
            {
                "irq": irq,
                "reason": reason,
                "instructions": machine._instructions,
                "pc": f"0x{address:x}",
            }
        )
        logger.info(
            "irq policy pended IRQ %d at %#x after %d instructions (%s)",
            irq,
            address,
            machine._instructions,
            reason,
        )
        note = self.on_pend
        if note is not None:
            note(irq, reason)

    def note_retired(self, machine, pc: int) -> None:
        """Count handler edges for the line whose handler is retiring ``pc``."""
        if not self.enabled or not self._fired:
            return
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        try:
            ipsr = machine.backend.read_register("xpsr") & 0x1FF
        except (BackendError, ValueError):
            return
        if ipsr >= _EXC_EXTERNAL:
            irq = ipsr - _EXC_EXTERNAL
            if not 0 <= irq < NUM_EXTERNAL:
                return
            self._in_handler.add(irq)
            if irq in self._fired:
                self._count_edge(machine, pc & ~1, irq)
            return
        for irq in self._in_handler:
            if irq in self._fired:
                self._completed.add(irq)
        self._in_handler.clear()

    def finish(self, result) -> None:
        """Keep a line that added handler edges. Reject one that faulted first."""
        if not self.enabled:
            return
        if result.status == STATUS_FAULT:
            for irq in self._fired:
                if irq not in self._completed:
                    self.rejected.add(irq)
                    self.kept.discard(irq)
                    logger.info(
                        "irq policy rejected IRQ %d after %s",
                        irq,
                        result.detail,
                    )
        for irq in self._fired:
            if irq in self.rejected:
                continue
            if self.handler_edges.get(irq, 0) > 0:
                self.kept.add(irq)

    def summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "events": list(self.events),
            "kept": sorted(self.kept),
            "rejected": sorted(self.rejected),
            "handler_edges": {str(irq): count for irq, count in sorted(self.handler_edges.items())},
            "armed": self.armed_lines(),
        }

    def armed_lines(self) -> list[int]:
        """External lines the guest enabled during this execution."""
        return sorted(self.armed)

    def _observe_enables(self, nvic, instructions: int) -> None:
        enabled = nvic.external_enabled
        now = self._enabled_now
        for irq in range(NUM_EXTERNAL):
            bit = bool(enabled[irq])
            if bit and not now[irq]:
                self._enabled_at[irq] = instructions
                self.armed.add(irq)
                # A fresh enable may deliver again. A rejected line stays rejected.
                self._fired.discard(irq)
            elif not bit:
                self._enabled_at.pop(irq, None)
            now[irq] = bit

    def _hit(self, address: int) -> int:
        count = self._pc_hits.get(address, 0) + 1
        if len(self._pc_hits) > 4096 and address not in self._pc_hits:
            self._pc_hits.clear()
        self._pc_hits[address] = count
        return count

    def _wait_reason(self, machine, address: int, hits: int) -> str | None:
        half = self._half(machine, address)
        if half == _WFI:
            return "wfi"
        if half == _WFE:
            return "wfe"
        if hits >= self.idle_hits:
            return "idle"
        if self._config_ready(machine._instructions):
            return "config"
        return None

    def _config_ready(self, instructions: int) -> bool:
        for irq, enabled_at in self._enabled_at.items():
            if irq in self.rejected or irq in self._fired:
                continue
            if instructions - enabled_at >= self.post_config:
                return True
        return False

    def _choose(self, nvic) -> int | None:
        best: tuple[int, int] | None = None
        pending = nvic.external_pending
        enabled = nvic.external_enabled
        for irq in range(NUM_EXTERNAL):
            if not enabled[irq] or pending[irq]:
                continue
            if irq in self.rejected or irq in self._fired:
                continue
            if irq not in self._enabled_at:
                continue
            rank = 0 if irq in self.kept else 1
            key = (rank, irq)
            if best is None or key < best:
                best = key
        return None if best is None else best[1]

    def _count_edge(self, machine, pc: int, irq: int) -> None:
        coverage = machine._coverage_map
        if coverage is None:
            self.handler_edges[irq] = self.handler_edges.get(irq, 0) + 1
            return
        cur = edge_location(pc, coverage.mask)
        index = cur ^ coverage.prev
        if coverage.buf[index] == 0:
            self.handler_edges[irq] = self.handler_edges.get(irq, 0) + 1

    def _half(self, machine, address: int) -> int:
        try:
            blob = machine.backend.read_memory(address & ~1, 2)
        except BackendError:
            return 0
        if len(blob) != 2:
            return 0
        return int.from_bytes(blob, "little")
