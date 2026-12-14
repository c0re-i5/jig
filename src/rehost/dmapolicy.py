# SPDX-License-Identifier: MIT
"""Lean DMA detection and injection.

DICE (Mera, Feng, Lu, Kirda, USENIX Security 2021) finds DMA input
channels from the shape of the register writes, then places fuzzer
bytes in the buffer the guest will read. This is that idea cut down to
one cluster, not a vendor DMA model.

A channel is three word writes whose addresses sit within ``span`` bytes
of each other (one Cortex-M DMA channel file: control, count, and the
pointer registers are 4 bytes apart, and an STM32F4 stream's M0AR is
0x0C from CR). The base address is whatever window the guest wrote. No
board constant is consulted.

- A pointer value lands in guest RAM. A ROM or peripheral pointer is a
  value above 65535 that lands in that kind of window. A fixture linked
  at address 0 would otherwise see a byte count as a pointer into flash.
- A count is an integer from 1 to 65535 that is not a RAM address.
- The control write has bit 0 set (the enable bit on STM32 and GD32 DMA)
  and is written after the pointer and the count, to a different address.

Two memory pointers copy from the earliest pointer to the latest RAM
pointer (memory-to-memory, one byte per count). One RAM pointer, with or
without a peripheral address beside it, is an input channel: that many
bytes are taken from the attached testcase and written to the RAM
pointer. The testcase is the same buffer ``FuzzHarness`` already applied.
No testcase writes zeros. The cursor rewinds every execution.

Not done: item sizes other than a byte, a transfer-complete flag, a
channel IRQ number, circular reload, and memory-to-peripheral. A native
engine that owns the peripheral page and does not call the Python MMIO
hook will not see the writes; instruction execution does.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from rehost.errors import BackendError
from rehost.memory import PERM_READ, PERM_WRITE

logger = logging.getLogger(__name__)

_SPAN = 0x18
_MAX_COUNT = 0xFFFF
_MAX_BYTES = 4096
_HIT_LIMIT = 64


@dataclass
class _Hit:
    address: int
    value: int
    seq: int


class DmaPolicy:
    """Watch MMIO word writes and perform one DMA-shaped transfer. Host state."""

    def __init__(self, *, enabled: bool = False, span: int = _SPAN) -> None:
        self.enabled = bool(enabled)
        self.span = max(int(span), 4)
        self.transfers: list[dict[str, Any]] = []
        self._input = b""
        self._cursor = 0
        self._hits: list[_Hit] = []
        self._live: set[int] = set()
        self._seq = 0

    def attach_input(self, data: bytes | None) -> None:
        """Use ``data`` as the peripheral-to-memory stream. ``None`` clears it."""
        self._input = b"" if data is None else bytes(data)
        self._cursor = 0

    def begin_execution(self) -> None:
        """Forget this execution's writes. The attached testcase stays, rewound."""
        self.transfers.clear()
        self._hits.clear()
        self._live.clear()
        self._seq = 0
        self._cursor = 0

    def on_write(self, machine, address: int, size: int, value: int) -> None:
        """Observe one peripheral store. Size 4 is the only shape that arms."""
        if not self.enabled or size != 4:
            return
        address &= ~3
        value &= 0xFFFFFFFF
        self._seq += 1
        self._hits.append(_Hit(address, value, self._seq))
        if len(self._hits) > _HIT_LIMIT:
            del self._hits[: len(self._hits) - _HIT_LIMIT]
        if (value & 1) == 0:
            self._live.discard(address)
            return
        if address in self._live:
            return
        self._try_arm(machine, address, value)

    def summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "transfers": list(self.transfers),
            "input_len": len(self._input),
        }

    def _try_arm(self, machine, control: int, value: int) -> None:
        pointers: list[tuple[_Hit, str]] = []
        counts: list[_Hit] = []
        for hit in self._hits:
            if hit.address == control or abs(hit.address - control) > self.span:
                continue
            label = _classify(machine, hit.value)
            if label == "count":
                counts.append(hit)
            elif label is not None:
                pointers.append((hit, label))
        ram = [(hit, kind) for hit, kind in pointers if kind == "ram"]
        if not counts or not ram:
            return
        count = min(counts[-1].value, _MAX_BYTES)
        memory = [(hit, kind) for hit, kind in pointers if kind in ("ram", "rom")]
        if len(memory) >= 2:
            dest_hit = memory[-1][0]
            if memory[-1][1] != "ram":
                dest_hit = ram[-1][0]
            others = [hit for hit, _kind in memory if hit.value != dest_hit.value]
            if others:
                source_hit = others[0]
                copied = _copy_memory(machine, source_hit.value, dest_hit.value, count)
                if copied <= 0:
                    return
                self._record(
                    machine,
                    kind="memory-to-memory",
                    control=control,
                    control_value=value,
                    source=source_hit.value,
                    dest=dest_hit.value,
                    count=copied,
                )
                return
        dest = ram[-1][0].value
        copied = _fill_input(machine, self, dest, count)
        if copied <= 0:
            return
        self._record(
            machine,
            kind="peripheral-to-memory",
            control=control,
            control_value=value,
            source=None,
            dest=dest,
            count=copied,
        )

    def _record(
        self,
        machine,
        *,
        kind: str,
        control: int,
        control_value: int,
        source: int | None,
        dest: int,
        count: int,
    ) -> None:
        self._live.add(control)
        self.transfers.append(
            {
                "kind": kind,
                "control": f"0x{control:x}",
                "control_value": f"0x{control_value:x}",
                "source": None if source is None else f"0x{source:x}",
                "dest": f"0x{dest:x}",
                "count": count,
                "instructions": machine._instructions,
            }
        )
        logger.info("dma policy %s %d bytes to %#x from control %#x", kind, count, dest, control)


def _classify(machine, value: int) -> str | None:
    """Split a stored word into a pointer or a count.

    RAM wins over the count range, so a buffer that lives below 64KiB is
    still a pointer. Any other value in ``1..65535`` is a count. That keeps
    a byte count from being read as a pointer into an image linked at 0.
    ROM and peripheral pointers sit above that range on Cortex-M.
    """
    kind = _region_kind(machine, value)
    if kind == "ram":
        return "ram"
    if 1 <= value <= _MAX_COUNT:
        return "count"
    if kind in ("rom", "mmio"):
        return kind
    return None


def _region_kind(machine, value: int) -> str | None:
    region = machine.memory.region_at(value)
    if region is None:
        return None
    if region.peripheral is not None:
        return "mmio"
    if region.perms & PERM_WRITE:
        return "ram"
    if region.perms & PERM_READ:
        return "rom"
    return None


def _room(machine, address: int, count: int, *, writable: bool) -> int:
    region = machine.memory.region_at(address)
    if region is None:
        return 0
    if writable and region.peripheral is None and not (region.perms & PERM_WRITE):
        return 0
    room = region.end - address
    if room <= 0:
        return 0
    return min(count, room)


def _copy_memory(machine, source: int, dest: int, count: int) -> int:
    count = min(_room(machine, source, count, writable=False), _room(machine, dest, count, writable=True))
    if count <= 0:
        return 0
    try:
        blob = machine.backend.read_memory(source, count)
        if len(blob) != count:
            return 0
        machine.backend.write_memory(dest, blob)
    except BackendError:
        return 0
    return count


def _fill_input(machine, policy: DmaPolicy, dest: int, count: int) -> int:
    count = _room(machine, dest, count, writable=True)
    if count <= 0:
        return 0
    blob = bytearray(count)
    data = policy._input
    cursor = policy._cursor
    for index in range(count):
        if cursor >= len(data):
            break
        blob[index] = data[cursor]
        cursor += 1
    try:
        machine.backend.write_memory(dest, bytes(blob))
    except BackendError:
        return 0
    policy._cursor = cursor
    return count
