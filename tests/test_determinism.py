# SPDX-License-Identifier: MIT
"""In-process snapshot restore stays deterministic.

The same firmware and the same (empty) input, run fresh and again after
repeated restores of the boot snapshot, must produce the same trace, the
same coverage bitmap, and the same final guest state. A second test times
the restore itself.

A known intermittent host segfault shows up only after a very large number
of in-process restores. These tests stay at a few dozen iterations so a
guest-state drift fails here without depending on that crash.
"""

from __future__ import annotations

import time

import pytest

from rehost.coverage import CoverageMap
from rehost.mmio_trace import access_records, read_trace, split_executions
from rehost.rustcore import rust_available
from tests.helpers import machine_from_asm
from tests.test_mmio_trace import _PERIPHS

_ROUNDS = 32
_PROG = """
    movw r0, #0
    movt r0, #0x4000
    movs r1, #0x41
store:
    str r1, [r0, #0]
    ldr r2, [r0, #4]
    movw r3, #0
    movt r3, #0x2000
    str r2, [r3, #0]
    movw r4, #0x1000
    movt r4, #0x4000
    movs r5, #1
    str r5, [r4, #0]
    movw r6, #0xe010
    movt r6, #0xe000
    ldr r7, [r6, #8]
    str r7, [r3, #4]
    adds r1, #1
    str r1, [r3, #8]
    bkpt #0
"""


def _require_rust():
    if not rust_available():
        pytest.skip("rust core did not build")


def _machine(path: str | None):
    run = {
        "timeout_ms": 0,
        "max_instructions": 5000,
        "halt_on_bkpt": True,
        "execution": "block",
        "block_rejoin": True,
        "trace_limit": 64,
    }
    if path is not None:
        run["mmio_trace"] = path
    machine = machine_from_asm(_PROG, regions=_PERIPHS, run=run)
    machine.attach_coverage(CoverageMap())
    return machine


def _observe(machine, trace_path: str, index: int) -> dict:
    result = machine.run()
    groups = split_executions(read_trace(trace_path))
    accesses = tuple(
        (item.op, item.pc, item.address, item.width, item.value, item.insn) for item in groups[index]
    )
    return {
        "status": result.status,
        "detail": result.detail,
        "instructions": result.instructions,
        "pc": result.pc & ~1,
        "registers": tuple(sorted(result.registers.items())),
        "tx": bytes(machine.peripheral("uart0").tx),
        "gpio": machine.peripheral("gpioa").snapshot_state(),
        "systick": machine.peripheral("systick").snapshot_state(),
        "sram": machine.read_memory(0x20000000, 16),
        "coverage": machine._coverage_map.snapshot_bytes(),
        "trace": tuple((entry.kind, entry.address, entry.size, entry.value) for entry in result.trace),
        "trace_total": result.trace_total,
        "accesses": accesses,
    }


def test_restore_matches_a_fresh_execution(tmp_path):
    _require_rust()
    fresh_path = tmp_path / "fresh.mmio"
    fresh_machine = _machine(str(fresh_path))
    assert type(fresh_machine._native).__name__ == "RustEngine"
    fresh_machine.boot()
    fresh_snap = fresh_machine.snapshot()
    fresh_machine.restore(fresh_snap)
    fresh = _observe(fresh_machine, str(fresh_path), 0)
    assert fresh["status"] == "halted"
    assert fresh["tx"] == b"A"
    op, pc, addr, width, value, insn = fresh["accesses"][0]
    assert (op, pc, addr, width, value) == (1, fresh_machine.labels["store"], 0x40000000, 4, 0x41)
    assert 0 < insn <= fresh["instructions"]
    assert len(fresh["accesses"]) == fresh["trace_total"]
    assert any(item[2] == 0x40000000 and item[4] == 0x41 for item in fresh["accesses"])
    assert fresh["accesses"][0][1] != 0

    path = tmp_path / "restored.mmio"
    machine = _machine(str(path))
    machine.boot()
    snap = machine.snapshot()
    for index in range(_ROUNDS):
        machine.restore(snap)
        got = _observe(machine, str(path), index)
        assert got == fresh, f"restore round {index}"
    assert len(access_records(read_trace(path))) == _ROUNDS * fresh["trace_total"]


def test_restore_cost(capsys):
    """Time Machine.restore after the guest has dirtied SRAM.

    The number is the dirty-granule path when the Rust core is installed.
    """
    _require_rust()
    machine = _machine(None)
    assert type(machine._native).__name__ == "RustEngine"
    machine.boot()
    snap = machine.snapshot()
    machine.run()
    full = _time_restores(machine, snap, dirty=b"\xa5" * 0x1000)
    small = _time_restores(machine, snap, dirty=(0x11111111).to_bytes(4, "little"))
    print(
        f"\nrestore median {full} ns over 40 full-sram restores; "
        f"{small} ns over 40 word restores"
    )
    assert machine.read_memory(0x20000000, 16) == snap.memory["sram"][:16]
    assert full > 0
    assert small > 0


def _time_restores(machine, snap, *, dirty: bytes) -> int:
    samples: list[int] = []
    for _ in range(40):
        machine.write_memory(0x20000000, dirty)
        started = time.perf_counter_ns()
        machine.restore(snap)
        samples.append(time.perf_counter_ns() - started)
    samples.sort()
    return samples[len(samples) // 2]
