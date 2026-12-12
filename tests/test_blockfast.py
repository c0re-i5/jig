# SPDX-License-Identifier: MIT
"""Native block hook matches the pure-Python path bit for bit."""

from __future__ import annotations

import pytest

from rehost.blockfast import native_available
from rehost.config import parse_config
from rehost.coverage import MAP_SIZE, CoverageMap
from rehost.fixtures.assemble import assemble_image
from rehost.fuzz import PersistentHarness
from rehost.machine import Machine

_LOOP = """
        movw r0, #0x0000
        movt r0, #0x2000
        movs r1, #1
loop:
        str r1, [r0]
        adds r1, #1
        nop
        nop
        b loop
"""

_SYSTICK = """
        .word 0x20001000
        .thumb_word reset
        .zero 52
        .thumb_word handler
reset:
        movw r0, #0xE010
        movt r0, #0xE000
        movs r1, #16
        str r1, [r0, #4]
        movs r1, #0
        str r1, [r0, #8]
        movs r1, #7
        str r1, [r0, #0]
        movs r5, #0
loop:
        nop
        nop
        b loop
handler:
        adds r5, #1
        bx lr
"""


def _require_native():
    if not native_available():
        pytest.skip("native block hook did not build")


def _chip(monkeypatch, *, native: bool, virtual_us: bool, instructions: int) -> Machine:
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if native else "0")
    image, _labels = assemble_image(_LOOP)
    config = parse_config(
        {
            "name": "blockfast",
            "arch": "cortex-m",
            "chip": "stm32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 64},
            "clock": {"virtual_us": virtual_us, "cpu_hz": 72_000_000},
            "boot": {"mode": "entry", "sp": 0x20010000, "entry": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 5000,
                "max_instructions": instructions,
                "halt_on_bkpt": True,
            },
            "unmapped": {"action": "log", "read_default": 0, "log": False},
            "fuzz": {
                "mode": "buffer",
                "buffer": {"address": 0x20001000, "max_size": 8},
                "exec": {"max_instructions": instructions, "timeout_ms": 5000},
                "hang_on_limit": False,
            },
        }
    )
    machine = Machine(config)
    if native:
        assert machine._native is not None
    else:
        assert machine._native is None
    machine.load_image(image, base=0x08000000)
    machine.boot()
    systick = machine.peripheral("systick")
    systick.ctrl = 7
    systick.load = 0xFFFFFF
    systick.val = 0xFFFFFF
    timer = machine.peripheral("tim2")
    timer.write(0x28, 4, 71)
    timer.write(0x2C, 4, 999)
    timer.write(0x0C, 4, 1)
    timer.write(0x00, 4, 1)
    machine.peripheral("dwt").ctrl = 1
    machine.peripheral("usart1").queue_rx(b"ABCDEFGH")
    machine.attach_coverage(CoverageMap())
    return machine


def _observe(machine: Machine, data: bytes) -> dict:
    harness = PersistentHarness(machine)
    harness.checkpoint()
    first = harness.exec_one(data)
    second = harness.exec_one(bytes(byte ^ 0xFF for byte in data))
    coverage = machine._coverage_map
    best = bytearray(len(coverage.buf))
    novel = coverage.absorb(best)
    timer = machine.peripheral("tim2")
    systick = machine.peripheral("systick")
    return {
        "instructions": (first.instructions, second.instructions),
        "status": (first.status, second.status),
        "systick": (systick.val, systick.countflag, systick.ctrl, systick.irq_pending),
        "timer": (timer.read(0x24, 4), timer.read(0x10, 4), timer._acc),
        "dwt": machine.peripheral("dwt").cyccnt,
        "coverage": coverage.snapshot_bytes(),
        "best": bytes(best),
        "novel": novel,
        "recent": (tuple(machine._recent_pcs), tuple(machine._recent_edges)),
        "sram": machine.read_memory(0x20000000, 64),
        "input": machine.read_memory(0x20001000, 8),
        "r1": machine.backend.read_register("r1"),
        "pc": machine.backend.read_register("pc") & ~1,
        "fast": machine.fast_block_count,
    }


@pytest.mark.parametrize("virtual_us", [False, True])
def test_native_block_matches_python_clocks_coverage_and_sram(monkeypatch, virtual_us):
    _require_native()
    instructions = 2500 if virtual_us else 4000
    python = _observe(_chip(monkeypatch, native=False, virtual_us=virtual_us, instructions=instructions), b"\x01\x02\x03\x04")
    native = _observe(_chip(monkeypatch, native=True, virtual_us=virtual_us, instructions=instructions), b"\x01\x02\x03\x04")
    assert native["fast"] > 100
    for key in ("instructions", "status", "systick", "timer", "dwt", "coverage", "best", "novel", "recent", "sram", "input", "r1", "pc"):
        assert native[key] == python[key], key
    assert len(native["coverage"]) == MAP_SIZE


def test_systick_handler_matches_python_with_block_rejoin(monkeypatch):
    _require_native()
    image, _labels = assemble_image(_SYSTICK)

    def run(native: bool) -> dict:
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if native else "0")
        config = parse_config(
            {
                "name": "systick-fast",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                    {"name": "sram", "base": 0x20000000, "size": 0x2000, "perms": "rw"},
                    {
                        "name": "systick",
                        "base": 0xE000E010,
                        "size": 0x10,
                        "perms": "rw",
                        "peripheral": "systick",
                    },
                ],
                "boot": {"mode": "vector", "vector_base": 0},
                "run": {
                    "execution": "block",
                    "block_rejoin": True,
                    "timeout_ms": 2000,
                    "max_instructions": 400,
                    "halt_on_bkpt": True,
                },
            }
        )
        machine = Machine(config)
        if native:
            assert machine._native is not None
        else:
            assert machine._native is None
        machine.load_image(image)
        machine.attach_coverage(CoverageMap())
        result = machine.run()
        return {
            "status": result.status,
            "instructions": result.instructions,
            "ticks": machine.backend.read_register("r5"),
            "val": machine.peripheral("systick").val,
            "pending": machine.backend.nvic.systick_pending,
            "coverage": machine._coverage_map.snapshot_bytes(),
            "recent": tuple(machine._recent_edges),
        }

    python = run(False)
    native = run(True)
    assert python["ticks"] > 0
    assert native == python
