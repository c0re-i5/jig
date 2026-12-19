# SPDX-License-Identifier: MIT
"""Native block hook matches the pure-Python path bit for bit."""

from __future__ import annotations

import time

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


def _mov_wide(op: str, reg: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    bit = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    prefix = 0xF240 if op == "movw" else 0xF2C0
    first = prefix | (bit << 10) | imm4
    second = (imm3 << 12) | (reg << 8) | imm8
    return first.to_bytes(2, "little") + second.to_bytes(2, "little")


def _thumb2_memcpy_image(count: int) -> bytes:
    """Flash-to-SRAM copy: the 4-instruction Thumb-2 startup loop.

    ``ldrb.w r6, [r4], #1`` / ``strb.w r6, [r1], #1`` / ``subs r5, r5, #1`` /
    ``bpl.n`` back to the load. ``count`` bytes are copied, which is
    ``count`` iterations and ``4 * count`` instructions in the loop.
    """
    loop = bytes.fromhex("14f8016b01f8016b6d1ef9d5")
    prologue = 24
    source = 0x08000000 + prologue + len(loop) + 2
    image = bytearray()
    image += _mov_wide("movw", 4, source & 0xFFFF)
    image += _mov_wide("movt", 4, (source >> 16) & 0xFFFF)
    image += _mov_wide("movw", 1, 0x0000)
    image += _mov_wide("movt", 1, 0x2000)
    image += _mov_wide("movw", 5, (count - 1) & 0xFFFF)
    image += _mov_wide("movt", 5, 0)
    assert len(image) == prologue
    image += loop
    image += bytes([0x00, 0xBE])
    image += bytes(index & 0xFF for index in range(count))
    return bytes(image)


def _run_timed(monkeypatch, image: bytes, *, native: bool, instructions: int) -> dict:
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if native else "0")
    config = parse_config(
        {
            "name": "thumb2-copy",
            "arch": "cortex-m",
            "chip": "gd32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 512},
            "clock": {"cpu_hz": 72_000_000},
            "boot": {"mode": "entry", "sp": 0x20010000, "entry": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 5000,
                "max_instructions": instructions,
                "halt_on_bkpt": True,
            },
            "unmapped": {"action": "log", "read_default": 0, "log": False},
        }
    )
    machine = Machine(config)
    if native:
        assert machine._native is not None
    else:
        assert machine._native is None
    machine.load_image(image, base=0x08000000)
    machine.attach_coverage(CoverageMap())
    machine.boot()
    started = time.perf_counter()
    result = machine.run()
    elapsed = time.perf_counter() - started
    return {
        "status": result.status,
        "instructions": result.instructions,
        "elapsed": elapsed,
        "sram": machine.read_memory(0x20000000, 64),
        "coverage": machine._coverage_map.snapshot_bytes(),
        "recent": (tuple(machine._recent_pcs), tuple(machine._recent_edges)),
    }


def test_thumb2_memcpy_native_is_faster_and_matches_python(monkeypatch):
    """The ldrb.w/strb.w/subs/bpl copy loop must not regress under the native hook.

    A startup memcpy of this shape used to bail out of the C block hook (or
    pay a full NVIC republish) on every iteration and retire fewer
    instructions than ``JIG_NATIVE_BLOCK=0`` in the same wall time.
    """
    _require_native()
    count = 8000
    image = _thumb2_memcpy_image(count)
    copied = bytes(index & 0xFF for index in range(count))
    python = _run_timed(monkeypatch, image, native=False, instructions=100_000)
    native = _run_timed(monkeypatch, image, native=True, instructions=100_000)
    assert python["status"] == "halted"
    assert native["status"] == "halted"
    assert python["instructions"] == 4 * count + 7
    assert native["instructions"] == python["instructions"]
    assert native["sram"] == python["sram"] == copied[:64]
    assert native["coverage"] == python["coverage"]
    assert native["recent"] == python["recent"]
    assert native["elapsed"] * 4 < python["elapsed"]


def _scatterload_image(chunks: int) -> bytes:
    """Keil-style ``__scatterload_copy`` loop: subs / itt / ldmia / stmia / bhi.

    Each iteration moves 16 bytes. The ``ITT`` makes the block sensitive, so
    it is stepped, and the native shadow must not republish the NVIC on
    every one of those instructions.
    """
    loop = bytes.fromhex("103a24bf78c878c1fad8")
    total = chunks * 16
    source = 0x08000000 + 24 + len(loop) + 2
    image = bytearray()
    image += _mov_wide("movw", 0, source & 0xFFFF)
    image += _mov_wide("movt", 0, (source >> 16) & 0xFFFF)
    image += _mov_wide("movw", 1, 0x0000)
    image += _mov_wide("movt", 1, 0x2000)
    image += _mov_wide("movw", 2, total & 0xFFFF)
    image += _mov_wide("movt", 2, (total >> 16) & 0xFFFF)
    image += loop
    image += bytes([0x00, 0xBE])
    image += bytes(index & 0xFF for index in range(min(total, 4096)))
    return bytes(image)


_IRQ_REDIRECT = """
        .word 0x20001000
        .thumb_word reset
        .zero 52
        .thumb_word handler
reset:
        movw r0, #0xE010
        movt r0, #0xE000
        movs r1, #2
        str r1, [r0, #4]
        movs r1, #0
        str r1, [r0, #8]
        movs r1, #7
        str r1, [r0, #0]
        movw r2, #0x0000
        movt r2, #0x2000
        movw r3, #0x0000
        movt r3, #0x2000
        movs r4, #7
        movs r7, #8
        cmp r7, #8
        .word 0x63DCBF0C  // ite eq; streq r4, [r3, #60]
        .word 0xE002641C  // strne r4, [r3, #64]; b.n after
        .zero 6
after:
        .word 0x5000f992  // ldrsb.w r5, [r2, #0]
        movs r6, #3
        nop
        nop
        nop
        bkpt #0
handler:
        .word 0x8000f3af  // nop.w
        .word 0x47f0e92d  // push.w {r4-r10, lr}
        b.n body
body:
        movw r4, #0x0004
        movt r4, #0x2000
        ldr r5, [r4]
        adds r5, #1
        str r5, [r4]
        movw r4, #0xE010
        movt r4, #0xE000
        movs r5, #0
        str r5, [r4, #0]
        .word 0x87f0e8bd  // pop.w {r4-r10, pc}
"""


def test_irq_redirect_during_native_block_matches_python(monkeypatch):
    """An IRQ taken from a Thumb-2 instruction must land, and return.

    ``ldrsb.w`` is the interrupted instruction. The handler starts with the
    straight-line prologue ``nop.w; push.w {r4-r10, lr}`` and returns with
    ``pop.w {r4-r10, pc}`` (``EXC_RETURN``). An IT block stores to SRAM just
    before that load. With ``block_rejoin`` the native hook used to accept
    the redirect in C and keep going, leaving Python's redirect armed, so
    the next block that entered the interpreter stopped with
    ``Unicorn dropped the PC write``.
    """
    _require_native()
    image, _labels = assemble_image(_IRQ_REDIRECT)

    def run(native: bool) -> dict:
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if native else "0")
        config = parse_config(
            {
                "name": "irq-redirect",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x2000, "perms": "rx"},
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
                    "max_instructions": 2000,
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
        machine.write_memory(0x20000000, b"\x2a")
        machine.attach_coverage(CoverageMap())
        result = machine.run()
        return {
            "status": result.status,
            "detail": result.detail,
            "instructions": result.instructions,
            "r5": machine.backend.read_register("r5"),
            "r6": machine.backend.read_register("r6"),
            "ticks": int.from_bytes(machine.read_memory(0x20000004, 4), "little"),
            "sram0": machine.read_memory(0x20000000, 1),
            "coverage": machine._coverage_map.snapshot_bytes(),
            "recent": tuple(machine._recent_edges),
            "pc": machine.backend.read_register("pc") & ~1,
        }

    python = run(False)
    native = run(True)
    assert python["status"] == "halted", python["detail"]
    assert python["ticks"] > 0
    assert python["r6"] == 3
    assert python["sram0"] == b"\x2a"
    assert "dropped the PC write" not in python["detail"]
    assert "dropped the PC write" not in native["detail"]
    assert native == python


def test_it_scatterload_copy_matches_python_and_is_not_slower(monkeypatch):
    _require_native()
    image = _scatterload_image(2000)
    python = _run_timed(monkeypatch, image, native=False, instructions=100_000)
    native = _run_timed(monkeypatch, image, native=True, instructions=100_000)
    assert python["status"] == "halted"
    assert native["instructions"] == python["instructions"]
    assert native["sram"] == python["sram"]
    assert native["coverage"] == python["coverage"]
    assert native["recent"] == python["recent"]
    assert native["elapsed"] < python["elapsed"] * 3
