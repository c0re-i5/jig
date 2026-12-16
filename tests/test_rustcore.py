# SPDX-License-Identifier: MIT
"""Rust MMIO core matches pure Python and speeds up an STM32F103 scan loop."""

from __future__ import annotations

import time

import pytest

from rehost.config import parse_config
from rehost.coverage import CoverageMap
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine
from rehost.rustcore import rust_available

# A PLC-style scan: USART RX/TX, GPIO, ADC, DMA, TIM, SysTick, and SRAM.
# SysTick counts but does not take the exception (TICKINT clear), so the
# body stays on the straight-line path. IRQ entry is covered separately.
_SCAN = """
        .word 0x20010000
        .thumb_word reset
        .zero 52
        .thumb_word handler
reset:
        movw r0, #0x3800
        movt r0, #0x4001
        movw r1, #0x0800
        movt r1, #0x4001
        movw r2, #0x2400
        movt r2, #0x4001
        movw r3, #0x0000
        movt r3, #0x4002
        movw r4, #0x0000
        movt r4, #0x4000
        movw r5, #0xE010
        movt r5, #0xE000
        movw r6, #0x0100
        movt r6, #0x2000
        movs r7, #1
        str r7, [r4, #0]
        movs r7, #0xff
        str r7, [r5, #4]
        movs r7, #0
        str r7, [r5, #8]
        movs r7, #5
        str r7, [r5, #0]
        movs r7, #1
        str r7, [r2, #8]
loop:
        ldr r7, [r0, #0]
        ldr r7, [r0, #4]
        str r7, [r0, #4]
        movs r7, #1
        str r7, [r1, #16]
        ldr r7, [r1, #12]
        ldr r7, [r1, #8]
        ldr r7, [r2, #0]
        ldr r7, [r2, #76]
        ldr r7, [r3, #0]
        ldr r7, [r4, #36]
        ldr r7, [r5, #8]
        str r7, [r6, #0]
        adds r7, #1
        str r7, [r6, #4]
        b loop
handler:
        bx lr
"""


def _require_rust():
    if not rust_available():
        pytest.skip("rust core did not build")


def _machine(monkeypatch, *, rust: bool, instructions: int, native_block: str = "1") -> Machine:
    monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", native_block)
    image, _labels = assemble_image(_SCAN, base=0x08000000)
    config = parse_config(
        {
            "name": "mmio-scan",
            "arch": "cortex-m",
            "chip": "stm32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 64},
            "clock": {"cpu_hz": 72_000_000},
            "boot": {"mode": "vector", "vector_base": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 0,
                "max_instructions": instructions,
                "halt_on_bkpt": True,
                "trace_limit": 64,
            },
            "unmapped": {"action": "log", "read_default": 0, "log": False},
        }
    )
    machine = Machine(config)
    machine.load_image(image, base=0x08000000)
    machine.boot()
    machine.peripheral("usart1").queue_rx(bytes([0x55]) * 32)
    machine.attach_coverage(CoverageMap())
    return machine


def _observe(machine: Machine) -> dict:
    started = time.perf_counter()
    result = machine.run()
    elapsed = time.perf_counter() - started
    usart = machine.peripheral("usart1")
    tim = machine.peripheral("tim2")
    systick = machine.peripheral("systick")
    adc = machine.peripheral("adc1")
    dma = machine.peripheral("dma1")
    gpio = machine.peripheral("gpioa")
    _assert_native_dirty(machine)
    return {
        "status": result.status,
        "detail": result.detail,
        "instructions": result.instructions,
        "pc": result.pc & ~1,
        "tx": bytes(usart.tx),
        "rx": bytes(usart.rx),
        "systick": (systick.val, systick.countflag, systick.ctrl, systick.irq_pending),
        "tim": (tim.read(0x24, 4), tim.read(0x10, 4), tim._acc),
        "adc": (adc.sr, adc._dr, adc._armed),
        "dma_isr": dma.read(0, 4),
        "gpio_odr": gpio.cells.get(0x0C, 0),
        "sram": machine.read_memory(0x20000100, 16),
        "coverage": machine._coverage_map.snapshot_bytes(),
        "recent": (tuple(machine._recent_pcs), tuple(machine._recent_edges)),
        "elapsed": elapsed,
        "fast": machine.fast_block_count,
        "native": type(machine._native).__name__ if machine._native is not None else None,
    }


def _assert_native_dirty(machine: Machine) -> None:
    """The native dirty list must match a full Python rescan of the bitmap."""
    coverage = machine._coverage_map
    if coverage is None or type(machine._native).__name__ != "RustEngine":
        return
    if not machine.fast_block_count:
        return
    assert machine._native.native_dirty, "end_run did not use the native dirty scan"
    collected = list(coverage.dirty)
    coverage.rebuild_dirty()
    assert collected == list(coverage.dirty)


def test_rust_core_matches_pure_python(monkeypatch):
    _require_rust()
    python = _observe(_machine(monkeypatch, rust=False, instructions=4000, native_block="0"))
    rust = _observe(_machine(monkeypatch, rust=True, instructions=4000))
    assert rust["native"] == "RustEngine"
    assert python["native"] is None
    assert rust["fast"] > 100
    for key in (
        "status",
        "instructions",
        "pc",
        "tx",
        "rx",
        "systick",
        "tim",
        "adc",
        "dma_isr",
        "gpio_odr",
        "sram",
        "coverage",
        "recent",
    ):
        assert rust[key] == python[key], key


def test_rust_snapshot_restore_matches_python(monkeypatch):
    _require_rust()

    def twice(rust: bool) -> dict:
        machine = _machine(monkeypatch, rust=rust, instructions=1500, native_block="0" if not rust else "1")
        first = machine.run()
        snap = machine.snapshot()
        machine.restore(snap)
        machine.attach_coverage(CoverageMap())
        second = machine.run()
        return {
            "first": first.instructions,
            "second": second.instructions,
            "tx": bytes(machine.peripheral("usart1").tx),
            "sram": machine.read_memory(0x20000100, 8),
            "coverage": machine._coverage_map.snapshot_bytes(),
            "systick": machine.peripheral("systick").val,
            "tim": machine.peripheral("tim2").read(0x24, 4),
        }

    assert twice(True) == twice(False)


def test_mmio_scan_is_much_faster_than_main(monkeypatch):
    """30k-instruction STM32F103 scan: Rust core versus pure Python.

    On main (050c594) the C block hook republishes the NVIC on every USART
    access, so this loop is slower than pure Python. The number printed here
    is the one the PR description reports.
    """
    _require_rust()
    python = _observe(_machine(monkeypatch, rust=False, instructions=30000, native_block="0"))
    monkeypatch.setenv("JIG_RUST_CORE", "0")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1")
    native = _observe(_machine(monkeypatch, rust=False, instructions=30000, native_block="1"))
    rust = _observe(_machine(monkeypatch, rust=True, instructions=30000))
    print(
        f"\nmmio-scan 30000 insns: "
        f"python {python['elapsed']*1000:.1f} ms ({1/python['elapsed']:.1f} exec/s), "
        f"native-c {native['elapsed']*1000:.1f} ms ({1/native['elapsed']:.2f} exec/s), "
        f"rust {rust['elapsed']*1000:.1f} ms ({1/rust['elapsed']:.1f} exec/s)"
    )
    assert rust["instructions"] == python["instructions"] == 30000
    assert rust["tx"] == python["tx"]
    assert rust["coverage"] == python["coverage"]
    assert rust["sram"] == python["sram"]
    assert rust["elapsed"] * 10 < python["elapsed"]


def test_bitband_alias_stays_native_and_matches_python(monkeypatch):
    """GPIO ODR and SRAM bit-band aliases stay out of the Python callback.

    The pure-Python block hook is the oracle (``JIG_RUST_CORE=0``). A run
    that stops on the instruction cap may step one tail block, so a handful
    of Python callbacks can remain. The fast path itself must not fall through.
    """
    _require_rust()
    from rehost.peripherals.bitband import Bitband

    alias = 0x42000000 + (0x4001080C - 0x40000000) * 32
    assert alias == 0x42210180
    source = f"""
        .word 0x20001000
        .thumb_word reset
reset:
        movw r0, #{alias & 0xFFFF}
        movt r0, #{(alias >> 16) & 0xFFFF}
        movw r2, #0
        movt r2, #0x2200
        movw r4, #0x0100
        movt r4, #0x2000
        movs r1, #1
loop:
        str r1, [r0]
        str r1, [r2]
        ldr r3, [r0]
        str r3, [r4]
        b loop
"""
    original_write = Bitband.write
    original_read = Bitband.read

    def _run(rust: bool, instructions: int) -> dict:
        calls = {"n": 0}

        def write(self, offset, size, value):
            calls["n"] += 1
            return original_write(self, offset, size, value)

        def read(self, offset, size):
            calls["n"] += 1
            return original_read(self, offset, size)

        monkeypatch.setattr(Bitband, "write", write)
        monkeypatch.setattr(Bitband, "read", read)
        monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if rust else "0")
        image, _labels = assemble_image(source, base=0x08000000)
        config = parse_config(
            {
                "name": "bitband",
                "arch": "cortex-m",
                "chip": "stm32f103",
                "chip_config": {"sram_kb": 64, "flash_kb": 64},
                "boot": {"mode": "vector", "vector_base": 0x08000000},
                "run": {
                    "execution": "block",
                    "block_rejoin": True,
                    "timeout_ms": 0,
                    "max_instructions": instructions,
                    "halt_on_bkpt": True,
                    "trace_limit": 0,
                },
                "unmapped": {"action": "log", "read_default": 0, "log": False},
            }
        )
        machine = Machine(config)
        machine.load_image(image, base=0x08000000)
        machine.boot()
        machine.attach_coverage(CoverageMap())
        started = time.perf_counter()
        result = machine.run()
        elapsed = time.perf_counter() - started
        _assert_native_dirty(machine)
        native = machine._native
        return {
            "instructions": result.instructions,
            "pc": result.pc & ~1,
            "odr": machine.peripheral("gpioa").cells.get(0x0C, 0),
            "sram": machine.read_memory(0x20000000, 4),
            "seen": machine.read_memory(0x20000100, 4),
            "coverage": machine._coverage_map.snapshot_bytes(),
            "calls": calls["n"],
            "fallback": 0 if native is None else int(getattr(native, "mmio_fallback", 0)),
            "fallback_addrs": [] if native is None else list(getattr(native, "mmio_fallback_addrs", ())),
            "elapsed": elapsed,
            "fast": machine.fast_block_count,
        }

    python = _run(False, 8000)
    rust = _run(True, 8000)
    assert rust["fast"] > 100
    assert rust["instructions"] == python["instructions"] == 8000
    assert rust["pc"] == python["pc"]
    assert rust["odr"] == python["odr"] == 1
    assert rust["sram"] == python["sram"]
    assert rust["seen"] == python["seen"] == b"\x01\x00\x00\x00"
    assert rust["coverage"] == python["coverage"]
    assert rust["fallback"] == 0
    assert rust["fallback_addrs"] == []
    assert python["calls"] > 1000
    assert rust["calls"] < 32

    python_fast = _run(False, 50000)
    rust_fast = _run(True, 50000)
    print(
        f"\nbitband 50000 insns: "
        f"python {python_fast['elapsed']*1000:.1f} ms, "
        f"rust {rust_fast['elapsed']*1000:.1f} ms, "
        f"python callbacks {python_fast['calls']} -> {rust_fast['calls']}"
    )
    assert rust_fast["coverage"] == python_fast["coverage"]
    assert rust_fast["odr"] == python_fast["odr"]
    assert rust_fast["fallback"] == 0
    assert rust_fast["calls"] < 32
    assert rust_fast["elapsed"] * 1.2 < python_fast["elapsed"]


# Interrupt-driven STM32F103 / GD32F103 shape: USART1 RXNE (IRQ 37), TIM2
# (IRQ 28), and SysTick. The ISR drains DR into SRAM and returns with
# ``bx lr``. ``idle_instructions`` halts once RX is empty and TX stays quiet.
_IRQ = """
        .word 0x20010000
        .thumb_word reset
        .zero 52
        .thumb_word systick_isr
        .zero 112
        .thumb_word tim2_isr
        .zero 32
        .thumb_word usart1_isr
reset:
        movw r0, #0xE100
        movt r0, #0xE000
        movs r1, #1
        lsls r1, r1, #28
        str r1, [r0, #0]
        movs r1, #1
        lsls r1, r1, #5
        str r1, [r0, #4]
        movw r0, #0x0000
        movt r0, #0x4000
        movs r1, #0
        str r1, [r0, #40]
        movs r1, #49
        str r1, [r0, #44]
        movs r1, #1
        str r1, [r0, #12]
        str r1, [r0, #0]
        movw r0, #0xE010
        movt r0, #0xE000
        movs r1, #80
        str r1, [r0, #4]
        movs r1, #0
        str r1, [r0, #8]
        movs r1, #7
        str r1, [r0, #0]
        movw r0, #0x0400
        movt r0, #0x2000
        movw r1, #0x0000
        movt r1, #0x2000
        str r0, [r1, #0]
        cpsie i
        b loop
loop:
        b loop
usart1_isr:
        movw r0, #0x3804
        movt r0, #0x4001
        ldr r1, [r0, #0]
        movw r2, #0x0000
        movt r2, #0x2000
        ldr r3, [r2, #0]
        str r1, [r3, #0]
        adds r3, #4
        str r3, [r2, #0]
        bx lr
systick_isr:
        movw r0, #0x0004
        movt r0, #0x2000
        ldr r1, [r0, #0]
        adds r1, #1
        str r1, [r0, #0]
        bx lr
tim2_isr:
        movw r0, #0x0000
        movt r0, #0x4000
        movs r1, #0
        str r1, [r0, #16]
        movw r0, #0x0008
        movt r0, #0x2000
        ldr r1, [r0, #0]
        adds r1, #1
        str r1, [r0, #0]
        bx lr
"""


def _irq_machine(monkeypatch, *, rust: bool, source: str = _IRQ):
    from rehost.fuzz import PersistentHarness

    monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "0" if not rust else "1")
    image, _labels = assemble_image(source, base=0x08000000)
    config = parse_config(
        {
            "name": "irq-idle",
            "arch": "cortex-m",
            "chip": "stm32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 64},
            "clock": {"cpu_hz": 72_000_000},
            "boot": {"mode": "vector", "vector_base": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 0,
                "max_instructions": 30000,
                "halt_on_bkpt": True,
                "trace_limit": 0,
            },
            "unmapped": {"action": "log", "read_default": 0, "log": False},
            "fuzz": {
                "mode": "uart",
                "uart": {"name": "usart1", "max_size": 256},
                "checkpoint": {"mode": "boot"},
                "exec": {"max_instructions": 30000, "idle_instructions": 4000},
                "hang_on_limit": False,
            },
        }
    )
    machine = Machine(config)
    machine.load_image(image, base=0x08000000)
    machine.boot()
    machine.attach_coverage(CoverageMap())
    return machine, PersistentHarness(machine)


def _irq_observe(machine, harness) -> dict:
    started = time.perf_counter()
    result = harness.exec_one(bytes(range(256)))
    elapsed = time.perf_counter() - started
    native = machine._native
    entries = returns = 0
    if native is not None and type(native).__name__ == "RustEngine":
        got_e = ctypes_counts(native)
        entries, returns = got_e
    return {
        "status": result.status,
        "detail": result.detail,
        "instructions": result.instructions,
        "pc": result.pc & ~1,
        "tx": bytes(machine.peripheral("usart1").tx),
        "head": machine.read_memory(0x20000000, 16),
        "buf": machine.read_memory(0x20000400, 256 * 4),
        "coverage": machine._coverage_map.snapshot_bytes(),
        "recent": (tuple(machine._recent_pcs), tuple(machine._recent_edges)),
        "elapsed": elapsed,
        "slow": 0 if native is None else int(getattr(native, "slow_trips", 0)),
        "defer": False if native is None else bool(getattr(native, "defer_used", False)),
        "entries": entries,
        "returns": returns,
        "native": type(native).__name__ if native is not None else None,
    }


def ctypes_counts(native) -> tuple[int, int]:
    import ctypes

    entries = ctypes.c_uint64()
    returns = ctypes.c_uint64()
    native.lib.jig_core_exc_counts(native.handle, ctypes.byref(entries), ctypes.byref(returns))
    return int(entries.value), int(returns.value)


def test_irq_idle_matches_python_and_stays_in_rust(monkeypatch):
    """30k-instruction USART RXNE run with idle_instructions stays in Rust.

    Pure Python pays a full device flush on every exception entry and
    EXC_RETURN, and the quiet-idle hook used to force defer on every block.
    """
    _require_rust()
    python_m, python_h = _irq_machine(monkeypatch, rust=False)
    python = _irq_observe(python_m, python_h)
    rust_m, rust_h = _irq_machine(monkeypatch, rust=True)
    rust = _irq_observe(rust_m, rust_h)
    print(
        f"\nirq-idle 256-byte RX: "
        f"python {python['elapsed']*1000:.1f} ms ({1/python['elapsed']:.2f} exec/s), "
        f"rust {rust['elapsed']*1000:.1f} ms ({1/rust['elapsed']:.1f} exec/s), "
        f"slow {rust['slow']} defer {rust['defer']} "
        f"entries {rust['entries']} returns {rust['returns']} "
        f"insns {rust['instructions']}"
    )
    assert rust["native"] == "RustEngine"
    assert rust["status"] == python["status"] == "halted"
    assert rust["detail"] == python["detail"]
    assert "rx empty and tx quiet for 4000 instructions" in rust["detail"]
    for key in ("instructions", "pc", "tx", "head", "buf", "coverage", "recent"):
        assert rust[key] == python[key], key
    assert rust["defer"] is False
    assert rust["slow"] == 0
    assert rust["entries"] > 256
    assert rust["returns"] > 256
    assert rust["elapsed"] * 15 < python["elapsed"]


# USART1 ISR returns with ``pop.w {r4, pc}`` instead of ``bx lr``.
# The stacked word is EXC_RETURN, which the step gate has to consume.
_IRQ_POPW = _IRQ.replace(
    """        str r3, [r2, #0]
        bx lr
systick_isr:""",
    """        str r3, [r2, #0]
        mov r5, lr
        add r6, sp, #0
        subs r6, #8
        movs r4, #0x21
        str r4, [r6, #0]
        str r5, [r6, #4]
        mov sp, r6
        .word 0x8010E8BD
systick_isr:""",
)


def test_thumb2_pop_return_stays_in_rust(monkeypatch):
    """A Thumb-2 ``ldmia`` that loads PC is stepped in Rust, like ``bx lr``.

    ``pop.w {r4, pc}`` is that same encoding with SP writeback. The block is
    sensitive, so without the step gate it would be a slow-path trip.
    """
    _require_rust()
    source = """
        .word 0x20010000
        .thumb_word reset
reset:
        movw r0, #0x1000
        movt r0, #0x2000
        .word 0x8010E8B0
land:
        movw r1, #0
        movt r1, #0x2000
        str r4, [r1, #0]
        mov r2, r0
        str r2, [r1, #4]
        bkpt #0
    """
    image, labels = assemble_image(source, base=0x08000000)
    target = labels["land"] | 1

    def run(rust: bool) -> dict:
        monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if rust else "0")
        config = parse_config(
            {
                "name": "popw",
                "arch": "cortex-m",
                "chip": "stm32f103",
                "chip_config": {"sram_kb": 64, "flash_kb": 64},
                "boot": {"mode": "vector", "vector_base": 0x08000000},
                "run": {
                    "execution": "block",
                    "block_rejoin": True,
                    "timeout_ms": 0,
                    "max_instructions": 1000,
                    "halt_on_bkpt": True,
                    "trace_limit": 0,
                },
            }
        )
        machine = Machine(config)
        machine.load_image(image, base=0x08000000)
        machine.boot()
        machine.write_memory(0x20001000, (0x44).to_bytes(4, "little") + target.to_bytes(4, "little"))
        result = machine.run()
        native = machine._native
        return {
            "status": result.status,
            "detail": result.detail,
            "r4": machine.read_u32(0x20000000),
            "r0": machine.read_u32(0x20000004),
            "slow": 0 if native is None else int(getattr(native, "slow_trips", 0)),
        }

    python = run(False)
    rust = run(True)
    assert python["status"] == "halted", python["detail"]
    assert rust["status"] == python["status"]
    assert rust["r4"] == python["r4"] == 0x44
    assert rust["r0"] == python["r0"] == 0x20001008
    assert rust["slow"] == 0


def test_thumb2_exc_pop_matches_python_and_stays_in_rust(monkeypatch):
    """Handler ``pop.w {r4, pc}`` of EXC_RETURN stays inside the step gate."""
    _require_rust()
    python_m, python_h = _irq_machine(monkeypatch, rust=False, source=_IRQ_POPW)
    python = _irq_observe(python_m, python_h)
    rust_m, rust_h = _irq_machine(monkeypatch, rust=True, source=_IRQ_POPW)
    rust = _irq_observe(rust_m, rust_h)
    assert rust["native"] == "RustEngine"
    assert rust["status"] == python["status"] == "halted"
    for key in ("instructions", "pc", "tx", "head", "buf", "coverage", "recent"):
        assert rust[key] == python[key], key
    assert rust["slow"] == 0
    assert rust["returns"] > 256


def test_irq_policy_samples_thumb2_pop_blocks(monkeypatch):
    """``post_config`` still pends from a ``pop.w`` block, and at the same PC.

    Stepping that block in Rust used to skip ``irq_policy.before_service``.
    The pend then moved, and a fixed instruction budget stopped elsewhere.
    """
    _require_rust()
    source = """
        .word 0x20010000
        .thumb_word reset
        .zero 56
        .thumb_word irq0
reset:
        movw r0, #0xE100
        movt r0, #0xE000
        movs r1, #1
        str r1, [r0, #0]
        cpsie i
        movs r7, #50
loop:
        movw r0, #8
        movt r0, #0x2000
        ldr r0, [r0, #0]
        add r1, sp, #0
        subs r1, #8
        movs r4, #1
        str r4, [r1, #0]
        str r0, [r1, #4]
        mov sp, r1
        .word 0x8010e8bd
after:
        subs r7, #1
        bne loop
        bkpt #0
irq0:
        movw r3, #4
        movt r3, #0x2000
        ldr r2, [r3, #0]
        adds r2, #1
        str r2, [r3, #0]
        bx lr
    """
    image, labels = assemble_image(source, base=0x08000000)

    def run(rust: bool) -> dict:
        monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1" if rust else "0")
        config = parse_config(
            {
                "name": "pop-policy",
                "arch": "cortex-m",
                "chip": "stm32f103",
                "chip_config": {"sram_kb": 64, "flash_kb": 64},
                "boot": {"mode": "vector", "vector_base": 0x08000000},
                "run": {
                    "execution": "block",
                    "block_rejoin": True,
                    "timeout_ms": 0,
                    "max_instructions": 500,
                    "halt_on_bkpt": True,
                    "trace_limit": 0,
                    "irq_policy": True,
                },
                "unmapped": {"action": "log", "read_default": 0, "log": False},
            }
        )
        machine = Machine(config)
        machine.load_image(image, base=0x08000000)
        machine.boot()
        machine.write_u32(0x20000008, labels["after"] | 1)
        result = machine.run()
        native = machine._native
        return {
            "status": result.status,
            "pc": result.pc & ~1,
            "instructions": result.instructions,
            "hits": machine.read_u32(0x20000004),
            "events": [(e["irq"], e["reason"], e["instructions"], e["pc"]) for e in machine.irq_policy.events],
            "slow": 0 if native is None else int(getattr(native, "slow_trips", 0)),
        }

    python = run(False)
    rust = run(True)
    assert python["events"] == [(0, "config", 37, "0x8000066")]
    assert rust["status"] == python["status"]
    assert rust["pc"] == python["pc"]
    assert rust["instructions"] == python["instructions"]
    assert rust["hits"] == python["hits"] == 1
    assert rust["events"] == python["events"]
    assert rust["slow"] == 0


def test_rs485_usart_is_claimed_and_blocks_stay_in_rust(monkeypatch):
    """USART3 with ``uart_rs485`` is a Rust USART. Straight blocks do not yield.

    DE still lives on the Python GPIO (the pin watch is what unclaims the
    port). That is a per-access fallback, not ``uart_hot``. The transceiver
    still sees the data byte: TX is reported when DR is written, and the
    character time is one deadline rather than a callback per block.
    """
    _require_rust()
    monkeypatch.setenv("JIG_RUST_CORE", "1")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1")
    source = """
        .word 0x20010000
        .thumb_word reset
reset:
        movw r0, #0x7400
        movt r0, #0x4000
        ldr r1, [r0, #0]
        movw r0, #0x0000
        movt r0, #0x4001
        ldr r1, [r0, #0]
        movw r0, #0x2000
        movt r0, #0x4002
        ldr r1, [r0, #0]
        movw r0, #0x0800
        movt r0, #0x4001
        movw r1, #0x4444
        movt r1, #0x4144
        str r1, [r0, #4]
        movw r1, #0x4000
        str r1, [r0, #16]
        movw r0, #0x4800
        movt r0, #0x4000
        movs r1, #0x55
        str r1, [r0, #4]
        movs r2, #8
outer:
        movw r3, #0xFFFF
inner:
        subs r3, #1
        bne inner
        subs r2, #1
        bne outer
        bkpt #0
    """
    image, _labels = assemble_image(source, base=0x08000000)
    config = parse_config(
        {
            "name": "rs485-claim",
            "arch": "cortex-m",
            "chip": "stm32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 64},
            "devices": [
                {
                    "name": "rs485",
                    "kind": "uart_rs485",
                    "peripheral": "usart3",
                    "de": "PA14",
                    "re": "tied",
                    "baud": 500000,
                    "format": "8N1",
                    "follow_usart": False,
                }
            ],
            "boot": {"mode": "vector", "vector_base": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 0,
                "max_instructions": 2_000_000,
                "halt_on_bkpt": True,
                "trace_limit": 0,
            },
        }
    )
    machine = Machine(config)
    uart = machine.peripheral("usart3")
    native = machine._native
    assert type(native).__name__ == "RustEngine"
    assert id(uart) in native._by_plugin
    machine.load_image(image, base=0x08000000)
    machine.boot()
    result = machine.run()
    assert result.status == "halted", result.detail
    link = uart.rs485
    addrs = list(native.mmio_fallback_addrs)
    print(
        f"\nrs485 claim: insns {result.instructions} slow {native.slow_trips} "
        f"link_syncs {native.link_syncs} fast {machine._fast_block_count} "
        f"tx {bytes(uart.tx).hex()} delivered {link.bus.chars_delivered} "
        f"blocked {link.stats.tx_blocked} fallback {[hex(a) for a in addrs]}"
    )
    assert bytes(uart.tx) == b"\x55"
    assert link.stats.tx_chars == 1
    assert link.stats.tx_blocked == 0
    assert link.bus.chars_delivered == 1
    assert native.slow_trips == 0
    assert result.instructions > 100_000
    assert native.link_syncs < 64
    assert machine._fast_block_count > native.link_syncs * 100
    assert 0x40004800 not in addrs and 0x40004804 not in addrs
    # DAC, the flash controller, and AFIO are claimed. The watched GPIO
    # port still falls through; RCC is not touched by this guest.
    assert 0x40007400 not in addrs
    assert 0x40022000 not in addrs
    assert 0x40010000 not in addrs
    assert any(0x40010800 <= addr < 0x40010C00 for addr in addrs)


# Readback of DAC.CR / SWTRIGR and FLASH_ACR, then the unmodeled ready-bit
# loops GCC emits for ``while (!(reg & 1))``. A store after the DAC poll
# must stick: the word is modeled and the poll does not set the bit again.
_DAC_FLASH = """
        .word 0x20001000
        .thumb_word reset
reset:
        movs r2, #1
        movw r1, #0x7400
        movt r1, #0x4000
        movs r3, #0x44
        str r3, [r1, #4]
        movs r3, #0x11
        strb r3, [r1, #1]
dac:
        ldr r0, [r1]
        ands r0, r2
        beq dac
        movw r4, #0
        movt r4, #0x2000
        str r0, [r4, #0]
        ldr r0, [r1, #4]
        str r0, [r4, #4]
        ldrb r0, [r1, #1]
        str r0, [r4, #8]
        movs r3, #0
        str r3, [r1]
        ldr r0, [r1]
        str r0, [r4, #12]
        movw r1, #0x2000
        movt r1, #0x4002
        movs r3, #5
        str r3, [r1]
        ldr r0, [r1]
        str r0, [r4, #16]
        adds r1, #12
flash:
        ldr r0, [r1]
        ands r0, r2
        beq flash
        str r0, [r4, #20]
        bkpt #0
"""


def _dac_flash_machine(monkeypatch, *, rust: bool) -> Machine:
    monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1")
    image, _labels = assemble_image(_DAC_FLASH, base=0x08000000)
    config = parse_config(
        {
            "name": "dac-flash",
            "arch": "cortex-m",
            "chip": "gd32f103",
            "chip_config": {"sram_kb": 64, "flash_kb": 64},
            "boot": {"mode": "vector", "vector_base": 0x08000000},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 2000,
                "max_instructions": 5000,
                "halt_on_bkpt": True,
                "trace_limit": 0,
            },
        }
    )
    machine = Machine(config)
    machine.load_image(image, base=0x08000000)
    machine.boot()
    return machine


def _dac_flash_view(machine: Machine) -> dict:
    native = machine._native
    return {
        "sram": machine.read_memory(0x20000000, 24),
        "cr": machine.peripheral("dac").cells.get(0, 0),
        "swtrig": machine.peripheral("dac").cells.get(4, 0),
        "acr": machine.peripheral("flash_if").cells.get(0, 0),
        "sr": machine.peripheral("flash_if").cells.get(0x0C, 0),
        "sticky": dict(machine.poll.sticky),
        "events": list(machine.poll.events),
        "fallback": list(getattr(native, "mmio_fallback_addrs", []) or []),
    }


def test_dac_and_flash_match_python_and_leave_the_fallback_log(monkeypatch, caplog):
    """DAC and the flash controller stay in Rust, including their ready-bit poll."""
    import logging

    _require_rust()
    caplog.set_level(logging.INFO, logger="rehost.poll")
    python = _dac_flash_machine(monkeypatch, rust=False)
    python_result = python.run()
    assert python_result.status == "halted", python_result.detail
    python_view = _dac_flash_view(python)

    rust = _dac_flash_machine(monkeypatch, rust=True)
    assert type(rust._native).__name__ == "RustEngine"
    assert id(rust.peripheral("dac")) in rust._native._by_plugin
    assert id(rust.peripheral("flash_if")) in rust._native._by_plugin
    rust_result = rust.run()
    assert rust_result.status == "halted", rust_result.detail
    rust_view = _dac_flash_view(rust)

    assert rust_view["sram"] == python_view["sram"]
    assert rust_view["sram"] == bytes.fromhex("01000000 44000000 11000000 00000000 05000000 01000000".replace(" ", ""))
    assert rust_view["cr"] == python_view["cr"] == 0
    assert rust_view["swtrig"] == python_view["swtrig"] == 0x44
    assert rust_view["acr"] == python_view["acr"] == 5
    assert rust_view["sr"] == python_view["sr"] == 1
    assert rust_view["sticky"] == python_view["sticky"] == {0x4002200C: 1}
    assert rust_view["events"] == python_view["events"]
    assert "spinning on DAC.CR bit 0, satisfied after 8 reads" in rust_view["events"]
    assert "spinning on FLASH_IF.SR bit 0, satisfied after 8 reads" in rust_view["events"]
    for addr in (0x40007400, 0x40007404, 0x40022000, 0x4002200C):
        assert addr not in rust_view["fallback"]
    # Stage 3 leftovers are not on this guest. The claim must not invent any.
    assert rust_view["fallback"] == []

    snap = rust.snapshot()
    rust.write_mmio(0x4002200C, 0, 4)
    assert rust.read_mmio(0x4002200C, 4) == 0
    rust.restore(snap)
    assert rust.read_mmio(0x4002200C, 4) == 1
    assert rust.poll.sticky[0x4002200C] == 1
    assert rust.peripheral("dac").cells.get(4, 0) == 0x44


# F1 RCC enable words, AFIO.MAPR, and EXTI SWIER/PR. The poll is the same
# shape GCC emits for ``while (!(reg & 1))`` on an unmodeled enable bit.
_F1_WINDOWS = """
        .word 0x20001000
        .thumb_word reset
reset:
        movs r3, #1
        movw r4, #0
        movt r4, #0x2000
        movw r0, #0x1000
        movt r0, #0x4002
        movs r1, #1
        lsls r1, r1, #24
        str r1, [r0]
        ldr r2, [r0]
        str r2, [r4]
        movs r1, #0x41
        str r1, [r0, #0x18]
        ldr r2, [r0, #0x18]
        str r2, [r4, #4]
        movs r1, #0x55
        str r1, [r0, #0x2C]
        ldr r2, [r0, #0x2C]
        str r2, [r4, #8]
        adds r0, #0x1C
spin:
        ldr r2, [r0]
        ands r2, r3
        beq spin
        str r2, [r4, #12]
        movw r0, #4
        movt r0, #0x4001
        movs r1, #7
        str r1, [r0]
        ldr r2, [r0]
        str r2, [r4, #16]
        movw r0, #0x400
        movt r0, #0x4001
        movs r1, #5
        str r1, [r0]
        movs r1, #1
        str r1, [r0, #0x10]
        ldr r2, [r0, #0x14]
        str r2, [r4, #20]
        str r1, [r0, #0x14]
        ldr r2, [r0, #0x14]
        str r2, [r4, #24]
        b done
done:
        bkpt #0
"""


def test_rcc_afio_and_exti_match_python_and_leave_the_fallback_log(monkeypatch, caplog):
    """gd32f103 RCC, AFIO, and EXTI stay in the core, including the enable-bit poll."""
    import logging

    _require_rust()
    caplog.set_level(logging.INFO, logger="rehost.poll")
    image, _labels = assemble_image(_F1_WINDOWS, base=0x08000000)

    def run(rust: bool) -> dict:
        monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
        monkeypatch.setenv("JIG_NATIVE_BLOCK", "1")
        config = parse_config(
            {
                "name": "f1-windows",
                "arch": "cortex-m",
                "chip": "gd32f103",
                "chip_config": {"sram_kb": 64, "flash_kb": 64},
                "boot": {"mode": "vector", "vector_base": 0x08000000},
                "run": {
                    "execution": "block",
                    "block_rejoin": True,
                    "timeout_ms": 2000,
                    "max_instructions": 5000,
                    "halt_on_bkpt": True,
                    "trace_limit": 0,
                },
            }
        )
        machine = Machine(config)
        machine.load_image(image, base=0x08000000)
        machine.boot()
        result = machine.run()
        native = machine._native
        return {
            "status": result.status,
            "detail": result.detail,
            "sram": machine.read_memory(0x20000000, 28),
            "cr": machine.peripheral("rcc").cells.get(0, 0),
            "apb2enr": machine.peripheral("rcc").cells.get(0x18, 0),
            "cfg1": machine.peripheral("rcc").cells.get(0x2C, 0),
            "apb1enr": machine.peripheral("rcc").cells.get(0x1C, 0),
            "mapr": machine.peripheral("afio").cells.get(4, 0),
            "imr": machine.peripheral("exti").cells.get(0, 0),
            "swier": machine.peripheral("exti").cells.get(0x10, 0),
            "pr": machine.peripheral("exti").cells.get(0x14, 0),
            "sticky": dict(machine.poll.sticky),
            "events": list(machine.poll.events),
            "fallback": list(getattr(native, "mmio_fallback_addrs", []) or []),
            "slow": 0 if native is None else int(getattr(native, "slow_trips", 0)),
            "native": type(native).__name__ if native is not None else "",
            "claimed": sorted(
                name
                for name in ("rcc", "afio", "exti")
                if native is not None
                and hasattr(native, "_by_plugin")
                and id(machine.peripheral(name)) in native._by_plugin
            ),
        }

    python = run(False)
    assert python["status"] == "halted", python["detail"]
    rust = run(True)
    assert rust["native"] == "RustEngine"
    assert rust["claimed"] == ["afio", "exti", "rcc"]
    assert rust["status"] == python["status"]
    assert rust["sram"] == python["sram"]
    for key in ("cr", "apb2enr", "cfg1", "apb1enr", "mapr", "imr", "swier", "pr", "sticky", "events"):
        assert rust[key] == python[key], key
    assert rust["cr"] == 1 << 24
    assert rust["apb2enr"] == 0x41
    assert rust["cfg1"] == 0x55
    assert rust["apb1enr"] == 1
    assert rust["mapr"] == 7
    assert rust["imr"] == 5
    assert rust["swier"] == 1
    assert rust["pr"] == 0
    assert rust["sticky"][0x4002101C] == 1
    for addr in (
        0x40021000,
        0x40021018,
        0x4002101C,
        0x4002102C,
        0x40010004,
        0x40010400,
        0x40010410,
        0x40010414,
    ):
        assert addr not in rust["fallback"], hex(addr)
    assert rust["fallback"] == []
    assert rust["slow"] <= 1
