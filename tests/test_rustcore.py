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
