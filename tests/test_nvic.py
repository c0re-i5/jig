# SPDX-License-Identifier: MIT
"""Cortex-M exception entry, NVIC priority, SysTick, and external IRQs."""

from __future__ import annotations

import struct

import pytest

from rehost.errors import ConfigError
from rehost.nvic import (
    EXC_SYSTICK,
    NUM_EXTERNAL,
    REDIRECT,
    SKIP,
    Nvic,
)
from rehost.snapshot import Snapshot
from tests.helpers import machine_from_asm

_SYSTICK = {
    "name": "systick",
    "base": 0xE000E010,
    "size": 0x10,
    "perms": "rw",
    "peripheral": "systick",
}


class FakeCore:
    """Register file and sparse memory for entry/exit tests without Unicorn."""

    def __init__(self) -> None:
        self.regs = {f"r{index}": 0 for index in range(13)}
        self.regs.update(
            {
                "sp": 0,
                "lr": 0,
                "pc": 0,
                "xpsr": 1 << 24,
                "msp": 0,
                "psp": 0,
                "control": 0,
                "primask": 0,
                "basepri": 0,
                "faultmask": 0,
            }
        )
        self.mem: dict[int, int] = {}

    def read_reg(self, name: str) -> int:
        return self.regs[name]

    def write_reg(self, name: str, value: int) -> None:
        self.regs[name] = value & 0xFFFFFFFF

    def read_mem(self, address: int, size: int) -> bytes:
        return bytes(self.mem.get((address + index) & 0xFFFFFFFF, 0) for index in range(size))

    def write_mem(self, address: int, data: bytes) -> None:
        for index, byte in enumerate(data):
            self.mem[(address + index) & 0xFFFFFFFF] = byte

    def w32(self, address: int, value: int) -> None:
        self.write_mem(address, struct.pack("<I", value & 0xFFFFFFFF))

    def r32(self, address: int) -> int:
        return int.from_bytes(self.read_mem(address, 4), "little")


def _vector_table(*handlers: tuple[int, str], sp: int = 0x20001000) -> str:
    by_exc = dict(handlers)
    lines = [f".word {sp:#x}", ".thumb_word reset"]
    for exc in range(2, 18):
        handler = by_exc.get(exc)
        lines.append(f".thumb_word {handler}" if handler else ".word 0")
    return "\n".join(lines) + "\n"


def test_entry_stacks_frame_aligns_and_returns():
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = 0x20001000
    core.regs["sp"] = 0x20001000
    core.regs["r0"] = 0x11
    core.regs["r1"] = 0x22
    core.regs["lr"] = 0xFFFFFFFF
    core.regs["pc"] = 0x40
    core.w32(EXC_SYSTICK * 4, 0x81)
    nvic.systick_pending = True
    nvic.enter(EXC_SYSTICK, 0x40)
    assert nvic.fault is None
    frame = 0x20001000 - 32
    assert core.regs["sp"] == frame
    assert core.regs["lr"] == 0xFFFFFFF9
    assert core.regs["pc"] & ~1 == 0x80
    assert core.regs["xpsr"] & 0x1FF == EXC_SYSTICK
    assert (core.regs["control"] & 0x2) == 0
    assert core.r32(frame) == 0x11
    assert core.r32(frame + 4) == 0x22
    assert core.r32(frame + 20) == 0xFFFFFFFF
    assert core.r32(frame + 24) == 0x40
    stacked = core.r32(frame + 28)
    assert stacked & (1 << 24)
    assert (stacked & 0x1FF) == 0
    assert (stacked & (1 << 9)) == 0
    assert not nvic.systick_pending
    assert EXC_SYSTICK in nvic.active

    core.regs["r0"] = 0x99
    nvic.exception_return(0xFFFFFFF9)
    assert nvic.fault is None
    assert core.regs["r0"] == 0x11
    assert core.regs["r1"] == 0x22
    assert core.regs["lr"] == 0xFFFFFFFF
    assert core.regs["pc"] & ~1 == 0x40
    assert core.regs["sp"] == 0x20001000
    assert (core.regs["xpsr"] & 0x1FF) == 0
    assert EXC_SYSTICK not in nvic.active


def test_entry_clears_sp_low_bits_before_stkalign():
    """Odd MSP/PSP still enter. RAZ happens before the 8-byte adjust."""
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = core.regs["sp"] = 0x20001003
    core.w32(EXC_SYSTICK * 4, 0x81)
    nvic.enter(EXC_SYSTICK, 0x40)
    assert nvic.fault is None
    frame = 0x20001000 - 32
    assert core.regs["sp"] == frame
    assert core.regs["msp"] == frame
    assert core.r32(frame + 28) & (1 << 9) == 0

    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = 0x20002000
    core.regs["psp"] = core.regs["sp"] = 0x20000807
    core.regs["control"] = 2
    core.w32(EXC_SYSTICK * 4, 0x101)
    nvic.enter(EXC_SYSTICK, 0x20)
    assert nvic.fault is None
    frame = 0x20000804 - 4 - 32
    assert core.regs["psp"] == frame
    assert core.regs["sp"] == 0x20002000
    assert core.r32(frame + 28) & (1 << 9)


def test_stkalign_sets_stacked_xpsr_bit9_and_psp_uses_thread_stack():
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = 0x20001000
    core.regs["psp"] = 0x20000804
    core.regs["sp"] = 0x20000804
    core.regs["control"] = 2
    core.regs["pc"] = 0x20
    core.w32(EXC_SYSTICK * 4, 0x101)
    nvic.enter(EXC_SYSTICK, 0x20)
    assert nvic.fault is None
    assert core.regs["lr"] == 0xFFFFFFFD
    assert core.regs["msp"] == 0x20001000
    assert core.regs["sp"] == 0x20001000
    frame = 0x20000804 - 4 - 32
    assert core.regs["psp"] == frame
    assert core.r32(frame + 28) & (1 << 9)
    assert core.r32(frame + 24) == 0x20

    # Return to thread mode on PSP and undo the alignment word.
    core.regs["xpsr"] = (1 << 24) | EXC_SYSTICK
    nvic.exception_return(0xFFFFFFFD)
    assert nvic.fault is None
    assert core.regs["sp"] == 0x20000804
    assert core.regs["psp"] == 0x20000804
    assert core.regs["control"] & 0x2
    assert core.regs["pc"] & ~1 == 0x20


def test_nested_entry_writes_return_to_handler():
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = core.regs["sp"] = 0x20001000
    core.w32(16 * 4, 0x201)
    core.w32(17 * 4, 0x301)
    nvic.enter(16, 0x40)
    assert core.regs["lr"] == 0xFFFFFFF9
    nvic.enter(17, 0x200)
    assert nvic.fault is None
    assert core.regs["lr"] == 0xFFFFFFF1
    assert core.regs["xpsr"] & 0x1FF == 17
    assert nvic.active == {16, 17}


def test_priority_primask_and_basepri_select_the_exception():
    core = FakeCore()
    nvic = Nvic(core)
    nvic.external_enabled[0] = True
    nvic.external_enabled[1] = True
    nvic.external_pending[0] = True
    nvic.external_pending[1] = True
    assert nvic.select_exception() == 16

    nvic.external_priority[0] = 0x20
    assert nvic.select_exception() == 17

    nvic.external_priority[0] = 0x80
    nvic.external_priority[1] = 0x80
    core.regs["basepri"] = 0x40
    assert nvic.select_exception() is None
    nvic.external_priority[1] = 0x00
    assert nvic.select_exception() == 17

    core.regs["basepri"] = 0
    core.regs["primask"] = 1
    assert nvic.select_exception() is None
    nvic.nmi_pending = True
    assert nvic.select_exception() == 2


def test_nvic_mmio_set_clear_and_icsr():
    nvic = Nvic(FakeCore())
    assert nvic.io_read(0xE000ED00, 4, ipsr=0) == 0x410FC231
    assert nvic.io_write(0xE000E100, 4, 0x1) is True
    assert nvic.external_enabled[0] is True
    assert nvic.io_read(0xE000E100, 4, ipsr=0) == 1
    assert nvic.io_write(0xE000E180, 4, 0x1) is True
    assert nvic.external_enabled[0] is False
    assert nvic.io_write(0xE000E400, 4, 0x80) is True
    assert nvic.external_priority[0] == 0x80
    assert nvic.io_read(0xE000E400, 1, ipsr=0) == 0x80
    assert nvic.io_write(0xE000ED04, 4, 1 << 26) is True
    assert nvic.systick_pending is True
    assert nvic.io_read(0xE000ED04, 4, ipsr=0) & (1 << 26)
    assert nvic.io_write(0xE000ED04, 4, 1 << 25) is True
    assert nvic.systick_pending is False
    assert nvic.io_write(0xE000ED20, 4, 0x40 << 24) is True
    assert nvic.shpr[EXC_SYSTICK] == 0x40
    assert nvic.io_write(0xE000ED0C, 4, (0x05FA << 16) | (3 << 8)) is True
    assert nvic.prigroup == 3
    assert nvic.io_write(0xE000ED0C, 4, (0x1234 << 16) | (1 << 8)) is True
    assert nvic.prigroup == 3
    assert nvic.io_read(0xE000E010, 4, ipsr=0) is None


def test_pop_and_wfi_use_the_same_return_path():
    core = FakeCore()
    nvic = Nvic(core)
    frame = 0x20000100
    core.regs["xpsr"] = (1 << 24) | EXC_SYSTICK
    core.regs["msp"] = core.regs["sp"] = frame - 4
    core.w32(frame - 4, 0xFFFFFFF9)
    core.w32(frame + 0, 0x11)
    core.w32(frame + 24, 0x50)
    core.w32(frame + 28, 1 << 24)
    core.mem[0x80] = 0x00
    core.mem[0x81] = 0xBD  # pop {pc}
    nvic.active.add(EXC_SYSTICK)
    assert nvic.service(0x80, 2) == REDIRECT
    assert nvic.fault is None
    assert core.regs["r0"] == 0x11
    assert core.regs["pc"] & ~1 == 0x50
    assert core.regs["sp"] == frame + 32

    core.regs["pc"] = 0
    core.regs["xpsr"] = 1 << 24
    core.mem[0] = 0x30
    core.mem[1] = 0xBF
    assert nvic.service(0, 2) == SKIP
    assert core.regs["pc"] & ~1 == 2

    core.regs["pc"] = 0
    core.regs["msp"] = core.regs["sp"] = 0x20001000
    core.w32(EXC_SYSTICK * 4, 0x101)
    nvic.systick_pending = True
    assert nvic.service(0, 2) == REDIRECT
    assert core.r32(core.regs["sp"] + 24) == 2
    assert core.regs["lr"] == 0xFFFFFFF9


def test_thumb2_pop_restores_a_high_register_then_returns():
    core = FakeCore()
    nvic = Nvic(core)
    frame = 0x20000100
    core.regs["xpsr"] = (1 << 24) | 16
    core.regs["msp"] = core.regs["sp"] = frame - 8
    core.w32(frame - 8, 0x44)
    core.w32(frame - 4, 0xFFFFFFF9)
    core.w32(frame, 0x11)
    core.w32(frame + 24, 0x60)
    core.w32(frame + 28, 1 << 24)
    for index, byte in enumerate(bytes.fromhex("bde81080")):  # pop.w {r4, pc}
        core.mem[0x100 + index] = byte
    nvic.active.add(16)
    assert nvic.service(0x100, 4) == REDIRECT
    assert nvic.fault is None
    assert core.regs["r4"] == 0x44
    assert core.regs["r0"] == 0x11
    assert core.regs["pc"] & ~1 == 0x60
    assert core.regs["sp"] == frame + 32


def test_extended_frame_exc_return_is_rejected():
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["xpsr"] = (1 << 24) | EXC_SYSTICK
    nvic.active.add(EXC_SYSTICK)
    nvic.exception_return(0xFFFFFFE9)
    assert nvic.fault is not None
    assert "floating-point" in nvic.fault


def test_snapshot_round_trip_of_nvic_state():
    nvic = Nvic(FakeCore())
    nvic.vtor = 0x20000000
    nvic.external_enabled[4] = True
    nvic.external_pending[4] = True
    nvic.external_priority[4] = 0xA0
    nvic.shpr[14] = 0xFF
    nvic.systick_pending = True
    nvic.active.add(EXC_SYSTICK)
    restored = Nvic(FakeCore())
    restored.restore_state(nvic.snapshot_state())
    assert restored.vtor == 0x20000000
    assert restored.external_enabled[4] is True
    assert restored.external_pending[4] is True
    assert restored.external_priority[4] == 0xA0
    assert restored.shpr[14] == 0xFF
    assert restored.systick_pending is True
    assert EXC_SYSTICK in restored.active
    assert len(restored.external_priority) == NUM_EXTERNAL


def test_odd_vector_stack_pointer_enters_systick():
    """Atollic-style ``_estack`` with SP[1:0] set still takes exception 15."""
    source = _vector_table((EXC_SYSTICK, "systick"), sp=0x20001003) + """
        reset:
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #2
            str r1, [r3, #4]
            movs r1, #7
            str r1, [r3, #0]
        after:
            nop
            nop
            nop
            bkpt #0
        systick:
            add r0, sp, #0
            movw r2, #0
            movt r2, #0x2000
            str r0, [r2, #0]
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #0
            str r1, [r3, #0]
            bx lr
    """
    machine = machine_from_asm(
        source,
        regions=[_SYSTICK],
        boot={"mode": "vector", "vector_base": 0},
    )
    machine.boot()
    assert machine.backend.read_register("sp") == 0x20001000
    assert machine.backend.read_register("msp") == 0x20001000
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0x20001000 - 32
    assert result.sp == 0x20001000


def test_msr_and_mov_to_sp_clear_low_bits():
    source = """
        movw r0, #0x1003
        movt r0, #0x2000
        msr msp, r0
        mrs r1, msp
        movw r2, #0x1007
        movt r2, #0x2000
        mov sp, r2
        mov r3, sp
        movw r4, #0
        movt r4, #0x2000
        str r1, [r4, #0]
        str r3, [r4, #4]
        bkpt #0
    """
    machine = machine_from_asm(source)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0x20001000
    assert machine.read_u32(0x20000004) == 0x20001004
    assert result.registers["sp"] == 0x20001004
    assert result.registers["msp"] == 0x20001004


def test_ldr_into_sp_clears_low_bits():
    """``ldr.w sp, [rn]`` is what a Reset_Handler does with an odd ``_estack`` literal."""
    source = """
        movw r0, #0
        movt r0, #0x2000
        .word 0xD000F8D0
        mrs r1, msp
        str r1, [r0, #4]
        bkpt #0
    """
    machine = machine_from_asm(source)
    machine.write_u32(0x20000000, 0x20001003)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000004) == 0x20001000
    assert result.registers["sp"] == 0x20001000
    assert result.registers["msp"] == 0x20001000


def test_entry_boot_masks_stack_pointer():
    machine = machine_from_asm(
        "bkpt #0",
        boot={"mode": "entry", "sp": 0x20001003, "entry": 0},
    )
    machine.boot()
    assert machine.backend.read_register("sp") == 0x20001000
    assert machine.backend.read_register("msp") == 0x20001000
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.sp == 0x20001000


def test_systick_tickint_runs_the_handler_and_unstacks():
    source = _vector_table((EXC_SYSTICK, "systick")) + """
        reset:
            movs r0, #0x11
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #2
            str r1, [r3, #4]
            movs r1, #0
            str r1, [r3, #8]
            movs r1, #7
            str r1, [r3, #0]
        after_enable:
            nop
            nop
        wrap_pc:
            nop
            movw r2, #0
            movt r2, #0x2000
            str r0, [r2, #24]
            bkpt #0
        systick:
            add r3, sp, #0
            movw r2, #0
            movt r2, #0x2000
            ldr r1, [r3, #0]
            str r1, [r2, #4]
            ldr r1, [r3, #24]
            str r1, [r2, #8]
            ldr r1, [r3, #28]
            str r1, [r2, #12]
            mrs r1, ipsr
            str r1, [r2, #16]
            mov r1, lr
            str r1, [r2, #20]
            str r3, [r2, #28]
            movs r1, #1
            str r1, [r2, #0]
            movs r0, #0x99
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #0
            str r1, [r3, #0]
            bx lr
    """
    machine = machine_from_asm(
        source,
        regions=[_SYSTICK],
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000004) == 0x11
    assert machine.read_u32(0x20000008) == machine.labels["wrap_pc"]
    stacked = machine.read_u32(0x2000000C)
    assert stacked & (1 << 24)
    assert (stacked & 0x1FF) == 0
    assert machine.read_u32(0x20000010) == EXC_SYSTICK
    assert machine.read_u32(0x20000014) == 0xFFFFFFF9
    assert machine.read_u32(0x20000018) == 0x11
    assert machine.read_u32(0x2000001C) == 0x20001000 - 32


def test_systick_tickint_does_not_require_a_val_poll():
    """ENABLE steps once per instruction even when firmware never reads VAL."""
    source = _vector_table((EXC_SYSTICK, "systick")) + """
        reset:
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #2
            str r1, [r3, #4]
            movs r1, #3
            str r1, [r3, #0]
        after:
            nop
            nop
            nop
            bkpt #0
        systick:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #1
            str r1, [r2, #0]
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #0
            str r1, [r3, #0]
            bx lr
    """
    machine = machine_from_asm(
        source,
        regions=[_SYSTICK],
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.instructions < 40
    assert machine.read_u32(0x20000000) == 1
    assert machine.peripheral("systick").val != 0
    assert not any(entry.address == 0xE000E018 for entry in result.trace)


def test_inject_irq_enters_the_vector_after_it_is_enabled():
    source = _vector_table((16, "irq0")) + """
        reset:
            movw r2, #0
            movt r2, #0x2000
            movs r3, #2
            str r3, [r2, #4]
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
        after_enable:
            wfi
        after_wfi:
            bkpt #0
        irq0:
            add r3, sp, #0
            movw r2, #0
            movt r2, #0x2000
            ldr r1, [r3, #24]
            str r1, [r2, #12]
            ldr r1, [r2, #4]
            str r1, [r2, #8]
            movs r1, #1
            str r1, [r2, #0]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    machine.inject_irq(0)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000008) == 2
    assert machine.read_u32(0x2000000C) == machine.labels["after_wfi"]
    assert 0 not in machine.backend.pending_irqs


def test_disabled_irq_stays_pending():
    machine = machine_from_asm("movs r0, #1\n    bkpt #0")
    # No vector table in this image; delivery would fault. The IRQ is disabled.
    machine.inject_irq(3)
    result = machine.run()
    assert result.status == "halted"
    assert result.registers["r0"] == 1
    assert machine.backend.pending_irqs == [3]


def test_primask_defers_an_external_irq():
    source = _vector_table((16, "irq0")) + """
        reset:
            cpsid i
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            movw r0, #0xe200
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            nop
            movw r2, #0
            movt r2, #0x2000
            ldr r3, [r2, #0]
            str r3, [r2, #4]
            cpsie i
            nop
            bkpt #0
        irq0:
            movw r2, #0
            movt r2, #0x2000
            ldr r1, [r2, #0]
            adds r1, #1
            str r1, [r2, #0]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000004) == 0
    assert machine.read_u32(0x20000000) == 1


def test_basepri_masks_a_less_urgent_irq():
    source = _vector_table((16, "irq0")) + """
        reset:
            movw r0, #0xe400
            movt r0, #0xe000
            movs r1, #0x80
            str r1, [r0, #0]
            movs r1, #0x40
            msr basepri, r1
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            movw r0, #0xe200
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            nop
            movw r2, #0
            movt r2, #0x2000
            ldr r3, [r2, #0]
            str r3, [r2, #4]
            movs r1, #0
            msr basepri, r1
            nop
            bkpt #0
        irq0:
            movw r2, #0
            movt r2, #0x2000
            ldr r1, [r2, #0]
            adds r1, #1
            str r1, [r2, #0]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000004) == 0
    assert machine.read_u32(0x20000000) == 1


def test_wfi_with_primask_set_does_not_hang_or_enter():
    source = _vector_table((16, "irq0")) + """
        reset:
            cpsid i
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            movw r0, #0xe200
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            wfi
            movw r2, #0
            movt r2, #0x2000
            movs r3, #1
            str r3, [r2, #4]
            bkpt #0
        irq0:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #1
            str r1, [r2, #0]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0
    assert machine.read_u32(0x20000004) == 1


def test_svc_stacks_the_following_instruction():
    source = _vector_table((11, "svcall")) + """
        reset:
            movs r0, #5
            svc #0
            movw r2, #0
            movt r2, #0x2000
            str r0, [r2, #4]
            bkpt #0
        svcall:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #1
            str r1, [r2, #0]
            movs r0, #9
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000004) == 5


def test_svc_nop_skips_only_the_listed_immediate():
    skipped = machine_from_asm(
        """
        svc #63
        movs r0, #1
        bkpt #0
        """,
        run={"svc_nop": [63]},
    )
    result = skipped.run()
    assert result.status == "halted", result.detail
    assert result.registers["r0"] == 1

    source = _vector_table((11, "svcall")) + """
        reset:
            svc #0
            bkpt #0
        svcall:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #4
            str r1, [r2, #0]
            bx lr
    """
    still = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"svc_nop": [63]},
    )
    result = still.run()
    assert result.status == "halted", result.detail
    assert still.read_u32(0x20000000) == 4

    from rehost.config import parse_config

    with pytest.raises(ConfigError, match="0..255"):
        parse_config(
            {
                "name": "bad-svc",
                "arch": "cortex-m",
                "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
                "run": {"svc_nop": [256]},
            }
        )


def test_higher_priority_irq_preempts_and_returns_to_the_handler():
    source = _vector_table((16, "irq0"), (17, "irq1")) + """
        reset:
            movw r0, #0xe400
            movt r0, #0xe000
            movs r1, #0x80
            str r1, [r0, #0]
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #3
            str r1, [r0, #0]
            movw r0, #0xe200
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            nop
            bkpt #0
        irq0:
            movw r0, #0xe200
            movt r0, #0xe000
            movs r1, #2
            str r1, [r0, #0]
            nop
            bx lr
        irq1:
            mov r1, lr
            movw r2, #0
            movt r2, #0x2000
            str r1, [r2, #0]
            movs r1, #1
            str r1, [r2, #4]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0xFFFFFFF1
    assert machine.read_u32(0x20000004) == 1


def test_thread_psp_stacks_on_psp_and_returns_with_exc_return_fd():
    source = _vector_table((16, "irq0")) + """
        reset:
            movw r0, #0x0800
            movt r0, #0x2000
            msr psp, r0
            movs r0, #2
            msr control, r0
            movs r1, #0x55
            movw r0, #0xe100
            movt r0, #0xe000
            movs r2, #1
            str r2, [r0, #0]
            movw r0, #0xe200
            movt r0, #0xe000
            str r2, [r0, #0]
            nop
            movw r3, #0
            movt r3, #0x2000
            str r1, [r3, #4]
            mrs r4, msp
            str r4, [r3, #8]
            bkpt #0
        irq0:
            mov r1, lr
            movw r3, #0
            movt r3, #0x2000
            str r1, [r3, #0]
            movs r1, #0
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0xFFFFFFFD
    assert machine.read_u32(0x20000004) == 0x55
    # The return to a PSP thread must leave the kernel stack on MSP.
    assert machine.read_u32(0x20000008) == 0x20001000
    assert machine.backend.read_register("msp") == 0x20001000


def test_aircr_reset_bits_are_a_request_not_a_fault():
    nvic = Nvic(FakeCore())
    assert nvic.io_write(0xE000ED0C, 4, (0x05FA << 16) | (1 << 2)) is True
    assert nvic.reset_request == "AIRCR.SYSRESETREQ"
    assert nvic.fault is None
    assert nvic.io_write(0xE000ED0C, 4, (0x05FA << 16) | 1) is True
    assert nvic.reset_request == "AIRCR.VECTRESET"
    # A bad key does not change the latched request or PRIGROUP.
    assert nvic.io_write(0xE000ED0C, 4, (0x1234 << 16) | (1 << 2) | (5 << 8)) is True
    assert nvic.reset_request == "AIRCR.VECTRESET"
    assert nvic.prigroup == 0
    assert nvic.io_write(0xE000ED0C, 4, (0x05FA << 16) | (1 << 2) | 1) is True
    assert nvic.reset_request == "AIRCR.SYSRESETREQ"


def _reset_program(low: int, key: int = 0x05FA) -> str:
    """Vector-table program. Pass 1 dirties core state and writes AIRCR.

    The low half of the store is ``low`` (SYSRESETREQ is 4, VECTRESET is 1).
    ``key`` is the VECTKEY halfword. Pass 2 records CONTROL, PRIMASK, SP,
    ISER, and AIRCR. The word at 0x20000004 stays 0 unless the store after
    the AIRCR write actually retires.
    """
    return _vector_table(sp=0x20001003) + f"""
        reset:
            movw r4, #0
            movt r4, #0x2000
            ldr r0, [r4, #0]
            adds r0, #1
            str r0, [r4, #0]
            cmp r0, #1
            bne continue
            b request
        continue:
            mrs r1, control
            str r1, [r4, #8]
            mrs r1, primask
            str r1, [r4, #12]
            mov r1, sp
            str r1, [r4, #16]
            movw r3, #0xe100
            movt r3, #0xe000
            ldr r1, [r3, #0]
            str r1, [r4, #20]
            movw r3, #0xed0c
            movt r3, #0xe000
            ldr r1, [r3, #0]
            str r1, [r4, #24]
            bkpt #0
        request:
            movw r0, #0x0c00
            movt r0, #0x2000
            mov sp, r0
            movs r1, #2
            msr control, r1
            cpsid i
            movw r3, #0xe100
            movt r3, #0xe000
            movs r1, #1
            str r1, [r3, #0]
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #{low}
            movt r1, #{key:#x}
            str r1, [r0, #0]
            movs r1, #0xff
            str r1, [r4, #4]
            bkpt #0
    """


def test_sysresetreq_reloads_sp_pc_and_continues():
    machine = machine_from_asm(
        _reset_program(0x0604),
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 1
    assert machine.read_u32(0x20000000) == 2
    # The instruction after the AIRCR store did not retire.
    assert machine.read_u32(0x20000004) == 0
    assert machine.read_u32(0x20000008) == 0  # CONTROL
    assert machine.read_u32(0x2000000C) == 0  # PRIMASK
    # Odd vector SP, low bits cleared, not the 0x20000C00 written before reset.
    assert machine.read_u32(0x20000010) == 0x20001000
    assert machine.read_u32(0x20000014) == 0  # ISER
    assert machine.read_u32(0x20000018) == 0xFA050000  # PRIGROUP back at 0
    assert machine.backend.read_register("msp") == 0x20001000
    assert machine.backend.read_register("control") == 0


def test_vectreset_reloads_the_same_way():
    machine = machine_from_asm(
        _reset_program(1),
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 1
    assert machine.read_u32(0x20000000) == 2
    assert machine.read_u32(0x20000010) == 0x20001000
    assert machine.read_u32(0x20000004) == 0


def test_aircr_without_the_vector_key_does_not_reset():
    machine = machine_from_asm(
        _reset_program(4, key=0x1234),
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 0
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000004) == 0xFF


def test_halt_on_reset_stops_before_the_core_restarts():
    machine = machine_from_asm(
        _reset_program(4),
        boot={"mode": "vector", "vector_base": 0},
        run={"halt_on_reset": True, "max_instructions": 10000},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.detail == "AIRCR.SYSRESETREQ"
    assert result.resets == 0
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000004) == 0


def test_entry_boot_is_what_a_reset_reloads():
    source = """
        start:
            movw r4, #0
            movt r4, #0x2000
            ldr r0, [r4, #0]
            adds r0, #1
            str r0, [r4, #0]
            cmp r0, #1
            bne done
            movw r0, #0x0f00
            movt r0, #0x2000
            mov sp, r0
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #4
            movt r1, #0x05fa
            str r1, [r0, #0]
            bkpt #0
        done:
            mov r1, sp
            str r1, [r4, #4]
            bkpt #0
    """
    machine = machine_from_asm(
        source,
        boot={"mode": "entry", "sp": 0x20000800, "entry": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 1
    assert machine.read_u32(0x20000000) == 2
    assert machine.read_u32(0x20000004) == 0x20000800


def test_silent_reset_loop_stops_before_the_instruction_cap():
    from rehost.fuzz import is_fuzz_crash

    source = _vector_table() + """
        reset:
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #4
            movt r1, #0x05fa
            str r1, [r0, #0]
            b reset
    """
    machine = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"timeout_ms": 1000, "max_instructions": 50000, "max_resets": 3},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert "silent core resets" in result.detail
    assert "SYSRESETREQ" in result.detail
    assert result.resets == 3
    assert result.instructions < 500
    assert is_fuzz_crash(result, None) is False


def test_uart_output_breaks_the_silent_reset_streak_and_tx_is_kept():
    source = _vector_table() + """
        reset:
            movw r4, #0
            movt r4, #0x2000
            ldr r0, [r4, #0]
            adds r0, #1
            str r0, [r4, #0]
            cmp r0, #1
            beq do_reset
            cmp r0, #2
            beq do_tx
            bkpt #0
        do_reset:
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #4
            movt r1, #0x05fa
            str r1, [r0, #0]
            bkpt #0
        do_tx:
            movw r2, #0
            movt r2, #0x4000
            movs r1, #0x41
            str r1, [r2, #0]
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #4
            movt r1, #0x05fa
            str r1, [r0, #0]
            bkpt #0
    """
    machine = machine_from_asm(
        source,
        regions=[
            {
                "name": "uart0",
                "base": 0x40000000,
                "size": 0x100,
                "perms": "rw",
                "peripheral": "uart",
            }
        ],
        boot={"mode": "vector", "vector_base": 0},
        run={"timeout_ms": 1000, "max_instructions": 10000, "max_resets": 1},
    )
    machine.boot()
    machine.peripheral("uart0").queue_rx(b"Z")
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 2
    assert machine.read_u32(0x20000000) == 3
    uart = machine.peripheral("uart0")
    assert bytes(uart.tx) == b"A"
    assert uart.rx == bytearray()


def test_sysresetreq_restores_register_block_state():
    source = _vector_table() + """
        reset:
            movw r4, #0
            movt r4, #0x2000
            ldr r0, [r4, #0]
            adds r0, #1
            str r0, [r4, #0]
            cmp r0, #1
            bne read_back
            movw r2, #0
            movt r2, #0x4001
            movs r1, #0x22
            str r1, [r2, #0]
            movw r0, #0xed0c
            movt r0, #0xe000
            movw r1, #4
            movt r1, #0x05fa
            str r1, [r0, #0]
            bkpt #0
        read_back:
            movw r2, #0
            movt r2, #0x4001
            ldr r1, [r2, #0]
            str r1, [r4, #4]
            bkpt #0
    """
    machine = machine_from_asm(
        source,
        regions=[
            {
                "name": "blk",
                "base": 0x40010000,
                "size": 0x10,
                "perms": "rw",
                "peripheral": "register_block",
                "config": {"registers": {0: {"reset": 0x11, "writable": True}}},
            }
        ],
        boot={"mode": "vector", "vector_base": 0},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.resets == 1
    assert machine.read_u32(0x20000004) == 0x11


def test_restored_nvic_pending_bit_is_delivered():
    source = _vector_table((16, "irq0")) + """
        reset:
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            wfi
            bkpt #0
        irq0:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #1
            str r1, [r2, #0]
            bx lr
    """
    machine = machine_from_asm(source, boot={"mode": "vector", "vector_base": 0})
    machine.boot()
    machine.inject_irq(0)
    snap = machine.snapshot()
    machine.backend.reset_cpu_state()
    assert machine.backend.pending_irqs == []
    cloned = Snapshot.from_dict(snap.to_dict())
    machine.restore(cloned)
    assert machine.backend.nvic.external_pending[0] is True
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1


def test_async_irq_waits_until_the_it_block_finishes():
    """A pending SysTick is not taken on the predicated instructions.

    Redirecting PC in the middle of an IT block does not stick, and the
    following exception return then reads ordinary stack data as xPSR.
    """
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = core.regs["sp"] = 0x20001000
    core.regs["xpsr"] = 1 << 24
    core.w32(EXC_SYSTICK * 4, 0x201)
    # ite ne is 0xBF14, then two following halfwords, then nop.
    core.write_mem(0x100, bytes.fromhex("14bf0123002300bf"))
    assert nvic.service(0x100, 2) == "retire"
    assert nvic.it_remaining == 2
    nvic.systick_pending = True
    assert nvic.service(0x102, 2) == "retire"
    assert nvic.it_remaining == 1
    assert EXC_SYSTICK not in nvic.active
    assert nvic.service(0x104, 2) == "retire"
    assert nvic.it_remaining == 0
    assert nvic.service(0x106, 2) == REDIRECT
    assert nvic.fault is None
    assert EXC_SYSTICK in nvic.active
    assert core.regs["pc"] & ~1 == 0x200


def test_it_block_on_unicorn_does_not_fault_the_return():
    source = _vector_table((EXC_SYSTICK, "systick")) + """
        reset:
            movw r2, #0
            movt r2, #0x2000
            movs r0, #0
            str r0, [r2, #0]
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #2
            str r1, [r3, #4]
            movs r1, #4
            str r1, [r3, #8]
            movs r1, #7
            str r1, [r3, #0]
            cmp r0, #0
            .word 0x2307BF0C
            movs r3, #9
            str r3, [r2, #4]
            bkpt #0
        systick:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #1
            str r1, [r2, #0]
            movw r3, #0xe010
            movt r3, #0xe000
            movs r1, #0
            str r1, [r3, #0]
            bx lr
    """
    machine = machine_from_asm(
        source,
        regions=[_SYSTICK],
        boot={"mode": "vector", "vector_base": 0},
        run={"timeout_ms": 1000, "max_instructions": 2000},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1
    assert machine.read_u32(0x20000004) == 7


def test_skipped_it_predicate_still_defers_until_the_block_ends():
    """A missing hook for the failed predicate must not open the block early.

    Unicorn does not call the code hook for that instruction, so a countdown
    of hook calls still thinks the block has instructions left, or, if the
    countdown was short, takes the interrupt on the instruction that did run.
    The byte range after ``IT`` is the extent that matters.
    """
    core = FakeCore()
    nvic = Nvic(core)
    core.regs["msp"] = core.regs["sp"] = 0x20001000
    core.regs["xpsr"] = 1 << 24
    core.w32(EXC_SYSTICK * 4, 0x201)
    # ite eq, then-halfword, else-halfword, then the instruction after the block.
    core.write_mem(0x100, bytes.fromhex("0cbf1121222200bf"))
    assert nvic.service(0x100, 2) == "retire"
    assert nvic.it_end == 0x106
    assert nvic.it_remaining == 2
    # The then-instruction at 0x102 is the one Unicorn would not report.
    nvic.systick_pending = True
    assert nvic.service(0x104, 2) == "retire"
    assert EXC_SYSTICK not in nvic.active
    assert nvic.service(0x106, 2) == REDIRECT
    assert nvic.fault is None
    assert core.regs["pc"] & ~1 == 0x200


def test_unicorn_irq_waits_out_a_failed_it_predicate():
    """Stacked return PC is the instruction after ITE, not the skipped one."""
    source = _vector_table((16, "irq")) + """
        reset:
            movw r5, #0xe100
            movt r5, #0xe000
            movs r1, #1
            str r1, [r5, #0]
            movs r0, #0
            cmp r0, #1
        it:
            .word 0x2111BF0C
            .word 0x23332222
            movs r4, #1
            bkpt #0
        irq:
            movw r4, #0
            movt r4, #0x2000
            str r1, [r4, #4]
            str r2, [r4, #8]
            str r3, [r4, #12]
            bx lr
    """
    machine = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"timeout_ms": 1000, "max_instructions": 2000, "execution": "instruction"},
    )

    def pend_on_it(_count: int) -> None:
        if machine.backend.read_register("pc") & ~1 == machine.labels["it"]:
            machine.inject_irq(0)

    machine._retire_hook = pend_on_it
    result = machine.run()
    assert result.status == "halted", result.detail
    # moveq did not run, movne did, and movs r3 has not run yet at entry.
    # r1 was 1 from the ISER write. moveq r1, #0x11 did not run. movne did,
    # and movs r3, #0x33 has not run yet: entry is after the IT block.
    assert machine.read_u32(0x20000004) == 1
    assert machine.read_u32(0x20000008) == 0x22
    assert machine.read_u32(0x2000000C) == 0
