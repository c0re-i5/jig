# SPDX-License-Identifier: MIT
"""Unicorn 2.1.4 leaves ITSTATE set after a memory hook inside an IT block.

The next translation block is built as conditional and its code hook cannot
change PC. These tests go through UnicornCortexM's MMIO hooks, which clear
the bits. They fail if that clear is removed.
"""

from __future__ import annotations

import struct

import pytest

from rehost.backends.unicorn_cortexm import UnicornCortexM
from rehost.memory import PERM_EXEC, PERM_READ, PERM_WRITE
from tests.helpers import machine_from_asm
from tests.test_nvic import _vector_table

_BASE = 0x08000000
_MMIO = 0x40000000
_ITSTATE_MASK = (3 << 25) | (0x3F << 10)

_PERIPH = {
    "name": "periph",
    "base": _MMIO,
    "size": 0x1000,
    "perms": "rw",
    "peripheral": "register_block",
    "config": {
        "registers": {
            60: {"reset": 0, "writable": True},
            64: {"reset": 0, "writable": True},
        }
    },
}


def _hw(*words: int) -> bytes:
    return b"".join(struct.pack("<H", word) for word in words)


def _redirect_drop(cpu: UnicornCortexM, r7: int) -> tuple[int, int, list[int]]:
    """The standalone repro, routed through the backend's MMIO hooks.

    cmp r7, #8 ; ite eq ; streq r4, [r3, #60] ; strne r4, [r3, #64] ;
    b.n 0x10 ; movs r5, #1 ; b . ; handler at 0x100: movs r6, #9 ; b .
    The code hook at 0x10 writes PC to the handler.
    """
    cpu.map_memory(_BASE, 0x1000, PERM_READ | PERM_EXEC)
    cpu.map_memory(_MMIO, 0x1000, PERM_READ | PERM_WRITE)
    cpu.hook_memory_read(lambda *_args: None, _MMIO, _MMIO + 0xFFF)
    cpu.hook_memory_write(lambda *_args: None, _MMIO, _MMIO + 0xFFF)
    code = {
        0x00: _hw(0x2F08),
        0x02: _hw(0xBF0C),
        0x04: _hw(0x63DC),
        0x06: _hw(0x641C),
        0x08: _hw(0xE002),
        0x10: _hw(0x2501),
        0x12: _hw(0xE7FE),
        0x100: _hw(0x2609, 0xE7FE),
    }
    for offset, blob in code.items():
        cpu.write_memory(_BASE + offset, blob)
    cpu.write_register("r7", r7)
    cpu.write_register("r3", _MMIO)
    seen: list[int] = []

    def on_code(address: int, _size: int) -> None:
        seen.append(address - _BASE)
        if address == _BASE + 0x10:
            cpu.write_register("pc", (_BASE + 0x100) | 1)
        if address == _BASE + 0x102 or len(seen) > 12:
            cpu.stop()

    cpu.hook_code(on_code)
    cpu.start(_BASE, until=_BASE + 0x800, timeout_us=0, count=40)
    return cpu.read_register("r5"), cpu.read_register("r6"), seen


@pytest.mark.parametrize("r7", [8, 0])
def test_it_block_mmio_hook_does_not_drop_the_following_pc_write(r7: int):
    """Both the taken and the not-taken slot hit hooked memory.

    Without the ITSTATE clear, Unicorn drops the PC write at 0x10.
    r5 becomes 1 and the handler's movs r6, #9 never runs.
    """
    cpu = UnicornCortexM()
    r5, r6, seen = _redirect_drop(cpu, r7)
    assert cpu.cpu_fault is None
    assert r5 == 0, seen
    assert r6 == 9, seen
    assert 0x100 in seen
    assert (cpu.read_register("xpsr") & _ITSTATE_MASK) == 0


def test_missed_redirect_stops_with_an_explicit_fault():
    """The check is on by default. A landing that is not the target stops."""
    cpu = UnicornCortexM()
    cpu.map_memory(_BASE, 0x1000, PERM_READ | PERM_EXEC)
    cpu.write_memory(_BASE, _hw(0x2001, 0xE7FE))
    cpu._redirect_pc = 0x200

    def on_code(_address: int, _size: int) -> None:
        cpu.stop()

    cpu.hook_code(on_code)
    cpu.start(_BASE, until=_BASE + 0x800, timeout_us=0, count=20)
    assert cpu.cpu_fault == (
        "Unicorn dropped the PC write "
        f"(redirect to {0x200:#x}, landed at {_BASE:#x})"
    )
    assert cpu.read_register("r0") == 0


def _it_mmio_source(r7: int, *, load: bool) -> str:
    """ite eq over a hooked peripheral, then movs r5 and movs r6.

    The branch lands on movs r5. movs r6 is the instruction the stale
    ITSTATE skips when the EQ access is the one that hits the hook.
    """
    if load:
        # ite eq ; ldr r4, [r3, #60] ; ldr r4, [r3, #64] ; b.n +8
        first, second = "0x6BDCBF0C", "0xE0026C1C"
    else:
        # ite eq ; str r4, [r3, #60] ; str r4, [r3, #64] ; b.n +8
        first, second = "0x63DCBF0C", "0xE002641C"
    return f"""
        movw r3, #0
        movt r3, #0x4000
        movs r7, #{r7}
        cmp r7, #8
    it:
        .word {first}
        .word {second}
        .zero 6
    after:
        movs r5, #1
        movs r6, #3
        bkpt #0
    """


@pytest.mark.parametrize("load", [False, True])
def test_instruction_after_it_block_mmio_access_executes(load: bool):
    """EQ access touches the peripheral. movs r6, #3 must still run."""
    source = _it_mmio_source(8, load=load)
    machine = machine_from_asm(
        source,
        regions=[_PERIPH],
        run={"timeout_ms": 1000, "max_instructions": 200, "execution": "instruction"},
    )
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.registers["r5"] == 1
    assert result.registers["r6"] == 3
    assert "dropped the PC write" not in result.detail


@pytest.mark.parametrize("r7", [8, 0])
def test_irq_pending_after_it_block_store_runs_the_handler(r7: int):
    """A peripheral store inside the IT block must not swallow the IRQ.

    The IRQ is armed on the branch that closes the old translation block,
    so entry runs on the branch target. That target is the block Unicorn
    builds with a stale ITSTATE. Entry writes the handler PC from the code
    hook. Without the clear, that write is dropped and the run stops with
    the redirect fault instead of entering the handler.
    """
    source = (
        _vector_table((16, "irq"))
        + """
        reset:
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
        """
        + _it_mmio_source(r7, load=False)
        + """
        irq:
            movw r2, #0
            movt r2, #0x2000
            movs r1, #9
            str r1, [r2, #0]
            bx lr
        """
    )
    machine = machine_from_asm(
        source,
        regions=[_PERIPH],
        boot={"mode": "vector", "vector_base": 0},
        run={"timeout_ms": 1000, "max_instructions": 2000, "execution": "instruction"},
    )

    branch = machine.labels["after"] - 8
    opcode = int.from_bytes(machine.read_memory(branch, 2), "little")
    assert opcode == 0xE002, hex(opcode)

    def pend_on_branch(_count: int) -> None:
        # The branch is the first instruction after the IT block. Its hook
        # belongs to the translation block that started before the store, so
        # a redirect there still sticks. Pending on this hook makes entry
        # happen on the branch target, which is the block Unicorn builds
        # with the stale ITSTATE.
        if machine.backend.read_register("pc") & ~1 == branch:
            machine.inject_irq(0)

    machine._retire_hook = pend_on_branch
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 9
    assert result.registers["r5"] == 1
    assert result.registers["r6"] == 3
    assert "dropped the PC write" not in result.detail
