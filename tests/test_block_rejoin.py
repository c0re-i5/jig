"""run.block_rejoin: a block that needs stepping does not pin the rest of the run to the per-instruction hook."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine

_ENTRY = {"mode": "entry", "sp": 0x20001000, "entry": 0x08000000}
TIM2 = 0x40000000

# TIM2 on, then 40 calls of a small function. The call and the return are `bx rN`, which the engine must step because
# a `bx` could be an exception return. The assembler has no `bl`, so the addresses are loaded by hand:
# `work` is at 44 and the return point at 38 (Thumb bit set).
_CALLS = """
        movw r0, #0
        movt r0, #0x4000
        movs r1, #10
        str r1, [r0, #44]
        movs r1, #1
        str r1, [r0, #0]
        movs r4, #40
        movs r5, #0
        movw r7, #39
        movt r7, #0x0800
    again:
        movw r6, #45
        movt r6, #0x0800
        bx r6
        subs r4, #1
        bne again
        bkpt #0
        adds r5, #3
        nop
        nop
        nop
        bx r7
"""


def _machine(execution: str, rejoin: bool, source: str = _CALLS) -> Machine:
    run = {"execution": execution, "timeout_ms": 5000, "max_instructions": 20000, "halt_on_bkpt": True}
    if rejoin:
        run["block_rejoin"] = True
    config = parse_config(
        {"name": "rejoin", "arch": "cortex-m", "chip": "stm32f407", "boot": _ENTRY, "run": run}
    )
    machine = Machine(config)
    image, _ = assemble_image(source)
    machine.load_image(image, base=0x08000000)
    return machine


def _count_fast_blocks(machine: Machine) -> list[int]:
    counter = [0]
    original = machine._fast_block

    def counted(pcs):
        counter[0] += 1
        return original(pcs)

    machine._fast_block = counted
    return counter


def test_block_rejoin_defaults_off_and_must_be_a_bool():
    base = {"name": "x", "arch": "cortex-m", "memory": [{"name": "f", "base": 0, "size": 0x1000, "perms": "rx"}]}
    assert parse_config(base).run.block_rejoin is False
    assert parse_config({**base, "run": {"block_rejoin": True}}).run.block_rejoin is True
    with pytest.raises(ConfigError):
        parse_config({**base, "run": {"block_rejoin": "yes"}})


def test_without_rejoin_the_first_returning_block_pins_the_run_to_the_instruction_hook():
    machine = _machine("block", rejoin=False)
    fast = _count_fast_blocks(machine)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert fast[0] <= 3, "the first bx lr switched the rest of the run"


def test_rejoin_returns_to_block_execution_after_a_stepped_block():
    machine = _machine("block", rejoin=True)
    fast = _count_fast_blocks(machine)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert fast[0] >= 40, "the blocks between the returns ran on the fast path"
    assert machine.read_u32(0x20000000) is not None


def test_rejoin_retires_the_same_instructions_and_counts_the_timer_like_instruction_mode():
    seen = {}
    for name, execution, rejoin in (("insn", "instruction", False), ("rejoin", "block", True)):
        machine = _machine(execution, rejoin)
        result = machine.run()
        assert result.status == "halted", result.detail
        seen[name] = (
            result.instructions,
            machine.backend.read_register("r5"),
            machine.read_mmio(TIM2 + 0x24, 4),
            machine.read_mmio(TIM2 + 0x10, 4) & 1,
        )
    assert seen["rejoin"] == seen["insn"]
    assert seen["insn"][1] == 120


def test_rejoin_steps_only_the_sensitive_blocks():
    """Straight-line blocks must not enter the per-instruction callback."""

    class _Counting(Machine):
        def __init__(self, config):
            self.code_calls = 0
            super().__init__(config)

        def _on_code(self, address: int, size: int) -> None:
            self.code_calls += 1
            super()._on_code(address, size)

    run = {
        "execution": "block",
        "block_rejoin": True,
        "timeout_ms": 5000,
        "max_instructions": 20000,
        "halt_on_bkpt": True,
    }
    config = parse_config(
        {"name": "rejoin", "arch": "cortex-m", "chip": "stm32f407", "boot": _ENTRY, "run": run}
    )
    machine = _Counting(config)
    image, _labels = assemble_image(_CALLS)
    machine.load_image(image, base=0x08000000)
    result = machine.run()
    assert result.status == "halted", result.detail
    # Fast blocks do not enter ``_on_code``. Leaving the hook installed and
    # pointing it at that callback would step every instruction.
    assert 0 < machine.code_calls < result.instructions


def test_rejoin_stops_exactly_on_the_instruction_cap():
    machine = _machine("block", rejoin=True)
    machine.config.run.max_instructions = 137
    result = machine.run()
    assert result.status == "instruction_limit", result.detail
    assert result.instructions == 137
