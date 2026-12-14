# SPDX-License-Identifier: MIT
"""Firmware-guided IRQ delivery and the DMA injector, on in-repo fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from rehost.baseline import count_edges
from rehost.cli import main
from rehost.config import parse_config
from rehost.coverage import CoverageMap
from rehost.errors import ConfigError
from rehost.fuzz import PersistentHarness
from rehost.machine import Machine
from rehost.regeval import irq_dma_report
from rehost.result import EXIT_HALTED, EXIT_LIMIT, STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT
from tests.helpers import machine_from_asm

_PAYLOAD = bytes.fromhex("a55a3cc3")
_DMA = {
    "name": "dma",
    "base": 0x40001000,
    "size": 0x100,
    "perms": "rw",
    "peripheral": "inferred",
}


def _edges(machine) -> int:
    return count_edges(bytes(machine._coverage_map.snapshot_bytes()))


def _close(machine) -> None:
    close = getattr(machine.backend, "close", None)
    if close is not None:
        close()


def test_policy_flags_default_off_and_parse():
    machine = Machine.from_fixture("irq-wait")
    try:
        assert machine.irq_policy.enabled is False
        assert machine.dma_policy.enabled is False
    finally:
        _close(machine)
    cfg = parse_config(
        {
            "name": "demo",
            "arch": "cortex-m",
            "memory": [
                {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
            ],
            "run": {"irq_policy": True, "dma_policy": True},
        }
    )
    assert cfg.run.irq_policy is True
    assert cfg.run.dma_policy is True
    with pytest.raises(ConfigError):
        parse_config(
            {
                "name": "demo",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                    {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
                ],
                "run": {"irq_policy": "yes"},
            }
        )


def test_irq_wait_stalls_without_policy_and_halts_with_it():
    plain = Machine.from_fixture("irq-wait")
    plain.attach_coverage(CoverageMap())
    try:
        stalled = plain.run()
        assert stalled.status == STATUS_LIMIT
        assert plain.read_u32(0x20000000) == 0
        stalled_edges = _edges(plain)
    finally:
        _close(plain)

    armed = Machine.from_fixture("irq-wait")
    armed.attach_coverage(CoverageMap())
    armed.irq_policy.enabled = True
    try:
        harness = PersistentHarness(armed)
        harness.checkpoint()
        first = armed.run()
        assert first.status == STATUS_HALTED, first.detail
        assert armed.read_u32(0x20000000) == 1
        assert armed.read_u32(0x20000004) == 0x21
        assert _edges(armed) > stalled_edges
        assert armed.irq_policy.events[0]["irq"] == 0
        assert armed.irq_policy.events[0]["reason"] == "wfi"
        assert 0 in armed.irq_policy.kept
        first_edges = _edges(armed)
        first_events = list(armed.irq_policy.events)

        harness.reset_to_checkpoint()
        second = armed.run()
        assert second.status == STATUS_HALTED, second.detail
        assert _edges(armed) == first_edges
        assert armed.irq_policy.events == first_events
        assert armed.read_u32(0x20000000) == 1
        assert 0 in armed.irq_policy.kept
    finally:
        _close(armed)


def test_rejected_irq_is_not_pended_on_the_next_execution():
    """IRQ 0's vector is zero. IRQ 1 has a handler. The faulting line is dropped."""
    source = """
        .thumb
        .syntax unified
        .word 0x20001000
        .thumb_word reset
        .word 0
        .word 0
        .zero 44
        .word 0
        .word 0
        .thumb_word handler
        reset:
            cpsie i
            movw r2, #0xe100
            movt r2, #0xe000
            movs r1, #3
            str  r1, [r2, #0]
        wait:
            wfi
            movw r0, #0
            movt r0, #0x2000
            ldr  r1, [r0, #0]
            cmp  r1, #0
            beq  wait
            bkpt #0
        handler:
            movw r0, #0
            movt r0, #0x2000
            movs r1, #1
            str  r1, [r0, #0]
            bx   lr
    """
    machine = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"irq_policy": True, "max_instructions": 200, "halt_on_bkpt": True},
    )
    machine.attach_coverage(CoverageMap())
    try:
        harness = PersistentHarness(machine)
        harness.checkpoint()
        faulted = machine.run()
        assert faulted.status == STATUS_FAULT
        assert 0 in machine.irq_policy.rejected
        assert machine.irq_policy.events[0]["irq"] == 0

        harness.reset_to_checkpoint()
        recovered = machine.run()
        assert recovered.status == STATUS_HALTED, recovered.detail
        assert machine.read_u32(0x20000000) == 1
        assert [event["irq"] for event in machine.irq_policy.events] == [1]
        assert 0 in machine.irq_policy.rejected
        assert 1 in machine.irq_policy.kept
        kept_edges = _edges(machine)

        harness.reset_to_checkpoint()
        replay = machine.run()
        assert replay.status == STATUS_HALTED
        assert _edges(machine) == kept_edges
        assert [event["irq"] for event in machine.irq_policy.events] == [1]
    finally:
        _close(machine)


def test_idle_loop_on_a_ram_flag_enters_the_handler():
    source = """
        .thumb
        .syntax unified
        .word 0x20001000
        .thumb_word reset
        .word 0
        .word 0
        .zero 44
        .word 0
        .thumb_word handler
        reset:
            cpsie i
            movw r2, #0xe100
            movt r2, #0xe000
            movs r1, #1
            str  r1, [r2, #0]
        idle:
            movw r0, #0
            movt r0, #0x2000
            ldr  r1, [r0, #0]
            cmp  r1, #0
            beq  idle
            bkpt #0
        handler:
            movw r0, #0
            movt r0, #0x2000
            movs r1, #1
            str  r1, [r0, #0]
            bx   lr
    """
    stalled = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"max_instructions": 200, "execution": "instruction"},
    )
    try:
        result = stalled.run()
        assert result.status == STATUS_LIMIT
        assert stalled.read_u32(0x20000000) == 0
    finally:
        _close(stalled)

    machine = machine_from_asm(
        source,
        boot={"mode": "vector", "vector_base": 0},
        run={"irq_policy": True, "max_instructions": 200, "execution": "instruction"},
    )
    machine.irq_policy.post_config = 10_000
    machine.irq_policy.idle_hits = 4
    try:
        result = machine.run()
        assert result.status == STATUS_HALTED, result.detail
        assert machine.read_u32(0x20000000) == 1
        assert machine.irq_policy.events[0]["reason"] == "idle"
        assert machine.irq_policy.events[0]["irq"] == 0
    finally:
        _close(machine)


def test_dma_copy_stalls_until_the_policy_injects_the_testcase():
    plain = Machine.from_fixture("dma-copy")
    plain.attach_coverage(CoverageMap())
    plain.dma_policy.attach_input(_PAYLOAD)
    try:
        stalled = plain.run()
        assert stalled.status == STATUS_LIMIT
        assert plain.read_memory(0x20000000, 4) == b"\x00\x00\x00\x00"
        assert plain.read_memory(0x20000100, 4) == b"\x00\x00\x00\x00"
        stalled_edges = _edges(plain)
    finally:
        _close(plain)

    armed = Machine.from_fixture("dma-copy")
    armed.attach_coverage(CoverageMap())
    armed.dma_policy.enabled = True
    try:
        harness = PersistentHarness(armed)
        harness.checkpoint()
        first = harness.exec_one(_PAYLOAD)
        assert first.status == STATUS_HALTED, first.detail
        assert armed.read_memory(0x20000000, 4) == _PAYLOAD
        assert armed.dma_policy.transfers[0]["kind"] == "peripheral-to-memory"
        assert armed.dma_policy.transfers[0]["count"] == 4
        assert _edges(armed) > stalled_edges
        first_edges = _edges(armed)

        second = harness.exec_one(_PAYLOAD)
        assert second.status == STATUS_HALTED, second.detail
        assert armed.read_memory(0x20000000, 4) == _PAYLOAD
        assert _edges(armed) == first_edges
    finally:
        _close(armed)


def test_memory_to_memory_copies_the_earlier_pointer():
    source = """
        .thumb
        .syntax unified
        movw r0, #0x1000
        movt r0, #0x4000
        movw r1, #0x0100
        movt r1, #0x2000
        str  r1, [r0, #8]
        movw r1, #0x0000
        movt r1, #0x2000
        str  r1, [r0, #12]
        movs r1, #4
        str  r1, [r0, #4]
        movs r1, #1
        str  r1, [r0, #0]
        movw r0, #0
        movt r0, #0x2000
        ldrb r1, [r0, #0]
        cmp  r1, #0xA5
        bne  miss
        ldrb r1, [r0, #1]
        cmp  r1, #0x5A
        bne  miss
        bkpt #0
        miss:
        bkpt #1
    """
    machine = machine_from_asm(
        source,
        regions=[_DMA],
        run={"dma_policy": True, "max_instructions": 100},
    )
    machine.write_memory(0x20000100, _PAYLOAD)
    try:
        result = machine.run()
        assert result.status == STATUS_HALTED, result.detail
        assert machine.read_memory(0x20000000, 4) == _PAYLOAD
        assert machine.dma_policy.transfers[0]["kind"] == "memory-to-memory"
        assert result.pc & ~1 != machine.labels["miss"]
    finally:
        _close(machine)


def test_enable_bit_clear_and_a_distant_pointer_do_not_copy():
    hold = """
        .thumb
        .syntax unified
        movw r0, #0x1000
        movt r0, #0x4000
        movw r1, #0
        movt r1, #0x2000
        str  r1, [r0, #8]
        movs r1, #4
        str  r1, [r0, #4]
        movs r1, #2
        str  r1, [r0, #0]
        bkpt #0
    """
    far = """
        .thumb
        .syntax unified
        movw r0, #0x1000
        movt r0, #0x4000
        movw r1, #0
        movt r1, #0x2000
        str  r1, [r0, #64]
        movs r1, #4
        str  r1, [r0, #0]
        movs r1, #1
        str  r1, [r0, #4]
        bkpt #0
    """
    for source in (hold, far):
        machine = machine_from_asm(
            source,
            regions=[_DMA],
            run={"dma_policy": True, "max_instructions": 50},
        )
        machine.dma_policy.attach_input(_PAYLOAD)
        try:
            result = machine.run()
            assert result.status == STATUS_HALTED, result.detail
            assert machine.read_memory(0x20000000, 4) == b"\x00\x00\x00\x00"
            assert machine.dma_policy.transfers == []
        finally:
            _close(machine)


def test_cli_irq_and_dma_fixtures(tmp_path: Path):
    assert main(["run", "--fixture", "irq-wait"]) == EXIT_LIMIT
    assert main(["run", "--fixture", "irq-wait", "--irq-policy"]) == EXIT_HALTED
    payload = tmp_path / "payload.bin"
    payload.write_bytes(_PAYLOAD)
    assert main(["run", "--fixture", "dma-copy", "--input", str(payload)]) == EXIT_LIMIT
    assert (
        main(["run", "--fixture", "dma-copy", "--dma-policy", "--input", str(payload)])
        == EXIT_HALTED
    )


def test_irq_dma_report_unlocks_both_fixtures():
    report = irq_dma_report()
    assert report["irq"]["unlocked"] is True
    assert report["dma"]["unlocked"] is True
    assert report["irq"]["edges_delta"] > 0
    assert report["dma"]["edges_delta"] > 0
    assert report["irq"]["without_policy"]["status"] == STATUS_LIMIT
    assert report["irq"]["with_policy"]["status"] == STATUS_HALTED
    assert report["irq"]["with_policy"]["replay"]["match"] is True
    assert report["dma"]["without_policy"]["dest_hex"] == "00000000"
    assert report["dma"]["with_policy"]["dest_hex"] == _PAYLOAD.hex()
    assert report["dma"]["with_policy"]["replay"]["match"] is True
