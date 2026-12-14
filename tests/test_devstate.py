# SPDX-License-Identifier: MIT
"""Phase model, phase-relative scheduling, and stash restore on in-repo fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rehost.baseline import count_edges
from rehost.cli import main
from rehost.config import parse_config
from rehost.coverage import CoverageMap
from rehost.devstate import SCHEMA
from rehost.errors import ConfigError
from rehost.fuzz import PersistentHarness
from rehost.machine import Machine
from rehost.regeval import devstate_report
from rehost.result import EXIT_HALTED, EXIT_LIMIT, STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT
from tests.helpers import machine_from_asm

_ENGINE = Path(__file__).resolve().parents[1] / "src" / "rehost" / "devstate.py"
_PAYLOAD = bytes.fromhex("a5")


def _close(machine) -> None:
    close = getattr(machine.backend, "close", None)
    if close is not None:
        close()


def _edges(machine) -> int:
    return count_edges(bytes(machine._coverage_map.snapshot_bytes()))


def test_devstate_defaults_off_and_parses():
    machine = Machine.from_fixture("scan-gate")
    try:
        assert machine.devstate.enabled is False
        assert machine.irq_policy.enabled is False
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
            "run": {"devstate": True},
        }
    )
    assert cfg.run.devstate is True
    with pytest.raises(ConfigError):
        parse_config(
            {
                "name": "demo",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                    {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
                ],
                "run": {"devstate": "yes"},
            }
        )


def test_engine_source_has_no_fixture_or_vendor_constants():
    text = _ENGINE.read_text(encoding="utf-8")
    for word in ("FX3U", "Mitsubishi", "Monster8", "scan-gate", "0xA5", "a5"):
        assert word not in text


def test_scan_gate_schedule_reaches_phase_gated_code_and_replays():
    report = devstate_report()
    assert report["schema"] == SCHEMA
    assert report["fixture"] == "scan-gate"
    assert report["blank"]["status"] == STATUS_LIMIT
    assert report["stateless"]["status"] == STATUS_LIMIT
    assert report["solved"]["status"] == STATUS_HALTED, report
    assert report["deeper"] is True
    assert report["solved"]["edges"] > report["blank"]["edges"]
    assert report["solved"]["edges"] > report["stateless"]["edges"]
    assert report["replay"]["match"] is True
    schedule = report["schedule"]
    assert schedule["hold"] is True
    assert schedule["phase"].startswith("timer:")
    assert schedule["delay"] == 0
    sensors = {edge["sensor"] for edge in report["edges"]}
    assert "control" in sensors
    assert "timer" in sensors
    assert "irq" in sensors
    stash = report["stash"]
    assert stash["status"] == STATUS_HALTED
    assert stash["shorter"] is True
    assert stash["replay"]["match"] is True
    assert stash["instructions"] < report["solved"]["instructions"]
    check = report["check"]
    assert check["status"] == STATUS_HALTED
    assert check["flag"] == 2
    assert check["saved_hex"] == "a5"


def test_faulting_phase_is_not_kept():
    """IRQ during the first mode write faults. The later mode write halts."""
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
            movw r4, #0x0000
            movt r4, #0x4000
            movw r0, #0x0000
            movt r0, #0x2000
            movs r1, #0
            str  r1, [r4, #0]
            str  r1, [r0, #0]
            wfi
            movs r1, #1
            str  r1, [r4, #0]
            str  r1, [r0, #0]
            wfi
            b stuck
        stuck:
            b stuck
        handler:
            movw r2, #0x0000
            movt r2, #0x2000
            ldr r1, [r2, #0]
            cmp r1, #1
            beq ok
            movw r2, #0x0000
            movt r2, #0x6000
            ldr r1, [r2, #0]
        ok:
            bkpt #0
    """
    machine = machine_from_asm(
        source,
        regions=[
            {
                "name": "mmio",
                "base": 0x40000000,
                "size": 0x100,
                "perms": "rw",
                "peripheral": "inferred",
            }
        ],
        boot={"mode": "vector", "vector_base": 0},
        run={"max_instructions": 300, "halt_on_bkpt": True, "execution": "instruction"},
    )
    try:
        from rehost.devstate import fit_schedule

        report = fit_schedule(machine, b"")
    finally:
        _close(machine)
    assert report["stateless"]["status"] == STATUS_FAULT
    assert report["solved"]["status"] == STATUS_HALTED, report["trials"]
    assert report["schedule"]["phase"].endswith("=1")
    assert any(
        item["phase"] is not None and str(item["phase"]).endswith("=0")
        for item in report["rejected"]
    )
    assert not any(
        item["phase"] == report["schedule"]["phase"] and item["delay"] == 0
        for item in report["rejected"]
    )


def test_stash_exec_one_is_deterministic_and_host_state_survives_restore():
    machine = Machine.from_fixture("scan-gate")
    machine.attach_coverage(CoverageMap())
    try:
        from rehost.devstate import fit_schedule

        report = fit_schedule(machine, _PAYLOAD)
        assert report["deeper"] is True
        phase = machine.devstate.schedule_phase
        assert machine.devstate.prefer_stash is True
        assert machine.devstate.stash is not None
        snap = machine.snapshot()
        machine.restore(snap)
        assert machine.devstate.schedule_phase == phase
        assert machine.devstate.stash is not None

        harness = PersistentHarness(machine)
        first = harness.exec_one(_PAYLOAD)
        assert first.status == STATUS_HALTED, first.detail
        assert machine.read_u32(0x20000000) == 2
        assert machine.read_memory(0x20000004, 1) == _PAYLOAD
        first_edges = _edges(machine)
        second = harness.exec_one(_PAYLOAD)
        assert second.status == STATUS_HALTED
        assert _edges(machine) == first_edges
        assert second.instructions == first.instructions
        assert first.instructions < report["solved"]["instructions"]
    finally:
        _close(machine)


def test_cli_scan_gate_stalls_without_schedule_and_halts_with_it(tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(_PAYLOAD)
    assert main(["run", "--fixture", "scan-gate", "--input", str(payload)]) == EXIT_LIMIT
    report_path = tmp_path / "devstate.json"
    code = main(
        [
            "model",
            "devstate",
            "--fixture",
            "scan-gate",
            "--input",
            str(payload),
            "--out",
            str(report_path),
        ]
    )
    assert code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["schema"] == SCHEMA
    assert report["deeper"] is True
    assert report["solved"]["status"] == STATUS_HALTED
    halted = main(["run", "--fixture", "scan-gate", "--devstate", "--input", str(payload)])
    assert halted == EXIT_HALTED
