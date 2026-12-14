# SPDX-License-Identifier: MIT
"""Input-surface discovery on the in-repo multi-surface fixture."""

from __future__ import annotations

import json
from pathlib import Path

from rehost.cli import main
from rehost.machine import Machine
from rehost.regeval import surfaces_report
from rehost.result import STATUS_HALTED
from rehost.surfaces import SCHEMA, discover_surfaces

_ENGINE = Path(__file__).resolve().parents[1] / "src" / "rehost" / "surfaces.py"
_FORBIDDEN = ("FX3U", "Mitsubishi", "Monster8", "USART", "0x40000008", "0x4000000c")


def _close(machine) -> None:
    close = getattr(machine.backend, "close", None)
    if close is not None:
        close()


def test_engine_source_has_no_board_or_fixture_addresses():
    text = _ENGINE.read_text(encoding="utf-8")
    for word in _FORBIDDEN:
        assert word not in text


def test_surfaces_fixture_lists_data_and_irq_only():
    machine = Machine.from_fixture("surfaces")
    try:
        report = discover_surfaces(machine)
    finally:
        _close(machine)
    assert report["schema"] == SCHEMA
    assert report["status"] == STATUS_HALTED, report["detail"]
    ids = [row["id"] for row in report["surfaces"]]
    assert ids == ["irq:0", "mmio:0x40000008", "mmio:0x4000000c"]
    by_id = {row["id"]: row for row in report["surfaces"]}
    assert by_id["irq:0"]["class"] == "irq"
    assert by_id["irq:0"]["confidence"] == 0.9
    assert by_id["irq:0"]["evidence"]["irq"] == 0
    assert by_id["irq:0"]["evidence"]["kept"] is True
    for ident in ("mmio:0x40000008", "mmio:0x4000000c"):
        row = by_id[ident]
        assert row["class"] == "data"
        assert row["confidence"] == 0.7
        assert row["evidence"]["streams"] == [row["address"]]
        assert row["evidence"]["pcs"]
    classes = {row["address"]: row["class"] for row in report["registers"]}
    assert classes["0x40000000"] == "control"
    assert classes["0x40000004"] == "status"
    assert "0x40000000" not in ids
    assert "mmio:0x40000004" not in ids
    blob = json.dumps(report["surfaces"]).lower()
    for word in ("usart", "uart", "gpio", "fx3u", "monster", "mitsubishi"):
        assert word not in blob


def test_surfaces_report_matches_the_hand_label():
    report = surfaces_report()
    assert report["correct"] is True, report["label_note"]
    assert report["false_positive_count"] == 0
    assert report["false_negative_count"] == 0
    assert report["replay_match"] is True
    assert report["invented_names"] == []
    assert "false positives: 0" in report["label_note"]
    assert "false negatives: 0" in report["label_note"]


def test_dma_input_channel_is_a_surface():
    machine = Machine.from_fixture("dma-copy")
    try:
        report = discover_surfaces(machine, probe=bytes.fromhex("a55a3cc3"))
    finally:
        _close(machine)
    dma = [row for row in report["surfaces"] if row["kind"] == "dma"]
    assert len(dma) == 1
    assert dma[0]["class"] == "dma"
    assert dma[0]["confidence"] == 0.8
    assert dma[0]["evidence"]["streams"] == ["0x20000000"]
    assert dma[0]["id"].startswith("dma:")


def test_surfaces_cli_writes_the_schema(tmp_path):
    dest = tmp_path / "surfaces.json"
    assert main(["model", "surfaces", "--fixture", "surfaces", "--out", str(dest)]) == 0
    report = json.loads(dest.read_text(encoding="utf-8"))
    assert report["schema"] == SCHEMA
    assert report["fixture"] == "surfaces"
    assert [row["id"] for row in report["surfaces"]] == [
        "irq:0",
        "mmio:0x40000008",
        "mmio:0x4000000c",
    ]
