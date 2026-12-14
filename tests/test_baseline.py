# SPDX-License-Identifier: MIT
"""Baseline artifact: coverage and execution metrics for a config plus firmware."""

from __future__ import annotations

import json

import pytest

from rehost.baseline import SCHEMA, capture_baseline, count_edges, sha256_hex, write_baseline
from rehost.cli import main
from rehost.coverage import MAP_SIZE
from rehost.errors import ConfigError
from rehost.fixtures import build_fixture, fixture_config_path
from rehost.machine import Machine


def test_count_edges_ignores_the_afl_sentinel():
    blob = bytearray(MAP_SIZE)
    blob[0] = 1
    assert count_edges(bytes(blob)) == 0
    blob[0] = 2
    blob[9] = 1
    assert count_edges(bytes(blob)) == 2


def test_capture_repeats_the_same_execution(tmp_path):
    image = build_fixture("uart-gpio")
    config_path = fixture_config_path("uart-gpio")
    config_bytes = config_path.read_bytes()
    firmware = {
        "path": None,
        "sha256": sha256_hex(image),
        "size": len(image),
        "fixture": "uart-gpio",
    }
    config = {"path": str(config_path), "sha256": sha256_hex(config_bytes), "size": len(config_bytes)}

    def once(dest):
        machine = Machine.from_fixture("uart-gpio")
        record = capture_baseline(machine, execs=3, firmware=firmware, config=config)
        write_baseline(dest, record)
        return record

    first = once(tmp_path / "a.json")
    second = once(tmp_path / "b.json")
    assert first["schema"] == SCHEMA
    assert first["execs"] == 3
    assert first["stable"] is True
    assert first["edges"] > 0
    assert first["map_size"] == MAP_SIZE
    assert 0 < first["coverage_pct"] < 100
    assert first["firmware"]["sha256"] == second["firmware"]["sha256"]
    assert first["config"]["sha256"] == sha256_hex(config_bytes)
    for key in ("edges", "instructions", "status", "pc", "stable"):
        assert first[key] == second[key], key
    loaded = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert loaded["schema"] == SCHEMA
    assert loaded["firmware"]["size"] == len(image)


def test_input_without_a_fuzz_section_is_rejected():
    machine = Machine.from_fixture("uart-gpio")
    with pytest.raises(ConfigError, match="fuzz"):
        capture_baseline(machine, execs=1, firmware={}, config={}, input_bytes=b"A")


def test_cli_baseline_writes_the_artifact(tmp_path, capsys):
    out = tmp_path / "baseline.json"
    code = main(["baseline", "--fixture", "uart-gpio", "--out", str(out), "--execs", "2"])
    text = capsys.readouterr().out
    assert code == 0, capsys.readouterr().err
    assert "edges:" in text
    assert "wrote" in text
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["execs"] == 2
    assert data["stable"] is True
    assert data["firmware"]["fixture"] == "uart-gpio"
    assert data["status"] == "halted"
    assert data["edges"] > 0
