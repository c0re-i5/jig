# SPDX-License-Identifier: MIT
"""Grammar inference on the in-repo framed parser. No vendor constants."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rehost.baseline import count_edges
from rehost.cli import main
from rehost.coverage import CoverageMap
from rehost.errors import FuzzInputError
from rehost.fuzz import PersistentHarness, decode_stream_seed, encode_stream_seed
from rehost.grammar import SCHEMA, unstructured_probe
from rehost.regeval import grammar_report
from rehost.machine import Machine
from rehost.regmodel import RegisterModel
from rehost.result import EXIT_HALTED, EXIT_LIMIT, STATUS_HALTED, STATUS_LIMIT

_ENGINE = Path(__file__).resolve().parents[1] / "src" / "rehost" / "grammar.py"


def _close(machine) -> None:
    close = getattr(machine.backend, "close", None)
    if close is not None:
        close()


def _edges(machine) -> int:
    return count_edges(bytes(machine._coverage_map.snapshot_bytes()))


def test_per_address_streams_do_not_share_a_cursor():
    model = RegisterModel(online=False)
    model._class[0x40001000] = "data"
    model._class[0x40001004] = "data"
    model.set_stream_inputs(b"\x11\x22\x33", {0x40001004: b"\x7e"})
    model.note_pc(0x10)
    assert model.on_read(0x40001000, 1, {}) == 0x11
    model.note_pc(0x12)
    assert model.on_read(0x40001004, 1, {}) == 0x7E
    model.note_pc(0x14)
    assert model.on_read(0x40001000, 1, {}) == 0x22
    model.attach_input(b"\x01\x02")
    model.begin_execution()
    model.note_pc(0x10)
    assert model.on_read(0x40001004, 1, {}) == 0x01


def test_stream_seed_roundtrip_and_truncated_magic():
    raw = encode_stream_seed({0x40001004: b"\x21", 0x40001000: b"\x7e\x04"})
    assert raw.startswith(b"JIGMSTR1")
    assert decode_stream_seed(raw) == {0x40001000: b"\x7e\x04", 0x40001004: b"\x21"}
    assert decode_stream_seed(b"\x00\x01") is None
    with pytest.raises(FuzzInputError):
        decode_stream_seed(b"JIGMSTR1\x01\x00")


def test_inferencer_source_has_no_vendor_frame():
    text = _ENGINE.read_text(encoding="utf-8")
    for word in ("FX3U", "Mitsubishi", "Monster8", "ENQ"):
        assert word not in text
    assert "frame-parse" not in text


def test_frame_parse_seed_passes_validation_and_beats_shallow_inputs():
    report = grammar_report()
    assert report["schema"] == SCHEMA
    assert report["fixture"] == "frame-parse"
    assert report["deeper"] is True
    assert report["checksum_tracks_payload"] is True
    assert report["replay"]["match"] is True
    assert report["blank"]["status"] == STATUS_LIMIT
    assert report["unstructured"]["status"] == STATUS_LIMIT
    assert report["solved"]["status"] == STATUS_HALTED
    assert report["solved"]["edges"] > report["blank"]["edges"]
    assert report["solved"]["edges"] > report["unstructured"]["edges"]
    assert report["solved"]["consumed"] > report["blank"]["consumed"]
    assert report["blank"]["edges"] == 9
    assert report["unstructured"]["edges"] == 9
    assert report["solved"]["edges"] == 34
    assert unstructured_probe(24) == bytes.fromhex(report["unstructured_hex"])

    roles = {field["role"] for field in report["fields"]}
    assert {"constant", "length", "payload", "checksum"} <= roles
    checksum = next(field["hex"] for field in report["fields"] if field["role"] == "checksum")
    assert checksum not in report["dictionary_hex"]
    assert any(link["from_stream"] != link["to_stream"] for link in report["links"])

    streams = {int(item["address"], 16): bytes.fromhex(item["hex"]) for item in report["streams"]}
    frame = streams[0x40001000]
    tag = streams[0x40001004]
    assert frame.hex() == "7e042184858687377f"
    assert tag.hex() == "21"
    length = frame[1]
    assert 1 <= length <= 4
    assert frame[2] == tag[0]
    assert frame[3 + length] == sum(frame[2 : 3 + length]) & 0xFF
    assert decode_stream_seed(bytes.fromhex(report["seed_hex"])) == streams

    machine = Machine.from_fixture("frame-parse")
    machine.attach_coverage(CoverageMap())
    try:
        harness = PersistentHarness(machine)
        shared = harness.exec_one(frame)
        assert shared.status == STATUS_LIMIT
        solved = harness.exec_one(bytes.fromhex(report["seed_hex"]))
        assert solved.status == STATUS_HALTED
        assert _edges(machine) == report["solved"]["edges"]
        again = harness.exec_one(bytes.fromhex(report["seed_hex"]))
        assert again.status == STATUS_HALTED
        assert again.instructions == solved.instructions
        assert _edges(machine) == report["solved"]["edges"]
        blank = harness.exec_one(bytes(24))
        assert blank.status == STATUS_LIMIT
        assert _edges(machine) < report["solved"]["edges"]
    finally:
        _close(machine)


def test_cli_grammar_writes_the_seed(tmp_path):
    report_path = tmp_path / "grammar.json"
    seed_path = tmp_path / "frame.seed"
    code = main(
        [
            "model",
            "grammar",
            "--fixture",
            "frame-parse",
            "--out",
            str(report_path),
            "--seed-out",
            str(seed_path),
        ]
    )
    assert code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["schema"] == SCHEMA
    assert report["deeper"] is True
    assert seed_path.read_bytes() == bytes.fromhex(report["seed_hex"])
    replay = main(["run", "--fixture", "frame-parse", "--input", str(seed_path)])
    assert replay == EXIT_HALTED
    zeros = tmp_path / "zeros"
    zeros.write_bytes(bytes(8))
    assert main(["run", "--fixture", "frame-parse", "--input", str(zeros)]) == EXIT_LIMIT
