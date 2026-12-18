# SPDX-License-Identifier: MIT
"""Standalone Rust cold boot matches Python jig-emu on the in-repo F1 fixture."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from rehost.fuzz import PersistentHarness
from rehost.machine import Machine

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "src" / "rehost" / "fixtures" / "data"
YAML = FIXTURE / "stage4_f1.yaml"
IMAGE = FIXTURE / "stage4_f1.img"
SEEDS = (b"A", b"hi", b"X")


def _binary() -> Path | None:
    override = os.environ.get("JIG_LIBAFL")
    if override:
        path = Path(override)
        return path if path.is_file() else None
    for name in ("debug", "release"):
        path = ROOT / "target" / name / "jig-libafl"
        if path.is_file():
            return path
    return None


def _python_run():
    machine = Machine.from_path(YAML)
    machine.load_image(IMAGE.read_bytes())
    harness = PersistentHarness(machine)
    harness.checkpoint()
    rows = []
    for blob in SEEDS:
        result = harness.exec_one(blob)
        uart = machine.peripheral("usart1")
        rows.append((result.status, result.instructions, bytes(uart.tx), result.pc & ~1))
    return harness.checkpoint_pc & ~1, harness.checkpoint_instructions, rows


def test_standalone_rust_matches_python_cold_boot(tmp_path):
    binary = _binary()
    if binary is None:
        pytest.skip("jig-libafl is not built")
    py_pc, py_ins, py_rows = _python_run()
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    for blob in SEEDS:
        (seeds / blob.decode()).write_bytes(blob)
    proc = subprocess.run(
        [str(binary), "replay", "--config", str(YAML), "--firmware", str(IMAGE), "--seeds", str(seeds), "--verify"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = proc.stdout
    assert f"checkpoint_pc: {py_pc:#010x}" in text
    assert f"boot_instructions: {py_ins}" in text
    assert "boot_fallbacks: []" in text
    for (status, instructions, tx, pc), blob in zip(py_rows, SEEDS, strict=True):
        name = blob.decode()
        line = next(line for line in text.splitlines() if line.startswith(f"seed {name}:"))
        assert f"status {status}" in line
        # Edge-aware idle keeps running while new coverage edges appear, so
        # Rust may retire more instructions than Python before it goes idle.
        rust_instructions = int(line.split("instructions ")[1].split()[0])
        assert rust_instructions >= instructions, line
        assert f"pc {pc:#010x}" in line
        assert "fallbacks 0" in line
        assert f"tx {tx.hex()}" in line or (tx == b"" and "tx -" in line)
