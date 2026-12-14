# SPDX-License-Identifier: MIT
"""One reproducible coverage and throughput measurement.

``jig-emu baseline`` runs the machine the config already describes, the
same persistent restore path the fuzzer uses, and writes a JSON artifact.
The firmware and the config are arguments. Nothing here is board-specific.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import time
from pathlib import Path
from typing import Any

from rehost.coverage import MAP_SIZE, CoverageMap
from rehost.errors import ConfigError
from rehost.fuzz import FuzzHarness, PersistentHarness

SCHEMA = "jig.baseline.v1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def count_edges(bitmap: bytes) -> int:
    """Hit edges in one AFL bitmap.

    ``begin_run`` leaves index 0 set to 1 so an execution that retired
    nothing is distinct from a map that was never touched. That sentinel
    is not an edge. A real edge that lands on index 0 increments it
    past 1 and is counted.
    """
    edges = 0
    for index, slot in enumerate(bitmap):
        if slot == 0:
            continue
        if index == 0 and slot == 1:
            continue
        edges += 1
    return edges


def capture_baseline(
    machine,
    *,
    execs: int,
    firmware: dict[str, Any],
    config: dict[str, Any],
    input_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run ``execs`` times from the persistent checkpoint and summarize them.

    Wall time starts after the checkpoint, matching an in-process campaign:
    a banner or instruction warmup is not part of ``execs`` or ``wall_s``.
    Each execution restores that checkpoint first.
    """
    if execs < 1:
        raise ConfigError("baseline execs must be >= 1")
    if input_bytes is not None and machine.config.fuzz is None:
        raise ConfigError("baseline --input requires a fuzz: section in the machine file")
    machine.attach_coverage(CoverageMap())
    harness = PersistentHarness(machine)
    harness.checkpoint()
    signatures: list[tuple[Any, ...]] = []
    restore_ns: list[int] = []
    last = None
    started = time.perf_counter()
    for _ in range(execs):
        t0 = time.perf_counter_ns()
        harness.reset_to_checkpoint()
        restore_ns.append(time.perf_counter_ns() - t0)
        if input_bytes is not None:
            FuzzHarness(machine).apply(input_bytes)
        last = machine.run()
        bitmap = bytes(machine._coverage_map.snapshot_bytes())
        signatures.append(
            (last.status, last.instructions, last.pc & ~1, count_edges(bitmap), bitmap)
        )
    wall_s = time.perf_counter() - started
    if last is None:
        raise ConfigError("baseline executed no runs")
    status, instructions, pc, edges, _bitmap = signatures[-1]
    stable = all(item[:4] == signatures[0][:4] and item[4] == signatures[0][4] for item in signatures)
    run = machine.config.run
    native = machine._native
    engine = type(native).__name__ if native is not None else "python"
    record: dict[str, Any] = {
        "schema": SCHEMA,
        "engine": engine,
        "arch": machine.config.arch,
        "firmware": firmware,
        "config": config,
        "input": None
        if input_bytes is None
        else {"sha256": sha256_hex(input_bytes), "size": len(input_bytes)},
        "execs": execs,
        "wall_s": wall_s,
        "execs_per_sec": (execs / wall_s) if wall_s > 0 else 0.0,
        "restore_s": sum(restore_ns) / 1e9,
        "restore_ns_median": int(statistics.median(restore_ns)) if restore_ns else 0,
        "edges": edges,
        "map_size": MAP_SIZE,
        "coverage_pct": (100.0 * edges / MAP_SIZE) if MAP_SIZE else 0.0,
        "instructions": instructions,
        "status": status,
        "pc": f"{pc:#x}",
        "stable": stable,
        "run": {
            "timeout_ms": run.timeout_ms,
            "max_instructions": run.max_instructions,
            "execution": run.execution,
            "block_rejoin": run.block_rejoin,
        },
    }
    return record


def write_baseline(path: str | Path, record: dict[str, Any]) -> None:
    dest = Path(path)
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    dest.write_text(text, encoding="utf-8")
