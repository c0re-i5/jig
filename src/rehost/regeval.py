# SPDX-License-Identifier: MIT
"""Compare the register model with the hand-configured path on in-repo fixtures.

``jig-emu model eval`` writes ``jig.regmodel.eval.v1``. The labeled program
is generic Thumb assembled in this process. The fixture rows use the
packaged uart-gpio and fuzz-echo machines. Nothing here fetches an external
suite.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from rehost.baseline import capture_baseline, count_edges
from rehost.config import parse_config, read_config_mapping
from rehost.coverage import CoverageMap
from rehost.fixtures import FIXTURES, build_fixture, fixture_config_path
from rehost.fixtures.assemble import assemble
from rehost.fuzz import PersistentHarness
from rehost.machine import Machine
from rehost.mmio_trace import read_trace
from rehost.regmodel import (
    LABELED_CLASSES,
    LABELED_SOURCE,
    RegisterModel,
    blank_peripheral_map,
    classify_trace,
    code_reader_from_blob,
    search_responses,
)
from rehost.result import STATUS_HALTED, STATUS_LIMIT

EVAL_SCHEMA = "jig.regmodel.eval.v1"
# Straight-line fixtures. A hand model and an inferred window execute the
# same instructions, so status and edge count are comparable.
COMPARABLE_FIXTURES = ("uart-gpio", "fuzz-echo")


def evaluate(*, fixtures: tuple[str, ...] = COMPARABLE_FIXTURES) -> dict[str, Any]:
    """Classification accuracy, search progress, and fixture comparisons."""
    labeled = _labeled_report()
    rows = [_fixture_report(name) for name in fixtures]
    return {
        "schema": EVAL_SCHEMA,
        "classifier": labeled["classifier"],
        "search": labeled["search"],
        "fixtures": rows,
        "notes": [
            "Consumer hints are a short Thumb walk, not a taint engine.",
            "Comparable fixtures do not branch on MMIO, so the hand model and "
            "the inferred window should halt on the same edges.",
            "plant-floor is omitted: its hand model delivers a SysTick interrupt "
            "and a USART receive queue, which this pass does not synthesize.",
        ],
    }


def write_evaluation(path: str | Path, report: dict[str, Any]) -> None:
    dest = Path(path)
    if dest.suffix.lower() == ".json":
        text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    else:
        text = yaml.safe_dump(report, sort_keys=False)
    dest.write_text(text, encoding="utf-8")


def _labeled_report() -> dict[str, Any]:
    image = assemble(LABELED_SOURCE, base=0)
    reader = code_reader_from_blob(image, 0)
    trace_path_records = _trace_labeled(image)
    model = classify_trace(
        trace_path_records,
        code_reader=reader,
        arch="cortex-m",
        source={"program": "labeled-patterns"},
    )
    rows = []
    correct = 0
    for address, expected in sorted(LABELED_CLASSES.items()):
        predicted = model.class_of(address)
        match = predicted == expected
        correct += int(match)
        layout, stride, group = model._layout.get(address, ("scalar", 0, None))
        rows.append(
            {
                "address": f"0x{address:x}",
                "expected": expected,
                "predicted": predicted,
                "match": match,
                "layout": layout,
                "stride": stride,
                "group": None if group is None else f"0x{group:x}",
            }
        )
    total = len(LABELED_CLASSES)
    before = _run_labeled(image, search=False)
    after_machine, after_model = _labeled_machine(image)
    after_machine.attach_coverage(CoverageMap())
    search = search_responses(after_machine, after_model, rounds=8)
    after = search["final"]
    return {
        "classifier": {
            "program": "labeled-patterns",
            "correct": correct,
            "total": total,
            "accuracy": (correct / total) if total else 0.0,
            "rows": rows,
        },
        "search": {
            "before": before,
            "after": {
                "status": after["status"],
                "edges": after["edges"],
                "instructions": after["instructions"],
                "pc": after["pc"],
            },
            "edges_delta": after["edges"] - before["edges"],
            "rounds": search["rounds"],
            "sites": search["sites"],
        },
    }


def _trace_labeled(image: bytes) -> list:
    """Run under the poll satisfier so every register in the program is reached."""
    import tempfile

    machine = _labeled_machine_unimplemented(image)
    handle = tempfile.NamedTemporaryFile(prefix="jig-labeled-", suffix=".mmio", delete=False)
    path = Path(handle.name)
    handle.close()
    try:
        machine.config.run.mmio_trace = str(path)
        result = machine.run()
        machine._mmio_flush()
        writer = machine._mmio_writer
        if writer is not None:
            writer.close()
        if result.status != STATUS_HALTED:
            raise RuntimeError(
                f"labeled program did not halt under the poll satisfier: {result.status} {result.detail}"
            )
        return read_trace(path)
    finally:
        path.unlink(missing_ok=True)
        close = getattr(machine.backend, "close", None)
        if close is not None:
            close()


def _labeled_config(*, peripheral: str) -> dict[str, Any]:
    return {
        "name": "labeled-patterns",
        "arch": "cortex-m",
        "memory": [
            {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
            {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
            {
                "name": "mmio",
                "base": 0x40000000,
                "size": 0x100,
                "perms": "rw",
                "peripheral": peripheral,
            },
        ],
        "boot": {"mode": "entry", "sp": 0x20001000, "entry": 0},
        "run": {
            "timeout_ms": 2000,
            "max_instructions": 800,
            "halt_on_bkpt": True,
            "trace_limit": 64,
        },
        "poll": {"enabled": True, "threshold": 8},
    }


def _labeled_machine_unimplemented(image: bytes) -> Machine:
    machine = Machine(parse_config(_labeled_config(peripheral="unimplemented")))
    machine.load_image(image)
    return machine


def _labeled_machine(image: bytes) -> tuple[Machine, RegisterModel]:
    machine = Machine(parse_config(_labeled_config(peripheral="inferred")))
    machine.load_image(image)
    model = machine._regmodel
    if model is None:
        raise RuntimeError("inferred window did not install a register model")
    return machine, model


def _run_labeled(image: bytes, *, search: bool) -> dict[str, Any]:
    machine, model = _labeled_machine(image)
    machine.attach_coverage(CoverageMap())
    try:
        if search:
            report = search_responses(machine, model, rounds=8)
            final = report["final"]
            return {
                "status": final["status"],
                "edges": final["edges"],
                "instructions": final["instructions"],
                "pc": final["pc"],
            }
        harness = PersistentHarness(machine)
        harness.checkpoint()
        harness.reset_to_checkpoint()
        result = machine.run()
        edges = count_edges(bytes(machine._coverage_map.snapshot_bytes()))
        return {
            "status": result.status,
            "edges": edges,
            "instructions": result.instructions,
            "pc": f"0x{result.pc & ~1:x}",
        }
    finally:
        close = getattr(machine.backend, "close", None)
        if close is not None:
            close()


def _fixture_report(name: str) -> dict[str, Any]:
    if name not in FIXTURES:
        raise KeyError(name)
    image = build_fixture(name)
    config_path = fixture_config_path(name)
    hand = Machine.from_fixture(name)
    try:
        hand_row = capture_baseline(
            hand,
            execs=1,
            firmware={"fixture": name, "size": len(image)},
            config={"path": str(config_path)},
        )
    finally:
        close = getattr(hand.backend, "close", None)
        if close is not None:
            close()
    mapping = blank_peripheral_map(read_config_mapping(config_path))
    inferred = Machine(parse_config(mapping))
    inferred.load_image(image)
    model = inferred._regmodel
    if model is None:
        raise RuntimeError(f"{name} blank map did not install a register model")
    try:
        inferred.attach_coverage(CoverageMap())
        search = search_responses(inferred, model, rounds=4)
    finally:
        close = getattr(inferred.backend, "close", None)
        if close is not None:
            close()
    final = search["final"]
    hand_status = hand_row["status"]
    same_status = hand_status == final["status"]
    edge_delta = final["edges"] - hand_row["edges"]
    comparable = name in COMPARABLE_FIXTURES
    return {
        "name": name,
        "comparable": comparable,
        "hand": {
            "status": hand_status,
            "edges": hand_row["edges"],
            "instructions": hand_row["instructions"],
            "pc": hand_row["pc"],
        },
        "inferred": {
            "status": final["status"],
            "edges": final["edges"],
            "instructions": final["instructions"],
            "pc": final["pc"],
            "classes": model.summary_counts(),
        },
        "same_status": same_status,
        "edge_delta": edge_delta,
        "search_rounds": search["rounds"],
    }


def labeled_search_improved(report: dict[str, Any]) -> bool:
    """True when search leaves the spin and gains edges on the labeled program."""
    before = report["search"]["before"]
    after = report["search"]["after"]
    return (
        before["status"] == STATUS_LIMIT
        and after["status"] == STATUS_HALTED
        and after["edges"] > before["edges"]
    )
