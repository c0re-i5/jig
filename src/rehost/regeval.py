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
    DATA_STREAM,
    LABELED_CLASSES,
    LABELED_DATA_INPUT,
    LABELED_SOURCE,
    RegisterModel,
    blank_peripheral_map,
    classify_trace,
    code_reader_from_blob,
    model_from_dict,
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
        "data_hook": labeled["data_hook"],
        "fixtures": rows,
        "notes": [
            "Consumer hints are a short Thumb walk, plus one register copy.",
            "Data-register reads take the current fuzz input, one little-endian "
            "cursor per register address. No input returns 0.",
            "Comparable fixtures do not branch on MMIO. The hand model and the "
            "inferred window should halt on the same edges, including when a "
            "testcase is attached to the data stream.",
            "The labeled program branches on two drained data words. A hand "
            "register block returns 0 there. The inferred model with the "
            "testcase takes the longer path, so it halts with more edges.",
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
    try:
        after_machine.attach_coverage(CoverageMap())
        search = search_responses(after_machine, after_model, rounds=8)
        after = search["final"]
        data_hook = _labeled_data_hook(image, after_model, plain_edges=after["edges"])
    finally:
        close = getattr(after_machine.backend, "close", None)
        if close is not None:
            close()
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
        "data_hook": data_hook,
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


# Hand model for the labeled program: the status and hybrid polls are
# stuck at the bit the loop tests, and the data register is fixed at 0.
# It does not consume a testcase. Offsets match LABELED_SOURCE.
_HAND_REGISTERS = {
    "0x0": {"reset": 0, "writable": True},
    "0x4": {"reset": 0, "writable": False, "read_set": 2},
    "0x8": {"reset": 0, "writable": False},
    "0xc": {"reset": 0, "writable": True, "read_set": 1},
    "0x30": {"reset": 0, "writable": True},
    "0x34": {"reset": 0, "writable": True},
    "0x38": {"reset": 0, "writable": True},
    "0x40": {"reset": 0, "writable": False},
}


def _labeled_config(*, peripheral: str, peripheral_config: dict[str, Any] | None = None) -> dict[str, Any]:
    region: dict[str, Any] = {
        "name": "mmio",
        "base": 0x40000000,
        "size": 0x100,
        "perms": "rw",
        "peripheral": peripheral,
    }
    if peripheral_config is not None:
        region["config"] = peripheral_config
    return {
        "name": "labeled-patterns",
        "arch": "cortex-m",
        "memory": [
            {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
            {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
            region,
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


def _boot_run(machine: Machine) -> dict[str, Any]:
    """One execution from a boot checkpoint, with an edge count."""
    machine.attach_coverage(CoverageMap())
    harness = PersistentHarness(machine)
    harness.checkpoint()
    harness.reset_to_checkpoint()
    result = machine.run()
    bitmap = machine._coverage_map.snapshot_bytes()
    return {
        "status": result.status,
        "edges": count_edges(bytes(bitmap)),
        "instructions": result.instructions,
        "pc": f"0x{result.pc & ~1:x}",
    }


def _close_machine(machine: Machine) -> None:
    close = getattr(machine.backend, "close", None)
    if close is not None:
        close()


def _labeled_data_hook(image: bytes, searched: RegisterModel, *, plain_edges: int) -> dict[str, Any]:
    """Hand register block versus the searched model fed by the data stream.

    The hand block answers the two polls and returns 0 for the data
    register, so the guest takes the short branch. The inferred model
    keeps the responses search cached and fills the data register from
    ``LABELED_DATA_INPUT``, which takes the longer branch.
    """
    hand_machine = Machine(
        parse_config(
            _labeled_config(
                peripheral="register_block",
                peripheral_config={"registers": _HAND_REGISTERS},
            )
        )
    )
    hand_machine.load_image(image)
    try:
        hand = _boot_run(hand_machine)
    finally:
        _close_machine(hand_machine)
    cloned = model_from_dict(searched.to_dict())
    cloned.data.reads = 0
    inferred = Machine(parse_config(_labeled_config(peripheral="inferred")))
    inferred.load_image(image)
    inferred.attach_regmodel(cloned, online=True)
    cloned.attach_input(LABELED_DATA_INPUT)
    try:
        fed = _boot_run(inferred)
    finally:
        _close_machine(inferred)
    delta = fed["edges"] - hand["edges"]
    same = hand["status"] == fed["status"]
    return {
        "program": "labeled-patterns",
        "stream": DATA_STREAM,
        "input_hex": LABELED_DATA_INPUT.hex(),
        "hand": {
            "plugin": "register_block",
            "status": hand["status"],
            "edges": hand["edges"],
            "instructions": hand["instructions"],
            "pc": hand["pc"],
        },
        "inferred_plain": {
            "edges": plain_edges,
            "note": "search result with no testcase; data reads return 0",
        },
        "inferred": {
            "status": fed["status"],
            "edges": fed["edges"],
            "instructions": fed["instructions"],
            "pc": fed["pc"],
            "classes": cloned.summary_counts(),
            "data_reads": cloned.data.reads,
        },
        "same_status": same,
        "edge_delta": delta,
        "plain_edge_delta": plain_edges - hand["edges"],
        "beats_hand": same and hand["status"] == STATUS_HALTED and delta > 0,
    }


# Four bytes, distinct from the labeled magic, for the straight-line fixtures.
_PROBE_INPUT = b"\x41\x42\x43\x44"


def _input_probe(
    mapping: dict[str, Any],
    image: bytes,
    model: RegisterModel,
    *,
    baseline_edges: int,
    baseline_status: str,
) -> dict[str, Any]:
    """Re-run a searched model with a testcase attached to the data stream."""
    cloned = model_from_dict(model.to_dict())
    machine = Machine(parse_config(mapping))
    machine.load_image(image)
    machine.attach_regmodel(cloned, online=True)
    cloned.attach_input(_PROBE_INPUT)
    try:
        row = _boot_run(machine)
    finally:
        _close_machine(machine)
    return {
        "stream": DATA_STREAM,
        "input_hex": _PROBE_INPUT.hex(),
        "status": row["status"],
        "edges": row["edges"],
        "same_status": row["status"] == baseline_status,
        "edge_delta": row["edges"] - baseline_edges,
    }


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
    probe = _input_probe(
        mapping,
        image,
        model,
        baseline_edges=final["edges"],
        baseline_status=final["status"],
    )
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
        "input_probe": probe,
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
