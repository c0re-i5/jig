# SPDX-License-Identifier: MIT
"""Rank the input surfaces a guest actually touches.

The list is built from the register model and the IRQ and DMA policies.
A data-class register the guest read is an MMIO surface. An external IRQ
the guest enabled is an interrupt surface. A DMA-shaped
peripheral-to-memory transfer is a DMA surface. Control, status, and
hybrid registers are classified and then left off the list.

Nothing here names a board, a peripheral instance, or a protocol. The
probe turns IRQ and DMA observation on for one execution so a waiting
guest can show which line it armed. It does not edit the machine file.

The on-disk artifact is ``jig.surfaces.v1``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from rehost.nvic import NUM_EXTERNAL

SCHEMA = "jig.surfaces.v1"

_KIND_ORDER = {"mmio": 0, "irq": 1, "dma": 2}


def discover_surfaces(machine, *, probe: bytes | None = None) -> dict[str, Any]:
    """Run ``machine`` once and return a ranked ``jig.surfaces.v1`` document.

    ``probe``, when set, is the byte string data-register reads and a
    DMA input channel consume. Classification uses the access shape, so
    an empty probe still labels a register the guest reads into a buffer.
    """
    machine.irq_policy.enabled = True
    machine.dma_policy.enabled = True
    model = getattr(machine, "_regmodel", None)
    if probe is not None:
        if model is not None:
            model.attach_input(probe)
        machine.dma_policy.attach_input(probe)
    result = machine.run()
    if model is not None:
        model.seal()
    surfaces = _mmio_surfaces(model) + _irq_surfaces(machine.irq_policy) + _dma_surfaces(machine.dma_policy)
    surfaces.sort(key=lambda row: (-row["confidence"], _KIND_ORDER[row["kind"]], row["id"]))
    for rank, row in enumerate(surfaces, start=1):
        row["rank"] = rank
    return {
        "schema": SCHEMA,
        "arch": machine.config.arch,
        "status": result.status,
        "detail": result.detail or "",
        "instructions": result.instructions,
        "pc": f"0x{result.pc & ~1:x}",
        "probe": {
            "irq_policy": True,
            "dma_policy": True,
            "input_len": 0 if probe is None else len(probe),
        },
        "registers": _register_rows(model),
        "surfaces": surfaces,
    }


def write_surfaces(path: str | Path, report: dict[str, Any]) -> None:
    """Write ``jig.surfaces.v1`` as JSON or YAML, from the file suffix."""
    dest = Path(path)
    if dest.suffix.lower() == ".json":
        text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    else:
        text = yaml.safe_dump(report, sort_keys=False)
    dest.write_text(text, encoding="utf-8")


def _mmio_surfaces(model) -> list[dict[str, Any]]:
    if model is None:
        return []
    rows: list[dict[str, Any]] = []
    for address, stats in sorted(model.stats.items()):
        if stats.reads <= 0:
            continue
        klass = model.class_of(address)
        if klass != "data":
            continue
        layout = model._layout.get(address, ("scalar", 0, None))[0]
        rows.append(
            _row(
                kind="mmio",
                address=address,
                klass="data",
                confidence=_mmio_confidence(stats, layout),
                irq=None,
                evidence={
                    "pcs": [_hex(pc) for pc in sorted(stats.read_pcs)],
                    "irq": None,
                    "streams": [_hex(address)],
                    "reads": stats.reads,
                    "writes": stats.writes,
                    "layout": layout,
                    "note": "data register the guest read",
                },
            )
        )
    return rows


def _irq_surfaces(policy) -> list[dict[str, Any]]:
    if not policy.enabled:
        return []
    lines = set(policy.armed_lines())
    lines.update(int(event["irq"]) for event in policy.events)
    lines.update(policy.kept)
    rows: list[dict[str, Any]] = []
    for irq in sorted(lines):
        if not 0 <= irq < NUM_EXTERNAL:
            continue
        pcs = [str(event.get("pc") or "") for event in policy.events if int(event["irq"]) == irq]
        rows.append(
            _row(
                kind="irq",
                address=None,
                klass="irq",
                confidence=_irq_confidence(irq, policy),
                irq=irq,
                evidence={
                    "pcs": [pc for pc in pcs if pc],
                    "irq": irq,
                    "streams": [],
                    "reads": 0,
                    "writes": 0,
                    "layout": "irq",
                    "kept": irq in policy.kept,
                    "rejected": irq in policy.rejected,
                    "handler_edges": int(policy.handler_edges.get(irq, 0)),
                    "note": "external IRQ the guest enabled",
                },
            )
        )
    return rows


def _dma_surfaces(policy) -> list[dict[str, Any]]:
    if not policy.enabled:
        return []
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for transfer in policy.transfers:
        if transfer.get("kind") != "peripheral-to-memory":
            continue
        control = str(transfer.get("control") or "")
        if not control or control in seen:
            continue
        seen.add(control)
        dest = transfer.get("dest")
        rows.append(
            _row(
                kind="dma",
                address=int(control, 16),
                klass="dma",
                confidence=0.8,
                irq=None,
                evidence={
                    "pcs": [],
                    "irq": None,
                    "streams": [] if not dest else [str(dest)],
                    "reads": 0,
                    "writes": 1,
                    "layout": "dma",
                    "count": int(transfer.get("count") or 0),
                    "note": "DMA-shaped copy of the testcase into guest RAM",
                },
            )
        )
    return rows


def _register_rows(model) -> list[dict[str, Any]]:
    """Every register the guest touched, including ones that are not inputs."""
    if model is None:
        return []
    rows: list[dict[str, Any]] = []
    for address, stats in sorted(model.stats.items()):
        if stats.total <= 0:
            continue
        rows.append(
            {
                "address": _hex(address),
                "class": model.class_of(address),
                "reads": stats.reads,
                "writes": stats.writes,
                "pcs": [_hex(pc) for pc in sorted(stats.read_pcs | stats.write_pcs)],
            }
        )
    return rows


def _row(
    *,
    kind: str,
    address: int | None,
    klass: str,
    confidence: float,
    irq: int | None,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    if kind == "irq":
        ident = f"irq:{irq}"
        address_text = None
    else:
        ident = f"{kind}:{_hex(address or 0)}"
        address_text = _hex(address or 0)
    return {
        "id": ident,
        "rank": 0,
        "kind": kind,
        "address": address_text,
        "class": klass,
        "confidence": confidence,
        "irq": irq,
        "evidence": evidence,
    }


def _mmio_confidence(stats, layout: str) -> float:
    """Hundredths, so the printed value does not depend on binary fractions.

    A buffer consumer is the strongest data signal. Repeated reads, a
    FIFO, and more than one PC each add a step. The cap is 0.95.
    """
    score = 50
    if stats.buffer_sites:
        score += 20
    if stats.reads >= 2:
        score += 10
    if layout == "fifo":
        score += 10
    if len(stats.read_pcs) >= 2:
        score += 5
    return min(score, 95) / 100


def _irq_confidence(irq: int, policy) -> float:
    edges = int(policy.handler_edges.get(irq, 0))
    if irq in policy.kept or edges > 0:
        return 0.9
    fired = any(int(event["irq"]) == irq for event in policy.events)
    if fired and irq in policy.rejected:
        return 0.35
    if fired:
        return 0.7
    return 0.4


def _hex(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:x}"
