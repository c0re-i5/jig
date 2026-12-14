# SPDX-License-Identifier: MIT
"""Recover a byte grammar from data-register reads and compare operands.

The guest already pulls fuzz bytes through the register model's data
stream. This pass watches those reads and the compares CmpLog already
decodes, then rewrites the bytes a failing compare was looking at. A
rewrite is kept only when the new input halts, covers more edges, or
consumes more of the stream. Nothing here knows a frame layout, a
checksum polynomial, or a board.

A length field is a consumed integer that matches how many bytes the
next same-PC run reads. A checksum or other validation field is a
consumed span whose other compare operand changes when a payload byte
changes. A constant is a span whose expected operand does not. Two data
addresses are two streams: a patch applies to the address that was read,
so the streams can disagree. The on-disk form is ``jig.grammar.v1``.
``FuzzHarness`` replays the ``JIGMSTR1`` encoding.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from rehost.baseline import count_edges
from rehost.cmplog import CmpLog, Comparison
from rehost.coverage import CoverageMap
from rehost.errors import ConfigError
from rehost.fuzz import PersistentHarness, encode_stream_seed
from rehost.result import STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT, STATUS_TIMEOUT

SCHEMA = "jig.grammar.v1"
_PROBE_LEN = 24
# Distinct high bytes. Small immediates the guest compares against are
# not already sitting in the probe, so a hit is the field that was read.
DEFAULT_PROBE = bytes(0x81 + index for index in range(_PROBE_LEN))
_MAX_ROUNDS = 8
_MAX_CANDIDATES = 16
_MAX_EXECS = 96
_MAX_HITS = 4

_ASSUMPTIONS = (
    "Data-register reads are the bytes the guest consumed. Each address is its own stream.",
    "CMP and CMN operands are validation compares. A flag-setting SUB of 0 or 1 is a counter, not a gate.",
    "When both operands fit in a byte, only that byte is rewritten. Wider compares use the narrowest fit.",
    "A rewrite is kept only when it halts, or else covers more edges, or else consumes more bytes.",
    "A length field is one consumed integer equal to a later run of reads at a single PC. "
    "A one-byte field may sit between them. It is kept when decrementing it shrinks that run by the same amount.",
    "A checksum or other validation field is a consumed span whose other compare operand "
    "changes across two payload edits. A constant field's expected operand does not.",
    "The inferencer does not model a CRC polynomial. It writes the operand the guest compared.",
    "The shared testcase is still the fallback. A per-address buffer overrides it. "
    "JIGMSTR1 is that map, and a buffer or UART sink still receives the raw envelope.",
)


@dataclass(frozen=True)
class _Read:
    stream: int
    offset: int
    size: int
    pc: int
    value: int


@dataclass(frozen=True)
class _Patch:
    stream: int
    offset: int
    size: int
    value: int
    cmp_pc: int
    source_stream: int | None
    source_offset: int | None
    streams: dict[int, bytes]


def infer_grammar(machine, *, probe: bytes | None = None) -> dict[str, Any]:
    """Run ``machine`` until a rewritten seed stops improving, and describe it.

    ``machine`` needs an ``inferred`` window. The register model, the
    comparison log, and the coverage map are host state. A snapshot
    restore does not roll them back. The previous log and coverage map
    are put back when this returns.
    """
    model = getattr(machine, "_regmodel", None)
    if model is None:
        raise ConfigError("grammar inference needs a peripheral: inferred region")
    seed = DEFAULT_PROBE if probe is None else bytes(probe)
    if not seed:
        raise ConfigError("grammar probe must not be empty")
    previous_log = machine._cmplog
    previous_map = machine._coverage_map
    log = CmpLog()
    events: list[_Read] = []

    def _on_consume(pc: int, address: int, size: int, offset: int, value: int) -> None:
        events.append(_Read(address, offset, size, pc, value))

    machine.attach_coverage(CoverageMap())
    machine.attach_cmplog(log)
    model.data.on_consume = _on_consume
    harness = PersistentHarness(machine)
    harness.checkpoint()
    execs = 0

    def _execute(
        shared: bytes | None, streams: dict[int, bytes] | None
    ) -> tuple[Any, list[_Read], list[Comparison], int]:
        nonlocal execs
        if execs >= _MAX_EXECS:
            raise ConfigError("grammar inference stopped: execution budget spent")
        execs += 1
        events.clear()
        harness.reset_to_checkpoint()
        model.set_stream_inputs(shared, streams)
        log.active = True
        try:
            result = machine.run()
        finally:
            log.active = False
        edges = count_edges(bytes(machine._coverage_map.snapshot_bytes()))
        return result, list(events), list(log.pairs), edges

    try:
        blank = _execute(bytes(len(seed)), None)
        unstructured_bytes = unstructured_probe(len(seed))
        unstructured = _execute(unstructured_bytes, None)
        current = _execute(seed, None)
        streams = _absorb({}, current[1], seed)
        accepted: list[_Patch] = []
        for _round in range(_MAX_ROUNDS):
            if current[0].status == STATUS_HALTED:
                break
            parent = _score(current[0], current[3], current[1])
            winner: _Patch | None = None
            winner_run: tuple[Any, list[_Read], list[Comparison], int] | None = None
            winner_score = parent
            for patch in _candidates(streams, current[1], current[2]):
                if execs >= _MAX_EXECS:
                    break
                trial = _execute(seed, patch.streams)
                score = _score(trial[0], trial[3], trial[1])
                if score > winner_score:
                    winner = patch
                    winner_run = trial
                    winner_score = score
            if winner is None or winner_run is None:
                break
            streams = _absorb(winner.streams, winner_run[1], seed)
            accepted.append(winner)
            current = (winner_run[0], winner_run[1], winner_run[2], winner_run[3])
        trimmed = _trim(streams, current[1])
        solved = _execute(None, trimmed)
        if solved[0].status != STATUS_HALTED and current[0].status == STATUS_HALTED:
            trimmed = streams
            solved = _execute(None, trimmed)
        replay = _execute(None, trimmed)
        fields, links, checksum = _label(trimmed, solved[1], accepted, _execute)
        # Labeling runs leave a mutated stream installed. Put the seed back.
        model.set_stream_inputs(None, trimmed)
    finally:
        log.active = False
        model.data.on_consume = None
        machine.attach_cmplog(previous_log)
        machine.attach_coverage(previous_map)

    solved_row = _row(solved[0], solved[3], solved[1])
    replay_row = _row(replay[0], replay[3], replay[1])
    blank_row = _row(blank[0], blank[3], blank[1])
    unstructured_row = _row(unstructured[0], unstructured[3], unstructured[1])
    replay_row["match"] = (
        replay_row["status"] == solved_row["status"]
        and replay_row["edges"] == solved_row["edges"]
        and replay_row["consumed"] == solved_row["consumed"]
    )
    deeper = (
        solved_row["status"] == STATUS_HALTED
        and blank_row["status"] != STATUS_HALTED
        and unstructured_row["status"] != STATUS_HALTED
        and solved_row["edges"] > blank_row["edges"]
        and solved_row["edges"] > unstructured_row["edges"]
    )
    return {
        "schema": SCHEMA,
        "arch": machine.config.arch,
        "probe_hex": seed.hex(),
        "unstructured_hex": unstructured_bytes.hex(),
        "blank": blank_row,
        "unstructured": unstructured_row,
        "solved": solved_row,
        "replay": replay_row,
        "deeper": deeper,
        "checksum_tracks_payload": checksum,
        "rounds": len(accepted),
        "execs": execs,
        "streams": [
            {"address": _hex(addr), "hex": data.hex()}
            for addr, data in sorted(trimmed.items())
        ],
        "seed_hex": encode_stream_seed(trimmed).hex(),
        "fields": fields,
        "links": links,
        "dictionary_hex": _dictionary(fields),
        "accepted": [
            {
                "stream": _hex(patch.stream),
                "offset": patch.offset,
                "size": patch.size,
                "hex": (patch.value & ((1 << (8 * patch.size)) - 1)).to_bytes(patch.size, "little").hex(),
                "pc": _hex(patch.cmp_pc),
            }
            for patch in accepted
        ],
        "assumptions": list(_ASSUMPTIONS),
    }


def write_grammar(path: str | Path, report: dict[str, Any]) -> None:
    """Write ``jig.grammar.v1`` as JSON or YAML, from the file suffix."""
    dest = Path(path)
    if dest.suffix.lower() == ".json":
        text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    else:
        text = yaml.safe_dump(report, sort_keys=False)
    dest.write_text(text, encoding="utf-8")


def unstructured_probe(length: int) -> bytes:
    """A fixed unstructured byte string. The same length always matches."""
    state = 0xC0FFEE
    out = bytearray()
    for _ in range(length):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def _row(result, edges: int, reads: list[_Read]) -> dict[str, Any]:
    return {
        "status": result.status,
        "edges": edges,
        "instructions": result.instructions,
        "consumed": sum(item.size for item in reads),
    }


def _score(result, edges: int, reads: list[_Read]) -> tuple[int, int, int]:
    return (_status_rank(result.status), edges, sum(item.size for item in reads))


def _status_rank(status: str) -> int:
    if status == STATUS_HALTED:
        return 3
    if status == STATUS_LIMIT:
        return 2
    if status == STATUS_TIMEOUT:
        return 1
    if status == STATUS_FAULT:
        return 0
    return 0


def _absorb(streams: dict[int, bytes], reads: list[_Read], probe: bytes) -> dict[int, bytes]:
    out = {addr: bytes(data) for addr, data in streams.items()}
    for item in reads:
        out.setdefault(item.stream, bytes(probe))
    return out


def _trim(streams: dict[int, bytes], reads: list[_Read]) -> dict[int, bytes]:
    ends: dict[int, int] = {}
    for item in reads:
        end = item.offset + item.size
        if end > ends.get(item.stream, 0):
            ends[item.stream] = end
    trimmed: dict[int, bytes] = {}
    for addr, end in ends.items():
        data = streams.get(addr)
        if data is None or end <= 0:
            continue
        trimmed[addr] = bytes(data[:end])
    return trimmed or {addr: bytes(data) for addr, data in streams.items()}


def _candidates(
    streams: dict[int, bytes], reads: list[_Read], compares: list[Comparison]
) -> list[_Patch]:
    found: list[_Patch] = []
    seen: set[tuple[tuple[int, bytes], ...]] = set()
    for comp in compares:
        if not _usable(comp):
            continue
        widths = _patch_widths(comp)
        if not widths:
            continue
        width = widths[0]
        left = _locate(reads, comp.left, width)
        right = _locate(reads, comp.right, width)
        proposals: list[tuple[tuple[int, int], int, tuple[int, int] | None]] = []
        if left and not right:
            for hit in left:
                proposals.append((hit, comp.right, None))
        elif right and not left:
            for hit in right:
                proposals.append((hit, comp.left, None))
        elif left and right:
            for hit in left:
                proposals.append((hit, comp.right, right[0]))
            for hit in right:
                proposals.append((hit, comp.left, left[0]))
        for (stream, offset), value, source in proposals:
            patched = _write(streams, stream, offset, value, width)
            if patched is None:
                continue
            key = tuple(sorted(patched.items()))
            if key in seen:
                continue
            seen.add(key)
            src_stream = None if source is None else source[0]
            src_offset = None if source is None else source[1]
            if source is not None and source == (stream, offset):
                src_stream = None
                src_offset = None
            found.append(
                _Patch(
                    stream=stream,
                    offset=offset,
                    size=width,
                    value=value,
                    cmp_pc=comp.address,
                    source_stream=src_stream,
                    source_offset=src_offset,
                    streams=patched,
                )
            )
    found.sort(key=lambda patch: (patch.size, -patch.offset))
    return found[:_MAX_CANDIDATES]


def _usable(comp: Comparison) -> bool:
    if comp.kind not in ("cmp", "cmn", "subs"):
        return False
    # A countdown ``subs rd, #1`` shows up on every loop pass. It is not
    # the gate that accepts or rejects the bytes that were just read.
    if comp.kind == "subs" and min(comp.left, comp.right) <= 1:
        return False
    return True


def _patch_widths(comp: Comparison) -> tuple[int, ...]:
    fitting = [
        width
        for width in (1, 2, 4)
        if width in comp.widths and max(comp.left, comp.right) < (1 << (8 * width))
    ]
    if not fitting:
        return ()
    return (min(fitting),)


def _locate(reads: list[_Read], value: int, width: int) -> list[tuple[int, int]]:
    if width not in (1, 2, 4):
        return []
    pattern = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    order: list[int] = []
    seen: set[int] = set()
    for item in reads:
        if item.stream not in seen:
            seen.add(item.stream)
            order.append(item.stream)
    hits: list[tuple[int, int]] = []
    for stream in order:
        blob = _consumed(reads, stream)
        start = 0
        while len(hits) < _MAX_HITS:
            index = blob.find(pattern, start)
            if index < 0:
                break
            if _aligned(reads, stream, index, width):
                hits.append((stream, index))
            start = index + 1
    return hits


def _consumed(reads: list[_Read], stream: int) -> bytes:
    buf = bytearray()
    for item in reads:
        if item.stream != stream:
            continue
        if item.offset > len(buf):
            break
        if item.offset < len(buf):
            continue
        mask = (1 << (8 * item.size)) - 1
        buf += (item.value & mask).to_bytes(item.size, "little")
    return bytes(buf)


def _aligned(reads: list[_Read], stream: int, offset: int, width: int) -> bool:
    cursor = offset
    end = offset + width
    while cursor < end:
        match = None
        for item in reads:
            if item.stream == stream and item.offset == cursor:
                match = item
                break
        if match is None or cursor + match.size > end:
            return False
        cursor += match.size
    return True


def _write(
    streams: dict[int, bytes], stream: int, offset: int, value: int, width: int
) -> dict[int, bytes] | None:
    data = streams.get(stream)
    if data is None:
        return None
    raw = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    buf = bytearray(data)
    end = offset + width
    if end > len(buf):
        buf.extend(b"\x00" * (end - len(buf)))
    if bytes(buf[offset:end]) == raw:
        return None
    buf[offset:end] = raw
    out = dict(streams)
    out[stream] = bytes(buf)
    return out


def _label(streams, reads, accepted: list[_Patch], execute) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    fields = _segment(reads)
    for index, field in enumerate(fields):
        if field["reads"] != 1 or len(field["data"]) not in (1, 2):
            continue
        if field["role"] != "unknown":
            continue
        value = int.from_bytes(field["data"], "little")
        nxt = _counted_run(fields, index, value)
        if nxt is None or nxt["role"] != "unknown":
            continue
        if not _confirm_length(streams, field, nxt, value, execute):
            continue
        field["role"] = "length"
        nxt["role"] = "payload"
    checksum = _mark_checksum(streams, fields, execute)
    for patch in accepted:
        for field in fields:
            if field["role"] != "unknown":
                continue
            if field["stream"] != patch.stream:
                continue
            if field["offset"] <= patch.offset < field["offset"] + len(field["data"]):
                field["role"] = "constant"
                break
    links = []
    for patch in accepted:
        if patch.source_stream is None or patch.source_offset is None:
            continue
        links.append(
            {
                "from_stream": _hex(patch.stream),
                "from_offset": patch.offset,
                "to_stream": _hex(patch.source_stream),
                "to_offset": patch.source_offset,
                "size": patch.size,
            }
        )
    rendered = [_field_dict(field) for field in fields]
    return rendered, links, checksum


def _counted_run(fields: list[dict[str, Any]], index: int, value: int) -> dict[str, Any] | None:
    """The later same-stream field whose byte count equals ``value``.

    A one-byte field between the length and that run is left alone. A
    length of 1 is not guessed this way: every following byte would match.
    """
    if value < 2:
        return None
    field = fields[index]
    for nxt in fields[index + 1 :]:
        if nxt["stream"] != field["stream"]:
            break
        if nxt["pc"] == field["pc"]:
            continue
        if nxt["reads"] == value and len(nxt["data"]) == value and nxt["size"] == len(field["data"]):
            return nxt
    return None


def _confirm_length(streams, field, nxt, value: int, execute) -> bool:
    if value < 2:
        return True
    patched = _write(streams, field["stream"], field["offset"], value - 1, len(field["data"]))
    if patched is None:
        return False
    _result, reads, _comps, _edges = execute(None, patched)
    got = sum(item.size for item in reads if item.stream == nxt["stream"] and item.pc == nxt["pc"])
    return got == value - 1


def _mark_checksum(streams, fields, execute) -> bool:
    payload = next((field for field in fields if field["role"] == "payload" and field["data"]), None)
    if payload is None:
        return False
    observed: dict[tuple[int, int, int], set[int]] = {}
    for delta in (1, 2):
        patched = _flip(streams, payload["stream"], payload["offset"], delta)
        _result, reads, comps, _edges = execute(None, patched)
        for comp in comps:
            if not _usable(comp):
                continue
            widths = _patch_widths(comp)
            if not widths:
                continue
            width = widths[0]
            left = _locate(reads, comp.left, width)
            right = _locate(reads, comp.right, width)
            if left and not right:
                key = (comp.address, left[0][0], left[0][1])
                observed.setdefault(key, set()).add(comp.right & ((1 << (8 * width)) - 1))
            elif right and not left:
                key = (comp.address, right[0][0], right[0][1])
                observed.setdefault(key, set()).add(comp.left & ((1 << (8 * width)) - 1))
    found = False
    for (_pc, stream, offset), values in observed.items():
        if len(values) < 2:
            continue
        for field in fields:
            if field["stream"] != stream:
                continue
            if field["offset"] <= offset < field["offset"] + len(field["data"]):
                field["role"] = "checksum"
                found = True
                break
    return found


def _flip(streams: dict[int, bytes], stream: int, offset: int, delta: int) -> dict[int, bytes]:
    buf = bytearray(streams[stream])
    buf[offset] = (buf[offset] + delta) & 0xFF
    out = dict(streams)
    out[stream] = bytes(buf)
    return out


def _segment(reads: list[_Read]) -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    for item in reads:
        raw = (item.value & ((1 << (8 * item.size)) - 1)).to_bytes(item.size, "little")
        if (
            fields
            and fields[-1]["stream"] == item.stream
            and fields[-1]["pc"] == item.pc
            and fields[-1]["size"] == item.size
            and fields[-1]["offset"] + len(fields[-1]["data"]) == item.offset
        ):
            fields[-1]["data"] += raw
            fields[-1]["reads"] += 1
            continue
        fields.append(
            {
                "stream": item.stream,
                "offset": item.offset,
                "size": item.size,
                "pc": item.pc,
                "reads": 1,
                "data": raw,
                "role": "unknown",
            }
        )
    return fields


def _field_dict(field: dict[str, Any]) -> dict[str, Any]:
    return {
        "stream": _hex(field["stream"]),
        "offset": field["offset"],
        "size": len(field["data"]),
        "reads": field["reads"],
        "width": field["size"],
        "pc": _hex(field["pc"]),
        "role": field["role"],
        "hex": field["data"].hex(),
    }


def _dictionary(fields: list[dict[str, Any]]) -> list[str]:
    tokens: list[str] = []
    for field in fields:
        if field["role"] != "constant":
            continue
        token = field["hex"]
        if token and token not in tokens:
            tokens.append(token)
    return tokens


def _hex(value: int) -> str:
    return f"0x{value:x}"
