# SPDX-License-Identifier: MIT
"""Compact peripheral-MMIO access log.

The on-disk layout matches ``crates/jig-core`` and is described in
``docs/mmio-trace.md``. Tracing is off unless a run is given a path.
The hot path writes fixed 24-byte records; this module is the reader
and the writer used when the Rust core is not the one holding the file.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"JIGMMIO1"
VERSION = 1
HEADER_LEN = 32
RECORD_LEN = 24
OP_READ = 0
OP_WRITE = 1
OP_MARK = 2

_HEADER = struct.Struct("<8sHHHH")
_RECORD = struct.Struct("<QIIIBBH")


class MmioTraceError(ValueError):
    """The log is truncated or is not a Jig MMIO trace."""


@dataclass(frozen=True)
class MmioAccess:
    """One record. ``op`` is read (0), write (1), or an execution mark (2)."""

    insn: int
    pc: int
    address: int
    value: int
    width: int
    op: int

    @property
    def is_access(self) -> bool:
        return self.op in (OP_READ, OP_WRITE) and self.width in (1, 2, 4)

    @property
    def is_write(self) -> bool:
        return self.op == OP_WRITE

    def as_dict(self) -> dict[str, int | str]:
        if self.op == OP_MARK:
            return {"kind": "mark", "seq": self.value}
        kind = "write" if self.op == OP_WRITE else "read"
        return {
            "kind": kind,
            "insn": self.insn,
            "pc": self.pc,
            "addr": self.address,
            "value": self.value,
            "width": self.width,
        }


def encode_header() -> bytes:
    # flags and the 16 reserved bytes stay zero.
    return _HEADER.pack(MAGIC, VERSION, HEADER_LEN, RECORD_LEN, 0) + bytes(16)


def encode_record(insn: int, pc: int, address: int, value: int, width: int, op: int) -> bytes:
    return _RECORD.pack(
        insn & 0xFFFFFFFFFFFFFFFF,
        pc & 0xFFFFFFFF,
        address & 0xFFFFFFFF,
        value & 0xFFFFFFFF,
        width & 0xFF,
        op & 0xFF,
        0,
    )


def parse_trace(data: bytes) -> list[MmioAccess]:
    """Decode a whole log. A short header or a partial record is an error."""
    if len(data) < HEADER_LEN:
        raise MmioTraceError(f"MMIO trace is {len(data)} bytes, shorter than the {HEADER_LEN}-byte header")
    magic, version, header_len, record_len, _flags = _HEADER.unpack_from(data)
    if magic != MAGIC:
        raise MmioTraceError("MMIO trace magic is not JIGMMIO1")
    if version != VERSION or header_len != HEADER_LEN or record_len != RECORD_LEN:
        raise MmioTraceError(
            f"unsupported MMIO trace version {version} header {header_len} record {record_len}"
        )
    body = data[HEADER_LEN:]
    if len(body) % RECORD_LEN != 0:
        raise MmioTraceError(f"MMIO trace body is {len(body)} bytes, not a multiple of {RECORD_LEN}")
    records: list[MmioAccess] = []
    for insn, pc, address, value, width, op, _pad in _RECORD.iter_unpack(body):
        records.append(MmioAccess(insn=insn, pc=pc, address=address, value=value, width=width, op=op))
    return records


def read_trace(path: str | Path) -> list[MmioAccess]:
    return parse_trace(Path(path).read_bytes())


def access_records(records: list[MmioAccess]) -> list[MmioAccess]:
    """Drop execution-boundary marks. The remaining records are guest accesses."""
    return [record for record in records if record.is_access]


def split_executions(records: list[MmioAccess]) -> list[list[MmioAccess]]:
    """Group access records by the mark that precedes them."""
    groups: list[list[MmioAccess]] = []
    current: list[MmioAccess] = []
    saw_mark = False
    for record in records:
        if record.op == OP_MARK:
            if saw_mark or current:
                groups.append(current)
            current = []
            saw_mark = True
            continue
        if record.is_access:
            current.append(record)
    if saw_mark or current:
        groups.append(current)
    return groups


class MmioTraceWriter:
    """Append-only writer for one machine. The header is written on create."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fh = self.path.open("wb", buffering=8192)
        self._fh.write(encode_header())
        self._fh.flush()
        self.accesses = 0

    def write_access(self, insn: int, pc: int, address: int, value: int, width: int, op: int) -> None:
        self._fh.write(encode_record(insn, pc, address, value, width, op))
        if op <= OP_WRITE and width:
            self.accesses += 1

    def mark(self, seq: int) -> None:
        self.write_access(0, 0, 0, seq, 0, OP_MARK)

    def flush(self) -> None:
        self._fh.flush()

    def close(self) -> None:
        self._fh.flush()
        self._fh.close()
