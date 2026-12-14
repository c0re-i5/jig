# SPDX-License-Identifier: MIT
"""Access-pattern register model for generic Cortex-M MMIO.

The classes follow the split used by P2IM (Feng, Mera, Lu, USENIX Security
2020): a control register is configured by writes, a status register is read
and the value feeds a compare or a conditional branch, and a data register's
value is stored into a buffer. A register that is both written and branched
on is hybrid. Too little evidence stays unknown.

Consumer hints are a short Thumb walk from the load, not a taint engine.
The walk follows the loaded value through one register-to-register move.
Array and FIFO tags come from stride and from read/write order. Response
policy is separate from the label: control absorbs writes, data reads
consume the current fuzz testcase (one little-endian cursor per register
address; a per-address override replaces that buffer for one register; a
custom hook replaces the stream; no testcase returns 0), and
status, hybrid, and unknown reads are filled by ``search_responses`` using
``Machine.snapshot`` and ``Machine.restore``.

The on-disk form is ``jig.regmodel.v1`` (YAML or JSON). See
``docs/regmodel.md``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from rehost.baseline import count_edges
from rehost.coverage import CoverageMap
from rehost.errors import ConfigError
from rehost.fuzz import PersistentHarness
from rehost.image import LoadSegment, parse_firmware
from rehost.mmio_trace import MmioAccess, access_records
from rehost.poll import _load_destination, apply_condition, decode_poll
from rehost.result import STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT, STATUS_TIMEOUT
from rehost.thumb import thumb_length

SCHEMA = "jig.regmodel.v1"
CLASSES = ("control", "status", "data", "hybrid", "unknown")
# One (address, pc, op) contributes at most this many times, so a poll
# loop cannot drown a later write in the ratio.
_COUNT_CAP = 32
# Fixed candidates tried for a status-like read, before the decoded
# satisfying value is prepended. Width masking happens at the call.
_CANDIDATES = (0x0, 0x1, 0x2, 0x80, 0xFF, 0xFFFFFFFF)

CodeReader = Callable[[int], int]
RegReader = Callable[[int], int]
DataHook = Callable[[int, int, int], int]

# Measurement program used by ``jig-emu model eval`` and the unit tests.
# Generic Thumb. Not a board and not a third-party image.
LABELED_SOURCE = """
        .thumb
        .syntax unified
        movw r4, #0
        movt r4, #0x2000
        movw r0, #0
        movt r0, #0x4000
        movs r1, #1
        str  r1, [r0, #0]
        str  r1, [r0, #0]
status:
        ldr  r1, [r0, #4]
        movs r2, #2
        ands r1, r2
        beq  status
        ldr  r1, [r0, #8]
        str  r1, [r4, #4]
        ldr  r1, [r0, #8]
        str  r1, [r4, #8]
        ldr  r1, [r0, #8]
        str  r1, [r4, #12]
        ldr  r1, [r0, #8]
        str  r1, [r4, #16]
        ldr  r3, [r4, #4]
        cmp  r3, #0x41
        bne  plain
        ldr  r3, [r4, #8]
        cmp  r3, #0x42
        bne  plain
        movs r5, #1
        str  r5, [r4, #0x20]
        movs r5, #2
        str  r5, [r4, #0x28]
        movs r5, #3
        str  r5, [r4, #0x2c]
        b    armed
plain:
        movs r5, #0
        str  r5, [r4, #0x24]
armed:
        movs r1, #1
        str  r1, [r0, #12]
hybrid:
        ldr  r1, [r0, #12]
        movs r2, #1
        ands r1, r2
        beq  hybrid
        str  r1, [r0, #0x30]
        str  r1, [r0, #0x34]
        str  r1, [r0, #0x38]
        ldr  r1, [r0, #0x40]
        movs r1, #0
        bkpt #0
"""

# Class oracle for LABELED_SOURCE. Layout is checked separately.
# The two compares after the drains look at SRAM, not at the load, so the
# data register stays ``data``. The bytes below are what the per-register
# stream returns for the first two word reads of that register.
LABELED_DATA_INPUT = bytes.fromhex("4100000042000000")
DATA_STREAM = "per-register"
LABELED_CLASSES = {
    0x40000000: "control",
    0x40000004: "status",
    0x40000008: "data",
    0x4000000C: "hybrid",
    0x40000030: "control",
    0x40000034: "control",
    0x40000038: "control",
    0x40000040: "unknown",
}


def _hex(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:x}"


def _u32(value: Any, *, what: str) -> int:
    if isinstance(value, bool) or value is None:
        raise ConfigError(f"{what} must be an integer")
    if isinstance(value, int):
        return value & 0xFFFFFFFF
    if isinstance(value, str):
        try:
            return int(value, 0) & 0xFFFFFFFF
        except ValueError as exc:
            raise ConfigError(f"{what} is not an integer: {value!r}") from exc
    raise ConfigError(f"{what} must be an integer")


def _lane(size: int) -> int:
    if size not in (1, 2, 4):
        return 0xFFFFFFFF
    return (1 << (8 * size)) - 1


@dataclass
class RegStats:
    """Access counts for one register address."""

    reads: int = 0
    writes: int = 0
    readbacks: int = 0
    alternations: int = 0
    first: str = ""
    last_op: str = ""
    last_write: int | None = None
    width: int = 0
    branch_sites: int = 0
    buffer_sites: int = 0
    read_pcs: set[int] = field(default_factory=set)
    write_pcs: set[int] = field(default_factory=set)
    branch_pcs: list[int] = field(default_factory=list)
    buffer_pcs: list[int] = field(default_factory=list)
    _capped: dict[tuple[int, str], int] = field(default_factory=dict)
    _hinted: set[int] = field(default_factory=set)

    @property
    def total(self) -> int:
        return self.reads + self.writes

    @property
    def poll_like(self) -> bool:
        """Repeated reads of one instruction and no write: a poll shape."""
        return self.writes == 0 and self.reads >= 4 and len(self.read_pcs) == 1

    def capped(self, pc: int, op: str) -> bool:
        key = (pc, op)
        count = self._capped.get(key, 0)
        if count >= _COUNT_CAP:
            return True
        self._capped[key] = count + 1
        return False


@dataclass
class CacheEntry:
    pc: int
    context: int
    value: int
    edges: int
    valid: bool
    reasons: tuple[str, ...] = ()
    status: str = ""


@dataclass
class Verdict:
    """One candidate's invalidity and coverage, higher ``rank`` is better."""

    valid: bool
    edges: int
    status: str
    reasons: tuple[str, ...]
    instructions: int
    value: int

    def rank(self) -> tuple[int, int, int, int]:
        # Valid beats invalid. Coverage is the next key. A clean halt beats
        # a run that merely stayed valid. A tie keeps the smaller value so
        # the result does not depend on candidate order.
        penalty = 0
        if not self.valid:
            penalty = 2 if "unmapped" in self.reasons else 1
        halted = 1 if self.status == STATUS_HALTED else 0
        return (-penalty, self.edges, halted, -self.value)


@dataclass
class _Site:
    pc: int
    address: int
    size: int
    context: int


@dataclass
class _Trial:
    address: int
    pc: int
    value: int


def _is_fifo(stats: RegStats) -> bool:
    """Same-address FIFO: a drained buffer, or writes and reads that alternate."""
    if (
        stats.reads >= 4
        and stats.writes == 0
        and stats.buffer_sites > 0
        and stats.branch_sites == 0
    ):
        return True
    total = stats.total
    if stats.reads >= 2 and stats.writes >= 2 and total > 1:
        return stats.alternations >= (total - 1) * 0.6
    return False


def classify_one(stats: RegStats) -> str:
    """Label one register from the counts and consumer hints it already has."""
    reads = stats.reads
    writes = stats.writes
    total = reads + writes
    if total == 0:
        return "unknown"
    # Write-only is the P2IM control pattern, including a single store.
    if writes > 0 and reads == 0:
        return "control"
    if reads > 0 and writes == 0:
        if stats.buffer_sites > stats.branch_sites and stats.buffer_sites > 0:
            return "data"
        if stats.branch_sites > 0 or stats.poll_like:
            return "status"
        if reads >= 3 and len(stats.read_pcs) == 1:
            return "status"
        return "unknown"
    if stats.buffer_sites > stats.branch_sites and stats.buffer_sites > 0:
        return "data"
    # Written, and at least one read feeds a branch: control-status.
    if stats.branch_sites > 0:
        return "hybrid"
    if _is_fifo(stats) and stats.branch_sites == 0:
        return "data"
    if stats.readbacks > 0 and stats.branch_sites == 0 and stats.readbacks * 2 >= reads:
        return "control"
    write_ratio = writes / total
    read_ratio = reads / total
    if write_ratio >= 0.75 and stats.branch_sites == 0:
        return "control"
    if read_ratio >= 0.75 and (stats.branch_sites > 0 or stats.poll_like):
        return "status"
    if write_ratio >= 0.25 and read_ratio >= 0.25:
        return "hybrid"
    return "unknown"


def _evidence(stats: RegStats, klass: str, layout: str) -> str:
    bits = [
        f"reads={stats.reads}",
        f"writes={stats.writes}",
        f"first={stats.first or '-'}",
    ]
    if stats.branch_sites:
        bits.append(f"branch_sites={stats.branch_sites}")
    if stats.buffer_sites:
        bits.append(f"buffer_sites={stats.buffer_sites}")
    if stats.readbacks:
        bits.append(f"readbacks={stats.readbacks}")
    if stats.poll_like:
        bits.append("poll")
    if layout != "scalar":
        bits.append(layout)
    return klass + " (" + ", ".join(bits) + ")"


def _order_name(stats: RegStats) -> str:
    if stats.writes and not stats.reads:
        return "write-only"
    if stats.reads and not stats.writes:
        return "read-only"
    if stats.alternations >= 2:
        return "interleaved"
    if stats.first == "write":
        return "write-then-read"
    return "read-then-write"


def assign_layouts(
    stats_map: dict[int, RegStats], classes: dict[int, str]
) -> dict[int, tuple[str, int, int | None]]:
    """Tag scalar, fifo, or a stride-1/2/4 array of the same class.

    An array is three or more registers at a constant stride whose class
    matches. FIFO wins over array for that address.
    """
    layout: dict[int, tuple[str, int, int | None]] = {}
    for addr, stats in stats_map.items():
        if _is_fifo(stats):
            layout[addr] = ("fifo", 0, None)
        else:
            layout[addr] = ("scalar", 0, None)
    addresses = sorted(stats_map)
    claimed: set[int] = set()
    for stride in (4, 2, 1):
        for start in addresses:
            if start in claimed or layout.get(start, ("scalar", 0, None))[0] == "fifo":
                continue
            run = [start]
            nxt = start + stride
            while (
                nxt in stats_map
                and nxt not in claimed
                and layout.get(nxt, ("scalar", 0, None))[0] != "fifo"
                and classes.get(nxt) == classes.get(start)
            ):
                run.append(nxt)
                nxt += stride
            if len(run) >= 3:
                for addr in run:
                    layout[addr] = ("array", stride, run[0])
                    claimed.add(addr)
    return layout


def consumer_kind(pc: int, read_half: CodeReader) -> str | None:
    """How the load at ``pc`` consumes its destination, if a short walk can see it.

    ``branch`` means the destination reaches a flag-setting use and then a
    conditional branch, or a CBZ/CBNZ on that register. ``buffer`` means the
    destination is stored before it is tested. Anything else is None. The
    walk is at most eight instructions and follows the value through one
    register-to-register move (``mov`` or ``movs Rd, Rm``). A second move
    is not followed. A read that faults returns None.
    """
    try:
        first = read_half(pc) & 0xFFFF
    except Exception:  # noqa: BLE001  (a missing halfword is "no hint", same as poll.decode_poll)
        return None
    length = thumb_length(first)
    second: int | None = None
    if length == 4:
        try:
            second = read_half(pc + 2) & 0xFFFF
        except Exception:  # noqa: BLE001
            return None
    dest = _load_destination(first, second)
    if dest is None:
        return None
    cursor = pc + length
    tested = False
    tracked = {dest}
    hopped = False
    for _ in range(8):
        try:
            half = read_half(cursor) & 0xFFFF
        except Exception:  # noqa: BLE001
            return "buffer" if tested else None
        step = thumb_length(half)
        other: int | None = None
        if step == 4:
            try:
                other = read_half(cursor + 2) & 0xFFFF
            except Exception:  # noqa: BLE001
                return "buffer" if tested else None
        stored = _store_regs(half, other)
        if stored is not None and any(reg <= 7 and reg in stored for reg in tracked):
            return "buffer"
        if any(_cbz_on(half, reg) for reg in tracked):
            return "branch"
        if any(_tests(half, reg) for reg in tracked):
            tested = True
        if _is_cond_branch(half):
            return "branch" if tested else None
        moved = _move_pair(half)
        if moved is not None:
            src, dst, sets_flags = moved
            if src in tracked and dst not in tracked and not hopped:
                tracked.add(dst)
                hopped = True
                if sets_flags and src <= 7:
                    tested = True
            elif dst in tracked and src not in tracked:
                tracked.discard(dst)
        else:
            for reg in list(tracked):
                if _kills(half, reg):
                    tracked.discard(reg)
        if not tracked and not tested:
            return None
        cursor += step
    return None


def _store_regs(half: int, second: int | None) -> tuple[int, int] | None:
    """``(base, data)`` of a store, or None when ``half`` is not one we know."""
    if second is None:
        if (half & 0xF800) in (0x6000, 0x7000, 0x8000):
            return (half >> 3) & 7, half & 7
        if (half & 0xFE00) in (0x5000, 0x5200, 0x5400):
            return (half >> 3) & 7, half & 7
        return None
    # STR.W / STRB.W / STRH.W Rt, [Rn, #imm12]
    if (half & 0xFFF0) in (0xF8C0, 0xF880, 0xF8A0):
        return half & 0xF, (second >> 12) & 0xF
    return None


def _tests(half: int, dest: int) -> bool:
    """True when this 16-bit instruction sets flags from ``dest``."""
    if dest > 7:
        return False
    # cmp Rd, #imm8
    if (half & 0xF800) == 0x2800 and ((half >> 8) & 7) == dest:
        return True
    # ands Rd, Rm  — Rd is a source, and the flags come from the result.
    if (half & 0xFFC0) == 0x4000 and (half & 7) == dest:
        return True
    # tst Rn, Rm
    if (half & 0xFFC0) == 0x4200 and (half & 7) == dest:
        return True
    return False


def _kills(half: int, dest: int) -> bool:
    """A 16-bit move that overwrites ``dest`` without reading it."""
    if dest > 7:
        return False
    if (half & 0xF800) == 0x2000 and ((half >> 8) & 7) == dest:
        return True
    return False


def _move_pair(half: int) -> tuple[int, int, bool] | None:
    """``(src, dst, sets_flags)`` for a register copy, or None.

    ``movs Rd, Rm`` is Thumb-1 ``lsls Rd, Rm, #0`` and sets flags.
    ``mov Rd, Rm`` is the high-register move and does not. A non-zero
    shift is not a copy, so it is not followed.
    """
    if (half & 0xFFC0) == 0x0000:
        src = (half >> 3) & 7
        dst = half & 7
        if src == dst:
            return None
        return src, dst, True
    if (half & 0xFF00) == 0x4600:
        dst = ((half & 0x80) >> 4) | (half & 7)
        src = (half >> 3) & 0xF
        if src == dst:
            return None
        return src, dst, False
    return None


def _is_cond_branch(half: int) -> bool:
    # 1101 cond imm8, cond 14 and 15 are not taken as conditional branches.
    return (half & 0xF000) == 0xD000 and ((half >> 8) & 0xF) < 14


def _cbz_on(half: int, dest: int) -> bool:
    if dest > 7 or dest != (half & 7):
        return False
    if half & 0x0800:
        return False
    return (half & 0xF500) in (0xB100, 0xB500)


def code_reader_from_blob(blob: bytes, base: int = 0) -> CodeReader:
    """Halfword reader over a raw image at ``base``, or an ELF/HEX image.

    ELF and Intel HEX use the addresses in the file. ``base`` applies only
    to a raw bin, whose first byte lives at ``base``.
    """
    kind, segments = parse_firmware(blob)
    spans: list[LoadSegment]
    if kind == "raw":
        spans = [LoadSegment(address=base & 0xFFFFFFFF, data=blob, label="image")]
    else:
        spans = list(segments)

    def read_half(addr: int) -> int:
        addr &= 0xFFFFFFFF
        for seg in spans:
            off = addr - seg.address
            if 0 <= off <= len(seg.data) - 2:
                return seg.data[off] | (seg.data[off + 1] << 8)
        raise ValueError(f"no code at {addr:#x}")

    return read_half


class DataSource:
    """Bytes for data-register reads.

    A custom ``set_hook`` function wins. Otherwise each data-register
    address has its own cursor into the current fuzz testcase, starting
    at byte 0 on every execution. A read of ``size`` bytes consumes the
    next ``size`` bytes, little-endian. A different address does not
    share that cursor, so two data registers both see the start of the
    testcase. ``set_streams`` overrides that for listed addresses, which
    is how a multi-stream seed keeps two data registers on different
    bytes. Missing bytes are 0. With no testcase and no override, every
    read returns 0. Status, control, hybrid, and unknown reads do not
    call this object.
    """

    def __init__(self) -> None:
        self._hook: DataHook | None = None
        self._input = b""
        self.bound = False
        self._streams: dict[int, bytes] = {}
        self._cursors: dict[int, int] = {}
        self.reads = 0
        # Optional (pc, address, size, offset, value). Grammar inference
        # uses it. A snapshot does not store it.
        self.on_consume: Callable[[int, int, int, int, int], None] | None = None

    def set_hook(self, hook: DataHook | None) -> None:
        self._hook = hook

    def set_input(self, data: bytes | None) -> None:
        """Install the shared testcase. ``None`` clears it.

        Per-address overrides from ``set_streams`` are left in place.
        ``RegisterModel.attach_input`` clears those overrides first.
        """
        if data is None:
            self._input = b""
            self.bound = False
        else:
            if not isinstance(data, (bytes, bytearray)):
                raise ConfigError("register-model fuzz input must be bytes")
            self._input = bytes(data)
            self.bound = True
        self._cursors.clear()

    def set_streams(self, streams: dict[int, bytes] | None) -> None:
        """Per-address byte strings. ``None`` clears the overrides.

        An address in the map reads that buffer from its own cursor. Every
        other data register still reads the shared testcase. The shared
        testcase is not cleared here.
        """
        self._streams = {}
        if streams:
            for address, data in streams.items():
                if not isinstance(data, (bytes, bytearray)):
                    raise ConfigError("register-model stream input must be bytes")
                self._streams[int(address) & 0xFFFFFFFF] = bytes(data)
        self._cursors.clear()

    def rewind(self) -> None:
        """Start every register cursor at byte 0. The testcase stays."""
        self._cursors.clear()

    def read(self, pc: int, address: int, size: int) -> int:
        self.reads += 1
        address &= 0xFFFFFFFF
        if self._hook is not None:
            try:
                value = int(self._hook(pc, address, size))
            except Exception as exc:  # noqa: BLE001  (a hook bug should not look like a guest fault)
                raise ConfigError(f"data hook failed at {address:#x}: {exc}") from exc
            value &= _lane(size)
            self._emit(pc, address, size, 0, value)
            return value
        if size not in (1, 2, 4):
            return 0
        source = self._streams.get(address)
        if source is None:
            if not self.bound:
                self._emit(pc, address, size, 0, 0)
                return 0
            source = self._input
        cursor = self._cursors.get(address, 0)
        raw = source[cursor : cursor + size]
        self._cursors[address] = cursor + size
        if len(raw) < size:
            raw = raw + bytes(size - len(raw))
        value = int.from_bytes(raw, "little")
        self._emit(pc, address, size, cursor, value)
        return value

    def _emit(self, pc: int, address: int, size: int, offset: int, value: int) -> None:
        listener = self.on_consume
        if listener is None:
            return
        listener(pc & ~1, address, size, offset, value & _lane(size))


class RegisterModel:
    """Host-side model. Not guest state: snapshot restore does not roll it back.

    Guest-visible control latches live on the ``inferred`` plugin, which
    does snapshot them. This object holds classes, the response cache, the
    data stream, and the counters a campaign writes back with
    ``--regmodel-out``.
    """

    def __init__(self, *, arch: str = "cortex-m", online: bool = True) -> None:
        self.arch = arch
        self.online = online
        self.consumer_hints = False
        self.executions = 0
        self.stats: dict[int, RegStats] = {}
        self._class: dict[int, str] = {}
        self._layout: dict[int, tuple[str, int, int | None]] = {}
        self._evidence: dict[int, str] = {}
        self._cache: dict[tuple[int, int, int], CacheEntry] = {}
        self._tried: set[tuple[int, int]] = set()
        self.data = DataSource()
        self.code_reader: CodeReader | None = None
        self.reg_reader: RegReader | None = None
        self.observe_enabled = True
        self.collecting = False
        self._run_reads: list[_Site] = []
        self._pc = 0
        self._prev_pc = 0
        self.context = 0
        self._trial: _Trial | None = None
        self._hint_cache: dict[int, str | None] = {}
        self.search_report: dict[str, Any] | None = None
        self.source: dict[str, Any] = {}

    def bind_code(self, read_half: CodeReader, read_reg: RegReader | None = None) -> None:
        self.code_reader = read_half
        self.reg_reader = read_reg
        self.consumer_hints = self.arch.startswith("cortex")

    def set_data_hook(self, hook: DataHook | None) -> None:
        """Install a data-register hook. ``None`` restores the fuzz-input stream.

        A hook replaces the per-register testcase stream. With neither a
        hook nor a testcase, data reads return 0.
        """
        self.data.set_hook(hook)

    def attach_input(self, data: bytes | None) -> None:
        """Use ``data`` as the per-register data stream for later executions.

        ``None`` clears the testcase. Per-address overrides are cleared too,
        so a later raw seed does not keep a previous multi-stream map.
        Cursors rewind at the start of each ``Machine.run`` via
        ``begin_execution``, so one testcase is deterministic across
        restores. Passing a new testcase replaces the previous one.
        """
        self.data.set_streams(None)
        self.data.set_input(data)

    def attach_streams(self, streams: dict[int, bytes] | None) -> None:
        """Read each listed data address from its own buffer.

        The shared testcase is cleared. An address that is not listed
        returns 0. ``None`` clears the map. Cursors still rewind on
        ``begin_execution``.
        """
        self.data.set_input(None)
        self.data.set_streams(streams)

    def set_stream_inputs(
        self,
        shared: bytes | None,
        streams: dict[int, bytes] | None,
    ) -> None:
        """Shared fallback plus per-address overrides.

        A listed address reads its own buffer. Every other data register
        reads ``shared`` from its own cursor, or returns 0 when ``shared``
        is ``None``. Used by grammar inference, which starts from one probe
        and then lets streams diverge.
        """
        self.data.set_streams(streams)
        self.data.set_input(shared)

    def begin_execution(self) -> None:
        """Reset per-run context and data cursors. Classes and the cache stay."""
        self._pc = 0
        self._prev_pc = 0
        self.context = 0
        self._run_reads.clear()
        self.data.rewind()
        self.executions += 1

    def note_pc(self, pc: int) -> None:
        """Call before the access. Context is the previous MMIO PC, coarse."""
        self._pc = pc & ~1
        self.context = (self._prev_pc >> 4) & 0xFFFF

    def _finish_pc(self) -> None:
        self._prev_pc = self._pc

    def class_of(self, address: int) -> str:
        stats = self.stats.get(address)
        if self.online and stats is not None and stats.total > 0:
            return classify_one(stats)
        return self._class.get(address, "unknown")

    def seal(self) -> None:
        """Copy live labels into the stored class map and retag layouts."""
        for addr, stats in self.stats.items():
            if stats.total:
                self._class[addr] = classify_one(stats)
        live = {addr: self._class[addr] for addr in self.stats if self.stats[addr].total}
        if live:
            tagged = assign_layouts(self.stats, live)
            for addr, item in tagged.items():
                self._layout[addr] = item
                stats = self.stats.get(addr)
                if stats is not None:
                    self._evidence[addr] = _evidence(stats, live[addr], item[0])

    def on_read(self, address: int, size: int, cells: dict[int, int]) -> int:
        """Value the guest should observe for this read."""
        pc = self._pc
        if self.collecting:
            self._run_reads.append(_Site(pc=pc, address=address, size=size, context=self.context))
        value = self._respond(pc, address, size, cells)
        if self.observe_enabled and self.online:
            self._observe(address, pc, size, value, "read")
        self._finish_pc()
        return value & _lane(size)

    def on_write(self, address: int, size: int, value: int, cells: dict[int, int]) -> None:
        cells[address] = value & _lane(size)
        if self.observe_enabled and self.online:
            self._observe(address, self._pc, size, value, "write")
        self._finish_pc()

    def _respond(self, pc: int, address: int, size: int, cells: dict[int, int]) -> int:
        trial = self._trial
        if trial is not None and trial.address == address and trial.pc == (pc & ~1):
            return trial.value
        hint = self._hint(pc) if self.online else None
        klass = self.class_of(address)
        if hint == "buffer" or (hint is None and klass == "data"):
            return self.data.read(pc, address, size)
        if hint == "branch" or (hint is None and klass in ("status", "hybrid", "unknown")):
            cached = self.lookup(pc, address, self.context)
            if cached is not None:
                return cached
            return 0
        if klass == "control":
            return cells.get(address, 0)
        cached = self.lookup(pc, address, self.context)
        if cached is not None:
            return cached
        return 0

    def lookup(self, pc: int, address: int, context: int) -> int | None:
        """Cached response for this read, exact context first, then the same PC."""
        exact = self._cache.get((pc & ~1, address, context & 0xFFFF))
        if exact is not None and exact.valid:
            return exact.value
        best: CacheEntry | None = None
        for (entry_pc, entry_addr, _ctx), entry in self._cache.items():
            if entry_pc != (pc & ~1) or entry_addr != address or not entry.valid:
                continue
            if best is None or (entry.edges, -entry.value) > (best.edges, -best.value):
                best = entry
        if best is None:
            return None
        return best.value

    def _hint(self, pc: int) -> str | None:
        if not self.consumer_hints or self.code_reader is None:
            return None
        key = pc & ~1
        if key not in self._hint_cache:
            self._hint_cache[key] = consumer_kind(key, self.code_reader)
        return self._hint_cache[key]

    def _observe(self, address: int, pc: int, size: int, value: int, op: str) -> None:
        stats = self.stats.setdefault(address, RegStats())
        pc &= ~1
        if op == "read" and pc not in stats._hinted and self.consumer_hints and self.code_reader:
            stats._hinted.add(pc)
            kind = self._hint(pc)
            if kind == "branch":
                stats.branch_sites += 1
                if len(stats.branch_pcs) < 8:
                    stats.branch_pcs.append(pc)
            elif kind == "buffer":
                stats.buffer_sites += 1
                if len(stats.buffer_pcs) < 8:
                    stats.buffer_pcs.append(pc)
        if stats.capped(pc, op):
            return
        if stats.total == 0:
            stats.first = op
        elif stats.last_op and stats.last_op != op:
            stats.alternations += 1
        stats.last_op = op
        if size in (1, 2, 4):
            stats.width = max(stats.width, size)
        if op == "write":
            stats.writes += 1
            stats.write_pcs.add(pc)
            stats.last_write = value & _lane(size)
            return
        stats.reads += 1
        stats.read_pcs.add(pc)
        if stats.last_write is not None and (value & _lane(size)) == stats.last_write:
            stats.readbacks += 1

    def unsolved_sites(self) -> list[_Site]:
        """Status, hybrid, and unknown reads this execution has not settled."""
        seen: set[tuple[int, int]] = set()
        found: list[_Site] = []
        for site in self._run_reads:
            key = (site.pc, site.address)
            if key in seen or key in self._tried:
                continue
            if self.lookup(site.pc, site.address, site.context) is not None:
                continue
            klass = self.class_of(site.address)
            if klass not in ("status", "hybrid", "unknown"):
                continue
            seen.add(key)
            found.append(site)
        return found

    def arm(self, address: int, pc: int, value: int) -> None:
        self._trial = _Trial(address=address, pc=pc & ~1, value=value & 0xFFFFFFFF)

    def disarm(self) -> None:
        self._trial = None

    def remember(self, site: _Site, verdict: Verdict) -> None:
        self._tried.add((site.pc, site.address))
        if not verdict.valid:
            return
        entry = CacheEntry(
            pc=site.pc,
            context=site.context,
            value=verdict.value & _lane(site.size),
            edges=verdict.edges,
            valid=True,
            reasons=verdict.reasons,
            status=verdict.status,
        )
        self._cache[(site.pc, site.address, site.context & 0xFFFF)] = entry

    def candidates_for(self, site: _Site) -> list[int]:
        """Decoded satisfying value first, then the fixed set, masked to the width."""
        mask = _lane(site.size)
        values: list[int] = []
        if self.code_reader is not None and self.reg_reader is not None and self.arch.startswith("cortex"):
            try:
                condition = decode_poll(site.pc, self.code_reader, self.reg_reader)
            except Exception:  # noqa: BLE001
                condition = None
            if condition is not None:
                values.append(apply_condition(0, site.size, condition) & mask)
        for item in _CANDIDATES:
            masked = item & mask
            if masked not in values:
                values.append(masked)
        return values

    def summary_counts(self) -> dict[str, int]:
        self.seal()
        counts = {name: 0 for name in CLASSES}
        seen = set(self._class) | {addr for addr, stats in self.stats.items() if stats.total}
        for addr in seen:
            counts[self.class_of(addr)] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        self.seal()
        addresses = set(self._class)
        addresses.update(addr for addr, stats in self.stats.items() if stats.total)
        registers: list[dict[str, Any]] = []
        for addr in sorted(addresses):
            stats = self.stats.get(addr, RegStats())
            klass = self._class.get(addr, "unknown")
            layout, stride, group = self._layout.get(addr, ("scalar", 0, None))
            total = stats.total
            read_ratio = (stats.reads / total) if total else 0.0
            write_ratio = (stats.writes / total) if total else 0.0
            cache = [
                {
                    "pc": _hex(entry.pc),
                    "context": _hex(entry.context),
                    "value": _hex(entry.value),
                    "edges": entry.edges,
                    "valid": entry.valid,
                    "status": entry.status,
                    "reasons": list(entry.reasons),
                }
                for (_pc, entry_addr, _ctx), entry in sorted(self._cache.items())
                if entry_addr == addr
            ]
            policy: dict[str, Any]
            if klass == "control":
                policy = {"kind": "absorb", "read_back": True}
            elif klass == "data":
                # Bytes are not stored. ``pending`` means the engine fills
                # the read from the current testcase, or returns 0.
                policy = {"kind": "data", "hook": "pending", "stream": DATA_STREAM}
            else:
                policy = {"kind": "respond", "response": None}
                valid = [item for item in cache if item["valid"]]
                if valid:
                    winner = min(valid, key=lambda item: (-int(item["edges"]), int(item["value"], 0)))
                    policy["response"] = winner["value"]
            row: dict[str, Any] = {
                "address": _hex(addr),
                "class": klass,
                "layout": layout,
                "stride": stride,
                "group": None if group is None else _hex(group),
                "width": stats.width or 4,
                "reads": stats.reads,
                "writes": stats.writes,
                "read_ratio": round(read_ratio, 4),
                "write_ratio": round(write_ratio, 4),
                "first": stats.first or None,
                "order": _order_name(stats) if total else None,
                "branch_sites": stats.branch_sites,
                "buffer_sites": stats.buffer_sites,
                "readbacks": stats.readbacks,
                "poll_like": stats.poll_like,
                "branch_pcs": [_hex(pc) for pc in stats.branch_pcs],
                "buffer_pcs": [_hex(pc) for pc in stats.buffer_pcs],
                "read_pcs": [_hex(pc) for pc in sorted(stats.read_pcs)],
                "write_pcs": [_hex(pc) for pc in sorted(stats.write_pcs)],
                "alternations": stats.alternations,
                "last_op": stats.last_op or None,
                "caps": [
                    {"pc": _hex(pc), "op": op, "count": count}
                    for (pc, op), count in sorted(stats._capped.items())
                ],
                "evidence": self._evidence.get(addr, klass),
                "policy": policy,
                "cache": cache,
            }
            if stats.last_write is not None:
                row["last_write"] = _hex(stats.last_write)
            registers.append(row)
        payload: dict[str, Any] = {
            "schema": SCHEMA,
            "arch": self.arch,
            "online": self.online,
            "consumer_hints": self.consumer_hints,
            "executions": self.executions,
            "data_reads": self.data.reads,
            "data_stream": {
                "kind": DATA_STREAM,
                "endian": "little",
                "source": "fuzz-input",
                "when_absent": "zero",
                "overrides": "per-address",
            },
            "summary": {"registers": len(registers), "counts": self.summary_counts()},
            "registers": registers,
        }
        if self.source:
            payload["source"] = self.source
        if self.search_report is not None:
            payload["search"] = self.search_report
        return payload


def classify_trace(
    records: list[MmioAccess],
    *,
    code_reader: CodeReader | None = None,
    arch: str = "cortex-m",
    source: dict[str, Any] | None = None,
) -> RegisterModel:
    """Build a model from one JIGMMIO1 record list. Execution marks are ignored."""
    model = RegisterModel(arch=arch, online=True)
    if code_reader is not None and arch.startswith("cortex"):
        model.bind_code(code_reader, lambda _index: 0)
    model.consumer_hints = code_reader is not None and arch.startswith("cortex")
    model.source = dict(source or {})
    for record in access_records(records):
        model.note_pc(record.pc)
        if record.is_write:
            model._observe(record.address, record.pc, record.width, record.value, "write")
        else:
            model._observe(record.address, record.pc, record.width, record.value, "read")
        model._finish_pc()
    model.seal()
    model.source["accesses"] = sum(stats.total for stats in model.stats.values())
    return model


def load_model(path: str | Path) -> RegisterModel:
    """Read a ``jig.regmodel.v1`` YAML or JSON file."""
    file = Path(path)
    if not file.is_file():
        raise ConfigError(f"register model not found: {file}")
    text = file.read_text(encoding="utf-8")
    suffix = file.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(text)
        elif suffix in {".yaml", ".yml"}:
            data = yaml.safe_load(text)
        else:
            # Peek. JSON objects start with "{".
            stripped = text.lstrip()
            data = json.loads(text) if stripped.startswith("{") else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{file}: invalid register model: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{file}: register model must be a mapping")
    model = model_from_dict(data)
    model.source.setdefault("path", str(file))
    return model


def model_from_dict(data: dict[str, Any]) -> RegisterModel:
    schema = data.get("schema")
    if schema != SCHEMA:
        raise ConfigError(f"unsupported register model schema {schema!r}")
    arch = data.get("arch") or "cortex-m"
    if not isinstance(arch, str):
        raise ConfigError("register model arch must be a string")
    model = RegisterModel(arch=arch, online=bool(data.get("online", True)))
    model.consumer_hints = bool(data.get("consumer_hints", False))
    model.executions = int(data.get("executions") or 0)
    model.data.reads = int(data.get("data_reads") or 0)
    source = data.get("source") or {}
    if isinstance(source, dict):
        model.source = dict(source)
    search = data.get("search")
    if isinstance(search, dict):
        model.search_report = search
    rows = data.get("registers") or []
    if not isinstance(rows, list):
        raise ConfigError("register model registers must be a list")
    for row in rows:
        if not isinstance(row, dict):
            raise ConfigError("register model entry must be a mapping")
        addr = _u32(row.get("address"), what="register address")
        klass = row.get("class") or "unknown"
        if klass not in CLASSES:
            raise ConfigError(f"register {addr:#x} class {klass!r} is not a known label")
        model._class[addr] = str(klass)
        layout = row.get("layout") or "scalar"
        if layout not in ("scalar", "array", "fifo"):
            raise ConfigError(f"register {addr:#x} layout {layout!r} is not scalar, array, or fifo")
        stride = int(row.get("stride") or 0)
        group = row.get("group")
        group_addr = None if group in (None, "") else _u32(group, what="register group")
        model._layout[addr] = (str(layout), stride, group_addr)
        evidence = row.get("evidence")
        if isinstance(evidence, str):
            model._evidence[addr] = evidence
        stats = RegStats(
            reads=int(row.get("reads") or 0),
            writes=int(row.get("writes") or 0),
            readbacks=int(row.get("readbacks") or 0),
            alternations=int(row.get("alternations") or 0),
            first=str(row.get("first") or ""),
            last_op=str(row.get("last_op") or ""),
            width=int(row.get("width") or 0),
            branch_sites=int(row.get("branch_sites") or 0),
            buffer_sites=int(row.get("buffer_sites") or 0),
        )
        if "last_write" in row and row["last_write"] is not None:
            stats.last_write = _u32(row["last_write"], what="last_write")
        for pc_text in row.get("branch_pcs") or []:
            pc = _u32(pc_text, what="branch pc")
            stats._hinted.add(pc)
            if len(stats.branch_pcs) < 8:
                stats.branch_pcs.append(pc)
        for pc_text in row.get("buffer_pcs") or []:
            pc = _u32(pc_text, what="buffer pc")
            stats._hinted.add(pc)
            if len(stats.buffer_pcs) < 8:
                stats.buffer_pcs.append(pc)
        for pc_text in row.get("read_pcs") or []:
            stats.read_pcs.add(_u32(pc_text, what="read pc"))
        for pc_text in row.get("write_pcs") or []:
            stats.write_pcs.add(_u32(pc_text, what="write pc"))
        for item in row.get("caps") or []:
            if not isinstance(item, dict):
                continue
            op = item.get("op")
            if op not in ("read", "write"):
                continue
            pc = _u32(item.get("pc"), what="cap pc")
            count = int(item.get("count") or 0)
            if count > 0:
                stats._capped[(pc, op)] = min(count, _COUNT_CAP)
        model.stats[addr] = stats
        for item in row.get("cache") or []:
            if not isinstance(item, dict):
                continue
            entry = CacheEntry(
                pc=_u32(item.get("pc"), what="cache pc"),
                context=_u32(item.get("context", 0), what="cache context"),
                value=_u32(item.get("value"), what="cache value"),
                edges=int(item.get("edges") or 0),
                valid=bool(item.get("valid", True)),
                reasons=tuple(item.get("reasons") or ()),
                status=str(item.get("status") or ""),
            )
            model._cache[(entry.pc, addr, entry.context)] = entry
            model._tried.add((entry.pc, addr))
    return model


def save_model(model: RegisterModel, path: str | Path) -> None:
    dest = Path(path)
    payload = model.to_dict()
    if dest.suffix.lower() == ".json":
        text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    else:
        text = yaml.safe_dump(payload, sort_keys=False)
    dest.write_text(text, encoding="utf-8")


def blank_peripheral_map(data: dict[str, Any]) -> dict[str, Any]:
    """Copy of a machine mapping whose plugins are ``inferred``.

    Bit-band aliases stay. Bases, sizes, and permissions stay. Plugin
    config is dropped because those keys belong to the hand-written model.
    """
    import copy

    raw = copy.deepcopy(data)
    memory = raw.get("memory")
    if not isinstance(memory, list):
        raise ConfigError("machine memory must be a list to blank peripherals")
    for region in memory:
        if not isinstance(region, dict):
            continue
        kind = region.get("peripheral")
        if not kind or kind in {"bitband", "inferred"}:
            continue
        region["peripheral"] = "inferred"
        region.pop("config", None)
    return raw


def judge_run(result: Any, *, site_pc: int) -> tuple[bool, tuple[str, ...]]:
    """Invalidity of one candidate run for the read at ``site_pc``.

    A fault is invalid. ``unmapped`` in the detail is named separately. A
    spin is invalid when ``site_pc`` is inside the repeated tail, so a later
    poll that this value reached counts as progress rather than a failure
    of this register. Coverage is not an invalidity signal; the search
    ranks it separately.
    """
    reasons: list[str] = []
    status = result.status
    detail = result.detail or ""
    if status == STATUS_FAULT:
        if "unmapped" in detail:
            reasons.append("unmapped")
        reasons.append("fault")
    spinning = _spin_pcs(result.recent_pcs, status)
    if (site_pc & ~1) in spinning:
        reasons.append("spin")
    elif status == STATUS_TIMEOUT and not spinning:
        reasons.append("timeout")
    return (not reasons), tuple(reasons)


def _spin_pcs(recent: tuple[int, ...] | list[int], status: str) -> set[int]:
    """PCs that dominate a tight loop at the end of a capped run."""
    if status not in (STATUS_LIMIT, STATUS_TIMEOUT):
        return set()
    pcs = [pc & ~1 for pc in recent]
    if len(pcs) < 4:
        return set()
    counts: dict[int, int] = {}
    for pc in pcs:
        counts[pc] = counts.get(pc, 0) + 1
    if len(counts) > 4:
        return set()
    if max(counts.values()) < 2:
        return set()
    return {pc for pc, count in counts.items() if count >= 2}


def search_responses(
    machine: Any,
    model: RegisterModel,
    *,
    rounds: int = 8,
) -> dict[str, Any]:
    """Try candidate reads for unsettled status, hybrid, and unknown registers.

    Each round restores the boot checkpoint, runs once to find the first
    unsettled site, then restores again for every candidate. The kept value
    is the one that avoids a fault or a spin on that site and, among those,
    the one with the most AFL edges. The cache key is ``(pc, address,
    context)`` where context is the previous MMIO PC shifted right by 4.
    """
    if rounds < 1:
        raise ConfigError("search rounds must be >= 1")
    bound = getattr(machine, "_regmodel", None)
    if bound is not model:
        raise ConfigError("search_responses needs the register model attached to the machine")
    if machine._coverage_map is None:
        machine.attach_coverage(CoverageMap())
    harness = PersistentHarness(machine)
    harness.checkpoint()
    previous_online = model.online
    model.online = True
    report_sites: list[dict[str, Any]] = []
    used_rounds = 0
    try:
        for _ in range(rounds):
            harness.reset_to_checkpoint()
            model.observe_enabled = True
            model.collecting = True
            machine.run()
            model.collecting = False
            sites = model.unsolved_sites()
            if not sites:
                break
            site = sites[0]
            used_rounds += 1
            best: Verdict | None = None
            model.observe_enabled = False
            for value in model.candidates_for(site):
                harness.reset_to_checkpoint()
                model.arm(site.address, site.pc, value)
                result = machine.run()
                model.disarm()
                bitmap = bytes(machine._coverage_map.snapshot_bytes())
                edges = count_edges(bitmap)
                valid, reasons = judge_run(result, site_pc=site.pc)
                verdict = Verdict(
                    valid=valid,
                    edges=edges,
                    status=result.status,
                    reasons=reasons,
                    instructions=result.instructions,
                    value=value,
                )
                if best is None or verdict.rank() > best.rank():
                    best = verdict
            if best is None:
                break
            model.remember(site, best)
            report_sites.append(
                {
                    "address": _hex(site.address),
                    "pc": _hex(site.pc),
                    "context": _hex(site.context),
                    "class": model.class_of(site.address),
                    "value": _hex(best.value),
                    "valid": best.valid,
                    "edges": best.edges,
                    "status": best.status,
                    "reasons": list(best.reasons),
                    "instructions": best.instructions,
                }
            )
        harness.reset_to_checkpoint()
        model.observe_enabled = True
        model.collecting = False
        final = machine.run()
        bitmap = bytes(machine._coverage_map.snapshot_bytes())
        edges = count_edges(bitmap)
    finally:
        model.disarm()
        model.collecting = False
        model.observe_enabled = True
        model.online = previous_online
    model.seal()
    report = {
        "rounds": used_rounds,
        "sites": report_sites,
        "final": {
            "status": final.status,
            "detail": final.detail,
            "pc": _hex(final.pc & ~1),
            "instructions": final.instructions,
            "edges": edges,
        },
    }
    model.search_report = report
    return report
