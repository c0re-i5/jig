# SPDX-License-Identifier: MIT
"""Satisfy a firmware poll of an unmodeled MMIO register.

This is the P2IM / Fuzzware idea in a small deterministic form. When the
same instruction reads the same unmodeled address until a threshold, and
the bytes after that load are a short loop that tests the value, the next
read returns the bit pattern that leaves the loop. Modeled registers
(a UART status bit, an RCC ready bit the chip model already drives) are
left alone.

The same image and the same threshold always produce the same value. There
is no random model and no wall-clock delay, so a fuzzing campaign can
replay it. The log line names the register when the peripheral knows it:

    spinning on RCC.CR bit PLLRDY, satisfied after 8 reads
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass

from rehost.thumb import thumb_length

logger = logging.getLogger(__name__)

ReadHalf = Callable[[int], int]
ReadReg = Callable[[int], int]


@dataclass
class _Run:
    count: int
    value: int


@dataclass
class _Condition:
    """How the loop leaves, in terms of the loaded word."""

    kind: str
    mask: int
    immediate: int


class PollTracker:
    """Per-machine record of spins, sticky satisfied values, and the log."""

    def __init__(self, *, enabled: bool = True, threshold: int = 8) -> None:
        self.enabled = enabled
        self.threshold = max(threshold, 2)
        self.sticky: dict[int, int] = {}
        self._runs: dict[tuple[int, int], _Run] = {}
        self.events: list[str] = []

    def observe_read(
        self,
        *,
        pc: int,
        address: int,
        size: int,
        value: int,
        modeled: bool,
        describe,
        read_half: ReadHalf,
        read_reg: ReadReg,
    ) -> int:
        """Return ``value``, or the sticky / newly satisfied value."""
        if not self.enabled or size not in (1, 2, 4):
            return value
        word = address & ~3
        if word in self.sticky and not modeled:
            return _extract(self.sticky[word], address, size)
        if modeled:
            self._runs.pop((pc & ~1, word), None)
            return value
        key = (pc & ~1, word)
        current = value & _lane_mask(size)
        run = self._runs.get(key)
        if run is not None and run.value == current:
            run.count += 1
        else:
            run = _Run(count=1, value=current)
            self._runs[key] = run
        if run.count < self.threshold or run.count > self.threshold:
            return value
        condition = decode_poll(pc & ~1, read_half, read_reg)
        if condition is None:
            return value
        satisfied = apply_condition(current, size, condition)
        if satisfied == current:
            return value
        word_value = self.sticky.get(word, 0)
        # Preserve lanes this access did not cover.
        shift = 8 * (address & 3)
        lane = _lane_mask(size)
        word_value = (word_value & ~(lane << shift)) | ((satisfied & lane) << shift)
        self.sticky[word] = word_value & 0xFFFFFFFF
        label = _label(describe, address & ~3, current, satisfied, size, condition)
        message = f"spinning on {label}, satisfied after {run.count} reads"
        self.events.append(message)
        logger.info(message)
        return satisfied & lane

    def observe_write(self, address: int, size: int) -> None:
        """A store drops a satisfied value so the guest can arm the bit again."""
        if size not in (1, 2, 4):
            return
        word = address & ~3
        self.sticky.pop(word, None)
        stale = [key for key in self._runs if key[1] == word]
        for key in stale:
            del self._runs[key]

    def snapshot_state(self) -> dict:
        if not self.sticky:
            return {}
        return {"sticky": {f"{addr:#x}": value for addr, value in sorted(self.sticky.items())}}

    def restore_state(self, state: dict | None) -> None:
        self.sticky.clear()
        self._runs.clear()
        self.events.clear()
        if not state:
            return
        raw = state.get("sticky", {})
        if not isinstance(raw, dict):
            return
        for key, value in raw.items():
            self.sticky[int(str(key), 0)] = int(value) & 0xFFFFFFFF


def decode_poll(pc: int, read_half: ReadHalf, read_reg: ReadReg) -> _Condition | None:
    """Return the loop-exit condition that starts with the load at ``pc``.

    Recognizes the loops GCC emits for ``while (!(reg & mask))``,
    ``while (reg & mask)``, and ``while ((reg & mask) != imm)``: a load,
    a ``tst`` / ``and`` / ``cmp`` (Thumb-1 or Thumb-2 modified immediate),
    and a backward conditional branch.
    """
    try:
        first = read_half(pc) & 0xFFFF
    except Exception:  # noqa: BLE001  (the caller's read or close may fail in any way; the caller treats it as no answer)
        return None
    length = thumb_length(first)
    second = 0
    if length == 4:
        try:
            second = read_half(pc + 2) & 0xFFFF
        except Exception:  # noqa: BLE001  (the caller's read or close may fail in any way; the caller treats it as no answer)
            return None
    rt = _load_destination(first, second if length == 4 else None)
    if rt is None:
        return None
    cursor = pc + length
    tested = rt
    and_mask: int | None = None
    compare: int | None = None
    shift_test = False
    for _ in range(6):
        try:
            half = read_half(cursor) & 0xFFFF
        except Exception:  # noqa: BLE001  (the caller's read or close may fail in any way; the caller treats it as no answer)
            return None
        step = thumb_length(half)
        other = 0
        if step == 4:
            try:
                other = read_half(cursor + 2) & 0xFFFF
            except Exception:  # noqa: BLE001  (the caller's read or close may fail in any way; the caller treats it as no answer)
                return None
        if step == 2 and (half & 0xF000) == 0xD000 and (half & 0x0E00) != 0x0E00:
            target = cursor + 4 + _sign8(half & 0xFF) * 2
            if not (pc - 64 <= target <= pc):
                return None
            cond = (half >> 8) & 0xF
            # bmi (4) loops while N is set. bpl (5) loops while N is clear.
            # ``lsls`` moved the tested bit into N, so bpl exits once that bit is set.
            if cond in (4, 5) and shift_test and and_mask is not None:
                return _Condition("bne" if cond == 4 else "beq", and_mask & 0xFFFFFFFF, 0)
            if cond not in (0, 1):
                return None
            # beq (cond 0) is taken while the test is zero / equal, so the
            # loop exits when the bit is set or the compare misses. bne exits
            # when the bit is clear or the compare hits.
            if compare is not None:
                mask = 0xFFFFFFFF if and_mask is None else and_mask
                immediate = compare & 0xFFFFFFFF
                if cond == 0:
                    bit = mask & -mask
                    immediate ^= bit if bit else 1
                return _Condition("cmp", mask & 0xFFFFFFFF, immediate & 0xFFFFFFFF)
            if and_mask is None:
                return None
            return _Condition("beq" if cond == 0 else "bne", and_mask & 0xFFFFFFFF, 0)
        matched = _match_alu(half, other if step == 4 else None, tested, read_reg, cursor)
        if matched is not None:
            op, dest, mask, imm = matched
            if op == "and":
                and_mask = mask
                tested = dest
                shift_test = False
            elif op == "tst":
                and_mask = mask
                shift_test = False
            elif op == "cmp":
                compare = imm
                shift_test = False
            elif op == "shift":
                and_mask = mask
                tested = dest
                shift_test = True
        cursor += step
    return None


def apply_condition(value: int, size: int, condition: _Condition) -> int:
    """Value that makes ``condition`` true for an access of ``size`` bytes."""
    lane = _lane_mask(size)
    value &= lane
    mask = condition.mask & lane
    immediate = condition.immediate & lane
    if condition.kind == "beq":
        if mask == 0:
            return value
        if value & mask:
            return value
        # Set every tested bit. A single ready bit is the usual case.
        return (value | mask) & lane
    if condition.kind == "bne":
        return value & ~mask & lane
    if condition.kind == "cmp":
        # (value & mask) == immediate. Equality is what ``bne`` back to the
        # load is waiting for; ``beq`` back (leave when unequal) flips the
        # low bit of the immediate so the compare misses.
        # decode_poll only builds "cmp" when the branch exists. The branch
        # sense is encoded by the caller via kind. Both beq-loop and
        # bne-loop arrive here as "cmp"; the decoder picks the exit value.
        return ((value & ~mask) | (immediate & mask)) & lane
    return value


def _match_alu(first, second, tested, read_reg, addr):
    """Return ``(op, dest, mask, imm)`` when this instruction tests ``tested``."""
    if second is None:
        # cmp Rn, #imm8
        if (first & 0xF800) == 0x2800 and ((first >> 8) & 7) == tested:
            return ("cmp", tested, 0xFF if tested < 8 else 0xFFFFFFFF, first & 0xFF)
        # ands Rd, Rm  (Rd is both source and dest in the 16-bit form)
        if (first & 0xFFC0) == 0x4000:
            rd = first & 7
            rm = (first >> 3) & 7
            if rd == tested and rm != tested:
                return ("and", rd, read_reg(rm) & 0xFFFFFFFF, 0)
        # lsls Rd, Rm, #imm  — shifts a bit into the N flag for bpl/bmi.
        if (first & 0xF800) == 0x0000:
            imm = (first >> 6) & 0x1F
            rm = (first >> 3) & 7
            rd = first & 7
            if imm and rm == tested:
                return ("shift", rd, 1 << (31 - imm), 0)
        # tst Rn, Rm
        if (first & 0xFFC0) == 0x4200:
            rn = first & 7
            rm = (first >> 3) & 7
            if rn == tested:
                return ("tst", rn, read_reg(rm) & 0xFFFFFFFF, 0)
        return None
    word_ok = _thumb2_imm_alu(first, second)
    if word_ok is None:
        return None
    op, rn, rd, immediate = word_ok
    if op == "tst" and rn == tested:
        return ("tst", rn, immediate, 0)
    if op == "and" and rn == tested:
        return ("and", rd, immediate, 0)
    if op == "cmp" and rn == tested:
        return ("cmp", rn, 0xFFFFFFFF, immediate)
    return None


def _thumb2_imm_alu(first: int, second: int):
    """Decode Thumb-2 AND/TST/CMP (modified immediate), or return None."""
    # 11110 i op Rn 0 imm3 Rd imm8, with op in the first halfword bits [9:4]
    # except CMP, whose opcode field is 011011.
    if (first & 0xF800) != 0xF000:
        return None
    if second & 0x8000:
        return None
    opcode = (first >> 4) & 0x3F
    rn = first & 0xF
    rd = (second >> 8) & 0xF
    immediate = _expand_imm(first, second)
    if opcode == 0x00:
        return ("and", rn, rd, immediate)
    if opcode == 0x01 and rd == 0xF:
        return ("tst", rn, rd, immediate)
    if opcode == 0x1B and rd == 0xF:
        return ("cmp", rn, rd, immediate)
    return None


def _expand_imm(first: int, second: int) -> int:
    """ThumbExpandImm of a Thumb-2 modified immediate."""
    i = (first >> 10) & 1
    imm3 = (second >> 12) & 7
    imm8 = second & 0xFF
    packed = (i << 11) | (imm3 << 8) | imm8
    if (packed >> 10) == 0:
        base = packed & 0xFF
        ctrl = (packed >> 8) & 3
        if ctrl == 0:
            return base
        if ctrl == 1:
            return (base << 16) | base
        if ctrl == 2:
            return (base << 24) | (base << 8)
        return (base << 24) | (base << 16) | (base << 8) | base
    unrotated = 0x80 | (packed & 0x7F)
    rotate = (packed >> 7) & 0x1F
    return _ror(unrotated, rotate)


def _ror(value: int, bits: int) -> int:
    bits &= 31
    value &= 0xFFFFFFFF
    if bits == 0:
        return value
    return ((value >> bits) | (value << (32 - bits))) & 0xFFFFFFFF


def _load_destination(first: int, second: int | None) -> int | None:
    """Destination of a Thumb load, or None when ``first`` is not one."""
    if second is None:
        # ldr Rt, [Rn, #imm]
        if (first & 0xF800) == 0x6800:
            return first & 7
        # ldrh / ldrb
        if (first & 0xF800) in (0x7800, 0x8800):
            return first & 7
        # ldr Rt, [Rn, Rm]
        if (first & 0xFE00) == 0x5800:
            return first & 7
        return None
    # ldr.w Rt, [Rn, #imm12]
    if (first & 0xFFF0) == 0xF8D0:
        return (second >> 12) & 0xF
    # ldrh.w / ldrb.w Rt, [Rn, #imm12]
    if (first & 0xFFF0) in (0xF8B0, 0xF890):
        return (second >> 12) & 0xF
    return None


def _sign8(value: int) -> int:
    return value - 0x100 if value & 0x80 else value


def _lane_mask(size: int) -> int:
    return (1 << (8 * size)) - 1


def _extract(word: int, address: int, size: int) -> int:
    shift = 8 * (address & 3)
    return (word >> shift) & _lane_mask(size)


def _label(describe, offset: int, old: int, new: int, size: int, condition: _Condition) -> str:
    if describe is None:
        return f"MMIO {offset + 0:#x}"
    changed = (old ^ new) & _lane_mask(size)
    if changed and changed & (changed - 1) == 0:
        bit = changed.bit_length() - 1
        named = describe(offset, bit)
        if named:
            return named
    named = describe(offset, None)
    if named:
        return named
    return f"MMIO {offset:#x}"
