# SPDX-License-Identifier: MIT
"""A bit-banged serial wire between firmware GPIO and a byte-oriented device.

Firmware software serial (Arduino ``SoftwareSerial`` and friends) toggles a
GPIO output from a timer interrupt and reads the line back the same way. This
module does what the wire does. It watches the level the host drives, decodes
8N1 frames by virtual time at a configured baud, hands each byte to the device,
and drives the device's reply back onto the line one bit at a time.

The link has no clock of its own. The owner calls :meth:`SoftSerialLink.edge`
when the host's pin changes, and :meth:`SoftSerialLink.tick` as time passes,
both with the current virtual time in cycles. ``bit_cycles`` is cycles per bit
(cpu clock / baud). Edge times are only as exact as the owner's clock, so a
frame is sampled in the middle of each bit and a clock that is off by well
under half a bit still decodes.

Single wire: when TX and RX are the same pin, the host drives the line while it
sends and releases it to listen. Whatever the host drives is what it reads
back on its own pin, so it sees its own bytes echoed, as on the real shared
wire. The link ignores edges from the host while the device is replying.

Limits: 8 data bits, no parity, one stop bit, least significant bit first.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol


class ByteDevice(Protocol):
    def feed(self, byte: int) -> bytes: ...
    def reset_rx(self) -> None: ...
    @property
    def pending(self) -> bool: ...
    @property
    def reply_delay_bits(self) -> int: ...


class SoftSerialLink:
    """Decode the host's TX line, drive the device's replies onto the RX line."""

    GAP_BITS = 63  # a half-received datagram is dropped after this much silence

    def __init__(
        self,
        device: ByteDevice,
        *,
        bit_cycles: Callable[[], float] | float,
        drive: Callable[[int], None],
        name: str = "softserial",
    ) -> None:
        self.device = device
        self.name = name
        self._bit_cycles = bit_cycles if callable(bit_cycles) else (lambda: float(bit_cycles))
        self._drive = drive
        self.level = 1  # what the device drives (idle high)
        self.edges: list[tuple[int, int]] = []  # (time, level) of the frame being received
        self.out: list[tuple[int, int]] = []  # scheduled (time, level) changes of a reply
        self.last_byte_end = 0
        self.frames = 0
        self.frame_errors = 0
        self.bytes_in = bytearray()
        self.bytes_out = bytearray()
        drive(1)

    @property
    def bit(self) -> float:
        return max(float(self._bit_cycles()), 1.0)

    @property
    def replying(self) -> bool:
        return bool(self.out)

    def edge(self, level: int, now: int) -> None:
        """The host's pin went to ``level`` at virtual time ``now``."""
        if self.out:
            return
        level = 1 if level else 0
        if not self.edges:
            if level == 0:
                self.edges.append((now, 0))
            return
        if self.edges[-1][1] != level:
            self.edges.append((now, level))

    def tick(self, now: int) -> None:
        self._decode(now)
        self._replay(now)
        idle = not self.edges and not self.out
        if idle and self.device.pending and now - self.last_byte_end > self.GAP_BITS * self.bit:
            self.device.reset_rx()

    # --- host to device -----------------------------------------------------------

    def _level_at(self, when: float) -> int:
        level = 1
        for time, value in self.edges:
            if time <= when:
                level = value
            else:
                break
        return level

    def _decode(self, now: int) -> None:
        while self.edges:
            start = self.edges[0][0]
            bit = self.bit
            if now < start + 10 * bit:
                return
            value = 0
            for index in range(8):
                value |= self._level_at(start + (index + 1.5) * bit) << index
            stop = self._level_at(start + 9.5 * bit)
            end = start + 10 * bit
            later = [edge for edge in self.edges if edge[0] > start + 9.5 * bit]
            self.edges = later if later and later[0][1] == 0 else []
            self.last_byte_end = int(end)
            if not stop:
                self.frame_errors += 1
                self.device.reset_rx()
                continue
            self.frames += 1
            self.bytes_in.append(value)
            reply = self.device.feed(value)
            if reply:
                self._schedule(reply, end + self.device.reply_delay_bits * bit)

    # --- device to host -----------------------------------------------------------

    def _schedule(self, data: bytes, begin: float) -> None:
        bit = self.bit
        when = begin
        events: list[tuple[int, int]] = []
        for byte in data:
            events.append((int(when), 0))
            for index in range(8):
                events.append((int(when + (index + 1) * bit), (byte >> index) & 1))
            events.append((int(when + 9 * bit), 1))
            when += 10 * bit
        self.out = events
        self.bytes_out.extend(data)
        self.edges = []

    def _replay(self, now: int) -> None:
        if not self.out:
            return
        applied = None
        while self.out and self.out[0][0] <= now:
            applied = self.out.pop(0)[1]
            if applied != self.level:
                self.level = applied
                self._drive(applied)
        if not self.out:
            self.last_byte_end = now

    # --- snapshots ----------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "edges": [list(edge) for edge in self.edges],
            "out": [list(edge) for edge in self.out],
            "last_byte_end": self.last_byte_end,
            "frames": self.frames,
            "frame_errors": self.frame_errors,
            "bytes_in": bytes(self.bytes_in),
            "bytes_out": bytes(self.bytes_out),
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.level = int(state["level"])
        self.edges = [(int(t), int(v)) for t, v in state["edges"]]
        self.out = [(int(t), int(v)) for t, v in state["out"]]
        self.last_byte_end = int(state["last_byte_end"])
        self.frames = int(state["frames"])
        self.frame_errors = int(state["frame_errors"])
        self.bytes_in = bytearray(state["bytes_in"])
        self.bytes_out = bytearray(state["bytes_out"])
        self._drive(self.level)
