# SPDX-License-Identifier: MIT
"""RS485 half-duplex bus and the transceiver that joins a USART to it.

Two pieces, both generic:

``Rs485Bus``
    The shared differential pair, counted in virtual CPU cycles. Characters go
    on it with a start and an end time. One source talking at a time is the
    normal case; two sources overlapping corrupt each other and both are lost
    (counted as collisions). The bus also keeps a log of frames, cut wherever
    the line is quiet for 3.5 character times. Host-side nodes (a Modbus
    master, a PTY bridge) attach with :meth:`Rs485Bus.attach`.

``Rs485Transceiver``
    The MAX485 / SP3485 style chip between a USART and the pair. It hangs off a
    ``uart`` plugin, so a board file declares it as a ``devices:`` entry of kind
    ``uart_rs485``. It does three things a bare UART stub does not:

    * Transmit is paced by the baud rate. Each byte the firmware writes takes
      ``bits_per_char / baud`` of virtual time to shift out, TXE is set when the
      byte moves from the data register to the shifter, and TC only when the
      last bit is out. Firmware that drops DE before TC (a classic RS485 bug)
      therefore truncates its own last byte here, as it does on hardware.
    * A byte only reaches the bus while DE is asserted. The DE pin is a GPIO of
      the chip (``de: PA14``). Bytes written with DE low are lost and counted.
    * Receive is gated by RE. With ``re: tied`` (DE and /RE wired together, the
      usual board) the receiver is off while DE is high, so there is no echo.
      With a separate ``re`` pin it follows that pin (``re_active_low`` by
      default). With no ``re`` the receiver is always on and the firmware hears
      its own bytes, as with /RE tied to ground.

The baud rate is read from the USART's BRR and the bus clock (``baud: auto``,
the default), or fixed with ``baud: 9600``. The character length comes from
CR1.M and CR2.STOP the same way, so a firmware that picks 8E1 gets 11-bit
characters. A transceiver whose baud differs from the bus by more than 3 %
sees only noise, which is counted as framing errors.

Not modeled: parity and noise errors on the wire, bus termination and
biasing, propagation delay, and the transceiver's enable turn-on time.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from rehost.errors import ConfigError

CYCLES_TOLERANCE = 0.03  # allowed relative baud error between a node and the bus
SILENCE_CHARS = 3.5  # Modbus RTU inter-frame silence, in character times


@dataclass
class BusChar:
    """One character on the wire, from ``start`` to ``end`` (virtual cycles)."""

    byte: int
    start: int
    end: int
    source: Any
    valid: bool = True
    collided: bool = False


@dataclass
class BusFrame:
    """Characters from one run on the bus, cut at 3.5 characters of silence."""

    source: Any
    start: int
    end: int
    data: bytes

    @property
    def source_name(self) -> str:
        return str(getattr(self.source, "name", self.source))


class BusNode(Protocol):
    name: str

    def on_char(self, char: BusChar, bus: Rs485Bus) -> None: ...
    def on_tick(self, now: int, bus: Rs485Bus) -> None: ...


class Rs485Bus:
    """The pair. ``hz`` is virtual cycles per second, ``baud`` and ``bits`` set the character time."""

    def __init__(
        self,
        *,
        baud: int = 9600,
        bits_per_char: int = 11,
        hz: Callable[[], int] | int = 16_000_000,
        name: str = "rs485",
        silence_floor: float = 0.00175,
    ) -> None:
        if baud < 1 or bits_per_char < 8:
            raise ConfigError(f"{name}: baud must be positive and a character is at least 8 bits")
        self.name = name
        self.silence_floor = silence_floor  # seconds; the Modbus guide fixes 1.75 ms above 19200 baud. 0 disables it.
        self.baud = int(baud)
        self.bits_per_char = int(bits_per_char)
        self._hz = hz if callable(hz) else (lambda: int(hz))
        self.nodes: list[BusNode] = []
        self.now = 0
        self.pending: list[BusChar] = []  # chars whose end is still in the future, in end order
        self.recent: list[BusChar] = []  # delivered chars, kept for overlap checks
        self.frames: list[BusFrame] = []
        self._open: BusFrame | None = None
        self.last_end = 0  # end of the last char scheduled, from any source
        self.chars_delivered = 0
        self.collisions = 0

    # --- timing -----------------------------------------------------------------

    @property
    def hz(self) -> int:
        return max(int(self._hz()), 1)

    @property
    def char_cycles(self) -> int:
        """Cycles one character occupies at the bus baud."""
        return max(round(self.bits_per_char * self.hz / self.baud), 1)

    def silence_cycles(self, chars: float = SILENCE_CHARS) -> int:
        """The Modbus RTU inter-frame silence, 3.5 characters (at least 1.75 ms above 19200 baud)."""
        cycles = round(chars * self.char_cycles)
        if self.baud > 19200:
            cycles = max(cycles, round(self.silence_floor * self.hz))
        return cycles

    def seconds(self, cycles: int) -> float:
        return cycles / self.hz

    def cycles(self, seconds: float) -> int:
        return round(seconds * self.hz)

    # --- nodes and traffic ------------------------------------------------------

    def attach(self, node: BusNode) -> BusNode:
        if node not in self.nodes:
            self.nodes.append(node)
        return node

    def transmit(self, source: Any, data: bytes, *, start: int | None = None) -> list[BusChar]:
        """Put ``data`` on the wire back to back from ``start`` (default: now). Returns the characters."""
        when = max(self.now if start is None else int(start), 0)
        out: list[BusChar] = []
        for byte in data:
            char = self.begin_char(source, byte, when)
            out.append(char)
            when = char.end
        return out

    def begin_char(self, source: Any, byte: int, start: int, end: int | None = None) -> BusChar:
        """One character from ``start``. The caller may clear ``valid`` before it ends (a truncated byte)."""
        char = BusChar(byte & 0xFF, int(start), int(end) if end is not None else int(start) + self.char_cycles, source)
        self.pending.append(char)
        self.pending.sort(key=lambda item: item.end)
        self.last_end = max(self.last_end, char.end)
        return char

    def advance(self, now: int) -> None:
        """Deliver every character that has ended by ``now``, then tick the nodes."""
        self.now = max(self.now, now)
        while self.pending and self.pending[0].end <= self.now:
            self._deliver(self.pending.pop(0))
        for node in list(self.nodes):
            node.on_tick(self.now, self)
        self._close_frame_if_quiet()

    def idle_since(self) -> int:
        """Cycles since the last activity on the bus (0 while a character is in flight)."""
        return max(self.now - self.last_end, 0)

    def is_quiet(self, chars: float = SILENCE_CHARS) -> bool:
        return not self.pending and self.idle_since() >= self.silence_cycles(chars)

    # --- internals --------------------------------------------------------------

    def _deliver(self, char: BusChar) -> None:
        self.recent = [item for item in self.recent if item.end > char.start - self.char_cycles]
        for other in self.recent:
            if other.source is not char.source and other.start < char.end and char.start < other.end:
                other.collided = char.collided = True
        for other in self.pending:  # a char that starts before this one ends overlaps it too
            if other.source is not char.source and other.start < char.end:
                other.collided = char.collided = True
        self.recent.append(char)
        if char.collided:
            self.collisions += 1
            char.valid = False
        if not char.valid:
            return
        self.chars_delivered += 1
        self._log_char(char)
        for node in list(self.nodes):
            node.on_char(char, self)

    def _log_char(self, char: BusChar) -> None:
        gap = self.silence_cycles()
        frame = self._open
        if frame is not None and (frame.source is not char.source or char.start - frame.end >= gap):
            self.frames.append(frame)
            frame = None
        if frame is None:
            self._open = BusFrame(char.source, char.start, char.end, bytes([char.byte]))
        else:
            frame.end = char.end
            frame.data += bytes([char.byte])

    def _close_frame_if_quiet(self) -> None:
        frame = self._open
        if frame is not None and not self.pending and self.now - frame.end >= self.silence_cycles():
            self.frames.append(frame)
            self._open = None

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "now": self.now,
            "last_end": self.last_end,
            "chars_delivered": self.chars_delivered,
            "collisions": self.collisions,
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.now = int(state["now"])
        self.last_end = int(state["last_end"])
        self.chars_delivered = int(state["chars_delivered"])
        self.collisions = int(state["collisions"])
        self.pending = []
        self.recent = []
        self._open = None


def parse_pin(value: Any, what: str) -> tuple[str, int]:
    """``("a", 14)`` from ``{"port": "a", "pin": 14}`` (the form the config loader produces)."""
    if isinstance(value, dict) and "port" in value and "pin" in value:
        return str(value["port"]).lower(), int(value["pin"])
    raise ConfigError(f"{what} must be a GPIO pin")


@dataclass
class Rs485Stats:
    tx_chars: int = 0
    tx_blocked: int = 0  # written while DE was low
    tx_truncated: int = 0  # DE dropped before the last bit shifted out
    tx_overwritten: int = 0  # firmware wrote DR while the previous byte was still held
    rx_chars: int = 0
    rx_gated: int = 0  # arrived while the receiver was disabled
    framing_errors: int = 0  # baud mismatch with the bus
    rx_overrun: int = 0
    events: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return (
            f"tx {self.tx_chars} (blocked {self.tx_blocked}, truncated {self.tx_truncated}) "
            f"rx {self.rx_chars} (gated {self.rx_gated}, framing {self.framing_errors})"
        )


class Rs485Transceiver:
    """The DE/RE transceiver on one USART. Lives in ``uart.serial_devices`` (see ``Uart``)."""

    paces_tx = True

    def __init__(
        self,
        *,
        name: str = "rs485",
        de: tuple[str, int] | None = None,
        de_active_high: bool = True,
        re: tuple[str, int] | str | None = None,
        re_active_low: bool = True,
        baud: int | str = "auto",
        bits: int | str = "auto",
        pclk: str = "pclk1",
        bus: Rs485Bus | None = None,
        cpu_hz: int | None = None,
    ) -> None:
        self.name = name
        self.device = self  # debug_lines reads link.device.name and .stats
        self.de = de
        self.de_active_high = de_active_high
        self.re = re
        self.re_active_low = re_active_low
        self.baud_cfg = baud
        self.bits_cfg = bits
        self.pclk = pclk
        self.cpu_hz_fixed = cpu_hz
        self.bus = bus if bus is not None else Rs485Bus(name=name, hz=lambda: self.hz)
        self.bus.attach(self)
        self.stats = Rs485Stats()
        self.now = 0
        self._uart: Any = None
        self._rcc: Any = None
        self._cpu_hz_fn: Callable[[], int] | None = None
        self._de_level: int | None = None
        self._re_level: int | None = None
        self._shifting: BusChar | None = None
        self._shift_end = 0
        self._hold: int | None = None
        self.last_tx_end = 0
        self._hz_cache = 0
        self._hz_age = 0

    # --- wiring -----------------------------------------------------------------

    @property
    def stats_text(self) -> str:
        return str(self.stats)

    def bind_uart(self, uart: Any) -> None:
        self._uart = uart
        if (self.baud_cfg == "auto" or self.bits_cfg == "auto") and uart.cr1_offset is None:
            raise ConfigError(f"{self.name}: baud/bits auto need a USART with cr1_offset, or set baud and bits")

    def bind_clock(self, cpu_hz: Callable[[], int]) -> None:
        self._cpu_hz_fn = cpu_hz

    def bind_peripherals(self, by_name: dict[str, Any]) -> None:
        self._rcc = by_name.get("rcc")
        for what, pin, handler in (("de", self.de, self._on_de), ("re", self.re, self._on_re)):
            if pin is None or pin == "tied":
                continue
            gpio = by_name.get(f"gpio{pin[0]}")
            if gpio is None or not hasattr(gpio, "watch"):
                raise ConfigError(f"{self.name}: no GPIO port {pin[0].upper()} for {what}")
            level = gpio.watch(pin[1], handler)
            handler(level)

    @property
    def hz(self) -> int:
        """Virtual cycles per second. Re-read from the machine now and then, not on every access (it is a scan)."""
        if self.cpu_hz_fixed:
            return self.cpu_hz_fixed
        if self._hz_age <= 0 or self._hz_cache == 0:
            if self._cpu_hz_fn is not None:
                self._hz_cache = int(self._cpu_hz_fn())
            elif self._rcc is not None:
                self._hz_cache = int(self._rcc.cpu_hz())
            else:
                self._hz_cache = 16_000_000
            self._hz_age = 256
        return self._hz_cache

    # --- pins -------------------------------------------------------------------

    def _on_de(self, level: int) -> None:
        was = self.de_asserted
        self._de_level = level
        if (
            was
            and not self.de_asserted
            and self._shifting is not None
            and self.now < self._shift_end
            and self._shifting.valid
        ):
            # Driver off mid-character: the byte on the wire is cut short and lost.
            self._shifting.valid = False
            self.stats.tx_truncated += 1

    def _on_re(self, level: int) -> None:
        self._re_level = level

    @property
    def de_asserted(self) -> bool:
        if self.de is None:
            return True  # no DE pin: the driver is always on (an auto-direction module)
        if self._de_level is None:
            return False
        return bool(self._de_level) == self.de_active_high

    @property
    def rx_enabled(self) -> bool:
        if self.re == "tied":
            return not self.de_asserted
        if self.re is None:
            return True
        if self._re_level is None:
            return True
        return bool(self._re_level) != self.re_active_low  # /RE low enables the receiver

    # --- USART configuration read-back ------------------------------------------

    def usart_baud(self) -> int | None:
        if self.baud_cfg != "auto":
            return int(self.baud_cfg)
        brr = self._uart._controls.get(0x08, 0) & 0xFFFF
        if brr == 0:
            return None
        rcc = self._rcc
        pclk = int(rcc.clocks.get(self.pclk, rcc.cpu_hz())) if rcc is not None else self.hz
        return max(pclk // brr, 1)

    def usart_bits(self) -> int:
        if self.bits_cfg != "auto":
            return int(self.bits_cfg)
        cr1 = self._uart._controls.get(self._uart.cr1_offset, 0)
        cr2 = self._uart._controls.get(0x10, 0)
        data = 9 if cr1 & (1 << 12) else 8
        stop = {0: 1, 1: 1, 2: 2, 3: 2}[(cr2 >> 12) & 3]
        return 1 + data + stop

    def _cr1_on(self, *bits: int) -> bool:
        """True when every CR1 bit in ``bits`` is set (UE 13, TE 3, RE 2). Fixed-rate links skip the check."""
        if self.baud_cfg != "auto":
            return True
        cr1 = self._uart._controls.get(self._uart.cr1_offset, 0)
        return all(cr1 >> bit & 1 for bit in bits)

    def _baud_matches(self) -> bool:
        baud = self.usart_baud()
        if baud is None:
            return True  # not configured yet: assume the bus rate so a simple test needs no setup
        return abs(baud - self.bus.baud) <= CYCLES_TOLERANCE * self.bus.baud

    def _char_cycles(self) -> int:
        baud = self.usart_baud() or self.bus.baud
        return max(round(self.usart_bits() * self.hz / baud), 1)

    # --- Uart hooks: transmit ---------------------------------------------------

    def on_tx(self, byte: int, uart: Any) -> None:
        """The firmware wrote the data register."""
        if self._shifting is not None or self.now < self._shift_end:
            if self._hold is not None:
                self.stats.tx_overwritten += 1
            self._hold = byte & 0xFF
            uart._txe = False
        else:
            self._start_char(byte & 0xFF, self.now)
        uart._tc = False
        uart._raise_tx_irq()

    def _start_char(self, byte: int, start: int) -> None:
        self.stats.tx_chars += 1
        end = start + self._char_cycles()
        self._shift_end = end
        self._shifting = None
        if not self._cr1_on(13, 3):  # USART or its transmitter is off: nothing leaves the pin
            self.stats.tx_blocked += 1
        elif self.de_asserted and self._baud_matches():
            self._shifting = self.bus.begin_char(self, byte, start, end)
        elif not self.de_asserted:
            self.stats.tx_blocked += 1
        else:
            self.stats.framing_errors += 1
        self.last_tx_end = end

    def tick(self, steps: int, uart: Any) -> None:
        """Advance to the UART's virtual-cycle clock: finish characters, then let the bus run."""
        self.now = uart.cycles
        self._hz_age -= 1
        changed = False
        while self.now >= self._shift_end and (self._shift_end or self._hold is not None):
            if self._hold is not None:
                held, self._hold = self._hold, None
                self._start_char(held, self._shift_end)
                uart._txe = True
                changed = True
                continue
            if self._shift_end:
                self._shift_end = 0
                self._shifting = None
                if not uart._tc:
                    uart._tc = True
                    changed = True
            break
        if changed:
            uart._raise_tx_irq()
        self.bus.advance(self.now)

    # --- bus node: receive ------------------------------------------------------

    def on_char(self, char: BusChar, bus: Rs485Bus) -> None:
        if self._uart is None:
            return
        if not self.rx_enabled or not self._cr1_on(13, 2):
            self.stats.rx_gated += 1
            return
        if char.source is not self and not self._baud_matches():
            self.stats.framing_errors += 1
            return
        if self._uart.rx:
            self.stats.rx_overrun += 1
        self.stats.rx_chars += 1
        self._uart.queue_rx(bytes([char.byte]))

    def on_tick(self, now: int, bus: Rs485Bus) -> None:  # the transceiver is driven by the UART clock
        return

    def next_cycles(self) -> int | None:
        """Cycles from ``now`` until TXE, TC, RX, or a bus node can change.

        ``0`` means the next retired chunk. ``None`` means nothing is in flight,
        so the USART block hook does not call back just to ask again.
        """
        waits: list[int] = []
        if self._shift_end > self.now or self._hold is not None:
            waits.append(max(self._shift_end - self.now, 0))
        bus = self.bus
        if bus.pending:
            waits.append(max(bus.pending[0].end - bus.now, 0))
        for node in bus.nodes:
            if node is self:
                continue
            ask = getattr(node, "next_cycles", None)
            if ask is None:
                # A node we cannot schedule has to be ticked with the chunk.
                return 0
            event = ask(bus)
            if event is not None:
                waits.append(max(int(event), 0))
        if not waits:
            return None
        return min(waits)

    # --- snapshots --------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "now": self.now,
            "shift_end": self._shift_end,
            "hold": self._hold,
            "de_level": self._de_level,
            "re_level": self._re_level,
            "bus": self.bus.snapshot_state(),
            "stats": {key: value for key, value in vars(self.stats).items() if key != "events"},
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.now = int(state["now"])
        self._shift_end = int(state["shift_end"])
        self._hold = state["hold"]
        self._shifting = None
        self._de_level = state.get("de_level")
        self._re_level = state.get("re_level")
        self.bus.restore_state(state["bus"])
        for key, value in state["stats"].items():
            setattr(self.stats, key, int(value))
