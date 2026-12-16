# SPDX-License-Identifier: MIT
"""A Modbus RTU master on an RS485 bus, in virtual time.

``rehost.modbus`` builds and checks single frames. This module is the host
side of a conversation: a master that sits on an :class:`~rehost.devices.rs485.Rs485Bus`
next to the emulated firmware, waits out the 3.5-character silence, sends
requests, collects the reply, and parses it (or notes an exception, a bad CRC,
a wrong unit, or a timeout).

Function codes: 01 read coils, 02 read discrete inputs, 03 read holding
registers, 04 read input registers, 05 write single coil, 06 write single
register, 0F (15) write multiple coils, 10 (16) write multiple registers.

Time is the bus's virtual cycle count, so a request goes out when the bus has
been quiet for 3.5 characters (at least 1.75 ms above 19200 baud, per the Modbus
over serial line guide) and a reply is complete when the line is quiet again.
Nothing here sleeps.

Use from a test::

    bus = machine.peripheral("usart1").rs485.bus
    master = ModbusMaster(bus, stop_machine=machine)     # stops the run when idle
    txn = master.read_holding_registers(1, 0, 4)
    machine.run()
    assert txn.values == [...]

Use from a real tool: :class:`PtyBridge` puts the same bus on a pseudo-terminal
so ``mbpoll`` or pymodbus can talk to the emulated firmware, and
``python -m rehost.modbus_master`` runs a machine with that bridge.
"""

from __future__ import annotations

import logging
import os
import select
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rehost.devices.rs485 import BusChar, Rs485Bus
from rehost.errors import ModbusError
from rehost.modbus import ModbusFrame, crc16, parse_frame

logger = logging.getLogger("rehost.modbus")

FC_READ_COILS = 0x01
FC_READ_DISCRETE = 0x02
FC_READ_HOLDING = 0x03
FC_READ_INPUT = 0x04
FC_WRITE_COIL = 0x05
FC_WRITE_REGISTER = 0x06
FC_WRITE_COILS = 0x0F
FC_WRITE_REGISTERS = 0x10

EXCEPTION_NAMES = {
    1: "illegal function",
    2: "illegal data address",
    3: "illegal data value",
    4: "server device failure",
    5: "acknowledge",
    6: "server device busy",
    8: "memory parity error",
    10: "gateway path unavailable",
    11: "gateway target failed to respond",
}

_MAX_BITS_READ = 2000
_MAX_REGS_READ = 125
_MAX_BITS_WRITE = 1968
_MAX_REGS_WRITE = 123


# --- frame builders ----------------------------------------------------------


def with_crc(body: bytes) -> bytes:
    crc = crc16(body)
    return body + bytes((crc & 0xFF, crc >> 8))


def _check(value: int, low: int, high: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ModbusError(f"{what} must be an integer {low}..{high}")
    return value


def _head(unit: int, function: int, address: int) -> bytes:
    _check(unit, 0, 247, "unit")
    _check(address, 0, 0xFFFF, "address")
    return bytes((unit, function)) + address.to_bytes(2, "big")


def _read(function: int, limit: int):
    def build(unit: int, address: int, count: int) -> bytes:
        _check(count, 1, limit, "count")
        return with_crc(_head(unit, function, address) + count.to_bytes(2, "big"))

    return build


read_coils = _read(FC_READ_COILS, _MAX_BITS_READ)
read_discrete_inputs = _read(FC_READ_DISCRETE, _MAX_BITS_READ)
read_holding_registers = _read(FC_READ_HOLDING, _MAX_REGS_READ)
read_input_registers = _read(FC_READ_INPUT, _MAX_REGS_READ)


def write_single_coil(unit: int, address: int, value: bool) -> bytes:
    return with_crc(_head(unit, FC_WRITE_COIL, address) + (b"\xff\x00" if value else b"\x00\x00"))


def write_single_register(unit: int, address: int, value: int) -> bytes:
    _check(value, 0, 0xFFFF, "value")
    return with_crc(_head(unit, FC_WRITE_REGISTER, address) + value.to_bytes(2, "big"))


def write_multiple_coils(unit: int, address: int, values: list[bool]) -> bytes:
    _check(len(values), 1, _MAX_BITS_WRITE, "coil count")
    packed = bytearray((len(values) + 7) // 8)
    for index, value in enumerate(values):
        if value:
            packed[index // 8] |= 1 << (index % 8)
    body = _head(unit, FC_WRITE_COILS, address) + len(values).to_bytes(2, "big") + bytes((len(packed),)) + packed
    return with_crc(body)


def write_multiple_registers(unit: int, address: int, values: list[int]) -> bytes:
    _check(len(values), 1, _MAX_REGS_WRITE, "register count")
    for value in values:
        _check(value, 0, 0xFFFF, "register value")
    data = b"".join(value.to_bytes(2, "big") for value in values)
    body = _head(unit, FC_WRITE_REGISTERS, address) + len(values).to_bytes(2, "big") + bytes((len(data),)) + data
    return with_crc(body)


# --- reply decoding ----------------------------------------------------------


def expected_reply_length(request: bytes) -> int | None:
    """Total bytes of the normal reply to ``request`` (CRC included), or None when it depends on the data."""
    function = request[1]
    if function in (FC_READ_COILS, FC_READ_DISCRETE):
        count = int.from_bytes(request[4:6], "big")
        return 5 + (count + 7) // 8
    if function in (FC_READ_HOLDING, FC_READ_INPUT):
        return 5 + 2 * int.from_bytes(request[4:6], "big")
    if function in (FC_WRITE_COIL, FC_WRITE_REGISTER, FC_WRITE_COILS, FC_WRITE_REGISTERS):
        return 8
    return None


def decode_reply(request: bytes, reply: ModbusFrame) -> tuple[list[Any] | None, str | None]:
    """Values (bits as bool, registers as int) and an error text, from a CRC-checked reply to ``request``."""
    function = request[1]
    if reply.slave != request[0]:
        return None, f"reply from unit {reply.slave}, asked unit {request[0]}"
    if reply.function == function | 0x80:
        if len(reply.pdu) != 1:
            return None, "exception reply is not 5 bytes"
        return None, None
    if reply.function != function:
        return None, f"reply function {reply.function:#04x}, asked {function:#04x}"
    pdu = reply.pdu
    if function in (FC_READ_COILS, FC_READ_DISCRETE):
        count = int.from_bytes(request[4:6], "big")
        if not pdu or pdu[0] != len(pdu) - 1 or pdu[0] != (count + 7) // 8:
            return None, "bad byte count in coil reply"
        return [bool(pdu[1 + index // 8] >> (index % 8) & 1) for index in range(count)], None
    if function in (FC_READ_HOLDING, FC_READ_INPUT):
        count = int.from_bytes(request[4:6], "big")
        if not pdu or pdu[0] != len(pdu) - 1 or pdu[0] != 2 * count:
            return None, "bad byte count in register reply"
        return [int.from_bytes(pdu[1 + i : 3 + i], "big") for i in range(0, pdu[0], 2)], None
    if function in (FC_WRITE_COIL, FC_WRITE_REGISTER, FC_WRITE_COILS, FC_WRITE_REGISTERS):
        if pdu != request[2:6]:
            return None, "write reply does not echo the request"
        if function == FC_WRITE_COIL:
            return [request[4] == 0xFF], None
        if function == FC_WRITE_REGISTER:
            return [int.from_bytes(request[4:6], "big")], None
        return [int.from_bytes(request[4:6], "big")], None
    return list(pdu), None


# --- transactions ------------------------------------------------------------


@dataclass
class Transaction:
    """One request and what came back."""

    request: bytes
    label: str = ""
    state: str = "queued"  # queued, sent, done, failed
    sent_at: int | None = None  # bus cycles at the first request bit
    done_at: int | None = None
    reply_raw: bytes = b""
    reply: ModbusFrame | None = None
    values: list[Any] | None = None
    exception_code: int | None = None
    error: str | None = None  # timeout, bad crc, ...
    callbacks: list[Callable[[Transaction], None]] = field(default_factory=list)

    @property
    def unit(self) -> int:
        return self.request[0]

    @property
    def function(self) -> int:
        return self.request[1]

    @property
    def broadcast(self) -> bool:
        return self.unit == 0

    @property
    def done(self) -> bool:
        return self.state in ("done", "failed")

    @property
    def ok(self) -> bool:
        return self.state == "done" and self.error is None and self.exception_code is None

    @property
    def exception(self) -> str | None:
        if self.exception_code is None:
            return None
        return EXCEPTION_NAMES.get(self.exception_code, f"exception {self.exception_code}")

    def __str__(self) -> str:
        head = f"unit {self.unit} fc {self.function:#04x} {self.label}".rstrip()
        if self.error:
            return f"{head}: {self.error}"
        if self.exception_code is not None:
            return f"{head}: exception {self.exception_code} ({self.exception})"
        if self.state != "done":
            return f"{head}: {self.state}"
        return f"{head}: {self.values}" if self.values is not None else f"{head}: ok"


class ModbusMaster:
    """A Modbus RTU master attached to a bus. Requests queue and go out one at a time."""

    name = "modbus-master"

    def __init__(
        self,
        bus: Rs485Bus,
        *,
        timeout: float = 0.5,
        broadcast_wait: float = 0.05,
        turnaround: float = 0.0,
        start_delay: float = 0.0,
        stop_machine: Any = None,
    ) -> None:
        """Times are virtual seconds: ``timeout`` for a reply, ``broadcast_wait`` after a broadcast, ``turnaround``
        between transactions, ``start_delay`` before the first request (firmware boot). ``stop_machine`` ends the
        run when everything queued has been answered."""
        self.bus = bus
        self.timeout = timeout
        self.broadcast_wait = broadcast_wait
        self.turnaround = turnaround
        self.stop_machine = stop_machine
        self.queue: list[Transaction] = []
        self.history: list[Transaction] = []
        self.active: Transaction | None = None
        self.stray = bytearray()  # bytes that arrived with no request outstanding
        self.log: list[str] = []
        self.on_idle: Callable[[], None] | None = None
        self._rx = bytearray()
        self._last_rx_end = 0
        self._tx_end = 0
        self._not_before = bus.cycles(start_delay)
        self._idle_reported = True
        bus.attach(self)

    # --- queueing ---------------------------------------------------------------

    def submit(self, request: bytes, *, label: str = "") -> Transaction:
        """Queue a complete RTU frame (CRC included)."""
        if len(request) < 4 or crc16(request[:-2]) != int.from_bytes(request[-2:], "little"):
            raise ModbusError("request frame needs a valid CRC; build it with modbus_master.with_crc")
        txn = Transaction(bytes(request), label=label)
        self.queue.append(txn)
        self._idle_reported = False
        return txn

    def read_coils(self, unit: int, address: int, count: int) -> Transaction:
        return self.submit(read_coils(unit, address, count), label=f"read coils {address}+{count}")

    def read_discrete_inputs(self, unit: int, address: int, count: int) -> Transaction:
        return self.submit(read_discrete_inputs(unit, address, count), label=f"read inputs {address}+{count}")

    def read_holding_registers(self, unit: int, address: int, count: int) -> Transaction:
        return self.submit(read_holding_registers(unit, address, count), label=f"read holding {address}+{count}")

    def read_input_registers(self, unit: int, address: int, count: int) -> Transaction:
        return self.submit(read_input_registers(unit, address, count), label=f"read input regs {address}+{count}")

    def write_single_coil(self, unit: int, address: int, value: bool) -> Transaction:
        return self.submit(write_single_coil(unit, address, value), label=f"write coil {address}={int(value)}")

    def write_single_register(self, unit: int, address: int, value: int) -> Transaction:
        return self.submit(write_single_register(unit, address, value), label=f"write reg {address}={value}")

    def write_multiple_coils(self, unit: int, address: int, values: list[bool]) -> Transaction:
        return self.submit(write_multiple_coils(unit, address, values), label=f"write coils {address}+{len(values)}")

    def write_multiple_registers(self, unit: int, address: int, values: list[int]) -> Transaction:
        return self.submit(write_multiple_registers(unit, address, values), label=f"write regs {address}+{len(values)}")

    @property
    def idle(self) -> bool:
        return self.active is None and not self.queue

    # --- bus node ---------------------------------------------------------------

    def on_char(self, char: BusChar, bus: Rs485Bus) -> None:
        if char.source is self:
            return
        if self.active is None or self.active.state != "sent":
            self.stray.append(char.byte)
            return
        self._rx.append(char.byte)
        self._last_rx_end = char.end

    def on_tick(self, now: int, bus: Rs485Bus) -> None:
        txn = self.active
        if txn is None:
            if self.queue and now >= self._not_before and bus.is_quiet():
                self._send(self.queue.pop(0), now)
            elif not self.queue and not self._idle_reported:
                self._idle_reported = True
                if self.on_idle is not None:
                    self.on_idle()
                if self.stop_machine is not None:
                    self.stop_machine.request_stop("halted", "modbus master idle")
            return
        if txn.broadcast:
            if now >= self._tx_end + bus.cycles(self.broadcast_wait):
                self._finish(txn, now)
            return
        silence = bus.silence_cycles()
        if self._rx and not bus.pending and now - self._last_rx_end >= silence:
            self._complete(txn, now)
        elif not self._rx and now >= self._tx_end + bus.cycles(self.timeout):
            txn.error = "timeout"
            self._finish(txn, now)

    def next_cycles(self, bus: Rs485Bus) -> int | None:
        """Cycles until this master must run, or None once it has gone idle.

        The USART link uses this so a quiet wait is one deadline, not a
        Python call on every guest block. ``0`` is the one extra tick that
        reports idle after the last transaction.
        """
        now = bus.now
        txn = self.active
        if txn is None:
            if self.queue:
                quiet = 0 if bus.is_quiet() else max(bus.last_end + bus.silence_cycles() - now, 0)
                delay = max(self._not_before - now, 0)
                return max(quiet, delay)
            if not self._idle_reported:
                return 0
            return None
        if txn.broadcast:
            return max(self._tx_end + bus.cycles(self.broadcast_wait) - now, 0)
        if bus.pending:
            return max(bus.pending[0].end - now, 0)
        if self._rx:
            return max(self._last_rx_end + bus.silence_cycles() - now, 0)
        return max(self._tx_end + bus.cycles(self.timeout) - now, 0)

    # --- internals --------------------------------------------------------------

    def _send(self, txn: Transaction, now: int) -> None:
        chars = self.bus.transmit(self, txn.request, start=now)
        txn.sent_at = chars[0].start
        txn.state = "sent"
        self._tx_end = chars[-1].end
        self._rx = bytearray()
        self.active = txn
        self._note(txn.sent_at, f"-> {txn.request.hex(' ')}  ({txn.label})")

    def _complete(self, txn: Transaction, now: int) -> None:
        raw = bytes(self._rx)
        txn.reply_raw = raw
        try:
            reply = parse_frame(raw)
        except ModbusError as exc:
            txn.error = str(exc)
            self._finish(txn, now)
            return
        txn.reply = reply
        values, problem = decode_reply(txn.request, reply)
        if reply.exception and problem is None:
            txn.exception_code = reply.pdu[0]
        elif problem is not None:
            txn.error = problem
        else:
            txn.values = values
            expected = expected_reply_length(txn.request)
            if expected is not None and len(raw) != expected:
                txn.error = f"reply is {len(raw)} bytes, expected {expected}"
        self._finish(txn, now)

    def _finish(self, txn: Transaction, now: int) -> None:
        txn.done_at = now
        txn.state = "failed" if txn.error else "done"
        self._note(
            txn.done_at,
            f"<- {txn.reply_raw.hex(' ') or '(nothing)'}  {txn}",
        )
        self.history.append(txn)
        self.active = None
        self._not_before = now + self.bus.cycles(self.turnaround)
        for callback in txn.callbacks:
            callback(txn)

    def _note(self, cycles: int, text: str) -> None:
        line = f"[{self.bus.seconds(cycles) * 1000:10.3f} ms] {text}"
        self.log.append(line)
        logger.info(line)


# --- PTY bridge --------------------------------------------------------------


class PtyBridge:
    """Expose an RS485 bus on a pseudo-terminal so a real Modbus tool can be the master.

    A tool such as ``mbpoll -m rtu -b 9600 -P none -a 1 -r 1 -c 4 <path>`` or a
    pymodbus ``ModbusSerialClient`` opens ``path``. Bytes it writes become one
    frame on the bus (sent after the 3.5-character silence); bytes the firmware
    puts on the bus come back to the tool as one frame once the line is quiet.
    The tool's baud, parity and stop-bit settings are ignored: the bus has its
    own rate (``baud`` / ``format`` of the ``uart_rs485`` device).
    """

    name = "pty-bridge"

    def __init__(
        self,
        bus: Rs485Bus,
        *,
        link: str | None = None,
        frame_wait: float = 0.003,
        poll_cycles: int | None = None,
        start_delay: float = 0.0,
    ):
        import pty
        import termios
        import tty

        self.bus = bus
        self.frame_wait = frame_wait
        self._poll_cycles = poll_cycles
        self._not_before = bus.cycles(start_delay)  # virtual time before which the tool's bytes are held
        self._master_fd, slave_fd = pty.openpty()
        tty.setraw(slave_fd, termios.TCSANOW)
        self.path = os.ttyname(slave_fd)
        self._slave_fd = slave_fd  # held open so the tool can come and go
        self.link = link
        if link:
            try:
                os.unlink(link)
            except FileNotFoundError:
                pass
            os.symlink(self.path, link)
        os.set_blocking(self._master_fd, False)
        self._out = bytearray()  # tool -> bus, waiting for a quiet moment
        self._out_wall = 0.0
        self._rx = bytearray()  # bus -> tool
        self._last_rx_end = 0
        self._next_poll = 0
        self.frames_in = 0
        self.frames_out = 0
        bus.attach(self)

    def close(self) -> None:
        for fd in (self._master_fd, self._slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        if self.link:
            try:
                os.unlink(self.link)
            except OSError:
                pass

    def on_char(self, char: BusChar, bus: Rs485Bus) -> None:
        if char.source is self:
            return
        self._rx.append(char.byte)
        self._last_rx_end = char.end

    def on_tick(self, now: int, bus: Rs485Bus) -> None:
        poll = self._poll_cycles or max(bus.hz // 2000, 1)
        if now >= self._next_poll:
            self._next_poll = now + poll
            self._read_tool()
        if self._rx and not bus.pending and now - self._last_rx_end >= bus.silence_cycles():
            os.write(self._master_fd, bytes(self._rx))
            self._rx.clear()
            self.frames_out += 1
        if self._out and now >= self._not_before and time.monotonic() - self._out_wall >= self.frame_wait and bus.is_quiet():
            bus.transmit(self, bytes(self._out), start=now)
            self._out.clear()
            self.frames_in += 1

    def next_cycles(self, bus: Rs485Bus) -> int | None:
        """Cycles until the tool fd should be polled or a held frame can move."""
        now = bus.now
        poll = self._poll_cycles or max(bus.hz // 2000, 1)
        waits = [max(self._next_poll - now, 0)]
        if self._rx and not bus.pending:
            waits.append(max(self._last_rx_end + bus.silence_cycles() - now, 0))
        if self._out and now >= self._not_before and bus.is_quiet():
            if time.monotonic() - self._out_wall >= self.frame_wait:
                waits.append(0)
            else:
                waits.append(poll)
        return min(waits)

    def _read_tool(self) -> None:
        ready, _, _ = select.select([self._master_fd], [], [], 0)
        if not ready:
            return
        try:
            data = os.read(self._master_fd, 4096)
        except (BlockingIOError, OSError):
            return
        if data:
            self._out.extend(data)
            self._out_wall = time.monotonic()


def main(argv: list[str] | None = None) -> int:
    """``python -m rehost.modbus_master``: run a machine with its RS485 bus on a PTY or a scripted master."""
    import argparse

    from rehost.machine import Machine

    parser = argparse.ArgumentParser(
        prog="rehost.modbus_master",
        description="Run firmware with its RS485 bus attached to a PTY (for mbpoll, pymodbus) or a scripted master.",
    )
    parser.add_argument("-c", "--config", required=True, help="Machine YAML with a uart_rs485 device")
    parser.add_argument("-f", "--firmware", required=True, help="Firmware image (raw bin, ELF, or hex)")
    parser.add_argument("--uart", help="USART with the RS485 transceiver (default: the only one)")
    parser.add_argument("--pty-link", help="Also create this symlink to the PTY, e.g. /tmp/jig-rs485")
    parser.add_argument("--read-holding", action="append", default=[], metavar="UNIT:ADDR:COUNT")
    parser.add_argument("--read-coils", action="append", default=[], metavar="UNIT:ADDR:COUNT")
    parser.add_argument("--write-register", action="append", default=[], metavar="UNIT:ADDR:VALUE")
    parser.add_argument("--write-coil", action="append", default=[], metavar="UNIT:ADDR:0|1")
    parser.add_argument("--start-delay-ms", type=float, default=10.0, help="Virtual ms to let the firmware boot before the first request (default 10)")
    parser.add_argument("--reply-timeout-ms", type=float, default=100.0, help="Virtual ms to wait for a reply (default 100)")
    parser.add_argument("--timeout-ms", type=int, help="Wall-clock run limit (default: machine file)")
    args = parser.parse_args(argv)

    machine = Machine.from_path(args.config)
    machine.load_image(Path(args.firmware).read_bytes())
    if args.timeout_ms is not None:
        machine.config.run.timeout_ms = args.timeout_ms
    uart = _find_rs485_uart(machine, args.uart)
    bus = uart.rs485.bus
    scripted = any((args.read_holding, args.read_coils, args.write_register, args.write_coil))
    bridge = None
    master = None
    if scripted:
        master = ModbusMaster(
            bus,
            start_delay=args.start_delay_ms / 1000,
            timeout=args.reply_timeout_ms / 1000,
            stop_machine=machine,
        )
        for spec in args.read_holding:
            master.read_holding_registers(*_triple(spec))
        for spec in args.read_coils:
            master.read_coils(*_triple(spec))
        for spec in args.write_register:
            master.write_single_register(*_triple(spec))
        for spec in args.write_coil:
            unit, address, value = _triple(spec)
            master.write_single_coil(unit, address, bool(value))
    else:
        bridge = PtyBridge(bus, link=args.pty_link, start_delay=args.start_delay_ms / 1000)
        print(f"RS485 bus on {bridge.path}" + (f" (also {args.pty_link})" if args.pty_link else ""), flush=True)
    try:
        result = machine.run()
    finally:
        if bridge is not None:
            bridge.close()
        close = getattr(machine.backend, "close", None)
        if close is not None:
            close()
    if master is not None:
        print("\n".join(master.log))
        print(f"run: {result.status} {result.detail}")
        return 0 if all(t.ok for t in master.history) and not master.queue else 1
    print(f"run: {result.status} {result.detail}")
    return 0


def _find_rs485_uart(machine: Any, name: str | None) -> Any:
    from rehost.peripherals.uart import Uart

    found = [p for p in machine.peripherals if isinstance(p, Uart) and p.rs485 is not None]
    if name:
        found = [p for p in found if p.name == name]
    if len(found) != 1:
        raise ModbusError(f"expected one USART with a uart_rs485 device, found {len(found)}; pass --uart")
    return found[0]


def _triple(text: str) -> tuple[int, int, int]:
    try:
        unit, address, value = (int(part, 0) for part in text.split(":"))
    except ValueError as exc:
        raise ModbusError(f"{text!r} must look like UNIT:ADDR:VALUE") from exc
    return unit, address, value


if __name__ == "__main__":
    raise SystemExit(main())
