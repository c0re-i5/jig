# SPDX-License-Identifier: MIT
"""Byte-oriented UART stub.

Not a 16550, and not a full vendor USART. Firmware that writes the data
register posts the low byte into ``tx``. A read of the data register pops one
byte from ``rx`` or returns 0. The status register reports transmitter-empty
and receiver-ready bits from config. Any other offset is logged and returns
``read_default``, unless it is listed in ``control_offsets`` / ``cr1_offset``.

``data_offset`` and ``status_offset`` are exact byte offsets, not required to
be word-aligned. A Kinetis UART keeps its status at ``0x04`` and its data
register at ``0x07``; a byte access at that offset hits the register. A wider
access hits it only when the access starts at the same offset.

``rx_irq`` (alias ``irq``) is an NVIC external IRQ number. When the RX queue
goes from empty to non-empty, the plugin latches that IRQ through the same
``inject_irq`` path the machine already uses. Omitting the key leaves the line
quiet, including when ``rx`` is preloaded. The latch is edge-triggered unless
``rx_level`` is true: edge mode fires once per burst and again only after the
queue has been emptied, and the handler is expected to drain RX. Level mode
pends again on the next instruction while bytes remain, which is a ready bit
that stays set after a one-byte read. Draining RX does not clear a pending
bit that was already latched; taking the exception or writing ICPR does, as
with any other NVIC line. ``RXNEIE`` is not consulted. A sticky CR1 bit reads
back, and the RX latch stays the one above.

Transmit interrupts need ``cr1_offset``. ``tx_irq`` selects the line; omitted,
it is ``rx_irq``, because an STM32 USART has one vector for RX and TX. The
plugin pends that line on a rising edge of ``TXE && TXEIE`` and, separately,
of ``TC && TCIE``. Clearing the enable drops that edge so a later tick does
not pend. With ``cr1_offset`` or a non-zero ``tx_complete_mask``, status
follows a two-step transmitter paced by the instruction hook: a data write
clears TXE and TC, the next hook sets TXE, and the one after that sets TC.
Maps that set neither key keep the old status word, with ``tx_empty_mask``
set on every read.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from rehost.config import parse_u32
from rehost.errors import ConfigError
from rehost.memory import access_mask
from rehost.nvic import NUM_EXTERNAL
from rehost.peripherals.base import Peripheral, extract_field, insert_field
from rehost.peripherals.registry import register

_TX_IDLE = "idle"
_TX_STAGED = "staged"
_TX_SHIFTING = "shifting"
_TX_PHASES = (_TX_IDLE, _TX_STAGED, _TX_SHIFTING)


@register("uart")
class Uart(Peripheral):
    config_keys = frozenset(
        {
            "read_default",
            "data_offset",
            "status_offset",
            "tx_empty_mask",
            "tx_complete_mask",
            "rx_ready_mask",
            "rx",
            "rx_irq",
            "irq",
            "rx_level",
            "tx_irq",
            "cr1_offset",
            "txeie_mask",
            "tcie_mask",
            "ie_set_offset",
            "ie_clear_offset",
            "control_offsets",
            "rx_data_offset",
            "rx_on_mask",
            "rx_ie_mask",
            "rx_gate",
            "serial_devices",
            "rs485",
        }
    )
    _TX_CAP = 1 << 20

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.data_offset = parse_u32(self.config.get("data_offset", 0), what=f"{self.name} data_offset")
        self.rx_data_offset = parse_u32(
            self.config.get("rx_data_offset", self.data_offset),
            what=f"{self.name} rx_data_offset",
        )
        self.status_offset = parse_u32(
            self.config.get("status_offset", 4), what=f"{self.name} status_offset"
        )
        self.tx_empty_mask = parse_u32(
            self.config.get("tx_empty_mask", 0x80), what=f"{self.name} tx_empty_mask"
        )
        self.tx_complete_mask = parse_u32(
            self.config.get("tx_complete_mask", 0), what=f"{self.name} tx_complete_mask"
        )
        self.rx_ready_mask = parse_u32(
            self.config.get("rx_ready_mask", 0x01), what=f"{self.name} rx_ready_mask"
        )
        if self.data_offset == self.status_offset:
            raise ConfigError(f"{self.name} data_offset and status_offset must differ")
        self._require_offset(self.data_offset, what="data")
        self._require_offset(self.rx_data_offset, what="rx data")
        self._require_offset(self.status_offset, what="status")
        self._rtof = False
        # STM32 IDLE: the line went quiet after received data. A status read
        # followed by a data read clears it on v1, ICR.IDLECF on v2.
        self._idle = False
        self._idle_seen = False
        self.rx_irq = _parse_rx_irq(self.name, self.config)
        rx_level = self.config.get("rx_level", False)
        if not isinstance(rx_level, bool):
            raise ConfigError(f"{self.name} rx_level must be true or false")
        self.rx_level = rx_level
        self.cr1_offset = _parse_cr1_offset(self.name, self.config)
        self.ie_set_offset = _parse_optional_offset(
            self.name, self.config, "ie_set_offset", self.size
        )
        self.ie_clear_offset = _parse_optional_offset(
            self.name, self.config, "ie_clear_offset", self.size
        )
        self.txeie_mask = _parse_enable_mask(
            self.name, self.config, "txeie_mask", self.cr1_offset, 0x80
        )
        self.tcie_mask = _parse_enable_mask(
            self.name, self.config, "tcie_mask", self.cr1_offset, 0x40
        )
        self._controls = _parse_control_offsets(
            self.name,
            self.config,
            cr1_offset=self.cr1_offset,
            size=self.size,
            data_offset=self.data_offset,
            status_offset=self.status_offset,
        )
        # SR and DR are computed. The other USART registers are sticky storage
        # and take the SVD reset, which is the value the behavior does not own.
        for offset in self._controls:
            if offset in self._svd_cells:
                self._controls[offset] = self._svd_cells[offset]
        self.tx_irq = _parse_tx_irq(self.name, self.config, self.rx_irq, self.cr1_offset)
        # Shift timing is opt-in. Existing maps keep TXE set across a data write.
        self._tx_model = self.cr1_offset is not None or self.tx_complete_mask != 0
        self.tx = bytearray()
        self.tx_dropped = 0
        self.rx = bytearray(_as_bytes(self.config.get("rx", b""), what=f"{self.name} rx"))
        # True after the rising edge has been reported for the current burst.
        self.rx_irq_armed = False
        self._phase = _TX_IDLE
        self._txe = True
        self._tc = True
        # High after that source's rising edge has been pended.
        self._txe_line = False
        self._tc_line = False
        # Set after an idle ``_raise_tx_irq`` whose lines already match CR1.
        # The next blocks skip the transmitter until a write or a phase
        # change clears it. Guest stores have not run yet inside one block,
        # so one check covers every instruction of that block.
        self._tx_quiet = False
        self._inject: Callable[[int], None] | None = None
        # Byte devices on this USART (the ``uart_tmc2209`` board device kind).
        self.serial_devices: list[_SerialDevice] = _build_serial_devices(self.name, self.config)
        # Virtual cycles, advanced by the machine's instruction hook while a bus link needs a clock.
        self.cycles = 0
        # An RS485 transceiver (the ``uart_rs485`` board device) paces TXE/TC by baud and gates TX on DE.
        self.rs485 = _build_rs485(self, self.config)
        if self.rs485 is not None:
            self.serial_devices.append(self.rs485)  # type: ignore[arg-type]
        self._paced = any(getattr(link, "paces_tx", False) for link in self.serial_devices)
        if self._paced:
            self._tx_model = True

    def _require_offset(self, offset: int, *, what: str) -> None:
        if offset >= self.size:
            raise ConfigError(
                f"{self.name} {what} at {offset:#x} does not fit in a {self.size:#x}-byte region"
            )

    def bind_rx_irq(self, inject: Callable[[int], None]) -> None:
        """Connect RX and TX latches to ``Machine.inject_irq`` (or a test double).

        A queue that was already non-empty latches immediately, so a byte
        supplied in the machine file is pending before the first instruction.
        """
        self._inject = inject
        self.raise_rx_if_needed()

    def queue_rx(self, data: bytes | bytearray) -> None:
        """Append bytes to RX. An empty-to-non-empty transition latches ``rx_irq``."""
        blob = _as_bytes(data, what=f"{self.name} rx")
        if not blob:
            return
        if not self.rx:
            self.rx_irq_armed = False
        self.rx.extend(blob)
        self.raise_rx_if_needed()

    def raise_rx_if_needed(self) -> None:
        """Pend ``rx_irq`` if a rising edge is waiting and an injector is bound."""
        if self._inject is None:
            return
        irq = self.take_rx_irq_edge()
        if irq is not None:
            self._inject(irq)

    def take_rx_irq_edge(self) -> int | None:
        """Return ``rx_irq`` once per non-empty burst, else None.

        The instruction hook calls this so a queue that arrived before
        ``bind_rx_irq``, or a snapshot restored with the latch clear, still
        pends on the next instruction. An empty queue re-arms the latch.
        """
        if self.rx_irq is None:
            return None
        if not self.rx:
            self.rx_irq_armed = False
            return None
        if self.rx_irq_armed:
            return None
        self.rx_irq_armed = True
        return self.rx_irq

    def consume_tx(self) -> int | None:
        """Advance the transmitter one instruction hook.

        Returns ``tx_irq`` when this step raises TXE+TXEIE or TC+TCIE, and
        pends that line when an injector is bound. Maps without
        ``cr1_offset`` and without ``tx_complete_mask`` return None and leave
        status unchanged. The machine calls this from the instruction hook,
        before that instruction is retired.
        """
        if not self._tx_model:
            return None
        if self._phase == _TX_STAGED:
            self._phase = _TX_SHIFTING
            self._txe = True
        elif self._phase == _TX_SHIFTING:
            self._phase = _TX_IDLE
            self._tc = True
        return self._raise_tx_irq()

    def advance_tx(self, steps: int) -> None:
        """Advance the transmitter by up to ``steps`` instruction hooks.

        Idle and already consistent with CR1 costs one flag check. A staged
        byte still takes the two phase steps, TXE then TC. Further idle
        checks in the same block would see the same CR1: the guest store
        that changes it has not executed yet.
        """
        if not self._tx_model or steps <= 0 or self._tx_quiet:
            return
        for _ in range(min(4, steps)):
            if self._phase == _TX_IDLE:
                self._raise_tx_irq()
                return
            self.consume_tx()
            if self._tx_quiet:
                return

    def _v2(self) -> bool:
        return self.status_offset == 0x1C and self.cr1_offset == 0

    def _stm32(self) -> bool:
        return self._v2() or (self.status_offset == 0 and self.cr1_offset == 0x0C)

    def _latch_idle(self) -> None:
        """The receive line went quiet after data: IDLE sets once per burst and
        IDLEIE pends ``rx_irq``."""
        if not self._stm32() or self._idle:
            return
        self._idle = True
        self._idle_seen = False
        if self._cr1() & (1 << 4) and self.rx_irq is not None and self._inject is not None:
            self._inject(self.rx_irq)

    def read(self, offset: int, size: int) -> int:
        if offset == self.rx_data_offset:
            if self._idle and self._idle_seen and not self._v2():
                self._idle = False
                self._idle_seen = False
            if self.rx:
                byte = self.rx.pop(0)
                if not self.rx:
                    self._latch_idle()
                # Edge mode re-arms only when the queue drains, so one burst is
                # one IRQ and the handler is expected to empty RX. Level mode
                # matches a ready bit that stays set: another IRQ is pended
                # on the next instruction while bytes remain.
                if not self.rx or self.rx_level:
                    self.rx_irq_armed = False
                return byte & access_mask(size)
            return 0
        if offset == self.data_offset and self.rx_data_offset != self.data_offset:
            return 0
        if offset == self.status_offset:
            if self._idle:
                self._idle_seen = True
            return self._status_flags() & access_mask(size)
        if self._ie_read(offset):
            return self._cr1() & access_mask(size)
        word = self._control_word(offset, size)
        if word is not None:
            return extract_field(self._controls[word], offset, size, word)
        return self.unhandled_read(offset, size)

    def bind_clock(self, cpu_hz: Callable[[], int]) -> None:
        """Give bus links the machine's CPU clock (cycles per virtual second)."""
        for link in self.serial_devices:
            bind = getattr(link, "bind_clock", None)
            if bind is not None:
                bind(cpu_hz)

    def bind_peripherals(self, by_name: dict[str, Any]) -> None:
        """Let bus links find GPIO ports (DE/RE pins) and RCC. Called by the machine."""
        for link in self.serial_devices:
            bind = getattr(link, "bind_peripherals", None)
            if bind is not None:
                bind(by_name)

    def tick_serial(self, steps: int, cycles: int = 0) -> None:
        """Count instructions toward a device reply. Called by the machine's instruction hook."""
        self.cycles += cycles
        for link in self.serial_devices:
            link.tick(steps, self)

    def write(self, offset: int, size: int, value: int) -> None:
        if offset == self.rx_data_offset and self.rx_data_offset != self.data_offset:
            return
        if self.status_offset == 0x1C and self.cr1_offset == 0 and offset == 0x20:
            if value & (1 << 11):
                self._rtof = False
            if value & (1 << 4):
                self._idle = False
                self._idle_seen = False
            word = self._control_word(offset, size)
            if word is not None:
                self._controls[word] = insert_field(self._controls[word], offset, size, word, value) & 0xFFFFFFFF
            return
        if offset == self.data_offset:
            if len(self.tx) < self._TX_CAP:
                self.tx.append(value & 0xFF)
            else:
                self.tx_dropped += 1
            for link in self.serial_devices:
                link.on_tx(value & 0xFF, self)
            if self._tx_model and not self._paced:
                self._txe = False
                self._tc = False
                self._phase = _TX_STAGED
                self._raise_tx_irq()
            return
        if offset == self.status_offset:
            self._write_status(size, value)
            return
        if self.ie_set_offset is not None and offset == self.ie_set_offset:
            if self.cr1_offset is not None:
                self._controls[self.cr1_offset] = (
                    self._controls.get(self.cr1_offset, 0) | (value & access_mask(size))
                ) & 0xFFFFFFFF
            self._raise_tx_irq()
            return
        if self.ie_clear_offset is not None and offset == self.ie_clear_offset:
            if self.cr1_offset is not None:
                self._controls[self.cr1_offset] = (
                    self._controls.get(self.cr1_offset, 0) & ~(value & access_mask(size))
                ) & 0xFFFFFFFF
            self._raise_tx_irq()
            return
        word = self._control_word(offset, size)
        if word is not None:
            merged = insert_field(self._controls[word], offset, size, word, value) & 0xFFFFFFFF
            self._controls[word] = merged
            if word == self.cr1_offset:
                self._raise_tx_irq()
            return
        self.log_unhandled("write", offset, size, value)

    def snapshot_state(self) -> dict[str, Any]:
        state = self._snapshot_core()
        state["cycles"] = self.cycles
        if self.serial_devices:
            state["serial_devices"] = [link.snapshot_state() for link in self.serial_devices]
        return state

    def _snapshot_core(self) -> dict[str, Any]:
        return {
            "tx": bytes(self.tx),
            "rx": bytes(self.rx),
            "tx_dropped": self.tx_dropped,
            "rx_irq_armed": self.rx_irq_armed,
            "tx_phase": self._phase,
            "txe": self._txe,
            "tc": self._tc,
            "txe_line": self._txe_line,
            "tc_line": self._tc_line,
            "rtof": self._rtof,
            "idle": self._idle,
            "idle_seen": self._idle_seen,
            "controls": {f"{offset:#x}": value for offset, value in sorted(self._controls.items())},
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.tx = bytearray(state["tx"])
        self.rx = bytearray(state["rx"])
        self.tx_dropped = int(state["tx_dropped"])
        self.cycles = int(state.get("cycles", 0))
        self.rx_irq_armed = bool(state.get("rx_irq_armed", False))
        phase = state.get("tx_phase", _TX_IDLE)
        if phase not in _TX_PHASES:
            raise ConfigError(f"{self.name} snapshot tx_phase {phase!r} is not a transmitter phase")
        self._phase = phase
        self._txe = bool(state.get("txe", True))
        self._tc = bool(state.get("tc", True))
        self._txe_line = bool(state.get("txe_line", False))
        self._tc_line = bool(state.get("tc_line", False))
        self._rtof = bool(state.get("rtof", False))
        self._idle = bool(state.get("idle", False))
        self._idle_seen = bool(state.get("idle_seen", False))
        raw = state.get("controls", {})
        if not isinstance(raw, dict):
            raise ConfigError(f"{self.name} snapshot controls must be a mapping")
        self._controls = {offset: 0 for offset in self._controls}
        for key, value in raw.items():
            offset = parse_u32(key, what=f"{self.name} snapshot control")
            if offset not in self._controls:
                continue
            self._controls[offset] = int(value) & 0xFFFFFFFF
        # The next instruction hook reconciles TXE/TC edges with this image.
        self._tx_quiet = False
        saved = state.get("serial_devices")
        if isinstance(saved, list):
            for link, link_state in zip(self.serial_devices, saved):
                link.restore_state(link_state)

    def debug_lines(self) -> list[str]:
        preview = bytes(self.tx[:32])
        extra = "" if len(self.tx) <= 32 else f" (+{len(self.tx) - 32} more)"
        shown = preview.hex() or "(empty)"
        lines = [f"{self.name} tx: {shown}{extra}"]
        for link in self.serial_devices:
            lines.append(f"{self.name} device {link.device.name}: {link.device.stats}")
        if self.rx_irq is not None:
            lines.append(f"{self.name} rx_irq: {self.rx_irq}")
        if self.cr1_offset is not None:
            irq = "none" if self.tx_irq is None else str(self.tx_irq)
            lines.append(f"{self.name} tx_irq: {irq}")
        return lines

    def _status_flags(self) -> int:
        if self._tx_model:
            flags = self.tx_empty_mask if self._txe else 0
            if self._tc:
                flags |= self.tx_complete_mask
        else:
            flags = self.tx_empty_mask
        if self.rx:
            flags |= self.rx_ready_mask
        if self._rtof:
            flags |= 1 << 11
        if self._idle:
            flags |= 1 << 4
        # v2 USART/UART/LPUART: TEACK and REACK follow UE with TE or RE (RM0351).
        if self._v2():
            cr1 = self._cr1()
            if cr1 & 0x9 == 0x9:
                flags |= 1 << 21
            if cr1 & 0x5 == 0x5:
                flags |= 1 << 22
        return flags

    def _write_status(self, size: int, value: int) -> None:
        """STM32 clears TC by writing 0 to that bit. Other status bits stick to the model."""
        if self.tx_complete_mask == 0:
            return
        covered = access_mask(size)
        if (self.tx_complete_mask & covered) and (value & self.tx_complete_mask) == 0:
            self._tc = False
            self._raise_tx_irq()

    def _control_word(self, offset: int, size: int) -> int | None:
        if size not in (1, 2, 4) or not self._controls:
            return None
        for base in self._controls:
            if base <= offset and offset + size <= base + 4:
                return base
        return None

    def _ie_read(self, offset: int) -> bool:
        return offset in {self.ie_set_offset, self.ie_clear_offset} or (
            self.cr1_offset is not None
            and offset == self.cr1_offset
            and (self.ie_set_offset is not None or self.ie_clear_offset is not None)
        )

    def _cr1(self) -> int:
        if self.cr1_offset is None:
            return 0
        return self._controls.get(self.cr1_offset, 0)

    def _txe_request(self) -> bool:
        if self.tx_irq is None or self.txeie_mask == 0:
            return False
        return self._txe and bool(self._cr1() & self.txeie_mask)

    def _tc_request(self) -> bool:
        if self.tx_irq is None or self.tcie_mask == 0:
            return False
        return self._tc and bool(self._cr1() & self.tcie_mask)

    def _raise_tx_irq(self) -> int | None:
        """Pend ``tx_irq`` on a rising TXEIE or TCIE edge. A held line does not repeat."""
        if not self._tx_model:
            return None
        pend = False
        txe_req = self._txe_request()
        tc_req = self._tc_request()
        if txe_req and not self._txe_line:
            self._txe_line = True
            pend = True
        elif not txe_req:
            self._txe_line = False
        if tc_req and not self._tc_line:
            self._tc_line = True
            pend = True
        elif not tc_req:
            self._tc_line = False
        # Lines now match the requests. An idle transmitter can skip this
        # until software writes CR1 or the data register.
        self._tx_quiet = self._phase == _TX_IDLE
        if not pend or self.tx_irq is None:
            return None
        if self._inject is not None:
            self._inject(self.tx_irq)
        return self.tx_irq


def _parse_rx_irq(name: str, config: dict[str, Any]) -> int | None:
    has_rx = "rx_irq" in config
    has_irq = "irq" in config
    if not has_rx and not has_irq:
        return None
    rx_irq = parse_u32(config["rx_irq"], what=f"{name} rx_irq") if has_rx else None
    irq = parse_u32(config["irq"], what=f"{name} irq") if has_irq else None
    if has_rx and has_irq and rx_irq != irq:
        raise ConfigError(f"{name} irq ({irq}) and rx_irq ({rx_irq}) disagree")
    chosen = rx_irq if rx_irq is not None else irq
    if chosen is None or not 0 <= chosen < NUM_EXTERNAL:
        raise ConfigError(f"{name} rx_irq must be an IRQ number from 0 to {NUM_EXTERNAL - 1}")
    return chosen


def _parse_irq_number(name: str, value: object, *, what: str) -> int:
    irq = parse_u32(value, what=f"{name} {what}")
    if not 0 <= irq < NUM_EXTERNAL:
        raise ConfigError(f"{name} {what} must be an IRQ number from 0 to {NUM_EXTERNAL - 1}")
    return irq


def _parse_optional_offset(
    name: str, config: dict[str, Any], key: str, size: int
) -> int | None:
    if key not in config:
        return None
    offset = parse_u32(config[key], what=f"{name} {key}")
    if offset >= size:
        raise ConfigError(f"{name} {key} {offset:#x} does not fit in a {size:#x}-byte region")
    return offset


def _parse_cr1_offset(name: str, config: dict[str, Any]) -> int | None:
    if "cr1_offset" not in config:
        return None
    offset = parse_u32(config["cr1_offset"], what=f"{name} cr1_offset")
    return offset


def _parse_enable_mask(
    name: str,
    config: dict[str, Any],
    key: str,
    cr1_offset: int | None,
    default: int,
) -> int:
    if key in config and cr1_offset is None:
        raise ConfigError(f"{name} {key} requires cr1_offset")
    if cr1_offset is None:
        return 0
    return parse_u32(config.get(key, default), what=f"{name} {key}")


def _parse_tx_irq(
    name: str,
    config: dict[str, Any],
    rx_irq: int | None,
    cr1_offset: int | None,
) -> int | None:
    if "tx_irq" in config and cr1_offset is None:
        raise ConfigError(f"{name} tx_irq requires cr1_offset")
    if cr1_offset is None:
        return None
    if "tx_irq" in config:
        return _parse_irq_number(name, config["tx_irq"], what="tx_irq")
    return rx_irq


def _parse_control_offsets(
    name: str,
    config: dict[str, Any],
    *,
    cr1_offset: int | None,
    size: int,
    data_offset: int,
    status_offset: int,
) -> dict[int, int]:
    raw = config.get("control_offsets", [])
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise ConfigError(f"{name} control_offsets must be a list of offsets")
    offsets: list[int] = []
    for item in raw:
        offsets.append(parse_u32(item, what=f"{name} control_offsets"))
    if cr1_offset is not None and cr1_offset not in offsets:
        offsets.append(cr1_offset)
    seen: set[int] = set()
    controls: dict[int, int] = {}
    for offset in offsets:
        if offset % 4 != 0:
            raise ConfigError(f"{name} control register {offset:#x} must be 4-byte aligned")
        if offset < 0 or offset + 4 > size:
            raise ConfigError(
                f"{name} control register at {offset:#x} does not fit in a {size:#x}-byte region"
            )
        if offset in seen:
            raise ConfigError(f"{name} control register {offset:#x} is duplicated")
        for other in (data_offset, status_offset):
            if offset <= other < offset + 4:
                raise ConfigError(
                    f"{name} control register {offset:#x} overlaps data or status at {other:#x}"
                )
        seen.add(offset)
        controls[offset] = 0
    return controls


def _as_bytes(value: object, *, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return value.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ConfigError(f"{what} must be ASCII") from exc
    if isinstance(value, list):
        return bytes(parse_u32(item, what=what) & 0xFF for item in value)
    raise ConfigError(f"{what} must be a string or a list of bytes")


class _SerialDevice:
    """A byte device (a TMC2209) wired to a USART.

    The device sees every byte the firmware writes to the data register. A read
    reply is queued into RX after ``reply_delay`` instructions, scaled by the
    device's own reply delay (SLAVECONF.SENDDELAY for a TMC2209). With
    ``single_wire`` the bytes the firmware sends also come back into RX, as
    they do on a shared TX/RX wire.
    """

    def __init__(self, device: Any, *, single_wire: bool, reply_delay: int) -> None:
        self.device = device
        self.single_wire = single_wire
        self.reply_delay = reply_delay
        self.pending: list[list[Any]] = []  # [instructions left, bytes]

    def on_tx(self, byte: int, uart: Uart) -> None:
        if self.single_wire:
            uart.queue_rx(bytes([byte]))
        reply = self.device.feed(byte)
        if reply:
            scale = max(1, self.device.reply_delay_bits // 8)
            self.pending.append([self.reply_delay * scale, bytes(reply)])

    def next_steps(self) -> int | None:
        """Instructions until a queued reply is written into RX. None if idle."""
        if not self.pending:
            return None
        return max(min(int(item[0]) for item in self.pending), 0)

    def tick(self, steps: int, uart: Uart) -> None:
        if not self.pending:
            return
        ready: list[bytes] = []
        waiting: list[list[Any]] = []
        for item in self.pending:
            item[0] -= steps
            if item[0] <= 0:
                ready.append(item[1])
            else:
                waiting.append(item)
        self.pending = waiting
        for blob in ready:
            uart.queue_rx(blob)

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "device": self.device.snapshot_state(),
            "pending": [[left, bytes(blob)] for left, blob in self.pending],
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.device.restore_state(state["device"])
        self.pending = [[int(left), bytes(blob)] for left, blob in state["pending"]]


def _build_serial_devices(name: str, config: dict[str, Any]) -> list[_SerialDevice]:
    raw = config.get("serial_devices") or []
    if not isinstance(raw, list):
        raise ConfigError(f"{name} serial_devices must be a list")
    from rehost.devices.tmc2209 import Tmc2209

    links: list[_SerialDevice] = []
    for spec in raw:
        if not isinstance(spec, dict):
            raise ConfigError(f"{name} serial_devices entries must be mappings")
        device = Tmc2209(name=str(spec.get("name", "tmc2209")), address=int(spec.get("address", 0)))
        links.append(
            _SerialDevice(
                device,
                single_wire=bool(spec.get("single_wire", False)),
                reply_delay=int(spec.get("reply_delay", 64)),
            )
        )
    return links


def _build_rs485(uart: Uart, config: dict[str, Any]):
    """The RS485 transceiver named by the ``rs485`` config key, or None."""
    spec = config.get("rs485")
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ConfigError(f"{uart.name} rs485 must be a mapping")
    from rehost.devices.rs485 import Rs485Transceiver, parse_pin

    if uart.cr1_offset is None:
        raise ConfigError(f"{uart.name} rs485 needs cr1_offset: TXE and TC are paced by baud")
    follow = bool(spec.get("follow_usart", True))
    bus_baud = int(spec.get("baud", 9600))
    bus_bits = int(spec.get("bits", 11))
    re = spec.get("re")
    link = Rs485Transceiver(
        name=str(spec.get("name", "rs485")),
        de=parse_pin(spec["de"], f"{uart.name} rs485 de") if spec.get("de") is not None else None,
        de_active_high=bool(spec.get("de_active_high", True)),
        re=re if re == "tied" else (parse_pin(re, f"{uart.name} rs485 re") if re is not None else None),
        re_active_low=bool(spec.get("re_active_low", True)),
        baud="auto" if follow else bus_baud,
        bits="auto" if follow else bus_bits,
        pclk=str(spec.get("pclk", "pclk2" if str(uart.name) == "usart1" else "pclk1")),
        cpu_hz=int(spec["cpu_hz"]) if spec.get("cpu_hz") else None,
    )
    link.bus.baud = bus_baud
    link.bus.bits_per_char = bus_bits
    link.bus.silence_floor = float(spec.get("min_silence_us", 1750)) / 1_000_000
    link.bind_uart(uart)
    return link
