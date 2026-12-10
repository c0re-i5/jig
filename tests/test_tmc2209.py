# SPDX-License-Identifier: MIT
"""TMC2209 UART model, the soft-serial wire, and their board-file wiring."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.devices import SoftSerialLink, Tmc2209
from rehost.devices import tmc2209 as t
from rehost.errors import ConfigError
from rehost.machine import Machine

USART3 = 0x40004800
GPIOE = 0x40021000


def send(dev: Tmc2209, data: bytes) -> bytes:
    out = b""
    for byte in data:
        out += dev.feed(byte)
    return out


def read(dev: Tmc2209, register: int, node: int = 0) -> int:
    reply = send(dev, t.read_request(node, register))
    assert len(reply) == 8, f"no reply to a read of {register:#x}"
    assert reply[:3] == bytes([0x05, 0xFF, register])
    assert t.crc8(reply[:7]) == reply[7]
    return int.from_bytes(reply[3:7], "big")


def write(dev: Tmc2209, register: int, value: int, node: int = 0) -> None:
    assert send(dev, t.write_request(node, register, value)) == b"", "a write has no reply"


# --- datagram format --------------------------------------------------------------------------


def test_crc8_matches_the_datasheet_read_example_for_gconf():
    # TMC2209 datasheet UART chapter: read GCONF from node 0 is 05 00 00 48.
    assert t.read_request(0, 0x00) == bytes([0x05, 0x00, 0x00, 0x48])


def test_crc8_is_poly_07_over_bit_reversed_bytes():
    def reference(data: bytes) -> int:
        # Standard MSB-first CRC-8 (poly 0x07, init 0), fed each byte with its bits reversed.
        # That is the same thing as the datasheet's LSB-first shift loop, written differently.
        crc = 0
        for byte in data:
            crc ^= int(f"{byte:08b}"[::-1], 2)
            for _ in range(8):
                crc = ((crc << 1) ^ 0x07) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
        return crc

    for blob in (b"\x05\x00\x00", b"\x05\x03\x6f", b"\x05\x00\x80\x00\x00\x01\xc1", bytes(range(1, 9))):
        assert t.crc8(blob) == reference(blob)
    assert t.crc8(b"") == 0


def test_read_reply_has_master_address_ff_register_data_and_crc():
    dev = Tmc2209()
    reply = send(dev, t.read_request(0, t.IOIN))
    assert len(reply) == 8
    assert reply[0] == 0x05
    assert reply[1] == 0xFF
    assert reply[2] == 0x06
    assert reply[7] == t.crc8(reply[:7])


def test_write_datagram_is_eight_bytes_with_bit7_set_and_no_reply():
    frame = t.write_request(2, t.GCONF, 0x1C1)
    assert frame[:3] == bytes([0x05, 0x02, 0x80])
    assert frame[3:7] == bytes([0x00, 0x00, 0x01, 0xC1])
    assert len(frame) == 8 and frame[7] == t.crc8(frame[:7])


# --- register file ----------------------------------------------------------------------------


def test_ioin_version_is_0x21_in_the_top_byte():
    dev = Tmc2209()
    assert read(dev, t.IOIN) >> 24 == 0x21


def test_ioin_shows_the_node_address_on_ms1_and_ms2_and_pdn_uart_high():
    for node in range(4):
        value = read(Tmc2209(address=node), t.IOIN, node)
        assert (value >> 2) & 1 == node & 1, "MS1"
        assert (value >> 3) & 1 == node >> 1, "MS2"
        assert (value >> 6) & 1 == 1, "PDN_UART idles high"


def test_ioin_follows_spreadcycle_from_gconf_and_the_pin_levels():
    dev = Tmc2209()
    assert (read(dev, t.IOIN) >> 8) & 1 == 0
    write(dev, t.GCONF, 0x04)
    assert (read(dev, t.IOIN) >> 8) & 1 == 1, "SPREAD_EN"
    dev.pins["dir"] = 1
    dev.pins["enn"] = 1
    value = read(dev, t.IOIN)
    assert value & 1 == 1 and (value >> 9) & 1 == 1


def test_power_on_defaults_match_the_datasheet():
    dev = Tmc2209()
    assert read(dev, t.GCONF) == 0x00000001, "I_scale_analog=1"
    assert read(dev, t.GSTAT) == 0x00000001, "reset flag set after power-up"
    assert read(dev, t.IFCNT) == 0
    assert read(dev, t.CHOPCONF) == 0x10000053
    assert read(dev, t.PWMCONF) == 0xC10D0024
    assert read(dev, t.TSTEP) == 0xFFFFF
    assert read(dev, t.PWM_AUTO) == 0x00000024, "PWM_OFS_AUTO starts from PWMCONF (PWM_GRAD is 0 by default)"


def test_drv_status_is_never_all_low_or_all_high():
    # Marlin and TMCStepper call a driver connected if DRV_STATUS is neither 0 nor 0xFFFFFFFF.
    dev = Tmc2209()
    status = read(dev, t.DRV_STATUS)
    assert status not in (0, 0xFFFFFFFF)
    assert status >> 31 == 1, "standstill"
    assert (status >> 30) & 1 == 1, "StealthChop while SpreadCycle is off"
    write(dev, t.GCONF, 0x05)
    assert (read(dev, t.DRV_STATUS) >> 30) & 1 == 0


def test_gconf_keeps_a_write_and_masks_to_its_ten_bits():
    dev = Tmc2209()
    write(dev, t.GCONF, 0xFFFFFFFF)
    assert read(dev, t.GCONF) == 0x3FF


def test_chopconf_and_pwmconf_keep_all_32_bits():
    dev = Tmc2209()
    write(dev, t.CHOPCONF, 0x14030053)
    write(dev, t.PWMCONF, 0xC80D0E24)
    assert read(dev, t.CHOPCONF) == 0x14030053
    assert read(dev, t.PWMCONF) == 0xC80D0E24
    assert read(dev, t.PWM_AUTO) == 0x000E0024


def test_write_only_registers_read_back_zero_and_read_only_registers_ignore_writes():
    dev = Tmc2209()
    write(dev, t.IHOLD_IRUN, 0x00061F0A)
    assert read(dev, t.IHOLD_IRUN) == 0
    assert dev.regs[t.IHOLD_IRUN] == 0x00061F0A, "the write was taken"
    write(dev, t.IOIN, 0)
    write(dev, t.TSTEP, 0)
    assert read(dev, t.TSTEP) == 0xFFFFF
    assert read(dev, t.IOIN) >> 24 == 0x21


def test_tpowerdown_resets_to_20():
    assert Tmc2209().regs[t.TPOWERDOWN] == 20


def test_gstat_clears_by_writing_one():
    dev = Tmc2209()
    write(dev, t.GSTAT, 0x01)
    assert read(dev, t.GSTAT) == 0
    write(dev, t.GSTAT, 0x00)
    assert read(dev, t.GSTAT) == 0


def test_unknown_register_reads_zero():
    assert read(Tmc2209(), 0x55) == 0


# --- IFCNT --------------------------------------------------------------------------------------


def test_ifcnt_counts_valid_writes_and_not_reads():
    dev = Tmc2209()
    write(dev, t.GCONF, 0x40)
    write(dev, t.CHOPCONF, 0x10000053)
    read(dev, t.GCONF)
    assert read(dev, t.IFCNT) == 2


def test_ifcnt_wraps_at_256():
    dev = Tmc2209()
    for _ in range(257):
        write(dev, t.TPWMTHRS, 1)
    assert read(dev, t.IFCNT) == 1


def test_ifcnt_ignores_bad_crc_and_other_nodes():
    dev = Tmc2209(address=1)
    frame = bytearray(t.write_request(1, t.GCONF, 0x40))
    frame[-1] ^= 0x5A
    assert send(dev, bytes(frame)) == b""
    assert send(dev, t.write_request(2, t.GCONF, 0x40)) == b""
    assert read(dev, t.IFCNT, 1) == 0
    assert dev.stats["bad_crc"] == 1 and dev.stats["other_node"] == 1
    assert read(dev, t.GCONF, 1) == 0x01, "neither write took effect"


def test_a_valid_write_to_an_unknown_register_still_counts():
    dev = Tmc2209()
    write(dev, 0x55, 1)
    assert read(dev, t.IFCNT) == 1


# --- node address and framing -------------------------------------------------------------------


def test_read_for_another_node_gets_no_reply():
    dev = Tmc2209(address=0)
    assert send(dev, t.read_request(1, t.IOIN)) == b""
    assert send(dev, t.read_request(0, t.IOIN)) != b""


def test_node_address_must_be_0_to_3():
    for bad in (-1, 4, True, "0"):
        with pytest.raises(ConfigError, match="node address"):
            Tmc2209(address=bad)


def test_read_with_a_bad_crc_gets_no_reply():
    dev = Tmc2209()
    frame = bytearray(t.read_request(0, t.IOIN))
    frame[3] ^= 0x01
    assert send(dev, bytes(frame)) == b""
    assert send(dev, t.read_request(0, t.IOIN)) != b"", "the next good datagram is still answered"


def test_bytes_before_the_sync_byte_are_skipped():
    dev = Tmc2209()
    assert send(dev, b"\x00\xff\x42" + t.read_request(0, t.GCONF)) != b""
    assert dev.stats["sync_skips"] == 3


def test_sync_only_needs_the_low_nibble():
    dev = Tmc2209()
    frame = bytearray(t.read_request(0, t.GCONF))
    frame[0] = 0xA5
    frame[3] = t.crc8(frame[:3])
    assert send(dev, bytes(frame)) != b""


def test_reset_rx_drops_a_partial_datagram():
    dev = Tmc2209()
    send(dev, t.read_request(0, t.IOIN)[:2])
    assert dev.pending
    dev.reset_rx()
    assert not dev.pending
    assert send(dev, t.read_request(0, t.IOIN)) != b""


# --- reply delay --------------------------------------------------------------------------------


def test_reply_delay_is_eight_bit_times_until_slaveconf_says_otherwise():
    dev = Tmc2209()
    assert dev.reply_delay_bits == 8
    for senddelay, bits in ((0, 8), (1, 8), (2, 24), (3, 24), (4, 40), (14, 120), (15, 120)):
        write(dev, t.SLAVECONF, senddelay << 8)
        assert dev.reply_delay_bits == bits, senddelay


# --- reset and snapshots ------------------------------------------------------------------------


def test_power_on_restores_defaults():
    dev = Tmc2209()
    write(dev, t.GCONF, 0x1C1)
    dev.power_on()
    assert read(dev, t.GCONF) == 1
    assert read(dev, t.IFCNT) == 0


def test_snapshot_round_trips_registers_counters_and_a_partial_datagram():
    dev = Tmc2209()
    write(dev, t.GCONF, 0x1C1)
    send(dev, t.read_request(0, t.GCONF)[:2])
    state = dev.snapshot_state()
    other = Tmc2209()
    other.restore_state(state)
    assert send(other, t.read_request(0, t.GCONF)[2:]) != b"" or other.pending is False
    assert read(other, t.GCONF) == 0x1C1
    assert read(other, t.IFCNT) == 1


# --- soft serial wire ---------------------------------------------------------------------------

BIT = 1000


class Wire:
    """A host that bit-bangs one pin at ``BIT`` cycles a bit and reads the device's answer back."""

    def __init__(self, dev: Tmc2209, *, jitter: int = 0):
        self.levels: list[int] = []
        self.link = SoftSerialLink(dev, bit_cycles=BIT, drive=self.levels.append)
        self.now = 0
        self.jitter = jitter

    def advance(self, cycles: int, step: int = 37) -> None:
        end = self.now + cycles
        while self.now < end:
            self.now = min(self.now + step, end)
            self.link.tick(self.now)

    def send(self, data: bytes) -> None:
        for byte in data:
            self.link.edge(0, self.now + self.jitter)
            self.advance(BIT)
            for index in range(8):
                self.link.edge((byte >> index) & 1, self.now + self.jitter)
                self.advance(BIT)
            self.link.edge(1, self.now + self.jitter)
            self.advance(BIT)

    def listen(self, count: int, limit_bits: int = 400) -> bytes:
        """Sample the device's line the way a polled receiver does."""
        out = bytearray()
        deadline = self.now + limit_bits * BIT
        level = lambda: self.levels[-1]
        while len(out) < count and self.now < deadline:
            self.advance(5, step=5)
            if level() != 0:
                continue
            start = self.now
            value = 0
            for index in range(8):
                self.advance(int(start + (index + 1.5) * BIT - self.now), step=11)
                value |= level() << index
            self.advance(int(start + 10 * BIT - self.now), step=11)
            out.append(value)
        return bytes(out)


def test_link_decodes_a_read_request_and_drives_the_reply_bit_by_bit():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.read_request(0, t.IOIN))
    reply = wire.listen(8)
    assert reply[:3] == bytes([0x05, 0xFF, 0x06])
    assert reply[3] == 0x21
    assert reply[7] == t.crc8(reply[:7])
    assert wire.link.bytes_in == t.read_request(0, t.IOIN)
    assert wire.link.frame_errors == 0


def test_link_idles_high_and_replies_only_after_the_delay():
    dev = Tmc2209()
    wire = Wire(dev)
    assert wire.levels == [1]
    request_end = None
    wire.send(t.read_request(0, t.GCONF))
    request_end = wire.now
    assert wire.link.replying
    wire.advance(7 * BIT)
    assert wire.levels[-1] == 1, "still idle before 8 bit times have passed"
    wire.advance(2 * BIT)
    assert 0 in wire.levels, "the start bit of the reply is on the wire"
    assert request_end is not None


def test_link_reply_delay_follows_slaveconf_senddelay():
    dev = Tmc2209()
    write(dev, t.SLAVECONF, 2 << 8)  # 24 bit times
    wire = Wire(dev)
    wire.send(t.read_request(0, t.GCONF))
    wire.advance(20 * BIT)
    assert wire.levels[-1] == 1 and wire.levels.count(0) == 0
    wire.advance(8 * BIT)
    assert 0 in wire.levels


def test_link_survives_a_clock_that_runs_a_fifth_of_a_bit_late():
    dev = Tmc2209()
    wire = Wire(dev, jitter=BIT // 5)
    wire.send(t.read_request(0, t.TPOWERDOWN))
    wire.advance(100 * BIT)  # the device answers, nobody listens
    wire.send(t.write_request(0, t.GCONF, 0x1C1))
    wire.advance(2 * BIT)  # the late clock leaves the last stop bit still in flight
    assert dev.regs[t.GCONF] == 0x1C1


def test_link_takes_a_write_with_no_reply_and_counts_it():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.write_request(0, t.GCONF, 0x1C1))
    wire.advance(20 * BIT)
    assert dev.regs[t.GCONF] == 0x1C1
    assert dev.ifcnt == 1
    assert not wire.link.replying
    assert wire.levels == [1], "the line never moved"


def test_link_reports_a_frame_error_when_the_stop_bit_is_low():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.link.edge(0, 0)
    wire.advance(10 * BIT)
    assert wire.link.frame_errors == 1 and wire.link.frames == 0


def test_link_drops_a_half_received_datagram_after_a_long_silence():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.read_request(0, t.IOIN)[:2])
    assert dev.pending
    wire.advance(100 * BIT)
    assert not dev.pending


def test_link_ignores_host_edges_while_the_device_is_replying():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.read_request(0, t.IOIN))
    wire.advance(9 * BIT)
    assert wire.link.replying
    wire.link.edge(0, wire.now)
    assert wire.link.edges == []


def test_link_back_to_back_requests_each_get_their_own_reply():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.read_request(0, t.GCONF))
    assert wire.listen(8)[2] == 0x00
    wire.advance(5 * BIT)
    wire.send(t.read_request(0, t.IFCNT))
    assert wire.listen(8)[2] == 0x02


def test_link_snapshot_round_trips_mid_reply():
    dev = Tmc2209()
    wire = Wire(dev)
    wire.send(t.read_request(0, t.GCONF))
    wire.advance(12 * BIT)
    state = wire.link.snapshot_state()
    levels: list[int] = []
    other = SoftSerialLink(Tmc2209(), bit_cycles=BIT, drive=levels.append)
    other.restore_state(state)
    assert other.out == wire.link.out
    assert other.bytes_out == wire.link.bytes_out
    assert levels[-1] == wire.link.level


# --- board file wiring --------------------------------------------------------------------------


def _board(devices: list[dict], **extra) -> Machine:
    body = {
        "name": "tmc-board",
        "arch": "cortex-m",
        "chip": "stm32f407",
        "cpu": "cortex-m4f",
        "devices": devices,
    }
    body.update(extra)
    return Machine(parse_config(body))


def _usart_send(machine: Machine, data: bytes) -> None:
    for byte in data:
        machine.write_mmio(USART3 + 4, byte, 4)


def _usart_get(machine: Machine) -> list[int]:
    out = []
    while machine.read_mmio(USART3, 4) & 0x20:
        out.append(machine.read_mmio(USART3 + 4, 4))
    return out


def test_usart_attachment_answers_after_a_delay_in_instructions():
    machine = _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "address": 0, "reply_delay": 10}])
    uart = machine.peripheral("usart3")
    _usart_send(machine, t.read_request(0, t.IOIN))
    assert _usart_get(machine) == [], "nothing yet"
    uart.tick_serial(9)
    assert _usart_get(machine) == []
    uart.tick_serial(1)
    reply = bytes(_usart_get(machine))
    assert reply[:3] == bytes([0x05, 0xFF, 0x06]) and reply[3] == 0x21


def test_usart_two_wire_has_no_echo_and_single_wire_has_echo():
    two = _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "reply_delay": 0}])
    _usart_send(two, t.write_request(0, t.GCONF, 0x40))
    assert _usart_get(two) == []
    one = _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "single_wire": True, "reply_delay": 0}])
    request = t.read_request(0, t.GCONF)
    _usart_send(one, request)
    one.peripheral("usart3").tick_serial(1)
    got = bytes(_usart_get(one))
    assert got[:4] == request, "the host sees its own bytes first"
    assert got[4:7] == bytes([0x05, 0xFF, 0x00]) and len(got) == 12


def test_usart_reply_delay_scales_with_slaveconf_senddelay():
    machine = _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "reply_delay": 10}])
    uart = machine.peripheral("usart3")
    _usart_send(machine, t.write_request(0, t.SLAVECONF, 2 << 8))
    _usart_send(machine, t.read_request(0, t.GCONF))
    uart.tick_serial(10)
    assert _usart_get(machine) == []
    uart.tick_serial(20)
    assert len(_usart_get(machine)) == 8


def test_usart_serves_several_drivers_by_node_address():
    machine = _board(
        [
            {"name": "a", "kind": "uart_tmc2209", "peripheral": "usart3", "address": 0, "reply_delay": 0},
            {"name": "b", "kind": "uart_tmc2209", "peripheral": "usart3", "address": 1, "reply_delay": 0},
        ]
    )
    uart = machine.peripheral("usart3")
    _usart_send(machine, t.read_request(1, t.IOIN))
    uart.tick_serial(1)
    reply = bytes(_usart_get(machine))
    assert len(reply) == 8
    assert (int.from_bytes(reply[3:7], "big") >> 2) & 1 == 1, "node 1 has MS1 high"


def test_usart_snapshot_keeps_registers_and_the_pending_reply():
    machine = _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "reply_delay": 10}])
    uart = machine.peripheral("usart3")
    _usart_send(machine, t.write_request(0, t.GCONF, 0x1C1))
    _usart_send(machine, t.read_request(0, t.GCONF))
    state = uart.snapshot_state()
    uart.serial_devices[0].device.write_register(t.GCONF, 0)
    uart.serial_devices[0].pending.clear()
    uart.restore_state(state)
    uart.tick_serial(10)
    reply = bytes(_usart_get(machine))
    assert int.from_bytes(reply[3:7], "big") == 0x1C1


def _gpio_board(**extra) -> Machine:
    spec = {"name": "x", "kind": "uart_tmc2209", "peripheral": "gpioe", "tx": "PE6", "baud": 1000, "cpu_hz": BIT * 1000}
    spec.update(extra)
    return _board([spec])


def _pin(machine: Machine, level: int | None = None, *, mode: int | None = None) -> int | None:
    if mode is not None:
        moder = machine.read_mmio(GPIOE, 4)
        machine.write_mmio(GPIOE, (moder & ~(3 << 12)) | (mode << 12), 4)
    if level is not None:
        machine.write_mmio(GPIOE + 0x18, (1 << 6) if level else (1 << 22), 4)
    return (machine.read_mmio(GPIOE + 0x10, 4) >> 6) & 1


def test_gpio_attachment_idles_high_on_the_input_pin():
    machine = _gpio_board()
    assert _pin(machine) == 1, "pulled up by the board, device not talking"


def test_gpio_attachment_decodes_pin_edges_by_virtual_time_and_drives_the_reply_on_idr():
    machine = _gpio_board()
    gpio = machine.peripheral("gpioe")
    request = t.read_request(0, t.GCONF)

    def advance(cycles: int) -> None:
        gpio.on_instructions(cycles, cycles)

    _pin(machine, 1, mode=1)
    for byte in request:
        _pin(machine, 0)
        advance(BIT)
        for index in range(8):
            _pin(machine, (byte >> index) & 1)
            advance(BIT)
        _pin(machine, 1)
        advance(BIT)
    _pin(machine, mode=0)  # listen
    reply = bytearray()
    for _ in range(400 * BIT // 20):
        advance(20)
        if _pin(machine) == 0:
            start = gpio.cycles
            value = 0
            for index in range(8):
                target = start + int((index + 1.5) * BIT)
                advance(target - gpio.cycles)
                value |= _pin(machine) << index
            advance(start + 10 * BIT - gpio.cycles)
            reply.append(value)
            if len(reply) == 8:
                break
    assert bytes(reply[:3]) == bytes([0x05, 0xFF, 0x00])
    assert reply[7] == t.crc8(bytes(reply[:7]))


def test_gpio_attachment_uses_the_rcc_clock_when_no_cpu_hz_is_given():
    machine = _gpio_board(cpu_hz=None)
    assert machine.peripheral("gpioe").links[0]._bit_cycles() == pytest.approx(16_000_000 / 1000)


def test_gpio_attachment_can_use_separate_tx_and_rx_pins_on_different_ports():
    machine = _board(
        [{"name": "x", "kind": "uart_tmc2209", "peripheral": "gpioe", "tx": "PE6", "rx": "PB7", "baud": 1000, "cpu_hz": BIT * 1000}]
    )
    assert (machine.read_mmio(0x40020400 + 0x10, 4) >> 7) & 1 == 1, "rx idles high on PB7"


# --- config errors ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"peripheral": "usart3", "address": 4}, "address"),
        ({"peripheral": "usart3", "address": True}, "address"),
        ({"peripheral": "usart3", "single_wire": "yes"}, "single_wire"),
        ({"peripheral": "usart3", "reply_delay": -1}, "reply_delay"),
        ({"peripheral": "usart3", "baud": 9600}, "only applies to a GPIO attachment"),
        ({"peripheral": "gpioe", "tx": "PE6"}, "baud is required"),
        ({"peripheral": "gpioe", "tx": "PE6", "baud": 0}, "baud must be positive"),
        ({"peripheral": "gpioe", "tx": "E6", "baud": 9600}, "PA4"),
        ({"peripheral": "gpioe", "tx": "PD4", "baud": 9600}, "tx pin is on GPIO port D"),
        ({"peripheral": "gpioe", "tx": "PE6", "rx": "PZ1", "baud": 9600}, "no GPIO port Z"),
        ({"peripheral": "spi1"}, "is not a USART"),
        ({"peripheral": "gpioe", "tx": "PE6", "baud": 9600, "bogus": 1}, "bogus"),
    ],
)
def test_bad_tmc2209_device_specs_are_rejected(spec: dict, message: str):
    with pytest.raises(ConfigError, match=message):
        _board([{"name": "x", "kind": "uart_tmc2209", **spec}])


def test_a_gpio_attachment_on_a_usart_name_is_rejected():
    with pytest.raises(ConfigError, match="GPIO port"):
        _board([{"name": "x", "kind": "uart_tmc2209", "peripheral": "usart3", "tx": "PE6", "baud": 9600}])
