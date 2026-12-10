# SPDX-License-Identifier: MIT
"""RS485 transceiver, Modbus RTU master, and the STM32F103 profile they run on.

The end-to-end tests build a small Modbus RTU slave with arm-none-eabi-gcc
(tests/fw/stm32f103_modbus/slave.c) and run it on the ``stm32f103`` chip with a
``uart_rs485`` device. They are skipped when the toolchain is missing.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from rehost import modbus_master as mm
from rehost.config import parse_config
from rehost.devices.rs485 import Rs485Bus
from rehost.errors import ConfigError, ModbusError
from rehost.machine import Machine
from rehost.modbus import crc16

_FW = Path(__file__).parent / "fw" / "stm32f103_modbus"
_GCC = shutil.which("arm-none-eabi-gcc")
_OBJCOPY = shutil.which("arm-none-eabi-objcopy")
requires_arm_gcc = pytest.mark.skipif(_GCC is None or _OBJCOPY is None, reason="arm-none-eabi-gcc is not installed")

# State block at the SRAM base (see slave.c).
MAGIC, SYSCLK_OK, FRAMES_OK, CRC_ERRORS, EXCEPTIONS, DE_SEEN = (0x20000000 + 4 * i for i in range(6))
COILS, INPUTS, HOLDING = 0x20000018, 0x20000058, 0x20000098


# --- CRC, framing, timing (no firmware) ---------------------------------------


def test_crc16_known_vectors():
    # The classic read-holding-registers request from the Modbus over serial line guide.
    assert crc16(bytes.fromhex("010300000001")) == 0x0A84
    assert mm.with_crc(bytes.fromhex("010300000001")).hex() == "01030000000184" + "0a"
    assert mm.with_crc(bytes.fromhex("1103006B0003")).hex() == "1103006b00037687"  # the guide's example


def test_request_builders_match_the_spec_examples():
    assert mm.read_coils(0x11, 0x13, 0x25).hex() == "1101001300250e84"
    assert mm.write_single_coil(0x11, 0xAC, True).hex() == "110500acff004e8b"
    assert mm.write_single_register(0x11, 1, 3).hex() == "1106000100039a9b"
    assert mm.write_multiple_coils(0x11, 0x13, [True, False, True, True, False, False, True, True, True, False]).hex() == (
        "110f0013000a02cd01" + "bf0b"
    )
    assert mm.write_multiple_registers(0x11, 1, [0x000A, 0x0102]).hex() == "11100001000204000a0102c6f0"


def test_builders_reject_out_of_range_values():
    with pytest.raises(ModbusError):
        mm.read_holding_registers(1, 0, 126)
    with pytest.raises(ModbusError):
        mm.read_coils(1, 0, 2001)
    with pytest.raises(ModbusError):
        mm.write_single_register(248, 0, 0)
    with pytest.raises(ModbusError):
        mm.write_multiple_registers(1, 0, [])
    with pytest.raises(ModbusError):
        mm.ModbusMaster(Rs485Bus()).submit(b"\x01\x03\x00\x00\x00\x01\x00\x00")  # bad CRC


def test_decode_reply_values_exceptions_and_mismatches():
    from rehost.modbus import parse_frame

    req = mm.read_coils(1, 0, 10)
    reply = parse_frame(mm.with_crc(bytes([1, 1, 2, 0b10110101, 0b10])))
    values, problem = mm.decode_reply(req, reply)
    assert problem is None and values == [True, False, True, False, True, True, False, True, False, True]
    wrong_unit = parse_frame(mm.with_crc(bytes([2, 1, 2, 0, 0])))
    assert "unit 2" in mm.decode_reply(req, wrong_unit)[1]
    exc = parse_frame(mm.with_crc(bytes([1, 0x81, 2])))
    assert mm.decode_reply(req, exc) == (None, None)
    short = parse_frame(mm.with_crc(bytes([1, 1, 1, 0])))
    assert "byte count" in mm.decode_reply(req, short)[1]


def test_bus_char_time_and_modbus_silence():
    bus = Rs485Bus(baud=9600, bits_per_char=11, hz=72_000_000)
    assert bus.char_cycles == 82500  # 11 bits at 9600 baud, in 72 MHz cycles
    assert bus.silence_cycles() == round(3.5 * 82500)
    fast = Rs485Bus(baud=115200, bits_per_char=11, hz=72_000_000)
    # Above 19200 baud the guide fixes the silence at 1.75 ms, which is longer than 3.5 characters here.
    assert fast.silence_cycles() == round(0.00175 * 72_000_000)
    assert fast.silence_cycles() > round(3.5 * fast.char_cycles)


def test_bus_orders_characters_logs_frames_and_detects_collisions():
    bus = Rs485Bus(baud=9600, bits_per_char=10, hz=9600)  # one cycle per bit, ten per character
    seen: list[tuple[str, int]] = []

    class Tap:
        name = "tap"

        def on_char(self, char, bus):
            seen.append((char.source, char.byte))

        def on_tick(self, now, bus):
            pass

    bus.attach(Tap())
    bus.transmit("a", b"\x01\x02", start=0)  # ends at 20
    bus.transmit("a", b"\x03", start=100)  # a gap of 80 cycles, over 3.5 characters (35)
    bus.advance(500)
    assert seen == [("a", 1), ("a", 2), ("a", 3)]
    assert [(f.source, f.data) for f in bus.frames] == [("a", b"\x01\x02"), ("a", b"\x03")]
    # Two sources on the wire at once destroy each other.
    bus.transmit("a", b"\x10", start=600)
    bus.transmit("b", b"\x20", start=605)
    bus.advance(900)
    assert bus.collisions == 2
    assert seen[-1] == ("a", 3)


def test_master_waits_for_silence_then_times_out_with_no_slave():
    bus = Rs485Bus(baud=9600, bits_per_char=11, hz=1_000_000)
    master = mm.ModbusMaster(bus, timeout=0.05)
    txn = master.read_holding_registers(1, 0, 1)
    broadcast = master.write_single_register(0, 5, 7)
    t = 0
    while not (txn.done and broadcast.done) and t < 2_000_000:
        t += 500
        bus.advance(t)
    assert txn.error == "timeout" and not txn.ok
    assert txn.sent_at >= bus.silence_cycles()  # first request waited 3.5 characters of quiet
    assert broadcast.state == "done" and broadcast.error is None  # no reply expected
    assert broadcast.sent_at >= txn.done_at  # one request at a time
    assert any("timeout" in line for line in master.log)


def test_master_parses_a_scripted_slave_and_an_exception():
    bus = Rs485Bus(baud=9600, bits_per_char=11, hz=1_000_000)

    class Slave:
        name = "slave"

        def __init__(self):
            self.buf = bytearray()
            self.last = 0

        def on_char(self, char, bus):
            if char.source is not self:
                self.buf.append(char.byte)
                self.last = char.end

        def on_tick(self, now, bus):
            if self.buf and now - self.last >= bus.silence_cycles():
                req, self.buf = bytes(self.buf), bytearray()
                if req[1] == 3:
                    body = bytes([req[0], 3, 4, 0x12, 0x34, 0x56, 0x78])
                else:
                    body = bytes([req[0], req[1] | 0x80, 1])
                bus.transmit(self, mm.with_crc(body), start=now)

    bus.attach(Slave())
    master = mm.ModbusMaster(bus, timeout=1.0)
    ok = master.read_holding_registers(1, 0, 2)
    bad = master.write_single_coil(1, 0, True)
    t = 0
    while not (ok.done and bad.done) and t < 5_000_000:
        t += 500
        bus.advance(t)
    assert ok.ok and ok.values == [0x1234, 0x5678]
    assert bad.exception_code == 1 and bad.exception == "illegal function" and not bad.ok


# --- chip profile and config --------------------------------------------------


def _board(**extra):
    config = {
        "name": "fx3u-ish",
        "arch": "cortex-m",
        "chip": "stm32f103",
        "devices": [
            {"name": "rs485", "kind": "uart_rs485", "peripheral": "usart3", "de": "PA14", "re": "tied", "baud": 500000, "format": "8E1", "min_silence_us": 0}
        ],
        "run": {"execution": "block", "timeout_ms": 120_000, "max_instructions": 20_000_000, "halt_on_bkpt": True},
    }
    config.update(extra)
    return config


def test_stm32f103_profile_memory_map_clocks_and_gpio():
    machine = Machine(parse_config(_board(devices=[])))
    assert machine.backend.cpu_name == "cortex-m3"
    names = {p.name for p in machine.peripherals}
    assert {"rcc", "gpioa", "usart1", "usart3", "afio", "dbgmcu"} <= names
    assert machine.peripheral("dbgmcu").read(0, 4) == 0x10036414
    rcc = machine.peripheral("rcc")
    assert rcc.cpu_hz() == 8_000_000
    # HSE + PLL x9, APB1 /2: the F1 reference-manual clock tree.
    rcc.write(0x00, 4, rcc.read(0x00, 4) | 1 << 16)
    rcc.write(0x04, 4, (1 << 16) | (7 << 18) | (4 << 8) | 2)
    assert rcc.read(0x00, 4) & (1 << 17)  # HSERDY follows HSEON
    assert (rcc.read(0x04, 4) >> 2) & 3 == 2  # SWS follows SW
    assert rcc.cpu_hz() == 72_000_000 and rcc.clocks["pclk1"] == 36_000_000 and rcc.clocks["pclk2"] == 72_000_000
    gpio = machine.peripheral("gpioa")
    assert gpio.read(0x00, 4) == 0x44444444  # reset: floating inputs
    seen: list[int] = []
    gpio.watch(14, seen.append)
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))  # PA14 output
    gpio.write(0x10, 4, 1 << 14)  # BSRR set
    assert gpio.read(0x08, 4) & (1 << 14)
    gpio.write(0x14, 4, 1 << 14)  # BRR clear
    assert not gpio.read(0x08, 4) & (1 << 14)
    assert seen == [0, 1, 0]


def test_rs485_device_rejects_a_non_usart_and_two_on_one_usart():
    with pytest.raises(ConfigError, match="not a USART"):
        Machine(parse_config(_board(devices=[{"name": "x", "kind": "uart_rs485", "peripheral": "spi1", "de": "PA14"}])))
    two = _board()["devices"] * 2
    with pytest.raises(ConfigError, match="already has"):
        Machine(parse_config(_board(devices=two)))
    with pytest.raises(ConfigError, match="format"):
        parse_config(_board(devices=[{"name": "x", "kind": "uart_rs485", "peripheral": "usart3", "format": "9X1"}]))


# --- transceiver behavior on a bare machine -----------------------------------


def _bare_machine(**device):
    spec = {"name": "rs485", "kind": "uart_rs485", "peripheral": "usart3", "de": "PA14", "baud": 500000, "format": "8N1"}
    spec.update(device)
    machine = Machine(parse_config(_board(devices=[spec])))
    return machine, machine.peripheral("usart3"), machine.peripheral("gpioa")


def _drive(uart, cycles):
    uart.tick_serial(1, cycles)


def test_transceiver_drops_bytes_while_de_is_low_and_sends_them_while_high():
    _machine, uart, gpio = _bare_machine(follow_usart=False)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))  # PA14 output, low
    uart.write(0x04, 1, 0x55)
    assert link.stats.tx_blocked == 1 and uart.read(0x00, 4) & 0x80  # lost, TXE already back
    _drive(uart, link.bus.char_cycles + 1)
    assert link.bus.chars_delivered == 0 and uart.read(0x00, 4) & 0x40  # TC after one char time
    gpio.write(0x10, 4, 1 << 14)  # DE high
    for byte in (0xAA, 0xBB):
        uart.write(0x04, 1, byte)
    assert not uart.read(0x00, 4) & 0x40  # TC low while shifting
    _drive(uart, 3 * link.bus.char_cycles)
    assert link.bus.chars_delivered == 2
    assert link.stats.tx_chars == 3


def test_tx_is_paced_by_baud_tc_and_txe_semantics():
    _machine, uart, gpio = _bare_machine(follow_usart=False)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))
    gpio.write(0x10, 4, 1 << 14)
    char = link.bus.char_cycles
    uart.write(0x04, 1, 1)
    assert uart.read(0x00, 4) & 0x80  # TXE: moved to the shifter at once
    uart.write(0x04, 1, 2)
    assert not uart.read(0x00, 4) & 0x80  # second byte is held in DR
    _drive(uart, char)
    assert uart.read(0x00, 4) & 0x80 and not uart.read(0x00, 4) & 0x40
    _drive(uart, char)
    assert uart.read(0x00, 4) & 0xC0 == 0xC0


def test_dropping_de_before_tc_truncates_the_byte():
    _machine, uart, gpio = _bare_machine(follow_usart=False)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))
    gpio.write(0x10, 4, 1 << 14)
    uart.write(0x04, 1, 0x7E)
    _drive(uart, link.bus.char_cycles // 2)
    gpio.write(0x14, 4, 1 << 14)  # DE low mid-character
    _drive(uart, link.bus.char_cycles)
    assert link.stats.tx_truncated == 1 and link.bus.chars_delivered == 0


def test_receiver_follows_re_and_echoes_without_it():
    # /RE tied to DE: receiver off while DE is high, on otherwise.
    _machine, uart, gpio = _bare_machine(follow_usart=False, re="tied")
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))
    link.bus.transmit("host", b"\x11", start=0)
    _drive(uart, 2 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"\x11"
    uart.rx.clear()
    gpio.write(0x10, 4, 1 << 14)  # DE high -> receiver off
    link.bus.transmit("host", b"\x22", start=3 * link.bus.char_cycles)
    uart.write(0x04, 1, 0x33)  # and no echo of our own byte either
    _drive(uart, 6 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"" and link.stats.rx_gated >= 2
    # No re pin at all: always listening, so our own transmission is heard back.
    _machine, uart, gpio = _bare_machine(follow_usart=False)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))
    gpio.write(0x10, 4, 1 << 14)
    uart.write(0x04, 1, 0x44)
    _drive(uart, 2 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"\x44"


def test_baud_mismatch_is_noise_and_a_separate_re_pin_is_active_low():
    _machine, uart, gpio = _bare_machine(follow_usart=False, re={"port": "a", "pin": 13}, baud=9600)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22200000 | (gpio.read(0x04, 4) & 0x000FFFFF))  # PA13, PA14 outputs
    link.bus.transmit("host", b"\x01", start=0)
    _drive(uart, 2 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"\x01"  # /RE low (reset ODR is 0): listening
    gpio.write(0x10, 4, 1 << 13)  # /RE high: receiver off
    link.bus.transmit("host", b"\x02", start=4 * link.bus.char_cycles)
    _drive(uart, 8 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"\x01" and link.stats.rx_gated == 1
    # Firmware following the USART at the wrong rate hears noise.
    _machine, uart, gpio = _bare_machine(baud=9600)
    link = uart.rs485
    uart.write(0x08, 4, 312)  # BRR 312 on the 8 MHz HSI clock is 25.6 kbaud, not the 9600 of the bus
    uart.write(0x0C, 4, (1 << 13) | (1 << 2))
    link.bus.transmit("host", b"\x05", start=0)
    _drive(uart, 3 * link.bus.char_cycles)
    assert bytes(uart.rx) == b"" and link.stats.framing_errors == 1


def test_transceiver_snapshot_round_trip():
    _machine, uart, gpio = _bare_machine(follow_usart=False)
    link = uart.rs485
    gpio.write(0x04, 4, 0x22000000 | (gpio.read(0x04, 4) & 0x00FFFFFF))
    gpio.write(0x10, 4, 1 << 14)
    uart.write(0x04, 1, 0x99)
    state = uart.snapshot_state()
    _drive(uart, 5 * link.bus.char_cycles)
    uart.restore_state(state)
    assert uart.rs485.stats.tx_chars == 1 and not uart.read(0x00, 4) & 0x40


# --- end to end with a firmware slave -----------------------------------------


def _build_slave(tmp: Path) -> bytes:
    elf, binary = tmp / "slave.elf", tmp / "slave.bin"
    subprocess.check_call(
        [_GCC, "-mcpu=cortex-m3", "-mthumb", "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
         f"-Wl,-T,{_FW / 'linker.ld'}", "-o", str(elf), str(_FW / "slave.c")]
    )
    subprocess.check_call([_OBJCOPY, "-O", "binary", str(elf), str(binary)])
    return binary.read_bytes()


@pytest.fixture(scope="module")
def slave_image(tmp_path_factory):
    if _GCC is None or _OBJCOPY is None:
        pytest.skip("arm-none-eabi-gcc is not installed")
    return _build_slave(tmp_path_factory.mktemp("slave"))


def _slave_machine(image: bytes):
    machine = Machine(parse_config(_board()))
    machine.load_image(image)
    bus = machine.peripheral("usart3").rs485.bus
    master = mm.ModbusMaster(bus, start_delay=0.002, timeout=0.005, broadcast_wait=0.002, stop_machine=machine)
    return machine, master


def _u16(machine, address, count=1):
    data = machine.read_memory(address, 2 * count)
    return [int.from_bytes(data[i : i + 2], "little") for i in range(0, len(data), 2)]


@requires_arm_gcc
def test_firmware_slave_answers_every_function_code(slave_image):
    machine, master = _slave_machine(slave_image)
    t = {
        "rh": master.read_holding_registers(1, 2, 3),
        "ri": master.read_input_registers(1, 1, 2),
        "rc": master.read_coils(1, 0, 10),
        "rd": master.read_discrete_inputs(1, 0, 4),
        "wc": master.write_single_coil(1, 5, True),
        "wr": master.write_single_register(1, 10, 0xBEEF),
        "wmc": master.write_multiple_coils(1, 16, [True, False, True, True, False, True, False, False, True]),
        "wmr": master.write_multiple_registers(1, 20, [1, 2, 3, 0xFFFF]),
        "check": master.read_holding_registers(1, 10, 1),
        "checkr": master.read_holding_registers(1, 20, 4),
        "checkc": master.read_coils(1, 16, 9),
    }
    result = machine.run()
    assert result.status == "halted" and "modbus master idle" in result.detail, (result.status, result.detail, master.log)
    assert machine.read_u32(MAGIC) == 0x485 and machine.read_u32(SYSCLK_OK) == 1
    assert machine.read_u32(DE_SEEN) == 1  # DE really was high while the firmware transmitted
    assert all(txn.ok for txn in t.values()), [str(x) for x in t.values()]
    assert t["rh"].values == [0x1002, 0x1003, 0x1004]
    assert t["ri"].values == [0x2003, 0x2006]
    assert t["rc"].values == [i % 3 == 0 for i in range(10)]
    assert t["rd"].values == [True, False, True, False]
    assert t["wc"].values == [True] and t["wr"].values == [0xBEEF]
    assert t["check"].values == [0xBEEF] and t["checkr"].values == [1, 2, 3, 0xFFFF]
    assert t["checkc"].values == [True, False, True, True, False, True, False, False, True]
    assert machine.read_memory(COILS + 5, 1) == b"\x01"
    assert _u16(machine, HOLDING + 40, 4) == [1, 2, 3, 0xFFFF]
    assert machine.read_u32(FRAMES_OK) == len(t) and machine.read_u32(CRC_ERRORS) == 0


@requires_arm_gcc
def test_firmware_slave_exceptions_wrong_unit_broadcast_and_bad_crc(slave_image):
    machine, master = _slave_machine(slave_image)
    bad_fn = master.submit(mm.with_crc(bytes([1, 0x2B, 0, 0, 0, 0])), label="unsupported function")
    bad_addr = master.read_holding_registers(1, 30, 5)
    good_coil = master.write_single_coil(1, 0, True)
    bad_value = master.submit(mm.with_crc(bytes([1, 5, 0, 1, 0x12, 0x34])), label="coil value 0x1234")
    elsewhere = master.read_holding_registers(7, 0, 1)  # another unit: no answer
    broadcast = master.write_single_register(0, 3, 0x0A0A)  # applied, never answered
    after = master.read_holding_registers(1, 3, 1)
    machine.run()
    assert bad_fn.exception_code == 1
    assert bad_addr.exception_code == 2 and bad_addr.exception == "illegal data address"
    assert good_coil.ok
    assert bad_value.exception_code == 3
    assert elsewhere.error == "timeout"
    assert broadcast.state == "done" and broadcast.reply is None
    assert after.values == [0x0A0A]  # the broadcast write landed
    assert machine.read_u32(EXCEPTIONS) == 3


@requires_arm_gcc
def test_firmware_ignores_a_corrupt_frame_and_the_bus_log_shows_the_exchange(slave_image):
    machine, master = _slave_machine(slave_image)
    bus = machine.peripheral("usart3").rs485.bus
    good = mm.read_holding_registers(1, 0, 1)
    broken = bytearray(good)
    broken[-1] ^= 0xFF
    # Send the broken frame by hand (submit insists on a valid CRC), then a good request.
    bus.transmit(master, bytes(broken), start=bus.cycles(0.003))
    later = master.read_holding_registers(1, 0, 1)
    master._not_before = bus.cycles(0.006)
    machine.run()
    assert later.values == [0x1000]
    assert machine.read_u32(CRC_ERRORS) == 1 and machine.read_u32(FRAMES_OK) == 1
    sources = [(frame.source_name, frame.data) for frame in bus.frames]
    assert sources[0][1] == bytes(broken)
    assert sources[-1][0] == "rs485" and sources[-1][1][:3] == bytes([1, 3, 2])  # the slave's reply, CRC and all
    # Frames are separated by at least 3.5 characters of silence.
    for earlier, nxt in zip(bus.frames, bus.frames[1:]):
        assert nxt.start - earlier.end >= bus.silence_cycles() - 1


@requires_arm_gcc
def test_reply_comes_after_the_request_and_never_overlaps_it(slave_image):
    machine, master = _slave_machine(slave_image)
    bus = machine.peripheral("usart3").rs485.bus
    txn = master.read_holding_registers(1, 0, 8)
    machine.run()
    assert txn.ok and bus.collisions == 0
    request, reply = bus.frames[0], bus.frames[1]
    assert request.data == txn.request and reply.data == txn.reply_raw
    assert reply.start >= request.end + bus.silence_cycles() - 1
    assert machine.peripheral("usart3").rs485.stats.tx_truncated == 0


@requires_arm_gcc
def test_pty_bridge_carries_a_request_from_a_real_file_descriptor(slave_image):
    import os
    import threading
    import time

    machine = Machine(parse_config(_board()))
    machine.load_image(slave_image)
    bus = machine.peripheral("usart3").rs485.bus
    bridge = mm.PtyBridge(bus, frame_wait=0.01, start_delay=0.002)  # held until the firmware is up
    answer: list[bytes] = []

    def tool():
        fd = os.open(bridge.path, os.O_RDWR | os.O_NOCTTY)
        os.set_blocking(fd, False)
        try:
            time.sleep(0.3)
            os.write(fd, mm.read_holding_registers(1, 0, 2))
            deadline = time.monotonic() + 30
            buf = b""
            while time.monotonic() < deadline and len(buf) < 9:
                time.sleep(0.01)
                try:
                    buf += os.read(fd, 64)
                except BlockingIOError:
                    pass
            answer.append(buf)
        finally:
            os.close(fd)
            machine.request_stop("halted", "tool done")

    thread = threading.Thread(target=tool)
    thread.start()
    try:
        machine.run()
    finally:
        thread.join()
        bridge.close()
    assert answer and answer[0] == mm.with_crc(bytes([1, 3, 4, 0x10, 0x00, 0x10, 0x01]))


def test_example_board_file_loads():
    example = Path(__file__).parent.parent / "examples" / "stm32f103_rs485_modbus.yaml"
    machine = Machine.from_path(example)
    link = machine.peripheral("usart3").rs485
    assert link.de == ("a", 14) and link.re == "tied" and link.bus.baud == 9600 and link.bus.bits_per_char == 11
