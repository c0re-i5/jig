# SPDX-License-Identifier: MIT
"""The ST7567/ST7565/UC1701-style 128x64 LCD model: commands, page mode, the screen, PNG and text output, board wiring."""

from __future__ import annotations

import struct
import zlib

import pytest

from rehost.config import parse_config
from rehost.devices import St7567
from rehost.devices.st7567 import encode_png
from rehost.errors import ConfigError
from rehost.machine import Machine

SPI1 = 0x40013000
GPIOA = 0x40020000
GPIOB = 0x40020400
GPIOD = 0x40020C00
GPIOE = 0x40021000


def lcd(**kw) -> St7567:
    dev = St7567(**kw)
    dev.select(0)
    return dev


def cmd(dev: St7567, *bytes_: int) -> None:
    dev.set_a0(0)
    for b in bytes_:
        assert dev.transfer(b) == 0xFF


def data(dev: St7567, *bytes_: int) -> None:
    dev.set_a0(1)
    for b in bytes_:
        dev.transfer(b)


def goto(dev: St7567, page: int, col: int) -> None:
    cmd(dev, 0xB0 | page, 0x10 | (col >> 4), col & 0x0F)


def png_info(blob: bytes) -> tuple[int, int, bytes]:
    assert blob[:8] == b"\x89PNG\r\n\x1a\n"
    pos, width, height, idat = 8, 0, 0, b""
    while pos < len(blob):
        (length,) = struct.unpack(">I", blob[pos : pos + 4])
        kind, payload = blob[pos + 4 : pos + 8], blob[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", blob[pos + 8 + length : pos + 12 + length])
        assert crc == zlib.crc32(kind + payload) & 0xFFFFFFFF
        if kind == b"IHDR":
            width, height = struct.unpack(">II", payload[:8])
        elif kind == b"IDAT":
            idat += payload
        pos += 12 + length
    return width, height, zlib.decompress(idat)


# --- bus protocol -----------------------------------------------------------------------------


def test_nothing_happens_while_cs_is_high_and_miso_is_idle():
    dev = St7567()
    cmd(dev, 0xAF)
    assert dev.display_on is False and dev.commands == 0
    dev.select(0)
    cmd(dev, 0xAF)
    assert dev.display_on is True and dev.transfer(0x55) == 0xFF


def test_a0_low_is_a_command_and_high_is_data():
    dev = lcd()
    goto(dev, 2, 5)
    data(dev, 0xAA, 0x55)
    assert dev.page(2)[5:7] == bytes([0xAA, 0x55])
    assert dev.commands == 3 and dev.data_bytes == 2


def test_power_up_state():
    dev = St7567()
    assert (dev.display_on, dev.all_on, dev.reverse, dev.adc_reverse, dev.shl_reverse) == (False,) * 5
    assert (dev.start_line, dev.page_address, dev.column_address, dev.volume) == (0, 0, 0, 0x20)


@pytest.mark.parametrize("byte,attr,expected", [
    (0xAF, "display_on", True), (0xAE, "display_on", False),
    (0xA1, "adc_reverse", True), (0xA0, "adc_reverse", False),
    (0xC8, "shl_reverse", True), (0xC0, "shl_reverse", False),
    (0xA7, "reverse", True), (0xA6, "reverse", False),
    (0xA5, "all_on", True), (0xA4, "all_on", False),
    (0xA3, "bias", 1), (0xA2, "bias", 0),
    (0x2F, "power", 7), (0x28, "power", 0),
    (0x25, "regulator", 5), (0x20, "regulator", 0),
    (0x7F, "start_line", 63), (0x40, "start_line", 0), (0x45, "start_line", 5),
])
def test_single_byte_commands(byte, attr, expected):
    dev = lcd()
    cmd(dev, 0xAE, 0xA0, 0xC0, 0xA6, 0xA4)
    cmd(dev, byte)
    assert getattr(dev, attr) == expected


def test_electronic_volume_booster_and_indicator_take_a_second_byte():
    dev = lcd()
    cmd(dev, 0x81, 0x27, 0xF8, 0x00, 0xAC, 0x00)
    assert (dev.volume, dev.booster, dev.indicator) == (0x27, 0, 0)
    cmd(dev, 0x81, 0xFF)
    assert dev.volume == 0x3F
    cmd(dev, 0xF8, 0x03)
    assert dev.booster == 3
    cmd(dev, 0xAC, 0x01)
    assert dev.indicator == 1
    cmd(dev, 0xAD)
    assert dev.indicator == 0
    assert dev.unknown_commands == {}, "the second byte was not run as a command"


def test_second_byte_is_dropped_if_cs_goes_high_in_between():
    dev = lcd()
    cmd(dev, 0x81)
    dev.select(1)
    dev.select(0)
    cmd(dev, 0xAF)
    assert dev.display_on is True and dev.volume == 0x20


def test_nop_and_unknown_commands():
    dev = lcd()
    cmd(dev, 0xE3, 0xE3, 0xDE, 0xDE, 0xFA)
    assert dev.unknown_commands == {0xDE: 2, 0xFA: 1}


def test_column_address_high_and_low_nibbles_combine():
    dev = lcd()
    cmd(dev, 0x17, 0x0A)
    assert dev.column_address == 0x7A
    cmd(dev, 0x12)
    assert dev.column_address == 0x2A
    cmd(dev, 0x03)
    assert dev.column_address == 0x23


def test_column_auto_increments_and_stops_at_the_last_column():
    dev = lcd()
    goto(dev, 0, 129)
    data(dev, 1, 2, 3, 4, 5)
    assert dev.page(0)[129:132] == bytes([1, 2, 5]), "the address sticks at column 131"
    assert dev.column_address == 131
    assert dev.page(1) == bytes(132), "no wrap into the next page"


def test_pages_are_independent_and_page_eight_is_the_icon_line():
    dev = lcd()
    for page in range(9):
        goto(dev, page, 0)
        data(dev, page + 1)
    assert [dev.page(p)[0] for p in range(9)] == list(range(1, 10))
    assert len(dev.snapshot()) == 9 * 132


def test_soft_reset_command_keeps_ram_but_resets_registers():
    dev = lcd()
    cmd(dev, 0xAF, 0xA1, 0xC8, 0x45, 0x81, 0x10)
    goto(dev, 0, 0)
    data(dev, 0x77)
    cmd(dev, 0xE2)
    assert (dev.display_on, dev.adc_reverse, dev.shl_reverse, dev.start_line, dev.volume) == (False, False, False, 0, 0x20)
    assert dev.page(0)[0] == 0x77 and dev.resets == 0


def test_reset_pin_is_active_low_and_blocks_the_bus_while_low():
    dev = lcd()
    cmd(dev, 0xAF)
    dev.set_reset(0)
    assert dev.display_on is False and dev.resets == 1
    cmd(dev, 0xAF)
    assert dev.display_on is False, "held in reset"
    dev.set_reset(1)
    cmd(dev, 0xAF)
    assert dev.display_on is True
    dev.set_reset(1)
    assert dev.resets == 1, "a level, not an edge, that did not change"


def test_read_modify_write_restores_the_column():
    dev = lcd()
    goto(dev, 0, 10)
    cmd(dev, 0xE0)
    data(dev, 1, 2, 3)
    cmd(dev, 0xEE)
    assert dev.column_address == 10 and dev.rmw is False


# --- the screen -------------------------------------------------------------------------------


def lit(dev: St7567) -> set[tuple[int, int]]:
    return {(x, y) for y, row in enumerate(dev.pixels()) for x, v in enumerate(row) if v}


def test_display_off_shows_nothing_and_all_on_lights_everything():
    dev = lcd()
    goto(dev, 0, 0)
    data(dev, 0xFF)
    assert lit(dev) == set(), "RAM is kept while the display is off"
    cmd(dev, 0xAF)
    assert lit(dev) == {(0, y) for y in range(8)}
    cmd(dev, 0xA5)
    assert len(lit(dev)) == 128 * 64
    cmd(dev, 0xA4)
    assert lit(dev) == {(0, y) for y in range(8)}


def test_bit_zero_is_the_top_line_of_a_page():
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 3, 7)
    data(dev, 0b00000101)
    assert lit(dev) == {(7, 24), (7, 26)}


def test_reverse_inverts_the_picture():
    dev = lcd()
    cmd(dev, 0xAF, 0xA7)
    assert len(lit(dev)) == 128 * 64
    goto(dev, 0, 0)
    data(dev, 0xFF)
    assert (0, 0) not in lit(dev) and (1, 0) in lit(dev)


def test_adc_reverse_mirrors_columns():
    dev = lcd()
    cmd(dev, 0xAF, 0xA1)
    goto(dev, 0, 131)
    data(dev, 1)
    assert lit(dev) == {(0, 0)}, "column 131 is the left most segment"


def test_shl_reverse_flips_the_lines():
    dev = lcd()
    cmd(dev, 0xAF, 0xC8)
    goto(dev, 0, 0)
    data(dev, 1)
    assert lit(dev) == {(0, 63)}
    flipped = lcd(com0="bottom")
    cmd(flipped, 0xAF, 0xC8)
    goto(flipped, 0, 0)
    data(flipped, 1)
    assert lit(flipped) == {(0, 0)}, "with COM0 at the bottom, 0xC8 is the upright setting"


def test_start_line_scrolls_the_picture_up():
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 1, 0)
    data(dev, 1)
    assert lit(dev) == {(0, 8)}
    cmd(dev, 0x40 | 8)
    assert lit(dev) == {(0, 0)}
    cmd(dev, 0x40 | 9)
    assert lit(dev) == {(0, 63)}, "wraps around"


def test_column_offset_selects_the_visible_window():
    dev = lcd(column_offset=4)
    cmd(dev, 0xAF)
    goto(dev, 0, 3)
    data(dev, 1, 1)
    assert lit(dev) == {(0, 0)}


def test_contrast_does_not_change_the_pixels():
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 0, 0)
    data(dev, 0x0F)
    before = dev.pixels()
    cmd(dev, 0x81, 0x3F)
    assert dev.pixels() == before and dev.volume == 0x3F


def test_text_preview_uses_half_blocks():
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 0, 0)
    data(dev, 0b00000001, 0b00000010, 0b00000011)
    lines = dev.text(border=False).splitlines()
    assert len(lines) == 32 and len(lines[0]) == 128
    assert lines[0][:4] == "\u2580\u2584\u2588 "
    bordered = dev.text().splitlines()
    assert bordered[0] == "+" + "-" * 128 + "+" and len(bordered) == 34


def test_png_export_has_the_right_size_and_pixels(tmp_path):
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 0, 0)
    data(dev, 1)
    width, height, raw = png_info(dev.png(scale=2, border=0, on=(1, 2, 3), off=(9, 9, 9)))
    assert (width, height) == (256, 128)
    stride = 1 + width * 3
    assert raw[0] == 0 and raw[1:4] == bytes([1, 2, 3]) and raw[4:7] == bytes([1, 2, 3])
    assert raw[7:10] == bytes([9, 9, 9])
    assert raw[stride * 2 + 1 : stride * 2 + 4] == bytes([9, 9, 9]), "row 1 is off"
    path = dev.save_png(tmp_path / "sub" / "shot.png")
    assert png_info(path.read_bytes())[:2] == (4 * 128 + 16, 4 * 64 + 16), "default scale 4, border 2 px"


def test_encode_png_handles_an_empty_border_and_tiny_images():
    assert png_info(encode_png([[1]], scale=1))[:2] == (1, 1)
    assert png_info(encode_png([[1, 0], [0, 1]], scale=3, border=1))[:2] == (12, 12)


# --- frame dumps ------------------------------------------------------------------------------


def draw_frame(dev: St7567, value: int) -> None:
    dev.select(0)
    for page in range(8):
        goto(dev, page, 0)
        data(dev, value)
    dev.select(1)


def test_a_frame_is_counted_when_cs_rises_after_the_last_page():
    dev = lcd()
    cmd(dev, 0xAF)
    goto(dev, 3, 0)
    data(dev, 1)
    dev.select(1)
    assert dev.frames == 0, "page 3 is not a full refresh"
    draw_frame(dev, 1)
    draw_frame(dev, 1)
    assert dev.frames == 2


def test_frame_dumps_skip_unchanged_pictures_and_stop_at_the_cap(tmp_path):
    dev = St7567(dump_dir=tmp_path / "frames", dump_max=2)
    dev.select(0)
    cmd(dev, 0xAF)
    dev.select(1)
    draw_frame(dev, 0x01)
    draw_frame(dev, 0x01)
    draw_frame(dev, 0x02)
    draw_frame(dev, 0x04)
    assert dev.frames == 4 and dev.frames_dumped == 2
    assert sorted(p.name for p in (tmp_path / "frames").iterdir()) == ["frame_0001.png", "frame_0002.png"]
    assert dev.dumped_files[0].endswith("frame_0001.png")


def test_no_dump_directory_means_no_files(tmp_path):
    dev = lcd()
    cmd(dev, 0xAF)
    draw_frame(dev, 1)
    assert dev.frames == 1 and dev.frames_dumped == 0 and list(tmp_path.iterdir()) == []


# --- state ------------------------------------------------------------------------------------


def test_snapshot_state_round_trip():
    dev = lcd()
    cmd(dev, 0xAF, 0xA1, 0x81, 0x30, 0x45)
    goto(dev, 2, 9)
    data(dev, 0xDE, 0xAD)
    cmd(dev, 0x81)
    state = dev.snapshot_state()
    goto(dev, 0, 0)
    data(dev, 0xFF)
    cmd(dev, 0xAE)
    dev.restore_state(state)
    assert dev.display_on and dev.adc_reverse and dev.start_line == 5 and dev.volume == 0x30
    assert dev.page(2)[9:11] == bytes([0xDE, 0xAD]) and dev.page(0)[0] == 0
    cmd(dev, 0x12)
    assert dev.volume == 0x12, "the pending second byte survived"


def test_constructor_rejects_bad_geometry():
    for kw in ({"variant": "ssd1306"}, {"width": 4}, {"height": 12}, {"column_offset": 5}, {"com0": "left"}):
        with pytest.raises(ValueError):
            St7567(**kw)


# --- board file wiring ------------------------------------------------------------------------


def _board(devices: list[dict]) -> Machine:
    return Machine(parse_config({
        "name": "lcd-board", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f", "devices": devices,
    }))


def _spec(**extra) -> dict:
    spec = {"name": "lcd", "kind": "spi_lcd_st7567", "peripheral": "spi1", "cs": "PA4", "dc": "PA3"}
    spec.update(extra)
    return spec


def _out(machine: Machine, base: int, *pins: int) -> None:
    value = machine.read_mmio(base, 4)
    for pin in pins:
        value = (value & ~(3 << (2 * pin))) | (1 << (2 * pin))
    machine.write_mmio(base, value, 4)


def _pin(machine: Machine, base: int, pin: int, level: int) -> None:
    machine.write_mmio(base + 0x18, 1 << pin if level else 1 << (pin + 16), 4)


def _spi(machine: Machine, byte: int) -> None:
    machine.write_mmio(SPI1 + 0x0C, byte, 4)


def test_hardware_spi_with_cs_and_a0_pins():
    machine = _board([_spec(reset="PA2")])
    _out(machine, GPIOA, 2, 3, 4)
    _pin(machine, GPIOA, 2, 1)
    _pin(machine, GPIOA, 4, 1)
    lcd_ = machine.device("lcd")
    _pin(machine, GPIOA, 4, 0)
    _pin(machine, GPIOA, 3, 0)
    _spi(machine, 0xAF)
    _spi(machine, 0xB1)
    _pin(machine, GPIOA, 3, 1)
    _spi(machine, 0x3C)
    _pin(machine, GPIOA, 4, 1)
    _spi(machine, 0xFF)  # CS high: ignored
    assert lcd_.display_on and lcd_.page(1)[0] == 0x3C and lcd_.data_bytes == 1
    _pin(machine, GPIOA, 2, 0)
    assert lcd_.display_on is False, "reset pin watched"


def test_lcd_and_an_sd_card_can_share_one_spi_bus():
    machine = _board([
        {"name": "sd", "kind": "spi_sd", "peripheral": "spi1", "cs": "PB0", "size_mb": 1},
        _spec(),
    ])
    assert machine.device("sd") is not machine.device("lcd")
    _out(machine, GPIOA, 3, 4)
    _out(machine, GPIOB, 0)
    _pin(machine, GPIOB, 0, 1)
    _pin(machine, GPIOA, 4, 0)
    _pin(machine, GPIOA, 3, 0)
    _spi(machine, 0xAF)
    assert machine.device("lcd").display_on and machine.device("sd").selected is False


def test_bit_banged_spi_on_gpio_pins_of_different_ports():
    machine = _board([_spec(peripheral="gpioa", cs="PE11", dc="PD10", reset="PD9", sck="PA5", mosi="PA7")])
    for base, pins in ((GPIOA, (5, 7)), (GPIOD, (9, 10)), (GPIOE, (11,))):
        _out(machine, base, *pins)
    dev = machine.device("lcd")
    _pin(machine, GPIOD, 9, 1)
    _pin(machine, GPIOE, 11, 1)

    def send(byte: int, a0: int) -> None:
        _pin(machine, GPIOD, 10, a0)
        for bit in range(7, -1, -1):
            _pin(machine, GPIOA, 5, 0)
            _pin(machine, GPIOA, 7, byte >> bit & 1)
            _pin(machine, GPIOA, 5, 1)
        _pin(machine, GPIOA, 5, 0)

    send(0xAF, 0)  # CS still high
    assert dev.display_on is False
    _pin(machine, GPIOE, 11, 0)
    for byte, a0 in ((0xAF, 0), (0xB2, 0), (0x10, 0), (0x04, 0), (0x81, 1), (0x42, 1)):
        send(byte, a0)
    _pin(machine, GPIOE, 11, 1)
    assert dev.display_on and dev.page(2)[4:6] == bytes([0x81, 0x42])
    _pin(machine, GPIOE, 11, 0)
    for bit in range(3):  # a partial byte is dropped when CS goes high
        _pin(machine, GPIOA, 5, 1)
        _pin(machine, GPIOA, 5, 0)
    _pin(machine, GPIOE, 11, 1)
    _pin(machine, GPIOE, 11, 0)
    send(0xAE, 0)
    assert dev.display_on is False


def test_machine_snapshot_restores_a_bit_banged_lcd():
    machine = _board([_spec(peripheral="gpioa", cs="PE11", dc="PD10", sck="PA5", mosi="PA7")])
    dev = machine.device("lcd")
    dev.select(0)
    cmd(dev, 0xAF)
    goto(dev, 0, 0)
    data(dev, 0x99)
    snap = machine.snapshot()
    data(dev, 0x11)
    cmd(dev, 0xAE)
    machine.restore(snap)
    assert dev.display_on and dev.page(0)[0] == 0x99 and dev.page(0)[1] == 0


def test_machine_snapshot_restores_a_hardware_spi_lcd():
    machine = _board([_spec()])
    dev = machine.device("lcd")
    dev.select(0)
    cmd(dev, 0xAF)
    snap = machine.snapshot()
    cmd(dev, 0xAE)
    machine.restore(snap)
    assert dev.display_on


@pytest.mark.parametrize("bad,message", [
    ({"cs": None}, "cs is required"),
    ({"dc": None}, "dc is required"),
    ({"sck": "PA5"}, "sck and mosi together"),
    ({"width": 4}, "width"),
    ({"height": 13}, "height"),
    ({"variant": "ssd1306"}, "variant"),
    ({"column_offset": 9}, "column_offset"),
    ({"com0": "left"}, "com0"),
    ({"dump_max": -1}, "dump_max"),
    ({"dump_dir": ""}, "dump_dir"),
    ({"reset": "PQ1"}, "reset"),
    ({"bogus": 1}, "bogus"),
])
def test_config_validation(bad, message):
    spec = _spec()
    for key, value in bad.items():
        if value is None:
            spec.pop(key)
        else:
            spec[key] = value
    with pytest.raises(ConfigError, match=message):
        _board([spec])


def test_wiring_errors_name_the_problem():
    with pytest.raises(ConfigError, match="not a SPI peripheral"):
        _board([_spec(peripheral="usart1")])
    with pytest.raises(ConfigError, match="no GPIO port"):
        _board([_spec(dc="PZ3")])
    with pytest.raises(ConfigError, match="GPIO port of its sck"):
        _board([_spec(peripheral="spi1", sck="PA5", mosi="PA7")])
    with pytest.raises(ConfigError, match="sck pin is on GPIO port A"):
        _board([_spec(peripheral="gpiob", sck="PA5", mosi="PA7")])


def test_unknown_device_name_lists_the_known_ones():
    machine = _board([_spec()])
    with pytest.raises(KeyError, match="have lcd"):
        machine.device("nope")
