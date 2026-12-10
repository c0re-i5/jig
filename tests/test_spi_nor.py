# SPDX-License-Identifier: MIT
"""SPI NOR flash model (W25Qxx command set) and its board-file wiring."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.devices import SpiNor
from rehost.errors import ConfigError
from rehost.machine import Machine

SPI1 = 0x40013000
GPIOA = 0x40020000
GPIOB = 0x40020400


def txn(dev: SpiNor, *data: int, read: int = 0) -> list[int]:
    """One chip-select cycle. Returns the bytes clocked back, including the command bytes."""
    dev.select(0)
    out = [dev.transfer(byte) for byte in data]
    out += [dev.transfer(0) for _ in range(read)]
    dev.select(1)
    return out


def wren(dev: SpiNor) -> None:
    txn(dev, 0x06)


def status(dev: SpiNor) -> int:
    return txn(dev, 0x05, read=1)[-1]


def part(**kwargs) -> SpiNor:
    kwargs.setdefault("size", 1 << 20)
    kwargs["busy_polls"] = kwargs.get("busy_polls", 0)
    kwargs["busy_instructions"] = kwargs.get("busy_instructions", 0)
    dev = SpiNor(**kwargs)
    dev.select(1)
    return dev


# --- identity --------------------------------------------------------------------------------


def test_jedec_id_repeats_after_three_bytes():
    dev = part(jedec_id=0xEF4017)
    assert txn(dev, 0x9F, read=6)[1:] == [0xEF, 0x40, 0x17, 0xEF, 0x40, 0x17]


def test_manufacturer_device_id_orders_by_address_bit_zero():
    dev = part(jedec_id=0xEF4017)
    assert txn(dev, 0x90, 0, 0, 0, read=2)[4:] == [0xEF, 0x17]
    assert txn(dev, 0x90, 0, 0, 1, read=2)[4:] == [0x17, 0xEF]
    custom = part(jedec_id=0xEF4017, device_id=0x16)
    assert txn(custom, 0x90, 0, 0, 0, read=2)[4:] == [0xEF, 0x16]


def test_release_from_power_down_returns_the_device_id_after_three_dummies():
    dev = part(jedec_id=0xEF4017)
    assert txn(dev, 0xAB, 0, 0, 0, read=1)[-1] == 0x17
    txn(dev, 0xB9)  # power down
    assert txn(dev, 0x9F, read=3)[1:] == [0xFF, 0xFF, 0xFF], "a sleeping part does not answer"
    assert txn(dev, 0xAB) == [0xFF]  # wake with the bare opcode
    assert txn(dev, 0x9F, read=3)[1:] == [0xEF, 0x40, 0x17]


# --- status and write enable -----------------------------------------------------------------


def test_write_enable_sets_wel_at_chip_select_rise_and_write_disable_clears_it():
    dev = part()
    assert status(dev) == 0
    dev.select(0)
    dev.transfer(0x06)
    assert dev.transfer(0x05) == 0xFF
    assert dev.wel is False, "WEL is not set until chip select rises"
    dev.select(1)
    assert status(dev) == 0x02
    txn(dev, 0x04)
    assert status(dev) == 0


def test_status_register_2_reads_a_stored_value():
    dev = part()
    assert txn(dev, 0x35, read=2)[1:] == [0, 0]
    dev.sr2 = 0x02
    assert txn(dev, 0x35, read=1)[-1] == 0x02


def test_unknown_opcode_is_ignored_and_does_not_disturb_the_next_command():
    dev = part()
    assert txn(dev, 0x77, 1, 2, 3) == [0xFF] * 4
    assert txn(dev, 0x9F, read=3)[1:] == [0xEF, 0x40, 0x17]


# --- read ------------------------------------------------------------------------------------


def test_erased_part_reads_ff_and_read_wraps_at_the_end_of_the_part():
    dev = part(size=4096)
    assert txn(dev, 0x03, 0, 0, 0, read=4)[4:] == [0xFF] * 4
    image = bytes(range(256)) * 16
    dev = part(size=4096, image=image)
    out = txn(dev, 0x03, 0x00, 0x0F, 0xFE, read=4)[4:]
    assert out == [0xFE, 0xFF, 0x00, 0x01], "address 0xFFE..0xFFF then wraps to 0"


def test_fast_read_has_one_dummy_byte():
    image = bytes([0xA5, 0x5A, 0x11, 0x22]) + bytes(4092)
    dev = part(size=4096, image=image)
    assert txn(dev, 0x0B, 0, 0, 0, 0, read=4)[5:] == [0xA5, 0x5A, 0x11, 0x22]
    assert txn(dev, 0x0B, 0, 0, 2, 0, read=2)[5:] == [0x11, 0x22]


def test_four_byte_addressing_when_configured():
    image = bytes([7, 8, 9]) + bytes(4093)
    dev = part(size=4096, image=image, address_bytes=4)
    assert txn(dev, 0x03, 0, 0, 0, 1, read=2)[5:] == [8, 9]


def test_image_larger_than_the_part_is_rejected():
    with pytest.raises(ConfigError, match="image"):
        SpiNor(size=4096, image=bytes(5000))


# --- page program ----------------------------------------------------------------------------


def test_page_program_needs_write_enable_then_clears_it_and_only_clears_bits():
    dev = part()
    txn(dev, 0x02, 0, 0x01, 0x00, 0xF0, 0x0F)
    assert txn(dev, 0x03, 0, 0x01, 0x00, read=2)[4:] == [0xFF, 0xFF], "ignored without WEL"
    wren(dev)
    txn(dev, 0x02, 0, 0x01, 0x00, 0xF0, 0x0F)
    assert status(dev) == 0, "WEL clears after the program"
    assert txn(dev, 0x03, 0, 0x01, 0x00, read=2)[4:] == [0xF0, 0x0F]
    wren(dev)
    txn(dev, 0x02, 0, 0x01, 0x00, 0x3C, 0xFF)
    assert txn(dev, 0x03, 0, 0x01, 0x00, read=2)[4:] == [0x30, 0x0F], "bits only go from 1 to 0"


def test_page_program_wraps_inside_the_256_byte_page():
    dev = part()
    wren(dev)
    txn(dev, 0x02, 0, 0x02, 0xFE, 1, 2, 3, 4)
    assert txn(dev, 0x03, 0, 0x02, 0xFE, read=2)[4:] == [1, 2]
    assert txn(dev, 0x03, 0, 0x02, 0x00, read=2)[4:] == [3, 4], "bytes 3 and 4 wrapped to the page start"
    assert txn(dev, 0x03, 0, 0x03, 0x00, read=1)[4:] == [0xFF], "the next page is untouched"


def test_page_program_keeps_the_last_256_bytes_of_a_long_transfer():
    dev = part()
    wren(dev)
    txn(dev, 0x02, 0, 0, 0, *([0x00] * 256), 0x7E)
    assert txn(dev, 0x03, 0, 0, 0, read=2)[4:] == [0x7E, 0x00], "the 257th byte replaced the first"


def test_program_cut_short_before_the_address_is_complete_does_nothing():
    dev = part()
    wren(dev)
    txn(dev, 0x02, 0, 0)
    assert status(dev) == 0x02, "WEL still set, nothing executed"


# --- erase -----------------------------------------------------------------------------------


def _dirty(dev: SpiNor, address: int) -> None:
    wren(dev)
    txn(dev, 0x02, address >> 16, (address >> 8) & 0xFF, address & 0xFF, 0x00)


def test_sector_erase_clears_4k_and_leaves_its_neighbors():
    dev = part()
    for address in (0x0FFF, 0x1000, 0x1FFF, 0x2000):
        _dirty(dev, address)
    wren(dev)
    txn(dev, 0x20, 0x00, 0x15, 0x00)  # anywhere in the 0x1000 sector
    read = lambda a: txn(dev, 0x03, a >> 16, (a >> 8) & 0xFF, a & 0xFF, read=1)[4]
    assert [read(a) for a in (0x0FFF, 0x1000, 0x1FFF, 0x2000)] == [0x00, 0xFF, 0xFF, 0x00]
    assert status(dev) == 0, "WEL clears after the erase"


def test_block_erase_clears_64k():
    dev = part(size=1 << 20)
    for address in (0xFFFF, 0x10000, 0x1FFFF, 0x20000):
        _dirty(dev, address)
    wren(dev)
    txn(dev, 0xD8, 0x01, 0x23, 0x45)
    read = lambda a: txn(dev, 0x03, a >> 16, (a >> 8) & 0xFF, a & 0xFF, read=1)[4]
    assert [read(a) for a in (0xFFFF, 0x10000, 0x1FFFF, 0x20000)] == [0x00, 0xFF, 0xFF, 0x00]


@pytest.mark.parametrize("opcode", [0xC7, 0x60])
def test_chip_erase_clears_everything(opcode: int):
    dev = part(size=1 << 16, image=bytes(1 << 16))
    wren(dev)
    txn(dev, opcode)
    assert dev.read_bytes(0, 1 << 16) == b"\xff" * (1 << 16)


def test_erase_without_write_enable_is_ignored():
    dev = part(size=1 << 16, image=bytes(1 << 16))
    txn(dev, 0x20, 0, 0, 0)
    txn(dev, 0xC7)
    assert dev.read_bytes(0, 4) == bytes(4)


# --- busy ------------------------------------------------------------------------------------


def test_wip_reads_set_once_by_default_and_clears_on_the_next_status_read():
    dev = SpiNor(size=4096)
    dev.select(1)
    wren(dev)
    txn(dev, 0x20, 0, 0, 0)
    assert status(dev) == 0x01, "the first status read sees WIP"
    assert status(dev) == 0x00, "the next one does not"


def test_wip_clears_after_virtual_time_when_nobody_polls():
    dev = SpiNor(size=4096, busy_polls=0, busy_instructions=100)
    dev.select(1)
    wren(dev)
    txn(dev, 0xC7)
    dev.tick(60)
    assert status(dev) & 1
    dev.tick(60)
    assert not status(dev) & 1


def test_a_busy_part_ignores_everything_but_status_reads():
    dev = SpiNor(size=4096, image=bytes(4096), busy_polls=3, busy_instructions=0)
    dev.select(1)
    wren(dev)
    txn(dev, 0x20, 0, 0, 0)
    assert txn(dev, 0x03, 0, 0, 0, read=1)[4] == 0xFF, "reads are ignored while busy"
    wren(dev)
    assert status(dev) & 1, "write enable was ignored, and the busy part still answers status"
    assert not dev.wel
    assert status(dev) & 1
    assert status(dev) & 1, "busy_polls=3 means three status reads see WIP"
    assert not status(dev) & 1


def test_busy_can_be_turned_off():
    dev = SpiNor(size=4096, busy_polls=0, busy_instructions=0)
    dev.select(1)
    wren(dev)
    txn(dev, 0xC7)
    assert status(dev) == 0


# --- state -----------------------------------------------------------------------------------


def test_snapshot_restore_returns_contents_and_mid_command_state():
    dev = part(size=1 << 20)
    wren(dev)
    snap = dev.snapshot_state()
    txn(dev, 0x02, 0, 0, 0, 0x11)
    _dirty(dev, 0x5000)
    assert snap["overlay"] == {}, "the snapshot copied the overlay, not the part"
    dev.restore_state(snap)
    assert dev.read_bytes(0, 1) == b"\xff"
    assert status(dev) == 0x02, "WEL came back"
    # A snapshot survives the JSON round trip the machine snapshot uses.
    from rehost.snapshot import _from_jsonable_state, _jsonable_state

    wren(dev)
    txn(dev, 0x02, 0, 0, 0, 0x42)
    again = _from_jsonable_state(_jsonable_state(dev.snapshot_state()))
    fresh = part(size=1 << 20)
    fresh.restore_state(again)
    assert fresh.read_bytes(0, 1) == b"\x42"


def test_persist_writes_programs_and_erases_back_to_the_file(tmp_path):
    path = tmp_path / "flash.bin"
    path.write_bytes(bytes([0xAA]) * 8192)
    dev = SpiNor(
        size=8192, image=path.read_bytes(), persist_path=path, busy_polls=0, busy_instructions=0
    )
    dev.select(1)
    wren(dev)
    txn(dev, 0x20, 0, 0, 0)
    assert path.read_bytes() == b"\xff" * 4096 + bytes([0xAA]) * 4096
    wren(dev)
    txn(dev, 0x02, 0, 0, 0x10, 0x12, 0x34)
    assert path.read_bytes()[0x10:0x12] == bytes([0x12, 0x34])
    assert len(path.read_bytes()) == 8192


def test_without_persist_the_image_file_is_never_written(tmp_path):
    path = tmp_path / "flash.bin"
    path.write_bytes(bytes([0xAA]) * 4096)
    dev = SpiNor(size=4096, image=path.read_bytes(), busy_polls=0, busy_instructions=0)
    dev.select(1)
    wren(dev)
    txn(dev, 0xC7)
    assert path.read_bytes() == bytes([0xAA]) * 4096


@pytest.mark.parametrize("size", [0, 1000, 4097])
def test_size_must_be_a_multiple_of_a_sector(size: int):
    with pytest.raises(ConfigError, match="size"):
        SpiNor(size=size)


# --- board file wiring -----------------------------------------------------------------------


def _board(devices: list[dict], **extra) -> Machine:
    body = {
        "name": "nor-board",
        "arch": "cortex-m",
        "chip": "stm32f407",
        "cpu": "cortex-m4f",
        "devices": devices,
    }
    body.update(extra)
    return Machine(parse_config(body))


def _spi(machine: Machine, byte: int, base: int = SPI1) -> int:
    machine.write_mmio(base + 0x0C, byte, 4)
    return machine.read_mmio(base + 0x0C, 4)


def _cs_output(machine: Machine, port: int, pin: int) -> None:
    moder = machine.read_mmio(port, 4)
    machine.write_mmio(port, moder | (1 << (2 * pin)), 4)


def _cs(machine: Machine, port: int, pin: int, level: int) -> None:
    machine.write_mmio(port + 0x18, 1 << pin if level else 1 << (pin + 16), 4)


def _nor(**extra) -> dict:
    spec = {"name": "flash", "kind": "spi_nor", "peripheral": "spi1", "cs": "PA4", "size_kb": 1024}
    spec.update(extra)
    return spec


def test_board_file_attaches_a_part_to_spi_and_a_chip_select_pin():
    machine = _board([_nor(jedec_id=0xEF4017)])
    _cs_output(machine, GPIOA, 4)
    _cs(machine, GPIOA, 4, 1)
    assert _spi(machine, 0x9F) == 0xFF, "not selected, so the bus idles high"
    _cs(machine, GPIOA, 4, 0)
    _spi(machine, 0x9F)
    assert [_spi(machine, 0) for _ in range(3)] == [0xEF, 0x40, 0x17]
    _cs(machine, GPIOA, 4, 1)
    assert _spi(machine, 0x00) == 0xFF


def test_a_chip_select_pin_that_is_not_an_output_leaves_the_part_deselected():
    machine = _board([_nor()])
    _spi(machine, 0x9F)
    assert _spi(machine, 0) == 0xFF


def test_two_parts_on_one_bus_answer_only_when_their_own_pin_is_low():
    machine = _board(
        [
            _nor(name="a", cs="PA4", jedec_id=0xEF4017),
            _nor(name="b", cs={"port": "B", "pin": 12}, jedec_id=0xC22016),
        ]
    )
    _cs_output(machine, GPIOA, 4)
    _cs_output(machine, GPIOB, 12)
    _cs(machine, GPIOA, 4, 1)
    _cs(machine, GPIOB, 12, 1)
    _cs(machine, GPIOB, 12, 0)
    _spi(machine, 0x9F)
    assert [_spi(machine, 0) for _ in range(3)] == [0xC2, 0x20, 0x16]
    _cs(machine, GPIOB, 12, 1)
    _cs(machine, GPIOA, 4, 0)
    _spi(machine, 0x9F)
    assert [_spi(machine, 0) for _ in range(3)] == [0xEF, 0x40, 0x17]


def test_program_and_read_back_through_the_register_interface():
    machine = _board([_nor()])
    _cs_output(machine, GPIOA, 4)
    _cs(machine, GPIOA, 4, 1)

    def command(*data: int, read: int = 0) -> list[int]:
        _cs(machine, GPIOA, 4, 0)
        out = [_spi(machine, byte) for byte in data] + [_spi(machine, 0) for _ in range(read)]
        _cs(machine, GPIOA, 4, 1)
        return out

    command(0x06)
    command(0x02, 0, 0x10, 0x00, 0xDE, 0xAD, 0xBE, 0xEF)
    assert command(0x05, read=1)[-1] & 1, "WIP"
    assert command(0x05, read=1)[-1] == 0
    assert command(0x03, 0, 0x10, 0x00, read=4)[4:] == [0xDE, 0xAD, 0xBE, 0xEF]


def test_snapshot_round_trip_through_the_machine():
    machine = _board([_nor()])
    _cs_output(machine, GPIOA, 4)
    _cs(machine, GPIOA, 4, 1)
    snap = machine.snapshot()
    _cs(machine, GPIOA, 4, 0)
    for byte in (0x06,):
        _spi(machine, byte)
    _cs(machine, GPIOA, 4, 1)
    machine.restore(snap)
    nor = machine.peripheral("spi1").devices[0]
    assert nor.wel is False and nor.selected is False


def test_image_file_and_data_are_loaded(tmp_path):
    path = tmp_path / "font.bin"
    path.write_bytes(b"JIGFONT0")
    machine = _board([_nor(image=str(path))])
    assert machine.peripheral("spi1").devices[0].read_bytes(0, 8) == b"JIGFONT0"
    machine = _board([_nor(data="4a49474630")])
    assert machine.peripheral("spi1").devices[0].read_bytes(0, 5) == b"JIGF0"


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"cs": None}, "cs"),
        ({"cs": "A4"}, "PA4"),
        ({"cs": "PA16"}, "pin"),
        ({"size_kb": 3}, "size"),
        ({"size_kb": 8, "size_bytes": 8192}, "not both"),
        ({"jedec_id": 0x1000000}, "24 bits"),
        ({"persist": True}, "image"),
        ({"image": "a", "data": "00"}, "not both"),
        ({"data": "zz"}, "hex"),
        ({"address_bytes": 5}, "address_bytes"),
        ({"busy_polls": -1}, "negative"),
        ({"peripheral": "i2c1"}, "not a SPI peripheral"),
        ({"cs": "PJ4"}, "GPIO port"),
        ({"bogus": 1}, "unknown"),
    ],
)
def test_bad_board_entries_are_rejected_by_name(spec: dict, message: str):
    entry = _nor()
    for key, value in spec.items():
        if value is None:
            entry.pop(key)
        else:
            entry[key] = value
    with pytest.raises(ConfigError, match=message):
        _board([entry])


def test_missing_image_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError, match="image not found"):
        _board([_nor(image=str(tmp_path / "nope.bin"))])


def test_board_file_persist_writes_back_only_when_asked(tmp_path):
    path = tmp_path / "flash.bin"
    path.write_bytes(bytes(4096))
    machine = _board([_nor(image=str(path), persist=True, busy_polls=0, busy_instructions=0)])
    _cs_output(machine, GPIOA, 4)
    _cs(machine, GPIOA, 4, 1)
    for data in ([0x06], [0xC7]):
        _cs(machine, GPIOA, 4, 0)
        for byte in data:
            _spi(machine, byte)
        _cs(machine, GPIOA, 4, 1)
    assert path.read_bytes()[:4] == b"\xff\xff\xff\xff"
