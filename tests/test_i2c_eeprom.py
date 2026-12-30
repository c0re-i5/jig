"""The 24Cxx I2C EEPROM device and its attachment to the STM32 I2C peripheral."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.devices import I2cEeprom
from rehost.errors import ConfigError
from rehost.machine import Machine

I2C1 = 0x40005400
CR1, DR, SR1, SR2 = 0x00, 0x10, 0x14, 0x18
START, STOP, ACK, PE = 1 << 8, 1 << 9, 1 << 10, 1
SB, ADDR, BTF, RXNE, TXE, AF = 1, 2, 4, 1 << 6, 1 << 7, 1 << 10


class Bus:
    """Master-side helpers that speak to the I2C1 register file like STM32 HAL code does."""

    def __init__(self, machine: Machine) -> None:
        self.m = machine
        self.wr(CR1, PE)

    def rd(self, off: int) -> int:
        return self.m.read_mmio(I2C1 + off, 4)

    def wr(self, off: int, value: int) -> None:
        self.m.write_mmio(I2C1 + off, value, 4)

    def start(self, addr8: int) -> bool:
        """START and the address byte. True when the slave acknowledged (ADDR set)."""
        self.wr(CR1, self.rd(CR1) | START)
        assert self.rd(SR1) & SB
        self.wr(DR, addr8)
        sr1 = self.rd(SR1)
        self.rd(SR2)
        return bool(sr1 & ADDR) and not sr1 & AF

    def put(self, byte: int) -> None:
        self.wr(DR, byte)

    def get(self) -> int:
        assert self.rd(SR1) & RXNE
        return self.rd(DR)

    def read(self, addr8: int, count: int) -> bytes:
        """START, a read address, and ``count`` bytes the way STM32F4 HAL
        receives them: ACK/POS set before ADDR clears, ACK cleared so the last
        byte is NACKed, and STOP before the final DR reads."""
        pos = 1 << 11
        cr1 = self.rd(CR1)
        self.wr(CR1, cr1 | ACK if count > 1 else cr1 & ~ACK)
        if count == 2:
            self.wr(CR1, self.rd(CR1) | pos)
        self.wr(CR1, self.rd(CR1) | START)
        assert self.rd(SR1) & SB
        self.wr(DR, addr8)
        assert self.rd(SR1) & ADDR
        self.rd(SR2)
        out = bytearray()
        if count == 1:
            self.stop()
            out.append(self.get())
        elif count == 2:
            self.wr(CR1, self.rd(CR1) & ~ACK)
            assert self.rd(SR1) & BTF
            self.stop()
            out += bytes([self.rd(DR), self.rd(DR)])
            self.wr(CR1, self.rd(CR1) & ~pos)
        else:
            while count - len(out) > 3:
                out.append(self.get())
            assert self.rd(SR1) & BTF
            self.wr(CR1, self.rd(CR1) & ~ACK)
            out.append(self.rd(DR))
            assert self.rd(SR1) & BTF
            self.stop()
            out += bytes([self.rd(DR), self.rd(DR)])
        assert not self.rd(SR1) & RXNE, "no byte past the last one"
        return bytes(out)

    def stop(self) -> None:
        self.wr(CR1, self.rd(CR1) | STOP)


def _machine(devices: list[dict] | None = None) -> Machine:
    body: dict = {"name": "i2c", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f"}
    if devices is not None:
        body["devices"] = devices
    return Machine(parse_config(body))


def _eeprom(**extra) -> dict:
    spec = {"name": "eeprom", "kind": "i2c_eeprom", "peripheral": "i2c1", "address": 0x50}
    spec.update(extra)
    return spec


def _bus(**extra) -> tuple[Bus, I2cEeprom]:
    machine = _machine([_eeprom(**extra)])
    device = machine.peripheral("i2c1").devices[0]
    return Bus(machine), device


def _write(bus: Bus, address: int, data: bytes, *, width: int = 2, dev: int = 0x50) -> bool:
    if not bus.start(dev << 1):
        return False
    if width == 2:
        bus.put(address >> 8)
    bus.put(address & 0xFF)
    for byte in data:
        bus.put(byte)
    bus.stop()
    return True


def _read(bus: Bus, address: int, count: int, *, width: int = 2, dev: int = 0x50) -> bytes:
    bus.start(dev << 1)
    if width == 2:
        bus.put(address >> 8)
    bus.put(address & 0xFF)
    return bus.read((dev << 1) | 1, count)  # repeated START


# --- device on its own ------------------------------------------------------------


def test_defaults_follow_the_part_size():
    small = I2cEeprom(size=256)
    assert (small.address_bytes, small.page_size) == (1, 8)
    big = I2cEeprom(size=32768)
    assert (big.address_bytes, big.page_size) == (2, 64)


def test_page_write_wraps_inside_the_page_and_read_increments_and_wraps_at_the_end():
    dev = I2cEeprom(size=256, page_size=8, address_bytes=1)
    dev.address(0x50, False)
    dev.write_byte(0x06)  # word address 6, so the page is 0..7
    for value in range(1, 11):  # 10 bytes: fills 6,7,0,1,2,3,4,5 and then overwrites 6,7
        dev.write_byte(value)
    dev.stop()
    assert dev.read_bytes(0, 8) == bytes([3, 4, 5, 6, 7, 8, 9, 10])
    # Sequential read wraps at the end of the array.
    dev.address(0x50, False)
    dev.write_byte(0xFE)
    dev.address(0x50, True)
    assert [dev.read_byte() for _ in range(4)] == [0xFF, 0xFF, 3, 4]  # wraps to 0x000, where the page write left 3, 4
    dev.pointer = 0xFE
    assert dev.read_bytes(0xFE, 2) == b"\xff\xff"


def test_wrong_address_is_not_acknowledged():
    dev = I2cEeprom(size=4096, address=0x50)
    assert dev.address(0x50, False)
    assert not dev.address(0x51, False)
    assert not dev.matches(0x48)


def test_write_cycle_nacks_until_it_ends_for_ack_polling():
    dev = I2cEeprom(size=4096, write_cycle_polls=2)
    dev.address(0x50, False)
    dev.write_byte(0)
    dev.write_byte(0)
    dev.write_byte(0x5A)
    assert not dev.busy
    dev.stop()
    assert dev.busy
    assert not dev.address(0x50, False)  # poll 1
    assert not dev.address(0x50, False)  # poll 2
    assert dev.address(0x50, False)


def test_write_cycle_by_instructions():
    dev = I2cEeprom(size=4096, write_cycle_instructions=100)
    dev.address(0x50, False)
    dev.write_byte(0)
    dev.write_byte(0)
    dev.write_byte(1)
    dev.stop()
    dev.tick(60)
    assert dev.busy
    dev.tick(60)
    assert not dev.busy


def test_dummy_write_then_stop_does_not_change_contents_or_start_a_write_cycle():
    dev = I2cEeprom(size=4096, write_cycle_polls=3)
    dev.address(0x50, False)
    dev.write_byte(0x01)
    dev.write_byte(0x00)
    dev.stop()
    assert not dev.busy
    assert dev.read_bytes(0x100, 1) == b"\xff"


def test_block_bits_in_the_device_address_for_one_byte_parts_above_256_bytes():
    dev = I2cEeprom(size=2048, address_bytes=1, address=0x50)  # 24C16: 0x50..0x57
    assert dev.matches(0x53) and not dev.matches(0x58)
    dev.address(0x52, False)  # block 2: word addresses 0x200..0x2FF
    dev.write_byte(0x10)
    dev.write_byte(0xAB)
    dev.stop()
    assert dev.read_bytes(0x210, 1) == b"\xab"


def test_persist_writes_back_to_the_image(tmp_path):
    path = tmp_path / "eeprom.bin"
    dev = I2cEeprom(size=1024, address_bytes=2, image=b"\x00" * 4, persist_path=path)
    dev.address(0x50, False)
    dev.write_byte(0)
    dev.write_byte(2)
    dev.write_byte(0x77)
    dev.stop()
    data = path.read_bytes()
    assert len(data) == 1024 and data[2] == 0x77


def test_snapshot_round_trip_keeps_contents_and_pointer():
    dev = I2cEeprom(size=1024, address_bytes=2)
    dev.address(0x50, False)
    dev.write_byte(0)
    dev.write_byte(5)
    dev.write_byte(0x42)
    dev.stop()
    state = dev.snapshot_state()
    other = I2cEeprom(size=1024, address_bytes=2)
    other.restore_state(state)
    assert other.read_bytes(5, 1) == b"\x42"
    assert other.pointer == dev.pointer


@pytest.mark.parametrize(
    "kwargs",
    [
        {"size": 1000},
        {"size": 8},
        {"address": 0x80},
        {"address_bytes": 3},
        {"page_size": 3},
        {"page_size": 8192},
        {"write_cycle_polls": -1},
    ],
)
def test_device_arguments_are_validated(kwargs):
    with pytest.raises(ConfigError):
        I2cEeprom(**kwargs)


# --- through the STM32 I2C peripheral ---------------------------------------------


def test_random_read_returns_what_a_page_write_stored():
    bus, _dev = _bus(size_bytes=4096, address_bytes=2)
    assert _write(bus, 0x0123, bytes([0xDE, 0xDF, 0xE0, 0xE1]))
    assert _read(bus, 0x0123, 4) == bytes([0xDE, 0xDF, 0xE0, 0xE1])


def test_current_address_read_continues_from_the_pointer():
    bus, _dev = _bus(size_bytes=4096, address_bytes=2)
    _write(bus, 0x0010, bytes([1, 2, 3, 4]))
    assert _read(bus, 0x0010, 2) == bytes([1, 2])
    assert bus.read(0xA1, 2) == bytes([3, 4])  # current address read: no word address


def test_master_tx_sets_btf_after_dr_write_then_stop_allows_a_read():
    machine = Machine(
        parse_config(
            {
                "name": "i2c",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "cpu": "cortex-m4f",
                "devices": [
                    {
                        "name": "eeprom",
                        "kind": "i2c_eeprom",
                        "peripheral": "i2c1",
                        "address": 0x50,
                        "size_bytes": 256,
                    }
                ],
            }
        )
    )
    bus = Bus(machine)
    assert bus.start(0xA0)
    assert bus.rd(SR1) & TXE
    bus.put(0x00)
    assert bus.rd(SR1) & (TXE | BTF) == TXE | BTF
    bus.put(0x5A)
    assert bus.rd(SR1) & BTF
    bus.stop()
    assert bus.rd(SR1) & BTF == 0
    assert bus.rd(SR2) & 0x3 == 0
    assert bus.start(0xA0)
    bus.put(0x00)
    bus.stop()
    assert bus.start(0xA1)
    assert bus.rd(SR1) & RXNE
    assert bus.get() == 0x5A
    bus.stop()
    assert bus.rd(SR2) == 0


def test_a_missing_slave_nacks_the_address_phase():
    bus, _dev = _bus()
    assert bus.start(0xA0)
    bus.stop()
    assert not bus.start(0xA2)  # 0x51
    assert bus.rd(SR1) & AF
    bus.stop()


def test_busy_slave_nacks_then_answers_ack_polling():
    bus, _dev = _bus(write_cycle_polls=1)
    _write(bus, 0, b"\x11")
    assert not bus.start(0xA0)
    bus.stop()
    assert bus.start(0xA0)
    bus.stop()


def test_board_config_rejects_bad_i2c_eeprom_entries():
    with pytest.raises(ConfigError, match="not an I2C peripheral"):
        _machine([_eeprom(peripheral="spi1")])
    with pytest.raises(ConfigError, match="7-bit"):
        _machine([_eeprom(address=0x100)])
    with pytest.raises(ConfigError, match="power of two"):
        _machine([_eeprom(size_bytes=3000)])
    with pytest.raises(ConfigError, match="unknown|does not|not allowed|unexpected"):
        _machine([_eeprom(colour="red")])
    with pytest.raises(ConfigError, match="persist needs image"):
        _machine([_eeprom(persist=True)])
