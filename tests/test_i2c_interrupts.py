"""STM32 I2C event and error interrupt lines (I2C1_EV / I2C1_ER) and SR2 master bits."""

from __future__ import annotations

from rehost.config import parse_config
from rehost.machine import Machine

I2C1 = 0x40005400
CR1, CR2, DR, SR1, SR2 = 0x00, 0x04, 0x10, 0x14, 0x18
START, STOP, ACK, PE = 1 << 8, 1 << 9, 1 << 10, 1
SB, ADDR, BTF, RXNE, TXE, AF = 1, 2, 4, 1 << 6, 1 << 7, 1 << 10
ITERREN, ITEVTEN, ITBUFEN = 1 << 8, 1 << 9, 1 << 10
MSL, BUSY, TRA = 1, 2, 4
EV, ER = 31, 32


def _setup():
    machine = Machine(parse_config({
        "name": "i2c", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f",
        "devices": [{"name": "eeprom", "kind": "i2c_eeprom", "peripheral": "i2c1", "address": 0x50}],
    }))
    pended: list[int] = []
    i2c = machine.peripheral("i2c1")
    i2c.bind_rx_irq(pended.append)

    def rd(off):
        return machine.read_mmio(I2C1 + off, 4)

    def wr(off, value):
        machine.write_mmio(I2C1 + off, value, 4)

    def tick():
        pended.clear()
        i2c.on_instructions(1, 1)
        return list(pended)

    wr(CR1, PE)
    return rd, wr, tick


def test_chip_profile_gives_i2c1_its_event_and_error_irqs():
    _rd, _wr, _tick = _setup()


def test_start_raises_the_event_irq_only_when_itevten_is_set():
    rd, wr, tick = _setup()
    wr(CR1, PE | START)
    assert rd(SR1) & SB
    assert tick() == []
    wr(CR2, ITEVTEN)
    assert tick() == [EV]
    assert rd(SR2) & (MSL | BUSY) == MSL | BUSY


def test_transmitter_address_btf_and_stop_follow_the_hal_sequence():
    rd, wr, tick = _setup()
    wr(CR2, ITEVTEN | ITBUFEN | ITERREN)
    wr(CR1, PE | START)
    assert tick() == [EV]  # SB
    wr(DR, 0xA0)  # 0x50 write
    assert rd(SR1) & ADDR
    assert rd(SR2) & TRA
    assert tick() == [EV]  # ADDR
    rd(SR1)
    rd(SR2)  # clears ADDR
    assert not rd(SR1) & ADDR
    # EV8_1 (RM0090): TXE with DR and the shifter empty, but no BTF until a
    # data byte has gone out. ITBUFEN raises the event on TXE.
    assert rd(SR1) & (TXE | BTF) == TXE
    assert tick() == [EV]  # TXE: send the word address
    wr(DR, 0x00)
    wr(DR, 0x10)
    wr(DR, 0x5A)
    wr(CR1, PE | STOP)
    assert not rd(SR2) & (MSL | BUSY | TRA)
    assert tick() == []  # idle bus, TXE alone does not interrupt


def test_one_byte_receiver_has_rxne_without_btf_and_the_byte_survives_stop():
    rd, wr, tick = _setup()
    wr(CR2, ITEVTEN | ITBUFEN)
    # dummy write of the word address 0x0020 = 0x77 (done polled)
    wr(CR1, PE | START)
    wr(DR, 0xA0)
    rd(SR1)
    rd(SR2)
    wr(DR, 0x00)
    wr(DR, 0x20)
    wr(DR, 0x77)
    wr(CR1, PE | STOP)
    # dummy write: word address 0x0020 again, no data, then STOP
    wr(CR1, PE | START)
    wr(DR, 0xA0)
    rd(SR1)
    rd(SR2)
    wr(DR, 0x00)
    wr(DR, 0x20)
    wr(CR1, PE | STOP)
    wr(CR1, PE | START)
    wr(DR, 0xA1)  # 0x50 read
    assert rd(SR1) & ADDR
    assert not rd(SR2) & TRA
    rd(SR1)
    wr(CR1, PE | STOP)  # HAL: NACK and STOP before clearing ADDR for a 1-byte read
    rd(SR2)
    sr1 = rd(SR1)
    assert sr1 & RXNE and not sr1 & BTF
    assert tick() == [EV]
    assert rd(DR) == 0x77


def test_nack_raises_the_error_irq_when_iterren_is_set():
    rd, wr, tick = _setup()
    wr(CR2, ITEVTEN | ITERREN)
    wr(CR1, PE | START)
    wr(DR, 0xA2)  # 0x51: nobody there
    assert rd(SR1) & AF
    assert tick() == [ER]
    wr(SR1, 0)  # clear AF (write 0)
    wr(CR1, PE | STOP)
    assert tick() == []
