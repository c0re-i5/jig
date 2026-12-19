# SPDX-License-Identifier: MIT
"""STM32L1 chip profile and RCC ready bits."""

from __future__ import annotations

from rehost.chips import get_chip, known_chips
from rehost.config import parse_config
from rehost.machine import Machine
from rehost.peripherals.stm32l1 import compute_clocks_l1

RCC = 0x40023800
CR, ICSCR, CFGR, CSR = 0x00, 0x04, 0x08, 0x34


def _machine(chip: str = "stm32l152") -> Machine:
    return Machine(parse_config({"name": "l1", "arch": "cortex-m", "chip": chip}))


def test_l1_profiles_are_registered_with_the_part_memories():
    assert "stm32l152" in known_chips()
    assert "stm32l1" in known_chips()
    profile = get_chip("stm32l152")
    assert profile.cpu == "cortex-m3"
    assert profile.flash_kb == 512
    assert profile.sram_kb == 80
    machine = _machine()
    names = {region.name: region for region in machine.config.memory}
    assert names["flash"].size == 512 * 1024
    assert names["sram"].size == 80 * 1024
    assert names["rcc"].base == RCC
    assert names["rcc"].peripheral == "stm32l1_rcc"
    assert names["usart1"].base == 0x40013800
    assert names["usart2"].base == 0x40004400
    assert names["usart3"].base == 0x40004800
    assert names["uart4"].base == 0x40004C00
    assert names["uart5"].base == 0x40005000
    assert names["gpioa"].peripheral == "stm32_gpio"
    assert names["i2c1"].peripheral == "stm32_i2c"
    assert names["spi1"].peripheral == "stm32_spi"
    assert names["exti"].base == 0x40010400
    assert names["rtc"].peripheral == "stm32_rtc"
    assert names["pwr"].base == 0x40007000
    alias = _machine("stm32l1")
    assert alias.peripheral("rcc").name == "rcc"


def test_l1_rcc_ready_bits_follow_rm0038():
    machine = _machine()
    cr = machine.read_mmio(RCC + CR, 4)
    assert cr & (1 << 8)  # MSION
    assert cr & (1 << 9)  # MSIRDY
    machine.write_mmio(RCC + CR, cr | 1 | (1 << 16) | (1 << 24), 4)
    ready = machine.read_mmio(RCC + CR, 4)
    assert ready & (1 << 1)  # HSIRDY
    assert ready & (1 << 17)  # HSERDY
    assert ready & (1 << 25)  # PLLRDY
    machine.write_mmio(RCC + CFGR, 1, 4)
    assert ((machine.read_mmio(RCC + CFGR, 4) >> 2) & 3) == 1
    # F4 CSR lives at +0x74. L1 firmware polls +0x34.
    assert machine.read_mmio(RCC + 0x74, 4) & (1 << 1) == 0
    machine.write_mmio(RCC + CSR, 1, 4)  # LSION
    csr = machine.read_mmio(RCC + CSR, 4)
    assert csr & 0x3 == 0x3  # LSION | LSIRDY
    machine.write_mmio(RCC + CSR, 1 | (1 << 8), 4)  # LSEON
    csr = machine.read_mmio(RCC + CSR, 4)
    assert csr & (1 << 9)  # LSERDY
    machine.write_mmio(RCC + CSR, 0, 4)
    csr = machine.read_mmio(RCC + CSR, 4)
    assert csr & 0x3 == 0
    assert csr & (0x3 << 8) == 0


def test_l1_clocks_reset_to_msi_range_5():
    clocks = compute_clocks_l1(0x300, 0xB000, 0, hse_hz=8_000_000, hsi_hz=16_000_000)
    assert clocks["msi"] == 2_097_152
    assert clocks["sysclk"] == 2_097_152
    hsi = compute_clocks_l1(0x300, 0xB000, 1, hse_hz=8_000_000, hsi_hz=16_000_000)
    assert hsi["sysclk"] == 16_000_000
