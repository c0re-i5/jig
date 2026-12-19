# SPDX-License-Identifier: MIT
"""STM32L1 part profiles (Cortex-M3).

The L1 map mixes F1 and F4 addresses: RCC and GPIO sit where an F4 places
them, USART1 and EXTI sit where an F1 places them. GPIO uses the F4
``MODER`` layout. DMA is the F1 channel file at the L1 bases. RCC is the
L1 plugin, with ``CSR`` at ``+0x34``.

``stm32l152`` is the 512 KiB / 80 KiB part. ``stm32l1`` is the same map.
"""

from __future__ import annotations

from typing import Any

from rehost.chips.stm32f4 import (
    _BITBAND_PERIPH,
    _BITBAND_SRAM,
    _FLASH,
    _PERIPH,
    _SRAM,
    Stm32F4,
    _attach_flash_alias,
    _slot,
)
from rehost.chips.stm32f4 import _usart as _f4_usart
from rehost.errors import ConfigError

_SYSTEM_L1 = 0x1FF00000
_SIGNATURE_L1 = 0x1FF80000
_EEPROM_L1 = 0x08080000


def _usart(name: str, base: int, irq: int) -> dict[str, Any]:
    region = _f4_usart(name, base, irq)
    region["config"] = {**region["config"], "rx_level": True}
    return region


class Stm32L1(Stm32F4):
    """One L1 part."""

    chip_name = "stm32l1"
    flash_kb = 512
    sram_kb = 80
    ccm_kb = 0
    eeprom_kb = 16
    idcode = 0x10086437
    has_eth = False
    has_otg_hs = False
    cpu = "cortex-m3"

    def build(self, options: dict[str, Any]) -> tuple[list[dict[str, Any]], tuple[tuple[int, bytes], ...]]:
        flash_kb = int(options.get("flash_kb") or self.flash_kb)
        sram_kb = int(options.get("sram_kb") or self.sram_kb)
        if min(flash_kb, sram_kb) <= 0:
            raise ConfigError(f"{self.chip_name} memory sizes must be positive")
        idcode = self.idcode if options.get("idcode") is None else int(options["idcode"])
        hse = int(options.get("hse_hz") or 8_000_000)
        hsi = int(options.get("hsi_hz") or 16_000_000)
        regions: list[dict[str, Any]] = [
            {"name": "flash", "base": _FLASH, "size": flash_kb * 1024, "perms": "rx"},
            {"name": "eeprom", "base": _EEPROM_L1, "size": self.eeprom_kb * 1024, "perms": "rw"},
            {"name": "system_memory", "base": _SYSTEM_L1, "size": 0x2000, "perms": "r"},
            {"name": "signature", "base": _SIGNATURE_L1, "size": 0x100, "perms": "r"},
            {"name": "sram", "base": _SRAM, "size": sram_kb * 1024, "perms": "rw"},
            {
                "name": "sram_bitband",
                "base": _BITBAND_SRAM,
                "size": 0x02000000,
                "perms": "rw",
                "peripheral": "bitband",
                "config": {"target": _SRAM},
            },
        ]
        regions.extend(self._peripherals(hse_hz=hse, hsi_hz=hsi, idcode=idcode))
        regions.append(
            {
                "name": "peripheral_bitband",
                "base": _BITBAND_PERIPH,
                "size": 0x02000000,
                "perms": "rw",
                "peripheral": "bitband",
                "config": {"target": _PERIPH},
            }
        )
        regions.append({"name": "dwt", "base": 0xE0001000, "size": 0x1000, "perms": "rw", "peripheral": "dwt"})
        regions.append({"name": "systick", "base": 0xE000E010, "size": 0x10, "perms": "rw", "peripheral": "systick"})
        self._apply_pins(regions, options.get("pins") or [])
        self._apply_devices(regions, options.get("devices") or [])
        svd = options.get("svd")
        if svd:
            self._apply_svd(regions, svd)
        uid = options.get("uid")
        if uid is None:
            uid = bytes.fromhex("4a4947000100000002000000")
        if len(uid) != 12:
            raise ConfigError("chip uid must be 12 bytes")
        flash_size = (flash_kb & 0xFFFF).to_bytes(2, "little")
        seeds = ((_SIGNATURE_L1 + 0xD0, uid), (_SIGNATURE_L1 + 0xCC, flash_size))
        if options.get("flash_alias", True):
            _attach_flash_alias(regions, flash_kb * 1024)
        return regions, seeds

    def _peripherals(self, *, hse_hz: int, hsi_hz: int, idcode: int) -> list[dict[str, Any]]:
        regions: list[dict[str, Any]] = []
        tims = (
            ("tim2", 0x40000000, 28, 16, False),
            ("tim3", 0x40000400, 29, 16, False),
            ("tim4", 0x40000800, 30, 16, False),
            ("tim5", 0x40000C00, 50, 32, False),
            ("tim6", 0x40001000, 54, 16, False),
            ("tim7", 0x40001400, 55, 16, False),
            ("tim9", 0x40010800, 25, 16, True),
            ("tim10", 0x40010C00, 26, 16, True),
            ("tim11", 0x40011000, 27, 16, True),
            ("tim1", 0x40012C00, 25, 16, True),
        )
        for name, base, irq, bits, apb2 in tims:
            regions.append(_slot(name, base, "stm32_tim", config={"irq": irq, "bits": bits, "apb2": apb2}))
        regions.append(_slot("rtc", 0x40002800, "stm32_rtc"))
        regions.append(_slot("wwdg", 0x40002C00, "stm32_wwdg"))
        regions.append(_slot("iwdg", 0x40003000, "stm32_iwdg"))
        regions.append(_slot("spi2", 0x40003800, "stm32_spi"))
        regions.append(_slot("spi3", 0x40003C00, "stm32_spi"))
        regions.append(_usart("usart2", 0x40004400, 38))
        regions.append(_usart("usart3", 0x40004800, 39))
        regions.append(_usart("uart4", 0x40004C00, 52))
        regions.append(_usart("uart5", 0x40005000, 53))
        regions.append(_slot("i2c1", 0x40005400, "stm32_i2c", config={"ev_irq": 31, "er_irq": 32}))
        regions.append(_slot("i2c2", 0x40005800, "stm32_i2c", config={"ev_irq": 33, "er_irq": 34}))
        regions.append(_slot("usb", 0x40005C00, "stm32_mmio"))
        regions.append(_slot("pwr", 0x40007000, "stm32_mmio", names={0: "CR", 4: "CSR"}))
        regions.append(_slot("dac", 0x40007400, "stm32_mmio", names={0: "CR", 4: "SWTRIGR"}))
        regions.append(_slot("syscfg", 0x40010000, "stm32_mmio", names={0: "MEMRMP", 4: "PMC"}))
        regions.append(_slot("exti", 0x40010400, "stm32_exti"))
        regions.append(_slot("spi1", 0x40013000, "stm32_spi"))
        regions.append(_usart("usart1", 0x40013800, 37))
        for index, port in enumerate("abcdefgh"):
            regions.append(_slot(f"gpio{port}", 0x40020000 + index * 0x400, "stm32_gpio", config={"pins": []}))
        regions.append(_slot("crc", 0x40023000, "stm32_crc"))
        regions.append(_slot("rcc", 0x40023800, "stm32l1_rcc", config={"hse_hz": hse_hz, "hsi_hz": hsi_hz}))
        regions.append(_slot("flash_if", 0x40023C00, "stm32_mmio", names={0: "ACR", 4: "PECR"}))
        regions.append(_slot("dma1", 0x40026000, "stm32f1_dma", config={"channels": 7, "irq_base": 11}))
        regions.append(_slot("dma2", 0x40026400, "stm32f1_dma", config={"channels": 5, "irq_base": 56}))
        regions.append(_slot("dbgmcu", 0xE0042000, "stm32_dbgmcu", config={"idcode": idcode}))
        return regions


class Stm32L152(Stm32L1):
    """L152 high-density Cat.5 (512 KiB flash, 80 KiB SRAM)."""

    chip_name = "stm32l152"


STM32L1_CHIPS: dict[str, type[Stm32L1]] = {
    "stm32l152": Stm32L152,
    "stm32l1": Stm32L1,
}
