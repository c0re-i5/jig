# SPDX-License-Identifier: MIT
"""STM32F1 part profiles (Cortex-M3), also the shape of a GD32F10x.

The F1 keeps the F4 register layout for USART, timers, SPI, I2C, EXTI and the
watchdogs, so those windows reuse the F4 plugins. USART and UART ``RXNE`` is
level-triggered (RM0008): it stays set while unread bytes remain, so the
windows set ``rx_level``. RCC, GPIO, the ADC and DMA are F1 plugins
(``stm32f1_rcc``, ``stm32f1_gpio``, ``stm32f1_adc``, ``stm32f1_dma``, in
``rehost.peripherals.stm32f1``). Blocks with no behavior yet (CAN, USB, FSMC,
SDIO, flash interface) are sticky register windows, so firmware can configure
them and read the values back.

Part names:

``stm32f103``    high-density, 256 KiB flash and 48 KiB SRAM (an F103VCT6, the
                 part some FX3U-style PLC boards use)
``stm32f103c8``  medium-density, 64 KiB flash and 20 KiB SRAM
``gd32f103``     the same windows as ``stm32f103``; GigaDevice's clone has its
                 own DBGMCU idcode, which ``chip_config.idcode`` overrides

Memory sizes, the idcode and the UID come from ``chip_config`` as for any chip.
DMA1 is seven channels at ``0x40020000`` (IRQs 11–17). High-density parts
also map DMA2 at ``0x40020400`` (channels 1–5, IRQs 56–60). The medium-density
``stm32f103c8`` profile does not: that silicon has no DMA2. Enabling a channel
copies; the controller is not paced by ADC requests. The ADC ``DMA`` bit is
stored and does not itself move samples.
Not modeled: the F1 flash interface (``flash_if`` is storage), AFIO remap, ADC
external trigger events, and the USB/CAN cores.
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

_SYSTEM_F1 = 0x1FFFF000


def _usart(name: str, base: int, irq: int) -> dict[str, Any]:
    """F1 USART/UART. The F4 register map, with level-triggered RXNE.

    RM0008 keeps ``USART_SR.RXNE`` set until ``DR`` has been read empty. A
    handler that takes one byte per entry is entered again while bytes remain.
    """
    region = _f4_usart(name, base, irq)
    region["config"] = {**region["config"], "rx_level": True}
    return region


class Stm32F1(Stm32F4):
    """One F1 part."""

    chip_name = "stm32f1"
    flash_kb = 256
    sram_kb = 48
    ccm_kb = 0
    idcode = 0x10036414  # DEV_ID 0x414 (high density), REV_ID 0x1003
    has_eth = False
    has_otg_hs = False
    has_dma2 = True
    cpu = "cortex-m3"

    def build(self, options: dict[str, Any]) -> tuple[list[dict[str, Any]], tuple[tuple[int, bytes], ...]]:
        flash_kb = int(options.get("flash_kb") or self.flash_kb)
        sram_kb = int(options.get("sram_kb") or self.sram_kb)
        if min(flash_kb, sram_kb) <= 0:
            raise ConfigError(f"{self.chip_name} memory sizes must be positive")
        idcode = self.idcode if options.get("idcode") is None else int(options["idcode"])
        hse = int(options.get("hse_hz") or 8_000_000)
        hsi = int(options.get("hsi_hz") or 8_000_000)
        regions: list[dict[str, Any]] = [
            {"name": "flash", "base": _FLASH, "size": flash_kb * 1024, "perms": "rx"},
            {"name": "system_memory", "base": _SYSTEM_F1, "size": 0x800, "perms": "r"},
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
        # F1 keeps the flash size at 0x1FFFF7E0 and the 96-bit UID at 0x1FFFF7E8.
        seeds = ((_SYSTEM_F1 + 0x7E8, uid), (_SYSTEM_F1 + 0x7E0, flash_size))
        if options.get("flash_alias", True):
            _attach_flash_alias(regions, flash_kb * 1024)
        return regions, seeds

    def _peripherals(self, *, hse_hz: int, hsi_hz: int, idcode: int) -> list[dict[str, Any]]:
        regions: list[dict[str, Any]] = []
        tims = (
            ("tim2", 0x40000000, 28, 16, False),
            ("tim3", 0x40000400, 29, 16, False),
            ("tim4", 0x40000800, 30, 16, False),
            ("tim5", 0x40000C00, 50, 16, False),
            ("tim6", 0x40001000, 54, 16, False),
            ("tim7", 0x40001400, 55, 16, False),
            ("tim1", 0x40012C00, 25, 16, True),
            ("tim8", 0x40013400, 44, 16, True),
        )
        for name, base, irq, bits, apb2 in tims:
            regions.append(_slot(name, base, "stm32_tim", config={"irq": irq, "bits": bits, "apb2": apb2}))
        regions.append(_slot("rtc", 0x40002800, "stm32_mmio"))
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
        regions.append(_slot("can1", 0x40006400, "stm32_mmio", names={0: "MCR", 4: "MSR"}))
        regions.append(_slot("bkp", 0x40006C00, "stm32_mmio"))
        regions.append(_slot("pwr", 0x40007000, "stm32_mmio", names={0: "CR", 4: "CSR"}))
        regions.append(_slot("dac", 0x40007400, "stm32_mmio", names={0: "CR", 4: "SWTRIGR"}))
        regions.append(_slot("afio", 0x40010000, "stm32_mmio", names={0: "EVCR", 4: "MAPR"}))
        regions.append(_slot("exti", 0x40010400, "stm32_exti"))
        for index, port in enumerate("abcdefg"):
            regions.append(_slot(f"gpio{port}", 0x40010800 + index * 0x400, "stm32f1_gpio", config={"pins": []}))
        # ADC1 and ADC2 share IRQ 18. ADC3 is IRQ 47 on the high-density table.
        regions.append(_slot("adc1", 0x40012400, "stm32f1_adc", config={"irq": 18}))
        regions.append(_slot("adc2", 0x40012800, "stm32f1_adc", config={"irq": 18}))
        regions.append(_slot("spi1", 0x40013000, "stm32_spi"))
        regions.append(_usart("usart1", 0x40013800, 37))
        regions.append(_slot("adc3", 0x40013C00, "stm32f1_adc", config={"irq": 47}))
        regions.append(_slot("sdio", 0x40018000, "stm32_mmio", names={0: "POWER", 4: "CLKCR", 8: "ARG"}))
        regions.append(_slot("dma1", 0x40020000, "stm32f1_dma", config={"channels": 7, "irq_base": 11}))
        if self.has_dma2:
            regions.append(_slot("dma2", 0x40020400, "stm32f1_dma", config={"channels": 5, "irq_base": 56}))
        regions.append(_slot("rcc", 0x40021000, "stm32f1_rcc", config={"hse_hz": hse_hz, "hsi_hz": hsi_hz}))
        regions.append(_slot("flash_if", 0x40022000, "stm32_mmio", names={0: "ACR", 0x0C: "SR"}))
        regions.append(_slot("crc", 0x40023000, "stm32_crc"))
        regions.append(_slot("fsmc", 0xA0000000, "stm32_mmio", size=0x1000))
        regions.append(_slot("dbgmcu", 0xE0042000, "stm32_dbgmcu", config={"idcode": idcode}))
        return regions


class Stm32F103(Stm32F1):
    """F103 high-density (256 KiB / 48 KiB), e.g. an F103VCT6."""

    chip_name = "stm32f103"


class Stm32F103C8(Stm32F1):
    """F103C8 medium-density (64 KiB / 20 KiB), the blue-pill part.

    Medium-density silicon has DMA1 only, so DMA2 is not mapped.
    """

    chip_name = "stm32f103c8"
    flash_kb = 64
    sram_kb = 20
    idcode = 0x20036410  # DEV_ID 0x410 (medium density)
    has_dma2 = False


class Gd32F103(Stm32F103):
    """GD32F103: same windows as the F103. Set ``chip_config.idcode`` if the firmware checks it."""

    chip_name = "gd32f103"


STM32F1_CHIPS: dict[str, type[Stm32F1]] = {
    "stm32f103": Stm32F103,
    "stm32f103c8": Stm32F103C8,
    "gd32f103": Gd32F103,
}
