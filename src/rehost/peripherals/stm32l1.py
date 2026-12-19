# SPDX-License-Identifier: MIT
"""STM32L1 RCC behavior (RM0038).

USART, SPI, I2C, timers, GPIO, and EXTI keep the layouts already modeled for
the other STM32 families. RCC is the block that moves: ``ICSCR`` sits at
``+0x04``, ``CFGR`` at ``+0x08``, and ``CSR`` at ``+0x34``. LSI and LSE share
``CSR``: ``LSION``/``LSIRDY`` are bits 0/1 and ``LSEON``/``LSERDY`` are bits 8/9.
"""

from __future__ import annotations

from typing import Any, ClassVar

from rehost.config import parse_int
from rehost.peripherals.registry import register
from rehost.peripherals.stm32f4 import _AHB_SHIFT, _APB_SHIFT, Rcc, _follow_bits

_PLLMUL = (3, 4, 6, 8, 12, 16, 24, 32, 48)


def compute_clocks_l1(
    cr: int,
    icscr: int,
    cfgr: int,
    *,
    hse_hz: int,
    hsi_hz: int = 16_000_000,
) -> dict[str, int]:
    """SYSCLK, HCLK, PCLK, and timer clocks from the L1 RCC words."""
    del cr
    hse_hz = hse_hz if hse_hz > 0 else hsi_hz
    hsi_hz = hsi_hz if hsi_hz > 0 else 16_000_000
    msi_range = min((icscr >> 13) & 7, 6)
    msi_hz = 65_536 << msi_range
    mul = _PLLMUL[min((cfgr >> 18) & 0xF, 8)]
    src = hse_hz if cfgr & (1 << 16) else hsi_hz
    vco = src * mul
    div = (cfgr >> 22) & 3
    pll = vco // (div + 1 if div else 2)
    sw = cfgr & 3
    if sw == 1:
        sysclk = hsi_hz
    elif sw == 2:
        sysclk = hse_hz
    elif sw == 3:
        sysclk = pll or msi_hz
    else:
        sysclk = msi_hz
    hclk = sysclk >> _AHB_SHIFT[(cfgr >> 4) & 0xF]
    ppre1 = _APB_SHIFT[(cfgr >> 8) & 7]
    ppre2 = _APB_SHIFT[(cfgr >> 11) & 7]
    pclk1 = hclk >> ppre1
    pclk2 = hclk >> ppre2
    return {
        "hsi": hsi_hz,
        "hse": hse_hz,
        "msi": msi_hz,
        "pll": pll,
        "sysclk": sysclk,
        "hclk": hclk,
        "pclk1": pclk1,
        "pclk2": pclk2,
        "timclk1": pclk1 if ppre1 == 0 else pclk1 * 2,
        "timclk2": pclk2 if ppre2 == 0 else pclk2 * 2,
    }


@register("stm32l1_rcc")
class RccL1(Rcc):
    """L1 RCC: ready bits follow the enables, SWS follows SW, CSR holds LSI and LSE."""

    modeled_offsets = frozenset({0x00, 0x08, 0x34})
    reset_values: ClassVar[dict[int, int]] = {0x00: 0x00000300, 0x04: 0x0000B000, 0x34: 0x0C000000}
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CR",
        0x04: "ICSCR",
        0x08: "CFGR",
        0x0C: "CIR",
        0x10: "AHBRSTR",
        0x14: "APB2RSTR",
        0x18: "APB1RSTR",
        0x1C: "AHBENR",
        0x20: "APB2ENR",
        0x24: "APB1ENR",
        0x28: "AHBLPENR",
        0x2C: "APB2LPENR",
        0x30: "APB1LPENR",
        0x34: "CSR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {
            0: "HSION",
            1: "HSIRDY",
            8: "MSION",
            9: "MSIRDY",
            16: "HSEON",
            17: "HSERDY",
            24: "PLLON",
            25: "PLLRDY",
        },
        0x08: {0: "SW", 2: "SWS"},
        0x34: {0: "LSION", 1: "LSIRDY", 8: "LSEON", 9: "LSERDY", 24: "RMVF"},
    }

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("config", {})
        config = dict(kwargs["config"])
        config.setdefault("hsi_hz", 16_000_000)
        kwargs["config"] = config
        super().__init__(**kwargs)
        self.hsi_hz = parse_int(self.config.get("hsi_hz", 16_000_000), what=f"{self.name} hsi_hz")
        self.clocks = self._recompute()

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x00:
            return _follow_bits(stored, ((0, 1), (8, 9), (16, 17), (24, 25)))
        if offset == 0x08:
            return (stored & ~0xC) | ((stored & 3) << 2)
        if offset == 0x34:
            value = _follow_bits(stored, ((0, 1), (8, 9)))
            return value
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x34 and new & (1 << 24):
            new &= ~0xFF000000
        self.cells[offset] = new
        self.clocks = self._recompute()
        return new

    def _recompute(self) -> dict[str, int]:
        return compute_clocks_l1(
            self.cells.get(0x00, 0),
            self.cells.get(0x04, 0),
            self.cells.get(0x08, 0),
            hse_hz=self.hse_hz,
            hsi_hz=self.hsi_hz,
        )
