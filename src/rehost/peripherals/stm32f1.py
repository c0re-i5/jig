# SPDX-License-Identifier: MIT
"""STM32F1 (and GD32F1-class) peripheral behaviors: the pieces that differ from the F4.

Most F1 blocks keep the F4 register layout (USART, timers, SPI, I2C, EXTI,
IWDG), so the chip profile reuses those plugins. Two blocks are different
enough to need their own behavior:

* RCC: HSI is 8 MHz, the PLL is ``source * (PLLMUL + 2)``, and the registers
  sit at other offsets (CR 0x00, CFGR 0x04, APB2ENR 0x18, ...).
* GPIO: ``CRL`` / ``CRH`` (four bits per pin) replace MODER/OTYPER/PUPDR, and
  the data registers are IDR 0x08, ODR 0x0C, BSRR 0x10, BRR 0x14.

Both keep the public methods the rest of the tree calls on the F4 versions
(``cpu_hz``, ``timer_hz``, ``watch``, ``output_level``, ``set_input_level``),
so a UART/RS485 device or a software-serial link wires up the same way.
"""

from __future__ import annotations

from typing import Any, ClassVar

from rehost.config import parse_int
from rehost.errors import ConfigError
from rehost.peripherals.registry import register
from rehost.peripherals.stm32f4 import _AHB_SHIFT, _APB_SHIFT, Gpio, Rcc, _follow_bits

_PLLMUL = {value: value + 2 for value in range(14)} | {14: 16, 15: 16}


def compute_clocks_f1(cr: int, cfgr: int, *, hse_hz: int, hsi_hz: int = 8_000_000) -> dict[str, int]:
    """SYSCLK, HCLK, PCLK and timer clocks from the F1 RCC words."""
    hse_hz = hse_hz if hse_hz > 0 else hsi_hz
    mul = _PLLMUL[(cfgr >> 18) & 0xF]
    if cfgr & (1 << 16):  # PLLSRC: HSE, optionally halved by PLLXTPRE
        src = hse_hz // 2 if cfgr & (1 << 17) else hse_hz
    else:
        src = hsi_hz // 2
    pll = src * mul
    sw = cfgr & 3
    sysclk = hse_hz if sw == 1 else (pll if sw == 2 else hsi_hz)
    hclk = sysclk >> _AHB_SHIFT[(cfgr >> 4) & 0xF]
    ppre1 = _APB_SHIFT[(cfgr >> 8) & 7]
    ppre2 = _APB_SHIFT[(cfgr >> 11) & 7]
    pclk1 = hclk >> ppre1
    pclk2 = hclk >> ppre2
    return {
        "hsi": hsi_hz,
        "hse": hse_hz,
        "pll": pll,
        "sysclk": sysclk,
        "hclk": hclk,
        "pclk1": pclk1,
        "pclk2": pclk2,
        "timclk1": pclk1 if ppre1 == 0 else pclk1 * 2,
        "timclk2": pclk2 if ppre2 == 0 else pclk2 * 2,
    }


@register("stm32f1_rcc")
class RccF1(Rcc):
    """F1 RCC: ready bits follow the enables, SWS follows SW, clock tree from CFGR."""

    modeled_offsets = frozenset({0x00, 0x04, 0x20, 0x24})
    reset_values: ClassVar[dict[int, int]] = {0x00: 0x00000083, 0x04: 0x00000000}
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CR",
        0x04: "CFGR",
        0x08: "CIR",
        0x0C: "APB2RSTR",
        0x10: "APB1RSTR",
        0x14: "AHBENR",
        0x18: "APB2ENR",
        0x1C: "APB1ENR",
        0x20: "BDCR",
        0x24: "CSR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {0: "HSION", 1: "HSIRDY", 16: "HSEON", 17: "HSERDY", 24: "PLLON", 25: "PLLRDY"},
        0x04: {0: "SW", 2: "SWS", 16: "PLLSRC", 18: "PLLMUL"},
        0x20: {0: "LSEON", 1: "LSERDY"},
        0x24: {0: "LSION", 1: "LSIRDY"},
    }

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("config", {})
        config = dict(kwargs["config"])
        config.setdefault("hsi_hz", 8_000_000)
        kwargs["config"] = config
        super().__init__(**kwargs)
        self.hsi_hz = parse_int(self.config.get("hsi_hz", 8_000_000), what=f"{self.name} hsi_hz")
        self.clocks = self._recompute()

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x00:
            return _follow_bits(stored, ((0, 1), (16, 17), (24, 25)))
        if offset == 0x04:
            return (stored & ~0xC) | ((stored & 3) << 2)
        if offset in (0x20, 0x24):
            return _follow_bits(stored, ((0, 1),))
        return stored

    def _recompute(self) -> dict[str, int]:
        return compute_clocks_f1(
            self.cells.get(0x00, 0), self.cells.get(0x04, 0), hse_hz=self.hse_hz, hsi_hz=self.hsi_hz
        )


@register("stm32f1_gpio")
class GpioF1(Gpio):
    """F1 GPIO. A pin is an output when its CRx MODE bits are not 00."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18})
    reset_values: ClassVar[dict[int, int]] = {0x00: 0x44444444, 0x04: 0x44444444}
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CRL",
        0x04: "CRH",
        0x08: "IDR",
        0x0C: "ODR",
        0x10: "BSRR",
        0x14: "BRR",
        0x18: "LCKR",
    }

    # --- pin state ----------------------------------------------------------------

    def _nibble(self, pin: int) -> int:
        reg = self.cells.get(0x00 if pin < 8 else 0x04, 0)
        return (reg >> (4 * (pin % 8))) & 0xF

    def _is_output(self, pin: int) -> bool:
        return (self._nibble(pin) & 3) != 0

    def _driven(self, pin: int, odr: int | None = None) -> int:
        odr = self.cells.get(0x0C, 0) if odr is None else odr
        return (odr >> pin) & 1 if self._is_output(pin) else 1

    # --- registers ----------------------------------------------------------------

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x08:
            return self._idr()
        if offset in (0x10, 0x14):
            return 0
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x10:  # BSRR: BRx (high half) wins over BSx
            odr = self.cells.get(0x0C, 0)
            odr = (odr | (new & 0xFFFF)) & ~((new >> 16) & 0xFFFF)
            self.cells[0x0C] = odr & 0xFFFF
            self._notify()
            return 0
        if offset == 0x14:  # BRR
            self.cells[0x0C] = self.cells.get(0x0C, 0) & ~(new & 0xFFFF) & 0xFFFF
            self._notify()
            return 0
        if offset == 0x08:
            return old
        if offset == 0x0C:
            self.cells[0x0C] = new & 0xFFFF
            self._notify()
            return new & 0xFFFF
        if offset in (0x00, 0x04):
            self.cells[offset] = new
            self._notify()
        return new

    def output_level(self, pin: int) -> int:
        return self._driven(pin)

    def watch(self, pin: int, callback: Any) -> int:
        if not 0 <= pin <= 15:
            raise ConfigError(f"{self.name} pin {pin} is outside 0..15")
        self._watch.setdefault(pin, []).append(callback)
        level = self._driven(pin)
        self._watch_last[pin] = level
        return level

    def _notify(self, *, moder: int | None = None, odr: int | None = None) -> None:
        if not self._watch:
            return
        for pin, callbacks in list(self._watch.items()):
            level = self._driven(pin)
            if self._watch_last.get(pin) == level:
                continue
            self._watch_last[pin] = level
            for callback in callbacks:
                callback(level)

    def _idr(self) -> int:
        odr = self.cells.get(0x0C, 0) & 0xFFFF
        value = 0
        for pin in range(16):
            nibble = self._nibble(pin)
            if nibble & 3:  # output: the pin reads back what it drives
                bit = (odr >> pin) & 1
            elif pin in self.levels:
                bit = self.levels[pin]
            elif (nibble >> 2) == 2:  # input with pull: ODR picks up (1) or down (0)
                bit = (odr >> pin) & 1
            else:
                bit = 0
            value |= bit << pin
        return value

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        for pin in self._watch:
            self._watch_last[pin] = self._driven(pin)
