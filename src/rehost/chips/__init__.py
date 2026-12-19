# SPDX-License-Identifier: MIT
"""Chip profiles.

A profile is the part that is the same on every board built with that
chip: the memory sizes, the peripheral windows, and the behaviors. A
board file names the profile with ``chip:`` and then only adds pins and
external devices. ``stm32f407`` is the part this tree models in full;
``stm32f405`` and ``stm32f429`` reuse the same F4 behaviors with different
windows and identity registers. ``stm32f103`` (and ``stm32f103c8``, ``gd32f103``) are Cortex-M3
F1 parts with their own RCC, GPIO, ADC, and DMA behaviors. ``stm32l152``
(and the ``stm32l1`` alias) is the Cortex-M3 L1 part: F4-style GPIO and
RCC base, L1 RCC register offsets, and F1-style USART1 / EXTI addresses.
"""

from __future__ import annotations

from rehost.chips.stm32f1 import STM32F1_CHIPS
from rehost.chips.stm32f4 import STM32_CHIPS, Stm32F4
from rehost.chips.stm32l1 import STM32L1_CHIPS
from rehost.errors import ConfigError

_CHIPS: dict[str, type[Stm32F4]] = {
    name: cls for name, cls in {**STM32_CHIPS, **STM32F1_CHIPS, **STM32L1_CHIPS}.items()
}


def known_chips() -> list[str]:
    return sorted(_CHIPS)


def get_chip(name: str) -> Stm32F4:
    try:
        cls = _CHIPS[name]
    except KeyError as exc:
        known = ", ".join(known_chips()) or "(none)"
        raise ConfigError(f"unknown chip {name!r}. Known chips: {known}") from exc
    return cls()


__all__ = ["get_chip", "known_chips"]
