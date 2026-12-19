# SPDX-License-Identifier: MIT
"""Built-in MMIO plugins and the registry used to add more."""

from rehost.peripherals import stm32f1 as _stm32f1  # noqa: F401  (plugin registration)
from rehost.peripherals import stm32f4 as _stm32f4  # noqa: F401  (plugin registration)
from rehost.peripherals import stm32l1 as _stm32l1  # noqa: F401  (plugin registration)
from rehost.peripherals.base import Peripheral
from rehost.peripherals.bitband import Bitband
from rehost.peripherals.dwt import Dwt  # noqa: F401  (plugin registration)
from rehost.peripherals.gpio import Gpio
from rehost.peripherals.inferred import Inferred
from rehost.peripherals.register_block import RegisterBlock
from rehost.peripherals.registry import available_plugins, create_peripheral, register
from rehost.peripherals.systick import SysTick
from rehost.peripherals.timer import Timer
from rehost.peripherals.uart import Uart
from rehost.peripherals.unimplemented import Unimplemented

__all__ = [
    "Bitband",
    "Gpio",
    "Inferred",
    "Peripheral",
    "RegisterBlock",
    "SysTick",
    "Timer",
    "Uart",
    "Unimplemented",
    "available_plugins",
    "create_peripheral",
    "register",
]
