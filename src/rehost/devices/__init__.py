# SPDX-License-Identifier: MIT
"""Devices that sit behind a bus peripheral (SPI NOR flash, TMC2209 stepper drivers).

A device is not memory mapped. A bus plugin hands it bytes and takes its
answers back. A SPI device is selected by a GPIO pin. A UART device is wired to
a USART or to a bit-banged GPIO pin pair.
"""

from rehost.devices.i2c_eeprom import I2cEeprom
from rehost.devices.softserial import SoftSerialLink
from rehost.devices.spi_nor import SpiNor
from rehost.devices.tmc2209 import Tmc2209

__all__ = ["I2cEeprom", "SoftSerialLink", "SpiNor", "Tmc2209"]
