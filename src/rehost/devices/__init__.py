# SPDX-License-Identifier: MIT
"""Devices that sit behind a bus peripheral (SPI NOR flash, SD card in SPI mode, ST7567 graphic LCD, I2C EEPROM, TMC2209 stepper drivers).

A device is not memory mapped. A bus plugin hands it bytes and takes its
answers back. A SPI device is selected by a GPIO pin. A UART device is wired to
a USART or to a bit-banged GPIO pin pair.
"""

from rehost.devices.i2c_eeprom import I2cEeprom
from rehost.devices.sd_spi import SdSpi
from rehost.devices.softserial import SoftSerialLink
from rehost.devices.spi_nor import SpiNor
from rehost.devices.st7567 import St7567
from rehost.devices.tmc2209 import Tmc2209

__all__ = ["I2cEeprom", "SdSpi", "SoftSerialLink", "SpiNor", "St7567", "Tmc2209"]
