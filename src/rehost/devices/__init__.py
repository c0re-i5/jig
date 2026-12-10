# SPDX-License-Identifier: MIT
"""Devices that sit behind a bus peripheral (SPI NOR flash, and later others).

A device is not memory mapped. A bus plugin hands it bytes and takes its
answers back, and a GPIO pin selects it.
"""

from rehost.devices.spi_nor import SpiNor

__all__ = ["SpiNor"]
