# SPDX-License-Identifier: MIT
"""STM32F4 part profiles.

The behaviors live in ``rehost.peripherals.stm32f4``. This module only
decides which windows a part has, how large its memories are, and what
DBGMCU / flash-size / UID values it reports. An SVD file, when the board
config points at one, fills in register names and reset values on top.
ST's SVD is under their own license and is not shipped here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rehost.errors import ConfigError
from rehost.memory import boot_flash_alias

_FLASH = 0x08000000
_CCM = 0x10000000
_SYSTEM = 0x1FFF0000
_SRAM = 0x20000000
_BITBAND_SRAM = 0x22000000
_BITBAND_PERIPH = 0x42000000
_PERIPH = 0x40000000


def _usart(name: str, base: int, irq: int) -> dict[str, Any]:
    return {
        "name": name,
        "base": base,
        "size": 0x400,
        "perms": "rw",
        "peripheral": "uart",
        "config": {
            "data_offset": 0x04,
            "status_offset": 0x00,
            "tx_empty_mask": 0x80,
            "tx_complete_mask": 0x40,
            "rx_ready_mask": 0x20,
            "rx_irq": irq,
            "cr1_offset": 0x0C,
            "txeie_mask": 0x80,
            "tcie_mask": 0x40,
            "control_offsets": [0x08, 0x10, 0x14, 0x18],
        },
    }


def _slot(
    name: str,
    base: int,
    peripheral: str,
    *,
    size: int = 0x400,
    config: dict[str, Any] | None = None,
    names: dict[int, str] | None = None,
) -> dict[str, Any]:
    body = dict(config or {})
    if names:
        body["names"] = {f"{offset:#x}": value for offset, value in names.items()}
    return {
        "name": name,
        "base": base,
        "size": size,
        "perms": "rw",
        "peripheral": peripheral,
        "config": body,
    }


class Stm32F4:
    """One F4 part. Subclasses change memory, idcode, and the optional windows."""

    chip_name = "stm32f4"
    flash_kb = 1024
    sram_kb = 128
    ccm_kb = 64
    idcode = 0x10076413
    has_eth = True
    has_otg_hs = True
    flash_base = _FLASH
    cpu = "cortex-m4f"  # every F4 part has a Cortex-M4 with the single-precision FPU; a board file's cpu: overrides it

    def build(self, options: dict[str, Any]) -> tuple[list[dict[str, Any]], tuple[tuple[int, bytes], ...]]:
        flash_kb = int(options.get("flash_kb") or self.flash_kb)
        sram_kb = int(options.get("sram_kb") or self.sram_kb)
        ccm_kb = int(options.get("ccm_kb") or self.ccm_kb)
        if min(flash_kb, sram_kb, ccm_kb) <= 0:
            raise ConfigError(f"{self.chip_name} memory sizes must be positive")
        idcode = self.idcode if options.get("idcode") is None else int(options["idcode"])
        hse = int(options.get("hse_hz") or 8_000_000)
        hsi = int(options.get("hsi_hz") or 16_000_000)
        regions: list[dict[str, Any]] = [
            {"name": "flash", "base": _FLASH, "size": flash_kb * 1024, "perms": "rx"},
            {"name": "ccm", "base": _CCM, "size": ccm_kb * 1024, "perms": "rw"},
            {
                "name": "system_memory",
                "base": _SYSTEM,
                "size": 0x8000,
                "perms": "r",
            },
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
        regions.append(
            {
                "name": "dwt",
                "base": 0xE0001000,
                "size": 0x1000,
                "perms": "rw",
                "peripheral": "dwt",
            }
        )
        regions.append(
            {
                "name": "systick",
                "base": 0xE000E010,
                "size": 0x10,
                "perms": "rw",
                "peripheral": "systick",
            }
        )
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
        seeds = ((_SYSTEM + 0x7A10, uid), (_SYSTEM + 0x7A22, flash_size))
        if options.get("flash_alias", True):
            _attach_flash_alias(regions, flash_kb * 1024)
        return regions, seeds

    def _peripherals(self, *, hse_hz: int, hsi_hz: int, idcode: int) -> list[dict[str, Any]]:
        tims = (
            ("tim2", 0x40000000, 28, 32, False),
            ("tim3", 0x40000400, 29, 16, False),
            ("tim4", 0x40000800, 30, 16, False),
            ("tim5", 0x40000C00, 50, 32, False),
            ("tim6", 0x40001000, 54, 16, False),
            ("tim7", 0x40001400, 55, 16, False),
            ("tim12", 0x40001800, 43, 16, False),
            ("tim13", 0x40001C00, 44, 16, False),
            ("tim14", 0x40002000, 45, 16, False),
            ("tim1", 0x40010000, 25, 16, True),
            ("tim8", 0x40010400, 44, 16, True),
            ("tim9", 0x40014000, 24, 16, True),
            ("tim10", 0x40014400, 25, 16, True),
            ("tim11", 0x40014800, 26, 16, True),
        )
        regions: list[dict[str, Any]] = []
        for name, base, irq, bits, apb2 in tims:
            regions.append(
                _slot(
                    name,
                    base,
                    "stm32_tim",
                    config={"irq": irq, "bits": bits, "apb2": apb2},
                )
            )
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
        regions.append(_slot("i2c3", 0x40005C00, "stm32_i2c", config={"ev_irq": 72, "er_irq": 73}))
        regions.append(_slot("can1", 0x40006400, "stm32_mmio", names={0: "MCR", 4: "MSR"}))
        regions.append(_slot("can2", 0x40006800, "stm32_mmio"))
        regions.append(_slot("pwr", 0x40007000, "stm32_pwr"))
        regions.append(_slot("dac", 0x40007400, "stm32_mmio", names={0: "CR", 4: "SWTRIGR"}))
        regions.append(_usart("usart1", 0x40011000, 37))
        regions.append(_usart("usart6", 0x40011400, 71))
        regions.append(_slot("adc", 0x40012000, "stm32_adc"))
        regions.append(_slot("sdio", 0x40012C00, "stm32_mmio", names={0: "POWER", 4: "CLKCR", 8: "ARG"}))
        regions.append(_slot("spi1", 0x40013000, "stm32_spi"))
        regions.append(_slot("syscfg", 0x40013800, "stm32_syscfg"))
        regions.append(_slot("exti", 0x40013C00, "stm32_exti"))
        for index, port in enumerate("abcdefghi"):
            regions.append(
                _slot(f"gpio{port}", 0x40020000 + index * 0x400, "stm32_gpio", config={"pins": []})
            )
        regions.append(_slot("crc", 0x40023000, "stm32_crc"))
        regions.append(_slot("rcc", 0x40023800, "stm32_rcc", config={"hse_hz": hse_hz, "hsi_hz": hsi_hz}))
        regions.append(_slot("flash_if", 0x40023C00, "stm32_flash"))
        regions.append({"name": "bkpsram", "base": 0x40024000, "size": 0x1000, "perms": "rw"})
        regions.append(_slot("dma1", 0x40026000, "stm32_dma"))
        regions.append(_slot("dma2", 0x40026400, "stm32_dma"))
        if self.has_eth:
            regions.append(_slot("eth", 0x40028000, "stm32_mmio", size=0x2000, names={0: "MACCR"}))
        if self.has_otg_hs:
            regions.append(_slot("otg_hs", 0x40040000, "stm32_otg", size=0x4000))
        # RM0090: OTG_FS is 0x50000000..0x5003FFFF. The 256 KiB window covers
        # DFIFO 0x1000..0x4FFF (EP0..EP3) and the debug FIFO at 0x20000, and it
        # stops before DCMI at 0x50050000.
        regions.append(
            _slot("otg_fs", 0x50000000, "stm32_otg", size=0x40000, config={"irq": 67})
        )
        regions.append(_slot("dcmi", 0x50050000, "stm32_mmio"))
        regions.append(_slot("rng", 0x50060800, "stm32_mmio", names={0: "CR", 4: "SR", 8: "DR"}))
        regions.append(_slot("fsmc", 0xA0000000, "stm32_mmio", size=0x1000))
        regions.append(_slot("dbgmcu", 0xE0042000, "stm32_dbgmcu", config={"idcode": idcode}))
        return regions

    def _apply_pins(self, regions: list[dict[str, Any]], pins: list[dict[str, Any]]) -> None:
        for pin in pins:
            port = str(pin["port"]).lower()
            region = _find(regions, f"gpio{port}")
            if region is None:
                raise ConfigError(f"pin {pin.get('name', '?')!r} names GPIO port {port!r}, which this chip has no window for")
            region.setdefault("config", {}).setdefault("pins", []).append(
                {"pin": pin["pin"], "name": pin.get("name", ""), "level": pin.get("level")}
            )

    def _apply_devices(self, regions: list[dict[str, Any]], devices: list[dict[str, Any]]) -> None:
        for device in devices:
            kind = device["kind"]
            target = device["on"]
            region = _find(regions, target)
            if region is None:
                raise ConfigError(f"device {device['name']!r} is attached to unknown peripheral {target!r}")
            config = region.setdefault("config", {})
            if kind == "spi":
                if "miso" in device:
                    config["miso"] = device["miso"]
                if "responder" in device:
                    config["responder"] = device["responder"]
            elif kind == "i2c":
                addresses = list(config.get("ack_addresses") or [])
                addresses.append(device["address"])
                config["ack_addresses"] = addresses
            elif kind == "spi_lcd_st7567" and "sck" in device:
                if region.get("peripheral") != "stm32_gpio":
                    raise ConfigError(
                        f"device {device['name']!r}: a bit-banged LCD goes on the GPIO port of its sck pin, not {target!r}"
                    )
                if f"gpio{device['sck']['port']}" != target:
                    raise ConfigError(
                        f"device {device['name']!r}: sck pin is on GPIO port {device['sck']['port'].upper()}, "
                        f"so peripheral must be gpio{device['sck']['port']}, not {target!r}"
                    )
                for key in ("cs", "dc", "reset", "sck", "mosi"):
                    if key in device and _find(regions, f"gpio{device[key]['port']}") is None:
                        raise ConfigError(
                            f"device {device['name']!r}: this chip has no GPIO port {device[key]['port'].upper()}"
                        )
                spec = {key: value for key, value in device.items() if key != "on"}
                config.setdefault("lcd_links", []).append(spec)
            elif kind in ("spi_nor", "spi_sd", "spi_lcd_st7567"):
                if not region.get("peripheral", "").endswith("spi"):
                    raise ConfigError(f"device {device['name']!r}: {target!r} is not a SPI peripheral")
                for key in ("cs", "dc", "reset"):
                    if key in device and _find(regions, f"gpio{device[key]['port']}") is None:
                        raise ConfigError(
                            f"device {device['name']!r}: this chip has no GPIO port {device[key]['port'].upper()} "
                            f"for {key}"
                        )
                spec = {key: value for key, value in device.items() if key != "on"}
                config.setdefault("spi_devices", []).append(spec)
            elif kind == "i2c_eeprom":
                if region.get("peripheral") != "stm32_i2c":
                    raise ConfigError(f"device {device['name']!r}: {target!r} is not an I2C peripheral")
                spec = {key: value for key, value in device.items() if key not in ("kind", "on")}
                config.setdefault("i2c_devices", []).append(spec)
            elif kind == "uart_rs485":
                if region.get("peripheral") != "uart":
                    raise ConfigError(f"device {device['name']!r}: {target!r} is not a USART")
                if "rs485" in config:
                    raise ConfigError(f"device {device['name']!r}: {target!r} already has an RS485 transceiver")
                for key in ("de", "re"):
                    pin = device.get(key)
                    if isinstance(pin, dict) and _find(regions, f"gpio{pin['port']}") is None:
                        raise ConfigError(
                            f"device {device['name']!r}: this chip has no GPIO port {pin['port'].upper()} for {key}"
                        )
                config["rs485"] = {key: value for key, value in device.items() if key not in ("kind", "on")}
            elif kind == "uart_tmc2209":
                spec = {key: value for key, value in device.items() if key not in ("kind", "on")}
                if "tx" in device:
                    if region.get("peripheral") != "stm32_gpio":
                        raise ConfigError(
                            f"device {device['name']!r}: a GPIO attachment goes on a GPIO port such as gpioe, not {target!r}"
                        )
                    if f"gpio{device['tx']['port']}" != target:
                        raise ConfigError(
                            f"device {device['name']!r}: tx pin is on GPIO port {device['tx']['port'].upper()}, "
                            f"so peripheral must be gpio{device['tx']['port']}, not {target!r}"
                        )
                    for pin in (device["tx"], device["rx"]):
                        if _find(regions, f"gpio{pin['port']}") is None:
                            raise ConfigError(
                                f"device {device['name']!r}: this chip has no GPIO port {pin['port'].upper()}"
                            )
                    config.setdefault("serial_links", []).append(spec)
                else:
                    if region.get("peripheral") != "uart":
                        raise ConfigError(f"device {device['name']!r}: {target!r} is not a USART")
                    config.setdefault("serial_devices", []).append(spec)
            elif kind == "adc":
                channels = dict(config.get("channels") or {})
                channels[device["channel"]] = device["value"]
                config["channels"] = channels
            elif kind == "usb_cdc":
                if region.get("peripheral") != "stm32_otg":
                    raise ConfigError(
                        f"device {device['name']!r}: {target!r} is not a USB OTG peripheral"
                    )
                if config.get("usb_cdc"):
                    raise ConfigError(
                        f"device {device['name']!r}: {target!r} already has a USB CDC host"
                    )
                config["usb_cdc"] = True
                config["connect_after_us"] = int(device.get("connect_after_us", 100_000))
            else:
                raise ConfigError(f"device {device['name']!r} has unknown kind {kind!r}")

    def _apply_svd(self, regions: list[dict[str, Any]], path: str) -> None:
        from rehost.svd import load_svd

        device = load_svd(path)
        by_base = {int(region["base"]): region for region in regions}
        taken = {region["name"] for region in regions}
        for periph in device.peripherals:
            spec = _svd_config(periph)
            existing = by_base.get(periph.base)
            if existing is not None:
                if "peripheral" not in existing:
                    continue
                # Every plugin accepts this overlay. Poll logs use the names.
                # Resets fill registers the plugin does not already own.
                config = existing.setdefault("config", {})
                merged = dict(spec)
                merged.update(config.get("svd") or {})
                config["svd"] = merged
                continue
            size = periph.size if 0x100 <= periph.size <= 0x10000 else 0x400
            if _overlaps(regions, periph.base, size):
                continue
            name = periph.name.lower()
            if name in taken:
                name = f"svd_{name}"
            if name in taken:
                continue
            taken.add(name)
            region = _slot(name, periph.base, "stm32_mmio", size=size)
            region["config"]["svd"] = spec
            regions.append(region)
            by_base[periph.base] = region


class Stm32F405(Stm32F4):
    """F405: same DEV_ID as F407, no Ethernet and no USB OTG HS."""

    chip_name = "stm32f405"
    has_eth = False
    has_otg_hs = False


class Stm32F407(Stm32F4):
    """F407, the 1 MiB part with Ethernet and both USB OTG cores."""

    chip_name = "stm32f407"


class Stm32F429(Stm32F4):
    """F429-sized memories and DEV_ID. Extra F429-only blocks are not modeled."""

    chip_name = "stm32f429"
    flash_kb = 2048
    sram_kb = 192
    idcode = 0x10076419


STM32_CHIPS: dict[str, type[Stm32F4]] = {
    "stm32f405": Stm32F405,
    "stm32f407": Stm32F407,
    "stm32f429": Stm32F429,
}


def _attach_flash_alias(regions: list[dict[str, Any]], flash_size: int) -> None:
    """Mirror main flash at ``0x00000000`` when the boot alias fits.

    STM32 and GD32 parts that boot from ``0x08000000`` present that flash at
    address 0. The region is read-only and executable. A map that already
    owns address 0 keeps that mapping.
    """
    occupied = [(int(region["base"]), int(region["size"])) for region in regions]
    span = boot_flash_alias(_FLASH, flash_size, occupied)
    if span is None:
        return
    base, size = span
    regions.insert(0, {"name": "flash_alias", "base": base, "size": size, "perms": "rx"})


def _find(regions: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for region in regions:
        if region["name"] == name:
            return region
    return None


def _overlaps(regions: list[dict[str, Any]], base: int, size: int) -> bool:
    end = base + size
    for region in regions:
        other_end = int(region["base"]) + int(region["size"])
        if base < other_end and int(region["base"]) < end:
            return True
    return False


def _svd_config(periph) -> dict[str, dict[str, Any]]:
    spec: dict[str, dict[str, Any]] = {}
    for reg in periph.registers:
        fields = {str(field.bit_offset): field.name for field in reg.fields}
        spec[f"{reg.offset:#x}"] = {"name": reg.name, "reset": reg.reset, "fields": fields}
    return spec


def resolve_svd(path: str) -> str:
    """Return ``path`` if it is a file. Used by the config loader."""
    if not Path(path).is_file():
        raise ConfigError(
            f"SVD file not found: {path}. ST publishes STM32F407.svd in the "
            "cmsis-svd-data collection under the ST license; it is not bundled."
        )
    return path
