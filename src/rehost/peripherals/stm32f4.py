# SPDX-License-Identifier: MIT
"""STM32F4 peripheral behaviors layered on a named register file.

Reset values and field names come from the block itself, or from an SVD
overlay passed in ``config['svd']``. A behavior only replaces the registers
it actually has to answer (ready bits, a running counter, a handshake).
Every other named register is sticky storage. Reads of sticky storage are
unmodeled, so the machine's poll loop can satisfy a wait the behavior does
not know about. Reads of a behavior register are modeled and are not rewritten.

These classes are the F4 family. A part profile (F405, F407, F429) chooses
which instances exist, their base addresses, and the idcode. It does not
fork the register behavior.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from rehost.config import parse_int, parse_u32
from rehost.devices.i2c_eeprom import I2cEeprom
from rehost.devices.sd_spi import SdSpi
from rehost.devices.softserial import SoftSerialLink
from rehost.devices.spi_nor import SpiNor
from rehost.devices.st7567 import St7567
from rehost.devices.tmc2209 import Tmc2209
from rehost.errors import ConfigError
from rehost.memory import access_mask
from rehost.peripherals.base import Peripheral, extract_field, insert_field
from rehost.peripherals.registry import register

_AHB_SHIFT = (0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 6, 7, 8, 9)
_APB_SHIFT = (0, 0, 0, 0, 1, 2, 3, 4)


def compute_clocks(
    cr: int,
    pllcfgr: int,
    cfgr: int,
    *,
    hse_hz: int,
    hsi_hz: int = 16_000_000,
) -> dict[str, int]:
    """SYSCLK, HCLK, PCLK, and timer clocks from the RCC words.

    Integer division, matching the reference-manual formulas. ``PLLM`` of 0
    is treated as 1 so a half-programmed PLL does not raise. The source
    follows ``SW`` (the value firmware just wrote). ``SWS`` is a separate
    read-side copy of ``SW`` and is not an input here.
    """
    hse_hz = hse_hz if hse_hz > 0 else hsi_hz
    pllm = pllcfgr & 0x3F or 1
    plln = (pllcfgr >> 6) & 0x1FF
    pllp = (((pllcfgr >> 16) & 3) + 1) * 2
    pllq = (pllcfgr >> 24) & 0xF or 1
    src = hse_hz if (pllcfgr & (1 << 22)) else hsi_hz
    vco = (src // pllm) * plln
    pll = vco // pllp if pllp else 0
    pll48 = vco // pllq
    sw = cfgr & 3
    if sw == 0x1:
        sysclk = hse_hz
    elif sw == 0x2:
        sysclk = pll or hsi_hz
    else:
        sysclk = hsi_hz
    hpre = _AHB_SHIFT[(cfgr >> 4) & 0xF]
    ppre1 = _APB_SHIFT[(cfgr >> 10) & 7]
    ppre2 = _APB_SHIFT[(cfgr >> 13) & 7]
    hclk = sysclk >> hpre
    pclk1 = hclk >> ppre1
    pclk2 = hclk >> ppre2
    return {
        "hsi": hsi_hz,
        "hse": hse_hz,
        "pll": pll,
        "pll48": pll48,
        "sysclk": sysclk,
        "hclk": hclk,
        "pclk1": pclk1,
        "pclk2": pclk2,
        "timclk1": pclk1 if ppre1 == 0 else pclk1 * 2,
        "timclk2": pclk2 if ppre2 == 0 else pclk2 * 2,
    }


class RegFile(Peripheral):
    """Sparse 32-bit register file with optional SVD names and resets."""

    config_keys = frozenset({"read_default", "svd", "names", "resets"})
    modeled_offsets: frozenset[int] = frozenset()
    reset_values: ClassVar[dict[int, int]] = {}
    register_names: ClassVar[dict[int, str]] = {}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {}

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.cells: dict[int, int] = dict(self.reset_values)
        self._names: dict[int, str] = dict(self.register_names)
        self._fields: dict[int, dict[int, str]] = {
            offset: dict(bits) for offset, bits in self.register_fields.items()
        }
        # The behavior's own reset wins. The overlay fills registers it does not list.
        # A config ``names`` / ``resets`` entry still wins over the overlay.
        for offset, reset in self._svd_cells.items():
            if offset not in self.cells:
                self.cells[offset] = reset
        self._names.update(self._svd_names)
        for offset, fields in self._svd_fields.items():
            self._fields.setdefault(offset, {}).update(fields)
        extra_names = self.config.get("names") or {}
        if isinstance(extra_names, dict):
            for key, field_name in extra_names.items():
                if isinstance(field_name, str):
                    self._names[parse_u32(key, what=f"{self.name} name")] = field_name
        extra_resets = self.config.get("resets") or {}
        if isinstance(extra_resets, dict):
            for key, reset in extra_resets.items():
                offset = parse_u32(key, what=f"{self.name} reset")
                self.cells[offset] = parse_u32(reset, what=f"{self.name} reset value")
        self._modeled = set(self.modeled_offsets)

    def read(self, offset: int, size: int) -> int:
        word = self._word(offset, size)
        if word is None:
            self.last_modeled = False
            self.log_unhandled("read", offset, size, None)
            return self.read_default & access_mask(size)
        self.last_modeled = word in self._modeled
        stored = self.cells.get(word, 0)
        shown = self.transform_read(word, stored) & 0xFFFFFFFF
        return extract_field(shown, offset, size, word)

    def write(self, offset: int, size: int, value: int) -> None:
        word = self._word(offset, size)
        if word is None:
            self.log_unhandled("write", offset, size, value)
            return
        old = self.cells.get(word, 0)
        merged = insert_field(old, offset, size, word, value) & 0xFFFFFFFF
        self.cells[word] = self.transform_write(word, old, merged) & 0xFFFFFFFF

    def transform_read(self, offset: int, stored: int) -> int:
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        return new

    def accept_poll(self, offset: int, size: int, value: int) -> None:
        """Remember a poll-loop value so the next read returns it."""
        word = offset & ~3
        old = self.cells.get(word, 0)
        self.cells[word] = insert_field(old, offset, size, word, value) & 0xFFFFFFFF
        self._modeled.add(word)

    def describe_access(self, offset: int, bit: int | None) -> str:
        word = offset & ~3
        reg = self._names.get(word)
        title = f"{self.name.upper()}.{reg}" if reg else f"{self.name}+{word:#x}"
        if bit is None:
            return title
        field_name = self._fields.get(word, {}).get(bit)
        if field_name:
            return f"{title} bit {field_name}"
        return f"{title} bit {bit}"

    def snapshot_state(self) -> dict[str, Any]:
        return {"cells": {f"{offset:#x}": value for offset, value in sorted(self.cells.items())}}

    def restore_state(self, state: dict[str, Any]) -> None:
        self.cells = {}
        for key, value in dict(state.get("cells", {})).items():
            self.cells[int(str(key), 0)] = int(value) & 0xFFFFFFFF
        self._modeled = set(self.modeled_offsets)

    def _word(self, offset: int, size: int) -> int | None:
        if size not in (1, 2, 4):
            return None
        if offset < 0 or offset + size > self.size:
            return None
        word = offset & ~3
        if offset + size > word + 4:
            return None
        return word


def _follow_bits(stored: int, pairs: tuple[tuple[int, int], ...]) -> int:
    """Copy enable bits onto ready bits. Clearing the enable clears ready."""
    value = stored
    for src, dst in pairs:
        bit = (stored >> src) & 1
        value = (value & ~(1 << dst)) | (bit << dst)
    return value


@register("stm32_rcc")
class Rcc(RegFile):
    """F4 RCC: ready bits, SWS tracking SW, and the clock-tree integers."""

    config_keys = RegFile.config_keys | {"hse_hz", "hsi_hz"}
    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x70, 0x74})
    reset_values: ClassVar[dict[int, int]] = {0x00: 0x00000083, 0x04: 0x24003010}
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CR",
        0x04: "PLLCFGR",
        0x08: "CFGR",
        0x0C: "CIR",
        0x10: "AHB1RSTR",
        0x14: "AHB2RSTR",
        0x18: "AHB3RSTR",
        0x20: "APB1RSTR",
        0x24: "APB2RSTR",
        0x30: "AHB1ENR",
        0x34: "AHB2ENR",
        0x38: "AHB3ENR",
        0x40: "APB1ENR",
        0x44: "APB2ENR",
        0x70: "BDCR",
        0x74: "CSR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {
            0: "HSION",
            1: "HSIRDY",
            16: "HSEON",
            17: "HSERDY",
            24: "PLLON",
            25: "PLLRDY",
            26: "PLLI2SON",
            27: "PLLI2SRDY",
            28: "PLLSAION",
            29: "PLLSAIRDY",
        },
        0x08: {0: "SW", 2: "SWS"},
        0x70: {0: "LSEON", 1: "LSERDY"},
        0x74: {0: "LSION", 1: "LSIRDY"},
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.hse_hz = parse_int(self.config.get("hse_hz", 8_000_000), what=f"{self.name} hse_hz")
        self.hsi_hz = parse_int(self.config.get("hsi_hz", 16_000_000), what=f"{self.name} hsi_hz")
        if self.hse_hz <= 0 or self.hsi_hz <= 0:
            raise ConfigError(f"{self.name} clock frequency must be positive")
        self.clocks = self._recompute()

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x00:
            return _follow_bits(stored, ((0, 1), (16, 17), (24, 25), (26, 27), (28, 29)))
        if offset == 0x08:
            sw = stored & 3
            return (stored & ~0xC) | (sw << 2)
        if offset == 0x70:
            return _follow_bits(stored, ((0, 1),))
        if offset == 0x74:
            return _follow_bits(stored, ((0, 1),))
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        self.cells[offset] = new
        self.clocks = self._recompute()
        return new

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self.clocks = self._recompute()

    def cpu_hz(self) -> int:
        return int(self.clocks.get("sysclk", self.hsi_hz))

    def timer_hz(self, *, apb2: bool) -> int:
        key = "timclk2" if apb2 else "timclk1"
        return int(self.clocks.get(key, self.cpu_hz()))

    def debug_lines(self) -> list[str]:
        clocks = self.clocks
        return [
            (
                f"{self.name} sysclk: {clocks['sysclk']} hclk: {clocks['hclk']} "
                f"pclk1: {clocks['pclk1']} pclk2: {clocks['pclk2']}"
            )
        ]

    def _recompute(self) -> dict[str, int]:
        return compute_clocks(
            self.cells.get(0x00, 0),
            self.cells.get(0x04, 0),
            self.cells.get(0x08, 0),
            hse_hz=self.hse_hz,
            hsi_hz=self.hsi_hz,
        )


@register("stm32_pwr")
class Pwr(RegFile):
    """PWR. The regulator is always ready (``VOSRDY``) at whatever scale ``VOS``
    selects, over-drive is ready once enabled, and the backup regulator once on."""

    modeled_offsets = frozenset({0x00, 0x04})
    reset_values: ClassVar[dict[int, int]] = {0x00: 1 << 14}  # VOS scale 1 (F405/407)
    register_names: ClassVar[dict[int, str]] = {0x00: "CR", 0x04: "CSR"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {8: "DBP", 14: "VOS", 16: "ODEN", 17: "ODSWEN"},
        0x04: {3: "BRR", 9: "BRE", 14: "VOSRDY", 16: "ODRDY", 17: "ODSWRDY"},
    }

    def transform_read(self, offset: int, stored: int) -> int:
        if offset != 0x04:
            return stored
        cr = self.cells.get(0x00, 0)
        value = stored | (1 << 14)
        for bit in (16, 17):  # ODRDY follows ODEN, ODSWRDY follows ODSWEN
            value = value | (1 << bit) if cr & (1 << bit) else value & ~(1 << bit)
        # BRR follows BRE.
        return value | (1 << 3) if stored & (1 << 9) else value & ~(1 << 3)


@register("stm32_flash")
class Flash(RegFile):
    """FLASH interface. ACR reads back. KEYR unlocks. SR.BSY stays clear."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C, 0x10})
    register_names: ClassVar[dict[int, str]] = {0x00: "ACR", 0x04: "KEYR", 0x08: "OPTKEYR", 0x0C: "SR", 0x10: "CR"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x0C: {0: "EOP", 16: "BSY"},
        0x10: {1: "SER", 2: "MER", 16: "STRT", 31: "LOCK"},
    }
    _KEY1 = 0x45670123
    _KEY2 = 0xCDEF89AB

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.cells.setdefault(0x10, 1 << 31)  # LOCK
        self._key_stage = 0

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x04 or offset == 0x08:
            return 0
        if offset == 0x0C:
            return stored & ~(1 << 16)
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x04:
            if self._key_stage == 0 and new == self._KEY1:
                self._key_stage = 1
            elif self._key_stage == 1 and new == self._KEY2:
                self.cells[0x10] = self.cells.get(0x10, 0) & ~(1 << 31)
                self._key_stage = 0
            else:
                self._key_stage = 0
            return 0
        if offset == 0x0C:
            # rc_w1 status flags. BSY is not writable.
            return old & ~new & ~(1 << 16)
        if offset == 0x10:
            return self._write_cr(old, new)
        return new

    def _write_cr(self, old: int, new: int) -> int:
        """CR ignores writes while LOCK is set. A sector or mass erase started
        with STRT completes at once: EOP sets, BSY stays clear, STRT reads 0."""
        lock, strt, ser, mer = 1 << 31, 1 << 16, 1 << 1, 1 << 2
        if old & lock:
            return old
        if new & lock:
            return (new | lock) & ~strt
        if new & strt:
            if new & (ser | mer):
                self.cells[0x0C] = (self.cells.get(0x0C, 0) | 1) & ~(1 << 16)
            return new & ~strt
        return new

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["key_stage"] = self._key_stage
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self._key_stage = int(state.get("key_stage", 0))


@register("stm32_syscfg")
class SysCfg(RegFile):
    """SYSCFG. The compensation cell's READY bit follows CMP_PD."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x20})
    register_names: ClassVar[dict[int, str]] = {
        0x00: "MEMRMP",
        0x04: "PMC",
        0x08: "EXTICR1",
        0x0C: "EXTICR2",
        0x10: "EXTICR3",
        0x14: "EXTICR4",
        0x20: "CMPCR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {0x20: {0: "CMP_PD", 8: "READY"}}

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x20:
            return _follow_bits(stored, ((0, 8),))
        return stored


@register("stm32_exti")
class Exti(RegFile):
    """EXTI mask, edge, and pending bits. Pending clears on a write of 1."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C, 0x10, 0x14})
    register_names: ClassVar[dict[int, str]] = {
        0x00: "IMR",
        0x04: "EMR",
        0x08: "RTSR",
        0x0C: "FTSR",
        0x10: "SWIER",
        0x14: "PR",
    }

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x14:
            return old & ~new
        if offset == 0x10:
            pending = self.cells.get(0x14, 0) | new
            self.cells[0x14] = pending & 0xFFFFFFFF
            return old | new
        return new


@register("stm32_gpio")
class Gpio(RegFile):
    """F4 GPIO. IDR follows ODR for outputs and the board level or pull for inputs."""

    config_keys = RegFile.config_keys | {"pins", "serial_links", "lcd_links"}
    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C, 0x20, 0x24})
    register_names: ClassVar[dict[int, str]] = {
        0x00: "MODER",
        0x04: "OTYPER",
        0x08: "OSPEEDR",
        0x0C: "PUPDR",
        0x10: "IDR",
        0x14: "ODR",
        0x18: "BSRR",
        0x1C: "LCKR",
        0x20: "AFRL",
        0x24: "AFRH",
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.levels: dict[int, int] = {}
        self._watch: dict[int, list[Any]] = {}
        self._watch_last: dict[int, int] = {}
        self.cycles = 0  # virtual cycles, counted only while a serial link needs a clock
        self.links: list[_GpioSerial] = []
        raw_links = self.config.get("serial_links") or []
        if not isinstance(raw_links, list):
            raise ConfigError(f"{self.name} serial_links must be a list")
        for spec in raw_links:
            self.links.append(_GpioSerial(self, spec))
        self.lcds: list[_GpioLcd] = []
        raw_lcds = self.config.get("lcd_links") or []
        if not isinstance(raw_lcds, list):
            raise ConfigError(f"{self.name} lcd_links must be a list")
        for spec in raw_lcds:
            self.lcds.append(_GpioLcd(self, spec))
        if not self.links:
            # Nothing to clock, so the machine skips this plugin in its per-block loop.
            self.on_instructions = None  # type: ignore[assignment]
        pins = self.config.get("pins") or []
        if not isinstance(pins, list):
            raise ConfigError(f"{self.name} pins must be a list")
        for item in pins:
            if not isinstance(item, dict):
                raise ConfigError(f"{self.name} pin entry must be a mapping")
            pin = parse_int(item.get("pin"), what=f"{self.name} pin")
            if not 0 <= pin <= 15:
                raise ConfigError(f"{self.name} pin {pin} is outside 0..15")
            if "level" in item and item["level"] is not None:
                level = item["level"]
                if isinstance(level, bool):
                    self.levels[pin] = 1 if level else 0
                else:
                    self.levels[pin] = 1 if parse_int(level, what=f"{self.name} pin level") else 0

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x10:
            return self._idr()
        if offset == 0x18:
            return 0
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x18:
            sets = new & 0xFFFF
            clears = (new >> 16) & 0xFFFF
            odr = self.cells.get(0x14, 0)
            # BRx wins when both halves name the same pin.
            odr = (odr | sets) & ~clears
            odr = (odr & ~clears) | (sets & ~clears)
            self.cells[0x14] = odr & 0xFFFF
            self._notify()
            return 0
        if offset == 0x10:
            return old
        if offset == 0x14:
            self._notify(odr=new & 0xFFFF)
            return new & 0xFFFF
        if offset == 0x00:
            self._notify(moder=new)
        return new

    def bind_peripherals(self, by_name: dict[str, Any]) -> None:
        """Wire each software-serial link to its pins and the clock. Called by the machine."""
        for link in self.links:
            link.bind(by_name)
        for lcd in self.lcds:
            lcd.bind(by_name)

    def output_level(self, pin: int) -> int:
        """The level this port drives on ``pin`` (1 when the pin is not an output, like a pulled-up line)."""
        return self._driven_level(pin, self.cells.get(0x00, 0), self.cells.get(0x14, 0))

    def on_instructions(self, steps: int, cycles: int) -> None:
        self.cycles += max(cycles, 0)
        for link in self.links:
            link.link.tick(self.cycles)

    def set_input_level(self, pin: int, level: int) -> None:
        """Set the level an outside device drives onto an input pin (what IDR reads)."""
        if not 0 <= pin <= 15:
            raise ConfigError(f"{self.name} pin {pin} is outside 0..15")
        self.levels[pin] = 1 if level else 0

    def watch(self, pin: int, callback: Any) -> int:
        """Call ``callback(level)`` when an output pin changes level.

        A pin that is not an output reads high here, the way a chip-select
        line with its pull-up does. Returns the level right now.
        """
        if not 0 <= pin <= 15:
            raise ConfigError(f"{self.name} pin {pin} is outside 0..15")
        self._watch.setdefault(pin, []).append(callback)
        level = self._driven_level(pin, self.cells.get(0x00, 0), self.cells.get(0x14, 0))
        self._watch_last[pin] = level
        return level

    @staticmethod
    def _driven_level(pin: int, moder: int, odr: int) -> int:
        if (moder >> (2 * pin)) & 3 == 1:
            return (odr >> pin) & 1
        return 1

    def _notify(self, *, moder: int | None = None, odr: int | None = None) -> None:
        if not self._watch:
            return
        moder = self.cells.get(0x00, 0) if moder is None else moder
        odr = self.cells.get(0x14, 0) if odr is None else odr
        for pin, callbacks in self._watch.items():
            level = self._driven_level(pin, moder, odr)
            if self._watch_last.get(pin) == level:
                continue
            self._watch_last[pin] = level
            for callback in callbacks:
                callback(level)

    def _idr(self) -> int:
        moder = self.cells.get(0x00, 0)
        pupdr = self.cells.get(0x0C, 0)
        odr = self.cells.get(0x14, 0) & 0xFFFF
        value = 0
        for pin in range(16):
            mode = (moder >> (2 * pin)) & 3
            if mode == 1 or mode == 2:
                bit = (odr >> pin) & 1
            elif pin in self.levels:
                bit = self.levels[pin]
            else:
                pull = (pupdr >> (2 * pin)) & 3
                bit = 1 if pull == 1 else 0
            value |= bit << pin
        return value

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["levels"] = {str(pin): level for pin, level in self.levels.items()}
        if self.links:
            state["cycles"] = self.cycles
            state["serial_links"] = [link.snapshot_state() for link in self.links]
        if self.lcds:
            state["lcd_links"] = [lcd.snapshot_state() for lcd in self.lcds]
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self.levels = {}
        for key, level in dict(state.get("levels", {})).items():
            self.levels[int(key)] = 1 if int(level) else 0
        for pin in self._watch:
            self._watch_last[pin] = self._driven_level(pin, self.cells.get(0x00, 0), self.cells.get(0x14, 0))
        self.cycles = int(state.get("cycles", 0))
        saved = state.get("serial_links")
        if isinstance(saved, list):
            for link, link_state in zip(self.links, saved):
                link.restore_state(link_state)
        saved_lcds = state.get("lcd_links")
        if isinstance(saved_lcds, list):
            for lcd, lcd_state in zip(self.lcds, saved_lcds):
                lcd.restore_state(lcd_state)


class _GpioSerial:
    """A TMC2209 on two GPIO pins, bit-banged by firmware software serial."""

    def __init__(self, gpio: Gpio, spec: Any) -> None:
        if not isinstance(spec, dict):
            raise ConfigError(f"{gpio.name} serial_links entries must be mappings")
        self.gpio = gpio
        self.spec = spec
        self.tx = (str(spec["tx"]["port"]).lower(), int(spec["tx"]["pin"]))
        self.rx = (str(spec["rx"]["port"]).lower(), int(spec["rx"]["pin"]))
        self.baud = int(spec["baud"])
        self.device = Tmc2209(name=str(spec.get("name", "tmc2209")), address=int(spec.get("address", 0)))
        self._rx_gpio: Gpio | None = None
        self._rcc: Any = None
        self.link = SoftSerialLink(
            self.device,
            bit_cycles=self._bit_cycles,
            drive=self._drive,
            name=str(spec.get("name", "tmc2209")),
        )

    def _bit_cycles(self) -> float:
        hz = self.spec.get("cpu_hz")
        if hz is None and self._rcc is not None:
            hz = self._rcc.cpu_hz()
        return (hz or 16_000_000) / self.baud

    def _drive(self, level: int) -> None:
        if self._rx_gpio is not None:
            self._rx_gpio.set_input_level(self.rx[1], level)

    def bind(self, by_name: dict[str, Any]) -> None:
        rx = by_name.get(f"gpio{self.rx[0]}")
        if rx is None or not hasattr(rx, "set_input_level"):
            raise ConfigError(f"{self.gpio.name} device {self.device.name!r}: no GPIO port {self.rx[0].upper()} for rx")
        self._rx_gpio = rx
        self._rcc = by_name.get("rcc")
        self._drive(self.link.level)
        self.gpio.watch(self.tx[1], lambda level: self.link.edge(level, self.gpio.cycles))

    def snapshot_state(self) -> dict[str, Any]:
        return {"device": self.device.snapshot_state(), "link": self.link.snapshot_state()}

    def restore_state(self, state: dict[str, Any]) -> None:
        self.device.restore_state(state["device"])
        self.link.restore_state(state["link"])



class _TimerPhase:
    """Phase of a down-counting or center-aligned timer, the same model as the
    Rust core's ``TimerPhase``. Up-counting timers keep the plain path.

    Center-aligned timers run a ``2 * ARR`` cycle: phase ``p`` in ``1..=ARR``
    is ``CNT = p`` counting up, and the rest counts down from ``ARR``."""

    def __init__(self, arr: int, phase: int, period: int, cr1: int) -> None:
        self.arr, self.phase, self.period, self.cr1 = arr, phase, period, cr1

    @classmethod
    def of(cls, cr1: int, pos: int, arr: int) -> _TimerPhase | None:
        if cr1 & 0x70 == 0:
            return None
        if pos > arr:
            pos = 0
        if cr1 & 0x60:
            if arr == 0:
                return None
            period = arr * 2
            phase = (period - pos) % period if cr1 & 0x10 else pos
            return cls(arr, phase, period, cr1)
        return cls(arr, arr - pos, arr + 1, cr1)

    def _distance(self, target: int) -> int:
        d = (target + self.period - self.phase) % self.period
        return d or self.period

    def until_update(self) -> int:
        if self.cr1 & 0x60:
            return min(self._distance(self.arr), self._distance(0))
        return self._distance(0)

    def until_compare(self, ccr: int) -> int | None:
        if ccr > self.arr:
            return None
        cms = (self.cr1 >> 5) & 3
        if cms == 0:
            return self._distance(self.arr - ccr)
        best = None
        # Phase 0 is reached counting down; ARR is reached counting up.
        if cms != 1 and ccr != 0:
            best = self._distance(ccr)
        if cms != 2 and ccr != self.arr:
            d = self._distance((self.period - ccr) % self.period)
            best = d if best is None else min(best, d)
        return best

    def advance(self, ticks: int) -> tuple[int, int]:
        """``(CNT, CR1)`` after ``ticks``. Center-aligned timers report DIR."""
        nxt = (self.phase + ticks) % self.period
        if self.cr1 & 0x60:
            if nxt != 0 and nxt <= self.arr:
                return nxt, self.cr1 & ~0x10
            return (self.period - nxt) % self.period, self.cr1 | 0x10
        return self.arr - nxt, self.cr1


@register("stm32_tim")
class Tim(RegFile):
    """General-purpose timer with a counter that advances in virtual cycles.

    The counter counts ``0 .. ARR`` and sets ``UIF`` on the wrap. ``UIE``
    pends ``irq``. ``CCR1``–``CCR4`` set ``CC1IF``–``CC4IF`` when ``CNT``
    reaches the compare value, and ``CC1IE``–``CC4IE`` pend the same ``irq``.
    The prescaler and the RCC timer clock scale the advance, so a wait on
    ``CNT`` finishes.
    """

    config_keys = RegFile.config_keys | {"irq", "bits", "apb2"}
    modeled_offsets = frozenset({0x00, 0x0C, 0x10, 0x24, 0x28, 0x2C})
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CR1",
        0x04: "CR2",
        0x08: "SMCR",
        0x0C: "DIER",
        0x10: "SR",
        0x14: "EGR",
        0x24: "CNT",
        0x28: "PSC",
        0x2C: "ARR",
        0x34: "CCR1",
        0x38: "CCR2",
        0x3C: "CCR3",
        0x40: "CCR4",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {0: "CEN", 1: "UDIS", 2: "URS", 4: "DIR", 5: "CMS"},
        0x0C: {0: "UIE", 1: "CC1IE", 2: "CC2IE", 3: "CC3IE", 4: "CC4IE"},
        0x10: {0: "UIF", 1: "CC1IF", 2: "CC2IF", 3: "CC3IF", 4: "CC4IF"},
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        irq = self.config.get("irq")
        self.irq = None if irq is None else parse_int(irq, what=f"{self.name} irq")
        if self.irq is not None and not 0 <= self.irq <= 255:
            raise ConfigError(f"{self.name} irq must be 0..255")
        self.bits = parse_int(self.config.get("bits", 16), what=f"{self.name} bits")
        if self.bits not in (16, 32):
            raise ConfigError(f"{self.name} bits must be 16 or 32")
        apb2 = self.config.get("apb2", False)
        if not isinstance(apb2, bool):
            raise ConfigError(f"{self.name} apb2 must be true or false")
        self.apb2 = apb2
        self._acc = 0
        self._rcc = None
        self._update_edge = False

    def bind_rcc(self, rcc: Rcc | None) -> None:
        self._rcc = rcc

    def transform_read(self, offset: int, stored: int) -> int:
        if offset in (0x24, 0x28, 0x2C, 0x34, 0x38, 0x3C, 0x40):
            mask = 0xFFFFFFFF if self.bits == 32 else 0xFFFF
            return stored & mask
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x10:
            return old & new
        if offset == 0x24:
            self._acc = 0
        if offset == 0x14:
            # EGR is write-only and its event bits clear themselves.
            if new & 1:
                self._generate_update()
            return 0
        return new

    def _generate_update(self) -> None:
        """EGR.UG: reinitialize the counter and prescaler. The counter clears,
        or reloads ARR when counting down in edge-aligned mode. Unless UDIS or
        URS is set this is an update event, so UIF sets."""
        self._acc = 0
        cr1 = self.cells.get(0x00, 0)
        mask = 0xFFFFFFFF if self.bits == 32 else 0xFFFF
        down = bool(cr1 & (1 << 4)) and not (cr1 >> 5) & 3
        self.cells[0x24] = self.cells.get(0x2C, 0) & mask if down else 0
        if cr1 & 0b110:
            return
        sr = self.cells.get(0x10, 0)
        self.cells[0x10] = sr | 1
        if not sr & 1 and self.cells.get(0x0C, 0) & 1:
            self._update_edge = True

    def clock_active(self) -> bool:
        """True while CEN is set, so the machine knows when a store inside a block starts this counter."""
        return bool(self.cells.get(0x00, 0) & 1)

    def on_instructions(self, steps: int, cycles: int):
        if self._update_edge:
            self._update_edge = False
            return self.irq
        if steps <= 0 or not (self.cells.get(0x00, 0) & 1):
            return None
        cpu_hz = 1
        tim_hz = 1
        if self._rcc is not None:
            cpu_hz = max(self._rcc.cpu_hz(), 1)
            tim_hz = max(self._rcc.timer_hz(apb2=self.apb2), 1)
        div = (self.cells.get(0x28, 0) & 0xFFFF) + 1
        self._acc += max(cycles, 0) * tim_hz
        quantum = cpu_hz * div
        ticks = self._acc // quantum
        self._acc %= quantum
        if ticks <= 0:
            return None
        mask = 0xFFFFFFFF if self.bits == 32 else 0xFFFF
        arr = self.cells.get(0x2C, 0) & mask
        period = arr + 1
        pos = self.cells.get(0x24, 0) & mask
        if pos > arr:
            pos = 0
        sr = self.cells.get(0x10, 0)
        dier = self.cells.get(0x0C, 0)
        before = sr & dier & 0x1F
        phase = _TimerPhase.of(self.cells.get(0x00, 0), pos, arr)
        if phase is not None:
            # Down-counting or center-aligned (CR1.DIR / CR1.CMS).
            cnt, cr1 = phase.advance(ticks)
            self.cells[0x24] = cnt
            self.cells[0x00] = cr1
            if ticks >= phase.until_update():
                sr |= 1
            for channel in range(4):
                need = phase.until_compare(self.cells.get(0x34 + 4 * channel, 0) & mask)
                if need is not None and ticks >= need:
                    sr |= 1 << (channel + 1)
        else:
            total = pos + ticks
            self.cells[0x24] = total % period
            if total // period:
                sr |= 1
            for channel in range(4):
                ccr = self.cells.get(0x34 + 4 * channel, 0) & mask
                if _compare_crossed(pos, ticks, ccr, arr):
                    sr |= 1 << (channel + 1)
        self.cells[0x10] = sr
        after = sr & dier & 0x1F
        # A still-latched enabled flag does not raise a second edge. The NVIC
        # bit stays pending until software clears the flag.
        if after and before != after:
            return self.irq
        return None

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["acc"] = self._acc
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self._acc = int(state.get("acc", 0))


def _ticks_until_ccr(pos: int, ccr: int, arr: int) -> int | None:
    if ccr > arr:
        return None
    if pos < ccr:
        return ccr - pos
    return arr + 1 - pos + ccr


def _compare_crossed(pos: int, ticks: int, ccr: int, arr: int) -> bool:
    need = _ticks_until_ccr(pos, ccr, arr)
    return need is not None and ticks >= need


@register("stm32_dma")
class Dma(RegFile):
    """F4 DMA. Enabling a stream completes the transfer and sets its TCIF.

    The copy itself is not performed. Firmware that polls the transfer
    complete flag, or that waits for EN to clear, proceeds. Flags clear
    through LIFCR / HIFCR.
    """

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C})
    register_names: ClassVar[dict[int, str]] = {0x00: "LISR", 0x04: "HISR", 0x08: "LIFCR", 0x0C: "HIFCR"}
    _TCIF = (5, 11, 21, 27)

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        for stream in range(8):
            base = 0x10 + stream * 0x18
            self._names[base] = f"S{stream}CR"
            self._names[base + 4] = f"S{stream}NDTR"
            self._names[base + 8] = f"S{stream}PAR"
            self._names[base + 12] = f"S{stream}M0AR"
            self._modeled.add(base)

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset in (0x08, 0x0C):
            status = 0x00 if offset == 0x08 else 0x04
            self.cells[status] = self.cells.get(status, 0) & ~new
            return 0
        if offset < 0x10 or (offset - 0x10) % 0x18 != 0:
            return new
        stream = (offset - 0x10) // 0x18
        if stream > 7:
            return new
        if (new & 1) and not (old & 1):
            self.cells[offset + 4] = 0  # NDTR
            self._set_tc(stream)
            if (new & (1 << 8)) == 0:
                # EN clears when the transfer finishes, unless the guest
                # asked the peripheral to hold it. CIRC is bit 8.
                return new & ~1
        return new

    def _set_tc(self, stream: int) -> None:
        group = stream if stream < 4 else stream - 4
        bit = self._TCIF[group]
        status = 0x00 if stream < 4 else 0x04
        self.cells[status] = self.cells.get(status, 0) | (1 << bit)


@register("stm32_iwdg")
class Iwdg(RegFile):
    """Independent watchdog. PVU and RVU read as 0 so the init loop exits."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C})
    register_names: ClassVar[dict[int, str]] = {0x00: "KR", 0x04: "PR", 0x08: "RLR", 0x0C: "SR"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {0x0C: {0: "PVU", 1: "RVU"}}

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x00 or offset == 0x0C:
            return 0
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x00:
            return 0
        return new


@register("stm32_wwdg")
class Wwdg(RegFile):
    modeled_offsets = frozenset({0x00, 0x04, 0x08})
    register_names: ClassVar[dict[int, str]] = {0x00: "CR", 0x04: "CFR", 0x08: "SR"}

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x08:
            return old & new
        return new


@register("stm32_rtc")
class Rtc(RegFile):
    """RTC. INIT sets INITF. RSF and the write-flag bits read as ready."""

    modeled_offsets = frozenset({0x08, 0x0C})
    reset_values: ClassVar[dict[int, int]] = {0x0C: 0x00000027}
    register_names: ClassVar[dict[int, str]] = {0x00: "TR", 0x04: "DR", 0x08: "CR", 0x0C: "ISR", 0x10: "PRER"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x08: {8: "ALRAE", 9: "ALRBE", 10: "WUTE"},
        0x0C: {0: "ALRAWF", 1: "ALRBWF", 2: "WUTWF", 5: "RSF", 6: "INITF", 7: "INIT"},
    }

    def transform_read(self, offset: int, stored: int) -> int:
        if offset != 0x0C:
            return stored
        # ALRAWF, ALRBWF, WUTWF: the alarm or wakeup timer can be configured
        # while it is disabled (ALRAE, ALRBE, WUTE). RSF reads synchronized.
        writable = ~(self.cells.get(0x08, 0) >> 8) & 0x7
        value = (stored & ~0x7) | writable | 0x20
        if stored & (1 << 7):
            value |= 1 << 6
        else:
            value &= ~(1 << 6)
        return value


@register("stm32_crc")
class Crc(RegFile):
    """CRC unit. Word writes fold the STM32 polynomial. The RESET bit reloads."""

    modeled_offsets = frozenset({0x00, 0x04, 0x08})
    reset_values: ClassVar[dict[int, int]] = {0x00: 0xFFFFFFFF}
    register_names: ClassVar[dict[int, str]] = {0x00: "DR", 0x04: "IDR", 0x08: "CR"}
    _POLY = 0x04C11DB7

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x08:
            return 0
        if offset == 0x04:
            return stored & 0xFF
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x00:
            return _crc_word(old, new)
        if offset == 0x08:
            if new & 1:
                self.cells[0x00] = 0xFFFFFFFF
            return 0
        if offset == 0x04:
            return new & 0xFF
        return new


def _crc_word(crc: int, word: int) -> int:
    crc = (crc ^ word) & 0xFFFFFFFF
    for _ in range(32):
        if crc & 0x80000000:
            crc = ((crc << 1) ^ Crc._POLY) & 0xFFFFFFFF
        else:
            crc = (crc << 1) & 0xFFFFFFFF
    return crc


# GRSTCTL bits the core clears by itself: CSRST, RXFFLSH, TXFFLSH.
_GRST_SELF_CLEAR = (1 << 0) | (1 << 4) | (1 << 5)
_GRST_AHBIDL = 1 << 31


@register("stm32_otg")
class Otg(RegFile):
    """USB OTG core-reset and FIFO-flush handshake. Enumeration is not modeled.

    ``GRSTCTL.CSRST``, ``RXFFLSH``, and ``TXFFLSH`` read as 0 after the write
    that set them, and ``AHBIDL`` reads as 1 so a core-reset or FIFO-flush
    poll finishes. ``irq``, ``usb_cdc``, and ``connect_after_us`` are wiring
    for the Rust DWC2 model. This plugin still only answers that handshake.
    """

    config_keys = RegFile.config_keys | {"irq", "usb_cdc", "connect_after_us"}
    modeled_offsets = frozenset({0x10, 0x14})
    reset_values: ClassVar[dict[int, int]] = {0x10: 0x80000000}
    register_names: ClassVar[dict[int, str]] = {0x10: "GRSTCTL", 0x14: "GINTSTS", 0x18: "GINTMSK"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x10: {0: "CSRST", 4: "RXFFLSH", 5: "TXFFLSH", 31: "AHBIDL"}
    }

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x10:
            return (stored & ~_GRST_SELF_CLEAR) | _GRST_AHBIDL
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x10:
            return new & ~_GRST_SELF_CLEAR
        return new


@register("stm32_spi")
class Spi(RegFile):
    """SPI handshake. TXE reads set, BSY reads clear, and a DR write makes RXNE.

    The byte shifted out is kept in ``tx``. The byte shifted in is ``miso``
    (0xFF when the board names no device). A board can attach SPI NOR flash
    with ``spi_devices`` (the ``spi_nor`` kind in a board file's ``devices:``).
    Each one is selected by its own chip-select GPIO pin. When one is selected
    its answer replaces ``miso``. ``bind_transfer`` still wins for a test that
    wants to script the bus. Only the low byte of DR reaches a device, so 16-bit
    frames and DMA transfers are not modeled.
    """

    config_keys = RegFile.config_keys | {"miso", "spi_devices"}
    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C})
    reset_values: ClassVar[dict[int, int]] = {0x08: 0x00000002}  # TXE
    register_names: ClassVar[dict[int, str]] = {0x00: "CR1", 0x04: "CR2", 0x08: "SR", 0x0C: "DR"}
    register_fields: ClassVar[dict[int, dict[int, str]]] = {0x08: {0: "RXNE", 1: "TXE", 7: "BSY"}}

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.miso = parse_u32(self.config.get("miso", 0xFF), what=f"{self.name} miso") & 0xFF
        self.tx = bytearray()
        self._rx_byte = self.miso
        self._rx_pending = False
        self._transfer = None
        self.devices: list[SpiNor | SdSpi | St7567] = []
        self._device_cs: list[tuple[str, int]] = []
        self._device_specs: list[dict[str, Any]] = []
        raw_devices = self.config.get("spi_devices") or []
        if not isinstance(raw_devices, list):
            raise ConfigError(f"{self.name} spi_devices must be a list")
        for spec in raw_devices:
            if isinstance(spec, dict) and spec.get("kind") == "spi_sd":
                self.devices.append(_build_spi_sd(self.name, spec))
            elif isinstance(spec, dict) and spec.get("kind") == "spi_lcd_st7567":
                self.devices.append(_build_spi_lcd(spec))
            else:
                self.devices.append(_build_spi_nor(self.name, spec))
            self._device_cs.append((str(spec["cs"]["port"]).lower(), int(spec["cs"]["pin"])))
            self._device_specs.append(spec)
        if not self.devices:
            # No device to tick, so the machine skips this plugin in its per-block clock loop.
            self.on_instructions = None  # type: ignore[assignment]

    def bind_peripherals(self, by_name: dict[str, Any]) -> None:
        """Wire each device's chip select to its GPIO port. Called by the machine."""
        for device, (port, pin), spec in zip(self.devices, self._device_cs, self._device_specs):
            gpio = by_name.get(f"gpio{port}")
            if gpio is None or not hasattr(gpio, "watch"):
                raise ConfigError(
                    f"{self.name} device {device.name!r}: no GPIO port {port.upper()} to carry chip select"
                )
            device.select(gpio.watch(pin, device.select))
            if isinstance(device, St7567):
                _bind_lcd_pins(self.name, device, spec, by_name)

    def on_instructions(self, steps: int, cycles: int) -> None:
        for device in self.devices:
            device.tick(steps)

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x08:
            value = (stored & ~0x83) | 0x02  # TXE, not BSY
            if self.cells.get(0x0C) is not None and self._rx_pending:
                value |= 1
            return value
        if offset == 0x0C:
            self._rx_pending = False
            return self._rx_byte & 0xFF
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x0C:
            byte = new & 0xFF
            if len(self.tx) < (1 << 20):
                self.tx.append(byte)
            produced = self.miso
            if self._transfer is not None:
                produced = int(self._transfer(byte)) & 0xFF
            else:
                for device in self.devices:
                    if device.selected:
                        produced = device.transfer(byte)
                        break
            self._rx_byte = produced
            self._rx_pending = True
            return produced
        return new

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["tx"] = bytes(self.tx)
        state["rx_byte"] = self._rx_byte
        state["rx_pending"] = self._rx_pending
        if self.devices:
            state["devices"] = [device.snapshot_state() for device in self.devices]
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self.tx = bytearray(state.get("tx", b""))
        self._rx_byte = int(state.get("rx_byte", self.miso)) & 0xFF
        self._rx_pending = bool(state.get("rx_pending", False))
        saved = state.get("devices")
        if isinstance(saved, list):
            for device, device_state in zip(self.devices, saved):
                device.restore_state(device_state)

    def bind_transfer(self, transfer) -> None:
        self._transfer = transfer


def _build_spi_nor(bus: str, spec: Any) -> SpiNor:
    if not isinstance(spec, dict):
        raise ConfigError(f"{bus} spi_devices entries must be mappings")
    image = None
    if spec.get("image"):
        path = Path(str(spec["image"]))
        if not path.is_file():
            raise ConfigError(f"{bus} spi_nor image not found: {path}")
        image = path.read_bytes()
    elif spec.get("data"):
        try:
            image = bytes.fromhex(str(spec["data"]))
        except ValueError as exc:
            raise ConfigError(f"{bus} spi_nor data is not hex") from exc
    persist = spec.get("persist_path")
    return SpiNor(
        name=str(spec.get("name", "spi_nor")),
        size=int(spec["size"]),
        jedec_id=int(spec.get("jedec_id", 0xEF4017)),
        device_id=spec.get("device_id"),
        image=image,
        persist_path=persist,
        address_bytes=int(spec.get("address_bytes", 3)),
        busy_polls=int(spec.get("busy_polls", 1)),
        busy_instructions=int(spec.get("busy_instructions", 2000)),
    )


def _build_spi_lcd(spec: dict[str, Any]) -> St7567:
    try:
        return St7567(
            name=str(spec.get("name", "lcd")),
            width=int(spec.get("width", 128)),
            height=int(spec.get("height", 64)),
            variant=str(spec.get("variant", "st7567")),
            column_offset=int(spec.get("column_offset", 0)),
            com0=str(spec.get("com0", "top")),
            dump_dir=spec.get("dump_dir"),
            dump_max=int(spec.get("dump_max", 20)),
            live_path=spec.get("live_log") or spec.get("live"),
            live_log=spec.get("live_log") is not None,
        )
    except ValueError as exc:
        raise ConfigError(f"spi_lcd_st7567 {spec.get('name', 'lcd')!r}: {exc}") from exc


def _bind_lcd_pins(owner: str, device: St7567, spec: dict[str, Any], by_name: dict[str, Any]) -> None:
    """Watch the LCD's A0/RS (DC) pin and its optional reset pin."""
    for key, callback in (("dc", device.set_a0), ("reset", device.set_reset)):
        if key not in spec:
            continue
        port, pin = str(spec[key]["port"]).lower(), int(spec[key]["pin"])
        gpio = by_name.get(f"gpio{port}")
        if gpio is None or not hasattr(gpio, "watch"):
            raise ConfigError(f"{owner} device {device.name!r}: no GPIO port {port.upper()} for {key}")
        callback(gpio.watch(pin, callback))


class _GpioLcd:
    """An LCD on bit-banged SPI: bytes are shifted in on the rising edge of SCK, MSB first, while CS is low."""

    def __init__(self, gpio: Any, spec: Any) -> None:
        if not isinstance(spec, dict):
            raise ConfigError(f"{gpio.name} lcd_links entries must be mappings")
        self.gpio = gpio
        self.spec = spec
        self.device = _build_spi_lcd(spec)
        self.bits = 0
        self.shift = 0
        self._mosi: tuple[Any, int] | None = None

    def bind(self, by_name: dict[str, Any]) -> None:
        spec = self.spec
        mosi = by_name.get(f"gpio{spec['mosi']['port']}")
        if mosi is None or not hasattr(mosi, "output_level"):
            raise ConfigError(f"{self.gpio.name} device {self.device.name!r}: no GPIO port for mosi")
        self._mosi = (mosi, int(spec["mosi"]["pin"]))
        cs = by_name.get(f"gpio{spec['cs']['port']}")
        if cs is None or not hasattr(cs, "watch"):
            raise ConfigError(f"{self.gpio.name} device {self.device.name!r}: no GPIO port for cs")
        self.device.select(cs.watch(int(spec["cs"]["pin"]), self._cs))
        _bind_lcd_pins(self.gpio.name, self.device, spec, by_name)
        self.gpio.watch(int(spec["sck"]["pin"]), self._sck)

    def _cs(self, level: int) -> None:
        self.bits = 0
        self.shift = 0
        self.device.select(level)

    def _sck(self, level: int) -> None:
        if not level or not self.device.selected or self._mosi is None:
            return
        gpio, pin = self._mosi
        self.shift = ((self.shift << 1) | gpio.output_level(pin)) & 0xFF
        self.bits += 1
        if self.bits == 8:
            self.bits = 0
            self.device.transfer(self.shift)

    def snapshot_state(self) -> dict[str, Any]:
        return {"device": self.device.snapshot_state(), "bits": self.bits, "shift": self.shift}

    def restore_state(self, state: dict[str, Any]) -> None:
        self.device.restore_state(state["device"])
        self.bits = int(state.get("bits", 0))
        self.shift = int(state.get("shift", 0))


def _build_spi_sd(bus: str, spec: dict[str, Any]) -> SdSpi:
    image = None
    if spec.get("image"):
        path = Path(str(spec["image"]))
        if not path.is_file():
            raise ConfigError(f"{bus} spi_sd image not found: {path}")
        image = path.read_bytes()
    elif spec.get("data"):
        try:
            image = bytes.fromhex(str(spec["data"]))
        except ValueError as exc:
            raise ConfigError(f"{bus} spi_sd data is not hex") from exc
    return SdSpi(
        name=str(spec.get("name", "sd")),
        size=spec.get("size"),
        card_type=str(spec.get("card_type", "sdhc")),
        image=image,
        persist_path=spec.get("persist_path"),
        crc=bool(spec.get("crc", False)),
        read_only=bool(spec.get("read_only", False)),
        acmd41_polls=int(spec.get("acmd41_polls", 1)),
        response_delay=int(spec.get("response_delay", 1)),
        write_busy_bytes=int(spec.get("write_busy_bytes", 2)),
    )


@register("stm32_i2c")
class I2c(RegFile):
    """I2C master. A start sets SB. The address phase NACKs unless a slave answers.

    ``ack_addresses`` lists 7-bit addresses that instead set ADDR, so a
    board can say a device is present. The default is to NACK every
    address and let the probe fall through.

    ``i2c_devices`` (the ``i2c_eeprom`` kind in a board file's ``devices:``)
    puts slaves with a data phase on the bus. The bus has no bit timing: a
    byte written to DR is delivered at once, and a byte the slave sends is
    waiting in DR as soon as ADDR is cleared. SR1 reports TXE and
    BTF for a transmitter and RXNE and BTF for a receiver, and AF when the
    addressed slave does not acknowledge.
    """

    config_keys = RegFile.config_keys | {"ack_addresses", "i2c_devices", "ev_irq", "er_irq"}
    modeled_offsets = frozenset({0x00, 0x04, 0x10, 0x14, 0x18})
    register_names: ClassVar[dict[int, str]] = {
        0x00: "CR1",
        0x04: "CR2",
        0x08: "OAR1",
        0x10: "DR",
        0x14: "SR1",
        0x18: "SR2",
        0x1C: "CCR",
        0x20: "TRISE",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {0x14: {0: "SB", 1: "ADDR", 2: "BTF", 6: "RXNE", 7: "TXE", 10: "AF"}}

    _SB = 1 << 0
    _ADDR = 1 << 1
    _BTF = 1 << 2
    _RXNE = 1 << 6
    _TXE = 1 << 7
    _AF = 1 << 10
    _START = 1 << 8
    _STOP = 1 << 9
    _ACK = 1 << 10
    _POS = 1 << 11
    # CR2 interrupt enables.
    _ITERREN = 1 << 8
    _ITEVTEN = 1 << 9
    _ITBUFEN = 1 << 10
    # SR2 master-mode bits.
    _MSL = 1 << 0
    _BUSY = 1 << 1
    _TRA = 1 << 2

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        raw = self.config.get("ack_addresses") or []
        if not isinstance(raw, list):
            raise ConfigError(f"{self.name} ack_addresses must be a list")
        self.ack = {parse_int(item, what=f"{self.name} address") & 0x7F for item in raw}
        self.sr1 = 0
        self._sr1_read = False
        self.devices: list[Any] = []
        raw_devices = self.config.get("i2c_devices") or []
        if not isinstance(raw_devices, list):
            raise ConfigError(f"{self.name} i2c_devices must be a list")
        for spec in raw_devices:
            self.devices.append(_build_i2c_eeprom(self.name, spec))
        # Bus state: who is selected, which way the data goes, and whether the next DR write is an address byte.
        self._slave: Any = None
        self._reading = False
        self._expect_address = False
        self._rx_byte = 0xFF
        self._rx_full = False
        # A second received byte waits in the shift register (receiver BTF).
        self._shift_full = False
        self._shift_byte = 0xFF
        # Whether a second byte follows is decided when firmware first looks at
        # the received byte: ACK set just after ADDR clears still counts.
        self._shift_pending = False
        # Master-mode state for SR2 (MSL, BUSY, TRA) and the interrupt lines.
        self._master = False
        self._tra = False
        self._acked = False
        self.ev_irq = self._irq_config("ev_irq")
        self.er_irq = self._irq_config("er_irq")
        self._pend_irq: Any = None
        if not self.devices and self.ev_irq is None and self.er_irq is None:
            self.on_instructions = None  # type: ignore[assignment]

    def _irq_config(self, key: str) -> int | None:
        raw = self.config.get(key)
        if raw is None:
            return None
        irq = parse_int(raw, what=f"{self.name} {key}")
        if irq < 0:
            raise ConfigError(f"{self.name} {key} must be an NVIC external IRQ number")
        return irq

    def bind_rx_irq(self, pend: Any) -> None:
        """The machine hands over ``inject_irq`` so the two I2C interrupt lines can be pended directly."""
        self._pend_irq = pend

    def on_instructions(self, steps: int, cycles: int) -> None:
        for device in self.devices:
            device.tick(steps)
        self._update_irqs()

    # --- interrupts ---------------------------------------------------------------

    def _sr1_view(self) -> int:
        value = self.sr1 | self._TXE
        if self._reading and self._rx_full:
            value |= self._RXNE
            if self._shift_full:
                value |= self._BTF
        return value

    def interrupt_lines(self) -> tuple[bool, bool]:
        """(event, error) line levels, as the NVIC sees them."""
        cr2 = self.cells.get(0x04, 0)
        sr1 = self._sr1_view()
        event = False
        if cr2 & self._ITEVTEN:
            event = bool(sr1 & (self._SB | self._ADDR | self._BTF))
            # TXE is reported in every SR1 read, but it only raises the event line while the master transmits
            # (otherwise an enabled ITBUFEN would interrupt forever with the bus idle).
            if cr2 & self._ITBUFEN and (sr1 & self._RXNE or (sr1 & self._TXE and self._tx_phase())):
                event = True
        error = bool(cr2 & self._ITERREN and sr1 & self._AF)
        return event, error

    def _tx_phase(self) -> bool:
        return self._master and self._tra and self._acked and not self.sr1 & self._SB

    def _update_irqs(self) -> None:
        """The lines are level-triggered: while a line is high its IRQ stays pending."""
        if self._pend_irq is None:
            return
        event, error = self.interrupt_lines()
        if event and self.ev_irq is not None:
            self._pend_irq(self.ev_irq)
        if error and self.er_irq is not None:
            self._pend_irq(self.er_irq)

    # --- bus events ---------------------------------------------------------------

    def _start(self) -> None:
        # A repeated START leaves the slaves as they are: a dummy write keeps its address pointer.
        self.sr1 = (self.sr1 & ~(self._ADDR | self._AF | self._BTF)) | self._SB
        self._expect_address = True
        self._master = True

    def _stop(self) -> None:
        for device in self.devices:
            device.stop()
        # A byte already waiting in DR stays readable, as on the STM32: firmware may set STOP before reading the last byte.
        self._slave = None
        self._acked = False
        self._expect_address = False
        self.sr1 &= ~(self._SB | self._ADDR | self._BTF)
        self._master = False
        self._tra = False

    def _address(self, byte: int) -> None:
        self.sr1 &= ~self._SB
        self._expect_address = False
        address7 = (byte >> 1) & 0x7F
        read = bool(byte & 1)
        slave = None
        acked = False
        for device in self.devices:
            if device.matches(address7):
                slave = device
                acked = device.address(address7, read)
                break
        if slave is None and address7 in self.ack:
            acked = True
        self._slave = slave if acked else None
        self._acked = acked
        self._reading = read
        self._tra = not read
        self._rx_full = False
        self._shift_full = False
        self._shift_pending = False
        self.sr1 &= ~self._BTF
        if acked:
            self.sr1 = (self.sr1 | self._ADDR) & ~self._AF
        else:
            self.sr1 = (self.sr1 | self._AF) & ~self._ADDR

    def _clock_in(self) -> int:
        """Clock one byte off the bus: the slave sends it and moves its pointer
        on. An acknowledged address with no slave model reads as an idle bus."""
        if self._slave is None:
            return 0xFF
        byte = self._slave.peek_byte() & 0xFF
        self._slave.advance()
        return byte

    def _rx_start(self) -> None:
        self._rx_byte = self._clock_in()
        self._rx_full = True
        self._shift_full = False
        self._shift_pending = True

    def _decide_shift(self) -> None:
        """ACK, or POS with ACK cleared, clocks a second byte into the shifter (BTF)."""
        self._shift_pending = False
        if self._reading and self._rx_full and self.cells.get(0x00, 0) & (self._ACK | self._POS):
            self._shift_full = True
            self._shift_byte = self._clock_in()

    def transform_read(self, offset: int, stored: int) -> int:
        if offset in (0x10, 0x14) and self._shift_pending:
            self._decide_shift()
        if offset == 0x14:
            self._sr1_read = True
            return self._sr1_view()
        if offset == 0x18:
            if self._sr1_read:
                armed = bool(self.sr1 & self._ADDR)
                self.sr1 &= ~self._ADDR  # reading SR2 clears ADDR
                self._sr1_read = False
                # Reception starts once ADDR is cleared, with ACK/POS programmed.
                if armed and self._reading and self._master:
                    self._rx_start()
            value = 0
            if self._master:
                value |= self._MSL | self._BUSY
                if self._tra:
                    value |= self._TRA
            return value
        if offset == 0x10:
            if self._reading and self._rx_full:
                value = self._rx_byte
                if self._shift_full:
                    # The shifter byte moves into DR. While the master still
                    # receives, the next byte is clocked into the shifter; after
                    # STOP nothing more arrives.
                    self._rx_byte = self._shift_byte
                    if self._master:
                        self._shift_byte = self._clock_in()
                    else:
                        self._shift_full = False
                else:
                    self._rx_full = False
                return value
            return 0xFF
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x00:
            if new & self._START:
                self._start()
            if new & self._STOP:
                self._stop()
            if (new & 1) == 0:
                self.sr1 = 0
                self._slave = None
                self._acked = False
                self._master = False
                self._tra = False
            # START and STOP are cleared by hardware once the condition is on the bus.
            return new & ~(self._START | self._STOP)
        if offset == 0x10:
            byte = new & 0xFF
            if self._expect_address or (self.sr1 & self._SB):
                self._address(byte)
            elif self._acked and self._master and self._tra and not self._reading:
                if self._slave is not None:
                    self._slave.write_byte(byte)
                # The data byte leaves at once, so DR and the shifter are both
                # empty. The address byte does not set BTF (RM0090 EV8_1).
                self.sr1 |= self._BTF
            return byte
        if offset == 0x14:
            # Writing 0 to AF clears it. Other flags are not set by software.
            if (new & self._AF) == 0:
                self.sr1 &= ~self._AF
            return old
        return new

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["sr1"] = self.sr1
        state["master"] = self._master
        state["tra"] = self._tra
        state["acked"] = self._acked
        if self.devices:
            state["devices"] = [device.snapshot_state() for device in self.devices]
            state["slave"] = next((i for i, d in enumerate(self.devices) if d is self._slave), None)
        state["reading"] = self._reading
        state["expect_address"] = self._expect_address
        state["rx_byte"] = self._rx_byte
        state["rx_full"] = self._rx_full
        state["shift_full"] = self._shift_full
        state["shift_byte"] = self._shift_byte
        state["shift_pending"] = self._shift_pending
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self.sr1 = int(state.get("sr1", 0)) & 0xFFFFFFFF
        self._master = bool(state.get("master", False))
        self._tra = bool(state.get("tra", False))
        self._acked = bool(state.get("acked", False))
        self._sr1_read = False
        saved = state.get("devices")
        if isinstance(saved, list):
            for device, device_state in zip(self.devices, saved):
                device.restore_state(device_state)
        index = state.get("slave")
        self._slave = self.devices[index] if isinstance(index, int) and index < len(self.devices) else None
        self._reading = bool(state.get("reading", False))
        self._expect_address = bool(state.get("expect_address", False))
        self._rx_byte = int(state.get("rx_byte", 0xFF)) & 0xFF
        self._rx_full = bool(state.get("rx_full", False))
        self._shift_full = bool(state.get("shift_full", False))
        self._shift_byte = int(state.get("shift_byte", 0xFF)) & 0xFF
        self._shift_pending = bool(state.get("shift_pending", False))


@register("stm32_adc")
class Adc(RegFile):
    """ADC1/2/3 in one window. SWSTART raises EOC. DR reads the channel sample.

    JSWSTART raises JEOC and JSTRT, which stay set until software clears
    them. JDR1..JDR4 read the samples of the channels JSQR names.

    The sample defaults to mid-scale so a temperature manager does not see
    an open or shorted thermistor. ``channels`` overrides a channel number.
    """

    config_keys = RegFile.config_keys | {"channels", "default_sample"}
    register_names: ClassVar[dict[int, str]] = {
        0x00: "SR", 0x04: "CR1", 0x08: "CR2", 0x38: "JSQR",
        0x3C: "JDR1", 0x40: "JDR2", 0x44: "JDR3", 0x48: "JDR4", 0x4C: "DR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {0: "AWD", 1: "EOC", 2: "JEOC", 3: "JSTRT", 4: "STRT", 5: "OVR"},
        0x04: {9: "AWDSGL", 23: "AWDEN"},
        0x08: {0: "ADON", 8: "DMA", 10: "EOCS", 22: "JSWSTART", 30: "SWSTART"},
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.default_sample = parse_u32(
            self.config.get("default_sample", 2048), what=f"{self.name} default_sample"
        ) & 0xFFF
        raw = self.config.get("channels") or {}
        if not isinstance(raw, dict):
            raise ConfigError(f"{self.name} channels must be a mapping")
        self.channels: dict[int, int] = {}
        for key, sample in raw.items():
            channel = parse_int(key, what=f"{self.name} channel")
            self.channels[channel] = parse_u32(sample, what=f"{self.name} sample") & 0xFFF
        self._eoc = [False, False, False]
        self._sample = [self.default_sample, self.default_sample, self.default_sample]
        for bank in range(3):
            for local in (0x00, 0x08, 0x3C, 0x40, 0x44, 0x48, 0x4C):
                self._modeled.add(bank * 0x100 + local)

    def transform_read(self, offset: int, stored: int) -> int:
        bank, local = self._bank(offset)
        if bank is None:
            return stored
        if local == 0x00:
            # EOC comes from the conversion flag; STRT, OVR and AWD are stored (rc_w0).
            value = stored & ~0x2
            if self._eoc[bank]:
                value |= 1 << 1
            return value
        if 0x3C <= local <= 0x48:
            # With JL + 1 conversions the sequence occupies the last ranks
            # of JSQR, so JDR1 holds the first of them.
            jsqr = self.cells.get(bank * 0x100 + 0x38, 0)
            length = (jsqr >> 20) & 3
            rank = (local - 0x3C) // 4
            if rank > length:
                return 0
            channel = (jsqr >> (5 * (3 - length + rank))) & 0x1F
            return self.channels.get(channel, self.default_sample) & 0xFFF
        if local == 0x4C:
            self._eoc[bank] = False
            return self._sample[bank] & 0xFFF
        if local == 0x08:
            return stored & ~(1 << 30)
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        bank, local = self._bank(offset)
        if bank is None:
            return new
        if local == 0x08 and (new & ((1 << 30) | (1 << 22))):
            if new & (1 << 30):
                base = bank * 0x100
                # Overrun detection runs with EOCS set; with DMA set the DMA reads DR.
                overrun = self._eoc[bank] and new & (1 << 10) and not new & (1 << 8)
                self._eoc[bank] = True
                channel = self.cells.get(self._sqr3(bank), 0) & 0x1F
                self._sample[bank] = self.channels.get(channel, self.default_sample)
                sr = self.cells.get(base, 0) | (1 << 4)  # STRT
                if overrun:
                    sr |= 1 << 5
                if self._watchdog_trips(base, channel, self._sample[bank]):
                    sr |= 1
                self.cells[base] = sr
            if new & (1 << 22):
                # An injected conversion completes at once. JEOC and JSTRT
                # stay set in SR until software clears them.
                sr = bank * 0x100
                self.cells[sr] = self.cells.get(sr, 0) | (1 << 2) | (1 << 3)
            return new & ~((1 << 30) | (1 << 22))
        if local == 0x00:
            return old & new
        return new

    def _watchdog_trips(self, base: int, channel: int, sample: int) -> bool:
        """AWDEN, optionally one channel (AWDSGL with AWDCH), and the sample
        outside LTR..=HTR. HTR resets to 0xFFF."""
        cr1 = self.cells.get(base + 0x04, 0)
        if not cr1 & (1 << 23):
            return False
        if cr1 & (1 << 9) and cr1 & 0x1F != channel:
            return False
        high = self.cells.get(base + 0x24, 0xFFF) & 0xFFF
        low = self.cells.get(base + 0x28, 0) & 0xFFF
        return sample > high or sample < low

    def _bank(self, offset: int) -> tuple[int | None, int]:
        if offset >= 0x300:
            return None, offset
        return offset // 0x100, offset % 0x100

    def _sqr3(self, bank: int) -> int:
        return bank * 0x100 + 0x34

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["eoc"] = list(self._eoc)
        state["sample"] = list(self._sample)
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        eoc = list(state.get("eoc", [False, False, False]))
        sample = list(state.get("sample", [self.default_sample] * 3))
        self._eoc = [bool(item) for item in (eoc + [False, False, False])[:3]]
        self._sample = [int(item) & 0xFFF for item in (sample + [self.default_sample] * 3)[:3]]


@register("stm32_dbgmcu")
class Dbgmcu(RegFile):
    """DBGMCU. IDCODE is the part identity the bootloader branches on."""

    config_keys = RegFile.config_keys | {"idcode"}
    modeled_offsets = frozenset({0x00, 0x04, 0x08, 0x0C})
    register_names: ClassVar[dict[int, str]] = {0x00: "IDCODE", 0x04: "CR", 0x08: "APB1_FZ", 0x0C: "APB2_FZ"}

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.idcode = parse_u32(self.config.get("idcode", 0x10076413), what=f"{self.name} idcode")
        self.cells[0x00] = self.idcode

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x00:
            return self.idcode
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x00:
            return self.idcode
        return new


@register("stm32_hsem")
class Hsem(Peripheral):
    """32-slot hardware semaphore block with 1-step RLR and 2-step R locks."""

    config_keys = frozenset({"read_default"})
    _LOCK = 1 << 31
    _COREID = 0xF << 8
    _PROCID = 0xFF
    _CPU1 = 0x80000400

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cells: dict[int, int] = {}

    def read(self, offset: int, size: int) -> int:
        word = offset & ~3
        if 0x80 <= word <= 0xFC and word % 4 == 0:
            slot = word - 0x80
            current = self._cells.get(slot, 0)
            if current & self._LOCK == 0:
                self._cells[slot] = self._CPU1
                return extract_field(self._CPU1, offset, size, word)
            return extract_field(current, offset, size, word)
        stored = self._cells.get(word, 0)
        return extract_field(stored, offset, size, word)

    def write(self, offset: int, size: int, value: int) -> None:
        word = offset & ~3
        if word <= 0x7C and word % 4 == 0:
            old = self._cells.get(word, 0)
            written = insert_field(old, offset, size, word, value)
            if written & self._LOCK:
                if old & self._LOCK == 0:
                    self._cells[word] = written & (self._LOCK | self._COREID | self._PROCID)
            elif (
                old & self._LOCK
                and old & self._COREID == written & self._COREID
                and old & self._PROCID == written & self._PROCID
            ):
                self._cells[word] = 0
            return
        old = self._cells.get(word, 0)
        self._cells[word] = insert_field(old, offset, size, word, value) & 0xFFFFFFFF

    def snapshot_state(self) -> dict[str, Any]:
        return {"cells": {f"{off:#x}": val for off, val in sorted(self._cells.items())}}

    def restore_state(self, state: dict[str, Any]) -> None:
        raw = state.get("cells") or {}
        self._cells = {
            int(off, 16) if isinstance(off, str) else int(off): int(val) for off, val in raw.items()
        }


@register("stm32_mmio")
class Mmio(RegFile):
    """Sticky register file for an F4 peripheral that has no behavior yet.

    Reads stay unmodeled, so a poll of a ready bit in here is satisfied by
    the machine poll loop instead of by a hand-written stub.
    """

    modeled_offsets = frozenset()


def _build_i2c_eeprom(bus: str, spec: Any) -> I2cEeprom:
    if not isinstance(spec, dict):
        raise ConfigError(f"{bus} i2c_devices entries must be mappings")
    image = None
    if spec.get("image"):
        path = Path(str(spec["image"]))
        if not path.is_file():
            raise ConfigError(f"{bus} i2c_eeprom image not found: {path}")
        image = path.read_bytes()
    elif spec.get("data"):
        try:
            image = bytes.fromhex(str(spec["data"]))
        except ValueError as exc:
            raise ConfigError(f"{bus} i2c_eeprom data is not hex") from exc
    return I2cEeprom(
        name=str(spec.get("name", "i2c_eeprom")),
        size=int(spec.get("size", 4096)),
        page_size=spec.get("page_size"),
        address=int(spec.get("address", 0x50)),
        address_bytes=spec.get("address_bytes"),
        image=image,
        persist_path=spec.get("persist_path"),
        write_cycle_polls=int(spec.get("write_cycle_polls", 0)),
        write_cycle_instructions=int(spec.get("write_cycle_instructions", 0)),
    )
