# SPDX-License-Identifier: MIT
"""STM32F1 (and GD32F1-class) peripheral behaviors: the pieces that differ from the F4.

Most F1 blocks keep the F4 register layout (USART, timers, SPI, I2C, EXTI,
IWDG), so the chip profile reuses those plugins. Four blocks are different
enough to need their own behavior:

* RCC: HSI is 8 MHz, the PLL is ``source * (PLLMUL + 2)``, and the registers
  sit at other offsets (CR 0x00, CFGR 0x04, APB2ENR 0x18, ...).
* GPIO: ``CRL`` / ``CRH`` (four bits per pin) replace MODER/OTYPER/PUPDR, and
  the data registers are IDR 0x08, ODR 0x0C, BSRR 0x10, BRR 0x14.
* ADC: one window per converter (ADC1, ADC2, ADC3). Calibration bits clear
  themselves, and a software start converts the programmed sequence.
* DMA: the F1 controller is channels at ``0x40020000``, not the F4 stream
  file. Enabling a channel copies between ``CPAR`` and ``CMAR``.

RCC and GPIO keep the public methods the rest of the tree calls on the F4
versions (``cpu_hz``, ``timer_hz``, ``watch``, ``output_level``,
``set_input_level``), so a UART/RS485 device or a software-serial link wires
up the same way.
"""

from __future__ import annotations

import logging
from typing import Any, ClassVar

from rehost.config import parse_int, parse_u32
from rehost.errors import ConfigError, MachineError
from rehost.memory import access_mask
from rehost.nvic import NUM_EXTERNAL
from rehost.peripherals.registry import register
from rehost.peripherals.stm32f4 import (
    _AHB_SHIFT,
    _APB_SHIFT,
    Gpio,
    Rcc,
    RegFile,
    _follow_bits,
)

logger = logging.getLogger(__name__)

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

    modeled_offsets = frozenset({0x00, 0x04, 0x20, 0x24, 0x34})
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
        0x34: "CR2",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        0x00: {
            0: "HSION",
            1: "HSIRDY",
            16: "HSEON",
            17: "HSERDY",
            24: "PLLON",
            25: "PLLRDY",
            26: "PLL2ON",
            27: "PLL2RDY",
            28: "PLL3ON",
            29: "PLL3RDY",
        },
        0x34: {0: "HSI14ON", 1: "HSI14RDY", 16: "HSI48ON", 17: "HSI48RDY"},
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
            # PLL2RDY/PLL3RDY exist on F105/F107; the enables are reserved elsewhere.
            return _follow_bits(stored, ((0, 1), (16, 17), (24, 25), (26, 27), (28, 29)))
        if offset == 0x04:
            return (stored & ~0xC) | ((stored & 3) << 2)
        if offset in (0x20, 0x24):
            return _follow_bits(stored, ((0, 1),))
        if offset == 0x34:
            # F0 RCC_CR2: HSI14RDY and HSI48RDY follow their enables.
            return _follow_bits(stored, ((0, 1), (16, 17)))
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


# --- ADC (RM0008 ADC_SR / CR1 / CR2 / sequencer / data) -----------------------

_SR = 0x00
_CR1 = 0x04
_CR2 = 0x08
_SMPR1 = 0x0C
_SMPR2 = 0x10
_JOFR1 = 0x14
_HTR = 0x24
_SQR1 = 0x2C
_SQR2 = 0x30
_SQR3 = 0x34
_JSQR = 0x38
_JDR1 = 0x3C
_JDR4 = 0x48
_DR = 0x4C

_AWD = 1 << 0
_EOC = 1 << 1
_JEOC = 1 << 2
_JSTRT = 1 << 3
_STRT = 1 << 4
_SR_FLAGS = _AWD | _EOC | _JEOC | _JSTRT | _STRT

_EOCIE = 1 << 5
_JEOCIE = 1 << 7
_SCAN = 1 << 8
_CR1_MASK = 0x00CFFFFF  # bits 0-19, JAWDEN, AWDEN

_ADON = 1 << 0
_CONT = 1 << 1
_CAL = 1 << 2
_RSTCAL = 1 << 3
_DMA = 1 << 8
_ALIGN = 1 << 11
_JEXTSEL = 0x7 << 12
_JEXTTRIG = 1 << 15
_EXTSEL = 0x7 << 17
_EXTTRIG = 1 << 20
_JSWSTART = 1 << 21
_SWSTART = 1 << 22
_TSVREFE = 1 << 23
_CR2_STICKY = _ADON | _CONT | _DMA | _ALIGN | _JEXTSEL | _JEXTTRIG | _EXTSEL | _EXTTRIG | _TSVREFE
_CR2_IMPLEMENTED = _CR2_STICKY | _CAL | _RSTCAL | _JSWSTART | _SWSTART

# Fields software programs and then reads back. Reserved bits stay 0.
_FIELD_MASK = {
    _SMPR1: 0x00FFFFFF,
    _SMPR2: 0x3FFFFFFF,
    0x14: 0xFFF,
    0x18: 0xFFF,
    0x1C: 0xFFF,
    0x20: 0xFFF,
    _HTR: 0xFFF,
    0x28: 0xFFF,
    _SQR1: 0x00FFFFFF,
    _SQR2: 0x3FFFFFFF,
    _SQR3: 0x3FFFFFFF,
    _JSQR: 0x003FFFFF,
}


@register("stm32f1_adc")
class AdcF1(RegFile):
    """One STM32F103 / GD32F103 ADC (ADC1, ADC2, or ADC3).

    ``RSTCAL`` and ``CAL`` clear in the write that sets them, which is what a
    calibration poll waits for. There is no calibration delay, and the ADC
    clock enable is not checked.

    A regular conversion starts when ``SWSTART`` is written while ``ADON`` is
    set, or when ``ADON`` is written as 1 while it is already 1 and no other
    implemented ``CR2`` bit changes in that write. ``JSWSTART`` starts the
    injected group. ``SWSTART`` and ``JSWSTART`` read back as 0.

    The regular sequence is ``SQR1``..``SQR3``. ``L`` is the length minus one.
    With ``SCAN`` clear only SQ1 converts. The group is latched when it
    starts. Each result is presented in ``DR`` with ``EOC`` set. Reading
    ``DR`` clears ``EOC``. The next result, or the next group when ``CONT``
    is set, appears when the machine retires further instructions. ``STRT``
    stays set until software writes 0 to it.

    The injected sequence is ``JSQR``. A length of 1 converts ``JSQ4``, and
    longer groups fill from the right, so the first result is always
    ``JDR1``. ``JOFRx`` is subtracted from that result and the difference is
    sign-extended. ``JEOC`` clears only by writing 0 in ``SR``.

    ``ALIGN`` places a 12-bit result in bits 15:4. ``DMA``, the trigger
    selects, and ``TSVREFE`` read back. DMA requests, the analog watchdog,
    and external trigger events are not generated.

    Channel samples come from ``channels`` (a board ``devices:`` entry of
    kind ``adc``) and otherwise from ``default_sample`` (mid-scale). ``irq``
    is the NVIC line ``EOCIE`` / ``JEOCIE`` pend: 18 for ADC1 and ADC2, 47
    for ADC3.
    """

    config_keys = RegFile.config_keys | {"channels", "default_sample", "irq"}
    modeled_offsets = frozenset(
        {
            _SR,
            _CR1,
            _CR2,
            _SMPR1,
            _SMPR2,
            0x14,
            0x18,
            0x1C,
            0x20,
            _HTR,
            0x28,
            _SQR1,
            _SQR2,
            _SQR3,
            _JSQR,
            _JDR1,
            0x40,
            0x44,
            _JDR4,
            _DR,
        }
    )
    reset_values: ClassVar[dict[int, int]] = {_HTR: 0x00000FFF}
    register_names: ClassVar[dict[int, str]] = {
        _SR: "SR",
        _CR1: "CR1",
        _CR2: "CR2",
        _SMPR1: "SMPR1",
        _SMPR2: "SMPR2",
        0x14: "JOFR1",
        0x18: "JOFR2",
        0x1C: "JOFR3",
        0x20: "JOFR4",
        _HTR: "HTR",
        0x28: "LTR",
        _SQR1: "SQR1",
        _SQR2: "SQR2",
        _SQR3: "SQR3",
        _JSQR: "JSQR",
        _JDR1: "JDR1",
        0x40: "JDR2",
        0x44: "JDR3",
        _JDR4: "JDR4",
        _DR: "DR",
    }
    register_fields: ClassVar[dict[int, dict[int, str]]] = {
        _SR: {0: "AWD", 1: "EOC", 2: "JEOC", 3: "JSTRT", 4: "STRT"},
        _CR1: {5: "EOCIE", 7: "JEOCIE", 8: "SCAN"},
        _CR2: {
            0: "ADON",
            1: "CONT",
            2: "CAL",
            3: "RSTCAL",
            8: "DMA",
            11: "ALIGN",
            21: "JSWSTART",
            22: "SWSTART",
        },
    }

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.default_sample = (
            parse_u32(self.config.get("default_sample", 2048), what=f"{self.name} default_sample") & 0xFFF
        )
        self.channels = self._parse_channels()
        self.irq = self._parse_irq()
        self.sr = 0
        self._dr = 0
        self._jdr = [0, 0, 0, 0]
        self._sequence: list[int] = []
        self._seq_index = 0
        self._armed = False
        self._irq_line = False
        self._pend: Any = None

    def _parse_channels(self) -> dict[int, int]:
        raw = self.config.get("channels") or {}
        if not isinstance(raw, dict):
            raise ConfigError(f"{self.name} channels must be a mapping")
        channels: dict[int, int] = {}
        for key, sample in raw.items():
            channel = parse_int(key, what=f"{self.name} channel")
            if not 0 <= channel <= 31:
                raise ConfigError(f"{self.name} channel {channel} is outside 0..31")
            channels[channel] = parse_u32(sample, what=f"{self.name} channel {channel} sample") & 0xFFF
        return channels

    def _parse_irq(self) -> int | None:
        raw = self.config.get("irq")
        if raw is None:
            return None
        irq = parse_int(raw, what=f"{self.name} irq")
        if not 0 <= irq < NUM_EXTERNAL:
            raise ConfigError(f"{self.name} irq must be an IRQ number from 0 to {NUM_EXTERNAL - 1}")
        return irq

    def bind_rx_irq(self, pend: Any) -> None:
        """The machine passes ``inject_irq`` so ``EOCIE`` / ``JEOCIE`` can pend the NVIC line."""
        self._pend = pend
        self._sync_irq()

    def on_instructions(self, steps: int, cycles: int) -> None:
        """Present the next regular result once ``EOC`` has been cleared.

        One call produces at most one result, so a scan does not skip samples
        the firmware has not read. The machine passes ``cycles`` to every
        instruction hook; this converter is not paced by them.
        """
        if steps <= 0 or not (self._armed or self._irq_line):
            return
        if self._armed and (self.sr & _EOC) == 0:
            self._advance_regular()
            return
        if self._irq_line and self._pend is not None and self.irq is not None:
            self._pend(self.irq)

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == _SR:
            return self.sr
        if offset == _CR2:
            return stored & _CR2_STICKY
        if offset == _DR:
            self._set_sr(self.sr & ~_EOC)
            return self._dr
        if _JDR1 <= offset <= _JDR4:
            return self._jdr[(offset - _JDR1) // 4]
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == _SR:
            self._set_sr(self.sr & new)
            return self.sr
        if offset == _CR1:
            stored = new & _CR1_MASK
            self.cells[_CR1] = stored
            self._sync_irq()
            return stored
        if offset == _CR2:
            return self._write_cr2(old, new)
        if offset == _DR or _JDR1 <= offset <= _JDR4:
            return old
        mask = _FIELD_MASK.get(offset)
        if mask is not None:
            return new & mask
        return new

    def _write_cr2(self, old: int, new: int) -> int:
        stored = new & _CR2_STICKY
        self.cells[_CR2] = stored
        if (stored & _ADON) == 0:
            self._armed = False
            return stored
        start_regular = bool(new & _SWSTART)
        start_injected = bool(new & _JSWSTART)
        # Writing 1 to ADON while it already holds 1 starts a regular group,
        # unless another implemented bit changes in the same write. Calibration
        # and the explicit start bits are those other bits.
        if not start_regular and not start_injected and (new & (_CAL | _RSTCAL)) == 0:
            changed = (new ^ old) & _CR2_IMPLEMENTED & ~_ADON
            if (old & _ADON) and changed == 0:
                start_regular = True
        if start_regular:
            self._start_regular()
        if start_injected:
            self._convert_injected()
        return stored

    def _regular_channels(self) -> list[int]:
        sqr1 = self.cells.get(_SQR1, 0)
        sqr2 = self.cells.get(_SQR2, 0)
        sqr3 = self.cells.get(_SQR3, 0)
        length = ((sqr1 >> 20) & 0xF) + 1
        if (self.cells.get(_CR1, 0) & _SCAN) == 0:
            length = 1
        channels: list[int] = []
        for index in range(length):
            if index < 6:
                word, shift = sqr3, 5 * index
            elif index < 12:
                word, shift = sqr2, 5 * (index - 6)
            else:
                word, shift = sqr1, 5 * (index - 12)
            channels.append((word >> shift) & 0x1F)
        return channels

    def _injected_channels(self) -> list[int]:
        jsqr = self.cells.get(_JSQR, 0)
        length = ((jsqr >> 20) & 3) + 1
        # JSQ1 is bits 4:0 and JSQ4 is bits 19:15. The first conversion is the
        # slot ``4 - length``, so a length of 1 reads JSQ4.
        start = 4 - length
        return [((jsqr >> (5 * slot)) & 0x1F) for slot in range(start, 4)]

    def _sample(self, channel: int) -> int:
        return self.channels.get(channel, self.default_sample) & 0xFFF

    def _align_regular(self, sample: int) -> int:
        sample &= 0xFFF
        if self.cells.get(_CR2, 0) & _ALIGN:
            return (sample << 4) & 0xFFFF
        return sample

    def _align_injected(self, delta: int) -> int:
        if self.cells.get(_CR2, 0) & _ALIGN:
            return ((delta & 0xFFF) << 4) & 0xFFFF
        return delta & 0xFFFF

    def _start_regular(self) -> None:
        self._sequence = self._regular_channels()
        self._seq_index = 0
        self._armed = True
        self._set_sr(self.sr | _STRT)
        self._push_regular()

    def _push_regular(self) -> None:
        if self._seq_index >= len(self._sequence):
            return
        channel = self._sequence[self._seq_index]
        self._seq_index += 1
        self._dr = self._align_regular(self._sample(channel))
        self._set_sr(self.sr | _EOC)

    def _advance_regular(self) -> None:
        cr2 = self.cells.get(_CR2, 0)
        if (cr2 & _ADON) == 0:
            self._armed = False
            return
        if self._seq_index < len(self._sequence):
            self._push_regular()
            return
        if cr2 & _CONT:
            self._start_regular()
            return
        self._armed = False

    def _convert_injected(self) -> None:
        for index, channel in enumerate(self._injected_channels()):
            raw = self._sample(channel)
            offset = self.cells.get(_JOFR1 + 4 * index, 0) & 0xFFF
            self._jdr[index] = self._align_injected(raw - offset)
        self._set_sr(self.sr | _JSTRT | _JEOC)

    def _set_sr(self, value: int) -> None:
        self.sr = value & _SR_FLAGS
        self.cells[_SR] = self.sr
        self._sync_irq()

    def _update_irq_line(self) -> None:
        cr1 = self.cells.get(_CR1, 0)
        self._irq_line = bool(((cr1 & _EOCIE) and (self.sr & _EOC)) or ((cr1 & _JEOCIE) and (self.sr & _JEOC)))

    def _sync_irq(self) -> None:
        self._update_irq_line()
        if self._irq_line and self._pend is not None and self.irq is not None:
            self._pend(self.irq)

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        # SR lives in ``self.sr``. ``restore_state`` writes that value back
        # into the cell, including when the cell was never stored (a
        # converter still at reset). Put it in the snapshot so a second
        # snapshot after restore matches the first.
        cells = dict(state["cells"])
        cells[f"{_SR:#x}"] = self.sr & _SR_FLAGS
        state["cells"] = {key: cells[key] for key in sorted(cells, key=lambda item: int(item, 0))}
        state["sr"] = self.sr & _SR_FLAGS
        state["dr"] = self._dr
        state["jdr"] = list(self._jdr)
        state["sequence"] = list(self._sequence)
        state["seq_index"] = self._seq_index
        state["armed"] = self._armed
        return state

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        self.sr = int(state.get("sr", self.cells.get(_SR, 0))) & _SR_FLAGS
        self.cells[_SR] = self.sr
        self._dr = int(state.get("dr", 0)) & 0xFFFF
        raw_jdr = state.get("jdr", [0, 0, 0, 0])
        if not isinstance(raw_jdr, list):
            raw_jdr = [0, 0, 0, 0]
        self._jdr = [int(item) & 0xFFFF for item in (list(raw_jdr) + [0, 0, 0, 0])[:4]]
        raw_seq = state.get("sequence", [])
        self._sequence = [int(item) & 0x1F for item in raw_seq] if isinstance(raw_seq, list) else []
        self._seq_index = int(state.get("seq_index", 0))
        self._armed = bool(state.get("armed", False))
        self._update_irq_line()

    def debug_lines(self) -> list[str]:
        irq = "none" if self.irq is None else str(self.irq)
        return [
            (
                f"{self.name} sr: {self.sr:#x} cr2: {self.cells.get(_CR2, 0):#x} "
                f"dr: {self._dr:#x} armed: {int(self._armed)} irq: {irq}"
            )
        ]


# RM0008 DMA channel register file. CCR at 0x08, then CNDTR, CPAR, CMAR, stride 0x14.
_CCR = 0
_CNDTR = 4
_CPAR = 8
_CMAR = 12
_EN = 1 << 0
_TCIE = 1 << 1
_HTIE = 1 << 2
_TEIE = 1 << 3
_DIR = 1 << 4
_CIRC = 1 << 5
_PINC = 1 << 6
_MINC = 1 << 7
_MEM2MEM = 1 << 14
_CCR_MASK = 0x7FFF
_HT = 2
_TC = 1
_TE = 3
_CCR_FIELDS = {
    0: "EN",
    1: "TCIE",
    2: "HTIE",
    3: "TEIE",
    4: "DIR",
    5: "CIRC",
    6: "PINC",
    7: "MINC",
    8: "PSIZE",
    10: "MSIZE",
    12: "PL",
    14: "MEM2MEM",
}


def _width(code: int) -> int | None:
    """Byte width for a PSIZE/MSIZE field. 0b11 is reserved."""
    if code > 2:
        return None
    return 1 << code


@register("stm32f1_dma")
class DmaF1(RegFile):
    """STM32F10x / GD32F10x DMA (RM0008).

    DMA1 has seven channels and IRQs 11–17 (``irq_base`` 11). DMA2, on
    high-density parts, has five channels and IRQs 56–60 (``irq_base`` 56).
    ``CCR.EN`` rising with ``CNDTR > 0`` copies that many items between
    ``CPAR`` and ``CMAR``. ``DIR`` 0 reads the peripheral address and writes
    the memory address; ``DIR`` 1 does the opposite. ``MEM2MEM`` is the same
    copy, started by software rather than by a request, and ``DIR`` still
    chooses the source.

    A peripheral address goes through the machine's MMIO path, so a write to
    ``USART1->DR`` is captured by the UART plugin and a read of ``ADC1->DR``
    returns that plugin's sample. RAM and flash go through guest memory.
    Each item is one access of ``PSIZE`` on the peripheral port and one of
    ``MSIZE`` on the memory port (right-aligned when the widths differ; the
    F1 has no FIFO to pack several beats into one word). ``PINC`` and
    ``MINC`` advance those ports by their own width. ``CPAR`` and ``CMAR``
    keep the addresses software programmed.

    Normal mode leaves ``CNDTR`` at 0 and clears ``EN``. Circular mode
    reloads ``CNDTR`` and leaves ``EN`` set, but only one pass runs: the
    peripheral is always ready here, and another pass would not return.
    ``CIRC`` together with ``MEM2MEM`` is ignored and the copy is one-shot,
    which is the combination the reference manual forbids. Half and full
    completion set ``HTIF`` / ``TCIF`` and ``GIF``. A reserved size, an
    unaligned address, or a failed access sets ``TEIF`` and stops the
    channel. The channel IRQ (``irq_base + channel - 1``) is pended when
    ``HTIE``, ``TCIE``, or ``TEIE`` matches a flag this pass raised.

    ``ISR`` is read-only. ``IFCR`` is write-1-to-clear: ``CGIF`` clears that
    channel's four flags, and ``CTCIF`` / ``CHTIF`` / ``CTEIF`` clear their
    own flag and clear ``GIF`` once none of the three remain.
    """

    config_keys = RegFile.config_keys | {"channels", "irq_base"}
    modeled_offsets = frozenset({0x00, 0x04})
    register_names: ClassVar[dict[int, str]] = {0x00: "ISR", 0x04: "IFCR"}

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.channels = parse_int(self.config.get("channels", 7), what=f"{self.name} channels")
        if not 1 <= self.channels <= 7:
            raise ConfigError(f"{self.name} channels must be from 1 to 7, not {self.channels}")
        self.irq_base = parse_int(self.config.get("irq_base", 11), what=f"{self.name} irq_base")
        last = self.irq_base + self.channels - 1
        if self.irq_base < 0 or last >= NUM_EXTERNAL:
            raise ConfigError(
                f"{self.name} irq_base {self.irq_base} does not fit {self.channels} channels"
            )
        self._machine: Any = None
        self._busy = False
        self._mark()

    def bind_machine(self, machine: Any) -> None:
        """Copy through ``machine`` and pend IRQs on it. Called while the machine is built."""
        self._machine = machine

    def transform_read(self, offset: int, stored: int) -> int:
        if offset == 0x04:
            return 0
        if offset == 0x00:
            return stored & self._isr_mask
        decoded = self._decode(offset)
        if decoded is None:
            return stored
        _channel, index = decoded
        if index == _CNDTR:
            return stored & 0xFFFF
        if index == _CCR:
            return stored & _CCR_MASK
        return stored

    def transform_write(self, offset: int, old: int, new: int) -> int:
        if offset == 0x00:
            return old & self._isr_mask
        if offset == 0x04:
            self._clear_flags(new)
            return 0
        decoded = self._decode(offset)
        if decoded is None:
            return new
        channel, index = decoded
        if index == _CNDTR:
            if self._enabled(channel):
                return old & 0xFFFF
            return new & 0xFFFF
        if index in (_CPAR, _CMAR):
            if self._enabled(channel):
                return old
            return new & 0xFFFFFFFF
        merged = new & _CCR_MASK
        if old & _EN:
            # The channel is running. Software may clear EN. Other bits stick.
            if merged & _EN:
                return old & _CCR_MASK
            return (old & _CCR_MASK) & ~_EN
        if not merged & _EN:
            return merged
        if self._busy:
            self._raise_flag(channel, _TE)
            self._pend(channel, merged, ht=False, tc=False, te=True)
            return merged & ~_EN
        self._busy = True
        try:
            return self._start(channel, merged)
        finally:
            self._busy = False

    def restore_state(self, state: dict[str, Any]) -> None:
        super().restore_state(state)
        # The copy finishes inside the enabling write, so a restored image is
        # never inside ``_start``. A stale ``_busy`` would turn the next EN
        # into a transfer error.
        self._busy = False
        self._mark()

    def debug_lines(self) -> list[str]:
        isr = self.cells.get(0, 0) & self._isr_mask
        shown: list[str] = []
        for channel in range(1, self.channels + 1):
            base = self._channel_base(channel)
            ccr = self.cells.get(base, 0) & _CCR_MASK
            ndtr = self.cells.get(base + _CNDTR, 0) & 0xFFFF
            flags = (isr >> (4 * (channel - 1))) & 0xF
            if not (ccr & _EN or ndtr or flags):
                continue
            cpar = self.cells.get(base + _CPAR, 0)
            cmar = self.cells.get(base + _CMAR, 0)
            shown.append(
                f"ch{channel} en={ccr & 1} ndtr={ndtr} ccr={ccr:#x} "
                f"cpar={cpar:#x} cmar={cmar:#x} flags={flags:#x}"
            )
        if not shown:
            return [f"{self.name}: idle"]
        return [f"{self.name}: isr {isr:#x} " + " ".join(shown)]

    @property
    def _isr_mask(self) -> int:
        return (1 << (4 * self.channels)) - 1

    def _mark(self) -> None:
        """Name the channel file and keep those words modeled across a restore."""
        self._names[0x00] = "ISR"
        self._names[0x04] = "IFCR"
        isr_fields: dict[int, str] = {}
        ifcr_fields: dict[int, str] = {}
        for channel in range(1, self.channels + 1):
            shift = 4 * (channel - 1)
            isr_fields[shift] = f"GIF{channel}"
            isr_fields[shift + 1] = f"TCIF{channel}"
            isr_fields[shift + 2] = f"HTIF{channel}"
            isr_fields[shift + 3] = f"TEIF{channel}"
            ifcr_fields[shift] = f"CGIF{channel}"
            ifcr_fields[shift + 1] = f"CTCIF{channel}"
            ifcr_fields[shift + 2] = f"CHTIF{channel}"
            ifcr_fields[shift + 3] = f"CTEIF{channel}"
            base = self._channel_base(channel)
            self._names[base] = f"CCR{channel}"
            self._names[base + _CNDTR] = f"CNDTR{channel}"
            self._names[base + _CPAR] = f"CPAR{channel}"
            self._names[base + _CMAR] = f"CMAR{channel}"
            self._fields[base] = dict(_CCR_FIELDS)
            for index in (_CCR, _CNDTR, _CPAR, _CMAR):
                self._modeled.add(base + index)
        self._fields[0x00] = isr_fields
        self._fields[0x04] = ifcr_fields
        self._modeled.update((0x00, 0x04))

    def _channel_base(self, channel: int) -> int:
        return 0x08 + 0x14 * (channel - 1)

    def _decode(self, offset: int) -> tuple[int, int] | None:
        if offset < 0x08:
            return None
        channel, index = divmod(offset - 0x08, 0x14)
        channel += 1
        if channel > self.channels or index not in (_CCR, _CNDTR, _CPAR, _CMAR):
            return None
        return channel, index

    def _enabled(self, channel: int) -> bool:
        return bool(self.cells.get(self._channel_base(channel), 0) & _EN)

    def _raise_flag(self, channel: int, bit: int) -> None:
        shift = 4 * (channel - 1)
        isr = self.cells.get(0, 0) | (1 << shift) | (1 << (shift + bit))
        self.cells[0] = isr & self._isr_mask

    def _clear_flags(self, value: int) -> None:
        isr = self.cells.get(0, 0)
        for channel in range(1, self.channels + 1):
            shift = 4 * (channel - 1)
            bits = (value >> shift) & 0xF
            if not bits:
                continue
            if bits & 1:  # CGIF clears GIF, TCIF, HTIF and TEIF
                isr &= ~(0xF << shift)
                continue
            if bits & 2:
                isr &= ~(1 << (shift + _TC))
            if bits & 4:
                isr &= ~(1 << (shift + _HT))
            if bits & 8:
                isr &= ~(1 << (shift + _TE))
            if (isr & (0xE << shift)) == 0:
                isr &= ~(1 << shift)
        self.cells[0] = isr & self._isr_mask

    def _pend(self, channel: int, ccr: int, *, ht: bool, tc: bool, te: bool) -> None:
        machine = self._machine
        if machine is None:
            return
        if not ((ht and ccr & _HTIE) or (tc and ccr & _TCIE) or (te and ccr & _TEIE)):
            return
        machine.inject_irq(self.irq_base + channel - 1)

    def _start(self, channel: int, ccr: int) -> int:
        base = self._channel_base(channel)
        count = self.cells.get(base + _CNDTR, 0) & 0xFFFF
        if count == 0:
            return ccr & ~_EN
        periph_width = _width((ccr >> 8) & 3)
        mem_width = _width((ccr >> 10) & 3)
        if periph_width is None or mem_width is None or self._machine is None:
            self._raise_flag(channel, _TE)
            self._pend(channel, ccr, ht=False, tc=False, te=True)
            return ccr & ~_EN
        periph = self.cells.get(base + _CPAR, 0) & 0xFFFFFFFF
        mem = self.cells.get(base + _CMAR, 0) & 0xFFFFFFFF
        to_periph = bool(ccr & _DIR)
        half = count // 2
        saw_ht = False
        moved = 0
        error = False
        for _ in range(count):
            if to_periph:
                src, src_width, dst, dst_width = mem, mem_width, periph, periph_width
            else:
                src, src_width, dst, dst_width = periph, periph_width, mem, mem_width
            if src & (src_width - 1) or dst & (dst_width - 1):
                logger.debug("%s channel %d misaligned %#x -> %#x", self.name, channel, src, dst)
                error = True
                break
            try:
                self._store(dst, self._load(src, src_width), dst_width)
            except MachineError as exc:
                logger.debug("%s channel %d: %s", self.name, channel, exc)
                error = True
                break
            if ccr & _PINC:
                periph = (periph + periph_width) & 0xFFFFFFFF
            if ccr & _MINC:
                mem = (mem + mem_width) & 0xFFFFFFFF
            moved += 1
            if half and moved == half:
                saw_ht = True
                self._raise_flag(channel, _HT)
        if error:
            self.cells[base + _CNDTR] = (count - moved) & 0xFFFF
            self._raise_flag(channel, _TE)
            self._pend(channel, ccr, ht=saw_ht, tc=False, te=True)
            return ccr & ~_EN
        # One pass only. Circular reloads the count software programmed and
        # stays enabled; memory-to-memory is never circular.
        circular = bool(ccr & _CIRC) and not bool(ccr & _MEM2MEM)
        self.cells[base + _CNDTR] = count if circular else 0
        self._raise_flag(channel, _TC)
        self._pend(channel, ccr, ht=saw_ht, tc=True, te=False)
        return ccr if circular else (ccr & ~_EN)

    def _load(self, address: int, size: int) -> int:
        return self._access(address, size, write=False, value=0)

    def _store(self, address: int, value: int, size: int) -> None:
        self._access(address, size, write=True, value=value & access_mask(size))

    def _access(self, address: int, size: int, *, write: bool, value: int) -> int:
        machine = self._machine
        if machine is None:
            raise MachineError(f"{self.name} is not bound to a machine")
        region = machine.memory.region_at(address)
        peripheral = None if region is None else region.peripheral
        if peripheral is not None:
            if not region.contains_access(address, size):
                raise MachineError(
                    f"{self.name} access {address:#x} size {size} spills out of {region.name}"
                )
            if write:
                machine.write_mmio(address, value, size)
                return 0
            return machine.read_mmio(address, size) & access_mask(size)
        if write:
            machine.write_memory(address, value.to_bytes(size, "little"))
            return 0
        return int.from_bytes(machine.read_memory(address, size), "little")
