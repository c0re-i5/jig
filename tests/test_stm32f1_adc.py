"""STM32F103 / GD32F103 ADC: calibration, regular and injected conversions."""

from __future__ import annotations

import copy

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.fixtures.assemble import assemble_image
from rehost.fuzz import PersistentHarness
from rehost.machine import Machine
from rehost.peripherals import create_peripheral

ADC1 = 0x40012400
ADC2 = 0x40012800
ADC3 = 0x40013C00
SR, CR1, CR2 = 0x00, 0x04, 0x08
SMPR2 = 0x10
JOFR1, JOFR2 = 0x14, 0x18
HTR = 0x24
SQR1, SQR2, SQR3 = 0x2C, 0x30, 0x34
JSQR = 0x38
JDR1, JDR2 = 0x3C, 0x40
DR = 0x4C

ADON, CONT, CAL, RSTCAL = 1 << 0, 1 << 1, 1 << 2, 1 << 3
DMA, ALIGN = 1 << 8, 1 << 11
EXTTRIG = 1 << 20
JSWSTART, SWSTART = 1 << 21, 1 << 22
TSVREFE = 1 << 23
EOC, JEOC, JSTRT, STRT = 1 << 1, 1 << 2, 1 << 3, 1 << 4
EOCIE, JEOCIE, SCAN = 1 << 5, 1 << 7, 1 << 8
IRQ_ADC12, IRQ_ADC3 = 18, 47

_GD32 = {"flash_kb": 512, "sram_kb": 64, "idcode": 0x000AA414, "hse_hz": 8_000_000}

# The SPL sequence: enable, reset calibration, start calibration, then SWSTART | EXTTRIG.
_CAL_AND_CONVERT = """
        movw r0, #0x2400
        movt r0, #0x4001
        movs r1, #1
        str r1, [r0, #8]
        ldr r1, [r0, #8]
        movs r2, #1
        lsls r2, r2, #3
        orrs r1, r2
        str r1, [r0, #8]
wait_rst:
        ldr r3, [r0, #8]
        mov r4, r3
        ands r4, r2
        bne wait_rst
        ldr r1, [r0, #8]
        movs r2, #1
        lsls r2, r2, #2
        orrs r1, r2
        str r1, [r0, #8]
wait_cal:
        ldr r3, [r0, #8]
        mov r4, r3
        ands r4, r2
        bne wait_cal
        movs r1, #5
        str r1, [r0, #52]
        ldr r1, [r0, #8]
        movs r2, #1
        lsls r2, r2, #22
        movs r3, #1
        lsls r3, r3, #20
        orrs r2, r3
        orrs r1, r2
        str r1, [r0, #8]
        movs r2, #2
wait_eoc:
        ldr r3, [r0, #0]
        mov r4, r3
        ands r4, r2
        beq wait_eoc
        ldr r5, [r0, #76]
        movw r0, #0x0000
        movt r0, #0x2000
        str r5, [r0, #0]
        bkpt #0
"""


def _machine(
    chip: str = "stm32f103",
    devices: list | None = None,
    chip_config: dict | None = None,
    boot: dict | None = None,
    run: dict | None = None,
) -> Machine:
    body: dict = {"name": "adc", "arch": "cortex-m", "chip": chip}
    if devices is not None:
        body["devices"] = devices
    if chip_config is not None:
        body["chip_config"] = chip_config
    if boot is not None:
        body["boot"] = boot
    if run is not None:
        body["run"] = run
    return Machine(parse_config(body))


def _rw(machine: Machine, base: int):
    def rd(offset: int, size: int = 4) -> int:
        return machine.read_mmio(base + offset, size)

    def wr(offset: int, value: int, size: int = 4) -> None:
        machine.write_mmio(base + offset, value, size)

    return rd, wr


def test_profile_wires_adc1_adc2_and_adc3_at_the_reference_manual_addresses():
    for chip in ("stm32f103", "stm32f103c8", "gd32f103"):
        machine = _machine(chip)
        expected = (("adc1", ADC1, IRQ_ADC12), ("adc2", ADC2, IRQ_ADC12), ("adc3", ADC3, IRQ_ADC3))
        for name, base, irq in expected:
            adc = machine.peripheral(name)
            assert adc.base == base and adc.size == 0x400
            assert adc.plugin_name == "stm32f1_adc"
            assert adc.irq == irq
            assert adc.default_sample == 2048
    gd32 = _machine("gd32f103", chip_config=_GD32)
    assert gd32.peripheral("dbgmcu").read(0, 4) == 0x000AA414
    assert gd32.peripheral("adc1").irq == IRQ_ADC12


def test_reset_and_start_calibration_clear_without_converting():
    machine = _machine("gd32f103", chip_config=_GD32)
    rd, wr = _rw(machine, ADC1)
    cr2 = ADON | DMA | ALIGN
    wr(CR2, cr2)
    wr(CR2, cr2 | RSTCAL)
    assert rd(CR2) == cr2
    assert not rd(CR2) & RSTCAL
    assert rd(SR) == 0
    wr(CR2, cr2 | CAL)
    assert rd(CR2) == cr2
    assert not rd(CR2) & CAL
    assert rd(SR) == 0
    # Both bits in one write still read as clear, and still do not convert.
    wr(CR2, cr2 | CAL | RSTCAL)
    assert rd(CR2) == cr2 and rd(SR) == 0


def test_calibration_bits_clear_on_a_halfword_write_and_through_the_bit_band():
    machine = _machine()
    rd, wr = _rw(machine, ADC1)
    wr(CR2, ADON)
    wr(CR2, ADON | RSTCAL, 2)
    assert rd(CR2) == ADON
    alias = 0x42000000 + ((ADC1 + CR2) - 0x40000000) * 32 + 2 * 4
    machine.write_mmio(alias, 1, 4)
    assert machine.read_mmio(alias, 4) == 0
    assert rd(CR2) == ADON


def test_single_conversion_sets_eoc_and_reading_dr_clears_only_eoc():
    machine = _machine(devices=[{"name": "sense", "kind": "adc", "peripheral": "adc1", "channel": 4, "value": 3000}])
    rd, wr = _rw(machine, ADC1)
    adc = machine.peripheral("adc1")
    wr(SQR3, 4)
    wr(CR2, ADON)
    assert not rd(SR) & EOC
    wr(CR2, ADON | SWSTART | EXTTRIG | (7 << 17))
    assert rd(CR2) == ADON | EXTTRIG | (7 << 17)
    assert rd(SR) & (EOC | STRT) == EOC | STRT
    assert rd(DR) == 3000
    assert rd(SR) == STRT
    adc.on_instructions(1, 1)
    assert rd(SR) == STRT
    assert rd(DR, 2) == 3000
    assert not rd(SR) & EOC


def test_continuous_conversion_restarts_after_eoc_is_cleared_and_rereads_the_sequencer():
    machine = _machine(
        devices=[
            {"name": "a", "kind": "adc", "peripheral": "adc1", "channel": 1, "value": 100},
            {"name": "b", "kind": "adc", "peripheral": "adc1", "channel": 2, "value": 200},
        ]
    )
    rd, wr = _rw(machine, ADC1)
    adc = machine.peripheral("adc1")
    wr(SQR3, 1)
    wr(CR2, ADON | CONT)
    wr(CR2, ADON | CONT | SWSTART)
    assert rd(DR) == 100 and not rd(SR) & EOC
    wr(SQR3, 2)
    adc.on_instructions(4, 4)
    assert rd(SR) & EOC and rd(DR) == 200
    rd(DR)
    adc.on_instructions(1, 1)
    assert rd(DR) == 200
    # Dropping CONT finishes the current result and does not start another.
    wr(CR2, ADON)
    rd(DR)
    adc.on_instructions(1, 1)
    assert not rd(SR) & EOC


def test_second_adon_write_starts_a_conversion_unless_another_bit_changes():
    machine = _machine(devices=[{"name": "ch0", "kind": "adc", "peripheral": "adc1", "channel": 0, "value": 11}])
    rd, wr = _rw(machine, ADC1)
    programmed = ADON | EXTTRIG | (7 << 17)
    wr(CR2, programmed)
    assert not rd(SR) & EOC
    wr(CR2, programmed)
    assert rd(SR) & EOC and rd(DR) == 11
    wr(SR, 0)
    wr(CR2, programmed | CONT)
    assert not rd(SR) & EOC
    wr(CR2, SWSTART)
    assert rd(CR2) == 0 and not rd(SR) & EOC
    wr(CR2, ADON | SWSTART)
    assert rd(DR) == 11


def test_scan_sequence_walks_every_channel_and_latches_the_group():
    machine = _machine(
        devices=[
            {"name": "first", "kind": "adc", "peripheral": "adc1", "channel": 1, "value": 10},
            {"name": "second", "kind": "adc", "peripheral": "adc1", "channel": 8, "value": 80},
            {"name": "last", "kind": "adc", "peripheral": "adc1", "channel": 7, "value": 70},
        ]
    )
    rd, wr = _rw(machine, ADC1)
    adc = machine.peripheral("adc1")
    wr(CR1, SCAN)
    wr(SQR3, 1 | (3 << 5) | (8 << 10))  # SQ1, SQ2, SQ3
    wr(SQR1, 2 << 20)  # L = 2, three conversions
    wr(CR2, ADON | SWSTART)
    assert rd(DR) == 10
    wr(SQR3, 9)
    adc.on_instructions(1, 1)
    assert rd(DR) == 2048  # SQ2 was latched as channel 3, which has no sample
    adc.on_instructions(1, 1)
    assert rd(DR) == 80
    rd(DR)
    adc.on_instructions(1, 1)
    assert not rd(SR) & EOC

    # L = 15 selects sixteen conversions. SQ16 lives in SQR1 bits 19:15.
    wr(CR1, SCAN)
    wr(SQR3, 0)
    wr(SQR2, 0)
    wr(SQR1, (15 << 20) | (7 << 15))
    wr(CR2, ADON | SWSTART)
    for index in range(16):
        assert rd(SR) & EOC
        sample = rd(DR)
        assert sample == (70 if index == 15 else 2048)
        if index != 15:
            adc.on_instructions(1, 1)
    adc.on_instructions(1, 1)
    assert not rd(SR) & EOC


def test_scan_off_converts_only_sq1_even_when_the_length_says_two():
    machine = _machine(
        devices=[
            {"name": "a", "kind": "adc", "peripheral": "adc1", "channel": 1, "value": 15},
            {"name": "b", "kind": "adc", "peripheral": "adc1", "channel": 2, "value": 25},
        ]
    )
    rd, wr = _rw(machine, ADC1)
    adc = machine.peripheral("adc1")
    wr(SQR3, 1 | (2 << 5))
    wr(SQR1, 1 << 20)
    wr(CR2, ADON | SWSTART)
    assert rd(DR) == 15
    adc.on_instructions(1, 1)
    assert not rd(SR) & EOC


def test_alignment_shifts_the_regular_sample_and_config_registers_keep_their_fields():
    machine = _machine(devices=[{"name": "wide", "kind": "adc", "peripheral": "adc1", "channel": 3, "value": 0x1ABC}])
    rd, wr = _rw(machine, ADC1)
    assert machine.peripheral("adc1").channels[3] == 0xABC
    wr(SQR3, 3)
    wr(SMPR2, 0xFFFFFFFF)
    assert rd(SMPR2) == 0x3FFFFFFF
    wr(CR2, ADON | ALIGN | SWSTART)
    assert rd(DR) == 0xABC0
    wr(CR1, 0xFFFFFFFF)
    assert rd(CR1) == 0x00CFFFFF
    wr(SQR3, 0xFFFFFFFF)
    assert rd(SQR3) == 0x3FFFFFFF
    assert rd(HTR) == 0xFFF
    wr(CR2, ADON | DMA | TSVREFE | (1 << 4))
    assert rd(CR2) == ADON | DMA | TSVREFE


def test_injected_sequence_uses_jsq4_first_and_subtracts_the_offset():
    machine = _machine(
        devices=[
            {"name": "jsq", "kind": "adc", "peripheral": "adc2", "channel": 5, "value": 1000},
            {"name": "next", "kind": "adc", "peripheral": "adc2", "channel": 6, "value": 100},
        ]
    )
    rd, wr = _rw(machine, ADC2)
    # JL = 0: one conversion, the channel is JSQ4 (bits 19:15), not JSQ1.
    wr(JSQR, 5 << 15)
    wr(JOFR1, 0x1F32)
    assert rd(JOFR1) == 0xF32
    wr(CR2, ADON | JSWSTART)
    assert not rd(CR2) & JSWSTART
    assert rd(SR) & (JEOC | JSTRT) == JEOC | JSTRT
    assert rd(JDR1) == (1000 - 0xF32) & 0xFFFF
    assert rd(JDR2) == 0
    assert rd(JDR1) == (1000 - 0xF32) & 0xFFFF
    assert rd(SR) & JEOC  # reading JDRx does not clear JEOC

    wr(JSQR, (1 << 20) | (6 << 15) | (5 << 10))  # JL = 1: JSQ3 then JSQ4
    wr(JOFR1, 50)
    wr(JOFR2, 150)
    wr(CR2, ADON | ALIGN | JSWSTART)
    assert rd(JDR1) == ((1000 - 50) & 0xFFF) << 4
    assert rd(JDR2) == ((100 - 150) & 0xFFF) << 4
    wr(CR2, ADON)
    wr(JSQR, 6 << 15)
    wr(JOFR1, 150)
    wr(CR2, ADON | JSWSTART)
    assert rd(JDR1) == (-50) & 0xFFFF


def test_writing_zero_to_sr_clears_flags_and_writing_one_does_not_set_them():
    machine = _machine()
    rd, wr = _rw(machine, ADC1)
    wr(CR2, ADON | SWSTART)
    assert rd(SR) & (EOC | STRT)
    wr(SR, 0xFFFFFFFF)
    assert rd(SR) & (EOC | STRT)
    wr(SR, ~EOC & 0xFFFFFFFF)
    assert rd(SR) == STRT
    wr(SR, 0)
    assert rd(SR) == 0
    wr(SR, EOC | STRT | JEOC)
    assert rd(SR) == 0


def test_eocie_and_jeocie_pend_the_shared_and_adc3_lines():
    machine = _machine()
    pended: list[int] = []
    adc1 = machine.peripheral("adc1")
    adc3 = machine.peripheral("adc3")
    adc1.bind_rx_irq(pended.append)
    adc3.bind_rx_irq(pended.append)
    rd, wr = _rw(machine, ADC1)
    wr(CR2, ADON | SWSTART)
    assert pended == []
    wr(CR1, EOCIE)
    assert pended == [IRQ_ADC12]
    pended.clear()
    adc1.on_instructions(1, 1)
    assert pended == [IRQ_ADC12]
    rd(DR)
    pended.clear()
    adc1.on_instructions(1, 1)
    assert pended == []

    wr(CR1, JEOCIE)
    wr(CR2, ADON | JSWSTART)
    assert pended == [IRQ_ADC12]
    pended.clear()
    wr(SR, 0)
    adc1.on_instructions(1, 1)
    assert pended == []

    _rd3, wr3 = _rw(machine, ADC3)
    wr3(CR1, EOCIE)
    wr3(CR2, ADON | SWSTART)
    assert pended == [IRQ_ADC3]
    # The callbacks above replaced the machine's injector. A fresh machine proves
    # the chip profile pends IRQ 18 through the NVIC.
    fresh = _machine()
    frd, fwr = _rw(fresh, ADC2)
    fwr(CR1, EOCIE)
    fwr(CR2, ADON | SWSTART)
    assert IRQ_ADC12 in fresh.backend.pending_irqs
    frd(DR)
    assert fresh.peripheral("adc2").sr & EOC == 0


def test_adc1_and_adc2_keep_separate_samples_and_flags():
    machine = _machine(
        devices=[
            {"name": "one", "kind": "adc", "peripheral": "adc1", "channel": 0, "value": 111},
            {"name": "two", "kind": "adc", "peripheral": "adc2", "channel": 0, "value": 222},
        ]
    )
    r1, w1 = _rw(machine, ADC1)
    r2, w2 = _rw(machine, ADC2)
    w1(CR2, ADON | SWSTART)
    assert r1(DR) == 111
    assert not r2(SR) & EOC
    w2(CR2, ADON | SWSTART)
    assert r2(DR) == 222
    assert r1(CR2) == ADON and r2(CR2) == ADON


def test_snapshot_restores_a_scan_that_still_has_a_channel_to_go():
    machine = _machine(
        devices=[
            {"name": "a", "kind": "adc", "peripheral": "adc1", "channel": 1, "value": 41},
            {"name": "b", "kind": "adc", "peripheral": "adc1", "channel": 2, "value": 42},
        ]
    )
    rd, wr = _rw(machine, ADC1)
    adc = machine.peripheral("adc1")
    wr(CR1, SCAN)
    wr(SQR3, 1 | (2 << 5))
    wr(SQR1, 1 << 20)
    wr(CR2, ADON | CONT | SWSTART)
    assert rd(DR) == 41
    saved = adc.snapshot_state()
    wr(CR2, 0)
    wr(SR, 0)
    adc.restore_state(saved)
    assert rd(CR2) & (ADON | CONT) == ADON | CONT
    assert not rd(SR) & EOC
    adc.on_instructions(1, 1)
    assert rd(DR) == 42
    rd(DR)
    adc.on_instructions(1, 1)
    assert rd(DR) == 41  # CONT restarts the latched group from SQ1


def test_plugin_rejects_a_bad_channel_map_irq_and_default_sample_zero_is_legal():
    with pytest.raises(ConfigError, match="channels must be a mapping"):
        create_peripheral("stm32f1_adc", name="adc1", base=ADC1, size=0x400, config={"channels": [1]})
    with pytest.raises(ConfigError, match="outside 0..31"):
        create_peripheral("stm32f1_adc", name="adc1", base=ADC1, size=0x400, config={"channels": {32: 1}})
    with pytest.raises(ConfigError, match="irq"):
        create_peripheral("stm32f1_adc", name="adc1", base=ADC1, size=0x400, config={"irq": 256})
    adc = create_peripheral(
        "stm32f1_adc", name="adc1", base=ADC1, size=0x400, config={"default_sample": 0, "channels": {"2": 9}}
    )
    assert adc.default_sample == 0 and adc.channels == {2: 9}
    adc.write(SQR3, 4, 2)
    adc.write(CR2, 4, ADON | SWSTART)
    assert adc.read(DR, 4) == 9


@pytest.mark.parametrize(
    ("chip", "chip_config"),
    [("stm32f103", None), ("gd32f103", _GD32)],
)
def test_firmware_calibration_poll_reaches_the_programmed_sample(chip, chip_config):
    machine = _machine(
        chip,
        devices=[{"name": "sense", "kind": "adc", "peripheral": "adc1", "channel": 5, "value": 1234}],
        chip_config=chip_config,
        boot={"mode": "entry", "sp": 0x20001000, "entry": 0x08000000},
        run={"execution": "block", "timeout_ms": 5000, "max_instructions": 4000, "halt_on_bkpt": True},
    )
    image, _labels = assemble_image(_CAL_AND_CONVERT)
    machine.load_image(image, base=0x08000000)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 1234
    cr2 = machine.read_mmio(ADC1 + CR2, 4)
    assert cr2 & ADON and not cr2 & (CAL | RSTCAL | SWSTART)
    assert not machine.read_mmio(ADC1 + SR, 4) & EOC


# Straight-line init for a silent controller. DMA1 channel 1 copies one word
# from 0x20000100 to 0x20000110 (memory-to-memory). EN is written last, so the
# transfer runs and normal mode clears EN, leaves CNDTR at 0, and sets TCIF.
# SysTick is armed before the ADC conversion so the instruction after the DR
# read is ``ready``: the checkpoint stops before that instruction is clocked,
# with EOC clear and the second channel still waiting.
_WARM_F1 = """
        movw r2, #0x0100
        movt r2, #0x2000
        movw r1, #0x00A5
        str r1, [r2]
        movw r0, #0x0000
        movt r0, #0x4002
        movw r1, #0x0100
        movt r1, #0x2000
        str r1, [r0, #16]
        movw r1, #0x0110
        movt r1, #0x2000
        str r1, [r0, #20]
        movs r1, #1
        str r1, [r0, #12]
        movw r1, #0x4AC3
        str r1, [r0, #8]
        movw r0, #0xE010
        movt r0, #0xE000
        movw r1, #0x00FF
        str r1, [r0, #4]
        movs r1, #1
        str r1, [r0, #0]
        movw r0, #0x2400
        movt r0, #0x4001
        movs r1, #65
        str r1, [r0, #52]
        movw r1, #0x0000
        movt r1, #0x0010
        str r1, [r0, #44]
        movw r1, #0x0100
        str r1, [r0, #4]
        movw r1, #0x0003
        movt r1, #0x0040
        str r1, [r0, #8]
        ldr r1, [r0, #76]
ready:
        b ready
"""

# EN | TCIE | PINC | MINC | PSIZE=word | MSIZE=word | MEM2MEM, then EN clears.
_DMA_CCR_DONE = 0x4AC2
_DMA_ISR_TC = 0x3

_DMA1 = 0x40020000
_FLASH = 0x08000000


def _thumb_instructions_until(image: bytes, end: int) -> int:
    offset = 0
    count = 0
    while offset < end:
        first = int.from_bytes(image[offset : offset + 2], "little")
        length = 4 if (first >> 11) >= 0x1D else 2
        offset += length
        count += 1
    return count


def test_instructions_checkpoint_restores_f1_dma_adc_and_systick():
    image, labels = assemble_image(_WARM_F1, base=_FLASH)
    count = _thumb_instructions_until(image, labels["ready"] - _FLASH)
    machine = Machine(
        parse_config(
            {
                "name": "warm-f1",
                "arch": "cortex-m",
                "chip": "stm32f103",
                "devices": [
                    {"name": "ch1", "kind": "adc", "peripheral": "adc1", "channel": 1, "value": 41},
                    {"name": "ch2", "kind": "adc", "peripheral": "adc1", "channel": 2, "value": 42},
                ],
                "boot": {"mode": "entry", "sp": 0x2000C000, "entry": _FLASH},
                "run": {
                    "execution": "instruction",
                    "timeout_ms": 5000,
                    "max_instructions": 100_000,
                    "halt_on_bkpt": True,
                },
                "fuzz": {
                    "mode": "buffer",
                    "buffer": {"address": 0x20000200, "max_size": 4},
                    "checkpoint": {"mode": "instructions", "instructions": count},
                    "exec": {"max_instructions": 8},
                    "hang_on_limit": False,
                },
            }
        )
    )
    machine.load_image(image, base=_FLASH)
    harness = PersistentHarness(machine)
    harness.checkpoint()
    assert harness.checkpoint_mode == "instructions"
    assert harness.checkpoint_instructions == count
    assert harness.checkpoint_pc & ~1 == labels["ready"]

    dma = machine.peripheral("dma1")
    adc = machine.peripheral("adc1")
    systick = machine.peripheral("systick")
    # Normal mode ran the copy when EN rose and then cleared EN.
    assert dma.cells[0x08] == _DMA_CCR_DONE
    assert dma.cells[0x0C] == 0
    assert dma.cells[0x10] == 0x20000100
    assert dma.cells[0x14] == 0x20000110
    assert dma.cells.get(0, 0) == _DMA_ISR_TC
    assert machine.read_u32(0x20000110) == 0xA5
    assert 11 in machine.backend.pending_irqs
    assert machine.peripheral("dma2").cells.get(0x08, 0) == 0
    assert adc._armed is True
    assert adc._sequence == [1, 2]
    assert adc._seq_index == 1
    assert adc.sr & EOC == 0
    assert adc._dr == 41
    assert systick.load == 0xFF
    assert systick.ctrl & 1

    saved = {plugin.name: copy.deepcopy(plugin.snapshot_state()) for plugin in machine.peripherals}

    def scribble() -> None:
        machine.write_mmio(_DMA1 + 0x08, 0xFFFFFFFF, 4)
        machine.write_mmio(_DMA1 + 0x0C, 0xFFFF, 4)
        machine.write_mmio(_DMA1, 0, 4)
        machine.write_u32(0x20000110, 0)
        machine.backend.inject_irq(5)
        machine.write_mmio(ADC1 + CR2, 0, 4)
        adc._sequence = [9, 9, 9]
        adc._seq_index = 3
        adc._armed = False
        adc.sr = 0x1F
        adc._dr = 0
        systick.val = 1
        systick.load = 0
        systick.ctrl = 0
        systick.countflag = False
        for plugin in machine.peripherals:
            cells = getattr(plugin, "cells", None)
            if isinstance(cells, dict):
                cells[0xFC] = 0xA5A5A5A5

    def assert_restored() -> None:
        for plugin in machine.peripherals:
            assert plugin.snapshot_state() == saved[plugin.name], plugin.name

    scribble()
    harness.reset_to_checkpoint()
    assert_restored()
    assert dma.cells[0x08] == _DMA_CCR_DONE
    assert dma.cells[0x0C] == 0
    assert dma.cells.get(0, 0) == _DMA_ISR_TC
    assert machine.read_u32(0x20000110) == 0xA5
    assert 11 in machine.backend.pending_irqs
    assert 5 not in machine.backend.pending_irqs
    assert dma._busy is False
    # A second restore of the same snapshot must not drift.
    harness.reset_to_checkpoint()
    assert_restored()
    assert dma.snapshot_state() == saved["dma1"]

    stepped = harness.exec_one(b"\xab\xcd")
    assert stepped.status == "instruction_limit"
    assert machine.read_memory(0x20000200, 2) == b"\xab\xcd"
    assert adc._dr == 42
    assert adc._seq_index == 2
    scribble()
    harness.reset_to_checkpoint()
    assert_restored()
    assert machine.read_u32(0x20000200) == 0
    adc.on_instructions(1, 1)
    assert adc._dr == 42
    assert adc._seq_index == 2
    assert adc.sr & EOC
    harness.reset_to_checkpoint()
    assert_restored()
    adc.on_instructions(1, 1)
    assert adc._dr == 42
