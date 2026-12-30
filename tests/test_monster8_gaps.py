# SPDX-License-Identifier: MIT
"""One regression test per generic Jig gap found while booting an STM32F407 printer board.

The gaps were listed while a Marlin 2.0.9.1 image for a Monster8 V2 (STM32F407)
was booted with hand-written board stubs that lived outside this repository.
Each row of ``docs/gaps.md`` points at a test here.

* A test that passes pins down behavior the chip profile now owns, so the
  stub a board once needed cannot come back by accident.
* A test marked ``xfail(strict=True, reason="GAP: ...")`` describes the
  behavior a real part shows and the model does not have yet. Strict means
  the suite goes red when the model lands, which is the cue to delete the
  marker. Each one is limited with ``raises=`` to the failures the missing
  model causes, so a typo in the test still turns the suite red.

Nothing here uses a vendor image. The firmware is ``tests/fw/stm32f407_gaps/gaps.c``,
written for these tests. The ``devices:`` keys in the xfail tests are the proposed
shape of the board file. The model that lands may rename them and should update the test.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from pathlib import Path

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine
from rehost.peripherals.stm32f4 import compute_clocks

_FW = Path(__file__).resolve().parent / "fw"
_ARM_GCC = shutil.which("arm-none-eabi-gcc")
_ARM_OBJCOPY = shutil.which("arm-none-eabi-objcopy")
requires_arm_gcc = pytest.mark.skipif(
    _ARM_GCC is None or _ARM_OBJCOPY is None,
    reason="arm-none-eabi-gcc is not installed",
)

# What a missing model looks like today: the board file rejects the device kind,
# or the firmware reads the idle bus.
_MISSING = (ConfigError, AssertionError)

RCC = 0x40023800
FLASH_IF = 0x40023C00
PWR = 0x40007000
SYSCFG = 0x40013800
EXTI = 0x40013C00
GPIOA = 0x40020000
GPIOB = 0x40020400
USART1 = 0x40011000
OTG_FS = 0x50000000
OTG_HS = 0x40040000
DMA2 = 0x40026400
IWDG = 0x40003000
WWDG = 0x40002C00
RTC = 0x40002800
CRC = 0x40023000
ADC = 0x40012000
TIM2 = 0x40000000
SYSTICK = 0xE000E010
DWT = 0xE0001000
DBGMCU = 0xE0042000

# The assembler places code at offset 0. Start the core on the first flash word.
_ENTRY = {"mode": "entry", "sp": 0x20001000, "entry": 0x08000000}


def _chip_config(**extra) -> object:
    body = {"name": "m8-gaps", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f"}
    body.update(extra)
    return parse_config(body)


def _board(**extra) -> Machine:
    return Machine(_chip_config(**extra))


def _rd(machine: Machine, address: int) -> int:
    return machine.read_mmio(address, 4)


def _wr(machine: Machine, address: int, value: int) -> None:
    machine.write_mmio(address, value, 4)


def _run_asm(source: str, *, setup=None, **extra) -> Machine:
    """Run a few Thumb instructions at the F4 flash base on the chip profile."""
    run = {"execution": "block", "timeout_ms": 5000, "max_instructions": 20000, "halt_on_bkpt": True}
    run.update(extra.pop("run", {}))
    machine = _board(
        boot=_ENTRY,
        run=run,
        **extra,
    )
    program = source
    image, _ = assemble_image(program)
    machine.load_image(image, base=0x08000000)
    if setup is not None:
        setup(machine)
    result = machine.run()
    assert result.status == "halted", result.detail
    return machine


# --- Row 1, 2: RCC ready bits and the clock tree ------------------------------------------------


def test_gap01_rcc_ready_bits_follow_their_enable_bits():
    machine = _board()
    assert _rd(machine, RCC) & (1 << 1), "HSIRDY comes out of reset set"
    assert not _rd(machine, RCC) & (1 << 17)
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 16))
    assert _rd(machine, RCC) & (1 << 17), "HSERDY"
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 24))
    assert _rd(machine, RCC) & (1 << 25), "PLLRDY"
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 26))
    assert _rd(machine, RCC) & (1 << 27), "PLLI2SRDY"
    _wr(machine, RCC + 0x74, 1)
    assert _rd(machine, RCC + 0x74) & 0x2, "CSR.LSIRDY"
    _wr(machine, RCC + 0x70, 1)
    assert _rd(machine, RCC + 0x70) & 0x2, "BDCR.LSERDY"
    # Turning HSE off drops the ready bit again, so a "wait until stopped" loop also ends.
    _wr(machine, RCC, _rd(machine, RCC) & ~(1 << 16))
    assert not _rd(machine, RCC) & (1 << 17)
    for sw in (1, 2):
        _wr(machine, RCC + 8, sw)
        assert (_rd(machine, RCC + 8) >> 2) & 3 == sw, "CFGR.SWS follows SW"


def test_gap02_clock_tree_gives_168_mhz_with_42_and_84_mhz_buses():
    pllcfgr = 8 | (336 << 6) | (1 << 22) | (7 << 24)  # HSE/8 * 336 / 2
    cfgr = 2 | (5 << 10) | (4 << 13)  # SW=PLL, APB1 /4, APB2 /2
    clocks = compute_clocks(0, pllcfgr, cfgr, hse_hz=8_000_000)
    assert clocks["sysclk"] == 168_000_000
    assert clocks["hclk"] == 168_000_000
    assert clocks["pclk1"] == 42_000_000
    assert clocks["pclk2"] == 84_000_000
    assert clocks["timclk1"] == 84_000_000
    assert clocks["timclk2"] == 168_000_000
    assert clocks["pll48"] == 48_000_000
    machine = _board()
    _wr(machine, RCC + 4, pllcfgr)
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 16) | (1 << 24))
    _wr(machine, RCC + 8, cfgr)
    rcc = machine.peripheral("rcc")
    assert rcc.cpu_hz() == 168_000_000
    assert rcc.timer_hz(apb2=False) == 84_000_000
    assert rcc.timer_hz(apb2=True) == 168_000_000


# --- Row 3, 4, 5: FLASH, PWR, SYSCFG, EXTI ------------------------------------------------------


def test_gap03_flash_interface_reads_back_latency_and_unlocks_with_the_key_pair():
    machine = _board()
    _wr(machine, FLASH_IF, 0x705)  # 5 wait states, prefetch, I and D caches
    assert _rd(machine, FLASH_IF) == 0x705
    assert _rd(machine, FLASH_IF + 0x10) & (1 << 31), "CR.LOCK is set out of reset"
    _wr(machine, FLASH_IF + 4, 0x45670123)
    assert _rd(machine, FLASH_IF + 0x10) & (1 << 31), "one key is not enough"
    _wr(machine, FLASH_IF + 4, 0xCDEF89AB)
    assert not _rd(machine, FLASH_IF + 0x10) & (1 << 31)
    assert not _rd(machine, FLASH_IF + 0x0C) & (1 << 16), "SR.BSY never sticks"


def test_gap04_pwr_regulator_is_ready_at_every_scale():
    machine = _board()
    assert _rd(machine, PWR) == 1 << 14, "VOS selects scale 1 out of reset"
    assert _rd(machine, PWR + 4) & (1 << 14), "VOSRDY"
    _wr(machine, PWR, 0)
    assert _rd(machine, PWR + 4) & (1 << 14), "VOSRDY at the lowest scale"
    _wr(machine, PWR, _rd(machine, PWR) | (1 << 8))
    assert _rd(machine, PWR) & (1 << 8), "DBP reads back"


def test_gap04_pwr_overdrive_and_backup_regulator_ready():
    machine = _board()
    assert not _rd(machine, PWR + 4) & ((1 << 16) | (1 << 17) | (1 << 3))
    _wr(machine, PWR, (3 << 14) | (1 << 16) | (1 << 17))
    csr = _rd(machine, PWR + 4)
    assert csr & (1 << 16), "ODRDY"
    assert csr & (1 << 17), "ODSWRDY"
    _wr(machine, PWR + 4, 1 << 9)
    assert _rd(machine, PWR + 4) & (1 << 3), "BRR"


def test_gap05_syscfg_compensation_cell_and_exti_registers():
    machine = _board()
    _wr(machine, SYSCFG + 0x20, 1)  # CMP_PD
    assert _rd(machine, SYSCFG + 0x20) & (1 << 8), "CMPCR.READY"
    _wr(machine, SYSCFG + 0x08, 0x0000_0231)
    assert _rd(machine, SYSCFG + 0x08) == 0x231, "EXTICR1 reads back"
    _wr(machine, EXTI, 1 << 5)  # IMR
    _wr(machine, EXTI + 8, 1 << 5)  # RTSR
    assert _rd(machine, EXTI) == 1 << 5
    assert _rd(machine, EXTI + 8) == 1 << 5
    _wr(machine, EXTI + 0x10, 1 << 5)  # SWIER pends the line
    assert _rd(machine, EXTI + 0x14) == 1 << 5
    _wr(machine, EXTI + 0x14, 1 << 5)  # rc_w1
    assert _rd(machine, EXTI + 0x14) == 0


# --- Row 6, 7: device identity ------------------------------------------------------------------


def test_gap06_dbgmcu_idcode_is_the_f407_part():
    machine = _board()
    assert _rd(machine, DBGMCU) == 0x10076413
    _wr(machine, DBGMCU, 0)
    assert _rd(machine, DBGMCU) == 0x10076413, "IDCODE is read-only"
    custom = _board(chip_config={"idcode": 0x10076419})
    assert _rd(custom, DBGMCU) == 0x10076419


def test_gap07_system_memory_has_flash_size_and_a_uid():
    machine = _board()
    flash_kb = int.from_bytes(machine.backend.read_memory(0x1FFF7A22, 2), "little")
    assert flash_kb == 1024
    uid = bytes(machine.backend.read_memory(0x1FFF7A10, 12))
    assert len(uid) == 12 and uid != bytes(12)
    custom = _board(chip_config={"flash_kb": 512, "uid": "000102030405060708090a0b"})
    assert int.from_bytes(custom.backend.read_memory(0x1FFF7A22, 2), "little") == 512
    assert bytes(custom.backend.read_memory(0x1FFF7A10, 12)) == bytes(range(12))


# --- Row 8: GPIO --------------------------------------------------------------------------------


def test_gap08_gpio_bsrr_updates_odr_and_inputs_read_pull_and_board_levels():
    machine = _board(pins=[{"name": "endstop", "port": "B", "pin": 3, "level": 0}])
    _wr(machine, GPIOA, 0x55)  # MODER, sticky
    assert _rd(machine, GPIOA) == 0x55
    _wr(machine, GPIOA + 0x18, 1 << 4)  # BSRR set PA4
    assert _rd(machine, GPIOA + 0x14) & (1 << 4)
    _wr(machine, GPIOA + 0x18, 1 << (4 + 16))  # BSRR reset PA4
    assert not _rd(machine, GPIOA + 0x14) & (1 << 4)
    gpiob = machine.peripheral("gpiob")
    assert gpiob.levels[3] == 0
    # A pull-up on an input pin reads high.
    _wr(machine, GPIOB + 0x0C, 1 << 10)  # PUPDR pin 5 = pull-up
    assert _rd(machine, GPIOB + 0x10) & (1 << 5)


# --- Row 9: timers ------------------------------------------------------------------------------


_TIM2_ENABLE = """
        movw r0, #0
        movt r0, #0x4000
        movs r1, #10
        str r1, [r0, #44]
        movs r1, #1
        str r1, [r0, #0]
"""


def test_gap09_tim_counter_runs_wraps_and_sets_uif():
    # A loop, so the timer is enabled before the blocks that count.
    source = _TIM2_ENABLE + """
        movs r3, #20
    spin:
        nop
        nop
        subs r3, #1
        bne spin
        bkpt #0
    """
    machine = _run_asm(source)
    assert _rd(machine, TIM2 + 0x24) <= 10, "CNT stays inside ARR"
    assert _rd(machine, TIM2 + 0x10) & 1, "the wrap set UIF"


def test_gap09_tim_enabled_mid_block_counts_the_same_in_block_and_instruction_mode():
    source = _TIM2_ENABLE + "        nop\n" * 64 + "        bkpt #0\n"
    seen = {}
    for execution in ("instruction", "block"):
        machine = _run_asm(source, run={"execution": execution})
        seen[execution] = (_rd(machine, TIM2 + 0x24), _rd(machine, TIM2 + 0x10) & 1)
    assert seen["instruction"][1] == 1, "instruction mode sets UIF"
    assert seen["block"] == seen["instruction"]


@pytest.mark.parametrize("lead_nops", [0, 1, 7, 30])
def test_gap09_tim_enable_offset_inside_a_block_is_counted_exactly(lead_nops: int):
    source = "        nop\n" * lead_nops + _TIM2_ENABLE + "        nop\n" * 40 + "        bkpt #0\n"
    seen = {}
    for execution in ("instruction", "block"):
        machine = _run_asm(source, run={"execution": execution})
        seen[execution] = (_rd(machine, TIM2 + 0x24), _rd(machine, TIM2 + 0x10) & 1)
    assert seen["block"] == seen["instruction"]


def test_gap09_systick_enabled_mid_block_counts_the_same_in_block_and_instruction_mode():
    source = """
        movw r0, #0xE010
        movt r0, #0xE000
        movw r1, #0xFFFF
        str r1, [r0, #4]
        movs r1, #1
        str r1, [r0, #0]
""" + "        nop\n" * 50 + "        bkpt #0\n"
    seen = {}
    for execution in ("instruction", "block"):
        machine = _run_asm(source, run={"execution": execution})
        seen[execution] = _rd(machine, 0xE000E018)
    assert seen["instruction"] != 0xFFFF, "the counter moved"
    assert seen["block"] == seen["instruction"]


def test_gap09_a_timer_that_was_already_running_is_not_counted_twice_in_a_block():
    source = _TIM2_ENABLE + "        nop\n" * 10 + """
        movs r1, #1
        str r1, [r0, #0]
""" + "        nop\n" * 10 + "        bkpt #0\n"
    seen = {}
    for execution in ("instruction", "block"):
        machine = _run_asm(source, run={"execution": execution})
        seen[execution] = (_rd(machine, TIM2 + 0x24), _rd(machine, TIM2 + 0x10) & 1)
    assert seen["block"] == seen["instruction"]


# --- Row 10: USART ------------------------------------------------------------------------------


def test_gap10_usart_reports_txe_tc_and_captures_tx_and_rxne():
    machine = _board()
    usart = machine.peripheral("usart1")
    assert _rd(machine, USART1) & 0xC0 == 0xC0, "TXE and TC are set"
    machine.write_mmio(USART1 + 4, ord("o"), 4)
    machine.write_mmio(USART1 + 4, ord("k"), 4)
    assert bytes(usart.tx_log if hasattr(usart, "tx_log") else usart.tx) == b"ok"
    assert not _rd(machine, USART1) & 0x20, "RXNE is clear with nothing queued"
    usart.queue_rx(b"G")
    assert _rd(machine, USART1) & 0x20
    assert machine.read_mmio(USART1 + 4, 4) == ord("G")
    assert not _rd(machine, USART1) & 0x20


# --- Row 11, 12: time dilation, SysTick and DWT -------------------------------------------------


def _clock_to_168_mhz(machine: Machine) -> None:
    _wr(machine, RCC + 4, 8 | (336 << 6) | (1 << 22) | (7 << 24))
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 16) | (1 << 24))
    _wr(machine, RCC + 8, 2)
    assert machine.peripheral("rcc").cpu_hz() == 168_000_000


def _clock_168_and_cyccnt(machine: Machine) -> None:
    _clock_to_168_mhz(machine)
    _wr(machine, DWT, 1)  # CYCCNTENA


def test_gap11_virtual_clock_makes_168_mhz_time_pass_at_one_us_per_instruction():
    # A 1 ms SysTick at 168 MHz is 168,000 cycles. At one cycle per instruction a Python
    # hook never gets there. With virtual_us, 1100 instructions are 1100 microseconds.
    source = "        nop\n" * 1100 + "        bkpt #0\n"
    dilated = _run_asm(
        source, setup=_clock_168_and_cyccnt, clock={"virtual_us": True}, run={"max_instructions": 5000}
    )
    assert _rd(dilated, DWT + 4) >= 1100 * 168 * 9 // 10, "about 1.1 ms of 168 MHz cycles"
    plain = _run_asm(source, setup=_clock_168_and_cyccnt, run={"max_instructions": 5000})
    assert _rd(plain, DWT + 4) <= 1200, "default is one cycle per instruction"


def test_gap12_dwt_cyccnt_advances_so_delay_microseconds_finishes():
    machine = _board(
        boot=_ENTRY,
        run={"execution": "block", "max_instructions": 1000, "halt_on_bkpt": True},
    )
    _wr(machine, DWT, 1)  # CYCCNTENA
    before = _rd(machine, DWT + 4)
    program = "        nop\n" * 100 + "        bkpt #0\n"
    image, _ = assemble_image(program)
    machine.load_image(image, base=0x08000000)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert _rd(machine, DWT + 4) - before >= 100


# --- Row 13: peripheral bit-band ----------------------------------------------------------------


def test_gap13_peripheral_bitband_alias_sets_one_bit_in_rcc_csr():
    machine = _board()
    # 0x42000000 + (0x40023874 - 0x40000000) * 32 + bit * 4, the address the bootloader used.
    alias = 0x42000000 + (0x40023874 - 0x40000000) * 32
    assert alias == 0x42470E80
    machine.write_mmio(alias, 1, 4)
    assert _rd(machine, RCC + 0x74) & 1, "LSION"
    assert _rd(machine, RCC + 0x74) & 2, "LSIRDY follows"
    assert machine.read_mmio(alias, 4) == 1


# --- Row 14: USB OTG core reset -----------------------------------------------------------------


@pytest.mark.parametrize("base", [OTG_FS, OTG_HS], ids=["otg_fs", "otg_hs"])
def test_gap14_otg_core_reset_self_clears_and_ahb_goes_idle(base: int):
    machine = _board()
    assert _rd(machine, base + 0x10) & (1 << 31), "AHBIDL"
    _wr(machine, base + 0x10, 1)  # CSRST
    assert not _rd(machine, base + 0x10) & 1, "CSRST cleared itself"
    assert _rd(machine, base + 0x10) & (1 << 31)


# --- Row 15: IWDG, WWDG, RTC, CRC, DMA ----------------------------------------------------------


def test_gap15_watchdog_rtc_crc_and_dma_handshakes_finish():
    machine = _board()
    _wr(machine, IWDG, 0x5555)
    _wr(machine, IWDG + 4, 4)
    _wr(machine, IWDG + 8, 0xFFF)
    assert _rd(machine, IWDG + 0x0C) == 0, "PVU and RVU clear"
    assert _rd(machine, IWDG + 4) == 4
    _wr(machine, WWDG + 4, 0x7F)
    assert _rd(machine, WWDG + 4) == 0x7F
    _wr(machine, RTC + 0x0C, 1 << 7)  # INIT
    assert _rd(machine, RTC + 0x0C) & (1 << 6), "INITF"
    assert _rd(machine, RTC + 0x0C) & (1 << 5), "RSF"
    assert _rd(machine, CRC) == 0xFFFFFFFF
    _wr(machine, CRC, 0x12345678)
    assert _rd(machine, CRC) != 0xFFFFFFFF
    _wr(machine, CRC + 8, 1)
    assert _rd(machine, CRC) == 0xFFFFFFFF
    stream = DMA2 + 0x10 + 0x18  # stream 1
    _wr(machine, stream, 1)  # EN
    assert not _rd(machine, stream) & 1, "EN clears when the transfer finishes"
    assert _rd(machine, DMA2) & (1 << 11), "TCIF1 is set"
    _wr(machine, DMA2 + 8, 1 << 11)  # LIFCR
    assert not _rd(machine, DMA2) & (1 << 11)


# --- Row 16: ADC --------------------------------------------------------------------------------


def test_gap16_adc_swstart_raises_eoc_and_dr_returns_the_board_sample():
    machine = _board(devices=[{"name": "hotend", "kind": "adc", "peripheral": "adc", "channel": 12, "value": 3000}])
    adc = machine.peripheral("adc")
    _wr(machine, ADC + 0x34, 12)  # SQR3, first conversion is channel 12
    _wr(machine, ADC + 8, 1)  # ADON
    _wr(machine, ADC + 8, (1 << 30) | 1)  # SWSTART
    assert _rd(machine, ADC) & (1 << 1), "EOC"
    assert _rd(machine, ADC + 0x4C) == 3000
    assert not _rd(machine, ADC) & (1 << 1), "reading DR clears EOC"
    assert adc.default_sample == 2048, "no sample named means mid-scale, not an open or shorted sensor"


def test_gap16_adc_jswstart_raises_jeoc_and_jdr_returns_the_injected_channel():
    machine = _board(devices=[{"name": "hotend", "kind": "adc", "peripheral": "adc", "channel": 12, "value": 3000}])
    _wr(machine, ADC + 0x38, 12 << 15)  # JSQR, JL = 0, the one conversion is JSQ4 = channel 12
    _wr(machine, ADC + 8, 1)  # ADON
    assert not _rd(machine, ADC) & (1 << 2)
    _wr(machine, ADC + 8, (1 << 22) | 1)  # JSWSTART
    assert not _rd(machine, ADC + 8) & (1 << 22), "JSWSTART clears when the conversion starts"
    assert _rd(machine, ADC) & (1 << 2), "JEOC"
    assert _rd(machine, ADC + 0x3C) == 3000
    assert _rd(machine, ADC) & (1 << 2), "reading JDR1 leaves JEOC set"
    _wr(machine, ADC, ~(1 << 2) & 0xFFFFFFFF)
    assert not _rd(machine, ADC) & (1 << 2), "software clears JEOC"


# --- Row 17 to 19: external parts behind SPI, I2C and SDIO --------------------------------------


def _build_gap_fw(tmp: Path, case: str) -> bytes:
    if _ARM_GCC is None or _ARM_OBJCOPY is None:
        pytest.skip("arm-none-eabi-gcc is not installed")
    elf = tmp / f"{case}.elf"
    binary = tmp / f"{case}.bin"
    subprocess.check_call(
        [
            _ARM_GCC,
            "-mcpu=cortex-m4",
            "-mthumb",
            "-Os",
            "-ffreestanding",
            "-nostdlib",
            f"-DCASE_{case}",
            f"-Wl,-T,{_FW / 'stm32f407' / 'linker.ld'}",
            "-o",
            str(elf),
            str(_FW / "stm32f407_gaps" / "gaps.c"),
        ]
    )
    subprocess.check_call([_ARM_OBJCOPY, "-O", "binary", str(elf), str(binary)])
    return binary.read_bytes()


def _run_gap_fw(tmp: Path, case: str, **extra) -> tuple[Machine, list[int]]:
    image = _build_gap_fw(tmp, case)
    machine = _board(
        run={
            "execution": "block",
            "timeout_ms": 20000,
            "max_instructions": 3_000_000,
            "halt_on_bkpt": True,
        },
        **extra,
    )
    machine.load_image(image)
    result = machine.run()
    assert result.status == "halted", result.detail
    words = [machine.read_u32(0x20000000 + 4 * index) for index in range(32)]
    assert words[0] == 0x6A1F0001, "the firmware reached its end"
    return machine, words


def _hex_image(size: int, patches: dict[int, bytes]) -> str:
    data = bytearray(size)
    for offset, blob in patches.items():
        data[offset : offset + len(blob)] = blob
    return data.hex()


@requires_arm_gcc
@pytest.mark.parametrize("case", ["SPI_NOR", "SD_SPI", "LCD", "EEPROM", "TMC2209"])
def test_gap17_to_19_without_a_device_model_the_bus_idles_and_the_firmware_still_halts(tmp_path: Path, case: str):
    """Baseline for the xfail tests below: same firmware, no device on the bus.

    This is the Monster8 symptom. The firmware does not hang. It reads idle
    levels, and what it does with them is the firmware's problem.
    """
    devices = [{"name": "bus", "kind": "i2c", "peripheral": "i2c1", "address": 0x50}] if case == "EEPROM" else []
    _, words = _run_gap_fw(tmp_path, case, devices=devices)
    if case == "SPI_NOR":
        assert words[2:5] == [0xFF, 0xFF, 0xFF], "JEDEC ID reads as an idle MISO line"
        assert words[6:10] == [0xFF] * 4
    elif case == "SD_SPI":
        assert words[2] == 0xFF, "no card, so CMD0 gets no R1"
    elif case == "EEPROM":
        assert words[5:9] != [0xDE, 0xDF, 0xE0, 0xE1], "nothing remembered what was written"
    elif case == "TMC2209":
        assert words[2:10] == [0x100] * 8, "no reply datagram arrives"
        assert words[1] > 0, "the firmware's bounded waits ran out"


@requires_arm_gcc
def test_gap17_w25qxx_answers_jedec_id_status_and_read(tmp_path: Path):
    flash = _hex_image(
        0x1000,
        {0x10: bytes([0xA5, 0x5A, 0x00, 0x01]), 0x00: b"JIGFONT0"},
    )
    _, words = _run_gap_fw(
        tmp_path,
        "SPI_NOR",
        devices=[
            {
                "name": "font_flash",
                "kind": "spi_nor",
                "peripheral": "spi1",
                "cs": "PA4",
                "jedec_id": 0xEF4017,  # W25Q64
                "size_kb": 8192,
                "data": flash,
            }
        ],
    )
    assert words[2:5] == [0xEF, 0x40, 0x17], "0x9F returns manufacturer, type, capacity"
    assert words[5] & 1 == 0, "status register WIP is clear"
    assert words[6:10] == [0xA5, 0x5A, 0x00, 0x01], "READ 0x03 at 0x000010"
    assert words[1] == 0


@requires_arm_gcc
def test_gap17_tmc2209_replies_to_a_uart_register_read_and_keeps_a_write(tmp_path: Path):
    _, words = _run_gap_fw(
        tmp_path,
        "TMC2209",
        devices=[
            {"name": "x_driver", "kind": "uart_tmc2209", "peripheral": "usart3", "address": 0}
        ],
    )

    def crc8(data: list[int]) -> int:
        crc = 0
        for byte in data:
            for _ in range(8):
                crc = ((crc << 1) ^ 0x07) & 0xFF if (crc >> 7) ^ (byte & 1) else (crc << 1) & 0xFF
                byte >>= 1
        return crc

    ioin = words[2:10]
    assert ioin[:3] == [0x05, 0xFF, 0x06], "sync, master address, register"
    assert ioin[3] == 0x21, "IOIN.VERSION of a TMC2209"
    assert ioin[7] == crc8(ioin[:7]), "reply CRC"
    gconf = words[10:18]
    assert gconf[:3] == [0x05, 0xFF, 0x00]
    assert gconf[3:7] == [0x00, 0x00, 0x01, 0xC1], "GCONF returns what the firmware wrote"
    assert gconf[7] == crc8(gconf[:7])


@requires_arm_gcc
def test_gap17_tmc2209_on_a_bit_banged_gpio_pin_like_arduino_softwareserial(tmp_path: Path):
    """Single wire on PE6: the firmware drives the pin, then listens, timing every bit from DWT CYCCNT.

    This is how the Monster8 reaches its TMC2209s: Arduino SoftwareSerial, TX and RX on one pin.
    """
    _, words = _run_gap_fw(
        tmp_path,
        "TMC2209_SOFT",
        devices=[
            {
                "name": "x_driver",
                "kind": "uart_tmc2209",
                "peripheral": "gpioe",
                "tx": "PE6",
                "baud": 80000,
                "cpu_hz": 16_000_000,
                "address": 0,
            }
        ],
    )
    assert words[1] == 0, "no wait ran out"

    def crc8(data: list[int]) -> int:
        crc = 0
        for byte in data:
            for _ in range(8):
                crc = ((crc << 1) ^ 0x07) & 0xFF if (crc >> 7) ^ (byte & 1) else (crc << 1) & 0xFF
                byte >>= 1
        return crc

    ioin = words[2:10]
    assert ioin[:3] == [0x05, 0xFF, 0x06]
    assert ioin[3] == 0x21, "IOIN.VERSION"
    assert ioin[7] == crc8(ioin[:7])
    gconf = words[10:18]
    assert gconf[:3] == [0x05, 0xFF, 0x00]
    assert gconf[3:7] == [0x00, 0x00, 0x01, 0xC1], "GCONF returns what the firmware wrote"
    ifcnt = words[18:26]
    assert ifcnt[:3] == [0x05, 0xFF, 0x02]
    assert ifcnt[6] == 1, "IFCNT counted the one write"


@requires_arm_gcc
def test_gap18_i2c_eeprom_keeps_bytes_it_was_given(tmp_path: Path):
    _, words = _run_gap_fw(
        tmp_path,
        "EEPROM",
        devices=[
            {
                "name": "eeprom",
                "kind": "i2c_eeprom",
                "peripheral": "i2c1",
                "address": 0x50,
                "size_bytes": 4096,
                "address_bytes": 2,
            }
        ],
    )
    assert words[2] == 1 and words[3] == 1 and words[4] == 1, "address phases are ACKed"
    assert words[5:9] == [0xDE, 0xDF, 0xE0, 0xE1], "random read returns the bytes written at 0x0123"


@requires_arm_gcc
def test_gap19_sd_card_in_spi_mode_initializes_and_reads_block_zero(tmp_path: Path):
    image = _hex_image(0x2000, {0: b"JIG!", 510: bytes([0x55, 0xAA])})
    _, words = _run_gap_fw(
        tmp_path,
        "SD_SPI",
        devices=[
            {
                "name": "sd",
                "kind": "spi_sd",
                "peripheral": "spi1",
                "cs": "PA4",
                "data": image,
            }
        ],
    )
    assert words[2] == 0x01, "CMD0 answers R1 idle"
    assert words[3] == 0x01 and words[4:8] == [0x00, 0x00, 0x01, 0xAA], "CMD8 echoes the check pattern"
    assert words[8] == 0x00, "ACMD41 leaves the idle state"
    assert words[9] == 0x00 and words[10] == 0xFE, "CMD17 R1 then the data token"
    assert words[11:13] == [ord("J"), ord("I")]
    assert words[13:15] == [0x55, 0xAA], "boot signature at the end of block 0"


@requires_arm_gcc
def test_gap17_spi_lcd_keeps_the_pixels_firmware_draws(tmp_path: Path):
    machine, _words = _run_gap_fw(
        tmp_path,
        "LCD",
        devices=[
            {
                "name": "lcd",
                "kind": "spi_lcd_st7567",
                "peripheral": "spi1",
                "cs": "PA4",
                "dc": "PA3",
                "width": 128,
                "height": 64,
            }
        ],
    )
    lcd = machine.device("lcd")
    assert lcd.display_on is True, "0xAF turned the panel on"
    assert bytes(lcd.page(0)[:4]) == bytes([0xFF, 0x81, 0x42, 0x3C])


# --- Row 19 is BOARD: SDIO is native on the Monster8, and no card is modeled ---------------------


def test_gap19_sdio_window_exists_but_has_no_card_behind_it():
    """Pins what is true today so a later SDIO card model is a deliberate change."""
    machine = _board()
    sdio = machine.peripheral("sdio")
    assert type(sdio).__name__ == "Mmio", "a sticky register file, not a card interface"
    _wr(machine, 0x40012C00, 3)  # POWER on
    assert _rd(machine, 0x40012C00) == 3
    # STA is not modeled, so a wait on CMDSENT or CMDREND is left to the poll-loop handler.
    assert sdio.read(0x34, 4) == 0 and sdio.last_modeled is False


# --- Row 20: CPU model ---------------------------------------------------------------------------


def test_gap20_cpu_from_the_board_file_selects_the_m4f_core_and_fpu():
    machine = _board()
    assert machine.config.cpu == "cortex-m4f"
    assert machine.backend.nvic.fpu is True
    assert machine.backend.nvic.cpuid_value == 0x410FC241


def test_gap20_chip_profile_defaults_to_the_part_s_core_when_the_board_names_none():
    config = parse_config({"name": "no-cpu", "arch": "cortex-m", "chip": "stm32f407"})
    assert config.cpu == "cortex-m4f"
    assert Machine(config).backend.nvic.fpu is True


def test_gap20_board_cpu_overrides_the_chip_profile_default():
    config = parse_config({"name": "m3", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m3"})
    assert config.cpu == "cortex-m3"


def test_gap20_no_chip_and_no_cpu_leaves_the_backend_default():
    config = parse_config({"name": "bare", "arch": "cortex-m", "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}]})
    assert config.cpu is None


def test_gap20_every_f4_profile_names_the_m4f_core():
    for chip in ("stm32f405", "stm32f407", "stm32f429"):
        assert parse_config({"name": chip, "arch": "cortex-m", "chip": chip}).cpu == "cortex-m4f"


# --- Row 21: FPU lazy stacking (also covered by tests/test_stm32f4.py) --------------------------


@requires_arm_gcc
def test_gap21_fpu_isr_does_not_corrupt_caller_s_registers(tmp_path: Path):
    boot = _FW / "stm32f407" / "boot.c"
    elf = tmp_path / "boot.elf"
    binary = tmp_path / "boot.bin"
    subprocess.check_call(
        [
            _ARM_GCC,
            "-mcpu=cortex-m4",
            "-mthumb",
            "-mfpu=fpv4-sp-d16",
            "-mfloat-abi=softfp",
            "-Os",
            "-ffreestanding",
            "-nostdlib",
            f"-Wl,-T,{_FW / 'stm32f407' / 'linker.ld'}",
            "-o",
            str(elf),
            str(boot),
        ]
    )
    subprocess.check_call([_ARM_OBJCOPY, "-O", "binary", str(elf), str(binary)])
    machine = _board(
        run={"execution": "block", "timeout_ms": 5000, "max_instructions": 2_000_000, "halt_on_bkpt": True}
    )
    machine.load_image(binary.read_bytes())
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000014) >= 1, "SysTick handler ran"
    assert machine.read_u32(0x20000018) == 0x3F800000, "caller's s0 survived the FPU ISR"
    assert machine.read_u32(0x20000020) == 0xFFFFFFE9, "EXC_RETURN has bit 4 clear for the FPU frame"


# --- Row 22, 23: execution speed and poll loops --------------------------------------------------


def test_gap22_block_execution_counts_every_instruction_and_stops_on_the_cap():
    source = "loop:\n" + "    nop\n" * 16 + "    b loop\n"
    machine = _board(
        boot=_ENTRY,
        run={"execution": "block", "max_instructions": 5000, "timeout_ms": 5000},
    )
    image, _ = assemble_image(source)
    machine.load_image(image, base=0x08000000)
    result = machine.run()
    assert result.status == "instruction_limit", result.detail
    assert result.instructions == 5000


def test_gap23_poll_loop_on_an_unmodeled_ready_bit_is_satisfied_and_named(caplog):
    source = """
        movs r2, #1
        movw r1, #0x7400
        movt r1, #0x4000
    loop:
        ldr r0, [r1]
        ands r0, r2
        beq loop
        bkpt #0
    """
    caplog.set_level(logging.INFO, logger="rehost.poll")
    _run_asm(source)
    assert "spinning on DAC.CR bit 0, satisfied after 8 reads" in caplog.text


def test_gap24_tim_ug_is_an_update_event():
    machine = _board()
    _wr(machine, TIM2 + 0x2C, 999)  # ARR
    _wr(machine, TIM2 + 0x24, 123)  # CNT
    _wr(machine, TIM2 + 0x14, 1)  # EGR.UG
    assert _rd(machine, TIM2 + 0x24) == 0, "UG clears the up-counter"
    assert _rd(machine, TIM2 + 0x10) & 1, "UG sets UIF"
    assert _rd(machine, TIM2 + 0x14) == 0, "EGR bits clear themselves"
    _wr(machine, TIM2 + 0x10, 0)
    _wr(machine, TIM2, (1 << 4) | (1 << 2))  # DIR down, URS
    _wr(machine, TIM2 + 0x14, 1)
    assert _rd(machine, TIM2 + 0x24) == 999, "UG reloads the down-counter"
    assert not _rd(machine, TIM2 + 0x10) & 1, "URS blocks UIF from UG"


def test_parity_f4_rcc_pllsairdy_follows_pllsaion():
    machine = _board()
    _wr(machine, RCC, _rd(machine, RCC) | (1 << 28))
    assert _rd(machine, RCC) & (1 << 29), "PLLSAIRDY follows PLLSAION"
    _wr(machine, RCC, _rd(machine, RCC) & ~(1 << 28))
    assert not _rd(machine, RCC) & (1 << 29), "PLLSAIRDY drops with PLLSAION"


def test_parity_f0_rcc_cr2_hsi14_and_hsi48_ready_follow_their_enables():
    from rehost.peripherals.stm32f1 import RccF1

    rcc = RccF1(name="rcc", base=0x40021000, size=0x400, config={})
    rcc.write(0x34, 4, (1 << 0) | (1 << 16))
    assert rcc.read(0x34, 4) == 0b11 | 0b11 << 16
    rcc.write(0x34, 4, 1 << 16)
    assert rcc.read(0x34, 4) == 0b11 << 16


def test_parity_v2_usart_teack_and_reack_follow_ue_with_te_and_re():
    from rehost.peripherals.uart import Uart

    uart = Uart(
        name="lpuart1",
        base=0x40008000,
        size=0x400,
        config={"data_offset": 0x28, "rx_data_offset": 0x24, "status_offset": 0x1C, "cr1_offset": 0},
    )
    teack, reack = 1 << 21, 1 << 22
    assert uart.read(0x1C, 4) & (teack | reack) == 0
    uart.write(0x00, 4, 0x1 | 0x8)  # UE | TE
    assert uart.read(0x1C, 4) & (teack | reack) == teack
    uart.write(0x00, 4, 0x1 | 0x8 | 0x4)  # UE | TE | RE
    assert uart.read(0x1C, 4) & (teack | reack) == teack | reack
    uart.write(0x00, 4, 0x8 | 0x4)  # UE off
    assert uart.read(0x1C, 4) & (teack | reack) == 0


def test_parity_f4_flash_erase_sets_eop_and_cr_ignores_writes_while_locked():
    machine = _board()
    sr, cr = FLASH_IF + 0x0C, FLASH_IF + 0x10
    _wr(machine, cr, (1 << 1) | (1 << 16))  # SER | STRT while locked
    assert _rd(machine, sr) & 1 == 0 and _rd(machine, cr) & (1 << 31), "locked CR ignores the erase"
    _wr(machine, FLASH_IF + 0x04, 0x45670123)
    _wr(machine, FLASH_IF + 0x04, 0xCDEF89AB)
    assert not _rd(machine, cr) & (1 << 31)
    _wr(machine, cr, (1 << 1) | (2 << 3) | (1 << 16))  # sector 2 erase
    assert _rd(machine, sr) & 1, "EOP after the erase"
    assert not _rd(machine, sr) & (1 << 16), "BSY stays clear"
    assert not _rd(machine, cr) & (1 << 16), "STRT reads 0"
    _wr(machine, sr, 1)
    assert _rd(machine, sr) & 1 == 0, "EOP is rc_w1"


def _tim(cr1: int, arr: int, cnt: int):
    from rehost.peripherals.stm32f4 import Tim

    tim = Tim(name="tim2", base=TIM2, size=0x400, config={})
    tim.write(0x2C, 4, arr)
    tim.write(0x24, 4, cnt)
    tim.write(0x00, 4, cr1 | 1)
    return tim


def test_parity_tim_down_counter_reloads_arr_and_sets_uif():
    tim = _tim(1 << 4, 10, 10)
    tim.on_instructions(1, 3)
    assert tim.read(0x24, 4) == 7 and not tim.read(0x10, 4) & 1
    tim.on_instructions(1, 8)
    assert tim.read(0x24, 4) == 10, "underflow reloads ARR"
    assert tim.read(0x10, 4) & 1, "underflow is an update"


def test_parity_tim_center_aligned_turns_at_arr_and_flags_compare_by_mode():
    tim = _tim(1 << 5, 10, 0)  # CMS=01: compare flags only counting down
    tim.write(0x34, 4, 3)
    tim.on_instructions(1, 4)
    assert tim.read(0x24, 4) == 4 and not tim.read(0x00, 4) & (1 << 4), "counting up"
    tim.on_instructions(1, 6)
    assert tim.read(0x24, 4) == 10 and tim.read(0x10, 4) & 1, "overflow at ARR is an update"
    tim.on_instructions(1, 3)
    assert tim.read(0x24, 4) == 7 and tim.read(0x00, 4) & (1 << 4), "DIR reads down"
    assert not tim.read(0x10, 4) & 2, "CC1 matched counting up, CMS=01 ignores it"
    tim.on_instructions(1, 4)
    assert tim.read(0x24, 4) == 3 and tim.read(0x10, 4) & 2, "CC1 matches counting down"


def _i2c(**config):
    from rehost.peripherals.stm32f4 import I2c

    i2c = I2c(name="i2c1", base=0x40005400, size=0x400, config=config)
    i2c.write(0x00, 4, 1)  # PE
    return i2c


def _i2c_address(i2c, addr8: int) -> int:
    i2c.write(0x00, 4, i2c.read(0x00, 4) | (1 << 8))  # START
    assert i2c.read(0x14, 4) & 1
    i2c.write(0x10, 4, addr8)
    sr1 = i2c.read(0x14, 4)
    i2c.read(0x18, 4)  # SR1 then SR2 clears ADDR
    return sr1


def test_parity_i2c_master_tx_has_no_btf_until_a_byte_goes_out():
    i2c = _i2c(ack_addresses=[0x3C])
    assert _i2c_address(i2c, 0x78) & 2
    assert not i2c.read(0x14, 4) & 4, "no BTF before the first data byte (RM0090 EV8_1)"
    i2c.write(0x10, 4, 0x00)
    assert i2c.read(0x14, 4) & 4, "BTF once the byte went out"


def test_parity_i2c_master_rx_without_a_slave_model_reads_the_idle_bus():
    i2c = _i2c(ack_addresses=[0x3C])
    i2c.write(0x00, 4, 1 | (1 << 11))  # PE | POS: two-byte read
    assert _i2c_address(i2c, 0x79) & 2
    sr1 = i2c.read(0x14, 4)
    assert sr1 & (1 << 6) and sr1 & 4, "RXNE and BTF without a slave model"
    i2c.write(0x00, 4, 1 | (1 << 11) | (1 << 9))  # STOP
    assert (i2c.read(0x10, 4), i2c.read(0x10, 4)) == (0xFF, 0xFF)
    assert not i2c.read(0x14, 4) & (1 << 6)


def test_parity_i2c_ack_set_just_after_addr_clears_still_receives_more_bytes():
    i2c = _i2c(ack_addresses=[0x3C])
    assert _i2c_address(i2c, 0x79) & 2
    state = i2c.snapshot_state()
    assert state["shift_pending"] is True
    i2c.write(0x00, 4, 1 | (1 << 10))  # ACK after ADDR cleared
    assert i2c.read(0x14, 4) & 4, "the ACKed first byte lets a second one in"
    i2c.restore_state(state)
    i2c.write(0x00, 4, 1)  # ACK still off when firmware looks: a single byte
    sr1 = i2c.read(0x14, 4)
    assert sr1 & (1 << 6) and not sr1 & 4
    i2c.read(0x10, 4)
    assert not i2c.read(0x14, 4) & (1 << 6)


def test_parity_f1_rcc_pll2_and_pll3_ready_follow_their_enables():
    from rehost.peripherals.stm32f1 import RccF1

    rcc = RccF1(name="rcc", base=0x40021000, size=0x400, config={})
    rcc.write(0x00, 4, 1 | (1 << 26) | (1 << 28))
    cr = rcc.read(0x00, 4)
    assert cr & (1 << 27) and cr & (1 << 29), "PLL2RDY/PLL3RDY follow their enables (F105/F107)"
    rcc.write(0x00, 4, 1)
    assert rcc.read(0x00, 4) & ((1 << 27) | (1 << 29)) == 0


def test_parity_rtc_write_flags_drop_while_the_wakeup_timer_or_alarm_runs():
    machine = _board()
    rtc = 0x40002800
    assert _rd(machine, rtc + 0x0C) & 0x27 == 0x27
    _wr(machine, rtc + 0x08, 1 << 10)  # WUTE
    assert _rd(machine, rtc + 0x0C) & 0x7 == 0b011, "WUTWF drops while WUTE is set"
    _wr(machine, rtc + 0x08, 1 << 8)  # ALRAE
    assert _rd(machine, rtc + 0x0C) & 0x7 == 0b110
    _wr(machine, rtc + 0x08, 0)
    assert _rd(machine, rtc + 0x0C) & 0x7 == 0x7


def test_parity_adc_strt_ovr_and_awd_latch_until_software_clears_them():
    from rehost.peripherals.stm32f4 import Adc

    adc = Adc(name="adc", base=0x40012000, size=0x400, config={"channels": {12: 3000}})
    sr, cr1, cr2, sqr3, htr, dr = 0x00, 0x04, 0x08, 0x34, 0x24, 0x4C
    swstart, eocs = 1 << 30, 1 << 10
    adc.write(sqr3, 4, 12)
    adc.write(cr2, 4, 1 | swstart)
    assert adc.read(sr, 4) & (1 << 4), "STRT once a conversion starts"
    assert adc.read(sr, 4) & (1 << 4), "reading SR keeps STRT"
    adc.write(sr, 4, ~(1 << 4) & 0xFFFFFFFF)
    assert not adc.read(sr, 4) & (1 << 4)
    adc.write(cr2, 4, 1 | eocs | swstart)
    assert adc.read(sr, 4) & (1 << 5), "overrun: a second conversion before DR was read"
    adc.write(sr, 4, 0)
    adc.read(dr, 4)
    adc.write(cr2, 4, 1 | eocs | swstart)
    assert not adc.read(sr, 4) & (1 << 5)
    adc.write(sr, 4, 0)
    adc.read(dr, 4)
    adc.write(cr1, 4, (1 << 23) | (1 << 9) | 12)
    adc.write(cr2, 4, 1 | swstart)
    assert not adc.read(sr, 4) & 1, "HTR resets to 0xFFF"
    adc.write(htr, 4, 2000)
    adc.write(cr2, 4, 1 | swstart)
    assert adc.read(sr, 4) & 1, "3000 is above HTR"
    adc.write(sr, 4, 0)
    adc.write(cr1, 4, (1 << 23) | (1 << 9) | 7)
    adc.write(cr2, 4, 1 | swstart)
    assert not adc.read(sr, 4) & 1, "AWDSGL watches channel 7 only"
