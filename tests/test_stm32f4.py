# SPDX-License-Identifier: MIT
"""STM32F4 chip model, poll loops, virtual clock, block execution, and FPU."""

from __future__ import annotations

import logging
import shutil
import struct
import subprocess
import time
from pathlib import Path

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.machine import Machine
from rehost.nvic import EXC_SYSTICK, Nvic
from rehost.peripherals import create_peripheral
from rehost.peripherals.base import Peripheral
from rehost.peripherals.stm32f4 import compute_clocks
from rehost.poll import decode_poll
from rehost.svd import load_svd
from tests.helpers import machine_from_asm

_FW = Path(__file__).resolve().parent / "fw" / "stm32f407"
_SVD = Path(__file__).resolve().parent / "data" / "tiny.svd"
_SLICE = Path(__file__).resolve().parent / "data" / "chip_slice.svd"


class _Core:
    def __init__(self) -> None:
        self.regs = {f"r{i}": 0 for i in range(13)}
        self.regs.update(
            {
                "sp": 0x20001000,
                "lr": 0,
                "pc": 0,
                "xpsr": 1 << 24,
                "msp": 0x20001000,
                "psp": 0,
                "control": 0,
                "primask": 0,
                "basepri": 0,
                "faultmask": 0,
            }
        )
        self.sregs = [0] * 32
        self.fpscr = 0
        self.mem: dict[int, int] = {}

    def read_reg(self, name: str) -> int:
        return self.regs[name]

    def write_reg(self, name: str, value: int) -> None:
        self.regs[name] = value & 0xFFFFFFFF

    def read_mem(self, address: int, size: int) -> bytes:
        return bytes(self.mem.get((address + i) & 0xFFFFFFFF, 0) for i in range(size))

    def write_mem(self, address: int, data: bytes) -> None:
        for index, byte in enumerate(data):
            self.mem[(address + index) & 0xFFFFFFFF] = byte

    def read_sreg(self, index: int) -> int:
        return self.sregs[index]

    def write_sreg(self, index: int, value: int) -> None:
        self.sregs[index] = value & 0xFFFFFFFF

    def read_fpscr(self) -> int:
        return self.fpscr

    def write_fpscr(self, value: int) -> None:
        self.fpscr = value & 0xFFFFFFFF

    def w32(self, address: int, value: int) -> None:
        self.write_mem(address, struct.pack("<I", value & 0xFFFFFFFF))

    def r32(self, address: int) -> int:
        return int.from_bytes(self.read_mem(address, 4), "little")


def test_minimal_chip_config_has_no_hand_written_peripherals():
    text = Path("examples/stm32f407_generic.yaml").read_text(encoding="utf-8")
    # The board file names devices. It does not list memory windows or plugin classes.
    assert "\nmemory:" not in text
    assert "register_block" not in text
    config = parse_config(
        {
            "name": "board",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "cpu": "cortex-m4f",
            "pins": [{"name": "led", "port": "C", "pin": 13, "level": 1}],
        }
    )
    assert config.cpu == "cortex-m4f"
    assert config.boot.vector_base == 0x08000000
    assert config.unmapped.action == "log"
    names = {region.name for region in config.memory}
    assert {"flash", "sram", "rcc", "peripheral_bitband", "sram_bitband", "dwt", "systick"} <= names
    machine = Machine(config)
    assert machine.backend.nvic.fpu is True
    assert machine.backend.nvic.cpuid_value == 0x410FC241
    assert machine.peripheral("dbgmcu").read(0, 4) == 0x10076413
    assert int.from_bytes(machine.backend.read_memory(0x1FFF7A22, 2), "little") == 0x0400
    gpio = machine.peripheral("gpioc")
    assert gpio.levels[13] == 1


def test_usb_cdc_device_attaches_to_otg_fs():
    cfg = parse_config(
        {
            "name": "cdc",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "devices": [
                {"name": "console", "kind": "usb_cdc", "peripheral": "otg_fs"},
                {"name": "late", "kind": "usb_cdc", "peripheral": "otg_hs", "connect_after_us": 250},
            ],
        }
    )
    fs = next(region for region in cfg.memory if region.name == "otg_fs")
    assert fs.size == 0x40000
    assert fs.peripheral_config["irq"] == 67
    assert fs.peripheral_config["usb_cdc"] is True
    assert fs.peripheral_config["connect_after_us"] == 100_000
    assert fs.base + fs.size <= next(region for region in cfg.memory if region.name == "dcmi").base
    hs = next(region for region in cfg.memory if region.name == "otg_hs")
    assert hs.peripheral_config["connect_after_us"] == 250
    machine = Machine(cfg)
    assert machine.peripheral("otg_fs").config["irq"] == 67
    assert machine.read_mmio(0x50000010, 4) & (1 << 31)
    with pytest.raises(ConfigError, match="not a USB OTG"):
        parse_config(
            {
                "name": "bad",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "devices": [{"name": "no", "kind": "usb_cdc", "peripheral": "spi1"}],
            }
        )


def test_f405_drops_eth_and_f429_grows_flash():
    f405 = parse_config({"name": "a", "arch": "cortex-m", "chip": "stm32f405"})
    assert all(region.name != "eth" for region in f405.memory)
    assert all(region.name != "otg_hs" for region in f405.memory)
    f429 = parse_config({"name": "b", "arch": "cortex-m", "chip": "stm32f429"})
    flash = next(region for region in f429.memory if region.name == "flash")
    assert flash.size == 2 * 1024 * 1024
    with pytest.raises(ConfigError, match="unknown chip"):
        parse_config({"name": "c", "arch": "cortex-m", "chip": "stm32f999"})


def test_clock_tree_168_mhz_and_ready_bits():
    clocks = compute_clocks(
        0,
        8 | (336 << 6) | (1 << 22) | (7 << 24),
        2,
        hse_hz=8_000_000,
    )
    assert clocks["pll"] == 168_000_000
    assert clocks["sysclk"] == 168_000_000
    machine = Machine(
        parse_config({"name": "clk", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4"})
    )
    rcc = machine.peripheral("rcc")
    assert rcc.cpu_hz() == 16_000_000
    machine.write_mmio(0x40023800, 1 << 16, 4)
    assert machine.read_mmio(0x40023800, 4) & (1 << 17)
    machine.write_mmio(0x40023804, 8 | (336 << 6) | (1 << 22) | (7 << 24), 4)
    machine.write_mmio(0x40023800, machine.read_mmio(0x40023800, 4) | (1 << 24), 4)
    assert machine.read_mmio(0x40023800, 4) & (1 << 25)
    machine.write_mmio(0x40023808, 2, 4)
    assert ((machine.read_mmio(0x40023808, 4) >> 2) & 3) == 2
    assert rcc.cpu_hz() == 168_000_000
    # Peripheral bit-band sets LSION. LSIRDY follows.
    machine.write_mmio(0x42470E80, 1, 4)
    assert machine.read_mmio(0x40023874, 4) & 0x3


def test_poll_loop_satisfies_an_unmodeled_bit(caplog):
    source = """
        movs r2, #1
        movw r1, #0
        movt r1, #0x4000
    loop:
        ldr r0, [r1]
        ands r0, r2
        beq loop
        bkpt #0
    """
    machine = machine_from_asm(
        source,
        regions=[
            {
                "name": "hole",
                "base": 0x40000000,
                "size": 0x100,
                "perms": "rw",
                "peripheral": "unimplemented",
            }
        ],
    )
    caplog.set_level(logging.INFO, logger="rehost.poll")
    result = machine.run()
    assert result.status == "halted", result.detail
    assert "spinning on hole+0x0 bit 0, satisfied after 8 reads" in caplog.text
    assert machine.read_mmio(0x40000000, 4) & 1


def test_svd_loader_names_and_derived_peripherals():
    device = load_svd(_SVD)
    assert device.name == "TINY"
    rng = device.peripherals[0]
    assert rng.base == 0x50060800
    cr = next(reg for reg in rng.registers if reg.name == "CR")
    assert cr.offset == 0
    assert cr.fields[0].name == "RNGEN"
    assert cr.fields[0].bit_offset == 2
    derived = device.peripherals[1]
    assert derived.name == "RNG2"
    assert any(reg.name == "SR" for reg in derived.registers)


def test_svd_overlay_is_reserved_on_every_peripheral():
    """``svd`` is a register overlay, not a behavior knob.

    A subclass that replaces ``config_keys`` and never mentions ``svd``
    still accepts the overlay. Names show up in ``describe_access``.
    Resets fill registers the subclass does not drive. Any other unknown
    field is still rejected.
    """

    class Probe(Peripheral):
        config_keys = frozenset({"read_default", "kept"})

    probe = Probe(
        name="probe",
        base=0,
        size=0x20,
        config={
            "kept": 1,
            "svd": {"0x4": {"name": "CR", "reset": 0x70, "fields": {"4": "EN"}}},
        },
    )
    assert probe.config["kept"] == 1
    assert probe.describe_access(4, 4) == "PROBE.CR bit EN"
    assert probe.read(4, 4) == 0x70
    assert probe.last_modeled is False
    # No overlay: the old offset form, and the default read.
    bare = Probe(name="probe", base=0, size=0x20, config={})
    assert bare.describe_access(4, 4) == "probe+0x4 bit 4"
    assert bare.read(4, 4) == 0
    with pytest.raises(ConfigError, match=r"does not accept config field\(s\): nope$"):
        Probe(name="probe", base=0, size=0x20, config={"svd": {}, "nope": 1})

    # Plugins that replace config_keys outright, including ones the chip
    # profile never points an SVD window at.
    uart = create_peripheral(
        "uart",
        name="usart2",
        base=0x40004400,
        size=0x400,
        config={
            "data_offset": 0x04,
            "status_offset": 0x00,
            "tx_empty_mask": 0x80,
            "cr1_offset": 0x0C,
            "control_offsets": [0x08, 0x10, 0x14, 0x18],
            "svd": {
                "0x0": {"name": "SR", "reset": 0, "fields": {"7": "TXE"}},
                "0x8": {"name": "BRR", "reset": 0x1234},
                "0x1c": {"name": "EXTRA", "reset": 0x55, "fields": {"0": "EN"}},
            },
        },
    )
    uart.last_modeled = True
    assert uart.read(0, 4) & 0x80
    assert uart.last_modeled is True
    assert uart.read(0x08, 4) == 0x1234
    uart.last_modeled = True
    assert uart.read(0x1C, 4) == 0x55
    assert uart.last_modeled is False
    assert uart.describe_access(0, 7) == "USART2.SR bit TXE"

    timer = create_peripheral(
        "timer",
        name="tim2",
        base=0x40000000,
        size=0x400,
        config={"svd": {"0x0": {"name": "CR1", "reset": 1}}},
    )
    assert timer.read(0, 4) == 0
    assert timer.describe_access(0, None) == "TIM2.CR1"

    systick = create_peripheral(
        "systick",
        name="systick",
        base=0xE000E010,
        size=0x10,
        config={
            "svd": {
                "0x0": {"name": "CTRL", "reset": 0xFFFFFFFF, "fields": {"0": "ENABLE"}},
                "0xc": {"name": "CALIB", "reset": 0},
            }
        },
    )
    assert systick.read(0, 4) == 0
    assert systick.read(0x0C, 4) == 0x00FFFFFF
    assert systick.describe_access(0, 0) == "SYSTICK.CTRL bit ENABLE"

    dwt = create_peripheral(
        "dwt",
        name="dwt",
        base=0xE0001000,
        size=0x1000,
        config={
            "svd": {
                "0x0": {"name": "CTRL", "reset": 0x40000000},
                "0x8": {"name": "CPICNT", "reset": 0xABC},
            }
        },
    )
    assert dwt.read(0, 4) == 0
    assert dwt.read(0x08, 4) == 0xABC
    assert dwt.describe_access(0x08, None) == "DWT.CPICNT"

    gpio = create_peripheral(
        "gpio",
        name="gpioa",
        base=0x40020000,
        size=0x400,
        config={
            "svd": {
                "0x0": {"name": "ODR", "reset": 0xFFFF},
                "0x20": {"name": "OSPEEDR", "reset": 3},
            }
        },
    )
    assert gpio.read(0, 4) == 0
    assert gpio.read(0x20, 4) == 3
    assert gpio.describe_access(0x20, None) == "GPIOA.OSPEEDR"

    block = create_peripheral(
        "register_block",
        name="blk",
        base=0x40000000,
        size=0x100,
        config={"registers": {"0x0": {"reset": 0x11}}, "svd": {"0x4": {"name": "SR", "reset": 0x42}}},
    )
    assert block.read(0, 4) == 0x11
    assert block.read(4, 4) == 0x42
    assert block.describe_access(4, None) == "BLK.SR"

    create_peripheral(
        "bitband",
        name="alias",
        base=0x42000000,
        size=0x400,
        config={"target": 0x40000000, "svd": {"0x0": {"name": "BIT", "reset": 1}}},
    )
    unimplemented = create_peripheral(
        "unimplemented",
        name="hole",
        base=0x40000000,
        size=0x100,
        config={"svd": {"0x0": {"name": "CR", "reset": 0x9}}},
    )
    assert unimplemented.read(0, 4) == 0x9
    assert unimplemented.describe_access(0, None) == "HOLE.CR"


@pytest.mark.parametrize("chip", ["stm32f405", "stm32f407", "stm32f429"])
def test_chip_profile_loads_an_svd_on_every_modelled_peripheral(chip: str):
    """A vendor-shaped SVD must load on top of any chip profile.

    The slice covers every USART/UART, SPI, and I2C the profile models,
    plus SysTick, DWT, RCC, DAC, and a block the profile does not have.
    Behavior-owned resets stay. The SVD fills the rest and names them.
    """
    config = parse_config(
        {
            "name": "svd-board",
            "arch": "cortex-m",
            "chip": chip,
            "cpu": "cortex-m4f",
            "chip_config": {"svd": str(_SLICE)},
            "pins": [{"name": "led", "port": "C", "pin": 13, "level": 1}],
            "devices": [
                {"name": "spi1_idle", "kind": "spi", "peripheral": "spi1", "miso": 0x5A},
                {"name": "eeprom", "kind": "i2c", "peripheral": "i2c1", "address": 0x50},
            ],
        }
    )
    machine = Machine(config)
    assert machine.peripheral("gpioc").levels[13] == 1

    for name in ("usart1", "usart2", "usart3", "uart4", "uart5", "usart6"):
        uart = machine.peripheral(name)
        uart.last_modeled = True
        assert uart.read(0, 4) & 0x80, name
        assert uart.last_modeled is True
        assert uart.read(0x08, 4) == 0x1234, name
        uart.last_modeled = True
        assert uart.read(0x1C, 4) == 0x55, name
        assert uart.last_modeled is False
        assert uart.describe_access(0, 7) == f"{name.upper()}.SR bit TXE"
        assert uart.describe_access(0x08, None) == f"{name.upper()}.BRR"

    for name in ("spi1", "spi2", "spi3"):
        spi = machine.peripheral(name)
        assert spi.read(0x08, 4) & 0x2, name
        assert spi.last_modeled is True
        assert spi.describe_access(0x08, 1) == f"{name.upper()}.SR bit TXE"
        assert spi.read(0x1C, 4) == 0xA5, name
        assert spi.last_modeled is False
        assert spi.describe_access(0x1C, 0) == f"{name.upper()}.I2SCFGR bit CHLEN"
    assert machine.peripheral("spi1").miso == 0x5A

    for name in ("i2c1", "i2c2", "i2c3"):
        i2c = machine.peripheral(name)
        assert i2c.read(0x08, 4) == 0x1, name
        assert i2c.describe_access(0x08, None) == f"{name.upper()}.OAR1"
    assert 0x50 in machine.peripheral("i2c1").ack

    rcc = machine.peripheral("rcc")
    assert rcc.read(0, 4) & 0x83 == 0x83
    assert rcc.read(4, 4) == 0x24003010
    assert rcc.read(0x50, 4) == 1
    assert rcc.describe_access(0x50, None) == "RCC.AHB1LPENR"

    dac = machine.peripheral("dac")
    assert dac.read(0, 4) == 0
    assert dac.last_modeled is False
    assert dac.describe_access(0, 0) == "DAC.CR bit EN1"

    spare = machine.peripheral("spare")
    assert spare.read(0, 4) == 0x11
    assert spare.describe_access(0, 0) == "SPARE.CR bit EN"

    systick = machine.peripheral("systick")
    assert systick.read(0, 4) == 0
    assert systick.read(0x0C, 4) == 0x00FFFFFF
    assert systick.describe_access(0, 0) == "SYSTICK.CTRL bit ENABLE"
    assert systick.describe_access(0x0C, None) == "SYSTICK.CALIB"

    dwt = machine.peripheral("dwt")
    assert dwt.read(0, 4) == 0
    assert dwt.read(0x08, 4) == 0xABC
    assert dwt.describe_access(0, None) == "DWT.CTRL"
    assert dwt.describe_access(0x08, None) == "DWT.CPICNT"


def test_virtual_clock_advances_systick_and_dwt():
    machine = machine_from_asm(
        "nop\nnop\nnop\nbkpt #0",
        regions=[
            {"name": "systick", "base": 0xE000E010, "size": 0x10, "perms": "rw", "peripheral": "systick"},
            {"name": "dwt", "base": 0xE0001000, "size": 0x1000, "perms": "rw", "peripheral": "dwt"},
        ],
        run={"max_instructions": 100, "timeout_ms": 1000},
    )
    # Rebuild is unnecessary: poke the clock config the loader stored.
    machine.config.clock.cycles_per_instruction = 10
    machine.boot()
    systick = machine.peripheral("systick")
    systick.ctrl = 1
    systick.load = 1000
    systick.val = 500
    dwt = machine.peripheral("dwt")
    dwt.ctrl = 1
    dwt.cyccnt = 0
    result = machine.run()
    assert result.status == "halted", result.detail
    assert result.instructions == 4
    assert systick.val == 500 - 40
    assert dwt.cyccnt == 40


def test_block_execution_matches_the_instruction_cap_and_is_faster():
    body = "    nop\n" * 16 + "    b loop\n"
    source = "loop:\n" + body
    def once(execution: str) -> tuple[float, int]:
        machine = machine_from_asm(
            source,
            run={"execution": execution, "max_instructions": 100000, "timeout_ms": 5000},
        )
        started = time.perf_counter()
        result = machine.run()
        elapsed = time.perf_counter() - started
        assert result.status == "instruction_limit", result.detail
        assert result.instructions == 100000
        return elapsed, result.instructions

    slow, _ = once("instruction")
    fast, _ = once("block")
    assert fast < slow / 3


def test_fpu_lazy_frame_stacks_s0_and_clears_exc_return_bit4():
    core = _Core()
    nvic = Nvic(core, fpu=True, cpuid=0x410FC241)
    core.sregs[0] = 0x3F800000
    core.w32(EXC_SYSTICK * 4, 0x81)
    nvic.fpca = True
    nvic.enter(EXC_SYSTICK, 0x40)
    assert nvic.fault is None
    assert core.regs["lr"] == 0xFFFFFFE9
    assert (core.regs["control"] & 4) == 0
    frame = 0x20001000 - 0x68
    assert core.regs["sp"] == frame
    # Lazy: the slot is reserved and not written yet.
    assert nvic.fpccr & 1
    assert core.r32(frame + 0x20) == 0
    nvic.on_fp_instruction()
    assert (nvic.fpccr & 1) == 0
    assert core.r32(frame + 0x20) == 0x3F800000
    core.sregs[0] = 0x11111111
    nvic.exception_return(0xFFFFFFE9)
    assert nvic.fault is None
    assert core.sregs[0] == 0x3F800000
    assert core.regs["sp"] == 0x20001000
    assert nvic.fpca is True


# The boot image is C. The rest of this file is assembled or built in-process.
_ARM_GCC = shutil.which("arm-none-eabi-gcc")
_ARM_OBJCOPY = shutil.which("arm-none-eabi-objcopy")
requires_arm_gcc = pytest.mark.skipif(
    _ARM_GCC is None or _ARM_OBJCOPY is None,
    reason="arm-none-eabi-gcc is not installed",
)


def _build_boot(tmp: Path) -> bytes:
    if _ARM_GCC is None or _ARM_OBJCOPY is None:
        pytest.skip("arm-none-eabi-gcc is not installed")
    elf = tmp / "boot.elf"
    binary = tmp / "boot.bin"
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
            f"-Wl,-T,{_FW / 'linker.ld'}",
            "-o",
            str(elf),
            str(_FW / "boot.c"),
        ]
    )
    subprocess.check_call([_ARM_OBJCOPY, "-O", "binary", str(elf), str(binary)])
    return binary.read_bytes()


def _boot_machine(execution: str) -> Machine:
    config = parse_config(
        {
            "name": "boot",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "cpu": "cortex-m4f",
            "pins": [{"name": "led", "port": "C", "pin": 13, "level": 1}],
            "run": {
                "execution": execution,
                "timeout_ms": 5000,
                "max_instructions": 2_000_000,
                "halt_on_bkpt": True,
            },
        }
    )
    return Machine(config)


@pytest.mark.parametrize("execution", ["instruction", "block"])
@requires_arm_gcc
def test_firmware_boots_through_clocks_systick_and_fpu(tmp_path: Path, execution: str, caplog):
    image = _build_boot(tmp_path)
    machine = _boot_machine(execution)
    machine.load_image(image)
    caplog.set_level(logging.INFO, logger="rehost.poll")
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == 0xF407C0DE
    flags = machine.read_u32(0x20000004)
    assert flags == 0x1FF, hex(flags)
    assert machine.read_u32(0x20000008) == 0x10076413
    assert machine.read_u32(0x2000000C) == 0x0400
    assert machine.read_u32(0x20000010) == 0x0047494A
    assert machine.read_u32(0x20000014) >= 1
    assert machine.read_u32(0x20000018) == 0x3F800000
    assert machine.read_u32(0x2000001C) == 0x3F800000
    assert machine.read_u32(0x20000020) == 0xFFFFFFE9
    assert machine.read_u32(0x20000024) & 1
    assert machine.read_u32(0x20000028) & 0x3
    assert machine.peripheral("rcc").cpu_hz() == 168_000_000
    assert "spinning on DAC.CR bit 0, satisfied after 8 reads" in caplog.text


def _timer_isr_source() -> str:
    """Thread counts to 8. IRQ 0's handler burns longer than the timer period."""
    lines = [
        ".word 0x20001000",
        ".thumb_word reset",
    ]
    for exc in range(2, 16):
        lines.append(".word 0")
    lines.append(".thumb_word irq")
    lines.append(
        """
        reset:
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            str r1, [r0, #0]
            movw r0, #0
            movt r0, #0x4000
            movs r1, #4
            str r1, [r0, #44]
            movs r1, #1
            str r1, [r0, #12]
            str r1, [r0, #0]
            movs r7, #0
        loop:
            adds r7, #1
            movw r5, #0
            movt r5, #0x2000
            str r7, [r5, #0]
            cmp r7, #8
            bne loop
            bkpt #0
        irq:
            movw r5, #0
            movt r5, #0x2000
            ldr r6, [r5, #4]
            adds r6, #1
            str r6, [r5, #4]
            movw r0, #0
            movt r0, #0x4000
            movs r1, #0
            str r1, [r0, #16]
            movs r6, #40
        burn:
            subs r6, #1
            bne burn
            bx lr
        """
    )
    return "\n".join(lines)


def test_virtual_time_lets_the_thread_run_between_timer_irqs():
    """A timer faster than its ISR must not starve the thread.

    One instruction per virtual microsecond makes a short period wrap
    again before the handler returns. Holding the clock while the handler
    is active leaves a single pending event, and the thread reaches its
    counter. Turning the hold off is the storm.
    """
    from rehost.fixtures.assemble import assemble_image

    source = _timer_isr_source()

    def run(hold: bool | None) -> Machine:
        clock: dict = {
            "virtual_us": True,
            "cpu_hz": 1_000_000,
            "instructions_per_us": 1,
        }
        if hold is not None:
            clock["hold_in_handler"] = hold
        config = parse_config(
            {
                "name": "timer-storm",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                    {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
                    {
                        "name": "tim2",
                        "base": 0x40000000,
                        "size": 0x400,
                        "perms": "rw",
                        "peripheral": "stm32_tim",
                        "config": {"irq": 0, "bits": 16},
                    },
                ],
                "boot": {"mode": "vector", "vector_base": 0},
                "run": {
                    "timeout_ms": 2000,
                    "max_instructions": 2000,
                    "halt_on_bkpt": True,
                    "execution": "instruction",
                },
                "clock": clock,
            }
        )
        machine = Machine(config)
        image, _labels = assemble_image(source)
        machine.load_image(image)
        return machine

    held = run(None)
    held_result = held.run()
    assert held_result.status == "halted", held_result.detail
    assert held.read_u32(0x20000000) == 8
    isrs = held.read_u32(0x20000004)
    assert 1 <= isrs <= 40

    storm = run(False)
    storm_result = storm.run()
    assert storm_result.status == "instruction_limit", storm_result.detail
    assert storm.read_u32(0x20000000) == 0
    assert storm.read_u32(0x20000004) > isrs


def test_instructions_per_us_slows_virtual_timers():
    from rehost.fixtures.assemble import assemble_image

    source = _timer_isr_source()

    def isr_count(per_us: int) -> int:
        config = parse_config(
            {
                "name": "timer-rate",
                "arch": "cortex-m",
                "memory": [
                    {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                    {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
                    {
                        "name": "tim2",
                        "base": 0x40000000,
                        "size": 0x400,
                        "perms": "rw",
                        "peripheral": "stm32_tim",
                        "config": {"irq": 0, "bits": 16},
                    },
                ],
                "boot": {"mode": "vector", "vector_base": 0},
                "run": {
                    "timeout_ms": 2000,
                    "max_instructions": 5000,
                    "halt_on_bkpt": True,
                    "execution": "instruction",
                },
                "clock": {
                    "virtual_us": True,
                    "cpu_hz": 1_000_000,
                    "instructions_per_us": per_us,
                },
            }
        )
        machine = Machine(config)
        image, _labels = assemble_image(source)
        machine.load_image(image)
        result = machine.run()
        assert result.status == "halted", result.detail
        return machine.read_u32(0x20000004)

    fast = isr_count(1)
    slow = isr_count(8)
    assert fast > slow >= 1


def test_otg_fifo_flush_bits_clear_on_write_and_read():
    """GRSTCTL.RXFFLSH and TXFFLSH clear themselves, the same way CSRST does."""
    otg = create_peripheral("stm32_otg", name="otg", base=0x50000000, size=0x400)
    csrst = 1 << 0
    rxfflsh = 1 << 4
    txfflsh = 1 << 5
    ahbidl = 1 << 31
    txfnum = 0x10 << 6
    other = 1 << 11
    assert otg.read(0x10, 4) & ahbidl
    otg.write(0x10, 4, csrst | rxfflsh | txfflsh | txfnum)
    shown = otg.read(0x10, 4)
    assert shown & (csrst | rxfflsh | txfflsh) == 0
    assert shown & ahbidl
    assert shown & txfnum == txfnum
    # A read masks the flush bits even when storage still has them set.
    otg.cells[0x10] = rxfflsh | txfflsh | other
    shown = otg.read(0x10, 4)
    assert shown & (csrst | rxfflsh | txfflsh) == 0
    assert shown & ahbidl
    assert shown & other
    otg.write(0x10, 1, rxfflsh)
    assert otg.read(0x10, 4) & rxfflsh == 0


def test_decode_poll_matches_gcc_ready_bit_loops():
    # ldr r3, [r0]; tst.w r3, #1<<25; beq.n back to the load
    blob = bytes.fromhex("0368 13f0 007f fbd0".replace(" ", ""))
    # The branch target math uses the addresses, so lay the bytes at 0.
    memory = {index: blob[index] for index in range(len(blob))}

    def read_half(addr: int) -> int:
        return memory[addr] | (memory[addr + 1] << 8)

    condition = decode_poll(0, read_half, lambda _index: 0)
    assert condition is not None
    assert condition.kind == "beq"
    assert condition.mask == 1 << 25
    # ldr.w r2, [r3, #imm]; lsls r2, r2, #31; bpl.n back. Tests bit 0.
    shifted = bytes.fromhex("d3f80024d207fbd5")
    memory = {index: shifted[index] for index in range(len(shifted))}
    condition = decode_poll(0, read_half, lambda _index: 0)
    assert condition is not None and condition.kind == "beq" and condition.mask == 1
