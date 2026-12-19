# SPDX-License-Identifier: MIT
"""STM32/GD32 boot-from-flash alias at 0x00000000.

Chip profiles that place flash at 0x08000000 mirror it at address 0, read-only
and executable, for the real flash size. Fixtures that already map flash at 0,
and a board that sets chip_config.flash_alias false, stay unmapped there.
The same bytes and the same fault are checked with JIG_RUST_CORE on and off.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from rehost.config import parse_config
from rehost.errors import MachineError
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine
from rehost.memory import STM32_FLASH, STM32_PERIPH, STM32_SRAM, boot_flash_alias

_CORE_SO = Path(__file__).resolve().parents[1] / "target" / "release" / "libjig_core.so"


def _chip(name: str, **chip_config):
    body = {"name": "alias", "arch": "cortex-m", "chip": name}
    if chip_config:
        body["chip_config"] = chip_config
    return parse_config(body)


def test_boot_alias_respects_flash_size_and_the_sram_ceiling():
    assert boot_flash_alias(STM32_FLASH, 256 * 1024, [(STM32_FLASH, 256 * 1024)]) == (0, 256 * 1024)
    base, size = boot_flash_alias(STM32_FLASH, 0x30000000, [])
    assert (base, size) == (0, STM32_FLASH)
    assert base + size <= STM32_SRAM
    assert base + size <= STM32_PERIPH
    assert boot_flash_alias(0, 0x1000, []) is None
    assert boot_flash_alias(STM32_FLASH, 64 * 1024, [(0, 0x1000)]) is None
    assert boot_flash_alias(STM32_FLASH, 64 * 1024, [(0x1000, 0x1000)]) == (0, 0x1000)


def test_chip_profiles_mirror_flash_and_a_flag_or_a_zero_based_map_does_not():
    for name, flash_kb in (("stm32f103", 256), ("gd32f103", 256), ("stm32f103c8", 64), ("stm32f407", 1024), ("stm32l152", 512)):
        config = _chip(name)
        alias = next(region for region in config.memory if region.name == "flash_alias")
        flash = next(region for region in config.memory if region.name == "flash")
        assert alias.base == 0
        assert alias.size == flash.size == flash_kb * 1024
        assert alias.perms == flash.perms
        assert "w" not in alias.perms
        assert alias.base + alias.size <= 0x08000000
        assert alias.base + alias.size <= 0x20000000
    off = _chip("gd32f103", flash_alias=False, flash_kb=32)
    assert all(region.name != "flash_alias" for region in off.memory)
    explicit = parse_config(
        {
            "name": "hand",
            "arch": "cortex-m",
            "memory": [
                {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
            ],
        }
    )
    assert all(region.name != "flash_alias" for region in explicit.memory)


_COMPARE = """
        .word 0x20002000
        .thumb_word reset
reset:
        movw r0, #0
        movt r0, #0x0800
        ldr r1, [r0, #0]
        movs r2, #0
        ldr r3, [r2, #0]
        cmp r1, r3
        bne bad
        movs r0, #1
        bkpt #0
bad:
        movs r0, #0
        bkpt #0
"""

_STORE = """
        .word 0x20002000
        .thumb_word reset
reset:
        movs r0, #0
        movs r1, #1
        str r1, [r0, #0]
        bkpt #0
"""


def _run(monkeypatch, source: str, *, rust: bool, flash_alias: bool):
    if rust and not _CORE_SO.is_file():
        pytest.skip("rust core did not build")
    monkeypatch.setenv("JIG_RUST_CORE", "1" if rust else "0")
    monkeypatch.setenv("JIG_NATIVE_BLOCK", "1")
    image, _labels = assemble_image(source, base=0x08000000)
    config = parse_config(
        {
            "name": "alias-run",
            "arch": "cortex-m",
            "chip": "stm32f103",
            "chip_config": {"flash_kb": 16, "sram_kb": 8, "flash_alias": flash_alias},
            "boot": {"mode": "vector", "vector_base": 0x08000000},
            "unmapped": {"action": "fault", "read_default": 0, "log": False},
            "run": {
                "execution": "block",
                "block_rejoin": True,
                "timeout_ms": 1000,
                "max_instructions": 64,
                "halt_on_bkpt": True,
            },
        }
    )
    machine = Machine(config)
    machine.load_image(image, base=0x08000000)
    return machine


@pytest.mark.parametrize("rust", [False, True])
def test_alias_reads_match_and_a_null_store_is_protected(monkeypatch, rust):
    machine = _run(monkeypatch, _COMPARE, rust=rust, flash_alias=True)
    assert machine.read_memory(0, 16) == machine.read_memory(0x08000000, 16)
    with pytest.raises(MachineError):
        machine.read_memory(16 * 1024, 4)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.backend.read_register("r0") == 1

    denied = _run(monkeypatch, _STORE, rust=rust, flash_alias=True)
    stopped = denied.run()
    assert stopped.status == "fault"
    assert stopped.detail.startswith("prot write")
    assert "0x0" in stopped.detail

    plain = _run(monkeypatch, _STORE, rust=rust, flash_alias=False)
    missing = plain.run()
    assert missing.status == "fault"
    assert "unmapped" in missing.detail
