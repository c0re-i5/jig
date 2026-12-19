# SPDX-License-Identifier: MIT
"""Machine-file parsing: YAML, TOML, overlaps, and rejected fields."""

from __future__ import annotations

from pathlib import Path

import pytest

from rehost.config import load_config, parse_config
from rehost.errors import ConfigError
from rehost.memory import PERM_EXEC, PERM_READ, PERM_WRITE, pages_touched, parse_perms


def _minimal(**overrides):
    data = {
        "name": "demo",
        "arch": "cortex-m",
        "memory": [
            {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
            {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
        ],
    }
    data.update(overrides)
    return data


def test_yaml_hex_and_toml_round_trip(tmp_path: Path):
    yaml_path = tmp_path / "machine.yaml"
    yaml_path.write_text(
        """
        name: demo
        arch: cortex-m
        memory:
          - {name: flash, base: 0x00000000, size: 0x1000, perms: rx}
          - {name: sram, base: 0x20000000, size: 0x1000, perms: rw}
        """,
        encoding="utf-8",
    )
    toml_path = tmp_path / "machine.toml"
    toml_path.write_text(
        """
        name = "demo"
        arch = "cortex-m"
        [[memory]]
        name = "flash"
        base = 0x0
        size = 0x1000
        perms = "rx"
        [[memory]]
        name = "sram"
        base = 0x20000000
        size = 0x1000
        perms = "rw"
        """,
        encoding="utf-8",
    )
    from_yaml = load_config(yaml_path)
    from_toml = load_config(toml_path)
    assert [(r.name, r.base, r.size) for r in from_yaml.memory] == [
        (r.name, r.base, r.size) for r in from_toml.memory
    ]
    assert from_yaml.memory[1].base == 0x20000000
    assert from_yaml.memory[0].save is False
    assert from_yaml.memory[1].save is True


def test_overlap_unknown_field_and_big_endian_are_rejected():
    with pytest.raises(ConfigError, match="overlap"):
        parse_config(
            _minimal(
                memory=[
                    {"name": "a", "base": 0, "size": 0x2000, "perms": "rw"},
                    {"name": "b", "base": 0x1000, "size": 0x1000, "perms": "rw"},
                ]
            )
        )
    with pytest.raises(ConfigError, match="unknown machine field"):
        parse_config(_minimal(firmware="image.bin"))
    with pytest.raises(ConfigError, match="little-endian"):
        parse_config(_minimal(endian="big"))


def test_halt_on_reset_and_max_resets_parse():
    configured = parse_config(_minimal(run={"halt_on_reset": True, "max_resets": 2}))
    assert configured.run.halt_on_reset is True
    assert configured.run.max_resets == 2
    default = parse_config(_minimal())
    assert default.run.halt_on_reset is False
    assert default.run.max_resets == 8
    with pytest.raises(ConfigError, match="max_resets"):
        parse_config(_minimal(run={"max_resets": -1}))
    with pytest.raises(ConfigError, match="halt_on_reset"):
        parse_config(_minimal(run={"halt_on_reset": "yes"}))


def test_permission_flags_and_page_span():
    assert parse_perms("rx") == PERM_READ | PERM_EXEC
    assert parse_perms("rw") == PERM_READ | PERM_WRITE
    with pytest.raises(ConfigError):
        parse_perms("rwq")
    # SysTick's 16-byte window sits inside one page and is not page-aligned.
    assert pages_touched(0xE000E010, 0x10) == [0xE000E000]
    assert pages_touched(0, 0x1001) == [0, 0x1000]


def test_save_requires_a_writable_region():
    with pytest.raises(ConfigError, match="not writable"):
        parse_config(
            _minimal(
                memory=[
                    {
                        "name": "flash",
                        "base": 0,
                        "size": 0x1000,
                        "perms": "rx",
                        "save": True,
                    }
                ]
            )
        )


def test_entry_boot_requires_sp_and_entry():
    with pytest.raises(ConfigError, match="boot.sp"):
        parse_config(_minimal(boot={"mode": "entry"}))


def test_unlimited_run_is_rejected():
    with pytest.raises(ConfigError, match="cannot hang"):
        parse_config(_minimal(run={"timeout_ms": 0, "max_instructions": 0}))


def _uart_region():
    return {
        "name": "uart0",
        "base": 0x40000000,
        "size": 0x100,
        "perms": "rw",
        "peripheral": "uart",
        "config": {"data_offset": 0, "status_offset": 4},
    }


def test_uart_fuzz_mode_and_banner_checkpoint():
    config = parse_config(
        _minimal(
            memory=[
                {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
                {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
                _uart_region(),
            ],
            fuzz={
                "mode": "uart",
                "uart": {"name": "uart0", "max_size": 32},
                "checkpoint": {
                    "mode": "banner",
                    "idle_instructions": 8,
                    "contains": "Grbl",
                    "max_instructions": 1000,
                },
                "exec": {"max_instructions": 100, "timeout_ms": 50},
            },
        )
    )
    assert config.fuzz is not None
    assert config.fuzz.mode == "uart"
    assert config.fuzz.hang_on_limit is False
    assert config.fuzz.protocol is None
    assert config.fuzz.checkpoint.contains == "Grbl"
    assert config.fuzz.exec.max_instructions == 100
    buffer = parse_config(
        _minimal(
            fuzz={
                "mode": "buffer",
                "buffer": {"address": 0x20000000, "max_size": 4},
            }
        )
    )
    assert buffer.fuzz is not None and buffer.fuzz.hang_on_limit is True
    with pytest.raises(ConfigError, match="idle_instructions"):
        parse_config(
            _minimal(
                fuzz={
                    "mode": "uart",
                    "uart": {"max_size": 4},
                    "checkpoint": {"mode": "banner"},
                }
            )
        )
    with pytest.raises(ConfigError, match="does not use fuzz.buffer"):
        parse_config(
            _minimal(
                fuzz={
                    "mode": "uart",
                    "uart": {"max_size": 4},
                    "buffer": {"address": 0x20000000, "max_size": 4},
                }
            )
        )


def _checkpoint_config(checkpoint, *, mode="buffer"):
    fuzz: dict = {"mode": mode, "checkpoint": checkpoint}
    overrides: dict = {}
    if mode == "buffer":
        fuzz["buffer"] = {"address": 0x20000000, "max_size": 4}
    elif mode == "uart":
        fuzz["uart"] = {"name": "uart0", "max_size": 8}
        overrides["memory"] = [
            {"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"},
            {"name": "sram", "base": 0x20000000, "size": 0x1000, "perms": "rw"},
            _uart_region(),
        ]
    elif mode != "mmio":
        raise AssertionError(mode)
    return parse_config(_minimal(fuzz=fuzz, **overrides))


def test_instructions_checkpoint_accepts_a_count_for_every_sink():
    """``instructions`` is the retired count, like ``--serial-after``.

    ``max_instructions`` stays the banner warmup cap. A silent target uses
    the count on a uart, buffer, or mmio sink.
    """
    counted = _checkpoint_config({"mode": "instructions", "instructions": 12})
    assert counted.fuzz is not None
    assert counted.fuzz.checkpoint.mode == "instructions"
    assert counted.fuzz.checkpoint.instructions == 12
    assert counted.fuzz.checkpoint.max_instructions is None
    assert counted.fuzz.checkpoint.idle_instructions is None
    assert counted.fuzz.checkpoint.contains is None

    hex_count = _checkpoint_config({"mode": "instructions", "instructions": "0x20"}, mode="mmio")
    assert hex_count.fuzz is not None
    assert hex_count.fuzz.checkpoint.instructions == 32

    uart = _checkpoint_config({"mode": "instructions", "instructions": 40}, mode="uart")
    assert uart.fuzz is not None
    assert uart.fuzz.mode == "uart"
    assert uart.fuzz.checkpoint.instructions == 40


@pytest.mark.parametrize(
    ("checkpoint", "mode", "match"),
    [
        ({"mode": "instructions"}, "buffer", "requires instructions"),
        ({"mode": "instructions", "instructions": None}, "buffer", "requires instructions"),
        ({"mode": "instructions", "instructions": 0}, "buffer", "must be >= 1"),
        ({"mode": "instructions", "instructions": -4}, "buffer", "must be >= 1"),
        ({"mode": "instructions", "instructions": "nope"}, "buffer", "not an integer"),
        ({"mode": "instructions", "instructions": True}, "buffer", "must be an integer"),
        (
            {"mode": "instructions", "instructions": 8, "idle_instructions": 4},
            "buffer",
            "does not use idle_instructions",
        ),
        (
            {"mode": "instructions", "instructions": 8, "max_instructions": 16},
            "buffer",
            "does not use max_instructions",
        ),
        (
            {"mode": "instructions", "instructions": 8, "contains": "boot"},
            "buffer",
            "requires mode banner",
        ),
        ({"mode": "instruction", "instructions": 8}, "buffer", "boot', 'banner', or 'instructions'"),
        ({"mode": "boot", "instructions": 8}, "buffer", "does not use instructions"),
        (
            {"mode": "banner", "idle_instructions": 4, "instructions": 8},
            "uart",
            "does not use instructions",
        ),
    ],
)
def test_instructions_checkpoint_rejects_missing_and_foreign_keys(checkpoint, mode, match):
    with pytest.raises(ConfigError, match=match):
        _checkpoint_config(checkpoint, mode=mode)


def test_fuzz_protocol_accepts_the_framing_modes():
    config = parse_config(
        _minimal(
            fuzz={
                "mode": "uart",
                "uart": {"max_size": 8},
                "protocol": "modbus-rtu",
            }
        )
    )
    assert config.fuzz is not None and config.fuzz.protocol == "modbus-rtu"
    with pytest.raises(ConfigError, match="fuzz.protocol"):
        parse_config(
            _minimal(
                fuzz={
                    "mode": "uart",
                    "uart": {"max_size": 8},
                    "protocol": "ethernet",
                }
            )
        )


def test_usb_cdc_fuzz_mode_names_a_device():
    config = parse_config(
        {
            "name": "cdc",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "fuzz": {
                "mode": "usb_cdc",
                "peripheral": "otg_hs",
                "usb_cdc": {"max_size": 32, "newline": True},
            },
            "devices": [
                {"name": "console", "kind": "usb_cdc", "peripheral": "otg_fs"},
                {"name": "late", "kind": "usb_cdc", "peripheral": "otg_hs", "connect_after_us": 0},
            ],
        }
    )
    assert config.fuzz is not None
    assert config.fuzz.mode == "usb_cdc"
    assert config.fuzz.peripheral == "otg_hs"
    assert config.fuzz.usb_max == 32
    assert config.fuzz.usb_newline is True
    assert config.fuzz.hang_on_limit is False
    first = parse_config(
        {
            "name": "cdc",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "fuzz": {"mode": "usb_cdc"},
            "devices": [
                {"name": "console", "kind": "usb_cdc", "peripheral": "otg_fs"},
            ],
        }
    )
    assert first.fuzz is not None
    assert first.fuzz.peripheral is None
    assert first.fuzz.usb_max == 4096
    assert first.fuzz.usb_newline is False
    with pytest.raises(ConfigError, match="kind usb_cdc"):
        parse_config(
            {
                "name": "bare",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "fuzz": {"mode": "usb_cdc"},
            }
        )
    with pytest.raises(ConfigError, match="does not match a usb_cdc device"):
        parse_config(
            {
                "name": "cdc",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "fuzz": {"mode": "usb_cdc", "peripheral": "nope"},
                "devices": [
                    {"name": "console", "kind": "usb_cdc", "peripheral": "otg_fs"},
                ],
            }
        )


def test_i2c_and_spi_fuzz_modes_target_generic_bus_devices():
    i2c = parse_config(
        {
            "name": "bus",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "fuzz": {
                "mode": "i2c",
                "i2c": {"name": "probe", "max_size": 32, "fallback": 0x11},
            },
            "devices": [
                {"name": "other", "kind": "i2c", "peripheral": "i2c1", "address": 0x50},
                {"name": "probe", "kind": "i2c", "peripheral": "i2c1", "address": 0x68},
            ],
        }
    )
    assert i2c.fuzz is not None
    assert i2c.fuzz.mode == "i2c"
    assert i2c.fuzz.bus_name == "probe"
    assert i2c.fuzz.bus_max == 32
    assert i2c.fuzz.bus_fallback == 0x11
    assert i2c.fuzz.hang_on_limit is False

    spi = parse_config(
        {
            "name": "bus",
            "arch": "cortex-m",
            "chip": "stm32f407",
            "fuzz": {"mode": "spi"},
            "devices": [
                {"name": "bus", "kind": "spi", "peripheral": "spi1", "miso": 0x5A},
            ],
        }
    )
    assert spi.fuzz is not None
    assert spi.fuzz.mode == "spi"
    assert spi.fuzz.bus_max == 4096
    assert spi.fuzz.bus_fallback is None
    assert spi.fuzz.hang_on_limit is False

    with pytest.raises(ConfigError, match="kind i2c"):
        parse_config(
            {
                "name": "bare",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "fuzz": {"mode": "i2c"},
            }
        )
    with pytest.raises(ConfigError, match="does not match a spi device"):
        parse_config(
            {
                "name": "bus",
                "arch": "cortex-m",
                "chip": "stm32f407",
                "fuzz": {"mode": "spi", "spi": {"name": "nope"}},
                "devices": [
                    {"name": "bus", "kind": "spi", "peripheral": "spi1"},
                ],
            }
        )
    with pytest.raises(ConfigError, match="does not use fuzz.i2c"):
        parse_config(
            {
                "name": "bus",
                "arch": "cortex-m",
                "chip": "stm32f103",
                "fuzz": {
                    "mode": "uart",
                    "uart": {"max_size": 4},
                    "i2c": {"max_size": 4},
                },
            }
        )
