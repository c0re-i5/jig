# SPDX-License-Identifier: MIT
"""MMIO access-log codec, config, and one guest run."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.mmio_trace import (
    HEADER_LEN,
    encode_header,
    encode_record,
    parse_trace,
    read_trace,
    split_executions,
)
from tests.helpers import machine_from_asm

# Shared with crates/jig-core/src/mmio_trace.rs.
_WRITE = bytes(
    [
        0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x40,
        0x41, 0x00, 0x00, 0x00,
        0x04, 0x01, 0x00, 0x00,
    ]
)


def test_record_bytes_match_the_schema():
    assert encode_header()[:8] == b"JIGMMIO1"
    assert len(encode_header()) == HEADER_LEN
    assert encode_record(5, 0x20, 0x40000000, 0x41, 4, 1) == _WRITE
    blob = encode_header() + encode_record(0, 0, 0, 1, 0, 2) + _WRITE
    records = parse_trace(blob)
    assert [record.as_dict() for record in records] == [
        {"kind": "mark", "seq": 1},
        {"kind": "write", "insn": 5, "pc": 0x20, "addr": 0x40000000, "value": 0x41, "width": 4},
    ]
    assert split_executions(records) == [records[1:]]


def test_parser_rejects_a_truncated_log():
    with pytest.raises(ValueError, match="shorter than"):
        parse_trace(b"not-a-trace")
    bad = bytearray(encode_header())
    bad[:8] = b"NOPE!!!!"
    with pytest.raises(ValueError, match="JIGMMIO1"):
        parse_trace(bytes(bad))
    with pytest.raises(ValueError, match="multiple"):
        parse_trace(encode_header() + b"\x00\x01")


def test_mmio_trace_config_is_off_unless_it_is_a_path():
    off = parse_config(
        {
            "name": "t",
            "arch": "cortex-m",
            "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
            "run": {"mmio_trace": False},
        }
    )
    assert off.run.mmio_trace is None
    on = parse_config(
        {
            "name": "t",
            "arch": "cortex-m",
            "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
            "run": {"mmio_trace": "trace.mmio"},
        }
    )
    assert on.run.mmio_trace == "trace.mmio"
    with pytest.raises(ConfigError, match="mmio_trace"):
        parse_config(
            {
                "name": "t",
                "arch": "cortex-m",
                "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
                "run": {"mmio_trace": True},
            }
        )


def test_run_records_uart_gpio_and_systick(tmp_path):
    path = tmp_path / "run.mmio"
    machine = machine_from_asm(
        """
        movw r0, #0
        movt r0, #0x4000
        movs r1, #0x41
    store:
        str r1, [r0, #0]
        ldr r2, [r0, #4]
        movw r4, #0x1000
        movt r4, #0x4000
        movs r3, #1
        str r3, [r4, #0]
        movw r5, #0xe010
        movt r5, #0xe000
        ldr r6, [r5, #8]
        bkpt #0
        """,
        regions=_PERIPHS,
        run={"timeout_ms": 1000, "max_instructions": 1000, "mmio_trace": str(path)},
    )
    result = machine.run()
    assert result.status == "halted"
    assert bytes(machine.peripheral("uart0").tx) == b"A"
    records = read_trace(path)
    accesses = split_executions(records)[0]
    assert records[0].as_dict() == {"kind": "mark", "seq": 1}
    assert accesses
    assert all(item.insn <= nxt.insn for item, nxt in zip(accesses, accesses[1:]))
    writes = [item for item in accesses if item.is_write and item.address == 0x40000000]
    assert writes[0].value == 0x41
    assert writes[0].width == 4
    assert writes[0].pc == machine.labels["store"]
    assert any(item.address == 0x40001000 and item.is_write and item.value == 1 for item in accesses)
    assert any(item.address == 0xE000E018 and not item.is_write for item in accesses)
    assert all(item.pc != 0 for item in accesses)


_PERIPHS = [
    {
        "name": "uart0",
        "base": 0x40000000,
        "size": 0x100,
        "perms": "rw",
        "peripheral": "uart",
        "config": {"data_offset": 0, "status_offset": 4, "tx_empty_mask": 0x80},
    },
    {
        "name": "gpioa",
        "base": 0x40001000,
        "size": 0x100,
        "perms": "rw",
        "peripheral": "gpio",
        "config": {"odr_offset": 0},
    },
    {"name": "systick", "base": 0xE000E010, "size": 0x10, "perms": "rw", "peripheral": "systick"},
]


def test_fixture_trace_flag_round_trips_on_the_cli(tmp_path, capsys):
    from rehost.cli import main

    path = tmp_path / "cli.mmio"
    code = main(["run", "--fixture", "uart-gpio", "--mmio-trace", str(path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "status: halted" in out
    accesses = split_executions(read_trace(path))[0]
    assert any(item.address == 0x40000000 and item.value == 0x41 and item.is_write for item in accesses)
