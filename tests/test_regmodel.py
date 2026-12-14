# SPDX-License-Identifier: MIT
"""Access-pattern register model: labels, restore search, and the eval report."""

from __future__ import annotations

import json

import pytest

from rehost.config import parse_config
from rehost.coverage import MAP_SIZE
from rehost.errors import ConfigError
from rehost.fixtures.assemble import assemble
from rehost.machine import Machine
from rehost.mmio_trace import MmioAccess, encode_header, encode_record
from rehost.fixtures.assemble import assemble_image
from rehost.fuzz import PersistentHarness
from rehost.regmodel import (
    DATA_STREAM,
    LABELED_CLASSES,
    SCHEMA,
    CacheEntry,
    RegisterModel,
    RegStats,
    blank_peripheral_map,
    classify_one,
    classify_trace,
    code_reader_from_blob,
    consumer_kind,
    judge_run,
    load_model,
    model_from_dict,
    save_model,
)
from rehost.result import STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT
from tests.helpers import machine_from_asm

_MMIO = {
    "name": "mmio",
    "base": 0x40000000,
    "size": 0x100,
    "perms": "rw",
    "peripheral": "inferred",
}


def _access(op: int, pc: int, addr: int, value: int = 0, width: int = 4, insn: int = 1) -> MmioAccess:
    return MmioAccess(insn=insn, pc=pc, address=addr, value=value, width=width, op=op)


def _trace(*records: MmioAccess) -> bytes:
    blob = bytearray(encode_header())
    for record in records:
        blob += encode_record(record.insn, record.pc, record.address, record.value, record.width, record.op)
    return bytes(blob)


class _Result:
    def __init__(self, status, detail="", recent=()):
        self.status = status
        self.detail = detail
        self.recent_pcs = recent


def test_write_only_is_control_and_readback_stays_control():
    assert classify_one(RegStats(writes=2, first="write")) == "control"
    stats = RegStats(reads=2, writes=1, readbacks=2, first="write")
    assert classify_one(stats) == "control"


def test_branch_read_is_status_and_buffer_read_is_data():
    polled = RegStats(reads=8, branch_sites=1, read_pcs={0x10})
    assert classify_one(polled) == "status"
    drained = RegStats(reads=4, buffer_sites=1, branch_sites=0, read_pcs={0x20})
    assert classify_one(drained) == "data"


def test_hybrid_when_a_write_and_a_branch_share_the_register():
    stats = RegStats(reads=6, writes=1, branch_sites=1, read_pcs={0x30})
    assert classify_one(stats) == "hybrid"


def test_consumer_walk_sees_a_branch_and_a_store():
    image = assemble(
        """
        .thumb
        .syntax unified
status:
        ldr  r1, [r0, #4]
        movs r2, #2
        ands r1, r2
        beq  status
        ldr  r1, [r0, #8]
        str  r1, [r4, #0]
        ldr  r1, [r0, #0x40]
        movs r1, #0
        """,
        base=0,
    )
    reader = code_reader_from_blob(image, 0)
    # Labels are not returned by assemble(); the image starts at status.
    assert consumer_kind(0, reader) == "branch"
    # The data load is the instruction after the four-instruction poll.
    assert consumer_kind(8, reader) == "buffer"
    assert consumer_kind(12, reader) is None


def test_array_stride_is_tagged_on_three_control_words():
    records = [
        _access(1, 0x10, 0x40000030, 1, insn=1),
        _access(1, 0x14, 0x40000034, 1, insn=2),
        _access(1, 0x18, 0x40000038, 1, insn=3),
    ]
    model = classify_trace(records, arch="cortex-m")
    assert model.class_of(0x40000030) == "control"
    layout, stride, group = model._layout[0x40000030]
    assert layout == "array"
    assert stride == 4
    assert group == 0x40000030
    assert model._layout[0x40000038][0] == "array"


def test_model_file_round_trip(tmp_path):
    records = [_access(1, 0x10, 0x40000000, 0x11, insn=1)]
    model = classify_trace(records, source={"trace": "mem"})
    model._cache[(0x10, 0x40000000, 0)] = CacheEntry(
        pc=0x10, context=0, value=0, edges=1, valid=False, status=STATUS_LIMIT
    )
    path = tmp_path / "model.yaml"
    save_model(model, path)
    loaded = load_model(path)
    assert loaded.to_dict()["schema"] == SCHEMA
    assert loaded.class_of(0x40000000) == "control"
    text = path.read_text(encoding="utf-8")
    assert "0x40000000" in text
    bad = tmp_path / "bad.json"
    bad.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="schema"):
        load_model(bad)
    with pytest.raises(ConfigError, match="class"):
        model_from_dict(
            {"schema": SCHEMA, "registers": [{"address": "0x1", "class": "nope"}]}
        )


def test_judge_names_unmapped_fault_and_a_spin_on_the_site():
    fault = _Result(STATUS_FAULT, "unmapped read at 0x60000000 size 4")
    valid, reasons = judge_run(fault, site_pc=0x10)
    assert valid is False
    assert "unmapped" in reasons
    assert "fault" in reasons
    loop = (0x10, 0x12, 0x14, 0x16, 0x10, 0x12, 0x14, 0x16)
    spinning = _Result(STATUS_LIMIT, "stopped after 800 instructions", loop)
    assert judge_run(spinning, site_pc=0x10)[1] == ("spin",)
    # A later loop does not make the earlier site invalid.
    later = (0x40, 0x42, 0x44, 0x46, 0x40, 0x42, 0x44, 0x46)
    escaped = _Result(STATUS_LIMIT, "stopped after 800 instructions", later)
    assert judge_run(escaped, site_pc=0x10)[0] is True
    halt = _Result(STATUS_HALTED, "bkpt", (0x20, 0x22, 0x24, 0x26, 0x28, 0x2A, 0x2C, 0x2E))
    assert judge_run(halt, site_pc=0x10)[0] is True


def test_config_accepts_a_regmodel_path_and_rejects_a_bool():
    on = parse_config(
        {
            "name": "t",
            "arch": "cortex-m",
            "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
            "run": {"regmodel": "model.yaml", "regmodel_online": False},
        }
    )
    assert on.run.regmodel == "model.yaml"
    assert on.run.regmodel_online is False
    off = parse_config(
        {
            "name": "t",
            "arch": "cortex-m",
            "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
            "run": {"regmodel": False},
        }
    )
    assert off.run.regmodel is None
    with pytest.raises(ConfigError, match="regmodel"):
        parse_config(
            {
                "name": "t",
                "arch": "cortex-m",
                "memory": [{"name": "flash", "base": 0, "size": 0x1000, "perms": "rx"}],
                "run": {"regmodel": True},
            }
        )


def test_blank_map_keeps_bitband_and_drops_plugin_config():
    raw = {
        "memory": [
            {"name": "uart0", "base": 0x40000000, "peripheral": "uart", "config": {"data_offset": 0}},
            {"name": "alias", "base": 0x42000000, "peripheral": "bitband", "config": {"target": 0x40000000}},
        ]
    }
    blank = blank_peripheral_map(raw)
    assert blank["memory"][0]["peripheral"] == "inferred"
    assert "config" not in blank["memory"][0]
    assert blank["memory"][1]["peripheral"] == "bitband"
    assert raw["memory"][0]["peripheral"] == "uart"


def test_control_readback_and_data_hook_and_restore():
    machine = machine_from_asm(
        """
        .thumb
        .syntax unified
        movw r0, #0
        movt r0, #0x4000
        movs r1, #0x11
        str  r1, [r0, #0]
        ldr  r2, [r0, #0]
        ldr  r3, [r0, #4]
        movw r4, #0
        movt r4, #0x2000
        str  r3, [r4, #0]
        bkpt #0
        """,
        regions=[_MMIO],
        run={"max_instructions": 100},
    )
    model = machine._regmodel
    assert model is not None
    seen = []

    def hook(pc, address, size):
        seen.append((pc, address, size))
        return 0x41

    model.set_data_hook(hook)
    model._class[0x40000004] = "data"
    result = machine.run()
    assert result.status == STATUS_HALTED
    assert result.registers["r2"] == 0x11
    assert machine.read_u32(0x20000000) == 0x41
    assert seen and seen[0][1] == 0x40000004
    assert model.class_of(0x40000000) == "control"
    plugin = machine.peripheral("mmio")
    snap = machine.snapshot()
    plugin.cells[0x40000000] = 0
    model._cache[(0x20, 0x40000004, 1)] = CacheEntry(
        pc=0x20, context=1, value=0x41, edges=3, valid=True, status=STATUS_HALTED
    )
    machine.restore(snap)
    assert plugin.cells[0x40000000] == 0x11
    assert model.lookup(0x20, 0x40000004, 1) == 0x41


def test_search_turns_the_labeled_poll_into_a_halt():
    from rehost.regeval import _labeled_report, labeled_search_improved

    report = _labeled_report()
    assert report["classifier"]["accuracy"] == 1.0
    assert report["classifier"]["correct"] == len(LABELED_CLASSES)
    by_addr = {row["address"]: row for row in report["classifier"]["rows"]}
    assert by_addr["0x40000008"]["layout"] == "fifo"
    assert by_addr["0x40000030"]["layout"] == "array"
    assert by_addr["0x40000030"]["stride"] == 4
    assert labeled_search_improved(report)
    assert report["search"]["after"]["edges"] > 0
    assert report["search"]["after"]["edges"] <= MAP_SIZE
    hook = report["data_hook"]
    assert hook["stream"] == DATA_STREAM
    assert hook["hand"]["status"] == STATUS_HALTED
    assert hook["inferred"]["status"] == STATUS_HALTED
    assert hook["same_status"] is True
    assert hook["beats_hand"] is True
    assert hook["edge_delta"] > 0
    assert hook["inferred"]["data_reads"] > 0


def test_uart_gpio_inferred_matches_the_hand_model_edges():
    from rehost.regeval import _fixture_report

    row = _fixture_report("uart-gpio")
    assert row["hand"]["status"] == STATUS_HALTED
    assert row["inferred"]["status"] == STATUS_HALTED
    assert row["same_status"] is True
    assert row["edge_delta"] == 0
    assert row["hand"]["edges"] > 0
    assert row["input_probe"]["same_status"] is True
    assert row["input_probe"]["edge_delta"] == 0


def test_cli_classify_search_and_eval(tmp_path):
    from rehost.cli import main

    trace = tmp_path / "t.mmio"
    trace.write_bytes(_trace(_access(1, 0x8, 0x40001000, 1, insn=2)))
    model_path = tmp_path / "m.yaml"
    code = main(
        [
            "model",
            "classify",
            "--mmio-trace",
            str(trace),
            "--out",
            str(model_path),
        ]
    )
    assert code == 0
    loaded = load_model(model_path)
    assert loaded.class_of(0x40001000) == "control"

    searched = tmp_path / "searched.yaml"
    code = main(
        [
            "model",
            "search",
            "--fixture",
            "uart-gpio",
            "--blank-peripherals",
            "--rounds",
            "2",
            "--out",
            str(searched),
        ]
    )
    assert code == 0, searched
    assert load_model(searched).to_dict()["schema"] == SCHEMA

    report_path = tmp_path / "eval.json"
    code = main(["model", "eval", "--out", str(report_path), "--fixture", "fuzz-echo"])
    assert code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["schema"] == "jig.regmodel.eval.v1"
    assert report["classifier"]["accuracy"] == 1.0
    assert report["search"]["before"]["status"] == STATUS_LIMIT
    assert report["search"]["after"]["status"] == STATUS_HALTED
    assert report["fixtures"][0]["name"] == "fuzz-echo"
    assert report["fixtures"][0]["same_status"] is True
    assert report["fixtures"][0]["edge_delta"] == 0
    assert report["fixtures"][0]["input_probe"]["edge_delta"] == 0
    assert report["data_hook"]["beats_hand"] is True
    assert report["data_hook"]["edge_delta"] > 0


def test_consumer_walk_follows_one_move():
    image, labels = assemble_image(
        """
        .thumb
        .syntax unified
branch:
        ldr  r1, [r0, #0]
        mov  r2, r1
        cmp  r2, #1
        beq  branch
copied:
        ldr  r1, [r0, #4]
        mov  r3, r1
        str  r3, [r4, #0]
second:
        ldr  r1, [r0, #8]
        mov  r2, r1
        mov  r3, r2
        cmp  r3, #1
        beq  branch
kept:
        ldr  r1, [r0, #12]
        mov  r2, r1
        movs r1, #0
        cmp  r2, #1
        beq  branch
        """
    )
    reader = code_reader_from_blob(image, 0)
    assert consumer_kind(labels["branch"], reader) == "branch"
    assert consumer_kind(labels["copied"], reader) == "buffer"
    assert consumer_kind(labels["second"], reader) is None
    assert consumer_kind(labels["kept"], reader) == "branch"


def test_consumer_walk_follows_a_flag_setting_copy():
    # ldr r1, [r0, #0]; movs r2, r1; beq .
    halves = {0: 0x6801, 2: 0x000A, 4: 0xD0FE}

    def read(addr: int) -> int:
        if addr not in halves:
            raise ValueError(addr)
        return halves[addr]

    assert consumer_kind(0, read) == "branch"


def test_per_register_stream_is_little_endian_and_rewinds():
    model = RegisterModel(online=False)
    model._class[0x40000008] = "data"
    model._class[0x4000000C] = "data"
    model._class[0x40000004] = "status"
    model.attach_input(bytes.fromhex("1122334455667788"))
    model.note_pc(0x10)
    assert model.on_read(0x40000008, 4, {}) == 0x44332211
    model.note_pc(0x14)
    assert model.on_read(0x4000000C, 2, {}) == 0x2211
    model.note_pc(0x18)
    assert model.on_read(0x40000008, 4, {}) == 0x88776655
    model.note_pc(0x1C)
    assert model.on_read(0x40000008, 4, {}) == 0
    cursor = model.data._cursors[0x40000008]
    model.note_pc(0x20)
    assert model.on_read(0x40000004, 4, {}) == 0
    assert model.data._cursors[0x40000008] == cursor
    model.begin_execution()
    model.note_pc(0x10)
    assert model.on_read(0x40000008, 4, {}) == 0x44332211


def test_custom_hook_replaces_the_stream_and_a_missing_input_is_zero():
    model = RegisterModel(online=False)
    model._class[0x40000008] = "data"
    model.note_pc(0x10)
    assert model.on_read(0x40000008, 4, {}) == 0
    model.attach_input(b"\x01\x02\x03\x04")
    model.set_data_hook(lambda pc, address, size: 0x41)
    model.note_pc(0x10)
    assert model.on_read(0x40000008, 4, {}) == 0x41
    model.set_data_hook(None)
    model.begin_execution()
    model.note_pc(0x10)
    assert model.on_read(0x40000008, 4, {}) == 0x04030201


def test_poll_cap_survives_a_reload(tmp_path):
    model = RegisterModel(online=True)
    for _ in range(40):
        model.note_pc(0x10)
        model.on_read(0x40000004, 4, {})
    assert model.stats[0x40000004].reads == 32
    path = tmp_path / "cap.yaml"
    save_model(model, path)
    loaded = load_model(path)
    assert loaded.to_dict()["schema"] == SCHEMA
    assert loaded.to_dict()["data_stream"]["kind"] == DATA_STREAM
    assert loaded.stats[0x40000004].reads == 32
    assert 0x10 in loaded.stats[0x40000004].read_pcs
    loaded.note_pc(0x10)
    loaded.on_read(0x40000004, 4, {})
    assert loaded.stats[0x40000004].reads == 32


def test_fuzz_input_accumulates_online_and_freezes_offline():
    machine = machine_from_asm(
        """
        .thumb
        .syntax unified
        movw r4, #0
        movt r4, #0x2000
        movw r0, #0
        movt r0, #0x4000
        ldr  r1, [r0, #8]
        mov  r2, r1
        str  r2, [r4, #0]
        ldr  r1, [r0, #8]
        mov  r2, r1
        str  r2, [r4, #4]
        ldr  r1, [r0, #12]
        str  r1, [r4, #8]
        bkpt #0
        """,
        regions=[_MMIO],
        fuzz={"mode": "buffer", "buffer": {"address": 0x20000400, "max_size": 16}},
    )
    model = machine._regmodel
    assert model is not None
    harness = PersistentHarness(machine)
    first = (0x11111111).to_bytes(4, "little") + (0x22222222).to_bytes(4, "little")
    result = harness.exec_one(first)
    assert result.status == STATUS_HALTED
    assert machine.read_u32(0x20000000) == 0x11111111
    assert machine.read_u32(0x20000004) == 0x22222222
    assert machine.read_u32(0x20000008) == 0x11111111
    assert model.class_of(0x40000008) == "data"
    assert model.class_of(0x4000000C) == "data"
    snap = machine.snapshot()
    marked = model.executions
    model._evidence[0x40000008] = "kept"
    machine.restore(snap)
    assert model.executions == marked
    assert model._evidence[0x40000008] == "kept"
    for _ in range(40):
        harness.exec_one(first)
    assert model.stats[0x40000008].reads == 64
    model.seal()
    frozen = model.stats[0x40000008].reads
    model.online = False
    other = (0x99).to_bytes(4, "little") + (0x88).to_bytes(4, "little")
    result = harness.exec_one(other)
    assert result.status == STATUS_HALTED
    assert machine.read_u32(0x20000000) == 0x99
    assert machine.read_u32(0x20000004) == 0x88
    assert model.stats[0x40000008].reads == frozen
    assert model.executions == marked + 41
