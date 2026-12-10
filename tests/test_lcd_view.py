# SPDX-License-Identifier: MIT
"""Live LCD view: the model writes frames to a live file or log, and the viewer reads and redraws them."""

from __future__ import annotations

import io

import pytest

from rehost.config import parse_config
from rehost.devices.st7567 import St7567, parse_live_frames, write_live_frame
from rehost.errors import ConfigError
from rehost.lcd_view import follow, main, render
from rehost.machine import Machine


def lcd(**kw) -> St7567:
    dev = St7567(**kw)
    dev.select(0)
    dev.set_a0(0)
    dev.transfer(0xAF)
    return dev


def frame(dev: St7567, value: int) -> None:
    """One full refresh: all 8 pages, then CS rises."""
    dev.select(0)
    for page in range(8):
        dev.set_a0(0)
        dev.transfer(0xB0 | page)
        dev.transfer(0x10)
        dev.transfer(0x00)
        dev.set_a0(1)
        for _ in range(128):
            dev.transfer(value)
    dev.select(1)


def test_live_file_holds_only_the_newest_frame(tmp_path):
    dev = lcd(live_path=tmp_path / "lcd.live")
    frame(dev, 0x01)
    frame(dev, 0x03)
    frame(dev, 0x03)
    frames = parse_live_frames((tmp_path / "lcd.live").read_text())
    assert [n for n, _, _ in frames] == [2], "two changed pictures, no repeat of the unchanged one"
    assert "\u2588" in frames[0][2] and frames[0][2].startswith("+---")


def test_live_log_keeps_every_frame_and_a_half_written_frame_is_skipped(tmp_path):
    path = tmp_path / "lcd.log"
    dev = lcd(live_path=path, live_log=True)
    for value in (0x01, 0x02, 0x04):
        frame(dev, value)
    assert [n for n, _, _ in parse_live_frames(path.read_text())] == [1, 2, 3]
    with path.open("a") as fh:
        fh.write("@@LCD frame 4 12:00:00\n+--half written")
    assert [n for n, _, _ in parse_live_frames(path.read_text())] == [1, 2, 3]


def test_on_frame_callback_sees_each_changed_picture(tmp_path):
    seen = []
    dev = lcd(on_frame=lambda d, n: seen.append(n))
    frame(dev, 1)
    frame(dev, 1)
    frame(dev, 2)
    assert seen == [1, 2]


def test_frame_dumps_and_live_file_count_the_same_changes(tmp_path):
    dev = lcd(dump_dir=tmp_path / "png", live_path=tmp_path / "l")
    frame(dev, 1)
    frame(dev, 2)
    assert dev.frames_dumped == 2 and dev.live_frames == 2
    assert len(parse_live_frames((tmp_path / "l").read_text())) == 1


def test_write_and_parse_round_trip(tmp_path):
    path = tmp_path / "x"
    write_live_frame(path, "abc\ndef", 7, "11:22:33")
    assert parse_live_frames(path.read_text()) == [(7, "11:22:33", "abc\ndef")]
    assert parse_live_frames("nothing here") == []


def test_viewer_follow_prints_the_newest_frame_once_and_in_place(tmp_path):
    path = tmp_path / "lcd.live"
    out = io.StringIO()
    write_live_frame(path, "screen A", 1, "10:00:00")
    printed = follow(path, out, once=True)
    assert printed == 1 and "screen A" in out.getvalue() and out.getvalue().startswith("\x1b[H\x1b[2J")
    out = io.StringIO()
    follow(path, out, interval=0, max_polls=3)
    assert out.getvalue().count("screen A") == 1, "unchanged file is not redrawn"


def test_viewer_replay_plays_all_frames_of_a_log(tmp_path):
    path = tmp_path / "lcd.log"
    for n, text in ((1, "one"), (2, "two"), (3, "three")):
        write_live_frame(path, text, n, "10:00:00", log=True)
    out = io.StringIO()
    printed = follow(path, out, once=True, replay=True, delay=0)
    assert printed == 3
    assert out.getvalue().index("one") < out.getvalue().index("two") < out.getvalue().index("three")


def test_viewer_waits_when_there_is_no_file_yet(tmp_path):
    out = io.StringIO()
    assert follow(tmp_path / "missing", out, once=True) == 0
    assert "waiting for the first LCD frame" in out.getvalue()
    assert render(None, clear=False) == "waiting for the first LCD frame ...\n"


def test_viewer_command_line(tmp_path, capsys):
    path = tmp_path / "lcd.live"
    write_live_frame(path, "hello", 1, "10:00:00")
    assert main([str(path), "--once", "--no-clear"]) == 0
    out = capsys.readouterr().out
    assert "hello" in out and "\x1b[" not in out and "LCD frame 1" in out


def test_board_file_live_keys(tmp_path):
    def board(extra):
        spec = {"name": "lcd", "kind": "spi_lcd_st7567", "peripheral": "spi1", "cs": "PA4", "dc": "PA3", **extra}
        return Machine(parse_config({"name": "b", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f", "devices": [spec]}))

    dev = board({"live": str(tmp_path / "a.live")}).device("lcd")
    assert dev.live_path == tmp_path / "a.live" and dev.live_log is False
    dev = board({"live_log": str(tmp_path / "a.log")}).device("lcd")
    assert dev.live_log is True
    for bad in ({"live": ""}, {"live": 5}, {"live": "a", "live_log": "b"}):
        with pytest.raises(ConfigError):
            board(bad)
