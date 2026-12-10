# SPDX-License-Identifier: MIT
"""SD card in SPI mode and its board-file wiring."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.devices import SdSpi
from rehost.devices.sd_spi import crc7, crc16
from rehost.errors import ConfigError
from rehost.machine import Machine

SPI1 = 0x40013000
GPIOA = 0x40020000
MIB = 1024 * 1024


def frame(cmd: int, arg: int = 0, crc: int | None = None) -> bytes:
    body = bytes([0x40 | cmd]) + arg.to_bytes(4, "big")
    return body + bytes([((crc7(body) << 1) | 1) if crc is None else crc])


def cmd(dev: SdSpi, index: int, arg: int = 0, *, extra: int = 0, crc: int | None = None) -> list[int]:
    """Send one command and clock ``extra`` more bytes. Returns the bytes seen after the command frame."""
    for byte in frame(index, arg, crc):
        dev.transfer(byte)
    return [dev.transfer(0xFF) for _ in range(2 + extra)]


def r1(dev: SdSpi, index: int, arg: int = 0, *, crc: int | None = None) -> int:
    seen = cmd(dev, index, arg, crc=crc)
    for value in seen:
        if value != 0xFF:
            return value
    raise AssertionError("no R1")


def card(**kwargs) -> SdSpi:
    kwargs.setdefault("size", 2 * MIB)
    dev = SdSpi(**kwargs)
    dev.select(1)
    for _ in range(10):
        assert dev.transfer(0xFF) == 0xFF
    dev.select(0)
    return dev


def init(dev: SdSpi, hcs: bool = True) -> None:
    assert r1(dev, 0) == 0x01
    if dev.card_type != "sdsc_v1":
        assert cmd(dev, 8, 0x1AA, extra=4)[1:] == [0x01, 0x00, 0x00, 0x01, 0xAA][:5]
    for _ in range(20):
        r1(dev, 55)
        if r1(dev, 41, 0x40000000 if hcs else 0) == 0:
            return
    raise AssertionError("card never left idle")


def read_data(dev: SdSpi, count: int) -> bytes:
    """Skip to the 0xFE token, then take ``count`` bytes."""
    for _ in range(64):
        if dev.transfer(0xFF) == 0xFE:
            break
    else:
        raise AssertionError("no data token")
    return bytes(dev.transfer(0xFF) for _ in range(count))


def patterned(blocks: int) -> bytes:
    return b"".join(bytes([i & 0xFF, (i >> 8) & 0xFF]) * 256 for i in range(blocks))


# --- bus behaviour ----------------------------------------------------------------------------


def test_crc_helpers_match_the_spec_values():
    assert (crc7(bytes([0x40, 0, 0, 0, 0])) << 1) | 1 == 0x95
    assert (crc7(bytes([0x48, 0, 0, 1, 0xAA])) << 1) | 1 == 0x87
    assert crc16(bytes(512)) == 0x0000
    assert crc16(b"123456789") == 0x31C3


def test_a_deselected_or_fresh_card_idles_high_and_ignores_commands_until_cmd0():
    dev = SdSpi(size=MIB)
    assert dev.transfer(0x40) == 0xFF, "not selected"
    dev.select(0)
    assert [dev.transfer(b) for b in frame(17, 0)] == [0xFF] * 6
    assert [dev.transfer(0xFF) for _ in range(12)] == [0xFF] * 12, "SD mode: no answer to CMD17"
    assert r1(dev, 0) == 0x01


def test_init_sequence_cmd0_cmd8_acmd41_cmd58_sdhc():
    dev = card()
    assert r1(dev, 0) == 0x01
    assert cmd(dev, 8, 0x1AA, extra=4)[1:6] == [0x01, 0x00, 0x00, 0x01, 0xAA]
    assert cmd(dev, 58, extra=4)[1:6] == [0x01, 0x00, 0xFF, 0x80, 0x00], "idle: no power-up bit, no CCS"
    assert r1(dev, 55) == 0x01
    assert r1(dev, 41, 0x40000000) == 0x01, "first ACMD41 still idle (acmd41_polls=1)"
    assert r1(dev, 55) == 0x01
    assert r1(dev, 41, 0x40000000) == 0x00
    ocr = cmd(dev, 58, extra=4)[1:6]
    assert ocr == [0x00, 0xC0, 0xFF, 0x80, 0x00], "power-up done and CCS set for SDHC"


def test_voltage_range_that_is_not_supported_is_not_echoed():
    dev = card()
    r1(dev, 0)
    assert cmd(dev, 8, 0x255, extra=4)[2:6] == [0x00, 0x00, 0x00, 0x55]


def test_sdsc_has_no_ccs_and_sdhc_without_hcs_is_byte_addressed():
    for kind, hcs in (("sdsc", True), ("sdhc", False)):
        dev = card(card_type=kind)
        init(dev, hcs)
        assert cmd(dev, 58, extra=4)[2] == 0x80, "no CCS"


def test_v1_card_does_not_know_cmd8_and_commands_other_than_init_are_illegal_in_idle():
    dev = card(card_type="sdsc_v1")
    assert r1(dev, 0) == 0x01
    assert r1(dev, 8, 0x1AA) == 0x05
    assert r1(dev, 17, 0) == 0x05, "reads need the init to finish"
    for _ in range(3):
        r1(dev, 55)
        if r1(dev, 41) == 0:
            break
    assert r1(dev, 17, 0) == 0x00


def test_acmd41_polls_is_configurable_and_cmd0_restarts_the_init():
    dev = card(acmd41_polls=3)
    r1(dev, 0)
    answers = []
    for _ in range(4):
        r1(dev, 55)
        answers.append(r1(dev, 41, 0x40000000))
    assert answers == [1, 1, 1, 0]
    assert r1(dev, 0) == 0x01, "CMD0 back to idle from ready"
    assert dev.idle


def test_cmd55_applies_to_the_next_command_only():
    dev = card()
    init(dev)
    assert r1(dev, 55) == 0x00
    assert r1(dev, 17, 0) == 0x04, "after CMD55 the next command is an ACMD, and ACMD17 does not exist"
    assert r1(dev, 17, 0) == 0x00, "the prefix was used up"
    read_data(dev, 514)


def test_unknown_commands_answer_illegal_command_and_are_counted():
    dev = card()
    init(dev)
    assert r1(dev, 38) == 0x04
    assert r1(dev, 33, 0) == 0x04
    assert dev.stats["illegal"] == 2


# --- registers --------------------------------------------------------------------------------


def _csd_capacity_sdhc(csd: bytes) -> int:
    c_size = ((csd[7] & 0x3F) << 16) | (csd[8] << 8) | csd[9]
    return (c_size + 1) * 512 * 1024


def _csd_capacity_sdsc(csd: bytes) -> int:
    read_bl_len = csd[5] & 0x0F
    c_size = ((csd[6] & 0x03) << 10) | (csd[7] << 2) | (csd[8] >> 6)
    mult = ((csd[9] & 0x03) << 1) | (csd[10] >> 7)
    return (c_size + 1) * (1 << (mult + 2)) * (1 << read_bl_len)


@pytest.mark.parametrize("size", [512 * 1024, 2 * MIB, 64 * MIB, 4096 * MIB])
def test_cmd9_returns_a_v2_csd_with_the_card_capacity_and_valid_crcs(size):
    dev = card(size=size)
    init(dev)
    assert r1(dev, 9) == 0x00
    csd = read_data(dev, 18)
    assert csd[0] == 0x40 and _csd_capacity_sdhc(csd) == size
    assert csd[15] == (crc7(csd[:15]) << 1) | 1
    assert int.from_bytes(csd[16:], "big") == crc16(csd[:16])


@pytest.mark.parametrize("size", [64 * 1024, 2 * MIB, 100 * MIB, 1024 * MIB])
def test_cmd9_returns_a_v1_csd_for_sdsc(size):
    dev = card(card_type="sdsc", size=size)
    init(dev)
    r1(dev, 9)
    csd = read_data(dev, 18)
    assert csd[0] >> 6 == 0 and _csd_capacity_sdsc(csd) == dev.size >= size
    assert csd[15] == (crc7(csd[:15]) << 1) | 1


def test_cmd10_returns_the_cid_and_cmd9_cmd10_work_in_idle():
    dev = card()
    r1(dev, 0)
    assert r1(dev, 10) == 0x01
    cid = read_data(dev, 18)
    assert cid[1:3] == b"JG" and cid[3:8] == b"JIGSD"
    assert cid[15] == (crc7(cid[:15]) << 1) | 1


def test_cmd16_sets_512_and_sdhc_ignores_other_lengths():
    sdsc = card(card_type="sdsc")
    init(sdsc)
    assert r1(sdsc, 16, 512) == 0x00
    assert r1(sdsc, 16, 64) == 0x40
    sdhc = card()
    init(sdhc)
    assert r1(sdhc, 16, 64) == 0x00


def test_cmd13_returns_r2_and_acmd51_scr_and_acmd13_status():
    dev = card()
    init(dev)
    assert cmd(dev, 13, extra=1)[1:3] == [0x00, 0x00]
    r1(dev, 55)
    assert r1(dev, 51) == 0x00
    assert len(read_data(dev, 10)) == 10
    r1(dev, 55)
    cmd(dev, 13)  # ACMD13 is not CMD13: it still answers R1
    r1(dev, 55)
    assert r1(dev, 23, 8) == 0x00


# --- reads ------------------------------------------------------------------------------------


def test_cmd17_reads_a_block_with_token_and_crc16():
    dev = card(image=patterned(8))
    init(dev)
    assert r1(dev, 17, 3) == 0x00, "SDHC: the argument is a block number"
    data = read_data(dev, 514)
    assert data[:512] == patterned(8)[3 * 512 : 4 * 512]
    assert int.from_bytes(data[512:], "big") == crc16(data[:512])
    assert dev.transfer(0xFF) == 0xFF, "idle again"


def test_sdsc_is_byte_addressed_and_rejects_unaligned_addresses():
    dev = card(card_type="sdsc", image=patterned(8))
    init(dev)
    assert r1(dev, 17, 2 * 512) == 0x00
    assert read_data(dev, 512) == patterned(8)[1024:1536]
    assert r1(dev, 17, 100) == 0x20, "address error"


def test_a_read_past_the_end_answers_parameter_error():
    dev = card(size=512 * 1024)
    init(dev)
    assert r1(dev, 17, dev.blocks) == 0x40
    assert r1(dev, 17, dev.blocks - 1) == 0x00


def test_cmd18_streams_blocks_until_cmd12():
    dev = card(image=patterned(8))
    init(dev)
    assert r1(dev, 18, 1) == 0x00
    first = read_data(dev, 514)
    second = read_data(dev, 514)
    assert first[:512] == patterned(8)[512:1024] and second[:512] == patterned(8)[1024:1536]
    for byte in frame(12):
        dev.transfer(byte)
    seen = [dev.transfer(0xFF) for _ in range(1100)]
    assert 0x00 in seen[:4], "R1 follows the stuff byte"
    assert seen[-1] == 0xFF and 0xFE not in seen[4:], "no more data after CMD12 and the busy bytes"


def test_cmd18_at_the_last_block_ends_with_a_data_error_token():
    dev = card(size=512 * 1024)
    init(dev)
    r1(dev, 18, dev.blocks - 1)
    read_data(dev, 514)
    assert dev.transfer(0xFF) == 0x08


def test_deselecting_aborts_a_read():
    dev = card(image=patterned(4))
    init(dev)
    r1(dev, 18, 0)
    dev.select(1)
    dev.select(0)
    assert [dev.transfer(0xFF) for _ in range(8)] == [0xFF] * 8


# --- writes -----------------------------------------------------------------------------------


def write_block(dev: SdSpi, token: int, data: bytes, *, crc: int | None = None) -> int:
    dev.transfer(token)
    for byte in data:
        dev.transfer(byte)
    for byte in (crc16(data) if crc is None else crc).to_bytes(2, "big"):
        dev.transfer(byte)
    return dev.transfer(0xFF)


def wait_ready(dev: SdSpi, limit: int = 16) -> int:
    n = 0
    while dev.transfer(0xFF) != 0xFF:
        n += 1
        assert n < limit, "busy forever"
    return n


def test_cmd24_writes_a_block_answers_a_data_response_and_goes_busy():
    dev = card()
    init(dev)
    assert r1(dev, 24, 5) == 0x00
    data = bytes(range(256)) * 2
    assert dev.transfer(0xFF) == 0xFF, "the card waits for the token"
    assert write_block(dev, 0xFE, data) & 0x1F == 0x05
    assert wait_ready(dev) == 2, "write_busy_bytes"
    assert dev.read_block(5) == data
    assert r1(dev, 17, 5) == 0x00
    assert read_data(dev, 512) == data


def test_busy_card_does_not_take_commands_and_stays_busy_after_a_deselect():
    dev = card(write_busy_bytes=5)
    init(dev)
    r1(dev, 24, 0)
    write_block(dev, 0xFE, bytes(512))
    dev.select(1)
    dev.select(0)
    assert wait_ready(dev) >= 3, "still busy when selected again"
    assert r1(dev, 13) == 0x00


def test_cmd25_writes_consecutive_blocks_until_the_stop_token():
    dev = card()
    init(dev)
    r1(dev, 25, 2)
    blocks = [bytes([n]) * 512 for n in (0x11, 0x22, 0x33)]
    for data in blocks:
        assert write_block(dev, 0xFC, data) & 0x1F == 0x05
        wait_ready(dev)
    dev.transfer(0xFD)
    dev.transfer(0xFF)  # the stuff byte after the stop token
    assert wait_ready(dev) >= 2, "busy after the stop token"
    assert [dev.read_block(n) for n in (2, 3, 4)] == blocks
    assert dev.read_block(5) != blocks[0]
    assert dev.stats["writes"] == 3
    assert r1(dev, 13) == 0x00


def test_sdsc_write_uses_byte_addresses():
    dev = card(card_type="sdsc")
    init(dev)
    assert r1(dev, 24, 3 * 512) == 0x00
    write_block(dev, 0xFE, b"\xAB" * 512)
    wait_ready(dev)
    assert dev.read_block(3) == b"\xAB" * 512
    assert r1(dev, 24, 1) == 0x20


def test_read_only_card_answers_write_error():
    dev = card(read_only=True)
    init(dev)
    r1(dev, 24, 0)
    assert write_block(dev, 0xFE, bytes(512)) & 0x1F == 0x0D
    assert dev.read_block(0) == bytes(512) and dev.stats["writes"] == 0


def test_a_half_written_block_is_dropped_on_deselect():
    dev = card()
    init(dev)
    r1(dev, 24, 0)
    dev.transfer(0xFE)
    for _ in range(100):
        dev.transfer(0x77)
    dev.select(1)
    dev.select(0)
    assert dev.read_block(0) == bytes(512)


# --- CRC --------------------------------------------------------------------------------------


def test_crc_is_not_checked_by_default():
    dev = card()
    assert r1(dev, 0, crc=0x00) == 0x01
    init(dev)
    r1(dev, 24, 0)
    assert write_block(dev, 0xFE, bytes(512), crc=0x1234) & 0x1F == 0x05


def test_cmd59_switches_crc_checking_on_and_off():
    dev = card()
    init(dev)
    assert r1(dev, 59, 1) == 0x00
    assert dev.crc_enabled
    assert r1(dev, 13, crc=0x00) == 0x08, "bad command CRC: CRC error bit"
    assert r1(dev, 13) == 0x00
    r1(dev, 24, 0)
    assert write_block(dev, 0xFE, bytes(512), crc=0x1234) & 0x1F == 0x0B
    assert dev.stats["crc_errors"] == 2 and dev.stats["writes"] == 0
    assert r1(dev, 59, 0) == 0x00 and not dev.crc_enabled


def test_crc_config_option_starts_with_checking_on():
    dev = card(crc=True)
    assert r1(dev, 0, crc=0x00) == 0x09, "CRC error, still idle"
    assert r1(dev, 0) == 0x01


# --- image, persist, snapshot -----------------------------------------------------------------


def test_image_larger_than_the_card_is_rejected_and_size_rounds_up_to_what_the_csd_can_say():
    with pytest.raises(ConfigError, match="image"):
        SdSpi(size=MIB, image=bytes(MIB + 1))
    assert SdSpi(size=700 * 1024).size == 1024 * 1024
    assert SdSpi(size=3000, card_type="sdsc").size == 2048 * 2 or SdSpi(size=3000, card_type="sdsc").size % 2048 == 0
    with pytest.raises(ConfigError, match="1 GiB"):
        SdSpi(size=2048 * MIB, card_type="sdsc")
    with pytest.raises(ConfigError, match="card_type"):
        SdSpi(card_type="mmc")


def test_persist_writes_accepted_blocks_into_the_image_file(tmp_path):
    path = tmp_path / "disk.img"
    path.write_bytes(b"JIG!" + bytes(508))
    dev = SdSpi(size=MIB, image=path.read_bytes(), persist_path=path)
    dev.select(0)
    init(dev)
    r1(dev, 24, 3)
    write_block(dev, 0xFE, b"\xC3" * 512)
    wait_ready(dev)
    on_disk = path.read_bytes()
    assert on_disk[:4] == b"JIG!" and on_disk[3 * 512 : 4 * 512] == b"\xC3" * 512
    assert len(on_disk) == dev.size
    again = SdSpi(size=MIB, image=on_disk)
    assert again.read_block(3) == b"\xC3" * 512


def test_snapshot_round_trip_keeps_contents_state_and_a_pending_read():
    dev = card(image=patterned(4))
    init(dev)
    r1(dev, 24, 1)
    write_block(dev, 0xFE, b"\x5A" * 512)
    wait_ready(dev)
    r1(dev, 18, 0)
    read_data(dev, 100)
    snap = dev.snapshot_state()
    expected = [dev.transfer(0xFF) for _ in range(600)]
    other = card(image=patterned(4))
    other.restore_state(snap)
    assert [other.transfer(0xFF) for _ in range(600)] == expected
    assert other.read_block(1) == b"\x5A" * 512 and not other.idle and other.ccs


# --- board file wiring ------------------------------------------------------------------------


def _board(devices: list[dict]) -> Machine:
    return Machine(parse_config({
        "name": "sd-board", "arch": "cortex-m", "chip": "stm32f407", "cpu": "cortex-m4f", "devices": devices,
    }))


def _spi(machine: Machine, byte: int) -> int:
    machine.write_mmio(SPI1 + 0x0C, byte, 4)
    return machine.read_mmio(SPI1 + 0x0C, 4)


def _cs(machine: Machine, level: int) -> None:
    machine.write_mmio(GPIOA + 0x18, 1 << 4 if level else 1 << (4 + 16), 4)


def _sd(**extra) -> dict:
    spec = {"name": "sd", "kind": "spi_sd", "peripheral": "spi1", "cs": "PA4", "size_mb": 2}
    spec.update(extra)
    return spec


def test_board_file_attaches_a_card_to_spi_and_a_chip_select_pin_and_reads_block_zero():
    machine = _board([_sd(data=(b"BOOT" + bytes(506) + b"\x55\xAA").hex())])
    machine.write_mmio(GPIOA, machine.read_mmio(GPIOA, 4) | (1 << 8), 4)
    _cs(machine, 1)
    assert _spi(machine, 0xFF) == 0xFF
    _cs(machine, 0)

    def send(index: int, arg: int = 0) -> int:
        for byte in frame(index, arg):
            _spi(machine, byte)
        for _ in range(8):
            got = _spi(machine, 0xFF)
            if got != 0xFF:
                return got
        return 0xFF

    assert send(0) == 0x01
    assert send(8, 0x1AA) == 0x01
    for _ in range(4):
        _spi(machine, 0xFF)
    for _ in range(10):
        send(55)
        if send(41, 0x40000000) == 0:
            break
    assert send(17, 0) == 0x00
    while _spi(machine, 0xFF) != 0xFE:
        pass
    block = bytes(_spi(machine, 0xFF) for _ in range(512))
    assert block[:4] == b"BOOT" and block[510:] == b"\x55\xAA"
    _cs(machine, 1)
    assert _spi(machine, 0xFF) == 0xFF


def test_board_file_persist_writes_back_only_when_asked(tmp_path):
    path = tmp_path / "card.img"
    path.write_bytes(bytes(1024))
    machine = _board([_sd(image=str(path))])
    sd = machine.peripheral("spi1").devices[0]
    sd.select(0)
    init(sd)
    r1(sd, 24, 0)
    write_block(sd, 0xFE, b"\x42" * 512)
    assert path.read_bytes()[:512] == bytes(512), "persist is off by default"
    machine = _board([_sd(image=str(path), persist=True)])
    sd = machine.peripheral("spi1").devices[0]
    sd.select(0)
    init(sd)
    r1(sd, 24, 0)
    write_block(sd, 0xFE, b"\x42" * 512)
    assert path.read_bytes()[:512] == b"\x42" * 512


def test_snapshot_round_trip_through_the_machine():
    machine = _board([_sd()])
    sd = machine.peripheral("spi1").devices[0]
    sd.select(0)
    init(sd)
    r1(sd, 24, 7)
    write_block(sd, 0xFE, b"\x99" * 512)
    wait_ready(sd)
    snap = machine.snapshot()
    r1(sd, 24, 7)
    write_block(sd, 0xFE, b"\x11" * 512)
    machine.restore(snap)
    assert machine.peripheral("spi1").devices[0].read_block(7) == b"\x99" * 512


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"cs": None}, "cs is required"),
        ({"card_type": "mmc"}, "card_type"),
        ({"size_mb": 1, "size_bytes": 4096}, "size_mb or size_bytes"),
        ({"size_mb": 0}, "at least 512"),
        ({"image": "a", "data": "00"}, "image or data"),
        ({"data": "zz"}, "hex"),
        ({"persist": True}, "persist needs image"),
        ({"crc": "yes"}, "true or false"),
        ({"acmd41_polls": -1}, "negative"),
        ({"bogus": 1}, "bogus"),
        ({"peripheral": "i2c1"}, "not a SPI peripheral"),
        ({"cs": "PZ9"}, "GPIO port"),
    ],
)
def test_bad_board_entries_are_rejected_by_name(spec: dict, message: str):
    entry = _sd()
    if spec.get("cs", ...) is None:
        del entry["cs"]
    else:
        entry.update(spec)
    with pytest.raises(ConfigError, match=message):
        _board([entry])
