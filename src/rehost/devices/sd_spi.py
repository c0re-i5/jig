# SPDX-License-Identifier: MIT
"""Generic SD / SDHC card in SPI mode.

The model is the card, not a board. A bus plugin calls ``select`` when chip
select changes and ``transfer`` for every byte clocked while the card is
selected. With chip select high the card sees nothing and the bus reads 0xFF.

Protocol (Physical Layer Simplified Specification, SPI mode):

* Nothing happens until CMD0 arrives with chip select low. The card then
  answers in SPI mode and is in the idle state (R1 bit 0).
* A command is 6 bytes: ``01cccccc``, a 32-bit argument, and a CRC7 byte. The
  R1 answer follows after one 0xFF byte (``response_delay``).
* Init: CMD0, CMD8 (R7 echo of the voltage and check pattern), CMD55 + ACMD41
  until R1 is 0 (``acmd41_polls`` idle answers first), CMD58 (OCR, bit 30 is
  CCS: block addressing). A v1 card (``card_type: sdsc_v1``) does not know
  CMD8 and answers illegal command.
* CMD9 / CMD10 return the CSD / CID as R1, the 0xFE data token, 16 bytes, CRC16.
* CMD16 sets the block length. Only 512 is supported. SDHC ignores it.
* CMD17 / CMD18 read one / many blocks (token 0xFE, 512 bytes, CRC16). CMD12
  stops a multi-block read (a stuff byte, R1, then busy).
* CMD24 / CMD25 write one / many blocks. The host sends token 0xFE (0xFC for
  CMD25), 512 bytes and CRC16. The card answers with a data response token
  (``0x05`` accepted, ``0x0B`` CRC error, ``0x0D`` write error) and holds the
  line low (0x00) for ``write_busy_bytes`` reads. CMD25 ends with token 0xFD.
* CMD13 returns R2 (two bytes), CMD58 the OCR, CMD59 switches CRC checking.
* ACMD13 (SD status, 64 bytes), ACMD23 (accepted), ACMD51 (SCR, 8 bytes).

Addressing follows the card type. ``sdhc`` is block addressed once the host
set HCS in ACMD41 (CCS in the OCR). ``sdsc`` and ``sdsc_v1`` are byte
addressed, and the address has to be a multiple of 512.

CRC checking is off by default, as it is on a real card after power-up in SPI
mode except for CMD0 and CMD8 (this model does not check those either unless
CRC checking is on). CMD59 or ``crc: true`` switches it on. Then a bad command
CRC7 answers R1 with the CRC error bit and a bad data CRC16 answers 0x0B.

Contents are a base image (zeros beyond it) plus a sparse overlay of 512-byte
blocks. A snapshot copies the overlay only. With ``persist_path`` every
accepted write is also written to that file.

What is not modelled: erase commands (CMD32, CMD33, CMD38), locking, partial
block reads, speed classes, timing. They answer illegal command.
"""

from __future__ import annotations

import binascii
import os
from collections import deque
from pathlib import Path
from typing import Any

from rehost.errors import ConfigError

BLOCK = 512

R1_IDLE = 0x01
R1_ILLEGAL = 0x04
R1_CRC = 0x08
R1_ADDR = 0x20
R1_PARAM = 0x40

TOKEN_SINGLE = 0xFE
TOKEN_MULTI = 0xFC
TOKEN_STOP = 0xFD
RESP_ACCEPTED = 0x05
RESP_CRC = 0x0B
RESP_WRITE_ERR = 0x0D
TOKEN_RANGE_ERR = 0x08

_CARD_TYPES = ("sdhc", "sdsc", "sdsc_v1")
_IDLE_OK = {0, 1, 8, 9, 10, 12, 13, 55, 58, 59}
_HC_UNIT = 512 * 1024  # an SDHC CSD v2 capacity is a multiple of 512 KiB


def crc7(data: bytes) -> int:
    """CRC7 (polynomial x^7 + x^3 + 1) as the SD command and CSD/CID use it. Returns 7 bits."""
    crc = 0
    for byte in data:
        for bit in range(7, -1, -1):
            top = ((crc >> 6) & 1) ^ ((byte >> bit) & 1)
            crc = (crc << 1) & 0x7F
            if top:
                crc ^= 0x09
    return crc


def crc16(data: bytes) -> int:
    """CRC16-CCITT (XMODEM), the SD data block CRC."""
    return binascii.crc_hqx(bytes(data), 0)


def _register(body: bytearray) -> bytes:
    """Fill the last byte of a 15-byte CSD or CID with CRC7 and the end bit."""
    return bytes(body) + bytes([(crc7(bytes(body)) << 1) | 1])


class SdSpi:
    """One SD card in SPI mode. Not memory mapped."""

    def __init__(
        self,
        *,
        name: str = "sd",
        size: int | None = None,
        card_type: str = "sdhc",
        image: bytes | None = None,
        persist_path: str | os.PathLike[str] | None = None,
        crc: bool = False,
        read_only: bool = False,
        acmd41_polls: int = 1,
        response_delay: int = 1,
        write_busy_bytes: int = 2,
        oid: bytes = b"JG",
        product: bytes = b"JIGSD",
        serial: int = 0x4A494701,
    ) -> None:
        if card_type not in _CARD_TYPES:
            raise ConfigError(f"{name}: card_type must be one of {', '.join(_CARD_TYPES)}")
        if acmd41_polls < 0 or response_delay < 0 or write_busy_bytes < 0:
            raise ConfigError(f"{name}: acmd41_polls, response_delay and write_busy_bytes must not be negative")
        self.name = name
        self.card_type = card_type
        want = size if size is not None else max(len(image or b""), 64 * 1024 * 1024 if image is None else 0)
        if want < BLOCK:
            raise ConfigError(f"{name}: a card needs at least {BLOCK} bytes")
        if image is not None and len(image) > want:
            raise ConfigError(f"{name}: image is {len(image)} bytes and the card is {want}")
        # The CSD can only describe some sizes: whole 512 KiB for SDHC. For SDSC (CSD v1, 512-byte reads)
        # (C_SIZE + 1) <= 4096 times a power of two of blocks, at most 1 GiB.
        self.mult = 0
        if card_type == "sdhc":
            self.size = -(-want // _HC_UNIT) * _HC_UNIT
        else:
            blocks = -(-want // BLOCK)
            for self.mult in range(8):
                step = 1 << (self.mult + 2)
                if -(-blocks // step) <= 4096:
                    break
            else:
                raise ConfigError(f"{name}: an SDSC card is at most 1 GiB")
            self.size = -(-blocks // step) * step * BLOCK
        self.blocks = self.size // BLOCK
        self.crc_enabled = bool(crc)
        self.read_only = bool(read_only)
        self.acmd41_polls = acmd41_polls
        self.response_delay = response_delay
        self.write_busy_bytes = write_busy_bytes
        self._base = bytes(image) if image is not None else b""
        self._overlay: dict[int, bytes] = {}
        self.persist_path = Path(persist_path) if persist_path is not None else None
        if self.persist_path is not None:
            self._prepare_persist_file()
        self.cid = _register(bytearray(
            bytes([0x00]) + oid[:2].ljust(2, b" ") + product[:5].ljust(5, b" ") + bytes([0x10])
            + (serial & 0xFFFFFFFF).to_bytes(4, "big") + bytes([0x01, 0x5C])
        ))
        self.csd = self._build_csd()
        # Card state.
        self.selected = False
        self.spi_mode = False
        self.idle = True
        self.ccs = False
        self.block_len = BLOCK
        self.stats = {"commands": 0, "reads": 0, "writes": 0, "crc_errors": 0, "illegal": 0}
        self._init_polls_left = acmd41_polls
        self._reset_bus()

    # --- contents -----------------------------------------------------------------

    def _prepare_persist_file(self) -> None:
        assert self.persist_path is not None
        path = self.persist_path
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self._base)
        with path.open("r+b") as handle:
            handle.seek(0, os.SEEK_END)
            if handle.tell() < self.size:
                handle.truncate(self.size)

    def read_block(self, block: int) -> bytes:
        """Contents for a test or a debugger. No side effects."""
        if not 0 <= block < self.blocks:
            raise IndexError(block)
        got = self._overlay.get(block)
        if got is not None:
            return got
        return self._base[block * BLOCK : (block + 1) * BLOCK].ljust(BLOCK, b"\x00")

    def read_bytes(self, address: int, length: int) -> bytes:
        out = bytearray()
        while length > 0:
            block, offset = divmod(address, BLOCK)
            take = min(length, BLOCK - offset)
            out += self.read_block(block)[offset : offset + take]
            address += take
            length -= take
        return bytes(out)

    def _write_block(self, block: int, data: bytes) -> None:
        self._overlay[block] = bytes(data)
        if self.persist_path is not None:
            with self.persist_path.open("r+b") as handle:
                handle.seek(block * BLOCK)
                handle.write(data)

    def _build_csd(self) -> bytes:
        body = bytearray(15)
        if self.card_type == "sdhc":
            body[0] = 0x40
            c_size = self.size // _HC_UNIT - 1
            body[6] = 0x00
            body[7] = (c_size >> 16) & 0x3F
            body[8] = (c_size >> 8) & 0xFF
            body[9] = c_size & 0xFF
            body[10], body[11] = 0x7F, 0x80
            body[12], body[13] = 0x0A, 0x40
        else:
            # CSD v1: capacity = (C_SIZE + 1) * 2^(C_SIZE_MULT + 2) blocks of 2^READ_BL_LEN bytes.
            mult = self.mult
            c_size = (self.blocks >> (mult + 2)) - 1
            body[0] = 0x00
            body[6] = (c_size >> 10) & 0x03
            body[7] = (c_size >> 2) & 0xFF
            body[8] = ((c_size & 0x03) << 6) | 0x1B  # VDD_R_CURR_MIN/MAX 0x3 / 0x3
            body[9] = 0xD8 | ((mult >> 1) & 0x03)  # VDD_W_CURR_MIN/MAX, C_SIZE_MULT[2:1]
            body[10] = ((mult & 1) << 7) | 0x40 | 0x3F  # ERASE_BLK_EN, SECTOR_SIZE high bits
            body[11] = 0x80
            body[12], body[13] = 0x0A, 0x40
        body[1], body[2], body[3] = 0x0E, 0x00, 0x32
        body[4], body[5] = 0x5B, 0x59  # CCC 0x5B5, READ_BL_LEN 9
        return _register(body)

    # --- bus ----------------------------------------------------------------------

    def _reset_bus(self) -> None:
        self._out: deque[int] = deque()
        self._busy = 0
        self._cmd_buf = bytearray()
        self._app = False
        self._stream: int | None = None  # next block of a CMD18 read
        self._write: dict[str, Any] | None = None  # CMD24 / CMD25 receive state

    def select(self, level: int) -> None:
        """Chip select changed. ``level`` is the pin level, so 0 selects the card."""
        selected = not level
        if selected == self.selected:
            return
        self.selected = selected
        if not selected:
            # Deselecting aborts a read, drops a half-received command and an unfinished write.
            # A write that is still busy stays busy when the card is selected again.
            busy = self._busy
            self._reset_bus()
            self._busy = busy

    def tick(self, steps: int) -> None:
        """The card has no clock of its own: busy is counted in bytes read."""

    def transfer(self, byte: int) -> int:
        """One byte clocked in. Returns the byte clocked out at the same time."""
        byte &= 0xFF
        if not self.selected:
            return 0xFF
        if self._out:
            out = self._out.popleft()
        elif self._stream is not None:
            self._queue_stream_block()
            out = self._out.popleft() if self._out else 0xFF
        elif self._busy > 0:
            self._busy -= 1
            out = 0x00
        else:
            out = 0xFF
        self._accept(byte)
        return out

    def _accept(self, byte: int) -> None:
        if self._write is not None:
            self._accept_write(byte)
            return
        if self._busy > 0:
            return
        if not self._cmd_buf:
            if byte & 0xC0 == 0x40:
                self._cmd_buf.append(byte)
            return
        self._cmd_buf.append(byte)
        if len(self._cmd_buf) == 6:
            frame = bytes(self._cmd_buf)
            self._cmd_buf = bytearray()
            self._command(frame)

    # --- commands -----------------------------------------------------------------

    def _respond(self, payload: list[int] | bytes) -> None:
        self._out = deque([0xFF] * self.response_delay + list(payload))

    def _r1(self, value: int) -> int:
        return value | (R1_IDLE if self.idle else 0)

    def _command(self, frame: bytes) -> None:
        index = frame[0] & 0x3F
        arg = int.from_bytes(frame[1:5], "big")
        app = self._app
        self._app = False
        self.stats["commands"] += 1
        if not self.spi_mode and index != 0:
            return  # SD mode: the card does not talk SPI until it has seen CMD0
        if self.crc_enabled and (frame[5] >> 1) != crc7(frame[:5]):
            self.stats["crc_errors"] += 1
            self._respond([self._r1(R1_CRC)])
            return
        # A command in flight ends a multi-block read unless it is CMD12.
        if self._stream is not None and not (index == 12 and not app):
            self._stream = None
            self._out.clear()
        if app:
            self._app_command(index, arg)
            return
        if self.idle and index not in _IDLE_OK:
            self._illegal()
            return
        handler = getattr(self, f"_cmd{index}", None)
        if handler is None:
            self._illegal()
            return
        handler(arg)

    def _illegal(self) -> None:
        self.stats["illegal"] += 1
        self._respond([self._r1(R1_ILLEGAL)])

    def _cmd0(self, arg: int) -> None:
        self.spi_mode = True
        self.idle = True
        self.ccs = False
        self.block_len = BLOCK
        self._init_polls_left = self.acmd41_polls
        self._respond([R1_IDLE])

    def _cmd8(self, arg: int) -> None:
        if self.card_type == "sdsc_v1":
            self._illegal()
            return
        vhs = (arg >> 8) & 0x0F
        reply = ((0x01 if vhs == 1 else 0x00) << 8) | (arg & 0xFF)
        self._respond([self._r1(0)] + list(reply.to_bytes(4, "big")))

    def _cmd9(self, arg: int) -> None:
        self._respond([self._r1(0), TOKEN_SINGLE] + list(self.csd) + list(crc16(self.csd).to_bytes(2, "big")))

    def _cmd10(self, arg: int) -> None:
        self._respond([self._r1(0), TOKEN_SINGLE] + list(self.cid) + list(crc16(self.cid).to_bytes(2, "big")))

    def _cmd12(self, arg: int) -> None:
        was_reading = self._stream is not None
        self._stream = None
        self._out.clear()
        if was_reading:
            # A stuff byte, then R1, then busy.
            self._out = deque([0xFF, self._r1(0)])
            self._busy = 1
        else:
            self._respond([self._r1(0)])

    def _cmd13(self, arg: int) -> None:
        self._respond([self._r1(0), 0x00])

    def _cmd16(self, arg: int) -> None:
        if self.card_type == "sdhc":
            self._respond([self._r1(0)])  # SDHC always uses 512 and ignores the command
        elif arg == BLOCK:
            self.block_len = arg
            self._respond([self._r1(0)])
        else:
            self._respond([self._r1(R1_PARAM)])

    def _block_for(self, arg: int) -> int | None:
        """The block an address argument names, or None with the error already answered."""
        if self.ccs:
            block = arg
        else:
            if arg % BLOCK:
                self._respond([self._r1(R1_ADDR)])
                return None
            block = arg // BLOCK
        if block >= self.blocks:
            self._respond([self._r1(R1_PARAM)])
            return None
        return block

    def _data_block(self, data: bytes) -> list[int]:
        return [TOKEN_SINGLE] + list(data) + list(crc16(data).to_bytes(2, "big"))

    def _cmd17(self, arg: int) -> None:
        block = self._block_for(arg)
        if block is None:
            return
        self.stats["reads"] += 1
        self._respond([self._r1(0)] + self._data_block(self.read_block(block)))

    def _cmd18(self, arg: int) -> None:
        block = self._block_for(arg)
        if block is None:
            return
        self._respond([self._r1(0)])
        self._stream = block

    def _queue_stream_block(self) -> None:
        block = self._stream
        assert block is not None
        if block >= self.blocks:
            self._out.append(TOKEN_RANGE_ERR)  # data error token: out of range. The host sends CMD12.
            self._stream = None
            return
        self.stats["reads"] += 1
        self._out.extend(self._data_block(self.read_block(block)))
        self._stream = block + 1

    def _start_write(self, arg: int, multi: bool) -> None:
        block = self._block_for(arg)
        if block is None:
            return
        self._respond([self._r1(0)])
        self._write = {"block": block, "multi": multi, "buf": bytearray(), "state": "token"}

    def _cmd24(self, arg: int) -> None:
        self._start_write(arg, False)

    def _cmd25(self, arg: int) -> None:
        self._start_write(arg, True)

    def _cmd55(self, arg: int) -> None:
        self._app = True
        self._respond([self._r1(0)])

    def _cmd58(self, arg: int) -> None:
        ocr = 0x00FF8000
        if not self.idle:
            ocr |= 0x80000000
            if self.ccs:
                ocr |= 0x40000000
        self._respond([self._r1(0)] + list(ocr.to_bytes(4, "big")))

    def _cmd59(self, arg: int) -> None:
        self.crc_enabled = bool(arg & 1)
        self._respond([self._r1(0)])

    def _app_command(self, index: int, arg: int) -> None:
        if index == 41:
            if self._init_polls_left > 0 and self.idle:
                self._init_polls_left -= 1
                self._respond([R1_IDLE])
                return
            if self.idle:
                self.idle = False
                self.ccs = self.card_type == "sdhc" and bool(arg & 0x40000000)
            self._respond([0x00])
        elif index == 13:
            self._respond([self._r1(0), 0x00] + [TOKEN_SINGLE] + [0] * 64 + list(crc16(bytes(64)).to_bytes(2, "big")))
        elif index == 23:
            self._respond([self._r1(0)])
        elif index == 51:
            scr = bytes([0x02 if self.card_type != "sdsc_v1" else 0x01, 0x25 if self.card_type != "sdsc_v1" else 0x05, 0x80, 0, 0, 0, 0, 0])
            self._respond([self._r1(0), TOKEN_SINGLE] + list(scr) + list(crc16(scr).to_bytes(2, "big")))
        else:
            self._illegal()

    # --- write data ---------------------------------------------------------------

    def _accept_write(self, byte: int) -> None:
        state = self._write
        assert state is not None
        if state["state"] == "token":
            if state["multi"] and byte == TOKEN_STOP:
                self._write = None
                self._out = deque([0xFF])
                self._busy = self.write_busy_bytes + 1
            elif byte == (TOKEN_MULTI if state["multi"] else TOKEN_SINGLE):
                state["state"] = "data"
                state["buf"] = bytearray()
            return
        state["buf"].append(byte)
        if len(state["buf"]) < BLOCK + 2:
            return
        data = bytes(state["buf"][:BLOCK])
        got_crc = int.from_bytes(state["buf"][BLOCK:], "big")
        block = state["block"]
        if self.crc_enabled and got_crc != crc16(data):
            self.stats["crc_errors"] += 1
            response = RESP_CRC
        elif self.read_only or block >= self.blocks:
            response = RESP_WRITE_ERR
        else:
            self._write_block(block, data)
            self.stats["writes"] += 1
            response = RESP_ACCEPTED
        self._out = deque([response])  # the byte right after the CRC
        self._busy = self.write_busy_bytes if response == RESP_ACCEPTED else 0
        if state["multi"] and response == RESP_ACCEPTED:
            state["block"] = block + 1
            state["state"] = "token"
        else:
            self._write = None

    # --- snapshots ----------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        write = None
        if self._write is not None:
            write = {**self._write, "buf": bytes(self._write["buf"])}
        return {
            "overlay": dict(self._overlay),
            "selected": self.selected,
            "spi_mode": self.spi_mode,
            "idle": self.idle,
            "ccs": self.ccs,
            "crc": self.crc_enabled,
            "block_len": self.block_len,
            "init_polls": self._init_polls_left,
            "out": list(self._out),
            "busy": self._busy,
            "cmd_buf": bytes(self._cmd_buf),
            "app": self._app,
            "stream": self._stream,
            "write": write,
            "stats": dict(self.stats),
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self._overlay = {int(k): bytes(v) for k, v in dict(state.get("overlay", {})).items()}
        self.selected = bool(state.get("selected", False))
        self.spi_mode = bool(state.get("spi_mode", False))
        self.idle = bool(state.get("idle", True))
        self.ccs = bool(state.get("ccs", False))
        self.crc_enabled = bool(state.get("crc", False))
        self.block_len = int(state.get("block_len", BLOCK))
        self._init_polls_left = int(state.get("init_polls", self.acmd41_polls))
        self._out = deque(int(b) for b in state.get("out", []))
        self._busy = int(state.get("busy", 0))
        self._cmd_buf = bytearray(state.get("cmd_buf", b""))
        self._app = bool(state.get("app", False))
        stream = state.get("stream")
        self._stream = None if stream is None else int(stream)
        write = state.get("write")
        self._write = None if write is None else {**write, "buf": bytearray(write["buf"])}
        self.stats = dict(state.get("stats", self.stats))
