# SPDX-License-Identifier: MIT
"""Trinamic TMC2209 stepper driver, single-wire UART interface.

A bus-agnostic model of the register file and the datagram protocol from the
public TMC2209 datasheet (Rev. 1.09, section 5, "UART Interface"). Bytes go in
through :meth:`Tmc2209.feed`. A read request comes back as an eight byte reply.
How the bytes travel (a hardware USART, or a GPIO pin bit-banged by software
serial) is the attachment's job. See :mod:`rehost.devices.softserial` and the
``uart_tmc2209`` device kind in a board file.

Datagrams, least significant bit of each byte first on the wire, CRC8 with
polynomial 0x07 computed over the bytes in that bit order::

    read request   05  node  reg        crc          (4 bytes)
    write access   05  node  reg|0x80   d31..d24 d23..d16 d15..d8 d7..d0  crc  (8 bytes)
    read reply     05  FF    reg        d31..d24 d23..d16 d15..d8 d7..d0  crc  (8 bytes)

The sync byte only has to match in its low nibble (``0101``). A datagram for
another node address, or with a bad CRC, is ignored. IFCNT counts each valid
write datagram addressed to this node and wraps at 256.

Registers hold the datasheet reset values where the datasheet gives one. Where
it says "OTP" the model uses the value of an unprogrammed part (zero). Not
modeled: stepping (TSTEP stays at its idle value, MSCNT and the current
read-backs stay 0), sensorless homing results, OTP programming, and the analog
fault flags. DRV_STATUS reports standstill and the StealthChop bit.
"""

from __future__ import annotations

from typing import Any

from rehost.errors import ConfigError

SYNC = 0x05
MASTER_ADDRESS = 0xFF
VERSION = 0x21

GCONF = 0x00
GSTAT = 0x01
IFCNT = 0x02
SLAVECONF = 0x03
OTP_PROG = 0x04
OTP_READ = 0x05
IOIN = 0x06
FACTORY_CONF = 0x07
IHOLD_IRUN = 0x10
TPOWERDOWN = 0x11
TSTEP = 0x12
TPWMTHRS = 0x13
TCOOLTHRS = 0x14
VACTUAL = 0x22
SGTHRS = 0x40
SG_RESULT = 0x41
COOLCONF = 0x42
MSCNT = 0x6A
MSCURACT = 0x6B
CHOPCONF = 0x6C
DRV_STATUS = 0x6F
PWMCONF = 0x70
PWM_SCALE = 0x71
PWM_AUTO = 0x72

# address: (name, access, writable-bit mask, reset value)
#   access "rw"  read and write
#          "w"   write only (a read returns 0)
#          "r"   read only, value computed or fixed
#          "w1c" read, and a write of 1 clears the bit
_REGISTERS: dict[int, tuple[str, str, int, int]] = {
    GCONF: ("GCONF", "rw", 0x3FF, 0x00000001),  # I_scale_analog=1, the rest OTP (0)
    GSTAT: ("GSTAT", "w1c", 0x7, 0x00000001),  # reset flag set after power-up
    IFCNT: ("IFCNT", "r", 0, 0),
    SLAVECONF: ("SLAVECONF", "w", 0xF00, 0),
    OTP_PROG: ("OTP_PROG", "w", 0xFFFF, 0),
    OTP_READ: ("OTP_READ", "r", 0, 0),
    IOIN: ("IOIN", "r", 0, 0),
    FACTORY_CONF: ("FACTORY_CONF", "rw", 0x31F, 0),
    IHOLD_IRUN: ("IHOLD_IRUN", "w", 0x000F1F1F, 0),
    TPOWERDOWN: ("TPOWERDOWN", "w", 0xFF, 20),
    TSTEP: ("TSTEP", "r", 0, 0xFFFFF),
    TPWMTHRS: ("TPWMTHRS", "w", 0xFFFFF, 0),
    TCOOLTHRS: ("TCOOLTHRS", "w", 0xFFFFF, 0),
    VACTUAL: ("VACTUAL", "w", 0xFFFFFF, 0),
    SGTHRS: ("SGTHRS", "w", 0xFF, 0),
    SG_RESULT: ("SG_RESULT", "r", 0, 0),
    COOLCONF: ("COOLCONF", "w", 0xFFFF, 0),
    MSCNT: ("MSCNT", "r", 0, 0),
    MSCURACT: ("MSCURACT", "r", 0, 0),
    CHOPCONF: ("CHOPCONF", "rw", 0xFFFFFFFF, 0x10000053),
    DRV_STATUS: ("DRV_STATUS", "r", 0, 0),
    PWMCONF: ("PWMCONF", "rw", 0xFFFFFFFF, 0xC10D0024),
    PWM_SCALE: ("PWM_SCALE", "r", 0, 0),
    PWM_AUTO: ("PWM_AUTO", "r", 0, 0),
}

REGISTER_NAMES = {address: spec[0] for address, spec in _REGISTERS.items()}

_ST_IDLE = 0
_ST_NODE = 1
_ST_REG = 2
_ST_BODY = 3


def crc8(data: bytes | bytearray | list[int]) -> int:
    """TMC UART CRC8: polynomial 0x07, bytes consumed least significant bit first."""
    crc = 0
    for byte in data:
        for _ in range(8):
            if ((crc >> 7) ^ (byte & 1)) & 1:
                crc = ((crc << 1) ^ 0x07) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
            byte >>= 1
    return crc


def read_request(node: int, register: int) -> bytes:
    """The four bytes a master sends to read ``register`` of node ``node``."""
    body = bytes([SYNC, node & 0xFF, register & 0x7F])
    return body + bytes([crc8(body)])


def write_request(node: int, register: int, value: int) -> bytes:
    """The eight bytes a master sends to write ``value`` to ``register``."""
    body = bytes([SYNC, node & 0xFF, (register & 0x7F) | 0x80]) + (value & 0xFFFFFFFF).to_bytes(4, "big")
    return body + bytes([crc8(body)])


def read_reply(register: int, value: int) -> bytes:
    """The eight bytes a TMC2209 answers with."""
    body = bytes([SYNC, MASTER_ADDRESS, register & 0x7F]) + (value & 0xFFFFFFFF).to_bytes(4, "big")
    return body + bytes([crc8(body)])


class Tmc2209:
    """One TMC2209 behind a UART. Feed it the host's bytes, collect its reply."""

    def __init__(self, *, name: str = "tmc2209", address: int = 0) -> None:
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= 3:
            raise ConfigError(f"{name}: node address must be 0 to 3 (the MS1/MS2 pins), got {address!r}")
        self.name = name
        self.address = address
        self.regs: dict[int, int] = {}
        self.ifcnt = 0
        self.stats = {"reads": 0, "writes": 0, "bad_crc": 0, "other_node": 0, "sync_skips": 0}
        # Pin levels that reach IOIN. ENN is active low, so 0 means the driver is enabled.
        self.pins = {"enn": 0, "step": 0, "dir": 0, "diag": 0}
        self.power_on()

    # --- registers ---------------------------------------------------------------

    def power_on(self) -> None:
        """Power-up reset: registers to datasheet defaults, protocol state to idle."""
        self.regs = {address: spec[3] for address, spec in _REGISTERS.items() if spec[1] in ("rw", "w", "w1c")}
        self.ifcnt = 0
        self.reset_rx()

    def reset_rx(self) -> None:
        """Drop a partly received datagram (the host went quiet, or the line glitched)."""
        self._state = _ST_IDLE
        self._buf = bytearray()
        self._need = 0

    @property
    def reply_delay_bits(self) -> int:
        """Bit times between the end of a read request and the start of the reply (SLAVECONF.SENDDELAY)."""
        senddelay = (self.regs.get(SLAVECONF, 0) >> 8) & 0xF
        return 8 * (2 * (senddelay // 2) + 1)

    @property
    def pending(self) -> bool:
        """True while part of a datagram has been received."""
        return self._state != _ST_IDLE

    def read_register(self, register: int) -> int:
        register &= 0x7F
        spec = _REGISTERS.get(register)
        if spec is None:
            return 0
        access = spec[1]
        if access == "w":
            return 0
        if register == IFCNT:
            return self.ifcnt
        if register == IOIN:
            return self._ioin()
        if register == DRV_STATUS:
            return self._drv_status()
        if register == PWM_AUTO:
            pwm = self.regs[PWMCONF]
            return (((pwm >> 8) & 0xFF) << 16) | (pwm & 0xFF)
        if access == "r":
            return spec[3]
        return self.regs[register]

    def write_register(self, register: int, value: int) -> None:
        register &= 0x7F
        spec = _REGISTERS.get(register)
        if spec is None:
            return
        access, mask = spec[1], spec[2]
        value &= 0xFFFFFFFF
        if access == "w1c":
            self.regs[register] &= ~(value & mask)
        elif access in ("rw", "w"):
            self.regs[register] = value & mask

    def _ioin(self) -> int:
        value = VERSION << 24
        value |= self.pins["enn"] & 1
        value |= (self.address & 1) << 2  # MS1
        value |= ((self.address >> 1) & 1) << 3  # MS2
        value |= (self.pins["diag"] & 1) << 4
        value |= 1 << 6  # PDN_UART idles high
        value |= (self.pins["step"] & 1) << 7
        value |= ((self.regs[GCONF] >> 2) & 1) << 8  # SPREAD_EN follows the register
        value |= (self.pins["dir"] & 1) << 9
        return value

    def _drv_status(self) -> int:
        stealth = 0 if (self.regs[GCONF] >> 2) & 1 else 1
        return (1 << 31) | (stealth << 30)  # standstill, StealthChop when SpreadCycle is off

    # --- datagram protocol ---------------------------------------------------------

    def feed(self, byte: int) -> bytes:
        """Take one byte from the host. Returns the reply datagram, or ``b""``."""
        byte &= 0xFF
        if self._state == _ST_IDLE:
            if byte & 0x0F != SYNC:
                self.stats["sync_skips"] += 1
                return b""
            self._buf = bytearray([byte])
            self._state = _ST_NODE
            return b""
        self._buf.append(byte)
        if self._state == _ST_NODE:
            self._state = _ST_REG
            return b""
        if self._state == _ST_REG:
            # Bit 7 of the register byte picks write (8 bytes) or read (4 bytes).
            self._need = 8 if byte & 0x80 else 4
            self._state = _ST_BODY
        if len(self._buf) < self._need:
            return b""
        datagram = bytes(self._buf)
        self.reset_rx()
        return self._complete(datagram)

    def _complete(self, datagram: bytes) -> bytes:
        if crc8(datagram[:-1]) != datagram[-1]:
            self.stats["bad_crc"] += 1
            return b""
        if datagram[1] != self.address:
            self.stats["other_node"] += 1
            return b""
        register = datagram[2] & 0x7F
        if datagram[2] & 0x80:
            self.write_register(register, int.from_bytes(datagram[3:7], "big"))
            self.ifcnt = (self.ifcnt + 1) & 0xFF
            self.stats["writes"] += 1
            return b""
        self.stats["reads"] += 1
        return read_reply(register, self.read_register(register))

    # --- snapshots -------------------------------------------------------------------

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "regs": dict(self.regs),
            "ifcnt": self.ifcnt,
            "pins": dict(self.pins),
            "stats": dict(self.stats),
            "state": self._state,
            "buf": bytes(self._buf),
            "need": self._need,
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        self.regs = {int(k): int(v) for k, v in state["regs"].items()}
        self.ifcnt = int(state["ifcnt"])
        self.pins = {k: int(v) for k, v in state["pins"].items()}
        self.stats = {k: int(v) for k, v in state["stats"].items()}
        self._state = int(state["state"])
        self._buf = bytearray(state["buf"])
        self._need = int(state["need"])
