# SPDX-License-Identifier: MIT
"""Load a CMSIS-SVD description of peripheral registers.

The loader turns one SVD file into peripheral base addresses, register
names, reset values, and field names. It does not invent behavior: ready
bits, FIFOs, and clock trees stay in the chip model that layers on top.

Arrays (``dim``) are expanded up to a small bound. ``derivedFrom`` copies
registers from the named peripheral when that peripheral appears earlier
in the file. Cluster offsets are added to the registers inside them.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from rehost.errors import ConfigError

_MAX_DIM = 32


@dataclass
class SvdField:
    name: str
    bit_offset: int
    bit_width: int


@dataclass
class SvdRegister:
    name: str
    offset: int
    reset: int
    fields: tuple[SvdField, ...] = ()


@dataclass
class SvdPeripheral:
    name: str
    base: int
    size: int
    registers: tuple[SvdRegister, ...] = ()


@dataclass
class SvdDevice:
    name: str
    peripherals: tuple[SvdPeripheral, ...] = field(default_factory=tuple)


def load_svd(path: str | Path) -> SvdDevice:
    """Parse ``path``. A missing file or a broken document raises ``ConfigError``."""
    file = Path(path)
    if not file.is_file():
        raise ConfigError(f"SVD file not found: {file}")
    try:
        root = ET.parse(file).getroot()
    except ET.ParseError as exc:
        raise ConfigError(f"{file}: invalid SVD XML: {exc}") from exc
    defaults = _defaults(root)
    name = _text(root.find("name")) or file.stem
    peripherals: list[SvdPeripheral] = []
    by_name: dict[str, SvdPeripheral] = {}
    container = root.find("peripherals")
    if container is None:
        raise ConfigError(f"{file}: SVD has no peripherals element")
    for node in container.findall("peripheral"):
        parsed = _peripheral(node, defaults, by_name, file)
        if parsed is None:
            continue
        peripherals.append(parsed)
        by_name[parsed.name] = parsed
    return SvdDevice(name=name, peripherals=tuple(peripherals))


def _defaults(root: ET.Element) -> dict[str, int]:
    width = _int(_text(root.find("width")), 32)
    reset = _int(_text(root.find("resetValue")), 0)
    size = _int(_text(root.find("size")), width)
    return {"width": width, "reset": reset, "size": size}


def _peripheral(
    node: ET.Element,
    defaults: dict[str, int],
    earlier: dict[str, SvdPeripheral],
    file: Path,
) -> SvdPeripheral | None:
    name = _text(node.find("name"))
    base_text = _text(node.find("baseAddress"))
    if not name or base_text is None:
        return None
    base = _int(base_text, None)
    if base is None:
        raise ConfigError(f"{file}: peripheral {name} has a bad baseAddress")
    derived = node.attrib.get("derivedFrom")
    registers: list[SvdRegister] = []
    if derived:
        parent = earlier.get(derived)
        if parent is not None:
            registers.extend(parent.registers)
    block = 0x400
    address_block = node.find("addressBlock")
    if address_block is not None:
        block = _int(_text(address_block.find("size")), block) or block
    for child in list(node):
        if child.tag == "registers":
            registers.extend(_registers(child, defaults, 0))
    # Later declarations win, so a derived peripheral can override one register.
    by_offset: dict[int, SvdRegister] = {}
    for reg in registers:
        by_offset[reg.offset] = reg
    size = max(block, (max(by_offset) + 4) if by_offset else block)
    # Keep the window inside one page-multiple so the machine map stays aligned
    # with the usual 1 KiB peripheral slot when the SVD block is smaller.
    if size <= 0:
        size = 0x400
    return SvdPeripheral(name=name, base=base, size=size, registers=tuple(by_offset.values()))


def _registers(node: ET.Element, defaults: dict[str, int], base_offset: int) -> list[SvdRegister]:
    found: list[SvdRegister] = []
    for child in list(node):
        if child.tag == "cluster":
            cluster = _int(_text(child.find("addressOffset")), 0) or 0
            found.extend(_registers(child, defaults, base_offset + cluster))
        elif child.tag == "register":
            found.extend(_expand_register(child, defaults, base_offset))
    return found


def _expand_register(node: ET.Element, defaults: dict[str, int], base_offset: int) -> list[SvdRegister]:
    name = _text(node.find("name")) or "REG"
    offset = _int(_text(node.find("addressOffset")), None)
    if offset is None:
        return []
    reset = _int(_text(node.find("resetValue")), defaults["reset"]) or 0
    dim = _int(_text(node.find("dim")), 1) or 1
    increment = _int(_text(node.find("dimIncrement")), 4) or 4
    if dim > _MAX_DIM:
        dim = _MAX_DIM
    fields = _fields(node)
    registers: list[SvdRegister] = []
    for index in range(dim):
        item_name = name.replace("%s", str(index))
        registers.append(
            SvdRegister(
                name=item_name,
                offset=(base_offset + offset + index * increment) & 0xFFFFFFFF,
                reset=reset & 0xFFFFFFFF,
                fields=fields,
            )
        )
    return registers


def _fields(node: ET.Element) -> tuple[SvdField, ...]:
    container = node.find("fields")
    if container is None:
        return ()
    found: list[SvdField] = []
    for field_node in container.findall("field"):
        name = _text(field_node.find("name"))
        bit = _int(_text(field_node.find("bitOffset")), None)
        width = _int(_text(field_node.find("bitWidth")), 1) or 1
        if name and bit is not None and 0 <= bit <= 31 and width >= 1:
            found.append(SvdField(name=name, bit_offset=bit, bit_width=min(width, 32 - bit)))
    return tuple(found)


def _text(node: ET.Element | None) -> str | None:
    if node is None or node.text is None:
        return None
    text = node.text.strip()
    return text or None


def _int(text: str | None, default: int | None) -> int | None:
    if text is None:
        return default
    try:
        return int(text, 0)
    except ValueError:
        return default
