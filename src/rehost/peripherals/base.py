# SPDX-License-Identifier: MIT
"""Peripheral plugin contract.

A plugin owns the registers behind one memory region. The machine calls
``read`` and ``write`` with offsets from the region base. Sizes are 1, 2, or
4 bytes. Snapshot methods return plain data so they can be restored after a
fuzz iteration or written to JSON.
"""

from __future__ import annotations

import logging
from typing import Any

from rehost.config import parse_int, parse_u32
from rehost.errors import ConfigError
from rehost.memory import access_mask

logger = logging.getLogger(__name__)

# A chip profile stores a CMSIS-SVD register map under this key on whatever
# plugin sits at the peripheral's base. It is not a behavior knob, so every
# plugin accepts it even when the subclass replaces ``config_keys``.
_SVD_KEY = "svd"


def extract_field(word: int, offset: int, size: int, word_offset: int) -> int:
    shift = 8 * (offset - word_offset)
    return (word >> shift) & access_mask(size)


def insert_field(word: int, offset: int, size: int, word_offset: int, value: int) -> int:
    shift = 8 * (offset - word_offset)
    field = access_mask(size) << shift
    return (word & ~field) | ((value & access_mask(size)) << shift)


def parse_svd_overlay(raw: object, *, what: str = "svd") -> dict[int, dict[str, object]]:
    """Parse a ``config['svd']`` map of offset to ``{name, reset, fields}``.

    An integer spec is a reset value. Field bit numbers may be ints or
    numeric strings, which is how a chip profile spells the SVD.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{what} overlay must be a mapping of offset to register spec")
    parsed: dict[int, dict[str, object]] = {}
    for key, spec in raw.items():
        offset = parse_u32(key, what=f"{what} register offset")
        if isinstance(spec, int) and not isinstance(spec, bool):
            spec = {"reset": spec}
        if not isinstance(spec, dict):
            raise ConfigError(f"{what} register {offset:#x} spec must be a mapping")
        fields_raw = spec.get("fields") or {}
        fields: dict[int, str] = {}
        if isinstance(fields_raw, dict):
            for bit, field_name in fields_raw.items():
                if isinstance(field_name, str):
                    fields[parse_int(bit, what=f"{what} register {offset:#x} field")] = field_name
        cleaned = dict(spec)
        cleaned["fields"] = fields
        parsed[offset] = cleaned
    return parsed


class Peripheral:
    """Base class. Subclasses override ``read`` and ``write``.

    ``config['svd']`` is reserved on every plugin. A chip profile attaches
    the vendor register map there. Names are what a poll log prints.
    Resets fill registers the subclass does not already drive. A register
    the subclass implements keeps the subclass's value.
    """

    plugin_name: str = ""
    config_keys: frozenset[str] = frozenset({"read_default"})

    def __init__(
        self,
        *,
        name: str,
        base: int,
        size: int,
        config: dict[str, Any] | None = None,
        read_default: int = 0,
    ) -> None:
        self.name = name
        self.base = base
        self.size = size
        self.config = dict(config or {})
        unknown = sorted(set(self.config) - set(self.config_keys) - {_SVD_KEY})
        if unknown:
            kind = self.plugin_name or self.__class__.__name__
            raise ConfigError(
                f"peripheral {kind} on region {name} does not accept config field(s): "
                + ", ".join(unknown)
            )
        if "read_default" in self.config:
            self.read_default = int(self.config["read_default"])
        else:
            self.read_default = int(read_default)
        self._logged: set[tuple[str, int, int]] = set()
        # A read sets this. True means a model produced the value and the
        # poll loop must not replace it.
        self.last_modeled = True
        self._svd_names: dict[int, str] = {}
        self._svd_fields: dict[int, dict[int, str]] = {}
        self._svd_cells: dict[int, int] = {}
        if _SVD_KEY in self.config:
            self._load_svd_overlay()

    def _load_svd_overlay(self) -> None:
        overlay = parse_svd_overlay(self.config.get(_SVD_KEY), what=f"{self.name} svd")
        for offset, spec in overlay.items():
            reg_name = spec.get("name")
            if isinstance(reg_name, str):
                self._svd_names[offset] = reg_name
            fields = spec.get("fields") or {}
            if isinstance(fields, dict) and fields:
                self._svd_fields[offset] = {int(bit): field_name for bit, field_name in fields.items()}
            if "reset" in spec:
                self._svd_cells[offset] = parse_u32(spec["reset"], what=f"{self.name} svd reset")

    def describe_access(self, offset: int, bit: int | None) -> str:
        """Name used when a poll of this offset is logged."""
        word = offset & ~3
        reg = self._svd_names.get(word)
        if reg:
            title = f"{self.name.upper()}.{reg}"
            if bit is None:
                return title
            field_name = self._svd_fields.get(word, {}).get(bit)
            if field_name:
                return f"{title} bit {field_name}"
            return f"{title} bit {bit}"
        if bit is None:
            return f"{self.name}+{offset:#x}"
        return f"{self.name}+{offset:#x} bit {bit}"

    def overlay_word(self, offset: int, size: int) -> int | None:
        """SVD reset for one access, or None when this offset is not in the overlay."""
        if size not in (1, 2, 4):
            return None
        word = offset & ~3
        if word not in self._svd_cells:
            return None
        if offset < 0 or offset + size > word + 4 or offset + size > self.size:
            return None
        return self._svd_cells[word]

    def unhandled_read(self, offset: int, size: int) -> int:
        """Value for a register this behavior does not drive.

        The SVD reset is used when the overlay names that word. The read
        stays unmodeled so a poll can still satisfy a wait on it. With no
        overlay entry the access is logged and ``read_default`` is returned.
        """
        shown = self.overlay_word(offset, size)
        if shown is not None:
            self.last_modeled = False
            return extract_field(shown, offset, size, offset & ~3)
        self.log_unhandled("read", offset, size, None)
        return self.read_default & access_mask(size)

    def accept_poll(self, offset: int, size: int, value: int) -> None:
        """Store a value the poll loop decided this register should read as."""
        word = offset & ~3
        if word not in self._svd_cells or size not in (1, 2, 4):
            return None
        if offset < 0 or offset + size > word + 4:
            return None
        self._svd_cells[word] = insert_field(self._svd_cells[word], offset, size, word, value) & 0xFFFFFFFF
        return None

    def read(self, offset: int, size: int) -> int:
        return self.unhandled_read(offset, size)

    def write(self, offset: int, size: int, value: int) -> None:
        self.log_unhandled("write", offset, size, value)

    def snapshot_state(self) -> dict[str, Any]:
        return {}

    def restore_state(self, state: dict[str, Any]) -> None:
        return None

    def debug_lines(self) -> list[str]:
        return []

    def require_aligned(self, offset: int, *, what: str) -> None:
        if offset % 4 != 0:
            raise ConfigError(f"{self.name} {what} offset {offset:#x} must be 4-byte aligned")
        if offset < 0 or offset + 4 > self.size:
            raise ConfigError(
                f"{self.name} {what} at {offset:#x} does not fit in a {self.size:#x}-byte region"
            )

    def log_unhandled(self, kind: str, offset: int, size: int, value: int | None) -> None:
        """Log an unimplemented access once at INFO, then at DEBUG."""
        key = (kind, offset, size)
        address = self.base + offset
        if kind == "read":
            message = (
                "unhandled MMIO read %s+%#x (%#x) size %d; returning default %#x"
            )
            args = (self.name, offset, address, size, self.read_default)
        else:
            message = "unhandled MMIO write %s+%#x (%#x) size %d value %s; ignored"
            args = (self.name, offset, address, size, None if value is None else hex(value))
        if key in self._logged:
            logger.debug(message, *args)
        else:
            self._logged.add(key)
            logger.info(message, *args)
