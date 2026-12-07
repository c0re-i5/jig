# SPDX-License-Identifier: MIT
"""Thumb instruction lengths shared by the block hook and the poll decoder.

A Thumb-2 instruction is 32 bits when the top five bits of the first
halfword are ``11101``, ``11110``, or ``11111``. Everything else is 16 bits.
"""

from __future__ import annotations


def thumb_length(first_half: int) -> int:
    """Return 4 for a Thumb-2 instruction and 2 for a Thumb-1 instruction."""
    if (first_half & 0xFFFF) >> 11 >= 0x1D:
        return 4
    return 2


def is_thumb32(first_half: int) -> bool:
    return thumb_length(first_half) == 4
