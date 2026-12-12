# SPDX-License-Identifier: MIT
"""STM32F1 / GD32F103 DMA1 (and high-density DMA2), RM0008 channel model."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.errors import ConfigError
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine
from rehost.peripherals import create_peripheral

DMA1 = 0x40020000
DMA2 = 0x40020400
USART1 = 0x40013800
USART1_DR = USART1 + 0x04
ADC1_DR = 0x40012400 + 0x4C
SRAM = 0x20000000
FLASH = 0x08000000

EN = 1 << 0
TCIE = 1 << 1
HTIE = 1 << 2
TEIE = 1 << 3
DIR = 1 << 4
CIRC = 1 << 5
PINC = 1 << 6
MINC = 1 << 7
MEM2MEM = 1 << 14


def _psize(code: int) -> int:
    return (code & 3) << 8


def _msize(code: int) -> int:
    return (code & 3) << 10


def _ccr(channel: int) -> int:
    return 0x08 + 0x14 * (channel - 1)


def _gif(channel: int) -> int:
    return 1 << (4 * (channel - 1))


def _tcif(channel: int) -> int:
    return 1 << (4 * (channel - 1) + 1)


def _htif(channel: int) -> int:
    return 1 << (4 * (channel - 1) + 2)


def _teif(channel: int) -> int:
    return 1 << (4 * (channel - 1) + 3)


def _machine(chip: str = "stm32f103", devices: list | None = None) -> Machine:
    body: dict = {
        "name": "dma",
        "arch": "cortex-m",
        "chip": chip,
        "run": {
            "execution": "instruction",
            "timeout_ms": 2000,
            "max_instructions": 5000,
            "halt_on_bkpt": True,
        },
    }
    if devices:
        body["devices"] = devices
    return Machine(parse_config(body))


def _rd(machine: Machine, address: int) -> int:
    return machine.read_mmio(address, 4)


def _wr(machine: Machine, address: int, value: int) -> None:
    machine.write_mmio(address, value, 4)


def _arm(
    machine: Machine,
    channel: int,
    *,
    base: int = DMA1,
    cpar: int,
    cmar: int,
    count: int,
    ccr: int,
) -> None:
    origin = base + _ccr(channel)
    _wr(machine, origin + 8, cpar)
    _wr(machine, origin + 12, cmar)
    _wr(machine, origin + 4, count)
    _wr(machine, origin, ccr)


def test_high_density_and_gd32_map_dma1_and_dma2_medium_density_maps_dma1_only():
    for chip in ("stm32f103", "gd32f103"):
        machine = _machine(chip)
        dma1 = machine.peripheral("dma1")
        dma2 = machine.peripheral("dma2")
        assert dma1.plugin_name == "stm32f1_dma" and dma1.base == DMA1
        assert dma1.channels == 7 and dma1.irq_base == 11
        assert dma2.plugin_name == "stm32f1_dma" and dma2.base == DMA2
        assert dma2.channels == 5 and dma2.irq_base == 56
        assert "idle" in dma1.debug_lines()[0]
    medium = _machine("stm32f103c8")
    assert medium.peripheral("dma1").channels == 7
    with pytest.raises(KeyError, match="dma2"):
        medium.peripheral("dma2")


def test_channel_count_and_irq_base_are_bounded():
    with pytest.raises(ConfigError, match="channels"):
        create_peripheral(
            "stm32f1_dma", name="dma1", base=DMA1, size=0x400, config={"channels": 0}
        )
    with pytest.raises(ConfigError, match="channels"):
        create_peripheral(
            "stm32f1_dma", name="dma1", base=DMA1, size=0x400, config={"channels": 8}
        )
    with pytest.raises(ConfigError, match="irq_base"):
        create_peripheral(
            "stm32f1_dma",
            name="dma1",
            base=DMA1,
            size=0x400,
            config={"channels": 7, "irq_base": 250},
        )


def test_register_layout_isr_is_read_only_and_channel_7_moves_a_word():
    machine = _machine()
    # Channel 1 at 0x08, channel 7 at 0x80. CNDTR is 16 bits. CCR drops bit 15 up.
    _wr(machine, DMA1 + 0x08, 0xFFFF_8000)
    assert _rd(machine, DMA1 + 0x08) == 0
    _wr(machine, DMA1 + 0x0C, 0x1_0004)
    assert _rd(machine, DMA1 + 0x0C) == 4
    _wr(machine, DMA1 + 0x10, 0x2000_0100)
    _wr(machine, DMA1 + 0x14, 0x2000_0200)
    assert _rd(machine, DMA1 + 0x10) == 0x2000_0100
    assert _rd(machine, DMA1 + 0x14) == 0x2000_0200
    assert _rd(machine, DMA1 + 0x04) == 0  # IFCR reads as 0
    _wr(machine, DMA1 + _ccr(7) + 8, 0x1111_2222)
    _wr(machine, DMA1 + _ccr(7) + 12, 0x3333_4444)
    assert _rd(machine, DMA1 + 0x88) == 0x1111_2222
    assert _rd(machine, DMA1 + 0x8C) == 0x3333_4444
    # Enabling with CNDTR 0 clears EN, keeps the other CCR bits, and sets no flag.
    _wr(machine, DMA1 + 0x0C, 0)
    _wr(machine, DMA1 + 0x08, 0xFFFF_FFFF)
    assert _rd(machine, DMA1 + 0x08) == 0x7FFE
    assert _rd(machine, DMA1) == 0

    machine.write_memory(SRAM, (0xA1B2C3D4).to_bytes(4, "little"))
    _arm(
        machine,
        7,
        cpar=SRAM,
        cmar=SRAM + 0x20,
        count=1,
        ccr=EN | TCIE | PINC | MINC | MEM2MEM | _psize(2) | _msize(2),
    )
    assert machine.read_memory(SRAM + 0x20, 4) == (0xA1B2C3D4).to_bytes(4, "little")
    assert _rd(machine, DMA1) & _tcif(7)
    assert 17 in machine.backend.pending_irqs
    frozen = _rd(machine, DMA1)
    _wr(machine, DMA1, 0)
    assert _rd(machine, DMA1) == frozen  # ISR ignores writes
    assert "ch7" in machine.peripheral("dma1").debug_lines()[0]


def test_ifcr_cgif_clears_the_channel_and_a_single_bit_clears_gif_only_when_quiet():
    machine = _machine()
    src = SRAM
    machine.write_memory(src, b"\x10\x20\x30\x40")
    _arm(
        machine,
        1,
        cpar=src,
        cmar=src + 0x40,
        count=4,
        ccr=EN | PINC | MINC | MEM2MEM,
    )
    # Half of 4 and the end: GIF, TCIF, HTIF. No IRQ (TCIE and HTIE are clear).
    assert _rd(machine, DMA1) & 0xF == _gif(1) | _tcif(1) | _htif(1)
    assert 11 not in machine.backend.pending_irqs
    _wr(machine, DMA1 + 4, _tcif(1))  # CTCIF1
    assert _rd(machine, DMA1) & 0xF == _gif(1) | _htif(1)
    _wr(machine, DMA1 + 4, _htif(1))  # CHTIF1, last flag, so GIF drops too
    assert _rd(machine, DMA1) & 0xF == 0

    machine.write_memory(src + 0x80, b"abcd")
    _arm(
        machine,
        4,
        cpar=src + 0x80,
        cmar=src + 0x90,
        count=4,
        ccr=EN | PINC | MINC | MEM2MEM | TCIE,
    )
    assert _rd(machine, DMA1) & (_gif(4) | _tcif(4) | _htif(4)) == _gif(4) | _tcif(4) | _htif(4)
    assert 14 in machine.backend.pending_irqs
    _wr(machine, DMA1 + 4, _gif(4))  # CGIF4
    assert _rd(machine, DMA1) & 0xF000 == 0
    assert machine.read_memory(src + 0x90, 4) == b"abcd"


def test_cteif_clears_a_transfer_error_without_touching_another_channel():
    machine = _machine()
    machine.write_memory(SRAM, b"\x11\x22\x33\x44")
    _arm(
        machine,
        1,
        cpar=SRAM + 1,  # halfword source is misaligned
        cmar=SRAM + 0x40,
        count=2,
        ccr=EN | TEIE | PINC | MINC | MEM2MEM | _psize(1) | _msize(1),
    )
    assert _rd(machine, DMA1) & (_gif(1) | _teif(1)) == _gif(1) | _teif(1)
    assert not _rd(machine, DMA1) & _tcif(1)
    assert _rd(machine, DMA1 + _ccr(1) + 4) == 2  # nothing moved
    assert machine.read_memory(SRAM + 0x40, 4) == b"\x00\x00\x00\x00"
    assert 11 in machine.backend.pending_irqs
    _arm(
        machine,
        2,
        cpar=SRAM,
        cmar=SRAM + 0x50,
        count=1,
        ccr=EN | MEM2MEM | PINC | MINC,
    )
    _wr(machine, DMA1 + 4, _teif(1))  # CTEIF1
    assert not _rd(machine, DMA1) & (_gif(1) | _teif(1))
    assert _rd(machine, DMA1) & _tcif(2)


def test_usart1_tx_dma_channel4_writes_dr_sets_tcif_and_pends_irq_14():
    machine = _machine()
    payload = b"Hello"
    machine.write_memory(SRAM, payload)
    _wr(machine, USART1 + 0x0C, (1 << 13) | (1 << 3))  # UE | TE
    _wr(machine, USART1 + 0x14, 1 << 7)  # CR3.DMAT
    _arm(
        machine,
        4,
        cpar=USART1_DR,
        cmar=SRAM,
        count=len(payload),
        ccr=EN | TCIE | DIR | MINC,  # 8-bit, normal, memory to peripheral
    )
    usart = machine.peripheral("usart1")
    assert bytes(usart.tx) == payload
    assert _rd(machine, DMA1) & (_gif(4) | _tcif(4)) == _gif(4) | _tcif(4)
    assert _rd(machine, DMA1) & _htif(4)  # 5 bytes: half is 2
    assert _rd(machine, DMA1 + _ccr(4) + 4) == 0
    assert not _rd(machine, DMA1 + _ccr(4)) & EN
    assert _rd(machine, DMA1 + _ccr(4) + 12) == SRAM  # CMAR stays the programmed address
    assert 14 in machine.backend.pending_irqs
    line = machine.peripheral("dma1").debug_lines()[0]
    assert line.startswith("dma1:") and "ch4" in line and "isr" in line

    # A later 0→1 on EN runs another burst. The UART plugin records both.
    _wr(machine, DMA1 + _ccr(4) + 4, len(payload))
    _wr(machine, DMA1 + _ccr(4), EN | TCIE | DIR | MINC)
    assert bytes(usart.tx) == payload + payload


def test_adc1_dr_circular_dma_channel1_reloads_and_pends_irq_11_once():
    sample = 0x0ABC
    machine = _machine(
        devices=[{"name": "sense", "kind": "adc", "peripheral": "adc1", "channel": 0, "value": sample}]
    )
    adc = ADC1_DR - 0x4C
    _wr(machine, adc + 0x08, 1)  # ADON
    _wr(machine, adc + 0x08, 1 | (1 << 22))  # SWSTART, SQ1 is channel 0
    assert _rd(machine, adc) & (1 << 1)  # EOC
    # The converter's DR lives in the plugin. The bus mirror is still zero.
    assert machine.read_memory(ADC1_DR, 2) == b"\x00\x00"
    dest = SRAM + 0x100
    machine.write_memory(dest, b"\xff" * 16)
    count = 4
    _arm(
        machine,
        1,
        cpar=ADC1_DR,
        cmar=dest,
        count=count,
        ccr=EN | TCIE | CIRC | MINC | _psize(1) | _msize(1),  # halfword, peripheral to memory
    )
    assert machine.read_memory(dest, count * 2) == sample.to_bytes(2, "little") * count
    assert machine.read_memory(dest + count * 2, 1) == b"\xff"  # one pass, pointer stops
    assert not _rd(machine, adc) & (1 << 1)  # each DR read cleared EOC
    assert _rd(machine, DMA1 + _ccr(1) + 4) == count
    assert _rd(machine, DMA1 + _ccr(1)) & EN
    assert _rd(machine, DMA1) & 0xF == _gif(1) | _tcif(1) | _htif(1)
    assert 11 in machine.backend.pending_irqs
    # Still enabled: a write of CNDTR is ignored, and writing EN again does not restart.
    _wr(machine, DMA1 + _ccr(1) + 4, 1)
    assert _rd(machine, DMA1 + _ccr(1) + 4) == count
    _wr(machine, DMA1 + _ccr(1), EN | CIRC | MINC | _psize(1) | _msize(1))  # drop TCIE, keep EN
    assert machine.read_memory(dest + count * 2, 1) == b"\xff"
    assert _rd(machine, DMA1 + _ccr(1)) & TCIE  # configuration sticks while EN is set


def test_circular_usart_rx_consumes_the_queue_once():
    machine = _machine()
    usart = machine.peripheral("usart1")
    usart.queue_rx(b"WXYZ")
    dest = SRAM + 0x180
    machine.write_memory(dest, b"\xff" * 8)
    _arm(
        machine,
        5,
        cpar=USART1_DR,
        cmar=dest,
        count=4,
        ccr=EN | TCIE | CIRC | MINC,
    )
    assert machine.read_memory(dest, 4) == b"WXYZ"
    assert machine.read_memory(dest + 4, 1) == b"\xff"
    assert usart.rx == bytearray()
    assert _rd(machine, DMA1 + _ccr(5) + 4) == 4
    assert _rd(machine, DMA1 + _ccr(5)) & EN
    assert 15 in machine.backend.pending_irqs


def test_memory_to_memory_widths_directions_and_increments():
    machine = _machine()
    src = SRAM
    machine.write_memory(src, bytes(range(1, 33)))

    def go(channel: int, origin: int, dest: int, count: int, ccr: int) -> None:
        _arm(machine, channel, cpar=origin, cmar=dest, count=count, ccr=ccr | EN | MEM2MEM)

    # 8-bit, both pointers move. DIR=0: CPAR is the source.
    go(1, src, src + 0x40, 8, PINC | MINC)
    assert machine.read_memory(src + 0x40, 8) == bytes(range(1, 9))
    assert not _rd(machine, DMA1 + _ccr(1)) & EN
    assert _rd(machine, DMA1 + _ccr(1) + 4) == 0

    # PINC clear: the same source byte is written at each memory step.
    go(2, src, src + 0x50, 4, MINC)
    assert machine.read_memory(src + 0x50, 4) == b"\x01\x01\x01\x01"

    # MINC clear: the last source byte is what remains at the one destination.
    go(3, src, src + 0x60, 4, PINC)
    assert machine.read_memory(src + 0x60, 1) == bytes([4])

    # 16-bit and 32-bit, both increment.
    go(4, src, src + 0x70, 4, PINC | MINC | _psize(1) | _msize(1))
    assert machine.read_memory(src + 0x70, 8) == bytes(range(1, 9))
    go(5, src + 8, src + 0x80, 2, PINC | MINC | _psize(2) | _msize(2))
    assert machine.read_memory(src + 0x80, 8) == bytes(range(9, 17))

    # DIR=1: CMAR is the source, CPAR is the destination.
    go(6, src + 0x90, src + 16, 4, DIR | PINC | MINC)
    assert machine.read_memory(src + 0x90, 4) == bytes(range(17, 21))

    # 8-bit peripheral into 32-bit memory, one item per count (no FIFO packing).
    go(7, src, src + 0xA0, 2, PINC | MINC | _psize(0) | _msize(2))
    assert machine.read_memory(src + 0xA0, 8) == b"\x01\x00\x00\x00\x02\x00\x00\x00"

    # CIRC with MEM2MEM is one-shot: EN clears and the count is not reloaded.
    _arm(
        machine,
        1,
        cpar=src,
        cmar=src + 0xB0,
        count=4,
        ccr=EN | CIRC | MEM2MEM | PINC | MINC | TCIE,
    )
    assert machine.read_memory(src + 0xB0, 4) == bytes(range(1, 5))
    assert _rd(machine, DMA1 + _ccr(1) + 4) == 0
    assert not _rd(machine, DMA1 + _ccr(1)) & EN


def test_one_item_sets_tc_but_not_ht_and_htie_alone_pends():
    machine = _machine()
    machine.write_memory(SRAM, b"\x5a\x5a")
    _arm(machine, 1, cpar=SRAM, cmar=SRAM + 0x10, count=1, ccr=EN | TCIE | MEM2MEM | PINC | MINC)
    assert _rd(machine, DMA1) & 0xF == _gif(1) | _tcif(1)
    assert 11 in machine.backend.pending_irqs

    fresh = _machine()
    fresh.write_memory(SRAM, b"\x01\x02\x03\x04")
    _arm(fresh, 1, cpar=SRAM, cmar=SRAM + 0x10, count=4, ccr=EN | HTIE | MEM2MEM | PINC | MINC)
    assert _rd(fresh, DMA1) & (_htif(1) | _tcif(1)) == _htif(1) | _tcif(1)
    assert 11 in fresh.backend.pending_irqs


def test_reserved_size_and_a_read_only_destination_set_teif():
    machine = _machine()
    machine.write_memory(SRAM, b"\xab")
    _arm(
        machine,
        1,
        cpar=SRAM,
        cmar=SRAM + 0x10,
        count=1,
        ccr=EN | TEIE | MEM2MEM | PINC | MINC | _psize(3),
    )
    assert _rd(machine, DMA1) & _teif(1)
    assert not _rd(machine, DMA1) & _tcif(1)
    assert machine.read_memory(SRAM + 0x10, 1) == b"\x00"
    assert 11 in machine.backend.pending_irqs

    _wr(machine, DMA1 + 4, _gif(1))
    _arm(
        machine,
        1,
        cpar=SRAM,
        cmar=FLASH,
        count=1,
        ccr=EN | TEIE | MEM2MEM | MINC,
    )
    assert _rd(machine, DMA1) & _teif(1)
    assert machine.read_memory(FLASH, 1) == b"\x00"
    assert not _rd(machine, DMA1 + _ccr(1)) & EN


def test_dma2_channel5_irq_60_and_channel6_is_not_a_channel():
    machine = _machine()
    machine.write_memory(SRAM, b"\x42")
    _arm(
        machine,
        5,
        base=DMA2,
        cpar=SRAM,
        cmar=SRAM + 0x30,
        count=1,
        ccr=EN | TCIE | MEM2MEM | PINC | MINC,
    )
    assert machine.read_memory(SRAM + 0x30, 1) == b"\x42"
    assert _rd(machine, DMA2) & _tcif(5)
    assert 60 in machine.backend.pending_irqs
    # The address a sixth channel would occupy is ordinary storage on DMA2.
    ghost = DMA2 + _ccr(6)
    _wr(machine, ghost + 4, 1)
    _wr(machine, ghost + 8, SRAM)
    _wr(machine, ghost + 12, SRAM + 0x31)
    _wr(machine, ghost, EN | TCIE | MEM2MEM | PINC | MINC)
    assert _rd(machine, ghost) & EN
    assert machine.read_memory(SRAM + 0x31, 1) == b"\x00"
    assert 61 not in machine.backend.pending_irqs


def test_unbound_channel_sets_teif_and_does_not_need_a_machine():
    dma = create_peripheral("stm32f1_dma", name="dma1", base=DMA1, size=0x400, config={})
    dma.write(0x0C, 4, 1)
    dma.write(0x10, 4, SRAM)
    dma.write(0x14, 4, SRAM + 0x10)
    dma.write(0x08, 4, EN | TEIE | MEM2MEM | PINC | MINC)
    assert dma.read(0x00, 4) & (_gif(1) | _teif(1)) == _gif(1) | _teif(1)
    assert not dma.read(0x08, 4) & EN


def test_snapshot_restore_keeps_flags_and_the_channel_stays_modeled():
    machine = _machine()
    machine.write_memory(SRAM, b"xyz")
    _arm(machine, 1, cpar=SRAM, cmar=SRAM + 0x20, count=3, ccr=EN | TCIE | MEM2MEM | PINC | MINC)
    dma = machine.peripheral("dma1")
    saved = dma.snapshot_state()
    _wr(machine, DMA1 + 4, _gif(1))
    assert _rd(machine, DMA1) == 0
    dma.restore_state(saved)
    assert _rd(machine, DMA1) & (_gif(1) | _tcif(1))
    _rd(machine, DMA1 + _ccr(1))
    assert dma.last_modeled
    _wr(machine, DMA1 + _ccr(1) + 4, 3)
    _wr(machine, DMA1 + _ccr(1), EN | MEM2MEM | PINC | MINC)
    assert machine.read_memory(SRAM + 0x20, 3) == b"xyz"


def _vector_table(*handlers: tuple[int, str], sp: int = 0x2000C000) -> str:
    by_exc = dict(handlers)
    lines = [f".word {sp:#x}", ".thumb_word reset"]
    for exc in range(2, 31):
        handler = by_exc.get(exc)
        lines.append(f".thumb_word {handler}" if handler else ".word 0")
    return "\n".join(lines) + "\n"


def test_guest_dma1_channel4_irq_handler_sees_the_usart1_bytes():
    # IRQ 14 is exception 30. The handler is DMA1_Channel4_IRQHandler.
    source = _vector_table((30, "dma1_channel4")) + """
        reset:
            movw r4, #0
            movt r4, #0x2000
            movw r1, #0x4241
            movt r1, #0x4443
            str r1, [r4, #0]
            movw r0, #0xe100
            movt r0, #0xe000
            movs r1, #1
            lsls r1, r1, #14
            str r1, [r0, #0]
            movw r0, #0x3800
            movt r0, #0x4001
            movw r1, #0x2008
            str r1, [r0, #12]
            movs r1, #128
            str r1, [r0, #20]
            movw r0, #0
            movt r0, #0x4002
            movw r1, #0x3804
            movt r1, #0x4001
            str r1, [r0, #76]
            str r4, [r0, #80]
            movs r1, #4
            str r1, [r0, #72]
            movs r1, #147
            str r1, [r0, #68]
            nop
            bkpt #0
        dma1_channel4:
            movw r0, #0
            movt r0, #0x4002
            movw r1, #0x1000
            str r1, [r0, #4]
            movw r2, #0x10
            movt r2, #0x2000
            movs r3, #1
            str r3, [r2, #0]
            bx lr
    """
    machine = _machine()
    image, _labels = assemble_image(source, base=FLASH)
    machine.load_image(image)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert bytes(machine.peripheral("usart1").tx) == b"ABCD"
    assert machine.read_u32(0x20000010) == 1
    assert _rd(machine, DMA1) & 0xF000 == 0
    assert _rd(machine, DMA1 + _ccr(4) + 4) == 0
    assert not _rd(machine, DMA1 + _ccr(4)) & EN
    assert 14 not in machine.backend.pending_irqs
