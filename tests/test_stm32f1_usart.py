# SPDX-License-Identifier: MIT
"""STM32F103 / GD32F103 USART: level-triggered RXNE."""

from __future__ import annotations

import pytest

from rehost.config import parse_config
from rehost.fixtures.assemble import assemble_image
from rehost.machine import Machine

USART1 = 0x40013800
SR, DR = 0x00, 0x04
RXNE = 1 << 5
# External IRQ 37 is exception 53. ISER1 (0xE000E104) bit 5 enables it.
# .zero 204 is exceptions 2..52, so the next word is that vector.
# SRAM +0 is the byte count, +4 the entry count, +0x10 the received words.
_IRQ_USART1 = 37

# One byte per entry, the SPL / HAL shape: test SR.RXNE, read DR once, return.
# r0-r3 are the only registers the handler writes.
_BURST = b"ABCD"
_RX_PROG = f"""
        .word 0x20005000
        .thumb_word reset
        .zero 204
        .thumb_word usart1_irq
reset:
        movw r0, #0xe104
        movt r0, #0xe000
        movs r1, #0x20
        str r1, [r0, #0]
wait_rx:
        movw r0, #0
        movt r0, #0x2000
        ldr r1, [r0, #0]
        cmp r1, #{len(_BURST)}
        bne wait_rx
        bkpt #0
usart1_irq:
        movw r0, #0
        movt r0, #0x2000
        ldr r1, [r0, #4]
        adds r1, #1
        str r1, [r0, #4]
        movw r1, #0x3800
        movt r1, #0x4001
        ldr r2, [r1, #0]
        movs r3, #0x20
        ands r2, r3
        beq usart1_irq_out
        ldr r2, [r1, #4]
        ldr r3, [r0, #0]
        lsls r1, r3, #2
        adds r1, r0
        str r2, [r1, #16]
        adds r3, #1
        str r3, [r0, #0]
usart1_irq_out:
        bx lr
"""

_PORTS = (
    ("usart1", 0x40013800, 37),
    ("usart2", 0x40004400, 38),
    ("usart3", 0x40004800, 39),
    ("uart4", 0x40004C00, 52),
    ("uart5", 0x40005000, 53),
)


def _machine(chip: str = "stm32f103", **run) -> Machine:
    body: dict = {
        "name": "usart-rx",
        "arch": "cortex-m",
        "chip": chip,
        "run": {"timeout_ms": 5000, "max_instructions": 4000, "halt_on_bkpt": True, **run},
    }
    return Machine(parse_config(body))


@pytest.mark.parametrize("chip", ["stm32f103", "stm32f103c8", "gd32f103"])
def test_profile_usart_and_uart_rxne_is_level_triggered(chip: str):
    machine = _machine(chip)
    for name, base, irq in _PORTS:
        uart = machine.peripheral(name)
        assert uart.base == base and uart.size == 0x400
        assert uart.rx_irq == irq
        assert uart.rx_level is True
        assert uart.data_offset == DR and uart.status_offset == SR
        assert uart.rx_ready_mask == RXNE


@pytest.mark.parametrize("chip", ["stm32f103", "gd32f103"])
def test_one_byte_per_irq_drains_a_queued_burst(chip: str):
    machine = _machine(chip)
    image, _labels = assemble_image(_RX_PROG, base=0x08000000)
    machine.load_image(image, base=0x08000000)
    usart = machine.peripheral("usart1")
    assert usart.rx_level is True and usart.rx_irq == _IRQ_USART1
    usart.queue_rx(_BURST)
    result = machine.run()
    assert result.status == "halted", result.detail
    assert machine.read_u32(0x20000000) == len(_BURST)
    assert machine.read_u32(0x20000004) == len(_BURST)
    got = bytes(machine.read_u32(0x20000010 + 4 * index) & 0xFF for index in range(len(_BURST)))
    assert got == _BURST
    assert bytes(usart.rx) == b""
    assert machine.read_mmio(USART1 + SR, 4) & RXNE == 0


IDLE = 1 << 4


def test_usart_idle_sets_when_rx_drains_survives_a_snapshot_and_clears_like_hardware():
    machine = _machine()
    usart = machine.peripheral("usart1")
    # UE | TE | RE | IDLEIE | RXNEIE
    machine.write_mmio(USART1 + 0x0C, (1 << 13) | (1 << 3) | (1 << 2) | IDLE | RXNE, 4)
    usart.queue_rx(b"ab")
    assert machine.read_mmio(USART1 + SR, 4) & IDLE == 0
    assert machine.read_mmio(USART1 + DR, 4) == ord("a")
    assert machine.read_mmio(USART1 + SR, 4) & IDLE == 0, "bytes still waiting"
    assert machine.read_mmio(USART1 + DR, 4) == ord("b")
    snap = machine.snapshot()
    assert machine.read_mmio(USART1 + SR, 4) & IDLE, "IDLE once the line goes quiet"
    armed = machine.snapshot()

    machine.restore(snap)
    assert machine.read_mmio(USART1 + SR, 4) & IDLE, "restore keeps IDLE"
    machine.restore(armed)
    machine.read_mmio(USART1 + DR, 4)
    assert machine.read_mmio(USART1 + SR, 4) & IDLE == 0, "SR then DR clears IDLE, across a restore"
    machine.read_mmio(USART1 + DR, 4)
    assert machine.read_mmio(USART1 + SR, 4) & IDLE == 0, "IDLE sets once per burst"


def test_usart_idleie_raises_the_rx_interrupt_once_per_burst():
    machine = _machine()
    usart = machine.peripheral("usart1")
    raised: list[int] = []
    usart._inject = raised.append
    usart.write(0x0C, 4, (1 << 13) | (1 << 2) | IDLE)
    usart.rx.extend(b"xy")
    usart.read(DR, 4)
    assert raised == []
    usart.read(DR, 4)
    assert raised == [_IRQ_USART1]
    usart.read(SR, 4)
    usart.read(DR, 4)
    assert raised == [_IRQ_USART1]
    state = usart.snapshot_state()
    assert state["idle"] is False and state["rtof"] is False
