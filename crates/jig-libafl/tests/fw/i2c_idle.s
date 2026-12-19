// SPDX-License-Identifier: MIT
// Generic Cortex-M I2C master-read against an ACK-only device. The idle
// model returns 0xFF from DR and does not raise RXNE, so this firmware
// reads DR after ADDR without waiting on RXNE.

    .thumb_word 0x20020000
    .thumb_word reset

reset:
    cpsid i
    movw r4, #0x5400
    movt r4, #0x4000
    movw r5, #0
    movt r5, #0x2000

    movw r0, #0x0101
    str r0, [r4]
wait_sb:
    ldr r1, [r4, #0x14]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_sb

    movs r0, #0xD1
    str r0, [r4, #0x10]
wait_addr:
    ldr r1, [r4, #0x14]
    movs r2, #2
    ands r1, r2
    cmp r1, #0
    beq wait_addr
    ldr r1, [r4, #0x18]

    ldr r0, [r4, #0x10]
    str r0, [r5]
    movw r1, #0x0201
    str r1, [r4]
    bkpt #0
