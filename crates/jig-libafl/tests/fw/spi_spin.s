// SPDX-License-Identifier: MIT
// Generic Cortex-M SPI read of two bytes, then a quiet spin.
// The idle window must wait until both stream bytes have been consumed.

    .thumb_word 0x20020000
    .thumb_word reset

reset:
    cpsid i
    movw r4, #0x3000
    movt r4, #0x4001
    movw r5, #0
    movt r5, #0x2000

    movs r0, #0
    str r0, [r4, #0x0C]
wait_rx0:
    ldr r1, [r4, #0x08]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_rx0
    ldr r0, [r4, #0x0C]
    str r0, [r5]

    movs r0, #0
    str r0, [r4, #0x0C]
wait_rx1:
    ldr r1, [r4, #0x08]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_rx1
    ldr r0, [r4, #0x0C]
    str r0, [r5, #4]

    movs r2, #2
    str r2, [r5, #8]
spin:
    b spin
