// SPDX-License-Identifier: MIT
// Generic Cortex-M SPI transfer. One data-register write shifts a byte in.
// The firmware stores that byte and records which branch it selected.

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
wait_rx:
    ldr r1, [r4, #0x08]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_rx
    ldr r0, [r4, #0x0C]
    str r0, [r5]

    cmp r0, #0x11
    beq hit_a
    cmp r0, #0x22
    beq hit_b
    movs r2, #0
    b done
hit_a:
    movs r2, #1
    b done
hit_b:
    movs r2, #2
done:
    str r2, [r5, #4]
    bkpt #0
