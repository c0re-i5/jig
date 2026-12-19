// SPDX-License-Identifier: MIT
// Generic Cortex-M I2C master-read. Address 0x68 is ACKed by the board file.
// The firmware waits for RXNE, stores the data byte, then records which
// branch that byte selected.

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

wait_rx:
    ldr r1, [r4, #0x14]
    movs r2, #0x40
    ands r1, r2
    cmp r1, #0
    beq wait_rx
    ldr r0, [r4, #0x10]
    str r0, [r5]

    movw r1, #0x0201
    str r1, [r4]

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
