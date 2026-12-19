// SPDX-License-Identifier: MIT
// Same two-byte I2C master-read as the spin image, with a delay between
// the reads so a short idle window would fire if drain were ignored.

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
wait_sb0:
    ldr r1, [r4, #0x14]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_sb0
    movs r0, #0xD1
    str r0, [r4, #0x10]
wait_addr0:
    ldr r1, [r4, #0x14]
    movs r2, #2
    ands r1, r2
    cmp r1, #0
    beq wait_addr0
    ldr r1, [r4, #0x18]
wait_rx0:
    ldr r1, [r4, #0x14]
    movs r2, #0x40
    ands r1, r2
    cmp r1, #0
    beq wait_rx0
    ldr r0, [r4, #0x10]
    str r0, [r5]
    movw r1, #0x0201
    str r1, [r4]

    movw r3, #400
delay:
    subs r3, #1
    bne delay

    movw r0, #0x0101
    str r0, [r4]
wait_sb1:
    ldr r1, [r4, #0x14]
    movs r2, #1
    ands r1, r2
    cmp r1, #0
    beq wait_sb1
    movs r0, #0xD1
    str r0, [r4, #0x10]
wait_addr1:
    ldr r1, [r4, #0x14]
    movs r2, #2
    ands r1, r2
    cmp r1, #0
    beq wait_addr1
    ldr r1, [r4, #0x18]
wait_rx1:
    ldr r1, [r4, #0x14]
    movs r2, #0x40
    ands r1, r2
    cmp r1, #0
    beq wait_rx1
    ldr r0, [r4, #0x10]
    str r0, [r5, #4]
    movw r1, #0x0201
    str r1, [r4]

    movs r2, #2
    str r2, [r5, #8]
spin:
    b spin
