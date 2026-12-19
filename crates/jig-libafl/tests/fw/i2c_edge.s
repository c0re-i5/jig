// SPDX-License-Identifier: MIT
// After the I2C stream drains, take a short unique path, then spin.
// A new edge during that path must reset the idle quiet counter.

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
    beq unique
    movs r2, #0
    b store
unique:
    movs r2, #1
    movs r3, #7
    str r3, [r5, #12]
store:
    str r2, [r5, #8]
spin:
    b spin
