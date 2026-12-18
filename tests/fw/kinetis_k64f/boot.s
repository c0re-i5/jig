/* SPDX-License-Identifier: MIT */
.syntax unified
.cpu cortex-m4
.thumb

.section .vectors, "a"
.global vectors
vectors:
    .word 0x20001000
    .word reset + 1
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .word 0
    .rept 31
    .word 0
    .endr
    .word uart0_isr + 1

.section .text
.thumb_func
reset:
    /* WDOG unlock, then clear WDOGEN. */
    ldr r0, =0x40052000
    movw r1, #0xC520
    strh r1, [r0, #14]
    movw r1, #0xD928
    strh r1, [r0, #14]
    movs r1, #0xD2
    strh r1, [r0]
    ldrh r2, [r0]
    ldr r3, =0x20000000
    str r2, [r3, #8]

    /* MCG: set PLLS, clear CLKS, wait until CLKST reads the PLL encoding. */
    ldr r0, =0x40064000
    movs r1, #0x40
    strb r1, [r0, #5]
    ldrb r1, [r0]
    ands r1, r1, #0x3f
    strb r1, [r0]
1:
    ldrb r1, [r0, #6]
    ands r1, r1, #0x0c
    cmp r1, #0x0c
    bne 1b
    ldrb r1, [r0, #6]
    str r1, [r3, #12]

    /* SIM_SCGC4 bit 10 through the peripheral bit-band. */
    ldr r0, =0x429006A8
    movs r1, #1
    str r1, [r0]
    ldr r0, =0x40048034
    ldr r1, [r0]
    str r1, [r3, #4]

    /* PTB pin 0 as an output driven high. */
    ldr r0, =0x400FF040
    movs r1, #1
    str r1, [r0, #0x14]
    str r1, [r0, #4]
    ldr r1, [r0, #0x10]
    str r1, [r3, #16]

    /* UART0: wait for TDRE, send one byte, then arm RX. */
    ldr r0, =0x4006A000
    movs r1, #0x08
    strb r1, [r0, #3]
2:
    ldrb r1, [r0, #4]
    sxtb r1, r1
    cmp r1, #0
    bge 2b
    movs r1, #0x4B
    strb r1, [r0, #7]
    movs r1, #0x2C
    strb r1, [r0, #3]
    ldr r4, =0xE000E100
    movs r1, #1
    lsls r1, r1, #31
    str r1, [r4]
    movs r1, #1
    str r1, [r3]
    b 3f
    .ltorg
3:
    b 3b

.thumb_func
uart0_isr:
    ldr r0, =0x4006A000
    ldrb r1, [r0, #4]
    ldrb r1, [r0, #7]
    ldr r2, =0x20000014
    str r1, [r2]
    bx lr
    .ltorg
