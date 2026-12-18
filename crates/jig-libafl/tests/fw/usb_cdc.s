// SPDX-License-Identifier: MIT
// Synthetic Cortex-M4F CDC ACM device. Enumeration answers come from the
// descriptors below. After the host is up, one bulk OUT packet is parsed:
// DE AD faults, anything else is added into SRAM and CCM and echoed on bulk IN.
// A scratch word in the OTG window records that a packet was accepted so a
// later iteration can tell a restored controller from a stale one.

    .thumb_word 0x20020000
    .thumb_word reset
    .thumb_word loop
    .word dev_desc
    .word cfg_desc
    .thumb_word after_echo

reset:
    cpsid i
    movw r0, #0xcdc0
    movt r0, #0xcdc0
    movw r1, #0
    movt r1, #0x2000
    str r0, [r1]
    movw r0, #0xcc11
    movt r0, #0xcc11
    movw r1, #0
    movt r1, #0x1000
    str r0, [r1]
    movw r4, #0
    movt r4, #0x5000
    movw r5, #0x0100
    movt r5, #0x2000
    movw r0, #0x18
    movw r1, #0x1010
    movt r1, #0x000c
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0x810
    movs r1, #1
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0x814
    movs r1, #9
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0x81c
    movw r1, #3
    movt r1, #3
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #8
    movs r1, #1
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0x804
    // CGINAK | CGONAK. Global OUT NAK must be clear before OUT data is accepted.
    movw r1, #0x0500
    mov r2, r4
    adds r2, r0
    str r1, [r2]

loop:
    movw r0, #0
    movt r0, #2
    adds r0, r4
    ldr r1, [r0]
    ldr r1, [r0]
    movw r2, #0x1111
    movt r2, #0x1111
    cmp r1, r2
    bne cell_ok
    ldrb r1, [r5, #6]
    cmp r1, #0
    bne cell_ok
    b fault
cell_ok:
    ldrb r0, [r5, #4]
    cmp r0, #0
    beq no_stall
    movs r0, #0
    strb r0, [r5, #4]
    b do_arm
no_stall:
    movw r0, #0x14
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    ldr r1, [r2]
    mov r3, r1
    movw r2, #0x1000
    ands r3, r2
    beq no_rst
    b do_rst
no_rst:
    mov r3, r1
    movw r2, #0x2000
    ands r3, r2
    beq no_enum
    b do_enum
no_enum:
    mov r3, r1
    movs r2, #0x10
    ands r3, r2
    beq no_rx
    b do_rx
no_rx:
    mov r3, r1
    movw r2, #0
    movt r2, #8
    ands r3, r2
    beq no_oep
    b do_out
no_oep:
    mov r3, r1
    movw r2, #0
    movt r2, #4
    ands r3, r2
    beq no_iep
    b do_in
no_iep:
    b loop

do_rst:
    movw r0, #0x14
    movw r1, #0x1000
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b do_arm

do_enum:
    movw r0, #0x14
    movw r1, #0x2000
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b loop

do_arm:
    movw r0, #0x900
    movw r1, #0x8000
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb10
    movw r1, #8
    movt r1, #0x6008
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb00
    movw r1, #0x8000
    movt r1, #0x8400
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b loop

do_rx:
rx_more:
    movw r0, #0x14
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r2, #0x10
    ands r1, r2
    beq rx_done
    movw r0, #0x20
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    mov r3, r1
    movs r2, #0x0f
    ands r3, r2
    lsrs r0, r1, #4
    movs r2, #0xff
    ands r0, r2
    lsrs r1, r1, #17
    movs r2, #0x0f
    ands r1, r2
    cmp r1, #6
    beq rx_take
    cmp r1, #2
    beq rx_take
    b rx_more
rx_take:
    cmp r1, #6
    bne rx_out
    mov r7, r5
    adds r7, #8
    movs r2, #1
    strb r2, [r5, #0]
    b rx_copy
rx_out:
    cmp r3, #1
    bne rx_len
    movs r2, #1
    strb r2, [r5, #7]
rx_len:
    ldr r2, [r5, #16]
    mov r7, r5
    adds r7, #20
    adds r7, r2
    mov r6, r0
    ldr r2, [r5, #16]
    adds r2, r6
    str r2, [r5, #16]
rx_copy:
    cmp r0, #0
    beq rx_more
    // Slave-mode RX data is one shared FIFO. DFIFO0 returns the packet
    // whose status was popped, for every OUT endpoint.
    movw r1, #0x1000
    adds r1, r4
rx_byte:
    cmp r0, #0
    beq rx_more
    ldrb r2, [r1]
    strb r2, [r7]
    adds r1, #1
    adds r7, #1
    subs r0, #1
    b rx_byte
rx_done:
    ldrb r0, [r5, #7]
    cmp r0, #0
    bne rx_bulk
    b loop
rx_bulk:
    movs r0, #0
    strb r0, [r5, #7]
    b bulk

do_out:
    movw r0, #0xb08
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r3, #8
    ands r1, r3
    beq out_xfrc
    movs r1, #8
    str r1, [r2]
    ldrb r0, [r5, #0]
    cmp r0, #0
    beq out_xfrc
    movs r0, #0
    strb r0, [r5, #0]
    b dispatch
out_xfrc:
    movw r0, #0xb08
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r3, #1
    ands r1, r3
    beq out_ep1
    movs r1, #1
    str r1, [r2]
    ldrb r0, [r5, #2]
    cmp r0, #0
    beq out_clear
    movs r0, #0
    strb r0, [r5, #2]
    movs r0, #0
    str r0, [r5, #16]
    movs r0, #1
    strb r0, [r5, #3]
    mov r0, r5
    adds r0, #88
    movs r1, #0
    str r1, [r0]
    mov r0, r5
    adds r0, #92
    movs r1, #0
    str r1, [r0]
    mov r0, r5
    adds r0, #84
    movs r1, #0
    str r1, [r0]
    movw r0, #8
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in
out_clear:
    movs r0, #0
    str r0, [r5, #16]
    b do_arm
out_ep1:
    movw r0, #0xb28
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r3, #1
    ands r1, r3
    beq out_idle
    movs r1, #1
    str r1, [r2]
    b bulk
out_idle:
    b loop

dispatch:
    ldr r7, [r5, #8]
    ldr r2, [r5, #12]
    mov r3, r7
    movs r0, #0xff
    ands r3, r0
    lsrs r1, r7, #8
    movs r0, #0xff
    ands r1, r0
    lsrs r0, r7, #24
    lsrs r2, r2, #16
    movs r6, #0xff
    ands r2, r6
    cmp r3, #0x80
    bne not_get
    cmp r1, #6
    bne not_get
    cmp r0, #1
    beq get_dev
    cmp r0, #2
    beq get_cfg
    b do_stall
not_get:
    cmp r2, #0
    bne has_out
    cmp r1, #0x22
    bne zlp
    movs r0, #1
    strb r0, [r5, #5]
zlp:
    movs r0, #1
    strb r0, [r5, #3]
    mov r0, r5
    adds r0, #88
    movs r1, #0
    str r1, [r0]
    mov r0, r5
    adds r0, #92
    movs r1, #0
    str r1, [r0]
    mov r0, r5
    adds r0, #84
    movs r1, #0
    str r1, [r0]
    movw r0, #8
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in
has_out:
    cmp r1, #0x20
    bne do_stall
    movs r0, #1
    strb r0, [r5, #2]
    movw r0, #0xb10
    movw r1, #7
    movt r1, #8
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb00
    movw r1, #0x8000
    movt r1, #0x8400
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b loop
get_dev:
    movw r3, #0x0c
    movt r3, #0x0800
    ldr r3, [r3]
    movs r7, #18
    mov r0, r2
    b prep_in
get_cfg:
    movw r3, #0x10
    movt r3, #0x0800
    ldr r3, [r3]
    movs r7, #62
    mov r0, r2
    b prep_in
prep_in:
    cmp r0, r7
    bls prep_len
    mov r0, r7
prep_len:
    mov r1, r5
    adds r1, #84
    str r0, [r1]
    mov r1, r5
    adds r1, #92
    str r3, [r1]
    mov r1, r5
    adds r1, #88
    movs r0, #0
    str r0, [r1]
    movs r0, #1
    strb r0, [r5, #1]
    movw r0, #8
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in

do_stall:
    movw r0, #0x900
    movw r1, #0x8000
    movt r1, #0x0020
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb00
    movw r1, #0x8000
    movt r1, #0x0020
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movs r0, #1
    strb r0, [r5, #4]
    b loop

do_in:
    movw r0, #0x908
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r3, #1
    ands r1, r3
    beq in_ep1
    movs r1, #1
    str r1, [r2]
    mov r0, r5
    adds r0, #84
    ldr r1, [r0]
    cmp r1, #0
    beq in_flags
    mov r0, r5
    adds r0, #88
    ldr r1, [r0]
    cmp r1, #0
    bne in_flags
    movw r0, #8
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in
in_flags:
    ldrb r0, [r5, #1]
    cmp r0, #0
    beq in_after
    movs r0, #0
    strb r0, [r5, #1]
    movw r0, #0xb10
    movw r1, #0
    movt r1, #8
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb00
    movw r1, #0x8000
    movt r1, #0x8400
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b loop
in_after:
    ldrb r0, [r5, #3]
    cmp r0, #0
    beq in_ep1
    movs r0, #0
    strb r0, [r5, #3]
    ldrb r0, [r5, #5]
    cmp r0, #0
    beq in_arm_only
    movs r0, #0
    strb r0, [r5, #5]
    movw r0, #0xb30
    movw r1, #0x40
    movt r1, #8
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb20
    movw r1, #0x8040
    movt r1, #0x8400
    mov r2, r4
    adds r2, r0
    str r1, [r2]
in_arm_only:
    b do_arm
in_ep1:
    movw r0, #0x928
    mov r2, r4
    adds r2, r0
    ldr r1, [r2]
    movs r3, #1
    ands r1, r3
    beq in_idle
    movs r1, #1
    str r1, [r2]
    mov r0, r5
    adds r0, #84
    ldr r1, [r0]
    cmp r1, #0
    beq in_idle
    mov r0, r5
    adds r0, #88
    ldr r1, [r0]
    cmp r1, #1
    bne in_idle
    movw r0, #8
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in
in_idle:
    b loop

bulk:
    ldr r2, [r5, #16]
    cmp r2, #1
    bls bulk_mark
    mov r3, r5
    adds r3, #20
    ldrb r0, [r3]
    cmp r0, #0xde
    bne bulk_mark
    ldrb r0, [r3, #1]
    cmp r0, #0xad
    bne bulk_mark
    b fault
bulk_mark:
    mov r0, r5
    adds r0, #100
    movs r1, #0
    str r1, [r0]
    ldr r2, [r5, #16]
    cmp r2, #4
    bls bulk_n
    movs r2, #4
bulk_n:
    mov r3, r5
    adds r3, #20
    mov r7, r0
bulk_b:
    cmp r2, #0
    beq bulk_word
    ldrb r1, [r3]
    strb r1, [r7]
    adds r3, #1
    adds r7, #1
    subs r2, #1
    b bulk_b
bulk_word:
    mov r0, r5
    adds r0, #100
    ldr r1, [r0]
    movw r0, #0
    movt r0, #0x2000
    ldr r2, [r0]
    adds r2, r1
    str r2, [r0]
    movw r0, #0
    movt r0, #0x1000
    ldr r2, [r0]
    adds r2, r1
    str r2, [r0]
    movw r0, #0
    movt r0, #2
    adds r0, r4
    movw r1, #0x1111
    movt r1, #0x1111
    str r1, [r0]
    movs r1, #1
    strb r1, [r5, #6]
    ldr r1, [r5, #16]
    cmp r1, #0
    beq bulk_arm
    mov r0, r5
    adds r0, #88
    movs r1, #1
    str r1, [r0]
    mov r0, r5
    adds r0, #92
    mov r1, r5
    adds r1, #20
    str r1, [r0]
    mov r0, r5
    adds r0, #84
    ldr r1, [r5, #16]
    str r1, [r0]
    movw r0, #0x14
    movt r0, #0x0800
    ldr r6, [r0]
    b send_in
after_echo:
    movs r0, #0
    str r0, [r5, #16]
bulk_arm:
    movw r0, #0xb30
    movw r1, #0x40
    movt r1, #8
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    movw r0, #0xb20
    movw r1, #0x8040
    movt r1, #0x8400
    mov r2, r4
    adds r2, r0
    str r1, [r2]
    b loop

send_in:
    mov r0, r5
    adds r0, #84
    ldr r3, [r0]
    mov r7, r3
    cmp r7, #64
    bls send_n
    movs r7, #64
send_n:
    mov r1, r5
    adds r1, #88
    ldr r1, [r1]
    lsls r3, r1, #5
    movw r0, #0x910
    adds r0, r3
    adds r0, r4
    mov r2, r7
    movs r3, #0
    movt r3, #8
    orrs r2, r3
    str r2, [r0]
    lsls r3, r1, #5
    movw r0, #0x900
    adds r0, r3
    adds r0, r4
    movw r2, #0x8040
    movt r2, #0x8400
    str r2, [r0]
    mov r0, r5
    adds r0, #92
    ldr r0, [r0]
    mov r2, r0
    adds r2, r7
    mov r3, r5
    adds r3, #92
    str r2, [r3]
    mov r3, r5
    adds r3, #84
    ldr r2, [r3]
    subs r2, r7
    str r2, [r3]
    cmp r7, #0
    beq send_done
    lsls r1, r1, #12
    movw r2, #0x1000
    adds r1, r2
    adds r1, r4
send_b:
    cmp r7, #0
    beq send_done
    ldrb r2, [r0]
    strb r2, [r1]
    adds r0, #1
    adds r1, #1
    subs r7, #1
    b send_b
send_done:
    bx r6

fault:
    movw r0, #0
    movt r0, #0x0100
    movs r1, #1
    orrs r0, r1
    bx r0

dev_desc:
    .word 0x02000112
    .word 0x40000002
    .word 0x00000000
    .word 0x00000100
    .word 0x00000100
cfg_desc:
    .word 0x003e0209
    .word 0x80000102
    .word 0x00040932
    .word 0x02020100
    .word 0x24050001
    .word 0x04011000
    .word 0x05020224
    .word 0x01000624
    .word 0x03820507
    .word 0x09100008
    .word 0x02000104
    .word 0x0000000a
    .word 0x02010507
    .word 0x07000040
    .word 0x40028105
    .word 0x00000000
