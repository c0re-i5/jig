; Synthetic framed parser. Not a vendor image and not a vendor protocol.
; Assembled by Jig for `jig-emu --fixture frame-parse`.
;
; Two data registers on an inferred window. Each byte is stored before it
; is tested, so the register model feeds the fuzz testcase. 0x40001000 is
; a frame: a delimiter, a length, an opcode, that many payload bytes, a
; checksum, and an end byte. 0x40001004 is one tag byte that must equal
; the opcode. The checksum is the low 8 bits of the opcode plus the
; payload. A mismatch spins until the instruction cap. A passing frame
; executes BKPT. The inferencer does not read this file.

        .thumb
        .syntax unified
        .cpu cortex-m4

        .word 0x20001000
        .thumb_word reset
        .word 0
        .word 0
        .zero 48

reset:
        movw r6, #0x1000
        movt r6, #0x4000
        movw r5, #0x0000
        movt r5, #0x2000
stx:
        ldrb r0, [r6, #0]
        strb r0, [r5, #0]
        cmp  r0, #0x7E
        bne  fail
len:
        ldrb r0, [r6, #0]
        strb r0, [r5, #1]
        cmp  r0, #0
        beq  fail
        cmp  r0, #4
        bhi  fail
        mov  r4, r0
opcode:
        ldrb r0, [r6, #0]
        strb r0, [r5, #2]
        cmp  r0, #0x21
        bne  fail
        mov  r1, r0
        mov  r3, r0
        mov  r2, r5
        adds r2, #3
payload:
        cmp  r4, #0
        beq  csum
        ldrb r0, [r6, #0]
        strb r0, [r2, #0]
        adds r2, #1
        adds r3, r0
        subs r4, #1
        b    payload
csum:
        lsls r3, r3, #24
        lsrs r3, r3, #24
        ldrb r0, [r6, #0]
        strb r0, [r2, #0]
        cmp  r0, r3
        bne  fail
etx:
        ldrb r0, [r6, #0]
        strb r0, [r2, #1]
        cmp  r0, #0x7F
        bne  fail
tag:
        ldrb r0, [r6, #4]
        strb r0, [r5, #20]
        cmp  r0, r1
        bne  fail
        bkpt #0
fail:
        b    fail
