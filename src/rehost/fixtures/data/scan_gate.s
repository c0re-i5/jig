; Synthetic phase gate. Not a vendor image and not a ladder runtime.
; Assembled by Jig for `jig-emu --fixture scan-gate`.
;
; The guest writes a mode word, samples a data register, and waits. It
; writes the mode word again, waits, runs a short loop, enables a generic
; timer, and waits once more. External IRQ 0 is the only line it enables.
;
; The handler accepts the IRQ only when the guest's RAM copy of the mode
; word is 1 and the timer enable bit is set. The mode word itself is an
; inferred control register; the handler does not branch on that load.
; Anything earlier stores a reject flag and the thread spins. After an
; accepted IRQ the thread reads the data register again.
; The byte is stored before it is compared, so the register model treats
; it as data. The interesting byte has to be the one delivered on that
; second read: an earlier read consumes it when the stream is already open.
;
; With no IRQ policy the waits fall through and the thread spins at the
; instruction cap. With the IRQ policy and the stream open from reset, the
; first wait takes the IRQ, the handler rejects it, and the compare is
; never reached. A schedule that holds both until the timer enable reaches
; the compare.

        .thumb
        .syntax unified
        .cpu cortex-m4

        .word 0x20001000
        .thumb_word reset
        .word 0
        .word 0
        .zero 44
        .word 0
        .thumb_word handler

reset:
        cpsie i
        movw r2, #0xe100
        movt r2, #0xe000
        movs r1, #1
        str  r1, [r2, #0]
        movw r6, #0x1000
        movt r6, #0x4000
        movw r3, #0x2000
        movt r3, #0x4000
        movw r0, #0x0000
        movt r0, #0x2000
        movs r1, #0
        str  r1, [r6, #0]
        str  r1, [r0, #8]
        ldrb r1, [r6, #4]
        strb r1, [r0, #4]
        wfi
        ldr  r1, [r0, #0]
        cmp  r1, #1
        beq  error
        cmp  r1, #2
        beq  take
        movs r1, #1
        str  r1, [r6, #0]
        str  r1, [r0, #8]
        wfi
        ldr  r1, [r0, #0]
        cmp  r1, #1
        beq  error
        cmp  r1, #2
        beq  take
        movs r4, #16
spin:
        subs r4, #1
        bne  spin
        movs r1, #1
        str  r1, [r3, #0]
        wfi
        ldr  r1, [r0, #0]
        cmp  r1, #2
        bne  stuck
take:
        ldrb r1, [r6, #4]
        strb r1, [r0, #4]
        cmp  r1, #0xA5
        bne  miss
        bkpt #0
miss:
        b    miss
error:
        b    error
stuck:
        b    stuck

handler:
        movw r2, #0x0000
        movt r2, #0x2000
        ldr  r1, [r2, #8]
        cmp  r1, #1
        bne  bad
        movw r2, #0x2000
        movt r2, #0x4000
        ldr  r1, [r2, #0]
        cmp  r1, #1
        bne  bad
        movw r2, #0x0000
        movt r2, #0x2000
        movs r1, #2
        str  r1, [r2, #0]
        bx   lr
bad:
        movw r2, #0x0000
        movt r2, #0x2000
        movs r1, #1
        str  r1, [r2, #0]
        bx   lr
