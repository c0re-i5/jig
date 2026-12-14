; Synthetic multi-surface program. Not a board image and not a protocol.
; Assembled by Jig for `jig-emu --fixture surfaces`.
;
; One inferred window. The guest writes a control word, branches on a
; status byte, reads two data registers into RAM, enables external IRQ 0,
; and waits. The handler stores a flag. Discovery is not told which
; addresses are inputs. With the IRQ policy off the flag stays clear and
; the thread spins. The probe turns the policy on.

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
        movw r4, #0x0000
        movt r4, #0x4000
        movw r5, #0x0000
        movt r5, #0x2000
        movs r1, #3
        str  r1, [r4, #0]
        ldrb r0, [r4, #4]
        cmp  r0, #0
        beq  data
        b    stuck
data:
        ldrb r0, [r4, #8]
        strb r0, [r5, #0]
        ldrb r0, [r4, #12]
        strb r0, [r5, #1]
        wfi
        ldr  r1, [r5, #4]
        cmp  r1, #1
        bne  stuck
        bkpt #0
stuck:
        b    stuck

handler:
        movw r0, #0x0000
        movt r0, #0x2000
        movs r1, #1
        str  r1, [r0, #4]
        bx   lr
