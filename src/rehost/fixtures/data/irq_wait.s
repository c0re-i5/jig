; Synthetic IRQ wait. Not a third-party firmware image.
; Assembled by Jig for `jig-emu --fixture irq-wait`.
;
; Reset enables external IRQ 0 and executes WFI. The handler stores a flag
; and a marker. The thread leaves the loop only after that store. With the
; IRQ policy off, nothing pends the line and the loop runs until the
; instruction cap. `run.irq_policy` (or `--irq-policy`) pends IRQ 0 at WFI.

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
wait:
        wfi
        movw r0, #0x0000
        movt r0, #0x2000
        ldr  r1, [r0, #0]
        cmp  r1, #0
        beq  wait
        ldr  r1, [r0, #4]
        cmp  r1, #0x21
        bne  stuck
        bkpt #0
stuck:
        b    stuck

handler:
        movw r0, #0x0000
        movt r0, #0x2000
        movs r1, #1
        str  r1, [r0, #0]
        movs r1, #0x21
        str  r1, [r0, #4]
        bx   lr
