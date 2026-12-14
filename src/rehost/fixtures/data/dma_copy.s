; Synthetic DMA-shaped transfer. Not a third-party firmware image.
; Assembled by Jig for `jig-emu --fixture dma-copy`.
;
; The inferred window at 0x40001000 is programmed like a Cortex-M DMA
; channel: memory pointer at +0x0C, peripheral address at +0x08, byte count
; at +0x04, enable (bit 0) at +0x00. The thread then spins until the four
; bytes at 0x20000000 are A5 5A 3C C3. Those bytes are not in the image.
; The DMA policy copies them from the fuzz testcase. With the policy off
; the spin runs until the instruction cap. A buffer placed elsewhere by
; fuzz.mode buffer is not the destination the thread reads.

        .thumb
        .syntax unified
        .cpu cortex-m4

        .word 0x20001000
        .thumb_word reset
        .word 0
        .word 0
        .zero 48

reset:
        movw r0, #0x1000
        movt r0, #0x4000
        movw r1, #0x0000
        movt r1, #0x2000
        str  r1, [r0, #12]
        movw r1, #0x1000
        movt r1, #0x4000
        str  r1, [r0, #8]
        movs r1, #4
        str  r1, [r0, #4]
        movs r1, #1
        str  r1, [r0, #0]
spin:
        movw r0, #0x0000
        movt r0, #0x2000
        ldrb r1, [r0, #0]
        cmp  r1, #0xA5
        bne  spin
        ldrb r1, [r0, #1]
        cmp  r1, #0x5A
        bne  spin
        ldrb r1, [r0, #2]
        cmp  r1, #0x3C
        bne  spin
        ldrb r1, [r0, #3]
        cmp  r1, #0xC3
        bne  spin
        bkpt #0
