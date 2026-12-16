/* SPDX-License-Identifier: MIT */
//! Thumb-1 image for the spike. No assembler: the bytes are the program.
//!
//! Reset reads the unclaimed DAC control register once (that is the Python
//! bounce), writes a SRAM canary, then polls USART1 and echoes every RX byte.
//! Branches are the only control flow, so a straight-line block has nothing
//! `sensitive()` treats as a return. Idle halt is the Rust quiet counter, not
//! a guest halt instruction.

pub const FLASH: u32 = 0x0800_0000;
pub const SRAM: u32 = 0x2000_0000;
pub const SRAM_SIZE: u32 = 0x2000;
pub const SP: u32 = SRAM + SRAM_SIZE;
pub const RESET: u32 = FLASH + 0x08;

/// F1 USART1. F4 USART1 is `0x4001_1000`; this image is the F1 map.
pub const USART1: u32 = 0x4001_3800;
/// DAC.CR. `stm32_mmio`, not a kind `_claim_kind` accepts.
pub const DAC_CR: u32 = 0x4000_7400;

pub const RESET_PC: u32 = RESET | 1;

/// Vector table plus the echo loop. Layout is fixed; `encoding_lands` checks it.
pub fn echo_image() -> Vec<u8> {
    let mut image = Vec::with_capacity(0x34);
    push_u32(&mut image, SP);
    push_u32(&mut image, RESET_PC);
    // 0x08000008
    push_u16(&mut image, 0x4C07); // ldr r4, [pc, #28] -> USART1
    push_u16(&mut image, 0x4D08); // ldr r5, [pc, #32] -> DAC
    push_u16(&mut image, 0x4E08); // ldr r6, [pc, #32] -> SRAM
    push_u16(&mut image, 0x6828); // ldr r0, [r5, #0]  unclaimed DAC.CR
    push_u16(&mut image, 0x2301); // movs r3, #1
    push_u16(&mut image, 0x6033); // str r3, [r6, #0]  SRAM canary
                                  // 0x08000014 loop
    push_u16(&mut image, 0x6821); // ldr r1, [r4, #0]  SR
    push_u16(&mut image, 0x2220); // movs r2, #0x20    RXNE
    push_u16(&mut image, 0x4211); // tst r1, r2
    push_u16(&mut image, 0xD003); // beq empty
    push_u16(&mut image, 0x6861); // ldr r1, [r4, #4]  DR
    push_u16(&mut image, 0x6061); // str r1, [r4, #4]  echo
    push_u16(&mut image, 0x6071); // str r1, [r6, #4]  park the byte
    push_u16(&mut image, 0xE7F7); // b loop
                                  // 0x08000024 empty
    push_u16(&mut image, 0xBF00); // nop
    push_u16(&mut image, 0xE7F5); // b loop
                                  // 0x08000028 literal pool
    push_u32(&mut image, USART1);
    push_u32(&mut image, DAC_CR);
    push_u32(&mut image, SRAM);
    image
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_lands_on_the_loop_and_the_literal_pool() {
        let image = echo_image();
        assert_eq!(image.len(), 0x34);
        assert_eq!(u32::from_le_bytes(image[0..4].try_into().unwrap()), SP);
        assert_eq!(
            u32::from_le_bytes(image[4..8].try_into().unwrap()),
            RESET_PC
        );
        // PC-relative LDR base is (addr + 4) aligned down to a word.
        assert_eq!(literal_addr(0x08, 7), 0x28);
        assert_eq!(literal_addr(0x0A, 8), 0x2C);
        assert_eq!(literal_addr(0x0C, 8), 0x30);
        assert_eq!(
            u32::from_le_bytes(image[0x28..0x2C].try_into().unwrap()),
            USART1
        );
        assert_eq!(
            u32::from_le_bytes(image[0x2C..0x30].try_into().unwrap()),
            DAC_CR
        );
        assert_eq!(
            u32::from_le_bytes(image[0x30..0x34].try_into().unwrap()),
            SRAM
        );
        // beq at 0x1A targets empty at 0x24. b at 0x22 and 0x26 target loop at 0x14.
        assert_eq!(cond_target(0x1A, 3), 0x24);
        assert_eq!(b_target(0x22, 0x7F7), 0x14);
        assert_eq!(b_target(0x26, 0x7F5), 0x14);
    }

    fn literal_addr(insn: u32, imm8: u32) -> u32 {
        ((insn + 4) & !3) + imm8 * 4
    }

    fn cond_target(insn: u32, imm8: u32) -> u32 {
        (insn + 4).wrapping_add(imm8 << 1)
    }

    fn b_target(insn: u32, imm11: u32) -> u32 {
        let offset = ((imm11 << 21) as i32) >> 20;
        (insn + 4).wrapping_add(offset as u32)
    }
}
