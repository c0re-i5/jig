/* SPDX-License-Identifier: MIT */
//! Delay-loop fast-forward and mapped flash self-programming.

use jig_libafl::probe::{run_probe, ProbeOptions};

fn push_u16(img: &mut Vec<u8>, value: u16) {
    img.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(img: &mut Vec<u8>, value: u32) {
    img.extend_from_slice(&value.to_le_bytes());
}

fn ldr_pc(img: &[u8], rt: u16, pool_off: usize) -> u16 {
    let base = (img.len() + 4) & !3;
    let diff = pool_off - base;
    assert!(diff.is_multiple_of(4) && diff / 4 <= 255);
    0x4800 | (rt << 8) | ((diff / 4) as u16)
}

fn tim2_delay_image() -> Vec<u8> {
    let mut img = Vec::new();
    push_u32(&mut img, 0x2000_5000);
    push_u32(&mut img, 0x0800_0009);
    let insn = ldr_pc(&img, 0, 0x40);
    push_u16(&mut img, insn);
    let insn = ldr_pc(&img, 1, 0x44);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x62C1); // str r1, [r0, #0x2C] ARR
    push_u16(&mut img, 0x2101); // movs r1, #1
    push_u16(&mut img, 0x6001); // str r1, [r0] CEN
    let insn = ldr_pc(&img, 2, 0x48);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x6A43); // ldr r3, [r0, #0x24]
    push_u16(&mut img, 0x4293); // cmp r3, r2
    push_u16(&mut img, 0xD3FC); // blo loop
    let insn = ldr_pc(&img, 4, 0x4C);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x2054); // movs r0, #'T'
    push_u16(&mut img, 0x6060); // str r0, [r4, #4]
    push_u16(&mut img, 0xE7FE);
    while img.len() < 0x40 {
        push_u16(&mut img, 0xBF00);
    }
    push_u32(&mut img, 0x4000_0000);
    push_u32(&mut img, 0x0000_FFFF);
    push_u32(&mut img, 0x0000_0800);
    push_u32(&mut img, 0x4001_3800);
    push_u32(&mut img, 0x4002_1000);
    push_u32(&mut img, 0x4001_0800);
    img
}

fn systick_delay_image() -> Vec<u8> {
    let mut img = Vec::new();
    push_u32(&mut img, 0x2000_5000);
    push_u32(&mut img, 0x0800_0009);
    let insn = ldr_pc(&img, 0, 0x30);
    push_u16(&mut img, insn);
    let insn = ldr_pc(&img, 1, 0x34);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x6041); // str r1, [r0, #4] RVR
    push_u16(&mut img, 0x2100);
    push_u16(&mut img, 0x6081); // str r1, [r0, #8] CVR
    push_u16(&mut img, 0x2105); // enable + clksource
    push_u16(&mut img, 0x6001);
    push_u16(&mut img, 0x6801); // ldr r1, [r0] CSR
    push_u16(&mut img, 0x0C09); // lsrs r1, r1, #16
    push_u16(&mut img, 0x07C9); // lsls r1, r1, #31
    push_u16(&mut img, 0xD0FB); // beq loop
    let insn = ldr_pc(&img, 4, 0x38);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x2053); // 'S'
    push_u16(&mut img, 0x6060);
    push_u16(&mut img, 0xE7FE);
    while img.len() < 0x30 {
        push_u16(&mut img, 0xBF00);
    }
    push_u32(&mut img, 0xE000_E010);
    push_u32(&mut img, 0x0000_0040);
    push_u32(&mut img, 0x4001_3800);
    push_u32(&mut img, 0x4002_1000);
    push_u32(&mut img, 0x4001_0800);
    img
}

fn flash_write_image() -> Vec<u8> {
    let mut img = Vec::new();
    push_u32(&mut img, 0x2000_5000);
    push_u32(&mut img, 0x0800_0009);
    let insn = ldr_pc(&img, 0, 0x30);
    push_u16(&mut img, insn);
    let insn = ldr_pc(&img, 1, 0x34);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x6041);
    let insn = ldr_pc(&img, 1, 0x38);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x6041);
    push_u16(&mut img, 0x2101);
    push_u16(&mut img, 0x6101);
    let insn = ldr_pc(&img, 2, 0x3C);
    push_u16(&mut img, insn);
    let insn = ldr_pc(&img, 3, 0x40);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x6013);
    push_u16(&mut img, 0x6810);
    let insn = ldr_pc(&img, 4, 0x44);
    push_u16(&mut img, insn);
    push_u16(&mut img, 0x2050); // 'P'
    push_u16(&mut img, 0x6060);
    push_u16(&mut img, 0xE7FE);
    while img.len() < 0x30 {
        push_u16(&mut img, 0xBF00);
    }
    push_u32(&mut img, 0x4002_2000);
    push_u32(&mut img, 0x4567_0123);
    push_u32(&mut img, 0xCDEF_89AB);
    push_u32(&mut img, 0x0800_4000);
    push_u32(&mut img, 0xCAFE_BABE);
    push_u32(&mut img, 0x4001_3800);
    push_u32(&mut img, 0x4002_1000);
    push_u32(&mut img, 0x4001_0800);
    img
}

#[test]
fn timer_and_systick_delay_loops_finish_within_a_small_budget() {
    let opts = ProbeOptions {
        max_instructions: 20_000,
        timeout_ms: 4_000,
        ..Default::default()
    };
    let tim = run_probe(&tim2_delay_image(), None, &opts).expect("tim probe");
    assert_eq!(tim.status, "ready", "{tim:?}");

    let systick = run_probe(&systick_delay_image(), None, &opts).expect("systick probe");
    assert_eq!(systick.status, "ready", "{systick:?}");
}

#[test]
fn mapped_flash_self_write_completes_without_a_protection_fault() {
    let img = flash_write_image();
    let opts = ProbeOptions {
        max_instructions: 50_000,
        ..Default::default()
    };
    let report = run_probe(&img, None, &opts).expect("flash probe");
    assert_ne!(report.status, "fault", "{report:?}");
}
