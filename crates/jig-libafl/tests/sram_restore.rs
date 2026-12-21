/* SPDX-License-Identifier: MIT */
//! Snapshot/restore must cover Cortex-M SRAM that sits outside `0x20000000`.

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

fn increment_sram_image(base: u32, sp: u32, cell: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x40];
    image[0..4].copy_from_slice(&sp.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // ldr r0, [pc, #16] -> cell address at 0x24 from pc+4=0x14
    image[0x10] = 0x04;
    image[0x11] = 0x48;
    image[0x12] = 0x01;
    image[0x13] = 0x68; // ldr r1, [r0]
    image[0x14] = 0x01;
    image[0x15] = 0x31; // adds r1, #1
    image[0x16] = 0x01;
    image[0x17] = 0x60; // str r1, [r0]
    image[0x18] = 0x00;
    image[0x19] = 0xBE; // bkpt
    image[0x24..0x28].copy_from_slice(&cell.to_le_bytes());
    image
}

fn boot_yaml(chip: &str, load: u32) -> String {
    format!(
        "\
name: sram
arch: cortex-m
chip: {chip}
load:
  base: {load:#010x}
boot:
  mode: vector
  vector_base: {load:#010x}
run:
  execution: block
  timeout_ms: 500
  max_instructions: 20000
  halt_on_bkpt: true
"
    )
}

fn cell_u32(campaign: &Campaign, addr: u32) -> u32 {
    u32::from_le_bytes(campaign.read_bytes(addr, 4).unwrap().try_into().unwrap())
}

#[test]
fn sam3x_template_snapshots_sram_at_0x20070000() {
    let cfg =
        parse_config(serde_yaml::from_str(&boot_yaml("sam3x", 0x0008_0000)).unwrap()).unwrap();
    let image = increment_sram_image(0x0008_0000, 0x2008_8000, 0x2007_0000);
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot sam3x");
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 0);
    let first = campaign.exec_one(&[0]).expect("first");
    assert_eq!(first.status, "halted", "{first:?}");
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 1);
    let second = campaign.exec_one(&[0]).expect("second");
    assert_eq!(second.status, first.status);
    assert_eq!(second.pc, first.pc);
    assert_eq!(second.instructions, first.instructions);
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 1);
}

#[test]
fn uncovered_high_sram_is_restored_across_identical_executions() {
    let cfg =
        parse_config(serde_yaml::from_str(&boot_yaml("stm32f103", 0x0800_0000)).unwrap()).unwrap();
    let image = increment_sram_image(0x0800_0000, 0x2008_8000, 0x2007_0000);
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot high sram");
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 0);
    let first = campaign.exec_one(&[0]).expect("first");
    assert_eq!(first.status, "halted", "{first:?}");
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 1, "{first:?}");
    let second = campaign.exec_one(&[0]).expect("second");
    assert_eq!(second.status, first.status, "{second:?}");
    assert_eq!(second.pc, first.pc, "{second:?}");
    assert_eq!(second.instructions, first.instructions, "{second:?}");
    assert_eq!(
        cell_u32(&campaign, 0x2007_0000),
        1,
        "restore must rewind SRAM outside 0x20000000"
    );
    let third = campaign.exec_one(&[1]).expect("third");
    assert_eq!(third.pc, first.pc);
    assert_eq!(cell_u32(&campaign, 0x2007_0000), 1);
}
