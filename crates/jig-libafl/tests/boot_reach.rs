/* SPDX-License-Identifier: MIT */
//! Cortex-M boot reach: unaligned initial SP, explicit vector_base, USB CDC
//! fallback onto an active UART, and STM32F4 UART7 status.

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn spin_image(sp: u32, reset: u32) -> Vec<u8> {
    let mut image = vec![0u8; 0x100];
    image[0..4].copy_from_slice(&sp.to_le_bytes());
    image[4..8].copy_from_slice(&reset.to_le_bytes());
    // b .
    image[8] = 0xFE;
    image[9] = 0xE7;
    image
}

fn uart_banner_f4() -> Vec<u8> {
    let mut img = Vec::new();
    push_u32(&mut img, 0x2002_0000);
    push_u32(&mut img, 0x0800_0009);
    push_u16(&mut img, 0x4C04); // ldr r4, [pc, #16]
    push_u16(&mut img, 0x204F); // movs r0, #'O'
    push_u16(&mut img, 0x6060); // str r0, [r4, #4]
    push_u16(&mut img, 0x204B); // movs r0, #'K'
    push_u16(&mut img, 0x6060);
    push_u16(&mut img, 0x200A); // movs r0, #'\n'
    push_u16(&mut img, 0x6060);
    push_u16(&mut img, 0xE7FE); // b .
    push_u16(&mut img, 0xBF00);
    push_u16(&mut img, 0xBF00);
    push_u32(&mut img, 0x4001_1000);
    img
}

fn uart7_tc_poll_f4() -> Vec<u8> {
    let mut img = Vec::new();
    push_u32(&mut img, 0x2002_0000);
    push_u32(&mut img, 0x0800_0009);
    push_u16(&mut img, 0x4C04); // ldr r4, [pc, #16] -> 0x1C UART7
    push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
    push_u16(&mut img, 0x0640); // lsls r0, r0, #25 (TC -> N)
    push_u16(&mut img, 0xD5FC); // bpl poll
    push_u16(&mut img, 0x205A); // movs r0, #0x5a
    push_u16(&mut img, 0x4D03); // ldr r5, [pc, #12] -> 0x20 SRAM
    push_u16(&mut img, 0x6028); // str r0, [r5]
    push_u16(&mut img, 0xE7FE); // b .
    push_u16(&mut img, 0xBF00);
    push_u16(&mut img, 0xBF00);
    push_u32(&mut img, 0x4000_7800);
    push_u32(&mut img, 0x2000_0000);
    img
}

#[test]
fn unaligned_sp_keeps_explicit_vector_base() {
    let mut image = spin_image(0x2001_FFFF, 0x0800_0009);
    // Decoy table that a failed SP check would otherwise select.
    image[0x80..0x84].copy_from_slice(&0x2001_0000u32.to_le_bytes());
    image[0x84..0x88].copy_from_slice(&0x0800_00C1u32.to_le_bytes());
    image[0xC0] = 0xFE;
    image[0xC1] = 0xE7;
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: boot
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
boot:
  mode: vector
  vector_base: 0x08000000
run:
  execution: block
  timeout_ms: 1000
  max_instructions: 2000
"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(cfg.boot.vector_base_set);
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert_eq!(campaign.vector_base(), 0x0800_0000);
    assert_eq!(campaign.boot.checkpoint_pc, 0x0800_0008);
}

#[test]
fn explicit_unusable_vector_base_is_not_overridden() {
    let mut image = vec![0u8; 0x100];
    image[0x80..0x84].copy_from_slice(&0x2001_0000u32.to_le_bytes());
    image[0x84..0x88].copy_from_slice(&0x0800_00C1u32.to_le_bytes());
    image[0xC0] = 0xFE;
    image[0xC1] = 0xE7;
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: boot
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
boot:
  mode: vector
  vector_base: 0x08000000
run:
  execution: block
  timeout_ms: 1000
  max_instructions: 200
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let campaign = Campaign::boot(&cfg, &image).expect("explicit vector_base is kept");
    assert_eq!(campaign.vector_base(), 0x0800_0000);
    assert!(
        campaign
            .boot
            .boot_warnings
            .iter()
            .any(|warning| warning.contains("not a plausible Cortex-M vector table")),
        "{:?}",
        campaign.boot.boot_warnings
    );
}

#[test]
fn zeroed_reset_target_emits_a_boot_warning() {
    let image = spin_image(0x2001_0000, 0x0800_0021);
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: boot
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
boot:
  mode: vector
  vector_base: 0x08000000
run:
  execution: block
  timeout_ms: 1000
  max_instructions: 200
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(
        campaign
            .boot
            .boot_warnings
            .iter()
            .any(|warning| warning.contains("zeroed memory")),
        "{:?}",
        campaign.boot.boot_warnings
    );
}

#[test]
fn usb_cdc_falls_back_to_an_active_uart() {
    let image = uart_banner_f4();
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: cdc
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 2000
  max_instructions: 4000
fuzz:
  mode: usb_cdc
  checkpoint:
    mode: instructions
    instructions: 200
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs, connect_after_us: 0}
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let mut campaign = Campaign::boot(&cfg, &image).expect("fallback boot");
    assert!(campaign.fuzz_uart().is_some(), "{:?}", campaign.boot);
    assert!(!campaign.usb_cdc_ready());
    assert!(
        campaign.boot.boot_warnings.iter().any(|warning| warning
            .contains("did not enumerate by the checkpoint")
            && warning.contains("falling back to active uart usart1")),
        "{:?}",
        campaign.boot.boot_warnings
    );
    let report = campaign.exec_one(b"ping").expect("uart exec");
    assert_ne!(report.status, "fault", "{report:?}");
}

#[test]
fn usb_cdc_strict_fallback_none_does_not_switch_to_uart() {
    let image = uart_banner_f4();
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: cdc
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 2000
  max_instructions: 4000
fuzz:
  mode: usb_cdc
  usb_cdc: {fallback: none}
  checkpoint:
    mode: instructions
    instructions: 200
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs, connect_after_us: 0}
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let err = match Campaign::boot(&cfg, &image) {
        Err(err) => err,
        Ok(_) => panic!("strict usb_cdc must not fall back"),
    };
    assert!(err.contains("did not enumerate by the checkpoint"), "{err}");
}

#[test]
fn stm32f4_uart7_status_poll_sees_tc() {
    let image = uart7_tc_poll_f4();
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: uart7
arch: cortex-m
chip: stm32f429
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 2000
  max_instructions: 20000
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let stop = campaign.exec_one(&[]).expect("run");
    assert_ne!(stop.status, "fault", "{stop:?}");
    assert_eq!(campaign.sram_u32(0).unwrap(), 0x5A, "{stop:?}");
}
