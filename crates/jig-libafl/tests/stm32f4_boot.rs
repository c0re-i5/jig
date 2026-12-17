/* SPDX-License-Identifier: MIT */
//! STM32F407 boot against the same mailbox the Python oracle checks.
//!
//! `tests/fw/stm32f407/boot.c` is the image. The expected words are the ones
//! `tests/test_stm32f4.py` asserts after `Machine.run` on `chip: stm32f407`.

use std::path::PathBuf;
use std::process::Command;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

#[test]
fn stm32f407_boots_clocks_bitband_systick_and_fpu() {
    let image = match build_boot() {
        Ok(image) => image,
        Err(err) if err == "skip" => return,
        Err(err) => panic!("{err}"),
    };
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: boot
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
pins:
  - {name: led, port: C, pin: 13, level: 1}
run:
  execution: block
  timeout_ms: 5000
  max_instructions: 2000000
  halt_on_bkpt: true
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert_eq!(campaign.sysclk(), 16_000_000);
    let report = campaign.exec_one(&[]).expect("run");
    assert_eq!(report.status, "halted", "{report:?}");
    assert!(
        report.detail == "bkpt" || report.detail.is_empty(),
        "{report:?}"
    );
    assert_eq!(campaign.sram_u32(0x00).unwrap(), 0xF407_C0DE, "magic");
    assert_eq!(
        campaign.sram_u32(0x04).unwrap(),
        0x1FF,
        "flags {:#x}",
        campaign.sram_u32(0x04).unwrap()
    );
    assert_eq!(campaign.sram_u32(0x08).unwrap(), 0x1007_6413, "idcode");
    assert_eq!(campaign.sram_u32(0x0C).unwrap(), 0x0400, "flash size");
    assert_eq!(campaign.sram_u32(0x10).unwrap(), 0x0047_494A, "uid");
    assert!(campaign.sram_u32(0x14).unwrap() >= 1, "systick ticks");
    assert_eq!(
        campaign.sram_u32(0x18).unwrap(),
        0x3F80_0000,
        "s0 after return"
    );
    assert_eq!(campaign.sram_u32(0x1C).unwrap(), 0x3F80_0000, "stacked s0");
    assert_eq!(campaign.sram_u32(0x20).unwrap(), 0xFFFF_FFE9, "exc_return");
    assert_ne!(campaign.sram_u32(0x24).unwrap() & 1, 0, "poll satisfied");
    assert_ne!(campaign.sram_u32(0x28).unwrap() & 3, 0, "csr");
    let sws = campaign.sram_u32(0x2C).unwrap();
    assert_eq!((sws >> 2) & 3, 2, "sws {sws:#x}");
    assert_eq!(campaign.sysclk(), 168_000_000);
}

fn build_boot() -> Result<Vec<u8>, String> {
    let Some(gcc) = which("arm-none-eabi-gcc") else {
        return Err("skip".into());
    };
    let Some(objcopy) = which("arm-none-eabi-objcopy") else {
        return Err("skip".into());
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fw/stm32f407");
    let dir = std::env::temp_dir().join("jig-stm32f407-boot");
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let elf = dir.join("boot.elf");
    let bin = dir.join("boot.bin");
    let status = Command::new(&gcc)
        .args([
            "-mcpu=cortex-m4",
            "-mthumb",
            "-mfpu=fpv4-sp-d16",
            "-mfloat-abi=softfp",
            "-Os",
            "-ffreestanding",
            "-nostdlib",
        ])
        .arg(format!("-Wl,-T,{}", root.join("linker.ld").display()))
        .arg("-o")
        .arg(&elf)
        .arg(root.join("boot.c"))
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        return Err(format!("arm-none-eabi-gcc failed ({status})"));
    }
    let status = Command::new(objcopy)
        .args(["-O", "binary"])
        .arg(&elf)
        .arg(&bin)
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        return Err(format!("arm-none-eabi-objcopy failed ({status})"));
    }
    std::fs::read(&bin).map_err(|err| err.to_string())
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}
