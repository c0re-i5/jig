/* SPDX-License-Identifier: MIT */
//! Kinetis K64 boot, UART idle exit, and one-byte RX on the hostless path.

use std::path::PathBuf;
use std::process::Command;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

const MAILBOX: u32 = 0x2000_0000 - 0x1FFF_0000;

#[test]
fn kinetis_k64_uart_boots_and_fuzzes_on_the_fast_path() {
    let image = match build_boot() {
        Ok(image) => image,
        Err(err) if err == "skip" => return,
        Err(err) => panic!("{err}"),
    };
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: k64-uart
arch: cortex-m
chip: kinetis_k64f
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 5000
  max_instructions: 200000
  halt_on_bkpt: true
fuzz:
  mode: uart
  uart: {name: uart0, max_size: 8}
  checkpoint:
    mode: banner
    idle_instructions: 2000
    max_instructions: 200000
  exec:
    max_instructions: 50000
    timeout_ms: 2000
    idle_instructions: 2000
  hang_on_limit: false
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(
        campaign.boot.boot_fallbacks.is_empty(),
        "unmodeled MMIO {:#x?}",
        campaign.boot.boot_fallbacks
    );
    assert_eq!(campaign.boot.status, "halted");
    assert!(campaign.boot.boot_instructions < 200_000);
    assert_eq!(campaign.sram_u32(MAILBOX).unwrap(), 1, "reached the spin");
    assert_eq!(campaign.sram_u32(MAILBOX + 4).unwrap() & (1 << 10), 1 << 10);
    assert_eq!(campaign.sram_u32(MAILBOX + 8).unwrap() & 0xFFFF, 0x00D2);
    assert_eq!(campaign.sram_u32(MAILBOX + 12).unwrap() & 0x0C, 0x0C);
    assert_eq!(campaign.sram_u32(MAILBOX + 16).unwrap() & 1, 1);

    let report = campaign.exec_one(&[0x41]).expect("exec");
    assert_eq!(report.status, "halted", "{report:?}");
    assert!(report.instructions < 50_000, "idle exit {}", report.instructions);
    assert!(report.edges > 0, "edges {}", report.edges);
    assert!(report.tx.contains(&0x4B), "tx {:02x?}", report.tx);
    assert_eq!(campaign.sram_u32(MAILBOX + 20).unwrap() & 0xFF, 0x41);
}

fn build_boot() -> Result<Vec<u8>, String> {
    let Some(gcc) = which("arm-none-eabi-gcc") else {
        return Err("skip".into());
    };
    let Some(objcopy) = which("arm-none-eabi-objcopy") else {
        return Err("skip".into());
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fw/kinetis_k64f");
    let dir = std::env::temp_dir().join("jig-kinetis-k64f-boot");
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let elf = dir.join("boot.elf");
    let bin = dir.join("boot.bin");
    let status = Command::new(&gcc)
        .args(["-mcpu=cortex-m4", "-mthumb", "-nostdlib"])
        .arg(format!("-Wl,-T,{}", root.join("linker.ld").display()))
        .arg("-o")
        .arg(&elf)
        .arg(root.join("boot.s"))
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        return Err("arm-none-eabi-gcc failed".into());
    }
    let status = Command::new(&objcopy)
        .args(["-O", "binary"])
        .arg(&elf)
        .arg(&bin)
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        return Err("arm-none-eabi-objcopy failed".into());
    }
    std::fs::read(&bin).map_err(|err| err.to_string())
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
