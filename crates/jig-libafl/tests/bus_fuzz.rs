/* SPDX-License-Identifier: MIT */
//! `fuzz.mode: i2c` and `fuzz.mode: spi` feed testcase bytes into generic
//! bus reads. Boot keeps the idle device byte. Each execution restores the
//! checkpoint and consumes the stream from byte 0.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

static FUZZ_LOCK: Mutex<()> = Mutex::new(());

fn assemble(source: &str) -> Vec<u8> {
    let script = r#"
import importlib.util, types, sys
err = types.ModuleType("rehost")
sys.modules["rehost"] = err
sub = types.ModuleType("rehost.errors")
class AssembleError(Exception):
    pass
sub.AssembleError = AssembleError
sys.modules["rehost.errors"] = sub
spec = importlib.util.spec_from_file_location("assemble", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sys.stdout.buffer.write(mod.assemble(sys.stdin.read(), base=0x08000000))
"#;
    let assembler =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/assemble.py");
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(&assembler)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(source.as_bytes()).expect("write source");
    }
    let out = child.wait_with_output().expect("assemble");
    assert!(
        out.status.success(),
        "assemble failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn i2c_machine() -> String {
    r#"
name: i2c-feed
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 4000
  max_instructions: 20000
  halt_on_bkpt: true
fuzz:
  mode: i2c
  i2c: {name: probe, max_size: 16}
  exec: {max_instructions: 8000, timeout_ms: 2000}
devices:
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x68}
"#
    .into()
}

fn spi_machine() -> String {
    r#"
name: spi-feed
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 4000
  max_instructions: 20000
  halt_on_bkpt: true
fuzz:
  mode: spi
  spi: {name: bus, max_size: 16}
  exec: {max_instructions: 8000, timeout_ms: 2000}
devices:
  - {name: bus, kind: spi, peripheral: spi1, miso: 0xFF}
"#
    .into()
}

fn idle_i2c_machine() -> String {
    r#"
name: i2c-idle
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 4000
  max_instructions: 20000
  halt_on_bkpt: true
devices:
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x68}
"#
    .into()
}

fn sram_u32(campaign: &Campaign, offset: u32) -> u32 {
    u32::from_le_bytes(
        campaign
            .read_bytes(0x2000_0000 + offset, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

#[test]
fn i2c_master_reads_follow_the_fuzz_stream_and_reset_each_execution() {
    let _guard = FUZZ_LOCK.lock().unwrap();
    let image = assemble(include_str!("fw/i2c_read.s"));
    let cfg = parse_config(serde_yaml::from_str(&i2c_machine()).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");

    let first = campaign.exec_one(&[0x11, 0x22]).expect("first");
    assert_eq!(first.status, "halted", "{first:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 1);

    let second = campaign.exec_one(&[0x22]).expect("second");
    assert_eq!(second.status, "halted", "{second:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x22);
    assert_eq!(sram_u32(&campaign, 4), 2);

    let again = campaign.exec_one(&[0x11]).expect("again");
    assert_eq!(again.status, "halted", "{again:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 1);
    assert_eq!(again.instructions, first.instructions);

    let exhausted = campaign.exec_one(&[]).expect("exhausted");
    assert_eq!(exhausted.status, "halted", "{exhausted:?}");
    assert_eq!(sram_u32(&campaign, 0), 0xFF);
    assert_eq!(sram_u32(&campaign, 4), 0);
}

#[test]
fn spi_reads_follow_the_fuzz_stream_and_reset_each_execution() {
    let _guard = FUZZ_LOCK.lock().unwrap();
    let image = assemble(include_str!("fw/spi_read.s"));
    let cfg = parse_config(serde_yaml::from_str(&spi_machine()).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");

    let first = campaign.exec_one(&[0x11, 0x22]).expect("first");
    assert_eq!(first.status, "halted", "{first:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 1);

    let second = campaign.exec_one(&[0x22]).expect("second");
    assert_eq!(second.status, "halted", "{second:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x22);
    assert_eq!(sram_u32(&campaign, 4), 2);

    let again = campaign.exec_one(&[0x11]).expect("again");
    assert_eq!(again.status, "halted", "{again:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 1);
    assert_eq!(again.instructions, first.instructions);

    let exhausted = campaign.exec_one(&[]).expect("exhausted");
    assert_eq!(exhausted.status, "halted", "{exhausted:?}");
    assert_eq!(sram_u32(&campaign, 0), 0xFF);
    assert_eq!(sram_u32(&campaign, 4), 0);
}

#[test]
fn generic_i2c_device_keeps_the_idle_byte_when_not_fuzz_fed() {
    let _guard = FUZZ_LOCK.lock().unwrap();
    let image = assemble(include_str!("fw/i2c_idle.s"));
    let cfg = parse_config(serde_yaml::from_str(&idle_i2c_machine()).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0x11, 0x22]).expect("idle");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(sram_u32(&campaign, 0), 0xFF);
}
