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

fn lock() -> std::sync::MutexGuard<'static, ()> {
    FUZZ_LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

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

fn with_idle(yaml: String, idle: Option<u64>) -> jig_libafl::config::MachineConfig {
    let mut cfg = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("yaml");
    if let Some(fuzz) = cfg.fuzz.as_mut() {
        fuzz.exec_idle = idle.filter(|&n| n > 0);
    }
    cfg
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
    let _guard = lock();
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
    let _guard = lock();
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
    let _guard = lock();
    let image = assemble(include_str!("fw/i2c_idle.s"));
    let cfg = parse_config(serde_yaml::from_str(&idle_i2c_machine()).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0x11, 0x22]).expect("idle");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(sram_u32(&campaign, 0), 0xFF);
}

#[test]
fn i2c_idle_stops_after_the_stream_drains_and_coverage_goes_quiet() {
    let _guard = lock();
    let image = assemble(include_str!("fw/i2c_spin.s"));
    let full_cfg = with_idle(i2c_machine(), None);
    let mut full = Campaign::boot(&full_cfg, &image).expect("boot");
    let capped = full.exec_one(&[0x11, 0x22]).expect("full");
    assert_eq!(capped.status, "instruction_limit", "{capped:?}");
    assert_eq!(sram_u32(&full, 0), 0x11);
    assert_eq!(sram_u32(&full, 4), 0x22);

    let idle_cfg = with_idle(i2c_machine(), Some(64));
    let mut campaign = Campaign::boot(&idle_cfg, &image).expect("boot");
    let early = campaign.exec_one(&[0x11, 0x22]).expect("idle");
    assert_eq!(early.status, "halted", "{early:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 0x22);
    assert_eq!(sram_u32(&campaign, 8), 2);
    assert!(
        early.instructions < capped.instructions,
        "{early:?} vs {capped:?}"
    );
}

#[test]
fn i2c_idle_does_not_fire_before_the_stream_drains() {
    let _guard = lock();
    let image = assemble(include_str!("fw/i2c_slow.s"));
    let cfg = with_idle(i2c_machine(), Some(32));
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0x11, 0x22]).expect("slow");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 0x22);
    assert_eq!(sram_u32(&campaign, 8), 2);
}

#[test]
fn i2c_idle_resets_quiet_when_a_new_edge_is_hit() {
    let _guard = lock();
    let image = assemble(include_str!("fw/i2c_edge.s"));
    let cfg = with_idle(i2c_machine(), Some(48));
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0x11]).expect("edge");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 8), 1);
    assert_eq!(sram_u32(&campaign, 12), 7);
}

#[test]
fn spi_idle_stops_after_the_stream_drains_and_coverage_goes_quiet() {
    let _guard = lock();
    let image = assemble(include_str!("fw/spi_spin.s"));
    let full_cfg = with_idle(spi_machine(), None);
    let mut full = Campaign::boot(&full_cfg, &image).expect("boot");
    let capped = full.exec_one(&[0x11, 0x22]).expect("full");
    assert_eq!(capped.status, "instruction_limit", "{capped:?}");
    assert_eq!(sram_u32(&full, 0), 0x11);
    assert_eq!(sram_u32(&full, 4), 0x22);

    let idle_cfg = with_idle(spi_machine(), Some(64));
    let mut campaign = Campaign::boot(&idle_cfg, &image).expect("boot");
    let early = campaign.exec_one(&[0x11, 0x22]).expect("idle");
    assert_eq!(early.status, "halted", "{early:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 0x22);
    assert_eq!(sram_u32(&campaign, 8), 2);
    assert!(
        early.instructions < capped.instructions,
        "{early:?} vs {capped:?}"
    );
}

#[test]
fn spi_idle_does_not_fire_before_the_stream_drains() {
    let _guard = lock();
    let image = assemble(include_str!("fw/spi_slow.s"));
    let cfg = with_idle(spi_machine(), Some(32));
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0x11, 0x22]).expect("slow");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(sram_u32(&campaign, 0), 0x11);
    assert_eq!(sram_u32(&campaign, 4), 0x22);
    assert_eq!(sram_u32(&campaign, 8), 2);
}

#[test]
fn buffer_mode_delivers_input_and_length() {
    let _guard = lock();
    let image = assemble(
        r#"
    .thumb_word 0x20020000
    .thumb_word reset
reset:
    movw r5, #0
    movt r5, #0x2000
    ldr r0, [r5, #0x40]
    str r0, [r5]
    ldr r0, [r5, #0x44]
    str r0, [r5, #4]
    ldr r0, [r5, #0x20]
    str r0, [r5, #8]
    bkpt #0
"#,
    );
    let yaml = r#"
name: buffer-feed
arch: cortex-m
chip: stm32f407
run: {execution: block, timeout_ms: 2000, max_instructions: 2000, halt_on_bkpt: true}
fuzz:
  mode: buffer
  buffer: {address: 0x20000040, max_size: 8, length_address: 0x20000020}
"#;
    let cfg = parse_config(serde_yaml::from_str(yaml).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    campaign.exec_one(&[1, 2, 3, 4, 5, 6, 7, 8]).expect("full");
    assert_eq!(sram_u32(&campaign, 4), 0x0807_0605);
    assert_eq!(sram_u32(&campaign, 8), 8);
    campaign.exec_one(&[9, 0, 0, 0]).expect("short");
    assert_eq!(sram_u32(&campaign, 0), 9);
    assert_eq!(sram_u32(&campaign, 4), 0);
    assert_eq!(sram_u32(&campaign, 8), 4);
}
