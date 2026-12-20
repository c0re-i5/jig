/* SPDX-License-Identifier: MIT */

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jig_libafl::campaign::Campaign;
use jig_libafl::config::load_config;
use jig_libafl::fuzz::{run, FuzzOptions};

static FUZZ_LOCK: Mutex<()> = Mutex::new(());

fn work_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "jig-bringup-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("workdir");
    path
}

fn hang_image(base: u32) -> Vec<u8> {
    let mut image = vec![0u8; 16];
    image[0..4].copy_from_slice(&0x2000_1000u32.to_le_bytes());
    image[4..8].copy_from_slice(&(base + 9).to_le_bytes());
    // b .
    image[8] = 0xFE;
    image[9] = 0xE7;
    image
}

fn write_init_yaml(dir: &Path, chip: &str, load: u32, vector: u32) -> PathBuf {
    let yaml = format!(
        "\
name: hang
arch: cortex-m
chip: {chip}
cpu: cortex-m3
load:
  base: {load:#010x}
boot:
  mode: vector
  vector_base: {vector:#010x}
clock:
  virtual_us: true
run:
  execution: block
  timeout_ms: 200
  max_instructions: 200000
  halt_on_bkpt: true
poll:
  enabled: true
  threshold: 8
"
    );
    let path = dir.join("machine.yaml");
    fs::write(&path, yaml).expect("yaml");
    path
}

fn poll_image(base: u32, periph: u32, enable: u32, ready: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x40];
    image[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // ldr r0, [pc, #20] -> 0x28
    image[0x10] = 0x05;
    image[0x11] = 0x48;
    image[0x12] = 0x01;
    image[0x13] = 0x68;
    // ldr r2, [pc, #20] -> 0x2c
    image[0x14] = 0x05;
    image[0x15] = 0x4A;
    image[0x16] = 0x11;
    image[0x17] = 0x43;
    image[0x18] = 0x01;
    image[0x19] = 0x60;
    image[0x1A] = 0x01;
    image[0x1B] = 0x68;
    // ldr r3, [pc, #16] -> 0x30
    image[0x1C] = 0x04;
    image[0x1D] = 0x4B;
    image[0x1E] = 0x19;
    image[0x1F] = 0x42;
    image[0x20] = 0xFB;
    image[0x21] = 0xD0;
    image[0x22] = 0x00;
    image[0x23] = 0xBE;
    image[0x28..0x2C].copy_from_slice(&periph.to_le_bytes());
    image[0x2C..0x30].copy_from_slice(&enable.to_le_bytes());
    image[0x30..0x34].copy_from_slice(&ready.to_le_bytes());
    image
}

#[test]
fn idle_instructions_without_a_fuzz_channel_do_not_fail_the_campaign() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let dir = work_dir("idle");
    let image = hang_image(0x0800_0000);
    let yaml = write_init_yaml(&dir, "stm32f103", 0x0800_0000, 0x0800_0000);
    let cfg = load_config(&yaml).expect("config");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(!campaign.has_idle_channel());
    campaign.set_exec_idle(Some(32));
    let report = campaign.exec_one(&[0]).expect("exec");
    assert!(
        report.status == "timeout" || report.status == "instruction_limit" || report.status == "halted",
        "{report:?}"
    );
}

#[test]
fn seconds_deadline_stops_a_hanging_target() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let dir = work_dir("seconds");
    let image = hang_image(0x0800_0000);
    let yaml = write_init_yaml(&dir, "stm32f103", 0x0800_0000, 0x0800_0000);
    let cfg = load_config(&yaml).expect("config");
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    let out = dir.join("out");
    let mut opts = FuzzOptions::single(None, Some(2));
    opts.cmplog = false;
    opts.reboot = Some((cfg, image));
    let started = Instant::now();
    let summary = run(campaign, &[b"A".to_vec()], &out, &opts).expect("fuzz");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(8),
        "deadline overrun: {elapsed:?} {summary:?}"
    );
    assert!(summary.seconds < 8.0, "{summary:?}");
}

#[test]
fn l4_pmc_and_gclk_ready_bits_release_clock_polls() {
    let cases = [
        (
            "stm32l4",
            0x0800_0000u32,
            0x4002_1000u32,
            1 << 8,
            1 << 10,
            "cortex-m4f",
        ),
        (
            "sam3x",
            0x0008_0000,
            0x400E_0620,
            1 << 0,
            1 << 0,
            "cortex-m3",
        ),
        (
            "samd21",
            0x0000_0000,
            0x4000_0810,
            1 << 1,
            1 << 0,
            "cortex-m0",
        ),
        (
            "samr21",
            0x0000_0000,
            0x4000_0C00,
            1 << 0,
            1 << 0,
            "cortex-m0",
        ),
    ];
    for (chip, base, periph, enable, ready, cpu) in cases {
        let dir = work_dir(chip);
        let image = if chip == "sam3x" {
            sam3x_pmc_poll(base)
        } else if chip == "samd21" {
            samd_sysctrl_poll(base)
        } else if chip == "samr21" {
            samd_gclk_swrst_poll(base)
        } else {
            poll_image(base, periph, enable, ready)
        };
        let yaml = format!(
            "\
name: clk
arch: cortex-m
chip: {chip}
cpu: {cpu}
load:
  base: {base:#010x}
boot:
  mode: vector
  vector_base: {base:#010x}
run:
  execution: block
  timeout_ms: 500
  max_instructions: 200000
  halt_on_bkpt: true
"
        );
        let path = dir.join("machine.yaml");
        fs::write(&path, yaml).unwrap();
        let cfg = load_config(&path).expect(chip);
        let mut campaign = Campaign::boot(&cfg, &image).unwrap_or_else(|err| panic!("{chip}: {err}"));
        let report = campaign.exec_one(&[0]).expect(chip);
        assert_eq!(report.status, "halted", "{chip} stayed in the clock poll: {report:?}");
        assert!(
            report.instructions < 50_000,
            "{chip} stayed in the clock poll: {report:?}"
        );
        let _ = dir;
    }
}

fn sam3x_pmc_poll(base: u32) -> Vec<u8> {
    sam_poll_two(base, 0x400E_0620, 1 << 0, 0x400E_0668, 1 << 0)
}

fn samd_sysctrl_poll(base: u32) -> Vec<u8> {
    sam_poll_two(base, 0x4000_0810, 1 << 1, 0x4000_080C, 1 << 0)
}

fn samd_gclk_swrst_poll(base: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x40];
    image[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // ldr r0, [pc, #20] -> GCLK CTRL @ 0x28
    image[0x10] = 0x05;
    image[0x11] = 0x48;
    image[0x12] = 0x01;
    image[0x13] = 0x21; // movs r1, #1  (CTRL.SWRST)
    image[0x14] = 0x01;
    image[0x15] = 0x70; // strb r1, [r0]
    image[0x16] = 0x01;
    image[0x17] = 0x78; // ldrb r1, [r0]
    image[0x18] = 0x01;
    image[0x19] = 0x29; // cmp r1, #1
    image[0x1A] = 0xFC;
    image[0x1B] = 0xD0; // beq poll
    image[0x1C] = 0x00;
    image[0x1D] = 0xBE;
    image[0x28..0x2C].copy_from_slice(&0x4000_0C00u32.to_le_bytes());
    image
}

fn sam_poll_two(base: u32, ctrl: u32, enable: u32, status: u32, ready: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x40];
    image[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // ldr r0, [pc, #24] ctrl @ 0x2c from 0x10 -> pc+4=0x14, +24=0x2c
    image[0x10] = 0x06;
    image[0x11] = 0x48;
    image[0x12] = 0x01;
    image[0x13] = 0x68;
    image[0x14] = 0x06;
    image[0x15] = 0x4A; // ldr r2, [pc, #24] enable @ 0x30
    image[0x16] = 0x11;
    image[0x17] = 0x43;
    image[0x18] = 0x01;
    image[0x19] = 0x60;
    image[0x1A] = 0x06;
    image[0x1B] = 0x48; // ldr r0, [pc, #24] status @ 0x34
    image[0x1C] = 0x01;
    image[0x1D] = 0x68;
    image[0x1E] = 0x06;
    image[0x1F] = 0x4B; // ldr r3, [pc, #24] ready @ 0x38
    image[0x20] = 0x19;
    image[0x21] = 0x42;
    image[0x22] = 0xFB;
    image[0x23] = 0xD0; // beq 0x1c
    image[0x24] = 0x00;
    image[0x25] = 0xBE;
    image[0x2C..0x30].copy_from_slice(&ctrl.to_le_bytes());
    image[0x30..0x34].copy_from_slice(&enable.to_le_bytes());
    image[0x34..0x38].copy_from_slice(&status.to_le_bytes());
    image[0x38..0x3C].copy_from_slice(&ready.to_le_bytes());
    image
}

#[test]
fn sigterm_stops_a_hanging_fuzz_run() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let dir = work_dir("sigterm");
    let image = hang_image(0x0800_0000);
    fs::write(dir.join("hang.bin"), &image).unwrap();
    let yaml = write_init_yaml(&dir, "stm32f103", 0x0800_0000, 0x0800_0000);
    let seeds = dir.join("seeds");
    fs::create_dir_all(&seeds).unwrap();
    fs::write(seeds.join("seed"), b"A").unwrap();
    let out = dir.join("out");
    let bin = env!("CARGO_BIN_EXE_jig-libafl");
    let mut child = Command::new(bin)
        .args([
            "fuzz",
            "--config",
            yaml.to_str().unwrap(),
            "--firmware",
            dir.join("hang.bin").to_str().unwrap(),
            "--seeds",
            seeds.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--seconds",
            "30",
            "--no-cmplog",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    std::thread::sleep(Duration::from_millis(800));
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "SIGTERM took too long"
            );
            let _ = status;
            return;
        }
        if started.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            panic!("SIGTERM did not stop the hanging campaign");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
