/* SPDX-License-Identifier: MIT */

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jig_libafl::campaign::Campaign;
use jig_libafl::config::load_config;
use jig_libafl::fuzz::{run, FuzzOptions};
use jig_libafl::probe::{run_probe, ActiveChannel, ProbeOptions};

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
        report.status == "timeout"
            || report.status == "instruction_limit"
            || report.status == "halted",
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
            let mut image = sam3x_pmc_poll(base);
            image[0..4].copy_from_slice(&0x2008_8000u32.to_le_bytes());
            image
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
        let mut campaign =
            Campaign::boot(&cfg, &image).unwrap_or_else(|err| panic!("{chip}: {err}"));
        let report = campaign.exec_one(&[0]).expect(chip);
        assert_eq!(
            report.status, "halted",
            "{chip} stayed in the clock poll: {report:?}"
        );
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
fn l4_uart4_teack_releases_isr_poll() {
    let dir = work_dir("uart4");
    let image = sam_poll_two(0x0800_0000, 0x4000_4C00, 0x9, 0x4000_4C1C, 1 << 21);
    let yaml = "\
name: uart
arch: cortex-m
chip: stm32l4
cpu: cortex-m4f
load:
  base: 0x08000000
boot:
  mode: vector
  vector_base: 0x08000000
run:
  execution: block
  timeout_ms: 500
  max_instructions: 200000
  halt_on_bkpt: true
";
    let path = dir.join("machine.yaml");
    fs::write(&path, yaml).unwrap();
    let cfg = load_config(&path).expect("stm32l4");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[0]).expect("exec");
    assert_eq!(
        report.status, "halted",
        "UART4 stayed in the TEACK poll: {report:?}"
    );
    assert!(
        report.instructions < 50_000,
        "UART4 stayed in the TEACK poll: {report:?}"
    );
}

#[test]
fn samd_dfll_ready_and_closed_loop_lock_release_pclksr_polls() {
    for chip in ["samd21", "samr21"] {
        let dir = work_dir(chip);
        let image = samd_dfll_poll(0x0000_0000);
        let yaml = format!(
            "\
name: dfll
arch: cortex-m
chip: {chip}
cpu: cortex-m0
load:
  base: 0x00000000
boot:
  mode: vector
  vector_base: 0x00000000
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
        let mut campaign =
            Campaign::boot(&cfg, &image).unwrap_or_else(|err| panic!("{chip}: {err}"));
        let report = campaign.exec_one(&[0]).expect(chip);
        assert_eq!(
            report.status, "halted",
            "{chip} stayed in the DFLL poll: {report:?}"
        );
        assert!(
            report.instructions < 50_000,
            "{chip} stayed in the DFLL poll: {report:?}"
        );
        let _ = dir;
    }
}

fn samd_dfll_poll(base: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x60];
    image[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // Poll PCLKSR.DFLLRDY before DFLLCTRL is written.
    // ldr r0, [pc, #48] -> PCLKSR @ 0x44; PC of 0x10 is 0x14, Align=0x14, +48=0x44
    image[0x10] = 0x0C;
    image[0x11] = 0x48;
    image[0x12] = 0x01;
    image[0x13] = 0x68; // ldr r1, [r0]
                        // ldr r3, [pc, #48] -> DFLLRDY @ 0x48; PC of 0x14 is 0x18, +48=0x48
    image[0x14] = 0x0C;
    image[0x15] = 0x4B;
    image[0x16] = 0x19;
    image[0x17] = 0x42; // tst r1, r3
    image[0x18] = 0xFB;
    image[0x19] = 0xD0; // beq 0x12
                        // DFLLCTRL = ENABLE, then poll DFLLRDY again.
                        // ldr r2, [pc, #48] -> DFLLCTRL @ 0x4C; PC of 0x1A is 0x1E, Align=0x1C, +48=0x4C
    image[0x1A] = 0x0C;
    image[0x1B] = 0x4A;
    image[0x1C] = 0x02;
    image[0x1D] = 0x21; // movs r1, #2
    image[0x1E] = 0x11;
    image[0x1F] = 0x80; // strh r1, [r2]
    image[0x20] = 0x01;
    image[0x21] = 0x68;
    image[0x22] = 0x19;
    image[0x23] = 0x42;
    image[0x24] = 0xFC;
    image[0x25] = 0xD0; // beq 0x20
                        // Closed-loop ENABLE|MODE, poll DFLLLCKC|DFLLLCKF.
    image[0x26] = 0x06;
    image[0x27] = 0x21; // movs r1, #6
    image[0x28] = 0x11;
    image[0x29] = 0x80;
    // ldr r3, [pc, #36] -> lock mask @ 0x50; PC of 0x2A is 0x2E, Align=0x2C, +36=0x50
    image[0x2A] = 0x09;
    image[0x2B] = 0x4B;
    image[0x2C] = 0x01;
    image[0x2D] = 0x68;
    image[0x2E] = 0x19;
    image[0x2F] = 0x40; // ands r1, r3
    image[0x30] = 0x99;
    image[0x31] = 0x42; // cmp r1, r3
    image[0x32] = 0xFB;
    image[0x33] = 0xD1; // bne 0x2c
                        // DFLLSYNC.READREQ, then poll DFLLRDY.
                        // ldr r2, [pc, #28] -> DFLLSYNC @ 0x54; PC of 0x34 is 0x38, +28=0x54
    image[0x34] = 0x07;
    image[0x35] = 0x4A;
    image[0x36] = 0x80;
    image[0x37] = 0x21; // movs r1, #0x80
    image[0x38] = 0x11;
    image[0x39] = 0x70; // strb r1, [r2]
                        // ldr r3, [pc, #12] -> DFLLRDY @ 0x48; PC of 0x3A is 0x3E, Align=0x3C, +12=0x48
    image[0x3A] = 0x03;
    image[0x3B] = 0x4B;
    image[0x3C] = 0x01;
    image[0x3D] = 0x68;
    image[0x3E] = 0x19;
    image[0x3F] = 0x42;
    image[0x40] = 0xFC;
    image[0x41] = 0xD0; // beq 0x3c
    image[0x42] = 0x00;
    image[0x43] = 0xBE; // bkpt
    image[0x44..0x48].copy_from_slice(&0x4000_080Cu32.to_le_bytes());
    image[0x48..0x4C].copy_from_slice(&(1u32 << 4).to_le_bytes());
    image[0x4C..0x50].copy_from_slice(&0x4000_0824u32.to_le_bytes());
    image[0x50..0x54].copy_from_slice(&0x0000_00C0u32.to_le_bytes());
    image[0x54..0x58].copy_from_slice(&0x4000_0830u32.to_le_bytes());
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

#[test]
fn samd_sercom0_syncbusy_dre_tx_is_the_probe_uart() {
    for chip in ["samd21", "samr21"] {
        let dir = work_dir(chip);
        let image = samd_sercom0_tx(0x0000_0000);
        let yaml = format!(
            "\
name: sercom
arch: cortex-m
chip: {chip}
cpu: cortex-m0
load:
  base: 0x00000000
boot:
  mode: vector
  vector_base: 0x00000000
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
        let report = run_probe(
            &image,
            Some(&cfg),
            &ProbeOptions {
                max_instructions: 8_000_000,
                timeout_ms: 5_000,
                chip_override: Some(chip.to_string()),
                base_override: Some(0),
                idle_instructions: Some(0),
            },
        )
        .unwrap_or_else(|err| panic!("{chip}: {err}"));
        match report.active_channel.as_ref() {
            Some(ActiveChannel::Uart {
                peripheral, banner, ..
            }) => {
                assert_eq!(peripheral, "sercom0", "{chip}: {report:?}");
                assert!(
                    banner.windows(2).any(|pair| pair == b"OK"),
                    "{chip} banner {banner:?}"
                );
            }
            other => panic!(
                "{chip} expected sercom0 uart, got {other:?} status {}",
                report.status
            ),
        }
        let _ = dir;
    }
}

fn samd_sercom0_tx(base: u32) -> Vec<u8> {
    let handler = base + 0x11;
    let mut image = vec![0u8; 0x60];
    image[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
    image[4..8].copy_from_slice(&handler.to_le_bytes());
    // Reset and enable SERCOM0, poll SYNCBUSY, wait for INTFLAG.DRE, TX "OK".
    image[0x10] = 0x0D;
    image[0x11] = 0x48; // ldr r0, [pc, #52] -> CTRLA @ 0x48
    image[0x12] = 0x01;
    image[0x13] = 0x21; // movs r1, #1  CTRLA.SWRST
    image[0x14] = 0x01;
    image[0x15] = 0x60; // str r1, [r0]
    image[0x16] = 0x0D;
    image[0x17] = 0x4A; // ldr r2, [pc, #52] -> SYNCBUSY @ 0x4C
    image[0x18] = 0x13;
    image[0x19] = 0x68; // ldr r3, [r2]
    image[0x1A] = 0x00;
    image[0x1B] = 0x2B; // cmp r3, #0
    image[0x1C] = 0xFC;
    image[0x1D] = 0xD1; // bne 0x18
    image[0x1E] = 0x06;
    image[0x1F] = 0x21; // movs r1, #6  CTRLA.ENABLE | USART int clock
    image[0x20] = 0x01;
    image[0x21] = 0x60;
    image[0x22] = 0x13;
    image[0x23] = 0x68;
    image[0x24] = 0x00;
    image[0x25] = 0x2B;
    image[0x26] = 0xFC;
    image[0x27] = 0xD1; // bne 0x22
    image[0x28] = 0x09;
    image[0x29] = 0x49; // ldr r1, [pc, #36] -> TXEN @ 0x50
    image[0x2A] = 0x41;
    image[0x2B] = 0x60; // str r1, [r0, #4] CTRLB
    image[0x2C] = 0x13;
    image[0x2D] = 0x68;
    image[0x2E] = 0x00;
    image[0x2F] = 0x2B;
    image[0x30] = 0xFC;
    image[0x31] = 0xD1; // bne 0x2C
    image[0x32] = 0x08;
    image[0x33] = 0x4C; // ldr r4, [pc, #32] -> INTFLAG @ 0x54
    image[0x34] = 0x23;
    image[0x35] = 0x78; // ldrb r3, [r4]
    image[0x36] = 0x01;
    image[0x37] = 0x25; // movs r5, #1
    image[0x38] = 0x2B;
    image[0x39] = 0x42; // tst r3, r5
    image[0x3A] = 0xFB;
    image[0x3B] = 0xD0; // beq 0x34
    image[0x3C] = 0x06;
    image[0x3D] = 0x4E; // ldr r6, [pc, #24] -> DATA @ 0x58
    image[0x3E] = 0x4F;
    image[0x3F] = 0x21; // movs r1, #'O'
    image[0x40] = 0x31;
    image[0x41] = 0x70; // strb r1, [r6]
    image[0x42] = 0x4B;
    image[0x43] = 0x21; // movs r1, #'K'
    image[0x44] = 0x31;
    image[0x45] = 0x70;
    image[0x46] = 0xFE;
    image[0x47] = 0xE7; // b .
    image[0x48..0x4C].copy_from_slice(&0x4200_0800u32.to_le_bytes());
    image[0x4C..0x50].copy_from_slice(&0x4200_081Cu32.to_le_bytes());
    image[0x50..0x54].copy_from_slice(&(1u32 << 16).to_le_bytes());
    image[0x54..0x58].copy_from_slice(&0x4200_0818u32.to_le_bytes());
    image[0x58..0x5C].copy_from_slice(&0x4200_0828u32.to_le_bytes());
    image
}

#[test]
fn samd_sercom0_usart_tx_and_sercom4_spi_master_complete() {
    for chip in ["samd21", "samr21"] {
        let dir = work_dir(&format!("{chip}-spi"));
        let image = samd_sercom0_usart_sercom4_spi();
        let yaml = format!(
            "\
name: sercom
arch: cortex-m
chip: {chip}
cpu: cortex-m0
load:
  base: 0x00000000
boot:
  mode: vector
  vector_base: 0x00000000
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
        let report = run_probe(
            &image,
            Some(&cfg),
            &ProbeOptions {
                max_instructions: 8_000_000,
                timeout_ms: 5_000,
                chip_override: Some(chip.to_string()),
                base_override: Some(0),
                idle_instructions: Some(0),
            },
        )
        .unwrap_or_else(|err| panic!("{chip}: {err}"));
        assert_eq!(report.status, "halted", "{chip}: {report:?}");
        match report.active_channel.as_ref() {
            Some(ActiveChannel::Spi {
                peripheral,
                transfers,
            }) => {
                assert_eq!(peripheral, "sercom4", "{chip}: {report:?}");
                assert!(*transfers > 0, "{chip}: {report:?}");
            }
            other => panic!(
                "{chip} expected spi, got {other:?} status {}",
                report.status
            ),
        }
        assert!(
            report
                .uart_activity
                .iter()
                .any(|u| u.sample.windows(2).any(|pair| pair == b"OK")),
            "{chip} debug UART banner should still be recorded: {report:?}"
        );
        let _ = dir;
    }
}

fn samd_sercom0_usart_sercom4_spi() -> Vec<u8> {
    // SERCOM0 USART TX "OK", then SERCOM4 SPI master DATA/RXC/DATA, then BKPT.
    let image = vec![
        0x00, 0x20, 0x00, 0x20, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x1B, 0x48, 0x01, 0x21, 0x01, 0x60, 0x1B, 0x4A, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1,
        0x06, 0x21, 0x01, 0x60, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x17, 0x49, 0x41, 0x60, 0x13,
        0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x16, 0x4C, 0x23, 0x78, 0x01, 0x25, 0x2B, 0x42, 0xFB, 0xD0,
        0x14, 0x4E, 0x4F, 0x21, 0x31, 0x70, 0x4B, 0x21, 0x31, 0x70, 0x13, 0x48, 0x01, 0x21, 0x01,
        0x60, 0x12, 0x4A, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x0E, 0x21, 0x01, 0x60, 0x13, 0x68,
        0x00, 0x2B, 0xFC, 0xD1, 0x0F, 0x49, 0x41, 0x60, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x0E,
        0x4E, 0xA5, 0x21, 0x31, 0x70, 0x0C, 0x4C, 0x23, 0x78, 0x04, 0x25, 0x2B, 0x42, 0xFB, 0xD0,
        0x31, 0x78, 0x00, 0xBE, 0xFE, 0xE7, 0x00, 0x00, 0x00, 0x08, 0x00, 0x42, 0x1C, 0x08, 0x00,
        0x42, 0x00, 0x00, 0x01, 0x00, 0x18, 0x08, 0x00, 0x42, 0x28, 0x08, 0x00, 0x42, 0x00, 0x18,
        0x00, 0x42, 0x1C, 0x18, 0x00, 0x42, 0x00, 0x00, 0x02, 0x00, 0x18, 0x18, 0x00, 0x42, 0x28,
        0x18, 0x00, 0x42,
    ];
    image
}
