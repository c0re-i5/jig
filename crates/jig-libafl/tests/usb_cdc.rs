/* SPDX-License-Identifier: MIT */
//! `fuzz.mode: usb_cdc` boots to a CDC-ready checkpoint, restores every RAM
//! window plus the OTG host, and delivers bulk OUT.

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

fn firmware() -> Vec<u8> {
    let source = include_str!("fw/usb_cdc.s");
    assemble(source)
}

fn machine(exec_max: u64, boot_max: u64) -> String {
    machine_with(exec_max, boot_max, 64, None)
}

fn machine_with(exec_max: u64, boot_max: u64, usb_max: usize, idle: Option<u64>) -> String {
    let idle_line = match idle {
        Some(limit) => format!("idle_instructions: {limit}, "),
        None => String::new(),
    };
    format!(
        r#"
name: cdc
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 8000
  max_instructions: {boot_max}
  halt_on_bkpt: true
fuzz:
  mode: usb_cdc
  usb_cdc: {{max_size: {usb_max}}}
  exec: {{{idle_line}max_instructions: {exec_max}, timeout_ms: 4000}}
devices:
  - {{name: console, kind: usb_cdc, peripheral: otg_fs, connect_after_us: 0}}
  - {{name: late, kind: usb_cdc, peripheral: otg_hs, connect_after_us: 5000000}}
"#
    )
}

fn word(bytes: &[u8]) -> u32 {
    let mut buf = [0u8; 4];
    let n = bytes.len().min(4);
    buf[..n].copy_from_slice(&bytes[..n]);
    u32::from_le_bytes(buf)
}

#[test]
fn usb_cdc_checkpoint_restores_ram_and_a_bulk_out_crash() {
    let image = firmware();
    let text = machine(20_000, 150_000);
    let cfg = parse_config(serde_yaml::from_str(&text).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(
        campaign.usb_cdc_ready(),
        "boot did not reach a CDC host: {:?}",
        campaign.boot
    );
    assert!(campaign.boot.boot_instructions > 0, "{:?}", campaign.boot);
    let sram_magic = campaign.sram_u32(0).unwrap();
    let ccm_magic = u32::from_le_bytes(
        campaign
            .read_bytes(0x1000_0000, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(sram_magic, 0xCDC0_CDC0, "sram marker");
    assert_eq!(ccm_magic, 0xCC11_CC11, "ccm marker");

    let first = b"\x11\x22\x33\x44";
    let report = campaign.exec_one(first).expect("first");
    assert_ne!(report.status, "fault", "{report:?}");
    assert_eq!(report.tx, first, "{report:?}");
    assert!(report.edges > 0, "{report:?}");
    let sum = word(first);
    assert_eq!(campaign.sram_u32(0).unwrap(), sram_magic.wrapping_add(sum));
    assert_eq!(
        u32::from_le_bytes(
            campaign
                .read_bytes(0x1000_0000, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        ccm_magic.wrapping_add(sum)
    );

    let second = b"\x55";
    let again = campaign.exec_one(second).expect("second");
    assert_ne!(again.status, "fault", "{again:?}");
    assert_eq!(again.tx, second, "{again:?}");
    let sum2 = word(second);
    assert_eq!(
        campaign.sram_u32(0).unwrap(),
        sram_magic.wrapping_add(sum2),
        "sram kept the previous iteration"
    );
    assert_eq!(
        u32::from_le_bytes(
            campaign
                .read_bytes(0x1000_0000, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        ccm_magic.wrapping_add(sum2),
        "ccm kept the previous iteration"
    );
    let repeat = campaign.exec_one(second).expect("repeat");
    assert_eq!(repeat.status, again.status);
    assert_eq!(repeat.instructions, again.instructions);
    assert_eq!(repeat.tx, again.tx);
    assert_eq!(repeat.pc, again.pc);
    assert_eq!(repeat.edges, again.edges);

    let crash = campaign.exec_one(b"\xde\xad").expect("crash");
    assert_eq!(crash.status, "fault", "{crash:?}");
    assert!(crash.detail.contains("unmapped fetch"), "{crash:?}");
    assert!(crash.fault.is_some());

    let after = campaign.exec_one(second).expect("after crash");
    assert_eq!(after.status, again.status, "{after:?}");
    assert_eq!(after.tx, second, "{after:?}");
    assert_eq!(after.instructions, again.instructions, "{after:?}");
    assert_eq!(campaign.sram_u32(0).unwrap(), sram_magic.wrapping_add(sum2));
    assert_eq!(
        u32::from_le_bytes(
            campaign
                .read_bytes(0x1000_0000, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        ccm_magic.wrapping_add(sum2)
    );
}

#[test]
fn usb_cdc_multipacket_out_echoes_and_then_idles() {
    let image = firmware();
    // Three bulk packets (64/64/19). The guest rearms between them; once the
    // host queue is drained, idle exit ends the spin.
    let text = machine_with(80_000, 150_000, 256, Some(8_000));
    let cfg = parse_config(serde_yaml::from_str(&text).unwrap()).expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let payload: Vec<u8> = (0..147u8)
        .map(|n| n.wrapping_mul(3).wrapping_add(1))
        .collect();
    let report = campaign.exec_one(&payload).expect("multipacket");
    assert_ne!(report.status, "fault", "{report:?}");
    assert_eq!(report.status, "halted", "{report:?}");
    assert!(
        report.instructions < 80_000,
        "idle exit should beat the instruction cap: {report:?}"
    );
    assert_eq!(report.tx, payload, "{report:?}");
}

#[test]
fn usb_cdc_boot_reports_when_the_host_never_enumerates() {
    let image =
        assemble("    .thumb_word 0x20020000\n    .thumb_word reset\nreset:\n    b reset\n");
    let text = r#"
name: cdc
arch: cortex-m
chip: stm32f407
cpu: cortex-m4f
run:
  execution: block
  timeout_ms: 2000
  max_instructions: 1500
fuzz:
  mode: usb_cdc
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs, connect_after_us: 0}
"#;
    let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
    let err = match Campaign::boot(&cfg, &image) {
        Err(err) => err,
        Ok(_) => panic!("boot should fail when the CDC host never enumerates"),
    };
    assert!(err.contains("did not enumerate by the checkpoint"), "{err}");
    assert!(err.contains("otg_fs"), "{err}");
}

#[test]
fn usb_cdc_fuzz_saves_a_corpus_and_a_crash() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let image = firmware();
    let text = machine(12_000, 400_000);
    let cfg = parse_config(serde_yaml::from_str(&text).unwrap()).unwrap();
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    let out = std::env::temp_dir().join(format!("jig-usb-cdc-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let summary = jig_libafl::fuzz::run(
        campaign,
        &[b"\x10\x20".to_vec(), b"\xde\xad".to_vec()],
        &out,
        &jig_libafl::fuzz::FuzzOptions::single(Some(4), None),
    )
    .expect("fuzz");
    assert!(out.join("corpus").is_dir());
    assert!(out.join("crashes").is_dir());
    assert!(out.join("hangs").is_dir());
    assert!(summary.execs >= 2, "{summary:?}");
    assert!(summary.coverage > 0, "{summary:?}");
    let crashes = std::fs::read_dir(out.join("crashes")).unwrap();
    let saved = crashes
        .flatten()
        .any(|entry| std::fs::read(entry.path()).ok().as_deref() == Some(&b"\xde\xad"[..]));
    assert!(saved, "crash input was not saved");
}
