/* SPDX-License-Identifier: MIT */

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::load_config;
use jig_libafl::fuzz::{FuzzOptions, FuzzSummary};
use jig_libafl::protocol::{fx3u_gate, ProtocolMode};
use jig_libafl::triage::{self, format_json, format_text, replay};

static FUZZ_LOCK: Mutex<()> = Mutex::new(());

fn gate_config() -> (
    jig_libafl::config::MachineConfig,
    jig_libafl::protocol::FxGate,
) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/data");
    let mut cfg = load_config(&root.join("stage4_f1.yaml")).expect("yaml");
    let gate = fx3u_gate();
    let fuzz = cfg.fuzz.as_mut().expect("fuzz");
    fuzz.checkpoint_mode = "boot".into();
    fuzz.checkpoint_instructions = None;
    fuzz.crash_addresses = vec![gate.secret_pc];
    fuzz.hang_on_limit = false;
    fuzz.exec_max_instructions = Some(2000);
    fuzz.exec_idle = Some(32);
    fuzz.uart_max = Some(32);
    fuzz.protocol = "auto".into();
    (cfg, gate)
}

fn out_dir(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "jig-stage8-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn names(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            found.push(name);
        }
    }
    found.sort();
    found
}

fn run_fuzz(
    cfg: &jig_libafl::config::MachineConfig,
    image: &[u8],
    seeds: &[Vec<u8>],
    out: &Path,
    opts: &FuzzOptions,
) -> FuzzSummary {
    let campaign = Campaign::boot(cfg, image).expect("boot");
    jig_libafl::fuzz::run(campaign, seeds, out, opts).expect("fuzz")
}

#[test]
fn flash_alias_bytes_match_the_bank_and_stop_at_the_flash_size() {
    let (cfg, gate) = gate_config();
    let alias = cfg
        .memory
        .iter()
        .find(|region| region.name == "flash_alias")
        .expect("alias");
    let flash = cfg
        .memory
        .iter()
        .find(|region| region.name == "flash")
        .unwrap();
    assert_eq!(alias.base, 0);
    assert_eq!(alias.size, flash.size);
    assert_eq!(alias.perms, "rx");
    assert!(alias.base as u64 + u64::from(alias.size) <= 0x0800_0000);
    let campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let mirrored = campaign
        .read_bytes(0, gate.image.len())
        .expect("alias bytes");
    let bank = campaign
        .read_bytes(0x0800_0000, gate.image.len())
        .expect("flash bytes");
    assert_eq!(mirrored, bank);
    assert_eq!(mirrored, gate.image);
}

#[test]
fn a_guest_fault_records_a_stable_signature_and_fuzz_keeps_one_file() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, gate) = gate_config();
    let mut campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let solved = gate.solved();
    let mut longer = solved.clone();
    longer.extend_from_slice(b"EXTRA");
    let first = campaign.exec_one(&solved).expect("solved");
    let second = campaign.exec_one(&longer).expect("longer");
    assert_eq!(first.status, "fault", "{first:?}");
    assert_eq!(second.status, "fault", "{second:?}");
    let left = first.fault.expect("fault metadata");
    let right = second.fault.expect("fault metadata");
    assert_eq!(left.kind, "bkpt");
    assert_eq!(left.pc, gate.secret_pc & !1);
    assert_eq!(left.signature(), right.signature());
    assert_eq!(left.regs.len(), 13);

    let out = out_dir("dedup");
    let mut opts = FuzzOptions::single(Some(2), None);
    opts.cmplog = false;
    opts.protocol = ProtocolMode::None;
    opts.reboot = Some((cfg.clone(), gate.image.clone()));
    let summary = run_fuzz(
        &cfg,
        &gate.image,
        &[solved.clone(), longer.clone()],
        &out,
        &opts,
    );
    assert_eq!(summary.crashes, 1, "{summary:?}");
    let crash_names = names(&out.join("crashes"));
    assert_eq!(crash_names.len(), 1, "{crash_names:?}");
    assert!(crash_names[0].starts_with("sig-bkpt-"), "{crash_names:?}");
    let saved = std::fs::read(out.join("crashes").join(&crash_names[0])).unwrap();
    assert!(saved == solved || saved == longer);

    let out = out_dir("dups");
    opts.keep_duplicates = true;
    let summary = run_fuzz(&cfg, &gate.image, &[solved, longer], &out, &opts);
    assert_eq!(summary.crashes, 1, "{summary:?}");
    assert!(summary.raw_crashes >= 2, "{summary:?}");
    let crash_names = names(&out.join("crashes"));
    assert!(crash_names.iter().any(|name| name.starts_with("sig-")));
    assert!(crash_names.iter().any(|name| name.starts_with("raw-")));
}

#[test]
fn triage_groups_the_same_fault_and_prints_json() {
    let (cfg, gate) = gate_config();
    let dir = out_dir("triage");
    std::fs::create_dir_all(&dir).unwrap();
    let solved = gate.solved();
    let mut longer = solved.clone();
    longer.extend_from_slice(b"ZZ");
    std::fs::write(dir.join("long.bin"), &longer).unwrap();
    std::fs::write(dir.join("short.bin"), &solved).unwrap();
    std::fs::write(dir.join("quiet.bin"), gate.frame(b'0')).unwrap();
    let inputs = triage::read_crash_inputs(&dir).unwrap();
    let mut campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let report = replay(&mut campaign, &inputs).unwrap();
    assert_eq!(report.inputs, 3);
    assert_eq!(report.buckets.len(), 1, "{report:?}");
    assert_eq!(report.quiet, vec!["quiet.bin".to_string()]);
    let bucket = &report.buckets[0];
    assert_eq!(bucket.members.len(), 2);
    assert_eq!(bucket.fault.kind, "bkpt");
    assert_eq!(bucket.fault.pc, gate.secret_pc & !1);
    assert_eq!(bucket.smallest().name, "short.bin");
    assert_eq!(bucket.smallest().len, solved.len());
    let text = format_text(&report);
    assert!(text.contains("buckets: 1"), "{text}");
    assert!(text.contains("members 2"), "{text}");
    assert!(text.contains("bkpt"), "{text}");
    assert!(
        text.contains(&format!("{:#010x}", gate.secret_pc & !1)),
        "{text}"
    );
    assert!(text.contains("fallbacks"), "{text}");
    assert!(text.contains("r0 "), "{text}");
    assert!(text.contains("r12 "), "{text}");
    assert!(text.contains("short.bin"), "{text}");
    assert!(
        text.contains(&format!("({} bytes)", solved.len())),
        "{text}"
    );
    let json = format_json(&report);
    assert!(json.contains("\"kind\": \"bkpt\""), "{json}");
    assert!(json.contains("\"members\": 2"), "{json}");
    assert!(json.contains("\"r12\""), "{json}");
    assert!(json.contains("\"fallbacks\""), "{json}");
    assert!(json.contains("short.bin"), "{json}");
    assert!(json.contains("\"not_crashing\": [\"quiet.bin\"]"), "{json}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn triage_help_mentions_json_and_fuzz_help_mentions_duplicates() {
    let binary = env!("CARGO_BIN_EXE_jig-libafl");
    let help = Command::new(binary)
        .arg("triage")
        .arg("--help")
        .output()
        .expect("help");
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("--json"), "{text}");
    assert!(text.contains("--crashes"), "{text}");
    assert!(text.contains("r0"), "{text}");
    let fuzz = Command::new(binary)
        .arg("fuzz")
        .arg("--help")
        .output()
        .expect("fuzz help");
    let fuzz_text = String::from_utf8(fuzz.stdout).unwrap();
    assert!(fuzz_text.contains("--keep-duplicates"), "{fuzz_text}");
    assert!(fuzz_text.contains("unique_crashes"), "{fuzz_text}");
    assert!(fuzz_text.contains("--tui"), "{fuzz_text}");
}
