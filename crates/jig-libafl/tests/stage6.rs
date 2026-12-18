/* SPDX-License-Identifier: MIT */

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jig_libafl::campaign::Campaign;
use jig_libafl::cmplog::magic_gate;
use jig_libafl::config::load_config;
use jig_libafl::fuzz::{FuzzOptions, FuzzSummary};

/// LibAFL installs one process-global crash handler, and `--cores` forks.
static FUZZ_LOCK: Mutex<()> = Mutex::new(());

fn gate_config() -> (jig_libafl::config::MachineConfig, Vec<u8>, u32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/data");
    let mut cfg = load_config(&root.join("stage4_f1.yaml")).expect("yaml");
    let gate = magic_gate();
    let fuzz = cfg.fuzz.as_mut().expect("fuzz");
    fuzz.checkpoint_mode = "boot".into();
    fuzz.checkpoint_instructions = None;
    fuzz.crash_addresses = vec![gate.secret_pc];
    fuzz.hang_on_limit = false;
    fuzz.exec_max_instructions = Some(2000);
    fuzz.exec_idle = Some(32);
    fuzz.uart_max = Some(16);
    (cfg, gate.image, gate.magic)
}

fn out_dir(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "jig-stage6-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn files(dir: &Path) -> Vec<Vec<u8>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && !path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("")
                    .starts_with('.')
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|path| std::fs::read(path).expect("read"))
        .collect()
}

fn run_fuzz(
    cfg: &jig_libafl::config::MachineConfig,
    image: &[u8],
    out: &Path,
    opts: &FuzzOptions,
) -> FuzzSummary {
    let campaign = Campaign::boot(cfg, image).expect("boot");
    jig_libafl::fuzz::run(campaign, &[vec![0, 0, 0, 0]], out, opts).expect("fuzz")
}

#[test]
fn traced_replay_logs_the_magic_word_and_leaves_the_hook_off() {
    let (cfg, image, magic) = gate_config();
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(!campaign.cmp_hook_installed());
    // A normal execution translates blocks before any code hook exists.
    // The trace still has to see the compare.
    let prelude = campaign.exec_one(&[0, 0, 0, 0]).expect("prelude");
    assert_ne!(prelude.status, "fault", "{prelude:?}");
    assert!(!campaign.cmp_hook_installed());
    let (miss, pairs) = campaign.exec_traced(&[0, 0, 0, 0]).expect("trace");
    assert_ne!(miss.status, "fault", "{miss:?}");
    assert!(
        pairs
            .iter()
            .any(|cmp| cmp.left == 0 && cmp.right == magic && cmp.width == 4),
        "trace did not record the word compare: {pairs:?} pc {:#x}",
        miss.pc
    );
    assert!(!campaign.cmp_hook_installed());
    let solved = magic.to_le_bytes();
    let hit = campaign.exec_one(&solved).expect("magic");
    assert_eq!(hit.status, "fault", "{hit:?}");
    assert!(!campaign.cmp_hook_installed());
    let again = campaign.exec_one(&[0, 0, 0, 0]).expect("zeros");
    assert_ne!(again.status, "fault", "{again:?}");
    assert_eq!(again.fallbacks, 0, "{again:?}");
}

#[test]
fn cmplog_solves_the_usart_magic_and_havoc_does_not() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, image, magic) = gate_config();
    let solved = magic.to_le_bytes().to_vec();

    let out = out_dir("on");
    let mut opts = FuzzOptions::single(Some(400), None);
    opts.reboot = Some((cfg.clone(), image.clone()));
    opts.cmplog = true;
    let started = Instant::now();
    let summary = run_fuzz(&cfg, &image, &out, &opts);
    assert!(summary.cmplog, "{summary:?}");
    assert!(summary.cmplog_entries > 0, "{summary:?}");
    assert!(summary.crashes >= 1, "{summary:?}");
    assert!(
        files(&out.join("crashes"))
            .iter()
            .any(|blob| blob == &solved),
        "crash files did not contain {solved:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "cmplog took too long"
    );

    let out = out_dir("off");
    let mut opts = FuzzOptions::single(Some(80), None);
    opts.reboot = Some((cfg.clone(), image.clone()));
    opts.cmplog = false;
    let summary = run_fuzz(&cfg, &image, &out, &opts);
    assert!(!summary.cmplog, "{summary:?}");
    assert_eq!(summary.cmplog_entries, 0, "{summary:?}");
    assert_eq!(summary.crashes, 0, "{summary:?}");
    assert!(files(&out.join("crashes")).is_empty());
}

#[test]
fn two_cores_with_cmplog_still_reach_the_secret_block() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, image, magic) = gate_config();
    let out = out_dir("cores");
    let mut opts = FuzzOptions::single(Some(400), None);
    opts.cores = 2;
    opts.cmplog = true;
    opts.reboot = Some((cfg.clone(), image.clone()));
    let summary = run_fuzz(&cfg, &image, &out, &opts);
    assert!(summary.crashes >= 1, "{summary:?}");
    assert!(summary.cmplog_entries > 0, "{summary:?}");
    let solved = magic.to_le_bytes().to_vec();
    assert!(
        files(&out.join("crashes"))
            .iter()
            .any(|blob| blob == &solved),
        "cores did not save the magic input"
    );
}

#[test]
fn fuzz_help_documents_the_cmplog_switch() {
    let bin = env!("CARGO_BIN_EXE_jig-libafl");
    let proc = Command::new(bin)
        .args(["fuzz", "--help"])
        .output()
        .expect("spawn");
    assert!(proc.status.success(), "{}", proc.status);
    let text = String::from_utf8_lossy(&proc.stdout);
    assert!(text.contains("--cmplog"), "{text}");
    assert!(text.contains("--no-cmplog"), "{text}");
    assert!(text.contains("default"), "{text}");
}

#[test]
fn boot_once_fork_runs_multicore_without_reboot() {
    let _guard = FUZZ_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cfg, image, _) = gate_config();
    let out = out_dir("boot-once-fork");
    let mut opts = FuzzOptions::single(Some(24), Some(10));
    opts.cores = 2;
    opts.cmplog = false;
    opts.reboot = None;
    let summary = run_fuzz(&cfg, &image, &out, &opts);
    assert!(summary.execs >= 24, "{summary:?}");
    assert!(summary.coverage > 0, "{summary:?}");
    assert_eq!(summary.hangs, 0, "{summary:?}");
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn exec_idle_stops_early_and_fuzz_treats_halt_as_ok() {
    let _guard = FUZZ_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/data");
    let cfg = load_config(&root.join("stage4_f1.yaml")).expect("yaml");
    let image = std::fs::read(root.join("stage4_f1.img")).expect("image");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    campaign.set_exec_idle(None);
    let full = campaign.exec_one(b"hi").expect("full");
    assert_eq!(full.status, "instruction_limit", "{full:?}");
    assert_eq!(full.tx, b"hi", "{full:?}");

    campaign.set_exec_idle(Some(32));
    let early = campaign.exec_one(b"hi").expect("early");
    assert_eq!(early.status, "halted", "{early:?}");
    assert_eq!(early.tx, b"hi", "{early:?}");
    assert!(early.instructions < full.instructions, "{early:?} vs {full:?}");

    let out = out_dir("idle-ok");
    let mut opts = FuzzOptions::single(Some(12), Some(5));
    opts.cmplog = false;
    let summary = jig_libafl::fuzz::run(campaign, &[b"hi".to_vec()], &out, &opts).expect("fuzz");
    assert!(summary.execs >= 12, "{summary:?}");
    assert_eq!(summary.hangs, 0, "{summary:?}");
    let _ = std::fs::remove_dir_all(&out);
}
