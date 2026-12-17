/* SPDX-License-Identifier: MIT */

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use jig_libafl::campaign::Campaign;
use jig_libafl::config::load_config;
use jig_libafl::frontier::analyze;
use jig_libafl::fuzz::{FuzzOptions, FuzzSummary};
use jig_libafl::protocol::{fx3u_gate, ProtocolMode};

/// LibAFL installs one process-global crash handler, and `--cores` forks.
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
        "jig-stage7-{name}-{}-{}",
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
    seeds: &[Vec<u8>],
    out: &Path,
    opts: &FuzzOptions,
) -> FuzzSummary {
    let campaign = Campaign::boot(cfg, image).expect("boot");
    jig_libafl::fuzz::run(campaign, seeds, out, opts).expect("fuzz")
}

#[test]
fn the_gate_accepts_only_a_valid_command_frame() {
    let (cfg, gate) = gate_config();
    let mut campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let wrong = campaign.exec_one(&gate.frame(b'0')).expect("wrong command");
    assert_ne!(wrong.status, "fault", "{wrong:?}");
    assert_eq!(wrong.fallbacks, 0, "{wrong:?}");
    let mut corrupt = gate.solved();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let rejected = campaign.exec_one(&corrupt).expect("bad sum");
    assert_ne!(rejected.status, "fault", "{rejected:?}");
    let hit = campaign.exec_one(&gate.solved()).expect("solved");
    assert_eq!(hit.status, "fault", "{hit:?}");
    assert_eq!(hit.pc & !1, gate.secret_pc, "{hit:?}");
}

#[test]
fn frontier_reports_the_unreached_command_target() {
    let (cfg, gate) = gate_config();
    let mut campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let inputs = vec![gate.frame(b'0'), gate.frame(b'1')];
    let report = analyze(&mut campaign, &inputs, 30).expect("frontier");
    assert_eq!(report.corpus_files, 2);
    assert!(report.total_edges > 0, "{report:?}");
    assert!(report.total_branches >= 3, "{report:?}");
    assert!(report.one_sided_frontier_branches >= 1, "{report:?}");
    let cmd = report
        .top
        .iter()
        .find(|row| row.pc == gate.cmd_branch)
        .unwrap_or_else(|| panic!("command branch missing from frontier: {report:?}"));
    assert_eq!(cmd.direction, "always_taken");
    assert_eq!(cmd.hits, 2);
    assert_eq!(cmd.unreached_target, gate.secret_pc);
    assert_eq!(cmd.reached_target, gate.fail_pc);
    assert_eq!(cmd.cmp, Some((u32::from(b'1'), u32::from(gate.command))));
    let sum = report
        .top
        .iter()
        .find(|row| row.pc == gate.sum_hi_branch)
        .expect("checksum branch");
    assert_eq!(sum.direction, "always_not_taken");

    let mut bad = gate.frame(b'0');
    bad[3] ^= 0x11;
    let mixed = vec![gate.frame(b'0'), gate.solved(), bad];
    let mut campaign = Campaign::boot(&cfg, &gate.image).expect("boot");
    let mixed_report = analyze(&mut campaign, &mixed, 30).expect("mixed");
    assert_eq!(mixed_report.corpus_files, 3);
    assert!(mixed_report.both_sided_branches >= 1, "{mixed_report:?}");
    assert!(
        mixed_report.top.iter().all(|row| row.pc != gate.cmd_branch),
        "command branch stayed one-sided: {mixed_report:?}"
    );
    let text = jig_libafl::frontier::format_report(&report);
    assert!(text.contains("corpus_files: 2"), "{text}");
    assert!(text.contains("always_taken"), "{text}");
    assert!(
        text.contains(&format!("{:#010x}", gate.secret_pc)),
        "{text}"
    );
}

#[test]
fn protocol_fx3u_reaches_the_command_and_none_does_not() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, gate) = gate_config();
    let seed = gate.frame(b'0');

    let out = out_dir("fx3u");
    let mut opts = FuzzOptions::single(Some(4), None);
    opts.cmplog = false;
    opts.protocol = ProtocolMode::Auto;
    opts.reboot = Some((cfg.clone(), gate.image.clone()));
    let summary = run_fuzz(&cfg, &gate.image, std::slice::from_ref(&seed), &out, &opts);
    assert_eq!(summary.protocol, ProtocolMode::Fx3u, "{summary:?}");
    assert!(summary.crashes >= 1, "{summary:?}");
    assert!(
        files(&out.join("crashes")).iter().any(|blob| blob
            .windows(gate.solved().len())
            .any(|window| window == gate.solved())),
        "crashes did not contain {}",
        gate.solved().escape_ascii()
    );

    let out = out_dir("none");
    let mut opts = FuzzOptions::single(Some(4), None);
    opts.cmplog = false;
    opts.protocol = ProtocolMode::None;
    opts.reboot = Some((cfg.clone(), gate.image.clone()));
    let summary = run_fuzz(&cfg, &gate.image, &[seed], &out, &opts);
    assert_eq!(summary.protocol, ProtocolMode::None, "{summary:?}");
    assert_eq!(summary.crashes, 0, "{summary:?}");
    assert!(files(&out.join("crashes")).is_empty());
}

#[test]
fn help_documents_protocol_and_frontier() {
    let bin = env!("CARGO_BIN_EXE_jig-libafl");
    for args in [
        vec!["fuzz", "--help"],
        vec!["fuzz", "-h"],
        vec!["frontier", "--help"],
        vec!["frontier", "-h"],
        vec!["--help"],
    ] {
        let proc = Command::new(bin).args(&args).output().expect("spawn");
        assert!(proc.status.success(), "{args:?} {}", proc.status);
        let text = String::from_utf8_lossy(&proc.stdout);
        if args.contains(&"fuzz") || args == ["--help"] {
            assert!(text.contains("--protocol"), "{args:?}\n{text}");
            assert!(text.contains("fx3u"), "{text}");
            assert!(text.contains("modbus-rtu"), "{text}");
            assert!(text.contains("none"), "{text}");
        }
        if args.contains(&"frontier") || args == ["--help"] {
            assert!(text.contains("--corpus"), "{args:?}\n{text}");
            assert!(text.contains("--top"), "{text}");
            assert!(text.contains("--seeds"), "{text}");
        }
    }
}

#[test]
fn frontier_cli_prints_the_one_sided_branch() {
    let (_, gate) = gate_config();
    let dir = out_dir("cli");
    std::fs::create_dir_all(&dir).expect("dir");
    let config = dir.join("board.yaml");
    let firmware = dir.join("gate.bin");
    let corpus = dir.join("corpus");
    std::fs::create_dir_all(&corpus).expect("corpus");
    std::fs::write(&firmware, &gate.image).expect("image");
    std::fs::write(corpus.join("zero"), gate.frame(b'0')).expect("seed");
    let yaml = format!(
        "\
name: stage7-fx3u
arch: cortex-m
chip: gd32f103
chip_config:
  flash_kb: 16
  sram_kb: 8
  idcode: 697364
  hse_hz: 8000000
run:
  execution: block
  block_rejoin: true
  irq_policy: true
  devstate: false
  timeout_ms: 2000
  max_instructions: 5000
  halt_on_bkpt: true
fuzz:
  mode: uart
  uart: {{name: usart1, max_size: 32}}
  protocol: auto
  crash_addresses: [{secret:#x}]
  checkpoint: {{mode: boot}}
  exec: {{max_instructions: 2000, idle_instructions: 32}}
  hang_on_limit: false
",
        secret = gate.secret_pc,
    );
    std::fs::write(&config, yaml).expect("yaml");
    let bin = env!("CARGO_BIN_EXE_jig-libafl");
    let proc = Command::new(bin)
        .args([
            "frontier",
            "--config",
            config.to_str().unwrap(),
            "--firmware",
            firmware.to_str().unwrap(),
            "--seeds",
            corpus.to_str().unwrap(),
            "--top",
            "30",
        ])
        .output()
        .expect("spawn");
    assert!(
        proc.status.success(),
        "{} {}",
        proc.status,
        String::from_utf8_lossy(&proc.stderr)
    );
    let text = String::from_utf8_lossy(&proc.stdout);
    assert!(text.contains("corpus_files: 1"), "{text}");
    assert!(text.contains("one_sided_frontier_branches:"), "{text}");
    assert!(text.contains("always_taken"), "{text}");
    assert!(
        text.contains(&format!("unreached_target: {:#010x}", gate.secret_pc)),
        "{text}"
    );
}
