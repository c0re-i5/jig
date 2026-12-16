/* SPDX-License-Identifier: MIT */

use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use jig_libafl::campaign::Campaign;

/// LibAFL installs one process-global crash handler, and `--cores` forks.
/// Tests in this binary take this lock so those runs do not overlap.
static FUZZ_LOCK: Mutex<()> = Mutex::new(());
use jig_libafl::config::load_config;
use jig_libafl::fuzz::{FuzzOptions, FuzzSummary};

fn fixture() -> (jig_libafl::config::MachineConfig, Vec<u8>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/data");
    let cfg = load_config(&root.join("stage4_f1.yaml")).expect("yaml");
    let image = std::fs::read(root.join("stage4_f1.img")).expect("image");
    (cfg, image)
}

fn out_dir(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "jig-stage5-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn corpus_files(dir: &Path) -> Vec<Vec<u8>> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .expect("corpus")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && !path
                    .file_name()
                    .and_then(|s| s.to_str())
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
fn help_exits_zero_for_the_top_level_replay_and_fuzz() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let bin = env!("CARGO_BIN_EXE_jig-libafl");
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["replay", "--help"],
        vec!["replay", "-h"],
        vec!["fuzz", "--help"],
        vec!["fuzz", "-h"],
    ] {
        let proc = Command::new(bin).args(&args).output().expect("spawn");
        assert!(proc.status.success(), "{args:?} {}", proc.status);
        let text = String::from_utf8_lossy(&proc.stdout);
        assert!(text.contains("Usage:"), "{args:?}\n{text}");
        if args.contains(&"replay") {
            assert!(text.contains("--seeds"), "{text}");
        }
        if args.contains(&"fuzz") {
            assert!(text.contains("--cores"), "{text}");
            assert!(text.contains("--out"), "{text}");
        }
    }
}

#[test]
fn corpus_is_saved_and_loaded_on_the_next_run() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, image) = fixture();
    let out = out_dir("resume");
    let seeds = vec![b"A".to_vec(), b"hi".to_vec()];
    let mut opts = FuzzOptions::single(Some(4), None);
    opts.reboot = Some((cfg.clone(), image.clone()));
    let first = run_fuzz(&cfg, &image, &seeds, &out, &opts);
    assert!(first.corpus >= 1, "{first:?}");
    let saved = corpus_files(&out.join("corpus"));
    assert!(
        saved.iter().any(|blob| blob == b"A") || saved.iter().any(|blob| blob == b"hi"),
        "seeds were not written to corpus: {saved:?}"
    );
    let second = run_fuzz(&cfg, &image, &seeds, &out, &opts);
    let again = corpus_files(&out.join("corpus"));
    assert!(again.len() >= saved.len(), "{second:?} {again:?}");
    assert!(second.execs >= 4, "{second:?}");
}

#[test]
fn two_cores_honor_iters_and_a_one_second_budget() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, image) = fixture();
    let out = out_dir("cores-iters");
    let mut opts = FuzzOptions::single(Some(4), None);
    opts.cores = 2;
    opts.reboot = Some((cfg.clone(), image.clone()));
    let summary = run_fuzz(&cfg, &image, &[b"A".to_vec()], &out, &opts);
    assert!(summary.execs >= 4, "{summary:?}");
    assert!(summary.corpus >= 1, "{summary:?}");
    assert!(out.join("corpus").is_dir());
    assert!(out.join("crashes").is_dir());
    assert!(out.join("hangs").is_dir());

    let out = out_dir("cores-seconds");
    let mut opts = FuzzOptions::single(None, Some(1));
    opts.cores = 2;
    opts.stats_every = std::time::Duration::from_millis(200);
    opts.reboot = Some((cfg.clone(), image.clone()));
    let summary = run_fuzz(&cfg, &image, &[b"A".to_vec(), b"hi".to_vec()], &out, &opts);
    assert!(summary.execs >= 2, "{summary:?}");
    assert!(summary.seconds >= 0.5, "{summary:?}");
    assert!(summary.seconds < 8.0, "{summary:?}");
}

#[test]
fn timeouts_are_written_under_hangs() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (mut cfg, image) = fixture();
    let fuzz = cfg.fuzz.as_mut().expect("fuzz");
    fuzz.hang_on_limit = true;
    fuzz.exec_idle = None;
    fuzz.exec_max_instructions = Some(1);
    let out = out_dir("hangs");
    let mut opts = FuzzOptions::single(Some(2), None);
    opts.reboot = Some((cfg.clone(), image.clone()));
    let summary = run_fuzz(&cfg, &image, &[b"A".to_vec(), b"Z".to_vec()], &out, &opts);
    assert!(summary.hangs >= 1, "{summary:?}");
    let hangs = corpus_files(&out.join("hangs"));
    assert!(!hangs.is_empty(), "hang files missing");
    assert!(
        hangs.iter().any(|blob| blob == b"A") || hangs.iter().any(|blob| blob == b"Z"),
        "{hangs:?}"
    );
}
