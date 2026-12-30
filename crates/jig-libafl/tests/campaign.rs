/* SPDX-License-Identifier: MIT */

use std::path::Path;
use std::sync::Mutex;

use jig_libafl::campaign::Campaign;

static FUZZ_LOCK: Mutex<()> = Mutex::new(());
use jig_libafl::config::load_config;

fn fixture() -> (jig_libafl::config::MachineConfig, Vec<u8>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/rehost/fixtures/data");
    let cfg = load_config(&root.join("stage4_f1.yaml")).expect("yaml");
    let image = std::fs::read(root.join("stage4_f1.img")).expect("image");
    (cfg, image)
}

#[test]
fn cold_boot_checkpoint_is_deterministic() {
    let (cfg, image) = fixture();
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert_eq!(campaign.boot.boot_instructions, 13, "{:?}", campaign.boot);
    assert_eq!(
        campaign.boot.checkpoint_pc & !1,
        0x0800_0066,
        "{:#x}",
        campaign.boot.checkpoint_pc
    );
    assert!(
        campaign.boot.boot_fallbacks.is_empty(),
        "{:?}",
        campaign.boot.boot_fallbacks
    );
    assert_eq!(campaign.sram_u32(0).unwrap(), 1);
    assert_eq!(campaign.sram_u32(4).unwrap(), 0x83, "RCC CR");
    assert_eq!(campaign.sram_u32(8).unwrap(), 697364, "DBGMCU IDCODE");

    let first = campaign.exec_one(b"A").expect("seed A");
    assert_eq!(first.status, "halted", "{first:?}");
    assert_eq!(first.tx, b"A", "{first:?}");
    assert!(first.edges > 0, "{first:?}");
    let again = campaign.exec_one(b"A").expect("seed A again");
    assert_eq!(again.status, first.status);
    assert_eq!(again.instructions, first.instructions);
    assert_eq!(again.tx, first.tx);
    assert_eq!(again.pc, first.pc);
    assert_eq!(again.edges, first.edges);

    let bang = campaign.exec_one(b"X").expect("seed X");
    assert_eq!(bang.tx, b"X", "{bang:?}");
    assert_eq!(bang.status, "halted", "{bang:?}");
    assert_eq!(first.fallbacks, 0, "{first:?}");
    assert_eq!(again.fallbacks, 0, "{again:?}");
    assert_eq!(bang.fallbacks, 0, "{bang:?}");
}

#[test]
fn instructions_checkpoint_at_the_run_limit_is_reached() {
    let (mut cfg, image) = fixture();
    let limit = 4_000u64;
    cfg.run.max_instructions = limit as i64;
    cfg.run.timeout_ms = 2_000;
    let fuzz = cfg.fuzz.as_mut().expect("fuzz");
    fuzz.checkpoint_mode = "instructions".into();
    fuzz.checkpoint_instructions = Some(limit);
    let campaign = Campaign::boot(&cfg, &image).expect("checkpoint at the run limit");
    assert!(
        campaign.boot.boot_instructions >= limit,
        "{:?}",
        campaign.boot
    );
    assert_ne!(campaign.boot.status, "fault", "{:?}", campaign.boot);
}

#[test]
fn fuzz_smoke_grows_a_corpus() {
    let _guard = FUZZ_LOCK.lock().expect("lock");
    let (cfg, image) = fixture();
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    let out = std::env::temp_dir().join(format!("jig-stage4-fuzz-{}", std::process::id()));
    let summary = jig_libafl::fuzz::run(
        campaign,
        &[b"A".to_vec(), b"hi".to_vec()],
        &out,
        &jig_libafl::fuzz::FuzzOptions::single(Some(4), None),
    )
    .expect("fuzz");
    assert!(out.join("corpus").is_dir());
    assert!(out.join("crashes").is_dir());
    assert!(out.join("hangs").is_dir());
    assert!(
        corpus_has(&out.join("corpus"), b"A") || corpus_has(&out.join("corpus"), b"hi"),
        "corpus files missing"
    );
    assert!(summary.execs >= 4, "{summary:?}");
    assert!(summary.corpus >= 1, "{summary:?}");
    assert!(summary.coverage > 0, "{summary:?}");
    assert!(summary.exec_per_sec > 0.0, "{summary:?}");
}

fn corpus_has(dir: &std::path::Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry.path().is_file()
            && !entry.file_name().to_string_lossy().starts_with('.')
            && std::fs::read(entry.path()).ok().as_deref() == Some(needle)
    })
}

/// Writes the eleven registers that fell through on FX3U and reads them back.
fn windows_image() -> Vec<u8> {
    const HEX: &str = "0010002041000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040f20003c2f2000343f60800c4f201001121016002681a6043f60c00c4f201002221016002685a6043f61000c4f201003321016002689a6043f61400c4f20100442101600268da6044f60800c4f200005521016002681a6144f60c00c4f200006621016002685a6144f61000c4f200007721016002689a6144f61400c4f20000882101600268da6140f61440c4f200000121016002681a6243f21c40c4f201009921016002685a6242f61840c4f20100aa21016002689a6200bf00bf00bf00bf";
    let mut out = Vec::with_capacity(HEX.len() / 2);
    let bytes = HEX.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).unwrap();
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
        out.push((hi << 4 | lo) as u8);
        i += 2;
    }
    out
}

#[test]
fn gd32_usart_and_tim_windows_boot_with_no_fallbacks() {
    let (mut cfg, _) = fixture();
    cfg.fuzz.as_mut().unwrap().checkpoint_instructions = Some(68);
    let image = windows_image();
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    assert!(
        campaign.boot.boot_fallbacks.is_empty(),
        "{:?}",
        campaign.boot
    );
    assert_eq!(campaign.boot.boot_instructions, 68, "{:?}", campaign.boot);
    let expect = [
        (0u32, 0x11u32),
        (4, 0x22),
        (8, 0x33),
        (12, 0x44),
        (16, 0x55),
        (20, 0x66),
        (24, 0x77),
        (28, 0x88),
        // TIM5.EGR = UG: the event bits clear themselves, so it reads 0.
        (32, 0),
        (36, 0x99),
        (40, 0xAA),
    ];
    for (off, value) in expect {
        assert_eq!(campaign.sram_u32(off).unwrap(), value, "sram+{off:#x}");
    }
}
