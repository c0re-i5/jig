/* SPDX-License-Identifier: MIT */

use std::path::Path;

use jig_libafl::campaign::Campaign;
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
}

#[test]
fn fuzz_smoke_grows_a_corpus() {
    let (cfg, image) = fixture();
    let campaign = Campaign::boot(&cfg, &image).expect("boot");
    let out = std::env::temp_dir().join(format!("jig-stage4-fuzz-{}", std::process::id()));
    let summary = jig_libafl::fuzz::run(
        campaign,
        &[b"A".to_vec(), b"hi".to_vec()],
        &out,
        Some(4),
        None,
    )
    .expect("fuzz");
    assert!(summary.execs >= 4, "{summary:?}");
    assert!(summary.corpus >= 1, "{summary:?}");
    assert!(summary.coverage > 0, "{summary:?}");
    assert!(summary.exec_per_sec > 0.0, "{summary:?}");
}
