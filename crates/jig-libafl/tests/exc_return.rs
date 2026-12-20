/* SPDX-License-Identifier: MIT */
//! Hostless exception return must resume at the stacked thread PC even when
//! Thread mode left an unmapped even value in LR.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use jig_libafl::campaign::Campaign;
use jig_libafl::config::parse_config;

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

const IMAGE: &str = r#"
    .thumb_word 0x20002000
    .thumb_word reset
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word hang
    .thumb_word systick
reset:
    movw r0, #0
    movt r0, #0x2000
    movs r1, #0
    str r1, [r0]
    str r1, [r0, #4]
    movw lr, #0
    movt lr, #0x1032
    movw r2, #0xe010
    movt r2, #0xe000
    movs r3, #200
    str r3, [r2, #4]
    movs r3, #0
    str r3, [r2, #8]
    movs r3, #7
    str r3, [r2]
    cpsie i
wait:
    ldr r1, [r0]
    cmp r1, #1
    bne wait
    movs r3, #0
    str r3, [r2]
    mov r1, lr
    str r1, [r0, #4]
    bkpt #0
systick:
    movw r0, #0
    movt r0, #0x2000
    movs r1, #1
    str r1, [r0]
    movs r0, #0
    .thumb_word 0xBF08
    .thumb_word 0x4770
hang:
    b hang
"#;

#[test]
fn hostless_exc_return_keeps_scratch_lr_and_thumb_state() {
    let image = assemble(IMAGE);
    let cfg = parse_config(
        serde_yaml::from_str(
            r#"
name: exc-return
arch: cortex-m
chip: stm32f103
chip_config:
  flash_kb: 16
  sram_kb: 8
run:
  execution: block
  timeout_ms: 2000
  max_instructions: 20000
  halt_on_bkpt: true
"#,
        )
        .unwrap(),
    )
    .expect("yaml");
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[]).expect("exec");
    assert_eq!(report.status, "halted", "{report:?}");
    assert_eq!(report.detail, "bkpt", "{report:?}");
    let flag = u32::from_le_bytes(campaign.read_bytes(0x2000_0000, 4).unwrap().try_into().unwrap());
    let lr = u32::from_le_bytes(campaign.read_bytes(0x2000_0004, 4).unwrap().try_into().unwrap());
    assert_eq!(flag, 1, "handler ran and returned to thread");
    assert_eq!(lr, 0x1032_0000, "thread LR stayed the scratch constant");
    // The thread stored LR and executed BKPT after the return. Those Thumb
    // instructions retire only while xPSR.T stays set.
    assert_eq!(report.status, "halted");
}
