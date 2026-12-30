/* SPDX-License-Identifier: MIT */
//! Pausing execution must not change it: with continuous blocks (the mode boot
//! initialization records and replays in), running N instructions in one call
//! and running the same N instructions in smaller pieces must leave the CPU,
//! memory, and hardware clocks in the same state.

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
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(source.as_bytes())
        .expect("write source");
    let out = child.wait_with_output().expect("assemble");
    assert!(
        out.status.success(),
        "assemble failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn machine(flash_controller: bool) -> jig_libafl::config::MachineConfig {
    let base = r#"
name: chunk-invariance
arch: cortex-m
cpu: cortex-m3
load:
  base: 0x08000000
boot:
  mode: vector
  vector_base: 0x08000000
memory:
  - {name: flash, base: 0x08000000, size: 0x10000, perms: rx}
  - {name: sram, base: 0x20000000, size: 0x10000, perms: rw}
  - {name: scs_lo, base: 0xE000E000, size: 0x10, perms: rw}
  - name: systick
    base: 0xE000E010
    size: 0x10
    perms: rw
    peripheral: systick
  - {name: scs_hi, base: 0xE000E020, size: 0xFE0, perms: rw}
@FLASH@run:
  execution: block
  timeout_ms: 10000
  max_instructions: 1000000
  halt_on_bkpt: true
"#;
    let flash = if flash_controller {
        "  - {name: flash_if, base: 0x40022000, size: 0x400, perms: rw, peripheral: stm32_flash}\n"
    } else {
        ""
    };
    let yaml = base.replace("@FLASH@", flash);
    parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("yaml")
}

// SysTick fires every 97 cycles and counts in SRAM. The main loop is a long
// straight-line block, so pauses land in the middle of translated blocks.
const SPIN_WITH_TICKS: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 52
    .thumb_word systick_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    movw r4, #0xE010
    movt r4, #0xE000
    movs r0, #97
    str r0, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #7
    str r0, [r4]
    movs r1, #1
    movs r2, #3
    movs r3, #5
loop:
    adds r1, #3
    eors r2, r3
    adds r3, #7
    lsls r6, r1, #3
    orrs r6, r3
    str r6, [r5, #4]
    subs r2, #1
    orrs r3, r1
    adds r1, #1
    ldr r7, [r5, #4]
    eors r7, r2
    str r7, [r5, #8]
    b loop
systick_isr:
    movw r0, #0
    movt r0, #0x2000
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
"#;

// The same byte-fill loop CanoKey runs at boot: a 16-bit compare and branch,
// a 32-bit post-indexed store, and a branch back. Raw words keep the exact
// encodings, including the 32-bit store.
const FILL_WITH_TICKS: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 52
    .thumb_word systick_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    movw r4, #0xE010
    movt r4, #0xE000
    movs r0, #97
    str r0, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #7
    str r0, [r4]
    movs r1, #0x5a
restart:
    movw r3, #0x0100
    movt r3, #0x2000
    movw r2, #0x0900
    movt r2, #0x2000
    adds r1, #1
    nop
fill:
    .word 0xd0024293
    .word 0x1b01f803
    .word 0xbf00e7fa
    b restart
systick_isr:
    movw r0, #0
    movt r0, #0x2000
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
"#;

// Programs a word into one of eight flash pages, then turns programming off,
// which locks the pages again. Every store to flash therefore faults on a
// closed page first, and the core has to open it and retry that store.
// SysTick runs alongside, and SRAM keeps a sum of what reads back.
const PROGRAM_FLASH_WITH_TICKS: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 52
    .thumb_word systick_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    str r0, [r5, #4]
    movw r4, #0xE010
    movt r4, #0xE000
    movs r0, #97
    str r0, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #7
    str r0, [r4]
    movw r4, #0x2000
    movt r4, #0x4002
    movw r0, #0x0123
    movt r0, #0x4567
    str r0, [r4, #4]
    movw r0, #0x89ab
    movt r0, #0xcdef
    str r0, [r4, #4]
    movw r6, #0x8000
    movt r6, #0x0800
    movs r1, #0
program:
    movs r0, #1
    str r0, [r4, #0x10]
    movs r3, #7
    ands r3, r1
    lsls r3, r3, #12
    adds r3, r6
    lsrs r2, r1, #3
    lsls r2, r2, #2
    adds r3, r2
    str r1, [r3]
    ldr r2, [r3]
    ldr r0, [r5, #4]
    adds r0, r2
    str r0, [r5, #4]
    movs r0, #0
    str r0, [r4, #0x10]
    adds r1, #1
    b program
systick_isr:
    movw r0, #0
    movt r0, #0x2000
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
"#;

#[derive(Debug, PartialEq, Eq)]
struct State {
    regs: Vec<(i32, u64)>,
    sram: Vec<u8>,
    clock: u64,
}

/// Run `total` instructions in calls of at most `piece`. `continuous` is the
/// block mode boot initialization uses: a block's time is charged when it
/// starts, and a pause holds the unrun rest of it without charging it again.
fn run_in_pieces(image: &[u8], total: u64, piece: u64, continuous: bool) -> State {
    run_on(machine(false), image, total, piece, continuous)
}

fn run_on(
    cfg: jig_libafl::config::MachineConfig,
    image: &[u8],
    total: u64,
    piece: u64,
    continuous: bool,
) -> State {
    let mut campaign = Campaign::boot(&cfg, image).expect("boot");
    campaign.engine_mut().continuous_blocks = continuous;
    let mut done = 0u64;
    while done < total {
        let rep = campaign
            .step_boot_chunk_with_limit((total - done).min(piece))
            .expect("step");
        assert_ne!(rep.status, "fault", "{rep:?}");
        assert!(rep.instructions > 0, "no progress: {rep:?}");
        done += rep.instructions;
    }
    assert_eq!(done, total);
    let snap = campaign.capture_snapshot().expect("snap");
    State {
        regs: snap
            .regs
            .iter()
            .map(|&(id, v)| (id as i32, v))
            .collect(),
        sram: campaign.read_bytes(0x2000_0000, 0x1000).unwrap(),
        clock: campaign.engine().steps_before_hardware_event(),
    }
}

fn ticks(state: &State) -> u32 {
    u32::from_le_bytes(state.sram[0..4].try_into().unwrap())
}

/// Only continuous blocks promise this. Without them, a resumed block suffix
/// is a new block, so a pending interrupt can enter at the pause point instead
/// of at the original block boundary.
fn assert_pause_invariant(source: &str, totals: &[u64], min_ticks: u32) {
    let image = assemble(source);
    {
        let continuous = true;
        for &total in totals {
            let whole = run_in_pieces(&image, total, total, continuous);
            assert!(
                ticks(&whole) >= min_ticks,
                "SysTick should have fired: {whole:?}"
            );
            for piece in [1u64, 2, 3, 7, 13, 333, 997, 1000] {
                let split = run_in_pieces(&image, total, piece, continuous);
                assert_eq!(
                    split, whole,
                    "state differs after {total} instructions paused every {piece} \
                     (continuous blocks: {continuous})"
                );
            }
        }
    }
}

#[test]
fn pausing_mid_block_does_not_change_execution() {
    assert_pause_invariant(SPIN_WITH_TICKS, &[20_000, 20_005], 10);
}

/// SysTick is enabled in the middle of a block. A pause can hold the rest of
/// that block, and the timer must still count it once it runs.
#[test]
fn pausing_inside_a_byte_fill_loop_does_not_change_execution() {
    assert_pause_invariant(FILL_WITH_TICKS, &[60_000, 60_003, 61_234], 600);
}

/// The time to the next hardware event, read at any pause, drops by exactly
/// one per retired instruction while no event is due.
#[test]
fn hardware_event_reading_counts_down_one_per_instruction() {
    let image = assemble(FILL_WITH_TICKS);
    for continuous in [false, true] {
        let mut last: Option<u64> = None;
        for total in 59_996u64..60_008 {
            let now = run_in_pieces(&image, total, total, continuous).clock;
            if let Some(prev) = last {
                assert_eq!(
                    now + 1,
                    prev,
                    "after {total} (continuous blocks: {continuous})"
                );
            }
            last = Some(now);
        }
    }
}

/// A store to a closed flash page stops the core so the page can be opened,
/// then the same store runs again. That stop is not a pause the firmware can
/// see: stepping through it in pieces of any size, including a piece that ends
/// exactly on the faulting store, must reach the same state and must never
/// report a step that made no progress.
#[test]
fn opening_a_flash_page_mid_step_does_not_change_execution() {
    let image = assemble(PROGRAM_FLASH_WITH_TICKS);
    for total in [20_000u64, 20_009] {
        let whole = run_on(machine(true), &image, total, total, true);
        assert!(ticks(&whole) >= 10, "SysTick should have fired: {whole:?}");
        let sum = u32::from_le_bytes(whole.sram[4..8].try_into().unwrap());
        assert_ne!(sum, 0, "flash writes should read back: {whole:?}");
        for piece in [1u64, 2, 3, 7, 13, 333, 997, 1000] {
            let split = run_on(machine(true), &image, total, piece, true);
            assert_eq!(
                split, whole,
                "state differs after {total} instructions paused every {piece}"
            );
        }
    }
}
