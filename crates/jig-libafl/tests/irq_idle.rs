/* SPDX-License-Identifier: MIT */
//! UART TX IRQ drain, WFI wakeup, and spin-loop interrupt delivery.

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

fn machine(uart_yaml: &str, extra: &str) -> jig_libafl::config::MachineConfig {
    let yaml = format!(
        r#"
name: irq-idle
arch: cortex-m
cpu: cortex-m3
load:
  base: 0x08000000
boot:
  mode: vector
  vector_base: 0x08000000
memory:
  - {{name: flash, base: 0x08000000, size: 0x10000, perms: rx}}
  - {{name: sram, base: 0x20000000, size: 0x10000, perms: rw}}
  - {{name: scs_lo, base: 0xE000E000, size: 0x10, perms: rw}}
  - name: systick
    base: 0xE000E010
    size: 0x10
    perms: rw
    peripheral: systick
  - {{name: scs_hi, base: 0xE000E020, size: 0xFE0, perms: rw}}
{uart_yaml}
{extra}
run:
  execution: block
  timeout_ms: 4000
  max_instructions: 20000
  halt_on_bkpt: true
"#
    );
    parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("yaml")
}

fn sram_u32(campaign: &Campaign, offset: u32) -> u32 {
    u32::from_le_bytes(
        campaign
            .read_bytes(0x2000_0000 + offset, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

fn run_image(cfg: &jig_libafl::config::MachineConfig, image: &[u8]) -> Campaign {
    let mut campaign = Campaign::boot(cfg, image).expect("boot");
    let report = campaign.exec_one(&[]).expect("exec");
    assert_eq!(report.status, "halted", "{report:?}");
    campaign
}

const USART_TX_DRAIN: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 84
    .thumb_word uart_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    str r0, [r5, #4]
    movs r0, #0x50
    strb r0, [r5, #8]
    movs r0, #0x49
    strb r0, [r5, #9]
    movs r0, #0x4E
    strb r0, [r5, #10]
    movs r0, #0x47
    strb r0, [r5, #11]
    movw r4, #0x1000
    movt r4, #0x4001
    movw r6, #0xE100
    movt r6, #0xE000
    movs r0, #0x80
    str r0, [r6]
    movs r0, #0x80
    str r0, [r4, #0x0C]
wait:
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
uart_isr:
    movw r4, #0x1000
    movt r4, #0x4001
    movw r5, #0
    movt r5, #0x2000
    ldr r1, [r5, #4]
    cmp r1, #4
    beq drain_done
    movw r2, #0
    movt r2, #0x2000
    adds r2, r1
    ldrb r0, [r2, #8]
    strb r0, [r4, #4]
    adds r1, #1
    str r1, [r5, #4]
    bx lr
drain_done:
    movs r0, #0
    str r0, [r4, #0x0C]
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

const IE_TX_DRAIN: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 88
    .thumb_word uart_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    str r0, [r5, #4]
    movs r0, #0x50
    strb r0, [r5, #8]
    movs r0, #0x49
    strb r0, [r5, #9]
    movs r0, #0x4E
    strb r0, [r5, #10]
    movs r0, #0x47
    strb r0, [r5, #11]
    movw r4, #0
    movt r4, #0x4000
    movw r6, #0xE100
    movt r6, #0xE000
    movw r0, #0x100
    str r0, [r6]
    movs r0, #2
    str r0, [r4, #0x08]
wait:
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
uart_isr:
    movw r4, #0
    movt r4, #0x4000
    movw r5, #0
    movt r5, #0x2000
    ldr r1, [r5, #4]
    cmp r1, #4
    beq drain_done
    movw r2, #0
    movt r2, #0x2000
    adds r2, r1
    ldrb r0, [r2, #8]
    strb r0, [r4, #0x1C]
    adds r1, #1
    str r1, [r5, #4]
    bx lr
drain_done:
    movs r0, #2
    str r0, [r4, #0x0C]
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

const SERIAL_TX_DRAIN: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 92
    .thumb_word uart_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    str r0, [r5, #4]
    movs r0, #0x50
    strb r0, [r5, #8]
    movs r0, #0x49
    strb r0, [r5, #9]
    movs r0, #0x4E
    strb r0, [r5, #10]
    movs r0, #0x47
    strb r0, [r5, #11]
    movw r4, #0x0800
    movt r4, #0x4200
    movw r6, #0xE100
    movt r6, #0xE000
    movw r0, #0x200
    str r0, [r6]
    movs r0, #1
    strb r0, [r4, #0x16]
wait:
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
uart_isr:
    movw r4, #0x0800
    movt r4, #0x4200
    movw r5, #0
    movt r5, #0x2000
    ldr r1, [r5, #4]
    cmp r1, #4
    beq drain_done
    movw r2, #0
    movt r2, #0x2000
    adds r2, r1
    ldrb r0, [r2, #8]
    str r0, [r4, #0x28]
    adds r1, #1
    str r1, [r5, #4]
    bx lr
drain_done:
    movs r0, #1
    strb r0, [r4, #0x14]
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

const WFI_SYSTICK: &str = r#"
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
    movw r0, #64
    str r0, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #7
    str r0, [r4]
wait:
    wfi
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
systick_isr:
    movw r5, #0
    movt r5, #0x2000
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

const WFI_TIMER: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 56
    .thumb_word tim_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    movw r6, #0xE100
    movt r6, #0xE000
    movs r0, #1
    str r0, [r6]
    movw r4, #0
    movt r4, #0x4000
    movs r0, #0
    str r0, [r4, #0x28]
    movs r0, #8
    str r0, [r4, #0x2C]
    movs r0, #0
    str r0, [r4, #0x24]
    movs r0, #1
    str r0, [r4, #0x0C]
    str r0, [r4]
wait:
    wfi
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
tim_isr:
    movw r4, #0
    movt r4, #0x4000
    movs r0, #0
    str r0, [r4, #0x10]
    movw r5, #0
    movt r5, #0x2000
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

const WFI_TIMER_CCR: &str = r#"
    .thumb_word 0x20008000
    .thumb_word reset
    .zero 56
    .thumb_word tim_isr
reset:
    cpsie i
    movw r5, #0
    movt r5, #0x2000
    movs r0, #0
    str r0, [r5]
    movw r6, #0xE100
    movt r6, #0xE000
    movs r0, #1
    str r0, [r6]
    movw r4, #0
    movt r4, #0x4000
    movs r0, #0
    str r0, [r4, #0x28]
    movw r0, #0xFFFF
    movt r0, #0xFFFF
    str r0, [r4, #0x2C]
    movs r0, #0
    str r0, [r4, #0x24]
    ldr r0, [r4, #0x24]
    adds r0, #32
    str r0, [r4, #0x34]
    movs r0, #2
    str r0, [r4, #0x0C]
    movs r0, #1
    str r0, [r4]
wait:
    wfi
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
tim_isr:
    movw r4, #0
    movt r4, #0x4000
    ldr r1, [r4, #0x10]
    movs r2, #2
    ands r1, r2
    beq isr_done
    movs r0, #0
    str r0, [r4, #0x10]
    movw r5, #0
    movt r5, #0x2000
    movs r0, #1
    str r0, [r5]
isr_done:
    bx lr
"#;

const SPIN_SYSTICK: &str = r#"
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
    movw r0, #20000
    str r0, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #7
    str r0, [r4]
wait:
    ldr r0, [r5]
    cmp r0, #0
    beq wait
    bkpt #0
systick_isr:
    movw r5, #0
    movt r5, #0x2000
    movs r0, #1
    str r0, [r5]
    bx lr
"#;

#[test]
fn usart_tx_isr_drains_a_buffer_and_clears_txeie() {
    let cfg = machine(
        r#"
  - name: uart0
    base: 0x40011000
    size: 0x400
    perms: rw
    peripheral: uart
    config:
      data_offset: 4
      status_offset: 0
      tx_empty_mask: 0x80
      tx_complete_mask: 0x40
      rx_ready_mask: 0x20
      rx_irq: 7
      cr1_offset: 0x0C
      txeie_mask: 0x80
      tcie_mask: 0x40
      control_offsets: [0x08, 0x0C, 0x10, 0x14, 0x18]
"#,
        "",
    );
    let image = assemble(USART_TX_DRAIN);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
    assert_eq!(sram_u32(&campaign, 4), 4);
}

#[test]
fn uart_ie_tx_isr_drains_a_buffer_and_clears_tx_ready_enable() {
    let cfg = machine(
        r#"
  - name: uart0
    base: 0x40000000
    size: 0x400
    perms: rw
    peripheral: uart
    config:
      data_offset: 0x1C
      status_offset: 0x14
      tx_empty_mask: 0x02
      tx_complete_mask: 0x200
      rx_ready_mask: 0x01
      rx_irq: 8
      cr1_offset: 0x10
      ie_set_offset: 0x08
      ie_clear_offset: 0x0C
      txeie_mask: 0x02
      tcie_mask: 0x200
      control_offsets: [0x00, 0x04, 0x10, 0x20]
"#,
        "",
    );
    let image = assemble(IE_TX_DRAIN);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
    assert_eq!(sram_u32(&campaign, 4), 4);
}

#[test]
fn serial_tx_isr_drains_a_buffer_and_clears_dre() {
    let cfg = machine(
        r#"
  - name: uart0
    base: 0x42000800
    size: 0x400
    perms: rw
    peripheral: uart
    config:
      data_offset: 0x28
      status_offset: 0x18
      tx_empty_mask: 0x01
      tx_complete_mask: 0x02
      rx_ready_mask: 0x04
      rx_irq: 9
      cr1_offset: 0x14
      txeie_mask: 0x01
      tcie_mask: 0x02
      rx_ie_mask: 0x04
      rx_gate: true
      rx_level: true
      sercom: true
      control_offsets: [0x00, 0x04, 0x0C, 0x14]
"#,
        "",
    );
    let image = assemble(SERIAL_TX_DRAIN);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
    assert_eq!(sram_u32(&campaign, 4), 4);
}

#[test]
fn wfi_wakes_on_systick_and_the_handler_sets_the_flag() {
    let cfg = machine("", "");
    let image = assemble(WFI_SYSTICK);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
}

#[test]
fn wfi_wakes_on_an_enabled_timer_irq() {
    let cfg = machine(
        "",
        r#"
  - name: tim0
    base: 0x40000000
    size: 0x400
    perms: rw
    peripheral: stm32_tim
    config:
      irq: 0
      bits: 16
"#,
    );
    let image = assemble(WFI_TIMER);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
}

#[test]
fn wfi_wakes_on_a_32bit_timer_compare_irq() {
    let cfg = machine(
        "",
        r#"
  - name: tim0
    base: 0x40000000
    size: 0x400
    perms: rw
    peripheral: stm32_tim
    config:
      irq: 0
      bits: 32
"#,
    );
    let image = assemble(WFI_TIMER_CCR);
    let campaign = run_image(&cfg, &image);
    assert_eq!(sram_u32(&campaign, 0), 1);
}

#[test]
fn spin_loop_waiting_for_systick_flag_exits_within_budget() {
    let cfg = machine("", "");
    let image = assemble(SPIN_SYSTICK);
    let mut campaign = Campaign::boot(&cfg, &image).expect("boot");
    let report = campaign.exec_one(&[]).expect("exec");
    assert_eq!(report.status, "halted", "{report:?}");
    assert!(
        report.instructions < 4000,
        "spin should wake on SysTick without burning the budget: {report:?}"
    );
    assert_eq!(sram_u32(&campaign, 0), 1);
}
