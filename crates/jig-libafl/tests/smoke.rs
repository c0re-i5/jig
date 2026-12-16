/* SPDX-License-Identifier: MIT */

use jig_libafl::Guest;

#[test]
fn restore_then_echo_stays_off_the_slow_path() {
    let mut guest = Guest::boot().expect("boot");
    guest.poison_sram().expect("poison");
    guest.restore_checkpoint().expect("restore");
    assert_eq!(
        guest.sram_byte(0).unwrap(),
        0,
        "dirty SRAM did not return to the baseline"
    );

    let report = guest.exec_one(b"hello").expect("exec");
    assert_eq!(report.tx, b"hello");
    assert!(report.idle_halted, "{report:?}");
    assert_eq!(
        report.slow_blocks, 0,
        "straight-line USART blocks took the slow callback: {report:?}"
    );
    assert_eq!(report.uart_notes, 0, "{report:?}");
    assert_eq!(report.steps, 0, "{report:?}");
    assert_eq!(report.redirects, 0, "{report:?}");
    assert_eq!(
        report.mmio_reads, 0,
        "DAC is a sticky window and should not fall through: {report:?}"
    );
    assert!(report.mmio_addrs.is_empty(), "{report:?}");
    assert!(report.edges > 0, "{report:?}");
    assert!(report.fast_blocks > 0, "{report:?}");
    assert_eq!(guest.sram_byte(0).unwrap(), 1, "canary store did not land");
    // The loop parks each echoed byte at SRAM+4, so the last input byte remains.
    assert_eq!(guest.sram_byte(4).unwrap(), b'o');

    guest.restore_checkpoint().expect("restore after run");
    assert_eq!(
        guest.sram_byte(0).unwrap(),
        0,
        "second restore left the canary in place"
    );

    let empty = guest.exec_one(b"").expect("empty");
    assert!(empty.tx.is_empty(), "{empty:?}");
    assert!(empty.idle_halted, "{empty:?}");
    assert_eq!(empty.slow_blocks, 0, "{empty:?}");
    assert!(empty.edges > 0, "{empty:?}");
}

#[test]
fn libafl_loop_runs_eight_inputs() {
    let summary = jig_libafl::run(8).expect("libafl loop");
    assert_eq!(summary.execs, 8);
    assert_eq!(summary.reports.len(), 8);
    for report in &summary.reports {
        assert_eq!(report.tx, report.input, "{report:?}");
        assert!(report.idle_halted, "{report:?}");
        assert_eq!(report.slow_blocks, 0, "{report:?}");
        assert!(report.edges > 0, "{report:?}");
        assert_eq!(report.mmio_reads, 0, "{report:?}");
        assert!(report.mmio_addrs.is_empty(), "{report:?}");
        assert!(report.fast_blocks > 0, "{report:?}");
    }
}
