/* SPDX-License-Identifier: MIT */
//! `jig-libafl [N]` runs N inputs through the in-process executor and prints
//! the per-exec Rust-vs-Python counts. Default N is 8.

fn main() {
    let n = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .unwrap_or(8);
    let summary = match jig_libafl::run(n) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("jig-libafl: {err}");
            std::process::exit(1);
        }
    };
    println!("execs: {}", summary.execs);
    for (index, report) in summary.reports.iter().enumerate() {
        println!(
            "  [{index}] input {} bytes  tx {} bytes  insns {}  fast_blocks {}  edges {}  idle {}  slow {}  mmio_reads {} addrs {}  uc {}",
            report.input.len(),
            report.tx.len(),
            report.instructions,
            report.fast_blocks,
            report.edges,
            report.idle_halted,
            report.slow_blocks,
            report.mmio_reads,
            format_addrs(&report.mmio_addrs),
            report.uc_status,
        );
    }
    println!("per-exec path:");
    let mut table = String::new();
    jig_libafl::pathmap::write_table(&mut table);
    print!("{table}");
}

fn format_addrs(addrs: &[u32]) -> String {
    if addrs.is_empty() {
        return "-".to_string();
    }
    addrs
        .iter()
        .map(|addr| format!("{addr:#x}"))
        .collect::<Vec<_>>()
        .join(",")
}
