/* SPDX-License-Identifier: MIT */
//! Native Jig tools. `jig monitor` watches an AFL++ output directory.

mod monitor;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

use monitor::report::render_snapshot;
use monitor::stats::{load_campaign, Thresholds};
use monitor::tui;

#[derive(Debug, Parser)]
#[command(
    name = "jig",
    version,
    about = "Native tools for Jig",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Live dashboard for an AFL++ campaign (`-o` directory).
    Monitor(MonitorArgs),
}

#[derive(Debug, Parser)]
#[command(after_help = "\
Cumulative exec/sec is total executions divided by campaign uptime (the \
longest worker run_time, which AFL++ keeps across resume). It is not the \
sum of each worker's execs_per_sec. Current exec/sec sums the last-minute \
rate of workers that are still running. Coverage is the best bitmap_cvg, \
not an average.\n\
\n\
A worker is dead when last_update is older than --dead-after. AFL++ 4.21 \
rewrites fuzzer_stats about every 60 seconds, so the default is 180. A \
running worker is stalled when it has not found a path for --stall-after \
and has been up at least that long.\n\
\n\
OUTPUT_DIR is the directory passed to afl-fuzz -o. A sync directory has one \
subdirectory per -M/-S worker. A single worker directory, with fuzzer_stats \
next to queue/, is accepted too.")]
struct MonitorArgs {
    /// AFL++ output directory (the `-o` path).
    output_dir: PathBuf,

    /// Seconds between refreshes. Ignored with --once.
    #[arg(short, long, default_value_t = 1.0, value_name = "SECS")]
    interval: f64,

    /// Print one snapshot and exit. No full-screen UI.
    #[arg(long)]
    once: bool,

    /// last_update older than this many seconds marks a worker dead.
    #[arg(long, default_value_t = 180, value_name = "SECS")]
    dead_after: u64,

    /// No new path for this many seconds marks a running worker stalled.
    #[arg(long, default_value_t = 1200, value_name = "SECS")]
    stall_after: u64,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Monitor(args) => match run_monitor(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(1)
            }
        },
    }
}

fn run_monitor(args: MonitorArgs) -> Result<(), String> {
    if !args.interval.is_finite() || !(0.2..=3600.0).contains(&args.interval) {
        return Err("--interval must be between 0.2 and 3600 seconds".to_string());
    }
    if args.dead_after == 0 {
        return Err("--dead-after must be at least 1 second".to_string());
    }
    if args.stall_after == 0 {
        return Err("--stall-after must be at least 1 second".to_string());
    }
    let thresholds = Thresholds {
        dead_after: args.dead_after,
        stall_after: args.stall_after,
    };
    if args.once {
        let campaign =
            load_campaign(&args.output_dir, thresholds).map_err(|err| err.to_string())?;
        print!("{}", render_snapshot(&args.output_dir, &campaign));
        return Ok(());
    }
    let interval = Duration::from_secs_f64(args.interval);
    tui::run(&args.output_dir, thresholds, interval).map_err(|err| err.to_string())
}
