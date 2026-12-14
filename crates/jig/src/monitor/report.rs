/* SPDX-License-Identifier: MIT */
//! One-shot text snapshot of a campaign. Stable keys for scripts, then a table.

use std::fmt::Write as _;
use std::path::Path;

use super::stats::{shared_banner, shared_version, Campaign, StatsClock, WorkerView};

pub fn render_snapshot(dir: &Path, campaign: &Campaign) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "output_dir: {}", dir.display());
    let _ = writeln!(out, "clock: {}", clock_name(campaign.clock));
    let _ = writeln!(
        out,
        "afl_version: {}",
        shared_version(campaign).unwrap_or(if campaign.workers.is_empty() {
            ""
        } else {
            "mixed"
        })
    );
    let _ = writeln!(out, "banner: {}", shared_banner(campaign).unwrap_or(""));
    let _ = writeln!(out, "workers: {}", campaign.workers.len());
    let _ = writeln!(out, "alive: {}", campaign.alive);
    let _ = writeln!(out, "stalled: {}", campaign.stalled);
    let _ = writeln!(out, "dead: {}", campaign.dead);
    let _ = writeln!(out, "starting: {}", campaign.starting);
    let _ = writeln!(out, "execs: {}", campaign.execs);
    let _ = writeln!(
        out,
        "cumulative_execs_per_sec: {:.2}",
        campaign.cumulative_execs_per_sec
    );
    let _ = writeln!(
        out,
        "current_execs_per_sec: {:.2}",
        campaign.current_execs_per_sec
    );
    let _ = writeln!(
        out,
        "average_execs_per_sec: {:.2}",
        campaign.average_execs_per_sec
    );
    let _ = writeln!(out, "bitmap_cvg_pct: {:.2}", campaign.bitmap_cvg);
    let _ = writeln!(out, "pending_favs: {}", campaign.pending_favs);
    let _ = writeln!(out, "pending_total: {}", campaign.pending_total);
    let _ = writeln!(out, "saved_crashes: {}", campaign.crashes);
    let _ = writeln!(out, "saved_hangs: {}", campaign.hangs);
    let _ = writeln!(out, "uptime_secs: {}", campaign.uptime_secs);
    let _ = writeln!(out, "time_wo_finds_secs: {}", campaign.time_wo_finds_secs);
    let _ = writeln!(
        out,
        "longest_wo_finds_secs: {}",
        campaign.longest_wo_finds_secs
    );
    let _ = writeln!(out, "cycles_done: {}", campaign.cycles_done);
    let _ = writeln!(out, "cycles_wo_finds_max: {}", campaign.cycles_wo_finds_max);
    match campaign.stats_age_secs {
        Some(age) => {
            let _ = writeln!(out, "stats_age_secs: {age}");
        }
        None => {
            let _ = writeln!(out, "stats_age_secs: none");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "name\tstate\texecs\texecs_per_sec\texecs_ps_last_min\tbitmap_cvg\tpending_favs\tpending_total\tcrashes\thangs\tlast_find_age_secs\tcycles_done\trun_time_secs"
    );
    for worker in &campaign.workers {
        let _ = writeln!(out, "{}", worker_row(worker));
    }
    out
}

fn clock_name(clock: StatsClock) -> &'static str {
    match clock {
        StatsClock::Unix => "unix",
        StatsClock::Monotonic => "monotonic",
    }
}

fn worker_row(worker: &WorkerView) -> String {
    let last_min = match worker.execs_ps_last_min {
        Some(rate) => format!("{rate:.2}"),
        None => "none".to_string(),
    };
    let cov = match worker.bitmap_cvg {
        Some(pct) => format!("{pct:.2}"),
        None => "none".to_string(),
    };
    let find = match worker.last_find_age {
        Some(age) => age.to_string(),
        None => "none".to_string(),
    };
    format!(
        "{name}\t{state}\t{execs}\t{rate:.2}\t{last_min}\t{cov}\t{favs}\t{pending}\t{crashes}\t{hangs}\t{find}\t{cycles}\t{run}",
        name = worker.name,
        state = worker.state.label(),
        execs = worker.execs,
        rate = worker.execs_per_sec,
        favs = worker.pending_favs,
        pending = worker.pending_total,
        crashes = worker.crashes,
        hangs = worker.hangs,
        cycles = worker.cycles_done,
        run = worker.run_time,
    )
}

pub fn fmt_count(value: u64) -> String {
    if value < 10_000 {
        value.to_string()
    } else if value < 1_000_000 {
        format!("{:.1}k", value as f64 / 1_000.0)
    } else if value < 1_000_000_000 {
        format!("{:.1}M", value as f64 / 1_000_000.0)
    } else {
        format!("{:.2}B", value as f64 / 1_000_000_000.0)
    }
}

pub fn fmt_rate(value: f64) -> String {
    if !value.is_finite() || value < 0.0 {
        return "0".to_string();
    }
    if value >= 1_000_000.0 {
        format!("{:.2}M", value / 1_000_000.0)
    } else if value >= 10_000.0 {
        format!("{:.1}k", value / 1_000.0)
    } else if value >= 100.0 {
        format!("{:.0}", value)
    } else {
        format!("{:.1}", value)
    }
}

pub fn fmt_duration(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if days > 0 {
        format!("{days}d{hours}h")
    } else if hours > 0 {
        format!("{hours}h{mins}m")
    } else if mins > 0 {
        format!("{mins}m{seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::stats::{load_campaign_at, Thresholds};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn snapshot_uses_campaign_rate_not_the_sum_of_rates() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("jig-monitor-report-{nanos}"));
        fs::create_dir_all(root.join("main")).unwrap();
        fs::create_dir_all(root.join("s01")).unwrap();
        let now = 1_700_000_100_u64;
        fs::write(
            root.join("main/fuzzer_stats"),
            format!(
                "execs_done : 100\nrun_time : 100\nexecs_ps_last_min : 2.00\nbitmap_cvg : 18.50%\n\
                 pending_favs : 2\npending_total : 7\nsaved_crashes : 2\nsaved_hangs : 1\n\
                 cycles_done : 4\nlast_find : {}\nlast_update : {}\nstart_time : 1700000000\n\
                 afl_version : ++4.21c\nafl_banner : fuzz-crash\n",
                now - 40,
                now - 5,
            ),
        )
        .unwrap();
        fs::write(
            root.join("s01/fuzzer_stats"),
            format!(
                "execs_done : 1000\nrun_time : 10\nexecs_ps_last_min : 80.00\nbitmap_cvg : 4.00%\n\
                 pending_total : 2\nsaved_crashes : 1\ncycles_done : 1\n\
                 last_find : {}\nlast_update : {}\nstart_time : 1700000000\n\
                 afl_version : ++4.21c\nafl_banner : fuzz-crash\n",
                now - 80,
                now - 5,
            ),
        )
        .unwrap();
        let campaign = load_campaign_at(&root, now, Thresholds::default()).unwrap();
        let text = render_snapshot(&root, &campaign);
        assert!(text.contains("cumulative_execs_per_sec: 11.00"), "{text}");
        assert!(text.contains("current_execs_per_sec: 82.00"), "{text}");
        assert!(text.contains("average_execs_per_sec: 50.50"), "{text}");
        assert!(text.contains("bitmap_cvg_pct: 18.50"), "{text}");
        assert!(text.contains("saved_crashes: 3"), "{text}");
        assert!(text.contains("alive: 2"), "{text}");
        assert!(text.contains("clock: unix"), "{text}");
        assert!(text.contains("afl_version: ++4.21c"), "{text}");
        assert!(text.contains("main\talive\t100\t"), "{text}");
        assert!(!text.contains("cumulative_execs_per_sec: 101"), "{text}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn duration_and_counts_stay_short() {
        assert_eq!(fmt_duration(0), "0s");
        assert_eq!(fmt_duration(59), "59s");
        assert_eq!(fmt_duration(61), "1m01s");
        assert_eq!(fmt_duration(3_600 + 120), "1h2m");
        assert_eq!(fmt_duration(86_400 + 3_600), "1d1h");
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(12_300), "12.3k");
        assert_eq!(fmt_count(2_500_000), "2.5M");
        assert_eq!(fmt_rate(82.0), "82.0");
        assert_eq!(fmt_rate(480.4), "480");
        assert_eq!(fmt_rate(12_500.0), "12.5k");
    }
}
