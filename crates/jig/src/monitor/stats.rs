/* SPDX-License-Identifier: MIT */
//! AFL++ `fuzzer_stats` parser and campaign aggregation.
//!
//! AFL++ 4.21c writes one `fuzzer_stats` file per worker from
//! `write_stats_file`. Lines are `key : value`. `start_time`, `last_update`,
//! `last_find`, `last_crash`, and `last_hang` are Unix seconds
//! (`gettimeofday` milliseconds / 1000). `run_time` is accumulated fuzzing
//! seconds, including earlier sessions restored on resume. `execs_per_sec`
//! in the file is that worker's lifetime average (`execs_done / run_time`),
//! and `execs_ps_last_min` is the last ~60s window. `bitmap_cvg` and
//! `stability` carry a trailing `%`. The file is rewritten about every 60s
//! (`STATS_UPDATE_SEC`). Later AFL++ releases add keys; unknown and missing
//! keys are ignored.
//!
//! A timestamp below 1e9 is treated as a monotonic boot clock. Some trees
//! briefly wrote `clock_gettime(CLOCK_MONOTONIC)` into these fields.
//! `afl-whatsup` in 4.21c subtracts those fields from `/proc/uptime` and
//! sums per-worker lifetime rates. Neither matches the 4.21c file.

use std::fs;
use std::io;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Values below this are seconds since boot, not Unix time.
/// Unix time crossed 1e9 in 2001. Monotonic uptime reaches it after ~31 years.
const UNIX_STAMP_MIN: u64 = 1_000_000_000;

/// How a worker's timestamps should be compared to "now".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsClock {
    Unix,
    Monotonic,
}

/// Alive, still executing but without a recent path, or not updating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerState {
    Alive,
    Stalled,
    Dead,
    Starting,
}

impl WorkerState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Alive => "alive",
            Self::Stalled => "stalled",
            Self::Dead => "dead",
            Self::Starting => "starting",
        }
    }

    fn is_running(self) -> bool {
        matches!(self, Self::Alive | Self::Stalled)
    }
}

/// Thresholds for [`classify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// `last_update` older than this many seconds means the worker is dead.
    /// AFL++ rewrites `fuzzer_stats` about every 60s, so this should be larger.
    pub dead_after: u64,
    /// A running worker with no new path for this many seconds is stalled.
    /// The worker must also have been up at least this long, so a fresh
    /// process that has not found anything yet stays alive.
    pub stall_after: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            dead_after: 180,
            stall_after: 1200,
        }
    }
}

/// One worker's `fuzzer_stats`. Absent optional fields were not in the file.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FuzzerStats {
    pub start_time: u64,
    pub last_update: u64,
    pub run_time: u64,
    pub fuzzer_pid: u64,
    pub cycles_done: u64,
    pub cycles_wo_finds: u64,
    pub time_wo_finds: u64,
    pub execs_done: u64,
    pub execs_per_sec: f64,
    pub execs_ps_last_min: Option<f64>,
    pub pending_favs: u64,
    pub pending_total: u64,
    pub bitmap_cvg: Option<f64>,
    pub stability: Option<f64>,
    pub saved_crashes: Option<u64>,
    pub saved_hangs: Option<u64>,
    pub last_find: u64,
    pub last_crash: u64,
    pub last_hang: u64,
    pub edges_found: u64,
    pub total_edges: u64,
    pub banner: String,
    pub version: String,
    pub target_mode: String,
    pub command_line: String,
}

/// A worker after classification, ready to render.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkerView {
    pub name: String,
    pub state: WorkerState,
    pub execs: u64,
    pub execs_per_sec: f64,
    pub execs_ps_last_min: Option<f64>,
    pub bitmap_cvg: Option<f64>,
    pub pending_favs: u64,
    pub pending_total: u64,
    pub crashes: u64,
    pub hangs: u64,
    /// Seconds since `last_find`. `None` when the worker has never found a path.
    pub last_find_age: Option<u64>,
    /// Current gap without a find, or `run_time` when nothing has been found.
    /// At least `time_wo_finds` from the file (the longest gap AFL++ recorded).
    pub dry_secs: u64,
    pub cycles_done: u64,
    pub cycles_wo_finds: u64,
    pub run_time: u64,
    pub version: String,
    pub banner: String,
}

/// Campaign totals. Rates are computed here, not taken from a sum of averages.
#[derive(Debug, Clone, PartialEq)]
pub struct Campaign {
    pub workers: Vec<WorkerView>,
    pub alive: usize,
    pub stalled: usize,
    pub dead: usize,
    pub starting: usize,
    pub execs: u64,
    /// `execs / uptime`. Uptime is the longest worker `run_time`.
    pub cumulative_execs_per_sec: f64,
    /// Sum of last-minute rates of workers that are still running.
    pub current_execs_per_sec: f64,
    /// Mean lifetime rate of workers that are still running.
    pub average_execs_per_sec: f64,
    /// Best `bitmap_cvg` across workers. Parallel AFL shares edges; an
    /// average would understate the map and a sum can exceed 100%.
    pub bitmap_cvg: f64,
    pub pending_favs: u64,
    pub pending_total: u64,
    pub crashes: u64,
    pub hangs: u64,
    /// Longest accumulated `run_time`. This includes sessions restored on resume,
    /// which is the same clock `execs_done` is counted on.
    pub uptime_secs: u64,
    /// Seconds since the campaign's most recent find. Uptime when nobody has found one.
    pub time_wo_finds_secs: u64,
    /// Longest per-worker dry spell, including the historical `time_wo_finds`.
    pub longest_wo_finds_secs: u64,
    pub cycles_done: u64,
    pub cycles_wo_finds_max: u64,
    /// Age of the freshest `last_update`, when any worker has one.
    pub stats_age_secs: Option<u64>,
    pub now: u64,
    pub clock: StatsClock,
}

impl Campaign {
    pub fn empty(now: u64) -> Self {
        Self {
            workers: Vec::new(),
            alive: 0,
            stalled: 0,
            dead: 0,
            starting: 0,
            execs: 0,
            cumulative_execs_per_sec: 0.0,
            current_execs_per_sec: 0.0,
            average_execs_per_sec: 0.0,
            bitmap_cvg: 0.0,
            pending_favs: 0,
            pending_total: 0,
            crashes: 0,
            hangs: 0,
            uptime_secs: 0,
            time_wo_finds_secs: 0,
            longest_wo_finds_secs: 0,
            cycles_done: 0,
            cycles_wo_finds_max: 0,
            stats_age_secs: None,
            now,
            clock: StatsClock::Unix,
        }
    }
}

/// Parse a `fuzzer_stats` document. Never panics on unknown, missing, or junk values.
pub fn parse_fuzzer_stats(text: &str) -> FuzzerStats {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut stats = FuzzerStats::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "start_time" => stats.start_time = parse_u64(value),
            "last_update" => stats.last_update = parse_u64(value),
            "run_time" => stats.run_time = parse_u64(value),
            "fuzzer_pid" => stats.fuzzer_pid = parse_u64(value),
            "cycles_done" => stats.cycles_done = parse_u64(value),
            "cycles_wo_finds" => stats.cycles_wo_finds = parse_u64(value),
            "time_wo_finds" => stats.time_wo_finds = parse_u64(value),
            "execs_done" => stats.execs_done = parse_u64(value),
            "execs_per_sec" => stats.execs_per_sec = parse_f64(value).unwrap_or(0.0),
            "execs_ps_last_min" => stats.execs_ps_last_min = parse_f64(value),
            "pending_favs" => stats.pending_favs = parse_u64(value),
            "pending_total" => stats.pending_total = parse_u64(value),
            "bitmap_cvg" => stats.bitmap_cvg = parse_f64(value),
            "stability" => stats.stability = parse_f64(value),
            "saved_crashes" => stats.saved_crashes = parse_u64_opt(value),
            "saved_hangs" => stats.saved_hangs = parse_u64_opt(value),
            "last_find" => stats.last_find = parse_u64(value),
            "last_crash" => stats.last_crash = parse_u64(value),
            "last_hang" => stats.last_hang = parse_u64(value),
            "edges_found" => stats.edges_found = parse_u64(value),
            "total_edges" => stats.total_edges = parse_u64(value),
            "afl_banner" => stats.banner = value.to_string(),
            "afl_version" => stats.version = value.to_string(),
            "target_mode" => stats.target_mode = value.to_string(),
            "command_line" => stats.command_line = value.to_string(),
            _ => {}
        }
    }
    stats
}

fn parse_u64(value: &str) -> u64 {
    parse_u64_opt(value).unwrap_or(0)
}

fn parse_u64_opt(value: &str) -> Option<u64> {
    let value = strip_percent(value);
    if value.is_empty() {
        return None;
    }
    if let Ok(parsed) = value.parse::<u64>() {
        return Some(parsed);
    }
    let parsed = value.parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        return None;
    }
    Some(parsed as u64)
}

fn parse_f64(value: &str) -> Option<f64> {
    let value = strip_percent(value);
    if value.is_empty() {
        return None;
    }
    let parsed = value.parse::<f64>().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        None
    } else {
        Some(parsed)
    }
}

fn strip_percent(value: &str) -> &str {
    value.trim().trim_end_matches('%').trim()
}

pub fn detect_clock<'a>(samples: impl IntoIterator<Item = &'a FuzzerStats>) -> StatsClock {
    let mut unix = false;
    let mut saw_stamp = false;
    for stats in samples {
        if stats.last_update >= UNIX_STAMP_MIN || stats.start_time >= UNIX_STAMP_MIN {
            unix = true;
        }
        if stats.last_update > 0 || stats.start_time > 0 {
            saw_stamp = true;
        }
    }
    if unix || !saw_stamp {
        StatsClock::Unix
    } else {
        StatsClock::Monotonic
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds since boot, for stats files written from a monotonic clock.
/// `/proc/uptime` tracks `CLOCK_MONOTONIC` closely enough for a multi-minute
/// dead threshold. When it cannot be read, returns 0 and ages stay at zero
/// so workers are not all declared dead.
pub fn monotonic_now() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    let Some(field) = text.split_whitespace().next() else {
        return 0;
    };
    match field.parse::<f64>() {
        Ok(secs) if secs.is_finite() && secs >= 0.0 => secs as u64,
        _ => 0,
    }
}

pub fn now_for(clock: StatsClock) -> u64 {
    match clock {
        StatsClock::Unix => unix_now(),
        StatsClock::Monotonic => monotonic_now(),
    }
}

/// Map coverage for one worker. Prefer `bitmap_cvg`. If that key is absent,
/// use `edges_found / total_edges` when the map size is known.
pub fn coverage_pct(stats: &FuzzerStats) -> Option<f64> {
    if let Some(pct) = stats.bitmap_cvg {
        return Some(pct);
    }
    if stats.total_edges == 0 {
        return None;
    }
    Some(stats.edges_found as f64 * 100.0 / stats.total_edges as f64)
}

fn lifetime_rate(stats: &FuzzerStats) -> f64 {
    if stats.run_time > 0 {
        stats.execs_done as f64 / stats.run_time as f64
    } else {
        stats.execs_per_sec
    }
}

fn current_gap(now: u64, stats: &FuzzerStats) -> u64 {
    if stats.last_find > 0 {
        now.saturating_sub(stats.last_find)
    } else {
        stats.run_time
    }
}

pub fn classify(
    stats: &FuzzerStats,
    has_stats: bool,
    now: u64,
    thresholds: Thresholds,
) -> WorkerState {
    if !has_stats {
        return WorkerState::Starting;
    }
    if stats.last_update == 0 {
        return if stats.execs_done == 0 {
            WorkerState::Starting
        } else {
            WorkerState::Dead
        };
    }
    let update_age = now.saturating_sub(stats.last_update);
    if update_age > thresholds.dead_after {
        return WorkerState::Dead;
    }
    let dry = current_gap(now, stats);
    if stats.run_time >= thresholds.stall_after && dry >= thresholds.stall_after {
        WorkerState::Stalled
    } else {
        WorkerState::Alive
    }
}

struct LoadedWorker {
    name: String,
    has_stats: bool,
    stats: FuzzerStats,
    crash_files: u64,
    hang_files: u64,
}

/// Read an AFL++ output directory at a chosen `now`.
///
/// Tests pass a fixed timestamp so ages do not depend on the wall clock.
/// `now` must use the same clock as the files (see [`detect_clock`]).
#[cfg(test)]
pub fn load_campaign_at(dir: &Path, now: u64, thresholds: Thresholds) -> io::Result<Campaign> {
    let loaded = discover(dir)?;
    let clock = detect_clock(loaded.iter().map(|worker| &worker.stats));
    Ok(aggregate(&loaded, now, clock, thresholds))
}

pub fn load_campaign(dir: &Path, thresholds: Thresholds) -> io::Result<Campaign> {
    let loaded = discover(dir)?;
    let clock = detect_clock(loaded.iter().map(|worker| &worker.stats));
    let now = now_for(clock);
    Ok(aggregate(&loaded, now, clock, thresholds))
}

fn aggregate(
    loaded: &[LoadedWorker],
    now: u64,
    clock: StatsClock,
    thresholds: Thresholds,
) -> Campaign {
    let mut workers = Vec::with_capacity(loaded.len());
    for worker in loaded {
        workers.push(view_worker(worker, now, thresholds));
    }
    workers.sort_by(|left, right| worker_order(&left.name).cmp(&worker_order(&right.name)));

    let mut campaign = Campaign::empty(now);
    campaign.clock = clock;
    campaign.workers = workers;

    let mut latest_find = 0_u64;
    let mut any_find = false;
    let mut freshest_update = 0_u64;
    let mut any_update = false;
    let mut rate_sum = 0.0;
    let mut rate_count = 0_usize;
    let mut best_cov: Option<f64> = None;

    for worker in &campaign.workers {
        match worker.state {
            WorkerState::Alive => campaign.alive += 1,
            WorkerState::Stalled => campaign.stalled += 1,
            WorkerState::Dead => campaign.dead += 1,
            WorkerState::Starting => campaign.starting += 1,
        }
        campaign.execs = campaign.execs.saturating_add(worker.execs);
        campaign.pending_favs = campaign.pending_favs.saturating_add(worker.pending_favs);
        campaign.pending_total = campaign.pending_total.saturating_add(worker.pending_total);
        campaign.crashes = campaign.crashes.saturating_add(worker.crashes);
        campaign.hangs = campaign.hangs.saturating_add(worker.hangs);
        campaign.cycles_done = campaign.cycles_done.saturating_add(worker.cycles_done);
        campaign.cycles_wo_finds_max = campaign.cycles_wo_finds_max.max(worker.cycles_wo_finds);
        campaign.uptime_secs = campaign.uptime_secs.max(worker.run_time);
        campaign.longest_wo_finds_secs = campaign.longest_wo_finds_secs.max(worker.dry_secs);
        if let Some(age) = worker.last_find_age {
            any_find = true;
            let stamp = now.saturating_sub(age);
            latest_find = latest_find.max(stamp);
        }
        if let Some(pct) = worker.bitmap_cvg {
            best_cov = Some(best_cov.map_or(pct, |best| best.max(pct)));
        }
        if worker.state.is_running() {
            let current = worker.execs_ps_last_min.unwrap_or(worker.execs_per_sec);
            campaign.current_execs_per_sec += current;
            if worker.run_time > 0 || worker.execs_per_sec > 0.0 {
                rate_sum += worker.execs_per_sec;
                rate_count += 1;
            }
        }
    }

    if let Some(pct) = best_cov {
        campaign.bitmap_cvg = pct;
    }
    if campaign.uptime_secs > 0 {
        campaign.cumulative_execs_per_sec = campaign.execs as f64 / campaign.uptime_secs as f64;
    }
    if rate_count > 0 {
        campaign.average_execs_per_sec = rate_sum / rate_count as f64;
    }
    campaign.time_wo_finds_secs = if any_find {
        now.saturating_sub(latest_find)
    } else {
        campaign.uptime_secs
    };

    for worker in loaded {
        if worker.stats.last_update > 0 {
            any_update = true;
            freshest_update = freshest_update.max(worker.stats.last_update);
        }
    }
    if any_update {
        campaign.stats_age_secs = Some(now.saturating_sub(freshest_update));
    }
    campaign
}

fn view_worker(worker: &LoadedWorker, now: u64, thresholds: Thresholds) -> WorkerView {
    let stats = &worker.stats;
    let state = classify(stats, worker.has_stats, now, thresholds);
    let gap = current_gap(now, stats);
    let last_find_age = if stats.last_find > 0 {
        Some(now.saturating_sub(stats.last_find))
    } else {
        None
    };
    WorkerView {
        name: worker.name.clone(),
        state,
        execs: stats.execs_done,
        execs_per_sec: lifetime_rate(stats),
        execs_ps_last_min: stats.execs_ps_last_min,
        bitmap_cvg: coverage_pct(stats),
        pending_favs: stats.pending_favs,
        pending_total: stats.pending_total,
        crashes: stats.saved_crashes.unwrap_or(worker.crash_files),
        hangs: stats.saved_hangs.unwrap_or(worker.hang_files),
        last_find_age,
        dry_secs: gap.max(stats.time_wo_finds),
        cycles_done: stats.cycles_done,
        cycles_wo_finds: stats.cycles_wo_finds,
        run_time: stats.run_time,
        version: stats.version.clone(),
        banner: stats.banner.clone(),
    }
}

fn worker_order(name: &str) -> (u8, &str) {
    if name == "main" {
        (0, name)
    } else {
        (1, name)
    }
}

fn discover(dir: &Path) -> io::Result<Vec<LoadedWorker>> {
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("output directory not found: {}", dir.display()),
        ));
    }
    let mut found = Vec::new();
    if is_worker_dir(dir) {
        found.push(dir.to_path_buf());
    }
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || is_reserved_dir(name) {
            continue;
        }
        if is_worker_dir(&path) {
            found.push(path);
        }
    }
    // A sync directory does not itself contain fuzzer_stats. A single-worker
    // directory does, and its queue/crashes/hangs children are reserved.
    // If both the root and children matched, keep them: the root is one worker
    // and a nested worker dir is another. That only happens if someone pointed
    // the tool at a worker that also holds other workers.
    let mut loaded = Vec::with_capacity(found.len());
    for path in found {
        loaded.push(load_worker(&path)?);
    }
    Ok(loaded)
}

fn is_reserved_dir(name: &str) -> bool {
    matches!(name, "queue" | "crashes" | "hangs" | "plot_data")
}

fn is_worker_dir(path: &Path) -> bool {
    path.join("fuzzer_stats").is_file() || path.join("fuzzer_setup").is_file()
}

fn load_worker(path: &Path) -> io::Result<LoadedWorker> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("worker")
        .to_string();
    let stats_path = path.join("fuzzer_stats");
    let (has_stats, stats) = if stats_path.is_file() {
        match read_stats(&stats_path) {
            Ok(stats) => (true, stats),
            Err(_) => (false, FuzzerStats::default()),
        }
    } else {
        (false, FuzzerStats::default())
    };
    Ok(LoadedWorker {
        name,
        has_stats,
        stats,
        crash_files: count_saved(&path.join("crashes")),
        hang_files: count_saved(&path.join("hangs")),
    })
}

fn read_stats(path: &Path) -> io::Result<FuzzerStats> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(parse_fuzzer_stats(&text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // The file is renamed into place. One retry covers that window.
            match fs::read_to_string(path) {
                Ok(text) => Ok(parse_fuzzer_stats(&text)),
                Err(_) => Ok(FuzzerStats::default()),
            }
        }
        Err(err) => Err(err),
    }
}

fn count_saved(dir: &Path) -> u64 {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return 0,
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || name.eq_ignore_ascii_case("README.txt") {
                return false;
            }
            entry.path().is_file()
        })
        .count() as u64
}

/// Last-minute rate when AFL++ wrote one, otherwise the lifetime rate.
pub fn display_rate(worker: &WorkerView) -> f64 {
    worker.execs_ps_last_min.unwrap_or(worker.execs_per_sec)
}

pub fn shared_version(campaign: &Campaign) -> Option<&str> {
    let mut versions = campaign
        .workers
        .iter()
        .map(|w| w.version.as_str())
        .filter(|v| !v.is_empty());
    let first = versions.next()?;
    if versions.all(|version| version == first) {
        Some(first)
    } else {
        None
    }
}

pub fn shared_banner(campaign: &Campaign) -> Option<&str> {
    let mut banners = campaign
        .workers
        .iter()
        .map(|w| w.banner.as_str())
        .filter(|v| !v.is_empty());
    let first = banners.next()?;
    if banners.all(|banner| banner == first) {
        Some(first)
    } else {
        None
    }
}

#[cfg(test)]
fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "jig-monitor-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(test)]
struct TempGuard(PathBuf);

#[cfg(test)]
impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN_STATS: &str = include_str!("../../tests/fixtures/fuzzer_stats_main.txt");
    const SPARSE_STATS: &str = include_str!("../../tests/fixtures/fuzzer_stats_sparse.txt");

    #[test]
    fn parses_afl_421_stats_and_ignores_unknown_keys() {
        let stats = parse_fuzzer_stats(MAIN_STATS);
        assert_eq!(stats.start_time, 1_700_000_000);
        assert_eq!(stats.last_update, 1_700_001_000);
        assert_eq!(stats.run_time, 1000);
        assert_eq!(stats.fuzzer_pid, 4242);
        assert_eq!(stats.cycles_done, 12);
        assert_eq!(stats.cycles_wo_finds, 3);
        assert_eq!(stats.time_wo_finds, 90);
        assert_eq!(stats.execs_done, 500_000);
        assert!((stats.execs_per_sec - 500.0).abs() < 1e-9);
        assert_eq!(stats.execs_ps_last_min, Some(480.5));
        assert_eq!(stats.pending_favs, 2);
        assert_eq!(stats.pending_total, 9);
        assert_eq!(stats.bitmap_cvg, Some(18.5));
        assert_eq!(stats.stability, Some(100.0));
        assert_eq!(stats.saved_crashes, Some(2));
        assert_eq!(stats.saved_hangs, Some(1));
        assert_eq!(stats.last_find, 1_700_000_900);
        assert_eq!(stats.edges_found, 12124);
        assert_eq!(stats.total_edges, 65536);
        assert_eq!(stats.banner, "fuzz-crash");
        assert_eq!(stats.version, "++4.21c");
        assert_eq!(stats.target_mode, "persistent shmem_testcase");
        assert_eq!(
            stats.command_line,
            "afl-fuzz -M main -i seeds -o afl-out-seeded -t 2000 -- python -m rehost fuzz --fixture fuzz-crash"
        );
        // cpu_affinity was -1 and total_tmout / a colon-bearing extra key are unknown.
        // Neither changes a parsed counter.
        assert_eq!(stats.execs_done, 500_000);
    }

    #[test]
    fn missing_and_junk_fields_do_not_panic() {
        let stats = parse_fuzzer_stats(SPARSE_STATS);
        assert_eq!(stats.execs_done, 10);
        assert_eq!(stats.run_time, 5);
        assert_eq!(stats.bitmap_cvg, None);
        assert_eq!(stats.saved_crashes, None);
        assert_eq!(stats.saved_hangs, None);
        assert_eq!(stats.execs_ps_last_min, None);
        assert_eq!(stats.pending_total, 0);
        assert_eq!(stats.edges_found, 64);
        assert_eq!(stats.total_edges, 256);
        assert!((coverage_pct(&stats).unwrap() - 25.0).abs() < 1e-9);
        assert_eq!(parse_fuzzer_stats("").execs_done, 0);
        assert_eq!(
            parse_fuzzer_stats("execs_done : no\nbitmap_cvg : n/a\n").execs_done,
            0
        );
        assert_eq!(
            parse_fuzzer_stats("execs_done : no\nbitmap_cvg : n/a\n").bitmap_cvg,
            None
        );
        assert_eq!(
            parse_fuzzer_stats("saved_crashes : 0\n").saved_crashes,
            Some(0)
        );
    }

    #[test]
    fn command_line_keeps_colons() {
        let stats = parse_fuzzer_stats("command_line : afl-fuzz -o out -- /bin/tgt --note a:b:c\n");
        assert_eq!(
            stats.command_line,
            "afl-fuzz -o out -- /bin/tgt --note a:b:c"
        );
    }

    #[test]
    fn clock_detection_separates_unix_and_monotonic() {
        let unix = FuzzerStats {
            last_update: 1_700_000_000,
            ..FuzzerStats::default()
        };
        assert_eq!(detect_clock(&[unix]), StatsClock::Unix);

        let mono = FuzzerStats {
            start_time: 12_000,
            last_update: 15_000,
            ..FuzzerStats::default()
        };
        assert_eq!(detect_clock(&[mono]), StatsClock::Monotonic);
        assert_eq!(detect_clock(&[] as &[FuzzerStats]), StatsClock::Unix);
        assert!(unix_now() >= UNIX_STAMP_MIN);
        let mono = monotonic_now();
        assert!(mono > 0, "/proc/uptime should yield a boot clock");
        assert!(mono < UNIX_STAMP_MIN);
    }

    fn sample(execs: u64, run_time: u64, last_min: Option<f64>, cov: Option<f64>) -> FuzzerStats {
        FuzzerStats {
            start_time: 1_700_000_000,
            last_update: 1_700_000_100,
            run_time,
            execs_done: execs,
            execs_per_sec: if run_time == 0 {
                0.0
            } else {
                execs as f64 / run_time as f64
            },
            execs_ps_last_min: last_min,
            bitmap_cvg: cov,
            last_find: 1_700_000_050,
            ..FuzzerStats::default()
        }
    }

    #[test]
    fn cumulative_rate_is_total_execs_over_longest_runtime() {
        // Worker A is fast and young. Worker B is slow and old.
        // Sum of lifetime rates is 100 + 1 = 101. Campaign rate is 1100/100 = 11.
        let now = 1_700_000_100;
        let mut loaded = vec![
            LoadedWorker {
                name: "s01".into(),
                has_stats: true,
                stats: sample(1000, 10, Some(80.0), Some(4.0)),
                crash_files: 0,
                hang_files: 0,
            },
            LoadedWorker {
                name: "main".into(),
                has_stats: true,
                stats: {
                    let mut stats = sample(100, 100, Some(2.0), Some(18.5));
                    stats.pending_favs = 2;
                    stats.pending_total = 7;
                    stats.saved_crashes = Some(2);
                    stats.saved_hangs = Some(1);
                    stats.cycles_done = 4;
                    stats.cycles_wo_finds = 1;
                    stats.time_wo_finds = 30;
                    stats.last_find = now - 40;
                    stats.last_update = now - 5;
                    stats
                },
                crash_files: 99,
                hang_files: 99,
            },
        ];
        // The young worker's find is older, so the campaign's latest find is main's.
        loaded[0].stats.last_find = now - 80;
        loaded[0].stats.last_update = now - 5;
        loaded[0].stats.pending_favs = 0;
        loaded[0].stats.pending_total = 2;
        loaded[0].stats.saved_crashes = Some(1);
        loaded[0].stats.cycles_done = 1;
        loaded[0].stats.time_wo_finds = 80;

        let campaign = aggregate(&loaded, now, StatsClock::Unix, Thresholds::default());
        assert_eq!(campaign.workers[0].name, "main");
        assert_eq!(campaign.workers[1].name, "s01");
        assert_eq!(campaign.execs, 1100);
        assert_eq!(campaign.uptime_secs, 100);
        assert!((campaign.cumulative_execs_per_sec - 11.0).abs() < 1e-9);
        assert!((campaign.current_execs_per_sec - 82.0).abs() < 1e-9);
        assert!((campaign.average_execs_per_sec - 50.5).abs() < 1e-9);
        // Not the naive sum of lifetime rates.
        assert!((campaign.cumulative_execs_per_sec - 101.0).abs() > 1.0);
        assert!((campaign.bitmap_cvg - 18.5).abs() < 1e-9);
        assert_eq!(campaign.pending_favs, 2);
        assert_eq!(campaign.pending_total, 9);
        assert_eq!(campaign.crashes, 3);
        assert_eq!(campaign.hangs, 1);
        assert_eq!(campaign.cycles_done, 5);
        assert_eq!(campaign.time_wo_finds_secs, 40);
        assert_eq!(campaign.longest_wo_finds_secs, 80);
        assert_eq!(campaign.alive, 2);
        assert_eq!(campaign.stats_age_secs, Some(5));
        // saved_crashes was present, so the on-disk file count is not added.
        assert_eq!(campaign.workers[0].crashes, 2);
    }

    #[test]
    fn dead_and_stalled_follow_last_update_and_find_age() {
        let now = 1_700_000_000;
        let thresholds = Thresholds {
            dead_after: 180,
            stall_after: 1200,
        };
        let mut fresh = sample(10, 50, Some(1.0), Some(1.0));
        fresh.last_update = now - 30;
        fresh.last_find = now - 10;
        assert_eq!(classify(&fresh, true, now, thresholds), WorkerState::Alive);

        let mut young = sample(10, 30, Some(1.0), None);
        young.last_update = now - 5;
        young.last_find = 0;
        young.run_time = 30;
        assert_eq!(classify(&young, true, now, thresholds), WorkerState::Alive);

        let mut stalled = sample(10, 5_000, Some(1.0), None);
        stalled.last_update = now - 20;
        stalled.last_find = now - 3_000;
        stalled.run_time = 5_000;
        assert_eq!(
            classify(&stalled, true, now, thresholds),
            WorkerState::Stalled
        );

        let mut dead = sample(10, 5_000, Some(9.0), Some(3.0));
        dead.last_update = now - 181;
        dead.last_find = now - 10;
        assert_eq!(classify(&dead, true, now, thresholds), WorkerState::Dead);
        assert_eq!(
            classify(&FuzzerStats::default(), false, now, thresholds),
            WorkerState::Starting
        );

        let loaded = vec![
            LoadedWorker {
                name: "s02".into(),
                has_stats: true,
                stats: dead,
                crash_files: 0,
                hang_files: 0,
            },
            LoadedWorker {
                name: "s01".into(),
                has_stats: true,
                stats: stalled,
                crash_files: 0,
                hang_files: 0,
            },
            LoadedWorker {
                name: "soon".into(),
                has_stats: false,
                stats: FuzzerStats::default(),
                crash_files: 0,
                hang_files: 0,
            },
        ];
        let campaign = aggregate(&loaded, now, StatsClock::Unix, thresholds);
        assert_eq!(campaign.dead, 1);
        assert_eq!(campaign.stalled, 1);
        assert_eq!(campaign.starting, 1);
        assert_eq!(campaign.alive, 0);
        // The dead worker's last-minute rate is not part of the live throughput.
        assert!((campaign.current_execs_per_sec - 1.0).abs() < 1e-9);
        assert_eq!(campaign.execs, 20);
    }

    #[test]
    fn coverage_falls_back_to_edges_and_crash_files_fill_a_missing_key() {
        let guard = TempGuard(temp_dir("scan"));
        let root = &guard.0;
        let main = root.join("main");
        fs::create_dir_all(main.join("crashes")).unwrap();
        fs::create_dir_all(main.join("hangs")).unwrap();
        fs::create_dir_all(main.join("queue")).unwrap();
        fs::write(main.join("crashes/README.txt"), "notes\n").unwrap();
        fs::write(main.join("crashes/id:000000"), [0, 1]).unwrap();
        fs::write(main.join("crashes/id:000001"), [2]).unwrap();
        fs::write(main.join("hangs/README.txt"), "notes\n").unwrap();
        fs::write(main.join("hangs/id:000000"), [3]).unwrap();
        fs::write(main.join("queue/id:000000"), [4]).unwrap();
        fs::write(main.join("fuzzer_stats"), SPARSE_STATS).unwrap();

        let secondary = root.join("s01");
        fs::create_dir_all(&secondary).unwrap();
        fs::write(secondary.join("fuzzer_setup"), "starting\n").unwrap();

        fs::create_dir_all(root.join("crashes")).unwrap();
        fs::write(root.join("crashes/README.txt"), "not a worker\n").unwrap();
        fs::write(root.join("plot_data"), "0\n").unwrap();
        let hidden = root.join(".hidden");
        fs::create_dir_all(&hidden).unwrap();
        fs::write(hidden.join("fuzzer_stats"), MAIN_STATS).unwrap();

        let now = 1_800_000_000_u64;
        let campaign = load_campaign_at(root, now, Thresholds::default()).unwrap();
        let names: Vec<_> = campaign.workers.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["main", "s01"]);
        let main_view = &campaign.workers[0];
        assert!((main_view.bitmap_cvg.unwrap() - 25.0).abs() < 1e-9);
        assert_eq!(main_view.crashes, 2);
        assert_eq!(main_view.hangs, 1);
        assert_eq!(main_view.execs, 10);
        assert_eq!(campaign.workers[1].state, WorkerState::Starting);

        // A worker that shows up on the next scan is included. One that
        // disappears is not.
        let born = root.join("s02");
        fs::create_dir_all(&born).unwrap();
        fs::write(
            born.join("fuzzer_stats"),
            "execs_done : 3\nrun_time : 3\nlast_update : 1800000000\n",
        )
        .unwrap();
        let again = load_campaign_at(root, now, Thresholds::default()).unwrap();
        assert_eq!(again.workers.len(), 3);
        fs::remove_dir_all(&born).unwrap();
        let after = load_campaign_at(root, now, Thresholds::default()).unwrap();
        assert_eq!(after.workers.len(), 2);
    }

    #[test]
    fn single_worker_directory_is_one_campaign() {
        let guard = TempGuard(temp_dir("single"));
        let root = &guard.0;
        fs::create_dir_all(root.join("queue")).unwrap();
        fs::create_dir_all(root.join("crashes")).unwrap();
        fs::write(root.join("fuzzer_stats"), MAIN_STATS).unwrap();
        fs::write(root.join("crashes/README.txt"), "x\n").unwrap();
        let campaign = load_campaign_at(root, 1_700_001_030, Thresholds::default()).unwrap();
        assert_eq!(campaign.workers.len(), 1);
        assert_eq!(
            campaign.workers[0].name,
            root.file_name().unwrap().to_str().unwrap()
        );
        assert_eq!(campaign.workers[0].state, WorkerState::Alive);
        assert_eq!(campaign.crashes, 2);
        assert_eq!(campaign.stats_age_secs, Some(30));
        assert!((campaign.bitmap_cvg - 18.5).abs() < 1e-9);
    }

    #[test]
    fn missing_directory_is_an_error() {
        let missing =
            std::env::temp_dir().join(format!("jig-monitor-missing-{}", std::process::id()));
        let err = load_campaign_at(&missing, 1, Thresholds::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
