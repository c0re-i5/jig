/* SPDX-License-Identifier: MIT */
//! Campaign telemetry derived from worker atomics.
//!
//! Sampling runs on the UI thread. A sample is a plain snapshot, so the
//! history rings, rates, and event feed can be tested without a terminal.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use super::faults::{sig_key, FaultSnap};

pub const HISTORY: usize = 180;
const EVENTS: usize = 64;
const SMOOTH: usize = 4;

#[derive(Clone, Debug)]
pub struct TargetMeta {
    pub firmware: String,
    pub machine: String,
    pub chip: String,
    pub checkpoint_pc: u32,
    pub boot_ms: f64,
    pub boot_instructions: u64,
    pub boot_fallbacks: usize,
    pub boot_slow: u64,
    pub boot_status: String,
    pub flash_alias: bool,
    pub protocol: String,
    pub cmplog: bool,
    pub framing: bool,
    pub keep_duplicates: bool,
    pub cores: usize,
    pub seeds: u64,
    pub iters: Option<u64>,
    pub seconds: Option<u64>,
    pub map_size: u64,
    pub dict_tokens: usize,
}

#[derive(Clone, Debug)]
pub struct Sample {
    pub elapsed: Duration,
    pub execs: u64,
    pub worker_execs: Vec<u64>,
    pub edges: u64,
    pub corpus: u64,
    pub unique_crashes: u64,
    pub raw_crashes: u64,
    pub hangs: u64,
    pub cmplog_entries: u64,
    pub fallbacks: u64,
    pub slow: u64,
    pub buckets: Vec<FaultSnap>,
    pub bucket_overflow: u64,
    pub stop_requested: bool,
    pub halted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Fuzzing,
    Stopping,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    Crashes,
    Events,
    Cores,
}

impl Focus {
    fn next(self) -> Self {
        match self {
            Self::Crashes => Self::Events,
            Self::Events => Self::Cores,
            Self::Cores => Self::Crashes,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Crashes => "crashes",
            Self::Events => "events",
            Self::Cores => "cores",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Cover,
    Corpus,
    Fault,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedLine {
    pub at: Duration,
    pub tone: Tone,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct WorkerSnap {
    pub index: usize,
    pub execs: u64,
    pub exec_per_sec: f64,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct View {
    pub meta: TargetMeta,
    pub elapsed: Duration,
    pub execs: u64,
    pub exec_per_sec: f64,
    pub peak_exec_per_sec: f64,
    pub avg_exec_per_sec: f64,
    pub edges: u64,
    pub density: f64,
    pub edge_gain: f64,
    pub corpus: u64,
    pub found: u64,
    pub hangs: u64,
    pub unique_crashes: u64,
    pub raw_crashes: u64,
    pub cmplog_entries: u64,
    pub fallbacks: u64,
    pub slow: u64,
    pub last_find: Option<Duration>,
    pub progress: Option<f64>,
    pub eta: Option<Duration>,
    pub status: Status,
    pub paused: bool,
    pub detailed: bool,
    pub focus: Focus,
    pub workers: Vec<WorkerSnap>,
    pub balance: Option<f64>,
    pub buckets: Vec<FaultSnap>,
    pub bucket_overflow: u64,
    pub events: Vec<FeedLine>,
    pub exec_history: Vec<u64>,
    pub edge_history: Vec<u64>,
}

#[derive(Clone, Debug)]
struct Ring {
    buf: VecDeque<u64>,
    cap: usize,
}

impl Ring {
    fn new(cap: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(cap.min(8)),
            cap: cap.max(1),
        }
    }

    fn push(&mut self, value: u64) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(value);
    }

    fn to_vec(&self) -> Vec<u64> {
        self.buf.iter().copied().collect()
    }

    fn mean_last(&self, n: usize) -> f64 {
        if self.buf.is_empty() {
            return 0.0;
        }
        let take = n.max(1).min(self.buf.len());
        let sum: u64 = self.buf.iter().rev().take(take).copied().sum();
        sum as f64 / take as f64
    }
}

struct RateState {
    execs: u64,
    rate: f64,
    active: bool,
}

pub struct Dashboard {
    meta: TargetMeta,
    paused: bool,
    detailed: bool,
    focus: Focus,
    exec_rate: Ring,
    edge_curve: Ring,
    edge_gain_ring: Ring,
    live: f64,
    peak: f64,
    edge_gain: f64,
    last_find_at: Option<Duration>,
    seen_faults: HashSet<u64>,
    events: VecDeque<FeedLine>,
    booted: bool,
    stop_logged: bool,
    last_cover_at: Option<Duration>,
    last_corpus_at: Option<Duration>,
    last_rate_at: Option<Duration>,
    last_execs: u64,
    last_edges: u64,
    last_corpus: u64,
    workers: Vec<RateState>,
    sample: Option<Sample>,
}

impl Dashboard {
    pub fn new(meta: TargetMeta) -> Self {
        let cores = meta.cores.max(1);
        Self {
            meta,
            paused: false,
            detailed: false,
            focus: Focus::Crashes,
            exec_rate: Ring::new(HISTORY),
            edge_curve: Ring::new(HISTORY),
            edge_gain_ring: Ring::new(HISTORY),
            live: 0.0,
            peak: 0.0,
            edge_gain: 0.0,
            last_find_at: None,
            seen_faults: HashSet::new(),
            events: VecDeque::new(),
            booted: false,
            stop_logged: false,
            last_cover_at: None,
            last_corpus_at: None,
            last_rate_at: None,
            last_execs: 0,
            last_edges: 0,
            last_corpus: 0,
            workers: (0..cores)
                .map(|_| RateState {
                    execs: 0,
                    rate: 0.0,
                    active: false,
                })
                .collect(),
            sample: None,
        }
    }

    pub fn pause_toggle(&mut self) {
        self.paused = !self.paused;
    }

    pub fn toggle_detail(&mut self) {
        self.detailed = !self.detailed;
    }

    pub fn cycle_focus(&mut self) {
        self.focus = self.focus.next();
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    pub fn ingest(&mut self, sample: &Sample) {
        if !self.booted {
            self.boot(sample);
        }
        self.note_stop(sample);
        self.note_faults(sample);
        self.note_coverage(sample);
        self.note_corpus(sample);
        self.note_rates(sample);
        if sample.edges > self.last_edges || sample.corpus > self.last_corpus {
            self.last_find_at = Some(sample.elapsed);
        }
        self.last_edges = sample.edges;
        self.last_corpus = sample.corpus;
        self.edge_curve.push(sample.edges);
        self.sample = Some(sample.clone());
    }

    pub fn view(&self) -> View {
        let sample = self.sample.as_ref();
        let elapsed = sample.map(|item| item.elapsed).unwrap_or_default();
        let execs = sample.map(|item| item.execs).unwrap_or(0);
        let edges = sample.map(|item| item.edges).unwrap_or(0);
        let corpus = sample.map(|item| item.corpus).unwrap_or(0);
        let avg = if elapsed.as_secs_f64() > 0.0 {
            execs as f64 / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let (progress, eta) = progress_eta(&self.meta, elapsed, execs, self.live);
        let last_find = self.last_find_at.map(|at| elapsed.saturating_sub(at));
        let rates: Vec<f64> = self.workers.iter().map(|worker| worker.rate).collect();
        View {
            meta: self.meta.clone(),
            elapsed,
            execs,
            exec_per_sec: self.live,
            peak_exec_per_sec: self.peak,
            avg_exec_per_sec: avg,
            edges,
            density: density(edges, self.meta.map_size),
            edge_gain: self.edge_gain,
            corpus,
            found: corpus.saturating_sub(self.meta.seeds),
            hangs: sample.map(|item| item.hangs).unwrap_or(0),
            unique_crashes: sample.map(|item| item.unique_crashes).unwrap_or(0),
            raw_crashes: sample.map(|item| item.raw_crashes).unwrap_or(0),
            cmplog_entries: sample.map(|item| item.cmplog_entries).unwrap_or(0),
            fallbacks: sample.map(|item| item.fallbacks).unwrap_or(0),
            slow: sample.map(|item| item.slow).unwrap_or(0),
            last_find,
            progress,
            eta,
            status: status_of(sample),
            paused: self.paused,
            detailed: self.detailed,
            focus: self.focus,
            workers: self
                .workers
                .iter()
                .enumerate()
                .map(|(index, worker)| WorkerSnap {
                    index,
                    execs: worker.execs,
                    exec_per_sec: worker.rate,
                    active: worker.active,
                })
                .collect(),
            balance: balance(&rates),
            buckets: sample.map(|item| item.buckets.clone()).unwrap_or_default(),
            bucket_overflow: sample.map(|item| item.bucket_overflow).unwrap_or(0),
            events: self.events.iter().cloned().collect(),
            exec_history: self.exec_rate.to_vec(),
            edge_history: self.edge_curve.to_vec(),
        }
    }

    fn boot(&mut self, sample: &Sample) {
        self.booted = true;
        self.last_edges = sample.edges;
        self.last_corpus = sample.corpus;
        self.last_execs = sample.execs;
        self.last_rate_at = Some(sample.elapsed);
        if sample.edges > 0 || sample.corpus > self.meta.seeds {
            self.last_find_at = Some(sample.elapsed);
        }
        for (slot, execs) in self.workers.iter_mut().zip(&sample.worker_execs) {
            slot.execs = *execs;
        }
        let alias = if self.meta.flash_alias { "on" } else { "off" };
        let cmplog = if self.meta.cmplog { "on" } else { "off" };
        let status = if self.meta.boot_status.is_empty() {
            String::new()
        } else {
            format!("  {}", self.meta.boot_status)
        };
        self.push(
            sample.elapsed,
            Tone::Info,
            format!(
                "checkpoint pc {:08x}  boot {:.1}ms  {} insns  fb {}  slow {}  alias {alias}  {}  cmplog {cmplog}{status}",
                self.meta.checkpoint_pc,
                self.meta.boot_ms,
                fmt_count(self.meta.boot_instructions),
                self.meta.boot_fallbacks,
                self.meta.boot_slow,
                self.meta.protocol,
            ),
        );
    }

    fn note_stop(&mut self, sample: &Sample) {
        if sample.halted && !self.stop_logged {
            self.push(sample.elapsed, Tone::Info, "campaign done".to_string());
            self.stop_logged = true;
        } else if sample.stop_requested && !self.stop_logged {
            self.push(sample.elapsed, Tone::Info, "stop requested".to_string());
            self.stop_logged = true;
        }
    }

    fn note_faults(&mut self, sample: &Sample) {
        for bucket in &sample.buckets {
            let key = sig_key(&bucket.kind, bucket.pc, bucket.lr);
            if self.seen_faults.insert(key) {
                self.push(
                    sample.elapsed,
                    Tone::Fault,
                    format!(
                        "FAULT {}  pc {:08x}  lr {:08x}  {} bytes",
                        bucket.kind, bucket.pc, bucket.lr, bucket.smallest
                    ),
                );
            }
        }
    }

    fn note_coverage(&mut self, sample: &Sample) {
        let gain = sample.edges.saturating_sub(self.last_edges);
        if gain == 0 || !self.booted {
            return;
        }
        let since = self
            .last_cover_at
            .map(|at| sample.elapsed.saturating_sub(at));
        let due = gain >= 32
            || since
                .map(|age| age >= Duration::from_secs(1))
                .unwrap_or(true);
        if due && gain >= 8 {
            self.push(
                sample.elapsed,
                Tone::Cover,
                format!("edges {}  +{}", fmt_count(sample.edges), fmt_count(gain)),
            );
            self.last_cover_at = Some(sample.elapsed);
        }
    }

    fn note_corpus(&mut self, sample: &Sample) {
        let gain = sample.corpus.saturating_sub(self.last_corpus);
        if gain == 0 {
            return;
        }
        let since = self
            .last_corpus_at
            .map(|at| sample.elapsed.saturating_sub(at));
        let due = gain >= 8
            || since
                .map(|age| age >= Duration::from_secs(1))
                .unwrap_or(true);
        if due {
            self.push(
                sample.elapsed,
                Tone::Corpus,
                format!("corpus {}  +{gain}", sample.corpus),
            );
            self.last_corpus_at = Some(sample.elapsed);
        }
    }

    fn note_rates(&mut self, sample: &Sample) {
        let Some(prev_at) = self.last_rate_at else {
            self.last_rate_at = Some(sample.elapsed);
            self.last_execs = sample.execs;
            return;
        };
        let dt = sample.elapsed.saturating_sub(prev_at);
        if dt < Duration::from_millis(50) {
            return;
        }
        let secs = dt.as_secs_f64().max(0.000_001);
        let instant = sample.execs.saturating_sub(self.last_execs) as f64 / secs;
        self.exec_rate.push(instant.round().max(0.0) as u64);
        self.live = self.exec_rate.mean_last(SMOOTH);
        if self.live > self.peak {
            self.peak = self.live;
        }
        let gained = sample.edges.saturating_sub(self.last_edges) as f64 / secs;
        self.edge_gain_ring.push(gained.round().max(0.0) as u64);
        self.edge_gain = self.edge_gain_ring.mean_last(SMOOTH);
        for (index, slot) in self.workers.iter_mut().enumerate() {
            let execs = sample
                .worker_execs
                .get(index)
                .copied()
                .unwrap_or(slot.execs);
            let delta = execs.saturating_sub(slot.execs);
            slot.rate = delta as f64 / secs;
            slot.active = delta > 0;
            slot.execs = execs;
        }
        self.last_execs = sample.execs;
        self.last_rate_at = Some(sample.elapsed);
    }

    fn push(&mut self, at: Duration, tone: Tone, text: String) {
        if self.events.len() == EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(FeedLine { at, tone, text });
    }
}

fn status_of(sample: Option<&Sample>) -> Status {
    match sample {
        Some(sample) if sample.halted => Status::Done,
        Some(sample) if sample.stop_requested => Status::Stopping,
        _ => Status::Fuzzing,
    }
}

fn progress_eta(
    meta: &TargetMeta,
    elapsed: Duration,
    execs: u64,
    rate: f64,
) -> (Option<f64>, Option<Duration>) {
    if meta.seconds.is_none() && meta.iters.is_none() {
        return (None, None);
    }
    let mut frac: f64 = 0.0;
    let mut eta: Option<Duration> = None;
    if let Some(seconds) = meta.seconds {
        let budget = seconds as f64;
        if budget > 0.0 {
            frac = frac.max(elapsed.as_secs_f64() / budget);
            let left = (budget - elapsed.as_secs_f64()).max(0.0);
            eta = Some(Duration::from_secs_f64(left));
        }
    }
    if let Some(iters) = meta.iters {
        if iters > 0 {
            frac = frac.max(execs as f64 / iters as f64);
            if rate > 1.0 {
                let left = iters.saturating_sub(execs) as f64 / rate;
                let guess = Duration::from_secs_f64(left);
                eta = Some(match eta {
                    Some(other) => other.min(guess),
                    None => guess,
                });
            }
        }
    }
    (Some(frac.clamp(0.0, 1.0)), eta)
}

fn balance(rates: &[f64]) -> Option<f64> {
    if rates.len() < 2 {
        return Some(1.0);
    }
    let max = rates.iter().copied().fold(0.0_f64, f64::max);
    if max < 1.0 {
        return None;
    }
    let min = rates.iter().copied().fold(max, f64::min);
    Some((min / max).clamp(0.0, 1.0))
}

pub fn density(edges: u64, map_size: u64) -> f64 {
    if map_size == 0 {
        0.0
    } else {
        edges as f64 / map_size as f64 * 100.0
    }
}

pub fn fmt_count(n: u64) -> String {
    if n < 1_000 {
        return format!("{n}");
    }
    let (unit, suffix) = if n >= 1_000_000_000 {
        (1_000_000_000.0, "G")
    } else if n >= 1_000_000 {
        (1_000_000.0, "M")
    } else {
        (1_000.0, "k")
    };
    let value = n as f64 / unit;
    if value >= 99.95 {
        format!("{value:.0}{suffix}")
    } else if value >= 9.995 {
        format!("{value:.1}{suffix}")
    } else {
        format!("{value:.2}{suffix}")
    }
}

pub fn fmt_rate(value: f64) -> String {
    if !value.is_finite() || value <= 0.0 {
        "0".to_string()
    } else {
        fmt_count(value.round() as u64)
    }
}

pub fn fmt_clock(duration: Duration) -> String {
    let total = duration.as_secs();
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

pub fn fmt_age(duration: Duration) -> String {
    if duration.as_secs() >= 3600 {
        fmt_clock(duration)
    } else if duration.as_secs() >= 60 {
        format!(
            "{}m{:02}s",
            duration.as_secs() / 60,
            duration.as_secs() % 60
        )
    } else if duration.as_millis() >= 10_000 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{:.1}s", duration.as_secs_f64())
    }
}

pub fn mutator_label(protocol: &str, framing: bool, cmplog: bool) -> String {
    if framing {
        format!("{protocol} repair")
    } else if cmplog {
        "i2s+havoc".to_string()
    } else {
        "havoc".to_string()
    }
}

pub fn protocol_badge(protocol: &str) -> String {
    match protocol {
        "fx3u" => "FX3U".to_string(),
        "modbus-rtu" => "MODBUS".to_string(),
        "none" => "NONE".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> TargetMeta {
        TargetMeta {
            firmware: "gate.bin".into(),
            machine: "fx3u-bench".into(),
            chip: "stm32f103".into(),
            checkpoint_pc: 0x0800_1000,
            boot_ms: 12.5,
            boot_instructions: 1_024,
            boot_fallbacks: 3,
            boot_slow: 1,
            boot_status: "idle".into(),
            flash_alias: true,
            protocol: "fx3u".into(),
            cmplog: true,
            framing: true,
            keep_duplicates: true,
            cores: 4,
            seeds: 4,
            iters: Some(10_000),
            seconds: Some(100),
            map_size: 65_536,
            dict_tokens: 0,
        }
    }

    fn at(secs: u64, execs: u64, edges: u64, corpus: u64) -> Sample {
        Sample {
            elapsed: Duration::from_secs(secs),
            execs,
            worker_execs: vec![execs / 2, execs / 2, 0, 0],
            edges,
            corpus,
            unique_crashes: 0,
            raw_crashes: 0,
            hangs: 0,
            cmplog_entries: execs,
            fallbacks: 2,
            slow: 1,
            buckets: Vec::new(),
            bucket_overflow: 0,
            stop_requested: false,
            halted: false,
        }
    }

    #[test]
    fn ring_keeps_the_newest_window_in_order() {
        let mut ring = Ring::new(4);
        for value in 1..=6 {
            ring.push(value);
        }
        assert_eq!(ring.to_vec(), vec![3, 4, 5, 6]);
        assert!((ring.mean_last(2) - 5.5).abs() < 0.01);
    }

    #[test]
    fn rates_peak_average_and_edge_gain_follow_the_samples() {
        let mut dash = Dashboard::new(meta());
        dash.ingest(&at(0, 0, 100, 4));
        dash.ingest(&at(1, 1_000, 140, 6));
        let view = dash.view();
        assert!(
            (view.exec_per_sec - 1_000.0).abs() < 1.0,
            "{}",
            view.exec_per_sec
        );
        assert!((view.peak_exec_per_sec - 1_000.0).abs() < 1.0);
        assert!((view.avg_exec_per_sec - 1_000.0).abs() < 1.0);
        assert!((view.edge_gain - 40.0).abs() < 1.0, "{}", view.edge_gain);
        assert_eq!(view.found, 2);
        assert!((view.density - density(140, 65_536)).abs() < 0.0001);
        assert_eq!(view.exec_history, vec![1_000]);
        assert_eq!(view.edge_history.len(), 2);
        assert_eq!(view.last_find, Some(Duration::from_secs(0)));
        assert_eq!(view.workers.len(), 4);
        assert!(view.workers[0].active);
        assert!(!view.workers[2].active);
        assert!(view.balance.unwrap() < 0.1);

        dash.ingest(&at(4, 1_000, 140, 6));
        let stalled = dash.view();
        assert!(stalled.exec_per_sec < view.exec_per_sec);
        assert!((stalled.peak_exec_per_sec - 1_000.0).abs() < 1.0);
        assert_eq!(stalled.last_find, Some(Duration::from_secs(3)));
        assert_eq!(stalled.exec_history.len(), 2);
    }

    #[test]
    fn short_intervals_do_not_spike_the_rate() {
        let mut dash = Dashboard::new(meta());
        dash.ingest(&at(1, 0, 0, 4));
        let mut twitch = at(1, 50_000, 0, 4);
        twitch.elapsed = Duration::from_millis(1_020);
        dash.ingest(&twitch);
        let view = dash.view();
        assert_eq!(
            view.exec_per_sec, 0.0,
            "sub-50ms sample must not set a rate"
        );
        assert_eq!(view.execs, 50_000);
    }

    #[test]
    fn progress_uses_whichever_budget_is_closer() {
        let mut dash = Dashboard::new(meta());
        let mut sample = at(50, 2_500, 10, 4);
        sample.worker_execs = vec![2_500, 0, 0, 0];
        dash.ingest(&at(0, 0, 0, 4));
        dash.ingest(&sample);
        let view = dash.view();
        let frac = view.progress.expect("budget");
        assert!((frac - 0.5).abs() < 0.02, "{frac}");
        let eta = view.eta.expect("eta");
        assert!(eta <= Duration::from_secs(50), "{eta:?}");
        assert!(eta >= Duration::from_secs(2), "{eta:?}");
    }

    #[test]
    fn events_cover_boot_coverage_corpus_and_one_crash_each() {
        let mut dash = Dashboard::new(meta());
        dash.ingest(&at(0, 0, 0, 4));
        assert_eq!(dash.view().events.len(), 1);
        assert!(dash.view().events[0]
            .text
            .contains("checkpoint pc 08001000"));
        assert!(dash.view().events[0].text.contains("alias on"));
        assert!(dash.view().events[0].text.contains("fx3u"));

        let mut grown = at(2, 100, 80, 9);
        grown.unique_crashes = 1;
        grown.buckets.push(FaultSnap {
            kind: "bkpt".into(),
            pc: 0x0800_1234,
            lr: 0x0800_0040,
            hits: 1,
            smallest: 8,
            first_seen: Duration::from_secs(2),
        });
        dash.ingest(&grown);
        let texts: Vec<_> = dash
            .view()
            .events
            .iter()
            .map(|ev| ev.text.clone())
            .collect();
        assert!(texts
            .iter()
            .any(|text| text.contains("edges") && text.contains("+80")));
        assert!(texts.iter().any(|text| text.contains("corpus 9")));
        assert!(texts
            .iter()
            .any(|text| text.contains("FAULT bkpt") && text.contains("08001234")));

        grown.elapsed = Duration::from_millis(2_200);
        grown.buckets[0].hits = 4;
        grown.edges = 84;
        dash.ingest(&grown);
        let again = dash.view().events.len();
        assert_eq!(
            again,
            texts.len(),
            "a 4-edge step and a repeat fault stay quiet: {:?}",
            dash.view().events
        );
    }

    #[test]
    fn history_ring_on_the_dashboard_is_capped() {
        let mut dash = Dashboard::new(meta());
        dash.ingest(&at(0, 0, 0, 4));
        for step in 1..=(HISTORY as u64 + 5) {
            dash.ingest(&at(step, step * 10, step, 4));
        }
        let view = dash.view();
        assert_eq!(view.exec_history.len(), HISTORY);
        assert_eq!(view.edge_history.len(), HISTORY);
        assert_eq!(*view.edge_history.last().unwrap(), HISTORY as u64 + 5);
    }

    #[test]
    fn count_format_stays_short() {
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(1_500), "1.50k");
        assert_eq!(fmt_count(15_000), "15.0k");
        assert_eq!(fmt_count(250_000), "250k");
        assert_eq!(fmt_count(2_500_000), "2.50M");
        assert_eq!(fmt_clock(Duration::from_secs(3_665)), "01:01:05");
        assert_eq!(mutator_label("fx3u", true, true), "fx3u repair");
        assert_eq!(protocol_badge("modbus-rtu"), "MODBUS");
    }
}
