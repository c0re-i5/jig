/* SPDX-License-Identifier: MIT */
//! LibAFL havoc loop over a YAML-booted checkpoint.
//!
//! One worker is an in-process fuzzer. `--cores N` forks N processes that share
//! `<out>/corpus` and a private counter page. There is no broker port and no
//! raised `ulimit`. `SIGINT` and `SIGTERM` ask every worker to stop.
//!
//! With CmpLog, each scheduled input is replayed once under a Thumb code hook
//! ([`crate::campaign::Campaign::exec_traced`]). That hook is removed before
//! havoc and before input-to-state executions, so the fast path stays on the
//! block hook.
//!
//! `--protocol fx3u` or `modbus-rtu` adds a framing stage and, on most havoc
//! and input-to-state mutations, rewrites the frame trailer. `--protocol none`
//! leaves those mutations raw.
//!
//! `--tui` draws a bench dashboard on the coordinator thread. Workers only
//! bump shared atomics; a fault records its bucket off the hot path.

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libafl::corpus::{Corpus, CorpusId, InMemoryCorpus, Testcase};
use libafl::events::SimpleEventManager;
use libafl::executors::inprocess::InProcessExecutor;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasTargetBytes, Input};
use libafl::monitors::SimpleMonitor;
use libafl::mutators::havoc_mutations;
use libafl::mutators::scheduled::HavocScheduledMutator;
use libafl::mutators::{tokens_mutations, I2SRandReplace, Tokens};
use libafl::observers::{StdCmpObserver, StdMapObserver};
use libafl::schedulers::QueueScheduler;
use libafl::stages::{StdMutationalStage, TracingStage};
use libafl::state::{HasCorpus, StdState};
use libafl::Evaluator;
use libafl::HasMetadata;
use libafl_bolts::ownedref::OwnedRefMut;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::{tuple_list, Merge};
use libafl_bolts::AsSlice;

use crate::campaign::Campaign;
use crate::cmplog::{ThumbCmpMap, TraceExecutor};
use crate::config::MachineConfig;
use crate::fault::{claim_crash, count_prefixed};
use crate::protocol::{
    protocol_from_config, resolve_protocol, ProtocolMode, ProtocolMutator, RepairingMutator,
};
use crate::tui::{FaultTable, Sample, TargetMeta, MAX_CORES};
use crate::MAP_SIZE;

static STOP: AtomicBool = AtomicBool::new(false);
static SUPPRESS_STATS: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop(_sig: i32) {
    STOP.store(true, Ordering::Relaxed);
}

fn arm_signals() {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_stop as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

#[derive(Clone, Debug)]
pub struct FuzzSummary {
    pub execs: u64,
    pub exec_per_sec: f64,
    pub corpus: usize,
    pub coverage: usize,
    /// Distinct fault signatures (`kind|pc|lr`), including buckets already on disk.
    pub crashes: u64,
    /// Crash inputs saved this campaign. Equals `crashes` unless `--keep-duplicates`.
    pub raw_crashes: u64,
    pub hangs: u64,
    pub seconds: f64,
    pub cmplog: bool,
    /// Comparisons recorded across tracing passes. Zero when CmpLog is off.
    pub cmplog_entries: u64,
    /// Resolved framing mode. Never [`ProtocolMode::Auto`].
    pub protocol: ProtocolMode,
}

pub struct FuzzOptions {
    pub iters: Option<u64>,
    pub seconds: Option<u64>,
    pub cores: usize,
    pub stats_every: Duration,
    /// Trace Thumb compares and run input-to-state before havoc.
    pub cmplog: bool,
    /// Requested framing mode. [`ProtocolMode::Auto`] inspects yaml and seeds.
    pub protocol: ProtocolMode,
    /// Image used to boot workers other than the one already running.
    pub reboot: Option<(MachineConfig, Vec<u8>)>,
    /// Write every distinct crashing input, not one file per fault signature.
    pub keep_duplicates: bool,
    /// Draw the bench dashboard instead of periodic stats lines.
    pub tui: bool,
    pub firmware_name: String,
    pub machine_name: String,
    pub chip_name: String,
    pub flash_alias: bool,
    /// Dictionary tokens registered on each worker. Empty leaves havoc unchanged
    /// apart from the token mutators, which skip when no tokens are present.
    pub tokens: Vec<Vec<u8>>,
}

impl FuzzOptions {
    pub fn single(iters: Option<u64>, seconds: Option<u64>) -> Self {
        Self {
            iters,
            seconds,
            cores: 1,
            stats_every: Duration::from_secs(2),
            cmplog: true,
            protocol: ProtocolMode::Auto,
            reboot: None,
            keep_duplicates: false,
            tui: false,
            firmware_name: String::new(),
            machine_name: String::new(),
            chip_name: String::new(),
            flash_alias: false,
            tokens: Vec::new(),
        }
    }
}

/// Counters and the merged edge map. One anonymous page, visible to every
/// forked worker. LibAFL's in-process crash handler is process-global, so
/// workers are processes rather than threads.
const SYNC_INTERVAL: Duration = Duration::from_millis(500);
const SYNC_BATCH: usize = 8;

struct SharedMem {
    execs: AtomicU64,
    corpus_gen: AtomicU64,
    crashes: AtomicU64,
    raw_crashes: AtomicU64,
    hangs: AtomicU64,
    halt: AtomicU64,
    lock: AtomicU64,
    cmplog_entries: AtomicU64,
    edges: AtomicU64,
    fallbacks: AtomicU64,
    slow: AtomicU64,
    worker_execs: [AtomicU64; MAX_CORES],
    faults: FaultTable,
    map: [u8; MAP_SIZE],
}

struct Shared {
    limit: u64,
    deadline: Option<Instant>,
    started: Instant,
    counts: *mut SharedMem,
    corpus_dir: PathBuf,
    crashes_dir: PathBuf,
    hangs_dir: PathBuf,
    keep_duplicates: bool,
    last_print: Mutex<Option<Instant>>,
    stats_every: Duration,
    cmplog: bool,
    protocol: ProtocolMode,
    tokens: Vec<Vec<u8>>,
}

fn map_counts() -> Result<*mut SharedMem, String> {
    let bytes = std::mem::size_of::<SharedMem>();
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(format!("mmap: {}", std::io::Error::last_os_error()));
    }
    // Anonymous mmap is already zero. Zero is a valid atomic and an empty
    // fault table, including the edge map.
    unsafe {
        std::ptr::write_bytes(ptr.cast::<u8>(), 0, bytes);
    }
    Ok(ptr.cast())
}

pub fn run(
    mut campaign: Campaign,
    seeds: &[Vec<u8>],
    out: &Path,
    opts: &FuzzOptions,
) -> Result<FuzzSummary, String> {
    if opts.cores == 0 {
        return Err("--cores must be at least 1".to_string());
    }
    arm_signals();
    STOP.store(false, Ordering::Relaxed);
    SUPPRESS_STATS.store(false, Ordering::Relaxed);
    let corpus_dir = out.join("corpus");
    let crashes_dir = out.join("crashes");
    let hangs_dir = out.join("hangs");
    for dir in [&corpus_dir, &crashes_dir, &hangs_dir] {
        fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    }
    let mut inputs = seeds.to_vec();
    extend_unique(&mut inputs, load_disk(&corpus_dir)?);
    if inputs.is_empty() {
        return Err("fuzz needs at least one seed".to_string());
    }
    for seed in &inputs {
        let _ = write_corpus_file(&corpus_dir, seed);
    }
    let yaml = opts
        .reboot
        .as_ref()
        .map(|(config, _)| protocol_from_config(config))
        .unwrap_or(ProtocolMode::Auto);
    let protocol = resolve_protocol(opts.protocol, yaml, &inputs);
    println!("protocol: {}", protocol.as_str());
    println!("cmplog: {}", if opts.cmplog { "on" } else { "off" });
    println!("dict_tokens: {}", opts.tokens.len());
    let started = Instant::now();
    let limit = opts
        .iters
        .unwrap_or(if opts.seconds.is_some() { u64::MAX } else { 8 });
    let counts = map_counts()?;
    let unique = count_prefixed(&crashes_dir, "sig-");
    let raw = unique + count_prefixed(&crashes_dir, "raw-");
    page(counts).crashes().store(unique, Ordering::Relaxed);
    page(counts).raw_crashes().store(raw, Ordering::Relaxed);
    let deadline = opts.seconds.map(|secs| started + Duration::from_secs(secs));
    campaign.set_campaign_deadline(deadline);
    let shared = Shared {
        limit,
        deadline,
        started,
        counts,
        corpus_dir,
        crashes_dir,
        hangs_dir,
        keep_duplicates: opts.keep_duplicates,
        last_print: Mutex::new(None),
        stats_every: opts.stats_every,
        cmplog: opts.cmplog,
        protocol,
        tokens: opts.tokens.clone(),
    };
    // Flush stdio before forking so buffered parent output is not duplicated
    // in children. Every child inherits the already-booted Campaign (snapshot
    // and warm TCG translation cache) via copy-on-write memory.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let mut pids = Vec::new();
    for id in 1..opts.cores {
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            page(shared.counts).halt().store(1, Ordering::Relaxed);
            let _ = reap(&pids);
            unsafe { libc::munmap(counts.cast(), std::mem::size_of::<SharedMem>()) };
            return Err(format!("fork: {}", std::io::Error::last_os_error()));
        }
        if pid == 0 {
            arm_signals();
            crate::affinity::pin_worker(id);
            campaign.set_campaign_deadline(shared.deadline);
            let code = match worker(id as u64, &mut campaign, &inputs, &shared) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("jig-libafl: worker {id}: {err}");
                    1
                }
            };
            // Terminate directly via _exit so CoW pages are reclaimed by the OS
            // without running parent destructors or flushing shared buffers.
            std::mem::forget(campaign);
            unsafe { libc::_exit(code) };
        }
        pids.push(pid);
    }
    if opts.cores > 1 {
        crate::affinity::pin_worker(0);
    }
    let meta = target_meta(&campaign, opts, inputs.len() as u64, protocol);
    let use_tui = match tui_session(opts.tui) {
        TuiMode::Off => None,
        TuiMode::On(guard) => Some(guard),
    };
    let (main_result, child_errors) = if use_tui.is_some() {
        let note = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let report = std::sync::Arc::clone(&note);
        let corpus = shared.corpus_dir.clone();
        let started = shared.started;
        let tracked = opts.cores.min(MAX_CORES);
        let addr = counts as usize;
        let joined = std::thread::scope(|scope| {
            scope.spawn(move || {
                let poll = || sample_live(addr as *mut SharedMem, &corpus, started, tracked);
                if let Err(err) = crate::tui::session(&meta, poll, || {
                    STOP.store(true, Ordering::Relaxed);
                }) {
                    STOP.store(true, Ordering::Relaxed);
                    if let Ok(mut slot) = report.lock() {
                        *slot = Some(err.to_string());
                    }
                }
            });
            let main_result = worker(0, &mut campaign, &inputs, &shared);
            page(counts).halt().store(1, Ordering::Relaxed);
            let child_errors = reap(&pids);
            (main_result, child_errors)
        });
        drop(use_tui);
        if let Some(err) = note.lock().ok().and_then(|slot| slot.clone()) {
            eprintln!("jig-libafl: {err}");
        }
        joined
    } else {
        let main_result = worker(0, &mut campaign, &inputs, &shared);
        page(counts).halt().store(1, Ordering::Relaxed);
        let child_errors = reap(&pids);
        (main_result, child_errors)
    };
    let elapsed = started.elapsed().as_secs_f64().max(0.000_001);
    let counts_page = page(counts);
    let (execs, crashes, raw_crashes, hangs, coverage, cmplog_entries) = (
        counts_page.execs().load(Ordering::Relaxed),
        counts_page.crashes().load(Ordering::Relaxed),
        counts_page.raw_crashes().load(Ordering::Relaxed),
        counts_page.hangs().load(Ordering::Relaxed),
        edge_count(counts_page.map()),
        counts_page.cmplog_entries().load(Ordering::Relaxed),
    );
    if !SUPPRESS_STATS.load(Ordering::Relaxed) {
        print_status(&shared, coverage);
    }
    SUPPRESS_STATS.store(false, Ordering::Relaxed);
    unsafe { libc::munmap(counts.cast(), std::mem::size_of::<SharedMem>()) };
    main_result?;
    if let Some(err) = child_errors.into_iter().next() {
        return Err(err);
    }
    Ok(FuzzSummary {
        execs,
        exec_per_sec: execs as f64 / elapsed,
        corpus: count_inputs(&shared.corpus_dir),
        coverage,
        crashes,
        raw_crashes,
        hangs,
        seconds: elapsed,
        cmplog: opts.cmplog,
        cmplog_entries,
        protocol,
    })
}

fn reap(pids: &[i32]) -> Vec<String> {
    let mut errors = Vec::new();
    for pid in pids {
        let mut status = 0i32;
        let started = Instant::now();
        loop {
            let waited = unsafe { libc::waitpid(*pid, &mut status, libc::WNOHANG) };
            if waited == *pid {
                break;
            }
            if waited < 0 {
                errors.push(format!(
                    "waitpid {pid}: {}",
                    std::io::Error::last_os_error()
                ));
                break;
            }
            if STOP.load(Ordering::Relaxed) && started.elapsed() > Duration::from_millis(250) {
                unsafe { libc::kill(*pid, libc::SIGTERM) };
            }
            if started.elapsed() > Duration::from_secs(2) {
                unsafe { libc::kill(*pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
            continue;
        }
        if status == 0 {
            continue;
        }
        errors.push(format!("worker pid {pid} stopped ({status})"));
    }
    errors
}

fn worker(
    id: u64,
    campaign: &mut Campaign,
    seeds: &[Vec<u8>],
    shared: &Shared,
) -> Result<(), String> {
    let edges = campaign.edge_ptr();
    let mut cumulative = vec![0u8; MAP_SIZE];
    let cumulative_ptr = cumulative.as_mut_ptr();
    let local_dirty = Cell::new(false);
    let global_new = RefCell::new(HashSet::<u64>::new());
    let observer = unsafe { StdMapObserver::from_mut_ptr("edges", edges, MAP_SIZE) };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();
    // Local corpus stays in memory; <out>/corpus only receives inputs that
    // advance the global shared edge map.
    let mut state = StdState::new(
        StdRand::with_seed(1 + id),
        InMemoryCorpus::new(),
        InMemoryCorpus::new(),
        &mut feedback,
        &mut objective,
    )
    .map_err(|err| err.to_string())?;
    if !shared.tokens.is_empty() {
        let mut tokens = Tokens::new();
        for token in &shared.tokens {
            tokens.add_token(token);
        }
        state.add_metadata(tokens);
    }
    let mut mgr = SimpleEventManager::new(SimpleMonitor::new(|line| {
        if std::env::var_os("JIG_LIBAFL_VERBOSE").is_some() {
            println!("{line}");
        }
    }));
    let scheduler = QueueScheduler::new();
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
    let mut cmp_map = ThumbCmpMap::new();
    let ctx = ExecCtx {
        id: usize::try_from(id).unwrap_or(MAX_CORES),
        started: shared.started,
        campaign,
        edges,
        cumulative: cumulative_ptr,
        dirty: &local_dirty as *const Cell<bool>,
        global_new: &global_new as *const RefCell<HashSet<u64>>,
        counts: shared.counts,
        deadline: shared.deadline,
        hangs: shared.hangs_dir.clone(),
        crashes: shared.crashes_dir.clone(),
        keep_duplicates: shared.keep_duplicates,
        hangs_seen: Mutex::new(HashSet::new()),
        cmp_map: &mut cmp_map,
    };
    let watch_done = std::sync::Arc::new(AtomicBool::new(false));
    let watch_flag = std::sync::Arc::clone(&watch_done);
    let watch_uc = campaign.unicorn_handle();
    let watch_counts = shared.counts as usize;
    let watch_deadline = shared.deadline;
    let watchdog = std::thread::spawn(move || {
        while !watch_flag.load(Ordering::Relaxed) {
            let halt = unsafe { (*(watch_counts as *mut SharedMem)).halt.load(Ordering::Relaxed) };
            let expired = watch_deadline
                .map(|limit| Instant::now() >= limit)
                .unwrap_or(false);
            if STOP.load(Ordering::Relaxed) || halt != 0 || expired {
                unsafe {
                    crate::unicorn_ffi::uc_emu_stop(watch_uc as *mut _);
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    struct WatchGuard {
        done: std::sync::Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for WatchGuard {
        fn drop(&mut self) {
            self.done.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
    let _watch = WatchGuard {
        done: watch_done,
        handle: Some(watchdog),
    };
    let mut harness = |input: &BytesInput| ctx.run(input, false);
    let mut executor = InProcessExecutor::new(
        &mut harness,
        tuple_list!(observer),
        &mut fuzzer,
        &mut state,
        &mut mgr,
    )
    .map_err(|err| err.to_string())?;
    for seed in seeds {
        if should_stop(shared) {
            break;
        }
        eval_seed(&mut fuzzer, &mut state, &mut executor, &mut mgr, seed)?;
    }
    let _ = merge_map(shared, &cumulative);
    local_dirty.set(false);
    let mut seen = HashSet::new();
    snapshot_names(&shared.corpus_dir, &mut seen);
    let mut sync = SyncState::new(page(shared.counts).corpus_gen().load(Ordering::Acquire));
    if shared.cmplog {
        // The map outlives this stage. The observer and the harness share it,
        // and only one of them touches it at a time.
        let cmp_ptr = ctx.cmp_map;
        let cmp_observer =
            unsafe { StdCmpObserver::new("cmplog", OwnedRefMut::from_mut_ptr(cmp_ptr), true) };
        let mut trace_harness = |input: &BytesInput| ctx.run(input, true);
        let tracer = TraceExecutor::new(&mut trace_harness, tuple_list!(cmp_observer));
        if shared.protocol.framing() {
            let protocol = shared.protocol;
            let mut stages = tuple_list!(
                TracingStage::new(tracer),
                StdMutationalStage::new(RepairingMutator::new(I2SRandReplace::new(), protocol)),
                StdMutationalStage::new(RepairingMutator::new(
                    HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations())),
                    protocol,
                )),
                StdMutationalStage::new(ProtocolMutator::new(protocol)),
            );
            Round {
                id,
                fuzzer: &mut fuzzer,
                executor: &mut executor,
                state: &mut state,
                mgr: &mut mgr,
                shared,
                cumulative: &cumulative,
                local_dirty: &local_dirty,
                global_new: &global_new,
                seen: &mut seen,
                sync: &mut sync,
            }
            .run(&mut stages)?;
        } else {
            let mut stages = tuple_list!(
                TracingStage::new(tracer),
                StdMutationalStage::new(I2SRandReplace::new()),
                StdMutationalStage::new(HavocScheduledMutator::new(
                    havoc_mutations().merge(tokens_mutations()),
                ))
            );
            Round {
                id,
                fuzzer: &mut fuzzer,
                executor: &mut executor,
                state: &mut state,
                mgr: &mut mgr,
                shared,
                cumulative: &cumulative,
                local_dirty: &local_dirty,
                global_new: &global_new,
                seen: &mut seen,
                sync: &mut sync,
            }
            .run(&mut stages)?;
        }
    } else if shared.protocol.framing() {
        let protocol = shared.protocol;
        let mut stages = tuple_list!(
            StdMutationalStage::new(RepairingMutator::new(
                HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations())),
                protocol,
            )),
            StdMutationalStage::new(ProtocolMutator::new(protocol)),
        );
        Round {
            id,
            fuzzer: &mut fuzzer,
            executor: &mut executor,
            state: &mut state,
            mgr: &mut mgr,
            shared,
            cumulative: &cumulative,
            local_dirty: &local_dirty,
            global_new: &global_new,
            seen: &mut seen,
            sync: &mut sync,
        }
        .run(&mut stages)?;
    } else {
        let mut stages = tuple_list!(StdMutationalStage::new(HavocScheduledMutator::new(
            havoc_mutations().merge(tokens_mutations()),
        )));
        Round {
            id,
            fuzzer: &mut fuzzer,
            executor: &mut executor,
            state: &mut state,
            mgr: &mut mgr,
            shared,
            cumulative: &cumulative,
            local_dirty: &local_dirty,
            global_new: &global_new,
            seen: &mut seen,
            sync: &mut sync,
        }
        .run(&mut stages)?;
    }
    merge_map(shared, &cumulative);
    Ok(())
}

struct ExecCtx {
    id: usize,
    started: Instant,
    campaign: *mut Campaign,
    edges: *mut u8,
    cumulative: *mut u8,
    dirty: *const Cell<bool>,
    global_new: *const RefCell<HashSet<u64>>,
    counts: *mut SharedMem,
    deadline: Option<Instant>,
    hangs: PathBuf,
    crashes: PathBuf,
    keep_duplicates: bool,
    hangs_seen: Mutex<HashSet<u64>>,
    cmp_map: *mut ThumbCmpMap,
}

impl ExecCtx {
    fn run(&self, input: &BytesInput, trace: bool) -> libafl::executors::ExitKind {
        let bytes = input.target_bytes();
        let slice = bytes.as_slice();
        let campaign = unsafe { &mut *self.campaign };
        let counts = page(self.counts);
        if STOP.load(Ordering::Relaxed)
            || counts.halt().load(Ordering::Relaxed) != 0
            || self
                .deadline
                .map(|limit| Instant::now() >= limit)
                .unwrap_or(false)
        {
            return libafl::executors::ExitKind::Ok;
        }
        let (report, logged) = if trace {
            campaign.exec_traced(slice).expect("traced exec")
        } else {
            (campaign.exec_one(slice).expect("exec"), Vec::new())
        };
        if trace {
            unsafe { (*self.cmp_map).replace(&logged) };
            counts
                .cmplog_entries()
                .fetch_add(logged.len() as u64, Ordering::Relaxed);
        }
        counts.add_exec(self.id);
        counts
            .fallbacks()
            .fetch_add(report.fallbacks, Ordering::Relaxed);
        counts.slow().fetch_add(report.slow, Ordering::Relaxed);
        unsafe {
            let hits = std::slice::from_raw_parts(self.edges, MAP_SIZE);
            let slots = std::slice::from_raw_parts_mut(self.cumulative, MAP_SIZE);
            let mut grew = false;
            let mut beat_global = false;
            let global_map = counts.map();
            for ((slot, hit), gslot) in slots.iter_mut().zip(hits).zip(global_map) {
                if *hit > *slot {
                    *slot = *hit;
                    grew = true;
                    if *hit > *gslot {
                        beat_global = true;
                    }
                }
            }
            if grew {
                (*self.dirty).set(true);
                if beat_global {
                    (*self.global_new).borrow_mut().insert(fnv64(slice));
                }
            }
        }
        let kind = fnv64(slice);
        let status = report.status.clone();
        let fault = report.fault.clone();
        match status.as_str() {
            "fault" => {
                let fault = fault.expect("a fault records its registers");
                let elapsed_ms =
                    u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
                counts.faults().observe(
                    &fault.kind,
                    fault.pc,
                    fault.lr,
                    slice.len() as u64,
                    elapsed_ms,
                );
                let claim = claim_crash(&self.crashes, &fault, slice, self.keep_duplicates)
                    .expect("crash file");
                if claim.new_signature {
                    counts.crashes().fetch_add(1, Ordering::Relaxed);
                    counts.raw_crashes().fetch_add(1, Ordering::Relaxed);
                    libafl::executors::ExitKind::Crash
                } else {
                    if claim.wrote_raw {
                        counts.raw_crashes().fetch_add(1, Ordering::Relaxed);
                    }
                    // Same bucket as a file already in crashes/. Coverage can
                    // still keep the input; it is not another crash.
                    libafl::executors::ExitKind::Ok
                }
            }
            "timeout" => {
                if self
                    .hangs_seen
                    .lock()
                    .map(|mut set| set.insert(kind))
                    .unwrap_or(false)
                {
                    counts.hangs().fetch_add(1, Ordering::Relaxed);
                    write_raw(&self.hangs, slice);
                }
                libafl::executors::ExitKind::Timeout
            }
            _ => libafl::executors::ExitKind::Ok,
        }
    }
}

struct SyncState {
    last_gen: u64,
    last_sync: Instant,
    pending: VecDeque<PathBuf>,
}

impl SyncState {
    fn new(gen: u64) -> Self {
        Self {
            last_gen: gen,
            last_sync: Instant::now(),
            pending: VecDeque::new(),
        }
    }
}

struct MergeResult {
    edges: usize,
    grew: bool,
}

struct Round<'a, Z, E, EM, S> {
    id: u64,
    fuzzer: &'a mut Z,
    executor: &'a mut E,
    state: &'a mut S,
    mgr: &'a mut EM,
    shared: &'a Shared,
    cumulative: &'a [u8],
    local_dirty: &'a Cell<bool>,
    global_new: &'a RefCell<HashSet<u64>>,
    seen: &'a mut HashSet<String>,
    sync: &'a mut SyncState,
}

impl<Z, E, EM, S> Round<'_, Z, E, EM, S>
where
    E: libafl::executors::HasObservers,
    S: HasCorpus<BytesInput>,
{
    fn run<ST>(&mut self, stages: &mut ST) -> Result<(), String>
    where
        Z: Fuzzer<E, EM, BytesInput, S, ST> + Evaluator<E, EM, BytesInput, S>,
        ST: libafl::stages::StagesTuple<E, EM, S, Z>,
    {
        while !should_stop(self.shared) {
            maybe_sync_corpus(
                &self.shared.corpus_dir,
                self.seen,
                self.sync,
                self.fuzzer,
                self.state,
                self.executor,
                self.mgr,
                self.shared,
            )?;
            if should_stop(self.shared) {
                break;
            }
            self.global_new.borrow_mut().clear();
            let before_fuzz = self.state.corpus().count();
            self.fuzzer
                .fuzz_one(stages, self.executor, self.state, self.mgr)
                .map_err(|err| err.to_string())?;
            let after_fuzz = self.state.corpus().count();
            let dirty = self.local_dirty.replace(false);
            let edges_now = if dirty {
                let merged = merge_map(self.shared, self.cumulative);
                let allowed = self.global_new.borrow();
                if after_fuzz > before_fuzz && merged.grew && !allowed.is_empty() {
                    let published = publish_new_corpus(
                        &self.shared.corpus_dir,
                        self.state,
                        before_fuzz,
                        after_fuzz,
                        &allowed,
                        self.seen,
                    );
                    if published > 0 {
                        let prev = page(self.shared.counts)
                            .corpus_gen()
                            .fetch_add(1, Ordering::Release);
                        if prev == self.sync.last_gen {
                            self.sync.last_gen = prev + 1;
                        }
                    }
                }
                merged.edges
            } else {
                page(self.shared.counts).edges().load(Ordering::Relaxed) as usize
            };
            if self.id == 0 {
                maybe_print(self.shared, edges_now);
            }
        }
        Ok(())
    }
}

fn should_stop(shared: &Shared) -> bool {
    let counts = page(shared.counts);
    if STOP.load(Ordering::Relaxed) || counts.halt().load(Ordering::Relaxed) != 0 {
        return true;
    }
    if counts.execs().load(Ordering::Relaxed) >= shared.limit {
        return true;
    }
    shared
        .deadline
        .map(|deadline| Instant::now() >= deadline)
        .unwrap_or(false)
}

fn eval_seed<Z, E, EM, S>(
    fuzzer: &mut Z,
    state: &mut S,
    executor: &mut E,
    mgr: &mut EM,
    seed: &[u8],
) -> Result<(), String>
where
    Z: Evaluator<E, EM, BytesInput, S>,
    S: HasCorpus<BytesInput>,
{
    let before = state.corpus().count();
    fuzzer
        .evaluate_input(state, executor, mgr, &BytesInput::new(seed.to_vec()))
        .map_err(|err| err.to_string())?;
    if state.corpus().count() == before {
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(seed.to_vec())))
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn collect_fresh_paths(
    dir: &Path,
    seen: &mut HashSet<String>,
    sync: &mut SyncState,
    cur_gen: u64,
    now: Instant,
) -> Result<(), String> {
    if !sync.pending.is_empty() || now.duration_since(sync.last_sync) < SYNC_INTERVAL {
        return Ok(());
    }
    sync.last_sync = now;
    if cur_gen == sync.last_gen {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => return Err(format!("cannot read {}: {err}", dir.display())),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !seen.insert(name) {
            continue;
        }
        sync.pending.push_back(path);
    }
    sync.last_gen = cur_gen;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn maybe_sync_corpus<Z, E, EM, S>(
    dir: &Path,
    seen: &mut HashSet<String>,
    sync: &mut SyncState,
    fuzzer: &mut Z,
    state: &mut S,
    executor: &mut E,
    mgr: &mut EM,
    shared: &Shared,
) -> Result<(), String>
where
    Z: Evaluator<E, EM, BytesInput, S>,
    S: HasCorpus<BytesInput>,
{
    let cur_gen = page(shared.counts).corpus_gen().load(Ordering::Acquire);
    collect_fresh_paths(dir, seen, sync, cur_gen, Instant::now())?;
    for _ in 0..SYNC_BATCH {
        if should_stop(shared) {
            break;
        }
        let Some(path) = sync.pending.pop_front() else {
            break;
        };
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        fuzzer
            .evaluate_input(state, executor, mgr, &BytesInput::new(bytes))
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn publish_new_corpus<S: HasCorpus<BytesInput>>(
    dir: &Path,
    state: &S,
    from: usize,
    to: usize,
    allowed: &HashSet<u64>,
    seen: &mut HashSet<String>,
) -> usize {
    let mut published = 0usize;
    for idx in from..to {
        let Ok(cell) = state.corpus().get(CorpusId::from(idx)) else {
            continue;
        };
        let tc = cell.borrow();
        let bytes = match tc.input() {
            Some(input) => input.target_bytes().as_slice().to_vec(),
            None => continue,
        };
        if !allowed.contains(&fnv64(&bytes)) {
            continue;
        }
        let (name, wrote) = write_corpus_file(dir, &bytes);
        seen.insert(name);
        if wrote {
            published += 1;
        }
    }
    published
}

fn write_corpus_file(dir: &Path, bytes: &[u8]) -> (String, bool) {
    let name = format!("{:016x}", fnv64(bytes));
    let path = dir.join(&name);
    if path.exists() {
        return (name, false);
    }
    let tmp = dir.join(format!(".tmp-{}-{name}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, &path).is_ok() {
        (name, true)
    } else {
        let _ = fs::remove_file(&tmp);
        (name, false)
    }
}

fn load_disk(dir: &Path) -> Result<Vec<Vec<u8>>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<_> = fs::read_dir(dir)
        .map_err(|err| format!("cannot read {}: {err}", dir.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.') {
            continue;
        }
        let input = BytesInput::from_file(&path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        out.push(input.target_bytes().as_slice().to_vec());
    }
    Ok(out)
}

fn extend_unique(dst: &mut Vec<Vec<u8>>, extra: Vec<Vec<u8>>) {
    let mut seen: HashSet<Vec<u8>> = dst.iter().cloned().collect();
    for item in extra {
        if seen.insert(item.clone()) {
            dst.push(item);
        }
    }
}

fn snapshot_names(dir: &Path, seen: &mut HashSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') {
            seen.insert(name);
        }
    }
}

fn count_inputs(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry.path().is_file() && !entry.file_name().to_string_lossy().starts_with('.')
                })
                .count()
        })
        .unwrap_or(0)
}

fn write_raw(dir: &Path, bytes: &[u8]) {
    let path = dir.join(format!("{:016x}", fnv64(bytes)));
    if path.exists() {
        return;
    }
    let _ = fs::write(path, bytes);
}

fn fnv64(bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn merge_map_slice(global: &mut [u8], local: &[u8]) -> (u64, bool) {
    let mut added = 0u64;
    let mut grew = false;
    for (index, (slot, hit)) in global.iter_mut().zip(local).enumerate() {
        if *hit > *slot {
            let was_edge = *slot != 0 && !(index == 0 && *slot == 1);
            let is_edge = *hit != 0 && !(index == 0 && *hit == 1);
            if is_edge && !was_edge {
                added += 1;
            }
            *slot = *hit;
            grew = true;
        }
    }
    (added, grew)
}

fn merge_map(shared: &Shared, local: &[u8]) -> MergeResult {
    let lock = page(shared.counts).lock_ptr();
    unsafe {
        while (*lock)
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::thread::yield_now();
        }
    }
    let (added, grew) = unsafe {
        let map = std::slice::from_raw_parts_mut(page(shared.counts).map_ptr(), MAP_SIZE);
        merge_map_slice(map, local)
    };
    let counts = page(shared.counts);
    let edges_atomic = counts.edges();
    let edges = if added > 0 {
        edges_atomic.fetch_add(added, Ordering::Relaxed) + added
    } else {
        edges_atomic.load(Ordering::Relaxed)
    } as usize;
    unsafe { (*lock).store(0, Ordering::Release) };
    MergeResult { edges, grew }
}

fn maybe_print(shared: &Shared, edges: usize) {
    if SUPPRESS_STATS.load(Ordering::Relaxed) {
        return;
    }
    let Ok(mut last) = shared.last_print.lock() else {
        return;
    };
    let due = match *last {
        Some(prev) => prev.elapsed() >= shared.stats_every,
        None => shared.started.elapsed() >= shared.stats_every,
    };
    if !due {
        return;
    }
    *last = Some(Instant::now());
    drop(last);
    print_status(shared, edges);
}

fn print_status(shared: &Shared, edges: usize) {
    let elapsed = shared.started.elapsed().as_secs_f64();
    let counts = page(shared.counts);
    let execs = counts.execs().load(Ordering::Relaxed);
    let rate = execs as f64 / elapsed.max(0.000_001);
    let cmplog = if shared.cmplog { "on" } else { "off" };
    let cmplog_entries = counts.cmplog_entries().load(Ordering::Relaxed);
    let unique = counts.crashes().load(Ordering::Relaxed);
    let raw = if shared.keep_duplicates {
        format!(
            "  raw_crashes {}",
            counts.raw_crashes().load(Ordering::Relaxed)
        )
    } else {
        String::new()
    };
    println!(
        "[{elapsed:7.1}s] execs {execs}  exec/s {rate:.1}  corpus {}  edges {edges}  unique_crashes {unique}{raw}  hangs {}  cmplog {cmplog}  cmplog_entries {cmplog_entries}",
        count_inputs(&shared.corpus_dir),
        counts.hangs().load(Ordering::Relaxed),
    );
    let _ = std::io::stdout().flush();
}

struct Page(*mut SharedMem);

fn page(ptr: *mut SharedMem) -> Page {
    Page(ptr)
}

// `&raw const` keeps the UI thread off a full `&SharedMem` while a worker
// mutably updates the edge map. Clippy reads that as an immediate deref.
#[allow(clippy::deref_addrof)]
impl Page {
    fn execs(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).execs) }
    }

    fn corpus_gen(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).corpus_gen) }
    }

    fn crashes(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).crashes) }
    }

    fn raw_crashes(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).raw_crashes) }
    }

    fn hangs(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).hangs) }
    }

    fn halt(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).halt) }
    }

    fn cmplog_entries(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).cmplog_entries) }
    }

    fn edges(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).edges) }
    }

    fn fallbacks(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).fallbacks) }
    }

    fn slow(&self) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).slow) }
    }

    fn lock_ptr(&self) -> *const AtomicU64 {
        unsafe { &raw const (*self.0).lock }
    }

    fn worker(&self, index: usize) -> &AtomicU64 {
        unsafe { &*(&raw const (*self.0).worker_execs[index]) }
    }

    fn faults(&self) -> &FaultTable {
        unsafe { &*(&raw const (*self.0).faults) }
    }

    fn add_exec(&self, id: usize) {
        self.execs().fetch_add(1, Ordering::Relaxed);
        if id < MAX_CORES {
            self.worker(id).fetch_add(1, Ordering::Relaxed);
        }
    }

    fn map(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(raw_map(self.0), MAP_SIZE) }
    }

    fn map_ptr(&self) -> *mut u8 {
        raw_map(self.0).cast_mut()
    }
}

fn raw_map(mem: *mut SharedMem) -> *const u8 {
    unsafe { &raw const (*mem).map as *const u8 }
}

enum TuiMode {
    Off,
    On(crate::tui::TermGuard),
}

fn tui_session(requested: bool) -> TuiMode {
    if !requested {
        return TuiMode::Off;
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        eprintln!(
            "jig-libafl: stdout is not a terminal; --tui falling back to --stats-secs output"
        );
        return TuiMode::Off;
    }
    match crate::tui::TermGuard::enter() {
        Ok(guard) => {
            SUPPRESS_STATS.store(true, Ordering::Relaxed);
            TuiMode::On(guard)
        }
        Err(err) => {
            eprintln!("jig-libafl: --tui unavailable ({err}); falling back to --stats-secs output");
            TuiMode::Off
        }
    }
}

fn sample_live(counts: *mut SharedMem, corpus: &Path, started: Instant, cores: usize) -> Sample {
    let counts = page(counts);
    let tracked = cores.min(MAX_CORES);
    let mut worker_execs = Vec::with_capacity(tracked);
    for index in 0..tracked {
        worker_execs.push(counts.worker(index).load(Ordering::Relaxed));
    }
    let (buckets, bucket_overflow) = counts.faults().snapshot();
    Sample {
        elapsed: started.elapsed(),
        execs: counts.execs().load(Ordering::Relaxed),
        worker_execs,
        edges: counts.edges().load(Ordering::Relaxed),
        corpus: count_inputs(corpus) as u64,
        unique_crashes: counts.crashes().load(Ordering::Relaxed),
        raw_crashes: counts.raw_crashes().load(Ordering::Relaxed),
        hangs: counts.hangs().load(Ordering::Relaxed),
        cmplog_entries: counts.cmplog_entries().load(Ordering::Relaxed),
        fallbacks: counts.fallbacks().load(Ordering::Relaxed),
        slow: counts.slow().load(Ordering::Relaxed),
        buckets,
        bucket_overflow,
        stop_requested: STOP.load(Ordering::Relaxed),
        halted: counts.halt().load(Ordering::Relaxed) != 0,
    }
}

fn target_meta(
    campaign: &Campaign,
    opts: &FuzzOptions,
    seeds: u64,
    protocol: ProtocolMode,
) -> TargetMeta {
    let reboot = opts.reboot.as_ref().map(|(config, _)| config);
    let machine = if opts.machine_name.is_empty() {
        reboot.map(|config| config.name.clone()).unwrap_or_default()
    } else {
        opts.machine_name.clone()
    };
    let chip = if opts.chip_name.is_empty() {
        reboot
            .and_then(|config| config.chip.clone())
            .unwrap_or_default()
    } else {
        opts.chip_name.clone()
    };
    let flash_alias = opts.flash_alias
        || reboot
            .map(|config| {
                config
                    .memory
                    .iter()
                    .any(|region| region.name == "flash_alias")
            })
            .unwrap_or(false);
    TargetMeta {
        firmware: if opts.firmware_name.is_empty() {
            "firmware".to_string()
        } else {
            opts.firmware_name.clone()
        },
        machine,
        chip,
        checkpoint_pc: campaign.boot.checkpoint_pc,
        boot_ms: campaign.boot.boot_ms,
        boot_instructions: campaign.boot.boot_instructions,
        boot_fallbacks: campaign.boot.boot_fallbacks.len(),
        boot_slow: campaign.boot.boot_slow,
        boot_status: campaign.boot.status.clone(),
        flash_alias,
        protocol: protocol.as_str().to_string(),
        cmplog: opts.cmplog,
        framing: protocol.framing(),
        keep_duplicates: opts.keep_duplicates,
        cores: opts.cores.max(1),
        seeds,
        iters: opts.iters,
        seconds: opts.seconds,
        map_size: MAP_SIZE as u64,
        dict_tokens: opts.tokens.len(),
    }
}

fn edge_count(map: &[u8]) -> usize {
    map.iter()
        .enumerate()
        .filter(|(index, slot)| **slot != 0 && !(*index == 0 && **slot == 1))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_register_and_mutators_run_cleanly() {
        use libafl::corpus::InMemoryCorpus;
        use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
        use libafl::inputs::BytesInput;
        use libafl::mutators::{MutationResult, Mutator, TokenInsert, TokenReplace};
        use libafl::observers::StdMapObserver;
        use libafl::state::StdState;
        use libafl::HasMetadata;
        use libafl_bolts::rands::StdRand;

        let mut map = [0u8; 64];
        let observer = unsafe { StdMapObserver::from_mut_ptr("edges", map.as_mut_ptr(), 64) };
        let mut feedback = MaxMapFeedback::new(&observer);
        let mut objective = CrashFeedback::new();
        let mut state = StdState::new(
            StdRand::with_seed(7),
            InMemoryCorpus::<BytesInput>::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .expect("state");
        let mut tokens = Tokens::new();
        tokens.add_token(&b"PING".to_vec());
        tokens.add_token(&b"PONG".to_vec());
        state.add_metadata(tokens);
        let stored = state.metadata_map().get::<Tokens>().expect("tokens");
        assert_eq!(stored.len(), 2);
        assert!(stored.tokens().iter().any(|token| token == b"PING"));

        let mut insert = TokenInsert::new();
        let mut replace = TokenReplace::new();
        let mut saw_token = false;
        for _ in 0..32 {
            let mut input = BytesInput::new(b"xxxx".to_vec());
            let inserted = insert.mutate(&mut state, &mut input).expect("insert");
            assert_eq!(inserted, MutationResult::Mutated);
            let replaced = replace.mutate(&mut state, &mut input).expect("replace");
            assert_eq!(replaced, MutationResult::Mutated);
            let bytes = input.target_bytes();
            let slice = bytes.as_slice();
            if slice
                .windows(4)
                .any(|window| window == b"PING" || window == b"PONG")
            {
                saw_token = true;
                break;
            }
        }
        assert!(saw_token, "token mutators never wrote a registered token");
    }

    #[test]
    fn merge_map_slice_gates_on_global_growth() {
        let mut global = vec![0u8; 64];
        let mut local = vec![0u8; 64];
        local[3] = 1;
        local[10] = 2;

        assert_eq!(merge_map_slice(&mut global, &local), (2, true));
        assert_eq!(merge_map_slice(&mut global, &local), (0, false));
        local[3] = 4;
        assert_eq!(merge_map_slice(&mut global, &local), (0, true));
        assert_eq!(global[3], 4);
    }

    #[test]
    fn corpus_gen_gates_directory_scans_and_cooldown() {
        let dir = std::env::temp_dir().join(format!(
            "jig-sync-test-{}-{}",
            std::process::id(),
            fnv64(b"sync-test")
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let (name1, wrote1) = write_corpus_file(&dir, b"seed-one");
        assert!(wrote1);
        let (name1_dup, wrote1_dup) = write_corpus_file(&dir, b"seed-one");
        assert_eq!(name1, name1_dup);
        assert!(!wrote1_dup);

        let mut seen = HashSet::new();
        let mut sync = SyncState::new(0);
        let t0 = sync.last_sync;

        collect_fresh_paths(
            &dir,
            &mut seen,
            &mut sync,
            1,
            t0 + Duration::from_millis(100),
        )
        .expect("sync");
        assert!(sync.pending.is_empty());

        collect_fresh_paths(&dir, &mut seen, &mut sync, 0, t0 + SYNC_INTERVAL).expect("sync");
        assert!(sync.pending.is_empty());

        collect_fresh_paths(&dir, &mut seen, &mut sync, 1, t0 + SYNC_INTERVAL * 2).expect("sync");
        assert_eq!(sync.pending.len(), 1);
        assert_eq!(sync.last_gen, 1);
        assert!(seen.contains(&name1));

        let _ = fs::remove_dir_all(&dir);
    }
}
