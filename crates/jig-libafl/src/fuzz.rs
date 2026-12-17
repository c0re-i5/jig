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

use std::collections::HashSet;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libafl::corpus::{Corpus, InMemoryCorpus, InMemoryOnDiskCorpus, Testcase};
use libafl::events::SimpleEventManager;
use libafl::executors::inprocess::InProcessExecutor;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasTargetBytes, Input};
use libafl::monitors::SimpleMonitor;
use libafl::mutators::havoc_mutations;
use libafl::mutators::scheduled::HavocScheduledMutator;
use libafl::mutators::I2SRandReplace;
use libafl::observers::{StdCmpObserver, StdMapObserver};
use libafl::schedulers::QueueScheduler;
use libafl::stages::{StdMutationalStage, TracingStage};
use libafl::state::{HasCorpus, StdState};
use libafl::Evaluator;
use libafl_bolts::ownedref::OwnedRefMut;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::tuple_list;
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
        }
    }
}

/// Counters and the merged edge map. One anonymous page, visible to every
/// forked worker. LibAFL's in-process crash handler is process-global, so
/// workers are processes rather than threads.
struct SharedMem {
    execs: AtomicU64,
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
    if opts.cores > 1 && opts.reboot.is_none() {
        return Err("multi-core fuzz needs the campaign image".to_string());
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
    let yaml = opts
        .reboot
        .as_ref()
        .map(|(config, _)| protocol_from_config(config))
        .unwrap_or(ProtocolMode::Auto);
    let protocol = resolve_protocol(opts.protocol, yaml, &inputs);
    println!("protocol: {}", protocol.as_str());
    println!("cmplog: {}", if opts.cmplog { "on" } else { "off" });
    let started = Instant::now();
    let limit = opts
        .iters
        .unwrap_or(if opts.seconds.is_some() { u64::MAX } else { 8 });
    let counts = map_counts()?;
    let unique = count_prefixed(&crashes_dir, "sig-");
    let raw = unique + count_prefixed(&crashes_dir, "raw-");
    page(counts).crashes().store(unique, Ordering::Relaxed);
    page(counts).raw_crashes().store(raw, Ordering::Relaxed);
    let shared = Shared {
        limit,
        deadline: opts.seconds.map(|secs| started + Duration::from_secs(secs)),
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
    };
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
            // The parent's Unicorn handle must not be closed in the child.
            std::mem::forget(campaign);
            let code = match opts.reboot.as_ref() {
                Some((config, image)) => {
                    match child_worker(id as u64, config, image, &inputs, &shared) {
                        Ok(()) => 0,
                        Err(err) => {
                            eprintln!("jig-libafl: worker {id}: {err}");
                            1
                        }
                    }
                }
                None => 1,
            };
            unsafe { libc::_exit(code) };
        }
        pids.push(pid);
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

fn child_worker(
    id: u64,
    config: &MachineConfig,
    image: &[u8],
    inputs: &[Vec<u8>],
    shared: &Shared,
) -> Result<(), String> {
    let mut campaign = Campaign::boot(config, image)?;
    worker(id, &mut campaign, inputs, shared)
}

fn reap(pids: &[i32]) -> Vec<String> {
    let mut errors = Vec::new();
    for pid in pids {
        let mut status = 0i32;
        let waited = unsafe { libc::waitpid(*pid, &mut status, 0) };
        if waited < 0 {
            errors.push(format!(
                "waitpid {pid}: {}",
                std::io::Error::last_os_error()
            ));
            continue;
        }
        if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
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
    let observer = unsafe { StdMapObserver::from_mut_ptr("edges", edges, MAP_SIZE) };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();
    // Solutions stay in memory. `crashes/` is written by signature so a
    // resumed run can see which buckets already have a file.
    let mut state = StdState::new(
        StdRand::with_seed(1 + id),
        disk_corpus(&shared.corpus_dir)?,
        InMemoryCorpus::new(),
        &mut feedback,
        &mut objective,
    )
    .map_err(|err| err.to_string())?;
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
        counts: shared.counts,
        hangs: shared.hangs_dir.clone(),
        crashes: shared.crashes_dir.clone(),
        keep_duplicates: shared.keep_duplicates,
        hangs_seen: Mutex::new(HashSet::new()),
        cmp_map: &mut cmp_map,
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
    let mut seen = HashSet::new();
    snapshot_names(&shared.corpus_dir, &mut seen);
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
                    HavocScheduledMutator::new(havoc_mutations()),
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
                seen: &mut seen,
            }
            .run(&mut stages)?;
        } else {
            let mut stages = tuple_list!(
                TracingStage::new(tracer),
                StdMutationalStage::new(I2SRandReplace::new()),
                StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations()))
            );
            Round {
                id,
                fuzzer: &mut fuzzer,
                executor: &mut executor,
                state: &mut state,
                mgr: &mut mgr,
                shared,
                cumulative: &cumulative,
                seen: &mut seen,
            }
            .run(&mut stages)?;
        }
    } else if shared.protocol.framing() {
        let protocol = shared.protocol;
        let mut stages = tuple_list!(
            StdMutationalStage::new(RepairingMutator::new(
                HavocScheduledMutator::new(havoc_mutations()),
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
            seen: &mut seen,
        }
        .run(&mut stages)?;
    } else {
        let mut stages = tuple_list!(StdMutationalStage::new(HavocScheduledMutator::new(
            havoc_mutations(),
        )));
        Round {
            id,
            fuzzer: &mut fuzzer,
            executor: &mut executor,
            state: &mut state,
            mgr: &mut mgr,
            shared,
            cumulative: &cumulative,
            seen: &mut seen,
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
    counts: *mut SharedMem,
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
        let (report, logged) = if trace {
            campaign.exec_traced(slice).expect("traced exec")
        } else {
            (campaign.exec_one(slice).expect("exec"), Vec::new())
        };
        let counts = page(self.counts);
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
            for (slot, hit) in slots.iter_mut().zip(hits) {
                if *hit > *slot {
                    *slot = *hit;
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

struct Round<'a, Z, E, EM, S> {
    id: u64,
    fuzzer: &'a mut Z,
    executor: &'a mut E,
    state: &'a mut S,
    mgr: &'a mut EM,
    shared: &'a Shared,
    cumulative: &'a [u8],
    seen: &'a mut HashSet<String>,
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
            import_fresh(
                &self.shared.corpus_dir,
                self.seen,
                self.fuzzer,
                self.state,
                self.executor,
                self.mgr,
                self.shared,
            )?;
            if should_stop(self.shared) {
                break;
            }
            self.fuzzer
                .fuzz_one(stages, self.executor, self.state, self.mgr)
                .map_err(|err| err.to_string())?;
            snapshot_names(&self.shared.corpus_dir, self.seen);
            let edges_now = merge_map(self.shared, self.cumulative);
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

fn import_fresh<Z, E, EM, S>(
    dir: &Path,
    seen: &mut HashSet<String>,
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
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => return Err(format!("cannot read {}: {err}", dir.display())),
    };
    let mut fresh = Vec::new();
    for entry in entries.flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !seen.insert(name) {
            continue;
        }
        let bytes = fs::read(entry.path())
            .map_err(|err| format!("cannot read {}: {err}", entry.path().display()))?;
        fresh.push(bytes);
    }
    for bytes in fresh {
        if should_stop(shared) {
            break;
        }
        eval_seed(fuzzer, state, executor, mgr, &bytes)?;
    }
    Ok(())
}

fn disk_corpus(dir: &Path) -> Result<InMemoryOnDiskCorpus<BytesInput>, String> {
    InMemoryOnDiskCorpus::with_meta_format_and_prefix(dir, None, None, false)
        .map_err(|err| err.to_string())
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

fn merge_map(shared: &Shared, local: &[u8]) -> usize {
    let lock = page(shared.counts).lock_ptr();
    unsafe {
        while (*lock)
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::thread::yield_now();
        }
    }
    let edges = unsafe {
        let map = std::slice::from_raw_parts_mut(page(shared.counts).map_ptr(), MAP_SIZE);
        for (slot, hit) in map.iter_mut().zip(local) {
            if *hit > *slot {
                *slot = *hit;
            }
        }
        edge_count(map)
    };
    page(shared.counts)
        .edges()
        .store(edges as u64, Ordering::Relaxed);
    unsafe { (*lock).store(0, Ordering::Release) };
    edges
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
    }
}

fn edge_count(map: &[u8]) -> usize {
    map.iter()
        .enumerate()
        .filter(|(index, slot)| **slot != 0 && !(*index == 0 && **slot == 1))
        .count()
}
