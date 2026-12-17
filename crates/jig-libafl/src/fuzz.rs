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
use crate::MAP_SIZE;

static STOP: AtomicBool = AtomicBool::new(false);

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
    unsafe {
        std::ptr::write(
            ptr.cast::<SharedMem>(),
            SharedMem {
                execs: AtomicU64::new(0),
                crashes: AtomicU64::new(0),
                raw_crashes: AtomicU64::new(0),
                hangs: AtomicU64::new(0),
                halt: AtomicU64::new(0),
                lock: AtomicU64::new(0),
                cmplog_entries: AtomicU64::new(0),
                map: [0u8; MAP_SIZE],
            },
        );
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
    unsafe {
        (*counts).crashes.store(unique, Ordering::Relaxed);
        (*counts).raw_crashes.store(raw, Ordering::Relaxed);
    }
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
            unsafe { (*shared.counts).halt.store(1, Ordering::Relaxed) };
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
    let main_result = worker(0, &mut campaign, &inputs, &shared);
    unsafe { (*counts).halt.store(1, Ordering::Relaxed) };
    let child_errors = reap(&pids);
    let elapsed = started.elapsed().as_secs_f64().max(0.000_001);
    let (execs, crashes, raw_crashes, hangs, coverage, cmplog_entries) = unsafe {
        let mem = &*counts;
        (
            mem.execs.load(Ordering::Relaxed),
            mem.crashes.load(Ordering::Relaxed),
            mem.raw_crashes.load(Ordering::Relaxed),
            mem.hangs.load(Ordering::Relaxed),
            edge_count(&mem.map),
            mem.cmplog_entries.load(Ordering::Relaxed),
        )
    };
    print_status(&shared, coverage);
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
        if trace {
            unsafe {
                (*self.cmp_map).replace(&logged);
                (*self.counts)
                    .cmplog_entries
                    .fetch_add(logged.len() as u64, Ordering::Relaxed);
            }
        }
        unsafe { (*self.counts).execs.fetch_add(1, Ordering::Relaxed) };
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
                let claim = claim_crash(&self.crashes, &fault, slice, self.keep_duplicates)
                    .expect("crash file");
                if claim.new_signature {
                    unsafe {
                        (*self.counts).crashes.fetch_add(1, Ordering::Relaxed);
                        (*self.counts).raw_crashes.fetch_add(1, Ordering::Relaxed);
                    }
                    libafl::executors::ExitKind::Crash
                } else {
                    if claim.wrote_raw {
                        unsafe {
                            (*self.counts).raw_crashes.fetch_add(1, Ordering::Relaxed);
                        }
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
                    unsafe { (*self.counts).hangs.fetch_add(1, Ordering::Relaxed) };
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
    let mem = unsafe { &*shared.counts };
    if STOP.load(Ordering::Relaxed) || mem.halt.load(Ordering::Relaxed) != 0 {
        return true;
    }
    if mem.execs.load(Ordering::Relaxed) >= shared.limit {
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
    let mem = unsafe { &mut *shared.counts };
    while mem
        .lock
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::thread::yield_now();
    }
    for (slot, hit) in mem.map.iter_mut().zip(local) {
        if *hit > *slot {
            *slot = *hit;
        }
    }
    let edges = edge_count(&mem.map);
    mem.lock.store(0, Ordering::Release);
    edges
}

fn maybe_print(shared: &Shared, edges: usize) {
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
    let mem = unsafe { &*shared.counts };
    let execs = mem.execs.load(Ordering::Relaxed);
    let rate = execs as f64 / elapsed.max(0.000_001);
    let cmplog = if shared.cmplog { "on" } else { "off" };
    let cmplog_entries = mem.cmplog_entries.load(Ordering::Relaxed);
    let unique = mem.crashes.load(Ordering::Relaxed);
    let raw = if shared.keep_duplicates {
        format!("  raw_crashes {}", mem.raw_crashes.load(Ordering::Relaxed))
    } else {
        String::new()
    };
    println!(
        "[{elapsed:7.1}s] execs {execs}  exec/s {rate:.1}  corpus {}  edges {edges}  unique_crashes {unique}{raw}  hangs {}  cmplog {cmplog}  cmplog_entries {cmplog_entries}",
        count_inputs(&shared.corpus_dir),
        mem.hangs.load(Ordering::Relaxed),
    );
    let _ = std::io::stdout().flush();
}

fn edge_count(map: &[u8]) -> usize {
    map.iter()
        .enumerate()
        .filter(|(index, slot)| **slot != 0 && !(*index == 0 && **slot == 1))
        .count()
}
