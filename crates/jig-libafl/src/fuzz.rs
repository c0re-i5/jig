/* SPDX-License-Identifier: MIT */
//! LibAFL havoc loop over a YAML-booted checkpoint.
//!
//! One worker is an in-process fuzzer. `--cores N` forks N processes that share
//! `<out>/corpus` and a private counter page. There is no broker port and no
//! raised `ulimit`. `SIGINT` and `SIGTERM` ask every worker to stop.

use std::collections::HashSet;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libafl::corpus::{Corpus, InMemoryOnDiskCorpus, Testcase};
use libafl::events::SimpleEventManager;
use libafl::executors::inprocess::InProcessExecutor;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasTargetBytes, Input};
use libafl::monitors::SimpleMonitor;
use libafl::mutators::havoc_mutations;
use libafl::mutators::scheduled::HavocScheduledMutator;
use libafl::observers::StdMapObserver;
use libafl::schedulers::QueueScheduler;
use libafl::stages::StdMutationalStage;
use libafl::state::{HasCorpus, StdState};
use libafl::Evaluator;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::AsSlice;

use crate::campaign::Campaign;
use crate::config::MachineConfig;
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
    pub crashes: u64,
    pub hangs: u64,
    pub seconds: f64,
}

pub struct FuzzOptions {
    pub iters: Option<u64>,
    pub seconds: Option<u64>,
    pub cores: usize,
    pub stats_every: Duration,
    /// Image used to boot workers other than the one already running.
    pub reboot: Option<(MachineConfig, Vec<u8>)>,
}

impl FuzzOptions {
    pub fn single(iters: Option<u64>, seconds: Option<u64>) -> Self {
        Self {
            iters,
            seconds,
            cores: 1,
            stats_every: Duration::from_secs(2),
            reboot: None,
        }
    }
}

/// Counters and the merged edge map. One anonymous page, visible to every
/// forked worker. LibAFL's in-process crash handler is process-global, so
/// workers are processes rather than threads.
struct SharedMem {
    execs: AtomicU64,
    crashes: AtomicU64,
    hangs: AtomicU64,
    halt: AtomicU64,
    lock: AtomicU64,
    map: [u8; MAP_SIZE],
}

struct Shared {
    limit: u64,
    deadline: Option<Instant>,
    started: Instant,
    counts: *mut SharedMem,
    corpus_dir: PathBuf,
    hangs_dir: PathBuf,
    last_print: Mutex<Option<Instant>>,
    stats_every: Duration,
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
        return Err(format!(
            "mmap: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        std::ptr::write(
            ptr.cast::<SharedMem>(),
            SharedMem {
                execs: AtomicU64::new(0),
                crashes: AtomicU64::new(0),
                hangs: AtomicU64::new(0),
                halt: AtomicU64::new(0),
                lock: AtomicU64::new(0),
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
    let started = Instant::now();
    let limit = opts.iters.unwrap_or(if opts.seconds.is_some() {
        u64::MAX
    } else {
        8
    });
    let counts = map_counts()?;
    let shared = Shared {
        limit,
        deadline: opts.seconds.map(|secs| started + Duration::from_secs(secs)),
        started,
        counts,
        corpus_dir,
        hangs_dir,
        last_print: Mutex::new(None),
        stats_every: opts.stats_every,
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
                Some((config, image)) => match child_worker(id as u64, config, image, &inputs, &shared)
                {
                    Ok(()) => 0,
                    Err(err) => {
                        eprintln!("jig-libafl: worker {id}: {err}");
                        1
                    }
                },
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
    let (execs, crashes, hangs, coverage) = unsafe {
        let mem = &*counts;
        (mem.execs.load(Ordering::Relaxed), mem.crashes.load(Ordering::Relaxed), mem.hangs.load(Ordering::Relaxed), edge_count(&mem.map))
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
        hangs,
        seconds: elapsed,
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
            errors.push(format!("waitpid {pid}: {}", std::io::Error::last_os_error()));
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
    let crashes_dir = shared
        .corpus_dir
        .parent()
        .unwrap_or(Path::new("."))
        .join("crashes");
    let mut state = StdState::new(
        StdRand::with_seed(1 + id),
        disk_corpus(&shared.corpus_dir)?,
        disk_corpus(&crashes_dir)?,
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
    let counts = shared.counts;
    let hangs_dir = shared.hangs_dir.clone();
    let crash_ids = Mutex::new(HashSet::<u64>::new());
    let hang_ids = Mutex::new(HashSet::<u64>::new());
    let mut harness = |input: &BytesInput| {
        let bytes = input.target_bytes();
        let slice = bytes.as_slice();
        let report = campaign.exec_one(slice).expect("exec");
        unsafe { (*counts).execs.fetch_add(1, Ordering::Relaxed) };
        unsafe {
            let hits = std::slice::from_raw_parts(edges, MAP_SIZE);
            let slots = std::slice::from_raw_parts_mut(cumulative_ptr, MAP_SIZE);
            for (slot, hit) in slots.iter_mut().zip(hits) {
                if *hit > *slot {
                    *slot = *hit;
                }
            }
        }
        let kind = fnv64(slice);
        match report.status.as_str() {
            "fault" => {
                if crash_ids.lock().map(|mut set| set.insert(kind)).unwrap_or(false) {
                    unsafe { (*counts).crashes.fetch_add(1, Ordering::Relaxed) };
                }
                libafl::executors::ExitKind::Crash
            }
            "timeout" => {
                if hang_ids.lock().map(|mut set| set.insert(kind)).unwrap_or(false) {
                    unsafe { (*counts).hangs.fetch_add(1, Ordering::Relaxed) };
                    write_raw(&hangs_dir, slice);
                }
                libafl::executors::ExitKind::Timeout
            }
            _ => libafl::executors::ExitKind::Ok,
        }
    };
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
    let mut stages = tuple_list!(StdMutationalStage::new(HavocScheduledMutator::new(
        havoc_mutations(),
    )));
    while !should_stop(shared) {
        import_fresh(
            &shared.corpus_dir,
            &mut seen,
            &mut fuzzer,
            &mut state,
            &mut executor,
            &mut mgr,
            shared,
        )?;
        if should_stop(shared) {
            break;
        }
        fuzzer
            .fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)
            .map_err(|err| err.to_string())?;
        snapshot_names(&shared.corpus_dir, &mut seen);
        let edges_now = merge_map(shared, &cumulative);
        if id == 0 {
            maybe_print(shared, edges_now);
        }
    }
    merge_map(shared, &cumulative);
    Ok(())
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
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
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
                    entry.path().is_file()
                        && !entry.file_name().to_string_lossy().starts_with('.')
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
    println!(
        "[{elapsed:7.1}s] execs {execs}  exec/s {rate:.1}  corpus {}  edges {edges}  crashes {}  hangs {}",
        count_inputs(&shared.corpus_dir),
        mem.crashes.load(Ordering::Relaxed),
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
