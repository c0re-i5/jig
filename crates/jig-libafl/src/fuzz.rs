/* SPDX-License-Identifier: MIT */
//! LibAFL havoc loop over a YAML-booted checkpoint.

use std::path::Path;
use std::time::{Duration, Instant};

use libafl::corpus::{Corpus, InMemoryCorpus, OnDiskCorpus, Testcase};
use libafl::events::SimpleEventManager;
use libafl::executors::inprocess::InProcessExecutor;
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::{Fuzzer, StdFuzzer};
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::monitors::SimpleMonitor;
use libafl::mutators::havoc_mutations;
use libafl::mutators::scheduled::HavocScheduledMutator;
use libafl::observers::StdMapObserver;
use libafl::schedulers::QueueScheduler;
use libafl::stages::StdMutationalStage;
use libafl::state::{HasCorpus, HasExecutions, StdState};
use libafl::Evaluator;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::AsSlice;

use crate::campaign::Campaign;
use crate::MAP_SIZE;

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

pub fn run(
    mut campaign: Campaign,
    seeds: &[Vec<u8>],
    out: &Path,
    iters: Option<u64>,
    seconds: Option<u64>,
) -> Result<FuzzSummary, String> {
    let edges = campaign.edge_ptr();
    let mut cumulative = Box::new([0u8; MAP_SIZE]);
    let cumulative_ptr: *mut [u8; MAP_SIZE] = cumulative.as_mut();
    let observer = unsafe { StdMapObserver::from_mut_ptr("edges", edges, MAP_SIZE) };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();
    let crashes_dir = out.join("crashes");
    let mut state = StdState::new(
        StdRand::with_seed(1),
        InMemoryCorpus::<BytesInput>::new(),
        OnDiskCorpus::new(&crashes_dir).map_err(|err| err.to_string())?,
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
    let mut crashes = 0u64;
    let mut hangs = 0u64;
    let crashes_ptr: *mut u64 = &mut crashes;
    let hangs_ptr: *mut u64 = &mut hangs;
    let mut harness = |input: &BytesInput| {
        let report = campaign
            .exec_one(input.target_bytes().as_slice())
            .expect("exec");
        unsafe {
            let map = &mut *cumulative_ptr;
            // The edge map still holds this execution. Fold it into the total.
            // `exec_one` filled `campaign`'s map; read it through the observer pointer.
            let hits = std::slice::from_raw_parts(edges, MAP_SIZE);
            for (slot, hit) in map.iter_mut().zip(hits) {
                if *hit > *slot {
                    *slot = *hit;
                }
            }
            match report.status.as_str() {
                "fault" => *crashes_ptr += 1,
                "timeout" => *hangs_ptr += 1,
                _ => {}
            }
        }
        match report.status.as_str() {
            "fault" => libafl::executors::ExitKind::Crash,
            "timeout" => libafl::executors::ExitKind::Timeout,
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
    let started = Instant::now();
    if seeds.is_empty() {
        return Err("fuzz needs at least one seed".to_string());
    }
    for seed in seeds {
        fuzzer
            .evaluate_input(
                &mut state,
                &mut executor,
                &mut mgr,
                &BytesInput::new(seed.clone()),
            )
            .map_err(|err| err.to_string())?;
    }
    if state.corpus().count() == 0 {
        state
            .corpus_mut()
            .add(Testcase::new(BytesInput::new(seeds[0].clone())))
            .map_err(|err| err.to_string())?;
    }
    let mutator = HavocScheduledMutator::new(havoc_mutations());
    let mut stages = tuple_list!(StdMutationalStage::new(mutator));
    let limit = iters.unwrap_or(if seconds.is_some() { u64::MAX } else { 8 });
    let budget = seconds.map(Duration::from_secs);
    while *state.executions() < limit && budget.map(|span| started.elapsed() < span).unwrap_or(true)
    {
        fuzzer
            .fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)
            .map_err(|err| err.to_string())?;
    }
    let elapsed = started.elapsed().as_secs_f64().max(0.000_001);
    let execs = *state.executions();
    let coverage = cumulative
        .iter()
        .enumerate()
        .filter(|(i, b)| **b != 0 && !(*i == 0 && **b == 1))
        .count();
    Ok(FuzzSummary {
        execs,
        exec_per_sec: execs as f64 / elapsed,
        corpus: state.corpus().count(),
        coverage,
        crashes,
        hangs,
        seconds: elapsed,
    })
}
