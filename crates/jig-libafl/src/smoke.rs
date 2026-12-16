/* SPDX-License-Identifier: MIT */
//! N inputs through a LibAFL in-process executor.
//!
//! This is the baby-fuzzer shape: `StdMapObserver` on the edge map jig-core
//! writes, `MaxMapFeedback` over that observer, and `InProcessExecutor::run_target`
//! once per input. It is not a campaign. There is no havoc stage and no disk corpus.

use std::path::PathBuf;

use libafl::corpus::{InMemoryCorpus, OnDiskCorpus};
use libafl::events::SimpleEventManager;
use libafl::executors::{inprocess::InProcessExecutor, Executor, ExitKind};
use libafl::feedbacks::{CrashFeedback, MaxMapFeedback};
use libafl::fuzzer::StdFuzzer;
use libafl::inputs::{BytesInput, HasTargetBytes};
use libafl::monitors::SimpleMonitor;
use libafl::observers::StdMapObserver;
use libafl::schedulers::QueueScheduler;
use libafl::state::StdState;
use libafl_bolts::rands::StdRand;
use libafl_bolts::tuples::tuple_list;
use libafl_bolts::AsSlice;

use crate::guest::{ExecReport, Guest, MAP_SIZE};

#[derive(Clone, Debug)]
pub struct SmokeSummary {
    pub execs: usize,
    pub reports: Vec<ExecReport>,
}

/// Run `n` fixed inputs. `n == 0` still builds the executor and runs nothing.
pub fn run(n: usize) -> Result<SmokeSummary, String> {
    let mut guest = Guest::boot()?;
    let edges = guest.edge_ptr();
    // The observer and the engine share this allocation. `from_mut_ptr` does
    // not borrow `guest`, so the closure below can own the mutable run.
    let observer = unsafe { StdMapObserver::from_mut_ptr("edges", edges, MAP_SIZE) };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();
    let mut state = StdState::new(
        StdRand::with_seed(1),
        InMemoryCorpus::<BytesInput>::new(),
        // LibAFL wants a solutions corpus even when nothing crashes. A temp
        // directory keeps the spike from writing `crashes/` into the repo.
        OnDiskCorpus::new(crash_dir()).map_err(|err| err.to_string())?,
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

    let mut reports: Vec<ExecReport> = Vec::with_capacity(n);
    let reports_ptr: *mut Vec<ExecReport> = &mut reports;
    let mut harness = |input: &BytesInput| {
        let owned = input.target_bytes();
        match guest.exec_one(owned.as_slice()) {
            Ok(report) => {
                // The executor is single-threaded. The pointer is the vec above.
                unsafe { (*reports_ptr).push(report) };
                ExitKind::Ok
            }
            Err(err) => panic!("exec_one failed inside the LibAFL harness: {err}"),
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

    for input in seeds(n) {
        executor
            .run_target(&mut fuzzer, &mut state, &mut mgr, &BytesInput::new(input))
            .map_err(|err| err.to_string())?;
    }
    // `executor` borrows `harness`, which is done pushing. Drop it before reading.
    drop(executor);
    drop(harness);
    Ok(SmokeSummary {
        execs: reports.len(),
        reports,
    })
}

fn seeds(n: usize) -> Vec<Vec<u8>> {
    const TABLE: &[&[u8]] = &[
        b"",
        b"A",
        b"hello",
        b"\x00",
        b"jig",
        b"\x7f\xff",
        b"xyz",
        b"12",
    ];
    TABLE
        .iter()
        .cycle()
        .take(n)
        .map(|item| item.to_vec())
        .collect()
}

fn crash_dir() -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("jig-libafl-crashes-{}", std::process::id()));
    path
}
