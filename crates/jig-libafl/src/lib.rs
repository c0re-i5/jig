/* SPDX-License-Identifier: MIT */
//! LibAFL spike over `jig-core`.
//!
//! The AFL++ forkserver and `jig-emu fuzz` stay as they are. This crate asks
//! one question: can a Rust process restore a checkpoint, feed USART1, run to
//! the idle halt, and hand the edge map to a LibAFL observer without a
//! forkserver. `docs/libafl-spike.md` is the answer, including what on that
//! path is still Python.

pub mod affinity;
mod bounces;
pub mod campaign;
pub mod cmplog;
pub mod config;
pub mod dict;
pub mod fault;
pub mod firmware;
pub mod frontier;
pub mod fuzz;
pub mod memory;
pub mod mmio_memory;
mod guest;
mod image;
pub mod pathmap;
pub mod probe;
pub mod protocol;
pub mod smoke;
pub mod triage;
mod tui;
pub(crate) mod unicorn_ffi;

pub use campaign::{BootReport, BufferFeed, BusFeed, Campaign, DevSnap, GuestSnap, SeedReport};
pub use guest::{ExecReport, Guest, MAP_SIZE};
pub use image::DAC_CR;
pub use smoke::{run, SmokeSummary};
