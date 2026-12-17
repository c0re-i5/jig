/* SPDX-License-Identifier: MIT */
//! Lock-free fault buckets shared by forked workers.
//!
//! A worker calls [`FaultTable::observe`] only after a guest fault. The slot
//! key is claimed with one compare-exchange, then the rest of the record is
//! published with a release store. The UI thread acquire-loads that flag
//! before it reads the other fields.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::time::Duration;

pub const MAX_BUCKETS: usize = 48;
const KIND_LEN: usize = 24;
const READY: u64 = 1;

pub struct FaultTable {
    slots: [FaultSlot; MAX_BUCKETS],
    overflow: AtomicU64,
}

struct FaultSlot {
    key: AtomicU64,
    state: AtomicU64,
    hits: AtomicU64,
    smallest: AtomicU64,
    first_ms: AtomicU64,
    pc: AtomicU32,
    lr: AtomicU32,
    kind: [AtomicU8; KIND_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultSnap {
    pub kind: String,
    pub pc: u32,
    pub lr: u32,
    pub hits: u64,
    pub smallest: u64,
    pub first_seen: Duration,
}

impl FaultTable {
    /// Record one fault. Same `(kind, pc, lr)` increments the existing bucket.
    pub fn observe(&self, kind: &str, pc: u32, lr: u32, input_len: u64, first_ms: u64) {
        let key = sig_key(kind, pc, lr);
        let start = (key as usize) % MAX_BUCKETS;
        for step in 0..MAX_BUCKETS {
            let slot = &self.slots[(start + step) % MAX_BUCKETS];
            let current = slot.key.load(Ordering::Acquire);
            if current == key {
                if wait_ready(slot) {
                    bump(slot, input_len);
                } else {
                    self.overflow.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
            if current != 0 {
                continue;
            }
            match slot
                .key
                .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    publish(slot, kind, pc, lr, input_len, first_ms);
                    return;
                }
                Err(seen) if seen == key => {
                    if wait_ready(slot) {
                        bump(slot, input_len);
                    } else {
                        self.overflow.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                Err(_) => continue,
            }
        }
        self.overflow.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (Vec<FaultSnap>, u64) {
        let mut out = Vec::new();
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) != READY {
                continue;
            }
            out.push(FaultSnap {
                kind: load_kind(slot),
                pc: slot.pc.load(Ordering::Relaxed),
                lr: slot.lr.load(Ordering::Relaxed),
                hits: slot.hits.load(Ordering::Relaxed),
                smallest: slot.smallest.load(Ordering::Relaxed),
                first_seen: Duration::from_millis(slot.first_ms.load(Ordering::Relaxed)),
            });
        }
        out.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then(left.first_seen.cmp(&right.first_seen))
                .then(left.pc.cmp(&right.pc))
                .then(left.kind.cmp(&right.kind))
        });
        (out, self.overflow.load(Ordering::Relaxed))
    }
}

fn publish(slot: &FaultSlot, kind: &str, pc: u32, lr: u32, input_len: u64, first_ms: u64) {
    store_kind(slot, kind);
    slot.pc.store(pc, Ordering::Relaxed);
    slot.lr.store(lr, Ordering::Relaxed);
    slot.smallest.store(input_len, Ordering::Relaxed);
    slot.first_ms.store(first_ms, Ordering::Relaxed);
    slot.hits.store(1, Ordering::Relaxed);
    slot.state.store(READY, Ordering::Release);
}

fn bump(slot: &FaultSlot, input_len: u64) {
    slot.hits.fetch_add(1, Ordering::Relaxed);
    let mut current = slot.smallest.load(Ordering::Relaxed);
    while input_len < current {
        match slot.smallest.compare_exchange_weak(
            current,
            input_len,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(seen) => current = seen,
        }
    }
}

fn wait_ready(slot: &FaultSlot) -> bool {
    for _ in 0..64 {
        if slot.state.load(Ordering::Acquire) == READY {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

fn store_kind(slot: &FaultSlot, kind: &str) {
    let bytes = kind.as_bytes();
    for (index, cell) in slot.kind.iter().enumerate() {
        let byte = bytes.get(index).copied().unwrap_or(0);
        cell.store(byte, Ordering::Relaxed);
    }
}

fn load_kind(slot: &FaultSlot) -> String {
    let mut bytes = [0u8; KIND_LEN];
    for (index, cell) in slot.kind.iter().enumerate() {
        bytes[index] = cell.load(Ordering::Relaxed);
    }
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// FNV-1a. Zero is reserved for an empty slot.
pub fn sig_key(kind: &str, pc: u32, lr: u32) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in kind.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= u64::from(pc);
    hash = hash.wrapping_mul(0x100000001b3);
    hash ^= u64::from(lr);
    hash = hash.wrapping_mul(0x100000001b3);
    if hash == 0 {
        1
    } else {
        hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank() -> Box<FaultTable> {
        let mut boxed = Box::<FaultTable>::new_uninit();
        // AtomicU64 / AtomicU8 are valid when every byte is zero.
        unsafe {
            std::ptr::write_bytes(boxed.as_mut_ptr(), 0, 1);
            boxed.assume_init()
        }
    }

    #[test]
    fn duplicate_faults_share_a_bucket_and_keep_the_smallest_input() {
        let table = blank();
        table.observe("bkpt", 0x0800_1234, 0x0800_0040, 20, 1_500);
        table.observe("bkpt", 0x0800_1234, 0x0800_0040, 7, 9_000);
        table.observe("unmapped_fetch", 0x0800_2000, 0x0800_0040, 4, 2_000);
        let (snaps, overflow) = table.snapshot();
        assert_eq!(overflow, 0);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].kind, "bkpt");
        assert_eq!(snaps[0].pc, 0x0800_1234);
        assert_eq!(snaps[0].lr, 0x0800_0040);
        assert_eq!(snaps[0].hits, 2);
        assert_eq!(snaps[0].smallest, 7);
        assert_eq!(snaps[0].first_seen, Duration::from_millis(1_500));
        assert_eq!(snaps[1].kind, "unmapped_fetch");
        assert_eq!(snaps[1].hits, 1);
        assert_eq!(snaps[1].smallest, 4);
    }

    #[test]
    fn workers_racing_the_same_signature_count_every_hit() {
        let table = blank();
        let threads = 4;
        let each = 40;
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    for n in 0..each {
                        let len = 30 - (n % 5);
                        table.observe("bkpt", 0x0800_1234, 0x0800_0040, len, 50);
                    }
                });
            }
        });
        let (snaps, overflow) = table.snapshot();
        assert_eq!(overflow, 0, "{snaps:?}");
        assert_eq!(snaps.len(), 1, "{snaps:?}");
        assert_eq!(snaps[0].hits, threads * each);
        assert_eq!(snaps[0].smallest, 26);
        assert_eq!(snaps[0].kind, "bkpt");
    }
}
