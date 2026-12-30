/* SPDX-License-Identifier: MIT */
//! Firmware-guided external IRQ delivery.
//!
//! Same rules as ``rehost.irqpolicy.IrqPolicy``. The native block engine
//! samples a Thumb-2 PC-pop instruction here, which used to call back into
//! Python on every stepped instruction. Straight-line blocks are still not
//! sampled: the Python block hook only sees a block when it yields, and a
//! fast block never did. ``WFI`` / ``WFE`` still yield, and that path keeps
//! using the Python object. The two copies are exchanged at the yield.

use std::collections::BTreeMap;

pub const REASON_WFI: u32 = 0;
pub const REASON_WFE: u32 = 1;
pub const REASON_IDLE: u32 = 2;
pub const REASON_CONFIG: u32 = 3;

const WFI: u32 = 0xBF30;
const WFE: u32 = 0xBF20;
const N: usize = 256;

pub const F_KEPT: u32 = 1;
pub const F_REJECTED: u32 = 2;
pub const F_FIRED: u32 = 4;
pub const F_ENABLED_NOW: u32 = 8;
pub const F_HAS_AT: u32 = 16;
pub const F_ARMED: u32 = 32;
pub const F_IN_HANDLER: u32 = 64;
pub const F_COMPLETED: u32 = 128;
/// Bits the Python object round-trips. Handler-edge flags are not updated
/// on the native sample; they are preserved so a yield does not drop them.
const FLAG_MASK: u32 = F_KEPT
    | F_REJECTED
    | F_FIRED
    | F_ENABLED_NOW
    | F_HAS_AT
    | F_ARMED
    | F_IN_HANDLER
    | F_COMPLETED;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigIrqLine {
    pub enabled_at: u64,
    pub handler_edges: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigIrqEvent {
    pub irq: u32,
    pub reason: u32,
    pub instructions: u64,
    pub pc: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigIrqHit {
    pub pc: u32,
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Line {
    enabled_at: u64,
    handler_edges: u32,
    flags: u32,
}

impl Line {
    fn empty() -> Self {
        Self { enabled_at: 0, handler_edges: 0, flags: 0 }
    }
    fn has(&self, bit: u32) -> bool {
        self.flags & bit != 0
    }
    fn set(&mut self, bit: u32, on: bool) {
        if on {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrqState {
    pub enabled: bool,
    idle_hits: u32,
    post_config: u64,
    lines: Box<[Line; N]>,
    pc_hits: BTreeMap<u32, u32>,
    events: Vec<JigIrqEvent>,
}

impl IrqState {
    pub fn new() -> Self {
        Self {
            enabled: false,
            idle_hits: 8,
            post_config: 32,
            lines: Box::new([Line::empty(); N]),
            pc_hits: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    pub fn load(
        &mut self,
        lines: &[JigIrqLine],
        hits: &[JigIrqHit],
        events: &[JigIrqEvent],
        enabled: u32,
        idle_hits: u32,
        post_config: u32,
    ) {
        self.enabled = enabled != 0;
        self.idle_hits = idle_hits.max(2);
        self.post_config = u64::from(post_config);
        self.lines.fill(Line::empty());
        for (irq, line) in lines.iter().take(N).enumerate() {
            self.lines[irq] = Line {
                enabled_at: line.enabled_at,
                handler_edges: line.handler_edges,
                flags: line.flags & FLAG_MASK,
            };
        }
        self.pc_hits.clear();
        for hit in hits {
            self.pc_hits.insert(hit.pc & !1, hit.count);
        }
        self.events.clear();
        self.events.extend_from_slice(events);
    }

    pub fn line_count(&self) -> usize {
        N
    }

    pub fn copy_lines(&self, dst: &mut [JigIrqLine]) -> usize {
        let n = dst.len().min(N);
        for (slot, line) in dst.iter_mut().take(n).zip(self.lines.iter()) {
            *slot = JigIrqLine {
                enabled_at: line.enabled_at,
                handler_edges: line.handler_edges,
                flags: line.flags,
            };
        }
        n
    }

    pub fn hit_count(&self) -> usize {
        self.pc_hits.len()
    }

    pub fn copy_hits(&self, dst: &mut [JigIrqHit]) -> usize {
        let n = dst.len().min(self.pc_hits.len());
        for (slot, (pc, count)) in dst.iter_mut().take(n).zip(self.pc_hits.iter()) {
            *slot = JigIrqHit { pc: *pc, count: *count };
        }
        n
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn copy_events(&self, dst: &mut [JigIrqEvent]) -> usize {
        let n = dst.len().min(self.events.len());
        dst[..n].copy_from_slice(&self.events[..n]);
        n
    }

    /// Rising enables are remembered. A fresh enable may deliver again.
    pub fn observe(&mut self, enabled: &[u8; N], instructions: u64) {
        for irq in 0..N {
            let bit = enabled[irq] != 0;
            let now = self.lines[irq].has(F_ENABLED_NOW);
            if bit && !now {
                self.lines[irq].enabled_at = instructions;
                self.lines[irq].set(F_HAS_AT, true);
                self.lines[irq].set(F_ARMED, true);
                self.lines[irq].set(F_FIRED, false);
            } else if !bit {
                self.lines[irq].set(F_HAS_AT, false);
            }
            self.lines[irq].set(F_ENABLED_NOW, bit);
        }
    }

    /// Same map cap as ``IrqPolicy._hit``. A new address past 4096 clears it.
    pub fn hit(&mut self, address: u32) -> u32 {
        let address = address & !1;
        let count = self.pc_hits.get(&address).copied().unwrap_or(0).saturating_add(1);
        if self.pc_hits.len() > 4096 && !self.pc_hits.contains_key(&address) {
            self.pc_hits.clear();
        }
        self.pc_hits.insert(address, count);
        count
    }

    pub fn wait_reason(&self, half: u32, hits: u32, instructions: u64) -> Option<u32> {
        if half == WFI {
            return Some(REASON_WFI);
        }
        if half == WFE {
            return Some(REASON_WFE);
        }
        if hits >= self.idle_hits {
            return Some(REASON_IDLE);
        }
        if self.config_ready(instructions) {
            return Some(REASON_CONFIG);
        }
        None
    }

    fn config_ready(&self, instructions: u64) -> bool {
        self.lines.iter().any(|line| {
            line.has(F_HAS_AT)
                && !line.has(F_REJECTED)
                && !line.has(F_FIRED)
                && instructions >= line.enabled_at
                && instructions - line.enabled_at >= self.post_config
        })
    }

    /// Kept lines first, then the lowest line number. One pend per enable.
    pub fn choose(&self, enabled: &[u8; N], pending: &[u8; N]) -> Option<u32> {
        let mut best: Option<(u32, u32)> = None;
        for irq in 0..N {
            if enabled[irq] == 0 || pending[irq] != 0 {
                continue;
            }
            let line = &self.lines[irq];
            if line.has(F_REJECTED) || line.has(F_FIRED) || !line.has(F_HAS_AT) {
                continue;
            }
            let rank = if line.has(F_KEPT) { 0 } else { 1 };
            let key = (rank, irq as u32);
            if best.map(|cur| key < cur).unwrap_or(true) {
                best = Some(key);
            }
        }
        best.map(|(_, irq)| irq)
    }

    /// Drop one execution. Kept and rejected lines survive, matching `IrqPolicy.begin_execution`.
    pub fn begin_execution(&mut self) {
        self.events.clear();
        self.pc_hits.clear();
        for line in self.lines.iter_mut() {
            line.handler_edges = 0;
            line.set(F_FIRED, false);
            line.set(F_ARMED, false);
            line.set(F_ENABLED_NOW, false);
            line.set(F_HAS_AT, false);
            line.set(F_IN_HANDLER, false);
            line.set(F_COMPLETED, false);
        }
    }

    /// Keep a fired line that retired handler edges. Reject one that faulted first.
    pub fn finish_execution(&mut self, faulted: bool) {
        if !self.enabled {
            return;
        }
        for line in self.lines.iter_mut() {
            let fired = line.has(F_FIRED);
            let completed = line.has(F_COMPLETED);
            if faulted && fired && !completed {
                line.set(F_REJECTED, true);
                line.set(F_KEPT, false);
            }
            if fired && !line.has(F_REJECTED) && line.handler_edges > 0 {
                line.set(F_KEPT, true);
            }
        }
    }

    pub fn record(&mut self, irq: u32, reason: u32, instructions: u64, pc: u32) {
        let Some(line) = self.lines.get_mut(irq as usize) else { return };
        line.set(F_FIRED, true);
        self.events.push(JigIrqEvent {
            irq,
            reason,
            instructions,
            pc: pc & !1,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_pends_the_lowest_kept_line_once() {
        let mut irq = IrqState::new();
        irq.enabled = true;
        irq.idle_hits = 8;
        irq.post_config = 32;
        let mut enabled = [0u8; 256];
        enabled[1] = 1;
        enabled[3] = 1;
        irq.observe(&enabled, 0);
        irq.lines[3].set(F_KEPT, true);
        assert!(irq.wait_reason(0, 1, 31).is_none());
        assert_eq!(irq.wait_reason(0, 1, 32), Some(REASON_CONFIG));
        let pending = [0u8; 256];
        assert_eq!(irq.choose(&enabled, &pending), Some(3));
        irq.record(3, REASON_CONFIG, 32, 0x66);
        assert_eq!(irq.choose(&enabled, &pending), Some(1));
        irq.record(1, REASON_CONFIG, 32, 0x66);
        assert!(irq.choose(&enabled, &pending).is_none());
    }

    #[test]
    fn wfi_beats_idle_and_a_rejected_line_is_skipped() {
        let mut irq = IrqState::new();
        irq.idle_hits = 8;
        irq.post_config = 32;
        let mut enabled = [0u8; 256];
        enabled[0] = 1;
        enabled[2] = 1;
        irq.observe(&enabled, 4);
        irq.lines[0].set(F_REJECTED, true);
        assert_eq!(irq.wait_reason(WFI, 1, 4), Some(REASON_WFI));
        assert_eq!(irq.choose(&enabled, &[0u8; 256]), Some(2));
        assert_eq!(irq.hit(0x1000), 1);
        assert_eq!(irq.hit(0x1000), 2);
    }
}
