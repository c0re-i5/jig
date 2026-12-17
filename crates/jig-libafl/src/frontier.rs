/* SPDX-License-Identifier: MIT */
//! One-sided conditional branches left by a corpus replay.
//!
//! A frontier branch executed at least once and only ever fell through, or
//! only ever was taken. The other target is the block the corpus has not
//! reached. The optional compare is the last `(lhs, rhs)` in that basic block.

use std::collections::BTreeMap;
use std::os::raw::c_void;

use crate::campaign::Campaign;
use crate::cmplog::compare_operands;
use crate::unicorn_ffi::uc_mem_read;
use crate::MAP_SIZE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedBranch {
    pub kind: &'static str,
    /// Added to `pc + 4`. Already shifted for Thumb alignment.
    pub offset: i32,
    pub len: u8,
}

impl DecodedBranch {
    pub fn targets(&self, pc: u32) -> (u32, u32) {
        let fallthrough = pc.wrapping_add(u32::from(self.len));
        let taken = pc.wrapping_add(4).wrapping_add(self.offset as u32);
        (taken, fallthrough)
    }
}

/// 16-bit `B<cc>` (not `cc` 14 or 15), `CBZ`/`CBNZ`, and 32-bit `B<cc>.W`.
pub fn decode_cond_branch(code: &[u8]) -> Option<DecodedBranch> {
    if code.len() < 2 {
        return None;
    }
    let hw1 = u16::from_le_bytes([code[0], code[1]]);
    if code.len() >= 4 && hw1 >= 0xE800 {
        let hw2 = u16::from_le_bytes([code[2], code[3]]);
        return decode_wide_branch(hw1, hw2);
    }
    decode_narrow_branch(hw1)
}

fn decode_narrow_branch(hw: u16) -> Option<DecodedBranch> {
    // B<cc> T1: 1101 cccc imm8. cc 14 is UDF and cc 15 is SVC.
    if hw & 0xF000 == 0xD000 {
        let cc = (hw >> 8) & 0xF;
        if cc < 14 {
            let imm8 = (hw & 0xFF) as i8;
            return Some(DecodedBranch {
                kind: "b",
                offset: i32::from(imm8) << 1,
                len: 2,
            });
        }
        return None;
    }
    // CBZ / CBNZ: 1011 x0i1 iiiii rrr. The immediate is zero-extended.
    if hw & 0xF500 == 0xB100 {
        let cbnz = (hw >> 11) & 1 == 1;
        let i = u32::from((hw >> 9) & 1);
        let imm5 = u32::from((hw >> 3) & 0x1F);
        let imm = ((i << 5) | imm5) << 1;
        return Some(DecodedBranch {
            kind: if cbnz { "cbnz" } else { "cbz" },
            offset: imm as i32,
            len: 2,
        });
    }
    None
}

fn decode_wide_branch(hw1: u16, hw2: u16) -> Option<DecodedBranch> {
    // T3 B<c>.W: 11110 S cond imm6 / 10 J1 0 J2 imm11. cond 14 and 15 are not this.
    if hw1 & 0xF800 != 0xF000 || (hw2 & 0xD000) != 0x8000 {
        return None;
    }
    let cond = (hw1 >> 6) & 0xF;
    if cond >= 14 {
        return None;
    }
    let s = u32::from((hw1 >> 10) & 1);
    let imm6 = u32::from(hw1 & 0x3F);
    let j1 = u32::from((hw2 >> 13) & 1);
    let j2 = u32::from((hw2 >> 11) & 1);
    let imm11 = u32::from(hw2 & 0x7FF);
    let i1 = 1 ^ (j1 ^ s);
    let i2 = 1 ^ (j2 ^ s);
    let packed = (s << 20) | (i1 << 19) | (i2 << 18) | (imm6 << 12) | (imm11 << 1);
    let offset = ((packed << 11) as i32) >> 11;
    Some(DecodedBranch {
        kind: "b.w",
        offset,
        len: 4,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontierRow {
    pub pc: u32,
    pub hits: u64,
    pub direction: &'static str,
    pub reached_target: u32,
    pub unreached_target: u32,
    pub cmp: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontierReport {
    pub corpus_files: usize,
    pub total_edges: usize,
    pub total_branches: usize,
    pub both_sided_branches: usize,
    pub one_sided_frontier_branches: usize,
    pub top: Vec<FrontierRow>,
}

pub fn format_report(report: &FrontierReport) -> String {
    let mut out = format!(
        "corpus_files: {}\ntotal_edges: {}\ntotal_branches: {}\nboth_sided_branches: {}\none_sided_frontier_branches: {}\n",
        report.corpus_files,
        report.total_edges,
        report.total_branches,
        report.both_sided_branches,
        report.one_sided_frontier_branches,
    );
    for row in &report.top {
        out.push_str(&format!(
            "pc: {:#010x} hits: {} {} reached_target: {:#010x} unreached_target: {:#010x}",
            row.pc, row.hits, row.direction, row.reached_target, row.unreached_target,
        ));
        if let Some((lhs, rhs)) = row.cmp {
            out.push_str(&format!(" cmp: {lhs:#x} {rhs:#x}"));
        }
        out.push('\n');
    }
    out
}

struct Pending {
    pc: u32,
    taken: u32,
    fallthrough: u32,
    cmp: Option<(u32, u32)>,
}

struct Site {
    taken: u64,
    not_taken: u64,
    taken_target: u32,
    fallthrough_target: u32,
    cmp: Option<(u32, u32)>,
}

#[derive(Default)]
pub struct BranchTrace {
    sites: BTreeMap<u32, Site>,
    pending: Option<Pending>,
    pending_cmp: Option<(u32, u32)>,
    last_pc: Option<u32>,
    last_len: u32,
}

impl BranchTrace {
    pub fn begin_input(&mut self) {
        self.pending = None;
        self.pending_cmp = None;
        self.last_pc = None;
        self.last_len = 0;
    }

    /// One retired instruction. `cmp` is the operand pair when this instruction
    /// is a compare. A conditional branch closes the basic block.
    pub fn note(
        &mut self,
        pc: u32,
        len: u32,
        branch: Option<&DecodedBranch>,
        cmp: Option<(u32, u32)>,
    ) {
        self.resolve(pc);
        let sequential = self
            .last_pc
            .map(|prev| pc == prev.wrapping_add(self.last_len))
            .unwrap_or(false);
        if !sequential {
            self.pending_cmp = None;
        }
        if let Some(pair) = cmp {
            self.pending_cmp = Some(pair);
        }
        if let Some(branch) = branch {
            let (taken, fallthrough) = branch.targets(pc);
            self.sites.entry(pc).or_insert(Site {
                taken: 0,
                not_taken: 0,
                taken_target: taken,
                fallthrough_target: fallthrough,
                cmp: None,
            });
            self.pending = Some(Pending {
                pc,
                taken,
                fallthrough,
                cmp: self.pending_cmp,
            });
            self.pending_cmp = None;
        }
        self.last_pc = Some(pc);
        self.last_len = len;
    }

    fn resolve(&mut self, pc: u32) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let Some(site) = self.sites.get_mut(&pending.pc) else {
            return;
        };
        if pc == pending.taken {
            site.taken += 1;
        } else if pc == pending.fallthrough {
            site.not_taken += 1;
        } else {
            return;
        }
        if pending.cmp.is_some() {
            site.cmp = pending.cmp;
        }
    }

    pub fn report(&self, corpus_files: usize, total_edges: usize, top: usize) -> FrontierReport {
        let mut both = 0usize;
        let mut one = Vec::new();
        for (pc, site) in &self.sites {
            let hits = site.taken + site.not_taken;
            if hits == 0 {
                continue;
            }
            if site.taken > 0 && site.not_taken > 0 {
                both += 1;
                continue;
            }
            let (direction, reached, unreached) = if site.not_taken == 0 {
                ("always_taken", site.taken_target, site.fallthrough_target)
            } else {
                (
                    "always_not_taken",
                    site.fallthrough_target,
                    site.taken_target,
                )
            };
            one.push(FrontierRow {
                pc: *pc,
                hits,
                direction,
                reached_target: reached,
                unreached_target: unreached,
                cmp: site.cmp,
            });
        }
        let one_sided = one.len();
        one.sort_by(|left, right| right.hits.cmp(&left.hits).then(left.pc.cmp(&right.pc)));
        one.truncate(top);
        FrontierReport {
            corpus_files,
            total_edges,
            total_branches: both + one_sided,
            both_sided_branches: both,
            one_sided_frontier_branches: one_sided,
            top: one,
        }
    }
}

/// Replay every input from the checkpoint and collect conditional-branch sides.
pub fn analyze(
    campaign: &mut Campaign,
    inputs: &[Vec<u8>],
    top: usize,
) -> Result<FrontierReport, String> {
    let mut trace = BranchTrace::default();
    let mut merged = vec![0u8; MAP_SIZE];
    for input in inputs {
        trace.begin_input();
        let ptr = &mut trace as *mut BranchTrace;
        campaign.exec_code_hook(input, on_branch as *const () as *mut c_void, ptr.cast())?;
        for (slot, hit) in merged.iter_mut().zip(campaign.coverage()) {
            if *hit > *slot {
                *slot = *hit;
            }
        }
    }
    Ok(trace.report(inputs.len(), edge_count(&merged), top))
}

pub extern "C" fn on_branch(uc: *mut c_void, address: u64, size: u32, user: *mut c_void) {
    if uc.is_null() || user.is_null() {
        return;
    }
    let trace = unsafe { &mut *(user as *mut BranchTrace) };
    let pc = (address as u32) & !1;
    let Some((buf, len)) = read_thumb(uc, address, size) else {
        trace.note(pc, size.max(2), None, None);
        return;
    };
    let code = &buf[..len];
    let branch = decode_cond_branch(code);
    let cmp = compare_operands(uc, code);
    trace.note(pc, len as u32, branch.as_ref(), cmp);
}

fn read_thumb(uc: *mut c_void, address: u64, size: u32) -> Option<([u8; 4], usize)> {
    if size != 2 && size != 4 {
        return None;
    }
    let mut buf = [0u8; 4];
    let first = if size >= 4 { 4 } else { 2 };
    if unsafe { uc_mem_read(uc, address, buf.as_mut_ptr().cast(), first) } != 0 {
        return None;
    }
    if first == 4 {
        return Some((buf, 4));
    }
    let hw = u16::from_le_bytes([buf[0], buf[1]]);
    if hw < 0xE800 {
        return Some((buf, 2));
    }
    if unsafe { uc_mem_read(uc, address, buf.as_mut_ptr().cast(), 4) } != 0 {
        return None;
    }
    Some((buf, 4))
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

    fn le2(hw: u16) -> Vec<u8> {
        hw.to_le_bytes().to_vec()
    }

    fn le4(hw1: u16, hw2: u16) -> Vec<u8> {
        let mut out = le2(hw1);
        out.extend_from_slice(&hw2.to_le_bytes());
        out
    }

    #[test]
    fn narrow_and_wide_conditional_branches_decode() {
        let bne = decode_cond_branch(&le2(0xD100)).unwrap();
        assert_eq!(bne.kind, "b");
        assert_eq!(bne.offset, 0);
        assert_eq!(bne.targets(0x0800_0100), (0x0800_0104, 0x0800_0102));

        let back = decode_cond_branch(&le2(0xD1FF)).unwrap();
        assert_eq!(back.offset, -2);
        assert_eq!(back.targets(0x20), (0x22, 0x22));

        assert!(decode_cond_branch(&le2(0xDE00)).is_none());
        assert!(decode_cond_branch(&le2(0xDF00)).is_none());

        let cbz = decode_cond_branch(&le2(0xB100)).unwrap();
        assert_eq!(cbz.kind, "cbz");
        assert_eq!(cbz.offset, 0);
        assert_eq!(cbz.targets(0x100), (0x104, 0x102));

        let cbz_far = decode_cond_branch(&le2(0xB308)).unwrap();
        assert_eq!(cbz_far.kind, "cbz");
        assert_eq!(cbz_far.offset, 66);
        assert_eq!(cbz_far.targets(0x1000), (0x1000 + 4 + 66, 0x1002));

        let cbnz = decode_cond_branch(&le2(0xB901)).unwrap();
        assert_eq!(cbnz.kind, "cbnz");
        assert_eq!(cbnz.offset, 0);

        // BEQ.W with imm32 == 2. S=0 J1=1 J2=1 imm6=0 imm11=1.
        let beq = decode_cond_branch(&le4(0xF000, 0xA801)).unwrap();
        assert_eq!(beq.kind, "b.w");
        assert_eq!(beq.len, 4);
        assert_eq!(beq.offset, 2);
        assert_eq!(beq.targets(0x0800_0100), (0x0800_0106, 0x0800_0104));

        // imm32 == -4. S=1 J1=1 J2=1 imm6=0x3F imm11=0x7FE.
        let back_w = decode_cond_branch(&le4(0xF43F, 0xAFFE)).unwrap();
        assert_eq!(back_w.offset, -4);
        assert_eq!(back_w.targets(0x200), (0x200, 0x204));

        assert!(decode_cond_branch(&le4(0xF380, 0xA800)).is_none());
        assert!(decode_cond_branch(&le2(0xE7FE)).is_none());
    }

    #[test]
    fn one_sided_branches_sort_by_hits_and_keep_the_compare() {
        let mut trace = BranchTrace::default();
        let branch = decode_cond_branch(&le2(0xD100)).unwrap();
        // Always taken, with a compare in the same block. Two hits.
        for _ in 0..2 {
            trace.note(0x100, 2, None, Some((0x30, 0x45)));
            trace.note(0x102, 2, Some(&branch), None);
            trace.note(0x106, 2, None, None);
        }
        // Both sides of a second branch.
        let other = DecodedBranch {
            kind: "b",
            offset: 0,
            len: 2,
        };
        trace.begin_input();
        trace.note(0x200, 2, Some(&other), None);
        trace.note(0x204, 2, None, None);
        trace.begin_input();
        trace.note(0x200, 2, Some(&other), None);
        trace.note(0x202, 2, None, None);

        let report = trace.report(3, 9, 30);
        assert_eq!(report.corpus_files, 3);
        assert_eq!(report.total_edges, 9);
        assert_eq!(report.total_branches, 2);
        assert_eq!(report.both_sided_branches, 1);
        assert_eq!(report.one_sided_frontier_branches, 1);
        assert_eq!(report.top.len(), 1);
        let row = &report.top[0];
        assert_eq!(row.pc, 0x102);
        assert_eq!(row.hits, 2);
        assert_eq!(row.direction, "always_taken");
        assert_eq!(row.reached_target, 0x106);
        assert_eq!(row.unreached_target, 0x104);
        assert_eq!(row.cmp, Some((0x30, 0x45)));
        let text = format_report(&report);
        assert!(text.contains("corpus_files: 3"), "{text}");
        assert!(text.contains("one_sided_frontier_branches: 1"), "{text}");
        assert!(text.contains("always_taken"), "{text}");
        assert!(text.contains("cmp: 0x30 0x45"), "{text}");
    }
}
