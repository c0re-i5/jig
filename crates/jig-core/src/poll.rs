/* SPDX-License-Identifier: MIT */
//! Deterministic poll satisfier for unmodeled MMIO reads.
//!
//! This is the same rule as ``rehost.poll``: the same instruction reading
//! the same unmodeled word ``threshold`` times, followed by a short
//! ``tst`` / ``and`` / ``cmp`` / ``lsls`` and a backward conditional
//! branch, returns the bit pattern that leaves the loop. A modeled read
//! is left alone. A store forgets a satisfied value so the guest can arm
//! the bit again.

use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Beq,
    Bne,
    Cmp,
}

#[derive(Clone, Copy, Debug)]
struct Condition {
    kind: Kind,
    mask: u32,
    immediate: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub count: u32,
    pub value: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Fresh {
    pub old: u32,
    pub new: u32,
    pub count: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Hit {
    pub value: u32,
    pub fresh: Option<Fresh>,
}

#[derive(Clone, Debug)]
pub struct PollState {
    pub enabled: bool,
    pub threshold: u32,
    pub sticky: BTreeMap<u32, u32>,
    pub runs: BTreeMap<(u32, u32), Run>,
}

impl PollState {
    pub fn new() -> Self {
        Self {
            enabled: true,
            threshold: 8,
            sticky: BTreeMap::new(),
            runs: BTreeMap::new(),
        }
    }

    pub fn observe_read<F, G>(
        &mut self,
        pc: u32,
        addr: u32,
        size: u32,
        value: u32,
        modeled: bool,
        read_half: F,
        read_reg: G,
    ) -> Hit
    where
        F: Fn(u32) -> Option<u32>,
        G: Fn(u32) -> u32,
    {
        let plain = Hit { value, fresh: None };
        if !self.enabled || !(size == 1 || size == 2 || size == 4) {
            return plain;
        }
        let word = addr & !3;
        if let Some(sticky) = self.sticky.get(&word).copied() {
            if !modeled {
                return Hit {
                    value: extract_lane(sticky, addr, size),
                    fresh: None,
                };
            }
        }
        let pc = pc & !1;
        if modeled {
            self.runs.remove(&(pc, word));
            return plain;
        }
        let current = value & lane_mask(size);
        let key = (pc, word);
        let run = match self.runs.get_mut(&key) {
            Some(run) if run.value == current => {
                run.count = run.count.saturating_add(1);
                *run
            }
            Some(run) => {
                *run = Run {
                    count: 1,
                    value: current,
                };
                *run
            }
            None => {
                let run = Run {
                    count: 1,
                    value: current,
                };
                self.runs.insert(key, run);
                run
            }
        };
        if run.count != self.threshold {
            return plain;
        }
        let Some(condition) = decode_poll(pc, read_half, read_reg) else {
            return plain;
        };
        let satisfied = apply_condition(current, size, condition);
        if satisfied == current {
            return plain;
        }
        let mut word_value = self.sticky.get(&word).copied().unwrap_or(0);
        let shift = 8 * (addr & 3);
        let lane = lane_mask(size);
        word_value = (word_value & !(lane << shift)) | ((satisfied & lane) << shift);
        self.sticky.insert(word, word_value);
        Hit {
            value: satisfied & lane,
            fresh: Some(Fresh {
                old: current,
                new: satisfied & lane,
                count: run.count,
            }),
        }
    }

    pub fn observe_write(&mut self, addr: u32, size: u32) {
        if !self.enabled || !(size == 1 || size == 2 || size == 4) {
            return;
        }
        let word = addr & !3;
        self.sticky.remove(&word);
        self.runs.retain(|key, _| key.1 != word);
    }
}

fn lane_mask(size: u32) -> u32 {
    if size >= 4 {
        0xFFFF_FFFF
    } else {
        (1u32 << (8 * size)) - 1
    }
}

fn extract_lane(word: u32, addr: u32, size: u32) -> u32 {
    let shift = 8 * (addr & 3);
    (word >> shift) & lane_mask(size)
}

fn thumb_length(first: u32) -> u32 {
    if (first & 0xFFFF) >> 11 >= 0x1D {
        4
    } else {
        2
    }
}

fn sign8(value: u32) -> i32 {
    let value = (value & 0xFF) as i32;
    if value & 0x80 != 0 {
        value - 0x100
    } else {
        value
    }
}

fn decode_poll<F, G>(pc: u32, read_half: F, read_reg: G) -> Option<Condition>
where
    F: Fn(u32) -> Option<u32>,
    G: Fn(u32) -> u32,
{
    let first = read_half(pc)? & 0xFFFF;
    let length = thumb_length(first);
    let second = if length == 4 {
        read_half(pc.wrapping_add(2))? & 0xFFFF
    } else {
        0
    };
    let rt = load_destination(first, if length == 4 { Some(second) } else { None })?;
    let mut cursor = pc.wrapping_add(length);
    let mut tested = rt;
    let mut and_mask: Option<u32> = None;
    let mut compare: Option<u32> = None;
    let mut shift_test = false;
    for _ in 0..6 {
        let half = read_half(cursor)? & 0xFFFF;
        let step = thumb_length(half);
        let other = if step == 4 {
            read_half(cursor.wrapping_add(2))? & 0xFFFF
        } else {
            0
        };
        if step == 2 && half & 0xF000 == 0xD000 && half & 0x0E00 != 0x0E00 {
            let target = cursor as i64 + 4 + sign8(half) as i64 * 2;
            let origin = pc as i64;
            if !(origin - 64 <= target && target <= origin) {
                return None;
            }
            let cond = (half >> 8) & 0xF;
            if matches!(cond, 4 | 5) && shift_test {
                if let Some(mask) = and_mask {
                    let kind = if cond == 4 { Kind::Bne } else { Kind::Beq };
                    return Some(Condition {
                        kind,
                        mask,
                        immediate: 0,
                    });
                }
            }
            if cond != 0 && cond != 1 {
                return None;
            }
            if let Some(compare) = compare {
                let mask = and_mask.unwrap_or(0xFFFF_FFFF);
                let mut immediate = compare;
                if cond == 0 {
                    let bit = mask & mask.wrapping_neg();
                    immediate ^= if bit == 0 { 1 } else { bit };
                }
                return Some(Condition {
                    kind: Kind::Cmp,
                    mask,
                    immediate,
                });
            }
            let mask = and_mask?;
            let kind = if cond == 0 { Kind::Beq } else { Kind::Bne };
            return Some(Condition {
                kind,
                mask,
                immediate: 0,
            });
        }
        if let Some((op, dest, mask, imm)) = match_alu(
            half,
            if step == 4 { Some(other) } else { None },
            tested,
            &read_reg,
        ) {
            match op {
                "and" => {
                    and_mask = Some(mask);
                    tested = dest;
                    shift_test = false;
                }
                "tst" => {
                    and_mask = Some(mask);
                    shift_test = false;
                }
                "cmp" => {
                    compare = Some(imm);
                    shift_test = false;
                }
                "shift" => {
                    and_mask = Some(mask);
                    tested = dest;
                    shift_test = true;
                }
                _ => {}
            }
        }
        cursor = cursor.wrapping_add(step);
    }
    None
}

fn apply_condition(value: u32, size: u32, condition: Condition) -> u32 {
    let lane = lane_mask(size);
    let value = value & lane;
    let mask = condition.mask & lane;
    let immediate = condition.immediate & lane;
    match condition.kind {
        Kind::Beq => {
            if mask == 0 || value & mask != 0 {
                value
            } else {
                (value | mask) & lane
            }
        }
        Kind::Bne => value & !mask & lane,
        Kind::Cmp => (value & !mask) | (immediate & mask),
    }
}

fn match_alu<G>(
    first: u32,
    second: Option<u32>,
    tested: u32,
    read_reg: &G,
) -> Option<(&'static str, u32, u32, u32)>
where
    G: Fn(u32) -> u32,
{
    let Some(second) = second else {
        if first & 0xF800 == 0x2800 && (first >> 8) & 7 == tested {
            let mask = if tested < 8 { 0xFF } else { 0xFFFF_FFFF };
            return Some(("cmp", tested, mask, first & 0xFF));
        }
        if first & 0xFFC0 == 0x4000 {
            let rd = first & 7;
            let rm = (first >> 3) & 7;
            if rd == tested && rm != tested {
                return Some(("and", rd, read_reg(rm), 0));
            }
        }
        if first & 0xF800 == 0x0000 {
            let imm = (first >> 6) & 0x1F;
            let rm = (first >> 3) & 7;
            let rd = first & 7;
            if imm != 0 && rm == tested {
                return Some(("shift", rd, 1u32 << (31 - imm), 0));
            }
        }
        if first & 0xFFC0 == 0x4200 {
            let rn = first & 7;
            let rm = (first >> 3) & 7;
            if rn == tested {
                return Some(("tst", rn, read_reg(rm), 0));
            }
        }
        return None;
    };
    let (op, rn, rd, immediate) = thumb2_imm_alu(first, second)?;
    if op == "tst" && rn == tested {
        return Some(("tst", rn, immediate, 0));
    }
    if op == "and" && rn == tested {
        return Some(("and", rd, immediate, 0));
    }
    if op == "cmp" && rn == tested {
        return Some(("cmp", rn, 0xFFFF_FFFF, immediate));
    }
    None
}

fn thumb2_imm_alu(first: u32, second: u32) -> Option<(&'static str, u32, u32, u32)> {
    if first & 0xF800 != 0xF000 || second & 0x8000 != 0 {
        return None;
    }
    let opcode = (first >> 4) & 0x3F;
    let rn = first & 0xF;
    let rd = (second >> 8) & 0xF;
    let immediate = expand_imm(first, second);
    if opcode == 0x00 {
        return Some(("and", rn, rd, immediate));
    }
    if opcode == 0x01 && rd == 0xF {
        return Some(("tst", rn, rd, immediate));
    }
    if opcode == 0x1B && rd == 0xF {
        return Some(("cmp", rn, rd, immediate));
    }
    None
}

fn expand_imm(first: u32, second: u32) -> u32 {
    let i = (first >> 10) & 1;
    let imm3 = (second >> 12) & 7;
    let imm8 = second & 0xFF;
    let packed = (i << 11) | (imm3 << 8) | imm8;
    if packed >> 10 == 0 {
        let base = packed & 0xFF;
        return match (packed >> 8) & 3 {
            0 => base,
            1 => (base << 16) | base,
            2 => (base << 24) | (base << 8),
            _ => (base << 24) | (base << 16) | (base << 8) | base,
        };
    }
    let unrotated = 0x80 | (packed & 0x7F);
    let rotate = (packed >> 7) & 0x1F;
    ror(unrotated, rotate)
}

fn ror(value: u32, bits: u32) -> u32 {
    let bits = bits & 31;
    if bits == 0 {
        value
    } else {
        value.rotate_right(bits)
    }
}

fn load_destination(first: u32, second: Option<u32>) -> Option<u32> {
    let Some(second) = second else {
        if first & 0xF800 == 0x6800 {
            return Some(first & 7);
        }
        if first & 0xF800 == 0x7800 || first & 0xF800 == 0x8800 {
            return Some(first & 7);
        }
        if first & 0xFE00 == 0x5800 {
            return Some(first & 7);
        }
        return None;
    };
    if first & 0xFFF0 == 0xF8D0 || first & 0xFFF0 == 0xF8B0 || first & 0xFFF0 == 0xF890 {
        return Some((second >> 12) & 0xF);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_of(bytes: &[u8]) -> impl Fn(u32) -> Option<u32> + '_ {
        move |addr| {
            let addr = addr as usize;
            if addr + 1 >= bytes.len() {
                return None;
            }
            Some(u32::from(bytes[addr]) | (u32::from(bytes[addr + 1]) << 8))
        }
    }

    #[test]
    fn decode_matches_gcc_ready_bit_loops() {
        let blob = [0x03, 0x68, 0x13, 0xF0, 0x00, 0x7F, 0xFB, 0xD0];
        let condition = decode_poll(0, memory_of(&blob), |_| 0).unwrap();
        assert!(matches!(condition.kind, Kind::Beq));
        assert_eq!(condition.mask, 1 << 25);

        let shifted = [0xD3, 0xF8, 0x00, 0x24, 0xD2, 0x07, 0xFB, 0xD5];
        let condition = decode_poll(0, memory_of(&shifted), |_| 0).unwrap();
        assert!(matches!(condition.kind, Kind::Beq));
        assert_eq!(condition.mask, 1);
    }

    #[test]
    fn beq_sets_the_tested_bit_on_the_threshold_read_only() {
        // ldr r0, [r1]; ands r0, r2; beq back. r2 is 1.
        let blob = [0x08, 0x68, 0x10, 0x40, 0xFC, 0xD0];
        let mut poll = PollState::new();
        for n in 1..8 {
            let hit = poll.observe_read(0, 0x4000_7400, 4, 0, false, memory_of(&blob), |reg| {
                if reg == 2 {
                    1
                } else {
                    0
                }
            });
            assert_eq!(hit.value, 0, "read {n}");
            assert!(hit.fresh.is_none());
        }
        let hit = poll.observe_read(0, 0x4000_7400, 4, 0, false, memory_of(&blob), |reg| {
            if reg == 2 {
                1
            } else {
                0
            }
        });
        assert_eq!(hit.value, 1);
        assert_eq!(hit.fresh.unwrap().count, 8);
        assert_eq!(poll.sticky.get(&0x4000_7400), Some(&1));
        // A later unmodeled read returns the sticky word without counting again.
        let hit = poll.observe_read(0, 0x4000_7400, 4, 0, false, memory_of(&blob), |_| 0);
        assert_eq!(hit.value, 1);
        assert!(hit.fresh.is_none());
    }

    #[test]
    fn write_drops_the_sticky_value_and_a_modeled_read_is_kept() {
        let blob = [0x08, 0x68, 0x10, 0x40, 0xFC, 0xD0];
        let mut poll = PollState::new();
        for _ in 0..8 {
            poll.observe_read(0, 0x4002_200C, 4, 0, false, memory_of(&blob), |reg| {
                if reg == 2 {
                    1
                } else {
                    0
                }
            });
        }
        poll.observe_write(0x4002_200C, 4);
        assert!(poll.sticky.is_empty());
        let hit = poll.observe_read(0, 0x4002_200C, 4, 0x20, true, memory_of(&blob), |_| 0);
        assert_eq!(hit.value, 0x20);
        assert!(hit.fresh.is_none());
    }

    #[test]
    fn bne_clears_the_tested_bit() {
        let blob = [0x08, 0x68, 0x10, 0x40, 0xFC, 0xD1];
        let mut poll = PollState::new();
        for _ in 0..7 {
            let hit = poll.observe_read(0, 0x4000_7400, 4, 1, false, memory_of(&blob), |reg| {
                if reg == 2 {
                    1
                } else {
                    0
                }
            });
            assert_eq!(hit.value, 1);
        }
        let hit = poll.observe_read(0, 0x4000_7400, 4, 1, false, memory_of(&blob), |reg| {
            if reg == 2 {
                1
            } else {
                0
            }
        });
        assert_eq!(hit.value, 0);
        assert!(matches!(
            hit.fresh,
            Some(Fresh {
                old: 1,
                new: 0,
                count: 8
            })
        ));
    }
}
