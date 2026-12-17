/* SPDX-License-Identifier: MIT */
//! Thumb and Thumb-2 comparison tracing for one LibAFL tracing pass.
//!
//! The code hook is installed only around [`crate::campaign::Campaign::exec_traced`]
//! and removed before that call returns. Havoc executions never install it.
//!
//! Logged pairs are capped and de-duplicated so a countdown or a status-bit
//! poll cannot fill the [`libafl::observers::CmpValuesMetadata`] list that
//! `I2SRandReplace` walks.

use std::os::raw::c_void;

use libafl::observers::{CmpMap, CmpValues};
use libafl::Error;
use libafl_bolts::tuples::RefIndexable;
use libafl_bolts::HasLen;
use serde::Serialize;

use crate::unicorn_ffi::{self, uc_mem_read, uc_reg_read};

/// Unique operand pairs kept from one traced execution.
pub const MAX_CMP_PAIRS: usize = 64;

/// One compare the tracing pass observed, already narrowed to the width
/// `I2SRandReplace` should search for in the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedCmp {
    pub left: u32,
    pub right: u32,
    /// 1, 2, or 4.
    pub width: u8,
}

impl LoggedCmp {
    pub(crate) fn to_values(&self) -> CmpValues {
        match self.width {
            1 => CmpValues::U8((self.left as u8, self.right as u8, false)),
            2 => CmpValues::U16((self.left as u16, self.right as u16, false)),
            _ => CmpValues::U32((self.left, self.right, false)),
        }
    }
}

/// Map the tracing hook fills. [`libafl::observers::StdCmpObserver`] copies it
/// into [`libafl::observers::CmpValuesMetadata`] after the pass.
#[derive(Debug, Default, Serialize)]
pub struct ThumbCmpMap {
    entries: Vec<CmpValues>,
}

impl ThumbCmpMap {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn replace(&mut self, pairs: &[LoggedCmp]) {
        self.entries.clear();
        self.entries.extend(pairs.iter().map(LoggedCmp::to_values));
    }
}

impl HasLen for ThumbCmpMap {
    fn len(&self) -> usize {
        self.entries.len()
    }
}

impl CmpMap for ThumbCmpMap {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn executions_for(&self, idx: usize) -> usize {
        usize::from(idx < self.entries.len())
    }

    fn usable_executions_for(&self, idx: usize) -> usize {
        self.executions_for(idx)
    }

    fn values_of(&self, idx: usize, execution: usize) -> Option<CmpValues> {
        if execution == 0 {
            self.entries.get(idx).cloned()
        } else {
            None
        }
    }

    fn reset(&mut self) -> Result<(), Error> {
        self.entries.clear();
        Ok(())
    }
}

/// Executor that only calls the harness. It does not install LibAFL's
/// in-process crash handler, so it can sit beside the havoc executor.
pub struct TraceExecutor<'a, H, OT> {
    harness: &'a mut H,
    observers: OT,
}

impl<'a, H, OT> TraceExecutor<'a, H, OT> {
    pub fn new(harness: &'a mut H, observers: OT) -> Self {
        Self { harness, observers }
    }
}

impl<EM, H, I, S, Z, OT> libafl::executors::Executor<EM, I, S, Z> for TraceExecutor<'_, H, OT>
where
    H: FnMut(&I) -> libafl::executors::ExitKind,
{
    fn run_target(
        &mut self,
        _fuzzer: &mut Z,
        _state: &mut S,
        _mgr: &mut EM,
        input: &I,
    ) -> Result<libafl::executors::ExitKind, Error> {
        Ok((self.harness)(input))
    }
}

impl<H, OT> libafl::executors::HasObservers for TraceExecutor<'_, H, OT> {
    type Observers = OT;

    fn observers(&self) -> RefIndexable<&Self::Observers, Self::Observers> {
        RefIndexable::from(&self.observers)
    }

    fn observers_mut(&mut self) -> RefIndexable<&mut Self::Observers, Self::Observers> {
        RefIndexable::from(&mut self.observers)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedCmp {
    pub kind: &'static str,
    pub left_reg: u8,
    pub right_reg: Option<u8>,
    pub immediate: Option<u32>,
    /// Narrow `CMP`/`SUBS` immediate, or a byte load / `UXTB` feeding an operand.
    pub byte_hint: bool,
    pub shift_type: u8,
    pub shift_amount: u8,
}

impl DecodedCmp {
    fn imm(kind: &'static str, left: u8, immediate: u32, byte_hint: bool) -> Self {
        Self {
            kind,
            left_reg: left,
            right_reg: None,
            immediate: Some(immediate),
            byte_hint,
            shift_type: 0,
            shift_amount: 0,
        }
    }

    fn reg(kind: &'static str, left: u8, right: u8, shift_type: u8, shift_amount: u8) -> Self {
        Self {
            kind,
            left_reg: left,
            right_reg: Some(right),
            immediate: None,
            byte_hint: false,
            shift_type,
            shift_amount,
        }
    }
}

#[derive(Default)]
pub struct CmpTrace {
    pairs: Vec<LoggedCmp>,
    pending_reg: Option<u8>,
    pending_size: u8,
    pending_at: u64,
}

impl CmpTrace {
    fn observe(&mut self, uc: *mut c_void, address: u64, size: u32) {
        if self.pairs.len() >= MAX_CMP_PAIRS {
            self.clear_pending();
            return;
        }
        let Some((buf, len)) = read_insn(uc, address, size) else {
            self.clear_pending();
            return;
        };
        let code = &buf[..len];
        let pending = if self.pending_reg.is_some() && self.pending_at == address {
            self.pending_reg.map(|reg| (reg, self.pending_size))
        } else {
            None
        };
        self.clear_pending();
        if let Some(decoded) = decode_compare(code) {
            if let Some(logged) = materialize(&decoded, uc, pending) {
                self.push(logged);
            }
            return;
        }
        if let Some((reg, width)) = decode_load(code) {
            self.pending_reg = Some(reg);
            self.pending_size = width;
            self.pending_at = address + len as u64;
        }
    }

    fn push(&mut self, logged: LoggedCmp) {
        if self.pairs.len() >= MAX_CMP_PAIRS {
            return;
        }
        if self.pairs.iter().any(|item| {
            item.left == logged.left && item.right == logged.right && item.width == logged.width
        }) {
            return;
        }
        self.pairs.push(logged);
    }

    fn clear_pending(&mut self) {
        self.pending_reg = None;
        self.pending_size = 0;
        self.pending_at = 0;
    }

    pub(crate) fn take(&mut self) -> Vec<LoggedCmp> {
        std::mem::take(&mut self.pairs)
    }
}

/// Unicorn code hook. Installed for one traced replay and deleted immediately after.
pub extern "C" fn on_cmp_code(uc: *mut c_void, address: u64, size: u32, user: *mut c_void) {
    if uc.is_null() || user.is_null() {
        return;
    }
    let trace = unsafe { &mut *(user as *mut CmpTrace) };
    trace.observe(uc, address, size);
}

pub fn decode_compare(code: &[u8]) -> Option<DecodedCmp> {
    if code.len() < 2 {
        return None;
    }
    let hw1 = u16::from_le_bytes([code[0], code[1]]);
    if code.len() >= 4 && hw1 >= 0xE800 {
        let hw2 = u16::from_le_bytes([code[2], code[3]]);
        return decode_wide(hw1, hw2);
    }
    decode_narrow(hw1)
}

/// A plain load or extend whose destination the next compare may consume.
/// The `u8` is the access width in bytes.
pub fn decode_load(code: &[u8]) -> Option<(u8, u8)> {
    if code.len() < 2 {
        return None;
    }
    let hw = u16::from_le_bytes([code[0], code[1]]);
    if code.len() >= 4 && hw >= 0xE800 {
        let hw2 = u16::from_le_bytes([code[2], code[3]]);
        let reg = ((hw2 >> 12) & 0xF) as u8;
        return match hw & 0xFFF0 {
            0xF890 => Some((reg, 1)),
            0xF8B0 => Some((reg, 2)),
            0xF8D0 => Some((reg, 4)),
            _ => None,
        };
    }
    // UXTB / UXTH: 1010 0010 11 / 01 Rm Rd. The destination is the low 3 bits.
    if hw & 0xFFC0 == 0xA2C0 {
        return Some(((hw & 7) as u8, 1));
    }
    if hw & 0xFFC0 == 0xA280 {
        return Some(((hw & 7) as u8, 2));
    }
    let rt = (hw & 7) as u8;
    if hw & 0xF800 == 0x6800 {
        return Some((rt, 4));
    }
    if hw & 0xF800 == 0x7800 {
        return Some((rt, 1));
    }
    if hw & 0xF800 == 0x8800 {
        return Some((rt, 2));
    }
    if hw & 0xF800 == 0x4800 {
        return Some((((hw >> 8) & 7) as u8, 4));
    }
    if hw & 0xFE00 == 0x5800 {
        return Some((rt, 4));
    }
    if hw & 0xFE00 == 0x5C00 {
        return Some((rt, 1));
    }
    if hw & 0xFE00 == 0x5A00 {
        return Some((rt, 2));
    }
    if hw & 0xFE00 == 0x5600 {
        return Some((rt, 1));
    }
    if hw & 0xFE00 == 0x5E00 {
        return Some((rt, 2));
    }
    None
}

/// ThumbExpandImm. `None` is the UNPREDICTABLE pattern (imm8 == 0 with a replicate).
pub fn thumb_expand_imm(imm12: u32) -> Option<u32> {
    let imm12 = imm12 & 0xFFF;
    if (imm12 >> 10) == 0 {
        let imm8 = imm12 & 0xFF;
        let kind = (imm12 >> 8) & 0x3;
        return match kind {
            0 => Some(imm8),
            _ if imm8 == 0 => None,
            1 => Some((imm8 << 16) | imm8),
            2 => Some((imm8 << 24) | (imm8 << 8)),
            _ => Some((imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8),
        };
    }
    let unrotated = 0x80 | (imm12 & 0x7F);
    let rotation = (imm12 >> 7) & 0x1F;
    Some(unrotated.rotate_right(rotation))
}

pub fn apply_shift(value: u32, shift_type: u8, amount: u8) -> Option<u32> {
    if amount == 0 {
        return if shift_type == 0 { Some(value) } else { None };
    }
    let amount = u32::from(amount);
    match shift_type {
        0 => Some(value.wrapping_shl(amount)),
        1 => Some(value >> amount),
        2 => Some(((value as i32) >> amount) as u32),
        3 => Some(value.rotate_right(amount)),
        _ => None,
    }
}

fn decode_narrow(hw: u16) -> Option<DecodedCmp> {
    // CMP (immediate) T1: 00101 Rn imm8.
    if hw & 0xF800 == 0x2800 {
        return Some(DecodedCmp::imm(
            "cmp",
            ((hw >> 8) & 7) as u8,
            u32::from(hw & 0xFF),
            true,
        ));
    }
    // SUB (immediate) T2: 00111 Rn imm8. Flags are Rn - imm8.
    if hw & 0xF800 == 0x3800 {
        return Some(DecodedCmp::imm(
            "subs",
            ((hw >> 8) & 7) as u8,
            u32::from(hw & 0xFF),
            true,
        ));
    }
    // SUB (immediate) T1: 0001111 imm3 Rn Rd.
    if hw & 0xFE00 == 0x1E00 {
        return Some(DecodedCmp::imm(
            "subs",
            ((hw >> 3) & 7) as u8,
            u32::from((hw >> 6) & 7),
            true,
        ));
    }
    // SUB (register) T1: 0001101 Rm Rn Rd. Flags are Rn - Rm.
    if hw & 0xFE00 == 0x1A00 {
        return Some(DecodedCmp::reg(
            "subs",
            ((hw >> 3) & 7) as u8,
            ((hw >> 6) & 7) as u8,
            0,
            0,
        ));
    }
    // TST (register) T1: 0100001000 Rm Rn.
    if hw & 0xFFC0 == 0x4200 {
        return Some(DecodedCmp::reg(
            "tst",
            (hw & 7) as u8,
            ((hw >> 3) & 7) as u8,
            0,
            0,
        ));
    }
    // CMP (register) T1: 0100001010 Rm Rn.
    if hw & 0xFFC0 == 0x4280 {
        return Some(DecodedCmp::reg(
            "cmp",
            (hw & 7) as u8,
            ((hw >> 3) & 7) as u8,
            0,
            0,
        ));
    }
    // CMN (register) T1: 0100001011 Rm Rn.
    if hw & 0xFFC0 == 0x42C0 {
        return Some(DecodedCmp::reg(
            "cmn",
            (hw & 7) as u8,
            ((hw >> 3) & 7) as u8,
            0,
            0,
        ));
    }
    // CMP (register) T2, high registers: 01000101 N Rm Rn.
    if hw & 0xFF00 == 0x4500 {
        let rn = ((((hw >> 7) & 1) << 3) | (hw & 7)) as u8;
        let rm = ((hw >> 3) & 0xF) as u8;
        return Some(DecodedCmp::reg("cmp", rn, rm, 0, 0));
    }
    None
}

fn decode_wide(hw1: u16, hw2: u16) -> Option<DecodedCmp> {
    // Modified-immediate and shifted-register forms both keep bit 15 of the
    // second halfword clear. Other 32-bit data-processing shapes do not.
    if hw2 & 0x8000 != 0 {
        return None;
    }
    let rn = (hw1 & 0xF) as u8;
    let rd = ((hw2 >> 8) & 0xF) as u8;
    let imm12 = (((u32::from(hw1) >> 10) & 1) << 11)
        | (((u32::from(hw2) >> 12) & 7) << 8)
        | (u32::from(hw2) & 0xFF);
    if let Some(expanded) = thumb_expand_imm(imm12) {
        match hw1 & 0xFBF0 {
            // SUB / CMP (immediate). CMP is Rd == 15.
            0xF1B0 if rd == 15 => return Some(DecodedCmp::imm("cmp", rn, expanded, false)),
            0xF1B0 => return Some(DecodedCmp::imm("subs", rn, expanded, false)),
            // CMN (immediate) is ADD with Rd == 15.
            0xF110 if rd == 15 => return Some(DecodedCmp::imm("cmn", rn, expanded, false)),
            // TST (immediate) is AND with Rd == 15.
            0xF010 if rd == 15 => return Some(DecodedCmp::imm("tst", rn, expanded, false)),
            // TEQ (immediate) is EOR with Rd == 15.
            0xF090 if rd == 15 => return Some(DecodedCmp::imm("teq", rn, expanded, false)),
            _ => {}
        }
    }
    let form = hw1 & 0xFFF0;
    if !matches!(form, 0xEBB0 | 0xEA90 | 0xEA10 | 0xEA50) {
        return None;
    }
    let rm = (hw2 & 0xF) as u8;
    let shift_amount = ((((hw2 >> 12) & 7) << 2) | ((hw2 >> 6) & 3)) as u8;
    let shift_type = ((hw2 >> 4) & 3) as u8;
    let kind = match form {
        0xEBB0 if rd == 15 => "cmp",
        0xEBB0 => "subs",
        0xEA90 if rd == 15 => "cmn",
        0xEA10 if rd == 15 => "tst",
        0xEA50 if rd == 15 => "teq",
        _ => return None,
    };
    Some(DecodedCmp::reg(kind, rn, rm, shift_type, shift_amount))
}

/// Concrete operands of a compare, including the equal case frontier reporting keeps.
pub fn compare_operands(uc: *mut c_void, code: &[u8]) -> Option<(u32, u32)> {
    let decoded = decode_compare(code)?;
    if decoded.left_reg == 15 || decoded.right_reg == Some(15) {
        return None;
    }
    let left = read_gpr(uc, decoded.left_reg)?;
    let right = if let Some(immediate) = decoded.immediate {
        immediate
    } else {
        let reg = decoded.right_reg?;
        let raw = read_gpr(uc, reg)?;
        apply_shift(raw, decoded.shift_type, decoded.shift_amount)?
    };
    Some((left, right))
}

fn materialize(
    decoded: &DecodedCmp,
    uc: *mut c_void,
    pending: Option<(u8, u8)>,
) -> Option<LoggedCmp> {
    if decoded.left_reg == 15 || decoded.right_reg == Some(15) {
        return None;
    }
    let left = read_gpr(uc, decoded.left_reg)?;
    let right = if let Some(immediate) = decoded.immediate {
        immediate
    } else {
        let reg = decoded.right_reg?;
        let raw = read_gpr(uc, reg)?;
        apply_shift(raw, decoded.shift_type, decoded.shift_amount)?
    };
    let mut byte_hint = decoded.byte_hint;
    let mut forced = 0u8;
    if let Some((reg, size)) = pending {
        if reg == decoded.left_reg || decoded.right_reg == Some(reg) {
            match size {
                1 => byte_hint = true,
                2 => forced = 2,
                4 => forced = 4,
                _ => {}
            }
        }
    }
    classify(left, right, byte_hint, forced)
}

/// Pick the width `I2SRandReplace` searches. A byte compare or `UXTB`/`LDRB`
/// that fits in `u8` is one byte. Anything that fits in `u16` is two bytes,
/// and the rest is a word. A preceding halfword or word load keeps that width
/// so a small numeric value still patches the field it was loaded from.
pub fn classify(left: u32, right: u32, byte_hint: bool, forced: u8) -> Option<LoggedCmp> {
    if left == right {
        return None;
    }
    let fits8 = left <= 0xFF && right <= 0xFF;
    let fits16 = left <= 0xFFFF && right <= 0xFFFF;
    let mut width = if byte_hint && fits8 {
        1
    } else if fits16 {
        2
    } else {
        4
    };
    if forced == 4 {
        width = 4;
    } else if forced == 2 && width < 2 {
        width = 2;
    }
    Some(LoggedCmp { left, right, width })
}

fn read_gpr(uc: *mut c_void, index: u8) -> Option<u32> {
    let reg = match index {
        0..=12 => unicorn_ffi::UC_ARM_REG_R0 + u32::from(index),
        13 => unicorn_ffi::UC_ARM_REG_SP,
        14 => unicorn_ffi::UC_ARM_REG_LR,
        _ => return None,
    };
    let mut value = 0u64;
    if unsafe { uc_reg_read(uc, reg as i32, &mut value) } != 0 {
        return None;
    }
    Some(value as u32)
}

fn read_insn(uc: *mut c_void, address: u64, size: u32) -> Option<([u8; 4], usize)> {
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

/// USART1 gate. Four RX bytes are assembled little-endian and compared with
/// `CMP.W` against `magic`. Only that word reaches `secret_pc`.
pub struct MagicGate {
    pub image: Vec<u8>,
    pub secret_pc: u32,
    pub magic: u32,
    pub cmp_off: usize,
}

impl MagicGate {
    pub fn input(&self) -> Vec<u8> {
        self.magic.to_le_bytes().to_vec()
    }
}

pub fn magic_gate() -> MagicGate {
    const FLASH: u32 = 0x0800_0000;
    const MAGIC: u32 = 0x5A3C_9E17;
    const SP: u32 = 0x2000_2000;
    let mut image = Vec::with_capacity(64);
    push_u32(&mut image, SP);
    push_u32(&mut image, (FLASH + 8) | 1);
    // r4 = USART1 (0x40013800). r6 = magic.
    push_mov16(&mut image, 4, 0x3800, false);
    push_mov16(&mut image, 4, 0x4001, true);
    push_mov16(&mut image, 6, (MAGIC & 0xFFFF) as u16, false);
    push_mov16(&mut image, 6, (MAGIC >> 16) as u16, true);
    push_u16(&mut image, 0x7920); // ldrb r0, [r4, #4]
    push_u16(&mut image, 0x7921); // ldrb r1, [r4, #4]
    push_u16(&mut image, 0x0209); // lsls r1, r1, #8
    push_u16(&mut image, 0x4308); // orrs r0, r1
    push_u16(&mut image, 0x7921);
    push_u16(&mut image, 0x0409); // lsls r1, r1, #16
    push_u16(&mut image, 0x4308);
    push_u16(&mut image, 0x7921);
    push_u16(&mut image, 0x0609); // lsls r1, r1, #24
    push_u16(&mut image, 0x4308);
    let cmp_off = image.len();
    push_u16(&mut image, 0xEBB0); // cmp.w r0, r6
    push_u16(&mut image, 0x0F06);
    push_u16(&mut image, 0xD100); // bne.n past the secret bkpt
    let secret_off = image.len() as u32;
    push_u16(&mut image, 0xBE01); // bkpt #1
    push_u16(&mut image, 0xBE00); // bkpt #0
    MagicGate {
        image,
        secret_pc: FLASH + secret_off,
        magic: MAGIC,
        cmp_off,
    }
}

fn push_mov16(out: &mut Vec<u8>, reg: u8, imm16: u16, movt: bool) {
    let imm4 = (imm16 >> 12) & 0xF;
    let bit = (imm16 >> 11) & 1;
    let imm3 = (imm16 >> 8) & 7;
    let imm8 = imm16 & 0xFF;
    let prefix = if movt { 0xF2C0 } else { 0xF240 };
    let hw1 = prefix | (bit << 10) | imm4;
    let hw2 = (imm3 << 12) | (u16::from(reg) << 8) | imm8;
    push_u16(out, hw1);
    push_u16(out, hw2);
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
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

    fn regs(pairs: &[(u8, u32)]) -> [u32; 16] {
        let mut regs = [0u32; 16];
        for (index, value) in pairs {
            regs[*index as usize] = *value;
        }
        regs
    }

    fn with_regs(
        decoded: &DecodedCmp,
        regs: &[u32; 16],
        pending: Option<(u8, u8)>,
    ) -> Option<LoggedCmp> {
        // materialize reads Unicorn. The pure path below mirrors it for unit tests.
        if decoded.left_reg == 15 || decoded.right_reg == Some(15) {
            return None;
        }
        let left = regs[decoded.left_reg as usize];
        let right = if let Some(immediate) = decoded.immediate {
            immediate
        } else {
            let reg = decoded.right_reg?;
            apply_shift(regs[reg as usize], decoded.shift_type, decoded.shift_amount)?
        };
        let mut byte_hint = decoded.byte_hint;
        let mut forced = 0u8;
        if let Some((reg, size)) = pending {
            if reg == decoded.left_reg || decoded.right_reg == Some(reg) {
                match size {
                    1 => byte_hint = true,
                    2 => forced = 2,
                    4 => forced = 4,
                    _ => {}
                }
            }
        }
        classify(left, right, byte_hint, forced)
    }

    #[test]
    fn narrow_compares_decode() {
        let cmp_imm = decode_compare(&le2(0x2B4A)).unwrap();
        assert_eq!(cmp_imm.kind, "cmp");
        assert_eq!(cmp_imm.left_reg, 3);
        assert_eq!(cmp_imm.immediate, Some(0x4A));
        assert!(cmp_imm.byte_hint);

        let cmp_lo = decode_compare(&le2(0x4291)).unwrap();
        assert_eq!(
            (cmp_lo.kind, cmp_lo.left_reg, cmp_lo.right_reg),
            ("cmp", 1, Some(2))
        );

        let cmp_hi = decode_compare(&le2(0x45C8)).unwrap();
        assert_eq!(
            (cmp_hi.kind, cmp_hi.left_reg, cmp_hi.right_reg),
            ("cmp", 8, Some(9))
        );

        let tst = decode_compare(&le2(0x4211)).unwrap();
        assert_eq!((tst.kind, tst.left_reg, tst.right_reg), ("tst", 1, Some(2)));

        let cmn = decode_compare(&le2(0x42D1)).unwrap();
        assert_eq!((cmn.kind, cmn.left_reg, cmn.right_reg), ("cmn", 1, Some(2)));

        let subs_reg = decode_compare(&le2(0x1A88)).unwrap();
        assert_eq!(
            (subs_reg.kind, subs_reg.left_reg, subs_reg.right_reg),
            ("subs", 1, Some(2))
        );

        let subs_imm3 = decode_compare(&le2(0x1EC8)).unwrap();
        assert_eq!(
            (
                subs_imm3.kind,
                subs_imm3.left_reg,
                subs_imm3.immediate,
                subs_imm3.byte_hint
            ),
            ("subs", 1, Some(3), true)
        );

        let subs_imm8 = decode_compare(&le2(0x3C10)).unwrap();
        assert_eq!(
            (subs_imm8.kind, subs_imm8.left_reg, subs_imm8.immediate),
            ("subs", 4, Some(0x10))
        );
    }

    #[test]
    fn wide_compares_decode() {
        let cmp_reg = decode_compare(&le4(0xEBB0, 0x0F01)).unwrap();
        assert_eq!(
            (cmp_reg.kind, cmp_reg.left_reg, cmp_reg.right_reg),
            ("cmp", 0, Some(1))
        );
        assert_eq!((cmp_reg.shift_type, cmp_reg.shift_amount), (0, 0));

        let cmp_lsl = decode_compare(&le4(0xEBB0, 0x1F01)).unwrap();
        assert_eq!(cmp_lsl.kind, "cmp");
        assert_eq!((cmp_lsl.shift_type, cmp_lsl.shift_amount), (0, 4));
        let logged = with_regs(&cmp_lsl, &regs(&[(0, 1), (1, 3)]), None).unwrap();
        assert_eq!((logged.left, logged.right), (1, 48));

        let cmp_imm = decode_compare(&le4(0xF1B0, 0x0F4A)).unwrap();
        assert_eq!((cmp_imm.kind, cmp_imm.immediate), ("cmp", Some(0x4A)));

        let cmp_rot = decode_compare(&le4(0xF1B0, 0x4F00)).unwrap();
        assert_eq!(cmp_rot.immediate, Some(0x8000_0000));

        let cmn = decode_compare(&le4(0xEA91, 0x0F03)).unwrap();
        assert_eq!((cmn.kind, cmn.left_reg, cmn.right_reg), ("cmn", 1, Some(3)));

        let tst = decode_compare(&le4(0xEA10, 0x0F01)).unwrap();
        assert_eq!(tst.kind, "tst");

        let teq = decode_compare(&le4(0xEA52, 0x0F03)).unwrap();
        assert_eq!((teq.kind, teq.left_reg, teq.right_reg), ("teq", 2, Some(3)));

        let subs = decode_compare(&le4(0xF1B0, 0x024A)).unwrap();
        assert_eq!(
            (subs.kind, subs.left_reg, subs.immediate),
            ("subs", 0, Some(0x4A))
        );

        let subs_reg = decode_compare(&le4(0xEBB0, 0x0201)).unwrap();
        assert_eq!(
            (subs_reg.kind, subs_reg.left_reg, subs_reg.right_reg),
            ("subs", 0, Some(1))
        );
    }

    #[test]
    fn thumb_expand_imm_matches_the_arm_rules() {
        assert_eq!(thumb_expand_imm(0x04A), Some(0x4A));
        assert_eq!(thumb_expand_imm(0x101), Some(0x0001_0001));
        assert_eq!(thumb_expand_imm(0x202), Some(0x0200_0200));
        assert_eq!(thumb_expand_imm(0x303), Some(0x0303_0303));
        assert_eq!(thumb_expand_imm(0x400), Some(0x8000_0000));
        assert_eq!(thumb_expand_imm(0x100), None);
    }

    #[test]
    fn widths_follow_the_operand_and_the_preceding_load() {
        assert_eq!(classify(0, 0x4A, true, 0).unwrap().width, 1);
        assert_eq!(classify(0x100, 0x200, false, 0).unwrap().width, 2);
        assert_eq!(classify(0, 0x5A3C_9E17, false, 0).unwrap().width, 4);
        assert!(classify(7, 7, true, 0).is_none());

        let cmp = decode_compare(&le2(0x294A)).unwrap(); // cmp r1, #0x4A
        let byte = with_regs(&cmp, &regs(&[(1, 0)]), Some((1, 1))).unwrap();
        assert_eq!(byte.width, 1);
        assert_eq!((byte.left, byte.right), (0, 0x4A));

        let word = decode_compare(&le2(0x4293)).unwrap(); // cmp r3, r2
        let wide = with_regs(&word, &regs(&[(3, 0), (2, 1)]), Some((3, 4))).unwrap();
        assert_eq!(wide.width, 4);

        assert!(decode_load(&le2(0xA2C8)).is_some()); // uxtb r0, r1
        assert_eq!(decode_load(&le2(0x7920)), Some((0, 1))); // ldrb r0, [r4, #4]
        assert_eq!(decode_load(&le4(0xF8D0, 0x1000)), Some((1, 4)));
    }

    #[test]
    fn pc_operands_and_unpredictable_shifts_are_dropped() {
        let pc = decode_compare(&le2(0x45F8)).unwrap(); // cmp r8, pc
        assert_eq!(pc.right_reg, Some(15));
        assert!(with_regs(&pc, &regs(&[(8, 1), (15, 2)]), None).is_none());

        let lsr32 = decode_compare(&le4(0xEBB0, 0x0F11)).unwrap();
        assert_eq!((lsr32.shift_type, lsr32.shift_amount), (1, 0));
        assert!(apply_shift(0xFF, 1, 0).is_none());
        assert!(with_regs(&lsr32, &regs(&[(0, 1), (1, 2)]), None).is_none());
    }

    #[test]
    fn the_gate_image_holds_a_word_compare_of_r0_and_r6() {
        let gate = magic_gate();
        assert_eq!(gate.magic, 0x5A3C_9E17);
        assert_eq!(&gate.image[8..12], &[0x43, 0xF6, 0x00, 0x04]);
        let decoded = decode_compare(&gate.image[gate.cmp_off..gate.cmp_off + 4]).unwrap();
        assert_eq!(
            (decoded.kind, decoded.left_reg, decoded.right_reg),
            ("cmp", 0, Some(6))
        );
        assert_eq!(gate.input(), vec![0x17, 0x9E, 0x3C, 0x5A]);
        assert!(gate.secret_pc > 0x0800_0000);
    }
}
