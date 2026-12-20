/* SPDX-License-Identifier: MIT */
//! Oscillator and PLL ready-bit blocks for families whose clock tree is not
//! an STM32 RCC.
//!
//! Firmware bring-up typically enables a source and then spins on a status
//! bit. These blocks store the control words and present the matching ready
//! bits as soon as the enable is set, which is enough for that poll to retire.
//!
//! GCLK `CLKCTRL`, `GENCTRL`, and `GENDIV` are indirectly indexed: an 8-bit
//! ID write selects a channel or generator, and later reads return that
//! entry's stored configuration.

use std::collections::BTreeMap;

/// SAM3/SAM3X Power Management Controller.
pub const CLK_SAM_PMC: u32 = 1;
/// SAMD/SAMR21 System Controller.
pub const CLK_SAM_SYSCTRL: u32 = 2;
/// SAMD/SAMR21 Generic Clock Controller.
pub const CLK_SAM_GCLK: u32 = 3;

const PMC_SCSR: u32 = 0x08;
const PMC_PCSR0: u32 = 0x18;
const PMC_MOR: u32 = 0x20;
const PMC_PLLAR: u32 = 0x28;
const PMC_MCKR: u32 = 0x30;
const PMC_SR: u32 = 0x68;
const PMC_PCSR1: u32 = 0x108;

const MOR_MOSCXTEN: u32 = 1 << 0;
const MOR_MOSCRCEN: u32 = 1 << 3;
const MOR_MOSCSEL: u32 = 1 << 24;

const SR_MOSCXTS: u32 = 1 << 0;
const SR_LOCKA: u32 = 1 << 1;
const SR_MCKRDY: u32 = 1 << 3;
const SR_MOSCSELS: u32 = 1 << 16;
const SR_MOSCRCS: u32 = 1 << 17;

const SYSCTRL_PCLKSR: u32 = 0x0C;
const SYSCTRL_XOSC: u32 = 0x10;
const SYSCTRL_XOSC32K: u32 = 0x14;
const SYSCTRL_OSC32K: u32 = 0x18;
const SYSCTRL_OSC8M: u32 = 0x20;
const SYSCTRL_DFLLCTRL: u32 = 0x24;
const SYSCTRL_DFLLSYNC: u32 = 0x30;

const PCLKSR_XOSCRDY: u32 = 1 << 0;
const PCLKSR_XOSC32KRDY: u32 = 1 << 1;
const PCLKSR_OSC32KRDY: u32 = 1 << 2;
const PCLKSR_OSC8MRDY: u32 = 1 << 3;
const PCLKSR_DFLLRDY: u32 = 1 << 4;
const PCLKSR_DFLLLCKF: u32 = 1 << 6;
const PCLKSR_DFLLLCKC: u32 = 1 << 7;
const PCLKSR_BOD33RDY: u32 = 1 << 9;
const PCLKSR_B33SRDY: u32 = 1 << 11;

const ENABLE_BIT: u32 = 1 << 1;
const DFLLCTRL_MODE: u32 = 1 << 2;
/// OSC8M comes out of reset enabled.
const OSC8M_RESET: u32 = 0x0000_0702;

/// GCLK CTRL.SWRST is bit 0 of the byte at +0x00.
const GCLK_SWRST: u32 = 1 << 0;
/// GCLK STATUS.SYNCBUSY is bit 7 of the byte at +0x01.
const GCLK_SYNCBUSY: u32 = 1 << 15;
const GCLK_READY_MASK: u32 = GCLK_SWRST | GCLK_SYNCBUSY;

const GCLK_CLKCTRL: u32 = 0x02;
const GCLK_GENCTRL: u32 = 0x04;
const GCLK_GENDIV: u32 = 0x08;
const GCLK_CLKCTRL_IDS: usize = 64;
const GCLK_GEN_IDS: usize = 16;
const GCLK_CLKCTRL_ID_MASK: u32 = 0x3F;
const GCLK_GEN_ID_MASK: u32 = 0x0F;

/// Snapshot cells for per-index GCLK tables sit above the MMIO window.
const GCLK_CELL_CLKCTRL: u32 = 0xFFFF_0100;
const GCLK_CELL_GENCTRL: u32 = 0xFFFF_0200;
const GCLK_CELL_GENDIV: u32 = 0xFFFF_0300;
const GCLK_CELL_IDS: u32 = 0xFFFF_0400;

pub struct ClockInfo {
    pub kind: u32,
    pub base: u32,
    pub size: u32,
}

pub struct ClockBlock {
    base: u32,
    size: u32,
    kind: u32,
    words: BTreeMap<u32, u32>,
    clkctrl: [u16; GCLK_CLKCTRL_IDS],
    genctrl: [u32; GCLK_GEN_IDS],
    gendiv: [u32; GCLK_GEN_IDS],
    clkctrl_id: u8,
    genctrl_id: u8,
    gendiv_id: u8,
}

impl ClockBlock {
    pub fn new(info: &ClockInfo) -> Option<Self> {
        if info.size == 0 || info.base.checked_add(info.size).is_none() {
            return None;
        }
        if !(CLK_SAM_PMC..=CLK_SAM_GCLK).contains(&info.kind) {
            return None;
        }
        let mut block = Self {
            base: info.base,
            size: info.size,
            kind: info.kind,
            words: BTreeMap::new(),
            clkctrl: [0; GCLK_CLKCTRL_IDS],
            genctrl: [0; GCLK_GEN_IDS],
            gendiv: [0; GCLK_GEN_IDS],
            clkctrl_id: 0,
            genctrl_id: 0,
            gendiv_id: 0,
        };
        block.reset();
        Some(block)
    }

    pub fn base_size(&self) -> (u32, u32) {
        (self.base, self.size)
    }

    pub fn read(&self, offset: u32, size: u32) -> Option<u32> {
        if self.kind == CLK_SAM_GCLK {
            return self.read_gclk(offset, size);
        }
        let word = word_of(offset, size, self.size)?;
        let stored = self.word_value(word);
        let shown = match self.kind {
            CLK_SAM_PMC if word == PMC_SR => self.pmc_sr(stored),
            CLK_SAM_SYSCTRL if word == SYSCTRL_PCLKSR => self.sysctrl_pclksr(stored),
            _ => stored,
        };
        Some(extract(shown, offset, size, word))
    }

    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else {
            return false;
        };
        if self.kind == CLK_SAM_PMC && word == PMC_SR {
            return true;
        }
        if self.kind == CLK_SAM_SYSCTRL && word == SYSCTRL_PCLKSR {
            return true;
        }
        if self.kind == CLK_SAM_SYSCTRL && word == SYSCTRL_DFLLSYNC {
            // READREQ starts a DFLLVAL read sync that completes immediately.
            return true;
        }
        if self.kind == CLK_SAM_GCLK {
            return self.write_gclk(word, offset, size, value);
        }
        self.merge(word, offset, size, value);
        true
    }

    pub fn copy_cells(&self, dst: *mut super::JigCell, cap: u32) -> i32 {
        if self.kind == CLK_SAM_GCLK {
            return self.copy_gclk_cells(dst, cap);
        }
        let total = self.words.len() as u32;
        if dst.is_null() {
            return total as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        for (off, val) in &self.words {
            if n >= out.len() {
                break;
            }
            out[n] = super::JigCell {
                off: *off,
                val: *val,
            };
            n += 1;
        }
        n as i32
    }

    pub fn load_cells(&mut self, cells: &[super::JigCell]) {
        if self.kind == CLK_SAM_GCLK {
            self.load_gclk_cells(cells);
            return;
        }
        self.words.clear();
        for cell in cells {
            let word = cell.off & !3;
            if word < self.size {
                self.words.insert(word, cell.val);
            }
        }
        if self.words.is_empty() {
            self.reset();
        }
    }

    fn reset(&mut self) {
        self.words.clear();
        self.clkctrl = [0; GCLK_CLKCTRL_IDS];
        self.genctrl = [0; GCLK_GEN_IDS];
        self.gendiv = [0; GCLK_GEN_IDS];
        self.clkctrl_id = 0;
        self.genctrl_id = 0;
        self.gendiv_id = 0;
        match self.kind {
            CLK_SAM_PMC => {
                // Main RC oscillator is the reset source; master clock is ready.
                self.words.insert(PMC_MOR, MOR_MOSCRCEN | (0x2 << 4));
                self.words.insert(PMC_MCKR, 0);
                self.words.insert(PMC_SR, SR_MOSCRCS | SR_MCKRDY);
                self.words.insert(PMC_SCSR, 0);
                self.words.insert(PMC_PCSR0, 0);
                self.words.insert(PMC_PCSR1, 0);
            }
            CLK_SAM_SYSCTRL => {
                self.words.insert(SYSCTRL_OSC8M, OSC8M_RESET);
                self.words.insert(
                    SYSCTRL_PCLKSR,
                    PCLKSR_OSC8MRDY | PCLKSR_DFLLRDY | PCLKSR_BOD33RDY | PCLKSR_B33SRDY,
                );
            }
            CLK_SAM_GCLK => {
                self.words.insert(0, 0);
            }
            _ => {}
        }
    }

    fn word_value(&self, word: u32) -> u32 {
        self.words.get(&word).copied().unwrap_or(0)
    }

    fn merge(&mut self, word: u32, offset: u32, size: u32, value: u32) {
        let old = self.word_value(word);
        self.words
            .insert(word, insert(old, offset, size, word, value));
    }

    fn pmc_sr(&self, stored: u32) -> u32 {
        let mor = self.word_value(PMC_MOR);
        let pllar = self.word_value(PMC_PLLAR);
        let mut sr = stored | SR_MCKRDY;
        if mor & MOR_MOSCRCEN != 0 {
            sr |= SR_MOSCRCS;
        } else {
            sr &= !SR_MOSCRCS;
        }
        if mor & MOR_MOSCXTEN != 0 {
            sr |= SR_MOSCXTS;
        } else {
            sr &= !SR_MOSCXTS;
        }
        if mor & MOR_MOSCSEL != 0 {
            sr |= SR_MOSCSELS;
        } else {
            sr &= !SR_MOSCSELS;
        }
        // PLLA is running when the multiplier field is non-zero.
        if (pllar >> 16) & 0x7FF != 0 {
            sr |= SR_LOCKA;
        } else {
            sr &= !SR_LOCKA;
        }
        sr
    }

    fn read_gclk(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        if offset == 0 && size == 4 {
            let ctrl = self.word_value(0) & !GCLK_READY_MASK & 0xFFFF;
            return Some(ctrl | (u32::from(self.clkctrl_shown()) << 16));
        }
        if offset < 2 && offset + size <= 2 {
            let ctrl = self.word_value(0) & !GCLK_READY_MASK;
            return Some(extract(ctrl, offset, size, 0));
        }
        if offset >= GCLK_CLKCTRL && offset + size <= GCLK_GENCTRL {
            return Some(extract(
                u32::from(self.clkctrl_shown()),
                offset,
                size,
                GCLK_CLKCTRL,
            ));
        }
        if offset >= GCLK_GENCTRL && offset + size <= GCLK_GENDIV {
            return Some(extract(self.genctrl_shown(), offset, size, GCLK_GENCTRL));
        }
        if offset >= GCLK_GENDIV && offset + size <= GCLK_GENDIV + 4 {
            return Some(extract(self.gendiv_shown(), offset, size, GCLK_GENDIV));
        }
        Some(extract(self.word_value(word), offset, size, word))
    }

    fn write_gclk(&mut self, word: u32, offset: u32, size: u32, value: u32) -> bool {
        // STATUS at +0x01 is read-only. CTRL.SWRST self-clears and resets the block.
        if offset == 1 && size == 1 {
            return true;
        }
        if offset == 0 && size == 4 {
            self.merge(0, 0, 2, value);
            self.write_clkctrl(GCLK_CLKCTRL, 2, value >> 16);
        } else if offset < 2 && offset + size <= 2 {
            self.merge(0, offset, size, value);
        } else if offset >= GCLK_CLKCTRL && offset + size <= GCLK_GENCTRL {
            self.write_clkctrl(offset, size, value);
        } else if offset >= GCLK_GENCTRL && offset + size <= GCLK_GENDIV {
            self.write_genctrl(offset, size, value);
        } else if offset >= GCLK_GENDIV && offset + size <= GCLK_GENDIV + 4 {
            self.write_gendiv(offset, size, value);
        } else {
            self.merge(word, offset, size, value);
        }
        if offset == 0 {
            let ctrl = self.word_value(0);
            if ctrl & GCLK_SWRST != 0 {
                self.reset();
                return true;
            }
            self.words.insert(0, self.word_value(0) & !GCLK_SYNCBUSY);
        }
        true
    }

    fn clkctrl_shown(&self) -> u16 {
        let stored = self.clkctrl[self.clkctrl_id as usize];
        (stored & !(GCLK_CLKCTRL_ID_MASK as u16)) | u16::from(self.clkctrl_id)
    }

    fn genctrl_shown(&self) -> u32 {
        (self.genctrl[self.genctrl_id as usize] & !GCLK_GEN_ID_MASK) | u32::from(self.genctrl_id)
    }

    fn gendiv_shown(&self) -> u32 {
        (self.gendiv[self.gendiv_id as usize] & !GCLK_GEN_ID_MASK) | u32::from(self.gendiv_id)
    }

    fn write_clkctrl(&mut self, offset: u32, size: u32, value: u32) {
        if offset == GCLK_CLKCTRL && size == 1 {
            self.clkctrl_id = (value & GCLK_CLKCTRL_ID_MASK) as u8;
            return;
        }
        if offset == GCLK_CLKCTRL && size == 2 {
            let half = (value & 0xFFFF) as u16;
            let id = (u32::from(half) & GCLK_CLKCTRL_ID_MASK) as u8;
            self.clkctrl_id = id;
            self.clkctrl[id as usize] = half;
            return;
        }
        let id = self.clkctrl_id as usize;
        let merged = insert(
            u32::from(self.clkctrl_shown()),
            offset,
            size,
            GCLK_CLKCTRL,
            value,
        ) as u16;
        self.clkctrl[id] = (merged & !(GCLK_CLKCTRL_ID_MASK as u16)) | u16::from(self.clkctrl_id);
    }

    fn write_genctrl(&mut self, offset: u32, size: u32, value: u32) {
        if offset == GCLK_GENCTRL && size == 1 {
            self.genctrl_id = (value & GCLK_GEN_ID_MASK) as u8;
            return;
        }
        if offset == GCLK_GENCTRL && (size == 2 || size == 4) {
            let id = (value & GCLK_GEN_ID_MASK) as u8;
            self.genctrl_id = id;
            let old = self.genctrl[id as usize];
            let updated = if size == 4 {
                value
            } else {
                (old & 0xFFFF_0000) | (value & 0xFFFF)
            };
            self.genctrl[id as usize] = (updated & !GCLK_GEN_ID_MASK) | u32::from(id);
            return;
        }
        let id = self.genctrl_id as usize;
        let merged = insert(self.genctrl_shown(), offset, size, GCLK_GENCTRL, value);
        self.genctrl[id] = (merged & !GCLK_GEN_ID_MASK) | u32::from(self.genctrl_id);
    }

    fn write_gendiv(&mut self, offset: u32, size: u32, value: u32) {
        if offset == GCLK_GENDIV && size == 1 {
            self.gendiv_id = (value & GCLK_GEN_ID_MASK) as u8;
            return;
        }
        if offset == GCLK_GENDIV && (size == 2 || size == 4) {
            let id = (value & GCLK_GEN_ID_MASK) as u8;
            self.gendiv_id = id;
            let old = self.gendiv[id as usize];
            let updated = if size == 4 {
                value
            } else {
                (old & 0xFFFF_0000) | (value & 0xFFFF)
            };
            self.gendiv[id as usize] = (updated & !GCLK_GEN_ID_MASK) | u32::from(id);
            return;
        }
        let id = self.gendiv_id as usize;
        let merged = insert(self.gendiv_shown(), offset, size, GCLK_GENDIV, value);
        self.gendiv[id] = (merged & !GCLK_GEN_ID_MASK) | u32::from(self.gendiv_id);
    }

    fn copy_gclk_cells(&self, dst: *mut super::JigCell, cap: u32) -> i32 {
        let total = 2
            + self.clkctrl.iter().filter(|val| **val != 0).count()
            + self.genctrl.iter().filter(|val| **val != 0).count()
            + self.gendiv.iter().filter(|val| **val != 0).count();
        if dst.is_null() {
            return total as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        let push = |out: &mut [super::JigCell], n: &mut usize, off: u32, val: u32| {
            if *n < out.len() {
                out[*n] = super::JigCell { off, val };
                *n += 1;
            }
        };
        push(out, &mut n, 0, self.word_value(0) & !GCLK_READY_MASK);
        for (id, val) in self.clkctrl.iter().enumerate() {
            if *val != 0 {
                push(out, &mut n, GCLK_CELL_CLKCTRL + id as u32, u32::from(*val));
            }
        }
        for (id, val) in self.genctrl.iter().enumerate() {
            if *val != 0 {
                push(out, &mut n, GCLK_CELL_GENCTRL + id as u32, *val);
            }
        }
        for (id, val) in self.gendiv.iter().enumerate() {
            if *val != 0 {
                push(out, &mut n, GCLK_CELL_GENDIV + id as u32, *val);
            }
        }
        push(
            out,
            &mut n,
            GCLK_CELL_IDS,
            u32::from(self.clkctrl_id)
                | (u32::from(self.genctrl_id) << 8)
                | (u32::from(self.gendiv_id) << 16),
        );
        n as i32
    }

    fn load_gclk_cells(&mut self, cells: &[super::JigCell]) {
        self.reset();
        if cells.is_empty() {
            return;
        }
        for cell in cells {
            match cell.off {
                0 => {
                    self.words.insert(0, cell.val & 0xFFFF & !GCLK_READY_MASK);
                    let clkctrl = (cell.val >> 16) as u16;
                    if clkctrl != 0 {
                        self.write_clkctrl(GCLK_CLKCTRL, 2, u32::from(clkctrl));
                    }
                }
                GCLK_CLKCTRL => self.write_clkctrl(GCLK_CLKCTRL, 2, cell.val),
                GCLK_GENCTRL => self.write_genctrl(GCLK_GENCTRL, 4, cell.val),
                GCLK_GENDIV => self.write_gendiv(GCLK_GENDIV, 4, cell.val),
                GCLK_CELL_IDS => {
                    self.clkctrl_id = (cell.val & GCLK_CLKCTRL_ID_MASK) as u8;
                    self.genctrl_id = ((cell.val >> 8) & GCLK_GEN_ID_MASK) as u8;
                    self.gendiv_id = ((cell.val >> 16) & GCLK_GEN_ID_MASK) as u8;
                }
                off if (GCLK_CELL_CLKCTRL..GCLK_CELL_CLKCTRL + GCLK_CLKCTRL_IDS as u32)
                    .contains(&off) =>
                {
                    let id = (off - GCLK_CELL_CLKCTRL) as usize;
                    self.clkctrl[id] = cell.val as u16;
                }
                off if (GCLK_CELL_GENCTRL..GCLK_CELL_GENCTRL + GCLK_GEN_IDS as u32)
                    .contains(&off) =>
                {
                    let id = (off - GCLK_CELL_GENCTRL) as usize;
                    self.genctrl[id] = cell.val;
                }
                off if (GCLK_CELL_GENDIV..GCLK_CELL_GENDIV + GCLK_GEN_IDS as u32)
                    .contains(&off) =>
                {
                    let id = (off - GCLK_CELL_GENDIV) as usize;
                    self.gendiv[id] = cell.val;
                }
                _ => {
                    let word = cell.off & !3;
                    if word < self.size && word != 0 && word != GCLK_GENCTRL && word != GCLK_GENDIV
                    {
                        self.words.insert(word, cell.val);
                    }
                }
            }
        }
        self.words.insert(0, self.word_value(0) & !GCLK_READY_MASK);
    }

    fn sysctrl_pclksr(&self, stored: u32) -> u32 {
        let mut sr = stored | PCLKSR_BOD33RDY | PCLKSR_B33SRDY;
        sr = ready_if(
            sr,
            self.word_value(SYSCTRL_XOSC) & ENABLE_BIT != 0,
            PCLKSR_XOSCRDY,
        );
        sr = ready_if(
            sr,
            self.word_value(SYSCTRL_XOSC32K) & ENABLE_BIT != 0,
            PCLKSR_XOSC32KRDY,
        );
        sr = ready_if(
            sr,
            self.word_value(SYSCTRL_OSC32K) & ENABLE_BIT != 0,
            PCLKSR_OSC32KRDY,
        );
        sr = ready_if(
            sr,
            self.word_value(SYSCTRL_OSC8M) & ENABLE_BIT != 0,
            PCLKSR_OSC8MRDY,
        );
        // DFLLRDY reports register-domain sync, not DFLLCTRL.ENABLE. Firmware
        // polls it before and after every DFLLCTRL/DFLLVAL/DFLLMUL write.
        sr |= PCLKSR_DFLLRDY;
        let dfll = self.word_value(SYSCTRL_DFLLCTRL);
        let locked = dfll & ENABLE_BIT != 0 && dfll & DFLLCTRL_MODE != 0;
        sr = ready_if(sr, locked, PCLKSR_DFLLLCKF);
        sr = ready_if(sr, locked, PCLKSR_DFLLLCKC);
        sr
    }
}

fn ready_if(sr: u32, enabled: bool, bit: u32) -> u32 {
    if enabled {
        sr | bit
    } else {
        sr & !bit
    }
}

fn word_of(offset: u32, size: u32, limit: u32) -> Option<u32> {
    if size == 0 || size > 4 || !matches!(size, 1 | 2 | 4) {
        return None;
    }
    if offset.wrapping_add(size) > limit {
        return None;
    }
    let word = offset & !3;
    if offset + size > word + 4 {
        return None;
    }
    Some(word)
}

fn mask(size: u32) -> u32 {
    if size >= 4 {
        0xFFFF_FFFF
    } else {
        (1u32 << (8 * size)) - 1
    }
}

fn extract(word: u32, offset: u32, size: u32, word_off: u32) -> u32 {
    let shift = 8 * (offset - word_off);
    (word >> shift) & mask(size)
}

fn insert(word: u32, offset: u32, size: u32, word_off: u32, value: u32) -> u32 {
    let shift = 8 * (offset - word_off);
    let field = mask(size) << shift;
    (word & !field) | ((value & mask(size)) << shift)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::JigCell;

    fn pmc() -> ClockBlock {
        ClockBlock::new(&ClockInfo {
            kind: CLK_SAM_PMC,
            base: 0x400E_0600,
            size: 0x200,
        })
        .unwrap()
    }

    fn sysctrl() -> ClockBlock {
        ClockBlock::new(&ClockInfo {
            kind: CLK_SAM_SYSCTRL,
            base: 0x4000_0800,
            size: 0x100,
        })
        .unwrap()
    }

    fn gclk() -> ClockBlock {
        ClockBlock::new(&ClockInfo {
            kind: CLK_SAM_GCLK,
            base: 0x4000_0C00,
            size: 0x40,
        })
        .unwrap()
    }

    #[test]
    fn pmc_sets_oscillator_pll_and_master_clock_ready_bits() {
        let mut block = pmc();
        let sr = block.read(PMC_SR, 4).unwrap();
        assert_ne!(sr & SR_MOSCRCS, 0);
        assert_ne!(sr & SR_MCKRDY, 0);
        assert_eq!(sr & SR_MOSCXTS, 0);

        let mor = block.read(PMC_MOR, 4).unwrap() | MOR_MOSCXTEN | MOR_MOSCSEL;
        assert!(block.write(PMC_MOR, 4, mor));
        let sr = block.read(PMC_SR, 4).unwrap();
        assert_ne!(sr & SR_MOSCXTS, 0);
        assert_ne!(sr & SR_MOSCSELS, 0);

        // PLLA multiplier in bits 16..26.
        assert!(block.write(PMC_PLLAR, 4, 1 | (7 << 16)));
        assert_ne!(block.read(PMC_SR, 4).unwrap() & SR_LOCKA, 0);
        assert!(block.write(PMC_MCKR, 4, 2));
        assert_ne!(block.read(PMC_SR, 4).unwrap() & SR_MCKRDY, 0);
    }

    #[test]
    fn sysctrl_and_gclk_present_source_ready_and_clear_syncbusy() {
        let mut sys = sysctrl();
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_OSC8MRDY, 0);
        assert!(sys.write(SYSCTRL_XOSC, 4, ENABLE_BIT));
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_XOSCRDY, 0);
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);
        assert!(sys.write(SYSCTRL_DFLLCTRL, 4, ENABLE_BIT));
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);

        let mut gclk = gclk();
        assert!(gclk.write(0, 1, 0x1F));
        assert_eq!(gclk.read(1, 1), Some(0));
        assert_eq!(gclk.read(0, 4).unwrap() & 0x8000, 0);

        let n = gclk.copy_cells(std::ptr::null_mut(), 0);
        assert!(n >= 1);
        let mut cells = vec![JigCell { off: 0, val: 0 }; n as usize];
        gclk.copy_cells(cells.as_mut_ptr(), n as u32);
        gclk.load_cells(&cells);
        assert_eq!(gclk.read(1, 1), Some(0));
    }

    #[test]
    fn sysctrl_dfll_ready_before_enable_and_closed_loop_lock() {
        let mut sys = sysctrl();
        assert_ne!(
            sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY,
            0,
            "DFLLRDY is set while DFLL is still disabled"
        );
        assert_eq!(
            sys.read(SYSCTRL_PCLKSR, 4).unwrap() & (PCLKSR_DFLLLCKC | PCLKSR_DFLLLCKF),
            0
        );

        assert!(sys.write(SYSCTRL_DFLLCTRL, 2, ENABLE_BIT));
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);
        assert_eq!(
            sys.read(SYSCTRL_PCLKSR, 4).unwrap() & (PCLKSR_DFLLLCKC | PCLKSR_DFLLLCKF),
            0,
            "open-loop ENABLE does not report lock"
        );

        assert!(sys.write(0x28, 4, 0x0000_0000)); // DFLLVAL
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);
        assert!(sys.write(0x2C, 4, 0x0000_0000)); // DFLLMUL
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);

        assert!(sys.write(SYSCTRL_DFLLCTRL, 2, ENABLE_BIT | DFLLCTRL_MODE));
        let sr = sys.read(SYSCTRL_PCLKSR, 4).unwrap();
        assert_ne!(sr & PCLKSR_DFLLRDY, 0);
        assert_ne!(sr & PCLKSR_DFLLLCKC, 0);
        assert_ne!(sr & PCLKSR_DFLLLCKF, 0);

        assert!(sys.write(SYSCTRL_DFLLSYNC, 1, 1 << 7));
        assert_ne!(sys.read(SYSCTRL_PCLKSR, 4).unwrap() & PCLKSR_DFLLRDY, 0);

        assert!(sys.write(SYSCTRL_DFLLCTRL, 2, DFLLCTRL_MODE));
        let sr = sys.read(SYSCTRL_PCLKSR, 4).unwrap();
        assert_ne!(sr & PCLKSR_DFLLRDY, 0);
        assert_eq!(sr & (PCLKSR_DFLLLCKC | PCLKSR_DFLLLCKF), 0);
    }

    #[test]
    fn gclk_swrst_self_clears_for_byte_halfword_and_word_access() {
        let mut gclk = gclk();

        assert!(gclk.write(0, 1, GCLK_SWRST));
        assert_eq!(
            gclk.read(0, 1),
            Some(0),
            "CTRL.SWRST clears after a byte reset"
        );
        assert_eq!(gclk.read(1, 1), Some(0), "STATUS.SYNCBUSY stays clear");

        assert!(gclk.write(0, 2, GCLK_SWRST));
        assert_eq!(gclk.read(0, 2).unwrap() & 0x00FF, 0);
        assert_eq!(gclk.read(0, 2).unwrap() & 0x8000, 0);

        assert!(gclk.write(0, 4, GCLK_SWRST));
        let word = gclk.read(0, 4).unwrap();
        assert_eq!(word & GCLK_SWRST, 0);
        assert_eq!(word & GCLK_SYNCBUSY, 0);

        assert!(gclk.write(0x02, 2, 0x1234));
        assert_eq!(gclk.read(0x02, 2), Some(0x1234));
        assert!(gclk.write(0x04, 4, 0x0001_0601));
        assert_eq!(gclk.read(0x04, 4), Some(0x0001_0601));
        assert!(gclk.write(0x08, 4, 0x0000_0100));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0100));
        assert_eq!(gclk.read(0x04, 1), Some(0x01));
        assert_eq!(gclk.read(0x05, 1), Some(0x06));

        assert!(gclk.write(0, 1, GCLK_SWRST));
        assert_eq!(gclk.read(0x02, 2), Some(0), "SWRST resets CLKCTRL");
        assert_eq!(gclk.read(0x04, 4), Some(0), "SWRST resets GENCTRL");
        assert_eq!(gclk.read(0x08, 4), Some(0), "SWRST resets GENDIV");
        assert_eq!(gclk.read(0, 1), Some(0));
        assert_eq!(gclk.read(1, 1), Some(0));
    }

    fn snapshot_gclk(block: &ClockBlock) -> Vec<JigCell> {
        let n = block.copy_cells(std::ptr::null_mut(), 0);
        assert!(n >= 1);
        let mut cells = vec![JigCell { off: 0, val: 0 }; n as usize];
        let copied = block.copy_cells(cells.as_mut_ptr(), n as u32);
        assert_eq!(copied, n);
        cells
    }

    #[test]
    fn gclk_clkctrl_keeps_per_channel_generator_selection() {
        let mut gclk = gclk();
        assert!(gclk.write(0x02, 2, 0x4100));
        assert!(gclk.write(0x02, 2, 0x4013));
        assert!(gclk.write(0x02, 2, 0x4014));
        assert_eq!(gclk.read(0x02, 2), Some(0x4014));

        assert!(gclk.write(0x02, 1, 0x00));
        assert_eq!(
            gclk.read(0x02, 2),
            Some(0x4100),
            "channel 0 keeps generator 1 after an ID-only select"
        );
        assert_eq!(gclk.read(0x02, 1), Some(0x00));
        assert_eq!(gclk.read(0x03, 1), Some(0x41));
        assert_eq!(gclk.read(0, 4).unwrap() >> 16, 0x4100);

        assert!(gclk.write(0x02, 1, 0x13));
        assert_eq!(gclk.read(0x02, 2), Some(0x4013));
        assert!(gclk.write(0x02, 1, 0x14));
        assert_eq!(gclk.read(0x02, 2), Some(0x4014));
    }

    #[test]
    fn gclk_genctrl_and_gendiv_keep_per_generator_configuration() {
        let mut gclk = gclk();
        assert!(gclk.write(0x04, 4, 0x0001_0700));
        assert!(gclk.write(0x04, 4, 0x0001_0501));
        assert!(gclk.write(0x04, 4, 0x0031_0304));
        assert_eq!(gclk.read(0x04, 4), Some(0x0031_0304));

        assert!(gclk.write(0x04, 1, 0x01));
        assert_eq!(
            gclk.read(0x04, 4),
            Some(0x0001_0501),
            "generator 1 keeps its stored GENCTRL after an ID-only select"
        );
        assert_eq!(gclk.read(0x04, 1), Some(0x01));
        assert_eq!(gclk.read(0x05, 1), Some(0x05));
        assert_eq!(gclk.read(0x06, 2), Some(0x0001));

        assert!(gclk.write(0x05, 1, 0x06));
        assert_eq!(gclk.read(0x04, 4), Some(0x0001_0601));
        assert!(gclk.write(0x04, 1, 0x00));
        assert_eq!(gclk.read(0x04, 4), Some(0x0001_0700));

        assert!(gclk.write(0x08, 4, 0x0000_0000));
        assert!(gclk.write(0x08, 4, 0x0000_0404));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0404));
        assert!(gclk.write(0x08, 1, 0x04));
        assert_eq!(
            gclk.read(0x08, 4),
            Some(0x0000_0404),
            "generator 4 keeps its stored GENDIV after an ID-only select"
        );
        assert!(gclk.write(0x08, 1, 0x00));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0000));
        assert!(gclk.write(0x08, 1, 0x04));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0404));
    }

    #[test]
    fn gclk_swrst_clears_indexed_channels_generators_and_ids() {
        let mut gclk = gclk();
        assert!(gclk.write(0x02, 2, 0x4100));
        assert!(gclk.write(0x02, 2, 0x4013));
        assert!(gclk.write(0x04, 4, 0x0001_0501));
        assert!(gclk.write(0x04, 4, 0x0031_0304));
        assert!(gclk.write(0x08, 4, 0x0000_0404));
        assert!(gclk.write(0x02, 1, 0x13));
        assert!(gclk.write(0x04, 1, 0x01));
        assert!(gclk.write(0x08, 1, 0x04));

        assert!(gclk.write(0, 1, GCLK_SWRST));
        assert_eq!(gclk.read(0x02, 2), Some(0));
        assert_eq!(gclk.read(0x04, 4), Some(0));
        assert_eq!(gclk.read(0x08, 4), Some(0));
        assert_eq!(gclk.read(0, 1), Some(0));
        assert_eq!(gclk.read(1, 1), Some(0));

        assert!(gclk.write(0x02, 1, 0x00));
        assert_eq!(gclk.read(0x02, 2), Some(0));
        assert!(gclk.write(0x02, 1, 0x13));
        assert_eq!(gclk.read(0x02, 2), Some(0x0013));
        assert!(gclk.write(0x04, 1, 0x01));
        assert_eq!(gclk.read(0x04, 4), Some(0x0000_0001));
        assert!(gclk.write(0x08, 1, 0x04));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0004));
    }

    #[test]
    fn gclk_snapshot_round_trips_indexed_channel_and_generator_state() {
        let mut gclk = gclk();
        assert!(gclk.write(0x02, 2, 0x4100));
        assert!(gclk.write(0x02, 2, 0x4013));
        assert!(gclk.write(0x02, 2, 0x4014));
        assert!(gclk.write(0x04, 4, 0x0001_0700));
        assert!(gclk.write(0x04, 4, 0x0001_0501));
        assert!(gclk.write(0x04, 4, 0x0031_0304));
        assert!(gclk.write(0x08, 4, 0x0000_0404));
        assert!(gclk.write(0x02, 1, 0x00));
        assert!(gclk.write(0x04, 1, 0x01));
        assert!(gclk.write(0x08, 1, 0x04));

        let cells = snapshot_gclk(&gclk);
        gclk.write(0, 1, GCLK_SWRST);
        assert_eq!(gclk.read(0x02, 2), Some(0));
        gclk.load_cells(&cells);

        assert_eq!(gclk.read(0x02, 2), Some(0x4100));
        assert_eq!(gclk.read(0x04, 4), Some(0x0001_0501));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0404));
        assert!(gclk.write(0x02, 1, 0x13));
        assert_eq!(gclk.read(0x02, 2), Some(0x4013));
        assert!(gclk.write(0x02, 1, 0x14));
        assert_eq!(gclk.read(0x02, 2), Some(0x4014));
        assert!(gclk.write(0x04, 1, 0x00));
        assert_eq!(gclk.read(0x04, 4), Some(0x0001_0700));
        assert!(gclk.write(0x04, 1, 0x04));
        assert_eq!(gclk.read(0x04, 4), Some(0x0031_0304));
        assert!(gclk.write(0x08, 1, 0x00));
        assert_eq!(gclk.read(0x08, 4), Some(0x0000_0000));
    }
}
