/* SPDX-License-Identifier: MIT */
//! Oscillator and PLL ready-bit blocks for families whose clock tree is not
//! an STM32 RCC.
//!
//! Firmware bring-up typically enables a source and then spins on a status
//! bit. These blocks store the control words and present the matching ready
//! bits as soon as the enable is set, which is enough for that poll to retire.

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
        };
        block.reset();
        Some(block)
    }

    pub fn base_size(&self) -> (u32, u32) {
        (self.base, self.size)
    }

    pub fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let stored = self.word_value(word);
        let shown = match self.kind {
            CLK_SAM_PMC if word == PMC_SR => self.pmc_sr(stored),
            CLK_SAM_SYSCTRL if word == SYSCTRL_PCLKSR => self.sysctrl_pclksr(stored),
            CLK_SAM_GCLK if word == 0 => stored & !GCLK_READY_MASK,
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
                self.words.insert(0x04, 0);
                self.words.insert(0x08, 0);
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

    fn write_gclk(&mut self, word: u32, offset: u32, size: u32, value: u32) -> bool {
        // STATUS at +0x01 is read-only. CTRL.SWRST self-clears and resets the block.
        if word == 0 && offset == 1 && size == 1 {
            return true;
        }
        self.merge(word, offset, size, value);
        if word == 0 {
            let touches_ctrl = offset == 0;
            let ctrl = self.word_value(0);
            if touches_ctrl && ctrl & GCLK_SWRST != 0 {
                self.reset();
                return true;
            }
            self.words.insert(0, self.word_value(0) & !GCLK_SYNCBUSY);
        }
        true
    }

    fn sysctrl_pclksr(&self, stored: u32) -> u32 {
        let mut sr = stored | PCLKSR_BOD33RDY | PCLKSR_B33SRDY;
        sr = ready_if(sr, self.word_value(SYSCTRL_XOSC) & ENABLE_BIT != 0, PCLKSR_XOSCRDY);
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
}
