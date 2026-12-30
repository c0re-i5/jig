/* SPDX-License-Identifier: MIT */
//! Kinetis K64 (`mk64f12`) peripherals for the hostless block path.
//!
//! The blocks are the ones a Cortex-M4F K64 startup touches before it can
//! talk to a UART: the watchdog unlock window, the SIM register file, the
//! MCG status bits a FEI-to-PEE walk polls, the oscillator control byte,
//! PORT pin control, and GPIO set/clear/toggle. UART0–UART5 stay on the
//! generic UART model; this module only supplies the K64 register behavior
//! those blocks do not share with an STM32 USART.

use std::collections::BTreeMap;

pub const K64_WDOG: u32 = 1;
pub const K64_SIM: u32 = 2;
pub const K64_MCG: u32 = 3;
pub const K64_OSC: u32 = 4;
pub const K64_PORT: u32 = 5;
pub const K64_GPIO: u32 = 6;

/// Snapshot cell that carries the watchdog unlock phase.
const UNLOCK_CELL: u32 = 0xFFFF_FFF0;

/// `STCTRLH` reset: WDOGEN, CLKSRC, ALLOWUPDATE, STOPEN, WAITEN.
const WDOG_STCTRLH_RESET: u32 = 0x01D3;
const WDOG_UNLOCK_KEY1: u32 = 0xC520;
const WDOG_UNLOCK_KEY2: u32 = 0xD928;

#[derive(Clone, Debug)]
pub struct K64Info {
    pub kind: u32,
    pub base: u32,
    pub size: u32,
    pub level_set: u32,
    pub level_bits: u32,
    pub idcode: u32,
    pub fcfg1: u32,
    pub fcfg2: u32,
    pub sopt1: u32,
    pub uid: [u32; 4],
}

pub struct K64Block {
    base: u32,
    size: u32,
    kind: u32,
    words: BTreeMap<u32, u32>,
    /// 0 locked, 1 saw `0xC520`, 2 window open.
    unlock: u8,
    level_set: u32,
    level_bits: u32,
    idcode: u32,
    fcfg1: u32,
    fcfg2: u32,
    sopt1: u32,
    uid: [u32; 4],
}

impl K64Block {
    pub fn classify_offset(&self, off: u32) -> crate::engine::MmioRegRole {
        let word = off & !3;
        if self.kind == K64_GPIO && word == 0x10 {
            crate::engine::MmioRegRole::ExternalData
        } else {
            crate::engine::MmioRegRole::HardwareState
        }
    }

    pub fn new(info: &K64Info) -> Option<Self> {
        if info.size == 0 || info.base.checked_add(info.size).is_none() {
            return None;
        }
        if !(K64_WDOG..=K64_GPIO).contains(&info.kind) {
            return None;
        }
        Some(Self {
            base: info.base,
            size: info.size,
            kind: info.kind,
            words: BTreeMap::new(),
            unlock: 0,
            level_set: info.level_set,
            level_bits: info.level_bits,
            idcode: info.idcode,
            fcfg1: info.fcfg1,
            fcfg2: info.fcfg2,
            sopt1: info.sopt1,
            uid: info.uid,
        })
    }

    pub fn base_size(&self) -> (u32, u32) {
        (self.base, self.size)
    }

    pub fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let stored = match self.kind {
            K64_WDOG => self.wdog_word(word),
            K64_SIM => self.sim_word(word),
            K64_MCG => self.mcg_word(word),
            K64_PORT => self.port_word(word),
            K64_GPIO => self.gpio_word(word),
            _ => self.words.get(&word).copied().unwrap_or(0),
        };
        Some(extract(stored, offset, size, word))
    }

    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else {
            return false;
        };
        match self.kind {
            K64_WDOG => self.wdog_write(offset, size, word, value),
            K64_SIM => self.sim_write(offset, size, word, value),
            K64_MCG => self.mcg_write(offset, size, word, value),
            K64_PORT => self.port_write(offset, size, word, value),
            K64_GPIO => self.gpio_write(offset, size, word, value),
            _ => {
                self.merge(word, offset, size, value, 0);
                true
            }
        }
    }

    pub fn copy_cells(&self, dst: *mut super::JigCell, cap: u32) -> i32 {
        let extra = u32::from(self.kind == K64_WDOG);
        let total = self.words.len() as u32 + extra;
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
        if self.kind == K64_WDOG && n < out.len() {
            out[n] = super::JigCell {
                off: UNLOCK_CELL,
                val: u32::from(self.unlock),
            };
            n += 1;
        }
        n as i32
    }

    pub fn load_cells(&mut self, cells: &[super::JigCell]) {
        self.words.clear();
        self.unlock = 0;
        for cell in cells {
            if cell.off == UNLOCK_CELL {
                self.unlock = cell.val as u8;
                continue;
            }
            let word = cell.off & !3;
            if word < self.size {
                self.words.insert(word, cell.val);
            }
        }
    }

    fn merge(&mut self, word: u32, offset: u32, size: u32, value: u32, reset: u32) {
        let old = self.words.get(&word).copied().unwrap_or(reset);
        self.words.insert(word, insert(old, offset, size, word, value));
    }

    fn wdog_word(&self, word: u32) -> u32 {
        let mut stored = self.words.get(&word).copied().unwrap_or(if word == 0 {
            WDOG_STCTRLH_RESET
        } else {
            0
        });
        if word == 0x0C {
            // UNLOCK and the following byte read as zero.
            stored &= 0x0000_FFFF;
        }
        stored
    }

    fn wdog_write(&mut self, offset: u32, size: u32, word: u32, value: u32) -> bool {
        if covers(offset, size, 0x0E, 2) {
            let half = field_at(offset, size, value, 0x0E, 2);
            if half == WDOG_UNLOCK_KEY1 {
                self.unlock = 1;
            } else if self.unlock == 1 && half == WDOG_UNLOCK_KEY2 {
                self.unlock = 2;
            } else {
                self.unlock = 0;
            }
        }
        let open = self.unlock == 2;
        if covers(offset, size, 0x00, 2) && !open {
            // The control halfword stays at its current value until the
            // two-key window is open. Bytes outside that halfword still stick.
            if offset + size > 2 {
                let keep_from = offset.max(2);
                let span = offset + size - keep_from;
                let shift = 8 * (keep_from - offset);
                self.merge(word, keep_from, span, value >> shift, 0);
            }
            return true;
        }
        let reset = if word == 0 { WDOG_STCTRLH_RESET } else { 0 };
        self.merge(word, offset, size, value, reset);
        if word == 0x0C {
            if let Some(stored) = self.words.get_mut(&0x0C) {
                *stored &= 0x0000_FFFF;
            }
        }
        if covers(offset, size, 0x00, 2) && open {
            self.unlock = 0;
        }
        true
    }

    fn sim_reset(&self, word: u32) -> u32 {
        match word {
            0x0000 => self.sopt1,
            0x1024 => self.idcode,
            0x103C => 1,
            0x104C => self.fcfg1,
            0x1050 => self.fcfg2,
            0x1054 => self.uid[0],
            0x1058 => self.uid[1],
            0x105C => self.uid[2],
            0x1060 => self.uid[3],
            _ => 0,
        }
    }

    fn sim_readonly(word: u32) -> bool {
        matches!(
            word,
            0x1024 | 0x104C | 0x1050 | 0x1054 | 0x1058 | 0x105C | 0x1060
        )
    }

    fn sim_word(&self, word: u32) -> u32 {
        if Self::sim_readonly(word) {
            return self.sim_reset(word);
        }
        self.words
            .get(&word)
            .copied()
            .unwrap_or_else(|| self.sim_reset(word))
    }

    fn sim_write(&mut self, offset: u32, size: u32, word: u32, value: u32) -> bool {
        if Self::sim_readonly(word) {
            return true;
        }
        self.merge(word, offset, size, value, self.sim_reset(word));
        true
    }

    fn mcg_stored(&self, word: u32) -> u32 {
        self.words
            .get(&word)
            .copied()
            .unwrap_or(if word == 0 { 0x04 } else { 0 })
    }

    fn mcg_byte(&self, offset: u32) -> u32 {
        let word = offset & !3;
        (self.mcg_stored(word) >> (8 * (offset & 3))) & 0xFF
    }

    fn mcg_word(&self, word: u32) -> u32 {
        let mut stored = self.mcg_stored(word);
        if word == 4 {
            let status = mcg_status(self.mcg_byte(0), self.mcg_byte(1), self.mcg_byte(5));
            stored = (stored & !(0xFF << 16)) | (status << 16);
        }
        stored
    }

    fn mcg_write(&mut self, offset: u32, size: u32, word: u32, value: u32) -> bool {
        self.merge(word, offset, size, value, if word == 0 { 0x04 } else { 0 });
        true
    }

    fn port_word(&self, word: u32) -> u32 {
        if word == 0x80 || word == 0x84 {
            return 0;
        }
        self.words.get(&word).copied().unwrap_or(0)
    }

    fn port_write(&mut self, offset: u32, size: u32, word: u32, value: u32) -> bool {
        if word == 0x80 || word == 0x84 {
            if size != 4 || offset != word {
                return false;
            }
            let gpwd = value & 0xFFFF;
            let gpwe = (value >> 16) & 0xFFFF;
            let base = if word == 0x80 { 0u32 } else { 16 };
            for pin in 0..16u32 {
                if gpwe & (1 << pin) == 0 {
                    continue;
                }
                let pcr = base + pin;
                let off = pcr * 4;
                let old = self.words.get(&off).copied().unwrap_or(0);
                self.words.insert(off, (old & 0xFFFF_0000) | gpwd);
            }
            return true;
        }
        if word == 0xA0 {
            let old = self.words.get(&word).copied().unwrap_or(0);
            let written = insert(0, offset, size, word, value);
            self.words.insert(word, old & !written);
            return true;
        }
        self.merge(word, offset, size, value, 0);
        true
    }

    fn gpio_word(&self, word: u32) -> u32 {
        match word {
            0x04 | 0x08 | 0x0C => 0,
            0x10 => self.gpio_pdir(),
            _ => self.words.get(&word).copied().unwrap_or(0),
        }
    }

    fn gpio_pdir(&self) -> u32 {
        let odr = self.words.get(&0).copied().unwrap_or(0);
        let ddr = self.words.get(&0x14).copied().unwrap_or(0);
        let mut value = 0u32;
        for pin in 0..32u32 {
            let mask = 1u32 << pin;
            let bit = if ddr & mask != 0 {
                odr & mask
            } else if self.level_set & mask != 0 {
                self.level_bits & mask
            } else {
                0
            };
            value |= bit;
        }
        value
    }

    fn gpio_write(&mut self, offset: u32, size: u32, word: u32, value: u32) -> bool {
        let written = insert(0, offset, size, word, value);
        match word {
            0x04 => {
                let odr = self.words.get(&0).copied().unwrap_or(0) | written;
                self.words.insert(0, odr);
            }
            0x08 => {
                let odr = self.words.get(&0).copied().unwrap_or(0) & !written;
                self.words.insert(0, odr);
            }
            0x0C => {
                let odr = self.words.get(&0).copied().unwrap_or(0) ^ written;
                self.words.insert(0, odr);
            }
            0x10 => {}
            _ => self.merge(word, offset, size, value, 0),
        }
        true
    }
}

/// MCG_S. `CLKST` copies `CLKS` until `PLLS` is set, and then reads as the
/// PLL encoding. `PLLST` and `LOCK0` follow `PLLS`. `IREFST` follows `IREFS`.
/// `OSCINIT0` follows `EREFS0`. `IRCST` follows `IRCS`.
fn mcg_status(c1: u32, c2: u32, c6: u32) -> u32 {
    let irefs = c1 & 0x04 != 0;
    let clks = (c1 >> 6) & 0x3;
    let erefs = c2 & 0x04 != 0;
    let ircs = c2 & 0x01 != 0;
    let plls = c6 & 0x40 != 0;
    let clkst = if plls { 3 } else { clks };
    let mut status = clkst << 2;
    if ircs {
        status |= 1;
    }
    if erefs {
        status |= 1 << 1;
    }
    if irefs {
        status |= 1 << 4;
    }
    if plls {
        status |= (1 << 5) | (1 << 6);
    }
    status
}

fn covers(offset: u32, size: u32, at: u32, len: u32) -> bool {
    offset <= at && offset + size >= at + len
}

fn field_at(offset: u32, _size: u32, value: u32, at: u32, len: u32) -> u32 {
    let shift = 8 * (at - offset);
    (value >> shift) & mask(len)
}

fn word_of(offset: u32, size: u32, limit: u32) -> Option<u32> {
    if size != 1 && size != 2 && size != 4 {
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

/// Program-flash size field of `SIM_FCFG1` for a K64 part.
pub fn pfsize(flash_kb: u32) -> u32 {
    match flash_kb {
        32 => 0x3,
        64 => 0x5,
        128 => 0x7,
        256 => 0x9,
        512 => 0xB,
        _ => 0xF,
    }
}

/// `SIM_SOPT1.RAMSIZE` for a K64 SRAM.
pub fn ramsize(sram_kb: u32) -> u32 {
    match sram_kb {
        8 => 0x1,
        16 => 0x3,
        32 => 0x5,
        64 => 0x7,
        128 => 0x9,
        _ => 0xB,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, JigCell};

    fn info(kind: u32, base: u32, size: u32) -> K64Info {
        K64Info {
            kind,
            base,
            size,
            level_set: 0,
            level_bits: 0,
            idcode: 0x1648_0104,
            fcfg1: 0x0F0F_0F00,
            fcfg2: 0x7F80_0000,
            sopt1: 0xB000,
            uid: [0x4A49_4700, 1, 2, 0],
        }
    }

    #[test]
    fn watchdog_stays_locked_until_both_keys_and_then_accepts_stctrlh() {
        let mut wdog = K64Block::new(&info(K64_WDOG, 0x4005_2000, 0x1000)).unwrap();
        assert_eq!(wdog.read(0, 2), Some(WDOG_STCTRLH_RESET));
        assert!(wdog.write(0, 2, 0x00D2));
        assert_eq!(wdog.read(0, 2), Some(WDOG_STCTRLH_RESET));
        assert!(wdog.write(0x0E, 2, WDOG_UNLOCK_KEY1));
        assert!(wdog.write(0, 2, 0x00D2));
        assert_eq!(wdog.read(0, 2), Some(WDOG_STCTRLH_RESET));
        assert!(wdog.write(0x0E, 2, WDOG_UNLOCK_KEY1));
        assert!(wdog.write(0x0E, 2, WDOG_UNLOCK_KEY2));
        assert_eq!(wdog.read(0x0E, 2), Some(0));
        assert!(wdog.write(0, 2, 0x00D2));
        assert_eq!(wdog.read(0, 2), Some(0x00D2));
        assert!(wdog.write(0, 2, 0x00D3));
        assert_eq!(wdog.read(0, 2), Some(0x00D2));
    }

    #[test]
    fn mcg_status_tracks_the_clock_mode_bits() {
        let mut mcg = K64Block::new(&info(K64_MCG, 0x4006_4000, 0x1000)).unwrap();
        assert_eq!(mcg.read(0, 1), Some(0x04));
        assert_eq!(mcg.read(6, 1), Some(0x10));
        assert!(mcg.write(1, 1, 0x04));
        assert_eq!(mcg.read(6, 1).unwrap() & 0x02, 0x02);
        assert!(mcg.write(0, 1, 0x80));
        assert_eq!(mcg.read(6, 1).unwrap() & 0x1C, 0x08);
        assert!(mcg.write(5, 1, 0x40));
        assert!(mcg.write(0, 1, 0x00));
        // OSCINIT0 stays set from EREFS0. CLKST is the PLL encoding.
        assert_eq!(mcg.read(6, 1), Some(0x6E));
    }

    #[test]
    fn sim_clock_gates_stick_and_identity_registers_do_not() {
        let mut sim = K64Block::new(&info(K64_SIM, 0x4004_7000, 0x2000)).unwrap();
        assert_eq!(sim.read(0x1024, 4), Some(0x1648_0104));
        assert!(sim.write(0x1024, 4, 0xFFFF_FFFF));
        assert_eq!(sim.read(0x1024, 4), Some(0x1648_0104));
        assert_eq!(sim.read(0x104C, 4), Some(0x0F0F_0F00));
        let scgc4 = sim.read(0x1034, 4).unwrap();
        assert!(sim.write(0x1034, 4, scgc4 | (1 << 10)));
        assert_eq!(sim.read(0x1034, 4), Some(1 << 10));
        assert_eq!(sim.read(0x1054, 4), Some(0x4A49_4700));
    }

    #[test]
    fn port_pcr_gpclr_and_isfr_follow_the_pin_mux_rules() {
        let mut port = K64Block::new(&info(K64_PORT, 0x4004_9000, 0x1000)).unwrap();
        assert!(port.write(16 * 4, 4, 0x0000_0300));
        assert_eq!(port.read(16 * 4, 4), Some(0x300));
        assert!(port.write(0x80, 4, (1 << 16) | 0x0100));
        assert_eq!(port.read(0, 4), Some(0x0100));
        assert_eq!(port.read(16 * 4, 4), Some(0x300));
        assert!(port.write(0xA0, 4, 0xFFFF_FFFF));
        assert_eq!(port.read(0xA0, 4), Some(0));
    }

    #[test]
    fn gpio_set_clear_toggle_and_input_levels() {
        let mut gpio = K64Block::new(&{
            let mut info = info(K64_GPIO, 0x400F_F000, 0x40);
            info.level_set = 1 << 3;
            info.level_bits = 1 << 3;
            info
        })
        .unwrap();
        assert!(gpio.write(0x14, 4, 1 | (1 << 2)));
        assert!(gpio.write(0x04, 4, 1));
        assert_eq!(gpio.read(0, 4), Some(1));
        assert_eq!(gpio.read(0x04, 4), Some(0));
        assert!(gpio.write(0x0C, 4, 1 << 2));
        assert_eq!(gpio.read(0, 4), Some(1 | (1 << 2)));
        assert!(gpio.write(0x08, 4, 1));
        let pdir = gpio.read(0x10, 4).unwrap();
        assert_eq!(pdir & (1 | (1 << 2) | (1 << 3)), (1 << 2) | (1 << 3));
    }

    #[test]
    fn bitband_updates_mcg_and_sim_bytes() {
        let mut eng = Engine::new();
        eng.add_k64(&info(K64_MCG, 0x4006_4000, 0x1000)).unwrap();
        eng.add_k64(&info(K64_SIM, 0x4004_7000, 0x2000)).unwrap();
        assert!(eng.add_bitband(0x4200_0000, 0x0200_0000, 0x4000_0000));
        let c6_bit6 = 0x4200_0000 + ((0x4006_4005 - 0x4000_0000) << 5) + (6 << 2);
        assert!(eng.guest_write(c6_bit6, 4, 1));
        assert_eq!(eng.on_mmio_read(0x4006_4005, 1), Some(0x40));
        assert_eq!(eng.on_mmio_read(0x4006_4006, 1), Some(0x7C));
        let scgc4_bit10 = 0x4200_0000 + ((0x4004_8035 - 0x4000_0000) << 5) + (2 << 2);
        assert!(eng.guest_write(scgc4_bit10, 1, 1));
        assert_eq!(eng.on_mmio_read(0x4004_8034, 4), Some(1 << 10));
    }

    #[test]
    fn cells_round_trip_the_watchdog_window() {
        let mut wdog = K64Block::new(&info(K64_WDOG, 0x4005_2000, 0x1000)).unwrap();
        wdog.write(0x0E, 2, WDOG_UNLOCK_KEY1);
        let n = wdog.copy_cells(std::ptr::null_mut(), 0);
        let mut cells = vec![JigCell { off: 0, val: 0 }; n as usize];
        wdog.copy_cells(cells.as_mut_ptr(), n as u32);
        let mut restored = K64Block::new(&info(K64_WDOG, 0x4005_2000, 0x1000)).unwrap();
        restored.load_cells(&cells);
        assert!(restored.write(0x0E, 2, WDOG_UNLOCK_KEY2));
        assert!(restored.write(0, 2, 0x00D2));
        assert_eq!(restored.read(0, 2), Some(0x00D2));
    }
}
