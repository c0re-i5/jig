/* SPDX-License-Identifier: MIT */
//! What would have crossed into Python on one execution.
//!
//! jig-core calls these function pointers instead of a modeled answer. The
//! Python bridge (`RustEngine._on_slow` / `_on_mmio`) is that callee today.
//! This spike counts the calls and, for an unclaimed MMIO access, writes a
//! sticky value back the way `stm32_mmio` reads a stored word. It does not
//! run the poll satisfier, IRQ policy, or a device behind the register.

use std::collections::BTreeMap;
use std::os::raw::c_void;

use crate::unicorn_ffi::uc_mem_write;

const ADDR_CAP: usize = 16;

pub struct Bounces {
    pub uc: *mut c_void,
    pub slow_blocks: u64,
    pub mmio_reads: u64,
    pub mmio_writes: u64,
    pub uart_notes: u64,
    pub steps: u64,
    pub redirects: u64,
    pub addrs: Vec<u32>,
    pub addrs_truncated: bool,
    sticky: BTreeMap<u32, u32>,
}

impl Bounces {
    pub fn new(uc: *mut c_void) -> Self {
        Self {
            uc,
            slow_blocks: 0,
            mmio_reads: 0,
            mmio_writes: 0,
            uart_notes: 0,
            steps: 0,
            redirects: 0,
            addrs: Vec::new(),
            addrs_truncated: false,
            sticky: BTreeMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.slow_blocks = 0;
        self.mmio_reads = 0;
        self.mmio_writes = 0;
        self.uart_notes = 0;
        self.steps = 0;
        self.redirects = 0;
        self.addrs.clear();
        self.addrs_truncated = false;
        self.sticky.clear();
    }

    fn note_addr(&mut self, addr: u32) {
        if self.addrs.contains(&addr) {
            return;
        }
        if self.addrs.len() < ADDR_CAP {
            self.addrs.push(addr);
        } else {
            self.addrs_truncated = true;
        }
    }
}

pub extern "C" fn on_slow(_address: u64, _size: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    unsafe { &mut *(user as *mut Bounces) }.slow_blocks += 1;
}

pub extern "C" fn on_mmio(addr: u32, size: u32, value: u32, is_write: u32, user: *mut c_void) {
    if user.is_null() || !(1..=4).contains(&size) {
        return;
    }
    let bounces = unsafe { &mut *(user as *mut Bounces) };
    bounces.note_addr(addr);
    if is_write != 0 {
        bounces.mmio_writes += 1;
        sticky_write(&mut bounces.sticky, addr, size, value);
        return;
    }
    bounces.mmio_reads += 1;
    let word = sticky_read(&bounces.sticky, addr, size);
    let bytes = word.to_le_bytes();
    unsafe {
        uc_mem_write(
            bounces.uc,
            addr as u64,
            bytes.as_ptr() as *const c_void,
            size as usize,
        );
    }
}

pub extern "C" fn on_step(_enabled: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    unsafe { &mut *(user as *mut Bounces) }.steps += 1;
}

pub extern "C" fn on_uart(_index: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    unsafe { &mut *(user as *mut Bounces) }.uart_notes += 1;
}

pub extern "C" fn on_redirect(_kind: u32, _pc: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    unsafe { &mut *(user as *mut Bounces) }.redirects += 1;
}

fn mask(size: u32) -> u32 {
    if size >= 4 {
        u32::MAX
    } else {
        (1u32 << (8 * size)) - 1
    }
}

fn sticky_read(map: &BTreeMap<u32, u32>, addr: u32, size: u32) -> u32 {
    let word = map.get(&(addr & !3)).copied().unwrap_or(0);
    (word >> ((addr & 3) * 8)) & mask(size)
}

fn sticky_write(map: &mut BTreeMap<u32, u32>, addr: u32, size: u32, value: u32) {
    let base = addr & !3;
    let shift = (addr & 3) * 8;
    let old = map.get(&base).copied().unwrap_or(0);
    let bits = mask(size) << shift;
    let merged = (old & !bits) | ((value & mask(size)) << shift);
    map.insert(base, merged);
}
