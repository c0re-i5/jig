/* SPDX-License-Identifier: MIT */
//! Native Cortex-M block hook and STM32F1/F4 plus Kinetis K64 MMIO for Jig.
//!
//! Unicorn calls the hooks below directly. Straight-line blocks update
//! coverage, clocks, and the instruction count here. Hot peripheral
//! accesses, including Cortex-M bit-band aliases, never enter Python.
//! Anything this crate does not model returns to the Python callback
//! the bridge registered. ``jig_core_collect_dirty`` lists the coverage
//! bytes a run touched, the same contract as the C hook.

mod boot;
mod clock;
mod engine;
mod flashalias;
mod kinetis;
mod handshake;
mod irqpolicy;
mod mmio_trace;
mod poll;
mod spi_resp;
pub mod usb_host;
mod usb_fs;
mod usb_otg;

pub use spi_resp::{SpiFeed, SpiResponder, SpiResponderSpec};

pub use boot::StepGate;
pub use clock::{ClockInfo, CLK_SAM_GCLK, CLK_SAM_PMC, CLK_SAM_SYSCTRL};
pub use kinetis::{
    pfsize as k64_pfsize, ramsize as k64_ramsize, K64Info, K64_GPIO, K64_MCG, K64_OSC, K64_PORT,
    K64_SIM, K64_WDOG,
};
pub use engine::{
    terminal_interrupt_handler,
    BusSnap, Cbs, Engine, EngineRuntimeSnap, RoWriteFinding, FpuState, MmioExtension, MmioRegRole, TraceItem, F4_CRC, F4_DBGMCU, F4_DMA,
    F4_FLASH, F4_IWDG, F4_OTG, F4_PWR, F4_RTC, F4_SYSCFG, F4_WWDG,
};
pub use irqpolicy::IrqState;
pub use flashalias::{boot_flash_alias, STM32_FLASH, STM32_PERIPH, STM32_SRAM};
pub use usb_fs::DEFAULT_USB_FS_CONNECT_US;
pub use usb_fs::{UsbFsSnap, USB_FS_BASE, USB_FS_BASE_HI, USB_FS_PMA, USB_FS_PMA_HI, USB_FS_WINDOW};
pub use usb_otg::{CdcMap, UsbSnap, DEFAULT_CONNECT_US, DEFAULT_IRQ};
use std::os::raw::{c_char, c_void};

type MemRead = unsafe extern "C" fn(*mut c_void, u64, *mut c_void, usize) -> u32;
type MemWrite = unsafe extern "C" fn(*mut c_void, u64, *const c_void, usize) -> u32;
type RegRead = unsafe extern "C" fn(*mut c_void, i32, *mut u64) -> u32;
type RegWrite = unsafe extern "C" fn(*mut c_void, i32, *const u64) -> u32;
// uc_hook_add is variadic. A non-variadic call leaves %al unset and the
// callback pointer unicorn stores can be garbage.
type HookAdd = unsafe extern "C" fn(*mut c_void, *mut u64, i32, *mut c_void, *mut c_void, u64, u64, ...) -> u32;
type SlowFn = unsafe extern "C" fn(u64, u32, *mut c_void);
type StepFn = unsafe extern "C" fn(u32, *mut c_void);
type MimoFn = unsafe extern "C" fn(u32, u32, u32, u32, *mut c_void);
type UartFn = unsafe extern "C" fn(u32, *mut c_void);
/// `(index, steps, cycles, user) -> (due_steps << 32) | due_cycles`.
/// `u32::MAX` in either half means that unit has no deadline.
type LinkFn = unsafe extern "C" fn(u32, u32, u32, *mut c_void) -> u64;
/// Address of a stepped instruction whose block used to enter Python.
type PolicyFn = unsafe extern "C" fn(u32, *mut c_void);
/// `(instructions, user) -> 0` skips the pend the wait would otherwise take.
pub type IrqGateFn = unsafe extern "C" fn(u64, *mut c_void) -> u32;
/// `(irq, reason, instructions, pc, user)` after a pend.
pub type IrqNoteFn = unsafe extern "C" fn(u32, u32, u64, u32, *mut c_void);
type StopFn = unsafe extern "C" fn(*mut c_void) -> u32;
type RedirectFn = unsafe extern "C" fn(u32, u32, *mut c_void);
pub type PollFn = unsafe extern "C" fn(u32, u32, u32, u32, u32, *mut c_void);
/// `(user, kind, pc, sp) -> stop`. `true` ends the current run at this boundary.
pub type BoundaryFn = extern "C" fn(user: *mut c_void, kind: u32, pc: u32, sp: u32) -> bool;
/// `WFE` (`0xBF20`) boundary.
pub const BOUNDARY_WFE: u32 = 0;
/// `WFI` (`0xBF30`) boundary.
pub const BOUNDARY_WFI: u32 = 1;
/// Quiet instruction counted by `idle_take`.
pub const BOUNDARY_IDLE: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigPollRun {
    pub pc: u32,
    pub addr: u32,
    pub count: u32,
    pub value: u32,
}

#[repr(C)]
pub struct JigBind {
    pub uc: u64,
    pub mem_read: u64,
    pub mem_write: u64,
    pub reg_read: u64,
    pub reg_write: u64,
    pub hook_add: u64,
    pub emu_stop: u64,
    pub reg_sp: u32,
    pub reg_msp: u32,
    pub reg_psp: u32,
    pub reg_xpsr: u32,
    pub reg_primask: u32,
    pub reg_basepri: u32,
    pub reg_faultmask: u32,
    pub reg_pc: u32,
    pub gate: u64,
    pub step_gate: u64,
    pub reg_lr: u32,
    pub reg_control: u32,
    pub reg_r0: u32,
}

#[repr(C)]
pub struct JigConfig {
    pub block_rejoin: u32,
    pub virtual_us: u32,
    pub hold: u32,
    pub fpu: u32,
    pub cpi: u32,
    pub cpu_hz: u32,
    pub denom: u32,
    pub max_instructions: u64,
    pub trace_limit: u32,
    pub poll_enabled: u32,
    pub poll_threshold: u32,
}

#[repr(C)]
pub struct JigCpu {
    pub instructions: u64,
    pub cycle_acc: u64,
    pub edge_prev: u32,
    pub cov_prev: u32,
    pub use_insn: u32,
    pub recent_len: u32,
    pub recent_pc: [u32; 8],
    pub recent_edge: [u32; 8],
    pub retire_budget: u64,
    pub defer: u32,
    pub clock_hot: u32,
    pub uart_hot: u32,
    pub in_handler: u32,
    pub reset_request: u32,
    pub fault: u32,
    pub it_end: u32,
    pub retire_consumed: u64,
    pub fast_blocks: u64,
    pub shadow_live: u32,
}

#[repr(C)]
#[derive(Clone)]
pub struct JigNvic {
    pub prigroup: u32,
    pub vtor: u32,
    pub ccr: u32,
    pub scr: u32,
    pub shcsr: u32,
    pub cpuid: u32,
    pub nmi: u32,
    pub pendsv: u32,
    pub systick: u32,
    pub ext_pending_count: u32,
    pub ext_pending: [u8; 256],
    pub ext_enabled: [u8; 256],
    pub ext_prio: [u8; 256],
    pub active: [u8; 272],
    pub shpr: [u8; 16],
}

#[repr(C)]
pub struct JigUsartInfo {
    pub base: u32,
    pub size: u32,
    pub data_off: u32,
    pub status_off: u32,
    pub tx_empty: u32,
    pub tx_complete: u32,
    pub rx_ready: u32,
    pub rx_irq: i32,
    pub rx_level: u32,
    pub cr1_off: i32,
    pub txeie: u32,
    pub tcie: u32,
    pub tx_irq: i32,
    pub tx_model: u32,
    /// Host owns TXE/TC (an RS485 transceiver paces them by baud).
    pub paced: u32,
    /// A byte device is attached. TX and virtual time are reported to it.
    pub linked: u32,
}

#[repr(C)]
#[derive(Clone, Default)]
pub struct JigUsartState {
    pub tx_dropped: u32,
    pub armed: u32,
    pub phase: u32,
    pub txe: u32,
    pub tc: u32,
    pub txe_line: u32,
    pub tc_line: u32,
    pub quiet: u32,
    pub nctrl: u32,
    /// Receive status latches: bit 0 `RTOF`, bit 1 `IDLE`, bit 2 the status
    /// read that arms the v1 `IDLE` clear.
    pub rx_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigCell {
    pub off: u32,
    pub val: u32,
}

#[repr(C)]
pub struct JigGpioInfo {
    pub base: u32,
    pub size: u32,
    pub kind: u32,
    pub level_set: u32,
    pub level_bits: u32,
}

#[repr(C)]
pub struct JigRccInfo {
    pub base: u32,
    pub size: u32,
    pub kind: u32,
    pub hse: u32,
    pub hsi: u32,
}

#[repr(C)]
pub struct JigAdcInfo {
    pub base: u32,
    pub size: u32,
    pub irq: i32,
    pub default_sample: u32,
    pub nchan: u32,
}

#[repr(C)]
pub struct JigDmaInfo {
    pub base: u32,
    pub size: u32,
    pub channels: u32,
    pub irq_base: u32,
}

#[repr(C)]
pub struct JigTimInfo {
    pub base: u32,
    pub size: u32,
    pub irq: i32,
    pub bits32: u32,
    pub apb2: u32,
    pub rcc_index: i32,
}

#[repr(C)]
pub struct JigTickInfo {
    pub base: u32,
    pub size: u32,
    pub calib: u32,
}

#[repr(C)]
#[derive(Clone)]
pub struct JigAdcState {
    pub sr: u32,
    pub dr: u32,
    pub jdr0: u32,
    pub jdr1: u32,
    pub jdr2: u32,
    pub jdr3: u32,
    pub seq_len: u32,
    pub seq_index: u32,
    pub armed: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigSpiState {
    pub rx_byte: u32,
    pub rx_pending: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigI2cState {
    pub sr1: u32,
    pub master: u32,
    pub tra: u32,
    pub sr1_read: u32,
    pub expect_address: u32,
    pub reading: u32,
    pub rx_full: u32,
    pub rx_byte: u32,
}

/// One sample override for the F4 ADC block. `channel` is the SQR3 field.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct JigAdcChan {
    pub channel: u32,
    pub sample: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JigAdcF4State {
    pub eoc0: u32,
    pub eoc1: u32,
    pub eoc2: u32,
    pub sample0: u32,
    pub sample1: u32,
    pub sample2: u32,
}

#[repr(C)]
#[derive(Clone)]
pub struct JigSystickState {
    pub ctrl: u32,
    pub load: u32,
    pub val: u32,
    pub countflag: u32,
    pub irq_pending: u32,
}

#[repr(C)]
#[derive(Clone)]
pub struct JigDwtState {
    pub ctrl: u32,
    pub cyccnt: u32,
}

#[repr(C)]
pub struct JigTimState {
    pub acc: u64,
}

fn engine<'a>(ptr: *mut Engine) -> Option<&'a mut Engine> {
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &mut *ptr })
    }
}

#[no_mangle]
pub extern "C" fn jig_core_new() -> *mut Engine {
    Box::into_raw(Box::new(Engine::new()))
}

#[no_mangle]
pub extern "C" fn jig_core_free(eng: *mut Engine) {
    if !eng.is_null() {
        unsafe { drop(Box::from_raw(eng)) };
    }
}

#[no_mangle]
pub extern "C" fn jig_core_bind(eng: *mut Engine, bind: *const JigBind) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(bind) = (unsafe { bind.as_ref() }) else { return -1 };
    eng.bind(bind);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_set_callbacks(
    eng: *mut Engine,
    slow: u64,
    mmio: u64,
    step: u64,
    uart: u64,
    user: u64,
) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.slow = slow;
    eng.cbs.mmio = mmio;
    eng.cbs.step = step;
    eng.cbs.uart = uart;
    eng.cbs.user = user as *mut c_void;
}

#[no_mangle]
pub extern "C" fn jig_core_config(eng: *mut Engine, cfg: *const JigConfig) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(cfg) = (unsafe { cfg.as_ref() }) else { return -1 };
    eng.configure(cfg);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_set_halts(eng: *mut Engine, ptr: *const u32, n: u32, many: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let slice = if many == 0 && !ptr.is_null() {
        unsafe { std::slice::from_raw_parts(ptr, n as usize) }
    } else {
        &[]
    };
    eng.set_halts(slice, many != 0);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_add_rx(eng: *mut Engine, base: u32, end: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.add_rx_range(base, end) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_add_ram(eng: *mut Engine, base: u32, size: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    match eng.add_ram(base, size) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_bitband(eng: *mut Engine, base: u32, size: u32, target: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.add_bitband(base, size, target) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_collect_dirty(map: *const u8, size: u32, out: *mut u32, cap: u32) -> i32 {
    engine::collect_dirty(map, size, out, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_add_usart(eng: *mut Engine, info: *const JigUsartInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_usart(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_gpio(eng: *mut Engine, info: *const JigGpioInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_gpio(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_rcc(eng: *mut Engine, info: *const JigRccInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_rcc(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_spi(eng: *mut Engine, base: u32, size: u32, miso: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    match eng.add_spi(base, size, miso) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_i2c(
    eng: *mut Engine,
    base: u32,
    size: u32,
    addrs: *const u32,
    n: u32,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let addresses = if n == 0 || addrs.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(addrs, n as usize) }
    };
    match eng.add_i2c(base, size, addresses) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_adc_f4(
    eng: *mut Engine,
    base: u32,
    size: u32,
    default_sample: u32,
    chans: *const JigAdcChan,
    n: u32,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let channels = if n == 0 || chans.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(chans, n as usize) }
    };
    let pairs: Vec<(u32, u32)> = channels
        .iter()
        .map(|item| (item.channel, item.sample))
        .collect();
    match eng.add_adc_f4(base, size, default_sample, &pairs) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_load_spi(
    eng: *mut Engine,
    index: u32,
    state: *const JigSpiState,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else {
        return -1;
    };
    if eng.load_spi(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_store_spi(eng: *mut Engine, index: u32, state: *mut JigSpiState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else {
        return -1;
    };
    if eng.store_spi(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_load_i2c(
    eng: *mut Engine,
    index: u32,
    state: *const JigI2cState,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else {
        return -1;
    };
    if eng.load_i2c(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_store_i2c(eng: *mut Engine, index: u32, state: *mut JigI2cState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else {
        return -1;
    };
    if eng.store_i2c(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_load_adc_f4(
    eng: *mut Engine,
    index: u32,
    state: *const JigAdcF4State,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else {
        return -1;
    };
    if eng.load_adc_f4(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_store_adc_f4(
    eng: *mut Engine,
    index: u32,
    state: *mut JigAdcF4State,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else {
        return -1;
    };
    if eng.store_adc_f4(index, state) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_adc(eng: *mut Engine, info: *const JigAdcInfo, chans: *const u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    let channels = if info.nchan == 0 || chans.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(chans, info.nchan as usize) }
    };
    eng.add_adc(info, channels) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_dma(eng: *mut Engine, info: *const JigDmaInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_dma(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_tim(eng: *mut Engine, info: *const JigTimInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_tim(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_systick(eng: *mut Engine, info: *const JigTickInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_systick(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_dwt(eng: *mut Engine, info: *const JigTickInfo) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(info) = (unsafe { info.as_ref() }) else { return -1 };
    eng.add_dwt(info) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_hook_span(eng: *mut Engine, begin: u64, end: u64, read_type: i32, write_type: i32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.install_span(begin, end, read_type, write_type) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_hook_block(eng: *mut Engine, block_type: i32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.install_block(block_type) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_hook_dirty(eng: *mut Engine, base: u32, size: u32, write_type: i32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.install_dirty(base, size, write_type) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_set_coverage(eng: *mut Engine, ptr: u64, mask: u32, prev: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.set_coverage(ptr, mask, prev);
}

#[no_mangle]
pub extern "C" fn jig_core_load_cpu(eng: *mut Engine, cpu: *const JigCpu) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(cpu) = (unsafe { cpu.as_ref() }) else { return -1 };
    eng.load_cpu(cpu);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_store_cpu(eng: *mut Engine, cpu: *mut JigCpu) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(cpu) = (unsafe { cpu.as_mut() }) else { return -1 };
    eng.store_cpu(cpu);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_load_nvic(eng: *mut Engine, nvic: *const JigNvic) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(nvic) = (unsafe { nvic.as_ref() }) else { return -1 };
    eng.load_nvic(nvic);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_store_nvic(eng: *mut Engine, nvic: *mut JigNvic) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(nvic) = (unsafe { nvic.as_mut() }) else { return -1 };
    eng.store_nvic(nvic);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_set_redirect(eng: *mut Engine, valid: u32, pc: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.redirect_valid = valid != 0;
    eng.redirect_pc = pc & !1;
}

#[no_mangle]
pub extern "C" fn jig_core_set_live(eng: *mut Engine, live: u32, delegate: u32, stale: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.shadow_live = live != 0;
    eng.delegate = delegate != 0;
    eng.shadow_stale = stale != 0;
}

#[no_mangle]
pub extern "C" fn jig_core_flags(eng: *mut Engine, live: *mut u32, delegate: *mut u32, stale: *mut u32, fast: *mut u32, blocks: *mut u64) {
    let Some(eng) = engine(eng) else { return };
    unsafe {
        if !live.is_null() { *live = eng.shadow_live as u32; }
        if !delegate.is_null() { *delegate = eng.delegate as u32; }
        if !stale.is_null() { *stale = eng.shadow_stale as u32; }
        if !fast.is_null() { *fast = eng.in_fast_block as u32; }
        if !blocks.is_null() { *blocks = eng.fast_blocks; }
    }
}

#[no_mangle]
pub extern "C" fn jig_core_take_consumed(eng: *mut Engine) -> u64 {
    let Some(eng) = engine(eng) else { return 0 };
    let value = eng.retire_consumed;
    eng.retire_consumed = 0;
    value
}

#[no_mangle]
pub extern "C" fn jig_core_set_budget(eng: *mut Engine, budget: u64, defer: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.retire_budget = budget;
    eng.defer = defer != 0;
}

#[no_mangle]
pub extern "C" fn jig_core_arm(eng: *mut Engine, armed: u32) {
    let Some(eng) = engine(eng) else { return };
    if armed != 0 {
        eng.arm_run();
    } else {
        eng.armed = false;
    }
}

#[no_mangle]
pub extern "C" fn jig_core_set_uart_notify(eng: *mut Engine, enabled: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.set_uart_notify(enabled != 0);
}

#[no_mangle]
pub extern "C" fn jig_core_set_link_cb(eng: *mut Engine, cb: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.link = cb;
}

#[no_mangle]
pub extern "C" fn jig_core_set_policy_cb(eng: *mut Engine, cb: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.policy = cb;
}

#[no_mangle]
pub extern "C" fn jig_core_pend_irq(eng: *mut Engine, irq: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.pend_irq(irq as i32);
}

#[no_mangle]
pub extern "C" fn jig_core_set_redirect_cb(eng: *mut Engine, cb: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.redirect = cb;
}

#[no_mangle]
pub extern "C" fn jig_core_step_hook() -> u64 {
    engine::step_hook_addr()
}

#[no_mangle]
pub extern "C" fn jig_core_set_idle(eng: *mut Engine, index: i32, limit: u64, tx_len: u32, quiet: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.set_idle(index, limit, tx_len, quiet);
}

#[no_mangle]
pub extern "C" fn jig_core_idle_get(eng: *mut Engine, tx_len: *mut u32, quiet: *mut u64) {
    let Some(eng) = engine(eng) else { return };
    unsafe {
        if !tx_len.is_null() {
            *tx_len = eng.idle_tx_len;
        }
        if !quiet.is_null() {
            *quiet = eng.idle_quiet;
        }
    }
}

#[no_mangle]
pub extern "C" fn jig_core_idle_halted(eng: *mut Engine) -> u32 {
    let Some(eng) = engine(eng) else { return 0 };
    eng.idle_halted as u32
}

#[no_mangle]
pub extern "C" fn jig_core_exc_counts(eng: *mut Engine, entries: *mut u64, returns: *mut u64) {
    let Some(eng) = engine(eng) else { return };
    unsafe {
        if !entries.is_null() {
            *entries = eng.exc_entries;
        }
        if !returns.is_null() {
            *returns = eng.exc_returns;
        }
    }
}

#[no_mangle]
pub extern "C" fn jig_core_fault_text(eng: *mut Engine, dst: *mut c_char, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if dst.is_null() || cap == 0 {
        return eng.fault_text.len() as i32;
    }
    let bytes = eng.fault_text.as_bytes();
    let n = bytes.len().min(cap as usize - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst as *mut u8, n);
        *dst.add(n) = 0;
    }
    0
}

#[no_mangle]
pub extern "C" fn jig_core_block_pcs(eng: *mut Engine, dst: *mut u32, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.copy_block_pcs(dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_clear_fast_blocks(eng: *mut Engine) {
    let Some(eng) = engine(eng) else { return };
    eng.fast_blocks = 0;
}

#[no_mangle]
pub extern "C" fn jig_core_usart_load(
    eng: *mut Engine,
    index: u32,
    state: *const JigUsartState,
    ctrls: *const JigCell,
    tx: *const u8,
    tx_len: u32,
    rx: *const u8,
    rx_len: u32,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else { return -1 };
    let ctrl = if state.nctrl == 0 || ctrls.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(ctrls, state.nctrl as usize) }
    };
    let txb = if tx_len == 0 || tx.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(tx, tx_len as usize) } };
    let rxb = if rx_len == 0 || rx.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(rx, rx_len as usize) } };
    if eng.load_usart(index, state, ctrl, txb, rxb) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_usart_store(eng: *mut Engine, index: u32, state: *mut JigUsartState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else { return -1 };
    if eng.store_usart(index, state) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_copy_tx(eng: *mut Engine, index: u32, dst: *mut u8, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.copy_bytes(index, true, dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_copy_rx(eng: *mut Engine, index: u32, dst: *mut u8, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.copy_bytes(index, false, dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_usart_ctrls(eng: *mut Engine, index: u32, dst: *mut JigCell, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.usart_ctrls(index, dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_set_cells(eng: *mut Engine, index: u32, src: *const JigCell, n: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if n > 0 && src.is_null() { return -1; }
    let cells = if n == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(src, n as usize) } };
    if eng.set_cells(index, cells) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_get_cells(eng: *mut Engine, index: u32, dst: *mut JigCell, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.get_cells(index, dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_load_adc(eng: *mut Engine, index: u32, state: *const JigAdcState, seq: *const u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else { return -1 };
    let sequence = if state.seq_len == 0 || seq.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(seq, state.seq_len as usize) }
    };
    if eng.load_adc(index, state, sequence) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_store_adc(eng: *mut Engine, index: u32, state: *mut JigAdcState, seq: *mut u32, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else { return -1 };
    eng.store_adc(index, state, seq, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_load_tim(eng: *mut Engine, index: u32, state: *const JigTimState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else { return -1 };
    if eng.load_tim_acc(index, state.acc) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_store_tim(eng: *mut Engine, index: u32, state: *mut JigTimState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else { return -1 };
    match eng.store_tim_acc(index) {
        Some(acc) => { state.acc = acc; 0 }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_load_systick(eng: *mut Engine, index: u32, state: *const JigSystickState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else { return -1 };
    if eng.load_systick(index, state) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_store_systick(eng: *mut Engine, index: u32, state: *mut JigSystickState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else { return -1 };
    if eng.store_systick(index, state) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_load_dwt(eng: *mut Engine, index: u32, state: *const JigDwtState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_ref() }) else { return -1 };
    if eng.load_dwt(index, state) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_store_dwt(eng: *mut Engine, index: u32, state: *mut JigDwtState) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(state) = (unsafe { state.as_mut() }) else { return -1 };
    if eng.store_dwt(index, state) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_load_gpio_levels(eng: *mut Engine, index: u32, level_set: u32, level_bits: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.load_gpio_levels(index, level_set, level_bits) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_trace_push(eng: *mut Engine, kind: *const c_char, addr: u32, size: u32, value: u32) {
    let Some(eng) = engine(eng) else { return };
    if kind.is_null() { return; }
    let bytes = unsafe { std::ffi::CStr::from_ptr(kind) }.to_bytes();
    eng.push_trace(bytes, addr, size, value);
}

#[no_mangle]
pub extern "C" fn jig_core_trace_total(eng: *mut Engine) -> u64 {
    engine(eng).map(|eng| eng.trace_total).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn jig_core_trace_len(eng: *mut Engine) -> u32 {
    engine(eng).map(|eng| eng.trace.len() as u32).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn jig_core_trace_at(eng: *mut Engine, index: u32, kind: *mut c_char, kind_cap: u32, addr: *mut u32, size: *mut u32, value: *mut u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let Some(item) = eng.trace.get(index as usize) else { return -1 };
    write_trace(item, kind, kind_cap, addr, size, value);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_mark_dirty(eng: *mut Engine, addr: u32, size: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.mark_dirty(addr, size);
}

#[no_mangle]
pub extern "C" fn jig_core_set_baseline(eng: *mut Engine, base: u32, bytes: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.set_baseline(base, bytes);
}

#[no_mangle]
pub extern "C" fn jig_core_restore_dirty(eng: *mut Engine, base: u32) -> i32 {
    let Some(eng) = engine(eng) else { return 0 };
    if eng.restore_dirty(base) { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_open(eng: *mut Engine, path: *const c_char) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if path.is_null() {
        return -1;
    }
    let bytes = unsafe { std::ffi::CStr::from_ptr(path) }.to_bytes();
    if eng.open_mmio_trace(bytes) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_sample(eng: *mut Engine, write: u32, addr: u32, size: u32, value: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.mmio_trace_sample(write != 0, addr, size, value);
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_at(
    eng: *mut Engine, write: u32, addr: u32, size: u32, value: u32, pc: u32, insn: u64,
) {
    let Some(eng) = engine(eng) else { return };
    eng.mmio_trace_at(write != 0, addr, size, value, pc, insn);
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_mark(eng: *mut Engine, seq: u32) {
    let Some(eng) = engine(eng) else { return };
    eng.mmio_trace_mark(seq);
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_flush(eng: *mut Engine) {
    let Some(eng) = engine(eng) else { return };
    eng.mmio_trace_flush();
}

#[no_mangle]
pub extern "C" fn jig_core_mmio_trace_count(eng: *mut Engine) -> u64 {
    engine(eng).map(|eng| eng.mmio_trace_count()).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn jig_core_note_it_clear(eng: *mut Engine) {
    let Some(eng) = engine(eng) else { return };
    eng.clear_itstate();
}

#[no_mangle]
pub extern "C" fn jig_core_tune_usart_ie(eng: *mut Engine, index: u32, set_off: i32, clear_off: i32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.tune_usart_ie(index as usize, set_off, clear_off) {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_sticky(eng: *mut Engine, base: u32, size: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    match eng.add_sticky(base, size) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_sticky_modeled(eng: *mut Engine, index: u32, dst: *mut u32, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.sticky_modeled(index, dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_sticky_set_modeled(eng: *mut Engine, index: u32, src: *const u32, n: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let offs = if n == 0 || src.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(src, n as usize) }
    };
    if eng.sticky_set_modeled(index, offs) { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn jig_core_poll_sticky(eng: *mut Engine, dst: *mut JigCell, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.poll_sticky_copy(dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_poll_runs(eng: *mut Engine, dst: *mut JigPollRun, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    eng.poll_runs_copy(dst, cap)
}

#[no_mangle]
pub extern "C" fn jig_core_poll_load(
    eng: *mut Engine,
    sticky: *const JigCell,
    nsticky: u32,
    runs: *const JigPollRun,
    nruns: u32,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let sticky = if nsticky == 0 || sticky.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(sticky, nsticky as usize) }
    };
    let runs = if nruns == 0 || runs.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(runs, nruns as usize) }
    };
    eng.poll_load(sticky, runs);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_set_poll_cb(eng: *mut Engine, cb: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.poll = cb;
}

#[no_mangle]
pub extern "C" fn jig_core_set_irq_hooks(eng: *mut Engine, gate: u64, note: u64) {
    let Some(eng) = engine(eng) else { return };
    eng.cbs.irq_gate = gate;
    eng.cbs.irq_note = note;
}

#[no_mangle]
pub extern "C" fn jig_core_irq_load(
    eng: *mut Engine,
    lines: *const irqpolicy::JigIrqLine,
    nlines: u32,
    hits: *const irqpolicy::JigIrqHit,
    nhits: u32,
    events: *const irqpolicy::JigIrqEvent,
    nevents: u32,
    enabled: u32,
    idle_hits: u32,
    post_config: u32,
) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    let lines = if nlines == 0 || lines.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(lines, nlines as usize) }
    };
    let hits = if nhits == 0 || hits.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(hits, nhits as usize) }
    };
    let events = if nevents == 0 || events.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(events, nevents as usize) }
    };
    eng.irq_load(lines, hits, events, enabled, idle_hits, post_config);
    0
}

#[no_mangle]
pub extern "C" fn jig_core_irq_lines(eng: *mut Engine, dst: *mut irqpolicy::JigIrqLine, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if dst.is_null() {
        return eng.irq.line_count() as i32;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
    eng.irq.copy_lines(out) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_irq_hits(eng: *mut Engine, dst: *mut irqpolicy::JigIrqHit, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if dst.is_null() {
        return eng.irq.hit_count() as i32;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
    eng.irq.copy_hits(out) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_irq_events(eng: *mut Engine, dst: *mut irqpolicy::JigIrqEvent, cap: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if dst.is_null() {
        return eng.irq.event_count() as i32;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
    eng.irq.copy_events(out) as i32
}

#[no_mangle]
pub extern "C" fn jig_core_add_exti(eng: *mut Engine, base: u32, size: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    match eng.add_exti(base, size) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_add_hsem(eng: *mut Engine, base: u32, size: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    match eng.add_hsem(base, size) {
        Some(index) => index as i32,
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn jig_core_tune_usart_rx_data(eng: *mut Engine, index: u32, rx_data_off: u32) -> i32 {
    let Some(eng) = engine(eng) else { return -1 };
    if eng.tune_usart_rx_data(index as usize, rx_data_off) {
        0
    } else {
        -1
    }
}

fn write_trace(item: &TraceItem, kind: *mut c_char, kind_cap: u32, addr: *mut u32, size: *mut u32, value: *mut u32) {
    unsafe {
        if !addr.is_null() { *addr = item.addr; }
        if !size.is_null() { *size = item.size; }
        if !value.is_null() { *value = item.value; }
        if !kind.is_null() && kind_cap > 0 {
            let n = item.kind.len().min(kind_cap as usize - 1);
            std::ptr::copy_nonoverlapping(item.kind.as_ptr(), kind as *mut u8, n);
            *kind.add(n) = 0;
        }
    }
}

// Silence unused type aliases that document the ABI. The function pointers
// are stored as usize and transmuted at the call site.
#[allow(dead_code)]
fn _abi_types(
    _: MemRead, _: MemWrite, _: RegRead, _: RegWrite, _: HookAdd, _: SlowFn, _: StepFn, _: MimoFn, _: UartFn, _: StopFn,
    _: RedirectFn, _: IrqGateFn, _: IrqNoteFn, _: PolicyFn,
) {
}

pub mod diag {
 use std::sync::{Mutex, OnceLock};
 static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
 pub fn enabled() -> bool {
   static E: OnceLock<bool> = OnceLock::new();
   *E.get_or_init(|| std::env::var_os("JIG_DIAG_EVENTS").is_some())
 }
 pub fn push(s: String) { if enabled() { LOG.lock().unwrap().push(s); } }
 pub fn len() -> usize { if enabled() { LOG.lock().unwrap().len() } else { 0 } }
 pub fn truncate(n: usize) { if enabled() { LOG.lock().unwrap().truncate(n); IRQ_AT.lock().unwrap().retain(|&i| i<n); } }
 static IRQ_AT: Mutex<Vec<usize>> = Mutex::new(Vec::new());
 pub fn irq_count() -> usize {
   let log=LOG.lock().unwrap();
   let mut v=IRQ_AT.lock().unwrap();
   while v.last().is_some_and(|&i| i>=log.len() || !log[i].starts_with("IRQ ")) { v.pop(); }
   v.len()
 }
 pub fn mark_irq() {
   if enabled() {
     let log=LOG.lock().unwrap();
     IRQ_AT.lock().unwrap().push(log.len()-1);
   }
 }
 pub fn window() -> bool {
   static W: OnceLock<Option<(usize,usize)>> = OnceLock::new();
   let w=W.get_or_init(|| {
      let s=std::env::var("JIG_DIAG_WINDOW").ok()?;
      let (a,b)=s.split_once(',')?;
      Some((a.parse().ok()?,b.parse().ok()?))
   });
   if let Some((a,b))=w {
      let n=irq_count();
      n>=*a && n<=*b
   } else { false }
 }
 pub fn dump(name: &str) {
   if enabled() {
     use std::sync::atomic::{AtomicUsize, Ordering};
     static N: AtomicUsize = AtomicUsize::new(0);
     let i=N.fetch_add(1,Ordering::SeqCst);
     let _=std::fs::write(format!("/tmp/diag-{i}-{name}.txt"),LOG.lock().unwrap().join("\n"));
   }
 }
}
