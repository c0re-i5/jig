/* SPDX-License-Identifier: MIT */
//! Block retirement, NVIC shadow, and the STM32 peripherals the scan loop hits.
//!
//! Behavioral reference is the Python plugins and ``native/blockfast.c``. A
//! modeled access stays here. ``None`` means the Python machine handles it.
//! Cortex-M bit-band aliases are a one-bit read-modify-write of the target
//! byte, so a GPIO ``ODR`` alias never enters Python. ``collect_dirty`` lists
//! the coverage bytes the native hook touched, matching ``jig_collect_dirty``.

use std::any::Any;
use std::sync::Arc;
use super::clock::{ClockBlock, ClockInfo};
use super::handshake::Handshake;
use super::spi_resp::{SpiFeed, SpiResponder, SpiResponderSpec};
use super::kinetis::{K64Block, K64Info};
use super::usb_fs::{UsbFs, UsbFsSnap};
use super::usb_otg::{UsbOtg, UsbSnap};
use super::irqpolicy::{self, IrqState};
use super::{BoundaryFn, BOUNDARY_IDLE, BOUNDARY_WFE, BOUNDARY_WFI};
use super::mmio_trace::{self, OP_READ, OP_WRITE};
use super::poll::{self, Hit as PollHit};
use super::{
    JigAdcF4State, JigAdcInfo, JigAdcState, JigBind, JigCell, JigConfig, JigCpu, JigDmaInfo, JigDwtState,
    JigGpioInfo, JigI2cState, JigNvic, JigPollRun, JigRccInfo, JigSpiState, JigSystickState, JigTickInfo,
    JigTimInfo, JigUsartInfo, JigUsartState,
};
use std::os::raw::c_void;

const MAX_INSNS: usize = 160;
const GRANULE: u32 = 256;
const TX_CAP: usize = 1 << 20;
const ITSTATE: u64 = (3 << 25) | (0x3F << 10);
const UNLIM: u64 = u64::MAX;

const PHASE_IDLE: u32 = 0;
const PHASE_STAGED: u32 = 1;
const PHASE_SHIFTING: u32 = 2;

const AHB: [u32; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 6, 7, 8, 9];
const APB: [u32; 8] = [0, 0, 0, 0, 1, 2, 3, 4];

pub struct TraceItem {
    pub kind: String,
    pub addr: u32,
    pub size: u32,
    pub value: u32,
}

/// A write to read-only memory that hardware rejected without modifying memory
/// (for example, a write to a flash-backed region while programming is disabled).
///
/// Deduplicated by instruction address (`pc`) so repeated writes from one
/// instruction cannot hide later distinct sites, with no artificial cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoWriteFinding {
    pub pc: u32,
    pub addr: u32,
    pub size: u8,
    pub value: u32,
    pub null_deref: bool,
    pub count: u64,
}

/// Live engine fields that peripheral and NVIC snapshots do not carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineRuntimeSnap {
    pub poll_enabled: bool,
    pub poll_threshold: u32,
    pub poll_sticky: Vec<JigCell>,
    pub poll_runs: Vec<JigPollRun>,
    pub irq: IrqState,
    pub cycle_acc: u64,
    pub usb_frac: u64,
    pub in_handler: bool,
    pub it_end: u32,
    pub counter_poll_addr: u32,
    pub counter_polls: u32,
    /// Flash-page tracking owned by the engine. Hosts that keep a separate
    /// writable-page list capture that list beside this snapshot.
    pub flash_pages_open: bool,
    pub flash_open_page: Option<u32>,
    pub block_continuation: Vec<u32>,
}

impl EngineRuntimeSnap {
    /// Empty runtime image matching a freshly constructed engine.
    pub fn empty() -> Self {
        Self {
            poll_enabled: true,
            poll_threshold: 8,
            poll_sticky: Vec::new(),
            poll_runs: Vec::new(),
            irq: IrqState::new(),
            cycle_acc: 0,
            usb_frac: 0,
            in_handler: false,
            it_end: 0,
            counter_poll_addr: 0,
            counter_polls: 0,
            flash_pages_open: false,
            flash_open_page: None,
            block_continuation: Vec::new(),
        }
    }
}

pub struct Cbs {
    pub slow: u64,
    pub mmio: u64,
    pub step: u64,
    pub uart: u64,
    pub redirect: u64,
    pub link: u64,
    pub policy: u64,
    pub irq_gate: u64,
    pub irq_note: u64,
    pub poll: u64,
    /// `fn(*mut uc)` that flushes the CPU TLB. Not called from an MMIO hook:
    /// that flush drops the current translation, and the following conditional
    /// branch may never finish regenerating. Zero leaves reads as they are.
    pub flush: u64,
    pub user: *mut c_void,
}

struct Ram {
    base: u32,
    size: u32,
    bits: Vec<u8>,
    baseline: u64,
}

/// One Cortex-M bit-band alias window. ``target`` is the first real byte.
struct BitWindow {
    base: u32,
    size: u32,
    target: u32,
}

struct CacheEnt {
    addr: u32,
    size: u32,
    hash: u32,
    n: u16,
    flags: u16,
    tw_flags: u8,
    tw_written: u16,
    tw_live_in: u16,
    tw_load_bases: u16,
    off: [u16; MAX_INSNS],
    len: [u16; MAX_INSNS],
}

const TW_SAFE: u8 = 1;
const TW_HAS_LOAD: u8 = 2;
const TW_HAS_EXIT: u8 = 4;

const FLAG_SENS: u16 = 1;
const FLAG_FP: u16 = 2;
const FLAG_HALT: u16 = 4;
const FLAG_IT: u16 = 8;
const FLAG_RET: u16 = 16;
const FLAG_SP: u16 = 32;

#[derive(Clone)]
struct Cells {
    words: [u32; 64],
    used: u64,
}

impl Cells {
    fn new() -> Self {
        Self { words: [0; 64], used: 0 }
    }
    fn get(&self, off: u32) -> u32 {
        let index = (off >> 2) as usize;
        if index < 64 { self.words[index] } else { 0 }
    }
    fn set(&mut self, off: u32, value: u32) {
        let index = (off >> 2) as usize;
        if index < 64 {
            self.words[index] = value;
            self.used |= 1u64 << index;
        }
    }
}

struct Usart {
    base: u32,
    size: u32,
    data_off: u32,
    /// RX data register. Equals `data_off` when the USART shares one DR.
    rx_data_off: u32,
    status_off: u32,
    tx_empty: u32,
    tx_complete: u32,
    rx_ready: u32,
    rx_irq: i32,
    rx_level: bool,
    cr1_off: i32,
    txeie: u32,
    tcie: u32,
    tx_irq: i32,
    tx_model: bool,
    controls: Vec<(u32, u32)>,
    tx: Vec<u8>,
    rx: Vec<u8>,
    /// Bytes shifted in by a SERCOM SPI master `DATA` write, waiting for a `DATA` read.
    spi_rx: Vec<u8>,
    /// Fuzz-fed MISO bytes for SPI master mode. Unset until a campaign arms it.
    spi_feed: Option<SpiFeed>,
    /// Optional generic register/state responder for SPI master transfers.
    spi_resp: Option<Box<SpiResponder>>,
    /// Completed SPI master transfers, used by probe to spot an active bus.
    spi_xfers: u32,
    dropped: u32,
    armed: bool,
    phase: u32,
    txe: bool,
    tc: bool,
    txe_line: bool,
    tc_line: bool,
    quiet: bool,
    edge: bool,
    /// A Python byte device (RS485, TMC2209) must see TX and virtual time.
    linked: bool,
    /// The device, not the two-step model, owns TXE and TC.
    paced: bool,
    owed_steps: u32,
    owed_cycles: u32,
    /// `u32::MAX` means this unit has no deadline. `0` means the next chunk.
    due_steps: u32,
    due_cycles: u32,
    rx_polls: u32,
    /// UART data-register reads while the receiver is enabled.
    rx_reads: u32,
    /// Control-word bits that mean the receiver is on. STM32 is `UE|RE`.
    rx_on: u32,
    /// Control-word bits that enable the RX interrupt. STM32 is `RXNEIE`.
    rx_ie: u32,
    /// When set, RX IRQ edges wait for `rx_ie` in the control word.
    gate_rx: bool,
    /// SAMD/SAMR SERCOM USART register map (`CTRLA` at +0x00, `DATA` at +0x28).
    sercom: bool,
    /// Sticky I2C master `INTFLAG` bits (`MB`, `SB`, `ERROR`).
    i2c_intflag: u8,
    /// I2C master `STATUS`, including `BUSSTATE` and `CLKHOLD`.
    i2c_status: u16,
    /// Last I2C master `ADDR` write.
    i2c_addr: u32,
    /// Byte currently visible in I2C master `DATA` during a read.
    i2c_data: u8,
    /// True while an I2C master-read transaction owns the bus.
    i2c_reading: bool,
    /// Write-one-to-set interrupt enable. `-1` when the enable word is plain R/W.
    ie_set_off: i32,
    /// Write-one-to-clear interrupt enable. `-1` when unused.
    ie_clear_off: i32,
    /// V2 `ISR.RTOF`. Cleared by `ICR.RTOCF`.
    rtof: bool,
    /// STM32 `IDLE`: the line went quiet after received data. Cleared by a
    /// status read followed by a data read (v1) or by `ICR.IDLECF` (v2).
    idle: bool,
    /// The status read that arms the v1 `IDLE` clear has happened.
    idle_seen: bool,
}

/// STM32 hardware semaphore block: 32 locks, 1-step `RLR` and 2-step `R`.
struct Hsem {
    base: u32,
    size: u32,
    cells: std::collections::BTreeMap<u32, u32>,
}

const HSEM_LOCK: u32 = 1 << 31;
const HSEM_COREID: u32 = 0xF << 8;
const HSEM_PROCID: u32 = 0xFF;
/// 1-step read-lock identity used by this model: CPU1, process 0.
const HSEM_CPU1_LOCK: u32 = 0x8000_0400;

/// STM32 random-number block. `DRDY` follows `CR.RNGEN`, and `DR` is a
/// deterministic non-zero xorshift32 stream.
struct Rng {
    base: u32,
    size: u32,
    cr: u32,
    state: u32,
}

struct Gpio {
    base: u32,
    size: u32,
    f4: bool,
    level_set: u16,
    level_bits: u16,
    cells: Cells,
}

struct Rcc {
    base: u32,
    size: u32,
    /// 0 = F1, 1 = F4, 2 = L1, 3 = L4.
    kind: u32,
    hse: u32,
    hsi: u32,
    cells: Cells,
    /// Words at offset >= 0x100. ``Cells`` holds the first 64.
    extra: std::collections::BTreeMap<u32, u32>,
    sysclk: u32,
    tim1: u32,
    tim2: u32,
}

/// EXTI mask, edge, and pending bits. Pending clears on a write of 1.
///
/// Named registers are modeled. Every other word in the window is sticky
/// storage whose read stays unmodeled, matching ``Exti`` / ``RegFile``.
struct Exti {
    base: u32,
    size: u32,
    cells: Cells,
    extra: std::collections::BTreeMap<u32, u32>,
}

struct Adc {
    base: u32,
    size: u32,
    irq: i32,
    default_sample: u32,
    channels: [u16; 32],
    channel_set: u32,
    cells: Cells,
    sr: u32,
    dr: u32,
    jdr: [u32; 4],
    sequence: Vec<u8>,
    seq_index: u32,
    armed: bool,
    irq_line: bool,
    elapsed: u32,
}

struct Dma {
    base: u32,
    size: u32,
    channels: u32,
    irq_base: u32,
    cells: Cells,
    busy: bool,
}

struct Tim {
    base: u32,
    size: u32,
    irq: i32,
    bits32: bool,
    apb2: bool,
    rcc_index: i32,
    cells: Cells,
    acc: u64,
    /// CCR1..CCR4 at 0x34, 0x38, 0x3C, 0x40. Mirrored from the cell file so
    /// compare events stay on the hot path and snapshots keep the same words.
    ccr: [u32; 4],
    /// Words past the 64-word cell file. Capture/compare and the rest of the
    /// window are sticky storage, the same contract as Python ``Tim`` / ``RegFile``.
    extra: std::collections::BTreeMap<u32, u32>,
}

const TIM_EVENT_MASK: u32 = 0x1F;

fn tim_width_mask(bits32: bool) -> u32 {
    if bits32 { 0xFFFF_FFFF } else { 0xFFFF }
}

fn tim_load_ccr(tim: &Tim) -> [u32; 4] {
    [
        tim.cells.get(0x34),
        tim.cells.get(0x38),
        tim.cells.get(0x3C),
        tim.cells.get(0x40),
    ]
}

fn ticks_until_ccr(pos: u64, ccr: u64, arr: u64) -> Option<u64> {
    if ccr > arr {
        return None;
    }
    if pos < ccr {
        Some(ccr - pos)
    } else {
        Some(arr + 1 - pos + ccr)
    }
}

fn compare_crossed(pos: u64, ticks: u64, ccr: u64, arr: u64) -> bool {
    ticks_until_ccr(pos, ccr, arr).is_some_and(|need| ticks >= need)
}

/// Phase of a down-counting or center-aligned timer. Up-counting timers keep
/// their existing path.
#[derive(Clone, Copy)]
struct TimerPhase {
    arr: u64,
    phase: u64,
    period: u64,
    cr1: u32,
}

impl TimerPhase {
    fn new(cr1: u32, pos: u64, arr: u64) -> Option<Self> {
        if cr1 & 0x70 == 0 {
            return None;
        }
        let pos = if pos > arr { 0 } else { pos };
        if cr1 & 0x60 != 0 {
            if arr == 0 {
                return None;
            }
            let period = arr * 2;
            let phase = if cr1 & 0x10 != 0 { (period - pos) % period } else { pos };
            Some(Self { arr, phase, period, cr1 })
        } else {
            Some(Self { arr, phase: arr - pos, period: arr + 1, cr1 })
        }
    }

    fn distance(&self, target: u64) -> u64 {
        let d = (target + self.period - self.phase) % self.period;
        if d == 0 { self.period } else { d }
    }

    fn until_update(&self) -> u64 {
        if self.cr1 & 0x60 != 0 {
            self.distance(self.arr).min(self.distance(0))
        } else {
            self.distance(0)
        }
    }

    fn until_compare(&self, ccr: u64) -> Option<u64> {
        if ccr > self.arr {
            return None;
        }
        let cms = (self.cr1 >> 5) & 3;
        if cms == 0 {
            return Some(self.distance(self.arr - ccr));
        }
        let mut best = None;
        // Phase 0 is reached while counting down; ARR is reached counting up.
        let up = ccr;
        let down = (self.period - ccr) % self.period;
        if cms != 1 && ccr != 0 {
            best = Some(self.distance(up));
        }
        if cms != 2 && ccr != self.arr {
            let d = self.distance(down);
            best = Some(best.map_or(d, |b: u64| b.min(d)));
        }
        best
    }

    fn advance(&self, ticks: u64) -> (u32, u32) {
        let next = ((self.phase as u128 + ticks as u128) % self.period as u128) as u64;
        if self.cr1 & 0x60 != 0 {
            if next != 0 && next <= self.arr {
                (next as u32, self.cr1 & !0x10)
            } else {
                (((self.period - next) % self.period) as u32, self.cr1 | 0x10)
            }
        } else {
            ((self.arr - next) as u32, self.cr1)
        }
    }
}

fn timer_phase(tim: &Tim) -> Option<TimerPhase> {
    let mask = tim_width_mask(tim.bits32);
    TimerPhase::new(
        tim.cells.get(0),
        (tim.cells.get(0x24) & mask) as u64,
        (tim.cells.get(0x2C) & mask) as u64,
    )
}

fn tim_irq_armed(tim: &Tim) -> bool {
    tim.irq >= 0 && tim.cells.get(0) & 1 != 0 && tim.cells.get(0x0C) & TIM_EVENT_MASK != 0
}

struct SysTickDev {
    base: u32,
    size: u32,
    calib: u32,
    ctrl: u32,
    load: u32,
    val: u32,
    countflag: bool,
    irq_pending: bool,
}

struct DwtDev {
    base: u32,
    size: u32,
    ctrl: u32,
    cyccnt: u32,
    cells: Cells,
}

/// Boot-critical STM32F4 register blocks. SPI, I2C, and ADC handshakes live
/// in `handshake`. USB enumeration lives in `usb_otg` when a board attaches
/// `usb_cdc`; a bare OTG window keeps the core-reset handshake below.
///
/// `key_stage` is the FLASH KEYR sequence. `idcode` is DBGMCU.IDCODE.
struct F4Block {
    base: u32,
    size: u32,
    kind: u32,
    cells: std::collections::BTreeMap<u32, u32>,
    key_stage: u8,
    idcode: u32,
    pending_erase: Option<(u32, u32)>,
    /// 0: F4 KEYR+0x04/CR+0x10/LOCK31, 1: F1/F0/F3 LOCK7, 2: L4/WB/WL KEYR+0x08/CR+0x14.
    flash_layout: u32,
    flash_bank_base: u32,
    flash_bank_size: u32,
}

/// Sticky register file for an unmodeled window (`stm32_mmio`).
///
/// Writes read back. Reads stay unmodeled until the poll satisfier stores
/// a value, which is the Python ``RegFile`` contract for DAC and the F1
/// flash controller. The 64-word ``Cells`` map is too small for a 1 KiB
/// window, so this one is sparse.
struct Sticky {
    base: u32,
    size: u32,
    cells: std::collections::BTreeMap<u32, u32>,
    modeled: std::collections::BTreeSet<u32>,
}

/// Behavioral role of an MMIO address owned by the machine's native device models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioRegRole {
    /// No native device in `Engine` owns this address (unmodeled, external, or inferred).
    Unowned,
    /// Internal hardware control, configuration, descriptor, or packet-memory state
    /// owned by a native device model. Must never be overwritten by raw MMIO streams.
    HardwareState,
    /// Hardware status register owned by a native device model.
    HardwareStatus,
    /// External data input register of a native device whose input is not delivered
    /// through a structured packet, byte-queue, or DMA channel.
    ExternalData,
    /// External peripheral status register (e.g. SPI/I2C/ADC/UART/RNG SR) that may
    /// carry external bus state or fuzzable status bits.
    ExternalStatus,
}

enum Dev {
    Usart(Usart),
    Gpio(Gpio),
    Rcc(Rcc),
    Adc(Adc),
    Dma(Dma),
    Tim(Tim),
    SysTick(SysTickDev),
    Dwt(DwtDev),
    Sticky(Sticky),
    Exti(Exti),
    F4(F4Block),
    Bus(Handshake),
    Usb(UsbOtg),
    UsbFs(UsbFs),
    K64(K64Block),
    Clock(ClockBlock),
    Hsem(Hsem),
    Rng(Rng),
}

impl Dev {
    fn base_size(&self) -> (u32, u32) {
        match self {
            Dev::Usart(d) => (d.base, d.size),
            Dev::Gpio(d) => (d.base, d.size),
            Dev::Rcc(d) => (d.base, d.size),
            Dev::Adc(d) => (d.base, d.size),
            Dev::Dma(d) => (d.base, d.size),
            Dev::Tim(d) => (d.base, d.size),
            Dev::SysTick(d) => (d.base, d.size),
            Dev::Dwt(d) => (d.base, d.size),
            Dev::Sticky(d) => (d.base, d.size),
            Dev::Exti(d) => (d.base, d.size),
            Dev::F4(d) => (d.base, d.size),
            Dev::Bus(d) => (d.base, d.size),
            Dev::Usb(d) => (d.base(), d.size()),
            Dev::UsbFs(d) => (d.base(), d.size()),
            Dev::K64(d) => d.base_size(),
            Dev::Clock(d) => d.base_size(),
            Dev::Hsem(d) => (d.base, d.size),
            Dev::Rng(d) => (d.base, d.size),
        }
    }
}

pub const F4_PWR: u32 = 1;
pub const F4_FLASH: u32 = 2;
pub const F4_SYSCFG: u32 = 3;
pub const F4_IWDG: u32 = 4;
pub const F4_WWDG: u32 = 5;
pub const F4_RTC: u32 = 6;
pub const F4_CRC: u32 = 7;
pub const F4_DMA: u32 = 8;
pub const F4_OTG: u32 = 9;
pub const F4_DBGMCU: u32 = 10;

/// Sentinel cell that carries FLASH KEYR stage through a snapshot.
const F4_KEY_STAGE: u32 = 0xFFFF_FFF0;
const COUNTER_POLL_THRESHOLD: u32 = 8;

fn flash_lock_bits(layout: u32) -> (u32, u32) {
    match layout {
        1 => (0x10, 7),
        2 => (0x14, 31),
        _ => (0x10, 31),
    }
}

fn flash_key_off(layout: u32) -> u32 {
    if layout == 2 {
        0x08
    } else {
        0x04
    }
}

fn flash_sr_off(layout: u32) -> u32 {
    if layout == 2 {
        0x10
    } else {
        0x0C
    }
}

/// F1 `FLASH_SR.EOP` is bit 5. F4 and L4 keep `EOP` at bit 0.
fn flash_eop_mask(layout: u32) -> u32 {
    if layout == 1 {
        1 << 5
    } else {
        1
    }
}

/// F1 `FLASH_SR.BSY` is bit 0. F4 and L4 keep `BSY` at bit 16.
fn flash_bsy_mask(layout: u32) -> u32 {
    if layout == 1 {
        1
    } else {
        1 << 16
    }
}

fn flash_complete_status(layout: u32, status: u32) -> u32 {
    (status | flash_eop_mask(layout)) & !flash_bsy_mask(layout)
}

fn flash_cr_off(layout: u32) -> u32 {
    if layout == 2 {
        0x14
    } else {
        0x10
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpuState {
    pub fpca: u32,
    pub fpccr: u32,
    pub fpcar: u32,
    pub fpdscr: u32,
    pub cpacr: u32,
}

pub use super::handshake::BusSnap;

struct TimClock {
    index: usize,
    acc: u64,
    cnt: u32,
    sr: u32,
    cr1: u32,
}

struct UartClock {
    index: usize,
    phase: u32,
    txe: bool,
    tc: bool,
    txe_line: bool,
    tc_line: bool,
    quiet: bool,
    armed: bool,
    edge: bool,
    owed_steps: u32,
    owed_cycles: u32,
}

struct AdcClock {
    elapsed: u32,
    index: usize,
    sr: u32,
    dr: u32,
    seq_index: u32,
    armed: bool,
    irq_line: bool,
    sequence: Vec<u8>,
    saved_sequence: bool,
}

struct ClockSnap {
    acc: u64,
    usb_frac: u64,
    tims: Vec<TimClock>,
    systick: Vec<(u32, u32, bool, bool)>,
    dwt: Vec<u32>,
    uart: Vec<UartClock>,
    adc: Vec<AdcClock>,
    pending_ids: [u8; 256],
    pending_len: u16,
    pending_count: u32,
    systick_nvic: bool,
}

impl ClockSnap {
    fn empty() -> Self {
        Self {
            acc: 0,
            usb_frac: 0,
            tims: Vec::new(),
            systick: Vec::new(),
            dwt: Vec::new(),
            uart: Vec::new(),
            adc: Vec::new(),
            pending_ids: [0; 256],
            pending_len: 0,
            pending_count: 0,
            systick_nvic: false,
        }
    }
}

enum Effect {
    Done,
    Fallback,
    Uart(u32),
    Dma { index: usize, channel: u32, ccr: u32 },
}

enum ReturnAction {
    None,
    Taken,
    Branch,
    Fallback,
}

struct SoftPop {
    values: [u32; 15],
    mask: u16,
    /// Register written with `new_base` after the loads. `Some(13)` is a stack pop.
    writeback: Option<u8>,
    new_base: u32,
}

struct ReturnPeek {
    value: u32,
    pop: Option<SoftPop>,
}

/// Generic persistent MMIO extension owned by [`Engine`] for its entire lifetime.
///
/// Every execution backend routes MMIO through [`Engine::on_mmio_read`] and
/// [`Engine::on_mmio_write`], so all backends observe the same extension state
/// and snapshots capture/restore it automatically.
pub trait MmioExtension: Send {
    /// Called before built-in devices. Return `Some(val)` to answer the read directly.
    fn pre_read(&mut self, _addr: u32, _size: u32) -> Option<u32> {
        None
    }

    /// True while external input can replace peripheral reads.
    fn supplies_input(&self) -> bool {
        false
    }

    /// Read through the extension while preserving registers whose value is
    /// defined by the machine itself.
    fn pre_read_with_role(&mut self, addr: u32, size: u32, _role: MmioRegRole) -> Option<u32> {
        self.pre_read(addr, size)
    }

    /// Called after built-in devices. `has_native` is true when a built-in device
    /// answered `native_val`. Return `Some(val)` to override the read result.
    fn post_read(
        &mut self,
        _addr: u32,
        _size: u32,
        _has_native: bool,
        _role: MmioRegRole,
        _native_val: u32,
    ) -> Option<u32> {
        None
    }

    /// Called on every MMIO write. Return `true` if the extension fully handled
    /// the write and built-in devices should be skipped.
    fn on_write(&mut self, _addr: u32, _size: u32, _val: u32) -> bool {
        false
    }

    /// Capture an immutable snapshot of mutable extension state.
    fn capture_snapshot(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        None
    }

    /// Restore mutable extension state from a snapshot returned by `capture_snapshot`.
    fn restore_snapshot(&mut self, _snap: &(dyn Any + Send + Sync)) -> Result<(), String> {
        Ok(())
    }

    /// Reset transient per-run cursors or counters at the start of an execution.
    fn begin_run(&mut self) {}

    /// Number of periodic interrupt sources the extension drives from the
    /// engine clock.
    fn timer_count(&self) -> usize {
        0
    }

    /// External interrupt raised by timer `index` and the cycles until it fires.
    fn timer(&self, _index: usize) -> (u16, u32) {
        (0, u32::MAX)
    }

    /// Advance timer `index` by `cycles`. True when it fired.
    fn advance_timer(&mut self, _index: usize, _cycles: u32) -> bool {
        false
    }

    /// Remember timer state so a discarded clock step can be undone.
    fn save_timers(&mut self) {}

    fn restore_timers(&mut self) {}

    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}
pub struct Engine {
    pub cbs: Cbs,
    uc: u64,
    mem_read: u64,
    mem_write: u64,
    reg_read: u64,
    reg_write: u64,
    hook_add: u64,
    emu_stop: u64,
    reg_sp: u32,
    reg_msp: u32,
    reg_psp: u32,
    reg_xpsr: u32,
    reg_primask: u32,
    reg_basepri: u32,
    reg_faultmask: u32,
    reg_pc: u32,
    gate: u64,
    step_gate: u64,
    reg_lr: u32,
    reg_control: u32,
    reg_r0: u32,
    pub armed: bool,
    pub shadow_live: bool,
    pub shadow_stale: bool,
    pub delegate: bool,
    /// When true, `on_block` returns immediately (used during single-instruction fallback steps).
    pub suppress_block_hook: bool,
    pub in_fast_block: bool,
    pub fast_blocks: u64,
    pub instructions: u64,
    pub retire_consumed: u64,
    pub retire_budget: u64,
    pub defer: bool,
    pub clock_hot: bool,
    pub uart_hot: bool,
    pub many_halts: bool,
    pub redirect_valid: bool,
    pub redirect_pc: u32,
    /// PC a hostless run must resume at after Unicorn drops a redirect.
    ///
    /// Python re-enters `uc_emu_start` from the redirect callback. A hostless
    /// campaign has no such callback, so the miss records the target here and
    /// `take_redirect_restart` hands it to the next `uc_emu_start`. Cleared by
    /// `arm_run` and by a landing that matches `redirect_pc`.
    redirect_restart: Option<u32>,
    block_rejoin: bool,
    virtual_us: bool,
    hold: bool,
    fpu: bool,
    cpi: u32,
    cfg_cpu_hz: u32,
    denom: u32,
    max_instructions: u64,
    in_handler: bool,
    pub reset_request: u32,
    fault: bool,
    it_end: u32,
    /// Address of the `IT` that opened the active span. Zero when none is tracked.
    it_start: u32,
    /// `IT` `firstcond` (xPSR condition code) for the active span.
    it_firstcond: u8,
    /// `IT` `mask` nibble for the active span.
    it_mask: u8,
    cycle_acc: u64,
    edge_prev: u32,
    pub cov: Option<*mut u8>,
    cov_mask: u32,
    cov_prev: u32,
    recent_len: u32,
    recent_pc: [u32; 8],
    recent_edge: [u32; 8],
    /// True when SysTick, a timer IRQ, or a UART TX/RX IRQ can wake the core.
    wake_armed: bool,
    halts: Vec<u32>,
    rx_ranges: Vec<(u32, u32)>,
    rams: Vec<Ram>,
    bitbands: Vec<BitWindow>,
    devs: Vec<Dev>,
    tim_index: Vec<usize>,
    adc_index: Vec<usize>,
    uart_index: Vec<usize>,
    systick_index: Option<usize>,
    dwt_index: Option<usize>,
    rcc_index: Option<usize>,
    usb_index: Vec<usize>,
    usb_frac: u64,
    /// Device indices whose clocks still have work on the next chunk.
    tim_live: Vec<usize>,
    adc_live: Vec<usize>,
    uart_live: Vec<usize>,
    /// Unicorn SP/MSP/PSP may have become unaligned since the last check.
    stacks_need_align: bool,
    cache: Vec<CacheEnt>,
    block_n: u32,
    block_pc: [u32; MAX_INSNS],
    in_it: bool,
    restoring: bool,
    prigroup: u32,
    vtor: u32,
    ccr: u32,
    scr: u32,
    shcsr: u32,
    cpuid: u32,
    fpca: bool,
    fpccr: u32,
    fpcar: u32,
    fpdscr: u32,
    cpacr: u32,
    nmi: bool,
    pendsv: bool,
    systick_nvic: bool,
    ext_pending_count: u32,
    ext_pending: [u8; 256],
    /// Compact list of IRQ numbers whose `ext_pending` bit is set.
    pending_ids: [u8; 256],
    pending_len: u16,
    ext_enabled: [u8; 256],
    ext_prio: [u8; 256],
    active: [u8; 272],
    shpr: [u8; 16],
    /// Scratch snapshot reused on the block/step rollback path.
    clock_snap: ClockSnap,
    clocks_saved: bool,
    trace_limit: usize,
    pub trace_total: u64,
    pub trace: std::collections::VecDeque<TraceItem>,
    uart_notify: bool,
    pending_uart_note: Option<u32>,
    idle_limit: u64,
    pub idle_quiet: u64,
    pub idle_tx_len: u32,
    idle_uart: Option<usize>,
    cov_unique: u64,
    idle_edges: u64,
    idle_check_edges: bool,
    /// Fuzz executions: once the input is drained, newly hit edges no longer
    /// reset the quiet counter, so an idle loop ends after `idle_limit`.
    idle_drain_strict: bool,
    drained_idle_limit: u64,
    pub idle_halted: bool,
    /// True when an external execution controller owns idle/boundary stopping.
    pub external_idle: bool,
    stepping: bool,
    /// Address at which the current `uc_emu_start` must stop so the
    /// instruction cap lands exactly. 0 when no partial block is pending.
    pub limit_until: u32,
    /// The partial block stopped before running; the next entry runs it up to
    /// `limit_until`.
    limit_armed: bool,
    /// The partial block is running; its entry already happened.
    limit_running: bool,
    limit_pcs: [u32; MAX_INSNS],
    limit_n: u32,
    /// Instructions in the whole block `limit_pcs` came from.
    limit_full_n: u32,
    /// Preserve block timing when boot execution pauses and resumes.
    pub continuous_blocks: bool,
    /// Instructions already clocked before the previous pause.
    block_continuation: Vec<u32>,
    /// The current instruction-limit slice was clocked when its block began.
    limit_preaccounted: bool,
    /// This stepped block contains a Thumb-2 PC pop, so it used to run the
    /// Python instruction hook. `irq_policy` samples those instructions.
    step_policy: bool,
    /// Set when a hostless yield armed the stepper, so every stepped
    /// instruction samples `irq_policy` the way Python's instruction hook does.
    step_sample: bool,
    /// Standalone boot. Yields stay in this process instead of the Python hook.
    pub hostless: bool,
    /// BKPT (Unicorn vector 7) stops the run. `run.halt_on_bkpt`.
    pub halt_bkpt: bool,
    /// Boot-only deterministic tight-loop detector (independent of chunk size).
    boot_loop_detect: bool,
    boot_loop_min_pc: u32,
    boot_loop_max_pc: u32,
    boot_loop_hits: u32,
    boot_loop_ignored_min: u32,
    boot_loop_ignored_max: u32,
    /// SVC immediates retired as NOP. Bit `n` of word `n/64`.
    svc_nop: [u64; 4],
    /// Why an interrupt hook or a halt address stopped the run. Empty otherwise.
    pub stop_detail: String,
    pub exc_entries: u64,
    pub exc_returns: u64,
    /// Hostless stops taken because an exception return unstacked an even or
    /// unmapped thread LR. The `pending_lr` path leaves this at zero.
    pub exc_return_stops: u64,
    /// Real thread LR saved while `bx lr` retires against the stacked return PC.
    pending_lr: Option<u32>,
    pub fault_text: String,
    mmio_log: Option<mmio_trace::MmioLog>,
    poll: poll::PollState,
    pub irq: IrqState,
    flash_base: u32,
    flash_size: u32,
    /// Flash ranges `(base, size)` that accept writes without a modeled controller.
    flash_storage: Vec<(u32, u32)>,
    pub flash_alias_sync_pending: bool,
    pub flash_pages_open: bool,
    pub flash_open_page: Option<u32>,
    flash_close_pending: bool,
    pub soft_reset_limit: u32,
    pub soft_resets_used: u32,
    soft_reset_pending: bool,
    flash_pending_erase: Option<(u32, u32)>,
    /// Counts every flash program attempt that opened a page and every erase
    /// request. Never restored, so a caller can tell whether flash may have
    /// changed since it last looked.
    pub flash_mutations: u64,
    flash_tlb_flush_pending: bool,
    ro_write_findings: Vec<RoWriteFinding>,
    ro_write_index: std::collections::BTreeMap<u32, usize>,
    mmio_ext: Option<Box<dyn MmioExtension>>,
    ext_timers_saved: bool,
    mem_write_note: Option<extern "C" fn(*mut c_void, u64, usize)>,
    counter_poll_addr: u32,
    counter_polls: u32,
    /// When false, `install_dirty` succeeds without adding the write hook.
    dirty_hook: bool,
    boundary: Option<BoundaryFn>,
    boundary_user: *mut c_void,
    /// Defer asynchronous SysTick NVIC preemption during early boot.
    systick_deferred: bool,
    /// Shared dependency-driven timer-loop tracker (identical across Unicorn and JIT).
    timer_loop_pcs: [u32; 16],
    timer_loop_len: u8,
    timer_loop_repeats: u32,
    timer_loop_saw_timer: bool,
    timer_loop_non_timer_mmio: bool,
    replay_active: bool,
    replay_mmio: Vec<(u32, u32)>,
    replay_mmio_cursor: usize,
    replay_irqs: Vec<(u64, u16, bool)>,
    replay_irq_cursor: usize,
    replay_divergence: Option<(u64, u32, u32)>,
    wall_deadline: Option<std::time::Instant>,
    wall_check_ticks: u32,
    pub wall_timed_out: bool,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            cbs: Cbs {
                slow: 0,
                mmio: 0,
                step: 0,
                uart: 0,
                redirect: 0,
                link: 0,
                policy: 0,
                irq_gate: 0,
                irq_note: 0,
                poll: 0,
                flush: 0,
                user: std::ptr::null_mut(),
            },
            uc: 0,
            mem_read: 0,
            mem_write: 0,
            reg_read: 0,
            reg_write: 0,
            hook_add: 0,
            emu_stop: 0,
            reg_sp: 0,
            reg_msp: 0,
            reg_psp: 0,
            reg_xpsr: 0,
            reg_primask: 0,
            reg_basepri: 0,
            reg_faultmask: 0,
            reg_pc: 0,
            gate: 0,
            step_gate: 0,
            reg_lr: 0,
            reg_control: 0,
            reg_r0: 0,
            armed: false,
            shadow_live: false,
            shadow_stale: false,
            delegate: false,
            suppress_block_hook: false,
            in_fast_block: false,
            fast_blocks: 0,
            instructions: 0,
            retire_consumed: 0,
            retire_budget: UNLIM,
            defer: false,
            clock_hot: false,
            uart_hot: false,
            many_halts: false,
            redirect_valid: false,
            redirect_pc: 0,
            redirect_restart: None,
            block_rejoin: true,
            virtual_us: false,
            hold: false,
            fpu: false,
            cpi: 1,
            cfg_cpu_hz: 1,
            denom: 1_000_000,
            max_instructions: 0,
            in_handler: false,
            reset_request: 0,
            fault: false,
            it_end: 0,
            it_start: 0,
            it_firstcond: 0,
            it_mask: 0,
            cycle_acc: 0,
            edge_prev: 0,
            cov: None,
            cov_mask: 0,
            cov_prev: 0,
            recent_len: 0,
            recent_pc: [0; 8],
            recent_edge: [0; 8],
            wake_armed: false,
            halts: Vec::new(),
            rx_ranges: Vec::new(),
            rams: Vec::new(),
            bitbands: Vec::new(),
            devs: Vec::new(),
            tim_index: Vec::new(),
            adc_index: Vec::new(),
            uart_index: Vec::new(),
            systick_index: None,
            dwt_index: None,
            rcc_index: None,
            usb_index: Vec::new(),
            usb_frac: 0,
            tim_live: Vec::new(),
            adc_live: Vec::new(),
            uart_live: Vec::new(),
            stacks_need_align: true,
            cache: (0..2048).map(|_| CacheEnt::empty()).collect(),
            block_n: 0,
            block_pc: [0; MAX_INSNS],
            in_it: false,
            restoring: false,
            prigroup: 0,
            vtor: 0,
            ccr: 1 << 9,
            scr: 0,
            shcsr: 0,
            cpuid: 0x410FC231,
            fpca: false,
            fpccr: 0,
            fpcar: 0,
            fpdscr: 0,
            cpacr: 0,
            nmi: false,
            pendsv: false,
            systick_nvic: false,
            ext_pending_count: 0,
            ext_pending: [0; 256],
            pending_ids: [0; 256],
            pending_len: 0,
            ext_enabled: [0; 256],
            ext_prio: [0; 256],
            active: [0; 272],
            shpr: [0; 16],
            clock_snap: ClockSnap::empty(),
            clocks_saved: false,
            trace_limit: 256,
            trace_total: 0,
            trace: std::collections::VecDeque::new(),
            uart_notify: false,
            pending_uart_note: None,
            idle_limit: 0,
            idle_quiet: 0,
            idle_tx_len: 0,
            idle_uart: None,
            cov_unique: 0,
            idle_edges: 0,
            idle_check_edges: false,
            boot_loop_detect: false,
            boot_loop_min_pc: 0,
            boot_loop_max_pc: 0,
            boot_loop_hits: 0,
            boot_loop_ignored_min: 0,
            boot_loop_ignored_max: 0,
            idle_drain_strict: false,
            drained_idle_limit: 0,
            idle_halted: false,
            external_idle: false,
            stepping: false,
            limit_until: 0,
            limit_armed: false,
            limit_running: false,
            limit_pcs: [0; MAX_INSNS],
            limit_n: 0,
            limit_full_n: 0,
            continuous_blocks: false,
            block_continuation: Vec::new(),
            limit_preaccounted: false,
            step_policy: false,
            step_sample: false,
            hostless: false,
            halt_bkpt: true,
            svc_nop: [0; 4],
            stop_detail: String::new(),
            exc_entries: 0,
            exc_returns: 0,
            exc_return_stops: 0,
            pending_lr: None,
            fault_text: String::new(),
            mmio_log: None,
            poll: poll::PollState::new(),
            irq: IrqState::new(),
            flash_base: 0,
            flash_size: 0,
            flash_alias_sync_pending: false,
            flash_storage: Vec::new(),
            flash_pages_open: false,
            flash_open_page: None,
            flash_close_pending: false,
            soft_reset_limit: 0,
            soft_resets_used: 0,
            soft_reset_pending: false,
            flash_pending_erase: None,
            flash_mutations: 0,
            flash_tlb_flush_pending: false,
            ro_write_findings: Vec::new(),
            ro_write_index: std::collections::BTreeMap::new(),
            mmio_ext: None,
            ext_timers_saved: false,
            mem_write_note: None,
            counter_poll_addr: 0,
            counter_polls: 0,
            dirty_hook: true,
            boundary: None,
            boundary_user: std::ptr::null_mut(),
            systick_deferred: false,
            timer_loop_pcs: [0; 16],
            timer_loop_len: 0,
            timer_loop_repeats: 0,
            timer_loop_saw_timer: false,
            timer_loop_non_timer_mmio: false,
            replay_active: false,
            replay_mmio: Vec::new(),
            replay_mmio_cursor: 0,
            replay_irqs: Vec::new(),
            replay_irq_cursor: 0,
            replay_divergence: None,
            wall_deadline: None,
            wall_check_ticks: 0,
            wall_timed_out: false,
        }
    }

    pub fn bind(&mut self, bind: &JigBind) {
        self.uc = bind.uc;
        self.mem_read = bind.mem_read;
        self.mem_write = bind.mem_write;
        self.reg_read = bind.reg_read;
        self.reg_write = bind.reg_write;
        self.hook_add = bind.hook_add;
        self.emu_stop = bind.emu_stop;
        self.reg_sp = bind.reg_sp;
        self.reg_msp = bind.reg_msp;
        self.reg_psp = bind.reg_psp;
        self.reg_xpsr = bind.reg_xpsr;
        self.reg_primask = bind.reg_primask;
        self.reg_basepri = bind.reg_basepri;
        self.reg_faultmask = bind.reg_faultmask;
        self.reg_pc = bind.reg_pc;
        self.gate = bind.gate;
        self.step_gate = bind.step_gate;
        self.reg_lr = bind.reg_lr;
        self.reg_control = bind.reg_control;
        self.reg_r0 = bind.reg_r0;
        self.stacks_need_align = true;
        self.invalidate_time_wait_cache();
    }

    pub fn configure(&mut self, cfg: &JigConfig) {
        self.block_rejoin = cfg.block_rejoin != 0;
        self.virtual_us = cfg.virtual_us != 0;
        self.hold = cfg.hold != 0;
        self.fpu = cfg.fpu != 0;
        self.cpi = cfg.cpi.max(1);
        self.cfg_cpu_hz = cfg.cpu_hz.max(1);
        self.denom = if cfg.denom == 0 { 1_000_000 } else { cfg.denom };
        self.max_instructions = cfg.max_instructions;
        self.trace_limit = cfg.trace_limit as usize;
        self.poll.enabled = cfg.poll_enabled != 0;
        // An unset threshold keeps the Python default. ``PollTracker``
        // also refuses a threshold below 2.
        self.poll.threshold = if cfg.poll_threshold < 2 { 8 } else { cfg.poll_threshold };
    }

    pub fn add_ram(&mut self, base: u32, size: u32) -> Option<usize> {
        if self.rams.len() >= 8 || size == 0 {
            return None;
        }
        let ngranules = ((size + GRANULE - 1) / GRANULE) as usize;
        self.rams.push(Ram {
            base,
            size,
            bits: vec![0; (ngranules + 7) / 8],
            baseline: 0,
        });
        Some(self.rams.len() - 1)
    }

    /// Registered RAM windows as `(base, size)` pairs, in registration order.
    pub fn ram_regions(&self) -> Vec<(u32, u32)> {
        self.rams.iter().map(|ram| (ram.base, ram.size)).collect()
    }

    /// Opt in or out of the `UC_HOOK_MEM_WRITE` dirty-tracking hook.
    ///
    /// The default is `true`, which keeps the existing restore path. Callers
    /// that rewrite RAM themselves can set this to `false` before
    /// `install_dirty`.
    pub fn set_install_dirty(&mut self, install: bool) {
        self.dirty_hook = install;
    }

    /// True when dirty-tracking hooks are installed. Default is true.
    pub fn install_dirty_enabled(&self) -> bool {
        self.dirty_hook
    }

    /// Capture poll, IRQ policy, cycle, USB fraction, handler, IT, counter-poll,
    /// and flash-page fields that peripheral snapshots leave out.
    pub fn snapshot_runtime_state(&self) -> EngineRuntimeSnap {
        let mut poll_sticky = Vec::with_capacity(self.poll.sticky.len());
        for (addr, value) in &self.poll.sticky {
            poll_sticky.push(JigCell {
                off: *addr,
                val: *value,
            });
        }
        let mut poll_runs = Vec::with_capacity(self.poll.runs.len());
        for ((pc, addr), run) in &self.poll.runs {
            poll_runs.push(JigPollRun {
                pc: *pc,
                addr: *addr,
                count: run.count,
                value: run.value,
            });
        }
        EngineRuntimeSnap {
            poll_enabled: self.poll.enabled,
            poll_threshold: self.poll.threshold,
            poll_sticky,
            poll_runs,
            irq: self.irq.clone(),
            cycle_acc: self.cycle_acc,
            usb_frac: self.usb_frac,
            in_handler: self.in_handler,
            it_end: self.it_end,
            counter_poll_addr: self.counter_poll_addr,
            counter_polls: self.counter_polls,
            flash_pages_open: self.flash_pages_open,
            flash_open_page: self.flash_open_page,
            block_continuation: self.block_continuation.clone(),
        }
    }

    /// Restore the fields captured by [`Engine::snapshot_runtime_state`].
    pub fn restore_runtime_state(&mut self, snap: &EngineRuntimeSnap) {
        self.poll.enabled = snap.poll_enabled;
        self.poll.threshold = snap.poll_threshold;
        self.poll_load(&snap.poll_sticky, &snap.poll_runs);
        self.irq = snap.irq.clone();
        self.cycle_acc = snap.cycle_acc;
        self.usb_frac = snap.usb_frac;
        self.in_handler = snap.in_handler;
        self.it_end = snap.it_end;
        self.counter_poll_addr = snap.counter_poll_addr;
        self.counter_polls = snap.counter_polls;
        self.flash_pages_open = snap.flash_pages_open;
        self.flash_open_page = snap.flash_open_page;
        self.block_continuation.clone_from(&snap.block_continuation);
    }

    /// Install or clear the idle/`WFI`/`WFE` boundary callback.
    ///
    /// `None` is the default and leaves run behavior unchanged.
    pub fn set_boundary_callback(&mut self, cb: Option<BoundaryFn>, user: *mut c_void) {
        self.boundary = cb;
        self.boundary_user = if cb.is_some() {
            user
        } else {
            std::ptr::null_mut()
        };
    }

    /// Register a bit-band alias. ``size`` is the alias span in bytes.
    /// Returns false when the window is not a legal Cortex-M alias.
    pub fn add_bitband(&mut self, base: u32, size: u32, target: u32) -> bool {
        if size == 0 || size % 32 != 0 {
            return false;
        }
        let span = size / 32;
        let alias_end = base as u64 + size as u64;
        let target_end = target as u64 + span as u64;
        if alias_end > 0x1_0000_0000 || target_end > 0x1_0000_0000 {
            return false;
        }
        // The alias must not overlap the bytes it rewrites, or a store
        // would recurse into itself.
        if !(alias_end <= target as u64 || target_end <= base as u64) {
            return false;
        }
        for win in &self.bitbands {
            let end = win.base as u64 + win.size as u64;
            if !(alias_end <= win.base as u64 || end <= base as u64) {
                return false;
            }
        }
        self.bitbands.push(BitWindow { base, size, target });
        true
    }

    pub fn add_usart(&mut self, info: &JigUsartInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Usart(Usart {
            base: info.base,
            size: info.size,
            data_off: info.data_off,
            rx_data_off: info.data_off,
            status_off: info.status_off,
            tx_empty: info.tx_empty,
            tx_complete: info.tx_complete,
            rx_ready: info.rx_ready,
            rx_irq: info.rx_irq,
            rx_level: info.rx_level != 0,
            cr1_off: info.cr1_off,
            txeie: info.txeie,
            tcie: info.tcie,
            tx_irq: info.tx_irq,
            tx_model: info.tx_model != 0,
            controls: Vec::new(),
            tx: Vec::new(),
            rx: Vec::new(),
            spi_rx: Vec::new(),
            spi_feed: None,
            spi_resp: None,
            spi_xfers: 0,
            dropped: 0,
            armed: false,
            phase: PHASE_IDLE,
            txe: true,
            tc: true,
            txe_line: false,
            tc_line: false,
            quiet: false,
            edge: false,
            linked: info.linked != 0,
            paced: info.paced != 0,
            owed_steps: 0,
            owed_cycles: 0,
            due_steps: 0,
            due_cycles: 0,
            rx_polls: 0,
            rx_reads: 0,
            rx_on: 0x2004,
            rx_ie: 0x20,
            gate_rx: false,
            sercom: false,
            i2c_intflag: 0,
            i2c_status: 0,
            i2c_addr: 0,
            i2c_data: 0,
            i2c_reading: false,
            ie_set_off: -1,
            ie_clear_off: -1,
            rtof: false,
            idle: false,
            idle_seen: false,
        }));
        self.uart_index.push(index);
        self.refresh_clock_live();
        index
    }

    /// Receiver-enable and RX-interrupt masks for a UART whose control word
    /// is not an STM32 `CR1`. `gate` holds RX edges until `rx_ie` is set.
    pub fn tune_usart_rx(&mut self, index: usize, rx_on: u32, rx_ie: u32, gate: bool) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get_mut(index) else {
            return false;
        };
        if rx_on != 0 {
            uart.rx_on = rx_on;
        }
        if rx_ie != 0 {
            uart.rx_ie = rx_ie;
        }
        uart.gate_rx = gate;
        self.refresh_uart_live();
        true
    }

    /// Separate RX data register. Omitted maps keep `data_off` for both directions.
    pub fn tune_usart_rx_data(&mut self, index: usize, rx_data_off: u32) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get_mut(index) else {
            return false;
        };
        uart.rx_data_off = rx_data_off;
        true
    }

    /// Interrupt-enable set/clear registers for a UART whose mask is not a
    /// plain R/W control word. `cr1_off` still names the readable mask.
    pub fn tune_usart_ie(&mut self, index: usize, set_off: i32, clear_off: i32) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get_mut(index) else {
            return false;
        };
        uart.ie_set_off = set_off;
        uart.ie_clear_off = clear_off;
        if uart.cr1_off >= 0 && !uart.controls.iter().any(|(off, _)| *off == uart.cr1_off as u32) {
            uart.controls.push((uart.cr1_off as u32, 0));
        }
        self.refresh_uart_live();
        true
    }

    /// Switch a USART window onto the SERCOM `CTRLA`/`INTFLAG`/`DATA` map.
    /// Existing STM32, Kinetis, and SAM3X layouts stay on the generic path.
    pub fn set_usart_sercom(&mut self, index: usize) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get_mut(index) else {
            return false;
        };
        uart.sercom = true;
        uart.rx_ie = 1 << 2;
        uart.gate_rx = true;
        if uart.cr1_off < 0 {
            uart.cr1_off = 0x14;
        }
        if !uart.controls.iter().any(|(off, _)| *off == 0x14) {
            uart.controls.push((0x14, 0));
        }
        self.refresh_uart_live();
        true
    }

    pub fn add_k64(&mut self, info: &K64Info) -> Option<usize> {
        let block = K64Block::new(info)?;
        let index = self.devs.len();
        self.devs.push(Dev::K64(block));
        Some(index)
    }

    pub fn add_clock(&mut self, info: &ClockInfo) -> Option<usize> {
        let block = ClockBlock::new(info)?;
        let index = self.devs.len();
        self.devs.push(Dev::Clock(block));
        Some(index)
    }

    pub fn add_gpio(&mut self, info: &JigGpioInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Gpio(Gpio {
            base: info.base,
            size: info.size,
            f4: info.kind == 1,
            level_set: info.level_set as u16,
            level_bits: info.level_bits as u16,
            cells: Cells::new(),
        }));
        index
    }

    pub fn add_rcc(&mut self, info: &JigRccInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Rcc(Rcc {
            base: info.base,
            size: info.size,
            kind: info.kind,
            hse: info.hse,
            hsi: info.hsi,
            cells: Cells::new(),
            extra: std::collections::BTreeMap::new(),
            sysclk: info.hsi.max(1),
            tim1: info.hsi.max(1),
            tim2: info.hsi.max(1),
        }));
        if self.rcc_index.is_none() {
            self.rcc_index = Some(index);
        }
        index
    }

    pub fn add_exti(&mut self, base: u32, size: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Exti(Exti {
            base,
            size,
            cells: Cells::new(),
            extra: std::collections::BTreeMap::new(),
        }));
        Some(index)
    }

    pub fn add_f4(&mut self, kind: u32, base: u32, size: u32, idcode: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() || !(F4_PWR..=F4_DBGMCU).contains(&kind) {
            return None;
        }
        let mut block = F4Block {
            base,
            size,
            kind,
            cells: std::collections::BTreeMap::new(),
            key_stage: 0,
            idcode,
            pending_erase: None,
            flash_layout: 0,
            flash_bank_base: self.flash_base,
            flash_bank_size: self.flash_size,
        };
        block.reset();
        let index = self.devs.len();
        self.devs.push(Dev::F4(block));
        Some(index)
    }

    /// Register the internal flash window so an unlocked flash controller with
    /// PG set can toggle write access and execute sector/mass erases.
    pub fn set_flash_window(&mut self, base: u32, size: u32) {
        self.flash_base = base;
        self.flash_size = size;
        self.flash_pages_open = false;
        self.flash_open_page = None;
        self.flash_close_pending = false;
        self.flash_pending_erase = None;
        for dev in &mut self.devs {
            if let Dev::F4(block) = dev {
                if block.kind == F4_FLASH {
                    block.flash_bank_base = base;
                    block.flash_bank_size = size;
                }
            }
        }
    }

    /// True when a deferred flash erase, lock/re-protect, or alias write must
    /// be synced by the host cleanly at a block/instruction boundary.
    #[inline]
    fn flash_host_sync_needed(&self) -> bool {
        self.flash_pending_erase.is_some()
            || self.flash_close_pending
            || self.flash_alias_sync_pending
            || self.flash_tlb_flush_pending
    }

    /// Boot-alias address for a main-flash location, when the bank sits at `0x08000000`.
    pub fn flash_alias_addr(&self, addr: u32) -> Option<u32> {
        if self.flash_base != 0x0800_0000 || !self.in_flash_window(u64::from(addr)) {
            return None;
        }
        Some(addr - self.flash_base)
    }

    /// True if address lies strictly inside the registered flash bank (never 0x0).
    pub fn in_flash_window(&self, addr: u64) -> bool {
        if self.flash_size == 0 {
            return false;
        }
        let start = u64::from(self.flash_base);
        let end = start + u64::from(self.flash_size);
        addr >= start && addr < end
    }

    /// Take a pending flash sector/mass erase (outside uc_emu_start) and clamp
    /// it to the registered flash window.
    pub fn take_flash_erase(&mut self) -> Option<(u32, u32)> {
        let (base, size) = self.flash_pending_erase.take()?;
        if self.flash_size == 0 || size == 0 {
            return None;
        }
        let flash_start = u64::from(self.flash_base);
        let flash_end = flash_start + u64::from(self.flash_size);
        let req_start = u64::from(base);
        let req_end = req_start.saturating_add(u64::from(size));
        let start = req_start.max(flash_start);
        let end = req_end.min(flash_end);
        if start >= end {
            return None;
        }
        Some((start as u32, (end - start) as u32))
    }

    pub fn set_flash_layout(&mut self, index: usize, layout: u32) {
        let bank_base = self.flash_base;
        let bank_size = self.flash_size;
        if let Some(Dev::F4(block)) = self.devs.get_mut(index) {
            if block.kind == F4_FLASH {
                block.flash_layout = layout;
                block.flash_bank_base = bank_base;
                block.flash_bank_size = bank_size;
                block.reset();
            }
        }
    }

    /// True when a flash controller is unlocked (LOCK == 0).
    pub fn flash_unlocked(&self) -> bool {
        if !self.flash_storage.is_empty() {
            return true;
        }
        self.devs.iter().any(|dev| {
            let Dev::F4(block) = dev else {
                return false;
            };
            if block.kind != F4_FLASH {
                return false;
            }
            let (cr_off, lock_bit) = flash_lock_bits(block.flash_layout);
            (block.word_value(cr_off) & (1 << lock_bit)) == 0
        })
    }

    /// True when a flash controller is unlocked (LOCK == 0) and PG == 1.
    /// Raise FLASH_SR.EOP after an erase or program completes. BSY stays clear.
    pub fn note_flash_eop(&mut self) {
        for dev in &mut self.devs {
            let Dev::F4(block) = dev else {
                continue;
            };
            if block.kind != F4_FLASH {
                continue;
            }
            let sr = flash_sr_off(block.flash_layout);
            let value = flash_complete_status(block.flash_layout, block.word_value(sr));
            block.cells.insert(sr, value);
        }
    }

    pub fn flash_programming_active(&self) -> bool {
        self.devs.iter().any(|dev| {
            let Dev::F4(block) = dev else {
                return false;
            };
            if block.kind != F4_FLASH {
                return false;
            }
            let (cr_off, lock_bit) = flash_lock_bits(block.flash_layout);
            let cr = block.word_value(cr_off);
            (cr & (1 << lock_bit)) == 0 && (cr & 1) != 0
        })
    }

    /// Declare flash ranges that the firmware uses as storage. Writes there
    /// are accepted without a modeled flash controller.
    pub fn set_flash_storage(&mut self, ranges: &[(u32, u32)]) {
        self.flash_storage = ranges
            .iter()
            .copied()
            .filter(|&(base, size)| size != 0 && self.in_flash_window(u64::from(base)))
            .collect();
    }

    pub fn flash_storage(&self) -> &[(u32, u32)] {
        &self.flash_storage
    }

    /// The registered flash bank as `(base, size)`.
    pub fn flash_window(&self) -> (u32, u32) {
        (self.flash_base, self.flash_size)
    }

    /// True when a write to `addr` in flash may proceed.
    pub fn flash_write_allowed(&self, addr: u64) -> bool {
        if !self.in_flash_window(addr) {
            return false;
        }
        self.flash_storage
            .iter()
            .any(|&(base, size)| addr >= u64::from(base) && addr < u64::from(base) + u64::from(size))
            || self.flash_programming_active()
    }

    /// True when a flash controller peripheral is attached to this engine.
    pub fn has_flash_controller(&self) -> bool {
        self.devs.iter().any(|dev| matches!(dev, Dev::F4(block) if block.kind == F4_FLASH))
    }

    /// Latch the flash controller's programming-sequence error flag after a
    /// rejected write to read-only flash memory while programming is disabled.
    pub fn record_flash_ro_write_error(&mut self) {
        for dev in &mut self.devs {
            let Dev::F4(block) = dev else {
                continue;
            };
            if block.kind != F4_FLASH {
                continue;
            }
            let sr = flash_sr_off(block.flash_layout);
            let err_bit = if block.flash_layout == 1 { 1u32 << 2 } else { 1u32 << 7 };
            let next = (block.word_value(sr) | err_bit) & !flash_bsy_mask(block.flash_layout);
            block.cells.insert(sr, next);
        }
    }

    /// Record a discarded read-only write finding, deduplicated by instruction
    /// address (`pc`) with no artificial cap.
    pub fn record_ro_write_finding(&mut self, pc: u32, addr: u32, size: u8, value: u32) {
        let null_deref = addr < 0x1000;
        if let Some(&idx) = self.ro_write_index.get(&pc) {
            let entry = &mut self.ro_write_findings[idx];
            entry.count = entry.count.saturating_add(1);
            if null_deref {
                entry.null_deref = true;
            }
            return;
        }
        let idx = self.ro_write_findings.len();
        self.ro_write_index.insert(pc, idx);
        self.ro_write_findings.push(RoWriteFinding {
            pc,
            addr,
            size,
            value,
            null_deref,
            count: 1,
        });
    }

    pub fn ro_write_findings(&self) -> &[RoWriteFinding] {
        &self.ro_write_findings
    }


    pub fn clear_ro_write_findings(&mut self) {
        self.ro_write_findings.clear();
        self.ro_write_index.clear();
    }

    /// If flash pages were opened for PG writes and the flash controller is now
    /// re-locked, stop uc_emu_start so the host can re-protect only those pages.
    pub fn request_flash_protect_sync(&mut self) {
        if self.flash_pages_open && !self.flash_unlocked() {
            // Defer the stop until the next block boundary so Unicorn never
            // exits mid-TB with PC still at the TB start (which would re-run
            // earlier instructions in the TB such as stack pushes).
            self.flash_close_pending = true;
        }
        if self.flash_programming_active() {
            self.flash_tlb_flush_pending = true;
        }
    }

    /// True when the virtual TLB should be flushed so unlocked flash writes
    /// bypass any cached read-only write sink entry.
    pub fn take_flash_tlb_flush(&mut self) -> bool {
        std::mem::take(&mut self.flash_tlb_flush_pending)
    }

    /// True when open flash pages should be re-protected back to RX.
    pub fn take_flash_close(&mut self) -> bool {
        if self.flash_close_pending || (self.flash_pages_open && !self.flash_unlocked()) {
            self.flash_close_pending = false;
            self.flash_pages_open = false;
            return true;
        }
        false
    }

    /// True when AIRCR.SYSRESETREQ triggered a soft reset that the host should
    /// execute while preserving flash contents.
    pub fn take_soft_reset(&mut self) -> bool {
        if self.soft_reset_pending {
            self.soft_reset_pending = false;
            return true;
        }
        false
    }

    /// Clear transient CPU execution state for a Cortex-M soft reset.
    pub fn reset_soft_cpu_state(&mut self) {
        self.reset_request = 0;
        self.pending_lr = None;
        self.clear_it_block();
        self.in_handler = false;
        self.fault = false;
        self.fault_text.clear();
        self.stop_detail.clear();
        self.idle_halted = false;
        self.defer = false;
        self.disarm_step();
        self.flash_pending_erase = None;
        self.flash_open_page = None;
        self.flash_close_pending = false;
        self.stacks_need_align = true;
    }

    /// Set RCC_CSR.SFTRSTF (bit 28) on all RCC instances after a Cortex-M SYSRESETREQ.
    pub fn mark_rcc_soft_reset(&mut self) {
        for dev in &mut self.devs {
            if let Dev::Rcc(rcc) = dev {
                let csr_off = rcc.csr_off();
                let cur = rcc.word_value(csr_off);
                rcc.set_word(csr_off, cur | (1 << 28));
            }
        }
    }

    /// True when device index is an STM32F4 RTC (backup domain, preserved across SYSRESETREQ).
    pub fn is_backup_domain_device(&self, index: u32) -> bool {
        matches!(self.devs.get(index as usize), Some(Dev::F4(dev)) if dev.kind == F4_RTC)
    }

    /// Returns `(receiver_on, rx_irq_enabled, rx_status_polls)` for a UART.
    ///
    /// The masks are the STM32 `UE|RE` and `RXNEIE` bits unless
    /// [`Engine::tune_usart_rx`] replaced them.
    pub fn usart_rx_active(&self, index: u32) -> (bool, bool, u32) {
        match self.devs.get(index as usize) {
            Some(Dev::Usart(uart)) => {
                if uart.sercom {
                    // SPI master and I2C master INTFLAG polls are not UART RX activity.
                    if uart.sercom_spi_master() || uart.sercom_i2c_master() {
                        return (false, false, 0);
                    }
                    let ctrlb = uart.ctrl_word(0x04);
                    let inten = uart.cr1();
                    let receiver = ctrlb & (1 << 17) != 0;
                    let rx_irq = inten & (1 << 2) != 0;
                    return (receiver, rx_irq, uart.rx_polls);
                }
                let cr1 = uart.cr1();
                let receiver = uart.rx_on != 0 && cr1 & uart.rx_on == uart.rx_on;
                let rx_irq = (uart.rx_ie != 0 && cr1 & uart.rx_ie != 0)
                    || uart.rtoie()
                    || uart.dmar();
                (receiver, rx_irq, uart.rx_polls)
            }
            _ => (false, false, 0),
        }
    }

    /// UART data-register reads while the receiver is enabled.
    pub fn usart_rx_reads(&self, index: u32) -> u32 {
        match self.devs.get(index as usize) {
            Some(Dev::Usart(uart)) => {
                if uart.sercom && (uart.sercom_spi_master() || uart.sercom_i2c_master()) {
                    0
                } else {
                    uart.rx_reads
                }
            }
            _ => 0,
        }
    }

    /// Record SVC immediates the hostless path retires without entering the handler.
    pub fn set_svc_nop(&mut self, imms: &[u32]) {
        self.svc_nop = [0; 4];
        for imm in imms {
            if *imm < 256 {
                self.svc_nop[(*imm / 64) as usize] |= 1u64 << (*imm % 64);
            }
        }
    }

    fn svc_nopped(&self, imm: u32) -> bool {
        imm < 256 && self.svc_nop[(imm / 64) as usize] & (1u64 << (imm % 64)) != 0
    }

    fn thread_mode(&self) -> bool {
        let ipsr = self.r32(self.reg_xpsr).unwrap_or(0) & 0x1FF;
        ipsr == 0 && !self.in_handler
    }



    /// Architectural FPU reset. `configure` owns the `fpu` flag; this owns the
    /// registers a hostless Cortex-M4F stacks.
    pub fn reset_fpu(&mut self, enabled: bool) {
        self.fpca = false;
        self.fpcar = 0;
        self.fpdscr = 0;
        self.cpacr = 0;
        self.fpccr = if enabled { 0xC000_0000 } else { 0 };
    }

    pub fn store_fpu(&self) -> FpuState {
        FpuState {
            fpca: u32::from(self.fpca),
            fpccr: self.fpccr,
            fpcar: self.fpcar,
            fpdscr: self.fpdscr,
            cpacr: self.cpacr,
        }
    }

    pub fn load_fpu(&mut self, state: &FpuState) {
        self.fpca = state.fpca != 0;
        self.fpccr = state.fpccr;
        self.fpcar = state.fpcar;
        self.fpdscr = state.fpdscr;
        self.cpacr = state.cpacr;
    }

    pub fn sysclk(&self) -> u32 {
        self.cpu_hz()
    }

    fn set_f4_cells(&mut self, index: u32, cells: &[JigCell]) -> bool {
        let Some(Dev::F4(dev)) = self.devs.get_mut(index as usize) else {
            return false;
        };
        dev.cells.clear();
        dev.key_stage = 0;
        for cell in cells {
            if cell.off == F4_KEY_STAGE {
                dev.key_stage = cell.val as u8;
                continue;
            }
            let word = cell.off & !3;
            if word < dev.size {
                dev.cells.insert(word, cell.val);
            }
        }
        true
    }

    pub fn add_adc(&mut self, info: &JigAdcInfo, chans: &[u32]) -> usize {
        let index = self.devs.len();
        let mut channels = [0u16; 32];
        let mut channel_set = 0u32;
        for pair in chans {
            let channel = (pair >> 16) & 31;
            channels[channel as usize] = (pair & 0xFFF) as u16;
            channel_set |= 1 << channel;
        }
        self.devs.push(Dev::Adc(Adc {
            base: info.base,
            size: info.size,
            irq: info.irq,
            default_sample: info.default_sample & 0xFFF,
            channels,
            channel_set,
            cells: Cells::new(),
            sr: 0,
            dr: 0,
            jdr: [0; 4],
            sequence: Vec::new(),
            seq_index: 0,
            armed: false,
            irq_line: false,
            elapsed: 0,
        }));
        self.adc_index.push(index);
        self.refresh_clock_live();
        index
    }

    pub fn add_dma(&mut self, info: &JigDmaInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Dma(Dma {
            base: info.base,
            size: info.size,
            channels: info.channels.clamp(1, 7),
            irq_base: info.irq_base,
            cells: Cells::new(),
            busy: false,
        }));
        index
    }

    pub fn add_tim(&mut self, info: &JigTimInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Tim(Tim {
            base: info.base,
            size: info.size,
            irq: info.irq,
            bits32: info.bits32 != 0,
            apb2: info.apb2 != 0,
            rcc_index: info.rcc_index,
            cells: Cells::new(),
            acc: 0,
            ccr: [0; 4],
            extra: std::collections::BTreeMap::new(),
        }));
        self.tim_index.push(index);
        self.refresh_clock_live();
        index
    }

    pub fn add_systick(&mut self, info: &JigTickInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::SysTick(SysTickDev {
            base: info.base,
            size: info.size,
            calib: info.calib,
            ctrl: 0,
            load: 0,
            val: 0,
            countflag: false,
            irq_pending: false,
        }));
        if self.systick_index.is_none() {
            self.systick_index = Some(index);
        }
        index
    }

    pub fn add_dwt(&mut self, info: &JigTickInfo) -> usize {
        let index = self.devs.len();
        self.devs.push(Dev::Dwt(DwtDev {
            base: info.base,
            size: info.size,
            ctrl: 0,
            cyccnt: 0,
            cells: Cells::new(),
        }));
        if self.dwt_index.is_none() {
            self.dwt_index = Some(index);
        }
        index
    }

    pub fn add_spi(&mut self, base: u32, size: u32, miso: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Bus(Handshake::spi(base, size, miso)));
        Some(index)
    }

    pub fn add_i2c(&mut self, base: u32, size: u32, addresses: &[u32]) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Bus(Handshake::i2c(base, size, addresses)));
        Some(index)
    }

    /// Point a SPI or I2C handshake at the current testcase. `address` is the
    /// 7-bit I2C slave that owns the stream; SPI ignores it. Re-arming resets
    /// the cursor so a snapshot restore starts the next execution at byte 0.
    /// A USART window in SPI master mode uses the same feed.
    pub fn arm_bus_feed(
        &mut self,
        index: u32,
        bytes: &[u8],
        fallback: u8,
        address: Option<u32>,
    ) -> bool {
        match self.devs.get_mut(index as usize) {
            Some(Dev::Bus(bus)) => {
                bus.arm_feed(bytes, fallback, address);
                true
            }
            Some(Dev::Usart(uart)) => {
                match &mut uart.spi_feed {
                    Some(feed) => feed.arm(bytes, fallback),
                    None => {
                        let mut feed = SpiFeed::default();
                        feed.arm(bytes, fallback);
                        uart.spi_feed = Some(feed);
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// `(consumed, drained)` for a SPI or I2C device that can own a fuzz feed.
    pub fn bus_idle_view(&self, index: u32) -> Option<(u32, bool)> {
        match self.devs.get(index as usize) {
            Some(Dev::Bus(bus)) => bus.idle_view(),
            Some(Dev::Usart(uart)) => uart.spi_feed.as_ref().map(SpiFeed::idle_view),
            _ => None,
        }
    }

    /// Attach a generic SPI register/state responder to a SPI handshake or a
    /// USART window that can run as a SPI master.
    pub fn set_spi_responder(&mut self, index: u32, spec: SpiResponderSpec) -> bool {
        match self.devs.get_mut(index as usize) {
            Some(Dev::Bus(bus)) => bus.set_spi_responder(spec),
            Some(Dev::Usart(uart)) => {
                uart.spi_resp = Some(Box::new(SpiResponder::new(spec)));
                uart.stash_spi_resp();
                true
            }
            _ => false,
        }
    }

    pub fn spi_resp_pack(&self, index: u32) -> Vec<u8> {
        match self.devs.get(index as usize) {
            Some(Dev::Bus(bus)) => bus.spi_resp_pack(),
            Some(Dev::Usart(uart)) => uart
                .spi_resp
                .as_ref()
                .map(|resp| resp.pack())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub fn spi_resp_unpack(&mut self, index: u32, bytes: &[u8]) -> bool {
        match self.devs.get_mut(index as usize) {
            Some(Dev::Bus(bus)) => bus.spi_resp_unpack(bytes),
            Some(Dev::Usart(uart)) => {
                let ok = match uart.spi_resp.as_mut() {
                    Some(resp) if bytes.is_empty() => {
                        resp.reset();
                        true
                    }
                    Some(resp) => resp.unpack(bytes),
                    None => bytes.is_empty(),
                };
                if ok {
                    uart.stash_spi_resp();
                }
                ok
            }
            _ => false,
        }
    }

    /// Completed SPI transfers on a handshake or a USART SPI master window.
    pub fn spi_xfers(&self, index: u32) -> u32 {
        match self.devs.get(index as usize) {
            Some(Dev::Bus(bus)) => bus.spi_xfers(),
            Some(Dev::Usart(uart)) if uart.sercom_spi_master() || uart.spi_xfers > 0 => uart.spi_xfers,
            _ => 0,
        }
    }

    /// Probe-only: acknowledge every nonzero 7-bit address on this I2C bus.
    pub fn set_i2c_ack_all(&mut self, index: u32, enable: bool) {
        if let Some(Dev::Bus(bus)) = self.devs.get_mut(index as usize) {
            bus.set_i2c_ack_all(enable);
        }
    }

    /// `(xfers, seen_addrs)` for an I2C handshake. Other devices return zeros.
    pub fn i2c_activity(&self, index: u32) -> (u32, u128) {
        match self.devs.get(index as usize) {
            Some(Dev::Bus(bus)) => bus.i2c_activity().unwrap_or((0, 0)),
            _ => (0, 0),
        }
    }

    pub fn add_adc_f4(&mut self, base: u32, size: u32, default_sample: u32, channels: &[(u32, u32)]) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Bus(Handshake::adc(base, size, default_sample, channels)));
        Some(index)
    }

    /// Full DWC2 FS device plus a CDC ACM host. `irq` is the NVIC line the
    /// core asserts. `connect_after_us` is the attach debounce in emulated
    /// microseconds.
    pub fn add_usb(&mut self, base: u32, size: u32, irq: i32, connect_after_us: u64) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Usb(UsbOtg::new(base, size, irq, connect_after_us)));
        self.usb_index.push(index);
        self.refresh_clock_live();
        Some(index)
    }

    /// STM32 USB FS device plus PMA. The claimed window covers both the
    /// register file and the adjacent packet-memory aperture.
    pub fn add_usb_fs(
        &mut self,
        base: u32,
        size: u32,
        irq: i32,
        packed: bool,
        connect_after_us: u64,
    ) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs
            .push(Dev::UsbFs(UsbFs::new(base, size, irq, packed, connect_after_us)));
        self.usb_index.push(index);
        self.refresh_clock_live();
        Some(index)
    }

    /// Apply optional USB FS OUT routing and EP0 injection. No-op on OTG.
    pub fn usb_fs_configure(&mut self, index: usize, out_ep: Option<u8>, mux: bool, ep0: bool) {
        let Some(slot) = self.usb_slot(index) else {
            return;
        };
        if let Some(Dev::UsbFs(usb)) = self.devs.get_mut(slot) {
            usb.configure(out_ep, mux, ep0);
        }
    }

    fn usb_slot(&self, index: usize) -> Option<usize> {
        self.usb_index.get(index).copied()
    }

    pub fn usb_touched(&self, index: usize) -> bool {
        let Some(slot) = self.usb_slot(index) else {
            return false;
        };
        match self.devs.get(slot) {
            Some(Dev::Usb(usb)) => usb.touched(),
            Some(Dev::UsbFs(usb)) => usb.touched(),
            _ => false,
        }
    }

    pub fn usb_count(&self) -> usize {
        self.usb_index.len()
    }

    pub fn usb_has_out_ep(&self, index: usize) -> bool {
        let Some(slot) = self.usb_slot(index) else {
            return false;
        };
        match self.devs.get(slot) {
            Some(Dev::UsbFs(usb)) => usb.out_endpoints().next().is_some(),
            Some(Dev::Usb(usb)) => usb.ready(),
            _ => false,
        }
    }

    /// Classify an MMIO address by its native hardware device ownership in `Engine`.
    /// Generic sticky fallback regions (`Dev::Sticky`) return `MmioRegRole::Unowned`
    /// so higher-level inference can classify their registers.
    pub fn classify_mmio(&self, addr: u32) -> MmioRegRole {
        if (0xE000_E000..0xE000_F000).contains(&addr) {
            return MmioRegRole::HardwareState;
        }
        let Some(index) = self.find_dev(addr) else {
            return MmioRegRole::Unowned;
        };
        match &self.devs[index] {
            Dev::Sticky(_) => MmioRegRole::Unowned,
            Dev::UsbFs(u) => {
                let off = addr.wrapping_sub(u.base()) & !3;
                if off == 0x44 {
                    MmioRegRole::HardwareStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Usb(u) => {
                let off = addr.wrapping_sub(u.base()) & !3;
                if off == 0x14 || off == 0x818 {
                    MmioRegRole::HardwareStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Dma(d) => {
                let off = addr.wrapping_sub(d.base) & !3;
                if off == 0x00 {
                    MmioRegRole::HardwareStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Usart(u) => {
                let off = addr.wrapping_sub(u.base) & !3;
                if off == u.status_off {
                    MmioRegRole::ExternalStatus
                } else if off == u.rx_data_off {
                    MmioRegRole::ExternalData
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Gpio(g) => {
                let idr_off = if g.f4 { 0x10 } else { 0x08 };
                if (addr.wrapping_sub(g.base) & !3) == idr_off {
                    if g.level_set != 0 {
                        MmioRegRole::ExternalData
                    } else {
                        MmioRegRole::Unowned
                    }
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Adc(a) => {
                let off = addr.wrapping_sub(a.base) & !3;
                if off == 0x4C || (0x3C..=0x48).contains(&off) {
                    MmioRegRole::ExternalData
                } else if off == 0x00 {
                    MmioRegRole::ExternalStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Rng(r) => {
                let off = addr.wrapping_sub(r.base) & !3;
                if off == 0x08 {
                    MmioRegRole::ExternalData
                } else if off == 0x04 {
                    MmioRegRole::ExternalStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Bus(b) => b.classify_offset(addr.wrapping_sub(b.base)),
            Dev::K64(k) => k.classify_offset(addr.wrapping_sub(k.base_size().0)),
            Dev::F4(f) => {
                let off = addr.wrapping_sub(f.base) & !3;
                match f.kind {
                    F4_RTC if matches!(off, 0x00 | 0x04 | 0x28) => MmioRegRole::ExternalData,
                    F4_DMA if matches!(off, 0x00 | 0x04) => MmioRegRole::HardwareStatus,
                    F4_OTG => match off {
                        0x10 => MmioRegRole::HardwareState,
                        0x14 | 0x818 => MmioRegRole::HardwareStatus,
                        0x1C | 0x20 => MmioRegRole::ExternalData,
                        o if o >= 0x1000 => MmioRegRole::ExternalData,
                        _ => MmioRegRole::Unowned,
                    },
                    _ => MmioRegRole::HardwareState,
                }
            }
            Dev::Exti(e) => {
                // The pending register records events arriving on external pins.
                // Masks and edge selection remain configuration written by firmware.
                if (addr.wrapping_sub(e.base) & !3) == 0x14 {
                    MmioRegRole::ExternalStatus
                } else {
                    MmioRegRole::HardwareState
                }
            }
            Dev::Rcc(_)
            | Dev::Tim(_)
            | Dev::SysTick(_)
            | Dev::Dwt(_)
            | Dev::Clock(_)
            | Dev::Hsem(_) => MmioRegRole::HardwareState,
        }
    }

    /// Notify a native DMA controller that `transferred` bytes of peripheral-to-memory
    /// data have been placed in the channel's RAM buffer. Updates hardware CNDTR/ISR
    /// flags and pends that channel's NVIC IRQ if TCIE is enabled.
    /// Returns `true` if a native DMA channel owned `reg_addr`.
    pub fn dma_notify_p2m(&mut self, reg_addr: u32, transferred: u32) -> bool {
        let Some(index) = self.find_dev(reg_addr) else {
            return false;
        };
        let irq_to_pend = {
            let Dev::Dma(dma) = &mut self.devs[index] else {
                return false;
            };
            let word = reg_addr.wrapping_sub(dma.base) & !3;
            let Some((channel, _)) = dma.decode(word) else {
                return false;
            };
            let base = dma.channel_base(channel);
            let ccr = dma.cells.get(base);
            let cndtr = dma.cells.get(base + 4) & 0xFFFF;
            let circular = ccr & (1 << 5) != 0;
            if !circular && cndtr > 0 {
                let rem = cndtr.saturating_sub(transferred);
                dma.cells.set(base + 4, rem);
            }
            // Raise TCIF (bit 1) and GIF (bit 0) for this channel.
            dma.raise_flag(channel, 1);
            // Pend channel's real NVIC IRQ if TCIE (CCR bit 1) is enabled.
            if (ccr & (1 << 1)) != 0 {
                Some((dma.irq_base + channel - 1) as i32)
            } else {
                None
            }
        };
        if let Some(irq) = irq_to_pend {
            self.pend_irq(irq);
        }
        true
    }

    pub fn usb_cdc_ready(&self, index: usize) -> bool {
        let Some(slot) = self.usb_slot(index) else {
            return false;
        };
        match self.devs.get(slot) {
            Some(Dev::Usb(usb)) => usb.ready(),
            Some(Dev::UsbFs(usb)) => usb.ready(),
            _ => false,
        }
    }

    pub fn usb_cdc_push_out(&mut self, index: usize, bytes: &[u8]) -> bool {
        let Some(slot) = self.usb_slot(index) else {
            return false;
        };
        let ok = match self.devs.get_mut(slot) {
            Some(Dev::Usb(usb)) => usb.push_out(bytes),
            Some(Dev::UsbFs(usb)) => usb.push_out(bytes),
            _ => return false,
        };
        self.sync_usb_irq(slot);
        ok
    }

    pub fn usb_cdc_drain_in(&mut self, index: usize) -> Vec<u8> {
        let Some(slot) = self.usb_slot(index) else {
            return Vec::new();
        };
        match self.devs.get_mut(slot) {
            Some(Dev::Usb(usb)) => usb.drain_in(),
            Some(Dev::UsbFs(usb)) => usb.drain_in(),
            _ => Vec::new(),
        }
    }

    pub fn usb_dev_index(&self, index: usize) -> Option<usize> {
        self.usb_slot(index)
    }

    pub fn usb_cdc_idle_view(&self, index: usize) -> Option<(u32, bool)> {
        let slot = self.usb_slot(index)?;
        match self.devs.get(slot) {
            Some(Dev::Usb(usb)) => Some(usb.idle_view()),
            Some(Dev::UsbFs(usb)) => Some(usb.idle_view()),
            _ => None,
        }
    }

    pub fn usb_snap(&self, dev_index: u32) -> Option<UsbSnap> {
        match self.devs.get(dev_index as usize) {
            Some(Dev::Usb(usb)) => Some(usb.snapshot()),
            _ => None,
        }
    }

    pub fn usb_restore(&mut self, dev_index: u32, snap: &UsbSnap) -> bool {
        let Some(Dev::Usb(usb)) = self.devs.get_mut(dev_index as usize) else {
            return false;
        };
        usb.restore(snap);
        true
    }

    pub fn usb_fs_snap(&self, dev_index: u32) -> Option<UsbFsSnap> {
        match self.devs.get(dev_index as usize) {
            Some(Dev::UsbFs(usb)) => Some(usb.snapshot()),
            _ => None,
        }
    }

    pub fn usb_fs_restore(&mut self, dev_index: u32, snap: &UsbFsSnap) -> bool {
        let Some(Dev::UsbFs(usb)) = self.devs.get_mut(dev_index as usize) else {
            return false;
        };
        usb.restore(snap);
        true
    }

    fn sync_usb_irq(&mut self, slot: usize) {
        let irq = match self.devs.get(slot) {
            Some(Dev::Usb(usb)) if usb.irq_asserted() => usb.irq(),
            Some(Dev::UsbFs(usb)) if usb.irq_asserted() => usb.irq(),
            _ => return,
        };
        if (0..256).contains(&irq) {
            self.pend_irq(irq);
        }
    }

    fn usb_us(&mut self, cycles: u32) -> u64 {
        if cycles == 0 {
            return 0;
        }
        let hz = u64::from(self.cpu_hz().max(1));
        self.usb_frac = self.usb_frac.saturating_add(u64::from(cycles).saturating_mul(1_000_000));
        let us = self.usb_frac / hz;
        self.usb_frac %= hz;
        us
    }

    fn usb_chunk(&mut self, us: u64) {
        if self.usb_index.is_empty() {
            return;
        }
        for i in 0..self.usb_index.len() {
            let slot = self.usb_index[i];
            let live = match &self.devs[slot] {
                Dev::Usb(usb) => usb.clock_live(),
                Dev::UsbFs(usb) => usb.clock_live(),
                _ => false,
            };
            match &mut self.devs[slot] {
                Dev::Usb(usb) => {
                    if live {
                        usb.tick(us);
                    } else {
                        usb.advance_us(us);
                    }
                }
                Dev::UsbFs(usb) => {
                    if live {
                        usb.tick_with_handler(us, self.in_handler);
                    } else {
                        usb.advance_us(us);
                    }
                }
                _ => {}
            }
            if live {
                self.sync_usb_irq(slot);
            }
        }
    }

    pub fn load_spi(&mut self, index: u32, state: &JigSpiState) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get_mut(index as usize) else { return false };
        bus.load_spi(state)
    }

    pub fn store_spi(&self, index: u32, state: &mut JigSpiState) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get(index as usize) else { return false };
        let Some(stored) = bus.store_spi() else { return false };
        *state = stored;
        true
    }

    pub fn load_i2c(&mut self, index: u32, state: &JigI2cState) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get_mut(index as usize) else { return false };
        bus.load_i2c(state)
    }

    pub fn store_i2c(&self, index: u32, state: &mut JigI2cState) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get(index as usize) else { return false };
        let Some(stored) = bus.store_i2c() else { return false };
        *state = stored;
        true
    }

    pub fn load_adc_f4(&mut self, index: u32, state: &JigAdcF4State) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get_mut(index as usize) else { return false };
        bus.load_adc(state)
    }

    pub fn store_adc_f4(&self, index: u32, state: &mut JigAdcF4State) -> bool {
        let Some(Dev::Bus(bus)) = self.devs.get(index as usize) else { return false };
        let Some(stored) = bus.store_adc() else { return false };
        *state = stored;
        true
    }

    pub fn capture_buses(&self) -> Vec<BusSnap> {
        self.devs.iter().enumerate().filter_map(|(index, dev)| match dev {
            Dev::Bus(bus) => Some(bus.snap(index as u32)),
            _ => None,
        }).collect()
    }

    pub fn restore_buses(&mut self, snaps: &[BusSnap]) -> bool {
        for snap in snaps {
            let Some(Dev::Bus(bus)) = self.devs.get_mut(snap.index() as usize) else { return false };
            if !bus.restore(snap) {
                return false;
            }
        }
        true
    }

    pub fn add_hsem(&mut self, base: u32, size: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Hsem(Hsem {
            base,
            size,
            cells: std::collections::BTreeMap::new(),
        }));
        Some(index)
    }

    pub fn add_rng(&mut self, base: u32, size: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Rng(Rng {
            base,
            size,
            cr: 0,
            state: 0xA5A5_5A5A,
        }));
        Some(index)
    }

    pub fn add_sticky(&mut self, base: u32, size: u32) -> Option<usize> {
        if size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let index = self.devs.len();
        self.devs.push(Dev::Sticky(Sticky {
            base,
            size,
            cells: std::collections::BTreeMap::new(),
            modeled: std::collections::BTreeSet::new(),
        }));
        Some(index)
    }

    pub fn sticky_modeled(&self, index: u32, dst: *mut u32, cap: u32) -> i32 {
        let Some(Dev::Sticky(dev)) = self.devs.get(index as usize) else { return -1 };
        if dst.is_null() {
            return dev.modeled.len() as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        for off in &dev.modeled {
            if n >= out.len() {
                break;
            }
            out[n] = *off;
            n += 1;
        }
        n as i32
    }

    pub fn sticky_set_modeled(&mut self, index: u32, offs: &[u32]) -> bool {
        let Some(Dev::Sticky(dev)) = self.devs.get_mut(index as usize) else { return false };
        dev.modeled.clear();
        for off in offs {
            let word = off & !3;
            if word < dev.size {
                dev.modeled.insert(word);
            }
        }
        true
    }

    pub fn poll_sticky_copy(&self, dst: *mut JigCell, cap: u32) -> i32 {
        if dst.is_null() {
            return self.poll.sticky.len() as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        for (addr, value) in &self.poll.sticky {
            if n >= out.len() {
                break;
            }
            out[n] = JigCell { off: *addr, val: *value };
            n += 1;
        }
        n as i32
    }

    pub fn poll_runs_copy(&self, dst: *mut JigPollRun, cap: u32) -> i32 {
        if dst.is_null() {
            return self.poll.runs.len() as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        for ((pc, addr), run) in &self.poll.runs {
            if n >= out.len() {
                break;
            }
            out[n] = JigPollRun { pc: *pc, addr: *addr, count: run.count, value: run.value };
            n += 1;
        }
        n as i32
    }

    pub fn poll_load(&mut self, sticky: &[JigCell], runs: &[JigPollRun]) {
        self.poll.sticky.clear();
        for cell in sticky {
            self.poll.sticky.insert(cell.off & !3, cell.val);
        }
        self.poll.runs.clear();
        for run in runs {
            if run.count == 0 {
                continue;
            }
            self.poll.runs.insert((run.pc & !1, run.addr & !3), poll::Run { count: run.count, value: run.value });
        }
    }

    pub fn install_block(&mut self, hook_type: i32) -> bool {
        self.hook(hook_type, on_block as *mut c_void, 1, 0)
    }

    pub fn install_span(&mut self, begin: u64, end: u64, read_type: i32, write_type: i32) -> bool {
        self.hook(read_type, on_read as *mut c_void, begin, end)
            && self.hook(write_type, on_write as *mut c_void, begin, end)
    }

    pub fn install_dirty(&mut self, base: u32, size: u32, write_type: i32) -> bool {
        if size == 0 {
            return false;
        }
        if !self.dirty_hook {
            return true;
        }
        self.hook(write_type, on_ram as *mut c_void, base as u64, base as u64 + size as u64 - 1)
    }

    fn hook(&self, kind: i32, cb: *mut c_void, begin: u64, end: u64) -> bool {
        if self.hook_add == 0 || self.uc == 0 {
            return false;
        }
        let add: super::HookAdd = unsafe { std::mem::transmute(self.hook_add) };
        let mut handle = 0u64;
        let status = unsafe {
            add(self.uc as *mut c_void, &mut handle, kind, cb, self as *const Engine as *mut c_void, begin, end)
        };
        status == 0
    }

    pub fn load_cpu(&mut self, cpu: &JigCpu) {
        self.instructions = cpu.instructions;
        self.cycle_acc = cpu.cycle_acc;
        self.edge_prev = cpu.edge_prev;
        self.cov_prev = cpu.cov_prev;
        self.use_insn_set(cpu.use_insn != 0);
        self.recent_len = cpu.recent_len.min(8);
        self.recent_pc = cpu.recent_pc;
        self.recent_edge = cpu.recent_edge;
        self.retire_budget = cpu.retire_budget;
        self.defer = cpu.defer != 0;
        self.clock_hot = cpu.clock_hot != 0;
        self.uart_hot = cpu.uart_hot != 0;
        self.in_handler = cpu.in_handler != 0;
        self.reset_request = cpu.reset_request;
        self.fault = cpu.fault != 0;
        self.pending_lr = None;
        self.it_end = cpu.it_end;
        self.it_start = 0;
        self.it_firstcond = 0;
        self.it_mask = 0;
    }

    pub fn set_uart_notify(&mut self, enabled: bool) {
        self.uart_notify = enabled;
    }

    pub fn set_halts(&mut self, halts: &[u32], many: bool) {
        self.many_halts = many;
        self.halts.clear();
        if !many {
            self.halts.extend_from_slice(halts);
        }
    }

    pub fn add_rx_range(&mut self, base: u32, end: u32) -> bool {
        if self.rx_ranges.len() >= 8 {
            return false;
        }
        self.rx_ranges.push((base, end));
        true
    }

    pub fn set_coverage(&mut self, ptr: u64, mask: u32, prev: u32) {
        self.cov = if ptr == 0 { None } else { Some(ptr as *mut u8) };
        self.cov_mask = mask;
        self.cov_prev = prev;
    }

    pub fn arm_run(&mut self) {
        self.arm_run_mode(false);
    }

    pub fn arm_run_mode(&mut self, preserve_clock: bool) {
        self.armed = true;
        self.instructions = 0;
        self.fast_blocks = 0;
        self.retire_consumed = 0;
        if !preserve_clock {
            self.recent_len = 0;
            self.edge_prev = 0;
            self.cov_prev = 0;
            self.reset_link_clocks();
            self.counter_polls = 0;
            self.counter_poll_addr = 0;
            self.boot_loop_min_pc = 0;
            self.boot_loop_max_pc = 0;
            self.boot_loop_hits = 0;
            self.boot_loop_ignored_min = 0;
            self.boot_loop_ignored_max = 0;
        }
        self.in_fast_block = false;
        self.block_n = 0;
        self.limit_preaccounted = false;
        self.shadow_stale = false;
        self.trace_total = 0;
        self.trace.clear();
        self.idle_halted = false;
        self.cov_unique = 0;
        self.idle_edges = 0;
        self.exc_entries = 0;
        self.exc_returns = 0;
        self.pending_lr = None;
        self.fault_text.clear();
        self.fault = false;
        self.stop_detail.clear();
        self.reset_request = 0;
        self.redirect_restart = None;
        self.disarm_step();
        self.stacks_need_align = true;
        self.refresh_clock_live();
    }

    pub fn set_boot_loop_detect(&mut self, enabled: bool) {
        self.boot_loop_detect = enabled;
        self.boot_loop_min_pc = 0;
        self.boot_loop_max_pc = 0;
        self.boot_loop_hits = 0;
        self.boot_loop_ignored_min = 0;
        self.boot_loop_ignored_max = 0;
    }

    pub fn ignore_tight_loop(&mut self, pc: u32) {
        let pc = pc & !1;
        let lo = if self.boot_loop_min_pc != 0 {
            self.boot_loop_min_pc.min(pc)
        } else {
            pc
        };
        let hi = if self.boot_loop_max_pc != 0 {
            self.boot_loop_max_pc.max(pc)
        } else {
            pc
        };
        self.boot_loop_ignored_min = lo;
        self.boot_loop_ignored_max = hi;
        self.boot_loop_hits = 0;
    }

    fn observe_tight_boot_loop(&mut self, pc: u32) -> bool {
        if !self.boot_loop_detect || self.in_handler {
            return false;
        }
        let pc = pc & !1;
        if self.boot_loop_hits == 0 {
            self.boot_loop_min_pc = pc;
            self.boot_loop_max_pc = pc;
            self.boot_loop_hits = 1;
            return false;
        }
        let new_min = self.boot_loop_min_pc.min(pc);
        let new_max = self.boot_loop_max_pc.max(pc);
        if new_max.saturating_sub(new_min) <= 48 {
            self.boot_loop_min_pc = new_min;
            self.boot_loop_max_pc = new_max;
            self.boot_loop_hits = self.boot_loop_hits.saturating_add(1);
            if self.boot_loop_hits >= 512 {
                let ignored = self.boot_loop_ignored_min != 0
                    && pc >= self.boot_loop_ignored_min
                    && pc <= self.boot_loop_ignored_max;
                if !ignored {
                    self.boot_loop_hits = 0;
                    self.stop_detail = "tight_loop".to_string();
                    self.emu_stop();
                    return true;
                }
                self.boot_loop_hits = 512;
            }
        } else {
            self.boot_loop_min_pc = pc;
            self.boot_loop_max_pc = pc;
            self.boot_loop_hits = 1;
            self.boot_loop_ignored_min = 0;
            self.boot_loop_ignored_max = 0;
        }
        false
    }

    pub fn install_hook_user(
        &self,
        kind: i32,
        cb: *mut c_void,
        user: *mut c_void,
        begin: u64,
        end: u64,
    ) -> bool {
        if self.hook_add == 0 || self.uc == 0 {
            return false;
        }
        let add: super::HookAdd = unsafe { std::mem::transmute(self.hook_add) };
        let mut handle = 0u64;
        let status = unsafe { add(self.uc as *mut c_void, &mut handle, kind, cb, user, begin, end) };
        status == 0
    }

    pub fn faulted(&self) -> bool {
        self.fault
    }

    /// A block the fast path refused. Retire it here when it is straight, or
    /// arm the step gate when it has to be taken one instruction at a time.
    pub fn finish_yielded_block(&mut self, addr: u32, size: u32) {
        let addr = addr & !1;
        if self.stepping {
            self.fault = true;
            self.fault_text = "stepper asked for a host fallback".to_string();
            self.stop_detail = self.fault_text.clone();
            self.emu_stop();
            return;
        }
        if self.fault || self.idle_halted {
            self.emu_stop();
            return;
        }
        if self.max_instructions != 0 && self.instructions >= self.max_instructions {
            self.emu_stop();
            return;
        }
        if self.halts.iter().any(|pc| *pc == addr) {
            self.stop_detail = format!("halt address {addr:#x}");
            self.emu_stop();
            return;
        }
        let it_expired = self.it_end != 0 && addr >= self.it_end;
        if it_expired {
            self.clear_it_block();
        }
        if self.reset_request != 0 {
            if self.reset_request == 1 && self.soft_resets_used < self.soft_reset_limit {
                self.soft_resets_used += 1;
                self.soft_reset_pending = true;
                self.reset_request = 0;
                self.emu_stop();
                return;
            }
            self.fault = true;
            self.fault_text = format!("core reset request {}", self.reset_request);
            self.stop_detail = self.fault_text.clone();
            self.emu_stop();
            return;
        }
        let inside_it = self.it_end != 0 && addr < self.it_end;
        if it_expired && !inside_it && !self.consider_block(addr, size) {
            return;
        }
        if self.native_blocks_only() {
            self.finish_yielded_native(addr, size);
            return;
        }
        self.step_sample = true;
        self.arm_step();
    }

    /// Unicorn's interrupt hook. `SVC` is 2 and `BKPT` is 7, matching the Python backend.
    pub fn on_unicorn_intr(&mut self, vector: u32) {
        // Fetching a magic exception-return address raises interrupt 8. With
        // no instruction hook the return branch has already run, so unstack
        // here and let emulation continue at the restored PC.
        if vector == 8 && self.native_blocks_only() {
            let pc = self.r32(self.reg_pc).unwrap_or(0);
            if (pc & !1) >= 0xFFFF_FFE0 && (pc & !1) <= 0xFFFF_FFFE {
                if self.native_exception_return(pc).is_none() {
                    self.emu_stop();
                }
                return;
            }
        }
        if !self.stop_detail.is_empty() {
            self.emu_stop();
            return;
        }
        if vector == 7 {
            if self.halt_bkpt {
                self.stop_detail = "bkpt".to_string();
                self.emu_stop();
            }
            return;
        }
        if vector == 2 {
            let pc = self.r32(self.reg_pc).unwrap_or(0) & !1;
            let half = self.read_u16(pc.wrapping_sub(2));
            if let Some(half) = half {
                if half & 0xFF00 == 0xDF00 && self.svc_nopped(u32::from(half & 0xFF)) {
                    self.disarm_step();
                    return;
                }
            }
            if half == Some(0xDF3F) && self.thread_mode() {
                let _ = self.w_gpr(0, 0);
                self.disarm_step();
                return;
            }
            if self.try_enter(11, pc) || self.try_enter(3, pc) {
                self.disarm_step();
                return;
            }
            self.fault = true;
            self.fault_text = "exception 11 escalated to lockup".to_string();
            self.stop_detail = self.fault_text.clone();
            self.emu_stop();
            return;
        }
        self.fault = true;
        self.fault_text = format!("exception {vector}");
        self.stop_detail = self.fault_text.clone();
        self.emu_stop();
    }

    fn reset_link_clocks(&mut self) {
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            if let Dev::Usart(uart) = &mut self.devs[index] {
                uart.owed_steps = 0;
                uart.owed_cycles = 0;
                uart.due_steps = 0;
                uart.due_cycles = 0;
            }
        }
    }

    pub fn copy_block_pcs(&self, dst: *mut u32, cap: u32) -> i32 {
        if dst.is_null() {
            return self.block_n as i32;
        }
        let n = self.block_n.min(cap);
        for index in 0..n as usize {
            unsafe { *dst.add(index) = self.block_pc[index]; }
        }
        n as i32
    }

    pub fn take_uart_note(&mut self) -> Option<u32> {
        self.pending_uart_note.take()
    }

    pub fn store_cpu(&self, cpu: &mut JigCpu) {
        cpu.instructions = self.instructions;
        cpu.cycle_acc = self.cycle_acc;
        cpu.edge_prev = self.edge_prev;
        cpu.cov_prev = self.cov_prev;
        cpu.use_insn = self.use_insn() as u32;
        cpu.recent_len = self.recent_len;
        cpu.recent_pc = self.recent_pc;
        cpu.recent_edge = self.recent_edge;
        cpu.retire_budget = self.retire_budget;
        cpu.defer = self.defer as u32;
        cpu.clock_hot = self.clock_hot as u32;
        cpu.uart_hot = self.uart_hot as u32;
        cpu.in_handler = self.in_handler as u32;
        cpu.reset_request = self.reset_request;
        cpu.fault = self.fault as u32;
        cpu.it_end = self.it_end;
        cpu.retire_consumed = self.retire_consumed;
        cpu.fast_blocks = self.fast_blocks;
        cpu.shadow_live = self.shadow_live as u32;
    }

    pub fn load_nvic(&mut self, nvic: &JigNvic) {
        self.prigroup = nvic.prigroup & 7;
        self.vtor = nvic.vtor & 0xFFFFFF80;
        self.ccr = nvic.ccr;
        self.scr = nvic.scr;
        self.shcsr = nvic.shcsr;
        self.cpuid = nvic.cpuid;
        self.nmi = nvic.nmi != 0;
        self.pendsv = nvic.pendsv != 0;
        self.systick_nvic = nvic.systick != 0;
        self.ext_pending = nvic.ext_pending;
        self.ext_enabled = nvic.ext_enabled;
        self.ext_prio = nvic.ext_prio;
        self.active = nvic.active;
        self.shpr = nvic.shpr;
        self.ext_pending_count = self.ext_pending.iter().filter(|b| **b != 0).count() as u32;
        self.rebuild_pending_ids();
        self.in_handler = self.active.iter().any(|b| *b != 0);
    }

    /// Whether an external interrupt has a handler that can do anything other
    /// than stop in an infinite loop. Synthetic input interrupts are only
    /// delivered to usable handlers.
    pub fn external_irq_has_handler(&self, irq: usize) -> bool {
        let addr = self.vtor.wrapping_add(((16 + irq) as u32).wrapping_mul(4));
        let mut v = [0u8; 4];
        if !self.mem_read(u64::from(addr), v.as_mut_ptr().cast(), 4) {
            return true;
        }
        let vector = u32::from_le_bytes(v);
        if vector & 1 == 0 {
            return false;
        }
        !terminal_interrupt_handler(vector, |pc| {
            let mut b = [0u8; 2];
            self.mem_read(u64::from(pc), b.as_mut_ptr().cast(), 2)
                .then(|| u16::from_le_bytes(b))
        })
    }

    pub fn store_nvic(&self, nvic: &mut JigNvic) {
        nvic.prigroup = self.prigroup;
        nvic.vtor = self.vtor;
        nvic.ccr = self.ccr;
        nvic.scr = self.scr;
        nvic.shcsr = self.shcsr;
        nvic.cpuid = self.cpuid;
        nvic.nmi = self.nmi as u32;
        nvic.pendsv = self.pendsv as u32;
        nvic.systick = self.systick_nvic as u32;
        nvic.ext_pending_count = self.ext_pending_count;
        nvic.ext_pending = self.ext_pending;
        nvic.ext_enabled = self.ext_enabled;
        nvic.ext_prio = self.ext_prio;
        nvic.active = self.active;
        nvic.shpr = self.shpr;
    }

    pub fn load_usart(&mut self, index: u32, state: &JigUsartState, ctrl: &[JigCell], tx: &[u8], rx: &[u8]) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get_mut(index as usize) else { return false };
        uart.dropped = state.tx_dropped;
        uart.armed = state.armed != 0;
        uart.phase = state.phase;
        uart.txe = state.txe != 0;
        uart.tc = state.tc != 0;
        uart.txe_line = state.txe_line != 0;
        uart.tc_line = state.tc_line != 0;
        uart.quiet = state.quiet != 0;
        uart.rtof = state.rx_flags & 1 != 0;
        uart.idle = state.rx_flags & 2 != 0;
        uart.idle_seen = state.rx_flags & 4 != 0;
        uart.controls = ctrl.iter().map(|cell| (cell.off, cell.val)).collect();
        uart.tx = tx.to_vec();
        uart.rx = rx.to_vec();
        uart.edge = false;
        let fed = !uart.rx.is_empty();
        uart.unstash_spi_rx();
        uart.unstash_spi_resp();
        uart.unstash_i2c();
        if let Some(feed) = uart.spi_feed.as_mut() {
            feed.pos = 0;
        }
        self.refresh_clock_live();
        if fed {
            self.kick_uart_rx_dma();
        }
        true
    }

    pub fn store_usart(&self, index: u32, state: &mut JigUsartState) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get(index as usize) else { return false };
        state.tx_dropped = uart.dropped;
        state.armed = uart.armed as u32;
        state.phase = uart.phase;
        state.txe = uart.txe as u32;
        state.tc = uart.tc as u32;
        state.txe_line = uart.txe_line as u32;
        state.tc_line = uart.tc_line as u32;
        state.quiet = uart.quiet as u32;
        state.nctrl = uart.controls.len() as u32;
        state.rx_flags = uart.rtof as u32 | (uart.idle as u32) << 1 | (uart.idle_seen as u32) << 2;
        true
    }

    pub fn copy_bytes(&self, index: u32, tx: bool, dst: *mut u8, cap: u32) -> i32 {
        let Some(Dev::Usart(uart)) = self.devs.get(index as usize) else { return -1 };
        let src = if tx { &uart.tx } else { &uart.rx };
        if dst.is_null() {
            return src.len() as i32;
        }
        let n = src.len().min(cap as usize);
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst, n) };
        n as i32
    }

    pub fn usart_ctrls(&self, index: u32, dst: *mut JigCell, cap: u32) -> i32 {
        let Some(Dev::Usart(uart)) = self.devs.get(index as usize) else { return -1 };
        if dst.is_null() {
            return uart.controls.len() as i32;
        }
        let n = uart.controls.len().min(cap as usize);
        let out = unsafe { std::slice::from_raw_parts_mut(dst, n) };
        for (slot, (off, val)) in out.iter_mut().zip(uart.controls.iter()) {
            slot.off = *off;
            slot.val = *val;
        }
        n as i32
    }

    pub fn set_cells(&mut self, index: u32, cells: &[JigCell]) -> bool {
        if matches!(self.devs.get(index as usize), Some(Dev::F4(_))) {
            return self.set_f4_cells(index, cells);
        }
        if let Some(Dev::K64(dev)) = self.devs.get_mut(index as usize) {
            dev.load_cells(cells);
            return true;
        }
        if let Some(Dev::Clock(dev)) = self.devs.get_mut(index as usize) {
            dev.load_cells(cells);
            return true;
        }
        if let Some(Dev::Hsem(dev)) = self.devs.get_mut(index as usize) {
            dev.cells.clear();
            for cell in cells {
                dev.cells.insert(cell.off & !3, cell.val);
            }
            return true;
        }
        if let Some(Dev::Rng(dev)) = self.devs.get_mut(index as usize) {
            dev.cr = 0;
            dev.state = 0xA5A5_5A5A;
            for cell in cells {
                if cell.off & !3 == 0 {
                    dev.cr = cell.val;
                } else if cell.off & !3 == 0x0C {
                    dev.state = cell.val;
                }
            }
            return true;
        }
        let Some(dev) = self.devs.get(index as usize) else {
            return false;
        };
        let filtered: Vec<JigCell> = cells
            .iter()
            .copied()
            .filter(|cell| {
                let word = cell.off & !3;
                match dev {
                    Dev::Gpio(d) => d.modeled(word),
                    Dev::Rcc(d) => word < d.size,
                    Dev::Adc(d) => d.modeled(word),
                    Dev::Dma(d) => d.modeled(word),
                    Dev::Tim(d) => word < d.size,
                    Dev::Dwt(_) => true,
                    Dev::Sticky(d) => word < d.size,
                    Dev::Exti(d) => word < d.size,
                    Dev::Bus(d) => word < d.size,
                    _ => false,
                }
            })
            .collect();
        let Some(dev) = self.devs.get_mut(index as usize) else {
            return false;
        };
        match dev {
            Dev::Gpio(d) => d.cells.load(&filtered),
            Dev::Rcc(d) => {
                d.cells.load(&filtered);
                d.extra.clear();
                for cell in &filtered {
                    let word = cell.off & !3;
                    if word >> 2 >= 64 {
                        d.extra.insert(word, cell.val);
                    }
                }
                d.recompute();
            }
            Dev::Adc(d) => d.cells.load(&filtered),
            Dev::Dma(d) => d.cells.load(&filtered),
            Dev::Tim(d) => {
                d.cells.load(&filtered);
                d.extra.clear();
                for cell in &filtered {
                    let word = cell.off & !3;
                    if word >> 2 >= 64 {
                        d.extra.insert(word, cell.val);
                    }
                }
                d.ccr = tim_load_ccr(d);
            }
            Dev::Dwt(d) => {
                d.cells.load(&filtered);
                d.ctrl = d.cells.get(0);
                d.cyccnt = d.cells.get(4);
            }
            Dev::Sticky(d) => {
                d.cells.clear();
                for cell in &filtered {
                    d.cells.insert(cell.off & !3, cell.val);
                }
            }
            Dev::Exti(d) => {
                d.cells.load(&filtered);
                d.extra.clear();
                for cell in &filtered {
                    let word = cell.off & !3;
                    if word >> 2 >= 64 {
                        d.extra.insert(word, cell.val);
                    }
                }
            }
            Dev::Bus(d) => d.replace_cells(&filtered),
            _ => return false,
        }
        self.refresh_clock_live();
        true
    }

    /// Index of the device whose window contains `addr`, if one is claimed.
    pub fn device_index_containing(&self, addr: u32) -> Option<u32> {
        self.find_dev(addr).map(|i| i as u32)
    }

    /// Stored word at `offset` of device `index`, without read side effects.
    pub fn device_word(&self, index: u32, offset: u32) -> Option<u32> {
        let dev = self.devs.get(index as usize)?;
        let cells = match dev {
            Dev::F4(d) => return Some(d.cells.get(&offset).copied().unwrap_or(0)),
            Dev::Sticky(d) => &d.cells,
            _ => return None,
        };
        Some(cells.get(&offset).copied().unwrap_or(0))
    }

    pub fn get_cells(&self, index: u32, dst: *mut JigCell, cap: u32) -> i32 {
        let Some(dev) = self.devs.get(index as usize) else {
            return -1;
        };
        if let Dev::F4(dev) = dev {
            return copy_f4_cells(dev, dst, cap);
        }
        if let Dev::K64(dev) = dev {
            return dev.copy_cells(dst, cap);
        }
        if let Dev::Clock(dev) = dev {
            return dev.copy_cells(dst, cap);
        }
        if let Dev::Rng(dev) = dev {
            if dst.is_null() {
                return 2;
            }
            let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
            if out.len() < 2 {
                return 2;
            }
            out[0] = JigCell { off: 0, val: dev.cr };
            out[1] = JigCell {
                off: 0x0C,
                val: dev.state,
            };
            return 2;
        }
        if let Dev::Hsem(dev) = dev {
            if dst.is_null() {
                return dev.cells.len() as i32;
            }
            let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
            let mut n = 0usize;
            for (off, val) in &dev.cells {
                if n >= out.len() {
                    break;
                }
                out[n] = JigCell { off: *off, val: *val };
                n += 1;
            }
            return n as i32;
        }
        if let Dev::Sticky(dev) = dev {
            if dst.is_null() {
                return dev.cells.len() as i32;
            }
            let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
            let mut n = 0usize;
            for (off, val) in &dev.cells {
                if n >= out.len() {
                    break;
                }
                out[n] = JigCell { off: *off, val: *val };
                n += 1;
            }
            return n as i32;
        }
        if let Dev::Rcc(dev) = dev {
            return copy_wide(&dev.cells, &dev.extra, dst, cap);
        }
        if let Dev::Exti(dev) = dev {
            return copy_wide(&dev.cells, &dev.extra, dst, cap);
        }
        if let Dev::Tim(dev) = dev {
            return copy_wide(&dev.cells, &dev.extra, dst, cap);
        }
        if let Dev::Bus(dev) = dev {
            return dev.copy_cells(dst, cap);
        }
        let cells = match dev {
            Dev::Gpio(d) => &d.cells,
            Dev::Adc(d) => &d.cells,
            Dev::Dma(d) => &d.cells,
            Dev::Dwt(d) => &d.cells,
            _ => return -1,
        };
        if dst.is_null() {
            return cells.used.count_ones() as i32;
        }
        let mut n = 0u32;
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        for index in 0..64 {
            if cells.used & (1u64 << index) == 0 {
                continue;
            }
            if (n as usize) >= out.len() {
                break;
            }
            out[n as usize] = JigCell { off: (index as u32) << 2, val: cells.words[index] };
            n += 1;
        }
        n as i32
    }

    pub fn load_adc(&mut self, index: u32, state: &JigAdcState, seq: &[u32]) -> bool {
        let Some(Dev::Adc(adc)) = self.devs.get_mut(index as usize) else { return false };
        adc.sr = state.sr;
        adc.dr = state.dr;
        adc.jdr = [state.jdr0, state.jdr1, state.jdr2, state.jdr3];
        adc.sequence = seq.iter().map(|item| (*item & 31) as u8).collect();
        adc.seq_index = state.seq_index;
        adc.armed = state.armed != 0;
        adc.sync_irq();
        self.refresh_clock_live();
        true
    }

    pub fn store_adc(&self, index: u32, state: &mut JigAdcState, seq: *mut u32, cap: u32) -> i32 {
        let Some(Dev::Adc(adc)) = self.devs.get(index as usize) else { return -1 };
        state.sr = adc.sr;
        state.dr = adc.dr;
        state.jdr0 = adc.jdr[0];
        state.jdr1 = adc.jdr[1];
        state.jdr2 = adc.jdr[2];
        state.jdr3 = adc.jdr[3];
        state.seq_len = adc.sequence.len() as u32;
        state.seq_index = adc.seq_index;
        state.armed = adc.armed as u32;
        if !seq.is_null() {
            let n = adc.sequence.len().min(cap as usize);
            let out = unsafe { std::slice::from_raw_parts_mut(seq, n) };
            for (slot, item) in out.iter_mut().zip(adc.sequence.iter()) {
                *slot = *item as u32;
            }
        }
        0
    }

    pub fn adc_elapsed(&self, index: u32) -> u32 {
        match self.devs.get(index as usize) {
            Some(Dev::Adc(adc)) => adc.elapsed,
            _ => 0,
        }
    }

    pub fn set_adc_elapsed(&mut self, index: u32, elapsed: u32) {
        if let Some(Dev::Adc(adc)) = self.devs.get_mut(index as usize) {
            adc.elapsed = elapsed;
        }
    }

    pub fn load_tim_acc(&mut self, index: u32, acc: u64) -> bool {
        let Some(Dev::Tim(tim)) = self.devs.get_mut(index as usize) else { return false };
        tim.acc = acc;
        true
    }

    pub fn store_tim_acc(&self, index: u32) -> Option<u64> {
        match self.devs.get(index as usize) {
            Some(Dev::Tim(tim)) => Some(tim.acc),
            _ => None,
        }
    }

    pub fn load_systick(&mut self, index: u32, state: &JigSystickState) -> bool {
        let Some(Dev::SysTick(st)) = self.devs.get_mut(index as usize) else { return false };
        st.ctrl = state.ctrl & 7;
        st.load = state.load & 0xFFFFFF;
        st.val = state.val & 0xFFFFFF;
        st.countflag = state.countflag != 0;
        st.irq_pending = state.irq_pending != 0;
        self.refresh_clock_live();
        true
    }

    pub fn store_systick(&self, index: u32, state: &mut JigSystickState) -> bool {
        let Some(Dev::SysTick(st)) = self.devs.get(index as usize) else { return false };
        state.ctrl = st.ctrl;
        state.load = st.load;
        state.val = st.val;
        state.countflag = st.countflag as u32;
        state.irq_pending = st.irq_pending as u32;
        true
    }

    pub fn load_dwt(&mut self, index: u32, state: &JigDwtState) -> bool {
        let Some(Dev::Dwt(dwt)) = self.devs.get_mut(index as usize) else { return false };
        dwt.ctrl = state.ctrl;
        dwt.cyccnt = state.cyccnt;
        dwt.cells.set(0, state.ctrl);
        dwt.cells.set(4, state.cyccnt);
        self.refresh_clock_live();
        true
    }

    pub fn store_dwt(&self, index: u32, state: &mut JigDwtState) -> bool {
        let Some(Dev::Dwt(dwt)) = self.devs.get(index as usize) else { return false };
        state.ctrl = dwt.ctrl;
        state.cyccnt = dwt.cyccnt;
        true
    }

    pub fn load_gpio_levels(&mut self, index: u32, level_set: u32, level_bits: u32) -> bool {
        let Some(Dev::Gpio(gpio)) = self.devs.get_mut(index as usize) else { return false };
        gpio.level_set = level_set as u16;
        gpio.level_bits = level_bits as u16;
        true
    }

    pub fn push_trace(&mut self, kind: &[u8], addr: u32, size: u32, value: u32) {
        self.trace_total = self.trace_total.wrapping_add(1);
        if self.trace_limit == 0 {
            return;
        }
        if self.trace.len() >= self.trace_limit {
            self.trace.pop_front();
        }
        let text = String::from_utf8_lossy(kind).into_owned();
        self.trace.push_back(TraceItem { kind: text, addr, size, value });
    }

    pub fn open_mmio_trace(&mut self, path: &[u8]) -> bool {
        match mmio_trace::MmioLog::create(path) {
            Ok(log) => {
                self.mmio_log = Some(log);
                true
            }
            Err(_) => false,
        }
    }

    pub fn mmio_trace_sample(&mut self, write: bool, addr: u32, size: u32, value: u32) {
        if self.mmio_log.is_none() {
            return;
        }
        let pc = self.reg_read(self.reg_pc).unwrap_or(0) as u32 & !1;
        let insn = mmio_trace::logical_insn(self.instructions, self.in_fast_block, self.block_n, &self.block_pc, pc);
        self.emit_mmio(write, addr, size, value, pc, insn);
    }

    pub fn mmio_trace_at(&mut self, write: bool, addr: u32, size: u32, value: u32, pc: u32, insn: u64) {
        self.emit_mmio(write, addr, size, value, pc, insn);
    }

    pub fn mmio_trace_mark(&mut self, seq: u32) {
        let ok = match self.mmio_log.as_mut() {
            Some(log) => log.mark(seq).is_ok(),
            None => return,
        };
        if !ok {
            self.mmio_log = None;
        }
    }

    pub fn mmio_trace_flush(&mut self) {
        if let Some(log) = self.mmio_log.as_mut() {
            let _ = log.flush();
        }
    }

    pub fn mmio_trace_count(&self) -> u64 {
        self.mmio_log.as_ref().map_or(0, |log| log.accesses)
    }

    fn note_mmio(&mut self, write: bool, addr: u32, size: u32, value: u32) {
        self.mmio_trace_sample(write, addr, size, value);
    }

    fn emit_mmio(&mut self, write: bool, addr: u32, size: u32, value: u32, pc: u32, insn: u64) {
        if self.mmio_log.is_none() {
            return;
        }
        let width = u8::try_from(size).unwrap_or(u8::MAX);
        let op = if write { OP_WRITE } else { OP_READ };
        let ok = match self.mmio_log.as_mut() {
            Some(log) => log.write_access(insn, pc, addr, value & mask(size), width, op).is_ok(),
            None => return,
        };
        if !ok {
            self.mmio_log = None;
        }
    }

    pub fn mark_dirty(&mut self, addr: u32, size: u32) {
        if self.restoring || size == 0 {
            return;
        }
        let end = addr.wrapping_add(size);
        for ram in &mut self.rams {
            if end <= ram.base || addr >= ram.base.wrapping_add(ram.size) {
                continue;
            }
            let start = addr.max(ram.base);
            let stop = end.min(ram.base.wrapping_add(ram.size));
            let from = (start - ram.base) / GRANULE;
            let to = (stop - 1 - ram.base) / GRANULE;
            let ngranules = ((ram.size + GRANULE - 1) / GRANULE) as usize;
            for granule in from..=to {
                let granule = granule as usize;
                if granule >= ngranules {
                    break;
                }
                ram.bits[granule >> 3] |= 1 << (granule & 7);
            }
        }
        if self.in_it {
            self.clear_itstate();
        }
    }

    pub fn set_baseline(&mut self, base: u32, bytes: u64) {
        for ram in &mut self.rams {
            if ram.base == base {
                ram.baseline = bytes;
                ram.bits.fill(0);
            }
        }
    }

    pub fn restore_dirty(&mut self, base: u32) -> bool {
        let Some(index) = self.rams.iter().position(|ram| ram.base == base && ram.baseline != 0) else {
            return false;
        };
        self.restoring = true;
        let ram_base = self.rams[index].base;
        let ram_size = self.rams[index].size;
        let baseline = self.rams[index].baseline as *const u8;
        let ngranules = ((ram_size + GRANULE - 1) / GRANULE) as usize;
        let mut granule = 0usize;
        let mut ok = true;
        while granule < ngranules {
            if self.rams[index].bits[granule >> 3] & (1 << (granule & 7)) == 0 {
                granule += 1;
                continue;
            }
            let start = granule;
            while granule < ngranules && self.rams[index].bits[granule >> 3] & (1 << (granule & 7)) != 0 {
                granule += 1;
            }
            let offset = (start as u32) * GRANULE;
            if offset >= ram_size {
                break;
            }
            let mut length = ((granule - start) as u32) * GRANULE;
            if offset + length > ram_size {
                length = ram_size - offset;
            }
            let src = unsafe { baseline.add(offset as usize) };
            if !self.mem_write(ram_base as u64 + offset as u64, src as *const c_void, length as usize) {
                ok = false;
                break;
            }
        }
        if ok {
            self.rams[index].bits.fill(0);
        }
        self.restoring = false;
        ok
    }

    pub fn clear_itstate(&mut self) {
        let Some(mut xpsr) = self.reg_read(self.reg_xpsr) else { return };
        if xpsr & ITSTATE == 0 {
            return;
        }
        xpsr &= !ITSTATE;
        self.reg_write(self.reg_xpsr, xpsr);
    }

    /// True when the Python slow path must run this block.
    pub fn consider_block(&mut self, addr: u32, size: u32) -> bool {
        if !self.armed {
            return false;
        }
        if self.limit_armed && self.native_blocks_only() {
            // Second entry: this block now runs up to `limit_until`.
            self.limit_armed = false;
            self.limit_running = true;
        } else if self.limit_running && self.native_blocks_only() {
            let pc = addr & !1;
            let n = (self.limit_n as usize).min(MAX_INSNS);
            if !self.limit_pcs[..n].iter().any(|&p| p & !1 == pc) {
                // A pending exception entered before the partial block ran, so
                // the slice is over. The handler counts against the same
                // instruction cap and must be gated like any other block.
                self.limit_running = false;
                self.limit_preaccounted = false;
                self.limit_until = 0;
            }
        }
        self.restore_pending_lr();
        self.in_fast_block = false;
        if self.stepping {
            self.disarm_step();
        }
        self.note_it(addr, size);
        // Drop a span this block has already left. The lookback that catches a
        // block starting mid-IT runs only when entry is about to happen, so a
        // pending IRQ does not force every straight block onto the stepper.
        if self.hostless {
            self.expire_it(addr);
        }
        if self.use_insn() && !self.block_rejoin {
            return false;
        }
        if self.redirect_valid {
            let landed = addr & !1;
            if landed == self.redirect_pc {
                self.redirect_valid = false;
                self.redirect_restart = None;
                self.call_redirect(0, self.redirect_pc);
            } else {
                // Unicorn executed this block instead of the PC `redirect_to`
                // wrote. Python's redirect callback starts the core again at
                // `redirect_pc`. Hostless mode only has `emu_stop`, so remember
                // that target for the caller to resume without resetting state.
                let target = self.redirect_pc & !1;
                self.call_redirect(2, landed);
                self.redirect_valid = false;
                if self.hostless {
                    self.redirect_restart = Some(target);
                }
                self.emu_stop();
                return false;
            }
        }
        if self.idle_halted || self.flash_host_sync_needed() || self.check_wall_deadline() {
            self.emu_stop();
            return false;
        }
        if self.native_blocks_only()
            && !self.limit_running
            && self.max_instructions != 0
            && self.instructions >= self.max_instructions
        {
            self.emu_stop();
            return false;
        }

        if self.block_must_yield() {
            return true;
        }
        let Some(ent) = self.lookup_block(addr, size) else { return true };
        let (n, flags, offs, lens) = {
            let n = ent.n as u32;
            let flags = ent.flags;
            let mut offs = [0u32; MAX_INSNS];
            let mut lens = [0u16; MAX_INSNS];
            for i in 0..ent.n as usize {
                offs[i] = addr + ent.off[i] as u32;
                lens[i] = ent.len[i];
            }
            (n, flags, offs, lens)
        };
        if self.resume_block_continuation(addr, size, n, flags, &offs).is_some() {
            return false;
        }

        let fp_needs = self.fpu
            && flags & FLAG_FP != 0
            && (!self.hostless
                || !self.fpca
                || (self.fpccr & 1 != 0)
                || ((self.cpacr >> 20) & 0xF != 0xF));
        let mut needs = if self.hostless {
            let ret_needs = flags & FLAG_RET != 0 && (self.in_handler || self.irq.enabled);
            flags & (FLAG_SENS | FLAG_HALT) != 0 || ret_needs || fp_needs
        } else {
            flags & (FLAG_SENS | FLAG_HALT | FLAG_IT | FLAG_RET) != 0 || fp_needs
        };
        if self.shadow_stale && !needs {
            // Caller publishes Python into the shadow, then calls again.
            return true;
        }
        if self.max_instructions != 0 && self.instructions + n as u64 > self.max_instructions {
            needs = true;
        }
        if self.retire_budget != UNLIM && n as u64 >= self.retire_budget {
            needs = true;
        }
        if self.block_must_yield() {
            needs = true;
        }
        if self.replay_active
            && self.replay_irq_cursor < self.replay_irqs.len()
            && !self.replay_irqs[self.replay_irq_cursor].2
        {
            let target_insn = self.replay_irqs[self.replay_irq_cursor].0;
            if n > 1
                && target_insn > self.instructions
                && target_insn < self.instructions.saturating_add(u64::from(n))
            {
                // Recorded exception falls mid-block: arm single-stepping so
                // Unicorn enters the exception on the exact same instruction.
                needs = true;
            }
        }
        if needs {
            // A finite retire budget belongs to a Python watcher. Stepping
            // here would count those instructions without calling it.
            if self.retire_budget == UNLIM && !self.shadow_stale {
                if let Some(wide) = self.block_can_step(n, &offs, &lens) {
                    self.step_policy = wide;
                    self.clear_step();
                    self.arm_step();
                    return false;
                }
            }
            return true;
        }
        // Python aligns, clocks one instruction, then takes a pending
        // exception before the rest of a straight-line block retires.
        // Guest SP writes skip the register hook, so realign only after a
        // block or transition that can leave SP[1:0] set.
        if self.limit_running && self.native_blocks_only()
            && (!self.continuous_blocks || self.limit_preaccounted)
        {
            // Partial block: accounted by `finish_limit_slice` after the stop.
            return false;
        }
        let (n, offs) = self.continuous_slice_block(addr).unwrap_or((n, offs));
        if self.stacks_need_align {
            self.align_stacks();
            self.stacks_need_align = false;
        }
        self.clear_step();
        let budget = self.peek_cycles(n);
        self.save_clocks_for_rollback(n, budget);
        let cycles1 = self.take_cycles(1);
        self.clock_chunk(1, cycles1);
        match self.pending_exception() {
            Err(()) => {
                self.restore_clocks();
                return true;
            }
            Ok(Some(exc)) => {
                if !self.defer_open_it(addr) {
                    if self.try_enter(exc, addr) {
                        self.sync_due_links();
                        return false;
                    }
                    self.restore_clocks();
                    return true;
                }
            }
            Ok(None) => {}
        }
        if n > 1 {
            let rest = self.take_cycles(n - 1);
            self.clock_chunk(n - 1, rest);
        }
        if self.limit_running && self.continuous_blocks {
            self.limit_preaccounted = true;
        }
        self.observe_loop_block(addr, n);
        self.sync_due_links();
        let taken = self.idle_take(n);
        if taken > 0 {
            self.retire(taken, &offs);
        }
        if self.idle_halted || taken < n || self.observe_tight_boot_loop(addr) {
            self.emu_stop();
        }
        if flags & FLAG_SP != 0 {
            self.stacks_need_align = true;
        }
        false
    }

    fn block_must_yield(&self) -> bool {
        self.many_halts || self.clock_hot || self.uart_hot || self.defer || self.fault || self.it_end != 0 || self.reset_request != 0
    }

    pub fn set_idle(&mut self, index: i32, limit: u64, tx_len: u32, quiet: u64) {
        self.idle_halted = false;
        self.idle_check_edges = false;
        self.idle_edges = self.cov_unique;
        if index < 0 || limit == 0 {
            self.idle_uart = None;
            self.idle_limit = 0;
            return;
        }
        let index = index as usize;
        if !matches!(
            self.devs.get(index),
            Some(Dev::Usart(_) | Dev::Usb(_) | Dev::UsbFs(_) | Dev::Bus(_))
        ) {
            self.idle_uart = None;
            self.idle_limit = 0;
            return;
        }
        if let Some(Dev::Bus(bus)) = self.devs.get(index) {
            if bus.idle_view().is_none() {
                self.idle_uart = None;
                self.idle_limit = 0;
                return;
            }
        }
        self.idle_uart = Some(index);
        self.idle_limit = limit;
        self.idle_tx_len = tx_len;
        self.idle_quiet = quiet;
    }

    /// When enabled alongside `set_idle`, any newly hit edge in the active
    /// coverage map resets the quiet-instruction counter.
    /// Enable the drained-input idle rule for fuzz executions.
    /// `drained_limit` caps the quiet count once the input is consumed (0
    /// keeps the configured idle limit).
    pub fn set_idle_drain_strict(&mut self, enabled: bool, drained_limit: u64) {
        self.idle_drain_strict = enabled;
        self.drained_idle_limit = drained_limit;
    }

    pub fn set_idle_check_edges(&mut self, enabled: bool) {
        self.idle_check_edges = enabled;
        self.idle_edges = self.cov_unique;
    }

    /// How many of ``count`` retired instructions run before the idle halt.
    ///
    /// Matches ``_ExecQuiet.consume_span``: a TX-length or bus-cursor change
    /// consumes one instruction and resets quiet time, remaining UART/USB RX
    /// or an undrained I2C/SPI feed clears it, and a drained channel stops on
    /// the instruction that reaches ``idle``.
    fn idle_take(&mut self, count: u32) -> u32 {
        if self.idle_halted {
            return 0;
        }
        if self.external_idle || self.idle_limit == 0 || count == 0 {
            return count;
        }
        let Some((tx_len, rx_empty)) = self.idle_view() else {
            return count;
        };
        if tx_len != self.idle_tx_len {
            self.idle_tx_len = tx_len;
            self.idle_quiet = 0;
            self.idle_edges = self.cov_unique;
            if count == 1 {
                return 1;
            }
            return 1 + self.idle_take(count - 1);
        }
        if !rx_empty {
            self.idle_quiet = 0;
            self.idle_edges = self.cov_unique;
            return count;
        }
        if self.idle_check_edges && self.cov_unique != self.idle_edges && !self.idle_drain_strict {
            self.idle_edges = self.cov_unique;
            self.idle_quiet = 0;
            return count;
        }
        let limit = if self.idle_drain_strict && self.drained_idle_limit != 0 {
            self.idle_limit.min(self.drained_idle_limit)
        } else {
            self.idle_limit
        };
        let mut need = limit.saturating_sub(self.idle_quiet);
        if need == 0 {
            need = 1;
        }
        if (count as u64) < need {
            return self.consume_quiet(count);
        }
        let taken = self.consume_quiet(need as u32);
        if !self.idle_halted && taken == need as u32 {
            self.idle_halted = true;
        }
        taken
    }

    /// Count quiet idle instructions. A boundary callback can stop the run
    /// on any of those ticks. With no callback this is a plain add.
    fn consume_quiet(&mut self, count: u32) -> u32 {
        if self.boundary.is_none() {
            self.idle_quiet += count as u64;
            return count;
        }
        let mut taken = 0u32;
        while taken < count {
            self.idle_quiet += 1;
            taken += 1;
            if self.note_boundary(BOUNDARY_IDLE, self.guest_pc()) {
                break;
            }
        }
        taken
    }

    /// Invoke the boundary callback when one is installed. `true` means stop.
    fn note_boundary(&mut self, kind: u32, pc: u32) -> bool {
        let Some(cb) = self.boundary else {
            return false;
        };
        let sp = self.r32(self.reg_sp).unwrap_or(0);
        if !cb(self.boundary_user, kind, pc, sp) {
            return false;
        }
        self.idle_halted = true;
        if self.stop_detail.is_empty() {
            self.stop_detail = "boundary".to_string();
        }
        self.emu_stop();
        true
    }

    fn idle_view(&self) -> Option<(u32, bool)> {
        let index = self.idle_uart?;
        match self.devs.get(index) {
            Some(Dev::Usart(uart)) => {
                if let Some(feed) = uart.spi_feed.as_ref() {
                    Some(feed.idle_view())
                } else {
                    Some((
                        uart.tx.len() as u32,
                        uart.rx.is_empty() && uart.spi_rx.is_empty(),
                    ))
                }
            }
            Some(Dev::Usb(usb)) => Some(usb.idle_view()),
            Some(Dev::UsbFs(usb)) => Some(usb.idle_view()),
            Some(Dev::Bus(bus)) => bus.idle_view(),
            _ => None,
        }
    }

    /// `Some(wide)` when every sensitive instruction is a return.
    /// `wide` is set when one of them is a Thumb-2 `ldmia`/`pop.w` with PC.
    /// Those blocks used to yield, which is where `irq_policy` samples
    /// `post_config`. Classic `bx`/`pop {pc}` blocks were already stepped.
    fn block_can_step(&self, n: u32, pcs: &[u32; MAX_INSNS], lens: &[u16; MAX_INSNS]) -> Option<bool> {
        if self.step_gate == 0
            || (self.fpu && !self.hostless)
            || self.reg_r0 == 0
            || self.reg_lr == 0
            || self.reg_control == 0
        {
            return None;
        }
        let mut any = false;
        let mut wide = false;
        for i in 0..n as usize {
            let pc = pcs[i];
            let size = lens[i] as u32;
            let Some(first) = self.read_u16(pc) else { return None };
            let (second, has_second) = if size >= 4 {
                (self.read_u16(pc.wrapping_add(2)).unwrap_or(0), true)
            } else {
                (0, false)
            };
            if !sensitive(first, has_second, second) {
                continue;
            }
            if is_return_candidate(first, has_second, second) {
                any = true;
                if is_wide_pc_load(first, has_second, second) {
                    wide = true;
                }
                continue;
            }
            return None;
        }
        if any { Some(wide) } else { None }
    }

    pub fn on_native_insn(&mut self, addr: u32, size: u32) {
        if !self.armed || !self.stepping {
            return;
        }
        let addr = addr & !1;
        if self.use_insn() {
            self.restore_pending_lr();
        }
        if self.idle_halted || self.fault || self.flash_host_sync_needed() {
            self.disarm_step();
            self.emu_stop();
            return;
        }
        if self.stacks_need_align {
            self.align_stacks();
            self.stacks_need_align = false;
        }
        if (self.max_instructions != 0 && self.instructions >= self.max_instructions)
            || self.check_wall_deadline()
        {
            self.disarm_step();
            self.emu_stop();
            return;
        }
        if self.hostless && self.it_end != 0 && addr >= self.it_end {
            self.clear_it_block();
        }
        let inside_it = self.hostless && self.it_end != 0 && addr < self.it_end;
        if self.boundary.is_some() && !inside_it {
            let half = self.read_u16(addr).unwrap_or(0);
            if half == 0xBF20 || half == 0xBF30 {
                let kind = if half == 0xBF20 {
                    BOUNDARY_WFE
                } else {
                    BOUNDARY_WFI
                };
                if self.note_boundary(kind, addr) {
                    self.disarm_step();
                    return;
                }
            }
        }
        if self.reset_request != 0 || (self.it_end != 0 && !self.hostless) {
            if self.hostless && self.reset_request != 0 {
                self.disarm_step();
                if self.reset_request == 1 && self.soft_resets_used < self.soft_reset_limit {
                    self.soft_resets_used += 1;
                    self.soft_reset_pending = true;
                    self.reset_request = 0;
                    self.emu_stop();
                    return;
                }
                self.fault = true;
                self.fault_text = format!("core reset request {}", self.reset_request);
                self.stop_detail = self.fault_text.clone();
                self.emu_stop();
                return;
            }
            self.disarm_step();
            self.call_slow(addr as u64, size);
            return;
        }
        // A Thumb-2 PC pop used to take the Python instruction hook, which
        // is where irq_policy's post_config pend is sampled. Do that before
        // the clock and the exception check, matching Machine._on_code.
        // Thumb-2 PC pops used to take the Python instruction hook, which is
        // where irq_policy samples post_config. The decision stays here so a
        // restored exec does not call back on every stepped instruction.
        // A hostless yield steps the whole block, so every instruction is sampled.
        if self.step_policy || self.step_sample {
            self.irq_before(addr);
        }
        let cycles_budget = self.peek_cycles(1);
        self.save_clocks_for_rollback(1, cycles_budget);
        let cycles = self.take_cycles(1);
        self.clock_chunk(1, cycles);
        let half = self.read_u16(addr).unwrap_or(0);
        let wide = (half >> 11) >= 0x1D;
        let second = if wide { self.read_u16(addr.wrapping_add(2)).unwrap_or(0) } else { 0 };
        if insn_writes_sp(half, wide, second) {
            self.stacks_need_align = true;
        }
        if self.hostless && !inside_it && (half == 0xBF20 || half == 0xBF30) {
            match self.pending_exception() {
                Ok(Some(exc)) => {
                    let ret = addr.wrapping_add(2);
                    if self.try_enter(exc, ret) {
                        self.sync_due_links();
                        self.disarm_step();
                        return;
                    }
                    self.restore_clocks();
                    self.disarm_step();
                    self.fault = true;
                    self.fault_text = format!("exception {exc} escalated to lockup");
                    self.stop_detail = self.fault_text.clone();
                    self.emu_stop();
                    return;
                }
                Ok(None) => {
                    // Sleep until the next enabled wakeup source, then take it.
                    // Under recorded replay, never advance clocks synthetically;
                    // wake only on a recorded WFI wakeup exception at this clock.
                    if self.replay_active {
                        let rec_exc = if self.replay_irq_cursor < self.replay_irqs.len() {
                            let (insn, exc, wfi_wake) = self.replay_irqs[self.replay_irq_cursor];
                            if wfi_wake && insn <= self.instructions.saturating_add(1) {
                                Some(i32::from(exc))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(exc) = rec_exc {
                            let ret = addr.wrapping_add(2);
                            self.retire_one(addr);
                            if self.try_enter(exc, ret) {
                                self.sync_due_links();
                                self.disarm_step();
                                return;
                            }
                        }
                        let _ = self.write_thumb_pc(addr.wrapping_add(2));
                        self.retire_one(addr);
                        self.disarm_step();
                        return;
                    }
                    if self.wake_armed || self.ext_timer_cycles().is_some() {
                        self.advance_to_wakeup();
                    }
                    match self.pending_exception() {
                        Ok(Some(exc)) => {
                            let ret = addr.wrapping_add(2);
                            if self.try_enter(exc, ret) {
                                self.sync_due_links();
                                self.disarm_step();
                                return;
                            }
                            self.restore_clocks();
                            self.disarm_step();
                            self.fault = true;
                            self.fault_text = format!("exception {exc} escalated to lockup");
                            self.stop_detail = self.fault_text.clone();
                            self.emu_stop();
                            return;
                        }
                        Ok(None) => {
                            let _ = self.write_thumb_pc(addr.wrapping_add(2));
                            self.retire_one(addr);
                            self.disarm_step();
                            return;
                        }
                        Err(()) => {
                            self.restore_clocks();
                            self.disarm_step();
                            self.fault = true;
                            self.fault_text = "could not read exception state".to_string();
                            self.stop_detail = self.fault_text.clone();
                            self.emu_stop();
                            return;
                        }
                    }
                }
                Err(()) => {
                    self.restore_clocks();
                    self.disarm_step();
                    self.fault = true;
                    self.fault_text = "could not read exception state".to_string();
                    self.stop_detail = self.fault_text.clone();
                    self.emu_stop();
                    return;
                }
            }
        }
        if !inside_it {
            match self.pending_exception() {
                Err(()) => {
                    self.restore_clocks();
                    self.disarm_step();
                    if self.hostless {
                        self.fault = true;
                        self.fault_text = "could not read exception state".to_string();
                        self.stop_detail = self.fault_text.clone();
                        self.emu_stop();
                    } else {
                        self.call_slow(addr as u64, size);
                    }
                    return;
                }
                Ok(Some(exc)) => {
                    if self.try_enter(exc, addr) {
                        self.sync_due_links();
                        self.disarm_step();
                        return;
                    }
                    self.restore_clocks();
                    self.disarm_step();
                    if self.hostless {
                        self.fault = true;
                        self.fault_text = format!("exception {exc} escalated to lockup");
                        self.stop_detail = self.fault_text.clone();
                        self.emu_stop();
                    } else {
                        self.call_slow(addr as u64, size);
                    }
                    return;
                }
                Ok(None) => {}
            }
        }
        if self.hostless && !inside_it {
            if let Some(end) = it_span(addr, half, |pc| self.read_u16(pc)) {
                self.arm_it_block(addr, half, end);
            }
        }
        self.sync_due_links();
        match self.consume_return(addr) {
            ReturnAction::Taken => {
                if self.it_end != 0 {
                    self.clear_it_block();
                }
                self.disarm_step();
                return;
            }
            ReturnAction::Fallback => {
                self.restore_clocks();
                self.disarm_step();
                self.call_slow(addr as u64, size);
                return;
            }
            ReturnAction::Branch => {
                let taken = self.idle_take(1);
                if taken == 1 {
                    self.retire_one(addr);
                }
                self.disarm_step();
                if self.idle_halted {
                    self.emu_stop();
                }
                return;
            }
            ReturnAction::None => {}
        }
        self.stack_lazy_fp(addr);
        if self.fault {
            self.disarm_step();
            return;
        }
        let taken = self.idle_take(1);
        if taken == 1 {
            self.retire_one(addr);
        }
        if self.idle_halted {
            self.disarm_step();
            self.emu_stop();
            return;
        }
    }

    fn retire_one(&mut self, pc: u32) {
        self.note_retired(pc);
        self.instructions += 1;
        self.shadow_live = true;
        if self.retire_budget != UNLIM {
            self.retire_budget = self.retire_budget.saturating_sub(1);
            self.retire_consumed += 1;
        }
    }

    fn try_enter(&mut self, exc: i32, return_pc: u32) -> bool {
        // Python still owns FPU entry when a host is attached. A hostless
        // Cortex-M4F stacks the extended frame itself.
        if (self.fpu && !self.hostless)
            || self.reg_control == 0
            || self.reg_lr == 0
            || self.reg_r0 == 0
        {
            return false;
        }
        if !(0..272).contains(&exc) || self.active[exc as usize] != 0 {
            return false;
        }
        self.stacks_need_align = true;
        let Some(xpsr) = self.r32(self.reg_xpsr) else { return false };
        let Some(control) = self.r32(self.reg_control) else { return false };
        let Some(r0) = self.gpr(0) else { return false };
        let Some(r1) = self.gpr(1) else { return false };
        let Some(r2) = self.gpr(2) else { return false };
        let Some(r3) = self.gpr(3) else { return false };
        let Some(r12) = self.gpr(12) else { return false };
        let Some(lr) = self.gpr(14) else { return false };
        let ipsr = xpsr & 0x1FF;
        let in_handler = ipsr != 0;
        let use_psp = !in_handler && (control & 2) != 0;
        let extended = self.hostless && self.fpu && self.fpca && self.fpccr & (1 << 31) != 0;
        let mut exc_lr = if in_handler {
            0xFFFFFFF1
        } else if use_psp {
            0xFFFFFFFD
        } else {
            0xFFFFFFF9
        };
        if extended {
            exc_lr &= !0x10;
        }
        let bank = if use_psp { self.reg_psp } else { self.reg_msp };
        let Some(raw_sp) = self.r32(bank) else { return false };
        let bank_sp = raw_sp & !3;
        let vector_addr = self.vtor.wrapping_add((exc as u32).wrapping_mul(4));
        let Some(vector) = self.read_u32(vector_addr) else { return false };
        if vector & 1 == 0 {
            return false;
        }
        let align = if self.ccr & (1 << 9) != 0 && bank_sp & 4 != 0 {
            1u32
        } else {
            0
        };
        let frame_bytes = if extended { 0x68 } else { 32 };
        let frame = bank_sp.wrapping_sub(align.wrapping_mul(4).wrapping_add(frame_bytes));
        let stacked = (xpsr & !(1 << 9)) | (align << 9);
        let mut blob = [0u8; 32];
        for (slot, word) in [r0, r1, r2, r3, r12, lr, return_pc & !1, stacked].into_iter().enumerate() {
            blob[slot * 4..slot * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        if !self.write_bytes(frame, &blob) {
            return false;
        }
        if extended && !self.open_fp_frame(frame, in_handler, control) {
            return false;
        }
        let Some(msp_now) = self.r32(self.reg_msp) else {
            return false;
        };
        let handler_sp = if use_psp { msp_now & !3 } else { frame };
        if use_psp {
            if !self.w_reg(self.reg_psp, frame) {
                return false;
            }
        } else if !self.w_reg(self.reg_msp, frame) {
            return false;
        }
        if !self.w_reg(self.reg_control, control & !2) {
            return false;
        }
        if !self.w_reg(self.reg_msp, handler_sp) || !self.w_reg(self.reg_sp, handler_sp) {
            return false;
        }
        let new_xpsr = (xpsr & !0x1FF & !(ITSTATE as u32)) | (1 << 24) | ((exc as u32) & 0x1FF);
        if !self.w_reg(self.reg_xpsr, new_xpsr) || !self.w_reg(self.reg_lr, exc_lr) {
            return false;
        }
        self.active[exc as usize] = 1;
        if crate::diag::enabled() {
            let st=self.systick_index.and_then(|i|match &self.devs[i]{Dev::SysTick(st)=>Some(st.val),_=>None});
            crate::diag::push(format!("IRQ {} return={:#x} systick={:?} insns={} cont={:x?}",exc,return_pc,st,self.instructions,self.block_continuation));
            crate::diag::mark_irq();
        }

        if self.replay_active
            && self.replay_irq_cursor < self.replay_irqs.len()
            && i32::from(self.replay_irqs[self.replay_irq_cursor].1) == exc
        {
            self.replay_irq_cursor += 1;
        }
        self.clear_exc_pending(exc);
        self.refresh_handler();
        self.clear_it_block();
        self.shadow_live = true;
        self.exc_entries += 1;
        self.stacks_need_align = true;
        self.redirect_to(vector & !1);
        true
    }

    fn consume_return(&mut self, addr: u32) -> ReturnAction {
        // A failed IT predicate must not intercept EXC_RETURN: Unicorn skips
        // the instruction, and treating it as a return would clobber LR/PC.
        let predicated = self.it_predicate_at(addr);
        if predicated == Some(false) {
            return ReturnAction::None;
        }
        let Some(first) = self.read_u16(addr) else { return ReturnAction::None };
        let wide = first & 0xFFD0 == 0xE890;
        let second = if wide {
            match self.read_u16(addr.wrapping_add(2)) {
                Some(word) => word,
                None => return ReturnAction::Fallback,
            }
        } else {
            0
        };
        if !is_return_candidate(first, wide, second) {
            return ReturnAction::None;
        }
        let peeked = if wide {
            match self.peek_wide(first, second) {
                Ok(Some(pop)) => Some(pop),
                Ok(None) => return ReturnAction::Branch,
                Err(()) => return ReturnAction::Fallback,
            }
        } else if first & 0xFE00 == 0xBC00 && first & 0x0100 != 0 {
            match self.peek_pop(first) {
                Ok(Some(pop)) => Some(pop),
                Ok(None) => return ReturnAction::Branch,
                Err(()) => return ReturnAction::Fallback,
            }
        } else {
            let rm = ((first >> 3) & 0xF) as u32;
            match self.gpr(rm) {
                Some(value) => Some(ReturnPeek { value, pop: None }),
                None => return ReturnAction::Fallback,
            }
        };
        let Some(peek) = peeked else { return ReturnAction::Branch };
        if !looks_like_exc_return(peek.value) {
            return ReturnAction::Branch;
        }
        let Some(ipsr) = self.r32(self.reg_xpsr).map(|v| v & 0x1FF) else { return ReturnAction::Fallback };
        if ipsr == 0 {
            self.fail_return("EXC_RETURN used outside handler mode");
            return ReturnAction::Taken;
        }
        if let Some(reason) = exc_return_error(peek.value, self.fpu) {
            self.fail_return(&reason);
            return ReturnAction::Taken;
        }
        if predicated == Some(true) {
            // Drop the handler ITSTATE before the return redirect so Unicorn
            // does not keep predicating instructions after the restored PC.
            self.clear_itstate();
        }
        if !self.exception_return(peek.value, peek.pop.as_ref()) {
            return ReturnAction::Fallback;
        }
        ReturnAction::Taken
    }

    fn peek_pop(&mut self, first: u16) -> Result<Option<ReturnPeek>, ()> {
        let mut regs = [0u8; 9];
        let mut n = 0usize;
        for i in 0..8 {
            if first & (1 << i) != 0 {
                regs[n] = i as u8;
                n += 1;
            }
        }
        regs[n] = 15;
        n += 1;
        let Some(sp) = self.r32(self.reg_sp) else { return Err(()) };
        let sp = sp & !3;
        let mut values = [0u32; 15];
        let mut mask = 0u16;
        for slot in 0..n {
            let reg = regs[slot];
            let Some(word) = self.read_u32(sp.wrapping_add((slot as u32) * 4)) else { return Err(()) };
            if reg == 15 {
                let pop = SoftPop {
                    values,
                    mask,
                    writeback: Some(13),
                    new_base: sp.wrapping_add((n as u32) * 4),
                };
                return Ok(Some(ReturnPeek { value: word, pop: Some(pop) }));
            }
            values[reg as usize] = word;
            mask |= 1 << reg;
        }
        Ok(None)
    }

    /// Thumb-2 `LDMIA` / `POP.W` with PC in the list. Same order as the Python NVIC peek.
    fn peek_wide(&mut self, first: u16, second: u16) -> Result<Option<ReturnPeek>, ()> {
        if second & (1 << 15) == 0 {
            return Ok(None);
        }
        let rn = u32::from(first & 0xF);
        let Some(base) = self.gpr(rn) else { return Err(()) };
        let mut regs = [0u8; 16];
        let mut n = 0usize;
        for i in 0..13 {
            if second & (1 << i) != 0 {
                regs[n] = i as u8;
                n += 1;
            }
        }
        if second & (1 << 14) != 0 {
            regs[n] = 14;
            n += 1;
        }
        regs[n] = 15;
        n += 1;
        let mut values = [0u32; 15];
        let mut mask = 0u16;
        for slot in 0..n {
            let reg = regs[slot];
            let Some(word) = self.read_u32(base.wrapping_add((slot as u32) * 4)) else { return Err(()) };
            if reg == 15 {
                let writeback = if (first >> 5) & 1 != 0 { Some(rn as u8) } else { None };
                let pop = SoftPop {
                    values,
                    mask,
                    writeback,
                    new_base: base.wrapping_add((n as u32) * 4),
                };
                return Ok(Some(ReturnPeek { value: word, pop: Some(pop) }));
            }
            if (reg as usize) < 15 {
                values[reg as usize] = word;
                mask |= 1 << reg;
            }
        }
        Ok(None)
    }

    fn exception_return(&mut self, exc_return: u32, pop: Option<&SoftPop>) -> bool {
        let extended = self.fpu && exc_return & 0x10 == 0;
        if extended && !self.hostless {
            return false;
        }
        let Some(xpsr) = self.r32(self.reg_xpsr) else { return false };
        let current = xpsr & 0x1FF;
        if current == 0 {
            self.fail_return("EXC_RETURN used outside handler mode");
            return true;
        }
        let to_thread = exc_return & 0x8 != 0;
        let to_psp = exc_return & 0x4 != 0;
        if to_thread && self.ccr & 1 == 0 {
            let other = self.active.iter().enumerate().find(|(exc, flag)| **flag != 0 && *exc as u32 != current).map(|(exc, _)| exc);
            if let Some(other) = other {
                self.fail_return(&format!("exception return to thread while exception {other} is still active"));
                return true;
            }
        }
        let bank = if to_psp { self.reg_psp } else { self.reg_msp };
        let Some(bank_sp) = self.r32(bank) else { return false };
        let mut frame_sp = bank_sp & !3;
        if let Some(pop) = pop {
            // The software pop runs before the hardware unstack. A stack
            // writeback (POP / POP.W) moves the frame; an LDMIA from some
            // other register leaves MSP/PSP where they were.
            if !to_psp && pop.writeback == Some(13) {
                frame_sp = pop.new_base & !3;
            }
        }
        let Some(blob) = self.read_bytes(frame_sp, 32) else {
            self.fail_return(&format!("exception return could not unstack at {frame_sp:#x}"));
            return true;
        };
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = u32::from_le_bytes(blob[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let stacked = words[7];
        if stacked & (1 << 24) == 0 {
            self.fail_return("exception return stacked xPSR.T is clear");
            return true;
        }
        if self.fpu && self.hostless {
            if extended {
                if self.fpccr & 1 != 0 {
                    self.fpccr &= !1;
                } else if !self.read_fp_context(frame_sp.wrapping_add(32)) {
                    self.fail_return("exception return could not unstack floating-point context");
                    return true;
                }
                self.fpca = true;
            } else {
                self.fpca = false;
            }
            self.mirror_fpca();
        }
        if let Some(pop) = pop {
            for reg in 0..15u32 {
                if pop.mask & (1 << reg) != 0 && !self.w_gpr(reg, pop.values[reg as usize]) {
                    return false;
                }
            }
            if let Some(wb) = pop.writeback {
                if !self.w_gpr(u32::from(wb), pop.new_base) {
                    return false;
                }
            }
        }
        let frame_bytes = if extended { 0x68 } else { 32 };
        let new_sp = frame_sp
            .wrapping_add(frame_bytes)
            .wrapping_add(if stacked & (1 << 9) != 0 { 4 } else { 0 });
        for (reg, value) in [
            (0u32, words[0]),
            (1, words[1]),
            (2, words[2]),
            (3, words[3]),
            (12, words[4]),
            (14, words[5]),
        ] {
            let value = if reg == 14 && pop.is_none() && self.hostless {
                // `bx lr` has not retired yet. Leave a Thumb return address in
                // LR so Unicorn branches to the stacked PC, including inside an
                // IT span. The real thread LR is restored before the next
                // instruction at that PC.
                self.pending_lr = Some(words[5]);
                (words[6] & !1) | 1
            } else {
                value
            };
            if !self.w_gpr(reg, value) {
                return false;
            }
        }
        if (current as usize) < self.active.len() {
            self.active[current as usize] = 0;
        }
        if current != 2 && !self.w_reg(self.reg_faultmask, 0) {
            return false;
        }
        let Some(saved_msp) = self.r32(self.reg_msp) else { return false };
        let new_xpsr = (stacked & !(1 << 9)) | (1 << 24);
        if !self.w_reg(self.reg_xpsr, new_xpsr) {
            return false;
        }
        let Some(mut control) = self.r32(self.reg_control) else { return false };
        if to_psp {
            control |= 2;
            if !self.w_reg(self.reg_psp, new_sp) || !self.w_reg(self.reg_control, control) || !self.w_reg(self.reg_sp, new_sp) {
                return false;
            }
            if self.r32(self.reg_msp).unwrap_or(saved_msp) != (saved_msp & !3) && !self.w_reg(self.reg_msp, saved_msp) {
                return false;
            }
        } else {
            control &= !2;
            if !self.w_reg(self.reg_control, control) || !self.w_reg(self.reg_msp, new_sp) || !self.w_reg(self.reg_sp, new_sp) {
                return false;
            }
        }
        self.refresh_handler();
        self.shadow_live = true;
        self.exc_returns += 1;
        self.stacks_need_align = true;
        self.redirect_to(words[6] & !1);
        true
    }

    /// Complete an exception return after the branch to the magic return
    /// address has already executed.
    ///
    /// With no instruction hook, `bx lr`, `pop {.., pc}`, `ldr pc`, and the
    /// Thumb-2 PC loads run natively. When the loaded PC is an EXC_RETURN
    /// value, the core raises an exception instead of fetching it. At that
    /// point any software pop has already written its registers and updated
    /// SP, so the hardware unstack starts at the current banked SP.
    /// Returns the stacked PC to resume at, or `None` when `pc` is not a
    /// magic return address.
    pub fn native_exception_return(&mut self, pc: u32) -> Option<u32> {
        if !self.native_blocks_only() {
            return None;
        }
        let magic = pc | 1;
        if !looks_like_exc_return(magic) || pc < 0xFFFF_FFE0 {
            return None;
        }
        let magic = if pc & 1 == 0 { pc | 1 } else { pc };
        // Drop the fault recorded for the magic fetch.
        self.fault = false;
        if self.fault_text.starts_with("exception ") || self.fault_text.contains("fetch") {
            self.fault_text.clear();
        }
        if self.stop_detail.starts_with("exception ") || self.stop_detail.contains("fetch") {
            self.stop_detail.clear();
        }
        let ipsr = self.r32(self.reg_xpsr).map(|v| v & 0x1FF).unwrap_or(0);
        if ipsr == 0 {
            self.fail_return("EXC_RETURN used outside handler mode");
            return None;
        }
        if let Some(reason) = exc_return_error(magic, self.fpu) {
            self.fail_return(&reason);
            return None;
        }
        self.clear_itstate();
        if !self.exception_return(magic, None) {
            self.fail_return("exception return could not be completed");
            return None;
        }
        // The branch has retired, so LR is the stacked thread LR directly.
        if let Some(lr) = self.pending_lr.take() {
            let _ = self.w_gpr(14, lr);
        }
        let target = self.redirect_pc & !1;
        self.redirect_valid = false;
        self.redirect_restart = None;
        Some(target)
    }

    /// First coprocessor instruction after a lazy exception writes the
    /// caller's S0-S15, then marks this context as using the FPU.
    fn stack_lazy_fp(&mut self, addr: u32) {
        if !self.hostless || !self.fpu || self.fault {
            return;
        }
        let Some(half) = self.read_u16(addr) else {
            return;
        };
        if half & 0xFC00 != 0xEC00 {
            return;
        }
        if self.fpccr & 1 != 0 {
            if !self.write_fp_context(self.fpcar) {
                self.fail_return("could not stack floating-point context");
                return;
            }
            self.fpccr &= !1;
        }
        if !self.fpca {
            self.fpca = true;
            self.mirror_fpca();
        }
    }

    fn open_fp_frame(&mut self, frame: u32, in_handler: bool, control: u32) -> bool {
        self.fpcar = frame.wrapping_add(0x20);
        let mut fpccr = self.fpccr & !((1 << 3) | (1 << 1) | 1);
        if !in_handler {
            fpccr |= 1 << 3;
        }
        if control & 1 != 0 {
            fpccr |= 1 << 1;
        }
        if fpccr & (1 << 30) != 0 {
            fpccr |= 1;
            self.fpccr = fpccr;
        } else {
            self.fpccr = fpccr;
            if !self.write_fp_context(self.fpcar) {
                return false;
            }
        }
        self.fpca = false;
        self.mirror_fpca();
        true
    }

    fn write_fp_context(&self, addr: u32) -> bool {
        let mut words = [0u32; 18];
        for index in 0..16u32 {
            let Some(value) = self.reg_read(UC_ARM_REG_S0 + index) else {
                return false;
            };
            words[index as usize] = value as u32;
        }
        let Some(fpscr) = self.reg_read(UC_ARM_REG_FPSCR) else {
            return false;
        };
        words[16] = fpscr as u32;
        let mut blob = [0u8; 72];
        for (index, word) in words.iter().enumerate() {
            blob[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.mem_write(addr as u64, blob.as_ptr() as *const c_void, blob.len())
    }

    fn read_fp_context(&mut self, addr: u32) -> bool {
        let Some(blob) = self.read_bytes(addr, 68) else {
            return false;
        };
        if blob.len() != 68 {
            return false;
        }
        for index in 0..16u32 {
            let word = u32::from_le_bytes(
                blob[index as usize * 4..index as usize * 4 + 4]
                    .try_into()
                    .unwrap(),
            );
            if !self.reg_write(UC_ARM_REG_S0 + index, word as u64) {
                return false;
            }
        }
        let fpscr = u32::from_le_bytes(blob[64..68].try_into().unwrap());
        self.reg_write(UC_ARM_REG_FPSCR, fpscr as u64)
    }

    fn mirror_fpca(&mut self) {
        let Some(mut control) = self.r32(self.reg_control) else {
            return;
        };
        if self.fpca {
            control |= 4;
        } else {
            control &= !4;
        }
        let _ = self.w_reg(self.reg_control, control);
    }

    fn fpu_word(&self, owner: &str) -> u32 {
        match owner {
            "cpacr" => self.cpacr & 0x00F0_0000,
            "fpccr" => self.fpccr | FPU_READY,
            "fpcar" => self.fpcar & !7,
            "fpdscr" => self.fpdscr,
            "mvfr0" => 0x1011_0021,
            "mvfr1" => 0x1100_0011,
            _ => 0,
        }
    }

    fn fpu_write(&mut self, owner: &str, addr: u32, size: u32, value: u32) {
        let base = match owner {
            "cpacr" => 0xE000_ED88,
            "fpccr" => 0xE000_EF34,
            "fpcar" => 0xE000_EF38,
            "fpdscr" => 0xE000_EF3C,
            _ => return,
        };
        let shift = 8 * (addr - base);
        let field = mask(size) << shift;
        let bits = (value & mask(size)) << shift;
        let (cur, limit) = match owner {
            "cpacr" => (self.cpacr, 0x00F0_0000u32),
            "fpccr" => (self.fpccr, (1 << 31) | (1 << 30)),
            "fpcar" => (self.fpcar, 0xFFFF_FFF8),
            "fpdscr" => (self.fpdscr, 0xFC00_0000),
            _ => return,
        };
        let writable = field & limit;
        let next = (cur & !writable) | (bits & writable);
        match owner {
            "cpacr" => self.cpacr = next,
            "fpccr" => self.fpccr = next,
            "fpcar" => self.fpcar = next,
            "fpdscr" => self.fpdscr = next,
            _ => {}
        }
    }

    fn fail_return(&mut self, text: &str) {
        self.fault = true;
        self.fault_text = text.to_string();
        self.emu_stop();
    }

    fn clear_exc_pending(&mut self, exc: i32) {
        match exc {
            2 => self.nmi = false,
            14 => self.pendsv = false,
            15 => self.systick_nvic = false,
            n if n >= 16 => self.set_ext_pending((n - 16) as usize, false),
            _ => {}
        }
    }

    fn refresh_handler(&mut self) {
        self.in_handler = self.active.iter().any(|flag| *flag != 0);
    }

    fn redirect_to(&mut self, pc: u32) {
        let pc = pc & !1;
        self.redirect_valid = true;
        self.redirect_pc = pc;
        self.redirect_restart = None;
        self.call_redirect(1, pc);
        let _ = self.write_thumb_pc(pc);
    }

    /// Pending hostless resume PC from a `redirect_valid` miss, if one is waiting.
    ///
    /// Consumes the target. `None` after `arm_run`, after a matching landing,
    /// and when the miss happened on a hosted engine.
    pub fn take_redirect_restart(&mut self) -> Option<u32> {
        self.redirect_restart.take()
    }

    fn write_thumb_pc(&mut self, pc: u32) -> bool {
        let Some(xpsr) = self.r32(self.reg_xpsr) else { return false };
        if !self.w_reg(self.reg_xpsr, xpsr | (1 << 24)) {
            return false;
        }
        self.reg_write(self.reg_pc, ((pc & !1) | 1) as u64)
    }

    fn write_sp(&mut self, value: u32) -> bool {
        let value = value & !3;
        let Some(xpsr) = self.r32(self.reg_xpsr) else { return false };
        let Some(control) = self.r32(self.reg_control) else { return false };
        if !self.w_reg(self.reg_sp, value) {
            return false;
        }
        if xpsr & 0x1FF == 0 && control & 2 != 0 {
            self.w_reg(self.reg_psp, value)
        } else {
            self.w_reg(self.reg_msp, value)
        }
    }

    fn gpr(&self, index: u32) -> Option<u32> {
        let reg = match index {
            0..=12 => self.reg_r0.wrapping_add(index),
            13 => self.reg_sp,
            14 => self.reg_lr,
            15 => self.reg_pc,
            _ => return None,
        };
        if reg == 0 {
            return None;
        }
        self.r32(reg)
    }

    fn w_gpr(&mut self, index: u32, value: u32) -> bool {
        match index {
            13 => self.write_sp(value),
            15 => self.write_thumb_pc(value),
            _ => {
                let Some(reg) = (match index {
                    0..=12 => Some(self.reg_r0.wrapping_add(index)),
                    14 => Some(self.reg_lr),
                    _ => None,
                }) else {
                    return false;
                };
                if reg == 0 {
                    return false;
                }
                self.w_reg(reg, value)
            }
        }
    }

    fn r32(&self, reg: u32) -> Option<u32> {
        self.reg_read(reg).map(|value| value as u32)
    }

    fn w_reg(&mut self, reg: u32, value: u32) -> bool {
        let value = if reg == self.reg_sp || reg == self.reg_msp || reg == self.reg_psp {
            value & !3
        } else {
            value
        };
        self.reg_write(reg, value as u64)
    }

    fn read_u16(&self, addr: u32) -> Option<u16> {
        let bytes = self.read_bytes(addr, 2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&self, addr: u32) -> Option<u32> {
        let bytes = self.read_bytes(addr, 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn read_bytes(&self, addr: u32, size: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; size];
        if !self.mem_read(addr as u64, buf.as_mut_ptr() as *mut c_void, size) {
            return None;
        }
        Some(buf)
    }

    fn write_bytes(&mut self, addr: u32, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if !self.mem_write(addr as u64, bytes.as_ptr() as *const c_void, bytes.len()) {
            return false;
        }
        self.mark_dirty(addr, bytes.len() as u32);
        true
    }

    /// Finish a yielded block when no instruction hook is installed.
    ///
    /// The block runs natively. Its instructions are accounted here, the way
    /// the fast path accounts a straight block, and pending exceptions are
    /// taken at the block boundary. Exception returns are recovered after the
    /// branch reaches the magic return address, and `WFI` / `WFE` are handled
    /// when they stop emulation.
    /// Stop before `addr` runs when the instruction cap is already reached,
    /// or arrange a stop inside the block when the cap falls inside it.
    /// Returns true when the block must not run now.
    fn native_limit_gate(&mut self, addr: u32, size: u32) -> bool {
        if self.max_instructions == 0 {
            return false;
        }
        if self.instructions >= self.max_instructions {
            self.emu_stop();
            return true;
        }
        let Some((n, offs)) = self.lookup_block(addr, size).map(|ent| {
            let mut offs = [0u32; MAX_INSNS];
            for i in 0..ent.n as usize {
                offs[i] = addr + ent.off[i] as u32;
            }
            (ent.n as u32, offs)
        }) else {
            return false;
        };
        let remain = self.max_instructions - self.instructions;
        if remain >= n as u64 {
            return false;
        }
        self.limit_until = offs[remain as usize];
        self.limit_pcs = offs;
        self.limit_n = remain as u32;
        self.limit_full_n = n;
        self.limit_armed = true;
        self.emu_stop();
        true
    }

    /// With continuous blocks, a slice cut short by the instruction cap is
    /// charged and retired as the whole block it came from. The stop then
    /// suspends the rest, exactly like any other pause inside a block, so an
    /// interrupt that comes due inside the block is still delivered at the
    /// block's end and not at the cap.
    fn continuous_slice_block(&self, addr: u32) -> Option<(u32, [u32; MAX_INSNS])> {
        if !self.limit_running
            || !self.continuous_blocks
            || self.limit_preaccounted
            || self.limit_full_n <= self.limit_n
            || addr & !1 != self.limit_pcs[0] & !1
        {
            return None;
        }
        Some((self.limit_full_n, self.limit_pcs))
    }

    /// True once when a partial block stopped before running.
    pub fn take_limit_armed(&mut self) -> bool {
        let armed = self.limit_armed;
        armed && self.limit_until != 0
    }

    /// Account the instructions of a partial block that ran up to
    /// `limit_until`. Returns true when execution stopped at that address.
    pub fn finish_limit_slice(&mut self, pc: u32) -> bool {
        if !self.limit_running {
            return false;
        }
        self.limit_running = false;
        let until = self.limit_until;
        self.limit_until = 0;
        let preaccounted = std::mem::take(&mut self.limit_preaccounted);
        if pc & !1 != until {
            return false;
        }
        let n = self.limit_n;
        let offs = self.limit_pcs;
        if self.hostless {
            for i in 0..n as usize {
                let pc = offs[i];
                if self.it_end != 0 && pc >= self.it_end {
                    self.clear_it_block();
                }
                if let Some(first) = self.read_u16(pc) {
                    if let Some(end) = it_span(pc, first, |p| self.read_u16(p)) {
                        self.arm_it_block(pc, first, end);
                    }
                }
            }
        }
        if preaccounted {
            return true;
        }
        if n > 0 {
            let budget = self.peek_cycles(n);
            self.save_clocks_for_rollback(n, budget);
            let cycles = self.take_cycles(n);
            self.clock_chunk(n, cycles);
            self.observe_loop_block(pc, n);
            self.retire(n, &offs);
        }
        true
    }

    /// Resume instructions whose time was already accounted before a pause.
    /// Both fast and yielded blocks use this path.
    fn resume_block_continuation(
        &mut self,
        addr: u32,
        size: u32,
        n: u32,
        flags: u16,
        offs: &[u32; MAX_INSNS],
    ) -> Option<bool> {
        if !self.block_continuation.is_empty() {
            let mut common = 0usize;
            while common < n as usize
                && common < self.block_continuation.len()
                && self.block_continuation[common] == (offs[common] & !1)
            {
                common += 1;
            }
            if common > 0 {
                if self.native_blocks_only()
                    && !self.limit_running
                    && self.native_limit_gate(addr, size)
                {
                    return Some(true);
                }
                self.clear_step();
                self.block_continuation.drain(..common);
                if common < n as usize {
                    // The resumed translation extends beyond the original block.
                    let extra = n - common as u32;
                    let cycles = self.take_cycles(extra);
                    self.clock_chunk(extra, cycles);
                }
                self.retire(n, &offs);
                if self.limit_running {
                    self.limit_preaccounted = true;
                }
                if flags & FLAG_SP != 0 {
                    self.stacks_need_align = true;
                }
                return Some(false);
            }
            self.block_continuation.clear();
        }

        None
    }

    fn finish_yielded_native(&mut self, addr: u32, size: u32) {
        if !self.limit_running && self.native_limit_gate(addr, size) {
            return;
        }
        if self.limit_running
            && (!self.continuous_blocks || self.limit_preaccounted)
            && (self.block_continuation.is_empty() || self.limit_preaccounted)
        {
            // Partial block: accounted by `finish_limit_slice` after the stop.
            return;
        }
        if self.stacks_need_align {
            self.align_stacks();
            self.stacks_need_align = false;
        }
        let Some((n, flags, offs)) = self.lookup_block(addr, size).map(|ent| {
            let mut offs = [0u32; MAX_INSNS];
            for i in 0..ent.n as usize {
                offs[i] = addr + ent.off[i] as u32;
            }
            (ent.n as u32, ent.flags, offs)
        }) else {
            return;
        };
        if self.irq.enabled {
            self.step_sample = false;
            for i in 0..n as usize {
                self.irq_before(offs[i]);
            }
        }
        if self.fpu && flags & FLAG_FP != 0 {
            for i in 0..n as usize {
                self.stack_lazy_fp(offs[i]);
            }
            if self.fault {
                self.emu_stop();
                return;
            }
        }
        if self
            .resume_block_continuation(addr, size, n, flags, &offs)
            .is_some()
        {
            return;
        }
        let (n, offs) = self.continuous_slice_block(addr).unwrap_or((n, offs));
        let budget = self.peek_cycles(n);
        self.save_clocks_for_rollback(n, budget);
        let cycles1 = self.take_cycles(1);
        self.clock_chunk(1, cycles1);
        match self.pending_exception() {
            Err(()) => {
                self.restore_clocks();
                self.fault = true;
                self.fault_text = "could not read exception state".to_string();
                self.stop_detail = self.fault_text.clone();
                self.emu_stop();
                return;
            }
            Ok(Some(exc)) => {
                if !self.defer_open_it(addr) {
                    if self.try_enter(exc, addr) {
                        self.sync_due_links();
                        return;
                    }
                    self.restore_clocks();
                    self.fault = true;
                    self.fault_text = format!("exception {exc} escalated to lockup");
                    self.stop_detail = self.fault_text.clone();
                    self.emu_stop();
                    return;
                }
            }
            Ok(None) => {}
        }
        if n > 1 {
            let rest = self.take_cycles(n - 1);
            self.clock_chunk(n - 1, rest);
        }
        if self.limit_running && self.continuous_blocks {
            self.limit_preaccounted = true;
        }
        self.sync_due_links();
        let taken = self.idle_take(n);
        if taken > 0 {
            self.retire(taken, &offs);
        }
        if self.idle_halted || taken < n {
            self.emu_stop();
        }
        if flags & FLAG_SP != 0 {
            self.stacks_need_align = true;
        }
    }

    /// Run without the instruction-hook step gate. Yielded blocks are then
    /// finished natively by `finish_yielded_native`.
    pub fn disable_step_gate(&mut self) {
        self.step_gate = 0;
    }

    /// Handle a `WFI` / `WFE` that stopped emulation with no instruction hook.
    ///
    /// `pc` is the register PC after the hint, so the hint sits at `pc - 2`
    /// and has already retired. Returns the PC to resume at, or `None` when
    /// `pc` does not follow a hint or the run must stop.
    pub fn native_wait_hint(&mut self, pc: u32, invalid_insn: bool) -> Option<u32> {
        if !self.native_blocks_only() || self.fault || self.idle_halted {
            return None;
        }
        let pc = pc & !1;
        if pc < 2 {
            return None;
        }
        let hint = pc - 2;
        let half = self.read_u16(hint)?;
        if half != 0xBF20 && half != 0xBF30 {
            return None;
        }
        if invalid_insn && half != 0xBF20 {
            return None;
        }
        if self.boundary.is_some() {
            let kind = if half == 0xBF20 { BOUNDARY_WFE } else { BOUNDARY_WFI };
            if self.note_boundary(kind, hint) {
                return None;
            }
        }
        if self.irq.enabled {
            self.irq_before(hint);
        }
        let enter = |this: &mut Self, exc: i32| -> Option<u32> {
            if this.try_enter(exc, pc) {
                this.sync_due_links();
                let target = this.r32(this.reg_pc).unwrap_or(0) & !1;
                this.redirect_valid = false;
                return Some(target);
            }
            this.fault = true;
            this.fault_text = format!("exception {exc} escalated to lockup");
            this.stop_detail = this.fault_text.clone();
            None
        };
        match self.pending_exception() {
            Ok(Some(exc)) => return enter(self, exc),
            Ok(None) => {}
            Err(()) => {
                self.fault = true;
                self.fault_text = "could not read exception state".to_string();
                self.stop_detail = self.fault_text.clone();
                return None;
            }
        }
        if self.wake_armed || self.ext_timer_cycles().is_some() {
            self.advance_to_wakeup();
        }
        match self.pending_exception() {
            Ok(Some(exc)) => enter(self, exc),
            Ok(None) => Some(pc),
            Err(()) => {
                self.fault = true;
                self.fault_text = "could not read exception state".to_string();
                self.stop_detail = self.fault_text.clone();
                None
            }
        }
    }

    /// True when the halfword just before `pc` is `WFI` or `WFE`.
    pub fn follows_wait_hint(&mut self, pc: u32) -> bool {
        let pc = pc & !1;
        pc >= 2 && matches!(self.read_u16(pc - 2), Some(0xBF20) | Some(0xBF30))
    }

    /// Locate the instruction that raised a memory fault.
    ///
    /// Without an instruction hook the PC register can still hold the start
    /// of the translated block when a load or store faults later in that
    /// block. Starting at the reported PC, return the first load/store
    /// (matching the access direction) whose base-register address, where it
    /// can be computed, equals the fault address. Returns None when the
    /// reported PC already qualifies or no better candidate is found.
    pub fn fault_instruction_pc(&mut self, pc: u32, fault_addr: u32, write: bool) -> Option<u32> {
        if !self.native_blocks_only() {
            return None;
        }
        let pc = pc & !1;
        let mut addr = pc;
        for _ in 0..MAX_INSNS {
            let first = self.read_u16(addr)?;
            let wide = (first >> 11) >= 0x1D;
            let second = if wide {
                self.read_u16(addr.wrapping_add(2)).unwrap_or(0)
            } else {
                0
            };
            if let Some((is_write, ea)) = self.mem_access_info(addr, first, wide, second) {
                if is_write == write && ea.map_or(true, |a| a == fault_addr) {
                    return if addr == pc { None } else { Some(addr) };
                }
            }
            // Stop at control flow: the block cannot continue past it.
            if is_return_candidate(first, wide, second)
                || first & 0xF000 == 0xD000
                || first & 0xF800 == 0xE000
                || (wide && first & 0xF800 == 0xF000 && second & 0x8000 != 0)
            {
                return None;
            }
            addr = addr.wrapping_add(if wide { 4 } else { 2 });
        }
        None
    }

    /// For a load/store instruction, return (is_write, effective address).
    /// The address is None when it depends on state this does not model.
    fn mem_access_info(
        &mut self,
        addr: u32,
        first: u16,
        wide: bool,
        second: u16,
    ) -> Option<(bool, Option<u32>)> {
        if !wide {
            let top = first >> 12;
            match top {
                0b0101 => {
                    let op = (first >> 9) & 7;
                    let rm = ((first >> 6) & 7) as u32;
                    let rn = ((first >> 3) & 7) as u32;
                    let is_write = matches!(op, 0 | 1 | 2);
                    let ea = match (self.gpr_or_pc(rn, addr), self.gpr_or_pc(rm, addr)) {
                        (Some(a), Some(b)) => Some(a.wrapping_add(b)),
                        _ => None,
                    };
                    Some((is_write, ea))
                }
                0b0110 | 0b0111 => {
                    let byte = first & 0x1000 != 0;
                    let load = first & 0x0800 != 0;
                    let imm = ((first >> 6) & 0x1F) as u32;
                    let rn = ((first >> 3) & 7) as u32;
                    let off = if byte { imm } else { imm << 2 };
                    Some((!load, self.gpr_or_pc(rn, addr).map(|b| b.wrapping_add(off))))
                }
                0b1000 => {
                    let load = first & 0x0800 != 0;
                    let imm = ((first >> 6) & 0x1F) as u32;
                    let rn = ((first >> 3) & 7) as u32;
                    Some((!load, self.gpr_or_pc(rn, addr).map(|b| b.wrapping_add(imm << 1))))
                }
                0b1001 => {
                    let load = first & 0x0800 != 0;
                    let imm = (first & 0xFF) as u32;
                    let sp = self.r32(self.reg_sp);
                    Some((!load, sp.map(|b| b.wrapping_add(imm << 2))))
                }
                0b1100 => {
                    let load = first & 0x0800 != 0;
                    Some((!load, None))
                }
                0b1011 if first & 0x0600 == 0x0400 => {
                    let load = first & 0x0800 != 0;
                    Some((!load, None))
                }
                _ => None,
            }
        } else {
            if first & 0xFE00 == 0xE800 || first & 0xFE00 == 0xE900 {
                let load = first & 0x0010 != 0;
                return Some((!load, None));
            }
            if first & 0xFE00 == 0xF800 {
                let rn = (first & 0xF) as u32;
                let op1 = (first >> 5) & 7;
                let load = first & 0x0010 != 0;
                let ea = if op1 == 0 && (second & 0x0800 == 0) {
                    let rm = (second & 0xF) as u32;
                    let shift = ((second >> 4) & 3) as u32;
                    match (self.gpr_or_pc(rn, addr), self.gpr_or_pc(rm, addr)) {
                        (Some(a), Some(b)) if rm != 15 => Some(a.wrapping_add(b << shift)),
                        _ => None,
                    }
                } else if first & 0x0080 != 0 {
                    let imm = (second & 0x0FFF) as u32;
                    self.gpr_or_pc(rn, addr).map(|b| b.wrapping_add(imm))
                } else if second & 0x0800 != 0 {
                    let imm = (second & 0xFF) as u32;
                    self.gpr_or_pc(rn, addr).map(|b| {
                        if second & 0x0200 != 0 {
                            if second & 0x0400 != 0 {
                                b.wrapping_add(imm)
                            } else {
                                b.wrapping_sub(imm)
                            }
                        } else {
                            b
                        }
                    })
                } else {
                    None
                };
                return Some((!load, ea));
            }
            if first & 0xFE50 == 0xE850 || first & 0xFFF0 == 0xE840 || first & 0xFFF0 == 0xE8C0 {
                let load = first & 0x0010 != 0;
                return Some((!load, None));
            }
            None
        }
    }

    fn gpr_or_pc(&mut self, r: u32, addr: u32) -> Option<u32> {
        if r == 15 {
            Some(addr.wrapping_add(4) & !3)
        } else {
            self.r32(self.reg_r0.wrapping_add(r))
        }
    }

    /// True when this engine runs without any instruction hook.
    pub fn native_blocks_only(&self) -> bool {
        self.hostless && self.step_gate == 0
    }

    fn arm_step(&mut self) {
        if self.step_gate == 0 {
            return;
        }
        self.stepping = true;
        unsafe { *(self.step_gate as *mut u8) = 1 };
    }

    fn disarm_step(&mut self) {
        self.stepping = false;
        self.step_policy = false;
        self.step_sample = false;
        if self.step_gate != 0 {
            unsafe { *(self.step_gate as *mut u8) = 0 };
        }
    }

    pub fn emu_stop(&self) {
        if self.emu_stop == 0 || self.uc == 0 {
            return;
        }
        let stop: super::StopFn = unsafe { std::mem::transmute(self.emu_stop) };
        unsafe { stop(self.uc as *mut c_void); }
    }

    fn call_slow(&self, address: u64, size: u32) {
        if self.cbs.slow == 0 {
            return;
        }
        let slow: super::SlowFn = unsafe { std::mem::transmute(self.cbs.slow) };
        unsafe { slow(address, size, self.cbs.user) };
    }

    fn call_redirect(&self, kind: u32, pc: u32) {
        if self.cbs.redirect == 0 {
            return;
        }
        let cb: super::RedirectFn = unsafe { std::mem::transmute(self.cbs.redirect) };
        unsafe { cb(kind, pc, self.cbs.user) };
    }


    /// Defer asynchronous SysTick NVIC preemption while firmware completes early boot.
    /// Arm a wall-clock deadline enforced inside the native block/step hooks
    /// so callers can pass `timeout = 0` to `uc_emu_start` and avoid Unicorn's
    /// per-call pthread timer creation/join overhead.
    pub fn set_wall_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.wall_deadline = deadline;
        self.wall_timed_out = false;
        self.wall_check_ticks = 0;
    }

    #[inline]
    fn check_wall_deadline(&mut self) -> bool {
        let Some(dl) = self.wall_deadline else {
            return false;
        };
        self.wall_check_ticks = self.wall_check_ticks.wrapping_add(1);
        if (self.wall_check_ticks & 0x3FF) == 0 && std::time::Instant::now() >= dl {
            self.wall_timed_out = true;
            true
        } else {
            false
        }
    }

    #[inline]
    pub fn reset_timer_loop(&mut self) {
        self.timer_loop_len = 0;
        self.timer_loop_repeats = 0;
        self.timer_loop_saw_timer = false;
        self.timer_loop_non_timer_mmio = false;
    }

    /// Record a non-timer peripheral MMIO access so dependency-driven timer
    /// advancement never skips past a peripheral response wait loop.
    #[inline]
    pub fn note_non_timer_mmio(&mut self) {
        self.timer_loop_non_timer_mmio = true;
        self.timer_loop_len = 0;
        self.timer_loop_repeats = 0;
        self.timer_loop_saw_timer = false;
    }

    /// Record a modeled timer/SysTick/DWT register read in the current loop.
    #[inline]
    pub fn note_timer_read(&mut self) {
        self.timer_loop_saw_timer = true;
    }

    /// Invalidate decoded block cache entries (e.g. after soft reset,
    /// flash reprogramming, or executable memory remapping).
    #[inline]
    pub fn invalidate_time_wait_cache(&mut self) {
        for ent in &mut self.cache {
            ent.n = 0;
        }
    }

    /// Ensure `self.cache` holds an up-to-date `CacheEnt` (validated by FNV-1a
    /// hash of live bytes for mutable/RAM memory) for the basic block starting at `pc`.
    fn ensure_block_summary(&mut self, pc: u32) -> Option<(u8, u16, u16, u16)> {
        let addr = pc & !1;
        let slot = ((addr >> 1) as usize) & (self.cache.len() - 1);
        if self.cache[slot].n != 0 && self.cache[slot].addr == addr && self.in_rx(addr, self.cache[slot].size) {
            let e = &self.cache[slot];
            return Some((e.tw_flags, e.tw_written, e.tw_live_in, e.tw_load_bases));
        }
        if self.mem_read == 0 {
            return None;
        }
        let mut buf = [0u8; 128];
        if !self.mem_read(addr as u64, buf.as_mut_ptr() as *mut c_void, buf.len()) {
            return None;
        }
        let mut off = 0usize;
        while off + 2 <= buf.len() {
            let hw1 = u16::from_le_bytes([buf[off], buf[off + 1]]);
            let is_32 = (hw1 >> 11) >= 0x1D;
            let step = if is_32 && off + 4 <= buf.len() { 4 } else { 2 };
            let ends_block = if step == 2 {
                (hw1 & 0xF000) == 0xD000
                    || (hw1 & 0xF800) == 0xE000
                    || (hw1 & 0xFD00) == 0xB100
                    || (hw1 & 0xFD00) == 0xB900
                    || (hw1 & 0xFF00) == 0x4700
                    || (hw1 & 0xFE00) == 0xBD00
            } else {
                let hw2 = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
                (hw1 & 0xF800) == 0xF000 && (hw2 & 0x8000) != 0
            };
            off += step;
            if ends_block {
                break;
            }
        }
        let size = off.max(2) as u32;
        let slice = &buf[..size as usize];
        let hash = fnv(slice);
        if self.cache[slot].n != 0
            && self.cache[slot].addr == addr
            && self.cache[slot].size == size
            && self.cache[slot].hash == hash
        {
            let e = &self.cache[slot];
            return Some((e.tw_flags, e.tw_written, e.tw_live_in, e.tw_load_bases));
        }
        if !decode_into(&mut self.cache[slot], addr, size, slice, hash, &self.halts) {
            self.cache[slot].n = 0;
            return None;
        }
        let e = &self.cache[slot];
        Some((e.tw_flags, e.tw_written, e.tw_live_in, e.tw_load_bases))
    }

    /// Verify using the engine's unified byte-hashed `CacheEnt` block decoder
    /// whether the closed loop formed by `self.timer_loop_pcs[..len]` is a
    /// pure time/interrupt wait loop.
    fn is_proved_time_wait_loop(&mut self) -> bool {
        let len = self.timer_loop_len as usize;
        if len == 0 {
            return false;
        }
        let pcs = self.timer_loop_pcs;
        let mut combined_written: u16 = 0;
        let mut combined_live_in: u16 = 0;
        let mut combined_load_bases: u16 = 0;
        let mut has_load = false;
        let mut has_exit = false;
        for &pc in &pcs[..len] {
            let Some((flags, written, live_in, load_bases)) = self.ensure_block_summary(pc) else {
                return false;
            };
            if (flags & TW_SAFE) == 0 {
                return false;
            }
            if (flags & TW_HAS_LOAD) != 0 {
                has_load = true;
            }
            if (flags & TW_HAS_EXIT) != 0 {
                has_exit = true;
            }
            combined_live_in |= live_in & !combined_written;
            combined_written |= written;
            combined_load_bases |= load_bases;
        }
        has_load
            && has_exit
            && (combined_written & combined_load_bases) == 0
            && (combined_written & combined_live_in) == 0
    }

    pub fn observe_loop_block(&mut self, pc: u32, steps: u32) -> bool {
        // During initialization, every jump in virtual time is a recorded
        // action. The clock otherwise advances only with executed instructions.
        if self.continuous_blocks {
            return false;
        }
        if steps == 0 || self.in_handler || !self.has_armed_timer() {
            self.reset_timer_loop();
            return false;
        }
        if self.timer_loop_non_timer_mmio {
            self.reset_timer_loop();
            return false;
        }
        let pc = pc & !1;
        let len = self.timer_loop_len as usize;
        if self.timer_loop_pcs[..len].contains(&pc) {
            self.timer_loop_repeats = self.timer_loop_repeats.saturating_add(1);
            if self.timer_loop_repeats >= 4 {
                if self.is_proved_time_wait_loop() {
                    self.timer_loop_repeats = 0;
                    return self.advance_to_timer_wakeup();
                }
                // Finite computation or state-mutating loop: continue under normal
                // instruction-driven virtual time without advancing the clock.
                self.timer_loop_repeats = 4;
            }
        } else if len < self.timer_loop_pcs.len() {
            self.timer_loop_pcs[len] = pc;
            self.timer_loop_len += 1;
            self.timer_loop_repeats = 0;
        } else {
            self.timer_loop_pcs[0] = pc;
            self.timer_loop_len = 1;
            self.timer_loop_repeats = 0;
            self.timer_loop_saw_timer = false;
        }
        false
    }

    pub fn set_systick_deferred(&mut self, deferred: bool) {
        self.systick_deferred = deferred;
        if deferred {
            self.systick_nvic = false;
        }
    }

    /// Arm deterministic replay of recorded MMIO read values and exact
    /// asynchronous exception entries (ARM exception numbers: 2=NMI, 14=PendSV,
    /// 15=SysTick, 16+N=external IRQ N) on the shared instruction clock.
    pub fn set_event_replay(&mut self, mmio_reads: Vec<(u32, u32)>, irqs: Vec<(u64, u16)>) {
        let tagged = irqs.into_iter().map(|(i, e)| (i, e, false)).collect();
        self.set_event_replay_with_wfi(mmio_reads, tagged);
    }

    /// Arm deterministic replay with explicit WFI-wakeup flags on recorded exceptions.
    pub fn set_event_replay_with_wfi(
        &mut self,
        mmio_reads: Vec<(u32, u32)>,
        irqs: Vec<(u64, u16, bool)>,
    ) {
        self.replay_mmio = mmio_reads;
        self.replay_mmio_cursor = 0;
        self.replay_irqs = irqs;
        self.replay_irq_cursor = 0;
        self.replay_divergence = None;
        self.replay_active = true;
    }

    /// First recorded MMIO timeline divergence (insn, expected_addr, actual_addr), if any.
    pub fn replay_divergence(&self) -> Option<(u64, u32, u32)> {
        self.replay_divergence
    }

    /// Disarm recorded event replay.
    pub fn clear_event_replay(&mut self) {
        self.replay_active = false;
        self.replay_mmio.clear();
        self.replay_mmio_cursor = 0;
        self.replay_irqs.clear();
        self.replay_irq_cursor = 0;
    }

    /// Register a callback invoked before every host-side `mem_write` on this engine.
    pub fn set_mem_write_note(&mut self, note: Option<extern "C" fn(*mut c_void, u64, usize)>) {
        self.mem_write_note = note;
    }

    /// Install or replace the persistent MMIO extension owned by this engine.
    pub fn set_mmio_extension(
        &mut self,
        ext: Option<Box<dyn MmioExtension>>,
    ) -> Option<Box<dyn MmioExtension>> {
        std::mem::replace(&mut self.mmio_ext, ext)
    }

    /// Borrow the installed MMIO extension, if any.
    pub fn mmio_extension(&self) -> Option<&dyn MmioExtension> {
        self.mmio_ext.as_deref()
    }

    /// Mutably borrow the installed MMIO extension, if any.
    pub fn mmio_extension_mut(&mut self) -> Option<&mut (dyn MmioExtension + 'static)> {
        self.mmio_ext.as_deref_mut()
    }

    /// Capture a snapshot of the installed MMIO extension, if any.
    pub fn capture_mmio_extension_snapshot(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.mmio_ext.as_ref().and_then(|ext| ext.capture_snapshot())
    }

    /// Restore the installed MMIO extension from a captured snapshot, if both exist.
    pub fn restore_mmio_extension_snapshot(
        &mut self,
        snap: Option<&Arc<dyn Any + Send + Sync>>,
    ) -> Result<(), String> {
        match (self.mmio_ext.as_mut(), snap) {
            (Some(ext), Some(snap)) => ext.restore_snapshot(snap.as_ref()),
            (Some(_), None) => Ok(()),
            (None, Some(_)) => Err("snapshot carries MMIO extension state but no extension is installed".to_string()),
            (None, None) => Ok(()),
        }
    }

    /// Reset transient per-run state on the installed MMIO extension, if any.
    pub fn begin_mmio_extension_run(&mut self) {
        if let Some(ext) = self.mmio_ext.as_mut() {
            ext.begin_run();
        }
    }

    pub fn on_mmio_read(&mut self, addr: u32, size: u32) -> Option<u32> {
        if self.delegate {
            return None;
        }
        if self.replay_active && self.replay_mmio_cursor < self.replay_mmio.len() {
            let (rec_addr, rec_val) = self.replay_mmio[self.replay_mmio_cursor];
            if rec_addr == addr {
                self.replay_mmio_cursor += 1;
                return Some(rec_val);
            } else if self.replay_divergence.is_none() {
                self.replay_divergence = Some((self.instructions, rec_addr, addr));
            }
        }
        if self.mmio_ext.is_some() && self.in_bitband(addr) {
            if let Some((canon_word, bit_pos)) = self.bitband_word_bit(addr, size) {
                return self.on_mmio_read(canon_word, 4).map(|w| (w >> bit_pos) & 1);
            }
            // SRAM bit-band alias: read directly from guest RAM without polluting mmio_ext.
            return self.dev_read(addr, size);
        }
        if self.mmio_ext.is_some() {
            let supplies = self.mmio_ext.as_ref().is_some_and(|e| e.supplies_input());
            let role = if supplies { Some(self.classify_mmio(addr)) } else { None };
            if let Some(ext) = self.mmio_ext.as_mut() {
                let value = match role {
                    Some(role) => ext.pre_read_with_role(addr, size, role),
                    None => ext.pre_read(addr, size),
                };
                if let Some(v) = value {
                    // Latch external events into the interrupt controller so the
                    // pending bits remain until firmware acknowledges them.
                    if let Some(index) = self.find_dev(addr) {
                        if let Dev::Exti(e) = &mut self.devs[index] {
                            let offset = addr.wrapping_sub(e.base);
                            if let Some(word) = word_of(offset, size, e.size) {
                                if word == 0x14 {
                                    let shift = 8 * (offset - word);
                                    let enabled = e.word_value(0x00) | e.word_value(0x04);
                                    let events = (v << shift) & enabled;
                                    let pending = e.word_value(0x14) | events;
                                    e.set_word(0x14, pending);
                                    return Some(extract(pending, offset, size, word));
                                }
                            }
                        }
                    }
                    return Some(v);
                }
            }
        }
        self.note_counter_poll(addr);
        // Bit-band aliases of these windows stay on the Python poll path.
        // A direct access is answered here, including the ready-bit satisfier.
        let native = if !self.in_bitband(addr) {
            if let Some(index) = self.sticky_at(addr) {
                self.read_sticky_guest(index, addr, size)
            } else if let Some(index) = self.unmodeled_at(addr, size) {
                self.read_unmodeled_guest(index, addr, size)
            } else {
                self.dev_read(addr, size)
            }
        } else {
            self.dev_read(addr, size)
        };
        if self.mmio_ext.is_some() {
            let role = self.classify_mmio(addr);
            let modeled = self.is_modeled_mmio(addr);
            if let Some(ext) = self.mmio_ext.as_mut() {
                let native_val = native.unwrap_or(0);
                if let Some(v) = ext.post_read(addr, size, modeled, role, native_val) {
                    return Some(v);
                }
            }
        }
        native
    }

    fn note_counter_poll(&mut self, addr: u32) {
        if self.counter_io_addr(addr) {
            self.counter_polls = 0;
            self.counter_poll_addr = 0;
            return;
        }
        let Some(key) = self.counter_poll_key(addr) else {
            return;
        };
        if self.counter_poll_addr == key {
            self.counter_polls = self.counter_polls.saturating_add(1);
        } else {
            self.counter_poll_addr = key;
            self.counter_polls = 1;
        }
        if self.counter_polls > COUNTER_POLL_THRESHOLD {
            self.fast_forward_counter(key);
        }
    }

    fn counter_io_addr(&self, addr: u32) -> bool {
        let Some(index) = self.find_dev(addr) else {
            return false;
        };
        matches!(
            self.devs[index],
            Dev::Usart(_) | Dev::Bus(_) | Dev::Usb(_) | Dev::UsbFs(_)
        )
    }

    fn counter_poll_key(&self, addr: u32) -> Option<u32> {
        if addr == 0xE000_E010 || addr == 0xE000_E018 {
            return Some(0xE000_E010);
        }
        if addr == 0xE000_1004 {
            let Some(index) = self.dwt_index else {
                return None;
            };
            let Dev::Dwt(dwt) = &self.devs[index] else {
                return None;
            };
            return if dwt.ctrl & 1 != 0 {
                Some(0xE000_1004)
            } else {
                None
            };
        }
        let index = self.find_dev(addr)?;
        let Dev::Tim(tim) = &self.devs[index] else {
            return None;
        };
        if addr.wrapping_sub(tim.base) == 0x24 && tim.cells.get(0) & 1 != 0 {
            Some(tim.base + 0x24)
        } else {
            None
        }
    }

    fn fast_forward_counter(&mut self, key: u32) {
        let shift = (self.counter_polls - COUNTER_POLL_THRESHOLD).min(12);
        let ticks = 1u32 << shift;
        let cycles = if key == 0xE000_E010 || key == 0xE000_1004 {
            ticks
        } else {
            let Some(index) = self.find_dev(key) else {
                return;
            };
            let (cpu_hz, tim_hz, div, ticks) = {
                let Dev::Tim(tim) = &self.devs[index] else {
                    return;
                };
                let (cpu_hz, tim_hz) = self.tim_hz(tim.apb2, tim.rcc_index);
                let div = (tim.cells.get(0x28) & 0xFFFF) + 1;
                let mut ticks = ticks;
                let dier = tim.cells.get(0x0C);
                let mask = tim_width_mask(tim.bits32);
                let arr = tim.cells.get(0x2C) & mask;
                let mut cnt = tim.cells.get(0x24) & mask;
                if cnt > arr {
                    cnt = 0;
                }
                if dier & 1 != 0 && arr > 0 {
                    // When update interrupts are enabled, never jump across more
                    // than one overflow per poll: land at ARR first so seqlock
                    // readers see a consistent (tick, CNT) pair, then wrap on
                    // the following poll to deliver the update IRQ.
                    let limit = if cnt < arr { arr - cnt } else { 1 };
                    if limit < ticks {
                        ticks = limit;
                    }
                }
                for channel in 0..4 {
                    if dier & (1 << (channel + 1)) == 0 {
                        continue;
                    }
                    let ccr = tim.ccr[channel] & mask;
                    if let Some(need) = ticks_until_ccr(cnt as u64, ccr as u64, arr as u64) {
                        if need < ticks as u64 {
                            ticks = need as u32;
                        }
                    }
                }
                (cpu_hz.max(1), tim_hz.max(1), div.max(1), ticks)
            };
            if ticks == 0 {
                return;
            }
            ((ticks as u64)
                .saturating_mul(cpu_hz as u64)
                .saturating_mul(div as u64)
                / tim_hz as u64)
                .max(1)
                .min(u32::MAX as u64) as u32
        };
        let mut cycles = cycles;
        if let Some(st_idx) = self.systick_index {
            if let Dev::SysTick(st) = &self.devs[st_idx] {
                let load = st.load & 0xFF_FFFF;
                if st.ctrl & 3 == 3 && load != 0 {
                    // Land 1 cycle before SysTick fires so seqlock readers
                    // around a hardware counter observe a consistent
                    // (tick, counter) pair, then cross the tick on the next poll.
                    let rem = if st.val > 0 { st.val } else { load.saturating_add(1) };
                    let cap = if rem > 1 { rem - 1 } else { 1 };
                    if cap < cycles {
                        cycles = cap;
                    }
                }
            }
        }
        let steps = self.cycles_to_steps(cycles).max(1);
        self.clock_chunk(steps, cycles);
    }

    /// Guest store. False when the access is outside a claimed window.
    pub fn guest_write(&mut self, addr: u32, size: u32, value: u32) -> bool {
        !matches!(self.on_mmio_write(addr, size, value), Effect::Fallback)
    }

    fn on_mmio_write(&mut self, addr: u32, size: u32, value: u32) -> Effect {
        if let Some(note) = self.mem_write_note {
            note(self.cbs.user, u64::from(addr), size as usize);
        }
        if self.delegate {
            return Effect::Fallback;
        }
        if self.mmio_ext.is_some() {
            self.note_non_timer_mmio();
            if self.in_bitband(addr) {
                if let Some((canon_word, bit_pos)) = self.bitband_word_bit(addr, size) {
                    let cur = self.on_mmio_read(canon_word, 4).unwrap_or(0);
                    let updated = if value & 1 != 0 {
                        cur | (1u32 << bit_pos)
                    } else {
                        cur & !(1u32 << bit_pos)
                    };
                    return self.on_mmio_write(canon_word, 4, updated);
                }
                // SRAM bit-band alias: write directly to guest RAM without polluting mmio_ext.
                return self.write_bitband(addr, size, value);
            }
        }
        if let Some(ext) = self.mmio_ext.as_mut() {
            if ext.on_write(addr, size, value) {
                return Effect::Done;
            }
        }
        if self.counter_io_addr(addr) {
            self.counter_polls = 0;
            self.counter_poll_addr = 0;
        }
        if !self.in_bitband(addr) {
            if let Some(index) = self.sticky_at(addr) {
                return self.write_sticky_guest(index, addr, size, value);
            }
            if let Some(index) = self.unmodeled_at(addr, size) {
                return self.write_unmodeled_guest(index, addr, size, value);
            }
        }
        let mut effect = self.dev_write(addr, size, value);
        let mut guard = 0;
        while let Effect::Dma { index, channel, ccr } = effect {
            guard += 1;
            if guard > 4 {
                return Effect::Fallback;
            }
            effect = self.run_dma(index, channel, ccr);
        }
        if !matches!(effect, Effect::Fallback) {
            self.refresh_clock_live();
        }
        effect
    }

    /// Undo the instruction count of a block suffix that has not executed.
    /// Its clock advance is retained, and resuming the suffix does not advance
    /// time or deliver an interrupt before the original block boundary.
    pub fn suspend_block(&mut self, pc: u32) {
        if !self.continuous_blocks || !self.in_fast_block {
            return;
        }
        self.in_fast_block = false;
        let pc = pc & !1;
        let Some(at) = (0..self.block_n as usize).find(|&i| self.block_pc[i] & !1 == pc) else {
            return;
        };
        let mut remaining: Vec<u32> = self.block_pc[at..self.block_n as usize]
            .iter()
            .map(|p| p & !1)
            .collect();
        let count = remaining.len() as u64;
        self.instructions = self.instructions.saturating_sub(count);
        remaining.extend_from_slice(&self.block_continuation);
        self.block_continuation = remaining;
    }

    pub fn restore_block_continuation(&mut self, snap: &EngineRuntimeSnap) {
        self.block_continuation.clone_from(&snap.block_continuation);
    }

    pub fn clear_block_continuation(&mut self) {
        self.block_continuation.clear();
        self.in_fast_block = false;
    }

    fn retire(&mut self, n: u32, pcs: &[u32; MAX_INSNS]) {
        self.block_n = n;
        // Edges are recorded per retired instruction, exactly as the stepped
        // path and the Python coverage map do, so a fast block and a stepped
        // block hash the same edges.
        for i in 0..n as usize {
            let pc = pcs[i];
            self.block_pc[i] = pc;
            self.note_retired(pc);
        }
        self.instructions += n as u64;
        if self.retire_budget != UNLIM {
            self.retire_budget = self.retire_budget.saturating_sub(n as u64);
            self.retire_consumed += n as u64;
        }
        self.fast_blocks += 1;
        self.in_fast_block = true;
        self.shadow_live = true;
        self.shadow_stale = false;
    }

    fn note_cov(&mut self, pc: u32) {
        if let Some(map) = self.cov {
            let loc = ((pc >> 1) ^ (pc >> 17)) & self.cov_mask;
            let cov_index = loc ^ self.cov_prev;
            self.cov_prev = loc >> 1;
            unsafe {
                let slot = *map.add(cov_index as usize);
                if slot == 0 {
                    self.cov_unique += 1;
                }
                if slot != 255 {
                    *map.add(cov_index as usize) = slot.wrapping_add(1);
                }
            }
        }
    }

    fn note_retired(&mut self, pc: u32) {
        self.note_cov(pc);
        self.note_recent(pc);
    }

    fn note_recent(&mut self, pc: u32) {
        let cur = ((pc >> 1) ^ (pc >> 17)) & 65535;
        let index = cur ^ self.edge_prev;
        self.edge_prev = cur >> 1;
        if self.recent_len < 8 {
            let slot = self.recent_len as usize;
            self.recent_pc[slot] = pc;
            self.recent_edge[slot] = index;
            self.recent_len += 1;
            return;
        }
        self.recent_pc.copy_within(1..8, 0);
        self.recent_edge.copy_within(1..8, 0);
        self.recent_pc[7] = pc;
        self.recent_edge[7] = index;
    }

    fn note_it(&mut self, addr: u32, size: u32) {
        let prev = self.in_it;
        let has_it = self.lookup_block(addr, size).map(|ent| ent.flags & FLAG_IT != 0).unwrap_or(false);
        self.in_it = has_it || (prev && enclosing_it_end(addr & !1, |p| self.read_u16(p)).is_some());
    }

    fn expire_it(&mut self, addr: u32) {
        let addr = addr & !1;
        if self.it_end != 0 && addr >= self.it_end {
            self.clear_it_block();
        }
    }

    /// True when `addr` is a predicated instruction and entry must wait.
    ///
    /// Sets `it_end` from the `IT` that covers `addr` when the step path has
    /// not seen that instruction yet (the translation block started mid-span).
    fn defer_open_it(&mut self, addr: u32) -> bool {
        if !self.hostless {
            return false;
        }
        self.expire_it(addr);
        let addr = addr & !1;
        if self.it_end == 0 {
            if let Some(end) = enclosing_it_end(addr, |pc| self.read_u16(pc)) {
                self.it_end = end;
                self.recover_it_block(addr);
            }
        }
        self.it_end != 0 && addr < self.it_end
    }

    fn clear_it_block(&mut self) {
        self.it_end = 0;
        self.it_start = 0;
        self.it_firstcond = 0;
        self.it_mask = 0;
    }

    fn arm_it_block(&mut self, addr: u32, first: u16, end: u32) {
        self.it_end = end;
        self.it_start = addr & !1;
        self.it_firstcond = ((first >> 4) & 0xF) as u8;
        self.it_mask = (first & 0xF) as u8;
    }

    fn recover_it_block(&mut self, addr: u32) {
        let addr = addr & !1;
        let mut back = 2u32;
        while back <= 18 && back <= addr {
            let it_addr = addr - back;
            back += 2;
            let Some(half) = self.read_u16(it_addr) else { continue };
            if it_addr >= 2 && self.read_u16(it_addr - 2).is_some_and(|prev| (prev >> 11) >= 0x1D) {
                continue;
            }
            if half & 0xFF00 != 0xBF00 || half & 0xF == 0 {
                continue;
            }
            if it_covers(it_addr, addr, |pc| self.read_u16(pc)).is_some() {
                if let Some(end) = it_span(it_addr, half, |pc| self.read_u16(pc)) {
                    self.arm_it_block(it_addr, half, end);
                }
                return;
            }
        }
    }

    /// `Some(false)` when `addr` sits in an active `IT` block and NZCV fails
    /// that slot's predicate. `Some(true)` when the predicate holds. `None`
    /// when `addr` is not a predicated instruction.
    fn it_predicate_at(&mut self, addr: u32) -> Option<bool> {
        let addr = addr & !1;
        if self.it_end != 0 && addr >= self.it_end {
            self.clear_it_block();
        }
        let inside = (self.it_end != 0 && addr < self.it_end)
            || enclosing_it_end(addr, |pc| self.read_u16(pc)).is_some();
        if !inside {
            return None;
        }
        if self.it_mask == 0 || self.it_start == 0 {
            self.recover_it_block(addr);
        }
        let xpsr = self.r32(self.reg_xpsr)?;
        it_predicate_holds(
            addr,
            xpsr,
            self.it_start,
            self.it_firstcond,
            self.it_mask,
            |pc| self.read_u16(pc),
        )
    }

    fn clear_step(&mut self) {
        if !self.use_insn() {
            return;
        }
        self.use_insn_set(false);
        if self.gate != 0 {
            unsafe { *(self.gate as *mut u8) = 0 };
        }
        self.call_step(0);
    }

    fn use_insn(&self) -> bool {
        if self.gate != 0 {
            return unsafe { *(self.gate as *const u8) } != 0;
        }
        false
    }

    fn use_insn_set(&mut self, enabled: bool) {
        if self.gate != 0 {
            unsafe { *(self.gate as *mut u8) = enabled as u8 };
        }
    }

    fn call_step(&self, enabled: u32) {
        if self.cbs.step == 0 {
            return;
        }
        let step: super::StepFn = unsafe { std::mem::transmute(self.cbs.step) };
        unsafe { step(enabled, self.cbs.user) };
    }

    pub fn call_mmio(&self, addr: u32, size: u32, value: u32, is_write: u32) {
        if self.cbs.mmio == 0 {
            return;
        }
        let mmio: super::MimoFn = unsafe { std::mem::transmute(self.cbs.mmio) };
        unsafe { mmio(addr, size, value, is_write, self.cbs.user) };
    }

    pub fn call_uart(&self, index: u32) {
        if self.cbs.uart == 0 {
            return;
        }
        let uart: super::UartFn = unsafe { std::mem::transmute(self.cbs.uart) };
        unsafe { uart(index, self.cbs.user) };
    }

    fn lookup_block(&mut self, addr: u32, size: u32) -> Option<&CacheEnt> {
        if size < 2 || size > 1024 {
            return None;
        }
        let slot = ((addr >> 1) as usize) & (self.cache.len() - 1);
        let immutable = self.in_rx(addr, size);
        if self.cache[slot].n != 0 && self.cache[slot].addr == addr && self.cache[slot].size == size && immutable {
            return Some(&self.cache[slot]);
        }
        let mut buf = [0u8; 1024];
        let ok = self.mem_read(addr as u64, buf.as_mut_ptr() as *mut c_void, size as usize);
        if ok {
            let hash = fnv(&buf[..size as usize]);
            if self.cache[slot].n != 0 && self.cache[slot].addr == addr && self.cache[slot].size == size && self.cache[slot].hash == hash {
                return Some(&self.cache[slot]);
            }
            if !decode_into(&mut self.cache[slot], addr, size, &buf[..size as usize], hash, &self.halts) {
                self.cache[slot].n = 0;
                return None;
            }
        } else if !decode_into(&mut self.cache[slot], addr, size, &[], 0, &self.halts) {
            self.cache[slot].n = 0;
            return None;
        }
        Some(&self.cache[slot])
    }

    fn in_rx(&self, addr: u32, size: u32) -> bool {
        let end = addr.wrapping_add(size);
        self.rx_ranges.iter().any(|(base, stop)| addr >= *base && end <= *stop)
    }

    fn restore_pending_lr(&mut self) {
        if let Some(lr) = self.pending_lr.take() {
            let _ = self.w_gpr(14, lr);
        }
    }

    /// Recover a hostless fetch fault caused by `bx lr` after exception return.
    ///
    /// Unicorn can defer `emu_stop` until an IT span ends, so the return
    /// instruction may still retire and fetch the unstacked LR. When a
    /// redirect is outstanding, resume at that stacked PC instead of faulting.
    pub fn recover_exc_return_fetch(&mut self, address: u32) -> Option<u32> {
        if !self.hostless || !self.redirect_valid {
            return None;
        }
        let target = self.redirect_pc & !1;
        self.redirect_valid = false;
        self.redirect_restart = None;
        self.fault = false;
        if self.fault_text.contains("unmapped fetch") || self.stop_detail.contains("unmapped fetch") {
            self.fault_text.clear();
            self.stop_detail.clear();
        }
        let _ = address;
        let _ = self.write_thumb_pc(target);
        Some(target)
    }

    /// `Err` means a register read failed and Python should take the block.
    /// `Ok(Some)` is the exception entry would take. `Ok(None)` stays in thread.
    fn pending_exception(&self) -> Result<Option<i32>, ()> {
        if self.replay_active {
            if self.replay_irq_cursor < self.replay_irqs.len()
                && !self.replay_irqs[self.replay_irq_cursor].2
                && self.replay_irqs[self.replay_irq_cursor].0 <= self.instructions
            {
                let exc = i32::from(self.replay_irqs[self.replay_irq_cursor].1);
                let primask = self.r32(self.reg_primask).unwrap_or(0) & 1;
                if (0..272).contains(&exc)
                    && self.active[exc as usize] == 0
                    && (exc == 2 || primask == 0)
                {
                    return Ok(Some(exc));
                }
            }
            return Ok(None);
        }
        if !self.any_actionable() {
            return Ok(None);
        }
        let Some(priority) = self.execution_priority() else { return Err(()) };
        let mut best_exc = -1i32;
        let mut best_group = 0i32;
        let mut best_sub = 0i32;
        if self.nmi && self.active[2] == 0 && -2 < priority {
            best_exc = 2;
            best_group = -2;
        }
        self.consider_exc(14, self.pendsv, priority, &mut best_exc, &mut best_group, &mut best_sub);
        self.consider_exc(15, self.systick_nvic, priority, &mut best_exc, &mut best_group, &mut best_sub);
        for i in 0..self.pending_len as usize {
            let irq = self.pending_ids[i] as usize;
            if self.ext_enabled[irq] == 0 {
                continue;
            }
            let number = 16 + irq as i32;
            if self.active[number as usize] != 0 {
                continue;
            }
            let group = self.group_priority(number);
            if group >= priority {
                continue;
            }
            let sub = self.subpriority(number);
            if best_exc < 0 || group < best_group || (group == best_group && (sub < best_sub || (sub == best_sub && number < best_exc))) {
                best_exc = number;
                best_group = group;
                best_sub = sub;
            }
        }
        if best_exc >= 0 { Ok(Some(best_exc)) } else { Ok(None) }
    }

    fn consider_exc(&self, exc: i32, pending: bool, priority: i32, best_exc: &mut i32, best_group: &mut i32, best_sub: &mut i32) {
        if !pending || self.active[exc as usize] != 0 {
            return;
        }
        let group = self.group_priority(exc);
        let sub = self.subpriority(exc);
        if group < priority && (*best_exc < 0 || group < *best_group || (group == *best_group && (sub < *best_sub || (sub == *best_sub && exc < *best_exc)))) {
            *best_exc = exc;
            *best_group = group;
            *best_sub = sub;
        }
    }

    fn any_actionable(&self) -> bool {
        if self.nmi && self.active[2] == 0 {
            return true;
        }
        if self.pendsv && self.active[14] == 0 {
            return true;
        }
        if self.systick_nvic && self.active[15] == 0 {
            return true;
        }
        if self.pending_len == 0 {
            return false;
        }
        for i in 0..self.pending_len as usize {
            let irq = self.pending_ids[i] as usize;
            if self.ext_enabled[irq] != 0 && self.active[16 + irq] == 0 {
                return true;
            }
        }
        false
    }

    fn raw_priority(&self, exc: i32) -> i32 {
        if exc >= 16 {
            self.ext_prio.get((exc - 16) as usize).copied().unwrap_or(0) as i32
        } else if exc >= 0 {
            self.shpr[(exc & 15) as usize] as i32
        } else {
            0
        }
    }

    fn group_priority(&self, exc: i32) -> i32 {
        if exc == 2 { return -2; }
        if exc == 3 { return -1; }
        let raw = self.raw_priority(exc);
        let shift = self.prigroup as i32 + 1;
        if shift >= 8 { 0 } else { raw >> shift }
    }

    fn subpriority(&self, exc: i32) -> i32 {
        if exc == 2 || exc == 3 { return 0; }
        let raw = self.raw_priority(exc);
        let shift = self.prigroup as i32 + 1;
        if shift >= 8 { raw } else { raw & ((1 << shift) - 1) }
    }

    fn basepri_group(&self, basepri: u32) -> i32 {
        if basepri == 0 { return -1; }
        let shift = self.prigroup as i32 + 1;
        if shift >= 8 { return -1; }
        let group = ((basepri & 0xFF) as i32) >> shift;
        if group == 0 { -1 } else { group }
    }

    fn primask_set(&mut self) -> bool {
        self.reg_read(self.reg_primask).map(|v| v & 1 != 0).unwrap_or(false)
    }

    fn refresh_wake_armed(&mut self) {
        self.wake_armed = self.systick_can_wake()
            || self.timer_can_wake()
            || self.uart_can_wake()
            || self.any_actionable();
    }

    fn systick_can_wake(&self) -> bool {
        if self.systick_deferred {
            return false;
        }
        let Some(index) = self.systick_index else { return false };
        let Some(Dev::SysTick(st)) = self.devs.get(index) else { return false };
        st.ctrl & 1 != 0 && st.ctrl & 2 != 0 && st.load & 0xFF_FFFF != 0
    }

    /// True when `addr` belongs to any peripheral natively modeled by the engine
    /// (timers, RCC, GPIO, UART, USB, DMA, Flash, ADC, NVIC/SCB/SysTick/DWT, etc.).
    pub fn is_modeled_mmio(&self, addr: u32) -> bool {
        if (0xE000_E000..0xE000_F000).contains(&addr)
            || (self.dwt_index.is_some() && (0xE000_1000..0xE000_2000).contains(&addr))
        {
            return true;
        }
        let target = if (0x4200_0000..0x4400_0000).contains(&addr) {
            0x4000_0000u32.wrapping_add(((addr - 0x4200_0000) >> 5) & !3)
        } else {
            addr
        };
        self.classify_mmio(target) != MmioRegRole::Unowned && self.unmodeled_at(target, 4).is_none()
    }

    pub fn debug_usb(&self) -> Vec<String> {
        self.usb_index.iter().filter_map(|&i| match self.devs.get(i) {
            Some(Dev::Usb(u)) => Some(u.debug_state()),
            Some(Dev::UsbFs(u)) => Some(u.debug_state()),
            _ => None,
        }).collect()
    }

    /// CPU cycles until a USB host's scheduled connection event.
    fn usb_cycles_until_connect(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        for &index in &self.usb_index {
            let (irq, remaining) = match self.devs.get(index) {
                Some(Dev::Usb(usb)) => (usb.irq(), usb.next_host_event_us(self.in_handler)),
                Some(Dev::UsbFs(usb)) => (usb.irq(), usb.next_host_event_us(self.in_handler)),
                _ => continue,
            };
            let Some(us) = remaining else { continue };
            if !(0..256).contains(&irq) || self.ext_enabled[irq as usize] == 0 {
                continue;
            }
            // Include one microsecond to account for the fractional clock.
            let cycles = us
                .saturating_add(1)
                .saturating_mul(u64::from(self.cpu_hz().max(1)))
                .div_ceil(1_000_000)
                .clamp(1, u32::MAX as u64) as u32;
            best = Some(best.map_or(cycles, |cur| cur.min(cycles)));
        }
        best
    }

    /// True when a timer or a USB host connection has a scheduled event.
    pub fn has_armed_timer(&self) -> bool {
        self.systick_can_wake()
            || self.timer_can_wake()
            || self.usb_cycles_until_connect().is_some()
            || self.ext_timer_cycles().is_some()
    }

    /// Whether the machine has built-in peripheral devices beyond the core.
    pub fn has_builtin_peripherals(&self) -> bool {
        self.devs.iter().any(|d| !matches!(d, Dev::SysTick(_) | Dev::Dwt(_) | Dev::Sticky(_)))
    }

    fn ext_timer(&self, index: usize) -> Option<(usize, u32)> {
        let (irq, left) = self.mmio_ext.as_ref()?.timer(index);
        let irq = usize::from(irq);
        (irq < 256 && self.ext_enabled[irq] != 0).then_some((irq, left.max(1)))
    }

    fn ext_timer_count(&self) -> usize {
        self.mmio_ext.as_ref().map_or(0, |e| e.timer_count())
    }

    /// Cycles until the next enabled timer of the MMIO extension fires.
    fn ext_timer_cycles(&self) -> Option<u32> {
        (0..self.ext_timer_count()).filter_map(|i| self.ext_timer(i)).map(|(_, c)| c).min()
    }

    fn ext_timer_chunk(&mut self, cycles: u32) {
        for i in 0..self.ext_timer_count() {
            let Some((irq, _)) = self.ext_timer(i) else { continue };
            if self.mmio_ext.as_mut().is_some_and(|e| e.advance_timer(i, cycles)) {
                self.pend_irq(irq as i32);
            }
        }
    }

    /// Number of independent timer sources that can wake the CPU.
    pub fn armed_timer_count(&self) -> u32 {
        let mut count = u32::from(self.systick_can_wake());
        for &index in &self.tim_index {
            if let Some(Dev::Tim(tim)) = self.devs.get(index) {
                if tim_irq_armed(tim)
                    && (tim.irq as usize) < 256
                    && self.ext_enabled[tim.irq as usize] != 0
                {
                    count += 1;
                }
            }
        }
        if self.usb_cycles_until_connect().is_some() {
            count += 1;
        }
        count += (0..self.ext_timer_count()).filter(|&i| self.ext_timer(i).is_some()).count() as u32;
        count
    }

    /// Advance simulated hardware clocks to the next armed SysTick or timer
    /// interrupt without modifying guest RAM or CPU registers.
    pub fn advance_to_timer_wakeup(&mut self) -> bool {
        if self.hold && self.in_handler {
            return false;
        }
        let Some(need) = self.cycles_until_timer_wakeup() else {
            return false;
        };
        self.advance_clocks(need);
        true
    }

    /// Cycles until SysTick next reaches zero, whether or not that raises an interrupt.
    pub fn systick_cycles_until_wrap(&self) -> Option<u32> {
        let Dev::SysTick(st) = self.devs.get(self.systick_index?)? else { return None };
        let load = st.load & 0xFF_FFFF;
        if st.ctrl & 1 == 0 || load == 0 {
            return None;
        }
        Some(if st.val == 0 { load + 1 } else { st.val })
    }

    /// Whether the DWT cycle counter is running.
    pub fn dwt_running(&self) -> bool {
        matches!(self.dwt_index.and_then(|i| self.devs.get(i)), Some(Dev::Dwt(d)) if d.ctrl & 1 != 0)
    }

    /// Cycles until the next event that can wake the CPU.
    pub fn cycles_until_timer_wakeup(&self) -> Option<u32> {
        let timers = self.tim_index.iter().filter_map(|&i| self.timer_cycles_until_irq(i));
        timers
            .chain(self.systick_cycles_until_irq())
            .chain(self.usb_cycles_until_connect())
            .chain(self.ext_timer_cycles())
            .min()
    }

    /// Cycles until the slowest armed timer has fired once.
    pub fn cycles_until_every_timer(&self) -> u32 {
        let timers = self.tim_index.iter().filter_map(|&i| self.timer_cycles_until_irq(i));
        let ext = (0..self.ext_timer_count()).filter_map(|i| self.ext_timer(i)).map(|(_, c)| c);
        timers.chain(self.systick_cycles_until_irq()).chain(ext).max().unwrap_or(0)
    }

    /// Let `need` cycles pass on every hardware clock.
    pub fn advance_clocks(&mut self, need: u32) -> bool {
        if self.hold && self.in_handler {
            return false;
        }
        // Long intervals
        // are split only to keep each clock update bounded.
        let mut remaining = need;
        while remaining > 0 {
            let cycles = remaining.min(0x0100_0000);
            let steps = self.cycles_to_steps(cycles).max(1);
            self.clock_chunk(steps, cycles);
            remaining -= cycles;
        }
        true
    }

    fn timer_can_wake(&self) -> bool {
        for i in 0..self.tim_index.len() {
            let index = self.tim_index[i];
            let Dev::Tim(tim) = &self.devs[index] else { continue };
            if !tim_irq_armed(tim) {
                continue;
            }
            if (tim.irq as usize) < 256 && self.ext_enabled[tim.irq as usize] != 0 {
                return true;
            }
        }
        false
    }

    fn uart_can_wake(&self) -> bool {
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            let Dev::Usart(uart) = &self.devs[index] else { continue };
            if uart.tx_irq_armed()
                && uart.tx_irq >= 0
                && (uart.tx_irq as usize) < 256
                && self.ext_enabled[uart.tx_irq as usize] != 0
            {
                return true;
            }
            if uart.rx_irq >= 0
                && (uart.rx_irq as usize) < 256
                && self.ext_enabled[uart.rx_irq as usize] != 0
                && (!uart.rx.is_empty() || uart.armed)
            {
                return true;
            }
        }
        false
    }

    fn systick_cycles_until_irq(&self) -> Option<u32> {
        if !self.systick_can_wake() {
            return None;
        }
        let index = self.systick_index?;
        let Dev::SysTick(st) = self.devs.get(index)? else { return None };
        let load = st.load & 0xFF_FFFF;
        if st.val == 0 {
            Some(1u32.saturating_add(load))
        } else {
            Some(st.val)
        }
    }

    fn timer_cycles_until_irq(&self, index: usize) -> Option<u32> {
        let Dev::Tim(tim) = self.devs.get(index)? else { return None };
        if !tim_irq_armed(tim) {
            return None;
        }
        if (tim.irq as usize) >= 256 || self.ext_enabled[tim.irq as usize] == 0 {
            return None;
        }
        let dier = tim.cells.get(0x0C);
        if tim.cells.get(0x10) & dier & TIM_EVENT_MASK != 0 {
            return Some(0);
        }
        let (cpu_hz, tim_hz) = self.tim_hz(tim.apb2, tim.rcc_index);
        let div = (tim.cells.get(0x28) & 0xFFFF) + 1;
        let mut quantum = cpu_hz as u64 * div as u64;
        if quantum == 0 {
            quantum = 1;
        }
        let mask = tim_width_mask(tim.bits32);
        let arr = tim.cells.get(0x2C) & mask;
        let period = arr as u64 + 1;
        let mut pos = (tim.cells.get(0x24) & mask) as u64;
        if pos > arr as u64 {
            pos = 0;
        }
        let mut ticks_needed = u64::MAX;
        if let Some(phase) = timer_phase(tim) {
            if dier & 1 != 0 {
                ticks_needed = phase.until_update();
            }
            for channel in 0..4 {
                if dier & (1 << (channel + 1)) == 0 {
                    continue;
                }
                if let Some(need) = phase.until_compare((tim.ccr[channel] & mask) as u64) {
                    ticks_needed = ticks_needed.min(need.max(1));
                }
            }
        } else {
            if dier & 1 != 0 {
                ticks_needed = ticks_needed.min(period.saturating_sub(pos).max(1));
            }
            for channel in 0..4 {
                if dier & (1 << (channel + 1)) == 0 {
                    continue;
                }
                if let Some(need) = ticks_until_ccr(pos, (tim.ccr[channel] & mask) as u64, arr as u64) {
                    ticks_needed = ticks_needed.min(need.max(1));
                }
            }
        }
        if ticks_needed == u64::MAX {
            return None;
        }
        let cycles = ticks_needed
            .saturating_mul(quantum)
            .saturating_sub(tim.acc)
            .div_ceil(tim_hz.max(1) as u64);
        Some(cycles.min(u32::MAX as u64) as u32)
    }

    fn uart_cycles_until_irq(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            let Dev::Usart(uart) = &self.devs[index] else { continue };
            if uart.tx_asserted().is_some()
                && uart.tx_irq >= 0
                && (uart.tx_irq as usize) < 256
                && self.ext_enabled[uart.tx_irq as usize] != 0
            {
                return Some(0);
            }
            if uart.tx_irq_armed() && uart.phase != PHASE_IDLE {
                let steps = if uart.phase == PHASE_STAGED { 2 } else { 1 };
                let cycles = self.peek_cycles(steps).max(1);
                best = Some(best.map(|cur| cur.min(cycles)).unwrap_or(cycles));
            }
        }
        best
    }

    fn cycles_until_wakeup(&self) -> Option<u32> {
        if self.any_actionable() {
            return Some(0);
        }
        self.next_hardware_cycles()
    }

    fn execution_priority(&self) -> Option<i32> {
        let primask = self.reg_read(self.reg_primask)?;
        let basepri = self.reg_read(self.reg_basepri)?;
        let faultmask = self.reg_read(self.reg_faultmask)?;
        let xpsr = self.reg_read(self.reg_xpsr)?;
        let mut priority = 256i32;
        if self.active.iter().any(|b| *b != 0) {
            for exc in 0..272 {
                if self.active[exc] != 0 {
                    priority = priority.min(self.group_priority(exc as i32));
                }
            }
        }
        let ipsr = (xpsr & 0x1FF) as i32;
        if ipsr != 0 && (ipsr >= 272 || self.active[ipsr as usize] == 0) {
            priority = priority.min(self.group_priority(ipsr));
        }
        if faultmask & 1 != 0 {
            priority = priority.min(-1);
        } else if primask & 1 != 0 {
            priority = priority.min(0);
        }
        let boosted = self.basepri_group(basepri as u32);
        if boosted >= 0 && boosted < priority {
            priority = boosted;
        }
        Some(priority)
    }

    fn exception_can_enter(&self, exc: i32) -> bool {
        if !(0..272).contains(&exc) {
            return true;
        }
        self.execution_priority()
            .map_or(true, |priority| self.group_priority(exc) < priority)
    }

    fn next_hardware_cycles(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        if let Some(cycles) = self.systick_cycles_until_irq() {
            best = Some(cycles);
        }
        for i in 0..self.tim_index.len() {
            if let Some(cycles) = self.timer_cycles_until_irq(self.tim_index[i]) {
                best = Some(best.map(|cur| cur.min(cycles)).unwrap_or(cycles));
            }
        }
        if let Some(cycles) = self.uart_cycles_until_irq() {
            best = Some(best.map(|cur| cur.min(cycles)).unwrap_or(cycles));
        }
        if let Some(cycles) = self.usb_cycles_until_connect() {
            best = Some(best.map_or(cycles, |cur| cur.min(cycles)));
        }
        if let Some(cycles) = self.ext_timer_cycles() {
            best = Some(best.map_or(cycles, |cur| cur.min(cycles)));
        }
        best
    }

    fn wakeup_cycle_cap(&self) -> u32 {
        let remain = if self.max_instructions == 0 {
            1_000_000u64
        } else {
            self.max_instructions.saturating_sub(self.instructions).max(1)
        };
        let per = if self.virtual_us {
            let denom = if self.denom == 0 { 1_000_000u64 } else { self.denom as u64 };
            (self.cpu_hz() as u64 / denom).max(1)
        } else {
            self.cpi.max(1) as u64
        };
        remain.saturating_mul(per).min(u32::MAX as u64) as u32
    }

    fn cycles_to_steps(&self, cycles: u32) -> u32 {
        if cycles == 0 {
            return 0;
        }
        if !self.virtual_us {
            let cpi = self.cpi.max(1);
            return cycles.div_ceil(cpi);
        }
        let denom = if self.denom == 0 { 1_000_000u64 } else { self.denom as u64 };
        let hz = self.cpu_hz().max(1) as u64;
        ((cycles as u64).saturating_mul(denom).div_ceil(hz)).min(u32::MAX as u64) as u32
    }

    /// Return the retired-instruction steps remaining until the next armed
    /// virtual timer event (SysTick with ENABLE|TICKINT) fires naturally.
    pub fn next_timer_event_steps(&self) -> Option<u64> {
        let index = self.systick_index?;
        let Dev::SysTick(st) = &self.devs[index] else {
            return None;
        };
        if (st.ctrl & 3) != 3 {
            return None;
        }
        let load = st.load & 0x00FF_FFFF;
        if load == 0 {
            return None;
        }
        let rem_cycles = if st.val > 0 {
            u64::from(st.val)
        } else {
            u64::from(load).saturating_add(1)
        };
        let steps = if !self.virtual_us {
            let cpi = u64::from(self.cpi.max(1));
            rem_cycles.div_ceil(cpi)
        } else {
            let denom = if self.denom == 0 { 1_000_000u64 } else { u64::from(self.denom) };
            let hz = u64::from(self.cpu_hz().max(1));
            let needed_acc = rem_cycles.saturating_mul(denom).saturating_sub(self.cycle_acc);
            needed_acc.div_ceil(hz)
        };
        Some(steps.max(1))
    }

    /// Advance clocks to the next enabled SysTick, timer, or UART IRQ.
    fn advance_to_wakeup(&mut self) {
        if self.hold && self.in_handler {
            return;
        }
        self.pump_uart_wake();
        if self.any_actionable() {
            return;
        }
        let Some(need) = self.cycles_until_wakeup() else {
            return;
        };
        let cap = self.wakeup_cycle_cap().max(1);
        let cycles = need.min(cap);
        if cycles == 0 {
            self.pump_uart_wake();
            return;
        }
        let steps = self.cycles_to_steps(cycles).max(1);
        self.clock_chunk(steps, cycles);
        self.pump_uart_wake();
    }

    /// Advance the virtual clock directly to the next scheduled timer or UART
    /// wakeup event. Returns true when an actionable interrupt is now pending.
    pub fn advance_to_wakeup_now(&mut self) -> bool {
        self.advance_to_wakeup();
        self.any_actionable()
    }

    fn pump_uart_wake(&mut self) {
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            let irq = {
                let Dev::Usart(uart) = &mut self.devs[index] else { continue };
                let _ = uart.raise();
                uart.pending_tx().or_else(|| uart.tx_asserted())
            };
            if let Some(irq) = irq {
                self.pend_irq(irq);
            }
        }
        self.refresh_uart_live();
    }

    fn take_cycles(&mut self, steps: u32) -> u32 {
        if steps == 0 { return 0; }
        if !self.virtual_us { return self.cpi.wrapping_mul(steps); }
        let denom = if self.denom == 0 { 1_000_000u64 } else { self.denom as u64 };
        self.cycle_acc = self.cycle_acc.wrapping_add(steps as u64 * self.cpu_hz() as u64);
        let cycles = (self.cycle_acc / denom) as u32;
        self.cycle_acc %= denom;
        cycles
    }

    fn peek_cycles(&self, steps: u32) -> u32 {
        if steps == 0 { return 0; }
        if !self.virtual_us { return self.cpi.wrapping_mul(steps); }
        let denom = if self.denom == 0 { 1_000_000u64 } else { self.denom as u64 };
        let acc = self.cycle_acc.wrapping_add(steps as u64 * self.cpu_hz() as u64);
        (acc / denom) as u32
    }

    fn cpu_hz(&self) -> u32 {
        if let Some(index) = self.rcc_index {
            if let Dev::Rcc(rcc) = &self.devs[index] {
                return rcc.sysclk.max(1);
            }
        }
        self.cfg_cpu_hz.max(1)
    }

    fn tim_hz(&self, apb2: bool, rcc_index: i32) -> (u32, u32) {
        let index = if rcc_index >= 0 { Some(rcc_index as usize) } else { self.rcc_index };
        if let Some(index) = index {
            if let Some(Dev::Rcc(rcc)) = self.devs.get(index) {
                let tim = if apb2 { rcc.tim2 } else { rcc.tim1 };
                return (rcc.sysclk.max(1), tim.max(1));
            }
        }
        (1, 1)
    }

    /// Memory aliases that cannot be treated as independent plain memory.
    pub fn boot_loop_excluded_memory(&self) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = self.bitbands.iter()
            .map(|w| (u64::from(w.base), u64::from(w.base) + u64::from(w.size)))
            .collect();
        out
    }

    /// Number of instructions that can execute before the next hardware event.
    pub fn steps_before_hardware_event(&self) -> u64 {
        // Pending interrupts that the CPU has masked do not change execution
        // until the firmware unmasks them. The loop simulator does not skip
        // instructions that change interrupt masks.
        if self.any_actionable() || self.replay_active {
            match self.pending_exception() {
                Ok(None) => {}
                _ => return 0,
            }
        }
        if !self.uart_live.is_empty() {
            return 0;
        }
        let mut next = self.next_hardware_cycles();
        for &index in &self.adc_live {
            if let Dev::Adc(adc) = &self.devs[index] {
                if adc.irq_line
                    && adc.irq >= 0
                    && (adc.irq as usize) < 256
                    && self.ext_enabled[adc.irq as usize] != 0
                    && self.exception_can_enter(16 + adc.irq)
                {
                    return 0;
                }
                if adc.armed && adc.sr & 2 == 0 {
                    let remaining = self.adc_conversion_cycles(index).saturating_sub(adc.elapsed);
                    next = Some(next.map_or(remaining, |cur| cur.min(remaining)));
                }
            }
        }
        let Some(cycles) = next else {
            return 1 << 30;
        };
        // Instructions suspended at a pause already advanced the clocks, so
        // the count from the last retired instruction includes them. Without
        // this, the reading would depend on where execution paused.
        let prepaid = self.block_continuation.len() as u64;
        if cycles <= 1 {
            return prepaid;
        }
        let safe = u64::from(cycles - 1);
        let steps = if !self.virtual_us {
            safe / u64::from(self.cpi.max(1))
        } else {
            let denom = if self.denom == 0 { 1_000_000u64 } else { u64::from(self.denom) };
            let hz = u64::from(self.cpu_hz().max(1));
            ((safe + 1) * denom).saturating_sub(self.cycle_acc).saturating_sub(1) / hz
        };
        steps + prepaid
    }

    /// Advance Engine's single canonical virtual clock by `steps` retired
    /// instructions (updating `instructions`, `cycle_acc`, TIM, ADC, DWT,
    /// SysTick, UART, and USB) without invoking block-hook exception entry.
    pub fn advance_clock(&mut self, steps: u64) {
        if steps == 0 {
            return;
        }
        let mut rem = steps;
        while rem > 0 {
            let chunk = rem.min(u32::MAX as u64) as u32;
            rem -= u64::from(chunk);
            self.instructions = self.instructions.saturating_add(u64::from(chunk));
            if !(self.hold && self.in_handler) {
                let cycles = self.take_cycles(chunk);
                self.clock_chunk(chunk, cycles);
            }
        }
    }

    fn clock_chunk(&mut self, steps: u32, cycles: u32) {
        if steps == 0 || (self.hold && self.in_handler) {
            return;
        }
        for i in 0..self.tim_live.len() {
            let index = self.tim_live[i];
            self.tim_chunk(index, steps, cycles);
        }
        for i in 0..self.adc_live.len() {
            let index = self.adc_live[i];
            self.adc_chunk(index, steps, cycles);
        }
        if let Some(index) = self.dwt_index {
            self.dwt_chunk(index, steps, cycles);
        }
        if let Some(index) = self.systick_index {
            self.systick_chunk(index, cycles);
        }
        for i in 0..self.uart_live.len() {
            let index = self.uart_live[i];
            self.uart_chunk(index, steps, cycles);
        }
        if cycles != 0 && self.mmio_ext.is_some() {
            self.ext_timer_chunk(cycles);
        }
        let us = self.usb_us(cycles);
        self.usb_chunk(us);
        self.refresh_adc_live();
        self.refresh_uart_live();
    }

    fn tim_chunk(&mut self, index: usize, steps: u32, cycles: u32) {
        let (cpu_hz, tim_hz, bits32, irq, acc, cen, psc, arr, cnt, sr, dier, ccr) = {
            let Dev::Tim(tim) = &self.devs[index] else { return };
            let (cpu_hz, tim_hz) = self.tim_hz(tim.apb2, tim.rcc_index);
            (
                cpu_hz,
                tim_hz,
                tim.bits32,
                tim.irq,
                tim.acc,
                tim.cells.get(0) & 1,
                tim.cells.get(0x28),
                tim.cells.get(0x2C),
                tim.cells.get(0x24),
                tim.cells.get(0x10),
                tim.cells.get(0x0C),
                tim.ccr,
            )
        };
        if steps == 0 || cen == 0 { return; }
        let div = (psc & 0xFFFF) + 1;
        let mut quantum = cpu_hz as u64 * div as u64;
        if quantum == 0 { quantum = 1; }
        let acc = acc + cycles as u64 * tim_hz as u64;
        let ticks = acc / quantum;
        let acc = acc % quantum;
        if let Dev::Tim(tim) = &mut self.devs[index] { tim.acc = acc; }
        if ticks == 0 { return; }
        let mask = tim_width_mask(bits32);
        let arr = arr & mask;
        let period = arr as u64 + 1;
        let mut pos = (cnt & mask) as u64;
        if pos > arr as u64 { pos = 0; }
        let total = pos + ticks;
        let wraps = total / period;
        let cnt = (total % period) as u32;
        let directional = match &self.devs[index] {
            Dev::Tim(tim) => timer_phase(tim),
            _ => None,
        };
        let mut cnt = cnt;
        let mut next_sr = sr;
        if let Some(phase) = directional {
            let (value, cr1) = phase.advance(ticks);
            cnt = value;
            if ticks >= phase.until_update() {
                next_sr |= 1;
            }
            for channel in 0..4 {
                if phase.until_compare((ccr[channel] & mask) as u64).is_some_and(|n| ticks >= n) {
                    next_sr |= 1 << (channel + 1);
                }
            }
            if let Dev::Tim(tim) = &mut self.devs[index] {
                tim.cells.set(0, cr1);
            }
        } else {
            if wraps != 0 {
                next_sr |= 1;
            }
            for channel in 0..4 {
                if compare_crossed(pos, ticks, (ccr[channel] & mask) as u64, arr as u64) {
                    next_sr |= 1 << (channel + 1);
                }
            }
        }
        if let Dev::Tim(tim) = &mut self.devs[index] {
            tim.cells.set(0x24, cnt);
            tim.cells.set(0x10, next_sr);
        }
        let before = sr & dier & TIM_EVENT_MASK;
        let after = next_sr & dier & TIM_EVENT_MASK;
        if irq >= 0 && after != 0 && before != after {
            self.pend_irq(irq);
        }
    }

    fn systick_chunk(&mut self, index: usize, cycles: u32) {
        let Dev::SysTick(st) = &mut self.devs[index] else { return };
        if cycles == 0 || st.ctrl & 1 == 0 { return; }
        let tickint = st.ctrl & 2;
        let mut remaining = cycles;
        let mut fired = false;
        while remaining > 0 {
            if st.val == 0 {
                // CVR==0 after reset or a CVR write reloads RVR on the next clock.
                st.val = st.load & 0xFFFFFF;
                remaining -= 1;
                if st.val == 0 { break; }
                continue;
            }
            if st.val > remaining {
                st.val -= remaining;
                break;
            }
            remaining -= st.val;
            st.val = 0;
            st.countflag = true;
            if tickint != 0 {
                st.irq_pending = true;
                fired = true;
            }
        }
        if fired && !self.systick_deferred {
            self.systick_nvic = true;
        }
    }

    fn dwt_chunk(&mut self, index: usize, steps: u32, cycles: u32) {
        let Dev::Dwt(dwt) = &mut self.devs[index] else { return };
        if steps == 0 || dwt.ctrl & 1 == 0 { return; }
        dwt.cyccnt = dwt.cyccnt.wrapping_add(cycles);
        dwt.cells.set(4, dwt.cyccnt);
    }

    /// CPU cycles required for the next conversion, derived from the channel's
    /// sampling time and the clock controller's converter prescaler.
    fn adc_conversion_cycles(&self, index: usize) -> u32 {
        let Dev::Adc(adc) = &self.devs[index] else { return 1 };
        let channel = adc.sequence.get(adc.seq_index as usize)
            .or_else(|| adc.sequence.first())
            .copied()
            .unwrap_or(0) as u32;
        let code = if channel < 10 {
            (adc.cells.get(0x10) >> (channel * 3)) & 7
        } else {
            (adc.cells.get(0x0C) >> ((channel - 10) * 3)) & 7
        };
        // Sampling times and the 12.5-cycle conversion, in half cycles.
        const SAMPLE_HALF: [u32; 8] = [3, 15, 27, 57, 83, 111, 143, 479];
        let half = SAMPLE_HALF[code as usize] + 25;
        let mut divider = 2u32;
        if let Some(rcc_index) = self.rcc_index {
            if let Dev::Rcc(rcc) = &self.devs[rcc_index] {
                let cfgr = rcc.cells.get(0x04);
                let ahb = AHB[((cfgr >> 4) & 0xF) as usize];
                let apb2 = APB[((cfgr >> 11) & 7) as usize];
                let pre = ((cfgr >> 14) & 3) + 1;
                divider = (2 * pre) << (ahb + apb2);
            }
        }
        (half * divider).div_ceil(2).max(1)
    }

    fn adc_chunk(&mut self, index: usize, steps: u32, cycles: u32) {
        if steps == 0 { return; }
        let (armed, waiting, irq_line, irq) = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            (adc.armed, adc.sr & 2 == 0, adc.irq_line, adc.irq)
        };
        if !armed && !irq_line { return; }
        if armed && waiting {
            let duration = self.adc_conversion_cycles(index);
            let ready = if let Dev::Adc(adc) = &mut self.devs[index] {
                adc.elapsed = adc.elapsed.saturating_add(cycles);
                if adc.elapsed >= duration {
                    adc.elapsed = 0;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if ready {
                self.adc_advance(index);
            }
            return;
        }
        if irq_line && irq >= 0 {
            self.pend_irq(irq);
        }
    }

    fn uart_chunk(&mut self, index: usize, steps: u32, cycles: u32) {
        if steps == 0 && cycles == 0 { return; }
        let paced = matches!(&self.devs.get(index), Some(Dev::Usart(uart)) if uart.paced);
        let linked = matches!(&self.devs.get(index), Some(Dev::Usart(uart)) if uart.linked);
        if !paced {
            let irq = {
                let Dev::Usart(uart) = &mut self.devs[index] else { return };
                let rx = uart.take_rx();
                uart.advance_tx(steps);
                rx
            };
            if let Some(irq) = irq {
                self.pend_irq(irq as i32);
            }
            // TX edges raised inside advance_tx need the engine.
            let tx_irq = {
                let Dev::Usart(uart) = &mut self.devs[index] else { return };
                uart.pending_tx()
            };
            if let Some(irq) = tx_irq {
                self.pend_irq(irq);
            }
            // Level-triggered TX-empty / TX-complete: re-pend while the enable
            // and ready bits stay set and the NVIC line is clear.
            let held = {
                let Dev::Usart(uart) = &self.devs[index] else { return };
                uart.tx_asserted()
            };
            if let Some(irq) = held {
                if (irq as usize) < 256 && self.ext_pending[irq as usize] == 0 {
                    self.pend_irq(irq);
                }
            }
        }
        if linked {
            if let Dev::Usart(uart) = &mut self.devs[index] {
                uart.owed_steps = uart.owed_steps.saturating_add(steps);
                uart.owed_cycles = uart.owed_cycles.saturating_add(cycles);
            }
        }
    }

    /// True when the first instruction clock or a later rollback check can
    /// still need the pre-clock timer, UART, ADC, SysTick, and pending-IRQ state.
    fn clocks_rollback_needed(&self, steps: u32, cycles: u32) -> bool {
        if self.any_actionable() {
            return true;
        }
        if self.hold && self.in_handler {
            return false;
        }
        if self.usb_may_irq(cycles) {
            return true;
        }
        if self.systick_may_irq(cycles) {
            return true;
        }
        for i in 0..self.tim_live.len() {
            if self.tim_may_irq(self.tim_live[i], cycles) {
                return true;
            }
        }
        if !self.adc_live.is_empty() && steps > 0 {
            return true;
        }
        if !self.uart_live.is_empty() && steps > 0 {
            return true;
        }
        false
    }

    fn save_clocks_for_rollback(&mut self, steps: u32, cycles: u32) {
        self.ext_timers_saved = self.ext_timer_count() != 0;
        if self.ext_timers_saved {
            if let Some(ext) = self.mmio_ext.as_mut() {
                ext.save_timers();
            }
        }
        if self.ext_timers_saved || self.clocks_rollback_needed(steps, cycles) {
            self.snap_clocks();
            self.clocks_saved = true;
        } else {
            self.clocks_saved = false;
        }
    }

    fn snap_clocks(&mut self) {
        self.clock_snap.acc = self.cycle_acc;
        self.clock_snap.usb_frac = self.usb_frac;
        self.clock_snap.pending_ids = self.pending_ids;
        self.clock_snap.pending_len = self.pending_len;
        self.clock_snap.pending_count = self.ext_pending_count;
        self.clock_snap.systick_nvic = self.systick_nvic;
        self.clock_snap.tims.clear();
        for i in 0..self.tim_live.len() {
            let index = self.tim_live[i];
            if let Dev::Tim(tim) = &self.devs[index] {
                self.clock_snap.tims.push(TimClock {
                    index,
                    acc: tim.acc,
                    cnt: tim.cells.get(0x24),
                    sr: tim.cells.get(0x10),
                    cr1: tim.cells.get(0),
                });
            }
        }
        self.clock_snap.uart.clear();
        for i in 0..self.uart_live.len() {
            let index = self.uart_live[i];
            if let Dev::Usart(uart) = &self.devs[index] {
                self.clock_snap.uart.push(UartClock {
                    index,
                    phase: uart.phase,
                    txe: uart.txe,
                    tc: uart.tc,
                    txe_line: uart.txe_line,
                    tc_line: uart.tc_line,
                    quiet: uart.quiet,
                    armed: uart.armed,
                    edge: uart.edge,
                    owed_steps: uart.owed_steps,
                    owed_cycles: uart.owed_cycles,
                });
            }
        }
        self.clock_snap.adc.clear();
        for i in 0..self.adc_live.len() {
            let index = self.adc_live[i];
            let (sr, dr, seq_index, armed, irq_line) = match &self.devs[index] {
                Dev::Adc(adc) => (adc.sr, adc.dr, adc.seq_index, adc.armed, adc.irq_line),
                _ => continue,
            };
            let mut sequence = Vec::new();
            if armed {
                if let Dev::Adc(adc) = &self.devs[index] {
                    sequence.extend_from_slice(&adc.sequence);
                }
            }
            let elapsed = match &self.devs[index] {
                Dev::Adc(adc) => adc.elapsed,
                _ => 0,
            };
            self.clock_snap.adc.push(AdcClock {
                elapsed,
                index,
                sr,
                dr,
                seq_index,
                armed,
                irq_line,
                sequence,
                saved_sequence: armed,
            });
        }
        self.clock_snap.systick.clear();
        if let Some(index) = self.systick_index {
            if let Dev::SysTick(st) = &self.devs[index] {
                if st.ctrl & 1 != 0 {
                    self.clock_snap.systick.push((st.ctrl, st.val, st.countflag, st.irq_pending));
                }
            }
        }
        self.clock_snap.dwt.clear();
        if let Some(index) = self.dwt_index {
            if let Dev::Dwt(dwt) = &self.devs[index] {
                if dwt.ctrl & 1 != 0 {
                    self.clock_snap.dwt.push(dwt.cyccnt);
                }
            }
        }
    }

    fn restore_clocks(&mut self) {
        if !self.clocks_saved {
            return;
        }
        self.clocks_saved = false;
        if self.ext_timers_saved {
            self.ext_timers_saved = false;
            if let Some(ext) = self.mmio_ext.as_mut() {
                ext.restore_timers();
            }
        }
        self.cycle_acc = self.clock_snap.acc;
        self.usb_frac = self.clock_snap.usb_frac;
        self.restore_pending_ids();
        self.systick_nvic = self.clock_snap.systick_nvic;
        let tim_n = self.clock_snap.tims.len();
        for i in 0..tim_n {
            let snap = &self.clock_snap.tims[i];
            let index = snap.index;
            let acc = snap.acc;
            let cnt = snap.cnt;
            let sr = snap.sr;
            let cr1 = snap.cr1;
            if let Dev::Tim(tim) = &mut self.devs[index] {
                tim.cells.set(0, cr1);
                tim.acc = acc;
                tim.cells.set(0x24, cnt);
                tim.cells.set(0x10, sr);
            }
        }
        let uart_n = self.clock_snap.uart.len();
        for i in 0..uart_n {
            let snap = &self.clock_snap.uart[i];
            let index = snap.index;
            if let Dev::Usart(uart) = &mut self.devs[index] {
                uart.phase = snap.phase;
                uart.txe = snap.txe;
                uart.tc = snap.tc;
                uart.txe_line = snap.txe_line;
                uart.tc_line = snap.tc_line;
                uart.quiet = snap.quiet;
                uart.armed = snap.armed;
                uart.edge = snap.edge;
                uart.owed_steps = snap.owed_steps;
                uart.owed_cycles = snap.owed_cycles;
            }
        }
        let adc_n = self.clock_snap.adc.len();
        for i in 0..adc_n {
            let index = self.clock_snap.adc[i].index;
            let sr = self.clock_snap.adc[i].sr;
            let dr = self.clock_snap.adc[i].dr;
            let seq_index = self.clock_snap.adc[i].seq_index;
            let armed = self.clock_snap.adc[i].armed;
            let irq_line = self.clock_snap.adc[i].irq_line;
            let saved_sequence = self.clock_snap.adc[i].saved_sequence;
            let elapsed = self.clock_snap.adc[i].elapsed;
            if let Dev::Adc(adc) = &mut self.devs[index] {
                adc.elapsed = elapsed;
                adc.sr = sr;
                adc.cells.set(0, sr);
                adc.dr = dr;
                adc.seq_index = seq_index;
                adc.armed = armed;
                adc.irq_line = irq_line;
                if saved_sequence {
                    adc.sequence.clone_from(&self.clock_snap.adc[i].sequence);
                }
            }
        }
        if let (Some(index), Some((ctrl, val, countflag, irq_pending))) =
            (self.systick_index, self.clock_snap.systick.first().copied())
        {
            if let Dev::SysTick(st) = &mut self.devs[index] {
                st.ctrl = ctrl;
                st.val = val;
                st.countflag = countflag;
                st.irq_pending = irq_pending;
            }
        }
        if let (Some(index), Some(cyccnt)) = (self.dwt_index, self.clock_snap.dwt.first().copied()) {
            if let Dev::Dwt(dwt) = &mut self.devs[index] {
                dwt.cyccnt = cyccnt;
                dwt.cells.set(4, cyccnt);
            }
        }
        self.refresh_clock_live();
    }

    fn restore_pending_ids(&mut self) {
        let saved_len = self.clock_snap.pending_len as usize;
        let mut saved = [0u8; 256];
        saved[..saved_len].copy_from_slice(&self.clock_snap.pending_ids[..saved_len]);
        while self.pending_len > 0 {
            let irq = self.pending_ids[self.pending_len as usize - 1];
            self.set_ext_pending(irq as usize, false);
        }
        for irq in saved.iter().take(saved_len) {
            self.set_ext_pending(*irq as usize, true);
        }
        self.ext_pending_count = self.clock_snap.pending_count;
    }

    fn refresh_clock_live(&mut self) {
        self.refresh_tim_live();
        self.refresh_adc_live();
        self.refresh_uart_live();
        self.refresh_wake_armed();
    }

    fn refresh_tim_live(&mut self) {
        self.tim_live.clear();
        for i in 0..self.tim_index.len() {
            let index = self.tim_index[i];
            if let Dev::Tim(tim) = &self.devs[index] {
                if tim.cells.get(0) & 1 != 0 {
                    self.tim_live.push(index);
                }
            }
        }
    }

    fn refresh_adc_live(&mut self) {
        self.adc_live.clear();
        for i in 0..self.adc_index.len() {
            let index = self.adc_index[i];
            if let Dev::Adc(adc) = &self.devs[index] {
                if adc.armed || adc.irq_line {
                    self.adc_live.push(index);
                }
            }
        }
    }

    fn refresh_uart_live(&mut self) {
        self.uart_live.clear();
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            if let Dev::Usart(uart) = &self.devs[index] {
                if uart_clock_live(uart) {
                    self.uart_live.push(index);
                }
            }
        }
    }

    fn systick_may_irq(&self, cycles: u32) -> bool {
        let Some(index) = self.systick_index else { return false };
        let Some(Dev::SysTick(st)) = self.devs.get(index) else { return false };
        if cycles == 0 || st.ctrl & 1 == 0 || st.ctrl & 2 == 0 {
            return false;
        }
        st.val == 0 || st.val <= cycles
    }

    fn tim_may_irq(&self, index: usize, cycles: u32) -> bool {
        let Dev::Tim(tim) = &self.devs[index] else { return false };
        if !tim_irq_armed(tim) {
            return false;
        }
        let dier = tim.cells.get(0x0C);
        if tim.cells.get(0x10) & dier & TIM_EVENT_MASK != 0 {
            return false;
        }
        let (cpu_hz, tim_hz) = self.tim_hz(tim.apb2, tim.rcc_index);
        let div = (tim.cells.get(0x28) & 0xFFFF) + 1;
        let mut quantum = cpu_hz as u64 * div as u64;
        if quantum == 0 {
            quantum = 1;
        }
        let acc = tim.acc + cycles as u64 * tim_hz as u64;
        let ticks = acc / quantum;
        if ticks == 0 {
            return false;
        }
        let mask = tim_width_mask(tim.bits32);
        let arr = tim.cells.get(0x2C) & mask;
        let period = arr as u64 + 1;
        let mut pos = (tim.cells.get(0x24) & mask) as u64;
        if pos > arr as u64 {
            pos = 0;
        }
        if let Some(phase) = timer_phase(tim) {
            if dier & 1 != 0 && ticks >= phase.until_update() {
                return true;
            }
            for channel in 0..4 {
                if dier & (1 << (channel + 1)) != 0
                    && phase.until_compare((tim.ccr[channel] & mask) as u64).is_some_and(|n| ticks >= n)
                {
                    return true;
                }
            }
            return false;
        }
        if dier & 1 != 0 && pos + ticks >= period {
            return true;
        }
        for channel in 0..4 {
            if dier & (1 << (channel + 1)) == 0 {
                continue;
            }
            if compare_crossed(pos, ticks, (tim.ccr[channel] & mask) as u64, arr as u64) {
                return true;
            }
        }
        false
    }

    fn usb_may_irq(&self, cycles: u32) -> bool {
        if self.usb_index.is_empty() {
            return false;
        }
        let us = self.peek_usb_us(cycles);
        for i in 0..self.usb_index.len() {
            match &self.devs[self.usb_index[i]] {
                Dev::Usb(usb) if usb.may_irq_within(us) => return true,
                Dev::UsbFs(usb) if usb.may_irq_within(us) => return true,
                _ => {}
            }
        }
        false
    }

    fn peek_usb_us(&self, cycles: u32) -> u64 {
        if cycles == 0 {
            return 0;
        }
        let hz = u64::from(self.cpu_hz().max(1));
        let frac = self.usb_frac.saturating_add(u64::from(cycles).saturating_mul(1_000_000));
        frac / hz
    }

    fn link_ready(&self, index: usize) -> bool {
        let Some(Dev::Usart(uart)) = self.devs.get(index) else { return false };
        if !uart.linked || self.cbs.link == 0 {
            return false;
        }
        let steps_hit = if uart.due_steps == 0 {
            uart.owed_steps > 0
        } else {
            uart.owed_steps >= uart.due_steps
        };
        let cycles_hit = if uart.due_cycles == 0 {
            uart.owed_cycles > 0
        } else {
            uart.owed_cycles >= uart.due_cycles
        };
        steps_hit || cycles_hit
    }

    fn sync_due_links(&mut self) {
        for i in 0..self.uart_index.len() {
            let index = self.uart_index[i];
            if self.link_ready(index) {
                self.sync_link(index);
            }
        }
    }

    /// Hand owed virtual time to the host device and take back TXE/TC/RX.
    fn sync_link(&mut self, index: usize) {
        let (steps, cycles) = {
            let Dev::Usart(uart) = &mut self.devs[index] else { return };
            if !uart.linked {
                return;
            }
            let steps = uart.owed_steps;
            let cycles = uart.owed_cycles;
            uart.owed_steps = 0;
            uart.owed_cycles = 0;
            (steps, cycles)
        };
        let packed = self.call_link(index as u32, steps, cycles);
        if let Dev::Usart(uart) = &mut self.devs[index] {
            uart.due_steps = (packed >> 32) as u32;
            uart.due_cycles = packed as u32;
        }
        self.pump_link_irqs(index);
    }

    fn pump_link_irqs(&mut self, index: usize) {
        let rx = {
            let Dev::Usart(uart) = &mut self.devs[index] else { return };
            uart.take_rx()
        };
        let tx = {
            let Dev::Usart(uart) = &mut self.devs[index] else { return };
            uart.pending_tx()
        };
        if let Some(irq) = rx {
            self.pend_irq(irq as i32);
        }
        if let Some(irq) = tx {
            self.pend_irq(irq);
        }
        self.refresh_uart_live();
    }

    fn call_link(&self, index: u32, steps: u32, cycles: u32) -> u64 {
        if self.cbs.link == 0 {
            return (u32::MAX as u64) << 32 | u32::MAX as u64;
        }
        let link: super::LinkFn = unsafe { std::mem::transmute(self.cbs.link) };
        unsafe { link(index, steps, cycles, self.cbs.user) }
    }

    pub fn pend_irq(&mut self, irq: i32) {
        if !(0..256).contains(&irq) { return; }
        self.set_ext_pending(irq as usize, true);
    }

    fn set_ext_pending(&mut self, irq: usize, value: bool) {
        if irq >= 256 { return; }
        let current = self.ext_pending[irq] != 0;
        if current == value { return; }
        self.ext_pending[irq] = value as u8;
        if value {
            self.ext_pending_count += 1;
            if (self.pending_len as usize) < self.pending_ids.len() {
                self.pending_ids[self.pending_len as usize] = irq as u8;
                self.pending_len += 1;
            }
        } else {
            if self.ext_pending_count > 0 {
                self.ext_pending_count -= 1;
            }
            self.drop_pending_id(irq as u8);
        }
    }

    fn drop_pending_id(&mut self, irq: u8) {
        let mut i = 0usize;
        while i < self.pending_len as usize {
            if self.pending_ids[i] == irq {
                self.pending_len -= 1;
                self.pending_ids[i] = self.pending_ids[self.pending_len as usize];
                return;
            }
            i += 1;
        }
    }

    fn rebuild_pending_ids(&mut self) {
        let mut n = 0usize;
        for irq in 0..256 {
            if self.ext_pending[irq] != 0 {
                self.pending_ids[n] = irq as u8;
                n += 1;
            }
        }
        self.pending_len = n as u16;
    }

    fn dev_read(&mut self, addr: u32, size: u32) -> Option<u32> {
        if self.in_bitband(addr) {
            let (byte, bit) = self.bitband_locate(addr, size)?;
            let current = self.load_target_byte(byte)?;
            return Some(u32::from((current >> bit) & 1));
        }
        if !(1..=4).contains(&size) { return None; }
        if let Some(index) = self.find_dev(addr) {
            if self.link_ready(index) {
                self.sync_link(index);
            }
            let offset = addr - self.devs[index].base_size().0;
            return self.read_index(index, offset, size);
        }
        if (0xE000_E000..0xE000_F000).contains(&addr) {
            return self.scs_read(addr, size);
        }
        None
    }

    fn dev_write(&mut self, addr: u32, size: u32, value: u32) -> Effect {
        if self.in_bitband(addr) {
            return self.write_bitband(addr, size, value);
        }
        if !(1..=4).contains(&size) { return Effect::Fallback; }
        if let Some(index) = self.find_dev(addr) {
            let offset = addr - self.devs[index].base_size().0;
            return self.write_index(index, offset, size, value & mask(size));
        }
        if (0xE000_E000..0xE000_F000).contains(&addr) {
            return if self.scs_write(addr, size, value & mask(size)) { Effect::Done } else { Effect::Fallback };
        }
        Effect::Fallback
    }

    fn in_bitband(&self, addr: u32) -> bool {
        let addr = addr as u64;
        self.bitbands.iter().any(|win| {
            let end = win.base as u64 + win.size as u64;
            addr >= win.base as u64 && addr < end
        })
    }

    /// ``(target_byte, bit_in_byte)`` for a contained alias access.
    /// ``None`` when ``addr`` is in a window but the access is not a legal
    /// contained 1/2/4-byte reference: the caller falls back to Python.
    fn bitband_locate(&self, addr: u32, size: u32) -> Option<(u32, u32)> {
        if !(1..=4).contains(&size) {
            return None;
        }
        let start = addr as u64;
        let access_end = start + size as u64;
        for win in &self.bitbands {
            let win_end = win.base as u64 + win.size as u64;
            if start < win.base as u64 || start >= win_end {
                continue;
            }
            if access_end > win_end {
                return None;
            }
            let offset = addr - win.base;
            let byte = win.target.wrapping_add(offset / 32);
            let bit = (offset % 32) / 4;
            return Some((byte, bit));
        }
        None
    }

    /// Canonical `(word_addr, bit_pos)` for a peripheral bit-band alias.
    /// Returns `None` for SRAM bit-band aliases (which map directly to guest RAM)
    /// and for nested/illegal alias accesses.
    fn bitband_word_bit(&self, addr: u32, size: u32) -> Option<(u32, u32)> {
        let (byte, bit_in_byte) = self.bitband_locate(addr, size)?;
        if self.in_bitband(byte) || self.ram_contains(byte) {
            return None;
        }
        let word_addr = byte & !3;
        let bit_pos = ((byte & 3) * 8) + bit_in_byte;
        Some((word_addr, bit_pos))
    }

    fn write_bitband(&mut self, addr: u32, size: u32, value: u32) -> Effect {
        let Some((byte, bit)) = self.bitband_locate(addr, size) else {
            return Effect::Fallback;
        };
        // A target that is itself an alias stores nothing. Python returns
        // before the read-modify-write.
        if self.in_bitband(byte) {
            return Effect::Done;
        }
        let Some(current) = self.load_target_byte(byte) else {
            return Effect::Fallback;
        };
        let updated = if value & 1 != 0 {
            current | (1 << bit)
        } else {
            current & !(1 << bit)
        };
        self.store_target_byte(byte, updated)
    }

    /// Byte a bit-band alias reads. Rust devices and plain RAM stay here.
    /// Anything else (a Python-only peripheral, an unmapped hole) is
    /// ``None`` so the whole alias access falls back.
    fn load_target_byte(&mut self, addr: u32) -> Option<u8> {
        if self.in_bitband(addr) {
            return Some(0);
        }
        // Python polls the alias address, not the word under it. Unmodeled
        // RCC and EXTI words are the same: the satisfier keys on the alias.
        if self.sticky_at(addr).is_some() || self.unmodeled_at(addr, 1).is_some() {
            return None;
        }
        if self.find_dev(addr).is_some() || (0xE000_E000..0xE000_F000).contains(&addr) {
            return self.dev_read(addr, 1).map(|value| (value & 0xFF) as u8);
        }
        if self.ram_contains(addr) {
            let mut buf = [0u8; 1];
            if self.mem_read(addr as u64, buf.as_mut_ptr() as *mut c_void, 1) {
                return Some(buf[0]);
            }
            return None;
        }
        None
    }

    fn store_target_byte(&mut self, addr: u32, value: u8) -> Effect {
        if self.sticky_at(addr).is_some() || self.unmodeled_at(addr, 1).is_some() {
            return Effect::Fallback;
        }
        let modeled = self.find_dev(addr).is_some() || (0xE000_E000..0xE000_F000).contains(&addr);
        if modeled {
            let effect = self.dev_write(addr, 1, value as u32);
            if matches!(effect, Effect::Fallback) {
                return Effect::Fallback;
            }
            // Python mirrors the updated byte into guest memory after the
            // plugin write. The device cell remains the source of truth.
            self.mirror_byte(addr, value);
            return effect;
        }
        if self.ram_contains(addr) && self.mirror_byte(addr, value) {
            self.mark_dirty(addr, 1);
            return Effect::Done;
        }
        Effect::Fallback
    }

    fn mirror_byte(&self, addr: u32, value: u8) -> bool {
        let byte = [value];
        self.mem_write(addr as u64, byte.as_ptr() as *const c_void, 1)
    }

    fn ram_contains(&self, addr: u32) -> bool {
        self.rams.iter().any(|ram| {
            let end = ram.base as u64 + ram.size as u64;
            addr as u64 >= ram.base as u64 && (addr as u64) < end
        })
    }

    fn find_dev(&self, addr: u32) -> Option<usize> {
        self.devs.iter().position(|dev| {
            let (base, size) = dev.base_size();
            addr >= base && addr < base.wrapping_add(size)
        })
    }

    fn read_index(&mut self, index: usize, offset: u32, size: u32) -> Option<u32> {
        let notify = self.uart_notify;
        let usart_before = match &self.devs[index] {
            Dev::Usart(uart) => Some((uart.rx_data_off, uart.rx.len())),
            _ => None,
        };
        if matches!(self.devs.get(index), Some(Dev::Tim(_) | Dev::SysTick(_) | Dev::Dwt(_))) {
            self.note_timer_read();
        } else {
            self.note_non_timer_mmio();
        }
        let value = match &mut self.devs[index] {
            Dev::Usart(uart) => uart.read(offset, size),
            Dev::Gpio(gpio) => gpio.read(offset, size),
            Dev::Rcc(rcc) => rcc.read(offset, size),
            Dev::Adc(adc) => {
                let value = adc.read(offset, size)?;
                let irq = if adc.irq_line { adc.irq } else { -1 };
                if irq >= 0 { self.pend_irq(irq); }
                Some(value)
            }
            Dev::Dma(dma) => dma.read(offset, size),
            Dev::Tim(tim) => tim.read(offset, size),
            Dev::SysTick(st) => st.read(offset, size),
            Dev::Dwt(dwt) => dwt.read(offset, size),
            Dev::Sticky(dev) => dev.read(offset, size).map(|(value, _modeled)| value),
            Dev::Exti(exti) => exti.read(offset, size),
            Dev::F4(dev) => dev.read(offset, size),
            Dev::Bus(bus) => bus.read(offset, size),
            Dev::Usb(usb) => usb.read(offset, size),
            Dev::UsbFs(usb) => usb.read(offset, size),
            Dev::K64(dev) => dev.read(offset, size),
            Dev::Clock(dev) => dev.read(offset, size),
            Dev::Hsem(dev) => dev.read(offset, size),
            Dev::Rng(dev) => dev.read(offset, size),
        };
        if matches!(self.devs.get(index), Some(Dev::Usb(_) | Dev::UsbFs(_))) {
            self.sync_usb_irq(index);
        }
        if let Some((data_off, before)) = usart_before {
            let shrunk = match &self.devs[index] {
                Dev::Usart(uart) => notify && offset == data_off && uart.rx.len() != before,
                _ => false,
            };
            if shrunk {
                self.pending_uart_note = Some(index as u32);
            }
            let drained = match &mut self.devs[index] {
                Dev::Usart(uart) if offset == data_off && before > 0 && uart.rx.is_empty() => {
                    Some(uart.latch_idle())
                }
                _ => None,
            };
            if let Some(Some(irq)) = drained {
                self.pend_irq(irq);
            }
        }
        match self.devs.get(index) {
            Some(Dev::Usart(_)) => self.refresh_uart_live(),
            Some(Dev::Adc(_)) => self.refresh_adc_live(),
            _ => {}
        }
        value
    }

    fn write_index(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        if !matches!(self.devs.get(index), Some(Dev::Tim(_) | Dev::SysTick(_) | Dev::Dwt(_))) {
            self.note_non_timer_mmio();
        }
        let kind = match &self.devs[index] {
            Dev::Usart(_) => 0,
            Dev::Gpio(_) => 1,
            Dev::Rcc(_) => 2,
            Dev::Adc(_) => 3,
            Dev::Dma(_) => 4,
            Dev::Tim(_) => 5,
            Dev::SysTick(_) => 6,
            Dev::Dwt(_) => 7,
            Dev::Sticky(_) => 8,
            Dev::Exti(_) => 9,
            Dev::F4(_) => 10,
            Dev::Bus(_) => 11,
            Dev::Usb(_) => 12,
            Dev::K64(_) => 13,
            Dev::Clock(_) => 14,
            Dev::Hsem(_) => 15,
            Dev::UsbFs(_) => 16,
            Dev::Rng(_) => 17,
        };
        match kind {
            0 => self.write_usart(index, offset, size, value),
            1 => self.write_simple(index, offset, size, value),
            2 => {
                let was = self.cpu_hz();
                let effect = self.write_simple(index, offset, size, value);
                if let Dev::Rcc(rcc) = &mut self.devs[index] { rcc.recompute(); }
                let _ = was;
                effect
            }
            3 => {
                let effect = self.write_simple(index, offset, size, value);
                if let Dev::Adc(adc) = &self.devs[index] {
                    if adc.irq_line && adc.irq >= 0 { self.pend_irq(adc.irq); }
                }
                effect
            }
            4 => self.write_dma(index, offset, size, value),
            5 => self.write_tim(index, offset, size, value),
            6 => self.write_systick(index, offset, size, value),
            8 => self.write_sticky_raw(index, offset, size, value),
            9 => self.write_simple(index, offset, size, value),
            10 => {
                let effect = self.write_simple(index, offset, size, value);
                let (is_flash, erase) = match &mut self.devs[index] {
                    Dev::F4(dev) if dev.kind == F4_FLASH => (true, dev.pending_erase.take()),
                    _ => (false, None),
                };
                if is_flash {
                    if let Some((ebase, esize)) = erase {
                        // Defer the host memory erase to the next block boundary
                        // so Unicorn never exits mid-TB with PC still at TB start
                        // and never invalidates TBs inside a memory write hook.
                        self.flash_pending_erase = Some((ebase, esize));
                        self.flash_mutations = self.flash_mutations.wrapping_add(1);
                    }
                    self.request_flash_protect_sync();
                }
                effect
            }
            11 => self.write_bus(index, offset, size, value),
            12 => {
                let ok = match &mut self.devs[index] {
                    Dev::Usb(usb) => usb.write(offset, size, value),
                    _ => false,
                };
                self.sync_usb_irq(index);
                if ok { Effect::Done } else { Effect::Fallback }
            }
            13 => {
                let ok = match &mut self.devs[index] {
                    Dev::K64(dev) => dev.write(offset, size, value),
                    _ => false,
                };
                if ok { Effect::Done } else { Effect::Fallback }
            }
            14 => {
                let ok = match &mut self.devs[index] {
                    Dev::Clock(dev) => dev.write(offset, size, value),
                    _ => false,
                };
                if ok { Effect::Done } else { Effect::Fallback }
            }
            15 => {
                let ok = match &mut self.devs[index] {
                    Dev::Hsem(dev) => dev.write(offset, size, value),
                    _ => false,
                };
                if ok { Effect::Done } else { Effect::Fallback }
            }
            17 => {
                let ok = match &mut self.devs[index] {
                    Dev::Rng(dev) => dev.write(offset, size, value),
                    _ => false,
                };
                if ok { Effect::Done } else { Effect::Fallback }
            }
            16 => {
                let ok = match &mut self.devs[index] {
                    Dev::UsbFs(usb) => usb.write(offset, size, value),
                    _ => false,
                };
                self.sync_usb_irq(index);
                if ok { Effect::Done } else { Effect::Fallback }
            }
            _ => self.write_simple(index, offset, size, value),
        }
    }

    fn sticky_at(&self, addr: u32) -> Option<usize> {
        let index = self.find_dev(addr)?;
        if matches!(self.devs[index], Dev::Sticky(_)) {
            Some(index)
        } else {
            None
        }
    }

    /// RCC, EXTI, or timer word whose Python read is unmodeled, so the poll
    /// satisfier may rewrite it. Modeled words (CR, CFGR, TIM CR1, ...) stay
    /// on the plain device path.
    fn unmodeled_at(&self, addr: u32, size: u32) -> Option<usize> {
        let index = self.find_dev(addr)?;
        let base = self.devs[index].base_size().0;
        let offset = addr.wrapping_sub(base);
        match &self.devs[index] {
            Dev::Rcc(dev) => {
                let word = word_of(offset, size, dev.size)?;
                if dev.modeled(word) { None } else { Some(index) }
            }
            Dev::Exti(dev) => {
                let word = word_of(offset, size, dev.size)?;
                if dev.modeled(word) { None } else { Some(index) }
            }
            Dev::Tim(dev) => {
                let word = word_of(offset, size, dev.size)?;
                if dev.modeled(word) { None } else { Some(index) }
            }
            Dev::F4(dev) => {
                let word = word_of(offset, size, dev.size)?;
                if dev.modeled(word) {
                    None
                } else {
                    Some(index)
                }
            }
            Dev::Bus(dev) => {
                let word = word_of(offset, size, dev.size)?;
                if dev.modeled(word) { None } else { Some(index) }
            }
            _ => None,
        }
    }

    fn read_unmodeled_guest(&mut self, index: usize, addr: u32, size: u32) -> Option<u32> {
        let base = self.devs[index].base_size().0;
        let offset = addr.wrapping_sub(base);
        let value = match &self.devs[index] {
            Dev::Rcc(dev) => dev.read(offset, size)?,
            Dev::Exti(dev) => dev.read(offset, size)?,
            Dev::Tim(dev) => dev.read(offset, size)?,
            Dev::F4(dev) => dev.read(offset, size)?,
            Dev::Bus(dev) => dev.peek(offset, size)?,
            _ => return None,
        };
        let updated = self.satisfy_sticky_read(addr, size, value, false);
        if updated != value {
            match &mut self.devs[index] {
                Dev::Rcc(dev) => {
                    dev.write(offset, size, updated);
                }
                Dev::Exti(dev) => {
                    dev.write(offset, size, updated);
                }
                Dev::Tim(dev) => {
                    dev.write(offset, size, updated);
                }
                Dev::F4(dev) => {
                    dev.write(offset, size, updated);
                }
                Dev::Bus(dev) => {
                    dev.write(offset, size, updated);
                }
                _ => {}
            }
        }
        Some(updated)
    }

    fn write_unmodeled_guest(&mut self, index: usize, addr: u32, size: u32, value: u32) -> Effect {
        let base = self.devs[index].base_size().0;
        let offset = addr.wrapping_sub(base);
        let ok = match &mut self.devs[index] {
            Dev::Rcc(dev) => dev.write(offset, size, value),
            Dev::Exti(dev) => dev.write(offset, size, value),
            Dev::Tim(dev) => dev.write(offset, size, value),
            Dev::F4(dev) => dev.write(offset, size, value),
            Dev::Bus(dev) => dev.write(offset, size, value),
            _ => false,
        };
        if !ok {
            return Effect::Fallback;
        }
        if let Dev::Tim(tim) = &mut self.devs[index] {
            if offset & !3 == 0x14 && insert(0, offset, size, 0x14, value) & 1 != 0 {
                if let Some(irq) = tim.generate_update() {
                    self.pend_irq(irq);
                }
            }
        }
        // Compare registers are unmodeled timer words, so CCR writes land
        // here instead of `write_tim`. A compare rewrite is still a
        // reschedule and must drop the CNT spin count.
        if let Dev::Tim(tim) = &self.devs[index] {
            if offset != 0x10 && self.counter_poll_addr == tim.base.wrapping_add(0x24) {
                self.counter_polls = 0;
                self.counter_poll_addr = 0;
            }
        }
        self.poll.observe_write(addr, size);
        Effect::Done
    }

    pub fn irq_load(
        &mut self,
        lines: &[irqpolicy::JigIrqLine],
        hits: &[irqpolicy::JigIrqHit],
        events: &[irqpolicy::JigIrqEvent],
        enabled: u32,
        idle_hits: u32,
        post_config: u32,
    ) {
        self.irq.load(lines, hits, events, enabled, idle_hits, post_config);
    }

    pub fn irq_begin(&mut self) {
        self.irq.begin_execution();
    }

    pub fn irq_finish(&mut self, faulted: bool) {
        self.irq.finish_execution(faulted);
    }

    /// Sample ``irq_policy`` before this instruction is checked for an exception.
    fn irq_before(&mut self, addr: u32) {
        if !self.irq.enabled {
            return;
        }
        let addr = addr & !1;
        let instructions = self.instructions;
        let enabled = self.ext_enabled;
        self.irq.observe(&enabled, instructions);
        if self.active.iter().any(|flag| *flag != 0) {
            return;
        }
        let hits = self.irq.hit(addr);
        if matches!(self.pending_exception(), Ok(Some(_))) {
            return;
        }
        let half = u32::from(self.read_u16(addr).unwrap_or(0));
        let Some(reason) = self.irq.wait_reason(half, hits, instructions) else { return };
        if !self.irq_gate(instructions) {
            return;
        }
        let enabled = self.ext_enabled;
        let pending = self.ext_pending;
        let Some(irq) = self.irq.choose(&enabled, &pending) else { return };
        self.pend_irq(irq as i32);
        self.irq.record(irq, reason, instructions, addr);
        self.irq_note(irq, reason, instructions, addr);
    }

    fn irq_gate(&self, instructions: u64) -> bool {
        if self.cbs.irq_gate == 0 {
            return true;
        }
        let gate: super::IrqGateFn = unsafe { std::mem::transmute(self.cbs.irq_gate) };
        unsafe { gate(instructions, self.cbs.user) != 0 }
    }

    fn irq_note(&self, irq: u32, reason: u32, instructions: u64, pc: u32) {
        if self.cbs.irq_note == 0 {
            return;
        }
        let note: super::IrqNoteFn = unsafe { std::mem::transmute(self.cbs.irq_note) };
        unsafe { note(irq, reason, instructions, pc, self.cbs.user) };
    }

    fn read_sticky_guest(&mut self, index: usize, addr: u32, size: u32) -> Option<u32> {
        let base = self.devs[index].base_size().0;
        let offset = addr.wrapping_sub(base);
        let (value, modeled) = match &self.devs[index] {
            Dev::Sticky(dev) => dev.read(offset, size)?,
            _ => return None,
        };
        let updated = self.satisfy_sticky_read(addr, size, value, modeled);
        if updated != value {
            if let Dev::Sticky(dev) = &mut self.devs[index] {
                dev.accept(offset, size, updated);
            }
        }
        Some(updated)
    }

    fn write_sticky_guest(&mut self, index: usize, addr: u32, size: u32, value: u32) -> Effect {
        let base = self.devs[index].base_size().0;
        let offset = addr.wrapping_sub(base);
        let ok = match &mut self.devs[index] {
            Dev::Sticky(dev) => dev.write(offset, size, value),
            _ => false,
        };
        if !ok {
            return Effect::Fallback;
        }
        self.poll.observe_write(addr, size);
        Effect::Done
    }

    /// DMA and other internal copies update the cell and do not count as a guest poll.
    fn write_sticky_raw(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let ok = match &mut self.devs[index] {
            Dev::Sticky(dev) => dev.write(offset, size, value),
            _ => false,
        };
        if ok { Effect::Done } else { Effect::Fallback }
    }

    fn satisfy_sticky_read(&mut self, addr: u32, size: u32, value: u32, modeled: bool) -> u32 {
        let pc = self.guest_pc();
        let mem_fn = self.mem_read;
        let uc = self.uc;
        let reg_fn = self.reg_read;
        let reg_pc = self.reg_pc;
        let reg_lr = self.reg_lr;
        let reg_sp = self.reg_sp;
        let reg_r0 = self.reg_r0;
        let read_half = |at: u32| -> Option<u32> {
            if mem_fn == 0 {
                return None;
            }
            let read: super::MemRead = unsafe { std::mem::transmute(mem_fn) };
            let mut buf = [0u8; 2];
            let ok = unsafe { read(uc as *mut c_void, at as u64, buf.as_mut_ptr() as *mut c_void, 2) };
            if ok != 0 {
                return None;
            }
            Some(u16::from_le_bytes(buf) as u32)
        };
        let read_reg = |index: u32| -> u32 {
            if reg_fn == 0 {
                return 0;
            }
            let id = if index == 15 {
                reg_pc
            } else if index == 14 {
                reg_lr
            } else if index == 13 {
                reg_sp
            } else if index <= 12 {
                reg_r0.wrapping_add(index)
            } else {
                return 0;
            };
            if id == 0 {
                return 0;
            }
            let read: super::RegRead = unsafe { std::mem::transmute(reg_fn) };
            let mut out = 0u64;
            let ok = unsafe { read(uc as *mut c_void, id as i32, &mut out) };
            if ok != 0 { 0 } else { out as u32 }
        };
        let hit: PollHit = self.poll.observe_read(pc, addr, size, value, modeled, read_half, read_reg);
        if let Some(fresh) = hit.fresh {
            self.call_poll(addr, size, fresh.old, fresh.new, fresh.count);
        }
        hit.value
    }

    fn guest_pc(&self) -> u32 {
        self.reg_read(self.reg_pc).unwrap_or(0) as u32 & !1
    }

    fn call_poll(&self, addr: u32, size: u32, old: u32, new: u32, count: u32) {
        if self.cbs.poll == 0 {
            return;
        }
        let cb: super::PollFn = unsafe { std::mem::transmute(self.cbs.poll) };
        unsafe { cb(addr, size, old, new, count, self.cbs.user) };
    }

    fn write_simple(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let ok = match &mut self.devs[index] {
            Dev::Gpio(gpio) => gpio.write(offset, size, value),
            Dev::Rcc(rcc) => rcc.write(offset, size, value),
            Dev::Adc(adc) => adc.write(offset, size, value),
            Dev::Dwt(dwt) => dwt.write(offset, size, value),
            Dev::Exti(exti) => exti.write(offset, size, value),
            Dev::F4(dev) => dev.write(offset, size, value),
            _ => false,
        };
        if ok { Effect::Done } else { Effect::Fallback }
    }

    fn write_bus(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let Dev::Bus(bus) = &mut self.devs[index] else { return Effect::Fallback };
        if bus.write(offset, size, value) { Effect::Done } else { Effect::Fallback }
    }

    fn write_usart(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let outcome = {
            let Dev::Usart(uart) = &mut self.devs[index] else { return Effect::Fallback };
            uart.write(offset, size, value)
        };
        match outcome {
            UsartWrite::Fallback => Effect::Fallback,
            UsartWrite::Done => Effect::Done,
            UsartWrite::Data => {
                let linked = matches!(&self.devs.get(index), Some(Dev::Usart(uart)) if uart.linked);
                let irq = {
                    let Dev::Usart(uart) = &mut self.devs[index] else { return Effect::Done };
                    uart.pending_tx()
                };
                if let Some(irq) = irq { self.pend_irq(irq); }
                if linked {
                    // The byte is already in the Rust queue. The host applies
                    // owed time, then `on_tx`, then publishes TXE/TC/RX back.
                    self.sync_link(index);
                    Effect::Done
                } else if self.uart_notify {
                    Effect::Uart(index as u32)
                } else {
                    Effect::Done
                }
            }
            UsartWrite::Control => {
                let irq = {
                    let Dev::Usart(uart) = &mut self.devs[index] else { return Effect::Done };
                    uart.pending_tx()
                };
                if let Some(irq) = irq { self.pend_irq(irq); }
                self.kick_uart_rx_dma();
                Effect::Done
            }
        }
    }

    fn write_tim(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let was = {
            let Dev::Tim(tim) = &self.devs[index] else { return Effect::Fallback };
            tim.cells.get(0) & 1 != 0
        };
        let ok = {
            let Dev::Tim(tim) = &mut self.devs[index] else { return Effect::Fallback };
            tim.write(offset, size, value)
        };
        if !ok { return Effect::Fallback; }
        // Status-register clears (offset 0x10) are part of a delay poll.
        // Any other timer write is a reschedule: drop the CNT spin count so
        // a compare rewrite cannot be treated as a passive wait.
        if offset != 0x10 {
            let tim_cnt = match &self.devs[index] {
                Dev::Tim(tim) => Some(tim.base.wrapping_add(0x24)),
                _ => None,
            };
            if tim_cnt == Some(self.counter_poll_addr) {
                self.counter_polls = 0;
                self.counter_poll_addr = 0;
            }
        }
        let now = {
            let Dev::Tim(tim) = &self.devs[index] else { return Effect::Done };
            tim.cells.get(0) & 1 != 0
        };
        if self.in_fast_block && !was && now {
            self.catch_up_tim(index);
        }
        Effect::Done
    }

    fn write_systick(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let was = {
            let Dev::SysTick(st) = &self.devs[index] else { return Effect::Fallback };
            st.ctrl & 1 != 0
        };
        let ok = {
            let Dev::SysTick(st) = &mut self.devs[index] else { return Effect::Fallback };
            st.write(offset, size, value)
        };
        if !ok { return Effect::Fallback; }
        let now = {
            let Dev::SysTick(st) = &self.devs[index] else { return Effect::Done };
            st.ctrl & 1 != 0
        };
        if self.in_fast_block && !was && now && !(self.hold && self.in_handler) {
            self.catch_up_systick(index);
        }
        Effect::Done
    }

    fn write_dma(&mut self, index: usize, offset: u32, size: u32, value: u32) -> Effect {
        let started = {
            let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Fallback };
            dma.write_prep(offset, size, value)
        };
        match started {
            DmaPrep::Fallback => Effect::Fallback,
            DmaPrep::Stored => Effect::Done,
            DmaPrep::Start { channel, ccr } => Effect::Dma { index, channel, ccr },
        }
    }

    /// Instructions after the one at `pc` whose time was charged before they
    /// run: the rest of the current block, plus a suspended suffix from an
    /// earlier pause. A counter started at `pc` must see that time, whether or
    /// not execution paused inside the block.
    fn prepaid_after_current(&self) -> u32 {
        let Some(pc) = self.reg_read(self.reg_pc) else { return 0 };
        let pc = (pc as u32) & !1;
        let Some(at) = (0..self.block_n as usize).find(|i| self.block_pc[*i] & !1 == pc) else { return 0 };
        let in_block = self.block_n as usize - at - 1;
        (in_block + self.block_continuation.len()) as u32
    }

    fn catch_up_tim(&mut self, index: usize) {
        let remaining = self.prepaid_after_current();
        if remaining == 0 { return; }
        let cycles = self.peek_cycles(remaining);
        self.tim_chunk(index, remaining, cycles);
    }

    fn catch_up_systick(&mut self, index: usize) {
        let remaining = self.prepaid_after_current();
        if remaining == 0 { return; }
        let cycles = self.peek_cycles(remaining);
        self.systick_chunk(index, cycles);
    }

    fn run_dma(&mut self, index: usize, channel: u32, ccr: u32) -> Effect {
        let busy_hit = {
            let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
            if dma.busy {
                dma.raise_flag(channel, 3);
                let pend = dma.want_pend(channel, ccr, false, false, true);
                let irq = (dma.irq_base + channel - 1) as i32;
                dma.finish_en(channel, ccr & !1);
                Some((pend, irq))
            } else {
                dma.busy = true;
                None
            }
        };
        if let Some((pend, irq)) = busy_hit {
            if pend { self.pend_irq(irq); }
            return Effect::Done;
        }
        let mut error = false;
        let mut moved = 0u32;
        let mut saw_ht = false;
        let (count, periph, mem, pwidth, mwidth, to_periph, pinc, minc, half) = {
            let Dev::Dma(dma) = &self.devs[index] else { return Effect::Done };
            let base = dma.channel_base(channel);
            let count = dma.cells.get(base + 4) & 0xFFFF;
            let periph_w = width_code((ccr >> 8) & 3);
            let mem_w = width_code((ccr >> 10) & 3);
            (
                count,
                dma.cells.get(base + 8),
                dma.cells.get(base + 12),
                periph_w,
                mem_w,
                ccr & (1 << 4) != 0,
                ccr & (1 << 6) != 0,
                ccr & (1 << 7) != 0,
                count / 2,
            )
        };
        let (Some(pwidth), Some(mwidth)) = (pwidth, mwidth) else {
            self.dma_fail(index, channel, ccr, moved, saw_ht);
            return Effect::Done;
        };
        if count == 0 {
            let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
            dma.busy = false;
            dma.finish_en(channel, ccr & !1);
            return Effect::Done;
        }
        if !to_periph && ccr & (1 << 14) == 0 {
            if let Some(uart_index) = self.uart_rx_dma_target(periph) {
                return self.run_uart_rx_dma(index, channel, ccr, uart_index, count, mem, mwidth, minc);
            }
        }
        let mut periph = periph;
        let mut mem = mem;
        for _ in 0..count {
            let (src, sw, dst, dw) = if to_periph { (mem, mwidth, periph, pwidth) } else { (periph, pwidth, mem, mwidth) };
            if src & (sw - 1) != 0 || dst & (dw - 1) != 0 {
                error = true;
                break;
            }
            let Some(value) = self.port_read(src, sw) else { error = true; break };
            if self.port_write_value(dst, dw, value).is_err() {
                error = true;
                break;
            }
            if pinc { periph = periph.wrapping_add(pwidth); }
            if minc { mem = mem.wrapping_add(mwidth); }
            moved += 1;
            if half != 0 && moved == half {
                saw_ht = true;
                if let Dev::Dma(dma) = &mut self.devs[index] { dma.raise_flag(channel, 2); }
            }
        }
        let (pend, irq) = {
            let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
            dma.busy = false;
            let irq = (dma.irq_base + channel - 1) as i32;
            if error {
                let base = dma.channel_base(channel);
                dma.cells.set(base + 4, (count - moved) & 0xFFFF);
                dma.raise_flag(channel, 3);
                let pend = dma.want_pend(channel, ccr, saw_ht, false, true);
                dma.finish_en(channel, ccr & !1);
                (pend, irq)
            } else {
                let circular = ccr & (1 << 5) != 0 && ccr & (1 << 14) == 0;
                let base = dma.channel_base(channel);
                dma.cells.set(base + 4, if circular { count } else { 0 });
                dma.raise_flag(channel, 1);
                let pend = dma.want_pend(channel, ccr, saw_ht, true, false);
                let stored = if circular { ccr } else { ccr & !1 };
                dma.finish_en(channel, stored);
                (pend, irq)
            }
        };
        if pend { self.pend_irq(irq); }
        Effect::Done
    }

    fn uart_rx_dma_target(&self, periph: u32) -> Option<usize> {
        self.devs.iter().position(|dev| {
            let Dev::Usart(uart) = dev else { return false };
            !uart.sercom && uart.dmar() && periph == uart.base.wrapping_add(uart.rx_data_off)
        })
    }

    fn kick_uart_rx_dma(&mut self) {
        let mut starts = Vec::new();
        for (index, dev) in self.devs.iter().enumerate() {
            let Dev::Dma(dma) = dev else { continue };
            for channel in 1..=dma.channels {
                if !dma.enabled(channel) {
                    continue;
                }
                let base = dma.channel_base(channel);
                let ccr = dma.cells.get(base);
                if ccr & (1 << 4) != 0 || ccr & (1 << 14) != 0 {
                    continue;
                }
                let periph = dma.cells.get(base + 8);
                if self.uart_rx_dma_target(periph).is_some() {
                    starts.push((index, channel, ccr));
                }
            }
        }
        for (index, channel, ccr) in starts {
            let _ = self.run_dma(index, channel, ccr);
        }
    }

    fn run_uart_rx_dma(
        &mut self,
        index: usize,
        channel: u32,
        ccr: u32,
        uart_index: usize,
        count: u32,
        mut mem: u32,
        mwidth: u32,
        minc: bool,
    ) -> Effect {
        let circular = ccr & (1 << 5) != 0 && ccr & (1 << 14) == 0;
        let count = count;
        let mut total_moved = 0u32;
        loop {
            let available = match self.devs.get(uart_index) {
                Some(Dev::Usart(uart)) => uart.rx.len() as u32,
                _ => 0,
            };
            if available == 0 {
                let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
                dma.busy = false;
                dma.finish_en(channel, ccr | 1);
                if total_moved > 0 {
                    self.rx_went_quiet(uart_index);
                }
                return Effect::Done;
            }
            let take = count.min(available);
            let half = count / 2;
            let mut moved = 0u32;
            let mut saw_ht = false;
            let mut error = false;
            for _ in 0..take {
                let byte = {
                    let Dev::Usart(uart) = &mut self.devs[uart_index] else { break };
                    if uart.rx.is_empty() {
                        break;
                    }
                    uart.rx.remove(0)
                };
                if mem & (mwidth - 1) != 0 {
                    error = true;
                    break;
                }
                if self.port_write_value(mem, mwidth, byte as u32).is_err() {
                    error = true;
                    break;
                }
                if minc {
                    mem = mem.wrapping_add(mwidth);
                }
                moved += 1;
                total_moved += 1;
                if half != 0 && moved == half {
                    saw_ht = true;
                    if let Dev::Dma(dma) = &mut self.devs[index] {
                        dma.raise_flag(channel, 2);
                    }
                }
            }
            if let Dev::Dma(dma) = &mut self.devs[index] {
                let base = dma.channel_base(channel);
                if minc {
                    dma.cells.set(base + 12, mem);
                }
            }
            if error {
                self.dma_fail(index, channel, ccr, moved, saw_ht);
                return Effect::Done;
            }
            let remain = count - moved;
            let drained = match self.devs.get(uart_index) {
                Some(Dev::Usart(uart)) => uart.rx.is_empty(),
                _ => true,
            };
            if remain == 0 {
                let (pend, irq) = {
                    let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
                    let irq = (dma.irq_base + channel - 1) as i32;
                    let base = dma.channel_base(channel);
                    dma.cells.set(base + 4, if circular { count } else { 0 });
                    dma.raise_flag(channel, 1);
                    let pend = dma.want_pend(channel, ccr, saw_ht, true, false);
                    let stored = if circular { ccr } else { ccr & !1 };
                    dma.finish_en(channel, stored);
                    (pend, irq)
                };
                if pend {
                    self.pend_irq(irq);
                }
                if circular && !drained {
                    continue;
                }
                if drained {
                    let idle = match self.devs.get_mut(uart_index) {
                        Some(Dev::Usart(uart)) => uart.latch_idle(),
                        _ => None,
                    };
                    if let Some(irq) = idle {
                        self.pend_irq(irq);
                    }
                }
                if let Dev::Dma(dma) = &mut self.devs[index] {
                    dma.busy = false;
                }
                return Effect::Done;
            }
            {
                let Dev::Dma(dma) = &mut self.devs[index] else { return Effect::Done };
                dma.busy = false;
                let base = dma.channel_base(channel);
                dma.cells.set(base + 4, remain & 0xFFFF);
                dma.finish_en(channel, ccr | 1);
            }
            if moved > 0 && drained {
                self.rx_went_quiet(uart_index);
            }
            return Effect::Done;
        }
    }

    /// DMA drained the receiver: the line is idle, and on v2 the receiver
    /// timeout runs out.
    fn rx_went_quiet(&mut self, uart_index: usize) {
        let idle = match self.devs.get_mut(uart_index) {
            Some(Dev::Usart(uart)) => uart.latch_idle(),
            _ => return,
        };
        if let Some(irq) = idle {
            self.pend_irq(irq);
        }
        self.latch_uart_rtof(uart_index);
    }

    fn latch_uart_rtof(&mut self, uart_index: usize) {
        let irq = {
            let Some(Dev::Usart(uart)) = self.devs.get_mut(uart_index) else { return };
            if !uart.v2() || !uart.rtoen() {
                return;
            }
            uart.rtof = true;
            if uart.rtoie() && uart.rx_irq >= 0 {
                Some(uart.rx_irq)
            } else {
                None
            }
        };
        if let Some(irq) = irq {
            self.pend_irq(irq);
        }
    }

    fn dma_fail(&mut self, index: usize, channel: u32, ccr: u32, moved: u32, saw_ht: bool) {
        let (pend, irq) = {
            let Dev::Dma(dma) = &mut self.devs[index] else { return };
            dma.busy = false;
            let irq = (dma.irq_base + channel - 1) as i32;
            let base = dma.channel_base(channel);
            let count = dma.cells.get(base + 4) & 0xFFFF;
            dma.cells.set(base + 4, count.saturating_sub(moved) & 0xFFFF);
            dma.raise_flag(channel, 3);
            let pend = dma.want_pend(channel, ccr, saw_ht, false, true);
            dma.finish_en(channel, ccr & !1);
            (pend, irq)
        };
        if pend { self.pend_irq(irq); }
    }

    fn port_read(&mut self, addr: u32, size: u32) -> Option<u32> {
        if let Some(value) = self.dev_read(addr, size) {
            self.mem_store_value(addr, size, value);
            return Some(value);
        }
        if self.find_dev(addr).is_some() || (0xE000_E000..0xE000_F000).contains(&addr) {
            return None;
        }
        let mut buf = [0u8; 4];
        if !self.mem_read(addr as u64, buf.as_mut_ptr() as *mut c_void, size as usize) {
            return None;
        }
        Some(u32::from_le_bytes(buf) & mask(size))
    }

    fn port_write_value(&mut self, addr: u32, size: u32, value: u32) -> Result<(), ()> {
        let value = value & mask(size);
        if self.find_dev(addr).is_some() || (0xE000_E000..0xE000_F000).contains(&addr) {
            let effect = self.dev_write(addr, size, value);
            if matches!(effect, Effect::Fallback) {
                return Err(());
            }
            self.trace_rw(true, addr, size, value);
            let _ = effect;
            return Ok(());
        }
        let bytes = value.to_le_bytes();
        if self.mem_write(addr as u64, bytes.as_ptr() as *const c_void, size as usize) {
            self.mark_dirty(addr, size);
            Ok(())
        } else {
            Err(())
        }
    }

    fn trace_rw(&mut self, write: bool, addr: u32, size: u32, value: u32) {
        if crate::diag::enabled() {
            let st=self.systick_index.and_then(|i|match &self.devs[i]{Dev::SysTick(st)=>Some(st.val),_=>None});
            let pc=self.r32(self.reg_pc).unwrap_or(0);
            crate::diag::push(format!("{} pc={:#x} addr={:#x} size={} val={:#x} systick={:?}",if write {"W"} else {"R"},pc,addr,size,value,st));
        }

        // Unicorn's slow path on a load or store inside a Thumb-2 IT block
        // leaves condexec_bits set, so the next block's first instructions
        // are translated as predicated and a later PC write is dropped.
        // RAM stores already clear that stale ITSTATE; device MMIO is the
        // other hook that can stop inside the block.
        if self.in_it {
            self.clear_itstate();
        }
        let value = value & mask(size);
        let kind = if write { "write" } else { "read" };
        self.push_trace(kind.as_bytes(), addr, size, value);
        self.note_mmio(write, addr, size, value);
    }

    fn mem_store_value(&mut self, addr: u32, size: u32, value: u32) {
        let bytes = (value & mask(size)).to_le_bytes();
        let _ = self.mem_write(addr as u64, bytes.as_ptr() as *const c_void, size as usize);
    }

    fn scs_read(&mut self, addr: u32, size: u32) -> Option<u32> {
        if addr < 0xE000_E020 && addr + size > 0xE000_E010 {
            return None;
        }
        let owner = scs_owner(addr, self.fpu)?;
        if is_fpu_owner(owner) {
            if !self.hostless {
                return None;
            }
            let word = self.fpu_word(owner);
            return Some(extract(word, addr, size, addr & !3));
        }
        if is_word_owner(owner) {
            let word = self.scs_word(owner);
            return Some(extract(word, addr, size, addr & !3));
        }
        let mut value = 0u32;
        for byte in 0..size {
            let Some(owner) = scs_owner(addr + byte, self.fpu) else { return None };
            value |= (self.scs_byte(addr + byte, owner) as u32) << (8 * byte);
        }
        Some(value)
    }

    fn scs_write(&mut self, addr: u32, size: u32, value: u32) -> bool {
        if addr < 0xE000_E020 && addr + size > 0xE000_E010 {
            return false;
        }
        let Some(owner) = scs_owner(addr, self.fpu) else { return false };
        if is_fpu_owner(owner) {
            if !self.hostless {
                return false;
            }
            if addr + size > (addr & !3) + 4 {
                return false;
            }
            self.fpu_write(owner, addr, size, value);
            return true;
        }
        if is_word_owner(owner) {
            // A sub-word access must stay inside the word.
            if addr + size > (addr & !3) + 4 { return false; }
            self.scs_write_word(owner, addr, size, value);
            return true;
        }
        for byte in 0..size {
            let Some(owner) = scs_owner(addr + byte, self.fpu) else { return false };
            self.scs_write_byte(addr + byte, owner, ((value >> (8 * byte)) & 0xFF) as u8);
        }
        true
    }

    fn scs_word(&self, owner: &str) -> u32 {
        match owner {
            "ictr" => (256 / 32) - 1,
            "cpuid" => self.cpuid,
            "icsr" => self.icsr(),
            "vtor" => self.vtor,
            "aircr" => 0xFA05_0000 | ((self.prigroup & 7) << 8),
            "scr" => self.scr & ((1 << 4) | (1 << 2) | (1 << 1)),
            "ccr" => self.ccr & ((1 << 9) | (1 << 8) | (1 << 4) | (1 << 3) | (1 << 1) | 1),
            "shpr1" => self.shpr_word(&[4, 5, 6, 0]),
            "shpr2" => self.shpr_word(&[0, 0, 0, 11]),
            "shpr3" => self.shpr_word(&[12, 0, 14, 15]),
            "shcsr" => self.shcsr_read(),
            "stir" => 0,
            _ => 0,
        }
    }

    fn shpr_word(&self, exc: &[i32; 4]) -> u32 {
        let mut word = 0u32;
        for (index, exc) in exc.iter().enumerate() {
            if *exc != 0 {
                word |= (self.shpr[*exc as usize] as u32) << (8 * index);
            }
        }
        word
    }

    fn icsr(&self) -> u32 {
        let ipsr = self.reg_read(self.reg_xpsr).unwrap_or(0) & 0x1FF;
        let mut value = ipsr as u32;
        if self.nmi { value |= 1 << 31; }
        if self.pendsv { value |= 1 << 28; }
        if self.systick_nvic { value |= 1 << 26; }
        if self.ext_pending_count != 0 { value |= 1 << 22; }
        value |= (self.vectpending() as u32 & 0x1FF) << 12;
        let active_n = self.active.iter().filter(|b| **b != 0).count();
        if ipsr != 0 && active_n <= 1 { value |= 1 << 11; }
        value
    }

    fn vectpending(&self) -> i32 {
        let mut best: Option<(i32, i32, i32)> = None;
        let mut consider = |exc: i32, pending: bool| {
            if !pending { return; }
            if exc >= 16 && self.ext_enabled.get((exc - 16) as usize).copied().unwrap_or(0) == 0 { return; }
            let key = (self.group_priority(exc), self.subpriority(exc), exc);
            if best.map(|cur| key < cur).unwrap_or(true) { best = Some(key); }
        };
        consider(2, self.nmi);
        consider(14, self.pendsv);
        consider(15, self.systick_nvic);
        for irq in 0..256 {
            if self.ext_pending[irq] != 0 && self.ext_enabled[irq] != 0 {
                consider(16 + irq as i32, true);
            }
        }
        best.map(|(_, _, exc)| exc).unwrap_or(0)
    }

    fn shcsr_read(&self) -> u32 {
        let mut value = self.shcsr & ((1 << 18) | (1 << 17) | (1 << 16));
        let bits = [(15, 11), (14, 10), (12, 8), (11, 7), (6, 3), (5, 1), (4, 0)];
        for (exc, bit) in bits {
            if self.active[exc] != 0 { value |= 1 << bit; }
        }
        value
    }

    fn scs_write_word(&mut self, owner: &str, addr: u32, size: u32, value: u32) {
        let base = match owner {
            "stir" => 0xE000_EF00,
            "icsr" => 0xE000_ED04,
            "vtor" => 0xE000_ED08,
            "aircr" => 0xE000_ED0C,
            "scr" => 0xE000_ED10,
            "ccr" => 0xE000_ED14,
            "shcsr" => 0xE000_ED24,
            "shpr1" => 0xE000_ED18,
            "shpr2" => 0xE000_ED1C,
            "shpr3" => 0xE000_ED20,
            _ => return,
        };
        if owner == "aircr" {
            if addr == base && size == 4 && ((value >> 16) & 0xFFFF) == 0x05FA {
                self.prigroup = (value >> 8) & 7;
                if value & (1 << 2) != 0 { self.reset_request = 1; }
                else if value & 1 != 0 { self.reset_request = 2; }
            }
            return;
        }
        let shift = 8 * (addr - base);
        let field = mask(size) << shift;
        let bits = (value & mask(size)) << shift;
        match owner {
            "stir" => {
                let irq = (bits & 0x1FF) as i32;
                if field & 0x1FF != 0 { self.pend_irq(irq); }
            }
            "icsr" => {
                if field & (1 << 31) != 0 && bits & (1 << 31) != 0 { self.nmi = true; }
                if field & (1 << 28) != 0 && bits & (1 << 28) != 0 { self.pendsv = true; }
                else if field & (1 << 27) != 0 && bits & (1 << 27) != 0 { self.pendsv = false; }
                if field & (1 << 26) != 0 && bits & (1 << 26) != 0 { self.systick_nvic = true; }
                else if field & (1 << 25) != 0 && bits & (1 << 25) != 0 { self.systick_nvic = false; }
            }
            "vtor" => {
                let writable = field & 0xFFFFFF80;
                self.vtor = (self.vtor & !writable) | (bits & writable);
            }
            "scr" => {
                let writable = field & ((1 << 4) | (1 << 2) | (1 << 1));
                self.scr = (self.scr & !writable) | (bits & writable);
            }
            "ccr" => {
                let writable = field & ((1 << 9) | (1 << 8) | (1 << 4) | (1 << 3) | (1 << 1) | 1);
                self.ccr = (self.ccr & !writable) | (bits & writable);
            }
            "shcsr" => {
                let writable = field & ((1 << 18) | (1 << 17) | (1 << 16));
                self.shcsr = (self.shcsr & !writable) | (bits & writable);
            }
            "shpr1" => self.write_shpr(&[4, 5, 6, 0], bits, field),
            "shpr2" => self.write_shpr(&[0, 0, 0, 11], bits, field),
            "shpr3" => self.write_shpr(&[12, 0, 14, 15], bits, field),
            _ => {}
        }
    }

    fn prio_mask(&self) -> u8 {
        let partno = (self.cpuid >> 4) & 0xFFF;
        if partno == 0xC20 || partno == 0xC60 {
            0xC0
        } else {
            0xF0
        }
    }

    fn write_shpr(&mut self, exc: &[i32; 4], bits: u32, field: u32) {
        let mask = self.prio_mask();
        for (index, exc) in exc.iter().enumerate() {
            if *exc == 0 || field & (0xFF << (8 * index)) == 0 { continue; }
            self.shpr[*exc as usize] = (((bits >> (8 * index)) & 0xFF) as u8) & mask;
        }
    }

    fn scs_byte(&self, addr: u32, owner: &str) -> u8 {
        match owner {
            "ipr" => self.ext_prio.get((addr - 0xE000_E400) as usize).copied().unwrap_or(0),
            "iser" => self.flag_byte(addr - 0xE000_E100, true, false),
            "icer" => self.flag_byte(addr - 0xE000_E180, true, false),
            "ispr" => self.flag_byte(addr - 0xE000_E200, false, false),
            "icpr" => self.flag_byte(addr - 0xE000_E280, false, false),
            "iabr" => self.flag_byte(addr - 0xE000_E300, false, true),
            _ => 0,
        }
    }

    fn flag_byte(&self, delta: u32, enable: bool, active: bool) -> u8 {
        let irq = delta * 8;
        let mut value = 0u8;
        for bit in 0..8 {
            let number = irq + bit;
            if number >= 256 { break; }
            let on = if active {
                self.active[16 + number as usize] != 0
            } else if enable {
                self.ext_enabled[number as usize] != 0
            } else {
                self.ext_pending[number as usize] != 0
            };
            if on { value |= 1 << bit; }
        }
        value
    }

    fn scs_write_byte(&mut self, addr: u32, owner: &str, byte: u8) {
        match owner {
            "ipr" => {
                let index = (addr - 0xE000_E400) as usize;
                if index < 256 { self.ext_prio[index] = byte & self.prio_mask(); }
            }
            "iabr" => {}
            "iser" | "icer" | "ispr" | "icpr" => {
                let origin = match owner {
                    "iser" => 0xE000_E100,
                    "icer" => 0xE000_E180,
                    "ispr" => 0xE000_E200,
                    _ => 0xE000_E280,
                };
                let irq = (addr - origin) * 8;
                for bit in 0..8 {
                    if byte & (1 << bit) == 0 { continue; }
                    let number = irq + bit;
                    if number >= 256 { break; }
                    match owner {
                        "iser" => self.ext_enabled[number as usize] = 1,
                        "icer" => self.ext_enabled[number as usize] = 0,
                        "ispr" => self.set_ext_pending(number as usize, true),
                        _ => self.set_ext_pending(number as usize, false),
                    }
                }
            }
            _ => {}
        }
    }

    fn align_stacks(&mut self) {
        for reg in [self.reg_msp, self.reg_psp, self.reg_sp] {
            if let Some(value) = self.reg_read(reg) {
                if value & 3 != 0 {
                    self.reg_write(reg, value & !3);
                }
            }
        }
    }

    fn reg_read(&self, reg: u32) -> Option<u64> {
        if self.reg_read == 0 || reg == 0 { return None; }
        let read: super::RegRead = unsafe { std::mem::transmute(self.reg_read) };
        let mut value = 0u64;
        let status = unsafe { read(self.uc as *mut c_void, reg as i32, &mut value) };
        if status == 0 { Some(value) } else { None }
    }

    fn reg_write(&self, reg: u32, value: u64) -> bool {
        if self.reg_write == 0 || reg == 0 { return false; }
        let write: super::RegWrite = unsafe { std::mem::transmute(self.reg_write) };
        unsafe { write(self.uc as *mut c_void, reg as i32, &value) == 0 }
    }

    fn mem_read(&self, addr: u64, buf: *mut c_void, size: usize) -> bool {
        if self.mem_read == 0 { return false; }
        let read: super::MemRead = unsafe { std::mem::transmute(self.mem_read) };
        unsafe { read(self.uc as *mut c_void, addr, buf, size) == 0 }
    }

    fn mem_write(&self, addr: u64, buf: *const c_void, size: usize) -> bool {
        if let Some(note) = self.mem_write_note {
            note(self.cbs.user, addr, size);
        }
        if self.mem_write == 0 { return false; }
        let write: super::MemWrite = unsafe { std::mem::transmute(self.mem_write) };
        unsafe { write(self.uc as *mut c_void, addr, buf, size) == 0 }
    }

    fn adc_advance(&mut self, index: usize) {
        let cont = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            adc.cells.get(0x08) & 1 != 0
        };
        if !cont {
            if let Dev::Adc(adc) = &mut self.devs[index] { adc.armed = false; }
            return;
        }
        let more = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            (adc.seq_index as usize) < adc.sequence.len()
        };
        if more {
            self.adc_push(index);
            return;
        }
        let restart = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            adc.cells.get(0x08) & 2 != 0
        };
        if restart {
            self.adc_start(index);
        } else if let Dev::Adc(adc) = &mut self.devs[index] {
            adc.armed = false;
        }
    }

    fn adc_start(&mut self, index: usize) {
        let sequence = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            adc.regular_channels()
        };
        if let Dev::Adc(adc) = &mut self.devs[index] {
            adc.sequence = sequence;
            adc.seq_index = 0;
            adc.armed = true;
            adc.elapsed = 0;
            adc.set_sr(adc.sr | (1 << 4));
        }
        self.adc_push(index);
    }

    fn adc_push(&mut self, index: usize) {
        let (channel, sample_ready) = {
            let Dev::Adc(adc) = &self.devs[index] else { return };
            if adc.seq_index as usize >= adc.sequence.len() { return; }
            let channel = adc.sequence[adc.seq_index as usize];
            (channel, true)
        };
        if !sample_ready { return; }
        if let Dev::Adc(adc) = &mut self.devs[index] {
            adc.seq_index += 1;
            let sample = adc.sample(channel as u32);
            adc.dr = adc.align_regular(sample);
            adc.set_sr(adc.sr | 2);
        }
        if let Dev::Adc(adc) = &self.devs[index] {
            if adc.irq_line && adc.irq >= 0 { self.pend_irq(adc.irq); }
        }
    }
}

impl Cells {
    fn load(&mut self, cells: &[JigCell]) {
        self.words = [0; 64];
        self.used = 0;
        for cell in cells {
            self.set(cell.off, cell.val);
        }
    }
}

impl CacheEnt {
    fn empty() -> Self {
        Self { addr: 0, size: 0, hash: 0, n: 0, flags: 0, tw_flags: 0, tw_written: 0, tw_live_in: 0, tw_load_bases: 0, off: [0; MAX_INSNS], len: [0; MAX_INSNS] }
    }
}

fn fnv(bytes: &[u8]) -> u32 {
    let mut hash = 2166136261u32;
    for byte in bytes {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

fn mask(size: u32) -> u32 {
    if size >= 4 { 0xFFFF_FFFF } else { (1u32 << (8 * size)) - 1 }
}

const UC_ARM_REG_FPSCR: u32 = 6;
const UC_ARM_REG_S0: u32 = 79;
const FPU_READY: u32 = (1 << 8) | (1 << 6) | (1 << 5) | (1 << 4);

fn copy_f4_cells(dev: &F4Block, dst: *mut JigCell, cap: u32) -> i32 {
    let extra = u32::from(dev.kind == F4_FLASH);
    let total = dev.cells.len() as u32 + extra;
    if dst.is_null() {
        return total as i32;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
    let mut n = 0usize;
    for (off, val) in &dev.cells {
        if n >= out.len() {
            break;
        }
        out[n] = JigCell {
            off: *off,
            val: *val,
        };
        n += 1;
    }
    if dev.kind == F4_FLASH && n < out.len() {
        out[n] = JigCell {
            off: F4_KEY_STAGE,
            val: dev.key_stage as u32,
        };
        n += 1;
    }
    n as i32
}

fn copy_wide(
    cells: &Cells,
    extra: &std::collections::BTreeMap<u32, u32>,
    dst: *mut JigCell,
    cap: u32,
) -> i32 {
    if dst.is_null() {
        return (cells.used.count_ones() as usize + extra.len()) as i32;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
    let mut n = 0usize;
    for index in 0..64 {
        if cells.used & (1u64 << index) == 0 {
            continue;
        }
        if n >= out.len() {
            break;
        }
        out[n] = JigCell { off: (index as u32) << 2, val: cells.words[index] };
        n += 1;
    }
    for (off, val) in extra {
        if n >= out.len() {
            break;
        }
        out[n] = JigCell { off: *off, val: *val };
        n += 1;
    }
    n as i32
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

fn word_of(offset: u32, size: u32, limit: u32) -> Option<u32> {
    if size != 1 && size != 2 && size != 4 { return None; }
    if offset.wrapping_add(size) > limit { return None; }
    let word = offset & !3;
    if offset + size > word + 4 { return None; }
    Some(word)
}

fn width_code(code: u32) -> Option<u32> {
    if code > 2 { None } else { Some(1 << code) }
}

fn tw_summarize_insn(
    hw1: u16,
    has_second: bool,
    hw2: u16,
    in_it: bool,
    tw_flags: &mut u8,
    written: &mut u16,
    live_in: &mut u16,
    load_bases: &mut u16,
) -> bool {
    let rec_r = |reg: u16, w: u16, li: &mut u16| {
        if reg < 15 {
            let bit = 1u16 << reg;
            if in_it || (w & bit) == 0 {
                *li |= bit;
            }
        }
    };
    let rec_w = |reg: u16, w: &mut u16| {
        if reg < 15 {
            *w |= 1u16 << reg;
        }
    };
    if !has_second {
        match hw1 >> 12 {
            0x0 | 0x1 => {
                let rd = hw1 & 7;
                let rn = (hw1 >> 3) & 7;
                if (hw1 & 0x1800) == 0x1800 {
                    rec_r(rn, *written, live_in);
                    if (hw1 & 0x0400) == 0 {
                        rec_r((hw1 >> 6) & 7, *written, live_in);
                    }
                } else {
                    rec_r(rn, *written, live_in);
                }
                rec_w(rd, written);
                true
            }
            0x2 => {
                let r = (hw1 >> 8) & 7;
                if (hw1 & 0x0800) == 0 {
                    rec_w(r, written);
                } else {
                    rec_r(r, *written, live_in);
                }
                true
            }
            0x3 => {
                let r = (hw1 >> 8) & 7;
                rec_r(r, *written, live_in);
                rec_w(r, written);
                true
            }
            0x4 => {
                if (hw1 & 0x0C00) == 0x0000 {
                    let op = (hw1 >> 6) & 0xF;
                    let rdn = hw1 & 7;
                    let rm = (hw1 >> 3) & 7;
                    match op {
                        8 | 10 | 11 => {
                            rec_r(rdn, *written, live_in);
                            rec_r(rm, *written, live_in);
                        }
                        9 | 15 => {
                            rec_r(rm, *written, live_in);
                            rec_w(rdn, written);
                        }
                        _ => {
                            rec_r(rdn, *written, live_in);
                            rec_r(rm, *written, live_in);
                            rec_w(rdn, written);
                        }
                    }
                    true
                } else if (hw1 & 0x0C00) == 0x0400 {
                    let op = (hw1 >> 8) & 3;
                    if op == 3 { return false; }
                    let rm = (hw1 >> 3) & 0xF;
                    let rd = (hw1 & 7) | ((hw1 & 0x80) >> 4);
                    if rd == 15 && op != 1 { return false; }
                    match op {
                        0 => { rec_r(rd, *written, live_in); rec_r(rm, *written, live_in); rec_w(rd, written); }
                        1 => { rec_r(rd, *written, live_in); rec_r(rm, *written, live_in); }
                        2 => { rec_r(rm, *written, live_in); rec_w(rd, written); }
                        _ => return false,
                    }
                    true
                } else {
                    *tw_flags |= TW_HAS_LOAD;
                    rec_w((hw1 >> 8) & 7, written);
                    true
                }
            }
            0x6 | 0x7 | 0x8 => {
                if (hw1 & 0x0800) == 0 { return false; }
                let rn = (hw1 >> 3) & 7;
                rec_r(rn, *written, live_in);
                *load_bases |= 1u16 << rn;
                *tw_flags |= TW_HAS_LOAD;
                rec_w(hw1 & 7, written);
                true
            }
            0x9 => {
                if (hw1 & 0x0800) == 0 { return false; }
                rec_r(13, *written, live_in);
                *load_bases |= 1u16 << 13;
                *tw_flags |= TW_HAS_LOAD;
                rec_w((hw1 >> 8) & 7, written);
                true
            }
            0xA => {
                if (hw1 & 0x0800) != 0 { rec_r(13, *written, live_in); }
                rec_w((hw1 >> 8) & 7, written);
                true
            }
            0xB => {
                if (hw1 & 0xFD00) == 0xB100 || (hw1 & 0xFD00) == 0xB900 {
                    rec_r(hw1 & 7, *written, live_in);
                    *tw_flags |= TW_HAS_EXIT;
                    true
                } else if (hw1 & 0xFF00) == 0xB200 || (hw1 & 0xFF00) == 0xBA00 {
                    rec_r((hw1 >> 3) & 7, *written, live_in);
                    rec_w(hw1 & 7, written);
                    true
                } else if (hw1 & 0xFF00) == 0xBF00 {
                    let low = hw1 & 0xFF;
                    if low == 0x20 || low == 0x30 {
                        *tw_flags |= TW_HAS_LOAD;
                        true
                    } else {
                        (low & 0x0F) != 0 || low == 0x00 || low == 0x10 || low == 0x40
                    }
                } else {
                    false
                }
            }
            0xD => {
                if (hw1 & 0x0F00) >= 0x0E00 { return false; }
                *tw_flags |= TW_HAS_EXIT;
                true
            }
            0xE => (hw1 & 0x0800) == 0,
            _ => false,
        }
    } else if hw1 == 0xF3BF && (hw2 & 0xFFC0) == 0x8F40 {
        true
    } else if (hw1 & 0xF800) == 0xF000 && (hw2 & 0xC000) == 0x8000 {
        if (hw2 & 0x1000) == 0 { *tw_flags |= TW_HAS_EXIT; }
        true
    } else if (hw1 & 0xFBE0) == 0xF000 && (hw2 & 0x8000) == 0 {
        let rn = hw1 & 0xF;
        let rd = (hw2 >> 8) & 0xF;
        let s_bit = (hw1 >> 4) & 1;
        if rn != 15 { rec_r(rn, *written, live_in); }
        if rd == 15 { s_bit != 0 } else { rec_w(rd, written); true }
    } else if (hw1 & 0xFE00) == 0xEA00 && (hw2 & 0x8000) == 0 {
        let rn = hw1 & 0xF;
        let rd = (hw2 >> 8) & 0xF;
        let rm = hw2 & 0xF;
        let s_bit = (hw1 >> 4) & 1;
        if rn != 15 { rec_r(rn, *written, live_in); }
        rec_r(rm, *written, live_in);
        if rd == 15 { s_bit != 0 } else { rec_w(rd, written); true }
    } else if ((hw1 & 0xFF70) == 0xF810
        || (hw1 & 0xFF70) == 0xF830
        || (hw1 & 0xFF70) == 0xF850
        || (hw1 & 0xFF70) == 0xF910
        || (hw1 & 0xFF70) == 0xF930)
        && ((hw1 & 0x0080) != 0 || (hw1 & 0xF) == 15)
    {
        let rn = hw1 & 0xF;
        let rt = (hw2 >> 12) & 0xF;
        if rt == 15 { return false; }
        if rn != 15 {
            rec_r(rn, *written, live_in);
            *load_bases |= 1u16 << rn;
        }
        *tw_flags |= TW_HAS_LOAD;
        rec_w(rt, written);
        true
    } else {
        false
    }
}

fn decode_into(ent: &mut CacheEnt, addr: u32, size: u32, buf: &[u8], hash: u32, halts: &[u32]) -> bool {
    ent.addr = addr;
    ent.size = size;
    ent.hash = hash;
    ent.flags = 0;
    ent.tw_flags = TW_SAFE;
    ent.tw_written = 0;
    ent.tw_live_in = 0;
    ent.tw_load_bases = 0;
    ent.n = 0;
    if buf.len() < 2 {
        ent.tw_flags = 0;
        ent.n = 1;
        ent.off[0] = 0;
        ent.len[0] = if size < 2 { 2 } else { size as u16 };
        return true;
    }
    let mut offset = 0usize;
    let mut it_rem: u8 = 0;
    while offset + 1 < buf.len() {
        let first = u16::from_le_bytes([buf[offset], buf[offset + 1]]);
        let mut length = if (first >> 11) >= 0x1D { 4 } else { 2 };
        let mut second = 0u16;
        let mut has_second = false;
        if length == 4 && offset + 4 <= buf.len() {
            second = u16::from_le_bytes([buf[offset + 2], buf[offset + 3]]);
            has_second = true;
        } else if length == 4 {
            length = 2;
        }
        if ent.n as usize >= MAX_INSNS { return false; }
        let pc = addr + offset as u32;
        if halts.binary_search(&pc).is_ok() { ent.flags |= FLAG_HALT; }
        if is_always_sensitive(first) { ent.flags |= FLAG_SENS; }
        let is_it = first & 0xFF00 == 0xBF00 && first & 0xF != 0;
        if is_it { ent.flags |= FLAG_IT; }
        if is_return_candidate(first, has_second, second) { ent.flags |= FLAG_RET; }
        if insn_writes_sp(first, has_second, second) { ent.flags |= FLAG_SP; }
        if length == 4 && first & 0xFC00 == 0xEC00 { ent.flags |= FLAG_FP; }
        let in_it = it_rem > 0;
        if it_rem > 0 { it_rem -= 1; }
        if (ent.tw_flags & TW_SAFE) != 0 {
            if !tw_summarize_insn(
                first,
                has_second,
                second,
                in_it,
                &mut ent.tw_flags,
                &mut ent.tw_written,
                &mut ent.tw_live_in,
                &mut ent.tw_load_bases,
            ) {
                ent.tw_flags &= !TW_SAFE;
            }
        }
        if is_it {
            it_rem = 4u8.saturating_sub((first & 0x000F).trailing_zeros() as u8);
        }
        let n = ent.n as usize;
        ent.off[n] = offset as u16;
        ent.len[n] = length as u16;
        ent.n += 1;
        offset += length as usize;
    }
    if ent.n == 0 {
        ent.tw_flags = 0;
        ent.n = 1;
        ent.off[0] = 0;
        ent.len[0] = 2;
    }
    true
}

fn is_wide_pc_load(first: u16, has_second: bool, second: u16) -> bool {
    has_second && first & 0xFFD0 == 0xE890 && second & (1 << 15) != 0
}

fn is_return_candidate(first: u16, has_second: bool, second: u16) -> bool {
    if first & 0xFF87 == 0x4700 || first & 0xFF87 == 0x4780 || first & 0xFF87 == 0x4687 {
        return true;
    }
    if first & 0xFE00 == 0xBC00 && first & 0x0100 != 0 {
        return true;
    }
    // Thumb-2 LDMIA / POP.W with PC. `sensitive` already flags these.
    is_wide_pc_load(first, has_second, second)
}

fn looks_like_exc_return(value: u32) -> bool {
    value & 0xF000_0000 == 0xF000_0000
}

fn exc_return_error(value: u32, fpu: bool) -> Option<String> {
    if value & 0xFFFF_FFE0 != 0xFFFF_FFE0 {
        return Some(format!("invalid EXC_RETURN {value:#x}"));
    }
    if value & 0x10 == 0 {
        if fpu {
            // Extended frame: the block hook leaves this to Python.
            return None;
        }
        return Some(
            "EXC_RETURN requests an extended floating-point stack frame, which is not modeled".to_string(),
        );
    }
    if value & 1 == 0 || value & 2 != 0 {
        return Some(format!("invalid EXC_RETURN {value:#x}"));
    }
    if value & 8 == 0 && value & 4 != 0 {
        return Some(format!("invalid EXC_RETURN {value:#x}"));
    }
    None
}

/// `Some(end)` when `addr` is a predicated instruction of an `IT` at `it_addr`.
fn it_covers(it_addr: u32, addr: u32, mut read: impl FnMut(u32) -> Option<u16>) -> Option<u32> {
    let first = read(it_addr)?;
    let end = it_span(it_addr, first, &mut read)?;
    if addr <= it_addr || addr >= end {
        return None;
    }
    let mut cursor = it_addr.wrapping_add(2);
    while cursor < end {
        if cursor == addr {
            return Some(end);
        }
        let half = read(cursor)?;
        let step = if (half >> 11) >= 0x1D { 4 } else { 2 };
        cursor = cursor.wrapping_add(step);
    }
    None
}

/// End of the IT span that already covers `addr`, if a preceding `IT` says so.
///
/// The lookback is the longest Thumb-2 IT tail: the `IT` plus four 32-bit
/// predicated instructions. A wide prefix immediately before a candidate
/// means that halfword is the second half of a 32-bit instruction, not `IT`.
fn enclosing_it_end(addr: u32, mut read: impl FnMut(u32) -> Option<u16>) -> Option<u32> {
    let addr = addr & !1;
    let mut back = 2u32;
    while back <= 18 && back <= addr {
        let it_addr = addr - back;
        back += 2;
        let Some(half) = read(it_addr) else { continue };
        if it_addr >= 2 && read(it_addr - 2).is_some_and(|prev| (prev >> 11) >= 0x1D) {
            continue;
        }
        if half & 0xFF00 != 0xBF00 || half & 0xF == 0 {
            continue;
        }
        if let Some(end) = it_covers(it_addr, addr, &mut read) {
            return Some(end);
        }
    }
    None
}

fn it_cond_for_slot(firstcond: u8, mask: u8, slot: u8) -> u8 {
    if slot == 0 || slot > 3 {
        firstcond
    } else {
        let then_bit = (mask >> (3 - slot)) & 1;
        if then_bit == (firstcond & 1) {
            firstcond
        } else {
            firstcond ^ 1
        }
    }
}

fn cond_holds(cond: u8, xpsr: u32) -> bool {
    let n = xpsr & (1 << 31) != 0;
    let z = xpsr & (1 << 30) != 0;
    let c = xpsr & (1 << 29) != 0;
    let v = xpsr & (1 << 28) != 0;
    match cond {
        0 => z,
        1 => !z,
        2 => c,
        3 => !c,
        4 => n,
        5 => !n,
        6 => v,
        7 => !v,
        8 => c && !z,
        9 => !c || z,
        10 => n == v,
        11 => n != v,
        12 => !z && n == v,
        13 => z || n != v,
        _ => true,
    }
}

/// Evaluate the `IT` predicate for `addr`. Uses the tracked `firstcond`/`mask`
/// when they describe the covering block, otherwise looks the `IT` up in memory.
fn it_predicate_holds(
    addr: u32,
    xpsr: u32,
    it_start: u32,
    firstcond: u8,
    mask: u8,
    mut read: impl FnMut(u32) -> Option<u16>,
) -> Option<bool> {
    let addr = addr & !1;
    if mask != 0 && it_start != 0 && it_covers(it_start, addr, &mut read).is_some() {
        let slot = it_slot_index(it_start, addr, &mut read)?;
        return Some(cond_holds(it_cond_for_slot(firstcond, mask, slot), xpsr));
    }
    let mut back = 2u32;
    while back <= 18 && back <= addr {
        let it_addr = addr - back;
        back += 2;
        let Some(half) = read(it_addr) else { continue };
        if it_addr >= 2 && read(it_addr - 2).is_some_and(|prev| (prev >> 11) >= 0x1D) {
            continue;
        }
        if half & 0xFF00 != 0xBF00 || half & 0xF == 0 {
            continue;
        }
        if it_covers(it_addr, addr, &mut read).is_none() {
            continue;
        }
        let firstcond = ((half >> 4) & 0xF) as u8;
        let mask = (half & 0xF) as u8;
        let slot = it_slot_index(it_addr, addr, &mut read)?;
        return Some(cond_holds(it_cond_for_slot(firstcond, mask, slot), xpsr));
    }
    None
}

fn it_slot_index(it_addr: u32, addr: u32, mut read: impl FnMut(u32) -> Option<u16>) -> Option<u8> {
    let mut cursor = it_addr.wrapping_add(2);
    let mut slot = 0u8;
    while cursor < addr {
        let half = read(cursor)?;
        let step = if (half >> 11) >= 0x1D { 4 } else { 2 };
        cursor = cursor.wrapping_add(step);
        slot = slot.saturating_add(1);
        if slot > 3 {
            return None;
        }
    }
    if cursor == addr {
        Some(slot)
    } else {
        None
    }
}

/// Address of the first instruction after an IT block, or `None` when `first` is not IT.
fn it_span(addr: u32, first: u16, mut read: impl FnMut(u32) -> Option<u16>) -> Option<u32> {
    if first & 0xFF00 != 0xBF00 {
        return None;
    }
    let mask = first & 0xF;
    if mask == 0 {
        return None;
    }
    let low = mask & mask.wrapping_neg();
    let count = match low {
        8 => 1,
        4 => 2,
        2 => 3,
        1 => 4,
        _ => return None,
    };
    let mut cursor = addr.wrapping_add(2);
    for _ in 0..count {
        let half = read(cursor)?;
        let step = if (half >> 11) >= 0x1D { 4 } else { 2 };
        cursor = cursor.wrapping_add(step);
    }
    Some(cursor)
}

fn uart_clock_live(uart: &Usart) -> bool {
    if uart.linked {
        return true;
    }
    if uart.paced {
        return false;
    }
    uart.edge
        || uart.armed
        || !uart.rx.is_empty()
        || !uart.spi_rx.is_empty()
        || (uart.tx_model && !uart.quiet)
        || uart.tx_irq_armed()
}

/// True when a guest instruction can leave MSP, PSP, or SP unaligned.
///
/// Unicorn lets MSR, MOV, PUSH, and arithmetic write SP[1:0]. Hardware
/// treats those bits as RAZ/WI, so the next block realigns after any of
/// these encodings. A false positive only costs one extra align.
fn insn_writes_sp(first: u16, has_second: bool, second: u16) -> bool {
    if first & 0xFF80 == 0xB000 || first & 0xFF80 == 0xB080 {
        return true;
    }
    if first & 0xFE00 == 0xB400 || first & 0xFE00 == 0xBC00 {
        return true;
    }
    if first & 0xFC00 == 0x4400 {
        let op = (first >> 8) & 3;
        if op == 0 || op == 2 {
            let rd = (first & 7) | ((first >> 4) & 8);
            return rd == 13;
        }
        return false;
    }
    if !has_second || first >> 11 < 0x1D {
        return false;
    }
    if first & 0xFFF0 == 0xF380 && second & 0xFF00 == 0x8800 {
        return matches!(second & 0xFF, 8 | 9 | 10 | 11 | 20);
    }
    if first == 0xE92D || first == 0xE8BD {
        return true;
    }
    if first & 0xFE40 == 0xE800 && first & 0xF == 13 {
        return true;
    }
    if (second >> 8) & 0xF == 13 || (second >> 12) & 0xF == 13 {
        return true;
    }
    first & 0xF == 13
}

fn is_always_sensitive(first: u16) -> bool {
    first == 0xBF20 || first == 0xBF30 || first & 0xFF00 == 0xDF00
}

fn sensitive(first: u16, has_second: bool, second: u16) -> bool {
    if first == 0xBF20 || first == 0xBF30 || first & 0xFF00 == 0xDF00 { return true; }
    if first & 0xFF00 == 0xBF00 && first & 0xF != 0 { return true; }
    if first & 0xFF87 == 0x4700 || first & 0xFF87 == 0x4780 || first & 0xFF00 == 0xBD00 { return true; }
    if first & 0xFF87 == 0x4687 { return true; }
    has_second && first & 0xFFD0 == 0xE890 && second & (1 << 15) != 0
}

fn scs_owner(addr: u32, fpu: bool) -> Option<&'static str> {
    if (0xE000_E100..0xE000_E120).contains(&addr) { return Some("iser"); }
    if (0xE000_E180..0xE000_E1A0).contains(&addr) { return Some("icer"); }
    if (0xE000_E200..0xE000_E220).contains(&addr) { return Some("ispr"); }
    if (0xE000_E280..0xE000_E2A0).contains(&addr) { return Some("icpr"); }
    if (0xE000_E300..0xE000_E320).contains(&addr) { return Some("iabr"); }
    if (0xE000_E400..0xE000_E500).contains(&addr) { return Some("ipr"); }
    if (0xE000_E004..0xE000_E008).contains(&addr) { return Some("ictr"); }
    if (0xE000_ED00..0xE000_ED04).contains(&addr) { return Some("cpuid"); }
    if (0xE000_ED04..0xE000_ED08).contains(&addr) { return Some("icsr"); }
    if (0xE000_ED08..0xE000_ED0C).contains(&addr) { return Some("vtor"); }
    if (0xE000_ED0C..0xE000_ED10).contains(&addr) { return Some("aircr"); }
    if (0xE000_ED10..0xE000_ED14).contains(&addr) { return Some("scr"); }
    if (0xE000_ED14..0xE000_ED18).contains(&addr) { return Some("ccr"); }
    if (0xE000_ED18..0xE000_ED1C).contains(&addr) { return Some("shpr1"); }
    if (0xE000_ED1C..0xE000_ED20).contains(&addr) { return Some("shpr2"); }
    if (0xE000_ED20..0xE000_ED24).contains(&addr) { return Some("shpr3"); }
    if (0xE000_ED24..0xE000_ED28).contains(&addr) { return Some("shcsr"); }
    if (0xE000_EF00..0xE000_EF04).contains(&addr) { return Some("stir"); }
    if fpu {
        if (0xE000_ED88..0xE000_ED8C).contains(&addr) { return Some("cpacr"); }
        if (0xE000_EF34..0xE000_EF38).contains(&addr) { return Some("fpccr"); }
        if (0xE000_EF38..0xE000_EF3C).contains(&addr) { return Some("fpcar"); }
        if (0xE000_EF3C..0xE000_EF40).contains(&addr) { return Some("fpdscr"); }
        if (0xE000_EF40..0xE000_EF44).contains(&addr) { return Some("mvfr0"); }
        if (0xE000_EF44..0xE000_EF48).contains(&addr) { return Some("mvfr1"); }
    }
    None
}

fn is_fpu_owner(owner: &str) -> bool {
    matches!(owner, "cpacr" | "fpccr" | "fpcar" | "fpdscr" | "mvfr0" | "mvfr1")
}

fn is_word_owner(owner: &str) -> bool {
    matches!(owner, "ictr" | "cpuid" | "icsr" | "vtor" | "aircr" | "scr" | "ccr" | "shpr1" | "shpr2" | "shpr3" | "shcsr" | "stir" | "cpacr" | "fpccr" | "fpcar" | "fpdscr" | "mvfr0" | "mvfr1")
}

enum UsartWrite { Done, Data, Control, Fallback }

const SERCOM_CTRLA: u32 = 0x00;
const SERCOM_CTRLB: u32 = 0x04;
const SERCOM_BAUD: u32 = 0x0C;
const SERCOM_INTENCLR: u32 = 0x14;
const SERCOM_INTENSET: u32 = 0x16;
const SERCOM_INTFLAG: u32 = 0x18;
const SERCOM_STATUS: u32 = 0x1A;
const SERCOM_SYNCBUSY: u32 = 0x1C;
const SERCOM_ADDR: u32 = 0x24;
const SERCOM_DATA: u32 = 0x28;
const SERCOM_SWRST: u32 = 1 << 0;
const SERCOM_ENABLE: u32 = 1 << 1;
const SERCOM_DRE: u32 = 1 << 0;
const SERCOM_TXC: u32 = 1 << 1;
const SERCOM_RXC: u32 = 1 << 2;
const SERCOM_MODE_SPI_MASTER: u32 = 0x3;
const SERCOM_MODE_I2C_MASTER: u32 = 0x5;
const SERCOM_RXEN: u32 = 1 << 17;
const SERCOM_I2C_MB: u8 = 1 << 0;
const SERCOM_I2C_SB: u8 = 1 << 1;
const SERCOM_I2C_SMEN: u32 = 1 << 8;
const SERCOM_I2C_CMD_MASK: u32 = 0x3 << 16;
const SERCOM_I2C_ACKACT: u32 = 1 << 18;
const SERCOM_I2C_BUSERR: u16 = 1 << 0;
const SERCOM_I2C_ARBLOST: u16 = 1 << 1;
const SERCOM_I2C_RXNACK: u16 = 1 << 2;
const SERCOM_I2C_BUSSTATE: u16 = 0x3 << 4;
const SERCOM_I2C_IDLE: u16 = 0x1 << 4;
const SERCOM_I2C_OWNER: u16 = 0x2 << 4;
const SERCOM_I2C_CLKHOLD: u16 = 1 << 7;
const SERCOM_I2C_W1C: u16 = (1 << 0) | (1 << 1) | (1 << 6) | (1 << 8) | (1 << 9) | (1 << 10);
/// Snapshot slots live outside the 0x400 SERCOM window so MMIO cannot see them.
const SERCOM_SPI_SNAP: u32 = 0x1000;
/// Packed responder snapshot sits above the SPI RX stash.
const SERCOM_SPI_RESP_SNAP: u32 = 0x2000;
/// Packed I2C master snapshot sits above the responder stash.
const SERCOM_I2C_SNAP: u32 = 0x3000;

impl Usart {
    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        if self.sercom {
            return self.read_sercom(offset, size);
        }
        if self.ie_read(offset) {
            return Some(self.cr1() & mask(size));
        }
        if offset == self.rx_data_off {
            if self.rx_on != 0 && self.cr1() & self.rx_on == self.rx_on {
                self.rx_reads = self.rx_reads.saturating_add(1);
            }
            // v1 clears IDLE with a status read followed by this data read.
            if self.idle && self.idle_seen && !self.v2() {
                self.idle = false;
                self.idle_seen = false;
            }
            if self.rx.is_empty() { return Some(0); }
            let byte = self.rx.remove(0) as u32;
            if self.rx.is_empty() || self.rx_level { self.armed = false; }
            return Some(byte & mask(size));
        }
        if offset == self.data_off && self.rx_data_off != self.data_off {
            return Some(0);
        }
        if offset == self.status_off {
            if self.rx_on != 0 && self.cr1() & self.rx_on == self.rx_on {
                self.rx_polls = self.rx_polls.saturating_add(1);
            }
            if self.idle {
                self.idle_seen = true;
            }
            return Some(self.status_flags() & mask(size));
        }
        if let Some(index) = self.control_index(offset, size) {
            let (base, word) = self.controls[index];
            return Some(extract(word, offset, size, base));
        }
        None
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> UsartWrite {
        if self.sercom {
            return self.write_sercom(offset, size, value);
        }
        if self.ie_set_off >= 0 && offset == self.ie_set_off as u32 {
            let mask_bits = if size >= 4 { 0xFFFF_FFFF } else { mask(size) };
            let imr = self.cr1() | (value & mask_bits);
            if self.cr1_off >= 0 {
                self.set_ctrl_word(self.cr1_off as u32, imr);
            }
            self.note_tx_edges();
            return UsartWrite::Control;
        }
        if self.ie_clear_off >= 0 && offset == self.ie_clear_off as u32 {
            let mask_bits = if size >= 4 { 0xFFFF_FFFF } else { mask(size) };
            let imr = self.cr1() & !(value & mask_bits);
            if self.cr1_off >= 0 {
                self.set_ctrl_word(self.cr1_off as u32, imr);
            }
            self.note_tx_edges();
            return UsartWrite::Control;
        }
        if self.v2() && offset == 0x20 {
            if value & (1 << 11) != 0 {
                self.rtof = false;
            }
            if value & (1 << 4) != 0 {
                self.idle = false;
                self.idle_seen = false;
            }
            if let Some(index) = self.control_index(offset, size) {
                let base = self.controls[index].0;
                self.controls[index].1 = insert(self.controls[index].1, offset, size, base, value);
            }
            return UsartWrite::Done;
        }
        if offset == self.rx_data_off && self.rx_data_off != self.data_off {
            return UsartWrite::Done;
        }
        if offset == self.data_off {
            let byte = (value & 0xFF) as u8;
            if self.tx.len() < TX_CAP { self.tx.push(byte); } else { self.dropped += 1; }
            if self.tx_model && !self.paced {
                self.txe = false;
                self.tc = false;
                self.phase = PHASE_STAGED;
                self.quiet = false;
                self.note_tx_edges();
            }
            return UsartWrite::Data;
        }
        if offset == self.status_off {
            self.write_status(size, value);
            return UsartWrite::Control;
        }
        if let Some(index) = self.control_index(offset, size) {
            let base = self.controls[index].0;
            let merged = insert(self.controls[index].1, offset, size, base, value);
            self.controls[index].1 = merged;
            if self.cr1_off >= 0 && base == self.cr1_off as u32 {
                self.note_tx_edges();
                return UsartWrite::Control;
            }
            return UsartWrite::Done;
        }
        UsartWrite::Fallback
    }

    fn status_flags(&self) -> u32 {
        let mut flags = if self.tx_model {
            let mut bits = if self.txe { self.tx_empty } else { 0 };
            if self.tc { bits |= self.tx_complete; }
            bits
        } else {
            self.tx_empty
        };
        if !self.rx.is_empty() { flags |= self.rx_ready; }
        if self.rtof { flags |= 1 << 11; }
        if self.idle { flags |= 1 << 4; }
        // v2 USART/UART/LPUART keep ISR at +0x1C and CR1 at +0x00. TEACK and
        // REACK follow UE together with TE or RE, matching RM0351.
        if self.v2() {
            let cr1 = self.cr1();
            if cr1 & 0x9 == 0x9 {
                flags |= 1 << 21;
            }
            if cr1 & 0x5 == 0x5 {
                flags |= 1 << 22;
            }
        }
        flags
    }

    fn write_status(&mut self, size: u32, value: u32) {
        if self.tx_complete == 0 { return; }
        let covered = mask(size);
        if self.tx_complete & covered != 0 && value & self.tx_complete == 0 {
            self.tc = false;
            self.note_tx_edges();
        }
    }

    fn control_index(&self, offset: u32, size: u32) -> Option<usize> {
        if size != 1 && size != 2 && size != 4 { return None; }
        self.controls.iter().position(|(base, _)| *base <= offset && offset + size <= base + 4)
    }

    fn cr1(&self) -> u32 {
        if self.cr1_off < 0 { return 0; }
        self.ctrl_word(self.cr1_off as u32)
    }

    fn v2(&self) -> bool {
        self.status_off == 0x1C && self.cr1_off == 0
    }

    /// STM32 USART layouts: v1 has SR at +0x00 and CR1 at +0x0C.
    fn stm32(&self) -> bool {
        self.v2() || (self.status_off == 0 && self.cr1_off == 0x0C)
    }

    /// The receive line went quiet after data arrived: `IDLE` sets once per
    /// burst. Returns the RX IRQ when `IDLEIE` is on.
    fn latch_idle(&mut self) -> Option<i32> {
        if !self.stm32() || self.idle {
            return None;
        }
        self.idle = true;
        self.idle_seen = false;
        (self.cr1() & (1 << 4) != 0 && self.rx_irq >= 0).then_some(self.rx_irq)
    }

    fn cr2(&self) -> u32 {
        if self.v2() { self.ctrl_word(0x04) } else { self.ctrl_word(0x10) }
    }

    fn cr3(&self) -> u32 {
        if self.v2() { self.ctrl_word(0x08) } else { self.ctrl_word(0x14) }
    }

    fn rtoen(&self) -> bool {
        self.v2() && self.cr2() & (1 << 23) != 0
    }

    fn rtoie(&self) -> bool {
        self.v2() && self.cr1() & (1 << 26) != 0
    }

    fn dmar(&self) -> bool {
        self.cr3() & (1 << 6) != 0
    }

    fn ie_read(&self, offset: u32) -> bool {
        (self.ie_set_off >= 0 && offset == self.ie_set_off as u32)
            || (self.ie_clear_off >= 0 && offset == self.ie_clear_off as u32)
            || (self.cr1_off >= 0
                && (self.ie_set_off >= 0 || self.ie_clear_off >= 0)
                && offset == self.cr1_off as u32)
    }

    fn tx_irq_armed(&self) -> bool {
        if !self.tx_model || self.tx_irq < 0 || self.paced {
            return false;
        }
        let enable = self.cr1();
        (self.txeie != 0 && enable & self.txeie != 0) || (self.tcie != 0 && enable & self.tcie != 0)
    }

    fn tx_asserted(&self) -> Option<i32> {
        if !self.tx_model || self.tx_irq < 0 || self.paced {
            return None;
        }
        let txe_req = self.txeie != 0 && self.txe && self.cr1() & self.txeie != 0;
        let tc_req = self.tcie != 0 && self.tc && self.cr1() & self.tcie != 0;
        if txe_req || tc_req {
            Some(self.tx_irq)
        } else {
            None
        }
    }

    fn ctrl_word(&self, off: u32) -> u32 {
        self.controls.iter().find(|(base, _)| *base == off).map(|(_, val)| *val).unwrap_or(0)
    }

    fn set_ctrl_word(&mut self, off: u32, value: u32) {
        if let Some((_, slot)) = self.controls.iter_mut().find(|(base, _)| *base == off) {
            *slot = value;
        } else {
            self.controls.push((off, value));
        }
    }

    fn read_sercom(&mut self, offset: u32, size: u32) -> Option<u32> {
        if size != 1 && size != 2 && size != 4 {
            return None;
        }
        if self.sercom_i2c_master() {
            return self.read_sercom_i2c(offset, size);
        }
        if offset == SERCOM_DATA {
            if !self.sercom_spi_master() && self.ctrl_word(0x04) & SERCOM_RXEN != 0 {
                self.rx_reads = self.rx_reads.saturating_add(1);
            }
            return Some(self.pop_sercom_rx() & mask(size));
        }
        if offset == SERCOM_INTFLAG {
            self.rx_polls = self.rx_polls.saturating_add(1);
            return Some(self.sercom_intflag() & mask(size));
        }
        if offset == SERCOM_STATUS {
            return Some(0);
        }
        if offset == SERCOM_SYNCBUSY {
            return Some(0);
        }
        if offset == SERCOM_INTENCLR || offset == SERCOM_INTENSET {
            let inten = self.ctrl_word(SERCOM_INTENCLR) & 0xFF;
            if size == 1 {
                return Some(inten);
            }
            // INTENCLR at +0x14 and INTENSET at +0x16 both read the enable mask.
            if offset == SERCOM_INTENCLR && size == 2 {
                return Some(inten | (inten << 8));
            }
            if offset == SERCOM_INTENCLR && size == 4 {
                return Some(inten | (inten << 16));
            }
            return Some(inten);
        }
        if let Some(index) = self.control_index(offset, size) {
            let (base, mut word) = self.controls[index];
            if base == SERCOM_CTRLA {
                word &= !SERCOM_SWRST;
            }
            return Some(extract(word, offset, size, base));
        }
        // Reserved SERCOM USART bytes read as zero so a window poll cannot stall.
        if offset < self.size {
            return Some(0);
        }
        None
    }

    fn write_sercom(&mut self, offset: u32, size: u32, value: u32) -> UsartWrite {
        if size != 1 && size != 2 && size != 4 {
            return UsartWrite::Fallback;
        }
        if offset == SERCOM_DATA {
            if self.sercom_i2c_master() {
                return self.i2c_data_write(value);
            }
            if self.sercom_spi_master() {
                return self.spi_master_transfer(value);
            }
            return self.push_tx(value);
        }
        if offset == SERCOM_CTRLA {
            if value & SERCOM_SWRST != 0 {
                self.reset_sercom();
                return UsartWrite::Control;
            }
            let stored = insert(self.ctrl_word(SERCOM_CTRLA), offset, size, SERCOM_CTRLA, value) & !SERCOM_SWRST;
            self.set_ctrl_word(SERCOM_CTRLA, stored);
            self.i2c_on_ctrla();
            return UsartWrite::Done;
        }
        if offset == SERCOM_INTENCLR {
            let inten = (self.ctrl_word(SERCOM_INTENCLR) & 0xFF) & !(value & 0xFF);
            self.set_ctrl_word(SERCOM_INTENCLR, inten);
            self.note_tx_edges();
            return UsartWrite::Control;
        }
        if offset == SERCOM_INTENSET {
            let inten = (self.ctrl_word(SERCOM_INTENCLR) & 0xFF) | (value & 0xFF);
            self.set_ctrl_word(SERCOM_INTENCLR, inten);
            self.note_tx_edges();
            return UsartWrite::Control;
        }
        if self.sercom_i2c_master() {
            if offset == SERCOM_INTFLAG {
                self.i2c_intflag &= !(value as u8);
                self.i2c_sync_clkhold();
                self.stash_i2c();
                return UsartWrite::Control;
            }
            if offset == SERCOM_STATUS {
                self.i2c_status_write(size, value);
                return UsartWrite::Done;
            }
            if offset >= SERCOM_ADDR && offset + size <= SERCOM_ADDR + 4 {
                self.i2c_addr_write(offset, size, value);
                return UsartWrite::Done;
            }
            if offset >= SERCOM_CTRLB && offset + size <= SERCOM_CTRLB + 4 {
                let merged = insert(self.ctrl_word(SERCOM_CTRLB), offset, size, SERCOM_CTRLB, value);
                self.set_ctrl_word(SERCOM_CTRLB, merged);
                self.i2c_ctrlb_cmd();
                return UsartWrite::Done;
            }
        }
        if offset == SERCOM_INTFLAG {
            if value & SERCOM_TXC != 0 {
                self.tc = false;
                self.note_tx_edges();
            }
            return UsartWrite::Control;
        }
        if offset == SERCOM_STATUS || offset == SERCOM_SYNCBUSY {
            return UsartWrite::Done;
        }
        if offset == SERCOM_CTRLB || offset == SERCOM_BAUD || offset == 0x0E {
            let base = if offset == 0x0E { SERCOM_BAUD } else { offset };
            let merged = insert(self.ctrl_word(base), offset, size, base, value);
            self.set_ctrl_word(base, merged);
            return UsartWrite::Done;
        }
        if offset < self.size {
            return UsartWrite::Done;
        }
        UsartWrite::Fallback
    }

    fn pop_rx(&mut self) -> u32 {
        if self.rx.is_empty() {
            return 0;
        }
        let byte = self.rx.remove(0) as u32;
        if self.rx.is_empty() || self.rx_level {
            self.armed = false;
        }
        byte
    }

    fn push_tx(&mut self, value: u32) -> UsartWrite {
        let byte = (value & 0xFF) as u8;
        if self.tx.len() < TX_CAP {
            self.tx.push(byte);
        } else {
            self.dropped += 1;
        }
        if self.tx_model && !self.paced {
            self.txe = false;
            self.tc = false;
            self.phase = PHASE_STAGED;
            self.quiet = false;
            self.note_tx_edges();
        }
        UsartWrite::Data
    }

    fn sercom_intflag(&self) -> u32 {
        let mut flags = 0;
        if self.txe {
            flags |= SERCOM_DRE;
        }
        if self.tc {
            flags |= SERCOM_TXC;
        }
        if self.sercom_rx_ready() {
            flags |= SERCOM_RXC;
        }
        flags
    }

    fn sercom_mode(&self) -> u32 {
        (self.ctrl_word(SERCOM_CTRLA) >> 2) & 0x7
    }

    fn sercom_spi_master(&self) -> bool {
        self.sercom && self.sercom_mode() == SERCOM_MODE_SPI_MASTER
    }

    fn sercom_i2c_master(&self) -> bool {
        self.sercom && self.sercom_mode() == SERCOM_MODE_I2C_MASTER
    }

    fn read_sercom_i2c(&mut self, offset: u32, size: u32) -> Option<u32> {
        if offset == SERCOM_DATA {
            return Some(u32::from(self.i2c_data_read()) & mask(size));
        }
        if offset == SERCOM_INTFLAG {
            return Some(u32::from(self.i2c_intflag) & mask(size));
        }
        if offset == SERCOM_STATUS {
            return Some(u32::from(self.i2c_status) & mask(size));
        }
        if offset == SERCOM_SYNCBUSY {
            return Some(0);
        }
        if offset >= SERCOM_ADDR && offset + size <= SERCOM_ADDR + 4 {
            return Some(extract(self.i2c_addr, offset, size, SERCOM_ADDR));
        }
        if offset == SERCOM_INTENCLR || offset == SERCOM_INTENSET {
            let inten = self.ctrl_word(SERCOM_INTENCLR) & 0xFF;
            if size == 1 {
                return Some(inten);
            }
            if offset == SERCOM_INTENCLR && size == 2 {
                return Some(inten | (inten << 8));
            }
            if offset == SERCOM_INTENCLR && size == 4 {
                return Some(inten | (inten << 16));
            }
            return Some(inten);
        }
        if let Some(index) = self.control_index(offset, size) {
            let (base, mut word) = self.controls[index];
            if base == SERCOM_CTRLA {
                word &= !SERCOM_SWRST;
            }
            if base == SERCOM_CTRLB {
                word &= !SERCOM_I2C_CMD_MASK;
            }
            return Some(extract(word, offset, size, base));
        }
        if offset < self.size {
            return Some(0);
        }
        None
    }

    fn i2c_on_ctrla(&mut self) {
        if !self.sercom_i2c_master() {
            return;
        }
        if self.ctrl_word(SERCOM_CTRLA) & SERCOM_ENABLE != 0 {
            if self.i2c_status & SERCOM_I2C_BUSSTATE == 0 {
                self.i2c_set_busstate(SERCOM_I2C_IDLE);
            }
        } else {
            self.i2c_intflag = 0;
            self.i2c_status = 0;
            self.i2c_reading = false;
            self.i2c_data = 0;
        }
        self.stash_i2c();
    }

    fn i2c_set_busstate(&mut self, state: u16) {
        self.i2c_status = (self.i2c_status & !SERCOM_I2C_BUSSTATE) | state;
    }

    fn i2c_sync_clkhold(&mut self) {
        if self.i2c_intflag & (SERCOM_I2C_MB | SERCOM_I2C_SB) != 0 {
            self.i2c_status |= SERCOM_I2C_CLKHOLD;
        } else {
            self.i2c_status &= !SERCOM_I2C_CLKHOLD;
        }
    }

    fn i2c_status_write(&mut self, size: u32, value: u32) {
        let written = if size >= 2 {
            value as u16
        } else {
            (value as u16) & 0xFF
        };
        if written & SERCOM_I2C_BUSSTATE == SERCOM_I2C_IDLE {
            self.i2c_set_busstate(SERCOM_I2C_IDLE);
            self.i2c_reading = false;
            self.i2c_intflag &= !(SERCOM_I2C_MB | SERCOM_I2C_SB);
        }
        self.i2c_status &= !(written & SERCOM_I2C_W1C);
        self.i2c_sync_clkhold();
        self.stash_i2c();
    }

    fn i2c_addr_write(&mut self, offset: u32, size: u32, value: u32) {
        self.i2c_addr = insert(self.i2c_addr, offset, size, SERCOM_ADDR, value);
        self.i2c_status &= !(SERCOM_I2C_RXNACK | SERCOM_I2C_ARBLOST | SERCOM_I2C_BUSERR);
        self.i2c_set_busstate(SERCOM_I2C_OWNER);
        self.i2c_intflag &= !(SERCOM_I2C_MB | SERCOM_I2C_SB);
        if self.i2c_addr & 1 != 0 {
            self.i2c_reading = true;
            self.i2c_data = self.i2c_next_rx();
            self.i2c_intflag |= SERCOM_I2C_SB;
        } else {
            self.i2c_reading = false;
            self.i2c_intflag |= SERCOM_I2C_MB;
        }
        self.i2c_sync_clkhold();
        self.stash_i2c();
    }

    fn i2c_data_write(&mut self, _value: u32) -> UsartWrite {
        self.i2c_reading = false;
        self.i2c_intflag = (self.i2c_intflag | SERCOM_I2C_MB) & !SERCOM_I2C_SB;
        self.i2c_set_busstate(SERCOM_I2C_OWNER);
        self.i2c_sync_clkhold();
        self.stash_i2c();
        UsartWrite::Control
    }

    fn i2c_data_read(&mut self) -> u8 {
        let byte = self.i2c_data;
        let ctrlb = self.ctrl_word(SERCOM_CTRLB);
        if self.i2c_reading {
            // Clear SB on DATA read so SMEN=0 loops wait for CMD 0x2, and
            // SMEN=1 loops see SB again after the automatic next-byte fetch.
            self.i2c_intflag &= !SERCOM_I2C_SB;
            if ctrlb & SERCOM_I2C_SMEN != 0 && ctrlb & SERCOM_I2C_ACKACT == 0 {
                self.i2c_data = self.i2c_next_rx();
                self.i2c_intflag |= SERCOM_I2C_SB;
            }
        }
        self.i2c_sync_clkhold();
        self.stash_i2c();
        byte
    }

    fn i2c_ctrlb_cmd(&mut self) {
        let ctrlb = self.ctrl_word(SERCOM_CTRLB);
        let cmd = (ctrlb & SERCOM_I2C_CMD_MASK) >> 16;
        self.set_ctrl_word(SERCOM_CTRLB, ctrlb & !SERCOM_I2C_CMD_MASK);
        match cmd {
            0x1 => {
                self.i2c_intflag &= !(SERCOM_I2C_MB | SERCOM_I2C_SB);
                self.i2c_addr_write(SERCOM_ADDR, 4, self.i2c_addr);
            }
            0x2 => {
                self.i2c_intflag &= !(SERCOM_I2C_MB | SERCOM_I2C_SB);
                if self.i2c_reading {
                    self.i2c_data = self.i2c_next_rx();
                    self.i2c_intflag |= SERCOM_I2C_SB;
                    self.i2c_set_busstate(SERCOM_I2C_OWNER);
                }
                self.i2c_sync_clkhold();
                self.stash_i2c();
            }
            0x3 => {
                self.i2c_intflag &= !(SERCOM_I2C_MB | SERCOM_I2C_SB);
                self.i2c_reading = false;
                self.i2c_set_busstate(SERCOM_I2C_IDLE);
                self.i2c_sync_clkhold();
                self.stash_i2c();
            }
            _ => {
                self.stash_i2c();
            }
        }
    }

    fn i2c_next_rx(&mut self) -> u8 {
        if self.rx.is_empty() {
            0
        } else {
            self.rx.remove(0)
        }
    }

    fn stash_i2c(&mut self) {
        self.controls.retain(|(off, _)| *off < SERCOM_I2C_SNAP);
        if !self.sercom_i2c_master()
            && self.i2c_intflag == 0
            && self.i2c_status == 0
            && self.i2c_addr == 0
            && !self.i2c_reading
        {
            return;
        }
        let packed = u32::from(self.i2c_intflag)
            | (u32::from(self.i2c_status) << 8)
            | (u32::from(self.i2c_data) << 24);
        self.controls.push((SERCOM_I2C_SNAP, packed));
        self.controls.push((SERCOM_I2C_SNAP + 4, self.i2c_addr));
        self.controls
            .push((SERCOM_I2C_SNAP + 8, u32::from(self.i2c_reading)));
    }

    fn unstash_i2c(&mut self) {
        let packed = self.ctrl_word(SERCOM_I2C_SNAP);
        let addr = self.ctrl_word(SERCOM_I2C_SNAP + 4);
        let reading = self.ctrl_word(SERCOM_I2C_SNAP + 8);
        self.controls.retain(|(off, _)| *off < SERCOM_I2C_SNAP);
        if packed == 0 && addr == 0 && reading == 0 {
            self.i2c_intflag = 0;
            self.i2c_status = 0;
            self.i2c_addr = 0;
            self.i2c_data = 0;
            self.i2c_reading = false;
            return;
        }
        self.i2c_intflag = packed as u8;
        self.i2c_status = (packed >> 8) as u16;
        self.i2c_data = (packed >> 24) as u8;
        self.i2c_addr = addr;
        self.i2c_reading = reading != 0;
    }

    fn sercom_spi_rxen(&self) -> bool {
        let ctrlb = self.ctrl_word(SERCOM_CTRLB);
        // RXEN enables the receiver. An unwritten CTRLB still completes the shift.
        ctrlb == 0 || ctrlb & SERCOM_RXEN != 0
    }

    fn sercom_rx_ready(&self) -> bool {
        if self.sercom_spi_master() {
            !self.spi_rx.is_empty()
        } else {
            !self.rx.is_empty()
        }
    }

    fn pop_sercom_rx(&mut self) -> u32 {
        if !self.sercom_spi_master() {
            return self.pop_rx();
        }
        if self.spi_rx.is_empty() {
            return 0;
        }
        let byte = self.spi_rx.remove(0) as u32;
        if self.spi_rx.is_empty() || self.rx_level {
            self.armed = false;
        }
        self.stash_spi_rx();
        byte
    }

    fn spi_master_transfer(&mut self, value: u32) -> UsartWrite {
        self.spi_xfers = self.spi_xfers.saturating_add(1);
        if self.sercom_spi_rxen() {
            let mosi = (value & 0xFF) as u8;
            let byte = if !self.rx.is_empty() {
                self.rx.remove(0)
            } else if let Some(byte) = self.spi_resp.as_mut().and_then(|resp| resp.transfer(mosi)) {
                byte
            } else if let Some(feed) = self.spi_feed.as_mut() {
                feed.take()
            } else {
                0
            };
            self.spi_rx.push(byte);
            self.armed = false;
            self.stash_spi_rx();
            self.stash_spi_resp();
        }
        self.txe = true;
        self.tc = true;
        self.phase = PHASE_IDLE;
        self.quiet = true;
        self.note_tx_edges();
        UsartWrite::Control
    }

    fn stash_spi_rx(&mut self) {
        self.controls
            .retain(|(off, _)| *off < SERCOM_SPI_SNAP || *off >= SERCOM_SPI_RESP_SNAP);
        if self.spi_rx.is_empty() {
            return;
        }
        self.controls
            .push((SERCOM_SPI_SNAP, self.spi_rx.len() as u32));
        for (index, chunk) in self.spi_rx.chunks(4).enumerate() {
            let mut word = 0u32;
            for (byte_i, byte) in chunk.iter().enumerate() {
                word |= (*byte as u32) << (8 * byte_i);
            }
            self.controls
                .push((SERCOM_SPI_SNAP + 4 + (index as u32) * 4, word));
        }
    }

    fn unstash_spi_rx(&mut self) {
        self.spi_rx.clear();
        if !self.sercom {
            self.controls
                .retain(|(off, _)| *off < SERCOM_SPI_SNAP || *off >= SERCOM_SPI_RESP_SNAP);
            return;
        }
        let len = self.ctrl_word(SERCOM_SPI_SNAP) as usize;
        if len == 0 {
            self.controls
                .retain(|(off, _)| *off < SERCOM_SPI_SNAP || *off >= SERCOM_SPI_RESP_SNAP);
            return;
        }
        self.spi_rx.reserve(len);
        let words = len.div_ceil(4);
        for index in 0..words {
            let word = self.ctrl_word(SERCOM_SPI_SNAP + 4 + (index as u32) * 4);
            for byte_i in 0..4 {
                if self.spi_rx.len() == len {
                    break;
                }
                self.spi_rx.push(((word >> (8 * byte_i)) & 0xFF) as u8);
            }
        }
    }

    fn stash_spi_resp(&mut self) {
        self.controls
            .retain(|(off, _)| *off < SERCOM_SPI_RESP_SNAP || *off >= SERCOM_I2C_SNAP);
        let Some(resp) = self.spi_resp.as_ref() else {
            return;
        };
        let packed = resp.pack();
        self.controls
            .push((SERCOM_SPI_RESP_SNAP, packed.len() as u32));
        for (index, chunk) in packed.chunks(4).enumerate() {
            let mut word = 0u32;
            for (byte_i, byte) in chunk.iter().enumerate() {
                word |= (*byte as u32) << (8 * byte_i);
            }
            self.controls
                .push((SERCOM_SPI_RESP_SNAP + 4 + (index as u32) * 4, word));
        }
    }

    fn unstash_spi_resp(&mut self) {
        if self.spi_resp.is_none() {
            self.controls
                .retain(|(off, _)| *off < SERCOM_SPI_RESP_SNAP || *off >= SERCOM_I2C_SNAP);
            return;
        }
        let len = self.ctrl_word(SERCOM_SPI_RESP_SNAP) as usize;
        if len == 0 {
            if let Some(resp) = self.spi_resp.as_mut() {
                resp.reset();
            }
            return;
        }
        let mut packed = Vec::with_capacity(len);
        let words = len.div_ceil(4);
        for index in 0..words {
            let word = self.ctrl_word(SERCOM_SPI_RESP_SNAP + 4 + (index as u32) * 4);
            for byte_i in 0..4 {
                if packed.len() == len {
                    break;
                }
                packed.push(((word >> (8 * byte_i)) & 0xFF) as u8);
            }
        }
        if let Some(resp) = self.spi_resp.as_mut() {
            let _ = resp.unpack(&packed);
        }
    }

    fn reset_sercom(&mut self) {
        for (_, val) in &mut self.controls {
            *val = 0;
        }
        self.rx.clear();
        self.spi_rx.clear();
        if let Some(resp) = self.spi_resp.as_mut() {
            resp.reset();
        }
        self.i2c_intflag = 0;
        self.i2c_status = 0;
        self.i2c_addr = 0;
        self.i2c_data = 0;
        self.i2c_reading = false;
        self.controls.retain(|(off, _)| *off < SERCOM_SPI_SNAP);
        self.stash_spi_resp();
        self.stash_i2c();
        self.armed = false;
        self.phase = PHASE_IDLE;
        self.txe = true;
        self.tc = true;
        self.txe_line = false;
        self.tc_line = false;
        self.quiet = false;
        self.edge = false;
        self.rx_polls = 0;
        self.rx_reads = 0;
    }

    fn note_tx_edges(&mut self) {
        let _ = self.raise();
    }

    fn raise(&mut self) -> bool {
        if !self.tx_model { return false; }
        let txe_req = self.tx_irq >= 0 && self.txeie != 0 && self.txe && self.cr1() & self.txeie != 0;
        let tc_req = self.tx_irq >= 0 && self.tcie != 0 && self.tc && self.cr1() & self.tcie != 0;
        let mut pend = false;
        if txe_req && !self.txe_line { self.txe_line = true; pend = true; }
        else if !txe_req { self.txe_line = false; }
        if tc_req && !self.tc_line { self.tc_line = true; pend = true; }
        else if !tc_req { self.tc_line = false; }
        // Stay live while a TX IRQ enable is set so a taken exception can
        // re-pend the level-triggered line until the ISR clears the enable.
        self.quiet = self.phase == PHASE_IDLE && !self.tx_irq_armed();
        if pend && self.tx_irq >= 0 {
            self.edge = true;
            return true;
        }
        if (txe_req || tc_req) && self.tx_irq >= 0 {
            self.edge = true;
            return true;
        }
        false
    }

    fn pending_tx(&mut self) -> Option<i32> {
        if self.edge {
            self.edge = false;
            if self.tx_irq >= 0 { return Some(self.tx_irq); }
        }
        None
    }

    fn take_rx(&mut self) -> Option<u32> {
        if self.rx_irq < 0 { return None; }
        if !self.sercom_rx_ready() {
            self.armed = false;
            return None;
        }
        if self.gate_rx && self.rx_ie != 0 && self.cr1() & self.rx_ie == 0 {
            self.armed = false;
            return None;
        }
        if self.armed { return None; }
        self.armed = true;
        Some(self.rx_irq as u32)
    }

    fn advance_tx(&mut self, steps: u32) {
        if !self.tx_model || self.paced || steps == 0 || self.quiet { return; }
        for _ in 0..steps.min(4) {
            if self.phase == PHASE_IDLE {
                let _ = self.raise();
                return;
            }
            if self.phase == PHASE_STAGED {
                self.phase = PHASE_SHIFTING;
                self.txe = true;
            } else if self.phase == PHASE_SHIFTING {
                self.phase = PHASE_IDLE;
                self.tc = true;
            }
            let _ = self.raise();
            if self.quiet { return; }
        }
    }
}

impl Gpio {
    fn modeled(&self, word: u32) -> bool {
        if self.f4 {
            matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14 | 0x18 | 0x1C | 0x20 | 0x24)
        } else {
            matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14 | 0x18)
        }
    }

    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        if !self.modeled(word) { return None; }
        let stored = self.cells.get(word);
        let shown = if self.f4 {
            if word == 0x10 { self.idr() } else if word == 0x18 { 0 } else { stored }
        } else if word == 0x08 {
            self.idr()
        } else if word == 0x10 || word == 0x14 {
            0
        } else {
            stored
        };
        Some(extract(shown, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        if !self.modeled(word) { return false; }
        let old = self.cells.get(word);
        let new = insert(old, offset, size, word, value);
        let stored = if self.f4 { self.write_f4(word, old, new) } else { self.write_f1(word, old, new) };
        self.cells.set(word, stored);
        true
    }

    fn write_f1(&mut self, word: u32, old: u32, new: u32) -> u32 {
        if word == 0x10 {
            let odr = self.cells.get(0x0C);
            let odr = (odr | (new & 0xFFFF)) & !((new >> 16) & 0xFFFF);
            self.cells.set(0x0C, odr & 0xFFFF);
            return 0;
        }
        if word == 0x14 {
            self.cells.set(0x0C, self.cells.get(0x0C) & !(new & 0xFFFF) & 0xFFFF);
            return 0;
        }
        if word == 0x08 { return old; }
        if word == 0x0C { return new & 0xFFFF; }
        new
    }

    fn write_f4(&mut self, word: u32, old: u32, new: u32) -> u32 {
        if word == 0x18 {
            let sets = new & 0xFFFF;
            let clears = (new >> 16) & 0xFFFF;
            let mut odr = self.cells.get(0x14);
            odr = (odr | sets) & !clears;
            odr = (odr & !clears) | (sets & !clears);
            self.cells.set(0x14, odr & 0xFFFF);
            return 0;
        }
        if word == 0x10 { return old; }
        if word == 0x14 { return new & 0xFFFF; }
        new
    }

    fn idr(&self) -> u32 {
        if self.f4 { self.idr_f4() } else { self.idr_f1() }
    }

    fn idr_f1(&self) -> u32 {
        let odr = self.cells.get(0x0C) & 0xFFFF;
        let mut value = 0u32;
        for pin in 0..16 {
            let nibble = self.nibble(pin);
            let bit = if nibble & 3 != 0 {
                (odr >> pin) & 1
            } else if self.level_set & (1u16 << pin) != 0 {
                ((self.level_bits as u32) >> pin) & 1
            } else if (nibble >> 2) == 2 {
                (odr >> pin) & 1
            } else {
                0
            };
            value |= bit << pin;
        }
        value
    }

    fn idr_f4(&self) -> u32 {
        let moder = self.cells.get(0);
        let pupdr = self.cells.get(0x0C);
        let odr = self.cells.get(0x14) & 0xFFFF;
        let mut value = 0u32;
        for pin in 0..16u32 {
            let mode = (moder >> (2 * pin)) & 3;
            let bit = if mode == 1 || mode == 2 {
                (odr >> pin) & 1
            } else if self.level_set & (1u16 << pin) != 0 {
                ((self.level_bits as u32) >> pin) & 1
            } else {
                let pull = (pupdr >> (2 * pin)) & 3;
                if pull == 1 { 1 } else { 0 }
            };
            value |= bit << pin;
        }
        value
    }

    fn nibble(&self, pin: u32) -> u32 {
        let reg = if pin < 8 { self.cells.get(0) } else { self.cells.get(4) };
        (reg >> (4 * (pin % 8))) & 0xF
    }
}

impl Rcc {
    fn csr_off(&self) -> u32 {
        match self.kind {
            1 => 0x74,
            2 => 0x34,
            3 => 0x94,
            4 => 0x94,
            _ => 0x24,
        }
    }

    fn modeled(&self, word: u32) -> bool {
        match self.kind {
            1 => matches!(word, 0x00 | 0x04 | 0x08 | 0x70 | 0x74),
            2 => matches!(word, 0x00 | 0x08 | 0x34),
            3 => matches!(word, 0x00 | 0x08 | 0x90 | 0x94 | 0x98),
            4 => matches!(word, 0x00 | 0x08 | 0x90 | 0x94 | 0x98 | 0x108),
            _ => matches!(word, 0x00 | 0x04 | 0x20 | 0x24 | 0x34),
        }
    }

    fn word_value(&self, word: u32) -> u32 {
        if word >> 2 < 64 {
            self.cells.get(word)
        } else {
            self.extra.get(&word).copied().unwrap_or(0)
        }
    }

    fn set_word(&mut self, word: u32, value: u32) {
        if word >> 2 < 64 {
            self.cells.set(word, value);
        } else {
            self.extra.insert(word, value);
        }
    }

    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let stored = self.word_value(word);
        let shown = if self.modeled(word) { self.transform(word, stored) } else { stored };
        Some(extract(shown, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        let old = self.word_value(word);
        let new = insert(old, offset, size, word, value);
        let csr_off = self.csr_off();
        let final_val = if word == csr_off && (new & (1 << 24)) != 0 {
            new & !0xFF00_0000
        } else {
            new
        };
        self.set_word(word, final_val);
        self.recompute();
        true
    }

    fn transform(&self, word: u32, stored: u32) -> u32 {
        match self.kind {
            1 => {
                if word == 0 { return follow(stored, &[(0, 1), (16, 17), (24, 25), (26, 27), (28, 29)]); }
                if word == 0x08 { return (stored & !0xC) | ((stored & 3) << 2); }
                if word == 0x70 || word == 0x74 { return follow(stored, &[(0, 1)]); }
                stored
            }
            2 => {
                // RM0038: CR HSIRDY/MSIRDY/HSERDY/PLLRDY, CFGR SWS, CSR LSIRDY/LSERDY.
                if word == 0 { return follow(stored, &[(0, 1), (8, 9), (16, 17), (24, 25)]); }
                if word == 0x08 { return (stored & !0xC) | ((stored & 3) << 2); }
                if word == 0x34 { return follow(stored, &[(0, 1), (8, 9)]); }
                stored
            }
            3 => {
                // RM0351 CR: MSIRDY, HSIRDY (bit 10; bit 9 is HSIKERON),
                // HSERDY, PLLRDY, PLLSAI1RDY, PLLSAI2RDY.
                if word == 0 {
                    return follow(
                        stored,
                        &[(0, 1), (8, 10), (16, 17), (24, 25), (26, 27), (28, 29)],
                    );
                }
                if word == 0x08 { return (stored & !0xC) | ((stored & 3) << 2); }
                if word == 0x90 { return follow(stored, &[(0, 1)]); }
                if word == 0x94 { return follow(stored, &[(0, 1), (8, 9)]); }
                if word == 0x98 { return follow(stored, &[(0, 1)]); }
                stored
            }
            4 => {
                // 0x58000000 RCC: CR ready bits, CFGR SWS, BDCR LSERDY,
                // CSR LSI1RDY/LSI2RDY, CRRCR HSI48RDY, EXTCFGR flags.
                if word == 0 {
                    return follow(stored, &[(0, 1), (8, 10), (16, 17), (24, 25), (26, 27)]);
                }
                if word == 0x08 { return (stored & !0xC) | ((stored & 3) << 2); }
                if word == 0x90 { return follow(stored, &[(0, 1)]); }
                if word == 0x94 { return follow(stored, &[(0, 1), (2, 3)]); }
                if word == 0x98 { return follow(stored, &[(0, 1)]); }
                if word == 0x108 {
                    let mut value = stored | (1 << 16) | (1 << 17);
                    if stored & 0xF == 0 {
                        value |= 1 << 16;
                    }
                    return value;
                }
                stored
            }
            _ => {
                // F1 CR: HSIRDY, HSERDY, PLLRDY, and on F105/F107 PLL2RDY and
                // PLL3RDY (reserved, so never enabled, on the other F1 parts).
                if word == 0 {
                    return follow(stored, &[(0, 1), (16, 17), (24, 25), (26, 27), (28, 29)]);
                }
                if word == 0x04 { return (stored & !0xC) | ((stored & 3) << 2); }
                if word == 0x20 || word == 0x24 { return follow(stored, &[(0, 1)]); }
                if word == 0x34 { return follow(stored, &[(0, 1), (16, 17)]); }
                stored
            }
        }
    }

    fn recompute(&mut self) {
        let clocks = match self.kind {
            1 => clocks_f4(self.cells.get(0), self.cells.get(4), self.cells.get(8), self.hse, self.hsi),
            2 => clocks_l1(self.cells.get(0), self.cells.get(4), self.cells.get(8), self.hse, self.hsi),
            3 => clocks_l4(self.cells.get(0), self.cells.get(8), self.hse, self.hsi),
            4 => clocks_l4(self.cells.get(0), self.cells.get(8), self.hse, self.hsi),
            _ => clocks_f1(self.cells.get(0), self.cells.get(4), self.hse, self.hsi),
        };
        self.sysclk = clocks.0;
        self.tim1 = clocks.1;
        self.tim2 = clocks.2;
    }
}

fn follow(stored: u32, pairs: &[(u32, u32)]) -> u32 {
    let mut value = stored;
    for (src, dst) in pairs {
        let bit = (stored >> src) & 1;
        value = (value & !(1 << dst)) | (bit << dst);
    }
    value
}

fn clocks_f1(cr: u32, cfgr: u32, hse: u32, hsi: u32) -> (u32, u32, u32) {
    let _ = cr;
    let hse = if hse > 0 { hse } else { hsi };
    let hsi = if hsi > 0 { hsi } else { 8_000_000 };
    let mul_code = (cfgr >> 18) & 0xF;
    let mul = if mul_code == 14 || mul_code == 15 { 16 } else { mul_code + 2 };
    let src = if cfgr & (1 << 16) != 0 {
        if cfgr & (1 << 17) != 0 { hse / 2 } else { hse }
    } else {
        hsi / 2
    };
    let pll = src.saturating_mul(mul);
    let sw = cfgr & 3;
    let sysclk = if sw == 1 { hse } else if sw == 2 { pll } else { hsi };
    let hclk = sysclk >> AHB[((cfgr >> 4) & 0xF) as usize];
    let ppre1 = APB[((cfgr >> 8) & 7) as usize];
    let ppre2 = APB[((cfgr >> 11) & 7) as usize];
    let pclk1 = hclk >> ppre1;
    let pclk2 = hclk >> ppre2;
    let tim1 = if ppre1 == 0 { pclk1 } else { pclk1.saturating_mul(2) };
    let tim2 = if ppre2 == 0 { pclk2 } else { pclk2.saturating_mul(2) };
    (sysclk.max(1), tim1.max(1), tim2.max(1))
}

fn clocks_l1(cr: u32, icscr: u32, cfgr: u32, hse: u32, hsi: u32) -> (u32, u32, u32) {
    let _ = cr;
    let hse = if hse > 0 { hse } else { hsi };
    let hsi = if hsi > 0 { hsi } else { 16_000_000 };
    let range = ((icscr >> 13) & 7).min(6);
    let msi = 65_536u32 << range;
    const MUL: [u32; 9] = [3, 4, 6, 8, 12, 16, 24, 32, 48];
    let mul = MUL[((cfgr >> 18) & 0xF).min(8) as usize];
    let src = if cfgr & (1 << 16) != 0 { hse } else { hsi };
    let vco = src.saturating_mul(mul);
    let pll = match (cfgr >> 22) & 3 {
        1 => vco / 2,
        2 => vco / 3,
        3 => vco / 4,
        _ => vco / 2,
    };
    let sw = cfgr & 3;
    let sysclk = if sw == 1 {
        hsi
    } else if sw == 2 {
        hse
    } else if sw == 3 {
        if pll == 0 { msi } else { pll }
    } else {
        msi
    };
    let hclk = sysclk >> AHB[((cfgr >> 4) & 0xF) as usize];
    let ppre1 = APB[((cfgr >> 8) & 7) as usize];
    let ppre2 = APB[((cfgr >> 11) & 7) as usize];
    let pclk1 = hclk >> ppre1;
    let pclk2 = hclk >> ppre2;
    let tim1 = if ppre1 == 0 { pclk1 } else { pclk1.saturating_mul(2) };
    let tim2 = if ppre2 == 0 { pclk2 } else { pclk2.saturating_mul(2) };
    (sysclk.max(1), tim1.max(1), tim2.max(1))
}

fn clocks_l4(cr: u32, cfgr: u32, hse: u32, hsi: u32) -> (u32, u32, u32) {
    let _ = cr;
    let hse = if hse > 0 { hse } else { hsi };
    let hsi = if hsi > 0 { hsi } else { 16_000_000 };
    let msi = 4_000_000;
    let sw = cfgr & 3;
    let sysclk = if sw == 1 {
        hsi
    } else if sw == 2 {
        hse
    } else if sw == 3 {
        hsi.saturating_mul(2)
    } else {
        msi
    };
    let hclk = sysclk >> AHB[((cfgr >> 4) & 0xF) as usize];
    let ppre1 = APB[((cfgr >> 8) & 7) as usize];
    let ppre2 = APB[((cfgr >> 11) & 7) as usize];
    let pclk1 = hclk >> ppre1;
    let pclk2 = hclk >> ppre2;
    let tim1 = if ppre1 == 0 { pclk1 } else { pclk1.saturating_mul(2) };
    let tim2 = if ppre2 == 0 { pclk2 } else { pclk2.saturating_mul(2) };
    (sysclk.max(1), tim1.max(1), tim2.max(1))
}

fn clocks_f4(cr: u32, pllcfgr: u32, cfgr: u32, hse: u32, hsi: u32) -> (u32, u32, u32) {
    let _ = cr;
    let hse = if hse > 0 { hse } else { hsi };
    let hsi = if hsi > 0 { hsi } else { 16_000_000 };
    let pllm = (pllcfgr & 0x3F).max(1);
    let plln = (pllcfgr >> 6) & 0x1FF;
    let pllp = ((((pllcfgr >> 16) & 3) + 1) * 2).max(1);
    let src = if pllcfgr & (1 << 22) != 0 { hse } else { hsi };
    let vco = src / pllm * plln;
    let pll = vco / pllp;
    let sw = cfgr & 3;
    let sysclk = if sw == 1 { hse } else if sw == 2 { if pll == 0 { hsi } else { pll } } else { hsi };
    let hclk = sysclk >> AHB[((cfgr >> 4) & 0xF) as usize];
    let ppre1 = APB[((cfgr >> 10) & 7) as usize];
    let ppre2 = APB[((cfgr >> 13) & 7) as usize];
    let pclk1 = hclk >> ppre1;
    let pclk2 = hclk >> ppre2;
    let tim1 = if ppre1 == 0 { pclk1 } else { pclk1.saturating_mul(2) };
    let tim2 = if ppre2 == 0 { pclk2 } else { pclk2.saturating_mul(2) };
    (sysclk.max(1), tim1.max(1), tim2.max(1))
}

const ADC_CR1_MASK: u32 = 0x00CFFFFF;
const ADC_CR2_STICKY: u32 = (1 << 0) | (1 << 1) | (1 << 8) | (1 << 11) | (7 << 12) | (1 << 15) | (7 << 17) | (1 << 20) | (1 << 23);
const ADC_CR2_IMPLEMENTED: u32 = ADC_CR2_STICKY | (1 << 2) | (1 << 3) | (1 << 21) | (1 << 22);
const ADC_FIELD: [(u32, u32); 12] = [
    (0x0C, 0x00FFFFFF), (0x10, 0x3FFFFFFF), (0x14, 0xFFF), (0x18, 0xFFF), (0x1C, 0xFFF), (0x20, 0xFFF),
    (0x24, 0xFFF), (0x28, 0xFFF), (0x2C, 0x00FFFFFF), (0x30, 0x3FFFFFFF), (0x34, 0x3FFFFFFF), (0x38, 0x003FFFFF),
];

impl Adc {
    fn modeled(&self, word: u32) -> bool {
        matches!(
            word,
            0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14 | 0x18 | 0x1C | 0x20 | 0x24 | 0x28 | 0x2C | 0x30 | 0x34 | 0x38 | 0x3C | 0x40 | 0x44 | 0x48 | 0x4C
        )
    }

    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        if !self.modeled(word) { return None; }
        let stored = self.cells.get(word);
        let shown = if word == 0 {
            self.sr
        } else if word == 0x08 {
            stored & ADC_CR2_STICKY
        } else if word == 0x4C {
            self.set_sr(self.sr & !2);
            self.dr
        } else if (0x3C..=0x48).contains(&word) {
            self.jdr[((word - 0x3C) / 4) as usize]
        } else {
            stored
        };
        let irq_after = self.irq_line;
        let _ = irq_after;
        Some(extract(shown, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        if !self.modeled(word) { return false; }
        let old = self.cells.get(word);
        let new = insert(old, offset, size, word, value);
        if word == 0 {
            self.set_sr(self.sr & new);
            return true;
        }
        if word == 0x04 {
            let stored = new & ADC_CR1_MASK;
            self.cells.set(0x04, stored);
            self.sync_irq();
            return true;
        }
        if word == 0x08 {
            self.write_cr2(old, new);
            return true;
        }
        if word == 0x4C || (0x3C..=0x48).contains(&word) {
            return true;
        }
        if let Some((_, field)) = ADC_FIELD.iter().find(|(off, _)| *off == word) {
            self.cells.set(word, new & field);
            return true;
        }
        self.cells.set(word, new);
        true
    }

    fn write_cr2(&mut self, old: u32, new: u32) {
        let stored = new & ADC_CR2_STICKY;
        self.cells.set(0x08, stored);
        if stored & 1 == 0 {
            self.armed = false;
            return;
        }
        let mut start_regular = new & (1 << 22) != 0;
        let start_injected = new & (1 << 21) != 0;
        if !start_regular && !start_injected && new & ((1 << 2) | (1 << 3)) == 0 {
            let changed = (new ^ old) & ADC_CR2_IMPLEMENTED & !1;
            if old & 1 != 0 && changed == 0 { start_regular = true; }
        }
        if start_regular { self.start_regular(); }
        if start_injected { self.convert_injected(); }
    }

    fn start_regular(&mut self) {
        self.elapsed = 0;
        self.sequence = self.regular_channels();
        self.seq_index = 0;
        self.armed = true;
        self.set_sr(self.sr | (1 << 4));
        self.push_regular();
    }

    fn push_regular(&mut self) {
        if self.seq_index as usize >= self.sequence.len() { return; }
        let channel = self.sequence[self.seq_index as usize];
        self.seq_index += 1;
        self.dr = self.align_regular(self.sample(channel as u32));
        self.set_sr(self.sr | 2);
    }

    fn regular_channels(&self) -> Vec<u8> {
        let sqr1 = self.cells.get(0x2C);
        let sqr2 = self.cells.get(0x30);
        let sqr3 = self.cells.get(0x34);
        let mut length = ((sqr1 >> 20) & 0xF) + 1;
        if self.cells.get(0x04) & (1 << 8) == 0 { length = 1; }
        let mut channels = Vec::new();
        for index in 0..length {
            let (word, shift) = if index < 6 { (sqr3, 5 * index) } else if index < 12 { (sqr2, 5 * (index - 6)) } else { (sqr1, 5 * (index - 12)) };
            channels.push(((word >> shift) & 0x1F) as u8);
        }
        channels
    }

    fn convert_injected(&mut self) {
        let jsqr = self.cells.get(0x38);
        let length = ((jsqr >> 20) & 3) + 1;
        let start = 4 - length;
        for index in 0..length {
            let slot = start + index;
            let channel = (jsqr >> (5 * slot)) & 0x1F;
            let raw = self.sample(channel);
            let offset = self.cells.get(0x14 + 4 * index) & 0xFFF;
            let delta = raw.wrapping_sub(offset) & 0xFFFF;
            self.jdr[index as usize] = self.align_injected(delta);
        }
        self.set_sr(self.sr | (1 << 3) | (1 << 2));
    }

    fn sample(&self, channel: u32) -> u32 {
        let channel = channel & 31;
        if self.channel_set & (1 << channel) != 0 { self.channels[channel as usize] as u32 } else { self.default_sample }
    }

    fn align_regular(&self, sample: u32) -> u32 {
        let sample = sample & 0xFFF;
        if self.cells.get(0x08) & (1 << 11) != 0 { (sample << 4) & 0xFFFF } else { sample }
    }

    fn align_injected(&self, delta: u32) -> u32 {
        if self.cells.get(0x08) & (1 << 11) != 0 { ((delta & 0xFFF) << 4) & 0xFFFF } else { delta & 0xFFFF }
    }

    fn set_sr(&mut self, value: u32) {
        self.sr = value & 0x1F;
        self.cells.set(0, self.sr);
        self.sync_irq();
    }

    fn sync_irq(&mut self) {
        let cr1 = self.cells.get(0x04);
        self.irq_line = (cr1 & (1 << 5) != 0 && self.sr & 2 != 0) || (cr1 & (1 << 7) != 0 && self.sr & 4 != 0);
    }
}

const DMA_CCR_MASK: u32 = 0x7FFF;

enum DmaPrep { Stored, Start { channel: u32, ccr: u32 }, Fallback }

impl Dma {
    fn modeled(&self, word: u32) -> bool {
        word == 0 || word == 4 || self.decode(word).is_some()
    }

    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        if !self.modeled(word) { return None; }
        let stored = self.cells.get(word);
        let shown = if word == 4 {
            0
        } else if word == 0 {
            stored & self.isr_mask()
        } else if let Some((channel, index)) = self.decode(word) {
            let _ = channel;
            if index == 4 { stored & 0xFFFF } else if index == 0 { stored & DMA_CCR_MASK } else { stored }
        } else {
            stored
        };
        Some(extract(shown, offset, size, word))
    }

    fn write_prep(&mut self, offset: u32, size: u32, value: u32) -> DmaPrep {
        let Some(word) = word_of(offset, size, self.size) else { return DmaPrep::Fallback };
        if !self.modeled(word) { return DmaPrep::Fallback; }
        let old = self.cells.get(word);
        let new = insert(old, offset, size, word, value);
        if word == 0 {
            return DmaPrep::Stored;
        }
        if word == 4 {
            self.clear_flags(new);
            self.cells.set(4, 0);
            return DmaPrep::Stored;
        }
        let Some((channel, index)) = self.decode(word) else {
            self.cells.set(word, new);
            return DmaPrep::Stored;
        };
        if index == 4 {
            if self.enabled(channel) { return DmaPrep::Stored; }
            self.cells.set(word, new & 0xFFFF);
            return DmaPrep::Stored;
        }
        if index == 8 || index == 12 {
            if self.enabled(channel) { return DmaPrep::Stored; }
            self.cells.set(word, new);
            return DmaPrep::Stored;
        }
        let merged = new & DMA_CCR_MASK;
        if old & 1 != 0 {
            if merged & 1 != 0 { return DmaPrep::Stored; }
            self.cells.set(word, (old & DMA_CCR_MASK) & !1);
            return DmaPrep::Stored;
        }
        if merged & 1 == 0 {
            self.cells.set(word, merged);
            return DmaPrep::Stored;
        }
        if self.busy {
            self.raise_flag(channel, 3);
            self.cells.set(word, merged & !1);
            let irq = self.irq_base + channel - 1;
            let _ = irq;
            return DmaPrep::Start { channel, ccr: merged };
        }
        DmaPrep::Start { channel, ccr: merged }
    }

    fn channel_base(&self, channel: u32) -> u32 { 0x08 + 0x14 * (channel - 1) }

    fn decode(&self, offset: u32) -> Option<(u32, u32)> {
        if offset < 0x08 { return None; }
        let channel = (offset - 0x08) / 0x14 + 1;
        let index = (offset - 0x08) % 0x14;
        if channel > self.channels || (index != 0 && index != 4 && index != 8 && index != 12) { return None; }
        Some((channel, index))
    }

    fn enabled(&self, channel: u32) -> bool { self.cells.get(self.channel_base(channel)) & 1 != 0 }

    fn isr_mask(&self) -> u32 { (1u32 << (4 * self.channels)) - 1 }

    fn raise_flag(&mut self, channel: u32, bit: u32) {
        let shift = 4 * (channel - 1);
        let isr = self.cells.get(0) | (1 << shift) | (1 << (shift + bit));
        self.cells.set(0, isr & self.isr_mask());
    }

    fn clear_flags(&mut self, value: u32) {
        let mut isr = self.cells.get(0);
        for channel in 1..=self.channels {
            let shift = 4 * (channel - 1);
            let bits = (value >> shift) & 0xF;
            if bits == 0 { continue; }
            if bits & 1 != 0 {
                isr &= !(0xF << shift);
                continue;
            }
            if bits & 2 != 0 { isr &= !(1 << (shift + 1)); }
            if bits & 4 != 0 { isr &= !(1 << (shift + 2)); }
            if bits & 8 != 0 { isr &= !(1 << (shift + 3)); }
            if isr & (0xE << shift) == 0 { isr &= !(1 << shift); }
        }
        self.cells.set(0, isr & self.isr_mask());
    }

    fn want_pend(&self, _channel: u32, ccr: u32, ht: bool, tc: bool, te: bool) -> bool {
        (ht && ccr & (1 << 2) != 0) || (tc && ccr & (1 << 1) != 0) || (te && ccr & (1 << 3) != 0)
    }

    fn finish_en(&mut self, channel: u32, ccr: u32) {
        self.cells.set(self.channel_base(channel), ccr & DMA_CCR_MASK);
    }
}

impl Tim {
    fn modeled(&self, word: u32) -> bool {
        matches!(word, 0x00 | 0x0C | 0x10 | 0x24 | 0x28 | 0x2C)
    }

    fn word_value(&self, word: u32) -> u32 {
        if word >> 2 < 64 {
            self.cells.get(word)
        } else {
            self.extra.get(&word).copied().unwrap_or(0)
        }
    }

    fn set_word(&mut self, word: u32, value: u32) {
        if word >> 2 < 64 {
            self.cells.set(word, value);
        } else {
            self.extra.insert(word, value);
        }
    }

    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let mut stored = self.word_value(word);
        if matches!(word, 0x24 | 0x28 | 0x2C | 0x34 | 0x38 | 0x3C | 0x40) {
            stored &= tim_width_mask(self.bits32);
        }
        Some(extract(stored, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        let old = self.word_value(word);
        let new = insert(old, offset, size, word, value);
        let stored = if self.modeled(word) && word == 0x10 {
            old & new
        } else if self.modeled(word) && word == 0x24 {
            self.acc = 0;
            new
        } else {
            new
        };
        // EGR is write-only and its event bits clear themselves.
        self.set_word(word, if word == 0x14 { 0 } else { stored });
        if (0x34..=0x40).contains(&word) && word & 3 == 0 {
            self.ccr[((word - 0x34) >> 2) as usize] = stored;
        }
        true
    }

    /// EGR.UG: reinitialize the counter and prescaler. The counter clears,
    /// or reloads ARR when counting down in edge-aligned mode. Unless UDIS or
    /// URS is set this is an update event, so UIF sets. Returns the IRQ to
    /// pend when UIE newly sees it.
    fn generate_update(&mut self) -> Option<i32> {
        self.acc = 0;
        let cr1 = self.word_value(0);
        let down = cr1 & (1 << 4) != 0 && (cr1 >> 5) & 3 == 0;
        let cnt = if down { self.word_value(0x2C) & tim_width_mask(self.bits32) } else { 0 };
        self.set_word(0x24, cnt);
        if cr1 & 0b110 != 0 {
            return None;
        }
        let sr = self.word_value(0x10);
        self.set_word(0x10, sr | 1);
        let uie = self.word_value(0x0C) & 1 != 0;
        (self.irq >= 0 && uie && sr & 1 == 0).then_some(self.irq)
    }
}

impl SysTickDev {
    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let value = match word {
            0 => {
                let mut value = self.ctrl;
                if self.countflag { value |= 1 << 16; self.countflag = false; }
                value
            }
            4 => self.load,
            8 => self.val,
            12 => self.calib,
            _ => return None,
        };
        Some(extract(value, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        match word {
            0 => {
                let merged = insert(self.ctrl, offset, size, 0, value);
                self.ctrl = merged & 7;
            }
            4 => {
                let merged = insert(self.load, offset, size, 4, value);
                self.load = merged & 0xFFFFFF;
            }
            8 => {
                self.val = 0;
                self.countflag = false;
            }
            12 => {}
            _ => return false,
        }
        true
    }
}

impl DwtDev {
    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let stored = if word == 0 { self.ctrl } else if word == 4 { self.cyccnt } else { self.cells.get(word) };
        Some(extract(stored, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        if word == 0 {
            let merged = insert(self.ctrl, offset, size, 0, value);
            self.ctrl = merged;
            self.cells.set(0, merged);
            return true;
        }
        if word == 4 {
            let merged = insert(self.cyccnt, offset, size, 4, value);
            self.cyccnt = merged;
            self.cells.set(4, merged);
            return true;
        }
        let old = self.cells.get(word);
        let merged = insert(old, offset, size, word, value);
        self.cells.set(word, merged);
        true
    }
}

impl Exti {
    fn modeled(&self, word: u32) -> bool {
        matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14)
    }

    fn word_value(&self, word: u32) -> u32 {
        if word >> 2 < 64 {
            self.cells.get(word)
        } else {
            self.extra.get(&word).copied().unwrap_or(0)
        }
    }

    fn set_word(&mut self, word: u32, value: u32) {
        if word >> 2 < 64 {
            self.cells.set(word, value);
        } else {
            self.extra.insert(word, value);
        }
    }

    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        Some(extract(self.word_value(word), offset, size, word))
    }

    /// PR clears on a write of 1. SWIER sets those pending bits and sticks.
    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        let old = self.word_value(word);
        let merged = insert(old, offset, size, word, value);
        let stored = if word == 0x14 {
            old & !merged
        } else if word == 0x10 {
            let pending = self.word_value(0x14) | merged;
            self.set_word(0x14, pending);
            old | merged
        } else {
            merged
        };
        self.set_word(word, stored);
        true
    }
}

impl F4Block {
    fn reset(&mut self) {
        match self.kind {
            F4_FLASH => {
                let (cr_off, lock_bit) = flash_lock_bits(self.flash_layout);
                self.cells.insert(cr_off, 1 << lock_bit);
            }
            F4_PWR => {
                // VOS is never zero out of reset on any F4 (scale 1 on F405/407).
                self.cells.insert(0, 1 << 14);
            }
            F4_RTC => {
                self.cells.insert(0x0C, 0x27);
            }
            F4_CRC => {
                self.cells.insert(0, 0xFFFF_FFFF);
            }
            F4_OTG => {
                self.cells.insert(0x10, 0x8000_0000);
            }
            F4_DBGMCU => {
                self.cells.insert(0, self.idcode);
            }
            _ => {}
        }
    }

    fn modeled(&self, word: u32) -> bool {
        match self.kind {
            F4_PWR => matches!(word, 0x00 | 0x04),
            F4_FLASH if self.flash_layout == 2 => {
                matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14)
            }
            F4_FLASH => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10),
            F4_SYSCFG => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C | 0x10 | 0x14 | 0x20),
            F4_IWDG => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C),
            F4_WWDG => matches!(word, 0x00 | 0x04 | 0x08),
            F4_RTC => word == 0x08 || word == 0x0C || (0x50..=0x9C).contains(&word),
            F4_CRC => matches!(word, 0x00 | 0x04 | 0x08),
            F4_DMA => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C) || dma_stream_cr(word),
            F4_OTG => matches!(word, 0x10 | 0x14),
            F4_DBGMCU => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C),
            _ => false,
        }
    }

    fn word_value(&self, word: u32) -> u32 {
        self.cells.get(&word).copied().unwrap_or(0)
    }

    fn read(&self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        let stored = self.word_value(word);
        let shown = if self.modeled(word) {
            self.transform_read(word, stored)
        } else {
            stored
        };
        Some(extract(shown, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else {
            return false;
        };
        let old = self.word_value(word);
        let new = insert(old, offset, size, word, value);
        let stored = if self.modeled(word) {
            self.transform_write(word, old, new)
        } else {
            new
        };
        self.cells.insert(word, stored);
        true
    }

    fn transform_read(&self, word: u32, stored: u32) -> u32 {
        match self.kind {
            F4_PWR if word == 0x04 => {
                let cr = self.word_value(0);
                // The regulator is always ready at whatever scale VOS selects.
                let mut value = stored | (1 << 14);
                if cr & (1 << 16) != 0 {
                    value |= 1 << 16;
                } else {
                    value &= !(1 << 16);
                }
                if cr & (1 << 17) != 0 {
                    value |= 1 << 17;
                } else {
                    value &= !(1 << 17);
                }
                if stored & (1 << 9) != 0 {
                    value |= 1 << 3;
                } else {
                    value &= !(1 << 3);
                }
                value
            }
            F4_FLASH if word == flash_key_off(self.flash_layout) || (self.flash_layout != 2 && word == 0x08) || (self.flash_layout == 2 && (word == 0x04 || word == 0x0C)) => 0,
            F4_FLASH if word == flash_sr_off(self.flash_layout) => {
                stored & !flash_bsy_mask(self.flash_layout)
            }
            F4_SYSCFG if word == 0x20 => follow(stored, &[(0, 8)]),
            F4_IWDG if word == 0x00 || word == 0x0C => 0,
            F4_RTC if word == 0x0C => {
                // ALRAWF, ALRBWF and WUTWF: the alarm or wakeup timer can be
                // configured while it is disabled (ALRAE, ALRBE, WUTE in CR).
                // RSF reads synchronized.
                let cr = self.word_value(0x08);
                let writable = (!(cr >> 8)) & 0x7;
                let mut value = (stored & !0x7) | writable | 0x20;
                if stored & (1 << 7) != 0 {
                    value |= 1 << 6;
                } else {
                    value &= !(1 << 6);
                }
                value
            }
            F4_CRC if word == 0x08 => 0,
            F4_CRC if word == 0x04 => stored & 0xFF,
            F4_OTG if word == 0x10 => (stored & !0x31) | (1 << 31),
            F4_DBGMCU if word == 0 => self.idcode,
            _ => stored,
        }
    }

    fn transform_write(&mut self, word: u32, old: u32, new: u32) -> u32 {
        match self.kind {
            F4_FLASH if word == flash_key_off(self.flash_layout) => {
                const KEY1: u32 = 0x4567_0123;
                const KEY2: u32 = 0xCDEF_89AB;
                let (cr_off, lock_bit) = flash_lock_bits(self.flash_layout);
                if self.key_stage == 0 && new == KEY1 {
                    self.key_stage = 1;
                } else if self.key_stage == 1 && new == KEY2 {
                    let cr = self.word_value(cr_off) & !(1 << lock_bit);
                    self.cells.insert(cr_off, cr);
                    self.key_stage = 0;
                } else {
                    self.key_stage = 0;
                }
                0
            }
            F4_FLASH if word == flash_sr_off(self.flash_layout) => {
                old & !new & !flash_bsy_mask(self.flash_layout)
            }
            F4_FLASH if word == flash_cr_off(self.flash_layout) => {
                let (_, lock_bit) = flash_lock_bits(self.flash_layout);
                let lock = 1 << lock_bit;
                let strt = if self.flash_layout == 1 { 1 << 6 } else { 1 << 16 };
                const PER: u32 = 1 << 1;
                const MER: u32 = 1 << 2;
                if old & lock != 0 {
                    return old;
                }
                if new & lock != 0 {
                    return (new | lock) & !strt;
                }
                if new & strt != 0 {
                    if new & PER != 0 {
                        if self.flash_layout == 0 {
                            let snb = (new >> 3) & 0xF;
                            self.pending_erase = Some(f4_flash_sector(snb));
                        } else if self.flash_layout == 2 {
                            self.pending_erase = l4_page_erase(
                                self.flash_bank_base,
                                self.flash_bank_size,
                                new,
                            );
                        } else {
                            let page = (new >> 3) & 0x7F;
                            self.pending_erase = Some((0x0800_0000 + page * 0x400, 0x400));
                        }
                    } else if new & MER != 0 {
                        self.pending_erase = Some((0x0800_0000, u32::MAX));
                    }
                    if self.pending_erase.is_some() {
                        let sr = flash_sr_off(self.flash_layout);
                        let status = flash_complete_status(self.flash_layout, self.word_value(sr));
                        self.cells.insert(sr, status);
                    }
                    return new & !strt;
                }
                new
            }
            F4_IWDG if word == 0x00 => 0,
            F4_WWDG if word == 0x08 => old & new,
            F4_CRC if word == 0x00 => crc_word(old, new),
            F4_CRC if word == 0x08 => {
                if new & 1 != 0 {
                    self.cells.insert(0, 0xFFFF_FFFF);
                }
                0
            }
            F4_CRC if word == 0x04 => new & 0xFF,
            F4_DMA if word == 0x08 || word == 0x0C => {
                let status = if word == 0x08 { 0 } else { 4 };
                let cleared = self.word_value(status) & !new;
                self.cells.insert(status, cleared);
                0
            }
            F4_DMA if dma_stream_cr(word) => {
                let stream = (word - 0x10) / 0x18;
                if new & 1 != 0 && old & 1 == 0 {
                    self.cells.insert(word + 4, 0);
                    dma_set_tc(self, stream);
                    if new & (1 << 8) == 0 {
                        new & !1
                    } else {
                        new
                    }
                } else {
                    new
                }
            }
            F4_OTG if word == 0x10 => new & !0x31,
            F4_DBGMCU if word == 0 => self.idcode,
            _ => new,
        }
    }
}

/// STM32L4-style 2 KiB page erase. Dual-bank parts (`flash_size > 256 KiB`)
/// honor `FLASH_CR.BKER`; single-bank parts ignore it. Out-of-range pages
/// are dropped so an invalid `PNB` cannot touch memory outside the bank.
fn l4_page_erase(flash_base: u32, flash_size: u32, cr: u32) -> Option<(u32, u32)> {
    if flash_size == 0 {
        return None;
    }
    let pnb = (cr >> 3) & 0xFF;
    let mut addr = flash_base.wrapping_add(pnb.wrapping_mul(0x800));
    if flash_size > 256 * 1024 && (cr >> 11) & 1 != 0 {
        addr = addr.wrapping_add(flash_size / 2);
    }
    let page_end = u64::from(addr).saturating_add(0x800);
    let bank_end = u64::from(flash_base).saturating_add(u64::from(flash_size));
    if u64::from(addr) < u64::from(flash_base) || page_end > bank_end {
        return None;
    }
    Some((addr, 0x800))
}

fn f4_flash_sector(snb: u32) -> (u32, u32) {
    match snb {
        0..=3 => (0x0800_0000 + snb * 0x4000, 0x4000),
        4 => (0x0801_0000, 0x10000),
        5..=11 => (0x0802_0000 + (snb - 5) * 0x20000, 0x20000),
        12..=15 => (0x0810_0000 + (snb - 12) * 0x4000, 0x4000),
        _ => (0x0800_0000, 0),
    }
}

fn dma_stream_cr(word: u32) -> bool {
    if word < 0x10 {
        return false;
    }
    let rel = word - 0x10;
    rel % 0x18 == 0 && rel / 0x18 < 8
}

fn dma_set_tc(dev: &mut F4Block, stream: u32) {
    const TCIF: [u32; 4] = [5, 11, 21, 27];
    if stream > 7 {
        return;
    }
    let group = if stream < 4 { stream } else { stream - 4 };
    let bit = TCIF[group as usize];
    let status = if stream < 4 { 0 } else { 4 };
    let value = dev.word_value(status) | (1 << bit);
    dev.cells.insert(status, value);
}

fn crc_word(crc: u32, word: u32) -> u32 {
    let mut crc = crc ^ word;
    for _ in 0..32 {
        if crc & 0x8000_0000 != 0 {
            crc = (crc << 1) ^ 0x04C1_1DB7;
        } else {
            crc <<= 1;
        }
    }
    crc
}

impl Hsem {
    fn r_word(n: u32) -> u32 {
        n * 4
    }

    fn sem_r(word: u32) -> Option<u32> {
        if word <= 0x7C && word & 3 == 0 { Some(word / 4) } else { None }
    }

    fn sem_rlr(word: u32) -> Option<u32> {
        if (0x80..=0xFC).contains(&word) && word & 3 == 0 {
            Some((word - 0x80) / 4)
        } else {
            None
        }
    }

    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = word_of(offset, size, self.size)?;
        if let Some(n) = Self::sem_rlr(word) {
            let slot = Self::r_word(n);
            let current = self.cells.get(&slot).copied().unwrap_or(0);
            if current & HSEM_LOCK == 0 {
                self.cells.insert(slot, HSEM_CPU1_LOCK);
                return Some(extract(HSEM_CPU1_LOCK, offset, size, word));
            }
            return Some(extract(current, offset, size, word));
        }
        let stored = self.cells.get(&word).copied().unwrap_or(0);
        Some(extract(stored, offset, size, word))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = word_of(offset, size, self.size) else { return false };
        if let Some(n) = Self::sem_r(word) {
            let slot = Self::r_word(n);
            let old = self.cells.get(&slot).copied().unwrap_or(0);
            let written = insert(old, offset, size, word, value);
            if written & HSEM_LOCK != 0 {
                if old & HSEM_LOCK == 0 {
                    self.cells.insert(slot, written & (HSEM_LOCK | HSEM_COREID | HSEM_PROCID));
                }
            } else if old & HSEM_LOCK != 0
                && old & HSEM_COREID == written & HSEM_COREID
                && old & HSEM_PROCID == written & HSEM_PROCID
            {
                self.cells.insert(slot, 0);
            }
            return true;
        }
        let old = self.cells.get(&word).copied().unwrap_or(0);
        self.cells.insert(word, insert(old, offset, size, word, value));
        true
    }
}

impl Sticky {
    fn owns(&self, offset: u32, size: u32) -> Option<u32> {
        word_of(offset, size, self.size)
    }

    fn read(&self, offset: u32, size: u32) -> Option<(u32, bool)> {
        let word = self.owns(offset, size)?;
        let stored = self.cells.get(&word).copied().unwrap_or(0);
        Some((extract(stored, offset, size, word), self.modeled.contains(&word)))
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = self.owns(offset, size) else { return false };
        let old = self.cells.get(&word).copied().unwrap_or(0);
        self.cells.insert(word, insert(old, offset, size, word, value));
        true
    }

    fn accept(&mut self, offset: u32, size: u32, value: u32) {
        if self.write(offset, size, value) {
            if let Some(word) = self.owns(offset, size) {
                self.modeled.insert(word);
            }
        }
    }
}

impl Rng {
    fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = offset & !3;
        let value = match word {
            0x00 => self.cr,
            0x04 => {
                if self.cr & (1 << 2) != 0 {
                    1
                } else {
                    0
                }
            }
            0x08 => {
                // Return deterministic non-zero PRNG output even when CR.RNGEN
                // was not explicitly written (e.g. bootloader-initialized apps).
                self.state ^= self.state << 13;
                self.state ^= self.state >> 17;
                self.state ^= self.state << 5;
                if self.state == 0 {
                    self.state = 0xA5A5_5A5A;
                }
                self.state
            }
            _ => 0,
        };
        let shift = 8 * (offset & 3);
        let mask = if size >= 4 { u32::MAX } else { (1u32 << (8 * size)) - 1 };
        Some((value >> shift) & mask)
    }

    fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        if offset & !3 != 0 || size == 0 {
            return offset < self.size;
        }
        let shift = 8 * (offset & 3);
        let mask = if size >= 4 { u32::MAX } else { (1u32 << (8 * size)) - 1 };
        self.cr = (self.cr & !(mask << shift)) | ((value & mask) << shift);
        true
    }
}

pub fn step_hook_addr() -> u64 {
    on_step as *const () as usize as u64
}

/// Indexes whose hit count changed this execution.
///
/// ``begin_run`` leaves every byte 0 except byte 0, which is 1. Any other
/// non-zero byte was incremented. Same contract as ``jig_collect_dirty``:
/// -1 when ``map`` or ``out`` is null, or when more dirty indexes exist
/// than ``cap``.
pub fn collect_dirty(map: *const u8, size: u32, out: *mut u32, cap: u32) -> i32 {
    if map.is_null() || out.is_null() {
        return -1;
    }
    let map = unsafe { std::slice::from_raw_parts(map, size as usize) };
    let mut count = 0u32;
    for (index, slot) in map.iter().enumerate() {
        if *slot == 0 {
            continue;
        }
        if index == 0 && *slot == 1 {
            continue;
        }
        if count >= cap {
            return -1;
        }
        unsafe { *out.add(count as usize) = index as u32 };
        count += 1;
    }
    count as i32
}

extern "C" fn on_step(_uc: *mut c_void, address: u64, size: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    let eng = user as *mut Engine;
    unsafe { (*eng).on_native_insn(address as u32, size) };
}

extern "C" fn on_block(_uc: *mut c_void, address: u64, size: u32, user: *mut c_void) {
    if user.is_null() { return; }
    let eng = user as *mut Engine;
    if unsafe { (*eng).suppress_block_hook } { return; }
    // A boot instruction limit and a boot observer must pause at the same
    // point. The observer sees the first instruction after its block has been
    // entered, so an instruction limit also enters that block before pausing.
    let saved_limit = unsafe {
        let e = &*eng;
        if e.continuous_blocks
            && e.armed
            && e.native_blocks_only()
            && e.max_instructions != 0
            && e.instructions >= e.max_instructions
        {
            Some(e.max_instructions)
        } else {
            None
        }
    };
    if saved_limit.is_some() {
        unsafe { (*eng).max_instructions = u64::MAX };
    }
    if crate::diag::enabled() && crate::diag::window() {
      unsafe {
        let e=&*eng;
        let regs:Vec<u32>=(0..16).map(|i|e.gpr(i).unwrap_or(0)).collect();
        let sp=regs[13];
        let stack:Vec<u32>=(0..8).map(|i|e.read_u32(sp.wrapping_add(i*4)).unwrap_or(0)).collect();
        crate::diag::push(format!("STATE pc={:#x} regs={:x?} stack={:x?} xpsr={:x?} it={}",address,regs,stack,e.r32(e.reg_xpsr),e.in_it));
      }
    }
    let slow = unsafe { (*eng).consider_block(address as u32, size) };
    if crate::diag::enabled() && crate::diag::window() {
      unsafe {
        let e=&*eng;
        let st=e.systick_index.and_then(|i|match &e.devs[i]{Dev::SysTick(st)=>Some((st.val,st.irq_pending)),_=>None});
        crate::diag::push(format!("BLOCK pc={:#x} size={} n={} systick={:?} acc={} cont={:x?} slow={}",address,size,e.block_n,st,e.cycle_acc,e.block_continuation,slow));
      }
    }
    // A stale shadow asks consider_block to return true so Python can
    // publish and the same block can be retried. The bridge treats every
    // true as the slow path, which publishes and re-enters via the block
    // hook on the next guest block. Stale straight blocks therefore take
    // one Python publish and then stay native.
    if slow {
        unsafe {
            let cb = (*eng).cbs.slow;
            let user = (*eng).cbs.user;
            if cb != 0 {
                let slow_fn: super::SlowFn = std::mem::transmute(cb);
                slow_fn(address, size, user);
            }
        }
    }
    if let Some(limit) = saved_limit {
        unsafe {
            let e = &mut *eng;
            e.max_instructions = limit;
            if e.stepping {
                e.disarm_step();
            }
            e.emu_stop();
        }
    }
}

extern "C" fn on_read(_uc: *mut c_void, _access: i32, address: u64, size: i32, _value: i64, user: *mut c_void) {
    if user.is_null() || size <= 0 { return; }
    let eng = user as *mut Engine;
    let addr = address as u32;
    let size = size as u32;
    let (handled, note) = unsafe {
        let value = (*eng).on_mmio_read(addr, size);
        let note = (*eng).take_uart_note();
        (value, note)
    };
    if let Some(value) = handled {
        unsafe {
            (*eng).trace_rw(false, addr, size, value);
            (*eng).mem_store_value(addr, size, value);
            // The load uses the bytes published above. A TLB flush from inside
            // this hook drops the current translation; with a code hook also
            // installed, regenerating the following conditional branch never
            // finishes. The store updates the softmmu entry the helper reloads.
        }
        if let Some(index) = note {
            unsafe { (*eng).call_uart(index) };
        }
        return;
    }
    unsafe {
        let cb = (*eng).cbs.mmio;
        let user = (*eng).cbs.user;
        if cb != 0 {
            let mmio: super::MimoFn = std::mem::transmute(cb);
            mmio(addr, size, 0, 0, user);
        }
    }
}

extern "C" fn on_write(_uc: *mut c_void, _access: i32, address: u64, size: i32, value: i64, user: *mut c_void) {
    if user.is_null() || size <= 0 { return; }
    let eng = user as *mut Engine;
    let addr = address as u32;
    let size = size as u32;
    let value = (value as u32) & mask(size);
    let effect = unsafe { (*eng).on_mmio_write(addr, size, value) };
    match effect {
        Effect::Done | Effect::Dma { .. } => unsafe { (*eng).trace_rw(true, addr, size, value) },
        Effect::Uart(index) => {
            unsafe {
                (*eng).trace_rw(true, addr, size, value);
                (*eng).call_uart(index);
            }
        }
        Effect::Fallback => unsafe {
            let cb = (*eng).cbs.mmio;
            let user = (*eng).cbs.user;
            if cb != 0 {
                let mmio: super::MimoFn = std::mem::transmute(cb);
                mmio(addr, size, value, 1, user);
            }
        },
    }
}

extern "C" fn on_ram(_uc: *mut c_void, _access: i32, address: u64, size: i32, _value: i64, user: *mut c_void) {
    if user.is_null() || size <= 0 { return; }
    let eng = user as *mut Engine;
    unsafe { (*eng).mark_dirty(address as u32, size as u32) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::raw::c_void;

    fn usart(rx: &[u8], tx: &[u8]) -> Engine {
        let mut eng = Engine::new();
        let info = JigUsartInfo {
            base: 0x4001_3800,
            size: 0x400,
            data_off: 4,
            status_off: 0,
            tx_empty: 0x80,
            tx_complete: 0x40,
            rx_ready: 0x20,
            rx_irq: 37,
            rx_level: 1,
            cr1_off: 0x0C,
            txeie: 0x80,
            tcie: 0x40,
            tx_irq: 37,
            tx_model: 0,
            paced: 0,
            linked: 0,
        };
        let index = eng.add_usart(&info);
        if let Dev::Usart(uart) = &mut eng.devs[index] {
            uart.rx.extend_from_slice(rx);
            uart.tx.extend_from_slice(tx);
        }
        eng.set_idle(index as i32, 4, tx.len() as u32, 0);
        eng
    }

    #[test]
    fn kinetis_uart_idle_waits_out_a_quiet_transmitter() {
        let mut eng = Engine::new();
        let index = eng.add_usart(&JigUsartInfo {
            base: 0x4006_A000,
            size: 0x1000,
            data_off: 7,
            status_off: 4,
            tx_empty: 0x80,
            tx_complete: 0x40,
            rx_ready: 0x20,
            rx_irq: 31,
            rx_level: 1,
            cr1_off: 0,
            txeie: 0x8000_0000,
            tcie: 0x4000_0000,
            tx_irq: 31,
            tx_model: 1,
            paced: 0,
            linked: 0,
        });
        assert!(eng.tune_usart_rx(index, 0x0400_0000, 0x2000_0000, true));
        assert!(eng.load_usart(
            index as u32,
            &JigUsartState {
                tx_dropped: 0,
                armed: 0,
                phase: 0,
                txe: 1,
                tc: 1,
                txe_line: 0,
                tc_line: 0,
                quiet: 1,
                nctrl: 1,
                rx_flags: 0,
            },
            &[JigCell { off: 0, val: 0 }],
            &[],
            &[],
        ));
        assert!(eng.guest_write(0x4006_A003, 1, 0x2C));
        assert_eq!(eng.usart_rx_active(index as u32), (true, true, 0));
        assert_eq!(eng.on_mmio_read(0x4006_A004, 1), Some(0xC0));
        assert!(eng.usart_rx_active(index as u32).2 >= 1);
        assert!(matches!(
            eng.on_mmio_write(0x4006_A007, 1, 0x4B),
            Effect::Done | Effect::Uart(_)
        ));
        let mut tx = [0u8; 1];
        assert_eq!(eng.copy_bytes(index as u32, true, tx.as_mut_ptr(), 1), 1);
        assert_eq!(tx[0], 0x4B);
        eng.set_idle(index as i32, 4, 0, 0);
        assert_eq!(eng.idle_take(1), 1);
        assert!(!eng.idle_halted);
        assert_eq!(eng.idle_take(4), 4);
        assert!(eng.idle_halted);
        eng.set_idle(index as i32, 4, 1, 0);
        assert!(eng.load_usart(
            index as u32,
            &JigUsartState {
                tx_dropped: 0,
                armed: 0,
                phase: 0,
                txe: 1,
                tc: 1,
                txe_line: 0,
                tc_line: 0,
                quiet: 1,
                nctrl: 1,
                rx_flags: 0,
            },
            &[JigCell { off: 0, val: 0x2C00_0000 }],
            &[0x4B],
            &[0x41],
        ));
        assert_eq!(eng.on_mmio_read(0x4006_A004, 1).unwrap() & 0x20, 0x20);
        assert_eq!(eng.idle_take(8), 8);
        assert!(!eng.idle_halted);
        assert_eq!(eng.on_mmio_read(0x4006_A007, 1), Some(0x41));
    }

    #[test]
    fn bus_idle_waits_until_the_feed_drains_then_halts() {
        let mut eng = bus_engine();
        assert!(eng.arm_bus_feed(0, &[0x11, 0x22], 0x5A, None));
        eng.set_idle(0, 4, 0, 0);
        eng.set_idle_check_edges(true);
        assert_eq!(eng.idle_take(8), 8);
        assert!(!eng.idle_halted);
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x01), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x11));
        assert_eq!(eng.idle_take(8), 8);
        assert!(!eng.idle_halted);
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x02), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x22));
        // Cursor change consumes one instruction, matching the UART TX path.
        assert_eq!(eng.idle_take(1), 1);
        assert_eq!(eng.idle_quiet, 0);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        assert!(!eng.idle_halted);
        assert_eq!(eng.idle_take(3), 1);
        assert!(eng.idle_halted);
    }

    #[test]
    fn bus_idle_resets_quiet_when_coverage_grows() {
        let mut eng = bus_engine();
        let mut map = [0u8; 256];
        eng.set_coverage(map.as_mut_ptr() as u64, 255, 0);
        assert!(eng.arm_bus_feed(1, &[0xA1], 0xFF, Some(0x50)));
        eng.set_idle(1, 4, 0, 0);
        eng.set_idle_check_edges(true);
        assert_eq!(eng.idle_take(8), 8);
        assert!(!eng.idle_halted);
        assert_eq!(i2c_master_read(&mut eng, 0x2000, 0x50), 0xA1);
        assert_eq!(eng.idle_take(1), 1);
        assert_eq!(eng.idle_quiet, 0);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 0);
        assert!(!eng.idle_halted);
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 0);
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        assert!(!eng.idle_halted);
        assert_eq!(eng.idle_take(5), 1);
        assert!(eng.idle_halted);
    }

    #[test]
    fn svc_nop_records_only_the_listed_immediates() {
        let mut eng = Engine::new();
        eng.set_svc_nop(&[63, 1]);
        assert!(eng.svc_nopped(63));
        assert!(eng.svc_nopped(1));
        assert!(!eng.svc_nopped(2));
        assert!(!eng.svc_nopped(0));
    }

    #[test]
    fn idle_check_edges_resets_quiet_until_edges_stop_growing() {
        let mut eng = usart(&[], &[]);
        let mut map = [0u8; 256];
        eng.set_coverage(map.as_mut_ptr() as u64, 255, 0);
        eng.set_idle_check_edges(true);
        // First 3 instructions are quiet (under limit 4).
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        assert!(!eng.idle_halted);
        // Retiring a brand-new PC hits a new edge slot and resets quiet.
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 0);
        assert!(!eng.idle_halted);
        // Second hit establishes the self-loop edge (pc -> pc), resetting quiet once more.
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 0);
        // Repeating the same self-loop hits no new edge slot, so quiet reaches 4 and halts.
        eng.note_retired(0x0800_0100);
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        assert!(!eng.idle_halted);
        assert_eq!(eng.idle_take(5), 1);
        assert!(eng.idle_halted);
    }

    #[test]
    fn usb_idle_view_tracks_idle_halt() {
        let mut eng = Engine::new();
        let dev_idx = eng.add_usb(0x5000_0000, 0x40000, 67, 0).expect("usb");
        assert_eq!(eng.usb_dev_index(0), Some(dev_idx));
        assert_eq!(eng.usb_cdc_idle_view(0), Some((0, true)));
        eng.set_idle(dev_idx as i32, 4, 0, 0);
        assert_eq!(eng.idle_take(3), 3);
        assert!(!eng.idle_halted);
        assert_eq!(eng.idle_take(3), 1);
        assert!(eng.idle_halted);
    }

    #[test]
    fn idle_span_matches_the_quiet_hook() {
        let mut eng = usart(&[1, 2], &[]);
        assert_eq!(eng.idle_take(10), 10);
        assert_eq!(eng.idle_quiet, 0);
        assert!(!eng.idle_halted);
        if let Dev::Usart(uart) = &mut eng.devs[eng.idle_uart.unwrap()] {
            uart.rx.clear();
        }
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_quiet, 3);
        assert_eq!(eng.idle_take(4), 1);
        assert!(eng.idle_halted);
        assert_eq!(eng.idle_quiet, 4);
    }

    #[test]
    fn idle_span_resets_on_tx_then_counts_the_rest() {
        let mut eng = usart(&[], &[9]);
        eng.idle_quiet = 2;
        if let Dev::Usart(uart) = &mut eng.devs[eng.idle_uart.unwrap()] {
            uart.tx.push(8);
        }
        assert_eq!(eng.idle_take(3), 3);
        assert_eq!(eng.idle_tx_len, 2);
        assert_eq!(eng.idle_quiet, 2);
        assert!(!eng.idle_halted);
    }

    #[test]
    fn thumb2_pc_pop_is_a_return_candidate() {
        // pop.w {r4, pc} and ldmia.w r0!, {r4, pc}
        assert!(is_return_candidate(0xE8BD, true, 0x8010));
        assert!(is_return_candidate(0xE8B0, true, 0x8010));
        // ldmia r0, {r4} does not load PC.
        assert!(!is_return_candidate(0xE890, true, 0x0010));
        assert!(is_return_candidate(0xBD00, false, 0));
        assert!(sensitive(0xE8BD, true, 0x8010));
        assert!(!sensitive(0xE890, true, 0x0010));
    }

    #[test]
    fn basic_exc_return_values_are_accepted() {
        for value in [0xFFFFFFF1u32, 0xFFFFFFF9, 0xFFFFFFFD] {
            assert!(looks_like_exc_return(value));
            assert!(exc_return_error(value, false).is_none());
        }
        let extended = exc_return_error(0xFFFFFFE9, false).unwrap();
        assert!(extended.contains("extended floating-point"));
    }

    fn gpio_bitband() -> Engine {
        let mut eng = Engine::new();
        let info = JigGpioInfo {
            base: 0x4001_0800,
            size: 0x400,
            kind: 0,
            level_set: 0,
            level_bits: 0,
        };
        eng.add_gpio(&info);
        assert!(eng.add_bitband(0x4200_0000, 0x0200_0000, 0x4000_0000));
        eng
    }

    fn odr_alias(bit: u32) -> u32 {
        let byte = 0x4001_080Cu32;
        let offset = byte - 0x4000_0000;
        0x4200_0000 + offset * 32 + bit * 4
    }

    #[test]
    fn bitband_sets_and_clears_one_gpio_odr_bit() {
        let mut eng = gpio_bitband();
        if let Dev::Gpio(gpio) = &mut eng.devs[0] {
            gpio.cells.set(0x0C, 0x00F0);
        }
        let alias = odr_alias(0);
        assert_eq!(eng.on_mmio_read(alias, 4), Some(0));
        assert!(matches!(eng.on_mmio_write(alias, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_080C, 4), Some(0x00F1));
        assert_eq!(eng.on_mmio_read(alias, 4), Some(1));
        assert!(matches!(eng.on_mmio_write(odr_alias(4), 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_080C, 4), Some(0x00E1));
        assert_eq!(eng.on_mmio_read(odr_alias(4), 2), Some(0));
        assert_eq!(eng.on_mmio_read(odr_alias(0), 1), Some(1));
    }

    #[test]
    fn bitband_of_an_unmodeled_target_falls_back() {
        let mut eng = gpio_bitband();
        // Byte 0 of the peripheral region is not a claimed device.
        let alias = 0x4200_0000u32;
        assert!(matches!(eng.on_mmio_write(alias, 4, 1), Effect::Fallback));
        assert!(eng.on_mmio_read(alias, 4).is_none());
    }

    #[test]
    fn bitband_rejects_a_window_that_overlaps_its_target() {
        let mut eng = Engine::new();
        assert!(!eng.add_bitband(0x4200_0000, 32, 0x4200_0000));
        assert!(!eng.add_bitband(0x4200_0000, 31, 0x4000_0000));
        assert!(eng.add_bitband(0x4200_0000, 32, 0x4000_0000));
    }

    #[test]
    fn collect_dirty_skips_zeros_and_the_virgin_byte() {
        let mut map = [0u8; 8];
        map[0] = 1;
        map[3] = 2;
        map[7] = 255;
        let mut out = [0u32; 4];
        let count = collect_dirty(map.as_ptr(), map.len() as u32, out.as_mut_ptr(), 4);
        assert_eq!(count, 2);
        assert_eq!(&out[..2], &[3, 7]);
        map[0] = 4;
        let count = collect_dirty(map.as_ptr(), map.len() as u32, out.as_mut_ptr(), 4);
        assert_eq!(count, 3);
        assert_eq!(&out[..3], &[0, 3, 7]);
        assert_eq!(collect_dirty(map.as_ptr(), map.len() as u32, out.as_mut_ptr(), 1), -1);
        assert_eq!(collect_dirty(std::ptr::null(), 8, out.as_mut_ptr(), 4), -1);
    }

    /// ldr r0, [r1]; ands r0, r2; beq .-8. r2 is 1, so the eighth read sets bit 0.
    static POLL_LOOP: [u8; 6] = [0x08, 0x68, 0x10, 0x40, 0xFC, 0xD0];

    extern "C" fn poll_mem_read(_uc: *mut c_void, addr: u64, buf: *mut c_void, size: usize) -> u32 {
        if addr < 0x1000 || addr + size as u64 > 0x1000 + POLL_LOOP.len() as u64 {
            return 1;
        }
        let off = (addr - 0x1000) as usize;
        unsafe { std::ptr::copy_nonoverlapping(POLL_LOOP.as_ptr().add(off), buf as *mut u8, size) };
        0
    }

    extern "C" fn poll_reg_read(_uc: *mut c_void, reg: i32, out: *mut u64) -> u32 {
        if out.is_null() {
            return 1;
        }
        // PC is 11 in this test's bind. R0 is 66, so r2 is 68 and holds 1.
        let value = if reg == 11 { 0x1000 } else if reg == 68 { 1 } else { 0 };
        unsafe { *out = value };
        0
    }

    fn polled_sticky() -> Engine {
        let mut eng = Engine::new();
        eng.add_sticky(0x4000_7400, 0x400).unwrap();
        eng.add_sticky(0x4002_2000, 0x400).unwrap();
        eng.mem_read = poll_mem_read as usize as u64;
        eng.reg_read = poll_reg_read as usize as u64;
        eng.reg_pc = 11;
        eng.reg_r0 = 66;
        eng.uc = 1;
        eng
    }

    #[test]
    fn sticky_window_reads_back_partial_stores() {
        let mut eng = polled_sticky();
        assert!(matches!(eng.on_mmio_write(0x4000_7400, 4, 0x1122_3344), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(0x1122_3344));
        assert!(matches!(eng.on_mmio_write(0x4000_7401, 1, 0xAB), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(0x1122_AB44));
        assert_eq!(eng.on_mmio_read(0x4000_7404, 2), Some(0));
        assert!(matches!(eng.on_mmio_write(0x4002_2000, 4, 5), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_2000, 4), Some(5));
        assert_eq!(eng.on_mmio_read(0x4002_200C, 4), Some(0));
        // Past the window, and a store that straddles two words, stay unclaimed.
        assert!(eng.on_mmio_read(0x4000_7800, 4).is_none());
        assert!(matches!(eng.on_mmio_write(0x4000_7403, 2, 0xFFFF), Effect::Fallback));
    }

    #[test]
    fn sticky_poll_sets_a_ready_bit_then_a_write_keeps_it_modeled() {
        let mut eng = polled_sticky();
        for n in 1..8 {
            assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(0), "read {n}");
        }
        assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(1));
        assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(1));
        assert!(matches!(eng.on_mmio_write(0x4000_7400, 4, 0), Effect::Done));
        for _ in 0..8 {
            assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(0));
        }
        // The flash status word is a separate poll from DAC.CR.
        for _ in 0..7 {
            assert_eq!(eng.on_mmio_read(0x4002_200C, 4), Some(0));
        }
        assert_eq!(eng.on_mmio_read(0x4002_200C, 4), Some(1));
        assert_eq!(eng.on_mmio_read(0x4002_2000, 4), Some(0));
    }

    #[test]
    fn bitband_of_a_sticky_window_falls_back() {
        let mut eng = polled_sticky();
        assert!(eng.add_bitband(0x4200_0000, 0x0200_0000, 0x4000_0000));
        let alias = 0x4200_0000 + (0x7400 * 32);
        assert!(eng.on_mmio_read(alias, 4).is_none());
        assert!(matches!(eng.on_mmio_write(alias, 4, 1), Effect::Fallback));
        assert_eq!(eng.on_mmio_read(0x4000_7400, 4), Some(0));
    }

    #[test]
    fn f4_boot_blocks_match_the_python_handshakes() {
        let mut eng = Engine::new();
        let pwr = eng.add_f4(F4_PWR, 0x4000_7000, 0x400, 0).unwrap();
        assert_eq!(pwr, 0);
        // Out of reset VOS selects scale 1 and the regulator is ready, and it
        // stays ready at the lowest scale too.
        assert_eq!(eng.on_mmio_read(0x4000_7000, 4).unwrap(), 1 << 14);
        assert_ne!(eng.on_mmio_read(0x4000_7004, 4).unwrap() & (1 << 14), 0);
        assert!(matches!(eng.on_mmio_write(0x4000_7000, 4, 0), Effect::Done));
        assert_ne!(eng.on_mmio_read(0x4000_7004, 4).unwrap() & (1 << 14), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4000_7000, 4, 3 << 14),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4000_7004, 4).unwrap() & (1 << 14), 0);
        assert_eq!(
            eng.on_mmio_read(0x4000_7004, 4).unwrap() & (1 << 14),
            1 << 14
        );

        let flash = eng.add_f4(F4_FLASH, 0x4002_3C00, 0x400, 0).unwrap();
        assert_eq!(
            eng.on_mmio_read(0x4002_3C10, 4).unwrap() & (1 << 31),
            1 << 31
        );
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C00, 4, 5 | (1 << 8)),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3C00, 4).unwrap() & 0xF, 5);
        assert_eq!(eng.on_mmio_read(0x4002_3C0C, 4).unwrap() & (1 << 16), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C04, 4, 0x4567_0123),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4002_3C10, 4).unwrap() & (1 << 31), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C04, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3C10, 4).unwrap() & (1 << 31), 0);
        assert_eq!(eng.on_mmio_read(0x4002_3C04, 4).unwrap(), 0);
        // PWR_CSR reflects ODRDY, ODSWRDY, and BRR when enabled.
        assert!(matches!(
            eng.on_mmio_write(0x4000_7000, 4, (3 << 14) | (1 << 16) | (1 << 17)),
            Effect::Done
        ));
        let csr = eng.on_mmio_read(0x4000_7004, 4).unwrap();
        assert_ne!(csr & (1 << 16), 0);
        assert_ne!(csr & (1 << 17), 0);
        assert_eq!(csr & (1 << 3), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4000_7004, 4, 1 << 9),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4000_7004, 4).unwrap() & (1 << 3), 0);

        // Unlocked FLASH_CR accepts PG and sector erase, and re-locking blocks PG.
        assert!(!eng.flash_programming_active());
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C10, 4, 1),
            Effect::Done
        ));
        assert!(eng.flash_programming_active());
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C10, 4, (1 << 1) | (1 << 3) | (1 << 16)),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3C10, 4).unwrap() & (1 << 16), 0);
        assert!(!eng.flash_programming_active());
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C10, 4, 1 << 31),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4002_3C10, 4).unwrap() & (1 << 31), 0);
        // Locked FLASH_CR ignores PG writes.
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C10, 4, 1),
            Effect::Done
        ));
        assert!(!eng.flash_programming_active());
        let _ = flash;

        eng.add_f4(F4_SYSCFG, 0x4001_3800, 0x400, 0).unwrap();
        assert!(matches!(eng.on_mmio_write(0x4001_3820, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_3820, 4).unwrap() & (1 << 8), 1 << 8);

        eng.add_f4(F4_IWDG, 0x4000_3000, 0x400, 0).unwrap();
        assert!(matches!(
            eng.on_mmio_write(0x4000_3000, 4, 0x5555),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4000_3000, 4).unwrap(), 0);
        assert_eq!(eng.on_mmio_read(0x4000_300C, 4).unwrap(), 0);

        eng.add_f4(F4_WWDG, 0x4000_2C00, 0x400, 0).unwrap();
        assert!(matches!(
            eng.on_mmio_write(0x4000_2C08, 4, 0x3),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4000_2C08, 4).unwrap(), 0);

        eng.add_f4(F4_RTC, 0x4000_2800, 0x400, 0).unwrap();
        assert_eq!(eng.on_mmio_read(0x4000_280C, 4).unwrap() & 0x27, 0x27);
        assert!(matches!(
            eng.on_mmio_write(0x4000_280C, 4, 1 << 7),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4000_280C, 4).unwrap() & (1 << 6), 0);

        eng.add_f4(F4_CRC, 0x4002_3000, 0x400, 0).unwrap();
        assert_eq!(eng.on_mmio_read(0x4002_3000, 4).unwrap(), 0xFFFF_FFFF);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3000, 4, 0x1234_5678),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3000, 4).unwrap(), 0xDF8A_8A2B);
        assert!(matches!(eng.on_mmio_write(0x4002_3008, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_3000, 4).unwrap(), 0xFFFF_FFFF);
        assert_eq!(eng.on_mmio_read(0x4002_3008, 4).unwrap(), 0);

        eng.add_f4(F4_DMA, 0x4002_6000, 0x400, 0).unwrap();
        assert!(matches!(eng.on_mmio_write(0x4002_6010, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_6010, 4).unwrap() & 1, 0);
        assert_ne!(eng.on_mmio_read(0x4002_6000, 4).unwrap() & (1 << 5), 0);

        eng.add_f4(F4_OTG, 0x5000_0000, 0x4000, 0).unwrap();
        assert_ne!(eng.on_mmio_read(0x5000_0010, 4).unwrap() & (1 << 31), 0);
        assert!(matches!(eng.on_mmio_write(0x5000_0010, 4, 1), Effect::Done));
        let grst = eng.on_mmio_read(0x5000_0010, 4).unwrap();
        assert_eq!(grst & 1, 0);
        assert_ne!(grst & (1 << 31), 0);

        eng.add_f4(F4_DBGMCU, 0xE004_2000, 0x400, 0x1007_6413)
            .unwrap();
        assert_eq!(eng.on_mmio_read(0xE004_2000, 4).unwrap(), 0x1007_6413);
        assert!(matches!(eng.on_mmio_write(0xE004_2000, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(0xE004_2000, 4).unwrap(), 0x1007_6413);
    }

    #[test]
    fn f4_rcc_reaches_168_mhz_and_bitband_lsi() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_3800,
            size: 0x400,
            kind: 1,
            hse: 8_000_000,
            hsi: 16_000_000,
        });
        eng.set_cells(
            0,
            &[
                JigCell { off: 0, val: 0x83 },
                JigCell {
                    off: 4,
                    val: 0x2400_3010,
                },
            ],
        );
        assert_eq!(eng.sysclk(), 16_000_000);
        let cr = eng.on_mmio_read(0x4002_3800, 4).unwrap();
        assert!(matches!(
            eng.on_mmio_write(0x4002_3800, 4, cr | (1 << 16)),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4002_3800, 4).unwrap() & (1 << 17), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3804, 4, 8 | (336 << 6) | (1 << 22) | (7 << 24)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x4002_3800, 4).unwrap();
        assert!(matches!(
            eng.on_mmio_write(0x4002_3800, 4, cr | (1 << 24)),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x4002_3800, 4).unwrap() & (1 << 25), 0);
        assert!(matches!(eng.on_mmio_write(0x4002_3808, 4, 2), Effect::Done));
        let cfgr = eng.on_mmio_read(0x4002_3808, 4).unwrap();
        assert_eq!((cfgr >> 2) & 3, 2);
        assert_eq!(eng.sysclk(), 168_000_000);
        assert!(eng.add_bitband(0x4200_0000, 0x0200_0000, 0x4000_0000));
        assert!(matches!(eng.on_mmio_write(0x4247_0E80, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_3874, 4).unwrap() & 3, 3);
    }

    #[test]
    fn rcc_keeps_ready_bits_and_unmodeled_words() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_1000,
            size: 0x400,
            kind: 0,
            hse: 8_000_000,
            hsi: 8_000_000,
        });
        assert!(matches!(eng.on_mmio_write(0x4002_1000, 4, 1 << 24), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_1000, 4), Some((1 << 24) | (1 << 25)));
        assert!(matches!(eng.on_mmio_write(0x4002_1018, 4, 0x41), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_1018, 4), Some(0x41));
        assert!(matches!(eng.on_mmio_write(0x4002_1018, 1, 0x80), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_1018, 4), Some(0x80));
        // Past the 64-word cell file. Still inside the RCC window.
        assert!(matches!(eng.on_mmio_write(0x4002_112C, 4, 0x55), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_112C, 4), Some(0x55));
        assert!(eng.on_mmio_read(0x4002_1400, 4).is_none());
    }

    #[test]
    fn rcc_unmodeled_poll_matches_the_sticky_satisfier() {
        let mut eng = polled_sticky();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_1000,
            size: 0x400,
            kind: 0,
            hse: 8_000_000,
            hsi: 8_000_000,
        });
        for _ in 0..7 {
            assert_eq!(eng.on_mmio_read(0x4002_101C, 4), Some(0));
        }
        assert_eq!(eng.on_mmio_read(0x4002_101C, 4), Some(1));
        assert!(matches!(eng.on_mmio_write(0x4002_101C, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_101C, 4), Some(0));
    }

    #[test]
    fn exti_software_event_sets_pending_and_pr_clears() {
        let mut eng = Engine::new();
        assert!(eng.add_exti(0x4001_0400, 0x400).is_some());
        assert!(matches!(eng.on_mmio_write(0x4001_0400, 4, 0x5), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_0400, 4), Some(0x5));
        assert!(matches!(eng.on_mmio_write(0x4001_0410, 4, 0x1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_0410, 4), Some(0x1));
        assert_eq!(eng.on_mmio_read(0x4001_0414, 4), Some(0x1));
        assert!(matches!(eng.on_mmio_write(0x4001_0414, 4, 0x1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_0414, 4), Some(0));
        assert_eq!(eng.on_mmio_read(0x4001_0410, 4), Some(0x1));
        assert!(matches!(eng.on_mmio_write(0x4001_0420, 4, 0x9), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4001_0420, 4), Some(0x9));
    }

    #[test]
    fn irq_before_pends_once_after_post_config() {
        let mut eng = Engine::new();
        eng.irq_load(&[], &[], &[], 1, 8, 32);
        eng.ext_enabled[0] = 1;
        eng.instructions = 0;
        eng.irq_before(0x2000);
        assert_eq!(eng.ext_pending[0], 0);
        eng.instructions = 32;
        eng.irq_before(0x2000);
        assert_eq!(eng.ext_pending[0], 1);
        assert_eq!(eng.irq.event_count(), 1);
        eng.irq_before(0x2002);
        assert_eq!(eng.irq.event_count(), 1);
        assert_eq!(eng.ext_pending_count, 1);
    }

    fn f1_usart(base: u32) -> Engine {
        let mut eng = Engine::new();
        let info = JigUsartInfo {
            base,
            size: 0x400,
            data_off: 4,
            status_off: 0,
            tx_empty: 0x80,
            tx_complete: 0x40,
            rx_ready: 0x20,
            rx_irq: 37,
            rx_level: 1,
            cr1_off: 0x0C,
            txeie: 0x80,
            tcie: 0x40,
            tx_irq: 37,
            tx_model: 1,
            paced: 0,
            linked: 0,
        };
        let index = eng.add_usart(&info);
        let controls = [0x08u32, 0x10, 0x14, 0x18, 0x0C]
            .into_iter()
            .map(|off| JigCell { off, val: 0 })
            .collect::<Vec<_>>();
        let state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 1,
            tc: 1,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: controls.len() as u32,
            rx_flags: 0,
        };
        assert!(eng.load_usart(index as u32, &state, &controls, &[], &[]));
        eng
    }

    fn usart_with_rx(mut eng: Engine, rx: &[u8], cr1_off: u32, cr1: u32) -> Engine {
        let mut state = JigUsartState::default();
        assert!(eng.store_usart(0, &mut state));
        let nctrl = eng.usart_ctrls(0, std::ptr::null_mut(), 0).max(0) as usize;
        let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
        eng.usart_ctrls(0, ctrl.as_mut_ptr(), nctrl as u32);
        for cell in &mut ctrl {
            if cell.off == cr1_off {
                cell.val = cr1;
            }
        }
        assert!(eng.load_usart(0, &state, &ctrl, &[], rx));
        eng
    }

    #[test]
    fn usart_idle_sets_when_rx_drains_and_clears_like_hardware() {
        let base = 0x4001_3800u32;
        // v1: UE|RE|IDLEIE|RXNEIE.
        let mut eng = usart_with_rx(f1_usart(base), b"ab", 0x0C, (1 << 13) | (1 << 2) | (1 << 4) | (1 << 5));
        assert_eq!(eng.on_mmio_read(base, 4).unwrap() & (1 << 4), 0, "no IDLE before the burst ends");
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(b'a' as u32));
        assert_eq!(eng.on_mmio_read(base, 4).unwrap() & (1 << 4), 0, "bytes still waiting");
        eng.ext_pending[37] = 0;
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(b'b' as u32));
        assert_eq!(eng.ext_pending[37], 1, "IDLEIE raises the USART interrupt");

        // A snapshot keeps IDLE and the armed clear.
        let mut state = JigUsartState::default();
        assert!(eng.store_usart(0, &mut state));
        assert_eq!(state.rx_flags & 0b110, 0b010);
        let sr = eng.on_mmio_read(base, 4).unwrap();
        assert_ne!(sr & (1 << 4), 0, "IDLE after the line goes quiet");
        assert!(eng.store_usart(0, &mut state));
        assert_eq!(state.rx_flags & 0b110, 0b110, "status read arms the clear");
        let nctrl = eng.usart_ctrls(0, std::ptr::null_mut(), 0).max(0) as usize;
        let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
        eng.usart_ctrls(0, ctrl.as_mut_ptr(), nctrl as u32);
        let mut restored = f1_usart(base);
        assert!(restored.load_usart(0, &state, &ctrl, &[], &[]));
        assert_ne!(restored.on_mmio_read(base, 4).unwrap() & (1 << 4), 0, "restore keeps IDLE");
        restored.on_mmio_read(base + 4, 4);
        assert_eq!(restored.on_mmio_read(base, 4).unwrap() & (1 << 4), 0, "SR then DR clears IDLE");

        // v2: IDLE stays until ICR.IDLECF, and RTOF survives a snapshot.
        let v2 = 0x4000_4C00u32;
        let mut eng = v2_usart(v2);
        assert!(eng.tune_usart_rx_data(0, 0x24));
        let mut eng = usart_with_rx(eng, b"z", 0, 0x5);
        eng.on_mmio_read(v2 + 0x24, 4);
        assert_ne!(eng.on_mmio_read(v2 + 0x1C, 4).unwrap() & (1 << 4), 0);
        eng.on_mmio_read(v2 + 0x24, 4);
        assert_ne!(eng.on_mmio_read(v2 + 0x1C, 4).unwrap() & (1 << 4), 0, "v2 data reads do not clear IDLE");
        eng.on_mmio_write(v2 + 0x20, 4, 1 << 4);
        assert_eq!(eng.on_mmio_read(v2 + 0x1C, 4).unwrap() & (1 << 4), 0, "IDLECF clears IDLE");
        let mut state = JigUsartState::default();
        assert!(eng.store_usart(0, &mut state));
        state.rx_flags = 1;
        let nctrl = eng.usart_ctrls(0, std::ptr::null_mut(), 0).max(0) as usize;
        let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
        eng.usart_ctrls(0, ctrl.as_mut_ptr(), nctrl as u32);
        assert!(eng.load_usart(0, &state, &ctrl, &[], &[]));
        assert_ne!(eng.on_mmio_read(v2 + 0x1C, 4).unwrap() & (1 << 11), 0, "restore keeps RTOF");
    }

    fn v2_usart(base: u32) -> Engine {
        let mut eng = Engine::new();
        let info = JigUsartInfo {
            base,
            size: 0x400,
            data_off: 0x28,
            status_off: 0x1C,
            tx_empty: 0x80,
            tx_complete: 0x40,
            rx_ready: 0x20,
            rx_irq: 52,
            rx_level: 1,
            cr1_off: 0,
            txeie: 0x80,
            tcie: 0x40,
            tx_irq: 52,
            tx_model: 1,
            paced: 0,
            linked: 0,
        };
        let index = eng.add_usart(&info);
        let controls = [0x00u32, 0x04, 0x08, 0x0C]
            .into_iter()
            .map(|off| JigCell { off, val: 0 })
            .collect::<Vec<_>>();
        let state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 1,
            tc: 1,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: controls.len() as u32,
            rx_flags: 0,
        };
        assert!(eng.load_usart(index as u32, &state, &controls, &[], &[]));
        eng
    }

    fn sercom_usart(base: u32, irq: i32) -> Engine {
        let mut eng = Engine::new();
        let info = JigUsartInfo {
            base,
            size: 0x400,
            data_off: 0x28,
            status_off: 0x18,
            tx_empty: 0x01,
            tx_complete: 0x02,
            rx_ready: 0x04,
            rx_irq: irq,
            rx_level: 1,
            cr1_off: 0x14,
            txeie: 0x01,
            tcie: 0x02,
            tx_irq: irq,
            tx_model: 1,
            paced: 0,
            linked: 0,
        };
        let index = eng.add_usart(&info);
        let controls = [0x00u32, 0x04, 0x0C, 0x14]
            .into_iter()
            .map(|off| JigCell { off, val: 0 })
            .collect::<Vec<_>>();
        let state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 1,
            tc: 1,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: controls.len() as u32,
            rx_flags: 0,
        };
        assert!(eng.load_usart(index as u32, &state, &controls, &[], &[]));
        assert!(eng.set_usart_sercom(index));
        eng
    }

    #[test]
    fn sercom_usart_swrst_syncbusy_inten_intflag_data_and_irq() {
        let base = 0x4200_0800u32;
        let mut eng = sercom_usart(base, 9);

        assert!(matches!(eng.on_mmio_write(base, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(base, 4).unwrap() & 1, 0, "CTRLA.SWRST self-clears");
        assert_eq!(eng.on_mmio_read(base + 0x1C, 4), Some(0), "SYNCBUSY");
        assert_eq!(eng.on_mmio_read(base + 0x1C, 1), Some(0));

        assert!(matches!(eng.on_mmio_write(base, 4, 0x6), Effect::Done));
        assert_eq!(eng.on_mmio_read(base, 4), Some(0x6));
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 1 << 16 | 1 << 17), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x1C, 4), Some(0));

        assert!(matches!(eng.on_mmio_write(base + 0x16, 1, 0x07), Effect::Done | Effect::Uart(_)));
        assert_eq!(eng.ext_pending[9], 1, "DRE IRQ");
        assert_eq!(eng.on_mmio_read(base + 0x16, 1), Some(0x07));
        assert_eq!(eng.on_mmio_read(base + 0x14, 1), Some(0x07));
        assert!(matches!(eng.on_mmio_write(base + 0x14, 1, 0x01), Effect::Done | Effect::Uart(_)));
        assert_eq!(eng.on_mmio_read(base + 0x14, 1), Some(0x06));
        assert_eq!(eng.on_mmio_read(base + 0x16, 1), Some(0x06));

        let flag = eng.on_mmio_read(base + 0x18, 1).unwrap();
        assert_eq!(flag & 0x3, 0x3, "DRE and TXC ready");
        assert_eq!(eng.on_mmio_read(base + 0x18, 2).unwrap() & 0x3, 0x3);
        assert_eq!(eng.on_mmio_read(base + 0x18, 4).unwrap() & 0x3, 0x3);
        assert_eq!(eng.on_mmio_read(base + 0x1A, 2), Some(0), "STATUS");

        assert!(matches!(eng.on_mmio_write(base + 0x18, 1, 0x02), Effect::Done | Effect::Uart(_)));
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x02, 0, "TXC write-1-to-clear");
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x01, 0, "DRE stays set");

        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, b'A' as u32), Effect::Done | Effect::Uart(_)));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 2, b'B' as u32), Effect::Done | Effect::Uart(_)));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 4, b'C' as u32), Effect::Done | Effect::Uart(_)));
        let mut tx = [0u8; 8];
        let n = eng.copy_bytes(0, true, tx.as_mut_ptr(), tx.len() as u32);
        assert_eq!(&tx[..n as usize], b"ABC");

        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(b"Z");
        }
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "RXC");
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(b'Z' as u32));
        assert_eq!(eng.on_mmio_read(base + 0x28, 2), Some(0));
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);

        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(b"Q");
        }
        eng.clock_chunk(1, 1);
        assert_eq!(eng.ext_pending[9], 1, "RXC IRQ");

        let mut f1 = f1_usart(0x4001_3800);
        assert!(matches!(f1.on_mmio_write(0x4001_380C, 4, 0x200C), Effect::Done));
        assert_eq!(f1.on_mmio_read(0x4001_3800, 4).unwrap() & 0xC0, 0xC0);
        let mut v2 = v2_usart(0x4000_4C00);
        assert!(matches!(v2.on_mmio_write(0x4000_4C00, 4, 0xD), Effect::Done));
        assert_ne!(v2.on_mmio_read(0x4000_4C1C, 4).unwrap() & (1 << 21), 0);
    }

    fn sercom_spi_master_ready(base: u32, irq: i32) -> Engine {
        let mut eng = sercom_usart(base, irq);
        assert!(matches!(eng.on_mmio_write(base, 4, 1), Effect::Done));
        // CTRLA.ENABLE | MODE=0x3 (SPI master)
        assert!(matches!(eng.on_mmio_write(base, 4, 0x2 | (0x3 << 2)), Effect::Done));
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 1 << 17), Effect::Done));
        eng
    }

    fn snapshot_usart(eng: &Engine, index: u32) -> (JigUsartState, Vec<JigCell>, Vec<u8>, Vec<u8>) {
        let mut state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 0,
            tc: 0,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: 0,
            rx_flags: 0,
        };
        assert!(eng.store_usart(index, &mut state));
        let nctrl = eng.usart_ctrls(index, std::ptr::null_mut(), 0).max(0) as usize;
        let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
        if nctrl > 0 {
            eng.usart_ctrls(index, ctrl.as_mut_ptr(), nctrl as u32);
        }
        let mut tx = vec![0u8; eng.copy_bytes(index, true, std::ptr::null_mut(), 0).max(0) as usize];
        if !tx.is_empty() {
            let n = tx.len() as u32;
            eng.copy_bytes(index, true, tx.as_mut_ptr(), n);
        }
        let mut rx = vec![0u8; eng.copy_bytes(index, false, std::ptr::null_mut(), 0).max(0) as usize];
        if !rx.is_empty() {
            let n = rx.len() as u32;
            eng.copy_bytes(index, false, rx.as_mut_ptr(), n);
        }
        (state, ctrl, tx, rx)
    }

    #[test]
    fn sercom_spi_master_data_sets_rxc_txc_and_skips_uart_tx() {
        let base = 0x4200_1800u32;
        let mut eng = sercom_spi_master_ready(base, 13);

        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "RXC idle");
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0xA5), Effect::Done));
        let flag = eng.on_mmio_read(base + 0x18, 1).unwrap();
        assert_ne!(flag & 0x01, 0, "DRE stays set");
        assert_ne!(flag & 0x02, 0, "TXC");
        assert_ne!(flag & 0x04, 0, "RXC");
        assert_eq!(eng.copy_bytes(0, true, std::ptr::null_mut(), 0), 0, "no UART TX capture");
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0), "empty queue shifts in 0x00");
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "RXC clears");

        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(&[0x3C]);
        }
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "queued MISO is not RXC yet");
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x11), Effect::Done));
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x3C));
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);
        assert_eq!(eng.copy_bytes(0, true, std::ptr::null_mut(), 0), 0);
    }

    #[test]
    fn sercom_spi_master_back_to_back_transfers_and_rxc_irq() {
        let base = 0x4200_1800u32;
        let mut eng = sercom_spi_master_ready(base, 13);
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(&[0x10, 0x20, 0x30]);
        }
        for expect in [0x10u32, 0x20, 0x30] {
            assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0xFF), Effect::Done));
            assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "RXC");
            assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(expect));
            assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);
        }

        assert!(matches!(eng.on_mmio_write(base + 0x16, 1, 0x07), Effect::Done | Effect::Uart(_)));
        eng.ext_pending[13] = 0;
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x55), Effect::Done));
        eng.clock_chunk(1, 1);
        assert_eq!(eng.ext_pending[13], 1, "RXC/TXC/DRE IRQ");
    }

    #[test]
    fn sercom_usart_mode_keeps_rxc_clear_on_data_write() {
        let base = 0x4200_0800u32;
        let mut eng = sercom_usart(base, 9);
        assert!(matches!(eng.on_mmio_write(base, 4, 0x6), Effect::Done));
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 1 << 16 | 1 << 17), Effect::Done));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, b'A' as u32), Effect::Done | Effect::Uart(_)));
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "USART DATA write does not set RXC");
        let mut tx = [0u8; 4];
        let n = eng.copy_bytes(0, true, tx.as_mut_ptr(), tx.len() as u32);
        assert_eq!(&tx[..n as usize], b"A");
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0));
    }

    #[test]
    fn sercom_spi_master_snapshot_restore_and_swrst() {
        let base = 0x4200_1800u32;
        let mut eng = sercom_spi_master_ready(base, 13);
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(&[0x5A, 0xA5]);
        }
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x01), Effect::Done));
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);
        assert_eq!(eng.on_mmio_read(base, 4), Some(0x2 | (0x3 << 2)));
        assert_eq!(eng.on_mmio_read(base + 0x04, 4), Some(1 << 17));

        let (state, ctrl, tx, rx) = snapshot_usart(&eng, 0);
        assert_eq!(rx, vec![0xA5], "remaining MISO source");
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x02), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x5A));
        assert!(matches!(eng.on_mmio_write(base, 4, 0x6), Effect::Done));

        assert!(eng.load_usart(0, &state, &ctrl, &tx, &rx));
        assert_eq!(eng.on_mmio_read(base, 4), Some(0x2 | (0x3 << 2)), "CTRLA MODE");
        assert_eq!(eng.on_mmio_read(base + 0x04, 4), Some(1 << 17), "CTRLB.RXEN");
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "pending RXC");
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x5A), "pending SPI RX byte");
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);

        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x03), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0xA5));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x04), Effect::Done));
        assert_ne!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0);
        assert!(matches!(eng.on_mmio_write(base, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(base, 4).unwrap() & 1, 0, "CTRLA.SWRST self-clears");
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x04, 0, "SWRST drops SPI RX");
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0));
    }

    fn sercom_i2c_master_ready(base: u32, irq: i32) -> Engine {
        let mut eng = sercom_usart(base, irq);
        assert!(matches!(eng.on_mmio_write(base, 4, 1), Effect::Done));
        // CTRLA.ENABLE | MODE=0x5 (I2C master)
        assert!(matches!(
            eng.on_mmio_write(base, 4, SERCOM_ENABLE | (SERCOM_MODE_I2C_MASTER << 2)),
            Effect::Done
        ));
        eng
    }

    #[test]
    fn sercom_i2c_master_write_sets_mb_owner_and_stop_idles() {
        let base = 0x4200_1000u32;
        let mut eng = sercom_i2c_master_ready(base, 11);

        assert_eq!(
            eng.on_mmio_read(base, 4),
            Some(SERCOM_ENABLE | (SERCOM_MODE_I2C_MASTER << 2))
        );
        assert_eq!(eng.on_mmio_read(base + 0x1C, 4), Some(0), "SYNCBUSY");
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_IDLE),
            "BUSSTATE idle after ENABLE"
        );
        assert!(matches!(
            eng.on_mmio_write(base + 0x1A, 2, u32::from(SERCOM_I2C_IDLE)),
            Effect::Done
        ));
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_IDLE)
        );

        assert!(matches!(eng.on_mmio_write(base + 0x0C, 4, 0x1622), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x0C, 4), Some(0x1622), "BAUD");

        assert!(matches!(eng.on_mmio_write(base + 0x24, 4, 0x50 << 1), Effect::Done));
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_OWNER)
        );
        let flag = eng.on_mmio_read(base + 0x18, 1).unwrap();
        assert_ne!(flag & u32::from(SERCOM_I2C_MB), 0, "MB after ADDR write");
        assert_eq!(flag & u32::from(SERCOM_I2C_SB), 0);
        assert_ne!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_CLKHOLD),
            0
        );
        assert_eq!(eng.copy_bytes(0, true, std::ptr::null_mut(), 0), 0, "no UART TX capture");

        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0xA5), Effect::Done));
        assert_ne!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_MB),
            0,
            "MB after DATA write"
        );
        assert_eq!(eng.copy_bytes(0, true, std::ptr::null_mut(), 0), 0);

        assert!(matches!(
            eng.on_mmio_write(base + 0x04, 4, 0x3 << 16),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x04, 4).unwrap() & (0x3 << 16), 0, "CMD strobes");
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_IDLE),
            "STOP returns IDLE"
        );
        assert_eq!(eng.on_mmio_read(base + 0x18, 1).unwrap() & 0x3, 0, "MB/SB clear on STOP");
        assert_eq!(eng.on_mmio_read(base + 0x1C, 4), Some(0));
        assert_eq!(eng.usart_rx_active(0), (false, false, 0), "I2C polls are not UART RX");
        assert_eq!(eng.spi_xfers(0), 0, "I2C traffic is not SPI");
    }

    #[test]
    fn sercom_i2c_master_read_smen_and_cmd_paths() {
        let base = 0x4200_1000u32;
        let mut eng = sercom_i2c_master_ready(base, 11);
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        }

        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, SERCOM_I2C_SMEN), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(base + 0x24, 4, (0x50 << 1) | 1),
            Effect::Done
        ));
        assert_ne!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_SB),
            0,
            "SB after ADDR read"
        );
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x11));
        assert_ne!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_SB),
            0,
            "SMEN prepares the next byte"
        );
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x22));
        assert!(matches!(
            eng.on_mmio_write(base + 0x04, 4, SERCOM_I2C_SMEN | (0x3 << 16)),
            Effect::Done
        ));
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_IDLE)
        );

        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 0), Effect::Done));
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.clear();
            uart.rx.extend_from_slice(&[0x33, 0x44]);
        }
        assert!(matches!(
            eng.on_mmio_write(base + 0x24, 4, (0x50 << 1) | 1),
            Effect::Done
        ));
        assert_ne!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_SB),
            0
        );
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x33));
        assert_eq!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_SB),
            0,
            "SMEN=0 clears SB until CMD"
        );
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 0x2 << 16), Effect::Done));
        assert_ne!(
            eng.on_mmio_read(base + 0x18, 1).unwrap() & u32::from(SERCOM_I2C_SB),
            0,
            "CMD 0x2 sets SB"
        );
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x44));
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 0x3 << 16), Effect::Done));
        assert_eq!(
            eng.on_mmio_read(base + 0x1A, 2).unwrap() & u32::from(SERCOM_I2C_BUSSTATE),
            u32::from(SERCOM_I2C_IDLE)
        );

        let mut empty = sercom_i2c_master_ready(base, 11);
        assert!(matches!(
            empty.on_mmio_write(base + 0x24, 4, (0x50 << 1) | 1),
            Effect::Done
        ));
        assert_eq!(empty.on_mmio_read(base + 0x28, 1), Some(0), "idle RX byte");
    }

    #[test]
    fn sercom_i2c_master_intflag_w1c_and_usart_spi_unchanged() {
        let base = 0x4200_0800u32;
        let mut i2c = sercom_i2c_master_ready(base, 9);
        assert!(matches!(i2c.on_mmio_write(base + 0x24, 4, 0x20), Effect::Done));
        assert_ne!(i2c.on_mmio_read(base + 0x18, 1).unwrap() & 0x1, 0);
        assert!(matches!(i2c.on_mmio_write(base + 0x18, 1, 0x1), Effect::Done));
        assert_eq!(i2c.on_mmio_read(base + 0x18, 1).unwrap() & 0x1, 0, "MB W1C");

        let mut usart = sercom_usart(base, 9);
        assert!(matches!(usart.on_mmio_write(base, 4, 0x6), Effect::Done));
        assert!(matches!(
            usart.on_mmio_write(base + 0x04, 4, 1 << 16 | 1 << 17),
            Effect::Done
        ));
        assert_eq!(usart.on_mmio_read(base + 0x1A, 2), Some(0), "USART STATUS stays 0");
        assert!(matches!(
            usart.on_mmio_write(base + 0x28, 1, b'Q' as u32),
            Effect::Done | Effect::Uart(_)
        ));
        let mut tx = [0u8; 4];
        let n = usart.copy_bytes(0, true, tx.as_mut_ptr(), tx.len() as u32);
        assert_eq!(&tx[..n as usize], b"Q");
        let _ = usart.on_mmio_read(base + 0x18, 1);
        let (receiver, _, polls) = usart.usart_rx_active(0);
        assert!(receiver);
        assert!(polls >= 1);

        let mut spi = sercom_spi_master_ready(0x4200_1800, 13);
        assert!(matches!(spi.on_mmio_write(0x4200_1828, 1, 0x5A), Effect::Done));
        assert_ne!(spi.on_mmio_read(0x4200_1818, 1).unwrap() & 0x04, 0, "SPI RXC");
        assert_eq!(spi.on_mmio_read(0x4200_1828, 1), Some(0));
        assert_eq!(spi.usart_rx_active(0), (false, false, 0));
        assert_eq!(spi.on_mmio_read(0x4200_181A, 2), Some(0), "SPI STATUS stays 0");
    }

    #[test]
    fn v2_usart_sets_teack_and_reack_from_cr1() {
        let base = 0x4000_4C00u32;
        let mut eng = v2_usart(base);
        let isr = eng.on_mmio_read(base + 0x1C, 4).unwrap();
        assert_eq!(isr & 0xC0, 0xC0, "TXE and TC stay set");
        assert_eq!(isr & ((1 << 21) | (1 << 22)), 0);

        assert!(matches!(eng.on_mmio_write(base, 4, 0x9), Effect::Done));
        let isr = eng.on_mmio_read(base + 0x1C, 4).unwrap();
        assert_ne!(isr & (1 << 21), 0, "TEACK follows UE|TE");
        assert_eq!(isr & (1 << 22), 0);
        assert_eq!(isr & 0xC0, 0xC0);

        assert!(matches!(eng.on_mmio_write(base, 4, 0x5), Effect::Done));
        let isr = eng.on_mmio_read(base + 0x1C, 4).unwrap();
        assert_eq!(isr & (1 << 21), 0);
        assert_ne!(isr & (1 << 22), 0, "REACK follows UE|RE");

        assert!(matches!(eng.on_mmio_write(base, 4, 0xD), Effect::Done));
        let isr = eng.on_mmio_read(base + 0x1C, 4).unwrap();
        assert_ne!(isr & (1 << 21), 0);
        assert_ne!(isr & (1 << 22), 0);

        assert!(matches!(eng.on_mmio_write(base, 4, 0xC), Effect::Done));
        let isr = eng.on_mmio_read(base + 0x1C, 4).unwrap();
        assert_eq!(isr & ((1 << 21) | (1 << 22)), 0, "UE clear drops TEACK/REACK");

        let mut classic = f1_usart(0x4001_3800);
        assert!(matches!(classic.on_mmio_write(0x4001_380C, 4, 0x200C), Effect::Done));
        let sr = classic.on_mmio_read(0x4001_3800, 4).unwrap();
        assert_eq!(sr & ((1 << 21) | (1 << 22)), 0);
        assert_eq!(sr & 0xC0, 0xC0);
    }

    #[test]
    fn usart_brr_cr_and_gtpr_read_back_without_a_fallback() {
        // F1 USART1 and USART3. Python's control_offsets are BRR, CR2, CR3,
        // GTPR, plus CR1. Those are the words a cold boot writes.
        for base in [0x4001_3800u32, 0x4000_4800] {
            let mut eng = f1_usart(base);
            for (off, value) in [(0x08u32, 0x11u32), (0x0C, 0x22), (0x10, 0x33), (0x14, 0x44), (0x18, 0x55)] {
                let addr = base + off;
                assert!(matches!(eng.on_mmio_write(addr, 4, value), Effect::Done), "{addr:#x}");
                assert_eq!(eng.on_mmio_read(addr, 4), Some(value), "{addr:#x}");
                assert!(matches!(eng.on_mmio_write(addr + 1, 1, 0xAB), Effect::Done), "{addr:#x}");
                assert_eq!(eng.on_mmio_read(addr, 4), Some((value & !0xFF00) | 0xAB00), "{addr:#x}");
            }
        }
    }

    fn f1_tim(base: u32, irq: i32, apb2: u32) -> Engine {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base,
            size: 0x400,
            irq,
            bits32: 0,
            apb2,
            rcc_index: -1,
        });
        eng
    }

    #[test]
    fn tim_capture_and_event_words_stay_in_the_core() {
        // TIM5.CCMR1, TIM8.CCMR2, TIM1.CCMR1. Python's RegFile stores them.
        let cases = [
            (0x4000_0C00u32, 50, 0u32, 0x18u32, 0x01u32),
            (0x4001_3400, 44, 1, 0x1C, 0x99),
            (0x4001_2C00, 25, 1, 0x18, 0xAA),
        ];
        for (base, irq, apb2, off, value) in cases {
            let mut eng = f1_tim(base, irq, apb2);
            let addr = base + off;
            assert!(matches!(eng.on_mmio_write(addr, 4, value), Effect::Done), "{addr:#x}");
            assert_eq!(eng.on_mmio_read(addr, 4), Some(value), "{addr:#x}");
            assert!(matches!(eng.on_mmio_write(addr, 2, 0x1234), Effect::Done), "{addr:#x}");
            assert_eq!(eng.on_mmio_read(addr, 4), Some(0x1234), "{addr:#x}");
            // A word past the 64-word cell file is still inside the window.
            assert!(matches!(eng.on_mmio_write(base + 0x100, 4, 0x55), Effect::Done));
            assert_eq!(eng.on_mmio_read(base + 0x100, 4), Some(0x55));
            assert!(eng.on_mmio_read(base + 0x400, 4).is_none());
        }
    }

    #[test]
    fn tim_ug_is_an_update_event() {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo { base: 0x4000_0000, size: 0x400, irq: 28, bits32: 0, apb2: 0, rcc_index: -1 });
        eng.ext_enabled[28] = 1;
        let tim = |eng: &Engine| match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(t) => (t.cells.get(0x24), t.cells.get(0x10), t.cells.get(0x14)),
            _ => panic!("timer"),
        };
        assert!(eng.guest_write(0x4000_002C, 4, 999));
        assert!(eng.guest_write(0x4000_0024, 4, 123));
        assert!(eng.guest_write(0x4000_000C, 4, 1)); // UIE
        assert!(matches!(eng.on_mmio_write(0x4000_0014, 4, 1), Effect::Done));
        let (cnt, sr, egr) = tim(&eng);
        assert_eq!(cnt, 0, "UG clears the up-counter");
        assert_eq!(sr & 1, 1, "UG sets UIF");
        assert_eq!(egr, 0, "EGR bits clear themselves");
        assert_eq!(eng.on_mmio_read(0x4000_0014, 4), Some(0));
        assert_eq!(eng.ext_pending[28], 1, "update IRQ");

        // Down-counting reloads ARR; URS keeps UG from setting UIF.
        assert!(eng.guest_write(0x4000_0010, 4, 0));
        assert!(eng.guest_write(0x4000_0000, 4, (1 << 4) | (1 << 2)));
        assert!(matches!(eng.on_mmio_write(0x4000_0014, 4, 1), Effect::Done));
        let (cnt, sr, _) = tim(&eng);
        assert_eq!(cnt, 999, "UG reloads the down-counter");
        assert_eq!(sr & 1, 0, "URS blocks UIF from UG");
    }

    #[test]
    fn tim_status_still_clears_and_unmodeled_words_can_be_polled() {
        let mut eng = polled_sticky();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0C00,
            size: 0x400,
            irq: 50,
            bits32: 0,
            apb2: 0,
            rcc_index: -1,
        });
        assert!(matches!(eng.on_mmio_write(0x4000_0C10, 4, 0x1F), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4000_0C10, 4), Some(0));
        assert!(matches!(eng.on_mmio_write(0x4000_0C00, 4, 1), Effect::Done));
        for _ in 0..8 {
            assert_eq!(eng.on_mmio_read(0x4000_0C00, 4), Some(1));
        }
        for _ in 0..7 {
            assert_eq!(eng.on_mmio_read(0x4000_0C14, 4), Some(0));
        }
        assert_eq!(eng.on_mmio_read(0x4000_0C14, 4), Some(1));
        assert!(matches!(eng.on_mmio_write(0x4000_0C14, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4000_0C14, 4), Some(0));
    }

    #[test]
    fn tim_compare_channel_sets_ccif_and_pends_without_update_irq() {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32: 1,
            apb2: 0,
            rcc_index: -1,
        });
        eng.ext_enabled[28] = 1;
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, 0xFFFF_FFFF));
        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_0034, 4, 8));
        assert!(eng.guest_write(0x4000_000C, 4, 0x02));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        eng.refresh_clock_live();
        assert!(eng.timer_can_wake());
        assert_eq!(eng.timer_cycles_until_irq(eng.tim_index[0]), Some(8));
        eng.clock_chunk(8, 8);
        match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => {
                assert_eq!(tim.cells.get(0x24), 8);
                assert_ne!(tim.cells.get(0x10) & 0x02, 0, "CC1IF");
                assert_eq!(tim.cells.get(0x10) & 1, 0, "UIF stays clear");
            }
            _ => panic!("timer"),
        }
        assert_eq!(eng.ext_pending[28], 1, "compare IRQ");
        assert!(eng.guest_write(0x4000_0010, 4, !0x02));
        match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => assert_eq!(tim.cells.get(0x10) & 0x02, 0, "rc_w0 clears CC1IF"),
            _ => panic!("timer"),
        }
        eng.ext_pending[28] = 0;
        eng.clock_chunk(1, 1);
        assert_eq!(eng.ext_pending[28], 0, "cleared CC1IF does not re-pend");
    }

    const SPI_TXE: u32 = 1 << 1;
    const SPI_RXNE: u32 = 1;
    const SPI_BSY: u32 = 1 << 7;
    const I2C_PE: u32 = 1;
    const I2C_SB: u32 = 1;
    const I2C_ADDR: u32 = 1 << 1;
    const I2C_TXE: u32 = 1 << 7;
    const I2C_AF: u32 = 1 << 10;
    const I2C_START: u32 = 1 << 8;
    const I2C_STOP: u32 = 1 << 9;
    const I2C_MSL: u32 = 1;
    const I2C_BUSY: u32 = 1 << 1;
    const I2C_TRA: u32 = 1 << 2;
    const ADC_EOC: u32 = 1 << 1;
    const ADC_SWSTART: u32 = 1 << 30;
    const ADC_AWD: u32 = 1 << 0;
    const ADC_STRT: u32 = 1 << 4;
    const ADC_OVR: u32 = 1 << 5;

    fn bus_engine() -> Engine {
        let mut eng = Engine::new();
        eng.add_spi(0x1000, 0x400, 0x5A).unwrap();
        eng.add_i2c(0x2000, 0x400, &[0x50]).unwrap();
        eng.add_adc_f4(0x3000, 0x400, 2048, &[(12, 3000), (1, 100)])
            .unwrap();
        eng
    }

    #[test]
    fn spi_status_and_data_follow_the_configured_miso_byte() {
        let mut eng = bus_engine();
        let base = 0x1000u32;
        let sr = eng.on_mmio_read(base + 0x08, 4).unwrap();
        assert_eq!(sr & SPI_TXE, SPI_TXE);
        assert_eq!(sr & SPI_BSY, 0);
        assert_eq!(sr & SPI_RXNE, 0);
        assert!(matches!(
            eng.on_mmio_write(base + 0x0C, 4, 0x11),
            Effect::Done
        ));
        let sr = eng.on_mmio_read(base + 0x08, 4).unwrap();
        assert_eq!(sr & (SPI_TXE | SPI_RXNE | SPI_BSY), SPI_TXE | SPI_RXNE);
        assert_eq!(eng.on_mmio_read(base + 0x0C, 4), Some(0x5A));
        assert_eq!(eng.on_mmio_read(base + 0x08, 4).unwrap() & SPI_RXNE, 0);
        assert!(matches!(eng.on_mmio_write(base, 4, 0x1234), Effect::Done));
        assert_eq!(eng.on_mmio_read(base, 4), Some(0x1234));
        assert!(matches!(
            eng.on_mmio_write(base + 0x20, 4, 0xAABB),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x20, 4), Some(0xAABB));
        let mut plain = Engine::new();
        plain.add_spi(0x4000, 0x400, 0x1_00FF).unwrap();
        assert!(matches!(plain.on_mmio_write(0x400C, 1, 0x01), Effect::Done));
        assert_eq!(plain.on_mmio_read(0x400C, 4), Some(0xFF));
    }

    #[test]
    fn spi1_byte_status_poll_and_dr_follow_the_ahb2_handshake() {
        let mut eng = Engine::new();
        let base = 0x4001_3000u32;
        eng.add_spi(base, 0x400, 0xA5).unwrap();
        assert_eq!(eng.on_mmio_read(base + 0x08, 1).unwrap() & SPI_TXE, SPI_TXE);
        assert_eq!(eng.on_mmio_read(base + 0x08, 1).unwrap() & SPI_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x08, 1).unwrap() & SPI_BSY, 0);
        assert_eq!(eng.on_mmio_read(base + 0x09, 1).unwrap() & 0x1E, 0, "FTLVL/FRLVL idle");
        assert!(matches!(
            eng.on_mmio_write(base + 0x0C, 1, 0x3C),
            Effect::Done
        ));
        let sr = eng.on_mmio_read(base + 0x08, 1).unwrap();
        assert_eq!(sr & (SPI_TXE | SPI_RXNE), SPI_TXE | SPI_RXNE);
        assert_eq!(sr & SPI_BSY, 0);
        assert_eq!(
            eng.on_mmio_read(base + 0x09, 1).unwrap() & 0x06,
            0x02,
            "FRLVL reports a waiting RX byte"
        );
        assert_eq!(eng.on_mmio_read(base + 0x0C, 1), Some(0xA5));
        assert_eq!(eng.on_mmio_read(base + 0x08, 1).unwrap() & SPI_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x09, 1).unwrap() & 0x06, 0);
    }

    #[test]
    fn i2c_start_ack_nack_and_stop_follow_the_address_list() {
        let mut eng = bus_engine();
        let base = 0x2000u32;
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert_eq!(
            eng.on_mmio_read(base, 4).unwrap() & (I2C_START | I2C_PE),
            I2C_PE
        );
        let sr1 = eng.on_mmio_read(base + 0x14, 4).unwrap();
        assert_eq!(sr1 & (I2C_SB | I2C_TXE), I2C_SB | I2C_TXE);
        assert_eq!(
            eng.on_mmio_read(base + 0x18, 4).unwrap() & (I2C_MSL | I2C_BUSY),
            I2C_MSL | I2C_BUSY
        );
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0xA2),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_AF, 0);
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        assert!(matches!(eng.on_mmio_write(base + 0x14, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_AF, 0);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));

        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0xA0),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        let sr2 = eng.on_mmio_read(base + 0x18, 4).unwrap();
        assert_eq!(
            sr2 & (I2C_MSL | I2C_BUSY | I2C_TRA),
            I2C_MSL | I2C_BUSY | I2C_TRA
        );
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);

        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0xA1),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        // SR2 before SR1 leaves ADDR set. The clear is the SR1-then-SR2 sequence.
        let mut held = Engine::new();
        held.add_i2c(0x2000, 0x400, &[0x50]).unwrap();
        assert!(matches!(
            held.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            held.on_mmio_write(base + 0x10, 4, 0xA1),
            Effect::Done
        ));
        assert_eq!(held.on_mmio_read(base + 0x18, 4).unwrap() & I2C_TRA, 0);
        assert_ne!(held.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        assert_eq!(held.on_mmio_read(base + 0x18, 4).unwrap() & I2C_TRA, 0);
        assert_eq!(held.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        assert!(matches!(
            eng.on_mmio_write(base + 0x1C, 4, 0x55),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x1C, 4), Some(0x55));
    }

    #[test]
    fn f4_adc_banks_return_configured_channels_or_midscale() {
        let mut eng = bus_engine();
        let base = 0x3000u32;
        for (bank, sqr, channel, expect) in [
            (0u32, 12u32, 12u32, 3000u32),
            (1, 1, 1, 100),
            (2, 0, 0, 2048),
        ] {
            let off = bank * 0x100;
            assert!(
                matches!(eng.on_mmio_write(base + off + 0x34, 4, sqr), Effect::Done),
                "{channel}"
            );
            assert!(matches!(
                eng.on_mmio_write(base + off + 0x08, 4, ADC_SWSTART | 1),
                Effect::Done
            ));
            assert_eq!(
                eng.on_mmio_read(base + off + 0x08, 4).unwrap() & ADC_SWSTART,
                0
            );
            assert_eq!(eng.on_mmio_read(base + off + 0x08, 4).unwrap() & 1, 1);
            assert_ne!(
                eng.on_mmio_read(base + off, 4).unwrap() & ADC_EOC,
                0,
                "bank {bank}"
            );
            assert_eq!(
                eng.on_mmio_read(base + off + 0x4C, 4),
                Some(expect),
                "bank {bank}"
            );
            assert_eq!(
                eng.on_mmio_read(base + off, 4).unwrap() & ADC_EOC,
                0,
                "bank {bank}"
            );
        }
        assert!(matches!(
            eng.on_mmio_write(base + 0x304, 4, 0x1111),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x304, 4), Some(0x1111));
        // Bank 0's EOC is independent of bank 2.
        assert!(matches!(
            eng.on_mmio_write(base + 0x34, 4, 12),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x08, 4, ADC_SWSTART),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x234, 4, 12),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x208, 4, ADC_SWSTART),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x4C, 4), Some(3000));
        assert_ne!(eng.on_mmio_read(base + 0x200, 4).unwrap() & ADC_EOC, 0);
        assert_eq!(eng.on_mmio_read(base + 0x24C, 4), Some(3000));
    }

    #[test]
    fn spi_i2c_and_adc_snapshots_restore_the_checkpoint() {
        let mut eng = bus_engine();
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x01), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(eng.on_mmio_write(0x2010, 4, 0xA0), Effect::Done));
        assert!(matches!(eng.on_mmio_write(0x3034, 4, 12), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(0x3008, 4, ADC_SWSTART),
            Effect::Done
        ));
        assert!(matches!(eng.on_mmio_write(0x3134, 4, 7), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(0x3108, 4, ADC_SWSTART),
            Effect::Done
        ));
        let snap = eng.capture_buses();
        assert_eq!(snap.len(), 3);
        assert!(matches!(eng.on_mmio_read(0x100C, 4), Some(0x5A)));
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x304C, 4), Some(3000));
        assert_eq!(eng.on_mmio_read(0x314C, 4), Some(2048));
        assert!(eng.restore_buses(&snap));
        assert_ne!(eng.on_mmio_read(0x1008, 4).unwrap() & SPI_RXNE, 0);
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x5A));
        assert_ne!(eng.on_mmio_read(0x2014, 4).unwrap() & I2C_ADDR, 0);
        assert_ne!(eng.on_mmio_read(0x2018, 4).unwrap() & I2C_TRA, 0);
        assert_ne!(eng.on_mmio_read(0x3000, 4).unwrap() & ADC_EOC, 0);
        assert_ne!(eng.on_mmio_read(0x3100, 4).unwrap() & ADC_EOC, 0);
        assert_eq!(eng.on_mmio_read(0x304C, 4), Some(3000));
        assert_eq!(eng.on_mmio_read(0x314C, 4), Some(2048));

        let again = eng.capture_buses();
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x02), Effect::Done));
        let mut spi = JigSpiState {
            rx_byte: 0,
            rx_pending: 0,
        };
        assert!(eng.store_spi(0, &mut spi));
        assert_eq!(spi.rx_pending, 1);
        assert!(eng.load_spi(0, &again_spi(&again)));
        assert_eq!(eng.on_mmio_read(0x1008, 4).unwrap() & SPI_RXNE, 0);
    }

    #[test]
    fn adc_strt_ovr_and_awd_latch_until_software_clears_them() {
        let mut eng = bus_engine();
        let (sr, cr1, cr2, sqr3, htr, dr) = (0x3000u32, 0x3004, 0x3008, 0x3034, 0x3024, 0x304C);
        assert!(matches!(eng.on_mmio_write(sqr3, 4, 12), Effect::Done)); // sample 3000
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | ADC_SWSTART), Effect::Done));
        assert_ne!(eng.on_mmio_read(sr, 4).unwrap() & ADC_STRT, 0, "STRT once a conversion starts");
        assert_eq!(eng.on_mmio_read(sr, 4).unwrap() & ADC_STRT, ADC_STRT, "reading SR keeps STRT");
        assert!(matches!(eng.on_mmio_write(sr, 4, !ADC_STRT), Effect::Done));
        assert_eq!(eng.on_mmio_read(sr, 4).unwrap() & ADC_STRT, 0, "rc_w0 clears STRT");

        // EOCS with DMA off: a second conversion before DR is read overruns.
        let eocs = 1 << 10;
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | eocs | ADC_SWSTART), Effect::Done));
        assert_ne!(eng.on_mmio_read(sr, 4).unwrap() & ADC_OVR, 0);
        assert!(matches!(eng.on_mmio_write(sr, 4, 0), Effect::Done));
        eng.on_mmio_read(dr, 4);
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | eocs | ADC_SWSTART), Effect::Done));
        assert_eq!(eng.on_mmio_read(sr, 4).unwrap() & ADC_OVR, 0, "no overrun once DR was read");

        // Analog watchdog: AWDEN, single channel 12, HTR below the sample.
        assert!(matches!(eng.on_mmio_write(sr, 4, 0), Effect::Done));
        eng.on_mmio_read(dr, 4);
        assert!(matches!(eng.on_mmio_write(cr1, 4, (1 << 23) | (1 << 9) | 12), Effect::Done));
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | ADC_SWSTART), Effect::Done));
        assert_eq!(eng.on_mmio_read(sr, 4).unwrap() & ADC_AWD, 0, "HTR resets to 0xFFF");
        assert!(matches!(eng.on_mmio_write(htr, 4, 2000), Effect::Done));
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | ADC_SWSTART), Effect::Done));
        assert_ne!(eng.on_mmio_read(sr, 4).unwrap() & ADC_AWD, 0, "3000 is above HTR");
        assert!(matches!(eng.on_mmio_write(sr, 4, 0), Effect::Done));
        assert!(matches!(eng.on_mmio_write(cr1, 4, (1 << 23) | (1 << 9) | 7), Effect::Done));
        assert!(matches!(eng.on_mmio_write(cr2, 4, 1 | ADC_SWSTART), Effect::Done));
        assert_eq!(eng.on_mmio_read(sr, 4).unwrap() & ADC_AWD, 0, "AWDSGL watches channel 7 only");
    }

    fn again_spi(snaps: &[BusSnap]) -> JigSpiState {
        match &snaps[0] {
            BusSnap::Spi { state, .. } => *state,
            _ => panic!("spi snap"),
        }
    }

    fn i2c_master_read(eng: &mut Engine, base: u32, address: u8) -> u32 {
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, u32::from((address << 1) | 1)),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        let _ = eng.on_mmio_read(base + 0x18, 4);
        eng.on_mmio_read(base + 0x10, 4).unwrap()
    }

    #[test]
    fn spi_feed_returns_successive_bytes_and_falls_back_when_exhausted() {
        let mut eng = bus_engine();
        assert!(eng.arm_bus_feed(0, &[0x11, 0x22], 0x5A, None));
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x01), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x11));
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x02), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x22));
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x03), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x5A));
        assert!(eng.arm_bus_feed(0, &[0x33], 0x5A, None));
        assert!(matches!(eng.on_mmio_write(0x100C, 4, 0x04), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x100C, 4), Some(0x33));
    }

    fn spi_reg_responder() -> crate::SpiResponderSpec {
        crate::SpiResponderSpec {
            read_mask: 0x80,
            write_mask: 0,
            addr_mask: 0x7F,
            frame: 2,
            echo: true,
            regs: vec![(0x0F, 0x11)],
            forward: vec![(0x01, 0x02)],
            map: Vec::new(),
            fallback: None,
        }
    }

    fn spi_xfer(eng: &mut Engine, base: u32, mosi: u32) -> u32 {
        assert!(matches!(eng.on_mmio_write(base + 0x0C, 4, mosi), Effect::Done));
        eng.on_mmio_read(base + 0x0C, 4).unwrap()
    }

    #[test]
    fn spi_responder_reads_writes_forwards_and_falls_back_to_feed() {
        let mut eng = bus_engine();
        assert!(eng.set_spi_responder(0, spi_reg_responder()));
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x0F), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x5A), 0x5A);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x8F), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x00), 0x5A);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x01), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x3C), 0x3C);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x82), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x00), 0x3C);

        let packed = eng.spi_resp_pack(0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x0F), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x01), 0x01);
        assert!(eng.spi_resp_unpack(0, &packed));
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x8F), 0);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x00), 0x5A);

        assert!(eng.arm_bus_feed(0, &[0x44, 0x55], 0x66, None));
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x8F), 0, "matched read stays on the responder");
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x00), 0x5A);
        // A command that matches neither read nor write falls through. With
        // read_mask set, every command is a read or a write, so drop the masks.
        let mut open = spi_reg_responder();
        open.read_mask = 0;
        open.regs.clear();
        open.echo = false;
        open.fallback = None;
        assert!(eng.set_spi_responder(0, open));
        assert!(eng.arm_bus_feed(0, &[0x44, 0x55], 0x66, None));
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x01), 0x44);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x02), 0x55);
        assert_eq!(spi_xfer(&mut eng, 0x1000, 0x03), 0x66);
    }

    #[test]
    fn spi_master_window_fuzz_feed_and_responder() {
        let base = 0x4200_1800u32;
        let mut eng = sercom_spi_master_ready(base, 13);
        assert!(eng.arm_bus_feed(0, &[0xA1, 0xB2], 0xC3, None));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x11), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0xA1));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x22), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0xB2));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x33), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0xC3), "exhausted feed");

        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(&[0x77]);
        }
        assert!(eng.arm_bus_feed(0, &[0x01], 0x00, None));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x44), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x77), "queued byte wins");

        assert!(eng.set_spi_responder(0, spi_reg_responder()));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x0F), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x9A), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x9A));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x8F), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0));
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, 0x00), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0x9A));
        assert_eq!(eng.copy_bytes(0, true, std::ptr::null_mut(), 0), 0, "SPI TX stays off the UART queue");
        assert_eq!(eng.usart_rx_active(0), (false, false, 0), "SPI polls are not UART RX");
    }

    #[test]
    fn usart_mode_rx_detect_is_unchanged_by_spi_feed() {
        let base = 0x4200_0800u32;
        let mut eng = sercom_usart(base, 9);
        assert!(matches!(eng.on_mmio_write(base, 4, 0x6), Effect::Done));
        assert!(matches!(eng.on_mmio_write(base + 0x04, 4, 1 << 16 | 1 << 17), Effect::Done));
        let _ = eng.on_mmio_read(base + 0x18, 1);
        let (receiver, _, polls) = eng.usart_rx_active(0);
        assert!(receiver);
        assert!(polls >= 1);
        assert!(matches!(eng.on_mmio_write(base + 0x28, 1, b'Z' as u32), Effect::Done | Effect::Uart(_)));
        let mut tx = [0u8; 4];
        let n = eng.copy_bytes(0, true, tx.as_mut_ptr(), tx.len() as u32);
        assert_eq!(&tx[..n as usize], b"Z");
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(b"Q");
        }
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(b'Q' as u32));
    }

    #[test]
    fn i2c_master_read_without_a_feed_still_returns_the_idle_byte() {
        let mut eng = bus_engine();
        assert_eq!(i2c_master_read(&mut eng, 0x2000, 0x50), 0xFF);
        assert_eq!(eng.on_mmio_read(0x2014, 4).unwrap() & I2C_RXNE, 0);
        assert_eq!(eng.on_mmio_read(0x2010, 4), Some(0xFF));
    }

    #[test]
    fn i2c_feed_supplies_master_read_bytes_and_resets_on_rearm() {
        let mut eng = bus_engine();
        const I2C_ACK: u32 = 1 << 10;
        assert!(eng.arm_bus_feed(1, &[0xA1, 0xB2], 0xFF, Some(0x50)));
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_ACK),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_ACK | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x2010, 4, 0xA1),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(0x2014, 4).unwrap() & I2C_ADDR, 0);
        let _ = eng.on_mmio_read(0x2018, 4);
        assert_ne!(eng.on_mmio_read(0x2014, 4).unwrap() & (1 << 6), 0);
        assert_eq!(eng.on_mmio_read(0x2010, 4), Some(0xA1));
        assert_eq!(eng.on_mmio_read(0x2010, 4), Some(0xB2));
        assert_eq!(eng.on_mmio_read(0x2010, 4), Some(0xFF));
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert!(eng.arm_bus_feed(1, &[0xC3], 0xFF, Some(0x50)));
        assert_eq!(i2c_master_read(&mut eng, 0x2000, 0x50), 0xC3);
    }

    #[test]
    fn i2c_feed_leaves_a_different_acked_address_on_the_idle_byte() {
        let mut eng = Engine::new();
        eng.add_i2c(0x2000, 0x400, &[0x50, 0x51]).unwrap();
        assert!(eng.arm_bus_feed(0, &[0x44], 0xFF, Some(0x50)));
        assert_eq!(i2c_master_read(&mut eng, 0x2000, 0x51), 0xFF);
        assert!(matches!(
            eng.on_mmio_write(0x2000, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(i2c_master_read(&mut eng, 0x2000, 0x50), 0x44);
    }

    #[test]
    fn usb_cdc_uses_virtual_time_and_a_bare_otg_keeps_the_reset_handshake() {
        let mut eng = Engine::new();
        eng.configure(&JigConfig {
            block_rejoin: 0,
            virtual_us: 1,
            hold: 0,
            fpu: 0,
            cpi: 1,
            cpu_hz: 1_000_000,
            denom: 1_000_000,
            max_instructions: 0,
            trace_limit: 0,
            poll_enabled: 0,
            poll_threshold: 0,
        });
        let index = eng.add_usb(0x5000_0000, 0x4_0000, 67, 5_000).unwrap();
        assert_eq!(eng.on_mmio_read(0x5000_0040, 4), Some(0x4F54_281A));
        assert_eq!(eng.on_mmio_read(0x5002_0000, 4), Some(0));
        assert!(matches!(eng.on_mmio_write(0x5000_0018, 4, 1 << 12), Effect::Done));
        assert!(matches!(eng.on_mmio_write(0x5000_0008, 4, 1), Effect::Done));
        assert!(matches!(eng.on_mmio_write(0x5000_0804, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x5000_0014, 4).unwrap() & (1 << 12), 0);
        eng.clock_chunk(1, 4_999);
        assert_eq!(eng.on_mmio_read(0x5000_0014, 4).unwrap() & (1 << 12), 0);
        eng.clock_chunk(1, 1);
        assert_ne!(eng.on_mmio_read(0x5000_0014, 4).unwrap() & (1 << 12), 0);
        assert_eq!(eng.ext_pending[67], 1);
        assert!(!eng.usb_cdc_ready(0));
        let snap = eng.usb_snap(index as u32).unwrap();
        assert!(matches!(eng.on_mmio_write(0x5000_0018, 4, 0), Effect::Done));
        assert!(eng.usb_restore(index as u32, &snap));
        assert_ne!(eng.on_mmio_read(0x5000_0018, 4).unwrap() & (1 << 12), 0);
        eng.add_f4(F4_OTG, 0x4004_0000, 0x4000, 0).unwrap();
        assert_ne!(eng.on_mmio_read(0x4004_0010, 4).unwrap() & (1 << 31), 0);
        assert_eq!(eng.on_mmio_read(0x4004_0040, 4), Some(0));
    }

    struct FakeCore {
        mem: std::collections::BTreeMap<u32, u8>,
        regs: [u64; 32],
    }

    fn put_half(fake: &mut FakeCore, addr: u32, half: u16) {
        let bytes = half.to_le_bytes();
        fake.mem.insert(addr, bytes[0]);
        fake.mem.insert(addr + 1, bytes[1]);
    }

    unsafe extern "C" fn fake_read(uc: *mut c_void, addr: u64, buf: *mut c_void, size: usize) -> u32 {
        let fake = &*(uc as *const FakeCore);
        let out = std::slice::from_raw_parts_mut(buf as *mut u8, size);
        for (index, byte) in out.iter_mut().enumerate() {
            let at = (addr as u32).wrapping_add(index as u32);
            *byte = fake.mem.get(&at).copied().unwrap_or(0);
        }
        0
    }

    unsafe extern "C" fn fake_write(uc: *mut c_void, addr: u64, buf: *const c_void, size: usize) -> u32 {
        let fake = &mut *(uc as *mut FakeCore);
        let bytes = std::slice::from_raw_parts(buf as *const u8, size);
        for (index, byte) in bytes.iter().enumerate() {
            fake.mem.insert((addr as u32).wrapping_add(index as u32), *byte);
        }
        0
    }

    unsafe extern "C" fn fake_reg_read(uc: *mut c_void, reg: i32, value: *mut u64) -> u32 {
        let fake = &*(uc as *const FakeCore);
        if reg <= 0 || reg as usize >= fake.regs.len() {
            return 1;
        }
        *value = fake.regs[reg as usize];
        0
    }

    unsafe extern "C" fn fake_reg_write(uc: *mut c_void, reg: i32, value: *const u64) -> u32 {
        let fake = &mut *(uc as *mut FakeCore);
        if reg <= 0 || reg as usize >= fake.regs.len() {
            return 1;
        }
        fake.regs[reg as usize] = *value;
        0
    }

    fn read_word(fake: &FakeCore, addr: u32) -> u32 {
        let mut bytes = [0u8; 4];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = fake.mem.get(&(addr + index as u32)).copied().unwrap_or(0);
        }
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn hostless_irq_waits_until_the_it_block_ends() {
        // ittt cs ; movs r0, #1 ; movs r1, #2 ; movs r2, #3 ; movs r3, #0x33
        // The fast block starts on the second predicated mov. Entry there
        // would stack ITSTATE 0. The return PC has to be the mov after the span.
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        put_half(&mut fake, 0x1000, 0xBF2E);
        put_half(&mut fake, 0x1002, 0x2001);
        put_half(&mut fake, 0x1004, 0x2102);
        put_half(&mut fake, 0x1006, 0x2203);
        put_half(&mut fake, 0x1008, 0x2333);
        let vector = 0x201u32.to_le_bytes();
        for (index, byte) in vector.iter().enumerate() {
            fake.mem.insert(64 + index as u32, *byte);
        }
        let sp = 0x2000_1000u64;
        fake.regs[1] = sp;
        fake.regs[2] = sp;
        fake.regs[3] = sp;
        fake.regs[4] = 1 << 24;
        fake.regs[9] = 0xFFFF_FFFF;
        fake.regs[11] = 0x10;

        let mut eng = Engine::new();
        eng.bind(&JigBind {
            uc: &mut fake as *mut FakeCore as u64,
            mem_read: fake_read as *const () as usize as u64,
            mem_write: fake_write as *const () as usize as u64,
            reg_read: fake_reg_read as *const () as usize as u64,
            reg_write: fake_reg_write as *const () as usize as u64,
            hook_add: 0,
            emu_stop: 0,
            reg_sp: 1,
            reg_msp: 2,
            reg_psp: 3,
            reg_xpsr: 4,
            reg_primask: 5,
            reg_basepri: 6,
            reg_faultmask: 7,
            reg_pc: 8,
            gate: 0,
            step_gate: 0,
            reg_lr: 9,
            reg_control: 10,
            reg_r0: 11,
        });
        eng.hostless = true;
        eng.armed = true;
        eng.ext_enabled[0] = 1;
        eng.pend_irq(0);
        assert_eq!(
            enclosing_it_end(0x1004, |pc| {
                let lo = fake.mem.get(&pc).copied().unwrap_or(0);
                let hi = fake.mem.get(&(pc + 1)).copied().unwrap_or(0);
                Some(u16::from_le_bytes([lo, hi]))
            }),
            Some(0x1008)
        );

        let slow = eng.consider_block(0x1004, 2);
        assert_eq!(eng.exc_entries, 0, "fast path must not enter mid-IT (slow={slow})");
        assert_eq!(eng.active[16], 0);
        assert_eq!(eng.it_end, 0x1008);

        eng.stepping = true;
        eng.on_native_insn(0x1004, 2);
        eng.on_native_insn(0x1006, 2);
        assert_eq!(eng.exc_entries, 0, "predicated instructions stay in thread");
        assert_eq!(eng.active[16], 0);

        eng.on_native_insn(0x1008, 2);
        assert_eq!(eng.exc_entries, 1);
        assert_eq!(eng.active[16], 1);
        assert_eq!(eng.it_end, 0);
        let frame = 0x2000_0FE0u32;
        assert_eq!(
            read_word(&fake, frame + 24),
            0x1008,
            "stacked PC is the instruction after the IT block"
        );
    }

    fn put_word(fake: &mut FakeCore, addr: u32, word: u32) {
        for (index, byte) in word.to_le_bytes().iter().enumerate() {
            fake.mem.insert(addr + index as u32, *byte);
        }
    }

    fn predicated_exc_return_engine(
        fake: &mut FakeCore,
        exc_return: u32,
        z_set: bool,
    ) -> Engine {
        // it eq ; bxeq lr ; movs r0, #1
        put_half(fake, 0x1000, 0xBF08);
        put_half(fake, 0x1002, 0x4770);
        put_half(fake, 0x1004, 0x2001);
        let frame = 0x2000_0FE0u32;
        let stacked_pc = 0x0800_1234u32;
        for (slot, word) in [0u32, 0, 0, 0, 0, 0xFFFF_FFF9, stacked_pc, 1 << 24]
            .into_iter()
            .enumerate()
        {
            put_word(fake, frame + (slot as u32) * 4, word);
        }
        let sp = frame as u64;
        fake.regs[1] = sp;
        fake.regs[2] = sp;
        fake.regs[3] = sp;
        let mut xpsr = (1 << 24) | 11;
        if z_set {
            xpsr |= 1 << 30;
        }
        // IT EQ leaves ITSTATE in xPSR while the predicated BX is current.
        xpsr |= 0x0800;
        fake.regs[4] = xpsr;
        fake.regs[8] = 0x1001;
        fake.regs[9] = exc_return as u64;
        fake.regs[10] = 0;
        fake.regs[11] = 0;

        let mut eng = Engine::new();
        bind_fake(&mut eng, fake);
        eng.hostless = true;
        eng.armed = true;
        eng.stepping = true;
        eng.in_handler = true;
        eng.active[11] = 1;
        eng
    }

    #[test]
    fn predicated_bxeq_lr_takes_exc_return_when_z_is_set() {
        for exc_return in [0xFFFF_FFFDu32, 0xFFFF_FFF9] {
            let mut fake = FakeCore {
                mem: std::collections::BTreeMap::new(),
                regs: [0; 32],
            };
            let mut eng = predicated_exc_return_engine(&mut fake, exc_return, true);
            if exc_return == 0xFFFF_FFFD {
                fake.regs[10] = 2;
                fake.regs[3] = 0x2000_0FE0;
            }
            eng.on_native_insn(0x1000, 2);
            assert_eq!(eng.it_end, 0x1004, "IT EQ opens a one-instruction span");
            eng.on_native_insn(0x1002, 2);
            assert!(!eng.fault, "{}", eng.fault_text);
            assert_eq!(eng.exc_returns, 1, "Z=1 must take EXC_RETURN {exc_return:#x}");
            assert_eq!(eng.it_end, 0, "taken return leaves the IT span");
            assert_eq!(fake.regs[8] & !1, 0x0800_1234);
            assert_eq!(fake.regs[4] & ITSTATE, 0, "redirect clears ITSTATE");
        }
    }

    #[test]
    fn predicated_bxeq_lr_skips_exc_return_when_z_is_clear() {
        for exc_return in [0xFFFF_FFFDu32, 0xFFFF_FFF9] {
            let mut fake = FakeCore {
                mem: std::collections::BTreeMap::new(),
                regs: [0; 32],
            };
            let mut eng = predicated_exc_return_engine(&mut fake, exc_return, false);
            if exc_return == 0xFFFF_FFFD {
                fake.regs[10] = 2;
                fake.regs[3] = 0x2000_0FE0;
            }
            let lr_before = fake.regs[9];
            let pc_before = fake.regs[8];
            eng.on_native_insn(0x1000, 2);
            eng.on_native_insn(0x1002, 2);
            assert!(!eng.fault, "{}", eng.fault_text);
            assert_eq!(eng.exc_returns, 0, "Z=0 must skip EXC_RETURN {exc_return:#x}");
            assert_eq!(fake.regs[9], lr_before, "skipped return must not clobber LR");
            assert_eq!(fake.regs[8], pc_before, "skipped return must not clobber PC");
            assert_eq!(eng.it_end, 0x1004);
            eng.on_native_insn(0x1004, 2);
            assert!(!eng.fault, "{}", eng.fault_text);
            assert_eq!(eng.exc_returns, 0);
            assert_eq!(fake.regs[9], lr_before);
        }
    }

    #[test]
    fn hostless_exc_return_stops_before_the_unstacked_lr_is_used() {
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        let mut eng = predicated_exc_return_engine(&mut fake, 0xFFFF_FFF9, true);
        // Thread LR was a scratch constant. `bxeq lr` retires against the
        // stacked PC, then the real LR is restored with no emulator stop.
        put_word(&mut fake, 0x2000_0FE0 + 20, 0x1032_0000);
        eng.on_native_insn(0x1000, 2);
        eng.on_native_insn(0x1002, 2);
        assert!(!eng.fault, "{}", eng.fault_text);
        assert_eq!(eng.exc_returns, 1);
        assert_eq!(fake.regs[9], 0x0800_1235, "bx lr sees the stacked return PC");
        assert_eq!(eng.exc_return_stops, 0);
        eng.consider_block(0x0800_1234, 2);
        assert_eq!(fake.regs[9], 0x1032_0000, "thread LR stays the scratch value");
        assert_eq!(fake.regs[8] & !1, 0x0800_1234);
        assert_ne!(fake.regs[4] & (1 << 24), 0, "xPSR.T stays set");
        assert_eq!(eng.take_redirect_restart(), None);
    }

    #[test]
    fn hostless_exc_return_with_mapped_thumb_lr_does_not_stop() {
        for thread_lr in [0x0800_0101, 0x2000_0101, 0, 0xFFFF_FFFF] {
            let mut fake = FakeCore {
                mem: std::collections::BTreeMap::new(),
                regs: [0; 32],
            };
            let mut eng = predicated_exc_return_engine(&mut fake, 0xFFFF_FFF9, true);
            put_word(&mut fake, 0x2000_0FE0 + 20, thread_lr);
            eng.on_native_insn(0x1000, 2);
            eng.on_native_insn(0x1002, 2);
            assert!(!eng.fault, "{}", eng.fault_text);
            assert_eq!(eng.exc_returns, 1);
            assert_eq!(eng.exc_return_stops, 0, "lr {thread_lr:#x}");
            eng.consider_block(0x0800_1234, 2);
            assert_eq!(fake.regs[9], u64::from(thread_lr));
            assert_eq!(eng.take_redirect_restart(), None);
        }
    }

    #[test]
    fn hostless_redirect_miss_records_the_resume_pc() {
        let mut eng = Engine::new();
        eng.armed = true;
        eng.hostless = true;
        eng.redirect_valid = true;
        eng.redirect_pc = 0x2001;
        assert!(!eng.consider_block(0x1000, 2));
        assert!(!eng.redirect_valid);
        assert_eq!(eng.take_redirect_restart(), Some(0x2000));
        assert_eq!(eng.take_redirect_restart(), None);

        eng.redirect_valid = true;
        eng.redirect_pc = 0x3000;
        assert!(!eng.consider_block(0x1000, 2));
        eng.arm_run();
        assert_eq!(eng.take_redirect_restart(), None);

        eng.armed = true;
        eng.hostless = true;
        eng.redirect_valid = true;
        eng.redirect_pc = 0x1000;
        assert!(!eng.consider_block(0x1000, 2));
        assert!(!eng.redirect_valid);
        assert_eq!(eng.take_redirect_restart(), None);

        eng.hostless = false;
        eng.armed = true;
        eng.redirect_valid = true;
        eng.redirect_pc = 0x2000;
        assert!(!eng.consider_block(0x1004, 2));
        assert_eq!(eng.take_redirect_restart(), None);
    }

    #[test]
    fn f1_rcc_pll2_and_pll3_ready_follow_their_enables() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo { base: 0x4002_1000, size: 0x400, kind: 0, hse: 8_000_000, hsi: 8_000_000 });
        assert!(matches!(eng.on_mmio_write(0x4002_1000, 4, (1 << 26) | (1 << 28) | 1), Effect::Done));
        let cr = eng.on_mmio_read(0x4002_1000, 4).unwrap();
        assert_ne!(cr & (1 << 27), 0, "PLL2RDY follows PLL2ON (F105/F107)");
        assert_ne!(cr & (1 << 29), 0, "PLL3RDY follows PLL3ON");
        assert!(matches!(eng.on_mmio_write(0x4002_1000, 4, 1), Effect::Done));
        assert_eq!(eng.on_mmio_read(0x4002_1000, 4).unwrap() & (0b101 << 27), 0);
    }

    #[test]
    fn rtc_write_flags_drop_while_the_wakeup_timer_or_alarm_runs() {
        let mut eng = Engine::new();
        eng.add_f4(F4_RTC, 0x4000_2800, 0x400, 0).unwrap();
        let (cr, isr) = (0x4000_2808u32, 0x4000_280Cu32);
        assert_eq!(eng.on_mmio_read(isr, 4).unwrap() & 0x27, 0x27, "reset: ALRAWF ALRBWF WUTWF RSF");
        assert!(matches!(eng.on_mmio_write(cr, 4, 1 << 10), Effect::Done)); // WUTE
        assert_eq!(eng.on_mmio_read(isr, 4).unwrap() & 0x7, 0b011, "WUTWF drops while WUTE is set");
        assert!(matches!(eng.on_mmio_write(cr, 4, 1 << 8), Effect::Done)); // ALRAE
        assert_eq!(eng.on_mmio_read(isr, 4).unwrap() & 0x7, 0b110, "ALRAWF drops while ALRAE is set");
        assert!(matches!(eng.on_mmio_write(cr, 4, 0), Effect::Done));
        assert_eq!(eng.on_mmio_read(isr, 4).unwrap() & 0x7, 0x7);
    }

    #[test]
    fn rcc_csr_soft_reset_and_rtc_backup_domain() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_3800,
            size: 0x400,
            kind: 1,
            hse: 8_000_000,
            hsi: 16_000_000,
        });
        let rtc_idx = eng.add_f4(F4_RTC, 0x4000_2800, 0x400, 0).unwrap();
        let pwr_idx = eng.add_f4(F4_PWR, 0x4000_7000, 0x400, 0).unwrap();
        assert!(eng.is_backup_domain_device(rtc_idx as u32));
        assert!(!eng.is_backup_domain_device(pwr_idx as u32));

        // RTC backup registers 0x50..=0x9C store and read back 32-bit values.
        assert!(matches!(
            eng.on_mmio_write(0x4000_2854, 4, 0x007A_1200),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4000_2854, 4), Some(0x007A_1200));

        // Soft reset sets RCC_CSR.SFTRSTF (bit 28), and RMVF (bit 24) clears it.
        eng.mark_rcc_soft_reset();
        assert_ne!(eng.on_mmio_read(0x4002_3874, 4).unwrap() & (1 << 28), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3874, 4, 1 << 24),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3874, 4).unwrap() & (1 << 28), 0);
    }

    #[test]
    fn usart_rx_active_tracks_enable_rxneie_and_polls() {
        let mut eng = Engine::new();
        let idx = eng.add_usart(&JigUsartInfo {
            base: 0x4000_4400,
            size: 0x400,
            data_off: 0x04,
            status_off: 0x00,
            tx_empty: 1 << 7,
            tx_complete: 1 << 6,
            rx_ready: 1 << 5,
            rx_irq: 38,
            rx_level: 1,
            cr1_off: 0x0C,
            txeie: 1 << 7,
            tcie: 1 << 6,
            tx_irq: 38,
            tx_model: 1,
            linked: 0,
            paced: 0,
        }) as u32;
        if let Dev::Usart(u) = &mut eng.devs[idx as usize] { u.controls.push((0x0C, 0)); }
        assert_eq!(eng.usart_rx_active(idx), (false, false, 0));
        // Enable UE (bit 13) + RE (bit 2) + RXNEIE (bit 5).
        assert!(matches!(
            eng.on_mmio_write(0x4000_440C, 4, (1 << 13) | (1 << 2) | (1 << 5)),
            Effect::Uart(_) | Effect::Done
        ));
        let _ = eng.on_mmio_read(0x4000_4400, 4);
        assert_eq!(eng.usart_rx_active(idx), (true, true, 1));
    }

    #[test]
    fn hostless_fast_path_fp_and_thread_returns() {
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        // 0x1000: 32-bit FPU insn (vadd.f32 s0, s0, s1 -> 0xEE30, 0x0A20)
        put_half(&mut fake, 0x1000, 0xEE30);
        put_half(&mut fake, 0x1002, 0x0A20);
        // 0x1010: bx lr (0x4770)
        put_half(&mut fake, 0x1010, 0x4770);
        // 0x1020: IT EQ (0xBF08) + MOV R0, R0 (0x4600)
        put_half(&mut fake, 0x1020, 0xBF08);
        put_half(&mut fake, 0x1022, 0x4600);

        let mut eng = Engine::new();
        eng.bind(&JigBind {
            uc: &mut fake as *mut FakeCore as u64,
            mem_read: fake_read as *const () as usize as u64,
            mem_write: fake_write as *const () as usize as u64,
            reg_read: fake_reg_read as *const () as usize as u64,
            reg_write: fake_reg_write as *const () as usize as u64,
            hook_add: 0,
            emu_stop: 0,
            reg_msp: 1,
            reg_psp: 2,
            reg_sp: 3,
            reg_xpsr: 4,
            reg_primask: 5,
            reg_basepri: 6,
            reg_faultmask: 7,
            reg_pc: 8,
            gate: 0,
            step_gate: 0,
            reg_lr: 9,
            reg_control: 10,
            reg_r0: 11,
        });
        eng.hostless = true;
        eng.armed = true;
        eng.fpu = true;

        // FP block stays fast when CP10/11 enabled, FPCA=1, LSPACT=0.
        eng.cpacr = 0x00F0_0000;
        eng.fpca = true;
        eng.fpccr = 0;
        assert!(!eng.consider_block(0x1000, 4), "ready FP block should stay on fast path");

        // FP block yields when FPCA=0 (needs 0->1 transition).
        eng.fpca = false;
        assert!(eng.consider_block(0x1000, 4), "FPCA=0 must yield for lazy/FPCA tracking");

        // FP block yields when LSPACT=1 (needs lazy stacking).
        eng.fpca = true;
        eng.fpccr = 1;
        assert!(eng.consider_block(0x1000, 4), "LSPACT=1 must yield for lazy stacking");

        // FP block yields when CP10/CP11 disabled.
        eng.fpccr = 0;
        eng.cpacr = 0;
        assert!(eng.consider_block(0x1000, 4), "disabled CP10/11 must yield");

        // Restore ready FP state.
        eng.cpacr = 0x00F0_0000;

        // Thread-mode return stays on fast path; handler-mode return yields/steps.
        eng.in_handler = false;
        assert!(!eng.consider_block(0x1010, 2), "thread-mode bx lr should stay on fast path");
        eng.in_handler = true;
        assert!(eng.consider_block(0x1010, 2), "handler-mode bx lr must yield for EXC_RETURN");
        eng.in_handler = false;

        // Straight-line IT block with no pending IRQ stays on fast path.
        assert!(!eng.consider_block(0x1020, 4), "straight-line IT block should stay on fast path");
    }

    const SYST_CSR: u32 = 0xE000_E010;
    const SYST_RVR: u32 = 0xE000_E014;
    const SYST_CVR: u32 = 0xE000_E018;
    const SYST_ENABLE: u32 = 1;
    const SYST_TICKINT: u32 = 2;
    const SYST_CLKSOURCE: u32 = 4;
    const SYST_COUNTFLAG: u32 = 1 << 16;

    fn systick_engine() -> Engine {
        let mut eng = Engine::new();
        eng.add_systick(&JigTickInfo {
            base: SYST_CSR,
            size: 0x10,
            calib: 0x00FF_FFFF,
        });
        eng
    }

    fn program_systick(eng: &mut Engine, reload: u32) {
        assert!(eng.guest_write(SYST_RVR, 4, reload));
        assert!(eng.guest_write(SYST_CVR, 4, 0));
        assert!(eng.guest_write(
            SYST_CSR,
            4,
            SYST_ENABLE | SYST_TICKINT | SYST_CLKSOURCE
        ));
    }

    #[test]
    fn systick_cvr_write_clears_countflag() {
        let mut eng = systick_engine();
        program_systick(&mut eng, 2);
        // Reload (1) + 1→0 (2) sets COUNTFLAG; the next clock reloads again.
        eng.clock_chunk(1, 3);
        let mut state = JigSystickState {
            ctrl: 0,
            load: 0,
            val: 0,
            countflag: 0,
            irq_pending: 0,
        };
        assert!(eng.store_systick(0, &mut state));
        assert_eq!(state.countflag, 1);
        assert!(eng.guest_write(SYST_CVR, 4, 0x55));
        assert!(eng.store_systick(0, &mut state));
        assert_eq!(state.countflag, 0);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(0));
        assert_eq!(eng.on_mmio_read(SYST_CSR, 4).unwrap() & SYST_COUNTFLAG, 0);
    }

    #[test]
    fn systick_reload_from_zero_skips_irq_until_one_to_zero() {
        let mut eng = systick_engine();
        program_systick(&mut eng, 3);
        // First clock reloads CVR from RVR. COUNTFLAG and the exception stay clear.
        eng.clock_chunk(1, 1);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(3));
        assert_eq!(eng.on_mmio_read(SYST_CSR, 4).unwrap() & SYST_COUNTFLAG, 0);
        assert!(!eng.systick_nvic);
        let mut state = JigSystickState {
            ctrl: 0,
            load: 0,
            val: 0,
            countflag: 0,
            irq_pending: 0,
        };
        assert!(eng.store_systick(0, &mut state));
        assert_eq!(state.irq_pending, 0);

        // Reload value 3 needs three further clocks for the 1→0 transition.
        eng.clock_chunk(1, 2);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(1));
        assert!(!eng.systick_nvic);
        eng.clock_chunk(1, 1);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(0));
        assert_ne!(eng.on_mmio_read(SYST_CSR, 4).unwrap() & SYST_COUNTFLAG, 0);
        assert!(eng.systick_nvic);
        assert!(eng.store_systick(0, &mut state));
        assert_eq!(state.irq_pending, 1);
    }

    #[test]
    fn systick_virtual_us_chunk_does_not_fire_on_the_initial_reload() {
        let mut eng = systick_engine();
        eng.configure(&JigConfig {
            block_rejoin: 0,
            virtual_us: 1,
            hold: 0,
            fpu: 0,
            cpi: 1,
            cpu_hz: 1_000_000,
            denom: 1_000_000,
            max_instructions: 0,
            trace_limit: 0,
            poll_enabled: 0,
            poll_threshold: 0,
        });
        program_systick(&mut eng, 4);
        let cycles = eng.take_cycles(1);
        assert_eq!(cycles, 1);
        eng.clock_chunk(1, cycles);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(4));
        assert!(!eng.systick_nvic);
        eng.clock_chunk(1, 4);
        assert_eq!(eng.on_mmio_read(SYST_CVR, 4), Some(0));
        assert!(eng.systick_nvic);
    }

    const I2C_RXNE: u32 = 1 << 6;
    const I2C_BTF: u32 = 1 << 2;
    const I2C_ACK: u32 = 1 << 10;
    const I2C_POS: u32 = 1 << 11;

    fn i2c_clear_addr(eng: &mut Engine, base: u32) {
        let _ = eng.on_mmio_read(base + 0x14, 4);
        let _ = eng.on_mmio_read(base + 0x18, 4);
    }

    fn i2c_begin_master_read(eng: &mut Engine, base: u32) {
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_ACK),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_ACK | I2C_START),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_SB, 0);
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0xA1),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
    }

    #[test]
    fn i2c_master_rx_one_byte_keeps_rxne_after_stop() {
        let mut eng = bus_engine();
        let base = 0x2000u32;
        i2c_begin_master_read(&mut eng, base);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE),
            Effect::Done
        ));
        i2c_clear_addr(&mut eng, base);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));
    }

    #[test]
    fn i2c_master_rx_two_bytes_sets_btf_then_stop() {
        let mut eng = bus_engine();
        let base = 0x2000u32;
        i2c_begin_master_read(&mut eng, base);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_POS),
            Effect::Done
        ));
        i2c_clear_addr(&mut eng, base);
        let sr1 = eng.on_mmio_read(base + 0x14, 4).unwrap();
        assert_ne!(sr1 & I2C_BTF, 0);
        assert_ne!(sr1 & I2C_RXNE, 0);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_POS | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));
    }

    #[test]
    fn i2c_master_rx_multi_byte_uses_rxne_then_btf() {
        let mut eng = bus_engine();
        let base = 0x2000u32;
        i2c_begin_master_read(&mut eng, base);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_ACK),
            Effect::Done
        ));
        i2c_clear_addr(&mut eng, base);
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));
    }

    #[test]
    fn i2c_master_rx_ack_set_just_after_addr_clears_still_receives_more_bytes() {
        // Bare-metal reads often set ACK after clearing ADDR. The hardware
        // samples ACK at the end of the first byte, so that byte is ACKed.
        let base = 0x2000u32;
        let mut eng = bus_engine();
        i2c_begin_master_read(&mut eng, base);
        assert!(matches!(eng.on_mmio_write(base, 4, I2C_PE), Effect::Done));
        i2c_clear_addr(&mut eng, base);
        let snap = eng.capture_buses();
        assert!(matches!(eng.on_mmio_write(base, 4, I2C_PE | I2C_ACK), Effect::Done));
        let sr1 = eng.on_mmio_read(base + 0x14, 4).unwrap();
        assert_ne!(sr1 & I2C_RXNE, 0);
        assert_ne!(sr1 & I2C_BTF, 0, "the ACKed first byte lets a second one in");
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_RXNE, 0, "more bytes follow");

        // The undecided first byte survives a snapshot.
        assert!(eng.restore_buses(&snap));
        assert!(matches!(eng.on_mmio_write(base, 4, I2C_PE | I2C_ACK), Effect::Done));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0, "restore keeps the pending decision");
        let state = match eng.capture_buses().iter().find_map(|snap| match snap {
            BusSnap::I2c { state, .. } => Some(state.rx_full),
            _ => None,
        }) {
            Some(bits) => bits,
            None => panic!("i2c snap"),
        };
        assert_eq!(state & 0b110, 0b010, "decided: shifter full, nothing pending");
    }

    #[test]
    fn i2c_master_tx_dr_write_sets_btf_then_stop_allows_a_later_read() {
        let mut eng = bus_engine();
        let base = 0x2000u32;
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_START),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0xA0),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_ADDR, 0);
        i2c_clear_addr(&mut eng, base);
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0x11),
            Effect::Done
        ));
        let sr1 = eng.on_mmio_read(base + 0x14, 4).unwrap();
        assert_ne!(sr1 & I2C_TXE, 0);
        assert_ne!(sr1 & I2C_BTF, 0);
        assert!(matches!(
            eng.on_mmio_write(base + 0x10, 4, 0x22),
            Effect::Done
        ));
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));

        i2c_begin_master_read(&mut eng, base);
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE),
            Effect::Done
        ));
        i2c_clear_addr(&mut eng, base);
        assert_ne!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_RXNE, 0);
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & I2C_BTF, 0);
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0xFF));
        assert!(matches!(
            eng.on_mmio_write(base, 4, I2C_PE | I2C_STOP),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x18, 4), Some(0));
    }

    #[test]
    fn l1_rcc_csr_sets_lsi_and_lse_ready_bits() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_3800,
            size: 0x400,
            kind: 2,
            hse: 8_000_000,
            hsi: 16_000_000,
        });
        eng.set_cells(
            0,
            &[
                JigCell { off: 0, val: 0x300 },
                JigCell { off: 4, val: 0x0000_B000 },
            ],
        );
        let cr = eng.on_mmio_read(0x4002_3800, 4).unwrap();
        assert_ne!(cr & (1 << 8), 0);
        assert_ne!(cr & (1 << 9), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3800, 4, cr | 1 | (1 << 16) | (1 << 24)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x4002_3800, 4).unwrap();
        assert_ne!(cr & (1 << 1), 0);
        assert_ne!(cr & (1 << 17), 0);
        assert_ne!(cr & (1 << 25), 0);
        assert!(matches!(eng.on_mmio_write(0x4002_3808, 4, 1), Effect::Done));
        assert_eq!((eng.on_mmio_read(0x4002_3808, 4).unwrap() >> 2) & 3, 1);
        assert_eq!(eng.on_mmio_read(0x4002_3874, 4).unwrap() & (1 << 1), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3834, 4, 1),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3834, 4).unwrap() & 3, 3);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3834, 4, 1 | (1 << 8)),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3834, 4).unwrap() & (0x3 | (0x3 << 8)), 0x3 | (0x3 << 8));
        eng.mark_rcc_soft_reset();
        assert_ne!(eng.on_mmio_read(0x4002_3834, 4).unwrap() & (1 << 28), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3834, 4, (1 << 24) | 1 | (1 << 8)),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_3834, 4).unwrap() & (1 << 28), 0);
    }

    #[test]
    fn l4_rcc_follows_hsi_hse_msi_and_pll_ready_bits() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_1000,
            size: 0x400,
            kind: 3,
            hse: 8_000_000,
            hsi: 16_000_000,
        });
        eng.set_cells(
            0,
            &[JigCell {
                off: 0,
                val: 0x0000_0003,
            }],
        );
        let cr = eng.on_mmio_read(0x4002_1000, 4).unwrap();
        assert_ne!(cr & (1 << 1), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_1000, 4, cr | (1 << 8) | (1 << 16) | (1 << 24)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x4002_1000, 4).unwrap();
        assert_eq!(cr & (1 << 9), 0, "HSIKERON stays clear when only HSION is set");
        assert_ne!(cr & (1 << 10), 0, "HSIRDY follows HSION");
        assert_ne!(cr & (1 << 17), 0);
        assert_ne!(cr & (1 << 25), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_1000, 4, cr | (1 << 26) | (1 << 28)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x4002_1000, 4).unwrap();
        assert_ne!(cr & (1 << 27), 0, "PLLSAI1RDY follows PLLSAI1ON");
        assert_ne!(cr & (1 << 29), 0, "PLLSAI2RDY follows PLLSAI2ON");
        assert!(matches!(eng.on_mmio_write(0x4002_1008, 4, 1), Effect::Done));
        assert_eq!((eng.on_mmio_read(0x4002_1008, 4).unwrap() >> 2) & 3, 1);
        assert!(matches!(
            eng.on_mmio_write(0x4002_1094, 4, 1 | (1 << 8)),
            Effect::Done
        ));
        assert_eq!(
            eng.on_mmio_read(0x4002_1094, 4).unwrap() & (0x3 | (0x3 << 8)),
            0x3 | (0x3 << 8)
        );
    }

    fn bind_fake(eng: &mut Engine, fake: &mut FakeCore) {
        eng.bind(&JigBind {
            uc: fake as *mut FakeCore as u64,
            mem_read: fake_read as *const () as usize as u64,
            mem_write: fake_write as *const () as usize as u64,
            reg_read: fake_reg_read as *const () as usize as u64,
            reg_write: fake_reg_write as *const () as usize as u64,
            hook_add: 0,
            emu_stop: 0,
            reg_sp: 1,
            reg_msp: 2,
            reg_psp: 3,
            reg_xpsr: 4,
            reg_primask: 5,
            reg_basepri: 6,
            reg_faultmask: 7,
            reg_pc: 8,
            gate: 0,
            step_gate: 0,
            reg_lr: 9,
            reg_control: 10,
            reg_r0: 11,
        });
    }

    fn clock_fixture() -> Engine {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32: 0,
            apb2: 0,
            rcc_index: -1,
        });
        eng.add_adc(
            &JigAdcInfo {
                base: 0x4001_2400,
                size: 0x400,
                irq: 18,
                default_sample: 0x123,
                nchan: 0,
            },
            &[],
        );
        eng.add_usart(&JigUsartInfo {
            base: 0x4001_3800,
            size: 0x400,
            data_off: 4,
            status_off: 0,
            tx_empty: 0x80,
            tx_complete: 0x40,
            rx_ready: 0x20,
            rx_irq: 37,
            rx_level: 1,
            cr1_off: 0x0C,
            txeie: 0x80,
            tcie: 0x40,
            tx_irq: 37,
            tx_model: 1,
            paced: 0,
            linked: 0,
        });
        eng.add_systick(&JigTickInfo {
            base: SYST_CSR,
            size: 0x10,
            calib: 0x00FF_FFFF,
        });
        eng.add_dwt(&JigTickInfo {
            base: 0xE000_1000,
            size: 0x10,
            calib: 0,
        });
        eng
    }

    fn arm_clock_fixture(eng: &mut Engine) {
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, 3));
        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_000C, 4, 1));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        assert!(eng.guest_write(0x4001_2404, 4, 1 << 8));
        assert!(eng.guest_write(0x4001_242C, 4, 1 << 20));
        assert!(eng.guest_write(0x4001_2408, 4, 1 | 2 | (1 << 22)));
        if let Dev::Usart(uart) = &mut eng.devs[eng.uart_index[0]] {
            uart.rx.push(0x5A);
            uart.phase = PHASE_STAGED;
            uart.txe = false;
            uart.tc = false;
            uart.quiet = false;
        }
        program_systick(eng, 4);
        assert!(eng.guest_write(0xE000_1000, 4, 1));
        // Drop the EOC latch so the next clock can advance the conversion.
        let _ = eng.on_mmio_read(0x4001_244C, 4);
        eng.ext_enabled[28] = 1;
        eng.ext_enabled[18] = 1;
        eng.ext_enabled[37] = 1;
        eng.refresh_clock_live();
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ClockView {
        cycle_acc: u64,
        tim_acc: u64,
        tim_cnt: u32,
        tim_sr: u32,
        adc_sr: u32,
        adc_dr: u32,
        adc_seq: u32,
        adc_armed: bool,
        uart_phase: u32,
        uart_armed: bool,
        systick_val: u32,
        systick_flag: bool,
        systick_irq: bool,
        systick_nvic: bool,
        dwt: u32,
        pending_tim: u8,
        pending_uart: u8,
        pending_count: u32,
        pending_len: u16,
    }

    fn capture_clock_view(eng: &Engine) -> ClockView {
        let (tim_acc, tim_cnt, tim_sr) = match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => (tim.acc, tim.cells.get(0x24), tim.cells.get(0x10)),
            _ => panic!("timer"),
        };
        let (adc_sr, adc_dr, adc_seq, adc_armed) = match &eng.devs[eng.adc_index[0]] {
            Dev::Adc(adc) => (adc.sr, adc.dr, adc.seq_index, adc.armed),
            _ => panic!("adc"),
        };
        let (uart_phase, uart_armed) = match &eng.devs[eng.uart_index[0]] {
            Dev::Usart(uart) => (uart.phase, uart.armed),
            _ => panic!("uart"),
        };
        let (systick_val, systick_flag, systick_irq) = match &eng.devs[eng.systick_index.unwrap()] {
            Dev::SysTick(st) => (st.val, st.countflag, st.irq_pending),
            _ => panic!("systick"),
        };
        let dwt = match &eng.devs[eng.dwt_index.unwrap()] {
            Dev::Dwt(dwt) => dwt.cyccnt,
            _ => panic!("dwt"),
        };
        ClockView {
            cycle_acc: eng.cycle_acc,
            tim_acc,
            tim_cnt,
            tim_sr,
            adc_sr,
            adc_dr,
            adc_seq,
            adc_armed,
            uart_phase,
            uart_armed,
            systick_val,
            systick_flag,
            systick_irq,
            systick_nvic: eng.systick_nvic,
            dwt,
            pending_tim: eng.ext_pending[28],
            pending_uart: eng.ext_pending[37],
            pending_count: eng.ext_pending_count,
            pending_len: eng.pending_len,
        }
    }

    #[test]
    fn clock_snapshot_rollback_restores_timer_systick_adc_uart_and_pending() {
        let mut eng = clock_fixture();
        arm_clock_fixture(&mut eng);
        let before = capture_clock_view(&eng);
        let adc_seq_before = match &eng.devs[eng.adc_index[0]] {
            Dev::Adc(adc) => adc.sequence.clone(),
            _ => panic!("adc"),
        };
        eng.snap_clocks();
        eng.clocks_saved = true;
        eng.cycle_acc = eng.cycle_acc.wrapping_add(9);
        eng.clock_chunk(4, 8);
        eng.pend_irq(28);
        assert_ne!(capture_clock_view(&eng), before);
        eng.restore_clocks();
        assert_eq!(capture_clock_view(&eng), before);
        match &eng.devs[eng.adc_index[0]] {
            Dev::Adc(adc) => assert_eq!(adc.sequence, adc_seq_before),
            _ => panic!("adc"),
        }
        // A second reused snapshot still restores after another mutation.
        eng.snap_clocks();
        eng.clocks_saved = true;
        eng.clock_chunk(2, 4);
        eng.restore_clocks();
        assert_eq!(capture_clock_view(&eng), before);
    }

    #[test]
    fn clock_chunk_advances_timer_adc_uart_systick_and_dwt() {
        let mut eng = clock_fixture();
        arm_clock_fixture(&mut eng);
        let before = capture_clock_view(&eng);
        let _ = eng.on_mmio_read(0x4001_244C, 4);
        eng.clock_chunk(2, 4);
        let after = capture_clock_view(&eng);
        assert_ne!(after.tim_sr, before.tim_sr, "timer update flag");
        assert_eq!(eng.ext_pending[28], 1, "timer irq");
        assert_ne!(after.uart_phase, before.uart_phase, "uart phase");
        assert_ne!(after.dwt, before.dwt, "dwt cyccnt");
        assert_eq!(eng.ext_pending[37], 1, "uart rx irq");
        // A conversion takes its sampling time plus 12.5 ADC clocks, which is
        // longer than the 4-cycle chunk above. Advance one full conversion on
        // a fresh fixture so the other assertions keep their timing.
        {
            let mut adc_eng = clock_fixture();
            arm_clock_fixture(&mut adc_eng);
            let adc_before = capture_clock_view(&adc_eng);
            let _ = adc_eng.on_mmio_read(0x4001_244C, 4);
            let index = adc_eng.adc_index[0];
            let cycles = adc_eng.adc_conversion_cycles(index);
            adc_eng.clock_chunk(2, cycles);
            assert_ne!(capture_clock_view(&adc_eng).adc_seq, adc_before.adc_seq, "adc sequence index");
        }
        eng.clock_chunk(1, 8);
        assert!(eng.systick_nvic);
        match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => assert!(tim.cells.get(0x24) <= 3),
            _ => panic!("timer"),
        }
    }

    #[test]
    fn pending_exception_fast_path_matches_masked_and_unmasked_cases() {
        let mut eng = Engine::new();
        assert_eq!(eng.pending_exception(), Ok(None));

        eng.ext_enabled[3] = 1;
        eng.pend_irq(3);
        assert_eq!(eng.pending_exception(), Err(()));

        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        fake.regs[4] = 1 << 24;
        bind_fake(&mut eng, &mut fake);
        assert_eq!(eng.pending_exception(), Ok(Some(19)));

        fake.regs[5] = 1;
        assert_eq!(eng.pending_exception(), Ok(None));
        fake.regs[5] = 0;

        eng.ext_prio[3] = 0x80;
        fake.regs[6] = 0x20;
        assert_eq!(eng.pending_exception(), Ok(None));
        fake.regs[6] = 0;
        assert_eq!(eng.pending_exception(), Ok(Some(19)));

        fake.regs[7] = 1;
        assert_eq!(eng.pending_exception(), Ok(None));
        fake.regs[7] = 0;

        eng.ext_enabled[3] = 0;
        assert_eq!(eng.pending_exception(), Ok(None));
        eng.ext_enabled[3] = 1;
        eng.active[19] = 1;
        eng.in_handler = true;
        assert_eq!(eng.pending_exception(), Ok(None));
        eng.active[19] = 0;
        eng.in_handler = false;

        eng.systick_nvic = true;
        assert_eq!(eng.pending_exception(), Ok(Some(15)));
        fake.regs[5] = 1;
        // SysTick priority defaults to 0, so PRIMASK still masks it.
        assert_eq!(eng.pending_exception(), Ok(None));
    }

    #[test]
    fn consider_block_rollback_restores_clocks_when_entry_fails() {
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        put_half(&mut fake, 0x1000, 0xBF00);
        put_half(&mut fake, 0x1002, 0xBF00);
        fake.regs[1] = 0x2000_1000;
        fake.regs[2] = 0x2000_1000;
        fake.regs[3] = 0x2000_1000;
        fake.regs[4] = 1 << 24;
        fake.regs[9] = 0xFFFF_FFFF;
        fake.regs[11] = 0x10;

        let mut eng = clock_fixture();
        bind_fake(&mut eng, &mut fake);
        eng.armed = true;
        eng.hostless = true;
        assert!(eng.add_rx_range(0x1000, 0x1100));
        arm_clock_fixture(&mut eng);
        eng.ext_enabled[3] = 1;
        eng.pend_irq(3);
        let before = capture_clock_view(&eng);
        // Leave the vector table empty so exception entry fails and rolls back.
        let slow = eng.consider_block(0x1000, 4);
        assert!(slow);
        assert_eq!(eng.exc_entries, 0);
        assert_eq!(capture_clock_view(&eng), before);
        assert_eq!(eng.ext_pending[3], 1);
        assert_eq!(before.systick_val, 0);

        // A successful entry keeps the first-instruction clock instead of rolling back.
        let vector = 0x201u32.to_le_bytes();
        for (index, byte) in vector.iter().enumerate() {
            fake.mem.insert(19 * 4 + index as u32, *byte);
        }
        let slow = eng.consider_block(0x1000, 4);
        assert!(!slow);
        assert_eq!(eng.exc_entries, 1);
        assert_ne!(capture_clock_view(&eng).systick_val, before.systick_val);
    }

    #[test]
    fn idle_clocks_skip_snapshot_when_rollback_cannot_run() {
        let mut eng = Engine::new();
        assert!(!eng.clocks_rollback_needed(1, 1));
        eng.save_clocks_for_rollback(1, 1);
        assert!(!eng.clocks_saved);
        eng.systick_nvic = true;
        assert!(eng.clocks_rollback_needed(1, 1));
    }

    #[test]
    fn clock_live_tracks_mmio_enable_disable_and_restore() {
        let mut eng = clock_fixture();
        assert!(eng.tim_live.is_empty());
        assert!(eng.adc_live.is_empty());
        assert!(eng.uart_live.is_empty() || eng.uart_live.len() == 1);

        arm_clock_fixture(&mut eng);
        assert_eq!(eng.tim_live, eng.tim_index);
        assert_eq!(eng.adc_live, eng.adc_index);
        assert_eq!(eng.uart_live, eng.uart_index);

        let stopped_cnt = match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => tim.cells.get(0x24),
            _ => panic!("timer"),
        };
        assert!(eng.guest_write(0x4000_0000, 4, 0));
        assert!(eng.tim_live.is_empty());
        eng.clock_chunk(4, 8);
        match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => assert_eq!(tim.cells.get(0x24), stopped_cnt),
            _ => panic!("timer"),
        }

        assert!(eng.guest_write(0x4000_0000, 4, 1));
        assert_eq!(eng.tim_live, eng.tim_index);
        let before = capture_clock_view(&eng);
        eng.clock_chunk(2, 4);
        let after = capture_clock_view(&eng);
        assert_ne!((after.tim_cnt, after.tim_sr, after.tim_acc), (before.tim_cnt, before.tim_sr, before.tim_acc));

        assert!(eng.guest_write(0x4001_2408, 4, 0));
        let _ = eng.on_mmio_read(0x4001_244C, 4);
        eng.refresh_clock_live();
        assert!(eng.adc_live.is_empty() || matches!(&eng.devs[eng.adc_index[0]], Dev::Adc(adc) if !adc.armed));

        let snap_cells = [
            JigCell { off: 0, val: 1 },
            JigCell { off: 0x0C, val: 1 },
            JigCell { off: 0x24, val: 0 },
            JigCell { off: 0x28, val: 0 },
            JigCell { off: 0x2C, val: 3 },
        ];
        assert!(eng.set_cells(eng.tim_index[0] as u32, &snap_cells));
        assert_eq!(eng.tim_live, eng.tim_index);
        eng.clock_chunk(1, 2);
        match &eng.devs[eng.tim_index[0]] {
            Dev::Tim(tim) => assert!(tim.cells.get(0x24) != 0 || tim.cells.get(0x10) & 1 != 0),
            _ => panic!("timer"),
        }
    }

    #[test]
    fn clocks_rollback_needed_uses_block_budget() {
        let mut eng = systick_engine();
        program_systick(&mut eng, 1_000);
        eng.clock_chunk(1, 1);
        match &eng.devs[eng.systick_index.unwrap()] {
            Dev::SysTick(st) => assert!(st.val > 8, "reload leaves a long countdown"),
            _ => panic!("systick"),
        }
        assert!(!eng.clocks_rollback_needed(4, 4));
        eng.save_clocks_for_rollback(4, 4);
        assert!(!eng.clocks_saved);

        if let Dev::SysTick(st) = &mut eng.devs[eng.systick_index.unwrap()] {
            st.val = 3;
        }
        assert!(eng.clocks_rollback_needed(4, 4));
        eng.save_clocks_for_rollback(4, 4);
        assert!(eng.clocks_saved);
        let before = match &eng.devs[eng.systick_index.unwrap()] {
            Dev::SysTick(st) => st.val,
            _ => panic!("systick"),
        };
        eng.clock_chunk(1, 4);
        eng.restore_clocks();
        match &eng.devs[eng.systick_index.unwrap()] {
            Dev::SysTick(st) => assert_eq!(st.val, before),
            _ => panic!("systick"),
        }

        eng.pend_irq(3);
        eng.ext_enabled[3] = 1;
        assert!(eng.clocks_rollback_needed(4, 4));
    }

    #[test]
    fn consider_block_realigns_stack_after_reset_and_sp_write() {
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        put_half(&mut fake, 0x1000, 0xBF00);
        put_half(&mut fake, 0x1002, 0xBF00);
        put_half(&mut fake, 0x1100, 0xB500);
        fake.regs[1] = 0x2000_1003;
        fake.regs[2] = 0x2000_1003;
        fake.regs[3] = 0x2000_1003;
        fake.regs[4] = 1 << 24;
        fake.regs[9] = 0xFFFF_FFFF;
        fake.regs[11] = 0x10;

        let mut eng = Engine::new();
        bind_fake(&mut eng, &mut fake);
        eng.armed = true;
        eng.hostless = true;
        assert!(eng.add_rx_range(0x1000, 0x1200));
        assert!(!eng.consider_block(0x1000, 4));
        assert_eq!(fake.regs[1] & 3, 0);
        assert_eq!(fake.regs[2] & 3, 0);
        assert_eq!(fake.regs[3] & 3, 0);

        fake.regs[1] = 0x2000_1003;
        fake.regs[2] = 0x2000_1003;
        fake.regs[3] = 0x2000_1003;
        eng.stacks_need_align = true;
        assert!(!eng.consider_block(0x1100, 2));
        assert_eq!(fake.regs[1] & 3, 0);
        assert!(eng.stacks_need_align, "PUSH can leave SP unaligned");

        fake.regs[1] = 0x2000_1003;
        fake.regs[2] = 0x2000_1003;
        fake.regs[3] = 0x2000_1003;
        assert!(!eng.consider_block(0x1000, 4));
        assert_eq!(fake.regs[1] & 3, 0, "the block after PUSH realigns SP");
        assert!(!eng.stacks_need_align);
    }

    #[test]
    fn insn_writes_sp_covers_push_msr_and_add_sp() {
        assert!(insn_writes_sp(0xB500, false, 0));
        assert!(insn_writes_sp(0xB080, false, 0));
        assert!(insn_writes_sp(0x4685, false, 0));
        assert!(insn_writes_sp(0xF380, true, 0x8808));
        assert!(insn_writes_sp(0xF380, true, 0x8814));
        assert!(!insn_writes_sp(0xF380, true, 0x8810));
        assert!(!insn_writes_sp(0xBF00, false, 0));
        assert!(!insn_writes_sp(0x4601, false, 0));
    }

    fn ie_uart(base: u32, irq: i32) -> Engine {
        let mut eng = Engine::new();
        let info = JigUsartInfo {
            base,
            size: 0x400,
            data_off: 0x1C,
            status_off: 0x14,
            tx_empty: 0x02,
            tx_complete: 0x200,
            rx_ready: 0x01,
            rx_irq: irq,
            rx_level: 1,
            cr1_off: 0x10,
            txeie: 0x02,
            tcie: 0x200,
            tx_irq: irq,
            tx_model: 1,
            paced: 0,
            linked: 0,
        };
        let index = eng.add_usart(&info);
        let controls = [0x00u32, 0x04, 0x10, 0x20]
            .into_iter()
            .map(|off| JigCell { off, val: 0 })
            .collect::<Vec<_>>();
        let state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 1,
            tc: 1,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: controls.len() as u32,
            rx_flags: 0,
        };
        assert!(eng.load_usart(index as u32, &state, &controls, &[], &[]));
        assert!(eng.tune_usart_ie(index, 0x08, 0x0C));
        eng
    }

    #[test]
    fn uart_ie_set_clear_pends_tx_ready_and_stops_when_disabled() {
        let base = 0x4000_0000u32;
        let mut eng = ie_uart(base, 8);
        assert_eq!(eng.on_mmio_read(base + 0x14, 4).unwrap() & 0x202, 0x202);
        assert!(matches!(eng.on_mmio_write(base + 0x08, 4, 0x02), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0x02));
        assert_eq!(eng.ext_pending[8], 1, "TX-ready IRQ");
        eng.ext_pending[8] = 0;
        eng.ext_pending_count = 0;
        assert!(matches!(
            eng.on_mmio_write(base + 0x1C, 1, b'A' as u32),
            Effect::Done
        ));
        eng.clock_chunk(2, 2);
        assert_eq!(eng.ext_pending[8], 1, "TX-ready IRQ after the byte drains");
        assert!(matches!(eng.on_mmio_write(base + 0x0C, 4, 0x02), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 0x10, 4), Some(0));
        eng.ext_pending[8] = 0;
        eng.clock_chunk(2, 2);
        assert_eq!(eng.ext_pending[8], 0, "cleared enable does not re-pend");
    }

    #[test]
    fn usart_txeie_pends_and_clearing_the_enable_stops_the_line() {
        let mut eng = f1_usart(0x4001_1000);
        assert!(matches!(
            eng.on_mmio_write(0x4001_100C, 4, 0x80),
            Effect::Done
        ));
        assert_eq!(eng.ext_pending[37], 1, "TXEIE with TX empty");
        eng.ext_pending[37] = 0;
        assert!(matches!(
            eng.on_mmio_write(0x4001_100C, 4, 0),
            Effect::Done
        ));
        eng.clock_chunk(2, 2);
        assert_eq!(eng.ext_pending[37], 0);
    }

    #[test]
    fn rcc_5800_follows_ready_sws_bdcr_and_extcfgr() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x5800_0000,
            size: 0x400,
            kind: 4,
            hse: 32_000_000,
            hsi: 16_000_000,
        });
        eng.set_cells(
            0,
            &[JigCell {
                off: 0,
                val: 0x0000_0003,
            }],
        );
        let cr = eng.on_mmio_read(0x5800_0000, 4).unwrap();
        assert_ne!(cr & (1 << 1), 0, "MSIRDY");
        assert!(matches!(
            eng.on_mmio_write(0x5800_0000, 4, cr | (1 << 8) | (1 << 16) | (1 << 24)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x5800_0000, 4).unwrap();
        assert_ne!(cr & (1 << 10), 0, "HSIRDY");
        assert_ne!(cr & (1 << 17), 0, "HSERDY");
        assert_ne!(cr & (1 << 25), 0, "PLLRDY");
        assert!(matches!(eng.on_mmio_write(0x5800_0008, 4, 1), Effect::Done));
        assert_eq!((eng.on_mmio_read(0x5800_0008, 4).unwrap() >> 2) & 3, 1);
        assert!(matches!(
            eng.on_mmio_write(0x5800_0090, 4, 1 | (1 << 8)),
            Effect::Done
        ));
        let bdcr = eng.on_mmio_read(0x5800_0090, 4).unwrap();
        assert_ne!(bdcr & (1 << 1), 0, "LSERDY follows LSEON");
        assert_eq!((bdcr >> 8) & 3, 1, "RTCSEL sticks");
        let ext = eng.on_mmio_read(0x5800_0108, 4).unwrap();
        assert_ne!(ext & (1 << 16), 0);
        assert_ne!(ext & (1 << 17), 0);
    }

    #[test]
    fn rcc_5800_csr_follows_lsi1_and_lsi2_ready_bits() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x5800_0000,
            size: 0x400,
            kind: 4,
            hse: 32_000_000,
            hsi: 16_000_000,
        });
        assert!(matches!(
            eng.on_mmio_write(0x5800_0094, 4, 1),
            Effect::Done
        ));
        let csr = eng.on_mmio_read(0x5800_0094, 4).unwrap();
        assert_ne!(csr & (1 << 1), 0, "LSI1RDY follows LSI1ON");
        assert_eq!(csr & (1 << 3), 0, "LSI2RDY stays clear while LSI2ON is clear");
        assert!(matches!(
            eng.on_mmio_write(0x5800_0094, 4, 1 | (1 << 2)),
            Effect::Done
        ));
        let csr = eng.on_mmio_read(0x5800_0094, 4).unwrap();
        assert_ne!(csr & (1 << 1), 0, "LSI1RDY stays set");
        assert_ne!(csr & (1 << 3), 0, "LSI2RDY follows LSI2ON");
        assert!(matches!(
            eng.on_mmio_write(0x5800_0094, 4, 1 << 2),
            Effect::Done
        ));
        let csr = eng.on_mmio_read(0x5800_0094, 4).unwrap();
        assert_eq!(csr & (1 << 1), 0, "LSI1RDY drops with LSI1ON");
        assert_ne!(csr & (1 << 3), 0, "LSI2RDY stays set");
        assert!(matches!(eng.on_mmio_write(0x5800_0094, 4, 0), Effect::Done));
        let csr = eng.on_mmio_read(0x5800_0094, 4).unwrap();
        assert_eq!(csr & 0xF, 0, "ready bits clear with the oscillators");
    }

    #[test]
    fn rcc_5800_follows_pllsai1_and_hsi48_ready_bits() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x5800_0000,
            size: 0x400,
            kind: 4,
            hse: 32_000_000,
            hsi: 16_000_000,
        });
        eng.set_cells(
            0,
            &[JigCell {
                off: 0,
                val: 0x0000_0003,
            }],
        );
        let cr = eng.on_mmio_read(0x5800_0000, 4).unwrap();
        assert!(matches!(
            eng.on_mmio_write(0x5800_0000, 4, cr | (1 << 26)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x5800_0000, 4).unwrap();
        assert_ne!(cr & (1 << 27), 0, "PLLSAI1RDY follows PLLSAI1ON");
        assert!(matches!(
            eng.on_mmio_write(0x5800_0000, 4, cr & !(1 << 26)),
            Effect::Done
        ));
        let cr = eng.on_mmio_read(0x5800_0000, 4).unwrap();
        assert_eq!(cr & (1 << 27), 0, "PLLSAI1RDY drops with PLLSAI1ON");

        assert!(matches!(
            eng.on_mmio_write(0x5800_0098, 4, 1),
            Effect::Done
        ));
        let crrcr = eng.on_mmio_read(0x5800_0098, 4).unwrap();
        assert_ne!(crrcr & (1 << 1), 0, "HSI48RDY follows HSI48ON");
        assert!(matches!(eng.on_mmio_write(0x5800_0098, 4, 0), Effect::Done));
        let crrcr = eng.on_mmio_read(0x5800_0098, 4).unwrap();
        assert_eq!(crrcr & (1 << 1), 0, "HSI48RDY drops with HSI48ON");
    }

    #[test]
    fn consecutive_tim_cnt_and_systick_polls_fast_forward() {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32: 1,
            apb2: 0,
            rcc_index: -1,
        });
        eng.ext_enabled[28] = 1;
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, 0xFFFF_FFFF));
        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        eng.refresh_clock_live();
        for _ in 0..4 {
            assert_eq!(eng.on_mmio_read(0x4000_0024, 4), Some(0));
        }
        let mut last = 0;
        for _ in 0..24 {
            last = eng.on_mmio_read(0x4000_0024, 4).unwrap();
        }
        assert!(last > 0x40, "delay-loop CNT polls must advance, got {last}");

        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_0034, 4, 0x40));
        assert!(eng.guest_write(0x4000_000C, 4, 0x03));
        eng.ext_pending[28] = 0;
        last = 0;
        for _ in 0..24 {
            last = eng.on_mmio_read(0x4000_0024, 4).unwrap();
            if eng.ext_pending[28] != 0 {
                break;
            }
            assert!(last <= 0x40, "compare-armed CNT jump must land at CCR, got {last}");
        }
        assert_eq!(last, 0x40, "compare-armed CNT jump must land at CCR, got {last}");
        assert_eq!(eng.ext_pending[28], 1, "compare IRQ fires when CNT reaches CCR1");

        assert!(eng.guest_write(0x4000_0024, 4, 0x40));
        let before = 0x40u32;
        for step in 0..16 {
            let target = before.saturating_add(8 + step);
            assert!(eng.guest_write(0x4000_0034, 4, target));
            let now = eng.on_mmio_read(0x4000_0024, 4).unwrap();
            assert!(
                now <= target,
                "alarm rewrite must not overshoot CCR, target={target} now={now}"
            );
            assert!(eng.guest_write(0x4000_0024, 4, before));
            eng.ext_pending[28] = 0;
            if let Dev::Tim(tim) = &mut eng.devs[0] {
                tim.cells.set(0x10, 0);
            }
        }

        let mut eng = systick_engine();
        program_systick(&mut eng, 8);
        eng.clock_chunk(1, 1);
        for _ in 0..4 {
            let _ = eng.on_mmio_read(SYST_CVR, 4);
        }
        for _ in 0..20 {
            let _ = eng.on_mmio_read(SYST_CVR, 4);
        }
        assert_ne!(
            eng.on_mmio_read(SYST_CSR, 4).unwrap() & SYST_COUNTFLAG,
            0,
            "COUNTFLAG sets on wrap"
        );
        assert!(matches!(
            eng.on_mmio_write(SYST_CSR, 4, 0),
            Effect::Done
        ));
        assert_eq!(
            eng.on_mmio_read(SYST_CSR, 4).unwrap() & SYST_COUNTFLAG,
            0,
            "COUNTFLAG clears on CSR read"
        );
        assert!(eng.systick_nvic);
    }

    fn poll_tim_cnt(eng: &mut Engine, base: u32, n: u32) -> u32 {
        let mut last = 0;
        for _ in 0..n {
            last = eng.on_mmio_read(base + 0x24, 4).unwrap();
        }
        last
    }

    #[test]
    fn tim_cnt_fast_forward_survives_dier_and_ccr_alarm_writes() {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32: 1,
            apb2: 0,
            rcc_index: -1,
        });
        eng.ext_enabled[28] = 1;
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, 0xFFFF_FFFF));
        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        eng.refresh_clock_live();
        let warmed = poll_tim_cnt(&mut eng, 0x4000_0000, 28);
        assert!(warmed > 0x40, "CNT polls must fast-forward before the reschedule, got {warmed}");

        let target = warmed.saturating_add(0x80);
        assert!(eng.guest_write(0x4000_0034, 4, target));
        assert!(eng.guest_write(0x4000_000C, 4, 0x03));
        eng.ext_pending[28] = 0;
        if let Dev::Tim(tim) = &mut eng.devs[0] {
            tim.cells.set(0x10, 0);
        }
        assert_eq!(eng.counter_polls, 0, "CCR/DIER writes reset the CNT poll count");
        let mut after = warmed;
        for _ in 0..24 {
            after = eng.on_mmio_read(0x4000_0024, 4).unwrap();
            assert!(
                after <= target,
                "armed compare must not be overshot, target={target} after={after}"
            );
            if eng.ext_pending[28] != 0 {
                break;
            }
        }
        assert!(
            after > warmed,
            "CNT polls re-arm fast-forward after the CCR/DIER rewrite, warmed={warmed} after={after}"
        );
        assert_eq!(after, target, "CNT must land at the rewritten CCR, got {after}");
        assert_eq!(eng.ext_pending[28], 1, "compare IRQ fires when CNT reaches the rewritten CCR");
    }

    #[test]
    fn alternating_tim_cnt_reads_and_ccr_writes_reset_counter_polls() {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32: 1,
            apb2: 0,
            rcc_index: -1,
        });
        eng.ext_enabled[28] = 1;
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, 0xFFFF_FFFF));
        assert!(eng.guest_write(0x4000_0024, 4, 0));
        assert!(eng.guest_write(0x4000_0034, 4, 0x80));
        assert!(eng.guest_write(0x4000_000C, 4, 0x03));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        eng.refresh_clock_live();

        for _ in 0..4 {
            let _ = eng.on_mmio_read(0x4000_0024, 4);
        }
        assert!(eng.counter_polls > 0, "CNT reads accumulate poll count");
        assert_eq!(eng.counter_poll_addr, 0x4000_0024);

        assert!(eng.guest_write(0x4000_0034, 4, 0x90));
        assert_eq!(eng.counter_polls, 0, "CCR1 write resets counter_polls");
        assert_eq!(eng.counter_poll_addr, 0);

        let start = eng.on_mmio_read(0x4000_0024, 4).unwrap();
        for step in 0..32 {
            let target = 0x90u32.saturating_add(step);
            assert!(eng.guest_write(0x4000_0034, 4, target));
            assert_eq!(eng.counter_polls, 0, "each CCR1 rewrite clears the poll count");
            let now = eng.on_mmio_read(0x4000_0024, 4).unwrap();
            assert_eq!(
                now, start,
                "alternating CNT reads and CCR1 writes must not fast-forward, start={start} now={now}"
            );
            assert_eq!(eng.counter_polls, 1);
        }

        assert!(eng.guest_write(0x4000_0024, 4, start));
        assert_eq!(eng.counter_polls, 0, "CNT write resets counter_polls");
        assert!(eng.guest_write(0x4000_002C, 4, 0xFFFF));
        assert_eq!(eng.counter_polls, 0, "ARR write resets counter_polls");

        for _ in 0..3 {
            let _ = eng.on_mmio_read(0x4000_0024, 4);
        }
        assert!(eng.counter_polls > 0);
        assert!(eng.guest_write(0x4000_0010, 4, 0));
        assert!(
            eng.counter_polls > 0,
            "status-register clear must not reset the CNT poll count"
        );
    }

    #[test]
    fn repeated_dwt_cyccnt_polls_fast_forward_only_when_enabled() {
        let mut eng = Engine::new();
        eng.add_dwt(&JigTickInfo {
            base: 0xE000_1000,
            size: 0x10,
            calib: 0,
        });
        for _ in 0..24 {
            assert_eq!(eng.on_mmio_read(0xE000_1004, 4), Some(0));
        }
        assert_eq!(
            eng.on_mmio_read(0xE000_1004, 4),
            Some(0),
            "disabled CYCCNT must not advance on repeated polls"
        );

        assert!(eng.guest_write(0xE000_1000, 4, 1));
        for _ in 0..4 {
            assert_eq!(eng.on_mmio_read(0xE000_1004, 4), Some(0));
        }
        let mut last = 0;
        for _ in 0..24 {
            last = eng.on_mmio_read(0xE000_1004, 4).unwrap();
        }
        assert!(
            last > 0,
            "enabled CYCCNT polls must fast-forward, got {last}"
        );

        assert!(eng.guest_write(0xE000_1000, 4, 0));
        let frozen = eng.on_mmio_read(0xE000_1004, 4).unwrap();
        for _ in 0..24 {
            assert_eq!(eng.on_mmio_read(0xE000_1004, 4), Some(frozen));
        }
    }

    fn assert_cnt_wrap_reaches_ccr(bits32: u32, arr: u32, cnt: u32, ccr: u32) {
        let mut eng = Engine::new();
        eng.add_tim(&JigTimInfo {
            base: 0x4000_0000,
            size: 0x400,
            irq: 28,
            bits32,
            apb2: 0,
            rcc_index: -1,
        });
        eng.ext_enabled[28] = 1;
        assert!(eng.guest_write(0x4000_0028, 4, 0));
        assert!(eng.guest_write(0x4000_002C, 4, arr));
        assert!(eng.guest_write(0x4000_0024, 4, cnt));
        assert!(eng.guest_write(0x4000_0034, 4, ccr));
        assert!(eng.guest_write(0x4000_000C, 4, 0x02));
        assert!(eng.guest_write(0x4000_0000, 4, 1));
        eng.refresh_clock_live();
        eng.ext_pending[28] = 0;
        let mut last = cnt;
        let mut wrapped = false;
        for _ in 0..48 {
            last = eng.on_mmio_read(0x4000_0024, 4).unwrap();
            if last < cnt {
                wrapped = true;
            }
            if eng.ext_pending[28] != 0 {
                break;
            }
        }
        assert!(
            last != cnt || wrapped,
            "ccr<=cnt must not clamp CNT fast-forward to 0, last={last}"
        );
        assert!(wrapped, "CNT must wrap while chasing CCR behind the counter, last={last}");
        assert_eq!(eng.ext_pending[28], 1, "compare IRQ fires after wrap, last={last}");
        assert_eq!(last, ccr, "fast-forward must stop at the wrapped CCR, last={last}");
    }

    #[test]
    fn tim_cnt_fast_forward_wraps_when_ccr_is_behind_cnt() {
        assert_cnt_wrap_reaches_ccr(0, 0xFFFF, 0xFFF0, 0x0010);
        assert_cnt_wrap_reaches_ccr(1, 0xFFFF_FFFF, 0xFFFF_FFF0, 0x0010);
    }

    #[test]
    fn svc_63_retires_in_thread_mode_while_svc_0_enters_the_handler() {
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        put_half(&mut fake, 0x1000, 0xDF3F);
        put_half(&mut fake, 0x0800_0100, 0xBF00);
        let handler = 0x0800_0101u32.to_le_bytes();
        for (index, byte) in handler.iter().enumerate() {
            fake.mem.insert(11 * 4 + index as u32, *byte);
        }
        let sp = 0x2000_1000u64;
        fake.regs[1] = sp;
        fake.regs[2] = sp;
        fake.regs[3] = sp;
        fake.regs[4] = 1 << 24;
        fake.regs[8] = 0x1002;
        fake.regs[9] = 0xFFFF_FFFF;
        fake.regs[10] = 0;
        fake.regs[11] = 0x55;

        let mut eng = Engine::new();
        bind_fake(&mut eng, &mut fake);
        eng.hostless = true;
        eng.armed = true;
        eng.in_handler = false;
        eng.on_unicorn_intr(2);
        assert!(!eng.fault, "{}", eng.fault_text);
        assert_eq!(fake.regs[11], 0, "svc 63 retires with r0 = 0");
        assert_eq!(fake.regs[8], 0x1002, "svc 63 stays in Thread mode");
        assert_eq!(eng.exc_entries, 0);
        assert_eq!(eng.active[11], 0);

        put_half(&mut fake, 0x1000, 0xDF00);
        fake.regs[8] = 0x1002;
        fake.regs[11] = 0x55;
        fake.regs[1] = sp;
        fake.regs[2] = sp;
        eng.on_unicorn_intr(2);
        assert!(!eng.fault, "{}", eng.fault_text);
        assert_eq!(eng.exc_entries, 1, "svc 0 still enters vector[11]");
        assert_eq!(eng.active[11], 1);
        assert_eq!(fake.regs[8] & !1, 0x0800_0100);
        assert_eq!(fake.regs[11], 0x55, "svc 0 leaves r0 for the handler");
    }

    #[test]
    fn flash_storage_accepts_writes_only_inside_its_range() {
        let mut eng = Engine::new();
        eng.set_flash_window(0x0800_0000, 64 * 1024);
        assert!(!eng.flash_write_allowed(0x0800_8000));
        eng.set_flash_storage(&[(0x0800_8000, 0x2000)]);
        assert!(eng.flash_write_allowed(0x0800_9ffc));
        assert!(!eng.flash_write_allowed(0x0800_a000));
        assert!(!eng.flash_write_allowed(0x0800_0000));
        eng.flash_pages_open = true;
        assert!(!eng.take_flash_close());
    }

    #[test]
    fn f1_flash_layout_unlocks_pg_with_lock_bit_7() {
        let mut eng = Engine::new();
        let index = eng.add_f4(F4_FLASH, 0x4002_2000, 0x400, 0).unwrap();
        eng.set_flash_layout(index, 1);
        assert_ne!(eng.on_mmio_read(0x4002_2010, 4).unwrap() & (1 << 7), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_2004, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x4002_2004, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_2010, 4).unwrap() & (1 << 7), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_2010, 4, 1),
            Effect::Done
        ));
        assert!(eng.flash_programming_active());
        assert_eq!(eng.on_mmio_read(0x4002_200C, 4).unwrap() & 1, 0, "BSY");
    }

    #[test]
    fn f1_flash_erase_sets_eop_bit_5_and_clears_bsy() {
        let mut eng = Engine::new();
        let index = eng.add_f4(F4_FLASH, 0x4002_2000, 0x400, 0).unwrap();
        eng.set_flash_layout(index, 1);
        eng.set_flash_window(0x0800_0000, 256 * 1024);
        assert!(matches!(
            eng.on_mmio_write(0x4002_2004, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x4002_2004, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        // PER | STRT: F1 STRT is bit 6.
        assert!(matches!(
            eng.on_mmio_write(0x4002_2010, 4, (1 << 1) | (1 << 6)),
            Effect::Done
        ));
        let sr = eng.on_mmio_read(0x4002_200C, 4).unwrap();
        assert_eq!(sr & 1, 0, "F1 BSY must clear when the erase completes");
        assert_ne!(sr & (1 << 5), 0, "F1 EOP is bit 5");
        eng.note_flash_eop();
        let sr = eng.on_mmio_read(0x4002_200C, 4).unwrap();
        assert_eq!(sr & 1, 0, "note_flash_eop must not leave F1 BSY set");
        assert_ne!(sr & (1 << 5), 0);
    }

    #[test]
    fn f4_flash_erase_keeps_eop_bit_0() {
        let mut eng = Engine::new();
        let index = eng.add_f4(F4_FLASH, 0x4002_3C00, 0x400, 0).unwrap();
        eng.set_flash_layout(index, 0);
        eng.set_flash_window(0x0800_0000, 1024 * 1024);
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C04, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C04, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        // PER | STRT: F4 STRT is bit 16.
        assert!(matches!(
            eng.on_mmio_write(0x4002_3C10, 4, (1 << 1) | (1 << 16)),
            Effect::Done
        ));
        let sr = eng.on_mmio_read(0x4002_3C0C, 4).unwrap();
        assert_ne!(sr & 1, 0, "F4 EOP is bit 0");
        assert_eq!(sr & (1 << 16), 0, "F4 BSY");
        assert_eq!(sr & (1 << 5), 0, "F4 bit 5 is PGAERR, not EOP");
    }

    #[test]
    fn l4_flash_layout_unlocks_page_erase_and_sets_eop() {
        let mut eng = Engine::new();
        let index = eng.add_f4(F4_FLASH, 0x4002_2000, 0x400, 0).unwrap();
        eng.set_flash_layout(index, 2);
        eng.set_flash_window(0x0800_0000, 1024 * 1024);
        assert_ne!(eng.on_mmio_read(0x4002_2014, 4).unwrap() & (1 << 31), 0);
        assert!(matches!(
            eng.on_mmio_write(0x4002_2008, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(0x4002_2008, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_2014, 4).unwrap() & (1 << 31), 0);
        assert!(eng.flash_unlocked());
        assert!(matches!(
            eng.on_mmio_write(0x4002_2014, 4, 1),
            Effect::Done
        ));
        assert!(eng.flash_programming_active());
        // PER | PNB=8 | STRT: 2 KiB page at 0x0800_4000.
        assert!(matches!(
            eng.on_mmio_write(0x4002_2014, 4, (1 << 1) | (8 << 3) | (1 << 16)),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(0x4002_2014, 4).unwrap() & (1 << 16), 0);
        assert_ne!(eng.on_mmio_read(0x4002_2010, 4).unwrap() & 1, 0, "EOP");
        assert_eq!(eng.on_mmio_read(0x4002_2010, 4).unwrap() & (1 << 16), 0, "BSY");
        assert_eq!(eng.take_flash_erase(), Some((0x0800_4000, 0x800)));
        // Dual-bank BKER selects Bank 2: base + size/2 + PNB*2KiB.
        assert!(matches!(
            eng.on_mmio_write(
                0x4002_2014,
                4,
                (1 << 1) | (8 << 3) | (1 << 11) | (1 << 16)
            ),
            Effect::Done
        ));
        assert_eq!(eng.take_flash_erase(), Some((0x0808_4000, 0x800)));
        // PNB 200 starts past a 256 KiB bank and must not schedule an erase.
        eng.set_flash_window(0x0800_0000, 256 * 1024);
        assert!(matches!(
            eng.on_mmio_write(0x4002_2014, 4, (1 << 1) | (200 << 3) | (1 << 16)),
            Effect::Done
        ));
        assert_eq!(eng.take_flash_erase(), None);

        let mut single = Engine::new();
        let index = single.add_f4(F4_FLASH, 0x4002_2000, 0x400, 0).unwrap();
        single.set_flash_layout(index, 2);
        single.set_flash_window(0x0800_0000, 256 * 1024);
        assert!(matches!(
            single.on_mmio_write(0x4002_2008, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            single.on_mmio_write(0x4002_2008, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        // Single-bank parts ignore BKER and erase PNB 127 at the end of 256 KiB.
        assert!(matches!(
            single.on_mmio_write(
                0x4002_2014,
                4,
                (1 << 1) | (127 << 3) | (1 << 11) | (1 << 16)
            ),
            Effect::Done
        ));
        assert_eq!(single.take_flash_erase(), Some((0x0803_F800, 0x800)));
        // F1 KEYR offset must not unlock an L4 controller.
        let mut locked = Engine::new();
        let index = locked.add_f4(F4_FLASH, 0x4002_2000, 0x400, 0).unwrap();
        locked.set_flash_layout(index, 2);
        assert!(matches!(
            locked.on_mmio_write(0x4002_2004, 4, 0x4567_0123),
            Effect::Done
        ));
        assert!(matches!(
            locked.on_mmio_write(0x4002_2004, 4, 0xCDEF_89AB),
            Effect::Done
        ));
        assert!(!locked.flash_unlocked());
    }

    #[test]
    fn rng_drdy_follows_enable_and_dr_reads_are_distinct_nonzero() {
        let mut eng = Engine::new();
        let base = 0x5006_0800u32;
        eng.add_rng(base, 0x400).unwrap();
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(0));
        assert!(matches!(eng.on_mmio_write(base, 4, 1 << 2), Effect::Done));
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(1));
        let first = eng.on_mmio_read(base + 8, 4).expect("dr");
        let second = eng.on_mmio_read(base + 8, 4).expect("dr");
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
    }

    #[test]
    fn hsem_one_step_lock_contention_and_matching_unlock() {
        let mut eng = Engine::new();
        let base = 0x5800_1400u32;
        eng.add_hsem(base, 0x400).unwrap();
        assert_eq!(eng.on_mmio_read(base, 4), Some(0));
        assert_eq!(eng.on_mmio_read(base + 0x80, 4), Some(0x8000_0400));
        assert_eq!(eng.on_mmio_read(base, 4), Some(0x8000_0400));
        assert_eq!(eng.on_mmio_read(base + 0x80, 4), Some(0x8000_0400));
        assert!(matches!(
            eng.on_mmio_write(base, 4, 0x0000_0400),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base, 4), Some(0));

        assert!(matches!(
            eng.on_mmio_write(base + 4, 4, 0x8000_0301),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(0x8000_0301));
        assert_eq!(eng.on_mmio_read(base + 0x84, 4), Some(0x8000_0301));
        assert!(matches!(
            eng.on_mmio_write(base + 4, 4, 0x0000_0302),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(0x8000_0301));
        assert!(matches!(
            eng.on_mmio_write(base + 4, 4, 0x0000_0301),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 4, 4), Some(0));

        assert!(matches!(
            eng.on_mmio_write(base + 0x100, 4, 0x5A),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x100, 4), Some(0x5A));
        assert!(matches!(
            eng.on_mmio_write(base + 0x144, 4, 0xFFFF_0000),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(base + 0x144, 4), Some(0xFFFF_0000));
    }

    fn v2_usart_rx(base: u32) -> Engine {
        let mut eng = v2_usart(base);
        assert!(eng.tune_usart_rx_data(0, 0x24));
        assert!(eng.tune_usart_rx(0, 0x5, 0x20, false));
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.controls.push((0x14, 0));
            uart.controls.push((0x20, 0));
        }
        eng
    }

    #[test]
    fn v2_usart_rdr_and_tdr_are_split() {
        let base = 0x4000_4C00u32;
        let mut eng = v2_usart_rx(base);
        assert!(matches!(eng.on_mmio_write(base, 4, 0xD), Effect::Done));
        if let Dev::Usart(uart) = &mut eng.devs[0] {
            uart.rx.extend_from_slice(b"Hi");
        }
        assert_eq!(eng.on_mmio_read(base + 0x24, 1), Some(b'H' as u32));
        assert_eq!(eng.on_mmio_read(base + 0x28, 1), Some(0));
        assert!(matches!(
            eng.on_mmio_write(base + 0x28, 1, b'Z' as u32),
            Effect::Done | Effect::Uart(_)
        ));
        let mut tx = [0u8; 4];
        let n = eng.copy_bytes(0, true, tx.as_mut_ptr(), tx.len() as u32);
        assert_eq!(&tx[..n as usize], b"Z");
        assert_eq!(eng.on_mmio_read(base + 0x24, 1), Some(b'i' as u32));
    }

    fn dma_uart_engine(uart_base: u32, dma_base: u32) -> Engine {
        let mut eng = v2_usart_rx(uart_base);
        eng.add_dma(&JigDmaInfo {
            base: dma_base,
            size: 0x400,
            channels: 7,
            irq_base: 11,
        });
        eng
    }

    fn arm_uart_rx_dma(eng: &mut Engine, dma_base: u32, uart_base: u32, dest: u32, count: u32) {
        let ccr5 = dma_base + 0x58;
        assert!(matches!(eng.on_mmio_write(ccr5 + 4, 4, count), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(ccr5 + 8, 4, uart_base + 0x24),
            Effect::Done
        ));
        assert!(matches!(eng.on_mmio_write(ccr5 + 12, 4, dest), Effect::Done));
        // EN | TCIE | MINC, DIR=0 peripheral-to-memory, 8-bit.
        assert!(matches!(
            eng.on_mmio_write(ccr5, 4, 1 | (1 << 1) | (1 << 7)),
            Effect::Done | Effect::Dma { .. }
        ));
    }

    #[test]
    fn v2_usart_dmar_partial_sets_rtof_and_full_sets_dma_tc() {
        let uart = 0x4000_4C00u32;
        let dma = 0x4002_0000u32;
        let dest = 0x2000_0100u32;
        let mut fake = FakeCore {
            mem: std::collections::BTreeMap::new(),
            regs: [0; 32],
        };
        let mut eng = dma_uart_engine(uart, dma);
        bind_fake(&mut eng, &mut fake);
        // UE|RE|RTOIE, CR2.RTOEN, CR3.DMAR
        assert!(matches!(
            eng.on_mmio_write(uart, 4, 0x5 | (1 << 26)),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(uart + 0x04, 4, 1 << 23),
            Effect::Done
        ));
        assert!(matches!(
            eng.on_mmio_write(uart + 0x08, 4, 1 << 6),
            Effect::Done
        ));
        arm_uart_rx_dma(&mut eng, dma, uart, dest, 4);
        assert_eq!(eng.on_mmio_read(dma + 0x58, 4).unwrap() & 1, 1);
        assert_eq!(eng.on_mmio_read(dma + 0x5C, 4), Some(4));
        assert_eq!(eng.on_mmio_read(dma, 4).unwrap() & (1 << 17), 0);

        let state = JigUsartState {
            tx_dropped: 0,
            armed: 0,
            phase: 0,
            txe: 1,
            tc: 1,
            txe_line: 0,
            tc_line: 0,
            quiet: 0,
            nctrl: 0,
            rx_flags: 0,
        };
        let nctrl = eng.usart_ctrls(0, std::ptr::null_mut(), 0).max(0) as usize;
        let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
        eng.usart_ctrls(0, ctrl.as_mut_ptr(), nctrl as u32);
        assert!(eng.load_usart(0, &state, &ctrl, &[], b"AB"));
        assert_eq!(fake.mem.get(&dest).copied(), Some(b'A'));
        assert_eq!(fake.mem.get(&(dest + 1)).copied(), Some(b'B'));
        assert_eq!(eng.on_mmio_read(dma + 0x5C, 4), Some(2));
        assert_eq!(eng.on_mmio_read(dma + 0x58, 4).unwrap() & 1, 1);
        assert_ne!(eng.on_mmio_read(uart + 0x1C, 4).unwrap() & (1 << 11), 0);
        assert_eq!(eng.ext_pending[52], 1);
        assert!(matches!(
            eng.on_mmio_write(uart + 0x20, 4, 1 << 11),
            Effect::Done
        ));
        assert_eq!(eng.on_mmio_read(uart + 0x1C, 4).unwrap() & (1 << 11), 0);

        eng.ext_pending[15] = 0;
        assert!(eng.load_usart(0, &state, &ctrl, &[], b"CD"));
        assert_eq!(fake.mem.get(&(dest + 2)).copied(), Some(b'C'));
        assert_eq!(fake.mem.get(&(dest + 3)).copied(), Some(b'D'));
        assert_eq!(eng.on_mmio_read(dma + 0x5C, 4), Some(0));
        assert_eq!(eng.on_mmio_read(dma + 0x58, 4).unwrap() & 1, 0);
        assert_ne!(eng.on_mmio_read(dma, 4).unwrap() & (1 << 17), 0);
        assert_eq!(eng.ext_pending[15], 1);
    }

    #[test]
    fn usart_rx_active_treats_rtoie_and_dmar_as_rx() {
        let base = 0x4000_4C00u32;
        let mut eng = v2_usart_rx(base);
        assert_eq!(eng.usart_rx_active(0), (false, false, 0));
        assert!(matches!(eng.on_mmio_write(base, 4, 0x5), Effect::Done));
        assert_eq!(eng.usart_rx_active(0), (true, false, 0));
        assert!(matches!(
            eng.on_mmio_write(base, 4, 0x5 | (1 << 26)),
            Effect::Done
        ));
        assert_eq!(eng.usart_rx_active(0).0, true);
        assert_eq!(eng.usart_rx_active(0).1, true);
        assert!(matches!(eng.on_mmio_write(base, 4, 0x5), Effect::Done));
        assert!(matches!(
            eng.on_mmio_write(base + 0x08, 4, 1 << 6),
            Effect::Done
        ));
        assert_eq!(eng.usart_rx_active(0).1, true);
    }

    #[test]
    fn runtime_state_round_trips_poll_irq_and_cycle_fields() {
        let mut eng = Engine::new();
        assert!(eng.add_ram(0x2000_0000, 0x1000).is_some());
        assert_eq!(eng.ram_regions(), vec![(0x2000_0000, 0x1000)]);
        assert!(eng.install_dirty_enabled());
        eng.set_install_dirty(false);
        assert!(!eng.install_dirty_enabled());
        assert!(eng.install_dirty(0x2000_0000, 0x1000, 0));
        eng.set_install_dirty(true);

        eng.poll_load(
            &[JigCell {
                off: 0x4000_0000,
                val: 0x11,
            }],
            &[JigPollRun {
                pc: 0x0800_0100,
                addr: 0x4000_0000,
                count: 3,
                value: 0x11,
            }],
        );
        eng.irq_load(&[], &[], &[], 1, 8, 32);
        eng.cycle_acc = 17;
        eng.usb_frac = 9;
        eng.in_handler = true;
        eng.it_end = 0x0800_0200;
        eng.counter_poll_addr = 0x4000_1000;
        eng.counter_polls = 4;
        eng.flash_pages_open = true;
        eng.flash_open_page = Some(0x0800_1000);

        let snap = eng.snapshot_runtime_state();
        eng.poll_load(&[], &[]);
        eng.irq_load(&[], &[], &[], 0, 8, 32);
        eng.cycle_acc = 0;
        eng.usb_frac = 0;
        eng.in_handler = false;
        eng.it_end = 0;
        eng.counter_poll_addr = 0;
        eng.counter_polls = 0;
        eng.flash_pages_open = false;
        eng.flash_open_page = None;

        eng.restore_runtime_state(&snap);
        assert_eq!(eng.snapshot_runtime_state(), snap);
        assert_eq!(snap.poll_sticky, vec![JigCell { off: 0x4000_0000, val: 0x11 }]);
        assert_eq!(snap.cycle_acc, 17);
        assert_eq!(snap.usb_frac, 9);
        assert!(snap.in_handler);
        assert_eq!(snap.it_end, 0x0800_0200);
        assert_eq!(snap.counter_polls, 4);
        assert_eq!(snap.flash_open_page, Some(0x0800_1000));
    }

    struct BoundaryHits {
        kinds: Vec<u32>,
        stop: bool,
    }

    extern "C" fn on_boundary(user: *mut c_void, kind: u32, _pc: u32, _sp: u32) -> bool {
        let hits = unsafe { &mut *(user as *mut BoundaryHits) };
        hits.kinds.push(kind);
        hits.stop
    }

    #[test]
    fn boundary_callback_stops_or_continues_idle_and_wait_hints() {
        let mut eng = usart(&[], &[]);
        let mut hits = BoundaryHits {
            kinds: Vec::new(),
            stop: false,
        };
        eng.set_boundary_callback(
            Some(on_boundary),
            &mut hits as *mut BoundaryHits as *mut c_void,
        );

        assert_eq!(eng.idle_take(1), 1);
        assert!(!eng.idle_halted);
        assert_eq!(hits.kinds, vec![crate::BOUNDARY_IDLE]);

        hits.stop = true;
        eng.idle_halted = false;
        eng.idle_quiet = 0;
        eng.stop_detail.clear();
        assert_eq!(eng.idle_take(4), 1);
        assert!(eng.idle_halted);
        assert_eq!(eng.stop_detail, "boundary");
        assert_eq!(hits.kinds, vec![crate::BOUNDARY_IDLE, crate::BOUNDARY_IDLE]);

        hits.stop = false;
        hits.kinds.clear();
        eng.idle_halted = false;
        eng.stop_detail.clear();
        assert!(!eng.note_boundary(crate::BOUNDARY_WFI, 0x0800_0100));
        assert!(!eng.idle_halted);
        assert_eq!(hits.kinds, vec![crate::BOUNDARY_WFI]);

        hits.stop = true;
        assert!(eng.note_boundary(crate::BOUNDARY_WFE, 0x0800_0102));
        assert!(eng.idle_halted);
        assert_eq!(eng.stop_detail, "boundary");
        assert_eq!(
            hits.kinds,
            vec![crate::BOUNDARY_WFI, crate::BOUNDARY_WFE]
        );

        eng.set_boundary_callback(None, std::ptr::null_mut());
        eng.idle_halted = false;
        eng.idle_quiet = 0;
        eng.stop_detail.clear();
        hits.kinds.clear();
        assert_eq!(eng.idle_take(4), 4);
        assert!(eng.idle_halted);
        assert!(hits.kinds.is_empty());
        assert!(eng.stop_detail.is_empty());
    }
    #[test]
    fn f0_rcc_cr2_follows_hsi14_and_hsi48_ready_bits() {
        let mut eng = Engine::new();
        eng.add_rcc(&JigRccInfo {
            base: 0x4002_1000,
            size: 0x400,
            kind: 0,
            hse: 8_000_000,
            hsi: 8_000_000,
        });
        assert!(matches!(eng.on_mmio_write(0x4002_1034, 4, 1 | (1 << 16)), Effect::Done));
        let cr2 = eng.on_mmio_read(0x4002_1034, 4).expect("expected read");
        assert_ne!(cr2 & (1 << 1), 0, "HSI14RDY follows HSI14ON");
        assert_ne!(cr2 & (1 << 17), 0, "HSI48RDY follows HSI48ON");
        assert!(matches!(eng.on_mmio_write(0x4002_1034, 4, 0), Effect::Done));
        let cr2_off = eng.on_mmio_read(0x4002_1034, 4).expect("expected read");
        assert_eq!(cr2_off & ((1 << 1) | (1 << 17)), 0);
    }

    #[test]
    fn nvic_ipr_and_shpr_mask_unimplemented_low_priority_bits() {
        let mut eng = Engine::new();
        assert!(matches!(eng.on_mmio_write(0xE000_E400, 1, 0xFF), Effect::Done));
        let ipr0 = eng.on_mmio_read(0xE000_E400, 1).expect("expected read");
        assert_eq!(ipr0, 0xF0, "4 implemented priority bits on M3/M4");

        assert!(matches!(eng.on_mmio_write(0xE000_ED20, 4, 0xFFFF_0000), Effect::Done));
        let shpr3 = eng.on_mmio_read(0xE000_ED20, 4).expect("expected read");
        assert_eq!(shpr3, 0xF0F0_0000);
    }

    // Minimal in-memory guest-code reader for Engine::observe_loop_block unit tests.
    struct StaticCodeMem {
        base: u32,
        bytes: Vec<u8>,
    }

    extern "C" fn test_code_mem_read(
        uc: *mut c_void,
        addr: u64,
        buf: *mut c_void,
        size: usize,
    ) -> i32 {
        let mem = unsafe { &*(uc as *const StaticCodeMem) };
        let start = addr as u32;
        if start < mem.base {
            return -1;
        }
        let off = (start - mem.base) as usize;
        let out = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, size) };
        out.fill(0);
        if off < mem.bytes.len() {
            let n = (mem.bytes.len() - off).min(size);
            out[..n].copy_from_slice(&mem.bytes[off..off + n]);
        }
        0
    }

    fn attach_test_code(eng: &mut Engine, mem: &StaticCodeMem) {
        eng.uc = (mem as *const StaticCodeMem) as u64;
        eng.mem_read = test_code_mem_read as *const () as u64;
    }

    fn encode_halfwords(hws: &[u16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(hws.len() * 2);
        for &hw in hws {
            out.extend_from_slice(&hw.to_le_bytes());
        }
        out
    }

    #[test]
    fn observe_loop_block_advances_timer_only_loop_and_blocks_peripheral_wait() {
        let mut eng = systick_engine();
        eng.configure(&JigConfig {
            block_rejoin: 0,
            virtual_us: 1,
            hold: 0,
            fpu: 0,
            cpi: 1,
            cpu_hz: 1_000_000,
            max_instructions: 100_000,
            denom: 1_000_000,
            ..unsafe { core::mem::zeroed() }
        });
        // Thumb-16 timer-poll loop at 0x0800_0200:
        //   0x00: ldr r3, [r0, #0]   (0x6803)
        //   0x02: cmp r3, r1         (0x428B)
        //   0x04: bcc -8 -> 0x00     (0xD3FC)
        let code = StaticCodeMem {
            base: 0x0800_0200,
            bytes: encode_halfwords(&[0x6803, 0x428B, 0xD3FC]),
        };
        attach_test_code(&mut eng, &code);

        // Arm SysTick for 5000 cycles with TICKINT=1, ENABLE=1.
        let _ = eng.guest_write(0xE000_E014, 4, 4999);
        let _ = eng.guest_write(0xE000_E018, 4, 0);
        let _ = eng.guest_write(0xE000_E010, 4, 7);

        // 1. Peripheral-wait loop (non-timer MMIO access on every iteration) must NOT jump time.
        for _ in 0..200 {
            eng.note_non_timer_mmio();
            assert!(!eng.observe_loop_block(0x0800_0200, 3));
        }

        // 2. Proved timer-poll loop (zero non-timer MMIO) advances after 4 repeats.
        eng.reset_timer_loop();
        let mut jumped = false;
        for _ in 0..10 {
            eng.note_timer_read();
            if eng.observe_loop_block(0x0800_0200, 3) {
                jumped = true;
                break;
            }
        }
        assert!(jumped, "proved timer-poll loop should advance to next timer wakeup");

        // 3. Replay uses the exact same time-wait behavior (no replay_active divergence).
        eng.set_event_replay(Vec::new(), Vec::new());
        let _ = eng.guest_write(0xE000_E018, 4, 0);
        eng.reset_timer_loop();
        let mut jumped_replay = false;
        for _ in 0..10 {
            eng.note_timer_read();
            if eng.observe_loop_block(0x0800_0200, 3) {
                jumped_replay = true;
                break;
            }
        }
        assert!(
            jumped_replay,
            "replay must execute identical time-wait loop behavior"
        );
    }

    #[test]
    fn finite_computation_loops_never_jump_time_while_isr_flag_wait_does() {
        let mut eng = systick_engine();
        eng.configure(&JigConfig {
            block_rejoin: 0,
            virtual_us: 1,
            hold: 0,
            fpu: 0,
            cpi: 1,
            cpu_hz: 1_000_000,
            max_instructions: 100_000,
            denom: 1_000_000,
            ..unsafe { core::mem::zeroed() }
        });
        let _ = eng.guest_write(0xE000_E014, 4, 4999);
        let _ = eng.guest_write(0xE000_E018, 4, 0);
        let _ = eng.guest_write(0xE000_E010, 4, 7);

        // (a) memset loop: strb r1, [r0, #0]; adds r0, #1; subs r2, #1; bne -10
        let memset_mem = StaticCodeMem {
            base: 0x0800_0100,
            bytes: encode_halfwords(&[0x7001, 0x3001, 0x3A01, 0xD1FB]),
        };
        attach_test_code(&mut eng, &memset_mem);
        eng.reset_timer_loop();
        for _ in 0..500 {
            assert!(
                !eng.observe_loop_block(0x0800_0100, 4),
                "memset loop must continue under instruction-driven time"
            );
        }

        // (b) CRC / buffer-scan loop: ldrb r3, [r0, #0]; eors r1, r3; adds r0, #1; subs r2, #1; bne -12
        let crc_mem = StaticCodeMem {
            base: 0x0800_0200,
            bytes: encode_halfwords(&[0x7803, 0x4059, 0x3001, 0x3A01, 0xD1FA]),
        };
        attach_test_code(&mut eng, &crc_mem);
        eng.reset_timer_loop();
        for _ in 0..500 {
            assert!(
                !eng.observe_loop_block(0x0800_0200, 5),
                "CRC/scan loop must continue under instruction-driven time"
            );
        }

        // (c) Pure finite countdown loop: subs r0, #1; bne -6
        let count_mem = StaticCodeMem {
            base: 0x0800_0300,
            bytes: encode_halfwords(&[0x3801, 0xD1FD]),
        };
        attach_test_code(&mut eng, &count_mem);
        eng.reset_timer_loop();
        for _ in 0..500 {
            assert!(
                !eng.observe_loop_block(0x0800_0300, 2),
                "finite countdown loop must continue under instruction-driven time"
            );
        }

        // (d) ISR-written tick-counter wait (while (tick - start < delay)):
        //     ldr r3, [r5, #0]; subs r3, r3, r2; cmp r3, r4; bcc -10
        let tick_wait_mem = StaticCodeMem {
            base: 0x0800_0400,
            bytes: encode_halfwords(&[0x682B, 0x1A9B, 0x42A3, 0xD3FB]),
        };
        attach_test_code(&mut eng, &tick_wait_mem);
        eng.reset_timer_loop();
        let mut jumped = false;
        for _ in 0..10 {
            if eng.observe_loop_block(0x0800_0400, 4) {
                jumped = true;
                break;
            }
        }
        assert!(
            jumped,
            "proved ISR tick-counter wait loop must jump to next timer wakeup"
        );
    }

    #[test]
    fn advance_to_timer_wakeup_pends_systick_and_respects_defer() {
        let mut eng = Engine::new();
        let idx = eng.add_systick(&JigTickInfo {
            base: 0xE000_E010,
            size: 0x10,
            calib: 0,
        }) as u32;
        assert!(eng.load_systick(
            idx,
            &JigSystickState {
                ctrl: 0x7,
                load: 5000,
                val: 5000,
                countflag: 0,
                irq_pending: 0,
            }
        ));
        assert!(eng.has_armed_timer());
        eng.set_systick_deferred(true);
        assert!(!eng.has_armed_timer());
        assert!(!eng.advance_to_timer_wakeup());
        eng.set_systick_deferred(false);
        assert!(eng.has_armed_timer());
        assert!(eng.advance_to_timer_wakeup());
        let mut nvic: JigNvic = unsafe { std::mem::zeroed() };
        eng.store_nvic(&mut nvic);
        assert_eq!(nvic.systick, 1);
    }

    #[test]
    fn high_9bit_ipsr_does_not_panic_in_priority_or_pending_exception() {
        let mut fake = FakeCore { mem: std::collections::BTreeMap::new(), regs: [0; 32] };
        let mut eng = Engine::new();
        bind_fake(&mut eng, &mut fake);
        eng.ext_prio[0] = 0x40;
        eng.ext_enabled[0] = 1;
        eng.pend_irq(0);

        // 9-bit IPSR values >= 272 (beyond 256 external IRQs) must never panic.
        assert_eq!(eng.group_priority(421), 0);
        assert_eq!(eng.subpriority(421), 0);
        assert_eq!(eng.group_priority(511), 0);
        assert_eq!(eng.subpriority(511), 0);
        assert_eq!(eng.group_priority(-1), 0);
        assert_eq!(eng.subpriority(-1), 0);

        // xPSR with IPSR = 421 (0x1A5) has group priority 0: external IRQ 0 (prio 0x40)
        // does not preempt, while NMI (prio -2) still preempts cleanly.
        fake.regs[eng.reg_xpsr as usize] = 0x0100_0000 | 421;
        assert_eq!(eng.pending_exception(), Ok(None));
        eng.nmi = true;
        assert_eq!(eng.pending_exception(), Ok(Some(2)));
    }

    #[test]
    fn ro_write_findings_dedup_by_pc_without_cap_and_decode_writeback() {
        let mut eng = Engine::new();
        // 100 distinct PCs must all be retained (no 64-entry cap).
        for i in 0..100u32 {
            eng.record_ro_write_finding(0x0800_1000 + i * 4, 0x0800_4000 + i * 4, 4, i);
        }
        assert_eq!(eng.ro_write_findings().len(), 100);

        // Repeated writes from one PC to 50 different addresses deduplicate by PC
        // and upgrade null_deref if any target falls below 0x1000.
        let hot_pc = 0x0800_9000;
        for i in 0..50u32 {
            let addr = if i == 25 { 0x0000_0018 } else { 0x0800_8000 + i * 4 };
            eng.record_ro_write_finding(hot_pc, addr, 4, 0xDEAD_BEEF);
        }
        assert_eq!(eng.ro_write_findings().len(), 101);
        let hot = eng.ro_write_findings().iter().find(|f| f.pc == hot_pc).unwrap();
        assert_eq!(hot.count, 50);
        assert!(hot.null_deref);

    }

    #[test]
    fn test_bitband_canonicalizes_peripheral_and_isolates_sram_with_mmio_ext() {
        use std::sync::{Arc, Mutex};
        struct RecordingExt {
            reads: Arc<Mutex<Vec<u32>>>,
            writes: Arc<Mutex<Vec<(u32, u32)>>>,
            store: Arc<Mutex<std::collections::HashMap<u32, u32>>>,
        }
        impl MmioExtension for RecordingExt {
            fn as_any(&self) -> &dyn Any { self }
            fn as_any_mut(&mut self) -> &mut dyn Any { self }
            fn pre_read(&mut self, addr: u32, _size: u32) -> Option<u32> {
                self.reads.lock().unwrap().push(addr);
                self.store.lock().unwrap().get(&addr).copied()
            }
            fn on_write(&mut self, addr: u32, _size: u32, val: u32) -> bool {
                self.writes.lock().unwrap().push((addr, val));
                self.store.lock().unwrap().insert(addr, val);
                true
            }
        }
        let reads = Arc::new(Mutex::new(Vec::new()));
        let writes = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let mut eng = Engine::new();
        assert!(eng.add_bitband(0x4200_0000, 0x0200_0000, 0x4000_0000));
        eng.set_mmio_extension(Some(Box::new(RecordingExt {
            reads: Arc::clone(&reads),
            writes: Arc::clone(&writes),
            store: Arc::clone(&store),
        })));

        // Write 1 to peripheral bit-band alias 0x420e_0020 -> canonical 0x4000_7000 bit 8 (0x100)
        assert!(eng.guest_write(0x420E_0020, 4, 1));
        assert_eq!(eng.on_mmio_read(0x420E_0020, 4), Some(1));
        assert_eq!(eng.on_mmio_read(0x4000_7000, 4), Some(1 << 8));
        // Clear bit 8 via bit-band alias
        assert!(eng.guest_write(0x420E_0020, 4, 0));
        assert_eq!(eng.on_mmio_read(0x4000_7000, 4), Some(0));

        // Verify mmio_ext NEVER saw any 0x42xx_xxxx alias address!
        for &a in reads.lock().unwrap().iter() {
            assert_eq!(a, 0x4000_7000, "mmio_ext read saw non-canonical address {a:#x}");
        }
        for &(a, _) in writes.lock().unwrap().iter() {
            assert_eq!(a, 0x4000_7000, "mmio_ext write saw non-canonical address {a:#x}");
        }
    }
}

/// True if an interrupt handler only branches to itself, directly or through
/// unconditional branch veneers.
pub fn terminal_interrupt_handler(
    vector: u32,
    mut read_half: impl FnMut(u32) -> Option<u16>,
) -> bool {
    let mut pc = vector & !1;
    let mut seen = [0u32; 8];
    for n in 0..seen.len() {
        seen[n] = pc;
        let Some(hw) = read_half(pc) else { return false };
        if hw & 0xF800 != 0xE000 {
            return false;
        }
        let imm = i32::from(hw & 0x7FF);
        let offset = if imm & 0x400 != 0 { imm - 0x800 } else { imm } * 2;
        let target = (i64::from(pc) + 4 + i64::from(offset)) as u32;
        if seen[..=n].contains(&target) {
            return true;
        }
        pc = target;
    }
    false
}
