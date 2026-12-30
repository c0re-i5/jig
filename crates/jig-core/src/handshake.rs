/* SPDX-License-Identifier: MIT */
//! SPI, I2C, and STM32F4 ADC handshakes.
//!
//! The behavior matches ``Spi``, ``I2c``, and ``Adc`` in
//! ``rehost.peripherals.stm32f4``. A board file supplies ``miso``,
//! ``ack_addresses``, and ``channels``. Nothing here names a board or a part.

use std::collections::BTreeMap;

use super::spi_resp::SpiResponder;
use super::{JigAdcF4State, JigCell, JigI2cState, JigSpiState};

const SPI_RXNE: u32 = 1 << 0;
const SPI_TXE: u32 = 1 << 1;
const SPI_BSY: u32 = 1 << 7;
/// `SPI_SR.FRLVL` occupies bits 10:9. `01` means one quarter of the RX FIFO.
const SPI_FRLVL_QUARTER: u32 = 0b01 << 9;
const SPI_FRLVL_MASK: u32 = 0b11 << 9;
/// `SPI_SR.FTLVL` occupies bits 12:11. Empty is `00`.
const SPI_FTLVL_MASK: u32 = 0b11 << 11;

const I2C_SB: u32 = 1 << 0;
const I2C_ADDR: u32 = 1 << 1;
const I2C_BTF: u32 = 1 << 2;
const I2C_RXNE: u32 = 1 << 6;
const I2C_TXE: u32 = 1 << 7;
const I2C_AF: u32 = 1 << 10;
const I2C_START: u32 = 1 << 8;
const I2C_STOP: u32 = 1 << 9;
const I2C_ACK: u32 = 1 << 10;
const I2C_POS: u32 = 1 << 11;
const I2C_MSL: u32 = 1 << 0;
const I2C_BUSY: u32 = 1 << 1;
const I2C_TRA: u32 = 1 << 2;

const ADC_EOC: u32 = 1 << 1;
const ADC_JEOC: u32 = 1 << 2;
const ADC_JSTRT: u32 = 1 << 3;
const ADC_SWSTART: u32 = 1 << 30;
const ADC_JSWSTART: u32 = 1 << 22;
const ADC_AWD: u32 = 1 << 0;
const ADC_STRT: u32 = 1 << 4;
const ADC_OVR: u32 = 1 << 5;
/// EOC is not stored in SR: it comes from the conversion flag. STRT, OVR and
/// AWD are stored and stay set until software clears them (rc_w0).
const ADC_SR_STATUS: u32 = 1 << 1;

#[derive(Clone)]
pub enum BusSnap {
    Spi {
        index: u32,
        state: JigSpiState,
        cells: Vec<JigCell>,
        resp: Vec<u8>,
    },
    I2c {
        index: u32,
        state: JigI2cState,
        cells: Vec<JigCell>,
    },
    Adc {
        index: u32,
        state: JigAdcF4State,
        cells: Vec<JigCell>,
    },
}

impl BusSnap {
    pub fn index(&self) -> u32 {
        match self {
            BusSnap::Spi { index, .. }
            | BusSnap::I2c { index, .. }
            | BusSnap::Adc { index, .. } => *index,
        }
    }
}

struct SpiBody {
    miso: u8,
    rx_byte: u8,
    rx_pending: bool,
    resp: Option<Box<SpiResponder>>,
    xfers: u32,
}

struct I2cBody {
    /// Bit `n` set means 7-bit address `n` is acknowledged.
    ack: u128,
    /// When set, every nonzero 7-bit address is acknowledged. Probe discovery
    /// turns this on; fuzzing leaves it off so the configured list still NACKs.
    ack_all: bool,
    /// Address phases observed on this bus.
    xfers: u32,
    /// Bit `n` set means 7-bit address `n` was seen on an address phase.
    seen_addrs: u128,
    sr1: u32,
    sr1_read: bool,
    master: bool,
    tra: bool,
    expect_address: bool,
    reading: bool,
    rx_full: bool,
    shift_full: bool,
    /// Whether a second byte follows is decided when firmware first looks at
    /// the received byte, so ACK set just after ADDR clears still counts: the
    /// hardware samples ACK at the end of the byte, not at the address.
    shift_pending: bool,
    rx_byte: u8,
    /// Last 7-bit address on the bus. Used only while a fuzz feed is armed.
    addr: u8,
}

/// Testcase bytes consumed by SPI transfers or I2C master-reads.
/// Absent on the default path, so UART and USB campaigns pay nothing.
struct BusFeed {
    bytes: Vec<u8>,
    pos: usize,
    fallback: u8,
    /// 7-bit I2C address that owns the stream. `None` feeds every SPI transfer.
    address: Option<u8>,
}

impl BusFeed {
    fn matches(&self, address: u8) -> bool {
        match self.address {
            Some(want) => want == address,
            None => true,
        }
    }

    fn peek(&self) -> u8 {
        self.bytes.get(self.pos).copied().unwrap_or(self.fallback)
    }

    fn advance(&mut self) {
        if self.pos < self.bytes.len() {
            self.pos += 1;
        }
    }

    fn take(&mut self) -> u8 {
        let byte = self.peek();
        self.advance();
        byte
    }
}

struct AdcBody {
    default_sample: u32,
    channels: BTreeMap<u32, u32>,
    eoc: [bool; 3],
    sample: [u32; 3],
}

enum Body {
    Spi(SpiBody),
    I2c(I2cBody),
    Adc(AdcBody),
}

pub struct Handshake {
    pub base: u32,
    pub size: u32,
    cells: BTreeMap<u32, u32>,
    body: Body,
    feed: Option<BusFeed>,
}

impl Handshake {
    pub fn classify_offset(&self, off: u32) -> crate::engine::MmioRegRole {
        let word = off & !3;
        match &self.body {
            Body::Spi(_) => match word {
                0x08 => crate::engine::MmioRegRole::ExternalStatus,
                0x0C => crate::engine::MmioRegRole::ExternalData,
                _ => crate::engine::MmioRegRole::HardwareState,
            },
            Body::I2c(_) => match word {
                0x10 => crate::engine::MmioRegRole::ExternalData,
                0x14 | 0x18 => crate::engine::MmioRegRole::ExternalStatus,
                _ => crate::engine::MmioRegRole::HardwareState,
            },
            Body::Adc(_) => match word {
                0x00 => crate::engine::MmioRegRole::ExternalStatus,
                0x4C => crate::engine::MmioRegRole::ExternalData,
                _ => crate::engine::MmioRegRole::HardwareState,
            },
        }
    }

    pub fn spi(base: u32, size: u32, miso: u32) -> Self {
        let miso = (miso & 0xFF) as u8;
        let mut cells = BTreeMap::new();
        // SR reset is TXE. BSY and RXNE read clear until a data register write.
        cells.insert(0x08, SPI_TXE);
        Self {
            base,
            size,
            cells,
            body: Body::Spi(SpiBody {
                miso,
                rx_byte: miso,
                rx_pending: false,
                resp: None,
                xfers: 0,
            }),
            feed: None,
        }
    }

    pub fn i2c(base: u32, size: u32, addresses: &[u32]) -> Self {
        let mut ack = 0u128;
        for address in addresses {
            ack |= 1u128 << (address & 0x7F);
        }
        Self {
            base,
            size,
            cells: BTreeMap::new(),
            body: Body::I2c(I2cBody {
                ack,
                ack_all: false,
                xfers: 0,
                seen_addrs: 0,
                sr1: 0,
                sr1_read: false,
                master: false,
                tra: false,
                expect_address: false,
                reading: false,
                rx_full: false,
                shift_full: false,
                shift_pending: false,
                rx_byte: 0xFF,
                addr: 0,
            }),
            feed: None,
        }
    }

    pub fn adc(base: u32, size: u32, default_sample: u32, channels: &[(u32, u32)]) -> Self {
        let default_sample = default_sample & 0xFFF;
        let mut map = BTreeMap::new();
        for &(channel, sample) in channels {
            map.insert(channel, sample & 0xFFF);
        }
        Self {
            base,
            size,
            cells: BTreeMap::new(),
            body: Body::Adc(AdcBody {
                default_sample,
                channels: map,
                eoc: [false; 3],
                sample: [default_sample; 3],
            }),
            feed: None,
        }
    }

    /// `(consumed, drained)` for SPI/I2C idle-halt. ADC has no feed view.
    /// An unarmed bus counts as drained so a campaign that never feeds it
    /// can still go idle after the quiet window.
    pub fn idle_view(&self) -> Option<(u32, bool)> {
        match &self.body {
            Body::Spi(_) | Body::I2c(_) => {
                let consumed = self.feed.as_ref().map(|feed| feed.pos as u32).unwrap_or(0);
                let drained = self
                    .feed
                    .as_ref()
                    .map(|feed| feed.pos >= feed.bytes.len())
                    .unwrap_or(true);
                Some((consumed, drained))
            }
            Body::Adc(_) => None,
        }
    }

    /// Arm this bus to consume `bytes` on later SPI transfers or I2C master-reads.
    /// Reuses the previous buffer. Boot leaves the feed unset.
    pub fn arm_feed(&mut self, bytes: &[u8], fallback: u8, address: Option<u32>) {
        let address = address.map(|value| (value & 0x7F) as u8);
        match &mut self.feed {
            Some(feed) => {
                feed.bytes.clear();
                feed.bytes.extend_from_slice(bytes);
                feed.pos = 0;
                feed.fallback = fallback;
                feed.address = address;
            }
            None => {
                self.feed = Some(BusFeed {
                    bytes: bytes.to_vec(),
                    pos: 0,
                    fallback,
                    address,
                });
            }
        }
    }

    pub fn modeled(&self, word: u32) -> bool {
        match &self.body {
            Body::Spi(_) => matches!(word, 0x00 | 0x04 | 0x08 | 0x0C),
            Body::I2c(_) => matches!(word, 0x00 | 0x04 | 0x10 | 0x14 | 0x18),
            Body::Adc(_) => word < 0x300 && matches!(word % 0x100, 0x00 | 0x08 | 0x3C | 0x40 | 0x44 | 0x48 | 0x4C),
        }
    }

    pub fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        let word = aligned(offset, size, self.size)?;
        let stored = self.cell(word);
        let cr1 = self.cell(0x00);
        let shown = match &mut self.body {
            Body::Spi(spi) => spi_read(&self.cells, spi, word, stored),
            Body::I2c(i2c) => i2c_read(i2c, word, stored, cr1, self.feed.as_mut()),
            Body::Adc(adc) => adc_read(&self.cells, adc, word, stored),
        };
        Some(extract(shown, offset, size, word))
    }

    /// Stored word with no side effects. Unmodeled offsets use this so a poll
    /// can still satisfy them. Modeled reads go through [`Self::read`].
    pub fn peek(&self, offset: u32, size: u32) -> Option<u32> {
        let word = aligned(offset, size, self.size)?;
        Some(extract(self.cell(word), offset, size, word))
    }

    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        let Some(word) = aligned(offset, size, self.size) else {
            return false;
        };
        let old = self.cell(word);
        let new = insert(old, offset, size, word, value);
        let stored = match &mut self.body {
            Body::Spi(spi) => spi_write(spi, word, new, self.feed.as_mut()),
            Body::I2c(i2c) => i2c_write(i2c, word, old, new),
            Body::Adc(adc) => adc_write(&mut self.cells, adc, word, old, new),
        };
        self.cells.insert(word, stored);
        true
    }

    pub fn copy_cells(&self, dst: *mut JigCell, cap: u32) -> i32 {
        if dst.is_null() {
            return self.cells.len() as i32;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(dst, cap as usize) };
        let mut n = 0usize;
        for (off, val) in &self.cells {
            if n >= out.len() {
                break;
            }
            out[n] = JigCell {
                off: *off,
                val: *val,
            };
            n += 1;
        }
        n as i32
    }

    pub fn replace_cells(&mut self, cells: &[JigCell]) {
        self.cells.clear();
        for cell in cells {
            let word = cell.off & !3;
            if word < self.size {
                self.cells.insert(word, cell.val);
            }
        }
    }

    pub fn cells_vec(&self) -> Vec<JigCell> {
        self.cells
            .iter()
            .map(|(off, val)| JigCell {
                off: *off,
                val: *val,
            })
            .collect()
    }

    pub fn snap(&self, index: u32) -> BusSnap {
        let cells = self.cells_vec();
        match &self.body {
            Body::Spi(spi) => BusSnap::Spi {
                index,
                state: JigSpiState {
                    rx_byte: u32::from(spi.rx_byte),
                    rx_pending: u32::from(spi.rx_pending),
                },
                cells,
                resp: spi.resp.as_ref().map(|resp| resp.pack()).unwrap_or_default(),
            },
            Body::I2c(i2c) => BusSnap::I2c {
                index,
                state: i2c_state(i2c),
                cells,
            },
            Body::Adc(adc) => BusSnap::Adc {
                index,
                state: adc_state(adc),
                cells,
            },
        }
    }

    pub fn restore(&mut self, snap: &BusSnap) -> bool {
        if let Some(feed) = &mut self.feed {
            feed.pos = 0;
        }
        match snap {
            BusSnap::Spi { state, cells, resp, .. } => {
                if !matches!(self.body, Body::Spi(_)) {
                    return false;
                }
                self.replace_cells(cells);
                let Body::Spi(spi) = &mut self.body else {
                    return false;
                };
                spi.rx_byte = (state.rx_byte & 0xFF) as u8;
                spi.rx_pending = state.rx_pending != 0;
                if let Some(live) = spi.resp.as_mut() {
                    if resp.is_empty() {
                        live.reset();
                    } else if !live.unpack(resp) {
                        return false;
                    }
                }
                true
            }
            BusSnap::I2c { state, cells, .. } => {
                if !matches!(self.body, Body::I2c(_)) {
                    return false;
                }
                self.replace_cells(cells);
                let Body::I2c(i2c) = &mut self.body else {
                    return false;
                };
                load_i2c(i2c, state);
                true
            }
            BusSnap::Adc { state, cells, .. } => {
                if !matches!(self.body, Body::Adc(_)) {
                    return false;
                }
                self.replace_cells(cells);
                let Body::Adc(adc) = &mut self.body else {
                    return false;
                };
                load_adc(adc, state);
                true
            }
        }
    }

    pub fn store_spi(&self) -> Option<JigSpiState> {
        let Body::Spi(spi) = &self.body else {
            return None;
        };
        Some(JigSpiState {
            rx_byte: u32::from(spi.rx_byte),
            rx_pending: u32::from(spi.rx_pending),
        })
    }

    pub fn load_spi(&mut self, state: &JigSpiState) -> bool {
        let Body::Spi(spi) = &mut self.body else {
            return false;
        };
        spi.rx_byte = (state.rx_byte & 0xFF) as u8;
        spi.rx_pending = state.rx_pending != 0;
        if let Some(feed) = &mut self.feed {
            feed.pos = 0;
        }
        true
    }

    pub fn set_spi_responder(&mut self, spec: super::spi_resp::SpiResponderSpec) -> bool {
        let Body::Spi(spi) = &mut self.body else {
            return false;
        };
        spi.resp = Some(Box::new(SpiResponder::new(spec)));
        true
    }

    pub fn spi_resp_pack(&self) -> Vec<u8> {
        match &self.body {
            Body::Spi(spi) => spi.resp.as_ref().map(|resp| resp.pack()).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub fn spi_resp_unpack(&mut self, bytes: &[u8]) -> bool {
        let Body::Spi(spi) = &mut self.body else {
            return false;
        };
        match spi.resp.as_mut() {
            Some(resp) if bytes.is_empty() => {
                resp.reset();
                true
            }
            Some(resp) => resp.unpack(bytes),
            None => bytes.is_empty(),
        }
    }

    pub fn spi_xfers(&self) -> u32 {
        match &self.body {
            Body::Spi(spi) => spi.xfers,
            _ => 0,
        }
    }

    pub fn set_i2c_ack_all(&mut self, enable: bool) {
        if let Body::I2c(i2c) = &mut self.body {
            i2c.ack_all = enable;
        }
    }

    pub fn i2c_activity(&self) -> Option<(u32, u128)> {
        match &self.body {
            Body::I2c(i2c) => Some((i2c.xfers, i2c.seen_addrs)),
            _ => None,
        }
    }

    pub fn store_i2c(&self) -> Option<JigI2cState> {
        let Body::I2c(i2c) = &self.body else {
            return None;
        };
        Some(i2c_state(i2c))
    }

    pub fn load_i2c(&mut self, state: &JigI2cState) -> bool {
        let Body::I2c(i2c) = &mut self.body else {
            return false;
        };
        load_i2c(i2c, state);
        if let Some(feed) = &mut self.feed {
            feed.pos = 0;
        }
        true
    }

    pub fn store_adc(&self) -> Option<JigAdcF4State> {
        let Body::Adc(adc) = &self.body else {
            return None;
        };
        Some(adc_state(adc))
    }

    pub fn load_adc(&mut self, state: &JigAdcF4State) -> bool {
        let Body::Adc(adc) = &mut self.body else {
            return false;
        };
        load_adc(adc, state);
        true
    }

    fn cell(&self, word: u32) -> u32 {
        self.cells.get(&word).copied().unwrap_or(0)
    }
}

fn spi_read(cells: &BTreeMap<u32, u32>, spi: &mut SpiBody, word: u32, stored: u32) -> u32 {
    if word == 0x08 {
        // TXE stays set. RXNE and BSY are forced, then RXNE is added after a DR write.
        // FTLVL stays empty while TXE is set. FRLVL reports a quarter-full RX
        // FIFO once a byte is waiting, so 8-bit polls of SR+1 observe the same
        // handshake as a 16-bit or 32-bit SR read.
        let status = SPI_RXNE | SPI_TXE | SPI_BSY | SPI_FRLVL_MASK | SPI_FTLVL_MASK;
        let mut value = (stored & !status) | SPI_TXE;
        if cells.contains_key(&0x0C) && spi.rx_pending {
            value |= SPI_RXNE | SPI_FRLVL_QUARTER;
        }
        return value;
    }
    if word == 0x0C {
        spi.rx_pending = false;
        return u32::from(spi.rx_byte);
    }
    stored
}

fn spi_write(spi: &mut SpiBody, word: u32, new: u32, feed: Option<&mut BusFeed>) -> u32 {
    if word == 0x0C {
        let mosi = (new & 0xFF) as u8;
        spi.xfers = spi.xfers.saturating_add(1);
        let byte = if let Some(resp) = spi.resp.as_mut() {
            match resp.transfer(mosi) {
                Some(byte) => byte,
                None => match feed {
                    Some(feed) => feed.take(),
                    None => spi.miso,
                },
            }
        } else {
            match feed {
                Some(feed) => feed.take(),
                None => spi.miso,
            }
        };
        spi.rx_byte = byte;
        spi.rx_pending = true;
        return u32::from(byte);
    }
    new
}

fn i2c_read(
    i2c: &mut I2cBody,
    word: u32,
    stored: u32,
    cr1: u32,
    mut feed: Option<&mut BusFeed>,
) -> u32 {
    if (word == 0x14 || word == 0x10) && i2c.shift_pending {
        i2c_decide_shift(i2c, cr1);
    }
    if word == 0x14 {
        i2c.sr1_read = true;
        let mut value = i2c.sr1 | I2C_TXE;
        if i2c.reading && i2c.rx_full {
            value |= I2C_RXNE;
            if i2c.shift_full {
                value |= I2C_BTF;
            }
        }
        return value;
    }
    if word == 0x18 {
        if i2c.sr1_read {
            let armed = i2c.sr1 & I2C_ADDR != 0;
            i2c.sr1 &= !I2C_ADDR;
            i2c.sr1_read = false;
            // Reception starts after ADDR is cleared, once ACK/POS are programmed.
            if armed && i2c.reading && i2c.master {
                i2c_rx_start(i2c, feed.as_deref());
            }
        }
        let mut value = 0;
        if i2c.master {
            value |= I2C_MSL | I2C_BUSY;
            if i2c.tra {
                value |= I2C_TRA;
            }
        }
        return value;
    }
    if word == 0x10 {
        if i2c.reading && i2c.rx_full {
            let value = u32::from(i2c.rx_byte);
            let feeding = feed
                .as_ref()
                .map(|feed| feed.matches(i2c.addr))
                .unwrap_or(false);
            if feeding {
                if let Some(feed) = feed.as_mut() {
                    feed.advance();
                }
            }
            if i2c.shift_full {
                i2c.rx_byte = if feeding {
                    feed.as_ref().map(|feed| feed.peek()).unwrap_or(0xFF)
                } else {
                    0xFF
                };
                // STOP clears master; keep the shifter byte for the second DR read.
                i2c.shift_full = i2c.master;
            } else {
                i2c.rx_full = false;
            }
            return value;
        }
        return 0xFF;
    }
    stored
}

fn i2c_rx_start(i2c: &mut I2cBody, feed: Option<&BusFeed>) {
    i2c.rx_byte = match feed {
        Some(feed) if feed.matches(i2c.addr) => feed.peek(),
        _ => 0xFF,
    };
    i2c.rx_full = true;
    i2c.shift_full = false;
    i2c.shift_pending = true;
}

/// ACK, or POS with ACK cleared, clocks a second byte into the shifter (BTF).
fn i2c_decide_shift(i2c: &mut I2cBody, cr1: u32) {
    i2c.shift_pending = false;
    if i2c.reading && i2c.rx_full {
        i2c.shift_full = cr1 & (I2C_ACK | I2C_POS) != 0;
    }
}

fn i2c_write(i2c: &mut I2cBody, word: u32, old: u32, new: u32) -> u32 {
    if word == 0x00 {
        if new & I2C_START != 0 {
            i2c.sr1 = (i2c.sr1 & !(I2C_ADDR | I2C_AF | I2C_BTF)) | I2C_SB;
            i2c.expect_address = true;
            i2c.master = true;
        }
        if new & I2C_STOP != 0 {
            i2c.expect_address = false;
            i2c.sr1 &= !(I2C_SB | I2C_ADDR | I2C_BTF);
            i2c.master = false;
            i2c.tra = false;
            // DR/shifter stay readable: STOP is often programmed before the last DR read.
        }
        if new & 1 == 0 {
            i2c.sr1 = 0;
            i2c.master = false;
            i2c.tra = false;
            i2c.reading = false;
            i2c.rx_full = false;
            i2c.shift_full = false;
            i2c.shift_pending = false;
        }
        return new & !(I2C_START | I2C_STOP);
    }
    if word == 0x10 {
        let byte = (new & 0xFF) as u8;
        if i2c.expect_address || i2c.sr1 & I2C_SB != 0 {
            i2c_address(i2c, byte);
        } else if i2c.master && i2c.tra && !i2c.reading && i2c.sr1 & I2C_AF == 0 {
            // The byte leaves at once, so DR and the shifter are both empty.
            i2c.sr1 |= I2C_BTF;
        }
        return u32::from(byte);
    }
    if word == 0x14 {
        if new & I2C_AF == 0 {
            i2c.sr1 &= !I2C_AF;
        }
        return old;
    }
    new
}

fn i2c_address(i2c: &mut I2cBody, byte: u8) {
    i2c.sr1 &= !(I2C_SB | I2C_BTF);
    i2c.expect_address = false;
    let address = (byte >> 1) & 0x7F;
    let read = byte & 1 != 0;
    i2c.xfers = i2c.xfers.saturating_add(1);
    i2c.seen_addrs |= 1u128 << address;
    let acked = (i2c.ack_all && address != 0) || (i2c.ack & (1u128 << address) != 0);
    i2c.addr = address;
    i2c.reading = read;
    i2c.tra = !read;
    i2c.rx_full = false;
    i2c.shift_full = false;
    i2c.shift_pending = false;
    if acked {
        i2c.sr1 = (i2c.sr1 | I2C_ADDR) & !I2C_AF;
    } else {
        i2c.sr1 = (i2c.sr1 | I2C_AF) & !I2C_ADDR;
    }
}

fn adc_bank(offset: u32) -> Option<(usize, u32)> {
    if offset >= 0x300 {
        return None;
    }
    Some(((offset / 0x100) as usize, offset % 0x100))
}

fn adc_read(cells: &BTreeMap<u32, u32>, adc: &mut AdcBody, word: u32, stored: u32) -> u32 {
    let Some((bank, local)) = adc_bank(word) else {
        return stored;
    };
    if (0x3C..=0x48).contains(&local) {
        // JDR1..JDR4. With JL + 1 conversions the sequence occupies the
        // last ranks of JSQR, so JDR1 holds the first of them.
        let jsqr = cells.get(&(bank as u32 * 0x100 + 0x38)).copied().unwrap_or(0);
        let length = (jsqr >> 20) & 3;
        let rank = (local - 0x3C) / 4;
        if rank > length {
            return 0;
        }
        let channel = (jsqr >> (5 * (3 - length + rank))) & 0x1F;
        return adc_sample(adc, channel);
    }
    if local == 0x00 {
        let mut value = stored & !ADC_SR_STATUS;
        if adc.eoc[bank] {
            value |= ADC_EOC;
        }
        return value;
    }
    if local == 0x4C {
        adc.eoc[bank] = false;
        return adc.sample[bank] & 0xFFF;
    }
    if local == 0x08 {
        return stored & !ADC_SWSTART;
    }
    stored
}

/// A conversion finished while the last one was still unread. Overrun
/// detection runs with EOCS set; with DMA set the DMA reads DR instead.
fn adc_overrun_detected(cr2: u32) -> bool {
    const DMA: u32 = 1 << 8;
    const EOCS: u32 = 1 << 10;
    cr2 & EOCS != 0 && cr2 & DMA == 0
}

/// Analog watchdog on a regular conversion: AWDEN, optionally one channel
/// (AWDSGL with AWDCH), and the sample outside LTR..=HTR (HTR resets to 0xFFF).
fn adc_watchdog_trips(cells: &BTreeMap<u32, u32>, base: u32, channel: u32, sample: u32) -> bool {
    let cr1 = cells.get(&(base + 0x04)).copied().unwrap_or(0);
    if cr1 & (1 << 23) == 0 {
        return false;
    }
    if cr1 & (1 << 9) != 0 && cr1 & 0x1F != channel {
        return false;
    }
    let high = cells.get(&(base + 0x24)).copied().unwrap_or(0xFFF) & 0xFFF;
    let low = cells.get(&(base + 0x28)).copied().unwrap_or(0) & 0xFFF;
    sample > high || sample < low
}

fn adc_sample(adc: &AdcBody, channel: u32) -> u32 {
    adc.channels.get(&channel).copied().unwrap_or(adc.default_sample) & 0xFFF
}

fn adc_write(cells: &mut BTreeMap<u32, u32>, adc: &mut AdcBody, word: u32, old: u32, new: u32) -> u32 {
    let Some((bank, local)) = adc_bank(word) else {
        return new;
    };
    if local == 0x08 && new & (ADC_SWSTART | ADC_JSWSTART) != 0 {
        if new & ADC_SWSTART != 0 {
            let base = bank as u32 * 0x100;
            let overrun = adc.eoc[bank] && adc_overrun_detected(new);
            adc.eoc[bank] = true;
            let channel = cells.get(&(base + 0x34)).copied().unwrap_or(0) & 0x1F;
            adc.sample[bank] = adc_sample(adc, channel);
            let mut sr = cells.get(&base).copied().unwrap_or(0) | ADC_STRT;
            if overrun {
                sr |= ADC_OVR;
            }
            if adc_watchdog_trips(cells, base, channel, adc.sample[bank]) {
                sr |= ADC_AWD;
            }
            cells.insert(base, sr);
        }
        if new & ADC_JSWSTART != 0 {
            // An injected conversion completes at once. JEOC and JSTRT stay
            // set in SR until software clears them.
            let sr = bank as u32 * 0x100;
            let value = cells.get(&sr).copied().unwrap_or(0) | ADC_JEOC | ADC_JSTRT;
            cells.insert(sr, value);
        }
        return new & !(ADC_SWSTART | ADC_JSWSTART);
    }
    if local == 0x00 {
        return old & new;
    }
    new
}

fn i2c_state(i2c: &I2cBody) -> JigI2cState {
    JigI2cState {
        sr1: i2c.sr1,
        master: u32::from(i2c.master),
        tra: u32::from(i2c.tra),
        sr1_read: u32::from(i2c.sr1_read),
        expect_address: u32::from(i2c.expect_address),
        reading: u32::from(i2c.reading),
        rx_full: u32::from(i2c.rx_full)
            | (u32::from(i2c.shift_full) << 1)
            | (u32::from(i2c.shift_pending) << 2),
        rx_byte: u32::from(i2c.rx_byte),
    }
}

fn load_i2c(i2c: &mut I2cBody, state: &JigI2cState) {
    i2c.sr1 = state.sr1;
    i2c.master = state.master != 0;
    i2c.tra = state.tra != 0;
    i2c.sr1_read = state.sr1_read != 0;
    i2c.expect_address = state.expect_address != 0;
    i2c.reading = state.reading != 0;
    i2c.rx_full = state.rx_full & 1 != 0;
    i2c.shift_full = state.rx_full & 2 != 0;
    i2c.shift_pending = state.rx_full & 4 != 0;
    i2c.rx_byte = (state.rx_byte & 0xFF) as u8;
}

fn adc_state(adc: &AdcBody) -> JigAdcF4State {
    JigAdcF4State {
        eoc0: u32::from(adc.eoc[0]),
        eoc1: u32::from(adc.eoc[1]),
        eoc2: u32::from(adc.eoc[2]),
        sample0: adc.sample[0],
        sample1: adc.sample[1],
        sample2: adc.sample[2],
    }
}

fn load_adc(adc: &mut AdcBody, state: &JigAdcF4State) {
    adc.eoc = [state.eoc0 != 0, state.eoc1 != 0, state.eoc2 != 0];
    adc.sample = [
        state.sample0 & 0xFFF,
        state.sample1 & 0xFFF,
        state.sample2 & 0xFFF,
    ];
}

fn aligned(offset: u32, size: u32, limit: u32) -> Option<u32> {
    if size != 1 && size != 2 && size != 4 {
        return None;
    }
    if offset.checked_add(size)? > limit {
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

    #[test]
    fn adc_jswstart_raises_jeoc_and_jdr_returns_the_injected_channel() {
        let mut adc = Handshake::adc(0x4001_2000, 0x400, 2048, &[(4, 3000), (9, 100)]);
        // JL = 1: two conversions in JSQ3 and JSQ4.
        assert!(adc.write(0x38, 4, (1 << 20) | (4 << 10) | (9 << 15)));
        assert_eq!(adc.read(0x00, 4).unwrap() & ADC_JEOC, 0);
        assert!(adc.write(0x08, 4, ADC_JSWSTART | 1));
        assert_eq!(adc.read(0x08, 4).unwrap() & ADC_JSWSTART, 0);
        assert_ne!(adc.read(0x00, 4).unwrap() & ADC_JEOC, 0);
        assert_eq!(adc.read(0x3C, 4), Some(3000));
        assert_eq!(adc.read(0x40, 4), Some(100));
        assert_eq!(adc.read(0x44, 4), Some(0));
        assert_ne!(adc.read(0x00, 4).unwrap() & ADC_JEOC, 0, "reading JDR leaves JEOC set");
        assert!(adc.write(0x00, 4, !ADC_JEOC));
        assert_eq!(adc.read(0x00, 4).unwrap() & ADC_JEOC, 0, "software clears JEOC");
    }

    const I2C_PE: u32 = 1;
    const I2C_START: u32 = 1 << 8;
    const I2C_ADDR: u32 = 1 << 1;
    const I2C_AF: u32 = 1 << 10;

    fn i2c_start(bus: &mut Handshake, addr7: u8) {
        assert!(bus.write(0x00, 4, I2C_PE | I2C_START));
        assert!(bus.write(0x10, 4, u32::from(addr7) << 1));
    }

    fn sr1(bus: &mut Handshake) -> u32 {
        bus.read(0x14, 4).expect("sr1")
    }

    #[test]
    fn i2c_ack_all_defaults_off_and_unknown_addresses_nack() {
        let mut bus = Handshake::i2c(0x2000, 0x400, &[0x50]);
        assert_eq!(bus.i2c_activity(), Some((0, 0)));
        i2c_start(&mut bus, 0x68);
        assert_ne!(sr1(&mut bus) & I2C_AF, 0);
        assert_eq!(sr1(&mut bus) & I2C_ADDR, 0);
        assert_eq!(bus.i2c_activity(), Some((1, 1u128 << 0x68)));
    }

    #[test]
    fn i2c_ack_all_acks_nonzero_addresses_and_tracks_the_seen_mask() {
        let mut bus = Handshake::i2c(0x2000, 0x400, &[]);
        bus.set_i2c_ack_all(true);
        i2c_start(&mut bus, 0x50);
        assert_ne!(sr1(&mut bus) & I2C_ADDR, 0);
        assert_eq!(sr1(&mut bus) & I2C_AF, 0);
        assert!(bus.write(0x00, 4, I2C_PE | (1 << 9)));
        i2c_start(&mut bus, 0x68);
        assert_ne!(sr1(&mut bus) & I2C_ADDR, 0);
        let (xfers, seen) = bus.i2c_activity().expect("i2c activity");
        assert_eq!(xfers, 2);
        assert_eq!(seen, (1u128 << 0x50) | (1u128 << 0x68));

        i2c_start(&mut bus, 0);
        assert_ne!(sr1(&mut bus) & I2C_AF, 0, "general call stays unacked");
        assert_eq!(sr1(&mut bus) & I2C_ADDR, 0);
        let (xfers, seen) = bus.i2c_activity().expect("i2c activity");
        assert_eq!(xfers, 3);
        assert_eq!(seen & 1, 1);
    }

    #[test]
    fn i2c_listed_address_still_acks_when_ack_all_is_off() {
        let mut bus = Handshake::i2c(0x2000, 0x400, &[0x50]);
        i2c_start(&mut bus, 0x50);
        assert_ne!(sr1(&mut bus) & I2C_ADDR, 0);
        assert_eq!(bus.i2c_activity(), Some((1, 1u128 << 0x50)));
    }
}
