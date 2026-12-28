/* SPDX-License-Identifier: MIT */
//! Synopsys DesignWare USB OTG FS device core and a USB 2.0 CDC ACM host.
//!
//! The register block is the FS device programming model: four bidirectional
//! endpoints, the global and device register files, a per-endpoint IN FIFO,
//! and one shared slave-mode RX FIFO. A board file turns the host on by
//! attaching `kind: usb_cdc` to an `stm32_otg` window. Endpoint numbers,
//! packet sizes, and the CDC interface index come from the descriptors the
//! guest returns. Nothing here names a board or a firmware image.
//!
//! Without a `usb_cdc` attachment the engine keeps the small `GRSTCTL`
//! handshake on the plain F4 block. This model is only installed when the
//! board asks for a CDC host.

use std::collections::{BTreeMap, VecDeque};

pub const GSNPSID_VALUE: u32 = 0x4F54_281A;
pub const CID_VALUE: u32 = 0x0000_1200;
pub const DEFAULT_IRQ: i32 = 67;
pub const DEFAULT_CONNECT_US: u64 = 100_000;
const EP_COUNT: usize = 4;

const GOTGCTL: u32 = 0x000;
const GOTGINT: u32 = 0x004;
const GAHBCFG: u32 = 0x008;
const GUSBCFG: u32 = 0x00C;
const GRSTCTL: u32 = 0x010;
const GINTSTS: u32 = 0x014;
const GINTMSK: u32 = 0x018;
const GRXSTSR: u32 = 0x01C;
const GRXSTSP: u32 = 0x020;
const GRXFSIZ: u32 = 0x024;
const DIEPTXF0: u32 = 0x028;
const GCCFG: u32 = 0x038;
const CID: u32 = 0x03C;
const GSNPSID: u32 = 0x040;
const DCFG: u32 = 0x800;
const DCTL: u32 = 0x804;
const DSTS: u32 = 0x808;
const DIEPMSK: u32 = 0x810;
const DOEPMSK: u32 = 0x814;
const DAINT: u32 = 0x818;
const DAINTMSK: u32 = 0x81C;
const DIEPEMPMSK: u32 = 0x834;
const PCGCCTL: u32 = 0xE00;

const GINT: u32 = 1 << 0;
const RXFLVL: u32 = 1 << 4;
// OTG_FS_GINTSTS: USBRST is bit 12 and ENUMDNE is bit 13.
const USBRST: u32 = 1 << 12;
const ENUMDNE: u32 = 1 << 13;
const IEPINT: u32 = 1 << 18;
const OEPINT: u32 = 1 << 19;
const GINT_DYNAMIC: u32 = RXFLVL | IEPINT | OEPINT;

const CSRST: u32 = 1 << 0;
const RXFFLSH: u32 = 1 << 4;
const TXFFLSH: u32 = 1 << 5;
const AHBIDL: u32 = 1 << 31;
const GRST_SELF: u32 = CSRST | RXFFLSH | TXFFLSH;

const SDIS: u32 = 1 << 1;
const GINSTS: u32 = 1 << 2;
const GONSTS: u32 = 1 << 3;
const SGINAK: u32 = 1 << 7;
const CGINAK: u32 = 1 << 8;
const SGONAK: u32 = 1 << 9;
const CGONAK: u32 = 1 << 10;
const DCTL_ACTION: u32 = SGINAK | CGINAK | SGONAK | CGONAK;
const DCTL_STATUS: u32 = GINSTS | GONSTS;

const USBAEP: u32 = 1 << 15;
const NAKSTS: u32 = 1 << 17;
const STALL: u32 = 1 << 21;
const CNAK: u32 = 1 << 26;
const SNAK: u32 = 1 << 27;
const EPDIS: u32 = 1 << 30;
const EPENA: u32 = 1 << 31;
const EP_ACTION: u32 = CNAK | SNAK | EPDIS | (1 << 28) | (1 << 29);

const XFRC: u32 = 1 << 0;
const EPDISD: u32 = 1 << 1;
const STUP: u32 = 1 << 3;
const TXFE: u32 = 1 << 7;
const XFRSIZ_MASK: u32 = 0x7_FFFF;
/// DOEPTSIZx.PKTCNT, bits [28:19]. EP0 uses only bit 19; the rest stay zero.
const PKTCNT_SHIFT: u32 = 19;
const PKTCNT_MASK: u32 = 0x3FF;
/// DOEPTSIZ0.STUPCNT, bits [30:29]. A count of 1..=3 arms EP0 for SETUP.
const STUPCNT_SHIFT: u32 = 29;
const STUPCNT_MASK: u32 = 0x3;
/// DOEPCTLx.MPSIZ, bits [10:0]. EP0 encodes the size in bits [1:0].
const MPSIZ_MASK: u32 = 0x7FF;

const ASVLD: u32 = 1 << 18;
const BSVLD: u32 = 1 << 19;
const SESSION: u32 = ASVLD | BSVLD;

const PKT_OUT: u8 = 2;
const PKT_OUT_COMP: u8 = 3;
const PKT_SETUP_COMP: u8 = 4;
const PKT_SETUP: u8 = 6;

const DEV_DESC: u16 = 0x0100;
const CFG_DESC: u16 = 0x0200;
const STR_DESC: u16 = 0x0300;
const GET_DESCRIPTOR: u8 = 6;
const SET_ADDRESS: u8 = 5;
const SET_CONFIGURATION: u8 = 9;
const SET_LINE_CODING: u8 = 0x20;
const SET_CONTROL_LINE: u8 = 0x22;
const CDC_CLASS: u8 = 0x02;
const CDC_ACM: u8 = 0x02;
const DATA_CLASS: u8 = 0x0A;
const BULK: u8 = 0x02;

/// Discovered CDC ACM endpoints. Numbers come from the configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdcMap {
    pub comm_if: u8,
    pub config_value: u8,
    pub bulk_in: u8,
    pub bulk_in_mps: u16,
    pub bulk_out: u8,
    pub bulk_out_mps: u16,
    pub ep0_mps: u16,
    pub i_product: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RxPkt {
    ep: u8,
    status: u8,
    dpid: u8,
    data: Vec<u8>,
    /// Set on an OUT data packet that ends the transfer. `PKT_OUT_COMP` follows.
    completes: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveRx {
    ep: u8,
    data: Vec<u8>,
    off: usize,
    completes: bool,
}

/// Bulk OUT bytes moved out of `bulk_q` and into the RX FIFO, and how many
/// of them the application has already read. A flush puts the unread tail
/// back at the front of `bulk_q`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BulkHold {
    data: Vec<u8>,
    read: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SetupPkt {
    bm: u8,
    req: u8,
    value: u16,
    index: u16,
    length: u16,
}

impl SetupPkt {
    fn bytes(self) -> [u8; 8] {
        let mut raw = [0u8; 8];
        raw[0] = self.bm;
        raw[1] = self.req;
        raw[2..4].copy_from_slice(&self.value.to_le_bytes());
        raw[4..6].copy_from_slice(&self.index.to_le_bytes());
        raw[6..8].copy_from_slice(&self.length.to_le_bytes());
        raw
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    DevDesc(u16),
    SetAddr,
    CfgDesc(u16),
    StrDesc(u8),
    SetCfg,
    LineCoding,
    LineState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ctrl {
    Idle,
    NeedSetup(SetupPkt),
    SetupSent(SetupPkt),
    DataIn {
        length: u16,
        got: Vec<u8>,
    },
    DataOut {
        payload: Vec<u8>,
        sent: usize,
        inflight: bool,
    },
    StatusIn,
    StatusOut {
        inflight: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Link {
    Wait,
    Debounce(u64),
    Reset,
    Enum,
    Run,
}

/// One OTG FS device controller plus the CDC host attached to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbOtg {
    base: u32,
    size: u32,
    irq: i32,
    connect_after_us: u64,
    now_us: u64,
    cells: BTreeMap<u32, u32>,
    gotgctl: u32,
    gotgint: u32,
    gahbcfg: u32,
    gusbcfg: u32,
    grstctl: u32,
    gintsts: u32,
    gintmsk: u32,
    grxfsiz: u32,
    dieptxf0: u32,
    gccfg: u32,
    dieptxf: [u32; 3],
    dcfg: u32,
    touched: bool,
    dctl: u32,
    diepmsk: u32,
    doepmsk: u32,
    daintmsk: u32,
    diepempmsk: u32,
    pcgcctl: u32,
    diepctl: [u32; EP_COUNT],
    diepint: [u32; EP_COUNT],
    dieptsiz: [u32; EP_COUNT],
    doepctl: [u32; EP_COUNT],
    doepint: [u32; EP_COUNT],
    doeptsiz: [u32; EP_COUNT],
    in_buf: [Vec<u8>; EP_COUNT],
    rx_q: VecDeque<RxPkt>,
    active: Option<ActiveRx>,
    link: Link,
    steps: VecDeque<Step>,
    current: Option<Step>,
    ctrl: Ctrl,
    in_data: Vec<u8>,
    ready: bool,
    /// A finished control transfer left `STUPCNT` at 0. The next idle
    /// `GINTSTS` read arms one SETUP, unless the application programs the
    /// count itself first.
    pending_auto: bool,
    ep0_mps: u16,
    i_product: u8,
    config_value: u8,
    saw_comm: bool,
    comm_if: u8,
    bulk_in_ep: Option<u8>,
    bulk_in_mps: u16,
    bulk_out_ep: Option<u8>,
    bulk_out_mps: u16,
    bulk_q: VecDeque<u8>,
    bulk_inflight: bool,
    bulk_hold: Option<BulkHold>,
    /// Host bytes stay in `bulk_q` until the application arms the bulk OUT
    /// endpoint again. Set when a transfer completes and when a flush puts
    /// an unread chunk back, so the poll at the end of that write cannot
    /// refill an endpoint that is no longer accepting.
    bulk_needs_rearm: bool,
    in_drain: Vec<u8>,
}

/// Full controller and host state. `GuestSnap` stores one per claimed core.
pub type UsbSnap = UsbOtg;

impl UsbOtg {
    pub fn new(base: u32, size: u32, irq: i32, connect_after_us: u64) -> Self {
        let mut dev = Self {
            base,
            size,
            irq,
            connect_after_us,
            now_us: 0,
            cells: BTreeMap::new(),
            gotgctl: SESSION,
            gotgint: 0,
            gahbcfg: 0,
            gusbcfg: 0,
            grstctl: AHBIDL,
            gintsts: 0,
            gintmsk: 0,
            grxfsiz: 0,
            dieptxf0: 0,
            gccfg: 0,
            dieptxf: [0; 3],
            dcfg: 0,
            touched: false,
            // DCTL resets with soft-disconnect, global IN NAK, and global OUT NAK
            // clear. A stack that never writes DCTL still connects once the
            // global interrupt is enabled. A core reset restores this value.
            dctl: 0,
            diepmsk: 0,
            doepmsk: 0,
            daintmsk: 0,
            diepempmsk: 0,
            pcgcctl: 0,
            diepctl: [NAKSTS; EP_COUNT],
            diepint: [0; EP_COUNT],
            dieptsiz: [0; EP_COUNT],
            doepctl: [NAKSTS; EP_COUNT],
            doepint: [0; EP_COUNT],
            doeptsiz: [0; EP_COUNT],
            in_buf: std::array::from_fn(|_| Vec::new()),
            rx_q: VecDeque::new(),
            active: None,
            link: Link::Wait,
            steps: VecDeque::new(),
            current: None,
            ctrl: Ctrl::Idle,
            in_data: Vec::new(),
            ready: false,
            pending_auto: false,
            ep0_mps: 64,
            i_product: 0,
            config_value: 0,
            saw_comm: false,
            comm_if: 0,
            bulk_in_ep: None,
            bulk_in_mps: 64,
            bulk_out_ep: None,
            bulk_out_mps: 64,
            bulk_q: VecDeque::new(),
            bulk_inflight: false,
            bulk_hold: None,
            bulk_needs_rearm: false,
            in_drain: Vec::new(),
        };
        dev.diepctl[0] |= USBAEP;
        dev.doepctl[0] |= USBAEP;
        dev
    }

    pub fn base(&self) -> u32 {
        self.base
    }

    pub fn size(&self) -> u32 {
        self.size
    }

    pub fn irq(&self) -> i32 {
        self.irq
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    /// Firmware has written the connect registers. A mapped window alone is not enough.
    pub fn touched(&self) -> bool {
        self.touched
    }

    pub fn cdc_map(&self) -> Option<CdcMap> {
        if !self.ready {
            return None;
        }
        Some(CdcMap {
            comm_if: self.comm_if,
            config_value: self.config_value,
            bulk_in: self.bulk_in_ep?,
            bulk_in_mps: self.bulk_in_mps,
            bulk_out: self.bulk_out_ep?,
            bulk_out_mps: self.bulk_out_mps,
            ep0_mps: self.ep0_mps,
            i_product: self.i_product,
        })
    }

    pub fn snapshot(&self) -> UsbSnap {
        self.clone()
    }

    pub fn restore(&mut self, snap: &UsbSnap) {
        *self = snap.clone();
    }

    pub fn push_out(&mut self, bytes: &[u8]) -> bool {
        if !self.ready || self.bulk_out_ep.is_none() {
            return false;
        }
        self.bulk_q.extend(bytes);
        self.poll();
        true
    }

    pub fn drain_in(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.in_drain)
    }

    /// `(tx_len, rx_empty)` view for generic idle-halt detection.
    ///
    /// Bytes still sitting in the host queue do not count as receive
    /// activity while the bulk OUT endpoint is not accepting them. A guest
    /// that stops arming the endpoint can therefore go idle. A packet
    /// already in the RX FIFO, or a queue the endpoint would take on the
    /// next poll, still counts.
    pub fn idle_view(&self) -> (u32, bool) {
        let fifo_busy = self.bulk_inflight
            || self.bulk_hold.is_some()
            || !self.rx_q.is_empty()
            || self.active.is_some();
        let waiting_on_arm = !self.bulk_q.is_empty() && self.bulk_can_accept();
        (self.in_drain.len() as u32, !fifo_busy && !waiting_on_arm)
    }

    /// Advance the host by emulated microseconds.
    pub fn tick(&mut self, us: u64) {
        self.now_us = self.now_us.saturating_add(us);
        self.poll();
    }

    /// Keep the frame timer moving while the core is disconnected and idle.
    pub fn advance_us(&mut self, us: u64) {
        self.now_us = self.now_us.saturating_add(us);
    }

    /// True when a clock tick can still change link, FIFO, or IRQ state.
    pub fn clock_live(&self) -> bool {
        !matches!(self.link, Link::Wait) || self.running() || self.irq_asserted()
    }

    /// True when this many microseconds can still raise the NVIC line.
    pub fn may_irq_within(&self, us: u64) -> bool {
        if self.irq_asserted() {
            return true;
        }
        match self.link {
            Link::Wait => false,
            Link::Debounce(since) => {
                self.running()
                    && self.now_us.saturating_add(us).saturating_sub(since) >= self.connect_after_us
            }
            Link::Reset | Link::Enum | Link::Run => true,
        }
    }

    /// Microseconds until the virtual host connects to this controller.
    pub fn debug_state(&self) -> String {
        format!("OTG irq={} base={:#x} link={:?} running={} asserted={} gintsts={:#x} gintmsk={:#x} now={} ready={} steps={:?}",
        self.irq(),self.base,self.link,self.running(),self.irq_asserted(),self.gintsts,self.gintmsk,self.now_us,self.ready,self.steps)
    }

    /// Time until the virtual host can generate its next interrupt.
    pub fn next_host_event_us(&self, _in_handler: bool) -> Option<u64> {
        if let Some(us) = self.connect_remaining_us() {
            return Some(us);
        }
        if matches!(self.link, Link::Wait) || self.irq_asserted() {
            return None;
        }
        let mut next = self.clone();
        next.tick(1);
        next.irq_asserted().then_some(0)
    }

    pub fn connect_remaining_us(&self) -> Option<u64> {
        if !self.running() {
            return None;
        }
        match self.link {
            Link::Wait => Some(self.connect_after_us),
            Link::Debounce(since) => Some(
                self.connect_after_us
                    .saturating_sub(self.now_us.saturating_sub(since)),
            ),
            _ => None,
        }
    }

    pub fn irq_asserted(&self) -> bool {
        self.gahbcfg & GINT != 0 && self.gintsts_view() & self.gintmsk != 0
    }

    pub fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        if let Some(ep) = fifo_ep(offset, size) {
            let value = self.fifo_read(ep, size);
            self.poll();
            return Some(value);
        }
        let word = aligned(offset, size, self.size)?;
        let full = self.read_word(word);
        let value = extract(full, offset, size, word);
        self.poll();
        Some(value)
    }

    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        if let Some(ep) = fifo_ep(offset, size) {
            self.fifo_write(ep, value, size);
            self.poll();
            return true;
        }
        let Some(word) = aligned(offset, size, self.size) else {
            return false;
        };
        if word == GOTGCTL || word == DCFG {
            self.touched = true;
        }
        let old = self.peek_word(word);
        let merged = insert(old, offset, size, word, value);
        self.write_word(word, merged);
        self.poll();
        true
    }

    fn peek_word(&self, word: u32) -> u32 {
        match word {
            GOTGCTL => self.gotgctl,
            GOTGINT => self.gotgint,
            GAHBCFG => self.gahbcfg,
            GUSBCFG => self.gusbcfg,
            GRSTCTL => self.grstctl,
            GINTSTS => self.gintsts,
            GINTMSK => self.gintmsk,
            GRXFSIZ => self.grxfsiz,
            DIEPTXF0 => self.dieptxf0,
            GCCFG => self.gccfg,
            DCFG => self.dcfg,
            DCTL => self.dctl,
            DIEPMSK => self.diepmsk,
            DOEPMSK => self.doepmsk,
            DAINTMSK => self.daintmsk,
            DIEPEMPMSK => self.diepempmsk,
            PCGCCTL => self.pcgcctl,
            _ => self.peek_ep_or_cell(word),
        }
    }

    fn peek_ep_or_cell(&self, word: u32) -> u32 {
        if let Some(value) = self.dieptxf_get(word) {
            return value;
        }
        if let Some((inn, ep, sub)) = ep_reg(word) {
            return match (inn, sub) {
                (true, 0x00) => self.diepctl[ep],
                (true, 0x08) => self.diepint[ep],
                (true, 0x10) => self.dieptsiz[ep],
                (false, 0x00) => self.doepctl[ep],
                (false, 0x08) => self.doepint[ep],
                (false, 0x10) => self.doeptsiz[ep],
                _ => self.cells.get(&word).copied().unwrap_or(0),
            };
        }
        self.cells.get(&word).copied().unwrap_or(0)
    }

    fn read_word(&mut self, word: u32) -> u32 {
        match word {
            GOTGCTL => self.gotgctl | SESSION,
            GOTGINT => self.gotgint,
            GAHBCFG => self.gahbcfg,
            GUSBCFG => self.gusbcfg,
            GRSTCTL => (self.grstctl & !GRST_SELF) | AHBIDL,
            GINTSTS => {
                let value = self.gintsts_view();
                if self.pending_auto
                    && self.stupcnt0() == 0
                    && value & (RXFLVL | IEPINT | OEPINT) == 0
                {
                    self.pending_auto = false;
                    self.set_stupcnt0(1);
                }
                value
            }
            GINTMSK => self.gintmsk,
            GRXSTSR => self.rx_q.front().map(status_word).unwrap_or(0),
            GRXSTSP => self.pop_rx(),
            GRXFSIZ => self.grxfsiz,
            DIEPTXF0 => self.dieptxf0,
            GCCFG => self.gccfg,
            CID => CID_VALUE,
            GSNPSID => GSNPSID_VALUE,
            DCFG => self.dcfg,
            DCTL => self.dctl,
            DSTS => self.dsts(),
            DIEPMSK => self.diepmsk,
            DOEPMSK => self.doepmsk,
            DAINT => self.daint(),
            DAINTMSK => self.daintmsk,
            DIEPEMPMSK => self.diepempmsk,
            PCGCCTL => self.pcgcctl,
            _ => self.read_ep(word),
        }
    }

    fn read_ep(&self, word: u32) -> u32 {
        if let Some(value) = self.dieptxf_get(word) {
            return value;
        }
        if let Some((inn, ep, sub)) = ep_reg(word) {
            return match (inn, sub) {
                (true, 0x00) => self.diepctl[ep],
                (true, 0x08) => self.diepint_view(ep),
                (true, 0x10) => self.dieptsiz[ep],
                (true, 0x18) => 0x200,
                (false, 0x00) => self.doepctl[ep],
                (false, 0x08) => self.doepint[ep],
                (false, 0x10) => self.doeptsiz[ep],
                _ => self.cells.get(&word).copied().unwrap_or(0),
            };
        }
        self.cells.get(&word).copied().unwrap_or(0)
    }

    fn write_word(&mut self, word: u32, value: u32) {
        match word {
            GOTGCTL => self.gotgctl = value | SESSION,
            GOTGINT => self.gotgint &= !value,
            GAHBCFG => self.gahbcfg = value,
            GUSBCFG => self.gusbcfg = value,
            GRSTCTL => self.write_grstctl(value),
            GINTSTS => self.gintsts &= !(value & !GINT_DYNAMIC & !1),
            GINTMSK => self.gintmsk = value,
            GRXSTSR | GRXSTSP | CID | GSNPSID | DSTS | DAINT => {}
            GRXFSIZ => self.grxfsiz = value,
            DIEPTXF0 => self.dieptxf0 = value,
            GCCFG => self.gccfg = value,
            DCFG => self.dcfg = value,
            DCTL => self.write_dctl(value),
            DIEPMSK => self.diepmsk = value,
            DOEPMSK => self.doepmsk = value,
            DAINTMSK => self.daintmsk = value,
            DIEPEMPMSK => self.diepempmsk = value,
            PCGCCTL => self.pcgcctl = value,
            _ => self.write_ep(word, value),
        }
    }

    fn write_ep(&mut self, word: u32, value: u32) {
        if (0x104..0x110).contains(&word) {
            let index = ((word - 0x104) / 4) as usize;
            if index < 3 {
                self.dieptxf[index] = value;
                return;
            }
        }
        if let Some((inn, ep, sub)) = ep_reg(word) {
            match (inn, sub) {
                (true, 0x00) => self.write_in_ctl(ep, value),
                (true, 0x08) => self.diepint[ep] &= !(value & !TXFE),
                (true, 0x10) => self.dieptsiz[ep] = value,
                (true, 0x18) => {}
                (false, 0x00) => {
                    self.write_out_ctl(ep, value);
                    self.note_out_program(ep);
                }
                (false, 0x08) => self.doepint[ep] &= !value,
                (false, 0x10) => {
                    if ep == 0 && (value >> STUPCNT_SHIFT) & STUPCNT_MASK != 0 {
                        self.pending_auto = false;
                    }
                    self.doeptsiz[ep] = value;
                    self.note_out_program(ep);
                }
                _ => {
                    self.cells.insert(word, value);
                }
            }
            return;
        }
        self.cells.insert(word, value);
    }

    fn write_grstctl(&mut self, value: u32) {
        if value & (CSRST | RXFFLSH) != 0 {
            if self.restore_bulk_hold() {
                self.bulk_needs_rearm = true;
            }
            self.rx_q.clear();
            self.active = None;
            self.bulk_inflight = false;
            if let Ctrl::DataOut { inflight, .. } | Ctrl::StatusOut { inflight } = &mut self.ctrl {
                *inflight = false;
            }
        }
        if value & (CSRST | TXFFLSH) != 0 {
            for buf in &mut self.in_buf {
                buf.clear();
            }
        }
        if value & CSRST != 0 {
            self.dctl = 0;
        }
        self.grstctl = (value & !GRST_SELF) | AHBIDL;
    }

    fn write_dctl(&mut self, new: u32) {
        let mut value = new & !DCTL_ACTION & !DCTL_STATUS;
        if self.dctl & GINSTS != 0 {
            value |= GINSTS;
        }
        if self.dctl & GONSTS != 0 {
            value |= GONSTS;
        }
        if new & SGINAK != 0 {
            value |= GINSTS;
        }
        if new & CGINAK != 0 {
            value &= !GINSTS;
        }
        if new & SGONAK != 0 {
            value |= GONSTS;
        }
        if new & CGONAK != 0 {
            value &= !GONSTS;
        }
        self.dctl = value;
    }

    fn write_in_ctl(&mut self, ep: usize, written: u32) {
        let old = self.diepctl[ep];
        let (value, disabled) = merge_epctl(old, written);
        if disabled {
            self.diepint[ep] |= EPDISD;
        }
        let armed = old & EPENA == 0 && value & EPENA != 0;
        self.diepctl[ep] = value;
        if armed {
            self.in_buf[ep].clear();
            if self.dieptsiz[ep] & XFRSIZ_MASK == 0 {
                self.complete_in(ep);
            }
        }
    }

    fn write_out_ctl(&mut self, ep: usize, written: u32) {
        let old = self.doepctl[ep];
        let (value, disabled) = merge_epctl(old, written);
        if disabled {
            self.doepint[ep] |= EPDISD;
        }
        self.doepctl[ep] = value;
    }

    fn complete_in(&mut self, ep: usize) {
        let data = std::mem::take(&mut self.in_buf[ep]);
        self.diepctl[ep] &= !EPENA;
        self.diepint[ep] |= XFRC;
        self.on_in_done(ep, data);
    }

    fn fifo_read(&mut self, _ep: usize, size: u32) -> u32 {
        // Slave mode has one RX FIFO. GRXSTSP names the endpoint; a read of
        // any DFIFO window (0x1000..0x4FFF) returns the next bytes of the
        // packet that pop made current. IN writes stay per endpoint.
        let (word, done, ep, completes, off) = {
            let Some(active) = &mut self.active else {
                return 0;
            };
            let n = size.min(4) as usize;
            let mut buf = [0u8; 4];
            for byte in buf.iter_mut().take(n) {
                if active.off < active.data.len() {
                    *byte = active.data[active.off];
                    active.off += 1;
                }
            }
            (
                u32::from_le_bytes(buf),
                active.off >= active.data.len(),
                active.ep,
                active.completes,
                active.off,
            )
        };
        self.note_hold(ep, off);
        if done {
            self.active = None;
            self.finish_out_payload(ep, completes);
        }
        word
    }

    fn fifo_write(&mut self, ep: usize, value: u32, size: u32) {
        if self.diepctl[ep] & EPENA == 0 {
            return;
        }
        let need = (self.dieptsiz[ep] & XFRSIZ_MASK) as usize;
        if need == 0 {
            return;
        }
        let bytes = value.to_le_bytes();
        let n = (size.min(4) as usize).min(need.saturating_sub(self.in_buf[ep].len()));
        self.in_buf[ep].extend_from_slice(&bytes[..n]);
        if self.in_buf[ep].len() >= need {
            self.complete_in(ep);
        }
    }

    fn pop_rx(&mut self) -> u32 {
        let Some(pkt) = self.rx_q.pop_front() else {
            return 0;
        };
        let word = status_word(&pkt);
        let ep = pkt.ep as usize;
        match pkt.status {
            PKT_SETUP | PKT_OUT => {
                let completes = pkt.completes;
                let ep_num = pkt.ep;
                if pkt.data.is_empty() {
                    self.active = None;
                    if pkt.status == PKT_OUT {
                        self.finish_out_payload(ep_num, completes);
                    }
                } else {
                    self.active = Some(ActiveRx {
                        ep: ep_num,
                        data: pkt.data,
                        off: 0,
                        completes,
                    });
                }
            }
            PKT_SETUP_COMP => {
                self.active = None;
                if ep < EP_COUNT {
                    self.doepint[ep] |= STUP;
                    self.doepctl[ep] &= !EPENA;
                    // The guest can set STALL from the previous transfer's
                    // status interrupt after this SETUP was already queued.
                    // Completing the SETUP clears both EP0 STALL bits before
                    // that guest read-modifies DIEPCTL0 or DOEPCTL0.
                    if ep == 0 {
                        self.diepctl[0] &= !STALL;
                        self.doepctl[0] &= !STALL;
                    }
                    self.open_data_stage();
                }
            }
            PKT_OUT_COMP => {
                self.active = None;
                self.on_out_comp(ep);
            }
            _ => self.active = None,
        }
        word
    }

    fn on_out_comp(&mut self, ep: usize) {
        if ep >= EP_COUNT {
            return;
        }
        self.doepint[ep] |= XFRC;
        // Completing an OUT transfer clears EPENA and sets NAKSTS. The
        // application writes CNAK before the endpoint can accept again.
        self.doepctl[ep] &= !EPENA;
        self.doepctl[ep] |= NAKSTS;
        if ep == 0 {
            let done = match &mut self.ctrl {
                Ctrl::DataOut {
                    inflight,
                    sent,
                    payload,
                    ..
                } => {
                    *inflight = false;
                    *sent >= payload.len()
                }
                Ctrl::StatusOut { .. } => {
                    self.finish_ctrl();
                    return;
                }
                _ => false,
            };
            if done {
                self.ctrl = Ctrl::StatusIn;
            }
            return;
        }
        if self.bulk_out_ep == Some(ep as u8) {
            self.bulk_inflight = false;
        }
    }

    fn open_data_stage(&mut self) {
        let Ctrl::SetupSent(pkt) = self.ctrl else {
            return;
        };
        if pkt.length == 0 {
            self.ctrl = Ctrl::StatusIn;
        } else if pkt.bm & 0x80 != 0 {
            self.ctrl = Ctrl::DataIn {
                length: pkt.length,
                got: Vec::new(),
            };
        } else {
            let payload = self.payload_for_current();
            self.ctrl = Ctrl::DataOut {
                payload,
                sent: 0,
                inflight: false,
            };
        }
    }

    fn on_in_done(&mut self, ep: usize, data: Vec<u8>) {
        if ep == 0 {
            let finished = match &mut self.ctrl {
                Ctrl::DataIn { length, got } => {
                    got.extend_from_slice(&data);
                    if matches!(self.current, Some(Step::DevDesc(_)))
                        && got.len() >= 8
                        && got[1] == 1
                        && matches!(got[7], 8 | 16 | 32 | 64)
                    {
                        self.ep0_mps = u16::from(got[7]);
                    }
                    let mps = (self.ep0_mps as usize).max(1);
                    if data.len() < mps || got.len() >= *length as usize {
                        Some(std::mem::take(got))
                    } else {
                        None
                    }
                }
                Ctrl::StatusIn => {
                    self.finish_ctrl();
                    return;
                }
                _ => None,
            };
            if let Some(buf) = finished {
                self.in_data = buf;
                self.ctrl = Ctrl::StatusOut { inflight: false };
            }
            return;
        }
        if self.ready && self.bulk_in_ep == Some(ep as u8) {
            self.in_drain.extend(data);
        }
    }

    fn gintsts_view(&self) -> u32 {
        let mut value = self.gintsts & !GINT_DYNAMIC & !1;
        if !self.rx_q.is_empty() {
            value |= RXFLVL;
        }
        if self.iepint_line() {
            value |= IEPINT;
        }
        if self.oepint_line() {
            value |= OEPINT;
        }
        value
    }

    fn dsts(&self) -> u32 {
        let frame = ((self.now_us / 1000) as u32) & 0x3FFF;
        (3 << 1) | (frame << 8)
    }

    fn diepint_view(&self, ep: usize) -> u32 {
        let mut value = self.diepint[ep] & !TXFE;
        if self.txfe(ep) {
            value |= TXFE;
        }
        value
    }

    fn txfe(&self, ep: usize) -> bool {
        if self.diepctl[ep] & EPENA == 0 {
            return false;
        }
        let need = (self.dieptsiz[ep] & XFRSIZ_MASK) as usize;
        need > 0 && self.in_buf[ep].len() < need
    }

    fn daint(&self) -> u32 {
        let mut value = 0;
        for ep in 0..EP_COUNT {
            // DAINT is the masked view. TXFE stays on DIEPEMPMSK; DIEPMSK.TXFE
            // unmasks it as well because it is part of (DIEPINT & DIEPMSK).
            let raw = self.diepint_view(ep);
            let mut bits = raw & self.diepmsk;
            if raw & TXFE != 0 && self.diepempmsk & (1 << ep) != 0 {
                bits |= TXFE;
            }
            if bits != 0 {
                value |= 1 << ep;
            }
            if self.doepint[ep] & self.doepmsk != 0 {
                value |= 1 << (16 + ep);
            }
        }
        value
    }

    fn iepint_line(&self) -> bool {
        self.daint() & self.daintmsk & 0xFFFF != 0
    }

    fn oepint_line(&self) -> bool {
        self.daint() & self.daintmsk & 0xFFFF_0000 != 0
    }

    fn dieptxf_get(&self, word: u32) -> Option<u32> {
        if !(0x104..0x110).contains(&word) {
            return None;
        }
        let index = ((word - 0x104) / 4) as usize;
        self.dieptxf.get(index).copied()
    }

    fn running(&self) -> bool {
        self.dctl & SDIS == 0 && self.gahbcfg & GINT != 0
    }

    fn out_armed(&self, ep: usize) -> bool {
        // DCTL.GONSTS NAKs every OUT endpoint. The packet stays in the host
        // queue until the application clears the status with CGONAK.
        if self.dctl & GONSTS != 0 {
            return false;
        }
        let ctl = self.doepctl[ep];
        ctl & EPENA != 0 && ctl & NAKSTS == 0 && ctl & STALL == 0
    }

    /// `EPENA` is set, NAK is clear, and `DOEPTSIZ` still expects data.
    fn out_ready(&self, ep: usize) -> bool {
        if ep >= EP_COUNT || !self.out_armed(ep) {
            return false;
        }
        let siz = self.doeptsiz[ep];
        let pkt = (siz >> PKTCNT_SHIFT) & PKTCNT_MASK;
        let xfr = siz & XFRSIZ_MASK;
        pkt > 0 && xfr > 0
    }

    fn bulk_can_accept(&self) -> bool {
        let Some(ep) = self.bulk_out_ep else {
            return false;
        };
        let index = ep as usize;
        index < EP_COUNT
            && !self.bulk_needs_rearm
            && !self.bulk_rx_busy(ep)
            && self.out_ready(index)
    }

    fn bulk_rx_busy(&self, ep: u8) -> bool {
        if self.active.as_ref().is_some_and(|pkt| pkt.ep == ep) {
            return true;
        }
        self.rx_q
            .iter()
            .any(|pkt| pkt.ep == ep && (pkt.status == PKT_OUT || pkt.status == PKT_OUT_COMP))
    }

    fn ep0_stalled(&self) -> bool {
        self.diepctl[0] & STALL != 0 || self.doepctl[0] & STALL != 0
    }

    fn stupcnt0(&self) -> u32 {
        (self.doeptsiz[0] >> STUPCNT_SHIFT) & STUPCNT_MASK
    }

    fn set_stupcnt0(&mut self, count: u32) {
        self.doeptsiz[0] = (self.doeptsiz[0] & !(STUPCNT_MASK << STUPCNT_SHIFT))
            | ((count & STUPCNT_MASK) << STUPCNT_SHIFT);
    }

    fn poll(&mut self) {
        for _ in 0..16 {
            if !self.progress() {
                break;
            }
        }
    }

    fn progress(&mut self) -> bool {
        match self.link {
            Link::Wait => {
                if !self.running() {
                    return false;
                }
                self.link = Link::Debounce(self.now_us);
                true
            }
            Link::Debounce(since) => {
                if !self.running() {
                    self.link = Link::Wait;
                    return true;
                }
                if self.now_us.saturating_sub(since) >= self.connect_after_us {
                    self.gintsts |= USBRST;
                    self.link = Link::Reset;
                    return true;
                }
                false
            }
            Link::Reset => {
                // The host does not depend on firmware acknowledging status
                // interrupts that firmware has chosen to mask. If endpoint 0
                // is already armed, enumeration can begin.
                let masked = self.gintmsk & USBRST == 0 && self.stupcnt0() != 0;
                if self.gintsts & USBRST != 0 && !masked {
                    return false;
                }
                self.gintsts |= ENUMDNE;
                self.link = Link::Enum;
                true
            }
            Link::Enum => {
                let masked = self.gintmsk & ENUMDNE == 0 && self.stupcnt0() != 0;
                if self.gintsts & ENUMDNE != 0 && !masked {
                    return false;
                }
                self.link = Link::Run;
                self.steps.clear();
                self.current = None;
                self.ctrl = Ctrl::Idle;
                self.ready = false;
                self.steps.push_back(Step::DevDesc(64));
                true
            }
            Link::Run => self.progress_run(),
        }
    }

    fn progress_run(&mut self) -> bool {
        if self.observe_stall() {
            return true;
        }
        let moved = self.kick_ctrl();
        let bulk = if self.ready { self.pump_bulk() } else { false };
        moved || bulk
    }

    fn observe_stall(&mut self) -> bool {
        if !self.ep0_stalled() {
            return false;
        }
        // A status-stage STALL only re-arms EP0 for the next SETUP. It is
        // not a protocol stall of a request that is idle, waiting to be
        // sent, or already on the wire — including an optional string
        // descriptor. USB 2.0 §8.5.3.4: the SETUP token itself clears it.
        if matches!(
            self.ctrl,
            Ctrl::Idle | Ctrl::NeedSetup(_) | Ctrl::SetupSent(_)
        ) {
            return false;
        }
        if !matches!(self.current, Some(Step::StrDesc(_))) {
            return false;
        }
        self.current = None;
        self.ctrl = Ctrl::Idle;
        self.in_data.clear();
        true
    }

    fn kick_ctrl(&mut self) -> bool {
        match self.ctrl {
            Ctrl::Idle => self.start_next(),
            Ctrl::NeedSetup(_) => self.kick_setup(),
            Ctrl::DataOut {
                inflight: false, ..
            } => self.kick_data_out(),
            Ctrl::StatusOut { inflight: false } => self.kick_status_out(),
            _ => false,
        }
    }

    fn start_next(&mut self) -> bool {
        if self.ready {
            return false;
        }
        let Some(step) = self.steps.pop_front() else {
            if self.endpoints_ok() {
                self.ready = true;
            }
            return false;
        };
        self.in_data.clear();
        let pkt = self.packet_for(step);
        self.current = Some(step);
        self.ctrl = Ctrl::NeedSetup(pkt);
        self.kick_setup()
    }

    fn kick_setup(&mut self) -> bool {
        let Ctrl::NeedSetup(pkt) = self.ctrl else {
            return false;
        };
        // EP0 SETUP is armed by DOEPTSIZ0.STUPCNT, not by DOEPCTL0.EPENA.
        // The count stays 1..=3 while NAK is set and EPENA is clear. Each
        // delivered SETUP consumes one count so the host waits until the
        // guest programs the field again.
        //
        // STALL does not block the token. Delivering SETUP clears both
        // DIEPCTL0.STALL and DOEPCTL0.STALL (USB 2.0 §8.5.3.4, DWC2 EP0).
        if self.stupcnt0() == 0 || !self.rx_q.is_empty() || self.active.is_some() {
            return false;
        }
        let raw = pkt.bytes();
        self.ctrl = Ctrl::SetupSent(pkt);
        self.diepctl[0] &= !STALL;
        self.doepctl[0] &= !STALL;
        self.enqueue(0, PKT_SETUP, &raw);
        self.enqueue(0, PKT_SETUP_COMP, &[]);
        self.set_stupcnt0(self.stupcnt0() - 1);
        true
    }

    fn kick_data_out(&mut self) -> bool {
        let (payload, sent, inflight) = match &self.ctrl {
            Ctrl::DataOut {
                payload,
                sent,
                inflight,
            } => (payload.clone(), *sent, *inflight),
            _ => return false,
        };
        if inflight || sent >= payload.len() || !self.out_armed(0) {
            return false;
        }
        let mps = (self.ep0_mps as usize).max(1);
        let xfr = (self.doeptsiz[0] & XFRSIZ_MASK) as usize;
        if xfr == 0 {
            return false;
        }
        let n = (payload.len() - sent).min(mps).min(xfr);
        let chunk = payload[sent..sent + n].to_vec();
        if let Ctrl::DataOut { sent, inflight, .. } = &mut self.ctrl {
            *sent += n;
            *inflight = true;
        }
        self.submit_out(0, &chunk);
        true
    }

    fn kick_status_out(&mut self) -> bool {
        let Ctrl::StatusOut { inflight: false } = self.ctrl else {
            return false;
        };
        if !self.out_armed(0) {
            return false;
        }
        self.ctrl = Ctrl::StatusOut { inflight: true };
        self.submit_out(0, &[]);
        true
    }

    fn pump_bulk(&mut self) -> bool {
        if self.bulk_inflight || self.bulk_needs_rearm || self.bulk_q.is_empty() {
            return false;
        }
        let Some(ep_num) = self.bulk_out_ep else {
            return false;
        };
        let ep = ep_num as usize;
        if ep == 0 || !self.out_ready(ep) || self.bulk_rx_busy(ep_num) {
            return false;
        }
        let xfr = (self.doeptsiz[ep] & XFRSIZ_MASK) as usize;
        let mps = self.out_mps(ep).max(1);
        let n = self.bulk_q.len().min(mps).min(xfr);
        let mut chunk = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(byte) = self.bulk_q.pop_front() {
                chunk.push(byte);
            }
        }
        self.bulk_inflight = true;
        self.submit_out(ep, &chunk);
        self.bulk_hold = Some(BulkHold {
            data: chunk,
            read: 0,
        });
        true
    }

    /// Count one OUT data packet against `DOEPTSIZ` and push it into the RX
    /// FIFO. `PKT_OUT_COMP` follows only when the transfer is finished:
    /// `PKTCNT` reached 0, `XFRSIZ` reached 0, or the packet was short.
    ///
    /// A finished bulk transfer NAKs and clears `EPENA` as soon as that
    /// packet is accepted. `XFRC` still waits until the application pops
    /// the completion word. Further host bytes stay queued until a later
    /// write leaves the endpoint armed with a non-zero `DOEPTSIZ`.
    fn submit_out(&mut self, ep: usize, data: &[u8]) -> bool {
        self.account_out(ep, data.len());
        let complete = self.out_done(ep, data.len());
        self.rx_q.push_back(RxPkt {
            ep: ep as u8,
            status: PKT_OUT,
            dpid: 0,
            data: data.to_vec(),
            completes: complete,
        });
        if complete {
            self.enqueue(ep, PKT_OUT_COMP, &[]);
            if self.bulk_out_ep == Some(ep as u8) {
                self.close_bulk_out(ep);
            }
        }
        complete
    }

    fn close_bulk_out(&mut self, ep: usize) {
        if ep >= EP_COUNT {
            return;
        }
        self.doepctl[ep] &= !EPENA;
        self.doepctl[ep] |= NAKSTS;
        self.bulk_needs_rearm = true;
    }

    fn account_out(&mut self, ep: usize, len: usize) {
        let siz = self.doeptsiz[ep];
        let xfr = (siz & XFRSIZ_MASK) as usize;
        let pkt = (siz >> PKTCNT_SHIFT) & PKTCNT_MASK;
        let new_xfr = (xfr.saturating_sub(len) as u32) & XFRSIZ_MASK;
        let new_pkt = pkt.saturating_sub(1) & PKTCNT_MASK;
        self.doeptsiz[ep] = (siz & !XFRSIZ_MASK & !(PKTCNT_MASK << PKTCNT_SHIFT))
            | new_xfr
            | (new_pkt << PKTCNT_SHIFT);
    }

    fn out_done(&self, ep: usize, len: usize) -> bool {
        let siz = self.doeptsiz[ep];
        let xfr = siz & XFRSIZ_MASK;
        let pkt = (siz >> PKTCNT_SHIFT) & PKTCNT_MASK;
        pkt == 0 || xfr == 0 || len < self.out_mps(ep)
    }

    fn out_mps(&self, ep: usize) -> usize {
        let programmed = (self.doepctl[ep] & MPSIZ_MASK) as usize;
        if ep == 0 {
            return match programmed & 0x3 {
                0b00 => 64,
                0b01 => 32,
                0b10 => 16,
                _ => 8,
            };
        }
        if programmed == 0 {
            return (self.bulk_out_mps as usize).max(1);
        }
        programmed
    }

    fn note_out_program(&mut self, ep: usize) {
        // Only an armed endpoint with room in DOEPTSIZ may take the next
        // chunk. A size write that lands while NAK is set, or a control
        // write that does not set EPENA and clear NAK, leaves the host
        // queue where it is.
        if self.bulk_out_ep == Some(ep as u8) && self.out_ready(ep) {
            self.bulk_needs_rearm = false;
        }
    }

    fn note_hold(&mut self, ep: u8, off: usize) {
        if self.bulk_out_ep != Some(ep) {
            return;
        }
        if let Some(hold) = &mut self.bulk_hold {
            hold.read = off.min(hold.data.len());
        }
    }

    /// The application finished reading an OUT packet. A packet that does
    /// not end the transfer frees the endpoint so the next one can enter
    /// the FIFO. Bytes already read are not returned by a later flush.
    fn finish_out_payload(&mut self, ep: u8, completes: bool) {
        if self.bulk_out_ep == Some(ep) {
            self.bulk_hold = None;
            if !completes {
                self.bulk_inflight = false;
            }
            return;
        }
        if ep == 0 && !completes {
            if let Ctrl::DataOut { inflight, .. } = &mut self.ctrl {
                *inflight = false;
            }
        }
    }

    /// Put the unread tail of the in-flight bulk OUT chunk back at the
    /// front of the host queue. Returns whether any byte was restored.
    fn restore_bulk_hold(&mut self) -> bool {
        if let Some(active) = &self.active {
            if self.bulk_out_ep == Some(active.ep) {
                if let Some(hold) = &mut self.bulk_hold {
                    hold.read = active.off.min(hold.data.len());
                }
            }
        }
        let Some(hold) = self.bulk_hold.take() else {
            return false;
        };
        let read = hold.read.min(hold.data.len());
        let unread = &hold.data[read..];
        if unread.is_empty() {
            return false;
        }
        for byte in unread.iter().rev() {
            self.bulk_q.push_front(*byte);
        }
        true
    }

    fn enqueue(&mut self, ep: usize, status: u8, data: &[u8]) {
        self.rx_q.push_back(RxPkt {
            ep: ep as u8,
            status,
            dpid: 0,
            data: data.to_vec(),
            completes: false,
        });
    }

    fn finish_ctrl(&mut self) {
        let data = std::mem::take(&mut self.in_data);
        let step = self.current.take();
        self.ctrl = Ctrl::Idle;
        if let Some(step) = step {
            self.on_step_done(step, &data);
        }
        // Slave-mode device stacks arm DOEPTSIZ0.STUPCNT once, at reset, and
        // the status stage of a control transfer is what lets the core take
        // the next SETUP. A count that has already reached 0 is reloaded with
        // one so that transfer can be delivered. A count the application left
        // non-zero is unchanged.
        if self.stupcnt0() == 0 {
            self.pending_auto = true;
        }
    }

    fn on_step_done(&mut self, step: Step, data: &[u8]) {
        match step {
            Step::DevDesc(len) => {
                self.absorb_device(data);
                if len >= 64 {
                    self.steps.push_front(Step::CfgDesc(9));
                    self.steps.push_front(Step::DevDesc(18));
                    self.steps.push_front(Step::SetAddr);
                }
            }
            Step::CfgDesc(len) => {
                let total = if data.len() >= 4 {
                    u16::from_le_bytes([data[2], data[3]])
                } else {
                    0
                };
                let full = total > 0 && data.len() >= total as usize;
                if len <= 9 && !full && total > len {
                    self.steps.push_front(Step::CfgDesc(total));
                } else {
                    self.absorb_config(data);
                    self.queue_after_config();
                }
            }
            Step::SetAddr
            | Step::StrDesc(_)
            | Step::SetCfg
            | Step::LineCoding
            | Step::LineState => {}
        }
    }

    fn queue_after_config(&mut self) {
        if self
            .steps
            .iter()
            .any(|step| matches!(step, Step::SetCfg | Step::LineCoding | Step::LineState))
        {
            return;
        }
        self.steps.push_front(Step::LineState);
        self.steps.push_front(Step::LineCoding);
        self.steps.push_front(Step::SetCfg);
        if self.i_product != 0 {
            self.steps.push_front(Step::StrDesc(self.i_product));
        }
    }

    fn absorb_device(&mut self, data: &[u8]) {
        if data.len() >= 8 && data[7] != 0 {
            self.ep0_mps = u16::from(data[7]);
        }
        if data.len() >= 16 {
            self.i_product = data[15];
        }
    }

    fn absorb_config(&mut self, data: &[u8]) {
        if data.len() >= 9 && data[1] == 2 {
            self.config_value = data[5];
        }
        let mut index = 0;
        let mut data_if = false;
        while index + 1 < data.len() {
            let len = data[index] as usize;
            if len < 2 || index + len > data.len() {
                break;
            }
            let kind = data[index + 1];
            if kind == 4 && len >= 9 {
                let class = data[index + 5];
                let sub = data[index + 6];
                if class == CDC_CLASS && sub == CDC_ACM && !self.saw_comm {
                    self.saw_comm = true;
                    self.comm_if = data[index + 2];
                }
                data_if = class == DATA_CLASS;
            } else if kind == 5 && len >= 7 && data_if && data[index + 3] & 0x03 == BULK {
                let addr = data[index + 2];
                let num = addr & 0x0F;
                let mps = u16::from_le_bytes([data[index + 4], data[index + 5]]).max(1);
                if (1..4).contains(&num) {
                    if addr & 0x80 != 0 {
                        if self.bulk_in_ep.is_none() {
                            self.bulk_in_ep = Some(num);
                            self.bulk_in_mps = mps;
                        }
                    } else if self.bulk_out_ep.is_none() {
                        self.bulk_out_ep = Some(num);
                        self.bulk_out_mps = mps;
                    }
                }
            }
            index += len;
        }
    }

    fn endpoints_ok(&self) -> bool {
        match (self.bulk_in_ep, self.bulk_out_ep) {
            (Some(inn), Some(out)) => {
                self.saw_comm && (1..4).contains(&inn) && (1..4).contains(&out)
            }
            _ => false,
        }
    }

    fn packet_for(&self, step: Step) -> SetupPkt {
        match step {
            Step::DevDesc(len) => setup(0x80, GET_DESCRIPTOR, DEV_DESC, 0, len),
            Step::SetAddr => setup(0x00, SET_ADDRESS, 7, 0, 0),
            Step::CfgDesc(len) => setup(0x80, GET_DESCRIPTOR, CFG_DESC, 0, len),
            Step::StrDesc(index) => setup(
                0x80,
                GET_DESCRIPTOR,
                STR_DESC | u16::from(index),
                0x0409,
                64,
            ),
            Step::SetCfg => setup(0x00, SET_CONFIGURATION, u16::from(self.config_value), 0, 0),
            Step::LineCoding => setup(0x21, SET_LINE_CODING, 0, u16::from(self.comm_if), 7),
            Step::LineState => setup(0x21, SET_CONTROL_LINE, 0x0003, u16::from(self.comm_if), 0),
        }
    }

    fn payload_for_current(&self) -> Vec<u8> {
        match self.current {
            Some(Step::LineCoding) => line_coding(),
            _ => Vec::new(),
        }
    }
}

fn setup(bm: u8, req: u8, value: u16, index: u16, length: u16) -> SetupPkt {
    SetupPkt {
        bm,
        req,
        value,
        index,
        length,
    }
}

fn line_coding() -> Vec<u8> {
    crate::usb_host::default_line_coding().to_vec()
}

fn status_word(pkt: &RxPkt) -> u32 {
    let ep = u32::from(pkt.ep) & 0xF;
    let bcnt = (pkt.data.len() as u32) & 0x7FF;
    let dpid = u32::from(pkt.dpid) & 0x3;
    let sts = u32::from(pkt.status) & 0xF;
    ep | (bcnt << 4) | (dpid << 15) | (sts << 17)
}

fn merge_epctl(old: u32, written: u32) -> (u32, bool) {
    let mut value = written & !EP_ACTION & !NAKSTS;
    if old & NAKSTS != 0 {
        value |= NAKSTS;
    }
    if written & SNAK != 0 {
        value |= NAKSTS;
    }
    if written & CNAK != 0 {
        value &= !NAKSTS;
    }
    if old & EPENA != 0 || written & EPENA != 0 {
        value |= EPENA;
    }
    let mut disabled = false;
    if written & EPDIS != 0 && value & EPENA != 0 {
        value &= !EPENA;
        disabled = true;
    }
    (value, disabled)
}

fn fifo_ep(offset: u32, size: u32) -> Option<usize> {
    if size != 1 && size != 2 && size != 4 {
        return None;
    }
    let end = offset.saturating_add(size);
    if !(0x1000..0x5000).contains(&offset) || end > 0x5000 {
        return None;
    }
    let ep = ((offset - 0x1000) / 0x1000) as usize;
    let window = 0x1000 + (ep as u32) * 0x1000;
    if ep >= EP_COUNT || end > window + 0x1000 {
        return None;
    }
    Some(ep)
}

fn ep_reg(word: u32) -> Option<(bool, usize, u32)> {
    if (0x900..0x980).contains(&word) {
        let rel = word - 0x900;
        let ep = (rel / 0x20) as usize;
        if ep < EP_COUNT {
            return Some((true, ep, rel % 0x20));
        }
    }
    if (0xB00..0xB80).contains(&word) {
        let rel = word - 0xB00;
        let ep = (rel / 0x20) as usize;
        if ep < EP_COUNT {
            return Some((false, ep, rel % 0x20));
        }
    }
    None
}

fn aligned(offset: u32, size: u32, limit: u32) -> Option<u32> {
    if size != 1 && size != 2 && size != 4 {
        return None;
    }
    if offset.saturating_add(size) > limit {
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

    const BASE: u32 = 0x5000_0000;

    fn dev(connect: u64) -> UsbOtg {
        UsbOtg::new(BASE, 0x4_0000, DEFAULT_IRQ, connect)
    }

    fn rd(usb: &mut UsbOtg, offset: u32) -> u32 {
        usb.read(offset, 4).unwrap()
    }

    fn wr(usb: &mut UsbOtg, offset: u32, value: u32) {
        assert!(usb.write(offset, 4, value));
    }

    #[test]
    fn register_ids_reset_and_fifo_status_follow_the_fs_core() {
        let mut usb = dev(DEFAULT_CONNECT_US);
        assert_eq!(rd(&mut usb, GSNPSID), GSNPSID_VALUE);
        assert_eq!(rd(&mut usb, CID), CID_VALUE);
        wr(&mut usb, GSNPSID, 0);
        assert_eq!(rd(&mut usb, GSNPSID), GSNPSID_VALUE);
        assert_eq!(rd(&mut usb, GOTGCTL) & SESSION, SESSION);
        assert_ne!(rd(&mut usb, GRSTCTL) & AHBIDL, 0);
        wr(&mut usb, GRSTCTL, CSRST | TXFFLSH | RXFFLSH | (0x10 << 6));
        let grst = rd(&mut usb, GRSTCTL);
        assert_eq!(grst & (CSRST | TXFFLSH | RXFFLSH), 0);
        assert_ne!(grst & AHBIDL, 0);
        assert_eq!(rd(&mut usb, DSTS) & (3 << 1), 3 << 1);
        assert_eq!(rd(&mut usb, DCTL) & SDIS, 0, "core reset leaves soft-disconnect clear");

        wr(&mut usb, GINTMSK, USBRST | RXFLVL | IEPINT | OEPINT);
        wr(&mut usb, GAHBCFG, GINT);
        assert!(!usb.irq_asserted());
        wr(&mut usb, DCTL, 0);
        usb.tick(99_999);
        assert_eq!(rd(&mut usb, GINTSTS) & USBRST, 0, "debounce holds USBRST");
        usb.tick(1);
        assert_ne!(rd(&mut usb, GINTSTS) & USBRST, 0);
        assert!(usb.irq_asserted());
        wr(&mut usb, GINTSTS, USBRST);
        assert_eq!(rd(&mut usb, GINTSTS) & USBRST, 0);
        wr(&mut usb, GINTSTS, 0);
        assert_eq!(
            rd(&mut usb, GINTSTS) & ENUMDNE,
            ENUMDNE,
            "clearing USBRST posts ENUMDNE"
        );

        wr(&mut usb, 0x20000, 0x1111_1111);
        assert_eq!(
            rd(&mut usb, 0x20000),
            0x1111_1111,
            "debug FIFO is inside the window"
        );
        assert_eq!(rd(&mut usb, 0x1000), 0);
    }

    #[test]
    fn rx_status_peeks_then_pops_and_the_fifo_returns_the_packet() {
        let mut usb = dev(0);
        arm_host(&mut usb);
        wr(&mut usb, GINTSTS, USBRST);
        wr(&mut usb, DOEPMSK, XFRC | STUP);
        wr(&mut usb, DAINTMSK, 1 << 16);
        wr(&mut usb, 0xB10, 8 | (1 << 19) | (1 << 29));
        wr(&mut usb, 0xB00, EPENA | CNAK | USBAEP);
        wr(&mut usb, GINTSTS, ENUMDNE);
        let peek = rd(&mut usb, GRXSTSR);
        assert_eq!(rd(&mut usb, GRXSTSR), peek);
        assert_eq!(peek & 0xF, 0);
        assert_eq!((peek >> 4) & 0x7FF, 8);
        assert_eq!((peek >> 17) & 0xF, u32::from(PKT_SETUP));
        assert_eq!(rd(&mut usb, GRXSTSP), peek);
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&rd(&mut usb, 0x1000).to_le_bytes());
        raw[4..].copy_from_slice(&rd(&mut usb, 0x1000).to_le_bytes());
        assert_eq!(raw[0], 0x80);
        assert_eq!(raw[1], GET_DESCRIPTOR);
        let comp = rd(&mut usb, GRXSTSP);
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_SETUP_COMP));
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        assert_ne!(rd(&mut usb, 0xB08) & STUP, 0);
        assert_ne!(rd(&mut usb, DAINT) & (1 << 16), 0);
        assert_ne!(rd(&mut usb, GINTSTS) & OEPINT, 0);
        wr(&mut usb, 0xB08, STUP);
        assert_eq!(rd(&mut usb, 0xB08) & STUP, 0);
    }

    #[test]
    fn enumeration_discovers_nondefault_endpoints_and_a_long_configuration() {
        let mut usb = dev(1_000);
        let mut fw = Firmware::new();
        connect(&mut usb);
        usb.tick(999);
        assert!(!usb.ready());
        assert_eq!(rd(&mut usb, GINTSTS) & USBRST, 0);
        usb.tick(1);
        assert!(fw.service_until(&mut usb, 256));
        let map = usb.cdc_map().expect("cdc map");
        assert_eq!(map.comm_if, 5);
        assert_eq!(map.config_value, 3);
        assert_eq!(map.bulk_in, 2);
        assert_eq!(map.bulk_out, 3);
        assert_eq!(map.bulk_in_mps, 64);
        assert_eq!(map.bulk_out_mps, 64);
        assert_eq!(map.ep0_mps, 64);
        assert_eq!(map.i_product, 2);
        assert!(fw.saw_string);
        assert!(fw.stalled_string);
        assert_eq!(fw.address, 7);
        assert_eq!(fw.configured, 3);
        assert_eq!(fw.line_coding, line_coding());
        assert_eq!(fw.control_line, 0x0003);
        assert!(
            fw.config_packets > 1,
            "configuration crossed the 64-byte packet"
        );
        assert!(fw.config_len > 64);
    }

    #[test]
    fn zero_product_string_is_skipped() {
        let mut usb = dev(0);
        let mut fw = Firmware::new();
        fw.i_product = 0;
        connect(&mut usb);
        assert!(fw.service_until(&mut usb, 256));
        assert!(!fw.saw_string);
        assert!(usb.ready());
    }

    #[test]
    fn status_stage_stall_with_stupcnt_rearm_still_enumerates() {
        let mut usb = dev(0);
        let mut fw = Firmware::new();
        fw.stall_on_status = true;
        connect(&mut usb);
        assert!(
            fw.service_until(&mut usb, 512),
            "status-stage EP0 STALL must not block CDC enumeration"
        );
        assert!(usb.ready());
        let map = usb.cdc_map().expect("cdc map");
        assert_eq!(map.bulk_in, 2);
        assert_eq!(map.bulk_out, 3);
        assert_eq!(map.ep0_mps, 64);
        assert_eq!(map.i_product, 2);
        assert!(fw.saw_string, "the string SETUP must be delivered");
        assert!(
            fw.string_setup_clear,
            "SETUP completion clears STALL before the string data stage"
        );
        assert!(
            fw.string_finished,
            "a leftover status STALL must not skip the string descriptor"
        );
        assert!(!fw.stalled_string);
        assert!(
            fw.out_status_stalls > 0,
            "StatusOut sets DOEPCTL0.STALL and rearms STUPCNT"
        );
        assert!(
            fw.in_status_stalls > 0,
            "StatusIn sets DIEPCTL0.STALL and rearms STUPCNT"
        );
        assert_eq!(fw.address, 7);
        assert_eq!(fw.configured, 3);
        assert_eq!(fw.line_coding, line_coding());
        assert_eq!(fw.control_line, 0x0003);
    }

    #[test]
    fn bulk_out_waits_for_epena_and_bulk_in_drains() {
        let mut idle = dev(0);
        assert!(
            !idle.push_out(&[0x11]),
            "bulk OUT is refused before the host is ready"
        );
        let mut usb = dev(0);
        let mut fw = Firmware::new();
        connect(&mut usb);
        assert!(fw.service_until(&mut usb, 256));
        let payload = (0..100).map(|n| n as u8).collect::<Vec<_>>();
        assert!(usb.push_out(&payload));
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "OUT stays queued until the endpoint is armed"
        );
        arm_bulk_out(&mut usb, 64);
        let first = pull_out(&mut usb, 3);
        assert_eq!(first.len(), 64);
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        arm_bulk_out(&mut usb, 64);
        let second = pull_out(&mut usb, 3);
        assert_eq!(second.len(), 36);
        assert_eq!([&first[..], &second[..]].concat(), payload);

        let mut sent = vec![0x5Au8; 80];
        sent.extend_from_slice(&[1, 2, 3, 4]);
        fw.send_in(&mut usb, 2, &sent[..64]);
        fw.send_in(&mut usb, 2, &sent[64..]);
        assert_eq!(usb.drain_in(), sent);
        assert!(usb.drain_in().is_empty());
    }

    #[test]
    fn snapshot_restores_mid_enumeration_and_bulk_queues() {
        let mut usb = dev(50);
        connect(&mut usb);
        usb.tick(50);
        wr(&mut usb, GINTSTS, USBRST);
        wr(&mut usb, DOEPMSK, XFRC | STUP);
        wr(&mut usb, DAINTMSK, 1 << 16);
        wr(&mut usb, 0xB10, 8 | (1 << 19) | (1 << 29));
        wr(&mut usb, 0xB00, EPENA | CNAK | USBAEP);
        wr(&mut usb, GINTSTS, ENUMDNE);
        let staged = rd(&mut usb, GRXSTSR);
        assert_ne!(staged, 0);
        let snap = usb.snapshot();
        let _ = rd(&mut usb, GRXSTSP);
        wr(&mut usb, GINTMSK, 0);
        usb.tick(25);
        usb.restore(&snap);
        assert_eq!(usb.snapshot(), snap);
        assert_eq!(rd(&mut usb, GRXSTSR), staged);
        assert_eq!(rd(&mut usb, GINTMSK) & USBRST, USBRST);

        let mut fw = Firmware::new();
        let mut usb = dev(0);
        connect(&mut usb);
        assert!(fw.service_until(&mut usb, 256));
        assert!(usb.push_out(&[9, 8, 7, 6]));
        fw.send_in(&mut usb, 2, &[4, 5]);
        let snap = usb.snapshot();
        assert!(usb.push_out(&[1]));
        let _ = usb.drain_in();
        wr(&mut usb, GAHBCFG, 0);
        usb.restore(&snap);
        assert!(usb.ready());
        assert_eq!(usb.drain_in(), vec![4, 5]);
        arm_bulk_out(&mut usb, 64);
        assert_eq!(pull_out(&mut usb, 3), vec![9, 8, 7, 6]);
        assert_eq!(rd(&mut usb, GAHBCFG) & GINT, GINT);
    }

    fn connect(usb: &mut UsbOtg) {
        wr(usb, GINTMSK, USBRST | ENUMDNE | RXFLVL | IEPINT | OEPINT);
        wr(usb, DIEPMSK, XFRC);
        wr(usb, DOEPMSK, XFRC | STUP);
        wr(usb, DAINTMSK, 0x0001_0001);
        wr(usb, GAHBCFG, GINT);
        // Clear SDIS to connect. The global NAK status bits are already clear
        // after reset, so no CGINAK or CGONAK is needed.
        wr(usb, DCTL, 0);
    }

    fn arm_host(usb: &mut UsbOtg) {
        wr(usb, GINTMSK, USBRST | ENUMDNE | RXFLVL | IEPINT | OEPINT);
        wr(usb, GAHBCFG, GINT);
        wr(usb, DCTL, 0);
        usb.tick(0);
    }

    fn arm_bulk_out(usb: &mut UsbOtg, len: u32) {
        wr(usb, 0xB00 + 3 * 0x20 + 0x10, len | (1 << 19));
        wr(usb, 0xB00 + 3 * 0x20, EPENA | CNAK | USBAEP | 64);
    }

    fn pull_out(usb: &mut UsbOtg, ep: u32) -> Vec<u8> {
        let status = rd(usb, GRXSTSP);
        assert_eq!(status & 0xF, ep);
        assert_eq!((status >> 17) & 0xF, u32::from(PKT_OUT));
        let bcnt = ((status >> 4) & 0x7FF) as usize;
        let mut data = Vec::new();
        let mut left = bcnt;
        while left > 0 {
            // Slave mode reads the shared RX FIFO at DFIFO0. The endpoint
            // number stays in GRXSTSP; it does not select a second FIFO.
            let word = rd(usb, 0x1000);
            let n = left.min(4);
            data.extend_from_slice(&word.to_le_bytes()[..n]);
            left -= n;
        }
        let comp = rd(usb, GRXSTSP);
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_OUT_COMP));
        wr(usb, 0xB00 + ep * 0x20 + 0x08, XFRC);
        data
    }

    struct Firmware {
        i_product: u8,
        ep0_mps: usize,
        setup: Vec<u8>,
        out_buf: Vec<u8>,
        in_left: Vec<u8>,
        in_ep: usize,
        need_status_out: bool,
        need_status_in: bool,
        after_zlp_arm: bool,
        stalled: bool,
        stall_on_status: bool,
        out_status_stalls: usize,
        in_status_stalls: usize,
        string_finished: bool,
        string_setup_clear: bool,
        saw_string: bool,
        stalled_string: bool,
        address: u16,
        configured: u16,
        line_coding: Vec<u8>,
        control_line: u16,
        config_packets: usize,
        config_len: usize,
        saw_setup: bool,
    }

    impl Firmware {
        fn new() -> Self {
            Self {
                i_product: 2,
                ep0_mps: 64,
                setup: Vec::new(),
                out_buf: Vec::new(),
                in_left: Vec::new(),
                in_ep: 0,
                need_status_out: false,
                need_status_in: false,
                after_zlp_arm: false,
                stalled: false,
                stall_on_status: false,
                out_status_stalls: 0,
                in_status_stalls: 0,
                string_finished: false,
                string_setup_clear: false,
                saw_string: false,
                stalled_string: false,
                address: 0,
                configured: 0,
                line_coding: Vec::new(),
                control_line: 0,
                config_packets: 0,
                config_len: 0,
                saw_setup: false,
            }
        }

        fn service_until(&mut self, usb: &mut UsbOtg, spins: usize) -> bool {
            for _ in 0..spins {
                self.service(usb);
                if usb.ready() {
                    return true;
                }
            }
            false
        }

        fn service(&mut self, usb: &mut UsbOtg) {
            if self.stalled {
                self.stalled = false;
                self.arm_setup(usb);
                return;
            }
            let pending = rd(usb, GINTSTS) & rd(usb, GINTMSK);
            if pending & USBRST != 0 {
                wr(usb, GINTSTS, USBRST);
                self.arm_setup(usb);
                return;
            }
            if pending & ENUMDNE != 0 {
                wr(usb, GINTSTS, ENUMDNE);
                return;
            }
            // A status-stage STALL is written from the endpoint interrupt,
            // which runs before a SETUP already queued by that completion
            // is popped.
            if self.stall_on_status && pending & (OEPINT | IEPINT) != 0 {
                if pending & OEPINT != 0 {
                    self.on_out(usb);
                } else {
                    self.on_in(usb);
                }
                return;
            }
            if pending & RXFLVL != 0 {
                if self.stall_on_status {
                    self.pull_one(usb);
                } else {
                    self.pull(usb);
                }
                return;
            }
            if pending & OEPINT != 0 {
                self.on_out(usb);
                return;
            }
            if pending & IEPINT != 0 {
                self.on_in(usb);
            }
        }

        fn pull(&mut self, usb: &mut UsbOtg) {
            while rd(usb, GINTSTS) & RXFLVL != 0 {
                self.take_rx(usb);
            }
        }

        fn pull_one(&mut self, usb: &mut UsbOtg) {
            if rd(usb, GINTSTS) & RXFLVL != 0 {
                self.take_rx(usb);
            }
        }

        fn take_rx(&mut self, usb: &mut UsbOtg) {
            let status = rd(usb, GRXSTSP);
            let bcnt = ((status >> 4) & 0x7FF) as usize;
            let kind = ((status >> 17) & 0xF) as u8;
            if kind == PKT_SETUP || kind == PKT_OUT {
                let mut data = Vec::new();
                let mut left = bcnt;
                while left > 0 {
                    let word = rd(usb, 0x1000);
                    let n = left.min(4);
                    data.extend_from_slice(&word.to_le_bytes()[..n]);
                    left -= n;
                }
                if kind == PKT_SETUP {
                    self.setup = data;
                    self.saw_setup = true;
                } else {
                    self.out_buf.extend(data);
                }
            }
        }

        fn on_out(&mut self, usb: &mut UsbOtg) {
            let pending = rd(usb, 0xB08);
            if pending & STUP != 0 {
                wr(usb, 0xB08, STUP);
                if self.stall_on_status {
                    assert_eq!(
                        rd(usb, 0x900) & STALL,
                        0,
                        "SETUP completion clears DIEPCTL0.STALL"
                    );
                    assert_eq!(
                        rd(usb, 0xB00) & STALL,
                        0,
                        "SETUP completion clears DOEPCTL0.STALL"
                    );
                    if self.setup_is_string() {
                        self.string_setup_clear = true;
                    }
                }
                if self.saw_setup {
                    self.saw_setup = false;
                    self.dispatch(usb);
                }
            }
            let pending = rd(usb, 0xB08);
            if pending & XFRC != 0 {
                wr(usb, 0xB08, XFRC);
                if self.need_status_in {
                    self.need_status_in = false;
                    self.line_coding = std::mem::take(&mut self.out_buf);
                    self.send_in(usb, 0, &[]);
                    self.after_zlp_arm = true;
                } else {
                    if self.setup_is_string() {
                        self.string_finished = true;
                    }
                    self.out_buf.clear();
                    if self.stall_on_status {
                        self.stall_after_status_out(usb);
                    } else {
                        self.arm_setup(usb);
                    }
                }
            }
        }

        fn on_in(&mut self, usb: &mut UsbOtg) {
            for ep in 0..EP_COUNT {
                let off = 0x900 + (ep as u32) * 0x20 + 0x08;
                if rd(usb, off) & XFRC == 0 {
                    continue;
                }
                wr(usb, off, XFRC);
                if ep == self.in_ep && !self.in_left.is_empty() {
                    let rest = std::mem::take(&mut self.in_left);
                    self.send_in(usb, ep, &rest);
                    return;
                }
                if ep == 0 && self.need_status_out {
                    self.need_status_out = false;
                    self.arm_out(usb, 0, 0);
                    return;
                }
                if ep == 0 && self.after_zlp_arm {
                    self.after_zlp_arm = false;
                    if self.stall_on_status {
                        self.stall_after_status_in(usb);
                    } else {
                        self.arm_setup(usb);
                    }
                    return;
                }
            }
        }

        fn dispatch(&mut self, usb: &mut UsbOtg) {
            if self.setup.len() < 8 {
                return;
            }
            let bm = self.setup[0];
            let req = self.setup[1];
            let value = u16::from_le_bytes([self.setup[2], self.setup[3]]);
            let index = u16::from_le_bytes([self.setup[4], self.setup[5]]);
            let length = u16::from_le_bytes([self.setup[6], self.setup[7]]);
            if bm == 0x80 && req == GET_DESCRIPTOR && value >> 8 == 3 {
                self.saw_string = true;
                if self.stall_on_status {
                    self.need_status_out = true;
                    self.send_in(usb, 0, &string_descriptor());
                } else {
                    self.stalled_string = true;
                    self.stalled = true;
                    wr(usb, 0x900, STALL | USBAEP);
                    wr(usb, 0xB00, STALL | USBAEP);
                }
                return;
            }
            if bm & 0x80 != 0 && length > 0 {
                let data = self.descriptor(value, length);
                if value >> 8 == 2 {
                    self.config_len = data.len();
                }
                self.need_status_out = true;
                self.send_in(usb, 0, &data);
                return;
            }
            if length == 0 {
                if req == SET_ADDRESS {
                    self.address = value;
                } else if req == SET_CONFIGURATION {
                    self.configured = value;
                } else if req == SET_CONTROL_LINE {
                    self.control_line = value;
                    assert_eq!(index, 5);
                }
                self.send_in(usb, 0, &[]);
                self.after_zlp_arm = true;
                return;
            }
            assert_eq!(req, SET_LINE_CODING);
            assert_eq!(index, 5);
            assert_eq!(length, 7);
            self.need_status_in = true;
            self.arm_out(usb, 0, length as u32);
        }

        fn descriptor(&self, value: u16, length: u16) -> Vec<u8> {
            let mut data = match value >> 8 {
                1 => device_descriptor(self.i_product),
                2 => config_descriptor(),
                _ => Vec::new(),
            };
            data.truncate(length as usize);
            data
        }

        fn send_in(&mut self, usb: &mut UsbOtg, ep: usize, data: &[u8]) {
            let mps = if ep == 0 { self.ep0_mps } else { 64 };
            let n = data.len().min(mps);
            if ep == 0 && value_is_config(&self.setup) && n > 0 {
                self.config_packets += 1;
            }
            let pktcnt = 1u32;
            wr(
                usb,
                0x900 + (ep as u32) * 0x20 + 0x10,
                (n as u32) | (pktcnt << 19),
            );
            let ctl = 0x900 + (ep as u32) * 0x20;
            let arm = EPENA | CNAK | USBAEP | (mps as u32);
            if self.stall_on_status && ep == 0 {
                // Read-modify-write keeps STALL when the SETUP did not clear it.
                let old = rd(usb, ctl);
                wr(usb, ctl, old | arm);
            } else {
                wr(usb, ctl, arm);
            }
            if n == 0 {
                self.in_left.clear();
                self.in_ep = ep;
                return;
            }
            for chunk in data[..n].chunks(4) {
                let mut buf = [0u8; 4];
                buf[..chunk.len()].copy_from_slice(chunk);
                wr(usb, 0x1000 + (ep as u32) * 0x1000, u32::from_le_bytes(buf));
            }
            self.in_left = data[n..].to_vec();
            self.in_ep = ep;
        }

        fn arm_setup(&mut self, usb: &mut UsbOtg) {
            // A new SETUP clears a STALL on either EP0 direction.
            wr(usb, 0x900, USBAEP);
            wr(usb, 0xB10, 8 | (1 << 19) | (3 << 29));
            wr(usb, 0xB00, EPENA | CNAK | USBAEP);
        }

        fn arm_out(&mut self, usb: &mut UsbOtg, ep: u32, len: u32) {
            wr(usb, 0xB00 + ep * 0x20 + 0x10, len | (1 << 19));
            let ctl = 0xB00 + ep * 0x20;
            if self.stall_on_status && ep == 0 {
                let old = rd(usb, ctl);
                wr(usb, ctl, old | EPENA | CNAK | USBAEP);
            } else {
                wr(usb, ctl, EPENA | CNAK | USBAEP);
            }
        }

        fn stall_after_status_out(&mut self, usb: &mut UsbOtg) {
            self.out_status_stalls += 1;
            wr(usb, 0xB10, 8 | (1 << 19) | (3 << 29));
            wr(usb, 0xB00, STALL | USBAEP);
        }

        fn stall_after_status_in(&mut self, usb: &mut UsbOtg) {
            self.in_status_stalls += 1;
            wr(usb, 0xB10, 8 | (1 << 19) | (3 << 29));
            wr(usb, 0x900, STALL | USBAEP);
        }

        fn setup_is_string(&self) -> bool {
            self.setup.len() >= 4 && self.setup[1] == GET_DESCRIPTOR && self.setup[3] == 3
        }
    }

    fn string_descriptor() -> Vec<u8> {
        vec![6, 3, b'A', 0, b'B', 0]
    }

    fn value_is_config(setup: &[u8]) -> bool {
        setup.len() >= 4 && setup[1] == GET_DESCRIPTOR && setup[3] == 2
    }

    fn device_descriptor(i_product: u8) -> Vec<u8> {
        vec![
            18, 1, 0x00, 0x02, 0x02, 0x00, 0x00, 64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0,
            i_product, 0, 1,
        ]
    }

    fn config_descriptor() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[9, 2, 0, 0, 2, 3, 0, 0x80, 50]);
        raw.extend_from_slice(&[9, 4, 5, 0, 1, CDC_CLASS, CDC_ACM, 1, 0]);
        raw.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]);
        raw.extend_from_slice(&[4, 0x24, 0x02, 0x02]);
        raw.extend_from_slice(&[5, 0x24, 0x06, 5, 6]);
        raw.extend_from_slice(&[7, 5, 0x81, 0x03, 8, 0, 16]);
        raw.extend_from_slice(&[9, 4, 6, 0, 2, DATA_CLASS, 0, 0, 0]);
        raw.extend_from_slice(&[7, 5, 0x03, BULK, 64, 0, 0]);
        raw.extend_from_slice(&[7, 5, 0x82, BULK, 64, 0, 0]);
        raw.extend_from_slice(&[8, 0x24, 0x0F, 1, 2, 3, 4, 5]);
        let total = (raw.len() as u16).to_le_bytes();
        raw[2] = total[0];
        raw[3] = total[1];
        assert!(raw.len() > 64);
        raw
    }

    #[test]
    fn ep0_setup_uses_stupcnt_while_epena_is_clear_and_nak_is_set() {
        let mut usb = dev(0);
        arm_host(&mut usb);
        wr(&mut usb, GINTSTS, USBRST);
        wr(&mut usb, GINTSTS, ENUMDNE);
        assert_eq!(rd(&mut usb, 0xB00) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB00) & NAKSTS, 0);
        assert_eq!(rd(&mut usb, GRXSTSR), 0, "SETUP waits for STUPCNT");

        wr(&mut usb, 0xB10, 8 | (1 << 19) | (1 << 29));
        let status = rd(&mut usb, GRXSTSR);
        assert_eq!((status >> 17) & 0xF, u32::from(PKT_SETUP));
        assert_eq!(rd(&mut usb, 0xB00) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB00) & NAKSTS, 0);
        assert_eq!(
            (rd(&mut usb, 0xB10) >> 29) & 0x3,
            0,
            "one SETUP consumes the count"
        );
        assert_eq!(rd(&mut usb, GRXSTSR), status);
    }

    #[test]
    fn stupcnt_stops_setup_delivery_at_zero_until_rearmed() {
        let mut usb = dev(0);
        usb.doepctl[0] = NAKSTS | USBAEP;
        usb.doeptsiz[0] = 2 << 29;
        let pkt = setup(0x80, GET_DESCRIPTOR, DEV_DESC, 0, 8);
        usb.ctrl = Ctrl::NeedSetup(pkt);
        assert!(usb.kick_setup());
        assert_eq!(usb.stupcnt0(), 1);
        assert_eq!(usb.doepctl[0] & EPENA, 0);
        assert_ne!(usb.doepctl[0] & NAKSTS, 0);

        usb.rx_q.clear();
        usb.active = None;
        usb.ctrl = Ctrl::NeedSetup(pkt);
        assert!(usb.kick_setup());
        assert_eq!(usb.stupcnt0(), 0);

        usb.rx_q.clear();
        usb.active = None;
        usb.ctrl = Ctrl::NeedSetup(pkt);
        assert!(!usb.kick_setup(), "STUPCNT 0 does not accept another SETUP");
        assert!(usb.rx_q.is_empty());

        usb.set_stupcnt0(1);
        assert!(usb.kick_setup(), "programming STUPCNT arms SETUP again");
        assert_eq!(usb.stupcnt0(), 0);
        assert_eq!(usb.rx_q.len(), 2);
    }

    #[test]
    fn soft_disconnect_is_clear_after_reset_and_a_global_interrupt_connects() {
        let mut usb = dev(1_000);
        assert_eq!(rd(&mut usb, DCTL) & SDIS, 0);
        wr(&mut usb, GRSTCTL, CSRST);
        assert_eq!(rd(&mut usb, DCTL) & SDIS, 0, "core reset restores DCTL");
        wr(&mut usb, GINTMSK, USBRST);
        wr(&mut usb, GAHBCFG, GINT);
        usb.tick(999);
        assert_eq!(rd(&mut usb, GINTSTS) & USBRST, 0);
        usb.tick(1);
        assert_ne!(rd(&mut usb, GINTSTS) & USBRST, 0);
    }

    #[test]
    fn status_completion_reloads_one_setup_when_stupcnt_is_zero() {
        let mut usb = dev(0);
        usb.link = Link::Run;
        usb.ctrl = Ctrl::StatusIn;
        usb.current = Some(Step::SetAddr);
        usb.diepctl[0] = EPENA | USBAEP;
        usb.complete_in(0);
        assert_eq!(usb.stupcnt0(), 0);
        assert!(usb.pending_auto);
        assert_eq!(rd(&mut usb, GINTSTS) & (RXFLVL | IEPINT | OEPINT), 0);
        assert_eq!(usb.stupcnt0(), 1, "an idle interrupt read arms one SETUP");
        assert!(matches!(usb.ctrl, Ctrl::Idle));

        usb.ctrl = Ctrl::StatusIn;
        usb.current = Some(Step::SetCfg);
        usb.set_stupcnt0(2);
        usb.diepctl[0] = EPENA | USBAEP;
        usb.complete_in(0);
        assert_eq!(usb.stupcnt0(), 2, "a count the application left is kept");
    }

    #[test]
    fn protocol_stall_skips_string_but_status_stall_does_not() {
        let mut usb = dev(0);
        usb.link = Link::Run;
        usb.diepctl[0] = USBAEP | NAKSTS | STALL;
        usb.doepctl[0] = USBAEP | NAKSTS | STALL;
        usb.set_stupcnt0(3);
        let string = setup(0x80, GET_DESCRIPTOR, STR_DESC | 2, 0x0409, 64);
        usb.current = Some(Step::StrDesc(2));
        usb.ctrl = Ctrl::NeedSetup(string);
        assert!(usb.ep0_stalled());
        assert!(
            !usb.observe_stall(),
            "STALL while the SETUP is not yet sent is not a protocol stall"
        );
        assert!(usb.kick_setup(), "EP0 STALL does not block SETUP");
        assert_eq!(usb.diepctl[0] & STALL, 0);
        assert_eq!(usb.doepctl[0] & STALL, 0);
        assert!(matches!(usb.ctrl, Ctrl::SetupSent(_)));
        assert_eq!(usb.current, Some(Step::StrDesc(2)));

        // Status ISR sets STALL again after the SETUP was queued.
        usb.diepctl[0] |= STALL;
        usb.doepctl[0] |= STALL;
        assert!(!usb.observe_stall());
        assert_eq!(usb.current, Some(Step::StrDesc(2)));
        usb.ctrl = Ctrl::Idle;
        assert!(!usb.observe_stall());
        usb.ctrl = Ctrl::SetupSent(string);

        let setup_word = usb.pop_rx();
        assert_eq!((setup_word >> 17) & 0xF, u32::from(PKT_SETUP));
        assert_ne!(usb.diepctl[0] & STALL, 0);
        assert_ne!(usb.doepctl[0] & STALL, 0);
        let comp = usb.pop_rx();
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_SETUP_COMP));
        assert_eq!(
            usb.diepctl[0] & STALL,
            0,
            "SETUP completion clears DIEPCTL0.STALL"
        );
        assert_eq!(
            usb.doepctl[0] & STALL,
            0,
            "SETUP completion clears DOEPCTL0.STALL"
        );
        assert!(matches!(usb.ctrl, Ctrl::DataIn { .. }));
        assert_eq!(usb.current, Some(Step::StrDesc(2)));

        usb.current = Some(Step::DevDesc(18));
        usb.diepctl[0] |= STALL;
        assert!(
            !usb.observe_stall(),
            "a data-phase STALL of any other request is not a skipped string"
        );
        usb.diepctl[0] &= !STALL;

        usb.current = Some(Step::StrDesc(2));
        usb.ctrl = Ctrl::DataIn {
            length: 64,
            got: Vec::new(),
        };
        usb.diepctl[0] |= STALL;
        usb.steps.push_back(Step::SetCfg);
        usb.set_stupcnt0(1);
        assert!(usb.progress(), "data-phase protocol STALL skips the string");
        assert_eq!(usb.current, None);
        assert_eq!(usb.ctrl, Ctrl::Idle);
        assert!(
            usb.progress(),
            "enumeration continues with the next request"
        );
        assert_eq!(usb.current, Some(Step::SetCfg));
        assert!(matches!(usb.ctrl, Ctrl::SetupSent(_)));
        assert_eq!(usb.diepctl[0] & STALL, 0);

        usb.current = Some(Step::StrDesc(2));
        usb.ctrl = Ctrl::StatusOut { inflight: true };
        usb.doepctl[0] |= STALL;
        assert!(
            usb.observe_stall(),
            "status-phase protocol STALL skips the string"
        );
        assert_eq!(usb.ctrl, Ctrl::Idle);

        usb.current = Some(Step::StrDesc(2));
        usb.ctrl = Ctrl::StatusIn;
        usb.diepctl[0] |= STALL;
        assert!(usb.observe_stall());

        usb.current = Some(Step::StrDesc(2));
        usb.ctrl = Ctrl::DataOut {
            payload: vec![1, 2, 3, 4, 5, 6, 7],
            sent: 0,
            inflight: false,
        };
        usb.doepctl[0] |= STALL;
        assert!(usb.observe_stall());
        assert_eq!(usb.current, None);
    }

    #[test]
    fn shared_rx_fifo_serves_any_dfifo_for_a_multipacket_bulk_out() {
        let mut usb = host_bulk(1, 64);
        let payload: Vec<u8> = (0..70).map(|n| (n * 3) as u8).collect();
        assert!(usb.push_out(&payload));
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "OUT waits until the endpoint is armed"
        );
        program_out(&mut usb, 1, 70, 2, 64);

        let first = rd(&mut usb, GRXSTSP);
        assert_eq!(first & 0xF, 1);
        assert_eq!((first >> 4) & 0x7FF, 64);
        assert_eq!((first >> 17) & 0xF, u32::from(PKT_OUT));
        let mut got = Vec::new();
        for _ in 0..15 {
            let word = rd(&mut usb, 0x1000);
            got.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(got, payload[..60]);
        assert_eq!(rd(&mut usb, 0xB30) & XFRSIZ_MASK, 6);
        assert_eq!((rd(&mut usb, 0xB30) >> PKTCNT_SHIFT) & PKTCNT_MASK, 1);
        assert_ne!(
            rd(&mut usb, 0xB20) & EPENA,
            0,
            "EPENA stays set between packets"
        );
        assert_eq!(rd(&mut usb, 0xB20) & NAKSTS, 0);
        assert_eq!(rd(&mut usb, 0xB28) & XFRC, 0);
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "no completion status after a full packet"
        );
        // The same packet continues from any other DFIFO window.
        let tail = usb.read(0x2000, 4).unwrap();
        got.extend_from_slice(&tail.to_le_bytes());
        assert_eq!(got, payload[..64]);

        let second = rd(&mut usb, GRXSTSP);
        assert_eq!(second & 0xF, 1);
        assert_eq!((second >> 4) & 0x7FF, 6);
        assert_eq!((second >> 17) & 0xF, u32::from(PKT_OUT));
        let mut rest = Vec::new();
        rest.push(usb.read(0x1000, 1).unwrap() as u8);
        let mid = usb.read(0x3000, 2).unwrap();
        rest.extend_from_slice(&mid.to_le_bytes()[..2]);
        rest.push(usb.read(0x1001, 1).unwrap() as u8);
        rest.push(usb.read(0x4000, 1).unwrap() as u8);
        rest.push(usb.read(0x1000, 1).unwrap() as u8);
        assert_eq!(rest, payload[64..]);
        assert_eq!(rd(&mut usb, 0xB30) & XFRSIZ_MASK, 0);
        assert_eq!((rd(&mut usb, 0xB30) >> PKTCNT_SHIFT) & PKTCNT_MASK, 0);

        let comp = rd(&mut usb, GRXSTSP);
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_OUT_COMP));
        assert_ne!(rd(&mut usb, 0xB28) & XFRC, 0);
        assert_eq!(rd(&mut usb, 0xB20) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0, "completion sets NAKSTS");
        assert_ne!(rd(&mut usb, DAINT) & (1 << 17), 0);
        assert_ne!(rd(&mut usb, GINTSTS) & OEPINT, 0);

        assert!(usb.push_out(&[0xAA, 0xBB, 0xCC]));
        wr(&mut usb, 0xB30, 3 | (1 << 19));
        wr(&mut usb, 0xB20, EPENA | USBAEP | 64);
        assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0);
        assert_eq!(rd(&mut usb, GRXSTSR), 0, "NAKSTS blocks the next OUT");
        wr(&mut usb, 0xB20, EPENA | CNAK | USBAEP | 64);
        assert_eq!(pull_shared(&mut usb, 1), vec![0xAA, 0xBB, 0xCC]);
    }

    /// One arm accepts one packet. The short tail of a >64-byte OUT stays in
    /// the host queue across polls until the application sets `EPENA`, clears
    /// NAK, and programs `DOEPTSIZ` again.
    #[test]
    fn multipacket_bulk_out_waits_for_each_rearm() {
        let mut usb = host_bulk(1, 64);
        let payload: Vec<u8> = (0..147).map(|n| (n * 3) as u8).collect();
        assert!(usb.push_out(&payload));
        assert_eq!(rd(&mut usb, GRXSTSR), 0);

        let mut got = Vec::new();
        program_out(&mut usb, 1, 64, 1, 64);
        let mut armed = true;
        let mut gap = 0u32;
        for _ in 0..24 {
            if gap > 0 {
                gap -= 1;
                usb.tick(1_000);
                let _ = rd(&mut usb, GINTSTS);
                assert_eq!(rd(&mut usb, GRXSTSR), 0, "the next OUT stays queued");
                assert_eq!(rd(&mut usb, 0xB20) & EPENA, 0);
                assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0);
                assert!(
                    usb.idle_view().1,
                    "a NAK'd endpoint with host bytes left is idle"
                );
                assert!(!armed);
                if gap == 0 && got.len() < payload.len() {
                    // A size write alone does not open the endpoint.
                    wr(&mut usb, 0xB30, 64 | (1 << PKTCNT_SHIFT));
                    usb.tick(1);
                    assert_eq!(rd(&mut usb, GRXSTSR), 0);
                    program_out(&mut usb, 1, 64, 1, 64);
                    armed = true;
                }
                continue;
            }
            if rd(&mut usb, GINTSTS) & RXFLVL == 0 {
                break;
            }
            let status = rd(&mut usb, GRXSTSP);
            let kind = ((status >> 17) & 0xF) as u8;
            let bcnt = ((status >> 4) & 0x7FF) as usize;
            if kind == PKT_OUT {
                assert!(
                    armed,
                    "RXFLVL data for an endpoint whose buffer was cleared"
                );
                let mut chunk = Vec::new();
                let mut left = bcnt;
                while left > 0 {
                    let word = rd(&mut usb, 0x1000);
                    let n = left.min(4);
                    chunk.extend_from_slice(&word.to_le_bytes()[..n]);
                    left -= n;
                }
                got.extend(chunk);
            } else {
                assert_eq!(kind, PKT_OUT_COMP);
                assert_ne!(rd(&mut usb, 0xB28) & XFRC, 0);
                wr(&mut usb, 0xB28, XFRC);
                armed = false;
                gap = 3;
            }
        }
        assert_eq!(got, payload);
        assert_eq!(got.len(), 64 + 64 + 19);
        assert!(!armed);
        assert!(usb.idle_view().1);
    }

    #[test]
    fn bulk_out_that_stops_rearming_idles_with_the_tail_queued() {
        let mut usb = host_bulk(1, 64);
        let payload: Vec<u8> = (0..147).map(|n| n as u8).collect();
        assert!(usb.push_out(&payload));
        program_out(&mut usb, 1, 64, 1, 64);
        let first = pull_shared(&mut usb, 1);
        assert_eq!(first.len(), 64);
        assert_eq!(rd(&mut usb, 0xB20) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0);
        for _ in 0..8 {
            usb.tick(5_000);
            let _ = rd(&mut usb, GINTSTS);
            assert_eq!(rd(&mut usb, GRXSTSR), 0);
            assert_eq!(usb.idle_view(), (0, true));
        }
        // DOEPTSIZ with the endpoint still NAK'd does not release the tail.
        wr(&mut usb, 0xB30, 64 | (1 << PKTCNT_SHIFT));
        usb.tick(1);
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        assert!(usb.idle_view().1);

        program_out(&mut usb, 1, 64, 1, 64);
        assert!(!usb.idle_view().1, "an armed packet is receive activity");
        let second = pull_shared(&mut usb, 1);
        assert_eq!(second.len(), 64);
        assert!(usb.idle_view().1);
        program_out(&mut usb, 1, 64, 1, 64);
        let third = pull_shared(&mut usb, 1);
        assert_eq!(third.len(), 19);
        assert_eq!([first, second, third].concat(), payload);
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        assert!(usb.idle_view().1);
    }

    #[test]
    fn one_arm_still_accepts_every_packet_of_a_multipacket_out() {
        let mut usb = host_bulk(1, 64);
        let payload: Vec<u8> = (0..147).map(|n| (n + 9) as u8).collect();
        assert!(usb.push_out(&payload));
        // Three packets, one program: XFRSIZ covers the whole transfer.
        program_out(&mut usb, 1, 192, 3, 64);

        let mut got = Vec::new();
        for (index, expect) in [64usize, 64, 19].into_iter().enumerate() {
            let status = rd(&mut usb, GRXSTSP);
            assert_eq!((status >> 17) & 0xF, u32::from(PKT_OUT));
            assert_eq!((status >> 4) & 0x7FF, expect as u32);
            let mut left = expect;
            while left > 0 {
                let word = rd(&mut usb, 0x1000);
                let n = left.min(4);
                got.extend_from_slice(&word.to_le_bytes()[..n]);
                left -= n;
            }
            if index == 0 {
                assert_ne!(rd(&mut usb, 0xB20) & EPENA, 0);
                assert_eq!(rd(&mut usb, 0xB20) & NAKSTS, 0);
                assert_eq!(rd(&mut usb, 0xB28) & XFRC, 0);
                let queued = rd(&mut usb, GRXSTSR);
                assert_eq!(queued & 0xF, 1);
                assert_eq!((queued >> 4) & 0x7FF, 64);
                assert_eq!(
                    (queued >> 17) & 0xF,
                    u32::from(PKT_OUT),
                    "the next packet is already queued"
                );
            }
        }
        // The short packet completed the transfer as it was accepted, so the
        // endpoint is already NAK'd before the completion word is popped.
        assert_eq!(rd(&mut usb, 0xB20) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0);
        let comp = rd(&mut usb, GRXSTSP);
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_OUT_COMP));
        assert_ne!(rd(&mut usb, 0xB28) & XFRC, 0);
        assert_eq!(rd(&mut usb, 0xB20) & EPENA, 0);
        assert_ne!(rd(&mut usb, 0xB20) & NAKSTS, 0);
        assert_eq!(got, payload);

        assert!(usb.push_out(&[0xEE, 0xFF]));
        for _ in 0..4 {
            usb.tick(100);
            assert_eq!(rd(&mut usb, GRXSTSR), 0);
        }
        assert!(usb.idle_view().1);
        // Programming the size before clearing NAK still holds the chunk.
        wr(&mut usb, 0xB30, 2 | (1 << PKTCNT_SHIFT));
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        wr(&mut usb, 0xB20, EPENA | CNAK | USBAEP | 64);
        assert_eq!(pull_shared(&mut usb, 1), vec![0xEE, 0xFF]);
    }

    #[test]
    fn doeptsiz_keeps_stupcnt_and_rxdpid_while_counting_out() {
        let mut usb = dev(0);
        usb.doepctl[0] = USBAEP;
        usb.doeptsiz[0] = 8 | (1 << PKTCNT_SHIFT) | (3 << STUPCNT_SHIFT);
        usb.account_out(0, 8);
        assert_eq!(usb.doeptsiz[0] & XFRSIZ_MASK, 0);
        assert_eq!((usb.doeptsiz[0] >> PKTCNT_SHIFT) & PKTCNT_MASK, 0);
        assert_eq!((usb.doeptsiz[0] >> STUPCNT_SHIFT) & STUPCNT_MASK, 3);
        assert!(usb.out_done(0, 8));

        usb.doepctl[1] = USBAEP | 64;
        usb.doeptsiz[1] = 128 | (2 << PKTCNT_SHIFT) | (1 << 29);
        usb.account_out(1, 64);
        assert_eq!(usb.doeptsiz[1] & XFRSIZ_MASK, 64);
        assert_eq!((usb.doeptsiz[1] >> PKTCNT_SHIFT) & PKTCNT_MASK, 1);
        assert_eq!((usb.doeptsiz[1] >> 29) & 0x3, 1, "RXDPID stays put");
        assert!(
            !usb.out_done(1, 64),
            "a full packet with counts left continues"
        );
        usb.account_out(1, 64);
        assert!(usb.out_done(1, 64));
    }

    #[test]
    fn endpoint_masks_gate_daint_until_the_bit_is_unmasked() {
        let mut usb = dev(0);
        usb.gahbcfg = GINT;
        usb.gintmsk = IEPINT | OEPINT;
        usb.daintmsk = 0x0002_0002;
        usb.doepint[1] = XFRC | EPDISD;
        usb.diepint[1] = XFRC;
        assert_eq!(rd(&mut usb, DAINT), 0);
        assert_eq!(rd(&mut usb, GINTSTS) & (IEPINT | OEPINT), 0);
        assert!(!usb.irq_asserted());

        wr(&mut usb, DOEPMSK, EPDISD);
        assert_eq!(rd(&mut usb, DAINT), 1 << 17);
        assert_ne!(rd(&mut usb, GINTSTS) & OEPINT, 0);
        assert!(usb.irq_asserted());
        wr(&mut usb, DOEPMSK, 0);
        assert_eq!(rd(&mut usb, DAINT), 0);
        assert!(!usb.irq_asserted());

        wr(&mut usb, DOEPMSK, XFRC);
        assert_eq!(rd(&mut usb, DAINT), 1 << 17);
        wr(&mut usb, DOEPMSK, 0);
        assert_eq!(rd(&mut usb, DAINT), 0);

        wr(&mut usb, DIEPMSK, XFRC);
        assert_eq!(rd(&mut usb, DAINT), 1 << 1);
        assert_ne!(rd(&mut usb, GINTSTS) & IEPINT, 0);
        wr(&mut usb, DIEPMSK, 0);
        assert_eq!(rd(&mut usb, DAINT), 0);

        usb.diepint[1] = 0;
        usb.diepctl[1] = EPENA | USBAEP;
        usb.dieptsiz[1] = 8;
        usb.in_buf[1].clear();
        assert_eq!(rd(&mut usb, 0x928) & TXFE, TXFE);
        assert_eq!(
            rd(&mut usb, DAINT) & (1 << 1),
            0,
            "TXFE needs DIEPEMPMSK or DIEPMSK"
        );
        wr(&mut usb, DIEPEMPMSK, 1 << 1);
        assert_eq!(rd(&mut usb, DAINT), 1 << 1);
        wr(&mut usb, DIEPEMPMSK, 0);
        assert_eq!(rd(&mut usb, DAINT), 0);
        wr(&mut usb, DIEPMSK, TXFE);
        assert_eq!(rd(&mut usb, DAINT), 1 << 1);
        wr(&mut usb, DIEPMSK, 0);
        assert_eq!(rd(&mut usb, DAINT), 0);
    }

    #[test]
    fn dctl_resets_with_global_nak_status_clear_and_out_flows_without_cgonak() {
        let mut usb = dev(DEFAULT_CONNECT_US);
        assert_eq!(
            rd(&mut usb, DCTL) & (GINSTS | GONSTS),
            0,
            "DCTL resets with GINSTS and GONSTS clear"
        );
        // Core soft reset returns DCTL to its reset value.
        wr(&mut usb, DCTL, SGINAK | SGONAK);
        assert_eq!(rd(&mut usb, DCTL) & (GINSTS | GONSTS), GINSTS | GONSTS);
        wr(&mut usb, GRSTCTL, CSRST);
        assert_eq!(rd(&mut usb, DCTL) & (GINSTS | GONSTS), 0);

        // Read-modify-write of DCTL as stock drivers do (clear SDIS, write
        // CGINAK) keeps the status bits clear, so bulk OUT is accepted.
        let mut usb = host_bulk(1, 64);
        usb.dctl = SDIS;
        let dctl = rd(&mut usb, DCTL);
        wr(&mut usb, DCTL, (dctl & !SDIS) | CGINAK);
        assert_eq!(rd(&mut usb, DCTL) & (SDIS | GINSTS | GONSTS), 0);
        assert!(usb.push_out(&[0x4d, 0x31, 0x31, 0x35]));
        program_out(&mut usb, 1, 4, 1, 64);
        assert_eq!(pull_shared(&mut usb, 1), vec![0x4d, 0x31, 0x31, 0x35]);
    }

    #[test]
    fn sgonak_sets_gonsts_and_holds_out_until_cgonak() {
        let mut usb = host_bulk(1, 64);
        wr(&mut usb, DCTL, SGONAK);
        assert_ne!(rd(&mut usb, DCTL) & GONSTS, 0, "SGONAK sets GONSTS");
        // A later write that touches neither SGONAK nor CGONAK keeps it set.
        wr(&mut usb, DCTL, CGINAK);
        assert_ne!(rd(&mut usb, DCTL) & GONSTS, 0);
        assert!(usb.push_out(&[1, 2, 3, 4]));
        program_out(&mut usb, 1, 4, 1, 64);
        assert_eq!(rd(&mut usb, GRXSTSR), 0, "GONSTS holds the OUT packet back");
        wr(&mut usb, DCTL, CGONAK);
        assert_eq!(rd(&mut usb, DCTL) & GONSTS, 0);
        assert_eq!(pull_shared(&mut usb, 1), vec![1, 2, 3, 4]);
    }

    #[test]
    fn global_out_nak_holds_bulk_out_and_still_accepts_setup() {
        let mut usb = host_bulk(1, 64);
        usb.set_stupcnt0(1);
        usb.ctrl = Ctrl::NeedSetup(setup(0x80, GET_DESCRIPTOR, DEV_DESC, 0, 8));
        usb.dctl |= GONSTS;
        assert!(usb.kick_setup(), "GONSTS does not block SETUP");
        assert_eq!(usb.rx_q[0].status, PKT_SETUP);
        usb.rx_q.clear();
        usb.active = None;
        usb.ctrl = Ctrl::Idle;

        assert!(usb.push_out(&[0x10, 0x20, 0x30, 0x40]));
        program_out(&mut usb, 1, 4, 1, 64);
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "GONSTS keeps the OUT packet out of the FIFO"
        );
        assert_ne!(rd(&mut usb, 0xB20) & EPENA, 0);
        wr(&mut usb, DCTL, CGONAK);
        assert_eq!(rd(&mut usb, DCTL) & GONSTS, 0);
        assert_eq!(pull_shared(&mut usb, 1), vec![0x10, 0x20, 0x30, 0x40]);
    }

    #[test]
    fn rx_flush_requeues_the_unread_bulk_chunk_once() {
        let mut usb = host_bulk(1, 64);
        assert!(usb.push_out(&[1, 2, 3, 4, 5]));
        program_out(&mut usb, 1, 5, 1, 64);
        assert_eq!((rd(&mut usb, GRXSTSR) >> 4) & 0x7FF, 5);
        wr(&mut usb, GRSTCTL, RXFFLSH);
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "the flush leaves the RX FIFO empty"
        );
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "the chunk stays out until the endpoint is programmed"
        );
        program_out(&mut usb, 1, 5, 1, 64);
        assert_eq!(pull_shared(&mut usb, 1), vec![1, 2, 3, 4, 5]);
        program_out(&mut usb, 1, 5, 1, 64);
        assert_eq!(
            rd(&mut usb, GRXSTSR),
            0,
            "a delivered chunk is not sent twice"
        );

        assert!(usb.push_out(&[9, 8, 7, 6, 5]));
        program_out(&mut usb, 1, 5, 1, 64);
        let status = rd(&mut usb, GRXSTSP);
        assert_eq!((status >> 4) & 0x7FF, 5);
        assert_eq!(usb.read(0x1000, 1).unwrap(), 9);
        assert_eq!(usb.read(0x2000, 1).unwrap(), 8);
        wr(&mut usb, GRSTCTL, RXFFLSH);
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
        program_out(&mut usb, 1, 3, 1, 64);
        assert_eq!(pull_shared(&mut usb, 1), vec![7, 6, 5]);
        program_out(&mut usb, 1, 3, 1, 64);
        assert_eq!(rd(&mut usb, GRXSTSR), 0);
    }

    fn host_bulk(ep: u8, mps: u16) -> UsbOtg {
        let mut usb = dev(0);
        usb.link = Link::Run;
        usb.ready = true;
        usb.bulk_out_ep = Some(ep);
        usb.bulk_out_mps = mps;
        usb.gahbcfg = GINT;
        usb.dctl = 0;
        usb.gintmsk = RXFLVL | OEPINT | IEPINT;
        usb.doepmsk = XFRC | STUP;
        usb.diepmsk = XFRC;
        usb.daintmsk = 1 << (16 + ep);
        usb
    }

    fn program_out(usb: &mut UsbOtg, ep: u32, xfr: u32, pkt: u32, mps: u32) {
        wr(
            usb,
            0xB00 + ep * 0x20 + 0x10,
            (xfr & XFRSIZ_MASK) | ((pkt & PKTCNT_MASK) << PKTCNT_SHIFT),
        );
        wr(
            usb,
            0xB00 + ep * 0x20,
            EPENA | CNAK | USBAEP | (mps & MPSIZ_MASK),
        );
    }

    fn pull_shared(usb: &mut UsbOtg, ep: u32) -> Vec<u8> {
        let status = rd(usb, GRXSTSP);
        assert_eq!(status & 0xF, ep);
        assert_eq!((status >> 17) & 0xF, u32::from(PKT_OUT));
        let bcnt = ((status >> 4) & 0x7FF) as usize;
        let mut data = Vec::new();
        let mut left = bcnt;
        while left > 0 {
            let word = rd(usb, 0x1000);
            let n = left.min(4);
            data.extend_from_slice(&word.to_le_bytes()[..n]);
            left -= n;
        }
        let comp = rd(usb, GRXSTSP);
        assert_eq!((comp >> 17) & 0xF, u32::from(PKT_OUT_COMP));
        data
    }
}
