/* SPDX-License-Identifier: MIT */
//! STM32 full-speed USB device controller and packet memory.
//!
//! The register file and packet memory area are adjacent 1 KiB windows.
//! Chip profiles place them at `0x4000_5C00` / `0x4000_6000`, or at
//! `0x4000_6800` / `0x4000_6C00` when the family maps USB FS higher.
//! Two PMA views are selected by the chip profile: 16-bit packed words
//! for some families, and 32-bit AHB slots that carry one 16-bit PMA
//! halfword each for others. A virtual host enumerates the device after
//! firmware leaves power-down and reset, then delivers OUT payloads into
//! the endpoint the configuration descriptor names.

use std::collections::VecDeque;

pub const USB_FS_BASE: u32 = 0x4000_5C00;
pub const USB_FS_PMA: u32 = 0x4000_6000;
pub const USB_FS_BASE_HI: u32 = 0x4000_6800;
pub const USB_FS_PMA_HI: u32 = 0x4000_6C00;
pub const USB_FS_WINDOW: u32 = 0x400;

pub const DEFAULT_USB_FS_CONNECT_US: u64 = 1_000;

const EP_COUNT: usize = 8;
const PMA_BYTES: usize = 1024;
const STRIDED_PMA_BYTES: usize = 512;

const CNTR: u32 = 0x40;
const ISTR: u32 = 0x44;
const FNR: u32 = 0x48;
const DADDR: u32 = 0x4C;
const BTABLE: u32 = 0x50;
const LPMCSR: u32 = 0x54;
const BCDR: u32 = 0x58;

const CNTR_FRES: u16 = 1 << 0;
const CNTR_PDWN: u16 = 1 << 1;
const CNTR_RESETM: u16 = 1 << 10;
const CNTR_CTRM: u16 = 1 << 15;

const ISTR_EP_ID: u16 = 0xF;
const ISTR_DIR: u16 = 1 << 4;
const ISTR_SOF: u16 = 1 << 9;
const ISTR_RESET: u16 = 1 << 10;
const ISTR_CTR: u16 = 1 << 15;
const ISTR_RC_W0: u16 = 0x7F00;

const DADDR_EF: u16 = 1 << 7;
const BCDR_DPPU: u16 = 1 << 15;

const EP_CTR_RX: u16 = 1 << 15;
const EP_DTOG_RX: u16 = 1 << 14;
const EP_STAT_RX: u16 = 0b11 << 12;
const EP_SETUP: u16 = 1 << 11;
const EP_TYPE: u16 = 0b11 << 9;
const EP_KIND: u16 = 1 << 8;
const EP_CTR_TX: u16 = 1 << 7;
const EP_DTOG_TX: u16 = 1 << 6;
const EP_STAT_TX: u16 = 0b11 << 4;
const EP_EA: u16 = 0xF;
const EP_TOGGLE: u16 = EP_DTOG_RX | EP_STAT_RX | EP_DTOG_TX | EP_STAT_TX;
const EP_RW: u16 = EP_TYPE | EP_KIND | EP_EA;
const EP_RC_W0: u16 = EP_CTR_RX | EP_CTR_TX;

const STAT_DISABLED: u16 = 0;
const STAT_NAK: u16 = 2;
const STAT_VALID: u16 = 3;
const EP_RX_DIS: u16 = STAT_DISABLED << 12;

const GET_DESCRIPTOR: u8 = 6;
const SET_ADDRESS: u8 = 5;
const SET_CONFIGURATION: u8 = 9;
const SET_LINE_CODING: u8 = 0x20;
const SET_CONTROL_LINE: u8 = 0x22;
const CDC_CLASS: u8 = 0x02;
const BULK: u8 = 0x02;
const INTERRUPT: u8 = 0x03;
const REQ_TYPE_MASK: u8 = 0x60;
const REQ_TYPE_CLASS: u8 = 0x20;
const REQ_TYPE_VENDOR: u8 = 0x40;
const OUT_PIPE_MAX: usize = 7;
const EP0_OUT_MAX: usize = 256;
const FS_MPS_MAX: usize = 1023;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Wait,
    Reset,
    Enum,
    Run,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    DevDesc(u16),
    SetAddr,
    CfgDesc(u16),
    SetCfg,
    LineCoding,
    LineState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ctrl {
    Idle,
    Setup,
    DataIn { left: u16 },
    DataOut { left: u16 },
    StatusIn,
    StatusOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbFs {
    base: u32,
    size: u32,
    irq: i32,
    packed: bool,
    pullup_required: bool,
    connect_after_us: u64,
    now_us: u64,
    connected_at: Option<u64>,
    ep: [u16; EP_COUNT],
    cntr: u16,
    istr: u16,
    fnr: u16,
    daddr: u16,
    btable: u16,
    lpmcsr: u16,
    bcdr: u16,
    touched: bool,
    pma: [u8; PMA_BYTES],
    link: Link,
    steps: VecDeque<Step>,
    current: Option<Step>,
    ctrl: Ctrl,
    setup: [u8; 8],
    in_data: Vec<u8>,
    ready: bool,
    saw_cdc: bool,
    comm_if: u8,
    config_value: u8,
    ep0_mps: usize,
    out_ep: Option<u8>,
    out_mps: u16,
    out_pipes: [(u8, u16); OUT_PIPE_MAX],
    out_count: u8,
    want_out_ep: Option<u8>,
    route_ep: Option<u8>,
    route_mps: u16,
    mux: bool,
    ep0_fuzz: bool,
    fuzz_ctrl: bool,
    ep0_out: [u8; EP0_OUT_MAX],
    ep0_out_len: u16,
    in_ep: Option<u8>,
    bulk_q: VecDeque<u8>,
    in_drain: Vec<u8>,
    pending_out: bool,
}

/// Snapshot of one USB FS controller. Campaign restore clones this value.
pub type UsbFsSnap = UsbFs;

impl UsbFs {
    pub fn new(base: u32, size: u32, irq: i32, packed: bool, connect_after_us: u64) -> Self {
        Self {
            base,
            size,
            irq,
            packed,
            pullup_required: packed,
            connect_after_us,
            now_us: 0,
            connected_at: None,
            ep: [0; EP_COUNT],
            cntr: CNTR_FRES | CNTR_PDWN,
            istr: 0,
            fnr: 0,
            daddr: 0,
            btable: 0,
            lpmcsr: 0,
            bcdr: 0,
            touched: false,
            pma: [0; PMA_BYTES],
            link: Link::Wait,
            steps: VecDeque::new(),
            current: None,
            ctrl: Ctrl::Idle,
            setup: [0; 8],
            in_data: Vec::new(),
            ready: false,
            saw_cdc: false,
            comm_if: 0,
            config_value: 1,
            ep0_mps: 64,
            out_ep: None,
            out_mps: 64,
            out_pipes: [(0, 0); OUT_PIPE_MAX],
            out_count: 0,
            want_out_ep: None,
            route_ep: None,
            route_mps: 64,
            mux: false,
            ep0_fuzz: false,
            fuzz_ctrl: false,
            ep0_out: [0; EP0_OUT_MAX],
            ep0_out_len: 0,
            in_ep: None,
            bulk_q: VecDeque::new(),
            in_drain: Vec::new(),
            pending_out: false,
        }
    }

    /// Optional OUT endpoint selection, mux demux, and EP0 class/vendor injection.
    /// Defaults keep the first Bulk/Interrupt OUT endpoint and ignore fuzz SETUP.
    pub fn configure(&mut self, out_ep: Option<u8>, mux: bool, ep0: bool) {
        self.want_out_ep = out_ep.filter(|ep| (1..EP_COUNT as u8).contains(ep));
        self.mux = mux;
        self.ep0_fuzz = ep0 || mux;
        self.select_out_pipe();
        if self.link == Link::Run {
            self.ready = self.out_ep.is_some() || self.ep0_fuzz;
        }
    }

    pub fn out_endpoints(&self) -> impl Iterator<Item = u8> + '_ {
        self.out_pipes[..self.out_count as usize]
            .iter()
            .map(|(ep, _)| *ep)
    }

    pub fn base(&self) -> u32 {
        self.base
    }

    /// Register window plus the adjacent PMA window.
    pub fn size(&self) -> u32 {
        self.size.saturating_add(USB_FS_WINDOW)
    }

    pub fn irq(&self) -> i32 {
        self.irq
    }

    pub fn ready(&self) -> bool {
        self.ready && (self.out_ep.is_some() || self.ep0_fuzz)
    }

    /// Firmware has written the connect registers. A mapped window alone is not enough.
    pub fn touched(&self) -> bool {
        self.touched
    }

    pub fn snapshot(&self) -> UsbFsSnap {
        self.clone()
    }

    pub fn restore(&mut self, snap: &UsbFsSnap) {
        *self = snap.clone();
    }

    pub fn push_out(&mut self, bytes: &[u8]) -> bool {
        if !self.ready {
            return false;
        }
        if self.mux {
            self.push_mux(bytes);
            return true;
        }
        if self.ep0_fuzz && self.out_ep.is_none() {
            self.push_ep0(bytes);
            return true;
        }
        if self.out_ep.is_none() {
            return false;
        }
        self.bulk_q.extend(bytes);
        self.poll(true);
        true
    }

    pub fn drain_in(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.in_drain)
    }

    pub fn idle_view(&self) -> (u32, bool) {
        let busy = self.pending_out || !self.bulk_q.is_empty() || self.ctrl != Ctrl::Idle;
        (self.in_drain.len() as u32, !busy)
    }

    pub fn tick(&mut self, us: u64) {
        self.tick_with_handler(us, false);
    }

    /// Advance simulated USB time while respecting whether the CPU is currently
    /// inside an interrupt handler. While in_handler is true, SETUP delivery
    /// waits for firmware to explicitly re-arm STAT_RX == VALID rather than
    /// preempting an in-progress control-transfer ISR while STAT_RX == NAK.
    pub fn tick_with_handler(&mut self, us: u64, in_handler: bool) {
        self.now_us = self.now_us.saturating_add(us);
        self.fnr = self.fnr.wrapping_add((us / 1000) as u16) & 0x7FF;
        self.poll(!in_handler);
    }

    pub fn advance_us(&mut self, us: u64) {
        self.now_us = self.now_us.saturating_add(us);
    }

    pub fn clock_live(&self) -> bool {
        !matches!(self.link, Link::Wait) || self.attached() || self.irq_asserted()
    }

    pub fn may_irq_within(&self, us: u64) -> bool {
        if self.irq_asserted() {
            return true;
        }
        if matches!(self.link, Link::Wait) {
            return self.attached()
                && self
                    .connected_at
                    .map(|since| self.now_us.saturating_add(us).saturating_sub(since) >= self.connect_after_us)
                    .unwrap_or(self.connect_after_us == 0);
        }
        true
    }

    /// Microseconds until the virtual host connects to this controller.
    pub fn connect_remaining_us(&self) -> Option<u64> {
        if !matches!(self.link, Link::Wait) || !self.attached() {
            return None;
        }
        let elapsed = self.connected_at.map(|t| self.now_us.saturating_sub(t)).unwrap_or(0);
        Some(self.connect_after_us.saturating_sub(elapsed))
    }

    pub fn debug_state(&self) -> String {
        format!("FS irq={} link={:?} ctrl={:?} current={:?} steps={:?} cntr={:#x} istr={:#x} daddr={:#x} bcdr={:#x} ep={:x?} now={} connected={:?} ready={}",
        self.irq,self.link,self.ctrl,self.current,self.steps,self.cntr,self.istr,self.daddr,self.bcdr,self.ep,self.now_us,self.connected_at,self.ready)
    }

    /// Time until the virtual host can generate its next interrupt.
    pub fn next_host_event_us(&self, in_handler: bool) -> Option<u64> {
        if let Some(us) = self.connect_remaining_us() {
            return Some(us);
        }
        if matches!(self.link, Link::Wait) || self.irq_asserted() {
            return None;
        }
        let mut next = self.clone();
        next.tick_with_handler(1, in_handler);
        next.irq_asserted().then_some(0)
    }

    pub fn irq_asserted(&self) -> bool {
        let mask = self.cntr;
        let istr = self.istr_view();
        (mask & CNTR_CTRM != 0 && istr & ISTR_CTR != 0)
            || (mask & CNTR_RESETM != 0 && istr & ISTR_RESET != 0)
            || (mask & (1 << 9) != 0 && istr & ISTR_SOF != 0)
            || (mask & (1 << 11) != 0 && istr & (1 << 11) != 0)
            || (mask & (1 << 12) != 0 && istr & (1 << 12) != 0)
            || (mask & (1 << 13) != 0 && istr & (1 << 13) != 0)
            || (mask & (1 << 14) != 0 && istr & (1 << 14) != 0)
            || (mask & (1 << 8) != 0 && istr & (1 << 8) != 0)
    }

    pub fn read(&mut self, offset: u32, size: u32) -> Option<u32> {
        if offset >= USB_FS_WINDOW {
            return self.pma_read(offset - USB_FS_WINDOW, size);
        }
        let word = aligned(offset, size, USB_FS_WINDOW)?;
        let full = self.read_reg(word);
        let value = extract(full, offset, size, word);
        self.poll(false);
        Some(value)
    }

    pub fn write(&mut self, offset: u32, size: u32, value: u32) -> bool {
        static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let trace = *TRACE.get_or_init(|| std::env::var_os("JIG_USB_TRACE").is_some());
        let before = if trace && offset < USB_FS_WINDOW {
            Some(self.debug_state())
        } else { None };
        let result = self.write_inner(offset, size, value);
        if let Some(before) = before {
            eprintln!("[usb-write] off={offset:#x} size={size} val={value:#x}\n  before {before}\n  after  {}", self.debug_state());
        }
        result
    }

    fn write_inner(&mut self, offset: u32, size: u32, value: u32) -> bool {
        if offset >= USB_FS_WINDOW {
            let ok = self.pma_write(offset - USB_FS_WINDOW, size, value);
            if ok {
                self.poll(false);
            }
            return ok;
        }
        let Some(word) = aligned(offset, size, USB_FS_WINDOW) else {
            return false;
        };
        if word == CNTR || word == BCDR {
            self.touched = true;
        }
        let old = u32::from(self.peek_reg(word));
        let merged = insert(old, offset, size, word, value);
        self.write_reg(word, merged);
        self.poll(false);
        true
    }

    fn attached(&self) -> bool {
        if self.cntr & (CNTR_FRES | CNTR_PDWN) != 0 {
            return false;
        }
        // Power-down and force-reset clear is the connect edge. Families with
        // an internal pull-up also set BCDR.DPPU; others signal readiness by
        // enabling the reset interrupt.
        let resetm = self.cntr & CNTR_RESETM != 0;
        let dppu = self.bcdr & BCDR_DPPU != 0;
        if self.pullup_required {
            dppu || resetm
        } else {
            resetm || dppu || self.cntr & CNTR_CTRM != 0
        }
    }

    fn poll(&mut self, allow_nak_setup: bool) {
        for _ in 0..24 {
            if !self.progress(allow_nak_setup) {
                break;
            }
        }
        self.refresh_ctr();
    }

    fn progress(&mut self, allow_nak_setup: bool) -> bool {
        match self.link {
            Link::Wait => {
                if !self.attached() {
                    self.connected_at = None;
                    return false;
                }
                let since = *self.connected_at.get_or_insert(self.now_us);
                if self.now_us.saturating_sub(since) < self.connect_after_us {
                    return false;
                }
                self.bus_reset();
                true
            }
            Link::Reset => {
                if self.istr & ISTR_RESET != 0 {
                    return false;
                }
                if self.daddr & DADDR_EF == 0 {
                    return false;
                }
                self.begin_enum();
                true
            }
            Link::Enum => self.enum_progress(allow_nak_setup),
            Link::Run => self.run_progress(),
        }
    }

    fn bus_reset(&mut self) {
        self.ep = [0; EP_COUNT];
        self.daddr = 0;
        self.istr |= ISTR_RESET;
        self.link = Link::Reset;
        self.ready = false;
        self.ep0_mps = 64;
        self.ctrl = Ctrl::Idle;
        self.current = None;
        self.steps.clear();
        self.fuzz_ctrl = false;
        self.ep0_out_len = 0;
        self.out_count = 0;
        self.out_ep = None;
        self.route_ep = None;
    }

    fn begin_enum(&mut self) {
        self.link = Link::Enum;
        self.ep0_mps = 64;
        self.steps.clear();
        self.steps.push_back(Step::DevDesc(64));
        self.steps.push_back(Step::SetAddr);
        self.steps.push_back(Step::CfgDesc(9));
        self.steps.push_back(Step::SetCfg);
        self.ctrl = Ctrl::Idle;
        self.current = None;
    }

    fn enum_progress(&mut self, allow_nak_setup: bool) -> bool {
        match self.ctrl {
            Ctrl::Idle => self.start_step(allow_nak_setup),
            Ctrl::Setup => self.deliver_setup(allow_nak_setup),
            Ctrl::DataIn { .. } => self.take_ep0_in(),
            Ctrl::DataOut { .. } => self.deliver_ep0_out(),
            Ctrl::StatusIn => self.take_ep0_in(),
            Ctrl::StatusOut => self.deliver_ep0_out(),
        }
    }

    fn run_progress(&mut self) -> bool {
        if self.ctrl != Ctrl::Idle {
            return match self.ctrl {
                Ctrl::Setup => self.deliver_setup(true),
                Ctrl::DataIn { .. } | Ctrl::StatusIn => self.take_ep0_in(),
                Ctrl::DataOut { .. } | Ctrl::StatusOut => self.deliver_ep0_out(),
                Ctrl::Idle => false,
            };
        }
        if self.take_data_in() {
            return true;
        }
        self.deliver_bulk_out()
    }

    fn start_step(&mut self, allow_nak_setup: bool) -> bool {
        let Some(step) = self.steps.pop_front() else {
            self.finish_enum();
            return true;
        };
        self.current = Some(step);
        self.setup = packet_for(step, self.config_value, self.comm_if);
        self.in_data.clear();
        self.ctrl = Ctrl::Setup;
        self.deliver_setup(allow_nak_setup)
    }

    fn deliver_setup(&mut self, allow_nak_setup: bool) -> bool {
        if (self.ep[0] & (EP_CTR_RX | EP_CTR_TX)) != 0 {
                return false;
        }
        let rx_ready = self.ep_rx_valid(0)
            || (allow_nak_setup
                && (self.ep[0] & EP_STAT_RX) != EP_RX_DIS);
        if !rx_ready {
            return false;
        }
        let setup = self.setup;
        if !self.write_rx(0, &setup) {
            return false;
        }
        self.ep[0] |= EP_SETUP | EP_CTR_RX;
        // A SETUP token NAKs both directions so a stale IN buffer cannot
        // complete before firmware services CTR_RX and reloads COUNT_TX.
        self.set_stat_rx(0, STAT_NAK);
        self.set_stat_tx(0, STAT_NAK);
        self.note_ctr(0, true);
        let len = u16::from_le_bytes([setup[6], setup[7]]);
        let dir_in = setup[0] & 0x80 != 0;
        self.ctrl = if len == 0 {
            Ctrl::StatusIn
        } else if dir_in {
            Ctrl::DataIn { left: len }
        } else {
            Ctrl::DataOut { left: len }
        };
        true
    }

    fn take_ep0_in(&mut self) -> bool {
        if self.ep[0] & EP_CTR_RX != 0 {
            return false;
        }
        if !self.ep_tx_valid(0) {
            return false;
        }
        let data = self.read_tx(0);
        self.ep[0] |= EP_CTR_TX;
        self.set_stat_tx(0, STAT_NAK);
        self.note_ctr(0, false);
        match self.ctrl {
            Ctrl::DataIn { left } => {
                self.in_data.extend_from_slice(&data);
                // The first device descriptor packet already reports the
                // control endpoint's packet size, which may be below 64.
                if matches!(self.current, Some(Step::DevDesc(_)))
                    && self.in_data.len() >= 8
                    && self.in_data[1] == 1
                    && matches!(self.in_data[7], 8 | 16 | 32 | 64)
                {
                    self.ep0_mps = usize::from(self.in_data[7]);
                }
                // A short packet, or enough bytes for the request, ends the
                // control IN stage. COUNT_TX is the packet length, not the
                // endpoint max packet size.
                if data.len() < self.ep0_mps || self.in_data.len() >= left as usize {
                    self.ctrl = Ctrl::StatusOut;
                }
                true
            }
            Ctrl::StatusIn => {
                self.finish_step();
                true
            }
            _ => true,
        }
    }

    fn deliver_ep0_out(&mut self) -> bool {
        if self.ep[0] & EP_CTR_TX != 0 || self.ep[0] & EP_CTR_RX != 0 {
            return false;
        }
        if !self.ep_rx_valid(0) {
            return false;
        }
        let mut payload = [0u8; EP0_OUT_MAX];
        let n = match self.ctrl {
            Ctrl::DataOut { left } => {
                if self.fuzz_ctrl {
                    let n = (self.ep0_out_len as usize).min(left as usize).min(EP0_OUT_MAX);
                    payload[..n].copy_from_slice(&self.ep0_out[..n]);
                    n
                } else if matches!(self.current, Some(Step::LineCoding)) {
                    payload[..4].copy_from_slice(&115_200u32.to_le_bytes());
                    payload[6] = 8;
                    7
                } else {
                    0
                }
            }
            Ctrl::StatusOut => 0,
            _ => return false,
        };
        if !self.write_rx(0, &payload[..n]) {
            return false;
        }
        self.ep[0] = (self.ep[0] | EP_CTR_RX) & !EP_SETUP;
        self.set_stat_rx(0, STAT_NAK);
        self.note_ctr(0, true);
        match self.ctrl {
            Ctrl::DataOut { .. } => {
                self.ctrl = Ctrl::StatusIn;
                true
            }
            Ctrl::StatusOut => {
                self.finish_step();
                true
            }
            _ => true,
        }
    }

    fn finish_step(&mut self) {
        let data = std::mem::take(&mut self.in_data);
        if self.fuzz_ctrl {
            if !data.is_empty() {
                self.in_drain.extend_from_slice(&data);
            }
            self.fuzz_ctrl = false;
            self.ep0_out_len = 0;
        } else if let Some(step) = self.current.take() {
            self.on_step_done(step, &data);
        }
        self.ctrl = Ctrl::Idle;
    }

    fn on_step_done(&mut self, step: Step, data: &[u8]) {
        match step {
            Step::DevDesc(_) => {
                if data.len() >= 8 && data[7] > 0 {
                    self.ep0_mps = usize::from(data[7]);
                }
            }
            Step::CfgDesc(len) => {
                let total = if data.len() >= 4 {
                    u16::from_le_bytes([data[2], data[3]])
                } else {
                    0
                };
                if len <= 9 && total > 9 {
                    self.steps.push_front(Step::CfgDesc(total));
                    // SET_CONFIGURATION was queued after the short request.
                    if !self.steps.iter().any(|item| matches!(item, Step::SetCfg)) {
                        self.steps.push_back(Step::SetCfg);
                    }
                } else {
                    self.absorb_config(data);
                    self.queue_class_steps();
                }
            }
            Step::SetAddr | Step::SetCfg | Step::LineCoding | Step::LineState => {}
        }
    }

    fn queue_class_steps(&mut self) {
        if self.saw_cdc
            && !self
                .steps
                .iter()
                .any(|step| matches!(step, Step::LineCoding | Step::LineState))
        {
            self.steps.push_back(Step::LineCoding);
            self.steps.push_back(Step::LineState);
        }
    }

    fn finish_enum(&mut self) {
        self.ready = self.out_ep.is_some() || self.ep0_fuzz;
        self.link = Link::Run;
    }

    fn absorb_config(&mut self, data: &[u8]) {
        if data.len() >= 6 && data[1] == 2 {
            self.config_value = data[5];
        }
        let mut index = 0usize;
        let mut bulk_out = None;
        let mut irq_out = None;
        let mut bulk_in = None;
        self.out_count = 0;
        while index + 1 < data.len() {
            let len = data[index] as usize;
            if len < 2 || index + len > data.len() {
                break;
            }
            let kind = data[index + 1];
            if kind == 4 && len >= 9 && data[index + 5] == CDC_CLASS {
                self.saw_cdc = true;
                self.comm_if = data[index + 2];
            } else if kind == 5 && len >= 7 {
                let addr = data[index + 2];
                let num = addr & 0x0F;
                let attr = data[index + 3] & 0x03;
                let mps = u16::from_le_bytes([data[index + 4], data[index + 5]]).max(1);
                if (1..EP_COUNT as u8).contains(&num) {
                    if addr & 0x80 != 0 {
                        if bulk_in.is_none() && attr == BULK {
                            bulk_in = Some(num);
                        }
                    } else if attr == BULK || attr == INTERRUPT {
                        if (self.out_count as usize) < OUT_PIPE_MAX
                            && !self.out_pipes[..self.out_count as usize]
                                .iter()
                                .any(|(ep, _)| *ep == num)
                        {
                            self.out_pipes[self.out_count as usize] = (num, mps);
                            self.out_count += 1;
                        }
                        if attr == BULK && bulk_out.is_none() {
                            bulk_out = Some((num, mps));
                        } else if attr == INTERRUPT && irq_out.is_none() {
                            irq_out = Some((num, mps));
                        }
                    }
                }
            }
            index += len;
        }
        if let Some((ep, mps)) = bulk_out.or(irq_out) {
            self.out_ep = Some(ep);
            self.out_mps = mps;
        } else {
            self.out_ep = None;
        }
        self.select_out_pipe();
        self.in_ep = bulk_in;
    }

    fn select_out_pipe(&mut self) {
        let Some(want) = self.want_out_ep else {
            return;
        };
        if let Some((_, mps)) = self.out_pipes[..self.out_count as usize]
            .iter()
            .copied()
            .find(|(ep, _)| *ep == want)
        {
            self.out_ep = Some(want);
            self.out_mps = mps;
        }
    }

    fn pipe_mps(&self, ep: u8) -> u16 {
        self.out_pipes[..self.out_count as usize]
            .iter()
            .find(|(num, _)| *num == ep)
            .map(|(_, mps)| *mps)
            .unwrap_or(self.out_mps)
            .max(1)
    }

    fn discovered_out(&self, ep: u8) -> bool {
        self.out_pipes[..self.out_count as usize]
            .iter()
            .any(|(num, _)| *num == ep)
    }

    fn map_mux_ep(&self, sel: u8) -> Option<u8> {
        if self.discovered_out(sel) {
            return Some(sel);
        }
        if self.out_count == 0 {
            return self.out_ep;
        }
        let index = (sel as usize) % (self.out_count as usize);
        Some(self.out_pipes[index].0)
    }

    fn push_mux(&mut self, bytes: &[u8]) {
        let Some((&sel, rest)) = bytes.split_first() else {
            return;
        };
        if sel == 0 {
            self.push_ep0(rest);
            return;
        }
        let Some(ep) = self.map_mux_ep(sel) else {
            return;
        };
        self.route_ep = Some(ep);
        self.route_mps = self.pipe_mps(ep);
        self.bulk_q.extend(rest);
        self.poll(true);
    }

    fn push_ep0(&mut self, bytes: &[u8]) {
        if !self.ep0_fuzz || bytes.len() < 8 || self.ctrl != Ctrl::Idle {
            return;
        }
        let mut setup = [0u8; 8];
        setup.copy_from_slice(&bytes[..8]);
        let kind = setup[0] & REQ_TYPE_MASK;
        if kind != REQ_TYPE_CLASS && kind != REQ_TYPE_VENDOR {
            return;
        }
        let len = u16::from_le_bytes([setup[6], setup[7]]);
        let dir_in = setup[0] & 0x80 != 0;
        self.setup = setup;
        self.ep0_out_len = 0;
        if !dir_in && len > 0 {
            let n = (len as usize)
                .min(bytes.len().saturating_sub(8))
                .min(EP0_OUT_MAX);
            self.ep0_out[..n].copy_from_slice(&bytes[8..8 + n]);
            self.ep0_out_len = n as u16;
        }
        self.fuzz_ctrl = true;
        self.current = None;
        self.in_data.clear();
        self.ctrl = Ctrl::Setup;
        self.poll(true);
    }

    fn take_data_in(&mut self) -> bool {
        let Some(ep) = self.in_ep else {
            return false;
        };
        let index = ep as usize;
        if index >= EP_COUNT || !self.ep_tx_valid(index) || self.ep[index] & EP_CTR_TX != 0 {
            return false;
        }
        let data = self.read_tx(index);
        self.in_drain.extend(data);
        self.ep[index] |= EP_CTR_TX;
        self.set_stat_tx(index, STAT_NAK);
        self.note_ctr(index, false);
        true
    }

    fn deliver_bulk_out(&mut self) -> bool {
        let Some(ep) = self.route_ep.or(self.out_ep) else {
            return false;
        };
        let index = ep as usize;
        if index >= EP_COUNT || self.bulk_q.is_empty() {
            self.pending_out = false;
            self.route_ep = None;
            return false;
        }
        if !self.ep_rx_valid(index) || self.ep[index] & EP_CTR_RX != 0 {
            self.pending_out = true;
            return false;
        }
        let mps = if self.route_ep.is_some() {
            self.route_mps
        } else {
            self.out_mps
        }
        .max(1) as usize;
        let n = self.bulk_q.len().min(mps).min(FS_MPS_MAX);
        let mut payload = [0u8; FS_MPS_MAX];
        for slot in payload.iter_mut().take(n) {
            *slot = self.bulk_q.pop_front().unwrap();
        }
        if !self.write_rx(index, &payload[..n]) {
            for byte in payload[..n].iter().rev() {
                self.bulk_q.push_front(*byte);
            }
            return false;
        }
        self.ep[index] |= EP_CTR_RX;
        self.set_stat_rx(index, STAT_NAK);
        self.note_ctr(index, true);
        self.pending_out = !self.bulk_q.is_empty();
        if !self.pending_out {
            self.route_ep = None;
        }
        true
    }

    fn note_ctr(&mut self, ep: usize, dir_out: bool) {
        self.istr |= ISTR_CTR;
        self.istr = (self.istr & !ISTR_EP_ID) | (ep as u16 & ISTR_EP_ID);
        if dir_out {
            self.istr |= ISTR_DIR;
        } else {
            self.istr &= !ISTR_DIR;
        }
    }

    fn pending_ctr(&self) -> Option<(usize, bool)> {
        // OUT completions are reported first when both directions are pending.
        for (index, reg) in self.ep.iter().enumerate() {
            if reg & EP_CTR_RX != 0 {
                return Some((index, true));
            }
        }
        for (index, reg) in self.ep.iter().enumerate() {
            if reg & EP_CTR_TX != 0 {
                return Some((index, false));
            }
        }
        None
    }

    fn apply_pending_ctr(istr: u16, pending: Option<(usize, bool)>) -> u16 {
        let mut value = istr;
        if let Some((ep, dir_out)) = pending {
            value |= ISTR_CTR;
            value = (value & !(ISTR_EP_ID | ISTR_DIR)) | (ep as u16 & ISTR_EP_ID);
            if dir_out {
                value |= ISTR_DIR;
            } else {
                value &= !ISTR_DIR;
            }
        } else {
            value &= !ISTR_CTR;
        }
        value
    }

    fn refresh_ctr(&mut self) {
        self.istr = Self::apply_pending_ctr(self.istr, self.pending_ctr());
    }

    fn istr_view(&self) -> u16 {
        Self::apply_pending_ctr(self.istr, self.pending_ctr())
    }

    fn read_reg(&mut self, word: u32) -> u32 {
        u32::from(self.peek_reg(word))
    }

    fn peek_reg(&self, word: u32) -> u16 {
        match word {
            0x00..=0x1C if word % 4 == 0 => self.ep[(word / 4) as usize],
            CNTR => self.cntr,
            ISTR => self.istr_view(),
            FNR => self.fnr,
            DADDR => self.daddr,
            BTABLE => self.btable,
            LPMCSR => self.lpmcsr,
            BCDR => self.bcdr,
            _ => 0,
        }
    }

    fn write_reg(&mut self, word: u32, value: u32) {
        let value = value as u16;
        match word {
            0x00..=0x1C if word % 4 == 0 => {
                let ep = (word / 4) as usize;
                self.ep[ep] = merge_ep(self.ep[ep], value);
            }
            CNTR => {
                let was_reset = self.cntr & CNTR_FRES != 0;
                self.cntr = value;
                if was_reset && value & CNTR_FRES == 0 && self.link != Link::Wait {
                    // Firmware leaving reset is observed by `attached`.
                }
                if value & (CNTR_FRES | CNTR_PDWN) != 0 {
                    self.link = Link::Wait;
                    self.connected_at = None;
                    self.ready = false;
                }
            }
            ISTR => {
                // rc_w0: a written 0 clears the bit, a written 1 leaves it.
                let clear = ISTR_RC_W0 & !value;
                self.istr &= !clear;
            }
            FNR => {}
            DADDR => self.daddr = value & (DADDR_EF | 0x7F),
            BTABLE => self.btable = value & 0xFFF8,
            LPMCSR => self.lpmcsr = value,
            BCDR => self.bcdr = value,
            _ => {}
        }
    }

    fn pma_read(&self, ahb: u32, size: u32) -> Option<u32> {
        if size != 1 && size != 2 && size != 4 {
            return None;
        }
        let mut value = 0u32;
        for i in 0..size {
            let byte = self.pma_cpu_byte(ahb + i)?;
            value |= u32::from(byte) << (8 * i);
        }
        Some(value)
    }

    fn pma_write(&mut self, ahb: u32, size: u32, value: u32) -> bool {
        if size != 1 && size != 2 && size != 4 {
            return false;
        }
        for i in 0..size {
            let byte = ((value >> (8 * i)) & 0xFF) as u8;
            if !self.set_pma_cpu_byte(ahb + i, byte) {
                return false;
            }
        }
        true
    }

    fn pma_cpu_byte(&self, ahb: u32) -> Option<u8> {
        match self.pma_index(ahb)? {
            None => Some(0),
            Some(index) => self.pma.get(index).copied(),
        }
    }

    fn set_pma_cpu_byte(&mut self, ahb: u32, byte: u8) -> bool {
        match self.pma_index(ahb) {
            Some(None) => true,
            Some(Some(index)) => {
                if let Some(slot) = self.pma.get_mut(index) {
                    *slot = byte;
                    true
                } else {
                    false
                }
            }
            None => false,
        }
    }

    /// `Some(None)` is an unused upper half of a strided 32-bit slot.
    fn pma_index(&self, ahb: u32) -> Option<Option<usize>> {
        if self.packed {
            if ahb as usize >= PMA_BYTES {
                return None;
            }
            Some(Some(ahb as usize))
        } else if ahb >= USB_FS_WINDOW {
            None
        } else if ahb & 2 != 0 {
            Some(None)
        } else {
            let index = ((ahb >> 2) * 2 + (ahb & 1)) as usize;
            if index >= STRIDED_PMA_BYTES {
                None
            } else {
                Some(Some(index))
            }
        }
    }

    fn bdt_offset(&self, ep: usize, field: u32) -> u16 {
        let stride = if self.packed { 8 } else { 8 };
        self.btable.wrapping_add((ep as u16).wrapping_mul(stride)).wrapping_add(field as u16 * 2)
    }

    fn pma_u16(&self, pma_off: u16) -> u16 {
        let i = pma_off as usize;
        if i + 1 >= PMA_BYTES {
            return 0;
        }
        u16::from_le_bytes([self.pma[i], self.pma[i + 1]])
    }

    fn set_pma_u16(&mut self, pma_off: u16, value: u16) {
        let i = pma_off as usize;
        if i + 1 >= PMA_BYTES {
            return;
        }
        let bytes = value.to_le_bytes();
        self.pma[i] = bytes[0];
        self.pma[i + 1] = bytes[1];
    }

    fn addr_tx(&self, ep: usize) -> u16 {
        self.pma_u16(self.bdt_offset(ep, 0))
    }
    fn count_tx(&self, ep: usize) -> u16 {
        self.pma_u16(self.bdt_offset(ep, 1)) & 0x3FF
    }
    fn addr_rx(&self, ep: usize) -> u16 {
        self.pma_u16(self.bdt_offset(ep, 2))
    }
    fn set_count_rx_len(&mut self, ep: usize, len: u16) {
        let off = self.bdt_offset(ep, 3);
        let keep = self.pma_u16(off) & !0x3FF;
        self.set_pma_u16(off, keep | (len & 0x3FF));
    }

    fn read_tx(&self, ep: usize) -> Vec<u8> {
        let addr = self.addr_tx(ep) as usize;
        let n = self.count_tx(ep) as usize;
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            if addr + i < PMA_BYTES {
                out.push(self.pma[addr + i]);
            }
        }
        out
    }

    fn write_rx(&mut self, ep: usize, data: &[u8]) -> bool {
        let addr = self.addr_rx(ep) as usize;
        if addr.saturating_add(data.len()) > PMA_BYTES {
            return false;
        }
        for (i, byte) in data.iter().enumerate() {
            self.pma[addr + i] = *byte;
        }
        self.set_count_rx_len(ep, data.len() as u16);
        true
    }

    fn ep_rx_valid(&self, ep: usize) -> bool {
        (self.ep[ep] & EP_STAT_RX) >> 12 == STAT_VALID
    }

    fn ep_tx_valid(&self, ep: usize) -> bool {
        (self.ep[ep] & EP_STAT_TX) >> 4 == STAT_VALID
    }

    fn set_stat_rx(&mut self, ep: usize, stat: u16) {
        self.ep[ep] = (self.ep[ep] & !EP_STAT_RX) | ((stat & 3) << 12);
    }

    fn set_stat_tx(&mut self, ep: usize, stat: u16) {
        self.ep[ep] = (self.ep[ep] & !EP_STAT_TX) | ((stat & 3) << 4);
    }
}

fn merge_ep(old: u16, written: u16) -> u16 {
    let mut next = old;
    next = (next & !EP_RW) | (written & EP_RW);
    // rc_w0: writing 0 clears CTR bits; writing 1 leaves them.
    next &= written | !EP_RC_W0;
    // toggle-on-1
    next ^= written & EP_TOGGLE;
    // SETUP is read-only
    (next & !EP_SETUP) | (old & EP_SETUP)
}

fn packet_for(step: Step, config_value: u8, comm_if: u8) -> [u8; 8] {
    use crate::usb_host::SetupPacket;
    match step {
        Step::DevDesc(len) => SetupPacket::get_device_descriptor(len),
        Step::SetAddr => SetupPacket::set_address(7),
        Step::CfgDesc(len) => SetupPacket::get_configuration_descriptor(len),
        Step::SetCfg => SetupPacket::set_configuration(config_value),
        Step::LineCoding => SetupPacket::set_line_coding(comm_if),
        Step::LineState => SetupPacket::set_control_line_state(comm_if, 0x0003),
    }
    .to_bytes()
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

    fn packed() -> UsbFs {
        UsbFs::new(USB_FS_BASE, USB_FS_WINDOW, 31, true, 0)
    }

    fn strided() -> UsbFs {
        UsbFs::new(USB_FS_BASE, USB_FS_WINDOW, 20, false, 0)
    }

    fn wr(usb: &mut UsbFs, off: u32, value: u32) {
        assert!(usb.write(off, 2, value));
    }

    fn rd(usb: &mut UsbFs, off: u32) -> u32 {
        usb.read(off, 2).unwrap()
    }

    fn pma_wr16(usb: &mut UsbFs, pma_off: u32, value: u16) {
        let ahb = if usb.packed { pma_off } else { pma_off * 2 };
        assert!(usb.write(USB_FS_WINDOW + ahb, 2, u32::from(value)));
    }

    fn pma_rd16(usb: &mut UsbFs, pma_off: u32) -> u16 {
        let ahb = if usb.packed { pma_off } else { pma_off * 2 };
        usb.read(USB_FS_WINDOW + ahb, 2).unwrap() as u16
    }

    fn pma_write_bytes(usb: &mut UsbFs, pma_off: u32, data: &[u8]) {
        for (i, byte) in data.iter().enumerate() {
            let off = pma_off + i as u32;
            let ahb = if usb.packed { off } else { (off & !1) * 2 + (off & 1) };
            assert!(usb.write(USB_FS_WINDOW + ahb, 1, u32::from(*byte)));
        }
    }

    fn pma_read_bytes(usb: &mut UsbFs, pma_off: u32, n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| {
                let off = pma_off + i as u32;
                let ahb = if usb.packed { off } else { (off & !1) * 2 + (off & 1) };
                usb.read(USB_FS_WINDOW + ahb, 1).unwrap() as u8
            })
            .collect()
    }

    fn set_stat_rx(usb: &mut UsbFs, ep: u32, want: u16) {
        let cur = (rd(usb, ep * 4) as u16 & EP_STAT_RX) >> 12;
        let toggle = cur ^ want;
        let mut value = rd(usb, ep * 4) as u16;
        value |= EP_CTR_RX | EP_CTR_TX;
        value &= !EP_TOGGLE;
        value |= toggle << 12;
        wr(usb, ep * 4, u32::from(value));
    }

    fn set_stat_tx(usb: &mut UsbFs, ep: u32, want: u16) {
        let cur = (rd(usb, ep * 4) as u16 & EP_STAT_TX) >> 4;
        let toggle = cur ^ want;
        let mut value = rd(usb, ep * 4) as u16;
        value |= EP_CTR_RX | EP_CTR_TX;
        value &= !EP_TOGGLE;
        value |= toggle << 4;
        wr(usb, ep * 4, u32::from(value));
    }

    fn clear_ctr_rx(usb: &mut UsbFs, ep: u32) {
        let mut value = rd(usb, ep * 4) as u16;
        value &= !EP_CTR_RX;
        value |= EP_CTR_TX;
        value &= !(EP_TOGGLE);
        wr(usb, ep * 4, u32::from(value));
    }

    fn clear_ctr_tx(usb: &mut UsbFs, ep: u32) {
        let mut value = rd(usb, ep * 4) as u16;
        value &= !EP_CTR_TX;
        value |= EP_CTR_RX;
        value &= !EP_TOGGLE;
        wr(usb, ep * 4, u32::from(value));
    }

    fn arm_ep0(usb: &mut UsbFs) {
        wr(usb, BTABLE, 0);
        pma_wr16(usb, 0, 0x40); // ADDR_TX
        pma_wr16(usb, 2, 0);
        pma_wr16(usb, 4, 0x80); // ADDR_RX
        pma_wr16(usb, 6, (1 << 10) | 64); // COUNT_RX, 64-byte block
        wr(usb, DADDR, u32::from(DADDR_EF));
        set_stat_rx(usb, 0, STAT_VALID);
        set_stat_tx(usb, 0, STAT_NAK);
    }

    fn attach(usb: &mut UsbFs) {
        wr(usb, CNTR, u32::from(CNTR_CTRM | CNTR_RESETM));
        if usb.packed {
            wr(usb, BCDR, u32::from(BCDR_DPPU));
        }
        usb.tick(0);
    }

    fn reply_in(usb: &mut UsbFs, data: &[u8]) {
        pma_write_bytes(usb, 0x40, data);
        pma_wr16(usb, 2, data.len() as u16);
        clear_ctr_rx(usb, 0);
        set_stat_tx(usb, 0, STAT_VALID);
        usb.tick(0);
        clear_ctr_tx(usb, 0);
        set_stat_rx(usb, 0, STAT_VALID);
        usb.tick(0);
    }

    fn ack_out(usb: &mut UsbFs) {
        clear_ctr_rx(usb, 0);
        set_stat_tx(usb, 0, STAT_VALID);
        pma_wr16(usb, 2, 0);
        usb.tick(0);
        clear_ctr_tx(usb, 0);
        set_stat_rx(usb, 0, STAT_VALID);
        usb.tick(0);
    }

    fn device_desc() -> Vec<u8> {
        let mut d = vec![0u8; 18];
        d[0] = 18;
        d[1] = 1;
        d[2] = 0x00;
        d[3] = 0x02;
        d[7] = 64;
        d
    }

    fn config_desc(cdc: bool) -> Vec<u8> {
        if cdc {
            let mut d = vec![
                9, 2, 9 + 9 + 9 + 7 + 7, 0, 2, 1, 0, 0x80, 50, // config
                9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0, // comm
                9, 4, 1, 0, 2, 0x0A, 0, 0, 0, // data
                7, 5, 0x81, 0x02, 64, 0, 0, // bulk in
                7, 5, 0x01, 0x02, 64, 0, 0, // bulk out
            ];
            let total = d.len() as u16;
            d[2] = total as u8;
            d[3] = (total >> 8) as u8;
            d
        } else {
            let mut d = vec![
                9, 2, 9 + 9 + 7, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 0xFF, 0, 0, 0, 7, 5, 0x02,
                0x02, 64, 0, 0,
            ];
            let total = d.len() as u16;
            d[2] = total as u8;
            d[3] = (total >> 8) as u8;
            d
        }
    }

    fn handle_setup(usb: &mut UsbFs, cdc: bool) {
        let setup = pma_read_bytes(usb, 0x80, 8);
        let req = setup[1];
        let length = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        match req {
            GET_DESCRIPTOR => {
                let data = if setup[3] == 1 {
                    device_desc()
                } else {
                    config_desc(cdc)
                };
                let n = data.len().min(length);
                reply_in(usb, &data[..n]);
            }
            SET_ADDRESS | SET_CONFIGURATION | SET_CONTROL_LINE => ack_out(usb),
            SET_LINE_CODING => {
                clear_ctr_rx(usb, 0);
                set_stat_rx(usb, 0, STAT_VALID);
                usb.tick(0);
                ack_out(usb);
            }
            _ => ack_out(usb),
        }
    }

    fn enumerate(usb: &mut UsbFs, cdc: bool) {
        attach(usb);
        assert_ne!(rd(usb, ISTR) & u32::from(ISTR_RESET), 0);
        wr(usb, ISTR, 0);
        arm_ep0(usb);
        usb.tick(0);
        for _ in 0..16 {
            if usb.ready() {
                break;
            }
            if rd(usb, ISTR) & u32::from(ISTR_CTR) != 0 {
                handle_setup(usb, cdc);
            } else {
                usb.tick(1);
            }
        }
        assert!(usb.ready(), "enumeration did not complete");
    }

    fn wr16(usb: &mut UsbFs, off: u32, value: u32) {
        assert!(usb.write(off, 2, value));
    }

    #[test]
    fn packed_halfword_init_enumerates_and_upper_pma_holds_a_buffer() {
        let mut usb = packed();
        wr16(&mut usb, CNTR, u32::from(CNTR_FRES));
        wr16(&mut usb, CNTR, 0);
        wr16(&mut usb, ISTR, 0);
        wr16(&mut usb, BTABLE, 0);
        wr16(&mut usb, CNTR, 0xBF80);
        wr16(&mut usb, BCDR, 0x8000);
        usb.tick(0);
        assert_ne!(rd(&mut usb, ISTR) as u16 & ISTR_RESET, 0);
        assert!(usb.irq_asserted());
        assert_eq!(usb.irq(), 31);
        wr16(&mut usb, ISTR, 0);
        arm_ep0(&mut usb);
        usb.tick(0);
        for _ in 0..16 {
            if usb.ready() {
                break;
            }
            if rd(&mut usb, ISTR) & u32::from(ISTR_CTR) != 0 {
                handle_setup(&mut usb, false);
            } else {
                usb.tick(1);
            }
        }
        assert!(usb.ready(), "halfword init did not finish enumeration");
        pma_write_bytes(&mut usb, 0x3C0, &[0xA5, 0x5A, 0x11, 0x22]);
        assert_eq!(pma_read_bytes(&mut usb, 0x3C0, 4), vec![0xA5, 0x5A, 0x11, 0x22]);
    }

    #[test]
    fn packed_and_strided_pma_round_trip_bdt_fields() {
        for mut usb in [packed(), strided()] {
            pma_wr16(&mut usb, 0, 0x40);
            pma_wr16(&mut usb, 2, 0x12);
            pma_wr16(&mut usb, 4, 0x80);
            pma_wr16(&mut usb, 6, 0x20);
            assert_eq!(pma_rd16(&mut usb, 0), 0x40);
            assert_eq!(pma_rd16(&mut usb, 2), 0x12);
            assert_eq!(pma_rd16(&mut usb, 4), 0x80);
            assert_eq!(pma_rd16(&mut usb, 6), 0x20);
            pma_write_bytes(&mut usb, 0x40, &[1, 2, 3, 4]);
            assert_eq!(pma_read_bytes(&mut usb, 0x40, 4), vec![1, 2, 3, 4]);
            if !usb.packed {
                assert_eq!(usb.read(USB_FS_WINDOW + 2, 1), Some(0), "unused half reads as 0");
                assert_eq!(usb.read(USB_FS_WINDOW, 4), Some(0x40));
            }
        }
    }

    #[test]
    fn epnr_toggle_and_rc_w0_match_the_device_contract() {
        let mut usb = packed();
        wr(&mut usb, 0, 0);
        // STAT_RX DISABLED -> VALID toggles both bits.
        wr(&mut usb, 0, u32::from(EP_CTR_RX | EP_CTR_TX | EP_STAT_RX));
        assert_eq!((rd(&mut usb, 0) as u16 & EP_STAT_RX) >> 12, STAT_VALID);
        // CTR_RX stays set when software writes 1.
        usb.ep[0] |= EP_CTR_RX;
        wr(&mut usb, 0, u32::from(EP_CTR_RX | EP_CTR_TX));
        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
        // Writing 0 clears CTR_RX.
        wr(&mut usb, 0, u32::from(EP_CTR_TX));
        assert_eq!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
        usb.ep[0] |= EP_SETUP;
        wr(&mut usb, 0, u32::from(EP_CTR_RX | EP_CTR_TX | EP_SETUP));
        assert_ne!(rd(&mut usb, 0) as u16 & EP_SETUP, 0, "SETUP is read-only");
        wr(&mut usb, 0, u32::from(EP_CTR_RX | EP_CTR_TX | 0x5));
        assert_eq!(rd(&mut usb, 0) as u16 & EP_EA, 0x5);
    }

    #[test]
    fn istr_status_bits_clear_only_when_written_zero() {
        let mut usb = packed();
        usb.istr = ISTR_RESET | ISTR_SOF;
        wr(&mut usb, ISTR, u32::from(ISTR_RESET | ISTR_SOF));
        assert_eq!(rd(&mut usb, ISTR) as u16 & (ISTR_RESET | ISTR_SOF), ISTR_RESET | ISTR_SOF);
        wr(&mut usb, ISTR, u32::from(ISTR_SOF));
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_RESET, 0);
        assert_ne!(rd(&mut usb, ISTR) as u16 & ISTR_SOF, 0);
    }

    #[test]
    fn hal_connect_sequence_raises_reset_and_the_configured_irq() {
        let mut usb = packed();
        assert!(usb.write(CNTR, 4, u32::from(CNTR_CTRM | CNTR_RESETM)));
        assert!(usb.write(BCDR, 4, u32::from(BCDR_DPPU)));
        usb.tick(0);
        assert_ne!(usb.read(ISTR, 4).unwrap() as u16 & ISTR_RESET, 0);
        assert!(usb.irq_asserted());
        assert_eq!(usb.irq(), 31);
    }

    #[test]
    fn set_address_status_in_holds_next_setup_until_ctr_tx_clears() {
        let mut usb = packed();
        attach(&mut usb);
        wr(&mut usb, ISTR, 0);
        arm_ep0(&mut usb);
        usb.tick(0);

        let first = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(first[1], GET_DESCRIPTOR);
        handle_setup(&mut usb, false);
        // Status OUT of the device-descriptor transfer is still pending.
        clear_ctr_rx(&mut usb, 0);
        set_stat_rx(&mut usb, 0, STAT_VALID);
        usb.tick(0);

        let set_addr = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(set_addr[1], SET_ADDRESS);
        clear_ctr_rx(&mut usb, 0);
        set_stat_tx(&mut usb, 0, STAT_VALID);
        pma_wr16(&mut usb, 2, 0);
        usb.tick(0);

        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_TX, 0);
        let istr = rd(&mut usb, ISTR) as u16;
        assert_ne!(istr & ISTR_CTR, 0);
        assert_eq!(istr & ISTR_DIR, 0, "pending Status IN must report DIR=0");
        assert_eq!(rd(&mut usb, DADDR) as u16 & 0x7F, 0);

        usb.tick(0);
        usb.tick(1);
        assert_eq!(
            rd(&mut usb, 0) as u16 & EP_CTR_RX,
            0,
            "next SETUP must wait until firmware clears CTR_TX"
        );
        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_TX, 0);
        assert_eq!(pma_read_bytes(&mut usb, 0x80, 8)[1], SET_ADDRESS);
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_DIR, 0);

        // Firmware applies the address only after observing the IN completion.
        wr(&mut usb, DADDR, u32::from(DADDR_EF | 7));
        clear_ctr_tx(&mut usb, 0);
        set_stat_rx(&mut usb, 0, STAT_VALID);
        usb.tick(0);

        assert_eq!(rd(&mut usb, DADDR) as u16 & 0x7F, 7);
        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
        let next = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(next[1], GET_DESCRIPTOR);
        assert_eq!(next[3], 2);
        assert_ne!(rd(&mut usb, ISTR) as u16 & ISTR_DIR, 0);
    }

    #[test]
    fn setup_is_accepted_when_ep0_rx_is_nak_after_set_address() {
        let mut usb = packed();
        attach(&mut usb);
        wr(&mut usb, ISTR, 0);
        arm_ep0(&mut usb);
        usb.tick(0);

        let first = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(first[1], GET_DESCRIPTOR);
        handle_setup(&mut usb, false);
        clear_ctr_rx(&mut usb, 0);
        set_stat_rx(&mut usb, 0, STAT_VALID);
        usb.tick(0);

        let set_addr = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(set_addr[1], SET_ADDRESS);
        clear_ctr_rx(&mut usb, 0);
        set_stat_tx(&mut usb, 0, STAT_VALID);
        pma_wr16(&mut usb, 2, 0);
        usb.tick(0);

        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_TX, 0);
        usb.tick(0);
        assert_eq!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);

        wr(&mut usb, DADDR, 0x87);
        // Program STALL/NAK while CTR_TX is still set so the next SETUP cannot
        // land until firmware clears the IN completion.
        let cur = usb.ep[0];
        let cur_rx = (cur & EP_STAT_RX) >> 12;
        let cur_tx = (cur & EP_STAT_TX) >> 4;
        let mut value = (cur | EP_CTR_RX | EP_CTR_TX) & !EP_TOGGLE;
        value |= (cur_rx ^ STAT_NAK) << 12;
        value |= (cur_tx ^ 1) << 4; // STAT_TX = STALL
        wr(&mut usb, 0, u32::from(value));
        clear_ctr_tx(&mut usb, 0);
        usb.tick(0);
        usb.tick(1);

        assert_eq!(rd(&mut usb, DADDR) as u16, 0x87);
        assert_eq!((rd(&mut usb, 0) as u16 & EP_STAT_TX) >> 4, STAT_NAK);
        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
        let next = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(next[1], GET_DESCRIPTOR);
        assert_eq!(next[3], 2);
    }

    #[test]
    fn setup_naks_stale_ep0_tx_until_firmware_reloads_count() {
        for stale_count in [0u16, 9] {
            let mut usb = packed();
            attach(&mut usb);
            wr(&mut usb, ISTR, 0);
            arm_ep0(&mut usb);
            usb.tick(0);

            let first = pma_read_bytes(&mut usb, 0x80, 8);
            assert_eq!(first[1], GET_DESCRIPTOR);
            handle_setup(&mut usb, false);
            clear_ctr_rx(&mut usb, 0);
            set_stat_rx(&mut usb, 0, STAT_VALID);
            usb.tick(0);

            let set_addr = pma_read_bytes(&mut usb, 0x80, 8);
            assert_eq!(set_addr[1], SET_ADDRESS);
            clear_ctr_rx(&mut usb, 0);
            set_stat_tx(&mut usb, 0, STAT_VALID);
            pma_wr16(&mut usb, 2, 0);
            usb.tick(0);
            wr(&mut usb, DADDR, 0x87);
            pma_wr16(&mut usb, 2, stale_count);
            set_stat_tx(&mut usb, 0, STAT_VALID);
            clear_ctr_tx(&mut usb, 0);
            set_stat_rx(&mut usb, 0, STAT_NAK);
            usb.tick(0);
            usb.tick(1);

            let cfg = pma_read_bytes(&mut usb, 0x80, 8);
            assert_eq!(cfg[1], GET_DESCRIPTOR);
            assert_eq!(cfg[3], 2);
            assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
            assert_eq!((rd(&mut usb, 0) as u16 & EP_STAT_TX) >> 4, STAT_NAK);
            usb.tick(0);
            assert_eq!(
                rd(&mut usb, 0) as u16 & EP_CTR_TX,
                0,
                "stale IN must wait while CTR_RX is set"
            );

            clear_ctr_rx(&mut usb, 0);
            usb.tick(0);
            assert_eq!(
                rd(&mut usb, 0) as u16 & EP_CTR_TX,
                0,
                "stale IN must wait until firmware reloads COUNT_TX"
            );

            let desc = config_desc(false);
            let n = desc.len().min(9);
            pma_write_bytes(&mut usb, 0x40, &desc[..n]);
            pma_wr16(&mut usb, 2, n as u16);
            set_stat_tx(&mut usb, 0, STAT_VALID);
            usb.tick(0);
            assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_TX, 0);
        }
    }

    fn config_desc_in_only() -> Vec<u8> {
        let mut d = vec![
            9, 2, 9 + 9 + 7, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 1, 0xFF, 0, 0, 0, 7, 5, 0x81, 0x02,
            64, 0, 0,
        ];
        let total = d.len() as u16;
        d[2] = total as u8;
        d[3] = (total >> 8) as u8;
        d
    }

    #[test]
    fn finish_enum_stays_unready_without_a_bulk_out_endpoint() {
        let mut usb = packed();
        attach(&mut usb);
        wr(&mut usb, ISTR, 0);
        arm_ep0(&mut usb);
        usb.tick(0);
        for _ in 0..16 {
            if usb.link == Link::Run {
                break;
            }
            if rd(&mut usb, ISTR) & u32::from(ISTR_CTR) != 0 {
                let setup = pma_read_bytes(&mut usb, 0x80, 8);
                match setup[1] {
                    GET_DESCRIPTOR => {
                        let data = if setup[3] == 1 {
                            device_desc()
                        } else {
                            config_desc_in_only()
                        };
                        let length = u16::from_le_bytes([setup[6], setup[7]]) as usize;
                        let n = data.len().min(length);
                        reply_in(&mut usb, &data[..n]);
                    }
                    _ => ack_out(&mut usb),
                }
            } else {
                usb.tick(1);
            }
        }
        assert_eq!(usb.link, Link::Run);
        assert!(usb.out_ep.is_none());
        assert!(!usb.ready());
        assert!(!usb.push_out(b"x"));
    }

    fn device_desc_mps(mps: u8) -> Vec<u8> {
        let mut d = device_desc();
        d[7] = mps;
        d
    }

    fn config_desc_long() -> Vec<u8> {
        let mut d = vec![
            9, 2, 0, 0, 1, 1, 0, 0x80, 50, // config, length patched below
            9, 4, 0, 0, 2, 0xFF, 0, 0, 0, // interface with two endpoints
            7, 5, 0x81, 0x02, 64, 0, 0, // bulk in
            7, 5, 0x02, 0x02, 64, 0, 0, // bulk out
            9, 4, 1, 0, 0, 0xFF, 0, 0, 0, // extra interface so total > 32
        ];
        let total = d.len() as u16;
        d[2] = total as u8;
        d[3] = (total >> 8) as u8;
        d
    }

    fn reply_in_mps(usb: &mut UsbFs, data: &[u8], mps: usize) {
        let mut offset = 0usize;
        loop {
            let end = (offset + mps).min(data.len());
            let chunk = &data[offset..end];
            pma_write_bytes(usb, 0x40, chunk);
            pma_wr16(usb, 2, chunk.len() as u16);
            clear_ctr_rx(usb, 0);
            set_stat_tx(usb, 0, STAT_VALID);
            usb.tick(0);
            clear_ctr_tx(usb, 0);
            offset = end;
            if chunk.len() < mps || offset >= data.len() {
                set_stat_rx(usb, 0, STAT_VALID);
                usb.tick(0);
                clear_ctr_rx(usb, 0);
                set_stat_rx(usb, 0, STAT_VALID);
                usb.tick(0);
                break;
            }
        }
    }

    fn advance_to_cfg_short(usb: &mut UsbFs, mps: u8) {
        attach(usb);
        wr(usb, ISTR, 0);
        arm_ep0(usb);
        usb.tick(0);
        let first = pma_read_bytes(usb, 0x80, 8);
        assert_eq!(first[1], GET_DESCRIPTOR);
        reply_in_mps(usb, &device_desc_mps(mps), usize::from(mps));
        let set_addr = pma_read_bytes(usb, 0x80, 8);
        assert_eq!(set_addr[1], SET_ADDRESS);
        ack_out(usb);
        let cfg = pma_read_bytes(usb, 0x80, 8);
        assert_eq!(cfg[1], GET_DESCRIPTOR);
        assert_eq!(cfg[3], 2);
        assert_eq!(u16::from_le_bytes([cfg[6], cfg[7]]), 9);
    }

    #[test]
    fn ep0_mps_32_collects_a_multi_packet_configuration_descriptor() {
        let mut usb = packed();
        advance_to_cfg_short(&mut usb, 32);
        let cfg = config_desc_long();
        assert!(cfg.len() > 32);
        reply_in_mps(&mut usb, &cfg[..9], 32);
        let full = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(full[1], GET_DESCRIPTOR);
        assert_eq!(u16::from_le_bytes([full[6], full[7]]), cfg.len() as u16);
        reply_in_mps(&mut usb, &cfg, 32);
        ack_out(&mut usb);
        assert_eq!(usb.out_ep, Some(2));
        assert!(usb.ready());
    }

    fn finish_in_data_until_status_out(usb: &mut UsbFs, data: &[u8]) {
        pma_write_bytes(usb, 0x40, data);
        pma_wr16(usb, 2, data.len() as u16);
        clear_ctr_rx(usb, 0);
        set_stat_tx(usb, 0, STAT_VALID);
        usb.tick(0);
        clear_ctr_tx(usb, 0);
        set_stat_rx(usb, 0, STAT_VALID);
        usb.tick(0);
    }

    #[test]
    fn status_out_rearm_keeps_count_rx_when_setup_waits_for_valid() {
        let mut usb = packed();
        advance_to_cfg_short(&mut usb, 64);
        let cfg = config_desc(false);
        finish_in_data_until_status_out(&mut usb, &cfg[..9]);
        assert_ne!(usb.ep[0] & EP_CTR_RX, 0);
        clear_ctr_rx(&mut usb, 0);
        assert_eq!((usb.ep[0] & EP_STAT_RX) >> 12, STAT_NAK);
        pma_wr16(&mut usb, 6, 0x8400);
        assert_eq!(pma_rd16(&mut usb, 6), 0x8400);
        set_stat_rx(&mut usb, 0, STAT_VALID);
        usb.tick(0);

        assert_eq!(pma_rd16(&mut usb, 6) & 0x3FF, 8);
        let next = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(next[1], GET_DESCRIPTOR);
        assert_eq!(next[3], 2);
        assert_eq!(u16::from_le_bytes([next[6], next[7]]), cfg.len() as u16);
    }

    #[test]
    fn tick_delivers_setup_while_stat_rx_stays_nak() {
        let mut usb = packed();
        advance_to_cfg_short(&mut usb, 64);
        let cfg = config_desc(false);
        finish_in_data_until_status_out(&mut usb, &cfg[..9]);
        clear_ctr_rx(&mut usb, 0);
        assert_eq!((usb.ep[0] & EP_STAT_RX) >> 12, STAT_NAK);
        usb.tick(0);
        usb.tick(1);

        assert_ne!(usb.ep[0] & EP_CTR_RX, 0);
        let next = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(next[1], GET_DESCRIPTOR);
        assert_eq!(u16::from_le_bytes([next[6], next[7]]), cfg.len() as u16);
    }

    #[test]
    fn cdc_and_vendor_bulk_enumeration_then_out_payload() {
        for packed_layout in [true, false] {
            for cdc in [true, false] {
                let mut usb = if packed_layout { packed() } else { strided() };
                enumerate(&mut usb, cdc);
                let out = usb.out_ep.expect("OUT endpoint");
                assert_eq!(out, if cdc { 1 } else { 2 });
                wr(&mut usb, BTABLE, 0);
                let bdt = u32::from(out) * 8;
                pma_wr16(&mut usb, bdt + 4, 0xC0);
                pma_wr16(&mut usb, bdt + 6, (1 << 10) | 64);
                set_stat_rx(&mut usb, u32::from(out), STAT_VALID);
                assert!(usb.push_out(b"fuzz"));
                usb.tick(0);
                assert_ne!(rd(&mut usb, u32::from(out) * 4) as u16 & EP_CTR_RX, 0);
                assert_eq!(pma_rd16(&mut usb, bdt + 6) & 0x3FF, 4);
                assert_eq!(pma_read_bytes(&mut usb, 0xC0, 4), b"fuzz");
                assert_ne!(rd(&mut usb, ISTR) as u16 & ISTR_CTR, 0);
                assert_ne!(rd(&mut usb, ISTR) as u16 & ISTR_DIR, 0);
                assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_EP_ID, u16::from(out));
                assert!(usb.irq_asserted());
            }
        }
    }

    fn composite_config_desc() -> Vec<u8> {
        let mut d = vec![
            9, 2, 0, 0, 2, 1, 0, 0x80, 50, // config
            9, 4, 0, 0, 2, 0xFF, 0, 0, 0, // interface 0
            7, 5, 0x81, 0x02, 64, 0, 0, // bulk in 1
            7, 5, 0x01, 0x02, 64, 0, 0, // bulk out 1
            9, 4, 1, 0, 2, 0xFF, 0, 0, 0, // interface 1
            7, 5, 0x02, 0x02, 32, 0, 0, // bulk out 2
            7, 5, 0x03, 0x03, 16, 0, 0, // interrupt out 3
        ];
        let total = d.len() as u16;
        d[2] = total as u8;
        d[3] = (total >> 8) as u8;
        d
    }

    fn enumerate_desc(usb: &mut UsbFs, cfg: &[u8]) {
        attach(usb);
        wr(usb, ISTR, 0);
        arm_ep0(usb);
        usb.tick(0);
        for _ in 0..24 {
            if usb.link == Link::Run {
                break;
            }
            if rd(usb, ISTR) & u32::from(ISTR_CTR) != 0 {
                let setup = pma_read_bytes(usb, 0x80, 8);
                match setup[1] {
                    GET_DESCRIPTOR => {
                        let data = if setup[3] == 1 {
                            device_desc()
                        } else {
                            cfg.to_vec()
                        };
                        let length = u16::from_le_bytes([setup[6], setup[7]]) as usize;
                        let n = data.len().min(length);
                        reply_in(usb, &data[..n]);
                    }
                    _ => ack_out(usb),
                }
            } else {
                usb.tick(1);
            }
        }
        assert_eq!(usb.link, Link::Run);
    }

    fn arm_out(usb: &mut UsbFs, ep: u8, addr: u16, mps: u16) {
        wr(usb, BTABLE, 0);
        let bdt = u32::from(ep) * 8;
        pma_wr16(usb, bdt + 4, addr);
        pma_wr16(usb, bdt + 6, (1 << 10) | mps);
        set_stat_rx(usb, u32::from(ep), STAT_VALID);
    }

    fn handle_class_setup(usb: &mut UsbFs) -> Vec<u8> {
        let setup = pma_read_bytes(usb, 0x80, 8);
        let length = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        let dir_in = setup[0] & 0x80 != 0;
        if length == 0 {
            ack_out(usb);
            return setup;
        }
        if dir_in {
            let reply = vec![0xA5; length.min(8)];
            reply_in(usb, &reply);
            return setup;
        }
        clear_ctr_rx(usb, 0);
        set_stat_rx(usb, 0, STAT_VALID);
        usb.tick(0);
        let data = pma_read_bytes(usb, 0x80, length.min(64));
        ack_out(usb);
        let mut out = setup;
        out.extend(data);
        out
    }

    #[test]
    fn default_usb_cdc_path_keeps_the_first_bulk_out_endpoint() {
        let mut usb = packed();
        enumerate_desc(&mut usb, &composite_config_desc());
        assert!(usb.ready());
        assert_eq!(usb.out_ep, Some(1));
        let found: Vec<u8> = usb.out_endpoints().collect();
        assert_eq!(found, vec![1, 2, 3]);
        arm_out(&mut usb, 1, 0xC0, 64);
        assert!(usb.push_out(b"cdc"));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0xC0, 3), b"cdc");
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_EP_ID, 1);
    }

    #[test]
    fn configured_out_ep_and_mux_reach_every_bulk_and_interrupt_out() {
        let mut usb = packed();
        usb.configure(Some(2), false, false);
        enumerate_desc(&mut usb, &composite_config_desc());
        assert_eq!(usb.out_ep, Some(2));
        arm_out(&mut usb, 2, 0xE0, 32);
        assert!(usb.push_out(b"ep2"));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0xE0, 3), b"ep2");
        clear_ctr_rx(&mut usb, 2);

        usb.configure(None, true, true);
        arm_out(&mut usb, 1, 0xC0, 64);
        arm_out(&mut usb, 3, 0x100, 16);
        let mut mux_ep1 = vec![1u8];
        mux_ep1.extend_from_slice(b"one");
        assert!(usb.push_out(&mux_ep1));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0xC0, 3), b"one");
        clear_ctr_rx(&mut usb, 1);

        let mut mux_ep3 = vec![3u8];
        mux_ep3.extend_from_slice(b"irq");
        assert!(usb.push_out(&mux_ep3));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0x100, 3), b"irq");
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_EP_ID, 3);
    }

    #[test]
    fn mux_ep0_injects_class_and_vendor_setup_with_optional_data_out() {
        let mut usb = packed();
        usb.configure(None, true, true);
        enumerate_desc(&mut usb, &composite_config_desc());
        assert!(usb.ready());
        set_stat_rx(&mut usb, 0, STAT_VALID);

        // Class host-to-device SET with a 4-byte DATA OUT stage.
        let mut class_out = vec![0u8];
        class_out.extend_from_slice(&[0x21, 0x09, 0x00, 0x02, 0x00, 0x00, 0x04, 0x00]);
        class_out.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        assert!(usb.push_out(&class_out));
        usb.tick(0);
        assert_ne!(rd(&mut usb, 0) as u16 & EP_CTR_RX, 0);
        assert_ne!(rd(&mut usb, 0) as u16 & EP_SETUP, 0);
        let seen = handle_class_setup(&mut usb);
        assert_eq!(&seen[..8], &[0x21, 0x09, 0x00, 0x02, 0x00, 0x00, 0x04, 0x00]);
        assert_eq!(&seen[8..], &[0x11, 0x22, 0x33, 0x44]);

        set_stat_rx(&mut usb, 0, STAT_VALID);
        // Vendor device-to-host GET with a DATA IN stage.
        let mut vendor_in = vec![0u8];
        vendor_in.extend_from_slice(&[0xC0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00]);
        assert!(usb.push_out(&vendor_in));
        usb.tick(0);
        let setup = pma_read_bytes(&mut usb, 0x80, 8);
        assert_eq!(setup, vec![0xC0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00]);
        handle_class_setup(&mut usb);
        assert_eq!(usb.drain_in(), vec![0xA5, 0xA5]);

        // Standard requests stay on the enumeration path and do not abort.
        set_stat_rx(&mut usb, 0, STAT_VALID);
        let mut standard = vec![0u8];
        standard.extend_from_slice(&[0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]);
        assert!(usb.push_out(&standard));
        assert_eq!(usb.ctrl, Ctrl::Idle);
    }

    fn composite_eps_1_2_4() -> Vec<u8> {
        let mut d = vec![
            9, 2, 0, 0, 3, 1, 0, 0x80, 50, // config
            9, 4, 0, 0, 1, 0xFF, 0, 0, 0, // interface 0
            7, 5, 0x01, 0x02, 64, 0, 0, // bulk out 1
            9, 4, 1, 0, 1, 0xFF, 0, 0, 0, // interface 1
            7, 5, 0x02, 0x02, 64, 0, 0, // bulk out 2
            9, 4, 2, 0, 1, 0xFF, 0, 0, 0, // interface 2
            7, 5, 0x04, 0x02, 64, 0, 0, // bulk out 4
        ];
        let total = d.len() as u16;
        d[2] = total as u8;
        d[3] = (total >> 8) as u8;
        d
    }

    #[test]
    fn mux_and_ep0_drop_short_unknown_and_unready_inputs_without_failing() {
        let mut usb = packed();
        usb.configure(None, true, true);
        enumerate_desc(&mut usb, &composite_eps_1_2_4());
        assert!(usb.ready());

        assert!(usb.push_out(&[]));
        assert!(usb.push_out(&[0x00]));
        assert!(usb.push_out(&[0x00, 0x01, 0x02]));
        assert!(usb.push_out(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a]));
        assert!(usb.push_out(&[0xFF]));
        assert!(usb.push_out(&[0x05, 0xAA]));
        // Endpoint 2 is discovered but STAT_RX is still NAK.
        assert!(usb.push_out(&[0x02, b'z']));
        usb.tick(0);
        assert!(usb.ready());
    }

    #[test]
    fn mux_routes_composite_bulk_out_endpoints_1_2_and_4() {
        let mut usb = packed();
        usb.configure(None, true, true);
        enumerate_desc(&mut usb, &composite_eps_1_2_4());
        let found: Vec<u8> = usb.out_endpoints().collect();
        assert_eq!(found, vec![1, 2, 4]);

        arm_out(&mut usb, 1, 0xC0, 64);
        arm_out(&mut usb, 2, 0x100, 64);
        arm_out(&mut usb, 4, 0x140, 64);

        assert!(usb.push_out(&[1, b'a', b'1']));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0xC0, 2), b"a1");
        clear_ctr_rx(&mut usb, 1);

        assert!(usb.push_out(&[2, b'b', b'2']));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0x100, 2), b"b2");
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_EP_ID, 2);
        clear_ctr_rx(&mut usb, 2);

        assert!(usb.push_out(&[4, b'c', b'4']));
        usb.tick(0);
        assert_eq!(pma_read_bytes(&mut usb, 0x140, 2), b"c4");
        assert_eq!(rd(&mut usb, ISTR) as u16 & ISTR_EP_ID, 4);
    }
}
