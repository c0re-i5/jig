/* SPDX-License-Identifier: MIT */
//! Generic SPI register-file responder and a reusable fuzz RX cursor.
//!
//! A SPI master clocks one MOSI byte per transfer. The responder turns that
//! byte into a MISO byte from command masks, a register file, optional
//! write-forwarding, or a command-to-response map. `None` means no rule
//! matched, so the caller can fall back to a fuzz feed or an idle byte.
//! The default path leaves this unset and pays nothing on the hot path.

/// Config for a generic SPI register/state responder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpiResponderSpec {
    /// `(cmd & read_mask) == read_mask` starts a register read. `0` disables.
    /// When both masks are set, the mask with more bits is checked first so a
    /// write mask that is a superset of the read mask is not classified as a read.
    pub read_mask: u8,
    /// `(cmd & write_mask) == write_mask` starts a register write. `0` means
    /// "not a read" when `read_mask` is set, otherwise writes are off.
    pub write_mask: u8,
    /// Address bits taken from the command byte.
    pub addr_mask: u8,
    /// Bytes in one command frame. `1` answers on the command clock; `2` uses
    /// a following payload/dummy byte.
    pub frame: u8,
    /// When true, a written register is readable afterwards.
    pub echo: bool,
    /// Initial register values.
    pub regs: Vec<(u8, u8)>,
    /// After a write to `.0`, copy the same value into `.1`.
    pub forward: Vec<(u8, u8)>,
    /// Command byte to one or more MISO bytes.
    pub map: Vec<(u8, Vec<u8>)>,
    /// Byte returned when no rule matches. `None` falls through to the caller.
    pub fallback: Option<u8>,
}

#[derive(Clone)]
enum Phase {
    Idle,
    Frame {
        left: u8,
        read: bool,
        write: bool,
        addr: u8,
    },
}

/// Live responder state. Register writes persist until reset or restore.
#[derive(Clone)]
pub struct SpiResponder {
    spec: SpiResponderSpec,
    init: [u8; 256],
    regs: [u8; 256],
    phase: Phase,
    queued: Vec<u8>,
    qpos: usize,
}

impl SpiResponder {
    pub fn new(spec: SpiResponderSpec) -> Self {
        let mut init = [0u8; 256];
        for &(addr, value) in &spec.regs {
            init[addr as usize] = value;
        }
        let frame = if spec.frame == 0 { 2 } else { spec.frame.min(2) };
        let addr_mask = if spec.addr_mask == 0 {
            if spec.read_mask != 0 {
                !spec.read_mask
            } else {
                0xFF
            }
        } else {
            spec.addr_mask
        };
        let mut spec = spec;
        spec.frame = frame;
        spec.addr_mask = addr_mask;
        Self {
            spec,
            init,
            regs: init,
            phase: Phase::Idle,
            queued: Vec::new(),
            qpos: 0,
        }
    }

    pub fn reset(&mut self) {
        self.regs = self.init;
        self.phase = Phase::Idle;
        self.queued.clear();
        self.qpos = 0;
    }

    /// Produce the MISO byte for one full-duplex transfer.
    pub fn transfer(&mut self, mosi: u8) -> Option<u8> {
        if self.qpos < self.queued.len() {
            let byte = self.queued[self.qpos];
            self.qpos += 1;
            if self.qpos == self.queued.len() {
                self.queued.clear();
                self.qpos = 0;
            }
            return Some(byte);
        }
        match self.phase {
            Phase::Idle => self.start(mosi),
            Phase::Frame {
                left,
                read,
                write,
                addr,
            } => self.payload(mosi, left, read, write, addr),
        }
    }

    fn start(&mut self, mosi: u8) -> Option<u8> {
        if let Some((_, bytes)) = self.spec.map.iter().find(|(cmd, _)| *cmd == mosi) {
            if bytes.is_empty() {
                return self.spec.fallback;
            }
            let first = bytes[0];
            if bytes.len() > 1 {
                self.queued.extend_from_slice(&bytes[1..]);
                self.qpos = 0;
            }
            return Some(first);
        }
        let (read, write) = self.classify(mosi);
        if !read && !write {
            return self.spec.fallback;
        }
        let addr = mosi & self.spec.addr_mask;
        if self.spec.frame <= 1 {
            if read {
                return Some(self.regs[addr as usize]);
            }
            self.regs[addr as usize] = mosi;
            self.forward(addr, mosi);
            return Some(if self.spec.echo { mosi } else { 0 });
        }
        self.phase = Phase::Frame {
            left: self.spec.frame - 1,
            read,
            write,
            addr,
        };
        Some(0)
    }

    fn payload(&mut self, mosi: u8, left: u8, read: bool, write: bool, addr: u8) -> Option<u8> {
        let miso = if read {
            self.regs[addr as usize]
        } else if write {
            if self.spec.echo {
                self.regs[addr as usize] = mosi;
                self.forward(addr, mosi);
                mosi
            } else {
                self.regs[addr as usize] = mosi;
                self.forward(addr, mosi);
                0
            }
        } else {
            0
        };
        let left = left.saturating_sub(1);
        self.phase = if left == 0 {
            Phase::Idle
        } else {
            Phase::Frame {
                left,
                read,
                write,
                addr,
            }
        };
        Some(miso)
    }

    fn classify(&self, cmd: u8) -> (bool, bool) {
        let read_mask = self.spec.read_mask;
        let write_mask = self.spec.write_mask;
        if read_mask != 0 && write_mask != 0 {
            let read_hit = cmd & read_mask == read_mask;
            let write_hit = cmd & write_mask == write_mask;
            // A write mask with more bits is the more specific opcode. Checking
            // it first keeps `read_mask: 0x80` from swallowing `write_mask: 0xC0`.
            if write_mask.count_ones() > read_mask.count_ones() {
                if write_hit {
                    return (false, true);
                }
                if read_hit {
                    return (true, false);
                }
            } else {
                if read_hit {
                    return (true, false);
                }
                if write_hit {
                    return (false, true);
                }
            }
            return (false, false);
        }
        let read = self.is_read(cmd);
        (read, self.is_write(cmd, read))
    }

    fn is_read(&self, cmd: u8) -> bool {
        self.spec.read_mask != 0 && cmd & self.spec.read_mask == self.spec.read_mask
    }

    fn is_write(&self, cmd: u8, read: bool) -> bool {
        if read {
            return false;
        }
        if self.spec.write_mask != 0 {
            cmd & self.spec.write_mask == self.spec.write_mask
        } else {
            self.spec.read_mask != 0
        }
    }

    fn forward(&mut self, addr: u8, value: u8) {
        for &(from, to) in &self.spec.forward {
            if from == addr {
                self.regs[to as usize] = value;
            }
        }
    }

    /// Compact snapshot: phase, queue, then the 256-byte register file.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.queued.len().saturating_sub(self.qpos) + 256);
        match self.phase {
            Phase::Idle => out.extend_from_slice(&[0, 0, 0, 0]),
            Phase::Frame {
                left,
                read,
                write,
                addr,
            } => {
                let flags = u8::from(read) | (u8::from(write) << 1);
                out.extend_from_slice(&[1, left, addr, flags]);
            }
        }
        let rest = &self.queued[self.qpos..];
        out.push(rest.len() as u8);
        out.extend_from_slice(rest);
        out.extend_from_slice(&self.regs);
        out
    }

    pub fn unpack(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() < 5 {
            return false;
        }
        let qlen = bytes[4] as usize;
        if bytes.len() != 5 + qlen + 256 {
            return false;
        }
        self.phase = if bytes[0] == 0 {
            Phase::Idle
        } else {
            Phase::Frame {
                left: bytes[1],
                addr: bytes[2],
                read: bytes[3] & 1 != 0,
                write: bytes[3] & 2 != 0,
            }
        };
        self.queued = bytes[5..5 + qlen].to_vec();
        self.qpos = 0;
        self.regs.copy_from_slice(&bytes[5 + qlen..]);
        true
    }
}

/// Testcase bytes consumed by SPI transfers. Absent until a campaign arms it.
#[derive(Clone, Default)]
pub struct SpiFeed {
    pub bytes: Vec<u8>,
    pub pos: usize,
    pub fallback: u8,
}

impl SpiFeed {
    pub fn arm(&mut self, bytes: &[u8], fallback: u8) {
        self.bytes.clear();
        self.bytes.extend_from_slice(bytes);
        self.pos = 0;
        self.fallback = fallback;
    }

    pub fn take(&mut self) -> u8 {
        let byte = self.bytes.get(self.pos).copied().unwrap_or(self.fallback);
        if self.pos < self.bytes.len() {
            self.pos += 1;
        }
        byte
    }

    pub fn idle_view(&self) -> (u32, bool) {
        (self.pos as u32, self.pos >= self.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs_spec() -> SpiResponderSpec {
        SpiResponderSpec {
            read_mask: 0x80,
            write_mask: 0,
            addr_mask: 0x7F,
            frame: 2,
            echo: true,
            regs: vec![(0x0F, 0x11)],
            forward: vec![(0x01, 0x02)],
            map: vec![(0x9F, vec![0x00, 0xEF])],
            fallback: None,
        }
    }

    #[test]
    fn register_read_write_echo_and_forward() {
        let mut resp = SpiResponder::new(regs_spec());
        assert_eq!(resp.transfer(0x0F), Some(0), "write command");
        assert_eq!(resp.transfer(0x5A), Some(0x5A), "echo written value");
        assert_eq!(resp.transfer(0x8F), Some(0));
        assert_eq!(resp.transfer(0x00), Some(0x5A), "read-back");
        assert_eq!(resp.transfer(0x01), Some(0));
        assert_eq!(resp.transfer(0x3C), Some(0x3C));
        assert_eq!(resp.transfer(0x82), Some(0));
        assert_eq!(resp.transfer(0x00), Some(0x3C), "forwarded register");
        assert_eq!(resp.transfer(0x8F), Some(0));
        assert_eq!(resp.transfer(0x00), Some(0x5A));
    }

    #[test]
    fn command_map_and_unmatched_fallback() {
        let mut resp = SpiResponder::new(regs_spec());
        assert_eq!(resp.transfer(0x9F), Some(0x00));
        assert_eq!(resp.transfer(0x00), Some(0xEF));
        let mut map_only = regs_spec();
        map_only.read_mask = 0;
        map_only.regs.clear();
        map_only.echo = false;
        let mut mapped = SpiResponder::new(map_only);
        assert_eq!(mapped.transfer(0x55), None, "no rule and no fallback");
        let mut with_idle = regs_spec();
        with_idle.fallback = Some(0xA5);
        with_idle.read_mask = 0;
        with_idle.regs.clear();
        with_idle.echo = false;
        with_idle.map.clear();
        let mut idle = SpiResponder::new(with_idle);
        assert_eq!(idle.transfer(0x55), Some(0xA5));
    }

    #[test]
    fn snapshot_restore_keeps_registers_and_phase() {
        let mut resp = SpiResponder::new(regs_spec());
        assert_eq!(resp.transfer(0x0F), Some(0));
        let packed = resp.pack();
        assert_eq!(resp.transfer(0x77), Some(0x77));
        assert!(resp.unpack(&packed));
        assert_eq!(resp.transfer(0x77), Some(0x77));
        assert_eq!(resp.transfer(0x8F), Some(0));
        assert_eq!(resp.transfer(0x00), Some(0x77));
        resp.reset();
        assert_eq!(resp.transfer(0x8F), Some(0));
        assert_eq!(resp.transfer(0x00), Some(0x11));
    }

    #[test]
    fn overlapping_write_mask_wins_over_read_mask() {
        let mut resp = SpiResponder::new(SpiResponderSpec {
            read_mask: 0x80,
            write_mask: 0xC0,
            addr_mask: 0x3F,
            frame: 2,
            echo: false,
            regs: Vec::new(),
            forward: vec![(0x02, 0x01)],
            map: Vec::new(),
            fallback: None,
        });
        assert_eq!(resp.transfer(0xC2), Some(0), "write command");
        assert_eq!(resp.transfer(0x08), Some(0), "write payload");
        assert_eq!(resp.regs[0x02], 0x08, "stored at the addressed register");
        assert_eq!(resp.regs[0x01], 0x08, "forwarded into the sibling register");
        assert_eq!(resp.transfer(0x81), Some(0), "read command");
        assert_eq!(resp.transfer(0x00), Some(0x08), "forwarded value");
    }

    #[test]
    fn single_mask_and_zero_mask_keep_legacy_classification() {
        let mut read_only = SpiResponder::new(regs_spec());
        assert_eq!(read_only.transfer(0x0F), Some(0), "non-read is a write");
        assert_eq!(read_only.transfer(0x5A), Some(0x5A));
        assert_eq!(read_only.transfer(0x8F), Some(0));
        assert_eq!(read_only.transfer(0x00), Some(0x5A));

        let mut write_only = SpiResponder::new(SpiResponderSpec {
            read_mask: 0,
            write_mask: 0xC0,
            addr_mask: 0x3F,
            frame: 2,
            echo: true,
            regs: Vec::new(),
            forward: Vec::new(),
            map: Vec::new(),
            fallback: None,
        });
        assert_eq!(write_only.transfer(0xC2), Some(0));
        assert_eq!(write_only.transfer(0x11), Some(0x11));
        assert_eq!(write_only.transfer(0x81), None, "read_mask clear, unmatched");

        let mut neither = SpiResponder::new(SpiResponderSpec {
            read_mask: 0,
            write_mask: 0,
            addr_mask: 0x3F,
            frame: 2,
            echo: false,
            regs: vec![(0x02, 0x44)],
            forward: Vec::new(),
            map: Vec::new(),
            fallback: Some(0xA5),
        });
        assert_eq!(neither.transfer(0xC2), Some(0xA5));
        assert_eq!(neither.transfer(0x81), Some(0xA5));
    }

    #[test]
    fn fuzz_feed_falls_back_when_exhausted() {
        let mut feed = SpiFeed::default();
        feed.arm(&[0x10, 0x20], 0x5A);
        assert_eq!(feed.take(), 0x10);
        assert_eq!(feed.take(), 0x20);
        assert_eq!(feed.take(), 0x5A);
        assert_eq!(feed.idle_view(), (2, true));
        feed.arm(&[0x30], 0x00);
        assert_eq!(feed.take(), 0x30);
    }
}
