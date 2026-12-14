/* SPDX-License-Identifier: MIT */
//! Compact MMIO access log.
//!
//! The file is little-endian. Writers flush it at the end of each guest
//! run. The layout is documented in `docs/mmio-trace.md`.

use std::fs::OpenOptions;
use std::io::{BufWriter, Write};

pub const MAGIC: &[u8; 8] = b"JIGMMIO1";
pub const VERSION: u16 = 1;
pub const HEADER_LEN: usize = 32;
pub const RECORD_LEN: usize = 24;
pub const OP_READ: u8 = 0;
pub const OP_WRITE: u8 = 1;
pub const OP_MARK: u8 = 2;

pub fn encode_header() -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[..8].copy_from_slice(MAGIC);
    out[8..10].copy_from_slice(&VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
    out[12..14].copy_from_slice(&(RECORD_LEN as u16).to_le_bytes());
    out
}

pub fn encode_record(
    insn: u64,
    pc: u32,
    addr: u32,
    value: u32,
    width: u8,
    op: u8,
) -> [u8; RECORD_LEN] {
    let mut out = [0u8; RECORD_LEN];
    out[0..8].copy_from_slice(&insn.to_le_bytes());
    out[8..12].copy_from_slice(&pc.to_le_bytes());
    out[12..16].copy_from_slice(&addr.to_le_bytes());
    out[16..20].copy_from_slice(&value.to_le_bytes());
    out[20] = width;
    out[21] = op;
    out
}

/// Instruction count to store for an access at `pc`.
///
/// Fast blocks charge every instruction in the block before the block
/// runs, so `instructions` is already the end-of-block total. When `pc`
/// is one of those instructions, the returned count is the 1-based index
/// of that instruction within the run. Otherwise the engine total is used.
pub fn logical_insn(
    instructions: u64,
    in_fast_block: bool,
    block_n: u32,
    pcs: &[u32],
    pc: u32,
) -> u64 {
    if in_fast_block && block_n > 0 {
        let want = pc & !1;
        let limit = (block_n as usize).min(pcs.len());
        for (index, slot) in pcs.iter().enumerate().take(limit) {
            if slot & !1 == want {
                let start = instructions.saturating_sub(u64::from(block_n));
                return start + index as u64 + 1;
            }
        }
    }
    instructions
}

pub struct MmioLog {
    file: BufWriter<std::fs::File>,
    pub accesses: u64,
}

impl MmioLog {
    pub fn create(path: &[u8]) -> std::io::Result<Self> {
        let mut file = BufWriter::with_capacity(8 * 1024, open_trunc(path)?);
        file.write_all(&encode_header())?;
        file.flush()?;
        Ok(Self { file, accesses: 0 })
    }

    pub fn write_access(
        &mut self,
        insn: u64,
        pc: u32,
        addr: u32,
        value: u32,
        width: u8,
        op: u8,
    ) -> std::io::Result<()> {
        let access = op <= OP_WRITE && width != 0;
        self.write_raw(&encode_record(insn, pc, addr, value, width, op), access)
    }

    pub fn mark(&mut self, seq: u32) -> std::io::Result<()> {
        self.write_raw(&encode_record(0, 0, 0, seq, 0, OP_MARK), false)
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }

    pub(crate) fn write_raw(
        &mut self,
        bytes: &[u8; RECORD_LEN],
        access: bool,
    ) -> std::io::Result<()> {
        self.file.write_all(bytes)?;
        if access {
            self.accesses = self.accesses.wrapping_add(1);
        }
        Ok(())
    }
}

fn open_trunc(path: &[u8]) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(std::ffi::OsStr::from_bytes(path))
    }
    #[cfg(not(unix))]
    {
        let text = std::str::from_utf8(path)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(std::path::Path::new(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_record_bytes_match_the_schema() {
        let header = encode_header();
        assert_eq!(&header[..8], b"JIGMMIO1");
        assert_eq!(header.len(), 32);
        assert_eq!(&header[8..10], &1u16.to_le_bytes());
        assert_eq!(&header[10..12], &32u16.to_le_bytes());
        assert_eq!(&header[12..14], &24u16.to_le_bytes());
        assert_eq!(&header[14..16], &0u16.to_le_bytes());
        assert!(header[16..].iter().all(|byte| *byte == 0));

        let rec = encode_record(5, 0x20, 0x4000_0000, 0x41, 4, OP_WRITE);
        assert_eq!(
            rec,
            [
                0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x40, 0x41, 0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn fast_block_insn_is_the_instruction_inside_the_block() {
        let pcs = [0x100u32, 0x104, 0x108];
        assert_eq!(logical_insn(30, true, 3, &pcs, 0x104), 29);
        assert_eq!(logical_insn(30, true, 3, &pcs, 0x105), 29);
        assert_eq!(logical_insn(30, true, 3, &pcs, 0x200), 30);
        assert_eq!(logical_insn(7, false, 3, &pcs, 0x104), 7);
    }

    #[test]
    fn log_round_trip_writes_header_mark_and_access() {
        let path =
            std::env::temp_dir().join(format!("jig-mmio-{}-{}.mmio", std::process::id(), line!()));
        let text = path.to_str().expect("temp path is utf-8");
        let mut log = MmioLog::create(text.as_bytes()).unwrap();
        log.mark(1).unwrap();
        log.write_access(5, 0x20, 0x4000_0000, 0x41, 4, OP_WRITE)
            .unwrap();
        log.flush().unwrap();
        drop(log);
        let data = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(&data[..8], b"JIGMMIO1");
        assert_eq!(data.len(), HEADER_LEN + RECORD_LEN * 2);
        assert_eq!(
            &data[HEADER_LEN..HEADER_LEN + RECORD_LEN],
            &encode_record(0, 0, 0, 1, 0, OP_MARK)
        );
        assert_eq!(
            &data[HEADER_LEN + RECORD_LEN..],
            &encode_record(5, 0x20, 0x4000_0000, 0x41, 4, OP_WRITE)
        );
    }
}
