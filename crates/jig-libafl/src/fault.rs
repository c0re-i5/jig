/* SPDX-License-Identifier: MIT */
//! Guest fault record and the stable signature used to deduplicate crashes.
//!
//! The signature is `kind|pc|lr`. PC has the Thumb bit cleared. LR is the
//! register value, so an EXC_RETURN stays intact. The faulting data address
//! is reported and is not part of the signature: two inputs that die at the
//! same instruction stay in one bucket.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Structured guest fault classification shared across emulation backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FaultKind {
    UnmappedRead,
    UnmappedWrite,
    UnmappedFetch,
    UnmappedAccess,
    ProtRead,
    ProtWrite,
    ProtFetch,
    Bkpt,
    HaltCrash,
    HardFault,
    MemManage,
    BusFault,
    UsageFault,
    Exception,
    InvalidExcReturn,
    InvalidInstruction,
    Unknown,
}

impl FaultKind {
    /// Stable lowercase token used in signatures and crash filenames.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnmappedRead => "unmapped_read",
            Self::UnmappedWrite => "unmapped_write",
            Self::UnmappedFetch => "unmapped_fetch",
            Self::UnmappedAccess => "unmapped",
            Self::ProtRead => "prot_read",
            Self::ProtWrite => "prot_write",
            Self::ProtFetch => "prot_fetch",
            Self::Bkpt => "bkpt",
            Self::HaltCrash => "halt_crash",
            Self::HardFault => "hardfault",
            Self::MemManage => "memmanage",
            Self::BusFault => "bus_fault",
            Self::UsageFault => "usage_fault",
            Self::Exception => "exception",
            Self::InvalidExcReturn => "invalid_exc_return",
            Self::InvalidInstruction => "invalid_instruction",
            Self::Unknown => "fault",
        }
    }

    pub fn is_fetch(self) -> bool {
        matches!(self, Self::UnmappedFetch | Self::ProtFetch)
    }

    pub fn is_write(self) -> bool {
        matches!(self, Self::UnmappedWrite | Self::ProtWrite)
    }

    pub fn is_read(self) -> bool {
        matches!(self, Self::UnmappedRead | Self::ProtRead)
    }

    /// Parse a backend stop-detail string into a structured `FaultKind` and
    /// optional faulting address.
    pub fn from_detail(detail: &str) -> (Self, Option<u32>) {
        if let Some(rest) = detail.strip_prefix("unmapped fetch") {
            return (Self::UnmappedFetch, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("unmapped read") {
            return (Self::UnmappedRead, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("unmapped write") {
            return (Self::UnmappedWrite, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("unmapped access")
            .or_else(|| detail.strip_prefix("unmapped memory access"))
        {
            return (Self::UnmappedAccess, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("prot fetch") {
            return (Self::ProtFetch, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("prot read") {
            return (Self::ProtRead, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("prot write") {
            return (Self::ProtWrite, addr_after_at(rest));
        }
        if detail == "bkpt" || detail.starts_with("bkpt ") {
            return (Self::Bkpt, None);
        }
        if let Some(rest) = detail.strip_prefix("halt address ") {
            return (Self::HaltCrash, parse_addr(rest));
        }
        if detail.starts_with("invalid EXC_RETURN") || detail.starts_with("EXC_RETURN") {
            return (Self::InvalidExcReturn, None);
        }
        if let Some(rest) = detail.strip_prefix("invalid instruction") {
            return (Self::InvalidInstruction, addr_after_at(rest));
        }
        if let Some(rest) = detail.strip_prefix("exception ") {
            let num = rest
                .split(|ch: char| !ch.is_ascii_digit())
                .next()
                .unwrap_or("");
            let kind = match num {
                "3" => Self::HardFault,
                "4" => Self::MemManage,
                "5" => Self::BusFault,
                "6" => Self::UsageFault,
                _ => Self::Exception,
            };
            return (kind, None);
        }
        (Self::Unknown, None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub fault_kind: FaultKind,
    pub kind: String,
    pub pc: u32,
    pub lr: u32,
    pub sp: u32,
    pub xpsr: u32,
    pub fault_addr: Option<u32>,
    pub regs: [u32; 13],
    pub fallbacks: u64,
}

impl FaultRecord {
    pub fn capture(
        pc: u32,
        lr: u32,
        sp: u32,
        xpsr: u32,
        regs: [u32; 13],
        detail: &str,
        fallbacks: u64,
    ) -> Self {
        let (fault_kind, fault_addr) = FaultKind::from_detail(detail);
        Self::with_kind(fault_kind, fault_addr, pc, lr, sp, xpsr, regs, fallbacks)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_kind(
        fault_kind: FaultKind,
        fault_addr: Option<u32>,
        pc: u32,
        lr: u32,
        sp: u32,
        xpsr: u32,
        regs: [u32; 13],
        fallbacks: u64,
    ) -> Self {
        Self {
            fault_kind,
            kind: fault_kind.as_str().to_string(),
            pc: pc & !1,
            lr,
            sp,
            xpsr,
            fault_addr,
            regs,
            fallbacks,
        }
    }

    /// `kind|pc|lr`, lowercase hex, Thumb bit already clear on `pc`.
    pub fn signature(&self) -> String {
        format!("{}|{:08x}|{:08x}", self.kind, self.pc, self.lr)
    }

    /// Filename token. `kind` is restricted to `[a-z0-9_]`.
    pub fn file_token(&self) -> String {
        format!("{}-{:08x}-{:08x}", file_kind(&self.kind), self.pc, self.lr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrashClaim {
    pub new_signature: bool,
    pub wrote_raw: bool,
}

/// Save one representative per signature under `dir`.
///
/// The representative is `sig-<kind>-<pc>-<lr>` and holds the first input
/// that produced the signature. With `keep_duplicates`, a later different
/// input is also stored as `raw-<hash>`. Creating the sig file is the
/// cross-process claim, so two workers cannot both count the bucket.
pub fn claim_crash(
    dir: &Path,
    fault: &FaultRecord,
    input: &[u8],
    keep_duplicates: bool,
) -> Result<CrashClaim, String> {
    fs::create_dir_all(dir).map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
    let sig_path = dir.join(format!("sig-{}", fault.file_token()));
    let mut new_signature = false;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&sig_path)
    {
        Ok(mut file) => {
            file.write_all(input)
                .map_err(|err| format!("cannot write {}: {err}", sig_path.display()))?;
            new_signature = true;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(format!("cannot create {}: {err}", sig_path.display()));
        }
    }
    let mut wrote_raw = false;
    if keep_duplicates && !new_signature {
        let existing = fs::read(&sig_path).unwrap_or_default();
        if existing.as_slice() != input {
            let raw_path = dir.join(format!("raw-{:016x}", input_hash(input)));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&raw_path)
            {
                Ok(mut file) => {
                    file.write_all(input)
                        .map_err(|err| format!("cannot write {}: {err}", raw_path.display()))?;
                    wrote_raw = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!("cannot create {}: {err}", raw_path.display()));
                }
            }
        }
    }
    Ok(CrashClaim {
        new_signature,
        wrote_raw,
    })
}

pub fn count_prefixed(dir: &Path, prefix: &str) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry.path().is_file() && entry.file_name().to_string_lossy().starts_with(prefix)
        })
        .count() as u64
}

pub fn classify_detail(detail: &str) -> (String, Option<u32>) {
    let (kind, addr) = FaultKind::from_detail(detail);
    (kind.as_str().to_string(), addr)
}

fn file_kind(kind: &str) -> String {
    kind.chars()
        .map(|ch| {
            if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn addr_after_at(text: &str) -> Option<u32> {
    let rest = text.split(" at ").nth(1).unwrap_or(text);
    parse_addr(rest)
}

fn parse_addr(text: &str) -> Option<u32> {
    let token = text.split_whitespace().next().unwrap_or("");
    let token = token.trim_end_matches([',', ':']);
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    u32::from_str_radix(hex, 16).ok()
}

fn input_hash(bytes: &[u8]) -> u64 {
    // FNV-1a. Stable across Rust releases, unlike `DefaultHasher`.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind_detail: &str, pc: u32, lr: u32) -> FaultRecord {
        FaultRecord::capture(pc, lr, 0x2000_1000, 0x0100_0000, [0; 13], kind_detail, 0)
    }

    #[test]
    fn signature_is_kind_pc_and_lr_with_the_thumb_bit_cleared() {
        let fault = sample("unmapped fetch at 0x10", 0x0800_1235, 0x0800_0040);
        assert_eq!(fault.kind, "unmapped_fetch");
        assert_eq!(fault.pc, 0x0800_1234);
        assert_eq!(fault.fault_addr, Some(0x10));
        assert_eq!(fault.signature(), "unmapped_fetch|08001234|08000040");
        let other = sample("unmapped fetch at 0x20", 0x0800_1234, 0x0800_0040);
        assert_eq!(fault.signature(), other.signature());
        let elsewhere = sample("unmapped fetch at 0x10", 0x0800_1234, 0x0800_0042);
        assert_ne!(fault.signature(), elsewhere.signature());
    }

    #[test]
    fn detail_strings_keep_a_stable_kind() {
        assert_eq!(classify_detail("prot write at 0x0 size 4").0, "prot_write");
        assert_eq!(classify_detail("bkpt").0, "bkpt");
        assert_eq!(
            classify_detail("exception 3 escalated to lockup").0,
            "hardfault"
        );
        assert_eq!(classify_detail("exception 11").0, "exception");
        assert_eq!(classify_detail("").0, "fault");
    }

    #[test]
    fn one_signature_keeps_one_file_unless_duplicates_are_requested() {
        let dir = std::env::temp_dir().join(format!(
            "jig-fault-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let fault = sample("bkpt", 0x0800_0100, 0x0800_0008);
        let first = claim_crash(&dir, &fault, b"aaa", false).unwrap();
        let second = claim_crash(&dir, &fault, b"bbbb", false).unwrap();
        assert!(first.new_signature);
        assert!(!second.new_signature);
        assert!(!second.wrote_raw);
        assert_eq!(count_prefixed(&dir, "sig-"), 1);
        assert_eq!(count_prefixed(&dir, "raw-"), 0);
        let again = claim_crash(&dir, &fault, b"bbbb", true).unwrap();
        assert!(again.wrote_raw);
        let same = claim_crash(&dir, &fault, b"bbbb", true).unwrap();
        assert!(!same.wrote_raw);
        assert_eq!(count_prefixed(&dir, "raw-"), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
