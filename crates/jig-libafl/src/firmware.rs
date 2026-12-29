/* SPDX-License-Identifier: MIT */
//! Zero-dependency native firmware image loader (ELF32-LE ARM, Intel HEX, raw
//! binary), static vector/peripheral inspector, and starter YAML generator.

use std::collections::BTreeMap;
use std::fmt::Write as _;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_CLASS_32: u8 = 1;
const ELF_DATA_LSB: u8 = 1;
const EM_ARM: u16 = 40;
const PT_LOAD: u32 = 1;
const PF_W: u32 = 2;
const MAX_IMAGE_SPAN: u64 = 16 * 1024 * 1024;
const DEFAULT_FLASH_BASE: u32 = 0x0800_0000;
const CORTEX_M_SRAM_LO: u32 = 0x1000_0000;
const CORTEX_M_SRAM_HI: u32 = 0x4000_0000;
/// Stack window reserved below an uncovered initial SP when the image has no
/// writable SRAM `PT_LOAD` to bound the live RAM.
const SP_SRAM_SLACK: u32 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareFormat {
    Elf32,
    IntelHex,
    RawBin,
}

impl FirmwareFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Elf32 => "elf32",
            Self::IntelHex => "ihex",
            Self::RawBin => "raw",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedFirmware {
    pub format: FirmwareFormat,
    /// Lowest load address of the flattened flash image.
    pub base: u32,
    /// Flattened image bytes starting at base, with gaps filled with 0xFF.
    pub image: Vec<u8>,
    /// Coalesced (start, end) load ranges.
    pub segments: Vec<(u32, u32)>,
    /// Optional entry point from ELF e_entry or Intel HEX type 05 record.
    pub entry: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct VectorInfo {
    pub address: u32,
    pub initial_sp: u32,
    pub reset_vector: u32,
    pub reset_pc: u32,
    pub thumb: bool,
}

#[derive(Debug, Clone)]
pub struct PeripheralHit {
    pub base: u32,
    pub count: usize,
    pub label: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub format: FirmwareFormat,
    pub base: u32,
    pub size: usize,
    pub segments: Vec<(u32, u32)>,
    pub entry: Option<u32>,
    pub vector: Option<VectorInfo>,
    /// Every plausible Cortex-M table, including a bootloader table at the
    /// load base and an application table at a later offset.
    pub vector_candidates: Vec<VectorInfo>,
    pub peripherals: Vec<PeripheralHit>,
    pub suggested_chip: Option<String>,
    pub has_usb_otg_fs: bool,
    pub has_usb_fs: bool,
}

/// Infer a page-aligned STM32 flash load base for a raw `.bin` whose vector
/// table points at handlers outside `[0x08000000, 0x08000000 + file_len)`.
fn read_raw_u16(raw: &[u8], off: usize) -> Option<u16> {
    let bytes = raw.get(off..off + 2)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

/// True when the bytes at `off` look like a Cortex-M reset entry rather than
/// the middle of an unrelated function.
fn reset_entry_kind(raw: &[u8], off: usize) -> Option<u8> {
    let h0 = read_raw_u16(raw, off)?;
    let h1 = read_raw_u16(raw, off + 2)?;
    let h2 = read_raw_u16(raw, off + 4)?;
    let h3 = read_raw_u16(raw, off + 6)?;
    // Reset prologue that loads the data-copy bounds and compares them.
    if (h0 & 0xF800) == 0x4800
        && (h1 & 0xF800) == 0x4800
        && (h2 & 0xF800) == 0x4800
        && h3 == 0x429A
    {
        return Some(3);
    }
    // `ldr.w sp, [pc, #imm]` used by reset handlers that reload MSP.
    if h0 == 0xF8DF && (h1 & 0xF000) == 0xD000 {
        return Some(2);
    }
    // `cpsid i`
    if h0 == 0xB672 {
        return Some(2);
    }
    None
}

fn reset_looks_like_startup(raw: &[u8], base: u32, reset_pc: u32) -> bool {
    if reset_pc < base {
        return false;
    }
    reset_entry_kind(raw, (reset_pc - base) as usize).is_some()
}

/// Search aligned load bases whose reset vector lands on a startup prologue.
fn find_startup_load_base(raw: &[u8], origin: u32, reset_pc: u32) -> Option<u32> {
    let mut best: Option<(u8, bool, u32)> = None;
    let mut base = origin;
    while base <= reset_pc {
        let off = (reset_pc - base) as usize;
        if off + 8 <= raw.len() {
            if let Some(kind) = reset_entry_kind(raw, off) {
                let literal = raw
                    .windows(4)
                    .any(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) == base);
                let better = match best {
                    None => true,
                    Some((best_kind, best_lit, best_base)) => {
                        kind > best_kind
                            || (kind == best_kind && literal && !best_lit)
                            || (kind == best_kind && literal == best_lit && base < best_base)
                    }
                };
                if better {
                    best = Some((kind, literal, base));
                }
            }
        }
        base = base.saturating_add(0x100);
    }
    best.map(|(_, _, base)| base)
}

fn low_flash_stack(sp: u32) -> bool {
    (0x1000_0000..0x1001_0000).contains(&sp)
}

pub fn infer_raw_bin_base(raw: &[u8]) -> u32 {
    if raw.len() < 8 {
        return DEFAULT_FLASH_BASE;
    }
    let initial_sp = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let reset_word = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let reset_pc = reset_word & !1;
    if (reset_word & 1) != 0 && low_flash_stack(initial_sp) && reset_pc < 0x0008_0000 {
        if reset_looks_like_startup(raw, 0, reset_pc) {
            return 0;
        }
        if let Some(base) = find_startup_load_base(raw, 0, reset_pc) {
            return base;
        }
        return 0;
    }
    let inferred = infer_stm32_raw_bin_base(raw);
    if (reset_word & 1) != 0 && reset_pc >= inferred {
        if reset_looks_like_startup(raw, inferred, reset_pc) {
            return inferred;
        }
        if let Some(alt) = find_startup_load_base(raw, 0x0800_0000, reset_pc) {
            return alt;
        }
    }
    inferred
}

fn infer_stm32_raw_bin_base(raw: &[u8]) -> u32 {
    if raw.len() < 8 {
        return DEFAULT_FLASH_BASE;
    }
    let file_len = raw.len() as u32;
    let words = (raw.len() / 4).min(64);
    let mut handlers = Vec::new();
    for index in 1..words {
        let off = index * 4;
        let word = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        if word == 0 {
            continue;
        }
        let pc = word & !1;
        if stm32_flash_addr(pc) {
            handlers.push(pc);
        }
    }
    if handlers.is_empty() {
        return DEFAULT_FLASH_BASE;
    }
    let default_end = DEFAULT_FLASH_BASE.saturating_add(file_len);
    let fits_default = handlers
        .iter()
        .all(|&pc| pc >= DEFAULT_FLASH_BASE && pc < default_end);
    let min_handler = *handlers.iter().min().unwrap();
    let max_handler = *handlers.iter().max().unwrap();
    let hi = min_handler & !0xFFF;
    let vtor_literal = raw
        .as_chunks::<4>()
        .0
        .iter()
        .any(|bytes| u32::from_le_bytes(*bytes) == hi);
    if min_handler >= 0x0800_1000
        && hi > DEFAULT_FLASH_BASE
        && min_handler >= hi.saturating_add(0x40)
        && handlers
            .iter()
            .all(|&pc| pc >= hi && pc < hi.saturating_add(file_len))
        && (!fits_default || vtor_literal)
    {
        return hi;
    }
    if fits_default {
        return DEFAULT_FLASH_BASE;
    }
    if hi < DEFAULT_FLASH_BASE {
        return DEFAULT_FLASH_BASE;
    }
    let min_needed = if max_handler.saturating_add(1) > file_len {
        max_handler
            .saturating_add(1)
            .saturating_sub(file_len)
            .saturating_add(0xFFF)
            & !0xFFF
    } else {
        DEFAULT_FLASH_BASE
    };
    let lo = min_needed.max(DEFAULT_FLASH_BASE);
    if lo > hi {
        return DEFAULT_FLASH_BASE;
    }
    let mut base = hi;
    loop {
        if handlers
            .iter()
            .all(|&pc| pc >= base && pc < base.saturating_add(file_len))
        {
            return base;
        }
        if base < lo.saturating_add(0x1000) {
            break;
        }
        base -= 0x1000;
    }
    DEFAULT_FLASH_BASE
}

/// Auto-detect ELF32-LE ARM, Intel HEX, or raw binary and flatten to a single
/// flash-aligned byte slice (gap-filled with 0xFF).
pub fn load_firmware(raw: &[u8], default_base: u32) -> Result<LoadedFirmware, String> {
    if raw.is_empty() {
        return Err("firmware image is empty".to_string());
    }
    if raw.starts_with(ELF_MAGIC) {
        return parse_elf32(raw);
    }
    if looks_like_ihex(raw) {
        return parse_ihex(raw);
    }
    let end = default_base.saturating_add(raw.len() as u32);
    Ok(LoadedFirmware {
        format: FirmwareFormat::RawBin,
        base: default_base,
        image: raw.to_vec(),
        segments: vec![(default_base, end)],
        entry: None,
    })
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| format!("truncated ELF header at offset {off:#x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| format!("truncated ELF header at offset {off:#x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_elf32(raw: &[u8]) -> Result<LoadedFirmware, String> {
    if raw.len() < 52 {
        return Err("ELF image is shorter than a 32-bit ELF header".to_string());
    }
    if raw[4] != ELF_CLASS_32 {
        return Err(format!("unsupported ELF class {} (expected ELF32)", raw[4]));
    }
    if raw[5] != ELF_DATA_LSB {
        return Err(format!(
            "unsupported ELF endianness {} (expected little-endian)",
            raw[5]
        ));
    }
    let e_machine = read_u16_le(raw, 18)?;
    if e_machine != EM_ARM {
        return Err(format!(
            "unsupported ELF machine {e_machine} (expected ARM/{EM_ARM})"
        ));
    }
    let e_entry = read_u32_le(raw, 24)?;
    let e_phoff = read_u32_le(raw, 28)? as usize;
    let e_phentsize = read_u16_le(raw, 42)? as usize;
    let e_phnum = read_u16_le(raw, 44)? as usize;
    if e_phentsize < 32 {
        return Err(format!("invalid ELF program header size {e_phentsize}"));
    }

    let mut chunks: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..e_phnum {
        let off = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or("ELF phoff overflow")?)
            .ok_or("ELF phoff overflow")?;
        if off + 32 > raw.len() {
            return Err("ELF program header table exceeds file length".to_string());
        }
        let p_type = read_u32_le(raw, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u32_le(raw, off + 4)? as usize;
        let p_vaddr = read_u32_le(raw, off + 8)?;
        let p_paddr = read_u32_le(raw, off + 12)?;
        let p_filesz = read_u32_le(raw, off + 16)? as usize;
        if p_filesz == 0 {
            continue;
        }
        let end = p_offset
            .checked_add(p_filesz)
            .ok_or("ELF segment offset overflow")?;
        let data = raw
            .get(p_offset..end)
            .ok_or_else(|| format!("ELF PT_LOAD[{i}] extends past EOF"))?;
        let addr = if p_paddr != 0 { p_paddr } else { p_vaddr };
        chunks.push((addr, data));
    }

    if chunks.is_empty() {
        return Err("ELF image has no file-backed PT_LOAD segments".to_string());
    }
    drop_ram_chunks_when_flash_present(&mut chunks, Some(e_entry));
    if chunks.is_empty() {
        return Err("ELF image has no file-backed PT_LOAD segments".to_string());
    }
    flatten_chunks(FirmwareFormat::Elf32, &mut chunks, Some(e_entry))
}

pub fn looks_like_ihex(raw: &[u8]) -> bool {
    let Some(first) = raw.iter().position(|b| !b.is_ascii_whitespace()) else {
        return false;
    };
    if raw[first] != b':' {
        return false;
    }
    let line_end = raw[first..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .map(|n| first + n)
        .unwrap_or(raw.len());
    let line = &raw[first + 1..line_end];
    line.len() >= 10 && line.len().is_multiple_of(2) && line.iter().all(|b| b.is_ascii_hexdigit())
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character {:?}", b as char)),
    }
}

fn hex_byte(hi: u8, lo: u8) -> Result<u8, String> {
    Ok((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn parse_ihex(raw: &[u8]) -> Result<LoadedFirmware, String> {
    let parsed = ihex_records(raw)?;
    if parsed.records.is_empty() {
        return Err("Intel HEX image has no data records".to_string());
    }
    let mut refs: Vec<(u32, &[u8])> = parsed
        .records
        .iter()
        .map(|(a, d)| (*a, d.as_slice()))
        .collect();
    drop_ram_chunks_when_flash_present(&mut refs, parsed.entry);
    if refs.is_empty() {
        return Err("Intel HEX image has no data records".to_string());
    }
    flatten_chunks(FirmwareFormat::IntelHex, &mut refs, parsed.entry)
}

struct IhexRecords {
    records: Vec<(u32, Vec<u8>)>,
    entry: Option<u32>,
}

fn ihex_records(raw: &[u8]) -> Result<IhexRecords, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "Intel HEX image contains non-UTF-8 bytes".to_string())?;
    let mut upper: u32 = 0;
    let mut entry: Option<u32> = None;
    let mut records: Vec<(u32, Vec<u8>)> = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        if bytes[0] != b':' {
            return Err(format!(
                "Intel HEX line {} does not start with ':'",
                line_no + 1
            ));
        }
        let hex = &bytes[1..];
        if hex.len() < 10 || hex.len() % 2 != 0 {
            return Err(format!(
                "Intel HEX line {} has invalid length {}",
                line_no + 1,
                hex.len()
            ));
        }
        let mut decoded = Vec::with_capacity(hex.len() / 2);
        let mut sum: u8 = 0;
        for pair in hex.as_chunks::<2>().0 {
            let b = hex_byte(pair[0], pair[1])
                .map_err(|e| format!("Intel HEX line {}: {e}", line_no + 1))?;
            sum = sum.wrapping_add(b);
            decoded.push(b);
        }
        if sum != 0 {
            return Err(format!("Intel HEX line {} checksum mismatch", line_no + 1));
        }
        let count = decoded[0] as usize;
        if decoded.len() != count + 5 {
            return Err(format!(
                "Intel HEX line {} byte count {} does not match payload",
                line_no + 1,
                count
            ));
        }
        let offset = u16::from_be_bytes([decoded[1], decoded[2]]) as u32;
        let rec_type = decoded[3];
        let payload = &decoded[4..4 + count];
        match rec_type {
            0x00 => {
                if count > 0 {
                    records.push((upper.wrapping_add(offset), payload.to_vec()));
                }
            }
            0x01 => break,
            0x02 => {
                if count != 2 {
                    return Err(format!(
                        "Intel HEX line {}: type 02 expects 2 bytes",
                        line_no + 1
                    ));
                }
                upper = (u16::from_be_bytes([payload[0], payload[1]]) as u32) << 4;
            }
            0x04 => {
                if count != 2 {
                    return Err(format!(
                        "Intel HEX line {}: type 04 expects 2 bytes",
                        line_no + 1
                    ));
                }
                upper = (u16::from_be_bytes([payload[0], payload[1]]) as u32) << 16;
            }
            0x05 => {
                if count != 4 {
                    return Err(format!(
                        "Intel HEX line {}: type 05 expects 4 bytes",
                        line_no + 1
                    ));
                }
                entry = Some(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
            }
            0x03 => {}
            other => {
                return Err(format!(
                    "Intel HEX line {}: unsupported record type {other:#04x}",
                    line_no + 1
                ));
            }
        }
    }
    Ok(IhexRecords { records, entry })
}

fn cortex_m_ram_addr(addr: u32) -> bool {
    (0x1000_0000..0x1002_0000).contains(&addr) || (0x1FFF_0000..CORTEX_M_SRAM_HI).contains(&addr)
}

fn drop_ram_chunks_when_flash_present(chunks: &mut Vec<(u32, &[u8])>, entry: Option<u32>) {
    // The low window below 0x1002_0000 is RAM on some parts and the start of
    // external flash on others. It is flash when the program starts there, or
    // when other code continues in the same 16 MiB bank and none lies below it.
    const LOW_BANK: std::ops::Range<u32> = 0x1000_0000..0x1100_0000;
    let low_is_flash = entry.is_some_and(|e| LOW_BANK.contains(&e))
        || (chunks.iter().any(|(addr, _)| LOW_BANK.contains(addr) && !cortex_m_ram_addr(*addr))
            && !chunks.iter().any(|(addr, _)| *addr < LOW_BANK.start));
    let is_ram = |addr: u32| cortex_m_ram_addr(addr) && !(low_is_flash && LOW_BANK.contains(&addr));
    if chunks.iter().any(|(addr, _)| !is_ram(*addr)) {
        chunks.retain(|(addr, _)| !is_ram(*addr));
    }
}

fn in_cortex_m_sram(addr: u32) -> bool {
    (CORTEX_M_SRAM_LO..CORTEX_M_SRAM_HI).contains(&addr)
}

/// Writable SRAM spans named by a firmware image: ELF `PT_LOAD` windows with
/// `PF_W` and `p_memsz > 0`, plus Intel HEX records in SRAM. Addresses outside
/// `0x20000000..0x40000000` are omitted.
pub fn firmware_sram_spans(raw: &[u8]) -> Vec<(u32, u32)> {
    let mut spans = Vec::new();
    if raw.starts_with(ELF_MAGIC) {
        spans.extend(elf_writable_sram_spans(raw));
    } else if looks_like_ihex(raw) {
        spans.extend(ihex_sram_spans(raw));
    }
    coalesce_addr_spans(spans)
}

/// Vector-table initial SP (`word[0]`) when it lands in Cortex-M SRAM.
pub fn firmware_initial_sp(loaded: &LoadedFirmware, vector_base: u32) -> Option<u32> {
    let sp = if let Some(sp) = read_image_u32(loaded, vector_base) {
        sp
    } else if loaded.image.len() >= 4 {
        u32::from_le_bytes(loaded.image[0..4].try_into().ok()?)
    } else {
        return None;
    };
    let sp = align_initial_sp(sp);
    if sp > CORTEX_M_SRAM_LO && sp <= CORTEX_M_SRAM_HI {
        Some(sp)
    } else {
        None
    }
}

/// Cortex-M hardware ignores the low two bits of an exception stack pointer.
pub fn align_initial_sp(sp: u32) -> u32 {
    sp & !3
}

/// Bytes reserved below an uncovered initial SP when no tighter bound exists.
pub fn sp_sram_slack() -> u32 {
    SP_SRAM_SLACK
}

fn elf_writable_sram_spans(raw: &[u8]) -> Vec<(u32, u32)> {
    if raw.len() < 52 || raw[4] != ELF_CLASS_32 || raw[5] != ELF_DATA_LSB {
        return Vec::new();
    }
    let Ok(e_phoff) = read_u32_le(raw, 28) else {
        return Vec::new();
    };
    let Ok(e_phentsize) = read_u16_le(raw, 42) else {
        return Vec::new();
    };
    let Ok(e_phnum) = read_u16_le(raw, 44) else {
        return Vec::new();
    };
    if e_phentsize < 32 {
        return Vec::new();
    }
    let mut spans = Vec::new();
    for i in 0..e_phnum as usize {
        let Some(off) = (e_phoff as usize).checked_add(i.saturating_mul(e_phentsize as usize))
        else {
            break;
        };
        if off + 32 > raw.len() {
            break;
        }
        let Ok(p_type) = read_u32_le(raw, off) else {
            break;
        };
        if p_type != PT_LOAD {
            continue;
        }
        let Ok(p_vaddr) = read_u32_le(raw, off + 8) else {
            break;
        };
        let Ok(p_paddr) = read_u32_le(raw, off + 12) else {
            break;
        };
        let Ok(p_memsz) = read_u32_le(raw, off + 20) else {
            break;
        };
        let Ok(p_flags) = read_u32_le(raw, off + 24) else {
            break;
        };
        if p_flags & PF_W == 0 || p_memsz == 0 {
            continue;
        }
        let addr = if in_cortex_m_sram(p_vaddr) {
            p_vaddr
        } else if in_cortex_m_sram(p_paddr) {
            p_paddr
        } else {
            continue;
        };
        let end = addr.saturating_add(p_memsz).min(CORTEX_M_SRAM_HI);
        if end > addr {
            spans.push((addr, end));
        }
    }
    spans
}

fn ihex_sram_spans(raw: &[u8]) -> Vec<(u32, u32)> {
    let Ok(parsed) = ihex_records(raw) else {
        return Vec::new();
    };
    let spans = parsed
        .records
        .into_iter()
        .filter(|(addr, data)| in_cortex_m_sram(*addr) && !data.is_empty())
        .map(|(addr, data)| {
            (
                addr,
                addr.saturating_add(data.len() as u32).min(CORTEX_M_SRAM_HI),
            )
        })
        .collect();
    coalesce_addr_spans(spans)
}

fn coalesce_addr_spans(mut spans: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    spans.retain(|(start, end)| end > start);
    spans.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = out.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

fn flatten_chunks(
    format: FirmwareFormat,
    chunks: &mut [(u32, &[u8])],
    entry: Option<u32>,
) -> Result<LoadedFirmware, String> {
    chunks.sort_by_key(|(addr, _)| *addr);
    let min_base = chunks[0].0;
    let mut max_end: u64 = u64::from(min_base);
    let mut segments: Vec<(u32, u32)> = Vec::new();
    for &(addr, data) in chunks.iter() {
        let end = u64::from(addr) + data.len() as u64;
        if end > max_end {
            max_end = end;
        }
        let end32 = u32::try_from(end).map_err(|_| "firmware segment exceeds 32-bit address space")?;
        if let Some(last) = segments.last_mut() {
            if addr <= last.1 {
                if end32 > last.1 {
                    last.1 = end32;
                }
                continue;
            }
        }
        segments.push((addr, end32));
    }
    let span = max_end - u64::from(min_base);
    if span == 0 || span > MAX_IMAGE_SPAN {
        return Err(format!(
            "firmware image span {span:#x} bytes ({min_base:#010x}..{max_end:#010x}) exceeds {MAX_IMAGE_SPAN:#x} limit"
        ));
    }
    let mut image = vec![0xFFu8; span as usize];
    for &(addr, data) in chunks.iter() {
        let off = (addr - min_base) as usize;
        image[off..off + data.len()].copy_from_slice(data);
    }
    Ok(LoadedFirmware {
        format,
        base: min_base,
        image,
        segments,
        entry,
    })
}

/// Inspect a firmware image: detect format, vector table, 1 KiB-aligned
/// peripheral constants, and best-guess chip profile.
pub fn inspect_firmware(raw: &[u8], base_override: Option<u32>) -> Result<InspectReport, String> {
    let default_base = if let Some(base) = base_override {
        base
    } else if !raw.starts_with(ELF_MAGIC) && !looks_like_ihex(raw) {
        infer_raw_bin_base(raw)
    } else {
        DEFAULT_FLASH_BASE
    };
    let loaded = load_firmware(raw, default_base)?;
    let vector_candidates = detect_vector_tables(&loaded);
    let vector = detect_vector_table(&loaded);

    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    let mut usart_isr = false;
    for word_bytes in loaded.image.as_chunks::<4>().0 {
        let w = u32::from_le_bytes(*word_bytes);
        if w == 0x4001_381C || w == 0x4000_441C || w == 0x4000_801C {
            usart_isr = true;
        }
        let in_periph = (0x4000_0000..0x4010_0000).contains(&w)
            || (0x4100_0000..0x4110_0000).contains(&w)
            || (0x4800_0000..0x4810_0000).contains(&w)
            || (0x5000_0000..0x5100_0000).contains(&w)
            || (0x5800_0000..0x5802_0000).contains(&w);
        if in_periph {
            let aligned = w & !0x3FF;
            *counts.entry(aligned).or_insert(0) += 1;
        }
    }
    // Thumb-2 `mov.w rX, #0x48000000` materializes AHB2 GPIOA without a
    // literal-pool word, so the 4-byte scan above would miss it.
    let mut off = 0usize;
    while off + 4 <= loaded.image.len() {
        let h1 = u16::from_le_bytes(loaded.image[off..off + 2].try_into().unwrap());
        let h2 = u16::from_le_bytes(loaded.image[off + 2..off + 4].try_into().unwrap());
        if h1 == 0xF04F && (h2 & 0xF0FF) == 0x4090 {
            *counts.entry(0x4800_0000).or_insert(0) += 1;
        }
        off += 2;
    }
    // Literal pools in Thumb-2 images are often 2-byte aligned, so the RCC
    // base can sit off a 4-byte boundary even when other windows are counted.
    let has_5800_rcc = image_has_u32_at_halfword(&loaded.image, 0x5800_0000);

    let suggested_chip = guess_chip(
        &counts,
        vector.as_ref(),
        loaded.image.len(),
        loaded.base,
        usart_isr,
        elf_cpu_arch(raw),
        has_5800_rcc,
    );
    let family = chip_family(suggested_chip.as_deref());
    let has_usb_otg_fs = counts.contains_key(&0x5000_0000);
    let usb_fs_family = matches!(
        family,
        ChipFamily::F0 | ChipFamily::F1 | ChipFamily::F3 | ChipFamily::L4 | ChipFamily::Wb
    );
    // A raw image can name the USB window only through MOVW/MOVT, so a missing
    // chip guess must not hide a later `--chip` override. F4 uses this address
    // for a different block, so that family stays excluded.
    let usb_fs_base = match family {
        ChipFamily::L4 | ChipFamily::Wb => 0x4000_6800,
        _ => 0x4000_5C00,
    };
    let has_usb_fs = (counts.contains_key(&usb_fs_base)
        || (suggested_chip.is_none()
            && (counts.contains_key(&0x4000_5C00) || counts.contains_key(&0x4000_6800))))
        && (usb_fs_family || suggested_chip.is_none());

    let mut peripherals: Vec<PeripheralHit> = counts
        .into_iter()
        .map(|(base, count)| PeripheralHit {
            base,
            count,
            label: label_for_family(base, family),
        })
        .collect();
    peripherals.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.base.cmp(&b.base)));

    Ok(InspectReport {
        format: loaded.format,
        base: loaded.base,
        size: loaded.image.len(),
        segments: loaded.segments,
        entry: loaded.entry,
        vector,
        vector_candidates,
        peripherals,
        suggested_chip,
        has_usb_otg_fs,
        has_usb_fs,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChipFamily {
    F4,
    F1,
    L1,
    L4,
    F0,
    F3,
    Wb,
    Wl,
    Sam3x,
    Samd,
    K64,
}

fn chip_family(name: Option<&str>) -> ChipFamily {
    match name {
        Some(name) if name.starts_with("stm32f1") || name.starts_with("gd32f1") => ChipFamily::F1,
        Some(name) if name.starts_with("stm32l1") => ChipFamily::L1,
        Some(name) if name.starts_with("stm32l4") => ChipFamily::L4,
        Some(name) if name.starts_with("stm32f0") => ChipFamily::F0,
        Some(name) if name.starts_with("stm32f3") => ChipFamily::F3,
        Some(name) if name.starts_with("stm32wb") => ChipFamily::Wb,
        Some(name) if name.starts_with("stm32wl") => ChipFamily::Wl,
        Some(name) if name.starts_with("sam3x") => ChipFamily::Sam3x,
        Some(name) if name.starts_with("samd") || name.starts_with("samr21") => ChipFamily::Samd,
        Some(name) if name == "kinetis_k64f" || name == "mk64f12" => ChipFamily::K64,
        _ => ChipFamily::F4,
    }
}

fn label_for_family(base: u32, family: ChipFamily) -> Option<&'static str> {
    match family {
        ChipFamily::F1 => label_peripheral(base, true),
        ChipFamily::F4 => label_peripheral(base, false),
        ChipFamily::L1 => label_l1(base),
        ChipFamily::L4 => label_l4(base),
        ChipFamily::F0 | ChipFamily::F3 => label_f0_f3(base),
        ChipFamily::Wb | ChipFamily::Wl => label_wb_wl(base),
        ChipFamily::Sam3x => label_sam3x(base),
        ChipFamily::Samd => label_samd(base),
        ChipFamily::K64 => label_k64(base),
    }
}

/// Peripheral name for a 1 KiB-aligned MMIO window on a built-in chip profile.
pub fn label_for_chip(chip: &str, base: u32) -> Option<&'static str> {
    label_for_family(base, chip_family(Some(chip)))
}

/// Cortex-M vector table: initial SP in SRAM and a Thumb reset handler in flash.
pub fn detect_vector_table(loaded: &LoadedFirmware) -> Option<VectorInfo> {
    if let Some(found) = detect_vector_tables(loaded).into_iter().next() {
        return Some(found);
    }
    if loaded.image.len() >= 8 {
        let sp = u32::from_le_bytes(loaded.image[0..4].try_into().unwrap());
        let reset = u32::from_le_bytes(loaded.image[4..8].try_into().unwrap());
        return Some(VectorInfo {
            address: loaded.base,
            initial_sp: align_initial_sp(sp),
            reset_vector: reset,
            reset_pc: reset & !1,
            thumb: (reset & 1) != 0,
        });
    }
    None
}

/// Plausible vector tables in scan order: the load base first, then later
/// 128-byte-aligned candidates inside each load segment.
pub fn detect_vector_tables(loaded: &LoadedFirmware) -> Vec<VectorInfo> {
    let mut found = Vec::new();
    if let Some(info) = vector_at(loaded, loaded.base) {
        found.push(info);
    }
    for &(start, end) in &loaded.segments {
        let mut addr = start;
        if addr & 0x7F != 0 {
            addr = addr.saturating_add(0x80 - (addr & 0x7F));
        }
        let limit = start.saturating_add(0x1_0000).min(end);
        while addr.saturating_add(8) <= limit {
            if addr != loaded.base {
                if let Some(info) = vector_at(loaded, addr) {
                    found.push(info);
                }
            }
            addr = match addr.checked_add(0x80) {
                Some(next) => next,
                None => break,
            };
        }
    }
    found
}

pub fn vector_table_valid(loaded: &LoadedFirmware, address: u32) -> bool {
    vector_at(loaded, address).is_some()
}

/// True when the reset handler's first halfword is `0x0000`.
pub fn reset_target_zeroed(loaded: &LoadedFirmware, vector_base: u32) -> bool {
    let Some(reset) = read_image_u32(loaded, vector_base.saturating_add(4)) else {
        return false;
    };
    let pc = reset & !1;
    if pc < loaded.base {
        return pc == 0;
    }
    let off = (pc - loaded.base) as usize;
    match loaded.image.get(off..off + 2) {
        Some(bytes) => bytes == [0, 0],
        None => true,
    }
}

fn vector_at(loaded: &LoadedFirmware, address: u32) -> Option<VectorInfo> {
    let sp = read_image_u32(loaded, address)?;
    let reset = read_image_u32(loaded, address.checked_add(4)?)?;
    if !plausible_sp(sp) || (reset & 1) == 0 {
        return None;
    }
    let reset_pc = reset & !1;
    if !pc_in_image(loaded, reset_pc) {
        return None;
    }
    Some(VectorInfo {
        address,
        initial_sp: align_initial_sp(sp),
        reset_vector: reset,
        reset_pc,
        thumb: true,
    })
}

fn read_image_u32(loaded: &LoadedFirmware, address: u32) -> Option<u32> {
    if address < loaded.base {
        return None;
    }
    let off = (address - loaded.base) as usize;
    let bytes = loaded.image.get(off..off + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn plausible_sp(sp: u32) -> bool {
    let sp = align_initial_sp(sp);
    sp != 0 && (0x1000_0000..0x4000_0000).contains(&sp)
}

fn pc_in_image(loaded: &LoadedFirmware, pc: u32) -> bool {
    loaded
        .segments
        .iter()
        .any(|&(start, end)| pc >= start && pc < end)
        || (pc >= loaded.base && pc < loaded.base.saturating_add(loaded.image.len() as u32))
}

pub fn profile_flash_base(chip: &str) -> u32 {
    crate::config::chip_memory_hints(chip).flash_base
}

pub fn profile_flash_kb(chip: &str) -> u32 {
    crate::config::chip_memory_hints(chip).flash_kb
}

fn image_extent_end(report: &InspectReport) -> u32 {
    let mut end = report.base.saturating_add(report.size as u32);
    for &(_, seg_end) in &report.segments {
        if seg_end > end {
            end = seg_end;
        }
    }
    end
}

fn flash_window_kb(flash_base: u32, end: u32) -> Option<u32> {
    if end <= flash_base {
        return None;
    }
    let bytes = end - flash_base;
    if u64::from(bytes) > MAX_IMAGE_SPAN {
        return None;
    }
    Some(bytes.saturating_add(1023) / 1024)
}

fn image_size_kb(report: &InspectReport) -> u32 {
    (report.size as u32).saturating_add(1023) / 1024
}

fn image_flash_kb(report: &InspectReport, chip: &str) -> u32 {
    let flash_base = profile_flash_base(chip);
    let end = image_extent_end(report);
    if report.base < flash_base {
        return image_size_kb(report).max(1);
    }
    match flash_window_kb(flash_base, end) {
        Some(kb) => kb,
        None if end <= flash_base => profile_flash_kb(chip),
        None => image_size_kb(report).max(1),
    }
}

fn stm32_flash_addr(addr: u32) -> bool {
    (0x0800_0000..0x0900_0000).contains(&addr)
}

fn sam3x_flash_addr(addr: u32) -> bool {
    (0x0008_0000..0x0010_0000).contains(&addr)
}

fn low_flash_addr(addr: u32) -> bool {
    addr < 0x0008_0000
}

fn elf_cpu_arch(raw: &[u8]) -> Option<u8> {
    if !raw.starts_with(ELF_MAGIC) || raw.len() < 52 {
        return None;
    }
    let e_shoff = read_u32_le(raw, 32).ok()? as usize;
    let e_shentsize = read_u16_le(raw, 46).ok()? as usize;
    let e_shnum = read_u16_le(raw, 48).ok()? as usize;
    let e_shstrndx = read_u16_le(raw, 50).ok()? as usize;
    if e_shentsize < 40 || e_shnum == 0 || e_shoff == 0 {
        return None;
    }
    let shstr = e_shoff.checked_add(e_shstrndx.checked_mul(e_shentsize)?)?;
    let str_off = read_u32_le(raw, shstr + 16).ok()? as usize;
    let str_size = read_u32_le(raw, shstr + 20).ok()? as usize;
    let strings = raw.get(str_off..str_off.checked_add(str_size)?)?;
    for index in 0..e_shnum {
        let off = e_shoff.checked_add(index.checked_mul(e_shentsize)?)?;
        if off + 40 > raw.len() {
            return None;
        }
        let name_off = read_u32_le(raw, off).ok()? as usize;
        let name = strings.get(name_off..).and_then(|tail| {
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            std::str::from_utf8(&tail[..end]).ok()
        })?;
        if name != ".ARM.attributes" {
            continue;
        }
        let data_off = read_u32_le(raw, off + 16).ok()? as usize;
        let data_size = read_u32_le(raw, off + 20).ok()? as usize;
        let data = raw.get(data_off..data_off.checked_add(data_size)?)?;
        return arm_attr_cpu_arch(data);
    }
    None
}

fn arm_attr_cpu_arch(data: &[u8]) -> Option<u8> {
    if data.first().copied() != Some(b'A') {
        return None;
    }
    let mut index = 1usize;
    while index + 4 <= data.len() {
        let len = u32::from_le_bytes(data[index..index + 4].try_into().ok()?) as usize;
        if len < 5 || index + len > data.len() {
            break;
        }
        let body = &data[index + 4..index + len];
        if let Some(arch) = arm_vendor_cpu_arch(body) {
            return Some(arch);
        }
        index += len;
    }
    None
}

fn arm_vendor_cpu_arch(body: &[u8]) -> Option<u8> {
    let nul = body.iter().position(|&b| b == 0)?;
    if &body[..nul] != b"aeabi" {
        return None;
    }
    let mut index = nul + 1;
    while index < body.len() {
        let tag = body[index];
        index += 1;
        if tag == 1 {
            if index + 4 > body.len() {
                return None;
            }
            let sub_len = u32::from_le_bytes(body[index..index + 4].try_into().ok()?) as usize;
            // Subsection length includes the 1-byte tag that was already consumed.
            let sub_start = index - 1;
            let sub_end = sub_start.checked_add(sub_len)?;
            if sub_len < 5 || sub_end > body.len() {
                return None;
            }
            let mut cursor = index + 4;
            let end = sub_end;
            while cursor < end {
                let (sub_tag, next) = read_uleb128(body, cursor)?;
                cursor = next;
                if sub_tag == 6 {
                    let (arch, _) = read_uleb128(body, cursor)?;
                    return u8::try_from(arch).ok();
                }
                if sub_tag == 4 || sub_tag == 5 || sub_tag == 32 || sub_tag == 65 || sub_tag == 67 {
                    let nul = body[cursor..end].iter().position(|&b| b == 0)?;
                    cursor += nul + 1;
                } else {
                    let (_, next) = read_uleb128(body, cursor)?;
                    cursor = next;
                }
            }
            return None;
        }
        if tag == 2 || tag == 3 {
            if index + 4 > body.len() {
                return None;
            }
            let sub_len = u32::from_le_bytes(body[index..index + 4].try_into().ok()?) as usize;
            if sub_len < 4 {
                return None;
            }
            index += sub_len;
        } else {
            let (_, next) = read_uleb128(body, index)?;
            index = next;
        }
    }
    None
}

fn read_uleb128(data: &[u8], mut index: usize) -> Option<(u32, usize)> {
    let mut value = 0u32;
    let mut shift = 0;
    loop {
        let byte = *data.get(index)?;
        index += 1;
        value |= u32::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some((value, index));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

fn cortex_m0_hint(cpu_arch: Option<u8>, sp: u32) -> bool {
    matches!(cpu_arch, Some(11 | 12)) || (cpu_arch.is_none() && sp != 0 && sp <= 0x2000_4000)
}

fn image_has_u32_at_halfword(image: &[u8], value: u32) -> bool {
    let needle = value.to_le_bytes();
    let mut off = 0usize;
    while off + 4 <= image.len() {
        if image[off..off + 4] == needle {
            return true;
        }
        off += 2;
    }
    false
}

fn guess_chip(
    counts: &BTreeMap<u32, usize>,
    vector: Option<&VectorInfo>,
    image_len: usize,
    image_base: u32,
    usart_isr: bool,
    cpu_arch: Option<u8>,
    has_5800_rcc: bool,
) -> Option<String> {
    let has = |addr: u32| counts.contains_key(&addr);
    let has_window = |start: u32, end: u32| counts.keys().any(|&addr| addr >= start && addr < end);
    let ahb2_gpio = has_window(0x4800_0000, 0x4800_2000);
    let mut bus5800 = 0usize;
    for &addr in &[
        0x5800_0000, // RCC
        0x5800_0400, // PWR
        0x5800_0800, // EXTI
        0x5800_0C00, // IPCC
        0x5800_1400, // HSEM
        0x5800_4000, // FLASH
        0x5801_0000, // SUBGHZSPI
    ] {
        if has(addr) {
            bus5800 += 1;
        }
    }
    let rival_rcc = usize::from(has(0x4002_3800)) + usize::from(has(0x4002_1000));
    let mut f4_score: usize = 0;
    let mut f1_score: usize = 0;
    let mut l1_score: usize = 0;
    let mut l4_score: usize = 0;
    let mut sam3x_score: usize = 0;
    let mut samd_score: usize = 0;
    let mut k64_score: usize = 0;

    for &addr in &[
        0x4002_3800, // F4 RCC
        0x4002_3C00, // F4 FLASH
        0x4001_1000, // F4 USART1
        0x4001_1400, // F4 USART6
        0x4002_6000, // F4 DMA1
        0x4002_6400, // F4 DMA2
        0x5000_0000, // OTG_FS
    ] {
        if has(addr) {
            f4_score += 2;
        }
    }
    for addr in (0x4002_0400..=0x4002_2000).step_by(0x400) {
        if has(addr) {
            f4_score += 1;
        }
    }

    for &addr in &[
        0x4002_1000, // F1 RCC
        0x4002_2000, // F1 FLASH
        0x4001_3800, // F1 USART1
        0x4001_0000, // F1 AFIO
    ] {
        if has(addr) {
            f1_score += 2;
        }
    }
    for addr in (0x4001_0800..=0x4001_1800).step_by(0x400) {
        if has(addr) {
            f1_score += 1;
        }
    }

    // L1 shares the F4 RCC/GPIO bases and the F1 USART1/EXTI bases.
    if has(0x4002_3800) {
        l1_score += 2;
    }
    if has(0x4002_0000) {
        l1_score += 2;
    }
    if has(0x4001_3800) {
        l1_score += 2;
    }
    if has(0x4001_0400) {
        l1_score += 2;
    }
    if has(0x4002_3C00) {
        l1_score += 1;
    }
    if has(0x4001_1000) || has(0x5000_0000) || has(0x4001_3C00) {
        l1_score = 0;
    }

    // L4/F0/F3 share F1 RCC/FLASH/USART1 bases and put GPIO on AHB2 at 0x48000000.
    if has(0x4002_1000) {
        l4_score += 2;
    }
    if has(0x4002_2000) {
        l4_score += 2;
    }
    if has(0x4001_3800) {
        l4_score += 2;
    }
    if ahb2_gpio {
        l4_score += 3;
    }
    if has(0x4800_0400) {
        l4_score += 1;
    }
    if usart_isr {
        l4_score += 2;
    }
    // 0x40020000 is DMA1 on the F1-style AHB map, and GPIOA on F4/L1.
    // Keep the L4/F0/F3 score when F1 RCC is present and F4 RCC is not.
    let dma1_on_f1_map = has(0x4002_0000) && has(0x4002_1000) && !has(0x4002_3800);
    if !ahb2_gpio || has(0x4001_0800) || (has(0x4002_0000) && !dma1_on_f1_map) || has(0x4002_3800) {
        l4_score = 0;
    }
    // F1 GPIO sits at 0x40010800. AHB2 GPIO plus F1 RCC is never an F1 part.
    if ahb2_gpio && has(0x4002_1000) && !has(0x4001_0800) {
        f1_score = 0;
    }

    // PMC sits at 0x400E0600, which the 1 KiB scan stores as 0x400E0400.
    if has(0x400E_0400) || has(0x400E_0600) {
        sam3x_score += 4;
    }
    if has(0x400E_0800) {
        sam3x_score += 2;
    }
    if has(0x400E_0E00) || has(0x400E_1000) {
        sam3x_score += 1;
    }

    // 0x40000800/0x40000C00 are SYSCTRL/GCLK on SAMD and TIM4/TIM5 on STM32.
    // Count them only with the SAMD PORT window or a low flash/load base.
    let samd_windows = has(0x4000_0800) || has(0x4000_0C00);
    if has(0x4000_0800) {
        samd_score += 3;
    }
    if has(0x4000_0C00) {
        samd_score += 3;
    }
    if has(0x4000_0400) {
        samd_score += 1;
    }
    if has(0x4100_4400) {
        samd_score += 2;
    }
    if samd_windows && !has(0x4100_4400) && stm32_flash_addr(image_base) {
        samd_score = 0;
    }

    for &addr in &[
        0x4006_A000, // UART0
        0x4006_4000, // MCG
        0x4004_7000, // SIM
        0x4005_2000, // WDOG
        0x4004_9000, // PORTA
        0x4006_5000, // OSC
        0x400F_F000, // GPIOA
    ] {
        if has(addr) {
            k64_score += 2;
        }
    }
    for &addr in &[
        0x4006_B000, // UART1
        0x4006_C000, // UART2
        0x4006_D000, // UART3
        0x400E_A000, // UART4
        0x400E_B000, // UART5
        0x4004_A000, // PORTB
        0x4004_B000, // PORTC
        0x4004_C000, // PORTD
        0x4004_D000, // PORTE
    ] {
        if has(addr) {
            k64_score += 1;
        }
    }

    let sp = vector.map(|v| v.initial_sp).unwrap_or(0);
    let reset_pc = vector.map(|v| v.reset_pc).unwrap_or(u32::MAX);
    if low_flash_stack(sp) && reset_pc < 0x0008_0000 {
        return Some("lpc1768".to_string());
    }
    if (0x1FFF_0000..0x2003_0000).contains(&sp) {
        k64_score += 2;
    }

    let flash_addr = vector.map(|v| v.address).unwrap_or(image_base);
    let stm32_image = stm32_flash_addr(image_base) || stm32_flash_addr(flash_addr);
    let sam3x_image = sam3x_flash_addr(image_base) || sam3x_flash_addr(flash_addr);
    let low_image = low_flash_addr(image_base) && low_flash_addr(flash_addr);
    if stm32_image {
        samd_score = 0;
        k64_score = 0;
        sam3x_score = 0;
    } else if sam3x_image {
        f4_score = 0;
        f1_score = 0;
        l1_score = 0;
        l4_score = 0;
        samd_score = 0;
        k64_score = 0;
    } else if low_image {
        f4_score = 0;
        f1_score = 0;
        l1_score = 0;
        l4_score = 0;
        sam3x_score = 0;
    }
    if stm32_image && has_5800_rcc && bus5800 > rival_rcc {
        let wb_cues = has(0x5800_0C00) || (has(0x5800_0400) && has(0x5800_0800));
        if has(0x5801_0000) || (has(0x5800_4000) && !wb_cues) {
            return Some("stm32wl".to_string());
        }
        return Some("stm32wb".to_string());
    }
    if k64_score >= f4_score
        && k64_score >= f1_score
        && k64_score >= l1_score
        && k64_score >= l4_score
        && k64_score >= sam3x_score
        && k64_score >= samd_score
        && k64_score >= 4
    {
        return Some("kinetis_k64f".to_string());
    }
    if sam3x_score >= 4
        && sam3x_score >= f4_score
        && sam3x_score >= f1_score
        && sam3x_score >= l1_score
        && sam3x_score >= l4_score
        && sam3x_score >= samd_score
        && sam3x_score >= k64_score
    {
        return Some("sam3x".to_string());
    }
    if samd_score >= 4
        && samd_score >= f4_score
        && samd_score >= f1_score
        && samd_score >= l1_score
        && samd_score >= l4_score
        && samd_score >= sam3x_score
        && samd_score >= k64_score
    {
        return Some("samd21".to_string());
    }
    let l4_cues = has(0x4000_8000) || (has(0x4000_7000) && has(0x4002_2000));
    let f3_bus = (has(0x5000_0000) || has(0x4002_0000)) && !has(0x5000_4000);
    let ahb2_or_v2_usart = ahb2_gpio || (usart_isr && !has(0x4001_0800));
    if l4_score >= 6 && l4_score >= f4_score && l4_score >= f1_score && l4_score >= l1_score {
        if cortex_m0_hint(cpu_arch, sp) {
            return Some("stm32f0".to_string());
        }
        if f3_bus && !l4_cues {
            return Some("stm32f3".to_string());
        }
        return Some("stm32l4".to_string());
    }
    if ahb2_gpio
        && has(0x4002_1000)
        && !has(0x4001_0800)
        && stm32_image
        && (usart_isr || has(0x4001_3800) || has(0x4002_2000))
    {
        if cortex_m0_hint(cpu_arch, sp) {
            return Some("stm32f0".to_string());
        }
        if f3_bus && !l4_cues {
            return Some("stm32f3".to_string());
        }
        return Some("stm32l4".to_string());
    }
    if stm32_image
        && !cortex_m0_hint(cpu_arch, sp)
        && has(0x4002_1000)
        && !has(0x4001_0800)
        && !has(0x4002_3800)
        && ahb2_or_v2_usart
        && f3_bus
        && !l4_cues
    {
        return Some("stm32f3".to_string());
    }
    if l1_score >= 6 && l1_score >= f4_score && l1_score >= f1_score {
        return Some("stm32l152".to_string());
    }
    if f4_score > f1_score && f4_score >= 2 {
        if (sp > 0x2002_0000 && sp <= 0x2003_0000) || image_len > 1024 * 1024 || has(0x4001_6800) {
            return Some("stm32f429".to_string());
        }
        if has(0x4002_8000) || has(0x4004_0000) {
            return Some("stm32f407".to_string());
        }
        return Some("stm32f405".to_string());
    }
    if f1_score >= 2 {
        if sp > 0x2000_0000 && sp <= 0x2000_5000 && image_len <= 64 * 1024 {
            return Some("stm32f103c8".to_string());
        }
        return Some("stm32f103".to_string());
    }
    None
}

fn label_k64(base: u32) -> Option<&'static str> {
    match base {
        0x4000_8000 => Some("DMA"),
        0x4002_0000 => Some("FTFE"),
        0x4002_1000 => Some("DMAMUX"),
        0x4002_4000 => Some("CAN0"),
        0x4002_C000 => Some("SPI0"),
        0x4002_D000 => Some("SPI1"),
        0x4003_2000 => Some("CRC"),
        0x4003_7000 => Some("PIT"),
        0x4003_8000 => Some("FTM0"),
        0x4003_9000 => Some("FTM1"),
        0x4003_A000 => Some("FTM2"),
        0x4003_B000 => Some("ADC0"),
        0x4003_D000 => Some("RTC"),
        0x4004_0000 => Some("LPTMR0"),
        0x4004_7000 => Some("SIM"),
        0x4004_8000 => Some("SIM"),
        0x4004_9000 => Some("PORTA"),
        0x4004_A000 => Some("PORTB"),
        0x4004_B000 => Some("PORTC"),
        0x4004_C000 => Some("PORTD"),
        0x4004_D000 => Some("PORTE"),
        0x4005_2000 => Some("WDOG"),
        0x4006_1000 => Some("EWM"),
        0x4006_4000 => Some("MCG"),
        0x4006_5000 => Some("OSC"),
        0x4006_6000 => Some("I2C0"),
        0x4006_7000 => Some("I2C1"),
        0x4006_A000 => Some("UART0"),
        0x4006_B000 => Some("UART1"),
        0x4006_C000 => Some("UART2"),
        0x4006_D000 => Some("UART3"),
        0x4007_2000 => Some("USB0"),
        0x4007_D000 => Some("PMC"),
        0x4007_E000 => Some("SMC"),
        0x4007_F000 => Some("RCM"),
        0x400B_B000 => Some("ADC1"),
        0x400C_0000 => Some("ENET"),
        0x400E_A000 => Some("UART4"),
        0x400E_B000 => Some("UART5"),
        0x400F_F000 => Some("GPIOA"),
        _ => None,
    }
}

fn label_wb_wl(base: u32) -> Option<&'static str> {
    match base {
        0x4000_0000 => Some("TIM2"),
        0x4000_0400 => Some("TIM3"),
        0x4000_2800 => Some("RTC"),
        0x4000_3800 => Some("SPI2"),
        0x4000_4400 => Some("USART2"),
        0x4000_6800 => Some("USB"),
        0x4000_6C00 => Some("USB_PMA"),
        0x4000_8000 => Some("LPUART1"),
        0x4001_3000 => Some("SPI1"),
        0x4001_3800 => Some("USART1"),
        0x4800_0000 => Some("GPIOA"),
        0x4800_0400 => Some("GPIOB"),
        0x4800_0800 => Some("GPIOC"),
        0x5800_0000 => Some("RCC"),
        0x5800_0400 => Some("PWR"),
        0x5800_4000 => Some("FLASH"),
        _ => None,
    }
}

fn label_f0_f3(base: u32) -> Option<&'static str> {
    match base {
        0x4000_0000 => Some("TIM2"),
        0x4000_0400 => Some("TIM3"),
        0x4000_3800 => Some("SPI2"),
        0x4000_4400 => Some("USART2"),
        0x4000_5C00 => Some("USB"),
        0x4000_6000 => Some("USB_PMA"),
        0x4001_3000 => Some("SPI1"),
        0x4001_3800 => Some("USART1"),
        0x4002_1000 => Some("RCC"),
        0x4002_2000 => Some("FLASH"),
        0x4800_0000 => Some("GPIOA"),
        0x4800_0400 => Some("GPIOB"),
        0x4800_0800 => Some("GPIOC"),
        0x5000_0000 => Some("ADC1"),
        _ => None,
    }
}

fn label_l4(base: u32) -> Option<&'static str> {
    match base {
        0x4000_2800 => Some("RTC"),
        0x4000_2C00 => Some("WWDG"),
        0x4000_3000 => Some("IWDG"),
        0x4000_4400 => Some("USART2"),
        0x4000_4800 => Some("USART3"),
        0x4000_4C00 => Some("UART4"),
        0x4000_3800 => Some("SPI2"),
        0x4000_5000 => Some("UART5"),
        0x4000_6800 => Some("USB"),
        0x4000_6C00 => Some("USB_PMA"),
        0x4000_7000 => Some("PWR"),
        0x4000_8000 => Some("LPUART1"),
        0x4001_0000 => Some("SYSCFG"),
        0x4001_0400 => Some("EXTI"),
        0x4001_3000 => Some("SPI1"),
        0x4001_3800 => Some("USART1"),
        0x4002_1000 => Some("RCC"),
        0x4002_2000 => Some("FLASH"),
        0x4002_3000 => Some("CRC"),
        0x4800_0000 => Some("GPIOA"),
        0x4800_0400 => Some("GPIOB"),
        0x4800_0800 => Some("GPIOC"),
        0x4800_0C00 => Some("GPIOD"),
        0x4800_1000 => Some("GPIOE"),
        0x4800_1400 => Some("GPIOF"),
        0x4800_1800 => Some("GPIOG"),
        0x4800_1C00 => Some("GPIOH"),
        _ => None,
    }
}

fn label_sam3x(base: u32) -> Option<&'static str> {
    match base {
        0x4009_8000 => Some("USART0"),
        0x4009_C000 => Some("USART1"),
        0x400A_0000 => Some("USART2"),
        0x400A_4000 => Some("USART3"),
        0x400E_0400 | 0x400E_0600 => Some("PMC"),
        0x400E_0800 => Some("UART"),
        0x400E_0E00 => Some("PIOA"),
        0x400E_1000 => Some("PIOB"),
        0x400E_1200 => Some("PIOC"),
        0x400E_1400 => Some("PIOD"),
        0x400E_1A50 => Some("WDT"),
        _ => None,
    }
}

fn label_samd(base: u32) -> Option<&'static str> {
    match base {
        0x4000_0400 => Some("PM"),
        0x4000_0800 => Some("SYSCTRL"),
        0x4000_0C00 => Some("GCLK"),
        0x4000_1000 => Some("WDT"),
        0x4000_1800 => Some("EIC"),
        0x4100_4400 => Some("PORT"),
        0x4200_0800 => Some("SERCOM0"),
        0x4200_0C00 => Some("SERCOM1"),
        0x4200_1000 => Some("SERCOM2"),
        0x4200_1400 => Some("SERCOM3"),
        0x4200_1800 => Some("SERCOM4"),
        0x4200_1C00 => Some("SERCOM5"),
        _ => None,
    }
}

fn label_l1(base: u32) -> Option<&'static str> {
    match base {
        0x4000_0000 => Some("TIM2"),
        0x4000_0400 => Some("TIM3"),
        0x4000_0800 => Some("TIM4"),
        0x4000_0C00 => Some("TIM5"),
        0x4000_2800 => Some("RTC"),
        0x4000_2C00 => Some("WWDG"),
        0x4000_3000 => Some("IWDG"),
        0x4000_3800 => Some("SPI2"),
        0x4000_3C00 => Some("SPI3"),
        0x4000_4400 => Some("USART2"),
        0x4000_4800 => Some("USART3"),
        0x4000_4C00 => Some("UART4"),
        0x4000_5000 => Some("UART5"),
        0x4000_5400 => Some("I2C1"),
        0x4000_5800 => Some("I2C2"),
        0x4000_7000 => Some("PWR"),
        0x4001_0000 => Some("SYSCFG"),
        0x4001_0400 => Some("EXTI"),
        0x4001_0800 => Some("TIM9"),
        0x4001_2C00 => Some("TIM1"),
        0x4001_3000 => Some("SPI1"),
        0x4001_3800 => Some("USART1"),
        0x4002_0000 => Some("GPIOA"),
        0x4002_0400 => Some("GPIOB"),
        0x4002_0800 => Some("GPIOC"),
        0x4002_0C00 => Some("GPIOD"),
        0x4002_1000 => Some("GPIOE"),
        0x4002_3000 => Some("CRC"),
        0x4002_3800 => Some("RCC"),
        0x4002_3C00 => Some("FLASH"),
        0x4002_6000 => Some("DMA1"),
        0x4002_6400 => Some("DMA2"),
        _ => None,
    }
}

pub fn label_peripheral(base: u32, is_f1: bool) -> Option<&'static str> {
    if is_f1 {
        return match base {
            0x4000_0000 => Some("TIM2"),
            0x4000_0400 => Some("TIM3"),
            0x4000_0800 => Some("TIM4"),
            0x4000_2800 => Some("RTC"),
            0x4000_2C00 => Some("WWDG"),
            0x4000_3000 => Some("IWDG"),
            0x4000_3800 => Some("SPI2"),
            0x4000_4400 => Some("USART2"),
            0x4000_4800 => Some("USART3"),
            0x4000_5400 => Some("I2C1"),
            0x4000_5800 => Some("I2C2"),
            0x4000_5C00 => Some("USB"),
            0x4000_6000 => Some("USB_PMA"),
            0x4000_7000 => Some("PWR"),
            0x4000_7400 => Some("DAC"),
            0x4001_0000 => Some("AFIO"),
            0x4001_0400 => Some("EXTI"),
            0x4001_0800 => Some("GPIOA"),
            0x4001_0C00 => Some("GPIOB"),
            0x4001_1000 => Some("GPIOC"),
            0x4001_1400 => Some("GPIOD"),
            0x4001_1800 => Some("GPIOE"),
            0x4001_2400 => Some("ADC1"),
            0x4001_2800 => Some("ADC2"),
            0x4001_2C00 => Some("TIM1"),
            0x4001_3000 => Some("SPI1"),
            0x4001_3800 => Some("USART1"),
            0x4002_0000 => Some("DMA1"),
            0x4002_0400 => Some("DMA2"),
            0x4002_1000 => Some("RCC"),
            0x4002_2000 => Some("FLASH"),
            0x4002_3000 => Some("CRC"),
            _ => None,
        };
    }
    match base {
        0x4000_0000 => Some("TIM2"),
        0x4000_0400 => Some("TIM3"),
        0x4000_0800 => Some("TIM4"),
        0x4000_0C00 => Some("TIM5"),
        0x4000_1000 => Some("TIM6"),
        0x4000_1400 => Some("TIM7"),
        0x4000_2800 => Some("RTC"),
        0x4000_2C00 => Some("WWDG"),
        0x4000_3000 => Some("IWDG"),
        0x4000_3800 => Some("SPI2"),
        0x4000_3C00 => Some("SPI3"),
        0x4000_4400 => Some("USART2"),
        0x4000_4800 => Some("USART3"),
        0x4000_4C00 => Some("UART4"),
        0x4000_5000 => Some("UART5"),
        0x4000_5400 => Some("I2C1"),
        0x4000_5800 => Some("I2C2"),
        0x4000_5C00 => Some("I2C3"),
        0x4000_6400 => Some("CAN1"),
        0x4000_6800 => Some("CAN2"),
        0x4000_7000 => Some("PWR"),
        0x4000_7400 => Some("DAC"),
        0x4000_7800 => Some("UART7"),
        0x4000_7C00 => Some("UART8"),
        0x4001_0000 => Some("TIM1"),
        0x4001_0400 => Some("TIM8"),
        0x4001_1000 => Some("USART1"),
        0x4001_1400 => Some("USART6"),
        0x4001_2000 => Some("ADC1"),
        0x4001_2C00 => Some("SDIO"),
        0x4001_3000 => Some("SPI1"),
        0x4001_3800 => Some("SYSCFG"),
        0x4001_3C00 => Some("EXTI"),
        0x4001_4000 => Some("TIM9"),
        0x4001_4400 => Some("TIM10"),
        0x4001_4800 => Some("TIM11"),
        0x4001_6800 => Some("LTDC"),
        0x4002_0000 => Some("GPIOA"),
        0x4002_0400 => Some("GPIOB"),
        0x4002_0800 => Some("GPIOC"),
        0x4002_0C00 => Some("GPIOD"),
        0x4002_1000 => Some("GPIOE"),
        0x4002_1400 => Some("GPIOF"),
        0x4002_1800 => Some("GPIOG"),
        0x4002_1C00 => Some("GPIOH"),
        0x4002_2000 => Some("GPIOI"),
        0x4002_3000 => Some("CRC"),
        0x4002_3800 => Some("RCC"),
        0x4002_3C00 => Some("FLASH"),
        0x4002_6000 => Some("DMA1"),
        0x4002_6400 => Some("DMA2"),
        0x4002_8000 => Some("ETH"),
        0x4004_0000 => Some("OTG_HS"),
        0x5000_0000 => Some("OTG_FS"),
        0x5006_0800 => Some("RNG"),
        _ => None,
    }
}

pub fn format_inspect_text(report: &InspectReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "format: {}", report.format.as_str());
    let _ = writeln!(out, "base: {:#010x}", report.base);
    let _ = writeln!(out, "size: {} bytes ({:#x})", report.size, report.size);
    if let Some(entry) = report.entry {
        let _ = writeln!(out, "entry: {entry:#010x}");
    }
    let _ = writeln!(out, "segments: {}", report.segments.len());
    for (i, (start, end)) in report.segments.iter().enumerate() {
        let _ = writeln!(
            out,
            "  [{i}] {start:#010x}..{end:#010x} ({} bytes)",
            end.saturating_sub(*start)
        );
    }
    if let Some(vec) = &report.vector {
        let thumb = if vec.thumb { "Thumb" } else { "non-Thumb" };
        let _ = writeln!(out, "vector_table: {:#010x}", vec.address);
        let _ = writeln!(out, "  initial_sp: {:#010x}", vec.initial_sp);
        let _ = writeln!(
            out,
            "  reset_vector: {:#010x} ({thumb}, target {:#010x})",
            vec.reset_vector, vec.reset_pc
        );
    }
    if report.vector_candidates.len() > 1 {
        let _ = writeln!(out, "vector_candidates: {}", report.vector_candidates.len());
        for candidate in &report.vector_candidates {
            let _ = writeln!(
                out,
                "  {:#010x} sp {:#010x} reset {:#010x}",
                candidate.address, candidate.initial_sp, candidate.reset_pc
            );
        }
    }
    let _ = writeln!(
        out,
        "suggested_chip: {}",
        report.suggested_chip.as_deref().unwrap_or("unknown")
    );
    let _ = writeln!(out, "usb_otg_fs: {}", report.has_usb_otg_fs);
    let _ = writeln!(out, "usb_fs: {}", report.has_usb_fs);
    let _ = writeln!(
        out,
        "peripherals ({} unique 1 KiB windows):",
        report.peripherals.len()
    );
    for hit in report.peripherals.iter().take(24) {
        match hit.label {
            Some(name) => {
                let _ = writeln!(out, "  {:#010x}  {:>4}x  {name}", hit.base, hit.count);
            }
            None => {
                let _ = writeln!(out, "  {:#010x}  {:>4}x", hit.base, hit.count);
            }
        }
    }
    out
}

pub fn format_inspect_json(report: &InspectReport) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"format\": \"{}\",", report.format.as_str());
    let _ = writeln!(out, "  \"base\": {},", report.base);
    let _ = writeln!(out, "  \"base_hex\": \"{:#010x}\",", report.base);
    let _ = writeln!(out, "  \"size\": {},", report.size);
    match report.entry {
        Some(e) => {
            let _ = writeln!(out, "  \"entry\": \"{e:#010x}\",");
        }
        None => {
            let _ = writeln!(out, "  \"entry\": null,");
        }
    }
    let _ = write!(out, "  \"segments\": [");
    for (i, (start, end)) in report.segments.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{{\"start\": \"{start:#010x}\", \"end\": \"{end:#010x}\", \"size\": {}}}",
            end.saturating_sub(*start)
        );
    }
    out.push_str("],\n");
    match &report.vector {
        Some(v) => {
            let _ = writeln!(
                out,
                "  \"vector\": {{\"address\": \"{:#010x}\", \"initial_sp\": \"{:#010x}\", \"reset_vector\": \"{:#010x}\", \"reset_pc\": \"{:#010x}\", \"thumb\": {}}},",
                v.address, v.initial_sp, v.reset_vector, v.reset_pc, v.thumb
            );
        }
        None => {
            let _ = writeln!(out, "  \"vector\": null,");
        }
    }
    let _ = write!(out, "  \"vector_candidates\": [");
    for (i, candidate) in report.vector_candidates.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{{\"address\": \"{:#010x}\", \"initial_sp\": \"{:#010x}\", \"reset_vector\": \"{:#010x}\", \"reset_pc\": \"{:#010x}\", \"thumb\": {}}}",
            candidate.address,
            candidate.initial_sp,
            candidate.reset_vector,
            candidate.reset_pc,
            candidate.thumb
        );
    }
    out.push_str("],\n");
    match &report.suggested_chip {
        Some(chip) => {
            let _ = writeln!(out, "  \"suggested_chip\": \"{chip}\",");
        }
        None => {
            let _ = writeln!(out, "  \"suggested_chip\": null,");
        }
    }
    let _ = writeln!(out, "  \"usb_otg_fs\": {},", report.has_usb_otg_fs);
    let _ = writeln!(out, "  \"usb_fs\": {},", report.has_usb_fs);
    out.push_str("  \"peripherals\": [");
    for (i, hit) in report.peripherals.iter().take(32).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let label = match hit.label {
            Some(l) => format!("\"{l}\""),
            None => "null".to_string(),
        };
        let _ = write!(
            out,
            "{{\"base\": \"{:#010x}\", \"count\": {}, \"label\": {label}}}",
            hit.base, hit.count
        );
    }
    out.push_str("]\n}\n");
    out
}

/// Generate a valid starter YAML config from an inspection report.
pub fn generate_init_yaml(
    report: &InspectReport,
    chip_override: Option<&str>,
    name: &str,
    include_usb_cdc: bool,
) -> Result<String, String> {
    let chip = chip_override
        .or(report.suggested_chip.as_deref())
        .ok_or_else(|| {
            "could not detect a built-in chip profile; pass --chip <profile> (e.g. stm32f405, stm32f407, stm32f429, stm32f103, stm32l152, stm32l4, stm32f0, stm32f3, stm32wb, stm32wl, sam3x, samd21, kinetis_k64f, lpc1768)"
                .to_string()
        })?;
    let cpu = match chip {
        "stm32f405" | "stm32f407" | "stm32f429" | "stm32l4" | "stm32l476" | "stm32l432"
        | "stm32f3" | "stm32f303" | "stm32wb" | "stm32wl" | "kinetis_k64f" | "mk64f12" => {
            "cortex-m4f"
        }
        "stm32f103" | "stm32f103c8" | "gd32f103" | "stm32l152" | "stm32l1" | "sam3x"
        | "sam3x8e" | "lpc1768" | "lpc1769" | "lpc17xx" => "cortex-m3",
        "stm32f0" | "stm32f030" | "samd21" | "samd" | "samr21" => "cortex-m0",
        other => {
            return Err(format!(
                "unsupported chip profile {other} (expected stm32f405, stm32f407, stm32f429, stm32f103, stm32f103c8, gd32f103, stm32l152, stm32l1, stm32l4, stm32l476, stm32l432, stm32f0, stm32f030, stm32f3, stm32f303, stm32wb, stm32wl, sam3x, sam3x8e, samd21, samd, samr21, kinetis_k64f, mk64f12, lpc1768, lpc1769, lpc17xx)"
            ));
        }
    };
    let is_f4 = chip.starts_with("stm32f4");
    let vector_base = report
        .vector
        .as_ref()
        .map(|vec| vec.address)
        .unwrap_or(report.base);
    let load_base = if report.base == 0 && profile_flash_base(chip) != 0 {
        profile_flash_base(chip)
    } else {
        report.base
    };
    let needed_kb = image_flash_kb(report, chip);
    let default_kb = profile_flash_kb(chip);
    let mut out = String::new();
    let _ = writeln!(out, "name: {name}");
    let _ = writeln!(out, "arch: cortex-m");
    let _ = writeln!(out, "chip: {chip}");
    let _ = writeln!(out, "cpu: {cpu}");
    if needed_kb > default_kb {
        let _ = writeln!(out, "chip_config:");
        let _ = writeln!(out, "  flash_kb: {needed_kb}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "load:");
    let _ = writeln!(out, "  base: {load_base:#010x}");
    let _ = writeln!(out);
    let _ = writeln!(out, "boot:");
    let _ = writeln!(out, "  mode: vector");
    let _ = writeln!(out, "  vector_base: {vector_base:#010x}");
    let _ = writeln!(out);
    let _ = writeln!(out, "clock:");
    let _ = writeln!(out, "  virtual_us: true");
    if is_f4 && (include_usb_cdc || report.has_usb_otg_fs) {
        let _ = writeln!(out);
        let _ = writeln!(out, "devices:");
        let _ = writeln!(
            out,
            "  - {{name: usb_cdc, kind: usb_cdc, peripheral: otg_fs}}"
        );
    } else if report.has_usb_fs {
        let _ = writeln!(out);
        let _ = writeln!(out, "devices:");
        let _ = writeln!(
            out,
            "  - {{name: usb_cdc, kind: usb_cdc, peripheral: usb}}"
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "run:");
    let _ = writeln!(out, "  execution: block");
    let _ = writeln!(out, "  timeout_ms: 5000");
    let _ = writeln!(out, "  max_instructions: 30000000");
    let _ = writeln!(out, "  halt_on_bkpt: true");
    let _ = writeln!(out);
    let _ = writeln!(out, "poll:");
    let _ = writeln!(out, "  enabled: true");
    let _ = writeln!(out, "  threshold: 8");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ihex_record(addr: u16, rec_type: u8, data: &[u8]) -> String {
        let mut bytes = Vec::with_capacity(4 + data.len());
        bytes.push(data.len() as u8);
        bytes.push((addr >> 8) as u8);
        bytes.push((addr & 0xFF) as u8);
        bytes.push(rec_type);
        bytes.extend_from_slice(data);
        let sum: u8 = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        let cksum = sum.wrapping_neg();
        let mut line = String::from(":");
        for b in bytes {
            let _ = write!(line, "{b:02X}");
        }
        let _ = writeln!(line, "{cksum:02X}");
        line
    }

    fn make_elf32(segments: &[(u32, &[u8])], entry: u32) -> Vec<u8> {
        let phoff: u32 = 52;
        let phentsize: u16 = 32;
        let phnum: u16 = segments.len() as u16;
        let data_start = phoff as usize + (phentsize as usize) * segments.len();
        let mut out = vec![0u8; data_start];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[4] = ELF_CLASS_32;
        out[5] = ELF_DATA_LSB;
        out[6] = 1;
        out[16..18].copy_from_slice(&2u16.to_le_bytes());
        out[18..20].copy_from_slice(&EM_ARM.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..28].copy_from_slice(&entry.to_le_bytes());
        out[28..32].copy_from_slice(&phoff.to_le_bytes());
        out[40..42].copy_from_slice(&52u16.to_le_bytes());
        out[42..44].copy_from_slice(&phentsize.to_le_bytes());
        out[44..46].copy_from_slice(&phnum.to_le_bytes());

        for (i, &(addr, data)) in segments.iter().enumerate() {
            let p_offset = out.len() as u32;
            out.extend_from_slice(data);
            let off = phoff as usize + i * (phentsize as usize);
            out[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&p_offset.to_le_bytes());
            out[off + 8..off + 12].copy_from_slice(&addr.to_le_bytes());
            out[off + 12..off + 16].copy_from_slice(&addr.to_le_bytes());
            out[off + 16..off + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out[off + 20..off + 24].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out[off + 24..off + 28].copy_from_slice(&5u32.to_le_bytes());
        }
        out
    }

    fn make_elf32_with_flags(segments: &[(u32, u32, u32, &[u8])], entry: u32) -> Vec<u8> {
        let phoff: u32 = 52;
        let phentsize: u16 = 32;
        let phnum: u16 = segments.len() as u16;
        let data_start = phoff as usize + (phentsize as usize) * segments.len();
        let mut out = vec![0u8; data_start];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[4] = ELF_CLASS_32;
        out[5] = ELF_DATA_LSB;
        out[6] = 1;
        out[16..18].copy_from_slice(&2u16.to_le_bytes());
        out[18..20].copy_from_slice(&EM_ARM.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[24..28].copy_from_slice(&entry.to_le_bytes());
        out[28..32].copy_from_slice(&phoff.to_le_bytes());
        out[40..42].copy_from_slice(&52u16.to_le_bytes());
        out[42..44].copy_from_slice(&phentsize.to_le_bytes());
        out[44..46].copy_from_slice(&phnum.to_le_bytes());

        for (i, &(vaddr, paddr, flags, data)) in segments.iter().enumerate() {
            let p_offset = out.len() as u32;
            out.extend_from_slice(data);
            let off = phoff as usize + i * (phentsize as usize);
            out[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            out[off + 4..off + 8].copy_from_slice(&p_offset.to_le_bytes());
            out[off + 8..off + 12].copy_from_slice(&vaddr.to_le_bytes());
            out[off + 12..off + 16].copy_from_slice(&paddr.to_le_bytes());
            out[off + 16..off + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            let memsz = if flags & PF_W != 0 {
                (data.len() as u32).saturating_add(0x100)
            } else {
                data.len() as u32
            };
            out[off + 20..off + 24].copy_from_slice(&memsz.to_le_bytes());
            out[off + 24..off + 28].copy_from_slice(&flags.to_le_bytes());
        }
        out
    }

    #[test]
    fn loads_ihex_with_extended_linear_address_and_ff_gaps() {
        let mut hex = String::new();
        hex.push_str(&make_ihex_record(0, 0x04, &[0x08, 0x00]));
        hex.push_str(&make_ihex_record(0x0000, 0x00, &[0x11, 0x22, 0x33, 0x44]));
        hex.push_str(&make_ihex_record(0x0008, 0x00, &[0xAA, 0xBB]));
        hex.push_str(&make_ihex_record(0, 0x05, &[0x08, 0x00, 0x00, 0x09]));
        hex.push_str(&make_ihex_record(0, 0x01, &[]));

        let loaded = load_firmware(hex.as_bytes(), 0x0800_0000).expect("parse ihex");
        assert_eq!(loaded.format, FirmwareFormat::IntelHex);
        assert_eq!(loaded.base, 0x0800_0000);
        assert_eq!(loaded.entry, Some(0x0800_0009));
        assert_eq!(
            loaded.image,
            vec![0x11, 0x22, 0x33, 0x44, 0xFF, 0xFF, 0xFF, 0xFF, 0xAA, 0xBB]
        );
        assert_eq!(
            loaded.segments,
            vec![(0x0800_0000, 0x0800_0004), (0x0800_0008, 0x0800_000A)]
        );
    }

    #[test]
    fn loads_elf32_arm_segments_and_fills_gaps() {
        let seg0 = [0x00, 0x00, 0x02, 0x20, 0x09, 0x00, 0x00, 0x08];
        let seg1 = [0xDE, 0xAD, 0xBE, 0xEF];
        let elf = make_elf32(&[(0x0800_0000, &seg0), (0x0800_0010, &seg1)], 0x0800_0009);

        let loaded = load_firmware(&elf, 0x0800_0000).expect("parse elf32");
        assert_eq!(loaded.format, FirmwareFormat::Elf32);
        assert_eq!(loaded.base, 0x0800_0000);
        assert_eq!(loaded.entry, Some(0x0800_0009));
        assert_eq!(loaded.image.len(), 0x14);
        assert_eq!(&loaded.image[0..8], &seg0);
        assert_eq!(&loaded.image[8..16], &[0xFF; 8]);
        assert_eq!(&loaded.image[16..20], &seg1);
    }

    #[test]
    fn loads_raw_binary_unchanged() {
        let raw = vec![0x00, 0x20, 0x00, 0x20, 0x09, 0x00, 0x00, 0x08];
        let loaded = load_firmware(&raw, 0x0800_4000).expect("raw");
        assert_eq!(loaded.format, FirmwareFormat::RawBin);
        assert_eq!(loaded.base, 0x0800_4000);
        assert_eq!(loaded.image, raw);
    }

    #[test]
    fn inspect_and_init_detect_f4_peripherals_and_vectors() {
        let mut blob = Vec::new();
        for w in [
            0x2002_0000u32,
            0x0800_0101u32,
            0x4002_3800u32,
            0x4002_3C00u32,
            0x4001_1000u32,
            0x5000_0000u32,
        ] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&blob, None).expect("inspect");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f405"));
        assert!(report.has_usb_otg_fs);
        let vec = report.vector.as_ref().expect("vector");
        assert_eq!(vec.initial_sp, 0x2002_0000);
        assert_eq!(vec.reset_pc, 0x0800_0100);
        assert!(vec.thumb);

        let yaml = generate_init_yaml(&report, None, "probe-test", false).expect("init yaml");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap())
            .expect("generated yaml must parse");
        assert_eq!(parsed.chip.as_deref(), Some("stm32f405"));
        assert!(parsed.clock.virtual_us);
    }

    #[test]
    fn infer_raw_bin_base_keeps_default_base_when_reset_aligns_to_page() {
        let mut raw = vec![0u8; 0x1_0000];
        // Vector table at offset 0 whose Reset_Handler starts at 0x0800_C001:
        // mapping at 0x0800_C000 would place Reset_Handler on top of the vector table.
        raw[0..4].copy_from_slice(&0x2000_0800u32.to_le_bytes());
        raw[4..8].copy_from_slice(&0x0800_C001u32.to_le_bytes());
        raw[8..12].copy_from_slice(&0x0800_D001u32.to_le_bytes());
        raw[12..16].copy_from_slice(&0x0800_D011u32.to_le_bytes());
        assert_eq!(infer_raw_bin_base(&raw), DEFAULT_FLASH_BASE);
    }

    #[test]
    fn inspect_and_init_detect_kinetis_k64_uart_and_clock() {
        let mut blob = Vec::new();
        for w in [
            0x2000_1000u32,
            0x0000_0101u32,
            0x4006_A000u32,
            0x4006_4000u32,
            0x4004_7000u32,
            0x4005_2000u32,
            0x400F_F000u32,
        ] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&blob, Some(0)).expect("inspect");
        assert_eq!(report.suggested_chip.as_deref(), Some("kinetis_k64f"));
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x4006_A000 && hit.label == Some("UART0")));
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x4006_4000 && hit.label == Some("MCG")));
        let yaml = generate_init_yaml(&report, None, "k64", false).expect("init yaml");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("kinetis_k64f"));
        assert_eq!(parsed.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(parsed.load_base, 0);
        assert!(parsed.memory.iter().any(|region| region.name == "uart0"));
        assert!(parsed.memory.iter().any(|region| region.name == "wdog"));
    }

    #[test]
    fn inspect_and_init_detect_l1_rcc_gpio_and_usart1() {
        let mut blob = Vec::new();
        for w in [
            0x2001_4000u32,
            0x0800_0101u32,
            0x4002_3800u32,
            0x4002_0000u32,
            0x4001_3800u32,
            0x4001_0400u32,
            0x4002_3C00u32,
        ] {
            blob.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&blob, None).expect("inspect");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l152"));
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x4002_3800 && hit.label == Some("RCC")));
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x4001_3800 && hit.label == Some("USART1")));
        let yaml = generate_init_yaml(&report, None, "l1", false).expect("init yaml");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("stm32l152"));
        assert_eq!(parsed.cpu.as_deref(), Some("cortex-m3"));
        let rcc = parsed.memory.iter().find(|region| region.name == "rcc").unwrap();
        assert_eq!(rcc.peripheral.as_deref(), Some("stm32l1_rcc"));
        assert_eq!(rcc.base, 0x4002_3800);
    }

    #[test]
    fn inspect_and_init_detect_l4_sam3x_and_samd_clock_windows() {
        let mut l4 = Vec::new();
        for w in [
            0x2001_0000u32,
            0x0800_0101u32,
            0x4002_1000u32,
            0x4002_2000u32,
            0x4001_3800u32,
            0x4800_0000u32,
            0x4800_0400u32,
        ] {
            l4.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&l4, None).expect("l4");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        let yaml = generate_init_yaml(&report, None, "l4", false).expect("init l4");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("stm32l4"));
        assert_eq!(
            parsed
                .memory
                .iter()
                .find(|region| region.name == "rcc")
                .unwrap()
                .peripheral
                .as_deref(),
            Some("stm32l4_rcc")
        );

        let mut sam3 = Vec::new();
        for w in [0x2001_0000u32, 0x0008_0101u32, 0x400E_0600u32, 0x400E_0800u32] {
            sam3.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&sam3, Some(0x0008_0000)).expect("sam3x");
        assert_eq!(report.suggested_chip.as_deref(), Some("sam3x"));
        let yaml = generate_init_yaml(&report, None, "sam3", false).expect("init sam3");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.load_base, 0x0008_0000);
        assert!(parsed.memory.iter().any(|region| region.name == "pmc"));

        let mut samd = Vec::new();
        for w in [
            0x2000_4000u32,
            0x0000_0101u32,
            0x4000_0800u32,
            0x4000_0C00u32,
            0x4100_4400u32,
        ] {
            samd.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&samd, Some(0)).expect("samd");
        assert_eq!(report.suggested_chip.as_deref(), Some("samd21"));
        let yaml = generate_init_yaml(&report, None, "samd", false).expect("init samd");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.cpu.as_deref(), Some("cortex-m0"));
        assert!(parsed.memory.iter().any(|region| region.name == "gclk"));
    }

    #[test]
    fn init_sizes_flash_to_the_loaded_extent_and_finds_a_shifted_vector_table() {
        let mut blob = vec![0u8; 300 * 1024];
        blob[0..4].copy_from_slice(&0x2000_8000u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        blob[16..20].copy_from_slice(&0x4002_1000u32.to_le_bytes());
        blob[20..24].copy_from_slice(&0x4002_2000u32.to_le_bytes());
        blob[24..28].copy_from_slice(&0x4001_3800u32.to_le_bytes());
        let report = inspect_firmware(&blob, None).expect("large f1");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f103"));
        let yaml = generate_init_yaml(&report, None, "wide", false).expect("init wide");
        assert!(yaml.contains("flash_kb: 300"), "{yaml}");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        let flash = parsed
            .memory
            .iter()
            .find(|region| region.name == "flash")
            .unwrap();
        assert!(flash.size >= 300 * 1024, "{}", flash.size);

        let mut header = vec![0xFFu8; 0x80];
        header[0..4].copy_from_slice(b"\x7fELF");
        let mut vectors = vec![0u8; 0x120];
        vectors[0..4].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        vectors[4..8].copy_from_slice(&0x0800_4101u32.to_le_bytes());
        vectors[8..12].copy_from_slice(&0x0800_4101u32.to_le_bytes());
        let elf = make_elf32(
            &[(0x0800_0000, &header), (0x0800_4000, &vectors)],
            0x0800_4101,
        );
        let report = inspect_firmware(&elf, None).expect("shifted");
        let vec = report.vector.as_ref().expect("vector");
        assert_eq!(vec.address, 0x0800_4000);
        assert_eq!(vec.initial_sp, 0x2000_4000);
        assert_eq!(vec.reset_pc, 0x0800_4100);
        let yaml = generate_init_yaml(&report, Some("stm32f103"), "shift", false).expect("yaml");
        assert!(yaml.contains("vector_base: 0x08004000"), "{yaml}");
    }

    #[test]
    fn stm32_images_at_08000000_are_not_detected_as_samd_from_tim_windows() {
        let mut blob = vec![0u8; 771 * 1024];
        blob[0..4].copy_from_slice(&0x2001_0000u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        blob[16..20].copy_from_slice(&0x4000_0800u32.to_le_bytes());
        blob[20..24].copy_from_slice(&0x4000_0C00u32.to_le_bytes());
        blob[24..28].copy_from_slice(&0x4002_1000u32.to_le_bytes());
        blob[28..32].copy_from_slice(&0x4002_2000u32.to_le_bytes());
        blob[32..36].copy_from_slice(&0x4001_3800u32.to_le_bytes());
        blob[36..40].copy_from_slice(&0x4800_0000u32.to_le_bytes());
        let report = inspect_firmware(&blob, None).expect("stm32 image");
        assert_eq!(report.base, 0x0800_0000);
        assert_ne!(report.suggested_chip.as_deref(), Some("samd21"));
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        let yaml = generate_init_yaml(&report, None, "stm32", false).expect("init");
        assert!(!yaml.contains("flash_kb: 131826"), "{yaml}");
        assert!(!yaml.contains("chip: samd21"), "{yaml}");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        let flash = parsed
            .memory
            .iter()
            .find(|region| region.name == "flash")
            .unwrap();
        assert_eq!(flash.base, 0x0800_0000);
        assert!(flash.size <= 1024 * 1024, "{}", flash.size);

        let forced = generate_init_yaml(&report, Some("samd21"), "forced", false).expect("forced");
        assert!(
            !forced.contains("flash_kb: 131826"),
            "mismatched flash base must not inflate flash_kb: {forced}"
        );
        if let Some(line) = forced.lines().find(|line| line.contains("flash_kb:")) {
            let kb: u32 = line
                .split(':')
                .nth(1)
                .unwrap()
                .trim()
                .parse()
                .expect("flash_kb");
            assert!(kb < 2048, "absurd flash_kb {kb} in {forced}");
        }
    }

    #[test]
    fn samd_images_at_zero_still_detect_from_sysctrl_gclk_and_port() {
        let mut samd = Vec::new();
        for w in [
            0x2000_4000u32,
            0x0000_0101u32,
            0x4000_0800u32,
            0x4000_0C00u32,
            0x4100_4400u32,
        ] {
            samd.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&samd, Some(0)).expect("samd");
        assert_eq!(report.suggested_chip.as_deref(), Some("samd21"));
        let yaml = generate_init_yaml(&report, None, "samd", false).expect("init samd");
        assert!(!yaml.contains("flash_kb:"), "{yaml}");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.load_base, 0);
        let flash = parsed
            .memory
            .iter()
            .find(|region| region.name == "flash")
            .unwrap();
        assert_eq!(flash.base, 0);
        assert_eq!(flash.size, 256 * 1024);

        let mut samr = Vec::new();
        for w in [
            0x2000_4000u32,
            0x0000_0101u32,
            0x4000_0400u32,
            0x4000_0800u32,
            0x4000_0C00u32,
            0x4100_4400u32,
        ] {
            samr.extend_from_slice(&w.to_le_bytes());
        }
        let report = inspect_firmware(&samr, Some(0)).expect("samr21");
        assert_eq!(report.suggested_chip.as_deref(), Some("samd21"));
        let yaml = generate_init_yaml(&report, Some("samr21"), "samr", false).expect("init samr");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("samr21"));
        assert_eq!(parsed.load_base, 0);
    }

    #[test]
    fn chip_labels_name_l4_rcc_and_samd_gclk() {
        assert_eq!(label_for_chip("stm32l4", 0x4002_1000), Some("RCC"));
        assert_eq!(label_for_chip("stm32l476", 0x4002_1000), Some("RCC"));
        assert_eq!(label_for_chip("stm32l4", 0x4000_4C00), Some("UART4"));
        assert_eq!(label_for_chip("stm32l4", 0x4000_5000), Some("UART5"));
        assert_eq!(label_for_chip("stm32l4", 0x4000_8000), Some("LPUART1"));
        assert_eq!(label_for_chip("stm32l4", 0x4000_6800), Some("USB"));
        assert_eq!(label_for_chip("stm32l4", 0x4000_6C00), Some("USB_PMA"));
        assert_eq!(label_for_chip("stm32wb", 0x4000_6800), Some("USB"));
        assert_eq!(label_for_chip("stm32wb", 0x4000_6C00), Some("USB_PMA"));
        assert_eq!(label_for_chip("stm32f0", 0x4000_5C00), Some("USB"));
        assert_eq!(label_for_chip("stm32f103", 0x4000_5C00), Some("USB"));
        let l4_usb = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4800_0000,
            0x4000_8000,
            0x4000_6800,
        ]);
        let report = inspect_firmware(&l4_usb, None).expect("l4 usb");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        assert!(report.has_usb_fs);
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x4000_6800 && hit.label == Some("USB")));
        assert_eq!(label_for_chip("stm32l432", 0x4000_4C00), Some("UART4"));
        assert_eq!(label_for_chip("samd21", 0x4000_0C00), Some("GCLK"));
        assert_eq!(label_for_chip("samr21", 0x4000_0800), Some("SYSCTRL"));
        assert_eq!(label_for_chip("samd21", 0x4200_0800), Some("SERCOM0"));
        assert_eq!(label_for_chip("samr21", 0x4200_1C00), Some("SERCOM5"));
        assert_eq!(label_for_chip("stm32f405", 0x4002_1000), Some("GPIOE"));
        assert_eq!(label_for_chip("stm32f405", 0x4000_0C00), Some("TIM5"));
        assert_eq!(label_for_chip("stm32wb", 0x5800_0000), Some("RCC"));
        assert_eq!(label_for_chip("stm32wl", 0x5800_0000), Some("RCC"));
        assert_eq!(label_for_chip("stm32f0", 0x4800_0000), Some("GPIOA"));
        assert_eq!(label_for_chip("stm32f3", 0x4002_1000), Some("RCC"));
    }

    fn blob_with_words(words: &[u32]) -> Vec<u8> {
        let mut blob = Vec::new();
        for word in words {
            blob.extend_from_slice(&word.to_le_bytes());
        }
        blob
    }

    #[test]
    fn inspect_detects_f103_l4_f0_f3_and_5800_rcc_families() {
        let mut f103 = blob_with_words(&[
            0x2000_C000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_0800,
        ]);
        f103.resize(80 * 1024, 0);
        let report = inspect_firmware(&f103, None).expect("f103");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f103"));

        let l4 = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0000,
            0x4000_8000,
        ]);
        let report = inspect_firmware(&l4, None).expect("l4");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        let yaml = generate_init_yaml(&report, None, "l4", false).expect("init l4");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("stm32l4"));

        let f0 = blob_with_words(&[
            0x2000_2000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0000,
        ]);
        let report = inspect_firmware(&f0, None).expect("f0");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f0"));
        let yaml = generate_init_yaml(&report, None, "f0", false).expect("init f0");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.cpu.as_deref(), Some("cortex-m0"));
        assert_eq!(
            parsed
                .memory
                .iter()
                .find(|region| region.name == "gpioa")
                .unwrap()
                .base,
            0x4800_0000
        );

        let f3 = blob_with_words(&[
            0x2000_C000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0000,
            0x5000_0000,
        ]);
        let report = inspect_firmware(&f3, None).expect("f3");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f3"));
        let yaml = generate_init_yaml(&report, None, "f3", false).expect("init f3");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(parsed.chip.as_deref(), Some("stm32f3"));

        let wb = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5800_0400,
            0x4800_0000,
            0x4001_3800,
            0x4001_381C,
        ]);
        let report = inspect_firmware(&wb, None).expect("wb");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wb"));
        assert!(report
            .peripherals
            .iter()
            .any(|hit| hit.base == 0x5800_0000 && hit.label == Some("RCC")));
        let yaml = generate_init_yaml(&report, None, "wb", false).expect("init wb");
        let parsed = crate::config::parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert_eq!(
            parsed
                .memory
                .iter()
                .find(|region| region.name == "rcc")
                .unwrap()
                .base,
            0x5800_0000
        );

        let wl = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5801_0000,
            0x4800_0000,
            0x4001_3800,
        ]);
        let report = inspect_firmware(&wl, None).expect("wl");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wl"));
    }

    #[test]
    fn inspect_detects_ahb2_gpio_from_movw_and_dma1_without_breaking_l4_or_f103() {
        let mut f3 = blob_with_words(&[0x2001_0000, 0x0800_0101, 0x4002_1000, 0x4002_0000]);
        f3.extend_from_slice(&0xF04Fu16.to_le_bytes());
        f3.extend_from_slice(&0x4090u16.to_le_bytes());
        let report = inspect_firmware(&f3, None).expect("f3 mov.w");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f3"));
        assert!(report.peripherals.iter().any(|hit| hit.base == 0x4800_0000));

        let l4 = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0000,
            0x4000_8000,
            0x4002_0000,
        ]);
        let report = inspect_firmware(&l4, None).expect("l4 dma1");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));

        let mut f103 = blob_with_words(&[
            0x2000_C000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_0800,
            0x4002_0000,
        ]);
        f103.resize(80 * 1024, 0);
        let report = inspect_firmware(&f103, None).expect("f103 dma1");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f103"));
    }

    #[test]
    fn inspect_detects_ahb2_gpio_and_5800_windows_without_port_a() {
        let gpiob = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0400,
        ]);
        let report = inspect_firmware(&gpiob, None).expect("gpiob");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        assert!(!report.peripherals.iter().any(|hit| hit.base == 0x4800_0000));

        let pwr = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5800_0400,
            0x4800_0400,
            0x4001_3800,
        ]);
        let report = inspect_firmware(&pwr, None).expect("pwr");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wb"));
        assert!(report.peripherals.iter().any(|hit| hit.base == 0x5800_0000));

        let flash = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5800_4000,
            0x4800_0800,
            0x4001_3800,
        ]);
        let report = inspect_firmware(&flash, None).expect("flash");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wl"));
        assert!(report.peripherals.iter().any(|hit| hit.base == 0x5800_0000));
    }

    #[test]
    fn guess_chip_weighs_5800_hits_against_f4_and_l4_rcc() {
        let mut f429 = blob_with_words(&[
            0x2003_0000,
            0x0800_0101,
            0x4002_3800,
            0x4002_3C00,
            0x4001_1000,
            0x4001_6800,
            0x5801_0000,
        ]);
        f429.resize(64 * 1024, 0);
        let report = inspect_firmware(&f429, None).expect("f429 stray");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f429"));

        let l4 = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4800_0400,
            0x5800_F000,
        ]);
        let report = inspect_firmware(&l4, None).expect("l4 stray");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));

        let wb = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5800_0400,
            0x5800_0800,
            0x4800_0400,
            0x4001_3800,
        ]);
        let report = inspect_firmware(&wb, None).expect("wb cues");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wb"));

        let wl = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0000,
            0x5800_4000,
            0x5801_0000,
            0x4800_0400,
            0x4001_3800,
        ]);
        let report = inspect_firmware(&wl, None).expect("wl cues");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wl"));
    }

    #[test]
    fn elf_m0_attributes_select_f0_over_l4() {
        let mut vectors = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4800_0000,
        ]);
        vectors.resize(0x40, 0);
        let mut elf = make_elf32(&[(0x0800_0000, &vectors)], 0x0800_0009);
        // Minimal section table with .ARM.attributes Tag_CPU_arch = 11 (v6-M).
        let shstr = b"\0.ARM.attributes\0.shstrtab\0";
        let mut attrs = vec![b'A'];
        let vendor = {
            let mut body = b"aeabi\0".to_vec();
            body.push(1); // File subsection
            let mut file = Vec::new();
            file.extend_from_slice(&0u32.to_le_bytes()); // length patched later
            file.push(6); // Tag_CPU_arch
            file.push(11);
            let file_len = (file.len() as u32).to_le_bytes();
            file[0..4].copy_from_slice(&file_len);
            body.extend_from_slice(&file);
            body
        };
        let vendor_len = (vendor.len() as u32 + 4).to_le_bytes();
        attrs.extend_from_slice(&vendor_len);
        attrs.extend_from_slice(&vendor);

        let shoff = elf.len() as u32;
        let shstr_off = shoff + 40 * 3;
        let attr_off = shstr_off + shstr.len() as u32;
        elf[32..36].copy_from_slice(&shoff.to_le_bytes());
        elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf[48..50].copy_from_slice(&3u16.to_le_bytes());
        elf[50..52].copy_from_slice(&2u16.to_le_bytes());
        elf.resize(attr_off as usize + attrs.len(), 0);
        // shdr 1: .ARM.attributes
        let sh1 = shoff as usize + 40;
        elf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh1 + 16..sh1 + 20].copy_from_slice(&attr_off.to_le_bytes());
        elf[sh1 + 20..sh1 + 24].copy_from_slice(&(attrs.len() as u32).to_le_bytes());
        // shdr 2: .shstrtab
        let sh2 = shoff as usize + 80;
        elf[sh2..sh2 + 4].copy_from_slice(&17u32.to_le_bytes());
        elf[sh2 + 16..sh2 + 20].copy_from_slice(&shstr_off.to_le_bytes());
        elf[sh2 + 20..sh2 + 24].copy_from_slice(&(shstr.len() as u32).to_le_bytes());
        elf[shstr_off as usize..shstr_off as usize + shstr.len()].copy_from_slice(shstr);
        elf[attr_off as usize..attr_off as usize + attrs.len()].copy_from_slice(&attrs);

        let report = inspect_firmware(&elf, None).expect("elf f0");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f0"));
    }

    fn elf_with_file_cpu_arch(vectors: &[u8], arch: u8) -> Vec<u8> {
        let mut elf = make_elf32(&[(0x0800_0000, vectors)], 0x0800_0009);
        let shstr = b"\0.ARM.attributes\0.shstrtab\0";
        let mut attrs = vec![b'A'];
        let mut body = b"aeabi\0".to_vec();
        body.push(1); // Tag_File
        let payload_at = body.len();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(4); // Tag_CPU_name
        body.extend_from_slice(b"CORTEX-M4\0");
        body.push(6); // Tag_CPU_arch
        body.push(arch);
        // EABI subsection length includes the Tag_File byte and ends at the
        // remaining section length.
        let sub_len = (body.len() - payload_at + 1) as u32;
        body[payload_at..payload_at + 4].copy_from_slice(&sub_len.to_le_bytes());
        let vendor_len = (body.len() as u32 + 4).to_le_bytes();
        attrs.extend_from_slice(&vendor_len);
        attrs.extend_from_slice(&body);

        let shoff = elf.len() as u32;
        let shstr_off = shoff + 40 * 3;
        let attr_off = shstr_off + shstr.len() as u32;
        elf[32..36].copy_from_slice(&shoff.to_le_bytes());
        elf[46..48].copy_from_slice(&40u16.to_le_bytes());
        elf[48..50].copy_from_slice(&3u16.to_le_bytes());
        elf[50..52].copy_from_slice(&2u16.to_le_bytes());
        elf.resize(attr_off as usize + attrs.len(), 0);
        let sh1 = shoff as usize + 40;
        elf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh1 + 16..sh1 + 20].copy_from_slice(&attr_off.to_le_bytes());
        elf[sh1 + 20..sh1 + 24].copy_from_slice(&(attrs.len() as u32).to_le_bytes());
        let sh2 = shoff as usize + 80;
        elf[sh2..sh2 + 4].copy_from_slice(&17u32.to_le_bytes());
        elf[sh2 + 16..sh2 + 20].copy_from_slice(&shstr_off.to_le_bytes());
        elf[sh2 + 20..sh2 + 24].copy_from_slice(&(shstr.len() as u32).to_le_bytes());
        elf[shstr_off as usize..shstr_off as usize + shstr.len()].copy_from_slice(shstr);
        elf[attr_off as usize..attr_off as usize + attrs.len()].copy_from_slice(&attrs);
        elf
    }

    #[test]
    fn arm_file_subsection_len_includes_tag_and_keeps_l4_off_f0() {
        let mut body = b"aeabi\0".to_vec();
        body.push(1);
        let payload_at = body.len();
        body.extend_from_slice(&0u32.to_le_bytes());
        body.push(4);
        body.extend_from_slice(b"CORTEX-M4\0");
        body.push(6);
        body.push(13);
        let sub_len = (body.len() - payload_at + 1) as u32;
        body[payload_at..payload_at + 4].copy_from_slice(&sub_len.to_le_bytes());
        assert_eq!(arm_vendor_cpu_arch(&body), Some(13));

        let mut vectors = blob_with_words(&[
            0x2000_4000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_3800,
            0x4001_381C,
            0x4800_0000,
            0x4000_8000,
        ]);
        vectors.resize(0x40, 0);
        let elf = elf_with_file_cpu_arch(&vectors, 13);
        assert_eq!(elf_cpu_arch(&elf), Some(13));
        let report = inspect_firmware(&elf, None).expect("elf l4");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32l4"));
        assert_ne!(report.suggested_chip.as_deref(), Some("stm32f0"));
    }

    #[test]
    fn f103_flash_window_literals_do_not_select_5800_family() {
        let mut f103 = blob_with_words(&[
            0x2000_C000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_0000,
            0x4001_0800,
            0x4001_0C00,
            0x4001_3800,
            0x5800_4000,
            0x5800_4000,
            0x5800_4000,
            0x5800_4004,
        ]);
        f103.resize(80 * 1024, 0);
        let report = inspect_firmware(&f103, None).expect("f103 flash literals");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f103"));
        assert_ne!(report.suggested_chip.as_deref(), Some("stm32wl"));
        assert!(!report.peripherals.iter().any(|hit| hit.base == 0x5800_0000));
    }

    #[test]
    fn unaligned_5800_rcc_still_selects_wb_and_wl() {
        let mut wb = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_0400,
            0x5800_0800,
            0x4800_0400,
            0x4001_3800,
        ]);
        wb.extend_from_slice(&[0x00, 0x11]);
        wb.extend_from_slice(&0x5800_0000u32.to_le_bytes());
        assert_eq!(wb.len() % 4, 2);
        let report = inspect_firmware(&wb, None).expect("wb unaligned rcc");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wb"));
        assert!(!report.peripherals.iter().any(|hit| hit.base == 0x5800_0000));

        let mut wl = blob_with_words(&[
            0x2001_0000,
            0x0800_0101,
            0x5800_4000,
            0x5801_0000,
            0x4800_0400,
            0x4001_3800,
        ]);
        wl.extend_from_slice(&[0x00, 0x11]);
        wl.extend_from_slice(&0x5800_0000u32.to_le_bytes());
        let report = inspect_firmware(&wl, None).expect("wl unaligned rcc");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32wl"));

        let mut f103 = blob_with_words(&[
            0x2000_C000,
            0x0800_0101,
            0x4002_1000,
            0x4002_2000,
            0x4001_0800,
            0x4001_3800,
            0x5800_4000,
        ]);
        f103.resize(80 * 1024, 0);
        let report = inspect_firmware(&f103, None).expect("f103 no rcc");
        assert_eq!(report.suggested_chip.as_deref(), Some("stm32f103"));
        assert!(!image_has_u32_at_halfword(&f103, 0x5800_0000));
    }

    #[test]
    fn raw_bin_low_flash_bootloader_offset_uses_startup_prologue() {
        let mut image = vec![0u8; 0x8000];
        image[0..4].copy_from_slice(&0x1000_8000u32.to_le_bytes());
        image[4..8].copy_from_slice(&0x0000_42FDu32.to_le_bytes());
        image[8..12].copy_from_slice(&0x0000_4101u32.to_le_bytes());
        let start = (0x42FC - 0x4000) as usize;
        // ldr r1,[pc]; ldr r2,[pc]; ldr r3,[pc]; cmp r2,r3
        image[start..start + 8].copy_from_slice(&[0x07, 0x49, 0x08, 0x4a, 0x08, 0x4b, 0x9a, 0x42]);
        assert_eq!(infer_raw_bin_base(&image), 0x0000_4000);
        let report = inspect_firmware(&image, None).expect("low flash");
        assert_eq!(report.base, 0x0000_4000);
        assert_eq!(report.suggested_chip.as_deref(), Some("lpc1768"));
    }

    #[test]
    fn raw_bin_bootloader_offset_uses_startup_when_reset_is_not_startup() {
        let mut image = vec![0u8; 0x20000];
        image[0..4].copy_from_slice(&0x2001_FFFCu32.to_le_bytes());
        image[4..8].copy_from_slice(&0x0800_AA8Du32.to_le_bytes());
        image[8..12].copy_from_slice(&0x0800_A101u32.to_le_bytes());
        let start = 0xAA8Cusize - 0x8000usize;
        // ldr.w sp, [pc, #52]
        image[start..start + 4].copy_from_slice(&[0xDF, 0xF8, 0x34, 0xD0]);
        image[0x2B60..0x2B64].copy_from_slice(&0x0800_8000u32.to_le_bytes());
        assert_eq!(infer_raw_bin_base(&image), 0x0800_8000);
    }

    #[test]
    fn raw_bin_keeps_08000000_when_vectors_fit_and_infers_bootloader_offset() {
        let mut standard = vec![0u8; 0x200];
        standard[0..4].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        standard[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        standard[8..12].copy_from_slice(&0x0800_0041u32.to_le_bytes());
        assert_eq!(infer_raw_bin_base(&standard), 0x0800_0000);
        let report = inspect_firmware(&standard, None).expect("standard");
        assert_eq!(report.base, 0x0800_0000);

        let mut offset = vec![0u8; 0x200];
        offset[0..4].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        offset[4..8].copy_from_slice(&0x0800_C101u32.to_le_bytes());
        offset[8..12].copy_from_slice(&0x0800_C141u32.to_le_bytes());
        offset[12..16].copy_from_slice(&0x0800_C181u32.to_le_bytes());
        assert_eq!(infer_raw_bin_base(&offset), 0x0800_C000);
        let report = inspect_firmware(&offset, None).expect("offset");
        assert_eq!(report.base, 0x0800_C000);
        let yaml = generate_init_yaml(&report, Some("stm32f103"), "off", false).expect("yaml");
        assert!(yaml.contains("base: 0x0800c000") || yaml.contains("base: 0x0800C000"), "{yaml}");

        let forced = inspect_firmware(&offset, Some(0x0800_0000)).expect("forced");
        assert_eq!(forced.base, 0x0800_0000);
    }

    #[test]
    fn raw_bin_even_flash_vector_word_infers_0800c000() {
        let mut image = vec![0u8; 80 * 1024];
        image[0..4].copy_from_slice(&0x2000_8000u32.to_le_bytes());
        image[4..8].copy_from_slice(&0x0800_C4BDu32.to_le_bytes());
        image[8..12].copy_from_slice(&0x0800_C501u32.to_le_bytes());
        image[12..16].copy_from_slice(&0x0801_2001u32.to_le_bytes());
        image[0x34..0x38].copy_from_slice(&0x0801_AB38u32.to_le_bytes());
        assert!(0x0801_2000 < 0x0800_0000 + image.len() as u32);
        assert!(0x0801_AB38 >= 0x0800_0000 + image.len() as u32);
        assert_eq!(infer_raw_bin_base(&image), 0x0800_C000);
        let report = inspect_firmware(&image, None).expect("offset even");
        assert_eq!(report.base, 0x0800_C000);
    }

    #[test]
    fn elf_flash_image_keeps_boot_bytes_when_a_writable_sram_segment_is_present() {
        let mut flash = vec![0u8; 16];
        flash[0..4].copy_from_slice(&0x2008_8000u32.to_le_bytes());
        flash[4..8].copy_from_slice(&0x0008_0101u32.to_le_bytes());
        let ram = [0x11u8, 0x22, 0x33, 0x44];
        let elf = make_elf32_with_flags(
            &[
                (0x0008_0000, 0x0008_0000, 5, &flash),
                (0x2007_0000, 0x0008_0100, 6, &ram),
            ],
            0x0008_0101,
        );
        let loaded = load_firmware(&elf, 0x0008_0000).expect("elf with sram");
        assert_eq!(loaded.base, 0x0008_0000);
        assert_eq!(&loaded.image[..16], &flash);
        let spans = firmware_sram_spans(&elf);
        assert!(
            spans
                .iter()
                .any(|&(start, end)| start <= 0x2007_0000 && end >= 0x2007_0104),
            "{spans:?}"
        );
        assert_eq!(firmware_initial_sp(&loaded, 0x0008_0000), Some(0x2008_8000));
    }

    #[test]
    fn firmware_sram_spans_skip_non_writable_and_non_sram_segments() {
        let flash = [0u8; 16];
        let ram = [0xAAu8; 8];
        let peri = [0x55u8; 8];
        let elf = make_elf32_with_flags(
            &[
                (0x0800_0000, 0x0800_0000, 5, &flash),
                (0x2007_0000, 0x2007_0000, 5, &ram),
                (0x4000_0000, 0x4000_0000, 6, &peri),
            ],
            0x0800_0001,
        );
        let spans = firmware_sram_spans(&elf);
        assert!(
            spans.iter().all(|&(start, _)| start != 0x2007_0000),
            "RX SRAM segment must not register: {spans:?}"
        );
        assert!(
            spans
                .iter()
                .all(|&(start, end)| start >= 0x2000_0000 && end <= 0x4000_0000),
            "{spans:?}"
        );
        assert!(
            spans.iter().all(|&(start, _)| start != 0x4000_0000),
            "{spans:?}"
        );
    }

    #[test]
    fn unaligned_initial_sp_is_accepted_after_rounding_down() {
        let mut blob = vec![0u8; 0x40];
        blob[0..4].copy_from_slice(&0x2001_FFFFu32.to_le_bytes());
        blob[4..8].copy_from_slice(&0x0800_0011u32.to_le_bytes());
        blob[0x10] = 0xFE;
        blob[0x11] = 0xE7;
        let loaded = load_firmware(&blob, 0x0800_0000).expect("load");
        assert!(vector_table_valid(&loaded, 0x0800_0000));
        let found = detect_vector_table(&loaded).expect("vector");
        assert_eq!(found.address, 0x0800_0000);
        assert_eq!(found.initial_sp, 0x2001_FFFC);
        assert_eq!(
            firmware_initial_sp(&loaded, 0x0800_0000),
            Some(0x2001_FFFC)
        );
    }

    #[test]
    fn reset_target_zeroed_detects_empty_handler_halfwords() {
        let mut blob = vec![0u8; 0x40];
        blob[0..4].copy_from_slice(&0x2001_0000u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0x0800_0021u32.to_le_bytes());
        let loaded = load_firmware(&blob, 0x0800_0000).expect("load");
        assert!(reset_target_zeroed(&loaded, 0x0800_0000));
        blob[0x20] = 0xFE;
        blob[0x21] = 0xE7;
        let loaded = load_firmware(&blob, 0x0800_0000).expect("load");
        assert!(!reset_target_zeroed(&loaded, 0x0800_0000));
    }

    #[test]
    fn inspect_reports_bootloader_and_application_vector_tables() {
        let mut blob = vec![0u8; 0x200];
        blob[0..4].copy_from_slice(&0x2001_0000u32.to_le_bytes());
        blob[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        blob[0x100..0x104].copy_from_slice(&0x2001_8000u32.to_le_bytes());
        blob[0x104..0x108].copy_from_slice(&0x0800_0181u32.to_le_bytes());
        blob[0x100 + 0x80] = 0xFE;
        blob[0x100 + 0x81] = 0xE7;
        let report = inspect_firmware(&blob, Some(0x0800_0000)).expect("inspect");
        assert_eq!(report.vector.as_ref().map(|v| v.address), Some(0x0800_0000));
        let addresses: Vec<u32> = report
            .vector_candidates
            .iter()
            .map(|candidate| candidate.address)
            .collect();
        assert!(addresses.contains(&0x0800_0000), "{addresses:?}");
        assert!(addresses.contains(&0x0800_0100), "{addresses:?}");
        let text = format_inspect_text(&report);
        assert!(text.contains("vector_candidates:"), "{text}");
        let json = format_inspect_json(&report);
        assert!(json.contains("\"vector_candidates\""), "{json}");
    }
}
