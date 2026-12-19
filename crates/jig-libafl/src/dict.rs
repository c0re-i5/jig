/* SPDX-License-Identifier: MIT */
//! AFL / libFuzzer dictionary parsing and generic firmware token extraction.
//!
//! Tokens stay short, unique, and capped so the mutator pool cannot grow
//! without bound. Extraction walks read-only image bytes and keeps printable
//! literals that look like commands, tags, or delimiters.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::firmware::{load_firmware, FirmwareFormat};

/// Shortest token kept by the automatic extractor.
pub const TOKEN_MIN: usize = 2;
/// Longest token kept by the automatic extractor.
pub const TOKEN_MAX: usize = 32;
/// Hard cap on merged dictionary tokens handed to the mutator.
pub const TOKEN_CAP: usize = 512;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const SHT_PROGBITS: u32 = 1;
const SHF_WRITE: u32 = 1;
const SHF_ALLOC: u32 = 2;
const SHF_EXECINSTR: u32 = 4;

/// Parse a dictionary file from disk.
pub fn load_dictionary(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("cannot read dictionary {}: {err}", path.display()))?;
    parse_dictionary(&text).map_err(|err| format!("{}: {err}", path.display()))
}

/// Parse standard AFL / libFuzzer dictionary text.
///
/// Accepts `"token"` and `name="token"`. Supported escapes are `\xNN`, `\\`,
/// `\"`, `\n`, `\r`, and `\t`. `#` comments and blank lines are ignored.
pub fn parse_dictionary(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut tokens = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let token = parse_dict_line(line).map_err(|err| format!("line {line_no}: {err}"))?;
        if !tokens.iter().any(|seen| seen == &token) {
            tokens.push(token);
        }
    }
    Ok(tokens)
}

fn parse_dict_line(line: &str) -> Result<Vec<u8>, String> {
    let bytes = line.as_bytes();
    let quote = bytes
        .iter()
        .position(|&b| b == b'"')
        .ok_or_else(|| "dictionary line needs a quoted token".to_string())?;
    if quote > 0 {
        let prefix = line[..quote].trim_end();
        if prefix.is_empty() {
            return Err("dictionary line needs a quoted token".into());
        }
        let name = prefix.strip_suffix('=').unwrap_or(prefix).trim_end();
        if name.is_empty() || name.contains('"') {
            return Err("dictionary name is malformed".into());
        }
    }
    let (token, rest) = decode_quoted(&bytes[quote..])?;
    if !rest.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("trailing text after dictionary token".into());
    }
    if token.is_empty() {
        return Err("dictionary token is empty".into());
    }
    Ok(token)
}

fn decode_quoted(input: &[u8]) -> Result<(Vec<u8>, &[u8]), String> {
    if input.first() != Some(&b'"') {
        return Err("dictionary line needs a quoted token".into());
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < input.len() {
        match input[i] {
            b'"' => return Ok((out, &input[i + 1..])),
            b'\\' => {
                i += 1;
                let Some(&esc) = input.get(i) else {
                    return Err("unterminated escape in dictionary token".into());
                };
                match esc {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'x' => {
                        let hi = *input.get(i + 1).ok_or_else(|| {
                            "truncated \\x escape in dictionary token".to_string()
                        })?;
                        let lo = *input.get(i + 2).ok_or_else(|| {
                            "truncated \\x escape in dictionary token".to_string()
                        })?;
                        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
                        i += 2;
                    }
                    _ => return Err("unknown escape in dictionary token".into()),
                }
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    Err("unterminated dictionary token".into())
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hex digit in \\x escape".into()),
    }
}

/// Extract bounded tokens from a firmware image.
///
/// ELF images prefer `.rodata` and other allocated read-only sections. A raw
/// binary, Intel HEX image, or stripped ELF is scanned as flash bytes.
pub fn extract_firmware_tokens(raw: &[u8], load_base: u32) -> Result<Vec<Vec<u8>>, String> {
    let regions = scan_regions(raw, load_base)?;
    Ok(extract_tokens_from_regions(&regions))
}

/// Load an optional dictionary file and optionally extract image tokens.
pub fn collect_tokens(
    image: &[u8],
    load_base: u32,
    dict_path: Option<&Path>,
    auto: bool,
) -> Result<Vec<Vec<u8>>, String> {
    let user = match dict_path {
        Some(path) => load_dictionary(path)?,
        None => Vec::new(),
    };
    let extracted = if auto {
        extract_firmware_tokens(image, load_base)?
    } else {
        Vec::new()
    };
    Ok(merge_tokens(user, extracted))
}

/// Merge user dictionary tokens with optional auto-extracted tokens.
///
/// User tokens are kept first. Automatic tokens fill the remaining slots up
/// to [`TOKEN_CAP`].
pub fn merge_tokens(user: Vec<Vec<u8>>, auto: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for token in user.into_iter().chain(auto) {
        if token.is_empty() {
            continue;
        }
        if out.iter().any(|seen| seen == &token) {
            continue;
        }
        out.push(token);
    }
    if out.len() > TOKEN_CAP {
        out.truncate(TOKEN_CAP);
    }
    out
}

fn scan_regions(raw: &[u8], load_base: u32) -> Result<Vec<Vec<u8>>, String> {
    if raw.starts_with(ELF_MAGIC) {
        if let Some(regions) = elf_readonly_regions(raw) {
            if !regions.is_empty() {
                return Ok(regions);
            }
        }
    }
    let loaded = load_firmware(raw, load_base)?;
    if loaded.format == FirmwareFormat::RawBin {
        Ok(vec![raw.to_vec()])
    } else {
        Ok(vec![loaded.image])
    }
}

fn elf_readonly_regions(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    if raw.len() < 52 || raw[4] != 1 || raw[5] != 1 {
        return None;
    }
    let e_shoff = read_u32(raw, 32)? as usize;
    let e_shentsize = read_u16(raw, 46)? as usize;
    let e_shnum = read_u16(raw, 48)? as usize;
    let e_shstrndx = read_u16(raw, 50)? as usize;
    if e_shoff == 0 || e_shentsize < 40 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    let shstr = section_bytes(raw, e_shoff, e_shentsize, e_shstrndx)?;
    let mut named = Vec::new();
    let mut readonly = Vec::new();
    for index in 0..e_shnum {
        let off = e_shoff.checked_add(index.checked_mul(e_shentsize)?)?;
        let sh_name = read_u32(raw, off)? as usize;
        let sh_type = read_u32(raw, off + 4)?;
        let sh_flags = read_u32(raw, off + 8)?;
        if sh_type != SHT_PROGBITS {
            continue;
        }
        let bytes = section_bytes(raw, e_shoff, e_shentsize, index)?;
        if bytes.is_empty() {
            continue;
        }
        let name = shstr_name(shstr, sh_name).unwrap_or("");
        if name == ".rodata" || name.starts_with(".rodata.") {
            named.push(bytes.to_vec());
            continue;
        }
        let alloc = sh_flags & SHF_ALLOC != 0;
        let write = sh_flags & SHF_WRITE != 0;
        let exec = sh_flags & SHF_EXECINSTR != 0;
        if alloc && !write && !exec {
            readonly.push(bytes.to_vec());
        }
    }
    if !named.is_empty() {
        Some(named)
    } else if !readonly.is_empty() {
        Some(readonly)
    } else {
        None
    }
}

fn section_bytes(raw: &[u8], e_shoff: usize, e_shentsize: usize, index: usize) -> Option<&[u8]> {
    let off = e_shoff.checked_add(index.checked_mul(e_shentsize)?)?;
    let sh_offset = read_u32(raw, off + 16)? as usize;
    let sh_size = read_u32(raw, off + 20)? as usize;
    raw.get(sh_offset..sh_offset.checked_add(sh_size)?)
}

fn shstr_name(table: &[u8], offset: usize) -> Option<&str> {
    let tail = table.get(offset..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..end]).ok()
}

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn extract_tokens_from_regions(regions: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut scored: BTreeMap<Vec<u8>, i32> = BTreeMap::new();
    for region in regions {
        collect_region_tokens(region, &mut scored);
    }
    let mut ranked: Vec<(Vec<u8>, i32)> = scored.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(TOKEN_CAP);
    ranked.into_iter().map(|(token, _)| token).collect()
}

fn collect_region_tokens(bytes: &[u8], scored: &mut BTreeMap<Vec<u8>, i32>) {
    let mut i = 0;
    while i < bytes.len() {
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        let run = &bytes[start..i];
        consider_run(run, scored);
        if i < bytes.len() && bytes[i] == 0 {
            i += 1;
        }
    }
}

fn consider_run(run: &[u8], scored: &mut BTreeMap<Vec<u8>, i32>) {
    if run.len() >= TOKEN_MIN && run.len() <= TOKEN_MAX {
        consider_token(run, scored);
    }
    for piece in split_run(run) {
        if piece.len() >= TOKEN_MIN && piece.len() <= TOKEN_MAX {
            consider_token(piece, scored);
        }
    }
}

fn split_run(run: &[u8]) -> Vec<&[u8]> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < run.len() {
        if run[i].is_ascii_whitespace() {
            if i > start {
                pieces.push(&run[start..i]);
            }
            i += 1;
            start = i;
            continue;
        }
        if run[i] == b'%' {
            if i > start {
                pieces.push(&run[start..i]);
            }
            i += 1;
            while i < run.len() && is_format_body(run[i]) {
                i += 1;
            }
            if i < run.len() && is_format_conv(run[i]) {
                i += 1;
            }
            start = i;
            continue;
        }
        i += 1;
    }
    if start < run.len() {
        pieces.push(&run[start..]);
    }
    pieces
}

fn consider_token(token: &[u8], scored: &mut BTreeMap<Vec<u8>, i32>) {
    let Some(score) = token_score(token) else {
        return;
    };
    scored
        .entry(token.to_vec())
        .and_modify(|seen| *seen = (*seen).max(score))
        .or_insert(score);
}

fn token_score(token: &[u8]) -> Option<i32> {
    if token.len() < TOKEN_MIN || token.len() > TOKEN_MAX {
        return None;
    }
    if token.iter().all(|&b| b == token[0]) {
        return None;
    }
    if looks_like_path(token) {
        return None;
    }
    if looks_like_prose(token) {
        return None;
    }
    let mut score = 0;
    score += match token.len() {
        3..=12 => 8,
        2 | 13..=20 => 4,
        _ => 1,
    };
    if token.iter().any(|b| b.is_ascii_digit()) {
        score += 6;
    }
    if token.iter().any(|b| is_protocol_punct(*b)) {
        score += 5;
    }
    if token.iter().any(|b| b.is_ascii_uppercase()) {
        score += 3;
    }
    if token.iter().all(|b| b.is_ascii_lowercase()) && token.len() > 12 {
        score -= 6;
    }
    Some(score)
}

fn looks_like_path(token: &[u8]) -> bool {
    token.len() > 8 && token.iter().any(|&b| b == b'/' || b == b'\\')
}

fn looks_like_prose(token: &[u8]) -> bool {
    let spaces = token.iter().filter(|&&b| b == b' ').count();
    spaces >= 2 || (spaces >= 1 && token.len() > 16)
}

fn is_token_byte(byte: u8) -> bool {
    matches!(byte, 0x09 | 0x0A | 0x0D | 0x20..=0x7E)
}

fn is_format_body(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'.' | b'-' | b'+' | b' ' | b'#')
}

fn is_format_conv(byte: u8) -> bool {
    matches!(
        byte,
        b'd' | b'i'
            | b'u'
            | b'o'
            | b'x'
            | b'X'
            | b'f'
            | b'F'
            | b'e'
            | b'E'
            | b'g'
            | b'G'
            | b'c'
            | b's'
            | b'p'
            | b'%'
    )
}

fn is_protocol_punct(byte: u8) -> bool {
    matches!(
        byte,
        b':' | b'=' | b'_' | b'+' | b'-' | b'.' | b',' | b';' | b'/' | b'[' | b']' | b'{' | b'}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_accepts_named_tokens_escapes_and_comments() {
        let text = r#"
# header comment
"plain"
name="with\nline"
cmd="\x41\x42\\C\""
"tab\there"
"cr\rlf"

"quote\"inside"
"#;
        let tokens = parse_dictionary(text).expect("parse");
        assert_eq!(tokens[0], b"plain");
        assert_eq!(tokens[1], b"with\nline");
        assert_eq!(tokens[2], b"AB\\C\"");
        assert_eq!(tokens[3], b"tab\there");
        assert_eq!(tokens[4], b"cr\rlf");
        assert_eq!(tokens[5], b"quote\"inside");
    }

    #[test]
    fn parser_deduplicates_and_rejects_malformed_lines() {
        let dup = parse_dictionary("\"AB\"\n\"AB\"\n").expect("dup");
        assert_eq!(dup, vec![b"AB".to_vec()]);

        let missing = parse_dictionary("token-without-quotes\n").unwrap_err();
        assert!(missing.contains("quoted"), "{missing}");

        let open = parse_dictionary("\"unterminated\n").unwrap_err();
        assert!(open.contains("unterminated"), "{open}");

        let hex = parse_dictionary("\"\\x4\"\n").unwrap_err();
        assert!(hex.contains("truncated") || hex.contains("hex"), "{hex}");

        let empty = parse_dictionary("\"\"\n").unwrap_err();
        assert!(empty.contains("empty"), "{empty}");

        let trail = parse_dictionary("\"ok\" leftover\n").unwrap_err();
        assert!(trail.contains("trailing"), "{trail}");

        let escape = parse_dictionary("\"\\q\"\n").unwrap_err();
        assert!(escape.contains("unknown escape"), "{escape}");
    }

    #[test]
    fn extractor_keeps_short_literals_and_drops_noise() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"\0AT+PING\0");
        blob.extend_from_slice(b"CMD:START\0");
        blob.extend_from_slice(b"hello %s world\0");
        blob.extend_from_slice(b"aaaaaa\0");
        blob.extend_from_slice(b"/usr/local/share/firmware/image.bin\0");
        blob.extend_from_slice(b"this is a long prose sentence used for logging only\0");
        blob.extend_from_slice(b"OK\0");
        blob.extend_from_slice(&[0xFF, 0x00, 0x11]);
        let tokens = extract_tokens_from_regions(&[blob]);
        assert!(tokens.iter().any(|token| token == b"AT+PING"), "{tokens:?}");
        assert!(
            tokens.iter().any(|token| token == b"CMD:START"),
            "{tokens:?}"
        );
        assert!(tokens.iter().any(|token| token == b"hello"), "{tokens:?}");
        assert!(tokens.iter().any(|token| token == b"world"), "{tokens:?}");
        assert!(tokens.iter().any(|token| token == b"OK"), "{tokens:?}");
        assert!(!tokens.iter().any(|token| token == b"aaaaaa"), "{tokens:?}");
        assert!(
            !tokens
                .iter()
                .any(|token| token.windows(4).any(|w| w == b"/usr")),
            "{tokens:?}"
        );
        assert!(
            !tokens.iter().any(|token| token.len() > TOKEN_MAX),
            "{tokens:?}"
        );
        let unique: std::collections::BTreeSet<_> = tokens.iter().cloned().collect();
        assert_eq!(unique.len(), tokens.len());
    }

    #[test]
    fn extractor_respects_the_token_cap() {
        let mut blob = Vec::new();
        for i in 0..800 {
            blob.extend_from_slice(format!("T{i:03}").as_bytes());
            blob.push(0);
        }
        let tokens = extract_tokens_from_regions(&[blob]);
        assert!(tokens.len() <= TOKEN_CAP, "{}", tokens.len());
        assert!(tokens.len() >= 256, "{}", tokens.len());
    }

    #[test]
    fn merge_prefers_user_tokens_and_caps_the_pool() {
        let user = vec![b"USER".to_vec(), b"KEEP".to_vec()];
        let auto = vec![b"KEEP".to_vec(), b"AUTO".to_vec()];
        let merged = merge_tokens(user, auto);
        assert_eq!(
            merged,
            vec![b"USER".to_vec(), b"KEEP".to_vec(), b"AUTO".to_vec()]
        );
    }

    #[test]
    fn raw_image_scan_finds_embedded_literals() {
        let mut image = vec![0u8; 64];
        image[16..24].copy_from_slice(b"RDY:OK\0\0");
        let tokens = extract_firmware_tokens(&image, 0x0800_0000).expect("raw");
        assert!(tokens.iter().any(|token| token == b"RDY:OK"), "{tokens:?}");
    }

    #[test]
    fn elf_scan_prefers_rodata_over_executable_bytes() {
        let elf = elf_with_sections(b"NOPTEXT", b"RO:CMD");
        let tokens = extract_firmware_tokens(&elf, 0x0800_0000).expect("elf");
        assert!(tokens.iter().any(|token| token == b"RO:CMD"), "{tokens:?}");
        assert!(
            !tokens.iter().any(|token| token == b"NOPTEXT"),
            "{tokens:?}"
        );
    }

    fn elf_with_sections(text: &[u8], rodata: &[u8]) -> Vec<u8> {
        // Minimal ELF32-LE with a NULL section, .text, .rodata, and .shstrtab.
        let mut shstr = vec![0];
        let text_name = shstr.len();
        shstr.extend_from_slice(b".text\0");
        let ro_name = shstr.len();
        shstr.extend_from_slice(b".rodata\0");
        let str_name = shstr.len();
        shstr.extend_from_slice(b".shstrtab\0");

        let ehdr = 52usize;
        let text_off = ehdr;
        let ro_off = text_off + text.len();
        let str_off = ro_off + rodata.len();
        let shoff = str_off + shstr.len();
        let mut out = vec![0u8; shoff + 40 * 4];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[4] = 1;
        out[5] = 1;
        out[6] = 1;
        write_u16(&mut out, 16, 2);
        write_u16(&mut out, 18, 40);
        write_u32(&mut out, 20, 1);
        write_u32(&mut out, 32, shoff as u32);
        write_u16(&mut out, 40, 52);
        write_u16(&mut out, 46, 40);
        write_u16(&mut out, 48, 4);
        write_u16(&mut out, 50, 3);
        out[text_off..text_off + text.len()].copy_from_slice(text);
        out[ro_off..ro_off + rodata.len()].copy_from_slice(rodata);
        out[str_off..str_off + shstr.len()].copy_from_slice(&shstr);

        write_shdr(
            &mut out,
            shoff + 40,
            text_name as u32,
            SHF_ALLOC | SHF_EXECINSTR,
            0x0800_0000,
            text_off as u32,
            text.len() as u32,
        );
        write_shdr(
            &mut out,
            shoff + 80,
            ro_name as u32,
            SHF_ALLOC,
            0x0800_1000,
            ro_off as u32,
            rodata.len() as u32,
        );
        write_shdr(
            &mut out,
            shoff + 120,
            str_name as u32,
            0,
            0,
            str_off as u32,
            shstr.len() as u32,
        );
        out
    }

    fn write_u16(buf: &mut [u8], off: usize, value: u16) {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_shdr(
        buf: &mut [u8],
        off: usize,
        name: u32,
        flags: u32,
        addr: u32,
        offset: u32,
        size: u32,
    ) {
        write_u32(buf, off, name);
        write_u32(buf, off + 4, SHT_PROGBITS);
        write_u32(buf, off + 8, flags);
        write_u32(buf, off + 12, addr);
        write_u32(buf, off + 16, offset);
        write_u32(buf, off + 20, size);
    }
}
