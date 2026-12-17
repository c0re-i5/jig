/* SPDX-License-Identifier: MIT */
//! Checksum-aware framing for FX3U serial and Modbus RTU inputs.
//!
//! Havoc and input-to-state edit payload bytes and leave the trailer stale, so
//! the guest rejects the frame before the command handler. This module parses
//! the frame, edits the payload, and writes a fresh trailer.
//!
//! FX3U matches the computer-link shape used by the campaign harness: `ENQ`
//! (`0x05`), or `STX` (`0x02`) + payload + `ETX` (`0x03`) + two uppercase ASCII
//! hex digits of `(sum(payload) + 0x03) & 0xFF`. Modbus RTU matches
//! `rehost.modbus.crc16`: reflected polynomial `0xA001`, initial value
//! `0xFFFF`, low byte first. The published read-holding vector is
//! `01 03 00 00 00 0A C5 CD`.

use std::borrow::Cow;
use std::num::NonZero;

use libafl::corpus::CorpusId;
use libafl::inputs::BytesInput;
use libafl::mutators::{MutationResult, Mutator};
use libafl::state::HasRand;
use libafl::Error;
use libafl_bolts::rands::Rand;
use libafl_bolts::Named;

use crate::config::MachineConfig;

pub const STX: u8 = 0x02;
pub const ETX: u8 = 0x03;
pub const ENQ: u8 = 0x05;

/// Share of havoc and input-to-state mutations whose trailer is rewritten.
/// The rest stay raw so a bad checksum still reaches the parser.
pub const REPAIR_PERCENT: u64 = 80;

const MAX_INPUT: usize = 256;

/// Documented FX3U command bytes, then whatever the draw asked for.
pub const FX_COMMANDS: &[u8] = b"0178E";

const MODBUS_FUNCS: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x10];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolMode {
    Auto,
    None,
    Fx3u,
    ModbusRtu,
}

impl ProtocolMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Fx3u => "fx3u",
            Self::ModbusRtu => "modbus-rtu",
        }
    }

    /// A concrete framing mode that rewrites trailers.
    pub fn framing(self) -> bool {
        matches!(self, Self::Fx3u | Self::ModbusRtu)
    }
}

pub fn parse_protocol(text: &str) -> Result<ProtocolMode, String> {
    match text {
        "auto" => Ok(ProtocolMode::Auto),
        "none" => Ok(ProtocolMode::None),
        "fx3u" => Ok(ProtocolMode::Fx3u),
        "modbus-rtu" => Ok(ProtocolMode::ModbusRtu),
        _ => Err("fuzz.protocol must be auto, none, fx3u, or modbus-rtu".into()),
    }
}

pub fn protocol_from_config(config: &MachineConfig) -> ProtocolMode {
    config
        .fuzz
        .as_ref()
        .and_then(|fuzz| parse_protocol(&fuzz.protocol).ok())
        .unwrap_or(ProtocolMode::Auto)
}

/// `true` for draws `0..REPAIR_PERCENT` in a 0..99 roll.
pub fn repair_draw(draw: u64) -> bool {
    draw % 100 < REPAIR_PERCENT
}

/// CLI wins. `auto` then uses the yaml value. `auto` there inspects seeds.
pub fn resolve_protocol(
    cli: ProtocolMode,
    yaml: ProtocolMode,
    seeds: &[impl AsRef<[u8]>],
) -> ProtocolMode {
    if cli != ProtocolMode::Auto {
        return cli;
    }
    if yaml != ProtocolMode::Auto {
        return yaml;
    }
    detect_seeds(seeds)
}

fn detect_seeds(seeds: &[impl AsRef<[u8]>]) -> ProtocolMode {
    let mut fx = 0usize;
    let mut mb = 0usize;
    for seed in seeds {
        let bytes = seed.as_ref();
        if fx3u_matches(bytes) {
            fx += 1;
        }
        if modbus_matches(bytes) {
            mb += 1;
        }
    }
    if fx == 0 && mb == 0 {
        ProtocolMode::None
    } else if fx >= mb {
        ProtocolMode::Fx3u
    } else {
        ProtocolMode::ModbusRtu
    }
}

pub fn fx3u_checksum(payload: &[u8]) -> u8 {
    let sum = payload
        .iter()
        .fold(0u32, |acc, byte| acc + u32::from(*byte));
    ((sum + 0x03) & 0xFF) as u8
}

pub fn fx3u_checksum_ascii(payload: &[u8]) -> [u8; 2] {
    let sum = fx3u_checksum(payload);
    [hex_digit(sum >> 4), hex_digit(sum & 0x0F)]
}

pub fn fx3u_frame(payload: &[u8]) -> Vec<u8> {
    let sum = fx3u_checksum_ascii(payload);
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(STX);
    out.extend_from_slice(payload);
    out.push(ETX);
    out.extend_from_slice(&sum);
    out
}

/// Whole buffer is `ENQ` bytes and/or `STX ... ETX` frames with a valid sum.
pub fn fx3u_matches(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let mut index = 0;
    let mut saw = false;
    while index < buf.len() {
        if buf[index] == ENQ {
            saw = true;
            index += 1;
            continue;
        }
        if buf[index] != STX {
            return false;
        }
        let Some(rel) = buf[index + 1..].iter().position(|byte| *byte == ETX) else {
            return false;
        };
        let etx = index + 1 + rel;
        if etx + 2 >= buf.len() {
            return false;
        }
        let expect = fx3u_checksum_ascii(&buf[index + 1..etx]);
        if buf[etx + 1] != expect[0] || buf[etx + 2] != expect[1] {
            return false;
        }
        saw = true;
        index = etx + 3;
    }
    saw
}

pub fn repair_fx3u(buf: &mut [u8]) -> bool {
    let frames = find_fx_frames(buf);
    if frames.is_empty() {
        return false;
    }
    let mut changed = false;
    for frame in frames {
        let ascii = fx3u_checksum_ascii(&buf[frame.payload.clone()]);
        if buf[frame.sum] != ascii[0] || buf[frame.sum + 1] != ascii[1] {
            buf[frame.sum] = ascii[0];
            buf[frame.sum + 1] = ascii[1];
            changed = true;
        }
    }
    changed
}

/// `(sum(payload) + ETX) & 0xFF`, uppercase ASCII, after a payload edit.
pub fn mutate_fx3u(buf: &mut Vec<u8>, call: u64, arg: u8) {
    ensure_fx3u(buf, arg);
    let index = call.wrapping_sub(1) as usize % FX_COMMANDS.len();
    if call % 2 == 1 {
        set_fx_command(buf, FX_COMMANDS[index]);
    } else {
        match (call / 2) % 6 {
            0 => flip_fx_payload(buf, arg),
            1 => insert_fx_payload(buf, arg),
            2 => delete_fx_payload(buf, arg),
            3 => extend_fx_payload(buf, arg),
            4 => append_fx_frame(buf, arg),
            _ => prepend_enq(buf),
        }
    }
    let _ = repair_fx3u(buf);
}

pub fn modbus_crc(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

pub fn modbus_frame(body: &[u8]) -> Vec<u8> {
    let crc = modbus_crc(body);
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(body);
    out.push((crc & 0xFF) as u8);
    out.push((crc >> 8) as u8);
    out
}

pub fn modbus_matches(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let (body, tail) = data.split_at(data.len() - 2);
    let got = u16::from(tail[0]) | (u16::from(tail[1]) << 8);
    got == modbus_crc(body)
}

pub fn repair_modbus(buf: &mut [u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    let crc = modbus_crc(&buf[..buf.len() - 2]);
    let lo = (crc & 0xFF) as u8;
    let hi = (crc >> 8) as u8;
    let end = buf.len();
    let changed = buf[end - 2] != lo || buf[end - 1] != hi;
    buf[end - 2] = lo;
    buf[end - 1] = hi;
    changed
}

pub fn mutate_modbus(buf: &mut Vec<u8>, call: u64, arg: u8) {
    if buf.len() < 4 {
        *buf = modbus_frame(&[0x01, 0x03, 0x00, 0x00, 0x00, 0x01]);
    }
    let mut body = if buf.len() >= 2 {
        let keep = buf.len() - 2;
        buf[..keep.max(2).min(buf.len())].to_vec()
    } else {
        vec![0x01, 0x03]
    };
    if body.len() < 2 {
        body.resize(2, 0);
        body[0] = 0x01;
        body[1] = 0x03;
    }
    match call % 6 {
        0 => body[0] = unit_id(arg),
        1 => body[1] = func_code(arg),
        2 => set_be_u16(&mut body, 2, address_value(arg)),
        3 => set_be_u16(&mut body, 4, count_value(arg)),
        4 => flip_body(&mut body, arg),
        _ => resize_body(&mut body, arg),
    }
    if body.len() > MAX_INPUT - 2 {
        body.truncate(MAX_INPUT - 2);
    }
    *buf = modbus_frame(&body);
}

pub fn repair_framed(buf: &mut [u8], protocol: ProtocolMode) -> bool {
    match protocol {
        ProtocolMode::Fx3u => repair_fx3u(buf),
        ProtocolMode::ModbusRtu => repair_modbus(buf),
        _ => false,
    }
}

/// LibAFL stage that edits the inner frame and always recomputes the trailer.
pub struct ProtocolMutator {
    protocol: ProtocolMode,
    calls: u64,
}

impl ProtocolMutator {
    pub fn new(protocol: ProtocolMode) -> Self {
        Self { protocol, calls: 0 }
    }
}

impl Named for ProtocolMutator {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ProtocolMutator");
        &NAME
    }
}

impl<S> Mutator<BytesInput, S> for ProtocolMutator
where
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        if !self.protocol.framing() {
            return Ok(MutationResult::Skipped);
        }
        self.calls = self.calls.wrapping_add(1);
        let arg = rand_byte(state);
        let buf = input.as_mut();
        let before = buf.clone();
        match self.protocol {
            ProtocolMode::Fx3u => mutate_fx3u(buf, self.calls, arg),
            ProtocolMode::ModbusRtu => mutate_modbus(buf, self.calls, arg),
            _ => return Ok(MutationResult::Skipped),
        }
        if buf == &before {
            Ok(MutationResult::Skipped)
        } else {
            Ok(MutationResult::Mutated)
        }
    }

    fn post_exec(&mut self, _state: &mut S, _new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        Ok(())
    }
}

/// Runs `inner`, then rewrites a valid trailer on [`REPAIR_PERCENT`] of calls.
pub struct RepairingMutator<M> {
    inner: M,
    protocol: ProtocolMode,
}

impl<M> RepairingMutator<M> {
    pub fn new(inner: M, protocol: ProtocolMode) -> Self {
        Self { inner, protocol }
    }
}

impl<M> Named for RepairingMutator<M>
where
    M: Named,
{
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("RepairingMutator");
        &NAME
    }
}

impl<M, S> Mutator<BytesInput, S> for RepairingMutator<M>
where
    M: Mutator<BytesInput, S>,
    S: HasRand,
{
    fn mutate(&mut self, state: &mut S, input: &mut BytesInput) -> Result<MutationResult, Error> {
        let mutated = self.inner.mutate(state, input)?;
        if !self.protocol.framing() {
            return Ok(mutated);
        }
        let draw = state.rand_mut().below(nonzero_usize(100));
        if !repair_draw(draw as u64) {
            return Ok(mutated);
        }
        if repair_framed(input.as_mut(), self.protocol) {
            Ok(MutationResult::Mutated)
        } else {
            Ok(mutated)
        }
    }

    fn post_exec(&mut self, state: &mut S, new_corpus_id: Option<CorpusId>) -> Result<(), Error> {
        self.inner.post_exec(state, new_corpus_id)
    }
}

#[derive(Clone, Debug)]
struct FxSpan {
    payload: std::ops::Range<usize>,
    etx: usize,
    sum: usize,
}

fn find_fx_frames(buf: &[u8]) -> Vec<FxSpan> {
    let mut frames = Vec::new();
    let mut index = 0;
    while index < buf.len() {
        if buf[index] == ENQ {
            index += 1;
            continue;
        }
        if buf[index] != STX {
            index += 1;
            continue;
        }
        let Some(rel) = buf[index + 1..].iter().position(|byte| *byte == ETX) else {
            break;
        };
        let etx = index + 1 + rel;
        if etx + 2 >= buf.len() {
            break;
        }
        frames.push(FxSpan {
            payload: (index + 1)..etx,
            etx,
            sum: etx + 1,
        });
        index = etx + 3;
    }
    frames
}

fn ensure_fx3u(buf: &mut Vec<u8>, arg: u8) {
    if !find_fx_frames(buf).is_empty() {
        return;
    }
    let lead_enq = buf.first() == Some(&ENQ);
    let mut payload: Vec<u8> = buf
        .iter()
        .copied()
        .filter(|byte| !matches!(*byte, STX | ETX | ENQ))
        .collect();
    if payload.is_empty() {
        payload.push(command_from(arg));
    }
    if payload.len() > MAX_INPUT - 4 {
        payload.truncate(MAX_INPUT - 4);
    }
    buf.clear();
    if lead_enq {
        buf.push(ENQ);
    }
    buf.extend(fx3u_frame(&payload));
}

fn set_fx_command(buf: &mut Vec<u8>, cmd: u8) {
    let frames = find_fx_frames(buf);
    let Some(frame) = frames.first() else {
        return;
    };
    let cmd = scrub(cmd);
    if frame.payload.is_empty() {
        if buf.len() >= MAX_INPUT {
            return;
        }
        buf.insert(frame.etx, cmd);
    } else {
        buf[frame.payload.start] = cmd;
    }
}

fn flip_fx_payload(buf: &mut Vec<u8>, arg: u8) {
    let frames = find_fx_frames(buf);
    let Some(frame) = frames.first() else {
        return;
    };
    if frame.payload.is_empty() {
        set_fx_command(buf, command_from(arg));
        return;
    }
    let len = frame.payload.len();
    let index = frame.payload.start + usize::from(arg) % len;
    buf[index] = scrub(buf[index] ^ (arg | 1));
}

fn insert_fx_payload(buf: &mut Vec<u8>, arg: u8) {
    if buf.len() >= MAX_INPUT {
        return;
    }
    let frames = find_fx_frames(buf);
    let Some(frame) = frames.first() else {
        return;
    };
    let at = if frame.payload.is_empty() {
        frame.etx
    } else {
        frame.payload.start + usize::from(arg) % (frame.payload.len() + 1)
    };
    buf.insert(at, scrub(arg));
}

fn delete_fx_payload(buf: &mut Vec<u8>, arg: u8) {
    let frames = find_fx_frames(buf);
    let Some(frame) = frames.first() else {
        return;
    };
    if frame.payload.is_empty() {
        return;
    }
    let index = frame.payload.start + usize::from(arg) % frame.payload.len();
    buf.remove(index);
}

fn extend_fx_payload(buf: &mut Vec<u8>, arg: u8) {
    if buf.len() + 1 > MAX_INPUT {
        return;
    }
    let frames = find_fx_frames(buf);
    let Some(frame) = frames.first() else {
        return;
    };
    let extra = [scrub(arg), scrub(arg.wrapping_add(1))];
    let room = MAX_INPUT - buf.len();
    let count = if room >= 2 { 2 } else { 1 };
    let etx = frame.etx;
    for (offset, byte) in extra.iter().take(count).enumerate() {
        buf.insert(etx + offset, *byte);
    }
}

fn append_fx_frame(buf: &mut Vec<u8>, arg: u8) {
    let payload = find_fx_frames(buf)
        .first()
        .map(|frame| buf[frame.payload.clone()].to_vec())
        .unwrap_or_else(|| vec![command_from(arg)]);
    let extra = fx3u_frame(&payload);
    if buf.len() + extra.len() <= MAX_INPUT {
        buf.extend(extra);
        return;
    }
    let short = fx3u_frame(&[command_from(arg)]);
    if buf.len() + short.len() <= MAX_INPUT {
        buf.extend(short);
    }
}

fn prepend_enq(buf: &mut Vec<u8>) {
    if buf.first() == Some(&ENQ) || buf.len() >= MAX_INPUT {
        set_fx_command(buf, b'E');
        return;
    }
    buf.insert(0, ENQ);
}

fn command_from(arg: u8) -> u8 {
    if usize::from(arg) < FX_COMMANDS.len() {
        FX_COMMANDS[usize::from(arg)]
    } else {
        scrub(arg)
    }
}

fn scrub(byte: u8) -> u8 {
    match byte {
        STX | ETX | ENQ => b'A',
        _ => byte,
    }
}

fn unit_id(arg: u8) -> u8 {
    match arg % 4 {
        0 => 1,
        1 => 0,
        2 => 247,
        _ => arg.min(247),
    }
}

fn func_code(arg: u8) -> u8 {
    if usize::from(arg) < MODBUS_FUNCS.len() {
        MODBUS_FUNCS[usize::from(arg)]
    } else {
        arg
    }
}

fn address_value(arg: u8) -> u16 {
    match arg % 4 {
        0 => 0,
        1 => 1,
        2 => 0x64,
        _ => u16::from(arg) << 8 | u16::from(arg),
    }
}

fn count_value(arg: u8) -> u16 {
    match arg % 4 {
        0 => 1,
        1 => 2,
        2 => 10,
        _ => u16::from(arg.max(1)),
    }
}

fn set_be_u16(body: &mut Vec<u8>, at: usize, value: u16) {
    while body.len() < at + 2 {
        body.push(0);
    }
    body[at] = (value >> 8) as u8;
    body[at + 1] = (value & 0xFF) as u8;
}

fn flip_body(body: &mut Vec<u8>, arg: u8) {
    if body.len() < 3 {
        body.push(scrub(arg));
        return;
    }
    let index = 2 + usize::from(arg) % (body.len() - 2);
    body[index] ^= arg | 1;
}

fn resize_body(body: &mut Vec<u8>, arg: u8) {
    if arg.is_multiple_of(2) {
        if body.len() < MAX_INPUT - 2 {
            body.push(scrub(arg));
        }
    } else if body.len() > 2 {
        body.pop();
    }
}

fn hex_digit(nibble: u8) -> u8 {
    b"0123456789ABCDEF"[usize::from(nibble & 0x0F)]
}

fn nonzero_usize(value: usize) -> NonZero<usize> {
    NonZero::new(value).expect("nonzero")
}

fn rand_byte<S: HasRand>(state: &mut S) -> u8 {
    state.rand_mut().below(nonzero_usize(256)) as u8
}

const FLASH: u32 = 0x0800_0000;
const GATE_SP: u32 = 0x2000_2000;

/// Thumb guest that accepts `STX <cmd> ETX <sum>` and breaks only for one command.
pub struct FxGate {
    pub image: Vec<u8>,
    pub secret_pc: u32,
    pub fail_pc: u32,
    pub command: u8,
    pub stx_branch: u32,
    pub etx_branch: u32,
    pub sum_hi_branch: u32,
    pub sum_lo_branch: u32,
    pub cmd_branch: u32,
}

impl FxGate {
    pub fn frame(&self, cmd: u8) -> Vec<u8> {
        fx3u_frame(&[cmd])
    }

    pub fn solved(&self) -> Vec<u8> {
        self.frame(self.command)
    }
}

pub fn fx3u_gate() -> FxGate {
    let mut asm = ThumbAsm::new();
    asm.u32(GATE_SP);
    asm.u32((FLASH + 8) | 1);
    asm.movw(4, 0x3800);
    asm.movt(4, 0x4001);
    asm.hw(0x2345); // movs r3, #0x45  ('E')
    asm.hw(0x7920); // ldrb r0, [r4, #4]
    asm.hw(0x2802); // cmp r0, #2
    let stx_branch = asm.bcc(1, "fail");
    asm.hw(0x7920); // ldrb r0, [r4, #4]
    asm.hw(0x0005); // movs r5, r0
    asm.hw(0x7921); // ldrb r1, [r4, #4]
    asm.hw(0x2903); // cmp r1, #3
    let etx_branch = asm.bcc(1, "fail");
    asm.hw(0x002A); // movs r2, r5
    asm.hw(0x3203); // adds r2, #3
    asm.hw(0xB2D2); // uxtb r2, r2
    asm.hw(0x0911); // lsrs r1, r2, #4
    asm.hw(0x200F); // movs r0, #0x0F
    asm.hw(0x4010); // ands r0, r2
    asm.hw(0x290A); // cmp r1, #10
    asm.bcc(3, "hi_digit");
    asm.hw(0x3137); // adds r1, #0x37
    asm.b("hi_done");
    asm.label("hi_digit");
    asm.hw(0x3130); // adds r1, #'0'
    asm.label("hi_done");
    asm.hw(0x280A); // cmp r0, #10
    asm.bcc(3, "lo_digit");
    asm.hw(0x3037); // adds r0, #0x37
    asm.b("lo_done");
    asm.label("lo_digit");
    asm.hw(0x3030); // adds r0, #'0'
    asm.label("lo_done");
    asm.hw(0x7922); // ldrb r2, [r4, #4]
    asm.hw(0x428A); // cmp r2, r1
    let sum_hi_branch = asm.bcc(1, "fail");
    asm.hw(0x7922); // ldrb r2, [r4, #4]
    asm.hw(0x4282); // cmp r2, r0
    let sum_lo_branch = asm.bcc(1, "fail");
    asm.hw(0x429D); // cmp r5, r3
    let cmd_branch = asm.bcc(1, "fail");
    let secret = asm.label_here();
    asm.hw(0xBE01); // bkpt #1
    let fail = asm.label("fail");
    asm.hw(0xBE00); // bkpt #0
    let image = asm.finish().expect("fx3u gate branches fit");
    let pc = |offset: usize| FLASH + offset as u32;
    FxGate {
        image,
        secret_pc: pc(secret),
        fail_pc: pc(fail),
        command: b'E',
        stx_branch: pc(stx_branch),
        etx_branch: pc(etx_branch),
        sum_hi_branch: pc(sum_hi_branch),
        sum_lo_branch: pc(sum_lo_branch),
        cmd_branch: pc(cmd_branch),
    }
}

struct Fixup {
    at: usize,
    target: &'static str,
    uncond: bool,
    cc: u8,
}

struct ThumbAsm {
    image: Vec<u8>,
    labels: std::collections::BTreeMap<&'static str, usize>,
    fixups: Vec<Fixup>,
}

impl ThumbAsm {
    fn new() -> Self {
        Self {
            image: Vec::new(),
            labels: std::collections::BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn hw(&mut self, value: u16) {
        self.image.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.image.extend_from_slice(&value.to_le_bytes());
    }

    fn movw(&mut self, reg: u8, imm16: u16) {
        self.mov16(reg, imm16, false);
    }

    fn movt(&mut self, reg: u8, imm16: u16) {
        self.mov16(reg, imm16, true);
    }

    fn mov16(&mut self, reg: u8, imm16: u16, movt: bool) {
        let imm4 = (imm16 >> 12) & 0xF;
        let bit = (imm16 >> 11) & 1;
        let imm3 = (imm16 >> 8) & 7;
        let imm8 = imm16 & 0xFF;
        let prefix = if movt { 0xF2C0 } else { 0xF240 };
        let hw1 = prefix | (bit << 10) | imm4;
        let hw2 = (imm3 << 12) | (u16::from(reg) << 8) | imm8;
        self.hw(hw1);
        self.hw(hw2);
    }

    fn label(&mut self, name: &'static str) -> usize {
        let at = self.image.len();
        self.labels.insert(name, at);
        at
    }

    fn label_here(&self) -> usize {
        self.image.len()
    }

    fn bcc(&mut self, cc: u8, target: &'static str) -> usize {
        let at = self.image.len();
        self.fixups.push(Fixup {
            at,
            target,
            uncond: false,
            cc,
        });
        self.hw(0xD000 | (u16::from(cc) << 8));
        at
    }

    fn b(&mut self, target: &'static str) {
        let at = self.image.len();
        self.fixups.push(Fixup {
            at,
            target,
            uncond: true,
            cc: 0,
        });
        self.hw(0xE000);
    }

    fn finish(mut self) -> Result<Vec<u8>, String> {
        for fix in &self.fixups {
            let dest = *self
                .labels
                .get(fix.target)
                .ok_or_else(|| format!("missing label {}", fix.target))?;
            let pc = fix.at + 4;
            let diff = dest as i32 - pc as i32;
            if diff % 2 != 0 {
                return Err(format!("{} is not halfword aligned", fix.target));
            }
            if fix.uncond {
                let imm11 = diff >> 1;
                if !(-1024..1024).contains(&imm11) {
                    return Err(format!("{} is out of range for b", fix.target));
                }
                let hw = 0xE000 | ((imm11 as u16) & 0x7FF);
                self.image[fix.at..fix.at + 2].copy_from_slice(&hw.to_le_bytes());
            } else {
                let imm8 = diff >> 1;
                if !(-128..128).contains(&imm8) {
                    return Err(format!("{} is out of range for b<cc>", fix.target));
                }
                let hw = 0xD000 | (u16::from(fix.cc) << 8) | ((imm8 as u16) & 0xFF);
                self.image[fix.at..fix.at + 2].copy_from_slice(&hw.to_le_bytes());
            }
        }
        Ok(self.image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fx3u_checksum_matches_the_serial_sum() {
        assert_eq!(fx3u_checksum(b"0"), 0x33);
        assert_eq!(fx3u_frame(b"0"), vec![0x02, 0x30, 0x03, b'3', b'3']);
        assert_eq!(fx3u_checksum(b"E"), 0x48);
        assert_eq!(fx3u_frame(b"E"), vec![0x02, b'E', 0x03, b'4', b'8']);
        assert_eq!(fx3u_checksum(b"0E"), 0x78);
        assert_eq!(fx3u_checksum(&[0x07]), 0x0A);
        assert_eq!(fx3u_frame(&[0x07]), vec![0x02, 0x07, 0x03, b'0', b'A']);
        assert!(fx3u_matches(&fx3u_frame(b"0")));
        assert!(fx3u_matches(&[ENQ]));
        let mut stream = vec![ENQ];
        stream.extend(fx3u_frame(b"0"));
        stream.extend(fx3u_frame(b"E"));
        assert!(fx3u_matches(&stream));
        let mut lower = fx3u_frame(&[0x07]);
        lower[4] = b'a';
        assert!(!fx3u_matches(&lower));
        assert!(repair_fx3u(&mut lower));
        assert!(fx3u_matches(&lower));
        assert!(!repair_fx3u(&mut lower));
    }

    #[test]
    fn fx3u_mutation_keeps_a_valid_trailer() {
        let mut buf = fx3u_frame(b"0");
        mutate_fx3u(&mut buf, 5, 0);
        assert!(fx3u_matches(&buf), "{buf:?}");
        assert_eq!(buf[1], b'E');
        for call in 1..24 {
            mutate_fx3u(&mut buf, call, (call as u8).wrapping_mul(17));
            assert!(fx3u_matches(&buf), "call {call}: {buf:?}");
        }
        let mut lone = vec![ENQ];
        mutate_fx3u(&mut lone, 2, b'0');
        assert!(fx3u_matches(&lone), "{lone:?}");
        assert_eq!(lone[0], ENQ);
    }

    #[test]
    fn modbus_crc_matches_the_published_vector() {
        let body = [0x01, 0x03, 0x00, 0x00, 0x00, 0x0A];
        assert_eq!(modbus_crc(&body), 0xCDC5);
        assert_eq!(
            modbus_frame(&body),
            vec![0x01, 0x03, 0x00, 0x00, 0x00, 0x0A, 0xC5, 0xCD]
        );
        assert!(modbus_matches(&modbus_frame(&body)));
        let mut broken = modbus_frame(&body);
        broken[7] ^= 0xFF;
        assert!(!modbus_matches(&broken));
        assert!(repair_modbus(&mut broken));
        assert!(modbus_matches(&broken));
    }

    #[test]
    fn modbus_mutation_rewrites_fields_and_crc() {
        let mut buf = modbus_frame(&[0x01, 0x03, 0x00, 0x00, 0x00, 0x0A]);
        mutate_modbus(&mut buf, 0, 2);
        assert!(modbus_matches(&buf), "{buf:?}");
        assert_eq!(buf[0], 247);
        mutate_modbus(&mut buf, 1, 0);
        assert_eq!(buf[1], 0x01);
        assert!(modbus_matches(&buf));
        mutate_modbus(&mut buf, 2, 2);
        assert_eq!(&buf[2..4], &[0x00, 0x64]);
        mutate_modbus(&mut buf, 3, 2);
        assert_eq!(&buf[4..6], &[0x00, 0x0A]);
        for call in 0..30 {
            mutate_modbus(&mut buf, call, (call as u8).wrapping_mul(9));
            assert!(modbus_matches(&buf), "call {call}: {buf:?}");
        }
    }

    #[test]
    fn auto_detects_seeds_unless_cli_or_yaml_says_otherwise() {
        let fx = fx3u_frame(b"0");
        let mb = modbus_frame(&[0x01, 0x03, 0x00, 0x00, 0x00, 0x0A]);
        assert!(!modbus_matches(&fx));
        assert!(!fx3u_matches(&mb));
        assert_eq!(
            resolve_protocol(
                ProtocolMode::Auto,
                ProtocolMode::Auto,
                std::slice::from_ref(&fx)
            ),
            ProtocolMode::Fx3u
        );
        assert_eq!(
            resolve_protocol(ProtocolMode::Auto, ProtocolMode::Auto, &[vec![ENQ]]),
            ProtocolMode::Fx3u
        );
        assert_eq!(
            resolve_protocol(
                ProtocolMode::Auto,
                ProtocolMode::Auto,
                std::slice::from_ref(&mb)
            ),
            ProtocolMode::ModbusRtu
        );
        assert_eq!(
            resolve_protocol(ProtocolMode::Auto, ProtocolMode::Auto, &[b"hi".to_vec()]),
            ProtocolMode::None
        );
        assert_eq!(
            resolve_protocol(
                ProtocolMode::Auto,
                ProtocolMode::Auto,
                &[fx.clone(), mb.clone(), mb.clone()]
            ),
            ProtocolMode::ModbusRtu
        );
        assert_eq!(
            resolve_protocol(
                ProtocolMode::Auto,
                ProtocolMode::None,
                std::slice::from_ref(&fx)
            ),
            ProtocolMode::None
        );
        assert_eq!(
            resolve_protocol(ProtocolMode::Auto, ProtocolMode::Fx3u, &[b"hi".to_vec()]),
            ProtocolMode::Fx3u
        );
        assert_eq!(
            resolve_protocol(
                ProtocolMode::None,
                ProtocolMode::Fx3u,
                std::slice::from_ref(&fx)
            ),
            ProtocolMode::None
        );
        assert_eq!(
            resolve_protocol(ProtocolMode::ModbusRtu, ProtocolMode::Auto, &[fx]),
            ProtocolMode::ModbusRtu
        );
        assert!(parse_protocol("nope").is_err());
    }

    #[test]
    fn repair_draw_covers_eighty_percent() {
        let repairs = (0..100).filter(|draw| repair_draw(*draw)).count();
        assert_eq!(repairs, 80);
        assert!(repair_draw(0));
        assert!(repair_draw(79));
        assert!(!repair_draw(80));
        assert!(!repair_draw(99));
    }

    #[test]
    fn the_gate_image_encodes_the_command_compare() {
        let gate = fx3u_gate();
        assert_eq!(gate.command, b'E');
        assert_eq!(gate.solved(), vec![0x02, b'E', 0x03, b'4', b'8']);
        assert!(gate.secret_pc > gate.cmd_branch);
        assert!(gate.fail_pc > gate.secret_pc);
        assert_eq!(&gate.image[8..12], &[0x43, 0xF6, 0x00, 0x04]);
        assert!(gate.image.windows(2).any(|hw| hw == [0x45, 0x23]));
    }
}
