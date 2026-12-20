/* SPDX-License-Identifier: MIT */
//! Single-core firmware auto-boot probe: observes all UARTs and USB OTG CDC
//! enumeration, selects the active input channel and checkpoint, and reports
//! hot spin PCs and polled MMIO registers when boot stalls.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Instant;

use crate::campaign::Campaign;
use crate::config::{parse_config, MachineConfig};
use crate::firmware::{generate_init_yaml, inspect_firmware, label_for_chip, InspectReport};

pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 30_000_000;
/// Idle window written into a ready probe YAML. Override with `--idle-instructions`.
pub const DEFAULT_IDLE_INSTRUCTIONS: u64 = 10_000;
const CHUNK_INSTRUCTIONS: u64 = 250_000;
const UART_QUIET_SETTLE: u64 = 1_500_000;
const UART_RX_QUIET_SETTLE: u64 = 2_000_000;
const USB_POST_READY_SETTLE: u64 = 500_000;
const STALL_SAMPLE_INSTRUCTIONS: u64 = 50_000;

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub max_instructions: u64,
    pub timeout_ms: u64,
    pub chip_override: Option<String>,
    pub base_override: Option<u32>,
    /// `None` writes [`DEFAULT_IDLE_INSTRUCTIONS`]. `Some(0)` disables idle.
    pub idle_instructions: Option<u64>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            timeout_ms: 5_000,
            chip_override: None,
            base_override: None,
            idle_instructions: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UartActivity {
    pub peripheral: String,
    pub first_tx_insn: u64,
    pub last_tx_insn: u64,
    pub total_bytes: usize,
    pub sample: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum ActiveChannel {
    UsbCdc {
        peripheral: String,
        ready_insn: u64,
        banner: Vec<u8>,
    },
    Uart {
        peripheral: String,
        first_tx_insn: u64,
        total_bytes: usize,
        banner: Vec<u8>,
    },
    UartRx {
        peripheral: String,
        first_rx_insn: u64,
        rxneie: bool,
        status_polls: u32,
    },
    Spi {
        peripheral: String,
        transfers: u32,
    },
}

#[derive(Debug, Clone)]
pub struct ProbeReport {
    pub inspect: InspectReport,
    pub chip: String,
    pub status: String,
    pub total_instructions: u64,
    pub wall_ms: f64,
    pub active_channel: Option<ActiveChannel>,
    pub uart_activity: Vec<UartActivity>,
    pub recommended_checkpoint: Option<u64>,
    pub recommended_idle: u64,
    pub fault_detail: Option<String>,
    pub fault_pc: Option<u32>,
    pub fallbacks: Vec<u32>,
    pub hot_pcs: Vec<(u32, u64)>,
    pub polled_mmio: Vec<(u32, u64)>,
}

pub fn run_probe(
    raw: &[u8],
    config_override: Option<&MachineConfig>,
    opts: &ProbeOptions,
) -> Result<ProbeReport, String> {
    let started = Instant::now();
    let inspect = inspect_firmware(raw, opts.base_override)?;

    let owned_cfg;
    let cfg = match config_override {
        Some(c) => c,
        None => {
            let yaml = generate_init_yaml(&inspect, opts.chip_override.as_deref(), "probe", false)?;
            let value: serde_yaml::Value = serde_yaml::from_str(&yaml)
                .map_err(|err| format!("generated probe yaml invalid: {err}"))?;
            owned_cfg = parse_config(value)?;
            &owned_cfg
        }
    };
    let chip = cfg
        .chip
        .clone()
        .or_else(|| inspect.suggested_chip.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let mut campaign = Campaign::boot_raw(cfg, raw)?;

    let mut total_instructions: u64 = 0;
    let mut uarts: BTreeMap<String, UartActivity> = BTreeMap::new();
    let mut rx_uarts_seen: BTreeMap<String, (u64, bool, u32)> = BTreeMap::new();
    let mut spi_seen: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    let mut usb_ready: Option<(String, u64, Vec<u8>)> = None;
    let mut usb_settle_until: Option<u64> = None;
    let mut fault_detail: Option<String> = None;
    let mut fault_pc: Option<u32> = None;
    let mut stopped_status = "stalled".to_string();

    while total_instructions < opts.max_instructions {
        let remaining = opts.max_instructions - total_instructions;
        let step = remaining.min(CHUNK_INSTRUCTIONS);
        let (status, detail, insns, pc) = campaign.probe_step(step, opts.timeout_ms)?;
        total_instructions += insns;

        for (name, bytes) in campaign.drain_all_uarts() {
            let entry = uarts.entry(name.clone()).or_insert_with(|| UartActivity {
                peripheral: name,
                first_tx_insn: total_instructions,
                last_tx_insn: total_instructions,
                total_bytes: 0,
                sample: Vec::new(),
            });
            entry.last_tx_insn = total_instructions;
            entry.total_bytes += bytes.len();
            if entry.sample.len() < 512 {
                let take = (512 - entry.sample.len()).min(bytes.len());
                entry.sample.extend_from_slice(&bytes[..take]);
            }
        }

        for (name, rxneie, polls) in campaign.active_rx_uarts() {
            let entry = rx_uarts_seen
                .entry(name)
                .or_insert((total_instructions, rxneie, polls));
            entry.1 |= rxneie;
            entry.2 = polls;
        }

        for (name, xfers) in campaign.active_spi() {
            let entry = spi_seen.entry(name).or_insert((total_instructions, xfers));
            entry.1 = xfers;
        }

        for (name, ready, banner) in campaign.poll_usb_ready() {
            if ready {
                if let Some((_, _, ref mut existing)) = usb_ready {
                    if existing.len() < 512 {
                        let take = (512 - existing.len()).min(banner.len());
                        existing.extend_from_slice(&banner[..take]);
                    }
                } else {
                    usb_ready = Some((name, total_instructions, banner));
                    usb_settle_until = Some(total_instructions + USB_POST_READY_SETTLE);
                }
            }
        }

        if status == "fault" {
            stopped_status = "fault".to_string();
            fault_detail = Some(detail);
            fault_pc = Some(pc);
            break;
        }
        if status == "halted" {
            stopped_status = "halted".to_string();
            fault_detail = if detail.is_empty() { None } else { Some(detail) };
            fault_pc = Some(pc);
            break;
        }
        if status == "timeout" {
            stopped_status = "timeout".to_string();
            fault_pc = Some(pc);
            break;
        }
        if let Some(until) = usb_settle_until {
            if total_instructions >= until {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs && !uarts.is_empty() {
            let latest_tx = uarts.values().map(|u| u.last_tx_insn).max().unwrap_or(0);
            if total_instructions.saturating_sub(latest_tx) >= UART_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs && uarts.is_empty() && !rx_uarts_seen.is_empty() {
            let earliest_rx = rx_uarts_seen.values().map(|v| v.0).min().unwrap_or(total_instructions);
            if total_instructions.saturating_sub(earliest_rx) >= UART_RX_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs && uarts.is_empty() && rx_uarts_seen.is_empty() && !spi_seen.is_empty() {
            let earliest_spi = spi_seen.values().map(|v| v.0).min().unwrap_or(total_instructions);
            if total_instructions.saturating_sub(earliest_spi) >= UART_RX_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        }
    }

    let mut uart_activity: Vec<UartActivity> = uarts.into_values().collect();
    uart_activity.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.first_tx_insn.cmp(&b.first_tx_insn))
    });

    let (active_channel, recommended_checkpoint) = if let Some((periph, ready_insn, banner)) =
        usb_ready
    {
        let ckpt = (ready_insn + 500_000).min(total_instructions.max(ready_insn));
        (
            Some(ActiveChannel::UsbCdc {
                peripheral: periph,
                ready_insn,
                banner,
            }),
            Some(ckpt),
        )
    } else if let Some(top) = uart_activity.first() {
        let ckpt = (top.last_tx_insn + 250_000).min(total_instructions.max(top.last_tx_insn));
        (
            Some(ActiveChannel::Uart {
                peripheral: top.peripheral.clone(),
                first_tx_insn: top.first_tx_insn,
                total_bytes: top.total_bytes,
                banner: top.sample.clone(),
            }),
            Some(ckpt),
        )
    } else if !rx_uarts_seen.is_empty() {
        let mut rx_list: Vec<(String, u64, bool, u32)> = rx_uarts_seen
            .into_iter()
            .map(|(k, (ins, rxneie, polls))| (k, ins, rxneie, polls))
            .collect();
        rx_list.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.1.cmp(&b.1))
        });
        let (periph, first_rx_insn, rxneie, status_polls) = rx_list.remove(0);
        let ckpt = (first_rx_insn + 500_000).min(total_instructions.max(first_rx_insn));
        (
            Some(ActiveChannel::UartRx {
                peripheral: periph,
                first_rx_insn,
                rxneie,
                status_polls,
            }),
            Some(ckpt),
        )
    } else if !spi_seen.is_empty() {
        let mut spi_list: Vec<(String, u64, u32)> = spi_seen
            .into_iter()
            .map(|(k, (ins, xfers))| (k, ins, xfers))
            .collect();
        spi_list.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let (periph, first_insn, transfers) = spi_list.remove(0);
        let ckpt = (first_insn + 500_000).min(total_instructions.max(first_insn));
        (
            Some(ActiveChannel::Spi {
                peripheral: periph,
                transfers,
            }),
            Some(ckpt),
        )
    } else {
        (None, None)
    };

    if active_channel.is_some() && stopped_status == "stalled" {
        stopped_status = "ready".to_string();
    }

    let mut hot_pcs = Vec::new();
    let mut polled_mmio = Vec::new();
    if stopped_status == "stalled" {
        if let Ok((pcs, mmio)) = campaign.sample_stall(STALL_SAMPLE_INSTRUCTIONS, 2_000) {
            hot_pcs = pcs;
            polled_mmio = mmio;
        }
    }

    let fallbacks = campaign.boot_fallbacks().to_vec();

    Ok(ProbeReport {
        inspect,
        chip,
        status: stopped_status,
        total_instructions,
        wall_ms: started.elapsed().as_secs_f64() * 1000.0,
        active_channel,
        uart_activity,
        recommended_checkpoint,
        recommended_idle: opts
            .idle_instructions
            .unwrap_or(DEFAULT_IDLE_INSTRUCTIONS),
        fault_detail,
        fault_pc,
        fallbacks,
        hot_pcs,
        polled_mmio,
    })
}

pub fn generate_probe_yaml(report: &ProbeReport, name: &str) -> Result<String, String> {
    let channel = report
        .active_channel
        .as_ref()
        .ok_or("probe did not detect an active UART, USB CDC, or SPI channel")?;
    let include_usb = matches!(channel, ActiveChannel::UsbCdc { .. });
    let mut yaml = generate_init_yaml(&report.inspect, Some(&report.chip), name, include_usb)?;
    let ckpt = report
        .recommended_checkpoint
        .unwrap_or(report.total_instructions.max(250_000));
    if let ActiveChannel::Spi { peripheral, .. } = channel {
        let entry = format!("  - {{name: bus, kind: spi, peripheral: {peripheral}, miso: 0x00}}\n");
        if let Some(pos) = yaml.find("devices:\n") {
            yaml.insert_str(pos + "devices:\n".len(), &entry);
        } else {
            let _ = writeln!(yaml);
            let _ = writeln!(yaml, "devices:");
            yaml.push_str(&entry);
        }
    }
    let _ = writeln!(yaml);
    let _ = writeln!(yaml, "fuzz:");
    match channel {
        ActiveChannel::UsbCdc { peripheral, .. } => {
            let _ = writeln!(yaml, "  mode: usb_cdc");
            let _ = writeln!(yaml, "  peripheral: {peripheral}");
            let _ = writeln!(yaml, "  usb_cdc:");
            let _ = writeln!(yaml, "    max_size: 256");
            let _ = writeln!(yaml, "    newline: true");
        }
        ActiveChannel::Uart { peripheral, .. } | ActiveChannel::UartRx { peripheral, .. } => {
            let _ = writeln!(yaml, "  mode: uart");
            let _ = writeln!(yaml, "  uart:");
            let _ = writeln!(yaml, "    name: {peripheral}");
            let _ = writeln!(yaml, "    max_size: 256");
        }
        ActiveChannel::Spi { .. } => {
            let _ = writeln!(yaml, "  mode: spi");
            let _ = writeln!(yaml, "  spi:");
            let _ = writeln!(yaml, "    name: bus");
            let _ = writeln!(yaml, "    max_size: 256");
        }
    }
    let _ = writeln!(yaml, "  checkpoint:");
    let _ = writeln!(yaml, "    mode: instructions");
    let _ = writeln!(yaml, "    instructions: {ckpt}");
    let _ = writeln!(yaml, "  exec:");
    let _ = writeln!(yaml, "    max_instructions: 200000");
    let _ = writeln!(yaml, "    idle_instructions: {}", report.recommended_idle);
    let _ = writeln!(yaml, "  hang_on_limit: false");
    Ok(yaml)
}

fn preview_ascii(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes.iter().take(160) {
        match b {
            0x20..=0x7E => out.push(b as char),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            other => {
                let _ = write!(out, "\\x{other:02x}");
            }
        }
    }
    out
}

fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn format_probe_text(report: &ProbeReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "format: {}", report.inspect.format.as_str());
    let _ = writeln!(out, "chip: {}", report.chip);
    let _ = writeln!(out, "status: {}", report.status);
    let _ = writeln!(
        out,
        "instructions: {} ({:.1} ms)",
        report.total_instructions, report.wall_ms
    );
    match &report.active_channel {
        Some(ActiveChannel::UsbCdc {
            peripheral,
            ready_insn,
            banner,
        }) => {
            let _ = writeln!(
                out,
                "active_channel: usb_cdc ({peripheral}, ready at {ready_insn} insns)"
            );
            if !banner.is_empty() {
                let _ = writeln!(out, "usb_banner: \"{}\"", preview_ascii(banner));
            }
        }
        Some(ActiveChannel::Uart {
            peripheral,
            first_tx_insn,
            total_bytes,
            banner,
        }) => {
            let _ = writeln!(
                out,
                "active_channel: uart ({peripheral}, first TX at {first_tx_insn} insns, {total_bytes} bytes)"
            );
            if !banner.is_empty() {
                let _ = writeln!(out, "uart_banner: \"{}\"", preview_ascii(banner));
            }
        }
        Some(ActiveChannel::UartRx {
            peripheral,
            first_rx_insn,
            rxneie,
            status_polls,
        }) => {
            let _ = writeln!(
                out,
                "active_channel: uart_rx ({peripheral}, RX active at {first_rx_insn} insns, rxneie={rxneie}, polls={status_polls})"
            );
        }
        Some(ActiveChannel::Spi {
            peripheral,
            transfers,
        }) => {
            let _ = writeln!(
                out,
                "active_channel: spi ({peripheral}, {transfers} transfers)"
            );
        }
        None => {
            let _ = writeln!(out, "active_channel: none");
        }
    }
    if let Some(ckpt) = report.recommended_checkpoint {
        let _ = writeln!(out, "recommended_checkpoint: {ckpt}");
    }
    if report.uart_activity.len() > 1
        || (matches!(report.active_channel, Some(ActiveChannel::UsbCdc { .. }))
            && !report.uart_activity.is_empty())
    {
        let _ = writeln!(out, "uart_activity:");
        for u in &report.uart_activity {
            let _ = writeln!(
                out,
                "  {}: {} bytes (first TX at {} insns) \"{}\"",
                u.peripheral,
                u.total_bytes,
                u.first_tx_insn,
                preview_ascii(&u.sample)
            );
        }
    }
    if let Some(detail) = &report.fault_detail {
        match report.fault_pc {
            Some(pc) => {
                let _ = writeln!(out, "stop: {detail} at pc {pc:#010x}");
            }
            None => {
                let _ = writeln!(out, "stop: {detail}");
            }
        }
    }
    if !report.fallbacks.is_empty() {
        let list = report
            .fallbacks
            .iter()
            .take(12)
            .map(|a| format!("{a:#010x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "mmio_fallbacks ({}): [{list}]", report.fallbacks.len());
    }
    if !report.hot_pcs.is_empty() {
        let _ = writeln!(out, "stall_hot_pcs:");
        for (pc, hits) in &report.hot_pcs {
            let _ = writeln!(out, "  {pc:#010x}  {hits} blocks");
        }
    }
    if !report.polled_mmio.is_empty() {
        let _ = writeln!(out, "stall_polled_mmio:");
        for (addr, hits) in &report.polled_mmio {
            let base = addr & !0x3FF;
            let off = addr & 0x3FF;
            match label_for_chip(&report.chip, base) {
                Some(label) => {
                    let _ = writeln!(out, "  {addr:#010x}  {hits} reads  ({label}+{off:#x})");
                }
                None => {
                    let _ = writeln!(out, "  {addr:#010x}  {hits} reads");
                }
            }
        }
    }
    out
}

pub fn format_probe_json(report: &ProbeReport) -> String {
    let mut out = String::from("{\n");
    let _ = writeln!(out, "  \"format\": \"{}\",", report.inspect.format.as_str());
    let _ = writeln!(out, "  \"chip\": \"{}\",", escape_json(&report.chip));
    let _ = writeln!(out, "  \"status\": \"{}\",", escape_json(&report.status));
    let _ = writeln!(out, "  \"instructions\": {},", report.total_instructions);
    let _ = writeln!(out, "  \"wall_ms\": {:.3},", report.wall_ms);
    match &report.active_channel {
        Some(ActiveChannel::UsbCdc {
            peripheral,
            ready_insn,
            banner,
        }) => {
            let _ = writeln!(
                out,
                "  \"active_channel\": {{\"kind\": \"usb_cdc\", \"peripheral\": \"{}\", \"ready_insn\": {}, \"banner\": \"{}\"}},",
                escape_json(peripheral),
                ready_insn,
                escape_json(&preview_ascii(banner))
            );
        }
        Some(ActiveChannel::Uart {
            peripheral,
            first_tx_insn,
            total_bytes,
            banner,
        }) => {
            let _ = writeln!(
                out,
                "  \"active_channel\": {{\"kind\": \"uart\", \"peripheral\": \"{}\", \"first_tx_insn\": {}, \"total_bytes\": {}, \"banner\": \"{}\"}},",
                escape_json(peripheral),
                first_tx_insn,
                total_bytes,
                escape_json(&preview_ascii(banner))
            );
        }
        Some(ActiveChannel::UartRx {
            peripheral,
            first_rx_insn,
            rxneie,
            status_polls,
        }) => {
            let _ = writeln!(
                out,
                "  \"active_channel\": {{\"kind\": \"uart_rx\", \"peripheral\": \"{}\", \"first_rx_insn\": {}, \"rxneie\": {}, \"status_polls\": {}}},",
                escape_json(peripheral),
                first_rx_insn,
                rxneie,
                status_polls
            );
        }
        Some(ActiveChannel::Spi {
            peripheral,
            transfers,
        }) => {
            let _ = writeln!(
                out,
                "  \"active_channel\": {{\"kind\": \"spi\", \"peripheral\": \"{}\", \"transfers\": {}}},",
                escape_json(peripheral),
                transfers
            );
        }
        None => {
            let _ = writeln!(out, "  \"active_channel\": null,");
        }
    }
    match report.recommended_checkpoint {
        Some(c) => {
            let _ = writeln!(out, "  \"recommended_checkpoint\": {c},");
        }
        None => {
            let _ = writeln!(out, "  \"recommended_checkpoint\": null,");
        }
    }
    match &report.fault_detail {
        Some(d) => {
            let _ = writeln!(out, "  \"fault_detail\": \"{}\",", escape_json(d));
        }
        None => {
            let _ = writeln!(out, "  \"fault_detail\": null,");
        }
    }
    match report.fault_pc {
        Some(pc) => {
            let _ = writeln!(out, "  \"fault_pc\": \"{pc:#010x}\",");
        }
        None => {
            let _ = writeln!(out, "  \"fault_pc\": null,");
        }
    }
    out.push_str("  \"hot_pcs\": [");
    for (i, (pc, hits)) in report.hot_pcs.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{{\"pc\": \"{pc:#010x}\", \"hits\": {hits}}}");
    }
    out.push_str("],\n  \"polled_mmio\": [");
    for (i, (addr, hits)) in report.polled_mmio.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{{\"addr\": \"{addr:#010x}\", \"hits\": {hits}}}");
    }
    out.push_str("]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Minimal synthetic F4 firmware that writes "OK\n" to USART1 (0x4001_1000)
    /// and then spins.
    fn synthetic_uart_banner_f4() -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000); // SP
        push_u32(&mut img, 0x0800_0009); // Reset (Thumb)
        // 0x0800_0008:
        push_u16(&mut img, 0x4C04); // ldr r4, [pc, #16] -> 0x0800_001C (USART1)
        push_u16(&mut img, 0x204F); // movs r0, #'O'
        push_u16(&mut img, 0x6060); // str r0, [r4, #4]  DR
        push_u16(&mut img, 0x204B); // movs r0, #'K'
        push_u16(&mut img, 0x6060); // str r0, [r4, #4]  DR
        push_u16(&mut img, 0x200A); // movs r0, #'\n'
        push_u16(&mut img, 0x6060); // str r0, [r4, #4]  DR
        push_u16(&mut img, 0xE7FE); // b .
        // 0x0800_0018: padding to 0x1C
        push_u16(&mut img, 0xBF00);
        push_u16(&mut img, 0xBF00);
        // 0x0800_001C: literal pool
        push_u32(&mut img, 0x4001_1000); // F4 USART1
        push_u32(&mut img, 0x4002_3800); // F4 RCC (helps chip guess)
        push_u32(&mut img, 0x4002_3C00); // F4 FLASH
        img
    }

    /// Synthetic F4 firmware that unlocks FLASH_KEYR, sets FLASH_CR.PG, writes
    /// 0xCAFEBABE to 0x0800_4000, clears PG, locks FLASH, reads back 0x0800_4000,
    /// writes 'P' to USART1 if it matched, then optionally faults on a locked
    /// flash write or NULL write.
    fn ldr_pc(img: &[u8], rt: u16, pool_off: usize) -> u16 {
        let base = (img.len() + 4) & !3;
        let diff = pool_off - base;
        assert!(diff.is_multiple_of(4) && diff / 4 <= 255);
        0x4800 | (rt << 8) | ((diff / 4) as u16)
    }

    fn synthetic_flash_pg_f4(fault_mode: u8) -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000); // SP
        push_u32(&mut img, 0x0800_0009); // Reset
        let insn = ldr_pc(&img, 4, 0x40); push_u16(&mut img, insn); // r4 = FLASH
        let insn = ldr_pc(&img, 1, 0x44); push_u16(&mut img, insn); // r1 = KEY1
        push_u16(&mut img, 0x6061); // str r1, [r4, #4]  FLASH_KEYR = KEY1
        let insn = ldr_pc(&img, 1, 0x48); push_u16(&mut img, insn); // r1 = KEY2
        push_u16(&mut img, 0x6061); // str r1, [r4, #4]  FLASH_KEYR = KEY2
        push_u16(&mut img, 0x2101); // movs r1, #1 (PG)
        push_u16(&mut img, 0x6121); // str r1, [r4, #0x10] FLASH_CR = PG
        let insn = ldr_pc(&img, 2, 0x4C); push_u16(&mut img, insn); // r2 = 0x0800_4000
        let insn = ldr_pc(&img, 3, 0x50); push_u16(&mut img, insn); // r3 = 0xCAFE_BABE
        push_u16(&mut img, 0x6013); // str r3, [r2, #0]  program flash
        let insn = ldr_pc(&img, 1, 0x54); push_u16(&mut img, insn); // r1 = LOCK
        push_u16(&mut img, 0x6121); // str r1, [r4, #0x10] FLASH_CR = LOCK
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        push_u16(&mut img, 0xD104); // bne spin
        let insn = ldr_pc(&img, 5, 0x58); push_u16(&mut img, insn); // r5 = USART1
        push_u16(&mut img, 0x2050); // movs r0, #'P'
        push_u16(&mut img, 0x6068); // str r0, [r5, #4]
        match fault_mode {
            1 => {
                push_u16(&mut img, 0x6013); // locked flash write -> prot_write
                push_u16(&mut img, 0xE7FE); // b .
            }
            2 => {
                push_u16(&mut img, 0x2000); // movs r0, #0
                push_u16(&mut img, 0x6003); // NULL write -> prot_write at 0x0
            }
            _ => {
                push_u16(&mut img, 0xBF00); // nop
                push_u16(&mut img, 0xE7FE); // b .
            }
        }
        while img.len() < 0x40 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4002_3C00); // 0x40 FLASH
        push_u32(&mut img, 0x4567_0123); // 0x44 KEY1
        push_u32(&mut img, 0xCDEF_89AB); // 0x48 KEY2
        push_u32(&mut img, 0x0800_4000); // 0x4C flash target
        push_u32(&mut img, 0xCAFE_BABE); // 0x50 pattern
        push_u32(&mut img, 0x8000_0000); // 0x54 LOCK
        push_u32(&mut img, 0x4001_1000); // 0x58 USART1
        push_u32(&mut img, 0x4002_3800); // 0x5C RCC
        img
    }

    #[test]
    fn probe_detects_uart_banner_and_generates_fuzz_yaml() {
        let fw = synthetic_uart_banner_f4();
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("probe");
        assert_eq!(report.status, "ready");
        assert_eq!(report.chip, "stm32f405");
        match report.active_channel.as_ref().expect("active channel") {
            ActiveChannel::Uart {
                peripheral, banner, ..
            } => {
                assert_eq!(peripheral, "usart1");
                assert_eq!(banner, b"OK\n");
            }
            other => panic!("expected uart channel, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "synth-uart").expect("probe yaml");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse probe yaml");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
        assert_eq!(
            parsed.fuzz.as_ref().unwrap().uart_name.as_deref(),
            Some("usart1")
        );
        assert_eq!(
            parsed.fuzz.as_ref().unwrap().exec_idle,
            Some(DEFAULT_IDLE_INSTRUCTIONS)
        );
        let mut disabled = report.clone();
        disabled.recommended_idle = 0;
        let yaml_off = generate_probe_yaml(&disabled, "synth-uart").expect("probe yaml off");
        let parsed_off =
            parse_config(serde_yaml::from_str(&yaml_off).unwrap()).expect("parse probe yaml off");
        assert_eq!(parsed_off.fuzz.as_ref().unwrap().exec_idle, None);
    }

    #[test]
    fn flash_pg_allows_unlocked_flash_write_and_keeps_locked_and_null_protected() {
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };

        // 0: unlock + PG write + relock + verify readback -> succeeds cleanly
        let ok = run_probe(&synthetic_flash_pg_f4(0), None, &opts).expect("ok flash pg");
        assert_eq!(ok.status, "ready", "{ok:?}");
        match ok.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart { banner, .. } => assert_eq!(banner, b"P"),
            other => panic!("expected uart, got {other:?}"),
        }

        // 1: writing to 0x0800_4000 after relocking must fault with prot write
        let locked = run_probe(&synthetic_flash_pg_f4(1), None, &opts).expect("locked fault");
        assert_eq!(locked.status, "fault");
        assert!(
            locked
                .fault_detail
                .as_deref()
                .unwrap_or("")
                .contains("prot write at 0x8004000"),
            "unexpected fault: {:?}",
            locked.fault_detail
        );

        // 2: writing to 0x0 (NULL) must still fault with prot write at 0x0
        let null_w = run_probe(&synthetic_flash_pg_f4(2), None, &opts).expect("null fault");
        assert_eq!(null_w.status, "fault");
        assert!(
            null_w
                .fault_detail
                .as_deref()
                .unwrap_or("")
                .contains("prot write at 0x0"),
            "unexpected fault: {:?}",
            null_w.fault_detail
        );
    }

    /// Synthetic F4 firmware that programs flash + writes RTC_BKP1R + triggers
    /// AIRCR.SYSRESETREQ. When loop_forever is false, the post-reset boot
    /// verifies RCC_CSR.SFTRSTF, RTC_BKP1R, and the programmed flash word and
    /// emits "R" on USART1.
    fn synthetic_soft_reset_f4(loop_forever: bool) -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000); // SP
        push_u32(&mut img, 0x0800_0009); // Reset
        let insn = ldr_pc(&img, 4, 0x60); push_u16(&mut img, insn); // r4 = RTC_BKP1R
        let insn = ldr_pc(&img, 3, 0x64); push_u16(&mut img, insn); // r3 = 0x1234_5678
        push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        if loop_forever {
            push_u16(&mut img, 0xBF00); // nop (always reset)
        } else {
            push_u16(&mut img, 0xD016); // beq +44 -> offset 0x42
        }
        // First boot: write RTC_BKP1R, unlock + program flash 0x0800_4000, then SYSRESETREQ
        push_u16(&mut img, 0x6023); // str r3, [r4, #0]  RTC_BKP1R = 0x1234_5678
        let insn = ldr_pc(&img, 5, 0x68); push_u16(&mut img, insn); // r5 = FLASH
        let insn = ldr_pc(&img, 1, 0x6C); push_u16(&mut img, insn); // r1 = KEY1
        push_u16(&mut img, 0x6069); // str r1, [r5, #4]
        let insn = ldr_pc(&img, 1, 0x70); push_u16(&mut img, insn); // r1 = KEY2
        push_u16(&mut img, 0x6069); // str r1, [r5, #4]
        push_u16(&mut img, 0x2101); // movs r1, #1 (PG)
        push_u16(&mut img, 0x6129); // str r1, [r5, #0x10]
        let insn = ldr_pc(&img, 2, 0x74); push_u16(&mut img, insn); // r2 = 0x0800_4000
        push_u16(&mut img, 0x6013); // str r3, [r2, #0]  program flash
        let insn = ldr_pc(&img, 1, 0x78); push_u16(&mut img, insn); // r1 = LOCK
        push_u16(&mut img, 0x6129); // str r1, [r5, #0x10]
        let insn = ldr_pc(&img, 6, 0x7C); push_u16(&mut img, insn); // r6 = AIRCR
        let insn = ldr_pc(&img, 1, 0x80); push_u16(&mut img, insn); // r1 = 0x05FA_0004
        push_u16(&mut img, 0x6031); // str r1, [r6, #0]  SYSRESETREQ
        push_u16(&mut img, 0xE7FE); // b .
        while img.len() < 0x42 {
            push_u16(&mut img, 0xBF00);
        }
        // post_reset at 0x42: verify flash[0x0800_4000] == r3 and RCC_CSR.SFTRSTF != 0
        let insn = ldr_pc(&img, 2, 0x74); push_u16(&mut img, insn); // r2 = 0x0800_4000
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        push_u16(&mut img, 0xD106); // bne spin
        let insn = ldr_pc(&img, 2, 0x84); push_u16(&mut img, insn); // r2 = RCC_CSR
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x0F00); // lsrs r0, r0, #28
        push_u16(&mut img, 0xD002); // beq spin
        let insn = ldr_pc(&img, 5, 0x88); push_u16(&mut img, insn); // r5 = USART1
        push_u16(&mut img, 0x2052); // movs r0, #'R'
        push_u16(&mut img, 0x6068); // str r0, [r5, #4]
        push_u16(&mut img, 0xE7FE); // spin: b .
        while img.len() < 0x60 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4000_2854); // 0x60 RTC_BKP1R
        push_u32(&mut img, 0x1234_5678); // 0x64 magic
        push_u32(&mut img, 0x4002_3C00); // 0x68 FLASH
        push_u32(&mut img, 0x4567_0123); // 0x6C KEY1
        push_u32(&mut img, 0xCDEF_89AB); // 0x70 KEY2
        push_u32(&mut img, 0x0800_4000); // 0x74 flash target
        push_u32(&mut img, 0x8000_0000); // 0x78 LOCK
        push_u32(&mut img, 0xE000_ED0C); // 0x7C AIRCR
        push_u32(&mut img, 0x05FA_0004); // 0x80 VECTKEY | SYSRESETREQ
        push_u32(&mut img, 0x4002_3874); // 0x84 RCC_CSR
        push_u32(&mut img, 0x4001_1000); // 0x88 USART1
        push_u32(&mut img, 0x4002_3800); // 0x8C RCC
        img
    }

    #[test]
    fn soft_reset_preserves_flash_and_rtc_backup_and_caps_loops() {
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let ok = run_probe(&synthetic_soft_reset_f4(false), None, &opts).expect("soft reset ok");
        assert_eq!(ok.status, "ready", "{ok:?}");
        match ok.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart { banner, .. } => assert_eq!(banner, b"R"),
            other => panic!("expected uart, got {other:?}"),
        }

        let looped = run_probe(&synthetic_soft_reset_f4(true), None, &opts).expect("soft reset cap");
        assert_eq!(looped.status, "fault", "{looped:?}");
        assert!(
            looped
                .fault_detail
                .as_deref()
                .unwrap_or("")
                .contains("core reset request 1"),
            "unexpected detail: {:?}",
            looped.fault_detail
        );
    }

    #[test]
    fn probe_detects_silent_uart_rx_channel_and_svc_0x3f_default_stub() {
        let mut img = Vec::new();
        // Vector table: 16 entries (0x40 bytes), SVCall (vec 11) points to b . at 0x40
        push_u32(&mut img, 0x2002_0000); // SP
        push_u32(&mut img, 0x0800_0045); // Reset at 0x44
        for _ in 2..16u32 {
            push_u32(&mut img, 0x0800_0041);
        }
        // 0x40: Default_Handler: b . ; nop
        push_u16(&mut img, 0xE7FE);
        push_u16(&mut img, 0xBF00);
        // 0x44: Reset: svc #0x3f, then enable USART2 CR1 = UE|RE|RXNEIE, then spin
        push_u16(&mut img, 0xDF3F); // svc #0x3f
        let insn = ldr_pc(&img, 4, 0x60); push_u16(&mut img, insn); // r4 = USART2
        let insn = ldr_pc(&img, 1, 0x64); push_u16(&mut img, insn); // r1 = UE|RE|RXNEIE
        push_u16(&mut img, 0x60E1); // str r1, [r4, #0x0C] CR1
        push_u16(&mut img, 0xE7FE); // b .
        while img.len() < 0x60 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4000_4400); // 0x60 USART2
        push_u32(&mut img, 0x0000_2024); // 0x64 UE|RE|RXNEIE
        push_u32(&mut img, 0x4002_3800); // 0x68 RCC

        let opts = ProbeOptions {
            max_instructions: 3_000_000,
            ..Default::default()
        };
        let report = run_probe(&img, None, &opts).expect("silent uart rx probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("uart_rx") {
            ActiveChannel::UartRx {
                peripheral, rxneie, ..
            } => {
                assert_eq!(peripheral, "usart2");
                assert!(*rxneie);
            }
            other => panic!("expected uart_rx, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "silent-rx").expect("yaml");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
        assert_eq!(
            parsed.fuzz.as_ref().unwrap().uart_name.as_deref(),
            Some("usart2")
        );
        assert_eq!(
            parsed.fuzz.as_ref().unwrap().exec_idle,
            Some(DEFAULT_IDLE_INSTRUCTIONS)
        );
    }

    #[test]
    fn probe_stall_labels_follow_the_chip_profile() {
        let inspect = InspectReport {
            format: crate::firmware::FirmwareFormat::RawBin,
            base: 0x0800_0000,
            size: 16,
            segments: vec![(0x0800_0000, 0x0800_0010)],
            entry: None,
            vector: None,
            peripherals: Vec::new(),
            suggested_chip: Some("stm32l4".to_string()),
            has_usb_otg_fs: false,
        };
        let mut report = ProbeReport {
            inspect,
            chip: "stm32l4".to_string(),
            status: "stalled".to_string(),
            total_instructions: 12,
            wall_ms: 1.0,
            active_channel: None,
            uart_activity: Vec::new(),
            recommended_checkpoint: None,
            recommended_idle: 0,
            fault_detail: None,
            fault_pc: None,
            fallbacks: Vec::new(),
            hot_pcs: Vec::new(),
            polled_mmio: vec![(0x4002_1000, 9)],
        };
        let text = format_probe_text(&report);
        assert!(text.contains("(RCC+0x0)"), "{text}");
        assert!(!text.contains("GPIOE"), "{text}");

        report.chip = "samd21".to_string();
        report.inspect.base = 0;
        report.inspect.suggested_chip = Some("samd21".to_string());
        report.polled_mmio = vec![(0x4000_0C00, 7)];
        let text = format_probe_text(&report);
        assert!(text.contains("(GCLK+0x0)"), "{text}");
        assert!(!text.contains("TIM5"), "{text}");

        report.polled_mmio = vec![(0x4200_081C, 11)];
        let text = format_probe_text(&report);
        assert!(text.contains("(SERCOM0+0x1c)"), "{text}");
    }
}
