/* SPDX-License-Identifier: MIT */
//! Single-core firmware auto-boot probe: observes all UARTs, USB CDC
//! enumeration, SPI transfers, and I2C address phases, selects the active
//! input channel and checkpoint, and reports hot spin PCs and polled MMIO
//! registers when boot stalls.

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

/// Per-UART RX telemetry accumulated across probe steps.
///
/// Status-register reads that occur only while TX bytes are still being
/// emitted are TX-wait polls. Genuine RX activity is an RX data-register
/// read, or a status poll in a step where TX did not increase.
#[derive(Debug, Clone, Default)]
struct RxUartTrack {
    first_insn: u64,
    rxneie: bool,
    polls: u32,
    reads: u32,
    quiet_tx_polls: u32,
}

impl RxUartTrack {
    fn genuine_rx(&self) -> bool {
        self.reads > 0 || self.quiet_tx_polls > 0
    }
}

#[derive(Debug, Clone)]
pub struct UartActivity {
    pub peripheral: String,
    pub first_tx_insn: u64,
    pub last_tx_insn: u64,
    pub total_bytes: usize,
    pub printable_bytes: usize,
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
    I2c {
        peripheral: String,
        xfers: u32,
        addresses: Vec<u8>,
        first_insn: u64,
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
    pub ro_write_findings: Vec<jig_core::RoWriteFinding>,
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
            let yaml = generate_init_yaml(&inspect, opts.chip_override.as_deref(), "probe", true)?;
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
    let mut inspect = inspect;
    if !inspect.has_usb_fs
        && inspect.peripherals.iter().any(|hit| {
            hit.base
                == if matches!(
                    chip.as_str(),
                    "stm32l4" | "stm32l476" | "stm32l432" | "stm32wb"
                ) {
                    0x4000_6800
                } else {
                    0x4000_5C00
                }
        })
        && matches!(
            chip.as_str(),
            "stm32f0"
                | "stm32f030"
                | "stm32f103"
                | "stm32f103c8"
                | "stm32f3"
                | "stm32f303"
                | "stm32l4"
                | "stm32l476"
                | "stm32l432"
                | "stm32wb"
        )
    {
        inspect.has_usb_fs = true;
    }

    let mut campaign = Campaign::boot_raw(cfg, raw, true)?;
    campaign.enable_i2c_discovery();

    let mut total_instructions: u64 = 0;
    let mut uarts: BTreeMap<String, UartActivity> = BTreeMap::new();
    let mut rx_uarts_seen: BTreeMap<String, RxUartTrack> = BTreeMap::new();
    let mut uart_step_prev: BTreeMap<String, (usize, u32)> = BTreeMap::new();
    let mut spi_seen: BTreeMap<String, (u64, u64, u32)> = BTreeMap::new();
    let mut i2c_seen: BTreeMap<String, (u64, u64, u32, Vec<u8>)> = BTreeMap::new();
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
                printable_bytes: 0,
                sample: Vec::new(),
            });
            entry.last_tx_insn = total_instructions;
            entry.total_bytes += bytes.len();
            entry.printable_bytes += printable_ascii_count(&bytes);
            if entry.sample.len() < 512 {
                let take = (512 - entry.sample.len()).min(bytes.len());
                entry.sample.extend_from_slice(&bytes[..take]);
            }
        }

        for (name, receiver, rxneie, polls, reads) in campaign.uart_rx_snapshot() {
            let tx_bytes = uarts.get(&name).map(|u| u.total_bytes).unwrap_or(0);
            let (last_tx_bytes, last_polls) = uart_step_prev.get(&name).copied().unwrap_or((0, 0));
            let tx_delta = tx_bytes.saturating_sub(last_tx_bytes);
            let polls_delta = polls.saturating_sub(last_polls);
            uart_step_prev.insert(name.clone(), (tx_bytes, polls));
            if !receiver || !(rxneie || polls > 0 || reads > 0) {
                continue;
            }
            let entry = rx_uarts_seen.entry(name).or_insert_with(|| RxUartTrack {
                first_insn: total_instructions,
                ..RxUartTrack::default()
            });
            entry.rxneie |= rxneie;
            if tx_delta == 0 && polls_delta > 0 {
                entry.quiet_tx_polls = entry.quiet_tx_polls.saturating_add(polls_delta);
            }
            entry.polls = polls;
            entry.reads = reads;
        }

        for (name, xfers) in campaign.active_spi() {
            let entry = spi_seen
                .entry(name)
                .or_insert((total_instructions, total_instructions, xfers));
            if xfers > entry.2 {
                entry.1 = total_instructions;
                entry.2 = xfers;
            }
        }

        for (name, xfers, addresses) in campaign.active_i2c() {
            let entry = i2c_seen.entry(name).or_insert((
                total_instructions,
                total_instructions,
                xfers,
                addresses.clone(),
            ));
            if xfers > entry.2 {
                entry.1 = total_instructions;
                entry.2 = xfers;
                entry.3 = addresses;
            }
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
            fault_detail = if detail.is_empty() {
                None
            } else {
                Some(detail)
            };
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
        } else if !inspect.has_usb_otg_fs
            && !inspect.has_usb_fs
            && !campaign.usb_touched()
            && has_printable_uart_tx(&uarts)
        {
            let latest_tx = uarts
                .values()
                .filter(|u| uart_has_printable_banner(u))
                .map(|u| u.last_tx_insn)
                .max()
                .unwrap_or(0);
            if total_instructions.saturating_sub(latest_tx) >= UART_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs
            && !inspect.has_usb_fs
            && !has_printable_uart_tx(&uarts)
            && !rx_uarts_seen.is_empty()
        {
            let earliest_rx = rx_uarts_seen
                .values()
                .map(|v| v.first_insn)
                .min()
                .unwrap_or(total_instructions);
            if total_instructions.saturating_sub(earliest_rx) >= UART_RX_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs
            && !inspect.has_usb_fs
            && !campaign.usb_touched()
            && !has_printable_uart_tx(&uarts)
            && rx_uarts_seen.is_empty()
            && !spi_seen.is_empty()
        {
            let earliest_spi = spi_seen
                .values()
                .map(|v| v.0)
                .min()
                .unwrap_or(total_instructions);
            if total_instructions.saturating_sub(earliest_spi) >= UART_RX_QUIET_SETTLE {
                stopped_status = "ready".to_string();
                break;
            }
        } else if !inspect.has_usb_otg_fs
            && !inspect.has_usb_fs
            && !campaign.usb_touched()
            && !has_printable_uart_tx(&uarts)
            && rx_uarts_seen.is_empty()
            && spi_seen.is_empty()
            && !i2c_seen.is_empty()
        {
            let earliest_i2c = i2c_seen
                .values()
                .map(|v| v.0)
                .min()
                .unwrap_or(total_instructions);
            if total_instructions.saturating_sub(earliest_i2c) >= UART_RX_QUIET_SETTLE {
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

    let printable_uarts: Vec<&UartActivity> = uart_activity
        .iter()
        .filter(|u| uart_has_printable_banner(u))
        .collect();
    let uart_rx_active = rx_uarts_seen.values().any(RxUartTrack::genuine_rx);
    let uart_rx_seen = !rx_uarts_seen.is_empty();
    let spi_active = spi_seen.values().any(|(_, _, xfers)| *xfers > 0);
    let i2c_active = i2c_seen.values().any(|(_, _, xfers, _)| *xfers > 0);

    let pick_uart = |top: &UartActivity| {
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
    };
    let pick_uart_rx = |rx_uarts_seen: BTreeMap<String, RxUartTrack>| {
        let mut rx_list: Vec<(String, RxUartTrack)> = rx_uarts_seen.into_iter().collect();
        rx_list.sort_by(|a, b| {
            b.1.rxneie
                .cmp(&a.1.rxneie)
                .then_with(|| b.1.polls.cmp(&a.1.polls))
                .then_with(|| b.1.reads.cmp(&a.1.reads))
                .then_with(|| a.1.first_insn.cmp(&b.1.first_insn))
        });
        let (periph, track) = rx_list.remove(0);
        let ckpt = (track.first_insn + 500_000).min(total_instructions.max(track.first_insn));
        (
            Some(ActiveChannel::UartRx {
                peripheral: periph,
                first_rx_insn: track.first_insn,
                rxneie: track.rxneie,
                status_polls: track.polls,
            }),
            Some(ckpt),
        )
    };
    let pick_spi = |spi_seen: BTreeMap<String, (u64, u64, u32)>| {
        let mut spi_list: Vec<(String, u64, u32)> = spi_seen
            .into_iter()
            .map(|(k, (ins, _, xfers))| (k, ins, xfers))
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
    };
    let pick_i2c = |i2c_seen: BTreeMap<String, (u64, u64, u32, Vec<u8>)>| {
        let mut i2c_list: Vec<(String, u64, u32, Vec<u8>)> = i2c_seen
            .into_iter()
            .map(|(k, (ins, _, xfers, addrs))| (k, ins, xfers, addrs))
            .collect();
        i2c_list.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
        let (periph, first_insn, xfers, addresses) = i2c_list.remove(0);
        let ckpt = (first_insn + 500_000).min(total_instructions.max(first_insn));
        (
            Some(ActiveChannel::I2c {
                peripheral: periph,
                xfers,
                addresses,
                first_insn,
            }),
            Some(ckpt),
        )
    };

    let (active_channel, recommended_checkpoint) =
        if let Some((periph, ready_insn, banner)) = usb_ready {
            let ckpt = (ready_insn + 500_000).min(total_instructions.max(ready_insn));
            (
                Some(ActiveChannel::UsbCdc {
                    peripheral: periph,
                    ready_insn,
                    banner,
                }),
                Some(ckpt),
            )
        } else if uart_rx_active {
            // RX data reads or quiet-TX status polls keep the UART fuzz channel.
            if let Some(top) = printable_uarts.first() {
                pick_uart(top)
            } else {
                pick_uart_rx(rx_uarts_seen)
            }
        } else if let Some(top) = printable_uarts.first() {
            let spi_last = spi_seen
                .values()
                .map(|(_, last, _)| *last)
                .max()
                .unwrap_or(0);
            // SPI that stops after boot init must not hide a UART that kept
            // printing. SPI remains the channel when the bus is still active
            // after the UART banner and the UART never received.
            if spi_active && !uart_rx_active && spi_last >= top.last_tx_insn {
                pick_spi(spi_seen)
            } else {
                pick_uart(top)
            }
        } else if spi_active {
            pick_spi(spi_seen)
        } else if i2c_active {
            pick_i2c(i2c_seen)
        } else if uart_rx_seen {
            pick_uart_rx(rx_uarts_seen)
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
        recommended_idle: opts.idle_instructions.unwrap_or(DEFAULT_IDLE_INSTRUCTIONS),
        fault_detail,
        ro_write_findings: campaign.engine().ro_write_findings().to_vec(),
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
        .ok_or("probe did not detect an active UART, USB CDC, SPI, or I2C channel")?;
    let include_usb = matches!(channel, ActiveChannel::UsbCdc { .. });
    let mut yaml = generate_init_yaml(&report.inspect, Some(&report.chip), name, include_usb)?;
    let timeout_ms = probe_boot_timeout_ms(report.wall_ms);
    yaml = yaml.replacen("  timeout_ms: 5000", &format!("  timeout_ms: {timeout_ms}"), 1);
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
    if let ActiveChannel::I2c {
        peripheral,
        addresses,
        ..
    } = channel
    {
        let mut entries = String::new();
        for addr in addresses {
            let _ = writeln!(
                entries,
                "  - {{name: i2c_0x{addr:02x}, kind: i2c, peripheral: {peripheral}, address: 0x{addr:02x}}}"
            );
        }
        if let Some(pos) = yaml.find("devices:\n") {
            yaml.insert_str(pos + "devices:\n".len(), &entries);
        } else {
            let _ = writeln!(yaml);
            let _ = writeln!(yaml, "devices:");
            yaml.push_str(&entries);
        }
    }
    if let ActiveChannel::UsbCdc { peripheral, .. } = channel {
        if !yaml.contains("kind: usb_cdc") {
            let entry = format!("  - {{name: usb_cdc, kind: usb_cdc, peripheral: {peripheral}}}\n");
            if let Some(pos) = yaml.find("devices:\n") {
                yaml.insert_str(pos + "devices:\n".len(), &entry);
            } else {
                let _ = writeln!(yaml);
                let _ = writeln!(yaml, "devices:");
                yaml.push_str(&entry);
            }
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
        ActiveChannel::I2c {
            peripheral,
            addresses,
            ..
        } => {
            let _ = writeln!(yaml, "  mode: i2c");
            let _ = writeln!(yaml, "  peripheral: {peripheral}");
            let _ = writeln!(yaml, "  i2c:");
            if let Some(addr) = addresses.first() {
                let _ = writeln!(yaml, "    name: i2c_0x{addr:02x}");
            } else {
                let _ = writeln!(yaml, "    name: {peripheral}");
            }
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

/// Checkpoint boot reuses `run.timeout_ms`. Keep 5000 for a fast probe, and
/// give a slower probe three times its observed wall time, rounded up to 1s.
fn probe_boot_timeout_ms(wall_ms: f64) -> u64 {
    let scaled = (wall_ms.max(0.0) * 3.0).ceil() as u64;
    let rounded = scaled.div_ceil(1000).saturating_mul(1000);
    rounded.clamp(5000, 60_000)
}

const UART_PRINTABLE_MIN: usize = 1;

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn printable_ascii_count(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .copied()
        .filter(|b| is_printable_ascii(*b))
        .count()
}

fn uart_has_printable_banner(activity: &UartActivity) -> bool {
    activity.printable_bytes >= UART_PRINTABLE_MIN
}

fn has_printable_uart_tx(uarts: &BTreeMap<String, UartActivity>) -> bool {
    uarts.values().any(uart_has_printable_banner)
}

fn first_printable_banner(activity: &[UartActivity]) -> Option<&[u8]> {
    activity
        .iter()
        .find(|u| uart_has_printable_banner(u))
        .map(|u| u.sample.as_slice())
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
            if let Some(banner) = first_printable_banner(&report.uart_activity) {
                let _ = writeln!(out, "uart_banner: \"{}\"", preview_ascii(banner));
            }
        }
        Some(ActiveChannel::I2c {
            peripheral,
            xfers,
            addresses,
            first_insn,
        }) => {
            let addr_list = addresses
                .iter()
                .map(|addr| format!("0x{addr:02x}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "active_channel: i2c ({peripheral}, {xfers} transfers, first at {first_insn} insns, addresses [{addr_list}])"
            );
            if let Some(banner) = first_printable_banner(&report.uart_activity) {
                let _ = writeln!(out, "uart_banner: \"{}\"", preview_ascii(banner));
            }
        }
        None => {
            let _ = writeln!(out, "active_channel: none");
        }
    }
    if let Some(ckpt) = report.recommended_checkpoint {
        let _ = writeln!(out, "recommended_checkpoint: {ckpt}");
    }
    if report.uart_activity.len() > 1
        || (matches!(
            report.active_channel,
            Some(ActiveChannel::UsbCdc { .. } | ActiveChannel::Spi { .. } | ActiveChannel::I2c { .. })
        ) && !report.uart_activity.is_empty())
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
            if let Some(banner) = first_printable_banner(&report.uart_activity) {
                let _ = writeln!(
                    out,
                    "  \"active_channel\": {{\"kind\": \"spi\", \"peripheral\": \"{}\", \"transfers\": {}, \"uart_banner\": \"{}\"}},",
                    escape_json(peripheral),
                    transfers,
                    escape_json(&preview_ascii(banner))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  \"active_channel\": {{\"kind\": \"spi\", \"peripheral\": \"{}\", \"transfers\": {}}},",
                    escape_json(peripheral),
                    transfers
                );
            }
        }
        Some(ActiveChannel::I2c {
            peripheral,
            xfers,
            addresses,
            first_insn,
        }) => {
            let addr_json = addresses
                .iter()
                .map(|addr| format!("\"0x{addr:02x}\""))
                .collect::<Vec<_>>()
                .join(", ");
            if let Some(banner) = first_printable_banner(&report.uart_activity) {
                let _ = writeln!(
                    out,
                    "  \"active_channel\": {{\"kind\": \"i2c\", \"peripheral\": \"{}\", \"xfers\": {}, \"addresses\": [{}], \"first_insn\": {}, \"uart_banner\": \"{}\"}},",
                    escape_json(peripheral),
                    xfers,
                    addr_json,
                    first_insn,
                    escape_json(&preview_ascii(banner))
                );
            } else {
                let _ = writeln!(
                    out,
                    "  \"active_channel\": {{\"kind\": \"i2c\", \"peripheral\": \"{}\", \"xfers\": {}, \"addresses\": [{}], \"first_insn\": {}}},",
                    escape_json(peripheral),
                    xfers,
                    addr_json,
                    first_insn
                );
            }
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
        let insn = ldr_pc(&img, 4, 0x40);
        push_u16(&mut img, insn); // r4 = FLASH
        let insn = ldr_pc(&img, 1, 0x44);
        push_u16(&mut img, insn); // r1 = KEY1
        push_u16(&mut img, 0x6061); // str r1, [r4, #4]  FLASH_KEYR = KEY1
        let insn = ldr_pc(&img, 1, 0x48);
        push_u16(&mut img, insn); // r1 = KEY2
        push_u16(&mut img, 0x6061); // str r1, [r4, #4]  FLASH_KEYR = KEY2
        push_u16(&mut img, 0x2101); // movs r1, #1 (PG)
        push_u16(&mut img, 0x6121); // str r1, [r4, #0x10] FLASH_CR = PG
        let insn = ldr_pc(&img, 2, 0x4C);
        push_u16(&mut img, insn); // r2 = 0x0800_4000
        let insn = ldr_pc(&img, 3, 0x50);
        push_u16(&mut img, insn); // r3 = 0xCAFE_BABE
        push_u16(&mut img, 0x6013); // str r3, [r2, #0]  program flash
        let insn = ldr_pc(&img, 1, 0x54);
        push_u16(&mut img, insn); // r1 = LOCK
        push_u16(&mut img, 0x6121); // str r1, [r4, #0x10] FLASH_CR = LOCK
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        push_u16(&mut img, 0xD104); // bne spin
        let insn = ldr_pc(&img, 5, 0x58);
        push_u16(&mut img, insn); // r5 = USART1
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

        // 1: writing to 0x0800_4000 after relocking is discarded by the flash
        // controller (no BusFault), leaves flash unchanged, and records a finding.
        let locked = run_probe(&synthetic_flash_pg_f4(1), None, &opts).expect("locked ro write");
        assert_ne!(locked.status, "fault", "{locked:?}");
        assert!(
            locked.ro_write_findings.iter().any(|f| f.addr == 0x0800_4000 && !f.null_deref),
            "expected locked flash RO write finding: {:?}",
            locked.ro_write_findings
        );

        // 2: writing to 0x0 (NULL) under default flash_alias is discarded by the
        // flash controller and recorded as a null-deref finding.
        let null_w = run_probe(&synthetic_flash_pg_f4(2), None, &opts).expect("null ro write");
        assert!(!null_w.fault_detail.as_deref().unwrap_or("").contains("prot write at 0x0"), "{null_w:?}");
        assert!(
            null_w.ro_write_findings.iter().any(|f| f.addr == 0 && f.null_deref),
            "expected null-deref RO write finding: {:?}",
            null_w.ro_write_findings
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
        let insn = ldr_pc(&img, 4, 0x60);
        push_u16(&mut img, insn); // r4 = RTC_BKP1R
        let insn = ldr_pc(&img, 3, 0x64);
        push_u16(&mut img, insn); // r3 = 0x1234_5678
        push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        if loop_forever {
            push_u16(&mut img, 0xBF00); // nop (always reset)
        } else {
            push_u16(&mut img, 0xD016); // beq +44 -> offset 0x42
        }
        // First boot: write RTC_BKP1R, unlock + program flash 0x0800_4000, then SYSRESETREQ
        push_u16(&mut img, 0x6023); // str r3, [r4, #0]  RTC_BKP1R = 0x1234_5678
        let insn = ldr_pc(&img, 5, 0x68);
        push_u16(&mut img, insn); // r5 = FLASH
        let insn = ldr_pc(&img, 1, 0x6C);
        push_u16(&mut img, insn); // r1 = KEY1
        push_u16(&mut img, 0x6069); // str r1, [r5, #4]
        let insn = ldr_pc(&img, 1, 0x70);
        push_u16(&mut img, insn); // r1 = KEY2
        push_u16(&mut img, 0x6069); // str r1, [r5, #4]
        push_u16(&mut img, 0x2101); // movs r1, #1 (PG)
        push_u16(&mut img, 0x6129); // str r1, [r5, #0x10]
        let insn = ldr_pc(&img, 2, 0x74);
        push_u16(&mut img, insn); // r2 = 0x0800_4000
        push_u16(&mut img, 0x6013); // str r3, [r2, #0]  program flash
        let insn = ldr_pc(&img, 1, 0x78);
        push_u16(&mut img, insn); // r1 = LOCK
        push_u16(&mut img, 0x6129); // str r1, [r5, #0x10]
        let insn = ldr_pc(&img, 6, 0x7C);
        push_u16(&mut img, insn); // r6 = AIRCR
        let insn = ldr_pc(&img, 1, 0x80);
        push_u16(&mut img, insn); // r1 = 0x05FA_0004
        push_u16(&mut img, 0x6031); // str r1, [r6, #0]  SYSRESETREQ
        push_u16(&mut img, 0xE7FE); // b .
        while img.len() < 0x42 {
            push_u16(&mut img, 0xBF00);
        }
        // post_reset at 0x42: verify flash[0x0800_4000] == r3 and RCC_CSR.SFTRSTF != 0
        let insn = ldr_pc(&img, 2, 0x74);
        push_u16(&mut img, insn); // r2 = 0x0800_4000
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x4298); // cmp r0, r3
        push_u16(&mut img, 0xD106); // bne spin
        let insn = ldr_pc(&img, 2, 0x84);
        push_u16(&mut img, insn); // r2 = RCC_CSR
        push_u16(&mut img, 0x6810); // ldr r0, [r2, #0]
        push_u16(&mut img, 0x0F00); // lsrs r0, r0, #28
        push_u16(&mut img, 0xD002); // beq spin
        let insn = ldr_pc(&img, 5, 0x88);
        push_u16(&mut img, insn); // r5 = USART1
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

        let looped =
            run_probe(&synthetic_soft_reset_f4(true), None, &opts).expect("soft reset cap");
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
        let insn = ldr_pc(&img, 4, 0x60);
        push_u16(&mut img, insn); // r4 = USART2
        let insn = ldr_pc(&img, 1, 0x64);
        push_u16(&mut img, insn); // r1 = UE|RE|RXNEIE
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
    fn probe_yaml_timeout_keeps_headroom_for_a_slow_probe() {
        let fw = synthetic_uart_banner_f4();
        let report = run_probe(
            &fw,
            None,
            &ProbeOptions {
                max_instructions: 2_500_000,
                ..Default::default()
            },
        )
        .expect("probe");
        let mut fast = report.clone();
        fast.wall_ms = 400.0;
        let fast_yaml = generate_probe_yaml(&fast, "fast-probe").expect("fast yaml");
        assert!(fast_yaml.contains("timeout_ms: 5000"), "{fast_yaml}");

        let mut slow = report;
        slow.wall_ms = 2500.0;
        let slow_yaml = generate_probe_yaml(&slow, "slow-probe").expect("slow yaml");
        assert!(slow_yaml.contains("timeout_ms: 8000"), "{slow_yaml}");
        assert!(!slow_yaml.contains("timeout_ms: 5000"), "{slow_yaml}");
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
            vector_candidates: Vec::new(),
            peripherals: Vec::new(),
            suggested_chip: Some("stm32l4".to_string()),
            has_usb_otg_fs: false,
            has_usb_fs: false,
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
            ro_write_findings: Vec::new(),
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

    fn synthetic_nul_uart_tx() -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000); // SP
        push_u32(&mut img, 0x0800_0009); // Reset
        push_u16(&mut img, 0x4C04); // ldr r4, [pc, #16]
        push_u16(&mut img, 0x2000); // movs r0, #0
        push_u16(&mut img, 0x6060); // str r0, [r4, #4]
        push_u16(&mut img, 0x2000);
        push_u16(&mut img, 0x6060);
        push_u16(&mut img, 0xE7FE); // b .
        push_u16(&mut img, 0xBF00);
        push_u16(&mut img, 0xBF00);
        push_u32(&mut img, 0x4001_1000);
        push_u32(&mut img, 0x4002_3800);
        push_u32(&mut img, 0x4002_3C00);
        img
    }

    fn synthetic_uart_banner_and_rx() -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000);
        push_u32(&mut img, 0x0800_0009);
        let insn = ldr_pc(&img, 4, 0x28);
        push_u16(&mut img, insn); // r4 = UART
        push_u16(&mut img, 0x204F); // 'O'
        push_u16(&mut img, 0x6060);
        push_u16(&mut img, 0x204B); // 'K'
        push_u16(&mut img, 0x6060);
        let insn = ldr_pc(&img, 1, 0x2C);
        push_u16(&mut img, insn); // r1 = UE|TE|RE|RXNEIE
        push_u16(&mut img, 0x60E1); // str r1, [r4, #0x0C]
        push_u16(&mut img, 0xE7FE);
        while img.len() < 0x28 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4001_1000);
        push_u32(&mut img, 0x0000_202C);
        push_u32(&mut img, 0x4002_3800);
        push_u32(&mut img, 0x4002_3C00);
        img
    }

    fn synthetic_uart_banner_and_spi(enable_uart_rx: bool, poll_uart_rx: bool) -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000);
        push_u32(&mut img, 0x0800_0009);
        let pool = 0x40usize;
        let insn = ldr_pc(&img, 4, pool);
        push_u16(&mut img, insn); // r4 = UART
        push_u16(&mut img, 0x204F);
        push_u16(&mut img, 0x6060);
        push_u16(&mut img, 0x204B);
        push_u16(&mut img, 0x6060);
        if enable_uart_rx {
            let insn = ldr_pc(&img, 1, pool + 12);
            push_u16(&mut img, insn);
            push_u16(&mut img, 0x60E1);
        }
        let insn = ldr_pc(&img, 5, pool + 4);
        push_u16(&mut img, insn); // r5 = SPI
        push_u16(&mut img, 0x209F); // movs r0, #0x9F
        push_u16(&mut img, 0x60E8); // str r0, [r5, #0x0C]
        push_u16(&mut img, 0x209F);
        push_u16(&mut img, 0x60E8);
        if poll_uart_rx {
            push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
            push_u16(&mut img, 0xE7FD); // b .-4
        } else {
            push_u16(&mut img, 0xE7FE);
        }
        while img.len() < pool {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4001_1000); // UART
        push_u32(&mut img, 0x4001_3000); // dedicated SPI controller
        push_u32(&mut img, 0x4002_3800);
        push_u32(&mut img, 0x0000_202C);
        img
    }

    /// Polling `putc()` UART banner plus SPI master transfers.
    /// Each TX byte is preceded by two status-register reads. When
    /// `post_banner_rx_poll` is set, firmware keeps polling UART status after
    /// TX stops.
    fn synthetic_polling_putc_uart_and_spi(post_banner_rx_poll: bool) -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000);
        push_u32(&mut img, 0x0800_0009);
        let pool = 0x50usize;
        let insn = ldr_pc(&img, 4, pool);
        push_u16(&mut img, insn); // r4 = UART
        let insn = ldr_pc(&img, 1, pool + 12);
        push_u16(&mut img, insn); // r1 = UE|TE|RE
        push_u16(&mut img, 0x60E1); // str r1, [r4, #0x0C]
        push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
        push_u16(&mut img, 0x6820);
        push_u16(&mut img, 0x214F); // movs r1, #'O'
        push_u16(&mut img, 0x6061); // str r1, [r4, #4]
        push_u16(&mut img, 0x6820);
        push_u16(&mut img, 0x6820);
        push_u16(&mut img, 0x214B); // movs r1, #'K'
        push_u16(&mut img, 0x6061);
        let insn = ldr_pc(&img, 5, pool + 4);
        push_u16(&mut img, insn); // r5 = SPI
        push_u16(&mut img, 0x209F);
        push_u16(&mut img, 0x60E8);
        push_u16(&mut img, 0x209F);
        push_u16(&mut img, 0x60E8);
        if post_banner_rx_poll {
            // Keep polling status after TX, with nops so later probe steps
            // still see quiet-TX polls without a tight MMIO-only loop.
            push_u16(&mut img, 0x6820); // ldr r0, [r4, #0]
            push_u16(&mut img, 0xBF00);
            push_u16(&mut img, 0xBF00);
            push_u16(&mut img, 0xBF00);
            push_u16(&mut img, 0xE7FA); // b .-12
        } else {
            push_u16(&mut img, 0xE7FE);
        }
        while img.len() < pool {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4001_1000); // UART
        push_u32(&mut img, 0x4001_3000); // dedicated SPI controller
        push_u32(&mut img, 0x4002_3800);
        push_u32(&mut img, 0x0000_200C); // UE|TE|RE
        img
    }

    fn usart_window_spi_master_image() -> Vec<u8> {
        // USART-window TX banner, then a second USART window in SPI master mode.
        vec![
            0x00, 0x20, 0x00, 0x20, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x1B, 0x48, 0x01, 0x21, 0x01, 0x60, 0x1B, 0x4A, 0x13, 0x68, 0x00, 0x2B,
            0xFC, 0xD1, 0x06, 0x21, 0x01, 0x60, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x17, 0x49,
            0x41, 0x60, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x16, 0x4C, 0x23, 0x78, 0x01, 0x25,
            0x2B, 0x42, 0xFB, 0xD0, 0x14, 0x4E, 0x4F, 0x21, 0x31, 0x70, 0x4B, 0x21, 0x31, 0x70,
            0x13, 0x48, 0x01, 0x21, 0x01, 0x60, 0x12, 0x4A, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1,
            0x0E, 0x21, 0x01, 0x60, 0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x0F, 0x49, 0x41, 0x60,
            0x13, 0x68, 0x00, 0x2B, 0xFC, 0xD1, 0x0E, 0x4E, 0xA5, 0x21, 0x31, 0x70, 0x0C, 0x4C,
            0x23, 0x78, 0x04, 0x25, 0x2B, 0x42, 0xFB, 0xD0, 0x31, 0x78, 0x00, 0xBE, 0xFE, 0xE7,
            0x00, 0x00, 0x00, 0x08, 0x00, 0x42, 0x1C, 0x08, 0x00, 0x42, 0x00, 0x00, 0x01, 0x00,
            0x18, 0x08, 0x00, 0x42, 0x28, 0x08, 0x00, 0x42, 0x00, 0x18, 0x00, 0x42, 0x1C, 0x18,
            0x00, 0x42, 0x00, 0x00, 0x02, 0x00, 0x18, 0x18, 0x00, 0x42, 0x28, 0x18, 0x00, 0x42,
        ]
    }

    fn usart_window_machine(chip: &str) -> MachineConfig {
        let yaml = format!(
            "\
name: usart-window
arch: cortex-m
chip: {chip}
cpu: cortex-m0
load:
  base: 0x00000000
boot:
  mode: vector
  vector_base: 0x00000000
run:
  execution: block
  timeout_ms: 500
  max_instructions: 200000
  halt_on_bkpt: true
"
        );
        parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("machine yaml")
    }

    #[test]
    fn printable_ascii_count_ignores_nuls_and_control_bytes() {
        assert_eq!(printable_ascii_count(b"\x00\x00"), 0);
        assert_eq!(printable_ascii_count(b"\x01\x02\n\r\t"), 0);
        assert_eq!(printable_ascii_count(b"OK\n"), 2);
        assert_eq!(printable_ascii_count(b"P"), 1);
    }

    #[test]
    fn nul_only_uart_tx_does_not_select_ready_uart_channel() {
        let fw = synthetic_nul_uart_tx();
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("nul uart probe");
        assert_ne!(report.status, "ready", "{report:?}");
        assert!(
            !matches!(
                report.active_channel,
                Some(ActiveChannel::Uart { .. } | ActiveChannel::UartRx { .. })
            ),
            "NUL TX must not become a UART fuzz channel: {report:?}"
        );
        assert!(
            report.uart_activity.iter().all(|u| u.printable_bytes == 0),
            "{report:?}"
        );
    }

    #[test]
    fn printable_uart_banner_with_rx_polling_selects_uart() {
        let fw = synthetic_uart_banner_and_rx();
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("uart rx probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart {
                peripheral, banner, ..
            } => {
                assert_eq!(peripheral, "usart1");
                assert_eq!(banner, b"OK");
            }
            other => panic!("expected uart, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "uart-rx-banner").expect("yaml");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
    }

    #[test]
    fn probe_yaml_emits_usb_cdc_device_when_inspection_missed_usb() {
        let inspect = InspectReport {
            format: crate::firmware::FirmwareFormat::RawBin,
            base: 0x0800_0000,
            size: 16,
            segments: vec![(0x0800_0000, 0x0800_0010)],
            entry: None,
            vector: None,
            vector_candidates: Vec::new(),
            peripherals: Vec::new(),
            suggested_chip: Some("stm32f103".to_string()),
            has_usb_otg_fs: false,
            has_usb_fs: false,
        };
        let report = ProbeReport {
            inspect,
            chip: "stm32f103".to_string(),
            status: "ready".to_string(),
            total_instructions: 12,
            wall_ms: 1.0,
            active_channel: Some(ActiveChannel::UsbCdc {
                peripheral: "usb".to_string(),
                ready_insn: 12,
                banner: Vec::new(),
            }),
            uart_activity: Vec::new(),
            recommended_checkpoint: Some(250_000),
            recommended_idle: 0,
            fault_detail: None,
            ro_write_findings: Vec::new(),
            fault_pc: None,
            fallbacks: Vec::new(),
            hot_pcs: Vec::new(),
            polled_mmio: Vec::new(),
        };
        let yaml = generate_probe_yaml(&report, "usb-from-probe").expect("yaml");
        assert!(yaml.contains("kind: usb_cdc"), "{yaml}");
        assert!(yaml.contains("peripheral: usb"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "usb_cdc");
    }

    #[test]
    fn tx_only_uart_banner_with_dedicated_spi_selects_spi() {
        let fw = synthetic_uart_banner_and_spi(false, false);
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("spi probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("spi") {
            ActiveChannel::Spi {
                peripheral,
                transfers,
            } => {
                assert_eq!(peripheral, "spi1");
                assert!(*transfers > 0, "{report:?}");
            }
            other => panic!("expected spi, got {other:?}"),
        }
        assert!(
            report
                .uart_activity
                .iter()
                .any(|u| u.sample.windows(2).any(|p| p == b"OK")),
            "debug UART banner should still be recorded: {report:?}"
        );
        let text = format_probe_text(&report);
        assert!(text.contains("active_channel: spi"), "{text}");
        assert!(text.contains("uart_banner:"), "{text}");
        let yaml = generate_probe_yaml(&report, "spi-from-probe").expect("yaml");
        assert!(yaml.contains("kind: spi"), "{yaml}");
        assert!(yaml.contains("peripheral: spi1"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "spi");
    }

    #[test]
    fn printable_uart_banner_and_rx_keeps_uart_even_if_spi_is_active() {
        let fw = synthetic_uart_banner_and_spi(true, true);
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("uart over spi");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart {
                peripheral, banner, ..
            } => {
                assert_eq!(peripheral, "usart1");
                assert_eq!(banner, b"OK");
            }
            other => panic!("expected uart because RX is polled, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "uart-rx-spi").expect("yaml");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
    }

    #[test]
    fn printable_uart_banner_with_idle_rx_irq_and_active_spi_prefers_spi() {
        let fw = synthetic_uart_banner_and_spi(true, false);
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("idle rx irq spi probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("spi") {
            ActiveChannel::Spi {
                peripheral,
                transfers,
            } => {
                assert_eq!(peripheral, "spi1");
                assert!(*transfers > 0, "{report:?}");
            }
            other => panic!("expected spi because UART RX stayed idle, got {other:?}"),
        }
        assert!(
            report
                .uart_activity
                .iter()
                .any(|u| u.sample.windows(2).any(|p| p == b"OK")),
            "debug UART banner should still be recorded: {report:?}"
        );
        let text = format_probe_text(&report);
        assert!(text.contains("active_channel: spi"), "{text}");
        assert!(text.contains("uart_banner:"), "{text}");
        let yaml = generate_probe_yaml(&report, "idle-rx-spi").expect("yaml");
        assert!(yaml.contains("kind: spi"), "{yaml}");
        assert!(yaml.contains("peripheral: spi1"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "spi");
    }

    #[test]
    fn polling_putc_tx_only_uart_banner_with_active_spi_selects_spi() {
        let fw = synthetic_polling_putc_uart_and_spi(false);
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            timeout_ms: 30_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("polling putc spi probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("spi") {
            ActiveChannel::Spi {
                peripheral,
                transfers,
            } => {
                assert_eq!(peripheral, "spi1");
                assert!(*transfers > 0, "{report:?}");
            }
            other => panic!("expected spi because UART polls were TX-wait only, got {other:?}"),
        }
        assert!(
            report
                .uart_activity
                .iter()
                .any(|u| u.sample.windows(2).any(|p| p == b"OK")),
            "debug UART banner should still be recorded: {report:?}"
        );
        let text = format_probe_text(&report);
        assert!(text.contains("active_channel: spi"), "{text}");
        assert!(text.contains("uart_banner:"), "{text}");
        let yaml = generate_probe_yaml(&report, "polling-putc-spi").expect("yaml");
        assert!(yaml.contains("kind: spi"), "{yaml}");
        assert!(yaml.contains("peripheral: spi1"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "spi");
    }

    #[test]
    fn polling_putc_uart_banner_with_post_tx_rx_poll_keeps_uart_even_if_spi_is_active() {
        let fw = synthetic_polling_putc_uart_and_spi(true);
        let opts = ProbeOptions {
            max_instructions: 2_500_000,
            timeout_ms: 30_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("polling putc uart rx probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart {
                peripheral, banner, ..
            } => {
                assert_eq!(peripheral, "usart1");
                assert_eq!(banner, b"OK");
            }
            other => panic!("expected uart because RX is polled after TX, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "polling-putc-uart-rx").expect("yaml");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
    }

    #[test]
    fn tx_only_uart_banner_with_usart_window_spi_master_selects_spi() {
        let image = usart_window_spi_master_image();
        for chip in ["samd21", "samr21"] {
            let cfg = usart_window_machine(chip);
            let report = run_probe(
                &image,
                Some(&cfg),
                &ProbeOptions {
                    max_instructions: 8_000_000,
                    timeout_ms: 5_000,
                    chip_override: Some(chip.to_string()),
                    base_override: Some(0),
                    idle_instructions: Some(0),
                },
            )
            .unwrap_or_else(|err| panic!("{chip}: {err}"));
            match report.active_channel.as_ref() {
                Some(ActiveChannel::Spi {
                    peripheral,
                    transfers,
                }) => {
                    assert_eq!(peripheral, "sercom4", "{chip}: {report:?}");
                    assert!(*transfers > 0, "{chip}: {report:?}");
                }
                other => panic!(
                    "{chip} expected spi, got {other:?} status {}",
                    report.status
                ),
            }
            assert!(
                report
                    .uart_activity
                    .iter()
                    .any(|u| u.sample.windows(2).any(|p| p == b"OK")),
                "{chip} debug UART banner should still be recorded: {report:?}"
            );
            let text = format_probe_text(&report);
            assert!(text.contains("active_channel: spi"), "{text}");
            assert!(text.contains("uart_banner:"), "{text}");
            let yaml = generate_probe_yaml(&report, "usart-window-spi").expect("yaml");
            assert!(yaml.contains("kind: spi"), "{yaml}");
            let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
            assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "spi");
        }
    }

    fn synthetic_i2c_address_probe() -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2002_0000);
        push_u32(&mut img, 0x0800_0009);
        let pool = 0x40usize;
        let insn = ldr_pc(&img, 4, pool);
        push_u16(&mut img, insn); // r4 = I2C controller
        let insn = ldr_pc(&img, 1, pool + 4);
        push_u16(&mut img, insn); // r1 = PE|START
        push_u16(&mut img, 0x6021); // str r1, [r4, #0]
        push_u16(&mut img, 0x20A0); // movs r0, #0xA0  (7-bit 0x50 write)
        push_u16(&mut img, 0x6120); // str r0, [r4, #0x10]
        let insn = ldr_pc(&img, 1, pool + 8);
        push_u16(&mut img, insn); // r1 = PE|STOP
        push_u16(&mut img, 0x6021);
        let insn = ldr_pc(&img, 1, pool + 4);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6021);
        push_u16(&mut img, 0x20D0); // movs r0, #0xD0  (7-bit 0x68 write)
        push_u16(&mut img, 0x6120);
        let insn = ldr_pc(&img, 1, pool + 8);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6021);
        push_u16(&mut img, 0xE7FE); // b .
        while img.len() < pool {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4000_5400); // I2C controller window
        push_u32(&mut img, 0x0000_0101); // PE|START
        push_u32(&mut img, 0x0000_0201); // PE|STOP
        push_u32(&mut img, 0x4002_3800);
        push_u32(&mut img, 0x4002_3C00);
        img
    }

    #[test]
    fn i2c_address_probe_selects_i2c_and_emits_parseable_yaml() {
        let fw = synthetic_i2c_address_probe();
        let opts = ProbeOptions {
            max_instructions: 4_000_000,
            ..Default::default()
        };
        let report = run_probe(&fw, None, &opts).expect("i2c probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("i2c") {
            ActiveChannel::I2c {
                peripheral,
                xfers,
                addresses,
                ..
            } => {
                assert_eq!(peripheral, "i2c1");
                assert!(*xfers >= 2, "{report:?}");
                assert_eq!(addresses, &vec![0x50, 0x68]);
            }
            other => panic!("expected i2c, got {other:?}"),
        }
        let text = format_probe_text(&report);
        assert!(text.contains("active_channel: i2c"), "{text}");
        let json = format_probe_json(&report);
        assert!(json.contains("\"kind\": \"i2c\""), "{json}");
        let yaml = generate_probe_yaml(&report, "i2c-from-probe").expect("yaml");
        assert!(yaml.contains("kind: i2c"), "{yaml}");
        assert!(yaml.contains("address: 0x50"), "{yaml}");
        assert!(yaml.contains("address: 0x68"), "{yaml}");
        assert!(yaml.contains("mode: i2c"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        let fuzz = parsed.fuzz.as_ref().expect("fuzz");
        assert_eq!(fuzz.mode, "i2c");
        assert_eq!(fuzz.bus_max, Some(256));
        assert!(
            parsed.devices.iter().any(|dev| dev.kind == "i2c" && dev.address == Some(0x50)),
            "{yaml}"
        );
        assert!(
            parsed.devices.iter().any(|dev| dev.kind == "i2c" && dev.address == Some(0x68)),
            "{yaml}"
        );
    }

    #[test]
    fn generated_i2c_probe_yaml_parses_through_config() {
        let fw = synthetic_i2c_address_probe();
        let report = run_probe(
            &fw,
            None,
            &ProbeOptions {
                max_instructions: 4_000_000,
                ..Default::default()
            },
        )
        .expect("i2c probe");
        let yaml = generate_probe_yaml(&report, "i2c-yaml").expect("yaml");
        assert!(
            yaml.contains("  - {name: i2c_0x50, kind: i2c, peripheral: i2c1, address: 0x50}"),
            "{yaml}"
        );
        assert!(
            yaml.contains("  - {name: i2c_0x68, kind: i2c, peripheral: i2c1, address: 0x68}"),
            "{yaml}"
        );
        assert!(yaml.contains("  mode: i2c"), "{yaml}");
        assert!(yaml.contains("  peripheral: i2c1"), "{yaml}");
        assert!(yaml.contains("    name: i2c_0x50"), "{yaml}");
        assert!(yaml.contains("    max_size: 256"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        let fuzz = parsed.fuzz.as_ref().expect("fuzz");
        assert_eq!(fuzz.mode, "i2c");
        assert_eq!(fuzz.peripheral.as_deref(), Some("i2c1"));
        assert_eq!(fuzz.bus_name.as_deref(), Some("i2c_0x50"));
        let picked = crate::config::bus_fuzz_device(fuzz, &parsed.devices).expect("bus device");
        assert_eq!(picked.address, Some(0x50));
    }

    #[test]
    fn non_usb_uart_probe_keeps_uart_when_otg_is_modeled() {
        let fw = synthetic_uart_banner_f4();
        assert!(
            !fw.windows(4).any(|bytes| bytes == 0x5000_0000u32.to_le_bytes()),
            "fixture must not place the USB window in the literal pool"
        );
        let inspect = inspect_firmware(&fw, None).expect("inspect");
        assert!(!inspect.has_usb_otg_fs);
        let boot_yaml =
            generate_init_yaml(&inspect, None, "probe", true).expect("probe boot yaml");
        assert!(boot_yaml.contains("kind: usb_cdc"), "{boot_yaml}");
        let cfg = parse_config(serde_yaml::from_str(&boot_yaml).unwrap()).expect("parse boot yaml");
        let mut campaign = Campaign::boot_raw(&cfg, &fw, true).expect("boot");
        campaign.enable_i2c_discovery();
        let _ = campaign.probe_step(250_000, 5_000).expect("probe step");
        assert!(
            !campaign.usb_touched(),
            "untouched USB window must stay idle"
        );

        let report = run_probe(
            &fw,
            None,
            &ProbeOptions {
                max_instructions: 2_500_000,
                ..Default::default()
            },
        )
        .expect("uart probe");
        assert_eq!(report.status, "ready", "{report:?}");
        match report.active_channel.as_ref().expect("uart") {
            ActiveChannel::Uart { peripheral, banner, .. } => {
                assert_eq!(peripheral, "usart1");
                assert_eq!(banner, b"OK\n");
            }
            other => panic!("expected uart, got {other:?}"),
        }
        let yaml = generate_probe_yaml(&report, "uart-without-usb-literal").expect("yaml");
        assert!(!yaml.contains("usb_cdc"), "{yaml}");
        assert!(!yaml.contains("kind: usb_cdc"), "{yaml}");
        let parsed = parse_config(serde_yaml::from_str(&yaml).unwrap()).expect("parse");
        assert_eq!(parsed.fuzz.as_ref().unwrap().mode, "uart");
    }
}
