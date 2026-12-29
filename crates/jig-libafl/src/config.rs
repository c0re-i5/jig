/* SPDX-License-Identifier: MIT */
//! Campaign YAML, with the same keys and defaults as `rehost.config`.
//!
//! `firmware` and `uart_links` are accepted here so a standalone binary can
//! name its image and its extra UART links. Python's loader does not know
//! those two keys; pass the image with `--firmware` when the file is shared.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use jig_core::SpiResponderSpec;
use serde_yaml::Value;

const ADDRESS_SPACE: u64 = 0x1_0000_0000;
const MAX_FUZZ_BUFFER: i64 = 16 * 1024 * 1024;
const FLASH: u32 = 0x0800_0000;
const SYSTEM_F1: u32 = 0x1FFF_F000;
const SYSTEM_F4: u32 = 0x1FFF_0000;
const CCM: u32 = 0x1000_0000;
const SRAM: u32 = 0x2000_0000;
const SAM3X_SRAM: u32 = 0x2007_0000;
/// Cortex-M SRAM window used when firmware names RAM the chip template missed.
const CORTEX_M_SRAM_LO: u32 = 0x1000_0000;
const CORTEX_M_SRAM_HI: u32 = 0x4000_0000;
const SRAM_PAGE: u32 = 0x1000;
const BITBAND_SRAM: u32 = 0x2200_0000;
const BITBAND_PERIPH: u32 = 0x4200_0000;

const TOP_KEYS: &[&str] = &[
    "name",
    "arch",
    "endian",
    "description",
    "memory",
    "boot",
    "run",
    "unmapped",
    "fuzz",
    "load",
    "chip",
    "chip_config",
    "cpu",
    "clock",
    "poll",
    "pins",
    "devices",
    "firmware",
    "uart_links",
    "ram_exec_pages",
    "flash_storage",
    "timers",
    "ram_inits",
    "peripherals",
    "bus_devices",
    "dma_channels",
    "boot_checkpoints",
    "boot_actions",
    "memory_seeds",
    "boot_resolved",
];
const REGION_KEYS: &[&str] = &[
    "name",
    "base",
    "size",
    "perms",
    "peripheral",
    "config",
    "mmio",
    "read_default",
    "save",
    "ro_write",
];
const BOOT_KEYS: &[&str] = &["mode", "vector_base", "sp", "entry"];
const RUN_KEYS: &[&str] = &[
    "timeout_ms",
    "max_instructions",
    "halt_on_bkpt",
    "halt_on_reset",
    "max_resets",
    "halt_addresses",
    "trace_limit",
    "mmio_trace",
    "collect_coverage",
    "svc_nop",
    "block_rejoin",
    "execution",
    "regmodel",
    "regmodel_online",
    "irq_policy",
    "dma_policy",
    "devstate",
];
const CLOCK_KEYS: &[&str] = &[
    "cycles_per_instruction",
    "virtual_us",
    "cpu_hz",
    "instructions_per_us",
    "hold_in_handler",
];
const POLL_KEYS: &[&str] = &["enabled", "threshold"];
const CHIP_KEYS: &[&str] = &[
    "hse_hz",
    "hsi_hz",
    "svd",
    "flash_kb",
    "sram_kb",
    "ccm_kb",
    "uid",
    "idcode",
    "flash_alias",
];
const FUZZ_KEYS: &[&str] = &[
    "mode",
    "buffer",
    "uart",
    "peripheral",
    "usb_cdc",
    "i2c",
    "spi",
    "crash_addresses",
    "checkpoint",
    "exec",
    "hang_on_limit",
    "protocol",
    "dictionary",
    "auto_dict",
];
const BUFFER_KEYS: &[&str] = &["address", "max_size", "length_address"];
const UART_FUZZ_KEYS: &[&str] = &["name", "max_size"];
const USB_CDC_FUZZ_KEYS: &[&str] = &["max_size", "newline", "out_ep", "mux", "ep0", "fallback"];
const BUS_FUZZ_KEYS: &[&str] = &["name", "max_size", "fallback"];
const CHECKPOINT_KEYS: &[&str] = &[
    "mode",
    "idle_instructions",
    "max_instructions",
    "contains",
    "instructions",
];
const EXEC_KEYS: &[&str] = &["max_instructions", "timeout_ms", "idle_instructions"];
const LOAD_KEYS: &[&str] = &["base"];
const UNMAPPED_KEYS: &[&str] = &["action", "read_default", "log"];
const CPUS: &[&str] = &[
    "cortex-m0",
    "cortex-m3",
    "cortex-m4",
    "cortex-m4f",
    "cortex-m7",
    "cortex-m33",
];

#[derive(Clone, Debug)]
pub struct MachineConfig {
    pub name: String,
    pub arch: String,
    pub description: String,
    pub endian: String,
    pub cpu: Option<String>,
    pub chip: Option<String>,
    pub firmware: Option<String>,
    pub uart_links: usize,
    pub memory: Vec<Region>,
    pub boot: BootConfig,
    pub run: RunConfig,
    pub unmapped: UnmappedConfig,
    pub fuzz: Option<FuzzConfig>,
    pub load_base: u32,
    pub clock: ClockConfig,
    pub poll: PollConfig,
    pub seeds: Vec<(u32, Vec<u8>)>,
    pub devices: Vec<Device>,
    /// GPIO ports an RS485 DE or /RE pin watches. Python leaves those unclaimed.
    pub watched_gpio: BTreeSet<String>,
    /// Page-aligned RAM addresses permitted to execute copied code.
    pub ram_exec_pages: Vec<u32>,
    /// Flash ranges `(base, size)` that the firmware writes as storage.
    pub flash_storage: Vec<(u32, u32)>,
    /// Periodic interrupt sources described for the machine.
    pub timers: Vec<TimerConfig>,
    /// Initial RAM copies from flash image inferred when startup lacks a copy loop.
    pub ram_inits: Vec<RamInitConfig>,
    /// Canonical per-register peripheral models persisted by machine init.
    pub peripherals: Vec<RegisterModelConfig>,
    /// Generic stateful external serial-bus device descriptors persisted by init.
    pub bus_devices: Vec<BusDeviceConfig>,
    /// Generic DMA channel descriptors persisted by machine init.
    pub dma_channels: Vec<DmaChannelConfig>,
    /// Ordered boot checkpoint instruction counts (primary first).
    pub boot_checkpoints: Vec<u64>,
    /// Deterministic boot-time interrupt actions persisted by init.
    pub boot_actions: Vec<BootActionConfig>,
    pub memory_seeds: Vec<MemorySeedConfig>,
    /// True when init has already resolved peripheral models and checkpoints.
    pub boot_resolved: bool,
}

/// A periodic interrupt source. Each period it sets `status_mask` in
/// `status_reg` and raises `irq`. Writing `ack_mask` to `ack_reg`, as ones
/// when `ack_ones` is set and as zeros otherwise, clears those bits.
/// With `count_reg`, that register holds a counter `count_bits` wide which
/// moves on each expiry to the deadline written in `alarm_reg`.
/// With `enable_mask`, the status bits stay set and `irq` is raised only
/// while any of those bits written to `enable_reg` is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerConfig {
    pub irq: u32,
    pub period: u32,
    pub status_reg: u32,
    pub status_mask: u32,
    pub ack_reg: u32,
    pub ack_mask: u32,
    pub ack_ones: u32,
    pub count_reg: u32,
    pub alarm_reg: u32,
    pub count_bits: u32,
    pub enable_reg: u32,
    pub enable_mask: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamInitConfig {
    pub src: u32,
    pub dst: u32,
    pub len: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootActionConfig {
    pub at_insns: u64,
    pub kind: String,
    pub selector: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemorySeedConfig {
    pub addr: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusTransitionConfig {
    pub trigger_kind: String,
    pub trigger_reg: u32,
    pub trigger_mask: u32,
    pub trigger_value: u32,
    pub set_mask: u32,
    pub clear_mask: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterModelConfig {
    pub addr: u32,
    pub kind: String,
    pub reset: u32,
    pub rw_mask: u32,
    pub w1c_mask: u32,
    pub rc_mask: u32,
    pub step: u32,
    pub down: bool,
    pub width_bits: u8,
    pub status_reg: u32,
    pub status_mask: u32,
    pub transitions: Vec<StatusTransitionConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusRuleConfig {
    pub tx_prefix: Vec<u8>,
    pub rx_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitBangDeviceConfig {
    pub clk_set_reg: u32,
    pub clk_set_mask: u32,
    pub clk_clr_reg: u32,
    pub clk_clr_mask: u32,
    pub mosi_reg: u32,
    pub mosi_mask: u32,
    pub ctrl_reg: u32,
    pub ctrl_mask: u32,
    pub miso_reg: u32,
    pub miso_mask: u32,
    pub frame_bits: u16,
    pub data_start: u16,
    pub data_len: u16,
    pub addr_start: u16,
    pub addr_len: u16,
    pub write_suffix: Vec<u8>,
    pub read_suffix: Vec<u8>,
    pub pipelined: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusDeviceConfig {
    pub bus_kind: String,
    pub data_reg: u32,
    pub tx_reg: u32,
    pub status_reg: u32,
    pub addr_reg: u32,
    pub device_addr: Option<u8>,
    pub rules: Vec<BusRuleConfig>,
    pub bitbang: Option<BitBangDeviceConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmaChannelConfig {
    pub periph_addr: u32,
    pub len_reg: u32,
    pub ram_addr: u32,
    pub len: u32,
    /// Bytes per transfer unit in the length register. Zero means one byte.
    pub element_size: u8,
    pub dir: String,
    /// Generic DMA transfer layout: "reg", "desc_table", "desc_chain", or "desc_ptr_table".
    pub kind: String,
    /// RAM base address of descriptor table / chain head / pointer table (0 for "reg").
    pub desc_base: u32,
    /// Byte stride between adjacent descriptors (0 for "reg").
    pub desc_stride: u32,
    /// Number of descriptors in the table/chain/pointer-table (0 for "reg").
    pub desc_count: u32,
    /// Byte offset inside each descriptor to the RAM buffer pointer.
    pub buf_ptr_offset: u32,
    /// Optional byte offset inside each descriptor to the next-descriptor pointer.
    pub next_ptr_offset: Option<u32>,
    /// Optional byte offset inside each descriptor to the length/control word.
    pub len_offset: Option<u32>,
    /// Bitmask applied to the descriptor length word (0 = full word).
    pub len_mask: u32,
    /// Right-shift applied after masking the descriptor length word.
    pub len_shift: u8,
    /// Optional byte offset inside each descriptor to the status/ownership word.
    pub status_offset: Option<u32>,
    /// Hardware ownership bitmask cleared in status word on transfer completion.
    pub own_mask: u32,
    /// Optional peripheral source/data register address.
    pub src_periph_reg: u32,
    /// Optional MMIO trigger/control register address.
    pub trigger_reg: u32,
    /// Exact external IRQ number (0..=239) associated with this channel, if inferred.
    pub irq: Option<u16>,
    /// Optional source RAM buffer address for memory-to-memory register transfers.
    pub src_ram_addr: u32,
    /// Optional byte offset inside each descriptor to the source RAM pointer (M2M).
    pub src_ptr_offset: Option<u32>,
    /// Optional byte offset inside each descriptor for received-length writeback.
    pub rx_len_offset: Option<u32>,
    /// Bitmask for received-length writeback in `rx_len_offset` (0 = full word).
    pub rx_len_mask: u32,
    /// Left-shift for received-length writeback in `rx_len_offset`.
    pub rx_len_shift: u8,
    /// Completion status bits OR'd into `status_offset` on transfer completion.
    pub status_set_mask: u32,
    /// Optional MMIO status register updated on transfer completion.
    pub status_reg: u32,
    /// Completion bitmask OR'd into `status_reg` on transfer completion.
    pub status_reg_set_mask: u32,
}

/// Behavior when guest code writes to a read-only memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RoWritePolicy {
    /// Reject with a memory-protection fault (hardware BusFault / MemManage).
    #[default]
    Fault,
    /// Silently discard the write while recording an RO-write finding (and
    /// latching the flash controller error flag if one is present).
    Discard,
}

#[derive(Clone, Debug)]
pub struct Region {
    pub name: String,
    pub base: u32,
    pub size: u32,
    pub perms: String,
    pub peripheral: Option<String>,
    pub config: BTreeMap<String, Value>,
    pub read_default: u32,
    pub save: bool,
    pub ro_write: RoWritePolicy,
}

#[derive(Clone, Debug)]
pub struct BootConfig {
    pub mode: String,
    pub vector_base: u32,
    /// True when YAML named `boot.vector_base`. Chip defaults leave this false
    /// so boot can still scan for a table after a boot gap.
    pub vector_base_set: bool,
    pub sp: Option<u32>,
    pub entry: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct RunConfig {
    pub timeout_ms: i64,
    pub max_instructions: i64,
    pub halt_on_bkpt: bool,
    pub halt_on_reset: bool,
    pub max_resets: i64,
    pub halt_addresses: Vec<u32>,
    pub trace_limit: i64,
    pub collect_coverage: bool,
    pub execution: String,
    pub block_rejoin: bool,
    pub irq_policy: bool,
    pub dma_policy: bool,
    pub devstate: bool,
    pub mmio_trace: Option<String>,
    pub regmodel: Option<String>,
    pub regmodel_online: bool,
    pub svc_nop: BTreeSet<u32>,
}

#[derive(Clone, Debug)]
pub struct UnmappedConfig {
    pub action: String,
    pub read_default: u32,
    pub log: bool,
}

#[derive(Clone, Debug)]
pub struct ClockConfig {
    pub cycles_per_instruction: u32,
    pub virtual_us: bool,
    pub cpu_hz: u32,
    pub instructions_per_us: u32,
    pub hold_in_handler: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct PollConfig {
    pub enabled: bool,
    pub threshold: u32,
}

#[derive(Clone, Debug)]
pub struct FuzzConfig {
    pub mode: String,
    pub uart_name: Option<String>,
    pub uart_max: Option<usize>,
    pub buffer_address: Option<u32>,
    pub buffer_max: Option<usize>,
    pub buffer_length: Option<u32>,
    pub crash_addresses: Vec<u32>,
    pub checkpoint_mode: String,
    pub checkpoint_instructions: Option<u64>,
    pub checkpoint_idle: Option<u64>,
    pub checkpoint_max: Option<u64>,
    pub checkpoint_contains: Option<String>,
    pub exec_max_instructions: Option<i64>,
    pub exec_timeout_ms: Option<i64>,
    pub exec_idle: Option<u64>,
    pub hang_on_limit: bool,
    /// `auto`, `none`, `fx3u`, or `modbus-rtu`. Omitted yaml means `auto`.
    pub protocol: String,
    /// `usb_cdc` target. Matches a device `name` or the peripheral it attaches
    /// to. `None` is the first `devices` entry of kind `usb_cdc`.
    pub peripheral: Option<String>,
    /// Bulk OUT clip for `usb_cdc`. `None` unless that mode is selected.
    pub usb_max: Option<usize>,
    /// When set, a `usb_cdc` testcase gains a trailing newline unless it
    /// already ends in `\n` or `\r`. Raw bytes are the default.
    pub usb_newline: bool,
    /// Optional Bulk/Interrupt OUT endpoint. `None` keeps the first discovered.
    pub usb_out_ep: Option<u8>,
    /// First input byte selects EP0 (`0`) or an OUT endpoint (`1..=7`).
    pub usb_mux: bool,
    /// Allow EP0 class/vendor SETUP injection from fuzz input.
    pub usb_ep0: bool,
    /// When USB CDC is not ready at the checkpoint, fall back to an active UART.
    /// `fuzz.usb_cdc.fallback: none` keeps the USB requirement strict.
    pub usb_fallback_uart: bool,
    /// `i2c` or `spi` target. Matches a device `name` or the peripheral it
    /// attaches to. `None` is the first `devices` entry of that kind.
    pub bus_name: Option<String>,
    /// Clip for `i2c` or `spi`. `None` unless that mode is selected.
    pub bus_max: Option<usize>,
    /// Byte returned after the testcase is exhausted. `None` keeps the
    /// device default (`0xFF` for I2C, the SPI `miso` byte).
    pub bus_fallback: Option<u32>,
    /// Optional AFL/libFuzzer dictionary path. CLI `--dict` overrides this.
    pub dictionary: Option<String>,
    /// Extract tokens from the loaded image. Defaults to true.
    pub auto_dict: bool,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub name: String,
    pub kind: String,
    pub peripheral: String,
    pub de: Option<(String, u32)>,
    pub re_tied: bool,
    pub re: Option<(String, u32)>,
    pub baud: u32,
    pub miso: Option<u32>,
    pub address: Option<u32>,
    pub channel: Option<u32>,
    pub value: Option<u32>,
    pub connect_after_us: Option<u64>,
    /// Optional USB FS OUT endpoint number (`1..=7`).
    pub usb_out_ep: Option<u8>,
    /// Demux fuzz input across EP0 and discovered OUT endpoints.
    pub usb_mux: bool,
    /// Inject EP0 class/vendor SETUP transfers from fuzz input.
    pub usb_ep0: bool,
    /// Optional generic SPI register/state responder. Unused when omitted.
    pub responder: Option<SpiResponderSpec>,
}

#[derive(Clone, Debug)]
struct ChipBuilt {
    name: String,
    cpu: String,
    flash_base: u32,
    regions: Vec<Region>,
    seeds: Vec<(u32, Vec<u8>)>,
}

pub fn load_config_str(text: &str) -> Result<MachineConfig, String> {
    let value: Value = serde_yaml::from_str(text).map_err(|err| format!("invalid YAML: {err}"))?;
    if value.is_null() {
        return Err("config is empty".to_string());
    }
    parse_config(value)
}

pub fn load_config(path: &Path) -> Result<MachineConfig, String> {
    let text =
        fs::read_to_string(path).map_err(|_| format!("config not found: {}", path.display()))?;
    let value: Value = serde_yaml::from_str(&text)
        .map_err(|err| format!("{path}: invalid YAML: {err}", path = path.display()))?;
    if value.is_null() {
        return Err(format!("{} is empty", path.display()));
    }
    parse_config(value).map_err(|err| format!("{}: {err}", path.display()))
}

pub fn parse_config(value: Value) -> Result<MachineConfig, String> {
    let root = mapping(&value, "machine config")?;
    check_keys(&root, TOP_KEYS, "machine")?;
    let name = req_str(&root, "name", "machine name")?;
    if name.is_empty() {
        return Err("machine name must be a non-empty string".to_string());
    }
    let arch = req_str(&root, "arch", "machine arch")?;
    if arch.is_empty() {
        return Err("machine arch must be a non-empty string".to_string());
    }
    let endian = opt_str(&root, "endian").unwrap_or_else(|| "little".to_string());
    if endian != "little" {
        return Err("only little-endian machines are implemented".to_string());
    }
    let description = opt_str(&root, "description").unwrap_or_default();
    let mut cpu = parse_cpu(root.get("cpu"), &arch)?;
    let clock = parse_clock(root.get("clock"))?;
    let poll = parse_poll(root.get("poll"))?;
    let chip = expand_chip(&root)?;
    if cpu.is_none() {
        if let Some(built) = &chip {
            if arch.starts_with("cortex-m") {
                cpu = Some(built.cpu.clone());
            }
        }
    }
    let (chip_name, mut memory, seeds, mut load_base) = match chip {
        Some(built) => (
            Some(built.name),
            built.regions,
            built.seeds,
            built.flash_base,
        ),
        None => (None, parse_memory(root.get("memory"))?, Vec::new(), 0),
    };
    if chip_name.is_some() {
        if let Some(extra) = root.get("memory") {
            memory = merge_regions(memory, extra)?;
        }
    }
    let boot = if chip_name.is_some() && !root.contains_key("boot") {
        BootConfig {
            mode: "vector".to_string(),
            vector_base: load_base,
            vector_base_set: false,
            sp: None,
            entry: None,
        }
    } else {
        parse_boot(root.get("boot"))?
    };
    let run = parse_run(root.get("run"))?;
    let unmapped = if chip_name.is_some() && !root.contains_key("unmapped") {
        UnmappedConfig {
            action: "log".to_string(),
            read_default: 0,
            log: true,
        }
    } else {
        parse_unmapped(root.get("unmapped"))?
    };
    let fuzz = if root.contains_key("fuzz") && !root.get("fuzz").unwrap().is_null() {
        Some(parse_fuzz(root.get("fuzz").unwrap(), &run)?)
    } else {
        None
    };
    if let Some(load) = root.get("load") {
        if !load.is_null() {
            let raw = mapping(load, "load")?;
            check_keys(&raw, LOAD_KEYS, "load")?;
            load_base = parse_u32(raw.get("base").unwrap_or(&Value::from(0)), "load.base")?;
        }
    }
    if run.timeout_ms == 0 && run.max_instructions == 0 {
        return Err("set run.timeout_ms or run.max_instructions so a run cannot hang".to_string());
    }
    let firmware = match root.get("firmware") {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Null) | None => None,
        Some(_) => return Err("firmware must be a path".to_string()),
    };
    let uart_links = match root.get("uart_links") {
        None | Some(Value::Null) => 0,
        Some(Value::Sequence(items)) => items.len(),
        Some(_) => return Err("uart_links must be a list".to_string()),
    };
    let devices = parse_devices(root.get("devices"))?;
    if chip_name.is_some() {
        apply_devices(&mut memory, &devices)?;
    }
    if let Some(fuzz) = &fuzz {
        if fuzz.mode == "usb_cdc" {
            check_usb_cdc(fuzz, &devices)?;
        }
        if fuzz.mode == "i2c" || fuzz.mode == "spi" {
            bus_fuzz_device(fuzz, &devices)?;
        }
    }
    let mut watched_gpio = BTreeSet::new();
    for device in &devices {
        if device.kind != "uart_rs485" {
            continue;
        }
        if let Some((port, _)) = &device.de {
            watched_gpio.insert(format!("gpio{}", port.to_lowercase()));
        }
        if let Some((port, _)) = &device.re {
            watched_gpio.insert(format!("gpio{}", port.to_lowercase()));
        }
    }
    check_region_overlap(&memory)?;
    Ok(MachineConfig {
        name,
        arch,
        description: description.trim().to_string(),
        endian,
        cpu,
        chip: chip_name,
        firmware,
        uart_links,
        memory,
        boot,
        run,
        unmapped,
        fuzz,
        load_base,
        clock,
        poll,
        seeds,
        devices,
        watched_gpio,
        ram_exec_pages: parse_ram_exec_pages(&root)?,
        flash_storage: parse_flash_storage(&root)?,
        timers: parse_timers(&root)?,
        ram_inits: parse_ram_inits(&root)?,
        peripherals: parse_peripherals(&root)?,
        bus_devices: parse_bus_devices(&root)?,
        dma_channels: parse_dma_channels(&root)?,
        boot_checkpoints: parse_boot_checkpoints(&root)?,
        boot_actions: parse_boot_actions(&root)?,
        memory_seeds: parse_memory_seeds(&root)?,
        boot_resolved: root
            .get("boot_resolved")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

fn parse_u32_field(map: &BTreeMap<String, Value>, key: &str, default: u32) -> Result<u32, String> {
    let Some(v) = map.get(key) else {
        return Ok(default);
    };
    let raw = v
        .as_u64()
        .ok_or_else(|| format!("{key} must be an unsigned integer"))?;
    u32::try_from(raw).map_err(|_| format!("{key} out of 32-bit range"))
}

fn parse_peripherals(root: &BTreeMap<String, Value>) -> Result<Vec<RegisterModelConfig>, String> {
    let Some(val) = root.get("peripherals") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "peripherals must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = mapping(item, "peripherals[]")?;
        let addr = parse_u32_field(&map, "addr", 0)?;
        let kind = map
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("storage")
            .to_string();
        let mut transitions = Vec::new();
        if let Some(tval) = map.get("transitions") {
            let tseq = tval
                .as_sequence()
                .ok_or_else(|| "peripherals[].transitions must be a list".to_string())?;
            for titem in tseq {
                let tmap = mapping(titem, "peripherals[].transitions[]")?;
                transitions.push(StatusTransitionConfig {
                    trigger_kind: tmap
                        .get("trigger")
                        .and_then(Value::as_str)
                        .unwrap_or("always")
                        .to_string(),
                    trigger_reg: parse_u32_field(&tmap, "reg", 0)?,
                    trigger_mask: parse_u32_field(&tmap, "mask", 0)?,
                    trigger_value: parse_u32_field(&tmap, "value", 0)?,
                    set_mask: parse_u32_field(&tmap, "set_mask", 0)?,
                    clear_mask: parse_u32_field(&tmap, "clear_mask", 0)?,
                });
            }
        }
        out.push(RegisterModelConfig {
            addr,
            kind,
            reset: parse_u32_field(&map, "reset", 0)?,
            rw_mask: parse_u32_field(&map, "rw_mask", u32::MAX)?,
            w1c_mask: parse_u32_field(&map, "w1c_mask", 0)?,
            rc_mask: parse_u32_field(&map, "rc_mask", 0)?,
            step: parse_u32_field(&map, "step", 1)?,
            down: map.get("down").and_then(Value::as_bool).unwrap_or(false),
            width_bits: parse_u32_field(&map, "width_bits", 32)?.min(32) as u8,
            status_reg: parse_u32_field(&map, "status_reg", 0)?,
            status_mask: parse_u32_field(&map, "status_mask", 0)?,
            transitions,
        });
    }
    Ok(out)
}

fn parse_byte_seq(map: &BTreeMap<String, Value>, key: &str) -> Result<Vec<u8>, String> {
    let Some(v) = map.get(key) else {
        return Ok(Vec::new());
    };
    let seq = v
        .as_sequence()
        .ok_or_else(|| format!("{key} must be a list of bytes"))?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let raw = item
            .as_u64()
            .ok_or_else(|| format!("{key}[] must be an unsigned byte"))?;
        let b = u8::try_from(raw).map_err(|_| format!("{key}[] out of byte range"))?;
        out.push(b);
    }
    Ok(out)
}

fn parse_bus_devices(root: &BTreeMap<String, Value>) -> Result<Vec<BusDeviceConfig>, String> {
    let Some(val) = root.get("bus_devices") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "bus_devices must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = mapping(item, "bus_devices[]")?;
        let bus_kind = map
            .get("bus_kind")
            .and_then(Value::as_str)
            .unwrap_or("spi")
            .to_string();
        let device_addr = match map.get("device_addr") {
            Some(v) => {
                let raw = v
                    .as_u64()
                    .ok_or_else(|| "bus_devices[].device_addr must be an integer".to_string())?;
                Some(u8::try_from(raw).map_err(|_| "bus_devices[].device_addr out of byte range".to_string())?)
            }
            None => None,
        };
        let mut rules = Vec::new();
        if let Some(rval) = map.get("rules") {
            let rseq = rval
                .as_sequence()
                .ok_or_else(|| "bus_devices[].rules must be a list".to_string())?;
            for ritem in rseq {
                let rmap = mapping(ritem, "bus_devices[].rules[]")?;
                rules.push(BusRuleConfig {
                    tx_prefix: parse_byte_seq(&rmap, "tx_prefix")?,
                    rx_bytes: parse_byte_seq(&rmap, "rx_bytes")?,
                });
            }
        }
        let bitbang = if bus_kind == "bitbang_storage" || map.contains_key("clk_set_reg") {
            Some(BitBangDeviceConfig {
                clk_set_reg: parse_u32_field(&map, "clk_set_reg", 0)?,
                clk_set_mask: parse_u32_field(&map, "clk_set_mask", 1)?,
                clk_clr_reg: parse_u32_field(&map, "clk_clr_reg", 0)?,
                clk_clr_mask: parse_u32_field(&map, "clk_clr_mask", 0)?,
                mosi_reg: parse_u32_field(&map, "mosi_reg", 0)?,
                mosi_mask: parse_u32_field(&map, "mosi_mask", 1)?,
                ctrl_reg: parse_u32_field(&map, "ctrl_reg", 0)?,
                ctrl_mask: parse_u32_field(&map, "ctrl_mask", 0)?,
                miso_reg: parse_u32_field(&map, "miso_reg", 0)?,
                miso_mask: parse_u32_field(&map, "miso_mask", 1)?,
                frame_bits: parse_u32_field(&map, "frame_bits", 0)? as u16,
                data_start: parse_u32_field(&map, "data_start", 0)? as u16,
                data_len: parse_u32_field(&map, "data_len", 0)? as u16,
                addr_start: parse_u32_field(&map, "addr_start", 0)? as u16,
                addr_len: parse_u32_field(&map, "addr_len", 0)? as u16,
                write_suffix: if map.contains_key("write_suffix") { parse_byte_seq(&map, "write_suffix")? } else { Vec::new() },
                read_suffix: if map.contains_key("read_suffix") { parse_byte_seq(&map, "read_suffix")? } else { Vec::new() },
                pipelined: map.get("pipelined").and_then(Value::as_bool).unwrap_or(false),
            })
        } else {
            None
        };
        out.push(BusDeviceConfig {
            bus_kind,
            data_reg: parse_u32_field(&map, "data_reg", 0)?,
            tx_reg: parse_u32_field(&map, "tx_reg", 0)?,
            status_reg: parse_u32_field(&map, "status_reg", 0)?,
            addr_reg: parse_u32_field(&map, "addr_reg", 0)?,
            device_addr,
            rules,
            bitbang,
        });
    }
    Ok(out)
}

fn parse_opt_u32_field(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<u32>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => parse_u32(v, key).map(Some),
    }
}

fn parse_shift_field(map: &BTreeMap<String, Value>, key: &str) -> Result<u8, String> {
    let raw = parse_u32_field(map, key, 0)?;
    if raw > 31 {
        return Err(format!("dma_channels[].{key} must be in 0..=31, got {raw}"));
    }
    Ok(raw as u8)
}

fn parse_dma_channels(root: &BTreeMap<String, Value>) -> Result<Vec<DmaChannelConfig>, String> {
    let Some(val) = root.get("dma_channels") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "dma_channels must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = mapping(item, "dma_channels[]")?;
        let dir = match map.get("dir") {
            None => "rx".to_string(),
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "dma_channels[].dir must be a string".to_string())?;
                match s {
                    "rx" | "p2m" | "tx" | "m2p" | "m2m" => s.to_string(),
                    other => {
                        return Err(format!(
                            "dma_channels[].dir must be one of rx, p2m, tx, m2p, m2m; got {other:?}"
                        ));
                    }
                }
            }
        };
        let kind = match map.get("kind") {
            None => "reg".to_string(),
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "dma_channels[].kind must be a string".to_string())?;
                match s {
                    "reg" | "desc_table" | "desc_chain" | "desc_ptr_table" => s.to_string(),
                    other => {
                        return Err(format!(
                            "dma_channels[].kind must be one of reg, desc_table, desc_chain, desc_ptr_table; got {other:?}"
                        ));
                    }
                }
            }
        };
        let irq = match parse_opt_u32_field(&map, "irq")? {
            None => None,
            Some(v) if v <= 239 => Some(v as u16),
            Some(v) => {
                return Err(format!("dma_channels[].irq must be in 0..=239, got {v}"));
            }
        };
        let len_shift = parse_shift_field(&map, "len_shift")?;
        let rx_len_shift = parse_shift_field(&map, "rx_len_shift")?;
        out.push(DmaChannelConfig {
            periph_addr: parse_u32_field(&map, "periph_addr", 0)?,
            len_reg: parse_u32_field(&map, "len_reg", 0)?,
            ram_addr: parse_u32_field(&map, "ram_addr", 0)?,
            len: parse_u32_field(&map, "len", 0)?,
            element_size: match parse_u32_field(&map, "element_size", 0)? {
                v @ (0 | 1 | 2 | 4) => v as u8,
                _ => return Err("dma_channels[].element_size must be 1, 2, or 4".into()),
            },
            dir,
            kind,
            desc_base: parse_u32_field(&map, "desc_base", 0)?,
            desc_stride: parse_u32_field(&map, "desc_stride", 0)?,
            desc_count: parse_u32_field(&map, "desc_count", 0)?,
            buf_ptr_offset: parse_u32_field(&map, "buf_ptr_offset", 0)?,
            next_ptr_offset: parse_opt_u32_field(&map, "next_ptr_offset")?,
            len_offset: parse_opt_u32_field(&map, "len_offset")?,
            len_mask: parse_u32_field(&map, "len_mask", 0)?,
            len_shift,
            status_offset: parse_opt_u32_field(&map, "status_offset")?,
            own_mask: parse_u32_field(&map, "own_mask", 0)?,
            src_periph_reg: parse_u32_field(&map, "src_periph_reg", 0)?,
            trigger_reg: parse_u32_field(&map, "trigger_reg", 0)?,
            irq,
            src_ram_addr: parse_u32_field(&map, "src_ram_addr", 0)?,
            src_ptr_offset: parse_opt_u32_field(&map, "src_ptr_offset")?,
            rx_len_offset: parse_opt_u32_field(&map, "rx_len_offset")?,
            rx_len_mask: parse_u32_field(&map, "rx_len_mask", 0)?,
            rx_len_shift,
            status_set_mask: parse_u32_field(&map, "status_set_mask", 0)?,
            status_reg: parse_u32_field(&map, "status_reg", 0)?,
            status_reg_set_mask: parse_u32_field(&map, "status_reg_set_mask", 0)?,
        });
    }
    Ok(out)
}

fn parse_boot_actions(root: &BTreeMap<String, Value>) -> Result<Vec<BootActionConfig>, String> {
    let Some(val) = root.get("boot_actions") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "boot_actions must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = mapping(item, "boot_actions[]")?;
        let at_insns = map
            .get("at_insns")
            .and_then(Value::as_u64)
            .ok_or_else(|| "boot_actions[].at_insns must be an integer".to_string())?;
        let kind = map
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| "boot_actions[].kind must be a string".to_string())?
            .to_string();
        let selector = map
            .get("selector")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u8;
        out.push(BootActionConfig {
            at_insns,
            kind,
            selector,
        });
    }
    Ok(out)
}

fn parse_memory_seeds(root: &BTreeMap<String, Value>) -> Result<Vec<MemorySeedConfig>, String> {
    let Some(val) = root.get("memory_seeds") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "memory_seeds must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = mapping(item, "memory_seeds[]")?;
        let addr = map
            .get("addr")
            .and_then(Value::as_u64)
            .ok_or_else(|| "memory_seeds[].addr must be an integer".to_string())?
            as u32;
        let data_seq = map
            .get("data")
            .and_then(Value::as_sequence)
            .ok_or_else(|| "memory_seeds[].data must be a byte list".to_string())?;
        let mut data = Vec::with_capacity(data_seq.len());
        for b in data_seq {
            let v = b
                .as_u64()
                .ok_or_else(|| "memory_seeds[].data[] must be an integer".to_string())?;
            if v > 0xFF {
                return Err("memory_seeds[].data[] must be in 0..=255".to_string());
            }
            data.push(v as u8);
        }
        out.push(MemorySeedConfig { addr, data });
    }
    Ok(out)
}

fn parse_boot_checkpoints(root: &BTreeMap<String, Value>) -> Result<Vec<u64>, String> {
    let Some(val) = root.get("boot_checkpoints") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "boot_checkpoints must be a list".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let raw = item
            .as_u64()
            .ok_or_else(|| "boot_checkpoints[] must be an unsigned integer".to_string())?;
        out.push(raw);
    }
    Ok(out)
}

fn parse_ram_inits(root: &BTreeMap<String, Value>) -> Result<Vec<RamInitConfig>, String> {
    let Some(val) = root.get("ram_inits") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "ram_inits must be a list of {src, dst, len} mappings".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_mapping()
            .ok_or_else(|| "ram_inits[] must be a mapping".to_string())?;
        let get_u32 = |k: &str| -> Result<u32, String> {
            let v = map
                .get(Value::String(k.to_string()))
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("ram_inits[].{k} must be an unsigned integer"))?;
            u32::try_from(v).map_err(|_| format!("ram_inits[].{k} out of 32-bit range"))
        };
        out.push(RamInitConfig {
            src: get_u32("src")?,
            dst: get_u32("dst")?,
            len: get_u32("len")?,
        });
    }
    Ok(out)
}

fn parse_timers(root: &BTreeMap<String, Value>) -> Result<Vec<TimerConfig>, String> {
    let Some(val) = root.get("timers") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "timers must be a list of mappings".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_mapping()
            .ok_or_else(|| "timers[] must be a mapping".to_string())?;
        let get = |k: &str, required: bool| -> Result<u32, String> {
            let Some(v) = map.get(Value::String(k.to_string())) else {
                return if required { Err(format!("timers[].{k} is required")) } else { Ok(0) };
            };
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("timers[].{k} must be a 32-bit unsigned integer"))
        };
        let t = TimerConfig {
            irq: get("irq", true)?,
            period: get("period", true)?,
            status_reg: get("status_reg", false)?,
            status_mask: get("status_mask", false)?,
            ack_reg: get("ack_reg", false)?,
            ack_mask: get("ack_mask", false)?,
            ack_ones: get("ack_ones", false)?,
            count_reg: get("count_reg", false)?,
            alarm_reg: get("alarm_reg", false)?,
            count_bits: get("count_bits", false)?,
            enable_reg: get("enable_reg", false)?,
            enable_mask: get("enable_mask", false)?,
        };
        if t.irq >= 256 || t.period == 0 {
            return Err("timers[] needs irq below 256 and a nonzero period".into());
        }
        out.push(t);
    }
    Ok(out)
}

fn parse_flash_storage(root: &BTreeMap<String, Value>) -> Result<Vec<(u32, u32)>, String> {
    let Some(val) = root.get("flash_storage") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "flash_storage must be a list of {base, size} mappings".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_mapping()
            .ok_or_else(|| "flash_storage[] must be a mapping".to_string())?;
        let get_u32 = |k: &str| -> Result<u32, String> {
            let v = map
                .get(Value::String(k.to_string()))
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("flash_storage[].{k} must be an unsigned integer"))?;
            u32::try_from(v).map_err(|_| format!("flash_storage[].{k} out of 32-bit range"))
        };
        out.push((get_u32("base")?, get_u32("size")?));
    }
    Ok(out)
}

fn parse_ram_exec_pages(root: &BTreeMap<String, Value>) -> Result<Vec<u32>, String> {
    let Some(val) = root.get("ram_exec_pages") else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_sequence()
        .ok_or_else(|| "ram_exec_pages must be a list of addresses".to_string())?;
    let mut out = Vec::with_capacity(seq.len());
    for item in seq {
        let raw = item
            .as_u64()
            .ok_or_else(|| "ram_exec_pages[] must be an unsigned integer".to_string())?;
        let addr = u32::try_from(raw)
            .map_err(|_| "ram_exec_pages[] out of 32-bit range".to_string())?;
        let page = addr & !0xFFF;
        if !out.contains(&page) {
            out.push(page);
        }
    }
    Ok(out)
}

impl MachineConfig {
    /// CLI `--firmware` wins. A relative `firmware:` key is resolved from the config file.
    pub fn resolve_firmware(
        &self,
        config_path: &Path,
        flag: Option<&Path>,
    ) -> Result<PathBuf, String> {
        if let Some(flag) = flag {
            if !flag.is_file() {
                return Err(format!("firmware not found: {}", flag.display()));
            }
            return Ok(flag.to_path_buf());
        }
        let Some(raw) = &self.firmware else {
            return Err("pass --firmware; this config has no firmware path".to_string());
        };
        let path = PathBuf::from(raw);
        let path = if path.is_absolute() {
            path
        } else {
            config_path.parent().unwrap_or(Path::new(".")).join(path)
        };
        if !path.is_file() {
            return Err(format!("firmware not found: {}", path.display()));
        }
        Ok(path)
    }
}

/// Default flash/SRAM memory hints for a built-in Cortex-M chip profile.
///
/// This is the single source of truth shared by config expansion, firmware
/// inspection, and machine inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChipMemoryHints {
    pub flash_base: u32,
    pub flash_kb: u32,
    pub sram_kb: u32,
}

/// Return the default flash base, flash size (KiB), and main SRAM size (KiB)
/// for a built-in chip profile.
pub fn chip_memory_hints(chip: &str) -> ChipMemoryHints {
    match chip {
        "stm32f103c8" => ChipMemoryHints { flash_base: FLASH, flash_kb: 64, sram_kb: 20 },
        "stm32f103" | "gd32f103" => ChipMemoryHints { flash_base: FLASH, flash_kb: 256, sram_kb: 48 },
        "stm32f405" | "stm32f407" => ChipMemoryHints { flash_base: FLASH, flash_kb: 1024, sram_kb: 128 },
        "stm32f429" => ChipMemoryHints { flash_base: FLASH, flash_kb: 2048, sram_kb: 192 },
        "stm32l152" | "stm32l1" => ChipMemoryHints { flash_base: FLASH, flash_kb: 512, sram_kb: 80 },
        "stm32l4" | "stm32l476" | "stm32l432" => ChipMemoryHints { flash_base: FLASH, flash_kb: 1024, sram_kb: 128 },
        "stm32f0" | "stm32f030" => ChipMemoryHints { flash_base: FLASH, flash_kb: 256, sram_kb: 32 },
        "stm32f3" | "stm32f303" => ChipMemoryHints { flash_base: FLASH, flash_kb: 256, sram_kb: 64 },
        "stm32wl" => ChipMemoryHints { flash_base: FLASH, flash_kb: 256, sram_kb: 64 },
        "stm32wb" => ChipMemoryHints { flash_base: FLASH, flash_kb: 1024, sram_kb: 256 },
        "sam3x" | "sam3x8e" => ChipMemoryHints { flash_base: 0x0008_0000, flash_kb: 512, sram_kb: 96 },
        "samd21" | "samd" | "samr21" => ChipMemoryHints { flash_base: 0, flash_kb: 256, sram_kb: 32 },
        "kinetis_k64f" | "mk64f12" => ChipMemoryHints { flash_base: 0, flash_kb: 1024, sram_kb: 256 },
        "lpc1768" | "lpc1769" | "lpc17xx" => ChipMemoryHints { flash_base: 0, flash_kb: 512, sram_kb: 32 },
        "cortex-m" | "generic" => ChipMemoryHints { flash_base: 0, flash_kb: 2048, sram_kb: 256 },
        _ => ChipMemoryHints { flash_base: FLASH, flash_kb: 1024, sram_kb: 256 },
    }
}

fn expand_chip(root: &BTreeMap<String, Value>) -> Result<Option<ChipBuilt>, String> {
    if !root.contains_key("chip") || root.get("chip").unwrap().is_null() {
        if root
            .get("chip_config")
            .map(|v| !v.is_null())
            .unwrap_or(false)
            || root.get("pins").map(|v| !v.is_null()).unwrap_or(false)
            || root
                .get("devices")
                .and_then(|v| v.as_sequence())
                .map(|s| !s.is_empty())
                .unwrap_or(false)
        {
            return Err("pins, devices, and chip_config require chip".to_string());
        }
        return Ok(None);
    }
    let chip_name = req_str(root, "chip", "chip")?;
    if chip_name.is_empty() {
        return Err("chip must be a non-empty string".to_string());
    }
    let options = parse_chip_config(root.get("chip_config"))?;
    if let Some(part) = f4_part(&chip_name) {
        return expand_f4(&chip_name, part, &options, root);
    }
    if k64_name(&chip_name) {
        return expand_k64(&chip_name, &options, root);
    }
    if l1_name(&chip_name) {
        return expand_l1(&chip_name, &options, root);
    }
    if l4_name(&chip_name) {
        return expand_l4(&chip_name, &options, root);
    }
    if f0_name(&chip_name) {
        return expand_f0(&chip_name, &options, root);
    }
    if f3_name(&chip_name) {
        return expand_f3(&chip_name, &options, root);
    }
    if wb_name(&chip_name) {
        return expand_wbwl(&chip_name, &options, root, false);
    }
    if wl_name(&chip_name) {
        return expand_wbwl(&chip_name, &options, root, true);
    }
    if sam3x_name(&chip_name) {
        return expand_sam3x(&chip_name, &options, root);
    }
    if samd_name(&chip_name) {
        return expand_samd(&chip_name, &options, root);
    }
    if lpc17_name(&chip_name) {
        return expand_lpc17(&chip_name, &options, root);
    }
    if matches!(chip_name.as_str(), "cortex-m" | "generic") {
        return expand_generic_cortex_m(&chip_name, &options, root);
    }
    let (flash_kb, sram_kb, idcode, dma2) = match chip_name.as_str() {
        "stm32f103" | "gd32f103" => (256u32, 48u32, 0x1003_6414u32, true),
        "stm32f103c8" => (64, 20, 0x2003_6410, false),
        other => {
            return Err(format!(
                "chip {other} is not an F1, GD32F103, STM32F4, STM32L1, STM32L4, STM32F0, STM32F3, STM32WB, STM32WL, SAM3X, SAMD, or Kinetis K64 profile"
            ))
        }
    };
    let flash_kb = options.flash_kb.unwrap_or(flash_kb);
    let sram_kb = options.sram_kb.unwrap_or(sram_kb);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let idcode = options.idcode.unwrap_or(idcode);
    let hse = options.hse_hz.unwrap_or(8_000_000);
    let hsi = options.hsi_hz.unwrap_or(8_000_000);
    let mut regions = vec![
        flash_region_ro_discard(FLASH, flash_kb * 1024),
        plain("system_memory", SYSTEM_F1, 0x800, "r"),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
        periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ),
    ];
    regions.extend(f1_peripherals(hse, hsi, idcode, dma2));
    regions.push(periph(
        "peripheral_bitband",
        BITBAND_PERIPH,
        0x0200_0000,
        "rw",
        "bitband",
        BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
    ));
    regions.push(periph(
        "dwt",
        0xE000_1000,
        0x1000,
        "rw",
        "dwt",
        BTreeMap::new(),
    ));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, &chip_name)?;
    if options.flash_alias {
        let occupied: Vec<(u32, u32)> = regions
            .iter()
            .map(|region| (region.base, region.size))
            .collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region_ro_discard(base, size));
        }
    }
    let uid = options.uid.unwrap_or_else(|| {
        vec![
            0x4a, 0x49, 0x47, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        ]
    });
    let mut flash_size = (flash_kb as u16).to_le_bytes().to_vec();
    let _ = &mut flash_size;
    let seeds = vec![
        (SYSTEM_F1 + 0x7E8, uid),
        (SYSTEM_F1 + 0x7E0, (flash_kb as u16).to_le_bytes().to_vec()),
    ];
    Ok(Some(ChipBuilt {
        name: chip_name,
        cpu: "cortex-m3".to_string(),
        flash_base: FLASH,
        regions,
        seeds,
    }))
}

struct ChipOptions {
    flash_kb: Option<u32>,
    sram_kb: Option<u32>,
    ccm_kb: Option<u32>,
    idcode: Option<u32>,
    hse_hz: Option<u32>,
    hsi_hz: Option<u32>,
    uid: Option<Vec<u8>>,
    /// ``chip_config.flash_alias``. Default on: mirror ``0x08000000`` at 0.
    flash_alias: bool,
}

fn parse_chip_config(value: Option<&Value>) -> Result<ChipOptions, String> {
    let mut options = ChipOptions {
        flash_kb: None,
        sram_kb: None,
        ccm_kb: None,
        idcode: None,
        hse_hz: None,
        hsi_hz: None,
        uid: None,
        flash_alias: true,
    };
    let Some(value) = value else {
        return Ok(options);
    };
    if value.is_null() {
        return Ok(options);
    }
    let raw = mapping(value, "chip_config")?;
    check_keys(&raw, CHIP_KEYS, "chip_config")?;
    for key in ["hse_hz", "hsi_hz", "flash_kb", "sram_kb", "ccm_kb"] {
        if let Some(item) = raw.get(key) {
            if item.is_null() {
                continue;
            }
            let number = parse_i64(item, &format!("chip_config.{key}"))?;
            if number <= 0 {
                return Err(format!("chip_config.{key} must be positive"));
            }
            let number = u32::try_from(number)
                .map_err(|_| format!("chip_config.{key} must fit in 32 bits"))?;
            match key {
                "hse_hz" => options.hse_hz = Some(number),
                "hsi_hz" => options.hsi_hz = Some(number),
                "flash_kb" => options.flash_kb = Some(number),
                "sram_kb" => options.sram_kb = Some(number),
                "ccm_kb" => options.ccm_kb = Some(number),
                _ => {}
            }
        }
    }
    if let Some(item) = raw.get("idcode") {
        if !item.is_null() {
            options.idcode = Some(parse_u32(item, "chip_config.idcode")?);
        }
    }
    if let Some(item) = raw.get("svd") {
        if !item.is_null() {
            return Err("chip_config.svd is not loaded by the standalone runner".to_string());
        }
    }
    if let Some(item) = raw.get("uid") {
        if !item.is_null() {
            options.uid = Some(parse_uid(item)?);
        }
    }
    options.flash_alias = bool_key(&raw, "flash_alias", true, "chip_config.flash_alias")?;
    Ok(options)
}

struct F4Part {
    flash_kb: u32,
    sram_kb: u32,
    ccm_kb: u32,
    idcode: u32,
    has_eth: bool,
    has_otg_hs: bool,
}

fn f4_part(name: &str) -> Option<F4Part> {
    match name {
        "stm32f405" => Some(F4Part {
            flash_kb: 1024,
            sram_kb: 128,
            ccm_kb: 64,
            idcode: 0x1007_6413,
            has_eth: false,
            has_otg_hs: false,
        }),
        "stm32f407" => Some(F4Part {
            flash_kb: 1024,
            sram_kb: 128,
            ccm_kb: 64,
            idcode: 0x1007_6413,
            has_eth: true,
            has_otg_hs: true,
        }),
        "stm32f429" => Some(F4Part {
            flash_kb: 2048,
            sram_kb: 192,
            ccm_kb: 64,
            idcode: 0x1007_6419,
            has_eth: true,
            has_otg_hs: true,
        }),
        _ => None,
    }
}

fn expand_f4(
    chip_name: &str,
    part: F4Part,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(part.flash_kb);
    let sram_kb = options.sram_kb.unwrap_or(part.sram_kb);
    let ccm_kb = options.ccm_kb.unwrap_or(part.ccm_kb);
    if flash_kb == 0 || sram_kb == 0 || ccm_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let idcode = options.idcode.unwrap_or(part.idcode);
    let hse = options.hse_hz.unwrap_or(8_000_000);
    let hsi = options.hsi_hz.unwrap_or(16_000_000);
    let mut regions = vec![
        flash_region_ro_discard(FLASH, flash_kb * 1024),
        plain("ccm", CCM, ccm_kb * 1024, "rw"),
        plain("system_memory", SYSTEM_F4, 0x8000, "r"),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
        periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ),
    ];
    regions.extend(f4_peripherals(
        hse,
        hsi,
        idcode,
        part.has_eth,
        part.has_otg_hs,
    ));
    regions.push(periph(
        "peripheral_bitband",
        BITBAND_PERIPH,
        0x0200_0000,
        "rw",
        "bitband",
        BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
    ));
    regions.push(periph(
        "dwt",
        0xE000_1000,
        0x1000,
        "rw",
        "dwt",
        BTreeMap::new(),
    ));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, chip_name)?;
    if options.flash_alias {
        let occupied: Vec<(u32, u32)> = regions
            .iter()
            .map(|region| (region.base, region.size))
            .collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region_ro_discard(base, size));
        }
    }
    attach_boot_remap(&mut regions, 0x4001_3800, 0x3, &[(0, "flash"), (1, "system_memory"), (3, "sram")]);
    let uid = options.uid.clone().unwrap_or_else(default_uid);
    let seeds = vec![
        // Unprogrammed NOR-flash OTP blocks (0x1FFF_7800..0x1FFF_79FF) and
        // OTP lock bytes (0x1FFF_7A00..0x1FFF_7A0F) read as 0xFF on silicon.
        (SYSTEM_F4 + 0x7800, vec![0xFFu8; 0x210]),
        (SYSTEM_F4 + 0x7A10, uid),
        (SYSTEM_F4 + 0x7A22, (flash_kb as u16).to_le_bytes().to_vec()),
    ];
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m4f".to_string(),
        flash_base: FLASH,
        regions,
        seeds,
    }))
}

fn default_uid() -> Vec<u8> {
    vec![
        0x4a, 0x49, 0x47, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    ]
}

fn region_is_k64_gpio(regions: &[Region], port: &str) -> bool {
    regions.iter().any(|region| {
        region.name == format!("gpio{port}") && region.peripheral.as_deref() == Some("kinetis_gpio")
    })
}

fn k64_name(name: &str) -> bool {
    matches!(name, "kinetis_k64f" | "mk64f12")
}

fn l1_name(name: &str) -> bool {
    matches!(name, "stm32l152" | "stm32l1")
}

fn l4_name(name: &str) -> bool {
    matches!(name, "stm32l4" | "stm32l476" | "stm32l432")
}

fn f0_name(name: &str) -> bool {
    matches!(name, "stm32f0" | "stm32f030")
}

fn f3_name(name: &str) -> bool {
    matches!(name, "stm32f3" | "stm32f303")
}

fn wb_name(name: &str) -> bool {
    name == "stm32wb"
}

fn wl_name(name: &str) -> bool {
    name == "stm32wl"
}

fn sam3x_name(name: &str) -> bool {
    matches!(name, "sam3x" | "sam3x8e")
}

fn samd_name(name: &str) -> bool {
    matches!(name, "samd21" | "samd" | "samr21")
}

fn lpc17_name(name: &str) -> bool {
    matches!(name, "lpc1768" | "lpc1769" | "lpc17xx")
}

/// Distance from a conventional flash base within which the generic profile
/// keeps that base.
pub const GENERIC_FLASH_REACH: u32 = 0x0040_0000;

/// Where the generic profile maps flash for an image loaded at `load_base`.
/// Images near a conventional flash base share that base. Anywhere else,
/// flash starts at the 1 MiB boundary at or below the image.
pub fn generic_flash_base(load_base: u32) -> u32 {
    for conventional in [0, FLASH] {
        if load_base >= conventional && load_base - conventional < GENERIC_FLASH_REACH {
            return conventional;
        }
    }
    load_base & !0x000F_FFFF
}

/// Cortex-M3 profile whose flash is mapped at 0x0000_0000, with local SRAM at
/// 0x1000_0000 and AHB SRAM at 0x2007_C000.
fn expand_generic_cortex_m(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(2048);
    let sram_kb = options.sram_kb.unwrap_or(256);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let load_base = root
        .get("load")
        .and_then(Value::as_mapping)
        .and_then(|m| m.get(&Value::String("base".to_string())))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0x0000_0000);
    let mut flash_base = generic_flash_base(load_base);
    // A configuration that already sized a conventional bank to reach the image keeps it.
    let conventional = if load_base >= FLASH { FLASH } else { 0 };
    if load_base - conventional < flash_kb.saturating_mul(1024) {
        flash_base = conventional;
    }
    let cpu_str = root
        .get("cpu")
        .and_then(Value::as_str)
        .unwrap_or("cortex-m3");
    let has_bitband = !matches!(cpu_str, "cortex-m0" | "cortex-m0plus");
    let mut regions = vec![
        flash_region(flash_base, flash_kb * 1024),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
    ];
    if has_bitband {
        regions.push(periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ));
        regions.push(periph(
            "peripheral_bitband",
            BITBAND_PERIPH,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
        ));
    }
    regions.push(periph("dwt", 0xE000_1000, 0x1000, "rw", "dwt", BTreeMap::new()));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    if options.flash_alias && flash_base == FLASH {
        let occupied: Vec<(u32, u32)> = regions.iter().map(|r| (r.base, r.size)).collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region(base, size));
        }
    }
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m3".to_string(),
        flash_base,
        regions,
        seeds: Vec::new(),
    }))
}

fn expand_lpc17(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let hints = chip_memory_hints(chip_name);
    let flash_kb = options.flash_kb.unwrap_or(hints.flash_kb);
    let sram_kb = options.sram_kb.unwrap_or(hints.sram_kb);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let mut regions = vec![
        flash_region(0x0000_0000, flash_kb * 1024),
        plain("sram", 0x1000_0000, sram_kb * 1024, "rw"),
        plain("boot_rom", 0x1FFF_0000, 0x2000, "rx"),
        plain("ahb_sram", 0x2007_C000, 32 * 1024, "rw"),
        slot_sized("syscon", 0x400F_C000, 0x1000, "stm32_mmio"),
        slot_sized("gpio", 0x2009_C000, 0x4000, "stm32_mmio"),
        periph("dwt", 0xE000_1000, 0x1000, "rw", "dwt", BTreeMap::new()),
        periph(
            "systick",
            0xE000_E010,
            0x10,
            "rw",
            "systick",
            BTreeMap::new(),
        ),
    ];
    apply_pins(&mut regions, root, chip_name)?;
    // On-chip boot ROM IAP routine (Thumb entry at 0x1FFF_1FF1 -> 0x1FFF_1FF0).
    // Calling convention: r0 = command[5], r1 = result[5]; result[0] = 0 (CMD_SUCCESS).
    let iap_words: &[u16] = &[
        0xB1D9, // 1FB0: cbz  r1, 0x1FFF_1FEA
        0x2200, // 1FB2: movs r2, #0
        0x600A, // 1FB4: str  r2, [r1, #0]       ; result[0] = CMD_SUCCESS
        0xB1C0, // 1FB6: cbz  r0, 0x1FFF_1FEA
        0x6803, // 1FB8: ldr  r3, [r0, #0]       ; cmd[0]
        0x2B36, // 1FBA: cmp  r3, #54            ; Read Part ID
        0xD102, // 1FBC: bne  0x1FFF_1FC4
        0x4A0D, // 1FBE: ldr  r2, [pc, #52]      ; 0x1FFF_1FF4 (PART_ID)
        0x604A, // 1FC0: str  r2, [r1, #4]
        0x4770, // 1FC2: bx   lr
        0x2B37, // 1FC4: cmp  r3, #55            ; Read Boot Code Version
        0xD102, // 1FC6: bne  0x1FFF_1FCE
        0x4A0B, // 1FC8: ldr  r2, [pc, #44]      ; 0x1FFF_1FF8 (BOOT_VER)
        0x604A, // 1FCA: str  r2, [r1, #4]
        0x4770, // 1FCC: bx   lr
        0x2B3A, // 1FCE: cmp  r3, #58            ; Read Device Serial Number
        0xD10B, // 1FD0: bne  0x1FFF_1FEA
        0x4A0A, // 1FD2: ldr  r2, [pc, #40]      ; 0x1FFF_1FFC (SERIAL_SEED)
        0x604A, // 1FD4: str  r2, [r1, #4]
        0x3201, // 1FD6: adds r2, #1
        0x608A, // 1FD8: str  r2, [r1, #8]
        0x3201, // 1FDA: adds r2, #1
        0x60CA, // 1FDC: str  r2, [r1, #12]
        0x3201, // 1FDE: adds r2, #1
        0x610A, // 1FE0: str  r2, [r1, #16]
        0x4770, // 1FE2: bx   lr
        0xBF00, // 1FE4: nop
        0xBF00, // 1FE6: nop
        0xBF00, // 1FE8: nop
        0x4770, // 1FEA: bx   lr
        0xBF00, // 1FEC: nop
        0xBF00, // 1FEE: nop
        0xE7DE, // 1FF0: b.n  0x1FFF_1FB0        ; IAP entry point (0x1FFF_1FF1)
        0xBF00, // 1FF2: nop
    ];
    let mut iap_rom = Vec::with_capacity(iap_words.len() * 2 + 12);
    for &hw in iap_words {
        iap_rom.extend_from_slice(&hw.to_le_bytes());
    }
    iap_rom.extend_from_slice(&0x2601_3F37u32.to_le_bytes()); // 1FF4: LPC1768 Part ID
    iap_rom.extend_from_slice(&0x0000_0402u32.to_le_bytes()); // 1FF8: Boot code version
    iap_rom.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // 1FFC: Serial seed
    let seeds = vec![(0x1FFF_1FB0, iap_rom)];
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m3".to_string(),
        flash_base: 0x0000_0000,
        regions,
        seeds,
    }))
}

fn expand_l1(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(512);
    let sram_kb = options.sram_kb.unwrap_or(80);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let idcode = options.idcode.unwrap_or(0x1008_6437);
    let hse = options.hse_hz.unwrap_or(8_000_000);
    let hsi = options.hsi_hz.unwrap_or(16_000_000);
    let mut regions = vec![
        flash_region_ro_discard(FLASH, flash_kb * 1024),
        plain("eeprom", 0x0808_0000, 16 * 1024, "rw"),
        plain("system_memory", 0x1FF0_0000, 0x2000, "r"),
        plain("signature", 0x1FF8_0000, 0x100, "r"),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
        periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ),
    ];
    regions.extend(l1_peripherals(hse, hsi, idcode));
    regions.push(periph(
        "peripheral_bitband",
        BITBAND_PERIPH,
        0x0200_0000,
        "rw",
        "bitband",
        BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
    ));
    regions.push(periph(
        "dwt",
        0xE000_1000,
        0x1000,
        "rw",
        "dwt",
        BTreeMap::new(),
    ));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, chip_name)?;
    if options.flash_alias {
        let occupied: Vec<(u32, u32)> = regions
            .iter()
            .map(|region| (region.base, region.size))
            .collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region_ro_discard(base, size));
        }
    }
    attach_boot_remap(&mut regions, 0x4001_0000, 0x3, &[(0, "flash"), (1, "system_memory"), (3, "sram")]);
    let uid = options.uid.clone().unwrap_or_else(default_uid);
    let seeds = vec![
        (0x1FF8_00D0, uid),
        (0x1FF8_00CC, (flash_kb as u16).to_le_bytes().to_vec()),
    ];
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m3".to_string(),
        flash_base: FLASH,
        regions,
        seeds,
    }))
}

fn expand_l4(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(1024);
    let sram_kb = options.sram_kb.unwrap_or(128);
    let sram2_kb = options.ccm_kb.unwrap_or(32);
    if flash_kb == 0 || sram_kb == 0 || sram2_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let idcode = options.idcode.unwrap_or(0x1007_6415);
    let hse = options.hse_hz.unwrap_or(8_000_000);
    let hsi = options.hsi_hz.unwrap_or(16_000_000);
    let mut regions = vec![
        flash_region_ro_discard(FLASH, flash_kb * 1024),
        plain("sram2", CCM, sram2_kb * 1024, "rw"),
        plain("system_memory", 0x1FFF_0000, 0x8000, "r"),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
        periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ),
    ];
    regions.extend(l4_peripherals(hse, hsi, idcode));
    regions.push(periph(
        "peripheral_bitband",
        BITBAND_PERIPH,
        0x0200_0000,
        "rw",
        "bitband",
        BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
    ));
    regions.push(periph(
        "dwt",
        0xE000_1000,
        0x1000,
        "rw",
        "dwt",
        BTreeMap::new(),
    ));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, chip_name)?;
    if options.flash_alias {
        let occupied: Vec<(u32, u32)> = regions
            .iter()
            .map(|region| (region.base, region.size))
            .collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region_ro_discard(base, size));
        }
    }
    attach_boot_remap(&mut regions, 0x4001_0000, 0x7, &[(0, "flash"), (1, "system_memory"), (3, "sram")]);
    let uid = options.uid.clone().unwrap_or_else(default_uid);
    let seeds = vec![
        // Unprogrammed NOR-flash OTP area (0x1FFF_7000..0x1FFF_73FF) reads as 0xFF.
        (0x1FFF_7000, vec![0xFFu8; 0x400]),
        (0x1FFF_7590, uid),
        (0x1FFF_75E0, (flash_kb as u16).to_le_bytes().to_vec()),
    ];
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m4f".to_string(),
        flash_base: FLASH,
        regions,
        seeds,
    }))
}

struct Ahb2Part {
    flash_kb: u32,
    sram_kb: u32,
    cpu: &'static str,
    idcode: u32,
    hsi: u32,
    rcc_kind: &'static str,
    rcc_base: u32,
    flash_if: u32,
    m4: bool,
    wl: bool,
    wb: bool,
}

fn expand_ahb2_common(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
    part: Ahb2Part,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(part.flash_kb);
    let sram_kb = options.sram_kb.unwrap_or(part.sram_kb);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let idcode = options.idcode.unwrap_or(part.idcode);
    let hse = options.hse_hz.unwrap_or(8_000_000);
    let hsi = options.hsi_hz.unwrap_or(part.hsi);
    let mut regions = vec![
        flash_region_ro_discard(FLASH, flash_kb * 1024),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
    ];
    if part.m4 {
        regions.push(periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(SRAM))]),
        ));
    }
    regions.extend(ahb2_peripherals(hse, hsi, idcode, &part));
    if part.m4 {
        regions.push(periph(
            "peripheral_bitband",
            BITBAND_PERIPH,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
        ));
        regions.push(periph(
            "dwt",
            0xE000_1000,
            0x1000,
            "rw",
            "dwt",
            BTreeMap::new(),
        ));
    }
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, chip_name)?;
    if options.flash_alias {
        let occupied: Vec<(u32, u32)> = regions
            .iter()
            .map(|region| (region.base, region.size))
            .collect();
        if let Some((base, size)) =
            jig_core::boot_flash_alias(FLASH, flash_kb.saturating_mul(1024), &occupied)
        {
            regions.insert(0, flash_alias_region_ro_discard(base, size));
        }
    }
    attach_boot_remap(&mut regions, 0x4001_0000, 0x3, &[(0, "flash"), (1, "system_memory"), (3, "sram")]);
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: part.cpu.to_string(),
        flash_base: FLASH,
        regions,
        seeds: Vec::new(),
    }))
}

fn expand_f0(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    expand_ahb2_common(
        chip_name,
        options,
        root,
        Ahb2Part {
            flash_kb: 256,
            sram_kb: 32,
            cpu: "cortex-m0",
            idcode: 0x1000_6440,
            hsi: 8_000_000,
            rcc_kind: "stm32f1_rcc",
            rcc_base: 0x4002_1000,
            flash_if: 0x4002_2000,
            m4: false,
            wl: false,
            wb: false,
        },
    )
}

fn expand_f3(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    expand_ahb2_common(
        chip_name,
        options,
        root,
        Ahb2Part {
            flash_kb: 256,
            sram_kb: 64,
            cpu: "cortex-m4f",
            idcode: 0x1003_6422,
            hsi: 8_000_000,
            rcc_kind: "stm32f1_rcc",
            rcc_base: 0x4002_1000,
            flash_if: 0x4002_2000,
            m4: true,
            wl: false,
            wb: false,
        },
    )
}

fn expand_wbwl(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
    wl: bool,
) -> Result<Option<ChipBuilt>, String> {
    let (flash_kb, sram_kb, idcode) = if wl {
        (256, 64, 0x1000_6497)
    } else {
        (1024, 256, 0x1000_6495)
    };
    expand_ahb2_common(
        chip_name,
        options,
        root,
        Ahb2Part {
            flash_kb,
            sram_kb,
            cpu: "cortex-m4f",
            idcode,
            hsi: 16_000_000,
            rcc_kind: "stm32wb_rcc",
            rcc_base: 0x5800_0000,
            flash_if: 0x5800_4000,
            m4: true,
            wl,
            wb: !wl,
        },
    )
}

fn ahb2_peripherals(hse: u32, hsi: u32, idcode: u32, part: &Ahb2Part) -> Vec<Region> {
    let m4 = part.m4;
    let wl = part.wl;
    let wb = part.wb;
    let rcc_base = part.rcc_base;
    let rcc_kind = part.rcc_kind;
    let flash_if = part.flash_if;
    let mut regions = Vec::new();
    let tims = [
        (
            "tim2",
            0x4000_0000u32,
            28i64,
            if m4 { 32i64 } else { 16 },
            false,
        ),
        ("tim3", 0x4000_0400, 29, 16, false),
        ("tim1", 0x4001_2C00, 25, 16, true),
    ];
    for (name, base, irq, bits, apb2) in tims {
        let mut config = BTreeMap::new();
        config.insert("irq".into(), Value::from(irq));
        config.insert("bits".into(), Value::from(bits));
        config.insert("apb2".into(), Value::from(apb2));
        regions.push(periph(name, base, 0x400, "rw", "stm32_tim", config));
    }
    let (usart1_irq, usart2_irq, lpuart_irq) = if wl {
        (36, 37, 38)
    } else if wb {
        (36, 38, 37)
    } else {
        (37, 38, 70)
    };
    regions.push(slot("spi2", 0x4000_3800, "stm32_spi"));
    regions.push(usart_l4("usart2", 0x4000_4400, usart2_irq));
    if !wl {
        let (irq, packed, base) = if wb {
            (20, true, 0x4000_6800)
        } else if m4 {
            (20, false, 0x4000_5C00)
        } else {
            (31, true, 0x4000_5C00)
        };
        regions.extend(usb_fs_windows(irq, packed, base));
    }
    // System configuration controller. Its first register selects what the
    // boot alias at address 0 maps to.
    regions.push(slot("syscfg", 0x4001_0000, "stm32_syscfg"));
    regions.push(slot("spi1", 0x4001_3000, "stm32_spi"));
    regions.push(usart_l4("usart1", 0x4001_3800, usart1_irq));
    if rcc_base == 0x5800_0000 {
        regions.push(usart_l4("lpuart1", 0x4000_8000, lpuart_irq));
        regions.push(slot("pwr", 0x5800_0400, "stm32_mmio"));
        regions.push(slot("exti", 0x5800_0800, "stm32_exti"));
        regions.push(slot("hsem", 0x5800_1400, "stm32_hsem"));
        if wb {
            regions.push(slot("rng", 0x5800_1000, "stm32_rng"));
        }
    }
    if m4 && rcc_base == 0x4002_1000 {
        regions.push(dma("dma1", 0x4002_0000, 7, 11));
    }
    for (index, port) in ["a", "b", "c"].iter().enumerate() {
        regions.push(periph(
            &format!("gpio{port}"),
            0x4800_0000 + index as u32 * 0x400,
            0x400,
            "rw",
            "stm32_gpio",
            BTreeMap::new(),
        ));
    }
    let mut rcc = BTreeMap::new();
    rcc.insert("hse_hz".into(), Value::from(hse));
    rcc.insert("hsi_hz".into(), Value::from(hsi));
    regions.push(periph("rcc", rcc_base, 0x400, "rw", rcc_kind, rcc));
    regions.push(slot("flash_if", flash_if, "stm32_flash"));
    let mut dbg = BTreeMap::new();
    dbg.insert("idcode".into(), Value::from(idcode));
    regions.push(periph(
        "dbgmcu",
        0xE004_2000,
        0x400,
        "rw",
        "stm32_dbgmcu",
        dbg,
    ));
    regions
}

fn expand_sam3x(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(512);
    let sram_kb = options.sram_kb.unwrap_or(96);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let mut regions = vec![
        flash_region(0x0008_0000, flash_kb * 1024),
        plain("sram", SAM3X_SRAM, sram_kb * 1024, "rw"),
        slot_sized("pmc", 0x400E_0600, 0x200, "sam_pmc"),
        uart_ie_sized("uart", 0x400E_0800, 0x200, 8),
        uart_ie("usart0", 0x4009_8000, 17),
        uart_ie("usart1", 0x4009_C000, 18),
        uart_ie("usart2", 0x400A_0000, 19),
        uart_ie("usart3", 0x400A_4000, 20),
        slot_sized("pioa", 0x400E_0E00, 0x200, "stm32_mmio"),
        slot_sized("piob", 0x400E_1000, 0x200, "stm32_mmio"),
        slot_sized("pioc", 0x400E_1200, 0x200, "stm32_mmio"),
        slot_sized("piod", 0x400E_1400, 0x200, "stm32_mmio"),
        slot_sized("wdt", 0x400E_1A50, 0x10, "stm32_mmio"),
        periph(
            "dwt",
            0xE000_1000,
            0x1000,
            "rw",
            "dwt",
            BTreeMap::new(),
        ),
        periph(
            "systick",
            0xE000_E010,
            0x10,
            "rw",
            "systick",
            BTreeMap::new(),
        ),
    ];
    apply_pins(&mut regions, root, chip_name)?;
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m3".to_string(),
        flash_base: 0x0008_0000,
        regions,
        seeds: Vec::new(),
    }))
}

fn expand_samd(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(256);
    let sram_kb = options.sram_kb.unwrap_or(32);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let mut regions = vec![
        flash_region(0x0000_0000, flash_kb * 1024),
        plain("sram", SRAM, sram_kb * 1024, "rw"),
        slot("pm", 0x4000_0400, "stm32_mmio"),
        slot("sysctrl", 0x4000_0800, "sam_sysctrl"),
        slot("gclk", 0x4000_0C00, "sam_gclk"),
        slot("wdt", 0x4000_1000, "stm32_mmio"),
        slot("eic", 0x4000_1800, "stm32_mmio"),
        slot("port", 0x4100_4400, "stm32_mmio"),
        sercom_usart("sercom0", 0x4200_0800, 9),
        sercom_usart("sercom1", 0x4200_0C00, 10),
        sercom_usart("sercom2", 0x4200_1000, 11),
        sercom_usart("sercom3", 0x4200_1400, 12),
        sercom_usart("sercom4", 0x4200_1800, 13),
        sercom_usart("sercom5", 0x4200_1C00, 14),
        periph(
            "dwt",
            0xE000_1000,
            0x1000,
            "rw",
            "dwt",
            BTreeMap::new(),
        ),
        periph(
            "systick",
            0xE000_E010,
            0x10,
            "rw",
            "systick",
            BTreeMap::new(),
        ),
    ];
    apply_pins(&mut regions, root, chip_name)?;
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m0".to_string(),
        flash_base: 0x0000_0000,
        regions,
        seeds: Vec::new(),
    }))
}

fn expand_k64(
    chip_name: &str,
    options: &ChipOptions,
    root: &BTreeMap<String, Value>,
) -> Result<Option<ChipBuilt>, String> {
    let flash_kb = options.flash_kb.unwrap_or(1024);
    let sram_kb = options.sram_kb.unwrap_or(256);
    if flash_kb == 0 || sram_kb == 0 {
        return Err(format!("{chip_name} memory sizes must be positive"));
    }
    let sdid = options.idcode.unwrap_or(0x1648_0104);
    let uid = options.uid.clone().unwrap_or_else(default_uid);
    let pfsize = jig_core::k64_pfsize(flash_kb);
    let fcfg1 = (pfsize << 24) | (0xF << 16) | (0xF << 8);
    let blocks = (flash_kb / 8).saturating_sub(1).min(0x7F);
    let fcfg2 = (blocks << 24) | (1 << 23);
    let sopt1 = jig_core::k64_ramsize(sram_kb) << 12;
    let mut regions = vec![
        flash_region(0x0000_0000, flash_kb * 1024),
        plain("sram", 0x1FFF_0000, sram_kb * 1024, "rw"),
        periph(
            "sram_bitband",
            BITBAND_SRAM,
            0x0200_0000,
            "rw",
            "bitband",
            BTreeMap::from([("target".into(), Value::from(0x2000_0000u32))]),
        ),
    ];
    regions.extend(k64_peripherals(sdid, fcfg1, fcfg2, sopt1, &uid));
    regions.push(periph(
        "peripheral_bitband",
        BITBAND_PERIPH,
        0x0200_0000,
        "rw",
        "bitband",
        BTreeMap::from([("target".into(), Value::from(0x4000_0000u32))]),
    ));
    regions.push(periph("dwt", 0xE000_1000, 0x1000, "rw", "dwt", BTreeMap::new()));
    regions.push(periph(
        "systick",
        0xE000_E010,
        0x10,
        "rw",
        "systick",
        BTreeMap::new(),
    ));
    apply_pins(&mut regions, root, chip_name)?;
    Ok(Some(ChipBuilt {
        name: chip_name.to_string(),
        cpu: "cortex-m4f".to_string(),
        flash_base: 0,
        regions,
        seeds: Vec::new(),
    }))
}

fn k64_peripherals(sdid: u32, fcfg1: u32, fcfg2: u32, sopt1: u32, uid: &[u8]) -> Vec<Region> {
    let mut regions = Vec::new();
    let mut sim = BTreeMap::new();
    sim.insert("idcode".into(), Value::from(sdid));
    sim.insert("fcfg1".into(), Value::from(fcfg1));
    sim.insert("fcfg2".into(), Value::from(fcfg2));
    sim.insert("sopt1".into(), Value::from(sopt1));
    for (index, word) in uid_words(uid).into_iter().enumerate() {
        sim.insert(format!("uid{index}"), Value::from(word));
    }
    regions.push(periph("sim", 0x4004_7000, 0x2000, "rw", "kinetis_sim", sim));
    for (index, port) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        regions.push(periph(
            &format!("port{port}"),
            0x4004_9000 + index as u32 * 0x1000,
            0x1000,            "rw",
            "kinetis_port",
            BTreeMap::new(),
        ));
    }
    regions.push(slot_sized("wdog", 0x4005_2000, 0x1000, "kinetis_wdog"));
    regions.push(slot_sized("mcg", 0x4006_4000, 0x1000, "kinetis_mcg"));
    regions.push(slot_sized("osc", 0x4006_5000, 0x1000, "kinetis_osc"));
    let uarts = [
        ("uart0", 0x4006_A000u32, 31i64),
        ("uart1", 0x4006_B000, 33),
        ("uart2", 0x4006_C000, 35),
        ("uart3", 0x4006_D000, 37),
        ("uart4", 0x400E_A000, 66),
        ("uart5", 0x400E_B000, 68),
    ];
    for (name, base, irq) in uarts {
        regions.push(k64_uart(name, base, irq));
    }
    for (index, port) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        regions.push(periph(
            &format!("gpio{port}"),
            0x400F_F000 + index as u32 * 0x40,
            0x40,
            "rw",
            "kinetis_gpio",
            BTreeMap::new(),
        ));
    }
    regions
}

fn uid_words(uid: &[u8]) -> [u32; 4] {
    let mut words = [0u32; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let start = index * 4;
        let mut bytes = [0u8; 4];
        for (slot, dest) in bytes.iter_mut().enumerate() {
            if let Some(byte) = uid.get(start + slot) {
                *dest = *byte;
            }
        }
        *word = u32::from_le_bytes(bytes);
    }
    words
}

fn k64_uart(name: &str, base: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("data_offset".into(), Value::from(0x07));
    config.insert("status_offset".into(), Value::from(0x04));
    config.insert("tx_empty_mask".into(), Value::from(0x80));
    config.insert("tx_complete_mask".into(), Value::from(0x40));
    config.insert("rx_ready_mask".into(), Value::from(0x20));
    config.insert("rx_irq".into(), Value::from(irq));
    // BDH, BDL, C1, C2 share the word at 0. C2 is the top byte, so the
    // enable masks sit in bits 31:24.
    config.insert("cr1_offset".into(), Value::from(0));
    config.insert("txeie_mask".into(), Value::from(0x8000_0000u32));
    config.insert("tcie_mask".into(), Value::from(0x4000_0000u32));
    config.insert("rx_on_mask".into(), Value::from(0x0400_0000u32));
    config.insert("rx_ie_mask".into(), Value::from(0x2000_0000u32));
    config.insert("rx_gate".into(), Value::from(true));
    config.insert("rx_level".into(), Value::from(true));
    config.insert(
        "control_offsets".into(),
        Value::Sequence(vec![
            Value::from(0x00),
            Value::from(0x04),
            Value::from(0x08),
            Value::from(0x0C),
            Value::from(0x10),
            Value::from(0x14),
        ]),
    );
    periph(name, base, 0x1000, "rw", "uart", config)
}

fn slot_sized(name: &str, base: u32, size: u32, peripheral: &str) -> Region {
    periph(name, base, size, "rw", peripheral, BTreeMap::new())
}

fn f4_peripherals(hse: u32, hsi: u32, idcode: u32, has_eth: bool, has_otg_hs: bool) -> Vec<Region> {
    let mut regions = Vec::new();
    let tims = [
        ("tim2", 0x4000_0000u32, 28i64, 32i64, false),
        ("tim3", 0x4000_0400, 29, 16, false),
        ("tim4", 0x4000_0800, 30, 16, false),
        ("tim5", 0x4000_0C00, 50, 32, false),
        ("tim6", 0x4000_1000, 54, 16, false),
        ("tim7", 0x4000_1400, 55, 16, false),
        ("tim12", 0x4000_1800, 43, 16, false),
        ("tim13", 0x4000_1C00, 44, 16, false),
        ("tim14", 0x4000_2000, 45, 16, false),
        ("tim1", 0x4001_0000, 25, 16, true),
        ("tim8", 0x4001_0400, 44, 16, true),
        ("tim9", 0x4001_4000, 24, 16, true),
        ("tim10", 0x4001_4400, 25, 16, true),
        ("tim11", 0x4001_4800, 26, 16, true),
    ];
    for (name, base, irq, bits, apb2) in tims {
        let mut config = BTreeMap::new();
        config.insert("irq".into(), Value::from(irq));
        config.insert("bits".into(), Value::from(bits));
        config.insert("apb2".into(), Value::from(apb2));
        regions.push(periph(name, base, 0x400, "rw", "stm32_tim", config));
    }
    regions.push(slot("rtc", 0x4000_2800, "stm32_rtc"));
    regions.push(slot("wwdg", 0x4000_2C00, "stm32_wwdg"));
    regions.push(slot("iwdg", 0x4000_3000, "stm32_iwdg"));
    regions.push(slot("spi2", 0x4000_3800, "stm32_spi"));
    regions.push(slot("spi3", 0x4000_3C00, "stm32_spi"));
    regions.push(usart("usart2", 0x4000_4400, 38));
    regions.push(usart("usart3", 0x4000_4800, 39));
    regions.push(usart("uart4", 0x4000_4C00, 52));
    regions.push(usart("uart5", 0x4000_5000, 53));
    regions.push(i2c("i2c1", 0x4000_5400, 31, 32));
    regions.push(i2c("i2c2", 0x4000_5800, 33, 34));
    regions.push(i2c("i2c3", 0x4000_5C00, 72, 73));
    regions.push(slot("can1", 0x4000_6400, "stm32_mmio"));
    regions.push(slot("can2", 0x4000_6800, "stm32_mmio"));
    regions.push(slot("pwr", 0x4000_7000, "stm32_pwr"));
    regions.push(slot("dac", 0x4000_7400, "stm32_mmio"));
    regions.push(usart("uart7", 0x4000_7800, 82));
    regions.push(usart("uart8", 0x4000_7C00, 83));
    regions.push(usart("usart1", 0x4001_1000, 37));
    regions.push(usart("usart6", 0x4001_1400, 71));
    regions.push(slot("adc", 0x4001_2000, "stm32_adc"));
    regions.push(slot("sdio", 0x4001_2C00, "stm32_mmio"));
    regions.push(slot("spi1", 0x4001_3000, "stm32_spi"));
    regions.push(slot("syscfg", 0x4001_3800, "stm32_syscfg"));
    regions.push(slot("exti", 0x4001_3C00, "stm32_exti"));
    for (index, port) in ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
        .iter()
        .enumerate()
    {
        regions.push(periph(
            &format!("gpio{port}"),
            0x4002_0000 + index as u32 * 0x400,
            0x400,
            "rw",
            "stm32_gpio",
            BTreeMap::new(),
        ));
    }
    regions.push(slot("crc", 0x4002_3000, "stm32_crc"));
    let mut rcc = BTreeMap::new();
    rcc.insert("hse_hz".into(), Value::from(hse));
    rcc.insert("hsi_hz".into(), Value::from(hsi));
    regions.push(periph("rcc", 0x4002_3800, 0x400, "rw", "stm32_rcc", rcc));
    regions.push(slot("flash_if", 0x4002_3C00, "stm32_flash"));
    regions.push(plain("bkpsram", 0x4002_4000, 0x1000, "rw"));
    regions.push(slot("dma1", 0x4002_6000, "stm32_dma"));
    regions.push(slot("dma2", 0x4002_6400, "stm32_dma"));
    if has_eth {
        regions.push(periph(
            "eth",
            0x4002_8000,
            0x2000,
            "rw",
            "stm32_mmio",
            BTreeMap::new(),
        ));
    }
    if has_otg_hs {
        let mut otg_hs = BTreeMap::new();
        // RM0090 OTG_HS global interrupt is IRQ 77.
        otg_hs.insert("irq".into(), Value::from(77));
        regions.push(periph(
            "otg_hs",
            0x4004_0000,
            0x4000,
            "rw",
            "stm32_otg",
            otg_hs,
        ));
    }
    let mut otg_fs = BTreeMap::new();
    // RM0090 OTG_FS global interrupt is IRQ 67. The 256 KiB window covers the
    // EP0..EP3 DFIFOs at 0x1000..0x4FFF and the debug FIFO at 0x20000.
    otg_fs.insert("irq".into(), Value::from(67));
    regions.push(periph(
        "otg_fs",
        0x5000_0000,
        0x4_0000,
        "rw",
        "stm32_otg",
        otg_fs,
    ));
    regions.push(slot("dcmi", 0x5005_0000, "stm32_mmio"));
    regions.push(slot("rng", 0x5006_0800, "stm32_rng"));
    regions.push(periph(
        "fsmc",
        0xA000_0000,
        0x1000,
        "rw",
        "stm32_mmio",
        BTreeMap::new(),
    ));
    let mut dbg = BTreeMap::new();
    dbg.insert("idcode".into(), Value::from(idcode));
    regions.push(periph(
        "dbgmcu",
        0xE004_2000,
        0x400,
        "rw",
        "stm32_dbgmcu",
        dbg,
    ));
    regions
}

fn apply_pins(
    regions: &mut [Region],
    root: &BTreeMap<String, Value>,
    chip_name: &str,
) -> Result<(), String> {
    let Some(value) = root.get("pins") else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let items = value
        .as_sequence()
        .ok_or_else(|| "pins must be a list".to_string())?;
    for (index, item) in items.iter().enumerate() {
        let raw = mapping(item, &format!("pins[{index}]"))?;
        check_keys(
            &raw,
            &["name", "port", "pin", "level"],
            &format!("pins[{index}]"),
        )?;
        let port = req_str(&raw, "port", &format!("pins[{index}].port"))?;
        let port = port.trim().to_ascii_lowercase();
        if port.len() != 1 || !port.chars().all(|ch| ('a'..='i').contains(&ch)) {
            return Err(format!(
                "pins[{index}].port must be a GPIO port letter A..I"
            ));
        }
        let pin = parse_i64(
            raw.get("pin")
                .ok_or_else(|| format!("pins[{index}].pin must be an integer"))?,
            &format!("pins[{index}].pin"),
        )?;
        let max_pin = if region_is_k64_gpio(regions, &port) { 31 } else { 15 };
        if !(0..=max_pin).contains(&pin) {
            return Err(format!("pins[{index}].pin must be 0..{max_pin}"));
        }
        if let Some(name) = raw.get("name") {
            if !name.is_null() && !name.is_string() {
                return Err(format!("pins[{index}].name must be a string"));
            }
        }
        let level = match raw.get("level") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(flag)) => Some(u32::from(*flag)),
            Some(item) => {
                let number = parse_i64(item, &format!("pins[{index}].level"))?;
                if number != 0 && number != 1 {
                    return Err(format!("pins[{index}].level must be 0 or 1"));
                }
                Some(number as u32)
            }
        };
        let gpio_name = format!("gpio{port}");
        let Some(region) = regions.iter_mut().find(|region| region.name == gpio_name) else {
            return Err(format!(
                "pin {} names GPIO port {}, which {chip_name} has no window for",
                raw.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                port.to_ascii_uppercase()
            ));
        };
        if let Some(level) = level {
            let set = num_config(&region.config, "level_set").unwrap_or(0) | (1 << pin);
            let mut bits = num_config(&region.config, "level_bits").unwrap_or(0);
            if level != 0 {
                bits |= 1 << pin;
            } else {
                bits &= !(1 << pin);
            }
            region.config.insert("level_set".into(), Value::from(set));
            region.config.insert("level_bits".into(), Value::from(bits));
        }
    }
    Ok(())
}

fn num_config(map: &BTreeMap<String, Value>, key: &str) -> Option<u32> {
    match map.get(key)? {
        Value::Number(n) => n
            .as_u64()
            .map(|v| v as u32)
            .or_else(|| n.as_i64().map(|v| v as u32)),
        _ => None,
    }
}

fn f1_peripherals(hse: u32, hsi: u32, idcode: u32, dma2: bool) -> Vec<Region> {
    let mut regions = Vec::new();
    let tims = [
        ("tim2", 0x4000_0000u32, 28i64, false),
        ("tim3", 0x4000_0400, 29, false),
        ("tim4", 0x4000_0800, 30, false),
        ("tim5", 0x4000_0C00, 50, false),
        ("tim6", 0x4000_1000, 54, false),
        ("tim7", 0x4000_1400, 55, false),
        ("tim1", 0x4001_2C00, 25, true),
        ("tim8", 0x4001_3400, 44, true),
    ];
    for (name, base, irq, apb2) in tims {
        let mut config = BTreeMap::new();
        config.insert("irq".into(), Value::from(irq));
        config.insert("bits".into(), Value::from(16));
        config.insert("apb2".into(), Value::from(apb2));
        regions.push(periph(name, base, 0x400, "rw", "stm32_tim", config));
    }
    regions.push(slot("rtc", 0x4000_2800, "stm32_mmio"));
    regions.push(slot("wwdg", 0x4000_2C00, "stm32_wwdg"));
    regions.push(slot("iwdg", 0x4000_3000, "stm32_iwdg"));
    regions.push(slot("spi2", 0x4000_3800, "stm32_spi"));
    regions.push(slot("spi3", 0x4000_3C00, "stm32_spi"));
    regions.push(usart("usart2", 0x4000_4400, 38));
    regions.push(usart("usart3", 0x4000_4800, 39));
    regions.push(usart("uart4", 0x4000_4C00, 52));
    regions.push(usart("uart5", 0x4000_5000, 53));
    regions.push(i2c("i2c1", 0x4000_5400, 31, 32));
    regions.push(i2c("i2c2", 0x4000_5800, 33, 34));
    regions.extend(usb_fs_windows(20, false, 0x4000_5C00));
    regions.push(slot("can1", 0x4000_6400, "stm32_mmio"));
    regions.push(slot("bkp", 0x4000_6C00, "stm32_mmio"));
    regions.push(slot("pwr", 0x4000_7000, "stm32_mmio"));
    regions.push(slot("dac", 0x4000_7400, "stm32_mmio"));
    regions.push(slot("afio", 0x4001_0000, "stm32_mmio"));
    regions.push(slot("exti", 0x4001_0400, "stm32_exti"));
    for (index, port) in ["a", "b", "c", "d", "e", "f", "g"].iter().enumerate() {
        regions.push(periph(
            &format!("gpio{port}"),
            0x4001_0800 + index as u32 * 0x400,
            0x400,
            "rw",
            "stm32f1_gpio",
            BTreeMap::new(),
        ));
    }
    regions.push(adc("adc1", 0x4001_2400, 18));
    regions.push(adc("adc2", 0x4001_2800, 18));
    regions.push(slot("spi1", 0x4001_3000, "stm32_spi"));
    regions.push(usart("usart1", 0x4001_3800, 37));
    regions.push(adc("adc3", 0x4001_3C00, 47));
    regions.push(slot("sdio", 0x4001_8000, "stm32_mmio"));
    regions.push(dma("dma1", 0x4002_0000, 7, 11));
    if dma2 {
        regions.push(dma("dma2", 0x4002_0400, 5, 56));
    }
    let mut rcc = BTreeMap::new();
    rcc.insert("hse_hz".into(), Value::from(hse));
    rcc.insert("hsi_hz".into(), Value::from(hsi));
    regions.push(periph("rcc", 0x4002_1000, 0x400, "rw", "stm32f1_rcc", rcc));
    regions.push(slot("flash_if", 0x4002_2000, "stm32_flash"));
    regions.push(slot("crc", 0x4002_3000, "stm32_crc"));
    regions.push(periph(
        "fsmc",
        0xA000_0000,
        0x1000,
        "rw",
        "stm32_mmio",
        BTreeMap::new(),
    ));
    let mut dbg = BTreeMap::new();
    dbg.insert("idcode".into(), Value::from(idcode));
    regions.push(periph(
        "dbgmcu",
        0xE004_2000,
        0x400,
        "rw",
        "stm32_dbgmcu",
        dbg,
    ));
    regions
}

fn l1_peripherals(hse: u32, hsi: u32, idcode: u32) -> Vec<Region> {
    let mut regions = Vec::new();
    let tims = [
        ("tim2", 0x4000_0000u32, 28i64, 16i64, false),
        ("tim3", 0x4000_0400, 29, 16, false),
        ("tim4", 0x4000_0800, 30, 16, false),
        ("tim5", 0x4000_0C00, 50, 32, false),
        ("tim6", 0x4000_1000, 54, 16, false),
        ("tim7", 0x4000_1400, 55, 16, false),
        ("tim9", 0x4001_0800, 25, 16, true),
        ("tim10", 0x4001_0C00, 26, 16, true),
        ("tim11", 0x4001_1000, 27, 16, true),
        ("tim1", 0x4001_2C00, 25, 16, true),
    ];
    for (name, base, irq, bits, apb2) in tims {
        let mut config = BTreeMap::new();
        config.insert("irq".into(), Value::from(irq));
        config.insert("bits".into(), Value::from(bits));
        config.insert("apb2".into(), Value::from(apb2));
        regions.push(periph(name, base, 0x400, "rw", "stm32_tim", config));
    }
    regions.push(slot("rtc", 0x4000_2800, "stm32_rtc"));
    regions.push(slot("wwdg", 0x4000_2C00, "stm32_wwdg"));
    regions.push(slot("iwdg", 0x4000_3000, "stm32_iwdg"));
    regions.push(slot("spi2", 0x4000_3800, "stm32_spi"));
    regions.push(slot("spi3", 0x4000_3C00, "stm32_spi"));
    regions.push(usart("usart2", 0x4000_4400, 38));
    regions.push(usart("usart3", 0x4000_4800, 39));
    regions.push(usart("uart4", 0x4000_4C00, 52));
    regions.push(usart("uart5", 0x4000_5000, 53));
    regions.push(i2c("i2c1", 0x4000_5400, 31, 32));
    regions.push(i2c("i2c2", 0x4000_5800, 33, 34));
    regions.push(slot("usb", 0x4000_5C00, "stm32_mmio"));
    regions.push(slot("pwr", 0x4000_7000, "stm32_mmio"));
    regions.push(slot("dac", 0x4000_7400, "stm32_mmio"));
    regions.push(slot("syscfg", 0x4001_0000, "stm32_mmio"));
    regions.push(slot("exti", 0x4001_0400, "stm32_exti"));
    regions.push(slot("spi1", 0x4001_3000, "stm32_spi"));
    regions.push(usart("usart1", 0x4001_3800, 37));
    for (index, port) in ["a", "b", "c", "d", "e", "f", "g", "h"].iter().enumerate() {
        regions.push(periph(
            &format!("gpio{port}"),
            0x4002_0000 + index as u32 * 0x400,
            0x400,
            "rw",
            "stm32_gpio",
            BTreeMap::new(),
        ));
    }
    regions.push(slot("crc", 0x4002_3000, "stm32_crc"));
    let mut rcc = BTreeMap::new();
    rcc.insert("hse_hz".into(), Value::from(hse));
    rcc.insert("hsi_hz".into(), Value::from(hsi));
    regions.push(periph("rcc", 0x4002_3800, 0x400, "rw", "stm32l1_rcc", rcc));
    regions.push(slot("flash_if", 0x4002_3C00, "stm32_flash"));
    regions.push(dma("dma1", 0x4002_6000, 7, 11));
    regions.push(dma("dma2", 0x4002_6400, 5, 56));
    let mut dbg = BTreeMap::new();
    dbg.insert("idcode".into(), Value::from(idcode));
    regions.push(periph(
        "dbgmcu",
        0xE004_2000,
        0x400,
        "rw",
        "stm32_dbgmcu",
        dbg,
    ));
    regions
}

fn l4_peripherals(hse: u32, hsi: u32, idcode: u32) -> Vec<Region> {
    let mut regions = vec![
        slot("rtc", 0x4000_2800, "stm32_rtc"),
        slot("wwdg", 0x4000_2C00, "stm32_wwdg"),
        slot("iwdg", 0x4000_3000, "stm32_iwdg"),
        slot("spi2", 0x4000_3800, "stm32_spi"),
        usart_l4("usart2", 0x4000_4400, 38),
        usart_l4("usart3", 0x4000_4800, 39),
        usart_l4("uart4", 0x4000_4C00, 52),
        usart_l4("uart5", 0x4000_5000, 53),
        slot("pwr", 0x4000_7000, "stm32_pwr"),
        usart_l4("lpuart1", 0x4000_8000, 70),
        slot("syscfg", 0x4001_0000, "stm32_syscfg"),
        slot("exti", 0x4001_0400, "stm32_exti"),
        slot("spi1", 0x4001_3000, "stm32_spi"),
        usart_l4("usart1", 0x4001_3800, 37),
    ];
    regions.extend(usb_fs_windows(67, true, 0x4000_6800));
    for (index, port) in ["a", "b", "c", "d", "e", "f", "g", "h"].iter().enumerate() {
        regions.push(periph(
            &format!("gpio{port}"),
            0x4800_0000 + index as u32 * 0x400,
            0x400,
            "rw",
            "stm32_gpio",
            BTreeMap::new(),
        ));
    }
    let mut rcc = BTreeMap::new();
    rcc.insert("hse_hz".into(), Value::from(hse));
    rcc.insert("hsi_hz".into(), Value::from(hsi));
    regions.push(periph("rcc", 0x4002_1000, 0x400, "rw", "stm32l4_rcc", rcc));
    regions.push(slot("flash_if", 0x4002_2000, "stm32_flash"));
    regions.push(slot("crc", 0x4002_3000, "stm32_crc"));
    regions.push(slot("rng", 0x5006_0800, "stm32_rng"));
    let mut dbg = BTreeMap::new();
    dbg.insert("idcode".into(), Value::from(idcode));
    regions.push(periph(
        "dbgmcu",
        0xE004_2000,
        0x400,
        "rw",
        "stm32_dbgmcu",
        dbg,
    ));
    regions
}

/// UART with a readable interrupt mask and write-one set/clear enable registers.
fn uart_ie(name: &str, base: u32, irq: i64) -> Region {
    uart_ie_sized(name, base, 0x4000, irq)
}

fn uart_ie_sized(name: &str, base: u32, size: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("data_offset".into(), Value::from(0x1C));
    config.insert("status_offset".into(), Value::from(0x14));
    config.insert("tx_empty_mask".into(), Value::from(0x02));
    config.insert("tx_complete_mask".into(), Value::from(0x200));
    config.insert("rx_ready_mask".into(), Value::from(0x01));
    config.insert("rx_irq".into(), Value::from(irq));
    config.insert("cr1_offset".into(), Value::from(0x10));
    config.insert("ie_set_offset".into(), Value::from(0x08));
    config.insert("ie_clear_offset".into(), Value::from(0x0C));
    config.insert("txeie_mask".into(), Value::from(0x02));
    config.insert("tcie_mask".into(), Value::from(0x200));
    config.insert("rx_ie_mask".into(), Value::from(0x01));
    config.insert("rx_gate".into(), Value::from(true));
    config.insert("rx_level".into(), Value::from(true));
    config.insert(
        "control_offsets".into(),
        Value::Sequence(vec![
            Value::from(0x00),
            Value::from(0x04),
            Value::from(0x10),
            Value::from(0x20),
        ]),
    );
    periph(name, base, size, "rw", "uart", config)
}

fn sercom_usart(name: &str, base: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("data_offset".into(), Value::from(0x28));
    config.insert("status_offset".into(), Value::from(0x18));
    config.insert("tx_empty_mask".into(), Value::from(0x01));
    config.insert("tx_complete_mask".into(), Value::from(0x02));
    config.insert("rx_ready_mask".into(), Value::from(0x04));
    config.insert("rx_irq".into(), Value::from(irq));
    config.insert("cr1_offset".into(), Value::from(0x14));
    config.insert("txeie_mask".into(), Value::from(0x01));
    config.insert("tcie_mask".into(), Value::from(0x02));
    config.insert("rx_ie_mask".into(), Value::from(0x04));
    config.insert("rx_gate".into(), Value::from(true));
    config.insert("rx_level".into(), Value::from(true));
    config.insert("sercom".into(), Value::from(true));
    config.insert(
        "control_offsets".into(),
        Value::Sequence(vec![
            Value::from(0x00),
            Value::from(0x04),
            Value::from(0x0C),
            Value::from(0x14),
        ]),
    );
    periph(name, base, 0x400, "rw", "uart", config)
}

fn usart_l4(name: &str, base: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("data_offset".into(), Value::from(0x28));
    config.insert("rx_data_offset".into(), Value::from(0x24));
    config.insert("status_offset".into(), Value::from(0x1C));
    config.insert("tx_empty_mask".into(), Value::from(0x80));
    config.insert("tx_complete_mask".into(), Value::from(0x40));
    config.insert("rx_ready_mask".into(), Value::from(0x20));
    config.insert("rx_irq".into(), Value::from(irq));
    config.insert("cr1_offset".into(), Value::from(0));
    config.insert("txeie_mask".into(), Value::from(0x80));
    config.insert("tcie_mask".into(), Value::from(0x40));
    config.insert("rx_on_mask".into(), Value::from(0x5));
    config.insert("rx_ie_mask".into(), Value::from(0x20));
    config.insert("rx_level".into(), Value::from(true));
    config.insert(
        "control_offsets".into(),
        Value::Sequence(vec![
            Value::from(0x00),
            Value::from(0x04),
            Value::from(0x08),
            Value::from(0x0C),
            Value::from(0x14),
            Value::from(0x20),
        ]),
    );
    periph(name, base, 0x400, "rw", "uart", config)
}

fn usart(name: &str, base: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("data_offset".into(), Value::from(4));
    config.insert("status_offset".into(), Value::from(0));
    config.insert("tx_empty_mask".into(), Value::from(0x80));
    config.insert("tx_complete_mask".into(), Value::from(0x40));
    config.insert("rx_ready_mask".into(), Value::from(0x20));
    config.insert("rx_irq".into(), Value::from(irq));
    config.insert("cr1_offset".into(), Value::from(0x0C));
    config.insert("txeie_mask".into(), Value::from(0x80));
    config.insert("tcie_mask".into(), Value::from(0x40));
    config.insert("rx_level".into(), Value::from(true));
    // BRR, CR2, CR3, GTPR. CR1 is added beside this list, matching `_usart`.
    config.insert(
        "control_offsets".into(),
        Value::Sequence(vec![
            Value::from(0x08),
            Value::from(0x10),
            Value::from(0x14),
            Value::from(0x18),
        ]),
    );
    periph(name, base, 0x400, "rw", "uart", config)
}

fn i2c(name: &str, base: u32, ev: i64, er: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("ev_irq".into(), Value::from(ev));
    config.insert("er_irq".into(), Value::from(er));
    periph(name, base, 0x400, "rw", "stm32_i2c", config)
}

fn adc(name: &str, base: u32, irq: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("irq".into(), Value::from(irq));
    periph(name, base, 0x400, "rw", "stm32f1_adc", config)
}

fn dma(name: &str, base: u32, channels: i64, irq_base: i64) -> Region {
    let mut config = BTreeMap::new();
    config.insert("channels".into(), Value::from(channels));
    config.insert("irq_base".into(), Value::from(irq_base));
    periph(name, base, 0x400, "rw", "stm32f1_dma", config)
}

fn slot(name: &str, base: u32, peripheral: &str) -> Region {
    periph(name, base, 0x400, "rw", peripheral, BTreeMap::new())
}

fn usb_fs_windows(irq: i64, packed: bool, base: u32) -> [Region; 2] {
    let mut usb = BTreeMap::new();
    usb.insert("irq".into(), Value::from(irq));
    usb.insert("pma_stride".into(), Value::from(if packed { 16 } else { 32 }));
    let mut pma = BTreeMap::new();
    pma.insert("pma".into(), Value::from(true));
    [
        periph("usb", base, 0x400, "rw", "stm32_usb_fs", usb),
        periph("usb_pma", base + 0x400, 0x400, "rw", "stm32_usb_fs", pma),
    ]
}

fn plain(name: &str, base: u32, size: u32, perms: &str) -> Region {
    Region {
        name: name.to_string(),
        base,
        size,
        perms: perms.to_string(),
        peripheral: None,
        config: BTreeMap::new(),
        read_default: 0,
        save: perms.contains('w'),
        ro_write: RoWritePolicy::Fault,
    }
}

fn flash_region(base: u32, size: u32) -> Region {
    let mut region = plain("flash", base, size, "rx");
    region.save = true;
    region
}

fn flash_region_ro_discard(base: u32, size: u32) -> Region {
    let mut region = flash_region(base, size);
    region.ro_write = RoWritePolicy::Discard;
    region
}


/// Describe runtime remapping of the boot alias as chip data.
///
/// The descriptor lives on the `flash_alias` region so the memory system can
/// rebind address 0 without chip-specific branches. It is attached only when
/// the chip map actually contains the control peripheral.
fn attach_boot_remap(regions: &mut [Region], control: u32, mask: u32, choices: &[(u32, &str)]) {
    if !regions
        .iter()
        .any(|r| r.peripheral.is_some() && r.base == control)
    {
        return;
    }
    let Some(alias) = regions.iter_mut().find(|r| r.name == "flash_alias") else {
        return;
    };
    let seq = choices
        .iter()
        .map(|(value, region)| {
            Value::Mapping(serde_yaml::Mapping::from_iter([
                (Value::String("value".into()), Value::from(*value)),
                (Value::String("region".into()), Value::from(*region)),
            ]))
        })
        .collect::<Vec<_>>();
    let mut map = serde_yaml::Mapping::new();
    map.insert(Value::String("control".into()), Value::from(control));
    map.insert(Value::String("offset".into()), Value::from(0u32));
    map.insert(Value::String("mask".into()), Value::from(mask));
    map.insert(Value::String("shift".into()), Value::from(0u32));
    map.insert(Value::String("reset".into()), Value::from(0u32));
    map.insert(Value::String("choices".into()), Value::Sequence(seq));
    alias
        .config
        .insert("boot_remap".into(), Value::Mapping(map));
}

fn flash_alias_region(base: u32, size: u32) -> Region {
    let mut region = plain("flash_alias", base, size, "rx");
    region.save = true;
    region
}

fn flash_alias_region_ro_discard(base: u32, size: u32) -> Region {
    let mut region = flash_alias_region(base, size);
    region.ro_write = RoWritePolicy::Discard;
    region
}

fn periph(
    name: &str,
    base: u32,
    size: u32,
    perms: &str,
    peripheral: &str,
    config: BTreeMap<String, Value>,
) -> Region {
    Region {
        name: name.to_string(),
        base,
        size,
        perms: perms.to_string(),
        peripheral: Some(peripheral.to_string()),
        config,
        read_default: 0,
        save: false,
        ro_write: RoWritePolicy::Fault,
    }
}

/// Register firmware SRAM that the chip template does not already snapshot.
/// Writable ELF `PT_LOAD` / HEX spans and the vector-table initial SP are
/// taken from the image. Call this before mapping guest memory so snapshot
/// restore covers the live stack, `.data`, and `.bss`.
pub fn register_firmware_sram(
    config: &mut MachineConfig,
    firmware: &[u8],
    loaded: &crate::firmware::LoadedFirmware,
    vector_base: u32,
) -> Result<(), String> {
    let spans = crate::firmware::firmware_sram_spans(firmware);
    register_sram_spans(config, &spans)?;
    if let Some(sp) = crate::firmware::firmware_initial_sp(loaded, vector_base) {
        let probe = sp.saturating_sub(1);
        if !saved_rw_covers(&config.memory, probe) {
            let window = stack_window_below_sp(sp, &spans, &config.memory);
            register_sram_spans(config, &[window])?;
        }
    }
    Ok(())
}

fn saved_rw_covers(memory: &[Region], addr: u32) -> bool {
    memory.iter().any(|region| {
        region.save
            && region.perms.contains('w')
            && addr >= region.base
            && addr < region.base.saturating_add(region.size)
    })
}

fn stack_window_below_sp(sp: u32, spans: &[(u32, u32)], memory: &[Region]) -> (u32, u32) {
    let slack = crate::firmware::sp_sram_slack();
    let bank_floor = if sp >= SRAM { SRAM } else { CORTEX_M_SRAM_LO };
    let mut lo = sp.saturating_sub(slack).max(bank_floor);
    if let Some(start) = spans
        .iter()
        .map(|(start, _)| *start)
        .filter(|start| *start < sp)
        .min()
    {
        lo = lo.min(start);
    }
    let nearest_end = memory
        .iter()
        .filter(|region| {
            region.save
                && region.perms.contains('w')
                && region.base >= CORTEX_M_SRAM_LO
                && region.base < CORTEX_M_SRAM_HI
        })
        .map(|region| region.base.saturating_add(region.size))
        .filter(|end| *end <= sp)
        .max();
    if let Some(end) = nearest_end {
        if sp.saturating_sub(end) <= 256 * 1024 {
            lo = lo.min(end);
        }
    }
    (lo, sp)
}

/// Append page-aligned `save: true` RW windows for firmware SRAM spans that
/// the current map does not already snapshot. Spans outside Cortex-M SRAM
/// (`0x20000000..0x40000000`) are ignored. Existing `save: true` writable
/// coverage is left unchanged, and a new window is clipped so it cannot
/// overlap any mapped region.
pub fn register_sram_spans(config: &mut MachineConfig, spans: &[(u32, u32)]) -> Result<(), String> {
    let mut pending: Vec<(u32, u32)> = Vec::new();
    for &(start, end) in spans {
        if end <= start {
            continue;
        }
        let clipped_start = start.max(CORTEX_M_SRAM_LO);
        let clipped_end = end.min(CORTEX_M_SRAM_HI);
        if clipped_end <= clipped_start {
            continue;
        }
        pending.extend(uncovered_saved_rw(
            clipped_start,
            clipped_end,
            &config.memory,
        ));
    }
    pending = coalesce_spans(pending);
    let mut added = Vec::new();
    for (start, end) in pending {
        let aligned_start = start & !(SRAM_PAGE - 1);
        let aligned_end = end
            .checked_add(SRAM_PAGE - 1)
            .map(|value| value & !(SRAM_PAGE - 1))
            .unwrap_or(CORTEX_M_SRAM_HI)
            .min(CORTEX_M_SRAM_HI);
        if aligned_end <= aligned_start {
            continue;
        }
        for (clip_start, clip_end) in clip_against_map(aligned_start, aligned_end, &config.memory) {
            if clip_end <= clip_start {
                continue;
            }
            added.push((clip_start, clip_end));
        }
    }
    added = coalesce_spans(added);
    for (index, (base, end)) in added.into_iter().enumerate() {
        let name = unique_sram_name(&config.memory, index);
        config.memory.push(plain(&name, base, end - base, "rw"));
    }
    check_region_overlap(&config.memory)
}

fn saved_rw_spans(memory: &[Region]) -> Vec<(u32, u32)> {
    memory
        .iter()
        .filter(|region| region.save && region.perms.contains('w'))
        .map(|region| (region.base, region.base.saturating_add(region.size)))
        .collect()
}

fn uncovered_saved_rw(start: u32, end: u32, memory: &[Region]) -> Vec<(u32, u32)> {
    subtract_spans(start, end, &saved_rw_spans(memory))
}

fn clip_against_map(start: u32, end: u32, memory: &[Region]) -> Vec<(u32, u32)> {
    let occupied: Vec<(u32, u32)> = memory
        .iter()
        .map(|region| (region.base, region.base.saturating_add(region.size)))
        .collect();
    subtract_spans(start, end, &occupied)
}

fn subtract_spans(start: u32, end: u32, covered: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut remaining = vec![(start, end)];
    for &(cov_start, cov_end) in covered {
        if cov_end <= cov_start {
            continue;
        }
        let mut next = Vec::new();
        for (span_start, span_end) in remaining {
            if cov_end <= span_start || cov_start >= span_end {
                next.push((span_start, span_end));
                continue;
            }
            if span_start < cov_start {
                next.push((span_start, cov_start));
            }
            if cov_end < span_end {
                next.push((cov_end, span_end));
            }
        }
        remaining = next;
        if remaining.is_empty() {
            break;
        }
    }
    remaining
}

fn coalesce_spans(mut spans: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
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

fn unique_sram_name(memory: &[Region], index: usize) -> String {
    let base = if index == 0 {
        "sram_auto".to_string()
    } else {
        format!("sram_auto{index}")
    };
    if memory.iter().all(|region| region.name != base) {
        return base;
    }
    let mut n = index + 1;
    loop {
        let candidate = format!("sram_auto{n}");
        if memory.iter().all(|region| region.name != candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn check_region_overlap(regions: &[Region]) -> Result<(), String> {
    let mut order: Vec<usize> = (0..regions.len()).collect();
    order.sort_by(|&left, &right| {
        regions[left]
            .base
            .cmp(&regions[right].base)
            .then_with(|| regions[left].name.cmp(&regions[right].name))
    });
    for pair in order.windows(2) {
        let prev = &regions[pair[0]];
        let next = &regions[pair[1]];
        let prev_end = prev.base as u64 + prev.size as u64;
        let next_end = next.base as u64 + next.size as u64;
        if prev_end > next.base as u64 {
            return Err(format!(
                "memory regions {} [{:#x}, {:#x}) and {} [{:#x}, {:#x}) overlap",
                prev.name, prev.base, prev_end, next.name, next.base, next_end
            ));
        }
    }
    Ok(())
}

fn parse_memory(value: Option<&Value>) -> Result<Vec<Region>, String> {
    let Some(value) = value else {
        return Err("memory must be a non-empty list of regions".to_string());
    };
    let items = value
        .as_sequence()
        .ok_or_else(|| "memory must be a non-empty list of regions".to_string())?;
    if items.is_empty() {
        return Err("memory must be a non-empty list of regions".to_string());
    }
    let mut regions = Vec::new();
    for (index, item) in items.iter().enumerate() {
        regions.push(parse_region(item, index)?);
    }
    Ok(regions)
}

fn parse_region(item: &Value, index: usize) -> Result<Region, String> {
    let raw = mapping(item, &format!("memory[{index}]"))?;
    let name = raw.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let what = if name.is_empty() {
        format!("memory region {index}")
    } else {
        format!("memory region {name}")
    };
    check_keys(&raw, REGION_KEYS, &what)?;
    if name.is_empty() {
        return Err(format!("memory[{index}].name must be a non-empty string"));
    }
    let base = parse_u32(
        raw.get("base")
            .ok_or_else(|| format!("region {name} base must be an integer"))?,
        &format!("region {name} base"),
    )?;
    let size = parse_i64(
        raw.get("size")
            .ok_or_else(|| format!("region {name} size must be an integer"))?,
        &format!("region {name} size"),
    )?;
    if size <= 0 {
        return Err(format!("region {name} size must be positive"));
    }
    if u64::from(base) + size as u64 > ADDRESS_SPACE {
        return Err(format!(
            "region {name} extends past the 32-bit address space"
        ));
    }
    let perms = opt_str(&raw, "perms").unwrap_or_else(|| "rw".to_string());
    perm_bits(&perms).map_err(|_| format!("region {name} perms must be a subset of rwx"))?;
    let mut peripheral = opt_str(&raw, "peripheral");
    let mmio = bool_key(&raw, "mmio", false, &format!("region {name} mmio"))?;
    if peripheral.is_none() && mmio {
        peripheral = Some("unimplemented".to_string());
    }
    let read_default = match raw.get("read_default") {
        Some(item) if !item.is_null() => parse_u32(item, &format!("region {name} read_default"))?,
        _ => 0,
    };
    let save = match raw.get("save") {
        Some(item) if !item.is_null() => bool_val(item, &format!("region {name} save"))?,
        _ => perms.contains('w') && peripheral.is_none(),
    };
    if save && !perms.contains('w') {
        return Err(format!("region {name} is marked save but is not writable"));
    }
    let ro_write = match opt_str(&raw, "ro_write").as_deref() {
        None | Some("fault") => RoWritePolicy::Fault,
        Some("discard") => RoWritePolicy::Discard,
        Some(other) => {
            return Err(format!(
                "region {name} ro_write must be 'fault' or 'discard' (got '{other}')"
            ));
        }
    };
    let config = match raw.get("config") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(item) => mapping(item, &format!("region {name} config"))?.clone(),
    };
    Ok(Region {
        name: name.to_string(),
        base,
        size: size as u32,
        perms,
        peripheral,
        config,
        read_default,
        save,
        ro_write,
    })
}

fn merge_regions(mut base: Vec<Region>, extra: &Value) -> Result<Vec<Region>, String> {
    let items = extra
        .as_sequence()
        .ok_or_else(|| "memory must be a list of regions".to_string())?;
    for (index, item) in items.iter().enumerate() {
        let region = parse_region(item, index)?;
        if let Some(slot) = base.iter_mut().find(|old| old.name == region.name) {
            *slot = region;
        } else {
            base.push(region);
        }
    }
    Ok(base)
}

fn parse_boot(value: Option<&Value>) -> Result<BootConfig, String> {
    let Some(value) = value else {
        return Ok(BootConfig {
            mode: "vector".into(),
            vector_base: 0,
            vector_base_set: false,
            sp: None,
            entry: None,
        });
    };
    if value.is_null() {
        return Ok(BootConfig {
            mode: "vector".into(),
            vector_base: 0,
            vector_base_set: false,
            sp: None,
            entry: None,
        });
    }
    let raw = mapping(value, "boot")?;
    check_keys(&raw, BOOT_KEYS, "boot")?;
    let mode = opt_str(&raw, "mode").unwrap_or_else(|| "vector".into());
    if mode != "vector" && mode != "entry" {
        return Err("boot.mode must be 'vector' or 'entry'".into());
    }
    let vector_base_set = matches!(raw.get("vector_base"), Some(item) if !item.is_null());
    let vector_base = match raw.get("vector_base") {
        Some(item) if !item.is_null() => parse_u32(item, "boot.vector_base")?,
        _ => 0,
    };
    let sp = optional_u32(&raw, "sp", "boot.sp")?;
    let entry = optional_u32(&raw, "entry", "boot.entry")?;
    if mode == "entry" && (sp.is_none() || entry.is_none()) {
        return Err("boot.mode entry requires boot.sp and boot.entry".into());
    }
    Ok(BootConfig {
        mode,
        vector_base,
        vector_base_set,
        sp,
        entry,
    })
}

fn parse_run(value: Option<&Value>) -> Result<RunConfig, String> {
    let raw = match value {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(item) => {
            let raw = mapping(item, "run")?;
            check_keys(&raw, RUN_KEYS, "run")?;
            raw
        }
    };
    let timeout_ms = int_or(&raw, "timeout_ms", 1000, "run.timeout_ms")?;
    let max_instructions = int_or(&raw, "max_instructions", 1_000_000, "run.max_instructions")?;
    if timeout_ms < 0 || max_instructions < 0 {
        return Err("run limits must be >= 0 (0 means unlimited for that limit)".into());
    }
    let halt_on_bkpt = bool_key(&raw, "halt_on_bkpt", true, "run.halt_on_bkpt")?;
    let halt_on_reset = bool_key(&raw, "halt_on_reset", false, "run.halt_on_reset")?;
    let max_resets = int_or(&raw, "max_resets", 8, "run.max_resets")?;
    if max_resets < 0 {
        return Err("run.max_resets must be >= 0 (0 means no silent-reset cap)".into());
    }
    let halt_addresses = match raw.get("halt_addresses") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(items)) => {
            let mut out = Vec::new();
            for item in items {
                out.push(parse_u32(item, "halt address")?);
            }
            out
        }
        Some(_) => return Err("run.halt_addresses must be a list".into()),
    };
    let trace_limit = int_or(&raw, "trace_limit", 256, "run.trace_limit")?;
    if trace_limit < 0 {
        return Err("run.trace_limit must be >= 0".into());
    }
    let collect_coverage = bool_key(&raw, "collect_coverage", false, "run.collect_coverage")?;
    let execution = opt_str(&raw, "execution").unwrap_or_else(|| "instruction".into());
    if execution != "instruction" && execution != "block" {
        return Err("run.execution must be 'instruction' or 'block'".into());
    }
    let block_rejoin = bool_key(&raw, "block_rejoin", false, "run.block_rejoin")?;
    let irq_policy = bool_key(&raw, "irq_policy", false, "run.irq_policy")?;
    let dma_policy = bool_key(&raw, "dma_policy", false, "run.dma_policy")?;
    let devstate = bool_key(&raw, "devstate", false, "run.devstate")?;
    let regmodel_online = bool_key(&raw, "regmodel_online", true, "run.regmodel_online")?;
    let mmio_trace = path_or_false(raw.get("mmio_trace"), "run.mmio_trace")?;
    let regmodel = path_or_false(raw.get("regmodel"), "run.regmodel")?;
    let svc_nop = match raw.get("svc_nop") {
        None | Some(Value::Null) => BTreeSet::new(),
        Some(Value::Sequence(items)) => {
            let mut set = BTreeSet::new();
            for item in items {
                let imm = parse_i64(item, "run.svc_nop")?;
                if !(0..=255).contains(&imm) {
                    return Err("run.svc_nop immediates must be 0..255".into());
                }
                set.insert(imm as u32);
            }
            set
        }
        Some(_) => return Err("run.svc_nop must be a list".into()),
    };
    Ok(RunConfig {
        timeout_ms,
        max_instructions,
        halt_on_bkpt,
        halt_on_reset,
        max_resets,
        halt_addresses,
        trace_limit,
        collect_coverage,
        execution,
        block_rejoin,
        irq_policy,
        dma_policy,
        devstate,
        mmio_trace,
        regmodel,
        regmodel_online,
        svc_nop,
    })
}

fn parse_unmapped(value: Option<&Value>) -> Result<UnmappedConfig, String> {
    let Some(value) = value else {
        return Ok(UnmappedConfig {
            action: "fault".into(),
            read_default: 0,
            log: true,
        });
    };
    if value.is_null() {
        return Ok(UnmappedConfig {
            action: "fault".into(),
            read_default: 0,
            log: true,
        });
    }
    let raw = mapping(value, "unmapped")?;
    check_keys(&raw, UNMAPPED_KEYS, "unmapped")?;
    let action = opt_str(&raw, "action").unwrap_or_else(|| "fault".into());
    if action != "fault" && action != "log" {
        return Err("unmapped.action must be 'fault' or 'log'".into());
    }
    let read_default = match raw.get("read_default") {
        Some(item) if !item.is_null() => parse_u32(item, "unmapped.read_default")?,
        _ => 0,
    };
    let log = bool_key(&raw, "log", true, "unmapped.log")?;
    Ok(UnmappedConfig {
        action,
        read_default,
        log,
    })
}

fn parse_clock(value: Option<&Value>) -> Result<ClockConfig, String> {
    let Some(value) = value else {
        return Ok(default_clock());
    };
    if value.is_null() {
        return Ok(default_clock());
    }
    let raw = mapping(value, "clock")?;
    check_keys(&raw, CLOCK_KEYS, "clock")?;
    let cycles = int_or(
        &raw,
        "cycles_per_instruction",
        1,
        "clock.cycles_per_instruction",
    )?;
    if cycles < 1 {
        return Err("clock.cycles_per_instruction must be >= 1".into());
    }
    let cpu_hz = int_or(&raw, "cpu_hz", 16_000_000, "clock.cpu_hz")?;
    if cpu_hz < 1 {
        return Err("clock.cpu_hz must be >= 1".into());
    }
    let instructions_per_us = int_or(&raw, "instructions_per_us", 1, "clock.instructions_per_us")?;
    if instructions_per_us < 1 {
        return Err("clock.instructions_per_us must be >= 1".into());
    }
    let virtual_us = bool_key(&raw, "virtual_us", false, "clock.virtual_us")?;
    let hold_in_handler = match raw.get("hold_in_handler") {
        None | Some(Value::Null) => None,
        Some(item) => Some(bool_val(item, "clock.hold_in_handler")?),
    };
    Ok(ClockConfig {
        cycles_per_instruction: cycles as u32,
        virtual_us,
        cpu_hz: cpu_hz as u32,
        instructions_per_us: instructions_per_us as u32,
        hold_in_handler,
    })
}

fn default_clock() -> ClockConfig {
    ClockConfig {
        cycles_per_instruction: 1,
        virtual_us: false,
        cpu_hz: 16_000_000,
        instructions_per_us: 1,
        hold_in_handler: None,
    }
}

fn parse_poll(value: Option<&Value>) -> Result<PollConfig, String> {
    let Some(value) = value else {
        return Ok(PollConfig {
            enabled: true,
            threshold: 8,
        });
    };
    if value.is_null() {
        return Ok(PollConfig {
            enabled: true,
            threshold: 8,
        });
    }
    let raw = mapping(value, "poll")?;
    check_keys(&raw, POLL_KEYS, "poll")?;
    let enabled = bool_key(&raw, "enabled", true, "poll.enabled")?;
    let threshold = int_or(&raw, "threshold", 8, "poll.threshold")?;
    if threshold < 2 {
        return Err("poll.threshold must be >= 2".into());
    }
    Ok(PollConfig {
        enabled,
        threshold: threshold as u32,
    })
}

fn parse_fuzz(value: &Value, run: &RunConfig) -> Result<FuzzConfig, String> {
    let raw = mapping(value, "fuzz")?;
    check_keys(&raw, FUZZ_KEYS, "fuzz")?;
    let mode = req_str(&raw, "mode", "fuzz.mode")?;
    if mode != "buffer"
        && mode != "mmio"
        && mode != "uart"
        && mode != "usb_cdc"
        && mode != "i2c"
        && mode != "spi"
    {
        return Err("fuzz.mode must be 'buffer', 'mmio', 'uart', 'usb_cdc', 'i2c', or 'spi'".into());
    }
    if mode != "buffer" && raw.contains_key("buffer") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.buffer"));
    }
    if mode != "uart" && raw.contains_key("uart") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.uart"));
    }
    if mode != "usb_cdc" && mode != "i2c" && raw.contains_key("peripheral") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.peripheral"));
    }
    if mode != "usb_cdc" && raw.contains_key("usb_cdc") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.usb_cdc"));
    }
    if mode != "i2c" && raw.contains_key("i2c") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.i2c"));
    }
    if mode != "spi" && raw.contains_key("spi") {
        return Err(format!("fuzz.mode {mode} does not use fuzz.spi"));
    }
    let (uart_name, uart_max) = if mode == "uart" {
        let spec = raw
            .get("uart")
            .ok_or_else(|| "fuzz.mode uart requires fuzz.uart".to_string())?;
        let spec = mapping(spec, "fuzz.uart")?;
        check_keys(&spec, UART_FUZZ_KEYS, "fuzz.uart")?;
        let name = match spec.get("name") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
            Some(_) => return Err("fuzz.uart.name must be a peripheral name".into()),
        };
        let max_size = parse_i64(
            spec.get("max_size")
                .ok_or_else(|| "fuzz.uart.max_size must be an integer".to_string())?,
            "fuzz.uart.max_size",
        )?;
        if !(1..=MAX_FUZZ_BUFFER).contains(&max_size) {
            return Err("fuzz.uart.max_size must be between 1 and 16 MiB".into());
        }
        (name, Some(max_size as usize))
    } else {
        (None, None)
    };
    let peripheral = if mode == "usb_cdc" || mode == "i2c" {
        match raw.get("peripheral") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
            Some(_) => {
                return Err(
                    "fuzz.peripheral must name a usb_cdc or i2c device or the peripheral it attaches to"
                        .into(),
                );
            }
        }
    } else {
        None
    };
    let usb_fuzz = if mode == "usb_cdc" {
        parse_usb_cdc_fuzz(raw.get("usb_cdc"))?
    } else {
        UsbCdcFuzz::default()
    };
    let usb_max = usb_fuzz.max_size;
    let usb_newline = usb_fuzz.newline;
    let bus = if mode == "i2c" {
        parse_bus_fuzz(raw.get("i2c"), "fuzz.i2c")?
    } else if mode == "spi" {
        parse_bus_fuzz(raw.get("spi"), "fuzz.spi")?
    } else {
        BusFuzzParts::default()
    };
    let (buffer_address, buffer_max, buffer_length) = if mode == "buffer" {
        let spec = raw
            .get("buffer")
            .ok_or_else(|| "fuzz.mode buffer requires fuzz.buffer".to_string())?;
        let spec = mapping(spec, "fuzz.buffer")?;
        check_keys(&spec, BUFFER_KEYS, "fuzz.buffer")?;
        let address = parse_u32(
            spec.get("address")
                .ok_or_else(|| "fuzz.buffer.address must be an integer".to_string())?,
            "fuzz.buffer.address",
        )?;
        let max_size = parse_i64(
            spec.get("max_size")
                .ok_or_else(|| "fuzz.buffer.max_size must be an integer".to_string())?,
            "fuzz.buffer.max_size",
        )?;
        if !(1..=MAX_FUZZ_BUFFER).contains(&max_size) {
            return Err("fuzz.buffer.max_size must be between 1 and 16 MiB".into());
        }
        let length = optional_u32(&spec, "length_address", "fuzz.buffer.length_address")?;
        (Some(address), Some(max_size as usize), length)
    } else {
        (None, None, None)
    };
    let crash_addresses = match raw.get("crash_addresses") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|item| parse_u32(item, "fuzz.crash_addresses"))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("fuzz.crash_addresses must be a list".into()),
    };
    let checkpoint = parse_checkpoint(raw.get("checkpoint"), &mode)?;
    let exec = parse_exec(raw.get("exec"), &mode)?;
    let hang_on_limit = match raw.get("hang_on_limit") {
        Some(item) if !item.is_null() => bool_val(item, "fuzz.hang_on_limit")?,
        // A command loop runs until the cap. That stop is the end of the
        // case, not a hang, unless the file says otherwise.
        _ => mode != "uart" && mode != "usb_cdc" && mode != "i2c" && mode != "spi",
    };
    let protocol = match raw.get("protocol") {
        None | Some(Value::Null) => "auto".to_string(),
        Some(Value::String(text)) => {
            crate::protocol::parse_protocol(text)?;
            text.clone()
        }
        Some(_) => {
            return Err("fuzz.protocol must be auto, none, fx3u, or modbus-rtu".into());
        }
    };
    let dictionary = match raw.get("dictionary") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(_) => return Err("fuzz.dictionary must be a path".into()),
    };
    let auto_dict = bool_key(&raw, "auto_dict", true, "fuzz.auto_dict")?;
    let timeout_ms = exec.timeout_ms.unwrap_or(run.timeout_ms);
    let max_instructions = exec.max_instructions.unwrap_or(run.max_instructions);
    if timeout_ms == 0 && max_instructions == 0 {
        return Err("fuzz.exec leaves the run with no timeout and no instruction limit".into());
    }
    Ok(FuzzConfig {
        mode,
        uart_name,
        uart_max,
        buffer_address,
        buffer_max,
        buffer_length,
        crash_addresses,
        checkpoint_mode: checkpoint.mode,
        checkpoint_instructions: checkpoint.instructions,
        checkpoint_idle: checkpoint.idle,
        checkpoint_max: checkpoint.max,
        checkpoint_contains: checkpoint.contains,
        exec_max_instructions: exec.max_instructions,
        exec_timeout_ms: exec.timeout_ms,
        exec_idle: exec.idle,
        hang_on_limit,
        protocol,
        peripheral,
        usb_max,
        usb_newline,
        usb_out_ep: usb_fuzz.out_ep,
        usb_mux: usb_fuzz.mux,
        usb_ep0: usb_fuzz.ep0,
        usb_fallback_uart: usb_fuzz.fallback_uart,
        bus_name: bus.name,
        bus_max: bus.max_size,
        bus_fallback: bus.fallback,
        dictionary,
        auto_dict,
    })
}

#[derive(Default)]
struct BusFuzzParts {
    name: Option<String>,
    max_size: Option<usize>,
    fallback: Option<u32>,
}

fn parse_bus_fuzz(value: Option<&Value>, what: &str) -> Result<BusFuzzParts, String> {
    let Some(value) = value else {
        return Ok(BusFuzzParts {
            max_size: Some(4096),
            ..BusFuzzParts::default()
        });
    };
    if value.is_null() {
        return Ok(BusFuzzParts {
            max_size: Some(4096),
            ..BusFuzzParts::default()
        });
    }
    let spec = mapping(value, what)?;
    check_keys(&spec, BUS_FUZZ_KEYS, what)?;
    let name = match spec.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(_) => {
            return Err(format!(
                "{what}.name must name a device or the peripheral it attaches to"
            ));
        }
    };
    let max_size = match spec.get("max_size") {
        None | Some(Value::Null) => 4096,
        Some(item) => {
            let max_size = parse_i64(item, &format!("{what}.max_size"))?;
            if !(1..=MAX_FUZZ_BUFFER).contains(&max_size) {
                return Err(format!("{what}.max_size must be between 1 and 16 MiB"));
            }
            max_size
        }
    };
    let fallback = match spec.get("fallback") {
        None | Some(Value::Null) => None,
        Some(item) => Some(parse_u32(item, &format!("{what}.fallback"))? & 0xFF),
    };
    Ok(BusFuzzParts {
        name,
        max_size: Some(max_size as usize),
        fallback,
    })
}

#[derive(Clone, Copy, Debug)]
struct UsbCdcFuzz {
    max_size: Option<usize>,
    newline: bool,
    out_ep: Option<u8>,
    mux: bool,
    ep0: bool,
    fallback_uart: bool,
}

impl Default for UsbCdcFuzz {
    fn default() -> Self {
        Self {
            max_size: None,
            newline: false,
            out_ep: None,
            mux: false,
            ep0: false,
            fallback_uart: true,
        }
    }
}

fn parse_usb_out_ep(value: Option<&Value>, what: &str) -> Result<Option<u8>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(item) => {
            let ep = parse_i64(item, what)?;
            if !(1..=7).contains(&ep) {
                return Err(format!("{what} must be an endpoint number from 1 to 7"));
            }
            Ok(Some(ep as u8))
        }
    }
}

fn parse_usb_cdc_fuzz(value: Option<&Value>) -> Result<UsbCdcFuzz, String> {
    let Some(value) = value else {
        return Ok(UsbCdcFuzz {
            max_size: Some(4096),
            fallback_uart: true,
            ..UsbCdcFuzz::default()
        });
    };
    if value.is_null() {
        return Ok(UsbCdcFuzz {
            max_size: Some(4096),
            fallback_uart: true,
            ..UsbCdcFuzz::default()
        });
    }
    let spec = mapping(value, "fuzz.usb_cdc")?;
    check_keys(&spec, USB_CDC_FUZZ_KEYS, "fuzz.usb_cdc")?;
    let max_size = match spec.get("max_size") {
        None | Some(Value::Null) => 4096,
        Some(item) => {
            let max_size = parse_i64(item, "fuzz.usb_cdc.max_size")?;
            if !(1..=MAX_FUZZ_BUFFER).contains(&max_size) {
                return Err("fuzz.usb_cdc.max_size must be between 1 and 16 MiB".into());
            }
            max_size
        }
    };
    let newline = match spec.get("newline") {
        None | Some(Value::Null) => false,
        Some(item) => bool_val(item, "fuzz.usb_cdc.newline")?,
    };
    let mux = match spec.get("mux") {
        None | Some(Value::Null) => false,
        Some(item) => bool_val(item, "fuzz.usb_cdc.mux")?,
    };
    let ep0 = match spec.get("ep0") {
        None | Some(Value::Null) => false,
        Some(item) => bool_val(item, "fuzz.usb_cdc.ep0")?,
    };
    let fallback_uart = match spec.get("fallback") {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) if text == "uart" => true,
        Some(Value::String(text)) if text == "none" => false,
        Some(_) => {
            return Err("fuzz.usb_cdc.fallback must be 'uart' or 'none'".into());
        }
    };
    Ok(UsbCdcFuzz {
        max_size: Some(max_size as usize),
        newline,
        out_ep: parse_usb_out_ep(spec.get("out_ep"), "fuzz.usb_cdc.out_ep")?,
        mux,
        ep0,
        fallback_uart,
    })
}

/// `fuzz.mode: usb_cdc` names a configured CDC host. The device list order is
/// the default; `fuzz.peripheral` picks one by device name or peripheral.
pub fn usb_cdc_device<'a>(fuzz: &FuzzConfig, devices: &'a [Device]) -> Result<&'a Device, String> {
    let cdc: Vec<&Device> = devices.iter().filter(|dev| dev.kind == "usb_cdc").collect();
    if cdc.is_empty() {
        return Err("fuzz.mode usb_cdc requires a devices entry of kind usb_cdc".into());
    }
    let Some(want) = &fuzz.peripheral else {
        return Ok(cdc[0]);
    };
    if let Some(dev) = cdc.iter().copied().find(|dev| &dev.name == want) {
        return Ok(dev);
    }
    if let Some(dev) = cdc.iter().copied().find(|dev| &dev.peripheral == want) {
        return Ok(dev);
    }
    Err(format!(
        "fuzz.peripheral {want} does not match a usb_cdc device"
    ))
}

fn check_usb_cdc(fuzz: &FuzzConfig, devices: &[Device]) -> Result<(), String> {
    usb_cdc_device(fuzz, devices).map(|_| ())
}

/// `fuzz.mode: i2c` or `spi` names a configured bus device. The device list
/// order is the default; `fuzz.i2c.name` / `fuzz.spi.name` picks one.
pub fn bus_fuzz_device<'a>(fuzz: &FuzzConfig, devices: &'a [Device]) -> Result<&'a Device, String> {
    let kind = fuzz.mode.as_str();
    if kind != "i2c" && kind != "spi" {
        return Err(format!("fuzz.mode {kind} is not a bus feed"));
    }
    let matched: Vec<&Device> = devices.iter().filter(|dev| dev.kind == kind).collect();
    if matched.is_empty() {
        return Err(format!(
            "fuzz.mode {kind} requires a devices entry of kind {kind}"
        ));
    }
    let Some(want) = &fuzz.bus_name else {
        return Ok(matched[0]);
    };
    if let Some(dev) = matched.iter().copied().find(|dev| &dev.name == want) {
        return Ok(dev);
    }
    if let Some(dev) = matched.iter().copied().find(|dev| &dev.peripheral == want) {
        return Ok(dev);
    }
    Err(format!(
        "fuzz.{kind}.name {want} does not match a {kind} device"
    ))
}

const RESPONDER_KEYS: &[&str] = &[
    "read_mask",
    "write_mask",
    "addr_mask",
    "frame",
    "echo",
    "regs",
    "forward",
    "map",
    "fallback",
];

fn parse_spi_responder(value: &Value, what: &str) -> Result<SpiResponderSpec, String> {
    let raw = mapping(value, what)?;
    check_keys(&raw, RESPONDER_KEYS, what)?;
    let read_mask = parse_u8_field(&raw, "read_mask", what)?.unwrap_or(0);
    let write_mask = parse_u8_field(&raw, "write_mask", what)?.unwrap_or(0);
    let addr_mask = parse_u8_field(&raw, "addr_mask", what)?.unwrap_or(0);
    let frame = match parse_u8_field(&raw, "frame", what)? {
        None => 2,
        Some(n) if n == 0 || n > 2 => {
            return Err(format!("{what}.frame must be 1 or 2"));
        }
        Some(n) => n,
    };
    let echo = match raw.get("echo") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(format!("{what}.echo must be a boolean")),
    };
    let fallback = parse_u8_field(&raw, "fallback", what)?;
    let regs = parse_byte_map(raw.get("regs"), &format!("{what}.regs"))?;
    let map = parse_response_map(raw.get("map"), &format!("{what}.map"))?;
    let forward = parse_forward(raw.get("forward"), &format!("{what}.forward"))?;
    if read_mask == 0 && write_mask == 0 && map.is_empty() && regs.is_empty() {
        return Err(format!(
            "{what} needs read_mask, write_mask, map, or regs"
        ));
    }
    Ok(SpiResponderSpec {
        read_mask,
        write_mask,
        addr_mask,
        frame,
        echo,
        regs,
        forward,
        map,
        fallback,
    })
}

fn parse_u8_field(
    raw: &BTreeMap<String, Value>,
    key: &str,
    what: &str,
) -> Result<Option<u8>, String> {
    match raw.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(item) => {
            let value = parse_u32(item, &format!("{what}.{key}"))?;
            if value > 0xFF {
                return Err(format!("{what}.{key} must be a byte"));
            }
            Ok(Some(value as u8))
        }
    }
}

fn parse_byte_key(value: &Value, what: &str) -> Result<u8, String> {
    let parsed = match value {
        Value::String(_) | Value::Number(_) => parse_u32(value, what)?,
        _ => return Err(format!("{what} must be a byte")),
    };
    if parsed > 0xFF {
        return Err(format!("{what} must be a byte"));
    }
    Ok(parsed as u8)
}

fn mapping_items<'a>(value: &'a Value, what: &str) -> Result<Vec<(&'a Value, &'a Value)>, String> {
    let Value::Mapping(map) = value else {
        return Err(format!("{what} must be a mapping"));
    };
    Ok(map.iter().collect())
}

fn parse_byte_map(value: Option<&Value>, what: &str) -> Result<Vec<(u8, u8)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (key, item) in mapping_items(value, what)? {
        let addr = parse_byte_key(key, what)?;
        let byte = parse_u32(item, what)?;
        if byte > 0xFF {
            return Err(format!("{what} values must be bytes"));
        }
        out.push((addr, byte as u8));
    }
    Ok(out)
}

fn parse_response_map(value: Option<&Value>, what: &str) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (key, item) in mapping_items(value, what)? {
        let cmd = parse_byte_key(key, what)?;
        let bytes = match item {
            Value::Sequence(seq) => {
                let mut bytes = Vec::new();
                for entry in seq {
                    let byte = parse_u32(entry, what)?;
                    if byte > 0xFF {
                        return Err(format!("{what} values must be bytes"));
                    }
                    bytes.push(byte as u8);
                }
                bytes
            }
            _ => {
                let byte = parse_u32(item, what)?;
                if byte > 0xFF {
                    return Err(format!("{what} values must be bytes"));
                }
                vec![byte as u8]
            }
        };
        if bytes.is_empty() {
            return Err(format!("{what} entries must not be empty"));
        }
        out.push((cmd, bytes));
    }
    Ok(out)
}

fn parse_forward(value: Option<&Value>, what: &str) -> Result<Vec<(u8, u8)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    if matches!(value, Value::Mapping(_)) {
        return parse_byte_map(Some(value), what);
    }
    let items = value
        .as_sequence()
        .ok_or_else(|| format!("{what} must be a mapping or a list"))?;
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let raw = mapping(item, &format!("{what}[{index}]"))?;
        check_keys(&raw, &["from", "to", "write", "read"], &format!("{what}[{index}]"))?;
        let from = raw
            .get("from")
            .or_else(|| raw.get("write"))
            .ok_or_else(|| format!("{what}[{index}] needs from"))?;
        let to = raw
            .get("to")
            .or_else(|| raw.get("read"))
            .ok_or_else(|| format!("{what}[{index}] needs to"))?;
        out.push((
            parse_byte_key(from, &format!("{what}[{index}].from"))?,
            parse_byte_key(to, &format!("{what}[{index}].to"))?,
        ));
    }
    Ok(out)
}

struct CheckpointParts {
    mode: String,
    instructions: Option<u64>,
    idle: Option<u64>,
    max: Option<u64>,
    contains: Option<String>,
}

struct ExecParts {
    timeout_ms: Option<i64>,
    max_instructions: Option<i64>,
    idle: Option<u64>,
}

fn boot_checkpoint() -> CheckpointParts {
    CheckpointParts {
        mode: "boot".into(),
        instructions: None,
        idle: None,
        max: None,
        contains: None,
    }
}

fn parse_checkpoint(value: Option<&Value>, mode: &str) -> Result<CheckpointParts, String> {
    let Some(value) = value else {
        return Ok(boot_checkpoint());
    };
    if value.is_null() {
        return Ok(boot_checkpoint());
    }
    let raw = mapping(value, "fuzz.checkpoint")?;
    check_keys(&raw, CHECKPOINT_KEYS, "fuzz.checkpoint")?;
    let checkpoint_mode = opt_str(&raw, "mode").unwrap_or_else(|| "boot".into());
    if !matches!(checkpoint_mode.as_str(), "boot" | "banner" | "instructions") {
        return Err("fuzz.checkpoint.mode must be 'boot', 'banner', or 'instructions'".into());
    }
    if checkpoint_mode == "banner" && mode != "uart" {
        return Err("fuzz.checkpoint mode banner requires fuzz.mode uart".into());
    }
    let idle = optional_ge(
        &raw,
        "idle_instructions",
        "fuzz.checkpoint.idle_instructions",
        1,
    )?;
    let cap = optional_ge(
        &raw,
        "max_instructions",
        "fuzz.checkpoint.max_instructions",
        1,
    )?;
    let count = optional_ge(&raw, "instructions", "fuzz.checkpoint.instructions", 1)?;
    let contains = match raw.get("contains") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => return Err("fuzz.checkpoint.contains must be a non-empty string".into()),
    };
    match checkpoint_mode.as_str() {
        "boot" => {
            if idle.is_some() {
                return Err("fuzz.checkpoint mode boot does not use idle_instructions".into());
            }
            if cap.is_some() {
                return Err("fuzz.checkpoint mode boot does not use max_instructions".into());
            }
            if count.is_some() {
                return Err("fuzz.checkpoint mode boot does not use instructions".into());
            }
        }
        "banner" => {
            if idle.is_none() {
                return Err("fuzz.checkpoint mode banner requires idle_instructions".into());
            }
            if count.is_some() {
                return Err("fuzz.checkpoint mode banner does not use instructions; max_instructions is the warmup cap".into());
            }
        }
        "instructions" => {
            if count.is_none() {
                return Err("fuzz.checkpoint mode instructions requires instructions".into());
            }
            if idle.is_some() {
                return Err(
                    "fuzz.checkpoint mode instructions does not use idle_instructions".into(),
                );
            }
            if cap.is_some() {
                return Err("fuzz.checkpoint mode instructions does not use max_instructions; set instructions to the retired-instruction count".into());
            }
        }
        _ => {}
    }
    if let Some(text) = &contains {
        if checkpoint_mode != "banner" {
            return Err("fuzz.checkpoint.contains requires mode banner".into());
        }
        if text.is_empty() || !text.is_ascii() {
            return Err("fuzz.checkpoint.contains must be a non-empty ASCII string".into());
        }
    }
    Ok(CheckpointParts {
        mode: checkpoint_mode,
        instructions: count,
        idle,
        max: cap,
        contains,
    })
}

fn parse_exec(value: Option<&Value>, mode: &str) -> Result<ExecParts, String> {
    let Some(value) = value else {
        return Ok(ExecParts {
            timeout_ms: None,
            max_instructions: None,
            idle: None,
        });
    };
    if value.is_null() {
        return Ok(ExecParts {
            timeout_ms: None,
            max_instructions: None,
            idle: None,
        });
    }
    let raw = mapping(value, "fuzz.exec")?;
    check_keys(&raw, EXEC_KEYS, "fuzz.exec")?;
    let max_instructions = match raw.get("max_instructions") {
        Some(item) if !item.is_null() => {
            let number = parse_i64(item, "fuzz.exec.max_instructions")?;
            if number < 0 {
                return Err("fuzz.exec.max_instructions must be >= 0".into());
            }
            Some(number)
        }
        _ => None,
    };
    let timeout_ms = match raw.get("timeout_ms") {
        Some(item) if !item.is_null() => {
            let number = parse_i64(item, "fuzz.exec.timeout_ms")?;
            if number < 0 {
                return Err("fuzz.exec.timeout_ms must be >= 0".into());
            }
            Some(number)
        }
        _ => None,
    };
    let idle = match raw.get("idle_instructions") {
        Some(item) if !item.is_null() => {
            if !matches!(mode, "uart" | "usb_cdc" | "i2c" | "spi" | "mmio") {
                return Err(
                    "fuzz.exec.idle_instructions requires fuzz.mode uart, usb_cdc, i2c, spi, or mmio"
                        .into(),
                );
            }
            let number = parse_i64(item, "fuzz.exec.idle_instructions")?;
            if number < 0 {
                return Err("fuzz.exec.idle_instructions must be >= 0".into());
            }
            if number == 0 {
                None
            } else {
                Some(number as u64)
            }
        }
        _ => None,
    };
    Ok(ExecParts {
        timeout_ms,
        max_instructions,
        idle,
    })
}

fn parse_devices(value: Option<&Value>) -> Result<Vec<Device>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_sequence()
        .ok_or_else(|| "devices must be a list".to_string())?;
    let mut devices = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let raw = mapping(item, &format!("devices[{index}]"))?;
        let kind = req_str(&raw, "kind", &format!("devices[{index}].kind"))?;
        let allowed: &[&str] = match kind.as_str() {
            "uart_rs485" => &[
                "name",
                "kind",
                "peripheral",
                "de",
                "de_active_high",
                "re",
                "re_active_low",
                "baud",
                "format",
                "follow_usart",
                "pclk",
                "cpu_hz",
                "min_silence_us",
            ],
            "usb_cdc" => &[
                "name",
                "kind",
                "peripheral",
                "connect_after_us",
                "out_ep",                "mux",
                "ep0",
            ],
            "spi" => &[
                "name",
                "kind",
                "peripheral",
                "miso",
                "address",
                "channel",
                "value",
                "responder",
            ],
            "i2c" | "adc" => &[
                "name",
                "kind",
                "peripheral",
                "miso",
                "address",
                "channel",
                "value",
            ],
            // External parts are accepted so a board file loads. Their models stay out of this runner.
            "spi_nor" => &[
                "name",
                "kind",
                "peripheral",
                "cs",
                "jedec_id",
                "device_id",
                "size_kb",
                "size_bytes",
                "image",
                "data",
                "persist",
                "address_bytes",
                "busy_polls",
                "busy_instructions",
            ],
            "spi_sd" => &[
                "name",
                "kind",
                "peripheral",
                "cs",
                "card_type",
                "size_mb",
                "size_bytes",
                "image",
                "data",
                "persist",
                "crc",
                "read_only",
                "acmd41_polls",
                "response_delay",
                "write_busy_bytes",
            ],
            "spi_lcd_st7567" => &[
                "name",
                "kind",
                "peripheral",
                "cs",
                "dc",
                "reset",
                "sck",
                "mosi",
                "width",
                "height",
                "variant",
                "column_offset",
                "com0",
                "dump_dir",
                "dump_max",
                "live",
                "live_log",
            ],
            "i2c_eeprom" => &[
                "name",
                "kind",
                "peripheral",
                "address",
                "size_bytes",
                "size_kb",
                "page_size",
                "address_bytes",
                "image",
                "data",
                "persist",
                "write_cycle_polls",
                "write_cycle_instructions",
            ],
            "uart_tmc2209" => &[
                "name",
                "kind",
                "peripheral",
                "address",
                "single_wire",
                "reply_delay",
                "tx",
                "rx",
                "baud",
                "cpu_hz",
            ],
            _ => &[],
        };
        if !matches!(
            kind.as_str(),
            "spi"
                | "i2c"
                | "adc"
                | "spi_nor"
                | "spi_sd"
                | "spi_lcd_st7567"
                | "uart_tmc2209"
                | "i2c_eeprom"
                | "uart_rs485"
                | "usb_cdc"
        ) {
            return Err(format!(
                "devices[{index}].kind must be spi, i2c, adc, spi_nor, spi_sd, spi_lcd_st7567, uart_tmc2209, i2c_eeprom, uart_rs485, or usb_cdc"
            ));
        }
        check_keys(&raw, allowed, &format!("devices[{index}]"))?;
        let name = req_str(&raw, "name", &format!("devices[{index}].name"))?;
        if name.is_empty() {
            return Err(format!("devices[{index}].name must be a non-empty string"));
        }
        let peripheral = req_str(&raw, "peripheral", &format!("devices[{index}].peripheral"))?;
        if peripheral.is_empty() {
            return Err(format!(
                "devices[{index}].peripheral must name a peripheral"
            ));
        }
        let mut device = Device {
            name,
            kind: kind.clone(),
            peripheral,
            de: None,
            re_tied: false,
            re: None,
            baud: 9600,
            miso: None,
            address: None,
            channel: None,
            value: None,
            connect_after_us: None,
            usb_out_ep: None,
            usb_mux: false,
            usb_ep0: false,
            responder: None,
        };
        if kind == "usb_cdc" {
            device.connect_after_us = match raw.get("connect_after_us") {
                None | Some(Value::Null) => None,
                Some(item) => {
                    let delay = parse_i64(item, &format!("devices[{index}].connect_after_us"))?;
                    if delay < 0 {
                        return Err(format!("devices[{index}].connect_after_us must be >= 0"));
                    }
                    Some(delay as u64)
                }
            };
            device.usb_out_ep =
                parse_usb_out_ep(raw.get("out_ep"), &format!("devices[{index}].out_ep"))?;
            device.usb_mux = match raw.get("mux") {
                None | Some(Value::Null) => false,
                Some(item) => bool_val(item, &format!("devices[{index}].mux"))?,
            };
            device.usb_ep0 = match raw.get("ep0") {
                None | Some(Value::Null) => false,
                Some(item) => bool_val(item, &format!("devices[{index}].ep0"))?,
            };
        }
        if kind == "spi" {
            if let Some(item) = raw.get("miso") {
                if !item.is_null() {
                    device.miso = Some(parse_u32(item, &format!("devices[{index}].miso"))?);
                }
            }
            if let Some(item) = raw.get("responder") {
                if !item.is_null() {
                    device.responder = Some(parse_spi_responder(
                        item,
                        &format!("devices[{index}].responder"),
                    )?);
                }
            }
        } else if kind == "i2c" {
            let item = raw
                .get("address")
                .ok_or_else(|| format!("devices[{index}].address must be an integer"))?;
            let address = parse_i64(item, &format!("devices[{index}].address"))?;
            device.address = Some((address as u32) & 0x7F);
        } else if kind == "adc" {
            let item = raw
                .get("channel")
                .ok_or_else(|| format!("devices[{index}].channel must be an integer"))?;
            let channel = parse_i64(item, &format!("devices[{index}].channel"))?;
            if channel < 0 {
                return Err(format!("devices[{index}].channel must be >= 0"));
            }
            let value = match raw.get("value") {
                None | Some(Value::Null) => 2048u32,
                Some(item) => parse_u32(item, &format!("devices[{index}].value"))?,
            };
            device.channel = Some(channel as u32);
            device.value = Some(value);
        }
        if kind == "uart_rs485" {
            if let Some(item) = raw.get("de") {
                if !item.is_null() {
                    device.de = Some(parse_pin(item, &format!("devices[{index}].de"))?);
                }
            }
            if let Some(item) = raw.get("re") {
                if let Value::String(text) = item {
                    if text == "tied" {
                        device.re_tied = true;
                    } else {
                        return Err(format!("devices[{index}].re must be tied or a pin"));
                    }
                } else if !item.is_null() {
                    device.re = Some(parse_pin(item, &format!("devices[{index}].re"))?);
                }
            }
            let baud = int_or(&raw, "baud", 9600, &format!("devices[{index}].baud"))?;
            if baud < 1 {
                return Err(format!("devices[{index}].baud must be positive"));
            }
            device.baud = baud as u32;
            let format = opt_str(&raw, "format")
                .unwrap_or_else(|| "8N1".into())
                .to_uppercase();
            let bytes = format.as_bytes();
            if bytes.len() != 3
                || !matches!(bytes[0], b'7' | b'8')
                || !matches!(bytes[1], b'N' | b'E' | b'O')
                || !matches!(bytes[2], b'1' | b'2')
            {
                return Err(format!(
                    "devices[{index}].format must look like 8N1, 8E1 or 8N2, got {format:?}"
                ));
            }
        }
        devices.push(device);
    }
    Ok(devices)
}

fn apply_devices(regions: &mut [Region], devices: &[Device]) -> Result<(), String> {
    for device in devices {
        match device.kind.as_str() {
            "spi" => {
                let region = device_region(regions, device)?;
                if let Some(miso) = device.miso {
                    region.config.insert("miso".into(), Value::from(miso));
                }
            }
            "i2c" => {
                let address = device
                    .address
                    .ok_or_else(|| format!("device {} is missing an address", device.name))?;
                let region = device_region(regions, device)?;
                let mut items = match region.config.get("ack_addresses") {
                    Some(Value::Sequence(seq)) => seq.clone(),
                    _ => Vec::new(),
                };
                items.push(Value::from(address));
                region
                    .config
                    .insert("ack_addresses".into(), Value::Sequence(items));
            }
            "adc" => {
                let channel = device
                    .channel
                    .ok_or_else(|| format!("device {} is missing a channel", device.name))?;
                let value = device.value.unwrap_or(2048);
                let region = device_region(regions, device)?;
                let mut mapping = match region.config.get("channels") {
                    Some(Value::Mapping(map)) => map.clone(),
                    _ => serde_yaml::Mapping::new(),
                };
                mapping.insert(Value::String(channel.to_string()), Value::from(value));
                region
                    .config
                    .insert("channels".into(), Value::Mapping(mapping));
            }
            "usb_cdc" => {
                let region = device_region(regions, device)?;
                if !matches!(
                    region.peripheral.as_deref(),
                    Some("stm32_otg" | "stm32_usb_fs")
                ) {
                    return Err(format!(
                        "device {} is attached to {}, which is not a USB peripheral",
                        device.name, device.peripheral
                    ));
                }
                if region.config.get("pma").and_then(Value::as_bool) == Some(true) {
                    return Err(format!(
                        "device {} is attached to {}, which is packet memory rather than the USB controller",
                        device.name, device.peripheral
                    ));
                }
                if region.config.get("usb_cdc").and_then(Value::as_bool) == Some(true) {
                    return Err(format!(
                        "device {}: {} already has a USB CDC host",
                        device.name, device.peripheral
                    ));
                }
                let default_delay = if region.peripheral.as_deref() == Some("stm32_usb_fs") {
                    jig_core::DEFAULT_USB_FS_CONNECT_US
                } else {
                    jig_core::DEFAULT_CONNECT_US
                };
                let delay = device.connect_after_us.unwrap_or(default_delay);
                region.config.insert("usb_cdc".into(), Value::from(true));
                region
                    .config
                    .insert("connect_after_us".into(), Value::from(delay));
                if let Some(ep) = device.usb_out_ep {
                    region.config.insert("out_ep".into(), Value::from(ep));
                }
                if device.usb_mux {
                    region.config.insert("mux".into(), Value::from(true));
                }
                if device.usb_ep0 {
                    region.config.insert("ep0".into(), Value::from(true));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn device_region<'a>(regions: &'a mut [Region], device: &Device) -> Result<&'a mut Region, String> {
    regions
        .iter_mut()
        .find(|region| region.name == device.peripheral)
        .ok_or_else(|| {
            format!(
                "device {} is attached to unknown peripheral {}",
                device.name, device.peripheral
            )
        })
}

fn parse_pin(value: &Value, what: &str) -> Result<(String, u32), String> {
    match value {
        Value::String(text) => {
            let text = text.trim().to_uppercase();
            let mut chars = text.chars();
            if chars.next() != Some('P') || text.len() < 3 {
                return Err(format!("{what} must look like PA4, got {text:?}"));
            }
            let port = chars.next().unwrap().to_string();
            if !port.chars().all(|ch| ch.is_ascii_alphabetic()) {
                return Err(format!("{what} must look like PA4, got {text:?}"));
            }
            let pin: u32 = chars
                .as_str()
                .parse()
                .map_err(|_| format!("{what} must look like PA4, got {text:?}"))?;
            if pin > 15 {
                return Err(format!("{what} pin must be 0..15"));
            }
            Ok((port, pin))
        }
        Value::Mapping(_) => {
            let raw = mapping(value, what)?;
            check_keys(&raw, &["port", "pin"], what)?;
            let port = req_str(&raw, "port", &format!("{what}.port"))?
                .trim()
                .to_uppercase();
            if port.len() != 1 || !port.chars().all(|ch| ch.is_ascii_alphabetic()) {
                return Err(format!("{what}.port must be one letter"));
            }
            let pin = parse_i64(
                raw.get("pin")
                    .ok_or_else(|| format!("{what}.pin must be an integer"))?,
                &format!("{what}.pin"),
            )?;
            if !(0..=15).contains(&pin) {
                return Err(format!("{what} pin must be 0..15"));
            }
            Ok((port, pin as u32))
        }
        _ => Err(format!(
            "{what} must be a pin such as PA4 or a mapping with port and pin"
        )),
    }
}

fn parse_cpu(value: Option<&Value>, arch: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if CPUS.contains(&text.as_str()) => {
            if !arch.starts_with("cortex-m") {
                return Err(format!("cpu {text:?} is only valid for arch cortex-m"));
            }
            Ok(Some(text.clone()))
        }
        Some(_) => Err(format!("cpu must be one of: {}", CPUS.join(", "))),
    }
}

fn parse_uid(value: &Value) -> Result<Vec<u8>, String> {
    let blob = match value {
        Value::String(text) => {
            let text = text.replace(' ', "");
            hex_bytes(&text).map_err(|_| "chip_config.uid must be 12 hex bytes".to_string())?
        }
        Value::Sequence(items) => {
            let mut blob = Vec::new();
            for item in items {
                let byte = parse_i64(item, "chip_config.uid")?;
                if !(0..=255).contains(&byte) {
                    return Err("chip_config.uid must be 12 bytes".into());
                }
                blob.push(byte as u8);
            }
            blob
        }
        _ => return Err("chip_config.uid must be a hex string or a list of bytes".into()),
    };
    if blob.len() != 12 {
        return Err("chip_config.uid must be 12 bytes".into());
    }
    Ok(blob)
}

fn path_or_false(value: Option<&Value>, what: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(_) => Err(format!("{what} must be a path, false, or omitted")),
    }
}

fn mapping(value: &Value, what: &str) -> Result<BTreeMap<String, Value>, String> {
    let Value::Mapping(map) = value else {
        return Err(format!("{what} must be a mapping"));
    };
    let mut out = BTreeMap::new();
    for (key, val) in map {
        let Value::String(text) = key else {
            return Err(format!("{what} keys must be strings"));
        };
        out.insert(text.clone(), val.clone());
    }
    Ok(out)
}

trait MapRef {
    fn map(&self) -> &BTreeMap<String, Value>;
}

impl MapRef for &BTreeMap<String, Value> {
    fn map(&self) -> &BTreeMap<String, Value> {
        self
    }
}

fn check_keys(data: impl MapRef, allowed: &[&str], what: &str) -> Result<(), String> {
    let data = data.map();
    let mut unknown: Vec<_> = data
        .keys()
        .filter(|key| !allowed.contains(&key.as_str()))
        .cloned()
        .collect();
    unknown.sort();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(format!("unknown {what} field(s): {}", unknown.join(", ")))
    }
}

fn req_str(map: impl MapRef, key: &str, what: &str) -> Result<String, String> {
    let map = map.map();
    match map.get(key) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("{what} must be a non-empty string")),
        None => Err(format!("{what} must be a non-empty string")),
    }
}

fn opt_str(map: impl MapRef, key: &str) -> Option<String> {
    let map = map.map();
    map.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn bool_key(map: impl MapRef, key: &str, default: bool, what: &str) -> Result<bool, String> {
    let map = map.map();
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(item) => bool_val(item, what),
    }
}

fn bool_val(value: &Value, what: &str) -> Result<bool, String> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        _ => Err(format!("{what} must be true or false")),
    }
}

fn int_or(map: impl MapRef, key: &str, default: i64, what: &str) -> Result<i64, String> {
    let map = map.map();
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(item) => parse_i64(item, what),
    }
}

fn optional_u32(map: impl MapRef, key: &str, what: &str) -> Result<Option<u32>, String> {
    let map = map.map();
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(item) => Ok(Some(parse_u32(item, what)?)),
    }
}

fn optional_ge(
    map: impl MapRef,
    key: &str,
    what: &str,
    minimum: i64,
) -> Result<Option<u64>, String> {
    let map = map.map();
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(item) => {
            let number = parse_i64(item, what)?;
            if number < minimum {
                return Err(format!("{what} must be >= {minimum}"));
            }
            Ok(Some(number as u64))
        }
    }
}

fn parse_u32(value: &Value, what: &str) -> Result<u32, String> {
    let number = parse_i64(value, what)?;
    if !(0..=0xFFFF_FFFF).contains(&number) {
        return Err(format!("{what} must fit in an unsigned 32-bit word"));
    }
    Ok(number as u32)
}

fn parse_i64(value: &Value, what: &str) -> Result<i64, String> {
    match value {
        Value::Bool(_) | Value::Null => Err(format!("{what} must be an integer, not {value:?}")),
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().and_then(|n| i64::try_from(n).ok()))
            .ok_or_else(|| format!("{what} must be an integer, not {value:?}")),
        Value::String(text) => {
            let text = text.trim();
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                i64::from_str_radix(hex, 16)
                    .map_err(|_| format!("{what} is not an integer: {text:?}"))
            } else if let Some(bin) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
                i64::from_str_radix(bin, 2)
                    .map_err(|_| format!("{what} is not an integer: {text:?}"))
            } else {
                text.parse::<i64>()
                    .map_err(|_| format!("{what} is not an integer: {text:?}"))
            }
        }
        _ => Err(format!(
            "{what} must be an integer, not a {}",
            kind_name(value)
        )),
    }
}

fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Sequence(_) => "list",
        Value::Mapping(_) => "mapping",
        Value::Tagged(_) => "tagged",
    }
}

fn perm_bits(text: &str) -> Result<u32, ()> {
    let mut bits = 0u32;
    for ch in text.chars() {
        bits |= match ch {
            'r' => 1,
            'w' => 2,
            'x' => 4,
            _ => return Err(()),
        };
    }
    if bits == 0 {
        return Err(());
    }
    Ok(bits)
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

pub fn perm_uc(text: &str) -> Result<u32, String> {
    perm_bits(text).map_err(|_| format!("perms {text:?} must be a subset of rwx"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fx3u_yaml_keeps_python_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/fx3u_24mr_fuzz.yaml");
        let cfg = load_config(&path).expect("fx3u yaml");
        assert_eq!(cfg.chip.as_deref(), Some("stm32f103"));
        assert_eq!(cfg.cpu.as_deref(), Some("cortex-m3"));
        assert!(cfg.run.block_rejoin);
        assert!(cfg.run.irq_policy);
        assert!(cfg.run.devstate);
        assert_eq!(cfg.run.execution, "block");
        assert_eq!(
            cfg.fuzz.as_ref().unwrap().uart_name.as_deref(),
            Some("usart3")
        );
        assert_eq!(cfg.fuzz.as_ref().unwrap().protocol, "fx3u");
        assert_eq!(cfg.fuzz.as_ref().unwrap().checkpoint_mode, "boot");
        assert_eq!(cfg.devices.len(), 1);
        assert_eq!(cfg.devices[0].baud, 9600);
        assert_eq!(cfg.devices[0].de.as_ref().map(|p| p.1), Some(14));
        assert!(cfg.watched_gpio.contains("gpioa"));
        let rcc = cfg.memory.iter().find(|r| r.name == "rcc").unwrap();
        assert_eq!(
            rcc.config.get("hse_hz").and_then(|v| v.as_u64()),
            Some(8_000_000)
        );
        assert!(cfg.memory.iter().any(|r| r.name == "dma2"));
        assert_eq!(cfg.load_base, 0x0800_0000);
    }

    #[test]
    fn gd32_campaign_overrides_match_the_board_file() {
        let text = r#"
name: fx3u
arch: cortex-m
chip: gd32f103
chip_config:
  flash_kb: 512
  sram_kb: 64
  idcode: 697364
  hse_hz: 8000000
run:
  execution: block
  block_rejoin: true
  irq_policy: true
  devstate: false
  max_instructions: 150000
fuzz:
  mode: uart
  uart: {name: usart1, max_size: 64}
  checkpoint: {mode: instructions, instructions: 100000}
  exec: {max_instructions: 150000, idle_instructions: 4000}
  hang_on_limit: false
firmware: firmware.img
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
        assert_eq!(cfg.chip.as_deref(), Some("gd32f103"));
        assert!(!cfg.run.devstate);
        assert!(cfg.run.irq_policy);
        let flash = cfg.memory.iter().find(|r| r.name == "flash").unwrap();
        assert_eq!(flash.size, 512 * 1024);
        let alias = cfg.memory.iter().find(|r| r.name == "flash_alias").unwrap();
        assert_eq!(alias.base, 0);
        assert_eq!(alias.size, 512 * 1024);
        assert_eq!(alias.perms, "rx");
        assert!(alias.base as u64 + alias.size as u64 <= 0x2000_0000);
        let sram = cfg.memory.iter().find(|r| r.name == "sram").unwrap();
        assert_eq!(sram.size, 64 * 1024);
        let dbg = cfg.memory.iter().find(|r| r.name == "dbgmcu").unwrap();
        assert_eq!(
            dbg.config.get("idcode").and_then(|v| v.as_u64()),
            Some(697364)
        );
        let fuzz = cfg.fuzz.unwrap();
        assert_eq!(fuzz.checkpoint_instructions, Some(100_000));
        assert_eq!(fuzz.exec_idle, Some(4000));
        assert_eq!(fuzz.exec_max_instructions, Some(150_000));
        assert!(!fuzz.hang_on_limit);
        assert_eq!(fuzz.protocol, "auto");
        assert_eq!(cfg.firmware.as_deref(), Some("firmware.img"));
        let uid = &cfg
            .seeds
            .iter()
            .find(|(addr, _)| *addr == 0x1FFF_F7E8)
            .unwrap()
            .1;
        assert_eq!(uid.len(), 12);
    }

    #[test]
    fn flash_alias_can_be_turned_off() {
        let text =
            "name: t\narch: cortex-m\nchip: stm32f103c8\nchip_config:\n  flash_alias: false\n";
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
        assert!(cfg.memory.iter().all(|region| region.name != "flash_alias"));
        let flash = cfg
            .memory
            .iter()
            .find(|region| region.name == "flash")
            .unwrap();
        assert_eq!(flash.base, 0x0800_0000);
    }

    #[test]
    fn kinetis_k64_profile_maps_flash_sram_clocks_and_uarts() {
        let cfg = parse_config(
            serde_yaml::from_str(
                "name: k\narch: cortex-m\nchip: mk64f12\npins:\n  - {name: tx, port: B, pin: 16, level: 1}\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cfg.chip.as_deref(), Some("mk64f12"));
        assert_eq!(cfg.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(cfg.load_base, 0);
        assert_eq!(cfg.boot.vector_base, 0);
        let flash = region(&cfg, "flash");
        assert_eq!((flash.base, flash.size), (0, 1024 * 1024));
        let sram = region(&cfg, "sram");
        assert_eq!((sram.base, sram.size), (0x1FFF_0000, 256 * 1024));
        assert!(cfg.memory.iter().all(|item| item.name != "flash_alias"));
        assert_eq!(region(&cfg, "uart0").base, 0x4006_A000);
        assert_eq!(region(&cfg, "uart5").base, 0x400E_B000);
        assert_eq!(region(&cfg, "mcg").peripheral.as_deref(), Some("kinetis_mcg"));
        assert_eq!(region(&cfg, "wdog").peripheral.as_deref(), Some("kinetis_wdog"));
        assert_eq!(region(&cfg, "sim").peripheral.as_deref(), Some("kinetis_sim"));
        assert_eq!(region(&cfg, "osc").base, 0x4006_5000);
        assert_eq!(region(&cfg, "porta").base, 0x4004_9000);
        assert_eq!(region(&cfg, "gpioe").base, 0x400F_F100);
        let uart0 = region(&cfg, "uart0");
        assert_eq!(num_config(&uart0.config, "data_offset"), Some(7));
        assert_eq!(num_config(&uart0.config, "status_offset"), Some(4));
        assert_eq!(num_config(&uart0.config, "rx_irq"), Some(31));
        assert_eq!(num_config(&uart0.config, "cr1_offset"), Some(0));
        let gpiob = region(&cfg, "gpiob");
        assert_eq!(num_config(&gpiob.config, "level_set"), Some(1 << 16));
        assert_eq!(num_config(&gpiob.config, "level_bits"), Some(1 << 16));
        let sim = region(&cfg, "sim");
        assert_eq!(num_config(&sim.config, "idcode"), Some(0x1648_0104));
        assert_ne!(num_config(&sim.config, "fcfg1").unwrap() & (0xF << 24), 0);
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/kinetis_k64f_generic.yaml");
        let generic = load_config(&example).expect("generic k64 yaml");
        assert_eq!(generic.chip.as_deref(), Some("kinetis_k64f"));
        assert_eq!(generic.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(num_config(&region(&generic, "gpiob").config, "level_set"), Some(1 << 22));
    }

    #[test]
    fn stm32f4_profiles_follow_the_part_table() {
        let f407 = parse_config(
            serde_yaml::from_str("name: b\narch: cortex-m\nchip: stm32f407\n").unwrap(),
        )
        .unwrap();
        assert_eq!(f407.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(f407.boot.vector_base, 0x0800_0000);
        assert!(!f407.boot.vector_base_set);
        assert_eq!(f407.unmapped.action, "log");
        let flash = region(&f407, "flash");
        assert_eq!(
            (flash.base, flash.size, flash.perms.as_str()),
            (0x0800_0000, 1024 * 1024, "rx")
        );
        let sram = region(&f407, "sram");
        assert_eq!((sram.base, sram.size), (0x2000_0000, 128 * 1024));
        let ccm = region(&f407, "ccm");
        assert_eq!(
            (ccm.base, ccm.size, ccm.perms.as_str()),
            (0x1000_0000, 64 * 1024, "rw")
        );
        assert!(ccm.save);
        let system = region(&f407, "system_memory");
        assert_eq!(
            (system.base, system.size, system.perms.as_str()),
            (0x1FFF_0000, 0x8000, "r")
        );
        let alias = region(&f407, "flash_alias");
        assert_eq!(
            (alias.base, alias.size, alias.perms.as_str()),
            (0, 1024 * 1024, "rx")
        );
        assert_eq!(region(&f407, "gpioa").base, 0x4002_0000);
        assert_eq!(
            region(&f407, "gpioa").peripheral.as_deref(),
            Some("stm32_gpio")
        );
        assert_eq!(region(&f407, "gpioi").base, 0x4002_2000);
        let rcc = region(&f407, "rcc");
        assert_eq!(rcc.base, 0x4002_3800);
        assert_eq!(rcc.peripheral.as_deref(), Some("stm32_rcc"));
        assert_eq!(
            rcc.config.get("hsi_hz").and_then(|v| v.as_u64()),
            Some(16_000_000)
        );
        assert_eq!(
            region(&f407, "flash_if").peripheral.as_deref(),
            Some("stm32_flash")
        );
        assert_eq!(
            region(&f407, "pwr").peripheral.as_deref(),
            Some("stm32_pwr")
        );
        let otg_fs = region(&f407, "otg_fs");
        assert_eq!(otg_fs.base, 0x5000_0000);
        assert_eq!(otg_fs.size, 0x4_0000);
        assert_eq!(otg_fs.config.get("irq").and_then(Value::as_u64), Some(67));
        let dcmi = region(&f407, "dcmi");
        assert!(otg_fs.base + otg_fs.size <= dcmi.base);
        assert_eq!(region(&f407, "otg_hs").base, 0x4004_0000);
        assert_eq!(region(&f407, "otg_hs").size, 0x4000);
        assert!(f407.memory.iter().any(|r| r.name == "eth"));
        assert_eq!(
            region(&f407, "dbgmcu")
                .config
                .get("idcode")
                .and_then(|v| v.as_u64()),
            Some(0x1007_6413)
        );
        let uid = &f407
            .seeds
            .iter()
            .find(|(addr, _)| *addr == 0x1FFF_7A10)
            .unwrap()
            .1;
        assert_eq!(
            uid,
            &[0x4a, 0x49, 0x47, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        );
        let flash_size = &f407
            .seeds
            .iter()
            .find(|(addr, _)| *addr == 0x1FFF_7A22)
            .unwrap()
            .1;
        assert_eq!(flash_size, &0x0400u16.to_le_bytes());
        assert_eq!(region(&f407, "uart7").base, 0x4000_7800);
        assert_eq!(num_config(&region(&f407, "uart7").config, "rx_irq"), Some(82));
        assert_eq!(region(&f407, "uart8").base, 0x4000_7C00);
        assert_eq!(num_config(&region(&f407, "uart8").config, "rx_irq"), Some(83));
        assert_eq!(f407.memory.len(), 70);

        let f405 = parse_config(
            serde_yaml::from_str("name: a\narch: cortex-m\nchip: stm32f405\n").unwrap(),
        )
        .unwrap();
        assert!(f405
            .memory
            .iter()
            .all(|r| r.name != "eth" && r.name != "otg_hs"));
        assert!(f405.memory.iter().any(|r| r.name == "otg_fs"));
        assert_eq!(f405.memory.len(), 68);

        let f429 = parse_config(
            serde_yaml::from_str(
                "name: c\narch: cortex-m\nchip: stm32f429\nchip_config:\n  ccm_kb: 64\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(region(&f429, "flash").size, 2 * 1024 * 1024);
        assert_eq!(region(&f429, "sram").size, 192 * 1024);
        assert_eq!(
            region(&f429, "dbgmcu")
                .config
                .get("idcode")
                .and_then(|v| v.as_u64()),
            Some(0x1007_6419)
        );
        assert_eq!(f429.cpu.as_deref(), Some("cortex-m4f"));

        let over = parse_config(serde_yaml::from_str(
            "name: d\narch: cortex-m\nchip: stm32f407\ncpu: cortex-m4\npins:\n  - {name: led, port: C, pin: 13, level: 1}\n",
        ).unwrap()).unwrap();
        assert_eq!(over.cpu.as_deref(), Some("cortex-m4"));
        let gpioc = region(&over, "gpioc");
        assert_eq!(
            gpioc.config.get("level_set").and_then(|v| v.as_u64()),
            Some(1 << 13)
        );
        assert_eq!(
            gpioc.config.get("level_bits").and_then(|v| v.as_u64()),
            Some(1 << 13)
        );

        let err = parse_config(
            serde_yaml::from_str("name: e\narch: cortex-m\nchip: stm32f999\n").unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("not an F1"), "{err}");

        let l1 = parse_config(
            serde_yaml::from_str("name: l\narch: cortex-m\nchip: stm32l152\n").unwrap(),
        )
        .unwrap();
        assert_eq!(l1.chip.as_deref(), Some("stm32l152"));
        assert_eq!(l1.cpu.as_deref(), Some("cortex-m3"));
        assert_eq!(region(&l1, "flash").size, 512 * 1024);
        assert_eq!(region(&l1, "sram").size, 80 * 1024);
        assert_eq!(region(&l1, "rcc").base, 0x4002_3800);
        assert_eq!(region(&l1, "rcc").peripheral.as_deref(), Some("stm32l1_rcc"));
        assert_eq!(region(&l1, "usart1").base, 0x4001_3800);
        assert_eq!(region(&l1, "usart2").base, 0x4000_4400);
        assert_eq!(region(&l1, "uart4").base, 0x4000_4C00);
        assert_eq!(region(&l1, "uart5").base, 0x4000_5000);
        assert_eq!(region(&l1, "gpioa").peripheral.as_deref(), Some("stm32_gpio"));
        assert_eq!(region(&l1, "i2c1").peripheral.as_deref(), Some("stm32_i2c"));
        assert_eq!(region(&l1, "exti").base, 0x4001_0400);
        assert!(l1.memory.iter().all(|region| region.name != "gpioi"));
        let alias = parse_config(
            serde_yaml::from_str("name: l\narch: cortex-m\nchip: stm32l1\n").unwrap(),
        )
        .unwrap();
        assert_eq!(alias.chip.as_deref(), Some("stm32l1"));
        assert_eq!(region(&alias, "rcc").peripheral.as_deref(), Some("stm32l1_rcc"));

        let l4 = parse_config(
            serde_yaml::from_str("name: l4\narch: cortex-m\nchip: stm32l4\n").unwrap(),
        )
        .unwrap();
        assert_eq!(l4.chip.as_deref(), Some("stm32l4"));
        assert_eq!(l4.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(region(&l4, "flash").size, 1024 * 1024);
        assert_eq!(region(&l4, "rcc").base, 0x4002_1000);
        assert_eq!(region(&l4, "rcc").peripheral.as_deref(), Some("stm32l4_rcc"));
        assert_eq!(region(&l4, "gpioa").base, 0x4800_0000);
        assert_eq!(region(&l4, "usart1").base, 0x4001_3800);
        assert_eq!(region(&l4, "uart4").base, 0x4000_4C00);
        assert_eq!(region(&l4, "uart5").base, 0x4000_5000);
        assert_eq!(region(&l4, "lpuart1").base, 0x4000_8000);
        assert_eq!(region(&l4, "spi1").base, 0x4001_3000);
        assert_eq!(region(&l4, "spi2").base, 0x4000_3800);
        assert_eq!(region(&l4, "usb").peripheral.as_deref(), Some("stm32_usb_fs"));
        assert_eq!(region(&l4, "usb").base, 0x4000_6800);
        assert_eq!(region(&l4, "usb_pma").base, 0x4000_6C00);
        assert_eq!(num_config(&region(&l4, "usb").config, "irq"), Some(67));
        assert_eq!(num_config(&region(&l4, "usb").config, "pma_stride"), Some(16));

        let f3 = parse_config(
            serde_yaml::from_str("name: f3\narch: cortex-m\nchip: stm32f3\n").unwrap(),
        )
        .unwrap();
        assert_eq!(f3.chip.as_deref(), Some("stm32f3"));
        assert_eq!(region(&f3, "sram").size, 64 * 1024);
        assert_eq!(region(&f3, "dma1").base, 0x4002_0000);
        assert_eq!(region(&f3, "dma1").size, 0x400);
        assert_eq!(
            region(&f3, "dma1").peripheral.as_deref(),
            Some("stm32f1_dma")
        );
        assert_eq!(region(&f3, "spi1").peripheral.as_deref(), Some("stm32_spi"));
        assert_eq!(region(&f3, "spi2").base, 0x4000_3800);
        assert_eq!(num_config(&region(&f3, "usb").config, "irq"), Some(20));
        assert_eq!(num_config(&region(&f3, "usb").config, "pma_stride"), Some(32));
        assert_eq!(
            region(&l4, "uart4").config.get("status_offset"),
            Some(&Value::from(0x1C))
        );

        let sam3 = parse_config(
            serde_yaml::from_str("name: s3\narch: cortex-m\nchip: sam3x\n").unwrap(),
        )
        .unwrap();
        assert_eq!(sam3.cpu.as_deref(), Some("cortex-m3"));
        assert_eq!(region(&sam3, "flash").base, 0x0008_0000);
        assert_eq!(
            (
                region(&sam3, "sram").base,
                region(&sam3, "sram").size,
                region(&sam3, "sram").perms.as_str()
            ),
            (0x2007_0000, 96 * 1024, "rw")
        );
        assert!(region(&sam3, "sram").save);
        assert_eq!(region(&sam3, "pmc").peripheral.as_deref(), Some("sam_pmc"));
        assert_eq!(region(&sam3, "pmc").base, 0x400E_0600);
        assert_eq!(region(&sam3, "uart").peripheral.as_deref(), Some("uart"));
        assert_eq!(num_config(&region(&sam3, "uart").config, "ie_set_offset"), Some(0x08));
        assert_eq!(num_config(&region(&sam3, "uart").config, "txeie_mask"), Some(0x02));
        assert_eq!(region(&sam3, "pmc").size, 0x200);
        assert_eq!(region(&sam3, "uart").base, 0x400E_0800);
        assert_eq!(region(&sam3, "uart").size, 0x200);
        assert_eq!(num_config(&region(&sam3, "uart").config, "rx_irq"), Some(8));
        assert_eq!(region(&sam3, "pioa").size, 0x200);
        assert_eq!(region(&sam3, "piob").base, 0x400E_1000);
        assert_eq!(region(&sam3, "pioc").base, 0x400E_1200);
        assert_eq!(region(&sam3, "piod").base, 0x400E_1400);
        assert_eq!(region(&sam3, "wdt").base, 0x400E_1A50);
        assert_eq!(region(&sam3, "usart3").base, 0x400A_4000);
        assert_eq!(num_config(&region(&sam3, "usart3").config, "rx_irq"), Some(20));

        let samd = parse_config(
            serde_yaml::from_str("name: sd\narch: cortex-m\nchip: samr21\n").unwrap(),
        )
        .unwrap();
        assert_eq!(samd.cpu.as_deref(), Some("cortex-m0"));
        assert_eq!(region(&samd, "flash").base, 0);
        assert_eq!(
            region(&samd, "sysctrl").peripheral.as_deref(),
            Some("sam_sysctrl")
        );
        assert_eq!(region(&samd, "gclk").peripheral.as_deref(), Some("sam_gclk"));
        assert_eq!(region(&samd, "sercom0").base, 0x4200_0800);
        assert_eq!(region(&samd, "sercom5").base, 0x4200_1C00);
        assert_eq!(
            region(&samd, "sercom0").peripheral.as_deref(),
            Some("uart")
        );
        assert_eq!(num_config(&region(&samd, "sercom0").config, "data_offset"), Some(0x28));
        assert_eq!(num_config(&region(&samd, "sercom0").config, "status_offset"), Some(0x18));
        assert_eq!(num_config(&region(&samd, "sercom0").config, "rx_irq"), Some(9));
    }

    #[test]
    fn generic_f407_yaml_loads() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/stm32f407_generic.yaml");
        let cfg = load_config(&path).expect("generic f407 yaml");
        assert_eq!(cfg.chip.as_deref(), Some("stm32f407"));
        assert_eq!(cfg.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(cfg.devices.len(), 1);
        assert_eq!(cfg.devices[0].kind, "spi");
        assert!(region(&cfg, "gpioc").config.contains_key("level_set"));
    }

    fn region<'a>(cfg: &'a MachineConfig, name: &str) -> &'a Region {
        cfg.memory
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    }

    #[test]
    fn unknown_machine_field_is_rejected() {
        let text = "name: t\narch: cortex-m\nmemory:\n  - {name: sram, base: 0x20000000, size: 0x1000, perms: rw}\nextra: 1\n";
        let err = parse_config(serde_yaml::from_str(text).unwrap()).unwrap_err();
        assert!(err.contains("unknown machine field"), "{err}");
    }

    #[test]
    fn board_devices_wire_spi_i2c_and_adc_and_ignore_external_parts() {
        let text = r#"
name: bus
arch: cortex-m
chip: stm32f407
devices:
  - {name: spi_idle, kind: spi, peripheral: spi1, miso: 0x5A}
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x50}
  - {name: other, kind: i2c, peripheral: i2c1, address: 0x51}
  - {name: sense, kind: adc, peripheral: adc, channel: 12, value: 3000}
  - {name: spare, kind: adc, peripheral: adc, channel: 3}
  - {name: nor, kind: spi_nor, peripheral: spi1, cs: PA4, size_kb: 8192, jedec_id: 0xEF4017}
  - {name: card, kind: spi_sd, peripheral: spi1, cs: PA5, size_mb: 32, card_type: sdhc}
  - {name: panel, kind: spi_lcd_st7567, peripheral: spi1, cs: PB12, dc: PB14, sck: PB13, mosi: PB15}
  - {name: rom, kind: i2c_eeprom, peripheral: i2c2, address: 0x50, size_kb: 32, page_size: 64}
  - {name: step, kind: uart_tmc2209, peripheral: usart2, address: 1, single_wire: true}
  - {name: link, kind: uart_rs485, peripheral: usart3, de: PC13, re: tied, baud: 9600, format: 8N1}
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
        assert_eq!(cfg.cpu.as_deref(), Some("cortex-m4f"));
        assert_eq!(cfg.devices.len(), 11);
        let spi = cfg
            .memory
            .iter()
            .find(|region| region.name == "spi1")
            .unwrap();
        assert_eq!(spi.peripheral.as_deref(), Some("stm32_spi"));
        assert_eq!(spi.base, 0x4001_3000);
        assert_eq!(spi.config.get("miso").and_then(|v| v.as_u64()), Some(0x5A));
        assert!(!spi.config.contains_key("spi_devices"));
        let i2c = cfg
            .memory
            .iter()
            .find(|region| region.name == "i2c1")
            .unwrap();
        assert_eq!(i2c.peripheral.as_deref(), Some("stm32_i2c"));
        let addresses = i2c
            .config
            .get("ack_addresses")
            .and_then(|v| v.as_sequence())
            .unwrap();
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].as_u64(), Some(0x50));
        assert_eq!(addresses[1].as_u64(), Some(0x51));
        assert!(!i2c.config.contains_key("i2c_devices"));
        let adc = cfg
            .memory
            .iter()
            .find(|region| region.name == "adc")
            .unwrap();
        assert_eq!(adc.peripheral.as_deref(), Some("stm32_adc"));
        assert_eq!(adc.base, 0x4001_2000);
        assert_eq!(adc.size, 0x400);
        let channels = adc.config.get("channels").unwrap();
        let Value::Mapping(map) = channels else {
            panic!("channels mapping")
        };
        assert_eq!(
            map.get(Value::String("12".into())).and_then(|v| v.as_u64()),
            Some(3000)
        );
        assert_eq!(
            map.get(Value::String("3".into())).and_then(|v| v.as_u64()),
            Some(2048)
        );
        assert!(cfg.memory.iter().any(|region| region.name == "otg_fs"));
        assert!(cfg.memory.iter().any(|region| region.name == "eth"));
        let flash = cfg
            .memory
            .iter()
            .find(|region| region.name == "flash")
            .unwrap();
        assert_eq!(flash.size, 1024 * 1024);
        let uid = cfg
            .seeds
            .iter()
            .find(|(addr, _)| *addr == 0x1FFF_7A10)
            .unwrap();
        assert_eq!(uid.1.len(), 12);

        let f1 = r#"
name: f1bus
arch: cortex-m
chip: stm32f103
devices:
  - {name: spi_idle, kind: spi, peripheral: spi2, miso: 0x11}
  - {name: probe, kind: i2c, peripheral: i2c2, address: 0x20}
"#;
        let f1 = parse_config(serde_yaml::from_str(f1).unwrap()).unwrap();
        let spi2 = f1
            .memory
            .iter()
            .find(|region| region.name == "spi2")
            .unwrap();
        assert_eq!(spi2.config.get("miso").and_then(|v| v.as_u64()), Some(0x11));
        let i2c2 = f1
            .memory
            .iter()
            .find(|region| region.name == "i2c2")
            .unwrap();
        assert_eq!(
            i2c2.config
                .get("ack_addresses")
                .and_then(|v| v.as_sequence())
                .unwrap()[0]
                .as_u64(),
            Some(0x20)
        );

        let f405 = parse_config(
            serde_yaml::from_str("name: a\narch: cortex-m\nchip: stm32f405\n").unwrap(),
        )
        .unwrap();
        assert!(f405.memory.iter().all(|region| region.name != "eth"));
        assert!(f405.memory.iter().all(|region| region.name != "otg_hs"));
        let f429 = parse_config(
            serde_yaml::from_str("name: b\narch: cortex-m\nchip: stm32f429\n").unwrap(),
        )
        .unwrap();
        assert_eq!(
            f429.memory
                .iter()
                .find(|region| region.name == "flash")
                .unwrap()
                .size,
            2048 * 1024
        );
        let missing = r#"
name: missing
arch: cortex-m
chip: stm32f407
devices:
  - {name: gone, kind: spi, peripheral: spi9, miso: 1}
"#;
        let err = parse_config(serde_yaml::from_str(missing).unwrap()).unwrap_err();
        assert!(err.contains("unknown peripheral"), "{err}");

        let example =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/stm32f407_generic.yaml");
        let generic = load_config(&example).expect("generic f407 yaml");
        assert_eq!(generic.chip.as_deref(), Some("stm32f407"));
        let spi1 = generic
            .memory
            .iter()
            .find(|region| region.name == "spi1")
            .unwrap();
        assert_eq!(spi1.config.get("miso").and_then(|v| v.as_u64()), Some(0xFF));
    }

    #[test]
    fn usb_cdc_device_attaches_to_otg_fs() {
        let text = r#"
name: cdc
arch: cortex-m
chip: stm32f407
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs}
  - {name: late, kind: usb_cdc, peripheral: otg_hs, connect_after_us: 250}
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
        let fs = cfg
            .memory
            .iter()
            .find(|region| region.name == "otg_fs")
            .unwrap();
        assert_eq!(fs.size, 0x4_0000);
        assert_eq!(fs.config.get("irq").and_then(Value::as_u64), Some(67));
        assert_eq!(
            fs.config.get("usb_cdc").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            fs.config.get("connect_after_us").and_then(Value::as_u64),
            Some(100_000)
        );
        let hs = cfg
            .memory
            .iter()
            .find(|region| region.name == "otg_hs")
            .unwrap();
        assert_eq!(
            hs.config.get("connect_after_us").and_then(Value::as_u64),
            Some(250)
        );
        let dcmi = cfg
            .memory
            .iter()
            .find(|region| region.name == "dcmi")
            .unwrap();
        assert!(fs.base + fs.size <= dcmi.base);
        let err = parse_config(serde_yaml::from_str(
            "name: bad\narch: cortex-m\nchip: stm32f407\ndevices:\n  - {name: no, kind: usb_cdc, peripheral: spi1}\n",
        ).unwrap())
        .unwrap_err();
        assert!(err.contains("not a USB peripheral"), "{err}");
    }

    #[test]
    fn usb_cdc_fuzz_mode_targets_a_device_and_rejects_a_bare_board() {
        let text = r#"
name: cdc
arch: cortex-m
chip: stm32f407
run: {execution: block, max_instructions: 1000}
fuzz:
  mode: usb_cdc
  peripheral: late
  usb_cdc: {max_size: 32, newline: true}
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs}
  - {name: late, kind: usb_cdc, peripheral: otg_hs, connect_after_us: 0}
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).unwrap();
        let fuzz = cfg.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.mode, "usb_cdc");
        assert_eq!(fuzz.peripheral.as_deref(), Some("late"));
        assert_eq!(fuzz.usb_max, Some(32));
        assert!(fuzz.usb_newline);
        assert!(!fuzz.hang_on_limit);
        let picked = super::usb_cdc_device(fuzz, &cfg.devices).unwrap();
        assert_eq!(picked.name, "late");
        assert_eq!(picked.peripheral, "otg_hs");
        assert_eq!(fuzz.usb_out_ep, None);
        assert!(!fuzz.usb_mux);
        assert!(!fuzz.usb_ep0);
        assert!(fuzz.usb_fallback_uart);

        let strict = parse_config(
            serde_yaml::from_str(
                r#"
name: fs
arch: cortex-m
chip: stm32f407
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs}
fuzz:
  mode: usb_cdc
  usb_cdc: {fallback: none}
"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!strict.fuzz.as_ref().unwrap().usb_fallback_uart);

        let explicit = parse_config(
            serde_yaml::from_str(
                "name: b\narch: cortex-m\nchip: stm32f407\nboot:\n  mode: vector\n  vector_base: 0x08000000\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(explicit.boot.vector_base_set);
        assert_eq!(explicit.boot.vector_base, 0x0800_0000);

        let routed = parse_config(
            serde_yaml::from_str(
                r#"
name: fs
arch: cortex-m
chip: stm32f103
devices:
  - {name: usb_cdc, kind: usb_cdc, peripheral: usb, out_ep: 2, mux: true, ep0: true}
fuzz:
  mode: usb_cdc
  usb_cdc: {max_size: 64, out_ep: 3, mux: true, ep0: true}
"#,
            )
            .unwrap(),
        )
        .unwrap();
        let usb = region(&routed, "usb");
        assert_eq!(usb.config.get("out_ep").and_then(Value::as_u64), Some(2));
        assert_eq!(usb.config.get("mux").and_then(Value::as_bool), Some(true));
        assert_eq!(usb.config.get("ep0").and_then(Value::as_bool), Some(true));
        let fuzz = routed.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.usb_out_ep, Some(3));
        assert!(fuzz.usb_mux);
        assert!(fuzz.usb_ep0);

        let first = r#"
name: cdc
arch: cortex-m
chip: stm32f407
fuzz: {mode: usb_cdc}
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs}
  - {name: late, kind: usb_cdc, peripheral: otg_hs}
"#;
        let cfg = parse_config(serde_yaml::from_str(first).unwrap()).unwrap();
        let fuzz = cfg.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.usb_max, Some(4096));
        assert!(!fuzz.usb_newline);
        let picked = super::usb_cdc_device(fuzz, &cfg.devices).unwrap();
        assert_eq!(picked.name, "console");

        let bare = parse_config(
            serde_yaml::from_str(
                "name: bare\narch: cortex-m\nchip: stm32f407\nfuzz: {mode: usb_cdc}\n",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(
            bare.contains("requires a devices entry of kind usb_cdc"),
            "{bare}"
        );
        let missing = parse_config(serde_yaml::from_str(
            "name: cdc\narch: cortex-m\nchip: stm32f407\nfuzz: {mode: usb_cdc, peripheral: nope}\ndevices:\n  - {name: console, kind: usb_cdc, peripheral: otg_fs}\n",
        ).unwrap())
        .unwrap_err();
        assert!(
            missing.contains("does not match a usb_cdc device"),
            "{missing}"
        );
        let uart = parse_config(serde_yaml::from_str(
            "name: cdc\narch: cortex-m\nchip: stm32f103\nfuzz: {mode: uart, peripheral: usart1, uart: {max_size: 4}}\n",
        ).unwrap())
        .unwrap_err();
        assert!(uart.contains("does not use fuzz.peripheral"), "{uart}");
    }

    #[test]
    fn usb_cdc_accepts_exec_idle_instructions_and_zero_disables() {
        let yaml_on = r#"
name: usb-idle-on
arch: cortex-m
chip: stm32f407
load: {base: 0x08000000}
boot: {mode: vector}
devices:
  - {name: cdc, kind: usb_cdc, peripheral: otg_fs}
run: {execution: block, max_instructions: 10000}
fuzz:
  mode: usb_cdc
  peripheral: cdc
  exec: {max_instructions: 5000, idle_instructions: 7000}
"#;
        let cfg = parse_config(serde_yaml::from_str(yaml_on).expect("yaml")).expect("usb_cdc idle");
        assert_eq!(cfg.fuzz.as_ref().unwrap().exec_idle, Some(7000));

        let yaml_off = yaml_on.replace("idle_instructions: 7000", "idle_instructions: 0");
        let cfg_off = parse_config(serde_yaml::from_str(&yaml_off).expect("yaml")).expect("usb_cdc idle 0");
        assert_eq!(cfg_off.fuzz.as_ref().unwrap().exec_idle, None);
    }

    #[test]
    fn i2c_and_spi_accept_exec_idle_instructions_and_zero_disables() {
        let yaml_on = r#"
name: bus-idle
arch: cortex-m
chip: stm32f407
fuzz:
  mode: i2c
  exec: {max_instructions: 5000, idle_instructions: 7000}
devices:
  - {name: sensor, kind: i2c, peripheral: i2c1, address: 0x50}
"#;
        let cfg = parse_config(serde_yaml::from_str(yaml_on).expect("yaml")).expect("i2c idle");
        assert_eq!(cfg.fuzz.as_ref().unwrap().exec_idle, Some(7000));
        let yaml_off = yaml_on.replace("idle_instructions: 7000", "idle_instructions: 0");
        let cfg_off = parse_config(serde_yaml::from_str(&yaml_off).expect("yaml")).expect("i2c idle 0");
        assert_eq!(cfg_off.fuzz.as_ref().unwrap().exec_idle, None);

        let spi = r#"
name: bus-idle
arch: cortex-m
chip: stm32f407
fuzz:
  mode: spi
  exec: {max_instructions: 5000, idle_instructions: 7000}
devices:
  - {name: bus, kind: spi, peripheral: spi1, miso: 0xFF}
"#;
        let cfg = parse_config(serde_yaml::from_str(spi).expect("yaml")).expect("spi idle");
        assert_eq!(cfg.fuzz.as_ref().unwrap().exec_idle, Some(7000));
        assert!(cfg.fuzz.as_ref().unwrap().auto_dict);
        let omitted = spi.replace(", idle_instructions: 7000", "");
        let cfg_omit = parse_config(serde_yaml::from_str(&omitted).expect("yaml")).expect("omit idle");
        assert_eq!(cfg_omit.fuzz.as_ref().unwrap().exec_idle, None);
    }

    #[test]
    fn fuzz_dictionary_and_auto_dict_parse_from_yaml() {
        let yaml = r#"
name: dict
arch: cortex-m
chip: stm32f407
fuzz:
  mode: uart
  uart: {max_size: 16}
  dictionary: tokens.dict
  auto_dict: false
"#;
        let cfg = parse_config(serde_yaml::from_str(yaml).expect("yaml")).expect("dict yaml");
        let fuzz = cfg.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.dictionary.as_deref(), Some("tokens.dict"));
        assert!(!fuzz.auto_dict);
        assert_eq!(fuzz.exec_idle, None);
    }

    #[test]
    fn i2c_and_spi_fuzz_modes_target_generic_bus_devices() {
        let i2c = r#"
name: bus
arch: cortex-m
chip: stm32f407
fuzz:
  mode: i2c
  i2c: {name: probe, max_size: 32, fallback: 0x11}
devices:
  - {name: other, kind: i2c, peripheral: i2c1, address: 0x50}
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x68}
"#;
        let cfg = parse_config(serde_yaml::from_str(i2c).unwrap()).unwrap();
        let fuzz = cfg.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.mode, "i2c");
        assert_eq!(fuzz.bus_name.as_deref(), Some("probe"));
        assert_eq!(fuzz.bus_max, Some(32));
        assert_eq!(fuzz.bus_fallback, Some(0x11));
        assert!(!fuzz.hang_on_limit);
        let picked = super::bus_fuzz_device(fuzz, &cfg.devices).unwrap();
        assert_eq!(picked.address, Some(0x68));

        let spi = r#"
name: bus
arch: cortex-m
chip: stm32f407
fuzz: {mode: spi}
devices:
  - {name: bus, kind: spi, peripheral: spi1, miso: 0x5A}
"#;
        let cfg = parse_config(serde_yaml::from_str(spi).unwrap()).unwrap();
        let fuzz = cfg.fuzz.as_ref().unwrap();
        assert_eq!(fuzz.mode, "spi");
        assert_eq!(fuzz.bus_max, Some(4096));
        assert_eq!(fuzz.bus_fallback, None);
        let picked = super::bus_fuzz_device(fuzz, &cfg.devices).unwrap();
        assert_eq!(picked.peripheral, "spi1");
        assert_eq!(picked.miso, Some(0x5A));

        let bare = parse_config(
            serde_yaml::from_str("name: bare\narch: cortex-m\nchip: stm32f407\nfuzz: {mode: i2c}\n")
                .unwrap(),
        )
        .unwrap_err();
        assert!(
            bare.contains("requires a devices entry of kind i2c"),
            "{bare}"
        );
        let responder = parse_config(
            serde_yaml::from_str(
                "name: bus\narch: cortex-m\nchip: stm32f407\ndevices:\n  - name: bus\n    kind: spi\n    peripheral: spi1\n    responder:\n      read_mask: 0x80\n      addr_mask: 0x7F\n      echo: true\n      regs: {0x0F: 0x11}\n      forward: [{from: 0x01, to: 0x02}]\n      map: {0x9F: [0x00, 0xEF]}\n",
            )
            .unwrap(),
        )
        .unwrap();
        let spec = responder.devices[0].responder.as_ref().expect("responder");
        assert_eq!(spec.read_mask, 0x80);
        assert_eq!(spec.regs, vec![(0x0F, 0x11)]);
        assert_eq!(spec.forward, vec![(0x01, 0x02)]);
        assert_eq!(spec.map, vec![(0x9F, vec![0x00, 0xEF])]);

        let missing = parse_config(
            serde_yaml::from_str(
                "name: bus\narch: cortex-m\nchip: stm32f407\nfuzz: {mode: spi, spi: {name: nope}}\ndevices:\n  - {name: bus, kind: spi, peripheral: spi1}\n",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(missing.contains("does not match a spi device"), "{missing}");
        let uart = parse_config(
            serde_yaml::from_str(
                "name: bus\narch: cortex-m\nchip: stm32f103\nfuzz: {mode: uart, uart: {max_size: 4}, i2c: {max_size: 4}}\n",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(uart.contains("does not use fuzz.i2c"), "{uart}");
    }

    fn regions_overlap(left: &Region, right: &Region) -> bool {
        let left_end = left.base as u64 + left.size as u64;
        let right_end = right.base as u64 + right.size as u64;
        (left.base as u64) < right_end && (right.base as u64) < left_end
    }

    #[test]
    fn builtin_chip_presets_have_non_overlapping_mmio_windows() {
        let chips = [
            "stm32f103",
            "stm32f103c8",
            "gd32f103",
            "stm32f405",
            "stm32f407",
            "stm32f429",
            "stm32l152",
            "stm32l1",
            "stm32l4",
            "stm32l476",
            "stm32l432",
            "stm32f0",
            "stm32f030",
            "stm32f3",
            "stm32f303",
            "stm32wb",
            "stm32wl",
            "sam3x",
            "sam3x8e",
            "samd21",
            "samd",
            "samr21",
            "kinetis_k64f",
            "mk64f12",
            "lpc1768",
        ];
        for chip in chips {
            let cfg = parse_config(
                serde_yaml::from_str(&format!("name: t\narch: cortex-m\nchip: {chip}\n")).unwrap(),
            )
            .unwrap_or_else(|err| panic!("{chip}: {err}"));
            for (index, left) in cfg.memory.iter().enumerate() {
                for right in cfg.memory.iter().skip(index + 1) {
                    assert!(
                        !regions_overlap(left, right),
                        "{chip}: {} [{:#x}, {:#x}) overlaps {} [{:#x}, {:#x})",
                        left.name,
                        left.base,
                        left.base as u64 + left.size as u64,
                        right.name,
                        right.base,
                        right.base as u64 + right.size as u64
                    );
                }
            }
        }
        let sam3 = parse_config(
            serde_yaml::from_str("name: s3\narch: cortex-m\nchip: sam3x\n").unwrap(),
        )
        .unwrap();
        assert_eq!(region(&sam3, "pmc").base, 0x400E_0600);
        assert_eq!(region(&sam3, "uart").base, 0x400E_0800);
        assert_eq!(num_config(&region(&sam3, "uart").config, "rx_irq"), Some(8));
        assert_eq!(region(&sam3, "pioa").base, 0x400E_0E00);
        assert_eq!(region(&sam3, "piod").base, 0x400E_1400);
        assert_eq!(region(&sam3, "wdt").base, 0x400E_1A50);
        assert_eq!(region(&sam3, "usart3").base, 0x400A_4000);
        assert_eq!(num_config(&region(&sam3, "usart3").config, "rx_irq"), Some(20));
        assert!(!regions_overlap(region(&sam3, "pmc"), region(&sam3, "uart")));
        assert!(!regions_overlap(region(&sam3, "uart"), region(&sam3, "pioa")));
        assert!(!regions_overlap(region(&sam3, "piod"), region(&sam3, "wdt")));

        let wb = parse_config(
            serde_yaml::from_str("name: wb\narch: cortex-m\nchip: stm32wb\n").unwrap(),
        )
        .unwrap();
        assert_eq!(region(&wb, "exti").base, 0x5800_0800);
        assert_eq!(region(&wb, "exti").size, 0x400);
        assert_eq!(num_config(&region(&wb, "usart1").config, "rx_irq"), Some(36));
        assert_eq!(num_config(&region(&wb, "usart2").config, "rx_irq"), Some(38));
        assert_eq!(num_config(&region(&wb, "lpuart1").config, "rx_irq"), Some(37));
        assert_eq!(region(&wb, "spi1").base, 0x4001_3000);
        assert_eq!(region(&wb, "spi2").base, 0x4000_3800);
        assert_eq!(num_config(&region(&wb, "usb").config, "irq"), Some(20));
        assert_eq!(num_config(&region(&wb, "usb").config, "pma_stride"), Some(16));
        assert_eq!(region(&wb, "usb").base, 0x4000_6800);
        assert_eq!(region(&wb, "usb_pma").base, 0x4000_6C00);
        assert!(region(&wb, "exti").base <= 0x5800_0880);
        assert!(0x5800_0880 < region(&wb, "exti").base + region(&wb, "exti").size);

        let wl = parse_config(
            serde_yaml::from_str("name: wl\narch: cortex-m\nchip: stm32wl\n").unwrap(),
        )
        .unwrap();
        assert_eq!(region(&wl, "exti").base, 0x5800_0800);
        assert_eq!(num_config(&region(&wl, "usart1").config, "rx_irq"), Some(36));
        assert_eq!(num_config(&region(&wl, "usart2").config, "rx_irq"), Some(37));
        assert_eq!(num_config(&region(&wl, "lpuart1").config, "rx_irq"), Some(38));
        assert_eq!(region(&wb, "hsem").base, 0x5800_1400);
        assert_eq!(region(&wb, "hsem").size, 0x400);
        assert_eq!(region(&wb, "hsem").peripheral.as_deref(), Some("stm32_hsem"));
        assert_eq!(region(&wb, "rng").base, 0x5800_1000);
        assert_eq!(region(&wb, "rng").peripheral.as_deref(), Some("stm32_rng"));
        assert_eq!(region(&wl, "hsem").base, 0x5800_1400);
        assert_eq!(region(&wl, "hsem").peripheral.as_deref(), Some("stm32_hsem"));
        assert_eq!(
            num_config(&region(&wb, "usart1").config, "rx_data_offset"),
            Some(0x24)
        );
        assert_eq!(
            num_config(&region(&wb, "usart1").config, "data_offset"),
            Some(0x28)
        );
        assert_eq!(region(&wl, "spi1").base, 0x4001_3000);
        assert_eq!(region(&wl, "spi2").base, 0x4000_3800);
        assert!(wl.memory.iter().all(|region| region.name != "usb"));

        let f3 = parse_config(
            serde_yaml::from_str("name: f3\narch: cortex-m\nchip: stm32f3\n").unwrap(),
        )
        .unwrap();
        assert_eq!(region(&f3, "dma1").base, 0x4002_0000);
        assert_eq!(region(&f3, "dma1").peripheral.as_deref(), Some("stm32f1_dma"));
        assert_eq!(num_config(&region(&f3, "dma1").config, "channels"), Some(7));
        assert_eq!(num_config(&region(&f3, "dma1").config, "irq_base"), Some(11));
        assert_eq!(
            num_config(&region(&f3, "usart1").config, "rx_data_offset"),
            Some(0x24)
        );

        let f0 = parse_config(
            serde_yaml::from_str("name: f0\narch: cortex-m\nchip: stm32f0\n").unwrap(),
        )
        .unwrap();
        assert_eq!(region(&f0, "spi1").base, 0x4001_3000);
        assert_eq!(region(&f0, "spi2").base, 0x4000_3800);
        assert_eq!(num_config(&region(&f0, "usb").config, "irq"), Some(31));
        assert_eq!(num_config(&region(&f0, "usb").config, "pma_stride"), Some(16));
        assert_eq!(region(&f0, "usb").base, 0x4000_5C00);
        assert_eq!(region(&f0, "usb_pma").base, 0x4000_6000);
        assert_eq!(region(&f3, "usb").base, 0x4000_5C00);
        assert_eq!(region(&f3, "usb_pma").base, 0x4000_6000);
    }

    #[test]
    fn usb_fs_mmio_and_pma_bases_follow_the_chip_family() {
        let cases = [
            ("stm32f0", 0x4000_5C00u32, 0x4000_6000u32, 31u64, 16u64),
            ("stm32f103", 0x4000_5C00, 0x4000_6000, 20, 32),
            ("stm32f3", 0x4000_5C00, 0x4000_6000, 20, 32),
            ("stm32l4", 0x4000_6800, 0x4000_6C00, 67, 16),
            ("stm32wb", 0x4000_6800, 0x4000_6C00, 20, 16),
        ];
        for (chip, usb, pma, irq, stride) in cases {
            let cfg = parse_config(
                serde_yaml::from_str(&format!("name: usb\narch: cortex-m\nchip: {chip}\n")).unwrap(),
            )
            .unwrap();
            assert_eq!(region(&cfg, "usb").base, usb, "{chip} USB FS");
            assert_eq!(region(&cfg, "usb_pma").base, pma, "{chip} PMA");
            assert_eq!(
                region(&cfg, "usb").peripheral.as_deref(),
                Some("stm32_usb_fs"),
                "{chip}"
            );
            assert_eq!(
                num_config(&region(&cfg, "usb").config, "irq"),
                Some(irq as u32),
                "{chip} IRQ"
            );
            assert_eq!(
                num_config(&region(&cfg, "usb").config, "pma_stride"),
                Some(stride as u32),
                "{chip} PMA stride"
            );
        }
    }

    #[test]
    fn serial_irq_maps_follow_the_chip_nvic_table() {
        let l4 = parse_config(
            serde_yaml::from_str("name: l4\narch: cortex-m\nchip: stm32l4\n").unwrap(),
        )
        .unwrap();
        assert_eq!(num_config(&region(&l4, "usart1").config, "rx_irq"), Some(37));
        assert_eq!(num_config(&region(&l4, "usart2").config, "rx_irq"), Some(38));
        assert_eq!(num_config(&region(&l4, "lpuart1").config, "rx_irq"), Some(70));

        let wb = parse_config(
            serde_yaml::from_str("name: wb\narch: cortex-m\nchip: stm32wb\n").unwrap(),
        )
        .unwrap();
        assert_eq!(num_config(&region(&wb, "usart1").config, "rx_irq"), Some(36));
        assert_eq!(num_config(&region(&wb, "lpuart1").config, "rx_irq"), Some(37));

        let wl = parse_config(
            serde_yaml::from_str("name: wl\narch: cortex-m\nchip: stm32wl\n").unwrap(),
        )
        .unwrap();
        assert_eq!(num_config(&region(&wl, "usart1").config, "rx_irq"), Some(36));
        assert_eq!(num_config(&region(&wl, "usart2").config, "rx_irq"), Some(37));
        assert_eq!(num_config(&region(&wl, "lpuart1").config, "rx_irq"), Some(38));
    }

    #[test]
    fn overlapping_peripheral_windows_are_rejected() {
        let text = r#"
name: overlap
arch: cortex-m
memory:
  - {name: flash, base: 0x08000000, size: 0x1000, perms: rx}
  - {name: sram, base: 0x20000000, size: 0x1000, perms: rw}
  - {name: slot_a, base: 0x40000000, size: 0x400, perms: rw, peripheral: stm32_mmio}
  - {name: slot_b, base: 0x40000200, size: 0x400, perms: rw, peripheral: stm32_mmio}
run:
  timeout_ms: 10
"#;
        let err = parse_config(serde_yaml::from_str(text).unwrap()).unwrap_err();
        assert!(err.contains("overlap"), "{err}");
        assert!(err.contains("slot_a"), "{err}");
        assert!(err.contains("slot_b"), "{err}");
    }

    fn covers(cfg: &MachineConfig, addr: u32) -> bool {
        cfg.memory.iter().any(|region| {
            region.save
                && region.perms.contains('w')
                && addr >= region.base
                && addr < region.base.saturating_add(region.size)
        })
    }

    #[test]
    fn sam3x_and_sam3x8e_map_sram0_sram1_at_0x20070000() {
        for chip in ["sam3x", "sam3x8e"] {
            let cfg = parse_config(
                serde_yaml::from_str(&format!("name: s3\narch: cortex-m\nchip: {chip}\n")).unwrap(),
            )
            .unwrap();
            let sram = region(&cfg, "sram");
            assert_eq!((sram.base, sram.size), (0x2007_0000, 96 * 1024), "{chip}");
            assert!(sram.save, "{chip}");
            assert!(covers(&cfg, 0x2007_0000), "{chip}");
            assert!(covers(&cfg, 0x2008_7FFC), "{chip}");
            assert!(!covers(&cfg, 0x2000_0000), "{chip}");
        }
    }

    #[test]
    fn firmware_sram_registration_covers_unmapped_writable_span_and_stack() {
        let mut cfg = parse_config(
            serde_yaml::from_str(
                "name: t\narch: cortex-m\nchip: stm32f103\nload:\n  base: 0x08000000\n",
            )
            .unwrap(),
        )
        .unwrap();
        let before = cfg.memory.len();
        assert!(covers(&cfg, 0x2000_0000));
        assert!(!covers(&cfg, 0x2007_0000));

        let mut flash = vec![0u8; 16];
        flash[0..4].copy_from_slice(&0x2008_8000u32.to_le_bytes());
        flash[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        let loaded = crate::firmware::load_firmware(&flash, 0x0800_0000).unwrap();
        register_firmware_sram(&mut cfg, &flash, &loaded, 0x0800_0000).unwrap();
        assert!(covers(&cfg, 0x2007_0000), "{:?}", cfg.memory);
        assert!(covers(&cfg, 0x2008_7FFC), "{:?}", cfg.memory);
        assert!(cfg.memory.len() > before);
        let auto: Vec<_> = cfg
            .memory
            .iter()
            .filter(|region| region.name.starts_with("sram_auto"))
            .collect();
        assert!(!auto.is_empty());
        assert!(auto
            .iter()
            .all(|region| region.save && region.perms.contains('w')));

        let again = cfg.memory.len();
        register_firmware_sram(&mut cfg, &flash, &loaded, 0x0800_0000).unwrap();
        assert_eq!(
            cfg.memory.len(),
            again,
            "already-covered SRAM must not duplicate"
        );
    }

    #[test]
    fn firmware_sram_registration_leaves_covered_and_non_sram_addresses_alone() {
        let mut cfg = parse_config(
            serde_yaml::from_str("name: t\narch: cortex-m\nchip: stm32f103\n").unwrap(),
        )
        .unwrap();
        let before: Vec<(String, u32, u32)> = cfg
            .memory
            .iter()
            .map(|region| (region.name.clone(), region.base, region.size))
            .collect();
        let mut flash = vec![0u8; 16];
        flash[0..4].copy_from_slice(&0x2000_2000u32.to_le_bytes());
        flash[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        let loaded = crate::firmware::load_firmware(&flash, 0x0800_0000).unwrap();
        register_firmware_sram(&mut cfg, &flash, &loaded, 0x0800_0000).unwrap();
        let after: Vec<(String, u32, u32)> = cfg
            .memory
            .iter()
            .map(|region| (region.name.clone(), region.base, region.size))
            .collect();
        assert_eq!(before, after);

        let mut peri = vec![0u8; 16];
        peri[0..4].copy_from_slice(&0x4000_1000u32.to_le_bytes());
        peri[4..8].copy_from_slice(&0x0800_0101u32.to_le_bytes());
        let loaded = crate::firmware::load_firmware(&peri, 0x0800_0000).unwrap();
        register_firmware_sram(&mut cfg, &peri, &loaded, 0x0800_0000).unwrap();
        assert!(
            cfg.memory.iter().all(|region| region.base != 0x4000_0000
                || region.peripheral.is_some()
                || region.name != "sram_auto"),
            "{:?}",
            cfg.memory
        );
        assert!(!covers(&cfg, 0x4000_0FFC));
    }

    #[test]
    fn parses_generic_register_and_descriptor_dma_channels() {
        let yaml = r#"
name: dma_test
arch: cortex-m
memory:
  - name: flash
    base: 0x08000000
    size: 0x10000
    perms: rx
  - name: sram
    base: 0x20000000
    size: 0x10000
    perms: rw
dma_channels:
  - periph_addr: 0x40020014
    len_reg: 0x4002000c
    ram_addr: 0x20001000
    len: 64
    dir: p2m
  - periph_addr: 0x4002900c
    ram_addr: 0x20002000
    len: 1524
    dir: p2m
    kind: desc_chain
    desc_base: 0x20001200
    desc_stride: 16
    desc_count: 4
    buf_ptr_offset: 8
    next_ptr_offset: 12
    len_offset: 4
    len_mask: 0x00001fff
    len_shift: 0
    status_offset: 0
    own_mask: 0x80000000
    rx_len_offset: 0
    rx_len_mask: 0x3fff0000
    rx_len_shift: 16
    status_set_mask: 0x00000300
    trigger_reg: 0x40029008
    irq: 61
"#;
        let cfg = load_config_str(yaml).expect("parse dma_channels");
        assert_eq!(cfg.dma_channels.len(), 2);
        assert_eq!(cfg.dma_channels[0].kind, "reg");
        assert_eq!(cfg.dma_channels[0].ram_addr, 0x2000_1000);
        assert_eq!(cfg.dma_channels[0].len, 64);

        let r2 = &cfg.dma_channels[1];
        assert_eq!(r2.kind, "desc_chain");
        assert_eq!(r2.desc_base, 0x2000_1200);
        assert_eq!(r2.desc_stride, 16);
        assert_eq!(r2.desc_count, 4);
        assert_eq!(r2.buf_ptr_offset, 8);
        assert_eq!(r2.next_ptr_offset, Some(12));
        assert_eq!(r2.len_offset, Some(4));
        assert_eq!(r2.len_mask, 0x1FFF);
        assert_eq!(r2.status_offset, Some(0));
        assert_eq!(r2.own_mask, 0x8000_0000);
        assert_eq!(r2.trigger_reg, 0x4002_9008);
        assert_eq!(r2.irq, Some(61));
        assert_eq!(r2.rx_len_offset, Some(0));
        assert_eq!(r2.rx_len_mask, 0x3FFF_0000);
        assert_eq!(r2.rx_len_shift, 16);
        assert_eq!(r2.status_set_mask, 0x0000_0300);
    }

    #[test]
    fn rejects_invalid_dma_channel_irq_shifts_dir_and_kind() {
        let base = "name: bad
arch: cortex-m
chip: cortex-m
load:
  base: 0x08000000
boot:
  mode: vector
  vector_base: 0x08000000
dma_channels:
";
        let cases = [
            format!("{base}  - periph_addr: 0x40020014
    irq: 240
"),
            format!("{base}  - periph_addr: 0x40020014
    irq: 70000
"),
            format!("{base}  - periph_addr: 0x40020014
    len_shift: 32
"),
            format!("{base}  - periph_addr: 0x40020014
    rx_len_shift: 64
"),
            format!("{base}  - periph_addr: 0x40020014
    dir: bogus
"),
            format!("{base}  - periph_addr: 0x40020014
    kind: bogus
"),
        ];
        for yaml in &cases {
            assert!(
                load_config_str(yaml).is_err(),
                "expected error for invalid dma_channels config:
{yaml}"
            );
        }
    }
}
