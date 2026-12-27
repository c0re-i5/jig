/* SPDX-License-Identifier: MIT */
//! Standalone Cortex-M campaign: YAML machine, cold boot, checkpoint, replay.
//!
//! The memory map matches `Stm32F1.build` or `Stm32F4.build`. Claimed
//! peripherals are the set `rustcore._claim_kind` keeps in `jig-core`, plus
//! the F4 boot blocks (PWR, FLASH, SYSCFG, watchdogs, RTC, CRC, DMA, OTG
//! reset, DBGMCU). The step gate is the x86_64
//! trampoline, so a return block does not leave the process. WFI, WFE, SVC,
//! IT, the instruction cap, and halt addresses are handled here.

use std::collections::BTreeMap;
use std::os::raw::c_void;
use std::time::Instant;

use jig_core::{
    Engine, EngineRuntimeSnap, FpuState, JigAdcF4State, JigAdcInfo, JigAdcState, JigBind, JigCell,
    JigConfig, JigCpu, JigDmaInfo, JigDwtState, JigGpioInfo, JigI2cState, JigNvic, JigRccInfo,
    JigSpiState, JigSystickState, JigTickInfo, JigTimInfo, JigUsartInfo, JigUsartState, StepGate,
    UsbFsSnap, UsbSnap, DEFAULT_CONNECT_US, DEFAULT_IRQ,
};
use serde_yaml::Value;

use crate::cmplog::{self, CmpTrace, LoggedCmp};
use crate::config::{perm_uc, MachineConfig, Region};
use crate::fault::FaultRecord;
use crate::unicorn_ffi::{
    self, check, uc_close, uc_emu_start, uc_hook_add, uc_hook_del, uc_mem_map, uc_mem_protect,
    uc_mem_read, uc_mem_write, uc_open, uc_query, uc_reg_read, uc_reg_write,
};
use crate::MAP_SIZE;

/// Block addresses and MMIO addresses seen during a stall sample, each
/// paired with how many times it was hit.
pub(crate) type StallSample = (Vec<(u32, u64)>, Vec<(u32, u64)>);

const PAGE: u32 = 0x1000;
const SCS: u32 = 0xE000_E000;

#[derive(Clone, Debug)]
pub struct BootReport {
    pub checkpoint_pc: u32,
    pub boot_instructions: u64,
    pub boot_fallbacks: Vec<u32>,
    pub boot_slow: u64,
    pub boot_ms: f64,
    pub status: String,
    pub boot_warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SeedReport {
    pub status: String,
    pub detail: String,
    pub instructions: u64,
    pub edges: usize,
    pub wall_ms: f64,
    pub fallbacks: u64,
    pub slow: u64,
    pub pc: u32,
    pub tx: Vec<u8>,
    /// Set only when `status` is `fault`. The fast path does not read it.
    pub fault: Option<FaultRecord>,
}

struct Host {
    eng: *mut Engine,
    fallbacks: Vec<u32>,
    slow: u64,
    read_default: u32,
    action_log: bool,
    flash_alias_size: u32,
    flash_alias_pending: Vec<(u32, u8, [u8; 8])>,
    flash_alias_replay: bool,
}

#[derive(Clone, Copy)]
enum DevKind {
    Usart,
    Cells,
    SysTick,
    Dwt,
    Adc,
    Tim,
    Spi,
    I2c,
    AdcF4,
    Usb,
    UsbFs,
}

#[derive(Clone)]
pub enum DevSnap {
    Usart {
        state: JigUsartState,
        ctrl: Vec<JigCell>,
        tx: Vec<u8>,
        rx: Vec<u8>,
    },
    Cells(Vec<JigCell>),
    Tick(JigSystickState),
    Dwt(JigDwtState),
    Adc {
        state: JigAdcState,
        seq: Vec<u32>,
        cells: Vec<JigCell>,
    },
    Tim {
        acc: u64,
        cells: Vec<JigCell>,
    },
    Spi {
        state: JigSpiState,
        cells: Vec<JigCell>,
        resp: Vec<u8>,
    },
    I2c {
        state: JigI2cState,
        cells: Vec<JigCell>,
    },
    AdcF4 {
        state: JigAdcF4State,
        cells: Vec<JigCell>,
    },
    Usb(Box<UsbSnap>),
    UsbFs(Box<UsbFsSnap>),
}

#[derive(Clone)]
pub struct GuestSnap {
    pub regs: Vec<(u32, u64)>,
    pub nvic: JigNvic,
    pub it_end: u32,
    pub devices: Vec<DevSnap>,
    pub fpu: FpuState,
    pub runtime: EngineRuntimeSnap,
    pub rams: Vec<(u32, Vec<u8>)>,
    pub writable_flash_pages: Vec<u32>,
}

/// One writable RAM window captured at the checkpoint. Dirty granules are
/// copied back from `bytes` on each restore; a miss rewrites the whole window.
struct SavedRam {
    base: u32,
    bytes: Vec<u8>,
}

pub struct Campaign {
    uc: *mut c_void,
    eng: Box<Engine>,
    #[allow(dead_code)]
    gate: StepGate,
    host: Box<Host>,
    edges: Box<[u8; MAP_SIZE]>,
    rams: Vec<SavedRam>,
    sram_base: u32,
    snap: GuestSnap,
    /// Set by `restore`. The next `execute` loads `snap.it_end` and clears
    /// this. Boot chunks that did not restore keep the engine's `it_end`.
    resume_snapshot: bool,
    kinds: Vec<DevKind>,
    all_uarts: Vec<(String, u32)>,
    all_buses: Vec<(String, u32)>,
    all_usbs: Vec<String>,
    writable_flash_pages: Vec<u32>,
    vector_base: u32,
    boot_warnings: Vec<String>,
    cpuid: u32,
    boot_mode_vector: bool,
    boot_sp: Option<u32>,
    boot_entry: Option<u32>,
    initial_devices: Vec<DevSnap>,
    uart: Option<u32>,
    uart_max: usize,
    /// Ordinal passed to `usb_cdc_ready` / `usb_cdc_push_out` / `usb_cdc_drain_in`.
    usb: Option<u32>,
    usb_name: String,
    usb_max: usize,
    usb_newline: bool,
    /// SPI or I2C device index that consumes the testcase. `None` on UART/USB.
    bus: Option<u32>,
    bus_max: usize,
    bus_fallback: u8,
    bus_address: Option<u32>,
    exec_max: u64,
    exec_timeout_ms: u64,
    exec_idle: Option<u64>,
    rejoin: u32,
    cpi: u32,
    cpu_hz: u32,
    denom: u32,
    virtual_us: u32,
    hold: u32,
    poll_enabled: u32,
    poll_threshold: u32,
    fpu: u32,
    hang_on_limit: bool,
    crash_pcs: Vec<u32>,
    campaign_deadline: Option<Instant>,
    /// Non-zero while a tracing pass holds `UC_HOOK_CODE`. Havoc leaves this at 0.
    cmp_hook: u64,
    pub boot: BootReport,
}

impl Campaign {
    pub fn boot(config: &MachineConfig, firmware: &[u8]) -> Result<Self, String> {
        Self::boot_with_dirty(config, firmware, true)
    }

    /// Cold-boot a campaign. `install_dirty` defaults to true through [`Campaign::boot`].
    /// Pass `false` when the caller restores RAM without the write-dirty hook.
    pub fn boot_with_dirty(
        config: &MachineConfig,
        firmware: &[u8],
        install_dirty: bool,
    ) -> Result<Self, String> {
        let started = Instant::now();
        let mut campaign = Self::boot_raw(config, firmware, install_dirty)?;
        let fuzz = config.fuzz.as_ref();
        let mode = fuzz.map(|f| f.checkpoint_mode.as_str()).unwrap_or("boot");
        let stop = match mode {
            "instructions" => {
                let count = fuzz
                    .and_then(|f| f.checkpoint_instructions)
                    .ok_or("checkpoint instructions missing")?;
                campaign.execute(count, config.run.timeout_ms.max(0) as u64, None, false)?
            }
            "banner" => {
                let idle = fuzz
                    .and_then(|f| f.checkpoint_idle)
                    .ok_or("banner checkpoint needs idle_instructions")?;
                let cap = fuzz
                    .and_then(|f| f.checkpoint_max)
                    .unwrap_or(config.run.max_instructions.max(0) as u64);
                let stop = campaign.execute(
                    cap,
                    config.run.timeout_ms.max(0) as u64,
                    Some(idle),
                    false,
                )?;
                if stop.status != "halted" {
                    return Err(format!(
                        "banner checkpoint did not go quiet ({status}: {detail})",
                        status = stop.status,
                        detail = stop.detail
                    ));
                }
                stop
            }
            _ if campaign.usb.is_some() => {
                let cap = config.run.max_instructions.max(0) as u64;
                let timeout = config.run.timeout_ms.max(0) as u64;
                campaign.boot_until_usb(cap, timeout)?
            }
            _ => RunStop {
                status: "boot".into(),
                detail: String::new(),
                instructions: 0,
                pc: read_reg(campaign.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32,
            },
        };
        if mode == "instructions" {
            let wanted = fuzz.and_then(|f| f.checkpoint_instructions).unwrap_or(0);
            // The run cap and the checkpoint can be the same count. Reaching
            // that count is success even when the wall timeout expires on the
            // same slice, as long as the guest did not fault or halt early.
            let reached = stop.instructions >= wanted
                && stop.status != "fault"
                && stop.status != "halted";
            if !reached {
                return Err(format!(
                    "instructions checkpoint stopped after {} instructions ({}: {}), wanted {}",
                    stop.instructions, stop.status, stop.detail, wanted
                ));
            }
        }
        if let Some(index) = campaign.usb {
            if !campaign.eng.usb_cdc_ready(index as usize) {
                let diagnostic = format!(
                    "usb cdc on {} did not enumerate by the checkpoint after {} instructions ({status}: {detail})",
                    campaign.usb_name,
                    stop.instructions,
                    status = stop.status,
                    detail = stop.detail
                );
                let allow_uart = config
                    .fuzz
                    .as_ref()
                    .map(|fuzz| fuzz.usb_fallback_uart)
                    .unwrap_or(true);
                if allow_uart {
                    if let Some(uart_name) = campaign.active_uart_after_boot() {
                        let warning =
                            format!("{diagnostic}; falling back to active uart {uart_name}");
                        eprintln!("jig-libafl: {warning}");
                        campaign.boot_warnings.push(warning);
                        campaign.fallback_to_uart(&uart_name, config)?;
                    } else {
                        return Err(diagnostic);
                    }
                } else {
                    return Err(diagnostic);
                }
            } else {
                let _ = campaign.eng.usb_cdc_drain_in(index as usize);
            }
        }
        campaign.capture()?;
        campaign.eng.irq_finish(stop.status == "fault");
        campaign.boot = BootReport {
            checkpoint_pc: stop.pc,
            boot_instructions: stop.instructions,
            boot_fallbacks: campaign.host.fallbacks.clone(),
            boot_slow: campaign.host.slow,
            boot_ms: started.elapsed().as_secs_f64() * 1000.0,
            status: stop.status,
            boot_warnings: campaign.boot_warnings.clone(),
        };
        Ok(campaign)
    }

    pub(crate) fn boot_raw(
        config: &MachineConfig,
        firmware: &[u8],
        install_dirty: bool,
    ) -> Result<Self, String> {
        if config.arch != "cortex-m" {
            return Err(format!(
                "standalone runner supports cortex-m, not {}",
                config.arch
            ));
        }
        if config.run.execution != "block" {
            return Err("standalone runner needs run.execution block".to_string());
        }
        if config.chip.is_some() && !supported_chip(config.chip.as_deref()) {
            return Err(
                "standalone runner needs chip stm32f103, stm32f103c8, gd32f103, stm32f405, stm32f407, stm32f429, stm32l152, stm32l1, stm32l4, stm32l476, stm32l432, stm32f0, stm32f030, stm32f3, stm32f303, stm32wb, stm32wl, sam3x, sam3x8e, samd21, samd, samr21, kinetis_k64f, mk64f12, lpc1768, lpc1769, or lpc17xx"
                    .to_string(),
            );
        }
        if config.chip.is_none() && config.memory.is_empty() {
            return Err("standalone runner needs a chip profile or an explicit memory map".to_string());
        }
        let loaded = crate::firmware::load_firmware(firmware, config.load_base)?;
        let load_base = loaded.base;
        let image = &loaded.image;
        let mut vector_base = if loaded.format != crate::firmware::FirmwareFormat::RawBin
            && config.boot.vector_base == config.load_base
        {
            load_base
        } else {
            config.boot.vector_base
        };
        let mut boot_warnings = Vec::new();
        if config.boot.mode == "vector"
            && !crate::firmware::vector_table_valid(&loaded, vector_base)
        {
            if config.boot.vector_base_set {
                boot_warnings.push(format!(
                    "boot.vector_base {vector_base:#010x} is not a plausible Cortex-M vector table"
                ));
            } else if let Some(found) = crate::firmware::detect_vector_table(&loaded) {
                if crate::firmware::vector_table_valid(&loaded, found.address) {
                    vector_base = found.address;
                }
            }
        }
        if config.boot.mode == "vector"
            && crate::firmware::reset_target_zeroed(&loaded, vector_base)
        {
            boot_warnings.push(format!(
                "reset target from vector table {vector_base:#010x} points into zeroed memory"
            ));
        }
        for warning in &boot_warnings {
            eprintln!("jig-libafl: {warning}");
        }
        let mut prepared = config.clone();
        crate::config::register_firmware_sram(&mut prepared, firmware, &loaded, vector_base)?;
        let config = &prepared;
        let mut uc = std::ptr::null_mut();
        let mode = unicorn_ffi::UC_MODE_THUMB
            | unicorn_ffi::UC_MODE_MCLASS
            | unicorn_ffi::UC_MODE_LITTLE_ENDIAN;
        check(
            unsafe { uc_open(unicorn_ffi::UC_ARCH_ARM, mode, &mut uc) },
            "uc_open",
        )?;
        let cpu_name = config.cpu.as_deref().unwrap_or("cortex-m3");
        let cpu = unicorn_ffi::arm_cpu(cpu_name)
            .ok_or_else(|| format!("cpu {cpu_name} is not a known cortex-m model"))?;
        check(
            unsafe { unicorn_ffi::uc_ctl(uc, unicorn_ffi::ctl_set_cpu_model(), cpu.model) },
            "uc_ctl_set_cpu_model",
        )?;
        if let Err(err) = map_machine(uc, config) {
            unsafe { uc_close(uc) };
            return Err(err);
        }
        let flash = config
            .memory
            .iter()
            .find(|r| r.name == "flash")
            .ok_or("chip map has no flash")?;
        let flash_start = u64::from(flash.base);
        let flash_end = flash_start + u64::from(flash.size);
        let img_start = u64::from(load_base);
        let img_end = img_start + image.len() as u64;
        if img_start < flash_start || img_end > flash_end {
            unsafe { uc_close(uc) };
            return Err(format!(
                "firmware ({img_start:#010x}..{img_end:#010x}, {} bytes) does not fit in flash ({flash_start:#010x}..{flash_end:#010x})",
                image.len(),
            ));
        }
        fill_erased_flash(uc, config)?;
        write_mem(uc, load_base, image)?;
        mirror_flash_alias(uc, config, load_base, image)?;
        for (addr, blob) in &config.seeds {
            write_mem(uc, *addr, blob)?;
        }
        seed_unclaimed(uc, config)?;
        protect(uc, config)?;

        let mut eng = Box::new(Engine::new());
        eng.set_install_dirty(install_dirty);
        let gate = StepGate::reserve()?;
        let flash_alias_size = config
            .memory
            .iter()
            .find(|region| region.name == "flash_alias")
            .map(|region| region.size)
            .unwrap_or(0);
        let mut host = Box::new(Host {
            flash_alias_size,
            eng: std::ptr::null_mut(),
            fallbacks: Vec::new(),
            slow: 0,
            read_default: config.unmapped.read_default,
            action_log: config.unmapped.action == "log",
            flash_alias_pending: Vec::new(),
            flash_alias_replay: false,
        });
        host.eng = eng.as_mut() as *mut Engine;
        let host_ptr = host.as_mut() as *mut Host;
        eng.cbs.slow = fn_addr(on_slow as *const ());
        eng.cbs.mmio = fn_addr(on_mmio as *const ());
        eng.cbs.flush = fn_addr(flush_tlb as *const ());
        eng.cbs.user = host_ptr as *mut c_void;
        eng.hostless = true;
        eng.halt_bkpt = config.run.halt_on_bkpt;
        eng.set_svc_nop(&config.run.svc_nop.iter().copied().collect::<Vec<_>>());
        eng.bind(&JigBind {
            uc: uc as u64,
            mem_read: fn_addr(unicorn_ffi::uc_mem_read as *const ()),
            mem_write: fn_addr(unicorn_ffi::uc_mem_write as *const ()),
            reg_read: fn_addr(unicorn_ffi::uc_reg_read as *const ()),
            reg_write: fn_addr(unicorn_ffi::uc_reg_write as *const ()),
            hook_add: fn_addr(unicorn_ffi::uc_hook_add as *const ()),
            emu_stop: fn_addr(unicorn_ffi::uc_emu_stop as *const ()),
            reg_sp: unicorn_ffi::UC_ARM_REG_SP,
            reg_msp: unicorn_ffi::UC_ARM_REG_MSP,
            reg_psp: unicorn_ffi::UC_ARM_REG_PSP,
            reg_xpsr: unicorn_ffi::UC_ARM_REG_XPSR,
            reg_primask: unicorn_ffi::UC_ARM_REG_PRIMASK,
            reg_basepri: unicorn_ffi::UC_ARM_REG_BASEPRI,
            reg_faultmask: unicorn_ffi::UC_ARM_REG_FAULTMASK,
            reg_pc: unicorn_ffi::UC_ARM_REG_PC,
            gate: gate.py_flag_addr(),
            step_gate: gate.step_flag_addr(),
            reg_lr: unicorn_ffi::UC_ARM_REG_LR,
            reg_control: unicorn_ffi::UC_ARM_REG_CONTROL,
            reg_r0: unicorn_ffi::UC_ARM_REG_R0,
        });
        // No instruction hook is installed. The step gate would register a
        // whole-space code hook, and the translator then calls it before every
        // guest instruction even while the gate is disarmed. Exception returns
        // are recovered from the magic return address instead, and `WFI` /
        // `WFE` stop emulation on their own.
        eng.disable_step_gate();
        eng.set_flash_window(flash.base, flash.size);
        let sram = config
            .memory
            .iter()
            .find(|r| r.name == "sram")
            .ok_or("chip map has no sram")?;
        let Claimed {
            uart,
            uarts,
            kinds,
            usbs,
            buses,
        } = claim(&mut eng, config)?;
        if let Some(fuzz) = config.fuzz.as_ref() {
            if fuzz.mode == "usb_cdc" {
                if let Ok(dev) = crate::config::usb_cdc_device(fuzz, &config.devices) {
                    if let Some(ordinal) = usbs.iter().position(|name| name == &dev.peripheral) {
                        let out_ep = fuzz.usb_out_ep.or(dev.usb_out_ep);
                        let mux = fuzz.usb_mux || dev.usb_mux;
                        let ep0 = fuzz.usb_ep0 || dev.usb_ep0 || mux;
                        if out_ep.is_some() || mux || ep0 {
                            eng.usb_fs_configure(ordinal, out_ep, mux, ep0);
                        }
                    }
                }
            }
        }
        let rams = config
            .memory
            .iter()
            .filter(|region| region.save)
            .map(|region| SavedRam {
                base: region.base,
                bytes: vec![0u8; region.size as usize],
            })
            .collect();
        if !eng.install_block(unicorn_ffi::UC_HOOK_BLOCK) {
            unsafe { uc_close(uc) };
            return Err("uc_hook_add rejected the block hook".to_string());
        }
        hook_devices(&mut eng, config)?;
        let eng_ptr = eng.as_mut() as *mut Engine as *mut c_void;
        if !eng.install_hook_user(
            unicorn_ffi::UC_HOOK_INTR,
            on_intr as *mut c_void,
            eng_ptr,
            1,
            0,
        ) {
            unsafe { uc_close(uc) };
            return Err("uc_hook_add rejected the interrupt hook".to_string());
        }
        if !eng.install_hook_user(
            unicorn_ffi::UC_HOOK_MEM_UNMAPPED,
            on_mem_fault as *mut c_void,
            host_ptr as *mut c_void,
            1,
            0,
        ) {
            unsafe { uc_close(uc) };
            return Err("uc_hook_add rejected the unmapped hook".to_string());
        }
        if !eng.install_hook_user(
            unicorn_ffi::UC_HOOK_MEM_PROT,
            on_mem_fault as *mut c_void,
            host_ptr as *mut c_void,
            1,
            0,
        ) {
            unsafe { uc_close(uc) };
            return Err("uc_hook_add rejected the protection hook".to_string());
        }
        if flash_alias_size > 0 {
            let flash_end = u64::from(flash.base) + u64::from(flash.size) - 1;
            if !eng.install_hook_user(
                unicorn_ffi::UC_HOOK_MEM_WRITE,
                on_flash_write as *mut c_void,
                host_ptr as *mut c_void,
                u64::from(flash.base),
                flash_end,
            ) {
                unsafe { uc_close(uc) };
                return Err("uc_hook_add rejected the flash alias hook".to_string());
            }
        }
        let fuzz = config.fuzz.as_ref();
        let (exec_max, exec_timeout_ms, exec_idle, hang_on_limit, uart_max, crash_pcs) = match fuzz
        {
            Some(fuzz) => (
                fuzz.exec_max_instructions
                    .unwrap_or(config.run.max_instructions)
                    .max(0) as u64,
                fuzz.exec_timeout_ms.unwrap_or(config.run.timeout_ms).max(0) as u64,
                fuzz.exec_idle,
                fuzz.hang_on_limit,
                fuzz.uart_max.unwrap_or(0),
                fuzz.crash_addresses.clone(),
            ),
            None => (
                config.run.max_instructions.max(0) as u64,
                config.run.timeout_ms.max(0) as u64,
                None,
                true,
                0,
                Vec::new(),
            ),
        };
        let mode_name = fuzz.map(|item| item.mode.as_str());
        let (uart_index, usb_index, usb_name, usb_max, usb_newline) = match mode_name {
            Some("uart") => {
                let Some(index) = uart else {
                    unsafe { uc_close(uc) };
                    return Err("fuzz.uart does not name a USART on this chip".to_string());
                };
                (Some(index), None, String::new(), 0, false)
            }
            Some("usb_cdc") => {
                let fuzz = fuzz.expect("usb_cdc mode has a fuzz section");
                let dev = match crate::config::usb_cdc_device(fuzz, &config.devices) {
                    Ok(dev) => dev,
                    Err(err) => {
                        unsafe { uc_close(uc) };
                        return Err(err);
                    }
                };
                let Some(ordinal) = usbs.iter().position(|name| name == &dev.peripheral) else {
                    unsafe { uc_close(uc) };
                    return Err(format!(
                        "fuzz.mode usb_cdc device {} is not attached to a USB peripheral",
                        dev.name
                    ));
                };
                (
                    None,
                    Some(ordinal as u32),
                    dev.peripheral.clone(),
                    fuzz.usb_max.unwrap_or(4096),
                    fuzz.usb_newline,
                )
            }
            _ => (uart, None, String::new(), 0, false),
        };
        let (bus_index, bus_max, bus_fallback, bus_address) = match mode_name {
            Some("i2c") | Some("spi") => {
                let fuzz = fuzz.expect("bus feed mode has a fuzz section");
                let dev = match crate::config::bus_fuzz_device(fuzz, &config.devices) {
                    Ok(dev) => dev,
                    Err(err) => {
                        unsafe { uc_close(uc) };
                        return Err(err);
                    }
                };
                let Some((_, index)) = buses.iter().find(|(name, _)| name == &dev.peripheral)
                else {
                    unsafe { uc_close(uc) };
                    return Err(format!(
                        "fuzz.mode {} device {} is not attached to a modeled {} peripheral",
                        fuzz.mode, dev.name, fuzz.mode
                    ));
                };
                let fallback = fuzz.bus_fallback.unwrap_or_else(|| {
                    if fuzz.mode == "spi" {
                        dev.miso.unwrap_or(0xFF)
                    } else {
                        0xFF
                    }
                }) as u8;
                let address = if fuzz.mode == "i2c" {
                    dev.address
                } else {
                    None
                };
                (
                    Some(*index),
                    fuzz.bus_max.unwrap_or(4096),
                    fallback,
                    address,
                )
            }
            _ => (None, 0, 0xFF, None),
        };
        boot_cpu(uc, config, vector_base)?;
        let vtor = vector_base & 0xFFFF_FF80;
        eng.load_nvic(&clean_nvic(vtor, cpu.cpuid));
        eng.reset_fpu(cpu.fpu);
        let enabled = u32::from(config.run.irq_policy);
        eng.irq_load(&[], &[], &[], enabled, 8, 32);
        eng.set_halts(&config.run.halt_addresses, false);
        eng.soft_reset_limit = if config.run.halt_on_reset {
            0
        } else if config.run.max_resets <= 0 {
            4
        } else {
            (config.run.max_resets as u32).min(16)
        };
        let initial_devices = snap_devices(&eng, &kinds);

        let fpu_state = eng.store_fpu();
        let campaign = Campaign {
            uc,
            eng,
            gate,
            host,
            edges: Box::new([0; MAP_SIZE]),
            rams,
            sram_base: sram.base,
            snap: GuestSnap {
                regs: Vec::new(),
                nvic: clean_nvic(vtor, cpu.cpuid),
                it_end: 0,
                devices: Vec::new(),
                fpu: fpu_state,
                runtime: EngineRuntimeSnap::empty(),
                rams: Vec::new(),
                writable_flash_pages: Vec::new(),
            },
            resume_snapshot: false,
            kinds,
            all_uarts: uarts,
            all_buses: buses.clone(),
            all_usbs: usbs,
            writable_flash_pages: Vec::new(),
            vector_base,
            boot_warnings,
            cpuid: cpu.cpuid,
            boot_mode_vector: config.boot.mode == "vector",
            boot_sp: config.boot.sp,
            boot_entry: config.boot.entry,
            initial_devices,
            uart: uart_index,
            uart_max,
            usb: usb_index,
            usb_name,
            usb_max,
            usb_newline,
            bus: bus_index,
            bus_max,
            bus_fallback,
            bus_address,
            exec_max,
            exec_timeout_ms,
            exec_idle,
            rejoin: u32::from(config.run.block_rejoin),
            cpi: config.clock.cycles_per_instruction.max(1),
            cpu_hz: config
                .memory
                .iter()
                .find(|region| region.name == "rcc")
                .and_then(|region| num(&region.config, "hsi_hz"))
                .unwrap_or(config.clock.cpu_hz)
                .max(1),
            denom: 1_000_000u32.saturating_mul(config.clock.instructions_per_us.max(1)),
            virtual_us: u32::from(config.clock.virtual_us),
            hold: u32::from(
                config
                    .clock
                    .hold_in_handler
                    .unwrap_or(config.clock.virtual_us),
            ),
            poll_enabled: u32::from(config.poll.enabled),
            poll_threshold: config.poll.threshold.max(2),
            fpu: u32::from(cpu.fpu),
            hang_on_limit,
            crash_pcs,
            campaign_deadline: None,
            cmp_hook: 0,
            boot: BootReport {
                checkpoint_pc: 0,
                boot_instructions: 0,
                boot_fallbacks: Vec::new(),
                boot_slow: 0,
                boot_ms: 0.0,
                status: "boot".into(),
                boot_warnings: Vec::new(),
            },
        };
        Ok(campaign)
    }

    pub(crate) fn probe_step(
        &mut self,
        insns: u64,
        timeout_ms: u64,
    ) -> Result<(String, String, u64, u32), String> {
        let stop = self.execute(insns, timeout_ms, None, false)?;
        Ok((stop.status, stop.detail, stop.instructions, stop.pc))
    }

    pub(crate) fn drain_all_uarts(&mut self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for (name, index) in &self.all_uarts {
            let bytes = copy_queue(&self.eng, *index, true);
            if !bytes.is_empty() {
                let mut state = usart_zero();
                self.eng.store_usart(*index, &mut state);
                let nctrl = self.eng.usart_ctrls(*index, std::ptr::null_mut(), 0).max(0) as usize;
                let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
                if nctrl > 0 {
                    self.eng
                        .usart_ctrls(*index, ctrl.as_mut_ptr(), nctrl as u32);
                }
                let rx = copy_queue(&self.eng, *index, false);
                let _ = self.eng.load_usart(*index, &state, &ctrl, &[], &rx);
                out.push((name.clone(), bytes));
            }
        }
        out
    }

    pub(crate) fn poll_usb_ready(&mut self) -> Vec<(String, bool, Vec<u8>)> {
        let mut out = Vec::new();
        for (idx, name) in self.all_usbs.iter().enumerate() {
            let ready = self.eng.usb_cdc_ready(idx);
            let banner = if ready {
                self.eng.usb_cdc_drain_in(idx)
            } else {
                Vec::new()
            };
            out.push((name.clone(), ready, banner));
        }
        out
    }

    /// Probe-only: acknowledge every nonzero 7-bit address on modeled I2C buses.
    pub(crate) fn enable_i2c_discovery(&mut self) {
        for (_, index) in &self.all_buses {
            if matches!(self.kinds.get(*index as usize), Some(DevKind::I2c)) {
                self.eng.set_i2c_ack_all(*index, true);
            }
        }
    }

    /// `(name, xfers, sorted_7bit_addrs)` for each I2C bus that saw an address phase.
    pub(crate) fn active_i2c(&self) -> Vec<(String, u32, Vec<u8>)> {
        let mut out = Vec::new();
        for (name, index) in &self.all_buses {
            if !matches!(self.kinds.get(*index as usize), Some(DevKind::I2c)) {
                continue;
            }
            let (xfers, seen) = self.eng.i2c_activity(*index);
            if xfers == 0 {
                continue;
            }
            let mut addresses = Vec::new();
            for addr in 0..128u8 {
                if seen & (1u128 << addr) != 0 {
                    addresses.push(addr);
                }
            }
            out.push((name.clone(), xfers, addresses));
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    /// Transfer counts from dedicated SPI controllers and USART windows in SPI master mode.
    pub(crate) fn active_spi(&self) -> Vec<(String, u32)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for (name, index) in self.all_uarts.iter().chain(self.all_buses.iter()) {
            if !seen.insert(name.clone()) {
                continue;
            }
            let xfers = self.eng.spi_xfers(*index);
            if xfers > 0 {
                out.push((name.clone(), xfers));
            }
        }
        out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    /// True when firmware has written a USB connect register.
    pub(crate) fn usb_touched(&self) -> bool {
        (0..self.all_usbs.len()).any(|index| self.eng.usb_touched(index))
    }

    /// `(name, receiver_on, rx_irq, status_polls, rx_reads)` for every UART.
    pub(crate) fn uart_rx_snapshot(&self) -> Vec<(String, bool, bool, u32, u32)> {
        let mut out = Vec::new();
        for (name, index) in &self.all_uarts {
            let (receiver, rxneie, polls) = self.eng.usart_rx_active(*index);
            let reads = self.eng.usart_rx_reads(*index);
            out.push((name.clone(), receiver, rxneie, polls, reads));
        }
        out
    }

    #[allow(dead_code)]
    pub(crate) fn soft_resets_used(&self) -> u32 {
        self.eng.soft_resets_used
    }

    fn perform_soft_reset(&mut self) -> Result<(), String> {
        let (sp, entry) = if self.boot_mode_vector {
            let mut buf = [0u8; 8];
            read_mem(self.uc, self.vector_base, &mut buf)?;
            let sp = u32::from_le_bytes(buf[0..4].try_into().unwrap());
            let entry = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            (sp, entry)
        } else {
            (
                self.boot_sp.ok_or("boot.sp missing")?,
                self.boot_entry.ok_or("boot.entry missing")?,
            )
        };
        for reg in 0..13 {
            write_reg(self.uc, unicorn_ffi::UC_ARM_REG_R0 + reg, 0)?;
        }
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_CONTROL, 0)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_PRIMASK, 0)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_BASEPRI, 0)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_FAULTMASK, 0)?;
        let sp = (sp & !3) as u64;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_MSP, sp)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_SP, sp)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_PSP, 0)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_LR, 0xFFFF_FFFF)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_XPSR, 1 << 24)?;
        write_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC, (entry & !1) as u64)?;
        self.eng
            .load_nvic(&clean_nvic(self.vector_base & 0xFFFF_FF80, self.cpuid));
        self.eng.reset_fpu(self.fpu != 0);
        restore_devices_inner(&mut self.eng, &self.initial_devices, true);
        self.eng.mark_rcc_soft_reset();
        self.eng.reset_soft_cpu_state();
        unsafe {
            unicorn_ffi::uc_ctl(self.uc, unicorn_ffi::ctl_flush_tlb());
        }
        Ok(())
    }

    pub(crate) fn boot_fallbacks(&self) -> &[u32] {
        &self.host.fallbacks
    }

    pub(crate) fn sample_stall(
        &mut self,
        insns: u64,
        timeout_ms: u64,
    ) -> Result<StallSample, String> {
        #[derive(Default)]
        struct Sample {
            pcs: BTreeMap<u32, u64>,
            mmio: BTreeMap<u32, u64>,
        }
        extern "C" fn on_sample_block(
            _uc: *mut c_void,
            address: u64,
            _size: u32,
            user: *mut c_void,
        ) {
            if user.is_null() {
                return;
            }
            let sample = unsafe { &mut *(user as *mut Sample) };
            *sample.pcs.entry(address as u32).or_insert(0) += 1;
        }
        extern "C" fn on_sample_mmio(
            _uc: *mut c_void,
            _kind: i32,
            address: u64,
            _size: i32,
            _value: i64,
            user: *mut c_void,
        ) {
            if user.is_null() {
                return;
            }
            let sample = unsafe { &mut *(user as *mut Sample) };
            *sample.mmio.entry(address as u32).or_insert(0) += 1;
        }

        let mut sample = Box::new(Sample::default());
        let user = sample.as_mut() as *mut Sample as *mut c_void;
        let mut h_block: u64 = 0;
        let mut h_mmio: u64 = 0;
        unsafe {
            let _ = uc_hook_add(
                self.uc,
                &mut h_block,
                unicorn_ffi::UC_HOOK_BLOCK,
                on_sample_block as *mut c_void,
                user,
                1,
                0,
            );
            let _ = uc_hook_add(
                self.uc,
                &mut h_mmio,
                unicorn_ffi::UC_HOOK_MEM_READ,
                on_sample_mmio as *mut c_void,
                user,
                0x4000_0000,
                0x5FFF_FFFF,
            );
            unicorn_ffi::uc_ctl(self.uc, unicorn_ffi::ctl_flush_tb());
        }
        let res = self.execute(insns, timeout_ms, None, false);
        unsafe {
            if h_block != 0 {
                let _ = uc_hook_del(self.uc, h_block);
            }
            if h_mmio != 0 {
                let _ = uc_hook_del(self.uc, h_mmio);
            }
            unicorn_ffi::uc_ctl(self.uc, unicorn_ffi::ctl_flush_tb());
        }
        res?;
        let mut pcs: Vec<(u32, u64)> = sample.pcs.into_iter().collect();
        pcs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        pcs.truncate(8);
        let mut mmio: Vec<(u32, u64)> = sample.mmio.into_iter().collect();
        mmio.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        mmio.truncate(8);
        Ok((pcs, mmio))
    }

    /// Override the per-input idle-instruction early-exit window (`None` disables).
    pub fn set_exec_idle(&mut self, idle: Option<u64>) {
        self.exec_idle = idle.filter(|&n| n > 0);
    }

    /// UART, USB CDC, I2C, or SPI channel that idle-instruction halt can watch.
    pub fn has_idle_channel(&self) -> bool {
        self.uart.is_some() || self.usb.is_some() || self.bus.is_some()
    }

    /// Unicorn handle used by the campaign watchdog to interrupt a hung slice.
    pub fn unicorn_handle(&self) -> usize {
        self.uc as usize
    }

    /// Number of flash program attempts and erase requests seen so far.
    /// Monotonic across snapshot restores.
    pub fn flash_mutations(&self) -> u64 {
        self.eng.flash_mutations
    }

    /// Mutable engine for library callers that drive hooks or snapshots directly.
    pub fn engine_mut(&mut self) -> &mut Engine {
        &mut self.eng
    }

    /// Registered RAM windows as `(base, size)` pairs.
    pub fn ram_regions(&self) -> Vec<(u32, u32)> {
        self.eng.ram_regions()
    }

    /// Copy RAM window `idx` into `dst`. `dst` must hold the whole window.
    pub fn read_ram_into(&self, idx: usize, dst: &mut [u8]) -> Result<(), String> {
        let regions = self.eng.ram_regions();
        let Some(&(base, size)) = regions.get(idx) else {
            return Err(format!("ram region {idx} is not registered"));
        };
        if dst.len() < size as usize {
            return Err(format!(
                "ram region {idx} needs {size} bytes, destination holds {}",
                dst.len()
            ));
        }
        read_mem(self.uc, base, &mut dst[..size as usize])
    }

    /// Write `data` into the RAM window at `base`, starting at `offset`.
    pub fn write_ram_slice(&mut self, base: u32, offset: u32, data: &[u8]) -> Result<(), String> {
        let Some(&(region_base, size)) = self
            .eng
            .ram_regions()
            .iter()
            .find(|(region_base, _)| *region_base == base)
        else {
            return Err(format!("ram window {base:#x} is not registered"));
        };
        let end = offset
            .checked_add(data.len() as u32)
            .ok_or_else(|| "ram write overflows the window".to_string())?;
        if end > size {
            return Err(format!(
                "ram write {offset:#x}+{} exceeds window {region_base:#x}+{size:#x}",
                data.len()
            ));
        }
        write_mem(self.uc, region_base.wrapping_add(offset), data)?;
        self.eng.mark_dirty(region_base.wrapping_add(offset), data.len() as u32);
        Ok(())
    }

    /// Capture registers, devices, RAM, flash pages, and engine runtime state.
    pub fn capture_snapshot(&self) -> Result<GuestSnap, String> {
        let mut rams = Vec::with_capacity(self.rams.len());
        for ram in &self.rams {
            let mut bytes = vec![0u8; ram.bytes.len()];
            read_mem(self.uc, ram.base, &mut bytes)?;
            rams.push((ram.base, bytes));
        }
        let mut regs = read_regs(self.uc)?;
        if self.fpu != 0 {
            regs.extend(read_fpu_regs(self.uc)?);
        }
        let mut nvic = clean_nvic(self.vector_base & 0xFFFF_FF80, self.cpuid);
        self.eng.store_nvic(&mut nvic);
        let mut cpu = zero_cpu();
        self.eng.store_cpu(&mut cpu);
        Ok(GuestSnap {
            regs,
            nvic,
            it_end: cpu.it_end,
            devices: snap_devices(&self.eng, &self.kinds),
            fpu: self.eng.store_fpu(),
            runtime: self.eng.snapshot_runtime_state(),
            rams,
            writable_flash_pages: self.writable_flash_pages.clone(),
        })
    }

    /// Restore a snapshot captured by [`Campaign::capture_snapshot`].
    pub fn restore_snapshot(&mut self, snap: &GuestSnap) -> Result<(), String> {
        for &(reg, value) in &snap.regs {
            write_reg(self.uc, reg, value)?;
        }
        for (base, bytes) in &snap.rams {
            write_mem(self.uc, *base, bytes)?;
            if let Some(saved) = self.rams.iter_mut().find(|ram| ram.base == *base) {
                if saved.bytes.len() == bytes.len() {
                    saved.bytes.copy_from_slice(bytes);
                    let baseline = saved.bytes.as_ptr() as u64;
                    self.eng.set_baseline(*base, baseline);
                }
            }
        }
        self.eng.load_nvic(&snap.nvic);
        self.eng.load_fpu(&snap.fpu);
        restore_devices(&mut self.eng, &snap.devices);
        self.eng.restore_runtime_state(&snap.runtime);
        if self.eng.take_flash_close() || !self.writable_flash_pages.is_empty() {
            for page in self.writable_flash_pages.drain(..) {
                on_flash_protect(self.uc, page, PAGE, false);
            }
            self.eng.flash_pages_open = false;
        }
        for &page in &snap.writable_flash_pages {
            on_flash_protect(self.uc, page, PAGE, true);
            self.writable_flash_pages.push(page);
        }
        if !self.writable_flash_pages.is_empty() {
            self.eng.flash_pages_open = true;
        }
        self.eng.soft_resets_used = 0;
        self.resume_snapshot = false;
        Ok(())
    }

    /// Ask Unicorn to leave `uc_emu_start`. Safe to call from the watchdog thread.
    pub fn interrupt_emulation(&self) {
        if !self.uc.is_null() {
            unsafe {
                unicorn_ffi::uc_emu_stop(self.uc);
            }
        }
    }

    /// Wall-clock campaign deadline. `None` leaves per-exec timeouts unchanged.
    pub fn set_campaign_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.campaign_deadline = deadline;
    }

    /// True only during [`Campaign::exec_traced`], while the code hook is installed.
    pub fn cmp_hook_installed(&self) -> bool {
        self.cmp_hook != 0
    }

    /// One traced replay. The Thumb code hook is installed for this call and
    /// removed before it returns, including when execution fails.
    pub fn exec_traced(&mut self, input: &[u8]) -> Result<(SeedReport, Vec<LoggedCmp>), String> {
        let mut trace = CmpTrace::default();
        let trace_ptr = &mut trace as *mut CmpTrace;
        self.install_cmp_hook(trace_ptr)?;
        let result = self.exec_one(input);
        self.remove_cmp_hook();
        result.map(|report| (report, trace.take()))
    }

    /// Normal execution. No per-instruction hook is installed on this path.
    pub fn exec_one(&mut self, input: &[u8]) -> Result<SeedReport, String> {
        let started = Instant::now();
        self.restore()?;
        if let Some(index) = self.uart {
            let input = if self.uart_max > 0 && input.len() > self.uart_max {
                &input[..self.uart_max]
            } else {
                input
            };
            let DevSnap::Usart {
                state, ctrl, tx, ..
            } = &self.snap.devices[index as usize]
            else {
                return Err("fuzz uart snapshot is not a USART".to_string());
            };
            let mut state = JigUsartState {
                tx_dropped: state.tx_dropped,
                armed: state.armed,
                phase: state.phase,
                txe: state.txe,
                tc: state.tc,
                txe_line: state.txe_line,
                tc_line: state.tc_line,
                quiet: state.quiet,
                nctrl: state.nctrl,
            };
            state.armed = 0;
            if !self.eng.load_usart(index, &state, ctrl, tx, input) {
                return Err("load_usart rejected the seed".to_string());
            }
        }
        if let Some(index) = self.usb {
            let framed = frame_usb(input, self.usb_max, self.usb_newline);
            if !self.eng.usb_cdc_push_out(index as usize, &framed)
                && !self.eng.usb_cdc_ready(index as usize)
            {
                return Err(format!(
                    "usb cdc on {} rejected the input; the host is not ready",
                    self.usb_name
                ));
            }
        }
        if let Some(index) = self.bus {
            let input = if self.bus_max > 0 && input.len() > self.bus_max {
                &input[..self.bus_max]
            } else {
                input
            };
            if !self
                .eng
                .arm_bus_feed(index, input, self.bus_fallback, self.bus_address)
            {
                return Err("bus feed rejected the seed".to_string());
            }
        }
        let idle = self.exec_idle;
        let stop = self.execute(self.exec_max, self.exec_timeout_ms, idle, true)?;
        self.eng.irq_finish(stop.status == "fault");
        let tx = if let Some(index) = self.usb {
            self.eng.usb_cdc_drain_in(index as usize)
        } else {
            self.uart
                .map(|index| copy_queue(&self.eng, index, true))
                .unwrap_or_default()
        };
        let status =
            if stop.status == "fault" || self.crash_pcs.iter().any(|pc| pc & !1 == stop.pc & !1) {
                "fault".to_string()
            } else if stop.status == "timeout"
                || (stop.status == "instruction_limit" && self.hang_on_limit)
            {
                "timeout".to_string()
            } else {
                stop.status.clone()
            };
        let fallbacks = self.host.fallbacks.len() as u64;
        // Registers are read only after a guest fault. A normal exec returns
        // with the PC already sampled in `execute`.
        let fault = if status == "fault" {
            Some(self.fault_record(stop.pc, &stop.detail, fallbacks)?)
        } else {
            None
        };
        Ok(SeedReport {
            status,
            detail: stop.detail,
            instructions: stop.instructions,
            edges: edge_count(&self.edges[..]),
            wall_ms: started.elapsed().as_secs_f64() * 1000.0,
            fallbacks,
            slow: self.host.slow,
            pc: stop.pc,
            tx,
            fault,
        })
    }

    /// Run `input` from the currently loaded guest state.
    ///
    /// Unlike [`Campaign::exec_one`], this does not restore the post-boot
    /// checkpoint first. Input is injected into the live UART, USB, or bus
    /// channel, then the same execute and report path runs.
    pub fn exec_from_current_state(&mut self, input: &[u8]) -> Result<SeedReport, String> {
        let started = Instant::now();
        self.resume_snapshot = false;
        if let Some(index) = self.uart {
            let input = if self.uart_max > 0 && input.len() > self.uart_max {
                &input[..self.uart_max]
            } else {
                input
            };
            let mut state = usart_zero();
            if !self.eng.store_usart(index, &mut state) {
                return Err("fuzz uart is not a USART".to_string());
            }
            let nctrl = self.eng.usart_ctrls(index, std::ptr::null_mut(), 0).max(0) as usize;
            let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
            if nctrl > 0 {
                self.eng
                    .usart_ctrls(index, ctrl.as_mut_ptr(), nctrl as u32);
            }
            let tx = copy_queue(&self.eng, index, true);
            state.armed = 0;
            if !self.eng.load_usart(index, &state, &ctrl, &tx, input) {
                return Err("load_usart rejected the seed".to_string());
            }
        }
        if let Some(index) = self.usb {
            let framed = frame_usb(input, self.usb_max, self.usb_newline);
            if !self.eng.usb_cdc_push_out(index as usize, &framed)
                && !self.eng.usb_cdc_ready(index as usize)
            {
                return Err(format!(
                    "usb cdc on {} rejected the input; the host is not ready",
                    self.usb_name
                ));
            }
        }
        if let Some(index) = self.bus {
            let input = if self.bus_max > 0 && input.len() > self.bus_max {
                &input[..self.bus_max]
            } else {
                input
            };
            if !self
                .eng
                .arm_bus_feed(index, input, self.bus_fallback, self.bus_address)
            {
                return Err("bus feed rejected the seed".to_string());
            }
        }
        let idle = self.exec_idle;
        let stop = self.execute(self.exec_max, self.exec_timeout_ms, idle, true)?;
        self.eng.irq_finish(stop.status == "fault");
        let tx = if let Some(index) = self.usb {
            self.eng.usb_cdc_drain_in(index as usize)
        } else {
            self.uart
                .map(|index| copy_queue(&self.eng, index, true))
                .unwrap_or_default()
        };
        let status =
            if stop.status == "fault" || self.crash_pcs.iter().any(|pc| pc & !1 == stop.pc & !1) {
                "fault".to_string()
            } else if stop.status == "timeout"
                || (stop.status == "instruction_limit" && self.hang_on_limit)
            {
                "timeout".to_string()
            } else {
                stop.status.clone()
            };
        let fallbacks = self.host.fallbacks.len() as u64;
        let fault = if status == "fault" {
            Some(self.fault_record(stop.pc, &stop.detail, fallbacks)?)
        } else {
            None
        };
        Ok(SeedReport {
            status,
            detail: stop.detail,
            instructions: stop.instructions,
            edges: edge_count(&self.edges[..]),
            wall_ms: started.elapsed().as_secs_f64() * 1000.0,
            fallbacks,
            slow: self.host.slow,
            pc: stop.pc,
            tx,
            fault,
        })
    }

    pub fn read_bytes(&self, addr: u32, len: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; len];
        read_mem(self.uc, addr, &mut buf)?;
        Ok(buf)
    }

    fn fault_record(&self, pc: u32, detail: &str, fallbacks: u64) -> Result<FaultRecord, String> {
        let stored = read_regs(self.uc)?;
        let mut regs = [0u32; 13];
        let mut lr = 0u32;
        let mut sp = 0u32;
        let mut xpsr = 0u32;
        for (index, value) in stored.iter().take(13).enumerate() {
            regs[index] = value.1 as u32;
        }
        for (id, value) in &stored {
            let value = *value as u32;
            if *id == unicorn_ffi::UC_ARM_REG_LR {
                lr = value;
            } else if *id == unicorn_ffi::UC_ARM_REG_SP {
                sp = value;
            } else if *id == unicorn_ffi::UC_ARM_REG_XPSR {
                xpsr = value;
            }
        }
        Ok(FaultRecord::capture(
            pc, lr, sp, xpsr, regs, detail, fallbacks,
        ))
    }

    pub fn sysclk(&self) -> u32 {
        self.eng.sysclk()
    }

    /// True after the CDC host has finished enumeration on the fuzz target.
    pub fn usb_cdc_ready(&self) -> bool {
        self.usb
            .is_some_and(|index| self.eng.usb_cdc_ready(index as usize))
    }

    /// Resolved Cortex-M vector table base used for this boot.
    pub fn vector_base(&self) -> u32 {
        self.vector_base
    }

    /// UART selected for fuzz input, including a USB CDC fallback.
    pub fn fuzz_uart(&self) -> Option<u32> {
        self.uart
    }

    fn active_uart_after_boot(&mut self) -> Option<String> {
        let mut best: Option<(String, usize)> = None;
        for (name, bytes) in self.drain_all_uarts() {
            let printable = bytes
                .iter()
                .copied()
                .filter(|byte| (0x20..=0x7e).contains(byte))
                .count();
            if printable == 0 {
                continue;
            }
            let total = bytes.len();
            match &best {
                Some((_, best_total)) if *best_total >= total => {}
                _ => best = Some((name, total)),
            }
        }
        if let Some((name, _)) = best {
            return Some(name);
        }
        let mut rx: Vec<(String, bool, u32, u32)> = self
            .uart_rx_snapshot()
            .into_iter()
            .filter(|(_, receiver, rxneie, polls, reads)| {
                *receiver && (*rxneie || *polls > 0 || *reads > 0) && (*reads > 0 || *polls > 0)
            })
            .map(|(name, _, rxneie, polls, reads)| (name, rxneie, polls, reads))
            .collect();
        rx.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(&b.0))
        });
        rx.into_iter().next().map(|(name, _, _, _)| name)
    }

    fn fallback_to_uart(&mut self, name: &str, config: &MachineConfig) -> Result<(), String> {
        let Some((_, index)) = self.all_uarts.iter().find(|(uart, _)| uart == name) else {
            return Err(format!("active uart {name} is not mapped"));
        };
        self.uart = Some(*index);
        self.usb = None;
        if self.uart_max == 0 {
            self.uart_max = config
                .fuzz
                .as_ref()
                .and_then(|fuzz| fuzz.usb_max)
                .unwrap_or(4096);
        }
        Ok(())
    }

    pub fn sram_u32(&self, offset: u32) -> Result<u32, String> {
        let mut buf = [0u8; 4];
        read_mem(self.uc, self.sram_base + offset, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    pub fn edge_ptr(&mut self) -> *mut u8 {
        self.edges.as_mut_ptr()
    }

    /// Edge map from the execution that just returned.
    pub fn coverage(&self) -> &[u8] {
        &self.edges[..]
    }

    /// One execution with a code hook installed for the call and removed before return.
    pub fn exec_code_hook(
        &mut self,
        input: &[u8],
        callback: *mut c_void,
        user: *mut c_void,
    ) -> Result<SeedReport, String> {
        self.install_code_hook(callback, user)?;
        let result = self.exec_one(input);
        self.remove_cmp_hook();
        result
    }

    fn install_cmp_hook(&mut self, trace: *mut CmpTrace) -> Result<(), String> {
        self.install_code_hook(
            cmplog::on_cmp_code as *const () as *mut c_void,
            trace.cast(),
        )
    }

    fn install_code_hook(
        &mut self,
        callback: *mut c_void,
        user: *mut c_void,
    ) -> Result<(), String> {
        self.remove_cmp_hook();
        let mut handle = 0u64;
        let status = unsafe {
            uc_hook_add(
                self.uc,
                &mut handle,
                unicorn_ffi::UC_HOOK_CODE,
                callback,
                user,
                1,
                0,
            )
        };
        if status != unicorn_ffi::UC_ERR_OK || handle == 0 {
            return Err(format!("uc_hook_add rejected the code hook ({status})"));
        }
        self.cmp_hook = handle;
        self.flush_translations();
        Ok(())
    }

    fn remove_cmp_hook(&mut self) {
        if self.cmp_hook == 0 || self.uc.is_null() {
            self.cmp_hook = 0;
            return;
        }
        unsafe { uc_hook_del(self.uc, self.cmp_hook) };
        self.cmp_hook = 0;
        // Translated blocks from the trace still call the code hook until
        // they are dropped. Havoc must not keep that hook.
        self.flush_translations();
    }

    fn flush_translations(&self) {
        if self.uc.is_null() {
            return;
        }
        unsafe { unicorn_ffi::uc_ctl(self.uc, unicorn_ffi::ctl_flush_tb()) };
    }

    fn flush_flash_alias(&mut self) -> Result<(), String> {
        for (alias, size, buf) in self.host.flash_alias_pending.drain(..) {
            write_mem(self.uc, alias, &buf[..size as usize])?;
        }
        Ok(())
    }

    fn execute(
        &mut self,
        max_instructions: u64,
        timeout_ms: u64,
        idle: Option<u64>,
        check_edges: bool,
    ) -> Result<RunStop, String> {
        self.eng.configure(&JigConfig {
            block_rejoin: self.rejoin,
            virtual_us: self.virtual_us,
            hold: self.hold,
            fpu: self.fpu,
            cpi: self.cpi,
            cpu_hz: self.cpu_hz,
            denom: self.denom,
            max_instructions,
            trace_limit: 0,
            poll_enabled: self.poll_enabled,
            poll_threshold: self.poll_threshold,
        });
        self.eng.arm_run();
        self.eng.hostless = true;
        self.eng.irq_begin();
        self.host.fallbacks.clear();
        self.host.slow = 0;
        self.edges.fill(0);
        self.edges[0] = 1;
        self.eng
            .set_coverage(self.edges.as_mut_ptr() as u64, (MAP_SIZE - 1) as u32, 0);
        // `snap.it_end` is 0 until `capture`. A boot slice that stops inside
        // an IT span must keep the engine's end address for the next chunk.
        // `restore` asks for the checkpoint value instead.
        let mut held = zero_cpu();
        self.eng.store_cpu(&mut held);
        let it_end = if self.resume_snapshot {
            self.resume_snapshot = false;
            self.snap.it_end
        } else {
            held.it_end
        };
        let in_handler = held.in_handler;
        self.eng.load_cpu(&JigCpu {
            instructions: 0,
            cycle_acc: 0,
            edge_prev: 0,
            cov_prev: 0,
            use_insn: 0,
            recent_len: 0,
            recent_pc: [0; 8],
            recent_edge: [0; 8],
            retire_budget: u64::MAX,
            defer: 0,
            clock_hot: 0,
            uart_hot: 0,
            in_handler,
            reset_request: 0,
            fault: 0,
            it_end,
            retire_consumed: 0,
            fast_blocks: 0,
            shadow_live: 1,
        });
        if let Some(limit) = idle {
            if let Some(index) = self.uart {
                let tx_len = copy_queue(&self.eng, index, true).len() as u32;
                self.eng.set_idle(index as i32, limit, tx_len, 0);
            } else if let Some(usb_ord) = self.usb {
                let dev_index = self
                    .eng
                    .usb_dev_index(usb_ord as usize)
                    .ok_or("idle halt needs a fuzz USB CDC device")?;
                let tx_len = self
                    .eng
                    .usb_cdc_idle_view(usb_ord as usize)
                    .map(|(tx, _)| tx)
                    .unwrap_or(0);
                self.eng.set_idle(dev_index as i32, limit, tx_len, 0);
            } else if let Some(index) = self.bus {
                let consumed = self
                    .eng
                    .bus_idle_view(index)
                    .map(|(consumed, _)| consumed)
                    .unwrap_or(0);
                self.eng.set_idle(index as i32, limit, consumed, 0);
            } else {
                // No watched channel: keep the instruction/time cap instead of
                // failing the worker. CLI `--idle-instructions` warns first.
                self.eng.set_idle(-1, 0, 0, 0);
            }
            if check_edges {
                self.eng.set_idle_check_edges(true);
                self.eng.set_idle_drain_strict(true, 0);
            } else {
                self.eng.set_idle_drain_strict(false, 0);
            }
        } else {
            self.eng.set_idle(-1, 0, 0, 0);
        }
        let mut start_pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? | 1;
        let wall = Instant::now();
        let mut status = unicorn_ffi::UC_ERR_OK;
        let mut timed_out = 0usize;
        // How many times this slice has already resumed at a redirect target.
        let mut restarts = 0u32;
        loop {
            if campaign_deadline_passed(self.campaign_deadline) {
                timed_out = 1;
                break;
            }
            let timeout_us = match remaining_timeout_us(timeout_ms, wall, self.campaign_deadline) {
                Some(us) => us,
                None => {
                    timed_out = 1;
                    break;
                }
            };
            let retired_before = self.eng.instructions;
            let until = if self.eng.native_blocks_only() {
                u64::from(self.eng.limit_until)
            } else {
                0
            };
            if until != 0 {
                // A stop requested from the block hook leaves the cached
                // translation without the exit check, so `until` would be
                // ignored when restarting at the same PC. Drop the cache.
                self.flush_translations();
            }
            status = unsafe { uc_emu_start(self.uc, start_pc, until, timeout_us, 0) };
            if self.eng.native_blocks_only() && self.eng.take_limit_armed() {
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                start_pc = u64::from(pc & !1) | 1;
                continue;
            }
            if self.eng.limit_until != 0 && self.eng.native_blocks_only() {
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                let hit = self.eng.finish_limit_slice(pc);
                // The partial run is over either way. Leaving `until` set
                // would cut every later run at that address.
                self.eng.limit_until = 0;
                if hit {
                    break;
                }
            }
            unsafe { uc_query(self.uc, unicorn_ffi::UC_QUERY_TIMEOUT, &mut timed_out) };
            // A redirect miss stops with UC_ERR_OK and an empty detail. Python
            // starts again at redirect_pc from the callback. Resume here, at
            // the same CPU and peripheral state, with the time still left.
            let mut flash_resumed = false;
            if let Some((ebase, esize)) = self.eng.take_flash_erase() {
                let ff = vec![0xFFu8; esize as usize];
                write_mem(self.uc, ebase, &ff)?;
                if self.host.flash_alias_size > 0 {
                    mirror_flash_bytes(self.uc, ebase, &ff, self.host.flash_alias_size)?;
                }
                unsafe {
                    unicorn_ffi::uc_ctl(self.uc, unicorn_ffi::ctl_flush_tlb());
                }
                self.eng.note_flash_eop();
                flash_resumed = true;
            }
            if !self.host.flash_alias_pending.is_empty() {
                self.flush_flash_alias()?;
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                self.host.flash_alias_replay = true;
                let replay = unsafe {
                    uc_emu_start(self.uc, u64::from(pc & !1) | 1, 0, 0, 2)
                };
                self.host.flash_alias_replay = false;
                self.flush_flash_alias()?;
                if replay != unicorn_ffi::UC_ERR_OK {
                    status = replay;
                } else {
                    status = unicorn_ffi::UC_ERR_OK;
                }
                flash_resumed = true;
            }
            if let Some(page) = self.eng.flash_open_page.take() {
                if !self.writable_flash_pages.contains(&page) {
                    on_flash_protect(self.uc, page, PAGE, true);
                    self.writable_flash_pages.push(page);
                    self.eng.flash_pages_open = true;
                }
                self.eng.note_flash_eop();
                status = unicorn_ffi::UC_ERR_OK;
                flash_resumed = true;
            }
            if self.eng.take_flash_close() {
                for page in self.writable_flash_pages.drain(..) {
                    on_flash_protect(self.uc, page, PAGE, false);
                }
                flash_resumed = true;
            }
            if flash_resumed {
                let instructions = self.eng.instructions;
                let under_limit = max_instructions == 0 || instructions < max_instructions;
                if status == unicorn_ffi::UC_ERR_OK
                    && !self.eng.faulted()
                    && timed_out == 0
                    && under_limit
                {
                    let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                    start_pc = u64::from(pc & !1) | 1;
                    continue;
                }
            }
            if self.eng.take_soft_reset() {
                if self.eng.take_flash_close() || !self.writable_flash_pages.is_empty() {
                    for page in self.writable_flash_pages.drain(..) {
                        on_flash_protect(self.uc, page, PAGE, false);
                    }
                    self.eng.flash_pages_open = false;
                }
                self.perform_soft_reset()?;
                status = unicorn_ffi::UC_ERR_OK;
                let instructions = self.eng.instructions;
                let under_limit = max_instructions == 0 || instructions < max_instructions;
                if !self.eng.faulted() && timed_out == 0 && under_limit {
                    let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                    start_pc = u64::from(pc & !1) | 1;
                    continue;
                }
            }
            if self.eng.native_blocks_only() && timed_out == 0 {
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC).unwrap_or(0) as u32;
                let wfe_stop = status == unicorn_ffi::UC_ERR_INSN_INVALID;
                if (status == unicorn_ffi::UC_ERR_OK || wfe_stop)
                    && !self.eng.faulted()
                    && self.eng.follows_wait_hint(pc)
                {
                    if let Some(target) = self.eng.native_wait_hint(pc, wfe_stop) {
                        let instructions = self.eng.instructions;
                        if max_instructions == 0 || instructions < max_instructions {
                            start_pc = u64::from(target & !1) | 1;
                            continue;
                        }
                    }
                    status = unicorn_ffi::UC_ERR_OK;
                }
            }
            if self.eng.native_blocks_only() {
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC).unwrap_or(0) as u32;
                if (pc & !1) >= 0xFFFF_FFE0 {
                    if let Some(target) = self.eng.native_exception_return(pc) {
                        status = unicorn_ffi::UC_ERR_OK;
                        start_pc = u64::from(target & !1) | 1;
                        restarts = restarts.saturating_add(1);
                        continue;
                    }
                }
            }
            if status != unicorn_ffi::UC_ERR_OK || self.eng.faulted() {
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC).unwrap_or(0) as u32;
                if let Some(target) = self.eng.recover_exc_return_fetch(pc) {
                    status = unicorn_ffi::UC_ERR_OK;
                    start_pc = u64::from(target & !1) | 1;
                    restarts = restarts.saturating_add(1);
                    continue;
                }
            }
            let Some(target) = self.eng.take_redirect_restart() else {
                break;
            };
            let instructions = self.eng.instructions;
            let under_limit = max_instructions == 0 || instructions < max_instructions;
            if status != unicorn_ffi::UC_ERR_OK
                || self.eng.faulted()
                || timed_out != 0
                || !under_limit
            {
                break;
            }
            // The miss itself often retires nothing: it is the block hook.
            // A later resume that also retires nothing would spin.
            if restarts > 0 && instructions == retired_before {
                break;
            }
            restarts = restarts.saturating_add(1);
            start_pc = u64::from(target & !1) | 1;
        }
        let pc_now = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
        let instructions = self.eng.instructions;
        let detail = if !self.eng.stop_detail.is_empty() {
            self.eng.stop_detail.clone()
        } else {
            self.eng.fault_text.clone()
        };
        let run_status =
            if detail == "bkpt" || detail.starts_with("halt address") || self.eng.idle_halted {
                "halted"
            } else if self.eng.faulted() || !detail.is_empty() || status != unicorn_ffi::UC_ERR_OK {
                "fault"
            } else if max_instructions != 0 && instructions >= max_instructions {
                "instruction_limit"
            } else if timed_out != 0 {
                "timeout"
            } else {
                "halted"
            };
        let mut pc_now = pc_now;
        if run_status == "fault" {
            if let Some((addr, write)) = memory_fault_address(&detail) {
                if let Some(fixed) = self.eng.fault_instruction_pc(pc_now, addr, write) {
                    pc_now = fixed;
                }
            }
        }
        Ok(RunStop {
            status: run_status.into(),
            detail,
            instructions,
            pc: pc_now,
        })
    }

    /// Run until `usb_cdc_ready` or the boot instruction / timeout limit.
    fn boot_until_usb(&mut self, cap: u64, timeout_ms: u64) -> Result<RunStop, String> {
        let index = self.usb.ok_or("usb cdc boot needs a target")? as usize;
        let mut total = 0u64;
        let mut fallbacks = Vec::new();
        let mut slow = 0u64;
        let started = Instant::now();
        let timeout = std::time::Duration::from_millis(timeout_ms);
        let chunk = 4096u64;
        loop {
            if self.eng.usb_cdc_ready(index) {
                self.host.fallbacks = fallbacks;
                self.host.slow = slow;
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC)? as u32;
                return Ok(RunStop {
                    status: "boot".into(),
                    detail: String::new(),
                    instructions: total,
                    pc,
                });
            }
            if cap != 0 && total >= cap {
                self.host.fallbacks = fallbacks;
                self.host.slow = slow;
                let pc = read_reg(self.uc, unicorn_ffi::UC_ARM_REG_PC).unwrap_or(0) as u32;
                return Ok(RunStop {
                    status: "boot".into(),
                    detail: String::new(),
                    instructions: total,
                    pc,
                });
            }
            if timeout_ms != 0 && started.elapsed() >= timeout {
                return Err(format!(
                    "usb cdc on {} was not ready before the boot timeout of {timeout_ms} ms ({total} instructions)",
                    self.usb_name
                ));
            }
            let step = if cap == 0 {
                chunk
            } else {
                chunk.min(cap - total).max(1)
            };
            let remain_ms = if timeout_ms == 0 {
                0
            } else {
                timeout.saturating_sub(started.elapsed()).as_millis().max(1) as u64
            };
            let stop = self.execute(step, remain_ms, None, false)?;
            total = total.saturating_add(stop.instructions);
            fallbacks.extend(self.host.fallbacks.iter().copied());
            slow = slow.saturating_add(self.host.slow);
            if self.eng.usb_cdc_ready(index) {
                continue;
            }
            if stop.status == "fault" {
                return Err(format!(
                    "usb cdc on {} faulted before the host was ready after {total} instructions: {}",
                    self.usb_name, stop.detail
                ));
            }
            if stop.status == "timeout" {
                return Err(format!(
                    "usb cdc on {} was not ready before the boot timeout of {timeout_ms} ms ({total} instructions)",
                    self.usb_name
                ));
            }
            if stop.status == "halted" {
                return Err(format!(
                    "usb cdc on {} halted before the host was ready after {total} instructions: {}",
                    self.usb_name, stop.detail
                ));
            }
            if stop.instructions == 0 {
                return Err(format!(
                    "usb cdc on {} made no progress and the host is not ready",
                    self.usb_name
                ));
            }
        }
    }

    fn capture(&mut self) -> Result<(), String> {
        for ram in &mut self.rams {
            read_mem(self.uc, ram.base, &mut ram.bytes)?;
            let baseline = ram.bytes.as_ptr() as u64;
            self.eng.set_baseline(ram.base, baseline);
        }
        self.snap.regs = read_regs(self.uc)?;
        if self.fpu != 0 {
            self.snap.regs.extend(read_fpu_regs(self.uc)?);
        }
        self.eng.store_nvic(&mut self.snap.nvic);
        let mut cpu = zero_cpu();
        self.eng.store_cpu(&mut cpu);
        self.snap.it_end = cpu.it_end;
        self.snap.devices = snap_devices(&self.eng, &self.kinds);
        self.snap.fpu = self.eng.store_fpu();
        self.snap.runtime = self.eng.snapshot_runtime_state();
        self.snap.rams = self
            .rams
            .iter()
            .map(|ram| (ram.base, ram.bytes.clone()))
            .collect();
        self.snap.writable_flash_pages = self.writable_flash_pages.clone();
        Ok(())
    }

    fn restore(&mut self) -> Result<(), String> {
        for &(reg, value) in &self.snap.regs {
            write_reg(self.uc, reg, value)?;
        }
        for ram in &self.rams {
            if !self.eng.restore_dirty(ram.base) {
                write_mem(self.uc, ram.base, &ram.bytes)?;
                self.eng.mark_dirty(ram.base, ram.bytes.len() as u32);
                let _ = self.eng.restore_dirty(ram.base);
            }
        }
        self.eng.load_nvic(&self.snap.nvic);
        self.eng.load_fpu(&self.snap.fpu);
        restore_devices(&mut self.eng, &self.snap.devices);
        if self.eng.take_flash_close() || !self.writable_flash_pages.is_empty() {
            for page in self.writable_flash_pages.drain(..) {
                on_flash_protect(self.uc, page, PAGE, false);
            }
            self.eng.flash_pages_open = false;
        }
        self.eng.soft_resets_used = 0;
        self.resume_snapshot = true;
        Ok(())
    }
}

/// Microseconds still left in `timeout_ms`, or `None` when the budget is spent.
///
/// A zero timeout is unlimited, matching `uc_emu_start`. A campaign deadline
/// still caps that unlimited slice so `--seconds` can retire a hung execution.
fn remaining_timeout_us(
    timeout_ms: u64,
    wall: Instant,
    campaign_deadline: Option<Instant>,
) -> Option<u64> {
    let exec_left = if timeout_ms == 0 {
        None
    } else {
        let budget = timeout_ms.saturating_mul(1000);
        let elapsed = wall.elapsed().as_micros() as u64;
        let left = budget.checked_sub(elapsed)?;
        if left == 0 {
            return None;
        }
        Some(left)
    };
    let campaign_left = match campaign_deadline {
        Some(deadline) => {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            Some(deadline.saturating_duration_since(now).as_micros() as u64)
        }
        None => None,
    };
    match (exec_left, campaign_left) {
        (None, None) => Some(0),
        (Some(exec), None) => Some(exec),
        (None, Some(campaign)) => Some(campaign.max(1)),
        (Some(exec), Some(campaign)) => Some(exec.min(campaign.max(1))),
    }
}

fn campaign_deadline_passed(deadline: Option<Instant>) -> bool {
    deadline
        .map(|limit| Instant::now() >= limit)
        .unwrap_or(false)
}

impl Drop for Campaign {
    fn drop(&mut self) {
        self.remove_cmp_hook();
        if !self.uc.is_null() {
            unsafe { uc_close(self.uc) };
            self.uc = std::ptr::null_mut();
        }
    }
}

#[derive(Debug)]
struct RunStop {
    status: String,
    detail: String,
    instructions: u64,
    pc: u32,
}

struct Claimed {
    uart: Option<u32>,
    uarts: Vec<(String, u32)>,
    kinds: Vec<DevKind>,
    usbs: Vec<String>,
    buses: Vec<(String, u32)>,
}

fn claim(eng: &mut Engine, config: &MachineConfig) -> Result<Claimed, String> {
    let mut uart_index = None;
    let want = config.fuzz.as_ref().and_then(|f| f.uart_name.clone());
    let mut uarts = Vec::new();
    let mut usbs = Vec::new();
    let mut buses = Vec::new();
    let mut kinds = Vec::new();
    let mut note = |index: usize, kind: DevKind| {
        assert_eq!(index, kinds.len(), "device index drifted");
        kinds.push(kind);
    };
    for region in &config.memory {
        match region.peripheral.as_deref() {
            Some("bitband") => {
                let target = num(&region.config, "target").unwrap_or(0);
                if !eng.add_bitband(region.base, region.size, target) {
                    return Err(format!("add_bitband rejected {}", region.name));
                }
            }
            Some("uart") => {
                let index = eng.add_usart(&usart_info(region));
                let controls = usart_controls(region);
                let mut state = usart_zero();
                // Python starts `_tx_quiet` clear. The first idle check sets it.
                state.quiet = 0;
                if !eng.load_usart(index as u32, &state, &controls, &[], &[]) {
                    return Err(format!("load_usart rejected {}", region.name));
                }
                note(index, DevKind::Usart);
                if num(&region.config, "rx_on_mask").is_some()
                    || num(&region.config, "rx_ie_mask").is_some()
                    || flag(&region.config, "rx_gate")
                {
                    eng.tune_usart_rx(
                        index,
                        num(&region.config, "rx_on_mask").unwrap_or(0x2004),
                        num(&region.config, "rx_ie_mask").unwrap_or(0x20),
                        flag(&region.config, "rx_gate"),
                    );
                }
                if flag(&region.config, "sercom") && !eng.set_usart_sercom(index) {
                    return Err(format!("set_usart_sercom rejected {}", region.name));
                }
                if let Some(rx_off) = num(&region.config, "rx_data_offset") {
                    if !eng.tune_usart_rx_data(index, rx_off) {
                        return Err(format!("tune_usart_rx_data rejected {}", region.name));
                    }
                }
                if num(&region.config, "ie_set_offset").is_some()
                    || num(&region.config, "ie_clear_offset").is_some()
                {
                    let set_off = num(&region.config, "ie_set_offset")
                        .map(|n| n as i32)
                        .unwrap_or(-1);
                    let clear_off = num(&region.config, "ie_clear_offset")
                        .map(|n| n as i32)
                        .unwrap_or(-1);
                    if !eng.tune_usart_ie(index, set_off, clear_off) {
                        return Err(format!("tune_usart_ie rejected {}", region.name));
                    }
                }
                let index = index as u32;
                uarts.push((region.name.clone(), index));
                if want.as_deref() == Some(region.name.as_str()) {
                    uart_index = Some(index);
                }
                attach_spi_slave(eng, config, &region.name, index, &mut buses)?;
            }
            Some("stm32f1_gpio") if !config.watched_gpio.contains(&region.name) => {
                let (level_set, level_bits) = gpio_levels(&region.config);
                let index = eng.add_gpio(&JigGpioInfo {
                    base: region.base,
                    size: region.size,
                    kind: 0,
                    level_set,
                    level_bits,
                });
                note(index, DevKind::Cells);
                let cells = [
                    JigCell {
                        off: 0,
                        val: 0x4444_4444,
                    },
                    JigCell {
                        off: 4,
                        val: 0x4444_4444,
                    },
                ];
                eng.set_cells(index as u32, &cells);
            }
            Some("stm32f1_rcc") => {
                let index = eng.add_rcc(&JigRccInfo {
                    base: region.base,
                    size: region.size,
                    kind: 0,
                    hse: num(&region.config, "hse_hz").unwrap_or(8_000_000),
                    hsi: num(&region.config, "hsi_hz").unwrap_or(8_000_000),
                });
                note(index, DevKind::Cells);
                let cells = [JigCell { off: 0, val: 0x83 }, JigCell { off: 4, val: 0 }];
                eng.set_cells(index as u32, &cells);
            }
            Some("stm32f1_adc") => {
                let index = eng.add_adc(
                    &JigAdcInfo {
                        base: region.base,
                        size: region.size,
                        irq: num(&region.config, "irq").unwrap_or(0) as i32,
                        default_sample: 0,
                        nchan: 0,
                    },
                    &[],
                );
                note(index, DevKind::Adc);
                eng.set_cells(
                    index as u32,
                    &[JigCell {
                        off: 0x24,
                        val: 0xFFF,
                    }],
                );
            }
            Some("stm32f1_dma") => {
                let index = eng.add_dma(&JigDmaInfo {
                    base: region.base,
                    size: region.size,
                    channels: num(&region.config, "channels").unwrap_or(7),
                    irq_base: num(&region.config, "irq_base").unwrap_or(0),
                });
                note(index, DevKind::Cells);
            }
            Some("stm32_tim") => {
                let index = eng.add_tim(&JigTimInfo {
                    base: region.base,
                    size: region.size,
                    irq: num(&region.config, "irq").map(|n| n as i32).unwrap_or(-1),
                    bits32: u32::from(num(&region.config, "bits").unwrap_or(16) == 32),
                    apb2: u32::from(flag(&region.config, "apb2")),
                    rcc_index: -1,
                });
                note(index, DevKind::Tim);
            }
            Some("systick") => {
                let index = eng.add_systick(&JigTickInfo {
                    base: region.base,
                    size: region.size,
                    calib: 0x00FF_FFFF,
                });
                note(index, DevKind::SysTick);
            }
            Some("dwt") => {
                let index = eng.add_dwt(&JigTickInfo {
                    base: region.base,
                    size: region.size,
                    calib: 0,
                });
                note(index, DevKind::Dwt);
            }
            Some("stm32_exti") => {
                if let Some(index) = eng.add_exti(region.base, region.size) {
                    note(index, DevKind::Cells);
                }
            }
            Some("stm32_hsem") => {
                if let Some(index) = eng.add_hsem(region.base, region.size) {
                    note(index, DevKind::Cells);
                }
            }
            Some("stm32_rng") => {
                if let Some(index) = eng.add_rng(region.base, region.size) {
                    note(index, DevKind::Cells);
                }
            }
            Some("stm32_gpio")
                if (f4_chip(config) || l1_chip(config) || ahb2_chip(config))
                    && !config.watched_gpio.contains(&region.name) =>
            {
                let (level_set, level_bits) = gpio_levels(&region.config);
                let index = eng.add_gpio(&JigGpioInfo {
                    base: region.base,
                    size: region.size,
                    kind: 1,
                    level_set,
                    level_bits,
                });
                note(index, DevKind::Cells);
            }
            Some("stm32l1_rcc") if l1_chip(config) => {
                let index = eng.add_rcc(&JigRccInfo {
                    base: region.base,
                    size: region.size,
                    kind: 2,
                    hse: num(&region.config, "hse_hz").unwrap_or(8_000_000),
                    hsi: num(&region.config, "hsi_hz").unwrap_or(16_000_000),
                });
                note(index, DevKind::Cells);
                let cells = [
                    JigCell { off: 0, val: 0x300 },
                    JigCell {
                        off: 4,
                        val: 0x0000_B000,
                    },
                    JigCell {
                        off: 0x34,
                        val: 0x0C00_0000,
                    },
                ];
                eng.set_cells(index as u32, &cells);
            }
            Some("stm32_rcc") if f4_chip(config) => {
                let index = eng.add_rcc(&JigRccInfo {
                    base: region.base,
                    size: region.size,
                    kind: 1,
                    hse: num(&region.config, "hse_hz").unwrap_or(8_000_000),
                    hsi: num(&region.config, "hsi_hz").unwrap_or(16_000_000),
                });
                note(index, DevKind::Cells);
                let cells = [
                    JigCell { off: 0, val: 0x83 },
                    JigCell {
                        off: 4,
                        val: 0x2400_3010,
                    },
                ];
                eng.set_cells(index as u32, &cells);
            }
            Some("stm32_spi") => {
                let index = eng
                    .add_spi(
                        region.base,
                        region.size,
                        num(&region.config, "miso").unwrap_or(0xFF),
                    )
                    .ok_or_else(|| format!("add_spi rejected {}", region.name))?;
                note(index, DevKind::Spi);
                buses.push((region.name.clone(), index as u32));
                attach_spi_slave(eng, config, &region.name, index as u32, &mut buses)?;
            }
            Some("stm32_i2c") => {
                let addresses = ack_list(region);
                let index = eng
                    .add_i2c(region.base, region.size, &addresses)
                    .ok_or_else(|| format!("add_i2c rejected {}", region.name))?;
                note(index, DevKind::I2c);
                buses.push((region.name.clone(), index as u32));
            }
            Some("stm32_usb_fs") if flag(&region.config, "pma") => {}
            Some("stm32_usb_fs") => {
                let irq = num(&region.config, "irq")
                    .map(|n| n as i32)
                    .unwrap_or(20);
                let packed = num(&region.config, "pma_stride").unwrap_or(16) != 32;
                let connect = num(&region.config, "connect_after_us")
                    .map(u64::from)
                    .unwrap_or(1_000);
                let index = eng
                    .add_usb_fs(region.base, region.size, irq, packed, connect)
                    .ok_or_else(|| format!("add_usb_fs rejected {}", region.name))?;
                let out_ep = num(&region.config, "out_ep").map(|n| n as u8);
                let mux = flag(&region.config, "mux");
                let ep0 = flag(&region.config, "ep0");
                if out_ep.is_some() || mux || ep0 {
                    let ordinal = usbs.len();
                    eng.usb_fs_configure(ordinal, out_ep, mux, ep0);
                }
                note(index, DevKind::UsbFs);
                usbs.push(region.name.clone());
            }
            Some("stm32_otg") if flag(&region.config, "usb_cdc") => {
                let irq = num(&region.config, "irq")
                    .map(|n| n as i32)
                    .unwrap_or(DEFAULT_IRQ);
                let connect = num(&region.config, "connect_after_us")
                    .map(u64::from)
                    .unwrap_or(DEFAULT_CONNECT_US);
                let index = eng
                    .add_usb(region.base, region.size, irq, connect)
                    .ok_or_else(|| format!("add_usb rejected {}", region.name))?;
                note(index, DevKind::Usb);
                usbs.push(region.name.clone());
            }
            Some("stm32_adc") => {
                let channels = adc_pairs(region);
                let index = eng
                    .add_adc_f4(
                        region.base,
                        region.size,
                        num(&region.config, "default_sample").unwrap_or(2048),
                        &channels,
                    )
                    .ok_or_else(|| format!("add_adc_f4 rejected {}", region.name))?;
                note(index, DevKind::AdcF4);
            }
            Some(kind)
                if (stm32_chip(config) || sam_chip(config) || config.chip.is_none())
                    && f4_kind(kind).is_some() =>
            {
                let idcode = num(&region.config, "idcode").unwrap_or(if l1_chip(config) {
                    0x1008_6437
                } else if l4_chip(config) {
                    0x1007_6415
                } else {
                    0x1007_6413
                });
                let Some(index) =
                    eng.add_f4(f4_kind(kind).unwrap(), region.base, region.size, idcode)
                else {
                    return Err(format!("add_f4 rejected {}", region.name));
                };
                if kind == "stm32_flash" {
                    eng.set_flash_layout(index, flash_layout(config));
                }
                note(index, DevKind::Cells);
            }
            Some("stm32_mmio")
                if f4_chip(config)
                    || l1_chip(config)
                    || ahb2_chip(config)
                    || sam_chip(config) =>
            {
                if let Some(index) = eng.add_sticky(region.base, region.size) {
                    note(index, DevKind::Cells);
                }
            }
            Some("stm32_mmio") if matches!(region.name.as_str(), "dac" | "flash_if" | "afio") => {
                if let Some(index) = eng.add_sticky(region.base, region.size) {
                    note(index, DevKind::Cells);
                }
            }
            Some("stm32l4_rcc") if l4_chip(config) => {
                let index = eng.add_rcc(&JigRccInfo {
                    base: region.base,
                    size: region.size,
                    kind: 3,
                    hse: num(&region.config, "hse_hz").unwrap_or(8_000_000),
                    hsi: num(&region.config, "hsi_hz").unwrap_or(16_000_000),
                });
                note(index, DevKind::Cells);
                let cells = [JigCell {
                    off: 0,
                    val: 0x0000_0003,
                }];
                eng.set_cells(index as u32, &cells);
            }
            Some("stm32wb_rcc") if wb_chip(config) || wl_chip(config) => {
                let index = eng.add_rcc(&JigRccInfo {
                    base: region.base,
                    size: region.size,
                    kind: 4,
                    hse: num(&region.config, "hse_hz").unwrap_or(32_000_000),
                    hsi: num(&region.config, "hsi_hz").unwrap_or(16_000_000),
                });
                note(index, DevKind::Cells);
                let cells = [JigCell {
                    off: 0,
                    val: 0x0000_0003,
                }];
                eng.set_cells(index as u32, &cells);
            }
            Some(kind) if clock_kind(kind).is_some() => {
                let info = jig_core::ClockInfo {
                    kind: clock_kind(kind).unwrap(),
                    base: region.base,
                    size: region.size,
                };
                let Some(index) = eng.add_clock(&info) else {
                    return Err(format!("add_clock rejected {}", region.name));
                };
                note(index, DevKind::Cells);
            }
            Some(kind) if k64_kind(kind).is_some() => {
                let kind = k64_kind(kind).unwrap();
                let (level_set, level_bits) = gpio_levels(&region.config);
                let uid = [
                    num(&region.config, "uid0").unwrap_or(0),
                    num(&region.config, "uid1").unwrap_or(0),
                    num(&region.config, "uid2").unwrap_or(0),
                    num(&region.config, "uid3").unwrap_or(0),
                ];
                let info = jig_core::K64Info {
                    kind,
                    base: region.base,
                    size: region.size,
                    level_set,
                    level_bits,
                    idcode: num(&region.config, "idcode").unwrap_or(0x1648_0104),
                    fcfg1: num(&region.config, "fcfg1").unwrap_or(0x0F0F_0F00),
                    fcfg2: num(&region.config, "fcfg2").unwrap_or(0x7F80_0000),
                    sopt1: num(&region.config, "sopt1").unwrap_or(0xB000),
                    uid,
                };
                let Some(index) = eng.add_k64(&info) else {
                    return Err(format!("add_k64 rejected {}", region.name));
                };
                note(index, DevKind::Cells);
            }
            _ => {}
        }
        if region.save {
            if eng.add_ram(region.base, region.size).is_none() {
                return Err(format!("add_ram rejected {}", region.name));
            }
            if !eng.install_dirty(region.base, region.size, unicorn_ffi::UC_HOOK_MEM_WRITE) {
                return Err(format!("dirty hook rejected {}", region.name));
            }
        }
        if region.peripheral.is_none() && region.perms.contains('x') && !region.perms.contains('w')
        {
            eng.add_rx_range(region.base, region.base.wrapping_add(region.size));
        }
    }
    if uart_index.is_none() && uarts.len() == 1 {
        uart_index = Some(uarts[0].1);
    }
    if uart_index.is_none() {
        if let Some(name) = want {
            uart_index = uarts.iter().find(|(n, _)| n == &name).map(|(_, i)| *i);
        }
    }
    Ok(Claimed {
        uart: uart_index,
        uarts,
        kinds,
        usbs,
        buses,
    })
}

/// Clip a USB CDC testcase. Newline framing appends `\n` unless the bytes
/// already end in `\n` or `\r`, matching a line-oriented serial feed. Raw
/// bytes are the default. A positive `max` reserves one byte for that
/// newline so the clip cannot strip the framing byte.
fn frame_usb(input: &[u8], max: usize, newline: bool) -> Vec<u8> {
    let mut out = input.to_vec();
    if newline && max > 0 && out.len() >= max {
        out.truncate(max - 1);
    }
    if newline {
        match out.last() {
            Some(byte) if *byte == b'\n' || *byte == b'\r' => {}
            _ => out.push(b'\n'),
        }
    } else if max > 0 && out.len() > max {
        out.truncate(max);
    }
    out
}

fn attach_spi_slave(
    eng: &mut Engine,
    config: &MachineConfig,
    peripheral: &str,
    index: u32,
    buses: &mut Vec<(String, u32)>,
) -> Result<(), String> {
    let Some(dev) = config
        .devices
        .iter()
        .find(|dev| dev.kind == "spi" && dev.peripheral == peripheral)
    else {
        return Ok(());
    };
    if !buses.iter().any(|(name, _)| name == peripheral) {
        buses.push((peripheral.to_string(), index));
    }
    if let Some(spec) = &dev.responder {
        if !eng.set_spi_responder(index, spec.clone()) {
            return Err(format!(
                "set_spi_responder rejected {} on {}",
                dev.name, peripheral
            ));
        }
    }
    Ok(())
}

/// Sticky USART words. Python `_parse_control_offsets` keeps `control_offsets`
/// and always includes `cr1_offset`. BRR, CR1, CR2, CR3, and GTPR are that set
/// on an F1 USART. An empty `controls` vector makes those stores fall through.
fn usart_controls(region: &Region) -> Vec<JigCell> {
    let mut offsets = Vec::new();
    if let Some(Value::Sequence(items)) = region.config.get("control_offsets") {
        for item in items {
            if let Some(off) = yaml_u32(item) {
                if !offsets.contains(&off) {
                    offsets.push(off);
                }
            }
        }
    }
    if offsets.is_empty() {
        offsets.extend([0x08, 0x10, 0x14, 0x18]);
    }
    if let Some(cr1) = num(&region.config, "cr1_offset") {
        if !offsets.contains(&cr1) {
            offsets.push(cr1);
        }
    }
    offsets
        .into_iter()
        .map(|off| JigCell { off, val: 0 })
        .collect()
}

fn yaml_u32(item: &Value) -> Option<u32> {
    match item {
        Value::Number(n) => n
            .as_u64()
            .map(|v| v as u32)
            .or_else(|| n.as_i64().map(|v| v as u32)),
        Value::String(text) => {
            let text = text.trim();
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                text.parse().ok()
            }
        }
        _ => None,
    }
}

fn usart_info(region: &Region) -> JigUsartInfo {
    let rx_irq = num(&region.config, "rx_irq")
        .map(|n| n as i32)
        .unwrap_or(37);
    JigUsartInfo {
        base: region.base,
        size: region.size,
        data_off: num(&region.config, "data_offset").unwrap_or(4),
        status_off: num(&region.config, "status_offset").unwrap_or(0),
        tx_empty: num(&region.config, "tx_empty_mask").unwrap_or(0x80),
        tx_complete: num(&region.config, "tx_complete_mask").unwrap_or(0x40),
        rx_ready: num(&region.config, "rx_ready_mask").unwrap_or(0x20),
        rx_irq,
        rx_level: 1,
        cr1_off: num(&region.config, "cr1_offset")
            .map(|n| n as i32)
            .unwrap_or(0x0C),
        txeie: num(&region.config, "txeie_mask").unwrap_or(0x80),
        tcie: num(&region.config, "tcie_mask").unwrap_or(0x40),
        tx_irq: rx_irq,
        tx_model: 1,
        paced: 0,
        linked: 0,
    }
}

fn hook_devices(eng: &mut Engine, config: &MachineConfig) -> Result<(), String> {
    let mut pages = BTreeMap::<u32, ()>::new();
    pages.insert(SCS, ());
    for region in &config.memory {
        if !region_hooked(region, config) {
            continue;
        }
        let start = region.base & !0xFFF;
        let last = (region.base as u64 + region.size as u64 - 1) as u32 & !0xFFF;
        let mut page = start;
        loop {
            pages.insert(page, ());
            if page == last {
                break;
            }
            page += PAGE;
        }
    }
    let mut spans: Vec<(u32, u32)> = Vec::new();
    for page in pages.keys().copied() {
        if let Some(last) = spans.last_mut() {
            if last.0 + last.1 == page {
                last.1 += PAGE;
                continue;
            }
        }
        spans.push((page, PAGE));
    }
    for (base, size) in spans {
        let end = base as u64 + size as u64 - 1;
        if !eng.install_span(
            base as u64,
            end,
            unicorn_ffi::UC_HOOK_MEM_READ,
            unicorn_ffi::UC_HOOK_MEM_WRITE,
        ) {
            return Err(format!("uc_hook_add rejected MMIO span {base:#x}"));
        }
    }
    Ok(())
}

fn seed_unclaimed(uc: *mut c_void, config: &MachineConfig) -> Result<(), String> {
    for region in &config.memory {
        match region.peripheral.as_deref() {
            Some("stm32_spi") => write_mem(uc, region.base + 8, &2u32.to_le_bytes())?,
            Some("stm32_crc") => write_mem(uc, region.base, &0xFFFF_FFFFu32.to_le_bytes())?,
            Some("stm32_dbgmcu") => {
                let id = num(&region.config, "idcode").unwrap_or(0);
                write_mem(uc, region.base, &id.to_le_bytes())?;
            }
            Some("stm32f1_gpio") if config.watched_gpio.contains(&region.name) => {
                write_mem(uc, region.base, &0x4444_4444u32.to_le_bytes())?;
                write_mem(uc, region.base + 4, &0x4444_4444u32.to_le_bytes())?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn mirror_flash_bytes(
    uc: *mut c_void,
    addr: u32,
    bytes: &[u8],
    alias_size: u32,
) -> Result<(), String> {
    if addr < 0x0800_0000 || bytes.is_empty() || alias_size == 0 {
        return Ok(());
    }
    let alias = addr - 0x0800_0000;
    let end = u64::from(alias).saturating_add(bytes.len() as u64);
    if end > u64::from(alias_size) {
        return Ok(());
    }
    write_mem(uc, alias, bytes)
}

fn fill_erased_flash(uc: *mut c_void, config: &MachineConfig) -> Result<(), String> {
    let Some(flash) = config.memory.iter().find(|region| region.name == "flash") else {
        return Ok(());
    };
    if flash.base != 0x0800_0000 || flash.size == 0 {
        return Ok(());
    }
    let ff = vec![0xFFu8; flash.size as usize];
    write_mem(uc, flash.base, &ff)?;
    if let Some(alias) = config
        .memory
        .iter()
        .find(|region| region.name == "flash_alias")
    {
        let n = alias.size.min(flash.size) as usize;
        write_mem(uc, alias.base, &ff[..n])?;
    }
    Ok(())
}

fn mirror_flash_alias(
    uc: *mut c_void,
    config: &MachineConfig,
    load_base: u32,
    firmware: &[u8],
) -> Result<(), String> {
    let Some(alias) = config
        .memory
        .iter()
        .find(|region| region.name == "flash_alias")
    else {
        return Ok(());
    };
    let Some(flash) = config
        .memory
        .iter()
        .find(|region| region.name == "flash" && region.base == jig_core::STM32_FLASH)
    else {
        return Ok(());
    };
    let image_start = u64::from(load_base);
    let image_end = image_start + firmware.len() as u64;
    let flash_start = u64::from(flash.base);
    let flash_end = flash_start + u64::from(flash.size);
    let start = image_start.max(flash_start);
    let end = image_end.min(flash_end);
    if start >= end {
        return Ok(());
    }
    let offset = (start - image_start) as usize;
    let mut length = (end - start) as usize;
    let dest = u64::from(alias.base) + (start - flash_start);
    let room = u64::from(alias.base) + u64::from(alias.size) - dest;
    length = length.min(room as usize);
    if length == 0 {
        return Ok(());
    }
    write_mem(uc, dest as u32, &firmware[offset..offset + length])
}

fn map_machine(uc: *mut c_void, config: &MachineConfig) -> Result<(), String> {
    let mut pages: BTreeMap<u32, u32> = BTreeMap::new();
    for region in &config.memory {
        let perms = perm_uc(&region.perms)?;
        let start = region.base & !0xFFF;
        let last = (region.base as u64 + region.size as u64 - 1) as u32 & !0xFFF;
        let mut page = start;
        loop {
            pages
                .entry(page)
                .and_modify(|old| *old |= perms)
                .or_insert(perms);
            if page == last {
                break;
            }
            page += PAGE;
        }
    }
    let mut spans: Vec<(u32, u32, u32)> = Vec::new();
    for (page, perms) in pages {
        if let Some(last) = spans.last_mut() {
            if last.0 + last.1 == page && last.2 == perms {
                last.1 += PAGE;
                continue;
            }
        }
        spans.push((page, PAGE, perms));
    }
    for (base, size, perms) in spans {
        let mapped = if perms & unicorn_ffi::UC_PROT_WRITE == 0 {
            perms | unicorn_ffi::UC_PROT_WRITE
        } else {
            perms
        };
        check(
            unsafe { uc_mem_map(uc, base as u64, size as usize, mapped) },
            &format!("uc_mem_map {base:#x}"),
        )?;
    }
    Ok(())
}

fn protect(uc: *mut c_void, config: &MachineConfig) -> Result<(), String> {
    // Recompute spans the same way, then drop the temporary write bit.
    let mut pages: BTreeMap<u32, u32> = BTreeMap::new();
    for region in &config.memory {
        let perms = perm_uc(&region.perms)?;
        let start = region.base & !0xFFF;
        let last = (region.base as u64 + region.size as u64 - 1) as u32 & !0xFFF;
        let mut page = start;
        loop {
            pages
                .entry(page)
                .and_modify(|old| *old |= perms)
                .or_insert(perms);
            if page == last {
                break;
            }
            page += PAGE;
        }
    }
    let mut spans: Vec<(u32, u32, u32)> = Vec::new();
    for (page, perms) in pages {
        if let Some(last) = spans.last_mut() {
            if last.0 + last.1 == page && last.2 == perms {
                last.1 += PAGE;
                continue;
            }
        }
        spans.push((page, PAGE, perms));
    }
    for (base, size, perms) in spans {
        if perms & unicorn_ffi::UC_PROT_WRITE == 0 {
            check(
                unsafe { uc_mem_protect(uc, base as u64, size as usize, perms) },
                &format!("uc_mem_protect {base:#x}"),
            )?;
        }
    }
    Ok(())
}

fn boot_cpu(uc: *mut c_void, config: &MachineConfig, vector_base: u32) -> Result<(), String> {
    let (sp, entry) = if config.boot.mode == "vector" {
        let mut buf = [0u8; 8];
        read_mem(uc, vector_base, &mut buf)?;
        let sp = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let entry = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        (sp, entry)
    } else {
        (
            config.boot.sp.ok_or("boot.sp missing")?,
            config.boot.entry.ok_or("boot.entry missing")?,
        )
    };
    for reg in 0..13 {
        write_reg(uc, unicorn_ffi::UC_ARM_REG_R0 + reg, 0)?;
    }
    write_reg(uc, unicorn_ffi::UC_ARM_REG_CONTROL, 0)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_PRIMASK, 0)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_BASEPRI, 0)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_FAULTMASK, 0)?;
    let sp = (sp & !3) as u64;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_MSP, sp)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_SP, sp)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_PSP, 0)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_LR, 0xFFFF_FFFF)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_XPSR, 1 << 24)?;
    write_reg(uc, unicorn_ffi::UC_ARM_REG_PC, (entry & !1) as u64)?;
    Ok(())
}

fn snap_devices(eng: &Engine, kinds: &[DevKind]) -> Vec<DevSnap> {
    kinds
        .iter()
        .enumerate()
        .map(|(index, kind)| {
            let index = index as u32;
            match kind {
                DevKind::Usart => {
                    let mut state = usart_zero();
                    eng.store_usart(index, &mut state);
                    let nctrl = eng.usart_ctrls(index, std::ptr::null_mut(), 0).max(0) as usize;
                    let mut ctrl = vec![JigCell { off: 0, val: 0 }; nctrl];
                    if nctrl > 0 {
                        eng.usart_ctrls(index, ctrl.as_mut_ptr(), nctrl as u32);
                    }
                    DevSnap::Usart {
                        state,
                        ctrl,
                        tx: copy_queue(eng, index, true),
                        rx: copy_queue(eng, index, false),
                    }
                }
                DevKind::Cells => DevSnap::Cells(read_cells(eng, index)),
                DevKind::SysTick => {
                    let mut state = JigSystickState {
                        ctrl: 0,
                        load: 0,
                        val: 0,
                        countflag: 0,
                        irq_pending: 0,
                    };
                    eng.store_systick(index, &mut state);
                    DevSnap::Tick(state)
                }
                DevKind::Dwt => {
                    let mut state = JigDwtState { ctrl: 0, cyccnt: 0 };
                    eng.store_dwt(index, &mut state);
                    DevSnap::Dwt(state)
                }
                DevKind::Adc => {
                    let mut state = zero_adc();
                    eng.store_adc(index, &mut state, std::ptr::null_mut(), 0);
                    let mut seq = vec![0u32; state.seq_len as usize];
                    if !seq.is_empty() {
                        eng.store_adc(index, &mut state, seq.as_mut_ptr(), seq.len() as u32);
                    }
                    DevSnap::Adc {
                        state,
                        seq,
                        cells: read_cells(eng, index),
                    }
                }
                DevKind::Tim => DevSnap::Tim {
                    acc: eng.store_tim_acc(index).unwrap_or(0),
                    cells: read_cells(eng, index),
                },
                DevKind::Spi => {
                    let mut state = JigSpiState {
                        rx_byte: 0,
                        rx_pending: 0,
                    };
                    eng.store_spi(index, &mut state);
                    DevSnap::Spi {
                        state,
                        cells: read_cells(eng, index),
                        resp: eng.spi_resp_pack(index),
                    }
                }
                DevKind::I2c => {
                    let mut state = zero_i2c();
                    eng.store_i2c(index, &mut state);
                    DevSnap::I2c {
                        state,
                        cells: read_cells(eng, index),
                    }
                }
                DevKind::AdcF4 => {
                    let mut state = zero_adc_f4();
                    eng.store_adc_f4(index, &mut state);
                    DevSnap::AdcF4 {
                        state,
                        cells: read_cells(eng, index),
                    }
                }
                DevKind::Usb => DevSnap::Usb(Box::new(eng.usb_snap(index).expect("usb snapshot"))),
                DevKind::UsbFs => {
                    DevSnap::UsbFs(Box::new(eng.usb_fs_snap(index).expect("usb fs snapshot")))
                }
            }
        })
        .collect()
}

fn restore_devices(eng: &mut Engine, devices: &[DevSnap]) {
    restore_devices_inner(eng, devices, false);
}

fn restore_devices_inner(eng: &mut Engine, devices: &[DevSnap], preserve_backup_domain: bool) {
    for (index, snap) in devices.iter().enumerate() {
        let index = index as u32;
        if preserve_backup_domain && eng.is_backup_domain_device(index) {
            continue;
        }
        match snap {
            DevSnap::Usart {
                state,
                ctrl,
                tx,
                rx,
            } => {
                eng.load_usart(index, state, ctrl, tx, rx);
            }
            DevSnap::Cells(cells) => {
                eng.set_cells(index, cells);
            }
            DevSnap::Tick(state) => {
                eng.load_systick(index, state);
            }
            DevSnap::Dwt(state) => {
                eng.load_dwt(index, state);
            }
            DevSnap::Adc { state, seq, cells } => {
                eng.set_cells(index, cells);
                eng.load_adc(index, state, seq);
            }
            DevSnap::Tim { acc, cells } => {
                eng.set_cells(index, cells);
                eng.load_tim_acc(index, *acc);
            }
            DevSnap::Spi { state, cells, resp } => {
                eng.set_cells(index, cells);
                eng.load_spi(index, state);
                let _ = eng.spi_resp_unpack(index, resp);
            }
            DevSnap::I2c { state, cells } => {
                eng.set_cells(index, cells);
                eng.load_i2c(index, state);
            }
            DevSnap::AdcF4 { state, cells } => {
                eng.set_cells(index, cells);
                eng.load_adc_f4(index, state);
            }
            DevSnap::Usb(snap) => {
                eng.usb_restore(index, snap);
            }
            DevSnap::UsbFs(snap) => {
                eng.usb_fs_restore(index, snap);
            }
        }
    }
}

fn read_cells(eng: &Engine, index: u32) -> Vec<JigCell> {
    let n = eng.get_cells(index, std::ptr::null_mut(), 0);
    if n <= 0 {
        return Vec::new();
    }
    let mut cells = vec![JigCell { off: 0, val: 0 }; n as usize];
    eng.get_cells(index, cells.as_mut_ptr(), n as u32);
    cells
}

fn copy_queue(eng: &Engine, index: u32, tx: bool) -> Vec<u8> {
    let n = eng.copy_bytes(index, tx, std::ptr::null_mut(), 0);
    if n <= 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; n as usize];
    let got = eng.copy_bytes(index, tx, buf.as_mut_ptr(), n as u32);
    buf.truncate(got.max(0) as usize);
    buf
}

fn supported_chip(name: Option<&str>) -> bool {
    matches!(
        name,
        Some(
            "stm32f103"
                | "stm32f103c8"
                | "gd32f103"
                | "stm32f405"
                | "stm32f407"
                | "stm32f429"
                | "stm32l152"
                | "stm32l1"
                | "stm32l4"
                | "stm32l476"
                | "stm32l432"
                | "stm32f0"
                | "stm32f030"
                | "stm32f3"
                | "stm32f303"
                | "stm32wb"
                | "stm32wl"
                | "sam3x"
                | "sam3x8e"
                | "samd21"
                | "samd"
                | "samr21"
                | "kinetis_k64f"
                | "mk64f12"
                | "lpc1768"
                | "lpc1769"
                | "lpc17xx",
        )
    )
}

fn k64_kind(peripheral: &str) -> Option<u32> {
    Some(match peripheral {
        "kinetis_wdog" => jig_core::K64_WDOG,
        "kinetis_sim" => jig_core::K64_SIM,
        "kinetis_mcg" => jig_core::K64_MCG,
        "kinetis_osc" => jig_core::K64_OSC,
        "kinetis_port" => jig_core::K64_PORT,
        "kinetis_gpio" => jig_core::K64_GPIO,
        _ => return None,
    })
}

fn f4_chip(config: &MachineConfig) -> bool {
    matches!(
        config.chip.as_deref(),
        Some("stm32f405" | "stm32f407" | "stm32f429")
    )
}

fn l1_chip(config: &MachineConfig) -> bool {
    matches!(config.chip.as_deref(), Some("stm32l152" | "stm32l1"))
}

fn l4_chip(config: &MachineConfig) -> bool {
    matches!(
        config.chip.as_deref(),
        Some("stm32l4" | "stm32l476" | "stm32l432")
    )
}

fn f0_chip(config: &MachineConfig) -> bool {
    matches!(config.chip.as_deref(), Some("stm32f0" | "stm32f030"))
}

fn f3_chip(config: &MachineConfig) -> bool {
    matches!(config.chip.as_deref(), Some("stm32f3" | "stm32f303"))
}

fn wb_chip(config: &MachineConfig) -> bool {
    matches!(config.chip.as_deref(), Some("stm32wb"))
}

fn wl_chip(config: &MachineConfig) -> bool {
    matches!(config.chip.as_deref(), Some("stm32wl"))
}

fn ahb2_chip(config: &MachineConfig) -> bool {
    l4_chip(config) || f0_chip(config) || f3_chip(config) || wb_chip(config) || wl_chip(config)
}

fn stm32_chip(config: &MachineConfig) -> bool {
    matches!(
        config.chip.as_deref(),
        Some(
            "stm32f103"
                | "stm32f103c8"
                | "gd32f103"
                | "stm32f405"
                | "stm32f407"
                | "stm32f429"
                | "stm32l152"
                | "stm32l1"
                | "stm32l4"
                | "stm32l476"
                | "stm32l432"
                | "stm32f0"
                | "stm32f030"
                | "stm32f3"
                | "stm32f303"
                | "stm32wb"
                | "stm32wl"
        )
    )
}

fn flash_layout(config: &MachineConfig) -> u32 {
    if l4_chip(config) || wb_chip(config) || wl_chip(config) {
        2
    } else if f4_chip(config) {
        0
    } else {
        1
    }
}

fn sam_chip(config: &MachineConfig) -> bool {
    matches!(
        config.chip.as_deref(),
        Some("sam3x" | "sam3x8e" | "samd21" | "samd" | "samr21")
    )
}

fn clock_kind(peripheral: &str) -> Option<u32> {
    Some(match peripheral {
        "sam_pmc" => jig_core::CLK_SAM_PMC,
        "sam_sysctrl" => jig_core::CLK_SAM_SYSCTRL,
        "sam_gclk" => jig_core::CLK_SAM_GCLK,
        _ => return None,
    })
}

fn f4_kind(peripheral: &str) -> Option<u32> {
    Some(match peripheral {
        "stm32_pwr" => jig_core::F4_PWR,
        "stm32_flash" => jig_core::F4_FLASH,
        "stm32_syscfg" => jig_core::F4_SYSCFG,
        "stm32_iwdg" => jig_core::F4_IWDG,
        "stm32_wwdg" => jig_core::F4_WWDG,
        "stm32_rtc" => jig_core::F4_RTC,
        "stm32_crc" => jig_core::F4_CRC,
        "stm32_dma" => jig_core::F4_DMA,
        "stm32_otg" => jig_core::F4_OTG,
        "stm32_dbgmcu" => jig_core::F4_DBGMCU,
        _ => return None,
    })
}

fn gpio_levels(config: &BTreeMap<String, Value>) -> (u32, u32) {
    (
        num(config, "level_set").unwrap_or(0),
        num(config, "level_bits").unwrap_or(0),
    )
}

fn region_hooked(region: &Region, config: &MachineConfig) -> bool {
    match region.peripheral.as_deref() {
        Some(
            "uart" | "stm32f1_rcc" | "stm32f1_adc" | "stm32f1_dma" | "stm32_tim" | "systick"
            | "dwt" | "stm32_exti" | "stm32_hsem" | "stm32_rng" | "bitband" | "stm32_spi" | "stm32_i2c" | "stm32_adc"
            | "kinetis_wdog" | "kinetis_sim" | "kinetis_mcg" | "kinetis_osc" | "kinetis_port"
            | "kinetis_gpio" | "sam_pmc" | "sam_sysctrl" | "sam_gclk" | "stm32_usb_fs",
        ) => true,
        Some("stm32f1_gpio") => !config.watched_gpio.contains(&region.name),
        Some("stm32l1_rcc") => l1_chip(config),
        Some("stm32l4_rcc") => l4_chip(config),
        Some("stm32wb_rcc") => wb_chip(config) || wl_chip(config),
        Some("stm32_gpio") => {
            (f4_chip(config) || l1_chip(config) || ahb2_chip(config))
                && !config.watched_gpio.contains(&region.name)
        }
        Some("stm32_rcc") => f4_chip(config),
        Some(kind)
            if (stm32_chip(config) || sam_chip(config) || config.chip.is_none())
                && f4_kind(kind).is_some() =>
        {
            true
        }
        Some("stm32_mmio")
            if f4_chip(config)
                || l1_chip(config)
                || ahb2_chip(config)
                || sam_chip(config) =>
        {
            true
        }
        Some("stm32_mmio") => matches!(region.name.as_str(), "dac" | "flash_if" | "afio"),
        _ => false,
    }
}

fn clean_nvic(vtor: u32, cpuid: u32) -> JigNvic {
    JigNvic {
        prigroup: 0,
        vtor,
        ccr: 1 << 9,
        scr: 0,
        shcsr: 0,
        cpuid,
        nmi: 0,
        pendsv: 0,
        systick: 0,
        ext_pending_count: 0,
        ext_pending: [0; 256],
        ext_enabled: [0; 256],
        ext_prio: [0; 256],
        active: [0; 272],
        shpr: [0; 16],
    }
}

fn zero_cpu() -> JigCpu {
    JigCpu {
        instructions: 0,
        cycle_acc: 0,
        edge_prev: 0,
        cov_prev: 0,
        use_insn: 0,
        recent_len: 0,
        recent_pc: [0; 8],
        recent_edge: [0; 8],
        retire_budget: u64::MAX,
        defer: 0,
        clock_hot: 0,
        uart_hot: 0,
        in_handler: 0,
        reset_request: 0,
        fault: 0,
        it_end: 0,
        retire_consumed: 0,
        fast_blocks: 0,
        shadow_live: 0,
    }
}

fn usart_zero() -> JigUsartState {
    JigUsartState {
        tx_dropped: 0,
        armed: 0,
        phase: 0,
        txe: 1,
        tc: 1,
        txe_line: 0,
        tc_line: 0,
        quiet: 1,
        nctrl: 0,
    }
}

fn zero_i2c() -> JigI2cState {
    JigI2cState {
        sr1: 0,
        master: 0,
        tra: 0,
        sr1_read: 0,
        expect_address: 0,
        reading: 0,
        rx_full: 0,
        rx_byte: 0xFF,
    }
}

fn zero_adc_f4() -> JigAdcF4State {
    JigAdcF4State {
        eoc0: 0,
        eoc1: 0,
        eoc2: 0,
        sample0: 2048,
        sample1: 2048,
        sample2: 2048,
    }
}

fn ack_list(region: &Region) -> Vec<u32> {
    match region.config.get("ack_addresses") {
        Some(Value::Sequence(items)) => items.iter().filter_map(yaml_u32).collect(),
        _ => Vec::new(),
    }
}

fn adc_pairs(region: &Region) -> Vec<(u32, u32)> {
    let Some(Value::Mapping(map)) = region.config.get("channels") else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for (key, value) in map {
        let Some(channel) = yaml_u32(key) else {
            continue;
        };
        let Some(sample) = yaml_u32(value) else {
            continue;
        };
        pairs.push((channel, sample));
    }
    pairs
}

fn zero_adc() -> JigAdcState {
    JigAdcState {
        sr: 0,
        dr: 0,
        jdr0: 0,
        jdr1: 0,
        jdr2: 0,
        jdr3: 0,
        seq_len: 0,
        seq_index: 0,
        armed: 0,
    }
}

fn num(map: &BTreeMap<String, Value>, key: &str) -> Option<u32> {
    match map.get(key)? {
        Value::Number(n) => n
            .as_u64()
            .map(|v| v as u32)
            .or_else(|| n.as_i64().map(|v| v as u32)),
        Value::Bool(flag) => Some(u32::from(*flag)),
        Value::String(text) => {
            let text = text.trim();
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                text.parse().ok()
            }
        }
        _ => None,
    }
}

fn flag(map: &BTreeMap<String, Value>, key: &str) -> bool {
    matches!(map.get(key), Some(Value::Bool(true)))
}

fn read_fpu_regs(uc: *mut c_void) -> Result<Vec<(u32, u64)>, String> {
    let mut regs = Vec::with_capacity(33);
    regs.push((
        unicorn_ffi::UC_ARM_REG_FPSCR,
        read_reg(uc, unicorn_ffi::UC_ARM_REG_FPSCR)?,
    ));
    for index in 0..32 {
        let id = unicorn_ffi::UC_ARM_REG_S0 + index;
        regs.push((id, read_reg(uc, id)?));
    }
    Ok(regs)
}

fn read_regs(uc: *mut c_void) -> Result<Vec<(u32, u64)>, String> {
    let mut regs = Vec::new();
    for index in 0..13 {
        let id = unicorn_ffi::UC_ARM_REG_R0 + index;
        regs.push((id, read_reg(uc, id)?));
    }
    for id in [
        unicorn_ffi::UC_ARM_REG_SP,
        unicorn_ffi::UC_ARM_REG_LR,
        unicorn_ffi::UC_ARM_REG_PC,
        unicorn_ffi::UC_ARM_REG_XPSR,
        unicorn_ffi::UC_ARM_REG_MSP,
        unicorn_ffi::UC_ARM_REG_PSP,
        unicorn_ffi::UC_ARM_REG_CONTROL,
        unicorn_ffi::UC_ARM_REG_PRIMASK,
        unicorn_ffi::UC_ARM_REG_BASEPRI,
        unicorn_ffi::UC_ARM_REG_FAULTMASK,
    ] {
        regs.push((id, read_reg(uc, id)?));
    }
    Ok(regs)
}

fn write_mem(uc: *mut c_void, addr: u32, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    check(
        unsafe {
            uc_mem_write(
                uc,
                addr as u64,
                bytes.as_ptr() as *const c_void,
                bytes.len(),
            )
        },
        &format!("uc_mem_write {addr:#x}"),
    )
}

fn read_mem(uc: *mut c_void, addr: u32, bytes: &mut [u8]) -> Result<(), String> {
    check(
        unsafe {
            uc_mem_read(
                uc,
                addr as u64,
                bytes.as_mut_ptr() as *mut c_void,
                bytes.len(),
            )
        },
        &format!("uc_mem_read {addr:#x}"),
    )
}

fn write_reg(uc: *mut c_void, reg: u32, value: u64) -> Result<(), String> {
    check(
        unsafe { uc_reg_write(uc, reg as i32, &value) },
        "uc_reg_write",
    )
}

fn read_reg(uc: *mut c_void, reg: u32) -> Result<u64, String> {
    let mut value = 0u64;
    check(
        unsafe { uc_reg_read(uc, reg as i32, &mut value) },
        "uc_reg_read",
    )?;
    Ok(value)
}

fn fn_addr(func: *const ()) -> u64 {
    func as usize as u64
}

fn edge_count(map: &[u8]) -> usize {
    map.iter()
        .enumerate()
        .filter(|(index, slot)| **slot != 0 && !(*index == 0 && **slot == 1))
        .count()
}

extern "C" fn flush_tlb(uc: *mut c_void) {
    unsafe { unicorn_ffi::uc_ctl(uc, unicorn_ffi::ctl_flush_tlb()) };
}

extern "C" fn on_flash_protect(uc: *mut c_void, base: u32, size: u32, writable: bool) {
    let perms = if writable {
        unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE
    } else {
        unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_EXEC
    };
    unsafe {
        let _ = uc_mem_protect(uc, u64::from(base), size as usize, perms);
        unicorn_ffi::uc_ctl(uc, unicorn_ffi::ctl_flush_tlb());
    }
}

extern "C" fn on_slow(addr: u64, size: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    let host = unsafe { &mut *(user as *mut Host) };
    host.slow += 1;
    if !host.eng.is_null() {
        unsafe { (*host.eng).finish_yielded_block(addr as u32, size) };
    }
}

extern "C" fn on_mmio(addr: u32, _size: u32, _value: u32, _write: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    let host = unsafe { &mut *(user as *mut Host) };
    if host.fallbacks.len() < 64 && !host.fallbacks.contains(&addr) {
        host.fallbacks.push(addr);
    }
}

extern "C" fn on_intr(_uc: *mut c_void, intno: u32, user: *mut c_void) {
    if user.is_null() {
        return;
    }
    unsafe { (*(user as *mut Engine)).on_unicorn_intr(intno) };
}

extern "C" fn on_flash_write(
    uc: *mut c_void,
    _access: i32,
    address: u64,
    size: i32,
    value: i64,
    user: *mut c_void,
) {
    if user.is_null() || size <= 0 || size > 8 {
        return;
    }
    let host = unsafe { &mut *(user as *mut Host) };
    if host.flash_alias_size == 0 || host.eng.is_null() {
        return;
    }
    let eng = unsafe { &*host.eng };
    let Some(alias) = eng.flash_alias_addr(address as u32) else {
        return;
    };
    if alias.saturating_add(size as u32) > host.flash_alias_size {
        return;
    }
    let mut buf = [0u8; 8];
    let n = size as usize;
    buf[..n].copy_from_slice(&(value as u64).to_le_bytes()[..n]);
    if host.flash_alias_pending.len() < 32 {
        host.flash_alias_pending.push((alias, size as u8, buf));
    }
    if host.flash_alias_replay {
        return;
    }
    unsafe {
        unicorn_ffi::uc_emu_stop(uc);
    }
}

extern "C" fn on_mem_fault(
    uc: *mut c_void,
    kind: i32,
    address: u64,
    _size: i32,
    _value: i64,
    user: *mut c_void,
) -> bool {
    if user.is_null() {
        return false;
    }
    let host = unsafe { &mut *(user as *mut Host) };
    let (label, prot) = match kind {
        unicorn_ffi::UC_MEM_FETCH_UNMAPPED => ("unmapped fetch", false),
        unicorn_ffi::UC_MEM_READ_UNMAPPED => ("unmapped read", false),
        unicorn_ffi::UC_MEM_WRITE_UNMAPPED => ("unmapped write", false),
        unicorn_ffi::UC_MEM_FETCH_PROT => ("prot fetch", true),
        unicorn_ffi::UC_MEM_READ_PROT => ("prot read", true),
        unicorn_ffi::UC_MEM_WRITE_PROT => ("prot write", true),
        _ => ("unmapped access", false),
    };
    if kind == unicorn_ffi::UC_MEM_WRITE_PROT && !host.eng.is_null() {
        let eng = unsafe { &mut *host.eng };
        if eng.flash_programming_active() && eng.in_flash_window(address) {
            eng.flash_open_page = Some((address as u32) & !0xFFF);
            eng.flash_mutations = eng.flash_mutations.wrapping_add(1);
            return false;
        }
    }
    if prot || kind == unicorn_ffi::UC_MEM_FETCH_UNMAPPED || !host.action_log {
        if !host.eng.is_null() {
            unsafe {
                (*host.eng).stop_detail = format!("{label} at {address:#x}");
                (*host.eng).fault_text = (*host.eng).stop_detail.clone();
            }
        }
        return false;
    }
    let page = address & !0xFFF;
    if unsafe {
        uc_mem_map(
            uc,
            page,
            PAGE as usize,
            unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE,
        )
    } != 0
    {
        return false;
    }
    if host.read_default != 0 {
        let word = host.read_default.to_le_bytes();
        let mut fill = vec![0u8; PAGE as usize];
        for chunk in fill.chunks_mut(4) {
            chunk.copy_from_slice(&word);
        }
        unsafe { uc_mem_write(uc, page, fill.as_ptr() as *const c_void, fill.len()) };
    }
    true
}

#[cfg(test)]
mod bus_claim {
    use super::*;
    use crate::config::parse_config;

    #[test]
    fn claim_restores_spi_i2c_and_f4_adc_from_the_board_file() {
        let text = r#"
name: bus
arch: cortex-m
chip: stm32f407
devices:
  - {name: spi_idle, kind: spi, peripheral: spi1, miso: 0x5A}
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x50}
  - {name: sense, kind: adc, peripheral: adc, channel: 12, value: 3000}
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).expect("yaml");
        let mut uc = std::ptr::null_mut();
        crate::unicorn_ffi::check(
            unsafe {
                crate::unicorn_ffi::uc_open(
                    crate::unicorn_ffi::UC_ARCH_ARM,
                    crate::unicorn_ffi::UC_MODE_THUMB
                        | crate::unicorn_ffi::UC_MODE_MCLASS
                        | crate::unicorn_ffi::UC_MODE_LITTLE_ENDIAN,
                    &mut uc,
                )
            },
            "uc_open",
        )
        .expect("uc_open");
        struct CloseUc(*mut std::os::raw::c_void);
        impl Drop for CloseUc {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { crate::unicorn_ffi::uc_close(self.0) };
                }
            }
        }
        let _close = CloseUc(uc);
        let mut eng = Engine::new();
        eng.bind(&JigBind {
            uc: uc as u64,
            mem_read: fn_addr(crate::unicorn_ffi::uc_mem_read as *const ()),
            mem_write: fn_addr(crate::unicorn_ffi::uc_mem_write as *const ()),
            reg_read: fn_addr(crate::unicorn_ffi::uc_reg_read as *const ()),
            reg_write: fn_addr(crate::unicorn_ffi::uc_reg_write as *const ()),
            hook_add: fn_addr(crate::unicorn_ffi::uc_hook_add as *const ()),
            emu_stop: fn_addr(crate::unicorn_ffi::uc_emu_stop as *const ()),
            reg_sp: 0,
            reg_msp: 0,
            reg_psp: 0,
            reg_xpsr: 0,
            reg_primask: 0,
            reg_basepri: 0,
            reg_faultmask: 0,
            reg_pc: 0,
            gate: 0,
            step_gate: 0,
            reg_lr: 0,
            reg_control: 0,
            reg_r0: 0,
        });
        let Claimed { kinds, .. } = claim(&mut eng, &cfg).expect("claim");
        assert!(kinds.iter().any(|kind| matches!(kind, DevKind::Spi)));
        assert!(kinds.iter().any(|kind| matches!(kind, DevKind::I2c)));
        assert!(kinds.iter().any(|kind| matches!(kind, DevKind::AdcF4)));
        let spi = 0x4001_3000u32;
        let i2c = 0x4000_5400u32;
        let adc = 0x4001_2000u32;
        assert_eq!(eng.on_mmio_read(spi + 8, 4).unwrap() & 2, 2);
        assert!(eng.guest_write(spi + 0x0C, 4, 0x01));
        assert_ne!(eng.on_mmio_read(spi + 8, 4).unwrap() & 1, 0);
        assert!(eng.guest_write(i2c, 4, 1 | (1 << 8)));
        assert_ne!(eng.on_mmio_read(i2c + 0x14, 4).unwrap() & 1, 0);
        assert!(eng.guest_write(i2c + 0x10, 4, 0xA0));
        assert_ne!(eng.on_mmio_read(i2c + 0x14, 4).unwrap() & 2, 0);
        assert!(eng.guest_write(adc + 0x34, 4, 12));
        assert!(eng.guest_write(adc + 8, 4, 1 << 30));
        assert_ne!(eng.on_mmio_read(adc, 4).unwrap() & 2, 0);
        let snap = snap_devices(&eng, &kinds);
        assert_eq!(eng.on_mmio_read(spi + 0x0C, 4), Some(0x5A));
        assert!(eng.guest_write(i2c, 4, 1 | (1 << 9)));
        assert_eq!(eng.on_mmio_read(adc + 0x4C, 4), Some(3000));
        restore_devices(&mut eng, &snap);
        assert_ne!(eng.on_mmio_read(spi + 8, 4).unwrap() & 1, 0);
        assert_ne!(eng.on_mmio_read(i2c + 0x14, 4).unwrap() & 2, 0);
        assert_ne!(eng.on_mmio_read(i2c + 0x18, 4).unwrap() & 4, 0);
        assert_ne!(eng.on_mmio_read(adc, 4).unwrap() & 2, 0);
        assert_eq!(eng.on_mmio_read(adc + 0x4C, 4), Some(3000));
        assert_eq!(eng.on_mmio_read(spi + 0x0C, 4), Some(0x5A));
    }

    #[test]
    fn claim_usb_cdc_snapshots_and_leaves_a_bare_otg_on_reset() {
        let text = r#"
name: cdc
arch: cortex-m
chip: stm32f407
devices:
  - {name: console, kind: usb_cdc, peripheral: otg_fs, connect_after_us: 10}
"#;
        let cfg = parse_config(serde_yaml::from_str(text).unwrap()).expect("yaml");
        let mut uc = std::ptr::null_mut();
        crate::unicorn_ffi::check(
            unsafe {
                crate::unicorn_ffi::uc_open(
                    crate::unicorn_ffi::UC_ARCH_ARM,
                    crate::unicorn_ffi::UC_MODE_THUMB
                        | crate::unicorn_ffi::UC_MODE_MCLASS
                        | crate::unicorn_ffi::UC_MODE_LITTLE_ENDIAN,
                    &mut uc,
                )
            },
            "uc_open",
        )
        .expect("uc_open");
        struct CloseUc(*mut std::os::raw::c_void);
        impl Drop for CloseUc {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { crate::unicorn_ffi::uc_close(self.0) };
                }
            }
        }
        let _close = CloseUc(uc);
        let mut eng = Engine::new();
        eng.bind(&JigBind {
            uc: uc as u64,
            mem_read: fn_addr(crate::unicorn_ffi::uc_mem_read as *const ()),
            mem_write: fn_addr(crate::unicorn_ffi::uc_mem_write as *const ()),
            reg_read: fn_addr(crate::unicorn_ffi::uc_reg_read as *const ()),
            reg_write: fn_addr(crate::unicorn_ffi::uc_reg_write as *const ()),
            hook_add: fn_addr(crate::unicorn_ffi::uc_hook_add as *const ()),
            emu_stop: fn_addr(crate::unicorn_ffi::uc_emu_stop as *const ()),
            reg_sp: 0,
            reg_msp: 0,
            reg_psp: 0,
            reg_xpsr: 0,
            reg_primask: 0,
            reg_basepri: 0,
            reg_faultmask: 0,
            reg_pc: 0,
            gate: 0,
            step_gate: 0,
            reg_lr: 0,
            reg_control: 0,
            reg_r0: 0,
        });
        let Claimed { kinds, usbs, .. } = claim(&mut eng, &cfg).expect("claim");
        assert!(kinds.iter().any(|kind| matches!(kind, DevKind::Usb)));
        assert_eq!(usbs, vec!["otg_fs".to_string()]);
        assert_eq!(eng.on_mmio_read(0x5000_0040, 4), Some(0x4F54_281A));
        assert_eq!(eng.on_mmio_read(0x5002_0000, 4), Some(0));
        assert_ne!(eng.on_mmio_read(0x4004_0010, 4).unwrap() & (1 << 31), 0);
        assert_eq!(eng.on_mmio_read(0x4004_0040, 4), Some(0));
        let snap = snap_devices(&eng, &kinds);
        assert!(eng.guest_write(0x5000_0008, 4, 1));
        assert_eq!(eng.on_mmio_read(0x5000_0008, 4), Some(1));
        restore_devices(&mut eng, &snap);
        assert_eq!(eng.on_mmio_read(0x5000_0008, 4), Some(0));
        assert!(!eng.usb_cdc_ready(0));
    }

    #[test]
    fn usb_input_stays_raw_unless_a_newline_is_requested() {
        assert_eq!(frame_usb(b"abc", 8, false), b"abc");
        assert_eq!(frame_usb(b"abc", 2, false), b"ab");
        assert_eq!(frame_usb(b"abc", 8, true), b"abc\n");
        assert_eq!(frame_usb(b"abc\n", 8, true), b"abc\n");
        assert_eq!(frame_usb(b"abc\r", 8, true), b"abc\r");
        assert_eq!(frame_usb(b"", 8, true), b"\n");
        assert_eq!(frame_usb(b"abcdef", 4, true), b"abc\n");
        assert_eq!(frame_usb(b"abcdef", 1, true), b"\n");
        assert_eq!(frame_usb(b"ab", 3, true), b"ab\n");
        assert_eq!(frame_usb(b"abc\n", 4, true), b"abc\n");
        assert_eq!(frame_usb(b"ab\ncdef", 4, true), b"ab\n");
        assert_eq!(frame_usb(b"abcdef", 0, true), b"abcdef\n");
    }
}

#[cfg(test)]
mod redirect_restart {
    use super::*;
    use crate::config::parse_config;

    const FLASH: u32 = 0x0800_0000;
    const SRAM: u32 = 0x2000_0000;
    const MISS: u32 = FLASH + 0x100;
    const HANDLER: u32 = FLASH + 0x200;
    const IT: u32 = FLASH + 0x180;
    const SENTINEL: u32 = 0x3C;

    fn slice_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x220];
        put_word(&mut image, 0x00, SRAM + 0x2000);
        put_word(&mut image, 0x04, FLASH + 0x09);
        put_half(&mut image, 0x08, 0xBE00);
        // Straight block that must not run when a redirect is outstanding.
        put_half(&mut image, 0x100, 0x2007);
        put_half(&mut image, 0x102, 0xE7FE);
        // ittt cs ; three movs ; mov ; bkpt. The span ends at IT + 8.
        put_half(&mut image, 0x180, 0xBF2E);
        put_half(&mut image, 0x182, 0x2001);
        put_half(&mut image, 0x184, 0x2102);
        put_half(&mut image, 0x186, 0x2203);
        put_half(&mut image, 0x188, 0x2304);
        put_half(&mut image, 0x18A, 0xBE00);
        // Resume target: store a sentinel, then bkpt.
        put_half(&mut image, 0x200, 0x2000 | SENTINEL as u16);
        put_half(&mut image, 0x202, 0x4901);
        put_half(&mut image, 0x204, 0x6008);
        put_half(&mut image, 0x206, 0xBE00);
        put_word(&mut image, 0x208, SRAM);
        image
    }

    fn put_half(image: &mut [u8], off: u32, half: u16) {
        let off = off as usize;
        image[off..off + 2].copy_from_slice(&half.to_le_bytes());
    }

    fn put_word(image: &mut [u8], off: u32, word: u32) {
        let off = off as usize;
        image[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }

    fn boot_slice() -> Campaign {
        let cfg = parse_config(
            serde_yaml::from_str(
                r#"
name: slice
arch: cortex-m
chip: stm32f103
chip_config:
  flash_kb: 16
  sram_kb: 8
run:
  execution: block
  block_rejoin: true
  timeout_ms: 2000
  max_instructions: 1000
  halt_on_bkpt: true
"#,
            )
            .unwrap(),
        )
        .expect("yaml");
        Campaign::boot(&cfg, &slice_image()).expect("boot")
    }

    fn it_end_of(eng: &Engine) -> u32 {
        let mut cpu = zero_cpu();
        eng.store_cpu(&mut cpu);
        cpu.it_end
    }

    #[test]
    fn hostless_redirect_miss_restarts_instead_of_halting() {
        let mut campaign = boot_slice();
        assert_eq!(campaign.sram_base, SRAM);
        write_reg(campaign.uc, unicorn_ffi::UC_ARM_REG_PC, u64::from(MISS)).expect("pc");
        campaign.eng.redirect_valid = true;
        campaign.eng.redirect_pc = HANDLER;
        let stop = campaign.execute(64, 1000, None, false).expect("execute");
        assert_eq!(stop.status, "halted", "{stop:?}");
        assert_eq!(stop.detail, "bkpt", "{stop:?}");
        assert_eq!(stop.pc & !1, HANDLER + 6, "{stop:?}");
        assert!(stop.instructions > 0, "{stop:?}");
        assert_eq!(campaign.sram_u32(0).unwrap(), SENTINEL, "{stop:?}");
        assert_eq!(campaign.eng.take_redirect_restart(), None);
    }

    #[test]
    fn execute_keeps_it_end_across_chunks_until_restore() {
        let mut campaign = boot_slice();
        write_reg(campaign.uc, unicorn_ffi::UC_ARM_REG_PC, u64::from(IT)).expect("pc");
        // Carry set so the `ittt cs` body retires instead of being skipped.
        write_reg(
            campaign.uc,
            unicorn_ffi::UC_ARM_REG_XPSR,
            (1 << 24) | (1 << 29),
        )
        .expect("xpsr");
        let first = campaign.execute(2, 1000, None, false).expect("first chunk");
        assert_eq!(first.status, "instruction_limit", "{first:?}");
        assert_eq!(it_end_of(&campaign.eng), IT + 8, "{first:?}");
        // A stop inside the span can land on the first instruction after it
        // when Unicorn defers `emu_stop` until the IT block ends. Step back
        // into the span so the next chunk is still inside it.
        write_reg(campaign.uc, unicorn_ffi::UC_ARM_REG_PC, u64::from(IT + 2)).expect("rewind");

        // Drop the IT opcode so a lookback cannot rediscover the span.
        let page = u64::from(FLASH);
        check(
            unsafe {
                unicorn_ffi::uc_mem_protect(
                    campaign.uc,
                    page,
                    PAGE as usize,
                    unicorn_ffi::UC_PROT_READ
                        | unicorn_ffi::UC_PROT_WRITE
                        | unicorn_ffi::UC_PROT_EXEC,
                )
            },
            "open flash",
        )
        .expect("protect");
        write_mem(campaign.uc, IT, &0xBF00u16.to_le_bytes()).expect("patch");
        check(
            unsafe {
                unicorn_ffi::uc_mem_protect(
                    campaign.uc,
                    page,
                    PAGE as usize,
                    unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_EXEC,
                )
            },
            "close flash",
        )
        .expect("protect");
        unsafe { unicorn_ffi::uc_ctl(campaign.uc, unicorn_ffi::ctl_flush_tb()) };

        let second = campaign
            .execute(1, 1000, None, false)
            .expect("second chunk");
        assert_eq!(second.status, "instruction_limit", "{second:?}");
        assert_eq!(it_end_of(&campaign.eng), IT + 8, "{second:?}");

        campaign.restore().expect("restore");
        let restored = campaign
            .execute(4, 1000, None, false)
            .expect("restored chunk");
        assert_eq!(restored.status, "halted", "{restored:?}");
        assert_eq!(restored.detail, "bkpt", "{restored:?}");
        assert_eq!(it_end_of(&campaign.eng), 0, "{restored:?}");
    }

    fn push_u16(img: &mut Vec<u8>, value: u16) {
        img.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(img: &mut Vec<u8>, value: u32) {
        img.extend_from_slice(&value.to_le_bytes());
    }

    fn ldr_pc(img: &[u8], rt: u16, pool_off: usize) -> u16 {
        let base = (img.len() + 4) & !3;
        let diff = pool_off - base;
        assert!(diff.is_multiple_of(4) && diff / 4 <= 255);
        0x4800 | (rt << 8) | ((diff / 4) as u16)
    }

    #[test]
    fn flash_boot_writes_survive_checkpoint_restore_and_unmapped_writes_fault() {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2000_5000);
        push_u32(&mut img, 0x0800_0009);
        let insn = ldr_pc(&img, 0, 0x40);
        push_u16(&mut img, insn);
        let insn = ldr_pc(&img, 1, 0x44);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6041); // str r1, [r0, #4] KEY1
        let insn = ldr_pc(&img, 1, 0x48);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6041); // KEY2
        push_u16(&mut img, 0x2101); // movs r1, #1
        push_u16(&mut img, 0x6101); // str r1, [r0, #0x10] PG
        let insn = ldr_pc(&img, 2, 0x4C);
        push_u16(&mut img, insn);
        let insn = ldr_pc(&img, 3, 0x50);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6013); // str r3, [r2]
        push_u16(&mut img, 0xBF00);
        push_u16(&mut img, 0xBF00);
        push_u16(&mut img, 0xBF00);
        push_u16(&mut img, 0xBF00);
        let insn = ldr_pc(&img, 3, 0x54);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x6013); // second write
        push_u16(&mut img, 0xE7FE); // b .
        while img.len() < 0x40 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4002_2000); // FLASH
        push_u32(&mut img, 0x4567_0123);
        push_u32(&mut img, 0xCDEF_89AB);
        push_u32(&mut img, 0x0800_4000);
        push_u32(&mut img, 0xA5A5_A5A5);
        push_u32(&mut img, 0x5A5A_5A5A);

        let cfg = parse_config(
            serde_yaml::from_str(
                "name: flash\narch: cortex-m\nchip: stm32f103\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 20000\n  halt_on_bkpt: true\n",
            )
            .unwrap(),
        )
        .unwrap();
        let mut campaign = Campaign::boot(&cfg, &img).expect("boot");
        let first = campaign.execute(16, 1000, None, false).expect("program");
        assert_ne!(first.status, "fault", "{first:?}");
        let written = campaign.read_bytes(0x0800_4000, 4).expect("read");
        assert_eq!(written, 0xA5A5_A5A5u32.to_le_bytes());
        campaign.capture().expect("checkpoint");
        let second = campaign.execute(24, 1000, None, false).expect("mutate");
        assert_ne!(second.status, "fault", "{second:?}");
        let mutated = campaign.read_bytes(0x0800_4000, 4).expect("mut");
        assert_eq!(mutated, 0x5A5A_5A5Au32.to_le_bytes());
        campaign.restore().expect("restore");
        let restored = campaign.read_bytes(0x0800_4000, 4).expect("restored");
        assert_eq!(restored, 0xA5A5_A5A5u32.to_le_bytes());

        let mut fault = Vec::new();
        push_u32(&mut fault, 0x2000_5000);
        push_u32(&mut fault, 0x0800_0009);
        push_u16(&mut fault, 0x2000); // movs r0, #0
        push_u16(&mut fault, 0x6003); // str r3, [r0]
        let mut bad = Campaign::boot(&cfg, &fault).expect("boot fault");
        let stop = bad.execute(8, 1000, None, false).expect("run");
        assert_eq!(stop.status, "fault", "{stop:?}");
        assert!(
            stop.detail.contains("prot write") || stop.detail.contains("unmapped"),
            "{stop:?}"
        );
    }

    #[test]
    fn l4_flash_page_erase_reads_ff_and_double_word_program_persists() {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2000_5000);
        push_u32(&mut img, 0x0800_0009);
        let insn = ldr_pc(&img, 4, 0x50);
        push_u16(&mut img, insn); // r4 = FLASH
        let insn = ldr_pc(&img, 1, 0x54);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // str r1, [r4, #8] KEY1
        let insn = ldr_pc(&img, 1, 0x58);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // KEY2
        let insn = ldr_pc(&img, 1, 0x5C);
        push_u16(&mut img, insn); // erase CR
        push_u16(&mut img, 0x6161); // str r1, [r4, #0x14]
        let insn = ldr_pc(&img, 2, 0x60);
        push_u16(&mut img, insn); // r2 = 0x0800_4000
        push_u16(&mut img, 0x2101); // movs r1, #1 PG
        push_u16(&mut img, 0x6161); // str r1, [r4, #0x14]
        let insn = ldr_pc(&img, 0, 0x64);
        push_u16(&mut img, insn); // r0 = low
        let insn = ldr_pc(&img, 1, 0x68);
        push_u16(&mut img, insn); // r1 = high
        // strd r0, r1, [r2]
        push_u16(&mut img, 0xE9C2);
        push_u16(&mut img, 0x0100);
        push_u16(&mut img, 0xBE00); // bkpt
        while img.len() < 0x50 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4002_2000);
        push_u32(&mut img, 0x4567_0123);
        push_u32(&mut img, 0xCDEF_89AB);
        push_u32(&mut img, (1 << 1) | (8 << 3) | (1 << 16));
        push_u32(&mut img, 0x0800_4000);
        push_u32(&mut img, 0x0123_4567);
        push_u32(&mut img, 0x89AB_CDEF);

        let cfg = parse_config(
            serde_yaml::from_str(
                "name: l4flash\narch: cortex-m\nchip: stm32l4\ncpu: cortex-m4f\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 20000\n  halt_on_bkpt: true\n",
            )
            .unwrap(),
        )
        .unwrap();
        let mut campaign = Campaign::boot(&cfg, &img).expect("boot");
        let unused = campaign.read_bytes(0x0800_4000, 8).expect("erased");
        assert_eq!(unused, vec![0xFF; 8]);
        let stop = campaign.execute(64, 1000, None, false).expect("program");
        assert_eq!(stop.status, "halted", "{stop:?}");
        let erased = campaign.read_bytes(0x0800_4000, 8).expect("programmed");
        let mut want = Vec::new();
        want.extend_from_slice(&0x0123_4567u32.to_le_bytes());
        want.extend_from_slice(&0x89AB_CDEFu32.to_le_bytes());
        assert_eq!(erased, want);
        let page_tail = campaign.read_bytes(0x0800_4008, 4).expect("tail");
        assert_eq!(page_tail, vec![0xFF; 4]);
        let next_page = campaign.read_bytes(0x0800_4800, 4).expect("next");
        assert_eq!(next_page, vec![0xFF; 4]);
        let alias = campaign.read_bytes(0x0000_4000, 8).expect("alias");
        assert_eq!(alias, want);
    }

    #[test]
    fn l4_flash_two_word_program_and_consecutive_page_erases_persist() {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2000_5000);
        push_u32(&mut img, 0x0800_0009);
        let insn = ldr_pc(&img, 4, 0x60);
        push_u16(&mut img, insn); // r4 = FLASH
        let insn = ldr_pc(&img, 1, 0x64);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // KEY1
        let insn = ldr_pc(&img, 1, 0x68);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // KEY2
        let insn = ldr_pc(&img, 1, 0x6C);
        push_u16(&mut img, insn); // erase page 8
        push_u16(&mut img, 0x6161);
        let insn = ldr_pc(&img, 1, 0x70);
        push_u16(&mut img, insn); // erase page 9
        push_u16(&mut img, 0x6161);
        push_u16(&mut img, 0x2101); // PG
        push_u16(&mut img, 0x6161);
        let insn = ldr_pc(&img, 2, 0x74);
        push_u16(&mut img, insn); // r2 = 0x0800_4000
        let insn = ldr_pc(&img, 0, 0x78);
        push_u16(&mut img, insn); // low
        let insn = ldr_pc(&img, 1, 0x7C);
        push_u16(&mut img, insn); // high
        push_u16(&mut img, 0x6010); // str r0, [r2]
        push_u16(&mut img, 0x6051); // str r1, [r2, #4]
        push_u16(&mut img, 0xBE00); // bkpt
        while img.len() < 0x60 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4002_2000);
        push_u32(&mut img, 0x4567_0123);
        push_u32(&mut img, 0xCDEF_89AB);
        push_u32(&mut img, (1 << 1) | (8 << 3) | (1 << 16));
        push_u32(&mut img, (1 << 1) | (9 << 3) | (1 << 16));
        push_u32(&mut img, 0x0800_4000);
        push_u32(&mut img, 0x1111_2222);
        push_u32(&mut img, 0x3333_4444);

        let cfg = parse_config(
            serde_yaml::from_str(
                "name: l4flash2\narch: cortex-m\nchip: stm32l4\ncpu: cortex-m4f\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 20000\n  halt_on_bkpt: true\n",
            )
            .unwrap(),
        )
        .unwrap();
        let mut campaign = Campaign::boot(&cfg, &img).expect("boot");
        let stop = campaign.execute(80, 1000, None, false).expect("program");
        assert_eq!(stop.status, "halted", "{stop:?}");
        let mut want = Vec::new();
        want.extend_from_slice(&0x1111_2222u32.to_le_bytes());
        want.extend_from_slice(&0x3333_4444u32.to_le_bytes());
        assert_eq!(campaign.read_bytes(0x0800_4000, 8).expect("words"), want);
        assert_eq!(campaign.read_bytes(0x0000_4000, 8).expect("alias"), want);
        assert_eq!(
            campaign.read_bytes(0x0800_4800, 4).expect("erased page 9"),
            vec![0xFF; 4]
        );
        assert_eq!(
            campaign.read_bytes(0x0000_4800, 4).expect("alias page 9"),
            vec![0xFF; 4]
        );
        let sr = campaign.read_bytes(0x4002_2010, 4).expect("sr");
        assert_eq!(u32::from_le_bytes(sr.try_into().unwrap()) & (1 << 16), 0);
    }

    fn l4_program_then_erase_image(bank1: u32, bank2: Option<u32>, erase_cr: u32) -> Vec<u8> {
        let mut img = Vec::new();
        push_u32(&mut img, 0x2000_5000);
        push_u32(&mut img, 0x0800_0009);
        let insn = ldr_pc(&img, 4, 0x70);
        push_u16(&mut img, insn); // FLASH
        let insn = ldr_pc(&img, 1, 0x74);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // KEY1
        let insn = ldr_pc(&img, 1, 0x78);
        push_u16(&mut img, insn);
        push_u16(&mut img, 0x60A1); // KEY2
        push_u16(&mut img, 0x2101); // PG
        push_u16(&mut img, 0x6161);
        let insn = ldr_pc(&img, 2, 0x7C);
        push_u16(&mut img, insn); // bank1 addr
        let insn = ldr_pc(&img, 0, 0x80);
        push_u16(&mut img, insn); // marker
        push_u16(&mut img, 0x6010); // str r0, [r2]
        if bank2.is_some() {
            let insn = ldr_pc(&img, 2, 0x84);
            push_u16(&mut img, insn);
            push_u16(&mut img, 0x6010);
        }
        let insn = ldr_pc(&img, 1, 0x88);
        push_u16(&mut img, insn); // erase CR
        push_u16(&mut img, 0x6161);
        push_u16(&mut img, 0xBE00);
        while img.len() < 0x70 {
            push_u16(&mut img, 0xBF00);
        }
        push_u32(&mut img, 0x4002_2000);
        push_u32(&mut img, 0x4567_0123);
        push_u32(&mut img, 0xCDEF_89AB);
        push_u32(&mut img, bank1);
        push_u32(&mut img, 0xA5A5_5A5A);
        push_u32(&mut img, bank2.unwrap_or(bank1));
        push_u32(&mut img, erase_cr);
        img
    }

    fn boot_l4_flash(flash_kb: u32, img: &[u8]) -> Campaign {
        let cfg = parse_config(
            serde_yaml::from_str(&format!(
                "name: l4bank\narch: cortex-m\nchip: stm32l4\ncpu: cortex-m4f\nchip_config:\n  flash_kb: {flash_kb}\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 20000\n  halt_on_bkpt: true\n"
            ))
            .unwrap(),
        )
        .unwrap();
        Campaign::boot(&cfg, img).expect("boot")
    }

    #[test]
    fn l4_dual_bank_erase_honors_bker_without_clobbering_the_other_bank() {
        let marker = 0xA5A5_5A5Au32.to_le_bytes();
        let bank1 = 0x0800_4000;
        let bank2 = 0x0808_4000;

        let img = l4_program_then_erase_image(
            bank1,
            Some(bank2),
            (1 << 1) | (8 << 3) | (1 << 16),
        );
        let mut campaign = boot_l4_flash(1024, &img);
        let stop = campaign.execute(80, 1000, None, false).expect("bank1 erase");
        assert_eq!(stop.status, "halted", "{stop:?}");
        assert_eq!(campaign.read_bytes(bank1, 4).expect("bank1"), vec![0xFF; 4]);
        assert_eq!(campaign.read_bytes(bank2, 4).expect("bank2"), marker);
        assert_eq!(campaign.read_bytes(0x0000_4000, 4).expect("alias bank1"), vec![0xFF; 4]);
        assert_eq!(campaign.read_bytes(0x0008_4000, 4).expect("alias bank2"), marker);

        let img = l4_program_then_erase_image(
            bank1,
            Some(bank2),
            (1 << 1) | (8 << 3) | (1 << 11) | (1 << 16),
        );
        let mut campaign = boot_l4_flash(1024, &img);
        let stop = campaign.execute(80, 1000, None, false).expect("bank2 erase");
        assert_eq!(stop.status, "halted", "{stop:?}");
        assert_eq!(campaign.read_bytes(bank1, 4).expect("bank1"), marker);
        assert_eq!(campaign.read_bytes(bank2, 4).expect("bank2"), vec![0xFF; 4]);
        assert_eq!(campaign.read_bytes(0x0000_4000, 4).expect("alias bank1"), marker);
        assert_eq!(
            campaign.read_bytes(0x0008_4000, 4).expect("alias bank2"),
            vec![0xFF; 4]
        );
    }

    #[test]
    fn l4_single_bank_erase_ignores_bker_and_stays_inside_256k() {
        let marker = 0xA5A5_5A5Au32.to_le_bytes();
        let bank1 = 0x0800_4000;
        let last = 0x0803_F800;
        let img = l4_program_then_erase_image(
            bank1,
            Some(last),
            (1 << 1) | (127 << 3) | (1 << 11) | (1 << 16),
        );
        let mut campaign = boot_l4_flash(256, &img);
        let stop = campaign.execute(80, 1000, None, false).expect("single bank");
        assert_eq!(stop.status, "halted", "{stop:?}");
        assert_eq!(campaign.read_bytes(bank1, 4).expect("kept"), marker);
        assert_eq!(campaign.read_bytes(last, 4).expect("erased"), vec![0xFF; 4]);
        assert_eq!(campaign.read_bytes(0x0000_4000, 4).expect("alias kept"), marker);
        assert_eq!(
            campaign.read_bytes(0x0003_F800, 4).expect("alias erased"),
            vec![0xFF; 4]
        );
    }
}

#[cfg(test)]
mod snapshot_hooks {
    use super::*;
    use crate::config::parse_config;
    use jig_core::{BoundaryFn, BOUNDARY_WFI};

    const FLASH: u32 = 0x0800_0000;
    const SRAM: u32 = 0x2000_0000;

    fn machine() -> MachineConfig {
        parse_config(
            serde_yaml::from_str(
                r#"
name: snap
arch: cortex-m
chip: stm32f103
chip_config:
  flash_kb: 16
  sram_kb: 8
run:
  execution: block
  block_rejoin: true
  timeout_ms: 2000
  max_instructions: 32
  halt_on_bkpt: true
"#,
            )
            .unwrap(),
        )
        .expect("yaml")
    }

    fn spin_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x20];
        image[0..4].copy_from_slice(&(SRAM + 0x2000).to_le_bytes());
        image[4..8].copy_from_slice(&(FLASH + 9).to_le_bytes());
        image[8..10].copy_from_slice(&0x2001u16.to_le_bytes()); // movs r0, #1
        image[10..12].copy_from_slice(&0x4901u16.to_le_bytes()); // ldr r1, [pc, #4]
        image[12..14].copy_from_slice(&0x6008u16.to_le_bytes()); // str r0, [r1]
        image[14..16].copy_from_slice(&0xE7FEu16.to_le_bytes()); // b .
        image[16..20].copy_from_slice(&SRAM.to_le_bytes());
        image
    }

    fn wfi_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x10];
        image[0..4].copy_from_slice(&(SRAM + 0x2000).to_le_bytes());
        image[4..8].copy_from_slice(&(FLASH + 9).to_le_bytes());
        image[8..10].copy_from_slice(&0xBF30u16.to_le_bytes()); // wfi
        image[10..12].copy_from_slice(&0xE7FEu16.to_le_bytes()); // b .
        image
    }

    struct WaitHits {
        kinds: Vec<u32>,
        stop: bool,
    }

    extern "C" fn on_wait(user: *mut c_void, kind: u32, _pc: u32, _sp: u32) -> bool {
        let hits = unsafe { &mut *(user as *mut WaitHits) };
        hits.kinds.push(kind);
        hits.stop
    }

    #[test]
    fn guest_snap_clone_restore_matches_live_state() {
        let mut campaign = Campaign::boot(&machine(), &spin_image()).expect("boot");
        let stop = campaign.execute(8, 1000, None, false).expect("run");
        assert_ne!(stop.status, "fault", "{stop:?}");
        let snap = campaign.capture_snapshot().expect("capture");
        let cloned = snap.clone();
        assert_eq!(cloned.regs, snap.regs);
        assert_eq!(cloned.it_end, snap.it_end);
        assert_eq!(cloned.rams, snap.rams);
        assert_eq!(cloned.runtime, snap.runtime);

        let regions = campaign.ram_regions();
        assert!(!regions.is_empty());
        let (base, size) = regions[0];
        let mut before = vec![0u8; size as usize];
        campaign.read_ram_into(0, &mut before).expect("read ram");
        campaign
            .write_ram_slice(base, 0, &0xA5A5_A5A5u32.to_le_bytes())
            .expect("mutate ram");
        let mut mutated = vec![0u8; size as usize];
        campaign.read_ram_into(0, &mut mutated).expect("read mutated");
        assert_ne!(mutated, before);

        campaign.restore_snapshot(&cloned).expect("restore");
        let after = campaign.capture_snapshot().expect("recapture");
        assert_eq!(after.regs, snap.regs);
        assert_eq!(after.rams, snap.rams);
        assert_eq!(after.it_end, snap.it_end);
        assert_eq!(after.runtime.cycle_acc, snap.runtime.cycle_acc);
        assert_eq!(after.runtime.it_end, snap.runtime.it_end);
        assert_eq!(after.runtime.poll_sticky, snap.runtime.poll_sticky);
        let mut restored = vec![0u8; size as usize];
        campaign.read_ram_into(0, &mut restored).expect("read restored");
        assert_eq!(restored, before);
        assert_eq!(campaign.unicorn_handle(), campaign.uc as usize);
        let _ = campaign.engine_mut();
    }

    #[test]
    fn boundary_callback_stops_wfi_and_continue_keeps_running() {
        let mut campaign = Campaign::boot(&machine(), &wfi_image()).expect("boot");
        let mut hits = WaitHits {
            kinds: Vec::new(),
            stop: true,
        };
        let cb: BoundaryFn = on_wait;
        campaign.engine_mut().set_boundary_callback(
            Some(cb),
            &mut hits as *mut WaitHits as *mut c_void,
        );
        let stopped = campaign.execute(16, 1000, None, false).expect("stop");
        assert_eq!(stopped.status, "halted", "{stopped:?}");
        assert_eq!(stopped.detail, "boundary", "{stopped:?}");
        assert!(hits.kinds.contains(&BOUNDARY_WFI), "{:?}", hits.kinds);

        campaign.restore().expect("restore");
        hits.stop = false;
        hits.kinds.clear();
        campaign.engine_mut().set_boundary_callback(
            Some(cb),
            &mut hits as *mut WaitHits as *mut c_void,
        );
        let continued = campaign.execute(16, 1000, None, false).expect("continue");
        assert_ne!(continued.detail, "boundary", "{continued:?}");
        assert!(hits.kinds.contains(&BOUNDARY_WFI), "{:?}", hits.kinds);
        assert!(continued.instructions > stopped.instructions, "{continued:?}");

        campaign.restore().expect("restore");
        campaign
            .engine_mut()
            .set_boundary_callback(None, std::ptr::null_mut());
        hits.kinds.clear();
        let plain = campaign.execute(16, 1000, None, false).expect("plain");
        assert_ne!(plain.detail, "boundary", "{plain:?}");
        assert!(hits.kinds.is_empty());
        assert_eq!(plain.instructions, continued.instructions, "{plain:?}");
    }
}

/// Parse "<kind> at <addr>" memory-fault details. Returns the fault address
/// and whether the access was a write. Fetch faults are not relocated.
fn memory_fault_address(detail: &str) -> Option<(u32, bool)> {
    let (kind, rest) = detail.split_once(" at ")?;
    let write = match kind {
        "prot write" | "unmapped write" => true,
        "prot read" | "unmapped read" => false,
        _ => return None,
    };
    let token = rest.split_whitespace().next()?;
    let addr = if let Some(hex) = token.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        token.parse().ok()?
    };
    Some((addr, write))
}

#[cfg(test)]
mod lpc_boot_rom_tests {
    use super::*;

    #[test]
    fn lpc1768_boot_rom_iap_returns_cmd_success() {
        let yaml = r#"
name: lpc1768-iap
arch: cortex-m
chip: lpc1768
load:
  base: 0x00000000
boot:
  mode: vector
  vector_base: 0x00000000
run:
  execution: block
  max_instructions: 1000
  halt_on_bkpt: true
"#;
        let cfg = crate::config::parse_config(serde_yaml::from_str(yaml).unwrap()).unwrap();
        let mut fw = Vec::new();
        fw.extend_from_slice(&0x1000_4000u32.to_le_bytes()); // SP
        fw.extend_from_slice(&0x0000_0009u32.to_le_bytes()); // Reset (Thumb)
        let code: &[u16] = &[
            0x4C0F, // 08: ldr  r4, [pc, #60] -> 0x48 (0x1FFF_1FF1)
            0x4D10, // 0A: ldr  r5, [pc, #64] -> 0x4C (0x1000_0000)
            0x4E10, // 0C: ldr  r6, [pc, #64] -> 0x50 (0x1000_0100)
            0x2036, // 0E: movs r0, #54
            0x6028, // 10: str  r0, [r5, #0]
            0x0028, // 12: movs r0, r5
            0x0031, // 14: movs r1, r6
            0x47A0, // 16: blx  r4
            0x2037, // 18: movs r0, #55
            0x6028, // 1A: str  r0, [r5, #0]
            0x0028, // 1C: movs r0, r5
            0x1C31, // 1E: adds r1, r6, #0
            0x3120, // 20: adds r1, #0x20
            0x47A0, // 22: blx  r4
            0x203A, // 24: movs r0, #58
            0x6028, // 26: str  r0, [r5, #0]
            0x0028, // 28: movs r0, r5
            0x0031, // 2A: movs r1, r6
            0x3140, // 2C: adds r1, #0x40
            0x47A0, // 2E: blx  r4
            0x2032, // 30: movs r0, #50
            0x6028, // 32: str  r0, [r5, #0]
            0x0028, // 34: movs r0, r5
            0x0031, // 36: movs r1, r6
            0x3160, // 38: adds r1, #0x60
            0x47A0, // 3A: blx  r4
            0xBE00, // 3C: bkpt #0
            0xE7FE, // 3E: b .
            0xBF00, // 40: nop
            0xBF00, // 42: nop
            0xBF00, // 44: nop
            0xBF00, // 46: nop
        ];
        for &hw in code {
            fw.extend_from_slice(&hw.to_le_bytes());
        }
        fw.extend_from_slice(&0x1FFF_1FF1u32.to_le_bytes()); // 0x48
        fw.extend_from_slice(&0x1000_0000u32.to_le_bytes()); // 0x4C
        fw.extend_from_slice(&0x1000_0100u32.to_le_bytes()); // 0x50

        let mut camp = Campaign::boot(&cfg, &fw).expect("boot lpc1768");
        let rep = camp.exec_from_current_state(&[]).expect("exec iap");
        assert_eq!(rep.status, "halted", "IAP calls should halt cleanly, got {rep:?}");

        let read_u32 = |addr: u32| -> u32 {
            let mut b = [0u8; 4];
            let rc = unsafe {
                uc_mem_read(
                    camp.unicorn_handle() as *mut c_void,
                    u64::from(addr),
                    b.as_mut_ptr().cast(),
                    4,
                )
            };
            assert_eq!(rc, 0);
            u32::from_le_bytes(b)
        };
        assert_eq!(read_u32(0x1000_0100), 0);
        assert_eq!(read_u32(0x1000_0104), 0x2601_3F37);
        assert_eq!(read_u32(0x1000_0120), 0);
        assert_eq!(read_u32(0x1000_0124), 0x0000_0402);
        assert_eq!(read_u32(0x1000_0140), 0);
        assert_eq!(read_u32(0x1000_0144), 0x1122_3344);
        assert_eq!(read_u32(0x1000_0148), 0x1122_3345);
        assert_eq!(read_u32(0x1000_014C), 0x1122_3346);
        assert_eq!(read_u32(0x1000_0150), 0x1122_3347);
        assert_eq!(read_u32(0x1000_0160), 0);
    }
}
