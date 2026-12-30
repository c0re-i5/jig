/* SPDX-License-Identifier: MIT */
//! One Unicorn Cortex-M and one `jig_core::Engine`.
//!
//! `exec_one` is the run the fuzzer would repeat: restore the checkpoint,
//! replace USART1 RX with the input, run until the Rust idle halt, and leave
//! edge hits in the map the LibAFL observer reads. Nothing here calls Python.
//! Unclaimed MMIO is counted in `Bounces` and answered with a sticky zero.

use std::os::raw::c_void;

use jig_core::{
    BusSnap, Cbs, Engine, JigBind, JigConfig, JigCpu, JigNvic, JigUsartInfo, JigUsartState,
};

use crate::bounces::{self, Bounces};
use crate::image::{self, echo_image, DAC_CR, FLASH, RESET, SRAM, SRAM_SIZE, USART1};
use crate::unicorn_ffi::{
    self, check, uc_close, uc_ctl, uc_emu_start, uc_mem_map, uc_mem_read, uc_mem_write, uc_open,
    uc_reg_read, uc_reg_write,
};

pub const MAP_SIZE: usize = 1 << 16;
/// Quiet instructions after RX is empty and TX stops growing. Matches
/// `_ExecQuiet`: the halt is inside `Engine::idle_take`, then `emu_stop`.
const IDLE_LIMIT: u64 = 64;
/// Backstop. Unicorn 2 ignores `until` unless exits are enabled, so a missed
/// idle halt ends here instead of spinning the test.
const TIMEOUT_US: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecReport {
    pub input: Vec<u8>,
    pub tx: Vec<u8>,
    pub instructions: u64,
    pub fast_blocks: u64,
    pub idle_halted: bool,
    pub edges: usize,
    pub slow_blocks: u64,
    pub mmio_reads: u64,
    pub mmio_writes: u64,
    pub mmio_addrs: Vec<u32>,
    pub uart_notes: u64,
    pub steps: u64,
    pub redirects: u64,
    pub uc_status: u32,
    pub pc: u32,
    pub fault: String,
}

pub struct Guest {
    uc: *mut c_void,
    eng: Box<Engine>,
    bounces: Box<Bounces>,
    edges: Box<[u8; MAP_SIZE]>,
    baseline: Vec<u8>,
    regs: Vec<(u32, u64)>,
    /// SPI, I2C, and F4 ADC state at boot. `restore_checkpoint` puts it back.
    buses: Vec<BusSnap>,
}

impl Guest {
    pub fn boot() -> Result<Self, String> {
        let mut uc = std::ptr::null_mut();
        let mode = unicorn_ffi::UC_MODE_THUMB
            | unicorn_ffi::UC_MODE_MCLASS
            | unicorn_ffi::UC_MODE_LITTLE_ENDIAN;
        check(
            unsafe { uc_open(unicorn_ffi::UC_ARCH_ARM, mode, &mut uc) },
            "uc_open",
        )?;
        if uc.is_null() {
            return Err("uc_open returned a null engine".to_string());
        }
        let mut guest = Self {
            uc,
            eng: Box::new(Engine::new()),
            bounces: Box::new(Bounces::new(uc)),
            edges: Box::new([0; MAP_SIZE]),
            baseline: vec![0; SRAM_SIZE as usize],
            regs: checkpoint_regs(),
            buses: Vec::new(),
        };
        if let Err(err) = guest.bring_up() {
            unsafe { uc_close(uc) };
            guest.uc = std::ptr::null_mut();
            return Err(err);
        }
        Ok(guest)
    }

    fn bring_up(&mut self) -> Result<(), String> {
        // The echo image is Thumb on a Cortex-M3. The model and FPU bit come
        // from the same table a board file's `cpu:` uses. Unicorn rejects a
        // CPU change after the first mapping.
        let cpu = unicorn_ffi::arm_cpu("cortex-m3").ok_or("cortex-m3 is not a known cpu")?;
        check(
            unsafe { uc_ctl(self.uc, unicorn_ffi::ctl_set_cpu_model(), cpu.model) },
            "uc_ctl_set_cpu_model",
        )?;
        self.map(
            FLASH,
            0x1000,
            unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_EXEC,
        )?;
        self.map(
            SRAM,
            SRAM_SIZE,
            unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE,
        )?;
        self.map(
            USART1,
            0x1000,
            unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE,
        )?;
        self.map(
            DAC_CR,
            0x1000,
            unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE,
        )?;
        let image = echo_image();
        self.write_bytes(FLASH, &image)?;

        self.bind()?;
        self.eng.configure(&JigConfig {
            block_rejoin: 1,
            virtual_us: 0,
            hold: 0,
            fpu: u32::from(cpu.fpu),
            cpi: 1,
            cpu_hz: 8_000_000,
            denom: 1_000_000,
            max_instructions: 100_000,
            trace_limit: 0,
            // Same default as PollTracker: one read does not satisfy a spin.
            poll_enabled: 1,
            poll_threshold: 8,
        });
        self.eng.set_halts(&[], false);
        self.eng.add_rx_range(FLASH, FLASH + 0x1000);
        let usart = usart_info();
        let index = self.eng.add_usart(&usart);
        if index != 0 {
            return Err(format!("USART1 landed at device index {index}, expected 0"));
        }
        // DAC is a sticky window in the core, the same claim `_claim_kind`
        // makes for a machine's `dac` plugin. The echo image reads CR once.
        self.eng
            .add_sticky(DAC_CR, 0x400)
            .ok_or("add_sticky rejected DAC")?;
        self.eng
            .add_ram(SRAM, SRAM_SIZE)
            .ok_or("add_ram rejected SRAM")?;
        // The baseline pointer has to stay put. `baseline` is not resized after this.
        let baseline = self.baseline.as_ptr() as u64;
        self.eng.set_baseline(SRAM, baseline);

        self.install_hooks()?;
        self.restore_registers()?;
        self.buses = self.eng.capture_buses();
        Ok(())
    }

    fn bind(&mut self) -> Result<(), String> {
        let user = self.bounces.as_mut() as *mut Bounces as *mut c_void;
        self.eng.cbs = Cbs {
            slow: fn_addr(bounces::on_slow as *const ()),
            mmio: fn_addr(bounces::on_mmio as *const ()),
            step: fn_addr(bounces::on_step as *const ()),
            uart: fn_addr(bounces::on_uart as *const ()),
            redirect: fn_addr(bounces::on_redirect as *const ()),
            // Link is the RS485 deadline. irq_gate and irq_note are optional
            // host hooks around the policy the core now samples itself.
            // This guest enables none of them.
            link: 0,
            policy: 0,
            irq_gate: 0,
            irq_note: 0,
            poll: 0,
            flush: 0,
            user,
        };
        let bind = JigBind {
            uc: self.uc as u64,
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
            gate: 0,
            step_gate: 0,
            reg_lr: unicorn_ffi::UC_ARM_REG_LR,
            reg_control: unicorn_ffi::UC_ARM_REG_CONTROL,
            reg_r0: unicorn_ffi::UC_ARM_REG_R0,
        };
        self.eng.bind(&bind);
        Ok(())
    }

    fn install_hooks(&mut self) -> Result<(), String> {
        if !self.eng.install_block(unicorn_ffi::UC_HOOK_BLOCK) {
            return Err("uc_hook_add rejected the block hook".to_string());
        }
        for (base, size) in [(USART1, 0x1000u32), (DAC_CR, 0x1000u32)] {
            let end = base as u64 + size as u64 - 1;
            if !self.eng.install_span(
                base as u64,
                end,
                unicorn_ffi::UC_HOOK_MEM_READ,
                unicorn_ffi::UC_HOOK_MEM_WRITE,
            ) {
                return Err(format!("uc_hook_add rejected MMIO span {base:#x}"));
            }
        }
        if !self
            .eng
            .install_dirty(SRAM, SRAM_SIZE, unicorn_ffi::UC_HOOK_MEM_WRITE)
        {
            return Err("uc_hook_add rejected the SRAM dirty hook".to_string());
        }
        Ok(())
    }

    /// The map `StdMapObserver` should watch. Stable for the life of `Guest`.
    pub fn edge_ptr(&mut self) -> *mut u8 {
        self.edges.as_mut_ptr()
    }

    pub fn exec_one(&mut self, input: &[u8]) -> Result<ExecReport, String> {
        self.restore_checkpoint()?;
        self.bounces.reset();
        self.edges.fill(0);
        self.edges[0] = 1;
        self.eng.arm_run();
        // fault and it_end are not public. load_cpu is the same store the
        // Python bridge uses, and it clears the flags that force a slow block.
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
            in_handler: 0,
            reset_request: 0,
            fault: 0,
            it_end: 0,
            retire_consumed: 0,
            fast_blocks: 0,
            shadow_live: 1,
        });
        self.eng.delegate = false;
        self.eng.shadow_stale = false;
        self.eng.shadow_live = true;
        self.eng.redirect_valid = false;
        self.eng
            .set_coverage(self.edges.as_mut_ptr() as u64, (MAP_SIZE - 1) as u32, 0);
        self.eng.set_uart_notify(false);
        self.eng.set_idle(0, IDLE_LIMIT, 0, 0);
        self.eng.load_nvic(&clean_nvic());
        let controls: &[jig_core::JigCell] = &[];
        if !self.eng.load_usart(0, &usart_state(), controls, &[], input) {
            return Err("load_usart rejected the input".to_string());
        }
        // `until` is ignored on Unicorn 2 unless exits are enabled. The idle
        // halt calls emu_stop; the timeout is the backstop.
        let status = unsafe { uc_emu_start(self.uc, image::RESET_PC as u64, 0, TIMEOUT_US, 0) };
        let pc = self.read_reg(unicorn_ffi::UC_ARM_REG_PC)? as u32;
        let report = ExecReport {
            input: input.to_vec(),
            tx: self.copy_tx(),
            instructions: self.eng.instructions,
            fast_blocks: self.eng.fast_blocks,
            idle_halted: self.eng.idle_halted,
            edges: edge_count(&self.edges[..]),
            slow_blocks: self.bounces.slow_blocks,
            mmio_reads: self.bounces.mmio_reads,
            mmio_writes: self.bounces.mmio_writes,
            mmio_addrs: self.bounces.addrs.clone(),
            uart_notes: self.bounces.uart_notes,
            steps: self.bounces.steps,
            redirects: self.bounces.redirects,
            uc_status: status,
            pc,
            fault: self.eng.fault_text.clone(),
        };
        if status != unicorn_ffi::UC_ERR_OK {
            return Err(format!("uc_emu_start status {status}: {report:?}"));
        }
        Ok(report)
    }

    pub fn restore_checkpoint(&mut self) -> Result<(), String> {
        self.restore_registers()?;
        if !self.eng.restore_dirty(SRAM) {
            return Err("restore_dirty rejected SRAM".to_string());
        }
        if !self.eng.restore_buses(&self.buses) {
            return Err("restore rejected a bus peripheral".to_string());
        }
        Ok(())
    }

    pub fn sram_byte(&self, offset: u32) -> Result<u8, String> {
        let mut byte = 0u8;
        self.read_bytes(SRAM + offset, std::slice::from_mut(&mut byte))?;
        Ok(byte)
    }

    /// Host write. The dirty hook marks the granules, so the next restore puts
    /// the baseline back. Used to show the checkpoint is not a full RAM copy.
    pub fn poison_sram(&mut self) -> Result<(), String> {
        let poison = vec![0xFFu8; self.baseline.len()];
        self.write_bytes(SRAM, &poison)?;
        // A host write does not take the Unicorn dirty hook. Mark the window
        // the same way a guest store would, then restore can undo it.
        self.eng.mark_dirty(SRAM, SRAM_SIZE);
        Ok(())
    }

    fn copy_tx(&self) -> Vec<u8> {
        let n = self.eng.copy_bytes(0, true, std::ptr::null_mut(), 0);
        if n <= 0 {
            return Vec::new();
        }
        let mut tx = vec![0u8; n as usize];
        let got = self.eng.copy_bytes(0, true, tx.as_mut_ptr(), n as u32);
        tx.truncate(got.max(0) as usize);
        tx
    }

    fn restore_registers(&self) -> Result<(), String> {
        for &(reg, value) in &self.regs {
            self.write_reg(reg, value)?;
        }
        Ok(())
    }

    fn map(&self, addr: u32, size: u32, perms: u32) -> Result<(), String> {
        check(
            unsafe { uc_mem_map(self.uc, addr as u64, size as usize, perms) },
            &format!("uc_mem_map {addr:#x}"),
        )
    }

    fn write_bytes(&self, addr: u32, bytes: &[u8]) -> Result<(), String> {
        check(
            unsafe {
                uc_mem_write(
                    self.uc,
                    addr as u64,
                    bytes.as_ptr() as *const c_void,
                    bytes.len(),
                )
            },
            &format!("uc_mem_write {addr:#x}"),
        )
    }

    fn read_bytes(&self, addr: u32, bytes: &mut [u8]) -> Result<(), String> {
        check(
            unsafe {
                uc_mem_read(
                    self.uc,
                    addr as u64,
                    bytes.as_mut_ptr() as *mut c_void,
                    bytes.len(),
                )
            },
            &format!("uc_mem_read {addr:#x}"),
        )
    }

    fn write_reg(&self, reg: u32, value: u64) -> Result<(), String> {
        check(
            unsafe { uc_reg_write(self.uc, reg as i32, &value) },
            &format!("uc_reg_write {reg}"),
        )
    }

    fn read_reg(&self, reg: u32) -> Result<u64, String> {
        let mut value = 0u64;
        check(
            unsafe { uc_reg_read(self.uc, reg as i32, &mut value) },
            &format!("uc_reg_read {reg}"),
        )?;
        Ok(value)
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if !self.uc.is_null() {
            unsafe { uc_close(self.uc) };
            self.uc = std::ptr::null_mut();
        }
    }
}

fn checkpoint_regs() -> Vec<(u32, u64)> {
    let mut regs = Vec::with_capacity(20);
    for index in 0..13 {
        regs.push((unicorn_ffi::UC_ARM_REG_R0 + index, 0));
    }
    regs.push((unicorn_ffi::UC_ARM_REG_SP, image::SP as u64));
    regs.push((unicorn_ffi::UC_ARM_REG_LR, 0xFFFF_FFFF));
    regs.push((unicorn_ffi::UC_ARM_REG_PC, RESET as u64));
    regs.push((unicorn_ffi::UC_ARM_REG_XPSR, 0x0100_0000));
    regs.push((unicorn_ffi::UC_ARM_REG_MSP, image::SP as u64));
    regs.push((unicorn_ffi::UC_ARM_REG_PSP, 0));
    regs.push((unicorn_ffi::UC_ARM_REG_CONTROL, 0));
    regs.push((unicorn_ffi::UC_ARM_REG_PRIMASK, 0));
    regs.push((unicorn_ffi::UC_ARM_REG_BASEPRI, 0));
    regs.push((unicorn_ffi::UC_ARM_REG_FAULTMASK, 0));
    regs
}

fn usart_info() -> JigUsartInfo {
    JigUsartInfo {
        base: USART1,
        size: 0x400,
        data_off: 0x04,
        status_off: 0x00,
        tx_empty: 0x80,
        tx_complete: 0x40,
        rx_ready: 0x20,
        // No RX IRQ in this image. A real F1 USART1 line is 37, and the Rust
        // core pends it when the queue goes non-empty. Leaving it off keeps
        // the smoke on the poll path the idle halt already models.
        rx_irq: -1,
        rx_level: 1,
        cr1_off: -1,
        txeie: 0x80,
        tcie: 0x40,
        tx_irq: -1,
        tx_model: 0,
        paced: 0,
        linked: 0,
    }
}

fn usart_state() -> JigUsartState {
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
        rx_flags: 0,
    }
}

fn clean_nvic() -> JigNvic {
    JigNvic {
        prigroup: 0,
        vtor: FLASH,
        ccr: 1 << 9,
        scr: 0,
        shcsr: 0,
        cpuid: 0x410F_C231,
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

/// Same rule as `CoverageMap.rebuild_dirty`: byte 0 stays 1 when nothing else
/// hashed there, and every other non-zero byte is an edge hit this execution.
fn fn_addr(func: *const ()) -> u64 {
    func as usize as u64
}

fn edge_count(map: &[u8]) -> usize {
    map.iter()
        .enumerate()
        .filter(|(index, slot)| **slot != 0 && !(*index == 0 && **slot == 1))
        .count()
}
