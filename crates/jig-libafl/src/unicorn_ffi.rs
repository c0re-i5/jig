/* SPDX-License-Identifier: MIT */
//! The Unicorn C entry points jig-core already calls through `JigBind`.
//!
//! Constants match Unicorn 2.1 (`UC_ARCH_ARM` through `UC_ARM_REG_*`). Register
//! ids are the ones `unicorn.arm_const` exposes; general-purpose registers are
//! a contiguous run starting at `R0`, which is what `Engine::gpr` assumes.

use std::os::raw::c_void;

pub const UC_ARCH_ARM: i32 = 1;
pub const UC_MODE_THUMB: i32 = 1 << 4;
pub const UC_MODE_MCLASS: i32 = 1 << 5;
pub const UC_MODE_LITTLE_ENDIAN: i32 = 0;

pub const UC_PROT_READ: u32 = 1;
pub const UC_PROT_WRITE: u32 = 2;
pub const UC_PROT_EXEC: u32 = 4;

pub const UC_HOOK_CODE: i32 = 1 << 2;
pub const UC_HOOK_BLOCK: i32 = 1 << 3;
pub const UC_HOOK_MEM_READ: i32 = 1 << 10;
pub const UC_HOOK_MEM_WRITE: i32 = 1 << 11;
pub const UC_HOOK_TLB_FILL: i32 = 1 << 17;
pub const UC_MEM_WRITE: i32 = 17;
pub const UC_MEM_FETCH: i32 = 18;

pub const UC_ERR_OK: u32 = 0;
pub const UC_ERR_READ_UNMAPPED: u32 = 6;
pub const UC_ERR_WRITE_UNMAPPED: u32 = 7;
pub const UC_ERR_FETCH_UNMAPPED: u32 = 8;
pub const UC_ERR_INSN_INVALID: u32 = 10;
pub const UC_ERR_WRITE_PROT: u32 = 12;
pub const UC_ERR_READ_PROT: u32 = 13;
pub const UC_ERR_FETCH_PROT: u32 = 14;
pub const UC_ERR_EXCEPTION: u32 = 21;
pub const UC_QUERY_TIMEOUT: u32 = 4;
pub const UC_HOOK_INTR: i32 = 1;
pub const UC_HOOK_MEM_UNMAPPED: i32 = 112;
/// `UC_HOOK_MEM_READ_PROT | UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT`.
pub const UC_HOOK_MEM_PROT: i32 = 896;
pub const UC_MEM_READ_UNMAPPED: i32 = 19;
pub const UC_MEM_WRITE_UNMAPPED: i32 = 20;
pub const UC_MEM_FETCH_UNMAPPED: i32 = 21;
pub const UC_MEM_WRITE_PROT: i32 = 22;
pub const UC_MEM_READ_PROT: i32 = 23;
pub const UC_MEM_FETCH_PROT: i32 = 24;

pub const UC_CPU_ARM_CORTEX_M0: i32 = 7;
pub const UC_CPU_ARM_CORTEX_M3: i32 = 8;
pub const UC_CPU_ARM_CORTEX_M4: i32 = 9;
pub const UC_CPU_ARM_CORTEX_M7: i32 = 10;
pub const UC_CPU_ARM_CORTEX_M33: i32 = 11;

/// Unicorn CPU model, CPUID, and whether the core has an FPU.
///
/// The numbers match `rehost.backends.unicorn_cortexm._CPU_MODELS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmCpu {
    pub model: i32,
    pub cpuid: u32,
    pub fpu: bool,
}

/// `cortex-m4` and `cortex-m4f` are the same Unicorn core. Both have the FPU.
pub fn arm_cpu(name: &str) -> Option<ArmCpu> {
    let (model, cpuid, fpu) = match name {
        "cortex-m0" => (UC_CPU_ARM_CORTEX_M0, 0x410C_C200, false),
        "cortex-m3" => (UC_CPU_ARM_CORTEX_M3, 0x410F_C231, false),
        "cortex-m4" | "cortex-m4f" => (UC_CPU_ARM_CORTEX_M4, 0x410F_C241, true),
        "cortex-m7" => (UC_CPU_ARM_CORTEX_M7, 0x411F_C270, true),
        "cortex-m33" => (UC_CPU_ARM_CORTEX_M33, 0x410F_D213, true),
        _ => return None,
    };
    Some(ArmCpu { model, cpuid, fpu })
}
pub const UC_CTL_CPU_MODEL: u32 = 7;
/// `UC_CTL_TB_FLUSH`. Three controls after `UC_CTL_CPU_MODEL`.
pub const UC_CTL_TB_FLUSH: u32 = 10;
pub const UC_CTL_TLB_FLUSH: u32 = 11;
pub const UC_CTL_TLB_TYPE: u32 = 12;
pub const UC_TLB_VIRTUAL: i32 = 1;
pub const UC_CTL_IO_WRITE: u32 = 1;

pub const UC_ARM_REG_R0: u32 = 66;
pub const UC_ARM_REG_SP: u32 = 12;
pub const UC_ARM_REG_LR: u32 = 10;
pub const UC_ARM_REG_PC: u32 = 11;
pub const UC_ARM_REG_XPSR: u32 = 120;
pub const UC_ARM_REG_MSP: u32 = 115;
pub const UC_ARM_REG_PSP: u32 = 116;
pub const UC_ARM_REG_CONTROL: u32 = 117;
pub const UC_ARM_REG_PRIMASK: u32 = 123;
pub const UC_ARM_REG_BASEPRI: u32 = 124;
pub const UC_ARM_REG_FAULTMASK: u32 = 126;
/// Unicorn's `UC_ARM_REG_FPSCR` and `UC_ARM_REG_S0`. S1..S31 follow S0.
pub const UC_ARM_REG_FPSCR: u32 = 6;
pub const UC_ARM_REG_S0: u32 = 79;

/// `UC_CTL_WRITE(UC_CTL_CPU_MODEL, 1)` from unicorn.h.
pub const fn ctl_set_cpu_model() -> u32 {
    UC_CTL_CPU_MODEL | (1 << 26) | (UC_CTL_IO_WRITE << 30)
}

/// `uc_ctl_flush_tb`: drop translated blocks so a code hook added or removed
/// after the first execution is actually compiled in.
pub const fn ctl_flush_tb() -> u32 {
    UC_CTL_TB_FLUSH | (UC_CTL_IO_WRITE << 30)
}

/// Drop the softmmu TLB so a value just published into an MMIO page is what
/// the next load actually reads.
pub const fn ctl_flush_tlb() -> u32 {
    UC_CTL_TLB_FLUSH | (UC_CTL_IO_WRITE << 30)
}

/// Switch between CPU TLB and virtual TLB hook mode.
pub const fn ctl_set_tlb_type() -> u32 {
    UC_CTL_TLB_TYPE | (1 << 26) | (UC_CTL_IO_WRITE << 30)
}

/// Entry filled by a UC_HOOK_TLB_FILL callback.
#[repr(C)]
pub struct UcTlbEntry {
    pub paddr: u64,
    pub perms: u32,
}

extern "C" {
    pub fn uc_open(arch: i32, mode: i32, uc: *mut *mut c_void) -> u32;
    pub fn uc_close(uc: *mut c_void) -> u32;
    pub fn uc_mem_map(uc: *mut c_void, address: u64, size: usize, perms: u32) -> u32;
    pub fn uc_mem_map_ptr(
        uc: *mut c_void,
        address: u64,
        size: usize,
        perms: u32,
        ptr: *mut c_void,
    ) -> u32;
    pub fn uc_mem_unmap(uc: *mut c_void, address: u64, size: usize) -> u32;
    pub fn uc_mmio_map(
        uc: *mut c_void,
        address: u64,
        size: u64,
        read_cb: *mut c_void,
        user_data_read: *mut c_void,
        write_cb: *mut c_void,
        user_data_write: *mut c_void,
    ) -> u32;
    pub fn uc_mem_write(uc: *mut c_void, address: u64, bytes: *const c_void, size: usize) -> u32;
    pub fn uc_mem_read(uc: *mut c_void, address: u64, bytes: *mut c_void, size: usize) -> u32;
    pub fn uc_reg_write(uc: *mut c_void, regid: i32, value: *const u64) -> u32;
    pub fn uc_reg_read(uc: *mut c_void, regid: i32, value: *mut u64) -> u32;
    pub fn uc_emu_start(uc: *mut c_void, begin: u64, until: u64, timeout: u64, count: usize)
        -> u32;
    pub fn uc_emu_stop(uc: *mut c_void) -> u32;
    pub fn uc_mem_protect(uc: *mut c_void, address: u64, size: usize, perms: u32) -> u32;
    pub fn uc_query(uc: *mut c_void, query: u32, result: *mut usize) -> u32;
    pub fn uc_hook_add(
        uc: *mut c_void,
        hh: *mut u64,
        kind: i32,
        callback: *mut c_void,
        user: *mut c_void,
        begin: u64,
        end: u64,
        ...
    ) -> u32;
    pub fn uc_hook_del(uc: *mut c_void, hh: u64) -> u32;
    pub fn uc_ctl(uc: *mut c_void, control: u32, ...) -> u32;
}

pub fn check(status: u32, what: &str) -> Result<(), String> {
    if status == UC_ERR_OK {
        Ok(())
    } else {
        Err(format!("{what} failed with unicorn status {status}"))
    }
}
