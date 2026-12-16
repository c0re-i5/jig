/* SPDX-License-Identifier: MIT */
//! x86_64 step-gate trampoline.
//!
//! Same layout as `UnicornCortexM.install_fast_gate`: a flag byte selects
//! `ret` or the native instruction hook, and the hook is installed before
//! any translation so flipping the flag affects the block that is about to run.
//! The Python callback slot stays zero. A standalone campaign never enters it.

use std::os::raw::c_void;

use super::engine::{step_hook_addr, Engine};

const PAGE: usize = 4096;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}

/// Executable page holding the gate. Drop unmaps it; close the emulator first.
pub struct StepGate {
    page: *mut u8,
}

// SAFETY: the mapping is only read and written by the thread that owns the gate.
unsafe impl Send for StepGate {}

impl StepGate {
    pub fn reserve() -> Result<Self, String> {
        let page = unsafe {
            mmap(
                std::ptr::null_mut(),
                PAGE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if page.is_null() || page == (-1isize as *mut c_void) {
            return Err("mmap failed for the step gate".to_string());
        }
        //   0: cmpb $0, py(%rip)     py byte at 64
        //   7: jne  python
        //   9: cmpb $0, step(%rip)   step byte at 65
        //  16: jne  step
        //  18: ret
        //  19: jmpq *pycb(%rip)      pycb at 72
        //  25: mov rcx, user(%rip)   user at 88
        //  32: jmpq *stepcb(%rip)    stepcb at 80
        let code: [u8; 38] = [
            0x80, 0x3D, 0x39, 0x00, 0x00, 0x00, 0x00, 0x75, 0x0A, 0x80, 0x3D, 0x31, 0x00, 0x00,
            0x00, 0x00, 0x75, 0x07, 0xC3, 0xFF, 0x25, 0x2F, 0x00, 0x00, 0x00, 0x48, 0x8B, 0x0D,
            0x38, 0x00, 0x00, 0x00, 0xFF, 0x25, 0x2A, 0x00, 0x00, 0x00,
        ];
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len());
        }
        Ok(Self {
            page: page as *mut u8,
        })
    }

    pub fn py_flag_addr(&self) -> u64 {
        self.page as u64 + 64
    }

    pub fn step_flag_addr(&self) -> u64 {
        self.page as u64 + 65
    }

    /// Point the step slot at the native hook and install it on `eng`.
    pub fn arm(&self, eng: &Engine) -> Result<(), String> {
        unsafe {
            let step = self.page.add(80) as *mut u64;
            let user = self.page.add(88) as *mut u64;
            *step = step_hook_addr();
            *user = eng as *const Engine as u64;
        }
        // begin=1, end=0 is the whole space, the same range the Python gate uses.
        // UC_HOOK_CODE is 4.
        if !eng.install_hook_user(4, self.page as *mut c_void, std::ptr::null_mut(), 1, 0) {
            return Err("uc_hook_add rejected the step gate".to_string());
        }
        Ok(())
    }
}

impl Drop for StepGate {
    fn drop(&mut self) {
        if !self.page.is_null() {
            unsafe { munmap(self.page as *mut c_void, PAGE) };
            self.page = std::ptr::null_mut();
        }
    }
}
