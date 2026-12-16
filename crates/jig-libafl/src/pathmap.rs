/* SPDX-License-Identifier: MIT */
//! Per-exec sites, from the code as it stands. The binary prints this so the
//! spike's recommendation is next to a run, not only in the write-up.

pub struct Site {
    pub step: &'static str,
    pub owner: &'static str,
    pub note: &'static str,
}

pub const SITES: &[Site] = &[
    Site {
        step: "forkserver restart",
        owner: "python+AFL",
        note: "forkserver.py. Not on an in-process loop. The ~590 ms re-boot is this, not the emulator.",
    },
    Site {
        step: "boot / banner checkpoint",
        owner: "python",
        note: "PersistentHarness.checkpoint. Cold. A Rust loop can consume the snapshot after one Python boot.",
    },
    Site {
        step: "restore CPU + NVIC image",
        owner: "rust",
        note: "uc_reg_write plus Engine::load_nvic. The NVIC shadow already enters and returns non-FPU exceptions.",
    },
    Site {
        step: "restore RAM",
        owner: "rust",
        note: "Engine::restore_dirty copies granules marked by the SRAM write hook. Flash at 0x08000000 is plain RX memory.",
    },
    Site {
        step: "feed claimed USART RX",
        owner: "rust",
        note: "Engine::load_usart. F1 USART1 is 0x40013800. Idle halt is Engine::idle_take when the UART was claimed.",
    },
    Site {
        step: "feed FX3U USART3",
        owner: "python",
        note: "examples/fx3u_24mr_fuzz.yaml attaches uart_rs485. _claim_kind returns None when serial_devices is set, so the byte queue never enters the Rust USART.",
    },
    Site {
        step: "every block, when uart_hot",
        owner: "python",
        note: "An unclaimed UART with serial_devices sets uart_hot. block_must_yield then sends every block through the slow callback.",
    },
    Site {
        step: "straight-line block",
        owner: "rust",
        note: "consider_block retires it and note_retired writes the AFL map. No Python call.",
    },
    Site {
        step: "pop {..,pc} / bx / blx",
        owner: "rust, if the step gate is installed",
        note: "is_return_candidate. consume_return runs from on_native_insn, which requires step_gate. The Python backend installs that trampoline on x86_64. This spike does not, so a return block counts as slow here. test_irq_idle shows slow==0 with the gate, including bx lr.",
    },
    Site {
        step: "ldmia / pop.w {..,pc}",
        owner: "python",
        note: "sensitive() marks 0xE890 with bit 15. is_return_candidate does not. block_can_step returns false and the block takes the slow callback even with the step gate.",
    },
    Site {
        step: "NVIC entry / EXC_RETURN, no FPU",
        owner: "rust",
        note: "try_enter / exception_return. Fails closed (slow callback) when fpu is set, so an F4 lazy frame still yields.",
    },
    Site {
        step: "IRQ policy and devstate",
        owner: "python",
        note: "IrqPolicy.before_service and devstate.consider_stash run inside Machine._on_block. A block that stays in consider_block never consults them. The FX3U yaml turns both on.",
    },
    Site {
        step: "claimed MMIO",
        owner: "rust",
        note: "USART without serial_devices, GpioF1/Gpio without a watch, RccF1/Rcc, AdcF1, DmaF1, Tim (F4 class, also the F1 stm32_tim windows), SysTick, Dwt, bit-band, and the SCS registers scs_owner names.",
    },
    Site {
        step: "DAC, flash controller, other stm32_mmio",
        owner: "python",
        note: "DAC 0x40007400 and flash_if 0x40022000 are sticky Mmio windows. _claim_kind ignores them. Each access is the mmio callback. poll.py, which satisfies a spin on a ready bit, is also Python.",
    },
    Site {
        step: "GPIO port with a watch",
        owner: "python",
        note: "uart_rs485 watches the DE pin. _claim_kind refuses a GpioF1 that has _watch, so that whole port falls through.",
    },
    Site {
        step: "edge bitmap",
        owner: "rust",
        note: "note_retired updates the 64 KiB map in place. Python only collects dirty indexes after the run. The LibAFL observer points at the same bytes.",
    },
];

pub fn write_table(out: &mut String) {
    for site in SITES {
        out.push_str(&format!(
            "- [{}] {}: {}\n",
            site.owner, site.step, site.note
        ));
    }
}
