# LibAFL in-process spike

`crates/jig-libafl` is a thin harness around `jig-core`. It does not replace `jig-emu fuzz` or the AFL++ forkserver. It answers two questions: can a Rust LibAFL loop drive the emulator in-process, and what on that per-exec path still has to enter Python.

```bash
cargo test -p jig-libafl
cargo run -p jig-libafl -- 8
```

The binary needs the Python `unicorn` wheel's `libunicorn.so.2` (`pip install 'unicorn>=2.1'`, or `JIG_UNICORN_LIB` pointing at that file). CI already installs that wheel before `cargo test`.

## What the spike runs

`Guest::exec_one` is the loop body:

1. Restore the checkpoint. General-purpose registers, stack pointers, and XPSR are written back with `uc_reg_write`. SRAM comes back through `Engine::restore_dirty`, which copies only the 256-byte granules the write hook marked. The baseline is the zero page taken at boot.
2. Replace USART1 RX with the input (`Engine::load_usart`). USART1 here is the F1 address `0x40013800`. The queue is the Rust device, not `Uart.queue_rx`.
3. Clear the 64 KiB edge map (byte 0 set to 1, same contract as `CoverageMap.begin_run`) and point `Engine::set_coverage` at it.
4. `uc_emu_start` until `Engine::idle_take` sets the idle halt and calls `uc_emu_stop`. The limit is 64 quiet instructions after RX is empty and TX has stopped growing, the same rule as `_ExecQuiet`.
5. A LibAFL `StdMapObserver` watches that map. `InProcessExecutor::run_target` is the loop. There is no havoc stage and no forkserver.

The guest is a Thumb-1 program in `image.rs`. It reads DAC.CR once, stores a SRAM canary, then polls USART1 and echoes RX. The harness registers that DAC window with `add_sticky`, the same claim a machine's `dac` plugin gets. The echo loop is straight-line loads, stores, and branches.

A run of eight inputs echoes each input, halts on idle, records edges, and takes zero slow-path callbacks and zero MMIO fallbacks. `cargo test -p jig-libafl` is that smoke. It is not a firmware campaign.

## What is Rust on the per-exec path

| Step | Where |
| --- | --- |
| Straight-line block retirement, instruction count, edge update | `Engine::consider_block`, `note_retired` |
| Claimed USART RX/TX and the idle halt | `Usart`, `idle_take`, when `_claim_kind` returned `"usart"` |
| Claimed GPIO (no watch), RCC, ADC, DMA, Tim, SysTick, DWT | `engine.rs` `Dev` |
| Bit-band aliases | `write_bitband` / `bitband_locate` |
| SCS / NVIC registers `scs_owner` names, non-FPU exception entry and return | `try_enter`, `exception_return`, `consume_return` |
| `pop {..,pc}`, `bx`, `blx`, Thumb-2 `ldmia`/`pop.w {..,pc}` | Rust, but only when the x86_64 step gate is installed. `is_return_candidate` includes the wide PC load. |
| Dirty SRAM restore | `restore_dirty` |
| F1 timers | Claimed. The class is `Tim` in `stm32f4.py`, and `_claim_kind` accepts that class. The F103 irq-idle test runs TIM2 this way with `slow_trips == 0`. |

`test_irq_idle_matches_python_and_stays_in_rust` is the existing evidence for the last two rows: a full `stm32f103` map, USART1 RX, TIM2, SysTick, and `bx lr` exception returns, with `slow_trips == 0` and matching coverage. That guest has no `serial_devices`, no GPIO watch, and no `irq_policy`.

## What still enters Python

The callbacks are `Cbs::{slow, mmio, step, uart, redirect}`. Python installs them in `RustEngine._install`. The spike installs counters instead. A count above zero is a call that `_on_slow` or `_on_mmio` would have taken.

| Step | Why it leaves Rust |
| --- | --- |
| AFL++ persistent child restart | `forkserver.py`. This is the ~590 ms re-boot. An in-process loop does not do it. |
| Boot, banner, or instruction-count checkpoint | `PersistentHarness.checkpoint`. Cold. Do it once, then hand the bytes to the Rust loop. |
| FX3U USART3 byte queue | Claimed. `uart_rs485` still attaches a serial device, and `_claim_kind` now returns `"usart"` anyway. TX bytes and baud deadlines reach the transceiver through the link callback (`RustEngine._on_link`). That is per byte or per deadline, not a slow trip on every block. A paced transmitter does not advance TXE/TC in Rust; the link callback publishes the Python phase. |
| Every block, when `uart_hot` | Still true for an unclaimed UART that `_uart_needs_python` flags. A claimed USART, including one with `serial_devices`, is owned, so `_compute_hot` skips it. |
| DE pin's GPIO port | `uart_rs485` calls `GpioF1.watch`. `_claim_kind` still refuses a GPIO that has `_watch`, so that port takes the MMIO callback when the guest touches it. |
| Return without the step gate | `pop {..,pc}`, `bx`, `blx`, and Thumb-2 `ldmia`/`pop.w {..,pc}` are return candidates. `consume_return` runs from `on_native_insn`, which requires `step_gate`. The Python backend installs that trampoline on x86_64. This spike leaves `step_gate` at 0, so a return block counts as slow here. The echo guest has no return. |
| FPU exception entry | `try_enter` returns false when `fpu` is set. An M4F frame yields. FX3U is Cortex-M3, so this particular row is not its problem. |
| `IrqPolicy` and devstate | Devstate still runs only inside `Machine._on_block`. `irq_policy` is sampled on a Thumb-2 PC-pop step: `on_native_insn` calls the policy callback, which runs `before_service`, when the step gate is installed and the policy is enabled. Other waits (WFI, a spin that is not a return) still yield. The FX3U yaml turns both policies on. |
| Other `stm32_mmio` windows | `dac` and `flash_if` are sticky in the core, and the ready-bit poll for those reads lives there too. AFIO, CAN, USB, and the rest still take the MMIO callback. Flash memory at `0x08000000` is ordinary RX memory, not the flash controller. |
| SPI / I2C with a device attached, generic `Timer`, coverage-PC collection, CmpLog, an RX feed | `_compute_hot` sets `clock_hot`, and every block yields. A bare SPI or I2C with no device does not: SPI clears `on_instructions` when it has no device, and a quiet I2C is special-cased. |

The "~39 blocks per exec" figure is not in this repository. The spike's `slow_blocks` and `mmio_addrs` are the counters to put on a real image. The in-tree irq-idle guest is zero slow blocks, so the number is a property of the firmware and of `uart_hot`, not of every exec.

## Recommendation

The LibAFL loop is real, and it is the right shape. A clean in-process harness for a guest that stays on claimed peripherals is achievable now. The echo smoke is that guest: checkpoint restore, USART1 RX, idle halt, and the edge observer, with the only Python-shaped call being the one DAC read the program does on purpose.

Do not embed CPython on the per-exec path. A Python call per block is the cost the forkserver already pays. Use Python for the cold boot, and for the link and policy callbacks that are already narrower than a block yield.

`#53` landed the two items that used to force every FX3U block into Python: the USART is claimed with a serial device attached, and Thumb-2 `ldmia`/`pop.w {..,pc}` is a return candidate. What is still open:

1. Install the step-gate trampoline in this harness, the same one `install_fast_gate` builds. Without it, return blocks still count as slow here even though the core can step them.
2. The DE pin's GPIO watch still unclaims that port. An access there is an MMIO fallback. Fold the watch into the Rust GPIO model, or accept the fallback only for that port.
3. Run the spike counters on the real image (it is not in this tree). `dac` and `flash_if` are already sticky in the core, poll included. Port the other `stm32_mmio` addresses the counters still name (AFIO, CAN, USB, and whatever the image actually touches).
4. `irq_policy` is sampled on a wide PC-pop step through the policy callback. WFI and other non-return waits still yield, and devstate still runs only on the Python block path. Port those if the FX3U yaml keeps them on and the counters show the yield.

Leave the AFL++ forkserver in place until this loop is the one a campaign runs.
