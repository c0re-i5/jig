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

The guest is a Thumb-1 program in `image.rs`. It reads DAC.CR once, stores a SRAM canary, then polls USART1 and echoes RX. DAC.CR is the unclaimed access. The echo loop is straight-line loads, stores, and branches.

A run of eight inputs echoes each input, halts on idle, records edges, takes zero slow-path callbacks, and reports the DAC read as an MMIO fallback. `cargo test -p jig-libafl` is that smoke. It is not a firmware campaign.

## What is Rust on the per-exec path

| Step | Where |
| --- | --- |
| Straight-line block retirement, instruction count, edge update | `Engine::consider_block`, `note_retired` |
| Claimed USART RX/TX and the idle halt | `Usart`, `idle_take`, when `_claim_kind` returned `"usart"` |
| Claimed GPIO (no watch), RCC, ADC, DMA, Tim, SysTick, DWT | `engine.rs` `Dev` |
| Bit-band aliases | `write_bitband` / `bitband_locate` |
| SCS / NVIC registers `scs_owner` names, non-FPU exception entry and return | `try_enter`, `exception_return`, `consume_return` |
| `pop {..,pc}`, `bx`, `blx` | Rust, but only when the x86_64 step gate is installed. See below. |
| Dirty SRAM restore | `restore_dirty` |
| F1 timers | Claimed. The class is `Tim` in `stm32f4.py`, and `_claim_kind` accepts that class. The F103 irq-idle test runs TIM2 this way with `slow_trips == 0`. |

`test_irq_idle_matches_python_and_stays_in_rust` is the existing evidence for the last two rows: a full `stm32f103` map, USART1 RX, TIM2, SysTick, and `bx lr` exception returns, with `slow_trips == 0` and matching coverage. That guest has no `serial_devices`, no GPIO watch, and no `irq_policy`.

## What still enters Python

The callbacks are `Cbs::{slow, mmio, step, uart, redirect}`. Python installs them in `RustEngine._install`. The spike installs counters instead. A count above zero is a call that `_on_slow` or `_on_mmio` would have taken.

| Step | Why it leaves Rust |
| --- | --- |
| AFL++ persistent child restart | `forkserver.py`. This is the ~590 ms re-boot. An in-process loop does not do it. |
| Boot, banner, or instruction-count checkpoint | `PersistentHarness.checkpoint`. Cold. Do it once, then hand the bytes to the Rust loop. |
| FX3U USART3, the actual fuzz input | `examples/fx3u_24mr_fuzz.yaml` uses `uart_rs485` on USART3, not USART1. `_build_rs485` appends the transceiver to `serial_devices`. `_claim_kind` returns `None` for any UART with `serial_devices` or `_paced`. The byte queue stays on the Python `Uart`. |
| Every block, once that UART is unclaimed | `_compute_hot` sets `uart_hot` when an unclaimed UART fails `_uart_needs_python` (the first check is `serial_devices`). `block_must_yield` then makes `consider_block` return the slow callback for every block. |
| DE pin's GPIO port | `uart_rs485` calls `GpioF1.watch`. `_claim_kind` refuses a GPIO that has `_watch`, so the whole port takes the MMIO callback. |
| `ldmia` / `pop.w {..,pc}` | `sensitive()` matches Thumb-2 `0xE890` with the PC bit. `is_return_candidate` does not. `block_can_step` returns false, and the block takes the slow callback even if the step gate is installed. |
| `pop {..,pc}` / `bx` / `blx` without the step gate | Those encodings are return candidates, and `consume_return` handles non-FPU `EXC_RETURN`. `block_can_step` still returns false when `step_gate == 0`. The Python backend installs an x86_64 trampoline and points `step_gate` at it (`unicorn_cortexm.py` `install_fast_gate`). This spike leaves `step_gate` at 0, so a return block would count as slow here. The echo guest has no return, which is why its slow count is zero. |
| FPU exception entry | `try_enter` returns false when `fpu` is set. An M4F frame yields. FX3U is Cortex-M3, so this particular row is not its problem. |
| `IrqPolicy` and devstate | `IrqPolicy.before_service` and `devstate.consider_stash` run inside `Machine._on_block`. A block that `consider_block` retires never calls them. The FX3U yaml sets `run.irq_policy` and `run.devstate`. |
| DAC `0x40007400`, flash controller `0x40022000`, and the other `stm32_mmio` windows | Not in `_claim_kind`. Each access is the MMIO callback. `poll.py`, which satisfies a spin on an unmodeled ready bit, is Python too. Flash memory at `0x08000000` is not this window. It is ordinary RX memory. |
| SPI / I2C with a device attached, generic `Timer`, coverage-PC collection, CmpLog, an RX feed | `_compute_hot` sets `clock_hot`, and every block yields. A bare SPI or I2C with no device does not: SPI clears `on_instructions` when it has no device, and a quiet I2C is special-cased. |

The "~39 blocks per exec" figure is not in this repository. The spike's `slow_blocks` and `mmio_addrs` are the counters to put on a real image. The in-tree irq-idle guest is zero slow blocks, so the number is a property of the firmware and of `uart_hot`, not of every exec.

## Recommendation

The LibAFL loop is real, and it is the right shape. A clean in-process harness for a guest that stays on claimed peripherals is achievable now. The echo smoke is that guest: checkpoint restore, USART1 RX, idle halt, and the edge observer, with the only Python-shaped call being the one DAC read the program does on purpose.

The FX3U campaign config is not that guest. Do not embed CPython on the per-exec path to paper over it. A Python call per block is the cost the forkserver already pays, and it does not add the emulator-aware feedback this work is aiming at. Use Python for the cold boot only: one checkpoint, then the Rust loop restores bytes.

Next, in this order:

1. Claim the fuzzed USART even when an RS485 transceiver is attached. Keep the byte queue and status bits in the Rust USART so `uart_hot` stays clear. Notify the host on TX if DE and baud pacing still live in Python (`call_uart` is per byte, not per block). Until this lands, every FX3U block takes the slow callback and the rest of the port does not matter.
2. Install the step-gate trampoline in the Rust harness, the same one `install_fast_gate` builds, so `pop {..,pc}` and `bx lr` stay in `consume_return`. Then teach `is_return_candidate` / `consume_return` the Thumb-2 `ldmia`/`pop.w` with PC. Compiled epilogues use that form.
3. Run the spike counters on the real image (it is not in this tree) and port the MMIO addresses that actually show up. DAC and the flash controller are the known sticky windows. A sticky read-back is not enough for a spin: the poll satisfier has to move with them, or the ready bit stays clear and the guest never leaves the wait.
4. Port `IrqPolicy` into the Rust block hook. It is host policy, not a peripheral, and the FX3U yaml turns it on. A fast block skips it today, so the edges will not match the Python campaign until it runs inside `consider_block`. Devstate is the same kind of port if that yaml stays on.

Leave the AFL++ forkserver in place until this loop is the one a campaign runs.
