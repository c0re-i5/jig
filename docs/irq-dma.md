# Interrupts and DMA

Firmware-guided interrupt delivery and a small DMA injector. Both are
generic Cortex-M engine behavior. They do not know a board, a vendor
SVD, or a particular firmware image. External P2IM and µEmu suites are
not part of this pass. `plant-floor` is unchanged: its SysTick tick and
its USART receive queue stay on the hand-written plugins.

Both policies are off unless the machine file sets `run.irq_policy` or
`run.dma_policy`, or the command line passes `--irq-policy` or
`--dma-policy`. They are host state. `Machine.snapshot` does not store
them, so `PersistentHarness` restores the guest and keeps the learned
lines and the attached DMA testcase.

## Interrupt firing

The policy reads the NVIC enable bits. A guest store to `ISER` or `ICER`
shows up there on the next instruction. Nothing in this path hard-codes
an IRQ number.

One enabled line is pended when the guest is waiting:

| Point | When |
| --- | --- |
| `WFI` / `WFE` | The hint is about to retire, and the line is enabled. |
| Idle | The same instruction has been fetched 8 times. That is a spin on a RAM flag. |
| After config | 32 retired instructions have passed since the enable write, and neither of the above happened. |

Timing is the retired-instruction count. The same checkpoint and the
same kept and rejected sets pend the same line at the same count.

Among lines that are enabled and not rejected, a line that already
unlocked handler edges is preferred, then the lowest line number. Each
line is pended once per enable. A rising enable can pend it again.

At the end of the execution:

- A fault before that handler returns rejects the line. Later executions
  do not pend it.
- New AFL edges retired while that line's handler is active keep the
  line. The next execution pends it again.
- A fire that neither faults nor adds a handler edge is left undecided
  and can be tried again.

On a pure Python run the check is the instruction hook and the block
hook. In the Rust core the same check runs on a Thumb-2 PC-pop that the
core steps, which used to enter that instruction hook. A straight-line
block the core retires still is not sampled: the Python block hook only
saw a block when the core yielded it, and yielding is what `WFI` and
`WFE` still do, because the core does not step them. `irq-wait` uses
`WFI`, so the measurement does not depend on the native idle path.

The host object is still `IrqPolicy`. A restored execution copies it
into the core at the start and copies the pend list back at the end, or
at a yield, so `finish` keeps and rejects the same lines. A `gate` or
`on_pend` hook (the device-state schedule uses both) is called only
after a wait is recognized, not on every instruction. With neither hook
set, the Thumb-2 sample does not enter Python.

SysTick and a UART with `rx_irq` still pend their own lines. This policy
does not replace them.

## DMA

A channel is three word writes inside a 24-byte window (`0x18`), which
is one STM32 or GD32 style channel file (control, count, peripheral
address, memory address) without using a fixed base. The base is
whatever window the guest wrote. The window can be `peripheral: inferred`.

| Write | Shape |
| --- | --- |
| Pointer | The value lands in RAM. A ROM or peripheral pointer is a value above 65535 in that kind of window. |
| Count | An integer from 1 to 65535 that is not a RAM address. A count must not be read as a pointer into an image linked at 0. |
| Control | A different address, written after the other two, with bit 0 set. |

Bit 0 is the enable bit on those DMA controllers. Clearing it disarms
the channel so a later enable can run again. One enable produces one
transfer.

- Two memory pointers: copy that many bytes from the earliest pointer to
  the latest RAM pointer.
- One RAM pointer, with or without a peripheral address next to it: write
  that many bytes from the attached testcase into the RAM pointer. This
  is the input channel. `FuzzHarness.apply` attaches the same testcase
  the register model uses. No testcase writes zeros. The cursor rewinds
  every execution.

The count is a byte count, capped at 4096. The copy stops at the end of
the destination region.

`dma-copy` programs an inferred window and spins until `0x20000000`
holds `a5 5a 3c c3`. A fuzz buffer at `0x20000100` receives the testcase
when `fuzz.mode` is `buffer`, and the thread does not read it. Only the
injector places those bytes at the pointer.

## Measurement

```bash
jig-emu run --fixture irq-wait
jig-emu run --fixture irq-wait --irq-policy
jig-emu run --fixture dma-copy --input payload.bin
jig-emu run --fixture dma-copy --dma-policy --input payload.bin
jig-emu model eval --out regmodel-eval.json
```

`payload.bin` is the four bytes `a5 5a 3c c3`. `model eval` writes
`irq_dma` into `jig.regmodel.eval.v1`:

- `without_policy` is the instruction cap. The handler flag is 0, or the
  DMA destination is still zero. The inferred window has latched the
  stores and has not copied anything.
- `with_policy` halts. `irq-wait` has the handler flag set. `dma-copy`
  has the payload at `0x20000000`. The edge count is higher.
- `replay.match` is the second execution from the same boot checkpoint.
  It halts with the same edge count.

## Assumptions

- The guest enables the line before it waits, and the vector is already
  a Thumb address. A vector of zero faults; that line is rejected.
- One pend per enable is enough to enter the handler. A periodic tick
  still belongs to SysTick or a timer plugin.
- The DMA enable is the last write of the cluster, and the count is in
  bytes. Memory-to-peripheral, a completion flag, and a channel IRQ
  number are not synthesized.
- Instruction execution is the path that sees every wait and every MMIO
  write. A native engine that owns the peripheral page does not call the
  Python write hook.

## What still enters Python

A restored execution keeps the Thumb-2 IRQ sample, the F1 RCC window
(`0x40021000`, including enable words that are not clock-tree registers),
AFIO, EXTI, the DAC, and the F1 flash controller inside the core. Reads of
an RCC or EXTI word the model does not drive stay unmodeled, so the same
poll satisfier that serves DAC and the flash controller can set a ready
bit. EXTI `SWIER` still sets `PR`, and `PR` still clears on a write of 1.

Python remains for:

- Cold checkpoint and boot, and any block the core yields. `WFI` / `WFE`,
  SVC, an IT block, a halt address, and the instruction cap are yields.
  The policy sample for those instructions stays on the Python hook.
- `gate` and `on_pend`, only once a wait is recognized. The device-state
  schedule is that hook. It is not a per-instruction callback.
- A linked USART. TX bytes and virtual time cross once per deadline so an
  RS485 transceiver can pace DE. A watched GPIO, including that DE pin,
  is not claimed.
- `stm32_mmio` windows other than DAC, AFIO, and the F1 flash controller
  (CAN, USB, BKP, PWR, SDIO, RTC, FSMC). The register model and the DMA
  injector still watch the Python write path.

## Follow-ups

- Pend a kept line again on a later wait, for a periodic handler.
- Item size, circular mode, and a completion bit the guest can poll.
- Idle detection on a straight-line block the native engine retires.
  Those blocks are still not sampled, matching the Python block hook,
  which only ran when the core yielded.
- A channel IRQ number discovered from the vector the guest enables,
  rather than left to the separate IRQ policy.
