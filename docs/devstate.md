# Device state

A host-side phase model and a schedule that delivers fuzz input and IRQs
relative to those phases. Generic Cortex-M engine behavior. It does not
know a board, a vendor SVD, or a ladder runtime. External P2IM and µEmu
suites are not part of this pass.

The model is off unless `run.devstate` is set or the command passes
`--devstate`. `jig-emu model devstate` is the search on its own. Fitting
turns the IRQ policy on for the trials. The on-disk report is
`jig.devstate.v1`.

## What is observed

| Sensor | Phase name | When |
| --- | --- | --- |
| Boot | `boot` | Start of an execution, before any sensor. |
| Control write | `ctrl:<address>=<value>` | A word store to a register the model calls `control`. An address that was control once keeps producing phases after a later read relabels it. |
| Timer enable | `timer:<plugin>` | A timer or SysTick `clock_active` edge from stopped to running. The plugin name is the one in the machine file. |
| IRQ | `irq:<n>` | The IRQ policy pended line `n`. |

These are host names for MMIO and IRQ events. They are not scan-phase
identifiers baked into the engine. A stash resume starts already in the
phase that was current when the stash was taken, so the same write is
not required again.

## Schedule

Each candidate is a phase plus a delay of 0 or 8 retired instructions
after that phase was entered. Immediate delivery (no hold) is the
baseline: the data stream is visible from the first instruction, and the
IRQ policy pends at the first wait, which is the behavior without this
pass.

While a schedule holds:

- A data-register read returns 0 and does not consume a byte until the
  phase has been entered for `delay` instructions.
- The IRQ policy still notices enables and waits, and skips the pend
  until that same moment.

A fault scores below every other stop, so that candidate is not kept.
The IRQ line's kept and rejected sets are restored between trials; a bad
phase does not retire the line. Among the rest, a halt beats a spin, then
more AFL edges, then the smaller delay, then the later phase. The clock
is the retired-instruction count, the same one the IRQ policy uses. Two
executions from the same checkpoint with the same schedule pend the same
line at the same count and feed the same bytes.

The data hook replaces the register-model stream for as long as the
schedule is armed. Grammar inference installs its own hook; do not run
both on one machine without putting the hook back.

## Stash

On the winning run the model snapshots the guest at the start of the
instruction after the kept phase was entered, before that instruction's
interrupt check. CPU, RAM, plugins, and the NVIC image are in the
snapshot. The phase name, the delay, the payload cursor, and the decision
to prefer the stash are host state. `Machine.snapshot` does not store
them.

`PersistentHarness.exec_one` restores the stash when `prefer_stash` is
set, then the host marks that phase current with its entry at instruction
0. The delay is therefore counted from the stash, not from cold boot.
`reset_to_checkpoint` is still the boot image. A campaign that fitted a
schedule starts later mutations from the stash. The forkserver child fits
once before its loop, because a new process does not inherit the host
model.

The snapshot is taken from the Python instruction hook. A native block
that does not re-enter Python can miss that boundary. `WFI` and `WFE`
still come back to Python. `scan-gate` uses `execution: instruction`.

## Measurement

```bash
jig-emu run --fixture scan-gate --input payload.bin
jig-emu model devstate --fixture scan-gate --input payload.bin --out devstate.json
jig-emu run --fixture scan-gate --devstate --input payload.bin
python3 -m pytest tests/test_devstate.py -q
```

`payload.bin` is the byte `a5`. `scan-gate` is a synthetic Thumb program
in this repo. It writes a mode word on an inferred window, samples the
data register, waits, writes the mode word again, waits, runs a short
loop, enables the generic timer, and waits once more. The handler accepts
IRQ 0 only when the guest's RAM copy of the mode is 1 and the timer
enable bit is set. The data byte is stored before it is compared. A
mismatch or a rejected IRQ spins until the instruction cap (400). A
passing byte executes `BKPT`.

Recorded in one process, 12 executions:

| Schedule | Status | Edges | Instructions |
| --- | --- | --- | --- |
| Blank (stream open, IRQ policy off) | instruction_limit | 32 | 400 |
| Stateless (stream open, IRQ at the first wait) | instruction_limit | 24 | 400 |
| `ctrl:40001000=1` delay 8 | instruction_limit | 42 | 400 |
| `timer:tick` delay 0 | halted | 42 | 88 |
| `timer:tick` delay 8 | instruction_limit | 41 | 400 |
| Stash resume of `timer:tick` | halted | 16 | 22 |

The kept schedule is `timer:tick` at delay 0. The guest flag is 2 and the
stored data byte is `a5`. A second boot-checkpoint run halts with the
same 42 edges and 88 instructions. A second stash resume halts with the
same 16 edges and 22 instructions. The stash path is shorter because the
prefix before the timer enable is already in the guest image.

An earlier phase does not unlock the compare. Delay 0 on the second mode
write pends at the wait before the timer, the handler rejects it, and the
run hits the cap (34 edges). Delay 8 on that same write opens during the
loop, still before the timer, and also hits the cap (42 edges) without
halting. Delay 8 on the timer phase misses the wait that follows the
enable and hits the cap at 41 edges. The search keeps the halt.

`jig-emu model eval` writes the same measurement under `devstate` in
`jig.regmodel.eval.v1`, including a follow-up run whose flag is 2 and
whose saved byte is `a5`.

## Assumptions

- A control phase is a word store the register model calls `control`, or
  a later store to an address that was control once. Data registers do
  not open phases.
- Timer and SysTick phases are the plugin `clock_active` rising edge, not
  a bit number in the engine.
- The IRQ half of the schedule is the existing policy, gated. It does not
  replace SysTick or a UART `rx_irq`.
- One delivery after the phase is enough. A periodic tick still belongs
  to SysTick or a timer plugin.
- The boot snapshot is the cold restore point. The stash is an extra
  guest image. Neither one rolls the model back.
- Instruction execution is the path that sees the stash boundary.

## Follow-ups

- A havoc stage that mutates only the bytes released in the kept phase.
- More than one open window in a single execution (release, hold, release).
- Stash points inside a native block that never re-enters Python.
- Re-fitting when new phases appear after the first campaign execution.
