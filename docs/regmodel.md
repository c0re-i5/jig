# Register model

`jig-emu model` classifies peripheral registers from how firmware uses them,
then picks read responses for the registers that are not plain control or
data. The work is generic Cortex-M engine behavior. It does not know a
board, a vendor SVD, or a particular firmware image. External P2IM and
µEmu suites are not part of this pass.

The on-disk artifact is `jig.regmodel.v1`, YAML or JSON. An analyst can
read every label, the counts that produced it, and the cached response.

## Classes

The labels follow the split in P2IM (Feng, Mera, Lu, USENIX Security 2020):

| Class | Pattern |
| --- | --- |
| `control` | Writes and no reads, or reads that only return the last write. The model absorbs the store and reads it back. |
| `status` | Reads, and the loaded value reaches a compare or a conditional branch (or the same instruction reads it at least four times). |
| `data` | The loaded value is stored to a buffer before it is tested, or reads and writes alternate on one address (a FIFO). |
| `hybrid` | The register is written and a read of it feeds a branch. |
| `unknown` | One read and no consumer hint, or a mix too thin to call. |

A register address is the address in the MMIO trace (the access address),
not a whole peripheral. Each access of one `(address, pc, op)` counts at
most 32 times, so a poll loop cannot hide a later write.

**Layout** is separate from the class:

- `scalar` is the default.
- `fifo` is a same-address drain into a buffer, or an alternating read/write stream.
- `array` is three or more registers of the same class at stride 1, 2, or 4. `group` is the lowest address. `stride` is the step.

**Consumer hints** decode the Thumb load at the trace PC and walk at most
eight instructions. A flag-setting use of the destination followed by a
conditional branch, or CBZ/CBNZ on that register, is `branch`. A store of
that register before the test is `buffer`. The walk follows the loaded
value through one register-to-register move (`mov Rd, Rm`, or `movs Rd, Rm`
which is `lsls Rd, Rm, #0` and does set flags). A second move is not
followed. The walk is not a taint engine, and it does not run for RV32.
Pass `--firmware` or `--fixture` to `model classify` to turn hints on.
Without code bytes the classifier still uses read/write ratio, order, and
poll shape, and a read-only poll is called `status`.

## Response policy

| Class | Read | Write |
| --- | --- | --- |
| `control` | Last value written to that address, or 0. | Recorded in the plugin. A snapshot restore puts the latch back. |
| `data` | The current fuzz testcase, one little-endian cursor per register address. `RegisterModel.set_data_hook(hook)` replaces that stream. No testcase returns 0. | Recorded, and counted. |
| `status`, `hybrid`, `unknown` | A cached candidate from search, else 0. | Recorded. A branch-consumed read does not return the latch; the cache does. |

Data bytes come from the testcase `jig-emu fuzz` and `jig-emu run --input`
already apply (file, `@@`, or the in-process campaign). Assignment:

- Each data-register address has its own cursor, starting at byte 0 of
  that same testcase.
- A read of 1, 2, or 4 bytes consumes that many bytes, little-endian.
  The next read of the same address continues. A different address starts
  again at byte 0.
- Bytes past the end of the testcase read as 0.
- Status, control, hybrid, and unknown reads do not consume a cursor.
- The cursor rewinds at the start of every execution. Restoring a
  snapshot does not rewind it and does not roll the model back; `run`
  rewinds.
- A buffer or UART sink may clip its own copy at `max_size`. The data
  stream keeps the full testcase.
- `set_data_hook(hook)` replaces the stream. `hook(pc, address, size)`
  returns an int. `None` restores the stream.
- No testcase, including `--regmodel-offline` with no `--input`, returns 0.

Example, testcase `11 22 33 44 55 66 77 88`:

| Read | Result |
| --- | --- |
| `0x40000008` size 4 | `0x44332211`, that register's cursor moves to 4 |
| `0x4000000C` size 4 | `0x44332211`, its own cursor |
| `0x40000008` size 4 | `0x88776655` |
| `0x40000008` size 4 | `0` |

This is not a multi-stream mutator. One testcase is shared; the cursors
only choose which bytes a given data register sees.

While a run is online (the default), accesses update the counts and the
label. A read whose Thumb hint is `branch` is answered from the cache
even if earlier accesses looked like control. A `buffer` hint is answered
from the data stream. The same `(address, pc, op)` is counted at most 32
times, including across executions in one process, and that cap is stored
in the model file so a later campaign does not count the poll again.
`--regmodel-offline` or `run.regmodel_online: false` freezes the loaded
classes and skips new counts. Data reads still consume a testcase when
one is applied.

The response cache key is `(pc, register, context)`. `context` is the
previous MMIO access's PC shifted right by 4, and 0 before the first
access of the execution. A miss at the exact context uses another valid
entry for the same PC and register. The model object is host state: it is
not inside `Machine.snapshot`. Control latches are plugin state and are.

## Commands

```bash
jig-emu run --config board.yaml --firmware image.bin --mmio-trace trace.mmio
jig-emu model classify --mmio-trace trace.mmio --firmware image.bin --code-base 0x08000000 --out model.yaml
jig-emu model classify --mmio-trace trace.mmio --fixture uart-gpio --out model.yaml
jig-emu model search --config board.yaml --firmware image.bin --blank-peripherals --model model.yaml --out model.yaml --rounds 8
jig-emu model eval --out regmodel-eval.json
```

`model search` needs windows the inferred plugin serves. `--blank-peripherals`
rewrites every plugin except bit-band aliases to `inferred` for that
process. It does not edit the machine file. A map can also say
`peripheral: inferred` directly.

Search restores the boot checkpoint (the same `PersistentHarness` snapshot
`jig-emu fuzz` uses) and tries, for each unsettled status, hybrid, or
unknown read:

`0`, `1`, `2`, `0x80`, `0xff`, `0xffffffff`, and the value `decode_poll`
would use to leave a recognized spin when the live registers still hold
the mask.

For each candidate it restores, runs, and scores:

- **Invalid:** a fault, an unmapped access, or a spin whose repeated PCs
  include the site under test. A later poll is not charged to this site.
- **Coverage:** hit edges in the 64 KiB AFL bitmap, ignoring the byte-0
  sentinel. Among valid runs, more edges win. A tie prefers a halt, then
  the smaller value.

One round settles one `(pc, register)` site, then the next probe can see
registers that were behind the poll. `--rounds` caps that (default 8).

On `run`, `fuzz`, and `baseline`:

```bash
jig-emu run --config board.yaml --firmware image.bin --regmodel model.yaml --regmodel-out model.yaml
jig-emu fuzz --config board.yaml --firmware image.bin --regmodel model.yaml --regmodel-out model.yaml --out campaign --max-execs 1000
```

`--regmodel-offline` freezes classes. `--regmodel-out` writes the model
after an in-process run or campaign, including online updates and the
execution count. The model object stays on the host: it is not inside
`Machine.snapshot`, so a fuzz restore keeps the classes and the cache
and the next testcase replaces the data stream. `run.regmodel` and
`run.regmodel_online` are the machine-file forms. `--regmodel` overrides
the path. The window still has to be `peripheral: inferred` (or the
search command's `--blank-peripherals`, which does not edit the file).

## Schema `jig.regmodel.v1`

Addresses and values are hex strings (`0x40000004`). Counts are decimals.

```yaml
schema: jig.regmodel.v1
arch: cortex-m
online: true
consumer_hints: true
executions: 3
data_reads: 4
data_stream:
  kind: per-register
  endian: little
  source: fuzz-input
  when_absent: zero
  overrides: per-address
summary:
  registers: 1
  counts:
    control: 0
    status: 1
    data: 0
    hybrid: 0
    unknown: 0
source:
  trace: trace.mmio
  accesses: 12
registers:
  - address: "0x40000004"
    class: status
    layout: scalar
    stride: 0
    group: null
    width: 4
    reads: 8
    writes: 0
    read_ratio: 1.0
    write_ratio: 0.0
    first: read
    order: read-only
    branch_sites: 1
    buffer_sites: 0
    readbacks: 0
    poll_like: true
    branch_pcs: ["0x14"]
    buffer_pcs: []
    evidence: "status (reads=8, writes=0, first=read, branch_sites=1, poll)"
    policy:
      kind: respond
      response: "0x2"
    cache:
      - pc: "0x14"
        context: "0x1"
        value: "0x2"
        edges: 12
        valid: true
        status: halted
        reasons: []
search:
  rounds: 1
  sites: []
  final:
    status: halted
    edges: 12
```

`policy.kind` is `absorb` (control, `read_back: true`), `data`
(`hook: pending`, `stream: per-register`), or `respond`. `pending` means
the file does not contain the bytes. The engine reads them from the
current testcase, or returns 0. `last_write` is informational when the
trace contained a store. Loading a model does not preload guest latches
from it, and it does not preload a testcase. `read_pcs`, `write_pcs`,
`caps`, and `executions` are restored so online learning and the poll cap
continue. `search` is present after `model search` and is kept on reload.

## Evaluation

```bash
jig-emu model eval --out regmodel-eval.json
python3 -m pytest tests/test_regmodel.py -q
```

The report is `jig.regmodel.eval.v1`.

- **Classifier.** A labeled Thumb program in `rehost.regmodel` writes a
  control register, polls a status bit, drains a data register into SRAM,
  polls a hybrid register it also writes, writes a three-word array, and
  reads one register it immediately overwrites. The run that produces the
  trace uses the existing poll satisfier so every site is reached.
  `classifier.accuracy` is correct labels over that set.
- **Search.** The same program on an `inferred` window, with the poll
  satisfier not replacing modeled reads. Before search the status poll
  hits the instruction cap. After search it should halt, with more edges.
- **Fixtures.** `uart-gpio` and `fuzz-echo`, hand plugins versus
  `--blank-peripherals`. Those programs do not branch on MMIO, so both
  paths should halt with the same edge count. A second run attaches a
  four-byte testcase to the data stream; the edge count should still
  match that inferred run. `plant-floor` is not in the default set: the
  hand model injects a SysTick interrupt and a USART receive queue, and
  this pass does not synthesize either.
- **Data hook.** The labeled program stores four words from one data
  register and then compares the first two with `0x41` and `0x42`. The
  hand side is a `register_block` whose status and hybrid bits are stuck
  at the polled value and whose data register is 0, so the guest takes
  the short branch. The inferred side reuses the searched cache and feeds
  `41 00 00 00 42 00 00 00` through the per-register stream, so the guest
  takes the longer branch. Both should halt. The inferred run should
  have more edges. `data_hook.beats_hand` records that.

`--fixture` on `model eval` repeats. Passing a fixture outside the two
comparable programs still runs the comparison and sets `comparable` from
the default list.

## Assumptions

- Cortex-M MMIO of interest is the access address recorded in `JIGMMIO1`.
  A byte and a word at the same address are one register.
- The boot snapshot is the right restore point. Search does not fork
  mid-instruction inside a Unicorn hook.
- Returning 0 is a safe default when no candidate is valid. An invalid
  winner is not installed; the site is not retried in later rounds.
- Online classification can move a label as more accesses arrive, including
  during `fuzz` and `run`. Freeze it with `run.regmodel_online: false`
  when replaying a finished model. Freezing does not disable the data
  stream.
- `inferred` marks its reads modeled, so the existing poll satisfier does
  not overwrite a response the search is scoring. Leave a window
  `unimplemented` if you want that satisfier instead.
- A byte and a word at the same address share one data cursor because
  they are one register. A byte at the next address is a different cursor.
  A `JIGMSTR1` seed gives those addresses different buffers. See
  [grammar.md](grammar.md).

## Follow-ups

- Per-bit responses, write-1-to-clear, and FIFO pop versus level status.
- A value that moves through more than one register before the branch or
  the store.
- Periodic re-fire of a kept IRQ, and DMA item sizes other than a byte.
  The first cut of both is [irq-dma.md](irq-dma.md).
- A campaign dictionary stage on top of the recovered constants. The
  grammar pass and the `JIGMSTR1` seed are [grammar.md](grammar.md).
- Holding that stream until a later phase. The phase model is
  [devstate.md](devstate.md).
- External P2IM and µEmu images, still out of scope for this tree.
