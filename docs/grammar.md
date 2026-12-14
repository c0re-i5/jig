# Grammar and seed inference

Recover a lightweight frame from how the guest reads a data register, and
rewrite the bytes a failing compare was checking. This is generic
Cortex-M engine behavior. It does not know a board, a vendor protocol, or
a checksum polynomial. External P2IM and µEmu suites are not part of this
pass.

The sensor is the register model's data stream plus the compares CmpLog
already decodes (`CMP`, `CMN`, and a flag-setting `SUB` that is not a
countdown of 0 or 1). Each data-register address is its own stream. A
rewrite is kept only when the new input halts, covers more AFL edges, or
consumes more of the stream, in that order.

## What is recovered

| Role | How it is recognized |
| --- | --- |
| Constant | A consumed span whose other compare operand stays the same when a later payload byte changes. The span is rewritten to that operand. |
| Length | One consumed integer equal to a later run of reads at a single PC. A one-byte field may sit between them. Decrementing the integer must shrink that run by the same amount. A length of 1 is not guessed: every following byte would match. |
| Payload | The run the length field counts. |
| Checksum | A consumed span whose other compare operand changes across two edits of the payload. The inferencer writes the operand the guest compared. It does not model a CRC. |
| Link | Both operands of one compare were consumed, on different streams or at different offsets. The patched side is the one that raised the score. |

The on-disk report is `jig.grammar.v1`. The seed is a `JIGMSTR1`
envelope: magic, a count, then address, length, and bytes for each
stream. `FuzzHarness.apply` installs those buffers on the register model.
A buffer or UART sink still receives the raw envelope. A normal seed
clears the per-address map and goes back to one shared testcase, each
register reading it from byte 0.

`model grammar` does not start a campaign. Drop the seed on `jig-emu fuzz
--seeds` or `jig-emu run --input`. The constant field bytes are also
listed as `dictionary_hex` for a later dictionary stage. That stage is
not wired into havoc.

## Measurement

```bash
jig-emu model grammar --fixture frame-parse --out grammar.json --seed-out frame.seed
jig-emu run --fixture frame-parse --input frame.seed
python3 -m pytest tests/test_grammar.py -q
```

`frame-parse` is a synthetic Thumb program in this repo. It stores every
byte from two inferred data registers before it tests the byte. One
register is a frame. The other is a one-byte tag that must equal a byte
in the frame. A mismatch spins until the instruction cap (600). A passing
frame executes `BKPT`.

Recorded with the default probe (`81` through `98`), one process:

| Input | Status | Edges | Consumed | Instructions |
| --- | --- | --- | --- | --- |
| 24 zero bytes | instruction_limit | 9 | 1 | 600 |
| Fixed unstructured bytes | instruction_limit | 9 | 1 | 600 |
| Inferred `JIGMSTR1` seed | halted | 34 | 10 | 72 |

The inferred seed is frame `7e042184858687377f` at `0x40001000` and tag
`21` at `0x40001004`. The search accepted 6 rewrites in 20 executions,
including the two measurement runs and the labeling runs. A second
execution of that seed halts with the same 34 edges. Feeding the frame
bytes as one shared testcase does not halt: both registers would read
`7e` at offset 0, and the tag compare wants `21`.

The same compare-and-rewrite method is what would rebuild a hand-written
seed for an FX-series UART programming frame, including a trailing
checksum, if that image were the guest. This tree does not embed that
frame, and CI does not run a vendor image. `frame-parse` is the
measurement target.

`jig-emu model eval` writes the same measurement under `grammar` in
`jig.regmodel.eval.v1`.

## Assumptions

- The guest stores a data-register load before it branches on it, so the
  existing consumer hint feeds the fuzz testcase. A load that is only
  compared is still a status register and is not a stream.
- Compares are the ones CmpLog already decodes. A flag-setting subtract
  of immediate 0 or 1 is treated as a counter.
- When both operands fit in a byte, only that byte is rewritten.
- The boot snapshot is the restore point. The grammar, the stream map,
  and the comparison log are host state.
- One accepted rewrite per round. The budget is 8 rounds and 96
  executions.
- A length of 1 is not inferred. Nested lengths and a checksum that is
  never compared are not recovered.

## Follow-ups

- A havoc stage that inserts `dictionary_hex` and re-solves a checksum
  field after a payload edit.
- Nested length fields, and a checksum whose compare is not reached.
- Input colorization beyond the failing compare CmpLog already records.
