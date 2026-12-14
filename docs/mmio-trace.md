# Peripheral MMIO access log

The log is an opt-in record of guest accesses to peripheral MMIO. It is off
unless a run sets a path. The hot path is the existing MMIO boundary: the
Rust core records an access it models inside `trace_rw`, and a plugin the
core hands back to Python is recorded from `Machine._record` (and from the
system-control fallback in the same callback). Unmapped fetches, protection
faults, and ordinary SRAM are not in this file. The verbose ring
(`run.trace_limit`, `jig-emu run -v`) is unchanged.

## Enable

```bash
jig-emu run --config board.yaml --firmware image.bin --mmio-trace trace.mmio
jig-emu fuzz --config board.yaml --firmware image.bin --out ./out --mmio-trace trace.mmio
```

Or in the machine file:

```yaml
run:
  mmio_trace: trace.mmio
```

`--mmio-trace` overrides `run.mmio_trace`. A missing field, or `mmio_trace: false`,
leaves the log off. The file is truncated when the machine opens it. Each
`Machine.run` (including each persistent fuzz execution and a banner warmup)
appends one mark and then that execution's accesses. The file is flushed at
the end of the run.

## File layout

Little-endian. Strings are not stored.

Header, 32 bytes:

| Offset | Type | Value |
| --- | --- | --- |
| 0 | 8 bytes | `JIGMMIO1` |
| 8 | u16 | version `1` |
| 10 | u16 | header length `32` |
| 12 | u16 | record length `24` |
| 14 | u16 | flags, writers store `0` |
| 16 | 16 bytes | reserved, zero |

Then records, 24 bytes each:

| Offset | Type | Meaning |
| --- | --- | --- |
| 0 | u64 | `insn`, retired-instruction count at this access |
| 8 | u32 | `pc`, guest instruction address, Thumb bit clear |
| 12 | u32 | `addr`, guest physical address |
| 16 | u32 | `value`, masked to the access width |
| 20 | u8 | `width`, 1, 2, or 4 for an access; 0 for a mark |
| 21 | u8 | `op`: 0 read, 1 write, 2 execution mark |
| 22 | u16 | reserved, zero |

An execution mark has `op` 2, `width` 0, and `value` equal to the 1-based
execution index in this file. `insn`, `pc`, and `addr` are 0. Readers that
want only accesses skip `op` 2.

`insn` counts the instruction that performed the access (1-based within the
run). The counter resets at every `run`, so it is monotonic inside one
execution and starts over after the next mark. In block mode the engine
charges a straight-line block before the block runs; when the access PC is
in that block the log subtracts back to that instruction. If the PC is not
in the block, the record keeps the engine's current total. On the C block
hook, a plugin Python still serves can show that block total, because the
C hook does not publish the block's PC list.

`rehost.mmio_trace.parse_trace` and `read_trace` decode the file.
`MmioAccess.as_dict` is the one-record JSON object (`kind`, `insn`, `pc`,
`addr`, `value`, `width`, or `kind: mark` / `seq`).

`jig-emu model classify` reads this log and writes a register model.
See [regmodel.md](regmodel.md).
