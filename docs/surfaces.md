# Input surfaces

`jig-emu model surfaces` lists the places a guest can take input. It does
not take a peripheral name. One execution is enough. The probe turns IRQ
and DMA observation on for that run so a guest that enables a line, or
that programs a DMA-shaped channel, can show it. The machine file is not
edited.

The ranking reuses the register model and the IRQ and DMA policies. It
does not train a second classifier.

| Kind | What is listed |
| --- | --- |
| `mmio` | A register the model calls `data`, and that the guest read. |
| `irq` | An external IRQ the guest enabled. A line whose handler ran ranks higher than a line that was only armed. |
| `dma` | A peripheral-to-memory transfer the DMA policy performed. |

Control, status, and hybrid registers are classified and then left off
the list. They are still in `registers`, so a later pass can see that
they were touched. Names such as a USART instance are not invented. An
id is `mmio:<address>`, `irq:<line>`, or `dma:<address>`.

Confidence is a fraction in hundredths:

| Surface | Score |
| --- | --- |
| Data register | 0.50, plus 0.20 when a read is stored to a buffer, 0.10 when it is read at least twice, 0.10 for a FIFO, 0.05 for two or more PCs. Cap 0.95. |
| IRQ whose handler ran | 0.90 |
| IRQ that was pended | 0.70, or 0.35 when that pend was rejected |
| IRQ that was only enabled | 0.40 |
| DMA input channel | 0.80 |

Higher confidence is rank 1. Ties break by kind (`mmio`, then `irq`,
then `dma`) and then by id.

```bash
jig-emu model surfaces --fixture surfaces --out surfaces.json
jig-emu model eval --out regmodel-eval.json
```

`model eval` writes a `surfaces` section. The hand label for the
`surfaces` fixture is the data registers at `0x40000008` and
`0x4000000c`, and external IRQ 0. The control word at `0x40000000` and
the status byte at `0x40000004` are reached and must not appear. The
section records the false-positive and false-negative counts against
that label, and whether a second run emits the same ids.

## Schema `jig.surfaces.v1`

```yaml
schema: jig.surfaces.v1
status: halted
registers:
  - address: "0x40000000"
    class: control
    reads: 0
    writes: 1
surfaces:
  - id: "irq:0"
    rank: 1
    kind: irq
    class: irq
    confidence: 0.9
    irq: 0
    evidence:
      pcs: ["0x48"]
      irq: 0
      streams: []
      kept: true
      note: "external IRQ the guest enabled"
  - id: "mmio:0x40000008"
    rank: 2
    kind: mmio
    address: "0x40000008"
    class: data
    confidence: 0.7
    evidence:
      pcs: ["0x3c"]
      streams: ["0x40000008"]
      reads: 1
      note: "data register the guest read"
```

`streams` for an MMIO surface is the data-register address, which is the
cursor the model already keeps. For a DMA surface it is the RAM address
the testcase was copied to. An IRQ surface has an empty stream list.

## Assumptions

- The guest reads a data register with a short Thumb sequence the
  register model can see (a store of the loaded value, or a FIFO).
  RV32 has no consumer hints, so a read-only data register may stay
  `unknown` and stay off the list.
- One enabled external line is visible when the IRQ policy can pend it.
  A handler that never runs is still listed, at a lower confidence.
- A DMA input is the peripheral-to-memory shape the DMA policy already
  detects. Memory-to-memory copies are not inputs.
- The probe enables both policies for that process. A machine file that
  leaves them off is unchanged on disk.

## Follow-ups

- A data register reached only from an interrupt handler, called out on
  the IRQ row as well as the MMIO row.
- Ranking a UART RX queue that a hand-written plugin already serves,
  without naming the plugin.
