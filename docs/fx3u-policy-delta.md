# FX3U policy delta

Short, bounded measurement of the IRQ policy (`run.irq_policy`,
`--irq-policy`) and the device-state schedule (`run.devstate`,
`--devstate`) on the FX3U-24MR-style target. The harness is
`examples/fx3u_24mr_fuzz.yaml`. It is board config. Nothing under
`src/rehost` names this board.

## What is in the repo

`origin/main` at `09b93f10` (PR #49) has no `fx3u_24mr_fuzz.yaml` and no
flash image. Git history has no FX3U machine file. The FX3U-shaped
material that is present:

| Path | What it is |
| --- | --- |
| `examples/stm32f103_rs485_modbus.yaml` | Generic F103 + RS485 template. Placeholder USART3, PA14, 9600 8E1. No fuzz section, policies off. |
| `docs/rs485-modbus.md` | Public notes on one FX3U-style clone family (STM32F103VCT6, Serial3, PA14). Pins and baud are not established for a particular unit. |
| `src/rehost/chips/stm32f1.py` | Generic `stm32f103` profile. The comment that some FX3U-style boards use an F103VCT6 was already there. |

`.gitignore` excludes `*.bin`, `*.elf`, and `*.rom`, so a dump cannot be
committed by accident. This checkout has no such image on disk. No
coverage number in this document was measured.

## What is missing

The flash image the measurement has to execute. It is not in the tree,
and this document does not invent a filename for it. On bigdev the image
and the corpus live under `~/fx3u-fuzz/`. List that directory and set the
variables below. The image is an argument to `-f`. It does not belong
under `src/rehost`.

Also missing from the repo: the saved crash directory (`crashes/`,
including the old `sig:11` file) and any instructions-checkpoint count an
existing harness already uses.

## Policies

`examples/fx3u_24mr_fuzz.yaml` sets both policies on, plus
`run.execution: block` and `run.block_rejoin: true`. `run.dma_policy`
stays off. A run of this file uses the policies without extra flags.
`jig-emu fuzz` fits the schedule once before the campaign loop when
`run.devstate` is set. The fit is capped at 48 executions
(`_MAX_EXECS` in `src/rehost/devstate.py`), two delays (0 and 8), and at
most 16 discovered phases. Those fit executions are not included in the
campaign `execs:` line.

The CLI flags only turn a policy on. They cannot clear a key the file
sets. The off run writes a temporary copy with the two keys false. That
copy is not committed.

Each execution stops at 100000 retired instructions or 2 seconds of wall
clock. Those caps are for this short delta. Raise `run.timeout_ms`,
`run.max_instructions`, and `fuzz.exec` to the limits an existing harness
already uses before treating the edge count as a campaign number.

`fuzz.checkpoint.mode` is `boot`. If the harness on bigdev snapshots
after a fixed instruction count, set the same count here before
comparing, or RX is queued before the USART is enabled:

```yaml
fuzz:
  checkpoint:
    mode: instructions
    instructions: <the count the existing harness uses>
```

## Commands

Run these from a checkout of this branch, on bigdev, single process.
Do not start a long campaign.

```bash
ls ~/fx3u-fuzz
# FW: the flash image (raw bin, ELF, or Intel HEX).
# SEED: one corpus file.
# CRASH_OUT: the campaign directory whose crashes/ holds the saved sig:11 file.
FW=~/fx3u-fuzz/REPLACE_WITH_IMAGE
SEED=~/fx3u-fuzz/REPLACE_WITH_SEED
CRASH_OUT=~/fx3u-fuzz/REPLACE_WITH_CAMPAIGN_DIR

python3 - <<'PY'
from pathlib import Path
import yaml
data = yaml.safe_load(Path("examples/fx3u_24mr_fuzz.yaml").read_text())
data["run"]["irq_policy"] = False
data["run"]["devstate"] = False
Path("/tmp/fx3u-policies-off.yaml").write_text(yaml.safe_dump(data, sort_keys=False))
PY
```

One seed, same caps. `blank` is the stream open and the IRQ policy off.
`stateless` is the IRQ policy on with no hold. `solved` / `edges` is the
kept phase schedule. `execs` is how many executions the search used
(at most 48).

```bash
jig-emu model devstate \
  -c examples/fx3u_24mr_fuzz.yaml -f "$FW" --input "$SEED" \
  --out /tmp/fx3u-devstate.json
```

Record `blank`, `stateless`, `edges`, `phase`, `delay`, `execs`, and
`replay`. The edge delta for this pass is solved edges minus blank edges.
The IRQ-only step is stateless edges minus blank edges.

Short campaigns, 8 executions, one RNG seed. The on run fits the schedule
first (up to 48 extra executions, not counted in `execs:`), then runs 8.
The off run does not fit.

```bash
jig-emu fuzz \
  -c /tmp/fx3u-policies-off.yaml -f "$FW" --input "$SEED" \
  --out /tmp/fx3u-fuzz-off --max-execs 8 --rng-seed 1

jig-emu fuzz \
  -c examples/fx3u_24mr_fuzz.yaml -f "$FW" --input "$SEED" \
  --out /tmp/fx3u-fuzz-on --max-execs 8 --rng-seed 1 \
  --devstate-out /tmp/fx3u-devstate-fuzz.json
```

Record `execs`, `edges`, `seconds`, and `rng-seed` from each summary.
The campaign delta is the on `edges` minus the off `edges`.

Ranked input surfaces. One execution. The probe turns IRQ and DMA
observation on for that process and does not edit the machine file.

```bash
jig-emu model surfaces \
  -c examples/fx3u_24mr_fuzz.yaml -f "$FW" --input "$SEED" \
  --out /tmp/fx3u-surfaces.json
```

Record `status` and each `rank` line (`id`, `class`, `confidence`).

Triage the saved crash directory with the policies off. That crash was
saved before this harness turned the policies on, and a policy that
changes the replay can turn a host stop into a guest fault. A file whose
name contains `sig:11` and whose replay is not a guest fault is a host
note (`provenance: host-signal`), not a guest bucket. Other files in the
same `crashes/` directory are classified on their own replay.

```bash
jig-emu triage \
  -c /tmp/fx3u-policies-off.yaml -f "$FW" --out "$CRASH_OUT"
```

Record `buckets`, `guest`, `host`, `unknown`, and any `host-note` line.

## Assumptions

- The in-repo machine file did not exist. This harness copies the
  documented F103 + USART3 + PA14 placeholders. A wrong USART or DE pin
  changes the edges. Confirm them from the dump.
- Baud 9600 and frame 8E1 are the template values, not a measurement of
  the unit. The public 38400 hint is not applied here.
- Block execution with rejoin is the fast path. The IRQ idle check and
  the device-state stash run from the Python instruction hook. A native
  block that does not re-enter Python can miss both. `WFI` and `WFE`
  still return to Python. If both sides show the same edges, repeat the
  `model devstate` command after setting `run.execution: instruction`
  (and leaving `block_rejoin` unused) before concluding the policies add
  nothing.
- The device-state data hook feeds inferred data registers. A hand-written
  USART already serves its own RX queue. The schedule still gates IRQ
  delivery. It does not replace that USART.
- The 100000-instruction and 2-second caps can stop the guest during
  reset. A flat delta at those caps is a capped run, not a campaign
  result.
- `model devstate` and the 8-exec fuzz are the whole measurement. No
  external suite is downloaded.
- Triage of the saved crash uses the policies-off copy. The host verdict
  is a replay that is not a guest fault, which is what a `sig:11` name
  used to be counted as anyway.

## Follow-ups

- Run the commands above on bigdev and paste the recorded lines back.
  This tree cannot fill them in.
- If the existing harness uses an instructions checkpoint, copy that
  count into `fuzz.checkpoint` before the comparison.
- Raise the caps only after a capped run is shown to still be in reset.
- Leave `run.dma_policy` off unless a separate DMA measurement is the
  question. The surfaces probe already observes DMA for its one run.
