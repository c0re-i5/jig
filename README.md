# Jig

[![CI](https://github.com/c0re-i5/jig/actions/workflows/ci.yml/badge.svg)](https://github.com/c0re-i5/jig/actions/workflows/ci.yml)

Jig emulates and fuzzes Cortex-M firmware in one Rust process. On the hostless path, `jig-core` retires basic blocks, updates coverage, and serves MMIO from the Unicorn hooks. `jig-libafl` boots a YAML machine, restores a checkpoint, and fuzzes with LibAFL. CmpLog traces Thumb compares by default. `fuzz --tui` draws a live dashboard while the workers run.

Pass an image you already have and are allowed to analyze. Read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) before you point the tool at one.

## Quick start

The release build links `libunicorn.so.2` from the Python Unicorn wheel. Set `JIG_UNICORN_LIB` to that file when it sits somewhere else.

```bash
python3 -m pip install 'unicorn>=2.1'
cargo build --release
```

```bash
BIN=./target/release/jig-libafl
$BIN inspect --firmware image.bin
$BIN init --firmware image.bin --out board.yaml
$BIN probe --firmware image.bin --config board.yaml --out fuzz.yaml
mkdir -p seeds && printf '\n' > seeds/newline
$BIN fuzz --config fuzz.yaml --firmware image.bin --seeds seeds \
  --out out --cores 4 --seconds 60 --tui
$BIN triage --config fuzz.yaml --firmware image.bin --crashes out/crashes
```

`inspect` reports the format, vector table, peripheral constants, and a suggested chip. `init` writes a starter machine file. `probe` boots on one core, watches every UART and USB OTG CDC channel, and `--out` writes a `fuzz:` section when it finds an input. `fuzz` stops after 8 executions unless `--seconds` or `--iters` is set. `triage` replays `out/crashes` and groups faults.

Images are little-endian ARM ELF32, Intel HEX, or raw binaries. ELF and HEX keep their own load addresses. A raw binary loads at `load.base`. STM32 profiles use `0x08000000`; `kinetis_k64f` and `mk64f12` use `0x00000000`. `inspect` and `init` place a raw image at `0x08000000` unless you pass `--base`, so a raw Kinetis image needs `--base 0`.

## Commands

`jig-libafl --help` and `jig-libafl <command> --help` print these flags. `--firmware` overrides a `firmware:` path in the YAML.

### inspect

```text
jig-libafl inspect --firmware <image> [--base <hex>] [--json]
```

### init

```text
jig-libafl init --firmware <image> [--out <yaml>] [--chip <profile>] [--base <hex>]
```

`--chip` overrides the suggested profile. With no `--out`, the YAML goes to stdout.

### probe

```text
jig-libafl probe --firmware <image> [--config <yaml>] [--out <yaml>] [--chip <profile>] [--base <hex>] [--max-instructions <N>] [--idle-instructions <N>] [--json]
```

The instruction cap defaults to 30,000,000. A stall lists hot PCs and polled MMIO. `--out` is written when an active UART or USB CDC channel is found. A ready YAML sets `fuzz.exec.idle_instructions` to 10000 unless `--idle-instructions` overrides it (`0` disables the recommendation).

### fuzz

```text
jig-libafl fuzz --config <yaml> --firmware <image> --seeds <dir> --out <dir> [options]
```

| Flag | Default | Effect |
| --- | --- | --- |
| `--iters N` | 8 | Stop after N executions across all cores. With `--seconds` and no `--iters`, the cap is the timer. |
| `--seconds S` | | Stop after S seconds. Can be combined with `--iters`. |
| `--cores N` | 1 | Worker processes sharing `<out>/corpus`. |
| `--stats-secs S` | 2 | Progress interval. Must be at least 1. |
| `--protocol MODE` | `auto` | `auto`, `none`, or `modbus-rtu`. |
| `--cmplog` / `--no-cmplog` | on | Trace Thumb compares, then input-to-state, then havoc. `--no-cmplog` is havoc only. |
| `--keep-duplicates` | off | Save every distinct crashing input. The default keeps one file per signature (kind, crash PC, LR). |
| `--tui` | off | Dashboard on a terminal. `q`, Esc, or Ctrl-C stops and prints the summary. `p` pauses, `d` toggles detail, Tab moves focus. |
| `--idle-instructions N` | | Per-exec idle limit. `0` clears it. |
| `--dict PATH` | | AFL/libFuzzer dictionary. Overrides `fuzz.dictionary`. |
| `--auto-dict` / `--no-auto-dict` | on | Extract tokens from the loaded image and merge them with `--dict`. |

`auto` uses `fuzz.protocol` when the YAML sets it, and otherwise takes framing from the seeds. `none` leaves checksum bytes as the mutator wrote them. The run creates `<out>/corpus`, `<out>/crashes`, and `<out>/hangs`, and loads an existing corpus together with `--seeds`.

`--cores` forks one process per worker. Each worker restores the checkpoint, feeds the UART, USB CDC, I2C, SPI, or RAM buffer, and retires the block in `jig-core`. The CmpLog hook is installed only for the tracing pass.

### triage

```text
jig-libafl triage --config <yaml> [--firmware <image>] (--crashes <dir> | --crash <file>) [--json]
```

Boots once, replays each input, and groups faults by kind, crash PC, and LR. A bucket lists the register file, MMIO fallback count, the smallest reproducer, and the member filenames. `--json` prints one object.

### Also

```text
jig-libafl replay --config <yaml> --firmware <image> --seeds <dir> [--verify] [--idle-instructions N]
jig-libafl frontier --config <yaml> [--firmware <image>] (--corpus <dir> | --seeds <dir>) [--top N]
jig-libafl [N]
```

`replay` runs each seed once from the checkpoint. `--verify` selects that replay. `frontier` lists conditional branches that only fall through or are only taken (`--top` defaults to 30). `jig-libafl` and `jig-libafl N` run the USART echo smoke (`N` defaults to 8).

## Chip profiles

`chip:` maps flash, SRAM, both bit-band aliases, SysTick, DWT, and the family's peripheral windows. `cpu:` selects the Unicorn model: `cortex-m0`, `cortex-m3`, `cortex-m4`, `cortex-m4f`, `cortex-m7`, `cortex-m33`. A profile already sets a default. `chip_config` may set `hse_hz`, `hsi_hz`, `flash_kb`, `sram_kb`, `ccm_kb`, `idcode`, `uid`, and `flash_alias`. `pins:` overrides input levels on a port.

| Profile | CPU | Memory |
| --- | --- | --- |
| `stm32f103`, `gd32f103` | Cortex-M3 | 256 KiB flash at `0x08000000`, 48 KiB SRAM |
| `stm32f103c8` | Cortex-M3 | 64 KiB flash, 20 KiB SRAM |
| `stm32f405` | Cortex-M4F | 1 MiB flash, 128 KiB SRAM, 64 KiB CCM |
| `stm32f407` | Cortex-M4F | same as `stm32f405`, plus Ethernet and USB OTG HS |
| `stm32f429` | Cortex-M4F | 2 MiB flash, 192 KiB SRAM, 64 KiB CCM, Ethernet and USB OTG HS |
| `stm32l152`, `stm32l1` | Cortex-M3 | 512 KiB flash at `0x08000000`, 80 KiB SRAM |
| `stm32l4`, `stm32l476`, `stm32l432` | Cortex-M4F | 1 MiB flash at `0x08000000`, 128 KiB SRAM |
| `sam3x`, `sam3x8e` | Cortex-M3 | 512 KiB flash at `0x00080000`, 96 KiB SRAM at `0x20070000` |
| `samd21`, `samd`, `samr21` | Cortex-M0 | 256 KiB flash at `0x00000000`, 32 KiB SRAM |
| `kinetis_k64f`, `mk64f12` | Cortex-M4F | 1 MiB flash at `0x00000000`, 256 KiB SRAM at `0x1FFF0000` |

STM32 windows include GPIO, RCC, USART/UART, timers, DMA, SPI, I2C, ADC, EXTI, and the watchdog, flash, and debug blocks for that family. Every F4 profile includes USB OTG FS; `stm32f407` and `stm32f429` also include USB OTG HS. The L4 profile maps AHB2 GPIO, L4 RCC ready bits, USART1/2/3, UART4/5, LPUART1, and v2 USART `TEACK`/`REACK`. `sam3x` models PMC oscillator, PLL, and master-clock ready bits. `samd21` and `samr21` model SYSCTRL source-ready bits, DFLL `DFLLRDY` sync and closed-loop lock, GCLK `SYNCBUSY`, and SERCOM0–SERCOM5 `INTFLAG`/`DATA` in USART mode and in SPI master mode (`CTRLA.MODE == 0x3`). `kinetis_k64f` and `mk64f12` are one profile: SIM, MCG, OSC, watchdog, PORTA–PORTE, GPIOA–GPIOE, and UART0–UART5. `init` sizes flash to the loaded image and sets `vector_base` from a plausible Cortex-M table, including one placed after a boot gap.

Starter files: [examples/stm32f407_generic.yaml](examples/stm32f407_generic.yaml) and [examples/kinetis_k64f_generic.yaml](examples/kinetis_k64f_generic.yaml). [docs/adding-a-board.md](docs/adding-a-board.md) is the longer map.

## Devices and fuzz input

`devices:` attaches behavior to a peripheral the profile already mapped.

- `usb_cdc` on an F4 `stm32_otg` window. `connect_after_us` defaults to `100000` (100 ms). Descriptors from the guest pick the CDC endpoints. Bulk OUT stays queued until the endpoint is armed again.
- `spi` (`miso`), `i2c` (`address`), and `adc` (`channel`, `value`; default 2048).
- UART and USART windows come from the chip profile. `fuzz.mode: uart` feeds one of them by name.

`fuzz.mode` is `uart`, `usb_cdc`, `i2c`, `spi`, `buffer`, or `mmio`. `probe --out` fills the block below. Checkpoint `mode` is `boot`, `banner` (UART only; requires `idle_instructions`), or `instructions`. `fuzz.exec.idle_instructions` ends a UART, USB CDC, I2C, or SPI case after the input stream drains and coverage stays quiet. Omit it, or set it to `0`, to keep the previous cap-only stop. `fuzz.dictionary` names an AFL/libFuzzer token file. `fuzz.auto_dict` defaults to true and extracts short tokens from the loaded image.

`fuzz.mode: i2c` feeds master-read bytes from the testcase into a `kind: i2c` device. Boot keeps the idle byte (`0xFF`). Each execution restores the checkpoint and reads the stream from byte 0. After the input is exhausted, further reads return `fallback` (default `0xFF`).

```yaml
devices:
  - {name: probe, kind: i2c, peripheral: i2c1, address: 0x68}
fuzz:
  mode: i2c
  i2c: {name: probe, max_size: 256}
```

`fuzz.mode: spi` feeds the byte shifted in on each SPI data-register write. Boot keeps the configured `miso` byte. Exhausted input returns `fallback`, or `miso` when `fallback` is omitted. A USART window in SPI master mode uses the same feed when a `kind: spi` device names that window. An explicit queued RX byte still wins over the feed.

```yaml
devices:
  - {name: bus, kind: spi, peripheral: spi1, miso: 0xFF}
fuzz:
  mode: spi
  spi: {name: bus, max_size: 256}
```

An optional `responder` block answers a generic SPI register protocol during boot, before the fuzz feed is armed. `read_mask` / `write_mask` decode the command byte, `regs` sets the initial register file, `echo` reads back written registers, `forward` copies a write into another register, and `map` returns fixed command responses. A transfer that matches no rule falls back to the fuzz feed, then `fallback` or `miso`.

```yaml
devices:
  - name: bus
    kind: spi
    peripheral: spi1
    miso: 0x00
    responder:
      read_mask: 0x80
      addr_mask: 0x7F
      echo: true
      regs: {0x0F: 0x11}
      forward: [{from: 0x01, to: 0x02}]
      map: {0x9F: [0x00, 0xEF]}
```

```yaml
fuzz:
  mode: uart
  uart: {name: usart1, max_size: 256}
  checkpoint: {mode: instructions, instructions: 250000}
  exec: {max_instructions: 200000}
  hang_on_limit: false
```

`uart_rs485`, `spi_nor`, `spi_sd`, and `i2c_eeprom` are accepted so an existing board file still loads. The Rust runner answers the on-chip UART, SPI, I2C, and ADC handshake. Transceiver timing and external-memory command sets are implemented in the Python emulator.

`run.execution: block` is the fast path. `run.irq_policy` and `run.dma_policy` stay off until the YAML turns them on. See [docs/irq-dma.md](docs/irq-dma.md).

## Layout

```text
crates/jig-core/      hostless block execution, coverage, and MMIO
crates/jig-libafl/    jig-libafl: inspect, init, probe, fuzz, triage
crates/jig/           jig monitor for an AFL++ output directory
examples/             generic chip YAML and small synthetic programs
docs/                 board files, IRQ/DMA, register model
src/rehost/           Python emulator (package jigfw, command jig-emu)
```

```bash
cargo test --workspace
```

`src/rehost` is the earlier emulator: YAML machines, synthetic fixtures, the AFL++ forkserver, and `jig-emu model`. Install it with `pip install -e ".[dev]"` on Python 3.11 or newer, then `pytest`. The LibAFL campaign above runs in the Rust workers.
