# Adding a board

Jig stays a generic workbench. A new controller is a board file: the chip, the firmware image and where it is copied, pin names, and the external devices on those pins. The chip profile is the part that is the same on every board with that silicon.

```yaml
name: generic-f407
arch: cortex-m
chip: stm32f407          # stm32f405 and stm32f429 are the other F4 parts
cpu: cortex-m4f          # cortex-m3, cortex-m4, cortex-m7, cortex-m33, ...
load:
  base: 0x08000000       # raw images; ELF and HEX carry their own addresses
pins:
  - {name: led, port: C, pin: 13, level: 1}
devices:
  - {name: spi_nor, kind: spi, peripheral: spi1, miso: 0xFF}
  - {name: eeprom, kind: i2c, peripheral: i2c1, address: 0x50}
  - {name: hotend, kind: adc, peripheral: adc, channel: 0, value: 2048}
run:
  execution: block       # or instruction, the per-instruction hook
```

`examples/stm32f407_generic.yaml` is that file with the comments. `--firmware` is still how you pass an image. The file does not name a path to one, and this repository does not ship a vendor binary.

The proof that this is enough is `tests/fw/stm32f407`. pytest compiles it with `arm-none-eabi-gcc` and boots it on the generic map. The image brings up HSE and the PLL to 168 MHz, sets LSION through the peripheral bit-band, reads the device id, flash size, and UID, spins once on an unmodeled DAC bit, and takes a SysTick handler that uses the FPU. No peripheral stub is written in the board file.

## What the chip profile owns

`stm32f407` (and the F405 / F429 variants, which subclass the same F4 behaviors) maps:

- Flash, system SRAM, CCM, and the system-memory window. The flash-size halfword and a fixed 96-bit UID are seeded there. They are not a real device's identity.
- DBGMCU IDCODE (`0x10076413` on the F407 profile).
- RCC ready bits (HSI, HSE, PLL, PLLI2S, LSI, LSE), `CFGR.SWS` following `SW`, and the clock-tree integers (HSE defaults to 8 MHz, override with `chip_config.hse_hz`).
- PWR `VOSRDY`, FLASH ACR/KEYR/SR (BSY stays clear), SYSCFG including the compensation-cell ready bit, and EXTI.
- GPIOA through GPIOI, with pull-up and pull-down on inputs and board `level` overrides. `BSRR` updates `ODR`.
- TIM1 through TIM14 as running counters. The prescaler and the RCC timer clock scale the advance. The update interrupt is the one that is pended.
- USART1 through USART6 and UART4/UART5 on the existing UART plugin (TXE, TC, RXNE, captured TX).
- DMA streams (EN completes and sets TCIF), IWDG (PVU/RVU read clear), WWDG, RTC (INITF and RSF), CRC, and the USB OTG core-reset handshake (`CSRST` clears, `AHBIDL` reads set). Enumeration is not modeled.
- SPI (TXE set, BSY clear, RXNE after a write, MISO from `devices`), I2C (start sets SB, addresses not listed NACK), and ADC (SWSTART raises EOC, the sample defaults to mid-scale).
- The SRAM bit-band at `0x22000000` and the peripheral bit-band at `0x42000000`.
- SysTick and DWT `CYCCNT`.

`chip_config` can set `hse_hz`, `hsi_hz`, `flash_kb`, `sram_kb`, `ccm_kb`, `idcode`, `uid` (12 bytes, hex), and `svd`.

A `memory:` entry with the same name replaces the profile's region. A new name is added. That is how a board grows a window the profile does not have, without editing Jig.

## SVD register maps

`rehost.svd.load_svd` reads a CMSIS-SVD file into peripheral bases, register names, reset values, and field names. Pass it with `chip_config.svd`. The profile stores that map on every plugin whose window has the same base, under the `svd` key. Every peripheral plugin accepts that key, whether or not the plugin lists it: UART, GPIO, timers, SysTick, DWT, `register_block`, `unimplemented`, bit-band, and the F4 register-file behaviors (RCC, SPI, I2C, and the rest).

A register the plugin models keeps the plugin's value. RCC `CR` still comes out of reset with HSION and HSIRDY, a UART status read still reports TXE, and SysTick `CALIB` stays the model's value. The SVD fills only the registers that plugin does not drive. On the UART plugin those are the sticky control registers (BRR, CR1, and the other control offsets), which take the SVD reset as their initial value. On DWT they are every word other than CTRL and CYCCNT. A read the plugin does not answer returns the SVD reset and stays unmodeled, so a poll can still satisfy it. The poll line uses the SVD register and field names, for example `USART2.SR bit TXE` or `DAC.CR bit EN1`.

A full vendor SVD loads on the chip profile. ST's STM32F407 SVD is one of those. It is published in the [cmsis-svd-data](https://github.com/cmsis-svd/cmsis-svd-data) collection at `data/STMicro/STM32F407.svd`, under the ST license in `data/STMicro/License.html`. That license is not an open-source grant to ship the file here, so the SVD is not vendored. Point `chip_config.svd` at a copy you have obtained. The loader is tested with `tests/data/tiny.svd`. `tests/data/chip_slice.svd` loads the overlay on the F405, F407, and F429 profiles and covers UART, SPI, I2C, RCC, DAC, SysTick, DWT, and a block the profile does not model. Both files are written for the tests and are not vendor files.

## Poll loops

`poll.enabled` defaults to true. When the same instruction reads the same unmodeled address `poll.threshold` times (default 8) and the following bytes are a short wait (`tst`/`and`/`cmp` plus `beq`/`bne`, or `lsls` plus `bpl`/`bmi`), the read that crosses the threshold returns the bit pattern that leaves the loop. A register the chip model already drives (RCC ready bits, a UART status bit, a GPIO pin level) is not rewritten.

The line is a single INFO record:

```text
spinning on DAC.CR bit 0, satisfied after 8 reads
```

The threshold and the decoded condition are a pure function of the instruction bytes and the value that was read. There is no random model and no delay, so a fuzzing run can replay it. `poll.enabled: false` turns it off.

## CPU, FPU, and time

`cpu:` is passed to the Unicorn backend (`ctl_set_cpu_model`) and selects the CPUID the NVIC reports. `cortex-m4`, `cortex-m4f`, `cortex-m7`, and `cortex-m33` enable the FPU model: CPACR, FPCCR, FPCAR, MVFR0/MVFR1, lazy stacking when FPCCR.LSPEN is set, and an extended exception frame when CONTROL.FPCA was set. EXC_RETURN bit 4 is clear for that frame. Without `cpu:`, the backend stays on its previous default and extended frames are still rejected.

`clock.cycles_per_instruction` (default 1) is how many guest cycles one retired instruction advances SysTick and DWT CYCCNT. `clock.virtual_us: true` uses `SYSCLK / 1_000_000 / instructions_per_us` instead. `instructions_per_us` defaults to 1, so one instruction is one microsecond at the clock the RCC model currently has. Raising it (four instructions per microsecond, for example) gives a timer ISR more instructions per period. A 1 ms SysTick reload programmed for 168 MHz then completes in `1000 * instructions_per_us` instructions.

While `virtual_us` is on, peripheral time does not advance inside an exception handler (`clock.hold_in_handler` overrides that). The hold stops Jig's own peripheral clock only. It does not change Unicorn's IT state or whether a PC write from exception entry sticks. A 57.6 kHz timer at one instruction per microsecond would otherwise wrap again before its ISR returned, and the thread would never run. Timer wraps that arrive while the update flag is already set do not raise a second edge; the pending line stays one bit, as on the NVIC.

`run.execution`:

- `block` (the fast path) retires a basic block in one hook: it counts every instruction in the block, advances the clocks by that many, and lets the CPU run the block. A block that returns from an exception, executes SVC or WFI, hits a halt address, or would cross `max_instructions` switches the rest of that run to the per-instruction hook. The switch is exact, so the instruction cap still lands on the configured count.
- `instruction` is the original per-instruction hook, including the stack-pointer alignment check on every instruction. Use it when you need an exception taken between two instructions of a straight-line block.

On this machine, a loop of 16 `nop`s plus a branch retired 100,000 instructions in about 2.06 s with `instruction` (about 49,000 instructions/s) and in about 0.21 s with `block` (about 490,000 instructions/s), roughly ten times. The block path still pays one Python call per instruction so a sensitive block can switch without restarting the engine; a hook that only counts blocks and never checks an instruction is faster still, and is not what `execution: block` does.

## What you still configure per board

The chip model is the silicon's answer to its own registers. It is not the parts soldered around it.

- Pin names and the level an input should read (`pins`). The electrical name is the board's; the register file is the chip's.
- SPI MISO data, I2C addresses that ACK, and ADC channel samples (`devices`). The handshake bits are generic. A SPI NOR command set, a panel, an EEPROM image, an SD card, and a thermistor curve are not.
- USB device enumeration beyond the OTG core-reset poll. The CDC stack behind it is a board (or a later device model), not part of bringing the clocks up.

`examples/stm32f4_clock.yaml` remains the hand-written register-block map for an image you are still bringing up one offset at a time. `chip:` is the path when the part is one of the profiles above.
