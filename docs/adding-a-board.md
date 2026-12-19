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
  - {name: font_flash, kind: spi_nor, peripheral: spi1, cs: PA4, jedec_id: 0xEF4017, size_kb: 8192}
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
- SPI (TXE set, BSY clear, RXNE after a write, MISO from `devices`, SPI NOR flash from `spi_nor` devices, an SD card from `spi_sd` devices), I2C (start sets SB, addresses not listed NACK), and ADC (SWSTART raises EOC, the sample defaults to mid-scale).
- The SRAM bit-band at `0x22000000` and the peripheral bit-band at `0x42000000`.
- SysTick and DWT `CYCCNT`.

`chip_config` can set `hse_hz`, `hsi_hz`, `flash_kb`, `sram_kb`, `ccm_kb`, `idcode`, `uid` (12 bytes, hex), and `svd`.

A `memory:` entry with the same name replaces the profile's region. A new name is added. That is how a board grows a window the profile does not have, without editing Jig.

## SPI NOR flash

A `spi_nor` entry in `devices:` attaches a W25Qxx-style NOR flash to any SPI peripheral of the chip. The part is selected by a GPIO pin you name in `cs`, so the SPI block does not need to know about it. Several parts can share a bus, each with its own pin.

```yaml
devices:
  - name: font_flash
    kind: spi_nor
    peripheral: spi1        # spi1, spi2 or spi3
    cs: PA4                 # or {port: A, pin: 4}
    jedec_id: 0xEF4017      # W25Q64. Default.
    size_kb: 8192           # or size_bytes. A multiple of 4096. Default 8192.
    image: fonts.bin        # optional. Without it the part is erased (0xFF).
```

| Key | Meaning |
| --- | --- |
| `cs` | Required. The GPIO pin that selects the part. |
| `jedec_id` | 24-bit ID returned by `0x9F`. The last byte is also the device ID for `0x90` and `0xAB`. |
| `device_id` | Override the device ID for `0x90` and `0xAB`. |
| `size_kb`, `size_bytes` | Capacity. One of them. |
| `image` | A file loaded as the starting contents. It can be smaller than the part. The rest reads `0xFF`. |
| `data` | The same thing as hex text, for small tests. Not with `image`. |
| `persist` | Opt-in. `true` writes every program and erase back to `image` at the touched range. It needs `image`. Off by default, and a snapshot restore does not undo what reached the file, so leave it off for fuzzing. |
| `address_bytes` | `3` (default) or `4`. |
| `busy_polls`, `busy_instructions` | How long WIP reads set after a program or erase (below). |

The part answers `0x9F`, `0x90`, `0xAB` (with the three dummy bytes) and `0xB9`, `0x05` and `0x35`, `0x06` and `0x04`, `0x03`, `0x0B`, `0x02`, `0x20`, `0xD8`, and `0xC7` / `0x60`. Other opcodes are ignored. A few points where it matches the silicon:

- Write enable, write disable, program, erase, and power-down take effect when chip select rises, not when the last byte is clocked.
- A program or erase without WEL set is ignored. WEL clears after a program or erase that ran.
- A page program only clears bits, so programming over data ANDs it. The address wraps inside its 256-byte page, and only the last 256 bytes of a longer transfer are kept.
- While WIP is set the part answers only the two status reads. WIP reads set for `busy_polls` status reads (default 1), or until `busy_instructions` instructions have retired (default 2000), whichever comes first. `busy_polls: 0` leaves it to the instruction count. Setting both to 0 makes program and erase instantaneous.

Two things the board must do the way the firmware would. Set the chip-select pin to an output before the first command. A pin that is not an output reads high, like a line with a pull-up, so the part stays deselected. And drive it low for the whole command. A deselected part leaves MISO at the SPI block's idle byte (`miso`, `0xFF` by default).

Contents are kept as a sparse overlay of 4 KiB pages over the base image, so a snapshot of a large part is small. The overlay is part of the machine snapshot.

Not modeled: 16-bit SPI frames and DMA to or from the SPI data register (only the low byte of `DR` reaches the part, and the DMA model does not copy data), quad and dual I/O, the status-register write (`0x01`), block-protect bits, and real program and erase durations. That last item is the reason for the short WIP window above. The flash model answers per byte, so a firmware that uses DMA for the font load will see the wrong data until DMA copies are modeled.

## SD card in SPI mode

A `spi_sd` entry in `devices:` attaches an SD, SDHC or v1 card to a SPI peripheral, selected by a GPIO pin you name in `cs`, the same way as `spi_nor`. The card speaks the SPI-mode protocol of the Physical Layer spec. Until it has seen CMD0 with chip select low it does not answer, and with chip select high the bus reads the idle byte (`0xFF`).

```yaml
devices:
  - name: sd
    kind: spi_sd
    peripheral: spi1
    cs: PA4
    card_type: sdhc         # sdhc (default), sdsc (v2, byte addressed), sdsc_v1 (no CMD8)
    image: disk.img         # optional raw disk image. Blocks past its end read as zeros.
    size_mb: 64             # or size_bytes. Default: the image size, or 64 MiB with no image.
    persist: false          # true writes accepted blocks back to image. Needs image.
```

| Key | Meaning |
| --- | --- |
| `cs` | Required. The GPIO pin that selects the card. |
| `card_type` | `sdhc` is block addressed once the host sets HCS in ACMD41 (CCS in the OCR). `sdsc` and `sdsc_v1` are byte addressed and need 512-byte aligned addresses. `sdsc_v1` answers CMD8 with illegal command. |
| `size_mb`, `size_bytes` | Capacity. It is rounded up to what the CSD can describe: a multiple of 512 KiB for `sdhc`, and for `sdsc` a power-of-two number of 4-block steps with C_SIZE up to 4096 (at most 1 GiB). |
| `image`, `data` | The starting contents, as a file or as hex text. |
| `persist` | Opt-in. `true` writes every accepted block into `image`, and extends the file to the card size. A snapshot restore does not undo what reached the file. |
| `crc` | `true` starts with CRC checking on. Default `false`, and CMD59 switches it at run time. |
| `read_only` | `true` answers every data block with the write-error token `0x0D`. |
| `acmd41_polls` | How many ACMD41 answers stay idle before the card is ready. Default 1. |
| `response_delay` | `0xFF` bytes between the command and its R1 (Ncr). Default 1. |
| `write_busy_bytes` | Bytes of busy (`0x00`) after a data block is accepted. Default 2. |

What the card does:

- Init: CMD0 (R1 idle), CMD8 (R7 echoes the voltage and check pattern), CMD55 + ACMD41 until R1 is 0, CMD58 (OCR with the power-up bit, and CCS for SDHC). Other commands answer illegal command while the card is idle, except CMD9, CMD10, CMD12, CMD13 and CMD59.
- CMD9 and CMD10 return the CSD (v2 for SDHC, v1 for SDSC) and the CID with a valid CRC7 and CRC16, R1, then the `0xFE` token and 16 bytes.
- CMD16 accepts 512 (SDHC ignores it). CMD17 reads one block (R1, `0xFE`, 512 bytes, CRC16). CMD18 streams blocks until CMD12 (a stuff byte, R1, busy). Past the end, CMD17 answers a parameter error and a CMD18 stream ends with the `0x08` data-error token.
- CMD24 and CMD25 take token `0xFE` or `0xFC`, 512 bytes and CRC16, answer `0x05` (accepted), `0x0B` (CRC error) or `0x0D` (write error) in the next byte, then hold the line low for `write_busy_bytes` reads. CMD25 ends with `0xFD`. A block is committed when it is accepted, and a half-received block is dropped on a deselect.
- CMD13 returns R2. ACMD13, ACMD23 and ACMD51 answer.
- Deselecting aborts a read, a command in flight and an unfinished write. A write that is still busy stays busy when the card is selected again.

CRC checking is off by default (CMD0 and CMD8 are not checked either, unlike a real card). With it on, a bad command CRC7 answers R1 with the CRC-error bit and the command does not run, and a bad data CRC16 answers `0x0B`.

As with `spi_nor`, set the chip-select pin to an output before the first command. Busy is counted in bytes the host reads, not in time.

Not modeled: erase commands (CMD32, CMD33, CMD38, which answer illegal command), partial block reads, CMD16 lengths other than 512, locking, speed classes and bus timing, the 16-bit SPI frame and DMA to or from `DR`. A native SDIO card (a board that uses the SDIO peripheral instead of SPI) is a separate task. 

## Graphic LCD (ST7567, ST7565, UC1701 class)

A `spi_lcd_st7567` entry in `devices:` attaches a 128x64 monochrome LCD controller. It covers the ST7567, ST7565 and UC1701 command sets, which are the same for what firmware uses (the MKS MINI12864, the FYSETC and BTT mini 12864 panels, the RepRapDiscount Full Graphic Smart Controller's ST7565 variants). The panel is written only; there is no MISO. It is wired with a chip-select pin, an A0/RS (DC) pin and an optional reset pin, on a SPI peripheral, or on bit-banged GPIO pins.

```yaml
devices:
  - name: lcd
    kind: spi_lcd_st7567
    peripheral: spi1        # hardware SPI. For bit-banging name the GPIO port of sck, such as gpioa.
    cs: PE11
    dc: PD10                # A0/RS: low is a command, high is display data
    reset: PD9              # optional, active low
    # sck: PA5              # bit-banged: sck and mosi together, mode 0, MSB first
    # mosi: PA7             #   (any ports. Marlin's U8glib software SPI and Arduino bit-bang loops work)
    width: 128              # 8 to 132
    height: 64              # a multiple of 8, at most 64
    variant: st7567         # st7567 (default), st7565 or uc1701. Labels only for now: the command set is shared.
    column_offset: 0        # first visible segment, 0 to 132 - width
    com0: top               # top (datasheet picture) or bottom (how DOGM128/MINI12864 glass is wired: 0xC8 is upright)
    dump_dir: shots         # optional: write a PNG for each refresh that changed the picture
    dump_max: 20            # at most this many dumps (default 20)
    live: lcd.live          # optional: the newest frame, as text, replaced after every changed refresh
    # live_log: lcd.log     #   or keep every changed frame, appended (use one of the two)
```

What the controller does:

- A0 low: the byte is a command. A0 high: the byte is display data. Chip select high ignores bytes and drops a half-received two-byte command. While the reset pin is low the part ignores the bus; its falling edge puts every register back to its power-up value and keeps the RAM, like the real part.
- Commands: display on and off (`0xAE`, `0xAF`), start line (`0x40` to `0x7F`), page address (`0xB0` to `0xB8`), column address high and low (`0x10` to `0x1F`, `0x00` to `0x0F`), ADC select (`0xA0`, `0xA1`), common output direction (`0xC0` to `0xCF`, bit 3), normal and reverse (`0xA6`, `0xA7`), all points on (`0xA4`, `0xA5`), bias (`0xA2`, `0xA3`), power control (`0x28` to `0x2F`), regulator ratio (`0x20` to `0x27`), electronic volume (`0x81` and a value), booster ratio (`0xF8` and a value), static indicator (`0xAC` and a value, `0xAD`), read-modify-write (`0xE0`, `0xEE`), reset (`0xE2`) and NOP (`0xE3`). Anything else is counted in `unknown_commands`.
- Page mode: display RAM is 9 pages of 132 columns, one byte per column, bit 0 on top. Pages 0 to 7 are the 64 lines and page 8 is the icon line, which is kept and not drawn. The column address increments after each data byte and sticks at column 131 (it does not wrap to the next page).

Looking at the screen (the object is `machine.device("lcd")`):

| Call | Returns |
| --- | --- |
| `lcd.page(n)` | The raw bytes of RAM page `n`. |
| `lcd.snapshot()` | The whole display RAM, 9 x 132 bytes. |
| `lcd.pixels()` | What the glass shows: 64 rows of 128 values, with ADC, SHL, start line, reverse, all-on and display-off applied. |
| `lcd.png(scale=4, on=, off=, border=2)`, `lcd.save_png(path)` | A PNG (truecolor, zlib only, no Pillow). |
| `lcd.text()` | A terminal preview, two pixel rows per text row with Unicode half blocks. |
| `lcd.live_frames` | How many changed pictures were seen. With `live` or `live_log` in the board file, each one is also written to that file. |

**Live view in a terminal.** Set `live: FILE` (only the newest frame, replaced atomically) or `live_log: FILE` (every changed frame, appended) in the `spi_lcd_st7567` entry. A frame is written when CS rises after the last page was written and the picture differs from the one before. Each frame is a header line `@@LCD frame N HH:MM:SS`, the half-block picture, and `@@END`. In another terminal (over SSH is fine) run:

```bash
python -m rehost.lcd_view lcd.live             # redraws in place (ANSI home and clear) as frames change; Ctrl-C stops
python -m rehost.lcd_view lcd.log --replay     # play every frame of a log in order, then keep following
python -m rehost.lcd_view lcd.live --once      # print the newest frame and exit
```

The viewer only needs the standard library. Nothing is shown until the first changed refresh.

| `lcd.frames`, `lcd.frames_dumped`, `lcd.dumped_files` | A frame is counted when CS rises after data reached the last page. With `dump_dir` set, each frame whose picture differs from the last dump is written as `frame_0001.png`, up to `dump_max`. |

Contrast (the electronic volume), bias, the booster and the regulator are kept and readable (`lcd.volume`, `lcd.bias`, ...) but do not change the picture. A backlight, an RGB backlight and the buttons are not part of the controller.

Not modeled: reading display data back, 4-wire timing and clock speed, the ST7567 serial interface with a 3-wire (9-bit) frame, and a bit-banged MOSI that changes in the same register write as SCK on one port (the old MOSI level is used).

## TMC2209 stepper drivers (UART)

A `uart_tmc2209` entry in `devices:` attaches a Trinamic TMC2209 to a USART, or to a GPIO pin that firmware bit-bangs. The model speaks the real single-wire datagram protocol and keeps a register file, so a driver stops reading as absent (`DRV_STATUS` all zero, which Marlin reports as "All LOW").

Which attachment a board needs is in its firmware's pin map. A `*_SERIAL_TX_PIN` and `*_SERIAL_RX_PIN` that name GPIO pins mean software serial, and equal pins mean one shared wire. A `*_HARDWARE_SERIAL` means a USART. Use one entry per driver.

```yaml
devices:
  # Hardware USART. Two wires, so the firmware does not see its own bytes.
  - name: x_driver
    kind: uart_tmc2209
    peripheral: usart3
    address: 0              # node address 0..3, set by MS1 and MS2 on the board
    reply_delay: 64         # instructions between the last request byte and the reply. Default 64.
    single_wire: false      # true: the firmware also reads back every byte it sent

  # Software serial, one pin shared for TX and RX (Marlin on the MKS Monster8: X on PE6, 19200 baud).
  - name: x_driver
    kind: uart_tmc2209
    peripheral: gpioe       # the GPIO port that holds tx
    tx: PE6
    rx: PE6                 # optional, default is tx. May be on another port.
    baud: 19200
    address: 0
```

| Key | Meaning |
| --- | --- |
| `address` | Node address `0` to `3`. A datagram for another address is ignored. Default `0`. |
| `peripheral` | A USART name, or for a GPIO attachment the port that holds `tx`. |
| `tx`, `rx`, `baud` | GPIO attachment. `tx` is the pin the firmware drives. `rx` is the pin it reads and defaults to `tx`. `baud` is required with `tx`. |
| `cpu_hz` | GPIO attachment. The clock that bit times are counted against. Default: the RCC model's SYSCLK. |
| `reply_delay`, `single_wire` | USART attachment only (above). |

What the model does, from the TMC2209 datasheet's UART chapter:

- A read request is `05 node reg crc`. A write is `05 node reg|0x80 d31..d24 .. d7..d0 crc`. A read reply is `05 FF reg data(4, MSB first) crc`. The CRC is CRC-8, polynomial `0x07`, with each byte's bits taken least significant first. Only the low nibble of the sync byte is checked.
- A datagram with a bad CRC or for another node address is ignored. IFCNT counts each valid write and wraps at 256. A read leaves it alone.
- Reset values follow the datasheet: `GCONF` `0x00000001`, `GSTAT` `0x00000001` (the reset flag, clear it by writing 1), `CHOPCONF` `0x10000053`, `PWMCONF` `0xC10D0024`, `TPOWERDOWN` 20, `TSTEP` `0xFFFFF`. Where the datasheet says "OTP" the model uses an unprogrammed part (zero). `IOIN` has `VERSION` `0x21` in bits 31:24, `MS1` and `MS2` from the node address, and `PDN_UART` high. `DRV_STATUS` reports standstill and StealthChop (while `GCONF.en_spreadcycle` is 0), so it is neither all low nor all high. Write-only registers (`IHOLD_IRUN`, `TPWMTHRS`, `COOLCONF`, ...) keep what is written and read back 0.
- The reply starts `SLAVECONF.SENDDELAY` units after the request: 8 bit times by default, 24 for `SENDDELAY` 2 or 3, and so on up to 120. On a GPIO attachment this is real bit time at `baud`. On a USART it is `reply_delay` instructions times the same factor.

On a GPIO attachment the link watches the `tx` pin through the GPIO port, decodes 8N1 frames from the edge times in virtual cycles (sampling in the middle of each bit), and drives the reply onto the `rx` pin's input level, so firmware that reads `IDR` sees it. When `rx` is the same pin as `tx` the firmware has to switch the pin to an input to listen, as software serial does. While the pin is an output the firmware reads back its own bits, which is the echo of a shared wire. A pin that is neither driven by the firmware nor by the device idles high.

Not modeled: stepping (TSTEP stays at its idle value, `MSCNT` and the current read-backs stay 0), StallGuard results, OTP programming, and the analog fault flags. 16-bit or parity frames, and more than one driver on one GPIO wire, are not modeled either. Software serial that waits for an EXTI edge before it starts sampling needs the board to raise that edge when the device starts its reply. The GPIO attachment only changes the input level.

## I2C EEPROM (24Cxx)

A 24Cxx-style I2C EEPROM on an STM32 I2C peripheral:

```yaml
chip: stm32f407
devices:
  - name: eeprom
    kind: i2c_eeprom
    peripheral: i2c1
    address: 0x50          # 7-bit device address (default 0x50)
    size_bytes: 4096       # or size_kb; power of two (default 4096)
    address_bytes: 2       # word-address width; default 1 up to 2 KiB, 2 above
    page_size: 32          # optional; default follows the part size (8 to 128)
    image: eeprom.bin      # optional initial contents (erased 0xFF otherwise), or data: <hex>
    persist: false         # optional; write changes back to image
    write_cycle_polls: 0   # optional; address attempts the part NACKs after a write (acknowledge polling)
    write_cycle_instructions: 0   # optional; retired instructions the part stays busy after a write
```

Model: `rehost.devices.i2c_eeprom.I2cEeprom`, attached to the generic `stm32_i2c` peripheral. Supported: byte and page writes (committed at the STOP, wrapping inside the page when the master sends more than a page), random reads (dummy write of the word address, repeated START, read), current-address and sequential reads with auto-increment and wrap at the end of the array, a NACK for a device address that does not match, and the write-cycle busy state (the part NACKs its own address until the cycle ends). For the one-byte parts larger than 256 bytes (24C04, 24C08, 24C16) the top bits of the word address come from the low bits of the device address.

Limits: the bus has no bit timing. A byte written to DR is delivered at once and a byte the slave sends is waiting in DR as soon as the read address is acknowledged. The STM32 status flags TXE, BTF and RXNE are reported for that. The write cycle lasts a number of polls or instructions, not a real tWR in microseconds. Only master mode is modeled, and only one slave per address.

## RS485 and Modbus RTU

A `uart_rs485` entry in `devices:` puts a DE/RE transceiver on a USART of the chip, and `stm32l152` (or the `stm32l1` alias) is the Cortex-M3 L1 profile: 512 KiB flash, 80 KiB SRAM, RCC at `0x40023800` with `CSR` at `+0x34`, USART1 at `0x40013800`, and F4-style GPIO.

`stm32f103` (or `stm32f103c8`, `gd32f103`) is the Cortex-M3 profile for F1-class boards:

```yaml
chip: stm32f103
devices:
  - {name: rs485, kind: uart_rs485, peripheral: usart3, de: PA14, re: tied, baud: 9600, format: 8E1}
```

TX is paced by the baud rate (TXE and TC are real), a byte reaches the bus only while DE is asserted, and the receiver is gated by RE. `rehost.modbus_master.ModbusMaster` then sends function codes 01, 02, 03, 04, 05, 06, 0F and 10 on that bus in virtual time, and `PtyBridge` exposes the bus to `mbpoll` or pymodbus. See [rs485-modbus.md](rs485-modbus.md).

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
- `run.block_rejoin: true` (default off) steps only the block that needs it and goes back to block execution at the next one, instead of pinning the rest of the run to the per-instruction hook. Marlin-class firmware returns through `bx lr` and `pop {pc}` all the time, so without it the first return ends the fast path. The cost: in a fast block, a store, a timer read or a DWT `CYCCNT` read sees the time of the block's start, so firmware that times a bit-banged signal from straight-line code is less exact. Interrupts are still taken only between blocks.
- `instruction` is the original per-instruction hook, including the stack-pointer alignment check on every instruction. Use it when you need an exception taken between two instructions of a straight-line block.

On this machine, a loop of 16 `nop`s plus a branch retired 100,000 instructions in about 2.06 s with `instruction` (about 49,000 instructions/s) and in about 0.21 s with `block` (about 490,000 instructions/s), roughly ten times. The per-instruction hook stays installed so a sensitive block can be stepped without rebuilding translations, but on x86_64 the fast path returns from a native gate and does not enter Python. `block_rejoin` turns that gate on only for the block that needs it.

## What you still configure per board

The chip model is the silicon's answer to its own registers. It is not the parts soldered around it.

- Pin names and the level an input should read (`pins`). The electrical name is the board's; the register file is the chip's.
- SPI MISO data, I2C addresses that ACK, and ADC channel samples (`devices`). The handshake bits are generic. A SPI NOR command set, a panel, an EEPROM image, an SD card, and a thermistor curve are not.
- USB device enumeration beyond the OTG core-reset poll. The CDC stack behind it is a board (or a later device model), not part of bringing the clocks up.

`examples/stm32f4_clock.yaml` remains the hand-written register-block map for an image you are still bringing up one offset at a time. `chip:` is the path when the part is one of the profiles above.
