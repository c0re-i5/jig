# Known gaps and their regression tests

While a Marlin 2.0.9.1 image for a Monster8 V2 (STM32F407) was booted in Jig, every behavior the chip needed had to be written as a hand-made board stub outside this repository. The stubs were catalogued as gaps, each one classed as generic (every STM32F4, or every Cortex-M), board (what is wired to one board), or Jig core (the engine). The vendor image is not in this repository and is not needed here.

Most generic gaps have since closed in the chip profile (see [adding-a-board.md](adding-a-board.md)). `tests/test_monster8_gaps.py` has one test per gap. It is the list of what the profile owns today and what it does not.

- A test that **passes** guards behavior that exists. If it breaks, a board stub is needed again.
- A test marked **`xfail(strict=True)`** describes what a real part does and the model does not do yet. The suite stays green. When the model lands the test passes, strict mode turns that into a failure, and the fix removes the marker. The `devices:` keys used in those tests are the proposed shape. The model that lands may rename them and should update the test with it.

`tests/fw/stm32f407_gaps/gaps.c` is the firmware for the external-part tests. pytest compiles it with `arm-none-eabi-gcc` once per case, so these tests skip without the toolchain. Every wait in it is bounded. A missing part shows up as a wrong answer instead of a hang. The `without_a_device_model` test runs the same firmware with no device and pins what the bus does today (an idle line).

## Gap to test

| Gap | What a real part does | Status | Test |
| --- | --- | --- | --- |
| 1. RCC ready bits | HSI, HSE, PLL, PLLI2S, LSI and LSE ready bits follow their enables. `SWS` follows `SW`. | passes | `test_gap01_rcc_ready_bits_follow_their_enable_bits` |
| 2. Clock tree | HSE 8 MHz to 168 MHz, 42 MHz and 84 MHz buses, timer clocks. | passes | `test_gap02_clock_tree_gives_168_mhz_with_42_and_84_mhz_buses` |
| 3. FLASH interface | `ACR` reads back. The key pair unlocks. `BSY` stays clear. | passes | `test_gap03_flash_interface_reads_back_latency_and_unlocks_with_the_key_pair` |
| 4. PWR | `VOSRDY` follows `VOS`. `DBP` reads back. | passes | `test_gap04_pwr_vosrdy_follows_vos` |
| 5. SYSCFG, EXTI | `CMPCR.READY`, `EXTICR`, mask, edge and pending bits. | passes | `test_gap05_syscfg_compensation_cell_and_exti_registers` |
| 6. DBGMCU | `IDCODE` is `0x10076413` and read-only. | passes | `test_gap06_dbgmcu_idcode_is_the_f407_part` |
| 7. Flash size, UID | Seeded in system memory. | passes | `test_gap07_system_memory_has_flash_size_and_a_uid` |
| 8. GPIO | `BSRR` updates `ODR`. Inputs read pulls and board levels. | passes | `test_gap08_gpio_bsrr_updates_odr_and_inputs_read_pull_and_board_levels` |
| 9. Timers | TIM counts, wraps, sets `UIF`. | passes | `test_gap09_tim_counter_runs_wraps_and_sets_uif` |
| 9. Timers, block mode | A timer enabled in the middle of a straight-line block counts the same as in instruction mode. | passes | `test_gap09_tim_enabled_mid_block_counts_the_same_in_block_and_instruction_mode` and the offset, SysTick and no-double-count tests next to it |
| 10. USART | `TXE` and `TC` set, TX captured, `RXNE` with a queued byte. | passes | `test_gap10_usart_reports_txe_tc_and_captures_tx_and_rxne` |
| 11. Virtual clock | One instruction is one microsecond at 168 MHz, so a 1 ms period is reachable. | passes | `test_gap11_virtual_clock_makes_168_mhz_time_pass_at_one_us_per_instruction` |
| 12. DWT | `CYCCNT` advances, so `delayMicroseconds` ends. | passes | `test_gap12_dwt_cyccnt_advances_so_delay_microseconds_finishes` |
| 13. Peripheral bit-band | The `0x42000000` alias writes one bit of a peripheral register. | passes | `test_gap13_peripheral_bitband_alias_sets_one_bit_in_rcc_csr` |
| 14. USB OTG reset | `CSRST` clears itself, `AHBIDL` reads set, on FS and HS. | passes | `test_gap14_otg_core_reset_self_clears_and_ahb_goes_idle` |
| 15. IWDG, WWDG, RTC, CRC, DMA | The init handshakes finish. | passes | `test_gap15_watchdog_rtc_crc_and_dma_handshakes_finish` |
| 16. ADC | `SWSTART` raises `EOC`. `DR` returns the board's sample. | passes | `test_gap16_adc_swstart_raises_eoc_and_dr_returns_the_board_sample` |
| 17. SPI NOR (W25Qxx) | JEDEC ID `0x9F`, status `0x05`, `READ 0x03`. | passes (model: `rehost.devices.spi_nor`, `tests/test_spi_nor.py`) | `test_gap17_w25qxx_answers_jedec_id_status_and_read` |
| 17. SPI LCD panel (MINI12864, ST7567 class) | Keeps the pixels the firmware draws. | passes (model: `rehost.devices.st7567`, `tests/test_st7567.py`) | `test_gap17_spi_lcd_keeps_the_pixels_firmware_draws` |
| 17. TMC2209 over UART (USART) | Replies to a register read datagram with a valid CRC, keeps a write, counts it in IFCNT. | passes (model: `rehost.devices.tmc2209`, `tests/test_tmc2209.py`) | `test_gap17_tmc2209_replies_to_a_uart_register_read_and_keeps_a_write` |
| 17. TMC2209 over a bit-banged GPIO pin | The same datagrams on one pin the firmware drives and releases, timed by virtual time (Arduino SoftwareSerial). | passes (`rehost.devices.softserial`) | `test_gap17_tmc2209_on_a_bit_banged_gpio_pin_like_arduino_softwareserial` |
| 18. I2C EEPROM | Keeps the bytes written to it and returns them on a random read. | passes (model: `rehost.devices.i2c_eeprom`, `tests/test_i2c_eeprom.py`) | `test_gap18_i2c_eeprom_keeps_bytes_it_was_given` |
| 19. SD card | In SPI mode: CMD0, CMD8, ACMD41, CMD17 of block 0. | passes (model: `rehost.devices.sd_spi`, `tests/test_sd_spi.py`) | `test_gap19_sd_card_in_spi_mode_initializes_and_reads_block_zero` |
| 19. SDIO | A board gap. The window exists as a sticky register file and no card is behind it. | passes (pins today) | `test_gap19_sdio_window_exists_but_has_no_card_behind_it` |
| 20. CPU model | `cpu:` in the board file selects the M4F core and FPU. | passes | `test_gap20_cpu_from_the_board_file_selects_the_m4f_core_and_fpu` |
| 20. CPU model default | A chip profile without `cpu:` picks the part's core. | passes | `test_gap20_chip_profile_defaults_to_the_part_s_core_when_the_board_names_none` |
| 21. FPU lazy stacking | An FPU ISR does not corrupt the interrupted code's registers. | passes | `test_gap21_fpu_isr_does_not_corrupt_caller_s_registers` |
| 22. Block execution | Counts every instruction and stops on the cap. | passes | `test_gap22_block_execution_counts_every_instruction_and_stops_on_the_cap` |
| 23. Poll loops | A wait on an unmodeled ready bit is satisfied and named. | passes | `test_gap23_poll_loop_on_an_unmodeled_ready_bit_is_satisfied_and_named` |
| 24. Label heuristics | Tooling for readable traces of one image. Not a Jig behavior. | no test | |

The **board** items (pin names, thermistor values, which chip sits behind SPI1, the USB CDC device) belong to a board file and are not tested here. SDIO is the one board item that gets a test, only to record that the window is a sticky register file today.

## Planned fix order

Each fix is a generic device model that a board file attaches with `devices:`, so a board's own config keeps shrinking to pins and parts.

1. **W25Qxx SPI NOR. Done.** It appears on many boards, and without it a UI that loads fonts from external flash reads `0xFF` and stops (the "font not initialized" error). It is a `spi_nor` entry in `devices:` with a chip-select GPIO pin, see [adding-a-board.md](adding-a-board.md#spi-nor-flash). Still open on it: DMA to and from the SPI data register is not modeled, so a firmware that loads fonts by DMA gets the wrong bytes.
2. **TMC2209 over UART. Done.** Stepper drivers answer a register read, so the axes stop reading as absent. A `uart_tmc2209` entry in `devices:` attaches one driver to a USART or to a bit-banged GPIO pin, see [adding-a-board.md](adding-a-board.md#tmc2209-stepper-drivers-uart). Marlin on boards such as the MKS Monster8 reaches each driver through Arduino SoftwareSerial with TX and RX on one pin (`X_SERIAL_TX_PIN` equal to `X_SERIAL_RX_PIN` in the board's pins file), so the GPIO attachment is the one those boards need. Still open on it: stepping (TSTEP, MSCNT, StallGuard) is not modeled, and a firmware that waits for an EXTI edge to start receiving needs the board to supply that edge.
3. **I2C EEPROM. Done.** A `i2c_eeprom` entry in `devices:` attaches a 24Cxx part to an I2C peripheral, and the `stm32_i2c` model now has a data phase (`TXE`, `BTF`, `RXNE`). See [adding-a-board.md](adding-a-board.md#i2c-eeprom-24cxx). Still open on it: no bit timing, and the write cycle is counted in polls or instructions.
4. **SD card over SPI. Done.** A `spi_sd` entry in `devices:` attaches an SD, SDHC or v1 card to a SPI peripheral with a chip-select GPIO pin: CMD0, CMD8, ACMD41, CMD58, CMD9, CMD10, CMD16, CMD17, CMD18, CMD12, CMD13, CMD24, CMD25, CMD59, optional CRC checking, a raw disk image and an opt-in persist file. See [adding-a-board.md](adding-a-board.md#sd-card-in-spi-mode). Still open on it: erase commands, DMA to and from the SPI data register, and a native SDIO card, which is a separate board-level task.
5. **SPI LCD panel (MINI12864). Done.** A `spi_lcd_st7567` entry in `devices:` attaches an ST7567, ST7565 or UC1701 style 128x64 LCD with a chip-select pin, an A0/RS pin and an optional reset pin, on hardware SPI or on bit-banged GPIO pins. It keeps display RAM in page mode, applies ADC, SHL, start line and reverse, and shows the screen as pixels, a PNG or a terminal preview, with optional capped frame dumps. See [adding-a-board.md](adding-a-board.md#graphic-lcd-st7567-st7565-uc1701-class). Still open on it: reading data back and 3-wire frames.

Two engine items that sat next to that list are done. A chip profile with no `cpu:` now takes the part's core (`cortex-m4f` for every F4 part; a board's `cpu:` still wins), so the FPU and CPUID follow the chip (gap 20). A block-mode run now counts a timer or SysTick that a store inside the block turns on for the rest of that block, the way instruction mode does (gap 9). Still open on gap 9: a clock a store turns *off* in the middle of a block has already been credited for the whole block, so it can run up to one block too long.
