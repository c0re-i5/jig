# RS485 and Modbus RTU

Industrial controllers talk Modbus RTU over RS485 far more often than they talk anything else. This page covers the three generic pieces that let a rehosted image do that, and how to point them at a board you own:

1. an **STM32F1 chip profile** (`stm32f103`, also `stm32f103c8` and `gd32f103`), because many low-cost PLC and I/O boards use an F103-class part;
2. a **`uart_rs485` device**: the DE/RE transceiver between a USART and the bus, with direction gating and baud-paced transmit;
3. a **Modbus RTU master** (`rehost.modbus_master`) that sits on that bus in virtual time, and a PTY bridge so `mbpoll` or pymodbus can be the master.

Nothing here is specific to one board. `tests/fw/stm32f103_modbus/slave.c` is a small slave written for Jig and built by the tests; it is not a vendor image, and no vendor firmware is in the tree.

## The chip: `stm32f103`

```yaml
chip: stm32f103        # 256 KiB flash, 48 KiB SRAM, DBGMCU id 0x414 (high density)
# stm32f103c8          # 64 KiB / 20 KiB, id 0x410 (the "blue pill" part)
# gd32f103             # the F103 windows; set chip_config.idcode if the firmware checks it
```

The profile is Cortex-M3 (`cpu: cortex-m3` is implied). It keeps the F4 behaviors where the F1 register layout is the same (USART, timers, SPI, I2C, EXTI, IWDG, WWDG, CRC), and adds F1 plugins where it is not:

- **`stm32f1_rcc`**: HSI is 8 MHz, `CR` ready bits follow the enables, `CFGR.SWS` follows `SW`, and the clock tree is the F1 one (`PLLSRC`, `PLLXTPRE`, `PLLMUL` x2..x16, `HPRE`, `PPRE1`, `PPRE2`). `rcc.cpu_hz()` drives SysTick, the timers, and the RS485 character time.
- **`stm32f1_gpio`**: `CRL`/`CRH` (four bits per pin), `IDR` 0x08, `ODR` 0x0C, `BSRR` 0x10, `BRR` 0x14. A pin is an output when its MODE bits are not 00. `watch()` and `set_input_level()` work as on the F4 port, so devices that need a pin (a DE line, a chip select) attach the same way. GPIOA to GPIOG exist.
- **`stm32f1_adc`**: ADC1 (`0x40012400`), ADC2 (`0x40012800`) and ADC3 (`0x40013C00`). `RSTCAL` and `CAL` clear themselves. `SWSTART` / `JSWSTART` (and a second write of `ADON` while it is already 1) run the programmed sequence. Reading `DR` clears `EOC`. Channel samples come from an `adc` device (`peripheral: adc1`, `channel`, `value`) and otherwise sit at mid-scale. ADC1 and ADC2 share IRQ 18; ADC3 is IRQ 47. `EOCIE` / `JEOCIE` pend that line.

USART1 to USART3, UART4 and UART5 reuse the generic `uart` plugin (the F1 USART has the same SR/DR/BRR/CR1 offsets as the F4). DMA1 (`stm32f1_dma`, seven channels, IRQs 11–17) copies between `CPAR` and `CMAR` when a channel is enabled, including into `USART1->DR` and out of `ADC1->DR`. High-density `stm32f103` and `gd32f103` also map DMA2 (five channels, IRQs 56–60); `stm32f103c8` does not. The ADC `DMA` bit is stored but does not request a transfer. CAN, USB, SDIO, FSMC, RTC, BKP, PWR, AFIO, and the flash interface are sticky register windows. AFIO remap effects, ADC external trigger events, and the F1 flash interface are not modeled.

## The transceiver: `kind: uart_rs485`

```yaml
devices:
  - name: rs485
    kind: uart_rs485
    peripheral: usart3     # the USART wired to the transceiver
    de: PA14               # driver enable GPIO
    re: tied               # /RE tied to DE; or a pin such as PA13, or leave it out
    baud: 9600             # the bus rate (what the master speaks). Default 9600.
    format: 8E1            # bus framing: 8N1, 8E1, 8O1, 8N2, ... Default 8N1.
    # follow_usart: true   # take the baud and frame length from the firmware's USART registers (default)
    # de_active_high: true
    # re_active_low: true
    # pclk: pclk1          # pclk2 for USART1; picks the clock BRR divides
    # min_silence_us: 1750 # Modbus fixes >= 1.75 ms of silence above 19200 baud; 0 turns the floor off
```

What it does that a bare UART stub does not:

- **Transmit is paced by the baud rate.** A byte written to DR goes to the shifter at once (TXE stays set), the next byte waits in DR (TXE low), and TC is set only when the last bit has been shifted out. With `follow_usart` the baud is `pclk / BRR` and the character length comes from `CR1.M` and `CR2.STOP`, so a firmware that sets 8E1 gets 11-bit characters. `UE` and `TE` have to be set for a byte to leave the pin.
- **DE gates the bus.** A byte only reaches the bus while DE is asserted at the start of the character and still asserted at its end. Firmware that drops DE before TC (the classic RS485 bug) loses its last byte here, as it does on hardware; it is counted in `stats.tx_truncated`. A byte written with DE low is lost and counted in `stats.tx_blocked`.
- **RE gates the receiver.** With `re: tied` the receiver is off while DE is high, so there is no echo. With a separate `re` pin the receiver follows it (active low by default). With no `re`, the receiver is always on and the firmware hears its own bytes, as when /RE is grounded. `UE` and `RE` also have to be set to receive.
- **Baud mismatch is noise.** If the USART's rate differs from the bus by more than 3 %, bytes are dropped and counted as framing errors, in both directions.

The transceiver needs a USART with `cr1_offset` (the chip profiles all have it). Only one transceiver per USART. It hooks the UART plugin through `uart.rs485`; its bus is `uart.rs485.bus`.

Not modeled: parity and noise errors, termination and biasing, propagation delay, driver turn-on time.

### The bus

`rehost.devices.rs485.Rs485Bus` is the shared pair, counted in virtual CPU cycles (`bus.char_cycles`, `bus.silence_cycles()`). Characters from different sources that overlap in time destroy each other (`bus.collisions`). `bus.frames` is a log of what went by, cut wherever the line was quiet for 3.5 characters, with the source, start, end and bytes of each frame. Nodes (a master, a PTY bridge, another emulated device) attach with `bus.attach(node)`.

## The master: `rehost.modbus_master`

```python
from rehost import modbus_master as mm

bus = machine.peripheral("usart3").rs485.bus
master = mm.ModbusMaster(bus, start_delay=0.002, timeout=0.05, stop_machine=machine)
reads = master.read_holding_registers(1, 0, 4)       # unit, address, count
master.write_single_coil(1, 5, True)
master.write_multiple_registers(1, 20, [1, 2, 3])
machine.run()                                        # stops when everything queued is answered
print(reads.values, "\n".join(master.log))
```

Function codes: 01 read coils, 02 read discrete inputs, 03 read holding registers, 04 read input registers, 05 write single coil, 06 write single register, 0F write multiple coils, 10 write multiple registers. `master.submit(frame)` queues any complete RTU frame. Each call returns a `Transaction` with `ok`, `values` (bits as `bool`, registers as `int`), `exception_code` and `exception` (for example `illegal data address`), `error` (`timeout`, a bad CRC, a wrong unit, a short reply), the raw `request` and `reply_raw`, and the `sent_at`/`done_at` virtual times. Unit 0 is a broadcast: no reply is expected and the master waits `broadcast_wait` seconds.

Timing is virtual. A request goes out when the bus has been quiet for 3.5 characters (or 1.75 ms above 19200 baud, unless `min_silence_us: 0`). A reply is complete when the line has been quiet that long again. Nothing sleeps. `master.log` has one line per request and reply with the virtual time in milliseconds, and the same lines go to the `rehost.modbus` logger.

CRC-16, frame parsing and the exception builder stay in `rehost.modbus`; the builders in `modbus_master` (`read_coils`, `write_multiple_registers`, ... , `with_crc`) cover the rest of the function codes. Builder arguments are range-checked.

### A real tool as the master

`PtyBridge` puts the bus on a pseudo-terminal:

```bash
python -m rehost.modbus_master -c board.yaml -f your_dump.bin --pty-link /tmp/jig-rs485
# in another terminal:
mbpoll -m rtu -b 9600 -P none -a 1 -t 4 -r 1 -c 4 /tmp/jig-rs485
```

or with pymodbus, `ModbusSerialClient(port="/tmp/jig-rs485", baudrate=9600, parity="N")` (this was checked with pymodbus 3.16: reads, a write, a read back and an exception reply all worked against the test slave). Set the tool to no parity: Linux pseudo-terminals do not carry parity, so pyserial refuses `parity="E"` on the PTY. The tool's baud and parity settings are otherwise ignored, because the bus has its own rate and framing (`baud` and `format` of the device). Bytes the tool writes become one frame on the bus and the firmware's reply comes back as one frame. Virtual time runs as fast as the emulator does, so a tool timeout of a second or two of wall clock can expire on a slow image; raise it.

Without a PTY, the same command runs a scripted master: `--read-holding 1:0:4`, `--read-coils`, `--write-register 1:10:7`, `--write-coil 1:3:1` (`--start-delay-ms` lets the firmware boot first, default 10 virtual ms; `--reply-timeout-ms`, default 100). It prints the log and exits 0 when every request got a normal reply.

## Pointing it at your own board (FX3U-style PLC clones)

Low-cost "FX3U-24MR/24MT" boards are generic controllers that copy the Mitsubishi model name; they are not Mitsubishi hardware. What the public record says about one such family (an STM32F103VCT6 board with 14 inputs, relay outputs, RS485 and RS232) is summarized here so you know what to confirm on your own unit. None of it is a substitute for reading your own dump and board.

- The MCU on at least one sold variant is an **STM32F103VCT6** (256 KiB flash, 48 KiB SRAM, LQFP100), reported by a user who ported OpenPLC to it. That is the `stm32f103` profile. Other variants may use a GD32F103 or another F103/F1-class part; read the markings and the dump's reset vector to know.
- The RS485 port is a UART plus a **direction GPIO**. The same report names the Modbus slave on a UART it calls `Serial3` with **PA14** as the RS485 TX/direction pin, and the programming/RS232 port on `Serial2`. Whether `Serial3` is USART3 on its default pins or remapped, and whether /RE is tied to DE, is not established here. Take both from your dump (the USART base address the firmware writes, the GPIO `CRL/CRH` and `BSRR` writes around a transmit) and from the board.
- Vendor documentation for one clone lists RS485 Modbus RTU/ASCII at 38400 baud, 8E1 by default, configurable between 1200 and 38400. Treat that as a hint for `baud:` and `format:`, not a fact about your unit.

A starting point is `examples/stm32f103_rs485_modbus.yaml`. Dump your own board's flash with your own tools, then:

```bash
jig-emu run -c examples/stm32f103_rs485_modbus.yaml -f dump.bin    # does it boot and reach its main loop?
python -m rehost.modbus_master -c board.yaml -f dump.bin --read-holding 1:0:4
```

A real dump will touch peripherals the profile only stores (DMA, AFIO, the flash interface). `jig-emu run -v` and the poll log name what it is waiting on; model the missing behavior generically (a `memory:` window with `follow` rules, or a chip-family plugin) rather than patching the image.

`examples/fx3u_24mr_fuzz.yaml` is the eval harness for that shape: the same chip and transceiver placeholders, block execution with rejoin, and `run.irq_policy` plus `run.devstate` turned on. The flash image is not in this repository. The short before/after commands are in [fx3u-policy-delta.md](fx3u-policy-delta.md).

## Tests

`tests/test_rs485_modbus.py` covers the CRC against the Modbus guide's worked examples, every request builder, reply decoding, the character time and 3.5-character silence, bus collisions and frame logging, master timeouts and exceptions, the F103 clock tree and GPIO, the transceiver's DE/RE/baud/TC behavior, snapshots, and an end-to-end run where `tests/fw/stm32f103_modbus/slave.c` (built with `arm-none-eabi-gcc`, skipped without it) answers every function code, exceptions, a broadcast, a wrong unit and a corrupt frame through the RS485 model, and a PTY round trip.
