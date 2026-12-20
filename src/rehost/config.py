# SPDX-License-Identifier: MIT
"""Load a machine description from YAML or TOML.

The file names regions, plugin classes, and run limits. It does not name a
firmware image: the caller passes that path, or selects a built-in synthetic
fixture.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from rehost.errors import ConfigError
from rehost.memory import PERM_WRITE, Region, parse_perms

_ADDRESS_SPACE = 0x1_0000_0000
_MAX_FUZZ_BUFFER = 16 * 1024 * 1024

_TOP_KEYS = {
    "name",
    "arch",
    "endian",
    "description",
    "memory",
    "boot",
    "run",
    "unmapped",
    "fuzz",
    "load",
    "chip",
    "chip_config",
    "cpu",
    "clock",
    "poll",
    "pins",
    "devices",
}
_REGION_KEYS = {
    "name",
    "base",
    "size",
    "perms",
    "peripheral",
    "config",
    "mmio",
    "read_default",
    "save",
}
_BOOT_KEYS = {"mode", "vector_base", "sp", "entry"}
_RUN_KEYS = {
    "timeout_ms",
    "max_instructions",
    "halt_on_bkpt",
    "halt_on_reset",
    "max_resets",
    "halt_addresses",
    "trace_limit",
    "mmio_trace",
    "collect_coverage",
    "svc_nop",
    "block_rejoin",
    "execution",
    "regmodel",
    "regmodel_online",
    "irq_policy",
    "dma_policy",
    "devstate",
}
_CLOCK_KEYS = {
    "cycles_per_instruction",
    "virtual_us",
    "cpu_hz",
    "instructions_per_us",
    "hold_in_handler",
}
_POLL_KEYS = {"enabled", "threshold"}
_CHIP_CONFIG_KEYS = {
    "hse_hz",
    "hsi_hz",
    "svd",
    "flash_kb",
    "sram_kb",
    "ccm_kb",
    "uid",
    "idcode",
    "flash_alias",
}
_PIN_KEYS = {"name", "port", "pin", "level"}
_I2C_EEPROM_KEYS = {
    "name",
    "kind",
    "peripheral",
    "address",
    "size_bytes",
    "size_kb",
    "page_size",
    "address_bytes",
    "image",
    "data",
    "persist",
    "write_cycle_polls",
    "write_cycle_instructions",
}
_DEVICE_KEYS = {"name", "kind", "peripheral", "miso", "address", "channel", "value"}
_SPI_DEVICE_KEYS = _DEVICE_KEYS | {"responder"}
_SPI_RESPONDER_KEYS = {
    "read_mask",
    "write_mask",
    "addr_mask",
    "frame",
    "echo",
    "regs",
    "forward",
    "map",
    "fallback",
}
_USB_CDC_KEYS = {"name", "kind", "peripheral", "connect_after_us"}
_SPI_NOR_KEYS = {
    "name",
    "kind",
    "peripheral",
    "cs",
    "jedec_id",
    "device_id",
    "size_kb",
    "size_bytes",
    "image",
    "data",
    "persist",
    "address_bytes",
    "busy_polls",
    "busy_instructions",
}
_SPI_LCD_KEYS = {
    "name",
    "kind",
    "peripheral",
    "cs",
    "dc",
    "reset",
    "sck",
    "mosi",
    "width",
    "height",
    "variant",
    "column_offset",
    "com0",
    "dump_dir",
    "dump_max",
    "live",
    "live_log",
}
_SPI_SD_KEYS = {
    "name",
    "kind",
    "peripheral",
    "cs",
    "card_type",
    "size_mb",
    "size_bytes",
    "image",
    "data",
    "persist",
    "crc",
    "read_only",
    "acmd41_polls",
    "response_delay",
    "write_busy_bytes",
}
_UART_TMC2209_KEYS = {
    "name",
    "kind",
    "peripheral",
    "address",
    "single_wire",
    "reply_delay",
    "tx",
    "rx",
    "baud",
    "cpu_hz",
}
_UART_RS485_KEYS = {
    "name",
    "kind",
    "peripheral",
    "de",
    "de_active_high",
    "re",
    "re_active_low",
    "baud",
    "format",
    "follow_usart",
    "pclk",
    "cpu_hz",
    "min_silence_us",
}
_CPUS = frozenset(
    {"cortex-m0", "cortex-m3", "cortex-m4", "cortex-m4f", "cortex-m7", "cortex-m33"}
)
_UNMAPPED_KEYS = {"action", "read_default", "log"}
_FUZZ_KEYS = {
    "mode",
    "buffer",
    "uart",
    "peripheral",
    "usb_cdc",
    "i2c",
    "spi",
    "crash_addresses",
    "checkpoint",
    "exec",
    "hang_on_limit",
    "protocol",
    "dictionary",
    "auto_dict",
}
_PROTOCOLS = {"auto", "none", "fx3u", "modbus-rtu"}
_BUFFER_KEYS = {"address", "max_size", "length_address"}
_UART_FUZZ_KEYS = {"name", "max_size"}
_USB_CDC_FUZZ_KEYS = {"max_size", "newline"}
_BUS_FUZZ_KEYS = {"name", "max_size", "fallback"}
_CHECKPOINT_KEYS = {"mode", "idle_instructions", "max_instructions", "contains", "instructions"}
_EXEC_KEYS = {"max_instructions", "timeout_ms", "idle_instructions"}
_LOAD_KEYS = {"base"}


def parse_int(value: Any, *, what: str) -> int:
    """Accept a JSON/YAML/TOML integer or a string such as ``0x20000000``."""
    if isinstance(value, bool) or value is None:
        raise ConfigError(f"{what} must be an integer, not {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise ConfigError(f"{what} is not an integer: {value!r}") from exc
    raise ConfigError(f"{what} must be an integer, not {type(value).__name__}")


def parse_u32(value: Any, *, what: str) -> int:
    number = parse_int(value, what=what)
    if number < 0 or number > 0xFFFFFFFF:
        raise ConfigError(f"{what} must fit in an unsigned 32-bit word")
    return number


def _check_keys(data: dict[str, Any], allowed: set[str], what: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"unknown {what} field(s): {', '.join(unknown)}")


def _mapping(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be a mapping")
    return value


def _bool(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{what} must be true or false")
    return value


@dataclass
class BootConfig:
    mode: str = "vector"
    vector_base: int = 0
    sp: int | None = None
    entry: int | None = None


@dataclass
class RunConfig:
    timeout_ms: int = 1000
    max_instructions: int = 1_000_000
    halt_on_bkpt: bool = True
    # Architectural default: SYSRESETREQ and VECTRESET reboot the core and
    # the run continues. Set this to stop the run on the first request.
    halt_on_reset: bool = False
    # Consecutive resets that transmitted no new UART byte. The next silent
    # request stops the run. 0 means only the instruction cap or the timeout
    # can end a reboot loop, which can spend the whole cap with no output.
    max_resets: int = 8
    halt_addresses: tuple[int, ...] = ()
    trace_limit: int = 256
    collect_coverage: bool = False
    # SVC immediates that retire as NOP. A research image can use one as a
    # harness hook (P2IM ``svc #63``) that must not enter the SVCall handler.
    svc_nop: frozenset[int] = frozenset()
    # ``block`` retires whole basic blocks in one hook. ``instruction`` is
    # the per-instruction hook, kept for exact interrupt timing.
    execution: str = "instruction"
    # With ``execution: block``, a block holding an instruction that needs stepping (a return that may be an
    # exception return, SVC, WFI, IT) switches the rest of the run to the per-instruction hook. ``block_rejoin``
    # steps only that block and goes back to block execution at the next one: much faster on real firmware,
    # but a store or a CYCCNT read in a fast block sees the time of the block's start, so code that times
    # bit-banged signals from straight-line code is less exact.
    block_rejoin: bool = False
    # Path of an opt-in peripheral MMIO trace. None leaves the log off.
    mmio_trace: str | None = None
    # Access-pattern model applied to ``inferred`` peripheral windows.
    # None leaves those windows on an empty model that learns during the run.
    regmodel: str | None = None
    # When false, a loaded model keeps its classes and cache and does not
    # reclassify from new accesses. Default is on.
    regmodel_online: bool = True
    # Pend external IRQs the guest enables when it waits. Default off, so a
    # hand-written UART or SysTick model is the only source of those lines.
    irq_policy: bool = False
    # Inject a DMA-shaped copy when an inferred window is programmed as a
    # channel. Default off.
    dma_policy: bool = False
    # Observe control writes and timer enables, and when a schedule has been
    # fit, hold fuzz input and IRQ delivery until that phase. Default off.
    # The search itself is ``fit_schedule`` / ``jig-emu model devstate``.
    devstate: bool = False


@dataclass
class UnmappedConfig:
    action: str = "fault"
    read_default: int = 0
    log: bool = True


@dataclass
class FuzzBufferConfig:
    address: int
    max_size: int
    length_address: int | None = None


@dataclass
class FuzzUartConfig:
    """UART RX is the testcase. ``name`` None means the machine's only UART."""

    max_size: int
    name: str | None = None


@dataclass
class FuzzCheckpointConfig:
    """Where ``PersistentHarness`` snapshots before the first testcase.

    ``boot`` is the reset state, before any guest instruction. ``banner``
    runs until the fuzz UART has transmitted and then gone quiet, and
    snapshots that state. ``instructions`` retires exactly
    ``instructions`` guest instructions and snapshots that post-boot
    state. A target that boots silently into its main loop (a PLC, a
    Modbus slave, anything with no UART banner) uses it so each case
    starts after init. Each later case restores the snapshot and then
    applies the testcase, so the fuzzer does not pay for reset on every
    input.

    ``instructions`` is that exact retired count, the same kind of count
    as ``--serial-after``. ``max_instructions`` stays the banner warmup
    cap: the banner run may stop earlier, when TX goes quiet.
    ``idle_instructions`` and ``contains`` are banner-only.
    """

    mode: str = "boot"
    idle_instructions: int | None = None
    max_instructions: int | None = None
    # When set, a quiet gap counts only after the UART TX buffer contains
    # this ASCII text. That skips a pause in the middle of the banner.
    contains: str | None = None
    # Retired instructions before an ``instructions`` checkpoint. Required
    # for that mode, and rejected for ``boot`` and ``banner``.
    instructions: int | None = None


@dataclass
class FuzzExecConfig:
    """Per-testcase limits. Unset fields keep ``run.*``.

    ``idle_instructions`` applies to UART, USB CDC, I2C, and SPI. After the
    guest has drained the input stream, the case stops once coverage has
    been quiet for that many instructions. A guest that never drains the
    stream, or never pauses, still runs until the cap or the wall-clock
    timeout.
    """

    max_instructions: int | None = None
    timeout_ms: int | None = None
    idle_instructions: int | None = None


@dataclass
class FuzzConfig:
    mode: str
    buffer: FuzzBufferConfig | None = None
    uart: FuzzUartConfig | None = None
    # Halt PCs that the fuzzer should treat as crashes. A fault is always a
    # crash; these addresses cover a clean BKPT (or other halt) that the
    # program uses as a bug oracle. Compared with the low bit cleared.
    crash_addresses: tuple[int, ...] = ()
    checkpoint: FuzzCheckpointConfig = field(default_factory=FuzzCheckpointConfig)
    exec: FuzzExecConfig = field(default_factory=FuzzExecConfig)
    # An instruction-limit stop is a hang for a buffer or MMIO sink, which
    # is expected to halt. A UART command loop does not halt, so the default
    # there is to treat the cap as a finished execution and keep coverage.
    hang_on_limit: bool = True
    # Framing for the Rust runner: ``auto``, ``none``, ``fx3u``, or
    # ``modbus-rtu``. Omitted means auto, which inspects the seeds.
    protocol: str | None = None
    # ``usb_cdc`` target. A device name or the peripheral it attaches to.
    # None selects the first ``devices`` entry of kind ``usb_cdc``.
    peripheral: str | None = None
    # Bulk OUT clip for ``usb_cdc``. Unused by the other modes.
    usb_max: int = 4096
    # Append a newline unless the testcase already ends in ``\\n`` or ``\\r``.
    usb_newline: bool = False
    # ``i2c`` or ``spi`` target. A device name or the peripheral it attaches to.
    # None selects the first ``devices`` entry of that kind.
    bus_name: str | None = None
    # Clip for ``i2c`` or ``spi``. Unused by the other modes.
    bus_max: int = 4096
    # Byte returned after the testcase is exhausted. None keeps the device default.
    bus_fallback: int | None = None
    dictionary: str | None = None
    auto_dict: bool = True


@dataclass
class RegionSpec:
    """Region as declared, before a live plugin object is attached."""

    name: str
    base: int
    size: int
    perms: str
    peripheral: str | None
    peripheral_config: dict[str, Any]
    mmio: bool
    read_default: int
    save: bool

    def to_region(self, peripheral: object | None = None) -> Region:
        return Region(
            name=self.name,
            base=self.base,
            size=self.size,
            perms=parse_perms(self.perms),
            peripheral=peripheral,
            save=self.save,
        )


@dataclass
class ClockConfig:
    """How many guest cycles one retired instruction stands for.

    ``cycles_per_instruction`` is a fixed dilation. ``virtual_us`` instead
    advances time by ``sysclk / 1_000_000 / instructions_per_us`` cycles, so
    ``instructions_per_us`` retired instructions are one microsecond at the
    chip model's current SYSCLK (or ``cpu_hz`` when the map has no clock
    tree). SysTick and DWT CYCCNT both use that count.

    ``hold_in_handler`` stops that advance while an exception is active.
    A 57.6 kHz timer at one instruction per microsecond otherwise wraps
    again before its ISR returns and the thread never runs. The default
    follows ``virtual_us``.
    """

    cycles_per_instruction: int = 1
    virtual_us: bool = False
    cpu_hz: int = 16_000_000
    instructions_per_us: int = 1
    # None means "follow virtual_us".
    hold_in_handler: bool | None = None


@dataclass
class PollConfig:
    """Automatic satisfaction of a spin on an unmodeled MMIO register."""

    enabled: bool = True
    threshold: int = 8


@dataclass
class MachineConfig:
    name: str
    arch: str
    memory: tuple[RegionSpec, ...]
    description: str = ""
    endian: str = "little"
    boot: BootConfig = field(default_factory=BootConfig)
    run: RunConfig = field(default_factory=RunConfig)
    unmapped: UnmappedConfig = field(default_factory=UnmappedConfig)
    fuzz: FuzzConfig | None = None
    load_base: int = 0
    cpu: str | None = None
    chip: str | None = None
    clock: ClockConfig = field(default_factory=ClockConfig)
    poll: PollConfig = field(default_factory=PollConfig)
    # Host bytes written into read-only windows (chip UID, flash size) after map.
    seeds: tuple[tuple[int, bytes], ...] = ()


def read_config_mapping(path: str | Path) -> Any:
    """Decode a machine file to the mapping ``parse_config`` accepts.

    YAML, JSON-looking mistakes, and TOML errors name the file. This does
    not validate keys; ``load_config`` does that.
    """
    file = Path(path)
    if not file.is_file():
        raise ConfigError(f"config not found: {file}")
    text = file.read_text(encoding="utf-8")
    suffix = file.suffix.lower()
    try:
        if suffix in {".yaml", ".yml"}:
            data = yaml.safe_load(text)
        elif suffix == ".toml":
            data = tomllib.loads(text)
        else:
            raise ConfigError(f"config {file} must be .yaml, .yml, or .toml")
    except yaml.YAMLError as exc:
        raise ConfigError(f"{file}: invalid YAML: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{file}: invalid TOML: {exc}") from exc
    if data is None:
        raise ConfigError(f"{file} is empty")
    return data


def load_config(path: str | Path) -> MachineConfig:
    """Read ``.yaml``, ``.yml``, or ``.toml``."""
    file = Path(path)
    data = read_config_mapping(file)
    try:
        return parse_config(data)
    except ConfigError as exc:
        raise ConfigError(f"{file}: {exc}") from exc


def parse_config(data: Any) -> MachineConfig:
    """Validate an already-decoded mapping."""
    root = _mapping(data, "machine config")
    _check_keys(root, _TOP_KEYS, "machine")
    name = root.get("name")
    arch = root.get("arch")
    if not isinstance(name, str) or not name:
        raise ConfigError("machine name must be a non-empty string")
    if not isinstance(arch, str) or not arch:
        raise ConfigError("machine arch must be a non-empty string")
    endian = root.get("endian", "little")
    if endian != "little":
        raise ConfigError("only little-endian machines are implemented")
    description = root.get("description", "")
    if not isinstance(description, str):
        raise ConfigError("description must be a string")
    cpu = _parse_cpu(root.get("cpu"), arch=arch)
    clock = _parse_clock(root.get("clock"))
    poll = _parse_poll(root.get("poll"))
    chip_name, memory_value, seeds, flash_base, chip_cpu = _expand_chip(root)
    if cpu is None and chip_cpu is not None and arch.startswith("cortex-m"):
        cpu = chip_cpu  # the part's core, so a board file that names a chip does not also have to name the cpu
    memory = _parse_memory(memory_value)
    boot_value = root.get("boot")
    if chip_name and boot_value is None:
        boot_value = {"mode": "vector", "vector_base": flash_base}
    boot = _parse_boot(boot_value)
    run = _parse_run(root.get("run"))
    if chip_name and "unmapped" not in root:
        unmapped = UnmappedConfig(action="log", read_default=0, log=True)
    else:
        unmapped = _parse_unmapped(root.get("unmapped"))
    fuzz = _parse_fuzz(root.get("fuzz")) if "fuzz" in root and root.get("fuzz") is not None else None
    if fuzz is not None and fuzz.mode == "usb_cdc":
        _check_usb_cdc(root, fuzz)
    if fuzz is not None and fuzz.mode in {"i2c", "spi"}:
        _check_bus_fuzz(root, fuzz)
    if fuzz is not None:
        _check_exec_limits(run, fuzz)
    load_base = flash_base if chip_name else 0
    if "load" in root and root.get("load") is not None:
        load = _mapping(root["load"], "load")
        _check_keys(load, _LOAD_KEYS, "load")
        load_base = parse_u32(load.get("base", 0), what="load.base")
    if run.timeout_ms == 0 and run.max_instructions == 0:
        raise ConfigError("set run.timeout_ms or run.max_instructions so a run cannot hang")
    return MachineConfig(
        name=name,
        arch=arch,
        description=description.strip(),
        endian=endian,
        memory=tuple(memory),
        boot=boot,
        run=run,
        unmapped=unmapped,
        fuzz=fuzz,
        load_base=load_base,
        cpu=cpu,
        chip=chip_name,
        clock=clock,
        poll=poll,
        seeds=seeds,
    )


def _parse_memory(value: Any) -> list[RegionSpec]:
    if not isinstance(value, list) or not value:
        raise ConfigError("memory must be a non-empty list of regions")
    regions: list[RegionSpec] = []
    for index, item in enumerate(value):
        raw = _mapping(item, f"memory[{index}]")
        _check_keys(raw, _REGION_KEYS, f"memory region {raw.get('name', index)}")
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError(f"memory[{index}].name must be a non-empty string")
        base = parse_u32(raw.get("base"), what=f"region {name} base")
        size = parse_int(raw.get("size"), what=f"region {name} size")
        if size <= 0:
            raise ConfigError(f"region {name} size must be positive")
        if base + size > _ADDRESS_SPACE:
            raise ConfigError(f"region {name} extends past the 32-bit address space")
        perms_text = raw.get("perms", "rw")
        if not isinstance(perms_text, str):
            raise ConfigError(f"region {name} perms must be a string")
        perms = parse_perms(perms_text)
        peripheral = raw.get("peripheral")
        if peripheral is not None and (not isinstance(peripheral, str) or not peripheral):
            raise ConfigError(f"region {name} peripheral must be a plugin name")
        mmio = _bool(raw.get("mmio", False), f"region {name} mmio")
        if peripheral is None and mmio:
            peripheral = "unimplemented"
        read_default = parse_u32(raw.get("read_default", 0), what=f"region {name} read_default")
        plugin_config = raw.get("config", {})
        if plugin_config is None:
            plugin_config = {}
        plugin_config = dict(_mapping(plugin_config, f"region {name} config"))
        if "read_default" not in plugin_config:
            plugin_config["read_default"] = read_default
        if "save" in raw and raw["save"] is not None:
            save = _bool(raw["save"], f"region {name} save")
        else:
            save = bool(perms & PERM_WRITE) and peripheral is None
        if save and not (perms & PERM_WRITE):
            raise ConfigError(f"region {name} is marked save but is not writable")
        regions.append(
            RegionSpec(
                name=name,
                base=base,
                size=size,
                perms=perms_text,
                peripheral=peripheral,
                peripheral_config=plugin_config,
                mmio=mmio or peripheral is not None,
                read_default=read_default,
                save=save,
            )
        )
    # Construct a map so overlap and duplicate names fail at parse time.
    from rehost.memory import MemoryMap

    MemoryMap([spec.to_region() for spec in regions])
    return regions


def _parse_boot(value: Any) -> BootConfig:
    if value is None:
        return BootConfig()
    raw = _mapping(value, "boot")
    _check_keys(raw, _BOOT_KEYS, "boot")
    mode = raw.get("mode", "vector")
    if mode not in {"vector", "entry"}:
        raise ConfigError("boot.mode must be 'vector' or 'entry'")
    vector_base = parse_u32(raw.get("vector_base", 0), what="boot.vector_base")
    sp = parse_u32(raw["sp"], what="boot.sp") if "sp" in raw and raw["sp"] is not None else None
    entry = (
        parse_u32(raw["entry"], what="boot.entry")
        if "entry" in raw and raw["entry"] is not None
        else None
    )
    if mode == "entry" and (sp is None or entry is None):
        raise ConfigError("boot.mode entry requires boot.sp and boot.entry")
    return BootConfig(mode=mode, vector_base=vector_base, sp=sp, entry=entry)


def _parse_run(value: Any) -> RunConfig:
    if value is None:
        return RunConfig()
    raw = _mapping(value, "run")
    _check_keys(raw, _RUN_KEYS, "run")
    timeout_ms = parse_int(raw.get("timeout_ms", 1000), what="run.timeout_ms")
    max_instructions = parse_int(raw.get("max_instructions", 1_000_000), what="run.max_instructions")
    if timeout_ms < 0 or max_instructions < 0:
        raise ConfigError("run limits must be >= 0 (0 means unlimited for that limit)")
    halt_on_bkpt = _bool(raw.get("halt_on_bkpt", True), "run.halt_on_bkpt")
    halt_on_reset = _bool(raw.get("halt_on_reset", False), "run.halt_on_reset")
    max_resets = parse_int(raw.get("max_resets", 8), what="run.max_resets")
    if max_resets < 0:
        raise ConfigError("run.max_resets must be >= 0 (0 means no silent-reset cap)")
    addresses = raw.get("halt_addresses", [])
    if not isinstance(addresses, list):
        raise ConfigError("run.halt_addresses must be a list")
    halt_addresses = tuple(parse_u32(item, what="halt address") for item in addresses)
    trace_limit = parse_int(raw.get("trace_limit", 256), what="run.trace_limit")
    if trace_limit < 0:
        raise ConfigError("run.trace_limit must be >= 0")
    collect_coverage = _bool(raw.get("collect_coverage", False), "run.collect_coverage")
    svc_nop = _parse_svc_nop(raw.get("svc_nop", []))
    execution = raw.get("execution", "instruction")
    if execution not in {"instruction", "block"}:
        raise ConfigError("run.execution must be 'instruction' or 'block'")
    block_rejoin = _bool(raw.get("block_rejoin", False), "run.block_rejoin")
    mmio_trace = _parse_mmio_trace(raw.get("mmio_trace", None))
    regmodel = _parse_regmodel(raw.get("regmodel", None))
    regmodel_online = _bool(raw.get("regmodel_online", True), "run.regmodel_online")
    irq_policy = _bool(raw.get("irq_policy", False), "run.irq_policy")
    dma_policy = _bool(raw.get("dma_policy", False), "run.dma_policy")
    devstate = _bool(raw.get("devstate", False), "run.devstate")
    return RunConfig(
        timeout_ms=timeout_ms,
        max_instructions=max_instructions,
        halt_on_bkpt=halt_on_bkpt,
        halt_on_reset=halt_on_reset,
        max_resets=max_resets,
        halt_addresses=halt_addresses,
        trace_limit=trace_limit,
        collect_coverage=collect_coverage,
        svc_nop=svc_nop,
        execution=execution,
        block_rejoin=block_rejoin,
        mmio_trace=mmio_trace,
        regmodel=regmodel,
        regmodel_online=regmodel_online,
        irq_policy=irq_policy,
        dma_policy=dma_policy,
        devstate=devstate,
    )


def _parse_mmio_trace(value: Any) -> str | None:
    """A path turns the access log on. ``false`` and omission leave it off."""
    if value is None or value is False:
        return None
    if isinstance(value, str) and value:
        return value
    raise ConfigError("run.mmio_trace must be a path, false, or omitted")


def _parse_regmodel(value: Any) -> str | None:
    """A path loads a register model. ``false`` and omission leave it unset."""
    if value is None or value is False:
        return None
    if isinstance(value, str) and value:
        return value
    raise ConfigError("run.regmodel must be a path, false, or omitted")


def _parse_cpu(value: Any, *, arch: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in _CPUS:
        known = ", ".join(sorted(_CPUS))
        raise ConfigError(f"cpu must be one of: {known}")
    if not arch.startswith("cortex-m"):
        raise ConfigError(f"cpu {value!r} is only valid for arch cortex-m")
    return value


def _parse_clock(value: Any) -> ClockConfig:
    if value is None:
        return ClockConfig()
    raw = _mapping(value, "clock")
    _check_keys(raw, _CLOCK_KEYS, "clock")
    cycles = parse_int(raw.get("cycles_per_instruction", 1), what="clock.cycles_per_instruction")
    if cycles < 1:
        raise ConfigError("clock.cycles_per_instruction must be >= 1")
    cpu_hz = parse_int(raw.get("cpu_hz", 16_000_000), what="clock.cpu_hz")
    if cpu_hz < 1:
        raise ConfigError("clock.cpu_hz must be >= 1")
    virtual_us = _bool(raw.get("virtual_us", False), "clock.virtual_us")
    per_us = parse_int(raw.get("instructions_per_us", 1), what="clock.instructions_per_us")
    if per_us < 1:
        raise ConfigError("clock.instructions_per_us must be >= 1")
    hold: bool | None
    if "hold_in_handler" in raw and raw["hold_in_handler"] is not None:
        hold = _bool(raw["hold_in_handler"], "clock.hold_in_handler")
    else:
        hold = None
    return ClockConfig(
        cycles_per_instruction=cycles,
        virtual_us=virtual_us,
        cpu_hz=cpu_hz,
        instructions_per_us=per_us,
        hold_in_handler=hold,
    )


def _parse_poll(value: Any) -> PollConfig:
    if value is None:
        return PollConfig()
    raw = _mapping(value, "poll")
    _check_keys(raw, _POLL_KEYS, "poll")
    enabled = _bool(raw.get("enabled", True), "poll.enabled")
    threshold = parse_int(raw.get("threshold", 8), what="poll.threshold")
    if threshold < 2:
        raise ConfigError("poll.threshold must be >= 2")
    return PollConfig(enabled=enabled, threshold=threshold)


def _expand_chip(root: dict[str, Any]) -> tuple[str | None, Any, tuple[tuple[int, bytes], ...], int, str | None]:
    """Return ``(chip, memory, seeds, flash_base, cpu)``.

    ``cpu`` is the core the part has (None when there is no chip). The board file's own ``cpu:`` wins over it.

    ``flash_base`` is 0 when the file names no chip. With a chip, the
    profile supplies the memory map and the caller's regions replace
    entries that share a name.
    """
    if "chip" not in root or root.get("chip") is None:
        if root.get("chip_config") is not None or root.get("pins") is not None or root.get("devices"):
            raise ConfigError("pins, devices, and chip_config require chip")
        return None, root.get("memory"), (), 0, None
    chip_name = root.get("chip")
    if not isinstance(chip_name, str) or not chip_name:
        raise ConfigError("chip must be a non-empty string")
    options = _parse_chip_config(root.get("chip_config"))
    options["pins"] = _parse_pins(root.get("pins"))
    options["devices"] = _parse_devices(root.get("devices"))
    from rehost.chips import get_chip

    profile = get_chip(chip_name)
    built, seeds = profile.build(options)
    merged = _merge_regions(built, root.get("memory") or [])
    return chip_name, merged, tuple(seeds), int(profile.flash_base), getattr(profile, "cpu", None)


def _merge_regions(base: list[dict[str, Any]], extra: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(extra, list):
        raise ConfigError("memory must be a list of regions")
    by_name = {region["name"]: region for region in base}
    order = [region["name"] for region in base]
    for item in extra:
        raw = _mapping(item, "memory region")
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("memory region name must be a non-empty string")
        if name in by_name:
            by_name[name] = raw
        else:
            by_name[name] = raw
            order.append(name)
    return [by_name[name] for name in order]


def _parse_chip_config(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    raw = _mapping(value, "chip_config")
    _check_keys(raw, _CHIP_CONFIG_KEYS, "chip_config")
    options: dict[str, Any] = {}
    for key in ("hse_hz", "hsi_hz", "flash_kb", "sram_kb", "ccm_kb"):
        if key in raw and raw[key] is not None:
            number = parse_int(raw[key], what=f"chip_config.{key}")
            if number <= 0:
                raise ConfigError(f"chip_config.{key} must be positive")
            options[key] = number
    if "idcode" in raw and raw["idcode"] is not None:
        options["idcode"] = parse_u32(raw["idcode"], what="chip_config.idcode")
    if "svd" in raw and raw["svd"] is not None:
        if not isinstance(raw["svd"], str) or not raw["svd"]:
            raise ConfigError("chip_config.svd must be a file path")
        from rehost.chips.stm32f4 import resolve_svd

        options["svd"] = resolve_svd(raw["svd"])
    if "uid" in raw and raw["uid"] is not None:
        options["uid"] = _parse_uid(raw["uid"])
    if "flash_alias" in raw and raw["flash_alias"] is not None:
        flag = raw["flash_alias"]
        if not isinstance(flag, bool):
            raise ConfigError("chip_config.flash_alias must be true or false")
        options["flash_alias"] = flag
    return options


def _parse_uid(value: Any) -> bytes:
    if isinstance(value, str):
        text = value.replace(" ", "")
        try:
            blob = bytes.fromhex(text)
        except ValueError as exc:
            raise ConfigError("chip_config.uid must be 12 hex bytes") from exc
    elif isinstance(value, list):
        blob = bytes(parse_int(item, what="chip_config.uid") & 0xFF for item in value)
    else:
        raise ConfigError("chip_config.uid must be a hex string or a list of bytes")
    if len(blob) != 12:
        raise ConfigError("chip_config.uid must be 12 bytes")
    return blob


def _parse_pins(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("pins must be a list")
    pins: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        raw = _mapping(item, f"pins[{index}]")
        _check_keys(raw, _PIN_KEYS, f"pins[{index}]")
        port = raw.get("port")
        if not isinstance(port, str) or len(port) != 1 or port.upper() not in "ABCDEFGHI":
            raise ConfigError(f"pins[{index}].port must be a GPIO port letter A..I")
        pin = parse_int(raw.get("pin"), what=f"pins[{index}].pin")
        if not 0 <= pin <= 15:
            raise ConfigError(f"pins[{index}].pin must be 0..15")
        name = raw.get("name", "")
        if not isinstance(name, str):
            raise ConfigError(f"pins[{index}].name must be a string")
        level = raw.get("level")
        if level is not None and not isinstance(level, (bool, int)):
            raise ConfigError(f"pins[{index}].level must be an integer")
        if isinstance(level, int) and not isinstance(level, bool) and level not in (0, 1):
            raise ConfigError(f"pins[{index}].level must be 0 or 1")
        pins.append({"name": name, "port": port.upper(), "pin": pin, "level": level})
    return pins


def _parse_devices(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError("devices must be a list")
    devices: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        raw = _mapping(item, f"devices[{index}]")
        kind = raw.get("kind")
        if kind == "spi_nor":
            allowed = _SPI_NOR_KEYS
        elif kind == "spi_sd":
            allowed = _SPI_SD_KEYS
        elif kind == "spi_lcd_st7567":
            allowed = _SPI_LCD_KEYS
        elif kind == "uart_tmc2209":
            allowed = _UART_TMC2209_KEYS
        elif kind == "i2c_eeprom":
            allowed = _I2C_EEPROM_KEYS
        elif kind == "uart_rs485":
            allowed = _UART_RS485_KEYS
        elif kind == "usb_cdc":
            allowed = _USB_CDC_KEYS
        elif kind == "spi":
            allowed = _SPI_DEVICE_KEYS
        else:
            allowed = _DEVICE_KEYS
        _check_keys(raw, allowed, f"devices[{index}]")
        name = raw.get("name")
        target = raw.get("peripheral")
        if not isinstance(name, str) or not name:
            raise ConfigError(f"devices[{index}].name must be a non-empty string")
        if kind not in {
            "spi",
            "i2c",
            "adc",
            "spi_nor",
            "spi_sd",
            "spi_lcd_st7567",
            "uart_tmc2209",
            "i2c_eeprom",
            "uart_rs485",
            "usb_cdc",
        }:
            raise ConfigError(
                f"devices[{index}].kind must be spi, i2c, adc, spi_nor, spi_sd, spi_lcd_st7567, "
                "uart_tmc2209, i2c_eeprom, uart_rs485, or usb_cdc"
            )
        if not isinstance(target, str) or not target:
            raise ConfigError(f"devices[{index}].peripheral must name a peripheral")
        device: dict[str, Any] = {"name": name, "kind": kind, "on": target}
        if kind == "spi_nor":
            device.update(_parse_spi_nor(raw, f"devices[{index}]"))
        elif kind == "spi_sd":
            device.update(_parse_spi_sd(raw, f"devices[{index}]"))
        elif kind == "spi_lcd_st7567":
            device.update(_parse_spi_lcd(raw, f"devices[{index}]"))
        elif kind == "uart_tmc2209":
            device.update(_parse_uart_tmc2209(raw, f"devices[{index}]"))
        elif kind == "i2c_eeprom":
            device.update(_parse_i2c_eeprom(raw, f"devices[{index}]"))
        elif kind == "uart_rs485":
            device.update(_parse_uart_rs485(raw, f"devices[{index}]"))
        elif kind == "usb_cdc":
            if "connect_after_us" in raw and raw["connect_after_us"] is not None:
                delay = parse_int(
                    raw["connect_after_us"], what=f"devices[{index}].connect_after_us"
                )
                if delay < 0:
                    raise ConfigError(f"devices[{index}].connect_after_us must be >= 0")
            else:
                delay = 100_000
            device["connect_after_us"] = delay
        elif kind == "spi":
            if "miso" in raw and raw["miso"] is not None:
                device["miso"] = parse_u32(raw["miso"], what=f"devices[{index}].miso")
            if "responder" in raw and raw["responder"] is not None:
                device["responder"] = _parse_spi_responder(
                    raw["responder"], f"devices[{index}].responder"
                )
        elif kind == "i2c":
            device["address"] = parse_int(raw.get("address"), what=f"devices[{index}].address") & 0x7F
        else:
            device["channel"] = parse_int(raw.get("channel"), what=f"devices[{index}].channel")
            device["value"] = parse_u32(raw.get("value", 2048), what=f"devices[{index}].value")
        devices.append(device)
    return devices


def _parse_spi_responder(value: Any, what: str) -> dict[str, Any]:
    raw = _mapping(value, what)
    _check_keys(raw, _SPI_RESPONDER_KEYS, what)
    out: dict[str, Any] = {}
    for key in ("read_mask", "write_mask", "addr_mask", "fallback"):
        if key in raw and raw[key] is not None:
            parsed = parse_u32(raw[key], what=f"{what}.{key}")
            if parsed > 0xFF:
                raise ConfigError(f"{what}.{key} must be a byte")
            out[key] = parsed
    if "frame" in raw and raw["frame"] is not None:
        frame = parse_int(raw["frame"], what=f"{what}.frame")
        if frame not in (1, 2):
            raise ConfigError(f"{what}.frame must be 1 or 2")
        out["frame"] = frame
    if "echo" in raw and raw["echo"] is not None:
        if not isinstance(raw["echo"], bool):
            raise ConfigError(f"{what}.echo must be a boolean")
        out["echo"] = raw["echo"]
    if "regs" in raw and raw["regs"] is not None:
        out["regs"] = _parse_byte_map(raw["regs"], f"{what}.regs")
    if "map" in raw and raw["map"] is not None:
        mapping = _mapping(raw["map"], f"{what}.map")
        parsed_map: dict[str, Any] = {}
        for key, item in mapping.items():
            cmd = parse_u32(key, what=f"{what}.map")
            if cmd > 0xFF:
                raise ConfigError(f"{what}.map keys must be bytes")
            if isinstance(item, list):
                parsed_map[str(cmd)] = [
                    parse_u32(entry, what=f"{what}.map") & 0xFF for entry in item
                ]
            else:
                parsed_map[str(cmd)] = parse_u32(item, what=f"{what}.map") & 0xFF
        out["map"] = parsed_map
    if "forward" in raw and raw["forward"] is not None:
        out["forward"] = raw["forward"]
    return out


def _parse_byte_map(value: Any, what: str) -> dict[str, int]:
    mapping = _mapping(value, what)
    out: dict[str, int] = {}
    for key, item in mapping.items():
        addr = parse_u32(key, what=what)
        byte = parse_u32(item, what=what)
        if addr > 0xFF or byte > 0xFF:
            raise ConfigError(f"{what} keys and values must be bytes")
        out[str(addr)] = byte
    return out


def _parse_cs(value: Any, what: str) -> dict[str, Any]:
    """A GPIO pin as ``"PA4"`` or ``{port: A, pin: 4}``."""
    if isinstance(value, str):
        text = value.strip().upper()
        if len(text) < 3 or text[0] != "P" or not text[1].isalpha() or not text[2:].isdigit():
            raise ConfigError(f"{what} must look like PA4, got {value!r}")
        port, pin = text[1], int(text[2:])
    elif isinstance(value, dict):
        _check_keys(value, {"port", "pin"}, what)
        port = str(value.get("port", "")).strip().upper()
        pin = parse_int(value.get("pin"), what=f"{what}.pin")
        if len(port) != 1 or not port.isalpha():
            raise ConfigError(f"{what}.port must be one letter")
    else:
        raise ConfigError(f"{what} must be a pin such as PA4 or a mapping with port and pin")
    if not 0 <= pin <= 15:
        raise ConfigError(f"{what} pin must be 0..15")
    return {"port": port.lower(), "pin": pin}


def _parse_uart_rs485(raw: dict[str, Any], what: str) -> dict[str, Any]:
    """An RS485 transceiver on a USART: the DE (and optional /RE) pin, and the bus rate and framing."""
    out: dict[str, Any] = {}
    if raw.get("de") is not None:
        out["de"] = _parse_cs(raw["de"], f"{what}.de")
    re = raw.get("re")
    if re is not None:
        out["re"] = "tied" if re == "tied" else _parse_cs(re, f"{what}.re")
    for key in ("de_active_high", "re_active_low", "follow_usart"):
        if key in raw:
            out[key] = _bool(raw[key], f"{what}.{key}")
    out["baud"] = parse_int(raw.get("baud", 9600), what=f"{what}.baud")
    if out["baud"] < 1:
        raise ConfigError(f"{what}.baud must be positive")
    fmt = str(raw.get("format", "8N1")).upper()
    if len(fmt) != 3 or fmt[0] not in "78" or fmt[1] not in "NEO" or fmt[2] not in "12":
        raise ConfigError(f"{what}.format must look like 8N1, 8E1 or 8N2, got {raw.get('format')!r}")
    out["bits"] = 1 + int(fmt[0]) + (0 if fmt[1] == "N" else 1) + int(fmt[2])
    if raw.get("min_silence_us") is not None:
        out["min_silence_us"] = parse_int(raw["min_silence_us"], what=f"{what}.min_silence_us")
        if out["min_silence_us"] < 0:
            raise ConfigError(f"{what}.min_silence_us must not be negative")
    if raw.get("pclk") is not None:
        if raw["pclk"] not in ("pclk1", "pclk2"):
            raise ConfigError(f"{what}.pclk must be pclk1 or pclk2")
        out["pclk"] = raw["pclk"]
    if raw.get("cpu_hz") is not None:
        out["cpu_hz"] = parse_int(raw["cpu_hz"], what=f"{what}.cpu_hz")
        if out["cpu_hz"] < 1:
            raise ConfigError(f"{what}.cpu_hz must be positive")
    return out


def _parse_uart_tmc2209(raw: dict[str, Any], what: str) -> dict[str, Any]:
    """A TMC2209 on a USART (no ``tx``), or on a bit-banged GPIO pin pair (``tx`` and ``baud``)."""
    address = raw.get("address", 0)
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 3:
        raise ConfigError(f"{what}.address must be 0 to 3 (the node address set by MS1 and MS2)")
    out: dict[str, Any] = {"address": address}
    wire = raw.get("single_wire", False)
    if not isinstance(wire, bool):
        raise ConfigError(f"{what}.single_wire must be true or false")
    out["single_wire"] = wire
    delay = parse_int(raw.get("reply_delay", 64), what=f"{what}.reply_delay")
    if delay < 0:
        raise ConfigError(f"{what}.reply_delay must not be negative (instructions)")
    out["reply_delay"] = delay
    if raw.get("tx") is None:
        for key in ("rx", "baud", "cpu_hz"):
            if raw.get(key) is not None:
                raise ConfigError(f"{what}.{key} only applies to a GPIO attachment, which needs tx")
        return out
    out["tx"] = _parse_cs(raw["tx"], f"{what}.tx")
    out["rx"] = _parse_cs(raw["rx"], f"{what}.rx") if raw.get("rx") is not None else dict(out["tx"])
    if raw.get("baud") is None:
        raise ConfigError(f"{what}.baud is required with tx")
    out["baud"] = parse_int(raw["baud"], what=f"{what}.baud")
    if out["baud"] < 1:
        raise ConfigError(f"{what}.baud must be positive")
    if raw.get("cpu_hz") is not None:
        out["cpu_hz"] = parse_int(raw["cpu_hz"], what=f"{what}.cpu_hz")
        if out["cpu_hz"] < 1:
            raise ConfigError(f"{what}.cpu_hz must be positive")
    return out


def _parse_spi_nor(raw: dict[str, Any], what: str) -> dict[str, Any]:
    if "cs" not in raw:
        raise ConfigError(f"{what}.cs is required: the GPIO pin that selects the flash, such as PA4")
    out: dict[str, Any] = {"cs": _parse_cs(raw["cs"], f"{what}.cs")}
    out["jedec_id"] = parse_u32(raw.get("jedec_id", 0xEF4017), what=f"{what}.jedec_id")
    if out["jedec_id"] > 0xFFFFFF:
        raise ConfigError(f"{what}.jedec_id must fit in 24 bits")
    if raw.get("device_id") is not None:
        out["device_id"] = parse_u32(raw["device_id"], what=f"{what}.device_id") & 0xFF
    if "size_kb" in raw and "size_bytes" in raw:
        raise ConfigError(f"{what} takes size_kb or size_bytes, not both")
    if "size_bytes" in raw:
        size = parse_int(raw["size_bytes"], what=f"{what}.size_bytes")
    else:
        size = parse_int(raw.get("size_kb", 8192), what=f"{what}.size_kb") * 1024
    if size < 4096 or size % 4096:
        raise ConfigError(f"{what} size must be a multiple of 4096 bytes")
    out["size"] = size
    if raw.get("image") is not None and raw.get("data") is not None:
        raise ConfigError(f"{what} takes image or data, not both")
    for key in ("image", "data"):
        if raw.get(key) is not None:
            if not isinstance(raw[key], str) or not raw[key]:
                raise ConfigError(f"{what}.{key} must be a non-empty string")
            out[key] = raw[key]
    if "data" in out:
        try:
            blob = bytes.fromhex(out["data"])
        except ValueError as exc:
            raise ConfigError(f"{what}.data must be hex") from exc
        if len(blob) > size:
            raise ConfigError(f"{what}.data is larger than the part")
    persist = raw.get("persist", False)
    if not isinstance(persist, bool):
        raise ConfigError(f"{what}.persist must be true or false")
    if persist:
        if "image" not in out:
            raise ConfigError(f"{what}.persist needs image: the file to write back to")
        out["persist_path"] = out["image"]
    if "address_bytes" in raw:
        out["address_bytes"] = parse_int(raw["address_bytes"], what=f"{what}.address_bytes")
        if out["address_bytes"] not in (3, 4):
            raise ConfigError(f"{what}.address_bytes must be 3 or 4")
    for key in ("busy_polls", "busy_instructions"):
        if key in raw:
            out[key] = parse_int(raw[key], what=f"{what}.{key}")
            if out[key] < 0:
                raise ConfigError(f"{what}.{key} must not be negative")
    return out


def _parse_spi_lcd(raw: dict[str, Any], what: str) -> dict[str, Any]:
    """An ST7567/ST7565/UC1701-style 128x64 LCD: cs, dc (A0/RS), optional reset, optional bit-banged sck and mosi."""
    out: dict[str, Any] = {}
    for key in ("cs", "dc"):
        if raw.get(key) is None:
            raise ConfigError(f"{what}.{key} is required: a GPIO pin such as PA4")
        out[key] = _parse_cs(raw[key], f"{what}.{key}")
    if raw.get("reset") is not None:
        out["reset"] = _parse_cs(raw["reset"], f"{what}.reset")
    if (raw.get("sck") is None) != (raw.get("mosi") is None):
        raise ConfigError(f"{what} needs sck and mosi together for a bit-banged bus")
    if raw.get("sck") is not None:
        out["sck"] = _parse_cs(raw["sck"], f"{what}.sck")
        out["mosi"] = _parse_cs(raw["mosi"], f"{what}.mosi")
    width = parse_int(raw.get("width", 128), what=f"{what}.width")
    height = parse_int(raw.get("height", 64), what=f"{what}.height")
    if not 8 <= width <= 132:
        raise ConfigError(f"{what}.width must be 8 to 132")
    if height % 8 or not 8 <= height <= 64:
        raise ConfigError(f"{what}.height must be a multiple of 8, at most 64")
    out["width"], out["height"] = width, height
    variant = raw.get("variant", "st7567")
    if variant not in ("st7567", "st7565", "uc1701"):
        raise ConfigError(f"{what}.variant must be st7567, st7565, or uc1701")
    out["variant"] = variant
    offset = parse_int(raw.get("column_offset", 0), what=f"{what}.column_offset")
    if not 0 <= offset <= 132 - width:
        raise ConfigError(f"{what}.column_offset must be 0 to {132 - width}")
    out["column_offset"] = offset
    com0 = raw.get("com0", "top")
    if com0 not in ("top", "bottom"):
        raise ConfigError(f"{what}.com0 must be top or bottom")
    out["com0"] = com0
    if raw.get("dump_dir") is not None:
        if not isinstance(raw["dump_dir"], str) or not raw["dump_dir"]:
            raise ConfigError(f"{what}.dump_dir must be a non-empty string")
        out["dump_dir"] = raw["dump_dir"]
    out["dump_max"] = parse_int(raw.get("dump_max", 20), what=f"{what}.dump_max")
    if out["dump_max"] < 0:
        raise ConfigError(f"{what}.dump_max must not be negative")
    for key in ("live", "live_log"):
        if raw.get(key) is not None:
            if not isinstance(raw[key], str) or not raw[key]:
                raise ConfigError(f"{what}.{key} must be a non-empty file path")
            out[key] = raw[key]
    if "live_log" in out and "live" in out:
        raise ConfigError(f"{what} takes live or live_log, not both")
    return out


def _parse_spi_sd(raw: dict[str, Any], what: str) -> dict[str, Any]:
    """An SD card in SPI mode: chip select, card type, size, image and the few timing knobs."""
    if "cs" not in raw:
        raise ConfigError(f"{what}.cs is required: the GPIO pin that selects the card, such as PA4")
    out: dict[str, Any] = {"cs": _parse_cs(raw["cs"], f"{what}.cs")}
    card_type = raw.get("card_type", "sdhc")
    if card_type not in ("sdhc", "sdsc", "sdsc_v1"):
        raise ConfigError(f"{what}.card_type must be sdhc, sdsc, or sdsc_v1")
    out["card_type"] = card_type
    if "size_mb" in raw and "size_bytes" in raw:
        raise ConfigError(f"{what} takes size_mb or size_bytes, not both")
    if "size_bytes" in raw:
        out["size"] = parse_int(raw["size_bytes"], what=f"{what}.size_bytes")
    elif "size_mb" in raw:
        out["size"] = parse_int(raw["size_mb"], what=f"{what}.size_mb") * 1024 * 1024
    if "size" in out and out["size"] < 512:
        raise ConfigError(f"{what} size must be at least 512 bytes")
    if raw.get("image") is not None and raw.get("data") is not None:
        raise ConfigError(f"{what} takes image or data, not both")
    for key in ("image", "data"):
        if raw.get(key) is not None:
            if not isinstance(raw[key], str) or not raw[key]:
                raise ConfigError(f"{what}.{key} must be a non-empty string")
            out[key] = raw[key]
    if "data" in out:
        try:
            blob = bytes.fromhex(out["data"])
        except ValueError as exc:
            raise ConfigError(f"{what}.data must be hex") from exc
        if "size" in out and len(blob) > out["size"]:
            raise ConfigError(f"{what}.data is larger than the card")
    for key in ("persist", "crc", "read_only"):
        if key in raw:
            if not isinstance(raw[key], bool):
                raise ConfigError(f"{what}.{key} must be true or false")
            out[key] = raw[key]
    if out.get("persist"):
        if "image" not in out:
            raise ConfigError(f"{what}.persist needs image: the file to write back to")
        out["persist_path"] = out["image"]
    for key in ("acmd41_polls", "response_delay", "write_busy_bytes"):
        if key in raw:
            out[key] = parse_int(raw[key], what=f"{what}.{key}")
            if out[key] < 0:
                raise ConfigError(f"{what}.{key} must not be negative")
    return out


def _parse_i2c_eeprom(raw: dict[str, Any], what: str) -> dict[str, Any]:
    """A 24Cxx I2C EEPROM: ``address`` (7-bit, default 0x50), size, page size, word-address width."""
    out: dict[str, Any] = {}
    address = raw.get("address", 0x50)
    if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0x7F:
        raise ConfigError(f"{what}.address must be a 7-bit I2C address (0x00 to 0x7F)")
    out["address"] = address
    if "size_kb" in raw and "size_bytes" in raw:
        raise ConfigError(f"{what} takes size_kb or size_bytes, not both")
    if "size_kb" in raw:
        size = parse_int(raw["size_kb"], what=f"{what}.size_kb") * 1024
    else:
        size = parse_int(raw.get("size_bytes", 4096), what=f"{what}.size_bytes")
    if size < 16 or size & (size - 1):
        raise ConfigError(f"{what} size must be a power of two of at least 16 bytes")
    out["size"] = size
    if raw.get("page_size") is not None:
        page = parse_int(raw["page_size"], what=f"{what}.page_size")
        if page < 1 or page > size or page & (page - 1):
            raise ConfigError(f"{what}.page_size must be a power of two no larger than the part")
        out["page_size"] = page
    if raw.get("address_bytes") is not None:
        width = parse_int(raw["address_bytes"], what=f"{what}.address_bytes")
        if width not in (1, 2):
            raise ConfigError(f"{what}.address_bytes must be 1 or 2")
        out["address_bytes"] = width
    if raw.get("image") is not None and raw.get("data") is not None:
        raise ConfigError(f"{what} takes image or data, not both")
    for key in ("image", "data"):
        if raw.get(key) is not None:
            if not isinstance(raw[key], str) or not raw[key]:
                raise ConfigError(f"{what}.{key} must be a non-empty string")
            out[key] = raw[key]
    if "data" in out:
        try:
            blob = bytes.fromhex(out["data"])
        except ValueError as exc:
            raise ConfigError(f"{what}.data must be hex") from exc
        if len(blob) > size:
            raise ConfigError(f"{what}.data is larger than the part")
    persist = raw.get("persist", False)
    if not isinstance(persist, bool):
        raise ConfigError(f"{what}.persist must be true or false")
    if persist:
        if "image" not in out:
            raise ConfigError(f"{what}.persist needs image: the file to write back to")
        out["persist_path"] = out["image"]
    for key in ("write_cycle_polls", "write_cycle_instructions"):
        if key in raw:
            out[key] = parse_int(raw[key], what=f"{what}.{key}")
            if out[key] < 0:
                raise ConfigError(f"{what}.{key} must not be negative")
    return out


def _parse_svc_nop(value: Any) -> frozenset[int]:
    if not isinstance(value, list):
        raise ConfigError("run.svc_nop must be a list of SVC immediates")
    immediates: list[int] = []
    for item in value:
        number = parse_int(item, what="run.svc_nop immediate")
        if not 0 <= number <= 255:
            raise ConfigError(f"run.svc_nop immediate {number} must be 0..255")
        immediates.append(number)
    return frozenset(immediates)


def _parse_unmapped(value: Any) -> UnmappedConfig:
    if value is None:
        return UnmappedConfig()
    raw = _mapping(value, "unmapped")
    _check_keys(raw, _UNMAPPED_KEYS, "unmapped")
    action = raw.get("action", "fault")
    if action not in {"fault", "log"}:
        raise ConfigError("unmapped.action must be 'fault' or 'log'")
    return UnmappedConfig(
        action=action,
        read_default=parse_u32(raw.get("read_default", 0), what="unmapped.read_default"),
        log=_bool(raw.get("log", True), "unmapped.log"),
    )


def _parse_fuzz(value: Any) -> FuzzConfig:
    raw = _mapping(value, "fuzz")
    _check_keys(raw, _FUZZ_KEYS, "fuzz")
    mode = raw.get("mode")
    if mode not in {"buffer", "mmio", "uart", "usb_cdc", "i2c", "spi"}:
        raise ConfigError("fuzz.mode must be 'buffer', 'mmio', 'uart', 'usb_cdc', 'i2c', or 'spi'")
    if mode != "buffer" and "buffer" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.buffer")
    if mode != "uart" and "uart" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.uart")
    if mode != "usb_cdc" and "peripheral" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.peripheral")
    if mode != "usb_cdc" and "usb_cdc" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.usb_cdc")
    if mode != "i2c" and "i2c" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.i2c")
    if mode != "spi" and "spi" in raw:
        raise ConfigError(f"fuzz.mode {mode} does not use fuzz.spi")
    buffer = _parse_fuzz_buffer(raw) if mode == "buffer" else None
    uart = _parse_fuzz_uart(raw) if mode == "uart" else None
    peripheral = None
    usb_max = 4096
    usb_newline = False
    bus_name = None
    bus_max = 4096
    bus_fallback = None
    if mode == "usb_cdc":
        peripheral = _parse_fuzz_peripheral(raw)
        usb_max, usb_newline = _parse_fuzz_usb_cdc(raw)
    if mode == "i2c":
        bus_name, bus_max, bus_fallback = _parse_fuzz_bus(raw, "i2c")
    if mode == "spi":
        bus_name, bus_max, bus_fallback = _parse_fuzz_bus(raw, "spi")
    addresses = raw.get("crash_addresses", [])
    if not isinstance(addresses, list):
        raise ConfigError("fuzz.crash_addresses must be a list")
    crash_addresses = tuple(parse_u32(item, what="fuzz.crash_addresses") for item in addresses)
    checkpoint = _parse_checkpoint(raw.get("checkpoint"), mode=mode)
    exec_limits = _parse_exec(raw.get("exec"), mode=mode)
    if "hang_on_limit" in raw and raw["hang_on_limit"] is not None:
        hang_on_limit = _bool(raw["hang_on_limit"], "fuzz.hang_on_limit")
    else:
        # A command loop runs until the cap. That stop is the end of
        # the case, not a hang, unless the file says otherwise.
        hang_on_limit = mode not in {"uart", "usb_cdc", "i2c", "spi"}
    protocol = raw.get("protocol")
    if protocol is not None and (not isinstance(protocol, str) or protocol not in _PROTOCOLS):
        raise ConfigError("fuzz.protocol must be auto, none, fx3u, or modbus-rtu")
    dictionary = raw.get("dictionary")
    if dictionary is not None and (not isinstance(dictionary, str) or not dictionary):
        raise ConfigError("fuzz.dictionary must be a path")
    auto_dict = True
    if "auto_dict" in raw and raw["auto_dict"] is not None:
        auto_dict = _bool(raw["auto_dict"], "fuzz.auto_dict")
    return FuzzConfig(
        mode=mode,
        buffer=buffer,
        uart=uart,
        crash_addresses=crash_addresses,
        checkpoint=checkpoint,
        exec=exec_limits,
        hang_on_limit=hang_on_limit,
        protocol=protocol,
        peripheral=peripheral,
        usb_max=usb_max,
        usb_newline=usb_newline,
        bus_name=bus_name,
        bus_max=bus_max,
        bus_fallback=bus_fallback,
        dictionary=dictionary,
        auto_dict=auto_dict,
    )


def _parse_fuzz_bus(raw: dict[str, Any], kind: str) -> tuple[str | None, int, int | None]:
    spec = raw.get(kind)
    if spec is None:
        return None, 4096, None
    spec = _mapping(spec, f"fuzz.{kind}")
    _check_keys(spec, _BUS_FUZZ_KEYS, f"fuzz.{kind}")
    name = spec.get("name")
    if name is not None and (not isinstance(name, str) or not name):
        raise ConfigError(f"fuzz.{kind}.name must name a device or the peripheral it attaches to")
    max_size = 4096
    if "max_size" in spec and spec["max_size"] is not None:
        max_size = parse_int(spec["max_size"], what=f"fuzz.{kind}.max_size")
        if not 1 <= max_size <= _MAX_FUZZ_BUFFER:
            raise ConfigError(f"fuzz.{kind}.max_size must be between 1 and 16 MiB")
    fallback = None
    if "fallback" in spec and spec["fallback"] is not None:
        fallback = parse_u32(spec["fallback"], what=f"fuzz.{kind}.fallback") & 0xFF
    return name, max_size, fallback


def _parse_fuzz_peripheral(raw: dict[str, Any]) -> str | None:
    if "peripheral" not in raw or raw["peripheral"] is None:
        return None
    name = raw["peripheral"]
    if not isinstance(name, str) or not name:
        raise ConfigError(
            "fuzz.peripheral must name a usb_cdc device or the peripheral it attaches to"
        )
    return name


def _parse_fuzz_usb_cdc(raw: dict[str, Any]) -> tuple[int, bool]:
    spec = raw.get("usb_cdc")
    if spec is None:
        return 4096, False
    spec = _mapping(spec, "fuzz.usb_cdc")
    _check_keys(spec, _USB_CDC_FUZZ_KEYS, "fuzz.usb_cdc")
    max_size = 4096
    if "max_size" in spec and spec["max_size"] is not None:
        max_size = parse_int(spec["max_size"], what="fuzz.usb_cdc.max_size")
        if not 1 <= max_size <= _MAX_FUZZ_BUFFER:
            raise ConfigError("fuzz.usb_cdc.max_size must be between 1 and 16 MiB")
    newline = False
    if "newline" in spec and spec["newline"] is not None:
        newline = _bool(spec["newline"], "fuzz.usb_cdc.newline")
    return max_size, newline


def _check_usb_cdc(root: dict[str, Any], fuzz: FuzzConfig) -> None:
    """``fuzz.mode: usb_cdc`` needs a configured CDC host."""
    devices = root.get("devices") or []
    if not isinstance(devices, list):
        raise ConfigError("fuzz.mode usb_cdc requires a devices entry of kind usb_cdc")
    hosts = [
        item
        for item in devices
        if isinstance(item, dict) and item.get("kind") == "usb_cdc"
    ]
    if not hosts:
        raise ConfigError("fuzz.mode usb_cdc requires a devices entry of kind usb_cdc")
    want = fuzz.peripheral
    if want is None:
        return
    if any(item.get("name") == want or item.get("peripheral") == want for item in hosts):
        return
    raise ConfigError(f"fuzz.peripheral {want!r} does not match a usb_cdc device")


def _check_bus_fuzz(root: dict[str, Any], fuzz: FuzzConfig) -> None:
    """``fuzz.mode: i2c`` or ``spi`` needs a configured bus device."""
    kind = fuzz.mode
    devices = root.get("devices") or []
    if not isinstance(devices, list):
        raise ConfigError(f"fuzz.mode {kind} requires a devices entry of kind {kind}")
    matched = [
        item
        for item in devices
        if isinstance(item, dict) and item.get("kind") == kind
    ]
    if not matched:
        raise ConfigError(f"fuzz.mode {kind} requires a devices entry of kind {kind}")
    want = fuzz.bus_name
    if want is None:
        return
    if any(item.get("name") == want or item.get("peripheral") == want for item in matched):
        return
    raise ConfigError(f"fuzz.{kind}.name {want!r} does not match a {kind} device")


def _parse_fuzz_buffer(raw: dict[str, Any]) -> FuzzBufferConfig:
    if "buffer" not in raw:
        raise ConfigError("fuzz.mode buffer requires fuzz.buffer")
    spec = _mapping(raw["buffer"], "fuzz.buffer")
    _check_keys(spec, _BUFFER_KEYS, "fuzz.buffer")
    address = parse_u32(spec.get("address"), what="fuzz.buffer.address")
    max_size = parse_int(spec.get("max_size"), what="fuzz.buffer.max_size")
    if not 1 <= max_size <= _MAX_FUZZ_BUFFER:
        raise ConfigError("fuzz.buffer.max_size must be between 1 and 16 MiB")
    if address + max_size > _ADDRESS_SPACE:
        raise ConfigError("fuzz buffer extends past the 32-bit address space")
    length_address = None
    if "length_address" in spec and spec["length_address"] is not None:
        length_address = parse_u32(spec["length_address"], what="fuzz.buffer.length_address")
    return FuzzBufferConfig(address=address, max_size=max_size, length_address=length_address)


def _parse_fuzz_uart(raw: dict[str, Any]) -> FuzzUartConfig:
    if "uart" not in raw:
        raise ConfigError("fuzz.mode uart requires fuzz.uart")
    spec = _mapping(raw["uart"], "fuzz.uart")
    _check_keys(spec, _UART_FUZZ_KEYS, "fuzz.uart")
    name = spec.get("name")
    if name is not None and (not isinstance(name, str) or not name):
        raise ConfigError("fuzz.uart.name must be a peripheral name")
    max_size = parse_int(spec.get("max_size"), what="fuzz.uart.max_size")
    if not 1 <= max_size <= _MAX_FUZZ_BUFFER:
        raise ConfigError("fuzz.uart.max_size must be between 1 and 16 MiB")
    return FuzzUartConfig(max_size=max_size, name=name)


def _optional_ge(raw: dict[str, Any], key: str, *, what: str, minimum: int) -> int | None:
    """Parse ``raw[key]`` when it is present and not null. ``None`` means unset."""
    if key not in raw or raw[key] is None:
        return None
    number = parse_int(raw[key], what=what)
    if number < minimum:
        raise ConfigError(f"{what} must be >= {minimum}")
    return number


def _parse_checkpoint(value: Any, *, mode: str) -> FuzzCheckpointConfig:
    if value is None:
        return FuzzCheckpointConfig()
    raw = _mapping(value, "fuzz.checkpoint")
    _check_keys(raw, _CHECKPOINT_KEYS, "fuzz.checkpoint")
    checkpoint_mode = raw.get("mode", "boot")
    if checkpoint_mode not in {"boot", "banner", "instructions"}:
        raise ConfigError("fuzz.checkpoint.mode must be 'boot', 'banner', or 'instructions'")
    if checkpoint_mode == "banner" and mode != "uart":
        raise ConfigError("fuzz.checkpoint mode banner requires fuzz.mode uart")
    idle = _optional_ge(
        raw, "idle_instructions", what="fuzz.checkpoint.idle_instructions", minimum=1
    )
    cap = _optional_ge(raw, "max_instructions", what="fuzz.checkpoint.max_instructions", minimum=1)
    count = _optional_ge(raw, "instructions", what="fuzz.checkpoint.instructions", minimum=1)
    contains = raw.get("contains")
    if checkpoint_mode == "boot":
        if idle is not None:
            raise ConfigError("fuzz.checkpoint mode boot does not use idle_instructions")
        if cap is not None:
            raise ConfigError("fuzz.checkpoint mode boot does not use max_instructions")
        if count is not None:
            raise ConfigError("fuzz.checkpoint mode boot does not use instructions")
    elif checkpoint_mode == "banner":
        if idle is None:
            raise ConfigError("fuzz.checkpoint mode banner requires idle_instructions")
        if count is not None:
            raise ConfigError(
                "fuzz.checkpoint mode banner does not use instructions; "
                "max_instructions is the warmup cap"
            )
    elif checkpoint_mode == "instructions":
        # ``instructions`` is the checkpoint itself, matching --serial-after:
        # retire this many instructions, then snapshot. max_instructions is
        # the banner cap and would name a second, conflicting count.
        if count is None:
            raise ConfigError("fuzz.checkpoint mode instructions requires instructions")
        if idle is not None:
            raise ConfigError("fuzz.checkpoint mode instructions does not use idle_instructions")
        if cap is not None:
            raise ConfigError(
                "fuzz.checkpoint mode instructions does not use max_instructions; "
                "set instructions to the retired-instruction count"
            )
    if contains is not None:
        if checkpoint_mode != "banner":
            raise ConfigError("fuzz.checkpoint.contains requires mode banner")
        if not isinstance(contains, str) or not contains:
            raise ConfigError("fuzz.checkpoint.contains must be a non-empty string")
        try:
            contains.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ConfigError("fuzz.checkpoint.contains must be ASCII") from exc
    return FuzzCheckpointConfig(
        mode=checkpoint_mode,
        idle_instructions=idle,
        max_instructions=cap,
        contains=contains,
        instructions=count,
    )


def _parse_exec(value: Any, *, mode: str) -> FuzzExecConfig:
    if value is None:
        return FuzzExecConfig()
    raw = _mapping(value, "fuzz.exec")
    _check_keys(raw, _EXEC_KEYS, "fuzz.exec")
    max_instructions = None
    if "max_instructions" in raw and raw["max_instructions"] is not None:
        max_instructions = parse_int(raw["max_instructions"], what="fuzz.exec.max_instructions")
        if max_instructions < 0:
            raise ConfigError("fuzz.exec.max_instructions must be >= 0")
    timeout_ms = None
    if "timeout_ms" in raw and raw["timeout_ms"] is not None:
        timeout_ms = parse_int(raw["timeout_ms"], what="fuzz.exec.timeout_ms")
        if timeout_ms < 0:
            raise ConfigError("fuzz.exec.timeout_ms must be >= 0")
    idle = None
    if "idle_instructions" in raw and raw["idle_instructions"] is not None:
        if mode not in {"uart", "usb_cdc", "i2c", "spi"}:
            raise ConfigError(
                "fuzz.exec.idle_instructions requires fuzz.mode uart, usb_cdc, i2c, or spi"
            )
        idle = parse_int(raw["idle_instructions"], what="fuzz.exec.idle_instructions")
        if idle < 0:
            raise ConfigError("fuzz.exec.idle_instructions must be >= 0")
        if idle == 0:
            idle = None
    return FuzzExecConfig(
        max_instructions=max_instructions,
        timeout_ms=timeout_ms,
        idle_instructions=idle,
    )


def _check_exec_limits(run: RunConfig, fuzz: FuzzConfig) -> None:
    """A testcase still needs a stop, including after ``fuzz.exec`` overrides."""
    timeout_ms = run.timeout_ms if fuzz.exec.timeout_ms is None else fuzz.exec.timeout_ms
    max_instructions = (
        run.max_instructions if fuzz.exec.max_instructions is None else fuzz.exec.max_instructions
    )
    if timeout_ms == 0 and max_instructions == 0:
        raise ConfigError("fuzz.exec leaves the run with no timeout and no instruction limit")
