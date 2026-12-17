# SPDX-License-Identifier: MIT
"""Machine: config, memory map, plugins, and one CPU backend.

This is the object researchers extend. It does not fetch firmware. Call
``load_image`` with bytes you are authorized to analyze (a raw bin, an ELF32,
or Intel HEX), or ``from_fixture`` for the synthetic programs shipped in-repo.
"""

from __future__ import annotations

import copy
import logging
from collections import deque
from pathlib import Path

from rehost.backends import (
    BKPT_VECTOR,
    SVC_VECTOR,
    UNTIL_NEVER,
    CpuBackend,
    MemAccess,
    create_backend,
)
from rehost.config import MachineConfig, load_config
from rehost.coverage import MAP_SIZE, edge_location
from rehost.errors import BackendError, ConfigError, MachineError
from rehost.image import LoadSegment, parse_firmware
from rehost.memory import PERM_READ, PERM_WRITE, MemoryMap, access_mask, pages_touched
from rehost.mmio_trace import OP_READ, OP_WRITE, MmioTraceWriter
from rehost.nvic import EXC_SYSTICK, REDIRECT, SKIP, STOP
from rehost.peripherals import create_peripheral
from rehost.peripherals.bitband import Bitband
from rehost.peripherals.stm32f4 import Rcc
from rehost.peripherals.systick import SysTick
from rehost.peripherals.timer import Timer
from rehost.peripherals.uart import Uart
from rehost.devstate import DeviceState
from rehost.dmapolicy import DmaPolicy
from rehost.irqpolicy import IrqPolicy
from rehost.poll import PollTracker
from rehost.result import (
    STATUS_FAULT,
    STATUS_HALTED,
    STATUS_LIMIT,
    STATUS_TIMEOUT,
    RunResult,
    TraceEntry,
)
from rehost.snapshot import SNAPSHOT_VERSION, Snapshot

logger = logging.getLogger(__name__)

# Retired-instruction tail kept for crash bucketing. The edge update matches
# CoverageMap.on_instruction for a 65536-byte map, including when no bitmap
# is attached, so a fuzz run and a later replay hash the same tail.
_RECENT_LIMIT = 8


def _sensitive_insn(first: int, second: int | None) -> bool:
    """True when the block must be single-stepped for this instruction.

    Exception return, SVC, and WFI/WFE change control flow inside the
    model. A block hook that lets Unicorn run them would miss the return
    or the NOP'd SVC.
    """
    if first in (0xBF20, 0xBF30) or (first & 0xFF00) == 0xDF00:
        return True
    # IT with a non-zero mask. NOP/YIELD/WFE/WFI/SEV use a zero mask.
    # The per-instruction hook has to see each predicated instruction,
    # including the ones Unicorn skips, via the block's end address.
    if (first & 0xFF00) == 0xBF00 and (first & 0xF) != 0:
        return True
    if (first & 0xFF87) in (0x4700, 0x4780) or (first & 0xFF00) == 0xBD00:
        return True
    if (first & 0xFF87) == 0x4687:
        return True
    return second is not None and (first & 0xFFD0) == 0xE890 and bool(second & (1 << 15))


def _contiguous_spans(pages: dict[int, int], page_size: int) -> list[tuple[int, int, int]]:
    """Merge neighboring pages that share a permission value.

    Returns ``(address, size, perms)`` in address order. ``pages`` maps a
    page start to the permission bits recorded for that page.
    """
    spans: list[tuple[int, int, int]] = []
    for start in sorted(pages):
        perms = pages[start]
        if spans and spans[-1][0] + spans[-1][1] == start and spans[-1][2] == perms:
            base, size, old = spans[-1]
            spans[-1] = (base, size + page_size, old)
        else:
            spans.append((start, page_size, perms))
    return spans


class Machine:
    """One rehosted target: a backend, a memory map, and peripheral plugins."""

    def __init__(self, config: MachineConfig, backend: CpuBackend | None = None) -> None:
        self.config = config
        self.backend = backend or create_backend(config.arch, cpu=config.cpu)
        regions = []
        for spec in config.memory:
            plugin = None
            if spec.peripheral:
                plugin = create_peripheral(
                    spec.peripheral,
                    name=spec.name,
                    base=spec.base,
                    size=spec.size,
                    config=spec.peripheral_config,
                    read_default=spec.read_default,
                )
            regions.append(spec.to_region(plugin))
        self.memory = MemoryMap(regions)
        self._peripherals = [
            region.peripheral for region in self.memory.regions if region.peripheral is not None
        ]
        self._by_name = {plugin.name: plugin for plugin in self._peripherals}
        # Only these have anything to do per instruction. A chip profile maps 60 or so plugins, and walking all
        # of them for every retired instruction was most of the cost of a run.
        self._clocked = [
            plugin
            for plugin in self._peripherals
            if isinstance(plugin, (SysTick, Timer, Uart)) or callable(getattr(plugin, "on_instructions", None))
        ]
        # Plugins that only have an on_instructions hook (the STM32 timers) are called straight, without the
        # type dispatch of _clock_plugin.
        self._clock_hooks = [
            plugin.on_instructions
            for plugin in self._clocked
            if not isinstance(plugin, (SysTick, Timer, Uart))
        ]
        self._clock_rest = [plugin for plugin in self._clocked if isinstance(plugin, (SysTick, Timer, Uart))]
        # Split once so the block hook does not isinstance() on every block.
        self._clock_systicks = [plugin for plugin in self._clock_rest if isinstance(plugin, SysTick)]
        self._clock_timers = [plugin for plugin in self._clock_rest if isinstance(plugin, Timer)]
        self._clock_uarts = [plugin for plugin in self._clock_rest if isinstance(plugin, Uart)]
        self._hz_readers = [
            plugin for plugin in self._peripherals if callable(getattr(plugin, "cpu_hz", None))
        ]
        self._peripheral_init = copy.deepcopy(
            {plugin.name: plugin.snapshot_state() for plugin in self._peripherals}
        )
        for plugin in self._peripherals:
            if isinstance(plugin, SysTick):
                # Instruction hooks are the clock. VAL reads must not also step.
                plugin.cpu_clock = True
            elif isinstance(plugin, Timer):
                plugin.cpu_clock = True
            elif isinstance(plugin, Uart):
                # After the init snapshot, so boot(reset) restores a clear latch
                # and raises again below.
                plugin.bind_rx_irq(self.inject_irq)
                plugin.bind_clock(self._cpu_hz)
            elif callable(getattr(plugin, "bind_rx_irq", None)):
                plugin.bind_rx_irq(self.inject_irq)
            elif isinstance(plugin, Bitband):
                plugin.bind(self._bitband_load_byte, self._bitband_store_byte)
        rcc = next((plugin for plugin in self._peripherals if isinstance(plugin, Rcc)), None)
        for plugin in self._peripherals:
            bind_rcc = getattr(plugin, "bind_rcc", None)
            if bind_rcc is not None:
                bind_rcc(rcc)
        for plugin in self._peripherals:
            bind_peripherals = getattr(plugin, "bind_peripherals", None)
            if bind_peripherals is not None:
                bind_peripherals(self._by_name)
        # DMA copies through this machine (an MMIO plugin, or RAM) and pends NVIC lines.
        for plugin in self._peripherals:
            bind_machine = getattr(plugin, "bind_machine", None)
            if bind_machine is not None:
                bind_machine(self)
        self._final_perms: dict[int, int] = {}
        self._hook_pages: set[int] = set()
        self._map_pages()
        for address, blob in config.seeds:
            try:
                self.backend.write_memory(address, blob)
            except BackendError as exc:
                raise MachineError(f"failed to seed {address:#x}") from exc
        self.poll = PollTracker(
            enabled=config.poll.enabled,
            threshold=config.poll.threshold,
        )
        # Remainder for virtual_us when instructions_per_us does not divide
        # the cycle rate. Reset at each run(); snapshotted with the CPU.
        self._cycle_acc = 0
        self._fast_pcs = None
        self._execution = config.run.execution
        self._use_insn = config.run.execution != "block"
        self._block_cache: dict[tuple[int, bytes], list[tuple[int, int, int, int | None]]] = {}
        self._retire_hook = None
        self._recent_pcs: deque[int] = deque(maxlen=_RECENT_LIMIT)
        self._recent_edges: deque[int] = deque(maxlen=_RECENT_LIMIT)
        self._edge_prev = 0
        self._halt_addresses = set(config.run.halt_addresses)
        self._fast_block_count = 0
        self._native = None
        self._mmio_owner: str | None = None
        self._mmio_writer: MmioTraceWriter | None = None
        self._mmio_seq = 0
        self._install_hooks()
        self.backend.ensure_system_control()
        self._image_loaded = False
        self._booted = False
        self._protected = False
        self._reason: str | None = None
        self._detail = ""
        self._instructions = 0
        self._trace: deque[TraceEntry] = deque(maxlen=config.run.trace_limit)
        self._trace_total = 0
        self._coverage: set[int] = set()
        self._coverage_map = None
        # CmpLog, or None. Attached only when a campaign asks for it, and
        # inactive except during that campaign's shadow run.
        self._cmplog = None
        self._rx_feed = None
        self._resets = 0
        self._silent_resets = 0
        # UART tx bytes observed at the previous reset. A later request with
        # no new byte is part of a silent streak.
        self._reset_tx_mark = 0
        # Host-side register model for ``inferred`` windows. None when the
        # map has no such window and ``run.regmodel`` is unset. Not guest
        # state: snapshot restore does not roll the classes, the cache, or
        # the data-stream cursors back. ``run`` rewinds those cursors.
        self._regmodel = None
        self._bind_regmodel()
        # Host-side IRQ and DMA policy. Not guest state: a snapshot restore
        # does not roll back which lines were kept or rejected, and it does
        # not rewind a DMA transfer that already completed in this process.
        # ``run`` clears the per-execution schedule. Both default off.
        self.irq_policy = IrqPolicy(enabled=config.run.irq_policy)
        self.dma_policy = DmaPolicy(enabled=config.run.dma_policy)
        # Host-side phases and the schedule that releases input relative to
        # them. Not guest state: a snapshot does not roll the catalog, the
        # kept schedule, or a stash back. ``run`` clears one execution.
        self.devstate = DeviceState(enabled=config.run.devstate)

    def _bind_regmodel(self) -> None:
        """Install the shared model when a file or an inferred window asks for it."""
        from rehost.peripherals.inferred import Inferred
        from rehost.regmodel import RegisterModel, load_model

        inferred = [plugin for plugin in self._peripherals if isinstance(plugin, Inferred)]
        path = self.config.run.regmodel
        if path is None and not inferred:
            return
        if path:
            model = load_model(path)
            model.online = self.config.run.regmodel_online
        else:
            model = RegisterModel(arch=self.config.arch, online=self.config.run.regmodel_online)
        self.attach_regmodel(model)

    def attach_regmodel(self, model, *, online: bool | None = None) -> None:
        """Bind ``model`` to every ``inferred`` window. Replaces a previous model."""
        from rehost.peripherals.inferred import Inferred

        inferred = [plugin for plugin in self._peripherals if isinstance(plugin, Inferred)]
        if not inferred:
            raise ConfigError(
                "a register model needs a peripheral: inferred region"
            )
        if online is not None:
            model.online = online
        model.arch = self.config.arch
        if self.config.arch.startswith("cortex"):
            model.bind_code(self._read_half, self._read_low_reg)
        else:
            model.consumer_hints = False
            model.code_reader = None
        for plugin in inferred:
            plugin.bind(model)
        self._regmodel = model

    @classmethod
    def from_path(cls, path: str | Path, backend: CpuBackend | None = None) -> Machine:
        return cls(load_config(path), backend=backend)

    @classmethod
    def from_fixture(cls, name: str, backend: CpuBackend | None = None) -> Machine:
        """Load a built-in synthetic fixture. No external firmware is read."""
        from rehost.fixtures import build_fixture, fixture_config_path

        machine = cls.from_path(fixture_config_path(name), backend=backend)
        machine.load_image(build_fixture(name))
        return machine

    @property
    def peripherals(self) -> list:
        return list(self._peripherals)

    @property
    def booted(self) -> bool:
        return self._booted

    def peripheral(self, name: str):
        try:
            return self._by_name[name]
        except KeyError as exc:
            known = ", ".join(sorted(self._by_name)) or "(none)"
            raise KeyError(f"no peripheral named {name!r}; have {known}") from exc

    def device(self, name: str):
        """A board-file device by its ``name`` (SPI NOR, SD card, LCD, TMC2209 on a GPIO pin pair)."""
        found = []
        for plugin in self._by_name.values():
            found += list(getattr(plugin, "devices", None) or [])
            found += [lcd.device for lcd in getattr(plugin, "lcds", None) or []]
            found += [link.device for link in getattr(plugin, "links", None) or []]
        for item in found:
            if getattr(item, "name", None) == name:
                return item
        known = ", ".join(sorted(str(getattr(item, "name", "?")) for item in found)) or "(none)"
        raise KeyError(f"no device named {name!r}; have {known}")

    def load_image(self, data: bytes, base: int | None = None) -> None:
        """Copy ``data`` into guest memory. The image is not fetched from anywhere.

        A raw buffer is one span at ``load.base``, or at ``base`` when that
        argument is passed. A little-endian ARM ELF32 is recognized by its
        magic and each ``PT_LOAD`` segment is written at ``p_paddr``. An
        Intel HEX record stream is written at the addresses in the records.
        ELF and HEX already name their addresses, so ``base`` is rejected
        for those two. A span that is not covered by the memory map raises
        ``MachineError`` and leaves the previous image flag unchanged when
        nothing was written.
        """
        if not isinstance(data, (bytes, bytearray)) or not data:
            raise MachineError("firmware image is empty")
        blob = bytes(data)
        kind, segments = parse_firmware(blob)
        if kind == "raw":
            load_at = self.config.load_base if base is None else base
            if load_at < 0 or load_at + len(blob) > 0x1_0000_0000:
                raise MachineError("firmware image does not fit in the 32-bit address space")
            segments = [LoadSegment(load_at, blob, "raw image")]
        elif base is not None:
            name = "ELF" if kind == "elf" else "Intel HEX"
            raise MachineError(f"{name} images carry their own load addresses; omit base")
        for segment in segments:
            self._require_segment(segment, wrap=kind != "raw")
        if self._protected:
            self._reprotect(writable=True)
        try:
            for segment in segments:
                try:
                    self.backend.write_memory(segment.address, segment.data)
                    self._mirror_flash_alias(segment.address, segment.data)
                except BackendError as exc:
                    if kind == "raw":
                        raise MachineError(
                            f"failed to write firmware at {segment.address:#x}: {exc}"
                        ) from exc
                    raise MachineError(
                        f"failed to write {segment.label} at {segment.address:#x}: {exc}"
                    ) from exc
        finally:
            if self._protected:
                self._reprotect(writable=False)
        if kind != "raw":
            placed = ", ".join(
                f"{segment.address:#x}+{len(segment.data):#x}" for segment in segments
            )
            logger.debug("loaded %s: %s", kind, placed)
        self._image_loaded = True
        self._booted = False

    def _mirror_flash_alias(self, address: int, data: bytes) -> None:
        """Copy bytes written into main flash onto the ``0x00000000`` alias.

        The alias is a second Unicorn mapping of the same RX bytes. Writes
        happen while the load window is still writable. A map with no
        ``flash_alias`` region, including fixtures whose flash is already at
        address 0, is left alone.
        """
        alias = None
        flash = None
        for region in self.memory.regions:
            if region.name == "flash_alias":
                alias = region
            elif region.name == "flash" and region.base == 0x08000000:
                flash = region
        if alias is None or flash is None or not data:
            return
        start = max(address, flash.base)
        end = min(address + len(data), flash.base + flash.size)
        if start >= end:
            return
        offset = start - address
        chunk = data[offset : offset + (end - start)]
        dest = alias.base + (start - flash.base)
        room = alias.base + alias.size - dest
        if room <= 0:
            return
        self.backend.write_memory(dest, chunk[:room])

    def _require_segment(self, segment: LoadSegment, *, wrap: bool) -> None:
        """Reject a span the memory map does not cover.

        Raw images keep the map's own error text. ELF and HEX name the
        segment as well, so a ``.data`` load address that missed flash is
        obvious.
        """
        try:
            self.memory.regions_covering(segment.address, len(segment.data))
        except MachineError as exc:
            if not wrap:
                raise
            raise MachineError(
                f"{segment.label} at {segment.address:#x} size {len(segment.data):#x} "
                f"falls outside the memory map: {exc}"
            ) from exc

    def boot(self, *, reset: bool = False) -> None:
        """Set SP and PC from the vector table or from ``boot.entry``.

        A second call is a no-op unless ``reset`` is true. Reset restores
        peripheral state captured at construction, clears NVIC and the core
        mode bits, and re-reads the boot PC. It does not reload the image,
        so SRAM keeps whatever the guest left there. ``boot.mode vector``
        uses ``vector_base`` on Cortex-M. ``boot.mode entry`` uses ``boot.sp``
        and ``boot.entry``. RV32 accepts ``entry`` only: there is no vector
        table, and ``sp`` / ``pc`` are the registers that are written.
        """
        if not self._image_loaded:
            raise MachineError("load an image before boot")
        if self._booted and not reset:
            return
        if reset:
            for plugin in self._peripherals:
                plugin.restore_state(copy.deepcopy(self._peripheral_init[plugin.name]))
            self.backend.reset_cpu_state()
            for plugin in self._peripherals:
                if isinstance(plugin, Uart):
                    plugin.raise_rx_if_needed()
        boot = self.config.boot
        if self.backend.boot_isa == "rv32":
            self._boot_rv32(boot)
        else:
            self._boot_cortexm(boot)
        self._booted = True

    def _boot_rv32(self, boot) -> None:
        """Load ``sp`` and ``pc`` for RV32. There is no vector table.

        ``x0`` stays zero. ``ra`` is cleared. The entry address is stored
        as given: RV32 has no Thumb bit, and a misaligned PC faults on fetch.
        """
        if boot.mode == "vector":
            raise MachineError(
                "RISC-V has no Cortex-M vector table; set boot.mode to entry "
                "with boot.sp and boot.entry"
            )
        if boot.sp is None or boot.entry is None:
            raise ConfigError("boot.mode entry requires boot.sp and boot.entry")
        self.backend.write_register("ra", 0)
        self.backend.write_register("sp", boot.sp)
        self.backend.write_register("pc", boot.entry)

    def _boot_cortexm(self, boot) -> None:
        """Thread mode, privileged, MSP selected, Thumb bit set."""
        if boot.mode == "vector":
            sp = self.read_u32(boot.vector_base)
            entry = self.read_u32(boot.vector_base + 4)
        else:
            if boot.sp is None or boot.entry is None:
                raise ConfigError("boot.mode entry requires boot.sp and boot.entry")
            sp = boot.sp
            entry = boot.entry
        # Writing CONTROL first makes the following SP write land in MSP when
        # a thread had PSP selected.
        self.backend.write_register("control", 0)
        self.backend.write_register("primask", 0)
        self.backend.write_register("basepri", 0)
        self.backend.write_register("faultmask", 0)
        # write_register clears SP[1:0]. An odd vector word or boot.sp
        # (Atollic ``_estack = ...FFFF``) becomes the word-aligned pointer
        # hardware would have loaded.
        self.backend.write_register("msp", sp)
        self.backend.write_register("sp", sp)
        self.backend.write_register("psp", 0)
        self.backend.write_register("lr", 0xFFFFFFFF)
        # EPSR.T. ``start`` also forces the Thumb bit on the entry address.
        self.backend.write_register("xpsr", 1 << 24)
        self.backend.write_register("pc", entry & ~1)
        if boot.mode == "vector":
            self.backend.set_vector_table(boot.vector_base)

    def attach_coverage(self, coverage) -> None:
        """Record AFL-style edges into ``coverage`` on later runs.

        ``coverage`` is a ``CoverageMap``, or None to stop recording. The map
        is not guest state: ``run`` clears it after a snapshot restore and
        before the first instruction, so one execution cannot leak hits into
        the next. ``run.collect_coverage`` still records the PC set when that
        flag is on; the bitmap is separate and only updated when attached.
        """
        self._coverage_map = coverage

    def attach_cmplog(self, cmplog) -> None:
        """Record comparison operands into ``cmplog`` on later runs.

        ``cmplog`` is a ``CmpLog``, or None to detach. Logging stays off
        until ``cmplog.active`` is set, so attaching it does not decode on
        an ordinary execution. The log is not guest state: ``run`` clears
        it at the start of a shadow run, and it is not part of the snapshot.
        """
        self._cmplog = cmplog

    def run(self) -> RunResult:
        """Execute until BKPT, a halt address, a fault, a timeout, or the instruction cap."""
        if not self._image_loaded:
            raise MachineError("load an image before run")
        if not self._booted:
            self.boot()
        self._apply_protection()
        self._reason = None
        self._detail = ""
        self._instructions = 0
        if self._regmodel is not None:
            self._regmodel.begin_execution()
        self.irq_policy.begin_execution()
        self.dma_policy.begin_execution()
        self.devstate.begin_execution(self)
        self._trace.clear()
        self._trace_total = 0
        self._coverage.clear()
        self._recent_pcs.clear()
        self._recent_edges.clear()
        self._edge_prev = 0
        self._resets = 0
        self._silent_resets = 0
        self._reset_tx_mark = self._uart_tx_len()
        self._cycle_acc = 0
        if self._coverage_map is not None:
            self._coverage_map.begin_run()
        if self._cmplog is not None and self._cmplog.active:
            self._cmplog.begin_run()
        self.backend.prepare_run()
        if self._execution == "block" and self.config.run.block_rejoin:
            # Each execution starts on the fast path. A sensitive block turns
            # the gate back on for itself.
            self._use_insn = False
            self.backend.set_insn_step(False)
        elif self._execution == "block" and self._use_insn:
            self.backend.set_insn_step(True)
        if self._execution == "block" and not self.config.run.block_rejoin:
            logger.warning(
                "run.block_rejoin is false: the first sensitive block keeps the rest of "
                "this run on the Python per-instruction path"
            )
        self._fast_block_count = 0
        timeout_us = self.config.run.timeout_ms * 1000
        timed_out = False
        self._mmio_mark()
        self._native_begin()
        try:
            pc = self.backend.read_register("pc")
            timed_out = self.backend.start(
                pc,
                until=UNTIL_NEVER,
                timeout_us=timeout_us,
                count=0,
            )
        except BackendError as exc:
            if self._reason is None:
                self._reason = STATUS_FAULT
                self._detail = str(exc)
        finally:
            self._native_end()
            self._mmio_flush()
        if self._reason is None and self.backend.cpu_fault:
            self._reason = STATUS_FAULT
            self._detail = self.backend.cpu_fault
        if self._reason is None:
            if timed_out:
                self._reason = STATUS_TIMEOUT
                self._detail = f"timeout after {self.config.run.timeout_ms} ms"
            elif (
                self.config.run.max_instructions
                and self._instructions >= self.config.run.max_instructions
            ):
                self._reason = STATUS_LIMIT
                self._detail = f"stopped after {self._instructions} instructions"
            else:
                self._reason = STATUS_HALTED
                self._detail = "reached until address"
        result = self._make_result()
        self.irq_policy.finish(result)
        return result

    def snapshot(self) -> Snapshot:
        """Capture registers, savable RAM, and peripheral plugin state."""
        prepare = getattr(self._native, "prepare_snapshot", None)
        if prepare is not None:
            prepare()
        memory: dict[str, bytes] = {}
        bases: dict[str, int] = {}
        for region in self.memory.savable():
            memory[region.name] = self.backend.read_memory(region.base, region.size)
            bases[region.name] = region.base
        peripherals = {
            plugin.name: copy.deepcopy(plugin.snapshot_state()) for plugin in self._peripherals
        }
        cpu_state = self.backend.snapshot_cpu_state()
        poll_state = self.poll.snapshot_state()
        if poll_state or self._cycle_acc:
            cpu_state = dict(cpu_state)
            if poll_state:
                cpu_state["poll"] = poll_state
            if self._cycle_acc:
                cpu_state["cycle_acc"] = self._cycle_acc
        snap = Snapshot(
            arch=self.config.arch,
            registers=self.backend.read_registers(),
            memory=memory,
            memory_base=bases,
            peripherals=peripherals,
            cpu=cpu_state,
        )
        if self._native is not None:
            self._native.remember_snapshot(snap)
        return snap

    def restore(self, snap: Snapshot) -> None:
        """Restore a snapshot onto this machine. The loaded image is left in place."""
        if snap.version != SNAPSHOT_VERSION:
            raise MachineError(f"unsupported snapshot version {snap.version}")
        if snap.arch != self.config.arch:
            raise MachineError(f"snapshot arch {snap.arch} does not match machine arch {self.config.arch}")
        expected = {region.name for region in self.memory.savable()}
        if set(snap.memory) != expected:
            raise MachineError(
                "snapshot regions "
                f"{sorted(snap.memory)} do not match savable regions {sorted(expected)}"
            )
        plugin_names = {plugin.name for plugin in self._peripherals}
        if set(snap.peripherals) != plugin_names:
            raise MachineError(
                "snapshot peripherals "
                f"{sorted(snap.peripherals)} do not match {sorted(plugin_names)}"
            )
        for name, blob in snap.memory.items():
            region = self.memory.get(name)
            if len(blob) != region.size:
                raise MachineError(
                    f"snapshot region {name} is {len(blob)} bytes, machine region is {region.size}"
                )
            base = snap.memory_base.get(name)
            if base is not None and base != region.base:
                raise MachineError(
                    f"snapshot region {name} base {base:#x} does not match {region.base:#x}"
                )
            try:
                if self._native is None or not self._native.restore_region(region.base, blob):
                    self.backend.write_memory(region.base, blob)
            except BackendError as exc:
                raise MachineError(f"failed to restore region {name}: {exc}") from exc
        for plugin in self._peripherals:
            plugin.restore_state(copy.deepcopy(snap.peripherals[plugin.name]))
        self.backend.write_registers(snap.registers)
        cpu_state = dict(snap.cpu)
        poll_state = cpu_state.pop("poll", None)
        self._cycle_acc = int(cpu_state.pop("cycle_acc", 0) or 0)
        self.backend.restore_cpu_state(cpu_state)
        self.poll.restore_state(poll_state if isinstance(poll_state, dict) else None)
        self._booted = True

    def inject_irq(self, irq: int) -> None:
        """Pend external IRQ ``irq``. Enable, priority, and masks still apply."""
        self.backend.inject_irq(irq)

    def request_stop(self, status: str, detail: str) -> None:
        """Stop at the next instruction boundary with ``status`` and ``detail``.

        A reason that is already set (a fault, a halt address) is kept.
        Used by the banner checkpoint, which is not a guest halt address.
        """
        if self._reason is None:
            self._reason = status
            self._detail = detail
        self.backend.stop()

    def read_memory(self, address: int, size: int) -> bytes:
        self.memory.regions_covering(address, size)
        try:
            return self.backend.read_memory(address, size)
        except BackendError as exc:
            raise MachineError(f"cannot read {size} bytes at {address:#x}") from exc

    def write_memory(self, address: int, data: bytes) -> None:
        """Write RAM. Peripheral windows are rejected; use ``write_mmio``."""
        self.ensure_ram(address, len(data))
        try:
            self.backend.write_memory(address, data)
        except BackendError as exc:
            raise MachineError(f"cannot write {len(data)} bytes at {address:#x}") from exc

    def read_u32(self, address: int) -> int:
        return int.from_bytes(self.read_memory(address, 4), "little")

    def write_u32(self, address: int, value: int) -> None:
        self.write_memory(address, (value & 0xFFFFFFFF).to_bytes(4, "little"))

    def ensure_ram(self, address: int, size: int) -> None:
        for region in self.memory.regions_covering(address, size):
            if region.peripheral is not None:
                raise MachineError(
                    f"address {address:#x} hits peripheral region {region.name!r}; "
                    "use write_mmio for plugin state"
                )
            if not region.perms & PERM_WRITE:
                raise MachineError(f"region {region.name!r} is not writable")

    def write_mmio(self, address: int, value: int, size: int) -> None:
        """Perform a plugin write, as a fuzzer MMIO script would."""
        plugin_region = self._plugin_region(address, size)
        if plugin_region is None:
            raise MachineError(f"no peripheral covers {address:#x} size {size}")
        masked = value & access_mask(size)
        plugin_region.peripheral.write(address - plugin_region.base, size, masked)
        try:
            self.backend.write_memory(address, masked.to_bytes(size, "little"))
        except BackendError as exc:
            raise MachineError(f"failed to mirror MMIO write at {address:#x}") from exc

    def read_mmio(self, address: int, size: int) -> int:
        """Perform a plugin read. This has the plugin's side effects."""
        plugin_region = self._plugin_region(address, size)
        if plugin_region is None:
            raise MachineError(f"no peripheral covers {address:#x} size {size}")
        return plugin_region.peripheral.read(address - plugin_region.base, size) & access_mask(size)

    def _map_pages(self) -> None:
        page = self.backend.page_size
        for region in self.memory.regions:
            for start in pages_touched(region.base, region.size, page):
                self._final_perms[start] = self._final_perms.get(start, 0) | region.perms
                if region.peripheral is not None:
                    self._hook_pages.add(start)
        # A bit-band alias is 32 MiB. Map and hook each contiguous run once
        # instead of once per page.
        self._spans = _contiguous_spans(self._final_perms, page)
        for start, size, perms in self._spans:
            # Writable until the image is loaded; ``run`` tightens this.
            self.backend.map_memory(start, size, perms | PERM_WRITE)

    def _install_hooks(self) -> None:
        if self._execution == "block" and self.config.run.svc_nop:
            logger.info(
                "run.svc_nop keeps the per-instruction hook; "
                "block execution would retire an SVC inside the block"
            )
            self._execution = "instruction"
            self._use_insn = True
        if self._execution == "block":
            if not self.backend.supports_block:
                raise ConfigError(
                    f"run.execution block is not available on the {self.config.arch} backend"
                )
            # The per-instruction gate is installed up front so every
            # translation can see it. On x86_64 it returns in C until a
            # block asks to be stepped. Otherwise it is the Python gate.
            # The native block hook replaces the Python one when it builds.
            if not self.backend.install_fast_gate(self._on_code):
                self.backend.hook_code(self._code_gate)
            from rehost.blockfast import BlockEngine
            from rehost.rustcore import RustEngine

            self._native = RustEngine.try_install(self)
            if self._native is None:
                self._native = BlockEngine.try_install(self)
            if self._native is None:
                self.backend.hook_block(self._on_block)
            else:
                self.backend.before_scs = self._native.before_mmio
                self.backend.after_scs = self._native.after_mmio
        else:
            self.backend.hook_code(self._on_code)
        self.backend.hook_interrupt(self._on_interrupt)
        self.backend.hook_unmapped(self._on_unmapped)
        self.backend.hook_prot(self._on_prot)
        page = self.backend.page_size
        owned = getattr(self._native, "owned_pages", None) or set()
        hooked = {start: 0 for start in self._hook_pages if start not in owned}
        for start, size, _perms in _contiguous_spans(hooked, page):
            end = start + size - 1
            self.backend.hook_memory_read(self._on_read, start, end)
            self.backend.hook_memory_write(self._on_write, start, end)

    def _apply_protection(self) -> None:
        if self._protected:
            return
        self._reprotect(writable=False)
        self._protected = True

    def _reprotect(self, *, writable: bool) -> None:
        for start, size, perms in self._spans:
            # Image load needs a temporary write window on execute-only flash.
            effective = perms | PERM_WRITE if writable else perms
            self.backend.protect_memory(start, size, effective)

    def _bitband_load_byte(self, address: int) -> int:
        """Byte a bit-band alias reads. Plugins win over plain RAM."""
        region = self.memory.region_at(address)
        if region is None:
            return self.config.unmapped.read_default & 0xFF
        peripheral = region.peripheral
        if peripheral is None:
            try:
                return self.backend.read_memory(address, 1)[0]
            except BackendError:
                return 0
        if isinstance(peripheral, Bitband):
            return 0
        return peripheral.read(address - region.base, 1) & 0xFF

    def _bitband_store_byte(self, address: int, value: int) -> None:
        """Read-modify-write one target byte for a bit-band store."""
        value &= 0xFF
        region = self.memory.region_at(address)
        if region is None:
            return
        peripheral = region.peripheral
        if isinstance(peripheral, Bitband):
            return
        if peripheral is not None:
            peripheral.write(address - region.base, 1, value)
        try:
            self.backend.write_memory(address, bytes([value]))
        except BackendError:
            return

    def _on_block(self, address: int, size: int) -> None:
        """Retire a basic block in one hook, or hand it to the instruction hook.

        Straight-line blocks are counted and clocked here, then Unicorn runs
        them with the per-instruction gate returning in C. A block that can
        return from an exception, execute SVC or WFI, hit a halt address, or
        cross the instruction cap turns that gate on and is stepped. Without
        ``block_rejoin`` that sticks for the rest of the run. With it, the
        next straight-line block turns the gate back off.
        """
        self._fast_pcs = None
        # Entry and exception return write PC from a hook. The next block is
        # the landing site. Fast blocks do not enter Python, so the check
        # lives here as well as in the stepping callback.
        if self.backend.check_redirect(address):
            return
        rejoin = self.config.run.block_rejoin
        if self._use_insn and not rejoin:
            return
        pcs = self._decode_block(address, size)
        if self._needs_step(pcs):
            # The gate was installed before translation, so the instructions
            # in this block see the new value.
            self._use_insn = True
            self.backend.set_insn_step(True)
            return
        if rejoin:
            self._use_insn = False
            self.backend.set_insn_step(False)
        self.backend.align_stack_pointers()
        self._fast_block(pcs)

    def _code_gate(self, address: int, size: int) -> None:
        """Per-instruction hook used only after a block asks for it."""
        if not self._use_insn:
            return
        self._on_code(address, size)

    def _needs_step(self, pcs: list[tuple[int, int, int, int | None]]) -> bool:
        limit = self.config.run.max_instructions
        if limit and self._instructions + len(pcs) > limit:
            return True
        for pc, _size, first, second in pcs:
            if pc in self._halt_addresses or _sensitive_insn(first, second):
                return True
        return False

    def _fast_block(self, pcs: list[tuple[int, int, int, int | None]]) -> None:
        self._fast_block_count += 1
        address, size, _first, _second = pcs[0]
        if address in self._halt_addresses:
            self._reason = STATUS_HALTED
            self._detail = f"halt address {address:#x}"
            self.backend.stop()
            return
        limit = self.config.run.max_instructions
        if limit and self._instructions >= limit:
            self._reason = STATUS_LIMIT
            self._detail = f"stopped after {self._instructions} instructions"
            self.backend.stop()
            return
        if self._consume_reset_request():
            return
        if self.devstate.enabled:
            self.devstate.consider_stash(self)
        if self.irq_policy.enabled:
            self.irq_policy.before_service(self, address)
        # The block's time is credited here, before it runs. A clock that a store inside the block turns on is
        # caught up by ``_on_write`` with the number of instructions left in this block.
        self._fast_pcs = pcs
        self._clock_peripherals(1)
        effect = self.backend.service_interrupts(address, size, fast=True)
        if effect == STOP or self.backend.cpu_fault:
            self._reason = STATUS_FAULT
            self._detail = self.backend.cpu_fault or "cpu fault"
            self.backend.stop()
            return
        if effect == REDIRECT:
            return
        if effect == SKIP or self._svc_nop(address):
            if self._svc_nop(address):
                self.backend.write_register("pc", (address + 2) | 1)
            self._instructions += 1
            self._note_retired(address)
            return
        if len(pcs) > 1:
            self._clock_peripherals(len(pcs) - 1)
        self._touch_fpu(pcs)
        self._retire_block(pcs)

    def _retire_block(self, pcs: list[tuple[int, int, int, int | None]]) -> None:
        """Count a straight-line block and update coverage.

        The fuzz hot path has no CmpLog, serial feed, or retire hook. That
        path updates the recent-edge tail and the bitmap without a Python
        call per instruction. Optional features keep the per-instruction
        loop, with the lookups hoisted out of it.
        """
        count = len(pcs)
        collect = self.config.run.collect_coverage
        cmplog = self._cmplog
        feed = self._rx_feed
        hook = self._retire_hook
        base = self._instructions
        # A span that cannot queue a byte or trip a quiet-time stop is one
        # counter update. The per-instruction call comes back when the block
        # crosses that threshold. The hook runs first so a mid-block stop
        # does not advance the feed past the instruction that stopped.
        if hook is not None:
            consume = getattr(hook, "consume_span", None)
            if consume is not None:
                taken = consume(count)
                hook = None
                if taken < count:
                    pcs = pcs[:taken]
                    count = taken
        if feed is not None and count:
            skip = getattr(feed, "skip_until", None)
            if skip is not None and skip(base + 1, count):
                feed = None
        if (
            not collect
            and feed is None
            and hook is None
            and (cmplog is None or not cmplog.active)
        ):
            self._instructions += count
            if count:
                self._note_block(pcs)
                coverage = self._coverage_map
                if coverage is not None:
                    coverage.record_block(pcs)
            return
        coverage = self._coverage_map
        cov_add = self._coverage.add if collect else None
        note = self._note_retired
        cmplog_on = cmplog is not None and cmplog.active
        for offset, (pc, insn_size, _insn, _rest) in enumerate(pcs, start=1):
            self._instructions = base + offset
            note(pc)
            if cov_add is not None:
                cov_add(pc)
            if coverage is not None:
                coverage.on_instruction(pc)
            if cmplog_on:
                cmplog.on_instruction(self, pc, insn_size)
            if feed is not None:
                feed.on_retired(self._instructions)
            if hook is not None:
                hook(self._instructions)
                if self._reason is not None:
                    self.backend.stop()
                    return

    def _note_block(self, pcs: list[tuple[int, int, int, int | None]]) -> None:
        """Same edge tail as ``_note_retired``, for a whole block.

        Only the last ``_RECENT_LIMIT`` addresses are stored. The running
        edge hash still walks the prefix, so the tail matches a
        per-instruction update.
        """
        count = len(pcs)
        edge_prev = self._edge_prev
        mask = MAP_SIZE - 1
        start = 0
        if count > _RECENT_LIMIT:
            start = count - _RECENT_LIMIT
            for index in range(start):
                pc = pcs[index][0]
                cur = ((pc >> 1) ^ (pc >> 17)) & mask
                edge_prev = cur >> 1
        recent_pcs = self._recent_pcs
        recent_edges = self._recent_edges
        for index in range(start, count):
            pc = pcs[index][0]
            recent_pcs.append(pc)
            cur = ((pc >> 1) ^ (pc >> 17)) & mask
            recent_edges.append(cur ^ edge_prev)
            edge_prev = cur >> 1
        self._edge_prev = edge_prev

    def _decode_block(self, address: int, size: int) -> list[tuple[int, int, int, int | None]]:
        try:
            blob = bytes(self.backend.read_memory(address, size))
        except BackendError:
            return [(address, size, 0, None)]
        cached = self._block_cache.get((address, blob))
        if cached is not None:
            return cached
        pcs: list[tuple[int, int, int, int | None]] = []
        offset = 0
        while offset + 1 < len(blob):
            first = int.from_bytes(blob[offset : offset + 2], "little")
            length = 4 if (first >> 11) >= 0x1D else 2
            second: int | None = None
            if length == 4 and offset + 4 <= len(blob):
                second = int.from_bytes(blob[offset + 2 : offset + 4], "little")
            elif length == 4:
                length = 2
            pcs.append((address + offset, length, first, second))
            offset += length
        if not pcs:
            pcs = [(address, max(size, 2), 0, None)]
        if len(self._block_cache) > 4096:
            self._block_cache.clear()
        self._block_cache[(address, blob)] = pcs
        return pcs

    def _touch_fpu(self, pcs: list[tuple[int, int, int, int | None]]) -> None:
        nvic = getattr(self.backend, "nvic", None)
        if nvic is None or not getattr(nvic, "fpu", False):
            return
        for _pc, size, first, _second in pcs:
            if size == 4 and (first & 0xFC00) == 0xEC00:
                nvic.on_fp_instruction()
                return

    def _read_half(self, address: int) -> int:
        return int.from_bytes(self.backend.read_memory(address & 0xFFFFFFFF, 2), "little")

    def _read_low_reg(self, index: int) -> int:
        try:
            if index == 15:
                return self.backend.read_register("pc")
            if index == 14:
                return self.backend.read_register("lr")
            if index == 13:
                return self.backend.read_register("sp")
            return self.backend.read_register(f"r{index}")
        except (BackendError, ValueError):
            return 0

    def _on_code(self, address: int, size: int) -> None:
        try:
            self._on_code_impl(address, size)
        finally:
            native = self._native
            # Rejoin can return to the native hook, which reads the shadow.
            # Mark it stale here. Publishing timers and the NVIC on every
            # stepped instruction made an IT loop slower than the Python
            # block hook; the next straight-line block publishes once.
            if native is not None and native.active and self.config.run.block_rejoin:
                native.sync_from_step()

    def _on_code_impl(self, address: int, size: int) -> None:
        # Guest writes to SP skip write_register. Clear the low bits before
        # the instruction and before exception entry. Only the Unicorn
        # backend tracks those bits this way.
        align = getattr(self.backend, "align_stack_pointers", None)
        if align is not None:
            align()
        if address in self._halt_addresses:
            self._reason = STATUS_HALTED
            self._detail = f"halt address {address:#x}"
            self.backend.stop()
            return
        limit = self.config.run.max_instructions
        if limit and self._instructions >= limit:
            self._reason = STATUS_LIMIT
            self._detail = f"stopped after {self._instructions} instructions"
            self.backend.stop()
            return
        if self._consume_reset_request():
            return
        if self.devstate.enabled:
            self.devstate.consider_stash(self)
        if self.irq_policy.enabled:
            self.irq_policy.before_service(self, address)
        self._clock_peripherals()
        effect = self.backend.service_interrupts(address, size)
        if effect == STOP or self.backend.cpu_fault:
            self._reason = STATUS_FAULT
            self._detail = self.backend.cpu_fault or "cpu fault"
            self.backend.stop()
            return
        if effect == REDIRECT:
            return
        if self._svc_nop(address):
            # Unicorn reports SVC only after it executes. Moving PC first
            # retires the listed immediate as a NOP.
            self.backend.write_register("pc", (address + 2) | 1)
        self._note_fp(address, size)
        self._instructions += 1
        self._note_retired(address)
        feed = self._rx_feed
        if feed is not None:
            feed.on_retired(self._instructions)
        hook = self._retire_hook
        if hook is not None:
            hook(self._instructions)
        if self.config.run.collect_coverage:
            self._coverage.add(address)
        coverage_map = self._coverage_map
        if coverage_map is not None:
            coverage_map.on_instruction(address)
        cmplog = self._cmplog
        if cmplog is not None:
            cmplog.on_instruction(self, address, size)

    def _consume_reset_request(self) -> bool:
        """Apply a pending AIRCR reset before this instruction retires.

        Returns True when the instruction should not execute. The request is
        raised from the store that wrote AIRCR, which has already retired.
        """
        request = self.backend.take_reset_request()
        if not request:
            return False
        if self.config.run.halt_on_reset:
            self._reason = STATUS_HALTED
            self._detail = request
            self.backend.stop()
            return True
        tx_len = self._uart_tx_len()
        if tx_len > self._reset_tx_mark:
            self._silent_resets = 0
        self._reset_tx_mark = tx_len
        self._silent_resets += 1
        cap = self.config.run.max_resets
        if cap and self._silent_resets > cap:
            self._reason = STATUS_HALTED
            self._detail = f"stopped after {cap} silent core resets ({request})"
            self.backend.stop()
            return True
        self._resets += 1
        self._apply_core_reset()
        logger.info(
            "core reset via %s; reset %d, continuing at %#010x",
            request,
            self._resets,
            self.backend.read_register("pc") & ~1,
        )
        return True

    def _apply_core_reset(self) -> None:
        """Same path as ``boot(reset=True)``, keeping the UART transcript.

        Peripheral registers, the RX queue, and the NVIC return to the
        construction snapshot. Bytes already accepted into ``tx`` stay: that
        buffer is the host's copy of what left the wire, not the shift
        register. SRAM is not reloaded.
        """
        kept = [
            (plugin, bytes(plugin.tx), plugin.tx_dropped)
            for plugin in self._peripherals
            if isinstance(plugin, Uart)
        ]
        self.boot(reset=True)
        for plugin, tx, dropped in kept:
            plugin.tx = bytearray(tx)
            plugin.tx_dropped = dropped
        if self.backend.boot_isa == "rv32":
            return
        # ``boot`` stores an even PC. ``start`` sets the Thumb bit for the
        # initial entry. A redirect from this hook has to set it itself,
        # matching exception entry.
        pc = self.backend.read_register("pc")
        self.backend.write_register("pc", pc | 1)
        xpsr = self.backend.read_register("xpsr")
        self.backend.write_register("xpsr", xpsr | (1 << 24))

    def _uart_tx_len(self) -> int:
        return sum(len(plugin.tx) for plugin in self._peripherals if isinstance(plugin, Uart))

    def _svc_nop(self, address: int) -> bool:
        """True when this halfword is an SVC immediate listed in ``run.svc_nop``."""
        if self.backend.boot_isa == "rv32":
            return False
        immediates = self.config.run.svc_nop
        if not immediates:
            return False
        try:
            half = int.from_bytes(self.backend.read_memory(address, 2), "little")
        except BackendError:
            return False
        return (half & 0xFF00) == 0xDF00 and (half & 0xFF) in immediates

    def _clock_peripherals(self, steps: int = 1) -> None:
        """Step SysTick, timers, and UART IRQ edges before this instruction.

        They use the NVIC pending bits the backend already delivers. A UART
        with no ``rx_irq`` contributes no RX edge. TXE / TC edges pend only
        when ``cr1_offset`` (or ``tx_complete_mask``) is set and the matching
        enable is on. A timer that is stopped or still inside its period
        contributes nothing. ``steps`` is 1 in the per-instruction hook and
        the length of a basic block in the fast path. Virtual cycles scale
        SysTick and DWT, not the UART phase, which still moves once per
        instruction.
        """
        if steps <= 0 or self._hold_clocks():
            return
        cycles = self._cycle_count(steps)
        inject = self.inject_irq
        for hook in self._clock_hooks:
            irq = hook(steps, cycles)
            if isinstance(irq, int):
                inject(irq)
        for plugin in self._clock_systicks:
            if plugin.consume_cpu_tick(cycles):
                self.backend.pend_exception(EXC_SYSTICK)
        for plugin in self._clock_timers:
            irq = plugin.consume_cpu_tick(steps)
            if irq is not None:
                inject(irq)
        for plugin in self._clock_uarts:
            self._clock_uart(plugin, steps, cycles)

    def _clock_uart(self, plugin, steps: int, cycles: int) -> None:
        """One UART's instruction tick: RX edge, transmitter, then bus devices."""
        irq = plugin.take_rx_irq_edge()
        if irq is not None:
            self.inject_irq(irq)
        plugin.advance_tx(steps)
        if plugin.serial_devices:
            plugin.tick_serial(steps, cycles)

    def _clock_plugin(self, plugin, steps: int, cycles: int) -> None:
        """Advance one plugin by ``steps`` retired instructions (``cycles`` virtual cycles)."""
        if isinstance(plugin, SysTick):
            if plugin.consume_cpu_tick(cycles):
                self.backend.pend_exception(EXC_SYSTICK)
        elif isinstance(plugin, Timer):
            irq = plugin.consume_cpu_tick(steps)
            if irq is not None:
                self.inject_irq(irq)
        elif isinstance(plugin, Uart):
            self._clock_uart(plugin, steps, cycles)
        else:
            hook = getattr(plugin, "on_instructions", None)
            if hook is None:
                return
            irq = hook(steps, cycles)
            if isinstance(irq, int):
                self.inject_irq(irq)

    def _catch_up_started_clock(self, plugin, was_active: bool) -> None:
        """A store inside a fast block just turned a clock on: count the rest of the block for it.

        Block execution credits a block's time when the block starts, so a timer
        or SysTick enabled by the 5th instruction would otherwise miss the
        instructions after it, which per-instruction execution counts. The
        program counter in the write hook is the storing instruction.
        """
        pcs = self._fast_pcs
        native = self._native
        if pcs is None and native is not None and native.state.contents.in_fast_block:
            pcs = native.fast_pcs()
        if pcs is None or was_active:
            return
        active = getattr(plugin, "clock_active", None)
        if active is None or not active() or self._hold_clocks():
            return
        try:
            pc = self.backend.read_register("pc") & ~1
        except BackendError:
            return
        index = next((i for i, item in enumerate(pcs) if item[0] == pc), None)
        if index is None:
            return
        remaining = len(pcs) - index - 1
        if remaining > 0:
            self._clock_plugin(plugin, remaining, self._cycle_peek(remaining))

    def _cycle_peek(self, steps: int) -> int:
        """Cycles for ``steps`` instructions without moving the shared virtual-cycle remainder."""
        clock = self.config.clock
        if clock.virtual_us:
            return (self._cycle_acc + steps * self._cpu_hz()) // (1_000_000 * clock.instructions_per_us)
        return clock.cycles_per_instruction * steps

    def _hold_clocks(self) -> bool:
        """True when virtual time should not move inside a handler.

        A timer whose period is shorter than its ISR, counted in virtual
        microseconds, otherwise wraps again before the handler returns and
        the thread never runs. Holding the advance while any exception is
        active leaves one pending event for the thread, which is the
        coalesced hardware behaviour at this time scale.
        """
        clock = self.config.clock
        hold = clock.virtual_us if clock.hold_in_handler is None else clock.hold_in_handler
        if not hold:
            return False
        nvic = getattr(self.backend, "nvic", None)
        if nvic is None:
            return False
        return bool(nvic.active)

    def _cycle_count(self, steps: int) -> int:
        clock = self.config.clock
        if clock.virtual_us:
            self._cycle_acc += steps * self._cpu_hz()
            denom = 1_000_000 * clock.instructions_per_us
            cycles = self._cycle_acc // denom
            self._cycle_acc %= denom
            return cycles
        return clock.cycles_per_instruction * steps

    def _cpu_hz(self) -> int:
        for plugin in self._hz_readers:
            value = int(plugin.cpu_hz())
            if value > 0:
                return value
        return self.config.clock.cpu_hz

    def _note_fp(self, address: int, size: int) -> None:
        """Lazy-stack and set FPCA before a coprocessor instruction runs."""
        nvic = getattr(self.backend, "nvic", None)
        if nvic is None or not getattr(nvic, "fpu", False) or size != 4:
            return
        try:
            first = int.from_bytes(self.backend.read_memory(address, 2), "little")
        except BackendError:
            return
        if (first & 0xFC00) == 0xEC00:
            nvic.on_fp_instruction()

    def _on_interrupt(self, vector: int) -> None:
        # A halt address or an instruction cap already recorded in the code
        # hook wins. The RISC-V backend reports EBREAK from that same hook.
        if self._reason is not None:
            self.backend.stop()
            return
        if vector == BKPT_VECTOR and self.config.run.halt_on_bkpt:
            self._reason = STATUS_HALTED
            self._detail = "bkpt"
            self.backend.stop()
            return
        if vector == SVC_VECTOR:
            self.backend.take_svc()
            if self.backend.cpu_fault:
                self._reason = STATUS_FAULT
                self._detail = self.backend.cpu_fault
                self.backend.stop()
            return
        self._reason = STATUS_FAULT
        self._detail = self.backend.cpu_fault or f"exception {vector}"
        self.backend.stop()

    def _native_begin(self) -> None:
        if self._native is not None and self._execution == "block":
            self._native.begin_run()

    def _native_end(self) -> None:
        native = self._native
        if native is not None and native.active:
            native.end_run()

    @property
    def fast_block_count(self) -> int:
        """Straight-line blocks retired without the per-instruction hook."""
        extra = 0
        native = self._native
        if native is not None:
            extra = int(native.state.contents.fast_blocks)
        return self._fast_block_count + extra

    def _on_read(self, address: int, size: int, _value: int) -> None:
        native = self._native
        if native is not None and native.active:
            native.before_mmio()
        try:
            self._on_read_body(address, size, _value)
        finally:
            if native is not None and native.active:
                native.after_mmio()

    def _note_fast_mmio_fallback(self, address: int) -> None:
        """Count a fast-block MMIO access that reached Python.

        The Rust core handles the accesses it models, including bit-band
        aliases of those devices and of RAM. What remains is the slow
        per-access callback. Stepped blocks are the explicit instruction
        path and are not counted here.
        """
        native = self._native
        if native is None or not getattr(native, "active", False):
            return
        note = getattr(native, "note_mmio_fallback", None)
        if note is None:
            return
        fast = getattr(native, "in_fast_block", None)
        if fast is None or not fast():
            return
        note(address)

    def _on_read_body(self, address: int, size: int, _value: int) -> None:
        self._note_fast_mmio_fallback(address)
        if size not in (1, 2, 4):
            logger.info("unsupported MMIO read size %d at %#x", size, address)
            self.backend.write_memory(address, bytes(size))
            self._record("read", address, size, 0)
            return
        region = self._plugin_region(address, size)
        if region is None:
            return
        peripheral = region.peripheral
        peripheral.last_modeled = True
        note = getattr(peripheral, "note_context", None)
        if note is not None:
            note(self._guest_pc())
        result = peripheral.read(address - region.base, size) & access_mask(size)
        if self.poll.enabled:
            try:
                pc = self.backend.read_register("pc") & ~1
            except BackendError:
                pc = 0
            region_base = region.base

            def describe(offset: int, bit: int | None, _base: int = region_base) -> str:
                return peripheral.describe_access(offset - _base, bit)

            updated = self.poll.observe_read(
                pc=pc,
                address=address,
                size=size,
                value=result,
                modeled=bool(peripheral.last_modeled),
                describe=describe,
                read_half=self._read_half,
                read_reg=self._read_low_reg,
            )
            if updated != result:
                peripheral.accept_poll(address - region.base, size, updated)
                result = updated
        self._record("read", address, size, result)
        # Unicorn 2 invokes this hook before the load retires, so the bytes
        # written here are the value the instruction observes.
        self.backend.write_memory(address, result.to_bytes(size, "little"))

    def _on_write(self, address: int, size: int, value: int) -> None:
        native = self._native
        if native is not None and native.active:
            native.before_mmio()
        try:
            self._on_write_body(address, size, value)
        finally:
            if native is not None and native.active:
                native.after_mmio()

    def _on_write_body(self, address: int, size: int, value: int) -> None:
        self._note_fast_mmio_fallback(address)
        if size not in (1, 2, 4):
            logger.info("unsupported MMIO write size %d at %#x", size, address)
            self._record("write", address, size, value)
            return
        region = self._plugin_region(address, size)
        if region is None:
            return
        masked = value & access_mask(size)
        plugin = region.peripheral
        note = getattr(plugin, "note_context", None)
        if note is not None:
            note(self._guest_pc())
        native_fast = (
            self._native is not None and self._native.active and self._native.state.contents.in_fast_block
        )
        if self._fast_pcs is not None or native_fast:
            was_active = bool(getattr(plugin, "clock_active", lambda: True)())
            plugin.write(address - region.base, size, masked)
            self._catch_up_started_clock(plugin, was_active)
        else:
            plugin.write(address - region.base, size, masked)
        if self.dma_policy.enabled:
            self.dma_policy.on_write(self, address, size, masked)
        if self.devstate.enabled:
            self.devstate.on_write(self, address, size, masked)
        if self.poll.enabled:
            self.poll.observe_write(address, size)
        self._record("write", address, size, masked)

    def _on_prot(self, access: MemAccess) -> bool:
        label = {
            "read_prot": "read",
            "write_prot": "write",
            "fetch_prot": "fetch",
        }.get(access.kind, access.kind)
        self._reason = STATUS_FAULT
        self._detail = f"prot {label} at {access.address:#x} size {access.size}"
        self._record(f"prot_{label}", access.address, access.size, access.value)
        return False

    def _note_retired(self, address: int) -> None:
        """Remember one retired instruction for the crash fingerprint.

        ``cur`` and ``prev`` follow ``CoverageMap.on_instruction``. Keeping
        the tail here, and not only in the bitmap, means a run with no
        coverage map still buckets the same way as a fuzz iteration.
        """
        self._recent_pcs.append(address)
        cur = edge_location(address, MAP_SIZE - 1)
        index = cur ^ self._edge_prev
        self._edge_prev = cur >> 1
        self._recent_edges.append(index)
        if self.irq_policy.enabled:
            self.irq_policy.note_retired(self, address)

    def _on_unmapped(self, access: MemAccess) -> bool:
        if access.kind == "fetch_unmapped":
            self._reason = STATUS_FAULT
            self._detail = f"unmapped fetch at {access.address:#x}"
            return False
        policy = self.config.unmapped
        if policy.action != "log":
            self._reason = STATUS_FAULT
            self._detail = (
                f"unmapped {access.kind} at {access.address:#x} size {access.size}"
            )
            return False
        if policy.log:
            logger.info(
                "unmapped %s at %#x size %d",
                access.kind,
                access.address,
                access.size,
            )
        page = self.backend.page_size
        start = access.address & ~(page - 1)
        if start not in self._final_perms:
            self.backend.map_memory(start, page, PERM_READ | PERM_WRITE)
            word = (policy.read_default & 0xFFFFFFFF).to_bytes(4, "little")
            self.backend.write_memory(start, word * (page // 4))
            self._final_perms[start] = PERM_READ | PERM_WRITE
        self._record(access.kind, access.address, access.size, policy.read_default)
        return True

    def _plugin_region(self, address: int, size: int):
        region = self.memory.region_at(address)
        if region is None or region.peripheral is None:
            return None
        if not region.contains_access(address, size):
            logger.info(
                "MMIO access at %#x size %d is not contained in %s",
                address,
                size,
                region.name,
            )
            return None
        return region

    def _record(self, kind: str, address: int, size: int, value: int) -> None:
        masked = value & 0xFFFFFFFF
        if size in (1, 2, 4):
            masked &= access_mask(size)
        self._note_mmio(kind, address, size, masked)
        push = getattr(self._native, "push_trace", None) if self._native is not None else None
        if push is not None and getattr(self._native, "trace_on", False):
            push(kind, address, size, masked)
            return
        self._trace_total += 1
        self._trace.append(TraceEntry(kind=kind, address=address, size=size, value=masked))

    def _ensure_mmio_trace(self) -> None:
        if self._mmio_owner is not None:
            return
        path = self.config.run.mmio_trace
        if not path:
            return
        native = self._native
        opener = getattr(native, "open_mmio_trace", None)
        if opener is not None:
            if opener(path) != 0:
                raise MachineError(f"cannot open MMIO trace {path}")
            self._mmio_owner = "rust"
            return
        try:
            self._mmio_writer = MmioTraceWriter(path)
        except OSError as exc:
            raise MachineError(f"cannot open MMIO trace {path}: {exc}") from exc
        self._mmio_owner = "python"

    def _mmio_mark(self) -> None:
        self._ensure_mmio_trace()
        if self._mmio_owner is None:
            return
        self._mmio_seq += 1
        if self._mmio_owner == "rust":
            self._native.mmio_mark(self._mmio_seq)
        elif self._mmio_writer is not None:
            self._mmio_writer.mark(self._mmio_seq)

    def _mmio_flush(self) -> None:
        if self._mmio_owner == "rust" and self._native is not None:
            flush = getattr(self._native, "mmio_flush", None)
            if flush is not None:
                flush()
        elif self._mmio_writer is not None:
            self._mmio_writer.flush()

    def _guest_pc(self) -> int:
        try:
            pc = int(self.backend.read_register("pc"))
        except BackendError:
            return 0
        if self.config.arch.startswith("cortex"):
            pc &= ~1
        return pc & 0xFFFFFFFF

    def _native_instructions(self) -> int | None:
        """Live retired count from a C block hook, when that hook is installed."""
        native = self._native
        if native is None:
            return None
        state = getattr(native, "state", None)
        contents = getattr(state, "contents", None)
        raw = getattr(contents, "instructions", None)
        if raw is None or callable(raw):
            return None
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None

    def _logical_insn(self, pc: int) -> int:
        total = self._native_instructions()
        if total is None:
            total = self._instructions
        pcs = self._fast_pcs
        if not pcs:
            return total
        cortex = self.config.arch.startswith("cortex")
        want = pc & ~1 if cortex else pc
        for index, entry in enumerate(pcs):
            addr = entry[0] & ~1 if cortex else entry[0]
            if addr == want:
                start = total - len(pcs)
                if start >= 0:
                    return start + index + 1
                break
        return total

    def _note_mmio(self, kind: str, address: int, size: int, value: int) -> None:
        """Append one peripheral access when tracing is on.

        Rust-modeled accesses are recorded from the native hook and do not
        reach this method. Python-modeled accesses, including the system
        control block when the core handed it back, do.
        """
        if self._mmio_owner is None or kind not in ("read", "write"):
            return
        if size in (1, 2, 4):
            value &= access_mask(size)
        value &= 0xFFFFFFFF
        write = kind == "write"
        native = self._native
        if self._mmio_owner == "rust" and native is not None:
            if native.in_fast_block():
                native.mmio_note_engine(write, address, size, value)
            else:
                pc = self._guest_pc()
                native.mmio_note_at(write, address, size, value, pc, self._logical_insn(pc))
            return
        pc = self._guest_pc()
        writer = self._mmio_writer
        if writer is None:
            return
        writer.write_access(
            self._logical_insn(pc),
            pc,
            address,
            value,
            size,
            OP_WRITE if write else OP_READ,
        )

    def _make_result(self) -> RunResult:
        registers = self.backend.read_registers()
        coverage = tuple(sorted(self._coverage)) if self.config.run.collect_coverage else None
        return RunResult(
            status=self._reason or STATUS_FAULT,
            detail=self._detail,
            pc=registers.get("pc", 0),
            sp=registers.get("sp", 0),
            # Cortex-M reports ``lr``. RV32 has ``ra`` and no ``lr`` name.
            lr=registers.get("lr", registers.get("ra", 0)),
            registers=registers,
            instructions=self._instructions,
            trace=tuple(self._trace),
            trace_total=self._trace_total,
            coverage=coverage,
            recent_pcs=tuple(self._recent_pcs),
            recent_edges=tuple(self._recent_edges),
            resets=self._resets,
        )
