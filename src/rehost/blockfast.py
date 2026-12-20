# SPDX-License-Identifier: MIT
"""Native Cortex-M block hook.

The pure-Python block hook crosses into the interpreter on every basic block.
When this module can compile ``native/blockfast.c``, Unicorn calls that
library instead and only comes back for a stepped block, a fault, or a clock
edge that has to be delivered. ``JIG_NATIVE_BLOCK=0`` keeps the Python path.
Both paths update the same coverage bitmap, instruction count, and peripheral
clocks.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import subprocess
import tempfile
import weakref
from pathlib import Path

logger = logging.getLogger(__name__)

_MAX_INSNS = 160
_MAX_TIM = 24
_MAX_GTIMER = 4
_MAX_HALT = 64
_MAX_RX = 8
_MAX_RAM = 4
_RETIRE_UNLIMITED = (1 << 64) - 1
_KIND_EXC = 1

_LIB = None
_LIB_TRIED = False


class TimSlot(ctypes.Structure):
    _fields_ = [
        ("present", ctypes.c_uint32),
        ("cen", ctypes.c_uint32),
        ("bits32", ctypes.c_uint32),
        ("irq", ctypes.c_int32),
        ("acc", ctypes.c_uint64),
        ("cpu_hz", ctypes.c_uint32),
        ("tim_hz", ctypes.c_uint32),
        ("psc", ctypes.c_uint32),
        ("arr", ctypes.c_uint32),
        ("cnt", ctypes.c_uint32),
        ("sr", ctypes.c_uint32),
        ("dier", ctypes.c_uint32),
        ("ccr", ctypes.c_uint32 * 4),
        ("cnt_written", ctypes.c_uint32),
        ("sr_written", ctypes.c_uint32),
    ]


class GTimerSlot(ctypes.Structure):
    _fields_ = [
        ("present", ctypes.c_uint32),
        ("enabled", ctypes.c_uint32),
        ("div", ctypes.c_uint32),
        ("tick_every", ctypes.c_uint32),
        ("event_mask", ctypes.c_uint32),
        ("irq", ctypes.c_int32),
        ("cr", ctypes.c_uint32),
        ("dier", ctypes.c_uint32),
        ("sr", ctypes.c_uint32),
        ("cnt", ctypes.c_uint32),
        ("arr", ctypes.c_uint32),
        ("ccr", ctypes.c_uint32 * 8),
        ("ccr_count", ctypes.c_uint32),
        ("enable_bit", ctypes.c_uint32),
        ("update_bit", ctypes.c_uint32),
        ("events", ctypes.c_uint32),
        ("sr_written", ctypes.c_uint32),
        ("cnt_written", ctypes.c_uint32),
    ]


class SystickSlot(ctypes.Structure):
    _fields_ = [
        ("present", ctypes.c_uint32),
        ("ctrl", ctypes.c_uint32),
        ("load", ctypes.c_uint32),
        ("val", ctypes.c_uint32),
        ("countflag", ctypes.c_uint32),
        ("irq_pending", ctypes.c_uint32),
    ]


class DwtSlot(ctypes.Structure):
    _fields_ = [
        ("present", ctypes.c_uint32),
        ("ena", ctypes.c_uint32),
        ("cyccnt", ctypes.c_uint32),
    ]


class RamWin(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("ngranules", ctypes.c_uint32),
        ("used", ctypes.c_uint32),
        ("baseline", ctypes.c_uint64),
        ("dirty", ctypes.c_uint64),
    ]


class JigState(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("uc", ctypes.c_uint64),
        ("fn_mem_read", ctypes.c_uint64),
        ("fn_mem_write", ctypes.c_uint64),
        ("fn_reg_read", ctypes.c_uint64),
        ("fn_reg_write", ctypes.c_uint64),
        ("slow_cb", ctypes.c_uint64),
        ("pend_cb", ctypes.c_uint64),
        ("step_cb", ctypes.c_uint64),
        ("cb_user", ctypes.c_uint64),
        ("gate", ctypes.c_uint64),
        ("coverage", ctypes.c_uint64),
        ("cache", ctypes.c_uint64),
        ("instructions", ctypes.c_uint64),
        ("fast_blocks", ctypes.c_uint64),
        ("slow_blocks", ctypes.c_uint64),
        ("max_instructions", ctypes.c_uint64),
        ("cycle_acc", ctypes.c_uint64),
        ("retire_budget", ctypes.c_uint64),
        ("retire_consumed", ctypes.c_uint64),
        ("armed", ctypes.c_uint32),
        ("use_insn", ctypes.c_uint32),
        ("block_rejoin", ctypes.c_uint32),
        ("clock_hot", ctypes.c_uint32),
        ("uart_hot", ctypes.c_uint32),
        ("defer_retire", ctypes.c_uint32),
        ("fpu", ctypes.c_uint32),
        ("hold_cfg", ctypes.c_uint32),
        ("in_handler", ctypes.c_uint32),
        ("virtual_us", ctypes.c_uint32),
        ("cpi", ctypes.c_uint32),
        ("cpu_hz", ctypes.c_uint32),
        ("denom", ctypes.c_uint32),
        ("reset_request", ctypes.c_uint32),
        ("fault", ctypes.c_uint32),
        ("it_end", ctypes.c_uint32),
        ("many_halts", ctypes.c_uint32),
        ("cov_mask", ctypes.c_uint32),
        ("cov_prev", ctypes.c_uint32),
        ("edge_prev", ctypes.c_uint32),
        ("recent_len", ctypes.c_uint32),
        ("redirect_valid", ctypes.c_uint32),
        ("redirect_pc", ctypes.c_uint32),
        ("in_fast_block", ctypes.c_uint32),
        ("block_n", ctypes.c_uint32),
        ("restoring", ctypes.c_uint32),
        ("nrx", ctypes.c_uint32),
        ("nhalt", ctypes.c_uint32),
        ("ntim", ctypes.c_uint32),
        ("ngtimer", ctypes.c_uint32),
        ("nsystick", ctypes.c_uint32),
        ("ndwt", ctypes.c_uint32),
        ("nram", ctypes.c_uint32),
        ("reg_sp", ctypes.c_uint32),
        ("reg_msp", ctypes.c_uint32),
        ("reg_psp", ctypes.c_uint32),
        ("reg_xpsr", ctypes.c_uint32),
        ("reg_primask", ctypes.c_uint32),
        ("reg_basepri", ctypes.c_uint32),
        ("reg_faultmask", ctypes.c_uint32),
        ("prigroup", ctypes.c_uint32),
        ("nmi_pending", ctypes.c_uint32),
        ("pendsv_pending", ctypes.c_uint32),
        ("systick_pending", ctypes.c_uint32),
        ("ext_pending_count", ctypes.c_uint32),
        ("nactive", ctypes.c_uint32),
        ("recent_pc", ctypes.c_uint32 * 8),
        ("recent_edge", ctypes.c_uint32 * 8),
        ("block_pc", ctypes.c_uint32 * _MAX_INSNS),
        ("rx_base", ctypes.c_uint32 * _MAX_RX),
        ("rx_end", ctypes.c_uint32 * _MAX_RX),
        ("halts", ctypes.c_uint32 * _MAX_HALT),
        ("tims", TimSlot * _MAX_TIM),
        ("gtimers", GTimerSlot * _MAX_GTIMER),
        ("systick", SystickSlot),
        ("dwt", DwtSlot),
        ("rams", RamWin * _MAX_RAM),
        ("ext_pending", ctypes.c_uint8 * 256),
        ("ext_enabled", ctypes.c_uint8 * 256),
        ("ext_prio", ctypes.c_uint8 * 256),
        ("active", ctypes.c_uint8 * 272),
        ("shpr", ctypes.c_uint8 * 16),
        ("shadow_live", ctypes.c_uint32),
        ("shadow_stale", ctypes.c_uint32),
        ("in_it", ctypes.c_uint32),
        ("sync_cb", ctypes.c_uint64),
    ]


def _source_path() -> Path:
    return Path(__file__).resolve().parent / "native" / "blockfast.c"


def _cache_path(source: Path) -> Path:
    digest = hashlib.sha256(source.read_bytes()).hexdigest()[:16]
    root = os.environ.get("XDG_CACHE_HOME")
    base = Path(root) if root else Path.home() / ".cache"
    return base / "jig" / f"blockfast-{digest}.so"


def _compile(source: Path, dest: Path) -> bool:
    dest.parent.mkdir(parents=True, exist_ok=True)
    compiler = os.environ.get("CC", "cc")
    fd, tmp_name = tempfile.mkstemp(prefix="blockfast-", suffix=".so", dir=dest.parent)
    os.close(fd)
    tmp = Path(tmp_name)
    cmd = [
        compiler,
        "-O3",
        "-fPIC",
        "-shared",
        "-std=c11",
        "-Wall",
        "-o",
        str(tmp),
        str(source),
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or exc
        logger.info("native block hook not built (%s): %s", compiler, detail)
        tmp.unlink(missing_ok=True)
        return False
    tmp.replace(dest)
    return True


def load_library():
    """Return the compiled library, or None when it cannot be built."""
    global _LIB, _LIB_TRIED
    if os.environ.get("JIG_NATIVE_BLOCK", "1") == "0":
        return None
    if _LIB_TRIED:
        return _LIB
    _LIB_TRIED = True
    source = _source_path()
    if not source.is_file():
        return None
    dest = _cache_path(source)
    if not dest.is_file():
        if not _compile(source, dest):
            return None
    try:
        lib = ctypes.CDLL(str(dest))
    except OSError as exc:
        logger.info("native block hook failed to load: %s", exc)
        return None
    lib.jig_state_size.restype = ctypes.c_uint32
    lib.jig_state_version.restype = ctypes.c_uint32
    lib.jig_offset_instructions.restype = ctypes.c_uint32
    lib.jig_offset_tims.restype = ctypes.c_uint32
    lib.jig_offset_ext_pending.restype = ctypes.c_uint32
    lib.jig_state_new.restype = ctypes.POINTER(JigState)
    lib.jig_state_free.argtypes = [ctypes.POINTER(JigState)]
    lib.jig_collect_dirty.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint32,
    ]
    lib.jig_collect_dirty.restype = ctypes.c_int32
    if lib.jig_state_size() != ctypes.sizeof(JigState):
        logger.info(
            "native block hook ABI mismatch (C %s, Python %s); using the Python path",
            lib.jig_state_size(),
            ctypes.sizeof(JigState),
        )
        return None
    if lib.jig_offset_instructions() != JigState.instructions.offset:
        logger.info("native block hook field layout mismatch; using the Python path")
        return None
    if lib.jig_offset_tims() != JigState.tims.offset or lib.jig_offset_ext_pending() != JigState.ext_pending.offset:
        logger.info("native block hook field layout mismatch; using the Python path")
        return None
    _LIB = lib
    return lib


def native_available() -> bool:
    return load_library() is not None


class BlockEngine:
    """One machine's native block hook and dirty-page restore."""

    def __init__(self, machine, state, lib) -> None:
        self._machine_ref = weakref.ref(machine)
        self.state = state
        self.lib = lib
        self._buffers: dict[int, bytearray] = {}
        self._buffer_views: dict[int, ctypes.Array] = {}
        self._blobs: dict[int, bytes] = {}
        self._cov_view = None
        self.tims: list = []
        self.gtimers: list = []
        self.systick = None
        self.dwt = None
        self._unknown_clock = False
        self._callbacks: list = []
        self.active = False
        self._touched = False
        self._base_hot = False
        self._bind_devices()
        self._install(machine)

    @classmethod
    def try_install(cls, machine) -> BlockEngine | None:
        if os.environ.get("JIG_NATIVE_BLOCK", "1") == "0":
            return None
        backend = machine.backend
        if not getattr(backend, "supports_block", False) or not hasattr(backend, "uc"):
            return None
        lib = load_library()
        if lib is None:
            return None
        state = lib.jig_state_new()
        if not state:
            return None
        try:
            return cls(machine, state, lib)
        except Exception:
            logger.info("native block hook was not installed", exc_info=True)
            lib.jig_state_free(state)
            return None

    def _install(self, machine) -> None:
        from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import (
            UC_ARM_REG_BASEPRI,
            UC_ARM_REG_FAULTMASK,
            UC_ARM_REG_MSP,
            UC_ARM_REG_PRIMASK,
            UC_ARM_REG_PSP,
            UC_ARM_REG_SP,
            UC_ARM_REG_XPSR,
        )
        from unicorn.unicorn_py3.unicorn import uclib

        state = self.state
        uc = machine.backend.uc
        state.contents.uc = ctypes.cast(uc._uch, ctypes.c_void_p).value or 0
        state.contents.fn_mem_read = ctypes.cast(uclib.uc_mem_read, ctypes.c_void_p).value or 0
        state.contents.fn_mem_write = ctypes.cast(uclib.uc_mem_write, ctypes.c_void_p).value or 0
        state.contents.fn_reg_read = ctypes.cast(uclib.uc_reg_read, ctypes.c_void_p).value or 0
        state.contents.fn_reg_write = ctypes.cast(uclib.uc_reg_write, ctypes.c_void_p).value or 0
        state.contents.reg_sp = UC_ARM_REG_SP
        state.contents.reg_msp = UC_ARM_REG_MSP
        state.contents.reg_psp = UC_ARM_REG_PSP
        state.contents.reg_xpsr = UC_ARM_REG_XPSR
        state.contents.reg_primask = UC_ARM_REG_PRIMASK
        state.contents.reg_basepri = UC_ARM_REG_BASEPRI
        state.contents.reg_faultmask = UC_ARM_REG_FAULTMASK
        gate = getattr(machine.backend, "_gate_flag", None)
        if gate is not None:
            state.contents.gate = ctypes.addressof(gate)
        nvic = getattr(machine.backend, "nvic", None)
        state.contents.fpu = 1 if nvic is not None and getattr(nvic, "fpu", False) else 0
        self._publish_ranges(machine)
        self._publish_halts(machine)

        slow_type = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        pend_type = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_int32, ctypes.c_void_p)
        step_type = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_void_p)
        sync_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
        slow = slow_type(self._on_slow)
        pend = pend_type(self._on_pend)
        step = step_type(self._on_step)
        sync = sync_type(self._on_sync)
        self._callbacks.extend((slow, pend, step, sync))
        state.contents.slow_cb = ctypes.cast(slow, ctypes.c_void_p).value or 0
        state.contents.pend_cb = ctypes.cast(pend, ctypes.c_void_p).value or 0
        state.contents.step_cb = ctypes.cast(step, ctypes.c_void_p).value or 0
        state.contents.sync_cb = ctypes.cast(sync, ctypes.c_void_p).value or 0

        add = ctypes.cast(uclib.uc_hook_add, ctypes.c_void_p)
        self.lib.jig_install_block.argtypes = [
            ctypes.POINTER(JigState),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int32,
        ]
        self.lib.jig_install_block.restype = ctypes.c_int
        if self.lib.jig_install_block(state, None, add, UC_HOOK_BLOCK) != 0:
            raise RuntimeError("uc_hook_add rejected the native block hook")
        self.lib.jig_install_dirty.argtypes = [
            ctypes.POINTER(JigState),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_int32,
        ]
        self.lib.jig_install_dirty.restype = ctypes.c_int
        self.lib.jig_mark_dirty.argtypes = [ctypes.POINTER(JigState), ctypes.c_uint32, ctypes.c_uint32]
        self.lib.jig_set_baseline.argtypes = [ctypes.POINTER(JigState), ctypes.c_uint32, ctypes.c_void_p]
        self.lib.jig_restore_dirty.argtypes = [ctypes.POINTER(JigState), ctypes.c_uint32]
        self.lib.jig_restore_dirty.restype = ctypes.c_int
        for region in machine.memory.savable():
            if region.size <= 0 or region.size > 4 * 1024 * 1024:
                continue
            self.lib.jig_install_dirty(state, region.base, region.size, add, UC_HOOK_MEM_WRITE)
        machine.backend.on_host_write = self.mark_dirty

    def _bind_devices(self) -> None:
        from rehost.peripherals.dwt import Dwt
        from rehost.peripherals.stm32f1 import AdcF1
        from rehost.peripherals.stm32f4 import I2c, Tim
        from rehost.peripherals.systick import SysTick
        from rehost.peripherals.timer import Timer

        machine = self._machine_ref()
        state = self.state.contents
        self._adc_i2c = (AdcF1, I2c)
        for method in machine._clock_hooks:
            plugin_obj = getattr(method, "__self__", None)
            if isinstance(plugin_obj, Tim):
                if len(self.tims) >= _MAX_TIM:
                    self._unknown_clock = True
                else:
                    self.tims.append(plugin_obj)
            elif isinstance(plugin_obj, Dwt):
                if self.dwt is not None:
                    self._unknown_clock = True
                self.dwt = plugin_obj
            elif isinstance(plugin_obj, (AdcF1, I2c)):
                continue
            else:
                self._unknown_clock = True
        for plugin in machine._clock_systicks:
            if self.systick is None and isinstance(plugin, SysTick):
                self.systick = plugin
            else:
                self._unknown_clock = True
        for plugin in machine._clock_timers:
            if isinstance(plugin, Timer) and len(self.gtimers) < _MAX_GTIMER:
                self.gtimers.append(plugin)
            else:
                self._unknown_clock = True
        state.ntim = len(self.tims)
        state.ngtimer = len(self.gtimers)
        state.nsystick = 1 if self.systick is not None else 0
        state.ndwt = 1 if self.dwt is not None else 0
        if self._unknown_clock:
            state.clock_hot = 1

    def _publish_ranges(self, machine) -> None:
        from rehost.memory import PERM_EXEC, PERM_WRITE

        state = self.state.contents
        count = 0
        for region in machine.memory.regions:
            if region.perms & PERM_EXEC and not (region.perms & PERM_WRITE) and region.peripheral is None:
                if count >= _MAX_RX:
                    break
                state.rx_base[count] = region.base
                state.rx_end[count] = region.base + region.size
                count += 1
        state.nrx = count

    def _publish_halts(self, machine) -> None:
        state = self.state.contents
        halts = sorted(machine._halt_addresses)
        if len(halts) > _MAX_HALT:
            state.many_halts = 1
            state.nhalt = 0
            return
        state.many_halts = 0
        state.nhalt = len(halts)
        for index, pc in enumerate(halts):
            state.halts[index] = pc & ~1

    def mark_dirty(self, address: int, size: int) -> None:
        if size <= 0:
            return
        self.lib.jig_mark_dirty(self.state, address & 0xFFFFFFFF, size & 0xFFFFFFFF)

    def remember_snapshot(self, snap) -> None:
        for name, blob in snap.memory.items():
            base = snap.memory_base.get(name)
            if base is None:
                continue
            buf = bytearray(blob)
            view = ctypes.c_char.from_buffer(buf)
            self._buffers[base] = buf
            self._buffer_views[base] = view
            self._blobs[base] = blob
            self.lib.jig_set_baseline(self.state, base, ctypes.c_void_p(ctypes.addressof(view)))

    def restore_region(self, base: int, blob: bytes) -> bool:
        if self._blobs.get(base) is not blob:
            return False
        if base not in self._buffers:
            return False
        return bool(self.lib.jig_restore_dirty(self.state, base))

    def begin_run(self) -> None:
        machine = self._machine_ref()
        state = self.state.contents
        self.active = True
        self._touched = False
        state.armed = 1
        state.instructions = 0
        state.fast_blocks = 0
        state.slow_blocks = 0
        state.retire_consumed = 0
        state.recent_len = 0
        state.edge_prev = 0
        state.cov_prev = 0
        state.in_fast_block = 0
        state.block_n = 0
        state.shadow_stale = 0
        self._publish_control(machine)
        self._publish_devices()
        self._publish_nvic()
        self._publish_coverage(machine)
        self._refresh_retire()
        state.shadow_live = 1

    def end_run(self) -> None:
        machine = self._machine_ref()
        if machine is None:
            self.active = False
            self.state.contents.armed = 0
            return
        self._apply_retire()
        # A stepped tail owns the devices and the counters. Copying the
        # native shadow back would drop instructions Python already retired.
        if self.state.contents.shadow_live:
            self._flush_devices()
            self._flush_cpu(machine)
            self.state.contents.shadow_live = 0
        added = int(self.state.contents.fast_blocks)
        machine._fast_block_count += added
        self.state.contents.fast_blocks = 0
        if added:
            coverage = machine._coverage_map
            if coverage is not None and not self._collect_dirty(coverage):
                coverage.rebuild_dirty()
        self.state.contents.armed = 0
        self.state.contents.in_fast_block = 0
        self.active = False

    def _collect_dirty(self, coverage) -> bool:
        view = self._cov_view
        if view is None or not hasattr(self.lib, "jig_collect_dirty"):
            return False
        cap = 8192
        found = (ctypes.c_uint32 * cap)()
        count = int(self.lib.jig_collect_dirty(ctypes.addressof(view), len(coverage.buf), found, cap))
        if count < 0:
            return False
        coverage.dirty.clear()
        coverage.dirty.extend(int(found[index]) for index in range(count))
        return True

    def sync_from_step(self) -> None:
        """Mark the shadow stale after one stepped instruction.

        Republishing the NVIC and every timer slot here made a tight loop
        that has to be stepped (an IT block, a return) many times slower
        than the Python block hook. The next straight-line block publishes
        once, before it trusts the copy.
        """
        state = self.state.contents
        state.shadow_stale = 1
        state.shadow_live = 0
        machine = self._machine_ref()
        if machine is None:
            return
        state.use_insn = 1 if machine._use_insn else 0
        # A stepped instruction may have just written PC (exception entry
        # or EXC_RETURN). The C hook only sees that landing if the flag is
        # copied now. Copying the whole NVIC here is what made an IT loop
        # slower than the Python block hook; the redirect is two words.
        self._publish_redirect(machine)

    def before_mmio(self) -> None:
        if self.active and self.state.contents.in_fast_block:
            self._flush_devices()

    def after_mmio(self) -> None:
        if not self.active:
            return
        self._publish_devices()
        self._publish_nvic()
        self._refresh_retire()

    def fast_pcs(self):
        state = self.state.contents
        return [(int(state.block_pc[index]),) for index in range(int(state.block_n))]

    def _publish_control(self, machine) -> None:
        state = self.state.contents
        clock = machine.config.clock
        run = machine.config.run
        hold = clock.virtual_us if clock.hold_in_handler is None else clock.hold_in_handler
        state.block_rejoin = 1 if run.block_rejoin else 0
        state.use_insn = 1 if machine._use_insn else 0
        state.hold_cfg = 1 if hold else 0
        state.virtual_us = 1 if clock.virtual_us else 0
        state.cpi = clock.cycles_per_instruction & 0xFFFFFFFF
        state.cpu_hz = machine._cpu_hz() & 0xFFFFFFFF
        state.denom = (1_000_000 * clock.instructions_per_us) & 0xFFFFFFFF
        state.max_instructions = run.max_instructions or 0
        state.cycle_acc = machine._cycle_acc & _RETIRE_UNLIMITED
        state.defer_retire = 0
        self._base_hot = self._run_is_hot(machine)

    def _publish_coverage(self, machine) -> None:
        state = self.state.contents
        coverage = machine._coverage_map
        if coverage is None:
            state.coverage = 0
            state.cov_mask = 0
            state.cov_prev = 0
            self._cov_view = None
            return
        self._cov_view = ctypes.c_char.from_buffer(coverage.buf)
        state.coverage = ctypes.addressof(self._cov_view)
        state.cov_mask = coverage.mask
        state.cov_prev = coverage.prev & coverage.mask

    def _publish_devices(self) -> None:
        machine = self._machine_ref()
        state = self.state.contents
        state.cpu_hz = machine._cpu_hz() & 0xFFFFFFFF
        for index, plugin in enumerate(self.tims):
            slot = state.tims[index]
            cpu_hz = 1
            tim_hz = 1
            rcc = plugin._rcc
            if rcc is not None:
                cpu_hz = max(int(rcc.cpu_hz()), 1)
                tim_hz = max(int(rcc.timer_hz(apb2=plugin.apb2)), 1)
            slot.present = 1
            slot.cen = 1 if plugin.cells.get(0x00, 0) & 1 else 0
            slot.bits32 = 1 if plugin.bits == 32 else 0
            slot.irq = -1 if plugin.irq is None else int(plugin.irq)
            slot.acc = int(plugin._acc) & _RETIRE_UNLIMITED
            slot.cpu_hz = cpu_hz & 0xFFFFFFFF
            slot.tim_hz = tim_hz & 0xFFFFFFFF
            slot.psc = plugin.cells.get(0x28, 0) & 0xFFFFFFFF
            slot.arr = plugin.cells.get(0x2C, 0) & 0xFFFFFFFF
            slot.cnt = plugin.cells.get(0x24, 0) & 0xFFFFFFFF
            slot.sr = plugin.cells.get(0x10, 0) & 0xFFFFFFFF
            slot.dier = plugin.cells.get(0x0C, 0) & 0xFFFFFFFF
            slot.ccr[0] = plugin.cells.get(0x34, 0) & 0xFFFFFFFF
            slot.ccr[1] = plugin.cells.get(0x38, 0) & 0xFFFFFFFF
            slot.ccr[2] = plugin.cells.get(0x3C, 0) & 0xFFFFFFFF
            slot.ccr[3] = plugin.cells.get(0x40, 0) & 0xFFFFFFFF
            slot.cnt_written = 0
            slot.sr_written = 0
        if self.dwt is not None:
            state.dwt.present = 1
            state.dwt.ena = 1 if self.dwt.ctrl & 1 else 0
            state.dwt.cyccnt = self.dwt.cyccnt & 0xFFFFFFFF
        if self.systick is not None:
            plugin = self.systick
            state.systick.present = 1
            state.systick.ctrl = plugin.ctrl & 0x7
            state.systick.load = plugin.load & 0xFFFFFF
            state.systick.val = plugin.val & 0xFFFFFF
            state.systick.countflag = 1 if plugin.countflag else 0
            state.systick.irq_pending = 1 if plugin.irq_pending else 0
        for index, plugin in enumerate(self.gtimers):
            slot = state.gtimers[index]
            slot.present = 1
            slot.enabled = 1 if plugin.cpu_clock else 0
            slot.div = plugin._div & 0xFFFFFFFF
            slot.tick_every = plugin.tick_every & 0xFFFFFFFF
            slot.event_mask = plugin._event_mask & 0xFFFFFFFF
            slot.irq = -1 if plugin.irq is None else int(plugin.irq)
            slot.cr = plugin._reg(plugin.cr_offset)
            slot.dier = plugin._reg(plugin.dier_offset)
            slot.sr = plugin._reg(plugin.sr_offset)
            slot.cnt = plugin._reg(plugin.cnt_offset)
            slot.arr = plugin._reg(plugin.arr_offset)
            for ccr_index in range(8):
                if ccr_index < plugin.ccr_count:
                    slot.ccr[ccr_index] = plugin._reg(plugin.ccr_offset + 4 * ccr_index)
                else:
                    slot.ccr[ccr_index] = 0
            slot.ccr_count = plugin.ccr_count
            slot.enable_bit = plugin.enable_bit
            slot.update_bit = plugin.update_bit
            slot.events = plugin.events & 0xFFFFFFFF
            slot.sr_written = 0
            slot.cnt_written = 0
        self._publish_devices_hot(machine)

    def _publish_devices_hot(self, machine) -> None:
        """Clock and UART flags that force the interpreter, without copying slots."""
        state = self.state.contents
        hot = self._unknown_clock
        for method in machine._clock_hooks:
            plugin_obj = getattr(method, "__self__", None)
            if plugin_obj is None:
                hot = True
                continue
            if isinstance(plugin_obj, self._adc_i2c):
                if type(plugin_obj).__name__ == "AdcF1" and (plugin_obj._armed or plugin_obj._irq_line):
                    hot = True
                elif type(plugin_obj).__name__ == "I2c":
                    cr2 = plugin_obj.cells.get(0x04, 0)
                    if plugin_obj.devices or (cr2 & ((1 << 8) | (1 << 9))):
                        hot = True
        state.clock_hot = 1 if hot or self._base_hot else 0
        for plugin in machine._clock_uarts:
            # An empty queue re-arms on the next instruction hook. Doing it
            # here matches that edge without visiting Python on every block.
            if not plugin.rx and plugin.rx_irq_armed:
                plugin.rx_irq_armed = False
        state.uart_hot = 1 if any(_uart_needs_python(plugin) for plugin in machine._clock_uarts) else 0

    def _flush_devices(self) -> None:
        state = self.state.contents
        for index, plugin in enumerate(self.tims):
            slot = state.tims[index]
            plugin._acc = int(slot.acc)
            if slot.cnt_written:
                plugin.cells[0x24] = int(slot.cnt)
                slot.cnt_written = 0
            if slot.sr_written:
                plugin.cells[0x10] = int(slot.sr)
                slot.sr_written = 0
        if self.dwt is not None and state.dwt.present:
            self.dwt.cyccnt = int(state.dwt.cyccnt)
        if self.systick is not None and state.systick.present:
            plugin = self.systick
            plugin.ctrl = int(state.systick.ctrl) & 0x7
            plugin.load = int(state.systick.load) & 0xFFFFFF
            plugin.val = int(state.systick.val) & 0xFFFFFF
            plugin.countflag = bool(state.systick.countflag)
            plugin.irq_pending = bool(state.systick.irq_pending)
        for index, plugin in enumerate(self.gtimers):
            slot = state.gtimers[index]
            plugin._div = int(slot.div)
            plugin._event_mask = int(slot.event_mask)
            plugin.events = int(slot.events)
            if slot.sr_written:
                plugin._set_reg(plugin.sr_offset, int(slot.sr))
                slot.sr_written = 0
            if slot.cnt_written:
                plugin._set_reg(plugin.cnt_offset, int(slot.cnt))
                slot.cnt_written = 0
        machine = self._machine_ref()
        if machine is not None:
            machine._cycle_acc = int(state.cycle_acc)

    def _publish_nvic(self) -> None:
        machine = self._machine_ref()
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        state = self.state.contents
        state.nmi_pending = 1 if nvic.nmi_pending else 0
        state.pendsv_pending = 1 if nvic.pendsv_pending else 0
        state.systick_pending = 1 if nvic.systick_pending else 0
        state.prigroup = int(nvic.prigroup) & 7
        state.fault = 1 if nvic.fault else 0
        state.it_end = int(nvic.it_end) & 0xFFFFFFFF
        state.reset_request = 1 if nvic.reset_request else 0
        state.in_handler = 1 if nvic.active else 0
        state.nactive = len(nvic.active)
        pending = nvic.external_pending
        state.ext_pending_count = int(getattr(pending, "pending_count", 0))
        for index, flag in enumerate(pending):
            state.ext_pending[index] = 1 if flag else 0
        for index, flag in enumerate(nvic.external_enabled):
            state.ext_enabled[index] = 1 if flag else 0
        for index, priority in enumerate(nvic.external_priority):
            state.ext_prio[index] = int(priority) & 0xFF
        for index in range(272):
            state.active[index] = 0
        for exc in nvic.active:
            if 0 <= exc < 272:
                state.active[exc] = 1
        for index in range(16):
            state.shpr[index] = int(nvic.shpr.get(index, 0)) & 0xFF
        self._publish_redirect(machine)
        state.use_insn = 1 if machine._use_insn else 0

    def _publish_redirect(self, machine) -> None:
        """Copy the backend's outstanding PC redirect into the C shadow."""
        state = self.state.contents
        redirect = getattr(machine.backend, "_redirect_pc", None)
        if redirect is None:
            state.redirect_valid = 0
        else:
            state.redirect_valid = 1
            state.redirect_pc = int(redirect) & ~1

    def _flush_cpu(self, machine) -> None:
        state = self.state.contents
        machine._instructions = int(state.instructions)
        machine._edge_prev = int(state.edge_prev)
        machine._cycle_acc = int(state.cycle_acc)
        machine._use_insn = bool(state.use_insn)
        recent_pcs = machine._recent_pcs
        recent_edges = machine._recent_edges
        recent_pcs.clear()
        recent_edges.clear()
        for index in range(int(state.recent_len)):
            recent_pcs.append(int(state.recent_pc[index]))
            recent_edges.append(int(state.recent_edge[index]))
        coverage = machine._coverage_map
        if coverage is not None:
            coverage.prev = int(state.cov_prev)
        if state.redirect_valid:
            machine.backend._redirect_pc = int(state.redirect_pc)
        else:
            machine.backend._redirect_pc = None

    def _run_is_hot(self, machine) -> bool:
        cmplog = machine._cmplog
        return bool(
            self._unknown_clock
            or machine.config.run.collect_coverage
            or machine._rx_feed is not None
            or (cmplog is not None and cmplog.active)
        )

    def _publish_cpu(self, machine) -> None:
        state = self.state.contents
        state.instructions = machine._instructions & _RETIRE_UNLIMITED
        state.edge_prev = machine._edge_prev & 0xFFFFFFFF
        state.cycle_acc = machine._cycle_acc & _RETIRE_UNLIMITED
        state.use_insn = 1 if machine._use_insn else 0
        pcs = list(machine._recent_pcs)
        edges = list(machine._recent_edges)
        state.recent_len = len(pcs)
        for index, pc in enumerate(pcs):
            state.recent_pc[index] = pc & 0xFFFFFFFF
            state.recent_edge[index] = edges[index] & 0xFFFFFFFF
        coverage = machine._coverage_map
        if coverage is not None:
            state.cov_prev = coverage.prev & 0xFFFFFFFF

    def _refresh_retire(self) -> None:
        machine = self._machine_ref()
        state = self.state.contents
        self._apply_retire()
        hook = None if machine is None else machine._retire_hook
        if hook is None:
            state.defer_retire = 0
            state.retire_budget = _RETIRE_UNLIMITED
            return
        budget = getattr(hook, "native_span_budget", None)
        if budget is None:
            state.defer_retire = 1
            state.retire_budget = 0
            return
        state.defer_retire = 0
        state.retire_budget = int(budget()) & _RETIRE_UNLIMITED

    def _apply_retire(self) -> None:
        machine = self._machine_ref()
        state = self.state.contents
        consumed = int(state.retire_consumed)
        state.retire_consumed = 0
        if consumed <= 0 or machine is None:
            return
        hook = machine._retire_hook
        apply = getattr(hook, "apply_native_span", None)
        if apply is not None:
            apply(consumed)

    def _on_sync(self, _user) -> None:
        """Publish Python state into the shadow before a straight-line block."""
        machine = self._machine_ref()
        if machine is None:
            return
        self._publish_cpu(machine)
        self._publish_control(machine)
        self._publish_devices()
        self._publish_nvic()
        self._publish_coverage(machine)
        self._refresh_retire()
        state = self.state.contents
        state.shadow_live = 1
        state.shadow_stale = 0

    def _on_slow(self, address, size, _user) -> None:
        machine = self._machine_ref()
        if machine is None:
            return
        self._touched = True
        state = self.state.contents
        self._apply_retire()
        # The native fast path is the clock of record only while it has been
        # retiring blocks. A stepped run already updated the Python objects;
        # flushing the stale shadow would roll those clocks back.
        if state.shadow_live:
            self._flush_devices()
            self._flush_cpu(machine)
            state.shadow_live = 0
        machine._on_block(int(address), int(size))
        self._publish_hot_flags(machine)
        self._refresh_retire()
        if self._resume_native(machine):
            self._on_sync(None)
        else:
            state.shadow_stale = 1
            state.shadow_live = 0

    def _resume_native(self, machine) -> bool:
        """True when the next straight-line block can stay in C."""
        if machine._use_insn:
            return False
        state = self.state.contents
        if state.clock_hot or state.uart_hot or state.defer_retire or state.many_halts:
            return False
        if state.fault or state.reset_request or state.it_end:
            return False
        return True

    def _publish_hot_flags(self, machine) -> None:
        """Scalars the C hook checks before it will stay in the interpreter.

        Copying the NVIC arrays and every timer slot on this path is what
        made a Python fallback slower than ``JIG_NATIVE_BLOCK=0``.
        """
        state = self.state.contents
        state.use_insn = 1 if machine._use_insn else 0
        self._publish_devices_hot(machine)
        self._publish_redirect(machine)
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        state.fault = 1 if nvic.fault else 0
        state.it_end = int(nvic.it_end) & 0xFFFFFFFF
        state.reset_request = 1 if nvic.reset_request else 0
        state.in_handler = 1 if nvic.active else 0

    def _on_pend(self, kind, ident, _user) -> None:
        machine = self._machine_ref()
        if machine is None:
            return
        if int(kind) == _KIND_EXC:
            machine.backend.pend_exception(int(ident))
        else:
            machine.backend.inject_irq(int(ident))
        self._publish_nvic()

    def _on_step(self, enabled, _user) -> None:
        machine = self._machine_ref()
        if machine is None:
            return
        machine._use_insn = bool(int(enabled))
        machine.backend.set_insn_step(bool(int(enabled)))


def _uart_needs_python(plugin) -> bool:
    if plugin.serial_devices:
        return True
    if plugin.rx_irq is not None and plugin.rx and not plugin.rx_irq_armed:
        return True
    if plugin._tx_model and not plugin._tx_quiet:
        return True
    return False
