# SPDX-License-Identifier: MIT
"""Rust Cortex-M block, clock, and MMIO core.

``crates/jig-core`` is loaded as a cdylib. Unicorn's block hook, coverage
bitmap, dirty-granule SRAM restore, NVIC/SysTick/TIM/DWT/USART clocks, the
Cortex-M bit-band aliases, the DAC, AFIO, and F1 flash-controller windows,
the F1 RCC file (including its unmodeled enable words), EXTI, and the
hot STM32F1/GD32F1 (and shared F4) MMIO path stay in that library.
The IRQ policy's Thumb-2 PC-pop sample also stays in the library.
``JIG_RUST_CORE=0`` skips it. ``JIG_NATIVE_BLOCK=0``
skips it as well and keeps the pure-Python block hook. A missing toolchain
or a failed build falls back to the C block hook, then to Python.

What still enters Python on a restored execution, and why:

* Cold checkpoint / boot can still yield. ``WFI`` and ``WFE`` are not
  stepped in the core, so that block takes the Python instruction hook
  and samples ``IrqPolicy`` there. SVC, an IT block, a halt, and the
  instruction cap do the same.
* ``devstate`` gate and ``on_pend`` run only when a wait is already
  recognized and a line would be pended. They are host predicates, not a
  per-instruction callback. With no gate installed the sample stays in
  Rust.
* A linked USART (RS485 DE/RE, a paced transceiver) reports TX bytes and
  virtual time through the link callback. That is one deadline, not a
  yield per block. A watched GPIO pin, including the DE port, is still
  unclaimed, so those accesses fall through per access.
* Other ``stm32_mmio`` windows (CAN, USB, BKP, PWR, SDIO, RTC, FSMC) are
  still Python. So are the register model, the DMA injector, and a
  device-state stash, which all hook the Python write or instruction path.
"""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import subprocess
import weakref
from pathlib import Path

logger = logging.getLogger(__name__)

_UNLIM = (1 << 64) - 1
_IRQ_KEPT = 1
_IRQ_REJECTED = 2
_IRQ_FIRED = 4
_IRQ_ENABLED_NOW = 8
_IRQ_HAS_AT = 16
_IRQ_ARMED = 32
_IRQ_IN_HANDLER = 64
_IRQ_COMPLETED = 128
_IRQ_REASONS = ("wfi", "wfe", "idle", "config")
_SCS = 0xE000E000
_PHASE = {"idle": 0, "staged": 1, "shifting": 2}
_PHASE_NAME = {0: "idle", 1: "staged", 2: "shifting"}
_LIB = None
_LIB_TRIED = False


class _Bind(ctypes.Structure):
    _fields_ = [
        ("uc", ctypes.c_uint64),
        ("mem_read", ctypes.c_uint64),
        ("mem_write", ctypes.c_uint64),
        ("reg_read", ctypes.c_uint64),
        ("reg_write", ctypes.c_uint64),
        ("hook_add", ctypes.c_uint64),
        ("emu_stop", ctypes.c_uint64),
        ("reg_sp", ctypes.c_uint32),
        ("reg_msp", ctypes.c_uint32),
        ("reg_psp", ctypes.c_uint32),
        ("reg_xpsr", ctypes.c_uint32),
        ("reg_primask", ctypes.c_uint32),
        ("reg_basepri", ctypes.c_uint32),
        ("reg_faultmask", ctypes.c_uint32),
        ("reg_pc", ctypes.c_uint32),
        ("gate", ctypes.c_uint64),
        ("step_gate", ctypes.c_uint64),
        ("reg_lr", ctypes.c_uint32),
        ("reg_control", ctypes.c_uint32),
        ("reg_r0", ctypes.c_uint32),
    ]


class _Config(ctypes.Structure):
    _fields_ = [
        ("block_rejoin", ctypes.c_uint32),
        ("virtual_us", ctypes.c_uint32),
        ("hold", ctypes.c_uint32),
        ("fpu", ctypes.c_uint32),
        ("cpi", ctypes.c_uint32),
        ("cpu_hz", ctypes.c_uint32),
        ("denom", ctypes.c_uint32),
        ("max_instructions", ctypes.c_uint64),
        ("trace_limit", ctypes.c_uint32),
        ("poll_enabled", ctypes.c_uint32),
        ("poll_threshold", ctypes.c_uint32),
    ]


class _Cpu(ctypes.Structure):
    _fields_ = [
        ("instructions", ctypes.c_uint64),
        ("cycle_acc", ctypes.c_uint64),
        ("edge_prev", ctypes.c_uint32),
        ("cov_prev", ctypes.c_uint32),
        ("use_insn", ctypes.c_uint32),
        ("recent_len", ctypes.c_uint32),
        ("recent_pc", ctypes.c_uint32 * 8),
        ("recent_edge", ctypes.c_uint32 * 8),
        ("retire_budget", ctypes.c_uint64),
        ("defer", ctypes.c_uint32),
        ("clock_hot", ctypes.c_uint32),
        ("uart_hot", ctypes.c_uint32),
        ("in_handler", ctypes.c_uint32),
        ("reset_request", ctypes.c_uint32),
        ("fault", ctypes.c_uint32),
        ("it_end", ctypes.c_uint32),
        ("retire_consumed", ctypes.c_uint64),
        ("fast_blocks", ctypes.c_uint64),
        ("shadow_live", ctypes.c_uint32),
    ]


class _Nvic(ctypes.Structure):
    _fields_ = [
        ("prigroup", ctypes.c_uint32),
        ("vtor", ctypes.c_uint32),
        ("ccr", ctypes.c_uint32),
        ("scr", ctypes.c_uint32),
        ("shcsr", ctypes.c_uint32),
        ("cpuid", ctypes.c_uint32),
        ("nmi", ctypes.c_uint32),
        ("pendsv", ctypes.c_uint32),
        ("systick", ctypes.c_uint32),
        ("ext_pending_count", ctypes.c_uint32),
        ("ext_pending", ctypes.c_uint8 * 256),
        ("ext_enabled", ctypes.c_uint8 * 256),
        ("ext_prio", ctypes.c_uint8 * 256),
        ("active", ctypes.c_uint8 * 272),
        ("shpr", ctypes.c_uint8 * 16),
    ]


class _Cell(ctypes.Structure):
    _fields_ = [("off", ctypes.c_uint32), ("val", ctypes.c_uint32)]


class _PollRun(ctypes.Structure):
    _fields_ = [
        ("pc", ctypes.c_uint32),
        ("addr", ctypes.c_uint32),
        ("count", ctypes.c_uint32),
        ("value", ctypes.c_uint32),
    ]


class _IrqLine(ctypes.Structure):
    _fields_ = [
        ("enabled_at", ctypes.c_uint64),
        ("handler_edges", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


class _IrqEvent(ctypes.Structure):
    _fields_ = [
        ("irq", ctypes.c_uint32),
        ("reason", ctypes.c_uint32),
        ("instructions", ctypes.c_uint64),
        ("pc", ctypes.c_uint32),
    ]


class _IrqHit(ctypes.Structure):
    _fields_ = [("pc", ctypes.c_uint32), ("count", ctypes.c_uint32)]


class _UsartInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("data_off", ctypes.c_uint32),
        ("status_off", ctypes.c_uint32),
        ("tx_empty", ctypes.c_uint32),
        ("tx_complete", ctypes.c_uint32),
        ("rx_ready", ctypes.c_uint32),
        ("rx_irq", ctypes.c_int32),
        ("rx_level", ctypes.c_uint32),
        ("cr1_off", ctypes.c_int32),
        ("txeie", ctypes.c_uint32),
        ("tcie", ctypes.c_uint32),
        ("tx_irq", ctypes.c_int32),
        ("tx_model", ctypes.c_uint32),
        ("paced", ctypes.c_uint32),
        ("linked", ctypes.c_uint32),
    ]


class _UsartState(ctypes.Structure):
    _fields_ = [
        ("tx_dropped", ctypes.c_uint32),
        ("armed", ctypes.c_uint32),
        ("phase", ctypes.c_uint32),
        ("txe", ctypes.c_uint32),
        ("tc", ctypes.c_uint32),
        ("txe_line", ctypes.c_uint32),
        ("tc_line", ctypes.c_uint32),
        ("quiet", ctypes.c_uint32),
        ("nctrl", ctypes.c_uint32),
        ("rx_flags", ctypes.c_uint32),
    ]


class _GpioInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("level_set", ctypes.c_uint32),
        ("level_bits", ctypes.c_uint32),
    ]


class _RccInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("hse", ctypes.c_uint32),
        ("hsi", ctypes.c_uint32),
    ]


class _AdcInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("irq", ctypes.c_int32),
        ("default_sample", ctypes.c_uint32),
        ("nchan", ctypes.c_uint32),
    ]


class _AdcState(ctypes.Structure):
    _fields_ = [
        ("sr", ctypes.c_uint32),
        ("dr", ctypes.c_uint32),
        ("jdr0", ctypes.c_uint32),
        ("jdr1", ctypes.c_uint32),
        ("jdr2", ctypes.c_uint32),
        ("jdr3", ctypes.c_uint32),
        ("seq_len", ctypes.c_uint32),
        ("seq_index", ctypes.c_uint32),
        ("armed", ctypes.c_uint32),
    ]


class _DmaInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("channels", ctypes.c_uint32),
        ("irq_base", ctypes.c_uint32),
    ]


class _TimInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint32),
        ("size", ctypes.c_uint32),
        ("irq", ctypes.c_int32),
        ("bits32", ctypes.c_uint32),
        ("apb2", ctypes.c_uint32),
        ("rcc_index", ctypes.c_int32),
    ]


class _TimState(ctypes.Structure):
    _fields_ = [("acc", ctypes.c_uint64)]


class _TickInfo(ctypes.Structure):
    _fields_ = [("base", ctypes.c_uint32), ("size", ctypes.c_uint32), ("calib", ctypes.c_uint32)]


class _SystickState(ctypes.Structure):
    _fields_ = [
        ("ctrl", ctypes.c_uint32),
        ("load", ctypes.c_uint32),
        ("val", ctypes.c_uint32),
        ("countflag", ctypes.c_uint32),
        ("irq_pending", ctypes.c_uint32),
    ]


class _DwtState(ctypes.Structure):
    _fields_ = [("ctrl", ctypes.c_uint32), ("cyccnt", ctypes.c_uint32)]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _crate_dir() -> Path:
    return _repo_root() / "crates" / "jig-core"


def _so_candidates() -> list[Path]:
    """Release cdylib locations.

    A workspace build writes ``target/release`` at the repo root. A build
    that ran before the workspace, or with ``--manifest-path`` from a
    copy of the crate, writes next to ``crates/jig-core``.
    """
    override = os.environ.get("JIG_RUST_CORE_LIB")
    if override:
        return [Path(override)]
    name = "libjig_core.so"
    return [
        _repo_root() / "target" / "release" / name,
        _crate_dir() / "target" / "release" / name,
    ]


def _so_path() -> Path:
    for path in _so_candidates():
        if path.is_file():
            return path
    return _so_candidates()[0]


def _build_so() -> bool:
    so = _so_path()
    src = _crate_dir() / "src"
    if so.exists() and src.is_dir():
        newest = max((path.stat().st_mtime for path in src.glob("*.rs")), default=0)
        cargo_toml = _crate_dir() / "Cargo.toml"
        if cargo_toml.exists():
            newest = max(newest, cargo_toml.stat().st_mtime)
        if so.stat().st_mtime >= newest:
            return True
    cargo = shutil.which("cargo")
    if cargo is None or not (_crate_dir() / "Cargo.toml").exists():
        return so.exists()
    logger.info("building jig-core with cargo")
    try:
        subprocess.run(
            [cargo, "build", "--release", "--manifest-path", str(_crate_dir() / "Cargo.toml")],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or exc
        logger.info("jig-core was not built: %s", detail)
        return any(path.is_file() for path in _so_candidates())
    return any(path.is_file() for path in _so_candidates())


def load_library():
    """Return the cdylib, or None when the core is disabled or unavailable."""
    global _LIB, _LIB_TRIED
    if os.environ.get("JIG_RUST_CORE", "1") == "0":
        return None
    if _LIB is not None:
        return _LIB
    if _LIB_TRIED:
        return None
    _LIB_TRIED = True
    if not _build_so():
        return None
    try:
        lib = ctypes.CDLL(str(_so_path()))
    except OSError as exc:
        logger.info("jig-core did not load: %s", exc)
        return None
    lib.jig_core_new.restype = ctypes.c_void_p
    void_p = ctypes.c_void_p
    u32 = ctypes.c_uint32
    u64 = ctypes.c_uint64
    i32 = ctypes.c_int32
    for name, args, rest in (
        ("jig_core_free", [void_p], None),
        ("jig_core_bind", [void_p, ctypes.POINTER(_Bind)], i32),
        ("jig_core_set_callbacks", [void_p, u64, u64, u64, u64, u64], None),
        ("jig_core_config", [void_p, ctypes.POINTER(_Config)], i32),
        ("jig_core_set_halts", [void_p, ctypes.POINTER(u32), u32, u32], i32),
        ("jig_core_add_rx", [void_p, u32, u32], i32),
        ("jig_core_add_ram", [void_p, u32, u32], i32),
        ("jig_core_add_bitband", [void_p, u32, u32, u32], i32),
        ("jig_core_collect_dirty", [ctypes.c_void_p, u32, ctypes.POINTER(u32), u32], i32),
        ("jig_core_add_usart", [void_p, ctypes.POINTER(_UsartInfo)], i32),
        ("jig_core_tune_usart_ie", [void_p, u32, ctypes.c_int32, ctypes.c_int32], i32),
        ("jig_core_add_gpio", [void_p, ctypes.POINTER(_GpioInfo)], i32),
        ("jig_core_add_rcc", [void_p, ctypes.POINTER(_RccInfo)], i32),
        ("jig_core_add_adc", [void_p, ctypes.POINTER(_AdcInfo), ctypes.POINTER(u32)], i32),
        ("jig_core_add_dma", [void_p, ctypes.POINTER(_DmaInfo)], i32),
        ("jig_core_add_tim", [void_p, ctypes.POINTER(_TimInfo)], i32),
        ("jig_core_add_systick", [void_p, ctypes.POINTER(_TickInfo)], i32),
        ("jig_core_add_dwt", [void_p, ctypes.POINTER(_TickInfo)], i32),
        ("jig_core_hook_span", [void_p, u64, u64, i32, i32], i32),
        ("jig_core_hook_block", [void_p, i32], i32),
        ("jig_core_hook_dirty", [void_p, u32, u32, i32], i32),
        ("jig_core_set_coverage", [void_p, u64, u32, u32], None),
        ("jig_core_load_cpu", [void_p, ctypes.POINTER(_Cpu)], i32),
        ("jig_core_store_cpu", [void_p, ctypes.POINTER(_Cpu)], i32),
        ("jig_core_load_nvic", [void_p, ctypes.POINTER(_Nvic)], i32),
        ("jig_core_store_nvic", [void_p, ctypes.POINTER(_Nvic)], i32),
        ("jig_core_set_redirect", [void_p, u32, u32], None),
        ("jig_core_set_live", [void_p, u32, u32, u32], None),
        ("jig_core_flags", [void_p, ctypes.POINTER(u32), ctypes.POINTER(u32), ctypes.POINTER(u32), ctypes.POINTER(u32), ctypes.POINTER(u64)], None),
        ("jig_core_take_consumed", [void_p], u64),
        ("jig_core_set_budget", [void_p, u64, u32], None),
        ("jig_core_arm", [void_p, u32], None),
        ("jig_core_set_uart_notify", [void_p, u32], None),
        ("jig_core_set_link_cb", [void_p, u64], None),
        ("jig_core_set_policy_cb", [void_p, u64], None),
        ("jig_core_pend_irq", [void_p, u32], None),
        ("jig_core_set_redirect_cb", [void_p, u64], None),
        ("jig_core_step_hook", [], u64),
        ("jig_core_set_idle", [void_p, i32, u64, u32, u64], None),
        ("jig_core_idle_get", [void_p, ctypes.POINTER(u32), ctypes.POINTER(u64)], None),
        ("jig_core_idle_halted", [void_p], u32),
        ("jig_core_exc_counts", [void_p, ctypes.POINTER(u64), ctypes.POINTER(u64)], None),
        ("jig_core_fault_text", [void_p, ctypes.c_char_p, u32], i32),
        ("jig_core_clear_fast_blocks", [void_p], None),
        ("jig_core_block_pcs", [void_p, ctypes.POINTER(u32), u32], i32),
        ("jig_core_usart_load", [void_p, u32, ctypes.POINTER(_UsartState), ctypes.POINTER(_Cell), ctypes.POINTER(ctypes.c_uint8), u32, ctypes.POINTER(ctypes.c_uint8), u32], i32),
        ("jig_core_usart_store", [void_p, u32, ctypes.POINTER(_UsartState)], i32),
        ("jig_core_copy_tx", [void_p, u32, ctypes.POINTER(ctypes.c_uint8), u32], i32),
        ("jig_core_copy_rx", [void_p, u32, ctypes.POINTER(ctypes.c_uint8), u32], i32),
        ("jig_core_usart_ctrls", [void_p, u32, ctypes.POINTER(_Cell), u32], i32),
        ("jig_core_set_cells", [void_p, u32, ctypes.POINTER(_Cell), u32], i32),
        ("jig_core_get_cells", [void_p, u32, ctypes.POINTER(_Cell), u32], i32),
        ("jig_core_load_adc", [void_p, u32, ctypes.POINTER(_AdcState), ctypes.POINTER(u32)], i32),
        ("jig_core_store_adc", [void_p, u32, ctypes.POINTER(_AdcState), ctypes.POINTER(u32), u32], i32),
        ("jig_core_load_tim", [void_p, u32, ctypes.POINTER(_TimState)], i32),
        ("jig_core_store_tim", [void_p, u32, ctypes.POINTER(_TimState)], i32),
        ("jig_core_load_systick", [void_p, u32, ctypes.POINTER(_SystickState)], i32),
        ("jig_core_store_systick", [void_p, u32, ctypes.POINTER(_SystickState)], i32),
        ("jig_core_load_dwt", [void_p, u32, ctypes.POINTER(_DwtState)], i32),
        ("jig_core_store_dwt", [void_p, u32, ctypes.POINTER(_DwtState)], i32),
        ("jig_core_load_gpio_levels", [void_p, u32, u32, u32], i32),
        ("jig_core_trace_push", [void_p, ctypes.c_char_p, u32, u32, u32], None),
        ("jig_core_trace_total", [void_p], u64),
        ("jig_core_trace_len", [void_p], u32),
        ("jig_core_trace_at", [void_p, u32, ctypes.c_char_p, u32, ctypes.POINTER(u32), ctypes.POINTER(u32), ctypes.POINTER(u32)], i32),
        ("jig_core_mark_dirty", [void_p, u32, u32], None),
        ("jig_core_set_baseline", [void_p, u32, u64], None),
        ("jig_core_restore_dirty", [void_p, u32], i32),
        ("jig_core_mmio_trace_open", [void_p, ctypes.c_char_p], i32),
        ("jig_core_mmio_trace_sample", [void_p, u32, u32, u32, u32], None),
        ("jig_core_mmio_trace_at", [void_p, u32, u32, u32, u32, u32, u64], None),
        ("jig_core_mmio_trace_mark", [void_p, u32], None),
        ("jig_core_mmio_trace_flush", [void_p], None),
        ("jig_core_mmio_trace_count", [void_p], u64),
        ("jig_core_add_sticky", [void_p, u32, u32], i32),
        ("jig_core_sticky_modeled", [void_p, u32, ctypes.POINTER(u32), u32], i32),
        ("jig_core_sticky_set_modeled", [void_p, u32, ctypes.POINTER(u32), u32], i32),
        ("jig_core_poll_sticky", [void_p, ctypes.POINTER(_Cell), u32], i32),
        ("jig_core_poll_runs", [void_p, ctypes.POINTER(_PollRun), u32], i32),
        ("jig_core_poll_load", [void_p, ctypes.POINTER(_Cell), u32, ctypes.POINTER(_PollRun), u32], i32),
        ("jig_core_set_poll_cb", [void_p, u64], None),
        ("jig_core_set_irq_hooks", [void_p, u64, u64], None),
        ("jig_core_irq_load", [void_p, ctypes.POINTER(_IrqLine), u32, ctypes.POINTER(_IrqHit), u32, ctypes.POINTER(_IrqEvent), u32, u32, u32, u32], i32),
        ("jig_core_irq_lines", [void_p, ctypes.POINTER(_IrqLine), u32], i32),
        ("jig_core_irq_hits", [void_p, ctypes.POINTER(_IrqHit), u32], i32),
        ("jig_core_irq_events", [void_p, ctypes.POINTER(_IrqEvent), u32], i32),
        ("jig_core_add_exti", [void_p, u32, u32], i32),
        ("jig_core_add_hsem", [void_p, u32, u32], i32),
        ("jig_core_tune_usart_rx_data", [void_p, u32, u32], i32),
    ):
        fn = getattr(lib, name)
        fn.argtypes = args
        if rest is not None:
            fn.restype = rest
    _LIB = lib
    return lib


def rust_available() -> bool:
    return load_library() is not None


class _Contents:
    def __init__(self, engine: RustEngine) -> None:
        self._engine = engine

    @property
    def fast_blocks(self) -> int:
        if self._engine._fast_cleared:
            return 0
        return self._engine._flags()[4]

    @property
    def in_fast_block(self) -> int:
        return self._engine._flags()[3]


class _State:
    def __init__(self, engine: RustEngine) -> None:
        self.contents = _Contents(engine)


class RustEngine:
    """One machine's Rust block hook, MMIO, and dirty-granule restore."""

    def __init__(self, machine, handle, lib) -> None:
        self._machine_ref = weakref.ref(machine)
        self.handle = handle
        self.lib = lib
        self.state = _State(self)
        self.owned_pages: set[int] = set()
        self.owns_scs = False
        self.active = False
        self.trace_on = False
        self.mmio_tracing = False
        self._fast_cleared = False
        self._devices: list[tuple[str, object, int]] = []
        self._bitbands: list = []
        self._by_plugin: dict[int, int] = {}
        self.mmio_fallback = 0
        self.mmio_fallback_addrs: list[int] = []
        self.mmio_fallback_truncated = False
        self.native_dirty = False
        self._dirty_found = None
        self._callbacks: list = []
        self._cov_view = None
        self.slow_trips = 0
        self.link_syncs = 0
        self._link_tx: dict[int, int] = {}
        self.defer_used = False
        self._irq_python_owns = False
        self._buffers: dict[int, bytearray] = {}
        self._buffer_views: dict[int, ctypes.Array] = {}
        self._blobs: dict[int, bytes] = {}
        self._install(machine)

    @classmethod
    def try_install(cls, machine) -> RustEngine | None:
        if os.environ.get("JIG_RUST_CORE", "1") == "0":
            return None
        if os.environ.get("JIG_NATIVE_BLOCK", "1") == "0":
            return None
        backend = machine.backend
        if not getattr(backend, "supports_block", False) or not hasattr(backend, "uc"):
            return None
        lib = load_library()
        if lib is None:
            return None
        handle = lib.jig_core_new()
        if not handle:
            return None
        try:
            return cls(machine, handle, lib)
        except Exception:
            logger.info("rust core was not installed", exc_info=True)
            machine.backend.rust_owns_scs = False
            lib.jig_core_free(handle)
            return None

    def _machine(self):
        return self._machine_ref()

    def _install(self, machine) -> None:
        from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import (
            UC_ARM_REG_BASEPRI,
            UC_ARM_REG_CONTROL,
            UC_ARM_REG_FAULTMASK,
            UC_ARM_REG_LR,
            UC_ARM_REG_MSP,
            UC_ARM_REG_PC,
            UC_ARM_REG_PRIMASK,
            UC_ARM_REG_PSP,
            UC_ARM_REG_R0,
            UC_ARM_REG_SP,
            UC_ARM_REG_XPSR,
        )
        from unicorn.unicorn_py3.unicorn import uclib

        from rehost.memory import PERM_EXEC, PERM_WRITE, pages_touched

        uc = machine.backend.uc
        bind = _Bind()
        bind.uc = ctypes.cast(uc._uch, ctypes.c_void_p).value or 0
        bind.mem_read = ctypes.cast(uclib.uc_mem_read, ctypes.c_void_p).value or 0
        bind.mem_write = ctypes.cast(uclib.uc_mem_write, ctypes.c_void_p).value or 0
        bind.reg_read = ctypes.cast(uclib.uc_reg_read, ctypes.c_void_p).value or 0
        bind.reg_write = ctypes.cast(uclib.uc_reg_write, ctypes.c_void_p).value or 0
        bind.hook_add = ctypes.cast(uclib.uc_hook_add, ctypes.c_void_p).value or 0
        bind.emu_stop = ctypes.cast(uclib.uc_emu_stop, ctypes.c_void_p).value or 0
        bind.reg_sp = UC_ARM_REG_SP
        bind.reg_msp = UC_ARM_REG_MSP
        bind.reg_psp = UC_ARM_REG_PSP
        bind.reg_xpsr = UC_ARM_REG_XPSR
        bind.reg_primask = UC_ARM_REG_PRIMASK
        bind.reg_basepri = UC_ARM_REG_BASEPRI
        bind.reg_faultmask = UC_ARM_REG_FAULTMASK
        bind.reg_pc = UC_ARM_REG_PC
        gate = getattr(machine.backend, "_gate_flag", None)
        bind.gate = ctypes.addressof(gate) if gate is not None else 0
        bind.step_gate = int(getattr(machine.backend, "_step_flag_addr", 0) or 0)
        bind.reg_lr = UC_ARM_REG_LR
        bind.reg_control = UC_ARM_REG_CONTROL
        bind.reg_r0 = UC_ARM_REG_R0
        if self.lib.jig_core_bind(self.handle, ctypes.byref(bind)) != 0:
            raise RuntimeError("jig_core_bind failed")
        self._configure(machine)
        self._publish_halts(machine)
        self._publish_rx(machine)
        self._claim(machine)
        slow_t = ctypes.CFUNCTYPE(None, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        mmio_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
        step_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_void_p)
        uart_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_void_p)
        slow = slow_t(self._on_slow)
        mmio = mmio_t(self._on_mmio)
        step = step_t(self._on_step)
        uart = uart_t(self._on_uart)
        link_t = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
        link = link_t(self._on_link)
        redirect_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
        redirect = redirect_t(self._on_redirect)
        poll_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)
        poll = poll_t(self._on_poll)
        gate_t = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_uint64, ctypes.c_void_p)
        note_t = ctypes.CFUNCTYPE(None, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        irq_gate = gate_t(self._on_irq_gate)
        irq_note = note_t(self._on_irq_note)
        self._irq_gate_cb = irq_gate
        self._irq_note_cb = irq_note
        self._callbacks.extend((slow, mmio, step, uart, link, redirect, poll, irq_gate, irq_note))
        self.lib.jig_core_set_callbacks(
            self.handle,
            ctypes.cast(slow, ctypes.c_void_p).value or 0,
            ctypes.cast(mmio, ctypes.c_void_p).value or 0,
            ctypes.cast(step, ctypes.c_void_p).value or 0,
            ctypes.cast(uart, ctypes.c_void_p).value or 0,
            0,
        )
        self.lib.jig_core_set_redirect_cb(self.handle, ctypes.cast(redirect, ctypes.c_void_p).value or 0)
        self.lib.jig_core_set_poll_cb(self.handle, ctypes.cast(poll, ctypes.c_void_p).value or 0)
        self.lib.jig_core_set_link_cb(self.handle, ctypes.cast(link, ctypes.c_void_p).value or 0)
        self.lib.jig_core_set_policy_cb(self.handle, 0)
        step_fn = getattr(machine.backend, "_step_fn_addr", 0)
        if step_fn:
            hook = int(self.lib.jig_core_step_hook())
            ctypes.c_uint64.from_address(int(step_fn)).value = hook
            user = self.handle if isinstance(self.handle, int) else int(self.handle or 0)
            ctypes.c_uint64.from_address(int(machine.backend._step_user_addr)).value = user
        if self.lib.jig_core_hook_block(self.handle, UC_HOOK_BLOCK) != 0:
            raise RuntimeError("uc_hook_add rejected the rust block hook")
        page = machine.backend.page_size
        pages: set[int] = set()
        for _kind, plugin, _index in self._devices:
            for start in pages_touched(plugin.base, plugin.size, page):
                pages.add(start)
        # Claim the alias pages so Unicorn calls this core instead of the
        # Python MMIO hook. A 32 MiB window is one contiguous span.
        for plugin in self._bitbands:
            for start in pages_touched(plugin.base, plugin.size, page):
                pages.add(start)
        if getattr(machine.backend, "nvic", None) is not None:
            self.owns_scs = True
            pages.add(_SCS)
        self.owned_pages = pages
        for start, size in _merge_pages(sorted(pages), page):
            if self.lib.jig_core_hook_span(self.handle, start, start + size - 1, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE) != 0:
                raise RuntimeError(f"uc_hook_add rejected MMIO span {start:#x}")
        for region in machine.memory.savable():
            if region.size <= 0 or region.size > 4 * 1024 * 1024:
                continue
            if self.lib.jig_core_add_ram(self.handle, region.base, region.size) < 0:
                continue
            if self.lib.jig_core_hook_dirty(self.handle, region.base, region.size, UC_HOOK_MEM_WRITE) != 0:
                raise RuntimeError(f"uc_hook_add rejected dirty window {region.base:#x}")
        machine.backend.on_host_write = self.mark_dirty
        if self.owns_scs:
            machine.backend.rust_owns_scs = True

    def _configure(self, machine) -> None:
        clock = machine.config.clock
        run = machine.config.run
        hold = clock.virtual_us if clock.hold_in_handler is None else clock.hold_in_handler
        nvic = getattr(machine.backend, "nvic", None)
        cfg = _Config()
        cfg.block_rejoin = 1 if run.block_rejoin else 0
        cfg.virtual_us = 1 if clock.virtual_us else 0
        cfg.hold = 1 if hold else 0
        cfg.fpu = 1 if nvic is not None and getattr(nvic, "fpu", False) else 0
        cfg.cpi = clock.cycles_per_instruction & 0xFFFFFFFF
        cfg.cpu_hz = machine._cpu_hz() & 0xFFFFFFFF
        cfg.denom = (1_000_000 * clock.instructions_per_us) & 0xFFFFFFFF
        cfg.max_instructions = run.max_instructions or 0
        cfg.trace_limit = run.trace_limit & 0xFFFFFFFF
        cfg.poll_enabled = 1 if machine.poll.enabled else 0
        cfg.poll_threshold = int(machine.poll.threshold) & 0xFFFFFFFF
        self.lib.jig_core_config(self.handle, ctypes.byref(cfg))

    def _publish_halts(self, machine) -> None:
        halts = sorted(machine._halt_addresses)
        if len(halts) > 64:
            self.lib.jig_core_set_halts(self.handle, None, 0, 1)
            return
        arr = (ctypes.c_uint32 * len(halts))(*(pc & ~1 for pc in halts))
        self.lib.jig_core_set_halts(self.handle, arr, len(halts), 0)

    def _publish_rx(self, machine) -> None:
        from rehost.memory import PERM_EXEC, PERM_WRITE

        for region in machine.memory.regions:
            if region.perms & PERM_EXEC and not (region.perms & PERM_WRITE) and region.peripheral is None:
                if self.lib.jig_core_add_rx(self.handle, region.base, region.base + region.size) != 0:
                    break

    def _claim(self, machine) -> None:
        rcc_at: dict[int, int] = {}
        for region in machine.memory.regions:
            plugin = region.peripheral
            if plugin is None:
                continue
            if type(plugin).__name__ == "Bitband":
                target = int(getattr(plugin, "target", 0)) & 0xFFFFFFFF
                if self.lib.jig_core_add_bitband(
                    self.handle, plugin.base & 0xFFFFFFFF, plugin.size & 0xFFFFFFFF, target
                ) == 0:
                    self._bitbands.append(plugin)
                continue
            kind = _claim_kind(plugin)
            if kind is None:
                continue
            index = self._add_device(kind, plugin, rcc_at)
            if index < 0:
                continue
            self._devices.append((kind, plugin, index))
            self._by_plugin[id(plugin)] = index
            if kind == "rcc":
                rcc_at[id(plugin)] = index

    def _add_device(self, kind: str, plugin, rcc_at: dict[int, int]) -> int:
        if kind == "usart":
            info = _UsartInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.data_off = plugin.data_offset
            info.status_off = plugin.status_offset
            info.tx_empty = plugin.tx_empty_mask
            info.tx_complete = plugin.tx_complete_mask
            info.rx_ready = plugin.rx_ready_mask
            info.rx_irq = -1 if plugin.rx_irq is None else int(plugin.rx_irq)
            info.rx_level = 1 if plugin.rx_level else 0
            info.cr1_off = -1 if plugin.cr1_offset is None else int(plugin.cr1_offset)
            info.txeie = plugin.txeie_mask
            info.tcie = plugin.tcie_mask
            info.tx_irq = -1 if plugin.tx_irq is None else int(plugin.tx_irq)
            info.tx_model = 1 if plugin._tx_model else 0
            info.paced = 1 if plugin._paced else 0
            info.linked = 1 if plugin.serial_devices else 0
            index = int(self.lib.jig_core_add_usart(self.handle, ctypes.byref(info)))
            set_off = getattr(plugin, "ie_set_offset", None)
            clear_off = getattr(plugin, "ie_clear_offset", None)
            rx_data = getattr(plugin, "rx_data_offset", None)
            if index >= 0 and rx_data is not None and int(rx_data) != int(plugin.data_offset):
                tune_rx = getattr(self.lib, "jig_core_tune_usart_rx_data", None)
                if tune_rx is not None:
                    tune_rx(self.handle, index, int(rx_data) & 0xFFFFFFFF)
            if index >= 0 and (set_off is not None or clear_off is not None):
                tune = getattr(self.lib, "jig_core_tune_usart_ie", None)
                if tune is not None:
                    tune(
                        self.handle,
                        index,
                        -1 if set_off is None else int(set_off),
                        -1 if clear_off is None else int(clear_off),
                    )
            return index
        if kind == "gpio":
            info = _GpioInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.kind = 0 if type(plugin).__name__ == "GpioF1" else 1
            level_set, level_bits = _levels(plugin)
            info.level_set = level_set
            info.level_bits = level_bits
            return int(self.lib.jig_core_add_gpio(self.handle, ctypes.byref(info)))
        if kind == "rcc":
            info = _RccInfo()
            info.base = plugin.base
            info.size = plugin.size
            name = type(plugin).__name__
            info.kind = 2 if name == "RccL1" else (1 if name == "Rcc" else 0)
            info.hse = int(plugin.hse_hz) & 0xFFFFFFFF
            info.hsi = int(plugin.hsi_hz) & 0xFFFFFFFF
            return int(self.lib.jig_core_add_rcc(self.handle, ctypes.byref(info)))
        if kind == "adc":
            info = _AdcInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.irq = -1 if plugin.irq is None else int(plugin.irq)
            info.default_sample = int(plugin.default_sample) & 0xFFF
            pairs = [(int(ch) << 16) | (int(sample) & 0xFFF) for ch, sample in sorted(plugin.channels.items())]
            info.nchan = len(pairs)
            arr = (ctypes.c_uint32 * len(pairs))(*pairs) if pairs else None
            return int(self.lib.jig_core_add_adc(self.handle, ctypes.byref(info), arr))
        if kind == "dma":
            info = _DmaInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.channels = int(plugin.channels)
            info.irq_base = int(plugin.irq_base)
            return int(self.lib.jig_core_add_dma(self.handle, ctypes.byref(info)))
        if kind == "tim":
            info = _TimInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.irq = -1 if plugin.irq is None else int(plugin.irq)
            info.bits32 = 1 if plugin.bits == 32 else 0
            info.apb2 = 1 if plugin.apb2 else 0
            rcc = getattr(plugin, "_rcc", None)
            info.rcc_index = -1 if rcc is None else rcc_at.get(id(rcc), -1)
            return int(self.lib.jig_core_add_tim(self.handle, ctypes.byref(info)))
        if kind == "systick":
            info = _TickInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.calib = int(plugin.calib)
            return int(self.lib.jig_core_add_systick(self.handle, ctypes.byref(info)))
        if kind == "dwt":
            info = _TickInfo()
            info.base = plugin.base
            info.size = plugin.size
            info.calib = 0
            return int(self.lib.jig_core_add_dwt(self.handle, ctypes.byref(info)))
        if kind == "sticky":
            return int(self.lib.jig_core_add_sticky(self.handle, plugin.base & 0xFFFFFFFF, plugin.size & 0xFFFFFFFF))
        if kind == "exti":
            return int(self.lib.jig_core_add_exti(self.handle, plugin.base & 0xFFFFFFFF, plugin.size & 0xFFFFFFFF))
        if kind == "hsem":
            add = getattr(self.lib, "jig_core_add_hsem", None)
            if add is None:
                return -1
            return int(add(self.handle, plugin.base & 0xFFFFFFFF, plugin.size & 0xFFFFFFFF))
        return -1

    def begin_run(self) -> None:
        machine = self._machine()
        if machine is None:
            return
        self.active = True
        self.trace_on = True
        self._fast_cleared = False
        self.slow_trips = 0
        self.link_syncs = 0
        self.defer_used = False
        self.mmio_fallback = 0
        self.mmio_fallback_addrs.clear()
        self.mmio_fallback_truncated = False
        self.native_dirty = False
        self.lib.jig_core_arm(self.handle, 1)
        self._configure(machine)
        self._set_coverage(machine)
        self._arm_idle(machine)
        self._load_cpu(machine)
        self._load_nvic(machine)
        self._load_devices()
        self._arm_idle(machine)
        self._link_tx = {}
        for kind, plugin, index in self._devices:
            if kind == "usart" and plugin.serial_devices:
                # Bytes already in the queue were handed to the device on the
                # run that produced them. Do not deliver them again.
                self._link_tx[index] = len(plugin.tx)
        hot, uart_hot = self._compute_hot(machine)
        cpu = self._pull_cpu()
        cpu.clock_hot = 1 if hot else 0
        cpu.uart_hot = 1 if uart_hot else 0
        cpu.defer, cpu.retire_budget = self._budget(machine)
        self.lib.jig_core_load_cpu(self.handle, ctypes.byref(cpu))
        owns_idle = _owns_idle(machine)
        self.lib.jig_core_set_uart_notify(self.handle, 0 if owns_idle else (1 if machine._retire_hook is not None else 0))
        self._irq_arm(machine)
        self.lib.jig_core_set_live(self.handle, 1, 0, 0)

    def end_run(self) -> None:
        machine = self._machine()
        if machine is None:
            self.active = False
            self.trace_on = False
            self.lib.jig_core_arm(self.handle, 0)
            return
        cpu = self._pull_cpu()
        if cpu.shadow_live:
            self._flush_devices()
            self._flush_nvic(machine)
            self._flush_cpu(machine, cpu)
        added = int(cpu.fast_blocks)
        machine._fast_block_count += added
        self.lib.jig_core_clear_fast_blocks(self.handle)
        self._fast_cleared = True
        coverage = machine._coverage_map
        if coverage is not None and added:
            if not self._collect_dirty(coverage):
                coverage.rebuild_dirty()
        if self.trace_on:
            self._drain_trace(machine)
        if self.mmio_tracing:
            self.mmio_flush()
        self._publish_fault(machine)
        if not machine.backend.cpu_fault:
            self._finish_idle(machine)
        self.trace_on = False
        self.lib.jig_core_arm(self.handle, 0)
        if not self._irq_python_owns:
            self._irq_store(machine)
        self._warn_mmio_fallback()
        self.active = False

    def note_mmio_fallback(self, address: int) -> None:
        """Count one fast-path access the core handed to Python."""
        self.mmio_fallback += 1
        addr = int(address) & 0xFFFFFFFF
        addrs = self.mmio_fallback_addrs
        if addr in addrs:
            return
        if len(addrs) < 16:
            addrs.append(addr)
        else:
            self.mmio_fallback_truncated = True

    def _warn_mmio_fallback(self) -> None:
        count = self.mmio_fallback
        if count <= 0:
            return
        shown = ", ".join(f"{addr:#x}" for addr in self.mmio_fallback_addrs)
        suffix = "; further addresses omitted" if self.mmio_fallback_truncated else ""
        logger.warning(
            "MMIO fell through to Python %d time%s during fast execution at %s%s",
            count,
            "" if count == 1 else "s",
            shown,
            suffix,
        )

    def _collect_dirty(self, coverage) -> bool:
        """Fill ``coverage.dirty`` from the native bitmap scan.

        Same contract as the C hook's ``jig_collect_dirty``. Returns false
        when the export is missing or the output buffer is too small, so
        the caller can scan the map in Python.
        """
        view = self._cov_view
        collect = getattr(self.lib, "jig_core_collect_dirty", None)
        if view is None or collect is None:
            return False
        cap = len(coverage.buf)
        found = self._dirty_found
        if found is None or len(found) < cap:
            found = (ctypes.c_uint32 * cap)()
            self._dirty_found = found
        count = int(collect(ctypes.addressof(view), cap, found, cap))
        if count < 0:
            return False
        coverage.dirty[:] = found[:count]
        self.native_dirty = True
        return True

    def prepare_snapshot(self) -> None:
        machine = self._machine()
        if machine is None or not self._flags()[0]:
            return
        self._flush_devices()
        self._flush_nvic(machine)
        cpu = self._pull_cpu()
        machine._cycle_acc = int(cpu.cycle_acc)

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
            self.lib.jig_core_set_baseline(self.handle, base, ctypes.addressof(view))

    def restore_region(self, base: int, blob: bytes) -> bool:
        if self._blobs.get(base) is not blob or base not in self._buffers:
            return False
        return bool(self.lib.jig_core_restore_dirty(self.handle, base))

    def mark_dirty(self, address: int, size: int) -> None:
        if size <= 0:
            return
        self.lib.jig_core_mark_dirty(self.handle, address & 0xFFFFFFFF, size & 0xFFFFFFFF)

    def before_mmio(self) -> None:
        machine = self._machine()
        if machine is None or not self.active or not self._flags()[3]:
            return
        self._flush_devices()
        self._flush_nvic(machine)

    def after_mmio(self) -> None:
        machine = self._machine()
        if machine is None or not self.active or not self._flags()[3]:
            return
        self._load_devices()
        self._load_nvic(machine)
        self._refresh_retire(machine)
        hot, uart_hot = self._compute_hot(machine)
        cpu = self._pull_cpu()
        cpu.clock_hot = 1 if hot else 0
        cpu.uart_hot = 1 if uart_hot else 0
        self.lib.jig_core_load_cpu(self.handle, ctypes.byref(cpu))

    def fast_pcs(self):
        count = int(self.lib.jig_core_block_pcs(self.handle, None, 0))
        if count <= 0:
            return []
        pcs = (ctypes.c_uint32 * count)()
        got = int(self.lib.jig_core_block_pcs(self.handle, pcs, count))
        return [(int(pcs[index]),) for index in range(max(got, 0))]

    def sync_from_step(self) -> None:
        self.lib.jig_core_set_live(self.handle, 0, 1, 1)
        machine = self._machine()
        if machine is not None:
            self._publish_redirect(machine)

    def push_trace(self, kind: str, address: int, size: int, value: int) -> None:
        self.lib.jig_core_trace_push(self.handle, kind.encode(), address & 0xFFFFFFFF, size & 0xFFFFFFFF, value & 0xFFFFFFFF)

    def open_mmio_trace(self, path: str) -> int:
        rc = int(self.lib.jig_core_mmio_trace_open(self.handle, os.fsencode(path)))
        self.mmio_tracing = rc == 0
        return rc

    def in_fast_block(self) -> bool:
        return bool(self._flags()[3])

    def mmio_note_engine(self, write: bool, address: int, size: int, value: int) -> None:
        self.lib.jig_core_mmio_trace_sample(
            self.handle,
            1 if write else 0,
            address & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            value & 0xFFFFFFFF,
        )

    def mmio_note_at(self, write: bool, address: int, size: int, value: int, pc: int, insn: int) -> None:
        self.lib.jig_core_mmio_trace_at(
            self.handle,
            1 if write else 0,
            address & 0xFFFFFFFF,
            size & 0xFFFFFFFF,
            value & 0xFFFFFFFF,
            pc & 0xFFFFFFFF,
            insn & ((1 << 64) - 1),
        )

    def mmio_mark(self, seq: int) -> None:
        self.lib.jig_core_mmio_trace_mark(self.handle, seq & 0xFFFFFFFF)

    def mmio_flush(self) -> None:
        self.lib.jig_core_mmio_trace_flush(self.handle)

    def _flags(self) -> tuple[int, int, int, int, int]:
        live = ctypes.c_uint32()
        delegate = ctypes.c_uint32()
        stale = ctypes.c_uint32()
        fast = ctypes.c_uint32()
        blocks = ctypes.c_uint64()
        self.lib.jig_core_flags(
            self.handle,
            ctypes.byref(live),
            ctypes.byref(delegate),
            ctypes.byref(stale),
            ctypes.byref(fast),
            ctypes.byref(blocks),
        )
        return int(live.value), int(delegate.value), int(stale.value), int(fast.value), int(blocks.value)

    def shadow_live(self) -> bool:
        return bool(self._flags()[0])

    def _on_slow(self, address, size, _user) -> None:
        machine = self._machine()
        if machine is None:
            return
        self.slow_trips += 1
        if self.shadow_live():
            self._flush_devices()
            self._flush_nvic(machine)
            self._flush_cpu(machine, self._pull_cpu())
        self.lib.jig_core_set_live(self.handle, 0, 1, 1)
        self._publish_idle(machine)
        if not self._irq_python_owns:
            self._irq_store(machine)
            self._irq_python_owns = True
        machine._on_block(int(address), int(size))
        self._pull_idle(machine)
        hot, uart_hot = self._compute_hot(machine)
        cpu = self._pull_cpu()
        cpu.clock_hot = 1 if hot else 0
        cpu.uart_hot = 1 if uart_hot else 0
        self.lib.jig_core_load_cpu(self.handle, ctypes.byref(cpu))
        self._refresh_retire(machine)
        self._publish_redirect(machine)
        if self._resume(machine, hot, uart_hot):
            self._sync(machine)
        else:
            self.lib.jig_core_set_live(self.handle, 0, 1, 1)

    def _resume(self, machine, hot: bool, uart_hot: bool) -> bool:
        if machine._use_insn or hot or uart_hot:
            return False
        cpu = self._pull_cpu()
        if cpu.defer or cpu.fault or cpu.reset_request or cpu.it_end:
            return False
        return True

    def _sync(self, machine) -> None:
        self._load_cpu(machine)
        self._load_nvic(machine)
        self._load_devices()
        hot, uart_hot = self._compute_hot(machine)
        cpu = self._pull_cpu()
        cpu.clock_hot = 1 if hot else 0
        cpu.uart_hot = 1 if uart_hot else 0
        cpu.defer, cpu.retire_budget = self._budget(machine)
        self.lib.jig_core_load_cpu(self.handle, ctypes.byref(cpu))
        self._publish_redirect(machine)
        self._set_coverage(machine)
        self._irq_load(machine)
        self._irq_python_owns = False
        self.lib.jig_core_set_live(self.handle, 1, 0, 0)

    def _on_step(self, enabled, _user) -> None:
        machine = self._machine()
        if machine is None:
            return
        machine._use_insn = bool(int(enabled))
        machine.backend.set_insn_step(bool(int(enabled)))

    def _on_uart(self, index, _user) -> None:
        self._flush_one(int(index))
        machine = self._machine()
        if machine is not None:
            self._refresh_retire(machine)

    def _on_irq_gate(self, instructions, _user) -> int:
        """Host predicate for a pend the core has already recognized."""
        machine = self._machine()
        if machine is None:
            return 1
        machine._instructions = int(instructions)
        gate = machine.irq_policy.gate
        if gate is None:
            return 1
        return 1 if gate() else 0

    def _on_irq_note(self, irq, reason, instructions, pc, _user) -> None:
        """Log a pend and tell ``devstate``. The event list is stored at the boundary."""
        machine = self._machine()
        if machine is None:
            return
        machine._instructions = int(instructions)
        reason_i = int(reason)
        reason_s = _IRQ_REASONS[reason_i] if 0 <= reason_i < len(_IRQ_REASONS) else "config"
        irq_i = int(irq)
        address = int(pc) & ~1
        logging.getLogger("rehost.irqpolicy").info(
            "irq policy pended IRQ %d at %#x after %d instructions (%s)",
            irq_i,
            address,
            int(instructions),
            reason_s,
        )
        note = machine.irq_policy.on_pend
        if note is not None:
            note(irq_i, reason_s)

    def _irq_arm(self, machine) -> None:
        """Copy the host policy into the core for this execution."""
        policy = machine.irq_policy
        gate = 0
        note = 0
        if policy.enabled:
            if policy.gate is not None:
                gate = ctypes.cast(self._irq_gate_cb, ctypes.c_void_p).value or 0
            note = ctypes.cast(self._irq_note_cb, ctypes.c_void_p).value or 0
        self.lib.jig_core_set_irq_hooks(self.handle, gate, note)
        self._irq_load(machine)
        self._irq_python_owns = False

    def _irq_load(self, machine) -> None:
        """Python policy state becomes the core's copy."""
        policy = machine.irq_policy
        if not policy.enabled:
            self.lib.jig_core_irq_load(self.handle, None, 0, None, 0, None, 0, 0, 8, 32)
            return
        lines = (_IrqLine * 256)()
        enabled_now = policy._enabled_now
        for irq in range(256):
            flags = 0
            if irq in policy.kept:
                flags |= _IRQ_KEPT
            if irq in policy.rejected:
                flags |= _IRQ_REJECTED
            if irq in policy._fired:
                flags |= _IRQ_FIRED
            if irq < len(enabled_now) and enabled_now[irq]:
                flags |= _IRQ_ENABLED_NOW
            if irq in policy._enabled_at:
                flags |= _IRQ_HAS_AT
                lines[irq].enabled_at = int(policy._enabled_at[irq]) & _UNLIM
            if irq in policy.armed:
                flags |= _IRQ_ARMED
            if irq in policy._in_handler:
                flags |= _IRQ_IN_HANDLER
            if irq in policy._completed:
                flags |= _IRQ_COMPLETED
            lines[irq].handler_edges = int(policy.handler_edges.get(irq, 0)) & 0xFFFFFFFF
            lines[irq].flags = flags
        hit_items = list(policy._pc_hits.items())
        hits = (_IrqHit * len(hit_items))() if hit_items else None
        for slot, (pc, count) in enumerate(hit_items):
            hits[slot].pc = int(pc) & 0xFFFFFFFF
            hits[slot].count = int(count) & 0xFFFFFFFF
        event_items = list(policy.events)
        events = (_IrqEvent * len(event_items))() if event_items else None
        reason_of = {name: index for index, name in enumerate(_IRQ_REASONS)}
        for slot, event in enumerate(event_items):
            events[slot].irq = int(event["irq"]) & 0xFFFFFFFF
            events[slot].reason = reason_of.get(str(event["reason"]), 3)
            events[slot].instructions = int(event["instructions"]) & _UNLIM
            pc = event["pc"]
            events[slot].pc = int(pc, 0) if isinstance(pc, str) else int(pc) & 0xFFFFFFFF
        if self.lib.jig_core_irq_load(
            self.handle,
            lines,
            256,
            hits,
            len(hit_items),
            events,
            len(event_items),
            1,
            int(policy.idle_hits) & 0xFFFFFFFF,
            int(policy.post_config) & 0xFFFFFFFF,
        ) != 0:
            raise RuntimeError("jig_core_irq_load failed")

    def _irq_store(self, machine) -> None:
        """Core policy state becomes the host object ``finish`` reads."""
        policy = machine.irq_policy
        if not policy.enabled:
            return
        nlines = int(self.lib.jig_core_irq_lines(self.handle, None, 0))
        lines = (_IrqLine * max(nlines, 0))()
        if nlines > 0:
            nlines = int(self.lib.jig_core_irq_lines(self.handle, lines, nlines))
        nhits = int(self.lib.jig_core_irq_hits(self.handle, None, 0))
        hits = (_IrqHit * max(nhits, 0))()
        if nhits > 0:
            nhits = int(self.lib.jig_core_irq_hits(self.handle, hits, nhits))
        nevents = int(self.lib.jig_core_irq_events(self.handle, None, 0))
        events = (_IrqEvent * max(nevents, 0))()
        if nevents > 0:
            nevents = int(self.lib.jig_core_irq_events(self.handle, events, nevents))
        kept: set[int] = set()
        rejected: set[int] = set()
        fired: set[int] = set()
        armed: set[int] = set()
        in_handler: set[int] = set()
        completed: set[int] = set()
        enabled_now = [False] * 256
        enabled_at: dict[int, int] = {}
        handler_edges: dict[int, int] = {}
        for irq in range(min(max(nlines, 0), 256)):
            flags = int(lines[irq].flags)
            if flags & _IRQ_KEPT:
                kept.add(irq)
            if flags & _IRQ_REJECTED:
                rejected.add(irq)
            if flags & _IRQ_FIRED:
                fired.add(irq)
            if flags & _IRQ_ENABLED_NOW and irq < 256:
                enabled_now[irq] = True
            if flags & _IRQ_HAS_AT:
                enabled_at[irq] = int(lines[irq].enabled_at)
            if flags & _IRQ_ARMED:
                armed.add(irq)
            if flags & _IRQ_IN_HANDLER:
                in_handler.add(irq)
            if flags & _IRQ_COMPLETED:
                completed.add(irq)
            edges = int(lines[irq].handler_edges)
            if edges:
                handler_edges[irq] = edges
        policy.kept = kept
        policy.rejected = rejected
        policy._fired = fired
        policy._enabled_now = enabled_now
        policy._enabled_at = enabled_at
        policy.armed = armed
        policy._in_handler = in_handler
        policy._completed = completed
        policy.handler_edges = handler_edges
        policy._pc_hits = {
            int(hits[slot].pc) & ~1: int(hits[slot].count) for slot in range(max(nhits, 0))
        }
        stored = []
        for slot in range(max(nevents, 0)):
            reason_i = int(events[slot].reason)
            reason_s = _IRQ_REASONS[reason_i] if 0 <= reason_i < len(_IRQ_REASONS) else "config"
            stored.append(
                {
                    "irq": int(events[slot].irq),
                    "reason": reason_s,
                    "instructions": int(events[slot].instructions),
                    "pc": f"0x{int(events[slot].pc):x}",
                }
            )
        policy.events = stored

    def _on_link(self, index, steps, cycles, _user) -> int:
        """Deliver owed time and new TX bytes to a claimed UART's serial device.

        Returns ``(due_steps << 32) | due_cycles``. ``0xFFFFFFFF`` in a half
        means that unit has nothing scheduled.
        """
        return self._service_link(int(index), int(steps), int(cycles))

    def _service_link(self, index: int, steps: int, cycles: int) -> int:
        self.link_syncs += 1
        plugin = self._plugin_at(index)
        if plugin is None or not getattr(plugin, "serial_devices", None):
            return _LINK_NEVER
        for kind, _other, dev_index in self._devices:
            if kind == "rcc":
                self._flush_one(dev_index)
        saved = plugin._inject
        captured: list[int] = []

        def capture(irq: int, box: list[int] = captured) -> None:
            irq = int(irq)
            if irq not in box:
                box.append(irq)

        plugin._inject = capture
        try:
            keep = None
            if plugin._paced:
                # Rust does not advance a paced transmitter. Python's TXE/TC
                # are the ones the transceiver just computed.
                keep = (plugin._txe, plugin._tc, plugin._phase, plugin._txe_line, plugin._tc_line, plugin._tx_quiet)
            self._flush_usart(plugin, index)
            if keep is not None:
                plugin._txe, plugin._tc, plugin._phase, plugin._txe_line, plugin._tc_line, plugin._tx_quiet = keep
            if steps or cycles:
                plugin.tick_serial(steps, cycles)
            cursor = min(self._link_tx.get(index, 0), len(plugin.tx))
            fresh = bytes(plugin.tx[cursor:])
            self._link_tx[index] = len(plugin.tx)
            for byte in fresh:
                for link in plugin.serial_devices:
                    link.on_tx(byte, plugin)
            self._load_usart(plugin, index)
        finally:
            plugin._inject = saved
        for irq in captured:
            self.lib.jig_core_pend_irq(self.handle, irq)
        due_steps, due_cycles = _link_due(plugin)
        return ((due_steps & _LINK_MASK) << 32) | (due_cycles & _LINK_MASK)

    def _plugin_at(self, index: int):
        for _kind, plugin, dev_index in self._devices:
            if dev_index == index:
                return plugin
        return None

    def _on_mmio(self, address, size, value, is_write, _user) -> None:
        machine = self._machine()
        if machine is None:
            return
        # The fast path's shadow is ahead of the Python plugins. Publish it
        # before a fallback read-modify-write, then take the result back.
        # Stepped blocks already own the Python copy; before/after no-op there.
        self.before_mmio()
        try:
            addr = int(address)
            size_n = int(size)
            if _SCS <= addr < _SCS + 0x1000 and not (0xE000E010 <= addr < 0xE000E020):
                machine._note_fast_mmio_fallback(addr)
                if int(is_write):
                    machine.backend._on_scs_write(addr, size_n, int(value))
                    machine._note_mmio("write", addr, size_n, int(value))
                else:
                    machine.backend._on_scs_read(addr, size_n, 0)
                    observed = 0
                    if machine._mmio_owner is not None and size_n in (1, 2, 4):
                        observed = int.from_bytes(machine.backend.read_memory(addr, size_n), "little")
                    machine._note_mmio("read", addr, size_n, observed)
                return
            if int(is_write):
                machine._on_write_body(addr, int(size), int(value))
            else:
                machine._on_read_body(addr, int(size), 0)
        finally:
            self.after_mmio()

    def _pull_cpu(self) -> _Cpu:
        cpu = _Cpu()
        self.lib.jig_core_store_cpu(self.handle, ctypes.byref(cpu))
        return cpu

    def _load_cpu(self, machine) -> None:
        cpu = _Cpu()
        cpu.instructions = machine._instructions & _UNLIM
        cpu.cycle_acc = machine._cycle_acc & _UNLIM
        cpu.edge_prev = machine._edge_prev & 0xFFFFFFFF
        coverage = machine._coverage_map
        cpu.cov_prev = 0 if coverage is None else coverage.prev & 0xFFFFFFFF
        cpu.use_insn = 1 if machine._use_insn else 0
        pcs = list(machine._recent_pcs)
        edges = list(machine._recent_edges)
        cpu.recent_len = len(pcs)
        for index, pc in enumerate(pcs):
            cpu.recent_pc[index] = pc & 0xFFFFFFFF
            cpu.recent_edge[index] = edges[index] & 0xFFFFFFFF
        nvic = getattr(machine.backend, "nvic", None)
        cpu.in_handler = 1 if nvic is not None and nvic.active else 0
        cpu.fault = 1 if nvic is not None and nvic.fault else 0
        cpu.it_end = 0 if nvic is None else int(nvic.it_end) & 0xFFFFFFFF
        cpu.reset_request = _reset_code(None if nvic is None else nvic.reset_request)
        hot, uart_hot = self._compute_hot(machine)
        cpu.clock_hot = 1 if hot else 0
        cpu.uart_hot = 1 if uart_hot else 0
        cpu.defer, cpu.retire_budget = self._budget(machine)
        self.lib.jig_core_load_cpu(self.handle, ctypes.byref(cpu))
        self._publish_redirect(machine)

    def _flush_cpu(self, machine, cpu: _Cpu) -> None:
        machine._instructions = int(cpu.instructions)
        machine._edge_prev = int(cpu.edge_prev)
        machine._cycle_acc = int(cpu.cycle_acc)
        machine._use_insn = bool(cpu.use_insn)
        machine._recent_pcs.clear()
        machine._recent_edges.clear()
        for index in range(int(cpu.recent_len)):
            machine._recent_pcs.append(int(cpu.recent_pc[index]))
            machine._recent_edges.append(int(cpu.recent_edge[index]))
        coverage = machine._coverage_map
        if coverage is not None:
            coverage.prev = int(cpu.cov_prev)
        self._apply_consumed(machine)
        self._publish_redirect(machine)

    def _publish_redirect(self, machine) -> None:
        redirect = getattr(machine.backend, "_redirect_pc", None)
        if redirect is None:
            self.lib.jig_core_set_redirect(self.handle, 0, 0)
        else:
            self.lib.jig_core_set_redirect(self.handle, 1, int(redirect) & ~1)

    def _load_nvic(self, machine) -> None:
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        image = _Nvic()
        image.prigroup = int(nvic.prigroup) & 7
        image.vtor = int(nvic.vtor) & 0xFFFFFF80
        image.ccr = int(nvic.ccr) & 0xFFFFFFFF
        image.scr = int(nvic.scr) & 0xFFFFFFFF
        image.shcsr = int(nvic.shcsr) & 0xFFFFFFFF
        image.cpuid = int(getattr(nvic, "cpuid_value", 0x410FC231)) & 0xFFFFFFFF
        image.nmi = 1 if nvic.nmi_pending else 0
        image.pendsv = 1 if nvic.pendsv_pending else 0
        image.systick = 1 if nvic.systick_pending else 0
        for index, flag in enumerate(nvic.external_pending):
            image.ext_pending[index] = 1 if flag else 0
        for index, flag in enumerate(nvic.external_enabled):
            image.ext_enabled[index] = 1 if flag else 0
        for index, priority in enumerate(nvic.external_priority):
            image.ext_prio[index] = int(priority) & 0xFF
        for exc in nvic.active:
            if 0 <= int(exc) < 272:
                image.active[int(exc)] = 1
        for exc, value in nvic.shpr.items():
            if 0 <= int(exc) < 16:
                image.shpr[int(exc)] = int(value) & 0xFF
        self.lib.jig_core_load_nvic(self.handle, ctypes.byref(image))

    def _flush_nvic(self, machine) -> None:
        nvic = getattr(machine.backend, "nvic", None)
        if nvic is None:
            return
        image = _Nvic()
        self.lib.jig_core_store_nvic(self.handle, ctypes.byref(image))
        nvic.prigroup = int(image.prigroup) & 7
        nvic.vtor = int(image.vtor) & 0xFFFFFF80
        nvic.ccr = int(image.ccr) & 0xFFFFFFFF
        nvic.scr = int(image.scr) & 0xFFFFFFFF
        nvic.shcsr = int(image.shcsr) & 0xFFFFFFFF
        nvic.nmi_pending = bool(image.nmi)
        nvic.pendsv_pending = bool(image.pendsv)
        nvic.systick_pending = bool(image.systick)
        for index in range(256):
            nvic.external_pending[index] = bool(image.ext_pending[index])
            nvic.external_enabled[index] = bool(image.ext_enabled[index])
            nvic.external_priority[index] = int(image.ext_prio[index])
        nvic.active = {index for index in range(272) if image.active[index]}
        for exc in list(nvic.shpr):
            nvic.shpr[exc] = int(image.shpr[int(exc)]) & 0xFF
        nvic.it_end = int(self._pull_cpu().it_end)
        code = int(self._pull_cpu().reset_request)
        nvic.reset_request = {1: "AIRCR.SYSRESETREQ", 2: "AIRCR.VECTRESET"}.get(code)
        machine.backend._sync_pending_irqs()

    def _load_devices(self) -> None:
        for kind, plugin, index in self._devices:
            if kind == "usart":
                self._load_usart(plugin, index)
            elif kind == "gpio":
                self._set_cells(plugin, index)
                level_set, level_bits = _levels(plugin)
                self.lib.jig_core_load_gpio_levels(self.handle, index, level_set, level_bits)
            elif kind == "adc":
                self._set_cells(plugin, index)
                self._load_adc(plugin, index)
            elif kind == "tim":
                self._set_cells(plugin, index)
                state = _TimState()
                state.acc = int(plugin._acc) & _UNLIM
                self.lib.jig_core_load_tim(self.handle, index, ctypes.byref(state))
            elif kind == "systick":
                state = _SystickState()
                state.ctrl = int(plugin.ctrl) & 7
                state.load = int(plugin.load) & 0xFFFFFF
                state.val = int(plugin.val) & 0xFFFFFF
                state.countflag = 1 if plugin.countflag else 0
                state.irq_pending = 1 if plugin.irq_pending else 0
                self.lib.jig_core_load_systick(self.handle, index, ctypes.byref(state))
            elif kind == "dwt":
                state = _DwtState()
                state.ctrl = int(plugin.ctrl) & 0xFFFFFFFF
                state.cyccnt = int(plugin.cyccnt) & 0xFFFFFFFF
                self.lib.jig_core_load_dwt(self.handle, index, ctypes.byref(state))
                self._set_cells(plugin, index)
            elif kind == "sticky":
                self._set_cells(plugin, index)
                self._load_modeled(plugin, index)
            else:
                self._set_cells(plugin, index)
        self._load_poll()

    def _flush_devices(self) -> None:
        for _kind, _plugin, index in self._devices:
            self._flush_one(index)
        self._flush_poll()

    def _flush_one(self, index: int) -> None:
        for kind, plugin, dev_index in self._devices:
            if dev_index != index:
                continue
            if kind == "usart":
                self._flush_usart(plugin, index)
            elif kind == "adc":
                self._apply_cells(plugin, index)
                self._flush_adc(plugin, index)
            elif kind == "tim":
                self._apply_cells(plugin, index)
                state = _TimState()
                self.lib.jig_core_store_tim(self.handle, index, ctypes.byref(state))
                plugin._acc = int(state.acc)
            elif kind == "systick":
                state = _SystickState()
                self.lib.jig_core_store_systick(self.handle, index, ctypes.byref(state))
                plugin.ctrl = int(state.ctrl) & 7
                plugin.load = int(state.load) & 0xFFFFFF
                plugin.val = int(state.val) & 0xFFFFFF
                plugin.countflag = bool(state.countflag)
                plugin.irq_pending = bool(state.irq_pending)
            elif kind == "dwt":
                state = _DwtState()
                self.lib.jig_core_store_dwt(self.handle, index, ctypes.byref(state))
                plugin.ctrl = int(state.ctrl) & 0xFFFFFFFF
                plugin.cyccnt = int(state.cyccnt) & 0xFFFFFFFF
                self._apply_cells(plugin, index)
                plugin.ctrl = int(state.ctrl) & 0xFFFFFFFF
                plugin.cyccnt = int(state.cyccnt) & 0xFFFFFFFF
            elif kind == "gpio":
                self._apply_cells(plugin, index)
            elif kind == "sticky":
                self._apply_cells(plugin, index)
                self._apply_modeled(plugin, index)
            else:
                self._apply_cells(plugin, index)
            return

    def _load_usart(self, plugin, index: int) -> None:
        state = _UsartState()
        state.tx_dropped = int(plugin.tx_dropped)
        state.armed = 1 if plugin.rx_irq_armed else 0
        state.phase = _PHASE.get(plugin._phase, 0)
        state.txe = 1 if plugin._txe else 0
        state.tc = 1 if plugin._tc else 0
        state.txe_line = 1 if plugin._txe_line else 0
        state.tc_line = 1 if plugin._tc_line else 0
        state.quiet = 1 if plugin._tx_quiet else 0
        state.rx_flags = int(plugin._rtof) | int(plugin._idle) << 1 | int(plugin._idle_seen) << 2
        controls = sorted((int(off), int(val) & 0xFFFFFFFF) for off, val in plugin._controls.items())
        state.nctrl = len(controls)
        ctrl = (_Cell * len(controls))() if controls else None
        for slot, (off, val) in enumerate(controls):
            ctrl[slot].off = off
            ctrl[slot].val = val
        tx = bytes(plugin.tx)
        rx = bytes(plugin.rx)
        tx_buf = (ctypes.c_uint8 * len(tx)).from_buffer_copy(tx) if tx else None
        rx_buf = (ctypes.c_uint8 * len(rx)).from_buffer_copy(rx) if rx else None
        self.lib.jig_core_usart_load(
            self.handle, index, ctypes.byref(state), ctrl, tx_buf, len(tx), rx_buf, len(rx)
        )

    def _flush_usart(self, plugin, index: int) -> None:
        state = _UsartState()
        self.lib.jig_core_usart_store(self.handle, index, ctypes.byref(state))
        tx_len = int(self.lib.jig_core_copy_tx(self.handle, index, None, 0))
        rx_len = int(self.lib.jig_core_copy_rx(self.handle, index, None, 0))
        tx = (ctypes.c_uint8 * max(tx_len, 0))()
        rx = (ctypes.c_uint8 * max(rx_len, 0))()
        if tx_len > 0:
            self.lib.jig_core_copy_tx(self.handle, index, tx, tx_len)
        if rx_len > 0:
            self.lib.jig_core_copy_rx(self.handle, index, rx, rx_len)
        plugin.tx = bytearray(tx[:tx_len])
        plugin.rx = bytearray(rx[:rx_len])
        plugin.tx_dropped = int(state.tx_dropped)
        plugin.rx_irq_armed = bool(state.armed)
        plugin._phase = _PHASE_NAME.get(int(state.phase), "idle")
        plugin._txe = bool(state.txe)
        plugin._tc = bool(state.tc)
        plugin._txe_line = bool(state.txe_line)
        plugin._tc_line = bool(state.tc_line)
        plugin._tx_quiet = bool(state.quiet)
        plugin._rtof = bool(state.rx_flags & 1)
        plugin._idle = bool(state.rx_flags & 2)
        plugin._idle_seen = bool(state.rx_flags & 4)
        nctrl = int(state.nctrl)
        if nctrl:
            ctrl = (_Cell * nctrl)()
            got = int(self.lib.jig_core_usart_ctrls(self.handle, index, ctrl, nctrl))
            for slot in range(max(got, 0)):
                if int(ctrl[slot].off) in plugin._controls:
                    plugin._controls[int(ctrl[slot].off)] = int(ctrl[slot].val)

    def _load_adc(self, plugin, index: int) -> None:
        state = _AdcState()
        state.sr = int(plugin.sr) & 0x1F
        state.dr = int(plugin._dr) & 0xFFFF
        jdr = list(plugin._jdr) + [0, 0, 0, 0]
        state.jdr0, state.jdr1, state.jdr2, state.jdr3 = (int(item) & 0xFFFF for item in jdr[:4])
        seq = [int(item) & 31 for item in plugin._sequence]
        state.seq_len = len(seq)
        state.seq_index = int(plugin._seq_index)
        state.armed = 1 if plugin._armed else 0
        arr = (ctypes.c_uint32 * len(seq))(*seq) if seq else None
        self.lib.jig_core_load_adc(self.handle, index, ctypes.byref(state), arr)

    def _flush_adc(self, plugin, index: int) -> None:
        state = _AdcState()
        seq = (ctypes.c_uint32 * 16)()
        self.lib.jig_core_store_adc(self.handle, index, ctypes.byref(state), seq, 16)
        plugin.sr = int(state.sr) & 0x1F
        plugin.cells[0] = plugin.sr
        plugin._dr = int(state.dr) & 0xFFFF
        plugin._jdr = [int(state.jdr0), int(state.jdr1), int(state.jdr2), int(state.jdr3)]
        plugin._sequence = [int(seq[i]) & 31 for i in range(int(state.seq_len))]
        plugin._seq_index = int(state.seq_index)
        plugin._armed = bool(state.armed)
        plugin._update_irq_line()

    def _sticky_windows(self) -> list[tuple[int, int]]:
        return [
            (int(plugin.base) & 0xFFFFFFFF, int(plugin.size) & 0xFFFFFFFF)
            for kind, plugin, _index in self._devices
            if kind == "sticky"
        ]

    @staticmethod
    def _in_windows(addr: int, windows: list[tuple[int, int]]) -> bool:
        for base, size in windows:
            if base <= addr < base + size:
                return True
        return False

    def _load_modeled(self, plugin, index: int) -> None:
        base = set(getattr(type(plugin), "modeled_offsets", ()))
        extra = sorted(int(off) & 0xFFFFFFFF for off in getattr(plugin, "_modeled", ()) if int(off) not in base)
        arr = (ctypes.c_uint32 * len(extra))(*extra) if extra else None
        self.lib.jig_core_sticky_set_modeled(self.handle, index, arr, len(extra))

    def _apply_modeled(self, plugin, index: int) -> None:
        count = int(self.lib.jig_core_sticky_modeled(self.handle, index, None, 0))
        modeled = set(getattr(type(plugin), "modeled_offsets", ()))
        if count > 0:
            arr = (ctypes.c_uint32 * count)()
            got = int(self.lib.jig_core_sticky_modeled(self.handle, index, arr, count))
            for slot in range(max(got, 0)):
                modeled.add(int(arr[slot]))
        plugin._modeled = modeled

    def _load_poll(self) -> None:
        machine = self._machine()
        windows = self._sticky_windows()
        if machine is None or not windows:
            return
        sticky_items = [
            (int(addr) & 0xFFFFFFFF, int(value) & 0xFFFFFFFF)
            for addr, value in machine.poll.sticky.items()
            if self._in_windows(int(addr) & 0xFFFFFFFF, windows)
        ]
        run_items = []
        for (pc, addr), run in machine.poll._runs.items():
            addr_i = int(addr) & 0xFFFFFFFF
            if not self._in_windows(addr_i, windows):
                continue
            run_items.append((int(pc) & 0xFFFFFFFE, addr_i, int(run.count) & 0xFFFFFFFF, int(run.value) & 0xFFFFFFFF))
        sticky = (_Cell * len(sticky_items))() if sticky_items else None
        for slot, (addr, value) in enumerate(sticky_items):
            sticky[slot].off = addr
            sticky[slot].val = value
        runs = (_PollRun * len(run_items))() if run_items else None
        for slot, (pc, addr, count, value) in enumerate(run_items):
            runs[slot].pc = pc
            runs[slot].addr = addr
            runs[slot].count = count
            runs[slot].value = value
        self.lib.jig_core_poll_load(
            self.handle,
            sticky,
            len(sticky_items),
            runs,
            len(run_items),
        )

    def _flush_poll(self) -> None:
        machine = self._machine()
        windows = self._sticky_windows()
        if machine is None or not windows:
            return
        from rehost.poll import _Run

        nsticky = int(self.lib.jig_core_poll_sticky(self.handle, None, 0))
        nruns = int(self.lib.jig_core_poll_runs(self.handle, None, 0))
        sticky_arr = (_Cell * max(nsticky, 0))()
        run_arr = (_PollRun * max(nruns, 0))()
        if nsticky > 0:
            nsticky = int(self.lib.jig_core_poll_sticky(self.handle, sticky_arr, nsticky))
        if nruns > 0:
            nruns = int(self.lib.jig_core_poll_runs(self.handle, run_arr, nruns))
        kept_sticky = {
            int(addr) & 0xFFFFFFFF: int(value) & 0xFFFFFFFF
            for addr, value in machine.poll.sticky.items()
            if not self._in_windows(int(addr) & 0xFFFFFFFF, windows)
        }
        for slot in range(max(nsticky, 0)):
            kept_sticky[int(sticky_arr[slot].off) & 0xFFFFFFFF] = int(sticky_arr[slot].val) & 0xFFFFFFFF
        machine.poll.sticky = kept_sticky
        kept_runs = {
            key: run
            for key, run in machine.poll._runs.items()
            if not self._in_windows(int(key[1]) & 0xFFFFFFFF, windows)
        }
        for slot in range(max(nruns, 0)):
            pc = int(run_arr[slot].pc) & 0xFFFFFFFE
            addr = int(run_arr[slot].addr) & 0xFFFFFFFF
            kept_runs[(pc, addr)] = _Run(count=int(run_arr[slot].count), value=int(run_arr[slot].value) & 0xFFFFFFFF)
        machine.poll._runs = kept_runs

    def _on_poll(self, address, size, old, new, count, _user) -> None:
        """Log one satisfied poll the same way ``PollTracker.observe_read`` does."""
        from rehost.poll import _Condition, _label

        machine = self._machine()
        if machine is None:
            return
        address = int(address) & 0xFFFFFFFF
        size_n = int(size)
        old_v = int(old) & 0xFFFFFFFF
        new_v = int(new) & 0xFFFFFFFF
        count_n = int(count)
        region = machine._plugin_region(address, size_n if size_n in (1, 2, 4) else 1)
        if region is None or region.peripheral is None:
            label = f"MMIO {address & ~3:#x}"
        else:
            base = region.base
            peripheral = region.peripheral

            def describe(offset: int, bit: int | None, _base: int = base, _peripheral=peripheral) -> str:
                return _peripheral.describe_access(offset - _base, bit)

            label = _label(describe, address & ~3, old_v, new_v, size_n, _Condition("beq", 0, 0))
        message = f"spinning on {label}, satisfied after {count_n} reads"
        machine.poll.events.append(message)
        logging.getLogger("rehost.poll").info(message)

    def _set_cells(self, plugin, index: int) -> None:
        cells = _cell_array(plugin)
        self.lib.jig_core_set_cells(self.handle, index, cells, 0 if cells is None else len(cells))

    def _apply_cells(self, plugin, index: int) -> None:
        count = int(self.lib.jig_core_get_cells(self.handle, index, None, 0))
        if count <= 0 or not hasattr(plugin, "cells"):
            if type(plugin).__name__ == "Dwt":
                self._apply_dwt_words(plugin, index)
            return
        arr = (_Cell * count)()
        got = int(self.lib.jig_core_get_cells(self.handle, index, arr, count))
        for slot in range(max(got, 0)):
            plugin.cells[int(arr[slot].off)] = int(arr[slot].val) & 0xFFFFFFFF
        # Python ``Rcc.write`` recomputes ``clocks``. A native store, including
        # a bit-band alias of CR or CSR, never calls that method, so derive
        # the clock tree again when the cells are published.
        if type(plugin).__name__ in ("Rcc", "RccF1"):
            plugin.clocks = plugin._recompute()
        if type(plugin).__name__ == "Dwt":
            self._apply_dwt_words(plugin, index)

    def _apply_dwt_words(self, plugin, index: int) -> None:
        count = int(self.lib.jig_core_get_cells(self.handle, index, None, 0))
        if count <= 0:
            return
        arr = (_Cell * count)()
        got = int(self.lib.jig_core_get_cells(self.handle, index, arr, count))
        for slot in range(max(got, 0)):
            off = int(arr[slot].off)
            val = int(arr[slot].val) & 0xFFFFFFFF
            if off in (0, 4):
                continue
            if val:
                plugin.words[off] = val
            else:
                plugin.words.pop(off, None)

    def _set_coverage(self, machine) -> None:
        coverage = machine._coverage_map
        if coverage is None:
            self._cov_view = None
            self.lib.jig_core_set_coverage(self.handle, 0, 0, 0)
            return
        self._cov_view = ctypes.c_char.from_buffer(coverage.buf)
        self.lib.jig_core_set_coverage(
            self.handle, ctypes.addressof(self._cov_view), coverage.mask, coverage.prev & coverage.mask
        )

    def _compute_hot(self, machine) -> tuple[bool, bool]:
        from rehost.blockfast import _uart_needs_python

        hot = False
        owned = set(self._by_plugin)
        for method in machine._clock_hooks:
            plugin = getattr(method, "__self__", None)
            name = type(plugin).__name__ if plugin is not None else ""
            if name in ("Tim", "Dwt", "AdcF1") and id(plugin) in owned:
                continue
            if name == "I2c" and plugin is not None:
                cr2 = plugin.cells.get(0x04, 0)
                if plugin.devices or (cr2 & ((1 << 8) | (1 << 9))):
                    hot = True
                continue
            hot = True
        if machine._clock_timers:
            hot = True
        cmplog = machine._cmplog
        if machine.config.run.collect_coverage or machine._rx_feed is not None or (cmplog is not None and cmplog.active):
            hot = True
        uart_hot = False
        for plugin in machine._clock_uarts:
            if id(plugin) in owned:
                continue
            if _uart_needs_python(plugin):
                uart_hot = True
        return hot, uart_hot

    def _budget(self, machine) -> tuple[int, int]:
        hook = machine._retire_hook
        if hook is None:
            return 0, _UNLIM
        if _owns_idle(machine):
            return 0, _UNLIM
        budget = getattr(hook, "native_span_budget", None)
        if budget is None:
            self.defer_used = True
            return 1, 0
        return 0, int(budget()) & _UNLIM

    def _arm_idle(self, machine) -> None:
        watch = _exec_quiet(machine._retire_hook)
        if watch is None:
            self.lib.jig_core_set_idle(self.handle, -1, 0, 0, 0)
            return
        index = self._by_plugin.get(id(watch.uart))
        if index is None:
            watch.rust_idle = False
            self.lib.jig_core_set_idle(self.handle, -1, 0, 0, 0)
            return
        self.lib.jig_core_set_idle(
            self.handle,
            int(index),
            int(watch.idle) & _UNLIM,
            len(watch.uart.tx) & 0xFFFFFFFF,
            int(watch.quiet) & _UNLIM,
        )
        watch.rust_idle = True

    def _publish_idle(self, machine) -> None:
        watch = _exec_quiet(machine._retire_hook)
        if watch is None or not getattr(watch, "rust_idle", False):
            return
        tx_len = ctypes.c_uint32()
        quiet = ctypes.c_uint64()
        self.lib.jig_core_idle_get(self.handle, ctypes.byref(tx_len), ctypes.byref(quiet))
        watch.tx_len = int(tx_len.value)
        watch.quiet = int(quiet.value)

    def _pull_idle(self, machine) -> None:
        watch = _exec_quiet(machine._retire_hook)
        if watch is None or not getattr(watch, "rust_idle", False):
            return
        index = self._by_plugin.get(id(watch.uart))
        if index is None:
            return
        self.lib.jig_core_set_idle(
            self.handle,
            int(index),
            int(watch.idle) & _UNLIM,
            int(watch.tx_len) & 0xFFFFFFFF,
            int(watch.quiet) & _UNLIM,
        )

    def _finish_idle(self, machine) -> None:
        if not int(self.lib.jig_core_idle_halted(self.handle)):
            return
        watch = _exec_quiet(machine._retire_hook)
        if watch is None:
            return
        self._publish_idle(machine)
        from rehost.result import STATUS_HALTED

        machine.request_stop(
            STATUS_HALTED,
            f"uart {watch.uart.name} rx empty and tx quiet for {watch.idle} instructions",
        )

    def _publish_fault(self, machine) -> None:
        text = ctypes.create_string_buffer(512)
        if self.lib.jig_core_fault_text(self.handle, text, 512) != 0:
            return
        detail = text.value.decode()
        if not detail:
            return
        backend = machine.backend
        if not backend.cpu_fault:
            backend.cpu_fault = detail
        nvic = getattr(backend, "nvic", None)
        if nvic is not None and not nvic.fault:
            nvic.fault = detail

    def _on_redirect(self, kind, pc, _user) -> None:
        machine = self._machine()
        if machine is None:
            return
        backend = machine.backend
        kind = int(kind)
        pc = int(pc) & 0xFFFFFFFF
        if kind == 1:
            backend._redirect_pc = pc & ~1
            return
        if kind == 2:
            expected = backend._redirect_pc
            landed = pc & ~1
            if expected is None:
                expected = landed
            backend.cpu_fault = (
                "Unicorn dropped the PC write "
                f"(redirect to {int(expected):#x}, landed at {landed:#x})"
            )
            backend._redirect_pc = None
            backend.stop()
            return
        backend._redirect_pc = None

    def _refresh_retire(self, machine) -> None:
        consumed = int(self.lib.jig_core_take_consumed(self.handle))
        hook = machine._retire_hook
        apply = None if hook is None else getattr(hook, "apply_native_span", None)
        if consumed > 0 and apply is not None:
            apply(consumed)
        defer, budget = self._budget(machine)
        self.lib.jig_core_set_budget(self.handle, budget, defer)

    def _apply_consumed(self, machine) -> None:
        self._refresh_retire(machine)

    def _drain_trace(self, machine) -> None:
        from rehost.result import TraceEntry

        total = int(self.lib.jig_core_trace_total(self.handle))
        count = int(self.lib.jig_core_trace_len(self.handle))
        machine._trace.clear()
        machine._trace_total = total
        kind = ctypes.create_string_buffer(32)
        addr = ctypes.c_uint32()
        size = ctypes.c_uint32()
        value = ctypes.c_uint32()
        for index in range(count):
            if self.lib.jig_core_trace_at(self.handle, index, kind, 32, ctypes.byref(addr), ctypes.byref(size), ctypes.byref(value)) != 0:
                break
            machine._trace.append(
                TraceEntry(kind=kind.value.decode(), address=int(addr.value), size=int(size.value), value=int(value.value))
            )


def _exec_quiet(hook):
    """The ``_ExecQuiet`` watcher installed as ``on_retired``, if that is the hook."""
    owner = getattr(hook, "__self__", None)
    if owner is None or type(owner).__name__ != "_ExecQuiet":
        return None
    module = type(owner).__module__
    if module != "rehost.fuzz" and not module.endswith(".fuzz"):
        return None
    return owner


def _owns_idle(machine) -> bool:
    watch = _exec_quiet(machine._retire_hook)
    return bool(watch is not None and getattr(watch, "rust_idle", False))


_LINK_MASK = 0xFFFFFFFF
_LINK_NEVER = (_LINK_MASK << 32) | _LINK_MASK


def _link_due(plugin) -> tuple[int, int]:
    """Steps and cycles until a serial device can change TXE, TC, or RX.

    ``0`` means the next retired chunk. ``0xFFFFFFFF`` means nothing is
    scheduled in that unit, so straight-line blocks do not call back.
    """
    due_steps = _LINK_MASK
    due_cycles = _LINK_MASK
    for link in plugin.serial_devices:
        steps = getattr(link, "next_steps", None)
        cycles = getattr(link, "next_cycles", None)
        if steps is None and cycles is None:
            return 0, 0
        if steps is not None:
            value = steps()
            if value is not None:
                due_steps = min(due_steps, int(value) & _LINK_MASK)
        if cycles is not None:
            value = cycles()
            if value is not None:
                due_cycles = min(due_cycles, int(value) & _LINK_MASK)
    return due_steps, due_cycles


def _claim_kind(plugin) -> str | None:
    name = type(plugin).__name__
    module = type(plugin).__module__
    if name == "Uart":
        # A serial device used to refuse the claim. The byte queue then
        # stayed in Python, `_uart_needs_python` set `uart_hot`, and every
        # block took the slow callback. The queue stays here. TX bytes and
        # virtual time reach the device through the link callback.
        return "usart"
    if name == "GpioF1":
        if getattr(plugin, "_watch", None):
            return None
        return "gpio"
    if name == "Gpio" and module.endswith("stm32f4"):
        if getattr(plugin, "_watch", None) or getattr(plugin, "links", None) or getattr(plugin, "lcds", None):
            return None
        return "gpio"
    if name == "RccF1":
        return "rcc"
    if name == "Rcc" and module.endswith("stm32f4"):
        return "rcc"
    if name == "RccL1":
        return "rcc"
    if name == "AdcF1":
        return "adc"
    if name == "DmaF1":
        return "dma"
    if name == "Tim" and module.endswith("stm32f4"):
        return "tim"
    if name == "SysTick":
        return "systick"
    if name == "Dwt":
        return "dwt"
    if name == "Exti":
        return "exti"
    if name == "Hsem":
        return "hsem"
    # Sticky unmodeled windows whose ready-bit poll lives in the core.
    # Other ``stm32_mmio`` blocks (CAN, USB, BKP, PWR, SDIO, RTC, FSMC)
    # stay in Python.
    if name == "Mmio" and getattr(plugin, "name", "") in ("dac", "flash_if", "afio"):
        return "sticky"
    return None


def _levels(plugin) -> tuple[int, int]:
    level_set = 0
    level_bits = 0
    for pin, level in getattr(plugin, "levels", {}).items():
        level_set |= 1 << int(pin)
        if level:
            level_bits |= 1 << int(pin)
    return level_set, level_bits


def _cell_array(plugin):
    cells = getattr(plugin, "cells", None)
    if cells is None and type(plugin).__name__ == "Dwt":
        cells = {off: val for off, val in getattr(plugin, "words", {}).items()}
        cells[0] = int(plugin.ctrl)
        cells[4] = int(plugin.cyccnt)
    if not cells:
        return None
    items = sorted((int(off), int(val) & 0xFFFFFFFF) for off, val in cells.items())
    arr = (_Cell * len(items))()
    for index, (off, val) in enumerate(items):
        arr[index].off = off
        arr[index].val = val
    return arr


def _reset_code(request) -> int:
    if request == "AIRCR.SYSRESETREQ":
        return 1
    if request == "AIRCR.VECTRESET":
        return 2
    return 0


def _merge_pages(pages: list[int], page: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for start in pages:
        if spans and spans[-1][0] + spans[-1][1] == start:
            base, size = spans[-1]
            spans[-1] = (base, size + page)
        else:
            spans.append((start, page))
    return spans
