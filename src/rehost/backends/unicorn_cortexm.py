# SPDX-License-Identifier: MIT
"""Unicorn Engine backend for Cortex-M (Thumb and Thumb-2, little-endian).

The CPU is Unicorn's. This module only maps the backend interface onto it:
page mapping, register names, and hooks. Peripheral behavior lives in plugins.
"""

from __future__ import annotations

import ctypes
import logging
import mmap
import platform

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_BLOCK,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_PROT,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_MODE_LITTLE_ENDIAN,
    UC_MODE_MCLASS,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_QUERY_TIMEOUT,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_BASEPRI,
    UC_ARM_REG_CONTROL,
    UC_ARM_REG_FAULTMASK,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_MSP,
    UC_ARM_REG_PC,
    UC_ARM_REG_PRIMASK,
    UC_ARM_REG_PSP,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_S0,
    UC_ARM_REG_SP,
    UC_ARM_REG_XPSR,
    UC_CPU_ARM_CORTEX_M0,
    UC_CPU_ARM_CORTEX_M3,
    UC_CPU_ARM_CORTEX_M4,
    UC_CPU_ARM_CORTEX_M7,
    UC_CPU_ARM_CORTEX_M33,
)
from unicorn.unicorn_const import (
    UC_MEM_FETCH_PROT,
    UC_MEM_FETCH_UNMAPPED,
    UC_MEM_READ_PROT,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_PROT,
    UC_MEM_WRITE_UNMAPPED,
)
from unicorn.unicorn_py3.unicorn import HOOK_CODE_CFUNC, uc_engine, uc_hook_h, uclib

from rehost.backends.base import CpuBackend, MemAccess
from rehost.backends.registry import register_backend
from rehost.errors import BackendError
from rehost.memory import PERM_EXEC, PERM_READ, PERM_WRITE
from rehost.nvic import EXC_SVCALL, REDIRECT, Nvic, raz_sp

logger = logging.getLogger(__name__)

# QEMU exception numbers, surfaced by Unicorn as the interrupt-hook vector.
BKPT_VECTOR = 7
SVC_VECTOR = 2

_SCS_PAGE = 0xE000E000

# EPSR ITSTATE, split as bits [15:10] and [26:25]. Predication is compiled
# into the current translation block, so clearing these during a memory
# hook does not change that instruction. Leaving them set makes Unicorn
# translate the next block as still inside the IT block.
_ITSTATE_MASK = (3 << 25) | (0x3F << 10)

# (unicorn cpu id, CPUID, FPU present). cortex-m4f is the FPU build of M4:
# Unicorn has one M4 model, and the NVIC uses the flag for extended frames.
_CPU_MODELS = {
    "cortex-m0": (UC_CPU_ARM_CORTEX_M0, 0x410CC200, False),
    "cortex-m3": (UC_CPU_ARM_CORTEX_M3, 0x410FC231, False),
    "cortex-m4": (UC_CPU_ARM_CORTEX_M4, 0x410FC241, True),
    "cortex-m4f": (UC_CPU_ARM_CORTEX_M4, 0x410FC241, True),
    "cortex-m7": (UC_CPU_ARM_CORTEX_M7, 0x411FC270, True),
    "cortex-m33": (UC_CPU_ARM_CORTEX_M33, 0x410FD213, True),
}
_DEFAULT_CPUID = 0x410FC231

_REGISTERS: tuple[tuple[str, int], ...] = (
    ("r0", UC_ARM_REG_R0),
    ("r1", UC_ARM_REG_R1),
    ("r2", UC_ARM_REG_R2),
    ("r3", UC_ARM_REG_R3),
    ("r4", UC_ARM_REG_R4),
    ("r5", UC_ARM_REG_R5),
    ("r6", UC_ARM_REG_R6),
    ("r7", UC_ARM_REG_R7),
    ("r8", UC_ARM_REG_R8),
    ("r9", UC_ARM_REG_R9),
    ("r10", UC_ARM_REG_R10),
    ("r11", UC_ARM_REG_R11),
    ("r12", UC_ARM_REG_R12),
    ("sp", UC_ARM_REG_SP),
    ("lr", UC_ARM_REG_LR),
    ("pc", UC_ARM_REG_PC),
    ("xpsr", UC_ARM_REG_XPSR),
    ("msp", UC_ARM_REG_MSP),
    ("psp", UC_ARM_REG_PSP),
    ("control", UC_ARM_REG_CONTROL),
    ("primask", UC_ARM_REG_PRIMASK),
    ("basepri", UC_ARM_REG_BASEPRI),
    ("faultmask", UC_ARM_REG_FAULTMASK),
)
_REG_INDEX = {name: ident for name, ident in _REGISTERS}
_STACK_REGS = frozenset({"sp", "msp", "psp"})

_UNMAPPED = {
    UC_MEM_READ_UNMAPPED: "read_unmapped",
    UC_MEM_WRITE_UNMAPPED: "write_unmapped",
    UC_MEM_FETCH_UNMAPPED: "fetch_unmapped",
}
_PROT = {
    UC_MEM_READ_PROT: "read_prot",
    UC_MEM_WRITE_PROT: "write_prot",
    UC_MEM_FETCH_PROT: "fetch_prot",
}


@register_backend("cortex-m")
class UnicornCortexM(CpuBackend):
    """Cortex-M via ``UC_ARCH_ARM`` + ``UC_MODE_THUMB | UC_MODE_MCLASS``."""

    arch = "cortex-m"
    supports_block = True

    def __init__(self, cpu: str | None = None) -> None:
        super().__init__()
        # The C API times out in microseconds. The Python docstring that says
        # milliseconds does not match Unicorn 2.1 (uc_emu_start).
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS | UC_MODE_LITTLE_ENDIAN)
        self.cpu_name = cpu
        cpuid = _DEFAULT_CPUID
        fpu = False
        if cpu is not None:
            try:
                model, cpuid, fpu = _CPU_MODELS[cpu]
            except KeyError as exc:
                known = ", ".join(sorted(_CPU_MODELS))
                raise BackendError(f"unknown cpu {cpu!r}. Known: {known}") from exc
            try:
                self.uc.ctl_set_cpu_model(model)
            except UcError as exc:
                raise BackendError(f"unicorn rejected cpu {cpu}: {exc}") from exc
        self.nvic = Nvic(_UnicornCore(self), fpu=fpu, cpuid=cpuid)
        self._scs_ready = False
        self._code_inner = None
        self._code_handle: int | None = None
        self._gate_page = None
        self._gate_flag: ctypes.c_ubyte | None = None
        self._gate_cb = None
        # PC written by interrupt entry or exception return. The next code
        # hook must land there. None on the common path.
        self._redirect_pc: int | None = None
        # Optional callables the native block hook uses around SCS accesses
        # and host memory writes. None on the pure-Python path.
        self.before_scs = None
        self.after_scs = None
        self.on_host_write = None

    def map_memory(self, address: int, size: int, perms: int) -> None:
        self._check_pages(address, size)
        try:
            self.uc.mem_map(address, size, self._perms(perms))
        except UcError as exc:
            raise BackendError(f"mem_map {address:#x} size {size:#x} failed: {exc}") from exc

    def protect_memory(self, address: int, size: int, perms: int) -> None:
        self._check_pages(address, size)
        try:
            self.uc.mem_protect(address, size, self._perms(perms))
        except UcError as exc:
            raise BackendError(f"mem_protect {address:#x} failed: {exc}") from exc

    def write_memory(self, address: int, data: bytes) -> None:
        try:
            self.uc.mem_write(address, bytes(data))
        except UcError as exc:
            raise BackendError(f"mem_write {address:#x} size {len(data)} failed: {exc}") from exc
        notify = self.on_host_write
        if notify is not None and data:
            notify(address, len(data))

    def read_memory(self, address: int, size: int) -> bytes:
        try:
            return bytes(self.uc.mem_read(address, size))
        except UcError as exc:
            raise BackendError(f"mem_read {address:#x} size {size} failed: {exc}") from exc

    def read_register(self, name: str) -> int:
        ident = self._ident(name)
        try:
            return self._u32(self.uc.reg_read(ident))
        except UcError as exc:
            raise BackendError(f"cannot read {name}: {exc}") from exc

    def write_register(self, name: str, value: int) -> None:
        ident = self._ident(name)
        # Cortex-M ignores writes to SP[1:0]. Mask here so boot, snapshots,
        # and the per-instruction aligner cannot put an odd pointer back.
        stored = raz_sp(value) if name in _STACK_REGS else value & 0xFFFFFFFF
        try:
            self.uc.reg_write(ident, stored)
        except UcError as exc:
            raise BackendError(f"cannot write {name}: {exc}") from exc

    def read_registers(self) -> dict[str, int]:
        values: dict[str, int] = {}
        for name, ident in _REGISTERS:
            try:
                values[name] = self._u32(self.uc.reg_read(ident))
            except UcError:
                logger.debug("unicorn has no readable register %s", name)
        return values

    def write_registers(self, values: dict[str, int]) -> None:
        for name, value in values.items():
            self.write_register(name, value)

    def start(self, pc: int, *, until: int, timeout_us: int, count: int) -> bool:
        # Odd entry address selects Thumb when the CPSR.T bit is clear.
        begin = pc | 1
        try:
            self.uc.emu_start(begin, until, timeout=timeout_us, count=count)
        except UcError as exc:
            raise BackendError(f"unicorn: {exc}", pc=self._safe_pc()) from exc
        try:
            return bool(self.uc.query(UC_QUERY_TIMEOUT))
        except UcError:
            return False

    def stop(self) -> None:
        try:
            self.uc.emu_stop()
        except UcError as exc:
            raise BackendError(f"emu_stop failed: {exc}") from exc

    def hook_code(self, callback) -> None:
        self._bind_code_callback(callback)
        self.set_insn_hook(True)

    def install_fast_gate(self, callback) -> bool:
        """Per-instruction gate that returns in C until stepping is enabled.

        Unicorn calls a code hook on every instruction once one is installed,
        and a Python callback is too expensive to leave on the fast path.
        x86_64 gets a few-byte trampoline: a flag byte, then either ``ret``
        or a jump into the real callback. The hook is installed before any
        translation, so flipping the flag affects the block that is about
        to run. Other hosts keep the Python gate.
        """
        if platform.machine() != "x86_64" or self._gate_flag is not None:
            return self._gate_flag is not None

        @HOOK_CODE_CFUNC
        def enter(_uc: uc_engine, address: int, size: int, _user: int) -> None:
            if self._reject_missed_redirect(address):
                return
            callback(address, size)

        # Python stepping and the Rust EXC_RETURN stepper share this hook.
        # py flag set -> the Python callback. Else step flag set -> Rust, with
        # the engine pointer in the user argument. Both clear -> ret.
        #   0: cmpb $0, py(%rip)   py byte at 64
        #   7: jne  python
        #   9: cmpb $0, step(%rip) step byte at 65
        #  16: jne  step
        #  18: ret
        #  19: jmpq *pycb(%rip)    pycb at 72
        #  25: mov rcx, user(%rip) user at 88
        #  32: jmpq *stepcb(%rip)  stepcb at 80
        code = bytes([
            0x80, 0x3D, 0x39, 0x00, 0x00, 0x00, 0x00,
            0x75, 0x0A,
            0x80, 0x3D, 0x31, 0x00, 0x00, 0x00, 0x00,
            0x75, 0x07,
            0xC3,
            0xFF, 0x25, 0x2F, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0x0D, 0x38, 0x00, 0x00, 0x00,
            0xFF, 0x25, 0x2A, 0x00, 0x00, 0x00,
        ])
        page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        view = ctypes.c_char.from_buffer(page)
        base = ctypes.addressof(view)
        ctypes.memmove(base, code, len(code))
        ctypes.c_uint64.from_address(base + 72).value = ctypes.cast(enter, ctypes.c_void_p).value
        flag = ctypes.c_ubyte.from_address(base + 64)
        flag.value = 0
        step_flag = ctypes.c_ubyte.from_address(base + 65)
        step_flag.value = 0
        handle = uc_hook_h()
        status = uclib.uc_hook_add(
            self.uc._uch,
            ctypes.byref(handle),
            UC_HOOK_CODE,
            ctypes.c_void_p(base),
            None,
            ctypes.c_uint64(1),
            ctypes.c_uint64(0),
        )
        if status != 0:
            page.close()
            return False
        # Keep the page, the flag view, and the ctypes callback alive.
        self._gate_page = page
        self._gate_view = view
        self._gate_flag = flag
        self._gate_cb = enter
        self._gate_handle = handle
        self._step_flag = step_flag
        self._step_flag_addr = base + 65
        self._step_fn_addr = base + 80
        self._step_user_addr = base + 88
        return True

    def set_insn_step(self, enabled: bool) -> None:
        if self._gate_flag is None:
            return
        self._gate_flag.value = 1 if enabled else 0

    def _bind_code_callback(self, callback) -> None:
        if self._code_inner is not None:
            return

        def inner(_uc, address, size, _user) -> None:
            # Alignment lives in the machine hook. Doing it here makes a
            # stepped block pay three register reads on top of the callback.
            # The redirect check is one pointer compare unless an entry or
            # exception return is outstanding.
            if self._reject_missed_redirect(address):
                return
            callback(address, size)

        self._code_inner = inner

    def set_insn_hook(self, enabled: bool) -> None:
        """Install the per-instruction Python hook used by instruction mode.

        Block mode uses ``install_fast_gate`` instead. The hook is not
        removed: Unicorn 2.1.4 can fault if a code hook is deleted from
        inside a running translation.
        """
        if not enabled or self._code_inner is None or self._code_handle is not None:
            return
        self._code_handle = self.uc.hook_add(UC_HOOK_CODE, self._code_inner)

    def check_redirect(self, address: int) -> bool:
        return self._reject_missed_redirect(address)

    def hook_block(self, callback) -> None:
        def inner(_uc, address, size, _user) -> None:
            callback(address, size)

        self.uc.hook_add(UC_HOOK_BLOCK, inner)

    def read_sreg(self, index: int) -> int:
        if not 0 <= index <= 31:
            raise BackendError(f"S register {index} is out of range")
        try:
            return self._u32(self.uc.reg_read(UC_ARM_REG_S0 + index))
        except UcError as exc:
            raise BackendError(f"cannot read s{index}: {exc}") from exc

    def write_sreg(self, index: int, value: int) -> None:
        if not 0 <= index <= 31:
            raise BackendError(f"S register {index} is out of range")
        try:
            self.uc.reg_write(UC_ARM_REG_S0 + index, value & 0xFFFFFFFF)
        except UcError as exc:
            raise BackendError(f"cannot write s{index}: {exc}") from exc

    def read_fpscr(self) -> int:
        try:
            return self._u32(self.uc.reg_read(UC_ARM_REG_FPSCR))
        except UcError as exc:
            raise BackendError(f"cannot read fpscr: {exc}") from exc

    def write_fpscr(self, value: int) -> None:
        try:
            self.uc.reg_write(UC_ARM_REG_FPSCR, value & 0xFFFFFFFF)
        except UcError as exc:
            raise BackendError(f"cannot write fpscr: {exc}") from exc

    def align_stack_pointers(self) -> None:
        """Force SP, MSP, and PSP to word alignment if a guest write left them odd."""
        try:
            msp, psp, sp = self.uc.reg_read_batch(
                (UC_ARM_REG_MSP, UC_ARM_REG_PSP, UC_ARM_REG_SP)
            )
        except UcError as exc:
            raise BackendError(f"cannot read stack pointers: {exc}") from exc
        writes: list[tuple[int, int]] = []
        for ident, value in (
            (UC_ARM_REG_MSP, msp),
            (UC_ARM_REG_PSP, psp),
            (UC_ARM_REG_SP, sp),
        ):
            value &= 0xFFFFFFFF
            if value & 3:
                writes.append((ident, value & 0xFFFFFFFC))
        if not writes:
            return
        try:
            self.uc.reg_write_batch(writes)
        except UcError as exc:
            raise BackendError(f"cannot align stack pointers: {exc}") from exc

    def hook_interrupt(self, callback) -> None:
        def inner(_uc, vector, _user) -> None:
            callback(vector)

        self.uc.hook_add(UC_HOOK_INTR, inner)

    def hook_memory_read(self, callback, start: int, end: int) -> None:
        def inner(_uc, _access, address, size, value, _user) -> None:
            self._clear_stale_itstate()
            callback(address, size, value)

        self.uc.hook_add(UC_HOOK_MEM_READ, inner, begin=start, end=end)

    def hook_memory_write(self, callback, start: int, end: int) -> None:
        def inner(_uc, _access, address, size, value, _user) -> None:
            self._clear_stale_itstate()
            callback(address, size, value)

        self.uc.hook_add(UC_HOOK_MEM_WRITE, inner, begin=start, end=end)

    def hook_unmapped(self, callback) -> None:
        def inner(_uc, access, address, size, value, _user) -> bool:
            kind = _UNMAPPED.get(access, f"unmapped_{access}")
            event = MemAccess(kind=kind, address=address, size=size, value=value & 0xFFFFFFFF)
            return bool(callback(event))

        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, inner)

    def hook_prot(self, callback) -> None:
        def inner(_uc, access, address, size, value, _user) -> bool:
            kind = _PROT.get(access, f"prot_{access}")
            event = MemAccess(kind=kind, address=address, size=size, value=value & 0xFFFFFFFF)
            return bool(callback(event))

        self.uc.hook_add(UC_HOOK_MEM_PROT, inner)

    def inject_irq(self, irq: int) -> None:
        self._check_irq(irq)
        self.nvic.pend_external(irq)
        self._sync_pending_irqs()

    def pend_exception(self, number: int) -> None:
        self.nvic.pend(number)
        self._sync_pending_irqs()

    def service_interrupts(self, address: int, size: int, *, fast: bool = False) -> str:
        if fast:
            effect = self.nvic.service_fast(address)
        else:
            effect = self.nvic.service(address, size)
        self._sync_pending_irqs()
        if self.nvic.fault:
            self.cpu_fault = self.nvic.fault
        elif effect == REDIRECT:
            # Entry and EXC_RETURN both come back as redirect. The next
            # code hook has to be this PC; a stale ITSTATE makes Unicorn
            # drop the write and execute the hooked instruction instead.
            self._redirect_pc = self.read_register("pc") & ~1
        return effect

    def take_svc(self) -> None:
        # Unicorn has already moved PC past the SVC instruction.
        self.nvic.request_exception(EXC_SVCALL, self.read_register("pc") & ~1)
        self._sync_pending_irqs()
        if self.nvic.fault:
            self.cpu_fault = self.nvic.fault

    def prepare_run(self) -> None:
        super().prepare_run()
        self.nvic.fault = None
        self.nvic.reset_request = None
        self._redirect_pc = None

    def take_reset_request(self) -> str | None:
        request = self.nvic.reset_request
        self.nvic.reset_request = None
        return request

    def reset_cpu_state(self) -> None:
        self.nvic.reset()
        self._sync_pending_irqs()
        self.cpu_fault = None
        self._redirect_pc = None

    def set_vector_table(self, address: int) -> None:
        self.nvic.vtor = address & 0xFFFFFF80

    def ensure_system_control(self) -> None:
        """Map the SCS page and answer NVIC/SCB accesses from the model."""
        if self._scs_ready:
            return
        try:
            self.uc.mem_map(_SCS_PAGE, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
        except UcError:
            try:
                self.uc.mem_read(_SCS_PAGE, 1)
            except UcError as exc:
                raise BackendError(f"cannot map system control space: {exc}") from exc
        if not getattr(self, "rust_owns_scs", False):
            self.hook_memory_read(self._on_scs_read, _SCS_PAGE, _SCS_PAGE + 0xFFF)
            self.hook_memory_write(self._on_scs_write, _SCS_PAGE, _SCS_PAGE + 0xFFF)
        self._scs_ready = True

    def snapshot_cpu_state(self) -> dict:
        return self.nvic.snapshot_state()

    def restore_cpu_state(self, state: dict) -> None:
        self.nvic.restore_state(state or {})
        self._sync_pending_irqs()
        self.cpu_fault = None
        self._redirect_pc = None

    def _on_scs_read(self, address: int, size: int, _value: int) -> None:
        if self.before_scs is not None:
            self.before_scs()
        data = self.nvic.io_read(address, size, ipsr=self.read_register("xpsr") & 0x1FF)
        if data is None:
            return
        width = 8 * size
        self.write_memory(address, (data & ((1 << width) - 1)).to_bytes(size, "little"))
        if self.after_scs is not None:
            self.after_scs()

    def _on_scs_write(self, address: int, size: int, value: int) -> None:
        if self.before_scs is not None:
            self.before_scs()
        if not self.nvic.io_write(address, size, value):
            if self.after_scs is not None:
                self.after_scs()
            return
        self._sync_pending_irqs()
        if self.after_scs is not None:
            self.after_scs()
        if self.nvic.fault:
            self.cpu_fault = self.nvic.fault
            self.stop()

    def _sync_pending_irqs(self) -> None:
        pending = self.nvic.external_pending
        if pending.pending_count == 0:
            if self.pending_irqs:
                self.pending_irqs.clear()
            return
        self.pending_irqs = [irq for irq, flag in enumerate(pending) if flag]

    def _ident(self, name: str) -> int:
        try:
            return _REG_INDEX[name]
        except KeyError as exc:
            known = ", ".join(name for name, _ident in _REGISTERS)
            raise BackendError(f"unknown register {name!r}; known: {known}") from exc

    def _check_pages(self, address: int, size: int) -> None:
        page = self.page_size
        if address % page or size % page or size <= 0:
            raise BackendError(
                f"mapping address {address:#x} size {size:#x} is not aligned to {page:#x}"
            )

    @staticmethod
    def _perms(perms: int) -> int:
        value = 0
        if perms & PERM_READ:
            value |= UC_PROT_READ
        if perms & PERM_WRITE:
            value |= UC_PROT_WRITE
        if perms & PERM_EXEC:
            value |= UC_PROT_EXEC
        if value == 0:
            raise BackendError("refusing to map a page with empty permissions")
        return value

    def _safe_pc(self) -> int | None:
        try:
            return self._u32(self.uc.reg_read(UC_ARM_REG_PC))
        except UcError:
            return None

    def _clear_stale_itstate(self) -> None:
        """Drop ITSTATE left behind by a memory hook inside an IT block.

        Unicorn's ``restore_state_to_opc`` writes the in-block condexec bits
        into xPSR and then continues the same translation block. The next
        block is translated as conditional, and its code hook is emitted
        with ``UC_HOOK_FLAG_NO_STOP``, so a later PC write is ignored.
        The read is the common cost; the write happens only while the bits
        are set.
        """
        xpsr = self.uc.reg_read(UC_ARM_REG_XPSR)
        if xpsr & _ITSTATE_MASK:
            self.uc.reg_write(UC_ARM_REG_XPSR, xpsr & ~_ITSTATE_MASK)

    def _reject_missed_redirect(self, address: int) -> bool:
        """Stop if the previous entry or exception return did not land.

        Returns True when the guest instruction must not be dispatched.
        The hook that first sees the miss was often translated with
        ``UC_HOOK_FLAG_NO_STOP``, so ``emu_stop`` is reverted and the next
        hook has to request the stop again. The fault text stays the first
        landing.
        """
        expected = self._redirect_pc
        if expected is None:
            return False
        landed = address & ~1
        if landed == expected and self.cpu_fault is None:
            self._redirect_pc = None
            return False
        if self.cpu_fault is None:
            self.cpu_fault = (
                "Unicorn dropped the PC write "
                f"(redirect to {expected:#x}, landed at {landed:#x})"
            )
            self._clear_stale_itstate()
        self.stop()
        return True

    @staticmethod
    def _u32(value: int) -> int:
        return value & 0xFFFFFFFF


class _UnicornCore:
    """Register and memory view the NVIC uses to stack and unstack."""

    def __init__(self, backend: UnicornCortexM) -> None:
        self._backend = backend

    def read_reg(self, name: str) -> int:
        return self._backend.read_register(name)

    def write_reg(self, name: str, value: int) -> None:
        self._backend.write_register(name, value & 0xFFFFFFFF)

    def read_mem(self, address: int, size: int) -> bytes:
        return self._backend.read_memory(address, size)

    def write_mem(self, address: int, data: bytes) -> None:
        self._backend.write_memory(address, data)

    def read_sreg(self, index: int) -> int:
        return self._backend.read_sreg(index)

    def write_sreg(self, index: int, value: int) -> None:
        self._backend.write_sreg(index, value)

    def read_fpscr(self) -> int:
        return self._backend.read_fpscr()

    def write_fpscr(self, value: int) -> None:
        self._backend.write_fpscr(value)
