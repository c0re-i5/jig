# SPDX-License-Identifier: MIT
"""CPU backend interface.

``UnicornCortexM`` is the default implementation. QEMU and Renode Cortex-M
adapters and ``UnicornRiscv`` implement the same methods so ``Machine`` does
not grow a second control path. The backend does not know about YAML,
plugins, or fuzz input.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

# Until-address that a 32-bit PC cannot equal. Passing 0 makes Unicorn stop
# immediately when the reset vector lives at address 0.
UNTIL_NEVER = 0x1_0000_0000


@dataclass(frozen=True)
class MemAccess:
    """Guest memory event, already translated out of backend-specific enums."""

    kind: str
    address: int
    size: int
    value: int


class CpuBackend(ABC):
    """Operations ``Machine`` needs from any CPU engine.

    ``qemu`` / ``qemu-cortex-m`` is the QEMU system adapter. ``renode`` /
    ``renode-cortex-m`` is the Renode adapter. ``riscv`` / ``riscv32`` is
    the Unicorn RV32 engine. ``inject_irq`` pends an external IRQ. The
    Unicorn Cortex-M backend delivers it through the NVIC. The QEMU,
    Renode, and RISC-V backends record it and do not vector.
    """

    arch: str
    page_size: int = 0x1000
    # True when ``hook_block`` is implemented. Block execution is opt-in.
    supports_block: bool = False
    # ``cortex-m`` loads MSP, XPSR, and the Thumb bit. ``rv32`` loads sp and pc.
    boot_isa: str = "cortex-m"
    # False when CmpLog, the in-process campaign, and the forkserver must refuse.
    supports_fuzz: bool = True

    def __init__(self) -> None:
        self.pending_irqs: list[int] = []
        self.cpu_fault: str | None = None

    @abstractmethod
    def map_memory(self, address: int, size: int, perms: int) -> None:
        """Map ``size`` bytes at ``address``. Both must be page aligned."""

    @abstractmethod
    def protect_memory(self, address: int, size: int, perms: int) -> None:
        """Replace permissions on an existing mapping."""

    @abstractmethod
    def write_memory(self, address: int, data: bytes) -> None:
        """Write guest memory. Does not invoke guest MMIO callbacks."""

    @abstractmethod
    def read_memory(self, address: int, size: int) -> bytes:
        """Read guest memory. Does not invoke guest MMIO callbacks."""

    @abstractmethod
    def read_register(self, name: str) -> int:
        """Read one architectural register by the name used in snapshots."""

    @abstractmethod
    def write_register(self, name: str, value: int) -> None:
        """Write one architectural register."""

    @abstractmethod
    def read_registers(self) -> dict[str, int]:
        """Read the snapshot register set. Missing engine registers are omitted."""

    @abstractmethod
    def write_registers(self, values: dict[str, int]) -> None:
        """Restore registers previously returned by ``read_registers``."""

    @abstractmethod
    def start(self, pc: int, *, until: int, timeout_us: int, count: int) -> bool:
        """Execute from ``pc``.

        Returns True when the engine stopped because ``timeout_us`` elapsed.
        ``timeout_us`` is microseconds; 0 means no time limit. ``count`` is an
        instruction cap; 0 means no cap. Thumb backends set the ISA bit.
        """

    @abstractmethod
    def stop(self) -> None:
        """Stop the current ``start`` from inside a hook."""

    def hook_block(self, callback) -> None:
        """Call ``callback(address, size)`` at the start of each basic block.

        ``size`` is the block length in bytes. The default backend has no
        block hook; ``supports_block`` says whether ``hook_block`` works.
        """
        return

    @abstractmethod
    def hook_code(self, callback) -> None:
        """Call ``callback(address, size)`` before each instruction."""

    @abstractmethod
    def hook_interrupt(self, callback) -> None:
        """Call ``callback(vector)`` on a CPU exception. Vector 7 is BKPT."""

    @abstractmethod
    def hook_memory_read(self, callback, start: int, end: int) -> None:
        """Call ``callback(address, size, value)`` on reads in ``[start, end]``.

        ``end`` is inclusive. On Unicorn 2 the callback runs before the load
        retires, so writing the address updates the value the instruction sees.
        """

    @abstractmethod
    def hook_memory_write(self, callback, start: int, end: int) -> None:
        """Call ``callback(address, size, value)`` on writes in ``[start, end]``."""

    @abstractmethod
    def hook_unmapped(self, callback) -> None:
        """Call ``callback(access) -> bool``. True asks the engine to retry."""

    def hook_prot(self, callback) -> None:
        """Call ``callback(access) -> bool`` on a permission fault.

        True asks the engine to retry. The default installs nothing, and
        ``start`` then reports the engine's own error.
        """
        return

    def inject_irq(self, irq: int) -> None:
        """Pend an external interrupt.

        ``irq`` is the NVIC external number (exception ``16 + irq``), not the
        architectural exception number. The default implementation only records
        the request. The Unicorn backend delivers it through the NVIC.
        """
        self._check_irq(irq)
        self.pending_irqs.append(irq)

    def pend_exception(self, number: int) -> None:
        """Pend an architectural exception. The default records nothing."""
        return

    def service_interrupts(self, address: int, size: int, *, fast: bool = False) -> str:
        """Give the backend a chance to take an interrupt before ``address``.

        Returns ``retire``, ``skip``, ``redirect``, or ``stop``. ``fast`` is
        set for a straight-line block the machine will not single-step.
        """
        return "retire"

    def check_redirect(self, address: int) -> bool:
        """True when a previous PC redirect missed and the block must not run."""
        return False

    def install_fast_gate(self, callback) -> bool:
        """Install a per-instruction gate that stays out of Python until asked.

        Returns True when ``set_insn_step`` will make ``callback`` run for
        each instruction. Returns False when this backend cannot do that;
        the caller installs its own hook.
        """
        return False

    def set_insn_step(self, enabled: bool) -> None:
        """Turn the fast gate's per-instruction callback on or off.

        The gate is installed before translation, so the current block sees
        the new value. The default backend has no gate.
        """
        return

    def take_svc(self) -> None:
        """Enter SVCall after the engine reports a supervisor call."""
        return

    def prepare_run(self) -> None:
        """Clear sticky fault state from a previous run."""
        self.cpu_fault = None

    def take_reset_request(self) -> str | None:
        """Return and clear a pending core reset, or None.

        ``AIRCR.SYSRESETREQ`` and ``AIRCR.VECTRESET`` are the strings the
        Unicorn backend produces. The machine decides whether to reset or
        halt. Backends without a system control block return None.
        """
        return None

    def reset_cpu_state(self) -> None:
        """Restore architectural interrupt state to reset values."""
        self.pending_irqs.clear()
        self.cpu_fault = None

    def set_vector_table(self, address: int) -> None:
        """Set VTOR. Backends without an NVIC ignore this."""
        return

    def ensure_system_control(self) -> None:
        """Map the system control space when this CPU has one."""
        return

    def snapshot_cpu_state(self) -> dict:
        """Extra CPU state that is not part of ``read_registers``."""
        return {}

    def restore_cpu_state(self, state: dict) -> None:
        """Restore the object returned by ``snapshot_cpu_state``."""
        return

    def _check_irq(self, irq: int) -> int:
        if not isinstance(irq, int) or isinstance(irq, bool) or not 0 <= irq <= 255:
            raise ValueError(f"irq must be an integer from 0 to 255, not {irq!r}")
        return irq
