# SPDX-License-Identifier: MIT
"""Host-side device phases and phase-relative input scheduling.

The guest is not a stateless request. It writes control registers, enables
timers, and waits. This model names those observations and, when asked,
holds the data-register stream and the IRQ policy until a chosen phase has
been current for a fixed number of retired instructions.

Nothing here is a scan runtime, a vendor timer map, or a firmware image.
Phase names are ``boot``, ``ctrl:<address>=<value>`` for a register the
model currently calls control (and any address that was control once),
``timer:<plugin>`` when a timer or SysTick ``clock_active`` rises, and
``irq:<n>`` when the IRQ policy pends a line.

The model, the schedule, and any stash are host state. ``Machine.snapshot``
does not store them. A stash is a guest snapshot taken on the instruction
after the kept phase is entered, before that instruction's interrupt
check. ``PersistentHarness.exec_one`` restores it when ``prefer_stash`` is
set, then the host marks that phase current so the same delay is replayed
from the stash instead of from cold boot.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml

from rehost.baseline import count_edges
from rehost.coverage import CoverageMap
from rehost.errors import ConfigError
from rehost.fuzz import PersistentHarness
from rehost.result import STATUS_FAULT, STATUS_HALTED, STATUS_LIMIT, STATUS_TIMEOUT

logger = logging.getLogger(__name__)

SCHEMA = "jig.devstate.v1"
# Delays are retired instructions after the phase is entered. Zero releases
# on the next instruction. The second value is large enough to miss a wait
# that is the very next instruction, so coverage can drop it.
_DELAYS = (0, 8)
_MAX_PHASES = 16
_MAX_EXECS = 48

_ASSUMPTIONS = (
    "Phases are host names for control-register writes, a rising timer or "
    "SysTick enable, and IRQ-policy deliveries. They are not a ladder runtime.",
    "The schedule releases the data stream and allows the IRQ policy after "
    "the chosen phase has been entered for delay retired instructions. "
    "On a stash resume the delay is counted from the start of that run.",
    "A faulting schedule is not kept. IRQ kept and rejected sets are put "
    "back between trials so one bad phase does not retire the line.",
    "The stash is the guest at the instruction after the kept phase is "
    "entered, before that instruction is checked for an interrupt. The "
    "model and the schedule stay on the host.",
    "That boundary is the Python instruction hook. A block the native "
    "engine retires without re-entering Python can miss the stash. WFI "
    "and WFE still come back to Python.",
    "While the schedule is armed, its data hook replaces the register-model "
    "stream. A closed phase reads as 0 and does not consume a byte.",
)


class DeviceState:
    """Phases observed for one machine. Host state, not guest state."""

    def __init__(self, *, enabled: bool = False) -> None:
        self.enabled = bool(enabled)
        self.phase = "boot"
        self.hold = False
        self.schedule_phase: str | None = None
        self.delay = 0
        self.prefer_stash = False
        self.payload = b""
        self.stash = None
        self.stash_phase: str | None = None
        self.rejected: list[dict[str, Any]] = []
        self._machine = None
        self._hooked = False
        self._capture = False
        self._busy = False
        self._resume: str | None = None
        self._catalog: list[str] = ["boot"]
        self._edges: list[dict[str, Any]] = []
        self._entered: dict[str, int] = {"boot": 0}
        self._mode_addrs: set[int] = set()
        self._clocks: dict[str, bool] = {}
        self._cursors: dict[int, int] = {}

    def arm(self, machine) -> None:
        """Install the data hook and the IRQ gate. Idempotent."""
        self.enabled = True
        self._machine = machine
        model = getattr(machine, "_regmodel", None)
        if model is not None and not self._hooked:
            model.set_data_hook(self._data_hook)
            self._hooked = True
        policy = machine.irq_policy
        policy.gate = self._gate
        policy.on_pend = self._on_pend

    def attach_input(self, data: bytes | None) -> None:
        """Bytes released once the schedule opens. ``None`` clears them."""
        self.payload = b"" if data is None else bytes(data)
        self._cursors.clear()

    def configure(self, *, hold: bool, phase: str | None, delay: int) -> None:
        """Hold input and IRQs until ``phase`` plus ``delay`` instructions.

        ``hold`` false is immediate delivery: the IRQ policy and the data
        stream behave as they do without this scheduler. ``phase`` none
        while holding never opens (an observe pass).
        """
        self.hold = bool(hold)
        self.schedule_phase = phase
        self.delay = max(int(delay), 0)
        self._capture = False

    def prepare_resume(self) -> None:
        """The next ``begin_execution`` starts already in the stashed phase."""
        if self.stash_phase is None:
            raise ConfigError("device-state resume needs a stash")
        self._resume = self.stash_phase

    def begin_execution(self, machine=None) -> None:
        """One run. The schedule, catalog, and stash survive."""
        if machine is not None:
            self._machine = machine
        if not self.enabled:
            return
        self._edges = []
        self._cursors.clear()
        resume = self._resume
        self._resume = None
        if resume:
            self.phase = resume
            self._entered = {resume: 0}
            if resume not in self._catalog:
                self._catalog.append(resume)
        else:
            self.phase = "boot"
            self._entered = {"boot": 0}
            if "boot" not in self._catalog:
                self._catalog.insert(0, "boot")
        if self._machine is not None:
            self._sample_clocks(self._machine)

    def on_write(self, machine, address: int, size: int, value: int) -> None:
        """A peripheral store. Control writes and timer enables open phases."""
        if not self.enabled or self._busy:
            return
        self._machine = machine
        address &= 0xFFFFFFFF
        value &= 0xFFFFFFFF
        if size == 4 and self._mode_write(machine, address):
            self._transition(
                machine,
                "control",
                f"ctrl:{address:x}={value:x}",
                address=address,
                value=value,
            )
        self._sense_clocks(machine)

    def consider_stash(self, machine) -> None:
        """Snapshot on the instruction after the scheduled phase is entered.

        Called at the start of a code hook, before the IRQ policy. The
        retired count still names the instruction that entered the phase,
        and this instruction has not been checked for a pending line.
        """
        if self._busy or not self.enabled or not self._capture or self.stash is not None:
            return
        phase = self.schedule_phase
        if not phase:
            return
        entered = self._entered.get(phase)
        if entered is None or machine._instructions != entered:
            return
        self._busy = True
        try:
            self.stash = machine.snapshot()
            self.stash_phase = phase
        finally:
            self._busy = False

    def export_edges(self) -> list[dict[str, Any]]:
        return [_export_edge(edge) for edge in self._edges]

    def _data_hook(self, _pc: int, address: int, size: int) -> int:
        if size not in (1, 2, 4):
            return 0
        if not self._open():
            return 0
        cursor = self._cursors.get(address, 0)
        raw = self.payload[cursor : cursor + size]
        self._cursors[address] = cursor + size
        if len(raw) < size:
            raw = raw + bytes(size - len(raw))
        return int.from_bytes(raw, "little")

    def _gate(self) -> bool:
        if not self.hold:
            return True
        return self._open()

    def _on_pend(self, irq: int, reason: str) -> None:
        machine = self._machine
        if machine is None:
            return
        self._transition(machine, "irq", f"irq:{int(irq)}", irq=int(irq), reason=reason)

    def _open(self) -> bool:
        """True when the schedule allows input and an IRQ delivery."""
        if not self.hold:
            return True
        phase = self.schedule_phase
        if phase is None:
            return False
        entered = self._entered.get(phase)
        machine = self._machine
        if entered is None or machine is None:
            return False
        return machine._instructions - entered >= self.delay

    def _mode_write(self, machine, address: int) -> bool:
        if address in self._mode_addrs:
            return True
        model = getattr(machine, "_regmodel", None)
        if model is None:
            return False
        if model.class_of(address) == "control":
            self._mode_addrs.add(address)
            return True
        return False

    def _clock_plugins(self, machine) -> list:
        timers = list(getattr(machine, "_clock_timers", ()))
        systicks = list(getattr(machine, "_clock_systicks", ()))
        return timers + systicks

    def _sample_clocks(self, machine) -> None:
        """Remember who is already running so a restore is not a rising edge."""
        self._clocks = {}
        for plugin in self._clock_plugins(machine):
            active = getattr(plugin, "clock_active", None)
            self._clocks[plugin.name] = bool(active()) if callable(active) else False

    def _sense_clocks(self, machine) -> None:
        for plugin in self._clock_plugins(machine):
            active_fn = getattr(plugin, "clock_active", None)
            active = bool(active_fn()) if callable(active_fn) else False
            previous = self._clocks.get(plugin.name, False)
            self._clocks[plugin.name] = active
            if active and not previous:
                self._transition(
                    machine,
                    "timer",
                    f"timer:{plugin.name}",
                    peripheral=plugin.name,
                )

    def _transition(self, machine, sensor: str, name: str, **detail: Any) -> None:
        if name == self.phase:
            return
        instructions = int(getattr(machine, "_instructions", 0))
        edge: dict[str, Any] = {
            "from": self.phase,
            "to": name,
            "sensor": sensor,
            "instructions": instructions,
        }
        edge.update(detail)
        self.phase = name
        self._entered[name] = instructions
        self._edges.append(edge)
        if name not in self._catalog:
            self._catalog.append(name)


def fit_schedule(machine, payload: bytes = b"") -> dict[str, Any]:
    """Search phase schedules and stash the one that unlocks the guest.

    The IRQ policy is turned on for the search. The blank row is one run
    with that policy off and the stream delivered immediately, which is
    the stateless delivery the register model already did. A schedule that
    faults is recorded and not kept. The winning schedule is left armed,
    the guest is restored to the boot checkpoint, and ``prefer_stash`` is
    set when a stash was taken so later ``exec_one`` calls can start there.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise ConfigError("device-state payload must be bytes")
    payload = bytes(payload)
    dev = machine.devstate
    dev.arm(machine)
    dev.attach_input(payload)
    dev.rejected = []
    dev.stash = None
    dev.stash_phase = None
    dev.prefer_stash = False
    dev._catalog = ["boot"]
    dev._mode_addrs.clear()
    dev._edges = []
    dev.phase = "boot"
    dev._entered = {"boot": 0}
    if machine._coverage_map is None:
        machine.attach_coverage(CoverageMap())
    harness = PersistentHarness(machine)
    harness.checkpoint()
    policy = machine.irq_policy
    execs = 0

    def _run_once():
        nonlocal execs
        if execs >= _MAX_EXECS:
            raise ConfigError("device-state search stopped: execution budget spent")
        execs += 1
        harness.reset_to_checkpoint()
        result = machine.run()
        bitmap = machine._coverage_map.snapshot_bytes()
        return result, count_edges(bytes(bitmap))

    def _attempt():
        kept, rejected = set(policy.kept), set(policy.rejected)
        try:
            return _run_once()
        finally:
            policy.kept = kept
            policy.rejected = rejected

    policy.enabled = False
    dev.configure(hold=False, phase=None, delay=0)
    blank_result, blank_edges = _run_once()
    discovered = [name for name in dev._catalog if name != "boot"][:_MAX_PHASES]

    policy.enabled = True
    dev.configure(hold=False, phase=None, delay=0)
    stateless_result, stateless_edges = _attempt()

    best_key = ("immediate", None, 0)
    # Later phases break a tie, then a smaller delay. A halt still outranks
    # a spin, and a fault never wins on edge count.
    best_score = _score(stateless_result.status, stateless_edges, 0, -1)
    trials: list[dict[str, Any]] = [
        _trial_row("immediate", None, 0, stateless_result, stateless_edges)
    ]
    if stateless_result.status == STATUS_FAULT:
        dev.rejected.append({"phase": None, "delay": 0, "status": stateless_result.status})

    for index, phase in enumerate(discovered):
        for delay in _DELAYS:
            dev.configure(hold=True, phase=phase, delay=delay)
            result, edges = _attempt()
            trials.append(_trial_row(phase, phase, delay, result, edges))
            if result.status == STATUS_FAULT:
                dev.rejected.append({"phase": phase, "delay": delay, "status": result.status})
                continue
            score = _score(result.status, edges, delay, index)
            if score > best_score:
                best_score = score
                best_key = (phase, phase, delay)

    _name, win_phase, win_delay = best_key
    win_hold = win_phase is not None
    dev.configure(hold=win_hold, phase=win_phase, delay=win_delay)
    dev.stash = None
    dev.stash_phase = None
    dev._capture = True
    solved_result, solved_edges = _run_once()
    solved_edge_rows = dev.export_edges()
    dev._capture = False
    phases = list(dev._catalog)

    stash_row: dict[str, Any] | None = None
    if dev.stash is not None:
        machine.restore(dev.stash)
        dev.prepare_resume()
        stash_result = machine.run()
        stash_edges = count_edges(bytes(machine._coverage_map.snapshot_bytes()))
        execs += 1
        machine.restore(dev.stash)
        dev.prepare_resume()
        stash_again = machine.run()
        stash_edges_again = count_edges(bytes(machine._coverage_map.snapshot_bytes()))
        execs += 1
        stash_row = {
            "phase": dev.stash_phase,
            "status": stash_result.status,
            "edges": stash_edges,
            "instructions": stash_result.instructions,
            "shorter": stash_result.instructions < solved_result.instructions,
            "replay": {
                "status": stash_again.status,
                "edges": stash_edges_again,
                "instructions": stash_again.instructions,
                "match": (
                    stash_again.status == stash_result.status
                    and stash_edges_again == stash_edges
                    and stash_again.instructions == stash_result.instructions
                ),
            },
        }

    # One more boot execution so replay.match is a second armed run, not a
    # stash resume. Leave the machine on the boot checkpoint afterwards.
    dev.configure(hold=win_hold, phase=win_phase, delay=win_delay)
    replay_result, replay_edges = _run_once()
    harness.reset_to_checkpoint()
    dev.attach_input(payload)
    dev.prefer_stash = dev.stash is not None
    policy.enabled = True

    solved = _row(solved_result, solved_edges)
    replay = _row(replay_result, replay_edges)
    replay["match"] = (
        replay["status"] == solved["status"]
        and replay["edges"] == solved["edges"]
        and replay["instructions"] == solved["instructions"]
    )
    blank = _row(blank_result, blank_edges)
    stateless = _row(stateless_result, stateless_edges)
    deeper = (
        solved["status"] == STATUS_HALTED
        and blank["status"] != STATUS_HALTED
        and stateless["status"] != STATUS_HALTED
        and solved["edges"] > blank["edges"]
        and solved["edges"] > stateless["edges"]
    )
    if win_phase is not None and deeper:
        logger.info(
            "device state kept phase %s delay %d (%d edges)",
            win_phase,
            win_delay,
            solved["edges"],
        )
    report = {
        "schema": SCHEMA,
        "arch": machine.config.arch,
        "blank": blank,
        "stateless": stateless,
        "solved": solved,
        "replay": replay,
        "deeper": deeper,
        "schedule": {
            "phase": win_phase,
            "delay": win_delay,
            "hold": win_hold,
        },
        "phases": phases,
        "edges": solved_edge_rows,
        "stash": stash_row,
        "rejected": list(dev.rejected),
        "trials": trials,
        "execs": execs,
        "assumptions": list(_ASSUMPTIONS),
    }
    return report


def write_devstate(path: str | Path, report: dict[str, Any]) -> None:
    """Write ``jig.devstate.v1`` as JSON or YAML, from the file suffix."""
    dest = Path(path)
    if dest.suffix.lower() == ".json":
        text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    else:
        text = yaml.safe_dump(report, sort_keys=False)
    dest.write_text(text, encoding="utf-8")


def _score(status: str, edges: int, delay: int, order: int) -> tuple[int, int, int, int]:
    """Halt, then edges, then the tighter delay, then the later phase."""
    if status == STATUS_FAULT:
        return (0, 0, 0, 0)
    if status == STATUS_HALTED:
        rank = 3
    elif status == STATUS_LIMIT:
        rank = 2
    elif status == STATUS_TIMEOUT:
        rank = 1
    else:
        rank = 0
    return (rank, edges, -delay, order)


def _row(result, edges: int) -> dict[str, Any]:
    return {
        "status": result.status,
        "edges": edges,
        "instructions": result.instructions,
        "pc": f"0x{result.pc & ~1:x}",
    }


def _trial_row(label: str, phase: str | None, delay: int, result, edges: int) -> dict[str, Any]:
    return {
        "label": label,
        "phase": phase,
        "delay": delay,
        "status": result.status,
        "edges": edges,
        "instructions": result.instructions,
    }


def _export_edge(edge: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "from": edge["from"],
        "to": edge["to"],
        "sensor": edge["sensor"],
        "instructions": edge["instructions"],
    }
    if "address" in edge:
        out["address"] = f"0x{int(edge['address']) & 0xFFFFFFFF:x}"
    if "value" in edge:
        out["value"] = f"0x{int(edge['value']) & 0xFFFFFFFF:x}"
    if "peripheral" in edge:
        out["peripheral"] = edge["peripheral"]
    if "irq" in edge:
        out["irq"] = edge["irq"]
    if "reason" in edge:
        out["reason"] = edge["reason"]
    return out
