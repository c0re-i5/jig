"""The FX3U eval harness is board config: policies on, engine unchanged."""

from pathlib import Path

import yaml

from rehost.config import parse_config
from rehost.machine import Machine

ROOT = Path(__file__).parent.parent
HARNESS = ROOT / "examples" / "fx3u_24mr_fuzz.yaml"


def test_fx3u_harness_turns_irq_and_devstate_on():
    machine = Machine.from_path(HARNESS)
    run = machine.config.run
    assert machine.config.name == "fx3u-24mr-fuzz"
    assert machine.config.chip == "stm32f103"
    assert run.execution == "block"
    assert run.block_rejoin is True
    assert run.irq_policy is True
    assert run.devstate is True
    assert run.dma_policy is False
    assert run.max_instructions == 100_000
    assert run.timeout_ms == 2000
    fuzz = machine.config.fuzz
    assert fuzz is not None and fuzz.mode == "uart"
    assert fuzz.uart is not None and fuzz.uart.name == "usart3"
    assert fuzz.uart.max_size == 256
    assert fuzz.checkpoint.mode == "boot"
    assert fuzz.exec.max_instructions == 100_000
    assert fuzz.exec.timeout_ms == 2000
    assert fuzz.hang_on_limit is False
    assert fuzz.protocol == "fx3u"
    link = machine.peripheral("usart3").rs485
    assert link.de == ("a", 14) and link.re == "tied"
    assert link.bus.baud == 9600 and link.bus.bits_per_char == 11


def test_clearing_the_two_keys_is_the_policies_off_run():
    data = yaml.safe_load(HARNESS.read_text(encoding="utf-8"))
    data["run"]["irq_policy"] = False
    data["run"]["devstate"] = False
    cfg = parse_config(data)
    assert cfg.run.irq_policy is False
    assert cfg.run.devstate is False
    assert cfg.run.block_rejoin is True
    assert cfg.fuzz is not None and cfg.fuzz.uart.name == "usart3"
