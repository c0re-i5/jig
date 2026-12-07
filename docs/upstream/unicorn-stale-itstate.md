# Unicorn 2.1.4: memory hook inside a Thumb IT block leaves ITSTATE set

Draft for an upstream report. Not filed.

Affects Unicorn 2.1.4, `UC_ARCH_ARM` with `UC_MODE_THUMB | UC_MODE_MCLASS`. A load or store inside a Thumb `IT` block whose address has a memory hook leaves `condexec_bits` set in `xPSR`. The next translation block is built as if execution were still inside the `IT` block.

Two symptoms follow:

- The code hook is emitted with `UC_HOOK_FLAG_NO_STOP`. A PC write from that hook, including `uc_emu_stop`, is ignored. The hooked instruction executes anyway.
- Later instructions are predicated by the stale condition, so some of them are skipped. The guest that runs is not the guest that was loaded.

`clock.hold_in_handler` in a rehosting layer only pauses that layer's own clock. It does not clear this Unicorn state.

## Mechanism

QEMU, which Unicorn vendors, keeps IT state in the translator for the life of a translation block. `arm_tr_tb_start` writes `condexec_bits = 0` into `CPUARMState` up front. `gen_set_condexec` writes the real value back only when the block ends, and only when `condexec_mask` is still non-zero. `arm_tr_insn_start` records the pre-instruction IT state with `tcg_gen_insn_start`. `restore_state_to_opc` is how an abandoned block recovers it:

```c
env->regs[15] = data[0];
env->condexec_bits = data[1];
```

A memory hook is not an abandoned block. Unicorn still calls `cpu_restore_state` before the callback so the hook observes the current PC. That calls `restore_state_to_opc`, which stores the in-block `condexec_bits`. The hook then returns and the same block continues. When the block ends after the `IT` block, `condexec_mask` is 0, so `gen_set_condexec` does not write. The value `restore_state_to_opc` stored is what the next translation sees.

`thumb_tr_translate_insn` treats a non-zero mask as "still inside the IT block":

```c
uc->no_exit_request = (dc->condexec_mask != 0);
if (uc->no_exit_request) {
    gen_uc_tracecode(..., UC_HOOK_CODE_IDX | UC_HOOK_FLAG_NO_STOP, ...);
}
```

`no_exit_request` is documented on `uc_struct` as disabling `check_exit_request` so an IT block is one unit. The code hook is generated with `UC_HOOK_FLAG_NO_STOP`. In Unicorn 2.1.4, `helper_uc_tracecode` (`uc.c`) then undoes a stop:

```c
bool not_allow_stop = hook_flags & UC_HOOK_FLAG_NO_STOP;
if (not_allow_stop && uc->stop_request)
    revert_uc_emu_stop(uc);
```

`revert_uc_emu_stop` clears `stop_request`, `cpu->exit_request`, `cpu->tcg_exit_req`, and the icount high half. A PC write from the hook exits the block through that stop request. Reverting it drops the write on the floor. The instruction the hook meant to replace executes. The same stale mask makes `arm_skip_unless` predicate the instructions that follow, so a condition that no longer belongs to them skips a real instruction.

Predication of the instruction that performed the access was decided when that block was translated. Clearing ITSTATE in `xPSR` from the memory hook does not change it. It stops the restored bits from becoming the start state of the next block. The bits are `[15:10]` and `[26:25]`, mask `(3 << 25) | (0x3f << 10)`.

This is the same `restore_state_to_opc` path described in unicorn-engine/unicorn issue 2309. The extra effect with a code hook is the silent PC drop, because `UC_HOOK_FLAG_NO_STOP` makes `helper_uc_tracecode` revert the stop that a PC write uses to leave the block.

## Repro

Unicorn 2.1.4, no other library. Expected for every `r7` below is `r5 == 0`, `r6 == 9`: the hook at `movs r5, #1` redirects to the handler, so `r5` stays 0 and `movs r6, #9` runs. With a memory hook and without the workaround, the result is `r5 == 1`, `r6 == 0`. At the `b.n`, `xPSR` still holds ITSTATE `0x0c` when the `EQ` store ran and `0x18` when the `NE` store ran (packed into `xPSR` as `0xc00` and `0x1800`).

```python
import struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import *

def hw(*w):
    return b"".join(struct.pack("<H", x) for x in w)

BASE, MMIO = 0x08000000, 0x40000000
IT_MASK = (3 << 25) | (0x3F << 10)
WORKAROUND = "--workaround" in sys.argv

def run(r7, hooked_mem):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.mem_map(BASE, 0x1000)
    uc.mem_map(MMIO, 0x1000)

    def memcb(u, *_):
        if WORKAROUND:
            x = u.reg_read(UC_ARM_REG_XPSR)
            if x & IT_MASK:
                u.reg_write(UC_ARM_REG_XPSR, x & ~IT_MASK)

    if hooked_mem:
        uc.hook_add(UC_HOOK_MEM_READ, memcb, begin=MMIO, end=MMIO + 0xFFF)
        uc.hook_add(UC_HOOK_MEM_WRITE, memcb, begin=MMIO, end=MMIO + 0xFFF)
    # cmp r7, #8 ; ite eq ; streq r4, [r3, #60] ; strne r4, [r3, #64]
    # b.n L ; L(0x10): movs r5, #1 ; b . ; handler(0x100): movs r6, #9 ; b .
    code = {
        0x00: hw(0x2F08),
        0x02: hw(0xBF0C),
        0x04: hw(0x63DC),
        0x06: hw(0x641C),
        0x08: hw(0xE002),
        0x10: hw(0x2501),
        0x12: hw(0xE7FE),
        0x100: hw(0x2609, 0xE7FE),
    }
    for off, blob in code.items():
        uc.mem_write(BASE + off, blob)
    uc.reg_write(UC_ARM_REG_R7, r7)
    uc.reg_write(UC_ARM_REG_R3, MMIO)
    seen = []

    def cb(u, addr, size, _):
        seen.append(addr - BASE)
        if addr == BASE + 0x10:
            u.reg_write(UC_ARM_REG_PC, (BASE + 0x100) | 1)
        if addr == BASE + 0x102 or len(seen) > 12:
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, cb)
    uc.emu_start(BASE | 1, BASE + 0x800, count=40)
    return uc.reg_read(UC_ARM_REG_R5), uc.reg_read(UC_ARM_REG_R6)

for r7 in (8, 0):
    print(r7, "hooked", run(r7, True), "plain", run(r7, False))
```

Plain memory (no hook) and `--workaround` both return `(0, 9)`. Hooked memory without the workaround returns `(1, 0)`.

The skip is the other half of the same state. With `r7 == 8` the `EQ` store is the hooked access. Replace the `b .` at `0x12` with `movs r6, #3` (`0x2603`) and do not redirect. Without the workaround `r6` stays 0: that instruction is omitted and execution falls through. With the workaround `r6` is 3. A hooked `ldr` in the same slot does the same thing. The `NE` slot (`r7 != 8`) does not skip that particular instruction; the stale mask is `0x18` there, and its condition still matches the flags.

## What a caller observes

On an STM32F407 image (MKS Marlin 2.0.9.1) the sequence was `ite eq` then `streq r4, [r3, #60]` to a hooked timer compare register. The next instruction saw `xPSR == 0x61000c00` (N, Z, T, and stale ITSTATE `0x0c`). Exception entry wrote the handler PC from the code hook. The next code hook was back in the thread, with IPSR already set to the new exception and SP 0x18 below the stacked frame. The handler body did not run. The thread instruction did, on top of the frame. Left alone, that image fetched from `0x0` after 33,066,010 instructions.

Checking that the next code hook matches the redirected PC turns the drop into an explicit stop: `Unicorn dropped the PC write (redirect to X, landed at Y)`. On that image the check fired at 4.76M instructions. Clearing ITSTATE in the MMIO hooks, the same image ran 77.9M instructions (80 seconds of virtual time) with no dropped redirect. The check has to stay on. A later Unicorn build that stops restoring `condexec_bits` across a memory hook would make the clear a no-op and the check would simply not fire.
