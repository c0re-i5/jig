/* SPDX-License-Identifier: MIT */
/*
 * Block hook for Cortex-M fuzzing. Unicorn calls this from C. Straight-line
 * blocks update coverage, the instruction count, and the clock models here.
 * A block that must be stepped, or a clock that would raise an IRQ on its
 * first instruction, calls back into Python and does not change that state.
 *
 * The layout of JigState is mirrored by rehost.blockfast.JigState. jig_state_size
 * is the check that the two stayed in step.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JIG_MAGIC 0x4A494746u
#define JIG_VERSION 1u
#define MAX_INSNS 160
#define MAX_TIM 24
#define MAX_GTIMER 4
#define MAX_HALT 64
#define MAX_RX 8
#define MAX_RAM 4
#define CACHE_BITS 11
#define CACHE_SIZE (1u << CACHE_BITS)
#define GRANULE 256u
/* EPSR ITSTATE, the same bits unicorn_cortexm clears after a memory hook. */
#define ITSTATE_MASK ((3u << 25) | (0x3Fu << 10))
#define EXC_NMI 2
#define EXC_HARDFAULT 3
#define EXC_PENDSV 14
#define EXC_SYSTICK 15
#define EXC_EXTERNAL 16
#define KIND_IRQ 0u
#define KIND_EXC 1u
#define FLAG_SENS 1u
#define FLAG_FP 2u
#define FLAG_HALT 4u
#define FLAG_IT 8u
#define RETIRE_UNLIMITED (~(uint64_t)0)

typedef uint32_t (*mem_read_fn)(void *, uint64_t, void *, size_t);
typedef uint32_t (*mem_write_fn)(void *, uint64_t, const void *, size_t);
typedef uint32_t (*reg_read_fn)(void *, int32_t, void *);
typedef uint32_t (*reg_write_fn)(void *, int32_t, void *);
typedef uint32_t (*hook_add_fn)(void *, void *, int32_t, void *, void *, uint64_t, uint64_t);
typedef void (*slow_fn)(uint64_t, uint32_t, void *);
typedef void (*pend_fn)(uint32_t, int32_t, void *);
typedef void (*step_fn)(uint32_t, void *);
typedef void (*sync_fn)(void *);

typedef struct TimSlot {
    uint32_t present;
    uint32_t cen;
    uint32_t bits32;
    int32_t irq;
    uint64_t acc;
    uint32_t cpu_hz;
    uint32_t tim_hz;
    uint32_t psc;
    uint32_t arr;
    uint32_t cnt;
    uint32_t sr;
    uint32_t dier;
    uint32_t ccr[4];
    uint32_t cnt_written;
    uint32_t sr_written;
} TimSlot;

typedef struct GTimerSlot {
    uint32_t present;
    uint32_t enabled;
    uint32_t div;
    uint32_t tick_every;
    uint32_t event_mask;
    int32_t irq;
    uint32_t cr;
    uint32_t dier;
    uint32_t sr;
    uint32_t cnt;
    uint32_t arr;
    uint32_t ccr[8];
    uint32_t ccr_count;
    uint32_t enable_bit;
    uint32_t update_bit;
    uint32_t events;
    uint32_t sr_written;
    uint32_t cnt_written;
} GTimerSlot;

typedef struct SystickSlot {
    uint32_t present;
    uint32_t ctrl;
    uint32_t load;
    uint32_t val;
    uint32_t countflag;
    uint32_t irq_pending;
} SystickSlot;

typedef struct DwtSlot {
    uint32_t present;
    uint32_t ena;
    uint32_t cyccnt;
} DwtSlot;

typedef struct RamWin {
    uint32_t base;
    uint32_t size;
    uint32_t ngranules;
    uint32_t used;
    uint64_t baseline;
    uint64_t dirty;
} RamWin;

typedef struct JigState {
    uint32_t magic;
    uint32_t version;
    uint64_t uc;
    uint64_t fn_mem_read;
    uint64_t fn_mem_write;
    uint64_t fn_reg_read;
    uint64_t fn_reg_write;
    uint64_t slow_cb;
    uint64_t pend_cb;
    uint64_t step_cb;
    uint64_t cb_user;
    uint64_t gate;
    uint64_t coverage;
    uint64_t cache;
    uint64_t instructions;
    uint64_t fast_blocks;
    uint64_t slow_blocks;
    uint64_t max_instructions;
    uint64_t cycle_acc;
    uint64_t retire_budget;
    uint64_t retire_consumed;
    uint32_t armed;
    uint32_t use_insn;
    uint32_t block_rejoin;
    uint32_t clock_hot;
    uint32_t uart_hot;
    uint32_t defer_retire;
    uint32_t fpu;
    uint32_t hold_cfg;
    uint32_t in_handler;
    uint32_t virtual_us;
    uint32_t cpi;
    uint32_t cpu_hz;
    uint32_t denom;
    uint32_t reset_request;
    uint32_t fault;
    uint32_t it_end;
    uint32_t many_halts;
    uint32_t cov_mask;
    uint32_t cov_prev;
    uint32_t edge_prev;
    uint32_t recent_len;
    uint32_t redirect_valid;
    uint32_t redirect_pc;
    uint32_t in_fast_block;
    uint32_t block_n;
    uint32_t restoring;
    uint32_t nrx;
    uint32_t nhalt;
    uint32_t ntim;
    uint32_t ngtimer;
    uint32_t nsystick;
    uint32_t ndwt;
    uint32_t nram;
    uint32_t reg_sp;
    uint32_t reg_msp;
    uint32_t reg_psp;
    uint32_t reg_xpsr;
    uint32_t reg_primask;
    uint32_t reg_basepri;
    uint32_t reg_faultmask;
    uint32_t prigroup;
    uint32_t nmi_pending;
    uint32_t pendsv_pending;
    uint32_t systick_pending;
    uint32_t ext_pending_count;
    uint32_t nactive;
    uint32_t recent_pc[8];
    uint32_t recent_edge[8];
    uint32_t block_pc[MAX_INSNS];
    uint32_t rx_base[MAX_RX];
    uint32_t rx_end[MAX_RX];
    uint32_t halts[MAX_HALT];
    TimSlot tims[MAX_TIM];
    GTimerSlot gtimers[MAX_GTIMER];
    SystickSlot systick;
    DwtSlot dwt;
    RamWin rams[MAX_RAM];
    uint8_t ext_pending[256];
    uint8_t ext_enabled[256];
    uint8_t ext_prio[256];
    uint8_t active[272];
    uint8_t shpr[16];
    /* shadow_live: the C clock/counter copy is the one Python must read back.
     * shadow_stale: Python has moved on (a stepped instruction, or a block
     * that stayed in the interpreter) and the fast path has to publish
     * before it trusts the copy. sync_cb does that publish. */
    uint32_t shadow_live;
    uint32_t shadow_stale;
    /* Set for the block about to run when it contains an IT instruction.
     * The SRAM write hook clears leaked ITSTATE only then. */
    uint32_t in_it;
    uint64_t sync_cb;
} JigState;

typedef struct CacheEnt {
    uint32_t addr;
    uint32_t size;
    uint32_t hash;
    uint16_t n;
    uint16_t flags;
    uint16_t off[MAX_INSNS];
    uint16_t len[MAX_INSNS];
} CacheEnt;

typedef struct Pend {
    uint32_t kind;
    int32_t id;
} Pend;

static uint8_t CLASS_LUT[256];
static int class_ready;

static void init_class(void) {
    int hit;
    if (class_ready) {
        return;
    }
    for (hit = 0; hit < 256; hit++) {
        if (hit == 0) {
            CLASS_LUT[hit] = 0;
        } else if (hit == 1) {
            CLASS_LUT[hit] = 1;
        } else if (hit == 2) {
            CLASS_LUT[hit] = 2;
        } else if (hit == 3) {
            CLASS_LUT[hit] = 4;
        } else if (hit < 8) {
            CLASS_LUT[hit] = 8;
        } else if (hit < 16) {
            CLASS_LUT[hit] = 16;
        } else if (hit < 32) {
            CLASS_LUT[hit] = 32;
        } else if (hit < 128) {
            CLASS_LUT[hit] = 64;
        } else {
            CLASS_LUT[hit] = 128;
        }
    }
    class_ready = 1;
}

uint32_t jig_state_size(void) { return (uint32_t)sizeof(JigState); }

uint32_t jig_state_version(void) { return JIG_VERSION; }

uint32_t jig_offset_instructions(void) { return (uint32_t)offsetof(JigState, instructions); }

uint32_t jig_offset_tims(void) { return (uint32_t)offsetof(JigState, tims); }

uint32_t jig_offset_ext_pending(void) { return (uint32_t)offsetof(JigState, ext_pending); }

JigState *jig_state_new(void) {
    JigState *state = (JigState *)calloc(1, sizeof(JigState));
    CacheEnt *cache;
    if (state == NULL) {
        return NULL;
    }
    init_class();
    cache = (CacheEnt *)calloc(CACHE_SIZE, sizeof(CacheEnt));
    if (cache == NULL) {
        free(state);
        return NULL;
    }
    state->magic = JIG_MAGIC;
    state->version = JIG_VERSION;
    state->cache = (uint64_t)(uintptr_t)cache;
    state->retire_budget = RETIRE_UNLIMITED;
    state->denom = 1000000u;
    state->cpi = 1u;
    return state;
}

void jig_state_free(JigState *state) {
    uint32_t i;
    if (state == NULL) {
        return;
    }
    free((void *)(uintptr_t)state->cache);
    for (i = 0; i < MAX_RAM; i++) {
        free((void *)(uintptr_t)state->rams[i].dirty);
    }
    free(state);
}

static int sensitive(uint16_t first, int has_second, uint16_t second) {
    if (first == 0xBF20u || first == 0xBF30u || (first & 0xFF00u) == 0xDF00u) {
        return 1;
    }
    if ((first & 0xFF00u) == 0xBF00u && (first & 0xFu) != 0) {
        return 1;
    }
    if ((first & 0xFF87u) == 0x4700u || (first & 0xFF87u) == 0x4780u || (first & 0xFF00u) == 0xBD00u) {
        return 1;
    }
    if ((first & 0xFF87u) == 0x4687u) {
        return 1;
    }
    if (has_second && (first & 0xFFD0u) == 0xE890u && (second & (1u << 15)) != 0) {
        return 1;
    }
    return 0;
}

static int halt_has(const JigState *state, uint32_t pc) {
    uint32_t lo = 0;
    uint32_t hi = state->nhalt;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        uint32_t value = state->halts[mid];
        if (value == pc) {
            return 1;
        }
        if (value < pc) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return 0;
}

static int in_rx(const JigState *state, uint32_t addr, uint32_t size) {
    uint32_t i;
    uint32_t end = addr + size;
    for (i = 0; i < state->nrx && i < MAX_RX; i++) {
        if (addr >= state->rx_base[i] && end <= state->rx_end[i]) {
            return 1;
        }
    }
    return 0;
}

static uint32_t fnv(const uint8_t *bytes, uint32_t size) {
    uint32_t hash = 2166136261u;
    uint32_t i;
    for (i = 0; i < size; i++) {
        hash ^= bytes[i];
        hash *= 16777619u;
    }
    return hash;
}

static int decode_block(JigState *state, uint32_t addr, uint32_t size, CacheEnt *out) {
    uint8_t buf[1024];
    mem_read_fn read = (mem_read_fn)(uintptr_t)state->fn_mem_read;
    uint32_t hash = 0;
    uint32_t offset = 0;
    int n = 0;
    uint32_t flags = 0;
    if (size < 2u || size > sizeof(buf)) {
        return -1;
    }
    if (read == NULL || read((void *)(uintptr_t)state->uc, addr, buf, size) != 0) {
        out->addr = addr;
        out->size = size;
        out->hash = 0;
        out->n = 1;
        out->flags = 0;
        out->off[0] = 0;
        out->len[0] = (uint16_t)(size < 2u ? 2u : size);
        return 0;
    }
    hash = fnv(buf, size);
    while (offset + 1u < size) {
        uint16_t first = (uint16_t)(buf[offset] | ((uint16_t)buf[offset + 1u] << 8));
        uint32_t length = ((first >> 11) >= 0x1Du) ? 4u : 2u;
        uint16_t second = 0;
        int has_second = 0;
        if (length == 4u && offset + 4u <= size) {
            second = (uint16_t)(buf[offset + 2u] | ((uint16_t)buf[offset + 3u] << 8));
            has_second = 1;
        } else if (length == 4u) {
            length = 2u;
        }
        if (n >= MAX_INSNS) {
            return -1;
        }
        if (halt_has(state, addr + offset)) {
            flags |= FLAG_HALT;
        }
        if (sensitive(first, has_second, second)) {
            flags |= FLAG_SENS;
        }
        if ((first & 0xFF00u) == 0xBF00u && (first & 0xFu) != 0) {
            flags |= FLAG_IT;
        }
        if (length == 4u && (first & 0xFC00u) == 0xEC00u) {
            flags |= FLAG_FP;
        }
        out->off[n] = (uint16_t)offset;
        out->len[n] = (uint16_t)length;
        n++;
        offset += length;
    }
    if (n == 0) {
        out->off[0] = 0;
        out->len[0] = (uint16_t)(size < 2u ? 2u : size);
        n = 1;
    }
    out->addr = addr;
    out->size = size;
    out->hash = hash;
    out->n = (uint16_t)n;
    out->flags = (uint16_t)flags;
    return 0;
}

static CacheEnt *lookup_block(JigState *state, uint32_t addr, uint32_t size) {
    CacheEnt *cache = (CacheEnt *)(uintptr_t)state->cache;
    CacheEnt *ent;
    uint8_t buf[1024];
    mem_read_fn read;
    uint32_t hash;
    int immutable;
    if (cache == NULL || size < 2u || size > sizeof(buf)) {
        return NULL;
    }
    ent = &cache[(addr >> 1) & (CACHE_SIZE - 1u)];
    immutable = in_rx(state, addr, size);
    if (ent->n != 0 && ent->addr == addr && ent->size == size && immutable) {
        return ent;
    }
    read = (mem_read_fn)(uintptr_t)state->fn_mem_read;
    if (read == NULL || read((void *)(uintptr_t)state->uc, addr, buf, size) != 0) {
        if (decode_block(state, addr, size, ent) != 0) {
            return NULL;
        }
        return ent;
    }
    hash = fnv(buf, size);
    if (ent->n != 0 && ent->addr == addr && ent->size == size && ent->hash == hash) {
        return ent;
    }
    if (decode_block(state, addr, size, ent) != 0) {
        ent->n = 0;
        return NULL;
    }
    return ent;
}

static void align_stacks(JigState *state) {
    reg_read_fn read = (reg_read_fn)(uintptr_t)state->fn_reg_read;
    reg_write_fn write = (reg_write_fn)(uintptr_t)state->fn_reg_write;
    int32_t regs[3];
    int i;
    if (read == NULL || write == NULL) {
        return;
    }
    regs[0] = (int32_t)state->reg_msp;
    regs[1] = (int32_t)state->reg_psp;
    regs[2] = (int32_t)state->reg_sp;
    for (i = 0; i < 3; i++) {
        /* Unicorn's default register slot is 64 bits wide. */
        uint64_t value = 0;
        if (read((void *)(uintptr_t)state->uc, regs[i], &value) != 0) {
            return;
        }
        if (value & 3u) {
            value &= ~3ull;
            write((void *)(uintptr_t)state->uc, regs[i], &value);
        }
    }
}

static int group_priority(const JigState *state, int exc) {
    int raw;
    int shift;
    if (exc == EXC_NMI) {
        return -2;
    }
    if (exc == EXC_HARDFAULT) {
        return -1;
    }
    raw = (exc >= EXC_EXTERNAL) ? state->ext_prio[exc - EXC_EXTERNAL] : state->shpr[exc & 15];
    shift = (int)state->prigroup + 1;
    if (shift >= 8) {
        return 0;
    }
    return raw >> shift;
}

static int subpriority(const JigState *state, int exc) {
    int raw;
    int shift;
    if (exc == EXC_NMI || exc == EXC_HARDFAULT) {
        return 0;
    }
    raw = (exc >= EXC_EXTERNAL) ? state->ext_prio[exc - EXC_EXTERNAL] : state->shpr[exc & 15];
    shift = (int)state->prigroup + 1;
    if (shift >= 8) {
        return raw;
    }
    return raw & ((1 << shift) - 1);
}

static int basepri_group(const JigState *state, uint32_t basepri) {
    int shift;
    int group;
    if (basepri == 0) {
        return -1;
    }
    shift = (int)state->prigroup + 1;
    if (shift >= 8) {
        return -1;
    }
    group = (int)((basepri & 0xFFu) >> shift);
    if (group == 0) {
        return -1;
    }
    return group;
}

static int read_reg(JigState *state, uint32_t reg, uint32_t *out) {
    reg_read_fn read = (reg_read_fn)(uintptr_t)state->fn_reg_read;
    uint64_t value = 0;
    *out = 0;
    if (read == NULL) {
        return -1;
    }
    if (read((void *)(uintptr_t)state->uc, (int32_t)reg, &value) != 0) {
        return -1;
    }
    *out = (uint32_t)value;
    return 0;
}

/* 1 when an enabled, inactive exception is latched. Priority is checked next. */
static int any_actionable(const JigState *state) {
    uint32_t irq;
    if (state->nmi_pending && !state->active[EXC_NMI]) {
        return 1;
    }
    if (state->pendsv_pending && !state->active[EXC_PENDSV]) {
        return 1;
    }
    if (state->systick_pending && !state->active[EXC_SYSTICK]) {
        return 1;
    }
    if (state->ext_pending_count == 0) {
        return 0;
    }
    for (irq = 0; irq < 256u; irq++) {
        if (state->ext_pending[irq] && state->ext_enabled[irq] && !state->active[EXC_EXTERNAL + irq]) {
            return 1;
        }
    }
    return 0;
}

/* 1 when service_fast would take an exception before this instruction. */
static int would_take_exception(JigState *state) {
    uint32_t primask = 0;
    uint32_t basepri = 0;
    uint32_t faultmask = 0;
    uint32_t xpsr = 0;
    int priority = 256;
    int best_exc = -1;
    int best_group = 0;
    int best_sub = 0;
    int ipsr;
    uint32_t irq;
    int exc;
    if (!any_actionable(state)) {
        return 0;
    }
    if (read_reg(state, state->reg_primask, &primask) != 0 ||
        read_reg(state, state->reg_basepri, &basepri) != 0 ||
        read_reg(state, state->reg_faultmask, &faultmask) != 0 ||
        read_reg(state, state->reg_xpsr, &xpsr) != 0) {
        return 1;
    }
    if (state->nactive) {
        for (exc = 0; exc < 272; exc++) {
            int group;
            if (!state->active[exc]) {
                continue;
            }
            group = group_priority(state, exc);
            if (group < priority) {
                priority = group;
            }
        }
    }
    ipsr = (int)(xpsr & 0x1FFu);
    if (ipsr && (ipsr >= 272 || !state->active[ipsr])) {
        int group = group_priority(state, ipsr);
        if (group < priority) {
            priority = group;
        }
    }
    if (faultmask & 1u) {
        if (-1 < priority) {
            priority = -1;
        }
    } else if (primask & 1u) {
        if (0 < priority) {
            priority = 0;
        }
    }
    {
        int boosted = basepri_group(state, basepri);
        if (boosted >= 0 && boosted < priority) {
            priority = boosted;
        }
    }
    if (state->nmi_pending && !state->active[EXC_NMI] && -2 < priority) {
        best_exc = EXC_NMI;
        best_group = -2;
        best_sub = 0;
    }
    if (state->pendsv_pending && !state->active[EXC_PENDSV]) {
        int group = group_priority(state, EXC_PENDSV);
        int sub = subpriority(state, EXC_PENDSV);
        if (group < priority && (best_exc < 0 || group < best_group ||
                                 (group == best_group && (sub < best_sub || (sub == best_sub && EXC_PENDSV < best_exc))))) {
            best_exc = EXC_PENDSV;
            best_group = group;
            best_sub = sub;
        }
    }
    if (state->systick_pending && !state->active[EXC_SYSTICK]) {
        int group = group_priority(state, EXC_SYSTICK);
        int sub = subpriority(state, EXC_SYSTICK);
        if (group < priority && (best_exc < 0 || group < best_group ||
                                 (group == best_group && (sub < best_sub || (sub == best_sub && EXC_SYSTICK < best_exc))))) {
            best_exc = EXC_SYSTICK;
            best_group = group;
            best_sub = sub;
        }
    }
    for (irq = 0; irq < 256u; irq++) {
        int number;
        int group;
        int sub;
        if (!state->ext_pending[irq] || !state->ext_enabled[irq]) {
            continue;
        }
        number = EXC_EXTERNAL + (int)irq;
        if (state->active[number]) {
            continue;
        }
        group = group_priority(state, number);
        if (group >= priority) {
            continue;
        }
        sub = subpriority(state, number);
        if (best_exc < 0 || group < best_group ||
            (group == best_group && (sub < best_sub || (sub == best_sub && number < best_exc)))) {
            best_exc = number;
            best_group = group;
            best_sub = sub;
        }
    }
    return best_exc >= 0;
}

static uint32_t take_cycles(const JigState *state, uint64_t *acc, uint32_t steps) {
    uint64_t denom;
    uint32_t cycles;
    if (steps == 0) {
        return 0;
    }
    if (!state->virtual_us) {
        return state->cpi * steps;
    }
    denom = state->denom ? state->denom : 1000000u;
    *acc += (uint64_t)steps * (uint64_t)state->cpu_hz;
    cycles = (uint32_t)(*acc / denom);
    *acc %= denom;
    return cycles;
}

static int compare_crossed(uint64_t pos, uint64_t ticks, uint32_t ccr, uint32_t arr) {
    uint64_t need;
    if (ccr > arr) {
        return 0;
    }
    if (pos < (uint64_t)ccr) {
        need = (uint64_t)ccr - pos;
    } else {
        need = (uint64_t)arr + 1u - pos + (uint64_t)ccr;
    }
    return ticks >= need;
}

static int tim_chunk(TimSlot *tim, uint32_t steps, uint32_t cycles, Pend *pends, int *npends) {
    uint64_t acc;
    uint64_t quantum;
    uint64_t ticks;
    uint32_t div;
    uint32_t mask;
    uint32_t arr;
    uint64_t period;
    uint32_t pos;
    uint64_t total;
    uint64_t wraps;
    uint32_t before;
    uint32_t after;
    uint32_t channel;
    if (!tim->present || steps == 0 || tim->cen == 0) {
        return 0;
    }
    div = (tim->psc & 0xFFFFu) + 1u;
    quantum = (uint64_t)(tim->cpu_hz ? tim->cpu_hz : 1u) * (uint64_t)div;
    if (quantum == 0) {
        quantum = 1;
    }
    acc = tim->acc + (uint64_t)cycles * (uint64_t)(tim->tim_hz ? tim->tim_hz : 1u);
    ticks = acc / quantum;
    tim->acc = acc % quantum;
    if (ticks == 0) {
        return 0;
    }
    mask = tim->bits32 ? 0xFFFFFFFFu : 0xFFFFu;
    arr = tim->arr & mask;
    period = (uint64_t)arr + 1u;
    pos = tim->cnt & mask;
    if (pos > arr) {
        pos = 0;
    }
    total = (uint64_t)pos + ticks;
    wraps = total / period;
    tim->cnt = (uint32_t)(total % period);
    tim->cnt_written = 1;
    before = tim->sr & tim->dier & 0x1Fu;
    if (wraps != 0) {
        tim->sr |= 1u;
    }
    for (channel = 0; channel < 4u; channel++) {
        if (compare_crossed(pos, ticks, tim->ccr[channel] & mask, arr)) {
            tim->sr |= 1u << (channel + 1u);
        }
    }
    tim->sr_written = 1;
    after = tim->sr & tim->dier & 0x1Fu;
    if (after != 0 && before != after && tim->irq >= 0 && *npends < 32) {
        pends[*npends].kind = KIND_IRQ;
        pends[*npends].id = tim->irq;
        (*npends)++;
        return 1;
    }
    return 0;
}

static int systick_chunk(SystickSlot *systick, uint32_t cycles, Pend *pends, int *npends) {
    uint32_t remaining;
    int fired = 0;
    uint32_t enable;
    uint32_t tickint;
    if (!systick->present || cycles == 0) {
        return 0;
    }
    enable = systick->ctrl & 1u;
    tickint = systick->ctrl & 2u;
    if (!enable) {
        return 0;
    }
    remaining = cycles;
    while (remaining) {
        if (systick->val == 0) {
            /* CVR==0 after reset or a CVR write reloads RVR on the next clock. */
            systick->val = systick->load & 0xFFFFFFu;
            remaining--;
            if (systick->val == 0) {
                break;
            }
            continue;
        }
        if (systick->val > remaining) {
            systick->val -= remaining;
            break;
        }
        remaining -= systick->val;
        systick->val = 0;
        systick->countflag = 1;
        if (tickint) {
            systick->irq_pending = 1;
            fired = 1;
        }
    }
    if (fired && *npends < 32) {
        pends[*npends].kind = KIND_EXC;
        pends[*npends].id = EXC_SYSTICK;
        (*npends)++;
        return 1;
    }
    return 0;
}

static int gtimer_chunk(GTimerSlot *timer, uint32_t steps, Pend *pends, int *npends) {
    uint32_t flags;
    uint32_t index;
    uint32_t sr;
    uint32_t cnt;
    uint32_t arr;
    if (!timer->present || steps == 0 || !timer->enabled) {
        return 0;
    }
    if ((timer->cr & (1u << timer->enable_bit)) == 0) {
        return 0;
    }
    if ((timer->sr & timer->dier & timer->event_mask) != 0) {
        timer->div = 0;
        return 0;
    }
    timer->div += steps;
    if (timer->div < timer->tick_every) {
        return 0;
    }
    timer->div %= timer->tick_every;
    flags = 1u << timer->update_bit;
    for (index = 0; index < timer->ccr_count && index < 8u; index++) {
        if (timer->ccr[index] != 0) {
            flags |= 1u << (timer->update_bit + 1u + index);
        }
    }
    timer->event_mask = flags;
    sr = timer->sr | flags;
    timer->sr = sr;
    timer->sr_written = 1;
    cnt = timer->cnt + 1u;
    arr = timer->arr;
    if (arr && cnt > arr) {
        cnt = 0;
    }
    timer->cnt = cnt;
    timer->cnt_written = 1;
    timer->events++;
    if (timer->irq >= 0 && (sr & timer->dier & flags) && *npends < 32) {
        pends[*npends].kind = KIND_IRQ;
        pends[*npends].id = timer->irq;
        (*npends)++;
        return 1;
    }
    return 0;
}

static void dwt_chunk(DwtSlot *dwt, uint32_t steps, uint32_t cycles) {
    if (!dwt->present || steps == 0 || !dwt->ena) {
        return;
    }
    dwt->cyccnt += cycles;
}

static int clock_chunk(JigState *work, uint32_t steps, uint32_t cycles, Pend *pends, int *npends) {
    uint32_t i;
    int raised = 0;
    int before = *npends;
    for (i = 0; i < work->ntim && i < MAX_TIM; i++) {
        tim_chunk(&work->tims[i], steps, cycles, pends, npends);
    }
    if (work->ndwt) {
        dwt_chunk(&work->dwt, steps, cycles);
    }
    if (work->nsystick) {
        systick_chunk(&work->systick, cycles, pends, npends);
    }
    for (i = 0; i < work->ngtimer && i < MAX_GTIMER; i++) {
        gtimer_chunk(&work->gtimers[i], steps, pends, npends);
    }
    raised = *npends > before;
    return raised;
}

static void note_retired(JigState *state, uint32_t pc) {
    uint32_t cur = ((pc >> 1) ^ (pc >> 17)) & 65535u;
    uint32_t index = cur ^ state->edge_prev;
    uint8_t *map;
    uint32_t slot;
    state->edge_prev = cur >> 1;
    map = (uint8_t *)(uintptr_t)state->coverage;
    if (map != NULL) {
        uint32_t loc = ((pc >> 1) ^ (pc >> 17)) & state->cov_mask;
        uint32_t cov_index = loc ^ state->cov_prev;
        state->cov_prev = loc >> 1;
        slot = map[cov_index];
        if (slot != 255u) {
            map[cov_index] = (uint8_t)(slot + 1u);
        }
    }
    if (state->recent_len < 8u) {
        state->recent_pc[state->recent_len] = pc;
        state->recent_edge[state->recent_len] = index;
        state->recent_len++;
        return;
    }
    memmove(state->recent_pc, state->recent_pc + 1, 7u * sizeof(uint32_t));
    memmove(state->recent_edge, state->recent_edge + 1, 7u * sizeof(uint32_t));
    state->recent_pc[7] = pc;
    state->recent_edge[7] = index;
}

static void retire_block(JigState *state, uint32_t addr, const CacheEnt *ent) {
    uint16_t i;
    state->block_n = ent->n;
    for (i = 0; i < ent->n; i++) {
        uint32_t pc = addr + ent->off[i];
        state->block_pc[i] = pc;
        note_retired(state, pc);
    }
    state->instructions += ent->n;
    if (state->retire_budget != RETIRE_UNLIMITED) {
        state->retire_budget -= ent->n;
        state->retire_consumed += ent->n;
    }
    state->fast_blocks++;
    state->in_fast_block = 1;
    state->shadow_live = 1;
    state->shadow_stale = 0;
}

static void note_it(JigState *state, uint32_t addr, uint32_t size) {
    CacheEnt *ent = lookup_block(state, addr, size);
    state->in_it = (ent != NULL && (ent->flags & FLAG_IT) != 0) ? 1u : 0u;
}

static void publish_shadow(JigState *state) {
    sync_fn sync = (sync_fn)(uintptr_t)state->sync_cb;
    if (sync == NULL) {
        state->shadow_stale = 0;
        return;
    }
    sync((void *)(uintptr_t)state->cb_user);
}

static void clear_step(JigState *state) {
    step_fn step;
    if (!state->use_insn) {
        return;
    }
    state->use_insn = 0;
    if (state->gate) {
        *(uint8_t *)(uintptr_t)state->gate = 0;
    }
    step = (step_fn)(uintptr_t)state->step_cb;
    if (step != NULL) {
        step(0, (void *)(uintptr_t)state->cb_user);
    }
}

static void call_slow(JigState *state, uint64_t addr, uint32_t size) {
    slow_fn slow = (slow_fn)(uintptr_t)state->slow_cb;
    state->slow_blocks++;
    state->in_fast_block = 0;
    if (slow != NULL) {
        slow(addr, size, (void *)(uintptr_t)state->cb_user);
    }
}

static void fire_pends(JigState *state, const Pend *pends, int npends) {
    pend_fn pend = (pend_fn)(uintptr_t)state->pend_cb;
    int i;
    if (pend == NULL) {
        return;
    }
    for (i = 0; i < npends; i++) {
        pend(pends[i].kind, pends[i].id, (void *)(uintptr_t)state->cb_user);
    }
}

static void on_block(void *uc, uint64_t address, uint32_t size, void *user) {
    JigState *state = (JigState *)user;
    CacheEnt *ent;
    uint32_t addr = (uint32_t)address;
    int needs_python;
    (void)uc;
    if (state == NULL || !state->armed) {
        return;
    }
    state->in_fast_block = 0;
    /* The block is about to execute, including when this hook returns
     * without retiring it. SRAM stores inside an IT block have to see the flag. */
    note_it(state, addr, size);
    /* Without block_rejoin, the first sensitive block pins the rest of the
     * run to the per-instruction hook. That hook already clocks and counts.
     * Calling back into Python here would only repeat a no-op block callback. */
    if (state->use_insn && !state->block_rejoin) {
        return;
    }
    if (state->many_halts || state->clock_hot || state->uart_hot || state->defer_retire || state->fault ||
        state->it_end || state->reset_request) {
        call_slow(state, address, size);
        return;
    }
    /* Entry and exception return write PC from a hook and record the
     * landing in redirect_pc. The next block has to be that address.
     * A match used to clear the flag and stay here. The straight-line
     * block that followed then published Python's still-set redirect, or
     * the landing was a fast block that never entered Python, and the
     * next slow block stopped with "Unicorn dropped the PC write"
     * (handler PC versus the interrupted Thumb-2 instruction, or the
     * return PC versus the instruction after it). Python owns the check
     * either way: a mismatch faults, a match clears the flag and retires
     * this one block. */
    if (state->redirect_valid) {
        call_slow(state, address, size);
        return;
    }
    ent = lookup_block(state, addr, size);
    if (ent == NULL) {
        call_slow(state, address, size);
        return;
    }
    needs_python = (ent->flags & (FLAG_SENS | FLAG_HALT)) != 0 || (state->fpu && (ent->flags & FLAG_FP));
    /* A stepped instruction leaves the shadow behind Python. Publish once
     * before trusting it for a straight-line block. A sensitive block is
     * going back to Python anyway, and publishing here would repeat the
     * NVIC copy on every iteration of an IT loop. */
    if (state->shadow_stale && !needs_python) {
        publish_shadow(state);
    }
    if (state->max_instructions && state->instructions + ent->n > state->max_instructions) {
        needs_python = 1;
    }
    if (state->retire_budget != RETIRE_UNLIMITED && (uint64_t)ent->n >= state->retire_budget) {
        needs_python = 1;
    }
    /* publish_shadow can notice a clock or UART that now has to stay in Python. */
    if (state->many_halts || state->clock_hot || state->uart_hot || state->defer_retire || state->fault ||
        state->it_end || state->reset_request) {
        needs_python = 1;
    }
    if (needs_python) {
        call_slow(state, address, size);
        return;
    }
    if (would_take_exception(state)) {
        call_slow(state, address, size);
        return;
    }
    {
        JigState scratch;
        Pend pends[32];
        int npends = 0;
        uint64_t acc;
        uint32_t c1;
        /* Clocks live at the end of the prefix the copy covers. Copying the
         * whole state is simpler than listing every slot and stays correct
         * when a field is added next to them. The callback pointers are not
         * used on the scratch copy. */
        memcpy(&scratch, state, sizeof(JigState));
        acc = scratch.cycle_acc;
        if (!(scratch.hold_cfg && scratch.in_handler)) {
            c1 = take_cycles(&scratch, &acc, 1u);
            if (clock_chunk(&scratch, 1u, c1, pends, &npends)) {
                call_slow(state, address, size);
                return;
            }
            if (ent->n > 1u) {
                uint32_t crest = take_cycles(&scratch, &acc, ent->n - 1u);
                clock_chunk(&scratch, ent->n - 1u, crest, pends, &npends);
            }
            scratch.cycle_acc = acc;
            memcpy(state->tims, scratch.tims, sizeof(state->tims));
            memcpy(state->gtimers, scratch.gtimers, sizeof(state->gtimers));
            state->systick = scratch.systick;
            state->dwt = scratch.dwt;
            state->cycle_acc = scratch.cycle_acc;
        }
        align_stacks(state);
        clear_step(state);
        retire_block(state, addr, ent);
        if (npends > 0) {
            fire_pends(state, pends, npends);
        }
    }
}

/* A store inside an IT block makes Unicorn copy condexec into xPSR and then
 * translate the next block as conditional. The following branch is taken
 * on that stale predicate, so a copy loop never exits. MMIO hooks clear the
 * bits; SRAM writes have to as well. The read is the common case. */
static void clear_itstate(JigState *state) {
    reg_read_fn read = (reg_read_fn)(uintptr_t)state->fn_reg_read;
    reg_write_fn write = (reg_write_fn)(uintptr_t)state->fn_reg_write;
    uint64_t xpsr = 0;
    if (read == NULL || write == NULL || state->reg_xpsr == 0) {
        return;
    }
    if (read((void *)(uintptr_t)state->uc, (int32_t)state->reg_xpsr, &xpsr) != 0) {
        return;
    }
    if ((xpsr & ITSTATE_MASK) == 0) {
        return;
    }
    xpsr &= ~((uint64_t)ITSTATE_MASK);
    write((void *)(uintptr_t)state->uc, (int32_t)state->reg_xpsr, &xpsr);
}

static void on_guest_write(void *uc, int32_t access, uint64_t address, int32_t size, int64_t value, void *user) {
    JigState *state = (JigState *)user;
    uint32_t i;
    uint32_t start;
    uint32_t end;
    (void)uc;
    (void)access;
    (void)value;
    if (state == NULL || state->restoring || size <= 0) {
        return;
    }
    start = (uint32_t)address;
    end = start + (uint32_t)size;
    for (i = 0; i < state->nram && i < MAX_RAM; i++) {
        RamWin *ram = &state->rams[i];
        uint8_t *bits;
        uint32_t from;
        uint32_t to;
        uint32_t granule;
        if (!ram->used || ram->dirty == 0 || end <= ram->base || start >= ram->base + ram->size) {
            continue;
        }
        if (start < ram->base) {
            start = ram->base;
        }
        if (end > ram->base + ram->size) {
            end = ram->base + ram->size;
        }
        bits = (uint8_t *)(uintptr_t)ram->dirty;
        from = (start - ram->base) / GRANULE;
        to = (end - 1u - ram->base) / GRANULE;
        for (granule = from; granule <= to && granule < ram->ngranules; granule++) {
            bits[granule >> 3] |= (uint8_t)(1u << (granule & 7u));
        }
        if (state->in_it) {
            clear_itstate(state);
        }
    }
}

int jig_install_block(JigState *state, void *hook_out, hook_add_fn add, int32_t hook_type) {
    uint64_t handle = 0;
    uint32_t status;
    if (state == NULL || add == NULL || state->uc == 0) {
        return -1;
    }
    status = add((void *)(uintptr_t)state->uc, &handle, hook_type, (void *)on_block, state, 1, 0);
    if (status != 0) {
        return -1;
    }
    if (hook_out != NULL) {
        memcpy(hook_out, &handle, sizeof(handle));
    }
    return 0;
}

int jig_install_dirty(JigState *state, uint32_t base, uint32_t size, hook_add_fn add, int32_t hook_type) {
    RamWin *ram;
    uint64_t handle = 0;
    uint32_t ngranules;
    uint8_t *bits;
    uint32_t status;
    if (state == NULL || add == NULL || size == 0 || state->nram >= MAX_RAM) {
        return -1;
    }
    ngranules = (size + GRANULE - 1u) / GRANULE;
    bits = (uint8_t *)calloc((ngranules + 7u) / 8u, 1);
    if (bits == NULL) {
        return -1;
    }
    ram = &state->rams[state->nram];
    ram->base = base;
    ram->size = size;
    ram->ngranules = ngranules;
    ram->used = 1;
    ram->dirty = (uint64_t)(uintptr_t)bits;
    status = add((void *)(uintptr_t)state->uc, &handle, hook_type, (void *)on_guest_write, state, base,
                 (uint64_t)base + size - 1u);
    if (status != 0) {
        free(bits);
        ram->used = 0;
        ram->dirty = 0;
        return -1;
    }
    state->nram++;
    return 0;
}

void jig_mark_dirty(JigState *state, uint32_t address, uint32_t size) {
    if (state == NULL || size == 0) {
        return;
    }
    on_guest_write(NULL, 0, address, (int32_t)size, 0, state);
}

void jig_set_baseline(JigState *state, uint32_t base, void *bytes) {
    uint32_t i;
    if (state == NULL) {
        return;
    }
    for (i = 0; i < state->nram; i++) {
        RamWin *ram = &state->rams[i];
        if (ram->base == base && ram->dirty) {
            ram->baseline = (uint64_t)(uintptr_t)bytes;
            memset((void *)(uintptr_t)ram->dirty, 0, (ram->ngranules + 7u) / 8u);
        }
    }
}

int32_t jig_collect_dirty(const uint8_t *map, uint32_t size, uint32_t *out, uint32_t cap) {
    uint32_t index;
    uint32_t count = 0;
    if (map == NULL || out == NULL) {
        return -1;
    }
    for (index = 0; index < size; index++) {
        if (map[index] == 0) {
            continue;
        }
        if (index == 0 && map[index] == 1) {
            continue;
        }
        if (count >= cap) {
            return -1;
        }
        out[count++] = index;
    }
    return (int32_t)count;
}

int jig_restore_dirty(JigState *state, uint32_t base) {
    uint32_t i;
    mem_write_fn write;
    if (state == NULL) {
        return 0;
    }
    write = (mem_write_fn)(uintptr_t)state->fn_mem_write;
    if (write == NULL) {
        return 0;
    }
    for (i = 0; i < state->nram; i++) {
        RamWin *ram = &state->rams[i];
        uint8_t *bits;
        uint8_t *baseline;
        uint32_t granule = 0;
        if (ram->base != base || !ram->used || !ram->baseline || !ram->dirty) {
            continue;
        }
        bits = (uint8_t *)(uintptr_t)ram->dirty;
        baseline = (uint8_t *)(uintptr_t)ram->baseline;
        state->restoring = 1;
        while (granule < ram->ngranules) {
            uint32_t start;
            uint32_t end;
            uint32_t offset;
            uint32_t length;
            if ((bits[granule >> 3] & (uint8_t)(1u << (granule & 7u))) == 0) {
                granule++;
                continue;
            }
            start = granule;
            while (granule < ram->ngranules &&
                   (bits[granule >> 3] & (uint8_t)(1u << (granule & 7u))) != 0) {
                granule++;
            }
            end = granule;
            offset = start * GRANULE;
            length = (end - start) * GRANULE;
            if (offset >= ram->size) {
                break;
            }
            if (offset + length > ram->size) {
                length = ram->size - offset;
            }
            if (write((void *)(uintptr_t)state->uc, (uint64_t)ram->base + offset, baseline + offset, length) != 0) {
                state->restoring = 0;
                return 0;
            }
        }
        memset(bits, 0, (ram->ngranules + 7u) / 8u);
        state->restoring = 0;
        return 1;
    }
    return 0;
}
