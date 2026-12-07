/* Synthetic STM32F407 boot: clocks, bit-band, poll, SysTick, FPU-in-ISR.
 * Built by the tests. Not a vendor image.
 */
typedef unsigned int uint32_t;
typedef unsigned short uint16_t;

#define REG32(addr) (*(volatile uint32_t *)(addr))

struct mailbox {
    uint32_t magic;
    uint32_t flags;
    uint32_t idcode;
    uint32_t flash_kb;
    uint32_t uid0;
    uint32_t ticks;
    uint32_t s0_after;
    uint32_t stacked_s0;
    uint32_t exc_return;
    uint32_t poll_cr;
    uint32_t csr;
    uint32_t sws;
};

#define OUT ((volatile struct mailbox *)0x20000000)

void Reset_Handler(void);
void SysTick_Handler(void);

__attribute__((section(".isr_vector"), used))
const uint32_t vectors[16] = {
    0x20020000u,
    (uint32_t)Reset_Handler,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    (uint32_t)SysTick_Handler,
};

void SysTick_Handler(void) {
    uint32_t seen;
    uint32_t lr;
    /* First FP instruction. Lazy stacking must write the caller's s0 first. */
    asm volatile("vmov %0, s0" : "=r"(seen));
    lr = 0;
    asm volatile("mov %0, lr" : "=r"(lr));
    OUT->stacked_s0 = REG32(REG32(0xE000EF38) & ~7u);
    OUT->exc_return = lr;
    OUT->ticks += 1;
    asm volatile("vmov s0, %0" :: "r"(0x11111111) : "s0");
    (void)seen;
}

void Reset_Handler(void) {
    volatile uint32_t *rcc = (volatile uint32_t *)0x40023800;
    volatile uint32_t *pwr = (volatile uint32_t *)0x40007000;
    volatile uint32_t *flash = (volatile uint32_t *)0x40023C00;
    volatile uint32_t *dac = (volatile uint32_t *)0x40007400;

    OUT->magic = 0;
    OUT->flags = 0;
    OUT->ticks = 0;

    pwr[0] |= 3u << 14;
    while ((pwr[1] & (1u << 14)) == 0) {
    }
    OUT->flags |= 1u;

    flash[0] = 5u | (1u << 8) | (1u << 9) | (1u << 10);
    if ((flash[0] & 0xfu) != 5u) {
        OUT->magic = 0xE1u;
        asm volatile("bkpt #0");
    }
    OUT->flags |= 2u;

    rcc[0] |= 1u << 16;
    while ((rcc[0] & (1u << 17)) == 0) {
    }
    OUT->flags |= 4u;

    /* HSE 8 MHz, M=8, N=336, P=/2, Q=7 -> 168 MHz. */
    rcc[1] = 8u | (336u << 6) | (1u << 22) | (7u << 24);
    rcc[0] |= 1u << 24;
    while ((rcc[0] & (1u << 25)) == 0) {
    }
    OUT->flags |= 8u;

    rcc[2] = (rcc[2] & ~3u) | 2u;
    while (((rcc[2] >> 2) & 3u) != 2u) {
    }
    OUT->sws = rcc[2];
    OUT->flags |= 16u;

    /* RCC_CSR.LSION through the peripheral bit-band alias. */
    REG32(0x42470E80u) = 1u;
    while ((rcc[0x74u / 4u] & 2u) == 0) {
    }
    OUT->csr = rcc[0x74u / 4u];
    OUT->flags |= 32u;

    OUT->idcode = REG32(0xE0042000u);
    OUT->flash_kb = *(volatile uint16_t *)0x1FFF7A22u;
    OUT->uid0 = REG32(0x1FFF7A10u);
    OUT->flags |= 64u;

    while ((dac[0] & 1u) == 0) {
    }
    OUT->poll_cr = dac[0];
    OUT->flags |= 128u;

    REG32(0xE000ED88u) = 0x00F00000u;
    asm volatile("vmov s0, %0" :: "r"(0x3f800000) : "s0");

    REG32(0xE000E014u) = 200u;
    REG32(0xE000E018u) = 0u;
    REG32(0xE000E010u) = 7u;
    while (OUT->ticks == 0u) {
    }

    {
        uint32_t after = 0;
        asm volatile("vmov %0, s0" : "=r"(after));
        OUT->s0_after = after;
    }
    OUT->flags |= 256u;
    OUT->magic = 0xF407C0DEu;
    asm volatile("bkpt #0");
}
