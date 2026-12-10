/* Tiny Modbus RTU slave for the RS485 tests. Written for Jig; not a vendor image.
 *
 * STM32F103, USART3 on RS485 with the driver-enable on PA14 (DE and /RE tied).
 * Clock: HSE 8 MHz as SYSCLK. 500000 baud 8E1 (BRR 16), so an emulated exchange stays short.
 * Unit 1 answers FC 01 02 03 04 05 06 0F 10. Unit 0 (broadcast) is applied silently.
 * The state sits at the SRAM base so a test can read it back.
 */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#define REG(addr) (*(volatile u32 *)(addr))

#define RCC_CR      REG(0x40021000)
#define RCC_CFGR    REG(0x40021004)
#define RCC_APB2ENR REG(0x40021018)
#define RCC_APB1ENR REG(0x4002101C)
#define GPIOA_CRH   REG(0x40010804)
#define GPIOA_BSRR  REG(0x40010810)
#define USART3_SR   REG(0x40004800)
#define USART3_DR   REG(0x40004804)
#define USART3_BRR  REG(0x40004808)
#define USART3_CR1  REG(0x4000480C)
#define STK_CTRL    REG(0xE000E010)
#define STK_LOAD    REG(0xE000E014)
#define STK_VAL     REG(0xE000E018)

#define UNIT 1
#define NCOILS 64
#define NREGS 32

struct state {
    u32 magic;          /* 0x485 once the clock tree and USART are up */
    u32 sysclk_ok;      /* SWS read back as HSE */
    u32 frames_ok;      /* frames addressed to us with a good CRC */
    u32 crc_errors;
    u32 exceptions;
    u32 de_seen_high;   /* DE read back high just before the first byte went out */
    u8 coils[NCOILS];
    u8 inputs[NCOILS];
    u16 holding[NREGS];
    u16 input_regs[8];
    u8 rx[260];
    u8 tx[260];
};

#define S ((volatile struct state *)0x20000000)

void Reset_Handler(void);

__attribute__((section(".isr_vector"), used))
const u32 vectors[2] = {0x2000C000u, (u32)Reset_Handler};

static u16 crc16(const volatile u8 *p, u32 n)
{
    u16 crc = 0xFFFF;
    while (n--) {
        crc ^= *p++;
        for (int i = 0; i < 8; i++)
            crc = (crc & 1) ? (u16)((crc >> 1) ^ 0xA001) : (u16)(crc >> 1);
    }
    return crc;
}

static void clocks_up(void)
{
    RCC_CR |= 1u << 16;                         /* HSEON */
    while (!(RCC_CR & (1u << 17))) {}           /* HSERDY */
    RCC_CFGR = (RCC_CFGR & ~3u) | 1u;           /* SW = HSE */
    while (((RCC_CFGR >> 2) & 3u) != 1u) {}
    S->sysclk_ok = 1;
}

static void io_up(void)
{
    RCC_APB2ENR |= (1u << 2) | 1u;              /* IOPA, AFIO */
    RCC_APB1ENR |= 1u << 18;                    /* USART3 */
    GPIOA_CRH = (GPIOA_CRH & ~(0xFu << 24)) | (0x2u << 24); /* PA14: push-pull 2 MHz */
    GPIOA_BSRR = 1u << (14 + 16);               /* DE low: listen */
    USART3_BRR = 8000000u / 500000u;            /* 16 */
    USART3_CR1 = (1u << 13) | (1u << 12) | (1u << 10) | (1u << 3) | (1u << 2); /* UE M PCE TE RE */
}

static void tx_frame(const volatile u8 *p, u32 n)
{
    GPIOA_BSRR = 1u << 14;                      /* DE high */
    if (!S->de_seen_high && (REG(0x40010808) & (1u << 14)))
        S->de_seen_high = 1;
    for (u32 i = 0; i < n; i++) {
        while (!(USART3_SR & (1u << 7))) {}     /* TXE */
        USART3_DR = p[i];
    }
    while (!(USART3_SR & (1u << 6))) {}         /* TC: last bit is out */
    GPIOA_BSRR = 1u << (14 + 16);               /* DE low */
}

static u32 be16(const volatile u8 *p) { return ((u32)p[0] << 8) | p[1]; }

static u32 exception(u32 fn, u32 code)
{
    S->tx[0] = UNIT;
    S->tx[1] = (u8)(fn | 0x80);
    S->tx[2] = (u8)code;
    S->exceptions++;
    return 3;
}

/* Build the PDU reply into tx[]. Returns its length before the CRC, 0 for no reply. */
static u32 handle(u32 n)
{
    u32 fn = S->rx[1];
    u32 addr = be16(&S->rx[2]);
    u32 val = be16(&S->rx[4]);
    S->tx[0] = UNIT;
    S->tx[1] = (u8)fn;
    switch (fn) {
    case 1:
    case 2: {
        volatile u8 *bits = (fn == 1) ? S->coils : S->inputs;
        if (val < 1 || val > 2000) return exception(fn, 3);
        if (addr + val > NCOILS) return exception(fn, 2);
        u32 bytes = (val + 7) / 8;
        S->tx[2] = (u8)bytes;
        for (u32 i = 0; i < bytes; i++) S->tx[3 + i] = 0;
        for (u32 i = 0; i < val; i++)
            if (bits[addr + i]) S->tx[3 + i / 8] |= (u8)(1u << (i % 8));
        return 3 + bytes;
    }
    case 3:
    case 4: {
        volatile u16 *regs = (fn == 3) ? S->holding : S->input_regs;
        u32 limit = (fn == 3) ? NREGS : 8;
        if (val < 1 || val > 125) return exception(fn, 3);
        if (addr + val > limit) return exception(fn, 2);
        S->tx[2] = (u8)(2 * val);
        for (u32 i = 0; i < val; i++) {
            S->tx[3 + 2 * i] = (u8)(regs[addr + i] >> 8);
            S->tx[4 + 2 * i] = (u8)regs[addr + i];
        }
        return 3 + 2 * val;
    }
    case 5:
        if (val != 0x0000 && val != 0xFF00) return exception(fn, 3);
        if (addr >= NCOILS) return exception(fn, 2);
        S->coils[addr] = val ? 1 : 0;
        for (u32 i = 2; i < 6; i++) S->tx[i] = S->rx[i];
        return 6;
    case 6:
        if (addr >= NREGS) return exception(fn, 2);
        S->holding[addr] = (u16)val;
        for (u32 i = 2; i < 6; i++) S->tx[i] = S->rx[i];
        return 6;
    case 15: {
        u32 bytes = S->rx[6];
        if (val < 1 || val > 1968 || bytes != (val + 7) / 8 || n != 9 + bytes) return exception(fn, 3);
        if (addr + val > NCOILS) return exception(fn, 2);
        for (u32 i = 0; i < val; i++)
            S->coils[addr + i] = (S->rx[7 + i / 8] >> (i % 8)) & 1;
        for (u32 i = 2; i < 6; i++) S->tx[i] = S->rx[i];
        return 6;
    }
    case 16: {
        u32 bytes = S->rx[6];
        if (val < 1 || val > 123 || bytes != 2 * val || n != 9 + bytes) return exception(fn, 3);
        if (addr + val > NREGS) return exception(fn, 2);
        for (u32 i = 0; i < val; i++)
            S->holding[addr + i] = (u16)be16(&S->rx[7 + 2 * i]);
        for (u32 i = 2; i < 6; i++) S->tx[i] = S->rx[i];
        return 6;
    }
    default:
        return exception(fn, 1);
    }
}

void Reset_Handler(void)
{
    S->magic = 0;
    for (u32 i = 0; i < NCOILS; i++) { S->coils[i] = (i % 3) == 0; S->inputs[i] = (i % 2) == 0; }
    for (u32 i = 0; i < NREGS; i++) S->holding[i] = (u16)(0x1000 + i);
    for (u32 i = 0; i < 8; i++) S->input_regs[i] = (u16)(0x2000 + 3 * i);
    clocks_up();
    io_up();
    STK_LOAD = 0xFFFFFF;
    STK_CTRL = 5;                               /* free-running, CPU clock */
    S->magic = 0x485;

    u32 n = 0;
    u32 last = STK_VAL;
    for (;;) {
        if (USART3_SR & (1u << 5)) {            /* RXNE */
            u8 b = (u8)USART3_DR;
            if (n < sizeof(S->rx)) S->rx[n++] = b;
            last = STK_VAL;
            continue;
        }
        if (n == 0) continue;
        u32 idle = (last - STK_VAL) & 0xFFFFFF;
        if (idle < 800) continue;               /* 3.5 characters at 500000 baud, 8 MHz (616 cycles), with margin */
        if (n >= 4 && crc16(S->rx, n - 2) == (u16)(S->rx[n - 2] | (S->rx[n - 1] << 8))) {
            if (S->rx[0] == UNIT || S->rx[0] == 0) {
                S->frames_ok++;
                u32 len = handle(n);
                if (S->rx[0] == UNIT && len) {
                    u16 crc = crc16(S->tx, len);
                    S->tx[len] = (u8)crc;
                    S->tx[len + 1] = (u8)(crc >> 8);
                    tx_frame(S->tx, len + 2);
                }
            }
        } else {
            S->crc_errors++;
        }
        n = 0;
    }
}
