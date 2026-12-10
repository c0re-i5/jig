/* Synthetic STM32F407 firmware that talks to external parts the way a
 * printer firmware does. One case per build, chosen with -DCASE_...
 *
 * Every wait is bounded, so a part that is not modeled yet costs a few
 * thousand instructions and shows up as a wrong answer, not a hang.
 * The answers land in a mailbox at the start of SRAM. This is not a vendor
 * image and it does not use any vendor library.
 */
typedef unsigned int uint32_t;
typedef unsigned char uint8_t;

#define REG32(addr) (*(volatile uint32_t *)(addr))

#define GPIOA_MODER REG32(0x40020000)
#define GPIOA_BSRR REG32(0x40020018)
#define SPI1_CR1 REG32(0x40013000)
#define SPI1_SR REG32(0x40013008)
#define SPI1_DR REG32(0x4001300C)
#define I2C1_CR1 REG32(0x40005400)
#define I2C1_DR REG32(0x40005410)
#define I2C1_SR1 REG32(0x40005414)
#define I2C1_SR2 REG32(0x40005418)
#define USART3_SR REG32(0x40004800)
#define USART3_DR REG32(0x40004804)
#define GPIOE_MODER REG32(0x40021000)
#define GPIOE_IDR REG32(0x40021010)
#define GPIOE_BSRR REG32(0x40021018)
#define DWT_CTRL REG32(0xE0001000)
#define DWT_CYCCNT REG32(0xE0001004)

#define SPIN 2000

/* mailbox words. Index 0 is the done marker, 1 counts timed-out waits. */
#define OUT ((volatile uint32_t *)0x20000000)
#define DONE 0x6A1F0001u

void Reset_Handler(void);
void main_case(void);

__attribute__((section(".isr_vector"), used))
const uint32_t vectors[2] = {0x20020000u, (uint32_t)Reset_Handler};

#define UNUSED __attribute__((unused))

static void timed_out(void) { OUT[1] += 1; }

#define CS_PIN 4
#define DC_PIN 3

UNUSED static void cs_low(void) { GPIOA_BSRR = 1u << (CS_PIN + 16); }
UNUSED static void cs_high(void) { GPIOA_BSRR = 1u << CS_PIN; }
UNUSED static void dc_command(void) { GPIOA_BSRR = 1u << (DC_PIN + 16); }
UNUSED static void dc_data(void) { GPIOA_BSRR = 1u << DC_PIN; }

UNUSED static uint8_t spi_xfer(uint8_t out) {
    uint32_t n;
    for (n = 0; n < SPIN && !(SPI1_SR & 2u); n++) {}
    if (n == SPIN) timed_out();
    SPI1_DR = out;
    for (n = 0; n < SPIN && !(SPI1_SR & 1u); n++) {}
    if (n == SPIN) timed_out();
    return (uint8_t)SPI1_DR;
}

UNUSED static void spi_start(void) {
    GPIOA_MODER |= (1u << (2 * CS_PIN)) | (1u << (2 * DC_PIN)); /* CS and DC are outputs */
    SPI1_CR1 = (1u << 2) | (1u << 6) | (1u << 8) | (1u << 9); /* MSTR, SPE, SSI, SSM */
    cs_high();
}

#if defined(CASE_SPI_NOR)
/* W25Qxx: JEDEC ID (0x9F), status (0x05), READ (0x03) at 0x000010. */
void main_case(void) {
    uint32_t i;
    spi_start();
    cs_low();
    spi_xfer(0x9F);
    OUT[2] = spi_xfer(0);
    OUT[3] = spi_xfer(0);
    OUT[4] = spi_xfer(0);
    cs_high();
    cs_low();
    spi_xfer(0x05);
    OUT[5] = spi_xfer(0);
    cs_high();
    cs_low();
    spi_xfer(0x03);
    spi_xfer(0x00);
    spi_xfer(0x00);
    spi_xfer(0x10);
    for (i = 0; i < 4; i++) OUT[6 + i] = spi_xfer(0);
    cs_high();
}
#elif defined(CASE_SD_SPI)
/* SD card in SPI mode: CMD0, CMD8, ACMD41, CMD17 of block 0. */
static uint8_t sd_cmd(uint8_t cmd, uint32_t arg, uint8_t crc) {
    uint32_t n;
    uint8_t r = 0xFF;
    spi_xfer(0xFF);
    spi_xfer(0x40 | cmd);
    spi_xfer(arg >> 24);
    spi_xfer(arg >> 16);
    spi_xfer(arg >> 8);
    spi_xfer(arg);
    spi_xfer(crc);
    for (n = 0; n < 16; n++) {
        r = spi_xfer(0xFF);
        if (r != 0xFF) break;
    }
    return r;
}

void main_case(void) {
    uint32_t i;
    uint32_t tries;
    uint8_t r;
    spi_start();
    cs_high();
    for (i = 0; i < 10; i++) spi_xfer(0xFF); /* 80 clocks with CS high */
    cs_low();
    OUT[2] = sd_cmd(0, 0, 0x95);
    OUT[3] = sd_cmd(8, 0x1AA, 0x87);
    for (i = 0; i < 4; i++) OUT[4 + i] = spi_xfer(0xFF);
    OUT[8] = 0xFF;
    for (tries = 0; tries < 100; tries++) {
        sd_cmd(55, 0, 0x65);
        r = sd_cmd(41, 0x40000000, 0x77);
        OUT[8] = r;
        if (r == 0) break;
    }
    OUT[9] = sd_cmd(17, 0, 0x55);
    OUT[10] = 0xFF;
    for (i = 0; i < 1000; i++) {
        r = spi_xfer(0xFF);
        if (r == 0xFE) {
            OUT[10] = r;
            break;
        }
    }
    for (i = 0; i < 512; i++) {
        r = spi_xfer(0xFF);
        if (i == 0) OUT[11] = r;
        if (i == 1) OUT[12] = r;
        if (i == 510) OUT[13] = r;
        if (i == 511) OUT[14] = r;
    }
    cs_high();
}
#elif defined(CASE_LCD)
/* ST7567-style 128x64 SPI panel: display on, page 0, column 0, four data bytes. */
void main_case(void) {
    spi_start();
    cs_low();
    dc_command();
    spi_xfer(0xAF); /* display on */
    spi_xfer(0xB0); /* page 0 */
    spi_xfer(0x10); /* column high nibble 0 */
    spi_xfer(0x00); /* column low nibble 0 */
    dc_data();
    spi_xfer(0xFF);
    spi_xfer(0x81);
    spi_xfer(0x42);
    spi_xfer(0x3C);
    cs_high();
}
#elif defined(CASE_EEPROM)
/* 24Cxx at 0x50 with a two-byte word address: write 4 bytes at 0x0123, read them back. */
static uint32_t i2c_wait(uint32_t mask) {
    uint32_t n;
    for (n = 0; n < SPIN; n++) {
        if (I2C1_SR1 & mask) return 1;
        if (I2C1_SR1 & (1u << 10)) return 0; /* AF: NACK */
    }
    timed_out();
    return 0;
}

static uint32_t i2c_addr(uint32_t addr8) {
    I2C1_CR1 |= 1u << 8; /* START */
    if (!i2c_wait(1u << 0)) return 0;
    I2C1_DR = addr8;
    if (!i2c_wait(1u << 1)) return 0;
    (void)I2C1_SR2;
    return 1;
}

static void i2c_put(uint32_t byte) {
    if (!i2c_wait(1u << 7)) return;
    I2C1_DR = byte;
}

void main_case(void) {
    uint32_t i;
    I2C1_CR1 = 1u;
    OUT[2] = i2c_addr(0xA0);
    i2c_put(0x01);
    i2c_put(0x23);
    for (i = 0; i < 4; i++) i2c_put(0xDE + i);
    i2c_wait(1u << 2); /* BTF */
    I2C1_CR1 |= 1u << 9; /* STOP */
    /* Select the address again, then read back with a repeated start. */
    OUT[3] = i2c_addr(0xA0);
    i2c_put(0x01);
    i2c_put(0x23);
    i2c_wait(1u << 2);
    OUT[4] = i2c_addr(0xA1);
    I2C1_CR1 |= 1u << 10; /* ACK */
    for (i = 0; i < 4; i++) {
        if (i == 3) {
            I2C1_CR1 &= ~(1u << 10);
            I2C1_CR1 |= 1u << 9;
        }
        if (!i2c_wait(1u << 6)) { /* RXNE */
            OUT[5 + i] = 0x100;
            continue;
        }
        OUT[5 + i] = I2C1_DR;
    }
}
#elif defined(CASE_TMC2209)
/* TMC2209 single-wire UART protocol on a two-wire USART: register read, write, read back. */
static uint8_t crc8(const uint8_t *data, uint32_t len) {
    uint8_t crc = 0;
    uint32_t i, j;
    for (i = 0; i < len; i++) {
        uint8_t byte = data[i];
        for (j = 0; j < 8; j++) {
            if ((crc >> 7) ^ (byte & 1u)) crc = (uint8_t)((crc << 1) ^ 0x07);
            else crc = (uint8_t)(crc << 1);
            byte >>= 1;
        }
    }
    return crc;
}

static void uart_put(uint8_t byte) {
    uint32_t n;
    for (n = 0; n < SPIN && !(USART3_SR & 0x80u); n++) {}
    if (n == SPIN) timed_out();
    USART3_DR = byte;
}

static uint32_t uart_get(void) {
    uint32_t n;
    for (n = 0; n < SPIN; n++) {
        if (USART3_SR & 0x20u) return USART3_DR & 0xFFu;
    }
    timed_out();
    return 0x100; /* nothing arrived */
}

static void read_register(uint8_t reg, volatile uint32_t *dst) {
    uint8_t req[4];
    uint32_t i;
    req[0] = 0x05;
    req[1] = 0x00;
    req[2] = reg;
    req[3] = crc8(req, 3);
    for (i = 0; i < 4; i++) uart_put(req[i]);
    for (i = 0; i < 8; i++) dst[i] = uart_get();
}

void main_case(void) {
    uint8_t wr[8];
    uint32_t i;
    USART3_DR = 0; /* touch the port */
    read_register(0x06, &OUT[2]); /* IOIN, VERSION in the top byte */
    wr[0] = 0x05;
    wr[1] = 0x00;
    wr[2] = 0x80 | 0x00; /* write GCONF */
    wr[3] = 0x00;
    wr[4] = 0x00;
    wr[5] = 0x01;
    wr[6] = 0xC1;
    wr[7] = crc8(wr, 7);
    for (i = 0; i < 8; i++) uart_put(wr[i]);
    read_register(0x00, &OUT[10]); /* GCONF reads back what was written */
}
#elif defined(CASE_TMC2209_SOFT)
/* TMC2209 single-wire UART, bit-banged on PE6 the way Arduino SoftwareSerial does it:
 * the pin is an output while sending and an input while listening, and every bit is
 * timed from the DWT cycle counter. BIT is cycles per bit. */
#define BIT 200u
#define TX_PIN 6u

static uint8_t crc8(const uint8_t *data, uint32_t len) {
    uint8_t crc = 0;
    uint32_t i, j;
    for (i = 0; i < len; i++) {
        uint8_t byte = data[i];
        for (j = 0; j < 8; j++) {
            if ((crc >> 7) ^ (byte & 1u)) crc = (uint8_t)((crc << 1) ^ 0x07);
            else crc = (uint8_t)(crc << 1);
            byte >>= 1;
        }
    }
    return crc;
}

static void wait_until(uint32_t t0, uint32_t dt) {
    uint32_t n;
    for (n = 0; n < 400000u && (DWT_CYCCNT - t0) < dt; n++) {}
}

static void line(uint32_t level) { GPIOE_BSRR = level ? (1u << TX_PIN) : (1u << (TX_PIN + 16)); }
static void pin_output(void) {
    line(1);
    GPIOE_MODER = (GPIOE_MODER & ~(3u << (2 * TX_PIN))) | (1u << (2 * TX_PIN));
}
static void pin_input(void) { GPIOE_MODER &= ~(3u << (2 * TX_PIN)); }

static void soft_put(uint8_t byte) {
    uint32_t t0 = DWT_CYCCNT, i;
    line(0);
    wait_until(t0, BIT);
    for (i = 0; i < 8; i++) {
        line((byte >> i) & 1u);
        wait_until(t0, (i + 2) * BIT);
    }
    line(1);
    wait_until(t0, 10 * BIT);
}

static uint32_t soft_get(void) {
    uint32_t n, i, t0, value = 0;
    for (n = 0; n < 400000u; n++) {
        if (!(GPIOE_IDR & (1u << TX_PIN))) break;
    }
    if (n == 400000u) {
        timed_out();
        return 0x100;
    }
    t0 = DWT_CYCCNT;
    for (i = 0; i < 8; i++) {
        wait_until(t0, BIT + BIT / 2 + i * BIT);
        value |= ((GPIOE_IDR >> TX_PIN) & 1u) << i;
    }
    wait_until(t0, 10 * BIT);
    return value;
}

static void soft_read_register(uint8_t reg, volatile uint32_t *dst) {
    uint8_t req[4];
    uint32_t i;
    req[0] = 0x05;
    req[1] = 0x00;
    req[2] = reg;
    req[3] = crc8(req, 3);
    pin_output();
    for (i = 0; i < 4; i++) soft_put(req[i]);
    pin_input();
    for (i = 0; i < 8; i++) dst[i] = soft_get();
    pin_output();
}

void main_case(void) {
    uint8_t wr[8];
    uint32_t i;
    DWT_CTRL = 1; /* CYCCNTENA */
    soft_read_register(0x06, &OUT[2]); /* IOIN */
    wr[0] = 0x05;
    wr[1] = 0x00;
    wr[2] = 0x80;
    wr[3] = 0x00;
    wr[4] = 0x00;
    wr[5] = 0x01;
    wr[6] = 0xC1;
    wr[7] = crc8(wr, 7);
    pin_output();
    for (i = 0; i < 8; i++) soft_put(wr[i]);
    soft_read_register(0x00, &OUT[10]); /* GCONF reads back what was written */
    soft_read_register(0x02, &OUT[18]); /* IFCNT counts the write */
}
#else
void main_case(void) {}
#endif

void Reset_Handler(void) {
    uint32_t i;
    for (i = 0; i < 32; i++) OUT[i] = 0;
    main_case();
    OUT[0] = DONE;
    asm volatile("bkpt #0");
    for (;;) {}
}
