/* SRAM top is 128 KiB above 0x20000000. The mailbox lives at the base. */
MEMORY
{
  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1024K
  RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 128K
}

ENTRY(Reset_Handler)

SECTIONS
{
  .isr_vector : {
    KEEP(*(.isr_vector))
  } > FLASH
  .text : {
    *(.text*)
    *(.rodata*)
  } > FLASH
}
