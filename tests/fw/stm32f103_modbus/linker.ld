/* STM32F103 high-density: 256 KiB flash, 48 KiB SRAM. State lives at the SRAM base. */
MEMORY
{
  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K
  RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 48K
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
