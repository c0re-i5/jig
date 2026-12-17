/* SPDX-License-Identifier: MIT */
//! STM32 and GD32 boot-from-flash alias.
//!
//! With BOOT0 low, those parts fetch the vector table from `0x00000000` and
//! the bus presents main flash (`0x08000000`) there. The window is the real
//! flash size, and it stops before the flash bank itself, SRAM at
//! `0x20000000`, and the peripheral region at `0x40000000`.

/// Main flash on STM32 and GD32.
pub const STM32_FLASH: u32 = 0x0800_0000;
/// SRAM region. The alias must not enter it.
pub const STM32_SRAM: u32 = 0x2000_0000;
/// Peripheral region. The alias must not enter it.
pub const STM32_PERIPH: u32 = 0x4000_0000;

/// Read-only executable alias of main flash at address 0.
///
/// `occupied` is `(base, size)` of regions already on the map. A region that
/// starts at 0 suppresses the alias. A region that starts inside the alias
/// shortens it. `None` when flash is not the `0x08000000` bank or no byte
/// is left.
pub fn boot_flash_alias(
    flash_base: u32,
    flash_size: u32,
    occupied: &[(u32, u32)],
) -> Option<(u32, u32)> {
    if flash_base != STM32_FLASH || flash_size == 0 {
        return None;
    }
    // The flash bank is the nearest of these three. Capping there also
    // keeps the alias out of SRAM and the peripheral region.
    let limit = STM32_FLASH.min(STM32_SRAM).min(STM32_PERIPH);
    let mut size = flash_size.min(limit);
    let base = 0u32;
    for &(other, other_size) in occupied {
        if other_size == 0 {
            continue;
        }
        let other_end = other as u64 + u64::from(other_size);
        let alias_end = u64::from(base) + u64::from(size);
        if u64::from(base) < other_end && u64::from(other) < alias_end {
            if other <= base {
                return None;
            }
            size = size.min(other - base);
        }
    }
    if size == 0 {
        None
    } else {
        Some((base, size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flash_at_the_stm32_bank_is_mirrored_at_zero() {
        let occupied = [(STM32_FLASH, 256 * 1024), (STM32_SRAM, 48 * 1024)];
        assert_eq!(
            boot_flash_alias(STM32_FLASH, 256 * 1024, &occupied),
            Some((0, 256 * 1024))
        );
    }

    #[test]
    fn the_alias_stops_before_flash_sram_and_peripherals() {
        let huge = 0x3000_0000;
        assert_eq!(
            boot_flash_alias(STM32_FLASH, huge, &[]),
            Some((0, STM32_FLASH))
        );
        let (base, size) = boot_flash_alias(STM32_FLASH, huge, &[]).unwrap();
        let end = base as u64 + size as u64;
        assert!(end <= u64::from(STM32_FLASH));
        assert!(end <= u64::from(STM32_SRAM));
        assert!(end <= u64::from(STM32_PERIPH));
    }

    #[test]
    fn other_flash_bases_and_a_taken_zero_page_have_no_alias() {
        assert_eq!(boot_flash_alias(0, 0x1000, &[]), None);
        assert_eq!(boot_flash_alias(STM32_FLASH, 0, &[]), None);
        assert_eq!(
            boot_flash_alias(STM32_FLASH, 64 * 1024, &[(0, 0x1000)]),
            None
        );
    }

    #[test]
    fn a_region_inside_the_window_shortens_it() {
        assert_eq!(
            boot_flash_alias(STM32_FLASH, 64 * 1024, &[(0x1000, 0x1000)]),
            Some((0, 0x1000))
        );
    }
}
