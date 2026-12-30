/* SPDX-License-Identifier: MIT */
//! Single host-backed memory store owned by the machine.
//!
//! All non-MMIO guest memory (RAM, Flash, Flash aliases, ROM/system memory) is
//! allocated once as page-aligned host buffers and mapped into Unicorn via
//! `uc_mem_map_ptr`. Flash and its boot alias share the exact same physical
//! pages (via POSIX `shm_open` + `MAP_SHARED`), so any flash write, erase, or
//! snapshot restore is instantaneously visible through both windows and across
//! every execution backend without copying.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::ptr;

use crate::config::{MachineConfig, Region, RoWritePolicy};
use crate::unicorn_ffi::{
    self, check, uc_ctl, uc_mem_map_ptr, uc_mem_protect, uc_mem_unmap, uc_mem_write,
};

pub const PAGE_SIZE: u32 = 4096;
const LAST_PAGE: u32 = !(PAGE_SIZE - 1);

/// One host-backed guest memory mapping owned by [`MachineMemory`].
#[derive(Clone, Copy, Debug)]
pub struct MappedBacking {
    pub base: u32,
    pub size: u32,
    pub ptr: *mut u8,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub is_flash: bool,
    pub is_alias: bool,
    pub save: bool,
}

// SAFETY: MachineMemory is owned by a single Campaign on one thread at a time;
// raw pointers point to mmap allocations owned exclusively by MachineMemory.
unsafe impl Send for MappedBacking {}

/// Single host-backed memory store owned by [`crate::campaign::Campaign`].
///
/// Must outlive the Unicorn handle (`uc_close` runs in `Campaign::drop` before
/// `MachineMemory::drop` unmaps the host buffers).
pub struct MachineMemory {
    backings: Vec<MappedBacking>,
    allocs: Vec<(*mut u8, usize)>,
    dynamic_pages: Vec<(u32, *mut u8)>,
    pub(crate) mmio: crate::mmio_memory::MmioMemory,
    flash_base: u32,
    flash_size: u32,
    flash_ptr: *mut u8,
    flash_alias_base: Option<u32>,
    flash_alias_size: u32,
    /// Boot-time pristine 4 KiB flash pages, captured lazily before first touch.
    pristine_flash_pages: BTreeMap<u32, Box<[u8; 4096]>>,
    /// 4 KiB page-aligned flash addresses currently dirty relative to boot state.
    dirty_flash_pages: BTreeSet<u32>,
    /// Descriptors of shared memory objects kept open for alias rebinding.
    shared_fds: Vec<libc::c_int>,
    flash_fd: libc::c_int,
    /// Runtime boot-address remap described by chip data, if any.
    remap: Option<BootRemap>,
    /// Selected remap choice value currently bound at the boot alias.
    boot_map: u32,
    /// Incremented whenever the boot alias is rebound.
    boot_map_generation: u64,
    /// Set when a block-boundary observer saw the control register change.
    boot_map_stop: bool,
    boot_map_code_flush: bool,
    alias_ptr: *mut u8,
    alias_perms: u32,
    /// Guest permissions currently applied to the boot alias.
    alias_live_perms: u32,
    /// Page-aligned `(base, size)` windows of non-alias RO regions configured
    /// with `RoWritePolicy::Discard`.
    ro_write_discard_regions: Vec<(u32, u32)>,
    /// Read-only write policy for `flash_alias` while backed by flash.
    flash_alias_ro_write: RoWritePolicy,
}

unsafe impl Send for MachineMemory {}

fn align_down_page(addr: u32) -> u32 {
    addr & !(PAGE_SIZE - 1)
}

fn align_up_page_u64(val: u64) -> u64 {
    (val + u64::from(PAGE_SIZE) - 1) & !(u64::from(PAGE_SIZE) - 1)
}

fn perm_uc(perms: &str) -> Result<u32, String> {
    let mut out = 0u32;
    for ch in perms.chars() {
        out |= match ch {
            'r' => unicorn_ffi::UC_PROT_READ,
            'w' => unicorn_ffi::UC_PROT_WRITE,
            'x' => unicorn_ffi::UC_PROT_EXEC,
            other => return Err(format!("unknown permission {other}")),
        };
    }
    Ok(out)
}

fn mmap_anon(len: usize) -> Result<*mut u8, String> {
    if len == 0 {
        return Err("cannot mmap zero bytes".to_string());
    }
    let ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ptr == libc::MAP_FAILED || ptr.is_null() {
        return Err(format!("mmap({len}) failed"));
    }
    Ok(ptr.cast::<u8>())
}

/// Create an anonymous shared memory object that can be mapped more than once.
///
/// POSIX `shm_open` + `shm_unlink` works on Linux and macOS. The name is
/// unlinked immediately, so the object lives only as long as its descriptor
/// and mappings. The descriptor is kept open so the boot alias can be rebound
/// to this object later.
fn shared_object(len: usize) -> Result<libc::c_int, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    if len == 0 {
        return Err("cannot create a zero-length shared object".to_string());
    }
    let mut fd = -1;
    for _ in 0..64 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // Keep the name short: macOS limits POSIX shared-memory names.
        let name = format!("/jg{:x}{:x}\0", std::process::id(), n);
        let rc = unsafe {
            libc::shm_open(
                name.as_ptr() as *const libc::c_char,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600 as libc::c_uint,
            )
        };
        if rc >= 0 {
            unsafe { libc::shm_unlink(name.as_ptr() as *const libc::c_char) };
            fd = rc;
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("shm_open failed for shared memory: {err}"));
        }
    }
    if fd < 0 {
        return Err("shm_open could not allocate a unique shared memory name".to_string());
    }
    if unsafe { libc::ftruncate(fd, len as libc::off_t) } != 0 {
        unsafe { libc::close(fd) };
        return Err(format!("ftruncate({len}) failed for shared memory"));
    }
    Ok(fd)
}

fn map_shared(fd: libc::c_int, len: usize, offset: usize) -> Result<*mut u8, String> {
    let ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            offset as libc::off_t,
        )
    };
    if ptr == libc::MAP_FAILED || ptr.is_null() {
        return Err(format!("mmap shared({len}) failed"));
    }
    Ok(ptr.cast::<u8>())
}

/// Allocate two distinct virtual mappings backed by the exact same physical
/// pages via a POSIX shared memory object + `MAP_SHARED`.
fn mmap_shared_pair(main_len: usize, alias_len: usize) -> Result<(libc::c_int, *mut u8, *mut u8), String> {
    if main_len == 0 || alias_len == 0 || alias_len > main_len {
        return Err(format!(
            "invalid shared pair lengths: main={main_len}, alias={alias_len}"
        ));
    }
    let fd = shared_object(main_len)?;
    let trunc_rc = unsafe { libc::ftruncate(fd, main_len as libc::off_t) };
    if trunc_rc != 0 {
        unsafe { libc::close(fd) };
        return Err(format!("ftruncate({main_len}) failed for shared flash"));
    }
    let main_ptr = match map_shared(fd, main_len, 0) {
        Ok(p) => p,
        Err(e) => {
            unsafe { libc::close(fd) };
            return Err(e);
        }
    };
    let alias_ptr = match map_shared(fd, alias_len, 0) {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::munmap(main_ptr.cast::<c_void>(), main_len);
                libc::close(fd);
            }
            return Err(e);
        }
    };
    Ok((fd, main_ptr, alias_ptr))
}

/// One selectable source for the boot address window, from chip description data.
#[derive(Clone, Debug)]
struct RemapSource {
    value: u32,
    fd: libc::c_int,
    size: u32,
    readable: bool,
    writable: bool,
    executable: bool,
}

/// Runtime remap of the boot alias, described by chip data on `flash_alias`.
#[derive(Clone, Debug)]
struct BootRemap {
    control: u32,
    offset: u32,
    mask: u32,
    shift: u32,
    reset_value: u32,
    sources: Vec<RemapSource>,
    device_index: Option<u32>,
}

struct BootRemapDesc {
    control: u32,
    offset: u32,
    mask: u32,
    shift: u32,
    reset_value: u32,
    choices: Vec<(u32, String)>,
}

fn yaml_u32(v: &serde_yaml::Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok();
    }
    if let Some(n) = v.as_i64() {
        return u32::try_from(n).ok();
    }
    let s = v.as_str()?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Parse `config.boot_remap` from the boot alias region.
///
/// ```yaml
/// boot_remap:
///   control: 0x40013800
///   offset: 0
///   mask: 3
///   shift: 0
///   choices:
///     - { value: 0, region: flash }
/// ```
fn parse_boot_remap(config: &BTreeMap<String, serde_yaml::Value>) -> Option<BootRemapDesc> {
    let map = config.get("boot_remap")?.as_mapping()?;
    let get = |k: &str| map.get(serde_yaml::Value::String(k.to_string()));
    let control = yaml_u32(get("control")?)?;
    let offset = get("offset").and_then(yaml_u32).unwrap_or(0);
    let mask = get("mask").and_then(yaml_u32).unwrap_or(3);
    let shift = get("shift").and_then(yaml_u32).unwrap_or(0);
    let reset_value = get("reset").and_then(yaml_u32).unwrap_or(0);
    let mut choices = Vec::new();
    if let Some(seq) = get("choices").and_then(|v| v.as_sequence()) {
        for item in seq {
            let Some(m) = item.as_mapping() else { continue };
            let value = m
                .get(serde_yaml::Value::String("value".into()))
                .and_then(yaml_u32);
            let region = m
                .get(serde_yaml::Value::String("region".into()))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let (Some(value), Some(region)) = (value, region) {
                choices.push((value, region));
            }
        }
    }
    if choices.is_empty() || mask == 0 {
        return None;
    }
    Some(BootRemapDesc {
        control,
        offset,
        mask,
        shift,
        reset_value,
        choices,
    })
}

struct BackingSpec {
    base: u32,
    size: u32,
    perms: u32,
    save: bool,
}

impl MachineMemory {
    /// Allocate the machine's single host memory backing, populate flash +
    /// firmware + seeds, and map every region into Unicorn.
    pub(crate) fn build_and_map(
        uc: *mut c_void,
        config: &MachineConfig,
        load_base: u32,
        image: &[u8],
    ) -> Result<Self, String> {
        let mut mem = Self {
            backings: Vec::new(),
            allocs: Vec::new(),
            dynamic_pages: Vec::new(),
            mmio: Default::default(),
            flash_base: 0,
            flash_size: 0,
            flash_ptr: ptr::null_mut(),
            flash_alias_base: None,
            flash_alias_size: 0,
            pristine_flash_pages: BTreeMap::new(),
            dirty_flash_pages: BTreeSet::new(),
            shared_fds: Vec::new(),
            flash_fd: -1,
            remap: None,
            boot_map: 0,
            boot_map_generation: 0,
            boot_map_stop: false,
            boot_map_code_flush: false,
            alias_ptr: ptr::null_mut(),
            alias_perms: 0,
            alias_live_perms: 0,
            ro_write_discard_regions: Vec::new(),
            flash_alias_ro_write: RoWritePolicy::Fault,
        };

        let mut claimed_pages: BTreeSet<u32> = BTreeSet::new();

        // Record config-driven RO-write discard windows for all non-peripheral,
        // non-writable regions so every backend applies the exact same policy.
        for region in &config.memory {
            if region.peripheral.is_some()
                || region.perms.contains('w')
                || region.ro_write != RoWritePolicy::Discard
                || region.size == 0
            {
                continue;
            }
            if region.name == "flash_alias" {
                mem.flash_alias_ro_write = RoWritePolicy::Discard;
            } else {
                let base = align_down_page(region.base);
                let end = align_up_page_u64(u64::from(region.base) + u64::from(region.size));
                let size = (end - u64::from(base)) as u32;
                if size > 0 {
                    mem.ro_write_discard_regions.push((base, size));
                }
            }
        }

        // 1. Allocate and map Flash (and shared Flash alias if configured).
        let flash_region = config
            .memory
            .iter()
            .find(|r| r.name == "flash")
            .ok_or("chip map has no flash")?;
        let flash_base = align_down_page(flash_region.base);
        let flash_end_u64 = align_up_page_u64(
            u64::from(flash_region.base) + u64::from(flash_region.size),
        );
        let flash_size = (flash_end_u64 - u64::from(flash_base)) as u32;
        let flash_perms = perm_uc(&flash_region.perms)?;

        let img_start = u64::from(load_base);
        let img_end = img_start + image.len() as u64;
        if img_start < u64::from(flash_region.base)
            || img_end > u64::from(flash_region.base) + u64::from(flash_region.size)
        {
            return Err(format!(
                "firmware ({img_start:#010x}..{img_end:#010x}, {} bytes) does not fit in flash ({:#010x}..{:#010x})",
                image.len(),
                flash_region.base,
                u64::from(flash_region.base) + u64::from(flash_region.size),
            ));
        }

        let alias_region = config
            .memory
            .iter()
            .find(|r| r.name == "flash_alias" && r.size > 0);

        let (flash_ptr, alias_info) = if let Some(alias) = alias_region {
            let alias_base = align_down_page(alias.base);
            let alias_end_u64 = align_up_page_u64(
                u64::from(alias.base) + u64::from(alias.size.min(flash_size)),
            );
            let alias_size = ((alias_end_u64 - u64::from(alias_base)) as u32).min(flash_size);
            let alias_perms = perm_uc(&alias.perms)?;
            let (fd, fp, ap) = mmap_shared_pair(flash_size as usize, alias_size as usize)?;
            mem.shared_fds.push(fd);
            mem.flash_fd = fd;
            mem.allocs.push((fp, flash_size as usize));
            mem.allocs.push((ap, alias_size as usize));
            (fp, Some((alias_base, alias_size, alias_perms, ap)))
        } else {
            let fp = mmap_anon(flash_size as usize)?;
            mem.allocs.push((fp, flash_size as usize));
            (fp, None)
        };

        // Initialize erased NOR flash to 0xFF and copy firmware image directly
        // into the shared flash backing (automatically populates flash_alias).
        let flash_slice = unsafe { std::slice::from_raw_parts_mut(flash_ptr, flash_size as usize) };
        if flash_region.base == 0x0800_0000 {
            flash_slice.fill(0xFF);
        }
        let img_off = (load_base - flash_base) as usize;
        flash_slice[img_off..img_off + image.len()].copy_from_slice(image);

        check(
            unsafe {
                uc_mem_map_ptr(
                    uc,
                    u64::from(flash_base),
                    flash_size as usize,
                    flash_perms,
                    flash_ptr.cast::<c_void>(),
                )
            },
            &format!("uc_mem_map_ptr flash {flash_base:#x}"),
        )?;
        mem.flash_base = flash_base;
        mem.flash_size = flash_size;
        mem.flash_ptr = flash_ptr;
        mem.backings.push(MappedBacking {
            base: flash_base,
            size: flash_size,
            ptr: flash_ptr,
            readable: (flash_perms & unicorn_ffi::UC_PROT_READ) != 0,
            writable: (flash_perms & unicorn_ffi::UC_PROT_WRITE) != 0,
            executable: (flash_perms & unicorn_ffi::UC_PROT_EXEC) != 0,
            is_flash: true,
            is_alias: false,
            save: flash_region.save,
        });
        claim_pages(&mut claimed_pages, flash_base, flash_size);

        if let Some((alias_base, alias_size, alias_perms, alias_ptr)) = alias_info {
            check(
                unsafe {
                    uc_mem_map_ptr(
                        uc,
                        u64::from(alias_base),
                        alias_size as usize,
                        alias_perms,
                        alias_ptr.cast::<c_void>(),
                    )
                },
                &format!("uc_mem_map_ptr flash_alias {alias_base:#x}"),
            )?;
            mem.flash_alias_base = Some(alias_base);
            mem.flash_alias_size = alias_size;
            mem.alias_ptr = alias_ptr;
            mem.alias_perms = alias_perms;
            mem.alias_live_perms = alias_perms;
            mem.backings.push(MappedBacking {
                base: alias_base,
                size: alias_size,
                ptr: alias_ptr,
                readable: (alias_perms & unicorn_ffi::UC_PROT_READ) != 0,
                writable: (alias_perms & unicorn_ffi::UC_PROT_WRITE) != 0,
                executable: (alias_perms & unicorn_ffi::UC_PROT_EXEC) != 0,
                is_flash: false,
                is_alias: true,
                save: false,
            });
            claim_pages(&mut claimed_pages, alias_base, alias_size);
        }

        // 2. Collect and map all other non-MMIO regions (RAM, CCM, ROM, system memory).
        let other_non_mmio: Vec<&Region> = config
            .memory
            .iter()
            .filter(|r| {
                r.peripheral.is_none()
                    && r.name != "flash"
                    && r.name != "flash_alias"
                    && r.size > 0
            })
            .collect();

        let remap_desc = alias_region.and_then(|alias| parse_boot_remap(&alias.config));
        let mut shared_base_fds: Vec<(u32, libc::c_int)> = Vec::new();
        let remap_sources: Vec<String> = remap_desc
            .as_ref()
            .map(|d| d.choices.iter().map(|(_, name)| name.clone()).collect())
            .unwrap_or_default();
        let shared_bases: Vec<u32> = other_non_mmio
            .iter()
            .filter(|r| remap_sources.iter().any(|n| n == &r.name))
            .map(|r| align_down_page(r.base))
            .collect();

        let specs = build_non_mmio_specs(&other_non_mmio, &claimed_pages)?;
        for spec in specs {
            let ptr = if shared_bases.contains(&spec.base) {
                let fd = shared_object(spec.size as usize)?;
                let p = match map_shared(fd, spec.size as usize, 0) {
                    Ok(p) => p,
                    Err(e) => {
                        unsafe { libc::close(fd) };
                        return Err(e);
                    }
                };
                mem.shared_fds.push(fd);
                shared_base_fds.push((spec.base, fd));
                p
            } else {
                mmap_anon(spec.size as usize)?
            };
            mem.allocs.push((ptr, spec.size as usize));
            check(
                unsafe {
                    uc_mem_map_ptr(
                        uc,
                        u64::from(spec.base),
                        spec.size as usize,
                        spec.perms,
                        ptr.cast::<c_void>(),
                    )
                },
                &format!("uc_mem_map_ptr {:#x}", spec.base),
            )?;
            mem.backings.push(MappedBacking {
                base: spec.base,
                size: spec.size,
                ptr,
                readable: (spec.perms & unicorn_ffi::UC_PROT_READ) != 0,
                writable: (spec.perms & unicorn_ffi::UC_PROT_WRITE) != 0,
                executable: (spec.perms & unicorn_ffi::UC_PROT_EXEC) != 0,
                is_flash: false,
                is_alias: false,
                save: spec.save,
            });
            claim_pages(&mut claimed_pages, spec.base, spec.size);
        }

        // Apply selective RAM-code execute permissions to host-backed RAM pages.
        for &exec_page in &config.ram_exec_pages {
            let pg = align_down_page(exec_page);
            if let Some(b) = mem
                .backings
                .iter()
                .find(|b| pg >= b.base && u64::from(pg) < u64::from(b.base) + u64::from(b.size))
            {
                let mut perms = unicorn_ffi::UC_PROT_EXEC;
                if b.readable {
                    perms |= unicorn_ffi::UC_PROT_READ;
                }
                if b.writable {
                    perms |= unicorn_ffi::UC_PROT_WRITE;
                }
                check(
                    unsafe { uc_mem_protect(uc, u64::from(pg), PAGE_SIZE as usize, perms) },
                    &format!("uc_mem_protect ram_exec {pg:#x}"),
                )?;
            }
        }

        // 3. Map MMIO / peripheral / bit-band regions to machine-owned memory.
        //    Engine's MMIO hooks still intercept accesses to these regions.
        let mut mmio_pages: BTreeMap<u32, u32> = BTreeMap::new();
        for region in config
            .memory
            .iter()
            .filter(|r| r.peripheral.is_some() && r.size > 0)
        {
            let perms = perm_uc(&region.perms)?;
            let start = align_down_page(region.base);
            let last = align_down_page((u64::from(region.base) + u64::from(region.size) - 1) as u32);
            let mut page = start;
            loop {
                if !claimed_pages.contains(&page) {
                    mmio_pages
                        .entry(page)
                        .and_modify(|old| *old |= perms)
                        .or_insert(perms);
                }
                if page == last {
                    break;
                }
                page = page.wrapping_add(PAGE_SIZE);
            }
        }
        let mut mmio_spans: Vec<(u32, u32, u32)> = Vec::new();
        for (page, perms) in mmio_pages {
            if let Some(last) = mmio_spans.last_mut() {
                if u64::from(last.0) + u64::from(last.1) == u64::from(page) && last.2 == perms {
                    last.1 += PAGE_SIZE;
                    continue;
                }
            }
            mmio_spans.push((page, PAGE_SIZE, perms));
        }
        for (base, size, perms) in mmio_spans {
            let ptr = mmap_anon(size as usize)?;
            mem.allocs.push((ptr, size as usize));
            check(
                unsafe {
                    uc_mem_map_ptr(uc, u64::from(base), size as usize, perms, ptr.cast::<c_void>())
                },
                &format!("uc_mem_map_ptr mmio {base:#x}"),
            )?;
            mem.mmio.add(base, size, ptr);
        }

        // 3b. Apply generic ram_inits (firmware-image slices copied into RAM before boot).
        for ri in &config.ram_inits {
            if ri.len == 0 {
                continue;
            }
            let Some(off) = ri.src.checked_sub(load_base) else {
                return Err(format!(
                    "ram_init src {:#010x} is below load_base {:#010x}",
                    ri.src, load_base
                ));
            };
            let start = off as usize;
            let end = start.saturating_add(ri.len as usize);
            if end > image.len() {
                return Err(format!(
                    "ram_init src {:#010x}+{:#x} exceeds firmware length ({:#x})",
                    ri.src, ri.len, image.len()
                ));
            }
            if let Some(dst) = mem.slice_mut_for(ri.dst, ri.len as usize) {
                dst.copy_from_slice(&image[start..end]);
            } else {
                check(
                    unsafe {
                        uc_mem_write(
                            uc,
                            u64::from(ri.dst),
                            image[start..end].as_ptr() as *const c_void,
                            ri.len as usize,
                        )
                    },
                    &format!("uc_mem_write ram_init {:#x}", ri.dst),
                )?;
            }
        }

        // 4. Apply static seeds (UID, OTP erased 0xFF, flash size, boot ROM, etc.)
        //    directly into host backings (with Unicorn fallback for MMIO pages).
        for (addr, blob) in &config.seeds {
            if blob.is_empty() {
                continue;
            }
            if let Some(dst) = mem.slice_mut_for(*addr, blob.len()) {
                dst.copy_from_slice(blob);
            } else {
                check(
                    unsafe {
                        uc_mem_write(
                            uc,
                            u64::from(*addr),
                            blob.as_ptr().cast::<c_void>(),
                            blob.len(),
                        )
                    },
                    &format!("uc_mem_write seed {addr:#x}"),
                )?;
            }
        }

        if let (Some(desc), Some(_)) = (remap_desc, mem.flash_alias_base) {
            let mut sources = Vec::new();
            for (value, name) in &desc.choices {
                if name == "flash" {
                    sources.push(RemapSource {
                        value: *value,
                        fd: mem.flash_fd,
                        size: mem.flash_size,
                        readable: true,
                        writable: false,
                        executable: true,
                    });
                    continue;
                }
                let Some(region) = config.memory.iter().find(|r| &r.name == name) else {
                    continue;
                };
                let base = align_down_page(region.base);
                let Some(backing) = mem.backings.iter().find(|b| b.base == base) else {
                    continue;
                };
                let Some(&(_, fd)) = shared_base_fds.iter().find(|(b, _)| *b == base) else {
                    continue;
                };
                let perms = perm_uc(&region.perms)?;
                sources.push(RemapSource {
                    value: *value,
                    fd,
                    size: backing.size,
                    readable: (perms & unicorn_ffi::UC_PROT_READ) != 0,
                    writable: (perms & unicorn_ffi::UC_PROT_WRITE) != 0,
                    executable: (perms & unicorn_ffi::UC_PROT_EXEC) != 0,
                });
            }
            if !sources.is_empty() && mem.flash_fd >= 0 {
                mem.remap = Some(BootRemap {
                    control: desc.control,
                    offset: desc.offset,
                    mask: desc.mask,
                    shift: desc.shift,
                    reset_value: desc.reset_value,
                    sources,
                    device_index: None,
                });
                mem.boot_map = desc.reset_value;
            }
        }
        Ok(mem)
    }

    /// All host-backed guest memory regions (RAM, Flash, Flash alias, ROM).
    #[inline]
    pub fn backings(&self) -> &[MappedBacking] {
        &self.backings
    }

    #[inline]
    pub fn flash_base(&self) -> u32 {
        self.flash_base
    }

    #[inline]
    pub fn flash_size(&self) -> u32 {
        self.flash_size
    }

    #[inline]
    pub fn flash_alias_size(&self) -> u32 {
        self.flash_alias_size
    }

    /// Return a read-only host slice covering `[addr, addr + len)` if backed.
    pub fn slice_for(&self, addr: u32, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        let end = u64::from(addr).checked_add(len as u64)?;
        for b in &self.backings {
            let b_start = u64::from(b.base);
            let b_end = b_start + u64::from(b.size);
            if u64::from(addr) >= b_start && end <= b_end {
                let off = (u64::from(addr) - b_start) as usize;
                return Some(unsafe { std::slice::from_raw_parts(b.ptr.add(off), len) });
            }
        }
        for &(pg, ptr) in &self.dynamic_pages {
            let b_start = u64::from(pg);
            let b_end = b_start + u64::from(PAGE_SIZE);
            if u64::from(addr) >= b_start && end <= b_end {
                let off = (u64::from(addr) - b_start) as usize;
                return Some(unsafe { std::slice::from_raw_parts(ptr.add(off), len) });
            }
        }
        None
    }

    /// Return a mutable host slice covering `[addr, addr + len)` if backed.
    pub fn slice_mut_for(&mut self, addr: u32, len: usize) -> Option<&mut [u8]> {
        if len == 0 {
            return Some(&mut []);
        }
        let end = u64::from(addr).checked_add(len as u64)?;
        for b in &self.backings {
            let b_start = u64::from(b.base);
            let b_end = b_start + u64::from(b.size);
            if u64::from(addr) >= b_start && end <= b_end {
                let off = (u64::from(addr) - b_start) as usize;
                return Some(unsafe { std::slice::from_raw_parts_mut(b.ptr.add(off), len) });
            }
        }
        for &(pg, ptr) in &self.dynamic_pages {
            let b_start = u64::from(pg);
            let b_end = b_start + u64::from(PAGE_SIZE);
            if u64::from(addr) >= b_start && end <= b_end {
                let off = (u64::from(addr) - b_start) as usize;
                return Some(unsafe { std::slice::from_raw_parts_mut(ptr.add(off), len) });
            }
        }
        None
    }

    /// Return the host pointer for `addr` inside a host-backed region.
    pub fn host_ptr_for(&self, addr: u32) -> Option<*mut u8> {
        let a = u64::from(addr);
        for b in &self.backings {
            let b_start = u64::from(b.base);
            let b_end = b_start + u64::from(b.size);
            if a >= b_start && a < b_end {
                return Some(unsafe { b.ptr.add((a - b_start) as usize) });
            }
        }
        for &(pg, ptr) in &self.dynamic_pages {
            let b_start = u64::from(pg);
            let b_end = b_start + u64::from(PAGE_SIZE);
            if a >= b_start && a < b_end {
                return Some(unsafe { ptr.add((a - b_start) as usize) });
            }
        }
        None
    }

    /// Record that a 4 KiB flash page is about to be modified (opened writable
    /// or erased), lazily preserving its pristine boot-time bytes for snapshot
    /// restoration.
    pub fn record_flash_page_touch(&mut self, page: u32) -> bool {
        let pg = align_down_page(page);
        let f_start = u64::from(self.flash_base);
        let f_end = f_start + u64::from(self.flash_size);
        if self.flash_ptr.is_null()
            || u64::from(pg) < f_start
            || u64::from(pg) + u64::from(PAGE_SIZE) > f_end
        {
            return false;
        }
        let off = (u64::from(pg) - f_start) as usize;
        self.pristine_flash_pages.entry(pg).or_insert_with(|| {
            let mut copy = Box::new([0u8; 4096]);
            unsafe {
                ptr::copy_nonoverlapping(self.flash_ptr.add(off), copy.as_mut_ptr(), 4096);
            }
            copy
        });
        self.dirty_flash_pages.insert(pg);
        true
    }

    /// Erase `[base, base + size)` in flash to `0xFF` directly in the shared
    /// flash backing (instantaneously updating `flash_alias` too) and flush
    /// Unicorn's TB/TLB caches.
    pub(crate) fn erase_flash_range(&mut self, uc: *mut c_void, base: u32, size: u32) -> bool {
        if self.flash_ptr.is_null() || size == 0 {
            return false;
        }
        let f_start = u64::from(self.flash_base);
        let f_end = f_start + u64::from(self.flash_size);
        let start = u64::from(base).max(f_start);
        let end = (u64::from(base) + u64::from(size)).min(f_end);
        if start >= end {
            return false;
        }
        let mut pg = align_down_page(start as u32);
        while u64::from(pg) < end {
            self.record_flash_page_touch(pg);
            let next = pg.wrapping_add(PAGE_SIZE);
            if next <= pg {
                break;
            }
            pg = next;
        }
        let off = (start - f_start) as usize;
        let len = (end - start) as usize;
        unsafe {
            ptr::write_bytes(self.flash_ptr.add(off), 0xFF, len);
        }
        if !uc.is_null() {
            unsafe {
                uc_ctl(uc, unicorn_ffi::ctl_flush_tb());
                uc_ctl(uc, unicorn_ffi::ctl_flush_tlb());
            }
        }
        true
    }

    /// Capture the current 4 KiB bytes of every dirty flash page.
    pub fn capture_flash_pages(&self) -> Vec<(u32, Vec<u8>)> {
        if self.flash_ptr.is_null() || self.dirty_flash_pages.is_empty() {
            return Vec::new();
        }
        let f_start = u64::from(self.flash_base);
        let mut out = Vec::with_capacity(self.dirty_flash_pages.len());
        for &pg in &self.dirty_flash_pages {
            let off = (u64::from(pg) - f_start) as usize;
            let bytes = unsafe { std::slice::from_raw_parts(self.flash_ptr.add(off), 4096) };
            out.push((pg, bytes.to_vec()));
        }
        out
    }

    /// Restore flash state to match `snap_pages`, reverting any page dirtied
    /// since the snapshot back to its pristine boot bytes.
    ///
    /// Pages whose contents already match are left untouched, so a restore on
    /// the fuzzing hot path copies only flash that actually changed. Returns
    /// `true` if any flash page was modified.
    pub fn restore_flash_pages(&mut self, uc: *mut c_void, snap_pages: &[(u32, Vec<u8>)]) -> bool {
        let mut ignored = Vec::new();
        self.restore_flash_pages_tracking(uc, snap_pages, &mut ignored)
    }

    /// Restore flash pages and append every actually-modified 4 KiB flash page
    /// address to `changed_pages` so callers can invalidate only those pages.
    pub(crate) fn restore_flash_pages_tracking(
        &mut self,
        uc: *mut c_void,
        snap_pages: &[(u32, Vec<u8>)],
        changed_pages: &mut Vec<u32>,
    ) -> bool {
        if self.flash_ptr.is_null()
            || (self.dirty_flash_pages.is_empty() && snap_pages.is_empty())
        {
            return false;
        }
        let f_start = u64::from(self.flash_base);
        let f_end = f_start + u64::from(self.flash_size);
        let mut changed = false;

        // 1. Revert pages dirtied after the snapshot back to pristine boot state.
        let to_revert: Vec<u32> = self
            .dirty_flash_pages
            .iter()
            .copied()
            .filter(|pg| snap_pages.binary_search_by_key(pg, |(p, _)| *p).is_err()
                && !snap_pages.iter().any(|(p, _)| align_down_page(*p) == *pg))
            .collect();
        for pg in to_revert {
            if let Some(orig) = self.pristine_flash_pages.get(&pg) {
                let off = (u64::from(pg) - f_start) as usize;
                let cur = unsafe { std::slice::from_raw_parts(self.flash_ptr.add(off), 4096) };
                if cur != &orig[..] {
                    unsafe {
                        ptr::copy_nonoverlapping(orig.as_ptr(), self.flash_ptr.add(off), 4096);
                    }
                    changed_pages.push(pg);
                    changed = true;
                }
            }
            self.dirty_flash_pages.remove(&pg);
        }

        // 2. Restore pages captured in the snapshot.
        for (pg, bytes) in snap_pages {
            let pg = align_down_page(*pg);
            if u64::from(pg) < f_start
                || u64::from(pg) + u64::from(PAGE_SIZE) > f_end
                || bytes.len() != 4096
            {
                continue;
            }
            let off = (u64::from(pg) - f_start) as usize;
            let cur = unsafe { std::slice::from_raw_parts(self.flash_ptr.add(off), 4096) };
            if cur != bytes.as_slice() {
                self.record_flash_page_touch(pg);
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), self.flash_ptr.add(off), 4096);
                }
                changed_pages.push(pg);
                changed = true;
            } else if !self.dirty_flash_pages.contains(&pg) {
                self.dirty_flash_pages.insert(pg);
            }
        }

        if changed && !uc.is_null() {
            unsafe {
                uc_ctl(uc, unicorn_ffi::ctl_flush_tb());
                uc_ctl(uc, unicorn_ffi::ctl_flush_tlb());
            }
        }
        changed
    }

    /// Dynamically map one 4 KiB RW data page under `unmapped.action == "log"`
    /// using shared host backing so Unicorn and JIT see the same bytes.
    pub(crate) fn map_dynamic_page(
        &mut self,
        uc: *mut c_void,
        addr: u32,
        read_default: u32,
    ) -> Option<*mut u8> {
        let pg = align_down_page(addr);
        // Unicorn marks unused TLB entries with -1 and clears the invalid bit
        // after filling one. That value matches the last page of the 32-bit
        // address space, so mapping this page inside an unmapped-access hook
        // reuses a stale TLB entry and can crash the host. The page is in the
        // reserved vendor region and is only reached through invalid pointers
        // such as -1, so every backend treats an access there as a fault.
        if pg == LAST_PAGE {
            return None;
        }
        if let Some(&(_, ptr)) = self.dynamic_pages.iter().find(|&&(p, _)| p == pg) {
            return Some(ptr);
        }
        let ptr = mmap_anon(PAGE_SIZE as usize).ok()?;
        if read_default != 0 {
            let word = read_default.to_le_bytes();
            let slice = unsafe { std::slice::from_raw_parts_mut(ptr, PAGE_SIZE as usize) };
            for chunk in slice.chunks_mut(4) {
                chunk.copy_from_slice(&word);
            }
        }
        if !uc.is_null() {
            let rc = unsafe {
                uc_mem_map_ptr(
                    uc,
                    u64::from(pg),
                    PAGE_SIZE as usize,
                    unicorn_ffi::UC_PROT_READ | unicorn_ffi::UC_PROT_WRITE,
                    ptr.cast::<c_void>(),
                )
            };
            if rc != unicorn_ffi::UC_ERR_OK {
                unsafe { libc::munmap(ptr.cast::<c_void>(), PAGE_SIZE as usize) };
                return None;
            }
        }
        self.dynamic_pages.push((pg, ptr));
        Some(ptr)
    }

    /// Currently mapped dynamic 4 KiB RW data pages as `(guest_page, host_ptr)` pairs.
    pub fn dynamic_pages(&self) -> &[(u32, *mut u8)] {
        &self.dynamic_pages
    }

    /// Snapshot every dynamically mapped writable page so restores cannot lose
    /// stack or heap state placed outside statically declared RAM banks.
    pub fn capture_dynamic_pages(&self) -> Vec<(u32, Vec<u8>)> {
        self.dynamic_pages
            .iter()
            .map(|&(pg, ptr)| {
                let bytes = unsafe { std::slice::from_raw_parts(ptr, PAGE_SIZE as usize) }.to_vec();
                (pg, bytes)
            })
            .collect()
    }

    /// Restore dynamically mapped writable pages to match `snap_pages`.
    /// Returns `(added_pages, removed_pages)` so execution backends can sync
    /// their page tables.
    pub(crate) fn restore_dynamic_pages(
        &mut self,
        uc: *mut c_void,
        snap_pages: &[(u32, Vec<u8>)],
    ) -> (Vec<(u32, *mut u8)>, Vec<u32>) {
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.dynamic_pages.len());
        for (pg, ptr) in self.dynamic_pages.drain(..) {
            if snap_pages.iter().any(|(spg, _)| *spg == pg) {
                kept.push((pg, ptr));
            } else {
                if !uc.is_null() {
                    unsafe {
                        let _ = uc_mem_unmap(uc, u64::from(pg), PAGE_SIZE as usize);
                    }
                }
                unsafe {
                    libc::munmap(ptr.cast::<c_void>(), PAGE_SIZE as usize);
                }
                removed.push(pg);
            }
        }
        self.dynamic_pages = kept;
        for (pg, bytes) in snap_pages {
            if bytes.len() != PAGE_SIZE as usize {
                continue;
            }
            if let Some(&(_, ptr)) = self.dynamic_pages.iter().find(|&&(p, _)| p == *pg) {
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr, PAGE_SIZE as usize) };
                if dst != bytes.as_slice() {
                    dst.copy_from_slice(bytes);
                }
            } else if let Some(ptr) = self.map_dynamic_page(uc, *pg, 0) {
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr, PAGE_SIZE as usize) };
                dst.copy_from_slice(bytes);
                added.push((*pg, ptr));
            }
        }
        (added, removed)
    }

    /// Unmap and release all temporary dynamic data pages.
    pub(crate) fn unmap_dynamic_pages(&mut self, uc: *mut c_void) {
        for (pg, ptr) in self.dynamic_pages.drain(..) {
            if !uc.is_null() {
                unsafe {
                    let _ = uc_mem_unmap(uc, u64::from(pg), PAGE_SIZE as usize);
                }
            }
            unsafe {
                libc::munmap(ptr.cast::<c_void>(), PAGE_SIZE as usize);
            }
        }
    }
}

impl MachineMemory {
    pub fn boot_remap_enabled(&self) -> bool {
        self.remap.is_some()
    }

    /// Address of the remap control register, if the chip describes one.
    pub fn boot_remap_control(&self) -> Option<u32> {
        self.remap.as_ref().map(|r| r.control.wrapping_add(r.offset))
    }

    pub fn boot_remap_control_base(&self) -> Option<u32> {
        self.remap.as_ref().map(|r| r.control)
    }

    pub fn set_boot_remap_device(&mut self, index: Option<u32>) {
        if let Some(r) = self.remap.as_mut() {
            r.device_index = index;
        }
    }

    pub fn boot_remap_device(&self) -> Option<u32> {
        self.remap.as_ref().and_then(|r| r.device_index)
    }

    pub fn boot_remap_offset(&self) -> u32 {
        self.remap.as_ref().map(|r| r.offset).unwrap_or(0)
    }

    pub fn boot_map(&self) -> u32 {
        self.boot_map
    }

    pub fn boot_map_generation(&self) -> u64 {
        self.boot_map_generation
    }

    pub fn boot_map_stop_pending(&self) -> bool {
        self.boot_map_stop
    }

    pub fn take_boot_map_stop(&mut self) -> bool {
        let v = self.boot_map_stop;
        self.boot_map_stop = false;
        v
    }

    pub fn note_boot_map_code_flush(&mut self) {
        self.boot_map_code_flush = true;
    }

    pub fn take_boot_map_code_flush(&mut self) -> bool {
        let v = self.boot_map_code_flush;
        self.boot_map_code_flush = false;
        v
    }

    pub fn note_boot_map_stop(&mut self) {
        self.boot_map_stop = true;
    }

    /// Decode the selected source from a control register value.
    pub fn boot_map_from_register(&self, reg: u32) -> Option<u32> {
        let r = self.remap.as_ref()?;
        Some((reg >> r.shift) & r.mask)
    }

    pub fn boot_map_reset_value(&self) -> u32 {
        self.remap.as_ref().map(|r| r.reset_value).unwrap_or(0)
    }

    /// True when the boot alias currently shows flash.
    pub fn alias_is_flash(&self) -> bool {
        if self.flash_alias_base.is_none() {
            return false;
        }
        let Some(remap) = self.remap.as_ref() else {
            return true;
        };
        remap
            .sources
            .iter()
            .any(|s| s.value == self.boot_map && s.fd == self.flash_fd)
    }

    /// Guest permissions the boot alias should have for the current source.
    pub fn alias_guest_perms(&self) -> u32 {
        let Some(remap) = self.remap.as_ref() else {
            return self.alias_perms;
        };
        if let Some(src) = remap.sources.iter().find(|s| s.value == self.boot_map) {
            if src.fd == self.flash_fd {
                return self.alias_perms;
            }
            let mut p = 0;
            if src.readable {
                p |= unicorn_ffi::UC_PROT_READ;
            }
            if src.writable {
                p |= unicorn_ffi::UC_PROT_WRITE;
            }
            if src.executable {
                p |= unicorn_ffi::UC_PROT_EXEC;
            }
            // SRAM is executable on Cortex-M unless the description says otherwise.
            if src.writable {
                p |= unicorn_ffi::UC_PROT_EXEC;
            }
            return p;
        }
        unicorn_ffi::UC_PROT_READ
    }

    pub fn alias_live_perms(&self) -> u32 {
        self.alias_live_perms
    }

    pub fn set_alias_live_perms(&mut self, perms: u32) {
        self.alias_live_perms = perms;
    }

    pub fn flash_alias_base(&self) -> Option<u32> {
        self.flash_alias_base
    }

    /// True when `addr` currently maps to flash memory: either the main flash
    /// window or the boot alias while the boot alias is dynamically bound to
    /// flash (reflecting runtime remaps and snapshot restores).
    pub fn is_flash_address(&self, addr: u32) -> bool {
        if self.flash_size > 0
            && addr >= self.flash_base
            && addr < self.flash_base.saturating_add(self.flash_size)
        {
            return true;
        }
        if let Some(alias_base) = self.flash_alias_base {
            if self.flash_alias_size > 0
                && self.alias_is_flash()
                && addr >= alias_base
                && addr < alias_base.saturating_add(self.flash_alias_size)
            {
                return true;
            }
        }
        false
    }

    /// Configured main flash (base, size) window, if present.
    pub fn flash_main_window(&self) -> Option<(u32, u32)> {
        (self.flash_size > 0).then_some((self.flash_base, self.flash_size))
    }

    /// Configured boot alias (base, size) window, if present.
    pub fn flash_alias_window(&self) -> Option<(u32, u32)> {
        self.flash_alias_base
            .filter(|_| self.flash_alias_size > 0)
            .map(|base| (base, self.flash_alias_size))
    }

    /// True when guest writes to `addr` are configured with
    /// `RoWritePolicy::Discard` under the current memory map (respecting
    /// runtime boot-alias remapping).
    pub fn discards_ro_write(&self, addr: u32) -> bool {
        let a = u64::from(addr);
        for &(base, size) in &self.ro_write_discard_regions {
            let b = u64::from(base);
            if a >= b && a < b + u64::from(size) {
                return true;
            }
        }
        if self.flash_alias_ro_write == RoWritePolicy::Discard && self.alias_is_flash() {
            if let Some(abase) = self.flash_alias_base {
                let ab = u64::from(abase);
                if a >= ab && a < ab + u64::from(self.flash_alias_size) {
                    return true;
                }
            }
        }
        false
    }

    /// True if any configured region uses `RoWritePolicy::Discard`.
    pub fn has_ro_write_discard_regions(&self) -> bool {
        !self.ro_write_discard_regions.is_empty()
            || (self.flash_alias_ro_write == RoWritePolicy::Discard
                && self.flash_alias_base.is_some()
                && self.flash_alias_size > 0)
    }

    /// Page-aligned `(guest_base, size)` windows of every region that can
    /// discard read-only writes. Used by backends that allocate write sinks.
    pub fn ro_write_discard_windows(&self) -> Vec<(u32, u32)> {
        let mut out = self.ro_write_discard_regions.clone();
        if self.flash_alias_ro_write == RoWritePolicy::Discard {
            if let Some((abase, asize)) = self.flash_alias_window() {
                out.push((abase, asize));
            }
        }
        out
    }

    /// Shared read-only write handler used by Unicorn, JIT, and JIT fallback.
    ///
    /// Driven by each region's configured `RoWritePolicy`:
    /// - If flash programming is active and `addr` is inside flash, returns
    ///   `false` so normal unlocked flash programming runs.
    /// - If `addr` falls in a region whose active policy is `Discard`, the
    ///   write is discarded without modifying memory, the flash controller's
    ///   error flag is latched if a controller is present, a deduplicated
    ///   finding is recorded, and `true` is returned.
    /// - Otherwise returns `false` so the backend faults normally.
    pub fn handle_ro_write(
        &self,
        eng: &mut jig_core::Engine,
        pc: u32,
        addr: u32,
        size: u8,
        value: u32,
    ) -> bool {
        if self.is_flash_address(addr)
            && (eng.flash_programming_active() || eng.flash_write_allowed(u64::from(addr)))
        {
            return false;
        }
        if !self.discards_ro_write(addr) {
            return false;
        }
        if eng.has_flash_controller() {
            eng.record_flash_ro_write_error();
        }
        eng.record_ro_write_finding(pc, addr, size, value);
        true
    }

    /// Rebind the boot alias host pages to the source selected by `value`.
    /// The alias host address stays fixed, so Unicorn and the JIT keep the
    /// same pointer and observe the new physical pages immediately.
    pub(crate) fn apply_boot_map(&mut self, uc: *mut c_void, value: u32) -> bool {
        if self.remap.is_none() || self.alias_ptr.is_null() || value == self.boot_map {
            return false;
        }
        let alias_len = self.flash_alias_size as usize;
        let source = self
            .remap
            .as_ref()
            .and_then(|r| r.sources.iter().find(|s| s.value == value))
            .map(|s| (s.fd, s.size as usize));
        let mapped = match source {
            Some((fd, size)) => {
                let n = size.min(alias_len) & !(PAGE_SIZE as usize - 1);
                let ok = if n > 0 {
                    let p = unsafe {
                        libc::mmap(
                            self.alias_ptr.cast::<c_void>(),
                            n,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_SHARED | libc::MAP_FIXED,
                            fd,
                            0,
                        )
                    };
                    p != libc::MAP_FAILED
                } else {
                    true
                };
                if ok && n < alias_len {
                    let p = unsafe {
                        libc::mmap(
                            self.alias_ptr.add(n).cast::<c_void>(),
                            alias_len - n,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                            -1,
                            0,
                        )
                    };
                    p != libc::MAP_FAILED
                } else {
                    ok
                }
            }
            None => {
                let p = unsafe {
                    libc::mmap(
                        self.alias_ptr.cast::<c_void>(),
                        alias_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                        -1,
                        0,
                    )
                };
                p != libc::MAP_FAILED
            }
        };
        if !mapped {
            return false;
        }
        self.boot_map = value;
        self.boot_map_generation = self.boot_map_generation.wrapping_add(1);
        if let Some(alias) = self.flash_alias_base {
            let perms = self.alias_guest_perms();
            // Translated code is dropped at the next block boundary.
            self.boot_map_code_flush = true;
            // A null handle defers guest permissions until the current write
            // has completed. Changing them inside that write invalidates the
            // translation Unicorn still uses to finish the store.
            if !uc.is_null() {
                unsafe {
                    let _ = uc_mem_protect(uc, u64::from(alias), alias_len, perms);
                }
                self.alias_live_perms = perms;
                if let Some(b) = self.backings.iter_mut().find(|b| b.is_alias) {
                    b.readable = (perms & unicorn_ffi::UC_PROT_READ) != 0;
                    b.writable = (perms & unicorn_ffi::UC_PROT_WRITE) != 0;
                    b.executable = (perms & unicorn_ffi::UC_PROT_EXEC) != 0;
                }
            }
        }
        true
    }

    /// Apply guest permissions for the current boot-alias source.
    /// Not safe to call from inside a memory write hook.
    pub(crate) fn refresh_alias_perms(&mut self, uc: *mut c_void) {
        let Some(alias) = self.flash_alias_base else { return };
        if self.remap.is_none() || uc.is_null() {
            return;
        }
        let perms = self.alias_guest_perms();
        if perms == self.alias_live_perms {
            return;
        }
        unsafe {
            let _ = uc_mem_protect(uc, u64::from(alias), self.flash_alias_size as usize, perms);
            let _ = uc_ctl(uc, unicorn_ffi::ctl_flush_tlb());
        }
        self.alias_live_perms = perms;
        if let Some(b) = self.backings.iter_mut().find(|b| b.is_alias) {
            b.readable = (perms & unicorn_ffi::UC_PROT_READ) != 0;
            b.writable = (perms & unicorn_ffi::UC_PROT_WRITE) != 0;
            b.executable = (perms & unicorn_ffi::UC_PROT_EXEC) != 0;
        }
    }

    /// Mark flash pages covered by a host-side write before the bytes change.
    pub fn note_write(&mut self, addr: u64, size: usize) {
        if size == 0 || addr > u64::from(u32::MAX) {
            return;
        }
        self.mmio.note_write(addr, size);
        if let Some((start, len)) = self.flash_page_of_write(addr as u32, size) {
            let mut pg = align_down_page(start);
            let end = u64::from(start) + u64::from(len);
            while u64::from(pg) < end {
                self.record_flash_page_touch(pg);
                let next = pg.wrapping_add(PAGE_SIZE);
                if next <= pg {
                    break;
                }
                pg = next;
            }
        }
    }

    /// Apply a boot remap given the raw control register value.
    pub fn apply_boot_register(&mut self, uc: *mut c_void, reg: u32) -> bool {
        let Some(value) = self.boot_map_from_register(reg) else {
            return false;
        };
        if value == self.boot_map {
            return false;
        }
        self.apply_boot_map(uc, value)
    }

    /// Boot alias base, size, guest permissions, and host pointer.
    pub fn boot_alias_raw_view(&self) -> Option<(u32, u32, u32, *mut u8)> {
        let base = self.flash_alias_base?;
        Some((base, self.flash_alias_size, self.alias_guest_perms(), self.alias_ptr))
    }

    /// Control register address, owning device index, and register offset.
    pub fn boot_remap_control_info(&self) -> Option<(u32, Option<u32>, u32)> {
        let control = self.boot_remap_control()?;
        Some((control, self.boot_remap_device(), self.boot_remap_offset()))
    }
    /// Translate a guest address that lands in the boot alias to the flash
    /// page it currently aliases, when the alias shows flash.
    pub fn flash_page_of_write(&self, addr: u32, len: usize) -> Option<(u32, u32)> {
        let end = u64::from(addr) + len as u64;
        let f0 = u64::from(self.flash_base);
        let f1 = f0 + u64::from(self.flash_size);
        if u64::from(addr) < f1 && end > f0 {
            let start = u64::from(addr).max(f0) as u32;
            let stop = end.min(f1) as u32;
            return Some((start, stop - start));
        }
        if let Some(alias) = self.flash_alias_base {
            let a0 = u64::from(alias);
            let a1 = a0 + u64::from(self.flash_alias_size);
            if self.alias_is_flash() && u64::from(addr) < a1 && end > a0 {
                let start = (u64::from(addr).max(a0) - a0) as u32;
                let stop = (end.min(a1) - a0) as u32;
                return Some((self.flash_base.wrapping_add(start), stop - start));
            }
        }
        None
    }
}

impl Drop for MachineMemory {
    fn drop(&mut self) {
        crate::mmio_memory::unregister(self as *const Self);
        for (_, ptr) in self.dynamic_pages.drain(..) {
            unsafe {
                libc::munmap(ptr.cast::<c_void>(), PAGE_SIZE as usize);
            }
        }
        for (ptr, len) in self.allocs.drain(..) {
            if !ptr.is_null() && len > 0 {
                unsafe {
                    libc::munmap(ptr.cast::<c_void>(), len);
                }
            }
        }
        for fd in self.shared_fds.drain(..) {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
    }
}

fn claim_pages(claimed: &mut BTreeSet<u32>, base: u32, size: u32) {
    if size == 0 {
        return;
    }
    let start = align_down_page(base);
    let end = u64::from(base) + u64::from(size);
    let mut pg = start;
    while u64::from(pg) < end {
        claimed.insert(pg);
        let next = pg.wrapping_add(PAGE_SIZE);
        if next <= pg {
            break;
        }
        pg = next;
    }
}

/// Build disjoint page-aligned backing specifications for non-MMIO regions
/// while preserving each non-overlapping region as its own window.
fn build_non_mmio_specs(
    regions: &[&Region],
    claimed: &BTreeSet<u32>,
) -> Result<Vec<BackingSpec>, String> {
    let mut raw: Vec<BackingSpec> = Vec::with_capacity(regions.len());
    for region in regions {
        let perms = perm_uc(&region.perms)?;
        let start = align_down_page(region.base);
        let end = align_up_page_u64(u64::from(region.base) + u64::from(region.size));
        // Trim out any pages already claimed by flash / flash_alias.
        let mut pg = start;
        let mut cur_start: Option<u32> = None;
        let mut cur_size: u32 = 0;
        while u64::from(pg) < end {
            if !claimed.contains(&pg) {
                if cur_start.is_none() {
                    cur_start = Some(pg);
                    cur_size = PAGE_SIZE;
                } else {
                    cur_size += PAGE_SIZE;
                }
            } else if let Some(s) = cur_start.take() {
                raw.push(BackingSpec {
                    base: s,
                    size: cur_size,
                    perms,
                    save: region.save,
                });
                cur_size = 0;
            }
            let next = pg.wrapping_add(PAGE_SIZE);
            if next <= pg {
                break;
            }
            pg = next;
        }
        if let Some(s) = cur_start {
            raw.push(BackingSpec {
                base: s,
                size: cur_size,
                perms,
                save: region.save,
            });
        }
    }
    raw.sort_by_key(|s| s.base);
    // Merge only strictly overlapping spans (keep non-overlapping windows separate
    // so RAM region windows stay 1:1 with config.memory).
    let mut merged: Vec<BackingSpec> = Vec::with_capacity(raw.len());
    for spec in raw {
        if let Some(last) = merged.last_mut() {
            let last_end = u64::from(last.base) + u64::from(last.size);
            let spec_end = u64::from(spec.base) + u64::from(spec.size);
            if u64::from(spec.base) < last_end {
                let new_end = last_end.max(spec_end);
                last.size = (new_end - u64::from(last.base)) as u32;
                last.perms |= spec.perms;
                last.save |= spec.save;
                continue;
            }
        }
        merged.push(spec);
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use crate::campaign::Campaign;
    use crate::config::{chip_memory_hints, parse_config};

    fn minimal_image() -> Vec<u8> {
        let mut img = vec![0u8; 64];
        img[0..4].copy_from_slice(&0x2000_5000u32.to_le_bytes());
        img[4..8].copy_from_slice(&0x0800_0009u32.to_le_bytes());
        img[8..10].copy_from_slice(&0xE7FEu16.to_le_bytes()); // b .
        img
    }

    #[test]
    fn generic_flash_follows_the_load_address() {
        for (load, flash) in [
            (0x4000u32, 0u32),
            (0x0800_8000, 0x0800_0000),
            (0x1000_0000, 0x1000_0000),
            (0x6000_2000, 0x6000_0000),
            (0x9000_0000, 0x9000_0000),
        ] {
            let text = format!(
                "name: t\narch: cortex-m\nchip: cortex-m\nchip_config: {{flash_kb: 512}}\nload: {{base: {load:#x}}}\nboot: {{mode: vector, vector_base: {load:#x}}}\nrun: {{execution: block, max_instructions: 1000}}\n"
            );
            let cfg = crate::config::load_config_str(&text).unwrap();
            let region = cfg.memory.iter().find(|r| r.name == "flash").unwrap();
            assert_eq!(region.base, flash);
            let mut img = minimal_image();
            img[4..8].copy_from_slice(&(load + 9).to_le_bytes());
            Campaign::boot(&cfg, &img).expect("boot");
        }
    }

    #[test]
    fn last_page_is_never_mapped_on_demand() {
        let cfg = parse_config(
            serde_yaml::from_str(
                "name: mem_test\narch: cortex-m\nchip: stm32f103\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 1000\n",
            )
            .unwrap(),
        )
        .unwrap();
        let mut camp = Campaign::boot(&cfg, &minimal_image()).expect("boot");
        assert!(camp.map_dynamic_page(0xFFFF_FFFF, 0).is_none());
        assert!(camp.map_dynamic_page(0xFFFF_F000, 0).is_none());
        assert!(camp.map_dynamic_page(0xFFFF_E000, 0).is_some());
    }

    #[test]
    fn shared_flash_and_alias_coherence_and_snapshot_restore() {
        let cfg = parse_config(
            serde_yaml::from_str(
                "name: mem_test\narch: cortex-m\nchip: stm32f103\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 1000\n",
            )
            .unwrap(),
        )
        .unwrap();
        let mut camp = Campaign::boot(&cfg, &minimal_image()).expect("boot");

        // Open page 0x0800_4000, write a word through the flash window, and
        // confirm the 0x0000_4000 boot alias sees it instantaneously.
        assert!(camp.open_flash_page(0x0800_4000));
        let ptr = camp
            .mapped_backings()
            .iter()
            .find(|b| b.is_flash)
            .map(|b| unsafe { b.ptr.add(0x4000) })
            .expect("flash backing");
        unsafe {
            std::ptr::copy_nonoverlapping(0xDEAD_BEEFu32.to_le_bytes().as_ptr(), ptr, 4);
        }
        assert_eq!(
            camp.read_bytes(0x0800_4000, 4).unwrap(),
            0xDEAD_BEEFu32.to_le_bytes()
        );
        assert_eq!(
            camp.read_bytes(0x0000_4000, 4).unwrap(),
            0xDEAD_BEEFu32.to_le_bytes(),
            "flash alias must share physical pages with flash"
        );

        let snap = camp.capture_snapshot().expect("capture_snapshot");

        // Erase flash page -> both flash and alias must read 0xFFFF_FFFF.
        assert!(camp.erase_flash_range(0x0800_4000, 4096));
        assert_eq!(camp.read_bytes(0x0800_4000, 4).unwrap(), [0xFF; 4]);
        assert_eq!(camp.read_bytes(0x0000_4000, 4).unwrap(), [0xFF; 4]);

        // Restoring the snapshot must restore both flash and alias consistently.
        camp.restore_snapshot(&snap).expect("restore_snapshot");
        assert_eq!(
            camp.read_bytes(0x0800_4000, 4).unwrap(),
            0xDEAD_BEEFu32.to_le_bytes()
        );
        assert_eq!(
            camp.read_bytes(0x0000_4000, 4).unwrap(),
            0xDEAD_BEEFu32.to_le_bytes()
        );
    }

    #[test]
    fn otp_memory_defaults_to_erased_ff_with_uid_intact() {
        let f4_cfg = parse_config(
            serde_yaml::from_str(
                "name: otp_f4\narch: cortex-m\nchip: stm32f405\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 1000\n",
            )
            .unwrap(),
        )
        .unwrap();
        let f4 = Campaign::boot(&f4_cfg, &minimal_image()).expect("boot f4");
        assert_eq!(f4.read_bytes(0x1FFF_7800, 4).unwrap(), [0xFF; 4]);
        assert_eq!(f4.read_bytes(0x1FFF_7A00, 4).unwrap(), [0xFF; 4]);
        let uid = f4.read_bytes(0x1FFF_7A10, 12).unwrap();
        assert!(uid.iter().any(|&b| b != 0 && b != 0xFF));

        let l4_cfg = parse_config(
            serde_yaml::from_str(
                "name: otp_l4\narch: cortex-m\nchip: stm32l4\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 1000\n",
            )
            .unwrap(),
        )
        .unwrap();
        let l4 = Campaign::boot(&l4_cfg, &minimal_image()).expect("boot l4");
        assert_eq!(l4.read_bytes(0x1FFF_7000, 4).unwrap(), [0xFF; 4]);
        let l4_uid = l4.read_bytes(0x1FFF_7590, 12).unwrap();
        assert!(l4_uid.iter().any(|&b| b != 0 && b != 0xFF));
    }

    #[test]
    fn chip_memory_hints_matches_expanded_profiles() {
        for chip in [
            "stm32f103c8",
            "stm32f103",
            "stm32f405",
            "stm32f429",
            "stm32l152",
            "stm32l4",
            "stm32f0",
            "stm32f3",
            "stm32wb",
            "stm32wl",
            "sam3x",
            "samd21",
            "kinetis_k64f",
            "lpc1768",
            "cortex-m",
        ] {
            let hints = chip_memory_hints(chip);
            let yaml = format!(
                "name: h\narch: cortex-m\nchip: {chip}\nrun:\n  execution: block\n  timeout_ms: 1000\n  max_instructions: 1000\n"
            );
            let cfg = parse_config(serde_yaml::from_str(&yaml).unwrap()).unwrap();
            let flash = cfg.memory.iter().find(|r| r.name == "flash").unwrap();
            let sram = cfg.memory.iter().find(|r| r.name == "sram").unwrap();
            assert_eq!(flash.base, hints.flash_base, "flash_base mismatch for {chip}");
            assert_eq!(flash.size, hints.flash_kb * 1024, "flash_kb mismatch for {chip}");
            assert_eq!(sram.size, hints.sram_kb * 1024, "sram_kb mismatch for {chip}");
        }
    }

}
