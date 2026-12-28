//! Peripheral memory owned by the machine, with lazy tracking of written pages.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::sync::{Arc, Mutex};

type Page = Arc<[u8; 4096]>;

#[derive(Clone)]
struct SavedPage {
    addr: u32,
    version: u64,
    bytes: Page,
}

#[derive(Clone, Default)]
pub struct MmioSnapshot {
    pages: Arc<Vec<SavedPage>>,
}

struct Span {
    base: u32,
    size: u32,
    ptr: *mut u8,
}

struct TrackedPage {
    ptr: *mut u8,
    original: Page,
    version: u64,
    cached: RefCell<(u64, Page)>,
}

#[derive(Default)]
struct State {
    pages: BTreeMap<u32, TrackedPage>,
    next_version: u64,
}

#[derive(Default)]
pub(crate) struct MmioMemory {
    spans: Vec<Span>,
    lo: u64,
    hi: u64,
    state: RefCell<State>,
}

fn copy_page(ptr: *mut u8) -> Page {
    let bytes = unsafe { std::slice::from_raw_parts(ptr, 4096) };
    Arc::new(bytes.try_into().unwrap())
}

impl MmioMemory {
    pub(crate) fn add(&mut self, base: u32, size: u32, ptr: *mut u8) {
        if self.spans.is_empty() {
            self.lo = u64::from(base);
            self.hi = u64::from(base) + u64::from(size);
        } else {
            self.lo = self.lo.min(u64::from(base));
            self.hi = self.hi.max(u64::from(base) + u64::from(size));
        }
        self.spans.push(Span { base, size, ptr });
    }

    fn page_ptr(&self, page: u32) -> Option<*mut u8> {
        let i = self.spans.partition_point(|s| s.base <= page);
        let s = self.spans.get(i.checked_sub(1)?)?;
        if u64::from(page) < u64::from(s.base) + u64::from(s.size) {
            Some(unsafe { s.ptr.add((page - s.base) as usize) })
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn note_write(&self, addr: u64, size: usize) {
        if size == 0 || addr >= self.hi || addr.saturating_add(size as u64) <= self.lo {
            return;
        }
        let first = addr & !0xfff;
        let last = addr.saturating_add(size as u64 - 1).min(u64::from(u32::MAX)) & !0xfff;
        let mut page = first;
        while page <= last {
            if let Some(ptr) = self.page_ptr(page as u32) {
                let mut st = self.state.borrow_mut();
                st.next_version += 1;
                let version = st.next_version;
                let p = st.pages.entry(page as u32).or_insert_with(|| {
                    let original = copy_page(ptr);
                    TrackedPage {
                        ptr,
                        original: original.clone(),
                        version: 0,
                        cached: RefCell::new((0, original)),
                    }
                });
                p.version = version;
            }
            page += 4096;
        }
    }

    pub(crate) fn capture(&self) -> MmioSnapshot {
        let st = self.state.borrow();
        let mut pages = Vec::with_capacity(st.pages.len());
        for (&addr, p) in &st.pages {
            let mut cache = p.cached.borrow_mut();
            if cache.0 != p.version {
                let current = unsafe { std::slice::from_raw_parts(p.ptr, 4096) };
                if current != &cache.1[..] {
                    cache.1 = copy_page(p.ptr);
                }
                cache.0 = p.version;
            }
            pages.push(SavedPage {
                addr,
                version: p.version,
                bytes: cache.1.clone(),
            });
        }
        MmioSnapshot {
            pages: Arc::new(pages),
        }
    }

    pub(crate) fn restore(&self, snap: &MmioSnapshot) {
        let mut st = self.state.borrow_mut();
        let mut i = 0;
        for (&addr, p) in &mut st.pages {
            while i < snap.pages.len() && snap.pages[i].addr < addr {
                i += 1;
            }
            let (version, bytes) = match snap.pages.get(i) {
                Some(saved) if saved.addr == addr => (saved.version, &saved.bytes),
                _ => (0, &p.original),
            };
            if p.version != version {
                let current = unsafe { std::slice::from_raw_parts_mut(p.ptr, 4096) };
                if current != &bytes[..] {
                    current.copy_from_slice(&bytes[..]);
                }
                p.version = version;
                *p.cached.borrow_mut() = (version, bytes.clone());
            }
        }
    }
}

// Host-side writes made through a Unicorn handle must be recorded before the
// write, just like writes made by either execution engine.
static MACHINES: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

pub(crate) fn register(uc: *mut c_void, memory: *const crate::memory::MachineMemory) {
    if !uc.is_null() {
        MACHINES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(uc as usize, memory as usize);
    }
}

pub(crate) fn unregister(memory: *const crate::memory::MachineMemory) {
    MACHINES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, m| *m != memory as usize);
}

/// Record a host write to guest memory before performing it.
pub fn note_host_write(uc: *mut c_void, addr: u64, size: usize) {
    let machines = MACHINES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&memory) = machines.get(&(uc as usize)) {
        let memory = unsafe { &*(memory as *const crate::memory::MachineMemory) };
        memory.mmio.note_write(addr, size);
    }
}
