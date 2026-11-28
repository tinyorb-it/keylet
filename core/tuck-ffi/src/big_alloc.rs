//! Global allocator for the core library: allocations of [`BIG`] bytes or more (in practice only Argon2id's
//! working memory, 256 MiB at the vault floor) are mapped straight from the kernel and unmapped on free.
//!
//! Why: the system allocator on Apple platforms keeps freed large blocks in its cache, so after one unlock the
//! app held 256 MiB of dirty memory for its whole life (measured with `footprint`; `malloc_zone_pressure_relief`
//! does not release it). `munmap` returns the pages at once. Argon2 zeroizes its blocks before freeing, so
//! nothing secret is left either way. Everything smaller goes to the system allocator unchanged.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

/// Allocations at least this large bypass malloc.
pub const BIG: usize = 16 << 20;
/// mmap returns page-aligned memory; 4 KiB is the smallest page size we run on.
const MAP_ALIGN: usize = 4096;

pub struct BigAlloc;

#[inline]
fn mapped(l: &Layout) -> bool {
    l.size() >= BIG && l.align() <= MAP_ALIGN
}

unsafe fn map(size: usize) -> *mut u8 {
    // SAFETY: anonymous private mapping; no file descriptor, no fixed address.
    let p = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        ptr::null_mut()
    } else {
        p.cast()
    }
}

// SAFETY: every pointer handed out is either from `System` (and returned to it) or from `map` with the
// layout's size (and unmapped with that size); `mapped(layout)` decides which, and the same layout is
// passed back on free/realloc, as GlobalAlloc requires.
unsafe impl GlobalAlloc for BigAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if mapped(&l) {
            unsafe { map(l.size()) }
        } else {
            unsafe { System.alloc(l) }
        }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // Fresh anonymous pages are already zero.
        if mapped(&l) {
            unsafe { map(l.size()) }
        } else {
            unsafe { System.alloc_zeroed(l) }
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if mapped(&l) {
            unsafe { libc::munmap(p.cast(), l.size()) };
        } else {
            unsafe { System.dealloc(p, l) }
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: new_size is non-zero and fits isize (GlobalAlloc contract), same alignment as `l`.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, l.align()) };
        if !mapped(&l) && !mapped(&new) {
            return unsafe { System.realloc(p, l, new_size) };
        }
        let q = unsafe { self.alloc(new) };
        if !q.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(p, q, l.size().min(new_size));
                self.dealloc(p, l);
            }
        }
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_blocks_round_trip_zeroed_and_resize() {
        let a = BigAlloc;
        unsafe {
            let l = Layout::from_size_align(BIG, 64).unwrap();
            let p = a.alloc_zeroed(l);
            assert!(!p.is_null());
            assert_eq!(*p.add(BIG - 1), 0);
            *p = 7;
            // Grow and shrink across the threshold keep the bytes.
            let q = a.realloc(p, l, BIG * 2);
            assert_eq!(*q, 7);
            let r = a.realloc(q, Layout::from_size_align(BIG * 2, 64).unwrap(), 1024);
            assert_eq!(*r, 7);
            a.dealloc(r, Layout::from_size_align(1024, 64).unwrap());
            // Small ones still use the system allocator.
            let s = a.alloc(Layout::from_size_align(64, 8).unwrap());
            assert!(!s.is_null());
            a.dealloc(s, Layout::from_size_align(64, 8).unwrap());
        }
    }
}
