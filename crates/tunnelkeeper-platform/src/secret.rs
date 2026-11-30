//! Locked, zeroizing memory for secrets (§C.secret, V7).
//!
//! Each [`LockedBytes`] owns whole pages: `mlock` and `munlock` work per
//! page, so two secrets sharing one page would let dropping one unlock the
//! other. On Linux the pages are also left out of core dumps.

use std::alloc::{self, Layout};
use std::fmt;
use std::io;
use std::ptr::NonNull;
use std::sync::OnceLock;

use zeroize::Zeroize;

/// A secret in locked memory: never swapped, zeroed before it is freed.
/// No `Clone`; `Debug` shows the length only.
pub struct LockedBytes {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

// SAFETY: `LockedBytes` owns its allocation alone, like `Box<[u8]>`.
unsafe impl Send for LockedBytes {}
// SAFETY: shared access is read-only (`expose`).
unsafe impl Sync for LockedBytes {}

/// `mlock` refused, e.g. `RLIMIT_MEMLOCK` reached. Nothing was kept.
#[derive(Debug)]
pub struct LockError(pub io::Error);

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mlock: {}", self.0)
    }
}

impl std::error::Error for LockError {}

impl LockedBytes {
    /// Copies `src` into fresh locked pages. The caller wipes `src`.
    pub fn new(src: &[u8]) -> Result<Self, LockError> {
        let page = page_size();
        let size = src.len().max(1).div_ceil(page) * page;
        let layout =
            Layout::from_size_align(size, page).map_err(|e| LockError(io::Error::other(e)))?;
        // SAFETY: `layout` has a non-zero size.
        let ptr = NonNull::new(unsafe { alloc::alloc_zeroed(layout) })
            .unwrap_or_else(|| alloc::handle_alloc_error(layout));
        // SAFETY: `ptr` points to `size` bytes we own.
        if unsafe { libc::mlock(ptr.as_ptr().cast(), size) } != 0 {
            let e = io::Error::last_os_error();
            // SAFETY: allocated above with `layout`; nothing written yet.
            unsafe { alloc::dealloc(ptr.as_ptr(), layout) };
            return Err(LockError(e));
        }
        #[cfg(target_os = "linux")]
        // SAFETY: same range; best effort, failure only means it may be dumped.
        unsafe {
            libc::madvise(ptr.as_ptr().cast(), size, libc::MADV_DONTDUMP);
        }
        let mut me = Self {
            ptr,
            len: src.len(),
            layout,
        };
        me.pages()
            .get_mut(..src.len())
            .expect("fits")
            .copy_from_slice(src);
        Ok(me)
    }

    pub fn expose(&self) -> &[u8] {
        // SAFETY: the first `len` bytes are initialised and owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Every byte of the allocation, padding included.
    fn pages(&mut self) -> &mut [u8] {
        // SAFETY: `layout.size()` bytes, zero-initialised, owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.pages().zeroize();
        // SAFETY: the range locked and allocated in `new`; freed once, here.
        unsafe {
            libc::munlock(self.ptr.as_ptr().cast(), self.layout.size());
            alloc::dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

impl fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockedBytes(<redacted {} bytes>)", self.len)
    }
}

fn page_size() -> usize {
    static PAGE: OnceLock<usize> = OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: `sysconf` only reads a constant.
        let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(n).ok().filter(|&n| n > 0).unwrap_or(4096)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_bytes_roundtrip() {
        for src in [&b""[..], b"hunter2", &[7u8; 20_000]] {
            let s = LockedBytes::new(src).expect("mlock");
            assert_eq!(s.expose(), src);
            assert_eq!(s.len(), src.len());
            assert_eq!(s.layout.size() % page_size(), 0);
            assert_eq!(s.ptr.as_ptr() as usize % page_size(), 0, "page-aligned");
        }
    }

    #[test]
    fn locked_bytes_debug_redacts() {
        let s = LockedBytes::new(b"hunter2").expect("mlock");
        let shown = format!("{s:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("7 bytes"), "{shown}");
    }

    /// The kernel counts the pages as locked while the value lives.
    #[cfg(target_os = "linux")]
    #[test]
    fn locked_bytes_counted_as_locked() {
        fn vm_lck_kb() -> u64 {
            let status = std::fs::read_to_string("/proc/self/status").expect("status");
            let line = status
                .lines()
                .find(|l| l.starts_with("VmLck:"))
                .expect("VmLck");
            line.split_whitespace()
                .nth(1)
                .expect("kb")
                .parse()
                .expect("number")
        }
        let s = LockedBytes::new(&[1u8; 3 * 4096]).expect("mlock");
        assert!(vm_lck_kb() >= (s.layout.size() / 1024) as u64);
    }
}
