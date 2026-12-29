use std::ops::{Deref, DerefMut};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_BLOCK_SIZE,
    CRYPTPROTECTMEMORY_SAME_PROCESS,
};
use windows_sys::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, SetProcessWorkingSetSizeEx, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// A buffer in memory pages of its own, locked in physical RAM via `VirtualLock` so Windows
/// never writes it to `pagefile.sys`, and optionally encrypted in RAM when idle using
/// `CryptProtectMemory`. Pages shared with something else would be unlocked together with it.
pub struct LockedSecretBuffer {
    data: *mut u8,
    len: usize,
    locked: bool,
    protected: bool,
}

// SAFETY: the pages belong to this value only, like a `Vec`.
unsafe impl Send for LockedSecretBuffer {}
unsafe impl Sync for LockedSecretBuffer {}

/// Locks the pages. Windows allows a program to lock only about 200 KB until it asks for more.
fn lock(data: *mut u8, len: usize) -> bool {
    static MORE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // SAFETY: pages of the caller; the sizes are read and written by Windows.
    unsafe {
        if VirtualLock(data.cast(), len) != 0 {
            return true;
        }
        let _one = MORE.lock().unwrap_or_else(|e| e.into_inner());
        let (process, mut least, mut most, mut flags) = (GetCurrentProcess(), 0usize, 0usize, 0u32);
        let more = len + (1 << 20);
        VirtualLock(data.cast(), len) != 0
            || (GetProcessWorkingSetSizeEx(process, &mut least, &mut most, &mut flags) != 0
                && SetProcessWorkingSetSizeEx(process, least + more, most.max(least) + more, 0) != 0
                && VirtualLock(data.cast(), len) != 0)
    }
}

impl LockedSecretBuffer {
    /// Allocates a buffer whose size is rounded up to a multiple of `CRYPTPROTECTMEMORY_BLOCK_SIZE` (16 bytes)
    /// and attempts to lock its pages in physical RAM.
    pub fn new(min_len: usize) -> Self {
        let len = min_len.max(16).next_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize);
        // SAFETY: new pages, full of zeros.
        let data = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) }.cast::<u8>();
        assert!(!data.is_null(), "no memory for a secret");
        Self { data, len, locked: lock(data, len), protected: false }
    }

    pub fn is_locked_in_ram(&self) -> bool {
        self.locked
    }

    /// Encrypts the buffer in-place using Windows DPAPI in-memory encryption (same-process).
    pub fn protect(&mut self) -> bool {
        if self.protected {
            return true;
        }
        let ok = unsafe {
            CryptProtectMemory(
                self.data.cast(),
                self.len as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ) != 0
        };
        if ok {
            self.protected = true;
        }
        ok
    }

    /// Decrypts the buffer in-place for immediate use.
    pub fn unprotect(&mut self) -> bool {
        if !self.protected {
            return true;
        }
        let ok = unsafe {
            CryptUnprotectMemory(
                self.data.cast(),
                self.len as u32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            ) != 0
        };
        if ok {
            self.protected = false;
        }
        ok
    }
}

impl Deref for LockedSecretBuffer {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        // SAFETY: `len` bytes of pages that live as long as this value.
        unsafe { std::slice::from_raw_parts(self.data, self.len) }
    }
}

impl DerefMut for LockedSecretBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: as above, and borrowed by one only.
        unsafe { std::slice::from_raw_parts_mut(self.data, self.len) }
    }
}

impl Drop for LockedSecretBuffer {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut **self);
        // SAFETY: the pages `new` took; nothing uses them after this.
        unsafe {
            if self.locked {
                VirtualUnlock(self.data.cast(), self.len);
            }
            VirtualFree(self.data.cast(), 0, MEM_RELEASE);
        }
    }
}
