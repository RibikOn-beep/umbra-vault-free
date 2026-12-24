use std::ops::{Deref, DerefMut};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_BLOCK_SIZE,
    CRYPTPROTECTMEMORY_SAME_PROCESS,
};
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use zeroize::Zeroize;

/// A 64-byte (4 * CRYPTPROTECTMEMORY_BLOCK_SIZE) buffer locked in physical RAM via `VirtualLock`
/// so Windows never writes it to `pagefile.sys`, and optionally encrypted in RAM when idle
/// using `CryptProtectMemory`.
pub struct LockedSecretBuffer {
    data: Vec<u8>,
    locked: bool,
    protected: bool,
}

impl LockedSecretBuffer {
    /// Allocates a buffer whose size is rounded up to a multiple of `CRYPTPROTECTMEMORY_BLOCK_SIZE` (16 bytes)
    /// and attempts to lock its pages in physical RAM.
    pub fn new(min_len: usize) -> Self {
        let block = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;
        let aligned_len = ((min_len.max(16) + block - 1) / block) * block;
        let mut data = vec![0u8; aligned_len];
        let locked = unsafe { VirtualLock(data.as_mut_ptr().cast(), data.len()) != 0 };
        Self {
            data,
            locked,
            protected: false,
        }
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
                self.data.as_mut_ptr().cast(),
                self.data.len() as u32,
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
                self.data.as_mut_ptr().cast(),
                self.data.len() as u32,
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
        &self.data
    }
}

impl DerefMut for LockedSecretBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl Drop for LockedSecretBuffer {
    fn drop(&mut self) {
        // Wipe in place first: `Vec::zeroize` would also set the length to 0, and the unlock
        // below needs the real size.
        self.data.iter_mut().for_each(|b| *b = 0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        let len = self.data.len();
        if self.locked {
            unsafe {
                VirtualUnlock(self.data.as_mut_ptr().cast(), len);
            }
        }
        self.data.zeroize();
    }
}
