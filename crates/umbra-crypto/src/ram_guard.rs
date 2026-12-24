use crate::error::CryptoError;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fills a slice with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(dest).map_err(|_| CryptoError::RngFailure)
}

/// Generates a fixed-size random byte array from the OS CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// How a key held by [`MaskedKey64`] is protected in RAM. Each flag is the result of the
/// Windows call, not an intention: a failed call shows up here as `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyProtection {
    /// The key's page is locked in physical RAM (`VirtualLock`): it is never written to the
    /// page file. The hibernation file is not covered.
    pub locked_in_ram: bool,
    /// The key is encrypted while idle (`CryptProtectMemory`, same process): a copy of the
    /// process memory does not contain it in clear.
    pub encrypted_in_ram: bool,
}

const PAGE: usize = 4096;
/// Where the encrypted key sits in its page.
const STORED: usize = 0;
/// Where the key is decrypted for the duration of one operation, in the same locked page.
const WORK: usize = 64;

#[cfg(windows)]
mod os {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectMemory, CryptUnprotectMemory, CRYPTPROTECTMEMORY_SAME_PROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock, MEM_COMMIT, MEM_RELEASE,
        MEM_RESERVE, PAGE_READWRITE,
    };

    pub fn alloc(len: usize) -> *mut u8 {
        unsafe { VirtualAlloc(std::ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE).cast() }
    }
    pub fn free(ptr: *mut u8, _len: usize) {
        unsafe {
            VirtualFree(ptr.cast(), 0, MEM_RELEASE);
        }
    }
    pub fn lock(ptr: *mut u8, len: usize) -> bool {
        unsafe { VirtualLock(ptr.cast(), len) != 0 }
    }
    pub fn unlock(ptr: *mut u8, len: usize) {
        unsafe {
            VirtualUnlock(ptr.cast(), len);
        }
    }
    pub fn protect(buf: &mut [u8]) -> bool {
        unsafe {
            CryptProtectMemory(buf.as_mut_ptr().cast(), buf.len() as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0
        }
    }
    pub fn unprotect(buf: &mut [u8]) -> bool {
        unsafe {
            CryptUnprotectMemory(buf.as_mut_ptr().cast(), buf.len() as u32, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0
        }
    }
}

#[cfg(not(windows))]
mod os {
    pub fn alloc(len: usize) -> *mut u8 {
        Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
    }
    pub fn free(ptr: *mut u8, len: usize) {
        unsafe { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len))) }
    }
    pub fn lock(_: *mut u8, _: usize) -> bool {
        false
    }
    pub fn unlock(_: *mut u8, _: usize) {}
    pub fn protect(_: &mut [u8]) -> bool {
        false
    }
    pub fn unprotect(_: &mut [u8]) -> bool {
        true
    }
}

/// One page of its own per key, so locking and unlocking it never affects other allocations.
struct KeyPage {
    ptr: *mut u8,
    wiped: bool,
}

// The page is only reached through the slot's mutex.
unsafe impl Send for KeyPage {}

impl KeyPage {
    fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, PAGE) }
    }

    fn wipe(&mut self) {
        self.bytes().zeroize();
        self.wiped = true;
    }
}

struct KeySlot {
    page: std::sync::Mutex<KeyPage>,
    protection: KeyProtection,
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        let page = self.page.get_mut().unwrap_or_else(|e| e.into_inner());
        page.wipe();
        if self.protection.locked_in_ram {
            os::unlock(page.ptr, PAGE);
        }
        os::free(page.ptr, PAGE);
    }
}

/// Every key alive in this process, so a session lock can wipe them all at once, from any
/// thread, without waiting for the window that owns the vault.
static LIVE_KEYS: std::sync::Mutex<Vec<std::sync::Weak<KeySlot>>> = std::sync::Mutex::new(Vec::new());

/// Wipes every vault key held in this process. Later operations on those vaults fail with
/// [`CryptoError::KeyWiped`]. Returns how many keys were wiped.
pub fn wipe_all_keys() -> usize {
    let mut live = LIVE_KEYS.lock().unwrap_or_else(|e| e.into_inner());
    live.retain(|w| w.strong_count() > 0);
    let mut wiped = 0;
    for slot in live.iter().filter_map(|w| w.upgrade()) {
        let mut page = slot.page.lock().unwrap_or_else(|e| e.into_inner());
        if !page.wiped {
            page.wipe();
            wiped += 1;
        }
    }
    wiped
}

/// Holds a 64-byte vault key in a page of its own, locked in RAM and encrypted by Windows while
/// idle. The key is decrypted only inside [`MaskedKey64::with_unmasked`], into the same locked
/// page, and wiped right after. (The name is kept from the earlier XOR mask, which this
/// replaces: a mask stored next to the key protected nothing against a copy of the memory.)
pub struct MaskedKey64 {
    slot: std::sync::Arc<KeySlot>,
}

impl MaskedKey64 {
    /// Moves a 64-byte raw key into protected memory and wipes the input buffer.
    pub fn from_raw(mut raw: Zeroizing<[u8; 64]>) -> Result<Self, CryptoError> {
        Self::from_slice(&mut raw[..])
    }

    /// Copies a 64-byte key into protected memory and wipes `raw` in place. Prefer this over
    /// [`MaskedKey64::from_raw`] when the key is on the heap: moving an array by value can leave
    /// a copy behind on the stack.
    pub fn from_slice(raw: &mut [u8]) -> Result<Self, CryptoError> {
        if raw.len() != 64 {
            raw.zeroize();
            return Err(CryptoError::InvalidFormat("a vault key has 64 bytes".into()));
        }
        let ptr = os::alloc(PAGE);
        if ptr.is_null() {
            raw.zeroize();
            return Err(CryptoError::NotAvailable("memory for the vault key".into()));
        }
        let locked_in_ram = os::lock(ptr, PAGE);
        let mut page = KeyPage { ptr, wiped: false };
        let stored = &mut page.bytes()[STORED..STORED + 64];
        stored.copy_from_slice(raw);
        raw.zeroize();
        let encrypted_in_ram = os::protect(stored);
        let slot = std::sync::Arc::new(KeySlot {
            page: std::sync::Mutex::new(page),
            protection: KeyProtection { locked_in_ram, encrypted_in_ram },
        });
        LIVE_KEYS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(std::sync::Arc::downgrade(&slot));
        Ok(Self { slot })
    }

    /// Runs `f` with the key decrypted in its locked page, then wipes the decrypted copy.
    /// Fails if the key was wiped by a lock or cannot be decrypted.
    pub fn with_unmasked<F, R>(&self, f: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8; 64]) -> R,
    {
        let mut page = self.slot.page.lock().unwrap_or_else(|e| e.into_inner());
        if page.wiped {
            return Err(CryptoError::KeyWiped);
        }
        let encrypted = self.slot.protection.encrypted_in_ram;
        let bytes = page.bytes();
        bytes.copy_within(STORED..STORED + 64, WORK);
        let work = &mut bytes[WORK..WORK + 64];
        if encrypted && !os::unprotect(work) {
            work.zeroize();
            return Err(CryptoError::NotAvailable("decrypting the vault key in memory".into()));
        }
        let key: &[u8; 64] = (&*work).try_into().expect("64-byte window");
        let result = f(key);
        bytes[WORK..WORK + 64].zeroize();
        Ok(result)
    }

    /// Kept for callers of the earlier XOR mask. The key is encrypted by Windows with a key
    /// held by the system, so there is no mask to rotate any more.
    pub fn rotate_mask(&mut self) -> Result<(), CryptoError> {
        Ok(())
    }

    /// How the key is protected in RAM, as reported by Windows when it was stored.
    pub fn protection(&self) -> KeyProtection {
        self.slot.protection
    }
}

impl fmt::Debug for MaskedKey64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MaskedKey64([REDACTED])")
    }
}

/// String wrapper that wipes its heap allocation on drop and hides contents from `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
