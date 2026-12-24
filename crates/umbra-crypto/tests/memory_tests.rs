//! Etapa H3: the vault key is not in clear in this process's memory while the vault is open,
//! and a lock wipes it. One test only: `wipe_all_keys` acts on the whole process, so it must
//! not run beside other tests that hold keys.

#![cfg(windows)]

use std::mem::{size_of, zeroed};
use umbra_crypto::{fill_random, wipe_all_keys, CryptoError, MaskedKey64};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Counts the places in this process's readable memory that hold the secret whose bitwise
/// inverse is `inverse`. The secret itself is never rebuilt in clear by the scan.
fn count_in_memory(inverse: &[u8]) -> usize {
    let n = inverse.len();
    let mut buf = vec![0u8; 1 << 20];
    let mut count = 0;
    let mut addr = 0usize;
    loop {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let got = unsafe {
            VirtualQuery(addr as *const _, &mut info, size_of::<MEMORY_BASIC_INFORMATION>())
        };
        if got == 0 {
            break;
        }
        let base = info.BaseAddress as usize;
        let size = info.RegionSize;
        let readable = info.State == MEM_COMMIT
            && info.Protect != 0
            && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0;
        // Skip the scan buffer itself: it only ever holds copies of other memory.
        let is_buf = (base..base + size).contains(&(buf.as_ptr() as usize));
        if readable && !is_buf {
            let mut offset = 0;
            while offset < size {
                let want = (size - offset).min(buf.len());
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        GetCurrentProcess(),
                        (base + offset) as *const _,
                        buf.as_mut_ptr().cast(),
                        want,
                        &mut read,
                    )
                };
                if ok != 0 && read >= n {
                    let first = !inverse[0];
                    let mut i = 0;
                    while i + n <= read {
                        if buf[i] == first && (1..n).all(|j| !buf[i + j] == inverse[j]) {
                            count += 1;
                        }
                        i += 1;
                    }
                }
                // Overlap so a secret crossing two chunks is still seen.
                offset += if want > n { want - (n - 1) } else { want };
            }
        }
        match base.checked_add(size) {
            Some(next) if next > addr => addr = next,
            _ => break,
        }
    }
    buf.iter_mut().for_each(|b| *b = 0);
    count
}

#[test]
fn vault_key_is_not_in_clear_in_memory_and_a_lock_wipes_it() {
    let mut key = Box::new([0u8; 64]);
    fill_random(&mut key[..]).unwrap();
    let inverse: Vec<u8> = key.iter().map(|b| !b).collect();

    // The scan works: the key in clear on the heap is found.
    assert!(count_in_memory(&inverse) >= 1, "the scan does not find a key held in clear");

    let held = MaskedKey64::from_slice(&mut key[..]).unwrap();
    assert!(key.iter().all(|&b| b == 0), "the source buffer was not wiped");
    let protection = held.protection();
    assert!(protection.locked_in_ram && protection.encrypted_in_ram, "{protection:?}");
    assert_eq!(count_in_memory(&inverse), 0, "the key is in clear while held");

    // Using the key decrypts it only for the operation.
    let first = held.with_unmasked(|k| k[0] ^ 0x5A).unwrap();
    assert_eq!(first, !inverse[0] ^ 0x5A);
    assert_eq!(count_in_memory(&inverse), 0, "the key stays in clear after use");

    // A session lock wipes every key, even one owned elsewhere.
    assert_eq!(wipe_all_keys(), 1);
    assert!(matches!(held.with_unmasked(|_| ()), Err(CryptoError::KeyWiped)));
}
