//! Searches this process's own memory for a secret, for the tests of Etapele C and H3.

use std::mem::{size_of, zeroed};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Counts the places in this process's readable memory that hold the secret whose bitwise
/// inverse is `inverse`. The secret itself is never rebuilt in clear by the search.
pub fn count_secret_in_own_memory(inverse: &[u8]) -> usize {
    let n = inverse.len();
    if n == 0 {
        return 0;
    }
    // One search at a time: the buffer of another one may hold a copy of the secret, which would
    // be counted too.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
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
        // Skip the search buffer itself: it only ever holds copies of other memory.
        let is_buf = (base..base + size).contains(&(buf.as_ptr() as usize));
        if readable && !is_buf {
            let mut offset = 0;
            while offset < size {
                let want = (size - offset).min(buf.len());
                let mut read = 0usize;
                let mut ok = unsafe {
                    ReadProcessMemory(
                        GetCurrentProcess(),
                        (base + offset) as *const _,
                        buf.as_mut_ptr().cast(),
                        want,
                        &mut read,
                    )
                };
                if ok == 0 {
                    // Another thread freed a part of it meanwhile: page by page, so the rest is
                    // still searched. What cannot be read counts as zeros.
                    for (i, page) in buf[..want].chunks_mut(4096).enumerate() {
                        let mut got = 0usize;
                        let page_ok = unsafe {
                            ReadProcessMemory(
                                GetCurrentProcess(),
                                (base + offset + i * 4096) as *const _,
                                page.as_mut_ptr().cast(),
                                page.len(),
                                &mut got,
                            )
                        };
                        if page_ok == 0 {
                            page.fill(0);
                        }
                    }
                    read = want;
                    ok = 1;
                }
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
                // Overlap, so a secret crossing two chunks is still seen.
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
