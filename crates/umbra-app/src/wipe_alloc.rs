//! Etapa C: every heap block the application frees is overwritten with zeros first.
//!
//! The GUI library makes copies of what is typed and shown (undo history, input events, text
//! layout, temporary strings) and frees them without wiping. Instead of chasing each copy, the
//! process allocator wipes every block on release, and on reallocation wipes the old block
//! after copying it. A secret then stays in memory only while something still uses it.

use std::alloc::{GlobalAlloc, Layout, System};

pub struct WipingAllocator;

/// Overwrites `len` bytes at `ptr`. `black_box` makes the zeros observable, so the compiler
/// cannot drop the write as a store to memory that is about to be freed.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    std::ptr::write_bytes(ptr, 0, len);
    std::hint::black_box(ptr);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

unsafe impl GlobalAlloc for WipingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        wipe(ptr, layout.size());
        System.dealloc(ptr, layout)
    }

    /// Never grows or moves a block in place through the system allocator, which would free
    /// the old copy unwiped: a new block is taken, the data copied, the old one wiped.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
        let new_ptr = System.alloc(new_layout);
        if !new_ptr.is_null() {
            std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
            self.dealloc(ptr, layout);
        }
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use umbra_win::memscan::count_secret_in_own_memory;

    /// A secret of letters, made on the heap only, and the inverse that finds it.
    fn heap_secret() -> (String, Vec<u8>) {
        let mut bytes = vec![0u8; 40];
        umbra_crypto::fill_random(&mut bytes).unwrap();
        bytes.iter_mut().for_each(|b| *b = b'a' + (*b % 26));
        let inverse = bytes.iter().map(|b| !b).collect();
        (String::from_utf8(bytes).unwrap(), inverse)
    }

    #[test]
    fn freed_and_reallocated_strings_leave_no_copy() {
        let (mut secret, inverse) = heap_secret();
        assert_eq!(count_secret_in_own_memory(&inverse), 1, "the search does not see the secret");

        // Growing the string moves it: the old block must not keep a copy.
        secret.push_str(&"x".repeat(64 * 1024));
        assert_eq!(count_secret_in_own_memory(&inverse), 1, "a reallocation left a copy");

        drop(secret);
        assert_eq!(count_secret_in_own_memory(&inverse), 0, "a freed string left a copy");
    }
}
