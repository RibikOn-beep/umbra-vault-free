//! The allocator of `umbra.exe` (see `umbra_win::wipe_alloc`), and its checks.

pub use umbra_win::WipingAllocator;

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
