//! Moving finished files into place (see `umbra_crypto::files`).

use std::io;
use std::path::{Component, Path, Prefix};
use umbra_crypto::files::move_path;
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

/// Moves a same-volume staged file or folder to a new name, failing if the destination exists.
pub fn move_file_no_replace(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, false)
}

/// Atomically replaces a destination file with a staged same-volume file.
pub fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, true)
}

/// Whether the place is on another computer or a network drive (`\\\\server\\share` or a mapped
/// letter). Only the path and the kind of the drive are looked at, so it never waits for the network.
pub fn is_on_network(path: &Path) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else { return false };
    match prefix.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
            // SAFETY: `root` is a valid text that ends in 0.
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
        }
        _ => false,
    }
}

const DRIVE_REMOTE: u32 = 4;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_on_the_network_is_told_from_one_on_this_computer() {
        for path in [r"\\server\acte", r"\\server\acte\Date\vault.dat", r"\\?\UNC\server\acte\Date"] {
            assert!(is_on_network(Path::new(path)), "{path}");
        }
        let here = std::env::temp_dir();
        assert!(!is_on_network(&here));
        assert!(!is_on_network(&here.canonicalize().unwrap()));
        assert!(!is_on_network(Path::new(r"Date\vault.dat")));
        assert!(!is_on_network(Path::new("")));
    }
}
