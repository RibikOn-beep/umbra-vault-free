//! Moving finished files into place (see `umbra_crypto::files`).

use std::io;
use std::path::Path;
use umbra_crypto::files::move_path;

/// Moves a same-volume staged file or folder to a new name, failing if the destination exists.
pub fn move_file_no_replace(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, false)
}

/// Atomically replaces a destination file with a staged same-volume file.
pub fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, true)
}
