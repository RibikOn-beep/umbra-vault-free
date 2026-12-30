//! Moving finished files into place, without following links and without replacing by mistake.

use std::io;
use std::path::Path;

/// A path as Windows takes it. Beyond the old limit of 260 characters it needs the `\\?\` form,
/// which the standard library adds for its own calls only.
#[cfg(windows)]
pub fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    const LONG: usize = 240;
    let plain: Vec<u16> = path.as_os_str().encode_wide().collect();
    let full: Vec<u16> = match std::path::absolute(path) {
        Ok(full) => full.as_os_str().encode_wide().collect(),
        Err(_) => plain.clone(),
    };
    let starts = |text: &str| full.starts_with(&text.encode_utf16().collect::<Vec<_>>());
    let mut out: Vec<u16> = if full.len() < LONG || starts(r"\\?\") || starts(r"\\.\") {
        plain
    } else if starts(r"\\") {
        r"\\?\UNC\".encode_utf16().chain(full[2..].iter().copied()).collect()
    } else {
        r"\\?\".encode_utf16().chain(full).collect()
    };
    out.push(0);
    out
}

/// Opens a file to read, so that until it is closed nobody can write in it. It can still be moved.
pub(crate) fn open_unwritten(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_DELETE: u32 = 4;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    }
    options.read(true).open(path)
}

/// Moves a file or folder to a new name on the same disk, written through before returning.
/// With `replace` a file already there is replaced in one step; without, that is an error
/// (`AlreadyExists`).
#[cfg(windows)]
pub fn move_path(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let (from, to) = (wide_path(from), wide_path(to));
    let flags = if replace { MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH } else { MOVEFILE_WRITE_THROUGH };
    match unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Writes a file whole: beside its place first, then over the old one, so a full disk or a
/// stop halfway leaves the old one as it was.
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut beside = path.as_os_str().to_owned();
    beside.push(".nou");
    let beside = std::path::PathBuf::from(beside);
    let written = std::fs::File::create(&beside)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .and_then(|()| move_path(&beside, path, true));
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written
}

#[cfg(not(windows))]
pub fn move_path(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    if !replace && to.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    std::fs::rename(from, to)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// UV-13: a write that fails leaves the old file whole, and nothing beside it.
    #[test]
    fn a_file_is_replaced_whole_or_not_at_all() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("umbra_replace_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("setari.json");
        replace_file(&path, b"unu").unwrap();
        replace_file(&path, b"doi").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"doi");
        // Another program holds it: it cannot be replaced.
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
        assert!(replace_file(&path, b"trei").is_err());
        drop(held);
        assert_eq!(std::fs::read(&path).unwrap(), b"doi");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn long_paths_get_the_long_form_and_short_ones_stay() {
        let text = |p: &str| String::from_utf16(&wide_path(Path::new(p))).unwrap();
        assert_eq!(text(r"C:\a\b.txt"), "C:\\a\\b.txt\0");
        let long = "x".repeat(250);
        assert_eq!(text(&format!(r"C:\a\{long}")), format!("\\\\?\\C:\\a\\{long}\0"));
        assert_eq!(text(&format!(r"\\srv\loc\{long}")), format!("\\\\?\\UNC\\srv\\loc\\{long}\0"));
        assert_eq!(text(&format!(r"\\?\C:\{long}")), format!("\\\\?\\C:\\{long}\0"));
    }

    #[test]
    fn a_move_replaces_only_when_told_to() {
        let dir = std::env::temp_dir().join(format!("umbra_move_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A path beyond the old limit too.
        for name in ["scurt".to_string(), "l".repeat(250)] {
            let (a, b) = (dir.join("a"), dir.join(name));
            std::fs::write(&a, "nou").unwrap();
            std::fs::write(&b, "vechi").unwrap();
            assert_eq!(move_path(&a, &b, false).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&b).unwrap(), b"vechi");
            move_path(&a, &b, true).unwrap();
            assert_eq!(std::fs::read(&b).unwrap(), b"nou");
            assert!(!a.exists());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
