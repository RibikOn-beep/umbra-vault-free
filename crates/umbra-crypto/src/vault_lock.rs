//! One writer per vault file (Etapa E).
//!
//! An open vault holds `.<name>.lock` next to its file, opened without sharing and deleted by
//! Windows when the last handle closes (also when the process dies). A second Umbra process that
//! tries to open the same vault gets `CryptoError::VaultInUse` before any key derivation or TPM
//! attempt. Inside one process the lock is shared: the code there coordinates its own vaults
//! (migration reopens the file it is replacing).
//!
//! The first time the vault opens under a lock, the temporary files a save that was cut off
//! (power loss, crash) left next to it are removed: nobody else can be writing them now, and the
//! vault itself is good. Before that they stay, since one of them may be the only whole copy
//! (see `interrupted`).

use crate::error::CryptoError;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};

/// Held by an `UnlockedVault` for as long as it lives.
#[derive(Clone)]
pub(crate) struct VaultLock {
    _held: Option<Arc<LockFile>>,
}

impl VaultLock {
    /// The vault under this lock was opened: what cut off saves left beside it can go.
    pub(crate) fn opened(&self) {
        if let Some(held) = self._held.as_ref().filter(|h| !h.cleaned.swap(true, Relaxed)) {
            for path in crate::interrupted::temp_siblings(&held.vault) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

struct LockFile {
    _file: File,
    vault: PathBuf,
    cleaned: AtomicBool,
}

static HELD: Mutex<Vec<(PathBuf, Weak<LockFile>)>> = Mutex::new(Vec::new());

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Name of the lock file of `path`, in the same folder.
pub(crate) fn lock_path_for(path: &Path) -> PathBuf {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    path.with_file_name(format!(".{name}.lock"))
}

/// Takes the lock of the vault at `path` (whose folder must exist).
///
/// A folder where no lock file can be made (read-only media) gives a vault without a lock:
/// it can be read, and saving fails there anyway.
pub(crate) fn acquire(path: &Path) -> Result<VaultLock, CryptoError> {
    let key = match (fs::canonicalize(path), path.parent(), path.file_name()) {
        (Ok(key), _, _) => key,
        // Missing after a save that was cut off: the place where it will be put back.
        (Err(_), Some(dir), Some(name)) if !dir.as_os_str().is_empty() => fs::canonicalize(dir)?.join(name),
        (Err(error), _, _) => return Err(error.into()),
    };
    let mut held = HELD.lock().unwrap_or_else(|p| p.into_inner());
    held.retain(|(_, weak)| weak.strong_count() > 0);
    if let Some(existing) = held.iter().find(|(p, _)| *p == key).and_then(|(_, w)| w.upgrade()) {
        return Ok(VaultLock {
            _held: Some(existing),
        });
    }

    let lock_path = lock_path_for(&key);
    let mut tries = 0;
    let file = loop {
        match open_exclusive(&lock_path) {
            Ok(file) => break Some(file),
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                return Err(CryptoError::VaultInUse)
            }
            // A lock file still being deleted by a process that just closed it.
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED) && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => break None,
        }
    };
    let Some(file) = file else {
        return Ok(VaultLock { _held: None });
    };
    let lock = Arc::new(LockFile { _file: file, vault: key.clone(), cleaned: AtomicBool::new(false) });
    held.push((key, Arc::downgrade(&lock)));
    Ok(VaultLock { _held: Some(lock) })
}

#[cfg(windows)]
fn open_exclusive(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(0)
        .attributes(FILE_ATTRIBUTE_HIDDEN)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
}

#[cfg(not(windows))]
fn open_exclusive(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}
