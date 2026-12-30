//! A save that was cut off (the stick pulled out, a power loss).
//!
//! Every save is written whole in `.<name>.<32 hex>.tmp` beside the vault, checked, and only
//! then takes the vault's place. On a stick (FAT, exFAT) that last step is not one move: pulled
//! out at that moment, it can leave the vault missing or empty and the finished file beside it.
//! What is left there is only trusted once it opens with the vault's own credentials and every
//! entry in it can be read; then it becomes the vault.

use crate::aead::BLOCK_SIZE;
use crate::container::{read_index_chain, replace_file, slot_range, UnlockedVault, MIN_CONTAINER_BLOCKS};
use crate::error::CryptoError;
use crate::kdf::derive_slot_anchor;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// `.<name>.<32 hex>.tmp` next to the vault: what `create_temp_sibling_file` makes.
pub(crate) fn temp_siblings(path: &Path) -> Vec<PathBuf> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let prefix = format!(".{name}.");
    let is_ours = |file_name: &str| {
        file_name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|middle| middle.len() == 32 && middle.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    read.flatten().filter(|item| item.file_name().to_str().is_some_and(is_ours)).map(|item| item.path()).collect()
}

/// Whether the file has a size a vault can have. A cut off write leaves it missing, empty or short.
pub fn has_vault_size(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| {
        m.is_file() && m.len() >= u64::from(MIN_CONTAINER_BLOCKS) * BLOCK_SIZE as u64 && m.len() % BLOCK_SIZE as u64 == 0
    })
}

/// The files of cut off saves beside the vault at `path` that may be a whole vault, newest first.
pub fn interrupted_saves(path: &Path) -> Vec<PathBuf> {
    let mut found: Vec<_> = temp_siblings(path)
        .into_iter()
        .filter(|p| has_vault_size(p))
        .map(|p| (fs::metadata(&p).and_then(|m| m.modified()).ok(), p))
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, p)| p).collect()
}

/// Whether there is a vault at `path`, or what a cut off save left of it.
pub fn vault_present(path: &Path) -> bool {
    path.exists() || !interrupted_saves(path).is_empty()
}

/// The file that says how the vault at `path` opens: itself, or what a cut off save left.
pub fn file_to_read(path: &Path) -> PathBuf {
    if has_vault_size(path) {
        return path.to_path_buf();
    }
    interrupted_saves(path).into_iter().next().unwrap_or_else(|| path.to_path_buf())
}

impl UnlockedVault {
    /// This vault was opened from what a cut off save left: once every entry in it was read,
    /// its file takes the place of the vault at `path`, and the vault goes on from there.
    pub fn put_back(mut self, path: &Path) -> Result<UnlockedVault, CryptoError> {
        // Another Umbra may be saving this vault right now.
        let lock = crate::vault_lock::acquire(path)?;
        // From here on nobody writes in the file that is read and then moved.
        let held = crate::files::open_unwritten(&self.path)?;
        for header in &self.index.entries {
            self.read_entry(&header.id)?;
        }
        self.read_own_file()?;
        replace_file(&self.path, path)?;
        drop(held);
        lock.opened();
        self._lock = lock;
        self.path = path.to_path_buf();
        self.recovered = true;
        Ok(self)
    }

    /// Whether the file at `path` still is this vault, whole: then it is the newer one, with
    /// another password or other codes, and what a cut off save left must not take its place.
    pub fn is_whole_at(&self, path: &Path) -> bool {
        let whole = || -> Result<bool, CryptoError> {
            let mut file = File::open(path)?;
            let mut start = [0u8; BLOCK_SIZE];
            file.read_exact(&mut start)?;
            let blocks = u32::try_from(file.metadata()?.len() / BLOCK_SIZE as u64).unwrap_or(0);
            if blocks < MIN_CONTAINER_BLOCKS || start.iter().all(|b| *b == start[0]) {
                return Ok(false);
            }
            let (from, to) = slot_range(self.slot, blocks);
            self.masked_root.with_unmasked(|root| {
                read_index_chain(&mut file, root, derive_slot_anchor(root, from, to), from, to).is_ok()
            })
        };
        whole().unwrap_or(false)
    }

    /// Whether the vault was put back from a cut off save when it was opened.
    pub fn was_put_back(&self) -> bool {
        self.recovered
    }
}
