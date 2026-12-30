use crate::aead::{open_block, seal_block, BLOCK_SIZE, MAX_PAYLOAD_LEN};
use crate::error::CryptoError;
use crate::kdf::{
    derive_block_keys, derive_envelope_mask, derive_root_key, derive_slot_anchor, KdfProfile,
};
use crate::model::{PastPassword, SlotKind, VaultEntrySecret, VaultIndex, VaultIndexEntry, PASSWORD_HISTORY_LEN};
use crate::ram_guard::{fill_random, random_array, MaskedKey64};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const DEFAULT_CONTAINER_BLOCKS: u32 = 2048; // 8 MiB
pub const MIN_CONTAINER_BLOCKS: u32 = 512; // 2 MiB
pub(crate) const INDEX_CHUNK_HEADER: usize = 4; // u32 next_block
const MAX_INDEX_CHUNK_DATA: usize = MAX_PAYLOAD_LEN - INDEX_CHUNK_HEADER; // 4022

/// Holds an unlocked vault slot in memory. Only the index metadata is decrypted;
/// individual entry secrets remain encrypted on disk until explicitly requested.
pub struct UnlockedVault {
    pub(crate) path: PathBuf,
    pub(crate) total_blocks: u32,
    pub(crate) slot: SlotKind,
    pub(crate) vault_identifier: [u8; 32],
    pub(crate) anchor_block: u32,
    pub(crate) index_chain: Vec<u32>,
    pub(crate) masked_root: MaskedKey64,
    pub(crate) opened_by: OpenedBy,
    /// v2 only: start (Unix seconds) of an active "Pregătire pentru actualizare" window.
    pub(crate) update_window_started: Option<u64>,
    /// v2 only: hardware maintenance done (or attempted) while opening.
    pub(crate) hardware_event: Option<crate::v2::HardwareEvent>,
    /// v2 only: slot A is, or may be, at a position that depends on the password (see `v2`).
    pub(crate) old_positions: bool,
    /// v2 only: this opening moved the vault to the new positions, or could not and why.
    pub(crate) format_renewed: Option<Result<(), String>>,
    /// BLAKE3 of the whole file as this vault last read or wrote it. A save first checks the
    /// file still has it, so a change made by another program is never overwritten blindly.
    pub(crate) disk_fingerprint: [u8; 32],
    /// Keeps other processes from opening the same file while this vault is open.
    pub(crate) _lock: crate::vault_lock::VaultLock,
    /// Opened from what a cut off save left (see `interrupted`).
    pub(crate) recovered: bool,
    pub index: VaultIndex,
}

/// Check run on a freshly written temporary file before it replaces the real one.
pub(crate) type FileCheck<'a> = &'a dyn Fn(&Path) -> Result<(), CryptoError>;

/// How an unlocked vault was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedBy {
    /// v1 container: key derived directly from password, keyfile and TPM secret.
    LegacyV1,
    /// v2 container, daily slot A: password (+ keyfile) and the hardware secret.
    Password,
    /// v2 container, recovery slot R: two of the three recovery codes.
    /// The caller must reset the authentication (and by default the codes) before normal use.
    Recovery,
}

/// Credentials used to open or initialize a container slot.
pub struct UnlockCredentials<'a> {
    pub password: &'a [u8],
    pub keyfile_hash: Option<&'a [u8; 32]>,
    pub tpm_secret: Option<&'a [u8; 32]>,
    pub profile: KdfProfile,
}

/// Parameters for creating a new Zero-Header container (single or dual-slot).
pub struct CreateContainerOptions<'a> {
    pub path: &'a Path,
    pub total_blocks: u32,
    pub hidden_creds: UnlockCredentials<'a>,
    pub decoy_creds: Option<UnlockCredentials<'a>>,
}

/// Whether an entry fits in its block.
pub fn entry_fits(entry: &VaultEntrySecret) -> bool {
    rmp_serde::to_vec(entry).map(Zeroizing::new).is_ok_and(|bytes| bytes.len() <= MAX_PAYLOAD_LEN)
}

impl UnlockedVault {
    /// Differs after every save: what was worked out from the entries is stale when it does.
    pub fn revision(&self) -> [u8; 32] {
        self.disk_fingerprint
    }

    pub fn slot(&self) -> SlotKind {
        self.slot
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn total_blocks(&self) -> u32 {
        self.total_blocks
    }

    pub fn opened_by(&self) -> OpenedBy {
        self.opened_by
    }

    /// Start (Unix seconds) of the active "Pregătire pentru actualizare" window, if any.
    /// The interface shows it for as long as it exists.
    pub fn update_window_started(&self) -> Option<u64> {
        self.update_window_started
    }

    /// What the opening did to the hardware binding (re-sealing after a boot-state change,
    /// closing the update window), or why it could not.
    pub fn hardware_event(&self) -> Option<&crate::v2::HardwareEvent> {
        self.hardware_event.as_ref()
    }

    /// Whether this opening moved the vault to positions that say nothing about the password,
    /// or why it could not (the file is then unchanged and the next opening tries again).
    pub fn format_renewed(&self) -> Option<&Result<(), String>> {
        self.format_renewed.as_ref()
    }

    /// True when slot A is, or may be, at a position that depends on the password.
    pub fn has_old_positions(&self) -> bool {
        self.old_positions
    }

    /// True for a v2 container (vault key in slots A and R).
    pub fn is_v2(&self) -> bool {
        self.index.key_layout.is_some()
    }

    /// Stable identifier derived from this slot's random salt. It is not a secret.
    pub fn vault_identifier(&self) -> [u8; 32] {
        self.vault_identifier
    }

    /// A number that grows at each save.
    pub fn version(&self) -> u64 {
        self.index.epoch
    }

    /// The same for all the copies of this vault, also after its password or format changed.
    /// It says nothing about the key it comes from.
    pub fn version_tag(&self) -> Result<[u8; 16], CryptoError> {
        self.masked_root.with_unmasked(|root| {
            let whole = blake3::derive_key("Umbra Vault 2026 the tag of the last version opened", root);
            whole[..16].try_into().expect("16 bytes")
        })
    }

    pub fn range(&self) -> (u32, u32) {
        slot_range(self.slot, self.total_blocks)
    }

    /// Kept for callers of the earlier XOR mask; the key is now encrypted by Windows.
    pub fn rotate_ram_mask(&mut self) -> Result<(), CryptoError> {
        self.masked_root.rotate_mask()
    }

    /// How the vault key is protected in RAM (page locked, encrypted while idle).
    pub fn key_protection(&self) -> crate::ram_guard::KeyProtection {
        self.masked_root.protection()
    }

    /// Lists all entry headers currently in the unlocked slot's index.
    pub fn entries(&self) -> &[VaultIndexEntry] {
        &self.index.entries
    }

    /// Returns saved folders and any legacy entry categories not yet present in the folder list.
    pub fn folder_names(&self) -> Vec<String> {
        let mut folders = self.index.folders.clone();
        for entry in &self.index.entries {
            if !entry.category.trim().is_empty()
                && !folders
                    .iter()
                    .any(|folder| folder.eq_ignore_ascii_case(&entry.category))
            {
                folders.push(entry.category.clone());
            }
        }
        folders.sort_by_key(|folder| folder.to_lowercase());
        folders
    }

    /// Creates an empty folder in the encrypted index.
    pub fn create_folder(&mut self, name: &str) -> Result<(), CryptoError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(CryptoError::InvalidFormat(
                "folder name cannot be empty".into(),
            ));
        }
        if name.chars().count() > 96 {
            return Err(CryptoError::InvalidFormat("folder name is too long".into()));
        }
        if self
            .folder_names()
            .iter()
            .any(|folder| folder.eq_ignore_ascii_case(name))
        {
            return Err(CryptoError::InvalidFormat("folder already exists".into()));
        }
        let name = name.to_owned();
        self.transact(|vault| {
            vault.index.folders.push(name);
            vault.commit_changes(Vec::new())
        })
    }

    /// Renames a folder, in one save: its name in the index and in each of its entries (which
    /// are encrypted again; nothing else in them changes). Refuses the name of another folder.
    /// Returns how many entries it holds.
    pub fn rename_folder(&mut self, from: &str, to: &str) -> Result<usize, CryptoError> {
        let (from, to) = (from.trim().to_owned(), to.trim().to_owned());
        if to.is_empty() || to.chars().count() > 96 {
            return Err(CryptoError::InvalidFormat("folder name is empty or too long".into()));
        }
        let same = |folder: &str| folder.trim().eq_ignore_ascii_case(&from);
        let names = self.folder_names();
        if !names.iter().any(|f| same(f)) {
            return Err(CryptoError::InvalidFormat("folder not found".into()));
        }
        if names.iter().any(|f| !same(f) && f.trim().to_lowercase() == to.to_lowercase()) {
            return Err(CryptoError::InvalidFormat("folder already exists".into()));
        }
        let mut entries = Vec::new();
        for header in self.index.entries.iter().filter(|e| same(&e.category)) {
            let mut entry = self.read_entry(&header.id)?;
            entry.category = to.clone();
            entries.push(entry);
        }
        let count = entries.len();
        self.transact(|vault| {
            vault.index.folders.retain(|f| !same(f));
            vault.index.folders.push(to.clone());
            let carried = vault.index.carried.folders_mut();
            carried.filter(|f| same(f)).for_each(|f| *f = to.clone());
            vault.batch_upsert_inner(entries)
        })?;
        Ok(count)
    }

    /// Deletes a folder and every entry in it, in one save. The entries' blocks are overwritten
    /// with random data. Returns how many entries were deleted.
    pub fn delete_folder(&mut self, name: &str) -> Result<usize, CryptoError> {
        let name = name.trim().to_owned();
        self.transact(|vault| {
            let mut noise = Vec::new();
            let mut kept = Vec::with_capacity(vault.index.entries.len());
            for entry in std::mem::take(&mut vault.index.entries) {
                if entry.category.trim().eq_ignore_ascii_case(&name) {
                    noise.push((entry.block_index, random_array::<BLOCK_SIZE>()?));
                } else {
                    kept.push(entry);
                }
            }
            vault.index.entries = kept;
            vault
                .index
                .folders
                .retain(|folder| !folder.trim().eq_ignore_ascii_case(&name));
            let deleted = noise.len();
            vault.commit_changes(noise)?;
            Ok(deleted)
        })
    }

    /// Runs a change of the index; when it fails, the index in memory goes back to what it was,
    /// so it never lists entries or folders the file does not hold.
    pub(crate) fn transact<T>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, CryptoError>,
    ) -> Result<T, CryptoError> {
        let before = self.index.clone();
        let result = change(self);
        if result.is_err() {
            self.index = before;
        }
        result
    }

    /// The keyed tag of a password, as the index keeps it for each entry (`reuse_tag`): the
    /// same password gives the same tag in this vault, and the tag tells nothing about it.
    pub fn password_tag(&self, password: &str) -> [u8; 16] {
        self.index.compute_reuse_tag(password)
    }

    /// About how many more entries fit in this slot: its free blocks, less those the index
    /// needs as it grows (one per ~15 entries) and a few for the writes that hide real ones.
    pub fn free_entry_capacity(&self) -> usize {
        let (start, end) = self.range();
        let free = (end - start) as usize - self.used_blocks().len();
        let usable = free.saturating_sub(4);
        usable - usable / 16
    }

    /// Decrypts a single entry's secret payload on demand and returns it.
    /// Caller should drop/zeroize the returned `VaultEntrySecret` as soon as done.
    pub fn read_entry(&self, id: &str) -> Result<VaultEntrySecret, CryptoError> {
        let meta = self
            .index
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| CryptoError::InvalidFormat(format!("entry '{id}' not found")))?;

        let block_bytes = read_block_from_file(&self.path, meta.block_index)?;
        let plaintext = self.masked_root.with_unmasked(|root| {
            let (outer, inner) = derive_block_keys(root, meta.block_index, meta.entry_epoch);
            open_block(
                &outer,
                &inner,
                meta.block_index,
                meta.entry_epoch,
                &block_bytes,
            )
        })??;

        rmp_serde::from_slice(&plaintext).map_err(|e| CryptoError::Serialization(e.to_string()))
    }

    /// The id of a new entry, `<kind>_<32 hex digits>`: [`Self::upsert_entry`] would write over
    /// the entry that already has it.
    pub fn new_id(&self, kind: &str) -> Result<String, CryptoError> {
        loop {
            let id = format!("{kind}_{}", hex::encode(random_array::<16>()?));
            if self.entries().iter().all(|e| e.id != id) {
                return Ok(id);
            }
        }
    }

    /// Encrypts and stores (or updates) a single entry in its own 4 KB block.
    pub fn upsert_entry(&mut self, entry: VaultEntrySecret) -> Result<(), CryptoError> {
        self.batch_upsert_entries(vec![entry])
    }

    /// Encrypts and stores multiple entries in a single atomic container commit
    /// (ideal for bulk KeePass/browser imports).
    pub fn batch_upsert_entries(
        &mut self,
        entries: Vec<VaultEntrySecret>,
    ) -> Result<(), CryptoError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.transact(|vault| vault.batch_upsert_inner(entries))
    }

    fn batch_upsert_inner(
        &mut self,
        entries: Vec<VaultEntrySecret>,
    ) -> Result<(), CryptoError> {
        let blocks = self.place_entries(entries)?;
        self.commit_changes(blocks)
    }

    /// Puts the entries in the index and seals their blocks; nothing is written yet.
    fn place_entries(
        &mut self,
        entries: Vec<VaultEntrySecret>,
    ) -> Result<Vec<(u32, [u8; BLOCK_SIZE])>, CryptoError> {
        let (range_start, range_end) = self.range();
        let mut used = self.used_blocks();
        let mut pending_blocks = Vec::with_capacity(entries.len());

        for mut entry in entries {
            if entry.id.is_empty() {
                return Err(CryptoError::InvalidFormat(
                    "entry id cannot be empty".into(),
                ));
            }

            let reuse_tag = self.index.compute_reuse_tag(entry.password.expose());
            let entropy = estimate_password_entropy_bits(entry.password.expose());
            let has_totp = entry.totp.is_some();

            // The history is the vault's: the stored entry's, plus its password when it changed.
            entry.password_history = match self.index.entries.iter().any(|e| e.id == entry.id) {
                true => {
                    let old = self.read_entry(&entry.id)?;
                    next_history(&old, &entry)
                }
                false => Vec::new(),
            };

            // An entry too large for its block with its history drops the oldest passwords first.
            let mut serialized = Zeroizing::new(
                rmp_serde::to_vec(&entry).map_err(|e| CryptoError::Serialization(e.to_string()))?,
            );
            while serialized.len() > MAX_PAYLOAD_LEN && !entry.password_history.is_empty() {
                entry.password_history.pop();
                serialized = Zeroizing::new(
                    rmp_serde::to_vec(&entry).map_err(|e| CryptoError::Serialization(e.to_string()))?,
                );
            }
            if serialized.len() > MAX_PAYLOAD_LEN {
                return Err(CryptoError::EntryTooLarge {
                    title: entry.title.clone(),
                    size: serialized.len(),
                    max: MAX_PAYLOAD_LEN,
                });
            }

            let existing_pos = self.index.entries.iter().position(|e| e.id == entry.id);
            let (target_block, new_entry_epoch) = if let Some(pos) = existing_pos {
                let prev = &self.index.entries[pos];
                (prev.block_index, prev.entry_epoch.saturating_add(1))
            } else {
                let blk = allocate_free_block(range_start, range_end, &used)?;
                used.insert(blk);
                (blk, 1)
            };

            let sealed_entry = self.masked_root.with_unmasked(|root| {
                let (outer, inner) = derive_block_keys(root, target_block, new_entry_epoch);
                seal_block(&outer, &inner, target_block, new_entry_epoch, &serialized)
            })??;

            let meta = VaultIndexEntry {
                id: entry.id.clone(),
                title: entry.title.clone(),
                username: entry.username.clone(),
                url: entry.url.clone(),
                category: entry.category.clone(),
                has_totp,
                block_index: target_block,
                entry_epoch: new_entry_epoch,
                created_at: entry.created_at,
                updated_at: entry.updated_at,
                estimated_entropy_bits: entropy,
                reuse_tag,
                kind: entry.kind,
                sign_in: entry.sign_in().to_owned(),
            };

            if !meta.category.trim().is_empty()
                && !self
                    .index
                    .folders
                    .iter()
                    .any(|folder| folder.eq_ignore_ascii_case(&meta.category))
            {
                self.index.folders.push(meta.category.clone());
            }

            if let Some(pos) = existing_pos {
                self.index.entries[pos] = meta;
            } else {
                self.index.entries.push(meta);
            }
            entry.password.clear();
            entry.notes.clear();
            pending_blocks.push((target_block, sealed_entry));
        }

        Ok(pending_blocks)
    }

    /// Removes an entry from the index and overwrites its block with CSPRNG noise.
    pub fn delete_entry(&mut self, id: &str) -> Result<bool, CryptoError> {
        let Some(pos) = self.index.entries.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        self.transact(|vault| {
            let removed = vault.index.entries.remove(pos);
            let noise = random_array::<BLOCK_SIZE>()?;
            vault.commit_changes(vec![(removed.block_index, noise)])?;
            Ok(true)
        })
    }

    pub(crate) fn used_blocks(&self) -> HashSet<u32> {
        let mut set = HashSet::new();
        set.insert(self.anchor_block);
        for &b in &self.index_chain {
            set.insert(b);
        }
        for e in &self.index.entries {
            set.insert(e.block_index);
        }
        set.extend(self.reserved_blocks());
        set
    }

    /// v2 key blocks that data and index blocks must never overwrite.
    pub(crate) fn reserved_blocks(&self) -> Vec<u32> {
        self.index
            .key_layout
            .map(|layout| layout.blocks().to_vec())
            .unwrap_or_default()
    }

    pub(crate) fn commit_changes(
        &mut self,
        extra_blocks: Vec<(u32, [u8; BLOCK_SIZE])>,
    ) -> Result<(), CryptoError> {
        self.commit_changes_verified(extra_blocks, None, false)
    }

    /// Writes the index plus `extra_blocks` in one atomic file replacement. With `verify`,
    /// the new file is checked before it replaces the old one; on failure nothing changes on disk.
    /// With `every_block`, every other block of this slot's region is written too: entries sealed
    /// again, free blocks filled with new noise. Which blocks changed then says nothing.
    pub(crate) fn commit_changes_verified(
        &mut self,
        mut extra_blocks: Vec<(u32, [u8; BLOCK_SIZE])>,
        verify: Option<FileCheck<'_>>,
        every_block: bool,
    ) -> Result<(), CryptoError> {
        self.index.epoch = self.index.epoch.saturating_add(1);
        let (range_start, range_end) = self.range();

        let index_bytes = Zeroizing::new(
            rmp_serde::to_vec(&self.index)
                .map_err(|e| CryptoError::Serialization(e.to_string()))?,
        );
        let chunks: Vec<&[u8]> = if index_bytes.is_empty() {
            vec![&[]]
        } else {
            index_bytes.chunks(MAX_INDEX_CHUNK_DATA).collect()
        };

        // Preserve anchor block as chain[0], allocate overflow blocks as needed.
        let mut occupied_by_entries: HashSet<u32> =
            self.index.entries.iter().map(|e| e.block_index).collect();
        occupied_by_entries.insert(self.anchor_block);
        occupied_by_entries.extend(self.reserved_blocks());
        occupied_by_entries.extend(extra_blocks.iter().map(|(b, _)| *b));

        let mut new_chain = Vec::with_capacity(chunks.len());
        new_chain.push(self.anchor_block);

        let mut temp_used = occupied_by_entries.clone();
        for i in 1..chunks.len() {
            let blk = if i < self.index_chain.len()
                && !occupied_by_entries.contains(&self.index_chain[i])
            {
                self.index_chain[i]
            } else {
                allocate_free_block(range_start, range_end, &temp_used)?
            };
            temp_used.insert(blk);
            new_chain.push(blk);
        }

        // Wipe any old overflow blocks no longer used.
        for &old_blk in &self.index_chain {
            if !new_chain.contains(&old_blk) && !occupied_by_entries.contains(&old_blk) {
                extra_blocks.push((old_blk, random_array::<BLOCK_SIZE>()?));
            }
        }

        // Seal each index chain block with epoch = 0 (fixed for index discovery) + fresh 192-bit nonce.
        for (i, chunk) in chunks.iter().enumerate() {
            let blk = new_chain[i];
            let next_blk = if i + 1 < new_chain.len() {
                new_chain[i + 1]
            } else {
                0
            };
            let mut payload = Zeroizing::new(Vec::with_capacity(INDEX_CHUNK_HEADER + chunk.len()));
            payload.extend_from_slice(&next_blk.to_le_bytes());
            payload.extend_from_slice(chunk);

            let sealed = self.masked_root.with_unmasked(|root| {
                let (outer, inner) = derive_block_keys(root, blk, 0);
                seal_block(&outer, &inner, blk, 0, &payload)
            })??;
            extra_blocks.push((blk, sealed));
        }

        // Add 2..=3 chaff writes in free blocks within this slot's region.
        let mut all_used = temp_used;
        for (b, _) in &extra_blocks {
            all_used.insert(*b);
        }
        for _ in 0..3 {
            if let Ok(chaff_blk) = allocate_free_block(range_start, range_end, &all_used) {
                all_used.insert(chaff_blk);
                extra_blocks.push((chaff_blk, random_array::<BLOCK_SIZE>()?));
            }
        }

        let mut resealed = Vec::new();
        let before = if every_block { self.read_own_file()? } else { Vec::new() };
        if every_block {
            let written: HashSet<u32> = extra_blocks.iter().map(|(b, _)| *b).collect();
            for blk in (range_start..range_end).filter(|b| !all_used.contains(b)) {
                extra_blocks.push((blk, random_array::<BLOCK_SIZE>()?));
            }
            for meta in self.index.entries.iter().filter(|e| !written.contains(&e.block_index)) {
                let (blk, epoch) = (meta.block_index, meta.entry_epoch);
                let old = block_of(&before, blk)?;
                let sealed = self.masked_root.with_unmasked(|root| {
                    let (outer, inner) = derive_block_keys(root, blk, epoch);
                    // A damaged entry stays as it is: it must not keep the keys from changing.
                    open_block(&outer, &inner, blk, epoch, old)
                        .ok()
                        .map(|plain| seal_block(&outer, &inner, blk, epoch, &plain))
                })?;
                if let Some(sealed) = sealed {
                    extra_blocks.push((blk, sealed?));
                    resealed.push((blk, epoch));
                }
            }
        }

        // Every save is read back before it replaces the file: the new index must open with
        // this vault's key and be the index just written.
        let (epoch, entry_count) = (self.index.epoch, self.index.entries.len());
        let anchor = self.anchor_block;
        let masked_root = &self.masked_root;
        let check = |tmp: &Path| -> Result<(), CryptoError> {
            if let Some(extra) = verify {
                extra(tmp)?;
            }
            let mut file = File::open(tmp)?;
            let (index, _) = masked_root.with_unmasked(|root| {
                read_index_chain(&mut file, root, anchor, range_start, range_end)
            })??;
            if index.epoch != epoch || index.entries.len() != entry_count {
                return Err(CryptoError::InvalidFormat(
                    "verification of the saved file failed: index".into(),
                ));
            }
            for &(blk, epoch) in &resealed {
                let new = read_block_from_file(tmp, blk)?;
                let old = block_of(&before, blk)?;
                let same = masked_root.with_unmasked(|root| {
                    let (outer, inner) = derive_block_keys(root, blk, epoch);
                    let open = |block| open_block(&outer, &inner, blk, epoch, block);
                    Ok::<bool, CryptoError>(*open(&new)? == *open(old)?)
                })??;
                if !same {
                    return Err(CryptoError::InvalidFormat(
                        "verification of the saved file failed: entry".into(),
                    ));
                }
            }
            Ok(())
        };
        let fingerprint =
            write_blocks_atomically(&self.path, &extra_blocks, Some(&check), &self.disk_fingerprint)?;
        self.disk_fingerprint = fingerprint;
        self.index_chain = new_chain;
        Ok(())
    }

    /// Reads the vault file, refusing it if it is no longer the file this vault last saw.
    pub(crate) fn read_own_file(&self) -> Result<Vec<u8>, CryptoError> {
        let data = fs::read(&self.path)?;
        if blake3::hash(&data).as_bytes() != &self.disk_fingerprint {
            return Err(CryptoError::ExternalChange);
        }
        Ok(data)
    }

    /// The vault file's encrypted bytes, exactly as this vault last saved them. Needs no key, so
    /// it works after the keys were wiped too.
    pub fn file_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        self.read_own_file()
    }

    /// Copies the vault file, exactly as this vault last saved it, to `dest`, which must not
    /// exist. The copy is written under a temporary name and appears only when complete.
    pub fn copy_to(&self, dest: &Path) -> Result<(), CryptoError> {
        let data = self.read_own_file()?;
        let (tmp_path, mut f) = create_temp_sibling_file(dest)?;
        let result = (|| {
            f.write_all(&data)?;
            f.sync_all()?;
            Ok::<(), CryptoError>(())
        })();
        drop(f);
        let result = result.and_then(|()| move_new_file(&tmp_path, dest));
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }
}

/// BLAKE3 of the whole file, read from its start.
pub(crate) fn fingerprint_file(file: &mut File) -> Result<[u8; 32], CryptoError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    std::io::copy(file, &mut hasher)?;
    Ok(*hasher.finalize().as_bytes())
}

/// Takes the vault's lock, then fingerprints the file it reads from.
pub(crate) fn lock_vault(path: &Path) -> Result<crate::vault_lock::VaultLock, CryptoError> {
    crate::vault_lock::acquire(path)
}

/// Replaces `dest` with the finished file `tmp` (same folder) in one step, written through to
/// the disk before returning, so a power cut leaves either the old or the new file.
pub(crate) fn replace_file(tmp: &Path, dest: &Path) -> Result<(), CryptoError> {
    Ok(crate::files::move_path(tmp, dest, true)?)
}

/// Like `replace_file`, but fails when `dest` already exists.
pub(crate) fn move_new_file(tmp: &Path, dest: &Path) -> Result<(), CryptoError> {
    Ok(crate::files::move_path(tmp, dest, false)?)
}

/// Creates a new Zero-Header container file filled with CSPRNG noise,
/// initializing the Hidden slot (and optionally the Decoy slot).
pub fn create_container(opts: CreateContainerOptions<'_>) -> Result<(), CryptoError> {
    if opts.total_blocks < MIN_CONTAINER_BLOCKS {
        return Err(CryptoError::InvalidFormat(format!(
            "container must have at least {} blocks",
            MIN_CONTAINER_BLOCKS
        )));
    }

    let total_bytes = (opts.total_blocks as usize) * BLOCK_SIZE;
    let mut blob = vec![0u8; total_bytes];
    fill_random(&mut blob)?;

    // Generate random 32-byte salts for Decoy (0..32) and Hidden (32..64).
    let decoy_salt = random_array::<32>()?;
    let hidden_salt = random_array::<32>()?;

    if let Some(ref decoy) = opts.decoy_creds {
        let mask = derive_envelope_mask(decoy.tpm_secret, decoy.keyfile_hash);
        for i in 0..32 {
            blob[i] = decoy_salt[i] ^ mask[i];
        }
        init_slot_in_buffer(
            &mut blob,
            opts.total_blocks,
            SlotKind::Decoy,
            &decoy_salt,
            decoy,
        )?;
    }

    let hidden_mask =
        derive_envelope_mask(opts.hidden_creds.tpm_secret, opts.hidden_creds.keyfile_hash);
    for i in 0..32 {
        blob[32 + i] = hidden_salt[i] ^ hidden_mask[i];
    }
    init_slot_in_buffer(
        &mut blob,
        opts.total_blocks,
        SlotKind::Hidden,
        &hidden_salt,
        &opts.hidden_creds,
    )?;

    write_new_file_verified(opts.path, &blob, None)?;
    Ok(())
}

/// Attempts to unlock a container using `creds`. Tries the Hidden slot first, then the Decoy slot,
/// without requiring any plaintext indicator on disk.
pub fn open_container(
    path: &Path,
    creds: &UnlockCredentials<'_>,
) -> Result<UnlockedVault, CryptoError> {
    open_slots(path, creds, &[SlotKind::Hidden, SlotKind::Decoy])
}

/// Opens only the Decoy slot, with the alternative password.
pub fn open_decoy(path: &Path, password: &[u8], profile: KdfProfile) -> Result<UnlockedVault, CryptoError> {
    let creds = UnlockCredentials { password, keyfile_hash: None, tpm_secret: None, profile };
    open_slots(path, &creds, &[SlotKind::Decoy])
}

fn open_slots(
    path: &Path,
    creds: &UnlockCredentials<'_>,
    slots: &[SlotKind],
) -> Result<UnlockedVault, CryptoError> {
    let lock = lock_vault(path)?;
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < (MIN_CONTAINER_BLOCKS as u64) * (BLOCK_SIZE as u64) || len % (BLOCK_SIZE as u64) != 0 {
        return Err(CryptoError::InvalidFormat(
            "invalid container size (must be block-aligned and >= 2 MiB)".into(),
        ));
    }
    let total_blocks = (len / (BLOCK_SIZE as u64)) as u32;

    let mut env_block = [0u8; BLOCK_SIZE];
    file.read_exact(&mut env_block)?;

    let mask = derive_envelope_mask(creds.tpm_secret, creds.keyfile_hash);

    for &slot in slots {
        let salt_offset = match slot {
            SlotKind::Decoy => 0,
            SlotKind::Hidden => 32,
        };
        let mut salt = [0u8; 32];
        for i in 0..32 {
            salt[i] = env_block[salt_offset + i] ^ mask[i];
        }

        let root = derive_root_key(
            creds.password,
            creds.keyfile_hash,
            creds.tpm_secret,
            &salt,
            creds.profile,
        )?;
        let (range_start, range_end) = slot_range(slot, total_blocks);
        let anchor_block = derive_slot_anchor(&root, range_start, range_end);

        if let Ok((index, index_chain)) =
            read_index_chain(&mut file, &root, anchor_block, range_start, range_end)
        {
            let vault_identifier = *blake3::hash(&salt).as_bytes();
            let masked_root = MaskedKey64::from_raw(root)?;
            let disk_fingerprint = fingerprint_file(&mut file)?;
            lock.opened();
            return Ok(UnlockedVault {
                disk_fingerprint,
                _lock: lock,
                recovered: false,
                path: path.to_path_buf(),
                total_blocks,
                slot,
                vault_identifier,
                anchor_block,
                index_chain,
                masked_root,
                opened_by: OpenedBy::LegacyV1,
                update_window_started: None,
                hardware_event: None,
                old_positions: false,
                format_renewed: None,
                index,
            });
        }
    }

    Err(CryptoError::DecryptionFailed)
}

/// Reads the hidden slot's identifier from the envelope without needing the master password.
/// The identifier is a hash of the hidden salt, which is masked by the TPM secret and keyfile.
pub fn read_container_identifier(
    path: &Path,
    tpm_secret: Option<&[u8; 32]>,
    keyfile_hash: Option<&[u8; 32]>,
) -> Result<[u8; 32], CryptoError> {
    let mut file = File::open(path)?;
    let mut envelope = [0u8; 64];
    file.read_exact(&mut envelope)?;
    let mask = derive_envelope_mask(tpm_secret, keyfile_hash);
    let mut hidden_salt = [0u8; 32];
    for (i, byte) in hidden_salt.iter_mut().enumerate() {
        *byte = envelope[32 + i] ^ mask[i];
    }
    Ok(*blake3::hash(&hidden_salt).as_bytes())
}

pub(crate) fn init_slot_in_buffer(
    blob: &mut [u8],
    total_blocks: u32,
    slot: SlotKind,
    salt: &[u8; 32],
    creds: &UnlockCredentials<'_>,
) -> Result<(), CryptoError> {
    let root = derive_root_key(
        creds.password,
        creds.keyfile_hash,
        creds.tpm_secret,
        salt,
        creds.profile,
    )?;
    let (range_start, range_end) = slot_range(slot, total_blocks);
    let anchor_block = derive_slot_anchor(&root, range_start, range_end);

    let audit_key = random_array::<32>()?;
    let index = VaultIndex::new(audit_key);
    let index_bytes = Zeroizing::new(
        rmp_serde::to_vec(&index).map_err(|e| CryptoError::Serialization(e.to_string()))?,
    );

    let mut payload = Zeroizing::new(Vec::with_capacity(INDEX_CHUNK_HEADER + index_bytes.len()));
    payload.extend_from_slice(&0u32.to_le_bytes()); // next_block = 0
    payload.extend_from_slice(&index_bytes);

    let (outer, inner) = derive_block_keys(&root, anchor_block, 0);
    let sealed = seal_block(&outer, &inner, anchor_block, 0, &payload)?;

    let offset = (anchor_block as usize) * BLOCK_SIZE;
    blob[offset..offset + BLOCK_SIZE].copy_from_slice(&sealed);
    Ok(())
}

pub(crate) fn read_index_chain(
    file: &mut File,
    root: &[u8; 64],
    anchor_block: u32,
    range_start: u32,
    range_end: u32,
) -> Result<(VaultIndex, Vec<u32>), CryptoError> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut assembled = Zeroizing::new(Vec::new());
    let mut current = anchor_block;

    loop {
        if current < range_start || current >= range_end || !visited.insert(current) {
            return Err(CryptoError::DecryptionFailed);
        }
        chain.push(current);

        let mut blk = [0u8; BLOCK_SIZE];
        file.seek(SeekFrom::Start((current as u64) * (BLOCK_SIZE as u64)))?;
        file.read_exact(&mut blk)?;

        let (outer, inner) = derive_block_keys(root, current, 0);
        let payload = open_block(&outer, &inner, current, 0, &blk)?;
        if payload.len() < INDEX_CHUNK_HEADER {
            return Err(CryptoError::DecryptionFailed);
        }

        let next_blk = u32::from_le_bytes(payload[0..4].try_into().expect("4 bytes"));
        assembled.extend_from_slice(&payload[4..]);

        if next_blk == 0 {
            break;
        }
        current = next_blk;
    }

    let index: VaultIndex =
        rmp_serde::from_slice(&assembled).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    Ok((index, chain))
}

/// Splits the container into disjoint regions `[1..split)` for Decoy and `[split..total)` for Hidden
/// so independent writes in Decoy can never overwrite Hidden entries.
pub fn slot_range(slot: SlotKind, total_blocks: u32) -> (u32, u32) {
    let split = (total_blocks / 3).max(64);
    match slot {
        SlotKind::Decoy => (1, split),
        SlotKind::Hidden => (split, total_blocks),
    }
}

pub(crate) fn allocate_free_block(
    range_start: u32,
    range_end: u32,
    used: &HashSet<u32>,
) -> Result<u32, CryptoError> {
    let span = range_end.saturating_sub(range_start);
    if span == 0 {
        return Err(CryptoError::ContainerFull);
    }

    // Random probing first to avoid sequential allocation patterns on disk.
    for _ in 0..64 {
        let r = u32::from_le_bytes(random_array::<4>()?);
        let candidate = range_start + (r % span);
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }

    // Fallback scan from random start if container is nearly full.
    let start_offset = u32::from_le_bytes(random_array::<4>()?) % span;
    for i in 0..span {
        let candidate = range_start + ((start_offset + i) % span);
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }

    Err(CryptoError::ContainerFull)
}

pub(crate) fn read_block_from_file(
    path: &Path,
    block_index: u32,
) -> Result<[u8; BLOCK_SIZE], CryptoError> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start((block_index as u64) * (BLOCK_SIZE as u64)))?;
    let mut buf = [0u8; BLOCK_SIZE];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// Writes `blocks` into a copy of the file and replaces the file with it. Refuses when the file
/// on disk no longer has `expected` as fingerprint (another program changed it). Returns the new
/// file's fingerprint.
fn block_of(data: &[u8], blk: u32) -> Result<&[u8; BLOCK_SIZE], CryptoError> {
    let start = blk as usize * BLOCK_SIZE;
    data.get(start..start + BLOCK_SIZE)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| CryptoError::InvalidFormat("block outside the container".into()))
}

fn write_blocks_atomically(
    path: &Path,
    blocks: &[(u32, [u8; BLOCK_SIZE])],
    verify: Option<FileCheck<'_>>,
    expected: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let mut data = fs::read(path)?;
    if blake3::hash(&data).as_bytes() != expected {
        return Err(CryptoError::ExternalChange);
    }
    for (blk_idx, block) in blocks {
        let start = (*blk_idx as usize) * BLOCK_SIZE;
        let target = data
            .get_mut(start..start + BLOCK_SIZE)
            .ok_or_else(|| CryptoError::InvalidFormat("block outside the container".into()))?;
        target.copy_from_slice(block);
    }
    let fingerprint = *blake3::hash(&data).as_bytes();
    let check = |tmp: &Path| -> Result<(), CryptoError> {
        if let Some(verify) = verify {
            verify(tmp)?;
        }
        // Checking takes a while: another program (one that syncs folders) may have written meanwhile.
        if blake3::hash(&fs::read(path)?).as_bytes() != expected {
            return Err(CryptoError::ExternalChange);
        }
        Ok(())
    };
    write_full_file_verified(path, &data, Some(&check))?;
    Ok(fingerprint)
}

/// Writes `data` to a temporary sibling, optionally verifies it, then renames it over `path`.
pub(crate) fn write_full_file_verified(
    path: &Path,
    data: &[u8],
    verify: Option<FileCheck<'_>>,
) -> Result<(), CryptoError> {
    write_full_file(path, data, verify, true)
}

/// Like `write_full_file_verified`, for a file that must not exist yet: one already there is
/// left as it is, and that is an error.
pub(crate) fn write_new_file_verified(
    path: &Path,
    data: &[u8],
    verify: Option<FileCheck<'_>>,
) -> Result<(), CryptoError> {
    write_full_file(path, data, verify, false)
}

fn write_full_file(
    path: &Path,
    data: &[u8],
    verify: Option<FileCheck<'_>>,
    replace: bool,
) -> Result<(), CryptoError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let (tmp_path, mut f) = create_temp_sibling_file(path)?;
    let write_result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        Ok::<(), CryptoError>(())
    })();
    drop(f);
    let write_result = write_result.and_then(|()| match verify {
        Some(check) => check(&tmp_path),
        None => Ok(()),
    });
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }

    let moved = if replace { replace_file(&tmp_path, path) } else { move_new_file(&tmp_path, path) };
    if moved.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    moved
}

pub(crate) fn create_temp_sibling_file(path: &Path) -> Result<(PathBuf, File), CryptoError> {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    for _ in 0..8 {
        let rand_hex = hex::encode(random_array::<16>()?);
        let tmp_path = path.with_file_name(format!(".{file_name}.{rand_hex}.tmp"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(CryptoError::InvalidFormat(
        "could not allocate a unique temporary file name".into(),
    ))
}

/// The history after `old` is saved as `new`: the old password goes first when it changed;
/// the new password is never also in its own history; at most `PASSWORD_HISTORY_LEN`.
fn next_history(old: &VaultEntrySecret, new: &VaultEntrySecret) -> Vec<PastPassword> {
    let current = new.password.expose();
    let mut history: Vec<PastPassword> = Vec::with_capacity(PASSWORD_HISTORY_LEN);
    let previous = old.password.expose();
    if !previous.is_empty() && previous != current {
        history.push(PastPassword {
            password: old.password.clone(),
            replaced_at: new.updated_at.max(old.updated_at),
        });
    }
    for past in &old.password_history {
        let text = past.password.expose();
        if text != current && !history.iter().any(|h| h.password.expose() == text) {
            history.push(past.clone());
        }
    }
    history.truncate(PASSWORD_HISTORY_LEN);
    history
}

/// Estimates Shannon/pool entropy bits for offline audit scoring.
pub fn estimate_password_entropy_bits(password: &str) -> u16 {
    if password.is_empty() {
        return 0;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut unique = HashSet::new();

    for ch in password.chars() {
        unique.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else {
            has_symbol = true;
        }
    }

    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    let pool = pool.max(1) as f64;
    let char_count = password.chars().count() as f64;
    let uniqueness_factor = (unique.len() as f64 / char_count).clamp(0.35, 1.0);
    let bits = (char_count * pool.log2() * uniqueness_factor).round();
    bits.clamp(0.0, u16::MAX as f64) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-13 (a): another program (a sync client) changes the vault while a save is being checked.
    #[test]
    fn a_change_made_during_a_save_is_not_lost() {
        let dir = std::env::temp_dir().join(format!("umbra_sec13a_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let before = vec![1u8; 4 * BLOCK_SIZE];
        fs::write(&path, &before).unwrap();
        let other = vec![2u8; 4 * BLOCK_SIZE];
        let meanwhile = |_: &Path| -> Result<(), CryptoError> { Ok(fs::write(&path, &other)?) };
        let got = write_blocks_atomically(&path, &[(1, [9u8; BLOCK_SIZE])], Some(&meanwhile), blake3::hash(&before).as_bytes());
        let now = fs::read(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(got, Err(CryptoError::ExternalChange)) && now == other, "the other program's version was overwritten");
    }
}
