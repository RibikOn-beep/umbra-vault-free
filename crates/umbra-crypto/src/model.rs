use crate::ram_guard::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Which logical vault slot inside the Zero-Header container is being accessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotKind {
    /// Plausible decoy vault residing in the lower block region `[1 .. split)`.
    Decoy,
    /// Primary hidden vault residing in the upper block region `[split .. total)`.
    Hidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Default for TotpAlgorithm {
    fn default() -> Self {
        Self::Sha1
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret_base32: SecretString,
    #[zeroize(skip)]
    pub issuer: String,
    #[zeroize(skip)]
    pub digits: u32,
    #[zeroize(skip)]
    pub period: u64,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret_base32: SecretString::default(),
            issuer: String::new(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    pub is_secret: bool,
}

/// What an entry holds. The fields of each kind other than a login live in `custom_fields`,
/// under the names the application gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EntryKind {
    /// An account: user, password, address, 2FA code. Every entry saved before kinds existed.
    #[default]
    Login,
    /// Only a title and secret text.
    Note,
    Card,
    Identity,
    Wifi,
    /// The password of an encrypted file.
    File,
    /// A bank account: IBAN, bank, SWIFT.
    Bank,
    /// A server reached by SSH or RDP: host, port, user, password, key.
    Server,
}

/// The custom field that says how the person signs in on a site when not with a password of its
/// own: "Google", "Facebook"… The entry then has no password, and its user is the address used.
pub const SIGN_IN_FIELD: &str = n!("Intru cu");

/// The start of the name of a custom field that holds an attached file.
pub const ATTACHMENT_FIELD: &str = "Atașament: ";

/// How many earlier passwords an entry keeps.
pub const PASSWORD_HISTORY_LEN: usize = 5;

/// An earlier password of an entry, kept encrypted in the entry's own block.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PastPassword {
    pub password: SecretString,
    /// When it stopped being the entry's password (Unix seconds).
    #[zeroize(skip)]
    pub replaced_at: i64,
}

/// Full entry stored inside its own dedicated 4 KB encrypted block.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntrySecret {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: SecretString,
    pub url: String,
    pub category: String,
    pub notes: SecretString,
    pub totp: Option<TotpConfig>,
    pub custom_fields: Vec<CustomField>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The earlier passwords, newest first, at most `PASSWORD_HISTORY_LEN`. Kept by the vault
    /// itself when an entry is saved with a new password; what a caller puts here is ignored
    /// (see `UnlockedVault::batch_upsert_entries`). Absent in entries saved before it existed.
    #[serde(default)]
    pub password_history: Vec<PastPassword>,
    /// Absent in entries saved before kinds existed: those are logins.
    #[serde(default)]
    #[zeroize(skip)]
    pub kind: EntryKind,
}

impl VaultEntrySecret {
    /// "Google" for a site entered with a Google account; empty for one with its own password.
    pub fn sign_in(&self) -> &str {
        self.custom_fields.iter().find(|f| f.name == SIGN_IN_FIELD).map_or("", |f| f.value.expose())
    }
}

/// Lightweight entry header stored in the vault's encrypted index.
/// Contains zero plaintext secrets; `reuse_tag` allows offline duplicate detection
/// without decrypting individual entry blocks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIndexEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub category: String,
    pub has_totp: bool,
    pub block_index: u32,
    pub entry_epoch: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub estimated_entropy_bits: u16,
    pub reuse_tag: [u8; 16],
    #[serde(default)]
    pub kind: EntryKind,
    /// `VaultEntrySecret::sign_in`; absent in vaults saved before it existed.
    #[serde(default)]
    pub sign_in: String,
}

/// Encrypted index structure anchored at the slot's pseudo-random block coordinate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIndex {
    pub version: u8,
    pub epoch: u64,
    /// Random per-slot key used solely to compute `reuse_tag` for offline duplicate audits.
    pub audit_key: [u8; 32],
    /// Continuation blocks if the index outgrows a single 4 KB block.
    pub overflow_blocks: Vec<u32>,
    pub entries: Vec<VaultIndexEntry>,
    /// Persistent folder names, including folders that currently contain no entries.
    #[serde(default)]
    pub folders: Vec<String>,
    /// Positions of the v2 key blocks (sealed object, daily slot, recovery slot).
    /// `None` for v1 vaults. Kept here so data blocks are never allocated over them.
    #[serde(default)]
    pub key_layout: Option<KeyLayout>,
    /// A v2 recovery code set was written but the user has not yet confirmed noting it down.
    /// The application then shows a new set before anything else (design document, 7.2).
    #[serde(default)]
    pub recovery_unconfirmed: bool,
    /// Written only when there is something in it. Stays the last field.
    #[serde(default, skip_serializing_if = "crate::carried::Carried::is_empty")]
    pub carried: crate::carried::Carried,
}

/// Where the v2 key material of the main vault lives inside the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLayout {
    /// Block holding the hardware record (sealed object, KDF profile), masked with the salt.
    pub hw_block: u32,
    /// Daily authentication slot A: the vault key encrypted under password + hardware secret.
    pub auth_block: u32,
    /// Recovery slot R: the vault key encrypted under the secret rebuilt from 2 of 3 codes.
    pub recovery_block: u32,
}

impl KeyLayout {
    pub fn blocks(&self) -> [u32; 3] {
        [self.hw_block, self.auth_block, self.recovery_block]
    }
}

impl VaultIndex {
    pub fn new(audit_key: [u8; 32]) -> Self {
        Self {
            version: 1,
            epoch: 1,
            audit_key,
            overflow_blocks: Vec::new(),
            entries: Vec::new(),
            folders: Vec::new(),
            key_layout: None,
            recovery_unconfirmed: false,
            carried: Default::default(),
        }
    }

    pub fn compute_reuse_tag(&self, password: &str) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new_keyed(&self.audit_key);
        hasher.update(password.as_bytes());
        hasher.finalize().as_bytes()[0..16]
            .try_into()
            .expect("16 bytes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With nothing carried the index has its eight fields.
    #[test]
    fn an_index_with_nothing_carried_has_eight_fields() {
        let index = VaultIndex::new([1; 32]);
        let bytes = rmp_serde::to_vec(&index).unwrap();
        assert_eq!(bytes[0], 0x98);
        assert!(rmp_serde::from_slice::<VaultIndex>(&bytes).unwrap().carried.is_empty());
    }

    /// An index line saved before `sign_in` existed is one value shorter: it still opens.
    #[test]
    fn an_index_line_without_sign_in_still_opens() {
        let old = ("e_1", "Canva", "ion", "https://canva.com", "General", false, 7u32, 1u64, 10i64, 20i64, 90u16, [3u8; 16], EntryKind::Login);
        let bytes = rmp_serde::to_vec(&old).unwrap();
        let line: VaultIndexEntry = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!((line.title.as_str(), line.block_index, line.sign_in.as_str()), ("Canva", 7, ""));
    }
}
