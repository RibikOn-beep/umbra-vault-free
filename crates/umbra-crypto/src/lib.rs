#[macro_use]
extern crate umbra_lang;

pub mod aead;
pub mod carried;
pub mod container;
pub mod error;
pub mod files;
pub mod hardware;
pub mod kdf;
pub mod model;
pub mod ram_guard;
pub mod recovery_code;
mod interrupted;
pub mod shamir;
pub mod v2;
mod vault_lock;

pub use container::entry_fits;
pub use container::{
    create_container, estimate_password_entropy_bits, open_container, open_decoy, read_container_identifier, CreateContainerOptions, OpenedBy,
    UnlockCredentials, UnlockedVault, DEFAULT_CONTAINER_BLOCKS, MIN_CONTAINER_BLOCKS,
};
pub use error::CryptoError;
pub use hardware::{HardwareSealer, HwError, SealPolicy, HW_KIND_NONE, HW_KIND_TPM2};
pub use interrupted::{file_to_read, has_vault_size, interrupted_saves, vault_present};
pub use kdf::{hash_keyfile, KdfProfile};
pub use model::{
    CustomField, EntryKind, KeyLayout, PastPassword, SlotKind, TotpAlgorithm, TotpConfig, VaultEntrySecret,
    VaultIndex, VaultIndexEntry, PASSWORD_HISTORY_LEN,
};
pub use ram_guard::{
    fill_random, random_array, wipe_all_keys, KeyProtection, MaskedKey64, SecretString,
};
pub use recovery_code::{CodeReadError, RECOVERY_CODE_GROUPS, RECOVERY_GROUP_LEN};
pub use shamir::{combine_shares, split_secret, RecoveryShare};
pub use v2::{
    binding_v2, create_container_v2, hardware_kind_v2, migrate_v1_to_v2, open_container_v2, open_container_v2_at,
    old_format_copies, open_with_recovery, AuthCredentials, CreateV2Options, HardwareEvent, RecoveryCode, RecoveryKit,
    UPDATE_WINDOW_SECONDS,
};
#[cfg(feature = "test-kdf")]
pub use v2::write_old_positions;
