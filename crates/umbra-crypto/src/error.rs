use crate::hardware::HwError;
use thiserror::Error;

/// Errors returned by `umbra-crypto` operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS random number generator failure")]
    RngFailure,

    #[error("Key derivation failed: {0}")]
    KdfFailure(String),

    #[error("Authentication or decryption failed (wrong credentials or tampered block)")]
    DecryptionFailed,

    #[error("Invalid block or container format: {0}")]
    InvalidFormat(String),

    #[error("{}", t!("Seiful e plin: nu mai are loc pentru elemente noi"))]
    ContainerFull,

    #[error("{}", tf!("Elementul „{title}” e prea mare: are {size} octeți, iar într-un element încap {max}. Nu s-a salvat nimic."))]
    EntryTooLarge { title: String, size: usize, max: usize },

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Shamir secret sharing error: {0}")]
    ShamirError(String),

    #[error("Not a v2 container (or wrong keyfile)")]
    NotFormatV2,

    #[error("This vault is bound to a hardware device that was not provided")]
    HardwareRequired,

    #[error("Hardware device: {0}")]
    Hardware(#[from] HwError),

    #[error("Operation not available: {0}")]
    NotAvailable(String),

    #[error("Boot state changed and the update window has expired; use the recovery codes")]
    UpdateWindowExpired,

    #[error("Recovery code {0} does not belong to this vault")]
    RecoveryCodeRejected(usize),

    #[error("Recovery code cannot be read: {0}")]
    RecoveryCodeUnreadable(crate::recovery_code::CodeReadError),

    #[error("Recovery codes must be two different codes from the same set")]
    RecoveryCodesMismatch,

    #[error("The vault was locked: its key has been wiped from memory")]
    KeyWiped,

    #[error("{}", t!("Seiful e deja deschis în altă fereastră Umbra sau în linia de comandă. Închide-l acolo, apoi încearcă din nou."))]
    VaultInUse,

    #[error("{}", t!("Fișierul seifului a fost schimbat de alt program de când l-ai deschis, așa că Umbra nu a scris peste el și modificarea nu s-a salvat. Blochează seiful și deschide-l din nou."))]
    ExternalChange,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
