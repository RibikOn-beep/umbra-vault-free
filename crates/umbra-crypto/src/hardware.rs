//! Interface between the v2 container format and a hardware sealing device (TPM 2.0).
//!
//! The container only stores the sealed objects the device returns; the device itself decides
//! whether the authorization value is right and whether the machine state still matches.
//! The real TPM implementation lives in `umbra-win` (`Tpm2Sealer`); tests use an in-memory
//! stand-in.

use thiserror::Error;
use zeroize::Zeroizing;

/// Identifier stored in the container for "no hardware binding".
pub const HW_KIND_NONE: u8 = 0;
/// Identifier stored in the container for a TPM 2.0 sealed object (Calea 2).
pub const HW_KIND_TPM2: u8 = 1;

/// Why a hardware device refused to seal or unseal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HwError {
    /// The authorization value (derived from the password) is wrong. The device counted it.
    #[error("hardware rejected the authorization value")]
    AuthFailed,
    /// The machine's boot state no longer matches the sealing policy (PCR7 changed).
    /// The device refuses before checking the authorization value, so nothing is counted.
    #[error("boot state changed since the secret was sealed")]
    BootStateChanged,
    /// The device is in dictionary-attack lockout and refuses all authorizations for now.
    #[error("hardware is in dictionary-attack lockout")]
    Lockout,
    /// The sealed object cannot be loaded: another device, a cleared TPM or damaged data.
    #[error("sealed object belongs to another device or is damaged")]
    ForeignOrDamaged,
    /// The device is missing or cannot be reached.
    #[error("hardware unavailable: {0}")]
    Unavailable(String),
}

/// What the device checks before it releases a sealed secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealPolicy {
    /// The authorization value and the current boot state (PCR7). The normal case.
    BootStateAndAuth,
    /// Only the authorization value, still under the dictionary-attack counter. Used for the
    /// temporary object of "Pregătire pentru actualizare", which must survive a PCR7 change.
    AuthOnly,
}

/// A device able to keep a 32-byte secret that it releases only for the right authorization.
pub trait HardwareSealer {
    /// Identifier written into the container (`HW_KIND_*`).
    fn kind_id(&self) -> u8;

    /// Seals `secret` so that only this device, given `auth` (and, with
    /// `SealPolicy::BootStateAndAuth`, in the current boot state), releases it.
    /// Returns the opaque sealed object to be stored in the container.
    fn seal(&self, auth: &[u8; 32], secret: &[u8; 32], policy: SealPolicy)
        -> Result<Vec<u8>, HwError>;

    /// Releases the secret from a sealed object produced by `seal` on this device.
    fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError>;

    /// A number that changes at every full restart of the machine (the TPM `resetCount`).
    /// Sleep and hibernation do not change it.
    fn boot_counter(&self) -> Result<u32, HwError>;
}
