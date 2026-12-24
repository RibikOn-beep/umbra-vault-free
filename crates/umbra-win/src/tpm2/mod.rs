//! Lăcătul TPM, Faza 2: the TPM 2.0 module of the v2 container (Calea 2).
//!
//! Talks to the TPM directly through TPM Base Services, without administrator rights and
//! without any key stored in the Windows profile:
//! - the secret is sealed in a TPM object under the Windows storage key (SRK `0x81000001`),
//!   with `fixedTPM` + `fixedParent` (it cannot leave this chip) and no `noDA` (wrong
//!   authorizations are counted by the dictionary-attack logic);
//! - the policy is PolicyPCR(PCR7) + PolicyAuthValue, or PolicyAuthValue alone for the temporary
//!   object of "Pregătire pentru actualizare";
//! - the secret and its authorization enter the TPM encrypted (salted session, AES-128-CFB) and
//!   leave it encrypted under a key that includes the authorization; every response HMAC is
//!   checked;
//! - nothing persistent is created in the TPM: objects and sessions are flushed after each use.
//!
//! The sealed object returned to the container is `version ‖ policy ‖ TPM2B private ‖
//! TPM2B public` (about 240 bytes).

mod commands;
mod host;
mod tbs;
mod wire;

use commands::{
    create_sealed, flush, get_tpm_properties, load, pcr_read, pcr_selection, policy_auth_only,
    policy_pcr_and_auth, policy_session, read_clock, read_public, trial_policy_pcr_and_auth,
    unseal, PublicInfo, TpmError, ALG_RSA, BOOT_STATE_PCR, RC_PCR_CHANGED, SRK,
};
use host::sha256;
use tbs::Tbs;
use umbra_crypto::{HardwareSealer, HwError, SealPolicy, HW_KIND_TPM2};
use wire::{R, W};
use zeroize::Zeroizing;

const BLOB_VERSION: u8 = 1;
const BLOB_BOOT_BOUND: u8 = 1;
const BLOB_AUTH_ONLY: u8 = 2;

// TPM_PT_* properties (TPM_PT_VAR group).
const PT_PERMANENT: u32 = 0x200;
const PT_LOCKOUT_COUNTER: u32 = 0x20E;
const PT_MAX_AUTH_FAIL: u32 = 0x20F;
const PT_LOCKOUT_INTERVAL: u32 = 0x210;
const PT_LOCKOUT_RECOVERY: u32 = 0x211;

/// The dictionary-attack settings of the TPM, set by Windows for the whole chip.
/// The counter is shared with Windows Hello and other TPM users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DictionaryAttackInfo {
    /// Wrong authorizations currently counted.
    pub failed_tries: u32,
    /// Wrong authorizations allowed before lockout.
    pub max_tries: u32,
    /// Seconds after which one counted failure is forgiven.
    pub recovery_seconds: u32,
    /// Seconds before the lockout hierarchy can be used again after a failure there.
    pub lockout_recovery_seconds: u32,
    pub in_lockout: bool,
}

/// Which TPM hierarchy authorizations are set (TPMA_PERMANENT). Whether Windows keeps the
/// values is a separate question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HierarchyAuthInfo {
    pub owner_auth_set: bool,
    pub endorsement_auth_set: bool,
    /// Whoever holds the lockout authorization can reset the dictionary-attack counter.
    pub lockout_auth_set: bool,
    pub disable_clear: bool,
}

/// TPM 2.0 sealing device for the v2 container.
pub struct Tpm2Sealer {
    tbs: Tbs,
    srk: PublicInfo,
    simulated_pcr7: Option<[u8; 32]>,
}

/// True when a TPM 2.0 is reachable through TBS and its storage key can salt sessions.
pub fn is_tpm2_available() -> bool {
    Tpm2Sealer::open().is_ok()
}

impl Tpm2Sealer {
    /// Opens the TPM through TBS and reads the Windows storage key used to salt the sessions.
    pub fn open() -> Result<Self, HwError> {
        let tbs = Tbs::open().map_err(HwError::Unavailable)?;
        let srk = read_public(&tbs, SRK).map_err(|e| {
            HwError::Unavailable(format!("Windows storage key (SRK 0x81000001): {e}"))
        })?;
        if srk.kind != ALG_RSA {
            return Err(HwError::Unavailable(
                "the Windows storage key is not RSA; this TPM is not supported yet".into(),
            ));
        }
        Ok(Self {
            tbs,
            srk,
            simulated_pcr7: None,
        })
    }

    /// For tests: objects bound to the boot state are sealed against this PCR7 value instead of
    /// the real one, as if the boot state had changed since (the Faza 0 method). Objects sealed
    /// with `SealPolicy::AuthOnly` are not affected.
    #[doc(hidden)]
    pub fn with_simulated_boot_state(mut self, pcr7: [u8; 32]) -> Self {
        self.simulated_pcr7 = Some(pcr7);
        self
    }

    /// The current PCR7 value (SHA-256 bank): the Secure Boot policy of this boot.
    pub fn current_boot_state(&self) -> Result<[u8; 32], HwError> {
        let values = pcr_read(&self.tbs, &[BOOT_STATE_PCR]).map_err(unavailable)?;
        values
            .into_iter()
            .next()
            .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            .ok_or_else(|| HwError::Unavailable("PCR7 is not allocated in the SHA-256 bank".into()))
    }

    /// Checks that the policy digest computed here equals the one the TPM computes
    /// (trial session) for the current PCR7.
    pub fn check_policy_computation(&self) -> Result<bool, HwError> {
        let digest = sha256(&[&self.current_boot_state()?]);
        let expected = policy_pcr_and_auth(&digest, &pcr_selection(&[BOOT_STATE_PCR]));
        let tpm = trial_policy_pcr_and_auth(&self.tbs, &digest).map_err(unavailable)?;
        Ok(tpm == expected)
    }

    pub fn dictionary_attack_info(&self) -> Result<DictionaryAttackInfo, HwError> {
        let props = get_tpm_properties(&self.tbs, PT_PERMANENT, 32).map_err(unavailable)?;
        let prop = |id: u32| props.iter().find(|(p, _)| *p == id).map(|(_, v)| *v);
        Ok(DictionaryAttackInfo {
            failed_tries: prop(PT_LOCKOUT_COUNTER).unwrap_or(0),
            max_tries: prop(PT_MAX_AUTH_FAIL).unwrap_or(0),
            recovery_seconds: prop(PT_LOCKOUT_INTERVAL).unwrap_or(0),
            lockout_recovery_seconds: prop(PT_LOCKOUT_RECOVERY).unwrap_or(0),
            in_lockout: prop(PT_PERMANENT).unwrap_or(0) & (1 << 9) != 0,
        })
    }

    pub fn hierarchy_auth_info(&self) -> Result<HierarchyAuthInfo, HwError> {
        let props = get_tpm_properties(&self.tbs, PT_PERMANENT, 1).map_err(unavailable)?;
        let permanent = props
            .iter()
            .find(|(p, _)| *p == PT_PERMANENT)
            .map(|(_, v)| *v)
            .ok_or_else(|| HwError::Unavailable("TPM_PT_PERMANENT missing".into()))?;
        Ok(HierarchyAuthInfo {
            owner_auth_set: permanent & 1 != 0,
            endorsement_auth_set: permanent & (1 << 1) != 0,
            lockout_auth_set: permanent & (1 << 2) != 0,
            disable_clear: permanent & (1 << 8) != 0,
        })
    }

    fn sealing_pcr7(&self) -> Result<[u8; 32], HwError> {
        match self.simulated_pcr7 {
            Some(value) => Ok(value),
            None => self.current_boot_state(),
        }
    }

    fn unseal_loaded(
        &self,
        handle: u32,
        name: &[u8],
        boot_bound: bool,
        auth: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let session = policy_session(&self.tbs, &self.srk, boot_bound)?;
        let result = unseal(&self.tbs, handle, name, &session, auth);
        // Unseal without continueSession closes the session on success; on failure it stays.
        flush(&self.tbs, session.handle);
        result
    }
}

impl HardwareSealer for Tpm2Sealer {
    fn kind_id(&self) -> u8 {
        HW_KIND_TPM2
    }

    fn seal(
        &self,
        auth: &[u8; 32],
        secret: &[u8; 32],
        policy: SealPolicy,
    ) -> Result<Vec<u8>, HwError> {
        let (digest, kind) = match policy {
            SealPolicy::BootStateAndAuth => {
                let pcr_digest = sha256(&[&self.sealing_pcr7()?]);
                (
                    policy_pcr_and_auth(&pcr_digest, &pcr_selection(&[BOOT_STATE_PCR])),
                    BLOB_BOOT_BOUND,
                )
            }
            SealPolicy::AuthOnly => (policy_auth_only(), BLOB_AUTH_ONLY),
        };
        let (private, public) =
            create_sealed(&self.tbs, &self.srk, &digest, auth, secret).map_err(unavailable)?;
        let mut blob = W::new();
        blob.u8(BLOB_VERSION).u8(kind).b2b(&private).b2b(&public);
        Ok(blob.into_vec())
    }

    fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError> {
        let (boot_bound, private, public) =
            decode_blob(sealed).ok_or(HwError::ForeignOrDamaged)?;
        let (handle, name) = load(&self.tbs, private, public).map_err(|e| {
            if e.is_format1() {
                // INTEGRITY, KEY, SIZE...: made by another TPM, a cleared TPM, or damaged.
                HwError::ForeignOrDamaged
            } else {
                unavailable(e)
            }
        })?;
        let result = self.unseal_loaded(handle, &name, boot_bound, auth);
        flush(&self.tbs, handle);
        let data = result.map_err(|e| {
            if e.is_policy_fail() {
                HwError::BootStateChanged
            } else if e.is_auth_fail() {
                HwError::AuthFailed
            } else if e.is_lockout() {
                HwError::Lockout
            } else if e.is_rc(RC_PCR_CHANGED) {
                HwError::Unavailable("PCR7 changed during the operation; try again".into())
            } else {
                unavailable(e)
            }
        })?;
        let mut secret = Zeroizing::new([0u8; 32]);
        if data.len() != secret.len() {
            return Err(HwError::ForeignOrDamaged);
        }
        secret.copy_from_slice(&data);
        Ok(secret)
    }

    fn boot_counter(&self) -> Result<u32, HwError> {
        Ok(read_clock(&self.tbs).map_err(unavailable)?.reset_count)
    }
}

fn unavailable(e: TpmError) -> HwError {
    HwError::Unavailable(e.to_string())
}

/// Splits a sealed object into (bound to boot state, TPM2B private, TPM2B public).
fn decode_blob(sealed: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let mut r = R::new(sealed);
    if r.u8().ok()? != BLOB_VERSION {
        return None;
    }
    let boot_bound = match r.u8().ok()? {
        BLOB_BOOT_BOUND => true,
        BLOB_AUTH_ONLY => false,
        _ => return None,
    };
    let private = r.b2b().ok()?;
    let public = r.b2b().ok()?;
    if !r.rest().is_empty() || private.is_empty() || public.is_empty() {
        return None;
    }
    Some((boot_bound, private, public))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_decoding_rejects_damage() {
        let mut w = W::new();
        w.u8(BLOB_VERSION).u8(BLOB_BOOT_BOUND).b2b(&[1, 2, 3]).b2b(&[4, 5]);
        let blob = w.into_vec();
        assert_eq!(
            decode_blob(&blob),
            Some((true, &[1u8, 2, 3][..], &[4u8, 5][..]))
        );
        assert_eq!(decode_blob(&blob[..blob.len() - 1]), None);
        let mut extra = blob.clone();
        extra.push(0);
        assert_eq!(decode_blob(&extra), None);
        let mut bad_kind = blob.clone();
        bad_kind[1] = 9;
        assert_eq!(decode_blob(&bad_kind), None);
        assert_eq!(decode_blob(&[]), None);
    }

    #[test]
    fn auth_only_policy_is_the_policy_auth_value_digest() {
        // PolicyAuthValue from an empty policy: SHA-256(0^32 ‖ TPM_CC_PolicyAuthValue).
        let mut data = vec![0u8; 32];
        data.extend_from_slice(&0x16Bu32.to_be_bytes());
        assert_eq!(policy_auth_only(), sha256(&[&data]));
    }
}
