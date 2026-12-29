use crate::error::CryptoError;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Argon2id cost profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfProfile {
    /// 64 MiB RAM, 3 iterations, 4 threads — responsive daily unlock.
    Standard,
    /// 256 MiB RAM, 4 iterations, 4 threads — maximum offline resistance.
    Paranoid,
    /// Fast and weak, for the tests: only they turn on the `test-kdf` feature. In the programs
    /// it does not exist, so a vault made with it does not open.
    #[cfg(feature = "test-kdf")]
    TestOnly,
}

impl KdfProfile {
    /// The other profile a v1 vault may have been made with: its file does not say which.
    pub fn other(self) -> Option<Self> {
        match self {
            KdfProfile::Standard => Some(KdfProfile::Paranoid),
            KdfProfile::Paranoid => Some(KdfProfile::Standard),
            #[cfg(feature = "test-kdf")]
            KdfProfile::TestOnly => None,
        }
    }

    pub fn params(self) -> Result<Params, CryptoError> {
        let (m_cost_kib, t_cost, p_cost) = match self {
            KdfProfile::Standard => (64 * 1024, 3, 4),
            KdfProfile::Paranoid => (256 * 1024, 4, 4),
            #[cfg(feature = "test-kdf")]
            KdfProfile::TestOnly => (4 * 1024, 1, 1),
        };
        Params::new(m_cost_kib, t_cost, p_cost, Some(64))
            .map_err(|e| CryptoError::KdfFailure(e.to_string()))
    }
}

/// Derives a 64-byte root key from the user's master password, optional keyfile digest,
/// optional TPM 2.0 sealed secret, and the vault salt using BLAKE3 pre-mixing + Argon2id.
pub fn derive_root_key(
    password: &[u8],
    keyfile_hash: Option<&[u8; 32]>,
    tpm_secret: Option<&[u8; 32]>,
    salt: &[u8; 32],
    profile: KdfProfile,
) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-ikm-premix");
    hasher.update(&(password.len() as u64).to_le_bytes());
    hasher.update(password);

    match keyfile_hash {
        Some(kf) => {
            hasher.update(&[1u8]);
            hasher.update(kf);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }

    match tpm_secret {
        Some(tpm) => {
            hasher.update(&[1u8]);
            hasher.update(tpm);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }

    let ikm = Zeroizing::new(*hasher.finalize().as_bytes());
    let params = profile.params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(&*ikm, salt, &mut *out)
        .map_err(|e| CryptoError::KdfFailure(e.to_string()))?;

    Ok(out)
}

/// Derives independent 32-byte keys for the outer (XChaCha20-Poly1305) and inner (AES-256-GCM)
/// layers for a specific block index and write epoch.
pub fn derive_block_keys(
    root: &[u8; 64],
    block_index: u32,
    epoch: u64,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut outer_hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-block-outer-xchacha");
    outer_hasher.update(&root[0..32]);
    outer_hasher.update(&block_index.to_le_bytes());
    outer_hasher.update(&epoch.to_le_bytes());
    let outer = Zeroizing::new(*outer_hasher.finalize().as_bytes());

    let mut inner_hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-block-inner-aesgcm");
    inner_hasher.update(&root[32..64]);
    inner_hasher.update(&block_index.to_le_bytes());
    inner_hasher.update(&epoch.to_le_bytes());
    let inner = Zeroizing::new(*inner_hasher.finalize().as_bytes());

    (outer, inner)
}

/// Derives a deterministic, key-dependent index block coordinate inside `[range_start, range_end)`
/// so a container has no plaintext offset pointer on disk.
pub fn derive_slot_anchor(root: &[u8; 64], range_start: u32, range_end: u32) -> u32 {
    let span = range_end.saturating_sub(range_start).max(1);
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-slot-anchor");
    hasher.update(root);
    hasher.update(&range_start.to_le_bytes());
    hasher.update(&range_end.to_le_bytes());
    let digest = hasher.finalize();
    let val = u64::from_le_bytes(digest.as_bytes()[0..8].try_into().expect("8 bytes"));
    range_start + (val % (span as u64)) as u32
}

/// Computes a 32-byte BLAKE3 digest of an arbitrary keyfile byte slice.
pub fn hash_keyfile(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-keyfile");
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// Derives an obfuscation mask for the container's salt envelope using hardware/keyfile factors
/// if present (falls back to zero-mask when neither is used, leaving pure CSPRNG salt).
pub fn derive_envelope_mask(
    tpm_secret: Option<&[u8; 32]>,
    keyfile_hash: Option<&[u8; 32]>,
) -> Zeroizing<[u8; 32]> {
    if tpm_secret.is_none() && keyfile_hash.is_none() {
        return Zeroizing::new([0u8; 32]);
    }
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-salt-mask");
    if let Some(t) = tpm_secret {
        hasher.update(&[1u8]);
        hasher.update(t);
    } else {
        hasher.update(&[0u8]);
    }
    if let Some(k) = keyfile_hash {
        hasher.update(&[1u8]);
        hasher.update(k);
    } else {
        hasher.update(&[0u8]);
    }
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// v2 daily-slot key material: P = Argon2id(BLAKE3 premix(password, keyfile), salt_A).
/// Unlike `derive_root_key`, the hardware secret is NOT mixed in here: it is released by the
/// TPM only after P is known, and combined with P afterwards (KEK_A = KDF(P ‖ S)).
pub fn derive_auth_key(
    password: &[u8],
    keyfile_hash: Option<&[u8; 32]>,
    salt: &[u8; 32],
    profile: KdfProfile,
) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v2-auth-premix");
    hasher.update(&(password.len() as u64).to_le_bytes());
    hasher.update(password);
    match keyfile_hash {
        Some(kf) => {
            hasher.update(&[1u8]);
            hasher.update(kf);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    let ikm = Zeroizing::new(*hasher.finalize().as_bytes());
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, profile.params()?);
    let mut out = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(&*ikm, salt, &mut *out)
        .map_err(|e| CryptoError::KdfFailure(e.to_string()))?;
    Ok(out)
}
