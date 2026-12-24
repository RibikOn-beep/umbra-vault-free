use crate::error::CryptoError;
use crate::ram_guard::{fill_random, random_array};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub const BLOCK_SIZE: usize = 4096;
pub const OUTER_NONCE_LEN: usize = 24;
pub const INNER_NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const INNER_PLAINTEXT_LEN: usize =
    BLOCK_SIZE - OUTER_NONCE_LEN - INNER_NONCE_LEN - TAG_LEN - TAG_LEN; // 4028
pub const MAX_PAYLOAD_LEN: usize = INNER_PLAINTEXT_LEN - 2; // 4026

fn build_aad(block_index: u32, epoch: u64) -> [u8; 12] {
    let mut aad = [0u8; 12];
    aad[0..4].copy_from_slice(&block_index.to_le_bytes());
    aad[4..12].copy_from_slice(&epoch.to_le_bytes());
    aad
}

/// Encrypts up to `MAX_PAYLOAD_LEN` (4026) bytes into a fixed 4096-byte page using
/// cascaded AEAD: AES-256-GCM inside XChaCha20-Poly1305, padded with CSPRNG noise.
pub fn seal_block(
    outer_key: &[u8; 32],
    inner_key: &[u8; 32],
    block_index: u32,
    epoch: u64,
    plaintext: &[u8],
) -> Result<[u8; BLOCK_SIZE], CryptoError> {
    if plaintext.len() > MAX_PAYLOAD_LEN {
        return Err(CryptoError::InvalidFormat(format!(
            "payload {} exceeds max block capacity {}",
            plaintext.len(),
            MAX_PAYLOAD_LEN
        )));
    }

    let mut padded = Zeroizing::new([0u8; INNER_PLAINTEXT_LEN]);
    let len_u16 = plaintext.len() as u16;
    padded[0..2].copy_from_slice(&len_u16.to_le_bytes());
    padded[2..2 + plaintext.len()].copy_from_slice(plaintext);
    fill_random(&mut padded[2 + plaintext.len()..])?;

    let aad = build_aad(block_index, epoch);

    // Inner layer: AES-256-GCM
    let inner_nonce_bytes = random_array::<INNER_NONCE_LEN>()?;
    let aes = Aes256Gcm::new_from_slice(inner_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let inner_ct = Zeroizing::new(
        aes.encrypt(
            AesNonce::from_slice(&inner_nonce_bytes),
            Payload {
                msg: &padded[..],
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    // Pack inner_nonce || inner_ct (12 + 4044 = 4056 bytes)
    let mut inner_envelope = Zeroizing::new(Vec::with_capacity(INNER_NONCE_LEN + inner_ct.len()));
    inner_envelope.extend_from_slice(&inner_nonce_bytes);
    inner_envelope.extend_from_slice(&inner_ct);

    // Outer layer: XChaCha20-Poly1305
    let outer_nonce_bytes = random_array::<OUTER_NONCE_LEN>()?;
    let xchacha =
        XChaCha20Poly1305::new_from_slice(outer_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let outer_ct = xchacha
        .encrypt(
            XNonce::from_slice(&outer_nonce_bytes),
            Payload {
                msg: &inner_envelope[..],
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut block = [0u8; BLOCK_SIZE];
    if OUTER_NONCE_LEN + outer_ct.len() != BLOCK_SIZE {
        return Err(CryptoError::InvalidFormat(
            "unexpected ciphertext block length".into(),
        ));
    }
    block[0..OUTER_NONCE_LEN].copy_from_slice(&outer_nonce_bytes);
    block[OUTER_NONCE_LEN..].copy_from_slice(&outer_ct);

    Ok(block)
}

/// Decrypts and authenticates both AEAD layers of a 4096-byte block.
pub fn open_block(
    outer_key: &[u8; 32],
    inner_key: &[u8; 32],
    block_index: u32,
    epoch: u64,
    block: &[u8; BLOCK_SIZE],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let aad = build_aad(block_index, epoch);

    let outer_nonce = XNonce::from_slice(&block[0..OUTER_NONCE_LEN]);
    let outer_ct = &block[OUTER_NONCE_LEN..];

    let xchacha =
        XChaCha20Poly1305::new_from_slice(outer_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let inner_envelope = Zeroizing::new(
        xchacha
            .decrypt(
                outer_nonce,
                Payload {
                    msg: outer_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    if inner_envelope.len() < INNER_NONCE_LEN + TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let inner_nonce = AesNonce::from_slice(&inner_envelope[0..INNER_NONCE_LEN]);
    let inner_ct = &inner_envelope[INNER_NONCE_LEN..];

    let aes = Aes256Gcm::new_from_slice(inner_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let padded = Zeroizing::new(
        aes.decrypt(
            inner_nonce,
            Payload {
                msg: inner_ct,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    if padded.len() != INNER_PLAINTEXT_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let len = u16::from_le_bytes([padded[0], padded[1]]) as usize;
    if len > MAX_PAYLOAD_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    Ok(Zeroizing::new(padded[2..2 + len].to_vec()))
}
