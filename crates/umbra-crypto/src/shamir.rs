use crate::error::CryptoError;
use crate::ram_guard::fill_random;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A single Shamir Secret Sharing fragment with formatted recovery string support.
#[derive(Clone)]
pub struct RecoveryShare {
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub data: Zeroizing<Vec<u8>>,
}

impl RecoveryShare {
    /// Encodes this share as a printable recovery code with an embedded BLAKE3-32 checksum.
    pub fn to_recovery_code(&self) -> String {
        let chk = share_checksum(self.index, self.threshold, self.total, &self.data);
        format!(
            "UMBRA-K{}-N{}-{:02X}-{}-{}",
            self.threshold,
            self.total,
            self.index,
            hex::encode_upper(&*self.data),
            hex::encode_upper(chk)
        )
    }

    /// Parses and validates a printable recovery code's checksum.
    pub fn from_recovery_code(code: &str) -> Result<Self, CryptoError> {
        let trimmed = code.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 6 || parts[0] != "UMBRA" {
            return Err(CryptoError::ShamirError(
                "invalid recovery code prefix".into(),
            ));
        }
        let threshold = parts[1]
            .strip_prefix('K')
            .and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| CryptoError::ShamirError("invalid threshold".into()))?;
        let total = parts[2]
            .strip_prefix('N')
            .and_then(|s| s.parse::<u8>().ok())
            .ok_or_else(|| CryptoError::ShamirError("invalid total".into()))?;
        let index = u8::from_str_radix(parts[3], 16)
            .map_err(|_| CryptoError::ShamirError("invalid share index".into()))?;
        let data = Zeroizing::new(
            hex::decode(parts[4])
                .map_err(|_| CryptoError::ShamirError("invalid share hex payload".into()))?,
        );
        let chk_bytes = hex::decode(parts[5])
            .map_err(|_| CryptoError::ShamirError("invalid checksum hex".into()))?;
        if chk_bytes.len() != 4 {
            return Err(CryptoError::ShamirError("invalid checksum length".into()));
        }
        let expected = share_checksum(index, threshold, total, &data);
        if expected.ct_eq(&chk_bytes[..]).unwrap_u8() != 1 {
            return Err(CryptoError::ShamirError(
                "recovery code checksum mismatch".into(),
            ));
        }
        Ok(Self {
            index,
            threshold,
            total,
            data,
        })
    }
}

fn share_checksum(index: u8, threshold: u8, total: u8, data: &[u8]) -> [u8; 4] {
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-shamir-checksum");
    hasher.update(&[index, threshold, total]);
    hasher.update(data);
    let out = hasher.finalize();
    out.as_bytes()[0..4].try_into().expect("4 bytes")
}

/// Splits `secret` into `total` shares requiring `threshold` shares to reconstruct.
/// To verify correctness upon reconstruction, a 4-byte BLAKE3 MAC tag is appended internally.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
) -> Result<Vec<RecoveryShare>, CryptoError> {
    if threshold < 2 || total < threshold || total == 255 || secret.is_empty() {
        return Err(CryptoError::ShamirError(
            "require 2 <= threshold <= total < 255 and non-empty secret".into(),
        ));
    }

    // Append 4-byte tag so wrong/mismatched share combinations fail cleanly.
    let mut payload = Zeroizing::new(Vec::with_capacity(secret.len() + 4));
    payload.extend_from_slice(secret);
    let tag = secret_tag(secret);
    payload.extend_from_slice(&tag);

    let mut shares: Vec<Zeroizing<Vec<u8>>> = (0..total)
        .map(|_| Zeroizing::new(vec![0u8; payload.len()]))
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; threshold as usize]);
    for (byte_idx, &secret_byte) in payload.iter().enumerate() {
        coeffs[0] = secret_byte;
        fill_random(&mut coeffs[1..])?;
        for (share_i, share_buf) in shares.iter_mut().enumerate() {
            let x = (share_i as u8) + 1; // x in 1..=total (never 0)
            share_buf[byte_idx] = eval_poly(&coeffs, x);
        }
    }

    Ok(shares
        .into_iter()
        .enumerate()
        .map(|(i, data)| RecoveryShare {
            index: (i as u8) + 1,
            threshold,
            total,
            data,
        })
        .collect())
}

/// Reconstructs the secret from at least `threshold` distinct `RecoveryShare` items.
pub fn combine_shares(shares: &[RecoveryShare]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if shares.is_empty() {
        return Err(CryptoError::ShamirError("no shares provided".into()));
    }
    let threshold = shares[0].threshold as usize;
    let payload_len = shares[0].data.len();
    if payload_len <= 4 || shares.len() < threshold {
        return Err(CryptoError::ShamirError("insufficient shares".into()));
    }

    let used = &shares[0..threshold];
    for (i, s) in used.iter().enumerate() {
        if s.index == 0 || s.data.len() != payload_len || s.threshold as usize != threshold {
            return Err(CryptoError::ShamirError(
                "incompatible share parameters".into(),
            ));
        }
        for other in &used[i + 1..] {
            if other.index == s.index {
                return Err(CryptoError::ShamirError("duplicate share index".into()));
            }
        }
    }

    let mut recovered = Zeroizing::new(vec![0u8; payload_len]);
    for byte_idx in 0..payload_len {
        let mut acc = 0u8;
        for i in 0..threshold {
            let xi = used[i].index;
            let yi = used[i].data[byte_idx];
            let mut basis = 1u8;
            for j in 0..threshold {
                if i == j {
                    continue;
                }
                let xj = used[j].index;
                // Lagrange basis at x = 0: prod_{j != i} (xj / (xj ^ xi))
                let denom = xi ^ xj;
                basis = gf_mul(basis, gf_mul(xj, gf_inv(denom)));
            }
            acc ^= gf_mul(yi, basis);
        }
        recovered[byte_idx] = acc;
    }

    let split_at = payload_len - 4;
    let expected_tag = secret_tag(&recovered[..split_at]);
    if expected_tag.ct_eq(&recovered[split_at..]).unwrap_u8() != 1 {
        return Err(CryptoError::ShamirError(
            "reconstructed secret failed integrity check (wrong/corrupt shares)".into(),
        ));
    }

    Ok(Zeroizing::new(recovered[..split_at].to_vec()))
}

fn secret_tag(secret: &[u8]) -> [u8; 4] {
    let mut hasher = blake3::Hasher::new_derive_key("umbra-vault-v1-shamir-secret-tag");
    hasher.update(secret);
    hasher.finalize().as_bytes()[0..4]
        .try_into()
        .expect("4 bytes")
}

#[inline]
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Constant-time GF(256) multiplication modulo AES polynomial 0x11B.
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let carry = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    p
}

/// GF(256) multiplicative inverse via `a^254` (0 -> 0).
#[inline]
fn gf_inv(a: u8) -> u8 {
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        if (exp & 1) == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}
