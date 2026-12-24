//! Host-side cryptography needed to talk to the TPM: SHA-256, HMAC, KDFa, AES-128-CFB
//! parameter encryption and RSA-OAEP salt encryption (via BCrypt).

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptEncrypt, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_OAEP_PADDING_INFO,
    BCRYPT_PAD_OAEP, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_RSA_ALGORITHM,
    BCRYPT_SHA256_ALGORITHM,
};
use zeroize::Zeroizing;

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub(crate) fn ct_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.ct_eq(b).unwrap_u8() == 1
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("system random generator failed: {e}"))?;
    Ok(b)
}

/// TPM 2.0 KDFa (SP 800-108 counter mode with HMAC-SHA256). The label is terminated by a zero
/// octet, as the TPM specification requires.
pub(crate) fn kdfa(
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let bytes = bits.div_ceil(8) as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes + 32));
    let mut counter: u32 = 1;
    while out.len() < bytes {
        out.extend_from_slice(&hmac256(
            key,
            &[
                &counter.to_be_bytes(),
                label,
                &[0u8],
                context_u,
                context_v,
                &bits.to_be_bytes(),
            ],
        ));
        counter += 1;
    }
    out.truncate(bytes);
    out
}

/// AES-128 in full-block CFB mode, as used for TPM parameter encryption.
/// `key_and_iv` is the 32-byte KDFa("CFB") output: key, then IV.
pub(crate) fn aes128_cfb(key_and_iv: &[u8], data: &mut [u8], decrypt: bool) {
    let cipher = Aes128::new(GenericArray::from_slice(&key_and_iv[..16]));
    let mut reg = [0u8; 16];
    reg.copy_from_slice(&key_and_iv[16..32]);
    for chunk in data.chunks_mut(16) {
        let mut ks = GenericArray::clone_from_slice(&reg);
        cipher.encrypt_block(&mut ks);
        let mut next = [0u8; 16];
        for (i, byte) in chunk.iter_mut().enumerate() {
            let input = *byte;
            let output = input ^ ks[i];
            *byte = output;
            next[i] = if decrypt { input } else { output };
        }
        reg = next;
    }
}

/// Removes trailing zero octets, as the TPM does with an authValue before using it in HMACs.
pub(crate) fn strip_trailing_zeros(v: &[u8]) -> &[u8] {
    let end = v.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
    &v[..end]
}

/// RSA-OAEP(SHA-256) encryption with a TPM public key, used for salted sessions.
pub(crate) fn rsa_oaep_encrypt(
    modulus: &[u8],
    exponent: u32,
    label: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let exp = if exponent == 0 { 65537 } else { exponent };
    let exp_bytes: Vec<u8> = exp
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();

    let mut blob = Vec::new();
    for v in [
        BCRYPT_RSAPUBLIC_MAGIC,
        (modulus.len() * 8) as u32,
        exp_bytes.len() as u32,
        modulus.len() as u32,
        0,
        0,
    ] {
        blob.extend_from_slice(&v.to_le_bytes());
    }
    blob.extend_from_slice(&exp_bytes);
    blob.extend_from_slice(modulus);

    unsafe {
        let mut alg: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
        let st = BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, std::ptr::null(), 0);
        if st != 0 {
            return Err(format!("BCryptOpenAlgorithmProvider(RSA): 0x{st:08X}"));
        }
        let mut key: BCRYPT_KEY_HANDLE = std::ptr::null_mut();
        let st = BCryptImportKeyPair(
            alg,
            std::ptr::null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        );
        if st != 0 {
            BCryptCloseAlgorithmProvider(alg, 0);
            return Err(format!("BCryptImportKeyPair: 0x{st:08X}"));
        }
        let mut label_buf = label.to_vec();
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: label_buf.as_mut_ptr(),
            cbLabel: label_buf.len() as u32,
        };
        let mut out = vec![0u8; modulus.len()];
        let mut written = 0u32;
        let st = BCryptEncrypt(
            key,
            message.as_ptr(),
            message.len() as u32,
            (&raw const pad).cast(),
            std::ptr::null_mut(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut written,
            BCRYPT_PAD_OAEP,
        );
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
        if st != 0 {
            return Err(format!("BCryptEncrypt(OAEP): 0x{st:08X}"));
        }
        out.truncate(written as usize);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_zeros_are_stripped_like_the_tpm_does() {
        assert_eq!(strip_trailing_zeros(&[1, 2, 0, 0]), &[1, 2]);
        assert_eq!(strip_trailing_zeros(&[0, 1, 0]), &[0, 1]);
        assert_eq!(strip_trailing_zeros(&[0, 0]), &[] as &[u8]);
        assert_eq!(strip_trailing_zeros(&[5]), &[5]);
    }

    #[test]
    fn cfb_round_trip_on_partial_block() {
        let key_iv = [7u8; 32];
        let plain: Vec<u8> = (0..37u8).collect();
        let mut data = plain.clone();
        aes128_cfb(&key_iv, &mut data, false);
        assert_ne!(data, plain);
        aes128_cfb(&key_iv, &mut data, true);
        assert_eq!(data, plain);
    }

    #[test]
    fn kdfa_lengths_and_determinism() {
        let a = kdfa(b"key", b"CFB", b"u", b"v", 256);
        let b = kdfa(b"key", b"CFB", b"u", b"v", 256);
        assert_eq!(a.len(), 32);
        assert_eq!(*a, *b);
        assert_eq!(kdfa(b"key", b"CFB", b"u", b"v", 128).len(), 16);
        assert_ne!(*kdfa(b"key", b"ATH", b"u", b"v", 256), *a);
    }
}
