use crate::error::WinError;
use windows_sys::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt, NCryptFinalizeKey, NCryptFreeObject,
    NCryptOpenKey, NCryptOpenStorageProvider, BCRYPT_RSA_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_KEY_HANDLE, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
};
use zeroize::Zeroizing;

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Checks if the Windows TPM 2.0 Platform Crypto Provider is accessible on this machine.
pub fn is_tpm_available() -> bool {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    let status = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if status == 0 && prov != 0 {
        unsafe {
            NCryptFreeObject(prov);
        }
        true
    } else {
        false
    }
}

/// Creates a new persistent RSA key inside the physical TPM 2.0 chip and seals a
/// 32-byte secret against it. Existing keys are never overwritten.
pub fn seal_secret_with_tpm(key_name: &str, secret: &[u8; 32]) -> Result<Vec<u8>, WinError> {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    let st = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if st != 0 || prov == 0 {
        return Err(WinError::TpmUnavailable);
    }

    let key_name_w = wide_z(key_name);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    let st_create = unsafe {
        NCryptCreatePersistedKey(
            prov,
            &mut key,
            BCRYPT_RSA_ALGORITHM,
            key_name_w.as_ptr(),
            0,
            0,
        )
    };
    if st_create != 0 {
        unsafe { NCryptFreeObject(prov) };
        return Err(WinError::TpmFailed {
            op: "NCryptCreatePersistedKey",
            status: st_create,
        });
    }

    let st_fin = unsafe { NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) };
    if st_fin != 0 {
        unsafe {
            NCryptFreeObject(key);
            NCryptFreeObject(prov);
        }
        return Err(WinError::TpmFailed {
            op: "NCryptFinalizeKey",
            status: st_fin,
        });
    }

    let mut out_len: u32 = 0;
    let st_size = unsafe {
        NCryptEncrypt(
            key,
            secret.as_ptr(),
            secret.len() as u32,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut out_len,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if st_size != 0 || out_len == 0 {
        unsafe {
            NCryptFreeObject(key);
            NCryptFreeObject(prov);
        }
        return Err(WinError::TpmFailed {
            op: "NCryptEncrypt(size)",
            status: st_size,
        });
    }

    let mut sealed = vec![0u8; out_len as usize];
    let mut written: u32 = 0;
    let st_enc = unsafe {
        NCryptEncrypt(
            key,
            secret.as_ptr(),
            secret.len() as u32,
            std::ptr::null(),
            sealed.as_mut_ptr(),
            out_len,
            &mut written,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
        )
    };

    unsafe {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
    }

    if st_enc != 0 {
        return Err(WinError::TpmFailed {
            op: "NCryptEncrypt",
            status: st_enc,
        });
    }
    sealed.truncate(written as usize);
    Ok(sealed)
}

/// Unseals a 32-byte secret using the persistent TPM 2.0 key on this hardware.
pub fn unseal_secret_with_tpm(
    key_name: &str,
    sealed_blob: &[u8],
) -> Result<Zeroizing<[u8; 32]>, WinError> {
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    let st = unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if st != 0 || prov == 0 {
        return Err(WinError::TpmUnavailable);
    }

    let key_name_w = wide_z(key_name);
    let mut key: NCRYPT_KEY_HANDLE = 0;
    let st_open =
        unsafe { NCryptOpenKey(prov, &mut key, key_name_w.as_ptr(), 0, NCRYPT_SILENT_FLAG) };
    if st_open != 0 {
        unsafe { NCryptFreeObject(prov) };
        return Err(WinError::TpmFailed {
            op: "NCryptOpenKey",
            status: st_open,
        });
    }

    let mut out_len: u32 = 0;
    let st_size = unsafe {
        NCryptDecrypt(
            key,
            sealed_blob.as_ptr(),
            sealed_blob.len() as u32,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut out_len,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
        )
    };
    if st_size != 0 || out_len < 32 {
        unsafe {
            NCryptFreeObject(key);
            NCryptFreeObject(prov);
        }
        return Err(WinError::TpmFailed {
            op: "NCryptDecrypt(size)",
            status: st_size,
        });
    }

    let mut plain_buf = Zeroizing::new(vec![0u8; out_len as usize]);
    let mut written: u32 = 0;
    let st_dec = unsafe {
        NCryptDecrypt(
            key,
            sealed_blob.as_ptr(),
            sealed_blob.len() as u32,
            std::ptr::null(),
            plain_buf.as_mut_ptr(),
            out_len,
            &mut written,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
        )
    };

    unsafe {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
    }

    if st_dec != 0 || written != 32 {
        return Err(WinError::TpmFailed {
            op: "NCryptDecrypt",
            status: st_dec,
        });
    }

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plain_buf[0..32]);
    Ok(out)
}
