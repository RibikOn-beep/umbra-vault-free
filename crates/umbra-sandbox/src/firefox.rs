//! Firefox saved logins: `logins.json` holds them encrypted, `key4.db` (SQLite) holds the key,
//! itself encrypted with the primary password (empty when none is set).
//!
//! key4.db, table `metaData`, row `password`: `item1` is the global salt, `item2` encrypts the
//! text "password-check". Table `nssPrivate`: `a11` encrypts a key, `a102` is its id. Each
//! encrypted value is DER: the algorithm, its parameters and the ciphertext. Newer profiles use
//! PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC); older ones a SHA-1 derivation with triple DES. The
//! logins themselves are triple DES or AES-256 in CBC, tagged with the key id.

// Blocks are read with chunks_exact, which works on every supported Rust version.
#![allow(clippy::chunks_exact_to_as_chunks)]

use crate::des::TripleDes;
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use umbra_sandbox::protocol::{
    ImportResponse, ImportedRecord, FIREFOX_PASSWORD_NEEDED, FIREFOX_PASSWORD_WRONG, MAX_ENTRIES,
};
use zeroize::Zeroizing;

const OID_PBES2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D];
const OID_PBKDF2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C];
const OID_HMAC_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A];
const OID_SHA1_3DES: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x05, 0x01, 0x03];
const OID_3DES_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07];
/// More rounds than any Firefox uses; a file asking for more only wants to waste time.
const MAX_ITERATIONS: u32 = 10_000_000;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

type Secret = Zeroizing<Vec<u8>>;

pub fn import_firefox(
    logins_json: &[u8],
    key4_db: &[u8],
    primary_password: Option<&str>,
) -> Result<ImportResponse, String> {
    let keys = unlock_keys(key4_db, primary_password)?;
    if keys.is_empty() {
        return Err(t!("profilul Firefox nu are nicio cheie pentru parole").into());
    }

    let logins: serde_json::Value = serde_json::from_slice(logins_json)
        .map_err(|e| tf!("logins.json nu e valid: {e}"))?;
    let list = logins["logins"].as_array().cloned().unwrap_or_default();
    if list.len() > MAX_ENTRIES {
        return Err(tf!("logins.json are peste {MAX_ENTRIES} elemente"));
    }

    let mut entries = Vec::new();
    let (mut unreadable, mut empty) = (0usize, 0usize);
    for login in &list {
        let text = |name: &str| login[name].as_str().unwrap_or("").to_owned();
        let decrypted = (|| {
            let username = decrypt_field(&text("encryptedUsername"), &keys)?;
            let password = decrypt_field(&text("encryptedPassword"), &keys)?;
            Ok::<_, String>((username, password))
        })();
        let Ok((username, password)) = decrypted else {
            unreadable += 1;
            continue;
        };
        if password.is_empty() {
            empty += 1;
            continue;
        }
        let url = text("hostname");
        let title = url
            .split("://")
            .nth(1)
            .unwrap_or(&url)
            .split('/')
            .next()
            .unwrap_or(&url)
            .to_owned();
        entries.push(ImportedRecord {
            title: if title.is_empty() { "Firefox".into() } else { title },
            username: username.to_string(),
            password: password.to_string(),
            url,
            category: "Firefox Import".into(),
            notes: String::new(),
            totp: None,
            fields: Vec::new(),
        });
    }

    let mut warnings = Vec::new();
    if unreadable > 0 {
        warnings.push(tf!(
            "{unreadable} elemente Firefox nu au putut fi decriptate și au fost sărite."
        ));
    }
    if empty > 0 {
        warnings.push(tf!("{empty} elemente Firefox fără parolă au fost sărite."));
    }
    Ok(ImportResponse { entries, warnings, left_behind: unreadable + empty > 0 })
}

/// Checks the primary password and decrypts every key of the profile, with its id.
fn unlock_keys(key4_db: &[u8], primary_password: Option<&str>) -> Result<Vec<(Vec<u8>, Secret)>, String> {
    let conn = open_in_memory(key4_db)?;
    let (global_salt, check): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT item1, item2 FROM metaData WHERE id = 'password'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|e| tf!("key4.db nu are datele de verificare: {e}"))?;

    let password = primary_password.unwrap_or("").as_bytes();
    let check_ok = matches!(
        decrypt_pbe(&check, &global_salt, password),
        Ok(text) if text.as_slice() == b"password-check"
    );
    if !check_ok {
        return Err(match primary_password {
            Some(p) if !p.is_empty() => FIREFOX_PASSWORD_WRONG,
            _ => FIREFOX_PASSWORD_NEEDED,
        }
        .into());
    }

    let mut statement = conn
        .prepare("SELECT a11, a102 FROM nssPrivate")
        .map_err(|e| tf!("key4.db nu are tabela de chei: {e}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|e| tf!("cheile din key4.db nu pot fi citite: {e}"))?;
    let mut keys = Vec::new();
    for row in rows {
        let (encrypted, id) = row.map_err(|e| tf!("cheie key4.db: {e}"))?;
        keys.push((id, decrypt_pbe(&encrypted, &global_salt, password)?));
    }
    Ok(keys)
}

/// Loads the SQLite file from bytes; nothing is written to disk.
fn open_in_memory(db: &[u8]) -> Result<Connection, String> {
    use rusqlite::serialize::OwnedData;
    if db.len() < 100 || !db.starts_with(b"SQLite format 3\0") {
        return Err(t!("key4.db nu e o bază SQLite").into());
    }
    let mut bytes = db.to_vec();
    // A copy in memory cannot use a write-ahead log; read it as a plain database.
    if bytes[18] == 2 || bytes[19] == 2 {
        bytes[18] = 1;
        bytes[19] = 1;
    }
    let ptr = unsafe { rusqlite::ffi::sqlite3_malloc64(bytes.len() as u64) } as *mut u8;
    let ptr = std::ptr::NonNull::new(ptr).ok_or(t!("memorie insuficientă pentru key4.db"))?;
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.as_ptr(), bytes.len()) };
    let data = unsafe { OwnedData::from_raw_nonnull(ptr, bytes.len()) };
    let mut conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    conn.deserialize(rusqlite::MAIN_DB, data, true)
        .map_err(|e| tf!("key4.db nu poate fi citit: {e}"))?;
    Ok(conn)
}

/// Decrypts one value of key4.db.
fn decrypt_pbe(der: &[u8], global_salt: &[u8], password: &[u8]) -> Result<Secret, String> {
    let (outer, _) = read(der, TAG_SEQUENCE)?;
    let (algorithm, rest) = read(outer, TAG_SEQUENCE)?;
    let (ciphertext, _) = read(rest, TAG_OCTET_STRING)?;
    let (oid, params) = read(algorithm, TAG_OID)?;

    if oid == OID_PBES2 {
        let (params, _) = read(params, TAG_SEQUENCE)?;
        let (kdf, rest) = read(params, TAG_SEQUENCE)?;
        let (cipher, _) = read(rest, TAG_SEQUENCE)?;
        let (kdf_oid, kdf_params) = read(kdf, TAG_OID)?;
        if kdf_oid != OID_PBKDF2 {
            return Err(t!("key4.db folosește o derivare de cheie necunoscută").into());
        }
        let (kdf_params, _) = read(kdf_params, TAG_SEQUENCE)?;
        let (salt, rest) = read(kdf_params, TAG_OCTET_STRING)?;
        let (iterations, rest) = read(rest, TAG_INTEGER)?;
        let iterations = integer(iterations)?;
        // Optional key length, then optional PRF; only HMAC-SHA256 is used by Firefox.
        let rest = match read(rest, TAG_INTEGER) {
            Ok((_, after)) => after,
            Err(_) => rest,
        };
        if !rest.is_empty() {
            let (prf, _) = read(rest, TAG_SEQUENCE)?;
            let (prf_oid, _) = read(prf, TAG_OID)?;
            if prf_oid != OID_HMAC_SHA256 {
                return Err(t!("key4.db folosește o funcție de derivare necunoscută").into());
            }
        }
        let (cipher_oid, cipher_params) = read(cipher, TAG_OID)?;
        if cipher_oid != OID_AES256_CBC {
            return Err(t!("key4.db folosește un cifru necunoscut").into());
        }
        let (iv_part, _) = read(cipher_params, TAG_OCTET_STRING)?;
        // NSS stores 14 bytes; the IV is them behind the two DER header bytes 04 0E.
        let iv: [u8; 16] = match iv_part.len() {
            16 => iv_part.try_into().unwrap_or_default(),
            14 => {
                let mut iv = [0u8; 16];
                iv[0] = 0x04;
                iv[1] = 0x0E;
                iv[2..].copy_from_slice(iv_part);
                iv
            }
            _ => return Err(t!("key4.db are un vector de inițializare greșit").into()),
        };
        let mut hashed = Sha1::new();
        hashed.update(global_salt);
        hashed.update(password);
        let hashed_password = Zeroizing::new(hashed.finalize().to_vec());
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2_sha256(&hashed_password, salt, iterations, &mut key[..]);
        unpad(aes256_cbc_decrypt(&key, &iv, ciphertext)?, 16)
    } else if oid == OID_SHA1_3DES {
        let (params, _) = read(params, TAG_SEQUENCE)?;
        let (entry_salt, _) = read(params, TAG_OCTET_STRING)?;
        let (key, iv) = sha1_3des_key(global_salt, password, entry_salt);
        unpad(Zeroizing::new(TripleDes::new(&key).decrypt_cbc(iv, ciphertext)?), 8)
    } else {
        Err(t!("key4.db folosește un algoritm necunoscut").into())
    }
}

/// The SHA-1 derivation of older profiles (NSS "pbeWithSha1AndTripleDES-CBC").
fn sha1_3des_key(global_salt: &[u8], password: &[u8], entry_salt: &[u8]) -> (Zeroizing<[u8; 24]>, [u8; 8]) {
    type HmacSha1 = Hmac<Sha1>;
    let hp = Sha1::new().chain_update(global_salt).chain_update(password).finalize();
    let mut pes = entry_salt.to_vec();
    pes.resize(entry_salt.len().max(20), 0);
    let chp = Sha1::new().chain_update(hp).chain_update(entry_salt).finalize();
    let mac = |parts: &[&[u8]]| {
        let mut m = <HmacSha1 as Mac>::new_from_slice(&chp).expect("HMAC takes any key length");
        for part in parts {
            m.update(part);
        }
        m.finalize().into_bytes()
    };
    let k1 = mac(&[&pes, entry_salt]);
    let tk = mac(&[&pes]);
    let k2 = mac(&[&tk, entry_salt]);
    let mut k = Zeroizing::new([0u8; 40]);
    k[..20].copy_from_slice(&k1);
    k[20..].copy_from_slice(&k2);
    let mut key = Zeroizing::new([0u8; 24]);
    key.copy_from_slice(&k[..24]);
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&k[32..]);
    (key, iv)
}

/// Decrypts one field of logins.json.
fn decrypt_field(b64: &str, keys: &[(Vec<u8>, Secret)]) -> Result<Zeroizing<String>, String> {
    let der = Zeroizing::new(B64.decode(b64.trim()).map_err(|_| t!("câmp nevalid"))?);
    let (outer, _) = read(&der, TAG_SEQUENCE)?;
    let (key_id, rest) = read(outer, TAG_OCTET_STRING)?;
    let (algorithm, rest) = read(rest, TAG_SEQUENCE)?;
    let (ciphertext, _) = read(rest, TAG_OCTET_STRING)?;
    let (oid, params) = read(algorithm, TAG_OID)?;
    let (iv, _) = read(params, TAG_OCTET_STRING)?;

    let key = keys
        .iter()
        .find(|(id, _)| id.as_slice() == key_id)
        .or(if keys.len() == 1 { keys.first() } else { None })
        .map(|(_, key)| key)
        .ok_or(t!("cheia elementului nu e în key4.db"))?;

    let plain = if oid == OID_3DES_CBC {
        let key: [u8; 24] = key.get(..24).and_then(|k| k.try_into().ok()).ok_or(t!("cheie 3DES scurtă"))?;
        let key = Zeroizing::new(key);
        let iv: [u8; 8] = iv.try_into().map_err(|_| t!("vector 3DES greșit"))?;
        unpad(Zeroizing::new(TripleDes::new(&key).decrypt_cbc(iv, ciphertext)?), 8)?
    } else if oid == OID_AES256_CBC {
        let key: [u8; 32] = key.get(..32).and_then(|k| k.try_into().ok()).ok_or(t!("cheie AES scurtă"))?;
        let key = Zeroizing::new(key);
        let iv: [u8; 16] = iv.try_into().map_err(|_| t!("vector AES greșit"))?;
        unpad(aes256_cbc_decrypt(&key, &iv, ciphertext)?, 16)?
    } else {
        return Err(t!("algoritm necunoscut").into());
    };
    let text = String::from_utf8(plain.to_vec()).map_err(|_| t!("text nevalid"))?;
    Ok(Zeroizing::new(text))
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    type HmacSha256 = Hmac<Sha256>;
    let prf = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC takes any key length");
    for (index, chunk) in out.chunks_mut(32).enumerate() {
        let mut mac = prf.clone();
        mac.update(salt);
        mac.update(&(index as u32 + 1).to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut mac = prf.clone();
            mac.update(&u);
            u = mac.finalize().into_bytes();
            t.iter_mut().zip(u.iter()).for_each(|(a, b)| *a ^= b);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Secret, String> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(t!("date AES de lungime greșită").into());
    }
    let cipher = aes::Aes256::new(GenericArray::from_slice(key));
    let mut previous = *iv;
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    for chunk in data.chunks_exact(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for (byte, prev) in block.iter_mut().zip(previous.iter()) {
            *byte ^= prev;
        }
        out.extend_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
    Ok(out)
}

/// Removes PKCS#7 padding; a wrong key almost always leaves invalid padding.
fn unpad(mut data: Secret, block: usize) -> Result<Secret, String> {
    let n = *data.last().ok_or(t!("date goale"))? as usize;
    if n == 0 || n > block || n > data.len() || data[data.len() - n..].iter().any(|&b| b as usize != n) {
        return Err(t!("decriptare eșuată").into());
    }
    let len = data.len() - n;
    data.truncate(len);
    Ok(data)
}

/// Reads one DER element with `tag`; returns its content and what follows it.
fn read(input: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let bad = || t!("structură DER nevalidă").to_string();
    let (&found, rest) = input.split_first().ok_or_else(bad)?;
    if found != tag {
        return Err(bad());
    }
    let (&first, mut rest) = rest.split_first().ok_or_else(bad)?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return Err(bad());
        }
        let len = rest[..count].iter().fold(0usize, |acc, &b| (acc << 8) | b as usize);
        rest = &rest[count..];
        len
    };
    if rest.len() < len {
        return Err(bad());
    }
    Ok((&rest[..len], &rest[len..]))
}

fn integer(bytes: &[u8]) -> Result<u32, String> {
    let bytes = match bytes {
        [0, rest @ ..] => rest,
        other => other,
    };
    if bytes.is_empty() || bytes.len() > 4 {
        return Err(t!("număr de iterații nevalid").into());
    }
    let value = bytes.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
    if value == 0 || value > MAX_ITERATIONS {
        return Err(t!("număr de iterații nevalid").into());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    //! A Firefox profile built here with the same formats, encrypted by the test itself.
    use super::*;
    use aes::cipher::BlockEncrypt;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        der(TAG_SEQUENCE, &parts.concat())
    }

    fn pad(data: &[u8], block: usize) -> Vec<u8> {
        let n = block - data.len() % block;
        let mut out = data.to_vec();
        out.extend(std::iter::repeat_n(n as u8, n));
        out
    }

    fn aes_encrypt(key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        let cipher = aes::Aes256::new(GenericArray::from_slice(key));
        let mut previous = *iv;
        let mut out = Vec::new();
        for chunk in pad(plain, 16).chunks_exact(16) {
            let mut block = GenericArray::clone_from_slice(chunk);
            for (b, p) in block.iter_mut().zip(previous.iter()) {
                *b ^= p;
            }
            cipher.encrypt_block(&mut block);
            previous.copy_from_slice(&block);
            out.extend_from_slice(&block);
        }
        out
    }

    fn tdes_encrypt(key: &[u8; 24], iv: [u8; 8], plain: &[u8]) -> Vec<u8> {
        let tdes = TripleDes::new(key);
        let mut previous = u64::from_be_bytes(iv);
        let mut out = Vec::new();
        for chunk in pad(plain, 8).chunks_exact(8) {
            previous = tdes.encrypt_block(u64::from_be_bytes(chunk.try_into().unwrap()) ^ previous);
            out.extend_from_slice(&previous.to_be_bytes());
        }
        out
    }

    /// A key4.db value in the PBES2 form.
    fn pbes2(global_salt: &[u8], password: &[u8], plain: &[u8]) -> Vec<u8> {
        let salt = [5u8; 32];
        let iv14 = [9u8; 14];
        let hashed = Sha1::new().chain_update(global_salt).chain_update(password).finalize();
        let mut key = [0u8; 32];
        pbkdf2_sha256(&hashed, &salt, 1000, &mut key);
        let mut iv = [0u8; 16];
        iv[0] = 4;
        iv[1] = 14;
        iv[2..].copy_from_slice(&iv14);
        let params = seq(&[
            seq(&[
                der(TAG_OID, OID_PBKDF2),
                seq(&[
                    der(TAG_OCTET_STRING, &salt),
                    der(TAG_INTEGER, &[0x03, 0xE8]),
                    der(TAG_INTEGER, &[32]),
                    seq(&[der(TAG_OID, OID_HMAC_SHA256), der(0x05, &[])]),
                ]),
            ]),
            seq(&[der(TAG_OID, OID_AES256_CBC), der(TAG_OCTET_STRING, &iv14)]),
        ]);
        seq(&[
            seq(&[der(TAG_OID, OID_PBES2), params]),
            der(TAG_OCTET_STRING, &aes_encrypt(&key, &iv, plain)),
        ])
    }

    /// A key4.db value in the older SHA-1 / triple DES form.
    fn sha1_3des(global_salt: &[u8], password: &[u8], plain: &[u8]) -> Vec<u8> {
        let entry_salt = [3u8; 20];
        let (key, iv) = sha1_3des_key(global_salt, password, &entry_salt);
        seq(&[
            seq(&[
                der(TAG_OID, OID_SHA1_3DES),
                seq(&[der(TAG_OCTET_STRING, &entry_salt), der(TAG_INTEGER, &[1])]),
            ]),
            der(TAG_OCTET_STRING, &tdes_encrypt(&key, iv, plain)),
        ])
    }

    const KEY_ID: [u8; 16] = [0xF8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    fn key4(primary: &str, aes: bool, login_key: &[u8]) -> Vec<u8> {
        let global_salt = [1u8; 20];
        let wrap = |plain: &[u8]| {
            if aes {
                pbes2(&global_salt, primary.as_bytes(), plain)
            } else {
                sha1_3des(&global_salt, primary.as_bytes(), plain)
            }
        };
        let path = std::env::temp_dir().join(format!(
            "umbra_key4_{}_{}.db",
            std::process::id(),
            rand_suffix()
        ));
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE metaData (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2);
                 CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a11, a102);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?1, ?2)",
                rusqlite::params![global_salt.to_vec(), wrap(b"password-check")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO nssPrivate (id, a11, a102) VALUES (1, ?1, ?2)",
                rusqlite::params![wrap(login_key), KEY_ID.to_vec()],
            )
            .unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        bytes
    }

    fn rand_suffix() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    fn login_field(login_key: &[u8], aes: bool, text: &str) -> String {
        let blob = if aes {
            let iv = [2u8; 16];
            seq(&[
                der(TAG_OCTET_STRING, &KEY_ID),
                seq(&[der(TAG_OID, OID_AES256_CBC), der(TAG_OCTET_STRING, &iv)]),
                der(
                    TAG_OCTET_STRING,
                    &aes_encrypt(login_key.try_into().unwrap(), &iv, text.as_bytes()),
                ),
            ])
        } else {
            let iv = [4u8; 8];
            seq(&[
                der(TAG_OCTET_STRING, &KEY_ID),
                seq(&[der(TAG_OID, OID_3DES_CBC), der(TAG_OCTET_STRING, &iv)]),
                der(
                    TAG_OCTET_STRING,
                    &tdes_encrypt(login_key[..24].try_into().unwrap(), iv, text.as_bytes()),
                ),
            ])
        };
        B64.encode(blob)
    }

    fn logins(login_key: &[u8], aes: bool) -> Vec<u8> {
        serde_json::json!({
            "nextId": 3,
            "logins": [
                {
                    "id": 1,
                    "hostname": "https://mail.example.com",
                    "encryptedUsername": login_field(login_key, aes, "ana@example.com"),
                    "encryptedPassword": login_field(login_key, aes, "Parolă-ă1!"),
                },
                {
                    "id": 2,
                    "hostname": "https://broken.example",
                    "encryptedUsername": "bm90IGRlcg==",
                    "encryptedPassword": "bm90IGRlcg==",
                }
            ]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn pbkdf2_matches_rfc_7914() {
        let mut out = [0u8; 64];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(
            hex(&out[..16]),
            "55ac046e56e3089fec1691c22544b605"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_new_profile_without_primary_password_imports() {
        let login_key = [6u8; 32];
        let res = import_firefox(&logins(&login_key, true), &key4("", true, &login_key), None).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].title, "mail.example.com");
        assert_eq!(res.entries[0].username, "ana@example.com");
        assert_eq!(res.entries[0].password, "Parolă-ă1!");
        assert_eq!(res.warnings.len(), 1, "the broken entry is reported");
    }

    /// UV-04: an account without a password is told, and the source then stays.
    #[test]
    fn an_account_without_a_password_is_told() {
        let login_key = [6u8; 32];
        let field = |text: &str| login_field(&login_key, true, text);
        let login = |id: u32, password: &str| {
            serde_json::json!({ "id": id, "hostname": "https://a.ro", "encryptedUsername": field("ana"), "encryptedPassword": field(password) })
        };
        let json = |list: Vec<serde_json::Value>| serde_json::json!({ "nextId": 9, "logins": list }).to_string().into_bytes();
        let db = key4("", true, &login_key);
        let all = import_firefox(&json(vec![login(1, "p")]), &db, None).unwrap();
        assert!(!all.left_behind && all.warnings.is_empty());
        let some = import_firefox(&json(vec![login(1, "p"), login(2, "")]), &db, None).unwrap();
        assert_eq!(some.entries.len(), 1);
        assert!(some.left_behind);
        assert!(some.warnings.len() == 1 && some.warnings[0].starts_with("1 "), "{:?}", some.warnings);
    }

    #[test]
    fn an_old_profile_with_triple_des_imports() {
        let login_key = [8u8; 24];
        let res = import_firefox(&logins(&login_key, false), &key4("", false, &login_key), None).unwrap();
        assert_eq!(res.entries.len(), 1);
        assert_eq!(res.entries[0].password, "Parolă-ă1!");
    }

    #[test]
    fn the_primary_password_is_asked_for_and_checked() {
        let login_key = [6u8; 32];
        let db = key4("secret primar", true, &login_key);
        let json = logins(&login_key, true);
        assert_eq!(import_firefox(&json, &db, None).unwrap_err(), FIREFOX_PASSWORD_NEEDED);
        assert_eq!(
            import_firefox(&json, &db, Some("greșit")).unwrap_err(),
            FIREFOX_PASSWORD_WRONG
        );
        let res = import_firefox(&json, &db, Some("secret primar")).unwrap();
        assert_eq!(res.entries[0].username, "ana@example.com");
    }

    #[test]
    fn broken_files_are_refused_without_panic() {
        let login_key = [6u8; 32];
        let db = key4("", true, &login_key);
        assert!(import_firefox(b"{}", b"not sqlite", None).is_err());
        assert!(import_firefox(b"not json", &db, None).is_err());
        let mut cut = db.clone();
        cut.truncate(db.len() / 2);
        // A cut database may or may not still hold the tables; it must not panic.
        let _ = import_firefox(&logins(&login_key, true), &cut, None);
        // Every prefix of a DER value is refused cleanly.
        let value = pbes2(&[1u8; 20], b"", b"password-check");
        for len in 0..value.len() {
            assert!(decrypt_pbe(&value[..len], &[1u8; 20], b"").is_err());
        }
    }
}
