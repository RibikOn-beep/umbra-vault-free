//! Container format v2 (Lăcătul TPM, Faza 1): a random vault master key (VMK) kept in two
//! independent slots.
//!
//! ```text
//! Slot A (daily)     P     = Argon2id(password [+ keyfile], salt_A)
//!                    auth  = KDF(P, "tpm-auth")            -> authorization value for the TPM
//!                    S     = 32 random bytes sealed in the TPM (or zeros without hardware)
//!                    KEK_A = KDF(P ‖ S)                    slot A = AEAD(KEK_A, VMK)
//! Slot R (recovery)  R     = 32 random bytes, split 2-of-3 into recovery codes
//!                    KEK_R = KDF(R)                        slot R = AEAD(KEK_R, VMK)
//! ```
//!
//! Layout inside the zero-header container (everything looks like random noise):
//! - block 0, bytes 0..32: decoy salt (v1, unchanged); 32..64: salt_A masked with the keyfile;
//!   64..96: recovery salt; 96..192: commitments of the three recovery codes.
//! - hardware record (KDF profile, hardware kind, sealed object): block at a position derived
//!   from salt_A, masked with a keystream derived from salt_A. It holds nothing derived from the
//!   password, so it gives no offline password oracle.
//! - slot A: block at a position derived from salt_A; slot R: block at a position derived from R.
//! - the index (encrypted with the VMK) records the three positions so data never overwrites them.
//!
//! Up to Umbra 1.0.1 the position of slot A came from P. Slot A never changes between two key
//! changes, so whoever had several copies of the file could tell, without the chip, which
//! passwords point at a block that changes and are therefore wrong. The version in the hardware
//! record says which rule a file follows. A chip-bound vault under the old rule is moved to the
//! new one when it opens with its password, and any vault when its password changes: the whole
//! region of the vault is then written again, so the move itself shows nothing either. Without a
//! chip the password can be tried on the file anyway, so there the rule can wait.
//!
//! All KDF steps use BLAKE3 `derive_key` with distinct context strings (the role HKDF has in
//! the design document).
//!
//! "Pregătire pentru actualizare" (Faza 2, design section 4.1): the hardware record can also
//! hold a second sealed object with the same S, bound to the password only (no PCR7), with the
//! time it was made and the TPM restart counter. It lets one unlock survive a BIOS or Secure Boot
//! update. The window closes when it is used, after a restart in which PCR7 did not change, or
//! after 7 days. Closing it always replaces S (new S, new hardware record, new slot A), so a
//! backup copied while the window was open gives no lasting PCR7-free path to the vault.

use crate::aead::{open_block, seal_block, BLOCK_SIZE};
use crate::container::{
    create_temp_sibling_file, fingerprint_file, init_slot_in_buffer, lock_vault, move_new_file,
    open_container, read_index_chain, replace_file, slot_range, write_full_file_verified,
    write_new_file_verified, OpenedBy, UnlockCredentials, UnlockedVault, INDEX_CHUNK_HEADER, MIN_CONTAINER_BLOCKS,
};
use crate::vault_lock::VaultLock;
use crate::error::CryptoError;
use crate::hardware::{HardwareSealer, HwError, SealPolicy, HW_KIND_NONE};
use crate::kdf::{
    derive_auth_key, derive_block_keys, derive_envelope_mask, derive_slot_anchor, KdfProfile,
};
use crate::model::{KeyLayout, SlotKind, VaultEntrySecret, VaultIndex};
use crate::ram_guard::{fill_random, random_array, MaskedKey64};
use crate::shamir::{combine_shares, split_secret, RecoveryShare};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const AUTH_SALT: Range<usize> = 32..64;
const RECOVERY_SALT: Range<usize> = 64..96;
const COMMITMENTS: Range<usize> = 96..192;

/// Positions tried for each key block. The first free one is used when writing; all are tried
/// in order when reading, so a block can still be placed in an almost full container.
const POSITION_CANDIDATES: u32 = 64;

const FORMAT_VERSION: u8 = 2;
/// Versions of the hardware record: where slot A is.
const POSITION_FROM_PASSWORD: u8 = 2;
const POSITION_FROM_SALT: u8 = 3;
const SLOT_KIND_AUTH: u8 = 1;
const SLOT_KIND_RECOVERY: u8 = 2;
const HW_TAG_LEN: usize = 16;

/// How long an unused "Pregătire pentru actualizare" window stays open: 7 days.
pub const UPDATE_WINDOW_SECONDS: u64 = 7 * 24 * 3600;
/// A window whose start lies further in the future than this is treated as closed.
const MAX_CLOCK_SKEW_SECONDS: u64 = 24 * 3600;
const WINDOW_MARKER: u8 = 1;

/// Names tried for the copy made before the move to the new positions.
const OLD_FORMAT_COPIES: u32 = 9;

const POS_HW: &str = "umbra-vault-v2-position-hardware-record";
const POS_AUTH_OLD: &str = "umbra-vault-v2-position-auth-slot";
const POS_AUTH: &str = "umbra-vault-v3-position-auth-slot";
const POS_RECOVERY: &str = "umbra-vault-v2-position-recovery-slot";

/// Daily credentials of a v2 vault. The hardware secret is obtained from the device.
pub struct AuthCredentials<'a> {
    pub password: &'a [u8],
    pub keyfile_hash: Option<&'a [u8; 32]>,
}

/// One recovery code: the set it belongs to and its Shamir share of R.
/// The printable format (Base32 Crockford with group checksums) arrives in Faza 3.
#[derive(Clone)]
pub struct RecoveryCode {
    pub set_id: [u8; 8],
    pub share: RecoveryShare,
}

/// The three recovery codes, returned exactly once when they are generated.
/// Nothing in the container allows rebuilding them.
pub struct RecoveryKit {
    pub codes: Vec<RecoveryCode>,
}

/// What opening a v2 vault did to its hardware binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwareEvent {
    /// The boot state had changed (BIOS or Secure Boot update) and the vault opened through the
    /// update window. A new hardware secret was sealed on the new boot state; the window is closed.
    ResealedAfterUpdate,
    /// The update window closed without being needed (a restart without a boot-state change, or
    /// 7 days passed). The hardware secret was replaced.
    UpdateWindowClosed,
    /// Re-sealing or closing the window failed. The vault is open and the file is unchanged;
    /// the next opening tries again.
    MaintenanceFailed(String),
}

/// Parameters for creating a new v2 container.
pub struct CreateV2Options<'a> {
    pub path: &'a Path,
    pub total_blocks: u32,
    pub auth: AuthCredentials<'a>,
    pub profile: KdfProfile,
    /// `None` creates a vault without hardware binding (S = zeros).
    pub hardware: Option<&'a dyn HardwareSealer>,
    /// Optional decoy slot, still in the v1 format (experimental, see the design document).
    pub decoy_creds: Option<UnlockCredentials<'a>>,
}

// ---------------------------------------------------------------------------------------------
// Key derivations
// ---------------------------------------------------------------------------------------------

fn derive32(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(*h.finalize().as_bytes())
}

fn derive64(context: &str, parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(p);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    h.finalize_xof().fill(&mut *out);
    out
}

fn tpm_auth(p: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    derive32("umbra-vault-v2-tpm-auth", &[p])
}

fn kek_auth(p: &[u8; 64], s: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    derive64("umbra-vault-v2-kek-auth", &[p, s])
}

fn kek_recovery(r: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    derive64("umbra-vault-v2-kek-recovery", &[r])
}

fn vault_identifier(vmk: &[u8; 64]) -> [u8; 32] {
    *derive32("umbra-vault-v2-vault-identifier", &[vmk])
}

fn commitment(recovery_salt: &[u8], code: &RecoveryCode) -> [u8; 32] {
    *derive32(
        "umbra-vault-v2-recovery-commit",
        &[
            recovery_salt,
            &[code.share.index],
            &code.set_id,
            &code.share.data,
        ],
    )
}

fn profile_id(profile: KdfProfile) -> u8 {
    match profile {
        KdfProfile::Standard => 1,
        KdfProfile::Paranoid => 2,
        #[cfg(feature = "test-kdf")]
        KdfProfile::TestOnly => 0xFE,
    }
}

fn profile_from_id(id: u8) -> Option<KdfProfile> {
    match id {
        1 => Some(KdfProfile::Standard),
        2 => Some(KdfProfile::Paranoid),
        #[cfg(feature = "test-kdf")]
        0xFE => Some(KdfProfile::TestOnly),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Positions
// ---------------------------------------------------------------------------------------------

fn candidate(context: &str, key: &[u8], k: u32, range: (u32, u32)) -> u32 {
    let span = range.1.saturating_sub(range.0).max(1) as u64;
    let digest = derive32(context, &[key, &k.to_le_bytes()]);
    let v = u64::from_le_bytes(digest[0..8].try_into().expect("8 bytes"));
    range.0 + (v % span) as u32
}

fn pick_position(
    context: &str,
    key: &[u8],
    range: (u32, u32),
    used: &mut HashSet<u32>,
) -> Result<u32, CryptoError> {
    for k in 0..POSITION_CANDIDATES {
        let pos = candidate(context, key, k, range);
        if used.insert(pos) {
            return Ok(pos);
        }
    }
    Err(CryptoError::ContainerFull)
}

// ---------------------------------------------------------------------------------------------
// Block encodings
// ---------------------------------------------------------------------------------------------

struct HwRecord {
    version: u8,
    profile: KdfProfile,
    hw_kind: u8,
    /// Sealed with `SealPolicy::BootStateAndAuth`.
    sealed: Vec<u8>,
    window: Option<WindowRecord>,
}

/// The temporary object of "Pregătire pentru actualizare": same S, `SealPolicy::AuthOnly`.
struct WindowRecord {
    started_at: u64,
    boot_counter: u32,
    sealed: Vec<u8>,
}

impl HwRecord {
    fn auth_position<'k>(&self, salt: &'k [u8; 32], p: &'k [u8; 64]) -> (&'static str, &'k [u8]) {
        auth_position(self.version, salt, p)
    }
}

/// What the position of slot A is derived from.
fn auth_position<'k>(version: u8, salt: &'k [u8; 32], p: &'k [u8; 64]) -> (&'static str, &'k [u8]) {
    if version == POSITION_FROM_PASSWORD { (POS_AUTH_OLD, p) } else { (POS_AUTH, salt) }
}

#[cfg(feature = "test-kdf")]
thread_local! {
    static WRITE_OLD_POSITIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// For tests: from now on this thread writes, and leaves, slot A where Umbra 1.0.1 did.
#[cfg(feature = "test-kdf")]
pub fn write_old_positions(on: bool) {
    WRITE_OLD_POSITIONS.set(on);
}

fn version_to_write() -> u8 {
    #[cfg(feature = "test-kdf")]
    if WRITE_OLD_POSITIONS.get() {
        return POSITION_FROM_PASSWORD;
    }
    POSITION_FROM_SALT
}

impl WindowRecord {
    fn is_open(&self, now: u64) -> bool {
        self.started_at <= now.saturating_add(MAX_CLOCK_SKEW_SECONDS)
            && now.saturating_sub(self.started_at) < UPDATE_WINDOW_SECONDS
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hw_keystream(salt: &[u8; 32], pos: u32) -> Vec<u8> {
    let mut h = blake3::Hasher::new_derive_key("umbra-vault-v2-hardware-record-mask");
    h.update(salt);
    h.update(&pos.to_le_bytes());
    let mut ks = vec![0u8; BLOCK_SIZE];
    h.finalize_xof().fill(&mut ks);
    ks
}

fn hw_tag(salt: &[u8; 32], pos: u32, body: &[u8]) -> [u8; HW_TAG_LEN] {
    let d = derive32(
        "umbra-vault-v2-hardware-record-tag",
        &[salt, &pos.to_le_bytes(), body],
    );
    d[..HW_TAG_LEN].try_into().expect("16 bytes")
}

fn encode_hw_block(
    salt: &[u8; 32],
    pos: u32,
    record: &HwRecord,
) -> Result<[u8; BLOCK_SIZE], CryptoError> {
    let too_large = || CryptoError::InvalidFormat("sealed object too large".into());
    let mut body = vec![record.version, profile_id(record.profile), record.hw_kind];
    let sealed_len = u16::try_from(record.sealed.len()).map_err(|_| too_large())?;
    body.extend_from_slice(&sealed_len.to_le_bytes());
    body.extend_from_slice(&record.sealed);
    if let Some(window) = &record.window {
        let window_len = u16::try_from(window.sealed.len()).map_err(|_| too_large())?;
        body.push(WINDOW_MARKER);
        body.extend_from_slice(&window.started_at.to_le_bytes());
        body.extend_from_slice(&window.boot_counter.to_le_bytes());
        body.extend_from_slice(&window_len.to_le_bytes());
        body.extend_from_slice(&window.sealed);
    }
    if HW_TAG_LEN + 2 + body.len() > BLOCK_SIZE {
        return Err(CryptoError::InvalidFormat("sealed object too large".into()));
    }

    let mut block = [0u8; BLOCK_SIZE];
    fill_random(&mut block)?;
    block[..HW_TAG_LEN].copy_from_slice(&hw_tag(salt, pos, &body));
    block[HW_TAG_LEN..HW_TAG_LEN + 2].copy_from_slice(&(body.len() as u16).to_le_bytes());
    block[HW_TAG_LEN + 2..HW_TAG_LEN + 2 + body.len()].copy_from_slice(&body);
    for (b, k) in block.iter_mut().zip(hw_keystream(salt, pos)) {
        *b ^= k;
    }
    Ok(block)
}

fn decode_hw_block(salt: &[u8; 32], pos: u32, block: &[u8; BLOCK_SIZE]) -> Option<HwRecord> {
    let plain: Vec<u8> = block
        .iter()
        .zip(hw_keystream(salt, pos))
        .map(|(b, k)| b ^ k)
        .collect();
    let len = u16::from_le_bytes([plain[HW_TAG_LEN], plain[HW_TAG_LEN + 1]]) as usize;
    if len < 5 || HW_TAG_LEN + 2 + len > BLOCK_SIZE {
        return None;
    }
    let body = &plain[HW_TAG_LEN + 2..HW_TAG_LEN + 2 + len];
    if hw_tag(salt, pos, body)
        .ct_eq(&plain[..HW_TAG_LEN])
        .unwrap_u8()
        != 1
    {
        return None;
    }
    if !matches!(body[0], POSITION_FROM_PASSWORD | POSITION_FROM_SALT) {
        return None;
    }
    let profile = profile_from_id(body[1])?;
    let sealed_len = u16::from_le_bytes([body[3], body[4]]) as usize;
    if 5 + sealed_len > body.len() {
        return None;
    }
    let rest = &body[5 + sealed_len..];
    let window = match rest.split_first() {
        None => None,
        Some((&WINDOW_MARKER, w)) if w.len() >= 14 => {
            let started_at = u64::from_le_bytes(w[0..8].try_into().ok()?);
            let boot_counter = u32::from_le_bytes(w[8..12].try_into().ok()?);
            let len = u16::from_le_bytes([w[12], w[13]]) as usize;
            if 14 + len != w.len() {
                return None;
            }
            Some(WindowRecord {
                started_at,
                boot_counter,
                sealed: w[14..].to_vec(),
            })
        }
        Some(_) => return None,
    };
    Some(HwRecord {
        version: body[0],
        profile,
        hw_kind: body[2],
        sealed: body[5..5 + sealed_len].to_vec(),
        window,
    })
}

fn seal_slot(
    kek: &[u8; 64],
    pos: u32,
    kind: u8,
    vmk: &[u8; 64],
) -> Result<[u8; BLOCK_SIZE], CryptoError> {
    let mut payload = Zeroizing::new([0u8; 66]);
    payload[0] = FORMAT_VERSION;
    payload[1] = kind;
    payload[2..].copy_from_slice(vmk);
    let (outer, inner) = derive_block_keys(kek, pos, 0);
    seal_block(&outer, &inner, pos, 0, &payload[..])
}

fn read_block(file: &mut File, pos: u32) -> Result<[u8; BLOCK_SIZE], CryptoError> {
    let mut blk = [0u8; BLOCK_SIZE];
    file.seek(SeekFrom::Start(pos as u64 * BLOCK_SIZE as u64))?;
    file.read_exact(&mut blk)?;
    Ok(blk)
}

/// Tries the candidate positions of a slot and returns the VMK from the first that decrypts.
fn open_slot(
    file: &mut File,
    kek: &[u8; 64],
    (position_context, position_key): (&str, &[u8]),
    range: (u32, u32),
    kind: u8,
) -> Result<Option<Zeroizing<[u8; 64]>>, CryptoError> {
    for k in 0..POSITION_CANDIDATES {
        let pos = candidate(position_context, position_key, k, range);
        let blk = read_block(file, pos)?;
        let (outer, inner) = derive_block_keys(kek, pos, 0);
        if let Ok(payload) = open_block(&outer, &inner, pos, 0, &blk) {
            if payload.len() == 66 && payload[0] == FORMAT_VERSION && payload[1] == kind {
                let mut vmk = Zeroizing::new([0u8; 64]);
                vmk.copy_from_slice(&payload[2..]);
                return Ok(Some(vmk));
            }
        }
    }
    Ok(None)
}

fn find_hw_record(
    file: &mut File,
    salt: &[u8; 32],
    range: (u32, u32),
) -> Result<Option<HwRecord>, CryptoError> {
    for k in 0..POSITION_CANDIDATES {
        let pos = candidate(POS_HW, salt, k, range);
        let blk = read_block(file, pos)?;
        if let Some(record) = decode_hw_block(salt, pos, &blk) {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

fn container_geometry(file: &File) -> Result<u32, CryptoError> {
    let len = file.metadata()?.len();
    if len < MIN_CONTAINER_BLOCKS as u64 * BLOCK_SIZE as u64 || len % BLOCK_SIZE as u64 != 0 {
        return Err(CryptoError::InvalidFormat(
            "invalid container size (must be block-aligned and >= 2 MiB)".into(),
        ));
    }
    Ok((len / BLOCK_SIZE as u64) as u32)
}

fn unmask_salt(block0: &[u8; BLOCK_SIZE], keyfile_hash: Option<&[u8; 32]>) -> [u8; 32] {
    let mask = derive_envelope_mask(None, keyfile_hash);
    let mut salt = [0u8; 32];
    for (i, b) in salt.iter_mut().enumerate() {
        *b = block0[AUTH_SALT.start + i] ^ mask[i];
    }
    salt
}

// ---------------------------------------------------------------------------------------------
// Building slots
// ---------------------------------------------------------------------------------------------

struct AuthParts {
    salt: [u8; 32],
    masked_salt: [u8; 32],
    p: Zeroizing<[u8; 64]>,
    hw_pos: u32,
    auth_pos: u32,
    /// Start of the update window written in the new hardware record, if any.
    window_started: Option<u64>,
    blocks: Vec<(u32, [u8; BLOCK_SIZE])>,
}

/// New salt, Argon2, new hardware secret: a complete new slot A.
fn build_auth(
    vmk: &[u8; 64],
    auth: &AuthCredentials<'_>,
    profile: KdfProfile,
    hardware: Option<&dyn HardwareSealer>,
    range: (u32, u32),
    used: &mut HashSet<u32>,
) -> Result<AuthParts, CryptoError> {
    let salt = random_array::<32>()?;
    let p = derive_auth_key(auth.password, auth.keyfile_hash, &salt, profile)?;
    let derived = DerivedAuth {
        salt,
        p,
        profile,
        keyfile_hash: auth.keyfile_hash,
    };
    build_auth_from(vmk, derived, hardware, None, range, used)
}

/// Salt and P already known (from Argon2 run once), for slot A rebuilt with a new hardware
/// secret. Keeping salt and P means no second Argon2 run and the same password still works.
struct DerivedAuth<'a> {
    salt: [u8; 32],
    p: Zeroizing<[u8; 64]>,
    profile: KdfProfile,
    keyfile_hash: Option<&'a [u8; 32]>,
}

/// Builds the hardware record and slot A from salt and P: a new random S, sealed on the current
/// boot state and, with `window_at`, also sealed under the password only as an update window.
fn build_auth_from(
    vmk: &[u8; 64],
    derived: DerivedAuth<'_>,
    hardware: Option<&dyn HardwareSealer>,
    window_at: Option<u64>,
    range: (u32, u32),
    used: &mut HashSet<u32>,
) -> Result<AuthParts, CryptoError> {
    let DerivedAuth {
        salt,
        p,
        profile,
        keyfile_hash,
    } = derived;
    let mask = derive_envelope_mask(None, keyfile_hash);
    let mut masked_salt = [0u8; 32];
    for i in 0..32 {
        masked_salt[i] = salt[i] ^ mask[i];
    }

    let (hw_kind, sealed, window, s) = match hardware {
        None if window_at.is_some() => {
            return Err(CryptoError::NotAvailable(
                "an update window needs a hardware-bound vault".into(),
            ))
        }
        None => (HW_KIND_NONE, Vec::new(), None, Zeroizing::new([0u8; 32])),
        Some(device) => {
            let s = Zeroizing::new(random_array::<32>()?);
            let auth = tpm_auth(&p);
            let sealed = device.seal(&auth, &s, SealPolicy::BootStateAndAuth)?;
            let window = match window_at {
                None => None,
                Some(started_at) => Some(WindowRecord {
                    started_at,
                    boot_counter: device.boot_counter()?,
                    sealed: device.seal(&auth, &s, SealPolicy::AuthOnly)?,
                }),
            };
            (device.kind_id(), sealed, window, s)
        }
    };
    let window_started = window.as_ref().map(|w| w.started_at);

    let version = version_to_write();
    let hw_pos = pick_position(POS_HW, &salt, range, used)?;
    let hw_block = encode_hw_block(
        &salt,
        hw_pos,
        &HwRecord {
            version,
            profile,
            hw_kind,
            sealed,
            window,
        },
    )?;
    let (context, key) = auth_position(version, &salt, &p);
    let auth_pos = pick_position(context, key, range, used)?;
    let slot_a = seal_slot(&kek_auth(&p, &s), auth_pos, SLOT_KIND_AUTH, vmk)?;

    Ok(AuthParts {
        salt,
        masked_salt,
        p,
        hw_pos,
        auth_pos,
        window_started,
        blocks: vec![(hw_pos, hw_block), (auth_pos, slot_a)],
    })
}

struct RecoveryParts {
    r: Zeroizing<[u8; 32]>,
    recovery_salt: [u8; 32],
    commitments: [[u8; 32]; 3],
    recovery_pos: u32,
    block: [u8; BLOCK_SIZE],
    kit: RecoveryKit,
}

fn build_recovery(
    vmk: &[u8; 64],
    range: (u32, u32),
    used: &mut HashSet<u32>,
) -> Result<RecoveryParts, CryptoError> {
    let r = Zeroizing::new(random_array::<32>()?);
    let set_id = random_array::<8>()?;
    let shares = split_secret(&r[..], 2, 3)?;
    for i in 0..shares.len() {
        for j in i + 1..shares.len() {
            if shares[i].data.ct_eq(&shares[j].data).unwrap_u8() == 1 {
                return Err(CryptoError::ShamirError("duplicate recovery shares".into()));
            }
        }
    }
    let codes: Vec<RecoveryCode> = shares
        .into_iter()
        .map(|share| RecoveryCode { set_id, share })
        .collect();

    let recovery_salt = random_array::<32>()?;
    let mut commitments = [[0u8; 32]; 3];
    for code in &codes {
        commitments[(code.share.index - 1) as usize] = commitment(&recovery_salt, code);
    }
    let recovery_pos = pick_position(POS_RECOVERY, &r[..], range, used)?;
    let block = seal_slot(&kek_recovery(&r), recovery_pos, SLOT_KIND_RECOVERY, vmk)?;
    Ok(RecoveryParts {
        r,
        recovery_salt,
        commitments,
        recovery_pos,
        block,
        kit: RecoveryKit { codes },
    })
}

fn write_recovery_header(block0: &mut [u8; BLOCK_SIZE], parts: &RecoveryParts) {
    block0[RECOVERY_SALT].copy_from_slice(&parts.recovery_salt);
    for (i, c) in parts.commitments.iter().enumerate() {
        let start = COMMITMENTS.start + i * 32;
        block0[start..start + 32].copy_from_slice(c);
    }
}

/// Builds the new slot A of a key change, given the VMK, the slot range and the blocks in use.
type AuthBuilder<'a> = Box<
    dyn FnOnce(&[u8; 64], (u32, u32), &mut HashSet<u32>) -> Result<AuthParts, CryptoError> + 'a,
>;

/// A key change of slot A: how to build it, the keyfile and the hardware device.
type AuthChange<'a> = (
    AuthBuilder<'a>,
    Option<&'a [u8; 32]>,
    Option<&'a dyn HardwareSealer>,
);

/// Slot A to check: the parts just built, the keyfile and the hardware device.
type AuthCheck<'a> = (
    &'a AuthParts,
    Option<&'a [u8; 32]>,
    Option<&'a dyn HardwareSealer>,
);

/// What a freshly written file must satisfy before it replaces the old one.
struct Expectation<'a> {
    vmk: &'a [u8; 64],
    auth: Option<AuthCheck<'a>>,
    recovery: Option<&'a [u8; 32]>,
}

/// Re-reads a written container and checks that the new slots open to the same VMK and that
/// the index is readable. Uses P and R already in memory: no second Argon2 run.
fn verify_file(path: &Path, expect: &Expectation<'_>) -> Result<(), CryptoError> {
    let failed = |what: &str| {
        CryptoError::InvalidFormat(format!("verification of the new container failed: {what}"))
    };
    let mut file = File::open(path)?;
    let total = container_geometry(&file)?;
    let range = slot_range(SlotKind::Hidden, total);
    let block0 = read_block(&mut file, 0)?;

    if let Some((parts, keyfile, hardware)) = expect.auth {
        if unmask_salt(&block0, keyfile) != parts.salt {
            return Err(failed("salt"));
        }
        let record = find_hw_record(&mut file, &parts.salt, range)?
            .ok_or_else(|| failed("hardware record"))?;
        if record.window.as_ref().map(|w| w.started_at) != parts.window_started {
            return Err(failed("update window"));
        }
        let s = unseal_secret(record.hw_kind, &record.sealed, &parts.p, hardware)?;
        if let Some(window) = &record.window {
            let s_window = unseal_secret(record.hw_kind, &window.sealed, &parts.p, hardware)?;
            if s_window.ct_eq(&*s).unwrap_u8() != 1 {
                return Err(failed("update window object"));
            }
        }
        let vmk = open_slot(
            &mut file,
            &kek_auth(&parts.p, &s),
            record.auth_position(&parts.salt, &parts.p),
            range,
            SLOT_KIND_AUTH,
        )?
        .ok_or_else(|| failed("slot A"))?;
        if vmk.ct_eq(expect.vmk).unwrap_u8() != 1 {
            return Err(failed("slot A key"));
        }
    }
    if let Some(r) = expect.recovery {
        let vmk = open_slot(
            &mut file,
            &kek_recovery(r),
            (POS_RECOVERY, &r[..]),
            range,
            SLOT_KIND_RECOVERY,
        )?
        .ok_or_else(|| failed("slot R"))?;
        if vmk.ct_eq(expect.vmk).unwrap_u8() != 1 {
            return Err(failed("slot R key"));
        }
    }
    let anchor = derive_slot_anchor(expect.vmk, range.0, range.1);
    let (index, _) = read_index_chain(&mut file, expect.vmk, anchor, range.0, range.1)
        .map_err(|_| failed("index"))?;
    if index.key_layout.is_none() {
        return Err(failed("key layout"));
    }
    Ok(())
}

fn unseal_secret(
    hw_kind: u8,
    sealed: &[u8],
    p: &[u8; 64],
    hardware: Option<&dyn HardwareSealer>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if hw_kind == HW_KIND_NONE {
        return Ok(Zeroizing::new([0u8; 32]));
    }
    let device = hardware
        .filter(|d| d.kind_id() == hw_kind)
        .ok_or(CryptoError::HardwareRequired)?;
    Ok(device.unseal(sealed, &tpm_auth(p))?)
}

// ---------------------------------------------------------------------------------------------
// Create / open
// ---------------------------------------------------------------------------------------------

struct NewHidden {
    vmk: Zeroizing<[u8; 64]>,
    auth: AuthParts,
    recovery: RecoveryParts,
}

/// Writes a new v2 main vault into `blob` (index with the given audit key and folders).
fn init_v2_hidden(
    blob: &mut [u8],
    total_blocks: u32,
    auth: &AuthCredentials<'_>,
    profile: KdfProfile,
    hardware: Option<&dyn HardwareSealer>,
    audit_key: [u8; 32],
    folders: Vec<String>,
) -> Result<NewHidden, CryptoError> {
    let range = slot_range(SlotKind::Hidden, total_blocks);
    let vmk = Zeroizing::new(random_array::<64>()?);
    let anchor = derive_slot_anchor(&vmk, range.0, range.1);
    let mut used = HashSet::from([anchor]);

    let auth_parts = build_auth(&vmk, auth, profile, hardware, range, &mut used)?;
    let recovery = build_recovery(&vmk, range, &mut used)?;

    let mut index = VaultIndex::new(audit_key);
    index.version = FORMAT_VERSION;
    index.folders = folders;
    index.recovery_unconfirmed = true;
    index.key_layout = Some(KeyLayout {
        hw_block: auth_parts.hw_pos,
        auth_block: auth_parts.auth_pos,
        recovery_block: recovery.recovery_pos,
    });
    let index_bytes = Zeroizing::new(
        rmp_serde::to_vec(&index).map_err(|e| CryptoError::Serialization(e.to_string()))?,
    );
    let mut payload = Zeroizing::new(Vec::with_capacity(INDEX_CHUNK_HEADER + index_bytes.len()));
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&index_bytes);
    let (outer, inner) = derive_block_keys(&vmk, anchor, 0);
    let index_block = seal_block(&outer, &inner, anchor, 0, &payload)?;

    let mut block0 = [0u8; BLOCK_SIZE];
    block0.copy_from_slice(&blob[..BLOCK_SIZE]);
    block0[AUTH_SALT].copy_from_slice(&auth_parts.masked_salt);
    write_recovery_header(&mut block0, &recovery);

    let mut writes = vec![
        (0u32, block0),
        (anchor, index_block),
        (recovery.recovery_pos, recovery.block),
    ];
    writes.extend(auth_parts.blocks.iter().cloned());
    for (pos, data) in writes {
        let off = pos as usize * BLOCK_SIZE;
        blob[off..off + BLOCK_SIZE].copy_from_slice(&data);
    }

    Ok(NewHidden {
        vmk,
        auth: auth_parts,
        recovery,
    })
}

/// A vault without a password is open to whoever has the file: none is made here. Only a v1 vault
/// that already has none keeps it when it is migrated.
fn not_empty(password: &[u8]) -> Result<(), CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::InvalidFormat("the new password is empty".into()));
    }
    Ok(())
}

/// Creates a new v2 container and returns its three recovery codes (shown once, never stored).
pub fn create_container_v2(opts: CreateV2Options<'_>) -> Result<RecoveryKit, CryptoError> {
    if opts.total_blocks < MIN_CONTAINER_BLOCKS {
        return Err(CryptoError::InvalidFormat(format!(
            "container must have at least {MIN_CONTAINER_BLOCKS} blocks"
        )));
    }
    not_empty(opts.auth.password)?;
    if let Some(ref decoy) = opts.decoy_creds {
        not_empty(decoy.password)?;
    }
    let mut blob = vec![0u8; opts.total_blocks as usize * BLOCK_SIZE];
    fill_random(&mut blob)?;

    if let Some(ref decoy) = opts.decoy_creds {
        let decoy_salt = random_array::<32>()?;
        let mask = derive_envelope_mask(decoy.tpm_secret, decoy.keyfile_hash);
        for i in 0..32 {
            blob[i] = decoy_salt[i] ^ mask[i];
        }
        init_slot_in_buffer(
            &mut blob,
            opts.total_blocks,
            SlotKind::Decoy,
            &decoy_salt,
            decoy,
        )?;
    }

    let hidden = init_v2_hidden(
        &mut blob,
        opts.total_blocks,
        &opts.auth,
        opts.profile,
        opts.hardware,
        random_array::<32>()?,
        Vec::new(),
    )?;
    let expect = Expectation {
        vmk: &hidden.vmk,
        auth: Some((&hidden.auth, opts.auth.keyfile_hash, opts.hardware)),
        recovery: Some(&hidden.recovery.r),
    };
    write_new_file_verified(opts.path, &blob, Some(&|p: &Path| verify_file(p, &expect)))?;
    blob.iter_mut().for_each(|b| *b = 0);
    Ok(hidden.recovery.kit)
}

fn finish_open(
    path: &Path,
    file: &mut File,
    total_blocks: u32,
    slot: SlotKind,
    vmk: Zeroizing<[u8; 64]>,
    opened_by: OpenedBy,
    lock: VaultLock,
) -> Result<UnlockedVault, CryptoError> {
    let range = slot_range(slot, total_blocks);
    let anchor_block = derive_slot_anchor(&vmk, range.0, range.1);
    let (index, index_chain) = read_index_chain(file, &vmk, anchor_block, range.0, range.1)?;
    if slot == SlotKind::Hidden && index.key_layout.is_none() {
        return Err(CryptoError::InvalidFormat(
            "v2 index without key layout".into(),
        ));
    }
    let vault_identifier = vault_identifier(&vmk);
    let disk_fingerprint = fingerprint_file(file)?;
    lock.opened();
    Ok(UnlockedVault {
        disk_fingerprint,
        _lock: lock,
        recovered: false,
        path: path.to_path_buf(),
        total_blocks,
        slot,
        vault_identifier,
        anchor_block,
        index_chain,
        masked_root: MaskedKey64::from_raw(vmk)?,
        opened_by,
        update_window_started: None,
        hardware_event: None,
        // The recovery codes do not tell where slot A is.
        old_positions: opened_by == OpenedBy::Recovery,
        format_renewed: None,
        index,
    })
}

/// Opens a v2 container with the daily credentials.
///
/// Returns `NotFormatV2` without running Argon2 when no v2 hardware record is found (a v1
/// container, a wrong keyfile, or not an UmbraVault file), so the caller can fall back to v1.
/// With hardware binding, a wrong password is refused by the device (`Hardware(AuthFailed)`).
///
/// If the boot state changed (`Hardware(BootStateChanged)`, not counted by the device), an open
/// update window is used instead; an expired one gives `UpdateWindowExpired`. Either way the
/// next step for the user is the recovery codes. After a successful opening the update window is
/// closed when it was used, when the machine restarted since it was made, or after 7 days: a new
/// hardware secret is sealed on the current boot state before the vault is returned.
/// `UnlockedVault::hardware_event` says what was done.
///
/// A chip-bound vault whose slot A is still at a position that depends on the password is moved
/// to the new positions in the same way, after a copy of the file is put beside it
/// ([`old_format_copies`]). `UnlockedVault::format_renewed` says whether it was.
pub fn open_container_v2(
    path: &Path,
    auth: &AuthCredentials<'_>,
    hardware: Option<&dyn HardwareSealer>,
) -> Result<UnlockedVault, CryptoError> {
    open_container_v2_at(path, auth, hardware, unix_now())
}

/// `open_container_v2` with an explicit clock (Unix seconds), for tests and diagnostics.
pub fn open_container_v2_at(
    path: &Path,
    auth: &AuthCredentials<'_>,
    hardware: Option<&dyn HardwareSealer>,
    now: u64,
) -> Result<UnlockedVault, CryptoError> {
    let lock = lock_vault(path)?;
    let mut file = File::open(path)?;
    let total_blocks = container_geometry(&file)?;
    let range = slot_range(SlotKind::Hidden, total_blocks);
    let block0 = read_block(&mut file, 0)?;
    let salt = unmask_salt(&block0, auth.keyfile_hash);

    let record = find_hw_record(&mut file, &salt, range)?.ok_or(CryptoError::NotFormatV2)?;
    if record.hw_kind != HW_KIND_NONE && hardware.is_none() {
        return Err(CryptoError::HardwareRequired);
    }
    let p = derive_auth_key(auth.password, auth.keyfile_hash, &salt, record.profile)?;
    let (s, via_window) = match unseal_secret(record.hw_kind, &record.sealed, &p, hardware) {
        Ok(s) => (s, false),
        Err(CryptoError::Hardware(HwError::BootStateChanged)) => match &record.window {
            Some(window) if window.is_open(now) => (
                unseal_secret(record.hw_kind, &window.sealed, &p, hardware)?,
                true,
            ),
            Some(_) => return Err(CryptoError::UpdateWindowExpired),
            None => return Err(HwError::BootStateChanged.into()),
        },
        Err(error) => return Err(error),
    };
    let vmk = open_slot(
        &mut file,
        &kek_auth(&p, &s),
        record.auth_position(&salt, &p),
        range,
        SLOT_KIND_AUTH,
    )?
    .ok_or(CryptoError::DecryptionFailed)?;
    let mut vault = finish_open(path, &mut file, total_blocks, SlotKind::Hidden, vmk, OpenedBy::Password, lock)?;
    drop(file);

    vault.old_positions = record.version == POSITION_FROM_PASSWORD;
    let Some(device) = hardware.filter(|_| record.hw_kind != HW_KIND_NONE) else {
        return Ok(vault);
    };
    let started_at = record.window.as_ref().map(|w| w.started_at);
    vault.update_window_started = started_at;
    let closing = record.window.as_ref().is_some_and(|window| {
        let restarted = device
            .boot_counter()
            .map(|counter| counter != window.boot_counter)
            .unwrap_or(false);
        via_window || restarted || !window.is_open(now)
    });
    let renewing = vault.old_positions && version_to_write() == POSITION_FROM_SALT;
    if closing || renewing {
        let derived = DerivedAuth {
            salt,
            p,
            profile: record.profile,
            keyfile_hash: auth.keyfile_hash,
        };
        // An update window that stays open keeps its start.
        let window_at = started_at.filter(|_| !closing);
        let result = if renewing {
            vault.renew_positions(derived, device, window_at)
        } else {
            vault.rotate_hardware(derived, device, window_at)
        }
        .map_err(|error| error.to_string());
        if closing {
            vault.hardware_event = Some(match &result {
                Ok(()) if via_window => HardwareEvent::ResealedAfterUpdate,
                Ok(()) => HardwareEvent::UpdateWindowClosed,
                Err(error) => HardwareEvent::MaintenanceFailed(error.clone()),
            });
        }
        if renewing {
            vault.format_renewed = Some(result);
        }
    }
    Ok(vault)
}

/// The name of the `n`-th copy of the file made before its move to the new positions.
fn old_format_copy(path: &Path, n: u32) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(if n == 1 { ".format-vechi".to_string() } else { format!(".format-vechi-{n}") });
    path.with_file_name(name)
}

/// The copies of the vault file at `path` made before its move to the new positions. They are
/// whole vaults in the old format, to be deleted once the new file has opened again.
pub fn old_format_copies(path: &Path) -> Vec<PathBuf> {
    (1..=OLD_FORMAT_COPIES).map(|n| old_format_copy(path, n)).filter(|p| p.exists()).collect()
}

/// Tells, without running Argon2, whether `path` holds a v2 main vault for this keyfile and how
/// it is bound: `Some(HW_KIND_*)` for v2, `None` for anything else (a v1 container, a wrong
/// keyfile, or not an UmbraVault file). Lets the application choose the opening path and check
/// the device's guessing counter before spending an attempt.
pub fn hardware_kind_v2(
    path: &Path,
    keyfile_hash: Option<&[u8; 32]>,
) -> Result<Option<u8>, CryptoError> {
    Ok(binding_v2(path, keyfile_hash)?.map(|(kind, _)| kind))
}

/// As [`hardware_kind_v2`], with the cost of the vault's password.
pub fn binding_v2(
    path: &Path,
    keyfile_hash: Option<&[u8; 32]>,
) -> Result<Option<(u8, KdfProfile)>, CryptoError> {
    let mut file = File::open(path)?;
    let total_blocks = container_geometry(&file)?;
    let range = slot_range(SlotKind::Hidden, total_blocks);
    let block0 = read_block(&mut file, 0)?;
    let salt = unmask_salt(&block0, keyfile_hash);
    Ok(find_hw_record(&mut file, &salt, range)?.map(|record| (record.hw_kind, record.profile)))
}

/// Opens a v2 container with two (or three) recovery codes, without password or hardware.
///
/// Checks, in order: each code's commitment (a code made by another program, or from an old set,
/// is rejected individually), that the codes form one set, then the authenticated decryption of
/// slot R. The returned vault reports `OpenedBy::Recovery`; call `complete_recovery` next.
pub fn open_with_recovery(
    path: &Path,
    codes: &[RecoveryCode],
) -> Result<UnlockedVault, CryptoError> {
    let lock = lock_vault(path)?;
    let mut file = File::open(path)?;
    let total_blocks = container_geometry(&file)?;
    let range = slot_range(SlotKind::Hidden, total_blocks);
    let block0 = read_block(&mut file, 0)?;
    let recovery_salt = &block0[RECOVERY_SALT];

    for (i, code) in codes.iter().enumerate() {
        let idx = code.share.index;
        let known = (1..=3).contains(&idx) && code.share.data.len() == 36 && {
            let start = COMMITMENTS.start + (idx as usize - 1) * 32;
            commitment(recovery_salt, code)
                .ct_eq(&block0[start..start + 32])
                .unwrap_u8()
                == 1
        };
        if !known {
            return Err(CryptoError::RecoveryCodeRejected(i + 1));
        }
    }
    let distinct: HashSet<u8> = codes.iter().map(|c| c.share.index).collect();
    if codes.len() < 2
        || distinct.len() != codes.len()
        || codes.iter().any(|c| c.set_id != codes[0].set_id)
    {
        return Err(CryptoError::RecoveryCodesMismatch);
    }

    let shares: Vec<RecoveryShare> = codes
        .iter()
        .map(|c| RecoveryShare {
            index: c.share.index,
            threshold: 2,
            total: 3,
            data: c.share.data.clone(),
        })
        .collect();
    let combined = combine_shares(&shares)?;
    let r: Zeroizing<[u8; 32]> = Zeroizing::new(
        combined[..]
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    let vmk = open_slot(
        &mut file,
        &kek_recovery(&r),
        (POS_RECOVERY, &r[..]),
        range,
        SLOT_KIND_RECOVERY,
    )?
    .ok_or(CryptoError::DecryptionFailed)?;
    finish_open(path, &mut file, total_blocks, SlotKind::Hidden, vmk, OpenedBy::Recovery, lock)
}

// ---------------------------------------------------------------------------------------------
// Changing keys of an open v2 vault
// ---------------------------------------------------------------------------------------------

impl UnlockedVault {
    /// New password (and/or keyfile, KDF profile), new hardware secret sealed on the current
    /// device and boot state. Rewrites the hardware record and slot A, atomically, after checking
    /// the new file opens; the first time after the old positions, also every other block of
    /// the vault but slot R. The recovery codes stay valid.
    pub fn reset_authentication(
        &mut self,
        auth: &AuthCredentials<'_>,
        profile: KdfProfile,
        hardware: Option<&dyn HardwareSealer>,
    ) -> Result<(), CryptoError> {
        not_empty(auth.password)?;
        self.change_keys(Some(fresh_auth(auth, profile, hardware)), false)
            .map(|_| ())
    }

    /// "Pregătire pentru actualizare", to use right before a BIOS or Secure Boot update.
    ///
    /// Asks for the password again: the device checks it (a wrong one is counted) and the vault
    /// gets a new hardware secret, sealed twice: on the current boot state, and as a temporary
    /// object bound to the password only (still under the device's guessing limit). The next
    /// opening after a PCR7 change uses the temporary object and seals again on the new boot
    /// state. The window closes when used, after a restart without a PCR7 change, or after
    /// 7 days. Calling it again starts a new window.
    pub fn prepare_for_update(
        &mut self,
        auth: &AuthCredentials<'_>,
        hardware: &dyn HardwareSealer,
    ) -> Result<(), CryptoError> {
        self.prepare_for_update_at(auth, hardware, unix_now())
    }

    /// Checks the password (and key file) of this open v2 vault without changing anything:
    /// the file is only read, the device checks the password as at opening (a wrong one is
    /// counted), and the key found must be this vault's. For an action that hands the
    /// vault's contents out of Umbra (export, print).
    pub fn confirm_password(
        &self,
        auth: &AuthCredentials<'_>,
        hardware: Option<&dyn HardwareSealer>,
    ) -> Result<(), CryptoError> {
        if !self.is_v2() || self.slot() == SlotKind::Decoy {
            return Err(CryptoError::NotAvailable(
                "password confirmation here is for the main v2 vault".into(),
            ));
        }
        let range = self.range();
        let mut file = File::open(&self.path)?;
        let block0 = read_block(&mut file, 0)?;
        let salt = unmask_salt(&block0, auth.keyfile_hash);
        let record =
            find_hw_record(&mut file, &salt, range)?.ok_or(CryptoError::DecryptionFailed)?;
        let p = derive_auth_key(auth.password, auth.keyfile_hash, &salt, record.profile)?;
        let s = unseal_secret(record.hw_kind, &record.sealed, &p, hardware)?;
        let vmk = open_slot(
            &mut file,
            &kek_auth(&p, &s),
            record.auth_position(&salt, &p),
            range,
            SLOT_KIND_AUTH,
        )?
        .ok_or(CryptoError::DecryptionFailed)?;
        let same_vault = self.masked_root.with_unmasked(|k| vmk.ct_eq(k).unwrap_u8() == 1)?;
        if same_vault {
            Ok(())
        } else {
            Err(CryptoError::DecryptionFailed)
        }
    }

    /// "Schimbă parola principală": checks the current password as at opening (the device
    /// counts a wrong one), then writes slot A for the new password with the same key file
    /// and the same KDF profile, and a new hardware secret. The recovery codes stay valid.
    /// A wrong current password changes nothing.
    pub fn change_password(
        &mut self,
        current: &AuthCredentials<'_>,
        new_password: &[u8],
        hardware: Option<&dyn HardwareSealer>,
    ) -> Result<(), CryptoError> {
        let new = AuthCredentials {
            password: new_password,
            keyfile_hash: current.keyfile_hash,
        };
        self.change_authentication(current, &new, hardware)
    }

    /// As [`Self::change_password`], for the password and the key file together: either may
    /// stay the same.
    pub fn change_authentication(
        &mut self,
        current: &AuthCredentials<'_>,
        new: &AuthCredentials<'_>,
        hardware: Option<&dyn HardwareSealer>,
    ) -> Result<(), CryptoError> {
        if !self.is_v2() || self.slot() == SlotKind::Decoy {
            return Err(CryptoError::NotAvailable(
                "the password can be changed here only for the main v2 vault".into(),
            ));
        }
        not_empty(new.password)?;
        let profile = {
            let mut file = File::open(&self.path)?;
            let block0 = read_block(&mut file, 0)?;
            let salt = unmask_salt(&block0, current.keyfile_hash);
            find_hw_record(&mut file, &salt, self.range())?
                .ok_or(CryptoError::DecryptionFailed)?
                .profile
        };
        self.confirm_password(current, hardware)?;
        self.reset_authentication(new, profile, hardware)
    }

    /// Whether `other` holds the same vault key (an independent second opening of this file).
    pub fn same_key_as(&self, other: &UnlockedVault) -> Result<bool, CryptoError> {
        let mut same = false;
        self.masked_root.with_unmasked(|mine| {
            other.masked_root.with_unmasked(|theirs| {
                same = mine.ct_eq(theirs).unwrap_u8() == 1;
            })
        })??;
        Ok(same)
    }

    /// `prepare_for_update` with an explicit clock (Unix seconds), for tests and diagnostics.
    pub fn prepare_for_update_at(
        &mut self,
        auth: &AuthCredentials<'_>,
        hardware: &dyn HardwareSealer,
        now: u64,
    ) -> Result<(), CryptoError> {
        if self.opened_by != OpenedBy::Password || !self.is_v2() {
            return Err(CryptoError::NotAvailable(
                "update preparation needs a v2 vault opened with its password".into(),
            ));
        }
        let range = self.range();
        let mut file = File::open(&self.path)?;
        let block0 = read_block(&mut file, 0)?;
        let salt = unmask_salt(&block0, auth.keyfile_hash);
        let record =
            find_hw_record(&mut file, &salt, range)?.ok_or(CryptoError::DecryptionFailed)?;
        if record.hw_kind == HW_KIND_NONE {
            return Err(CryptoError::NotAvailable(
                "this vault is not bound to hardware".into(),
            ));
        }
        let p = derive_auth_key(auth.password, auth.keyfile_hash, &salt, record.profile)?;
        let s = unseal_secret(record.hw_kind, &record.sealed, &p, Some(hardware))?;
        let vmk = open_slot(
            &mut file,
            &kek_auth(&p, &s),
            record.auth_position(&salt, &p),
            range,
            SLOT_KIND_AUTH,
        )?
        .ok_or(CryptoError::DecryptionFailed)?;
        drop(file);
        let same_vault = self.masked_root.with_unmasked(|k| vmk.ct_eq(k).unwrap_u8() == 1)?;
        if !same_vault {
            return Err(CryptoError::DecryptionFailed);
        }
        let derived = DerivedAuth {
            salt,
            p,
            profile: record.profile,
            keyfile_hash: auth.keyfile_hash,
        };
        self.rotate_hardware(derived, hardware, Some(now))
    }

    /// New hardware secret S with the same salt and P (no Argon2 run, same password): new
    /// hardware record and slot A, with an update window when `window_at` is given.
    fn rotate_hardware(
        &mut self,
        derived: DerivedAuth<'_>,
        hardware: &dyn HardwareSealer,
        window_at: Option<u64>,
    ) -> Result<(), CryptoError> {
        let keyfile_hash = derived.keyfile_hash;
        let builder: AuthBuilder<'_> = Box::new(move |vmk, range, used| {
            build_auth_from(vmk, derived, Some(hardware), window_at, range, used)
        });
        self.change_keys(Some((builder, keyfile_hash, Some(hardware))), false)
            .map(|_| ())
    }

    /// [`Self::rotate_hardware`] for a vault in the old positions, with a copy of the file put
    /// beside it first. When the move fails, the copy goes and the file is as it was.
    fn renew_positions(
        &mut self,
        derived: DerivedAuth<'_>,
        hardware: &dyn HardwareSealer,
        window_at: Option<u64>,
    ) -> Result<(), CryptoError> {
        let copy = (1..=OLD_FORMAT_COPIES)
            .map(|n| old_format_copy(&self.path, n))
            .find(|p| !p.exists())
            .ok_or_else(|| CryptoError::InvalidFormat("too many copies in the old format".into()))?;
        self.copy_to(&copy)?;
        let result = self.rotate_hardware(derived, hardware, window_at);
        if result.is_err() {
            let _ = fs::remove_file(&copy);
        }
        result
    }

    /// Puts the backup copy at `copy` in place of this vault's file (Etapa E).
    ///
    /// The copy must be a copy of this same vault: it is written under a temporary name, opened
    /// with this vault's key, and every entry in it is decrypted before it replaces the file.
    /// Anything else (another vault, a v1 copy, a damaged file) leaves the file untouched.
    /// Returns the number of entries in the restored vault. The caller must drop this vault
    /// afterwards: what it holds in memory describes the file from before the restore.
    pub fn restore_from_copy(&mut self, copy: &Path) -> Result<usize, CryptoError> {
        let decoy = self.slot == SlotKind::Decoy;
        if !self.is_v2() && !decoy {
            return Err(CryptoError::NotAvailable(
                "restoring a copy needs the main v2 vault or the decoy".into(),
            ));
        }
        let mut data = fs::read(copy)?;
        let now = self.read_own_file()?;
        if decoy {
            // Only its own part goes back: the main vault stays as it is.
            if data.len() != now.len() || data[..32] != now[..32] {
                return Err(CryptoError::InvalidFormat("not a copy of this vault".into()));
            }
            let (start, end) = slot_range(SlotKind::Decoy, self.total_blocks);
            let part = start as usize * BLOCK_SIZE..end as usize * BLOCK_SIZE;
            let mut whole = now;
            whole[part.clone()].copy_from_slice(&data[part]);
            data = whole;
        }
        let entries = std::cell::Cell::new(0usize);
        let check = |tmp: &Path| -> Result<(), CryptoError> {
            entries.set(self.check_copy(tmp)?);
            self.read_own_file().map(|_| ())
        };
        write_full_file_verified(&self.path, &data, Some(&check))?;
        self.disk_fingerprint = *blake3::hash(&data).as_bytes();
        Ok(entries.get())
    }

    /// Opens the copy at `copy` with this vault's key and decrypts every entry in it. Returns
    /// their number; anything that is not a whole copy of this vault is an error.
    pub fn check_copy(&self, copy: &Path) -> Result<usize, CryptoError> {
        let root = self.masked_root.with_unmasked(|k| Zeroizing::new(*k))?;
        read_whole_copy(copy, &root, self.slot)
    }

    /// True while the last recovery code set written has not been confirmed by the user.
    /// The application then generates and shows a new set before anything else.
    pub fn recovery_unconfirmed(&self) -> bool {
        self.index.recovery_unconfirmed
    }

    /// Records that the user confirmed noting down the current recovery code set.
    pub fn confirm_recovery_codes(&mut self) -> Result<(), CryptoError> {
        if !self.index.recovery_unconfirmed {
            return Ok(());
        }
        self.index.recovery_unconfirmed = false;
        if let Err(error) = self.commit_changes(Vec::new()) {
            self.index.recovery_unconfirmed = true;
            return Err(error);
        }
        Ok(())
    }

    /// New set of three recovery codes. The previous set stops working.
    pub fn regenerate_recovery(&mut self) -> Result<RecoveryKit, CryptoError> {
        self.change_keys(None, true)?
            .ok_or_else(|| CryptoError::InvalidFormat("no recovery kit produced".into()))
    }

    /// After opening with recovery codes: new authentication and a new code set (the two codes
    /// just typed are considered exposed), in a single atomic write.
    pub fn complete_recovery(
        &mut self,
        auth: &AuthCredentials<'_>,
        profile: KdfProfile,
        hardware: Option<&dyn HardwareSealer>,
    ) -> Result<RecoveryKit, CryptoError> {
        not_empty(auth.password)?;
        self.change_keys(Some(fresh_auth(auth, profile, hardware)), true)?
            .ok_or_else(|| CryptoError::InvalidFormat("no recovery kit produced".into()))
    }

    fn change_keys(
        &mut self,
        auth: Option<AuthChange<'_>>,
        new_recovery: bool,
    ) -> Result<Option<RecoveryKit>, CryptoError> {
        let layout = self
            .index
            .key_layout
            .ok_or_else(|| CryptoError::InvalidFormat("not a v2 vault".into()))?;
        let range = self.range();
        let mut used = self.used_blocks();
        let vmk = self.masked_root.with_unmasked(|k| Zeroizing::new(*k))?;
        let mut block0 = [0u8; BLOCK_SIZE];
        block0.copy_from_slice(&self.read_own_file()?[..BLOCK_SIZE]);
        let mut writes = Vec::new();
        let mut new_layout = layout;

        let auth_parts = match auth {
            Some((build, keyfile_hash, hardware)) => {
                let parts = build(&vmk, range, &mut used)?;
                block0[AUTH_SALT].copy_from_slice(&parts.masked_salt);
                writes.extend(parts.blocks.iter().cloned());
                writes.push((layout.hw_block, random_array::<BLOCK_SIZE>()?));
                writes.push((layout.auth_block, random_array::<BLOCK_SIZE>()?));
                new_layout.hw_block = parts.hw_pos;
                new_layout.auth_block = parts.auth_pos;
                Some((parts, keyfile_hash, hardware))
            }
            None => None,
        };
        let recovery_parts = if new_recovery {
            let parts = build_recovery(&vmk, range, &mut used)?;
            write_recovery_header(&mut block0, &parts);
            writes.push((parts.recovery_pos, parts.block));
            writes.push((layout.recovery_block, random_array::<BLOCK_SIZE>()?));
            new_layout.recovery_block = parts.recovery_pos;
            Some(parts)
        } else {
            None
        };
        writes.push((0, block0));

        let previous_index = self.index.clone();
        self.index.key_layout = Some(new_layout);
        if new_recovery {
            self.index.recovery_unconfirmed = true;
        }
        let expect = Expectation {
            vmk: &vmk,
            auth: auth_parts.as_ref().map(|(p, k, h)| (p, *k, *h)),
            recovery: recovery_parts.as_ref().map(|p| &*p.r),
        };
        let still_old = version_to_write() == POSITION_FROM_PASSWORD;
        let every_block = self.old_positions && auth_parts.is_some() && !still_old;
        if let Err(error) = self.commit_changes_verified(
            writes,
            Some(&|p: &Path| verify_file(p, &expect)),
            every_block,
        ) {
            self.index = previous_index;
            return Err(error);
        }
        if let Some((parts, _, _)) = &auth_parts {
            self.opened_by = OpenedBy::Password;
            self.old_positions = still_old;
            self.update_window_started = parts.window_started;
        }
        Ok(recovery_parts.map(|p| p.kit))
    }
}

/// Slot A change with new credentials: new salt, Argon2, new hardware secret, no update window.
fn fresh_auth<'a>(
    auth: &'a AuthCredentials<'a>,
    profile: KdfProfile,
    hardware: Option<&'a dyn HardwareSealer>,
) -> AuthChange<'a> {
    let builder: AuthBuilder<'a> = Box::new(move |vmk, range, used| {
        build_auth(vmk, auth, profile, hardware, range, used)
    });
    (builder, auth.keyfile_hash, hardware)
}

// ---------------------------------------------------------------------------------------------
// Migration v1 -> v2
// ---------------------------------------------------------------------------------------------

/// Migrates the main (hidden) vault of a v1 container to v2 and writes the result to `dest`
/// (which may be `src` itself).
///
/// - Every entry is re-encrypted under a new random VMK; nothing derived from the old password
///   keeps protecting the new file.
/// - The decoy region and decoy salt are copied unchanged, so a decoy vault keeps working.
/// - The new file is built in a temporary sibling of `dest`, fully verified (slot A, slot R,
///   index, entry count), and only then renamed to `dest`. If anything fails or the process is
///   interrupted, `src` is untouched and `dest` is not created or replaced. A `dest` other than
///   `src` must not exist.
pub fn migrate_v1_to_v2(
    src: &Path,
    v1_creds: &UnlockCredentials<'_>,
    dest: &Path,
    auth: &AuthCredentials<'_>,
    profile: KdfProfile,
    hardware: Option<&dyn HardwareSealer>,
) -> Result<RecoveryKit, CryptoError> {
    let old = open_container(src, v1_creds)?;
    if old.slot() != SlotKind::Hidden {
        return Err(CryptoError::InvalidFormat(
            "migration needs the main vault credentials, not the decoy".into(),
        ));
    }
    if old.is_v2() {
        return Err(CryptoError::InvalidFormat("vault is already v2".into()));
    }
    let entries: Vec<VaultEntrySecret> = old
        .entries()
        .iter()
        .map(|meta| old.read_entry(&meta.id))
        .collect::<Result<_, _>>()?;
    let entry_count = entries.len();
    let total_blocks = old.total_blocks();

    // Start from noise, keep block 0's decoy salt and the decoy region byte for byte.
    let mut blob = vec![0u8; total_blocks as usize * BLOCK_SIZE];
    fill_random(&mut blob)?;
    let mut src_file = File::open(src)?;
    let decoy_end = slot_range(SlotKind::Decoy, total_blocks).1 as usize * BLOCK_SIZE;
    let mut decoy_bytes = vec![0u8; decoy_end];
    src_file.read_exact(&mut decoy_bytes)?;
    blob[..32].copy_from_slice(&decoy_bytes[..32]);
    blob[BLOCK_SIZE..decoy_end].copy_from_slice(&decoy_bytes[BLOCK_SIZE..]);
    drop(src_file);

    let hidden = init_v2_hidden(
        &mut blob,
        total_blocks,
        auth,
        profile,
        hardware,
        old.index.audit_key,
        old.index.folders.clone(),
    )?;
    // Until the new file takes its place, no other program may save in the old one.
    let _kept = lock_vault(src)?;
    drop(old);

    let (tmp_path, mut tmp) = create_temp_sibling_file(dest)?;
    let result = (|| {
        tmp.write_all(&blob)?;
        tmp.sync_all()?;
        drop(tmp);

        let mut vault = open_with_root(&tmp_path, &hidden.vmk, SlotKind::Hidden)?;
        vault.batch_upsert_entries(entries)?;
        drop(vault);

        verify_file(
            &tmp_path,
            &Expectation {
                vmk: &hidden.vmk,
                auth: Some((&hidden.auth, auth.keyfile_hash, hardware)),
                recovery: Some(&hidden.recovery.r),
            },
        )?;
        if read_whole_copy(&tmp_path, &hidden.vmk, SlotKind::Hidden)? != entry_count {
            return Err(CryptoError::InvalidFormat(
                "verification of the migrated container failed: entry count".into(),
            ));
        }
        // Over the vault it was made from, or a new file: never over another one.
        if src == dest { replace_file(&tmp_path, dest) } else { move_new_file(&tmp_path, dest) }
    })();
    blob.iter_mut().for_each(|b| *b = 0);
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    Ok(hidden.recovery.kit)
}

/// Decrypts every entry of this slot of the vault file at `path`; the number of entries.
fn read_whole_copy(path: &Path, root: &[u8; 64], slot: SlotKind) -> Result<usize, CryptoError> {
    let unreadable = |_| {
        CryptoError::InvalidFormat("the copy is not a readable copy of this vault".into())
    };
    let vault = open_with_root(path, root, slot).map_err(unreadable)?;
    for meta in vault.entries() {
        vault.read_entry(&meta.id).map_err(unreadable)?;
    }
    Ok(vault.entries().len())
}

fn open_with_root(path: &Path, root: &[u8; 64], slot: SlotKind) -> Result<UnlockedVault, CryptoError> {
    let lock = lock_vault(path)?;
    let mut file = File::open(path)?;
    let total = container_geometry(&file)?;
    finish_open(
        path,
        &mut file,
        total,
        slot,
        Zeroizing::new(*root),
        OpenedBy::Password,
        lock,
    )
}
