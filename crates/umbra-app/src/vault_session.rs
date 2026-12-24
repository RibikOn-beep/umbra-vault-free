use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use umbra_crypto::{
    combine_shares, create_container, hash_keyfile, open_container, random_array,
    read_container_identifier, split_secret, CreateContainerOptions, CryptoError, KdfProfile,
    RecoveryShare, SecretString, SlotKind, TotpConfig, UnlockCredentials, UnlockedVault,
    VaultEntrySecret, DEFAULT_CONTAINER_BLOCKS,
};
use umbra_sandbox::protocol::{
    ImportRequest, ImportResponse, ImportSource, EXIT_FIREFOX_PASSWORD, EXIT_HANDLED_ERROR,
    FIREFOX_PASSWORD_WRONG, MAX_FILE_BYTES,
};
use zeroize::Zeroizing;

#[derive(Debug, Serialize, Deserialize)]
pub struct HardwareBindSidecar {
    #[serde(default)]
    pub version: u8,
    pub tpm_key_name: String,
    pub sealed_secret_hex: String,
    #[serde(default)]
    pub vault_id_hex: Option<String>,
    #[serde(default)]
    pub binding_tag_hex: Option<String>,
}

pub fn hwbind_path_for(vault_path: &Path) -> PathBuf {
    let mut s = vault_path.as_os_str().to_os_string();
    s.push(".hwbind");
    PathBuf::from(s)
}

pub fn read_keyfile_hash(keyfile: Option<&Path>) -> Result<Option<[u8; 32]>, String> {
    let Some(kf) = keyfile else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(
        fs::read(kf).map_err(|e| format!("cannot read key file {}: {e}", kf.display()))?,
    );
    Ok(Some(hash_keyfile(&bytes)))
}

pub fn load_tpm_secret_if_bound(
    vault_path: &Path,
    keyfile_hash: Option<&[u8; 32]>,
) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    let sidecar_path = hwbind_path_for(vault_path);
    let text = match fs::read_to_string(&sidecar_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "TPM companion error: cannot read {}: {e}",
                sidecar_path.display()
            ))
        }
    };
    let sidecar: HardwareBindSidecar = serde_json::from_str(&text).map_err(|e| {
        format!(
            "TPM companion error: invalid {}: {e}",
            sidecar_path.display()
        )
    })?;
    let sealed = hex::decode(&sidecar.sealed_secret_hex)
        .map_err(|e| format!("TPM companion error: invalid sealed secret encoding: {e}"))?;
    let secret = umbra_win::unseal_secret_with_tpm(&sidecar.tpm_key_name, &sealed)
        .map_err(|e| format!("TPM error while opening the companion key: {e}"))?;

    match sidecar.version {
        0 => {
            if sidecar.vault_id_hex.is_some() || sidecar.binding_tag_hex.is_some() {
                return Err("TPM companion error: incomplete vault binding metadata".into());
            }
            // Version 0 companions are accepted for existing vaults. New companions
            // always carry a salt-derived identifier and an authenticated binding tag.
        }
        1 => {
            let vault_id =
                decode_fixed_hex::<32>(sidecar.vault_id_hex.as_deref(), "vault identifier")
                    .map_err(|e| format!("TPM companion error: {e}"))?;
            let binding_tag =
                decode_fixed_hex::<32>(sidecar.binding_tag_hex.as_deref(), "binding tag")
                    .map_err(|e| format!("TPM companion error: {e}"))?;
            let actual_id = read_container_identifier(vault_path, Some(&secret), keyfile_hash)
                .map_err(|e| {
                    format!("TPM companion error: cannot identify the bound vault: {e}")
                })?;
            if actual_id != vault_id {
                return Err("TPM companion error: this companion or the selected key file does not match this vault".into());
            }
            verify_binding_tag(&secret, &sidecar.tpm_key_name, &vault_id, &binding_tag)
                .map_err(|e| format!("TPM companion error: {e}"))?;
        }
        version => {
            return Err(format!(
                "TPM companion error: unsupported version {version}"
            ))
        }
    }
    Ok(Some(secret))
}

// v1 creation is retired (new vaults are v2, see vault_v2.rs); kept for the v1 compatibility
// and migration tests.
#[cfg_attr(not(test), allow(dead_code))]
pub struct InitVaultParams<'a> {
    pub path: &'a Path,
    pub total_blocks: u32,
    pub password: &'a [u8],
    pub keyfile: Option<&'a Path>,
    pub decoy_password: Option<&'a [u8]>,
    pub use_tpm: bool,
    pub profile: KdfProfile,
}

fn decode_fixed_hex<const N: usize>(value: Option<&str>, label: &str) -> Result<[u8; N], String> {
    let value = value.ok_or_else(|| format!("missing {label}"))?;
    let decoded = hex::decode(value).map_err(|e| format!("invalid {label}: {e}"))?;
    decoded
        .try_into()
        .map_err(|_| format!("invalid {label} length"))
}

fn binding_tag(secret: &[u8; 32], key_name: &str, vault_id: &[u8; 32]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"UmbraVault TPM companion v1\0");
    mac.update(key_name.as_bytes());
    mac.update(&[0]);
    mac.update(vault_id);
    mac.finalize().into_bytes().into()
}

fn verify_binding_tag(
    secret: &[u8; 32],
    key_name: &str,
    vault_id: &[u8; 32],
    tag: &[u8; 32],
) -> Result<(), String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"UmbraVault TPM companion v1\0");
    mac.update(key_name.as_bytes());
    mac.update(&[0]);
    mac.update(vault_id);
    mac.verify_slice(tag)
        .map_err(|_| "companion authentication tag does not match".into())
}

fn new_tpm_key_name() -> Result<String, String> {
    let id_bytes = random_array::<16>().map_err(|e| e.to_string())?;
    Ok(format!("UmbraVault_TPM_{}", hex::encode(id_bytes)))
}

fn build_sidecar(
    key_name: String,
    sealed: Vec<u8>,
    secret: &[u8; 32],
    vault_id: [u8; 32],
) -> HardwareBindSidecar {
    let tag = binding_tag(secret, &key_name, &vault_id);
    HardwareBindSidecar {
        version: 1,
        tpm_key_name: key_name,
        sealed_secret_hex: hex::encode(sealed),
        vault_id_hex: Some(hex::encode(vault_id)),
        binding_tag_hex: Some(hex::encode(tag)),
    }
}

fn temp_sibling_path(path: &Path, label: &str) -> Result<PathBuf, String> {
    let nonce = random_array::<16>().map_err(|e| e.to_string())?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    Ok(path.with_file_name(format!(".{file_name}.{label}.{}.tmp", hex::encode(nonce))))
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create staged file {}: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("cannot finish staged file {}: {e}", path.display()))
}

fn destination_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

pub(crate) fn ensure_new_vault_destinations(vault_path: &Path) -> Result<(), String> {
    let companion_path = hwbind_path_for(vault_path);
    for existing in [vault_path, companion_path.as_path()] {
        if destination_exists(existing)? {
            return Err(format!(
                "refusing to overwrite existing vault file or TPM companion: {}",
                existing.display()
            ));
        }
    }
    Ok(())
}

struct StagedFiles(Vec<PathBuf>);

impl StagedFiles {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self(paths)
    }
}

impl Drop for StagedFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Initializes a new Zero-Header container (with optional TPM hardware seal and Decoy slot)
/// and returns 2-of-3 Shamir recovery codes if TPM binding was enabled.
#[cfg_attr(not(test), allow(dead_code))]
pub fn initialize_vault(params: InitVaultParams<'_>) -> Result<Vec<String>, String> {
    if let Some(parent) = params.path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create vault directory: {e}"))?;
        }
    }
    ensure_new_vault_destinations(params.path)?;

    let kf_hash = read_keyfile_hash(params.keyfile)?;
    let staged_vault = temp_sibling_path(params.path, "vault")?;
    let companion_path = hwbind_path_for(params.path);
    let staged_companion = if params.use_tpm {
        Some(temp_sibling_path(&companion_path, "companion")?)
    } else {
        None
    };
    let _staged_files = StagedFiles::new(
        std::iter::once(staged_vault.clone())
            .chain(staged_companion.iter().cloned())
            .collect(),
    );

    let tpm_secret_opt = if params.use_tpm {
        if !umbra_win::is_tpm_available() {
            return Err("TPM error: provider is not available on this hardware".into());
        }
        let secret = Zeroizing::new(random_array::<32>().map_err(|e| e.to_string())?);
        let key_name = new_tpm_key_name()?;
        let sealed = umbra_win::seal_secret_with_tpm(&key_name, &secret)
            .map_err(|e| format!("TPM error while sealing the new vault secret: {e}"))?;
        Some((secret, key_name, sealed))
    } else {
        None
    };

    let blocks = if params.total_blocks == 0 {
        DEFAULT_CONTAINER_BLOCKS
    } else {
        params.total_blocks
    };

    create_container(CreateContainerOptions {
        path: &staged_vault,
        total_blocks: blocks,
        hidden_creds: UnlockCredentials {
            password: params.password,
            keyfile_hash: kf_hash.as_ref(),
            tpm_secret: tpm_secret_opt.as_ref().map(|(secret, _, _)| &**secret),
            profile: params.profile,
        },
        decoy_creds: params.decoy_password.map(|dp| UnlockCredentials {
            password: dp,
            keyfile_hash: None,
            tpm_secret: None,
            profile: params.profile,
        }),
    })
    .map_err(|e| format!("vault staging failed: {e}"))?;

    // Validate that the exact staged container can be opened before publishing either file.
    let staged_open = open_container(
        &staged_vault,
        &UnlockCredentials {
            password: params.password,
            keyfile_hash: kf_hash.as_ref(),
            tpm_secret: tpm_secret_opt.as_ref().map(|(secret, _, _)| &**secret),
            profile: params.profile,
        },
    )
    .map_err(|e| format!("staged vault verification failed: {e}"))?;
    if staged_open.slot() != SlotKind::Hidden {
        return Err("staged vault verification opened the wrong slot".into());
    }
    let vault_id = staged_open.vault_identifier();
    drop(staged_open);

    let mut recovery_codes = Vec::new();
    if let (Some((secret, key_name, sealed)), Some(staged_sidecar)) =
        (tpm_secret_opt.as_ref(), staged_companion.as_ref())
    {
        let sidecar = build_sidecar(key_name.clone(), sealed.clone(), secret, vault_id);
        let json = serde_json::to_vec_pretty(&sidecar).map_err(|e| e.to_string())?;
        write_new_file(staged_sidecar, &json)?;
        let shares = split_secret(&**secret, 2, 3).map_err(|e| e.to_string())?;
        recovery_codes = shares
            .iter()
            .map(|share| share.to_recovery_code())
            .collect();
    }

    // No-replace moves make the final publication fail closed even if another process
    // creates a destination after our initial existence check.
    umbra_win::move_file_no_replace(&staged_vault, params.path)
        .map_err(|e| format!("cannot publish new vault without replacing an existing file: {e}"))?;

    if let Some(staged_sidecar) = staged_companion.as_ref() {
        if let Err(publish_error) = umbra_win::move_file_no_replace(staged_sidecar, &companion_path)
        {
            return Err(format!(
                "TPM companion publication failed ({publish_error}); the verified new vault file remains at {} without its companion. No existing file was overwritten; keep this file and retry recovery or move it aside manually before initializing again",
                params.path.display()
            ));
        }
    }

    Ok(recovery_codes)
}

pub fn unlock_vault(
    path: &Path,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    override_tpm_secret: Option<&[u8; 32]>,
) -> Result<UnlockedVault, String> {
    if !path.is_file() {
        return Err(format!("database file does not exist: {}", path.display()));
    }
    let kf_hash = read_keyfile_hash(keyfile)?;
    let (tpm_loaded, companion_error) = if override_tpm_secret.is_some() {
        (None, None)
    } else {
        match load_tpm_secret_if_bound(path, kf_hash.as_ref()) {
            Ok(secret) => (secret, None),
            Err(error) => (None, Some(error)),
        }
    };
    let tpm_ref = override_tpm_secret.or_else(|| tpm_loaded.as_deref());

    let primary_error = if companion_error.is_some() {
        None
    } else {
        match open_with_profiles(path, password, kf_hash.as_ref(), tpm_ref, profile) {
            Ok(vault) => return Ok(vault),
            Err(error) => Some(error),
        }
    };

    // The Decoy slot is deliberately created without TPM or keyfile inputs. If the
    // primary credentials fail (or the TPM companion is unavailable), retry that
    // independent credential path before reporting an authentication failure.
    let try_decoy = companion_error.is_some()
        || (primary_error
            .as_ref()
            .is_some_and(|error| matches!(error, CryptoError::DecryptionFailed))
            && (tpm_ref.is_some() || kf_hash.is_some()));
    if try_decoy {
        match open_with_profiles(path, password, None, None, profile) {
            Ok(vault) => return Ok(vault),
            Err(error) if !matches!(error, CryptoError::DecryptionFailed) => {
                return Err(error.to_string())
            }
            Err(_) => {}
        }
    }

    if let Some(error) = companion_error {
        return Err(error);
    }
    match primary_error {
        Some(CryptoError::DecryptionFailed) => Err(credential_error(tpm_ref.is_some())),
        Some(error) => Err(error.to_string()),
        None => Err(credential_error(tpm_ref.is_some())),
    }
}

pub(crate) fn open_with_profiles(
    path: &Path,
    password: &[u8],
    keyfile_hash: Option<&[u8; 32]>,
    tpm_secret: Option<&[u8; 32]>,
    profile: KdfProfile,
) -> Result<UnlockedVault, CryptoError> {
    let credentials = |profile| UnlockCredentials {
        password,
        keyfile_hash,
        tpm_secret,
        profile,
    };
    match open_container(path, &credentials(profile)) {
        Ok(vault) => Ok(vault),
        Err(CryptoError::DecryptionFailed) if profile != KdfProfile::TestOnly => {
            // The profile is not stored in the zero-header file. Try the other supported
            // profile so a user can unlock without remembering this creation-time setting.
            let alternate = match profile {
                KdfProfile::Standard => KdfProfile::Paranoid,
                KdfProfile::Paranoid => KdfProfile::Standard,
                KdfProfile::TestOnly => unreachable!(),
            };
            open_container(path, &credentials(alternate))
        }
        Err(error) => Err(error),
    }
}

fn credential_error(tpm_loaded: bool) -> String {
    if tpm_loaded {
        "master password or key file is incorrect for this TPM-bound vault".into()
    } else {
        "master password or key file is incorrect; if this vault uses TPM, its .hwbind companion may be missing (restore it or use two recovery codes)".into()
    }
}

/// Reconstructs the 32-byte hardware secret from at least two Shamir recovery codes.
pub fn recover_tpm_secret_from_codes(codes: &[String]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut shares = Vec::with_capacity(codes.len());
    for c in codes {
        shares.push(RecoveryShare::from_recovery_code(c).map_err(|e| e.to_string())?);
    }
    let raw = combine_shares(&shares).map_err(|e| e.to_string())?;
    if raw.len() != 32 {
        return Err("recovered secret is not 32 bytes".into());
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&raw);

    Ok(secret)
}

/// Re-seals a successfully recovered secret and atomically updates only its companion file.
/// Call this after opening the vault with the recovered secret and confirming its password.
pub fn reseal_recovered_tpm_binding(
    vault_path: &Path,
    vault: &UnlockedVault,
    secret: &[u8; 32],
) -> Result<(), String> {
    if vault.path() != vault_path || vault.slot() != SlotKind::Hidden {
        return Err(
            "recovery error: the opened vault does not match the selected hidden vault".into(),
        );
    }
    if !umbra_win::is_tpm_available() {
        return Err("TPM error: provider is not available on this machine".into());
    }
    let companion_path = hwbind_path_for(vault_path);
    let staged_companion = temp_sibling_path(&companion_path, "recovery")?;
    let _staged_files = StagedFiles::new(vec![staged_companion.clone()]);

    let key_name = new_tpm_key_name()?;
    let sealed = umbra_win::seal_secret_with_tpm(&key_name, secret)
        .map_err(|e| format!("TPM error while re-sealing the recovered secret: {e}"))?;
    let sidecar = build_sidecar(key_name, sealed, secret, vault.vault_identifier());
    let json = serde_json::to_vec_pretty(&sidecar).map_err(|e| e.to_string())?;
    write_new_file(&staged_companion, &json)?;

    match destination_exists(&companion_path)? {
        true => {
            umbra_win::replace_file_atomically(&staged_companion, &companion_path).map_err(|e| {
                format!("TPM companion error: could not safely replace the old companion: {e}")
            })
        }
        false => umbra_win::move_file_no_replace(&staged_companion, &companion_path).map_err(|e| {
            format!("TPM companion error: could not safely publish the recovered companion: {e}")
        }),
    }
}

pub fn find_importer_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let sibling = exe.with_file_name("umbra-importer.exe");
    if sibling.exists() {
        return Ok(sibling);
    }
    Err(tf!(
        "umbra-importer.exe lipsește de lângă umbra.exe ({})",
        sibling.display()
    ))
}

/// Why an import did not run to the end.
#[derive(Debug)]
pub enum ImportError {
    /// Firefox's primary password is needed (`wrong` when the one given did not match).
    FirefoxPassword { wrong: bool },
    Other(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::FirefoxPassword { wrong: true } => {
                f.write_str(t!("parola principală Firefox nu se potrivește"))
            }
            ImportError::FirefoxPassword { wrong: false } => {
                f.write_str(t!("profilul Firefox are o parolă principală"))
            }
            ImportError::Other(message) => f.write_str(message),
        }
    }
}

impl From<String> for ImportError {
    fn from(message: String) -> Self {
        ImportError::Other(message)
    }
}

/// Reads a file to import. The importer opens no file itself (it runs isolated); Umbra reads it
/// and sends the bytes.
pub fn read_import_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let size = fs::metadata(path)
        .map_err(|e| tf!("{name} nu poate fi citit: {e}"))?
        .len();
    if size > MAX_FILE_BYTES as u64 {
        return Err(tf!(
            "{name} are {} MB; se importă fișiere de cel mult {} MB",
            size / (1024 * 1024),
            MAX_FILE_BYTES / (1024 * 1024)
        ));
    }
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| tf!("{name} nu poate fi citit: {e}"))
}

/// A Firefox profile that has saved logins.
#[derive(Debug, Clone)]
pub struct FirefoxProfile {
    pub name: String,
    pub dir: PathBuf,
}

/// Firefox profiles of this Windows user with saved logins, most recently used first.
pub fn firefox_profiles() -> Vec<FirefoxProfile> {
    let Ok(app_data) = std::env::var("APPDATA") else {
        return Vec::new();
    };
    let root = Path::new(&app_data).join(r"Mozilla\Firefox\Profiles");
    let Ok(items) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut found: Vec<(std::time::SystemTime, FirefoxProfile)> = items
        .flatten()
        .filter_map(|item| {
            let dir = item.path();
            let logins = dir.join("logins.json");
            if !logins.is_file() || !dir.join("key4.db").is_file() {
                return None;
            }
            let used = fs::metadata(&logins).and_then(|m| m.modified()).ok()?;
            let name = item.file_name().to_string_lossy().into_owned();
            Some((used, FirefoxProfile { name, dir }))
        })
        .collect();
    found.sort_by_key(|(used, _)| std::cmp::Reverse(*used));
    found.into_iter().map(|(_, profile)| profile).collect()
}

/// The import request for a Firefox profile: its two files, read here.
pub fn firefox_source(
    profile: &FirefoxProfile,
    primary_password: Option<String>,
) -> Result<ImportSource, String> {
    Ok(ImportSource::Firefox {
        logins_json: read_import_file(&profile.dir.join("logins.json"))?.to_vec(),
        key4_db: read_import_file(&profile.dir.join("key4.db"))?.to_vec(),
        primary_password,
    })
}

/// What an import added.
#[derive(Debug, Default)]
pub struct ImportOutcome {
    /// Entries added to the vault.
    pub added: usize,
    /// Entries skipped because the vault already holds them (same address, user and password).
    pub already_there: usize,
    /// The importer's notes, for the user.
    pub warnings: Vec<String>,
}

/// Runs the importer in its sandbox and returns its checked answer. Touches no vault, so it can
/// run on its own thread while the window keeps drawing.
pub fn fetch_import(source: ImportSource) -> Result<ImportResponse, ImportError> {
    let importer = find_importer_exe()?;
    let req = ImportRequest { source };
    let req_json = Zeroizing::new(serde_json::to_vec(&req).map_err(|e| e.to_string())?);
    drop(req);

    let resp_bytes = match umbra_win::run_sandboxed_importer(&importer, &req_json) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(umbra_win::WinError::SandboxFailed { code, message })
            if code == EXIT_FIREFOX_PASSWORD as u32 =>
        {
            return Err(ImportError::FirefoxPassword {
                wrong: message.trim() == FIREFOX_PASSWORD_WRONG,
            });
        }
        // An error the importer understood: its message is meant for the user.
        Err(umbra_win::WinError::SandboxFailed { code, message })
            if code == EXIT_HANDLED_ERROR as u32 =>
        {
            return Err(ImportError::Other(message));
        }
        Err(e) => return Err(ImportError::Other(e.to_string())),
    };
    drop(req_json);
    let resp: ImportResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|e| tf!("răspunsul importatorului nu e valid: {e}"))?;
    resp.check()?;
    Ok(resp)
}

/// What makes two logins the same: the address and user (case and spaces ignored) and the
/// password, compared by its keyed tag.
fn login_key(url: &str, username: &str, tag: [u8; 16]) -> (String, String, [u8; 16]) {
    let tidy = |s: &str| s.trim().trim_end_matches('/').to_lowercase();
    (tidy(url), tidy(username), tag)
}

/// Adds the importer's answer to the vault in one save. Logins the vault already holds, and
/// repeats inside the answer, are skipped, so importing the same source twice adds nothing.
pub fn apply_import(
    vault: &mut UnlockedVault,
    resp: &ImportResponse,
) -> Result<ImportOutcome, ImportError> {
    let mut known: std::collections::HashSet<_> = vault
        .entries()
        .iter()
        .map(|e| login_key(&e.url, &e.username, e.reuse_tag))
        .collect();
    let fresh: Vec<_> = resp
        .entries
        .iter()
        .filter(|rec| {
            known.insert(login_key(&rec.url, &rec.username, vault.password_tag(&rec.password)))
        })
        .collect();
    let already_there = resp.entries.len() - fresh.len();

    let room = vault.free_entry_capacity();
    if fresh.len() > room {
        return Err(ImportError::Other(tf!(
            "seiful nu are destul loc: importul are {} elemente noi, iar în seif mai încap aproximativ {room}. Nu s-a importat nimic.",
            fresh.len()
        )));
    }

    let now = Utc::now().timestamp();
    let mut batch = Vec::with_capacity(fresh.len());
    for rec in &fresh {
        let id = format!(
            "imp_{}_{}",
            now,
            hex::encode(random_array::<8>().map_err(|e| e.to_string())?)
        );
        let totp = rec.totp_secret.as_ref().map(|sec| TotpConfig {
            secret_base32: SecretString::new(sec.as_str()),
            issuer: rec.title.clone(),
            digits: 6,
            period: 30,
            algorithm: Default::default(),
        });

        batch.push(VaultEntrySecret {
            id,
            title: rec.title.clone(),
            username: rec.username.clone(),
            password: SecretString::new(rec.password.as_str()),
            url: rec.url.clone(),
            category: rec.category.clone(),
            notes: SecretString::new(rec.notes.as_str()),
            totp,
            custom_fields: Vec::new(),
            created_at: now,
            updated_at: now,
            password_history: Vec::new(),
            kind: Default::default(),
        });
    }
    let added = batch.len();
    vault.batch_upsert_entries(batch).map_err(|e| e.to_string())?;

    Ok(ImportOutcome {
        added,
        already_there,
        warnings: resp.warnings.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_vault_path(label: &str) -> (PathBuf, PathBuf) {
        let id = hex::encode(random_array::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("umbra_stage_a_{label}_{id}"));
        fs::create_dir_all(&dir).unwrap();
        (dir.join("vault.dat"), dir)
    }

    fn test_init_params<'a>(path: &'a Path) -> InitVaultParams<'a> {
        InitVaultParams {
            path,
            total_blocks: 512,
            password: b"test master password",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        }
    }

    fn login(url: &str, username: &str, password: &str) -> umbra_sandbox::protocol::ImportedRecord {
        umbra_sandbox::protocol::ImportedRecord {
            title: url.into(),
            username: username.into(),
            password: password.into(),
            url: url.into(),
            category: "Firefox Import".into(),
            notes: String::new(),
            totp_secret: None,
        }
    }

    /// Importing the same source twice adds nothing the second time; a changed password is new.
    #[test]
    fn importing_twice_adds_no_duplicates() {
        let (path, dir) = test_vault_path("import_twice");
        initialize_vault(test_init_params(&path)).unwrap();
        let mut vault =
            unlock_vault(&path, b"test master password", None, KdfProfile::TestOnly, None).unwrap();
        let answer = || ImportResponse {
            entries: vec![
                login("https://a.ro", "ana", "p1"),
                login("https://b.ro", "dan", "p2"),
                // The same login again, written a little differently.
                login("HTTPS://A.RO/", " Ana", "p1"),
            ],
            warnings: Vec::new(),
        };

        let first = apply_import(&mut vault, &answer()).unwrap();
        assert_eq!((first.added, first.already_there), (2, 1));
        let second = apply_import(&mut vault, &answer()).unwrap();
        assert_eq!((second.added, second.already_there), (0, 3));
        assert_eq!(vault.entries().len(), 2);

        let changed = ImportResponse {
            entries: vec![login("https://a.ro", "ana", "p1-nou")],
            warnings: Vec::new(),
        };
        assert_eq!(apply_import(&mut vault, &changed).unwrap().added, 1);
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn default_vault_sits_in_date_beside_the_executable() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(crate::places::default_vault_path(), exe.with_file_name("Date").join("umbra_store.dat"));
    }

    #[test]
    fn initialization_refuses_existing_vault_without_changing_it() {
        let (path, dir) = test_vault_path("existing_vault");
        let original = b"pre-existing vault data";
        fs::write(&path, original).unwrap();

        let error = initialize_vault(test_init_params(&path)).unwrap_err();

        assert!(error.contains("refusing to overwrite"));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(!hwbind_path_for(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn initialization_refuses_orphaned_companion_without_creating_vault() {
        let (path, dir) = test_vault_path("existing_companion");
        let companion = hwbind_path_for(&path);
        let original = b"pre-existing TPM companion";
        fs::write(&companion, original).unwrap();

        let error = initialize_vault(test_init_params(&path)).unwrap_err();

        assert!(error.contains("refusing to overwrite"));
        assert!(!path.exists());
        assert_eq!(fs::read(&companion).unwrap(), original);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_initialization_is_openable_after_publication() {
        let (path, dir) = test_vault_path("valid_creation");
        assert!(initialize_vault(test_init_params(&path))
            .unwrap()
            .is_empty());

        let vault = unlock_vault(
            &path,
            b"test master password",
            None,
            KdfProfile::TestOnly,
            None,
        )
        .unwrap();
        assert_eq!(vault.slot(), SlotKind::Hidden);
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn decoy_slot_can_open_when_tpm_companion_is_unavailable() {
        let (path, dir) = test_vault_path("decoy_tpm_fallback");
        let tpm_secret = [0x62u8; 32];
        create_container(CreateContainerOptions {
            path: &path,
            total_blocks: 512,
            hidden_creds: UnlockCredentials {
                password: b"hidden master password",
                keyfile_hash: None,
                tpm_secret: Some(&tpm_secret),
                profile: KdfProfile::TestOnly,
            },
            decoy_creds: Some(UnlockCredentials {
                password: b"simple decoy password",
                keyfile_hash: None,
                tpm_secret: None,
                profile: KdfProfile::TestOnly,
            }),
        })
        .unwrap();
        fs::write(hwbind_path_for(&path), b"unreadable companion").unwrap();

        let opened = unlock_vault(
            &path,
            b"simple decoy password",
            None,
            KdfProfile::TestOnly,
            None,
        )
        .unwrap();

        assert_eq!(opened.slot(), SlotKind::Decoy);
        drop(opened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recovery_codes_reconstruct_secret_without_touching_companion() {
        let (path, dir) = test_vault_path("recovery_no_write");
        let companion = hwbind_path_for(&path);
        let old_companion = b"old companion must stay intact";
        fs::write(&companion, old_companion).unwrap();
        let expected = [0x53u8; 32];
        let shares = split_secret(&expected, 2, 3).unwrap();
        let codes: Vec<String> = shares[..2]
            .iter()
            .map(|share| share.to_recovery_code())
            .collect();

        let recovered = recover_tpm_secret_from_codes(&codes).unwrap();

        assert_eq!(&*recovered, &expected);
        assert_eq!(fs::read(&companion).unwrap(), old_companion);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn companion_binding_authenticates_the_vault_identifier() {
        let secret = [0x91u8; 32];
        let vault_id = [0x37u8; 32];
        let tag = binding_tag(&secret, "UmbraVault_TPM_test", &vault_id);
        assert!(verify_binding_tag(&secret, "UmbraVault_TPM_test", &vault_id, &tag).is_ok());
        assert!(verify_binding_tag(&secret, "UmbraVault_TPM_test", &[0x38u8; 32], &tag).is_err());
        assert!(verify_binding_tag(&secret, "UmbraVault_TPM_other", &vault_id, &tag).is_err());
    }
}
