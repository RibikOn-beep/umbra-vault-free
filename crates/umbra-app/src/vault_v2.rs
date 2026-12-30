//! Lăcătul TPM in the application (Faza 4): v2 vaults with the real TPM, one message per risk
//! of the design document, and the application's own limit on
//! wrong passwords (risk 11).
//!
//! v1 vaults keep opening through `vault_session`; `unlock` picks the path by itself.

use crate::vault_session::{
    ensure_new_vault_destinations, load_tpm_secret_if_bound,
    read_keyfile_hash, unlock_vault as unlock_v1,
};
use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::ScopedJoinHandle;
use std::time::{Duration, Instant};
use umbra_crypto::{
    binding_v2, create_container_v2, hardware_kind_v2, has_vault_size, interrupted_saves, migrate_v1_to_v2, old_format_copies, open_container_v2, open_decoy,
    open_with_recovery, AuthCredentials, CodeReadError, CreateV2Options, CryptoError,
    HardwareEvent, HardwareSealer, HwError, KdfProfile, RecoveryCode, RecoveryKit, SealPolicy, SlotKind,
    UnlockCredentials, UnlockedVault, HW_KIND_TPM2, UPDATE_WINDOW_SECONDS,
};
use umbra_win::{DictionaryAttackInfo, Tpm2Sealer};
use zeroize::Zeroizing;

/// Tries of the chip's guessing counter that Umbra never uses, so a mistyping Umbra user cannot
/// lock Windows Hello (the counter is shared, risk 11). With the 32 tries of this laptop, Umbra
/// stops at 24 counted mistakes.
pub const CHIP_RESERVE: u32 = 8;
/// Consecutive wrong passwords after which the application pauses and proposes recovery.
pub const OWN_LIMIT: u32 = 3;
const FIRST_PAUSE: Duration = Duration::from_secs(60);
const MAX_PAUSE: Duration = Duration::from_secs(15 * 60);
/// Pause after a recovery code is rejected (design document, 7.3).
const REJECTED_CODE_PAUSE: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------------------------
// Errors, one per risk
// ---------------------------------------------------------------------------------------------

/// Why a vault did not open. Each variant has its own message and says whether the recovery
/// codes are the way forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockError {
    /// Wrong password or key file. For a TPM vault the chip counted it.
    WrongPassword {
        chip_counted: bool,
        consecutive: u32,
    },
    /// Risk 11: the application's own pause after several consecutive wrong passwords.
    OwnLimit { wait: Duration },
    /// Risk 11: the chip's counter is close to its limit; Umbra keeps the rest for Windows.
    ChipNearLimit { failed: u32, max: u32, forgive_seconds: u32 },
    /// Risk 2: the chip refuses every password for now.
    Lockout { forgive_seconds: Option<u32> },
    /// Risk 1, unannounced: Secure Boot or the firmware changed and no update window was open.
    BootStateChanged,
    /// Risk 1: an update window existed but expired before the change happened.
    UpdateWindowExpired,
    /// Risks 3, 4, 6: the TPM was cleared, this is another computer, or the sealed object is
    /// damaged.
    ForeignOrDamaged,
    /// The vault is bound to a TPM that cannot be used here.
    TpmUnavailable(String),
    /// Anything else (file missing, v1 errors, I/O).
    Other(String),
}

impl UnlockError {
    pub fn suggests_recovery(&self) -> bool {
        matches!(
            self,
            Self::OwnLimit { .. }
                | Self::ChipNearLimit { .. }
                | Self::Lockout { .. }
                | Self::BootStateChanged
                | Self::UpdateWindowExpired
                | Self::ForeignOrDamaged
                | Self::TpmUnavailable(_)
        ) || matches!(self, Self::WrongPassword { consecutive, .. } if *consecutive >= OWN_LIMIT)
    }

    pub fn message(&self) -> String {
        match self {
            Self::WrongPassword { chip_counted, consecutive } => {
                let mut text = String::from(
                    t!("Parola principală sau fișierul-cheie nu sunt corecte."),
                );
                if *chip_counted {
                    text.push_str(t!(" Cipul TPM a numărat încercarea."));
                }
                if *consecutive >= OWN_LIMIT {
                    text.push_str(
                        t!(" Dacă ai uitat parola, deschide seiful cu două coduri de recuperare și alege o parolă nouă."),
                    );
                }
                text
            }
            Self::OwnLimit { wait } => tf!(
                "Prea multe parole greșite la rând. Umbra așteaptă {} înainte de următoarea încercare, ca să nu consume limita cipului TPM, comună cu PIN-ul Windows Hello. Dacă ai uitat parola, folosește codurile de recuperare.",
                human_duration(*wait)
            ),
            Self::ChipNearLimit { failed, max, forgive_seconds } => tf!(
                "Cipul TPM a numărat {failed} greșeli din {max} permise, comune cu PIN-ul Windows Hello. Umbra nu mai încearcă până nu scade contorul (cipul iartă o greșeală la {}), ca Windows Hello să nu se blocheze. Între timp poți deschide seiful cu două coduri de recuperare.",
                human_duration(Duration::from_secs(u64::from(*forgive_seconds)))
            ),
            Self::Lockout { forgive_seconds } => tf!(
                "Cipul TPM este blocat temporar după prea multe parole greșite și refuză orice parolă{}. Seiful se poate deschide acum doar cu două coduri de recuperare, care nu trec prin cip.",
                forgive_seconds
                    .map(|s| tf!(" (iartă o greșeală la {})", human_duration(Duration::from_secs(u64::from(s)))))
                    .unwrap_or_default()
            ),
            Self::BootStateChanged => t!("Starea de pornire a calculatorului s-a schimbat (actualizare de BIOS sau Secure Boot), nu parola. Cipul TPM a refuzat fără să numere încercarea. Deschide seiful cu două coduri de recuperare; Umbra îl leagă apoi de noua stare. Data viitoare, înainte de o astfel de actualizare, apasă „Pregătește actualizarea…” din „Cip și recuperare”.").into(),
            Self::UpdateWindowExpired => t!("Starea de pornire s-a schimbat, dar pregătirea pentru actualizare expirase (7 zile). Deschide seiful cu două coduri de recuperare; Umbra îl leagă apoi de noua stare.").into(),
            Self::ForeignOrDamaged => t!("Cipul TPM nu recunoaște secretul acestui seif: cipul a fost șters, seiful e pe alt calculator sau blocul cu secretul e deteriorat. Deschide seiful cu două coduri de recuperare; Umbra sigilează apoi un secret nou pe cipul acestui calculator.").into(),
            Self::TpmUnavailable(detail) => tf!(
                "Seiful e legat de un cip TPM, dar cipul nu poate fi folosit acum ({detail}). Pe un alt calculator sau fără TPM, seiful se deschide cu două coduri de recuperare."
            ),
            Self::Other(detail) => detail.clone(),
        }
    }
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

pub fn human_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 90 {
        tf!("{s} secunde")
    } else if s < 90 * 60 {
        tf!("{} minute", s.div_ceil(60))
    } else {
        tf!("{} ore", s.div_ceil(3600))
    }
}

// ---------------------------------------------------------------------------------------------
// The application's own limit (risk 11)
// ---------------------------------------------------------------------------------------------

/// Consecutive wrong passwords in this run of the application. After `OWN_LIMIT` of them the
/// next try waits, 1 minute and then doubling up to 15 minutes. The chip-side rule
/// (`CHIP_RESERVE`) is the lasting one: it reads the chip's own counter, which survives restarts.
#[derive(Default)]
pub struct AttemptGuard {
    consecutive: u32,
    blocked_until: Option<Instant>,
}

impl AttemptGuard {
    pub fn check(&self) -> Result<(), UnlockError> {
        match self.blocked_until {
            Some(until) if Instant::now() < until => Err(UnlockError::OwnLimit {
                wait: until - Instant::now() + Duration::from_millis(999),
            }),
            _ => Ok(()),
        }
    }

    pub fn consecutive(&self) -> u32 {
        self.consecutive
    }

    fn record_wrong(&mut self) {
        self.consecutive += 1;
        if self.consecutive >= OWN_LIMIT {
            let doublings = (self.consecutive - OWN_LIMIT).min(4);
            let pause = (FIRST_PAUSE * (1 << doublings)).min(MAX_PAUSE);
            self.blocked_until = Some(Instant::now() + pause);
        }
    }

    fn record_success(&mut self) {
        self.consecutive = 0;
        self.blocked_until = None;
    }
}

fn check_chip(tpm: &Tpm2Sealer) -> Result<(), UnlockError> {
    let Ok(info) = tpm.dictionary_attack_info() else {
        return Ok(());
    };
    if info.in_lockout {
        return Err(UnlockError::Lockout {
            forgive_seconds: Some(info.recovery_seconds),
        });
    }
    if info.max_tries > 0 && info.failed_tries + CHIP_RESERVE.min(info.max_tries / 2) >= info.max_tries {
        return Err(UnlockError::ChipNearLimit {
            failed: info.failed_tries,
            max: info.max_tries,
            forgive_seconds: info.recovery_seconds,
        });
    }
    Ok(())
}

fn open_tpm() -> Result<Tpm2Sealer, UnlockError> {
    Tpm2Sealer::open().map_err(|e| UnlockError::TpmUnavailable(e.to_string()))
}

/// The chip's guessing counter, for the security tab. `None` when no TPM 2.0 is usable.
pub fn chip_counter() -> Option<DictionaryAttackInfo> {
    Tpm2Sealer::open().ok()?.dictionary_attack_info().ok()
}

// ---------------------------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------------------------

/// What kind of vault a file holds for this key file, found without the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    V2Tpm,
    V2NoHardware,
    /// v1, or a file that is not an UmbraVault vault for this key file.
    V1OrUnknown,
}

pub fn vault_kind(path: &Path, keyfile: Option<&Path>) -> Result<VaultKind, String> {
    if !path.is_file() {
        return Err(tf!("Fișierul seifului nu există: {}", path.display()));
    }
    let kf_hash = read_keyfile_hash(keyfile)?;
    Ok(match hardware_kind_v2(path, kf_hash.as_ref()).map_err(|e| e.to_string())? {
        Some(HW_KIND_TPM2) => VaultKind::V2Tpm,
        Some(_) => VaultKind::V2NoHardware,
        None => VaultKind::V1OrUnknown,
    })
}

/// Opens a vault with its password, whatever its format. For a TPM vault the chip's counter is
/// checked first, so Umbra never takes the last tries; a wrong password is then tried on the
/// decoy slot (no TPM) before it is reported.
///
/// When a cut off save left the vault missing or damaged, and beside it the finished file, the
/// password is tried on that file, which then takes the vault's place.
pub fn unlock(
    path: &Path,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    guard: &mut AttemptGuard,
) -> Result<UnlockedVault, UnlockError> {
    let left = interrupted_saves(path);
    let whole = has_vault_size(path) || left.is_empty();
    let mut failed = None;
    if whole {
        match unlock_file(path, password, keyfile, profile, guard) {
            // Not the password and not the chip: maybe the file itself.
            Err(error @ UnlockError::Other(_)) if !left.is_empty() => failed = Some(error),
            other => return other,
        }
    }
    for file in left {
        match unlock_file(&file, password, keyfile, profile, guard) {
            Ok(vault) if vault.is_whole_at(path) => {}
            Ok(vault) => {
                return vault.put_back(path).map_err(|e| {
                    UnlockError::Other(tf!("Ultima salvare a fost întreruptă, iar seiful nu a putut fi refăcut: {e}"))
                })
            }
            Err(error @ UnlockError::Other(_)) => failed = failed.or(Some(error)),
            // Said as it is, not as the damage of the first file. A password is not tried again
            // on another file: the chip counts each try.
            Err(error) => return Err(error),
        }
    }
    Err(failed.unwrap_or_else(|| UnlockError::Other(t!("Seiful nu s-a deschis.").into())))
}

/// `unlock`, for the file at `path` itself.
fn unlock_file(
    path: &Path,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    guard: &mut AttemptGuard,
) -> Result<UnlockedVault, UnlockError> {
    guard.check()?;
    if !path.is_file() {
        return Err(UnlockError::Other(tf!(
            "Fișierul seifului nu există: {}",
            path.display()
        )));
    }
    let kf_hash = read_keyfile_hash(keyfile).map_err(UnlockError::Other)?;
    let binding = binding_v2(path, kf_hash.as_ref())
        .map_err(|e| UnlockError::Other(tf!("Fișierul seifului nu poate fi citit: {e}")))?;

    let Some((kind, cost)) = binding else {
        return unlock_v1(path, password, keyfile, profile, None).map_err(UnlockError::Other);
    };

    let auth = AuthCredentials {
        password,
        keyfile_hash: kf_hash.as_ref(),
    };
    let chip = || {
        let tpm = open_tpm()?;
        check_chip(&tpm)?;
        Ok(tpm)
    };
    let opened = if kind == HW_KIND_TPM2 {
        open_with_chip(path, &auth, cost, chip)
    } else {
        open_container_v2(path, &auth, None).map_err(|error| match error {
            CryptoError::DecryptionFailed => UnlockError::WrongPassword { chip_counted: false, consecutive: 0 },
            other => map_open_error(other, None),
        })
    };
    match opened {
        Ok(vault) => {
            guard.record_success();
            drop_old_format_copies(&vault);
            Ok(vault)
        }
        Err(error) => {
            // With the chip, the alternative password was tried at this cost already. The other
            // one is left for the end, also when the chip refuses to answer.
            let costs = [(kind != HW_KIND_TPM2).then_some(cost), cost.other()];
            if let Some(decoy) = costs.into_iter().flatten().find_map(|c| open_decoy(path, password, c).ok()) {
                // On purpose the same as for the main vault: a pause kept after this would tell that
                // the vault just opened is the decoy. The pause lasts only as long as the program;
                // what stops guessing is the cost of each try, and the chip.
                guard.record_success();
                return Ok(decoy);
            }
            let UnlockError::WrongPassword { chip_counted, .. } = error else { return Err(error) };
            guard.record_wrong();
            Err(UnlockError::WrongPassword { chip_counted, consecutive: guard.consecutive() })
        }
    }
}

/// Opens a vault bound to the chip. The alternative password is tried first, alongside the work
/// the main one needs anyway: it does not use up the chip's tries (UV-10), and it opens also
/// when the chip is blocked or does not know this computer any more.
fn open_with_chip<S: HardwareSealer + ChipInfo>(
    path: &Path,
    auth: &AuthCredentials<'_>,
    cost: KdfProfile,
    chip: impl FnOnce() -> Result<S, UnlockError>,
) -> Result<UnlockedVault, UnlockError> {
    std::thread::scope(|scope| {
        let password = auth.password;
        let decoy = DecoyTry {
            running: RefCell::new(Some(scope.spawn(move || open_decoy(path, password, cost).ok()))),
            found: RefCell::new(None),
        };
        let result = chip().and_then(|chip| {
            let after = AfterDecoy { chip: &chip, decoy: &decoy };
            open_container_v2(path, auth, Some(&after)).map_err(|error| match error {
                CryptoError::Hardware(HwError::AuthFailed) | CryptoError::DecryptionFailed => {
                    UnlockError::WrongPassword { chip_counted: true, consecutive: 0 }
                }
                other => map_open_error(other, Some(&chip)),
            })
        });
        decoy.wait();
        match decoy.found.into_inner() {
            Some(vault) if result.is_err() => Ok(vault),
            _ => result,
        }
    })
}

/// The alternative password being tried on another thread, and the vault it opened.
struct DecoyTry<'scope> {
    running: RefCell<Option<ScopedJoinHandle<'scope, Option<UnlockedVault>>>>,
    found: RefCell<Option<UnlockedVault>>,
}

impl DecoyTry<'_> {
    /// Waits for the try to end; whether it opened the decoy vault.
    fn wait(&self) -> bool {
        if let Some(running) = self.running.borrow_mut().take() {
            *self.found.borrow_mut() = running.join().ok().flatten();
        }
        self.found.borrow().is_some()
    }
}

/// The chip, asked about a password only once it is known not to be the alternative one.
struct AfterDecoy<'a, 'scope> {
    chip: &'a dyn HardwareSealer,
    decoy: &'a DecoyTry<'scope>,
}

impl HardwareSealer for AfterDecoy<'_, '_> {
    fn kind_id(&self) -> u8 {
        self.chip.kind_id()
    }
    fn seal(&self, auth: &[u8; 32], secret: &[u8; 32], policy: SealPolicy) -> Result<Vec<u8>, HwError> {
        self.chip.seal(auth, secret, policy)
    }
    fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError> {
        if self.decoy.wait() {
            return Err(HwError::AuthFailed);
        }
        self.chip.unseal(sealed, auth)
    }
    fn boot_counter(&self) -> Result<u32, HwError> {
        self.chip.boot_counter()
    }
}

/// What the chip says of its own limit on wrong passwords.
trait ChipInfo {
    fn forgives_in(&self) -> Option<u32>;
}

impl ChipInfo for Tpm2Sealer {
    fn forgives_in(&self) -> Option<u32> {
        self.dictionary_attack_info().ok().map(|i| i.recovery_seconds)
    }
}

/// The decoy vault, when it is not known at which cost its password was made.
fn open_any_decoy(path: &Path, password: &[u8], profile: KdfProfile) -> Result<UnlockedVault, CryptoError> {
    open_decoy(path, password, profile).or_else(|error| match profile.other() {
        Some(other) => open_decoy(path, password, other),
        None => Err(error),
    })
}

fn map_open_error(error: CryptoError, tpm: Option<&dyn ChipInfo>) -> UnlockError {
    match error {
        CryptoError::Hardware(HwError::BootStateChanged) => UnlockError::BootStateChanged,
        CryptoError::UpdateWindowExpired => UnlockError::UpdateWindowExpired,
        CryptoError::Hardware(HwError::Lockout) => UnlockError::Lockout {
            forgive_seconds: tpm.and_then(ChipInfo::forgives_in),
        },
        CryptoError::Hardware(HwError::ForeignOrDamaged) => UnlockError::ForeignOrDamaged,
        CryptoError::Hardware(HwError::Unavailable(detail)) => UnlockError::TpmUnavailable(detail),
        CryptoError::HardwareRequired => {
            UnlockError::TpmUnavailable(t!("cipul nu a fost găsit").into())
        }
        in_use @ CryptoError::VaultInUse => UnlockError::Other(in_use.to_string()),
        other => UnlockError::Other(tf!("Seiful nu s-a deschis: {other}")),
    }
}

/// Deletes the copy made before the vault moved to the new positions, once the new file opened
/// again on its own. One that cannot be deleted now is tried at the next opening.
fn drop_old_format_copies(vault: &UnlockedVault) {
    if vault.is_v2() && vault.format_renewed().is_none() && !vault.has_old_positions() {
        let _ = overwrite_all(&old_format_copies(vault.path()));
    }
}

/// The message to show once after opening, from what opening did to the hardware binding and to
/// the format. The flag is true for an error.
pub fn hardware_notice(vault: &UnlockedVault) -> Option<(String, bool)> {
    let format = vault.format_renewed().map(|renewed| match renewed {
        Ok(()) => (
            t!("Umbra a trecut seiful la un format mai sigur; parola și codurile de recuperare sunt aceleași. Copiile de rezervă făcute până acum au rămas în formatul vechi: dacă a putut ajunge altcineva la ele, schimbă parola principală și șterge-le.").to_string(),
            false,
        ),
        Err(detail) => (
            tf!("Seiful e deschis, dar trecerea lui la formatul mai sigur nu a reușit ({detail}). Fișierul nu s-a schimbat; Umbra reîncearcă la următoarea deblocare."),
            true,
        ),
    });
    match (binding_notice(vault), format) {
        // One failure, told once.
        (Some((_, true)), Some(failed @ (_, true))) => Some(failed),
        (Some((binding, bad)), Some((format, _))) => Some((format!("{binding} {format}"), bad)),
        (binding, format) => binding.or(format),
    }
}

fn binding_notice(vault: &UnlockedVault) -> Option<(String, bool)> {
    match vault.hardware_event()? {
        HardwareEvent::ResealedAfterUpdate => Some((
            t!("Starea de pornire s-a schimbat după actualizare. Seiful s-a deschis prin pregătirea pentru actualizare și a fost legat de noua stare; pregătirea s-a încheiat.").into(),
            false,
        )),
        HardwareEvent::UpdateWindowClosed => Some((
            t!("Pregătirea pentru actualizare s-a încheiat fără să fie folosită (calculatorul a repornit fără schimbarea stării de pornire, sau au trecut 7 zile). Secretul din cip a fost înlocuit.").into(),
            false,
        )),
        HardwareEvent::MaintenanceFailed(detail) => Some((
            tf!("Seiful e deschis, dar re-sigilarea în cipul TPM nu a reușit ({detail}). Fișierul nu s-a schimbat; Umbra reîncearcă la următoarea deblocare."),
            true,
        )),
    }
}

/// The advice shown at each opening of a main vault still in the old format. Its chip binding
/// does not hold against the other programs of the same user (SEC-01), and only v2 changes that.
/// The decoy says nothing: it would tell of the other vault.
pub fn old_format_notice(vault: &UnlockedVault) -> Option<String> {
    if vault.is_v2() || vault.slot() != SlotKind::Hidden {
        return None;
    }
    let bound = crate::vault_session::hwbind_path_for(vault.path()).exists();
    Some(if bound {
        t!("Seiful e în formatul vechi (v1), iar legarea lui de cip nu îl apără de alte programe pornite pe contul tău din Windows. Migrează-l la formatul nou din „Cip și recuperare”.").into()
    } else {
        t!("Seiful e în formatul vechi (v1). Migrează-l la formatul nou din „Cip și recuperare”: primești coduri de recuperare noi și îl poți lega de cipul calculatorului.").into()
    })
}

/// "Pregătire pentru actualizare activă …" while an update window is open.
pub fn update_window_status(vault: &UnlockedVault) -> Option<String> {
    let started = vault.update_window_started()?;
    let ends = started + UPDATE_WINDOW_SECONDS;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let left = Duration::from_secs(ends.saturating_sub(now));
    let since = chrono::DateTime::from_timestamp(started as i64, 0)
        .map(|d| d.with_timezone(&chrono::Local).format(t!("%d.%m.%Y %H:%M")).to_string())
        .unwrap_or_default();
    Some(tf!(
        "Pregătire pentru actualizare activă din {since}, mai are {}. Până la folosire, seiful nu e legat de starea de pornire.",
        human_duration(left)
    ))
}

// ---------------------------------------------------------------------------------------------
// Creating and migrating
// ---------------------------------------------------------------------------------------------

pub struct CreateV2Params<'a> {
    pub path: &'a Path,
    pub total_blocks: u32,
    pub password: &'a [u8],
    pub keyfile: Option<&'a Path>,
    pub decoy_password: Option<&'a [u8]>,
    pub use_tpm: bool,
    pub profile: KdfProfile,
}

/// Creates a new v2 vault and returns its three recovery codes, to be shown once.
pub fn create_vault_v2(params: CreateV2Params<'_>) -> Result<RecoveryKit, String> {
    if let Some(parent) = params.path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| tf!("Dosarul seifului nu poate fi creat: {e}"))?;
        }
    }
    ensure_new_vault_destinations(params.path)?;
    if !interrupted_saves(params.path).is_empty() {
        return Err(t!("Aici a rămas un seif dintr-o salvare întreruptă. Deblochează-l cu parola lui sau alege alt nume pentru cel nou.").into());
    }
    let kf_hash = read_keyfile_hash(params.keyfile)?;
    let tpm = if params.use_tpm {
        Some(open_tpm().map_err(|e| e.message())?)
    } else {
        None
    };
    create_container_v2(CreateV2Options {
        path: params.path,
        total_blocks: params.total_blocks,
        auth: AuthCredentials {
            password: params.password,
            keyfile_hash: kf_hash.as_ref(),
        },
        profile: params.profile,
        hardware: tpm.as_ref().map(|t| t as &dyn HardwareSealer),
        decoy_creds: params.decoy_password.map(|password| UnlockCredentials {
            password,
            keyfile_hash: None,
            tpm_secret: None,
            profile: params.profile,
        }),
    })
    .map_err(|e| tf!("Seiful nu a putut fi creat: {e}"))
}

/// Where the v1 copy is kept after a migration, until the user deletes it.
pub fn v1_backup_path(vault_path: &Path) -> PathBuf {
    let mut s = vault_path.as_os_str().to_os_string();
    s.push(".v1-inainte-de-migrare");
    PathBuf::from(s)
}

/// Migrates a v1 vault to v2 in place (risk 12). The original is first copied next to it
/// (`v1_backup_path`), the new file is verified by reopening before it replaces the old one, and
/// the copy and the old `.hwbind` companion stay until the user deletes them.
pub fn migrate_vault(
    path: &Path,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    use_tpm: bool,
) -> Result<(RecoveryKit, PathBuf), String> {
    let kf_hash = read_keyfile_hash(keyfile)?;
    if hardware_kind_v2(path, kf_hash.as_ref())
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err(t!("Seiful este deja în formatul nou (v2).").into());
    }
    let tpm_secret = load_tpm_secret_if_bound(path, kf_hash.as_ref())?;
    let tpm = if use_tpm {
        Some(open_tpm().map_err(|e| e.message())?)
    } else {
        None
    };
    let backup = v1_backup_path(path);
    if backup.exists() {
        return Err(tf!(
            "Există deja o copie v1 la {}. Mut-o sau șterge-o înainte de o nouă migrare.",
            backup.display()
        ));
    }
    // It gets its name only when it is whole.
    fs::File::open(path)
        .and_then(|mut from| crate::vault_backup::write_checked(&mut from, &backup, None))
        .map_err(|e| tf!("Copia v1 nu a putut fi făcută: {e}"))?;

    let auth = AuthCredentials {
        password,
        keyfile_hash: kf_hash.as_ref(),
    };
    let device = tpm.as_ref().map(|t| t as &dyn HardwareSealer);
    let v1 = |profile| UnlockCredentials {
        password,
        keyfile_hash: kf_hash.as_ref(),
        tpm_secret: tpm_secret.as_deref(),
        profile,
    };
    let mut result = migrate_v1_to_v2(path, &v1(profile), path, &auth, profile, device);
    if let (Err(CryptoError::DecryptionFailed), Some(other)) = (&result, profile.other()) {
        result = migrate_v1_to_v2(path, &v1(other), path, &auth, profile, device);
    }
    match result {
        Ok(kit) => Ok((kit, backup)),
        Err(error) => {
            let _ = fs::remove_file(&backup);
            Err(match error {
                CryptoError::DecryptionFailed => t!("Parola principală sau fișierul-cheie nu sunt corecte; seiful nu a fost modificat.").into(),
                other => tf!("Migrarea nu a reușit, seiful nu a fost modificat: {other}"),
            })
        }
    }
}

/// The v1 leftovers next to a migrated vault: the copy made before migration and the old
/// `.hwbind` companion.
pub fn v1_leftovers(vault_path: &Path) -> Vec<PathBuf> {
    [
        v1_backup_path(vault_path),
        crate::vault_session::hwbind_path_for(vault_path),
    ]
    .into_iter()
    .filter(|p| p.exists())
    .collect()
}

fn overwrite_and_remove(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let mut left = fs::metadata(path)?.len();
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    let zeros = vec![0u8; 64 * 1024];
    while left > 0 {
        let n = left.min(zeros.len() as u64);
        file.write_all(&zeros[..n as usize])?;
        left -= n;
    }
    file.sync_all()?;
    drop(file);
    fs::remove_file(path)
}

/// Overwrites and deletes the v1 leftovers, after the user checked the v2 vault.
pub fn delete_v1_leftovers(vault: &UnlockedVault) -> Result<usize, String> {
    if !vault.is_v2() {
        return Err(t!("Seiful deschis nu este v2.").into());
    }
    overwrite_all(&v1_leftovers(vault.path()))
}

/// Overwrites and deletes these files; their number.
fn overwrite_all(paths: &[PathBuf]) -> Result<usize, String> {
    for path in paths {
        overwrite_and_remove(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(paths.len())
}

// ---------------------------------------------------------------------------------------------
// Recovery codes
// ---------------------------------------------------------------------------------------------

/// A code set ready to be shown: for each code its number and its 18 groups.
pub struct PrintableKit {
    pub codes: Vec<(u8, Vec<Zeroizing<String>>)>,
}

impl PrintableKit {
    pub fn from_kit(kit: RecoveryKit) -> Result<Self, String> {
        let mut codes = Vec::with_capacity(kit.codes.len());
        for code in &kit.codes {
            codes.push((code.number(), code.printable_groups().map_err(|e| e.to_string())?));
        }
        Ok(Self { codes })
    }

    /// The whole code `i` as one continuous string, ready to copy and paste.
    pub fn code_line(&self, i: usize) -> Zeroizing<String> {
        Zeroizing::new(self.codes[i].1.iter().map(|g| g.as_str()).collect())
    }
}

/// "Primul cod" / "Al doilea cod": the field the code was pasted in.
fn field_name(number: usize) -> String {
    match number {
        1 => t!("Primul cod").into(),
        2 => t!("Al doilea cod").into(),
        n => tf!("Codul {n}"),
    }
}

/// Characters a group covers in the continuous code, counted from 1.
fn char_span(group: usize) -> String {
    let len = umbra_crypto::RECOVERY_GROUP_LEN;
    format!("{}–{}", (group - 1) * len + 1, group * len)
}

fn code_read_message(number: usize, error: &CodeReadError) -> String {
    let field = field_name(number);
    match error {
        CodeReadError::InvalidCharacter { group, character } => tf!(
            "{field}: caracterul „{character}” (între caracterele {}) nu apare în codurile de recuperare.",
            char_span(*group)
        ),
        CodeReadError::WrongLength(n) => tf!(
            "{field} are {n} caractere; un cod de recuperare întreg are 90. Verifică dacă l-ai copiat tot."
        ),
        CodeReadError::Typo(groups) => {
            let list: Vec<String> = groups.iter().map(|g| char_span(*g)).collect();
            if groups.len() == 1 {
                tf!("{field}: greșeală între caracterele {}.", list[0])
            } else {
                tf!("{field}: greșeli între caracterele {}.", list.join(", "))
            }
        }
        CodeReadError::NotARecoveryCode => {
            tf!("{field} nu este un cod de recuperare UmbraVault v2.")
        }
    }
}
/// Opens a v2 vault with two typed codes. Each code is read first (a typo is reported with its
/// group), then matched against the vault; a rejected code costs a short pause.
pub fn open_by_recovery(path: &Path, typed: &[&str]) -> Result<UnlockedVault, String> {
    let mut codes = Vec::with_capacity(typed.len());
    for (i, text) in typed.iter().enumerate() {
        codes.push(RecoveryCode::parse(text).map_err(|e| code_read_message(i + 1, &e))?);
    }
    // The vault, or what a cut off save left of it (see `unlock`): also when the vault has its
    // size, but not its content, which looks the same as codes that are not its own.
    let left = interrupted_saves(path);
    let mut opened = (has_vault_size(path) || left.is_empty()).then(|| open_with_recovery(path, &codes));
    for file in left {
        if matches!(opened, Some(Ok(_) | Err(CryptoError::VaultInUse))) {
            break;
        }
        match open_with_recovery(&file, &codes) {
            Ok(vault) if vault.is_whole_at(path) => {}
            Ok(vault) => opened = Some(vault.put_back(path)),
            Err(error) => opened = opened.or(Some(Err(error))),
        }
    }
    let opened = opened.unwrap_or(Err(CryptoError::DecryptionFailed));
    opened.map_err(|error| match error {
        CryptoError::RecoveryCodeRejected(i) => {
            std::thread::sleep(REJECTED_CODE_PAUSE);
            tf!("{} nu aparține acestui seif sau face parte dintr-un set vechi, înlocuit între timp.", field_name(i))
        }
        CryptoError::RecoveryCodesMismatch => {
            t!("Cele două coduri trebuie să fie diferite și din același set: nu același cod de două ori și nici coduri din seturi diferite.").into()
        }
        in_use @ CryptoError::VaultInUse => in_use.to_string(),
        other => tf!("Seiful nu s-a deschis cu aceste coduri: {other}"),
    })
}

/// True when the typed text looks like an old (v1) recovery code.
pub fn is_v1_code(text: &str) -> bool {
    text.trim().to_ascii_uppercase().starts_with("UMBRA-")
}

/// After opening with codes: the new password (or the same one), a new secret sealed on this
/// chip, and a new code set (the two typed codes are considered exposed). Returns the new set.
pub fn finish_recovery(
    vault: &mut UnlockedVault,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    use_tpm: bool,
) -> Result<RecoveryKit, String> {
    let kf_hash = read_keyfile_hash(keyfile)?;
    let tpm = if use_tpm {
        Some(open_tpm().map_err(|e| e.message())?)
    } else {
        None
    };
    vault
        .complete_recovery(
            &AuthCredentials {
                password,
                keyfile_hash: kf_hash.as_ref(),
            },
            profile,
            tpm.as_ref().map(|t| t as &dyn HardwareSealer),
        )
        .map_err(|e| tf!("Noua autentificare nu a putut fi scrisă: {e}"))
}

/// New code set for an open vault (a lost code, an unconfirmed set, or any suspicion).
pub fn new_code_set(vault: &mut UnlockedVault) -> Result<RecoveryKit, String> {
    if vault.slot() == SlotKind::Decoy {
        // It has none, and does not say so.
        return Err(t!("Setul nou de coduri nu a putut fi făcut. Nimic nu s-a schimbat.").into());
    }
    vault
        .regenerate_recovery()
        .map_err(|e| tf!("Setul nou de coduri nu a putut fi scris: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Update preparation
// ---------------------------------------------------------------------------------------------

/// "Pregătire pentru actualizare": the password again, checked by the chip.
pub fn prepare_for_update(
    vault: &mut UnlockedVault,
    password: &[u8],
    keyfile: Option<&Path>,
) -> Result<(), String> {
    let kf_hash = read_keyfile_hash(keyfile)?;
    let tpm = open_tpm().map_err(|e| e.message())?;
    check_chip(&tpm).map_err(|e| e.message())?;
    vault
        .prepare_for_update(
            &AuthCredentials {
                password,
                keyfile_hash: kf_hash.as_ref(),
            },
            &tpm,
        )
        .map_err(|error| match error {
            CryptoError::Hardware(HwError::AuthFailed) | CryptoError::DecryptionFailed => {
                t!("Parola nu este corectă; cipul TPM a numărat încercarea. Pregătirea nu a pornit.").into()
            }
            CryptoError::NotAvailable(_) => t!("Pregătirea pentru actualizare cere un seif v2 legat de TPM, deschis cu parola.").into(),
            other => map_open_error(other, Some(&tpm)).message(),
        })
}

// ---------------------------------------------------------------------------------------------
// Changing the master password
// ---------------------------------------------------------------------------------------------

/// Whether "Schimbă parola principală" is shown for this vault: a v2 one, or the decoy, which
/// shows the same screens (UV-03).
pub fn can_change_password(vault: &UnlockedVault) -> bool {
    vault.is_v2() || vault.slot() == SlotKind::Decoy
}

/// How the vault is presented: the decoy as a vault of the new format, without the chip.
pub fn shown_kind(vault: &UnlockedVault, keyfile: Option<&Path>) -> Option<VaultKind> {
    match vault.slot() {
        SlotKind::Decoy => Some(VaultKind::V2NoHardware),
        SlotKind::Hidden => vault_kind(vault.path(), keyfile).ok(),
    }
}

/// "Schimbă parola principală": the current password (checked as at opening; the chip counts
/// a wrong one), then the new one, with the same key file and chip binding. The recovery codes
/// stay valid.
pub fn change_password(
    vault: &mut UnlockedVault,
    current: &[u8],
    new: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    guard: &mut AttemptGuard,
) -> Result<(), String> {
    change_access(vault, (current, keyfile), (new, keyfile), profile, guard)
}

fn change_access(
    vault: &mut UnlockedVault,
    (current, keyfile): (&[u8], Option<&Path>),
    (new, new_keyfile): (&[u8], Option<&Path>),
    profile: KdfProfile,
    guard: &mut AttemptGuard,
) -> Result<(), String> {
    if !can_change_password(vault) {
        return Err(t!("Parola se poate schimba doar la un seif în formatul nou (v2). Migrează-l întâi din „Cip și recuperare”.").into());
    }
    if new.is_empty() {
        return Err(t!("Parola nouă nu poate fi goală.").into());
    }
    if vault.slot() == SlotKind::Decoy {
        // Its password is fixed when it is made. What is said does not tell which vault it is.
        confirm_password(vault, current, None, profile, guard)?;
        return Err(t!("Schimbarea nu a reușit. Nimic nu s-a schimbat.").into());
    }
    guard.check().map_err(|e| e.message())?;
    let kf_hash = read_keyfile_hash(keyfile)?;
    let kind = hardware_kind_v2(vault.path(), kf_hash.as_ref())
        .map_err(|e| tf!("Fișierul seifului nu poate fi citit: {e}"))?;
    let tpm = if kind == Some(HW_KIND_TPM2) {
        let tpm = open_tpm().map_err(|e| e.message())?;
        check_chip(&tpm).map_err(|e| e.message())?;
        Some(tpm)
    } else {
        None
    };
    let auth = AuthCredentials {
        password: current,
        keyfile_hash: kf_hash.as_ref(),
    };
    let new_hash = read_keyfile_hash(new_keyfile)?;
    let device = tpm.as_ref().map(|t| t as &dyn HardwareSealer);
    // Checked first: a wrong current password says nothing about the alternative password.
    if let Err(error) = vault.confirm_password(&auth, device) {
        return Err(match error {
            CryptoError::Hardware(HwError::AuthFailed) | CryptoError::DecryptionFailed => {
                guard.record_wrong();
                UnlockError::WrongPassword {
                    chip_counted: tpm.is_some(),
                    consecutive: guard.consecutive(),
                }
                .message()
                .replace(t!("Parola principală sau fișierul-cheie nu sunt corecte."), t!("Parola curentă (sau fișierul-cheie) nu e corectă. Nimic nu s-a schimbat."))
            }
            other => map_open_error(other, tpm.as_ref().map(|t| t as &dyn ChipInfo)).message(),
        });
    }
    // The main slot is tried first at opening: a new password equal to the alternative one
    // would leave the decoy vault unreachable.
    if open_any_decoy(vault.path(), new, profile).is_ok() {
        return Err(t!("Parola nouă trebuie să fie diferită de parola alternativă. Nimic nu s-a schimbat.").into());
    }
    let new = AuthCredentials {
        password: new,
        keyfile_hash: new_hash.as_ref(),
    };
    match vault.change_authentication(&auth, &new, device) {
        Ok(()) => {
            guard.record_success();
            Ok(())
        }
        Err(CryptoError::Hardware(HwError::AuthFailed)) | Err(CryptoError::DecryptionFailed) => {
            guard.record_wrong();
            Err(UnlockError::WrongPassword {
                chip_counted: tpm.is_some(),
                consecutive: guard.consecutive(),
            }
            .message()
            .replace(t!("Parola principală sau fișierul-cheie nu sunt corecte."), t!("Parola curentă (sau fișierul-cheie) nu e corectă. Nimic nu s-a schimbat.")))
        }
        Err(other) => Err(map_open_error(other, tpm.as_ref().map(|t| t as &dyn ChipInfo)).message()),
    }
}

// ---------------------------------------------------------------------------------------------
// Password again, before the contents leave Umbra
// ---------------------------------------------------------------------------------------------

/// The password of the open vault, asked again before an export. The vault on disk
/// is only read. A v2 main vault is checked by the chip as at opening; any other vault (v1, the
/// decoy) is opened a second time and must give the same key.
pub fn confirm_password(
    vault: &UnlockedVault,
    password: &[u8],
    keyfile: Option<&Path>,
    profile: KdfProfile,
    guard: &mut AttemptGuard,
) -> Result<(), String> {
    guard.check().map_err(|e| e.message())?;
    let wrong = |guard: &mut AttemptGuard, chip_counted: bool| {
        guard.record_wrong();
        UnlockError::WrongPassword {
            chip_counted,
            consecutive: guard.consecutive(),
        }
        .message()
    };

    if vault.is_v2() && vault.slot() != SlotKind::Decoy {
        let kf_hash = read_keyfile_hash(keyfile)?;
        let kind = hardware_kind_v2(vault.path(), kf_hash.as_ref())
            .map_err(|e| tf!("Fișierul seifului nu poate fi citit: {e}"))?;
        let tpm = if kind == Some(HW_KIND_TPM2) {
            let tpm = open_tpm().map_err(|e| e.message())?;
            check_chip(&tpm).map_err(|e| e.message())?;
            Some(tpm)
        } else {
            None
        };
        let auth = AuthCredentials {
            password,
            keyfile_hash: kf_hash.as_ref(),
        };
        let device = tpm.as_ref().map(|t| t as &dyn HardwareSealer);
        return match vault.confirm_password(&auth, device) {
            Ok(()) => {
                guard.record_success();
                Ok(())
            }
            Err(CryptoError::Hardware(HwError::AuthFailed)) | Err(CryptoError::DecryptionFailed) => {
                Err(wrong(guard, tpm.is_some()))
            }
            Err(other) => Err(map_open_error(other, tpm.as_ref().map(|t| t as &dyn ChipInfo)).message()),
        };
    }

    let second = if vault.slot() == SlotKind::Decoy {
        open_any_decoy(vault.path(), password, profile).map_err(|e| e.to_string())
    } else {
        unlock_v1(vault.path(), password, keyfile, profile, None)
    };
    match second.map(|other| vault.same_key_as(&other)) {
        Ok(Ok(true)) => {
            guard.record_success();
            Ok(())
        }
        _ => Err(wrong(guard, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umbra_crypto::open_container;

    #[test]
    fn own_limit_pauses_after_three_wrong_passwords_and_doubles() {
        let mut guard = AttemptGuard::default();
        guard.record_wrong();
        guard.record_wrong();
        assert!(guard.check().is_ok());
        guard.record_wrong();
        let Err(UnlockError::OwnLimit { wait }) = guard.check() else {
            panic!("third mistake must pause");
        };
        assert!(wait > Duration::from_secs(55) && wait <= Duration::from_secs(61));
        guard.blocked_until = Some(Instant::now());
        guard.record_wrong();
        let Err(UnlockError::OwnLimit { wait }) = guard.check() else {
            panic!("fourth mistake must pause longer");
        };
        assert!(wait > Duration::from_secs(115));
        guard.record_success();
        assert!(guard.check().is_ok());
        assert_eq!(guard.consecutive(), 0);
    }

    #[test]
    fn every_risk_has_its_own_message_and_recovery_advice() {
        let cases = [
            UnlockError::WrongPassword { chip_counted: true, consecutive: 1 },
            UnlockError::OwnLimit { wait: FIRST_PAUSE },
            UnlockError::ChipNearLimit { failed: 24, max: 32, forgive_seconds: 7200 },
            UnlockError::Lockout { forgive_seconds: Some(7200) },
            UnlockError::BootStateChanged,
            UnlockError::UpdateWindowExpired,
            UnlockError::ForeignOrDamaged,
            UnlockError::TpmUnavailable("test".into()),
        ];
        let messages: std::collections::HashSet<String> = cases.iter().map(|c| c.message()).collect();
        assert_eq!(messages.len(), cases.len());
        assert!(!cases[0].suggests_recovery());
        assert!(cases[1..].iter().all(|c| c.suggests_recovery()));
        assert!(UnlockError::WrongPassword { chip_counted: true, consecutive: OWN_LIMIT }.suggests_recovery());
    }

    #[test]
    fn typo_messages_name_the_code_and_the_group() {
        assert_eq!(
            code_read_message(2, &CodeReadError::Typo(vec![7])),
            "Al doilea cod: greșeală între caracterele 31–35."
        );
        assert!(is_v1_code(" umbra-K2-N3-01-AB-CD"));
        assert!(!is_v1_code("0A1B2 C3D4E"));
    }

    /// The application path on the real chip. Uses only correct passwords, so the chip's
    /// guessing counter is not touched.
    #[test]
    fn tpm_vault_opens_prepares_for_update_and_keeps_the_window_within_one_boot() {
        if !umbra_win::is_tpm2_available() {
            eprintln!("omis: TPM 2.0 indisponibil");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "umbra_v2_app_tpm_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let kit = create_vault_v2(CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola tpm",
            keyfile: None,
            decoy_password: None,
            use_tpm: true,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        assert_eq!(PrintableKit::from_kit(kit).unwrap().codes.len(), 3);
        assert_eq!(vault_kind(&path, None).unwrap(), VaultKind::V2Tpm);

        let mut guard = AttemptGuard::default();
        let mut vault = unlock(&path, b"parola tpm", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert!(hardware_notice(&vault).is_none());
        assert!(update_window_status(&vault).is_none());
        prepare_for_update(&mut vault, b"parola tpm", None).unwrap();
        assert!(update_window_status(&vault).unwrap().contains("activă"));
        drop(vault);

        // Same boot: the window stays open and the vault opens normally.
        let vault = unlock(&path, b"parola tpm", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert!(hardware_notice(&vault).is_none());
        assert!(update_window_status(&vault).is_some());
        assert!(chip_counter().is_some());
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A vault from Umbra 1.0.1 on the real chip: moved at the first opening, told once, and the
    /// copy made before goes when the new file has opened again.
    #[test]
    fn an_old_tpm_vault_moves_to_the_safer_format_and_says_so() {
        if !umbra_win::is_tpm2_available() {
            eprintln!("omis: TPM 2.0 indisponibil");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "umbra_v2_app_renew_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        let path = dir.join("vault.dat");
        let open = || unlock(&path, b"parola tpm", None, KdfProfile::TestOnly, &mut AttemptGuard::default()).unwrap();
        umbra_crypto::write_old_positions(true);
        create_vault_v2(CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola tpm",
            keyfile: None,
            decoy_password: Some(b"momeala"),
            use_tpm: true,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        umbra_crypto::write_old_positions(false);

        let (text, bad) = hardware_notice(&open()).unwrap();
        assert!(!bad && text.contains("format mai sigur"), "{text}");
        let copies = old_format_copies(&path);
        assert_eq!(copies.len(), 1);
        // The decoy does not tell of the other vault.
        let decoy = open_container(&path, &UnlockCredentials {
            password: b"momeala",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        assert!(hardware_notice(&decoy).is_none());
        drop_old_format_copies(&decoy);
        assert!(copies[0].exists());
        drop(decoy);

        assert!(hardware_notice(&open()).is_none());
        assert!(!copies[0].exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_vault_left_beside_its_place_by_a_cut_off_save_opens_and_goes_back() {
        let dir = std::env::temp_dir().join(format!("umbra_v2_left_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let params = || CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola buna",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        };
        let codes = PrintableKit::from_kit(create_vault_v2(params()).unwrap()).unwrap();
        let left = dir.join(format!(".vault.dat.{}.tmp", "ab".repeat(16)));
        let mut guard = AttemptGuard::default();
        let mut try_with = |password: &[u8]| unlock(&path, password, None, KdfProfile::TestOnly, &mut guard);

        fs::rename(&path, &left).unwrap();
        assert!(create_vault_v2(params()).is_err(), "no new vault over the one left");
        assert!(matches!(try_with(b"alta"), Err(UnlockError::WrongPassword { .. })));
        assert!(left.exists() && !path.exists());
        assert!(crate::key_file::fits(&path, None));
        assert!(try_with(b"parola buna").unwrap().was_put_back());
        assert!(!left.exists());

        // Whole in size, but not in content.
        fs::rename(&path, &left).unwrap();
        fs::write(&path, vec![0u8; 512 * 4096]).unwrap();
        assert!(try_with(b"parola buna").unwrap().was_put_back());

        // The codes do the same.
        fs::rename(&path, &left).unwrap();
        let shown: Vec<String> = codes.codes.iter().map(|(_, g)| g.iter().map(|g| g.as_str()).collect::<Vec<_>>().join("-")).collect();
        assert!(open_by_recovery(&path, &[&shown[0], &shown[1]]).unwrap().was_put_back());
        assert!(path.exists() && !left.exists());

        // Also when the vault is whole in size, but not in content.
        fs::rename(&path, &left).unwrap();
        fs::write(&path, vec![0u8; 512 * 4096]).unwrap();
        // A wrong password is said to be wrong, and counted.
        assert!(matches!(try_with(b"alta"), Err(UnlockError::WrongPassword { consecutive: 1, .. })));
        assert!(matches!(try_with(b"alta"), Err(UnlockError::WrongPassword { consecutive: 2, .. })));
        let foreign = RecoveryCode::parse(&shown[0]).map(|_| shown[0].clone()).unwrap();
        assert!(open_by_recovery(&path, &[&foreign, &foreign]).is_err());
        assert!(left.exists(), "nothing is moved for codes that do not open it");
        assert!(open_by_recovery(&path, &[&shown[0], &shown[1]]).unwrap().was_put_back());
        assert!(path.exists() && !left.exists());

        // A good vault is opened as it is, and what was left goes.
        fs::write(&left, vec![1u8; 512 * 4096]).unwrap();
        assert!(!try_with(b"parola buna").unwrap().was_put_back());
        assert!(!left.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// An old file beside a good vault never takes its place, whatever opens it.
    #[test]
    fn codes_of_an_old_set_do_not_bring_an_old_vault_back() {
        let dir = std::env::temp_dir().join(format!("umbra_v2_old_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let kit = create_vault_v2(CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola buna",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        let old: Vec<String> = PrintableKit::from_kit(kit).unwrap().codes.iter()
            .map(|(_, g)| g.iter().map(|g| g.as_str()).collect::<Vec<_>>().join("-")).collect();
        let before = fs::read(&path).unwrap();
        let mut guard = AttemptGuard::default();
        let mut vault = unlock(&path, b"parola buna", None, KdfProfile::TestOnly, &mut guard).unwrap();
        vault.regenerate_recovery().unwrap();
        drop(vault);
        let good = fs::read(&path).unwrap();
        let left = dir.join(format!(".vault.dat.{}.tmp", "ab".repeat(16)));
        fs::write(&left, &before).unwrap();
        assert!(open_by_recovery(&path, &[&old[0], &old[1]]).err().unwrap().contains("set vechi"));
        assert!(fs::read(&path).unwrap() == good, "the good vault stays as it is");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_open_recover_and_migrate_without_tpm() {
        let dir = std::env::temp_dir().join(format!(
            "umbra_v2_app_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let kit = create_vault_v2(CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"parola buna",
            keyfile: None,
            decoy_password: Some(b"momeala"),
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        let printable = PrintableKit::from_kit(kit).unwrap();
        assert_eq!(vault_kind(&path, None).unwrap(), VaultKind::V2NoHardware);

        let mut guard = AttemptGuard::default();
        let vault = unlock(&path, b"parola buna", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert!(vault.is_v2() && vault.recovery_unconfirmed());
        drop(vault);
        let decoy = unlock(&path, b"momeala", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert_eq!(decoy.slot(), SlotKind::Decoy);
        drop(decoy);
        assert_eq!(
            unlock(&path, b"gresita", None, KdfProfile::TestOnly, &mut guard).err().unwrap(),
            UnlockError::WrongPassword { chip_counted: false, consecutive: 1 }
        );

        let typed: Vec<String> = [&printable.codes[0], &printable.codes[1]]
            .iter()
            .map(|(_, groups)| groups.iter().map(|g| g.as_str()).collect::<Vec<_>>().join(" "))
            .collect();
        let mut wrong = typed[1].clone();
        let flipped = if wrong.as_bytes()[0] == b'0' { "1" } else { "0" };
        wrong.replace_range(0..1, flipped);
        assert_eq!(
            open_by_recovery(&path, &[&typed[0], &wrong]).err().unwrap(),
            "Al doilea cod: greșeală între caracterele 1–5."
        );
        let mut vault = open_by_recovery(&path, &[&typed[0], &typed[1]]).unwrap();
        let _new_kit = finish_recovery(&mut vault, b"parola noua", None, KdfProfile::TestOnly, false).unwrap();
        drop(vault);
        assert!(open_by_recovery(&path, &[&typed[0], &typed[1]]).err().unwrap().contains("set vechi"));
        assert!(unlock(&path, b"parola noua", None, KdfProfile::TestOnly, &mut guard).is_ok());

        let old = dir.join("old.dat");
        crate::vault_session::initialize_vault(crate::vault_session::InitVaultParams {
            path: &old,
            total_blocks: 512,
            password: b"v1",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        assert_eq!(vault_kind(&old, None).unwrap(), VaultKind::V1OrUnknown);
        // Each opening advises the new format, and says so about the chip when the vault is bound to it.
        let vault = unlock(&old, b"v1", None, KdfProfile::TestOnly, &mut guard).unwrap();
        let plain = old_format_notice(&vault).unwrap();
        fs::write(crate::vault_session::hwbind_path_for(&old), "{}").unwrap();
        assert_ne!(old_format_notice(&vault).unwrap(), plain);
        fs::remove_file(crate::vault_session::hwbind_path_for(&old)).unwrap();
        drop(vault);
        assert!(migrate_vault(&old, b"nu", None, KdfProfile::TestOnly, false).is_err());
        assert!(!v1_backup_path(&old).exists(), "a failed migration leaves no copy");
        let (_kit, backup) = migrate_vault(&old, b"v1", None, KdfProfile::TestOnly, false).unwrap();
        assert!(backup.exists());
        assert_eq!(vault_kind(&old, None).unwrap(), VaultKind::V2NoHardware);
        let vault = unlock(&old, b"v1", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert_eq!(old_format_notice(&vault), None);
        assert_eq!(v1_leftovers(&old), vec![backup.clone()]);
        assert_eq!(delete_v1_leftovers(&vault).unwrap(), 1);
        assert!(!backup.exists());
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    /// A chip in memory that counts what it is asked, and may be blocked.
    #[derive(Default)]
    struct CountingChip {
        asked: std::cell::Cell<u32>,
        wrong: std::cell::Cell<u32>,
    }

    impl HardwareSealer for &CountingChip {
        fn kind_id(&self) -> u8 {
            HW_KIND_TPM2
        }
        fn seal(&self, auth: &[u8; 32], secret: &[u8; 32], _: SealPolicy) -> Result<Vec<u8>, HwError> {
            Ok([auth.as_slice(), secret].concat())
        }
        fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError> {
            self.asked.set(self.asked.get() + 1);
            if sealed[..32] != auth[..] {
                self.wrong.set(self.wrong.get() + 1);
                return Err(HwError::AuthFailed);
            }
            Ok(Zeroizing::new(sealed[32..64].try_into().unwrap()))
        }
        fn boot_counter(&self) -> Result<u32, HwError> {
            Ok(1)
        }
    }

    impl ChipInfo for &CountingChip {
        fn forgives_in(&self) -> Option<u32> {
            None
        }
    }

    /// UV-10: the alternative password never reaches the chip, and opens also when it is blocked.
    #[test]
    fn the_alternative_password_does_not_use_up_the_chip() {
        let dir = std::env::temp_dir().join(format!("umbra_v2_decoy_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let chip = CountingChip::default();
        create_container_v2(CreateV2Options {
            path: &path,
            total_blocks: 512,
            auth: AuthCredentials { password: b"principala", keyfile_hash: None },
            profile: KdfProfile::TestOnly,
            hardware: Some(&&chip),
            decoy_creds: Some(UnlockCredentials { password: b"momeala", keyfile_hash: None, tpm_secret: None, profile: KdfProfile::TestOnly }),
        })
        .unwrap();
        // Making the vault checks it once.
        chip.asked.set(0);
        let open = |password: &[u8], state: Result<(), UnlockError>| {
            let auth = AuthCredentials { password, keyfile_hash: None };
            open_with_chip(&path, &auth, KdfProfile::TestOnly, || state.map(|()| &chip))
        };
        let blocked = || Err(UnlockError::Lockout { forgive_seconds: None });
        for _ in 0..10 {
            assert_eq!(open(b"momeala", Ok(())).unwrap().slot(), SlotKind::Decoy);
        }
        assert_eq!(open(b"momeala", blocked()).unwrap().slot(), SlotKind::Decoy);
        assert_eq!(chip.asked.get(), 0, "the chip was asked about the alternative password");
        assert_eq!(open(b"principala", Ok(())).unwrap().slot(), SlotKind::Hidden);
        assert_eq!((chip.asked.get(), chip.wrong.get()), (1, 0));
        assert!(matches!(open(b"gresita", Ok(())), Err(UnlockError::WrongPassword { chip_counted: true, .. })));
        assert_eq!((chip.asked.get(), chip.wrong.get()), (2, 1));
        assert_eq!(open(b"principala", blocked()).err(), Some(UnlockError::Lockout { forgive_seconds: None }));
        fs::remove_dir_all(dir).unwrap();
    }

    /// The alternative password made at another cost than the main one still opens when the chip
    /// refuses (here: the vault comes from another chip).
    #[test]
    fn the_alternative_password_opens_at_another_cost_too() {
        let dir = std::env::temp_dir().join(format!("umbra_v2_cost_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let chip = CountingChip::default();
        create_container_v2(CreateV2Options {
            path: &path,
            total_blocks: 512,
            auth: AuthCredentials { password: b"principala", keyfile_hash: None },
            profile: KdfProfile::Standard,
            hardware: Some(&&chip),
            decoy_creds: Some(UnlockCredentials { password: b"momeala", keyfile_hash: None, tpm_secret: None, profile: KdfProfile::Paranoid }),
        })
        .unwrap();
        let mut guard = AttemptGuard::default();
        let decoy = unlock(&path, b"momeala", None, KdfProfile::Standard, &mut guard).unwrap();
        assert_eq!(decoy.slot(), SlotKind::Decoy);
        drop(decoy);
        assert!(unlock(&path, b"principala", None, KdfProfile::Standard, &mut guard).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    /// UV-03: what the decoy shows is what a vault without the chip shows, and what it offers
    /// either works or fails without telling which vault it is.
    #[test]
    fn the_decoy_looks_like_a_vault_without_the_chip() {
        let dir = std::env::temp_dir().join(format!("umbra_v2_looks_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.dat");
        let params = |decoy: bool| CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"principala",
            keyfile: None,
            decoy_password: decoy.then_some(b"momeala".as_slice()),
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        };
        create_vault_v2(params(true)).unwrap();
        let mut guard = AttemptGuard::default();
        let mut open = |password: &[u8]| unlock(&path, password, None, KdfProfile::TestOnly, &mut guard).unwrap();
        let shown = |vault: &UnlockedVault| {
            (
                shown_kind(vault, None),
                can_change_password(vault),
                crate::vault_backup::supported(vault),
                hardware_notice(vault),
                old_format_notice(vault),
                update_window_status(vault),
            )
        };
        let entry = |id: &str| umbra_crypto::VaultEntrySecret {
            id: id.into(),
            title: id.into(),
            username: String::new(),
            password: umbra_crypto::SecretString::new(id),
            url: String::new(),
            category: "General".into(),
            notes: Default::default(),
            totp: None,
            custom_fields: Vec::new(),
            created_at: 1,
            updated_at: 1,
            password_history: Vec::new(),
            kind: Default::default(),
        };
        let mut main = open(b"principala");
        main.upsert_entry(entry("vechi")).unwrap();
        let of_main = shown(&main);
        drop(main);
        let mut decoy = open(b"momeala");
        assert_eq!(shown(&decoy), of_main);

        // Its copies work, and going back to one leaves the main vault as it is.
        decoy.upsert_entry(entry("unu")).unwrap();
        let made = crate::vault_backup::make(&decoy, crate::vault_backup::CopyKind::Manual, 10).unwrap();
        assert!(made.unreadable.is_none(), "{:?}", made.unreadable);
        decoy.upsert_entry(entry("doi")).unwrap();
        drop(decoy);
        let mut main = open(b"principala");
        main.upsert_entry(entry("nou")).unwrap();
        drop(main);
        let mut decoy = open(b"momeala");
        assert_eq!(crate::vault_backup::restore(&mut decoy, &made.path).unwrap().0, 1);
        drop(decoy);
        assert_eq!(open(b"momeala").entries().len(), 1);
        let main = open(b"principala");
        assert_eq!(main.read_entry("nou").unwrap().id, "nou");
        drop(main);

        // Refused in words that do not name the decoy; a wrong password is told as always.
        let mut decoy = open(b"momeala");
        let mut guard = AttemptGuard::default();
        let mut change = |now: &[u8]| change_password(&mut decoy, now, b"alta", None, KdfProfile::TestOnly, &mut guard).unwrap_err();
        assert!(change(b"nu e").contains("nu sunt corecte"));
        assert_eq!(change(b"momeala"), "Schimbarea nu a reușit. Nimic nu s-a schimbat.");
        assert!(!new_code_set(&mut decoy).err().unwrap().contains("not"));
        drop(decoy);
        fs::remove_dir_all(dir).unwrap();
    }
}
