//! Faza 2 acceptance tests on the real TPM of this machine (Calea 2, through TBS).
//!
//! Nothing persistent is created in the TPM. The only test with a lasting effect, the wrong
//! password, raises the dictionary-attack counter (shared with Windows Hello) by one; it runs
//! only with `UMBRA_TPM_TEST_WRONG_PASSWORD=1`.
//!
//! On a machine without a usable TPM 2.0 every test prints why and passes without checking.

use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;
use umbra_crypto::{
    create_container_v2, open_container_v2, open_container_v2_at, random_array, AuthCredentials,
    CreateV2Options, CryptoError, HardwareEvent, HardwareSealer, HwError, KdfProfile, SealPolicy,
    SecretString, VaultEntrySecret, UPDATE_WINDOW_SECONDS,
};
use umbra_win::Tpm2Sealer;

/// The tests take turns on the TPM, so the dictionary-attack counter they read is theirs alone.
fn tpm_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The real TPM, or `None` (test skipped) only when this machine has no TPM 2.0 at all.
/// Any other failure fails the test.
fn sealer(test: &str) -> Option<Tpm2Sealer> {
    match Tpm2Sealer::open() {
        Ok(s) => Some(s),
        Err(e) if e.to_string().contains("Tbsi_Context_Create") => {
            eprintln!("[{test}] nu exista TPM 2.0, test omis: {e}");
            None
        }
        Err(e) => panic!("[{test}] TPM 2.0 inaccesibil: {e}"),
    }
}

fn failed_tries(s: &Tpm2Sealer) -> u32 {
    s.dictionary_attack_info().unwrap().failed_tries
}

/// An authorization value whose last byte is not zero.
fn auth_value() -> [u8; 32] {
    let mut a = random_array::<32>().unwrap();
    a[31] |= 1;
    a
}

fn simulated_pcr7() -> [u8; 32] {
    let mut v = random_array::<32>().unwrap();
    v[0] ^= 0x5A;
    v
}

#[test]
fn host_policy_computation_matches_the_tpm() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("policy") else { return };
    assert!(tpm.check_policy_computation().unwrap());
}

#[test]
fn seal_and_unseal_on_the_current_boot_state() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("roundtrip") else { return };
    let before = failed_tries(&tpm);
    let auth = auth_value();
    let secret = random_array::<32>().unwrap();
    let sealed = tpm.seal(&auth, &secret, SealPolicy::BootStateAndAuth).unwrap();
    assert!(
        sealed.len() < 400,
        "sealed object of {} bytes must fit easily in the hardware record",
        sealed.len()
    );
    assert!(
        !sealed.windows(32).any(|w| w == secret),
        "the secret must not appear in the sealed object"
    );
    assert_eq!(*tpm.unseal(&sealed, &auth).unwrap(), secret);
    assert_eq!(*tpm.unseal(&sealed, &auth).unwrap(), secret, "repeatable");
    assert_eq!(failed_tries(&tpm), before);
}

#[test]
fn authorization_values_ending_in_zero_work() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("trailing_zeros") else { return };
    let before = failed_tries(&tpm);
    let mut one_zero = auth_value();
    one_zero[31] = 0;
    let mut many_zeros = auth_value();
    many_zeros[20..].fill(0);
    let all_zero = [0u8; 32];
    for (label, auth) in [
        ("un zero final", one_zero),
        ("12 zerouri finale", many_zeros),
        ("numai zerouri", all_zero),
    ] {
        for policy in [SealPolicy::BootStateAndAuth, SealPolicy::AuthOnly] {
            let secret = random_array::<32>().unwrap();
            let sealed = tpm.seal(&auth, &secret, policy).unwrap();
            let opened = tpm
                .unseal(&sealed, &auth)
                .unwrap_or_else(|e| panic!("{label}, {policy:?}: {e}"));
            assert_eq!(*opened, secret, "{label}, {policy:?}");
        }
    }
    assert_eq!(failed_tries(&tpm), before, "no attempt may be counted");
}

#[test]
fn changed_boot_state_is_refused_without_counting_an_attempt() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("pcr7_changed") else { return };
    let tpm = tpm.with_simulated_boot_state(simulated_pcr7());
    let before = failed_tries(&tpm);
    let auth = auth_value();
    let sealed = tpm
        .seal(&auth, &random_array::<32>().unwrap(), SealPolicy::BootStateAndAuth)
        .unwrap();
    assert_eq!(
        tpm.unseal(&sealed, &auth).unwrap_err(),
        HwError::BootStateChanged
    );
    // Even with a wrong password the boot state is checked first: nothing is counted.
    let mut wrong = auth;
    wrong[0] ^= 0xFF;
    assert_eq!(
        tpm.unseal(&sealed, &wrong).unwrap_err(),
        HwError::BootStateChanged
    );
    assert_eq!(failed_tries(&tpm), before);
}

#[test]
fn password_only_object_ignores_the_boot_state() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("auth_only") else { return };
    let tpm = tpm.with_simulated_boot_state(simulated_pcr7());
    let auth = auth_value();
    let secret = random_array::<32>().unwrap();
    let sealed = tpm.seal(&auth, &secret, SealPolicy::AuthOnly).unwrap();
    assert_eq!(*tpm.unseal(&sealed, &auth).unwrap(), secret);
}

#[test]
fn damaged_or_foreign_objects_are_rejected() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("damaged") else { return };
    let before = failed_tries(&tpm);
    let auth = auth_value();
    let sealed = tpm
        .seal(&auth, &random_array::<32>().unwrap(), SealPolicy::BootStateAndAuth)
        .unwrap();

    // A byte changed inside the encrypted private part (an object from another TPM looks the
    // same to this one: its integrity check fails).
    let mut private_damaged = sealed.clone();
    private_damaged[2 + 2 + 40] ^= 0x01;
    assert_eq!(
        tpm.unseal(&private_damaged, &auth).unwrap_err(),
        HwError::ForeignOrDamaged
    );

    // A changed policy in the public part no longer matches the private part.
    let mut public_damaged = sealed.clone();
    let last = public_damaged.len() - 10;
    public_damaged[last] ^= 0x01;
    assert_eq!(
        tpm.unseal(&public_damaged, &auth).unwrap_err(),
        HwError::ForeignOrDamaged
    );

    assert_eq!(
        tpm.unseal(&[1, 2, 3], &auth).unwrap_err(),
        HwError::ForeignOrDamaged
    );
    assert_eq!(failed_tries(&tpm), before);
}

#[test]
fn restart_counter_is_stable_within_one_boot() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("boot_counter") else { return };
    let a = tpm.boot_counter().unwrap();
    let b = tpm.boot_counter().unwrap();
    assert_eq!(a, b);
}

#[test]
fn tpm_report_for_the_documentation() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("report") else { return };
    let da = tpm.dictionary_attack_info().unwrap();
    let h = tpm.hierarchy_auth_info().unwrap();
    println!("contor anti-ghicire: {da:?}");
    println!("autorizari ierarhii: {h:?}");
    println!("reporniri (resetCount): {}", tpm.boot_counter().unwrap());
    assert!(da.max_tries > 0);
}

#[test]
fn wrong_password_is_refused_and_counted_by_the_chip() {
    if std::env::var("UMBRA_TPM_TEST_WRONG_PASSWORD").as_deref() != Ok("1") {
        eprintln!(
            "[wrong_password] omis: ruleaza numai cu UMBRA_TPM_TEST_WRONG_PASSWORD=1 \
             (creste contorul comun cu Windows Hello)"
        );
        return;
    }
    let _lock = tpm_lock();
    let Some(tpm) = sealer("wrong_password") else { return };
    let da = tpm.dictionary_attack_info().unwrap();
    assert!(
        da.max_tries == 0 || da.failed_tries + 3 < da.max_tries,
        "contorul e prea aproape de prag: {da:?}"
    );
    let auth = auth_value();
    let sealed = tpm
        .seal(&auth, &random_array::<32>().unwrap(), SealPolicy::BootStateAndAuth)
        .unwrap();
    let mut wrong = auth;
    wrong[0] ^= 0xFF;
    assert_eq!(tpm.unseal(&sealed, &wrong).unwrap_err(), HwError::AuthFailed);
    assert_eq!(failed_tries(&tpm), da.failed_tries + 1);
    // The right password still works afterwards.
    assert!(tpm.unseal(&sealed, &auth).is_ok());
}

// ---------------------------------------------------------------------------------------------
// The v2 container on the real TPM
// ---------------------------------------------------------------------------------------------

fn test_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "umbra_tpm2_{name}_{}",
        hex::encode(random_array::<4>().unwrap())
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn auth(password: &[u8]) -> AuthCredentials<'_> {
    AuthCredentials {
        password,
        keyfile_hash: None,
    }
}

fn entry() -> VaultEntrySecret {
    VaultEntrySecret {
        id: "e1".into(),
        title: "Banca".into(),
        username: "ana".into(),
        password: SecretString::new("secret-1"),
        url: String::new(),
        category: String::new(),
        notes: SecretString::new(""),
        totp: None,
        custom_fields: Vec::new(),
        created_at: 1,
        updated_at: 1,
        password_history: Vec::new(),
        kind: Default::default(),
    }
}

const PASSWORD: &[u8] = b"parola-zilnica";

/// Real TPM, but objects bound to the boot state are sealed against a simulated PCR7, as if the
/// boot state were about to change (a BIOS update after "Pregătire pentru actualizare").
///
/// The container re-reads every file it writes before using it. Those objects cannot be
/// unsealed on the current boot state, so for that check only, this wrapper answers with the
/// secret it just sealed. Every later opening in the tests uses a plain `Tpm2Sealer`: the TPM
/// itself refuses the PCR7-bound object and releases the temporary one.
struct BootStateAboutToChange {
    tpm: Tpm2Sealer,
    sealed_here: RefCell<Vec<(Vec<u8>, [u8; 32])>>,
}

impl BootStateAboutToChange {
    fn new() -> Self {
        Self {
            tpm: Tpm2Sealer::open()
                .unwrap()
                .with_simulated_boot_state(simulated_pcr7()),
            sealed_here: RefCell::new(Vec::new()),
        }
    }
}

impl HardwareSealer for BootStateAboutToChange {
    fn kind_id(&self) -> u8 {
        self.tpm.kind_id()
    }

    fn seal(
        &self,
        auth: &[u8; 32],
        secret: &[u8; 32],
        policy: SealPolicy,
    ) -> Result<Vec<u8>, HwError> {
        let sealed = self.tpm.seal(auth, secret, policy)?;
        if policy == SealPolicy::BootStateAndAuth {
            self.sealed_here
                .borrow_mut()
                .push((sealed.clone(), *secret));
        }
        Ok(sealed)
    }

    fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError> {
        if let Some((_, secret)) = self.sealed_here.borrow().iter().find(|(s, _)| s == sealed) {
            return Ok(Zeroizing::new(*secret));
        }
        self.tpm.unseal(sealed, auth)
    }

    fn boot_counter(&self) -> Result<u32, HwError> {
        self.tpm.boot_counter()
    }
}

#[test]
fn container_update_cycle_on_the_real_tpm() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("container_cycle") else { return };
    let before = failed_tries(&tpm);
    let dir = test_dir("cycle");
    let path = dir.join("vault.bin");
    create_container_v2(CreateV2Options {
        path: &path,
        total_blocks: 512,
        auth: auth(PASSWORD),
        profile: KdfProfile::TestOnly,
        hardware: Some(&tpm),
        decoy_creds: None,
    })
    .unwrap();

    let mut v = open_container_v2(&path, &auth(PASSWORD), Some(&tpm)).unwrap();
    v.upsert_entry(entry()).unwrap();

    // "Pregătire pentru actualizare". The PCR7-bound object is sealed against a simulated value,
    // so for the next opening PCR7 looks changed, exactly as after a BIOS update. The password
    // is checked by the real TPM on the current object first.
    let preparing = BootStateAboutToChange::new();
    v.prepare_for_update(&auth(PASSWORD), &preparing).unwrap();
    assert!(v.update_window_started().is_some());
    drop(v);

    // Without the window the vault would need the recovery codes; with it, it opens and is
    // sealed again on the real PCR7 before being returned.
    let v = open_container_v2(&path, &auth(PASSWORD), Some(&tpm)).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::ResealedAfterUpdate));
    assert_eq!(v.update_window_started(), None);
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);

    let v = open_container_v2(&path, &auth(PASSWORD), Some(&tpm)).unwrap();
    assert_eq!(v.hardware_event(), None, "normal opening, temporary object gone");
    assert_eq!(v.update_window_started(), None);
    drop(v);

    assert_eq!(failed_tries(&tpm), before, "no attempt was counted");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn update_window_expires_after_seven_days_on_the_real_tpm() {
    let _lock = tpm_lock();
    let Some(tpm) = sealer("container_expiry") else { return };
    let dir = test_dir("expiry");
    let path = dir.join("vault.bin");
    create_container_v2(CreateV2Options {
        path: &path,
        total_blocks: 512,
        auth: auth(PASSWORD),
        profile: KdfProfile::TestOnly,
        hardware: Some(&tpm),
        decoy_creds: None,
    })
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut v = open_container_v2_at(&path, &auth(PASSWORD), Some(&tpm), now).unwrap();
    v.prepare_for_update_at(&auth(PASSWORD), &tpm, now).unwrap();
    drop(v);

    let v = open_container_v2_at(&path, &auth(PASSWORD), Some(&tpm), now + 3600).unwrap();
    assert_eq!(v.update_window_started(), Some(now), "same boot, still open");
    drop(v);

    let later = now + UPDATE_WINDOW_SECONDS + 60;
    let v = open_container_v2_at(&path, &auth(PASSWORD), Some(&tpm), later).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::UpdateWindowClosed));
    assert_eq!(v.update_window_started(), None);
    drop(v);

    // After closing, a boot-state change can no longer be bridged by the window.
    let changed = BootStateAboutToChange::new();
    let mut v = open_container_v2_at(&path, &auth(PASSWORD), Some(&tpm), later).unwrap();
    v.reset_authentication(&auth(PASSWORD), KdfProfile::TestOnly, Some(&changed))
        .unwrap();
    drop(v);
    let result = open_container_v2_at(&path, &auth(PASSWORD), Some(&tpm), later);
    assert!(matches!(
        result,
        Err(CryptoError::Hardware(HwError::BootStateChanged))
    ));
    fs::remove_dir_all(dir).unwrap();
}
