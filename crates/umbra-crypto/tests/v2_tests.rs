//! Faza 1 acceptance tests: format v2 (VMK with slots A and R) and migration v1 -> v2.
//! The TPM is replaced by `FakeTpm`, which behaves like the real one where it matters:
//! wrong authorization is counted, a changed boot state is refused before the authorization is
//! checked, and an object sealed on one device cannot be loaded on another.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use umbra_crypto::{
    create_container, create_container_v2, hardware_kind_v2, migrate_v1_to_v2, open_container, open_container_v2,
    old_format_copies, open_container_v2_at, open_with_recovery, random_array, split_secret, AuthCredentials,
    CreateContainerOptions, CreateV2Options, CryptoError, HardwareEvent, HardwareSealer, HwError,
    KdfProfile, OpenedBy, RecoveryCode, RecoveryKit, SealPolicy, SecretString, SlotKind,
    UnlockCredentials, VaultEntrySecret, VaultIndex, VaultIndexEntry, HW_KIND_NONE, HW_KIND_TPM2,
    write_old_positions, UPDATE_WINDOW_SECONDS,
};
use zeroize::Zeroizing;

const BLOCKS: u32 = 512;

struct FakeTpm {
    device_key: [u8; 32],
    boot_state: Cell<u8>,
    boot_counter: Cell<u32>,
    failed_auths: Cell<u32>,
    fail_unseal: Cell<bool>,
    fail_seal: Cell<bool>,
    unseals: Cell<u32>,
    /// Every secret sealed, with its policy, in order.
    sealed_log: RefCell<Vec<([u8; 32], SealPolicy)>>,
    /// The lock file that must be there at each unseal.
    lock: RefCell<Option<PathBuf>>,
}

impl FakeTpm {
    fn new() -> Self {
        Self {
            device_key: random_array::<32>().unwrap(),
            boot_state: Cell::new(7),
            boot_counter: Cell::new(100),
            failed_auths: Cell::new(0),
            fail_unseal: Cell::new(false),
            fail_seal: Cell::new(false),
            unseals: Cell::new(0),
            sealed_log: RefCell::new(Vec::new()),
            lock: RefCell::new(None),
        }
    }

    /// A restart in which the boot state changes (a BIOS or Secure Boot update).
    fn update_firmware(&self) {
        self.boot_state.set(self.boot_state.get().wrapping_add(1));
        self.restart();
    }

    /// A restart without a boot-state change.
    fn restart(&self) {
        self.boot_counter.set(self.boot_counter.get() + 1);
    }

    fn keyed(&self, context: &str, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.device_key);
        h.update(context.as_bytes());
        for p in parts {
            h.update(p);
        }
        *h.finalize().as_bytes()
    }
}

impl HardwareSealer for FakeTpm {
    fn kind_id(&self) -> u8 {
        HW_KIND_TPM2
    }

    // sealed = nonce(16) ‖ bound_to_boot(1) ‖ boot_state(1) ‖ secret^pad(32) ‖ auth_check(32)
    //          ‖ mac(32)
    fn seal(
        &self,
        auth: &[u8; 32],
        secret: &[u8; 32],
        policy: SealPolicy,
    ) -> Result<Vec<u8>, HwError> {
        if self.fail_seal.get() {
            return Err(HwError::Unavailable("simulated".into()));
        }
        self.sealed_log.borrow_mut().push((*secret, policy));
        let nonce = random_array::<16>().unwrap();
        let bound = u8::from(policy == SealPolicy::BootStateAndAuth);
        let pad = self.keyed("pad", &[&nonce]);
        let mut out = nonce.to_vec();
        out.extend_from_slice(&[bound, self.boot_state.get()]);
        out.extend(secret.iter().zip(pad).map(|(s, p)| s ^ p));
        out.extend_from_slice(&self.keyed("auth", &[&nonce, auth]));
        let mac = self.keyed("mac", &[&out]);
        out.extend_from_slice(&mac);
        Ok(out)
    }

    fn unseal(&self, sealed: &[u8], auth: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, HwError> {
        if self.fail_unseal.get() {
            return Err(HwError::Unavailable("simulated".into()));
        }
        self.unseals.set(self.unseals.get() + 1);
        if let Some(lock) = &*self.lock.borrow() {
            assert!(lock.exists(), "another program could open the vault now");
        }
        if sealed.len() != 16 + 2 + 32 + 32 + 32
            || self.keyed("mac", &[&sealed[..82]]) != sealed[82..]
        {
            return Err(HwError::ForeignOrDamaged);
        }
        let nonce = &sealed[..16];
        if sealed[16] == 1 && sealed[17] != self.boot_state.get() {
            return Err(HwError::BootStateChanged);
        }
        if self.keyed("auth", &[nonce, auth]) != sealed[50..82] {
            self.failed_auths.set(self.failed_auths.get() + 1);
            return Err(HwError::AuthFailed);
        }
        let pad = self.keyed("pad", &[nonce]);
        let mut secret = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            secret[i] = sealed[18 + i] ^ pad[i];
        }
        Ok(secret)
    }

    fn boot_counter(&self) -> Result<u32, HwError> {
        Ok(self.boot_counter.get())
    }
}

fn test_dir(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "umbra_v2_{name}_{}",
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

fn create(path: &Path, password: &[u8], hw: Option<&dyn HardwareSealer>) -> RecoveryKit {
    create_container_v2(CreateV2Options {
        path,
        total_blocks: BLOCKS,
        auth: auth(password),
        profile: KdfProfile::TestOnly,
        hardware: hw,
        decoy_creds: None,
    })
    .unwrap()
}

fn entry(id: &str, password: &str) -> VaultEntrySecret {
    VaultEntrySecret {
        id: id.into(),
        title: format!("Titlu {id}"),
        username: "ana".into(),
        password: SecretString::new(password),
        url: "https://example.test".into(),
        category: "Personal".into(),
        notes: SecretString::new("note"),
        totp: None,
        custom_fields: Vec::new(),
        created_at: 1,
        updated_at: 2,
        password_history: Vec::new(),
        kind: Default::default(),
    }
}

fn pick(kit: &RecoveryKit, a: usize, b: usize) -> Vec<RecoveryCode> {
    vec![kit.codes[a].clone(), kit.codes[b].clone()]
}

fn overwrite_block(path: &Path, block: u32) {
    let mut bytes = fs::read(path).unwrap();
    let off = block as usize * 4096;
    bytes[off..off + 4096].copy_from_slice(&random_array::<4096>().unwrap());
    fs::write(path, bytes).unwrap();
}

fn hw_error(result: Result<umbra_crypto::UnlockedVault, CryptoError>) -> HwError {
    match result {
        Err(CryptoError::Hardware(e)) => e,
        Err(other) => panic!("expected a hardware error, got {other:?}"),
        Ok(_) => panic!("expected a hardware error, the vault opened"),
    }
}

fn err(result: Result<umbra_crypto::UnlockedVault, CryptoError>) -> CryptoError {
    match result {
        Err(e) => e,
        Ok(_) => panic!("expected an error, the vault opened"),
    }
}

#[test]
fn password_slot_opens_with_hardware_and_keeps_entries() {
    let dir = test_dir("password");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola-zilnica", Some(&tpm));
    assert_eq!(kit.codes.len(), 3);

    let mut v = open_container_v2(&path, &auth(b"parola-zilnica"), Some(&tpm)).unwrap();
    assert!(v.is_v2());
    assert_eq!(v.opened_by(), OpenedBy::Password);
    v.upsert_entry(entry("e1", "secret-1")).unwrap();
    drop(v);

    let v = open_container_v2(&path, &auth(b"parola-zilnica"), Some(&tpm)).unwrap();
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wrong_password_is_refused_and_counted_by_the_hardware() {
    let dir = test_dir("wrong_pw");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    create(&path, b"corecta", Some(&tpm));

    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"gresita"), Some(&tpm))),
        HwError::AuthFailed
    );
    assert_eq!(tpm.failed_auths.get(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_is_useless_on_another_device_or_without_hardware() {
    let dir = test_dir("other_device");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    create(&path, b"parola", Some(&tpm));

    let other = FakeTpm::new();
    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"parola"), Some(&other))),
        HwError::ForeignOrDamaged
    );
    assert!(matches!(
        err(open_container_v2(&path, &auth(b"parola"), None)),
        CryptoError::HardwareRequired
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v2_without_hardware_binding() {
    let dir = test_dir("no_hw");
    let path = dir.join("vault.bin");
    create(&path, b"parola", None);
    assert!(matches!(
        err(open_container_v2(&path, &auth(b"alta"), None)),
        CryptoError::DecryptionFailed
    ));
    assert!(open_container_v2(&path, &auth(b"parola"), None).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn keyfile_is_required_and_its_absence_reveals_nothing() {
    let dir = test_dir("keyfile");
    let path = dir.join("vault.bin");
    let keyfile = umbra_crypto::hash_keyfile(b"continut fisier-cheie");
    create_container_v2(CreateV2Options {
        path: &path,
        total_blocks: BLOCKS,
        auth: AuthCredentials {
            password: b"parola",
            keyfile_hash: Some(&keyfile),
        },
        profile: KdfProfile::TestOnly,
        hardware: None,
        decoy_creds: None,
    })
    .unwrap();

    assert!(matches!(
        err(open_container_v2(&path, &auth(b"parola"), None)),
        CryptoError::NotFormatV2
    ));
    let with_keyfile = AuthCredentials {
        password: b"parola",
        keyfile_hash: Some(&keyfile),
    };
    assert!(open_container_v2(&path, &with_keyfile, None).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn any_two_of_three_codes_open_the_recovery_slot() {
    let dir = test_dir("recovery_pairs");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));
    let mut v = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    v.upsert_entry(entry("e1", "secret-1")).unwrap();
    drop(v);

    for (a, b) in [(0, 1), (0, 2), (1, 2), (2, 0)] {
        let v = open_with_recovery(&path, &pick(&kit, a, b)).unwrap();
        assert_eq!(v.opened_by(), OpenedBy::Recovery);
        assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    }
    assert!(open_with_recovery(&path, &kit.codes).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn boot_state_change_is_covered_by_recovery_and_resealing() {
    let dir = test_dir("boot_state");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));

    tpm.boot_state.set(8); // BIOS / Secure Boot update
    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"parola"), Some(&tpm))),
        HwError::BootStateChanged
    );
    assert_eq!(
        tpm.failed_auths.get(),
        0,
        "a boot change must not count as a wrong password"
    );

    let mut v = open_with_recovery(&path, &pick(&kit, 0, 2)).unwrap();
    let new_kit = v
        .complete_recovery(&auth(b"parola"), KdfProfile::TestOnly, Some(&tpm))
        .unwrap();
    assert_eq!(v.opened_by(), OpenedBy::Password);
    drop(v);

    assert!(open_container_v2(&path, &auth(b"parola"), Some(&tpm)).is_ok());
    assert!(open_with_recovery(&path, &pick(&new_kit, 1, 2)).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn forgotten_password_recovery_sets_new_password_and_revokes_old_codes() {
    let dir = test_dir("forgotten");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"uitata", Some(&tpm));

    let mut v = open_with_recovery(&path, &pick(&kit, 0, 1)).unwrap();
    v.upsert_entry(entry("e1", "secret-1")).unwrap();
    let new_kit = v
        .complete_recovery(&auth(b"noua"), KdfProfile::TestOnly, Some(&tpm))
        .unwrap();
    drop(v);

    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"uitata"), Some(&tpm))),
        HwError::AuthFailed
    );
    let v = open_container_v2(&path, &auth(b"noua"), Some(&tpm)).unwrap();
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);

    assert!(matches!(
        err(open_with_recovery(&path, &pick(&kit, 0, 1))),
        CryptoError::RecoveryCodeRejected(1)
    ));
    for new_code in &new_kit.codes {
        assert_ne!(new_code.set_id, kit.codes[0].set_id);
        assert!(kit
            .codes
            .iter()
            .all(|old| old.share.data[..] != new_code.share.data[..]));
    }
    assert!(open_with_recovery(&path, &pick(&new_kit, 0, 2)).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn forged_and_foreign_codes_are_rejected_individually() {
    let dir = test_dir("forged");
    let path = dir.join("vault.bin");
    let kit = create(&path, b"parola", None);
    let other_kit = create(&dir.join("other.bin"), b"parola", None);

    // A structurally perfect share (right index, length, Shamir tag) made by another "generator".
    let forged_share = split_secret(&random_array::<32>().unwrap(), 2, 3)
        .unwrap()
        .remove(1);
    let forged = RecoveryCode {
        set_id: kit.codes[0].set_id,
        share: forged_share,
    };
    assert!(matches!(
        err(open_with_recovery(&path, &[kit.codes[0].clone(), forged])),
        CryptoError::RecoveryCodeRejected(2)
    ));
    assert!(matches!(
        err(open_with_recovery(
            &path,
            &[other_kit.codes[0].clone(), kit.codes[1].clone()]
        )),
        CryptoError::RecoveryCodeRejected(1)
    ));
    assert!(matches!(
        err(open_with_recovery(
            &path,
            &[kit.codes[2].clone(), kit.codes[2].clone()]
        )),
        CryptoError::RecoveryCodesMismatch
    ));
    assert!(matches!(
        err(open_with_recovery(&path, &[kit.codes[2].clone()])),
        CryptoError::RecoveryCodesMismatch
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn corrupt_slot_a_is_repaired_through_recovery() {
    let dir = test_dir("corrupt_a");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));
    let layout = open_container_v2(&path, &auth(b"parola"), Some(&tpm))
        .unwrap()
        .index
        .key_layout
        .unwrap();

    overwrite_block(&path, layout.auth_block);
    assert!(matches!(
        err(open_container_v2(&path, &auth(b"parola"), Some(&tpm))),
        CryptoError::DecryptionFailed
    ));
    let mut v = open_with_recovery(&path, &pick(&kit, 1, 2)).unwrap();
    v.reset_authentication(&auth(b"parola"), KdfProfile::TestOnly, Some(&tpm))
        .unwrap();
    drop(v);
    assert!(open_container_v2(&path, &auth(b"parola"), Some(&tpm)).is_ok());
    assert!(
        open_with_recovery(&path, &pick(&kit, 0, 1)).is_ok(),
        "reset_authentication keeps the code set"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn corrupt_hardware_record_is_repaired_through_recovery() {
    let dir = test_dir("corrupt_hw");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));
    let layout = open_container_v2(&path, &auth(b"parola"), Some(&tpm))
        .unwrap()
        .index
        .key_layout
        .unwrap();

    overwrite_block(&path, layout.hw_block);
    assert!(matches!(
        err(open_container_v2(&path, &auth(b"parola"), Some(&tpm))),
        CryptoError::NotFormatV2
    ));
    let mut v = open_with_recovery(&path, &pick(&kit, 0, 1)).unwrap();
    v.complete_recovery(&auth(b"parola"), KdfProfile::TestOnly, Some(&tpm))
        .unwrap();
    drop(v);
    assert!(open_container_v2(&path, &auth(b"parola"), Some(&tpm)).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn corrupt_slot_r_is_repaired_by_regenerating_codes() {
    let dir = test_dir("corrupt_r");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));
    let layout = open_container_v2(&path, &auth(b"parola"), Some(&tpm))
        .unwrap()
        .index
        .key_layout
        .unwrap();

    overwrite_block(&path, layout.recovery_block);
    assert!(matches!(
        err(open_with_recovery(&path, &pick(&kit, 0, 1))),
        CryptoError::DecryptionFailed
    ));
    let mut v = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    let new_kit = v.regenerate_recovery().unwrap();
    drop(v);
    assert!(open_with_recovery(&path, &pick(&new_kit, 0, 1)).is_ok());
    assert!(matches!(
        err(open_with_recovery(&path, &pick(&kit, 0, 1))),
        CryptoError::RecoveryCodeRejected(1)
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn password_change_keeps_codes_and_rejects_old_password() {
    let dir = test_dir("change_pw");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"veche", Some(&tpm));
    let mut v = open_container_v2(&path, &auth(b"veche"), Some(&tpm)).unwrap();
    let old_layout = v.index.key_layout.unwrap();
    v.reset_authentication(&auth(b"noua"), KdfProfile::TestOnly, Some(&tpm))
        .unwrap();
    let new_layout = v.index.key_layout.unwrap();
    assert_eq!(old_layout.recovery_block, new_layout.recovery_block);
    drop(v);

    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"veche"), Some(&tpm))),
        HwError::AuthFailed
    );
    assert!(open_container_v2(&path, &auth(b"noua"), Some(&tpm)).is_ok());
    assert!(open_with_recovery(&path, &pick(&kit, 0, 2)).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn change_password_asks_for_the_current_one() {
    let dir = test_dir("change_pw_current");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"veche", Some(&tpm));
    let mut v = open_container_v2(&path, &auth(b"veche"), Some(&tpm)).unwrap();

    // A wrong current password changes nothing.
    assert!(v.change_password(&auth(b"gresita"), b"noua", Some(&tpm)).is_err());
    assert!(v.change_password(&auth(b"veche"), b"", Some(&tpm)).is_err());
    drop(v);
    assert!(open_container_v2(&path, &auth(b"veche"), Some(&tpm)).is_ok());

    let mut v = open_container_v2(&path, &auth(b"veche"), Some(&tpm)).unwrap();
    v.change_password(&auth(b"veche"), b"noua", Some(&tpm)).unwrap();
    // The open vault keeps working and saving.
    v.upsert_entry(entry("dupa", "schimbare")).unwrap();
    drop(v);

    assert_eq!(
        hw_error(open_container_v2(&path, &auth(b"veche"), Some(&tpm))),
        HwError::AuthFailed
    );
    let v = open_container_v2(&path, &auth(b"noua"), Some(&tpm)).unwrap();
    assert_eq!(v.entries().len(), 1);
    drop(v);
    assert!(open_with_recovery(&path, &pick(&kit, 1, 2)).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn change_password_without_a_chip() {
    let dir = test_dir("change_pw_nochip");
    let path = dir.join("vault.bin");
    let _kit = create(&path, b"veche", None);
    let mut v = open_container_v2(&path, &auth(b"veche"), None).unwrap();
    assert!(v.change_password(&auth(b"alta"), b"noua", None).is_err());
    v.change_password(&auth(b"veche"), b"noua", None).unwrap();
    drop(v);
    assert!(open_container_v2(&path, &auth(b"veche"), None).is_err());
    assert!(open_container_v2(&path, &auth(b"noua"), None).is_ok());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn key_blocks_survive_a_container_filled_with_entries() {
    let dir = test_dir("fill");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"parola", Some(&tpm));
    let mut v = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    for batch in 0..3 {
        let entries = (0..100)
            .map(|i| entry(&format!("e{batch}_{i}"), &format!("p{batch}_{i}")))
            .collect();
        v.batch_upsert_entries(entries).unwrap();
    }
    let layout = v.index.key_layout.unwrap();
    assert!(v
        .entries()
        .iter()
        .all(|e| !layout.blocks().contains(&e.block_index)));
    drop(v);

    let v = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    assert_eq!(v.entries().len(), 300);
    assert_eq!(v.read_entry("e2_99").unwrap().password.expose(), "p2_99");
    drop(v);
    let v = open_with_recovery(&path, &pick(&kit, 0, 1)).unwrap();
    assert_eq!(v.entries().len(), 300);
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

fn create_v1_with_decoy(path: &Path) {
    create_container(CreateContainerOptions {
        path,
        total_blocks: BLOCKS,
        hidden_creds: UnlockCredentials {
            password: b"parola-v1",
            keyfile_hash: None,
            tpm_secret: Some(&[0x42; 32]),
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: Some(UnlockCredentials {
            password: b"momeala",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        }),
    })
    .unwrap();
    let mut v = open_container(path, &v1_creds()).unwrap();
    v.batch_upsert_entries(vec![entry("a", "pa"), entry("b", "pb")])
        .unwrap();
    v.create_folder("Gol").unwrap();
    drop(v);
    let mut d = open_container(path, &decoy_creds()).unwrap();
    assert_eq!(d.slot(), SlotKind::Decoy);
    d.upsert_entry(entry("d", "pd")).unwrap();
}

fn v1_creds() -> UnlockCredentials<'static> {
    UnlockCredentials {
        password: b"parola-v1",
        keyfile_hash: None,
        tpm_secret: Some(&[0x42; 32]),
        profile: KdfProfile::TestOnly,
    }
}

fn decoy_creds() -> UnlockCredentials<'static> {
    UnlockCredentials {
        password: b"momeala",
        keyfile_hash: None,
        tpm_secret: None,
        profile: KdfProfile::TestOnly,
    }
}

#[test]
fn migration_v1_to_v2_in_place_keeps_entries_folders_and_decoy() {
    let dir = test_dir("migrate");
    let path = dir.join("vault.bin");
    create_v1_with_decoy(&path);
    assert!(matches!(
        err(open_container_v2(&path, &auth(b"parola-v1"), None)),
        CryptoError::NotFormatV2
    ));

    let tpm = FakeTpm::new();
    // The new file is verified, with the chip, before it takes the place of the old one: until
    // then no other Umbra may save in the old one.
    *tpm.lock.borrow_mut() = Some(dir.join(".vault.bin.lock"));
    let kit = migrate_v1_to_v2(
        &path,
        &v1_creds(),
        &path,
        &auth(b"parola-v2"),
        KdfProfile::TestOnly,
        Some(&tpm),
    )
    .unwrap();
    *tpm.lock.borrow_mut() = None;

    let v = open_container_v2(&path, &auth(b"parola-v2"), Some(&tpm)).unwrap();
    assert_eq!(v.entries().len(), 2);
    assert_eq!(v.read_entry("a").unwrap().password.expose(), "pa");
    assert_eq!(v.read_entry("b").unwrap().password.expose(), "pb");
    assert!(v.folder_names().iter().any(|f| f == "Gol"));
    drop(v);
    assert!(open_with_recovery(&path, &pick(&kit, 1, 2)).is_ok());

    let d = open_container(&path, &decoy_creds()).unwrap();
    assert_eq!(d.slot(), SlotKind::Decoy);
    assert_eq!(d.read_entry("d").unwrap().password.expose(), "pd");
    drop(d);
    assert!(
        open_container(&path, &v1_creds()).is_err(),
        "the v1 main slot must be gone after migration"
    );
    let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert_eq!(leftovers.len(), 1, "no temporary files may remain");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn interrupted_migration_leaves_the_v1_vault_untouched() {
    let dir = test_dir("migrate_fail");
    let path = dir.join("vault.bin");
    create_v1_with_decoy(&path);
    let before = fs::read(&path).unwrap();

    // Sealing succeeds, but the final verification (which unseals again) fails:
    // the failure happens after the new file and its entries were written.
    let tpm = FakeTpm::new();
    tpm.fail_unseal.set(true);
    let result = migrate_v1_to_v2(
        &path,
        &v1_creds(),
        &path,
        &auth(b"parola-v2"),
        KdfProfile::TestOnly,
        Some(&tpm),
    );
    assert!(matches!(
        result,
        Err(CryptoError::Hardware(HwError::Unavailable(_)))
    ));

    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "source must be byte-identical"
    );
    let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    assert_eq!(leftovers.len(), 1, "no temporary files may remain");
    let v = open_container(&path, &v1_creds()).unwrap();
    assert_eq!(v.entries().len(), 2);
    drop(v);

    // Migration into a separate file that fails must not create it either.
    let dest = dir.join("nou.bin");
    let result = migrate_v1_to_v2(
        &path,
        &v1_creds(),
        &dest,
        &auth(b"parola-v2"),
        KdfProfile::TestOnly,
        Some(&tpm),
    );
    assert!(result.is_err());
    assert!(!dest.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v1_index_without_key_layout_still_deserializes() {
    #[derive(serde::Serialize)]
    struct OldIndex {
        version: u8,
        epoch: u64,
        audit_key: [u8; 32],
        overflow_blocks: Vec<u32>,
        entries: Vec<VaultIndexEntry>,
        folders: Vec<String>,
    }
    let bytes = rmp_serde::to_vec(&OldIndex {
        version: 1,
        epoch: 5,
        audit_key: [7; 32],
        overflow_blocks: Vec::new(),
        entries: Vec::new(),
        folders: vec!["F".into()],
    })
    .unwrap();
    let index: VaultIndex = rmp_serde::from_slice(&bytes).unwrap();
    assert!(index.key_layout.is_none());
    assert_eq!(index.folders, vec!["F".to_string()]);
}

// ---------------------------------------------------------------------------------------------
// Faza 2: "Pregătire pentru actualizare" (design section 4.1, points 2 and 3)
// ---------------------------------------------------------------------------------------------

/// A fixed "now" for the update-window tests (Unix seconds).
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 3600;

fn open_at(
    path: &Path,
    password: &[u8],
    tpm: &FakeTpm,
    now: u64,
) -> Result<umbra_crypto::UnlockedVault, CryptoError> {
    open_container_v2_at(path, &auth(password), Some(tpm), now)
}

/// Creates a hardware-bound vault with one entry and opens an update window at `NOW`.
fn vault_with_window(name: &str, tpm: &FakeTpm) -> (PathBuf, PathBuf) {
    let dir = test_dir(name);
    let path = dir.join("vault.bin");
    create(&path, b"parola-zilnica", Some(tpm));
    let mut v = open_at(&path, b"parola-zilnica", tpm, NOW).unwrap();
    v.upsert_entry(entry("e1", "secret-1")).unwrap();
    assert_eq!(v.update_window_started(), None);
    v.prepare_for_update_at(&auth(b"parola-zilnica"), tpm, NOW)
        .unwrap();
    assert_eq!(v.update_window_started(), Some(NOW));
    (dir, path)
}

#[test]
fn update_window_survives_boot_state_change_and_seals_again() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_cycle", &tpm);
    let window_secrets: Vec<[u8; 32]> = tpm
        .sealed_log
        .borrow()
        .iter()
        .filter(|(_, policy)| *policy == SealPolicy::AuthOnly)
        .map(|(s, _)| *s)
        .collect();
    assert_eq!(window_secrets.len(), 1, "one temporary object");

    // Still the same boot: the window stays open and nothing is rewritten.
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 60).unwrap();
    assert_eq!(v.update_window_started(), Some(NOW));
    assert_eq!(v.hardware_event(), None);
    drop(v);

    // BIOS / Secure Boot update: PCR7 changes. The temporary object opens the vault, which is
    // sealed again on the new boot state before being returned.
    tpm.update_firmware();
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 3600).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::ResealedAfterUpdate));
    assert_eq!(v.update_window_started(), None);
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);

    // The new hardware secret is not the one the temporary object held.
    let (last_secret, last_policy) = *tpm.sealed_log.borrow().last().unwrap();
    assert_eq!(last_policy, SealPolicy::BootStateAndAuth);
    assert!(!window_secrets.contains(&last_secret), "S must be replaced");

    // Normal opening on the new boot state, no window left.
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 7200).unwrap();
    assert_eq!(v.hardware_event(), None);
    assert_eq!(v.update_window_started(), None);
    drop(v);

    // A second update now needs the recovery codes: the window was single-use.
    tpm.update_firmware();
    assert_eq!(
        hw_error(open_at(&path, b"parola-zilnica", &tpm, NOW + 9000)),
        HwError::BootStateChanged
    );
    assert_eq!(tpm.failed_auths.get(), 0, "no attempt was counted");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn update_window_closes_after_restart_without_boot_state_change() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_restart", &tpm);

    tpm.restart(); // a restart in which PCR7 stayed the same: the window is no longer needed
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 600).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::UpdateWindowClosed));
    assert_eq!(v.update_window_started(), None);
    drop(v);

    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 700).unwrap();
    assert_eq!(v.hardware_event(), None);
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unused_update_window_expires_after_seven_days() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_expiry", &tpm);

    // Day 6: still open.
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 6 * DAY).unwrap();
    assert_eq!(v.update_window_started(), Some(NOW));
    drop(v);

    // Day 7: closed at this successful opening.
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + UPDATE_WINDOW_SECONDS).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::UpdateWindowClosed));
    assert_eq!(v.update_window_started(), None);
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn expired_update_window_is_not_used_after_boot_state_change() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_expired_update", &tpm);

    tpm.update_firmware();
    let result = open_at(&path, b"parola-zilnica", &tpm, NOW + 8 * DAY);
    assert!(matches!(result, Err(CryptoError::UpdateWindowExpired)));
    assert_eq!(tpm.failed_auths.get(), 0);

    // A window dated far in the future (wrong clock or edited file) is not trusted either.
    let result = open_at(&path, b"parola-zilnica", &tpm, NOW - 2 * DAY);
    assert!(matches!(result, Err(CryptoError::UpdateWindowExpired)));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wrong_password_through_the_update_window_is_counted_once() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_wrong_password", &tpm);
    tpm.update_firmware();
    let before = fs::read(&path).unwrap();

    // The PCR7-bound object refuses first (not counted), then the temporary object checks the
    // password and counts the failure.
    assert_eq!(
        hw_error(open_at(&path, b"gresita", &tpm, NOW + 60)),
        HwError::AuthFailed
    );
    assert_eq!(tpm.failed_auths.get(), 1);
    assert_eq!(fs::read(&path).unwrap(), before, "nothing written");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn update_preparation_checks_the_password_on_the_device() {
    let dir = test_dir("prepare_password");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    create(&path, b"parola-zilnica", Some(&tpm));
    let mut v = open_at(&path, b"parola-zilnica", &tpm, NOW).unwrap();
    let before = fs::read(&path).unwrap();

    let result = v.prepare_for_update_at(&auth(b"gresita"), &tpm, NOW);
    assert!(matches!(
        result,
        Err(CryptoError::Hardware(HwError::AuthFailed))
    ));
    assert_eq!(tpm.failed_auths.get(), 1);
    assert_eq!(v.update_window_started(), None);
    assert_eq!(fs::read(&path).unwrap(), before, "nothing written");

    // Preparing twice replaces the window with a new one.
    v.prepare_for_update_at(&auth(b"parola-zilnica"), &tpm, NOW)
        .unwrap();
    v.prepare_for_update_at(&auth(b"parola-zilnica"), &tpm, NOW + 100)
        .unwrap();
    assert_eq!(v.update_window_started(), Some(NOW + 100));
    drop(v);
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 200).unwrap();
    assert_eq!(v.update_window_started(), Some(NOW + 100));
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn update_preparation_is_refused_without_hardware_or_after_recovery() {
    let dir = test_dir("prepare_refused");
    let tpm = FakeTpm::new();

    let plain = dir.join("fara_tpm.bin");
    create(&plain, b"parola", None);
    let mut v = open_container_v2(&plain, &auth(b"parola"), None).unwrap();
    assert!(matches!(
        v.prepare_for_update_at(&auth(b"parola"), &tpm, NOW),
        Err(CryptoError::NotAvailable(_))
    ));
    drop(v);

    let bound = dir.join("cu_tpm.bin");
    let kit = create(&bound, b"parola", Some(&tpm));
    let mut v = open_with_recovery(&bound, &pick(&kit, 0, 1)).unwrap();
    assert!(matches!(
        v.prepare_for_update_at(&auth(b"parola"), &tpm, NOW),
        Err(CryptoError::NotAvailable(_))
    ));
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_sealing_after_update_keeps_the_vault_open_and_retries() {
    let tpm = FakeTpm::new();
    let (dir, path) = vault_with_window("window_seal_fails", &tpm);
    tpm.update_firmware();
    let before = fs::read(&path).unwrap();

    tpm.fail_seal.set(true);
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 60).unwrap();
    assert!(matches!(
        v.hardware_event(),
        Some(HardwareEvent::MaintenanceFailed(_))
    ));
    assert_eq!(v.update_window_started(), Some(NOW), "window still there");
    assert_eq!(v.read_entry("e1").unwrap().password.expose(), "secret-1");
    drop(v);
    assert_eq!(fs::read(&path).unwrap(), before, "file unchanged");

    tpm.fail_seal.set(false);
    let v = open_at(&path, b"parola-zilnica", &tpm, NOW + 120).unwrap();
    assert_eq!(v.hardware_event(), Some(&HardwareEvent::ResealedAfterUpdate));
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Faza 3/4: printed codes, unconfirmed code sets, format probe
// ---------------------------------------------------------------------------------------------

#[test]
fn printed_codes_open_the_vault_after_being_typed_back() {
    let dir = test_dir("printed");
    let path = dir.join("vault.umbra");
    let tpm = FakeTpm::new();
    let kit = create(&path, b"pw", Some(&tpm));

    let typed: Vec<RecoveryCode> = [0usize, 2]
        .iter()
        .map(|&i| {
            let text = kit.codes[i].to_printable().unwrap();
            // Typed in lower case, with dashes instead of spaces.
            RecoveryCode::parse(&text.to_lowercase().replace(' ', "-")).unwrap()
        })
        .collect();
    assert_eq!(typed[0].number(), 1);
    assert_eq!(typed[1].number(), 3);
    let vault = open_with_recovery(&path, &typed).unwrap();
    assert_eq!(vault.opened_by(), OpenedBy::Recovery);
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_new_code_set_stays_unconfirmed_until_the_user_confirms_it() {
    let dir = test_dir("unconfirmed");
    let path = dir.join("vault.umbra");
    let tpm = FakeTpm::new();
    create(&path, b"pw", Some(&tpm));

    let mut vault = open_container_v2(&path, &auth(b"pw"), Some(&tpm)).unwrap();
    assert!(vault.recovery_unconfirmed(), "a new vault starts unconfirmed");
    vault.confirm_recovery_codes().unwrap();
    drop(vault);

    let mut vault = open_container_v2(&path, &auth(b"pw"), Some(&tpm)).unwrap();
    assert!(!vault.recovery_unconfirmed(), "confirmation is stored");
    vault.regenerate_recovery().unwrap();
    assert!(vault.recovery_unconfirmed());
    drop(vault);
    let vault = open_container_v2(&path, &auth(b"pw"), Some(&tpm)).unwrap();
    assert!(vault.recovery_unconfirmed(), "a regenerated set is unconfirmed after reopening");
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn format_probe_tells_v2_binding_without_the_password() {
    let dir = test_dir("probe");
    let tpm = FakeTpm::new();
    let bound = dir.join("bound.umbra");
    let free = dir.join("free.umbra");
    let old = dir.join("old.umbra");
    create(&bound, b"pw", Some(&tpm));
    create(&free, b"pw", None);
    create_container(CreateContainerOptions {
        path: &old,
        total_blocks: BLOCKS,
        hidden_creds: UnlockCredentials {
            password: b"pw",
            keyfile_hash: None,
            tpm_secret: None,
            profile: KdfProfile::TestOnly,
        },
        decoy_creds: None,
    })
    .unwrap();

    assert_eq!(hardware_kind_v2(&bound, None).unwrap(), Some(HW_KIND_TPM2));
    assert_eq!(hardware_kind_v2(&free, None).unwrap(), Some(HW_KIND_NONE));
    assert_eq!(hardware_kind_v2(&old, None).unwrap(), None);
    assert_eq!(hardware_kind_v2(&bound, Some(&[7u8; 32])).unwrap(), None);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn confirm_password_checks_without_touching_the_file() {
    let dir = test_dir("confirm");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    create(&path, b"corecta", Some(&tpm));
    let v = open_container_v2(&path, &auth(b"corecta"), Some(&tpm)).unwrap();
    let before = fs::read(&path).unwrap();

    v.confirm_password(&auth(b"corecta"), Some(&tpm)).unwrap();
    assert!(matches!(
        v.confirm_password(&auth(b"gresita"), Some(&tpm)),
        Err(CryptoError::Hardware(HwError::AuthFailed))
    ));
    assert_eq!(tpm.failed_auths.get(), 1);
    assert_eq!(fs::read(&path).unwrap(), before);

    // Another vault's password, even a right one for that vault, is not this vault's.
    let other = dir.join("other.bin");
    create(&other, b"corecta", Some(&tpm));
    let w = open_container_v2(&other, &auth(b"corecta"), Some(&tpm)).unwrap();
    assert!(!v.same_key_as(&w).unwrap());
    let v_again = open_container_v2(&path, &auth(b"corecta"), Some(&tpm)).unwrap();
    assert!(v.same_key_as(&v_again).unwrap());
    drop((v, w, v_again));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn same_key_tells_the_decoy_from_the_hidden_vault() {
    let dir = test_dir("same_key");
    let path = dir.join("vault.bin");
    create_v1_with_decoy(&path);
    let hidden = open_container(&path, &v1_creds()).unwrap();
    let decoy = open_container(&path, &decoy_creds()).unwrap();
    let decoy_again = open_container(&path, &decoy_creds()).unwrap();
    assert!(!decoy.same_key_as(&hidden).unwrap());
    assert!(decoy.same_key_as(&decoy_again).unwrap());
    // The decoy refuses the v2 check: the application opens it a second time instead.
    assert!(decoy.confirm_password(&auth(b"momeala"), None).is_err());
    drop((hidden, decoy, decoy_again));
    fs::remove_dir_all(dir).unwrap();
}

/// Another program can put a file at the chosen place after the window looked there.
#[test]
fn a_new_vault_never_replaces_a_file() {
    let dir = test_dir("no_replace");
    let there = dir.join("seif.umbra");
    fs::write(&there, "seiful altcuiva").unwrap();
    let is_taken = |r: Result<(), CryptoError>| matches!(r, Err(CryptoError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists);
    let kept = || fs::read(&there).unwrap() == b"seiful altcuiva";

    let v2 = create_container_v2(CreateV2Options {
        path: &there,
        total_blocks: BLOCKS,
        auth: auth(b"p"),
        profile: KdfProfile::TestOnly,
        hardware: None,
        decoy_creds: None,
    });
    let v2 = (is_taken(v2.map(|_| ())), kept());

    fs::write(&there, "seiful altcuiva").unwrap();
    let v1 = create_container(CreateContainerOptions {
        path: &there,
        total_blocks: BLOCKS,
        hidden_creds: v1_creds(),
        decoy_creds: None,
    });
    let v1 = (is_taken(v1), kept());

    // Migration into another file.
    fs::write(&there, "seiful altcuiva").unwrap();
    let old = dir.join("vechi.bin");
    create_v1_with_decoy(&old);
    let moved = migrate_v1_to_v2(&old, &v1_creds(), &there, &auth(b"p"), KdfProfile::TestOnly, None);
    let moved = (is_taken(moved.map(|_| ())), kept());

    assert_eq!([v2, v1, moved], [(true, true); 3], "(refused, file kept) for: new v2, new v1, migration");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "no temporary files may remain");
    fs::remove_dir_all(dir).unwrap();
}

/// SEC-05: no way to give a vault an empty password.
#[test]
fn an_empty_password_is_refused_everywhere() {
    let dir = test_dir("empty_password");
    let path = dir.join("v.dat");
    let mut accepted = Vec::new();
    let made = |path: &Path, password: &'static [u8], decoy: Option<UnlockCredentials<'static>>| {
        create_container_v2(CreateV2Options {
            path,
            total_blocks: BLOCKS,
            auth: auth(password),
            profile: KdfProfile::TestOnly,
            hardware: None,
            decoy_creds: decoy,
        })
        .is_ok()
    };
    if made(&dir.join("new.dat"), b"", None) {
        accepted.push("new vault");
    }
    let no_decoy = UnlockCredentials { password: b"", ..decoy_creds() };
    if made(&dir.join("decoy.dat"), b"parola", Some(no_decoy)) {
        accepted.push("decoy");
    }
    let kit = create(&path, b"parola", None);
    let mut v = open_with_recovery(&path, &pick(&kit, 0, 1)).unwrap();
    if v.reset_authentication(&auth(b""), KdfProfile::TestOnly, None).is_ok() {
        accepted.push("reset");
    }
    if v.complete_recovery(&auth(b""), KdfProfile::TestOnly, None).is_ok() {
        accepted.push("recovery");
    }
    drop(v);
    assert!(accepted.is_empty(), "accepted: {accepted:?}");
    assert!(open_container_v2(&path, &auth(b"parola"), None).is_ok(), "a refusal changes nothing");
    fs::remove_dir_all(dir).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Where slot A is (UV-01): several copies of the file must say nothing about the password
// ---------------------------------------------------------------------------------------------

/// Runs `f` as Umbra 1.0.1 would: slot A at a position derived from the password.
fn in_the_old_format<T>(f: impl FnOnce() -> T) -> T {
    write_old_positions(true);
    let out = f();
    write_old_positions(false);
    out
}

/// Position `k` of a key block, worked out from `key` as anyone with the file can.
fn position(context: &str, key: &[u8], k: u32, range: (u32, u32)) -> u32 {
    let mut h = blake3::Hasher::new_derive_key(context);
    h.update(key);
    h.update(&k.to_le_bytes());
    let digest = *h.finalize().as_bytes();
    let v = u64::from_le_bytes(digest[..8].try_into().unwrap());
    range.0 + (v % (range.1 - range.0) as u64) as u32
}

fn changed_blocks(a: &[u8], b: &[u8]) -> HashSet<u32> {
    let blocks = a.chunks(4096).zip(b.chunks(4096));
    (0u32..).zip(blocks).filter(|(_, (a, b))| a != b).map(|(i, _)| i).collect()
}

const GUESSED: &[u8] = b"cuvant-1234";

/// Whether the first `tries` positions of the right password, and of how many wrong ones out of
/// 20 000, are all in blocks that changed between the copies `a` and `b`.
fn sorted_out(a: &[u8], b: &[u8], tries: u32) -> (bool, u32) {
    let total = (a.len() / 4096) as u32;
    let range = (total / 3, total);
    let changed = changed_blocks(a, b);
    let slot_a = |p: &[u8], k| position("umbra-vault-v2-position-auth-slot", p, k, range);
    let fits = |p: &[u8]| (0..tries).all(|k| changed.contains(&slot_a(p, k)));
    // Random keys for the wrong passwords: Argon2 does not change how many fit.
    let wrong = (0..20_000u32).filter(|i| fits(blake3::hash(&i.to_le_bytes()).as_bytes())).count();
    let salt: [u8; 32] = a[32..64].try_into().unwrap();
    let p = umbra_crypto::kdf::derive_auth_key(GUESSED, None, &salt, KdfProfile::TestOnly).unwrap();
    (fits(&p[..]), wrong as u32)
}

/// The attack of the audit report: a copy, some ordinary work, an update preparation, a copy.
/// True when it keeps the right password and drops more than half of the wrong ones.
fn two_copies_sort_out_wrong_passwords() -> bool {
    let dir = test_dir("two_copies");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    create_container_v2(CreateV2Options {
        path: &path,
        total_blocks: 2048,
        auth: auth(GUESSED),
        profile: KdfProfile::TestOnly,
        hardware: Some(&tpm),
        decoy_creds: None,
    })
    .unwrap();
    let mut vault = open_container_v2(&path, &auth(GUESSED), Some(&tpm)).unwrap();
    vault.batch_upsert_entries((0..40).map(|i| entry(&format!("e{i}"), "x")).collect()).unwrap();
    let first = fs::read(&path).unwrap();
    for i in 0..8 {
        vault.upsert_entry(entry(&format!("e{i}"), "y")).unwrap();
    }
    vault.prepare_for_update(&auth(GUESSED), &tpm).unwrap();
    drop(vault);
    let second = fs::read(&path).unwrap();
    fs::remove_dir_all(dir).unwrap();
    let (right, wrong) = sorted_out(&first, &second, 2);
    right && wrong < 10_000
}

#[test]
fn two_copies_do_not_sort_out_wrong_passwords() {
    let count = || (0..5).filter(|_| two_copies_sort_out_wrong_passwords()).count();
    // The right password can fit by chance, as rarely as a wrong one.
    let new = count();
    assert!(new < 3, "{new} of 5");
    // The same attack works on the old format.
    let old = in_the_old_format(count);
    assert!(old >= 3, "{old} of 5");
}

/// However many copies there are, the block that never changes is where the salt says, for any
/// password. (By then most positions of wrong passwords had changed in the old format.)
#[test]
fn slot_a_is_where_the_salt_says() {
    let dir = test_dir("slot_a");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    let range = (BLOCKS / 3, BLOCKS);
    let found = |context: &str| {
        let vault = open_container_v2(&path, &auth(GUESSED), Some(&tpm)).unwrap();
        let slot_a = vault.index.key_layout.unwrap().auth_block;
        let salt: [u8; 32] = fs::read(&path).unwrap()[32..64].try_into().unwrap();
        let p = umbra_crypto::kdf::derive_auth_key(GUESSED, None, &salt, KdfProfile::TestOnly).unwrap();
        let near = |key: &[u8]| (0..4).any(|k| position(context, key, k, range) == slot_a);
        (near(&salt), near(&p[..]))
    };
    // The other key can point there by chance (4 tries among 342 blocks), but not for five vaults.
    let (mut old, mut moved, mut new) = (0, 0, 0);
    for _ in 0..5 {
        in_the_old_format(|| {
            create(&path, GUESSED, Some(&tpm));
            let (by_salt, by_password) = found("umbra-vault-v2-position-auth-slot");
            assert!(by_password);
            old += u32::from(by_salt);
        });
        let (by_salt, by_password) = found("umbra-vault-v3-position-auth-slot");
        assert!(by_salt);
        moved += u32::from(by_password);
        fs::remove_file(&path).unwrap();
        create(&path, GUESSED, Some(&tpm));
        let (by_salt, by_password) = found("umbra-vault-v3-position-auth-slot");
        assert!(by_salt);
        new += u32::from(by_password);
        fs::remove_file(&path).unwrap();
    }
    assert!(old < 5 && moved < 5 && new < 5, "{old} {moved} {new}");
    fs::remove_dir_all(dir).unwrap();
}

/// Every block of the main vault but one (slot R) was written again; block 0 and the decoy's
/// region were not.
fn assert_all_written_again(before: &[u8], after: &[u8]) {
    let total = (before.len() / 4096) as u32;
    let changed = changed_blocks(before, after);
    assert!(changed.iter().all(|&b| b == 0 || b >= total / 3), "the decoy's region changed");
    let hidden = changed.iter().filter(|&&b| b >= total / 3).count() as u32;
    assert_eq!(hidden, total - total / 3 - 1);
}

fn create_with(path: &Path, creds: AuthCredentials<'_>, tpm: &FakeTpm, decoy: bool) -> RecoveryKit {
    create_container_v2(CreateV2Options {
        path,
        total_blocks: BLOCKS,
        auth: creds,
        profile: KdfProfile::TestOnly,
        hardware: Some(tpm),
        decoy_creds: decoy.then(decoy_creds),
    })
    .unwrap()
}

#[test]
fn an_old_vault_moves_to_the_new_positions_when_it_opens() {
    for (decoy, keyfile) in [(false, None), (true, None), (true, Some([7u8; 32])), (false, Some([9u8; 32]))] {
        let dir = test_dir("renew");
        let path = dir.join("vault.bin");
        let tpm = FakeTpm::new();
        let creds = |password| AuthCredentials { password, keyfile_hash: keyfile.as_ref() };
        let kit = in_the_old_format(|| {
            let kit = create_with(&path, creds(b"parola"), &tpm, decoy);
            let mut vault = open_container_v2(&path, &creds(b"parola"), Some(&tpm)).unwrap();
            assert!(vault.has_old_positions());
            // Enough for an index of several blocks.
            vault.batch_upsert_entries((0..90).map(|i| entry(&format!("e{i}"), &format!("p{i}"))).collect()).unwrap();
            kit
        });
        let before = fs::read(&path).unwrap();

        // A wrong password moves nothing.
        assert!(open_container_v2(&path, &creds(b"gresita"), Some(&tpm)).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(old_format_copies(&path).is_empty());

        let vault = open_container_v2(&path, &creds(b"parola"), Some(&tpm)).unwrap();
        assert_eq!(vault.format_renewed(), Some(&Ok(())));
        assert!(!vault.has_old_positions() && vault.hardware_event().is_none());
        for i in 0..90 {
            assert_eq!(vault.read_entry(&format!("e{i}")).unwrap().password.expose(), format!("p{i}"));
        }
        drop(vault);
        let after = fs::read(&path).unwrap();
        assert_all_written_again(&before, &after);
        assert_eq!(before[..4096], after[..4096], "salts and recovery commitments stay");
        // The copy made first is the old file, whole.
        let copies = old_format_copies(&path);
        assert_eq!(copies.len(), 1);
        assert_eq!(fs::read(&copies[0]).unwrap(), before);

        // The next opening changes nothing.
        let vault = open_container_v2(&path, &creds(b"parola"), Some(&tpm)).unwrap();
        assert!(vault.format_renewed().is_none() && vault.entries().len() == 90);
        drop(vault);
        assert_eq!(fs::read(&path).unwrap(), after);
        assert!(open_with_recovery(&path, &pick(&kit, 0, 2)).is_ok(), "the recovery codes stay valid");
        if decoy {
            assert_eq!(open_container(&path, &decoy_creds()).unwrap().slot(), SlotKind::Decoy);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_move_that_fails_leaves_the_old_vault_open_and_unchanged() {
    let dir = test_dir("renew_fails");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    in_the_old_format(|| create(&path, b"parola", Some(&tpm)));
    let before = fs::read(&path).unwrap();
    tpm.fail_seal.set(true);
    let vault = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    assert!(matches!(vault.format_renewed(), Some(Err(_))) && vault.has_old_positions());
    drop(vault);
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(old_format_copies(&path).is_empty());

    // Cut off after the copy: the file is the old one, and the copy stays beside it.
    tpm.fail_seal.set(false);
    fs::copy(&path, dir.join("vault.bin.format-vechi")).unwrap();
    let vault = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    assert_eq!(vault.format_renewed(), Some(&Ok(())));
    assert_eq!(old_format_copies(&path).len(), 2);

    // A copy from before, brought back, moves too.
    let mut vault = vault;
    vault.restore_from_copy(&old_format_copies(&path)[0]).unwrap();
    drop(vault);
    let vault = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    assert_eq!(vault.format_renewed(), Some(&Ok(())));
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_open_update_window_outlives_the_move() {
    let tpm = FakeTpm::new();
    let old = || in_the_old_format(|| vault_with_window("renew_window", &tpm));
    let started = |path: &Path| open_at(path, b"parola-zilnica", &tpm, NOW + 100).unwrap();

    let (dir, path) = old();
    let vault = started(&path);
    assert_eq!(vault.format_renewed(), Some(&Ok(())));
    assert_eq!(vault.update_window_started(), Some(NOW), "the window stays open");
    drop(vault);
    tpm.update_firmware();
    let vault = open_at(&path, b"parola-zilnica", &tpm, NOW + 200).unwrap();
    assert_eq!(vault.hardware_event(), Some(&HardwareEvent::ResealedAfterUpdate));
    drop(vault);
    fs::remove_dir_all(dir).unwrap();

    // Both at once: the boot state changed while the vault was still in the old format.
    let (dir, path) = old();
    tpm.update_firmware();
    let vault = started(&path);
    assert_eq!(vault.hardware_event(), Some(&HardwareEvent::ResealedAfterUpdate));
    assert_eq!(vault.format_renewed(), Some(&Ok(())));
    assert!(vault.update_window_started().is_none());
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn changing_the_keys_of_an_old_vault_writes_all_of_it_again() {
    // Without a chip opening changes nothing; the password change does.
    let dir = test_dir("renew_no_chip");
    let path = dir.join("vault.bin");
    in_the_old_format(|| create(&path, b"parola", None));
    let before = fs::read(&path).unwrap();
    let mut vault = open_container_v2(&path, &auth(b"parola"), None).unwrap();
    assert!(vault.format_renewed().is_none() && vault.has_old_positions());
    assert_eq!(fs::read(&path).unwrap(), before);
    vault.upsert_entry(entry("e1", "a")).unwrap();
    vault.change_password(&auth(b"parola"), b"alta", None).unwrap();
    assert!(!vault.has_old_positions());
    assert_all_written_again(&before, &fs::read(&path).unwrap());
    drop(vault);
    let vault = open_container_v2(&path, &auth(b"alta"), None).unwrap();
    assert!(!vault.has_old_positions() && vault.read_entry("e1").is_ok());
    drop(vault);
    fs::remove_dir_all(dir).unwrap();

    // Opened with the recovery codes, on another computer.
    let dir = test_dir("renew_recovery");
    let path = dir.join("vault.bin");
    let kit = in_the_old_format(|| create(&path, b"parola", Some(&FakeTpm::new())));
    let before = fs::read(&path).unwrap();
    let other = FakeTpm::new();
    let mut vault = open_with_recovery(&path, &pick(&kit, 0, 1)).unwrap();
    vault.complete_recovery(&auth(b"noua"), KdfProfile::TestOnly, Some(&other)).unwrap();
    drop(vault);
    let changed = changed_blocks(&before, &fs::read(&path).unwrap());
    assert_eq!(changed.iter().filter(|&&b| b >= BLOCKS / 3).count() as u32, BLOCKS - BLOCKS / 3);
    assert!(open_container_v2(&path, &auth(b"noua"), Some(&other)).unwrap().format_renewed().is_none());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_damaged_entry_does_not_stop_the_move() {
    let dir = test_dir("renew_damaged");
    let path = dir.join("vault.bin");
    let tpm = FakeTpm::new();
    in_the_old_format(|| {
        create(&path, b"parola", Some(&tpm));
        let mut vault = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
        vault.batch_upsert_entries(vec![entry("bun", "a"), entry("stricat", "b")]).unwrap();
        let block = vault.entries().iter().find(|e| e.id == "stricat").unwrap().block_index;
        drop(vault);
        overwrite_block(&path, block);
    });
    let vault = open_container_v2(&path, &auth(b"parola"), Some(&tpm)).unwrap();
    assert_eq!(vault.format_renewed(), Some(&Ok(())));
    assert!(vault.read_entry("bun").is_ok() && vault.read_entry("stricat").is_err());
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}
