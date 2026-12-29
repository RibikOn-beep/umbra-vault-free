//! Etapa E acceptance tests: one writer per vault, no blind overwrite of a file changed by
//! another program, cleanup after an interrupted save, and restoring a backup copy.

use std::fs;
use std::path::{Path, PathBuf};
use umbra_crypto::{
    create_container_v2, file_to_read, interrupted_saves, open_container_v2, random_array, vault_present, AuthCredentials, CreateV2Options,
    CryptoError, KdfProfile, SecretString, UnlockedVault, VaultEntrySecret,
};

fn test_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "umbra_e_{name}_{}",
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

fn create(path: &Path) {
    create_container_v2(CreateV2Options {
        path,
        total_blocks: 512,
        auth: auth(b"pw"),
        profile: KdfProfile::TestOnly,
        hardware: None,
        decoy_creds: None,
    })
    .unwrap();
}

fn open(path: &Path) -> Result<UnlockedVault, CryptoError> {
    open_container_v2(path, &auth(b"pw"), None)
}

fn entry(id: &str) -> VaultEntrySecret {
    VaultEntrySecret {
        id: id.into(),
        title: id.into(),
        username: String::new(),
        password: SecretString::new("parola"),
        url: String::new(),
        category: "General".into(),
        notes: SecretString::default(),
        totp: None,
        custom_fields: Vec::new(),
        created_at: 1,
        updated_at: 1,
        password_history: Vec::new(),
        kind: Default::default(),
    }
}

/// What another process holding the vault looks like: its lock file opened without sharing.
#[cfg(windows)]
fn hold_lock_like_another_process(dir: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join(".vault.dat.lock"))
        .unwrap()
}

#[cfg(windows)]
#[test]
fn a_vault_open_elsewhere_is_refused_before_any_attempt() {
    let dir = test_dir("in_use");
    let path = dir.join("vault.dat");
    create(&path);

    let other = hold_lock_like_another_process(&dir);
    assert!(matches!(open(&path), Err(CryptoError::VaultInUse)));
    drop(other);
    let _ = fs::remove_file(dir.join(".vault.dat.lock"));

    // Open here: the lock file exists and nobody else can take it.
    let vault = open(&path).unwrap();
    let lock = dir.join(".vault.dat.lock");
    assert!(lock.exists());
    let err = fs::OpenOptions::new().read(true).open(&lock).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(32), "the lock is not shared");
    // In the same process a second opening shares the lock.
    let second = open(&path).unwrap();
    drop(second);
    drop(vault);
    assert!(!lock.exists(), "closing the vault removes its lock file");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_file_changed_by_another_program_is_not_overwritten() {
    let dir = test_dir("external");
    let path = dir.join("vault.dat");
    create(&path);
    let mut vault = open(&path).unwrap();
    vault.upsert_entry(entry("e1")).unwrap();

    // Another program rewrites the file (a sync tool, a copy put back by hand).
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&path, &bytes).unwrap();

    assert!(matches!(
        vault.upsert_entry(entry("e2")),
        Err(CryptoError::ExternalChange)
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes, "the other program's file stays as it was");
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn every_save_is_read_back_and_leaves_no_temporary_file() {
    let dir = test_dir("saves");
    let path = dir.join("vault.dat");
    create(&path);
    // A save cut off by a power loss left its temporary file.
    let leftover = dir.join(format!(".vault.dat.{}.tmp", hex::encode([7u8; 16])));
    fs::write(&leftover, b"partial").unwrap();
    let unrelated = dir.join("notite.tmp");
    fs::write(&unrelated, b"x").unwrap();

    let mut vault = open(&path).unwrap();
    assert!(!leftover.exists(), "opening removes what an interrupted save left");
    assert!(unrelated.exists(), "other files are not touched");
    for i in 0..5 {
        vault.upsert_entry(entry(&format!("e{i}"))).unwrap();
    }
    vault.delete_entry("e0").unwrap();
    drop(vault);

    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with(".vault.dat.")), "{names:?}");
    assert_eq!(open(&path).unwrap().entries().len(), 4);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_backup_copy_restores_and_a_foreign_copy_is_refused() {
    let dir = test_dir("restore");
    let path = dir.join("vault.dat");
    create(&path);
    let copy = dir.join("copie.dat");

    let mut vault = open(&path).unwrap();
    vault.upsert_entry(entry("pastrat")).unwrap();
    vault.copy_to(&copy).unwrap();
    assert!(vault.copy_to(&copy).is_err(), "a copy never overwrites another");
    vault.upsert_entry(entry("adaugat-dupa")).unwrap();

    // A copy of another vault is refused and the file stays as it is.
    let other_path = dir.join("altul.dat");
    create(&other_path);
    let before = fs::read(&path).unwrap();
    assert!(vault.restore_from_copy(&other_path).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);

    assert_eq!(vault.restore_from_copy(&copy).unwrap(), 1);
    drop(vault);
    let restored = open(&path).unwrap();
    let ids: Vec<&str> = restored.entries().iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, vec!["pastrat"]);
    drop(restored);
    fs::remove_dir_all(dir).unwrap();
}

/// Run as a child process by the test below: opens the vault and holds it until told to stop.
#[test]
fn helper_hold_vault_open() {
    let Ok(path) = std::env::var("UMBRA_E_HOLD") else {
        return;
    };
    let path = PathBuf::from(path);
    let _vault = open(&path).unwrap();
    fs::write(path.with_extension("ready"), b"").unwrap();
    for _ in 0..400 {
        if path.with_extension("release").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn a_second_process_cannot_open_an_open_vault() {
    let dir = test_dir("two_processes");
    let path = dir.join("vault.dat");
    create(&path);
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["helper_hold_vault_open", "--exact", "--test-threads=1"])
        .env("UMBRA_E_HOLD", &path)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let ready = path.with_extension("ready");
    for _ in 0..400 {
        if ready.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(ready.exists(), "the other process did not open the vault");

    assert!(matches!(open(&path), Err(CryptoError::VaultInUse)));

    fs::write(path.with_extension("release"), b"").unwrap();
    assert!(child.wait().unwrap().success());
    let mut vault = open(&path).expect("free again once the other process closed it");
    vault.upsert_entry(entry("dupa")).unwrap();
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}
/// A batch larger than the vault is refused whole, and the vault in memory stays as it was:
/// no entries listed that the file does not hold. What the estimate says fits does fit.
#[test]
fn a_full_vault_refuses_a_batch_and_keeps_its_list() {
    let dir = test_dir("full");
    let path = dir.join("vault.dat");
    create(&path);
    let mut vault = open(&path).unwrap();
    vault.upsert_entry(entry("kept")).unwrap();
    let room = vault.free_entry_capacity();
    assert!(room > 100, "room {room}");

    let too_many: Vec<_> = (0..room + 200).map(|i| entry(&format!("e{i}"))).collect();
    let error = vault.batch_upsert_entries(too_many).unwrap_err();
    assert!(matches!(error, CryptoError::ContainerFull), "{error:?}");
    assert_eq!(vault.entries().len(), 1, "the list went back to what the file holds");
    assert!(vault.read_entry("kept").is_ok());

    // The vault still saves, and the estimate is not too generous.
    let fits: Vec<_> = (0..room).map(|i| entry(&format!("f{i}"))).collect();
    vault.batch_upsert_entries(fits).unwrap();
    drop(vault);
    let reopened = open(&path).unwrap();
    assert_eq!(reopened.entries().len(), room + 1);
    assert!(reopened.read_entry("f0").is_ok());
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}
/// Deleting a folder takes its entries with it, leaves the others, and lasts after reopening.
#[test]
fn deleting_a_folder_deletes_its_entries_only() {
    let dir = test_dir("del_folder");
    let path = dir.join("vault.dat");
    create(&path);
    let mut vault = open(&path).unwrap();
    let mut imported = entry("ff1");
    imported.category = "Firefox Import".into();
    let mut imported2 = entry("ff2");
    imported2.category = "firefox import".into();
    vault
        .batch_upsert_entries(vec![entry("kept"), imported, imported2])
        .unwrap();
    vault.create_folder("Gol").unwrap();

    assert_eq!(vault.delete_folder("Firefox Import").unwrap(), 2);
    assert_eq!(vault.delete_folder("Gol").unwrap(), 0);
    drop(vault);

    let reopened = open(&path).unwrap();
    assert_eq!(reopened.entries().len(), 1);
    assert!(reopened.read_entry("kept").is_ok());
    assert!(!reopened
        .folder_names()
        .iter()
        .any(|f| f.eq_ignore_ascii_case("firefox import") || f == "Gol"));
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// Renaming a folder moves its entries with it, whole, and lasts after reopening.
#[test]
fn renaming_a_folder_keeps_its_entries() {
    let dir = test_dir("ren_folder");
    let path = dir.join("vault.dat");
    create(&path);
    let mut vault = open(&path).unwrap();
    let mut a = entry("a");
    a.category = "Banci".into();
    let mut b = entry("b");
    b.category = "banci".into();
    let mut other = entry("other");
    other.category = "Serviciu".into();
    vault.batch_upsert_entries(vec![a, b, other]).unwrap();
    vault.create_folder("Gol").unwrap();
    // An earlier password, to see that the history stays.
    let mut changed = vault.read_entry("a").unwrap();
    changed.password = SecretString::new("parola noua");
    vault.upsert_entry(changed).unwrap();
    let before = vault.read_entry("a").unwrap();

    assert!(vault.rename_folder("Banci", "serviciu").is_err(), "another folder's name");
    assert!(vault.rename_folder("Banci", "  ").is_err());
    assert!(vault.rename_folder("Nu exista", "X").is_err());
    assert_eq!(vault.rename_folder("Banci", "Bănci și carduri").unwrap(), 2);
    assert_eq!(vault.rename_folder("Gol", "GOL").unwrap(), 0, "only the case");
    drop(vault);

    let reopened = open(&path).unwrap();
    let mut names = reopened.folder_names();
    names.retain(|n| ["Bănci și carduri", "GOL", "Serviciu", "Banci", "banci", "Gol"].contains(&n.as_str()));
    assert_eq!(names, ["Bănci și carduri", "GOL", "Serviciu"]);
    for id in ["a", "b"] {
        assert_eq!(reopened.read_entry(id).unwrap().category, "Bănci și carduri");
    }
    let after = reopened.read_entry("a").unwrap();
    assert_eq!(after.password.expose(), "parola noua");
    assert_eq!(after.updated_at, before.updated_at);
    assert_eq!(after.password_history.len(), 1);
    assert_eq!(reopened.read_entry("other").unwrap().category, "Serviciu");
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

fn left_by_a_save(path: &Path, byte: u8) -> PathBuf {
    path.with_file_name(format!(".vault.dat.{}.tmp", hex::encode([byte; 16])))
}

#[test]
fn a_vault_lost_in_a_cut_off_save_is_put_back_from_the_file_left() {
    for damaged in [None, Some(&b""[..]), Some(&b"numai inceputul"[..])] {
        let dir = test_dir("putback");
        let path = dir.join("vault.dat");
        create(&path);
        let mut vault = open(&path).unwrap();
        vault.upsert_entry(entry("e1")).unwrap();
        drop(vault);
        // The stick was pulled out while the new file was taking the old one's place.
        let left = left_by_a_save(&path, 7);
        fs::rename(&path, &left).unwrap();
        if let Some(bytes) = damaged {
            fs::write(&path, bytes).unwrap();
        }
        // An older cut off save, not whole, is not taken for a vault.
        fs::write(left_by_a_save(&path, 9), b"partial").unwrap();

        assert!(vault_present(&path));
        assert_eq!(interrupted_saves(&path), vec![left.clone()]);
        assert_eq!(file_to_read(&path), left);
        assert!(open(&path).is_err());
        assert!(left.exists(), "an opening that failed removes nothing");
        assert!(open_container_v2(&left, &auth(b"alta"), None).is_err());
        assert!(left.exists());

        let mut vault = open(&left).unwrap().put_back(&path).unwrap();
        assert!(vault.was_put_back());
        assert_eq!(vault.path(), path);
        assert_eq!(vault.entries().len(), 1);
        assert!(!left.exists() && !left_by_a_save(&path, 9).exists());
        // It goes on as the vault, under its own lock.
        vault.upsert_entry(entry("e2")).unwrap();
        drop(vault);
        let vault = open(&path).unwrap();
        assert!(!vault.was_put_back());
        assert_eq!(vault.entries().len(), 2);
        drop(vault);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn a_file_left_with_a_damaged_entry_does_not_replace_the_vault() {
    let dir = test_dir("putback_bad");
    let path = dir.join("vault.dat");
    create(&path);
    let mut vault = open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    vault.upsert_entry(entry("e1")).unwrap();
    let header = vault.entries()[0].clone();
    drop(vault);
    let mut bytes = fs::read(&path).unwrap();
    // The entry's own block, broken; the index stays good.
    bytes[header.block_index as usize * 4096 + 100] ^= 0xFF;
    let left = left_by_a_save(&path, 7);
    fs::write(&left, &bytes).unwrap();
    fs::write(&path, &before).unwrap();
    let opened = open(&left).unwrap();
    assert!(opened.put_back(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(left.exists());
    fs::remove_dir_all(dir).unwrap();
}

/// SEC-13 (c): the file left by a cut off save is changed after it was read, before it is moved.
#[test]
fn the_file_put_back_is_the_one_that_was_read() {
    use std::io::{Seek, SeekFrom, Write};
    let mut wrong = 0;
    for round in 0..40 {
        let dir = test_dir(&format!("putback_race{round}"));
        let path = dir.join("vault.dat");
        create(&path);
        let left = left_by_a_save(&path, 7);
        fs::rename(&path, &left).unwrap();
        let good = fs::read(&left).unwrap();
        let vault = open(&left).unwrap();
        let (lock, file) = (dir.join(".vault.dat.lock"), left.clone());
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = stop.clone();
        let other = std::thread::spawn(move || {
            while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                if lock.exists() {
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&file) {
                        let _ = f.seek(SeekFrom::Start(4096)).and_then(|_| f.write_all(&[0xEE; 64]));
                        return;
                    }
                }
            }
        });
        let put = vault.put_back(&path);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        other.join().unwrap();
        if put.is_ok() && fs::read(&path).unwrap() != good {
            wrong += 1;
        }
        drop(put);
        fs::remove_dir_all(dir).unwrap();
    }
    assert_eq!(wrong, 0, "of 40 recoveries, this many put back a changed file");
}
