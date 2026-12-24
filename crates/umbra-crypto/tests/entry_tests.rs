//! What an entry keeps besides its fields: the password history (the last five passwords,
//! kept by the vault itself, encrypted in the entry's own block) and its kind.

use std::fs;
use std::path::{Path, PathBuf};
use umbra_crypto::{
    create_container_v2, open_container_v2, AuthCredentials, CreateV2Options, KdfProfile,
    CustomField, EntryKind, PastPassword, SecretString, UnlockedVault, VaultEntrySecret,
    VaultIndexEntry, PASSWORD_HISTORY_LEN,
};

fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("umbra_history_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn auth(password: &[u8]) -> AuthCredentials<'_> {
    AuthCredentials { password, keyfile_hash: None }
}

fn open_new(path: &Path) -> UnlockedVault {
    create_container_v2(CreateV2Options {
        path,
        total_blocks: 512,
        auth: auth(b"parola"),
        profile: KdfProfile::TestOnly,
        hardware: None,
        decoy_creds: None,
    })
    .unwrap();
    open_container_v2(path, &auth(b"parola"), None).unwrap()
}

fn entry(password: &str, at: i64) -> VaultEntrySecret {
    VaultEntrySecret {
        id: "cont".into(),
        title: "Banca".into(),
        username: "ana".into(),
        password: SecretString::new(password),
        url: String::new(),
        category: String::new(),
        notes: SecretString::new(""),
        totp: None,
        custom_fields: Vec::new(),
        created_at: 1,
        updated_at: at,
        password_history: Vec::new(),
        kind: Default::default(),
    }
}

fn history(v: &UnlockedVault) -> Vec<(String, i64)> {
    v.read_entry("cont")
        .unwrap()
        .password_history
        .iter()
        .map(|p| (p.password.expose().to_owned(), p.replaced_at))
        .collect()
}

#[test]
fn the_last_five_passwords_are_kept_newest_first() {
    let dir = test_dir("five");
    let path = dir.join("v.bin");
    let mut v = open_new(&path);
    for (i, p) in ["p1", "p2", "p3", "p4", "p5", "p6", "p7"].iter().enumerate() {
        v.upsert_entry(entry(p, 10 + i as i64)).unwrap();
    }
    let got = history(&v);
    assert_eq!(got.len(), PASSWORD_HISTORY_LEN);
    assert_eq!(
        got.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        ["p6", "p5", "p4", "p3", "p2"]
    );
    // "p6" stopped being the password when "p7" was saved.
    assert_eq!(got[0].1, 16);
    drop(v);
    // Encrypted in the file, read back after opening again.
    let v = open_container_v2(&path, &auth(b"parola"), None).unwrap();
    assert_eq!(history(&v).len(), 5);
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_same_password_adds_nothing_and_callers_cannot_write_history() {
    let dir = test_dir("same");
    let path = dir.join("v.bin");
    let mut v = open_new(&path);
    v.upsert_entry(entry("a", 1)).unwrap();
    v.upsert_entry(entry("a", 2)).unwrap();
    assert!(history(&v).is_empty());

    let mut forged = entry("b", 3);
    forged.password_history.push(PastPassword { password: SecretString::new("inventata"), replaced_at: 0 });
    v.upsert_entry(forged).unwrap();
    assert_eq!(history(&v), vec![("a".to_string(), 3)]);

    // Back to an earlier password: it leaves the history instead of being there twice.
    v.upsert_entry(entry("a", 4)).unwrap();
    assert_eq!(history(&v), vec![("b".to_string(), 4)]);
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_full_block_drops_the_oldest_passwords_instead_of_failing() {
    let dir = test_dir("full");
    let path = dir.join("v.bin");
    let mut v = open_new(&path);
    let long = "x".repeat(700);
    for i in 0..7 {
        let mut e = entry(&format!("{long}{i}"), i);
        e.notes = SecretString::new(&"n".repeat(1200));
        v.upsert_entry(e).unwrap();
    }
    let got = history(&v);
    assert!(!got.is_empty() && got.len() < PASSWORD_HISTORY_LEN);
    assert_eq!(got[0].0, format!("{long}5"));
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

/// An entry as written before the history existed (the same fields, without the last one).
#[derive(serde::Serialize)]
struct OldEntry {
    id: String,
    title: String,
    username: String,
    password: SecretString,
    url: String,
    category: String,
    notes: SecretString,
    totp: Option<umbra_crypto::TotpConfig>,
    custom_fields: Vec<umbra_crypto::CustomField>,
    created_at: i64,
    updated_at: i64,
}

#[test]
fn entries_saved_before_the_history_still_read() {
    let old = OldEntry {
        id: "x".into(),
        title: "t".into(),
        username: "u".into(),
        password: SecretString::new("veche"),
        url: String::new(),
        category: String::new(),
        notes: SecretString::new(""),
        totp: None,
        custom_fields: Vec::new(),
        created_at: 1,
        updated_at: 2,
    };
    let bytes = rmp_serde::to_vec(&old).unwrap();
    let read: VaultEntrySecret = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(read.password.expose(), "veche");
    assert!(read.password_history.is_empty());
    assert_eq!(read.kind, EntryKind::Login);
}

#[test]
fn the_kind_and_its_fields_are_kept() {
    let dir = test_dir("kind");
    let path = dir.join("v.bin");
    let mut v = open_new(&path);
    let mut card = entry("", 1);
    card.kind = EntryKind::Card;
    card.custom_fields.push(CustomField {
        name: "Număr card".into(),
        value: SecretString::new("4111 1111 1111 1111"),
        is_secret: true,
    });
    v.upsert_entry(card).unwrap();
    drop(v);
    let v = open_container_v2(&path, &auth(b"parola"), None).unwrap();
    assert_eq!(v.entries()[0].kind, EntryKind::Card);
    let read = v.read_entry("cont").unwrap();
    assert_eq!(read.kind, EntryKind::Card);
    assert_eq!(read.custom_fields[0].value.expose(), "4111 1111 1111 1111");
    drop(v);
    fs::remove_dir_all(dir).unwrap();
}

/// An index line as written before kinds existed.
#[derive(serde::Serialize)]
struct OldIndexEntry {
    id: String,
    title: String,
    username: String,
    url: String,
    category: String,
    has_totp: bool,
    block_index: u32,
    entry_epoch: u64,
    created_at: i64,
    updated_at: i64,
    estimated_entropy_bits: u16,
    reuse_tag: [u8; 16],
}

#[test]
fn index_lines_saved_before_kinds_are_logins() {
    let old = OldIndexEntry {
        id: "x".into(),
        title: "t".into(),
        username: "u".into(),
        url: String::new(),
        category: String::new(),
        has_totp: false,
        block_index: 9,
        entry_epoch: 1,
        created_at: 1,
        updated_at: 2,
        estimated_entropy_bits: 40,
        reuse_tag: [7; 16],
    };
    let read: VaultIndexEntry = rmp_serde::from_slice(&rmp_serde::to_vec(&old).unwrap()).unwrap();
    assert_eq!(read.kind, EntryKind::Login);
    assert_eq!(read.block_index, 9);
}
