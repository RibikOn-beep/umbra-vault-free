//! The last version of each vault seen on this computer, kept in "Date": a vault file older than
//! that (put back by someone, or by a program that syncs folders) is told when it opens (UV-08).

use crate::places;
use std::fs;
use std::path::Path;
use umbra_crypto::{SlotKind, UnlockedVault};

const FILE: &str = "umbra-versiuni.txt";

/// The versions noted, except this vault's, and its own.
fn read(data: &Path, tag: &str) -> (Vec<String>, Option<u64>) {
    let mut own = None;
    let text = fs::read_to_string(data.join(FILE)).unwrap_or_default();
    let others = text
        .lines()
        .filter(|line| match line.split_once(' ') {
            Some((t, version)) if t == tag => {
                own = version.trim().parse().ok();
                false
            }
            other => other.is_some(),
        })
        .map(str::to_owned)
        .collect();
    (others, own)
}

/// Without it only the warning is lost, so an error is not told.
fn write(data: &Path, tag: &str, version: Option<u64>) {
    let (mut lines, own) = read(data, tag);
    if own != version {
        lines.extend(version.map(|v| format!("{tag} {v}")));
        let _ = fs::create_dir_all(data).and_then(|()| umbra_crypto::files::replace_file(&data.join(FILE), lines.join("\r\n").as_bytes()));
    }
}

/// The main vault only: the decoy says nothing of what it is.
fn tag(vault: &UnlockedVault) -> Option<String> {
    (vault.slot() == SlotKind::Hidden).then(|| vault.version_tag().ok()).flatten().map(hex::encode)
}

fn opened_in(data: &Path, vault: &UnlockedVault) -> bool {
    let Some(tag) = tag(vault) else { return false };
    let older = read(data, &tag).1.is_some_and(|last| vault.version() < last);
    write(data, &tag, Some(vault.version()));
    older
}

/// Notes the vault just opened. True when it is older than the last one seen here; it is said
/// once, then this one counts.
pub fn opened(vault: &UnlockedVault) -> bool {
    opened_in(&places::data_dir(), vault)
}

/// Notes a version saved now.
pub fn saved(vault: &UnlockedVault) {
    if let Some(tag) = tag(vault) {
        write(&places::data_dir(), &tag, Some(vault.version()));
    }
}

/// The person went back to a copy: the older version is expected.
pub fn went_back(vault: &UnlockedVault) {
    if let Some(tag) = tag(vault) {
        write(&places::data_dir(), &tag, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_v2::{self, CreateV2Params};
    use umbra_crypto::KdfProfile;

    #[test]
    fn an_older_vault_put_back_is_told_once() {
        let dir = std::env::temp_dir().join(format!("umbra_versiuni_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        let data = dir.join("Date");
        fs::create_dir_all(&dir).unwrap();
        let make = |name: &str| {
            let path = dir.join(name);
            vault_v2::create_vault_v2(CreateV2Params {
                path: &path,
                total_blocks: 512,
                password: b"veche",
                keyfile: None,
                decoy_password: Some(b"momeala"),
                use_tpm: false,
                profile: KdfProfile::TestOnly,
            })
            .unwrap();
            path
        };
        let (path, other) = (make("a.dat"), make("b.dat"));
        let open = |path: &Path, password: &[u8]| {
            vault_v2::unlock(path, password, None, KdfProfile::TestOnly, &mut Default::default()).unwrap()
        };
        let mut vault = open(&path, b"veche");
        assert!(!opened_in(&data, &vault));
        let copy = dir.join("copie.dat");
        fs::write(&copy, vault.file_bytes().unwrap()).unwrap();
        let before = vault.version();
        vault_v2::change_password(&mut vault, b"veche", b"noua", None, KdfProfile::TestOnly, &mut Default::default()).unwrap();
        assert!(vault.version() > before, "a new password does not make a new version");
        drop(vault);
        assert!(!opened_in(&data, &open(&path, b"noua")));
        assert!(!opened_in(&data, &open(&other, b"veche")), "another vault");

        fs::copy(&copy, &path).unwrap();
        let old = open(&path, b"veche");
        assert!(opened_in(&data, &old));
        assert!(!opened_in(&data, &old), "said twice");
        drop(old);
        // The decoy leaves nothing in the file.
        let noted = fs::read(data.join(FILE)).unwrap();
        assert!(!opened_in(&data, &open(&path, b"momeala")));
        assert_eq!(fs::read(data.join(FILE)).unwrap(), noted);
        assert_eq!(String::from_utf8(noted).unwrap().lines().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
