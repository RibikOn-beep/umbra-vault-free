//! The key file of a vault: whether the vault needs one, and whether the one chosen is right.
//! Each is tried on the vault's header, which costs no password attempt.

use std::fs;
use std::path::{Path, PathBuf};
use umbra_crypto::{hash_keyfile, hardware_kind_v2};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq)]
pub struct KeyFile {
    pub path: PathBuf,
    /// The serial number of the removable drive it is on: pulled out, the vault locks.
    pub drive: Option<u32>,
}

/// Whether the vault's main slot is made with this key file (`None`: with none).
pub fn fits(vault: &Path, key: Option<&Path>) -> bool {
    let hash = match key {
        None => None,
        Some(path) => match fs::read(path).map(Zeroizing::new) {
            Ok(bytes) => Some(hash_keyfile(&bytes)),
            Err(_) => return false,
        },
    };
    hardware_kind_v2(&umbra_crypto::file_to_read(vault), hash.as_ref()).is_ok_and(|kind| kind.is_some())
}

/// The key file for this vault: the one chosen, unless the vault opens without any.
pub fn find(vault: &Path, chosen: Option<&Path>) -> Option<KeyFile> {
    let path = chosen?;
    if !fits(vault, Some(path)) && fits(vault, None) {
        return None;
    }
    Some(KeyFile { path: path.to_path_buf(), drive: drive_of(path) })
}

/// The serial number of the removable drive `path` is on.
pub fn drive_of(path: &Path) -> Option<u32> {
    umbra_win::list_removable_drives().iter().find(|d| path.starts_with(&d.root_path)).map(|d| d.volume_serial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_v2::{self, AttemptGuard, CreateV2Params};
    use umbra_crypto::KdfProfile;

    #[test]
    fn a_vault_made_with_a_key_file_opens_only_with_it() {
        let dir = std::env::temp_dir().join(format!("umbra_key_{}", hex::encode(umbra_crypto::random_array::<6>().unwrap())));
        fs::create_dir_all(&dir).unwrap();
        let (with, without, key, other) = (dir.join("a.dat"), dir.join("b.dat"), dir.join("cheie"), dir.join("alta"));
        fs::write(&key, [7u8; 64]).unwrap();
        fs::write(&other, [8u8; 64]).unwrap();
        for (path, keyfile) in [(&with, Some(key.as_path())), (&without, None)] {
            vault_v2::create_vault_v2(CreateV2Params {
                path,
                total_blocks: 512,
                password: b"pw",
                keyfile,
                decoy_password: None,
                use_tpm: false,
                profile: KdfProfile::TestOnly,
            })
            .unwrap();
        }
        let open = |path: &Path, key: Option<&Path>| {
            vault_v2::unlock(path, b"pw", key, KdfProfile::TestOnly, &mut AttemptGuard::default()).is_ok()
        };
        assert!(fits(&with, Some(&key)) && !fits(&with, Some(&other)) && !fits(&with, None));
        assert!(open(&with, Some(&key)) && !open(&with, None));
        // A key file left in the box from another vault does not stand in the way.
        assert_eq!(find(&without, Some(&key)), None);
        assert_eq!(find(&with, Some(&key)).unwrap().path, key);
        assert_eq!(find(&with, None), None);
        fs::remove_dir_all(dir).unwrap();
    }
}
