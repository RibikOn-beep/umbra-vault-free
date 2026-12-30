//! Moving finished files into place (see `umbra_crypto::files`).

use std::io;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null_mut;
use umbra_crypto::files::move_path;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};

/// Moves a same-volume staged file or folder to a new name, failing if the destination exists.
pub fn move_file_no_replace(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, false)
}

/// Atomically replaces a destination file with a staged same-volume file.
pub fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    move_path(source, destination, true)
}

/// Whether the place is on another computer or a network drive (`\\\\server\\share` or a mapped
/// letter). Only the path and the kind of the drive are looked at, so it never waits for the network.
pub fn is_on_network(path: &Path) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else { return false };
    match prefix.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
            // SAFETY: `root` is a valid text that ends in 0.
            unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
        }
        _ => false,
    }
}

const DRIVE_REMOTE: u32 = 4;

/// The name of the service that keeps a copy of this place on the internet, if it is OneDrive or
/// Google Drive. Windows shows both as places on this computer, so they are told by their names
/// and by what they leave on the disk. A place on the network is not asked about, as above.
pub fn synced_by(path: &Path) -> Option<&'static str> {
    let roots = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"].into_iter().filter_map(std::env::var_os);
    synced_in(path, &roots.map(PathBuf::from).collect::<Vec<_>>())
}

fn synced_in(path: &Path, onedrive: &[PathBuf]) -> Option<&'static str> {
    let folders = lowercase_parts(path);
    let named = |test: &dyn Fn(&str) -> bool| folders.iter().any(|f| test(f));
    let in_root = |root: &PathBuf| {
        let root = lowercase_parts(root);
        !root.is_empty() && folders.starts_with(&root)
    };
    if onedrive.iter().any(in_root) || named(&|f| f == "onedrive" || f.starts_with("onedrive - ")) {
        return Some("OneDrive");
    }
    let drive = named(&|f| ["google drive", "my drive", "contul meu drive"].contains(&f))
        || !is_on_network(path) && (volume_label(path).contains("Google Drive") || path.ancestors().any(has_sync_working_folder));
    drive.then_some("Google Drive")
}

/// The drive letter and the folders of a path, the same with and without `\\?\` in front.
fn lowercase_parts(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|part| match part {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(char::from(letter).to_lowercase().collect()),
                _ => Some(prefix.as_os_str().to_string_lossy().to_lowercase()),
            },
            Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect()
}

fn has_sync_working_folder(folder: &Path) -> bool {
    folder.is_absolute() && [".tmp.driveupload", ".tmp.drivedownload"].iter().any(|name| folder.join(name).is_dir())
}

/// The name of the drive a path is on; empty when it has none.
fn volume_label(path: &Path) -> String {
    let Some(Component::Prefix(prefix)) = path.components().next() else { return String::new() };
    let (Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)) = prefix.kind() else { return String::new() };
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    let mut label = [0u16; 261];
    // SAFETY: `root` is a valid text that ends in 0, `label` has the length given, and the other
    // answers are not asked for.
    let ok = unsafe {
        GetVolumeInformationW(root.as_ptr(), label.as_mut_ptr(), label.len() as u32, null_mut(), null_mut(), null_mut(), null_mut(), 0)
    };
    let end = label.iter().position(|&c| c == 0).unwrap_or(label.len());
    if ok == 0 { String::new() } else { String::from_utf16_lossy(&label[..end]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_on_the_network_is_told_from_one_on_this_computer() {
        for path in [r"\\server\acte", r"\\server\acte\Date\vault.dat", r"\\?\UNC\server\acte\Date"] {
            assert!(is_on_network(Path::new(path)), "{path}");
        }
        let here = std::env::temp_dir();
        assert!(!is_on_network(&here));
        assert!(!is_on_network(&here.canonicalize().unwrap()));
        assert!(!is_on_network(Path::new(r"Date\vault.dat")));
        assert!(!is_on_network(Path::new("")));
    }

    #[test]
    fn a_folder_copied_to_the_internet_is_recognized() {
        let roots = [PathBuf::from(r"C:\Users\ana\Nor")];
        let by = |path: &str| synced_in(Path::new(path), &roots);
        for path in [
            r"C:\Users\ana\OneDrive",
            r"C:\Users\ana\OneDrive\Documents\Umbra\Date",
            r"\\?\C:\Users\ana\onedrive\Date",
            r"D:\OneDrive - Firma SRL\Date\vault.dat",
            r"c:\users\ANA\nor\Date",
            r"\\?\C:\Users\ana\Nor\Date",
        ] {
            assert_eq!(by(path), Some("OneDrive"), "{path}");
        }
        for path in [r"Q:\My Drive\Date", r"Q:\Contul meu Drive\Date\vault.dat", r"C:\Users\ana\Google Drive\Date", r"\\?\Q:\my drive"] {
            assert_eq!(by(path), Some("Google Drive"), "{path}");
        }
        for path in [r"C:\Users\ana\Nori\Date", r"C:\Users\ana\OneDriveVechi\Date", r"C:\Drive\Date", r"\\server\acte\Date", r"Date\vault.dat", ""] {
            assert_eq!(by(path), None, "{path}");
        }
    }

    /// Google Drive can copy any folder; it leaves its own working folder at the top of it.
    #[test]
    fn a_folder_that_drive_copies_is_recognized_by_its_working_folder() {
        let dir = std::env::temp_dir().join(format!("umbra-synced-{}", std::process::id()));
        let place = dir.join("acte").join("Date");
        std::fs::create_dir_all(&place).unwrap();
        let before = synced_by(&place);
        std::fs::create_dir(dir.join(".tmp.driveupload")).unwrap();
        // The folder may not exist yet: it is asked about before the data is moved there.
        let after = [synced_by(&place), synced_by(&place.join("inca nu e")), synced_by(&place.canonicalize().unwrap())];
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(before, None);
        assert_eq!(after, [Some("Google Drive"); 3]);
    }
}
