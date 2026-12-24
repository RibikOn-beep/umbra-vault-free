//! Where Umbra keeps what is the user's: the folder "Date", beside `umbra.exe` unless moved.
//! It holds the settings and the new vaults with their copies, so the program's
//! folder can be carried anywhere whole.
//!
//! When "Date" is elsewhere, a small file says where: beside `umbra.exe`, or in the user's
//! AppData when the program's folder cannot be written (then "Date" is Documents\Umbra Free).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DATA_FOLDER: &str = "Date";
const POINTER: &str = "umbra-date.txt";
const SETTINGS: &str = "umbra_settings.json";
const STORE: &str = "umbra_store";

static DATA: Mutex<Option<PathBuf>> = Mutex::new(None);

fn exe_dir() -> PathBuf {
    std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)).unwrap_or_default()
}

fn app_data() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("UmbraVaultFree"))
}

/// Whether a file can be made in `dir` (which exists).
fn can_write(dir: &Path) -> bool {
    let probe = dir.join(format!(".umbra-proba-{}", std::process::id()));
    let ok = fs::write(&probe, b"").is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

/// The folder "Date" of the program in `exe`, and the file that says where it is when moved.
fn standard(exe: &Path) -> (PathBuf, PathBuf) {
    if can_write(exe) {
        return (exe.join(DATA_FOLDER), exe.join(POINTER));
    }
    let documents = std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Documents")).unwrap_or_default();
    (documents.join("Umbra Free"), app_data().unwrap_or_default().join(POINTER))
}

/// The folder with the user's data. It may not exist yet.
pub fn data_dir() -> PathBuf {
    DATA.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(|| {
            let exe = exe_dir();
            let (default, pointer) = standard(&exe);
            read_pointer(&pointer, &exe).unwrap_or(default)
        })
        .clone()
}

fn read_pointer(pointer: &Path, exe: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(pointer).ok()?;
    let text = text.trim();
    // A place on the program's own drive is kept without the letter: `join` puts it back.
    (!text.is_empty()).then(|| exe.join(text))
}

fn pointer_text(target: &Path, exe: &Path) -> String {
    let text = target.to_string_lossy().into_owned();
    let drive = |p: &Path| p.to_string_lossy().get(..2).filter(|d| d.ends_with(':')).map(str::to_ascii_lowercase);
    match (drive(target), drive(exe)) {
        (Some(a), Some(b)) if a == b => text[2..].to_owned(),
        _ => text,
    }
}

pub fn settings_path() -> PathBuf {
    data_dir().join(SETTINGS)
}

/// The settings file, or the one Umbra kept in AppData before "Date" existed.
pub fn settings_to_read() -> PathBuf {
    let path = settings_path();
    match app_data() {
        Some(old) if !path.exists() => old.join("settings.json"),
        _ => path,
    }
}

/// The vault opened when none was chosen: in "Date", or beside `umbra.exe` as it was before.
pub fn default_vault_path() -> PathBuf {
    let path = data_dir().join(format!("{STORE}.dat"));
    let before = exe_dir().join(format!("{STORE}.dat"));
    if !path.exists() && before.exists() {
        before
    } else {
        path
    }
}

/// A name in "Date" for a new vault.
pub fn new_vault_path() -> PathBuf {
    let dir = data_dir();
    let mut path = dir.join(format!("{STORE}.dat"));
    let mut n = 2;
    while umbra_crypto::vault_present(&path) {
        path = dir.join(format!("{STORE} ({n}).dat"));
        n += 1;
    }
    path
}

/// A path as the settings keep it: one inside "Date" without the way to it, so it stays good
/// when the folder moves or its drive gets another letter.
pub fn to_stored(path: &str) -> String {
    stored_in(&data_dir(), path)
}

pub fn from_stored(text: &str) -> String {
    read_in(&data_dir(), text)
}

fn stored_in(data: &Path, path: &str) -> String {
    match Path::new(path.trim()).strip_prefix(data) {
        Ok(inside) if !inside.as_os_str().is_empty() => inside.to_string_lossy().into_owned(),
        _ => path.trim().to_owned(),
    }
}

fn read_in(data: &Path, text: &str) -> String {
    if text.trim().is_empty() {
        String::new()
    } else {
        data.join(text.trim()).to_string_lossy().into_owned()
    }
}

/// What choosing `chosen` for "Date" will do.
#[derive(Clone, Debug, PartialEq)]
pub enum Plan {
    /// Everything in "Date" goes to this new folder.
    Move(PathBuf),
    /// The folder already is a "Date" of Umbra: it is used as it is.
    Use(PathBuf),
}

pub fn plan(chosen: &Path) -> Result<Plan, String> {
    plan_from(&data_dir(), &exe_dir(), chosen)
}

fn plan_from(data: &Path, exe: &Path, chosen: &Path) -> Result<Plan, String> {
    let real = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if real(chosen) == real(data) {
        return Err(t!("Datele sunt deja acolo.").into());
    }
    if real(chosen).starts_with(real(data)) {
        return Err(t!("Folderul ales e chiar în „Date”: alege altul.").into());
    }
    if chosen.join(SETTINGS).is_file() {
        return Ok(Plan::Use(chosen.to_path_buf()));
    }
    let empty = fs::read_dir(chosen).map_err(|e| tf!("Folderul nu poate fi citit: {e}"))?.next().is_none();
    let target = if real(chosen) == real(exe) {
        chosen.join(DATA_FOLDER)
    } else if empty {
        chosen.to_path_buf()
    } else {
        chosen.join("Date Umbra")
    };
    if target != chosen && target.exists() {
        return Err(tf!("„{}” există deja: alege un folder gol.", target.display()));
    }
    Ok(Plan::Move(target))
}

/// Carries out the plan. Returns the new folder and, when the old one could not be deleted
/// after its contents were copied, a line that says so.
pub fn carry_out(plan: &Plan) -> Result<(PathBuf, Option<String>), String> {
    let exe = exe_dir();
    let (default, pointer) = standard(&exe);
    let old = data_dir();
    let done = carry_out_in(plan, &old, |target| {
        if target == default {
            match fs::remove_file(&pointer) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        } else {
            if let Some(dir) = pointer.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::write(&pointer, pointer_text(target, &exe))
        }
    })?;
    *DATA.lock().unwrap_or_else(|e| e.into_inner()) = Some(done.0.clone());
    Ok(done)
}

/// The old folder is deleted only after every file is in the new one, compared byte by byte,
/// and the new place is written down (`note_place`).
fn carry_out_in(
    plan: &Plan,
    old: &Path,
    note_place: impl Fn(&Path) -> io::Result<()>,
) -> Result<(PathBuf, Option<String>), String> {
    let target = match plan {
        Plan::Use(dir) => {
            note_place(dir).map_err(|e| tf!("Locul nou nu a putut fi reținut: {e}"))?;
            return Ok((dir.clone(), None));
        }
        Plan::Move(target) => target.clone(),
    };
    let failed = |e: io::Error| tf!("Datele nu au fost mutate, au rămas unde erau: {e}");
    if !old.exists() {
        fs::create_dir_all(&target).and_then(|()| note_place(&target)).map_err(failed)?;
        return Ok((target, None));
    }
    // An empty folder in the way of the rename; `remove_dir` deletes no other.
    if target.exists() {
        fs::remove_dir(&target).map_err(failed)?;
    }
    if fs::rename(old, &target).is_ok() {
        if let Err(e) = note_place(&target) {
            let _ = fs::rename(&target, old);
            return Err(failed(e));
        }
        return Ok((target, None));
    }
    // Another drive: copied, checked, then deleted here.
    if let Err(e) = copy_tree(old, &target).and_then(|()| note_place(&target)) {
        let _ = fs::remove_dir_all(&target);
        return Err(failed(e));
    }
    let left = fs::remove_dir_all(old)
        .err()
        .map(|e| tf!("Copia veche din „{}” nu a putut fi ștearsă: {e}", old.display()));
    Ok((target, left))
}

fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for item in fs::read_dir(from)? {
        let item = item?;
        let target = to.join(item.file_name());
        if item.file_type()?.is_dir() {
            copy_tree(&item.path(), &target)?;
        } else {
            fs::copy(item.path(), &target)?;
            if !same(&item.path(), &target)? {
                return Err(io::Error::other(tf!("„{}” nu s-a copiat la fel", target.display())));
            }
        }
    }
    Ok(())
}

fn same(a: &Path, b: &Path) -> io::Result<bool> {
    use std::io::Read;
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 256 * 1024], vec![0u8; 256 * 1024]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("umbra_places_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn data_sits_in_date_beside_the_program() {
        let exe = temp("std");
        assert_eq!(standard(&exe), (exe.join("Date"), exe.join(POINTER)));
        assert_eq!(fs::read_dir(&exe).unwrap().count(), 0);
        fs::remove_dir_all(exe).unwrap();
    }

    #[test]
    fn a_vault_inside_date_is_kept_without_the_way_to_it() {
        let a = Path::new("E:\\Umbra\\Date");
        assert_eq!(stored_in(a, "E:\\Umbra\\Date\\seif.dat"), "seif.dat");
        assert_eq!(read_in(Path::new("F:\\Alt\\Date"), "seif.dat"), "F:\\Alt\\Date\\seif.dat");
        // One elsewhere stays where it is.
        assert_eq!(stored_in(a, "C:\\Desktop\\12"), "C:\\Desktop\\12");
        assert_eq!(read_in(a, "C:\\Desktop\\12"), "C:\\Desktop\\12");
        assert_eq!(read_in(a, ""), "");
    }

    #[test]
    fn a_place_on_the_same_drive_follows_its_letter() {
        let text = pointer_text(Path::new("E:\\Date mele"), Path::new("e:\\Umbra"));
        assert_eq!(text, "\\Date mele");
        assert_eq!(Path::new("F:\\Umbra").join(&text), Path::new("F:\\Date mele"));
        assert_eq!(pointer_text(Path::new("C:\\Date"), Path::new("E:\\Umbra")), "C:\\Date");
    }

    #[test]
    fn date_moves_whole_or_not_at_all() {
        let dir = temp("move");
        let (exe, old) = (dir.join("umbra"), dir.join("umbra/Date"));
        fs::create_dir_all(old.join("Alte fișiere")).unwrap();
        fs::write(old.join("seif.dat"), "seif").unwrap();
        fs::write(old.join("Alte fișiere/a.umbra"), "a").unwrap();
        fs::create_dir_all(dir.join("plin")).unwrap();
        fs::write(dir.join("plin/x"), "x").unwrap();

        assert!(plan_from(&old, &exe, &old).is_err());
        assert!(plan_from(&old, &exe, &old.join("Alte fișiere")).is_err());
        let plan = plan_from(&old, &exe, &dir.join("plin")).unwrap();
        assert_eq!(plan, Plan::Move(dir.join("plin/Date Umbra")));

        // The new place cannot be written down: all stays as it was.
        assert!(carry_out_in(&plan, &old, |_| Err(io::Error::other("nu"))).is_err());
        assert!(old.join("Alte fișiere/a.umbra").exists() && !dir.join("plin/Date Umbra").exists());

        let (new, left) = carry_out_in(&plan, &old, |_| Ok(())).unwrap();
        assert!(left.is_none() && !old.exists());
        assert_eq!(fs::read_to_string(new.join("seif.dat")).unwrap(), "seif");
        assert_eq!(fs::read_to_string(new.join("Alte fișiere/a.umbra")).unwrap(), "a");
        assert_eq!(fs::read_to_string(dir.join("plin/x")).unwrap(), "x");

        // Back beside the program; and a folder that already is a "Date" is only used.
        assert_eq!(plan_from(&new, &exe, &exe).unwrap(), Plan::Move(exe.join("Date")));
        fs::write(new.join(SETTINGS), "{}").unwrap();
        assert_eq!(plan_from(&old, &exe, &new).unwrap(), Plan::Use(new));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_copy_to_another_drive_is_compared() {
        let dir = temp("copy");
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/c"), vec![7u8; 600_000]).unwrap();
        copy_tree(&dir.join("a"), &dir.join("d")).unwrap();
        assert!(same(&dir.join("a/b/c"), &dir.join("d/b/c")).unwrap());
        fs::write(dir.join("d/b/c"), vec![8u8; 600_000]).unwrap();
        assert!(!same(&dir.join("a/b/c"), &dir.join("d/b/c")).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }
}
