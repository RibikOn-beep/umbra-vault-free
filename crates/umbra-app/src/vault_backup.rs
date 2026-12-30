//! Backup copies of the vault.
//!
//! Copies live in `<vault file>-copii` next to the vault: one when the vault opens and the
//! newest copy is older than a day, one when it is locked or Umbra closes with something
//! changed since the newest copy, one whenever the user asks, and one of the current state
//! before every restore. As many are kept as the user chose. Only the main v2 vault is copied
//! and restored: a copy can then be checked with the vault's own key before it replaces anything.
//!
//! Every copy is read back from the disk and compared before it gets its name. The copy
//! at closing is written on its own thread, so a slow disk does not hold the window.
//!
//! A copy holds the vault as it was: it opens with the password, key file and recovery codes
//! that were valid on that day.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};
use umbra_crypto::{OpenedBy, SlotKind, UnlockedVault};

/// Copies kept unless the user chose another number; the choice is within `KEEP_RANGE`.
pub const KEEP: usize = 10;
pub const KEEP_RANGE: std::ops::RangeInclusive<usize> = 3..=50;
/// The automatic copy is made at most this often.
const AUTO_EVERY: Duration = Duration::from_secs(24 * 3600);
const BEFORE_RESTORE: &str = "inainte-de-restaurare";
const AT_CLOSING: &str = "la-inchidere";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CopyKind {
    Automatic,
    Manual,
    BeforeRestore,
}

#[derive(Clone)]
pub struct CopyInfo {
    pub path: PathBuf,
    pub made: SystemTime,
    pub before_restore: bool,
    pub at_closing: bool,
}

impl CopyInfo {
    /// "15.12.2026 19:30", local time.
    pub fn when(&self) -> String {
        chrono::DateTime::<chrono::Local>::from(self.made)
            .format(t!("%d.%m.%Y %H:%M"))
            .to_string()
    }

    fn day(&self) -> chrono::NaiveDate {
        chrono::DateTime::<chrono::Local>::from(self.made).date_naive()
    }
}

/// A copy just made. `unreadable` says what is wrong when the copy is identical to the vault's
/// file, but an entry in it does not decrypt: then the vault itself is damaged, and no older
/// copy was deleted.
pub struct Made {
    pub path: PathBuf,
    pub unreadable: Option<String>,
}

/// The folder with the copies of the vault at `vault_path`.
pub fn copies_dir(vault_path: &Path) -> PathBuf {
    let mut name = vault_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "vault".into());
    name.push("-copii");
    vault_path.with_file_name(name)
}

/// True for a vault whose copies Umbra makes and restores: the main v2 vault, opened with its
/// password or recovery codes, and the decoy (a copy is always the whole file).
pub fn supported(vault: &UnlockedVault) -> bool {
    vault.slot() == SlotKind::Decoy
        || (vault.is_v2() && matches!(vault.opened_by(), OpenedBy::Password | OpenedBy::Recovery))
}

/// The copies of the vault, newest first.
pub fn list(vault_path: &Path) -> Vec<CopyInfo> {
    list_in(&copies_dir(vault_path))
}

fn list_in(dir: &Path) -> Vec<CopyInfo> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut copies: Vec<CopyInfo> = read
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !name.ends_with(".copie") {
                return None;
            }
            let made = e.metadata().and_then(|m| m.modified()).ok()?;
            Some(CopyInfo {
                path: e.path(),
                made,
                before_restore: name.contains(BEFORE_RESTORE),
                at_closing: name.contains(AT_CLOSING),
            })
        })
        .collect();
    // Names carry the time to the millisecond; they order copies the clock tick made equal.
    copies.sort_by(|a, b| {
        b.made
            .cmp(&a.made)
            .then_with(|| b.path.file_name().cmp(&a.path.file_name()))
    });
    copies
}

/// Writes `data` as a new copy with this suffix in its name, read back before it gets the name.
fn write_copy(vault_path: &Path, data: &[u8], suffix: &str) -> Result<PathBuf, String> {
    let dir = copies_dir(vault_path);
    fs::create_dir_all(&dir).map_err(|e| tf!("Dosarul copiilor nu poate fi creat: {e}"))?;
    let stem = vault_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "seif".into());
    let stamp = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S-%3f");
    let suffix = if suffix.is_empty() { String::new() } else { format!("-{suffix}") };
    let mut dest = dir.join(format!("{stem}-{stamp}{suffix}.copie"));
    let mut n = 2;
    while dest.exists() {
        dest = dir.join(format!("{stem}-{stamp}{suffix}-{n}.copie"));
        n += 1;
    }
    write_checked(&mut &data[..], &dest, None)
        .map_err(|e| tf!("Copia de rezervă nu a putut fi făcută: {e}"))?;
    Ok(dest)
}

/// Makes a copy of the vault now and deletes the oldest beyond `keep`.
pub fn make(vault: &UnlockedVault, kind: CopyKind, keep: usize) -> Result<Made, String> {
    if !supported(vault) {
        return Err(t!("Copiile de rezervă sunt pentru seiful principal în formatul nou (v2).").into());
    }
    let data = vault
        .file_bytes()
        .map_err(|e| tf!("Copia de rezervă nu a putut fi făcută: {e}"))?;
    let suffix = if kind == CopyKind::BeforeRestore { BEFORE_RESTORE } else { "" };
    let path = write_copy(vault.path(), &data, suffix)?;
    // The bytes are those of the vault; opened with its key, they also prove the vault whole.
    let unreadable = vault.check_copy(&path).err().map(|e| {
        tf!("Copia e la fel ca seiful, dar nu toate elementele se pot citi din ea ({e}). Copiile vechi au rămas toate: poți restaura una dintre ele.")
    });
    if unreadable.is_none() {
        prune(vault.path(), keep);
    }
    Ok(Made { path, unreadable })
}

/// The daily copy, made when the newest copy is older than a day (or there is none) and the
/// vault is no longer the same as it. `None` when no copy was due.
pub fn auto_if_due(vault: &UnlockedVault, keep: usize) -> Option<Result<Made, String>> {
    if !supported(vault) {
        return None;
    }
    let newest = list(vault.path()).into_iter().next();
    let due = newest.is_none_or(|c| {
        SystemTime::now()
            .duration_since(c.made)
            .map(|age| age >= AUTO_EVERY)
            .unwrap_or(false)
            && !vault.file_bytes().is_ok_and(|data| holds(&c.path, &data))
    });
    due.then(|| make(vault, CopyKind::Automatic, keep))
}

/// Whether the file at `path` has exactly these bytes.
fn holds(path: &Path, data: &[u8]) -> bool {
    fs::metadata(path).is_ok_and(|m| m.len() == data.len() as u64)
        && fs::read(path).is_ok_and(|read| read == data)
}

fn prune(vault_path: &Path, keep: usize) {
    for old in beyond(list(vault_path), keep) {
        let _ = fs::remove_file(old.path);
    }
    // Copies cut off before they got their name (a crash, a power loss).
    for item in fs::read_dir(copies_dir(vault_path)).into_iter().flatten().flatten() {
        let old = item.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a > AUTO_EVERY));
        if old && item.file_name().to_string_lossy().ends_with(".copie.nou") {
            let _ = fs::remove_file(item.path());
        }
    }
}

/// Which of `copies` (newest first) go when only `keep` stay. The extra copies made at closing
/// go first, so many closings in a day do not push out the older days: a day keeps its last
/// one, the newest day its last two. Then the oldest go.
fn beyond(mut copies: Vec<CopyInfo>, keep: usize) -> Vec<CopyInfo> {
    let mut out = Vec::new();
    let newest_day = copies.first().map(CopyInfo::day);
    let mut i = copies.len();
    while copies.len() > keep && i > 0 {
        i -= 1;
        let day = copies[i].day();
        let later = copies[..i].iter().filter(|c| c.at_closing && c.day() == day).count();
        if copies[i].at_closing && later >= if Some(day) == newest_day { 2 } else { 1 } {
            out.push(copies.remove(i));
        }
    }
    while copies.len() > keep {
        out.extend(copies.pop());
    }
    out
}

/// Restores `copy` over the open vault. The current state is copied first, so the restore can
/// be undone the same way. Returns the number of entries and the copy of the state before.
/// The caller locks the vault afterwards: it opens again with the credentials of the copy.
pub fn restore(vault: &mut UnlockedVault, copy: &Path) -> Result<(usize, PathBuf), String> {
    // Nothing is deleted here: the copy being restored may be the oldest one.
    let before = make(vault, CopyKind::BeforeRestore, usize::MAX)?.path;
    match vault.restore_from_copy(copy) {
        Ok(entries) => Ok((entries, before)),
        Err(error) => {
            let _ = fs::remove_file(&before);
            Err(match error {
                umbra_crypto::CryptoError::InvalidFormat(_) => t!("Copia aleasă nu e o copie întreagă a acestui seif (alt seif, o copie din formatul vechi sau un fișier deteriorat). Seiful nu a fost schimbat.").into(),
                other => tf!("Restaurarea nu a reușit, seiful nu a fost schimbat: {other}"),
            })
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Writing and reading back
// ---------------------------------------------------------------------------------------------

/// Writes what `from` gives into a new file, reads it back from the disk, compares it, and only
/// then names it `dest` (replacing what was there). `modified` is the time it carries.
pub(crate) fn write_checked(from: &mut dyn Read, dest: &Path, modified: Option<SystemTime>) -> io::Result<()> {
    let (tmp, mut file) = unnamed_yet(dest)?;
    let result = (|| {
        let mut hash = Hash::new();
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            let n = from.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.add(&buffer[..n]);
            file.write_all(&buffer[..n])?;
        }
        if let Some(time) = modified {
            file.set_modified(time)?;
        }
        file.sync_all()?;
        drop(file);
        if hash_on_disk(&tmp)? != hash.end() {
            return Err(io::Error::other(t!("ce s-a scris nu e la fel la citirea înapoi")));
        }
        fs::rename(&tmp, dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The file `dest` is written in before it gets its name: always a new one, beside it. Those a
/// power cut or a stick pulled out left behind for the same `dest` are deleted.
fn unnamed_yet(dest: &Path) -> io::Result<(PathBuf, File)> {
    const CUT_OFF: Duration = Duration::from_secs(60 * 60);
    let name = dest.file_name().unwrap_or_default().to_string_lossy();
    // The end of a long name: there has to be room for the rest.
    let skip = name.chars().count().saturating_sub(100);
    let end = format!(".{}.nou", name.chars().skip(skip).collect::<String>());
    for item in fs::read_dir(dest.parent().unwrap_or(Path::new("."))).into_iter().flatten().flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let id = name.strip_suffix(&end).and_then(|n| n.strip_prefix('.'));
        let ours = id.is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let old = || item.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a > CUT_OFF));
        if ours && old() {
            let _ = fs::remove_file(item.path());
        }
    }
    loop {
        let id = umbra_crypto::random_array::<8>().map_err(|e| io::Error::other(e.to_string()))?;
        let tmp = dest.with_file_name(format!(".{}{end}", hex::encode(id)));
        match File::create_new(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

struct Hash(sha2::Sha256);

impl Hash {
    fn new() -> Self {
        Self(sha2::Digest::new())
    }
    fn add(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }
    fn end(self) -> [u8; 32] {
        sha2::Digest::finalize(self.0).into()
    }
}

/// The file's hash, read from the disk itself and not from what Windows still has in memory.
/// Where that is not possible (some network folders), read the ordinary way.
fn hash_on_disk(path: &Path) -> io::Result<[u8; 32]> {
    use std::os::windows::fs::OpenOptionsExt;
    const NO_BUFFERING: u32 = 0x2000_0000;
    const ALIGN: usize = 4096;
    let direct = || -> io::Result<[u8; 32]> {
        let mut file = File::options().read(true).custom_flags(NO_BUFFERING).open(path)?;
        // Such a read needs an aligned buffer and whole sectors.
        let mut room = vec![0u8; 256 * 1024 + ALIGN];
        let start = room.as_ptr().align_offset(ALIGN);
        let buffer = &mut room[start..start + 256 * 1024];
        let mut hash = Hash::new();
        loop {
            let n = file.read(buffer)?;
            hash.add(&buffer[..n]);
            if n < buffer.len() {
                return Ok(hash.end());
            }
        }
    };
    direct().or_else(|_| {
        let mut file = File::open(path)?;
        let mut buffer = vec![0u8; 256 * 1024];
        let mut hash = Hash::new();
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                return Ok(hash.end());
            }
            hash.add(&buffer[..n]);
        }
    })
}

// ---------------------------------------------------------------------------------------------
// The work outside the window
// ---------------------------------------------------------------------------------------------

/// The copy at closing, made on the thread from the vault's bytes.
pub struct Work {
    pub vault_path: PathBuf,
    pub closing: Vec<u8>,
    pub keep: usize,
}

/// The threads still working. The program waits for them before it ends.
static WORKING: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());
/// One work at a time.
static TURN: Mutex<()> = Mutex::new(());

impl Work {
    fn run(self) -> Result<(), String> {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        if list(&self.vault_path).first().is_some_and(|newest| holds(&newest.path, &self.closing)) {
            return Ok(());
        }
        write_copy(&self.vault_path, &self.closing, AT_CLOSING)?;
        prune(&self.vault_path, self.keep);
        Ok(())
    }

    /// Starts the work; `done` gets its result, on the thread.
    pub fn start(self, done: impl FnOnce(Result<(), String>) + Send + 'static) {
        let thread = std::thread::Builder::new().name("umbra-copii".into()).spawn(move || done(self.run()));
        if let Ok(thread) = thread {
            let mut working = WORKING.lock().unwrap_or_else(|e| e.into_inner());
            working.retain(|t| !t.is_finished());
            working.push(thread);
        }
    }
}

/// Waits for the work started, at most this long. True when all of it ended.
pub fn wait(limit: Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        {
            let mut working = WORKING.lock().unwrap_or_else(|e| e.into_inner());
            working.retain(|t| !t.is_finished());
            if working.is_empty() {
                return true;
            }
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_v2::{self, AttemptGuard, CreateV2Params};
    use umbra_crypto::{KdfProfile, SecretString, VaultEntrySecret};

    fn entry(id: &str) -> VaultEntrySecret {
        VaultEntrySecret {
            id: id.into(),
            title: id.into(),
            username: String::new(),
            password: SecretString::new("p"),
            url: String::new(),
            category: "General".into(),
            notes: SecretString::default(),
            totp: None,
            custom_fields: Vec::new(),
            created_at: 0,
            updated_at: 0,
            password_history: Vec::new(),
            kind: Default::default(),
        }
    }

    #[test]
    fn daily_copy_keeps_ten_and_a_restore_can_be_undone() {
        let dir = std::env::temp_dir().join(format!(
            "umbra_backup_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        let path = dir.join("vault.dat");
        vault_v2::create_vault_v2(CreateV2Params {
            path: &path,
            total_blocks: 512,
            password: b"pw",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        let mut guard = AttemptGuard::default();
        let mut vault =
            vault_v2::unlock(&path, b"pw", None, KdfProfile::TestOnly, &mut guard).unwrap();

        let first = auto_if_due(&vault, KEEP).expect("first copy is due").unwrap().path;
        assert!(auto_if_due(&vault, KEEP).is_none(), "one automatic copy a day");
        let empty = dir.join("gol.copie");
        fs::copy(&first, &empty).unwrap();
        vault.upsert_entry(entry("dupa-copie")).unwrap();

        for _ in 0..KEEP + 2 {
            make(&vault, CopyKind::Manual, KEEP).unwrap();
        }
        assert_eq!(list(&path).len(), KEEP, "only the newest copies are kept");
        assert!(!first.exists(), "the oldest copy was deleted");

        // Restore the copy made before the entry, then undo it with the copy of before.
        let (entries, before) = restore(&mut vault, &empty).unwrap();
        assert_eq!(entries, 0);
        drop(vault);
        let mut vault =
            vault_v2::unlock(&path, b"pw", None, KdfProfile::TestOnly, &mut guard).unwrap();
        assert_eq!(vault.entries().len(), 0);
        let (entries, _) = restore(&mut vault, &before).unwrap();
        assert_eq!(entries, 1, "the state before the restore comes back");
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "umbra_backup_{name}_{}",
            hex::encode(umbra_crypto::random_array::<6>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn new_vault(path: &Path) -> UnlockedVault {
        vault_v2::create_vault_v2(CreateV2Params {
            path,
            total_blocks: 512,
            password: b"pw",
            keyfile: None,
            decoy_password: None,
            use_tpm: false,
            profile: KdfProfile::TestOnly,
        })
        .unwrap();
        vault_v2::unlock(path, b"pw", None, KdfProfile::TestOnly, &mut AttemptGuard::default()).unwrap()
    }

    fn work(path: &Path, closing: Vec<u8>) -> Result<(), String> {
        Work { vault_path: path.into(), closing, keep: 3 }.run()
    }

    #[test]
    fn closing_makes_a_copy_only_when_something_changed() {
        let dir = temp("closing");
        let path = dir.join("vault.dat");
        let mut vault = new_vault(&path);
        make(&vault, CopyKind::Manual, 10).unwrap();
        work(&path, vault.file_bytes().unwrap()).unwrap();
        assert_eq!(list(&path).len(), 1, "the newest copy already is the vault");
        vault.upsert_entry(entry("nou")).unwrap();
        work(&path, vault.file_bytes().unwrap()).unwrap();
        let copies = list(&path);
        assert_eq!(copies.len(), 2);
        assert!(copies[0].at_closing);
        assert_eq!(vault.check_copy(&copies[0].path).unwrap(), 1);
        // A copy with a damaged entry is not taken for a good one.
        let mut bytes = fs::read(&copies[0].path).unwrap();
        bytes.iter_mut().skip(4096).for_each(|b| *b ^= 1);
        fs::write(dir.join("stricat"), bytes).unwrap();
        assert!(vault.check_copy(&dir.join("stricat")).is_err());
        drop(vault);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn many_closings_in_a_day_do_not_push_out_the_older_days() {
        let noon = |days_ago: i64| {
            let day = chrono::Local::now().date_naive() - chrono::Duration::days(days_ago);
            SystemTime::from(day.and_hms_opt(12, 0, 0).unwrap().and_local_timezone(chrono::Local).unwrap())
        };
        let copy = |name: &str, days_ago, minutes: u64, at_closing| CopyInfo {
            path: name.into(),
            made: noon(days_ago) + Duration::from_secs(minutes * 60),
            before_restore: false,
            at_closing,
        };
        let copies = vec![
            copy("a4", 0, 40, true),
            copy("a3", 0, 30, true),
            copy("a2", 0, 20, true),
            copy("mana", 0, 15, false),
            copy("a1", 0, 10, true),
            copy("b2", 1, 20, true),
            copy("b1", 1, 10, true),
            copy("c", 2, 0, true),
        ];
        let gone = |keep| -> Vec<String> {
            beyond(copies.clone(), keep).iter().map(|c| c.path.display().to_string()).collect()
        };
        assert!(gone(8).is_empty());
        assert_eq!(gone(5), ["b1", "a1", "a2"]);
        assert_eq!(gone(3), ["b1", "a1", "a2", "c", "b2"]);
    }

    #[test]
    fn a_large_file_is_read_back_whole() {
        let dir = temp("large");
        for size in [0usize, 1, 4096, 256 * 1024, 700_001] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            write_checked(&mut &data[..], &dir.join("f"), None).unwrap();
            assert_eq!(fs::read(dir.join("f")).unwrap(), data);
            let mut hash = Hash::new();
            hash.add(&data);
            assert_eq!(hash_on_disk(&dir.join("f")).unwrap(), hash.end());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_checked_write_touches_only_its_own_file() {
        let dir = std::env::temp_dir().join(format!("umbra_checked_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let far = dir.join("departe.txt");
        fs::write(&far, "important").unwrap();
        std::os::windows::fs::symlink_file(&far, dir.join(".f.nou")).unwrap();
        write_checked(&mut &b"date"[..], &dir.join("f"), None).unwrap();
        assert_eq!(fs::read_to_string(&far).unwrap(), "important", "written through a link");
        assert_eq!(fs::read(dir.join("f")).unwrap(), b"date");
        // A name as long as Windows takes has room for the temporary one too.
        let long = dir.join("n".repeat(255));
        write_checked(&mut &b"date"[..], &long, None).unwrap();
        assert_eq!(fs::read(&long).unwrap(), b"date");

        // What an earlier write cut off left behind goes; one still being written stays.
        let left = |id: &str, hours: u64| {
            let file = File::create(dir.join(format!(".{id}.f.nou"))).unwrap();
            file.set_modified(SystemTime::now() - Duration::from_secs(hours * 3600)).unwrap();
        };
        left("0123456789abcdef", 2);
        left("fedcba9876543210", 0);
        write_checked(&mut &b"alte"[..], &dir.join("f"), None).unwrap();
        assert_eq!(fs::read(dir.join("f")).unwrap(), b"alte");
        assert!(!dir.join(".0123456789abcdef.f.nou").exists() && dir.join(".fedcba9876543210.f.nou").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
