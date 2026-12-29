use std::fs;
use umbra_win::{
    apply_process_hardening, is_tpm_available, list_removable_drives, move_file_no_replace,
    replace_file_atomically, LockedSecretBuffer,
};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("umbra_{label}_{}_{}", std::process::id(), nonce));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn locked_buffer_protect_unprotect_roundtrip() {
    let mut buf = LockedSecretBuffer::new(32);
    buf[0..5].copy_from_slice(b"hello");
    assert!(buf.protect());
    // While protected, plaintext should differ from original bytes
    assert_ne!(&buf[0..5], b"hello");
    assert!(buf.unprotect());
    assert_eq!(&buf[0..5], b"hello");
}

#[test]
fn session_watcher_reports_lock_switch_logoff_and_suspend() {
    use std::sync::mpsc;
    use std::time::Duration;
    use umbra_win::{start_session_watcher, SessionEvent};

    let (tx, rx) = mpsc::channel();
    let watcher = start_session_watcher(move |event| {
        let _ = tx.send(event);
    })
    .expect("watcher starts and registers for session notifications");
    for event in [
        SessionEvent::Locked,
        SessionEvent::UserSwitched,
        SessionEvent::LogOff,
        SessionEvent::Suspend,
    ] {
        assert!(watcher.simulate(event));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), event);
    }
    drop(watcher);
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "the watcher stopped");
}

#[test]
fn process_hardening_runs_without_panic() {
    let status = apply_process_hardening();
    // Dynamic code policy should apply cleanly on Windows 10/11
    let _ = status.dynamic_code_blocked;
}

#[test]
fn tpm_and_usb_probes_do_not_crash() {
    let _tpm = is_tpm_available();
    let _drives = list_removable_drives();
}

#[test]
fn no_replace_move_preserves_existing_destination() {
    let dir = unique_temp_dir("no_replace");
    let source = dir.join("staged.tmp");
    let destination = dir.join("vault.dat");
    fs::write(&source, b"new vault").unwrap();
    fs::write(&destination, b"original vault").unwrap();

    assert!(move_file_no_replace(&source, &destination).is_err());
    assert_eq!(fs::read(&source).unwrap(), b"new vault");
    assert_eq!(fs::read(&destination).unwrap(), b"original vault");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn atomic_replace_publishes_staged_file() {
    let dir = unique_temp_dir("atomic_replace");
    let source = dir.join("staged.tmp");
    let destination = dir.join("companion.hwbind");
    fs::write(&source, b"new companion").unwrap();
    fs::write(&destination, b"old companion").unwrap();

    replace_file_atomically(&source, &destination).unwrap();
    assert!(!source.exists());
    assert_eq!(fs::read(&destination).unwrap(), b"new companion");
    fs::remove_dir_all(dir).unwrap();
}

/// Every field for a secret is locked in memory, also when there are many, and one that goes
/// does not unlock another.
#[test]
fn every_secret_buffer_stays_locked_in_memory() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32QueryWorkingSetEx(process: *mut std::ffi::c_void, out: *mut [usize; 2], size: u32) -> i32;
    }
    // Bit 22 of the page's attributes: locked.
    let locked = |b: &LockedSecretBuffer| unsafe {
        let mut page = [b.as_ptr() as usize, 0];
        K32QueryWorkingSetEx(GetCurrentProcess(), &mut page, 16) != 0 && page[1] >> 22 & 1 == 1
    };
    let mut many: Vec<LockedSecretBuffer> = (0..200).map(|_| LockedSecretBuffer::new(4096)).collect();
    let refused = many.iter().filter(|b| !b.is_locked_in_ram()).count();
    assert_eq!(refused, 0, "Windows refused to lock so many");
    assert!(many.iter().all(locked));
    many.truncate(100);
    assert!(many.iter().all(locked), "a buffer that went unlocked another");

    let mut small: Vec<LockedSecretBuffer> = (0..100).map(|_| LockedSecretBuffer::new(16)).collect();
    small.truncate(50);
    assert!(small.iter().all(locked), "a small buffer that went unlocked another");
}
