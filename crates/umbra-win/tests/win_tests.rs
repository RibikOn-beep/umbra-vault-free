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

/// Etapa C: the clipboard is emptied only while it still holds what was copied, and each
/// outcome is reported. Uses the real clipboard, so it runs only with UMBRA_CLIPBOARD_TEST=1.
#[test]
fn clipboard_is_cleared_only_while_it_holds_the_secret() {
    use umbra_win::{clear_clipboard_if_unchanged, copy_secret_to_clipboard, ClipboardClear};
    if std::env::var("UMBRA_CLIPBOARD_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set UMBRA_CLIPBOARD_TEST=1 (empties the clipboard)");
        return;
    }
    let seq = copy_secret_to_clipboard("secret-de-test").unwrap();
    assert_eq!(clear_clipboard_if_unchanged(seq), ClipboardClear::Cleared);

    let first = copy_secret_to_clipboard("primul").unwrap();
    let _second = copy_secret_to_clipboard("altceva copiat de utilizator").unwrap();
    assert_eq!(clear_clipboard_if_unchanged(first), ClipboardClear::ReplacedByOther);
}
