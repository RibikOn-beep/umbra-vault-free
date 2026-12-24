//! Etapa F / H4: the process protections are really in force, as another program meets them,
//! in its own test binary, since the protections stay on
//! for the whole process.

use std::process::Command;
use umbra_win::{
    apply_process_hardening, apply_signed_images_only, debugger_attached, mitigation_status,
    process_memory_closed, process_memory_closed_for, restrict_process_access,
};

const TARGET_ENV: &str = "UMBRA_H4_TARGET";

/// Child helper: exits 0 when it may not read the memory of the process named in the
/// environment, 3 when it may. Does nothing in a normal test run.
#[test]
fn helper_try_to_read_another_process() {
    let Ok(pid) = std::env::var(TARGET_ENV) else {
        return;
    };
    let pid: u32 = pid.parse().unwrap();
    std::process::exit(if process_memory_closed_for(pid) { 0 } else { 3 });
}

#[test]
fn another_program_cannot_read_umbra_memory() {
    assert!(!debugger_attached());
    // The measurement works: before the access list, reading is allowed.
    assert!(!process_memory_closed(), "before the list, the process can be read");

    assert!(restrict_process_access(), "Windows accepts the access list");
    assert!(process_memory_closed(), "the check refuses reading after the list");

    // A real second process of the same user.
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "helper_try_to_read_another_process", "--nocapture"])
        .env(TARGET_ENV, std::process::id().to_string())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0), "another process could read Umbra's memory");
}

#[test]
fn mitigations_are_read_back_from_windows() {
    let applied = apply_process_hardening();
    assert!(applied.dynamic_code_blocked);
    assert!(applied.extension_points_blocked);
    assert!(applied.unsafe_images_blocked);
    assert!(apply_signed_images_only());

    let status = mitigation_status();
    assert!(status.dynamic_code_blocked);
    assert!(status.extension_points_blocked);
    assert!(status.unsafe_images_blocked);
    assert!(status.signed_images_only);
}

/// Romanian text saved with the wrong encoding shows broken diacritics in the app. Every source
/// file of the workspace is checked for the marks such a double encoding leaves.
#[test]
fn no_source_file_has_double_encoded_romanian_text() {
    // ș, ț, ă, î, â read as Windows-1252 and saved again as UTF-8.
    let marks = ["\u{c8}\u{2122}", "\u{c8}\u{161}", "\u{c4}\u{192}", "\u{c3}\u{ae}", "\u{c3}\u{a2}"];
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut stack = vec![crates];
    let mut bad = Vec::new();
    while let Some(dir) = stack.pop() {
        for item in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = item.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if marks.iter().any(|m| text.contains(m)) {
                    bad.push(path.display().to_string());
                }
            }
        }
    }
    assert!(bad.is_empty(), "text with broken diacritics in: {bad:?}");
}
