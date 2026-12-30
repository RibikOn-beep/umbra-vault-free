//! Etapa H2 acceptance: a low-level keyboard hook on the ordinary desktop (what a generic
//! keylogger uses) sees keys typed there, and sees nothing while a password is typed on the
//! secure desktop. The keys still reach the secure entry window.
//!
//! The test switches the screen to the secure desktop for a moment, so it runs only with
//! `UMBRA_SECURE_DESKTOP_TEST=1`.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use umbra_win::secure_desktop::{prompt_with_hook, PromptOutcome, PromptRequest};
use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::StationsAndDesktops::{GetThreadDesktop, OpenInputDesktop, SetThreadDesktop};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
    VK_F24, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, GetWindowThreadProcessId, PostThreadMessageW, SetWindowsHookExW,
    UnhookWindowsHookEx, MSG, WH_KEYBOARD_LL, WM_QUIT,
};

static HOOKED_KEYS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        HOOKED_KEYS.fetch_add(1, Ordering::SeqCst);
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

/// A keylogger on the ordinary desktop: a thread with a low-level keyboard hook.
fn start_keylogger() -> (u32, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || unsafe {
        let h = SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook), GetModuleHandleW(std::ptr::null()), 0);
        assert!(!h.is_null(), "the test hook could not be installed");
        tx.send(GetCurrentThreadId()).unwrap();
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
        UnhookWindowsHookEx(h);
    });
    (rx.recv().unwrap(), thread)
}

fn key(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 },
        },
    }
}

fn send(inputs: &[INPUT]) {
    let sent = unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32) };
    assert_eq!(sent as usize, inputs.len(), "SendInput");
}

/// Types `text` and Enter from a thread placed on the desktop of the entry window. Only this
/// process has a handle to it: asking Windows for the desktop in front, as a spy would, fails.
fn type_beside(window: isize, text: &str) {
    let text = text.to_owned();
    std::thread::spawn(move || unsafe {
        let spied = OpenInputDesktop(0, 0, 0x0001);
        assert!(spied.is_null(), "another program could open the secure desktop");
        let desk = GetThreadDesktop(GetWindowThreadProcessId(window as _, std::ptr::null_mut()));
        assert!(!desk.is_null(), "GetThreadDesktop");
        assert!(SetThreadDesktop(desk) != 0, "SetThreadDesktop");
        std::thread::sleep(Duration::from_millis(300));
        let mut inputs = Vec::new();
        for u in text.encode_utf16() {
            inputs.push(key(0, u, KEYEVENTF_UNICODE));
            inputs.push(key(0, u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
        }
        inputs.push(key(VK_RETURN, 0, 0));
        inputs.push(key(VK_RETURN, 0, KEYEVENTF_KEYUP));
        send(&inputs);
    })
    .join()
    .unwrap();
}

#[test]
fn keylogger_on_the_ordinary_desktop_misses_keys_typed_on_the_secure_desktop() {
    if std::env::var("UMBRA_SECURE_DESKTOP_TEST").as_deref() != Ok("1") {
        eprintln!("skipped: set UMBRA_SECURE_DESKTOP_TEST=1 (switches the screen for a moment)");
        return;
    }
    let (logger_thread, logger) = start_keylogger();
    std::thread::sleep(Duration::from_millis(300));

    // Control: the hook works. F24 press and release, a key no application uses.
    send(&[key(VK_F24, 0, 0), key(VK_F24, 0, KEYEVENTF_KEYUP)]);
    std::thread::sleep(Duration::from_millis(300));
    let seen_on_ordinary = HOOKED_KEYS.swap(0, Ordering::SeqCst);
    assert!(seen_on_ordinary >= 2, "the test keylogger saw {seen_on_ordinary} keys on the ordinary desktop");

    let request = PromptRequest {
        title: "Test UmbraVault".into(),
        message: "Test automat: tastele sunt trimise de test.".into(),
        confirm: false,
        idle_timeout: Duration::from_secs(20),
    };
    let outcome = prompt_with_hook(&request, |window| type_beside(window, "parolă-test-7"))
        .expect("the secure desktop works on this computer");
    std::thread::sleep(Duration::from_millis(300));
    let seen_on_secure = HOOKED_KEYS.load(Ordering::SeqCst);

    unsafe {
        PostThreadMessageW(logger_thread, WM_QUIT, 0, 0);
    }
    logger.join().unwrap();

    match outcome {
        PromptOutcome::Entered(secret) => assert_eq!(secret.as_bytes(), "parolă-test-7".as_bytes()),
        _ => panic!("the typed password did not reach the secure entry window"),
    }
    assert_eq!(seen_on_secure, 0, "the keylogger saw keys typed on the secure desktop");
}
