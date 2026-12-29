//! The clipboard, on a window station made for these tests: it has a clipboard of its own, so
//! the one of the person at the computer is not touched. Windows gives the same station to every
//! process that asks for one without a name, so there is one test, which does one thing at a time.

use umbra_win::{clear_clipboard_if_unchanged, copy_secret_to_clipboard, read_clipboard_text, ClipboardClear};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::StationsAndDesktops::{CreateDesktopW, CreateWindowStationW, SetProcessWindowStation, SetThreadDesktop};
use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, HWND_MESSAGE};

const TEXT: u32 = 13;

/// Moves this process to the other station, with nothing on its clipboard.
fn own_station() {
    unsafe {
        let station = CreateWindowStationW(std::ptr::null(), 0, 0x37F, std::ptr::null());
        assert!(!station.is_null(), "{}", std::io::Error::last_os_error());
        assert_ne!(SetProcessWindowStation(station), 0);
        assert_ne!(OpenClipboard(std::ptr::null_mut()), 0);
        EmptyClipboard();
        CloseClipboard();
    }
    assert_eq!(read_clipboard_text(), None);
}

/// Puts these characters on the clipboard as they are, with no end mark added.
fn put_raw(text: &[u16]) -> (u32, u32) {
    unsafe {
        assert_ne!(OpenClipboard(std::ptr::null_mut()), 0);
        EmptyClipboard();
        let block = GlobalAlloc(GMEM_MOVEABLE, text.len() * 2);
        std::ptr::copy_nonoverlapping(text.as_ptr(), GlobalLock(block).cast(), text.len());
        GlobalUnlock(block);
        assert!(!SetClipboardData(TEXT, block).is_null());
        let open = GetClipboardSequenceNumber();
        CloseClipboard();
        (open, GetClipboardSequenceNumber())
    }
}

#[test]
fn the_clipboard_holds_a_secret_only_as_long_as_it_must() {
    own_station();

    let seq = copy_secret_to_clipboard("secret-de-test").unwrap();
    assert_eq!(read_clipboard_text().as_deref(), Some("secret-de-test"));
    for name in ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        assert_ne!(unsafe { IsClipboardFormatAvailable(RegisterClipboardFormatW(wide.as_ptr())) }, 0, "{name}");
    }
    assert_eq!(clear_clipboard_if_unchanged(seq), ClipboardClear::Cleared);
    assert_eq!(read_clipboard_text(), None);

    let first = copy_secret_to_clipboard("primul").unwrap();
    copy_secret_to_clipboard("altceva copiat de utilizator").unwrap();
    assert_eq!(clear_clipboard_if_unchanged(first), ClipboardClear::ReplacedByOther);

    // Held open by another program: said, and the text can still be removed later.
    let seq = copy_secret_to_clipboard("ramas").unwrap();
    let (held, wait) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
    let desktop = unsafe {
        let name: Vec<u16> = "proba".encode_utf16().chain(Some(0)).collect();
        CreateDesktopW(name.as_ptr(), std::ptr::null(), std::ptr::null(), 0, 0x000F_01FF, std::ptr::null()) as usize
    };
    assert_ne!(desktop, 0, "{}", std::io::Error::last_os_error());
    let other = std::thread::spawn(move || {
        assert_ne!(unsafe { SetThreadDesktop(desktop as _) }, 0);
        // With a window of its own, as programs do: Windows lets in anyone beside an owner without one.
        let class: Vec<u16> = "STATIC".encode_utf16().chain(Some(0)).collect();
        let window = unsafe {
            CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 0, 0, HWND_MESSAGE, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null())
        };
        assert!(!window.is_null(), "{}", std::io::Error::last_os_error());
        assert_ne!(unsafe { OpenClipboard(window) }, 0);
        held.0.send(()).unwrap();
        let _ = wait.1.recv();
        unsafe { CloseClipboard() };
    });
    held.1.recv().unwrap();
    assert_eq!(clear_clipboard_if_unchanged(seq), ClipboardClear::Busy);
    assert!(copy_secret_to_clipboard("x").is_err());
    drop(wait.0);
    other.join().unwrap();
    assert_eq!(clear_clipboard_if_unchanged(seq), ClipboardClear::Cleared);

    // A text without its end mark is read only as far as its block goes.
    let numbers = put_raw(&[b'a' as u16; 8]);
    println!("sequence number: {} with the clipboard open, {} after", numbers.0, numbers.1);
    let read = read_clipboard_text().unwrap();
    assert!(read.chars().all(|c| c == 'a') && read.len() <= 8, "{read:?}");
}
