use crate::error::WinError;
use std::ptr::copy_nonoverlapping;
use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, IsClipboardFormatAvailable,
    OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use zeroize::Zeroize;

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(api: &'static str) -> WinError {
    WinError::Win32 { api, code: unsafe { windows_sys::Win32::Foundation::GetLastError() } }
}

/// Puts `bytes` on the open clipboard under `format`. On failure the memory is freed here; on
/// success it belongs to the clipboard.
unsafe fn set_global_bytes(format: u32, bytes: &[u8]) -> Result<(), WinError> {
    let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
    if hmem.is_null() {
        return Err(last_error("GlobalAlloc"));
    }
    let ptr = GlobalLock(hmem);
    if ptr.is_null() {
        let err = last_error("GlobalLock");
        GlobalFree(hmem);
        return Err(err);
    }
    copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
    GlobalUnlock(hmem);
    if SetClipboardData(format, hmem as HANDLE).is_null() {
        let err = last_error("SetClipboardData");
        // Wipe before freeing: the block holds the secret.
        let ptr = GlobalLock(hmem);
        if !ptr.is_null() {
            std::ptr::write_bytes(ptr.cast::<u8>(), 0, bytes.len());
            GlobalUnlock(hmem);
        }
        GlobalFree(hmem);
        return Err(err);
    }
    Ok(())
}

/// Copies a secret string to the Windows clipboard while setting Windows 10/11 flags
/// that exclude it from Clipboard History (`Win+V`), Cloud Sync, and clipboard monitors.
/// Succeeds only if the clipboard really holds the text afterwards. Returns the clipboard
/// sequence number, so the text is later cleared only if nothing else was copied meanwhile.
pub fn copy_secret_to_clipboard(secret: &str) -> Result<u32, WinError> {
    let mut utf16 = wide_z(secret);
    let byte_len = utf16.len() * 2;
    let bytes_view = unsafe { std::slice::from_raw_parts(utf16.as_ptr().cast::<u8>(), byte_len) };

    let res = unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            utf16.zeroize();
            return Err(WinError::ClipboardBusy);
        }
        let mut r = if EmptyClipboard() == 0 { Err(last_error("EmptyClipboard")) } else { Ok(()) };

        // The exclusion flags go first: monitors told about the change already see them.
        if r.is_ok() {
            for fmt_name in [
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
                "CanUploadToCloudClipboard",
            ] {
                let name_w = wide_z(fmt_name);
                let fmt_id = RegisterClipboardFormatW(name_w.as_ptr());
                r = match fmt_id {
                    0 => Err(last_error("RegisterClipboardFormatW")),
                    _ => set_global_bytes(fmt_id, &0u32.to_le_bytes()),
                };
                if r.is_err() {
                    break;
                }
            }
            // Without them the text would stay in Win+V or go to the cloud: it is not copied.
            if r.is_ok() {
                r = set_global_bytes(CF_UNICODETEXT as u32, bytes_view);
            }
        }
        if r.is_ok() && IsClipboardFormatAvailable(CF_UNICODETEXT as u32) == 0 {
            r = Err(last_error("IsClipboardFormatAvailable"));
        }
        CloseClipboard();
        r
    };

    utf16.zeroize();
    res?;
    // Read after closing: the closing itself changes the number (Windows adds its own formats).
    Ok(unsafe { GetClipboardSequenceNumber() })
}

/// What happened to a secret left on the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardClear {
    /// The clipboard was emptied.
    Cleared,
    /// Something else was copied since; the clipboard was left alone.
    ReplacedByOther,
    /// Another program holds the clipboard open, or emptying it failed: try again.
    Busy,
}

/// Empties the clipboard only if its sequence number still matches `expected_seq`
/// (meaning nothing else has been copied in the meantime).
pub fn clear_clipboard_if_unchanged(expected_seq: u32) -> ClipboardClear {
    unsafe {
        if GetClipboardSequenceNumber() != expected_seq {
            return ClipboardClear::ReplacedByOther;
        }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return ClipboardClear::Busy;
        }
        // Checked again with the clipboard open: nothing can change it now.
        let result = if GetClipboardSequenceNumber() != expected_seq {
            ClipboardClear::ReplacedByOther
        } else if EmptyClipboard() != 0 {
            ClipboardClear::Cleared
        } else {
            ClipboardClear::Busy
        };
        CloseClipboard();
        result
    }
}

/// The text on the clipboard, if there is any (for Ctrl+V when the window missed the Ctrl key).
pub fn read_clipboard_text() -> Option<String> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT as u32) == 0 {
            return None;
        }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let mut out = None;
        let handle = GetClipboardData(CF_UNICODETEXT as u32);
        if !handle.is_null() {
            let ptr = GlobalLock(handle) as *const u16;
            if !ptr.is_null() {
                // Another program may have left out the end mark: never read past the block.
                let block = std::slice::from_raw_parts(ptr, GlobalSize(handle) / 2);
                let text = block.split(|&unit| unit == 0).next().unwrap_or_default();
                out = Some(String::from_utf16_lossy(text));
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        out
    }
}

/// Whether a Ctrl key is held down now, as this window's own messages say.
pub fn ctrl_is_down() -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL};
    unsafe { (GetKeyState(VK_CONTROL as i32) as u16 & 0x8000) != 0 }
}
