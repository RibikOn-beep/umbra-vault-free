use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowDisplayAffinity, SetWindowDisplayAffinity,
    WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
};

/// Protects a native Win32 window handle (`HWND`) against screen capture,
/// screenshots, OBS, and remote desktop spying (`WDA_EXCLUDEFROMCAPTURE`).
pub fn set_exclude_from_capture(hwnd_isize: isize, exclude: bool) -> bool {
    if hwnd_isize == 0 {
        return false;
    }
    let hwnd = hwnd_isize as HWND;
    let affinity = if exclude {
        WDA_EXCLUDEFROMCAPTURE
    } else {
        WDA_NONE
    };
    unsafe { SetWindowDisplayAffinity(hwnd, affinity) != 0 }
}

/// Reads back from Windows whether the window is excluded from screen capture now.
pub fn capture_exclusion_active(hwnd_isize: isize) -> bool {
    if hwnd_isize == 0 {
        return false;
    }
    let mut affinity = 0u32;
    unsafe {
        GetWindowDisplayAffinity(hwnd_isize as HWND, &mut affinity) != 0
            && affinity == WDA_EXCLUDEFROMCAPTURE
    }
}
