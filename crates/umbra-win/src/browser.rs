//! Opening an entry's web address in the default browser.
//!
//! An address may come from an import, so it is checked first: only `http` and `https`, with a
//! plain host. Other kinds of address (`file:`, `ms-msdt:`, `search-ms:` and the like) can start
//! programs in Windows and are refused.
//!
//! The browser is started through a separate `explorer.exe`, not through the Shell inside Umbra:
//! the Shell would load other programs' extensions into Umbra's process. Only the address leaves
//! Umbra; no handle is inherited.

use crate::error::WinError;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

const MAX_ADDRESS: usize = 2048;

/// The address as it will be opened, or `None` when it may not be opened. Without a scheme,
/// `https://` is assumed (`www.site.ro`).
pub fn web_address(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() || url.len() > MAX_ADDRESS {
        return None;
    }
    // Nothing that could end the argument or hide part of the address.
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\\' | '<' | '>' | '^' | '`'))
    {
        return None;
    }
    let lower = url.to_ascii_lowercase();
    let (scheme, rest) = if let Some(rest) = lower.strip_prefix("https://") {
        ("https://", &url[url.len() - rest.len()..])
    } else if let Some(rest) = lower.strip_prefix("http://") {
        ("http://", &url[url.len() - rest.len()..])
    } else if lower.contains(':') && !lower.contains('.') {
        return None;
    } else if lower.split(['/', '?', '#']).next().is_some_and(|h| h.contains(':')) {
        // A scheme of another kind (`file:`, `ms-msdt:`) or a port with no scheme.
        let head = lower.split(['/', '?', '#']).next().unwrap_or_default();
        let after = head.rsplit(':').next().unwrap_or_default();
        if after.is_empty() || !after.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        ("https://", url)
    } else {
        ("https://", url)
    };
    let host_part = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // `user@` before the host hides the real site (`https://bank.ro@other.com`).
    if host_part.is_empty() || host_part.contains('@') {
        return None;
    }
    let port = |p: &str| p.chars().all(|c| c.is_ascii_digit());
    let good = if let Some(rest) = host_part.strip_prefix('[') {
        rest.split_once(']').is_some_and(|(ip, after)| {
            ip.parse::<std::net::Ipv6Addr>().is_ok() && (after.is_empty() || after.strip_prefix(':').is_some_and(port))
        })
    } else {
        let (host, after) = host_part.split_once(':').unwrap_or((host_part, ""));
        !host.is_empty() && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-')) && port(after)
    };
    if !good {
        return None;
    }
    // Explorer reads commas as separators of its own switches.
    Some(format!("{scheme}{}", rest.replace(',', "%2C")))
}

/// Opens a checked address in the default browser. Refuses any other.
pub fn open_in_browser(url: &str) -> Result<(), WinError> {
    let address = web_address(url).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            t!("adresa nu e o pagină web (http sau https) și nu se deschide"),
        )
    })?;
    start_explorer(&address)
}

/// Shows a folder in a window of Explorer, in front of Umbra.
pub fn open_folder(folder: &std::path::Path) -> Result<(), WinError> {
    if !folder.is_dir() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, t!("dosarul nu mai există")).into());
    }
    let text = folder.display().to_string();
    // A comma or a quote would be read by Explorer as the end of the path.
    if text.contains(['"', ',']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            t!("numele dosarului are o virgulă sau ghilimele, pe care Explorer nu le primește"),
        )
        .into());
    }
    start_explorer(&text)
}

fn start_explorer(argument: &str) -> Result<(), WinError> {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    start(&std::path::Path::new(&windows).join("explorer.exe"), argument)
}

/// Starts `<program> "<argument>"`, with no handle inherited. The window it opens may come in
/// front: Windows keeps it behind the window in use unless that program allows it.
fn start(program: &std::path::Path, argument: &str) -> Result<(), WinError> {
    // SAFETY: no pointers.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    let wide = |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
    let application = wide(program.as_os_str());
    let mut command = wide(
        format!("\"{}\" \"{argument}\"", program.display()).as_ref(),
    );
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let started = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut info,
        )
    };
    if started == 0 {
        return Err(std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32).into());
    }
    unsafe {
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::web_address;

    #[test]
    fn web_pages_open() {
        assert_eq!(web_address("https://www.site.ro").as_deref(), Some("https://www.site.ro"));
        assert_eq!(web_address(" HTTP://a.ro/x?y=1#z ").as_deref(), Some("http://a.ro/x?y=1#z"));
        assert_eq!(web_address("www.site.ro/login").as_deref(), Some("https://www.site.ro/login"));
        assert_eq!(web_address("https://a.ro:8443/p").as_deref(), Some("https://a.ro:8443/p"));
        assert_eq!(web_address("https://a.ro/x,y").as_deref(), Some("https://a.ro/x%2Cy"));
        assert_eq!(web_address("https://bancă.ro").as_deref(), Some("https://bancă.ro"));
        assert_eq!(web_address("http://[::1]:8080/x").as_deref(), Some("http://[::1]:8080/x"));
        assert_eq!(web_address("http://[fe80::1]").as_deref(), Some("http://[fe80::1]"));
    }

    #[test]
    fn other_addresses_are_refused() {
        for bad in [
            "",
            "file:///C:/Windows/System32/calc.exe",
            "ms-msdt:/id PCWDiagnostic",
            "search-ms:query=x",
            "javascript:alert(1)",
            "https://bank.ro@evil.com",
            "https://a.ro\" --x",
            "https://a.ro x",
            "https://",
            "http:///x",
            "\\\\server\\share",
            "C:\\Windows\\notepad.exe",
            "a.ro:evil",
            "https://a.\nro",
            "https://a.ro/^x",
            "https://bank.ro:evil:443",
            "https://a:b:443/x",
            "https://[a.ro",
            "https://a]b.ro",
            "https://[bank.ro]",
        ] {
            assert!(web_address(bad).is_none(), "{bad:?} must be refused");
        }
    }
}
