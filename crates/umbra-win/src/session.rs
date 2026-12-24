//! Etapa H3: lock the vault when the Windows session is locked (Win+L), when the user is
//! switched, on log-off and before sleep or hibernation. A hidden window on a thread of its
//! own receives the notifications, so the lock does not wait for the application's window.

use crate::error::WinError;
use std::sync::mpsc;
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW,
    TranslateMessage, GWLP_USERDATA, MSG, WM_CLOSE, WM_DESTROY, WNDCLASSW, WS_OVERLAPPED,
};

const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
const WTS_CONSOLE_DISCONNECT: usize = 0x2;
const WTS_REMOTE_DISCONNECT: usize = 0x4;
const WTS_SESSION_LOGOFF: usize = 0x6;
const WTS_SESSION_LOCK: usize = 0x7;
const WM_POWERBROADCAST: u32 = 0x0218;
const PBT_APMSUSPEND: usize = 0x4;

/// Why the session watcher asked for a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// Win+L or the screen saver's lock.
    Locked,
    /// Another user took the console, or a remote session was disconnected.
    UserSwitched,
    /// The user is logging off.
    LogOff,
    /// The computer is going to sleep or hibernate.
    Suspend,
}

impl SessionEvent {
    fn from_message(msg: u32, wparam: usize) -> Option<Self> {
        match (msg, wparam) {
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => Some(Self::Locked),
            (WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT) => {
                Some(Self::UserSwitched)
            }
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF) => Some(Self::LogOff),
            (WM_POWERBROADCAST, PBT_APMSUSPEND) => Some(Self::Suspend),
            _ => None,
        }
    }

    fn message(self) -> (u32, usize) {
        match self {
            Self::Locked => (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK),
            Self::UserSwitched => (WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT),
            Self::LogOff => (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF),
            Self::Suspend => (WM_POWERBROADCAST, PBT_APMSUSPEND),
        }
    }
}

type Handler = Box<dyn Fn(SessionEvent) + Send + 'static>;

/// Receives session and power notifications until dropped.
pub struct SessionWatcher {
    hwnd: HWND,
    thread: Option<JoinHandle<()>>,
}

// The window handle is only used to post messages, which is allowed from any thread.
unsafe impl Send for SessionWatcher {}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if let Some(event) = SessionEvent::from_message(msg, wparam) {
        let handler = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Handler;
        if !handler.is_null() {
            (*handler)(event);
        }
    }
    match msg {
        WM_CLOSE => {
            WTSUnRegisterSessionNotification(hwnd);
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let handler = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Handler;
            if !handler.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(handler));
            }
            PostQuitMessage(0);
            0
        }
        // TRUE for WM_POWERBROADCAST: the suspend goes on; the lock already happened.
        WM_POWERBROADCAST => 1,
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Starts the watcher. `on_event` runs on the watcher's thread: it should wipe the keys
/// (`umbra_crypto::wipe_all_keys`) and wake the application, not touch its window.
pub fn start_session_watcher(
    on_event: impl Fn(SessionEvent) + Send + 'static,
) -> Result<SessionWatcher, WinError> {
    let (tx, rx) = mpsc::channel::<Result<isize, WinError>>();
    let handler: Handler = Box::new(on_event);
    let thread = std::thread::Builder::new()
        .name("umbra-session-watcher".into())
        .spawn(move || unsafe {
            let class = wide("UmbraSessionWatcher");
            let instance = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: instance,
                lpszClassName: class.as_ptr(),
                ..std::mem::zeroed()
            };
            // A second watcher in the same process finds the class registered: that is fine.
            RegisterClassW(&wc);
            // A hidden top-level window (not message-only): only those receive power broadcasts.
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                let _ = tx.send(Err(WinError::Win32 { api: "CreateWindowExW", code: GetLastError() }));
                return;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(Box::new(handler)) as isize);
            if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                let code = GetLastError();
                DestroyWindow(hwnd);
                let _ = tx.send(Err(WinError::Win32 { api: "WTSRegisterSessionNotification", code }));
                return;
            }
            let _ = tx.send(Ok(hwnd as isize));
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })
        .map_err(WinError::Io)?;
    match rx.recv() {
        Ok(Ok(hwnd)) => Ok(SessionWatcher { hwnd: hwnd as HWND, thread: Some(thread) }),
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            let _ = thread.join();
            Err(WinError::Win32 { api: "session watcher thread", code: 0 })
        }
    }
}

impl SessionWatcher {
    /// Delivers `event` as Windows would, through the watcher's window. For tests.
    pub fn simulate(&self, event: SessionEvent) -> bool {
        let (msg, wparam) = event.message();
        unsafe { PostMessageW(self.hwnd, msg, wparam, 0) != 0 }
    }
}

impl Drop for SessionWatcher {
    fn drop(&mut self) {
        unsafe {
            PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
