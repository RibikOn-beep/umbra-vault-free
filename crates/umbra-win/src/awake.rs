//! Long work asked by the window. Windows writes "Not responding" on a window whose thread has
//! not looked at its messages for 5 seconds; here the work runs on another thread while the
//! window's thread waits for it and keeps looking.

use std::time::Duration;
use windows_sys::Win32::UI::WindowsAndMessaging::{PeekMessageW, MSG, PM_NOREMOVE};

const LOOK_EVERY: Duration = Duration::from_millis(5);

/// Runs `work` and returns what it gives. The messages stay queued for the window.
pub fn awake<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let thread = scope.spawn(work);
        wait_until(|| thread.is_finished());
        thread.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Waits until `done`, still answering Windows for this thread's windows.
pub(crate) fn wait_until(done: impl Fn() -> bool) {
    let mut message: MSG = unsafe { std::mem::zeroed() };
    while !done() {
        unsafe { PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_NOREMOVE) };
        std::thread::sleep(LOOK_EVERY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, IsHungAppWindow, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };

    /// A window whose thread does `wait`; whether Windows takes it for hung after 7 seconds.
    fn hung(wait: fn()) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || unsafe {
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let window = CreateWindowExW(
                0, class.as_ptr(), class.as_ptr(), WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 80,
                std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null(),
            );
            let mut message: MSG = std::mem::zeroed();
            PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
            tx.send(window as isize).unwrap();
            wait();
            DestroyWindow(window);
        });
        let window = rx.recv().unwrap();
        std::thread::sleep(Duration::from_secs(7));
        let hung = unsafe { IsHungAppWindow(window as _) } != 0;
        thread.join().unwrap();
        hung
    }

    #[test]
    fn long_work_does_not_leave_the_window_hung() {
        let plain = std::thread::spawn(|| hung(|| std::thread::sleep(Duration::from_secs(8))));
        assert!(!hung(|| awake(|| std::thread::sleep(Duration::from_secs(8)))));
        assert!(plain.join().unwrap(), "without it, Windows takes the window for hung");
        assert_eq!(awake(|| 7), 7);
    }
}
