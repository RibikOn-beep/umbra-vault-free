//! Etapa H2: secrets typed on a separate Windows desktop, created by Umbra only for the time of
//! the entry. Keyboard hooks, key-state polling and screen captures running on the ordinary
//! desktop do not see what happens there.
//!
//! The entry window is plain Win32, not egui and not the standard EDIT control (which keeps its
//! own copy of the text): characters arrive through `WM_CHAR` straight into a buffer locked in
//! RAM, are shown only as dots, and there is no undo history and no clipboard.

use crate::error::WinError;
use crate::memory::LockedSecretBuffer;
use std::sync::mpsc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontIndirectW,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, GetDC,
    InvalidateRect, ReleaseDC, SelectObject, SetBkMode, SetStretchBltMode, SetTextColor,
    StretchDIBits, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, HALFTONE, HBITMAP, HDC, HGDIOBJ,
    LOGFONTW, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, OpenInputDesktop, SetThreadDesktop, SwitchDesktop, HDESK,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, GetKeyboardLayout, SetFocus, VK_CAPITAL,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, PostMessageW, PostQuitMessage,
    RegisterClassW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, ShowWindow,
    TranslateMessage, GWLP_USERDATA, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN, SM_REMOTESESSION,
    SW_SHOW, WM_CHAR, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_PAINT,
    WM_TIMER, WNDCLASSW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};

/// Longest secret accepted, in bytes of UTF-8.
const MAX_SECRET: usize = 1024;
/// Every access right on a desktop object (DESKTOP_* rights plus the standard ones).
const DESKTOP_ALL: u32 = 0x000F_01FF;
const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
/// Umbra's colours (Assets/tema.jpeg): background, panel, accent, lines, text.
const BG: (u8, u8, u8) = (0x0D, 0x11, 0x17);
const PANEL: (u8, u8, u8) = (0x14, 0x1B, 0x26);
const ACCENT: (u8, u8, u8) = (0x00, 0xE5, 0xFF);
const LINE: (u8, u8, u8) = (0x38, 0x45, 0x56);
const TEXT: (u8, u8, u8) = (0xF0, 0xF4, 0xF8);
/// Opacity of the watermark on the secure screen, out of 255 (about 12%, as in the window).
const WATERMARK_ALPHA: u32 = 31;

/// The logo drawn faintly behind the entry panel: a square of RGBA pixels, set once by the
/// application (`set_watermark`).
static WATERMARK: std::sync::OnceLock<(u32, Vec<u8>)> = std::sync::OnceLock::new();

/// Sets the logo shown faintly on the secure screen: `side`×`side` RGBA pixels, not
/// premultiplied. Later calls are ignored.
pub fn set_watermark(side: u32, rgba: &[u8]) {
    if side > 0 && rgba.len() == (side * side * 4) as usize {
        let _ = WATERMARK.set((side, rgba.to_vec()));
    }
}

fn c(color: (u8, u8, u8)) -> u32 {
    rgb(color.0, color.1, color.2)
}
const TIMER_ID: usize = 1;

/// What to ask on the secure desktop.
#[derive(Clone)]
pub struct PromptRequest {
    pub title: String,
    pub message: String,
    /// Ask a second time and accept only the same text (new passwords).
    pub confirm: bool,
    /// The entry is cancelled after this long without a key press.
    pub idle_timeout: Duration,
}

/// A secret typed on the secure desktop. Held in a buffer locked in RAM, wiped on drop.
pub struct SecretInput {
    buf: LockedSecretBuffer,
    len: usize,
}

impl SecretInput {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

pub enum PromptOutcome {
    Entered(SecretInput),
    Cancelled,
    TimedOut,
}

/// Text entry kept outside any `String`: UTF-8 bytes in a locked buffer, plus the byte length
/// of each character so Backspace removes a whole character.
struct Entry {
    buf: LockedSecretBuffer,
    len: usize,
    char_lens: Vec<u8>,
    high_surrogate: Option<u16>,
}

impl Entry {
    fn new() -> Self {
        Self { buf: LockedSecretBuffer::new(MAX_SECRET), len: 0, char_lens: Vec::new(), high_surrogate: None }
    }

    /// Adds one UTF-16 unit from `WM_CHAR`. Returns whether the text changed.
    fn push_utf16(&mut self, unit: u16) -> bool {
        let c = match unit {
            0xD800..=0xDBFF => {
                self.high_surrogate = Some(unit);
                return false;
            }
            0xDC00..=0xDFFF => match self.high_surrogate.take() {
                Some(high) => {
                    let code = 0x10000 + (((high as u32) - 0xD800) << 10) + ((unit as u32) - 0xDC00);
                    char::from_u32(code)
                }
                None => None,
            },
            _ => {
                self.high_surrogate = None;
                char::from_u32(unit as u32)
            }
        };
        let Some(c) = c else {
            return false;
        };
        let mut tmp = [0u8; 4];
        let encoded = c.encode_utf8(&mut tmp).len();
        if self.len + encoded > MAX_SECRET {
            tmp.iter_mut().for_each(|b| *b = 0);
            return false;
        }
        self.buf[self.len..self.len + encoded].copy_from_slice(&tmp[..encoded]);
        tmp.iter_mut().for_each(|b| *b = 0);
        self.len += encoded;
        self.char_lens.push(encoded as u8);
        true
    }

    fn backspace(&mut self) -> bool {
        match self.char_lens.pop() {
            Some(n) => {
                let n = n as usize;
                self.buf[self.len - n..self.len].iter_mut().for_each(|b| *b = 0);
                self.len -= n;
                true
            }
            None => false,
        }
    }

    fn clear(&mut self) {
        self.buf[..self.len].iter_mut().for_each(|b| *b = 0);
        self.len = 0;
        self.char_lens.clear();
        self.high_surrogate = None;
    }

    fn chars(&self) -> usize {
        self.char_lens.len()
    }

    fn same_as(&self, other: &Entry) -> bool {
        self.len == other.len && self.buf[..self.len].ct_eq(&other.buf[..other.len]).unwrap_u8() == 1
    }

    fn into_secret(mut self) -> SecretInput {
        // Locked buffers do not move their pages: hand over this one, empty a fresh one.
        let buf = std::mem::replace(&mut self.buf, LockedSecretBuffer::new(16));
        SecretInput { buf, len: self.len }
    }
}

/// Why the secure desktop cannot be used here, if it cannot.
pub fn secure_desktop_unavailable_reason() -> Option<&'static str> {
    if unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0 {
        return Some(t!("sesiune Remote Desktop"));
    }
    None
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn rgb(r: u8, g: u8, b: u8) -> u32 {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

/// The ordinary desktop while a secure entry is shown, for the crash handler below.
static ORIGINAL_DESKTOP: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// Last resort if the process crashes while the secure desktop is in front: Windows would leave
/// the user on it, with nothing on screen to get back. Installed only during an entry; it
/// switches back on the exceptions that end a Rust process and lets the crash continue.
unsafe extern "system" fn crash_switch_back(info: *mut EXCEPTION_POINTERS) -> i32 {
    const FATAL: [u32; 4] = [0xC000_0005, 0xC000_00FD, 0xC000_0409, 0xC000_041D];
    let code = if info.is_null() || (*info).ExceptionRecord.is_null() {
        0
    } else {
        (*(*info).ExceptionRecord).ExceptionCode as u32
    };
    if FATAL.contains(&code) {
        let original = ORIGINAL_DESKTOP.load(std::sync::atomic::Ordering::SeqCst);
        if original != 0 {
            SwitchDesktop(original as HDESK);
        }
    }
    0 // EXCEPTION_CONTINUE_SEARCH
}

/// Switches back to the ordinary desktop and closes the secure one, whatever happened.
struct DesktopGuard {
    original: HDESK,
    secure: HDESK,
    switched: bool,
    crash_handler: *mut core::ffi::c_void,
}

impl Drop for DesktopGuard {
    fn drop(&mut self) {
        unsafe {
            if self.switched {
                SwitchDesktop(self.original);
            }
            ORIGINAL_DESKTOP.store(0, std::sync::atomic::Ordering::SeqCst);
            if !self.crash_handler.is_null() {
                RemoveVectoredExceptionHandler(self.crash_handler);
            }
            if !self.secure.is_null() {
                CloseDesktop(self.secure);
            }
            if !self.original.is_null() {
                CloseDesktop(self.original);
            }
        }
    }
}

/// The secure screen's background: Umbra's dark colour with the logo faint in the middle, the
/// same as in the application's window. Nothing of the ordinary desktop is copied.
fn paint_background(w: i32, h: i32) -> isize {
    unsafe {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return 0;
        }
        let mem = CreateCompatibleDC(screen);
        let bmp = CreateCompatibleBitmap(screen, w, h);
        let old = SelectObject(mem, bmp as HGDIOBJ);
        let all = RECT { left: 0, top: 0, right: w, bottom: h };
        let bg = CreateSolidBrush(c(BG));
        FillRect(mem, &all, bg);
        DeleteObject(bg as HGDIOBJ);

        if let Some((side, rgba)) = WATERMARK.get() {
            // The logo mixed with the background at its own size, then stretched: its edge is
            // the background itself, so no seam shows.
            let side_px = *side as usize;
            let mut bgra = vec![0u8; side_px * side_px * 4];
            for (src, dst) in rgba.chunks_exact(4).zip(bgra.chunks_exact_mut(4)) {
                let a = src[3] as u32 * WATERMARK_ALPHA / 255;
                let mix = |fg: u8, back: u8| ((fg as u32 * a + back as u32 * (255 - a)) / 255) as u8;
                dst[0] = mix(src[2], BG.2);
                dst[1] = mix(src[1], BG.1);
                dst[2] = mix(src[0], BG.0);
            }
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: *side as i32,
                biHeight: -(*side as i32), // top-down rows
                biPlanes: 1,
                biBitCount: 32,
                ..std::mem::zeroed()
            };
            let target = (w.min(h) as f32 * 0.7) as i32;
            SetStretchBltMode(mem, HALFTONE);
            StretchDIBits(
                mem,
                (w - target) / 2,
                (h - target) / 2,
                target,
                target,
                0,
                0,
                *side as i32,
                *side as i32,
                bgra.as_ptr().cast(),
                &info,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        }
        SelectObject(mem, old);
        DeleteDC(mem);
        ReleaseDC(std::ptr::null_mut(), screen);
        bmp as isize
    }
}

struct Dialog {
    req: PromptRequest,
    first: Entry,
    second: Entry,
    stage: u8,
    error: Option<&'static str>,
    outcome: Option<PromptOutcome>,
    idle_secs: u64,
    background: isize,
    ok_rect: RECT,
    cancel_rect: RECT,
}

impl Dialog {
    fn current(&mut self) -> &mut Entry {
        if self.stage == 0 {
            &mut self.first
        } else {
            &mut self.second
        }
    }

    fn submit(&mut self) {
        if self.current().chars() == 0 {
            self.error = Some(t!("Scrie parola, apoi apasă Enter."));
            return;
        }
        if self.req.confirm && self.stage == 0 {
            self.stage = 1;
            self.error = None;
            return;
        }
        if self.req.confirm && !self.first.same_as(&self.second) {
            self.first.clear();
            self.second.clear();
            self.stage = 0;
            self.error = Some(t!("Parolele nu coincid. Scrie-o din nou."));
            return;
        }
        let first = std::mem::replace(&mut self.first, Entry::new());
        self.second.clear();
        self.outcome = Some(PromptOutcome::Entered(first.into_secret()));
    }
}

fn keyboard_layout_name() -> String {
    let lang = unsafe { GetKeyboardLayout(0) } as usize & 0xFFFF;
    match lang {
        0x0418 => "RO".into(),
        0x0409 => "EN-US".into(),
        0x0809 => "EN-GB".into(),
        0x0407 => "DE".into(),
        0x040C => "FR".into(),
        0x0410 => "IT".into(),
        0x0C0A | 0x040A => "ES".into(),
        other => format!("0x{other:04X}"),
    }
}

fn font(height: i32, bold: bool) -> HGDIOBJ {
    let mut lf: LOGFONTW = unsafe { std::mem::zeroed() };
    lf.lfHeight = -height;
    lf.lfWeight = if bold { 700 } else { 400 };
    lf.lfQuality = 5 as _; // CLEARTYPE_QUALITY
    for (dst, src) in lf.lfFaceName.iter_mut().zip("Segoe UI".encode_utf16()) {
        *dst = src;
    }
    unsafe { CreateFontIndirectW(&lf) as HGDIOBJ }
}

/// Draws s. An empty string is skipped: DrawTextW reads its buffer even for a length of 0,
/// and an empty Vec has no buffer behind its pointer.
unsafe fn text(hdc: HDC, s: &str, rect: &mut RECT, fmt: u32) {
    if s.is_empty() {
        return;
    }
    let mut w: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    DrawTextW(hdc, w.as_mut_ptr(), (w.len() - 1) as i32, rect, fmt as _);
}

unsafe fn paint(hwnd: HWND, d: &mut Dialog) {
    const DT_LEFT_WRAP: u32 = 0x0010; // DT_WORDBREAK
    const DT_CALCRECT: u32 = 0x0400;
    /// Where the note at the bottom starts: under the buttons (which end at 318).
    const NOTE_TOP: i32 = 336;
    const DT_CENTER_ONE: u32 = 0x0001 | 0x0004 | 0x0020; // DT_CENTER | DT_VCENTER | DT_SINGLELINE
    const DT_LEFT_ONE: u32 = 0x0004 | 0x0020; // DT_VCENTER | DT_SINGLELINE
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut client);
    let (w, h) = (client.right, client.bottom);

    // Draw into a memory bitmap, then copy once: no flicker.
    let mem = CreateCompatibleDC(hdc);
    let canvas = CreateCompatibleBitmap(hdc, w, h);
    let old_canvas = SelectObject(mem, canvas as HGDIOBJ);
    if d.background != 0 {
        let src = CreateCompatibleDC(hdc);
        let old = SelectObject(src, d.background as HGDIOBJ);
        BitBlt(mem, 0, 0, w, h, src, 0, 0, SRCCOPY);
        SelectObject(src, old);
        DeleteDC(src);
    } else {
        let bg = CreateSolidBrush(c(BG));
        FillRect(mem, &client, bg);
        DeleteObject(bg as HGDIOBJ);
    }

    // The note at the bottom is measured first: the panel grows to hold all its lines.
    let left = d.req.idle_timeout.as_secs().saturating_sub(d.idle_secs);
    let note = tf!("Ecran securizat UmbraVault: tastele nu ajung la programele de pe desktopul obișnuit. Se închide singur în {left} s fără activitate.");
    let pw = 680;
    let note_height = {
        let f = font(17, false);
        let old = SelectObject(mem, f);
        let mut r = RECT { left: 0, top: 0, right: pw - 56, bottom: 0 };
        let mut wide_note: Vec<u16> = note.encode_utf16().chain(std::iter::once(0)).collect();
        DrawTextW(mem, wide_note.as_mut_ptr(), (wide_note.len() - 1) as i32, &mut r, (DT_LEFT_WRAP | DT_CALCRECT) as _);
        SelectObject(mem, old);
        DeleteObject(f);
        r.bottom.max(20)
    };
    let ph = NOTE_TOP + note_height + 20;
    let panel = RECT { left: (w - pw) / 2, top: (h - ph) / 2, right: (w + pw) / 2, bottom: (h + ph) / 2 };
    let fill = CreateSolidBrush(c(PANEL));
    FillRect(mem, &panel, fill);
    DeleteObject(fill as HGDIOBJ);
    let border = CreateSolidBrush(c(ACCENT));
    FrameRect(mem, &panel, border);
    let inner = RECT { left: panel.left + 1, top: panel.top + 1, right: panel.right - 1, bottom: panel.bottom - 1 };
    FrameRect(mem, &inner, border);
    DeleteObject(border as HGDIOBJ);

    SetBkMode(mem, 1 as _); // TRANSPARENT
    let title_font = font(26, true);
    let body_font = font(17, false);
    let dots_font = font(26, true);
    let old_font = SelectObject(mem, title_font);
    let x0 = panel.left + 28;
    let x1 = panel.right - 28;

    SetTextColor(mem, c(TEXT));
    let mut r = RECT { left: x0, top: panel.top + 22, right: x1, bottom: panel.top + 60 };
    text(mem, &d.req.title, &mut r, DT_LEFT_ONE);

    SelectObject(mem, body_font);
    SetTextColor(mem, rgb(160, 172, 188));
    let mut r = RECT { left: x0, top: panel.top + 64, right: x1, bottom: panel.top + 130 };
    text(mem, &d.req.message, &mut r, DT_LEFT_WRAP);

    let label = if d.req.confirm && d.stage == 1 { t!("Scrie parola încă o dată:") } else { t!("Parola:") };
    SetTextColor(mem, c(TEXT));
    let mut r = RECT { left: x0, top: panel.top + 136, right: x1, bottom: panel.top + 160 };
    text(mem, label, &mut r, DT_LEFT_ONE);

    let field = RECT { left: x0, top: panel.top + 164, right: x1, bottom: panel.top + 210 };
    let field_fill = CreateSolidBrush(c(BG));
    FillRect(mem, &field, field_fill);
    DeleteObject(field_fill as HGDIOBJ);
    let field_border = CreateSolidBrush(c(LINE));
    FrameRect(mem, &field, field_border);
    DeleteObject(field_border as HGDIOBJ);
    let n = d.current().chars();
    let dots: String = if n > 40 { format!("{}…", "●".repeat(40)) } else { "●".repeat(n) };
    SelectObject(mem, dots_font);
    SetTextColor(mem, c(ACCENT));
    let mut r = RECT { left: field.left + 12, ..field };
    text(mem, &dots, &mut r, DT_LEFT_ONE);

    SelectObject(mem, body_font);
    let caps = (GetKeyState(VK_CAPITAL as i32) & 1) != 0;
    let mut r = RECT { left: x0, top: panel.top + 216, right: x1, bottom: panel.top + 240 };
    if caps {
        SetTextColor(mem, rgb(255, 92, 92));
        text(mem, &tf!("CAPS LOCK ACTIV   ·   Tastatură: {}", keyboard_layout_name()), &mut r, DT_LEFT_ONE);
    } else {
        SetTextColor(mem, rgb(150, 160, 175));
        text(mem, &tf!("Tastatură: {}", keyboard_layout_name()), &mut r, DT_LEFT_ONE);
    }
    if let Some(e) = d.error {
        SetTextColor(mem, rgb(255, 92, 92));
        let mut r = RECT { left: x0, top: panel.top + 242, right: x1, bottom: panel.top + 266 };
        text(mem, e, &mut r, DT_LEFT_ONE);
    }
    d.ok_rect = RECT { left: x0, top: panel.top + 278, right: x0 + 200, bottom: panel.top + 318 };
    d.cancel_rect = RECT { left: x0 + 216, top: panel.top + 278, right: x0 + 416, bottom: panel.top + 318 };
    for (rect, label, color, ink) in [
        (d.ok_rect, "OK  (Enter)", c(ACCENT), c(BG)),
        (d.cancel_rect, t!("Anulează  (Esc)"), c(LINE), c(TEXT)),
    ] {
        let b = CreateSolidBrush(color);
        FillRect(mem, &rect, b);
        DeleteObject(b as HGDIOBJ);
        SetTextColor(mem, ink);
        let mut r = rect;
        text(mem, label, &mut r, DT_CENTER_ONE);
    }

    SetTextColor(mem, rgb(110, 122, 140));
    let mut r = RECT { left: x0, top: panel.top + NOTE_TOP, right: x1, bottom: panel.top + NOTE_TOP + note_height };
    text(mem, &note, &mut r, DT_LEFT_WRAP);
    SelectObject(mem, old_font);
    for f in [title_font, body_font, dots_font] {
        DeleteObject(f);
    }
    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_canvas);
    DeleteObject(canvas as HGDIOBJ);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

fn inside(r: &RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

/// A panic in the entry window must not unwind into Windows (which aborts the process while the
/// secure desktop is in front): it ends the entry as cancelled instead.
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match std::panic::catch_unwind(|| wndproc_inner(hwnd, msg, wparam, lparam)) {
        Ok(result) => result,
        Err(_) => {
            let d = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Dialog;
            if !d.is_null() {
                (*d).outcome = Some(PromptOutcome::Cancelled);
            }
            DestroyWindow(hwnd);
            0
        }
    }
}

unsafe fn wndproc_inner(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let d = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Dialog;
    if d.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let d = &mut *d;
    let mut finish = false;
    match msg {
        WM_PAINT => {
            paint(hwnd, d);
            return 0;
        }
        WM_ERASEBKGND => return 1,
        WM_CHAR => {
            d.idle_secs = 0;
            match wparam as u16 {
                0x08 => {
                    d.current().backspace();
                }
                0x0D => d.submit(),
                0x1B => d.outcome = Some(PromptOutcome::Cancelled),
                u if u < 0x20 => {} // Ctrl+V and other control characters: ignored
                u => {
                    if d.current().push_utf16(u) {
                        d.error = None;
                    }
                }
            }
            finish = d.outcome.is_some();
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
        WM_KEYDOWN => {
            d.idle_secs = 0;
            if wparam as u16 == VK_CAPITAL {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if inside(&d.ok_rect, x, y) {
                d.submit();
            } else if inside(&d.cancel_rect, x, y) {
                d.outcome = Some(PromptOutcome::Cancelled);
            }
            finish = d.outcome.is_some();
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
        WM_TIMER => {
            d.idle_secs += 1;
            if d.idle_secs >= d.req.idle_timeout.as_secs() {
                d.outcome = Some(PromptOutcome::TimedOut);
                finish = true;
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
        WM_CLOSE => {
            if d.outcome.is_none() {
                d.outcome = Some(PromptOutcome::Cancelled);
            }
            finish = true;
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ID);
            PostQuitMessage(0);
            return 0;
        }
        _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
    }
    if finish {
        DestroyWindow(hwnd);
    }
    0
}

/// Runs on the dialog thread, already assigned to the secure desktop.
unsafe fn run_dialog(req: PromptRequest, background: isize, ready: mpsc::Sender<Result<isize, WinError>>) -> PromptOutcome {
    let class = wide("UmbraSecureEntry");
    let instance = GetModuleHandleW(std::ptr::null());
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance,
        hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
        lpszClassName: class.as_ptr(),
        ..std::mem::zeroed()
    };
    RegisterClassW(&wc);
    let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    let mut dialog = Box::new(Dialog {
        req,
        first: Entry::new(),
        second: Entry::new(),
        stage: 0,
        error: None,
        outcome: None,
        idle_secs: 0,
        background,
        ok_rect: std::mem::zeroed(),
        cancel_rect: std::mem::zeroed(),
    });
    let title = wide("UmbraVault");
    let hwnd = CreateWindowExW(
        WS_EX_TOPMOST,
        class.as_ptr(),
        title.as_ptr(),
        WS_POPUP | WS_VISIBLE,
        0,
        0,
        w,
        h,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        instance,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        let _ = ready.send(Err(WinError::Win32 { api: "CreateWindowExW", code: GetLastError() }));
        return PromptOutcome::Cancelled;
    }
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, &mut *dialog as *mut Dialog as isize);
    SetTimer(hwnd, TIMER_ID, 1000, None);
    let _ = ready.send(Ok(hwnd as isize));
    let mut msg: MSG = std::mem::zeroed();
    let mut focused = false;
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        if !focused {
            // The desktop is switched by the caller after `ready`: take the focus once there.
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(hwnd);
            focused = true;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    dialog.outcome.take().unwrap_or(PromptOutcome::Cancelled)
}

/// Only Windows itself opens the desktop by its name. The owner (OW: every program of the same
/// user) may not even change these rights; Umbra works through the handle it gets here.
const CLOSED: &str = "D:P(A;;GA;;;SY)(A;;RC;;;OW)";

/// A new desktop that no other program of the user can open.
///
/// # Safety
/// `name` must end in 0. The caller closes the desktop.
pub(crate) unsafe fn create_closed_desktop(name: &[u16]) -> Result<HDESK, WinError> {
    let mut rights: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(CLOSED).as_ptr(), SDDL_REVISION_1, &mut rights, std::ptr::null_mut()) == 0 {
        return Err(WinError::Win32 { api: "ConvertStringSecurityDescriptorToSecurityDescriptorW", code: GetLastError() });
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: rights,
        bInheritHandle: 0,
    };
    let desktop = CreateDesktopW(name.as_ptr(), std::ptr::null(), std::ptr::null(), 0, DESKTOP_ALL, &attributes);
    let code = GetLastError();
    LocalFree(rights);
    if desktop.is_null() {
        return Err(WinError::Win32 { api: "CreateDesktopW", code });
    }
    Ok(desktop)
}

/// Shows `req` on a new desktop and returns what was typed. Blocks until the entry ends.
/// An `Err` means the secure desktop could not be used; the caller decides on a fallback.
/// The ordinary desktop is restored on every path, including errors and a panic of the entry.
pub fn prompt_on_secure_desktop(req: &PromptRequest) -> Result<PromptOutcome, WinError> {
    prompt_with_hook(req, |_| {})
}

/// As [`prompt_on_secure_desktop`], calling `on_shown` with the entry window once the secure
/// desktop is in front. For tests.
pub fn prompt_with_hook(
    req: &PromptRequest,
    on_shown: impl FnOnce(isize),
) -> Result<PromptOutcome, WinError> {
    if let Some(reason) = secure_desktop_unavailable_reason() {
        let _ = reason;
        return Err(WinError::Win32 { api: "secure desktop (Remote Desktop session)", code: 0 });
    }
    unsafe {
        let original = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP);
        if original.is_null() {
            return Err(WinError::Win32 { api: "OpenInputDesktop", code: GetLastError() });
        }
        let mut guard = DesktopGuard {
            original,
            secure: std::ptr::null_mut(),
            switched: false,
            crash_handler: std::ptr::null_mut(),
        };
        ORIGINAL_DESKTOP.store(original as isize, std::sync::atomic::Ordering::SeqCst);
        guard.crash_handler = AddVectoredExceptionHandler(1, Some(crash_switch_back));
        let mut nonce = [0u8; 8];
        let _ = getrandom::getrandom(&mut nonce);
        let name = wide(&format!("UmbraSecure-{}", hex::encode(nonce)));
        let secure = create_closed_desktop(&name)?;
        guard.secure = secure;

        let (w, h) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        let background = paint_background(w, h);
        let (ready_tx, ready_rx) = mpsc::channel();
        let secure_handle = secure as isize;
        let request = req.clone();
        let thread = std::thread::Builder::new()
            .name("umbra-secure-entry".into())
            .spawn(move || {
                if SetThreadDesktop(secure_handle as HDESK) == 0 {
                    let _ = ready_tx.send(Err(WinError::Win32 { api: "SetThreadDesktop", code: GetLastError() }));
                    return PromptOutcome::Cancelled;
                }
                run_dialog(request, background, ready_tx)
            })
            .map_err(WinError::Io)?;

        let result = match ready_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(hwnd)) => {
                if SwitchDesktop(secure) == 0 {
                    let code = GetLastError();
                    PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0);
                    let _ = thread.join();
                    Err(WinError::Win32 { api: "SwitchDesktop", code })
                } else {
                    guard.switched = true;
                    // Wake the dialog so it takes the focus on the new desktop.
                    PostMessageW(hwnd as HWND, WM_TIMER, TIMER_ID, 0);
                    on_shown(hwnd);
                    // The password may take long to type: the window behind stays answering.
                    crate::awake::wait_until(|| thread.is_finished());
                    thread.join().map_err(|_| WinError::Win32 { api: "secure entry thread", code: 0 })
                }
            }
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => Err(WinError::Win32 { api: "secure entry did not start", code: 0 }),
        };
        if background != 0 {
            DeleteObject(background as HBITMAP as HGDIOBJ);
        }
        drop(guard);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(s: &str) -> Entry {
        let mut e = Entry::new();
        for u in s.encode_utf16() {
            e.push_utf16(u);
        }
        e
    }

    /// The access asked when a program looks for the desktop by its name, as a spy would.
    #[test]
    fn no_other_program_opens_the_secure_desktop() {
        use windows_sys::Win32::System::StationsAndDesktops::OpenDesktopW;
        let name = wide(&format!("UmbraTest-{}", std::process::id()));
        unsafe {
            let own = create_closed_desktop(&name).unwrap();
            // Everything, reading the screen, hooks, sending keys, and changing the rights.
            for access in [DESKTOP_ALL, 0x0001, 0x0008, 0x0010, 0x0020, 0x0080, 0x0100, 0x0004_0000, 0x0008_0000] {
                let other = OpenDesktopW(name.as_ptr(), 0, 0, access);
                assert!(other.is_null(), "opened with {access:#x}");
            }
            // Umbra itself still works there, through the handle it has.
            let handle = own as isize;
            let used = std::thread::spawn(move || SetThreadDesktop(handle as HDESK) != 0).join().unwrap();
            assert!(used);
            CloseDesktop(own);
        }
    }

    #[test]
    fn entry_keeps_utf8_and_backspace_removes_whole_characters() {
        let mut e = typed("aș😀");
        assert_eq!(&e.buf[..e.len], "aș😀".as_bytes());
        assert_eq!(e.chars(), 3);
        assert!(e.backspace());
        assert_eq!(&e.buf[..e.len], "aș".as_bytes());
        assert!(e.backspace());
        assert!(e.backspace());
        assert!(!e.backspace());
        assert_eq!(e.len, 0);
    }

    #[test]
    fn confirmation_accepts_only_the_same_text() {
        assert!(typed("parolă").same_as(&typed("parolă")));
        assert!(!typed("parolă").same_as(&typed("parola")));
        let mut d = Dialog {
            req: PromptRequest {
                title: String::new(),
                message: String::new(),
                confirm: true,
                idle_timeout: Duration::from_secs(120),
            },
            first: typed("abc"),
            second: Entry::new(),
            stage: 0,
            error: None,
            outcome: None,
            idle_secs: 0,
            background: 0,
            ok_rect: unsafe { std::mem::zeroed() },
            cancel_rect: unsafe { std::mem::zeroed() },
        };
        d.submit();
        assert_eq!(d.stage, 1);
        d.second = typed("abd");
        d.submit();
        assert!(d.outcome.is_none() && d.stage == 0 && d.first.len == 0);
        d.first = typed("abc");
        d.submit();
        d.second = typed("abc");
        d.submit();
        match d.outcome {
            Some(PromptOutcome::Entered(s)) => assert_eq!(s.as_bytes(), b"abc"),
            _ => panic!("expected the entered secret"),
        }
    }
}
