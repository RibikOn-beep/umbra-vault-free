//! Etapa C: the window's own field for secrets.
//!
//! egui's `TextEdit` keeps snapshots of its text for undo, even for passwords, and lets the text
//! grow in a `String` that moves around the heap. This field keeps the text in a fixed buffer
//! locked in RAM (`SecretText`), has no undo history and no copy or cut, and shows dots unless
//! the caller asks to reveal it. Editing is at the end only: type, paste, Backspace,
//! Ctrl+Backspace (clear all), Enter (submit).

use eframe::egui;
use umbra_win::LockedSecretBuffer;
use zeroize::Zeroize;

/// Longest secret a field holds, in bytes of UTF-8.
const CAPACITY: usize = 4096;

/// Text kept in a buffer locked in RAM, wiped on clear and on drop. Never reallocated.
pub struct SecretText {
    buf: LockedSecretBuffer,
    len: usize,
}

impl Default for SecretText {
    fn default() -> Self {
        Self { buf: LockedSecretBuffer::new(CAPACITY), len: 0 }
    }
}

impl SecretText {
    /// A new secret holding `text`, one of the vault's: an entry is never longer than a field.
    pub fn from_str(text: &str) -> Self {
        let mut s = Self::default();
        s.set(text);
        s
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn as_str(&self) -> &str {
        // Only whole `&str` values and whole characters are ever written or removed.
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends `text`, or nothing when it does not fit whole: a secret cut short is lost.
    #[must_use]
    pub fn push_str(&mut self, text: &str) -> bool {
        let end = self.len + text.len();
        if end > CAPACITY {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        true
    }

    /// Replaces the text; one that does not fit leaves the field empty.
    pub fn set(&mut self, text: &str) {
        self.clear();
        let _ = self.push_str(text);
    }

    /// Removes the last character.
    pub fn pop(&mut self) -> bool {
        match self.as_str().char_indices().next_back() {
            Some((start, _)) => {
                self.buf[start..self.len].iter_mut().for_each(|b| *b = 0);
                self.len = start;
                true
            }
            None => false,
        }
    }

    pub fn clear(&mut self) {
        self.buf[..self.len].iter_mut().for_each(|b| *b = 0);
        self.len = 0;
    }

    pub fn chars(&self) -> usize {
        self.as_str().chars().count()
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText([REDACTED])")
    }
}

impl Zeroize for SecretText {
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.len == other.len && self.as_bytes().ct_eq(other.as_bytes()).unwrap_u8() == 1
    }
}

/// Draws a one-line secret field `width` points wide; returns whether Enter was pressed in it.
/// `id_salt` must be unique on the page. `name` is what a screen reader says; the text itself is
/// never given to it.
pub fn secret_field(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut SecretText,
    width: f32,
    reveal: bool,
    name: &str,
) -> bool {
    field(ui, id_salt, text, width, reveal, false, name)
}

/// The same field for a secret of several lines, such as a private key: a paste keeps its
/// lines, and the shown text is the first line with the count of the others.
pub fn secret_lines_field(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut SecretText,
    width: f32,
    reveal: bool,
    name: &str,
) -> bool {
    field(ui, id_salt, text, width, reveal, true, name)
}

/// A pasted text as the field takes it: one line, or (`lines`) its lines joined by `\n`.
/// `None` when the field does not take it.
fn pasted(t: &str, lines: bool) -> Option<String> {
    let t = t.trim_end_matches(['\r', '\n']);
    if t.is_empty() {
        return None;
    }
    if lines {
        Some(t.replace("\r\n", "\n").replace('\r', "\n"))
    } else if t.contains(['\r', '\n']) {
        None
    } else {
        Some(t.to_owned())
    }
}

/// What a revealed field of several lines shows: its first line, and how many lines it has.
fn first_line(text: &str) -> String {
    let n = text.lines().count();
    let first = text.lines().next().unwrap_or_default();
    if n > 1 {
        tf!("{first} … ({n} rânduri)")
    } else {
        first.to_owned()
    }
}

fn field(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut SecretText,
    width: f32,
    reveal: bool,
    lines: bool,
    name: &str,
) -> bool {
    let id = ui.id().with(("secret_field", id_salt));
    let height = ui.spacing().interact_size.y.max(22.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let mut response = ui.interact(rect, id, egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::TextEdit, true, umbra_lang::show(name).trim_end_matches(':')));
    ui.memory_mut(|m| m.interested_in_focus(id));
    if response.clicked() {
        response.request_focus();
    }
    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
    }

    let focused = response.has_focus();
    let mut submitted = false;
    let refused = id.with("too_long");
    if focused {
        let (mut changed, mut too_long) = (false, false);
        ui.input(|input| {
            for event in &input.events {
                match event {
                    egui::Event::Text(t) => {
                        if !t.is_empty() && !t.chars().any(char::is_control) {
                            too_long |= !text.push_str(t);
                            changed = true;
                        }
                    }
                    egui::Event::Paste(t) => {
                        if let Some(mut t) = pasted(t, lines) {
                            too_long |= !text.push_str(&t);
                            t.zeroize();
                            changed = true;
                        }
                    }
                    egui::Event::Key { key: egui::Key::Backspace, pressed: true, modifiers, .. } => {
                        if modifiers.command {
                            changed |= !text.is_empty();
                            text.clear();
                        } else {
                            changed |= text.pop();
                        }
                    }
                    egui::Event::Key { key: egui::Key::Enter, pressed: true, .. } => {
                        submitted = true;
                    }
                    _ => {}
                }
            }
        });
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            response.surrender_focus();
        }
        if changed {
            response.mark_changed();
            ui.data_mut(|d| d.insert_temp(refused, too_long));
        }
        if ui.data(|d| d.get_temp(refused).unwrap_or(false)) {
            response.show_tooltip_text(tf!("Textul nu a fost adăugat: în câmp încap cel mult {CAPACITY} de octeți."));
        }
    }

    if ui.is_rect_visible(rect) {
        let visuals = ui.style().interact_selectable(&response, focused);
        let painter = ui.painter_at(rect.expand(1.0));
        painter.rect(
            rect,
            visuals.rounding,
            ui.visuals().extreme_bg_color,
            if focused { ui.visuals().selection.stroke } else { visuals.bg_stroke },
        );
        let shown = if reveal && lines {
            first_line(text.as_str())
        } else if reveal {
            text.as_str().to_owned()
        } else {
            "•".repeat(text.chars().min(64))
        };
        let font = egui::TextStyle::Body.resolve(ui.style());
        let color = ui.visuals().text_color();
        let galley = painter.layout_no_wrap(shown, font, color);
        let text_pos = egui::pos2(rect.left() + 6.0, rect.center().y - galley.size().y / 2.0);
        let text_width = galley.size().x;
        painter.galley(text_pos, galley, color);
        if focused {
            let x = (text_pos.x + text_width + 1.0).min(rect.right() - 4.0);
            painter.line_segment(
                [egui::pos2(x, rect.top() + 4.0), egui::pos2(x, rect.bottom() - 4.0)],
                egui::Stroke::new(1.5_f32, color),
            );
        }
    }

    submitted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_edited_by_whole_characters() {
        let mut s = SecretText::default();
        assert!(s.push_str("aș😀"));
        assert_eq!(s.as_str(), "aș😀");
        assert_eq!(s.chars(), 3);
        assert!(s.pop());
        assert_eq!(s.as_str(), "aș");
        assert_eq!(SecretText::from_str("aș"), s);
        s.clear();
        assert!(s.is_empty() && !s.pop());
    }

    #[test]
    fn only_a_field_of_lines_takes_a_pasted_key_whole() {
        let key = "-----BEGIN KEY-----\r\nabc\r\ndef\r\n-----END KEY-----\r\n";
        assert_eq!(pasted(key, false), None);
        let kept = pasted(key, true).unwrap();
        assert_eq!(kept, "-----BEGIN KEY-----\nabc\ndef\n-----END KEY-----");
        assert_eq!(first_line(&kept), "-----BEGIN KEY----- … (4 rânduri)");
        assert_eq!(pasted("parolă\n", false).as_deref(), Some("parolă"));
        assert_eq!(pasted("\r\n", true), None);
    }

    /// An element of the vault holds less than a field, so only a paste can be too long.
    #[test]
    fn a_text_too_long_is_refused_whole_and_said() {
        let mut s = SecretText::from_str("ab");
        assert!(!s.push_str(&"ă".repeat(CAPACITY / 2)), "cut in silence");
        assert_eq!(s.as_str(), "ab");
        assert!(s.push_str(&"x".repeat(CAPACITY - 2)));

        let ctx = egui::Context::default();
        let mut text = SecretText::from_str("ab");
        let mut frame = |events: Vec<egui::Event>| {
            let mut id = None;
            let input = egui::RawInput { events, ..Default::default() };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let field = ui.id().with(("secret_field", "f"));
                    ui.memory_mut(|m| m.request_focus(field));
                    secret_field(ui, "f", &mut text, 200.0, false, "f");
                    id = Some(field.with("too_long"));
                });
            });
            (text.as_str().len(), ctx.data(|d| d.get_temp::<bool>(id.unwrap())).unwrap_or(false))
        };
        frame(vec![]);
        assert_eq!(frame(vec![egui::Event::Paste("x".repeat(CAPACITY))]), (2, true));
        assert_eq!(frame(vec![]), (2, true), "the message stays until the next edit");
        assert_eq!(frame(vec![egui::Event::Text("c".into())]), (3, false));
    }
}
