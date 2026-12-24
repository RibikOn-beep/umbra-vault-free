//! The accounts of the chosen group as a wide table: one column per field, sorted by a click on
//! its head. A click on a row shows the account's box below; on the user, the password or the
//! address it copies them or opens the site.

use super::tools_menu::fit_text;
use super::*;
use crate::tools::audit::{age_ro, host_of, Strength};
use crate::tools::fold;

/// Where the search looks: one bit per column.
pub(super) const IN_TITLE: u8 = 1;
pub(super) const IN_USER: u8 = 2;
pub(super) const IN_URL: u8 = 4;
pub(super) const IN_GROUP: u8 = 8;
pub(super) const IN_NOTES: u8 = 16;
pub(super) const IN_ALL: u8 = 31;
/// The small heading of the filter list.
const FILTER_TEXT: f32 = 12.0;
const SEARCH_COLUMNS: [(u8, &str); 5] =
    [(IN_TITLE, n!("Cont")), (IN_USER, n!("Utilizator")), (IN_URL, n!("Adresă web")), (IN_GROUP, n!("Dosar")), (IN_NOTES, n!("Note"))];

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(super) enum SortBy {
    #[default]
    Title,
    User,
    Password,
    Url,
    Group,
    Changed,
    Created,
}

struct Row {
    id: String,
    title: String,
    user: String,
    url: String,
    group: String,
    bits: u16,
    updated: i64,
    created: i64,
    kind: EntryKind,
    /// The account the site is entered with, in place of a password.
    sign_in: String,
}

/// What a click in the table asks for.
enum Click {
    Select(String),
    Edit(String),
    CopyUser(String),
    CopyPassword(String),
    Open(String),
}

/// The columns: what they sort by, their head, their share of the width, their least width.
const COLUMNS: [(SortBy, &str, f32, f32); 7] = [
    (SortBy::Title, n!("Cont"), 1.6, 150.0),
    (SortBy::User, n!("Utilizator"), 1.5, 130.0),
    (SortBy::Password, n!("Parolă"), 0.0, 112.0),
    (SortBy::Url, n!("Adresă web"), 1.3, 120.0),
    (SortBy::Group, n!("Dosar"), 0.9, 90.0),
    (SortBy::Changed, n!("Modificat"), 0.8, 96.0),
    (SortBy::Created, n!("Creat"), 0.7, 86.0),
];
const ROW: f32 = 34.0;
const HEAD: f32 = 34.0;
const PAD: f32 = 10.0;

fn strength_color(s: Strength) -> egui::Color32 {
    match s {
        Strength::Weak => egui::Color32::from_rgb(255, 92, 92),
        Strength::Fair => THEME_WARN,
        Strength::Good => THEME_INDIGO,
        Strength::Strong => THEME_CYAN,
    }
}

fn date_ro(unix: i64) -> String {
    chrono::DateTime::from_timestamp(unix, 0)
        .map(|d| d.with_timezone(&chrono::Local).format(t!("%d.%m.%Y")).to_string())
        .unwrap_or_else(|| "—".into())
}

impl UmbraGuiApp {
    /// The table of accounts (the group chosen on the left, and the search).
    pub(super) fn accounts_table(&mut self, ui: &mut egui::Ui) {
        let q = fold(self.search_query.trim());
        let mask = self.search_in;
        // The notes are encrypted: read only when they are searched, once per search.
        if mask & IN_NOTES != 0 && !q.is_empty() {
            let key = format!(
                "{q}\u{1}{}\u{1}{}",
                self.vault.as_ref().map_or(0, |v| v.entries().len()),
                self.vault.as_ref().and_then(|v| v.entries().iter().map(|e| e.updated_at).max()).unwrap_or(0)
            );
            if self.note_hits.as_ref().map(|(k, _)| k != &key).unwrap_or(true) {
                let mut hits = std::collections::HashSet::new();
                if let Some(vault) = self.vault.as_ref() {
                    for e in vault.entries() {
                        if let Ok(secret) = vault.read_entry(&e.id) {
                            if fold(secret.notes.expose()).contains(&q) {
                                hits.insert(e.id.clone());
                            }
                        }
                    }
                }
                self.note_hits = Some((key, hits));
            }
        }
        let Some(vault) = self.vault.as_ref() else { return };
        let note_hits = self.note_hits.as_ref().map(|(_, h)| h);
        let folder = self.selected_folder.clone();
        let found = |on: u8, text: &str| mask & on != 0 && fold(text).contains(&q);
        let only = self.only_sign_in.clone();
        let mut rows: Vec<Row> = vault
            .entries()
            .iter()
            .filter(|e| {
                folder.as_ref().map(|f| e.category.eq_ignore_ascii_case(f)).unwrap_or(true)
                    && only.as_ref().map(|s| *s == e.sign_in).unwrap_or(true)
                    && (q.is_empty()
                        || found(IN_TITLE, &e.title)
                        || found(IN_USER, &e.username)
                        || found(IN_USER, &e.sign_in)
                        || found(IN_URL, &e.url)
                        || found(IN_GROUP, &e.category)
                        || (mask & IN_NOTES != 0 && note_hits.is_some_and(|h| h.contains(&e.id))))
            })
            .map(|e| Row {
                id: e.id.clone(),
                title: e.title.clone(),
                user: e.username.clone(),
                url: e.url.clone(),
                group: e.category.clone(),
                bits: e.estimated_entropy_bits,
                updated: e.updated_at,
                created: e.created_at,
                kind: e.kind,
                sign_in: e.sign_in.clone(),
            })
            .collect();
        let low = |s: &str| s.to_lowercase();
        rows.sort_by(|a, b| {
            let order = match self.vault_sort {
                SortBy::Title => low(&a.title).cmp(&low(&b.title)),
                SortBy::User => low(&a.user).cmp(&low(&b.user)),
                SortBy::Password => a.bits.cmp(&b.bits).then_with(|| a.sign_in.cmp(&b.sign_in)),
                SortBy::Url => host_of(&a.url).cmp(&host_of(&b.url)),
                SortBy::Group => low(&a.group).cmp(&low(&b.group)),
                SortBy::Changed => b.updated.cmp(&a.updated),
                SortBy::Created => b.created.cmp(&a.created),
            }
            .then_with(|| low(&a.title).cmp(&low(&b.title)));
            if self.vault_sort_desc { order.reverse() } else { order }
        });
        let now = Utc::now().timestamp();
        if !q.is_empty() || only.is_some() {
            let n = rows.len();
            ui.label(
                egui::RichText::new(match n {
                    0 => t!("Niciun cont găsit.").to_string(),
                    1 => t!("Un cont găsit.").to_string(),
                    n if n % 100 >= 20 => tf!("{n} de conturi găsite."),
                    n => tf!("{n} conturi găsite."),
                })
                .color(THEME_CYAN),
            );
            ui.add_space(4.0);
        }

        // Column widths: the least of each, and what is left shared by weight.
        let width = ui.available_width();
        let least: f32 = COLUMNS.iter().map(|c| c.3).sum();
        let weights: f32 = COLUMNS.iter().map(|c| c.2).sum();
        let extra = (width - least).max(0.0);
        let scale = if width < least { width / least } else { 1.0 };
        let widths: Vec<f32> = COLUMNS.iter().map(|c| c.3 * scale + extra * c.2 / weights).collect();

        // The heads, which sort.
        let (head, _) = ui.allocate_exact_size(egui::vec2(width, HEAD), egui::Sense::hover());
        ui.painter().rect_filled(head, 6.0, egui::Color32::from_rgb(28, 38, 52));
        let mut x = head.left();
        let mut sort_click = None;
        for (i, (by, name, _, _)) in COLUMNS.iter().enumerate() {
            let cell = egui::Rect::from_min_size(egui::pos2(x, head.top()), egui::vec2(widths[i], HEAD));
            let resp = ui
                .interact(cell, ui.id().with(("acc_head", i)), egui::Sense::click())
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(t!("Clic: ordonează după coloana asta (încă un clic: invers)"));
            let on = self.vault_sort == *by;
            let color = if on || resp.hovered() { THEME_CYAN } else { egui::Color32::from_rgb(150, 165, 185) };
            let galley = ui.painter().layout_no_wrap(show(name).to_owned(), egui::FontId::proportional(14.0), color);
            let text_w = galley.size().x;
            ui.painter().galley(egui::pos2(cell.left() + PAD, cell.center().y - galley.size().y / 2.0), galley, color);
            if on {
                // A small triangle: up for A to Z, down for the other way.
                let c = egui::pos2(cell.left() + PAD + text_w + 10.0, cell.center().y);
                let pts = if self.vault_sort_desc {
                    vec![c + egui::vec2(-4.0, -2.5), c + egui::vec2(4.0, -2.5), c + egui::vec2(0.0, 3.0)]
                } else {
                    vec![c + egui::vec2(-4.0, 2.5), c + egui::vec2(4.0, 2.5), c + egui::vec2(0.0, -3.0)]
                };
                ui.painter().add(egui::Shape::convex_polygon(pts, THEME_CYAN, egui::Stroke::NONE));
            }
            if resp.clicked() {
                sort_click = Some(*by);
            }
            x += widths[i];
        }
        if let Some(by) = sort_click {
            if self.vault_sort == by {
                self.vault_sort_desc = !self.vault_sort_desc;
            } else {
                self.vault_sort = by;
                self.vault_sort_desc = false;
            }
        }
        ui.add_space(2.0);

        if rows.is_empty() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.label(egui::RichText::new(if q.is_empty() && only.is_none() { t!("Niciun element în acest dosar.") } else { t!("Nimic găsit.") }).weak());
            });
            return;
        }

        let mut click: Option<Click> = None;
        let selected = self.selected_id.clone();
        egui::ScrollArea::vertical()
            .id_salt("accounts_table")
            .auto_shrink([false, false])
            .show_rows(ui, ROW, rows.len(), |ui, range| {
                for n in range {
                    let row = &rows[n];
                    let (rect, row_resp) = ui.allocate_exact_size(egui::vec2(width, ROW), egui::Sense::click());
                    let is_sel = selected.as_deref() == Some(row.id.as_str());
                    let fill = if is_sel {
                        egui::Color32::from_rgb(0, 60, 74)
                    } else if row_resp.hovered() {
                        egui::Color32::from_rgb(28, 38, 52)
                    } else if n % 2 == 1 {
                        egui::Color32::from_rgba_unmultiplied(20, 27, 38, 160)
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    let painter = ui.painter().clone();
                    painter.rect_filled(rect, 4.0, fill);
                    if is_sel {
                        painter.rect_filled(egui::Rect::from_min_size(rect.left_top(), egui::vec2(3.0, ROW)), 1.0, THEME_CYAN);
                    }
                    if row_resp.double_clicked() {
                        click = Some(Click::Edit(row.id.clone()));
                    } else if row_resp.clicked() {
                        click = Some(Click::Select(row.id.clone()));
                    }

                    let mut x = rect.left();
                    for (i, (by, _, _, _)) in COLUMNS.iter().enumerate() {
                        let cell = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(widths[i], ROW));
                        let inner_w = widths[i] - 2.0 * PAD;
                        let at = egui::pos2(cell.left() + PAD, cell.center().y);
                        let font = egui::FontId::proportional(14.5);
                        let plain = egui::Color32::from_rgb(215, 222, 232);
                        let weak = egui::Color32::from_rgb(110, 122, 138);
                        // A cell that does something on a click: lit on hover, with a hint.
                        let mut action_cell = |text: &str, hint: &str, action: Click| {
                            let shown = fit_text(&painter, text, font.clone(), inner_w);
                            let galley = painter.layout_no_wrap(shown, font.clone(), plain);
                            let hit = egui::Rect::from_min_size(
                                egui::pos2(at.x - 4.0, cell.top() + 4.0),
                                egui::vec2(galley.size().x + 8.0, ROW - 8.0),
                            );
                            let resp = ui
                                .interact(hit, ui.id().with(("acc_cell", n, i)), egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(hint);
                            let color = if resp.hovered() { THEME_CYAN } else { plain };
                            if resp.hovered() {
                                painter.rect_filled(hit, 5.0, egui::Color32::from_rgba_unmultiplied(0, 229, 255, 28));
                            }
                            let size = galley.size();
                            painter.galley(egui::pos2(at.x, at.y - size.y / 2.0), galley, color);
                            if resp.clicked() {
                                click = Some(action);
                            }
                        };
                        match by {
                            SortBy::Title => {
                                // A card, a document, a note or a network: a small tag first.
                                let tag = crate::entry_kind::spec(row.kind).tag;
                                let mut left = at.x;
                                if !tag.is_empty() {
                                    let small = egui::FontId::proportional(11.5);
                                    let galley = painter.layout_no_wrap(tag.into(), small, THEME_CYAN);
                                    let size = galley.size();
                                    let chip = egui::Rect::from_min_size(
                                        egui::pos2(left, at.y - size.y / 2.0 - 2.0),
                                        egui::vec2(size.x + 10.0, size.y + 4.0),
                                    );
                                    painter.rect_filled(chip, 4.0, egui::Color32::from_rgba_unmultiplied(0, 229, 255, 30));
                                    painter.galley(egui::pos2(left + 5.0, at.y - size.y / 2.0), galley, THEME_CYAN);
                                    left = chip.right() + 7.0;
                                }
                                let room = (inner_w - (left - at.x)).max(20.0);
                                let shown = fit_text(&painter, &row.title, egui::FontId::proportional(15.0), room);
                                painter.text(egui::pos2(left, at.y), egui::Align2::LEFT_CENTER, shown, egui::FontId::proportional(15.0), egui::Color32::WHITE);
                            }
                            SortBy::User => {
                                if row.user.is_empty() {
                                    painter.text(at, egui::Align2::LEFT_CENTER, "—", font.clone(), weak);
                                } else {
                                    let what = crate::entry_kind::spec(row.kind).user.unwrap_or(t!("Utilizator")).to_lowercase();
                                    action_cell(&row.user, &tf!("Clic: copiază: {what}"), Click::CopyUser(row.id.clone()));
                                }
                            }
                            SortBy::Password => {
                                if !row.sign_in.is_empty() {
                                    // Entered with that account: its name in place of a password.
                                    let small = egui::FontId::proportional(13.0);
                                    let galley = painter.layout_no_wrap(fit_text(&painter, &row.sign_in, small.clone(), inner_w - 16.0), small, THEME_CYAN);
                                    let size = galley.size();
                                    let chip = egui::Rect::from_min_size(
                                        egui::pos2(at.x, at.y - size.y / 2.0 - 3.0),
                                        egui::vec2(size.x + 16.0, size.y + 6.0),
                                    );
                                    painter.rect_filled(chip, 5.0, egui::Color32::from_rgba_unmultiplied(0, 229, 255, 30));
                                    painter.galley(egui::pos2(at.x + 8.0, at.y - size.y / 2.0), galley, THEME_CYAN);
                                } else if row.bits == 0 {
                                    painter.text(at, egui::Align2::LEFT_CENTER, "—", font.clone(), weak);
                                } else {
                                    let strength = Strength::of(row.bits as f64);
                                    // A dot in the colour of its strength, then the hidden password.
                                    painter.circle_filled(egui::pos2(at.x + 4.0, at.y), 4.0, strength_color(strength));
                                    let at2 = egui::pos2(at.x + 14.0, at.y);
                                    let shown = "••••••••";
                                    let galley = painter.layout_no_wrap(shown.into(), font.clone(), plain);
                                    let hit = egui::Rect::from_min_size(
                                        egui::pos2(at.x - 4.0, cell.top() + 4.0),
                                        egui::vec2(galley.size().x + 22.0, ROW - 8.0),
                                    );
                                    let resp = ui
                                        .interact(hit, ui.id().with(("acc_cell", n, i)), egui::Sense::click())
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text(tf!("Clic: copiază parola (putere: {})", strength.label()));
                                    if resp.hovered() {
                                        painter.rect_filled(hit, 5.0, egui::Color32::from_rgba_unmultiplied(0, 229, 255, 28));
                                    }
                                    let color = if resp.hovered() { THEME_CYAN } else { plain };
                                    let size = galley.size();
                                    painter.galley(egui::pos2(at2.x, at2.y - size.y / 2.0), galley, color);
                                    if resp.clicked() {
                                        click = Some(Click::CopyPassword(row.id.clone()));
                                    }
                                }
                            }
                            SortBy::Url => {
                                if umbra_win::web_address(&row.url).is_some() {
                                    let host = host_of(&row.url);
                                    action_cell(&host, t!("Clic: deschide site-ul în browser"), Click::Open(row.url.clone()));
                                } else {
                                    let t = if row.url.is_empty() { "—".to_string() } else { fit_text(&painter, &row.url, font.clone(), inner_w) };
                                    painter.text(at, egui::Align2::LEFT_CENTER, t, font.clone(), weak);
                                }
                            }
                            SortBy::Group => {
                                let t = if row.group.is_empty() { "—".to_string() } else { fit_text(&painter, show(&row.group), font.clone(), inner_w) };
                                painter.text(at, egui::Align2::LEFT_CENTER, t, font.clone(), plain);
                            }
                            SortBy::Changed => {
                                let t = if row.updated > 0 { age_ro((now - row.updated) / 86_400) } else { "—".into() };
                                painter.text(at, egui::Align2::LEFT_CENTER, fit_text(&painter, &t, font.clone(), inner_w), font.clone(), plain);
                            }
                            SortBy::Created => {
                                let t = if row.created > 0 { date_ro(row.created) } else { "—".into() };
                                painter.text(at, egui::Align2::LEFT_CENTER, t, font.clone(), plain);
                            }
                        }
                        x += widths[i];
                    }
                }
            });

        match click {
            Some(Click::Select(id)) => {
                // A second click on the chosen account closes its box.
                if self.selected_id.as_deref() == Some(id.as_str()) && !self.edit_mode {
                    self.selected_id = None;
                    self.active_secret = None;
                } else {
                    self.select_entry(&id);
                }
            }
            Some(Click::Edit(id)) => {
                self.select_entry(&id);
                self.start_edit_current();
            }
            Some(Click::CopyUser(id)) => {
                if let Some(row) = rows.iter().find(|r| r.id == id) {
                    let user = row.user.clone();
                    let what = crate::entry_kind::spec(row.kind).user.unwrap_or(t!("Utilizatorul"));
                    self.copy_with_autoclear(&user, what);
                }
            }
            Some(Click::CopyPassword(id)) => {
                let read = self.vault.as_ref().map(|v| v.read_entry(&id));
                match read {
                    Some(Ok(secret)) => self.copy_with_autoclear(secret.password.expose(), t!("Parola")),
                    Some(Err(e)) => self.status_banner = Some((tf!("Parola nu a putut fi citită: {e}"), true)),
                    None => {}
                }
            }
            Some(Click::Open(url)) => {
                if let Err(e) = umbra_win::open_in_browser(&url) {
                    self.status_banner = Some((tf!("Pagina nu s-a putut deschide: {e}"), true));
                }
            }
            None => {}
        }
    }

    /// The filter button next to the search: its label says where the search looks, and a click
    /// opens the list of columns, one box each, plus "Toate" (the notes too). The last box on
    /// stays on.
    pub(super) fn search_filter(&mut self, ui: &mut egui::Ui) {
        let label = match SEARCH_COLUMNS.iter().find(|(bit, _)| *bit == self.search_in) {
            _ if self.search_in == IN_ALL => t!("Toate coloanele").to_owned(),
            Some((_, name)) => tf!("Doar: {name}", name = show(name)),
            None => tf!("{} coloane", self.search_in.count_ones()),
        };
        let label = match self.only_sign_in.as_deref() {
            None => label,
            Some("") => tf!("{label} · restul"),
            Some(s) => format!("{label} · {s}"),
        };
        // The accounts the vault's sites are entered with: nothing to choose when there is none.
        let mut with: Vec<String> = Vec::new();
        for e in self.vault.as_ref().map(|v| v.entries()).unwrap_or_default() {
            if !e.sign_in.is_empty() && !with.contains(&e.sign_in) {
                with.push(e.sign_in.clone());
            }
        }
        with.sort();
        let button = egui::Button::new(format!("{label}      "));
        let menu = egui::menu::menu_custom_button(ui, button, |ui| {
            ui.set_min_width(170.0);
            ui.label(egui::RichText::new(t!("Caută în")).size(FILTER_TEXT).weak());
            for (bit, name) in SEARCH_COLUMNS {
                let mut on = self.search_in & bit != 0;
                if ui.checkbox(&mut on, show(name)).changed() && self.search_in != bit {
                    self.search_in ^= bit;
                }
            }
            ui.separator();
            let mut all = self.search_in == IN_ALL;
            if ui
                .checkbox(&mut all, t!("Toate"))
                .on_hover_text(t!("Caută peste tot, și în note"))
                .changed()
            {
                self.search_in = if all { IN_ALL } else { IN_TITLE };
            }
            if !with.is_empty() || self.only_sign_in.is_some() {
                ui.separator();
                ui.label(egui::RichText::new(t!("Arată")).size(FILTER_TEXT).weak());
                ui.radio_value(&mut self.only_sign_in, None, t!("Toate elementele"));
                for s in &with {
                    ui.radio_value(&mut self.only_sign_in, Some(s.clone()), tf!("Intru cu {s}"));
                }
                ui.radio_value(&mut self.only_sign_in, Some(String::new()), t!("Fără cele de mai sus"));
            }
        });
        paint_list_arrow(ui, menu.response.rect);
        menu.response.on_hover_text(t!("Alege unde caută și ce arată lista"));
    }
}

#[cfg(test)]
mod tests {
    use super::fold;

    #[test]
    fn search_ignores_case_and_diacritics() {
        assert_eq!(fold("Soție Țară ÎNCĂ"), "sotie tara inca");
        assert!(fold("Contul soției").contains(&fold("SOTIEI")));
    }
}
