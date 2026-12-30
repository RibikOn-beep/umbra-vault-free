//! The "Fișier" menu: its tools in the second row, and what they do (recent vaults, a new
//! vault, group, entry, the import window, export, lock, exit).

use super::*;
use crate::export;

/// Side of a toolbar icon, in points.
const ICON_SIDE: f32 = 22.0;
/// Size of the name written under an icon.
const LABEL_SIZE: f32 = 11.5;
/// Room kept at the right end of the row for Blocare and Ieșire.
const RIGHT_END: f32 = 150.0;
/// About how wide the filter button next to the search is ("Toate coloanele" and its arrow).
const FILTER_BUTTON: f32 = 130.0;

impl UmbraGuiApp {
    pub(super) fn icon_texture(&self, icon: Icon) -> Option<&egui::TextureHandle> {
        self.icons.iter().find(|(i, _)| *i == icon).map(|(_, t)| t)
    }

    /// A ribbon button: the icon, its name in small letters under it (none for Blocare and
    /// Ieșire), a background only when hovered or chosen.
    pub(super) fn ribbon_button(
        &self,
        ui: &mut egui::Ui,
        icon: Icon,
        label: &str,
        selected: bool,
        enabled: bool,
    ) -> egui::Response {
        let color = if enabled {
            ui.visuals().text_color()
        } else {
            ui.visuals().weak_text_color()
        };
        let galley = ui.painter().layout_no_wrap(
            label.to_owned(),
            egui::FontId::proportional(LABEL_SIZE),
            color,
        );
        let text_height = if label.is_empty() { 0.0 } else { galley.size().y + 2.0 };
        let size = egui::vec2(
            galley.size().x.max(ICON_SIDE) + 10.0,
            ICON_SIDE + text_height + 8.0,
        );
        let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
        let (rect, response) = ui.allocate_exact_size(size, sense);
        if ui.is_rect_visible(rect) {
            let visuals = ui.style().interact_selectable(&response, selected);
            if selected || (enabled && response.hovered()) {
                ui.painter().rect(rect, 4.0, visuals.weak_bg_fill, visuals.bg_stroke);
            }
            let icon_rect = egui::Rect::from_center_size(
                egui::pos2(rect.center().x, rect.top() + 4.0 + ICON_SIDE / 2.0),
                egui::vec2(ICON_SIDE, ICON_SIDE),
            );
            if let Some(texture) = self.icon_texture(icon) {
                let tint = if enabled {
                    egui::Color32::WHITE
                } else {
                    egui::Color32::from_rgba_premultiplied(90, 90, 90, 90)
                };
                egui::Image::new(texture).tint(tint).paint_at(ui, icon_rect);
            }
            if !label.is_empty() {
                let pos = egui::pos2(rect.center().x - galley.size().x / 2.0, icon_rect.bottom() + 2.0);
                ui.painter().galley(pos, galley, color);
            }
        }
        if label.is_empty() {
            response
        } else {
            named(response, label)
        }
    }

    /// A ribbon button with its tooltip.
    pub(super) fn tool_button(
        &self,
        ui: &mut egui::Ui,
        icon: Icon,
        label: &str,
        tip: &str,
        selected: bool,
    ) -> egui::Response {
        self.ribbon_button(ui, icon, label, selected, true).on_hover_text(tip)
    }

    /// A ribbon button with only its icon; `name` is what a screen reader says.
    fn icon_button(&self, ui: &mut egui::Ui, icon: Icon, name: &str, tip: &str, selected: bool) -> egui::Response {
        named(self.tool_button(ui, icon, "", tip, selected), name)
    }

    /// A small button with only an icon, for the head of the folder list.
    pub(super) fn small_icon_button(&self, ui: &mut egui::Ui, icon: Icon, tip: &str, enabled: bool) -> egui::Response {
        let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
        let (rect, response) = ui.allocate_exact_size(egui::vec2(26.0, 24.0), sense);
        if ui.is_rect_visible(rect) {
            if enabled && response.hovered() {
                let look = ui.style().interact(&response);
                ui.painter().rect(rect, 4.0, look.weak_bg_fill, look.bg_stroke);
            }
            if let Some(texture) = self.icon_texture(icon) {
                let tint = if enabled {
                    egui::Color32::WHITE
                } else {
                    egui::Color32::from_rgba_premultiplied(90, 90, 90, 90)
                };
                egui::Image::new(texture).tint(tint).paint_at(ui, rect.shrink2(egui::vec2(4.0, 3.0)));
            }
        }
        named(response, tip).on_hover_text(tip)
    }

    /// "Dosar nou" from the head of the folder list: the name is asked in the message bar.
    pub(super) fn ask_new_folder(&mut self) {
        self.confirm_delete_folder = None;
        self.focus_new_folder = !self.show_new_folder;
        self.show_new_folder = true;
    }

    /// "Șterge dosarul" for the folder chosen in the list: asked in the message bar first.
    pub(super) fn ask_delete_folder(&mut self) {
        let Some(folder) = self.selected_folder.clone() else {
            return;
        };
        let count = self
            .vault
            .as_ref()
            .map(|v| {
                v.entries()
                    .iter()
                    .filter(|e| e.category.trim().eq_ignore_ascii_case(folder.trim()))
                    .count()
            })
            .unwrap_or(0);
        self.show_new_folder = false;
        self.confirm_delete_folder = Some((folder, count));
    }

    /// A ribbon button that opens a short list under it.
    pub(super) fn tool_menu(
        &self,
        ui: &mut egui::Ui,
        icon: Icon,
        label: &str,
        tip: &str,
        add_contents: impl FnOnce(&mut egui::Ui),
    ) {
        let popup = ui.make_persistent_id(("ribbon_menu", label));
        let open = ui.memory(|m| m.is_popup_open(popup));
        let response = self.ribbon_button(ui, icon, label, open, true);
        let response = if open { response } else { response.on_hover_text(tip) };
        if response.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup));
        }
        egui::popup_below_widget(
            ui,
            popup,
            &response,
            egui::PopupCloseBehavior::CloseOnClick,
            |ui| {
                ui.set_min_width(190.0);
                add_contents(ui);
            },
        );
    }

    /// The second row when "Fișier" is chosen: the tools, the search, then Blocare and Ieșire.
    pub(super) fn file_tools(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>) {
        let vault_name = self
            .vault
            .as_ref()
            .and_then(|v| v.path().file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default();
        if self
            .tool_button(
                ui,
                Icon::Vault,
                t!("Seif activ"),
                &tf!("Seif Umbra (activ): {vault_name}"),
                self.active_tab == NavTab::Vault,
            )
            .clicked()
        {
            *go_to = Some(NavTab::Vault);
        }

        // The vault open now comes first, marked and not clickable; then the others, newest
        // first. The list fills as vaults are opened (only their paths are kept).
        let current = self.vault.as_ref().map(|v| v.path().to_string_lossy().into_owned());
        let others: Vec<String> = self
            .recent_vaults
            .iter()
            .filter(|p| current.as_ref().map_or(true, |c| !p.eq_ignore_ascii_case(c)))
            .cloned()
            .collect();
        let file_name = |path: &str| {
            std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.to_owned())
        };
        let mut open_recent: Option<String> = None;
        self.tool_menu(ui, Icon::Recent, t!("Recente"), t!("Deschide un seif folosit recent"), |ui| {
            if let Some(path) = &current {
                ui.add_enabled(false, egui::Button::new(tf!("{}  (deschis acum)", file_name(path))))
                    .on_disabled_hover_text(path);
            }
            if others.is_empty() {
                ui.label(
                    egui::RichText::new(t!("Celelalte seifuri apar aici după ce le deschizi."))
                        .weak(),
                );
            } else {
                ui.separator();
            }
            for path in &others {
                if ui.button(file_name(path)).on_hover_text(path).clicked() {
                    open_recent = Some(path.clone());
                    ui.close_menu();
                }
            }
        });
        if let Some(path) = open_recent {
            // The open vault is locked first; the unlock box comes back with the chosen file.
            self.lock_request = Some(false);
            self.vault_path_str = path;
            self.set_auth_mode(AuthMode::Unlock);
        }

        if self
            .tool_button(ui, Icon::VaultNew, t!("Seif nou"), t!("Creare seif nou (blochează seiful deschis)"), false)
            .clicked()
        {
            self.lock_request = Some(false);
            self.vault_path_str.clear();
            self.set_auth_mode(AuthMode::Create);
        }
        ui.separator();

        // The main action of the vault: framed in cyan, always.
        let new_entry = self.tool_button(ui, Icon::EntryNew, t!("Element nou"), t!("Creare element nou"), false);
        ui.painter().rect_stroke(new_entry.rect, 4.0, egui::Stroke::new(1.5_f32, THEME_CYAN));
        if new_entry.clicked() {
            *go_to = Some(NavTab::Vault);
            self.start_new_entry();
        }
        ui.separator();

        let mut chosen: Option<OutputKind> = None;

        if self
            .tool_button(
                ui,
                Icon::Import,
                "Import",
                t!("Import din KeePass, Bitwarden, Firefox, fișiere CSV…"),
                self.show_import,
            )
            .clicked()
        {
            if !self.show_import {
                self.import_window_seq = self.import_window_seq.wrapping_add(1);
            }
            self.show_import = true;
        }
        self.tool_menu(ui, Icon::Export, "Export", t!("Export KeePass (.kdbx) sau CSV"), |ui| {
            for kind in [OutputKind::Kdbx, OutputKind::Csv] {
                if ui.button(kind.title()).clicked() {
                    chosen = Some(kind);
                    ui.close_menu();
                }
            }
        });
        if let Some(kind) = chosen {
            self.output = Some(OutputJob {
                kind,
                with_totp: false,
                password: SecretText::default(),
                new_password: SecretText::default(),
                new_password_again: SecretText::default(),
                error: None,
            });
        }
        ui.separator();

        self.search_box(ui, go_to);
    }

    /// The search over the password list, at the end of the tools row: one field and, next to
    /// it, the button that chooses the columns searched. Typing shows the list. Then, at the
    /// right end of the row, in every menu: Info, Setări, Blocare and Ieșire.
    pub(super) fn search_box(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>) {
        ui.horizontal(|ui| self.search_line(ui, go_to));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if self
                .icon_button(ui, Icon::Exit, t!("Ieșire"), t!("Ieșire (blochează, golește clipboardul și închide)"), false)
                .clicked()
            {
                self.lock_request = Some(true);
                ui.ctx().request_repaint();
            }
            if self.icon_button(ui, Icon::Lock, t!("Blocare"), t!("Blocare"), false).clicked() {
                self.lock_request = Some(false);
                ui.ctx().request_repaint();
            }
            let open = self.active_tab == NavTab::Settings;
            if self
                .icon_button(ui, Icon::Settings, t!("Setări"), t!("Setări: ecranul securizat, capturile, blocarea automată, clipboardul"), open)
                .clicked()
            {
                *go_to = Some(if open { NavTab::Vault } else { NavTab::Settings });
            }
            if self.icon_button(ui, Icon::Info, "Info", t!("Info: ce face fiecare unealtă și cum se folosește"), false).clicked() {
                self.open_guide();
            }
        });
    }

    fn search_line(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>) {
        ui.label(t!("Căutare"));
        let width = (ui.available_width() - RIGHT_END - 28.0 - FILTER_BUTTON).clamp(120.0, 320.0);
        let response = field(ui, egui::TextEdit::singleline(&mut self.search_query).hint_text(t!("Caută…")).desired_width(width), t!("Căutare"));
        if response.changed() && self.active_tab != NavTab::Vault {
            *go_to = Some(NavTab::Vault);
        }
        if !self.search_query.is_empty() {
            let clear = named(ui.add_sized([22.0, 22.0], egui::Button::new("")), t!("Golește căutarea")).on_hover_text(t!("Golește căutarea"));
            let (c, stroke) = (clear.rect.center(), egui::Stroke::new(1.8_f32, egui::Color32::WHITE));
            ui.painter().line_segment([c + egui::vec2(-4.0, -4.0), c + egui::vec2(4.0, 4.0)], stroke);
            ui.painter().line_segment([c + egui::vec2(4.0, -4.0), c + egui::vec2(-4.0, 4.0)], stroke);
            if clear.clicked() {
                self.search_query.clear();
            }
        }
        self.search_filter(ui);
    }

    /// Puts the open vault first in the recent list (paths only, at most `RECENT_VAULTS`).
    pub(super) fn note_recent(&mut self, path: &std::path::Path) {
        let path = path.to_string_lossy().into_owned();
        self.recent_vaults.retain(|p| !p.eq_ignore_ascii_case(&path));
        self.recent_vaults.insert(0, path);
        self.recent_vaults.truncate(RECENT_VAULTS);
        self.remember_settings();
    }

    /// The window before an export: what leaves Umbra, the 2FA
    /// choice, then the master password again.
    pub(super) fn render_output_dialog(&mut self, ctx: &egui::Context) {
        let secure = self.secure_entry_active();
        let failed = if self.secure_entry { self.secure_entry_failed.clone() } else { None };
        let has_codes = self.vault.as_ref().is_some_and(|v| v.entries().iter().any(|e| e.has_totp));
        let Some(job) = self.output.as_mut() else {
            return;
        };
        let kind = job.kind;
        let mut go = false;
        let mut cancel = false;
        egui::Window::new(kind.title())
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(460.0)
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                let warning = match kind {
                    OutputKind::Kdbx => t!("Fișierul KeePass e criptat cu o parolă nouă, aleasă de tine la pasul următor. Cine o află deschide fișierul cu KeePass."),
                    OutputKind::Csv => t!("Fișierul conține parolele în clar: oricine îl deschide le vede. Șterge-l când nu-ți mai trebuie."),
                };
                let color = if kind.plain() {
                    egui::Color32::from_rgb(255, 200, 90)
                } else {
                    ui.visuals().text_color()
                };
                ui.label(egui::RichText::new(warning).color(color));
                ui.add_space(6.0);
                if has_codes {
                    ui.checkbox(&mut job.with_totp, t!("Include și secretele 2FA"));
                    ui.add_space(6.0);
                }
                if secure {
                    ui.label(t!("La „Continuă” se deschide ecranul securizat: tastează din nou parola principală."));
                } else {
                    if let Some(reason) = &failed {
                        ui.label(egui::RichText::new(tf!(
                            "Ecranul securizat de parolă nu a putut fi folosit ({reason}). Parola se tastează aici, unde tastele pot fi înregistrate de un program spion."
                        )).color(egui::Color32::YELLOW));
                    }
                    ui.label(t!("Parola principală, din nou:"));
                    secret_field(ui, "output_password", &mut job.password, 300.0, false, t!("Parola principală, din nou:"));
                    if kind == OutputKind::Kdbx {
                        ui.label(t!("Parola nouă a fișierului KeePass:"));
                        secret_field(ui, "output_new_password", &mut job.new_password, 300.0, false, t!("Parola nouă a fișierului KeePass:"));
                        ui.label(t!("Parola nouă, încă o dată:"));
                        secret_field(ui, "output_new_password_again", &mut job.new_password_again, 300.0, false, t!("Parola nouă, încă o dată:"));
                    }
                }
                if let Some(error) = &job.error {
                    ui.add_space(4.0);
                    ui.colored_label(egui::Color32::from_rgb(255, 120, 120), error);
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(t!("Continuă")).clicked() {
                        go = true;
                    }
                    if ui.button(t!("Anulează")).clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel {
            self.output = None;
        } else if go {
            self.last_activity = Instant::now();
            self.run_output();
        }
    }

    /// Checks the password, then exports.
    fn run_output(&mut self) {
        let Some(mut job) = self.output.take() else {
            return;
        };
        let kind = job.kind;

        // 1. The master password again.
        if self.secure_entry_active() {
            match self.ask_secure(
                kind.title(),
                t!("Tastează din nou parola principală a seifului deschis."),
                false,
            ) {
                SecureAsk::Got(p) => job.password = p,
                SecureAsk::Cancelled => return,
                SecureAsk::UseWindow => {
                    job.error = Some(t!("Ecranul securizat nu a putut fi folosit: tastează parola aici.").into());
                    self.output = Some(job);
                    return;
                }
            }
        }
        let keyfile = self.keyfile_path();
        let profile = self.profile();
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        let (password, guard) = (job.password.as_bytes(), &mut self.attempt_guard);
        let checked = umbra_win::awake(|| {
            vault_v2::confirm_password(vault, password, keyfile.as_deref(), profile, guard)
        });
        job.password.zeroize();
        if let Err(e) = checked {
            job.error = Some(e);
            self.output = Some(job);
            return;
        }

        // 2. For KeePass, the new file's own password.
        if kind == OutputKind::Kdbx {
            if self.secure_entry_active() {
                match self.ask_secure(
                    t!("Parola fișierului KeePass"),
                    t!("Alege parola cu care se va deschide fișierul KeePass, apoi tasteaz-o încă o dată."),
                    true,
                ) {
                    SecureAsk::Got(p) => {
                        job.new_password_again = SecretText::from_str(p.as_str());
                        job.new_password = p;
                    }
                    _ => return,
                }
            }
            if job.new_password.is_empty() || job.new_password != job.new_password_again {
                job.new_password.zeroize();
                job.new_password_again.zeroize();
                job.error = Some(t!("Parola nouă lipsește sau cele două nu sunt la fel.").into());
                self.output = Some(job);
                return;
            }
        }

        // 3. Where it goes, then the work.
        let (name, ext) = kind.extension();
        let Some(path) = rfd::FileDialog::new()
            .add_filter(name, &[ext])
            .set_file_name(format!("seif-umbra.{ext}"))
            .save_file()
        else {
            return;
        };
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        let items = match export::collect(vault, job.with_totp) {
            Ok(items) => items,
            Err(e) => {
                self.status_banner = Some((e, true));
                return;
            }
        };
        let count = items.len();
        let result: Result<String, String> = match kind {
            OutputKind::Csv => write_text(&path, &export::to_csv(&items)),
            OutputKind::Kdbx => export::to_kdbx(&items, job.new_password.as_str())
                .and_then(|bytes| write_whole(&path, &bytes)),
        };
        job.new_password.zeroize();
        job.new_password_again.zeroize();
        drop(items);
        self.status_banner = Some(match result {
            Ok(where_to) => (tf!("{}: {count} elemente în {where_to}.", kind.title()), false),
            Err(e) => (e, true),
        });
    }
}

fn write_text(path: &std::path::Path, text: &str) -> Result<String, String> {
    write_whole(path, text.as_bytes())
}

/// Written beside its place first: when the disk is full, a file already there stays as it was.
fn write_whole(path: &std::path::Path, mut bytes: &[u8]) -> Result<String, String> {
    crate::vault_backup::write_checked(&mut bytes, path, None)
        .map(|()| path.display().to_string())
        .map_err(|e| tf!("Fișierul nu a putut fi scris: {e}"))
}
