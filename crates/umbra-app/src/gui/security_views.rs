//! The "Securitate" menu: its tools in the second row and their screens (Protecții, Parola
//! principală, Cip și recuperare, Copii de rezervă, Setări). Each opens in place of the
//! password list.

use super::tools_views::centred;
use super::*;
use crate::tools::audit::{crack_time_ro, Strength};

const RED: egui::Color32 = egui::Color32::from_rgb(255, 92, 92);
const SOFT: egui::Color32 = egui::Color32::from_rgb(140, 155, 175);

/// The protections the user can turn on in "Setări".
const IN_SETTINGS: [&str; 2] = [
    n!("Fereastra e ascunsă din capturile de ecran"),
    n!("Parolele se tastează pe ecranul securizat"),
];

/// What each protection does, in plain words.
fn protection_detail(label: &str) -> &'static str {
    match label {
        "Cheia seifului blocată în RAM" => t!("Cheia stă doar în memoria de lucru; Windows nu o mută pe disc, în fișierul de paginare."),
        "Cheia seifului criptată în RAM" => t!("Între două folosiri, cheia stă criptată în memorie."),
        "Memoria Umbra închisă altor programe" => t!("Celelalte programe pornite de tine nu pot citi memoria Umbra."),
        "Se încarcă doar biblioteci semnate" => t!("În Umbra intră doar biblioteci (DLL) semnate de Microsoft."),
        "Extensiile injectate de alte programe sunt blocate" => t!("Programele care se agață de toate ferestrele nu intră în Umbra."),
        "Bibliotecile din rețea și din dosare nesigure sunt blocate" => t!("Umbra nu încarcă biblioteci aflate pe rețea sau în dosare cu drepturi scăzute."),
        "Codul generat în timpul rulării e interzis" => t!("În memoria Umbra nu se poate crea cod nou cât rulează."),
        "Fereastra e ascunsă din capturile de ecran" => t!("Programele obișnuite care fac capturi sau filmează ecranul văd fereastra neagră."),
        "Parolele se tastează pe ecranul securizat" => t!("Parola principală se scrie pe un ecran separat, unde programele obișnuite nu ajung."),
        "Blocare la Win+L, schimbarea utilizatorului și repaus" => t!("Seiful se blochează singur când blochezi Windows, schimbi utilizatorul sau calculatorul intră în repaus."),
        "Fără copii ale memoriei la o cădere" => t!("Dacă Umbra se oprește brusc, Windows nu păstrează memoria ei într-un fișier de eroare."),
        "Niciun depanator atașat" => t!("Niciun program nu urmărește Umbra pas cu pas."),
        _ => "",
    }
}

/// A screen's title inside a card.
pub(super) fn card_title(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(19.0).strong());
    ui.add_space(4.0);
}

/// A plain explanation in the soft label colour.
pub(super) fn note(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(14.5).color(SOFT));
}

/// Said when the data or the open vault is on a network drive or in a folder copied to the
/// internet, and before it is moved there.
fn place_warning(ui: &mut egui::Ui, places: &[&std::path::Path]) {
    let text = if places.iter().any(|p| umbra_win::is_on_network(p)) {
        t!("Folderul e pe rețea: cine are acces la el poate copia sau șterge seiful. Ține o copie și în altă parte.").to_string()
    } else if let Some(service) = places.iter().find_map(|p| umbra_win::synced_by(p)) {
        tf!("Folderul e în {service}: cine intră în contul tău poate copia sau șterge seiful. Ține o copie și în altă parte.")
    } else {
        return;
    };
    ui.add_space(4.0);
    ui.label(egui::RichText::new(text).color(THEME_WARN));
    note(ui, t!("Riscurile sunt foarte mici, dar există. Dacă seiful e legat de cipul calculatorului, sunt și mai mici: o copie furată nu se deschide doar cu parola principală."));
}

impl UmbraGuiApp {
    /// "Datele tale": where the folder "Date" and the open vault are, and moving the folder.
    fn data_card(&mut self, ui: &mut egui::Ui) {
        let data = places::data_dir();
        let vault = PathBuf::from(self.vault_path_str.trim());
        let mut go = None;
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(t!("Datele tale")).size(16.0).strong());
            note(ui, t!("În folderul „Date” stau setările și seifurile noi. Copiază-l ca să ai totul pe alt calculator sau pe stick."));
            ui.add_space(6.0);
            let mut place = |ui: &mut egui::Ui, name: &str, path: &std::path::Path, folder: &std::path::Path| {
                ui.horizontal(|ui| {
                    ui.label(name);
                    ui.add(egui::Label::new(egui::RichText::new(path.display().to_string()).monospace()).wrap());
                });
                if ui.small_button(t!("Deschide folderul")).clicked() {
                    let _ = std::fs::create_dir_all(folder);
                    if let Err(e) = umbra_win::open_folder(folder) {
                        self.data_note = Some((tf!("Folderul nu s-a deschis: {e}"), true));
                    }
                }
            };
            ui.push_id("data_dir", |ui| place(ui, t!("Folderul Date:"), &data, &data));
            ui.add_space(4.0);
            if let Some(folder) = vault.parent().filter(|_| self.vault.is_some()) {
                ui.push_id("data_vault", |ui| place(ui, t!("Seiful deschis:"), &vault, folder));
                if !vault.starts_with(&data) {
                    ui.label(egui::RichText::new(t!("Seiful e în afara folderului „Date”: se copiază separat.")).color(THEME_WARN));
                }
            }
            if self.data_ask.is_none() {
                let open_vault = if self.vault.is_some() { &vault } else { &data };
                place_warning(ui, &[&data, open_vault]);
            }
            ui.add_space(6.0);
            match self.data_ask.clone() {
                _ if self.data_moving.is_some() => {
                    ui.label(egui::RichText::new(t!("Se mută datele. Așteaptă până apare mesajul că s-au mutat.")).size(15.0).color(THEME_WARN));
                }
                None => {
                    if ui.button(t!("Alege alt loc pentru Date")).clicked() {
                        if let Some(dir) = rfd::FileDialog::new().set_title(t!("Unde să stea folderul Date")).pick_folder() {
                            self.data_note = None;
                            match places::plan(&dir) {
                                Ok(plan) => self.data_ask = Some(plan),
                                Err(why) => self.data_note = Some((why, true)),
                            }
                        }
                    }
                }
                Some(plan) => {
                    let text = match &plan {
                        places::Plan::Move(to) => tf!("Tot ce e în „Date” se mută în „{}”, iar seiful se blochează.", to.display()),
                        places::Plan::Use(dir) => tf!("În „{}” e deja un folder „Date”: Umbra îl folosește pe acela, iar cel de acum rămâne unde e. Seiful se blochează.", dir.display()),
                    };
                    ui.label(egui::RichText::new(text).color(THEME_WARN));
                    let (places::Plan::Move(place) | places::Plan::Use(place)) = &plan;
                    place_warning(ui, &[place]);
                    ui.horizontal(|ui| {
                        if ui.button("Da").clicked() {
                            go = Some(plan);
                        }
                        if ui.button(t!("Renunță")).clicked() {
                            self.data_ask = None;
                        }
                    });
                }
            }
            if let Some((text, bad)) = &self.data_note {
                ui.label(egui::RichText::new(text).color(if *bad { RED } else { SOFT }));
            }
        });
        if let Some(plan) = go {
            self.data_ask = None;
            self.data_note = None;
            self.data_moving = Some((plan, 2));
        }
    }

    pub(super) fn move_data(&mut self, plan: &places::Plan) {
        let old = places::data_dir();
        self.panic_lock();
        // The copy made at this lock is written in "Date".
        if !umbra_win::awake(|| vault_backup::wait(Duration::from_secs(60))) {
            self.data_note = Some((t!("Se scriu încă copiile de rezervă: încearcă din nou când termină.").into(), true));
            return;
        }
        match umbra_win::awake(|| places::carry_out(plan)) {
            Err(e) => self.status_banner = Some((e, true)),
            Ok((new, left)) => {
                if let places::Plan::Use(_) = plan {
                    // Its own vaults, so saving the settings does not write the old ones over them.
                    let settings = read_ui_settings();
                    if let Some(path) = settings.vault_path.filter(|p| !p.is_empty()) {
                        self.vault_path_str = path;
                    }
                    self.keyfile_path_str = settings.keyfile_path.unwrap_or_default();
                    self.recent_vaults = settings.recent_vaults.unwrap_or_default();
                } else {
                    let moved = |path: &mut String| {
                        if let Ok(inside) = PathBuf::from(path.trim()).strip_prefix(&old) {
                            *path = new.join(inside).to_string_lossy().into_owned();
                        }
                    };
                    moved(&mut self.vault_path_str);
                    moved(&mut self.keyfile_path_str);
                    self.recent_vaults.iter_mut().for_each(moved);
                }
                self.remember_settings();
                let mut text = tf!("Folderul „Date” e acum în „{}”.", new.display());
                let bad = left.is_some();
                if let Some(left) = left {
                    text.push(' ');
                    text.push_str(&left);
                }
                self.status_banner = Some((text, bad));
            }
        }
    }
}

/// A large button; the main one is filled with cyan.
pub(super) fn big_button(ui: &mut egui::Ui, text: &str, main: bool) -> egui::Response {
    let label = egui::RichText::new(text).size(16.0).strong();
    let button = if main {
        egui::Button::new(label.color(THEME_DEEP)).fill(THEME_CYAN)
    } else {
        egui::Button::new(label)
    };
    let button = button.rounding(10.0).min_size(egui::vec2(240.0, 40.0));
    // In a row the text sits in the middle of the button; a row inside a row would sit lower.
    if ui.layout().is_horizontal() {
        ui.add(button)
    } else {
        ui.horizontal(|ui| ui.add(button)).inner
    }
}

/// A red button, for what cannot be taken back in one click.
fn danger_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(text).size(15.0).strong().color(egui::Color32::WHITE))
            .fill(egui::Color32::from_rgb(170, 40, 40))
            .rounding(10.0)
            .min_size(egui::vec2(200.0, 38.0)),
    )
}

/// An on/off switch, cyan when on.
pub(super) fn switch(ui: &mut egui::Ui, on: &mut bool, name: &str) -> egui::Response {
    let size = egui::vec2(50.0, 26.0);
    let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, *on, name));
    let t = ui.ctx().animate_bool_responsive(response.id, *on);
    let fill = if *on {
        egui::Color32::from_rgb(0, 110, 130)
    } else {
        THEME_LINE
    };
    ui.painter().rect_filled(rect, size.y / 2.0, fill);
    let x = egui::lerp((rect.left() + 13.0)..=(rect.right() - 13.0), t);
    let knob = if *on { THEME_CYAN } else { egui::Color32::from_rgb(200, 208, 220) };
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), 10.0, knob);
    response
}

/// A ring filled to `fraction`, with `text` in the middle.
fn ring(ui: &mut egui::Ui, fraction: f32, color: egui::Color32, text: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(110.0, 110.0), egui::Sense::hover());
    let center = rect.center();
    let painter = ui.painter();
    painter.circle_stroke(center, 48.0, egui::Stroke::new(9.0_f32, THEME_LINE));
    let fraction = fraction.clamp(0.0, 1.0);
    if fraction > 0.0 {
        let steps = (96.0 * fraction).ceil().max(2.0) as usize;
        let points: Vec<egui::Pos2> = (0..=steps)
            .map(|i| {
                let angle = -std::f32::consts::FRAC_PI_2
                    + std::f32::consts::TAU * fraction * i as f32 / steps as f32;
                center + 48.0 * egui::vec2(angle.cos(), angle.sin())
            })
            .collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(9.0_f32, color)));
    }
    painter.text(center, egui::Align2::CENTER_CENTER, text, egui::FontId::proportional(26.0), egui::Color32::WHITE);
}

/// A round mark: cyan check or red cross, drawn.
fn mark(ui: &mut egui::Ui, ok: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
    let c = rect.center();
    let color = if ok { THEME_CYAN } else { RED };
    let painter = ui.painter();
    painter.circle_stroke(c, 13.0, egui::Stroke::new(2.0_f32, color));
    let stroke = egui::Stroke::new(2.5_f32, color);
    if ok {
        painter.line_segment([c + egui::vec2(-6.0, 0.5), c + egui::vec2(-1.5, 5.0)], stroke);
        painter.line_segment([c + egui::vec2(-1.5, 5.0), c + egui::vec2(6.5, -4.5)], stroke);
    } else {
        painter.line_segment([c + egui::vec2(-5.0, -5.0), c + egui::vec2(5.0, 5.0)], stroke);
        painter.line_segment([c + egui::vec2(5.0, -5.0), c + egui::vec2(-5.0, 5.0)], stroke);
    }
}

/// "3 minute", "1 minut și 30 de secunde", "45 de secunde".
fn duration_ro(secs: u64) -> String {
    fn count(n: u64, one: &str, many: &str) -> String {
        match n {
            1 => format!("1 {one}"),
            n if umbra_lang::de(n) => tf!("{n} de {many}"),
            n => format!("{n} {many}"),
        }
    }
    let (m, s) = (secs / 60, secs % 60);
    match (m, s) {
        (0, s) => count(s, t!("secundă"), t!("secunde")),
        (m, 0) => count(m, t!("minut"), t!("minute")),
        (m, s) => tf!("{} și {}", count(m, t!("minut"), t!("minute")), count(s, t!("secundă"), t!("secunde"))),
    }
}

/// "ultimele 10 copii", "ultimele 25 de copii".
fn copies_ro(n: usize) -> String {
    tf!("ultimele {n} {}", if n >= 20 { t!("de copii") } else { t!("copii") })
}

/// A screen of this menu: a column at most `max` wide, scrolling.
pub(super) fn screen(ui: &mut egui::Ui, id: &str, max: f32, add: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(6.0);
            centred(ui, max, add);
            ui.add_space(16.0);
        });
}

impl UmbraGuiApp {
    /// The second row when "Securitate" is chosen.
    pub(super) fn security_tools(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>) {
        self.tool_row(ui, go_to, &[
            (NavTab::MasterPassword, Icon::MasterKey, t!("Parola principală"), t!("Schimbă parola cu care se deschide seiful")),
            (NavTab::Chip, Icon::Chip, t!("Cip și recuperare"), t!("Cipul TPM, codurile de recuperare, formatul seifului")),
            (NavTab::Backups, Icon::Backups, t!("Copii de rezervă"), t!("Copiile seifului și restaurarea lor")),
            (NavTab::Security, Icon::Protections, t!("Protecții"), t!("Ce protecții sunt active acum")),
        ]);
    }

    /// What opening a screen of this menu reads once.
    pub(super) fn security_tab_opened(&mut self, tab: NavTab) {
        match tab {
            NavTab::Security => self.protections_at = None,
            NavTab::Chip if self.tpm2_available => self.chip_info = vault_v2::chip_counter(),
            _ => {}
        }
    }

    // -----------------------------------------------------------------------------------------
    // Protecții
    // -----------------------------------------------------------------------------------------

    /// The language of the texts, from the next frame on. What was written before in the other one
    /// is written again or goes away.
    pub(super) fn set_language(&mut self, english: bool) {
        if english == umbra_lang::english() {
            return;
        }
        umbra_lang::set_english(english);
        self.status_banner = None;
        self.auth_error = None;
        self.remember_settings();
    }

    pub(super) fn render_protections_tab(&mut self, ui: &mut egui::Ui) {
        self.refresh_protections();
        let list = self.protections.clone();
        let on = list.iter().filter(|(ok, _)| *ok).count();
        let total = list.len();
        let mut to_settings = false;
        screen(ui, "protections", 1000.0, |ui| {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let color = if on == total { THEME_CYAN } else { THEME_WARN };
                    ring(ui, on as f32 / total.max(1) as f32, color, &format!("{on}/{total}"));
                    ui.add_space(18.0);
                    ui.vertical(|ui| {
                        ui.add_space(20.0);
                        let headline = if on == total {
                            tf!("Toate cele {total} protecții sunt active.")
                        } else {
                            tf!("{on} din {total} protecții sunt active.")
                        };
                        ui.label(egui::RichText::new(headline).size(24.0).strong().color(color));
                        note(ui, t!("Umbra le întreabă pe Windows din câteva în câteva secunde."));
                    });
                });
            });
            ui.add_space(10.0);
            let half = total.div_ceil(2);
            ui.columns(2, |cols| {
                for (i, (ok, label)) in list.iter().enumerate() {
                    let ui = &mut cols[if i < half { 0 } else { 1 }];
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            mark(ui, *ok);
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                let color = if *ok { egui::Color32::WHITE } else { RED };
                                ui.label(egui::RichText::new(show(label)).size(15.5).strong().color(color));
                                ui.add(egui::Label::new(
                                    egui::RichText::new(protection_detail(label)).size(13.5).color(SOFT),
                                ).wrap());
                                if !*ok && IN_SETTINGS.contains(label) && ui.button(t!("Pornește din Setări")).clicked() {
                                    to_settings = true;
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
            });
        });
        if to_settings {
            self.set_tab(NavTab::Settings);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Parola principală
    // -----------------------------------------------------------------------------------------

    pub(super) fn render_master_password_tab(&mut self, ui: &mut egui::Ui) {
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        let can = vault_v2::can_change_password(vault);
        let v1_main = !vault.is_v2() && vault.slot() == SlotKind::Hidden;
        let secure = self.secure_entry_active();
        let has_keyfile = self.keyfile_path().is_some();
        let mut go_chip = false;
        let mut change = false;
        let mut ask_secure = false;
        screen(ui, "master_password", 600.0, |ui| {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                card_title(ui, t!("Schimbă parola principală"));
                if !can {
                    if v1_main {
                        note(ui, t!("Seiful e în formatul vechi (v1). Parola se poate schimba după migrarea la formatul nou, din „Cip și recuperare”."));
                        ui.add_space(10.0);
                        go_chip = big_button(ui, t!("Mergi la Cip și recuperare"), false).clicked();
                    }
                    return;
                }
                note(ui, t!("Îți trebuie parola de acum. Codurile de recuperare rămân aceleași. Copiile de rezervă făcute până acum se deschid în continuare cu parola veche."));
                if has_keyfile {
                    note(ui, t!("Fișierul-cheie rămâne același."));
                }
                ui.add_space(12.0);
                if secure {
                    note(ui, t!("Parolele se tastează pe ecranul securizat: întâi parola de acum, apoi parola nouă, de două ori."));
                    ui.add_space(10.0);
                    ask_secure = big_button(ui, t!("Schimbă parola"), true).clicked();
                    return;
                }
                self.secure_entry_warning(ui);
                let width = ui.available_width();
                card_label(ui, t!("Parola de acum"));
                secret_field(ui, "mp_current", &mut self.mp_current, width, false, t!("Parola de acum"));
                ui.add_space(8.0);
                card_label(ui, t!("Parola nouă"));
                secret_field(ui, "mp_new", &mut self.mp_new, width, false, t!("Parola nouă"));
                if !self.mp_new.is_empty() {
                    let bits = f64::from(umbra_crypto::estimate_password_entropy_bits(self.mp_new.as_str()));
                    let strength = Strength::of(bits);
                    let color = match strength {
                        Strength::Weak => RED,
                        Strength::Fair => THEME_WARN,
                        Strength::Good => THEME_INDIGO,
                        Strength::Strong => THEME_CYAN,
                    };
                    ui.label(
                        egui::RichText::new(tf!("Parolă {} · ghicită în {}", strength.label(), crack_time_ro(bits)))
                            .color(color),
                    );
                }
                ui.add_space(8.0);
                card_label(ui, t!("Parola nouă, încă o dată"));
                secret_field(ui, "mp_confirm", &mut self.mp_confirm, width, false, t!("Parola nouă, încă o dată"));
                ui.add_space(14.0);
                change = big_button(ui, t!("Schimbă parola"), true).clicked();
            });
        });
        if go_chip {
            self.set_tab(NavTab::Chip);
        }
        if ask_secure {
            let SecureAsk::Got(current) = self.ask_secure(
                t!("Parola de acum"),
                t!("Tastează parola principală pe care o folosești acum."),
                false,
            ) else {
                return;
            };
            Self::take_secret(&mut self.mp_current, current);
            let SecureAsk::Got(new) = self.ask_secure(
                t!("Parola nouă"),
                t!("Tastează parola principală nouă, apoi încă o dată."),
                true,
            ) else {
                self.mp_current.zeroize();
                return;
            };
            self.mp_confirm.set(new.as_str());
            Self::take_secret(&mut self.mp_new, new);
            change = true;
        }
        if change {
            self.change_master_password();
        }
    }

    pub(super) fn change_master_password(&mut self) {
        let new = zeroize::Zeroizing::new(self.mp_new.as_str().to_owned());
        let result = if self.mp_current.is_empty() {
            Err(t!("Scrie parola de acum.").to_string())
        } else if self.mp_new.is_empty() {
            Err(t!("Scrie parola nouă.").to_string())
        } else if self.mp_new != self.mp_confirm {
            Err(t!("Parola nouă nu e la fel de ambele dăți.").to_string())
        } else if self.mp_new == self.mp_current {
            Err(t!("Parola nouă e la fel ca cea de acum.").to_string())
        } else if let Some(why) = self.easy_to_guess(&new) {
            Err(why)
        } else {
            let kf = self.keyfile_path();
            let profile = self.profile();
            let (current, new) = (self.mp_current.as_bytes(), self.mp_new.as_bytes());
            let guard = &mut self.attempt_guard;
            match self.vault.as_mut() {
                Some(vault) => umbra_win::awake(|| vault_v2::change_password(
                    vault, current, new, kf.as_deref(), profile, guard,
                )),
                None => return,
            }
        };
        self.mp_current.zeroize();
        self.mp_new.zeroize();
        self.mp_confirm.zeroize();
        self.status_banner = Some(match result {
            Ok(()) => (
                t!("Parola principală a fost schimbată. De acum seiful se deschide cu parola nouă; codurile de recuperare au rămas aceleași.").into(),
                false,
            ),
            Err(e) => (e, true),
        });
    }

    // -----------------------------------------------------------------------------------------
    // Cip și recuperare
    // -----------------------------------------------------------------------------------------

    pub(super) fn render_chip_tab(&mut self, ui: &mut egui::Ui) {
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        // The decoy looks like a vault without the chip, and shows nothing of the main one.
        let is_v2 = vault.is_v2() || vault.slot() == SlotKind::Decoy;
        let opened_by_password = vault.opened_by() == umbra_crypto::OpenedBy::Password;
        let window_status = vault_v2::update_window_status(vault);
        let leftovers = if vault.is_v2() { vault_v2::v1_leftovers(vault.path()) } else { Vec::new() };
        let kind = self.vault_kind;
        let tpm_bound = kind == Some(VaultKind::V2Tpm);

        let mut read_chip = false;
        let mut new_codes = false;
        let mut delete_leftovers = false;
        let mut prepare = false;
        let mut migrate = false;
        screen(ui, "chip", 760.0, |ui| {
            // The vault's format and binding.
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                card_title(ui, t!("Seiful"));
                let (headline, color, text) = match kind {
                    Some(VaultKind::V2Tpm) => (
                        t!("Format nou (v2), legat de cipul TPM"),
                        THEME_CYAN,
                        t!("Seiful se deschide doar pe acest calculator, cu parola corectă și cu aceeași pornire a calculatorului (PCR7). Pe alt calculator se deschide doar cu două coduri de recuperare."),
                    ),
                    Some(VaultKind::V2NoHardware) => (
                        t!("Format nou (v2), fără legare de cip"),
                        THEME_INDIGO,
                        t!("Parola și Argon2 sunt singura frână împotriva ghicirii parolei."),
                    ),
                    _ => (
                        t!("Format vechi (v1)"),
                        THEME_WARN,
                        t!("Migrarea la formatul nou aduce codurile de recuperare noi, schimbarea parolei, copiile de rezervă și, dacă vrei, legarea de cipul TPM."),
                    ),
                };
                ui.label(egui::RichText::new(headline).size(17.0).strong().color(color));
                note(ui, text);
                if !is_v2 {
                    ui.add_space(10.0);
                    if !self.show_migrate_dialog {
                        if big_button(ui, t!("Migrează la formatul nou…"), true).clicked() {
                            self.show_migrate_dialog = true;
                        }
                    } else {
                        note(ui, t!("Seiful e rescris în formatul nou, cu o cheie nouă; originalul se copiază alături și rămâne până îl ștergi. Seiful-momeală se păstrează. Introdu parola principală din nou:"));
                        if !self.secure_entry_active() {
                            self.secure_entry_warning(ui);
                            secret_field(ui, "migrate_password", &mut self.migrate_password, 320.0, false, t!("Parolă principală:"));
                        }
                        ui.add_enabled(
                            self.tpm2_available,
                            egui::Checkbox::new(&mut self.migrate_use_tpm, t!("Leagă seiful de cipul TPM 2.0 al acestui calculator")),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            migrate = big_button(ui, t!("Migrează"), true).clicked();
                            if big_button(ui, t!("Renunță"), false).clicked() {
                                self.show_migrate_dialog = false;
                                self.migrate_password.zeroize();
                            }
                        });
                    }
                }
            });
            ui.add_space(10.0);

            // The chip.
            if self.tpm2_available {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    card_title(ui, t!("Cipul TPM"));
                    match &self.chip_info {
                        Some(info) => {
                            let stop = info.max_tries.saturating_sub(vault_v2::CHIP_RESERVE.min(info.max_tries / 2));
                            let fraction = if info.max_tries == 0 { 0.0 } else { info.failed_tries as f32 / info.max_tries as f32 };
                            let color = if info.in_lockout || fraction >= 0.5 { RED } else if info.failed_tries > 0 { THEME_WARN } else { THEME_CYAN };
                            ui.label(
                                egui::RichText::new(tf!("Greșeli numărate de cip: {} din {}", info.failed_tries, info.max_tries))
                                    .size(16.0)
                                    .strong()
                                    .color(color),
                            );
                            let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 10.0), egui::Sense::hover());
                            ui.painter().rect_filled(rect, 5.0, THEME_LINE);
                            let mut filled = rect;
                            filled.set_width(rect.width() * fraction.clamp(0.0, 1.0));
                            if filled.width() > 0.0 {
                                ui.painter().rect_filled(filled, 5.0, color);
                            }
                            ui.add_space(4.0);
                            note(ui, &tf!(
                                "Numărătoarea e comună cu PIN-ul Windows Hello. Cipul iartă o greșeală la {}. Umbra se oprește la {stop}, ca Windows Hello să nu se blocheze.{}",
                                vault_v2::human_duration(Duration::from_secs(u64::from(info.recovery_seconds))),
                                if info.in_lockout { t!(" Cipul este blocat acum.") } else { "" }
                            ));
                        }
                        None => note(ui, t!("Contorul cipului nu a putut fi citit.")),
                    }
                    ui.add_space(8.0);
                    read_chip = ui.button(t!("Citește din nou")).clicked();

                    if tpm_bound {
                        ui.add_space(12.0);
                        ui.label(egui::RichText::new(t!("Actualizare de BIOS sau Secure Boot")).size(16.0).strong());
                        note(ui, t!("O actualizare de BIOS, de firmware sau de Secure Boot schimbă starea de pornire, iar cipul nu mai eliberează seiful. Pregătește-l chiar înainte: cât e activă, pregătirea lasă seiful să se deschidă cu parola și pe starea nouă. Se încheie singură după prima folosire, după o repornire fără schimbări sau după 7 zile."));
                        if let Some(status) = &window_status {
                            ui.label(egui::RichText::new(status).color(THEME_WARN));
                        }
                        ui.add_space(6.0);
                        if opened_by_password && !self.show_prepare_dialog {
                            let label = if window_status.is_some() { t!("Pornește pregătirea din nou") } else { t!("Pregătește actualizarea…") };
                            if big_button(ui, label, false).clicked() {
                                self.show_prepare_dialog = true;
                            }
                        }
                        if self.show_prepare_dialog {
                            note(ui, t!("Introdu parola principală din nou (o verifică cipul):"));
                            if !self.secure_entry_active() {
                                self.secure_entry_warning(ui);
                                secret_field(ui, "prepare_password", &mut self.prepare_password, 320.0, false, t!("Parolă principală:"));
                            }
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                prepare = big_button(ui, t!("Pornește pregătirea"), true).clicked();
                                if big_button(ui, t!("Renunță"), false).clicked() {
                                    self.show_prepare_dialog = false;
                                    self.prepare_password.zeroize();
                                }
                            });
                        }
                    }
                });
                ui.add_space(10.0);
            }

            // The recovery codes.
            if is_v2 {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    card_title(ui, t!("Coduri de recuperare"));
                    note(ui, t!("Oricare două din cele trei coduri deschid seiful fără parolă, pe orice calculator. Fă un set nou dacă ai pierdut un cod sau bănuiești că l-a văzut cineva: setul vechi nu mai funcționează după aceea."));
                    ui.add_space(10.0);
                    new_codes = big_button(ui, t!("Fă un set nou de coduri"), false).clicked();
                });
                ui.add_space(10.0);
            }

            if !leftovers.is_empty() {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    card_title(ui, t!("Rămășițe din formatul vechi"));
                    note(ui, t!("Aceste fișiere încă deschid datele de dinainte de migrare, cu vechea protecție:"));
                    for path in &leftovers {
                        ui.monospace(path.display().to_string());
                    }
                    ui.add_space(8.0);
                    delete_leftovers = danger_button(ui, t!("Am verificat seiful nou: șterge-le")).clicked();
                });
            }
        });

        if read_chip {
            self.chip_info = vault_v2::chip_counter();
        }
        if migrate {
            if self.secure_entry_active() {
                if let SecureAsk::Got(p) = self.ask_secure(t!("Migrare la formatul nou"), t!("Tastează parola principală a seifului."), false) {
                    Self::take_secret(&mut self.migrate_password, p);
                    self.try_migrate();
                }
            } else {
                self.try_migrate();
            }
        }
        if prepare {
            if self.secure_entry_active() {
                if let SecureAsk::Got(p) = self.ask_secure(
                    t!("Pregătire pentru actualizare"),
                    t!("Tastează parola principală; o verifică cipul TPM."),
                    false,
                ) {
                    Self::take_secret(&mut self.prepare_password, p);
                    self.try_prepare_for_update();
                }
            } else {
                self.try_prepare_for_update();
            }
        }
        if new_codes {
            let res = self
                .vault
                .as_mut()
                .ok_or_else(String::new)
                .and_then(vault_v2::new_code_set)
                .and_then(PrintableKit::from_kit);
            match res {
                Ok(kit) => self.start_ceremony(kit, t!("Set nou de coduri de recuperare. Setul vechi nu mai funcționează.").into()),
                Err(e) => self.status_banner = Some((e, true)),
            }
        }
        if delete_leftovers {
            if let Some(vault) = self.vault.as_ref() {
                self.status_banner = Some(match vault_v2::delete_v1_leftovers(vault) {
                    Ok(n) => (tf!("{n} fișiere din formatul vechi au fost suprascrise și șterse."), false),
                    Err(e) => (e, true),
                });
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Copii de rezervă
    // -----------------------------------------------------------------------------------------

    pub(super) fn render_backups_tab(&mut self, ui: &mut egui::Ui) {
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        if !vault_backup::supported(vault) {
            screen(ui, "backups", 760.0, |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    note(ui, t!("Copiile de rezervă nu sunt disponibile pentru acest seif."));
                });
            });
            return;
        }
        let path = vault.path().to_path_buf();
        let dir = vault_backup::copies_dir(&path);
        let copies = vault_backup::list(&path);
        let now = std::time::SystemTime::now();
        let mut make = false;
        let mut open_dir = false;
        let mut ask: Option<(std::path::PathBuf, String)> = None;
        let mut restore: Option<(std::path::PathBuf, String)> = None;
        let mut cancel = false;
        let pending = self.restore_ask.clone();
        screen(ui, "backups", 760.0, |ui| {
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                card_title(ui, t!("Copii de rezervă"));
                note(ui, &tf!(
                    "Umbra face singură o copie când deschizi seiful după mai mult de 24 de ore și una când îl blochezi sau închizi programul, dacă s-a schimbat ceva. Fiecare copie e citită înapoi după scriere. Se păstrează {}; numărul se alege în Setări.",
                    copies_ro(self.copies_kept)
                ));
                note(ui, t!("O copie se deschide cu parola și codurile de recuperare valabile în ziua în care a fost făcută."));
                ui.add_space(4.0);
                ui.label(egui::RichText::new(dir.display().to_string()).monospace().size(13.0).color(SOFT));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    make = big_button(ui, t!("Fă o copie acum"), true).clicked();
                    open_dir = big_button(ui, t!("Deschide dosarul"), false).clicked();
                });
            });
            ui.add_space(10.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                card_title(ui, t!("Copiile"));
                if copies.is_empty() {
                    note(ui, t!("Încă nu există nicio copie."));
                }
                for (i, copy) in copies.iter().enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    let when = copy.when();
                    let days = now
                        .duration_since(copy.made)
                        .map(|d| (d.as_secs() / 86_400) as i64)
                        .unwrap_or(0);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new(&when).size(16.0).strong());
                            let mut line = crate::tools::audit::age_ro(days);
                            if copy.before_restore {
                                line.push_str(t!(" · starea de dinaintea unei restaurări"));
                            }
                            if copy.at_closing {
                                line.push_str(t!(" · la închidere"));
                            }
                            note(ui, &line);
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let asking = pending.as_ref().is_some_and(|(p, _)| *p == copy.path);
                            if !asking && ui.add(egui::Button::new(t!("Restaurează…")).min_size(egui::vec2(130.0, 32.0))).clicked() {
                                ask = Some((copy.path.clone(), when.clone()));
                            }
                        });
                    });
                    if pending.as_ref().is_some_and(|(p, _)| *p == copy.path) {
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(tf!(
                                "Seiful revine la starea din {when} și se blochează; îl deschizi apoi cu parola valabilă atunci. Starea de acum se păstrează întâi ca o copie, deci și restaurarea se poate anula la fel."
                            ))
                            .color(THEME_WARN),
                        );
                        ui.horizontal(|ui| {
                            if danger_button(ui, t!("Da, restaurează")).clicked() {
                                restore = Some((copy.path.clone(), when.clone()));
                            }
                            if big_button(ui, t!("Renunță"), false).clicked() {
                                cancel = true;
                            }
                        });
                    }
                }
            });
        });
        if let Some(a) = ask {
            self.restore_ask = Some(a);
        }
        if cancel {
            self.restore_ask = None;
        }
        if open_dir {
            let _ = std::fs::create_dir_all(&dir);
            let _ = umbra_win::open_folder(&dir);
        }
        if make {
            let keep = self.copies_kept;
            if let Some(vault) = self.vault.as_ref() {
                self.status_banner = Some(match umbra_win::awake(|| vault_backup::make(vault, vault_backup::CopyKind::Manual, keep)) {
                    Ok(vault_backup::Made { unreadable: Some(e), .. }) => (e, true),
                    Ok(_) => (t!("Copie făcută și verificată.").into(), false),
                    Err(e) => (e, true),
                });
            }
        }
        if let Some((copy, when)) = restore {
            self.restore_ask = None;
            self.restore_copy(&copy, &when);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Setări
    // -----------------------------------------------------------------------------------------

    pub(super) fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        let mut language = None;
        let mut save = false;
        let mut capture_changed = false;
        let mut secure_changed = false;
        screen(ui, "settings", 760.0, |ui| {
            let row = |ui: &mut egui::Ui, on: &mut bool, title: &str, detail: &str| -> bool {
                let mut changed = false;
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        changed = switch(ui, on, title).changed();
                        ui.add_space(10.0);
                        ui.vertical(|ui| {
                            ui.label(egui::RichText::new(title).size(16.0).strong());
                            note(ui, detail);
                        });
                    });
                });
                ui.add_space(8.0);
                changed
            };
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(t!("Limba")).size(16.0).strong());
                ui.horizontal(|ui| {
                    for (name, english) in [("Română", false), ("English", true)] {
                        if ui.radio(umbra_lang::english() == english, name).clicked() {
                            language = Some(english);
                        }
                    }
                });
            });
            ui.add_space(8.0);
            secure_changed = row(
                ui,
                &mut self.secure_entry,
                t!("Ecranul securizat pentru parole"),
                t!("Parola principală se tastează pe un ecran separat al Windows, unde alte programe nu văd tastele."),
            );
            if let Some(reason) = self.secure_entry_failed.clone() {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(tf!("Ecranul securizat nu a mers ultima dată: {reason}.")).color(THEME_WARN));
                    if ui.button(t!("Încearcă din nou")).clicked() {
                        self.secure_entry_failed = None;
                    }
                });
                ui.add_space(8.0);
            }
            capture_changed = row(
                ui,
                &mut self.anti_capture,
                t!("Ascunde fereastra din capturile de ecran"),
                t!("Programele obișnuite care fac capturi, filmează ecranul sau îl partajează văd fereastra Umbra neagră."),
            );

            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(t!("Blocarea automată")).size(16.0).strong());
                note(ui, &tf!("Seiful se blochează după {} fără activitate.", duration_ro(self.idle_lock_secs)));
                ui.add_space(4.0);
                let r = ui.add(egui::Slider::new(&mut self.idle_lock_secs, 30..=900).step_by(30.0).show_value(false));
                save |= r.drag_stopped() || (r.changed() && !r.dragged());
            });
            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(t!("Golirea clipboardului")).size(16.0).strong());
                note(ui, &tf!("O parolă copiată se șterge din clipboard după {}.", duration_ro(self.clipboard_ttl_secs)));
                ui.add_space(4.0);
                let r = ui.add(egui::Slider::new(&mut self.clipboard_ttl_secs, 5..=60).show_value(false));
                save |= r.drag_stopped() || (r.changed() && !r.dragged());
            });
            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(t!("Copiile de rezervă")).size(16.0).strong());
                note(ui, &tf!("Se păstrează {} ale seifului. Cele mai vechi se șterg la următoarea copie.", copies_ro(self.copies_kept)));
                ui.add_space(4.0);
                let r = ui.add(egui::Slider::new(&mut self.copies_kept, vault_backup::KEEP_RANGE).show_value(false));
                save |= r.drag_stopped() || (r.changed() && !r.dragged());
            });
            ui.add_space(8.0);
            self.data_card(ui);
            self.coffee_card(ui);
        });
        if let Some(english) = language {
            self.set_language(english);
        }
        if capture_changed {
            if let Some(hwnd) = self.hwnd_isize {
                umbra_win::set_exclude_from_capture(hwnd, self.anti_capture);
            }
            self.protections_at = None;
        }
        if secure_changed {
            self.protections_at = None;
        }
        if save || secure_changed {
            self.remember_settings();
        }
    }

    // -----------------------------------------------------------------------------------------
    // Parole compromise
    // -----------------------------------------------------------------------------------------
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The warning is shown before "Date" is moved to the network and while the open vault is
    /// there, and never for places on this computer.
    #[test]
    fn a_folder_on_the_network_is_warned_about() {
        let (mut app, dir) = crate::gui::tests::app_with_entry();
        let warned = |app: &mut UmbraGuiApp| {
            let ctx = egui::Context::default();
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.data_card(ui));
            });
            let shown = |needle: &str| {
                out.shapes.iter().filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text().contains(needle))).count()
            };
            assert_eq!(shown("Folderul e pe rețea"), shown("legat de cipul calculatorului"));
            shown("Folderul e pe rețea")
        };
        assert_eq!(warned(&mut app), 0);
        app.data_ask = Some(places::Plan::Move(dir.join("alt loc")));
        assert_eq!(warned(&mut app), 0);
        app.data_ask = Some(places::Plan::Move(PathBuf::from(r"\\server\acte\Date Umbra")));
        assert_eq!(warned(&mut app), 1);
        app.data_ask = Some(places::Plan::Use(PathBuf::from(r"\\server\acte\Date")));
        assert_eq!(warned(&mut app), 1);
        app.data_ask = None;
        app.vault_path_str = r"\\server\acte\Date\vault.dat".into();
        assert_eq!(warned(&mut app), 1);
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same for a folder that Google Drive or OneDrive copies to the internet.
    #[test]
    fn a_folder_copied_to_the_internet_is_warned_about() {
        let (mut app, dir) = crate::gui::tests::app_with_entry();
        let warned = |app: &mut UmbraGuiApp, service: &str| {
            let ctx = egui::Context::default();
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.data_card(ui));
            });
            let shown = |needle: &str| {
                out.shapes.iter().filter(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text().contains(needle))).count()
            };
            assert_eq!(shown("Folderul e în"), shown("legat de cipul calculatorului"));
            assert_eq!(shown("Folderul e pe rețea"), 0);
            shown(&format!("Folderul e în {service}: cine intră în contul tău"))
        };
        for (service, folder) in [("Google Drive", r"Q:\My Drive"), ("OneDrive", r"Q:\OneDrive")] {
            let place = PathBuf::from(folder).join("Date");
            assert_eq!(warned(&mut app, service), 0);
            app.data_ask = Some(places::Plan::Move(place.clone()));
            assert_eq!(warned(&mut app, service), 1);
            app.data_ask = Some(places::Plan::Use(place.clone()));
            assert_eq!(warned(&mut app, service), 1);
            app.data_ask = None;
            let local = std::mem::replace(&mut app.vault_path_str, place.join("vault.dat").display().to_string());
            assert_eq!(warned(&mut app, service), 1);
            app.vault_path_str = local;
        }
        drop(app);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn durations_in_words() {
        assert_eq!(duration_ro(30), "30 de secunde");
        assert_eq!(duration_ro(5), "5 secunde");
        assert_eq!(duration_ro(60), "1 minut");
        assert_eq!(duration_ro(180), "3 minute");
        assert_eq!(duration_ro(90), "1 minut și 30 de secunde");
        assert_eq!(duration_ro(900), "15 minute");
    }

    #[test]
    fn every_protection_is_explained() {
        for label in IN_SETTINGS {
            assert!(!protection_detail(label).is_empty());
        }
    }
}
