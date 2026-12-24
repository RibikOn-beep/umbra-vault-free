//! The screen of the Generator.

use super::*;
use crate::tools::audit::{crack_time_ro, Strength};
use crate::tools::generator::{passphrase_bits, password_bits};

/// What the Generator makes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GenMode {
    Password,
    Phrase,
    Alias,
}

/// The separators a passphrase can use: what is shown, what is put between the words.
const SEPARATORS: [(&str, &str); 4] = [(n!("cratimă  -"), "-"), (n!("punct  ."), "."), (n!("liniuță jos  _"), "_"), (n!("spațiu"), " ")];

/// The colour of a strength: red, indigo, then cyan.
fn strength_color(strength: Strength) -> egui::Color32 {
    match strength {
        Strength::Weak => egui::Color32::from_rgb(255, 92, 92),
        Strength::Fair => THEME_WARN,
        Strength::Good => THEME_INDIGO,
        Strength::Strong => THEME_CYAN,
    }
}

/// A big choice button: filled with cyan when chosen.
fn choice_button(ui: &mut egui::Ui, text: &str, chosen: bool, size: egui::Vec2) -> egui::Response {
    let label = egui::RichText::new(text).size(16.0).strong();
    let button = if chosen {
        egui::Button::new(label.color(THEME_DEEP)).fill(THEME_CYAN)
    } else {
        egui::Button::new(label)
    };
    ui.add(button.rounding(10.0).min_size(size))
}

/// A small on/off chip: "✔ A–Z" in cyan when on.
pub(super) fn chip(ui: &mut egui::Ui, text: &str, on: bool) -> egui::Response {
    let label = if on { format!("✔  {text}") } else { text.to_owned() };
    let button = if on {
        egui::Button::new(egui::RichText::new(label).size(15.0).color(egui::Color32::WHITE))
            .fill(egui::Color32::from_rgb(0, 78, 94))
            .stroke(egui::Stroke::new(1.0_f32, THEME_CYAN))
    } else {
        egui::Button::new(egui::RichText::new(label).size(15.0))
    };
    ui.add(button.rounding(16.0).min_size(egui::vec2(70.0, 32.0)))
}

/// A bar of `fraction` (0–1) in `color`, on the edge colour.
fn level_bar(ui: &mut egui::Ui, width: f32, height: f32, fraction: f32, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    ui.painter().rect_filled(rect, height / 2.0, THEME_LINE);
    let mut filled = rect;
    filled.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    if filled.width() > 0.0 {
        ui.painter().rect_filled(filled, height / 2.0, color);
    }
}

/// The content of a tool, centred and at most `max` wide.
pub(super) fn centred(ui: &mut egui::Ui, max: f32, add: impl FnOnce(&mut egui::Ui)) {
    let width = ui.available_width().min(max);
    let margin = ((ui.available_width() - width) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(margin);
        ui.vertical(|ui| {
            ui.set_width(width);
            add(ui);
        });
    });
}

impl UmbraGuiApp {
    fn gen_sets(&self) -> CharSets {
        CharSets {
            upper: self.gen_upper,
            lower: self.gen_lower,
            digits: self.gen_digits,
            symbols: self.gen_symbols,
            no_lookalikes: self.gen_no_lookalikes,
        }
    }

    /// A new result, with the current choices.
    fn regenerate(&mut self) {
        self.gen_output = match self.gen_mode {
            GenMode::Password => generate_password_with(self.gen_length, self.gen_sets()),
            GenMode::Phrase => generate_passphrase_with(
                self.gen_words,
                SEPARATORS[self.gen_separator.min(SEPARATORS.len() - 1)].1,
                self.gen_phrase_extras,
            ),
            GenMode::Alias => generate_alias(&self.gen_alias_hint),
        };
    }

    /// "Generator": the kind to make, the result in large letters with its strength, the
    /// choices, and three large buttons. Every change makes a new result at once.
    pub(super) fn render_generator_tab(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut copy = false;
        let mut use_it = false;
        egui::ScrollArea::vertical()
            .id_salt("generator_view")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                centred(ui, 860.0, |ui| {
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let width = ui.available_width();
                        let gap = 12.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            let size = egui::vec2((width - 2.0 * gap) / 3.0, 46.0);
                            for (mode, text) in [
                                (GenMode::Password, t!("Parolă")),
                                (GenMode::Phrase, t!("Frază din cuvinte")),
                                (GenMode::Alias, t!("Nume de utilizator")),
                            ] {
                                if choice_button(ui, text, self.gen_mode == mode, size).clicked()
                                    && self.gen_mode != mode
                                {
                                    self.gen_mode = mode;
                                    changed = true;
                                }
                            }
                        });
                        ui.add_space(16.0);

                        // The result.
                        egui::Frame::none()
                            .fill(THEME_DEEP)
                            .stroke(egui::Stroke::new(1.0_f32, THEME_LINE))
                            .rounding(10.0)
                            .inner_margin(egui::Margin::symmetric(18.0, 22.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.vertical_centered(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(&self.gen_output)
                                                .monospace()
                                                .size(28.0)
                                                .color(egui::Color32::WHITE),
                                        )
                                        .wrap(),
                                    );
                                });
                            });
                        ui.add_space(12.0);

                        // Its strength, in words.
                        let bits = match self.gen_mode {
                            GenMode::Password => Some(password_bits(self.gen_length, self.gen_sets())),
                            GenMode::Phrase => Some(passphrase_bits(self.gen_words, self.gen_phrase_extras)),
                            GenMode::Alias => None,
                        };
                        if let Some(bits) = bits {
                            let strength = Strength::of(bits);
                            let color = strength_color(strength);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(t!("Putere:")).size(16.0));
                                ui.label(
                                    egui::RichText::new(strength.label()).size(16.0).strong().color(color),
                                );
                                ui.label(egui::RichText::new(tf!("({bits:.0} de biți)")).weak());
                            });
                            level_bar(ui, ui.available_width(), 10.0, (bits / 128.0) as f32, color);
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(tf!(
                                    "Un calculator foarte rapid, cu 10 miliarde de încercări pe secundă, ar avea nevoie de {} ca s-o ghicească.",
                                    crack_time_ro(bits)
                                ))
                                .weak(),
                            );
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    t!("Un nume întâmplător, care nu spune cine ești. Folosește câte unul pentru fiecare site."),
                                )
                                .weak(),
                            );
                        }
                        ui.add_space(14.0);
                        ui.separator();
                        ui.add_space(8.0);

                        // The choices.
                        match self.gen_mode {
                            GenMode::Password => {
                                ui.horizontal(|ui| {
                                    card_label(ui, t!("Lungime"));
                                    ui.label(
                                        egui::RichText::new(tf!("{} caractere", self.gen_length))
                                            .size(18.0)
                                            .strong(),
                                    );
                                });
                                ui.spacing_mut().slider_width = ui.available_width() - 20.0;
                                changed |= ui
                                    .add(egui::Slider::new(&mut self.gen_length, 8..=64).show_value(false))
                                    .changed();
                                ui.add_space(8.0);
                                ui.horizontal_wrapped(|ui| {
                                    card_label(ui, t!("Caractere"));
                                    let mut sets = [
                                        ("A–Z", self.gen_upper),
                                        ("a–z", self.gen_lower),
                                        ("0–9", self.gen_digits),
                                        ("!@#$", self.gen_symbols),
                                    ];
                                    let on_count = sets.iter().filter(|(_, on)| *on).count();
                                    for (text, on) in sets.iter_mut() {
                                        // The last set on stays on: a password needs some characters.
                                        if chip(ui, text, *on).clicked() && !(*on && on_count == 1) {
                                            *on = !*on;
                                            changed = true;
                                        }
                                    }
                                    [self.gen_upper, self.gen_lower, self.gen_digits, self.gen_symbols] =
                                        [sets[0].1, sets[1].1, sets[2].1, sets[3].1];
                                    if chip(ui, t!("Fără caractere care se confundă (0/O, 1/l/I)"), self.gen_no_lookalikes)
                                        .clicked()
                                    {
                                        self.gen_no_lookalikes = !self.gen_no_lookalikes;
                                        changed = true;
                                    }
                                });
                            }
                            GenMode::Phrase => {
                                ui.horizontal(|ui| {
                                    card_label(ui, t!("Cuvinte"));
                                    ui.label(egui::RichText::new(self.gen_words.to_string()).size(18.0).strong());
                                });
                                ui.spacing_mut().slider_width = ui.available_width() - 20.0;
                                changed |= ui
                                    .add(egui::Slider::new(&mut self.gen_words, 4..=10).show_value(false))
                                    .changed();
                                ui.add_space(8.0);
                                ui.horizontal_wrapped(|ui| {
                                    card_label(ui, t!("Între cuvinte"));
                                    for (i, (text, _)) in SEPARATORS.iter().enumerate() {
                                        if chip(ui, show(text), self.gen_separator == i).clicked() && self.gen_separator != i {
                                            self.gen_separator = i;
                                            changed = true;
                                        }
                                    }
                                });
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    if chip(ui, t!("O majusculă și o cifră (cerute de multe site-uri)"), self.gen_phrase_extras)
                                        .clicked()
                                    {
                                        self.gen_phrase_extras = !self.gen_phrase_extras;
                                        changed = true;
                                    }
                                });
                            }
                            GenMode::Alias => {
                                ui.horizontal(|ui| {
                                    card_label(ui, t!("Pentru site-ul"));
                                    changed |= ui
                                        .add(
                                            egui::TextEdit::singleline(&mut self.gen_alias_hint)
                                                .hint_text(t!("ex: github (nu e obligatoriu)"))
                                                .font(egui::TextStyle::Heading)
                                                .desired_width(320.0),
                                        )
                                        .changed();
                                });
                            }
                        }
                        ui.add_space(16.0);

                        // The three buttons.
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            let size = egui::vec2((width - 2.0 * gap) / 3.0, 48.0);
                            let again = egui::Button::new(
                                egui::RichText::new(t!("🎲  Generează din nou")).size(17.0).strong().color(THEME_DEEP),
                            )
                            .fill(THEME_CYAN)
                            .rounding(10.0)
                            .min_size(size);
                            changed |= ui.add(again).clicked();
                            copy = ui
                                .add(
                                    egui::Button::new(egui::RichText::new(t!("📋  Copiază")).size(17.0))
                                        .rounding(10.0)
                                        .min_size(size),
                                )
                                .clicked();
                            use_it = ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(t!("+  Folosește într-un element nou")).size(17.0),
                                    )
                                    .rounding(10.0)
                                    .min_size(size),
                                )
                                .clicked();
                        });
                    });
                });
            });

        if changed {
            self.regenerate();
        }
        if copy {
            let out = self.gen_output.clone();
            let what = match self.gen_mode {
                GenMode::Password => t!("Parola"),
                GenMode::Phrase => t!("Fraza"),
                GenMode::Alias => t!("Numele"),
            };
            self.copy_with_autoclear(&out, what);
        }
        if use_it {
            let out = self.gen_output.clone();
            let mode = self.gen_mode;
            self.start_new_entry();
            if mode == GenMode::Alias {
                self.draft_user = out;
            } else {
                self.draft_pass.set(&out);
            }
            self.set_tab(NavTab::Vault);
            self.status_banner = Some((
                t!("Am deschis „Element nou” cu ce ai generat. Completează restul și apasă „Salvează”.").into(),
                false,
            ));
        }
    }
}
