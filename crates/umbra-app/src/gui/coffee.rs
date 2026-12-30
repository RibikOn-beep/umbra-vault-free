//! "Buy me a coffee": a small window every two days, until its button is pressed; the button
//! stays in "Setări". It only opens a page in the browser: Umbra sends and learns nothing.

use super::security_views::{big_button, card_title, note};
use super::*;

const PAYPAL: &str = "https://paypal.me/damiandorel";
const PAUSE: i64 = 2 * 24 * 60 * 60;
const PICTURE: &[u8] = include_bytes!("../../assets/coffee.png");

#[derive(Default)]
pub(super) struct Coffee {
    /// When the window was last shown (seconds, as the settings keep it).
    pub shown_at: Option<i64>,
    pub pressed: bool,
    /// Already looked at since the vault was opened.
    looked: bool,
    open: bool,
    picture: Option<egui::TextureHandle>,
}

impl Coffee {
    pub fn new(shown_at: Option<i64>, pressed: Option<bool>) -> Self {
        Self { shown_at, pressed: pressed.unwrap_or(false), ..Default::default() }
    }

    /// Whether to show the window now. A clock turned back does not put it off for years.
    fn due(&self, now: i64) -> bool {
        !self.pressed && self.shown_at.map_or(true, |t| now.abs_diff(t) >= PAUSE as u64)
    }

    /// Once for each opening of the vault. True when the window has just opened.
    fn look(&mut self, now: i64) -> bool {
        if std::mem::replace(&mut self.looked, true) || !self.due(now) {
            return false;
        }
        self.shown_at = Some(now);
        self.open = true;
        true
    }

    fn vault_closed(&mut self) {
        self.looked = false;
        self.open = false;
        self.picture = None;
    }
}

fn picture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let data = eframe::icon_data::from_png_bytes(PICTURE).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied([data.width as usize, data.height as usize], &data.rgba);
    Some(ctx.load_texture("umbra-coffee", image, egui::TextureOptions::LINEAR))
}

impl UmbraGuiApp {
    /// Each frame: over the open vault, never over the codes shown when it is made.
    pub(super) fn coffee_tick(&mut self, ctx: &egui::Context) {
        if self.vault.is_none() {
            self.coffee.vault_closed();
            self.pro_open = false;
            return;
        }
        if self.ceremony.is_some() {
            return;
        }
        self.pro_window(ctx);
        if self.coffee.look(Utc::now().timestamp()) {
            self.coffee.picture = picture(ctx);
            self.remember_settings();
        }
        if !self.coffee.open {
            return;
        }
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut pay = false;
        let mut pro = false;
        egui::Window::new("Buy me a coffee")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(card_frame().fill(card_frame().fill.to_opaque()).stroke(egui::Stroke::new(1.0_f32, title_bar::EDITION_EDGE)))
            .show(ctx, |ui| {
                ui.set_width(510.0);
                if let Some(picture) = &self.coffee.picture {
                    ui.add(egui::Image::new(picture).fit_to_exact_size(egui::vec2(510.0, 340.0)).rounding(10.0));
                    ui.add_space(10.0);
                }
                card_title(ui, "Buy me a coffee");
                note(ui, t!("Umbra Vault e gratuită. Dacă vrei, îmi poți oferi o cafea: butonul deschide PayPal în browser."));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    pay = big_button(ui, t!("Oferă o cafea"), true).clicked();
                    pro = big_button(ui, t!("Treci la Pro"), false).clicked();
                });
                ui.add_space(8.0);
                ui.vertical_centered(|ui| {
                    close |= ui.button(t!("Nu acum")).clicked();
                });
            });
        if pay {
            self.coffee_pressed(umbra_win::open_in_browser);
        } else if pro || close {
            self.coffee.open = false;
            self.pro_open = pro;
        }
        if !self.coffee.open {
            self.coffee.picture = None;
        }
    }

    /// The same buttons, always in "Setări".
    pub(super) fn coffee_card(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        let mut pay = false;
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new("Buy me a coffee").size(16.0).strong());
            note(ui, t!("Cafeaua se oferă prin PayPal, în browser. „Treci la Pro” arată ce are în plus Umbra Vault Pro."));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                pay = ui.button(t!("Oferă o cafea")).clicked();
                if ui.button(t!("Treci la Pro")).clicked() {
                    self.pro_open = true;
                }
            });
        });
        if pay {
            self.coffee_pressed(umbra_win::open_in_browser);
        }
    }

    /// Opens the page. From now on the window does not come back; if the page did not open, it does.
    fn coffee_pressed<E: std::fmt::Display>(&mut self, open: impl Fn(&str) -> Result<(), E>) {
        match open(PAYPAL) {
            Ok(()) => {
                self.coffee.pressed = true;
                self.coffee.open = false;
                self.remember_settings();
            }
            Err(e) => self.status_banner = Some((tf!("Pagina PayPal nu s-a deschis: {e}"), true)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 60 * 60;

    #[test]
    fn the_window_comes_every_two_days_until_the_button_is_pressed() {
        let mut coffee = Coffee::new(None, None);
        let start = 1_800_000_000;
        assert!(coffee.look(start), "never shown before");
        assert!(!coffee.look(start + 5 * DAY), "twice for one opening of the vault");
        // Umbra is started again, with what its settings kept.
        let mut again = |at: i64| {
            coffee = Coffee::new(coffee.shown_at, Some(coffee.pressed));
            coffee.look(at)
        };
        assert!(!again(start + 60) && !again(start + 2 * DAY - 1));
        assert!(again(start + 2 * DAY));
        assert!(!again(start + 3 * DAY) && again(start + 4 * DAY));
        assert!(again(start - 300 * DAY), "a clock turned back");

        assert!(!Coffee::new(Some(start), Some(true)).due(start + 1000 * DAY));
    }

    #[test]
    fn a_locked_vault_takes_the_window_away() {
        let mut coffee = Coffee::new(None, None);
        coffee.look(DAY);
        coffee.vault_closed();
        assert!(!coffee.open && !coffee.look(DAY + 60));
        assert_eq!(coffee.shown_at, Some(DAY));
    }

    /// Only a page that opened counts as pressed.
    #[test]
    fn a_page_that_did_not_open_is_not_pressed() {
        let mut app = UmbraGuiApp::new();
        app.coffee = Coffee { open: true, ..Default::default() };
        app.coffee_pressed(|_| Err("nu merge"));
        assert!(!app.coffee.pressed && app.coffee.open);
        assert!(app.status_banner.take().is_some_and(|(_, bad)| bad));
        app.coffee_pressed(|address| {
            assert_eq!(address, "https://paypal.me/damiandorel");
            Ok::<(), String>(())
        });
        assert!(app.coffee.pressed && !app.coffee.open);
    }

    #[test]
    fn the_address_and_the_picture_are_good() {
        assert_eq!(umbra_win::web_address(PAYPAL).as_deref(), Some(PAYPAL));
        assert!(eframe::icon_data::from_png_bytes(PICTURE).is_ok());
    }
}
