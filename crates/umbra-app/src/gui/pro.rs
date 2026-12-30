//! "Umbra Vault Pro": what each edition does, side by side, and a button for the page of Umbra
//! on ddapp.store, until Pro is on sale (then: https://apps.microsoft.com/detail/9PCJWKJJT0PC).
//! It only opens a page in the browser: Umbra sends and learns nothing.

use super::security_views::{big_button, card_title, note};
use super::*;

const PAGE: &str = "https://ddapp.store/umbra-vault/";
const WIDTH: f32 = 660.0;
/// The width of a column with check marks.
const MARKS: f32 = 135.0;

/// What there is, and whether this edition has it too. Pro has everything.
fn rows() -> [(&'static str, bool); 19] {
    [
        (t!("Conturi și note secrete în dosare, fără limită"), true),
        (t!("Generator de parole, fraze și nume de utilizator"), true),
        (t!("Import din Chrome, Edge, Brave, Firefox și KeePass"), true),
        (t!("Export în KeePass sau CSV"), true),
        (t!("Copii de rezervă automate"), true),
        (t!("Trei coduri de recuperare"), true),
        (t!("Legarea seifului de cipul TPM 2.0"), true),
        (t!("Parola principală scrisă pe un ecran separat"), true),
        (t!("Blocare automată"), true),
        (t!("Coduri 2FA lângă cont"), false),
        (t!("Extensie pentru Firefox, Chrome, Edge și Brave"), false),
        (t!("Carduri, acte, rețele Wi-Fi și servere"), false),
        (t!("Fișiere atașate și fișiere criptate separat"), false),
        (t!("Varianta de pe stick USB"), false),
        (t!("Stick USB ca a doua cheie"), false),
        (t!("Verificarea parolelor slabe și compromise"), false),
        (t!("Copii de rezervă și în al doilea loc"), false),
        (t!("Suprascrierea fișierelor înainte de ștergere"), false),
        (t!("Completarea conturilor în alte programe"), false),
    ]
}

/// The middles of the two columns of marks, in a row of the table.
fn columns(rect: egui::Rect) -> [egui::Pos2; 2] {
    [1.5, 0.5].map(|n| egui::pos2(rect.right() - n * MARKS, rect.center().y))
}

fn head(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::hover());
    for (c, name) in columns(rect).into_iter().zip(["Umbra Vault", "Umbra Vault Pro"]) {
        ui.painter().text(c, egui::Align2::CENTER_CENTER, name, egui::FontId::proportional(15.5), egui::Color32::WHITE);
    }
}

fn row(ui: &mut egui::Ui, text: &str, here: bool) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 23.0), egui::Sense::hover());
    response.widget_info(|| {
        let spoken = if here { tf!("{text}: în Umbra Vault și în Pro") } else { tf!("{text}: doar în Pro") };
        egui::WidgetInfo::labeled(egui::WidgetType::Label, true, spoken)
    });
    let painter = ui.painter();
    painter.hline(rect.x_range(), rect.top(), egui::Stroke::new(1.0_f32, THEME_LINE));
    let left = rect.left_center() + egui::vec2(2.0, 0.0);
    painter.text(left, egui::Align2::LEFT_CENTER, text, egui::FontId::proportional(14.5), ui.visuals().text_color());
    for (c, has) in columns(rect).into_iter().zip([here, true]) {
        if has {
            let stroke = egui::Stroke::new(2.5_f32, THEME_CYAN);
            painter.line_segment([c + egui::vec2(-6.0, 0.5), c + egui::vec2(-1.5, 5.0)], stroke);
            painter.line_segment([c + egui::vec2(-1.5, 5.0), c + egui::vec2(6.5, -4.5)], stroke);
        } else {
            painter.hline(c.x - 4.0..=c.x + 4.0, c.y, egui::Stroke::new(1.5_f32, ui.visuals().weak_text_color()));
        }
    }
}

impl UmbraGuiApp {
    /// Each frame, over the open vault.
    pub(super) fn pro_window(&mut self, ctx: &egui::Context) {
        if !self.pro_open {
            return;
        }
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut page = false;
        egui::Window::new("Umbra Vault Pro")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(card_frame().fill(card_frame().fill.to_opaque()).stroke(egui::Stroke::new(1.0_f32, title_bar::EDITION_EDGE)))
            .show(ctx, |ui| {
                ui.set_width(WIDTH);
                card_title(ui, "Umbra Vault Pro");
                note(ui, t!("Pro deschide același seif, cu aceeași parolă. E în pregătire, încă nu se vinde."));
                ui.add_space(4.0);
                ui.spacing_mut().item_spacing.y = 0.0;
                head(ui);
                let room = (ctx.screen_rect().height() - 220.0).max(200.0);
                egui::ScrollArea::vertical().id_salt("pro_rows").max_height(room).show(ui, |ui| {
                    for (text, here) in rows() {
                        row(ui, text, here);
                    }
                });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    page = big_button(ui, t!("Vezi pagina Umbra"), true).clicked();
                    close |= big_button(ui, t!("Nu acum"), false).clicked();
                });
            });
        if page {
            self.pro_pressed(umbra_win::open_in_browser);
        } else if close {
            self.pro_open = false;
        }
    }

    /// Opens the page; if it did not open, the window stays and Umbra says why.
    fn pro_pressed<E: std::fmt::Display>(&mut self, open: impl Fn(&str) -> Result<(), E>) {
        match open(PAGE) {
            Ok(()) => self.pro_open = false,
            Err(e) => self.status_banner = Some((tf!("Pagina Umbra nu s-a deschis: {e}"), true)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_opens_or_umbra_says_why_not() {
        let mut app = UmbraGuiApp::new();
        app.pro_open = true;
        app.pro_pressed(|_| Err("nu merge"));
        assert!(app.pro_open && app.status_banner.take().is_some_and(|(_, bad)| bad));
        app.pro_pressed(|address| {
            assert_eq!(address, "https://ddapp.store/umbra-vault/");
            Ok::<(), String>(())
        });
        assert!(!app.pro_open && app.status_banner.is_none());
        assert_eq!(umbra_win::web_address(PAGE).as_deref(), Some(PAGE));
    }

    /// The table shows what Pro adds, and no row is there twice.
    #[test]
    fn the_table_has_rows_for_both_and_only_for_pro() {
        let rows = rows();
        assert_eq!(rows.iter().filter(|(_, here)| *here).count(), 9);
        let names: std::collections::BTreeSet<_> = rows.iter().map(|(text, _)| text).collect();
        assert_eq!(names.len(), rows.len());
    }

    /// Drawn whole in the smallest window Umbra has, and gone once the vault is locked.
    #[test]
    fn the_window_fits_the_smallest_umbra_and_goes_with_the_vault() {
        let mut app = UmbraGuiApp::new();
        app.pro_open = true;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 600.0));
        let ctx = egui::Context::default();
        for _ in 0..3 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            let _ = ctx.run(input, |ctx| app.pro_window(ctx));
        }
        let window = ctx.memory(|m| m.area_rect(egui::Id::new("Umbra Vault Pro"))).expect("drawn");
        assert!(screen.contains_rect(window), "{window:?}");
        app.coffee_tick(&ctx);
        assert!(!app.pro_open, "no open vault");
    }
}
