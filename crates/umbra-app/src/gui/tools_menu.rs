//! The "Parole" menu: its tools in the second row, and the header with the way back to the
//! passwords.

use super::*;

impl UmbraGuiApp {
    /// The second row when "Parole" is chosen. A tool's button opens it in place of the
    /// password list; a second click (or Esc, or "Înapoi la parole") brings the list back.
    pub(super) fn password_tools(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>) {
        self.tool_row(ui, go_to, &[
            (NavTab::Generator, Icon::Generator, t!("Generator"), t!("Parole, fraze și nume de utilizator noi")),
        ]);
    }

    /// The tools of a menu, then the search and the right end of the row.
    pub(super) fn tool_row(&mut self, ui: &mut egui::Ui, go_to: &mut Option<NavTab>, tools: &[(NavTab, Icon, &str, &str)]) {
        for &(tab, icon, label, tip) in tools {
            let open = self.active_tab == tab;
            if self.tool_button(ui, icon, label, tip, open).clicked() {
                *go_to = Some(if open { NavTab::Vault } else { tab });
            }
        }
        ui.separator();
        self.search_box(ui, go_to);
    }

    /// The top of a tool's screen: its name, and the way back to the passwords. True when
    /// "Înapoi la parole" was pressed.
    pub(super) fn tool_header(&mut self, ui: &mut egui::Ui, title: &str) -> bool {
        let mut back = false;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(title).size(24.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                back = ui
                    .add(
                        egui::Button::new(egui::RichText::new(t!("« Înapoi la parole")).size(15.0))
                            .min_size(egui::vec2(180.0, 34.0))
                            .rounding(8.0),
                    )
                    .on_hover_text(t!("Sau apasă Esc"))
                    .clicked();
                ui.add_space(6.0);
                let info = ui
                    .add(egui::Button::new(egui::RichText::new("      Info").size(15.0)).min_size(egui::vec2(84.0, 34.0)).rounding(8.0))
                    .on_hover_text(t!("Ce face și cum se folosește, pas cu pas"));
                if let Some(texture) = self.icon_texture(Icon::Info) {
                    let at = egui::Rect::from_center_size(info.rect.left_center() + egui::vec2(20.0, 0.0), egui::vec2(20.0, 20.0));
                    egui::Image::new(texture).paint_at(ui, at);
                }
                if info.clicked() {
                    self.open_guide();
                }
            });
        });
        ui.add_space(8.0);
        back
    }
}

/// One numbered step: the number in an indigo circle, the text beside it.
pub(super) fn step_row(ui: &mut egui::Ui, n: usize, text: &str) {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(28.0, 26.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 12.5, THEME_INDIGO);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            n.to_string(),
            egui::FontId::proportional(14.0),
            egui::Color32::WHITE,
        );
        ui.add(egui::Label::new(egui::RichText::new(text).size(15.0)).wrap());
    });
    ui.add_space(6.0);
}

/// The text cut with "…" so that it fits in `width`.
pub(super) fn fit_text(painter: &egui::Painter, text: &str, font: egui::FontId, width: f32) -> String {
    let fits = |t: &str| {
        painter
            .layout_no_wrap(t.to_owned(), font.clone(), egui::Color32::WHITE)
            .size()
            .x
            <= width
    };
    if text.chars().nth(width.max(0.0) as usize + 1).is_none() && fits(text) {
        return text.to_owned();
    }
    // Halving, on whole characters: a few measurements instead of one per character. No visible
    // character is narrower than a point, so what is past `width` of them never fits.
    let most = width.max(0.0) as usize + 1;
    let ends: Vec<usize> = text.char_indices().map(|(at, _)| at).take(most).collect();
    let fit = ends.partition_point(|&end| end == 0 || fits(&format!("{}…", &text[..end])));
    format!("{}…", &text[..ends[fit - 1]])
}
