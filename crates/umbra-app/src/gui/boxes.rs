//! The boxes every screen uses: the dimmed background, the red question box, and the X of the
//! element's box with its question about unsaved changes.

use super::*;

/// Dims Umbra behind a window and says how large the window may be.
pub(super) fn dim_behind(ctx: &egui::Context, id: &str) -> egui::Vec2 {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new(("sites_dim", id)))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            ui.allocate_rect(screen, egui::Sense::click_and_drag());
            ui.painter().rect_filled(screen, 0.0, egui::Color32::from_black_alpha(150));
        });
    egui::vec2((screen.width() - 80.0).min(900.0), (screen.height() - 90.0).min(700.0))
}

/// The warning sign, drawn: a triangle with an exclamation mark.
pub(super) fn paint_warning(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(42.0, 36.0), egui::Sense::hover());
    let points = vec![rect.center_top(), rect.right_bottom(), rect.left_bottom()];
    ui.painter().add(egui::Shape::convex_polygon(points, color.gamma_multiply(0.25), egui::Stroke::new(3.0_f32, color)));
    let x = rect.center().x;
    let mark = egui::Stroke::new(3.5_f32, egui::Color32::WHITE);
    ui.painter().line_segment([egui::pos2(x, rect.top() + 13.0), egui::pos2(x, rect.top() + 23.0)], mark);
    ui.painter().circle_filled(egui::pos2(x, rect.top() + 29.0), 2.2, egui::Color32::WHITE);
}

/// A question that must be answered: `area` is dimmed and takes no clicks; in its middle, a box
/// with a beating red frame, as tall as what is in it. `add` also gets the colour of the frame.
pub(super) fn red_box(ctx: &egui::Context, id: &str, area: egui::Rect, size: egui::Vec2, add: impl FnOnce(&mut egui::Ui, egui::Color32)) {
    let opened = ctx.animate_bool_with_time(egui::Id::new((id, "in")), true, 0.15);
    let beat = (ctx.input(|i| i.time) * std::f64::consts::TAU / 1.4).sin() as f32 * 0.5 + 0.5;
    ctx.request_repaint_after(Duration::from_millis(33));
    egui::Area::new(egui::Id::new(id))
        .order(egui::Order::Foreground)
        .fixed_pos(area.min)
        .constrain(false)
        .show(ctx, |ui| {
            ui.set_opacity(opened);
            ui.allocate_rect(area, egui::Sense::click_and_drag());
            ui.painter().rect_filled(area, 12.0, egui::Color32::from_black_alpha(175));
            let height_id = egui::Id::new((id, "height"));
            let size = egui::vec2(size.x, ui.data(|d| d.get_temp(height_id)).unwrap_or(size.y));
            let frame = egui::Rect::from_center_size(area.center(), size);
            // The glow beats around a red edge.
            for ring in 1..=6 {
                let r = ring as f32;
                let alpha = ((0.12 + 0.50 * beat) * (1.0 - r / 7.0) * 255.0) as u8;
                ui.painter().rect_stroke(
                    frame.expand(r * 2.0),
                    14.0 + r * 2.0,
                    egui::Stroke::new(2.0_f32, egui::Color32::from_rgba_unmultiplied(255, 45, 60, alpha)),
                );
            }
            let edge = egui::Color32::from_rgb(200 + (55.0 * beat) as u8, 45 + (45.0 * beat) as u8, 60 + (40.0 * beat) as u8);
            ui.painter().rect(frame, 14.0, egui::Color32::from_rgb(30, 19, 27), egui::Stroke::new(2.5 + beat, edge));
            let mut inside = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(egui::Rect::from_center_size(area.center(), size - egui::vec2(56.0, 40.0)))
                    .layout(egui::Layout::top_down(egui::Align::Center)),
            );
            add(&mut inside, edge);
            let height = (inside.min_rect().height() + 44.0).round();
            ui.data_mut(|d| d.insert_temp(height_id, height));
        });
}

pub(super) fn red_box_closed(ctx: &egui::Context, id: &str) {
    ctx.animate_bool_with_time(egui::Id::new((id, "in")), false, 0.0);
}

impl UmbraGuiApp {
    /// The X of the box: closes it at once, or asks first when something in it was changed.
    pub(super) fn close_box(&mut self) {
        let mut changed: Vec<String> = Vec::new();
        if self.edit_mode && self.draft_changed() {
            changed.insert(0, t!("element").into());
        }
        if changed.is_empty() {
            self.hide_box();
        } else {
            self.close_ask = Some(changed);
        }
    }

    /// The question of the X, over the middle of the box: the box is dimmed and takes no clicks
    /// or typing until it is answered. Esc stays in the box.
    pub(super) fn render_close_ask(&mut self, ui: &mut egui::Ui, card: egui::Rect) {
        let Some(changed) = self.close_ask.clone() else { return };
        const BUTTON: egui::Vec2 = egui::vec2(152.0, 42.0);
        const GAP: f32 = 14.0;
        let ctx = ui.ctx().clone();
        let area = card.intersect(ui.clip_rect());
        let mut answer = None;
        let mut stay = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut own = Vec::new();
        let width = 3.0 * BUTTON.x + 2.0 * GAP;
        red_box(&ctx, "close_ask", area, egui::vec2(width + 56.0, 196.0), |ui, edge| {
            paint_warning(ui, edge);
            ui.add_space(6.0);
            ui.label(egui::RichText::new(t!("Ai modificări nesalvate")).size(22.0).strong().color(egui::Color32::WHITE));
            ui.add_space(2.0);
            ui.add(egui::Label::new(egui::RichText::new(tf!("În: {}", changed.join(", "))).size(15.0)).truncate());
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = GAP;
                let mut button = |ui: &mut egui::Ui, text: &str, ink, fill, line, hover: &str| {
                    let text = egui::RichText::new(text).size(16.0).strong().color(ink);
                    let button = egui::Button::new(text)
                        .fill(fill)
                        .stroke(egui::Stroke::new(1.5_f32, line))
                        .rounding(8.0);
                    let response = ui.add_sized(BUTTON, button).on_hover_text(hover);
                    own.push(response.id);
                    response.clicked()
                };
                let red = egui::Color32::from_rgb(235, 80, 90);
                if button(ui, t!("Salvează"), THEME_DEEP, THEME_CYAN, THEME_CYAN, t!("Păstrează modificările și închide caseta")) {
                    answer = Some(true);
                }
                if button(
                    ui,
                    t!("Nu salva"),
                    egui::Color32::from_rgb(255, 170, 175),
                    egui::Color32::from_rgb(82, 24, 34),
                    red,
                    t!("Închide caseta; modificările se pierd"),
                ) {
                    answer = Some(false);
                }
                if button(
                    ui,
                    t!("Renunță"),
                    egui::Color32::WHITE,
                    egui::Color32::from_rgb(52, 62, 78),
                    egui::Color32::from_rgb(110, 125, 146),
                    t!("Rămâi în casetă"),
                ) {
                    stay = true;
                }
            });
        });
        // Nothing is typed in the fields behind.
        ctx.memory_mut(|m| {
            if let Some(id) = m.focused().filter(|id| !own.contains(id)) {
                m.surrender_focus(id);
            }
        });
        if stay || answer.is_some() {
            self.close_ask = None;
            red_box_closed(&ctx, "close_ask");
        }
        if stay {
            return;
        }
        if let Some(save) = answer {
            if save && self.edit_mode {
                self.save_draft(ui.ctx());
                if self.edit_mode {
                    // Not saved: the message bar says why.
                    return;
                }
            }
            self.hide_box();
        }
    }
}
