//! Umbra's own title bar, in the theme's colours: Windows 10 paints its own bar in the accent
//! colour chosen in Windows (for example green) and gives no way to change it for one window.
//! The window has no Windows frame; this bar moves it (drag, double click, snapping to the
//! screen's edges) and has the three usual buttons; the edges resize it.

use super::*;

const BAR_HEIGHT: f32 = 34.0;
const BUTTON_WIDTH: f32 = 46.0;
/// How close to an edge the pointer resizes the window.
const EDGE: f32 = 6.0;
const CLOSE_RED: egui::Color32 = egui::Color32::from_rgb(196, 43, 28);

/// The edition's name as the window shows it.
pub(super) const WINDOW_NAME: &str = "Umbra Vault Free";
/// The edition's sign: its word, the colour behind it, its edge and its ink.
const EDITION: (&str, egui::Color32, egui::Color32, egui::Color32) = ("FREE", THEME_DEEP, THEME_LINE, egui::Color32::from_rgb(170, 186, 204));
/// The line under the title bar, from the left colour to the right one.
const EDITION_LINE: (egui::Color32, egui::Color32) = (THEME_LINE, THEME_LINE);
/// The edge of the unlock box.
pub(super) const EDITION_EDGE: egui::Color32 = THEME_LINE;
const BADGE: egui::Vec2 = egui::vec2(40.0, 18.0);

/// The edition's sign, its left edge in `at`. Returns where it ends.
pub(super) fn paint_edition(painter: &egui::Painter, at: egui::Pos2) -> f32 {
    let (word, fill, edge, ink) = EDITION;
    let rect = egui::Rect::from_min_size(at - egui::vec2(0.0, BADGE.y / 2.0), BADGE);
    painter.rect(rect, 5.0, fill, egui::Stroke::new(1.0_f32, edge));
    painter.text(rect.center(), egui::Align2::CENTER_CENTER, word, egui::FontId::proportional(12.0), ink);
    rect.right()
}

/// The name and the edition's sign, as every Umbra title bar shows them. Returns where they end.
pub(super) fn paint_name(painter: &egui::Painter, at: egui::Pos2, ink: egui::Color32) -> f32 {
    let name = painter.text(at, egui::Align2::LEFT_CENTER, "Umbra Vault", egui::FontId::proportional(14.0), ink);
    paint_edition(painter, egui::pos2(name.right() + 9.0, at.y))
}

/// The edition's line along the bottom of a title bar.
pub(super) fn paint_edition_line(painter: &egui::Painter, bar: egui::Rect) {
    let line = egui::Rect::from_min_max(egui::pos2(bar.left(), bar.bottom() - 2.0), bar.right_bottom());
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(line.left_top(), EDITION_LINE.0);
    mesh.colored_vertex(line.right_top(), EDITION_LINE.1);
    mesh.colored_vertex(line.left_bottom(), EDITION_LINE.0);
    mesh.colored_vertex(line.right_bottom(), EDITION_LINE.1);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 2, 3);
    painter.add(mesh);
}

#[derive(Clone, Copy)]
enum Caption {
    Minimize,
    Maximize,
    Close,
}

impl UmbraGuiApp {
    /// The bar at the very top of the window, drawn before any other panel.
    pub(super) fn render_title_bar(&mut self, ctx: &egui::Context) {
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let frame = egui::Frame::none().fill(THEME_DEEP);
        egui::TopBottomPanel::top("title_bar")
            .exact_height(BAR_HEIGHT)
            .frame(frame)
            .show_separator_line(false)
            .show(ctx, |ui| {
                let bar = ui.max_rect();
                let buttons_left = bar.right() - 3.0 * BUTTON_WIDTH;

                // The whole bar left of the buttons moves the window.
                let drag_rect = egui::Rect::from_min_max(bar.min, egui::pos2(buttons_left, bar.bottom()));
                let drag = ui.interact(drag_rect, egui::Id::new("title_drag"), egui::Sense::click_and_drag());
                let drag = named(drag, t!("Bara de titlu"));
                if drag.double_clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                } else if drag.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                let text_color = if focused {
                    egui::Color32::from_rgb(220, 228, 238)
                } else {
                    egui::Color32::from_rgb(120, 132, 148)
                };
                let mut x = bar.left() + 12.0;
                if let Some(logo) = &self.logo {
                    let r = egui::Rect::from_center_size(egui::pos2(x + 9.0, bar.center().y), egui::vec2(18.0, 18.0));
                    ui.painter().image(
                        logo.id(),
                        r,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        egui::Color32::WHITE,
                    );
                    x += 28.0;
                }
                paint_name(ui.painter(), egui::pos2(x, bar.center().y), text_color);
                paint_edition_line(ui.painter(), bar);

                for (i, which) in [Caption::Minimize, Caption::Maximize, Caption::Close].into_iter().enumerate() {
                    let rect = egui::Rect::from_min_size(
                        egui::pos2(buttons_left + i as f32 * BUTTON_WIDTH, bar.top()),
                        egui::vec2(BUTTON_WIDTH, BAR_HEIGHT),
                    );
                    let response = ui.interact(rect, egui::Id::new(("caption", i)), egui::Sense::click());
                    let hovered = response.hovered();
                    if hovered {
                        let fill = match which {
                            Caption::Close => CLOSE_RED,
                            _ => egui::Color32::from_rgb(36, 46, 60),
                        };
                        ui.painter().rect_filled(rect, 0.0, fill);
                    }
                    let glyph = if hovered && matches!(which, Caption::Close) {
                        egui::Color32::WHITE
                    } else {
                        text_color
                    };
                    paint_caption_glyph(ui.painter(), rect.center(), which, maximized, glyph);
                    let tip = match which {
                        Caption::Minimize => t!("Minimizează"),
                        Caption::Maximize if maximized => t!("Restaurează"),
                        Caption::Maximize => t!("Maximizează"),
                        Caption::Close => t!("Închide"),
                    };
                    if named(response, tip).on_hover_text(tip).clicked() {
                        match which {
                            Caption::Minimize => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
                            Caption::Maximize => ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized)),
                            Caption::Close => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                        }
                    }
                }
            });
    }

    /// The window's thin edge, and resizing from its edges and corners (not when maximized).
    /// Called last in a frame, so its cursor wins over the widgets under the edge.
    pub(super) fn window_edges(&mut self, ctx: &egui::Context) {
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        if maximized {
            return;
        }
        let screen = ctx.screen_rect();
        ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("window_edge")))
            .rect_stroke(screen.shrink(0.5), 0.0, egui::Stroke::new(1.0_f32, THEME_LINE));

        let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
            return;
        };
        let Some(direction) = resize_direction(screen, pos) else {
            return;
        };
        use egui::viewport::ResizeDirection as D;
        ctx.set_cursor_icon(match direction {
            D::North | D::South => egui::CursorIcon::ResizeVertical,
            D::East | D::West => egui::CursorIcon::ResizeHorizontal,
            D::NorthWest | D::SouthEast => egui::CursorIcon::ResizeNwSe,
            D::NorthEast | D::SouthWest => egui::CursorIcon::ResizeNeSw,
        });
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(direction));
        }
    }
}

/// Which edge or corner a point near the window's border resizes; corners are a little larger.
fn resize_direction(screen: egui::Rect, pos: egui::Pos2) -> Option<egui::viewport::ResizeDirection> {
    use egui::viewport::ResizeDirection as D;
    let corner = EDGE * 2.5;
    let left = pos.x - screen.left() <= EDGE;
    let right = screen.right() - pos.x <= EDGE;
    let top = pos.y - screen.top() <= EDGE;
    let bottom = screen.bottom() - pos.y <= EDGE;
    let near_left = pos.x - screen.left() <= corner;
    let near_right = screen.right() - pos.x <= corner;
    let near_top = pos.y - screen.top() <= corner;
    let near_bottom = screen.bottom() - pos.y <= corner;
    if (top && near_left) || (left && near_top) {
        Some(D::NorthWest)
    } else if (top && near_right) || (right && near_top) {
        Some(D::NorthEast)
    } else if (bottom && near_left) || (left && near_bottom) {
        Some(D::SouthWest)
    } else if (bottom && near_right) || (right && near_bottom) {
        Some(D::SouthEast)
    } else if top {
        Some(D::North)
    } else if bottom {
        Some(D::South)
    } else if left {
        Some(D::West)
    } else if right {
        Some(D::East)
    } else {
        None
    }
}

/// The three caption signs, drawn with lines (the font has no such glyphs).
fn paint_caption_glyph(
    painter: &egui::Painter,
    c: egui::Pos2,
    which: Caption,
    maximized: bool,
    color: egui::Color32,
) {
    let stroke = egui::Stroke::new(1.2_f32, color);
    match which {
        Caption::Minimize => {
            painter.line_segment([c + egui::vec2(-5.5, 0.0), c + egui::vec2(5.5, 0.0)], stroke);
        }
        Caption::Maximize if maximized => {
            // Two overlapping squares: "restore".
            let back = egui::Rect::from_center_size(c + egui::vec2(1.5, -1.5), egui::vec2(8.5, 8.5));
            let front = egui::Rect::from_center_size(c + egui::vec2(-1.5, 1.5), egui::vec2(8.5, 8.5));
            painter.line_segment([back.left_top(), back.right_top()], stroke);
            painter.line_segment([back.right_top(), back.right_bottom()], stroke);
            painter.rect_filled(front, 0.0, THEME_DEEP);
            painter.rect_stroke(front, 0.0, stroke);
        }
        Caption::Maximize => {
            painter.rect_stroke(egui::Rect::from_center_size(c, egui::vec2(10.0, 10.0)), 0.0, stroke);
        }
        Caption::Close => {
            painter.line_segment([c + egui::vec2(-5.0, -5.0), c + egui::vec2(5.0, 5.0)], stroke);
            painter.line_segment([c + egui::vec2(5.0, -5.0), c + egui::vec2(-5.0, 5.0)], stroke);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::viewport::ResizeDirection as D;

    #[test]
    fn edges_and_corners_resize_the_right_way() {
        let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1000.0, 600.0));
        assert_eq!(resize_direction(screen, egui::pos2(500.0, 300.0)), None);
        assert_eq!(resize_direction(screen, egui::pos2(2.0, 300.0)), Some(D::West));
        assert_eq!(resize_direction(screen, egui::pos2(998.0, 300.0)), Some(D::East));
        assert_eq!(resize_direction(screen, egui::pos2(500.0, 1.0)), Some(D::North));
        assert_eq!(resize_direction(screen, egui::pos2(500.0, 599.0)), Some(D::South));
        assert_eq!(resize_direction(screen, egui::pos2(3.0, 3.0)), Some(D::NorthWest));
        assert_eq!(resize_direction(screen, egui::pos2(990.0, 2.0)), Some(D::NorthEast));
        assert_eq!(resize_direction(screen, egui::pos2(2.0, 590.0)), Some(D::SouthWest));
        assert_eq!(resize_direction(screen, egui::pos2(997.0, 597.0)), Some(D::SouthEast));
    }
}
