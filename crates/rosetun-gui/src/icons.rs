use std::f32::consts::FRAC_PI_2;

use eframe::egui::{self, Color32};

use crate::theme;

#[derive(Clone, Copy)]
pub(crate) enum Icon {
    Grip,
    Check,
    Unknown,
    /// Points right when closed and turns to point down as `open` reaches one.
    Chevron {
        open: f32,
    },
    ChevronUp,
    ChevronDown,
    Refresh,
    Clock,
    More,
    Search,
    App,
    Globe,
    Stack,
    List,
    Warning,
    Alert,
    Chat,
    Play,
    Download,
    Plus,
    Filter,
    Group,
    Close,
    Sparkle,
    Eye {
        slash: f32,
    },
    Favorite {
        progress: f32,
    },
    Sidebar {
        collapsed: bool,
    },
}

/// The side of a standard icon button.
pub(crate) const ICON_BUTTON: f32 = 22.0;

pub(crate) fn icon_button(ui: &mut egui::Ui, icon: Icon, enabled: bool) -> egui::Response {
    icon_button_sized(ui, icon, enabled, ICON_BUTTON)
}

pub(crate) fn icon_button_sized(
    ui: &mut egui::Ui,
    icon: Icon,
    enabled: bool,
    size: f32,
) -> egui::Response {
    let enabled = enabled && ui.is_enabled();
    let sense = if enabled && !matches!(icon, Icon::Grip) {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), sense);
    if ui.is_rect_visible(rect) {
        if enabled && !matches!(icon, Icon::Grip) {
            if response.is_pointer_button_down_on() {
                ui.painter()
                    .rect_filled(rect, theme::RADIUS_INNER, theme::palette().accent_dark);
            } else if response.hovered() {
                ui.painter()
                    .rect_filled(rect, theme::RADIUS_INNER, theme::palette().border);
            }
        }
        let color = if !enabled {
            theme::disabled()
        } else if response.hovered() {
            theme::palette().text
        } else {
            theme::palette().text_muted
        };
        paint(ui.painter(), rect.center(), icon, color);
    }
    if enabled && !matches!(icon, Icon::Grip) {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub(crate) fn refresh_button_spinning(
    ui: &mut egui::Ui,
    enabled: bool,
    size: f32,
    angle: f32,
) -> egui::Response {
    let enabled = enabled && ui.is_enabled();
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), sense);
    if ui.is_rect_visible(rect) {
        if enabled {
            if response.is_pointer_button_down_on() {
                ui.painter()
                    .rect_filled(rect, theme::RADIUS_INNER, theme::palette().accent_dark);
            } else if response.hovered() {
                ui.painter()
                    .rect_filled(rect, theme::RADIUS_INNER, theme::palette().border);
            }
        }
        let color = if !enabled {
            theme::disabled()
        } else if response.hovered() {
            theme::palette().text
        } else {
            theme::palette().text_muted
        };
        paint_refresh(ui.painter(), rect.center(), color, angle);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A type mark: the icon on an INPUT square, not clickable.
pub(crate) fn icon_badge(ui: &mut egui::Ui, icon: Icon, size: f32) -> egui::Response {
    icon_badge_colored(ui, icon, size, theme::palette().text_muted)
}

pub(crate) fn icon_badge_colored(
    ui: &mut egui::Ui,
    icon: Icon,
    size: f32,
    color: Color32,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter()
            .rect_filled(rect, theme::RADIUS_INNER, theme::palette().input);
        paint(ui.painter(), rect.center(), icon, color);
    }
    response
}

pub(crate) fn paint(painter: &egui::Painter, center: egui::Pos2, icon: Icon, color: Color32) {
    let stroke = egui::Stroke::new(1.5, color);
    match icon {
        Icon::Grip => {
            for x in [-2.0, 2.0] {
                for y in [-4.0, 0.0, 4.0] {
                    painter.circle_filled(center + egui::vec2(x, y), 1.0, color);
                }
            }
        }
        Icon::Check => {
            painter.line_segment(
                [
                    center + egui::vec2(-5.0, 0.0),
                    center + egui::vec2(-1.5, 3.5),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + egui::vec2(-1.5, 3.5),
                    center + egui::vec2(5.0, -3.5),
                ],
                stroke,
            );
        }
        Icon::Unknown => {
            painter.circle_stroke(center, 5.0, stroke);
        }
        Icon::Chevron { open } => {
            let turn = egui::emath::Rot2::from_angle(open.clamp(0.0, 1.0) * FRAC_PI_2);
            let points = [
                egui::vec2(-2.0, -4.0),
                egui::vec2(2.0, 0.0),
                egui::vec2(-2.0, 4.0),
            ]
            .map(|point| center + turn * point);
            painter.add(egui::Shape::line(points.to_vec(), stroke));
        }
        Icon::ChevronUp => {
            let points = [
                center + egui::vec2(-4.0, 2.0),
                center + egui::vec2(0.0, -2.0),
                center + egui::vec2(4.0, 2.0),
            ];
            painter.add(egui::Shape::line(points.to_vec(), stroke));
        }
        Icon::ChevronDown => {
            let points = [
                center + egui::vec2(-4.0, -2.0),
                center + egui::vec2(0.0, 2.0),
                center + egui::vec2(4.0, -2.0),
            ];
            painter.add(egui::Shape::line(points.to_vec(), stroke));
        }
        Icon::Refresh => paint_refresh(painter, center, color, 0.0),
        Icon::Clock => {
            painter.circle_stroke(center, 6.5, stroke);
            painter.line_segment([center, center + egui::vec2(0.0, -4.0)], stroke);
            painter.line_segment([center, center + egui::vec2(3.5, 2.0)], stroke);
        }
        Icon::More => {
            for x in [-5.0, 0.0, 5.0] {
                painter.circle_filled(center + egui::vec2(x, 0.0), 1.3, color);
            }
        }
        Icon::Search => {
            painter.circle_stroke(center + egui::vec2(-1.5, -1.5), 4.5, stroke);
            painter.line_segment(
                [center + egui::vec2(1.8, 1.8), center + egui::vec2(5.5, 5.5)],
                stroke,
            );
        }
        Icon::App => {
            let rect = egui::Rect::from_center_size(center, egui::vec2(14.0, 11.0));
            painter.rect_stroke(rect, 1.0, stroke, egui::StrokeKind::Inside);
            painter.line_segment(
                [
                    egui::pos2(rect.left(), rect.top() + 3.0),
                    egui::pos2(rect.right(), rect.top() + 3.0),
                ],
                stroke,
            );
        }
        Icon::Globe => paint_globe(painter, center, 6.5, 3.0, stroke),
        Icon::Stack => {
            for y in [-4.0, 0.0, 4.0] {
                painter.rect_filled(
                    egui::Rect::from_center_size(
                        center + egui::vec2(0.0, y),
                        egui::vec2(12.0, 2.5),
                    ),
                    1.25,
                    color,
                );
            }
        }
        Icon::List => {
            for y in [-4.0, 0.0, 4.0] {
                painter.circle_filled(center + egui::vec2(-5.0, y), 1.2, color);
                painter.line_segment(
                    [center + egui::vec2(-2.0, y), center + egui::vec2(6.0, y)],
                    stroke,
                );
            }
        }
        Icon::Warning => {
            painter.add(egui::Shape::closed_line(
                vec![
                    center + egui::vec2(0.0, -7.0),
                    center + egui::vec2(7.0, 6.0),
                    center + egui::vec2(-7.0, 6.0),
                ],
                stroke,
            ));
            painter.line_segment(
                [
                    center + egui::vec2(0.0, -2.5),
                    center + egui::vec2(0.0, 2.0),
                ],
                stroke,
            );
            painter.circle_filled(center + egui::vec2(0.0, 4.0), 0.8, color);
        }
        Icon::Alert => {
            painter.circle_stroke(center, 7.0, stroke);
            painter.line_segment(
                [
                    center + egui::vec2(0.0, -3.2),
                    center + egui::vec2(0.0, 1.2),
                ],
                stroke,
            );
            painter.circle_filled(center + egui::vec2(0.0, 3.8), 0.95, color);
        }
        Icon::Chat => {
            let rect = egui::Rect::from_center_size(
                center + egui::vec2(0.0, -1.0),
                egui::vec2(14.0, 10.0),
            );
            painter.rect_stroke(rect, 2.0, stroke, egui::StrokeKind::Inside);
            painter.add(egui::Shape::convex_polygon(
                vec![
                    egui::pos2(rect.left() + 2.0, rect.bottom() - 1.0),
                    egui::pos2(rect.left() + 2.0, rect.bottom() + 3.0),
                    egui::pos2(rect.left() + 5.0, rect.bottom() - 1.0),
                ],
                color,
                egui::Stroke::NONE,
            ));
        }
        Icon::Play => {
            painter.rect_stroke(
                egui::Rect::from_center_size(center, egui::vec2(15.0, 11.0)),
                2.0,
                stroke,
                egui::StrokeKind::Inside,
            );
            painter.add(egui::Shape::convex_polygon(
                vec![
                    center + egui::vec2(-2.0, -3.0),
                    center + egui::vec2(-2.0, 3.0),
                    center + egui::vec2(3.0, 0.0),
                ],
                color,
                egui::Stroke::NONE,
            ));
        }
        Icon::Download => {
            painter.line_segment(
                [
                    center + egui::vec2(0.0, -6.0),
                    center + egui::vec2(0.0, 2.0),
                ],
                stroke,
            );
            painter.add(egui::Shape::line(
                vec![
                    center + egui::vec2(-3.5, -1.5),
                    center + egui::vec2(0.0, 2.0),
                    center + egui::vec2(3.5, -1.5),
                ],
                stroke,
            ));
            painter.line_segment(
                [
                    center + egui::vec2(-6.0, 6.0),
                    center + egui::vec2(6.0, 6.0),
                ],
                stroke,
            );
        }
        Icon::Plus => {
            painter.line_segment(
                [
                    center + egui::vec2(-5.5, 0.0),
                    center + egui::vec2(5.5, 0.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + egui::vec2(0.0, -5.5),
                    center + egui::vec2(0.0, 5.5),
                ],
                stroke,
            );
        }
        Icon::Filter => {
            painter.add(egui::Shape::closed_line(
                vec![
                    center + egui::vec2(-6.0, -5.0),
                    center + egui::vec2(6.0, -5.0),
                    center + egui::vec2(1.5, 0.5),
                    center + egui::vec2(1.5, 4.5),
                    center + egui::vec2(-1.5, 6.0),
                    center + egui::vec2(-1.5, 0.5),
                ],
                stroke,
            ));
        }
        Icon::Group => {
            painter.add(egui::Shape::closed_line(
                vec![
                    center + egui::vec2(-6.5, -4.5),
                    center + egui::vec2(-1.5, -4.5),
                    center + egui::vec2(0.5, -2.5),
                    center + egui::vec2(6.5, -2.5),
                    center + egui::vec2(6.5, 5.0),
                    center + egui::vec2(-6.5, 5.0),
                ],
                stroke,
            ));
        }
        Icon::Close => {
            painter.line_segment(
                [
                    center + egui::vec2(-4.0, -4.0),
                    center + egui::vec2(4.0, 4.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + egui::vec2(4.0, -4.0),
                    center + egui::vec2(-4.0, 4.0),
                ],
                stroke,
            );
        }
        Icon::Favorite { progress } => {
            let color = if progress > 0.0 {
                theme::palette().accent_light
            } else {
                color
            };
            let points: Vec<_> = (0..10)
                .map(|i| {
                    let angle = i as f32 * std::f32::consts::PI / 5.0 - FRAC_PI_2;
                    center + egui::Vec2::angled(angle) * if i % 2 == 0 { 7.5 } else { 3.6 }
                })
                .collect();
            if progress > 0.0 {
                let mut mesh = egui::Mesh::default();
                let fill = color.linear_multiply(progress);
                mesh.colored_vertex(center, fill);
                for point in &points {
                    mesh.colored_vertex(*point, fill);
                }
                for i in 0..10 {
                    mesh.add_triangle(0, i + 1, (i + 1) % 10 + 1);
                }
                painter.add(egui::Shape::mesh(mesh));
            }
            painter.add(egui::Shape::closed_line(
                points,
                egui::Stroke::new(theme::stroke::HAIRLINE, color),
            ));
        }
        Icon::Sidebar { collapsed } => {
            let rect = egui::Rect::from_center_size(center, egui::vec2(16.0, 14.0));
            painter.rect_stroke(rect, 2.0, stroke, egui::StrokeKind::Inside);
            painter.vline(rect.left() + 5.0, rect.y_range(), stroke);
            let sign = if collapsed { 1.0 } else { -1.0 };
            let mid = center + egui::vec2(2.5, 0.0);
            painter.add(egui::Shape::line(
                vec![
                    mid + egui::vec2(-sign, -2.0),
                    mid + egui::vec2(sign, 0.0),
                    mid + egui::vec2(-sign, 2.0),
                ],
                stroke,
            ));
        }
        Icon::Sparkle => {
            painter.add(egui::Shape::closed_line(
                vec![
                    center + egui::vec2(0.0, -6.5),
                    center + egui::vec2(2.0, -2.0),
                    center + egui::vec2(6.5, 0.0),
                    center + egui::vec2(2.0, 2.0),
                    center + egui::vec2(0.0, 6.5),
                    center + egui::vec2(-2.0, 2.0),
                    center + egui::vec2(-6.5, 0.0),
                    center + egui::vec2(-2.0, -2.0),
                ],
                stroke,
            ));
        }
        Icon::Eye { slash } => {
            let mut lid = Vec::with_capacity(25);
            for step in 0..=12 {
                let t = step as f32 / 12.0;
                let x = -6.5 + 13.0 * t;
                let y = -4.2 * (t * std::f32::consts::PI).sin();
                lid.push(center + egui::vec2(x, y));
            }
            for step in (0..=12).rev() {
                let t = step as f32 / 12.0;
                let x = -6.5 + 13.0 * t;
                let y = 4.2 * (t * std::f32::consts::PI).sin();
                lid.push(center + egui::vec2(x, y));
            }
            painter.add(egui::Shape::closed_line(lid, stroke));
            painter.circle_stroke(center, 2.0, stroke);
            let slash = slash.clamp(0.0, 1.0);
            if slash > 0.0 {
                let from = center + egui::vec2(-5.0, 5.0);
                let to = from + egui::vec2(10.0, -10.0) * slash;
                painter.line_segment([from, to], stroke);
            }
        }
    }
}

/// Compact variant for small surfaces like address chips where the standard
/// 13 px globe crowds the 24 px chip height.
pub(crate) fn paint_compact(
    painter: &egui::Painter,
    center: egui::Pos2,
    icon: Icon,
    color: Color32,
) {
    match icon {
        Icon::Globe => paint_globe(
            painter,
            center,
            5.0,
            2.3,
            egui::Stroke::new(theme::stroke::HAIRLINE, color),
        ),
        _ => paint(painter, center, icon, color),
    }
}

fn paint_refresh(painter: &egui::Painter, center: egui::Pos2, color: Color32, turn: f32) {
    let stroke = egui::Stroke::new(1.5, color);
    let start = -2.4 + turn;
    let end = start + FRAC_PI_2 * 3.0;
    let points = (0..=16)
        .map(|step| {
            let angle = start + (end - start) * step as f32 / 16.0;
            center + egui::vec2(angle.cos(), angle.sin()) * 6.0
        })
        .collect();
    painter.add(egui::Shape::line(points, stroke));
    let tip = center + egui::vec2(end.cos(), end.sin()) * 6.0;
    let tangent = egui::vec2(-end.sin(), end.cos());
    let base = tip - tangent * 4.0;
    let normal = egui::vec2(-tangent.y, tangent.x) * 2.2;
    painter.add(egui::Shape::convex_polygon(
        vec![tip, base + normal, base - normal],
        color,
        egui::Stroke::NONE,
    ));
}

fn paint_globe(
    painter: &egui::Painter,
    center: egui::Pos2,
    radius: f32,
    meridian: f32,
    stroke: egui::Stroke,
) {
    painter.circle_stroke(center, radius, stroke);
    painter.line_segment(
        [
            center + egui::vec2(-radius, 0.0),
            center + egui::vec2(radius, 0.0),
        ],
        stroke,
    );
    painter.line_segment(
        [
            center + egui::vec2(0.0, -radius),
            center + egui::vec2(0.0, radius),
        ],
        stroke,
    );
    let points = (0..16)
        .map(|index| {
            let angle = index as f32 * std::f32::consts::TAU / 16.0;
            center + egui::vec2(meridian * angle.cos(), radius * angle.sin())
        })
        .collect();
    painter.add(egui::Shape::line(points, stroke));
}
