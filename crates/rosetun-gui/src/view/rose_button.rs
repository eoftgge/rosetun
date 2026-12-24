use std::sync::Arc;

use eframe::egui::{
    self, Color32, Id, Mesh, Pos2, Rect, Role, Sense, Stroke, Vec2, WidgetInfo, pos2, vec2,
};
use rosetun_config::ConnectionState;

use crate::theme::{self, Palette};

pub(crate) use super::rose_model::RosePhase;
use super::rose_model::{FOCUS_RING_OFFSET, RING_RADIUS, RoseHover, RoseMotion, RosePose, smooth};
use super::rose_plant;

/// The ring and the label under it.
pub(crate) const BUTTON_SIZE: Vec2 = vec2(240.0, 224.0);

pub(crate) fn rose_phase(helper_available: bool, state: Option<&ConnectionState>) -> RosePhase {
    if !helper_available {
        return RosePhase::Unavailable;
    }
    match state {
        None | Some(ConnectionState::Disconnected | ConnectionState::Failed { .. }) => {
            RosePhase::Bud
        }
        Some(ConnectionState::Connecting | ConnectionState::Reconnecting) => RosePhase::Opening,
        Some(ConnectionState::Connected) => RosePhase::Bloom,
        Some(ConnectionState::FailedProtected { .. }) => RosePhase::Blocked,
    }
}

fn mix_color(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}

fn hits(center: Pos2, label: Rect, pointer: Pos2) -> bool {
    center.distance(pointer) <= RING_RADIUS || label.contains(pointer)
}

fn label_color(palette: &Palette, pose: &RosePose, hover: f32) -> Color32 {
    if pose.dormant > 0.5 {
        return theme::disabled();
    }
    if pose.alarm > 0.5 {
        return theme::error();
    }
    if pose.live > 0.35 {
        return mix_color(palette.accent_bright, palette.text, hover * 0.35);
    }
    mix_color(palette.text, palette.accent_bright, hover)
}

/// Everything the drawing depends on.
#[derive(Clone, Copy, PartialEq)]
struct Picture {
    pose: RosePose,
    wave: f64,
    hover: f32,
    palette: &'static Palette,
    center: Pos2,
    pixel: f32,
}

/// The last drawing: at rest the rose is drawn once, however often the window repaints.
#[derive(Clone)]
struct Drawn {
    picture: Picture,
    mesh: Arc<Mesh>,
}

fn draw(ctx: &egui::Context, picture: Picture) -> Arc<Mesh> {
    let id = Id::unique("rose_button_drawn");
    if let Some(drawn) = ctx.data(|data| data.get_temp::<Drawn>(id))
        && drawn.picture == picture
    {
        return drawn.mesh;
    }
    let mesh = Arc::new(rose_plant::paint(
        &picture.pose,
        picture.wave,
        picture.hover,
        picture.palette,
        picture.center,
        picture.pixel,
    ));
    ctx.data_mut(|data| {
        data.insert_temp(
            id,
            Drawn {
                picture,
                mesh: Arc::clone(&mesh),
            },
        );
    });
    mesh
}

/// The connect button. Returns true when activated inside the ring or on the label.
pub(crate) fn rose_button(
    ui: &mut egui::Ui,
    phase: RosePhase,
    label: &str,
    enabled: bool,
    reduce_motion: bool,
    frames: bool,
) -> bool {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(BUTTON_SIZE, sense);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    let center = pos2(rect.center().x, rect.top() + 98.0);
    let label_center = pos2(center.x, rect.top() + 202.0);
    let font_id = theme::font::title();
    let measure =
        ui.painter()
            .layout_no_wrap(label.to_owned(), font_id.clone(), Color32::PLACEHOLDER);
    let label_rect = Rect::from_center_size(label_center, measure.size());
    let hovered = enabled
        && response.hovered()
        && response
            .hover_pos()
            .is_some_and(|pointer| hits(center, label_rect, pointer));
    let focused = enabled && response.has_focus();
    let response = if hovered {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };

    let ctx = ui.ctx();
    let now = ctx.input(|input| input.time);
    let id = Id::unique("rose_button");
    let hover_id = Id::unique("rose_button_hover");
    let (mut motion, mut hover) = ctx.data(|data| {
        (
            data.get_temp::<RoseMotion>(id)
                .unwrap_or_else(|| RoseMotion::settled(phase, now)),
            data.get_temp::<RoseHover>(hover_id)
                .unwrap_or_else(|| RoseHover::new(now)),
        )
    });
    let growing = motion.step(now, phase, reduce_motion);
    let hovering = hover.step(now, hovered, reduce_motion);
    ctx.data_mut(|data| {
        data.insert_temp(id, motion);
        data.insert_temp(hover_id, hover);
    });
    // Zero repaints in static states (Disconnected, Connected, Blocked, Unavailable).
    if hovering || (growing && (frames || phase != RosePhase::Opening)) {
        ctx.request_repaint();
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let hover_t = smooth(hover.level);
        painter.add(draw(
            ctx,
            Picture {
                pose: motion.pose,
                // The waves show only while the sap flows.
                wave: if motion.pose.live > 0.0 {
                    motion.wave
                } else {
                    0.0
                },
                hover: hover_t,
                palette: theme::palette(),
                center,
                pixel: 1.0 / ctx.pixels_per_point(),
            },
        ));
        if focused {
            painter.circle_stroke(
                center,
                RING_RADIUS + FOCUS_RING_OFFSET,
                Stroke::new(theme::stroke::MARK, theme::palette().accent_light),
            );
        }
        let text_color = label_color(theme::palette(), &motion.pose, hover_t);
        let galley = painter.layout_no_wrap(label.to_owned(), font_id, text_color);
        painter.galley(label_rect.min, galley, text_color);
    }

    enabled
        && response.clicked()
        && response
            .interact_pointer_pos()
            .is_none_or(|pointer| hits(center, label_rect, pointer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phases_match_connection_and_service_status() {
        let cases = [
            (ConnectionState::Disconnected, RosePhase::Bud),
            (
                ConnectionState::Failed {
                    failure_kind: None,
                    reason: String::new(),
                },
                RosePhase::Bud,
            ),
            (ConnectionState::Connecting, RosePhase::Opening),
            (ConnectionState::Reconnecting, RosePhase::Opening),
            (ConnectionState::Connected, RosePhase::Bloom),
            (
                ConnectionState::FailedProtected {
                    failure_kind: None,
                    reason: String::new(),
                },
                RosePhase::Blocked,
            ),
        ];
        for (state, phase) in &cases {
            assert_eq!(rose_phase(true, Some(state)), *phase);
            assert_eq!(rose_phase(false, Some(state)), RosePhase::Unavailable);
        }
        assert_eq!(rose_phase(false, None), RosePhase::Unavailable);
        assert_eq!(rose_phase(true, None), RosePhase::Bud);
    }

    fn frame(ctx: &egui::Context, phase: RosePhase, time: f64, frames: bool) -> (bool, Arc<Mesh>) {
        let input = egui::RawInput {
            time: Some(time),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            rose_button(ui, phase, "Connect", true, false, frames);
        });
        output.textures_delta.clear();
        let mesh = output
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Mesh(mesh) => Some(Arc::clone(mesh)),
                _ => None,
            });
        let repaint = output.viewport_output[&egui::ViewportId::ROOT]
            .repaint_delay
            .is_zero();
        (repaint, mesh.expect("the button draws its rose"))
    }

    #[test]
    fn at_rest_the_rose_is_drawn_once_and_asks_for_no_frames() {
        for phase in [
            RosePhase::Bud,
            RosePhase::Bloom,
            RosePhase::Blocked,
            RosePhase::Unavailable,
        ] {
            let ctx = egui::Context::default();
            for i in 0..3 {
                frame(&ctx, phase, f64::from(i), true);
            }
            let (_, first) = frame(&ctx, phase, 3.0, true);
            let (repaint, second) = frame(&ctx, phase, 4.0, true);
            assert!(!repaint, "{phase:?}");
            assert!(Arc::ptr_eq(&first, &second), "{phase:?}");
        }
    }

    #[test]
    fn connecting_moves_only_while_the_window_shows_frames() {
        for frames in [true, false] {
            let ctx = egui::Context::default();
            for i in 0..4 {
                frame(&ctx, RosePhase::Opening, f64::from(i) * 0.02, frames);
            }
            let (repaint, _) = frame(&ctx, RosePhase::Opening, 0.1, frames);
            assert_eq!(repaint, frames);
        }
    }
}
