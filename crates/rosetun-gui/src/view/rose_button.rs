use std::sync::OnceLock;

use eframe::egui::{self, Color32, Id, Pos2, Rect, Role, Sense, Shape, Stroke, WidgetInfo};
use rosetun_config::ConnectionState;

use crate::theme;

const RING_RADIUS: f32 = 94.0;
const DISC_RADIUS: f32 = 74.0;
const FOCUS_RING_OFFSET: f32 = 4.0;
const PETAL_POINTS: usize = 40;
const PETAL_STROKE: f32 = 1.25;
const TRANSITION_SECONDS: f64 = 0.78;
const HOVER_SECONDS: f64 = 0.16;
const PRESS_SECONDS: f64 = 0.09;
const HOVER_SCALE_BOOST: f32 = 0.035;
const PRESS_SCALE_DROP: f32 = 0.045;
const HOVER_ROTATION_DEG: f32 = 3.5;

const GLOW_LAYERS: usize = 10;
const GLOW_MIN_RADIUS: f32 = 22.0;
const GLOW_MAX_RADIUS: f32 = 74.0;
const GLOW_PEAK_ALPHA: f32 = 0.055;

const ORBIT_SEGMENTS: usize = 28;
const ORBIT_SWEEP_RAD: f32 = std::f32::consts::FRAC_PI_2 * 1.45;
const ORBIT_PERIOD_SECONDS: f64 = 1.6;
const ORBIT_STROKE: f32 = 2.2;

const OUTER: usize = 0;
const MIDDLE: usize = 1;
const CORE: usize = 2;
const GLOW: usize = 3;
const STAMENS: usize = 4;
const CHROME: usize = 5;

#[derive(Clone, Copy)]
struct Timing {
    delay_ms: u64,
    duration_ms: u64,
}

impl Timing {
    const fn end_ms(self) -> u64 {
        self.delay_ms + self.duration_ms
    }

    fn progress(self, elapsed: f64) -> f32 {
        ((elapsed * 1000.0 - self.delay_ms as f64) / self.duration_ms as f64).clamp(0.0, 1.0) as f32
    }
}

const BLOOM_TIMING: [Timing; 6] = [
    Timing {
        delay_ms: 0,
        duration_ms: 700,
    },
    Timing {
        delay_ms: 120,
        duration_ms: 700,
    },
    Timing {
        delay_ms: 240,
        duration_ms: 700,
    },
    Timing {
        delay_ms: 280,
        duration_ms: 880,
    },
    Timing {
        delay_ms: 360,
        duration_ms: 600,
    },
    Timing {
        delay_ms: 0,
        duration_ms: 780,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RosePhase {
    Bud,
    Opening,
    Bloom,
    Blocked,
    Unavailable,
}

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

#[derive(Debug, Clone, Copy, PartialEq)]
struct PetalLayer {
    k: f32,
    rotation: f32,
    fill: Color32,
    stroke: Color32,
}

impl PetalLayer {
    const HIDDEN: Self = Self {
        k: 0.0,
        rotation: 0.0,
        fill: Color32::TRANSPARENT,
        stroke: Color32::TRANSPARENT,
    };
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct RoseParams {
    layers: [PetalLayer; 3],
    glow: f32,
    orbit: f32,
    stamen_scale: f32,
    stamen_alpha: f32,
    disc_fill: Color32,
    disc_stroke: Color32,
    ring: Color32,
    hover_ring: Color32,
    hover_disc_stroke: Color32,
    label: Color32,
}

fn params(phase: RosePhase) -> RoseParams {
    let palette = theme::palette();
    let core_accent = if palette.light {
        palette.accent_bright
    } else {
        palette.accent_light
    };
    let disc_base = if palette.light {
        palette.panel
    } else {
        palette.modal
    };
    match phase {
        RosePhase::Bud => RoseParams {
            layers: [
                PetalLayer {
                    k: 1.42,
                    rotation: -24.0,
                    fill: palette.accent_base.gamma_multiply(0.32),
                    stroke: core_accent.gamma_multiply(0.92),
                },
                PetalLayer::HIDDEN,
                PetalLayer::HIDDEN,
            ],
            glow: 0.0,
            orbit: 0.0,
            stamen_scale: 0.45,
            stamen_alpha: 0.70,
            disc_fill: disc_base,
            disc_stroke: palette.accent_base.gamma_multiply(0.55),
            ring: palette.border_strong,
            hover_ring: palette.accent_base.gamma_multiply(0.75),
            hover_disc_stroke: core_accent.gamma_multiply(0.90),
            label: palette.text,
        },
        RosePhase::Opening => RoseParams {
            layers: [
                PetalLayer {
                    k: 1.80,
                    rotation: -12.0,
                    fill: palette.accent_bright.gamma_multiply(0.32),
                    stroke: palette.accent_bright,
                },
                PetalLayer {
                    k: 0.96,
                    rotation: 16.0,
                    fill: palette.accent_bright.gamma_multiply(0.18),
                    stroke: palette.accent_bright.gamma_multiply(0.68),
                },
                PetalLayer::HIDDEN,
            ],
            glow: 0.30,
            orbit: 1.0,
            stamen_scale: 0.55,
            stamen_alpha: 0.65,
            disc_fill: palette.accent_base.gamma_multiply(0.10),
            disc_stroke: palette.accent_bright.gamma_multiply(0.85),
            ring: palette.accent_bright.gamma_multiply(0.30),
            hover_ring: palette.accent_bright.gamma_multiply(0.65),
            hover_disc_stroke: palette.accent_bright,
            label: palette.accent_bright,
        },
        RosePhase::Bloom => {
            let outer_fill = if palette.light {
                palette.accent_base.gamma_multiply(0.88)
            } else {
                palette.accent_dark.gamma_multiply(0.92)
            };
            let middle_stroke = if palette.light {
                palette.accent_pale.gamma_multiply(0.70)
            } else {
                palette.accent_light.gamma_multiply(0.80)
            };
            RoseParams {
                layers: [
                    PetalLayer {
                        k: 2.22,
                        rotation: 0.0,
                        fill: outer_fill,
                        stroke: core_accent.gamma_multiply(0.55),
                    },
                    PetalLayer {
                        k: 1.58,
                        rotation: 36.0,
                        fill: palette.accent_base.gamma_multiply(0.92),
                        stroke: middle_stroke,
                    },
                    PetalLayer {
                        k: 0.94,
                        rotation: 18.0,
                        fill: core_accent.gamma_multiply(0.95),
                        stroke: palette.on_accent.gamma_multiply(0.55),
                    },
                ],
                glow: 1.0,
                orbit: 0.0,
                stamen_scale: 1.0,
                stamen_alpha: 1.0,
                disc_fill: palette.accent_base.gamma_multiply(0.10),
                disc_stroke: palette.accent_light.gamma_multiply(0.85),
                ring: palette.accent_light.gamma_multiply(0.35),
                hover_ring: palette.accent_light.gamma_multiply(0.75),
                hover_disc_stroke: palette.accent_light,
                label: palette.text_muted,
            }
        }
        RosePhase::Unavailable => {
            let muted = theme::disabled();
            RoseParams {
                layers: [
                    PetalLayer {
                        k: 1.28,
                        rotation: 18.0,
                        fill: muted.gamma_multiply(0.14),
                        stroke: muted,
                    },
                    PetalLayer::HIDDEN,
                    PetalLayer::HIDDEN,
                ],
                glow: 0.0,
                orbit: 0.0,
                stamen_scale: 0.35,
                stamen_alpha: 0.40,
                disc_fill: disc_base,
                disc_stroke: muted.gamma_multiply(0.65),
                ring: palette.border_strong,
                hover_ring: palette.border_strong,
                hover_disc_stroke: muted.gamma_multiply(0.65),
                label: muted,
            }
        }
        RosePhase::Blocked => {
            let error = theme::error();
            RoseParams {
                layers: [
                    PetalLayer {
                        k: 1.42,
                        rotation: -24.0,
                        fill: error.gamma_multiply(0.20),
                        stroke: error,
                    },
                    PetalLayer::HIDDEN,
                    PetalLayer::HIDDEN,
                ],
                glow: 0.0,
                orbit: 0.0,
                stamen_scale: 0.45,
                stamen_alpha: 0.65,
                disc_fill: disc_base,
                disc_stroke: error.gamma_multiply(0.90),
                ring: error.gamma_multiply(0.45),
                hover_ring: error.gamma_multiply(0.85),
                hover_disc_stroke: error,
                label: error,
            }
        }
    }
}

/// Smooth, fuller rose-petal silhouette sampled at 40 points (20 per side) so
/// large petals stay silky-smooth without visible polygon facets.
fn petal_outline() -> &'static [(f32, f32); PETAL_POINTS] {
    static OUTLINE: OnceLock<[(f32, f32); PETAL_POINTS]> = OnceLock::new();
    OUTLINE.get_or_init(|| {
        let cubic = |a: (f32, f32), b: (f32, f32), c: (f32, f32), d: (f32, f32), t: f32| {
            let u = 1.0 - t;
            (
                u.powi(3) * a.0
                    + 3.0 * u.powi(2) * t * b.0
                    + 3.0 * u * t.powi(2) * c.0
                    + t.powi(3) * d.0,
                u.powi(3) * a.1
                    + 3.0 * u.powi(2) * t * b.1
                    + 3.0 * u * t.powi(2) * c.1
                    + t.powi(3) * d.1,
            )
        };
        let half = PETAL_POINTS / 2;
        let mut points = [(0.0, 0.0); PETAL_POINTS];
        for index in 0..half {
            let t = index as f32 / half as f32;
            points[index] = cubic((0.0, 0.0), (-9.2, -5.5), (-11.6, -17.5), (0.0, -23.0), t);
            points[half + index] = cubic((0.0, -23.0), (11.6, -17.5), (9.2, -5.5), (0.0, 0.0), t);
        }
        points
    })
}

fn petal_points(center: Pos2, angle: f32, k: f32) -> [Pos2; PETAL_POINTS] {
    let (sin, cos) = angle.to_radians().sin_cos();
    petal_outline().map(|(x, y)| {
        let (x, y) = (x * k, y * k);
        egui::pos2(center.x + x * cos - y * sin, center.y + x * sin + y * cos)
    })
}

fn hits(center: Pos2, label: Rect, pointer: Pos2) -> bool {
    center.distance(pointer) <= RING_RADIUS || label.contains(pointer)
}

#[derive(Debug, Clone, Copy)]
struct RoseAnimation {
    from: RoseParams,
    to: RoseParams,
    started: f64,
    bloom: bool,
}

impl RoseAnimation {
    fn duration(&self) -> f64 {
        if self.bloom {
            BLOOM_TIMING
                .iter()
                .map(|timing| timing.end_ms())
                .max()
                .unwrap_or(0) as f64
                / 1000.0
        } else {
            TRANSITION_SECONDS
        }
    }

    fn displayed(&self, now: f64, reduce_motion: bool) -> RoseParams {
        let mut visible = self.visible(now, reduce_motion);
        if !reduce_motion && self.to == params(RosePhase::Opening) {
            let pulse = opening_pulse(now);
            visible.layers[OUTER].k += pulse;
            visible.layers[MIDDLE].k += pulse * 0.55;
        }
        visible
    }

    fn visible(&self, now: f64, reduce_motion: bool) -> RoseParams {
        if reduce_motion || now - self.started >= self.duration() {
            return self.to;
        }
        let elapsed = (now - self.started).max(0.0);
        if !self.bloom {
            let t = (elapsed / TRANSITION_SECONDS) as f32;
            return lerp_params(&self.from, &self.to, ease_out_cubic(t), t);
        }
        let layers = std::array::from_fn(|index| {
            let t = BLOOM_TIMING[index].progress(elapsed);
            lerp_layer(
                self.from.layers[index],
                self.to.layers[index],
                ease_out_back(t),
                t,
            )
        });
        let glow = BLOOM_TIMING[GLOW].progress(elapsed);
        let stamens = BLOOM_TIMING[STAMENS].progress(elapsed);
        let chrome = ease_out_cubic(BLOOM_TIMING[CHROME].progress(elapsed));
        RoseParams {
            layers,
            glow: lerp(self.from.glow, self.to.glow, glow),
            orbit: lerp(self.from.orbit, self.to.orbit, chrome),
            stamen_scale: lerp(
                self.from.stamen_scale,
                self.to.stamen_scale,
                ease_out_back(stamens),
            ),
            stamen_alpha: lerp(self.from.stamen_alpha, self.to.stamen_alpha, stamens),
            disc_fill: color_lerp(self.from.disc_fill, self.to.disc_fill, chrome),
            disc_stroke: color_lerp(self.from.disc_stroke, self.to.disc_stroke, chrome),
            ring: color_lerp(self.from.ring, self.to.ring, chrome),
            hover_ring: color_lerp(self.from.hover_ring, self.to.hover_ring, chrome),
            hover_disc_stroke: color_lerp(
                self.from.hover_disc_stroke,
                self.to.hover_disc_stroke,
                chrome,
            ),
            label: color_lerp(self.from.label, self.to.label, chrome),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RoseInteraction {
    hover: f32,
    press: f32,
    last_time: f64,
}

impl RoseInteraction {
    fn step(&mut self, now: f64, hovered: bool, pressed: bool, reduce_motion: bool) -> bool {
        let target_hover = if hovered { 1.0 } else { 0.0 };
        let target_press = if pressed { 1.0 } else { 0.0 };
        if reduce_motion {
            self.hover = target_hover;
            self.press = target_press;
            self.last_time = now;
            return false;
        }
        let dt = (now - self.last_time).clamp(0.0, 0.1);
        self.last_time = now;
        self.hover = approach(self.hover, target_hover, (dt / HOVER_SECONDS) as f32);
        self.press = approach(self.press, target_press, (dt / PRESS_SECONDS) as f32);
        (self.hover - target_hover).abs() > 0.001 || (self.press - target_press).abs() > 0.001
    }
}

fn approach(current: f32, target: f32, max_delta: f32) -> f32 {
    if (target - current).abs() <= max_delta {
        target
    } else if target > current {
        current + max_delta
    } else {
        current - max_delta
    }
}

fn opening_pulse(now: f64) -> f32 {
    (0.07 * (0.5 - 0.5 * (std::f64::consts::TAU * now / 1.6).cos())) as f32
}

fn ease_out_cubic(t: f32) -> f32 {
    1.0 - (1.0 - t).powi(3)
}

fn ease_out_back(t: f32) -> f32 {
    let x = t - 1.0;
    1.0 + 2.2 * x.powi(3) + 1.2 * x.powi(2)
}

fn lerp(start: f32, end: f32, t: f32) -> f32 {
    start + (end - start) * t
}

fn color_lerp(start: Color32, end: Color32, t: f32) -> Color32 {
    start.lerp_to_gamma(end, t)
}

fn lerp_layer(from: PetalLayer, to: PetalLayer, numbers: f32, colors: f32) -> PetalLayer {
    PetalLayer {
        k: lerp(from.k, to.k, numbers),
        rotation: lerp(from.rotation, to.rotation, numbers),
        fill: color_lerp(from.fill, to.fill, colors),
        stroke: color_lerp(from.stroke, to.stroke, colors),
    }
}

fn lerp_params(from: &RoseParams, to: &RoseParams, numbers: f32, colors: f32) -> RoseParams {
    if numbers == 0.0 && colors == 0.0 {
        return *from;
    }
    if numbers == 1.0 && colors == 1.0 {
        return *to;
    }
    RoseParams {
        layers: std::array::from_fn(|index| {
            lerp_layer(from.layers[index], to.layers[index], numbers, colors)
        }),
        glow: lerp(from.glow, to.glow, numbers),
        orbit: lerp(from.orbit, to.orbit, numbers),
        stamen_scale: lerp(from.stamen_scale, to.stamen_scale, numbers),
        stamen_alpha: lerp(from.stamen_alpha, to.stamen_alpha, numbers),
        disc_fill: color_lerp(from.disc_fill, to.disc_fill, colors),
        disc_stroke: color_lerp(from.disc_stroke, to.disc_stroke, colors),
        ring: color_lerp(from.ring, to.ring, colors),
        hover_ring: color_lerp(from.hover_ring, to.hover_ring, colors),
        hover_disc_stroke: color_lerp(from.hover_disc_stroke, to.hover_disc_stroke, colors),
        label: color_lerp(from.label, to.label, colors),
    }
}

fn paint_glow(painter: &egui::Painter, center: Pos2, intensity: f32, color: Color32) {
    if intensity <= 0.001 {
        return;
    }
    for index in 0..GLOW_LAYERS {
        let t = index as f32 / (GLOW_LAYERS - 1) as f32;
        let radius = lerp(GLOW_MAX_RADIUS, GLOW_MIN_RADIUS, t);
        let alpha = GLOW_PEAK_ALPHA * (0.25 + 0.75 * t * t) * intensity;
        painter.circle_filled(center, radius, color.gamma_multiply(alpha));
    }
}

fn paint_orbit_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    now: f64,
    intensity: f32,
    color: Color32,
) {
    if intensity <= 0.001 {
        return;
    }
    let head = ((now / ORBIT_PERIOD_SECONDS).fract() as f32) * std::f32::consts::TAU
        - std::f32::consts::FRAC_PI_2;
    let step = ORBIT_SWEEP_RAD / ORBIT_SEGMENTS as f32;
    for index in 0..ORBIT_SEGMENTS {
        let frac = (index + 1) as f32 / ORBIT_SEGMENTS as f32;
        let a0 = head - ORBIT_SWEEP_RAD + step * index as f32;
        let a1 = a0 + step;
        let p0 = egui::pos2(center.x + radius * a0.cos(), center.y + radius * a0.sin());
        let p1 = egui::pos2(center.x + radius * a1.cos(), center.y + radius * a1.sin());
        let alpha = frac * frac * intensity;
        let width = 1.0 + (ORBIT_STROKE - 1.0) * frac;
        painter.line_segment([p0, p1], Stroke::new(width, color.gamma_multiply(alpha)));
    }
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
    let height =
        236.0 + theme::space::XL * super::connection_spacing(ui.ctx().content_rect().height());
    let (rect, response) = ui.allocate_exact_size(egui::vec2(240.0, height), sense);
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    let center = egui::pos2(rect.center().x, rect.top() + 105.0);
    let label_center = egui::pos2(center.x, rect.top() + 218.0);
    let font_id = theme::font::title();
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id, theme::palette().text);
    let label_rect = Rect::from_center_size(label_center, galley.size());
    let hovered = enabled
        && response.hovered()
        && response
            .hover_pos()
            .is_some_and(|pointer| hits(center, label_rect, pointer));
    let pressed = hovered && response.is_pointer_button_down_on();
    let focused = enabled && response.has_focus();
    let response = if hovered {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };

    let ctx = ui.ctx();
    let now = ctx.input(|input| input.time);
    let target = params(phase);
    let id = Id::unique("rose_button");
    let mut animation = ctx.data_mut(|data| {
        data.get_temp::<RoseAnimation>(id).unwrap_or(RoseAnimation {
            from: target,
            to: target,
            started: now,
            bloom: false,
        })
    });
    let current = animation.displayed(now, reduce_motion);
    if animation.to != target {
        animation = RoseAnimation {
            from: current,
            to: target,
            started: now,
            bloom: phase == RosePhase::Bloom,
        };
    }
    ctx.data_mut(|data| data.insert_temp(id, animation));

    let interaction_id = Id::unique("rose_button_interaction");
    let mut interaction = ctx.data_mut(|data| {
        data.get_temp::<RoseInteraction>(interaction_id)
            .unwrap_or(RoseInteraction {
                hover: 0.0,
                press: 0.0,
                last_time: now,
            })
    });
    let interaction_moving = interaction.step(now, hovered, pressed, reduce_motion);
    ctx.data_mut(|data| data.insert_temp(interaction_id, interaction));

    let visible = animation.displayed(now, reduce_motion);
    let transition = !reduce_motion
        && now - animation.started < animation.duration()
        && animation.from != animation.to;
    if transition || interaction_moving || (frames && phase == RosePhase::Opening) {
        ctx.request_repaint();
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let hover_t = ease_out_cubic(interaction.hover);
        let press_t = ease_out_cubic(interaction.press);
        let motion_scale = 1.0 + HOVER_SCALE_BOOST * hover_t - PRESS_SCALE_DROP * press_t;
        let hover_rotation = HOVER_ROTATION_DEG * hover_t;

        let ring_color = color_lerp(visible.ring, visible.hover_ring, hover_t);
        let ring_width = theme::stroke::HAIRLINE + 0.5 * hover_t;
        painter.circle_stroke(center, RING_RADIUS, Stroke::new(ring_width, ring_color));
        if focused {
            painter.circle_stroke(
                center,
                RING_RADIUS + FOCUS_RING_OFFSET,
                Stroke::new(theme::stroke::MARK, theme::palette().accent_light),
            );
        }
        if visible.orbit > 0.0 && !reduce_motion {
            paint_orbit_arc(
                painter,
                center,
                RING_RADIUS,
                now,
                visible.orbit,
                theme::palette().accent_bright,
            );
        }

        let disc_stroke = color_lerp(visible.disc_stroke, visible.hover_disc_stroke, hover_t);
        painter.circle(
            center,
            DISC_RADIUS * (1.0 - 0.02 * press_t),
            visible.disc_fill,
            Stroke::new(theme::stroke::MARK, disc_stroke),
        );
        paint_glow(painter, center, visible.glow, theme::palette().accent_base);

        for layer in [
            visible.layers[OUTER],
            visible.layers[MIDDLE],
            visible.layers[CORE],
        ] {
            if layer.k <= 0.0
                || (layer.fill == Color32::TRANSPARENT && layer.stroke == Color32::TRANSPARENT)
            {
                continue;
            }
            for index in 0..5 {
                painter.add(Shape::convex_polygon(
                    petal_points(
                        center,
                        72.0 * index as f32 + layer.rotation + hover_rotation,
                        layer.k * motion_scale,
                    )
                    .to_vec(),
                    layer.fill,
                    Stroke::new(PETAL_STROKE, layer.stroke),
                ));
            }
        }

        // Layered heart cleanly covers the center where petal outlines converge.
        if visible.stamen_alpha > 0.0 {
            let core_scale = visible.stamen_scale * motion_scale;
            let halo_alpha = visible.stamen_alpha * 0.45;
            painter.circle_filled(
                center,
                6.2 * core_scale,
                theme::palette().accent_light.gamma_multiply(halo_alpha),
            );
            painter.circle_filled(
                center,
                3.6 * core_scale,
                theme::palette()
                    .accent_pale
                    .gamma_multiply(visible.stamen_alpha),
            );
        }
        painter.galley(label_rect.min, galley, visible.label);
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

    fn near(actual: f32, expected: f32) {
        assert!((actual - expected).abs() < 0.001, "{actual} != {expected}");
    }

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

    fn visible_layers(phase: RosePhase) -> usize {
        params(phase)
            .layers
            .iter()
            .filter(|layer| layer.k > 0.0)
            .count()
    }

    fn transition(from: RosePhase, to: RosePhase) -> RoseAnimation {
        RoseAnimation {
            from: params(from),
            to: params(to),
            started: 0.0,
            bloom: to == RosePhase::Bloom,
        }
    }

    #[test]
    fn phase_parameters_match_the_layered_rose() {
        for phase in [RosePhase::Bud, RosePhase::Unavailable, RosePhase::Blocked] {
            assert_eq!(visible_layers(phase), 1);
            assert_eq!(params(phase).layers[MIDDLE], PetalLayer::HIDDEN);
            assert_eq!(params(phase).layers[CORE], PetalLayer::HIDDEN);
        }
        let bud = params(RosePhase::Bud);
        let opening = params(RosePhase::Opening);
        let bloom = params(RosePhase::Bloom);
        assert_eq!(visible_layers(RosePhase::Opening), 2);
        assert_eq!(visible_layers(RosePhase::Bloom), 3);
        assert!(bud.layers[OUTER].k < opening.layers[OUTER].k);
        assert!(opening.layers[OUTER].k < bloom.layers[OUTER].k);
        near(bud.glow, 0.0);
        near(bud.orbit, 0.0);
        near(opening.orbit, 1.0);
        near(bloom.glow, 1.0);
        near(bloom.orbit, 0.0);
        near(bloom.stamen_scale, 1.0);
        near(bloom.stamen_alpha, 1.0);
        assert_eq!(
            params(RosePhase::Blocked).layers[OUTER].stroke,
            theme::error()
        );
        assert_ne!(params(RosePhase::Blocked), bud);
    }

    #[test]
    fn easing_and_interpolation_reach_endpoints() {
        near(ease_out_cubic(0.0), 0.0);
        near(ease_out_cubic(1.0), 1.0);
        near(ease_out_cubic(0.5), 0.875);
        near(ease_out_back(0.0), 0.0);
        near(ease_out_back(1.0), 1.0);
        let peak = (0..=1000)
            .map(|index| ease_out_back(index as f32 / 1000.0))
            .fold(0.0_f32, f32::max);
        assert!(peak > 1.0 && peak < 1.15);
        let from = params(RosePhase::Bud);
        let to = params(RosePhase::Bloom);
        assert_eq!(lerp_params(&from, &to, 0.0, 0.0), from);
        assert_eq!(lerp_params(&from, &to, 1.0, 1.0), to);
    }

    #[test]
    fn petals_are_rounded_symmetric_and_convex() {
        let outline = petal_outline();
        let half = PETAL_POINTS / 2;
        assert_eq!(outline[0], (0.0, 0.0));
        assert_eq!(outline[half], (0.0, -23.0));
        for index in 1..half {
            assert!(outline[index].1 > -23.0);
            near(outline[index].0, -outline[PETAL_POINTS - index].0);
            near(outline[index].1, outline[PETAL_POINTS - index].1);
        }
        for index in 0..outline.len() {
            let (a, b, c) = (
                outline[index],
                outline[(index + 1) % outline.len()],
                outline[(index + 2) % outline.len()],
            );
            let turn = (b.0 - a.0) * (c.1 - b.1) - (b.1 - a.1) * (c.0 - b.0);
            assert!(turn > 0.0, "concave turn at {index}: {turn}");
        }
    }

    #[test]
    fn petals_rotate_clockwise_around_the_center() {
        let center = egui::pos2(100.0, 100.0);
        let half = PETAL_POINTS / 2;
        let points = petal_points(center, 0.0, 2.0);
        near(points[0].x, center.x);
        near(points[0].y, center.y);
        near(points[half].x, center.x);
        near(points[half].y, center.y - 46.0);
        let tip = petal_points(center, 90.0, 2.0)[half];
        near(tip.x, center.x + 46.0);
        near(tip.y, center.y);
    }

    #[test]
    fn bloom_components_follow_one_staggered_schedule() {
        let animation = transition(RosePhase::Bud, RosePhase::Bloom);
        let start = animation.from;
        let at_80 = animation.visible(0.08, false);
        assert_ne!(at_80.layers[OUTER].k, start.layers[OUTER].k);
        assert_eq!(at_80.layers[MIDDLE], start.layers[MIDDLE]);
        assert_eq!(at_80.layers[CORE], start.layers[CORE]);
        assert_eq!(at_80.glow, 0.0);

        let at_180 = animation.visible(0.18, false);
        assert_ne!(at_180.layers[MIDDLE].k, start.layers[MIDDLE].k);
        assert_eq!(at_180.layers[CORE], start.layers[CORE]);

        assert_eq!(animation.visible(animation.duration(), false), animation.to);
    }

    #[test]
    fn bloom_overshoots_geometry_but_not_transparency() {
        let animation = transition(RosePhase::Bud, RosePhase::Bloom);
        let peak = animation.visible(0.55, false);
        assert!(peak.layers[OUTER].k > animation.to.layers[OUTER].k);
        for index in 0..=120 {
            let frame = animation.visible(index as f64 / 100.0, false);
            for layer in 0..3 {
                let fill_alpha = frame.layers[layer].fill.a();
                let stroke_alpha = frame.layers[layer].stroke.a();
                let initial = animation.from.layers[layer];
                let final_layer = animation.to.layers[layer];
                assert!(
                    (initial.fill.a().min(final_layer.fill.a())
                        ..=initial.fill.a().max(final_layer.fill.a()))
                        .contains(&fill_alpha)
                );
                assert!(
                    (initial.stroke.a().min(final_layer.stroke.a())
                        ..=initial.stroke.a().max(final_layer.stroke.a()))
                        .contains(&stroke_alpha)
                );
            }
            assert!((0.0..=1.0).contains(&frame.glow));
            assert!((0.0..=1.0).contains(&frame.orbit));
            assert!((0.0..=1.0).contains(&frame.stamen_alpha));
        }
    }

    #[test]
    fn reduce_motion_skips_animation_and_interaction_easing() {
        let animation = transition(RosePhase::Bud, RosePhase::Bloom);
        assert_eq!(animation.displayed(0.05, true), animation.to);

        let mut interaction = RoseInteraction {
            hover: 0.0,
            press: 0.0,
            last_time: 0.0,
        };
        assert!(!interaction.step(0.016, true, true, true));
        near(interaction.hover, 1.0);
        near(interaction.press, 1.0);
    }

    #[test]
    fn interaction_smoothly_approaches_hover_and_press() {
        let mut interaction = RoseInteraction {
            hover: 0.0,
            press: 0.0,
            last_time: 0.0,
        };
        assert!(interaction.step(0.05, true, false, false));
        assert!(interaction.hover > 0.0 && interaction.hover < 1.0);
        near(interaction.press, 0.0);

        assert!(interaction.step(0.15, true, true, false));
        assert!(!interaction.step(0.25, true, true, false));
        near(interaction.hover, 1.0);
        near(interaction.press, 1.0);
    }
}
