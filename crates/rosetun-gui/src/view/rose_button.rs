use std::f32::consts::TAU;

use eframe::egui::{
    self, Color32, Id, Mesh, Painter, Pos2, Rect, Role, Sense, Stroke, Vec2, WidgetInfo, pos2, vec2,
};
use rosetun_config::ConnectionState;

use crate::theme::{self, Palette};

pub(crate) use super::rose_model::RosePhase;
use super::rose_model::{
    FOCUS_RING_OFFSET, ORBIT_PERIOD_SECONDS, ORBIT_SWEEP_RAD, PETAL_TIER, RING_RADIUS, ROSE_SCALE,
    RoseAnimation, RoseInteraction, RoseState, StaticPetal, ease_out_cubic, lerp, local_radial,
    smooth, static_petals, tier_fill,
};

const ORBIT_SEGMENTS: u32 = 64;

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

fn brighten(color: Color32, delta: f32) -> Color32 {
    if delta >= 0.0 {
        mix_color(color, Color32::WHITE, delta.clamp(0.0, 1.0))
    } else {
        mix_color(color, Color32::BLACK, (-delta).clamp(0.0, 1.0))
    }
}

fn hits(center: Pos2, label: Rect, pointer: Pos2) -> bool {
    center.distance(pointer) <= RING_RADIUS || label.contains(pointer)
}

fn draw_feathered_disc(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    pixel: f32,
    rings: u32,
    shade: impl Fn(f32) -> Color32,
) {
    let segs = 128_u32;
    let total_rings = rings + 1;
    let solid_r = (radius - 0.5 * pixel).max(0.0);
    let outer_r = radius + 0.5 * pixel;
    let mut mesh = Mesh::default();
    mesh.vertices
        .reserve(((segs + 1) * (total_rings + 1)) as usize);
    mesh.indices.reserve((segs * total_rings * 6) as usize);
    for j in 0..=total_rings {
        let (r, color) = if j <= rings {
            let v = j as f32 / rings as f32;
            (solid_r * v, shade(v))
        } else {
            (outer_r, Color32::TRANSPARENT)
        };
        for i in 0..=segs {
            let angle = TAU * i as f32 / segs as f32;
            mesh.colored_vertex(center + Vec2::angled(angle) * r, color);
            if i > 0 && j > 0 {
                let end = j * (segs + 1) + i;
                let prev = end - (segs + 1);
                mesh.add_triangle(prev - 1, prev, end);
                mesh.add_triangle(prev - 1, end, end - 1);
            }
        }
    }
    painter.add(mesh);
}

fn draw_top_lit_rim(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    width: f32,
    pixel: f32,
    top_color: Color32,
    bottom_color: Color32,
) {
    let segs = 128_u32;
    let half = (width * 0.5 - 0.25 * pixel).max(0.0);
    let feather = 1.0 * pixel;
    let radii = [
        (radius - half - feather).max(0.0),
        (radius - half).max(0.0),
        radius + half,
        radius + half + feather,
    ];
    let mut mesh = Mesh::default();
    mesh.vertices.reserve(((segs + 1) * 4) as usize);
    mesh.indices.reserve((segs * 3 * 6) as usize);
    for (ring_idx, &r) in radii.iter().enumerate() {
        let edge = ring_idx == 0 || ring_idx == 3;
        for i in 0..=segs {
            let angle = TAU * i as f32 / segs as f32;
            let dir = Vec2::angled(angle);
            let color = if edge {
                Color32::TRANSPARENT
            } else {
                let top = (0.5 * (1.0 - dir.y)).clamp(0.0, 1.0).powf(1.35);
                mix_color(bottom_color, top_color, top)
            };
            mesh.colored_vertex(center + dir * r, color);
            if i > 0 && ring_idx > 0 {
                let end = ring_idx as u32 * (segs + 1) + i;
                let prev = end - (segs + 1);
                mesh.add_triangle(prev - 1, prev, end);
                mesh.add_triangle(prev - 1, end, end - 1);
            }
        }
    }
    painter.add(mesh);
}

fn draw_orbit_arc(
    painter: &Painter,
    center: Pos2,
    radius: f32,
    now: f64,
    intensity: f32,
    pixel: f32,
    palette: &Palette,
) {
    if intensity <= 0.004 {
        return;
    }
    let head = ((now / ORBIT_PERIOD_SECONDS).fract() as f32) * TAU - std::f32::consts::FRAC_PI_2;
    let half = (pixel * 0.75 - 0.25 * pixel).max(0.0);
    let feather = 1.0 * pixel;
    let radii = [
        (radius - half - feather).max(0.0),
        (radius - half).max(0.0),
        radius + half,
        radius + half + feather,
    ];
    let mut mesh = Mesh::default();
    mesh.vertices.reserve(((ORBIT_SEGMENTS + 1) * 4) as usize);
    mesh.indices.reserve((ORBIT_SEGMENTS * 3 * 6) as usize);
    for (ring_idx, &r) in radii.iter().enumerate() {
        let edge = ring_idx == 0 || ring_idx == 3;
        for i in 0..=ORBIT_SEGMENTS {
            let u = i as f32 / ORBIT_SEGMENTS as f32;
            let angle = head - ORBIT_SWEEP_RAD * (1.0 - u);
            let dir = Vec2::angled(angle);
            let color = if edge {
                Color32::TRANSPARENT
            } else {
                let tail = smooth(u) * smooth((1.0 - u) / 0.08);
                mix_color(palette.accent_base, palette.accent_pale, u)
                    .linear_multiply(intensity * tail * 0.92)
            };
            mesh.colored_vertex(center + dir * r, color);
            if i > 0 && ring_idx > 0 {
                let end = ring_idx as u32 * (ORBIT_SEGMENTS + 1) + i;
                let prev = end - (ORBIT_SEGMENTS + 1);
                mesh.add_triangle(prev - 1, prev, end);
                mesh.add_triangle(prev - 1, end, end - 1);
            }
        }
    }
    painter.add(mesh);
}

fn draw_petal_fill(
    painter: &Painter,
    petal: &StaticPetal,
    center: Pos2,
    rose_r: f32,
    colors: &[Color32],
    pixel: f32,
) {
    let n = petal.norm.len();
    if n < 3 || colors.len() != n {
        return;
    }
    let outer_feather = 0.85 * pixel;
    let mut mesh = Mesh::default();
    mesh.vertices.reserve(n * 2);
    mesh.indices.reserve(petal.triangles.len() * 3 + n * 6);

    for (i, &color) in colors.iter().enumerate() {
        // Keep core vertices exact so ear-clipped sliver triangles never invert and double-blend.
        let pos = center + petal.norm[i] * rose_r;
        mesh.colored_vertex(pos, color);
    }
    for &[a, b, c] in &petal.triangles {
        mesh.add_triangle(a, b, c);
    }

    let outer_start = n as u32;
    for i in 0..n {
        let pos = center + petal.norm[i] * rose_r + petal.outward[i] * outer_feather;
        mesh.colored_vertex(pos, Color32::TRANSPARENT);
    }
    for i in 0..n {
        let next = (i + 1) % n;
        let a = i as u32;
        let b = next as u32;
        let c = outer_start + next as u32;
        let d = outer_start + i as u32;
        mesh.add_triangle(a, b, c);
        mesh.add_triangle(a, c, d);
    }
    painter.add(mesh);
}

fn draw_petal_ribbon(
    painter: &Painter,
    petal: &StaticPetal,
    center: Pos2,
    rose_r: f32,
    width: f32,
    pixel: f32,
    colors: &[Color32],
) {
    let n = petal.norm.len();
    if n < 3 || width <= 0.0 || colors.len() != n {
        return;
    }
    let half = (width * 0.5 - 0.25 * pixel).max(0.0);
    let outer = half + 1.0 * pixel;
    let offsets = [-outer, -half, half, outer];

    let mut mesh = Mesh::default();
    mesh.vertices.reserve((n + 1) * 4);
    mesh.indices.reserve(n * 3 * 6);
    for (band, &offset) in offsets.iter().enumerate() {
        let edge = band == 0 || band == 3;
        for i in 0..=n {
            let k = i % n;
            let color = if edge {
                Color32::TRANSPARENT
            } else {
                colors[k]
            };
            let pos = center + petal.norm[k] * rose_r + petal.outward[k] * offset;
            mesh.colored_vertex(pos, color);
            if i > 0 && band > 0 {
                let end = (band * (n + 1) + i) as u32;
                let prev = end - (n + 1) as u32;
                mesh.add_triangle(prev - 1, prev, end);
                mesh.add_triangle(prev - 1, end, end - 1);
            }
        }
    }
    painter.add(mesh);
}

fn bloom_tier_color(palette: &Palette, tier: usize, lr: f32) -> Color32 {
    if palette.light {
        match tier {
            3 => mix_color(palette.accent_dark, palette.accent_base, 0.30 + 0.70 * lr),
            2 => mix_color(palette.accent_base, palette.accent_bright, lr),
            1 => mix_color(
                palette.accent_bright,
                palette.accent_light,
                0.20 + 0.55 * lr,
            ),
            _ => mix_color(palette.accent_base, palette.accent_light, 0.50 + 0.35 * lr),
        }
    } else {
        match tier {
            3 => mix_color(palette.accent_dark, palette.accent_base, 0.15 + 0.85 * lr),
            2 => {
                let crest = mix_color(palette.accent_bright, palette.accent_pale, 0.34);
                let mid = mix_color(palette.accent_base, crest, lr);
                let inner_kiss = (1.0 - lr).powf(2.2) * 0.34;
                mix_color(mid, palette.accent_pale, inner_kiss)
            }
            1 => mix_color(
                mix_color(palette.accent_bright, palette.accent_light, 0.55),
                palette.accent_pale,
                0.25 + 0.75 * lr,
            ),
            _ => mix_color(
                mix_color(palette.accent_light, palette.accent_pale, 0.55),
                brighten(palette.accent_pale, 0.14),
                lr,
            ),
        }
    }
}

fn label_color(palette: &Palette, state: RoseState, hover: f32) -> Color32 {
    if state.unavailable > 0.5 {
        return theme::disabled();
    }
    if state.error > 0.5 {
        return theme::error();
    }
    if state.orbit > 0.35 {
        return mix_color(palette.accent_bright, palette.text, hover * 0.35);
    }
    let open = smooth(state.bloom_level());
    let base = mix_color(palette.text, palette.text_muted, open);
    let hovered = mix_color(palette.accent_bright, palette.text, open);
    mix_color(base, hovered, hover)
}

struct PaintFrame {
    center: Pos2,
    state: RoseState,
    hover: f32,
    now: f64,
    reduce_motion: bool,
}

fn paint_rose(painter: &Painter, frame: &PaintFrame) {
    let center = frame.center;
    let state = frame.state;
    let hover = frame.hover;
    let palette = theme::palette();
    let pixel = 1.0 / painter.ctx().pixels_per_point();
    let bloom = smooth(state.bloom_level());
    let radius = RING_RADIUS;
    let rose_r = radius * ROSE_SCALE;
    let active_hover = hover * (1.0 - state.unavailable);

    // 1. Recessed matte circular bowl inside the outer ring.
    let (disc_center, disc_edge) = if palette.light {
        (mix_color(palette.bg, palette.panel, 0.35), palette.panel)
    } else {
        (mix_color(palette.bg, Color32::BLACK, 0.28), palette.card)
    };
    draw_feathered_disc(painter, center, radius, pixel, 12, |v| {
        mix_color(disc_center, disc_edge, v * v)
    });

    // 2. Soft restrained interior illumination as the rose awakens and blooms.
    let glow_level = (bloom + 0.25 * active_hover * (1.0 - bloom)).min(1.0);
    if glow_level > 0.02 && state.unavailable < 0.5 {
        let glow_hue = if state.error > 0.5 {
            theme::error()
        } else {
            palette.accent_bright
        };
        let peak = if palette.light { 0.045 } else { 0.085 } * glow_level;
        draw_feathered_disc(painter, center, radius * 0.74, pixel, 12, |v| {
            glow_hue.linear_multiply(peak * (1.0 - v * v).powi(2))
        });
    }

    // 3. Original 10 petals with fixed geometry:
    //    Dormant (outline + faint tint) -> Awakening (soft radial fill) -> Bloom (full Silk Depth).
    let petals = static_petals();
    let dormant_tint_hue = if state.unavailable > 0.5 {
        theme::disabled()
    } else if state.error > 0.5 {
        theme::error()
    } else {
        palette.accent_base
    };
    let dormant_contour_hue = if state.unavailable > 0.5 {
        theme::disabled()
    } else if state.error > 0.5 {
        theme::error()
    } else if palette.light {
        mix_color(
            palette.text_dim,
            palette.accent_base,
            0.50 + 0.42 * active_hover,
        )
    } else {
        mix_color(
            palette.text_dim,
            palette.accent_light,
            0.44 + 0.46 * active_hover,
        )
    };
    let dormant_fill_alpha = if state.unavailable > 0.5 {
        0.04
    } else if state.error > 0.5 {
        0.09
    } else if palette.light {
        0.06 + 0.09 * active_hover
    } else {
        0.06 + 0.10 * active_hover
    };
    let dormant_contour_alpha = if state.unavailable > 0.5 {
        0.55
    } else if state.error > 0.5 {
        0.85
    } else {
        0.78 + 0.20 * active_hover
    };
    let crest_hue = if palette.light {
        palette.on_accent
    } else {
        mix_color(palette.accent_pale, Color32::WHITE, 0.35)
    };

    for tier in (0..4).rev() {
        let f = tier_fill(tier, state.fill_wave) * (1.0 - state.error) * (1.0 - state.unavailable);
        let tier_opacity = if palette.light {
            [1.0_f32, 0.96, 0.92, 0.88][tier]
        } else {
            [1.0_f32, 0.96, 0.90, 0.82][tier]
        };
        let lift_scale = if palette.light { 0.02 } else { 0.08 * f };
        let fill_alpha = lerp(dormant_fill_alpha, tier_opacity, f);
        let outline_a = dormant_contour_alpha * (1.0 - f);
        let contour_width = lerp(1.15 * pixel, 0.75 * pixel, f);

        for (petal_idx, &petal_tier) in PETAL_TIER.iter().enumerate() {
            if petal_tier != tier {
                continue;
            }
            let petal = &petals[petal_idx];

            let fill_colors: Vec<Color32> = petal
                .norm
                .iter()
                .map(|&q| {
                    let lr = local_radial(petal_idx, q);
                    let bloom_c = bloom_tier_color(palette, tier, lr);
                    let top_lift = (0.5 - 0.5 * q.y).clamp(0.0, 1.0) * lift_scale;
                    let lit_bloom = brighten(bloom_c, top_lift + active_hover * 0.035);
                    let base = mix_color(dormant_tint_hue, lit_bloom, f);
                    base.linear_multiply(fill_alpha)
                })
                .collect();
            draw_petal_fill(painter, petal, center, rose_r, &fill_colors, pixel);

            let contour_colors: Vec<Color32> = petal
                .norm
                .iter()
                .map(|&q| {
                    let lr = local_radial(petal_idx, q);
                    if outline_a >= 0.02 {
                        let outline_c =
                            mix_color(dormant_contour_hue, palette.accent_bright, f * 0.5);
                        outline_c.linear_multiply(outline_a)
                    } else {
                        let top = (0.5 - 0.5 * q.y / q.length().max(0.12)).clamp(0.0, 1.0);
                        let crest = lr.powf(1.85) * (0.42 + 0.58 * top);
                        let tier_a = if palette.light {
                            [0.14_f32, 0.14, 0.16, 0.15][tier]
                        } else {
                            [0.34_f32, 0.32, 0.28, 0.22][tier]
                        };
                        crest_hue.linear_multiply(tier_a * crest * f)
                    }
                })
                .collect();
            draw_petal_ribbon(
                painter,
                petal,
                center,
                rose_r,
                contour_width,
                pixel,
                &contour_colors,
            );
        }
    }

    // 4. Outer 1 px ring: neutral in Dormant, orbital indicator in Awakening,
    //    warm rose-to-peach in Bloom, semantic error in Blocked.
    let (rim_top, rim_bot) = if state.error > 0.5 {
        let err = theme::error();
        (
            brighten(err, 0.22).linear_multiply(0.72),
            err.linear_multiply(0.32),
        )
    } else if palette.light {
        let idle_top = mix_color(
            palette.border_strong,
            palette.accent_base,
            active_hover * 0.45,
        )
        .linear_multiply(0.76 + active_hover * 0.16);
        let idle_bot = palette.border.linear_multiply(0.42 + active_hover * 0.10);
        let act_top = palette
            .accent_bright
            .linear_multiply(0.68 + active_hover * 0.12);
        let act_bot = palette
            .accent_base
            .linear_multiply(0.36 + active_hover * 0.08);
        (
            mix_color(idle_top, act_top, bloom),
            mix_color(idle_bot, act_bot, bloom),
        )
    } else {
        let idle_top = mix_color(Color32::WHITE, palette.accent_light, active_hover * 0.50)
            .linear_multiply(0.16 + active_hover * 0.14);
        let idle_bot = Color32::WHITE.linear_multiply(0.04 + active_hover * 0.05);
        let act_top = mix_color(palette.accent_bright, palette.accent_pale, 0.55)
            .linear_multiply(0.66 + active_hover * 0.12);
        let act_bot = palette
            .accent_base
            .linear_multiply(0.36 + active_hover * 0.08);
        (
            mix_color(idle_top, act_top, bloom),
            mix_color(idle_bot, act_bot, bloom),
        )
    };
    draw_top_lit_rim(painter, center, radius, pixel, pixel, rim_top, rim_bot);

    // 5. Soft orbital light indicator while connecting.
    if state.orbit > 0.0 && !frame.reduce_motion {
        draw_orbit_arc(
            painter,
            center,
            radius,
            frame.now,
            state.orbit,
            pixel,
            palette,
        );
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
    let (rect, response) = ui.allocate_exact_size(vec2(240.0, 240.0), sense);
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
    let pressed = hovered && response.is_pointer_button_down_on();
    let focused = enabled && response.has_focus();
    let response = if hovered {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };

    let ctx = ui.ctx();
    let now = ctx.input(|input| input.time);
    let target = RoseState::for_phase(phase);
    let id = Id::unique("rose_button");
    let mut animation = ctx.data_mut(|data| {
        data.get_temp::<RoseAnimation>(id)
            .unwrap_or_else(|| RoseAnimation::settled(phase, now))
    });
    let current = animation.displayed(now, reduce_motion, phase);
    if animation.to != target {
        animation = RoseAnimation::start(current, phase, now);
    }
    ctx.data_mut(|data| data.insert_temp(id, animation));

    let interaction_id = Id::unique("rose_button_interaction");
    let mut interaction = ctx.data_mut(|data| {
        data.get_temp::<RoseInteraction>(interaction_id)
            .unwrap_or_else(|| RoseInteraction::new(now))
    });
    let interaction_moving = interaction.step(now, hovered, pressed, reduce_motion);
    ctx.data_mut(|data| data.insert_temp(interaction_id, interaction));

    let visible = animation.displayed(now, reduce_motion, phase);
    let transition = animation.is_active(now, reduce_motion);
    // Zero repaints in static states (Disconnected, Connected, Blocked, Unavailable).
    if transition || interaction_moving || (frames && phase == RosePhase::Opening) {
        ctx.request_repaint();
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let hover_t = ease_out_cubic(interaction.hover);

        paint_rose(
            painter,
            &PaintFrame {
                center,
                state: visible,
                hover: hover_t,
                now,
                reduce_motion,
            },
        );
        if focused {
            painter.circle_stroke(
                center,
                RING_RADIUS + FOCUS_RING_OFFSET,
                Stroke::new(theme::stroke::MARK, theme::palette().accent_light),
            );
        }
        let text_color = label_color(theme::palette(), visible, hover_t);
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

    #[test]
    fn dormant_awakening_and_bloom_render_valid_meshes_across_all_phases() {
        let ctx = egui::Context::default();
        for phase in [
            RosePhase::Bud,
            RosePhase::Opening,
            RosePhase::Bloom,
            RosePhase::Blocked,
            RosePhase::Unavailable,
        ] {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                rose_button(ui, phase, "Connect", true, false, false);
            });
            output.textures_delta.clear();
            assert!(!output.shapes.is_empty());
            for shape in output.shapes {
                if let egui::Shape::Mesh(mesh) = shape.shape {
                    assert!(mesh.is_valid());
                    assert!(mesh.vertices.iter().all(|v| v.pos.is_finite()));
                }
            }
        }
        let light_core = bloom_tier_color(&Palette::ONE_LIGHT, 0, 1.0);
        assert_ne!(light_core, Palette::ONE_LIGHT.accent_pale);
    }

    #[test]
    fn reduce_motion_skips_transitions_and_interaction_easing() {
        let animation =
            RoseAnimation::start(RoseState::for_phase(RosePhase::Bud), RosePhase::Bloom, 0.0);
        assert_eq!(
            animation.displayed(0.05, true, RosePhase::Bloom),
            animation.to
        );

        let mut interaction = RoseInteraction::new(0.0);
        assert!(!interaction.step(0.016, true, true, true));
        near(interaction.hover, 1.0);
        near(interaction.press, 1.0);
    }

    #[test]
    fn petal_triangles_have_strictly_positive_area_without_inversion() {
        for (idx, petal) in static_petals().iter().enumerate() {
            for &[ia, ib, ic] in &petal.triangles {
                let a = petal.norm[ia as usize];
                let b = petal.norm[ib as usize];
                let c = petal.norm[ic as usize];
                let cross = (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
                assert!(
                    cross > 0.0,
                    "petal {idx} triangle ({ia},{ib},{ic}) inverted: {cross}"
                );
            }
        }
    }

    #[test]
    fn mid_animation_cancel_and_reconnect_continue_without_jump() {
        let awakening = RoseAnimation::start(
            RoseState::for_phase(RosePhase::Bud),
            RosePhase::Opening,
            0.0,
        );
        let mid_cancel = awakening.displayed(0.18, false, RosePhase::Opening);
        let collapse = RoseAnimation::start(mid_cancel, RosePhase::Bud, 0.18);
        assert_eq!(collapse.displayed(0.18, false, RosePhase::Bud), mid_cancel);

        let mid_collapse = collapse.displayed(0.30, false, RosePhase::Bud);
        let reconnect = RoseAnimation::start(mid_collapse, RosePhase::Opening, 0.30);
        assert_eq!(reconnect.visible(0.30, false), mid_collapse);
        assert_eq!(
            reconnect.visible(0.30 + reconnect.duration(), false),
            RoseState::for_phase(RosePhase::Opening)
        );
    }
}
