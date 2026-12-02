use eframe::egui::{self, Color32, Pos2, Rect, Shape};
use rosetun_config::AccentPreset;

use crate::rose_icon::{self, RoseIcon};
use crate::theme::{self, Palette};

/// Motion state for the header's luminous horizon backdrop.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Drift {
    pub(crate) time: f64,
    /// 0 keeps the light field settled; 1 allows subtle breathing and beam sweep.
    pub(crate) weight: f32,
    /// 1 while connecting/reconnecting (sweeps a soft light beam across the horizon).
    pub(crate) quick: f32,
}

/// Smooth band-free GPU radial glow using a two-ring vertex-shaded mesh.
fn paint_radial_glow(
    painter: &egui::Painter,
    center: Pos2,
    radius_x: f32,
    radius_y: f32,
    color: Color32,
    peak_alpha: f32,
) {
    const SPOKES: usize = 32;
    if peak_alpha <= 0.001 || radius_x <= 1.0 || radius_y <= 1.0 {
        return;
    }
    let c_center = color.gamma_multiply(peak_alpha.clamp(0.0, 1.0));
    let c_mid = color.gamma_multiply((peak_alpha * 0.34).clamp(0.0, 1.0));
    let c_outer = Color32::TRANSPARENT;

    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, c_center);
    for i in 0..SPOKES {
        let a = i as f32 * std::f32::consts::TAU / SPOKES as f32;
        let (s, c) = a.sin_cos();
        mesh.colored_vertex(
            egui::pos2(
                center.x + radius_x * 0.44 * c,
                center.y + radius_y * 0.44 * s,
            ),
            c_mid,
        );
    }
    for i in 0..SPOKES {
        let a = i as f32 * std::f32::consts::TAU / SPOKES as f32;
        let (s, c) = a.sin_cos();
        mesh.colored_vertex(
            egui::pos2(center.x + radius_x * c, center.y + radius_y * s),
            c_outer,
        );
    }

    let n = SPOKES as u32;
    for i in 0..n {
        let next = (i + 1) % n;
        mesh.indices.extend_from_slice(&[0, 1 + i, 1 + next]);
        let mid_i = 1 + i;
        let mid_next = 1 + next;
        let out_i = 1 + n + i;
        let out_next = 1 + n + next;
        mesh.indices
            .extend_from_slice(&[mid_i, out_i, out_next, mid_i, out_next, mid_next]);
    }
    painter.add(Shape::mesh(mesh));
}

/// Subtle vertical top-edge atmospheric wash across the header.
fn paint_top_wash(painter: &egui::Painter, rect: Rect, color: Color32, peak_alpha: f32) {
    if peak_alpha <= 0.001 {
        return;
    }
    let top_color = color.gamma_multiply(peak_alpha.clamp(0.0, 1.0));
    let bottom_y = rect.top() + rect.height() * 0.62;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(egui::pos2(rect.left(), rect.top()), top_color);
    mesh.colored_vertex(egui::pos2(rect.right(), rect.top()), top_color);
    mesh.colored_vertex(egui::pos2(rect.right(), bottom_y), Color32::TRANSPARENT);
    mesh.colored_vertex(egui::pos2(rect.left(), bottom_y), Color32::TRANSPARENT);
    mesh.indices.extend_from_slice(&[0, 1, 2, 0, 2, 3]);
    painter.add(Shape::mesh(mesh));
}

struct HorizonLights<'a> {
    rect: Rect,
    logo_x: f32,
    status_x: f32,
    beam_x: Option<f32>,
    palette: &'a Palette,
    bloom: f32,
    intro: f32,
}

/// Micro dot-grid texture that softly fades near edges and catches light from
/// the emblem, status pill, and travelling connection beam.
fn paint_dot_grid(painter: &egui::Painter, lights: &HorizonLights<'_>) {
    const STEP: f32 = 16.0;
    const DOT_RADIUS: f32 = 0.85;
    let rect = lights.rect;
    let width = rect.width();
    let height = rect.height();
    if width <= STEP || height <= STEP || lights.intro <= 0.001 {
        return;
    }

    let dot_color = if lights.palette.light {
        lights.palette.accent_dark
    } else {
        lights.palette.accent_pale
    };
    let base_visibility = if lights.palette.light { 0.095 } else { 0.038 };
    let light_boost = if lights.palette.light { 0.145 } else { 0.085 };

    let start_x = rect.left() + STEP * 0.75;
    let start_y = rect.top() + 10.0;
    let mut y = start_y;
    while y < rect.bottom() - 8.0 {
        let ny = ((y - rect.top()) / height).clamp(0.0, 1.0);
        // Smooth vertical bell fade: fades near the very top and bottom hairlines.
        let v_mask = (ny * std::f32::consts::PI).sin().powf(0.75);
        let mut x = start_x;
        while x < rect.right() - 8.0 {
            let nx = ((x - rect.left()) / width).clamp(0.0, 1.0);
            // Gentle fade at left/right window edges so dots feel atmospheric.
            let edge_fade = (nx * 10.0).min(1.0) * ((1.0 - nx) * 10.0).min(1.0);

            // Ambient illumination from the rose emblem and connected status glow.
            let d_logo = ((x - lights.logo_x) / 170.0).abs();
            let logo_lit = (-d_logo * d_logo).exp() * (0.45 + 0.55 * lights.bloom);
            let d_status = ((x - lights.status_x) / 160.0).abs();
            let status_lit = (-d_status * d_status).exp() * lights.bloom;
            let beam_lit = lights.beam_x.map_or(0.0, |bx| {
                let d_beam = (x - bx) / 120.0;
                (-d_beam * d_beam).exp() * 1.1
            });

            let illumination = (logo_lit + status_lit + beam_lit).min(1.25);
            let alpha =
                (base_visibility + light_boost * illumination) * v_mask * edge_fade * lights.intro;
            if alpha > 0.004 {
                painter.circle_filled(
                    egui::pos2(x, y),
                    DOT_RADIUS,
                    dot_color.gamma_multiply(alpha.clamp(0.0, 1.0)),
                );
            }
            x += STEP;
        }
        y += STEP;
    }
}

/// Evaluates the horizon light intensity (`0..=1`) at normalized horizontal
/// position `u` along the bottom edge of the header.
pub(crate) fn horizon_intensity(
    u: f32,
    logo_u: f32,
    status_u: f32,
    bloom: f32,
    beam_u: Option<f32>,
) -> f32 {
    let logo = (-((u - logo_u) / 0.14).powi(2)).exp() * (0.28 + 0.52 * bloom);
    let status = (-((u - status_u) / 0.13).powi(2)).exp() * (0.72 * bloom);
    let bridge = (u * std::f32::consts::PI).sin().max(0.0) * (0.34 * bloom);
    let beam = beam_u.map_or(0.0, |bu| (-((u - bu) / 0.11).powi(2)).exp());
    (logo + status + bridge + beam).clamp(0.0, 1.0)
}

/// Paints the luminous bottom horizon hairline and its soft upward bleed.
fn paint_horizon_line(painter: &egui::Painter, lights: &HorizonLights<'_>) {
    const SEGMENTS: usize = 48;
    let rect = lights.rect;
    let width = rect.width();
    if width <= 1.0 || lights.intro <= 0.001 {
        return;
    }
    let logo_u = ((lights.logo_x - rect.left()) / width).clamp(0.0, 1.0);
    let status_u = ((lights.status_x - rect.left()) / width).clamp(0.0, 1.0);
    let beam_u = lights.beam_x.map(|bx| (bx - rect.left()) / width);

    let line_color = if lights.palette.light {
        lights.palette.accent_base
    } else {
        lights.palette.accent_light
    };
    let bleed_color = lights.palette.accent_base;
    let max_line_alpha = if lights.palette.light { 0.74 } else { 0.58 };
    let max_bleed_alpha = if lights.palette.light { 0.16 } else { 0.11 };

    let y_bot = rect.bottom();
    let y_line_top = y_bot - 1.25;
    let y_bleed_top = y_bot - 12.0;

    let mut line_mesh = egui::Mesh::default();
    let mut bleed_mesh = egui::Mesh::default();

    for i in 0..=SEGMENTS {
        let u = i as f32 / SEGMENTS as f32;
        let x = rect.left() + width * u;
        let intensity = horizon_intensity(u, logo_u, status_u, lights.bloom, beam_u) * lights.intro;

        let c_line = line_color.gamma_multiply((intensity * max_line_alpha).clamp(0.0, 1.0));
        line_mesh.colored_vertex(egui::pos2(x, y_line_top), c_line);
        line_mesh.colored_vertex(egui::pos2(x, y_bot), c_line);

        let c_bleed = bleed_color.gamma_multiply((intensity * max_bleed_alpha).clamp(0.0, 1.0));
        bleed_mesh.colored_vertex(egui::pos2(x, y_bleed_top), Color32::TRANSPARENT);
        bleed_mesh.colored_vertex(egui::pos2(x, y_bot), c_bleed);
    }

    for i in 0..SEGMENTS as u32 {
        let a = i * 2;
        let b = a + 1;
        let c = a + 2;
        let d = a + 3;
        line_mesh.indices.extend_from_slice(&[a, c, d, a, d, b]);
        bleed_mesh.indices.extend_from_slice(&[a, c, d, a, d, b]);
    }

    painter.add(Shape::mesh(bleed_mesh));
    painter.add(Shape::mesh(line_mesh));
}

/// Paints the header's "Luminous Horizon" backdrop: smooth atmospheric light
/// around the emblem and status pill, a delicate micro dot-grid catching that
/// light, and a luminous horizon line along the bottom border.
pub(crate) fn paint_petals(
    painter: &egui::Painter,
    rect: Rect,
    bloom: f32,
    intro: f32,
    drift: Drift,
) {
    let painter = painter.with_clip_rect(rect);
    let palette = theme::palette();

    let logo_x = rect.left() + 42.0;
    let status_x = (rect.right() - 165.0).max(rect.center().x);

    // Subtle breathing modulation while actively settling, zero once settled.
    let breath = 1.0 + 0.08 * (drift.time as f32 * 1.1).sin() * drift.weight;

    // Travelling connection light beam while connecting / reconnecting.
    let beam_x = (drift.quick > 0.02 && drift.weight > 0.01).then(|| {
        let cycle = ((drift.time / 1.8).fract()) as f32;
        // Sweep from slightly left of the logo past the status pill.
        rect.left() - 80.0 + (rect.width() + 160.0) * cycle
    });

    // 1. Soft top-edge atmospheric wash.
    let wash_alpha = if palette.light {
        (0.045 + 0.065 * bloom) * intro
    } else {
        (0.026 + 0.040 * bloom) * intro
    };
    paint_top_wash(&painter, rect, palette.accent_base, wash_alpha);

    // 2. Smooth radial aura behind the rose emblem (left) and status pill (right).
    let logo_alpha = if palette.light {
        (0.095 + 0.135 * bloom) * intro * breath
    } else {
        (0.055 + 0.095 * bloom) * intro * breath
    };
    paint_radial_glow(
        &painter,
        egui::pos2(logo_x, rect.center().y),
        175.0,
        78.0,
        palette.accent_base,
        logo_alpha,
    );

    if bloom > 0.01 {
        let (status_color, status_alpha) = if palette.light {
            (palette.accent_base, 0.145 * bloom * intro * breath)
        } else {
            (palette.accent_light, 0.090 * bloom * intro * breath)
        };
        paint_radial_glow(
            &painter,
            egui::pos2(status_x, rect.center().y),
            165.0,
            72.0,
            status_color,
            status_alpha,
        );
    }

    if let Some(bx) = beam_x {
        let (beam_color, beam_alpha) = if palette.light {
            (
                palette.accent_base,
                0.20 * drift.quick * drift.weight * intro,
            )
        } else {
            (
                palette.accent_light,
                0.12 * drift.quick * drift.weight * intro,
            )
        };
        paint_radial_glow(
            &painter,
            egui::pos2(bx, rect.bottom() - 4.0),
            150.0,
            52.0,
            beam_color,
            beam_alpha,
        );
    }

    let lights = HorizonLights {
        rect,
        logo_x,
        status_x,
        beam_x,
        palette,
        bloom,
        intro,
    };

    // 3. Delicate micro dot-grid catching the ambient glow.
    paint_dot_grid(&painter, &lights);

    // 4. Luminous horizon hairline along the bottom edge of the header.
    paint_horizon_line(&painter, &lights);
}

fn emblem_pixel_size(side: f32, pixels_per_point: f32) -> u32 {
    (side * pixels_per_point).ceil() as u32
}

fn emblem_texture(
    ctx: &egui::Context,
    size: u32,
    accent: AccentPreset,
    rasterize: impl FnOnce(u32, &Palette) -> Vec<u8>,
) -> egui::TextureHandle {
    let id = egui::Id::unique(("brand_emblem", size, accent));
    if let Some(texture) = ctx.data(|data| data.get_temp::<egui::TextureHandle>(id)) {
        return texture;
    }
    let pixels = rasterize(size, theme::palette_of(accent));
    let image = egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], &pixels);
    let texture = ctx.load_texture(
        format!("brand_emblem_{size}_{accent:?}"),
        image,
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
    texture
}

/// The window's own icon (title bar, Alt+Tab, taskbar button) in `palette`.
pub(crate) fn window_icon(palette: &Palette) -> egui::IconData {
    egui::IconData {
        rgba: rose_icon::rose_icon_rgba(128, RoseIcon::App, palette),
        width: 128,
        height: 128,
    }
}

pub(crate) fn paint_emblem(painter: &egui::Painter, rect: Rect) {
    let ctx = painter.ctx();
    let size = emblem_pixel_size(rect.width(), ctx.pixels_per_point());
    let texture = emblem_texture(ctx, size, theme::accent(), |size, palette| {
        rose_icon::rose_icon_rgba(size, RoseIcon::Emblem, palette)
    });
    painter.image(
        texture.id(),
        rect,
        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        Color32::WHITE,
    );
}

/// 0 when idle, 1 when connected; pulses between 0 and 0.35 while connecting.
pub(crate) fn bloom(settled: f32, transitional: bool, time: f64) -> f32 {
    if transitional {
        let pulse = 0.5 - 0.5 * (std::f64::consts::TAU * time / 1.6).cos();
        settled.max(0.35 * pulse as f32)
    } else {
        settled
    }
}

#[cfg(test)]
pub(crate) fn petal_alpha(base: f32, bloom: f32, intro: f32) -> f32 {
    (base * (1.0 + 1.2 * bloom) * intro).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(actual: f32, expected: f32) {
        assert!((actual - expected).abs() < 0.01, "{actual} != {expected}");
    }

    #[test]
    fn horizon_brightens_when_connected_and_peaks_at_beam() {
        let idle_mid = horizon_intensity(0.5, 0.04, 0.88, 0.0, None);
        let connected_mid = horizon_intensity(0.5, 0.04, 0.88, 1.0, None);
        let connected_status = horizon_intensity(0.88, 0.04, 0.88, 1.0, None);
        let beamed = horizon_intensity(0.5, 0.04, 0.88, 0.2, Some(0.5));
        assert!(connected_mid > idle_mid);
        assert!(connected_status > connected_mid);
        assert!(beamed > connected_mid);
    }

    #[test]
    fn luminous_horizon_renders_valid_meshes_across_states() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        for (bloom_val, quick) in [(0.0, 0.0), (0.35, 1.0), (1.0, 0.0)] {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let rect = Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 76.0));
                    paint_petals(
                        ui.painter(),
                        rect,
                        bloom_val,
                        1.0,
                        Drift {
                            time: 0.9,
                            weight: 1.0,
                            quick,
                        },
                    );
                });
            });
            for clipped in &output.shapes {
                if let Shape::Mesh(mesh) = &clipped.shape {
                    let v_len = mesh.vertices.len() as u32;
                    assert!(mesh.indices.len().is_multiple_of(3));
                    assert!(mesh.indices.iter().all(|&idx| idx < v_len));
                }
            }
            output.textures_delta.clear();
        }
    }

    #[test]
    fn emblem_uses_physical_pixels_and_reuses_its_texture() {
        let ctx = egui::Context::default();
        let rasterizations = std::cell::Cell::new(0);
        let make_texture = |size, accent| {
            emblem_texture(&ctx, size, accent, |size, palette| {
                rasterizations.set(rasterizations.get() + 1);
                rose_icon::rose_icon_rgba(size, RoseIcon::Emblem, palette)
            })
        };
        let size = emblem_pixel_size(40.0, 1.0);
        let first = make_texture(size, AccentPreset::Rose);
        assert_eq!(first.size(), [40, 40]);
        let repeated = make_texture(size, AccentPreset::Rose);
        assert_eq!(repeated.id(), first.id());
        assert_eq!(rasterizations.get(), 1);

        let scaled = make_texture(emblem_pixel_size(40.0, 1.5), AccentPreset::Rose);
        assert_eq!(scaled.size(), [60, 60]);
        assert_eq!(rasterizations.get(), 2);

        let teal = make_texture(size, AccentPreset::TokyoNight);
        assert_ne!(teal.id(), first.id());
        assert_eq!(rasterizations.get(), 3);
        assert_eq!(make_texture(size, AccentPreset::Rose).id(), first.id());
        assert_eq!(rasterizations.get(), 3);
    }

    #[test]
    fn bloom_pulses_only_in_transition() {
        near(bloom(0.5, false, 0.8), 0.5);
        near(bloom(0.2, true, 0.0), 0.2);
        near(bloom(0.0, true, 0.8), 0.35);
    }

    #[test]
    fn petals_fade_in_and_brighten() {
        near(petal_alpha(0.1, 0.0, 1.0), 0.1);
        near(petal_alpha(0.1, 1.0, 1.0), 0.22);
        near(petal_alpha(0.1, 0.5, 1.0), 0.16);
        near(petal_alpha(0.1, 1.0, 0.0), 0.0);
    }
}
