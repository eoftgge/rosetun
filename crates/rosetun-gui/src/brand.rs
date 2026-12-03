use eframe::egui::{self, Color32, Rect, Shape};
use rosetun_config::AccentPreset;

use crate::rose_icon::{self, RoseIcon};
use crate::theme::{self, Palette};

/// Motion state for the header's drifting rose petals and connecting pulse.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Drift {
    pub(crate) time: f64,
    /// 0 keeps transitional accents settled; 1 enables active connection motion.
    pub(crate) weight: f32,
    /// 1 while connecting/reconnecting (sweeps a thin progress pulse along the bottom hairline).
    pub(crate) quick: f32,
}

/// Thin functional progress pulse along the bottom hairline while connecting.
fn paint_connecting_line(
    painter: &egui::Painter,
    rect: Rect,
    palette: &Palette,
    intro: f32,
    drift: Drift,
) {
    const SEGMENTS: usize = 36;
    if drift.quick <= 0.02 || drift.weight <= 0.01 || intro <= 0.001 || rect.width() <= 1.0 {
        return;
    }
    let width = rect.width();
    let cycle = (drift.time / 1.6).fract() as f32;
    let beam_u = -0.12 + 1.24 * cycle;
    let color = if palette.light {
        palette.accent_base
    } else {
        palette.accent_light
    };
    let peak = (if palette.light { 0.85 } else { 0.72 }) * drift.quick * drift.weight * intro;
    let y_bot = rect.bottom();
    let y_top = y_bot - 1.5;

    let mut mesh = egui::Mesh::default();
    for i in 0..=SEGMENTS {
        let u = i as f32 / SEGMENTS as f32;
        let x = rect.left() + width * u;
        let d = (u - beam_u) / 0.10;
        let alpha = ((-d * d).exp() * peak).clamp(0.0, 1.0);
        let c = color.gamma_multiply(alpha);
        mesh.colored_vertex(egui::pos2(x, y_top), c);
        mesh.colored_vertex(egui::pos2(x, y_bot), c);
    }
    for i in 0..SEGMENTS as u32 {
        let a = i * 2;
        mesh.indices
            .extend_from_slice(&[a, a + 2, a + 3, a, a + 3, a + 1]);
    }
    painter.add(Shape::mesh(mesh));
}

fn lerp_color(a: Color32, b: Color32, k: f32) -> Color32 {
    let k = k.clamp(0.0, 1.0);
    let inv = 1.0 - k;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * k).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * k).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * k).round() as u8,
        255,
    )
}

/// Paints the header's functional connecting pulse along the bottom hairline.
/// In idle and connected states the header stays completely clean.
pub(crate) fn paint_petals(
    painter: &egui::Painter,
    rect: Rect,
    _bloom: f32,
    intro: f32,
    drift: Drift,
) {
    let painter = painter.with_clip_rect(rect);
    let palette = theme::palette();
    paint_connecting_line(&painter, rect, palette, intro, drift);
}

const SIDEBAR_ROSE: &[u8] = include_bytes!("../assets/sidebar-rose.png");

fn sidebar_rose_texture(ctx: &egui::Context, accent: AccentPreset) -> Option<egui::TextureHandle> {
    let id = egui::Id::unique(("sidebar_rose_texture", accent));
    if let Some(cached) = ctx.data(|data| data.get_temp::<Option<egui::TextureHandle>>(id)) {
        return cached;
    }
    let palette = theme::palette_of(accent);
    let texture = image::load_from_memory_with_format(SIDEBAR_ROSE, image::ImageFormat::Png)
        .ok()
        .map(|decoded| {
            let mut rgba = decoded.into_rgba8();
            let (w, h) = (rgba.width(), rgba.height());
            let size = [w as usize, h as usize];
            let denom = ((w + h).max(1)) as f32;

            // `sidebar-rose.png` encodes the 3 vector engraving layers from `banner.svg`:
            // R = crisp engraving ink, G = hatching shade, B = velvet body silhouette.
            for (x, y, px) in rgba.enumerate_pixels_mut() {
                let [r_raw, g_raw, b_raw, a_raw] = px.0;
                if a_raw == 0 {
                    continue;
                }
                let ink = f32::from(r_raw) / 255.0;
                let shade = f32::from(g_raw) / 255.0;
                let body = f32::from(b_raw) / 255.0;
                let diag = ((x + y) as f32 / denom).clamp(0.0, 1.0);

                let (body_col, body_a, shade_col, shade_a, ink_col, ink_a) = if palette.light {
                    (
                        lerp_color(palette.panel, palette.accent_pale, 0.55),
                        body * 0.24,
                        palette.accent_base,
                        shade * 0.36,
                        lerp_color(palette.accent_dark, palette.accent_base, diag * 0.55),
                        ink * 0.92,
                    )
                } else {
                    (
                        lerp_color(palette.panel, palette.accent_dark, 0.45),
                        body * 0.52,
                        palette.accent_base,
                        shade * 0.46,
                        lerp_color(palette.accent_pale, palette.accent_light, diag * 0.70),
                        ink * 0.95,
                    )
                };

                // Porter-Duff `over` composite: body → shade → ink (premultiplied then unpremultiplied).
                let over =
                    |dst_rgb: [f32; 3], dst_a: f32, src: Color32, src_a: f32| -> ([f32; 3], f32) {
                        let inv = 1.0 - src_a;
                        let out_a = src_a + dst_a * inv;
                        let sr = f32::from(src.r()) / 255.0;
                        let sg = f32::from(src.g()) / 255.0;
                        let sb = f32::from(src.b()) / 255.0;
                        (
                            [
                                sr * src_a + dst_rgb[0] * inv,
                                sg * src_a + dst_rgb[1] * inv,
                                sb * src_a + dst_rgb[2] * inv,
                            ],
                            out_a,
                        )
                    };

                let (rgb, a) = over([0.0; 3], 0.0, body_col, body_a);
                let (rgb, a) = over(rgb, a, shade_col, shade_a);
                let (rgb, a) = over(rgb, a, ink_col, ink_a);

                if a <= 0.002 {
                    px.0 = [0, 0, 0, 0];
                } else {
                    px.0 = [
                        ((rgb[0] / a).clamp(0.0, 1.0) * 255.0).round() as u8,
                        ((rgb[1] / a).clamp(0.0, 1.0) * 255.0).round() as u8,
                        ((rgb[2] / a).clamp(0.0, 1.0) * 255.0).round() as u8,
                        (a.clamp(0.0, 1.0) * 255.0).round() as u8,
                    ];
                }
            }
            let image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
            ctx.load_texture(
                format!("sidebar_rose_{accent:?}"),
                image,
                egui::TextureOptions::LINEAR,
            )
        });
    ctx.data_mut(|data| data.insert_temp(id, texture.clone()));
    texture
}

/// Paints the theme-adapted engraved rose from `banner.svg` in the empty lower
/// space of the subscriptions sidebar, fading out smoothly when subscriptions
/// fill the panel.
pub(crate) fn paint_sidebar_rose(painter: &egui::Painter, rect: Rect, connected: bool) {
    if rect.height() < 150.0 || rect.width() < 130.0 {
        return;
    }
    let Some(texture) = sidebar_rose_texture(painter.ctx(), theme::accent()) else {
        return;
    };
    let space_fade = ((rect.height() - 150.0) / 100.0).clamp(0.0, 1.0);
    let palette = theme::palette();
    let tex_size = texture.size_vec2();
    if tex_size.x <= 0.0 || tex_size.y <= 0.0 {
        return;
    }

    let pad_x = 16.0;
    let pad_y = 14.0;
    let max_w = (rect.width() - pad_x * 2.0).max(1.0);
    let max_h = (rect.height() - pad_y * 2.0).max(1.0);
    let scale = (max_w / tex_size.x).min(max_h / tex_size.y).min(0.56);
    let draw_size = tex_size * scale;

    // Anchor gracefully toward the lower centre of the empty sidebar canvas.
    let center_x = rect.center().x;
    let bottom_y = rect.bottom() - pad_y;
    let top_y = (bottom_y - draw_size.y).max(rect.top() + pad_y);
    let dest = Rect::from_min_size(egui::pos2(center_x - draw_size.x * 0.5, top_y), draw_size);

    let base_alpha = if palette.light {
        if connected { 0.34 } else { 0.22 }
    } else if connected {
        0.38
    } else {
        0.24
    };
    let tint = Color32::WHITE.gamma_multiply((base_alpha * space_fade).clamp(0.0, 1.0));
    painter.with_clip_rect(rect).image(
        texture.id(),
        dest,
        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        tint,
    );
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
    fn falling_petals_render_valid_meshes_across_states_and_themes() {
        let ctx = egui::Context::default();
        for accent in [AccentPreset::RosePine, AccentPreset::RosePineDawn] {
            theme::set_accent(accent);
            theme::apply(&ctx);
            for (bloom_val, quick) in [(0.0, 0.0), (0.35, 1.0), (1.0, 0.0)] {
                let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let rect =
                            Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(1200.0, 76.0));
                        paint_petals(
                            ui.painter(),
                            rect,
                            bloom_val,
                            1.0,
                            Drift {
                                time: 4.2,
                                weight: 1.0,
                                quick,
                            },
                        );
                    });
                });
                let mut mesh_count = 0;
                for clipped in &output.shapes {
                    if let Shape::Mesh(mesh) = &clipped.shape {
                        mesh_count += 1;
                        let v_len = mesh.vertices.len() as u32;
                        assert!(mesh.indices.len().is_multiple_of(3));
                        assert!(mesh.indices.iter().all(|&idx| idx < v_len));
                    }
                }
                if quick > 0.0 {
                    assert!(mesh_count > 0);
                }
                let _primitives = ctx.tessellate(output.shapes, output.pixels_per_point);
                output.textures_delta.clear();
            }
            for height in [100.0, 380.0] {
                let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let rect =
                            Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(260.0, height));
                        paint_sidebar_rose(ui.painter(), rect, true);
                    });
                });
                let _primitives = ctx.tessellate(output.shapes, output.pixels_per_point);
                output.textures_delta.clear();
            }
        }
        assert!(sidebar_rose_texture(&ctx, AccentPreset::RosePine).is_some());
        assert!(sidebar_rose_texture(&ctx, AccentPreset::RosePineDawn).is_some());
        theme::set_accent(AccentPreset::Rose);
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
