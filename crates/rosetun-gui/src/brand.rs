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

fn snowman_texture(ctx: &egui::Context, size: u32, accent: AccentPreset) -> egui::TextureHandle {
    let id = egui::Id::unique(("brand_snowman", size, accent));
    if let Some(texture) = ctx.data(|data| data.get_temp::<egui::TextureHandle>(id)) {
        return texture;
    }
    let pixels = rasterize_snowman_rgba(size, theme::palette_of(accent));
    let image = egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], &pixels);
    let texture = ctx.load_texture(
        format!("brand_snowman_{size}_{accent:?}"),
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

pub(crate) fn is_winter_month(unix_secs: u64) -> bool {
    let days = (unix_secs / 86_400) as i64;
    // Howard Hinnant's civil_from_days: extract the UTC month without extra crates.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    matches!(month, 12 | 1)
}

fn sd_ellipse(px: f32, py: f32, rx: f32, ry: f32) -> f32 {
    let k0 = (px / rx).hypot(py / ry);
    let k1 = (px / (rx * rx)).hypot(py / (ry * ry));
    if k1 <= 1e-6 {
        -rx.min(ry)
    } else {
        k0 * (k0 - 1.0) / k1
    }
}

fn sd_capsule(px: f32, py: f32, a: (f32, f32), b: (f32, f32), r: f32) -> f32 {
    let (bx, by) = (b.0 - a.0, b.1 - a.1);
    let (ax, ay) = (px - a.0, py - a.1);
    let h = ((ax * bx + ay * by) / (bx * bx + by * by)).clamp(0.0, 1.0);
    (ax - bx * h).hypot(ay - by * h) - r
}

fn sd_round_cone(px: f32, py: f32, a: (f32, f32), b: (f32, f32), r1: f32, r2: f32) -> f32 {
    let (bx, by) = (b.0 - a.0, b.1 - a.1);
    let l2 = bx * bx + by * by;
    let l = l2.sqrt();
    let (ux, uy) = (bx / l, by / l);
    let (dx, dy) = (px - a.0, py - a.1);
    let lx = dx * ux + dy * uy;
    let ly = (dx * -uy + dy * ux).abs();
    let rr = r1 - r2;
    let h = (l2 - rr * rr).max(0.0).sqrt();
    let dot_t = (lx * h - ly * rr) / l;
    if dot_t < 0.0 {
        lx.hypot(ly) - r1
    } else if dot_t > h {
        (lx - l).hypot(ly) - r2
    } else {
        (lx * rr + ly * h) / l - r1
    }
}

fn sd_trapezoid(px: f32, py: f32, r_bot: f32, r_top: f32, he: f32) -> f32 {
    let k1x = r_top;
    let k1y = he;
    let k2x = r_top - r_bot;
    let k2y = 2.0 * he;
    let ax = px.abs();
    let cax = (ax - if py < 0.0 { r_bot } else { r_top }).max(0.0);
    let cay = py.abs() - he;
    let t = (((k1x - ax) * k2x + (k1y - py) * k2y) / (k2x * k2x + k2y * k2y)).clamp(0.0, 1.0);
    let cbx = ax - k1x + k2x * t;
    let cby = py - k1y + k2y * t;
    let s = if cbx < 0.0 && cay < 0.0 { -1.0 } else { 1.0 };
    s * (cax * cax + cay * cay).min(cbx * cbx + cby * cby).sqrt()
}

fn cov(sdf: f32, aa: f32) -> f32 {
    (0.5 - sdf / aa).clamp(0.0, 1.0)
}

fn over_straight(dst: &mut [f32; 4], rgb: Color32, alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    let inv = 1.0 - a;
    dst[0] = f32::from(rgb.r()) / 255.0 * a + dst[0] * inv;
    dst[1] = f32::from(rgb.g()) / 255.0 * a + dst[1] * inv;
    dst[2] = f32::from(rgb.b()) / 255.0 * a + dst[2] * inv;
    dst[3] = a + dst[3] * inv;
}

/// The arms of the snowman: each a branch with one twig, as `[from, to]` and a radius.
const TWIGS: [([(f32, f32); 2], f32); 4] = [
    ([(-0.20, 0.17), (-0.43, 0.02)], 0.018),
    ([(-0.35, 0.07), (-0.36, -0.03)], 0.015),
    ([(0.18, 0.17), (0.41, 0.05)], 0.018),
    ([(0.33, 0.09), (0.36, -0.01)], 0.015),
];

/// Renders the seasonal winter snowman with analytic SDFs and supersampling
/// so curves and the tilted hat stay smooth at every DPI scale.
fn rasterize_snowman_rgba(size: u32, palette: &Palette) -> Vec<u8> {
    let samples: usize = if size <= 64 { 4 } else { 2 };
    let samples_sq = (samples * samples) as f32;
    let aa = 0.65 / size as f32;

    let snow_top = if palette.light {
        lerp_color(palette.bg, Color32::WHITE, 0.94)
    } else {
        lerp_color(palette.text, Color32::WHITE, 0.45)
    };
    let snow_bot = if palette.light {
        lerp_color(palette.border_strong, palette.bg, 0.42)
    } else {
        lerp_color(palette.text_muted, palette.text, 0.45)
    };
    let snow_edge = if palette.light {
        palette.border_strong
    } else {
        lerp_color(palette.text_dim, palette.bg, 0.45)
    };
    let slate = if palette.light {
        palette.text
    } else {
        lerp_color(palette.bg, palette.text_dim, 0.34)
    };
    // The hat stands against the header, not the snow, so on dark themes it is lighter.
    let hat = if palette.light {
        palette.text
    } else {
        lerp_color(palette.bg, palette.text_dim, 0.49)
    };
    let hat_hi = lerp_color(hat, palette.text, if palette.light { 0.0 } else { 0.18 });
    let twig = lerp_color(
        theme::warning(),
        if palette.light {
            palette.text
        } else {
            palette.bg
        },
        0.54,
    );
    let red = palette.accent_base;
    let red_dark = palette.accent_dark;
    let nose_color = theme::warning();
    let nose_tip = lerp_color(nose_color, palette.accent_pale, 0.25);

    let (sin, cos) = 0.24_f32.sin_cos();
    let hat_ox = 0.026_f32;
    let hat_oy = -0.205_f32;

    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for j in 0..samples {
                for i in 0..samples {
                    let px = (x as f32 + (i as f32 + 0.5) / samples as f32) / size as f32 - 0.5;
                    let py = (y as f32 + (j as f32 + 0.5) / samples as f32) / size as f32 - 0.5;
                    let mut out = [0.0_f32; 4];

                    // Twig arms, behind the body.
                    let d_arms = TWIGS
                        .iter()
                        .map(|&([a, b], r)| sd_capsule(px, py, a, b, r))
                        .fold(f32::MAX, f32::min);
                    if d_arms < aa {
                        over_straight(&mut out, twig, cov(d_arms, aa));
                    }

                    // 1. Body snowball with subtle vertical shading and edge grounding.
                    let d_body = sd_ellipse(px + 0.01, py - 0.205, 0.252, 0.215);
                    if d_body < aa {
                        let t = ((py - 0.02) / 0.39).clamp(0.0, 1.0);
                        let shade = lerp_color(snow_top, snow_bot, t * t * 0.85 + t * 0.15);
                        over_straight(&mut out, shade, cov(d_body, aa));
                        if palette.light && d_body > -0.018 {
                            over_straight(&mut out, snow_edge, cov(d_body, aa) * 0.28);
                        }
                    }

                    // 2. Head snowball.
                    let d_head = sd_ellipse(px + 0.01, py + 0.08, 0.175, 0.165);
                    if d_head < aa {
                        let t = ((py + 0.24) / 0.32).clamp(0.0, 1.0);
                        let shade = lerp_color(snow_top, snow_bot, t * 0.82);
                        over_straight(&mut out, shade, cov(d_head, aa));
                        if palette.light && d_head > -0.016 {
                            over_straight(&mut out, snow_edge, cov(d_head, aa) * 0.24);
                        }
                    }

                    // 3. Soft scarf tail hanging on the left, plus subtle shadow under the wrap.
                    let d_scarf_shadow = sd_capsule(px, py, (-0.145, 0.082), (0.125, 0.082), 0.046);
                    if d_scarf_shadow < aa && d_body < 0.0 {
                        over_straight(&mut out, slate, cov(d_scarf_shadow, aa) * 0.14);
                    }
                    let d_tail = sd_capsule(px, py, (-0.09, 0.08), (-0.14, 0.22), 0.044);
                    if d_tail < aa {
                        over_straight(&mut out, red_dark, cov(d_tail, aa));
                    }

                    // 4. Horizontal rounded scarf wrap.
                    let d_scarf = sd_capsule(px, py, (-0.155, 0.062), (0.135, 0.062), 0.048);
                    if d_scarf < aa {
                        let t = ((py - 0.014) / 0.096).clamp(0.0, 1.0);
                        let scarf_c = lerp_color(palette.accent_bright, red, t * 0.65);
                        over_straight(&mut out, scarf_c, cov(d_scarf, aa));
                    }

                    // 5. Two belly buttons.
                    for by in [0.168_f32, 0.296_f32] {
                        let d_btn = (px + 0.01).hypot(py - by) - 0.027;
                        if d_btn < aa {
                            over_straight(&mut out, slate, cov(d_btn, aa));
                        }
                    }

                    // 6. Two round eyes.
                    for ex in [-0.082_f32, 0.058_f32] {
                        let d_eye = (px - ex).hypot(py + 0.100) - 0.028;
                        if d_eye < aa {
                            over_straight(&mut out, slate, cov(d_eye, aa));
                        }
                    }

                    // 7. Rounded orange carrot nose pointing right.
                    let d_nose =
                        sd_round_cone(px, py, (-0.008, -0.043), (0.125, -0.030), 0.030, 0.009);
                    if d_nose < aa {
                        let t = ((px + 0.008) / 0.133).clamp(0.0, 1.0);
                        over_straight(
                            &mut out,
                            lerp_color(nose_color, nose_tip, t),
                            cov(d_nose, aa),
                        );
                    }

                    // 8. Tilted dark-slate top hat with rounded crown, ribbon band, and brim.
                    let tx = px - hat_ox;
                    let ty = py - hat_oy;
                    let hx = tx * cos + ty * sin;
                    let hy = -tx * sin + ty * cos;
                    let d_brim = sd_capsule(hx, hy, (-0.182, -0.008), (0.182, -0.008), 0.023);
                    let d_brim_shadow =
                        sd_capsule(hx, hy - 0.016, (-0.145, -0.008), (0.145, -0.008), 0.024);
                    if d_brim_shadow < aa && d_head < 0.0 {
                        over_straight(&mut out, slate, cov(d_brim_shadow, aa) * 0.14);
                    }
                    // Flip local y so the wider top sits at +he in `sd_trapezoid`.
                    let d_crown = sd_trapezoid(hx, -(hy + 0.095), 0.093, 0.114, 0.072) - 0.014;
                    if d_crown < aa {
                        let t = ((hy + 0.18) / 0.165).clamp(0.0, 1.0);
                        let crown_c = lerp_color(hat_hi, hat, t);
                        over_straight(&mut out, crown_c, cov(d_crown, aa));
                        // Ribbon band clipped cleanly inside the rounded crown SDF.
                        let d_band = (hy + 0.056).abs() - 0.030;
                        let band_a = cov(d_crown.max(d_band), aa);
                        if band_a > 0.0 {
                            over_straight(&mut out, red, band_a);
                        }
                    }
                    if d_brim < aa {
                        over_straight(&mut out, hat_hi, cov(d_brim, aa));
                    }

                    for k in 0..4 {
                        acc[k] += out[k];
                    }
                }
            }
            let a = acc[3] / samples_sq;
            if a <= 1e-4 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                rgba.extend_from_slice(&[
                    ((acc[0] / acc[3]).clamp(0.0, 1.0) * 255.0).round() as u8,
                    ((acc[1] / acc[3]).clamp(0.0, 1.0) * 255.0).round() as u8,
                    ((acc[2] / acc[3]).clamp(0.0, 1.0) * 255.0).round() as u8,
                    (a.clamp(0.0, 1.0) * 255.0).round() as u8,
                ]);
            }
        }
    }
    rgba
}

const BRAND_SNOW_COUNT: usize = 14;

#[derive(Clone, Copy)]
struct FlakeSpec {
    x_frac: f32,
    /// Staggered start delay above the top edge so flakes enter naturally.
    stagger: f32,
    speed: f32,
    radius: f32,
    alpha: f32,
}

// (x_frac, stagger, speed, radius, alpha) — speed 0.22..0.34 gives a gentle 3–4.5 s fall.
const BRAND_FLAKES: [FlakeSpec; BRAND_SNOW_COUNT] = [
    FlakeSpec {
        x_frac: 0.06,
        stagger: 0.05,
        speed: 0.26,
        radius: 1.3,
        alpha: 0.34,
    },
    FlakeSpec {
        x_frac: 0.14,
        stagger: 0.58,
        speed: 0.22,
        radius: 1.0,
        alpha: 0.24,
    },
    FlakeSpec {
        x_frac: 0.22,
        stagger: 0.28,
        speed: 0.30,
        radius: 1.5,
        alpha: 0.36,
    },
    FlakeSpec {
        x_frac: 0.30,
        stagger: 0.78,
        speed: 0.24,
        radius: 1.1,
        alpha: 0.26,
    },
    FlakeSpec {
        x_frac: 0.37,
        stagger: 0.16,
        speed: 0.28,
        radius: 1.4,
        alpha: 0.32,
    },
    FlakeSpec {
        x_frac: 0.45,
        stagger: 0.48,
        speed: 0.22,
        radius: 1.0,
        alpha: 0.22,
    },
    FlakeSpec {
        x_frac: 0.52,
        stagger: 0.68,
        speed: 0.34,
        radius: 1.6,
        alpha: 0.38,
    },
    FlakeSpec {
        x_frac: 0.59,
        stagger: 0.20,
        speed: 0.25,
        radius: 1.1,
        alpha: 0.25,
    },
    FlakeSpec {
        x_frac: 0.66,
        stagger: 0.86,
        speed: 0.29,
        radius: 1.3,
        alpha: 0.30,
    },
    FlakeSpec {
        x_frac: 0.73,
        stagger: 0.40,
        speed: 0.23,
        radius: 1.0,
        alpha: 0.22,
    },
    FlakeSpec {
        x_frac: 0.80,
        stagger: 0.10,
        speed: 0.32,
        radius: 1.4,
        alpha: 0.34,
    },
    FlakeSpec {
        x_frac: 0.87,
        stagger: 0.62,
        speed: 0.27,
        radius: 1.2,
        alpha: 0.28,
    },
    FlakeSpec {
        x_frac: 0.93,
        stagger: 0.34,
        speed: 0.24,
        radius: 1.0,
        alpha: 0.24,
    },
    FlakeSpec {
        x_frac: 0.97,
        stagger: 0.74,
        speed: 0.29,
        radius: 1.3,
        alpha: 0.30,
    },
];

/// Stateful winter snow behind the `ROSETUN` brand block.
/// While `spawning` is true, flakes wrap seamlessly from the top; once it turns
/// false, pending flakes are cancelled and visible ones fall smoothly off-screen.
#[derive(Clone, Copy)]
pub(crate) struct BrandSnow {
    /// `< 0`: waiting above the top edge; `0..=1`: visible; `> 1`: landed/inactive.
    ys: [f32; BRAND_SNOW_COUNT],
    time: f64,
    last_time: Option<f64>,
}

impl Default for BrandSnow {
    fn default() -> Self {
        Self {
            ys: [2.0; BRAND_SNOW_COUNT],
            time: 0.0,
            last_time: None,
        }
    }
}

impl BrandSnow {
    /// Advances flake positions and returns whether any flake is still falling.
    pub(crate) fn advance(&mut self, time: f64, spawning: bool, reduce_motion: bool) -> bool {
        if reduce_motion {
            self.ys = [2.0; BRAND_SNOW_COUNT];
            self.last_time = None;
            return false;
        }
        let dt = self
            .last_time
            .map_or(0.0, |prev| (time - prev).clamp(0.0, 0.05) as f32);
        self.time += f64::from(dt);
        let mut active = false;
        for (y, spec) in self.ys.iter_mut().zip(BRAND_FLAKES) {
            if *y > 1.0 {
                if spawning {
                    *y = -spec.stagger;
                    active = true;
                }
                continue;
            }
            if *y < 0.0 && !spawning {
                *y = 2.0;
                continue;
            }
            *y += dt * spec.speed;
            if *y > 1.0 {
                if spawning {
                    *y -= 1.0;
                    active = true;
                } else {
                    *y = 2.0;
                }
            } else {
                active = true;
            }
        }
        self.last_time = active.then_some(time);
        active
    }

    #[cfg(test)]
    fn visible_count(&self) -> usize {
        self.ys
            .iter()
            .filter(|&&y| (0.0..=1.0).contains(&y))
            .count()
    }
}

/// Paints active winter snowflakes behind the `ROSETUN` brand block.
pub(crate) fn paint_brand_snow(painter: &egui::Painter, rect: Rect, snow: &BrandSnow) {
    if rect.width() <= 1.0 || rect.height() <= 1.0 {
        return;
    }
    let palette = theme::palette();
    let color = if palette.light {
        palette.accent_light
    } else {
        palette.text
    };
    let clipped = painter.with_clip_rect(rect);
    let t = snow.time as f32;
    let pad = 4.0;
    let fall_h = rect.height() + pad * 2.0;
    for (&progress, spec) in snow.ys.iter().zip(BRAND_FLAKES) {
        if !(0.0..=1.0).contains(&progress) {
            continue;
        }
        let sway = (t * 0.9 + spec.stagger * std::f32::consts::TAU).sin() * 3.5;
        let x = rect.left() + rect.width() * spec.x_frac + sway;
        let y = rect.top() - pad + progress * fall_h;
        let edge_fade =
            ((progress * 5.0).min(1.0) * ((1.0 - progress) * 5.0).min(1.0)).clamp(0.0, 1.0);
        let a = spec.alpha * edge_fade * if palette.light { 0.75 } else { 1.0 };
        clipped.circle_filled(egui::pos2(x, y), spec.radius, color.gamma_multiply(a));
    }
}

pub(crate) fn paint_emblem(painter: &egui::Painter, rect: Rect) {
    let ctx = painter.ctx();
    let size = emblem_pixel_size(rect.width(), ctx.pixels_per_point());
    let texture = if is_winter_month(crate::display::now_unix()) {
        snowman_texture(ctx, size, theme::accent())
    } else {
        emblem_texture(ctx, size, theme::accent(), |size, palette| {
            rose_icon::rose_icon_rgba(size, RoseIcon::Emblem, palette)
        })
    };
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
    fn winter_season_matches_december_and_january_only() {
        // 2026-11-30 23:59:59 UTC
        assert!(!is_winter_month(1_796_083_199));
        // 2026-12-01 00:00:00 UTC
        assert!(is_winter_month(1_796_083_200));
        // 2027-01-31 23:59:59 UTC
        assert!(is_winter_month(1_801_439_999));
        // 2027-02-01 00:00:00 UTC
        assert!(!is_winter_month(1_801_440_000));
    }

    #[test]
    fn snowman_emblem_renders_cleanly_in_dark_and_light_palettes() {
        let ctx = egui::Context::default();
        for accent in [
            AccentPreset::Rose,
            AccentPreset::PureBlack,
            AccentPreset::OneLight,
        ] {
            let palette = theme::palette_of(accent);
            let rgba = rasterize_snowman_rgba(40, palette);
            assert_eq!(rgba.len(), 40 * 40 * 4);
            // Corners stay transparent and curved edges have antialiased alpha values.
            assert_eq!(&rgba[0..4], &[0, 0, 0, 0]);
            let alphas = rgba.as_chunks::<4>().0.iter().map(|px| px[3]);
            assert!(alphas.clone().any(|a| a == 255));
            assert!(alphas.clone().any(|a| (1..255).contains(&a)));

            let tex = snowman_texture(&ctx, 40, accent);
            assert_eq!(tex.size(), [40, 40]);
            assert_eq!(snowman_texture(&ctx, 40, accent).id(), tex.id());
        }
        theme::set_accent(AccentPreset::Rose);
    }

    #[test]
    fn brand_snow_stops_spawning_and_lets_visible_flakes_land() {
        let mut snow = BrandSnow::default();
        assert_eq!(snow.visible_count(), 0);
        // Start spawning and step for 1.5 s at 60 fps so several flakes are visible.
        let mut time = 0.0;
        for _ in 0..90 {
            assert!(snow.advance(time, true, false));
            time += 1.0 / 60.0;
        }
        let visible_at_stop = snow.visible_count();
        assert!(visible_at_stop > 0 && visible_at_stop < BRAND_SNOW_COUNT);

        // Stop spawning: flakes still waiting above the top edge are cancelled at once.
        assert!(snow.advance(time, false, false));
        assert!(snow.ys.iter().all(|&y| y >= 0.0));
        assert_eq!(snow.visible_count(), visible_at_stop);

        // Remaining visible flakes finish falling cleanly within 5 s.
        let mut active = true;
        for _ in 0..300 {
            time += 1.0 / 60.0;
            active = snow.advance(time, false, false);
            if !active {
                break;
            }
        }
        assert!(!active);
        assert_eq!(snow.visible_count(), 0);

        // Later 1 s ticks never revive flakes while spawning is off.
        assert!(!snow.advance(time + 1.0, false, false));
        assert_eq!(snow.visible_count(), 0);

        // Reduce motion clears active snow immediately.
        assert!(snow.advance(time + 2.0, true, false));
        assert!(!snow.advance(time + 2.016, true, true));
        assert_eq!(snow.visible_count(), 0);
    }

    #[test]
    fn petals_fade_in_and_brighten() {
        near(petal_alpha(0.1, 0.0, 1.0), 0.1);
        near(petal_alpha(0.1, 1.0, 1.0), 0.22);
        near(petal_alpha(0.1, 0.5, 1.0), 0.16);
        near(petal_alpha(0.1, 1.0, 0.0), 0.0);
    }
}
