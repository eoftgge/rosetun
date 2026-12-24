use eframe::egui;

use crate::theme;

const FLAG_COLUMNS: usize = 16;
const FLAG_WIDTH: usize = 64;
const FLAG_HEIGHT: usize = 48;
/// Repeated edge pixels keep the feathered corners inside each flag's tile.
const FLAG_PADDING: usize = 3;
const TILE_WIDTH: usize = FLAG_WIDTH + 2 * FLAG_PADDING;
const TILE_HEIGHT: usize = FLAG_HEIGHT + 2 * FLAG_PADDING;
const FLAG_CODES: &[u8] = include_bytes!("../../assets/flags/codes.txt");
const FLAGS: &[u8] = include_bytes!("../../assets/flags/flags.png");

fn flag_index(code: &str) -> Option<usize> {
    let [first, second] = *code.as_bytes() else {
        return None;
    };
    let code = [first.to_ascii_uppercase(), second.to_ascii_uppercase()];
    FLAG_CODES
        .as_chunks::<3>()
        .0
        .binary_search_by(|entry| entry[..2].cmp(&code))
        .ok()
}

fn flag_atlas(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let id = egui::Id::unique("country_flag_atlas");
    // A failed decode is remembered too, so it is not retried on every frame.
    if let Some(atlas) = ctx.data(|data| data.get_temp::<Option<egui::TextureHandle>>(id)) {
        return atlas;
    }
    let atlas = image::load_from_memory_with_format(FLAGS, image::ImageFormat::Png)
        .ok()
        .map(|image| {
            let image = image.into_rgba8();
            let size = [image.width() as usize, image.height() as usize];
            let image = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
            ctx.load_texture("country-flags", image, egui::TextureOptions::LINEAR)
        });
    ctx.data_mut(|data| data.insert_temp(id, atlas.clone()));
    atlas
}

/// Whether the bundled artwork has a flag for `code`.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn has_flag(code: &str) -> bool {
    flag_index(code).is_some()
}

/// Flags for a system menu, `width` pixels wide and 4:3, in the order of `codes`. The artwork
/// is unpacked once per call and not kept, so ask for all missing flags together.
#[cfg(windows)]
pub(crate) fn flag_images(codes: &[&str], width: u32) -> Vec<Option<image::RgbaImage>> {
    let atlas = image::load_from_memory_with_format(FLAGS, image::ImageFormat::Png)
        .ok()
        .map(image::DynamicImage::into_rgba8);
    codes
        .iter()
        .map(|code| Some(menu_flag(atlas.as_ref()?, flag_index(code)?, width)))
        .collect()
}

#[cfg(windows)]
fn menu_flag(atlas: &image::RgbaImage, index: usize, width: u32) -> image::RgbaImage {
    let artwork = image::imageops::crop_imm(
        atlas,
        (index % FLAG_COLUMNS * TILE_WIDTH + FLAG_PADDING) as u32,
        (index / FLAG_COLUMNS * TILE_HEIGHT + FLAG_PADDING) as u32,
        FLAG_WIDTH as u32,
        FLAG_HEIGHT as u32,
    )
    .to_image();
    let width = width.max(4);
    let height = (width * 3 + 2) / 4;
    let mut flag = image::imageops::resize(
        &artwork,
        width,
        height,
        image::imageops::FilterType::Triangle,
    );
    // A darker edge keeps a white flag visible on a white menu.
    for (x, y, pixel) in flag.enumerate_pixels_mut() {
        if x == 0 || y == 0 || x + 1 == width || y + 1 == height {
            for channel in &mut pixel.0[..3] {
                *channel = (u16::from(*channel) * 3 / 4) as u8;
            }
        }
    }
    flag
}

fn flag_uv(index: usize, atlas: egui::Vec2, badge: egui::Vec2) -> egui::Rect {
    let left = (index % FLAG_COLUMNS * TILE_WIDTH + FLAG_PADDING) as f32;
    let top = (index / FLAG_COLUMNS * TILE_HEIGHT + FLAG_PADDING) as f32;
    let artwork = egui::vec2(FLAG_WIDTH as f32, FLAG_HEIGHT as f32);
    // Fill the code badge's bounds without stretching the flag.
    let scale = (badge.x / artwork.x).max(badge.y / artwork.y);
    let visible = badge / scale;
    let center = egui::pos2(
        (left + artwork.x / 2.0) / atlas.x,
        (top + artwork.y / 2.0) / atlas.y,
    );
    egui::Rect::from_center_size(center, egui::vec2(visible.x / atlas.x, visible.y / atlas.y))
}

/// Flags and country codes occupy the same space so changing the setting keeps rows aligned.
pub(crate) fn country_badge(
    ui: &egui::Ui,
    rect: egui::Rect,
    code: &str,
    show_flag: bool,
    verified: bool,
) {
    if !ui.is_rect_visible(rect) {
        return;
    }
    let palette = theme::palette();
    let (border, text) = if verified {
        (palette.accent_dark, palette.accent_light)
    } else {
        (palette.border_strong, palette.text_muted)
    };
    let border_stroke = egui::Stroke::new(theme::stroke::HAIRLINE, border);
    let tile = |fill| {
        epaint::RectShape::new(
            rect,
            theme::RADIUS_INNER,
            fill,
            border_stroke,
            egui::StrokeKind::Inside,
        )
        .with_round_to_pixels(true)
    };
    let painter = ui.painter();
    if show_flag
        && let Some(index) = flag_index(code)
        && let Some(atlas) = flag_atlas(ui.ctx())
    {
        // Keep textured fill and untextured border in separate shapes: epaint
        // tessellates a RectShape's fill and stroke into the same Mesh, which
        // asserts in debug builds when a texture is assigned.
        painter.add(
            epaint::RectShape::filled(rect, theme::RADIUS_INNER, egui::Color32::WHITE)
                .with_round_to_pixels(true)
                .with_texture(atlas.id(), flag_uv(index, atlas.size_vec2(), rect.size())),
        );
        painter.add(
            epaint::RectShape::stroke(
                rect,
                theme::RADIUS_INNER,
                border_stroke,
                egui::StrokeKind::Inside,
            )
            .with_round_to_pixels(true),
        );
        return;
    }
    painter.add(tile(palette.border));
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        code,
        theme::font::mono_small(),
        text,
    );
}

/// Neutral globe marker occupying the same tile as a country flag when sibling servers have flags.
pub(crate) fn globe_badge(ui: &egui::Ui, rect: egui::Rect) {
    if !ui.is_rect_visible(rect) {
        return;
    }
    let palette = theme::palette();
    let painter = ui.painter();
    painter.add(
        epaint::RectShape::new(
            rect,
            theme::RADIUS_INNER,
            palette.border,
            egui::Stroke::new(theme::stroke::HAIRLINE, palette.border_strong),
            egui::StrokeKind::Inside,
        )
        .with_round_to_pixels(true),
    );
    crate::icons::paint_compact(
        painter,
        rect.center(),
        crate::icons::Icon::Globe,
        palette.text_muted,
    );
}

/// Text with room for a country marker in a button, list row or drop-down.
pub(crate) fn country_label(
    label: impl Into<egui::WidgetText>,
    code: Option<&str>,
    show_flag: bool,
    align_with_badges: bool,
) -> egui::Atoms<'_> {
    let mut label = egui::Atoms::new(label.into());
    let size = theme::country_badge::ROW_SIZE;
    if let Some(code) = code {
        label.push_left(egui::Atom::paint(size, move |ui, args| {
            country_badge(ui, args.rect, code, show_flag, false);
        }));
    } else if align_with_badges {
        label.push_left(egui::Atom {
            size: Some(size.into()),
            ..Default::default()
        });
    }
    label
}

/// What a screen reader hears for an entry whose country only its badge shows.
pub(crate) fn spoken_with_country(label: &str, code: Option<&str>) -> String {
    let Some(code) = code else {
        return label.to_owned();
    };
    let country = rosetun_config::CountryCode::parse(code).map_or_else(
        || code.to_ascii_uppercase(),
        |code| crate::i18n::country_name(&code),
    );
    format!("{label}, {country}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atlas_contains_every_country_code_and_only_one_tile_per_code() {
        let (codes, remainder) = FLAG_CODES.as_chunks::<3>();
        assert!(remainder.is_empty());
        assert!(codes.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(codes.iter().all(|code| code[2] == b'\n'));
        for code in rosetun_config::CountryCode::all() {
            assert!(flag_index(code.as_str()).is_some(), "{code:?}");
        }
        assert_eq!(flag_index("jp"), flag_index("JP"));
        let atlas = flag_atlas(&egui::Context::default()).unwrap();
        assert_eq!(
            atlas.size(),
            [
                FLAG_COLUMNS * TILE_WIDTH,
                codes.len().div_ceil(FLAG_COLUMNS) * TILE_HEIGHT
            ]
        );
    }

    #[cfg(windows)]
    #[test]
    fn menu_flags_have_the_asked_size_and_an_edge_on_white() {
        let flags = flag_images(&["JP", "ZZ", "de"], 20);
        assert!(flags[1].is_none(), "no artwork for an unknown code");
        let japan = flags[0].as_ref().unwrap();
        assert_eq!(japan.dimensions(), (20, 15));
        let [red, green, blue, alpha] = japan.get_pixel(10, 7).0;
        assert!(red > 150 && green < 60 && blue < 90 && alpha == 255);
        assert!(
            japan.get_pixel(2, 2).0[..3]
                .iter()
                .all(|&value| value > 240)
        );
        assert!(
            japan.get_pixel(0, 7).0[..3]
                .iter()
                .all(|&value| value < 200)
        );
        let germany = flags[2].as_ref().unwrap();
        assert!(
            germany.get_pixel(10, 2).0[..3]
                .iter()
                .all(|&value| value < 40)
        );
    }

    #[test]
    fn badges_fit_at_both_sizes_and_fall_back_to_codes() {
        for scale in [1.0, 2.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            theme::apply(&ctx);
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                for (code, dimensions, show_flag) in [
                    ("DE", theme::country_badge::ROW_SIZE, true),
                    ("NP", theme::country_badge::SERVER_SIZE, true),
                    ("DE", theme::country_badge::ROW_SIZE, false),
                    ("NP", theme::country_badge::SERVER_SIZE, false),
                    ("ZZ", theme::country_badge::ROW_SIZE, true),
                ] {
                    let (rect, _) = ui.allocate_exact_size(dimensions.into(), egui::Sense::hover());
                    country_badge(ui, rect, code, show_flag, false);
                }
            });
            output.textures_delta.clear();
            let texts: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text),
                    _ => None,
                })
                .collect();
            assert_eq!(
                texts
                    .iter()
                    .map(|text| text.galley.text())
                    .collect::<Vec<_>>(),
                ["DE", "NP", "ZZ"]
            );
            let flags: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(flag) if flag.brush.is_some() => Some(flag),
                    _ => None,
                })
                .collect();
            assert_eq!(flags.len(), 2);
            let flag_borders: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(badge)
                        if badge.brush.is_none()
                            && badge.fill == egui::Color32::TRANSPARENT
                            && badge.stroke.color == theme::palette().border_strong =>
                    {
                        Some(badge)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(flag_borders.len(), 2);
            let code_badges: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(badge)
                        if badge.brush.is_none()
                            && badge.fill != egui::Color32::TRANSPARENT
                            && badge.stroke.color == theme::palette().border_strong =>
                    {
                        Some(badge)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(code_badges.len(), 3);
            for ((flag, border), code) in flags.iter().zip(flag_borders).zip(code_badges) {
                assert_eq!(flag.rect.size(), code.rect.size());
                assert_eq!(flag.corner_radius, code.corner_radius);
                assert_eq!(flag.stroke, egui::Stroke::NONE);
                assert_eq!(border.rect, flag.rect);
                assert_eq!(border.corner_radius, code.corner_radius);
                assert_eq!(border.stroke, code.stroke);
                assert_eq!(border.stroke_kind, code.stroke_kind);
                assert_eq!(flag.round_to_pixels, code.round_to_pixels);
                assert_eq!(border.round_to_pixels, code.round_to_pixels);
            }
            assert_eq!(
                flags[0].brush.as_ref().unwrap().fill_texture_id,
                flags[1].brush.as_ref().unwrap().fill_texture_id,
            );
            let _primitives = ctx.tessellate(output.shapes, output.pixels_per_point);
        }
    }

    #[test]
    fn screen_readers_hear_the_country_that_only_the_badge_shows() {
        crate::i18n::in_language(crate::i18n::Language::English, || {
            assert_eq!(
                spoken_with_country("Example exit", Some("NL")),
                "Example exit, Netherlands"
            );
            assert_eq!(
                spoken_with_country("Example exit", Some("zz")),
                "Example exit, ZZ"
            );
            assert_eq!(spoken_with_country("Example exit", None), "Example exit");
        });
    }
}
