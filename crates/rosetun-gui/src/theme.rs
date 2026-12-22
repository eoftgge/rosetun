use std::io::Read;
use std::sync::atomic::{AtomicU8, Ordering};

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Shadow, Stroke, Style, TextStyle, Visuals,
};
use rosetun_config::AccentPreset;

pub(crate) const BRAND_FONT: &str = "brand";
pub(crate) const UI_SEMIBOLD: &str = "ui-semibold";
const EMOJI_FONT: &str = "noto-color-emoji";

pub(crate) mod country_badge {
    /// Common footprint for a flag and its country code.
    pub(crate) const ROW_SIZE: [f32; 2] = [28.0, 20.0];
    pub(crate) const SERVER_SIZE: [f32; 2] = [36.0, 26.0];
}

macro_rules! bundled_font {
    ($file:literal) => {{
        // Only the length of the original file is needed at compile time.
        const SIZE: usize = include_bytes!(concat!("../assets/fonts/", $file)).len();
        inflate_font(
            include_bytes!(concat!(env!("OUT_DIR"), "/", $file, ".zlib")),
            SIZE,
        )
    }};
}

fn inflate_font(compressed: &[u8], size: usize) -> std::sync::Arc<egui::FontData> {
    let mut bytes = vec![0; size];
    // build.rs compresses the same bundled file used to determine the output size.
    flate2::read::ZlibDecoder::new(compressed)
        .read_exact(&mut bytes)
        .expect("bundled font should inflate to its original length");
    std::sync::Arc::new(egui::FontData::from_owned(bytes))
}

fn fonts() -> egui::FontDefinitions {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "manrope-regular".to_owned(),
        bundled_font!("Manrope-Regular.ttf"),
    );
    fonts.font_data.insert(
        "manrope-semibold".to_owned(),
        bundled_font!("Manrope-SemiBold.ttf"),
    );
    fonts.font_data.insert(
        EMOJI_FONT.to_owned(),
        // The pinned OFL font keeps emoji independent of the installed system fonts.
        // Stored uncompressed: the system loads only the pages of the glyphs in use, while
        // an inflated copy would keep all 5 MB in private memory.
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../assets/fonts/Noto-COLRv1.ttf"
        ))),
    );
    let proportional = fonts
        .families
        .get_mut(&FontFamily::Proportional)
        .expect("default proportional font family");
    proportional.insert(0, EMOJI_FONT.to_owned());
    let mut semibold = vec!["manrope-semibold".to_owned()];
    semibold.extend(proportional.iter().cloned());
    proportional.insert(0, "manrope-regular".to_owned());
    let monospace = fonts
        .families
        .get_mut(&FontFamily::Monospace)
        .expect("default monospace font family");
    monospace.insert(1, EMOJI_FONT.to_owned());
    fonts
        .families
        .insert(FontFamily::Name(UI_SEMIBOLD.into()), semibold);
    fonts.font_data.insert(
        "cormorant-garamond-semibold".to_owned(),
        bundled_font!("CormorantGaramond-SemiBold.ttf"),
    );
    fonts.families.insert(
        FontFamily::Name(BRAND_FONT.into()),
        vec!["cormorant-garamond-semibold".to_owned()],
    );
    fonts
}

/// The colours an accent preset changes: the accent family and the surfaces
/// tinted to match it. Semantic state colours adapt to light and dark surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Palette {
    pub(crate) light: bool,
    pub(crate) bg: Color32,
    pub(crate) panel: Color32,
    pub(crate) card: Color32,
    pub(crate) modal: Color32,
    pub(crate) input: Color32,
    pub(crate) border: Color32,
    pub(crate) border_strong: Color32,
    pub(crate) text: Color32,
    pub(crate) text_muted: Color32,
    pub(crate) text_dim: Color32,
    /// Foreground text and icons drawn over `accent_base` / `accent_dark`.
    pub(crate) on_accent: Color32,
    pub(crate) accent_dark: Color32,
    pub(crate) accent_base: Color32,
    pub(crate) accent_bright: Color32,
    pub(crate) accent_light: Color32,
    /// The light core of the bloomed rose on the connect button.
    pub(crate) accent_pale: Color32,
}

impl Palette {
    pub(crate) const ROSE: Self = Self {
        light: false,
        bg: rgb(0x171014),
        panel: rgb(0x1B1418),
        card: rgb(0x1F1519),
        modal: rgb(0x211519),
        input: rgb(0x2B1D23),
        border: rgb(0x33232A),
        border_strong: rgb(0x432D36),
        text: rgb(0xF3ECEE),
        text_muted: rgb(0xB9A9AF),
        text_dim: rgb(0x937F88),
        on_accent: rgb(0xF3ECEE),
        accent_dark: rgb(0x8C2338),
        accent_base: rgb(0xC2374F),
        accent_bright: rgb(0xD9475F),
        accent_light: rgb(0xE86A80),
        accent_pale: rgb(0xF4B6C1),
    };

    /// Rose Garden — deep evergreen forest surfaces paired with signature crimson-rose accents.
    pub(crate) const ROSE_GARDEN: Self = Self {
        light: false,
        bg: rgb(0x0C1310),
        panel: rgb(0x101814),
        card: rgb(0x131D18),
        modal: rgb(0x17221C),
        input: rgb(0x1E2C24),
        border: rgb(0x24362C),
        border_strong: rgb(0x354F41),
        text: rgb(0xEAF2EC),
        text_muted: rgb(0xB3C5B9),
        text_dim: rgb(0x88A092),
        on_accent: rgb(0xF7EEF0),
        accent_dark: rgb(0x882034),
        accent_base: rgb(0xBE344C),
        accent_bright: rgb(0xD6455E),
        accent_light: rgb(0xF28497),
        accent_pale: rgb(0xF6BCC6),
    };

    /// Rosé Pine (Main) — deep indigo-plum surfaces with Love / Rose accents.
    pub(crate) const ROSE_PINE: Self = Self {
        light: false,
        bg: rgb(0x15131F),
        panel: rgb(0x191724),
        card: rgb(0x1C1A28),
        modal: rgb(0x201D2D),
        input: rgb(0x262336),
        border: rgb(0x2E2A40),
        border_strong: rgb(0x403B56),
        text: rgb(0xE0DEF4),
        text_muted: rgb(0xACA8C6),
        text_dim: rgb(0x908CAA),
        on_accent: rgb(0xFAF4ED),
        accent_dark: rgb(0x8C314C),
        accent_base: rgb(0xB54263),
        accent_bright: rgb(0xCC5275),
        accent_light: rgb(0xEB6F92),
        accent_pale: rgb(0xEBBCBA),
    };

    /// Rosé Pine Dawn — warm parchment surfaces with deep indigo text and Dawn Love accent.
    pub(crate) const ROSE_PINE_DAWN: Self = Self {
        light: true,
        bg: rgb(0xF5EEE8),
        panel: rgb(0xFCF8F3),
        card: rgb(0xFFFAF3),
        modal: rgb(0xFFFAF3),
        input: rgb(0xF2E9E1),
        border: rgb(0xE9E0DA),
        border_strong: rgb(0xCEC4BE),
        text: rgb(0x3B3754),
        text_muted: rgb(0x575279),
        text_dim: rgb(0x6A6587),
        on_accent: rgb(0xFFFAF3),
        accent_dark: rgb(0x822E47),
        accent_base: rgb(0xAD4F6A),
        accent_bright: rgb(0xBD5D78),
        accent_light: rgb(0x983C57),
        accent_pale: rgb(0xF6E6EA),
    };

    /// Catppuccin Mocha — Crust/Mantle/Base surfaces with calm deep Mauve fills and canonical Mauve links.
    pub(crate) const CATPPUCCIN_MOCHA: Self = Self {
        light: false,
        bg: rgb(0x11111B),
        panel: rgb(0x161623),
        card: rgb(0x1A1A28),
        modal: rgb(0x1F1F30),
        input: rgb(0x26263A),
        border: rgb(0x2E3044),
        border_strong: rgb(0x45475A),
        text: rgb(0xCDD6F4),
        text_muted: rgb(0xA6ADC8),
        text_dim: rgb(0x8F95B0),
        on_accent: rgb(0xF5F0FF),
        accent_dark: rgb(0x5B3D8F),
        accent_base: rgb(0x7852BA),
        accent_bright: rgb(0x8F6AD1),
        accent_light: rgb(0xCBA6F7),
        accent_pale: rgb(0xE6D5FC),
    };

    /// Tokyo Night — nocturnal navy surfaces with blue0 fills and Tokyo Night blue highlights.
    pub(crate) const TOKYO_NIGHT: Self = Self {
        light: false,
        bg: rgb(0x13141D),
        panel: rgb(0x171824),
        card: rgb(0x191B28),
        modal: rgb(0x1E2131),
        input: rgb(0x24283B),
        border: rgb(0x2B3045),
        border_strong: rgb(0x414868),
        text: rgb(0xC0CAF5),
        text_muted: rgb(0xA3AED6),
        text_dim: rgb(0x8B94BD),
        on_accent: rgb(0xEEF2FF),
        accent_dark: rgb(0x2B4075),
        accent_base: rgb(0x3D59A1),
        accent_bright: rgb(0x4F6EC2),
        accent_light: rgb(0x7AA2F7),
        accent_pale: rgb(0xB4CDFC),
    };

    /// Kanagawa (Wave) — sumi-ink surfaces, fujiWhite text, deep ochre fills and carpYellow highlights.
    pub(crate) const KANAGAWA: Self = Self {
        light: false,
        bg: rgb(0x14141B),
        panel: rgb(0x181820),
        card: rgb(0x1B1B24),
        modal: rgb(0x1F1F2A),
        input: rgb(0x262633),
        border: rgb(0x2F2F3E),
        border_strong: rgb(0x444459),
        text: rgb(0xDCD7BA),
        text_muted: rgb(0xB3AE98),
        text_dim: rgb(0x969384),
        on_accent: rgb(0xF5F2E6),
        accent_dark: rgb(0x6A4B1B),
        accent_base: rgb(0x8A6022),
        accent_bright: rgb(0xA3732B),
        accent_light: rgb(0xE6C384),
        accent_pale: rgb(0xF3DFB8),
    };

    /// Everforest (Dark Hard) — warm forest slate surfaces, cream text, and sage-pine accents.
    pub(crate) const EVERFOREST: Self = Self {
        light: false,
        bg: rgb(0x121615),
        panel: rgb(0x151A18),
        card: rgb(0x181C1A),
        modal: rgb(0x1B201E),
        input: rgb(0x222926),
        border: rgb(0x2A322E),
        border_strong: rgb(0x3B4640),
        text: rgb(0xD3C6AA),
        text_muted: rgb(0xA9B0A0),
        text_dim: rgb(0x8B9485),
        on_accent: rgb(0xEFF2E6),
        accent_dark: rgb(0x384F2A),
        accent_base: rgb(0x4E6B3C),
        accent_bright: rgb(0x60824A),
        accent_light: rgb(0xA7C080),
        accent_pale: rgb(0xD8E6C0),
    };

    /// Pure Black — true #000000 OLED canvas with calm steel-graphite accent.
    pub(crate) const PURE_BLACK: Self = Self {
        light: false,
        bg: rgb(0x000000),
        panel: rgb(0x060608),
        card: rgb(0x0C0C0F),
        modal: rgb(0x111115),
        input: rgb(0x16161B),
        border: rgb(0x222229),
        border_strong: rgb(0x363642),
        text: rgb(0xF5F5F7),
        text_muted: rgb(0xA6A6B2),
        text_dim: rgb(0x868694),
        on_accent: rgb(0xF5F5F7),
        accent_dark: rgb(0x3A3E4C),
        accent_base: rgb(0x525769),
        accent_bright: rgb(0x6B7187),
        accent_light: rgb(0xB4BACB),
        accent_pale: rgb(0xE2E6F2),
    };

    /// Atom One Light — crisp neutral light surfaces with signature One Light blue.
    pub(crate) const ONE_LIGHT: Self = Self {
        light: true,
        bg: rgb(0xF3F3F5),
        panel: rgb(0xFAFAFA),
        card: rgb(0xFFFFFF),
        modal: rgb(0xFFFFFF),
        input: rgb(0xEFEFF2),
        border: rgb(0xE4E4EA),
        border_strong: rgb(0xC6C6CE),
        text: rgb(0x383A42),
        text_muted: rgb(0x545763),
        text_dim: rgb(0x646775),
        on_accent: rgb(0xFFFFFF),
        accent_dark: rgb(0x1E449E),
        accent_base: rgb(0x2F62D6),
        accent_bright: rgb(0x4078F2),
        accent_light: rgb(0x2451BA),
        accent_pale: rgb(0xE8F0FE),
    };

    pub(crate) const fn disabled(&self) -> Color32 {
        if self.light {
            rgb(0xA89EA4)
        } else {
            rgb(0x5C4D54)
        }
    }

    pub(crate) const fn disconnected(&self) -> Color32 {
        if self.light {
            rgb(0x686168)
        } else {
            rgb(0x8C8189)
        }
    }

    /// Connected status colour: belongs to the palette and stays clearly
    /// separated from `error()` in luminance without relying on hue.
    pub(crate) const fn connected(&self) -> Color32 {
        if self.light {
            self.accent_dark
        } else {
            self.accent_pale
        }
    }

    pub(crate) const fn error(&self) -> Color32 {
        if self.light {
            rgb(0xC93B0E)
        } else {
            rgb(0xFF6A2A)
        }
    }

    pub(crate) const fn warning(&self) -> Color32 {
        if self.light {
            rgb(0x9A6300)
        } else {
            rgb(0xE8B457)
        }
    }

    /// Rules through an exit: apart from the accent of the main VPN and the orange of Block.
    pub(crate) const fn exit(&self) -> Color32 {
        if self.light {
            rgb(0x255BA8)
        } else {
            rgb(0x8FB4E8)
        }
    }

    pub(crate) const fn expired(&self) -> Color32 {
        if self.light {
            rgb(0xC62828)
        } else {
            rgb(0xEF6262)
        }
    }
}

/// In the order of `AccentPreset::ALL`.
static PALETTES: [Palette; 10] = [
    Palette::ROSE,
    Palette::ROSE_GARDEN,
    Palette::ROSE_PINE,
    Palette::ROSE_PINE_DAWN,
    Palette::CATPPUCCIN_MOCHA,
    Palette::TOKYO_NIGHT,
    Palette::KANAGAWA,
    Palette::EVERFOREST,
    Palette::PURE_BLACK,
    Palette::ONE_LIGHT,
];

/// Index into `PALETTES`; changed between frames, read on every paint.
static CURRENT: AtomicU8 = AtomicU8::new(0);

/// The palette of the chosen accent preset.
pub(crate) fn palette() -> &'static Palette {
    PALETTES
        .get(usize::from(CURRENT.load(Ordering::Relaxed)))
        .unwrap_or(&PALETTES[0])
}

/// The colour of the window's own surface, under the frames: the same as the
/// frames' clear colour, so that a moment without a frame does not stand out.
#[cfg(any(windows, test))]
pub(crate) fn surface_color(palette: &Palette) -> [u8; 3] {
    [palette.bg.r(), palette.bg.g(), palette.bg.b()]
}

pub(crate) fn palette_of(accent: AccentPreset) -> &'static Palette {
    &PALETTES[usize::from(palette_index(accent))]
}

fn palette_index(accent: AccentPreset) -> u8 {
    match accent {
        AccentPreset::Rose => 0,
        AccentPreset::RoseGarden => 1,
        AccentPreset::RosePine => 2,
        AccentPreset::RosePineDawn => 3,
        AccentPreset::CatppuccinMocha => 4,
        AccentPreset::TokyoNight => 5,
        AccentPreset::Kanagawa => 6,
        AccentPreset::Everforest => 7,
        AccentPreset::PureBlack => 8,
        AccentPreset::OneLight => 9,
    }
}

pub(crate) fn accent() -> AccentPreset {
    AccentPreset::ALL
        .get(usize::from(CURRENT.load(Ordering::Relaxed)))
        .copied()
        .unwrap_or_default()
}

/// Switches the palette for the next frame; true when it changed.
pub(crate) fn set_accent(accent: AccentPreset) -> bool {
    let index = palette_index(accent);
    CURRENT.swap(index, Ordering::Relaxed) != index
}

const fn rgb(value: u32) -> Color32 {
    Color32::from_rgb((value >> 16) as u8, (value >> 8) as u8, value as u8)
}

pub(crate) fn disabled() -> Color32 {
    palette().disabled()
}
pub(crate) fn connected() -> Color32 {
    palette().connected()
}
pub(crate) fn disconnected() -> Color32 {
    palette().disconnected()
}
pub(crate) fn error() -> Color32 {
    palette().error()
}
pub(crate) fn warning() -> Color32 {
    palette().warning()
}
pub(crate) fn exit() -> Color32 {
    palette().exit()
}
pub(crate) fn expired() -> Color32 {
    palette().expired()
}

/// Colours of the program tiles in the "Add rule" window. A tile takes one by
/// its name, so they are muted, fixed and the same in every palette.
pub(crate) const PROGRAM_TILES: [Color32; 4] =
    [rgb(0x4A3A6B), rgb(0x3A5A4A), rgb(0x2E4058), rgb(0x5A3A44)];

/// Spacing scale: every gap, margin and padding in the views is one of these
/// steps, or zero. Spacing a view cannot express with a step (a measured
/// width, a fixed row) is a named constant of that view.
pub(crate) mod space {
    /// Between a title and its caption, inside a tight pair.
    pub(crate) const XXS: f32 = 2.0;
    /// Between icons and labels, inside small controls.
    pub(crate) const XS: f32 = 4.0;
    /// Between items of one row or group.
    pub(crate) const S: f32 = 8.0;
    /// Between a group's parts and inside dialogs' rows.
    pub(crate) const M: f32 = 12.0;
    /// Between blocks.
    pub(crate) const L: f32 = 16.0;
    /// Around a screen's main block.
    pub(crate) const XL: f32 = 24.0;
    /// A screen's outer margin and its large empty states.
    pub(crate) const XXL: f32 = 32.0;
}

/// `egui::Margin` built from the `space` steps. egui keeps margins in `i8`; the
/// conversion lives here, so a view never repeats a step as a whole number.
pub(crate) mod margin {
    use eframe::egui::Margin;

    /// A step as one side of a margin.
    pub(crate) const fn side(step: f32) -> i8 {
        step as i8
    }

    /// The same step on all four sides.
    pub(crate) const fn same(step: f32) -> Margin {
        Margin::same(side(step))
    }

    /// `x` on the left and right, `y` on the top and bottom.
    pub(crate) const fn symmetric(x: f32, y: f32) -> Margin {
        Margin::symmetric(side(x), side(y))
    }
}

/// Type scale. `CAPTION`, `BODY`, `HEADING` and `MONO` are the sizes of
/// `TextStyle::Small`, `Body`, `Heading` and `Monospace`; use the text style
/// where one fits and a size here for the other cases.
pub(crate) mod font {
    use eframe::egui::{FontFamily, FontId};

    use super::UI_SEMIBOLD;

    pub(crate) const CAPTION: f32 = 12.0;
    pub(crate) const BODY: f32 = 15.0;
    /// Semibold: a card or block title.
    pub(crate) const TITLE: f32 = 17.0;
    /// Semibold.
    pub(crate) const HEADING: f32 = 24.0;
    pub(crate) const MONO: f32 = 14.0;
    pub(crate) const MONO_SMALL: f32 = 12.0;

    /// The name in the header, in the brand face.
    pub(crate) const BRAND_NAME: f32 = 25.0;
    /// The line under the name in the header.
    pub(crate) const BRAND_TAGLINE: f32 = 10.5;
    /// The name on the "About" card, in the brand face.
    pub(crate) const BRAND_ABOUT: f32 = 28.0;
    /// The large state line of the connection screen.
    pub(crate) const STATE_LINE: f32 = 26.0;

    pub(crate) fn semibold(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(UI_SEMIBOLD.into()))
    }

    pub(crate) fn title() -> FontId {
        semibold(TITLE)
    }

    pub(crate) fn mono_small() -> FontId {
        FontId::monospace(MONO_SMALL)
    }
}

/// Line widths. Strokes that scale with a drawing (the emblem and the tab
/// glyphs) multiply one of these by their scale.
pub(crate) mod stroke {
    /// Borders and separators.
    pub(crate) const HAIRLINE: f32 = 1.0;
    /// Icons the view draws by hand: a check mark, a cross, a ring.
    pub(crate) const GLYPH: f32 = 1.5;
    /// A drop indicator and a selection ring.
    pub(crate) const MARK: f32 = 2.0;
}

/// The radio mark of a choice card.
pub(crate) mod radio {
    /// The width of the column the mark stands in.
    pub(crate) const COLUMN: f32 = 18.0;
    /// The radius of the ring.
    pub(crate) const RING: f32 = 7.0;
    /// The radius of the dot of a selected choice.
    pub(crate) const DOT: f32 = 3.5;
}

/// Opacity levels, by role.
pub(crate) mod alpha {
    use eframe::egui::Color32;

    /// A control that cannot be used, as a `gamma_multiply` factor.
    pub(crate) const DISABLED: f32 = 0.5;
    /// The same level for a colour that is built from its channels: a row
    /// being dragged, a control that cannot be used.
    pub(crate) const DISABLED_ALPHA: u8 = 128;
    /// A fill that steps back: a button that cannot be pressed, a switched
    /// off row.
    pub(crate) const MUTED: f32 = 0.7;
    /// The chosen or hovered item in a list.
    pub(crate) const SELECTED: f32 = 0.35;
    /// A faint wash behind a warning.
    pub(crate) const TINT: f32 = 0.15;

    /// The colour with the given alpha, from its own channels.
    pub(crate) fn fade(color: Color32, alpha: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }
}

/// Gap between blocks on the connection tab.
pub(crate) const SECTION_GAP: f32 = space::L;
pub(crate) const SERVER_ROW: f32 = 40.0;
/// Room a server's name keeps before its row gives up the quality bars, then the full Xray
/// badge: "Нидерланды" is about 94 points in the semibold of a selected row.
pub(crate) const SERVER_NAME_MIN: f32 = 110.0;
pub(crate) const RULE_ROW: f32 = 58.0;

/// Cards, buttons, fields, modals and menus.
pub(crate) const RADIUS: u8 = 6;
/// Buttons inside a segmented control.
pub(crate) const RADIUS_INNER: u8 = 4;
/// The toggle track: half its height.
pub(crate) const RADIUS_TOGGLE: u8 = 11;
/// The check box: chosen by the owner, smaller than a button's.
pub(crate) const RADIUS_CHECKBOX: u8 = 3;
/// The side of the check box: the height of a line of body text, so a box
/// and its label read as one line.
pub(crate) const CHECKBOX_SIDE: f32 = 16.0;

/// The radius that turns a box of this height into a capsule.
pub(crate) fn capsule(height: f32) -> u8 {
    (height / 2.0).round().clamp(0.0, f32::from(u8::MAX)) as u8
}

/// Selected text in every field and label: the letters keep the text colour over a wash of the
/// accent, so they stay readable. A selected item in a list paints its own fill.
pub(crate) fn text_selection(palette: &Palette) -> egui::style::Selection {
    egui::style::Selection {
        bg_fill: palette.accent_base.gamma_multiply(alpha::SELECTED),
        stroke: Stroke::new(stroke::HAIRLINE, palette.text),
    }
}

pub(crate) fn apply(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    apply_style(ctx);
}

/// The style in the colours of the current palette; called again when the preset changes.
pub(crate) fn apply_style(ctx: &egui::Context) {
    let palette = palette();
    ctx.set_theme(if palette.light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    });
    let mut visuals = if palette.light {
        Visuals::light()
    } else {
        Visuals::dark()
    };
    let active_fill = if palette.on_accent == palette.text {
        palette.accent_dark
    } else {
        palette.border_strong
    };
    visuals.override_text_color = Some(palette.text);
    visuals.hyperlink_color = palette.accent_light;
    visuals.window_fill = palette.modal;
    visuals.panel_fill = palette.panel;
    visuals.faint_bg_color = palette.card;
    visuals.extreme_bg_color = palette.input;
    visuals.window_stroke = Stroke::new(1.0, palette.border_strong);
    visuals.widgets.noninteractive.bg_fill = palette.card;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, palette.text_muted);
    visuals.widgets.inactive.bg_fill = palette.input;
    visuals.widgets.inactive.weak_bg_fill = palette.card;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, palette.text_muted);
    visuals.widgets.hovered.bg_fill = palette.border;
    visuals.widgets.hovered.weak_bg_fill = palette.border;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, palette.text);
    visuals.widgets.active.bg_fill = active_fill;
    visuals.widgets.active.weak_bg_fill = active_fill;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, palette.text);
    visuals.selection = text_selection(palette);
    visuals.window_corner_radius = CornerRadius::same(RADIUS);
    visuals.menu_corner_radius = CornerRadius::same(RADIUS);
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(RADIUS);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(RADIUS);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(RADIUS);
    visuals.widgets.active.corner_radius = CornerRadius::same(RADIUS);
    // egui 0.37 rounded the open state more and made rows taller by default; the
    // screens were laid out with the earlier values, so they stay pinned here.
    visuals.widgets.open.corner_radius = CornerRadius::same(2);

    let mut style = Style::default();
    style.interaction.selectable_labels = false;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.interact_size = egui::vec2(40.0, 18.0);
    style.spacing.window_margin = egui::Margin::same(20);
    style.text_styles = [
        (
            TextStyle::Small,
            FontId::new(font::CAPTION, FontFamily::Proportional),
        ),
        (
            TextStyle::Body,
            FontId::new(font::BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Button,
            FontId::new(font::BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(font::MONO, FontFamily::Monospace),
        ),
        (TextStyle::Heading, font::semibold(font::HEADING)),
    ]
    .into();
    style.visuals = visuals;
    ctx.set_global_style(style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fonts_are_released_with_the_window() {
        let ctx = egui::Context::default();
        let definitions = fonts();
        let inflated = std::sync::Arc::downgrade(&definitions.font_data["manrope-regular"]);
        ctx.set_fonts(definitions);
        assert!(inflated.upgrade().is_some());
        drop(ctx);
        assert!(inflated.upgrade().is_none());
    }

    #[test]
    fn the_window_surface_takes_the_background_of_each_palette() {
        let distinct: std::collections::HashSet<[u8; 3]> =
            PALETTES.iter().map(surface_color).collect();
        assert_eq!(distinct.len(), PALETTES.len());
        for palette in &PALETTES {
            let [red, green, blue] = surface_color(palette);
            assert_eq!(Color32::from_rgb(red, green, blue), palette.bg);
        }
    }

    fn luminance(color: Color32) -> f64 {
        let channel = |value: u8| {
            let value = f64::from(value) / 255.0;
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn the_rose_palette_keeps_the_colours_from_before_presets() {
        let rose = Palette::ROSE;
        let expected = [
            (rose.bg, [0x17, 0x10, 0x14]),
            (rose.panel, [0x1B, 0x14, 0x18]),
            (rose.card, [0x1F, 0x15, 0x19]),
            (rose.modal, [0x21, 0x15, 0x19]),
            (rose.input, [0x2B, 0x1D, 0x23]),
            (rose.border, [0x33, 0x23, 0x2A]),
            (rose.border_strong, [0x43, 0x2D, 0x36]),
            (rose.text, [0xF3, 0xEC, 0xEE]),
            (rose.text_muted, [0xB9, 0xA9, 0xAF]),
            (rose.text_dim, [0x93, 0x7F, 0x88]),
            (rose.accent_dark, [0x8C, 0x23, 0x38]),
            (rose.accent_base, [0xC2, 0x37, 0x4F]),
            (rose.accent_bright, [0xD9, 0x47, 0x5F]),
            (rose.accent_light, [0xE8, 0x6A, 0x80]),
            (rose.accent_pale, [0xF4, 0xB6, 0xC1]),
        ];
        for (actual, [r, g, b]) in expected {
            assert_eq!(actual, Color32::from_rgb(r, g, b));
        }
        assert_eq!(palette_of(AccentPreset::default()), &Palette::ROSE);
    }

    #[test]
    fn selected_text_reads_against_its_wash_in_every_palette() {
        for accent in AccentPreset::ALL {
            let palette = palette_of(accent);
            let selection = text_selection(palette);
            // A field, and the surfaces a selectable label stands on.
            for surface in [palette.input, palette.panel, palette.card, palette.modal] {
                // egui blends in gamma space, as `blend` does.
                let wash = surface.blend(selection.bg_fill);
                let ratio = contrast(selection.stroke.color, wash);
                assert!(ratio >= 4.5, "{accent:?} over {surface:?}: {ratio:.2}");
            }
        }
    }

    #[test]
    fn every_preset_has_its_own_palette_in_order() {
        for (index, accent) in AccentPreset::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(palette_index(accent)), index);
            assert!(std::ptr::eq(palette_of(accent), &PALETTES[index]));
        }
        assert_eq!(palette_of(AccentPreset::RoseGarden), &Palette::ROSE_GARDEN);
        assert_eq!(palette_of(AccentPreset::Everforest), &Palette::EVERFOREST);
        assert_eq!(palette_of(AccentPreset::PureBlack), &Palette::PURE_BLACK);
        assert_eq!(palette_of(AccentPreset::RosePine), &Palette::ROSE_PINE);
        assert_eq!(palette_of(AccentPreset::Kanagawa), &Palette::KANAGAWA);
        assert_eq!(palette_of(AccentPreset::OneLight), &Palette::ONE_LIGHT);
    }

    #[test]
    fn the_spacing_steps_grow_and_the_section_gap_is_one_of_them() {
        let steps = [
            space::XXS,
            space::XS,
            space::S,
            space::M,
            space::L,
            space::XL,
            space::XXL,
        ];
        assert!(steps.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(steps.contains(&SECTION_GAP));
    }

    #[test]
    fn every_spacing_step_becomes_a_margin_of_the_same_size() {
        for step in [
            0.0,
            space::XXS,
            space::XS,
            space::S,
            space::M,
            space::L,
            space::XL,
            space::XXL,
        ] {
            assert_eq!(f32::from(margin::side(step)), step);
            assert_eq!(margin::same(step), egui::Margin::same(margin::side(step)));
        }
        assert_eq!(
            margin::symmetric(space::M, space::XS),
            egui::Margin {
                left: 12,
                right: 12,
                top: 4,
                bottom: 4,
            }
        );
    }

    #[test]
    fn the_text_styles_take_their_sizes_from_the_type_scale() {
        let ctx = egui::Context::default();
        apply_style(&ctx);
        let style = ctx.global_style();
        let size = |text_style: &TextStyle| style.text_styles[text_style].size;
        assert_eq!(size(&TextStyle::Small), font::CAPTION);
        assert_eq!(size(&TextStyle::Body), font::BODY);
        assert_eq!(size(&TextStyle::Button), font::BODY);
        assert_eq!(size(&TextStyle::Monospace), font::MONO);
        assert_eq!(size(&TextStyle::Heading), font::HEADING);
    }

    #[test]
    fn the_disabled_alpha_is_the_disabled_level_in_bytes() {
        assert_eq!(
            (alpha::DISABLED * f32::from(u8::MAX)).round(),
            f32::from(alpha::DISABLED_ALPHA)
        );
        let faded = alpha::fade(Color32::from_rgb(0xC2, 0x37, 0x4F), alpha::DISABLED_ALPHA);
        assert_eq!(faded.a(), alpha::DISABLED_ALPHA);
    }

    #[test]
    fn a_capsule_has_half_the_height_as_its_radius() {
        assert_eq!(capsule(32.0), 16);
        assert_eq!(capsule(22.0), RADIUS_TOGGLE);
        assert_eq!(capsule(0.0), 0);
    }

    #[test]
    fn connected_is_luminance_separated_from_error_in_every_palette() {
        for palette in &PALETTES {
            let connected = luminance(palette.connected());
            let error = luminance(palette.error());
            if palette.light {
                assert!(
                    connected * 1.3 < error,
                    "connected too close to error in light palette {palette:?}"
                );
            } else {
                assert!(connected > error * 1.3, "connected too dark in {palette:?}");
            }
        }
    }

    #[test]
    fn every_palette_keeps_text_readable() {
        for palette in &PALETTES {
            let on_accent = contrast(palette.on_accent, palette.accent_base);
            assert!(
                on_accent >= 4.5,
                "text on accent {on_accent:.2} in {palette:?}"
            );
            for surface in [palette.card, palette.panel] {
                let dim = contrast(palette.text_dim, surface);
                assert!(dim >= 4.5, "dim text {dim:.2} in {palette:?}");
                for (name, color) in [
                    ("connected", palette.connected()),
                    ("disconnected", palette.disconnected()),
                    ("error", palette.error()),
                    ("warning", palette.warning()),
                    ("exit", palette.exit()),
                    ("expired", palette.expired()),
                ] {
                    let ratio = contrast(color, surface);
                    assert!(
                        ratio >= 4.5,
                        "{name} {ratio:.2} on {surface:?} in {palette:?}"
                    );
                }
            }
            for text in [palette.text_muted, palette.accent_light] {
                let badge = contrast(text, palette.border);
                assert!(badge >= 4.5, "country badge text {badge:.2} in {palette:?}");
            }
        }
    }

    #[test]
    fn dice_renders_in_color_with_the_bundled_font() {
        for font in [
            FontId::proportional(font::BODY),
            font::semibold(font::BODY),
            font::mono_small(),
        ] {
            let ctx = egui::Context::default();
            apply(&ctx);
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                let text = crate::display::drop_missing_glyphs(ui.ctx(), &font, "🎲");
                assert_eq!(text, "🎲");
                ui.label(egui::RichText::new(text).font(font.clone()));
            });
            let has_color = output.textures_delta.set.iter().any(|(_, deltas)| {
                deltas.iter().any(|delta| {
                    let egui::ImageData::Color(image) = &delta.image;
                    image
                        .pixels
                        .iter()
                        .any(|color| color.r() != color.g() || color.g() != color.b())
                })
            });
            output.textures_delta.clear();
            assert!(has_color, "{font:?}");
        }
    }

    #[test]
    fn labels_are_not_selectable_by_default() {
        let ctx = egui::Context::default();
        apply_style(&ctx);
        assert!(!ctx.global_style().interaction.selectable_labels);
    }
}
