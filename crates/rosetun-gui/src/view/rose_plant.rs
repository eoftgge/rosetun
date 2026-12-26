//! The rose of the connect button, grown from a [`RosePose`]: every frame builds the petals as
//! curved surfaces, projects them flat and draws them as tone and line. No picture is stretched.

use std::f32::consts::{FRAC_PI_2, PI, TAU};

use eframe::egui::{Color32, Mesh, Pos2, Vec2, vec2};

use super::rose_model::{RING_RADIUS, RosePose, lerp, smooth};
use crate::theme::Palette;

type Vec3 = [f32; 3];
type Rgb = [f32; 3];
/// `(position, value)` pairs, eased in between.
type Keys = [(f32, f32)];

const PETAL_COUNT: usize = 17;
const SEPAL_COUNT: usize = 5;
/// The angle between neighbouring petals of a real rose.
const GOLDEN_ANGLE: f32 = 2.399_828;
const MIDRIB_STEPS: usize = 20;
const HEAD_SCALE: f32 = 62.0;
const STEM_LENGTH: f32 = 83.0;
const STEM_STEPS: usize = 40;
/// Where the walls of the stem leave the curve of the ring, in stem steps.
const STEM_FOOT: usize = 8;
/// How far the stem lifts off the closed ring.
const STEM_LIFT: f32 = 10.0;
/// From the upper left, in page coordinates.
const LIGHT: Vec3 = [-0.500_1, -0.660_1, 0.560_1];

// The lean of the midrib from the axis of the flower, in degrees, from the foot of a petal to its
// lip: wrapped, lip loosened, cup, open, rolled back.
const PETAL_LEAN: [(f32, [(f32, f32); 4]); 5] = [
    (
        0.00,
        [(0.0, 80.0), (0.27, 24.0), (0.62, -6.0), (1.0, -62.0)],
    ),
    (0.35, [(0.0, 70.0), (0.32, 18.0), (0.65, 2.0), (1.0, 12.0)]),
    (0.70, [(0.0, 78.0), (0.32, 38.0), (0.65, 26.0), (1.0, 76.0)]),
    (
        1.00,
        [(0.0, 86.0), (0.32, 60.0), (0.65, 54.0), (1.0, 120.0)],
    ),
    (
        1.30,
        [(0.0, 92.0), (0.32, 78.0), (0.65, 78.0), (1.0, 150.0)],
    ),
];
const SEPAL_LEAN: [(f32, [(f32, f32); 4]); 4] = [
    (
        0.00,
        [(0.0, 90.0), (0.25, 31.0), (0.60, -1.0), (1.0, -12.0)],
    ),
    (0.35, [(0.0, 86.0), (0.25, 40.0), (0.60, 30.0), (1.0, 74.0)]),
    (
        0.65,
        [(0.0, 94.0), (0.25, 78.0), (0.60, 96.0), (1.0, 150.0)],
    ),
    (
        1.00,
        [(0.0, 100.0), (0.25, 120.0), (0.60, 140.0), (1.0, 125.0)],
    ),
];
/// How far each petal opens, from the heart to the outermost one.
const PETAL_OPENING: [(f32, f32); 6] = [
    (0.0, 0.0),
    (0.22, 0.07),
    (0.42, 0.30),
    (0.62, 0.62),
    (0.8, 0.92),
    (1.0, 1.12),
];
/// No two petals alike: turn, length, width, phase of the wavy lip.
const PETAL_VARIATION: [(f32, f32, f32, f32); PETAL_COUNT] = [
    (-0.0162, 1.0060, 1.0686, 2.9243),
    (0.0027, 1.0087, 0.9577, 3.2148),
    (0.0442, 1.0293, 0.9441, 1.9054),
    (-0.1392, 1.0310, 1.0340, 0.2630),
    (0.1639, 1.0465, 1.0281, 3.8657),
    (-0.1165, 0.9515, 1.0093, 0.3740),
    (-0.1053, 0.9742, 0.9345, 2.9135),
    (-0.0202, 1.0342, 1.0079, 4.0210),
    (-0.0001, 1.0162, 0.9986, 1.7469),
    (0.1692, 1.0496, 1.0560, 4.4450),
    (-0.0628, 0.9730, 0.9734, 0.4410),
    (0.0905, 0.9900, 1.0570, 2.4273),
    (0.1557, 1.0347, 0.9301, 1.3170),
    (0.1395, 0.9970, 1.0771, 2.4958),
    (-0.1452, 1.0129, 1.0468, 1.6942),
    (-0.1404, 0.9833, 1.0746, 4.7605),
    (-0.1299, 0.9746, 0.9452, 0.3761),
];
/// The calyx under the flower: height on the axis and radius.
const CALYX: [(f32, f32); 5] = [
    (-0.10, 0.036),
    (-0.06, 0.042),
    (-0.02, 0.062),
    (0.01, 0.085),
    (0.04, 0.105),
];

fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    [
        lerp(a[0], b[0], t),
        lerp(a[1], b[1], t),
        lerp(a[2], b[2], t),
    ]
}

fn rgb(color: Color32) -> Rgb {
    [
        f32::from(color.r()),
        f32::from(color.g()),
        f32::from(color.b()),
    ]
}

fn color(rgb: Rgb, alpha: f32) -> Color32 {
    let alpha = alpha.clamp(0.0, 1.0);
    let byte = |value: f32| (value * alpha).round() as u8;
    Color32::from_rgba_premultiplied(byte(rgb[0]), byte(rgb[1]), byte(rgb[2]), byte(255.0))
}

fn keyed(x: f32, keys: &Keys) -> f32 {
    let mut last = keys[0];
    if x <= last.0 {
        return last.1;
    }
    for &next in &keys[1..] {
        if x <= next.0 {
            return lerp(last.1, next.1, smooth((x - last.0) / (next.0 - last.0)));
        }
        last = next;
    }
    last.1
}

fn lean<const N: usize>(table: &[(f32, [(f32, f32); 4]); N], opening: f32, along: f32) -> f32 {
    let mut last = &table[0];
    for next in &table[1..] {
        if opening <= next.0 {
            let t = ((opening - last.0) / (next.0 - last.0)).clamp(0.0, 1.0);
            return lerp(keyed(along, &last.1), keyed(along, &next.1), t).to_radians();
        }
        last = next;
    }
    keyed(along, &last.1).to_radians()
}

fn normalized(a: Vec3) -> Vec3 {
    let length = dot(a, a).sqrt();
    if length < 1e-9 {
        return a;
    }
    a.map(|value| value / length)
}

fn dot(a: Vec3, b: Vec3) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn sub(a: Vec3, b: Vec3) -> Vec3 {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

fn cross(a: Vec3, b: Vec3) -> Vec3 {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

/// The colours of one frame.
struct Ink {
    light: bool,
    card: Rgb,
    /// Contours of the petals.
    petal: Rgb,
    /// Contours of the stem, the leaves and the sepals.
    stem: Rgb,
    /// Fill of the stem, the leaves and the sepals.
    green: Rgb,
    ring: Rgb,
    ring_width: f32,
    sap: Rgb,
    shade: Rgb,
    tone: Rgb,
    /// How far the colour has risen in the petals.
    rise: f32,
}

impl Ink {
    fn new(palette: &Palette, pose: &RosePose, hover: f32) -> Self {
        let card = rgb(palette.card);
        let disabled = rgb(palette.disabled());
        let grey = rgb(palette.disconnected());
        let strong = rgb(palette.border_strong);
        let dark = rgb(palette.accent_dark);
        let base = rgb(palette.accent_base);
        let bright = rgb(palette.accent_bright);
        let light = rgb(palette.accent_light);
        let hover = hover * (1.0 - pose.dormant);
        let resting = mix(grey, base, 0.45);
        let petal = mix(resting, light, smooth(pose.colour * 1.6).max(0.55 * hover));
        let stem = mix(
            mix(strong, grey, 0.75 + 0.25 * hover),
            dark,
            0.25 * pose.colour,
        );
        let ring = mix(
            mix(strong, grey, 0.35),
            mix(card, light, 0.62 + 0.23 * hover),
            (pose.level * 0.55)
                .max(pose.colour.max(0.0).powf(1.5))
                .max(0.60 * hover),
        );
        let ring = mix(ring, mix(card, rgb(palette.error()), 0.85), pose.alarm);
        let (shade, tone) = if palette.light {
            (rgb(palette.accent_pale), mix(card, bright, 0.75))
        } else {
            (mix(card, dark, 0.50), mix(dark, base, 0.68 + 0.10 * hover))
        };
        Self {
            light: palette.light,
            card,
            petal: mix(petal, disabled, pose.dormant),
            stem: mix(stem, disabled, pose.dormant),
            green: mix(
                card,
                dark,
                (if palette.light { 0.10 } else { 0.16 }) * (1.0 - 0.6 * pose.dormant),
            ),
            ring,
            ring_width: lerp(1.2, 1.7, pose.alarm),
            sap: if palette.light { bright } else { base },
            shade,
            tone,
            rise: pose.colour,
        }
    }

    /// The tone of a petal lit by `light`, at `along` from its foot to its lip.
    fn petal_fill(&self, light: f32, along: f32) -> Rgb {
        let lit = if self.light {
            mix(self.shade, self.tone, (1.0 - light) * 1.05)
        } else {
            mix(self.shade, self.tone, (light - 0.15) * 1.3)
        };
        mix(self.card, lit, smooth((self.rise * 1.6 - along) / 0.6))
    }
}

/// Triangles with soft edges: egui does not smooth the edges of a mesh.
struct Pen {
    mesh: Mesh,
    center: Pos2,
    pixel: f32,
}

#[derive(Clone, Copy)]
struct End {
    at: Vec2,
    /// Across the line, longer than 1 in a corner.
    normal: Vec2,
    width: f32,
    color: Rgb,
    alpha: f32,
}

impl Pen {
    fn vertex(&mut self, at: Vec2, color: Color32) -> u32 {
        let index = self.mesh.vertices.len() as u32;
        self.mesh.colored_vertex(self.center + at, color);
        index
    }

    fn quad(&mut self, [a, b, c, d]: [u32; 4]) {
        self.mesh.add_triangle(a, b, c);
        self.mesh.add_triangle(a, c, d);
    }

    /// Four vertices across the line. A line thinner than a pixel gets fainter, not narrower.
    fn line_end(&mut self, end: &End) -> [u32; 4] {
        let half = (end.width - self.pixel).max(0.0) * 0.5;
        let outer = half + self.pixel;
        let ink = color(end.color, end.alpha * (end.width / self.pixel).min(1.0));
        [
            self.vertex(end.at - end.normal * outer, Color32::TRANSPARENT),
            self.vertex(end.at - end.normal * half, ink),
            self.vertex(end.at + end.normal * half, ink),
            self.vertex(end.at + end.normal * outer, Color32::TRANSPARENT),
        ]
    }

    fn segment(&mut self, a: &End, b: &End) {
        let a = self.line_end(a);
        let b = self.line_end(b);
        for i in 0..3 {
            self.quad([a[i], a[i + 1], b[i + 1], b[i]]);
        }
    }

    /// One continuous line; `style` gives width, colour and alpha at a point.
    fn line(&mut self, points: &[Vec2], style: impl Fn(usize) -> (f32, Rgb, f32)) {
        let mut last: Option<[u32; 4]> = None;
        for (index, (&at, normal)) in points.iter().zip(normals(points)).enumerate() {
            let (width, color, alpha) = style(index);
            let next = self.line_end(&End {
                at,
                normal,
                width,
                color,
                alpha,
            });
            if let Some(last) = last {
                for i in 0..3 {
                    self.quad([last[i], last[i + 1], next[i + 1], next[i]]);
                }
            }
            last = Some(next);
        }
    }

    /// The area between two lines with the same number of points.
    fn band(&mut self, left: &[Vec2], right: &[Vec2], fill: impl Fn(usize) -> Color32) {
        let mut last: Option<(u32, u32)> = None;
        for (index, (&a, &b)) in left.iter().zip(right).enumerate() {
            let color = fill(index);
            let next = (self.vertex(a, color), self.vertex(b, color));
            if let Some(last) = last {
                self.quad([last.0, last.1, next.1, next.0]);
            }
            last = Some(next);
        }
    }
}

/// The normals of a line, lengthened in corners so that it keeps its width there.
fn normals(points: &[Vec2]) -> Vec<Vec2> {
    let direction = |i: usize| (points[i + 1] - points[i]).normalized();
    let last = points.len().saturating_sub(1);
    (0..points.len())
        .map(|i| {
            if last == 0 {
                return Vec2::ZERO;
            }
            let before = direction(i.saturating_sub(1).min(last - 1));
            let after = direction(i.min(last - 1));
            corner_normal(before, after)
        })
        .collect()
}

fn corner_normal(before: Vec2, after: Vec2) -> Vec2 {
    let middle = (before + after).normalized();
    if middle == Vec2::ZERO {
        return after.rot90();
    }
    middle.rot90() / middle.dot(after).max(0.6)
}

/// A page the flower is projected on: x right, y down, z towards the viewer.
struct View {
    tilt: (f32, f32),
    roll: (f32, f32),
}

impl View {
    fn project(&self, [x, y, z]: Vec3) -> Vec3 {
        let (sin_tilt, cos_tilt) = self.tilt;
        let (sin_roll, cos_roll) = self.roll;
        let up = z * cos_tilt - y * sin_tilt;
        [
            x * cos_roll + up * sin_roll,
            x * sin_roll - up * cos_roll,
            z * sin_tilt + y * cos_tilt,
        ]
    }
}

struct PetalShape {
    sepal: bool,
    /// 0 at the heart, 1 at the outermost petal.
    outward: f32,
    turn: f32,
    length: f32,
    width: f32,
    opening: f32,
    /// The lip rolls back after the petal has moved away from its neighbours.
    lip_opening: f32,
    /// Inner petals stand closer to the axis.
    spread: f32,
    lip_phase: f32,
    /// Cells across and along the petal.
    cells: (usize, usize),
}

fn petal_width(along: f32) -> f32 {
    let rise = (FRAC_PI_2 * (along * 1.3).min(1.0)).sin().powf(1.2);
    (0.28 + 0.72 * rise) * (1.0 - 0.20 * smooth((along - 0.7) / 0.3))
}

fn sepal_width(along: f32) -> f32 {
    1.5 * (1.0 - along).max(0.0).powf(0.85) * (0.55 + 0.45 * smooth(along / 0.3))
}

fn petal_shapes(bloom: f32, grow: f32) -> Vec<PetalShape> {
    let mut shapes = Vec::with_capacity(PETAL_COUNT + SEPAL_COUNT);
    for (i, &(turn, length, width, lip_phase)) in PETAL_VARIATION.iter().enumerate() {
        let outward = i as f32 / (PETAL_COUNT - 1) as f32;
        // An inner petal can move only once the outer ones have given way.
        let start = (1.0 - outward) * 0.42;
        let opening = keyed(outward, &PETAL_OPENING) * smooth((bloom - start) / (1.0 - start));
        shapes.push(PetalShape {
            sepal: false,
            outward,
            turn: i as f32 * GOLDEN_ANGLE + 0.55 + turn,
            length: lerp(0.64, 1.0, outward.powf(0.7)) * length * lerp(0.92, 1.0, bloom) * grow,
            width: 0.62 * width,
            opening,
            lip_opening: opening * lerp(0.6, 1.0, smooth((bloom - 0.45) / 0.35)),
            spread: lerp(0.40, 1.0, outward),
            lip_phase,
            cells: if outward < 0.3 { (12, 8) } else { (24, 13) },
        });
    }
    let fall = keyed(bloom, &[(0.0, 0.0), (0.32, 0.27), (0.62, 0.95), (0.8, 1.0)]);
    for i in 0..SEPAL_COUNT {
        let i = i as f32;
        let opening =
            (fall * (1.0 + 0.42 * (i * 2.3 + 0.4).sin() * (1.0 - fall * 0.5))).clamp(0.0, 1.05);
        shapes.push(PetalShape {
            sepal: true,
            outward: 1.15,
            turn: i * 144_f32.to_radians() + 0.84,
            length: lerp(0.68, 0.45, fall) * (1.0 + 0.07 * (i * 3.1).sin()) * grow,
            width: 0.22,
            opening,
            lip_opening: opening,
            spread: 1.12,
            lip_phase: 0.0,
            cells: (6, 13),
        });
    }
    shapes
}

/// How far the petals placed so far lean from the axis, by direction around it and by distance from
/// the foot of the flower. Each petal opens on its own curve; one that leans less than a petal
/// nearer to the heart would cut through it.
struct Nest {
    leans: Vec<f32>,
}

impl Nest {
    const AROUND: usize = 56;
    const AWAY: usize = 24;
    /// Farther than the tip of any petal.
    const REACH: f32 = 1.25;
    const AROUND_STEP: f32 = TAU / Self::AROUND as f32;
    const AWAY_STEP: f32 = Self::REACH / (Self::AWAY - 1) as f32;
    /// Beyond the edges of a petal its hold fades, per radian around and per unit of distance: an
    /// outer petal bends over the edge instead of breaking at it.
    const FADE: (f32, f32) = (0.55, 1.6);
    /// How many cells around a point feel its hold.
    const SPAN: (usize, usize) = (4, 2);
    /// The push starts this far, in radians, before the petals touch.
    const EASE: f32 = 0.1;

    fn new() -> Self {
        Self {
            leans: vec![-PI; Self::AROUND * Self::AWAY],
        }
    }

    /// The direction around the axis, the distance from the foot and the lean of a point.
    fn polar([x, y, z]: Vec3) -> (f32, f32, f32) {
        let r = x.hypot(y);
        (y.atan2(x).rem_euclid(TAU), r.hypot(z), r.atan2(z))
    }

    fn lean_at(&self, around: f32, away: f32) -> f32 {
        let across = around / Self::AROUND_STEP;
        let along = (away / Self::AWAY_STEP).min((Self::AWAY - 1) as f32);
        let (i, j) = (across as usize, (along as usize).min(Self::AWAY - 2));
        let at = |i: usize, j: usize| self.leans[i % Self::AROUND * Self::AWAY + j];
        let t = across - i as f32;
        lerp(
            lerp(at(i, j), at(i + 1, j), t),
            lerp(at(i, j + 1), at(i + 1, j + 1), t),
            along - j as f32,
        )
    }

    /// Leans a petal out until it lies outside the petals placed before it.
    fn push_out(&self, points: &mut [Vec3], gap: f32) {
        for point in points {
            let (around, away, lean) = Self::polar(*point);
            let short = self.lean_at(around, away) + gap - lean;
            if short <= -Self::EASE {
                continue;
            }
            let push = if short < Self::EASE {
                (short + Self::EASE).powi(2) / (4.0 * Self::EASE)
            } else {
                short
            };
            // At the foot all petals grow from one point.
            let lean = lean + push * smooth((away - 0.08) / 0.2);
            let r = away * lean.sin();
            *point = [r * around.cos(), r * around.sin(), away * lean.cos()];
        }
    }

    fn place(&mut self, points: &[Vec3]) {
        for &point in points {
            let (around, away, lean) = Self::polar(point);
            let (across, along) = (around / Self::AROUND_STEP, away / Self::AWAY_STEP);
            let (i, j) = (across as usize, along as usize);
            for j in j.saturating_sub(Self::SPAN.1)..(j + Self::SPAN.1 + 2).min(Self::AWAY) {
                let fade = (along - j as f32).abs() * Self::AWAY_STEP * Self::FADE.1;
                // Shifted by a whole turn, so that the count never goes below zero.
                let i = i + Self::AROUND;
                for i in i - Self::SPAN.0..i + Self::SPAN.0 + 2 {
                    let side = (across - (i as f32 - Self::AROUND as f32)).abs();
                    let held = lean - fade - side * Self::AROUND_STEP * Self::FADE.0;
                    let cell = &mut self.leans[i % Self::AROUND * Self::AWAY + j];
                    *cell = cell.max(held);
                }
            }
        }
    }
}

/// The petals from the heart outwards with their points on the page.
fn petals(bloom: f32, grow: f32, view: &View) -> Vec<(PetalShape, Vec<Vec3>)> {
    let mut nest = Nest::new();
    petal_shapes(bloom, grow)
        .into_iter()
        .map(|shape| {
            let mut points = petal_points(&shape);
            // The bud is packed tight, and so is the heart of the open flower.
            let loose = smooth((bloom - 0.25) / 0.25) * smooth((shape.outward - 0.3) / 0.3);
            nest.push_out(&mut points, lerp(0.015, 0.045, loose));
            nest.place(&points);
            for point in &mut points {
                *point = view.project(*point);
            }
            (shape, points)
        })
        .collect()
}

/// The points of a petal, row by row from the foot to the lip.
fn petal_points(shape: &PetalShape) -> Vec<Vec3> {
    let (across, along) = shape.cells;
    let foot = if shape.sepal { 0.05 } else { 0.03 };
    let lean_at = |s: f32| {
        if shape.sepal {
            lean(&SEPAL_LEAN, shape.opening, s)
        } else {
            lerp(
                lean(&PETAL_LEAN, shape.opening, s),
                lean(&PETAL_LEAN, shape.lip_opening, s),
                smooth((s - 0.5) / 0.4),
            )
        }
    };
    let step = shape.length / MIDRIB_STEPS as f32;
    let mut midrib = [[foot, 0.0, lean_at(0.0)]; MIDRIB_STEPS + 1];
    let (mut r, mut z) = (foot, 0.0);
    for (k, point) in midrib.iter_mut().enumerate().skip(1) {
        let angle = lean_at((k as f32 - 0.5) / MIDRIB_STEPS as f32);
        r += angle.sin() * step * shape.spread;
        z += angle.cos() * step;
        *point = [r.max(0.004), z, lean_at(k as f32 / MIDRIB_STEPS as f32)];
    }
    let flat = smooth(shape.opening / 1.1);
    let (sin_turn, cos_turn) = shape.turn.sin_cos();
    let (rolls, waves) = (smooth(shape.lip_opening / 0.5), smooth(shape.opening));
    let columns: Vec<(f32, f32, f32)> = (0..=across)
        .map(|i| {
            let u = 2.0 * i as f32 / across as f32 - 1.0;
            if shape.sepal {
                return (u, 1.0, 0.0);
            }
            let side = u.abs();
            let length = 1.0 - 0.40 * side.powf(2.3)
                + 0.05 * (1.0 - side * 3.0).max(0.0).powf(1.5)
                + 0.018 * (u * 5.1 + shape.lip_phase).sin() * waves;
            // The free side edges roll back: that gives a rose petal its point.
            let roll = shape.length * 0.36 * (side - 0.42).max(0.0).powi(2) * rolls;
            (u, length, roll)
        })
        .collect();
    let mut points = Vec::with_capacity((across + 1) * (along + 1));
    for j in 0..=along {
        let v = j as f32 / along as f32;
        let half = shape.width
            * shape.length
            * if shape.sepal {
                sepal_width(v)
            } else {
                petal_width(v)
            };
        let rolled = smooth((v - 0.35) / 0.6);
        for &(u, length, roll) in &columns {
            let x = (v * length).clamp(0.0, 1.0) * MIDRIB_STEPS as f32;
            let k = (x as usize).min(MIDRIB_STEPS - 1);
            let t = x - k as f32;
            let [r, z, angle] =
                std::array::from_fn(|axis| lerp(midrib[k][axis], midrib[k + 1][axis], t));
            // Wraps the axis in the bud and flattens as it opens.
            let rho = lerp(r + 0.02, r + 0.55 * shape.length, flat * 0.75);
            let (sin_around, cos_around) = (u * half / rho).clamp(-2.8, 2.8).sin_cos();
            let y = rho * sin_around;
            let depth = rho * (1.0 - cos_around) - roll * rolled;
            let (sin_lean, cos_lean) = angle.sin_cos();
            let x = r - cos_lean * depth;
            let z = z + sin_lean * depth;
            points.push([x * cos_turn - y * sin_turn, x * sin_turn + y * cos_turn, z]);
        }
    }
    points
}

enum Piece {
    Fill([u32; 4]),
    Line(End, End),
}

/// Something to draw with its place in the painter's order: the layer, whether it is a line over
/// the fills of that layer, and the depth.
struct Item {
    layer: f32,
    over: bool,
    depth: f32,
    piece: Piece,
}

/// Where the surface turns away from the viewer inside one cell of a petal.
struct Turn {
    cell: (usize, usize),
    /// The grid edges it passes and the points on the page.
    crossings: [(usize, Vec2); 2],
    depth: f32,
}

struct Flower<'a> {
    pen: &'a mut Pen,
    ink: &'a Ink,
    neck: Vec2,
    /// The axis of the flower on the page.
    axis: Vec3,
    items: Vec<Item>,
}

impl Flower<'_> {
    fn page(&self, point: Vec3) -> Vec2 {
        self.neck + vec2(point[0], point[1]) * HEAD_SCALE
    }

    /// Petals are nested shells, so the painter's order is known: what shows its inner face goes
    /// from the outermost petal to the heart, what shows its outer face from the heart outwards.
    fn petal(&mut self, shape: &PetalShape, points: &[Vec3]) {
        let (across, along) = shape.cells;
        let row = across + 1;
        let at = |j: usize, i: usize| j * row + i;
        let normals: Vec<Vec3> = (0..=along)
            .flat_map(|j| (0..=across).map(move |i| (j, i)))
            .map(|(j, i)| {
                let u = sub(
                    points[at(j, (i + 1).min(across))],
                    points[at(j, i.saturating_sub(1))],
                );
                let v = sub(
                    points[at((j + 1).min(along), i)],
                    points[at(j.saturating_sub(1), i)],
                );
                normalized(cross(u, v))
            })
            .collect();
        let page: Vec<Vec2> = points.iter().map(|&point| self.page(point)).collect();
        // The light on the outer and on the inner face of each point.
        let lights: Vec<[f32; 2]> = normals
            .iter()
            .enumerate()
            .map(|(index, &normal)| {
                if shape.sepal {
                    return [1.0; 2];
                }
                let v = (index / row) as f32 / along as f32;
                let slope = 0.5 * dot(normal, LIGHT);
                [
                    (0.5 + slope).clamp(0.0, 1.0) * lerp(0.72, 1.0, v),
                    (0.5 - slope).clamp(0.0, 1.0) * lerp(0.35, 1.0, smooth(v * 1.15)),
                ]
            })
            .collect();
        let light = |index: usize, inside: bool| lights[index][usize::from(inside)];
        // Which face the middle of each strip along the petal shows.
        let belly = (along * 3 / 10)..=(along * 62 / 100);
        let mut faces: Vec<f32> = (0..across)
            .map(|i| {
                belly
                    .clone()
                    .map(|j| normals[at(j, i)][2] + normals[at(j, i + 1)][2])
                    .sum()
            })
            .collect();
        // The side edges roll outwards and show their inner face, but on the near side of the flower
        // they stay in front with the rest of the petal.
        if !shape.sepal {
            let is_near = |i: usize| {
                let depth = belly.clone().map(|j| {
                    let point = points[at(j, i)];
                    point[2] - self.axis[2] * dot(point, self.axis)
                });
                depth.sum::<f32>() > 0.0
            };
            for i in (0..across / 4).rev() {
                let (left, right) = (i, across - 1 - i);
                for (strip, inner, edge) in [(left, left + 1, left), (right, right - 1, right + 1)]
                {
                    if faces[inner] >= 0.0 && is_near(edge) {
                        faces[strip] = faces[strip].max(0.0);
                    }
                }
            }
        }
        let layer_of = |i: usize| {
            let layer = shape.outward + 0.001;
            if faces[i] >= 0.0 { layer } else { -layer }
        };

        let ink = self.ink;
        let edge_ink = if shape.sepal { ink.stem } else { ink.petal };
        let edge_width = |index: usize, inside: bool| {
            let v = (index / row) as f32 / along as f32;
            if shape.sepal {
                smooth((v - 0.13) / 0.10)
            } else {
                lerp(1.45, 0.95, light(index, inside))
            }
        };
        let end = |index: usize, normal: Vec2, width: f32| End {
            at: page[index],
            normal,
            width,
            color: edge_ink,
            alpha: 1.0,
        };
        let is_inside = |j: usize, i: usize| {
            [at(j, i), at(j, i + 1), at(j + 1, i), at(j + 1, i + 1)]
                .iter()
                .map(|&index| normals[index][2])
                .sum::<f32>()
                < 0.0
        };
        let depth_of = |j: usize, i: usize| {
            [at(j, i), at(j, i + 1), at(j + 1, i), at(j + 1, i + 1)]
                .iter()
                .map(|&index| points[index][2])
                .sum::<f32>()
                / 4.0
        };

        // A grid point has one colour on each face; most points need only one of them.
        let mut vertices = vec![[u32::MAX; 2]; points.len()];
        // The direction in which the outline crosses each grid edge, shared by the two cells beside
        // it so that their lines join. Horizontal edges first, then the vertical ones.
        let mut turns = vec![Vec2::ZERO; points.len() * 2];
        let mut turned: Vec<Turn> = Vec::new();
        for i in 0..across {
            let layer = layer_of(i);
            for j in 0..along {
                let corners = [at(j, i), at(j, i + 1), at(j + 1, i + 1), at(j + 1, i)];
                let inside = is_inside(j, i);
                let depth = depth_of(j, i);
                let fill = corners.map(|index| {
                    let known = vertices[index][usize::from(inside)];
                    if known != u32::MAX {
                        return known;
                    }
                    let v = (index / row) as f32 / along as f32;
                    let tone = if shape.sepal {
                        ink.green
                    } else {
                        ink.petal_fill(light(index, inside), v)
                    };
                    let vertex = self.pen.vertex(page[index], color(tone, 1.0));
                    vertices[index][usize::from(inside)] = vertex;
                    vertex
                });
                self.items.push(Item {
                    layer,
                    over: false,
                    depth,
                    piece: Piece::Fill(fill),
                });

                // Where the normal passes through the plane of the page.
                let edges = [
                    (at(j, i), at(j, i + 1), at(j, i)),
                    (at(j, i + 1), at(j + 1, i + 1), points.len() + at(j, i + 1)),
                    (at(j + 1, i), at(j + 1, i + 1), at(j + 1, i)),
                    (at(j, i), at(j + 1, i), points.len() + at(j, i)),
                ];
                let mut crossings = edges.iter().filter_map(|&(a, b, edge)| {
                    let (za, zb) = (normals[a][2], normals[b][2]);
                    (za * zb < 0.0)
                        .then(|| (edge, page[a] + (page[b] - page[a]) * (za / (za - zb))))
                });
                if let (Some(a), Some(b), None) =
                    (crossings.next(), crossings.next(), crossings.next())
                {
                    let direction = (b.1 - a.1).normalized();
                    for edge in [a.0, b.0] {
                        let sum = &mut turns[edge];
                        *sum += if sum.dot(direction) < 0.0 {
                            -direction
                        } else {
                            direction
                        };
                    }
                    turned.push(Turn {
                        cell: (j, i),
                        crossings: [a, b],
                        depth,
                    });
                }
            }
        }

        for Turn {
            cell: (j, i),
            crossings,
            depth,
        } in turned
        {
            let v = (j as f32 + 0.5) / along as f32;
            let fade = if shape.sepal {
                smooth((v - 0.20) / 0.12)
            } else {
                smooth((v - 0.10) / 0.2)
            };
            if fade <= 0.05 {
                continue;
            }
            // Where the petal wraps around the side of the flower.
            let near = &faces[i.saturating_sub(3)..(i + 4).min(across)];
            let wraps = near.iter().any(|&face| face * faces[i] < 0.0);
            let layer = if wraps {
                layer_of(i).abs()
            } else {
                layer_of(i)
            };
            let direction = (crossings[1].1 - crossings[0].1).normalized();
            let width = if shape.sepal {
                1.0
            } else {
                lerp(1.45, 0.95, light(at(j, i), is_inside(j, i)))
            } * fade;
            let [a, b] = crossings.map(|(edge, at)| {
                let joined = turns[edge].normalized();
                let joined = if joined.dot(direction) < 0.0 {
                    -joined
                } else {
                    joined
                };
                End {
                    at,
                    normal: joined.rot90() / joined.dot(direction).max(0.6),
                    width,
                    color: edge_ink,
                    alpha: 1.0,
                }
            });
            self.items.push(Item {
                layer,
                over: true,
                depth,
                piece: Piece::Line(a, b),
            });
        }

        // The free edge: up one side, along the lip and down the other side.
        let rim: Vec<(usize, (usize, usize))> = (0..=along)
            .map(|j| (at(j, 0), (j.saturating_sub(1), 0)))
            .chain((1..=across).map(|i| (at(along, i), (along - 1, i - 1))))
            .chain((0..along).rev().map(|j| (at(j, across), (j, across - 1))))
            .collect();
        let line: Vec<Vec2> = rim.iter().map(|&(index, _)| page[index]).collect();
        let across_line = self::normals(&line);
        for k in 1..rim.len() {
            let (j, i) = rim[k].1;
            let inside = is_inside(j, i);
            let layer = layer_of(i);
            // The lip that has rolled away behind its own petal.
            let hidden = layer < 0.0 && !inside;
            self.items.push(Item {
                layer,
                over: !hidden,
                depth: depth_of(j, i) + if hidden { 0.001 } else { 0.0 },
                piece: Piece::Line(
                    end(
                        rim[k - 1].0,
                        across_line[k - 1],
                        edge_width(rim[k - 1].0, inside),
                    ),
                    end(rim[k].0, across_line[k], edge_width(rim[k].0, inside)),
                ),
            });
        }

        if shape.sepal || shape.outward <= 0.3 {
            return;
        }
        let strength = smooth(ink.rise * 1.4);
        for i in (1..across).filter(|i| i % (across / 6) == 0) {
            let vein: Vec<Vec2> = (0..=along).map(|j| page[at(j, i)]).collect();
            let across_vein = self::normals(&vein);
            for j in 0..along {
                let inside = is_inside(j, i);
                let ends = [j, j + 1].map(|j| {
                    let v = j as f32 / along as f32;
                    let light = light(at(j, i), inside);
                    let width = if ink.light {
                        (1.0 - light) * 1.1
                    } else {
                        light * 0.8
                    };
                    End {
                        at: vein[j],
                        normal: across_vein[j],
                        width: width * (1.0 - smooth((v - 0.55) / 0.4)) * strength,
                        color: mix(ink.petal_fill(light, v), ink.petal, 0.6),
                        alpha: 1.0,
                    }
                });
                if ends.iter().any(|end| end.width > 0.08) {
                    self.items.push(Item {
                        layer: layer_of(i),
                        // Under the contours of the same petal.
                        over: true,
                        depth: depth_of(j, i) - 10.0,
                        piece: Piece::Line(ends[0], ends[1]),
                    });
                }
            }
        }
    }

    fn finish(self) {
        // Sorting the short keys is much cheaper than moving the pieces.
        let mut order: Vec<(f32, bool, f32, u32)> = self
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| (item.layer, item.over, item.depth, index as u32))
            .collect();
        order.sort_unstable_by(|a, b| {
            a.0.total_cmp(&b.0)
                .then(a.1.cmp(&b.1))
                .then(a.2.total_cmp(&b.2))
                .then(a.3.cmp(&b.3))
        });
        for (_, _, _, index) in order {
            match &self.items[index as usize].piece {
                Piece::Fill(corners) => self.pen.quad(*corners),
                Piece::Line(a, b) => self.pen.segment(a, b),
            }
        }
    }
}

fn flower(pen: &mut Pen, ink: &Ink, neck: Vec2, tilt: f32, roll: f32, bloom: f32) {
    let view = View {
        tilt: tilt.sin_cos(),
        roll: roll.sin_cos(),
    };
    let grow = lerp(1.13, 1.0, smooth(bloom / 0.6));
    let (mut left, mut right) = (Vec::new(), Vec::new());
    for (height, radius) in CALYX {
        let [x, y, _] = view.project([0.0, 0.0, height]);
        let middle = neck + vec2(x, y) * grow * HEAD_SCALE;
        let side = vec2(roll.cos(), roll.sin()) * radius * grow * HEAD_SCALE;
        left.push(middle - side);
        right.push(middle + side);
    }
    pen.band(&left, &right, |_| color(ink.green, 1.0));
    pen.line(&left, |_| (1.05, ink.stem, 1.0));
    pen.line(&right, |_| (1.05, ink.stem, 1.0));

    let mut flower = Flower {
        pen,
        ink,
        neck,
        axis: view.project([0.0, 0.0, 1.0]),
        items: Vec::with_capacity(8_000),
    };
    for (shape, points) in petals(bloom, grow, &view) {
        flower.petal(&shape, &points);
    }
    flower.finish();
}

struct Leaflet {
    foot: Vec2,
    angle: f32,
    length: f32,
    width: f32,
    /// How far it arches from its foot to its tip.
    arch: f32,
}

/// A broad leaflet with a drawn-out tip and a toothed edge, folded along its midrib: the half on
/// the `lit` side catches the light.
fn leaflet(pen: &mut Pen, ink: &Ink, shape: &Leaflet, lit: f32, alpha: f32) {
    const TOOTH: usize = 4;
    const STEPS: usize = 6 * TOOTH;
    const VEINS: [usize; 2] = [6, 11];
    const VEIN_RISE: usize = 4;
    let along = |i: usize| i as f32 / STEPS as f32;
    let mut at = shape.foot;
    let mut midrib = vec![at];
    for i in 0..STEPS {
        let heading = shape.angle + shape.arch * (along(i) + 0.5 / STEPS as f32 - 0.5);
        at += vec2(heading.sin(), -heading.cos()) * shape.length / STEPS as f32;
        midrib.push(at);
    }
    for side in [-1.0, 1.0] {
        let is_lit = side == lit;
        let edge: Vec<Vec2> = midrib
            .iter()
            .enumerate()
            .map(|(i, &at)| {
                let t = along(i);
                let heading = shape.angle + shape.arch * (t - 0.5);
                let body = (PI * t.powf(0.74)).sin().max(0.0).powf(0.85);
                let tooth = if (0.1..0.92).contains(&t) {
                    1.08 - 0.11 * (i % TOOTH) as f32 / TOOTH as f32
                } else {
                    1.0
                };
                // The half turned away looks narrower.
                let fold = if is_lit { 1.0 } else { 0.86 };
                let half = shape.width * body * tooth * fold;
                at + vec2(heading.cos(), heading.sin()) * half * side
            })
            .collect();
        let tone = mix(ink.green, ink.stem, if is_lit { 0.24 } else { 0.06 });
        pen.band(&midrib, &edge, |_| color(tone, alpha));
        pen.line(&edge, |_| (0.95, ink.stem, alpha));
        for i in VEINS {
            let end = i + VEIN_RISE;
            let tip = midrib[end] + (edge[end] - midrib[end]) * 0.72;
            let vein = mix(tone, ink.stem, 0.5);
            pen.line(&[midrib[i], tip], |_| (0.43, vein, alpha));
        }
    }
    let rib = mix(ink.green, ink.stem, 0.85);
    pen.line(&midrib[..STEPS], |i| {
        (lerp(0.86, 0.38, along(i)), rib, alpha)
    });
}

struct Leaf {
    /// Where it leaves the stem, from the ring to the flower.
    height: f32,
    side: f32,
    /// From the vertical.
    angle: f32,
    size: f32,
    droop: f32,
}

/// No two alike, below the sepals of the open flower and clear of the ring.
const LEAVES: [Leaf; 2] = [
    Leaf {
        height: 0.38,
        side: -1.0,
        angle: 1.15,
        size: 36.0,
        droop: 0.5,
    },
    Leaf {
        height: 0.27,
        side: 1.0,
        angle: 1.10,
        size: 31.0,
        droop: 0.4,
    },
];

/// A rose leaf: a short arching stalk with a leaflet at its end and a smaller pair behind it.
fn leaf(pen: &mut Pen, ink: &Ink, leaf: &Leaf, root: Vec2, lift: f32, alpha: f32) {
    const STEPS: usize = 16;
    const PAIR: usize = 13;
    let mut stalk = vec![root];
    let (mut at, mut angle) = (root, leaf.side * (leaf.angle - lift));
    let mut pair = (root, angle);
    for i in 1..=STEPS {
        angle += leaf.side * leaf.droop / STEPS as f32;
        at += vec2(angle.sin(), -angle.cos()) * leaf.size * 0.46 / STEPS as f32;
        stalk.push(at);
        if i == PAIR {
            pair = (at, angle);
        }
    }
    // The light comes from the upper left.
    let lit = -leaf.side;
    for turn in [-1.0, 1.0] {
        let shape = Leaflet {
            foot: pair.0,
            angle: pair.1 + turn * 1.05,
            length: leaf.size * 0.40,
            width: leaf.size * 0.12,
            arch: -turn * 0.35,
        };
        leaflet(pen, ink, &shape, lit, alpha);
    }
    pen.line(&stalk, |i| {
        (lerp(1.5, 1.0, i as f32 / STEPS as f32), ink.stem, alpha)
    });
    let shape = Leaflet {
        foot: at,
        angle,
        length: leaf.size * 0.62,
        width: leaf.size * 0.19,
        arch: leaf.side * 0.45,
    };
    leaflet(pen, ink, &shape, lit, alpha);
}

/// The ring turns inwards at the foot and becomes the two sides of the stem, until it closes.
fn ring(pen: &mut Pen, ink: &Ink, gate: f32, foot: [Vec2; 2], alpha: f32) {
    const ARC_STEPS: usize = 72;
    const FOOT_STEPS: usize = 12;
    let reach = lerp(13.0, 2.0, gate).to_radians();
    for (side, foot) in [-1.0, 1.0].into_iter().zip(foot) {
        let mut line: Vec<Vec2> = (0..=ARC_STEPS)
            .map(|i| {
                let angle = PI + (reach - PI) * i as f32 / ARC_STEPS as f32;
                vec2(side * angle.sin(), angle.cos()) * RING_RADIUS
            })
            .collect();
        let start = line[ARC_STEPS];
        let along = vec2(-side * reach.cos(), reach.sin()) * RING_RADIUS * reach * 0.72;
        let end = vec2(0.0, RING_RADIUS) * gate + foot * (1.0 - gate);
        let controls = [
            start,
            start + along,
            vec2(end.x, lerp(RING_RADIUS, end.y, 0.25)),
            end,
        ];
        for i in 1..=FOOT_STEPS {
            let t = i as f32 / FOOT_STEPS as f32;
            let m = 1.0 - t;
            line.push(
                controls[0] * m * m * m
                    + controls[1] * 3.0 * m * m * t
                    + controls[2] * 3.0 * m * t * t
                    + controls[3] * t * t * t,
            );
        }
        pen.line(&line, |_| (ink.ring_width, ink.ring, alpha));
    }
}

/// The centre line of the stem from the ring to the flower, and the way it points at the top.
fn stem_line(tilt: f32, lift: f32) -> (Vec<Vec2>, f32) {
    let mut at = vec2(0.0, RING_RADIUS - lift);
    let mut line = vec![at];
    let mut angle = 0.0;
    for i in 0..STEM_STEPS {
        let s = (i as f32 + 0.5) / STEM_STEPS as f32;
        angle = keyed(s, &[(0.0, 0.0), (0.25, 6.0), (0.75, -6.0), (1.0, 0.0)]).to_radians();
        // The neck leans to the viewer together with the flower.
        let length =
            STEM_LENGTH / STEM_STEPS as f32 * lerp(1.0, tilt.cos(), smooth((s - 0.6) / 0.4));
        at += vec2(angle.sin(), -angle.cos()) * length;
        line.push(at);
    }
    (line, angle)
}

/// Draws the plant around `center`. `wave` is the position of the sap waves, `pixel` the size of a
/// physical pixel in points.
pub(crate) fn paint(
    pose: &RosePose,
    wave: f64,
    hover: f32,
    palette: &Palette,
    center: Pos2,
    pixel: f32,
) -> Mesh {
    let ink = Ink::new(palette, pose, hover);
    let mut pen = Pen {
        mesh: Mesh::default(),
        center,
        pixel,
    };
    let awake = (1.0 - pose.dormant).clamp(0.0, 1.0);
    let gate = smooth(pose.gate);
    // The bud loosens a little under the pointer.
    let bloom = pose.bloom.clamp(0.0, 1.0) + 0.05 * hover * awake * (1.0 - pose.bloom).max(0.0);
    let tilt = keyed(bloom, &[(0.0, 12.0), (0.3, 18.0), (0.8, 37.0), (1.0, 42.0)]).to_radians();
    let (line, roll) = stem_line(tilt, STEM_LIFT * gate);

    // The stem is a tube. Cut off from the ring, it gets a rounded foot of its own.
    let cut = STEM_FOOT as f32 - 4.0 * gate;
    let first = (cut as usize).min(STEM_FOOT);
    let mut tube = vec![line[first] + (line[first + 1] - line[first]) * (cut - first as f32)];
    tube.extend_from_slice(&line[first + 1..]);
    let half_width = |i: usize| {
        lerp(2.7, 2.1, i as f32 / tube.len() as f32)
            * lerp(1.0, smooth((i as f32 + 1.2) / 3.0), gate)
    };
    // Going up, the normals of the stem point to the left of the page.
    let sides = normals(&tube);
    let left: Vec<Vec2> = tube
        .iter()
        .zip(&sides)
        .enumerate()
        .map(|(i, (&at, &side))| at + side * half_width(i))
        .collect();
    let right: Vec<Vec2> = tube
        .iter()
        .zip(&sides)
        .enumerate()
        .map(|(i, (&at, &side))| at - side * half_width(i))
        .collect();

    if awake > 0.0 {
        ring(&mut pen, &ink, gate, [left[0], right[0]], awake);
        for shape in &LEAVES {
            let z = shape.height * STEM_STEPS as f32;
            let i = z as usize;
            let root = line[i] + (line[i + 1] - line[i]) * (z - i as f32);
            leaf(&mut pen, &ink, shape, root, 0.40 * gate, awake);
        }
    }
    if pose.dormant > 0.0 {
        for (i, side) in [(17, -1.0), (23, 1.0)] {
            let at = line[i];
            let thorn = [
                at + vec2(side * 2.2, 2.4),
                at + vec2(side * 6.4, -1.6),
                at + vec2(side * 2.2, -1.4),
            ];
            pen.line(&thorn, |_| (1.0, ink.stem, pose.dormant));
        }
    }

    // Without the ring the stem fades out below.
    let foot_alpha = |i: usize| lerp(1.0, smooth(i as f32 / 12.0), pose.dormant);
    pen.band(&left, &right, |i| {
        let rise = lerp(smooth(i as f32 / 8.0), 1.0, gate);
        color(ink.green, rise * foot_alpha(i))
    });
    if pose.level > 0.0 {
        pen.line(&line, |i| {
            let t = i as f32 / line.len() as f32;
            let filled = smooth((pose.level * 1.2 - t) / 0.12) * smooth(t / 0.12);
            let crest = (TAU * (t * 0.8 - wave as f32)).cos().max(0.0).powi(4);
            let pulse = 1.0 - pose.live.clamp(0.0, 1.0) * 0.72 * (1.0 - crest);
            let inside = if (i as f32) < cut { 1.0 - gate } else { 1.0 };
            (2.4, ink.sap, filled * pulse * inside)
        });
    }
    if gate > 0.5 {
        pen.line(&[left[0], right[0]], |_| (1.05, ink.stem, gate * 2.0 - 1.0));
    }
    let foot = mix(ink.ring, ink.stem, gate.max(pose.dormant));
    for wall in [&left, &right] {
        pen.line(wall, |i| {
            let blend = (i as f32 - 0.5) / 9.0;
            (1.05, mix(foot, ink.stem, blend), foot_alpha(i))
        });
    }

    flower(&mut pen, &ink, line[STEM_STEPS], tilt, roll, bloom.min(1.0));
    pen.mesh
}

#[cfg(test)]
mod tests {
    use super::super::rose_model::{RoseMotion, RosePhase};
    use super::*;

    const PHASES: [RosePhase; 5] = [
        RosePhase::Bud,
        RosePhase::Opening,
        RosePhase::Bloom,
        RosePhase::Blocked,
        RosePhase::Unavailable,
    ];

    fn plant(pose: &RosePose, hover: f32) -> Mesh {
        paint(pose, 0.3, hover, &Palette::ROSE_PINE, Pos2::ZERO, 1.0)
    }

    fn visible_reach(mesh: &Mesh) -> f32 {
        mesh.vertices
            .iter()
            .filter(|vertex| vertex.color.a() > 0)
            .map(|vertex| vertex.pos.to_vec2().length())
            .fold(0.0, f32::max)
    }

    #[test]
    fn every_moment_is_a_valid_drawing_inside_the_ring() {
        for from in PHASES {
            for to in PHASES {
                let mut motion = RoseMotion::settled(from, 0.0);
                for frame in 0..8 {
                    let mesh = plant(&motion.pose, frame as f32 / 7.0);
                    assert!(mesh.is_valid());
                    assert!(mesh.vertices.iter().all(|vertex| vertex.pos.is_finite()));
                    assert!(
                        visible_reach(&mesh) <= RING_RADIUS + 2.0,
                        "{from:?} -> {to:?}, frame {frame}"
                    );
                    motion.step(f64::from(frame + 1) * 0.2, to, false);
                }
            }
        }
    }

    #[test]
    fn an_outer_petal_never_cuts_through_an_inner_one() {
        // The page seen along the axis leaves the points as they are in the flower.
        let view = View {
            tilt: (0.0, 1.0),
            roll: (0.0, 1.0),
        };
        for step in 0..=20 {
            let bloom = step as f32 / 20.0;
            let mut nest = Nest::new();
            for (shape, points) in petals(bloom, 1.0, &view) {
                let points: Vec<Vec3> = points.iter().map(|&[x, y, z]| [x, z, -y]).collect();
                for &point in &points {
                    let (around, away, lean) = Nest::polar(point);
                    // Close to the foot the petals grow together.
                    if away > 0.3 {
                        let held = nest.lean_at(around, away);
                        assert!(lean > held, "bloom {bloom}, petal {}", shape.outward);
                    }
                }
                nest.place(&points);
            }
        }
    }

    #[test]
    fn the_ring_is_whole_only_when_traffic_is_blocked() {
        let at_the_foot = |phase| {
            plant(&RosePose::at_rest(phase), 0.0)
                .vertices
                .iter()
                .any(|vertex| {
                    vertex.color.a() > 200
                        && vertex.pos.x.abs() < 0.5
                        && (vertex.pos.y - RING_RADIUS).abs() < 1.5
                })
        };
        assert!(at_the_foot(RosePhase::Blocked));
        for phase in [RosePhase::Bud, RosePhase::Unavailable] {
            assert!(!at_the_foot(phase), "{phase:?}");
        }
    }

    #[test]
    fn a_thin_line_fades_instead_of_vanishing() {
        let mut pen = Pen {
            mesh: Mesh::default(),
            center: Pos2::ZERO,
            pixel: 1.0,
        };
        pen.line(&[Vec2::ZERO, vec2(4.0, 0.0)], |_| (0.5, [255.0; 3], 1.0));
        let strongest = pen.mesh.vertices.iter().map(|v| v.color.a()).max();
        assert_eq!(strongest, Some(128));
    }
}
