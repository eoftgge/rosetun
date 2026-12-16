use std::sync::OnceLock;

use eframe::egui::{Pos2, Vec2, vec2};

use crate::rose_shape::PETALS;

pub(crate) const RING_RADIUS: f32 = 84.0;
pub(crate) const ROSE_SCALE: f32 = 0.72;
pub(crate) const LOGO_UNIT_RADIUS: f32 = 24.5;
pub(crate) const FOCUS_RING_OFFSET: f32 = 4.0;

pub(crate) const HOVER_SECONDS: f64 = 0.18;
pub(crate) const PRESS_SECONDS: f64 = 0.08;
pub(crate) const AWAKEN_SECONDS: f64 = 0.85;
pub(crate) const BLOOM_SECONDS: f64 = 0.72;
pub(crate) const FULL_BLOOM_SECONDS: f64 = 1.05;
pub(crate) const COLLAPSE_SECONDS: f64 = 0.68;

pub(crate) const AWAKEN_WAVE_PERIOD_SECONDS: f64 = 3.0;
pub(crate) const ORBIT_PERIOD_SECONDS: f64 = 2.1;
pub(crate) const ORBIT_SWEEP_RAD: f32 = 1.85;

pub(crate) const PETAL_COUNT: usize = 10;

/// Value of `fill_wave` at which every tier of the rose is 100% filled.
pub(crate) const FULL_FILL_WAVE: f32 = 1.0;

/// Intermediate partial fill plateau held while connecting until `Connected` arrives:
/// core and inner bud are filled, middle petals breathe near full, outer petals stay outlined.
pub(crate) const AWAKENING_FILL_WAVE: f32 = 0.60;

// Sequential fill intervals `[start, end]` on `0.0..=1.0` from inner bud outward by tier:
// 0 = core, 1 = inner bud, 2 = middle petals, 3 = outer petals.
const TIER_FILL_RANGES: [(f32, f32); 4] = [(0.00, 0.28), (0.12, 0.42), (0.34, 0.68), (0.64, 1.00)];

// Anatomical tier per SVG petal index: 0 = core, 1 = inner cup, 2 = middle, 3 = outer.
pub(crate) const PETAL_TIER: [usize; PETAL_COUNT] = [3, 3, 3, 2, 2, 1, 2, 0, 3, 3];

// Normalized [r_min, r_max] radial bounds from (24, 24) / LOGO_UNIT_RADIUS.
pub(crate) const PETAL_RADIAL: [(f32, f32); PETAL_COUNT] = [
    (0.665, 0.906),
    (0.637, 0.971),
    (0.629, 0.914),
    (0.265, 0.629),
    (0.302, 0.637),
    (0.086, 0.233),
    (0.331, 0.669),
    (0.016, 0.167),
    (0.714, 0.988),
    (0.604, 0.935),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RosePhase {
    /// Disconnected: dormant outlined original rose, ready for interaction.
    Bud,
    /// Connecting / Reconnecting: Awakening with soft center-outward color fill.
    Opening,
    /// Connected: full original Rosetun rose in Bloom.
    Bloom,
    /// FailedProtected: error-tinted outlined rose, never bloomed.
    Blocked,
    /// Helper unavailable: muted disabled outlined rose.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RoseState {
    /// Spatial radial fill front from center outward (`0.0` = Dormant,
    /// `AWAKENING_FILL_WAVE` = Connecting plateau, `FULL_FILL_WAVE` = full Bloom).
    pub(crate) fill_wave: f32,
    /// Soft orbital indicator intensity along the outer ring while connecting.
    pub(crate) orbit: f32,
    /// Semantic error tint weight (`Blocked`).
    pub(crate) error: f32,
    /// Disabled / unavailable weight (`Unavailable`).
    pub(crate) unavailable: f32,
}

impl RoseState {
    pub(crate) fn for_phase(phase: RosePhase) -> Self {
        match phase {
            RosePhase::Bud => Self {
                fill_wave: 0.0,
                orbit: 0.0,
                error: 0.0,
                unavailable: 0.0,
            },
            RosePhase::Opening => Self {
                fill_wave: AWAKENING_FILL_WAVE,
                orbit: 1.0,
                error: 0.0,
                unavailable: 0.0,
            },
            RosePhase::Bloom => Self {
                fill_wave: FULL_FILL_WAVE,
                orbit: 0.0,
                error: 0.0,
                unavailable: 0.0,
            },
            RosePhase::Blocked => Self {
                fill_wave: 0.0,
                orbit: 0.0,
                error: 1.0,
                unavailable: 0.0,
            },
            RosePhase::Unavailable => Self {
                fill_wave: 0.0,
                orbit: 0.0,
                error: 0.0,
                unavailable: 1.0,
            },
        }
    }

    /// Normalized overall fill level in `0.0..=1.0`.
    pub(crate) fn bloom_level(&self) -> f32 {
        (self.fill_wave / FULL_FILL_WAVE).clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransitionKind {
    Awaken,
    Bloom,
    Collapse,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RoseAnimation {
    pub(crate) from: RoseState,
    pub(crate) to: RoseState,
    pub(crate) started: f64,
    kind: TransitionKind,
}

impl RoseAnimation {
    pub(crate) fn settled(phase: RosePhase, now: f64) -> Self {
        let state = RoseState::for_phase(phase);
        Self {
            from: state,
            to: state,
            started: now,
            kind: TransitionKind::Collapse,
        }
    }

    pub(crate) fn start(from: RoseState, target_phase: RosePhase, now: f64) -> Self {
        let to = RoseState::for_phase(target_phase);
        let kind = match target_phase {
            RosePhase::Bloom => TransitionKind::Bloom,
            RosePhase::Opening => {
                if to.fill_wave >= from.fill_wave {
                    TransitionKind::Awaken
                } else {
                    TransitionKind::Collapse
                }
            }
            RosePhase::Bud | RosePhase::Blocked | RosePhase::Unavailable => {
                TransitionKind::Collapse
            }
        };
        Self {
            from,
            to,
            started: now,
            kind,
        }
    }

    pub(crate) fn duration(&self) -> f64 {
        match self.kind {
            TransitionKind::Awaken => AWAKEN_SECONDS,
            TransitionKind::Bloom => {
                // Keep tier-by-tier pacing consistent even when a tunnel connects almost instantly.
                let span = (self.to.fill_wave - self.from.fill_wave).abs() as f64;
                let extra = ((span - 0.4) / 0.6).clamp(0.0, 1.0);
                BLOOM_SECONDS + (FULL_BLOOM_SECONDS - BLOOM_SECONDS) * extra
            }
            TransitionKind::Collapse => COLLAPSE_SECONDS,
        }
    }

    pub(crate) fn is_active(&self, now: f64, reduce_motion: bool) -> bool {
        !reduce_motion && now - self.started < self.duration() && self.from != self.to
    }

    pub(crate) fn visible(&self, now: f64, reduce_motion: bool) -> RoseState {
        let duration = self.duration();
        if reduce_motion || now - self.started >= duration {
            return self.to;
        }
        let elapsed = (now - self.started).max(0.0);
        let t = smooth((elapsed / duration).clamp(0.0, 1.0) as f32);
        RoseState {
            fill_wave: lerp(self.from.fill_wave, self.to.fill_wave, t),
            orbit: lerp(self.from.orbit, self.to.orbit, t),
            error: lerp(self.from.error, self.to.error, t),
            unavailable: lerp(self.from.unavailable, self.to.unavailable, t),
        }
    }

    pub(crate) fn displayed(&self, now: f64, reduce_motion: bool, phase: RosePhase) -> RoseState {
        let mut state = self.visible(now, reduce_motion);
        if !reduce_motion && phase == RosePhase::Opening && state.orbit > 0.01 {
            // Subtle cyclic wave while connecting takes a long time; never finishes bloom.
            let cycle = (0.5
                - 0.5 * (std::f64::consts::TAU * now / AWAKEN_WAVE_PERIOD_SECONDS).cos())
                as f32;
            state.fill_wave = (state.fill_wave + 0.07 * (cycle - 0.5) * state.orbit)
                .clamp(0.0, FULL_FILL_WAVE * 0.72);
        }
        state
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RoseInteraction {
    pub(crate) hover: f32,
    pub(crate) press: f32,
    pub(crate) last_time: f64,
}

impl RoseInteraction {
    pub(crate) fn new(now: f64) -> Self {
        Self {
            hover: 0.0,
            press: 0.0,
            last_time: now,
        }
    }

    pub(crate) fn step(
        &mut self,
        now: f64,
        hovered: bool,
        pressed: bool,
        reduce_motion: bool,
    ) -> bool {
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

pub(crate) fn smooth(value: f32) -> f32 {
    let x = value.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

pub(crate) fn ease_out_cubic(t: f32) -> f32 {
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

pub(crate) fn lerp(start: f32, end: f32, t: f32) -> f32 {
    start + (end - start) * t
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

pub(crate) fn local_radial(petal_index: usize, p: Vec2) -> f32 {
    let (r_min, r_max) = PETAL_RADIAL[petal_index];
    ((p.length() - r_min) / (r_max - r_min).max(0.01)).clamp(0.0, 1.0)
}

/// Whole-tier fill factor in `0.0..=1.0` spreading from the central bud (`tier 0`)
/// outward to the outer petals (`tier 3`) so each petal fills as a single anatomical piece.
pub(crate) fn tier_fill(tier: usize, fill_wave: f32) -> f32 {
    if fill_wave <= 0.001 {
        return 0.0;
    }
    let (start, end) = TIER_FILL_RANGES[tier.min(TIER_FILL_RANGES.len() - 1)];
    smooth(((fill_wave - start) / (end - start)).clamp(0.0, 1.0))
}

pub(crate) struct StaticPetal {
    pub(crate) norm: Vec<Vec2>,
    pub(crate) outward: Vec<Vec2>,
    pub(crate) triangles: Vec<[u32; 3]>,
}

/// Precomputed original Rosetun logo petals in normalized `[-1, 1]` coordinates,
/// triangulated once for fast, crisp, DPI-independent vector rendering.
pub(crate) fn static_petals() -> &'static [StaticPetal; PETAL_COUNT] {
    static CACHE: OnceLock<[StaticPetal; PETAL_COUNT]> = OnceLock::new();
    CACHE.get_or_init(|| {
        std::array::from_fn(|index| {
            let path = PETALS[index];
            let n = path.len();
            let norm: Vec<Vec2> = path
                .iter()
                .map(|&(x, y)| (vec2(x, y) - Vec2::splat(24.0)) / LOGO_UNIT_RADIUS)
                .collect();
            let pts: Vec<Pos2> = norm.iter().map(|&v| Pos2::new(v.x, v.y)).collect();
            let mut area2 = 0.0_f32;
            for i in 0..n {
                let a = norm[i];
                let b = norm[(i + 1) % n];
                area2 += a.x * b.y - b.x * a.y;
            }
            let sign = if area2 >= 0.0 { 1.0 } else { -1.0 };
            let outward = (0..n)
                .map(|i| {
                    let prev = norm[(i + n - 1) % n];
                    let curr = norm[i];
                    let next = norm[(i + 1) % n];
                    let e_prev = (curr - prev).normalized();
                    let e_next = (next - curr).normalized();
                    let n_prev = vec2(e_prev.y, -e_prev.x) * sign;
                    let n_next = vec2(e_next.y, -e_next.x) * sign;
                    let sum = n_prev + n_next;
                    if sum.length_sq() > 1e-6 {
                        let bisector = sum.normalized();
                        // Clamp miter length so acute petal tips never spike or fold over.
                        let denom = bisector.dot(n_prev).max(0.5);
                        bisector / denom
                    } else if n_prev.length_sq() > 0.0 {
                        n_prev
                    } else {
                        n_next
                    }
                })
                .collect();
            let triangles = triangulate_polygon(&pts);
            StaticPetal {
                norm,
                outward,
                triangles,
            }
        })
    })
}

fn triangulate_polygon(pts: &[Pos2]) -> Vec<[u32; 3]> {
    let n = pts.len();
    if n < 3 {
        return Vec::new();
    }
    let mut area2 = 0.0_f32;
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        area2 += a.x * b.y - b.x * a.y;
    }
    let ccw = area2 > 0.0;
    let mut indices: Vec<usize> = (0..n).collect();
    if !ccw {
        indices.reverse();
    }

    let mut tris = Vec::with_capacity(n - 2);
    while indices.len() > 3 {
        let m = indices.len();
        let mut best: Option<(usize, f32)> = None;
        for i in 0..m {
            let prev = indices[(i + m - 1) % m];
            let curr = indices[i];
            let next = indices[(i + 1) % m];
            let (a, b, c) = (pts[prev], pts[curr], pts[next]);
            let cross = (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
            if cross > 1e-7 && !any_point_in_triangle(pts, &indices, [prev, curr, next]) {
                // Favor well-shaped triangles over long slivers to prevent gradient creases.
                let perim = a.distance(b) + b.distance(c) + c.distance(a);
                let quality = cross / (perim * perim).max(1e-9);
                if best.is_none_or(|(_, q)| quality > q) {
                    best = Some((i, quality));
                }
            }
        }
        if let Some((i, _)) = best {
            let prev = indices[(i + m - 1) % m];
            let curr = indices[i];
            let next = indices[(i + 1) % m];
            tris.push([prev as u32, curr as u32, next as u32]);
            indices.remove(i);
            continue;
        }
        // Fallback: drop a collinear/nearly-flat ear so acute tips never leave a hole.
        let mut dropped = false;
        for i in 0..m {
            let prev = indices[(i + m - 1) % m];
            let curr = indices[i];
            let next = indices[(i + 1) % m];
            let (a, b, c) = (pts[prev], pts[curr], pts[next]);
            let cross = (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
            if cross >= -1e-6 && !any_point_in_triangle(pts, &indices, [prev, curr, next]) {
                if cross > 0.0 {
                    tris.push([prev as u32, curr as u32, next as u32]);
                }
                indices.remove(i);
                dropped = true;
                break;
            }
        }
        if !dropped {
            break;
        }
    }
    if indices.len() == 3 {
        tris.push([indices[0] as u32, indices[1] as u32, indices[2] as u32]);
    }
    tris
}

fn any_point_in_triangle(pts: &[Pos2], indices: &[usize], [ia, ib, ic]: [usize; 3]) -> bool {
    let (a, b, c) = (pts[ia], pts[ib], pts[ic]);
    for &idx in indices {
        if idx == ia || idx == ib || idx == ic {
            continue;
        }
        let p = pts[idx];
        let c1 = (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x);
        let c2 = (c.x - b.x) * (p.y - b.y) - (c.y - b.y) * (p.x - b.x);
        let c3 = (a.x - c.x) * (p.y - c.y) - (a.y - c.y) * (p.x - c.x);
        if c1 >= -1e-6 && c2 >= -1e-6 && c3 >= -1e-6 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_ten_original_petals_precompute_clean_triangles() {
        let petals = static_petals();
        for (idx, petal) in petals.iter().enumerate() {
            assert_eq!(petal.norm.len(), PETALS[idx].len());
            assert!(petal.triangles.len() >= petal.norm.len() - 4);
            let n = petal.norm.len();
            let poly_area = (0..n)
                .map(|i| {
                    let a = petal.norm[i];
                    let b = petal.norm[(i + 1) % n];
                    a.x * b.y - b.x * a.y
                })
                .sum::<f32>()
                .abs()
                * 0.5;
            let tri_area: f32 = petal
                .triangles
                .iter()
                .map(|&[ia, ib, ic]| {
                    let (a, b, c) = (
                        petal.norm[ia as usize],
                        petal.norm[ib as usize],
                        petal.norm[ic as usize],
                    );
                    ((b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x)).abs() * 0.5
                })
                .sum();
            assert!(
                (tri_area - poly_area).abs() < 1e-4,
                "petal {idx} triangulation area mismatch: tri={tri_area} poly={poly_area}"
            );
        }
    }

    #[test]
    fn fill_wave_spreads_from_bud_tiers_to_outer_and_completes_at_bloom() {
        assert_eq!(tier_fill(0, 0.0), 0.0);
        assert_eq!(tier_fill(3, 0.0), 0.0);

        assert_eq!(tier_fill(0, AWAKENING_FILL_WAVE), 1.0);
        assert_eq!(tier_fill(1, AWAKENING_FILL_WAVE), 1.0);
        assert!(tier_fill(2, AWAKENING_FILL_WAVE) > 0.75);
        assert_eq!(tier_fill(3, AWAKENING_FILL_WAVE), 0.0);

        for tier in 0..4 {
            assert_eq!(tier_fill(tier, FULL_FILL_WAVE), 1.0);
        }
    }

    #[test]
    fn connecting_holds_partial_fill_and_blocked_stays_unfilled() {
        let opening = RoseState::for_phase(RosePhase::Opening);
        assert!(opening.bloom_level() > 0.30 && opening.bloom_level() < 0.65);
        assert_eq!(opening.orbit, 1.0);

        let blocked = RoseState::for_phase(RosePhase::Blocked);
        assert_eq!(blocked.fill_wave, 0.0);
        assert_eq!(blocked.error, 1.0);
    }
}
