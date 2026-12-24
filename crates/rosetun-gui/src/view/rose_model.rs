use std::f64::consts::TAU;

pub(crate) const RING_RADIUS: f32 = 84.0;
pub(crate) const FOCUS_RING_OFFSET: f32 = 4.0;

const HOVER_SECONDS: f64 = 0.18;
/// One wave of sap climbs the stem in this time while connecting.
const SAP_WAVE_SECONDS: f64 = 2.8;
/// The still picture of `Opening` shows the sap at this point of its wave.
const STILL_SAP_WAVE: f64 = 0.55;
/// The wave reaches the flower at this point and swells the bud.
const SAP_ARRIVES: f64 = 0.90;

const STEP_SECONDS: f64 = 0.01;
/// After a longer pause the springs have settled anyway.
const MAX_CATCH_UP_SECONDS: f64 = 4.0;
const SETTLED: f32 = 0.002;
const SETTLED_SPEED: f32 = 0.01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RosePhase {
    /// Disconnected: a closed bud in line only, the stem is an open and empty passage.
    Bud,
    /// Connecting / Reconnecting: sap climbs the stem, colours the bud and loosens it.
    Opening,
    /// Connected: the stem is full, the rose is open.
    Bloom,
    /// FailedProtected: the ring has closed, the stem let go of it, the bud keeps its colour.
    Blocked,
    /// Helper unavailable: a grey bud without the ring.
    Unavailable,
}

/// What the plant looks like. The whole drawing follows from these numbers.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct RosePose {
    /// 0 the ring runs into the stem, 1 it is closed and the stem stands apart from it.
    pub(crate) gate: f32,
    /// How far the sap has climbed the stem.
    pub(crate) level: f32,
    /// How far the colour has risen in the petals.
    pub(crate) colour: f32,
    /// 0 a closed bud, 0.8 the open rose.
    pub(crate) bloom: f32,
    /// Strength of the waves in the sap.
    pub(crate) live: f32,
    /// Error colour of the ring.
    pub(crate) alarm: f32,
    /// Grey, without the ring and the leaves.
    pub(crate) dormant: f32,
}

/// Speeds of the springs, in the order of `RosePose::values`.
const SPEEDS: [f32; 7] = [7.0, 8.0, 3.6, 3.1, 3.5, 6.0, 5.0];

impl RosePose {
    fn values(self) -> [f32; 7] {
        [
            self.gate,
            self.level,
            self.colour,
            self.bloom,
            self.live,
            self.alarm,
            self.dormant,
        ]
    }

    fn from_values(values: [f32; 7]) -> Self {
        let [gate, level, colour, bloom, live, alarm, dormant] = values;
        Self {
            gate,
            level,
            colour,
            bloom,
            live,
            alarm,
            dormant,
        }
    }

    /// Where the plant comes to rest.
    pub(crate) fn at_rest(phase: RosePhase) -> Self {
        let still = Self::default();
        match phase {
            RosePhase::Bud => still,
            RosePhase::Opening => Self {
                level: 1.0,
                colour: 0.5,
                bloom: 0.28,
                live: 1.0,
                ..still
            },
            RosePhase::Bloom => Self {
                level: 1.0,
                colour: 1.0,
                bloom: 0.8,
                ..still
            },
            RosePhase::Blocked => Self {
                gate: 1.0,
                colour: 0.95,
                bloom: 0.12,
                alarm: 1.0,
                ..still
            },
            RosePhase::Unavailable => Self {
                dormant: 1.0,
                ..still
            },
        }
    }

    /// Where the plant is heading from its present shape. The causes keep their order: sap in the
    /// stem, then colour, then opening; and a flower closes only as its colour leaves it.
    fn heading(self, phase: RosePhase, wave: f64) -> Self {
        let mut goal = Self::at_rest(phase);
        match phase {
            RosePhase::Opening | RosePhase::Bloom => {
                let sap = goal.colour;
                goal.colour = (sap * smooth(self.level * 1.1)).max(self.colour.min(sap));
                goal.bloom *= smooth(self.colour / sap * 1.35);
                if phase == RosePhase::Opening {
                    let swell = (0.5 + 0.5 * (TAU * (wave - SAP_ARRIVES)).cos()) as f32;
                    goal.colour += 0.10 * swell;
                    goal.bloom += 0.035 * swell;
                }
            }
            RosePhase::Bud | RosePhase::Unavailable => {
                let held = smooth((self.colour - 0.35) / 0.6) * 0.8;
                goal.bloom = goal.bloom.max(self.bloom.min(held));
            }
            RosePhase::Blocked => {}
        }
        goal
    }
}

/// The plant in motion: critically damped springs, so any change can interrupt any other.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RoseMotion {
    pub(crate) pose: RosePose,
    speed: [f32; 7],
    /// Position in the waves of sap, in waves.
    pub(crate) wave: f64,
    last_time: f64,
}

impl RoseMotion {
    pub(crate) fn settled(phase: RosePhase, now: f64) -> Self {
        Self {
            pose: RosePose::at_rest(phase),
            speed: [0.0; 7],
            wave: STILL_SAP_WAVE,
            last_time: now,
        }
    }

    /// Moves on to `now`; returns whether the plant is still moving.
    pub(crate) fn step(&mut self, now: f64, phase: RosePhase, reduce_motion: bool) -> bool {
        if reduce_motion {
            *self = Self::settled(phase, now);
            return false;
        }
        let elapsed = (now - self.last_time).clamp(0.0, MAX_CATCH_UP_SECONDS);
        self.last_time = now;
        let steps = (elapsed / STEP_SECONDS).ceil();
        for _ in 0..steps as usize {
            self.advance(elapsed / steps, phase);
        }
        if phase == RosePhase::Opening {
            return true;
        }
        let rest = RosePose::at_rest(phase);
        let at_rest = self
            .pose
            .values()
            .into_iter()
            .zip(rest.values())
            .all(|(value, goal)| (value - goal).abs() < SETTLED)
            && self.speed.iter().all(|speed| speed.abs() < SETTLED_SPEED);
        if at_rest {
            self.pose = rest;
            self.speed = [0.0; 7];
            // The next connection starts with the sap at the foot of the stem.
            self.wave = 0.0;
        }
        !at_rest
    }

    fn advance(&mut self, seconds: f64, phase: RosePhase) {
        if phase == RosePhase::Opening || self.pose.live > 0.01 {
            self.wave = (self.wave + seconds / SAP_WAVE_SECONDS).fract();
        }
        let goal = self.pose.heading(phase, self.wave).values();
        let mut values = self.pose.values();
        let dt = seconds as f32;
        for (((value, speed), goal), omega) in
            values.iter_mut().zip(&mut self.speed).zip(goal).zip(SPEEDS)
        {
            *speed += (omega * omega * (goal - *value) - 2.0 * omega * *speed) * dt;
            *value += *speed * dt;
        }
        self.pose = RosePose::from_values(values);
    }
}

/// The eased hover of the button, `0.0..=1.0`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RoseHover {
    pub(crate) level: f32,
    last_time: f64,
}

impl RoseHover {
    pub(crate) fn new(now: f64) -> Self {
        Self {
            level: 0.0,
            last_time: now,
        }
    }

    /// Returns whether the hover is still changing.
    pub(crate) fn step(&mut self, now: f64, hovered: bool, reduce_motion: bool) -> bool {
        let target = if hovered { 1.0 } else { 0.0 };
        let elapsed = (now - self.last_time).clamp(0.0, 0.1);
        self.last_time = now;
        if reduce_motion {
            self.level = target;
            return false;
        }
        let change = (elapsed / HOVER_SECONDS) as f32;
        self.level += (target - self.level).clamp(-change, change);
        self.level != target
    }
}

pub(crate) fn smooth(value: f32) -> f32 {
    let x = value.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

pub(crate) fn lerp(start: f32, end: f32, t: f32) -> f32 {
    start + (end - start) * t
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHASES: [RosePhase; 5] = [
        RosePhase::Bud,
        RosePhase::Opening,
        RosePhase::Bloom,
        RosePhase::Blocked,
        RosePhase::Unavailable,
    ];
    const FRAME: f64 = 1.0 / 60.0;

    fn run(motion: &mut RoseMotion, from: f64, seconds: f64, phase: RosePhase) -> f64 {
        let mut now = from;
        while now < from + seconds {
            now += FRAME;
            motion.step(now, phase, false);
        }
        now
    }

    #[test]
    fn every_change_of_state_settles_exactly_and_stops() {
        for from in PHASES {
            for to in PHASES {
                if to == RosePhase::Opening {
                    continue;
                }
                let mut motion = RoseMotion::settled(from, 0.0);
                let now = run(&mut motion, 0.0, 5.0, to);
                assert_eq!(motion.pose, RosePose::at_rest(to), "{from:?} -> {to:?}");
                assert!(!motion.step(now + FRAME, to, false));
            }
        }
    }

    #[test]
    fn interrupted_motion_goes_on_without_a_jump() {
        let mut motion = RoseMotion::settled(RosePhase::Bud, 0.0);
        let mut now = 0.0;
        for (phase, seconds) in [
            (RosePhase::Opening, 0.3),
            (RosePhase::Bloom, 0.4),
            (RosePhase::Blocked, 0.2),
            (RosePhase::Opening, 0.5),
            (RosePhase::Bud, 0.1),
            (RosePhase::Unavailable, 0.2),
            (RosePhase::Bloom, 1.0),
        ] {
            let end = now + seconds;
            while now < end {
                now += FRAME;
                let before = motion.pose.values();
                motion.step(now, phase, false);
                for (old, new) in before.into_iter().zip(motion.pose.values()) {
                    assert!((old - new).abs() < 0.06, "{phase:?}: {old} -> {new}");
                }
            }
        }
    }

    #[test]
    fn the_bud_opens_only_after_the_sap_and_the_colour() {
        let mut motion = RoseMotion::settled(RosePhase::Bud, 0.0);
        run(&mut motion, 0.0, 0.25, RosePhase::Bloom);
        assert!(motion.pose.level > motion.pose.colour);
        assert!(motion.pose.colour > motion.pose.bloom);
    }

    #[test]
    fn a_long_connection_never_opens_the_flower() {
        let mut motion = RoseMotion::settled(RosePhase::Bud, 0.0);
        let mut now = 0.0;
        while now < 30.0 {
            now += FRAME;
            assert!(motion.step(now, RosePhase::Opening, false));
            assert!(motion.pose.bloom < 0.35);
        }
    }

    #[test]
    fn a_blocked_bud_keeps_its_colour_behind_the_closed_ring() {
        let mut motion = RoseMotion::settled(RosePhase::Bloom, 0.0);
        let mut now = 0.0;
        while now < 3.0 {
            now += FRAME;
            motion.step(now, RosePhase::Blocked, false);
            assert!(motion.pose.colour > 0.9);
        }
        assert_eq!(motion.pose.gate, 1.0);
        assert!(motion.pose.bloom < 0.2);
    }

    #[test]
    fn a_long_pause_ends_at_rest() {
        let mut motion = RoseMotion::settled(RosePhase::Bud, 0.0);
        motion.step(3600.0, RosePhase::Bloom, false);
        assert_eq!(motion.pose, RosePose::at_rest(RosePhase::Bloom));
    }

    #[test]
    fn reduce_motion_switches_at_once() {
        for phase in PHASES {
            let mut motion = RoseMotion::settled(RosePhase::Bud, 0.0);
            assert!(!motion.step(0.01, phase, true));
            assert_eq!(motion.pose, RosePose::at_rest(phase));
        }
        let mut hover = RoseHover::new(0.0);
        assert!(!hover.step(0.01, true, true));
        assert_eq!(hover.level, 1.0);
    }
}
