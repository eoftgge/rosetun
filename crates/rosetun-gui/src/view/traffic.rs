use std::collections::VecDeque;

use eframe::egui::{self, Color32, RichText};
use rosetun_config::ConnectionState;

use crate::state::{Action, State, TrafficRange};
use crate::{motion, theme, widgets};

const CHART_COLUMNS: usize = 60;
const COLUMN_GAP: f32 = theme::space::XXS;
/// Until two samples have arrived, the chart assumes the service's pace.
const DEFAULT_SAMPLE_INTERVAL_MS: u64 = 1_000;

/// What the chart draws in one frame.
struct Chart {
    /// Oldest first; extra samples on the left keep the edge filled while scrolling.
    columns: Vec<(u64, u64)>,
    scale: u64,
    range: TrafficRange,
    /// Whether one-second columns scroll continuously between samples.
    scrolling: bool,
    /// Measured gap between recent samples, used as the base scroll pace.
    sample_interval_ms: u64,
    samples_taken: u64,
    reduce_motion: bool,
    /// Whether the chart may ask for continuous frames: someone sees it move.
    frames: bool,
}

/// Displayed column heights and scroll position kept between frames.
#[derive(Clone, Default)]
struct ChartMotion {
    range: Option<TrafficRange>,
    scroll: Option<ScrollMotion>,
    bars: Vec<BarMotion>,
}

#[derive(Clone, Copy)]
struct ScrollMotion {
    cursor: f64,
    interval_ms: f64,
    last_time: f64,
}

#[derive(Clone, Copy)]
struct BarMotion {
    key: u64,
    from: (f32, f32),
    to: (f32, f32),
    started: f64,
}

impl BarMotion {
    fn at(&self, now: f64) -> (f32, f32) {
        let progress = motion::ease_out(((now - self.started) / f64::from(motion::NORMAL)) as f32);
        (
            self.from.0 + (self.to.0 - self.from.0) * progress,
            self.from.1 + (self.to.1 - self.from.1) * progress,
        )
    }

    fn settled(&self, now: f64) -> bool {
        now - self.started >= f64::from(motion::NORMAL)
    }
}

pub(crate) fn show(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let traffic = state.visible_status().and_then(|status| {
        matches!(
            status.state,
            ConnectionState::Connected | ConnectionState::Reconnecting
        )
        .then_some(&status.traffic)
    });
    let (down, up, down_total, up_total, direct_down_total, direct_up_total) =
        traffic.map_or((0, 0, 0, 0, 0, 0), |traffic| {
            (
                traffic.down_bps,
                traffic.up_bps,
                traffic.down_total,
                traffic.up_total,
                traffic.direct_down_total,
                traffic.direct_up_total,
            )
        });
    let range = state.traffic.traffic_range;
    let reduce_motion = state.config.interface.reduce_motion;
    let scrolling = !reduce_motion && range.samples_per_bar() == 1;
    let sample_interval_ms = state
        .traffic
        .sample_interval_ms
        .unwrap_or(DEFAULT_SAMPLE_INTERVAL_MS);
    let columns = chart_columns(
        &state.traffic.traffic_history,
        range,
        CHART_COLUMNS + if scrolling { 2 } else { 0 },
    );
    let visible = &columns[columns.len().saturating_sub(CHART_COLUMNS)..];
    let peak = chart_peak(visible);
    let scale = chart_scale(visible);
    let chart = Chart {
        columns,
        scale,
        range,
        scrolling,
        sample_interval_ms,
        samples_taken: state.traffic.samples_taken,
        reduce_motion,
        frames: traffic.is_some()
            && motion::continuous_frames(
                motion::WindowView::of(ui.ctx(), state.window_hidden()),
                reduce_motion,
            ),
    };
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let narrow = ui.available_width() < 620.0;
        ui.with_layout(
            if narrow {
                egui::Layout::top_down(egui::Align::Min)
            } else {
                egui::Layout::left_to_right(egui::Align::Min)
            },
            |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(232.0, 178.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(232.0);
                        traffic_row(
                            ui,
                            theme::palette().accent_light,
                            &tr!("traffic-down"),
                            down,
                            traffic.is_some(),
                        );
                        ui.add_space(theme::space::S);
                        traffic_row(
                            ui,
                            theme::palette().accent_dark,
                            &tr!("traffic-up"),
                            up,
                            traffic.is_some(),
                        );
                        ui.add_space(theme::space::L);
                        let (line, _) =
                            ui.allocate_exact_size(egui::vec2(232.0, 1.0), egui::Sense::hover());
                        ui.painter().hline(
                            line.x_range(),
                            line.center().y,
                            egui::Stroke::new(theme::stroke::HAIRLINE, theme::palette().border),
                        );
                        ui.add_space(theme::space::M);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(tr!("traffic-session"))
                                    .small()
                                    .color(theme::palette().text_dim),
                            );
                            let totals = crate::i18n::traffic_rates(
                                &crate::i18n::bytes(down_total),
                                &crate::i18n::bytes(up_total),
                            );
                            ui.add(
                                egui::Label::new(RichText::new(&totals).small().color(
                                    if traffic.is_some() {
                                        theme::palette().text
                                    } else {
                                        theme::palette().text_dim
                                    },
                                ))
                                .truncate(),
                            )
                            .on_hover_text(totals);
                        });
                        if direct_down_total > 0 || direct_up_total > 0 {
                            ui.add_space(theme::space::XXS);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(tr!("traffic-direct-session"))
                                        .small()
                                        .color(theme::palette().text_dim),
                                );
                                let direct_totals = crate::i18n::traffic_rates(
                                    &crate::i18n::bytes(direct_down_total),
                                    &crate::i18n::bytes(direct_up_total),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&direct_totals)
                                            .small()
                                            .color(theme::palette().text_dim),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(direct_totals);
                            });
                        }
                    },
                );
                ui.add_space(if narrow {
                    theme::space::M
                } else {
                    theme::space::XL
                });
                ui.vertical(|ui| {
                    ui.set_min_width(ui.available_width());
                    egui::Sides::new().shrink_left().wrap().show(
                        ui,
                        |ui| {
                            let range = match state.traffic.traffic_range {
                                TrafficRange::OneMinute => tr!("traffic-range-1m"),
                                TrafficRange::FiveMinutes => tr!("traffic-range-5m"),
                                TrafficRange::FifteenMinutes => tr!("traffic-range-15m"),
                            };
                            ui.label(
                                RichText::new(crate::i18n::traffic_chart_caption(
                                    &range,
                                    &crate::i18n::rate(peak),
                                ))
                                .small()
                                .color(theme::palette().text_dim),
                            );
                        },
                        |ui| {
                            if let Some(range) = widgets::segmented(
                                ui,
                                "traffic_range",
                                state.traffic.traffic_range,
                                &[
                                    (TrafficRange::OneMinute, tr!("traffic-range-1m")),
                                    (TrafficRange::FiveMinutes, tr!("traffic-range-5m")),
                                    (TrafficRange::FifteenMinutes, tr!("traffic-range-15m")),
                                ],
                                false,
                                true,
                            ) {
                                actions.push(Action::Traffic(
                                    crate::state::TrafficAction::SetTrafficRange(range),
                                ));
                            }
                        },
                    );
                    ui.add_space(theme::space::M);
                    traffic_chart(ui, &chart);
                });
            },
        );
    });
    ui.add_space(theme::space::L);
    super::connections::section(ui, state, actions);
}

fn traffic_row(ui: &mut egui::Ui, color: Color32, label: &str, rate: u64, connected: bool) {
    let formatted = crate::i18n::rate(rate);
    let (number, unit) = formatted.split_once(' ').unwrap_or((&formatted, ""));
    let text_color = if connected {
        theme::palette().text
    } else {
        theme::palette().text_dim
    };
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 0.0, color);
        ui.label(
            RichText::new(label)
                .small()
                .color(theme::palette().text_dim),
        );
    });
    ui.horizontal(|ui| {
        ui.add_space(theme::space::L);
        ui.label(
            RichText::new(number)
                .size(theme::font::HEADING)
                .strong()
                .monospace()
                .color(text_color),
        );
        ui.label(RichText::new(unit).small().color(theme::palette().text_dim));
    });
}

/// The newest `count` columns of `history`, oldest first.
fn chart_columns(
    history: &VecDeque<(u64, u64)>,
    range: TrafficRange,
    count: usize,
) -> Vec<(u64, u64)> {
    let samples = range.samples_per_bar();
    let mut visible: Vec<_> = history
        .iter()
        .rev()
        .take(count * samples)
        .copied()
        .collect();
    visible.reverse();
    visible
        .chunks(samples)
        .map(|chunk| {
            let (down, up) = chunk.iter().fold((0_u128, 0_u128), |(down, up), &(d, u)| {
                (down + u128::from(d), up + u128::from(u))
            });
            (
                (down / chunk.len() as u128) as u64,
                (up / chunk.len() as u128) as u64,
            )
        })
        .collect()
}

fn chart_peak(columns: &[(u64, u64)]) -> u64 {
    columns
        .iter()
        .map(|&(down, up)| down.max(up))
        .max()
        .unwrap_or(0)
}

fn chart_scale(columns: &[(u64, u64)]) -> u64 {
    chart_peak(columns).max(1)
}

/// Moves the chart's right-edge sample cursor at a steady pace so normal
/// sample jitter neither pulses the speed nor freezes the bars.
fn advance_scroll(
    cursor: Option<f64>,
    samples_taken: u64,
    dt_s: f64,
    interval_ms: f64,
    reduce_motion: bool,
) -> f64 {
    let target = samples_taken as f64;
    if reduce_motion {
        return target;
    }
    let Some(cursor) = cursor else {
        return (target - 1.0).max(0.0);
    };
    let lag = target - cursor;
    // After a pause, sleep, or tab switch, jump back into the steady window.
    if !lag.is_finite() || !(0.0..=3.5).contains(&lag) {
        return (target - 1.0).max(0.0);
    }
    let dt = dt_s.clamp(0.0, 0.1);
    let base_rate = 1_000.0 / interval_ms.clamp(250.0, 5_000.0);
    // A deadband around one sample keeps the scroll at a constant conveyor
    // speed across normal sample jitter instead of pulsing on every arrival.
    let speed_factor = if lag > 1.75 {
        (1.0 + (lag - 1.75) * 0.5).min(1.5)
    } else if lag < 0.25 {
        (lag / 0.25).clamp(0.0, 1.0)
    } else {
        1.0
    };
    (cursor + base_rate * speed_factor * dt).min(target)
}

/// Pixel heights above and below the baseline.
fn bar_heights(down: u64, up: u64, scale: u64) -> (f32, f32) {
    let scale = scale.max(1) as f64;
    let height = |value: u64, maximum: f64| {
        if value == 0 {
            0.0
        } else {
            (maximum * value as f64 / scale).clamp(1.0, maximum) as f32
        }
    };
    (height(down, 74.0), height(up, 45.0))
}

fn traffic_chart(ui: &mut egui::Ui, chart: &Chart) {
    let columns = chart.columns.as_slice();
    let width = ui.available_width().max(0.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 120.0), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let baseline = rect.top() + 74.0;
    ui.painter().hline(
        rect.x_range(),
        baseline,
        egui::Stroke::new(theme::stroke::HAIRLINE, theme::palette().border),
    );
    if columns.is_empty() {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            tr!("traffic-empty"),
            egui::TextStyle::Small.resolve(ui.style()),
            theme::palette().text_dim,
        );
        return;
    }
    let bar_width =
        ((width - COLUMN_GAP * (CHART_COLUMNS - 1) as f32) / CHART_COLUMNS as f32).max(0.0);
    let stride = bar_width + COLUMN_GAP;
    let (heights, lag) = displayed_chart(ui.ctx(), chart);
    let shift = lag * stride;
    let painter = ui.painter_at(rect);
    for (from_right, &(down_height, up_height)) in heights.iter().rev().enumerate() {
        let x = rect.right() - bar_width - from_right as f32 * stride + shift;
        if bar_width > 0.0 && down_height > 0.0 {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, baseline - down_height),
                    egui::vec2(bar_width, down_height),
                ),
                0.0,
                theme::palette().accent_light,
            );
        }
        if bar_width > 0.0 && up_height > 0.0 {
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(x, baseline + 1.0),
                    egui::vec2(bar_width, up_height),
                ),
                0.0,
                theme::palette().accent_dark,
            );
        }
    }
    if let Some(pos) = response.hover_pos()
        && bar_width > 0.0
    {
        let slot = ((rect.right() + shift - pos.x) / stride).floor() as usize;
        if slot < columns.len() {
            let (down, up) = columns[columns.len() - 1 - slot];
            response.on_hover_text(format!(
                "{}: {}\n{}: {}",
                tr!("traffic-down"),
                crate::i18n::rate(down),
                tr!("traffic-up"),
                crate::i18n::rate(up),
            ));
        }
    }
}

/// Column heights eased toward their real values (oldest first) and the
/// current scroll lag in columns. Moving columns are keyed by sample index so
/// arrivals never reset their animation or position.
fn displayed_chart(ctx: &egui::Context, chart: &Chart) -> (Vec<(f32, f32)>, f32) {
    let id = egui::Id::unique("traffic_chart_motion");
    let now = ctx.input(|input| input.time);
    let mut motion = ctx.data_mut(|data| data.get_temp::<ChartMotion>(id).unwrap_or_default());
    if motion.range != Some(chart.range) {
        motion.bars.clear();
        motion.scroll = None;
    }
    let (scroll, lag) = if chart.scrolling {
        let (prev_cursor, prev_interval, dt_s) = motion
            .scroll
            .map_or((None, chart.sample_interval_ms as f64, 0.0), |s| {
                (Some(s.cursor), s.interval_ms, (now - s.last_time).max(0.0))
            });
        let raw_interval = chart.sample_interval_ms.clamp(250, 5_000) as f64;
        // Blend slowly toward the measured gap so one jittery sample never shifts pace.
        let interval_ms = prev_interval + (raw_interval - prev_interval) * (dt_s * 0.5).min(1.0);
        let cursor = advance_scroll(
            prev_cursor,
            chart.samples_taken,
            dt_s,
            interval_ms,
            chart.reduce_motion,
        );
        let lag = (chart.samples_taken as f64 - cursor).max(0.0) as f32;
        (
            Some(ScrollMotion {
                cursor,
                interval_ms,
                last_time: now,
            }),
            lag,
        )
    } else {
        (None, 0.0)
    };
    let newest = chart.columns.len().saturating_sub(1);
    let mut bars = Vec::with_capacity(chart.columns.len());
    let mut heights = Vec::with_capacity(chart.columns.len());
    for (index, &(down, up)) in chart.columns.iter().enumerate() {
        let from_right = (newest - index) as u64;
        let key = if chart.scrolling {
            chart.samples_taken.wrapping_sub(from_right)
        } else {
            from_right
        };
        let target = bar_heights(down, up, chart.scale);
        let bar = match motion.bars.iter().find(|bar| bar.key == key) {
            Some(bar) if bar.to == target => *bar,
            Some(bar) if !chart.reduce_motion => BarMotion {
                key,
                from: bar.at(now),
                to: target,
                started: now,
            },
            _ => BarMotion {
                key,
                from: target,
                to: target,
                started: f64::NEG_INFINITY,
            },
        };
        heights.push(bar.at(now));
        bars.push(bar);
    }
    let settling = bars.iter().any(|bar| !bar.settled(now));
    if chart.frames && (settling || lag > 0.001) {
        ctx.request_repaint();
    }
    ctx.data_mut(|data| {
        data.insert_temp(
            id,
            ChartMotion {
                range: Some(chart.range),
                scroll,
                bars,
            },
        );
    });
    (heights, lag)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::{
        CHART_COLUMNS, advance_scroll, bar_heights, chart_columns, chart_peak, chart_scale,
    };
    use crate::state::TrafficRange;

    #[test]
    fn chart_scale_uses_largest_rate_or_one() {
        assert_eq!(chart_peak(&[]), 0);
        assert_eq!(chart_scale(&[]), 1);
        assert_eq!(chart_scale(&[(12, 5), (3, 20)]), 20);
        assert_eq!(chart_scale(&[(0, 0)]), 1);
    }

    #[test]
    fn bar_heights_scale_both_sides_and_keep_tiny_samples_visible() {
        assert_eq!(bar_heights(100, 0, 100), (74.0, 0.0));
        assert_eq!(bar_heights(0, 100, 100), (0.0, 45.0));
        assert_eq!(bar_heights(1, 1, 10_000), (1.0, 1.0));
        assert_eq!(bar_heights(0, 0, 1), (0.0, 0.0));
    }

    #[test]
    fn every_range_displays_60_columns_of_its_visible_history() {
        let history = VecDeque::from_iter((0..900).map(|n| (n, n + 1)));
        for (range, first, last) in [
            (TrafficRange::OneMinute, (840, 841), (899, 900)),
            (TrafficRange::FiveMinutes, (602, 603), (897, 898)),
            (TrafficRange::FifteenMinutes, (7, 8), (892, 893)),
        ] {
            let columns = chart_columns(&history, range, CHART_COLUMNS);
            assert_eq!(columns.len(), 60);
            assert_eq!(columns.first(), Some(&first));
            assert_eq!(columns.last(), Some(&last));
        }
    }

    #[test]
    fn moving_columns_take_one_more_from_history_for_the_left_edge() {
        let history = VecDeque::from_iter((0..900).map(|n| (n, n)));
        let columns = chart_columns(&history, TrafficRange::OneMinute, CHART_COLUMNS + 1);
        assert_eq!(columns.len(), 61);
        assert_eq!(columns.first(), Some(&(839, 839)));
        assert_eq!(columns.last(), Some(&(899, 899)));
    }

    #[test]
    fn scroll_cursor_keeps_constant_speed_across_normal_sample_jitter() {
        // First frame starts centered in the deadband.
        assert_eq!(advance_scroll(None, 10, 0.016, 1_000.0, false), 9.0);
        // Steady, early, and late samples inside the deadband all move at 1.0x speed.
        let mid = advance_scroll(Some(9.0), 10, 0.05, 1_000.0, false);
        assert!((mid - 9.05).abs() < 1e-6, "mid={mid}");
        let early = advance_scroll(Some(9.4), 11, 0.05, 1_000.0, false);
        assert!((early - 9.45).abs() < 1e-6, "early={early}");
        let late = advance_scroll(Some(9.6), 10, 0.05, 1_000.0, false);
        assert!((late - 9.65).abs() < 1e-6, "late={late}");
        // Only outside the deadband does speed adjust gently.
        let very_late = advance_scroll(Some(9.9), 10, 0.05, 1_000.0, false);
        assert!(very_late > 9.9 && very_late < 9.95, "very_late={very_late}");
        let behind = advance_scroll(Some(8.0), 10, 0.05, 1_000.0, false);
        assert!(behind > 8.05 && behind < 8.1, "behind={behind}");
        // Large gap after a pause snaps back to the center of the deadband.
        assert_eq!(advance_scroll(Some(1.0), 10, 0.016, 1_000.0, false), 9.0);
        // Reduced motion jumps straight to the newest sample.
        assert_eq!(advance_scroll(Some(9.2), 10, 0.016, 1_000.0, true), 10.0);
    }

    #[test]
    fn averages_both_rates_and_handles_incomplete_last_interval() {
        let history = VecDeque::from([(10, 50), (20, 40), (30, 30), (40, 20), (50, 10), (90, 180)]);
        assert_eq!(
            chart_columns(&history, TrafficRange::FiveMinutes, CHART_COLUMNS),
            [(30, 30), (90, 180)]
        );
        assert_eq!(
            chart_columns(&history, TrafficRange::FifteenMinutes, CHART_COLUMNS),
            [(40, 55)]
        );
        let history = VecDeque::from_iter((0..16).map(|n| (n, 2 * n)));
        assert_eq!(
            chart_columns(&history, TrafficRange::FifteenMinutes, CHART_COLUMNS),
            [(7, 14), (15, 30)]
        );
    }

    #[test]
    fn caption_peak_is_the_largest_visible_averaged_column() {
        let history = VecDeque::from_iter(
            std::iter::repeat_n((10, 20), 900)
                .enumerate()
                .map(|(index, value)| if index == 700 { (1000, 0) } else { value }),
        );
        assert_eq!(
            chart_peak(&chart_columns(
                &history,
                TrafficRange::OneMinute,
                CHART_COLUMNS
            )),
            20
        );
        assert_eq!(
            chart_peak(&chart_columns(
                &history,
                TrafficRange::FiveMinutes,
                CHART_COLUMNS
            )),
            208
        );
        assert_eq!(
            chart_peak(&chart_columns(
                &history,
                TrafficRange::FifteenMinutes,
                CHART_COLUMNS
            )),
            76
        );
    }
}
