use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui;
use rosetun_config::{
    AppConfig, ConnectionNetwork, ConnectionRoute, ConnectionState, CountryCode, DelayMode,
    DomainMatch, Exit, ExitId, ExitTarget, HwidScope, LanguageSetting, List, ListFormat, ListId,
    ListSource, LiveConnection, Node, NodeId, Outbound, ProcessMatch, ProtectionCapabilities,
    ProxyCredentials, RealityParams, Rule, RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget,
    Selection, Status, StreamSettings, Subscription, SubscriptionId, SubscriptionInfo, TlsMode,
    Traffic, VlessParams,
};
use rosetun_ipc::{ExitDelay, ExitOutcome, ProbeOutcome, TunnelDelays};

use crate::state::{
    ExitLookup, ExitRoute, PingResult, RulesTab, Screen, SettingsSection, State, TunnelDelay,
};
use crate::{i18n, motion, system_fonts, theme, view};

const SHOTS: &[(&str, Screen, RulesTab)] = &[
    ("main", Screen::Connection, RulesTab::Rules),
    ("traffic", Screen::Traffic, RulesTab::Rules),
    ("rules", Screen::Rules, RulesTab::Rules),
    ("lists", Screen::Rules, RulesTab::Lists),
    ("exits", Screen::Rules, RulesTab::Exits),
    ("settings", Screen::Settings, RulesTab::Rules),
];

/// Logical size matching the site's 1440×855 showcase aspect ratio (1.25× on 125% DPI).
const WINDOW_SIZE: [f32; 2] = [1152.0, 684.0];
const SETTLE_FRAMES: u8 = 10;
/// Wait long enough for header tab indicator animations to finish before capturing.
const SETTLE_DURATION: Duration = Duration::from_millis(450);

pub(crate) struct Args {
    pub(crate) out_dir: PathBuf,
    pub(crate) language: i18n::Language,
}

pub(crate) fn parse_args(args: impl Iterator<Item = std::ffi::OsString>) -> Option<Args> {
    let items: Vec<_> = args.collect();
    let pos = items.iter().position(|arg| arg == "--screenshots")?;
    let out_dir = items.get(pos + 1).map(PathBuf::from)?;
    let language = items
        .iter()
        .position(|arg| arg == "--lang")
        .and_then(|idx| items.get(idx + 1))
        .and_then(|val| val.to_str())
        .map_or(i18n::Language::English, |code| {
            if code.eq_ignore_ascii_case("ru") {
                i18n::Language::Russian
            } else {
                i18n::Language::English
            }
        });
    Some(Args { out_dir, language })
}

pub(crate) fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&args.out_dir)?;
    let viewport = crate::base_viewport()
        .with_inner_size(WINDOW_SIZE)
        .with_resizable(false);
    let out_dir = args.out_dir;
    let language = args.language;
    crate::renderer::run(
        viewport,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            cc.egui_ctx
                .add_font_provider(Arc::new(system_fonts::SystemFonts::new()));
            i18n::set_language(language);
            motion::set_reduced(true);
            Ok(Box::new(ScreenshotApp::new(out_dir, language)))
        }),
    )?;
    Ok(())
}

struct ScreenshotApp {
    out_dir: PathBuf,
    state: State,
    shot_index: usize,
    settle_left: u8,
    ready_at: Instant,
    requested: bool,
    captured: Arc<Mutex<Option<Arc<egui::ColorImage>>>>,
    done: bool,
}

impl ScreenshotApp {
    fn new(out_dir: PathBuf, language: i18n::Language) -> Self {
        let mut app = Self {
            out_dir,
            state: demo_state(language),
            shot_index: 0,
            settle_left: SETTLE_FRAMES,
            ready_at: Instant::now() + SETTLE_DURATION,
            requested: false,
            captured: Arc::new(Mutex::new(None)),
            done: false,
        };
        app.apply_shot(0);
        app
    }

    fn apply_shot(&mut self, index: usize) {
        if let Some((_, screen, rules_tab)) = SHOTS.get(index) {
            self.state.screen = *screen;
            self.state.lists.tab = *rules_tab;
            self.state.settings.screen.section = SettingsSection::Connection;
            self.settle_left = SETTLE_FRAMES;
            self.ready_at = Instant::now() + SETTLE_DURATION;
            self.requested = false;
        }
    }

    fn save_image(&self, name: &str, image: &egui::ColorImage) -> Result<(), String> {
        let [w, h] = image.size;
        let pixels: Vec<u8> = image
            .pixels
            .iter()
            .flat_map(egui::Color32::to_srgba_unmultiplied)
            .collect();
        let buffer = image::RgbaImage::from_raw(w as u32, h as u32, pixels)
            .ok_or_else(|| "invalid screenshot buffer dimensions".to_owned())?;
        let path = self.out_dir.join(format!("{name}.webp"));
        buffer
            .save_with_format(&path, image::ImageFormat::WebP)
            .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
        println!("saved {} ({w}x{h})", path.display());
        Ok(())
    }
}

impl eframe::App for ScreenshotApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        ui.set_style(ctx.global_style());
        let _ = view::show(ui, &mut self.state);

        if self.done {
            return;
        }

        let captured = self.captured.lock().ok().and_then(|mut guard| guard.take());

        if let Some(image) = captured
            && self.requested
        {
            let name = SHOTS[self.shot_index].0;
            if let Err(error) = self.save_image(name, &image) {
                eprintln!("{error}");
            }
            self.shot_index += 1;
            if self.shot_index >= SHOTS.len() {
                self.done = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                self.apply_shot(self.shot_index);
                ctx.request_repaint();
            }
            return;
        }

        if self.settle_left > 0 || Instant::now() < self.ready_at {
            self.settle_left = self.settle_left.saturating_sub(1);
            ctx.request_repaint_after(Duration::from_millis(16));
        } else if !self.requested {
            self.requested = true;
            let slot = Arc::clone(&self.captured);
            let repaint_ctx = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                egui::ScreenshotCallback::new(move |image| {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(image);
                    }
                    repaint_ctx.request_repaint();
                }),
            ));
            ctx.request_repaint();
        }
    }
}

fn demo_vless(id: &str, name: &str, ip: &str) -> Node {
    Node {
        id: NodeId::new(id),
        name: name.to_owned(),
        server: ip.to_owned(),
        port: 443,
        outbound: Outbound::Vless(VlessParams {
            uuid: "00000000-0000-4000-8000-000000000001".to_owned(),
            flow: Some("xtls-rprx-vision".to_owned()),
        }),
        stream: StreamSettings {
            tls: TlsMode::Reality(RealityParams {
                sni: Some("example.com".to_owned()),
                public_key: "fixture-public-key".to_owned(),
                short_id: Some("01234567".to_owned()),
                fingerprint: Some("chrome".to_owned()),
                mldsa65_verify: None,
            }),
            ..Default::default()
        },
        raw: None,
    }
}

fn demo_state(language: i18n::Language) -> State {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let sub_main_id = SubscriptionId::new("demo-main");
    let sub_proxy_id = SubscriptionId::new("demo-proxy");
    let tokyo = demo_vless("tokyo", "🇯🇵 Tokyo", "192.0.2.10");
    let frankfurt = demo_vless("frankfurt", "🇩🇪 Frankfurt", "192.0.2.11");
    let amsterdam = demo_vless("amsterdam", "🇳🇱 Amsterdam", "192.0.2.12");
    let singapore = demo_vless("singapore", "🇸🇬 Singapore", "192.0.2.13");
    let new_york = demo_vless("new-york", "🇺🇸 New York", "192.0.2.14");

    let proxy_node = Node {
        id: NodeId::new("proxy"),
        name: "Singapore Relay".to_owned(),
        server: "198.51.100.20".to_owned(),
        port: 1080,
        outbound: Outbound::Socks5(ProxyCredentials::default()),
        stream: StreamSettings::default(),
        raw: None,
    };

    let main_sub = Subscription {
        id: sub_main_id.clone(),
        name: "Northwind VPN".to_owned(),
        url: "https://sub.example.com/profile".to_owned(),
        nodes: vec![
            tokyo.clone(),
            frankfurt.clone(),
            amsterdam.clone(),
            singapore.clone(),
            new_york.clone(),
        ],
        auto_update: true,
        updated_at_unix: Some(now.saturating_sub(1_800)),
        user_agent: None,
        send_hwid: true,
        hwid_scope: HwidScope::Provider,
        info: Some(SubscriptionInfo {
            upload: 48 * 1024 * 1024 * 1024,
            download: 272 * 1024 * 1024 * 1024,
            total: Some(1024 * 1024 * 1024 * 1024),
            expire_unix: Some(now + 45 * 86_400),
        }),
        update_interval_hours: Some(6),
        support_url: None,
        web_page_url: None,
        announce: None,
        notices: Vec::new(),
        unknown_options: Vec::new(),
        favorites: Vec::new(),
        via: None,
    };

    let proxy_sub = Subscription {
        id: sub_proxy_id.clone(),
        name: "Singapore Relay".to_owned(),
        url: "local-proxy://demo-proxy".to_owned(),
        nodes: vec![proxy_node.clone()],
        auto_update: false,
        updated_at_unix: None,
        user_agent: None,
        send_hwid: false,
        hwid_scope: HwidScope::Provider,
        info: None,
        update_interval_hours: None,
        support_url: None,
        web_page_url: None,
        announce: None,
        notices: Vec::new(),
        unknown_options: Vec::new(),
        favorites: Vec::new(),
        via: Some(Selection {
            subscription: sub_main_id.clone(),
            node: tokyo.id.clone(),
        }),
    };

    let exit_de_id = ExitId::new("germany");
    let exit_sg_id = ExitId::new("singapore-relay");
    let exits = vec![
        Exit {
            id: exit_de_id.clone(),
            name: "Germany".to_owned(),
            target: ExitTarget::Country(CountryCode::parse("DE").expect("valid ISO country code")),
            via: None,
        },
        Exit {
            id: exit_sg_id.clone(),
            name: "Singapore Relay".to_owned(),
            target: ExitTarget::Node {
                selection: Selection {
                    subscription: sub_proxy_id.clone(),
                    node: proxy_node.id.clone(),
                },
                fallback: None,
            },
            via: None,
        },
    ];

    let list_geosite = ListId::new("v2fly-geosite");
    let list_geoip = ListId::new("v2fly-geoip");
    let lists = vec![
        List {
            id: list_geosite.clone(),
            name: "v2fly Geosite".to_owned(),
            source: ListSource::Url("https://lists.example.com/geosite.dat".to_owned()),
            format: ListFormat::GeoSite,
            auto_update: true,
            updated_at: Some(now.saturating_sub(3_600)),
            size: Some(2_430_000),
            sha256: Some("0".repeat(64)),
            categories: vec!["category-ru".to_owned()],
        },
        List {
            id: list_geoip.clone(),
            name: "v2fly GeoIP".to_owned(),
            source: ListSource::Url("https://lists.example.com/geoip.dat".to_owned()),
            format: ListFormat::GeoIp,
            auto_update: true,
            updated_at: Some(now.saturating_sub(3_600)),
            size: Some(4_180_000),
            sha256: Some("1".repeat(64)),
            categories: vec!["private".to_owned()],
        },
    ];

    let rule_set_id = RuleSetId::new("default");
    let mut rule_set = RuleSet::new(rule_set_id.clone(), "Default", RuleTarget::Proxy);
    rule_set.rules = vec![
        Rule {
            priority: Default::default(),
            id: RuleId::new("r1"),
            enabled: true,
            matcher: RuleMatcher::List {
                list: list_geosite.clone(),
                category: Some("category-ru".to_owned()),
            },
            target: RuleTarget::Direct,
            exit: None,
        },
        Rule {
            priority: Default::default(),
            id: RuleId::new("r2"),
            enabled: true,
            matcher: RuleMatcher::Group {
                name: "Work".to_owned(),
                items: vec![
                    RuleMatcher::Domain(DomainMatch::Suffix("corp.example.com".to_owned())),
                    RuleMatcher::Domain(DomainMatch::Suffix("git.example.com".to_owned())),
                ],
            },
            target: RuleTarget::Exit,
            exit: Some(exit_de_id.clone()),
        },
        Rule {
            priority: Default::default(),
            id: RuleId::new("r3"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Suffix("stream.example.com".to_owned())),
            target: RuleTarget::Exit,
            exit: Some(exit_sg_id.clone()),
        },
        Rule {
            priority: Default::default(),
            id: RuleId::new("r4"),
            enabled: true,
            matcher: RuleMatcher::Group {
                name: "Torrents".to_owned(),
                items: vec![
                    RuleMatcher::Process(ProcessMatch::Name("qbittorrent.exe".to_owned())),
                    RuleMatcher::Process(ProcessMatch::Name("transmission-qt.exe".to_owned())),
                ],
            },
            target: RuleTarget::Direct,
            exit: None,
        },
        Rule {
            priority: Default::default(),
            id: RuleId::new("r5"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".to_owned()),
            target: RuleTarget::Direct,
            exit: None,
        },
        Rule {
            priority: Default::default(),
            id: RuleId::new("r6"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Suffix("ads.example.com".to_owned())),
            target: RuleTarget::Block,
            exit: None,
        },
    ];

    let mut config = AppConfig {
        subscriptions: vec![main_sub, proxy_sub],
        exits,
        lists,
        rule_sets: vec![rule_set],
        active: Some(Selection {
            subscription: sub_main_id.clone(),
            node: tokyo.id.clone(),
        }),
        active_rule_set: Some(rule_set_id),
        ..AppConfig::default()
    };
    config.settings.kill_switch = true;
    config.settings.auto_reconnect = true;
    config.interface.language = match language {
        i18n::Language::English => LanguageSetting::English,
        i18n::Language::Russian => LanguageSetting::Russian,
    };

    let mut state = State::default();
    state.config_ready = true;
    state.helper_available = true;
    state.helper_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    state.protection = Some(ProtectionCapabilities {
        kill_switch: true,
        lockdown: true,
    });
    state.config = config;
    state.rules.screen.selected_set = state.config.active_rule_set.clone();
    state.exit = ExitLookup::Known {
        route: ExitRoute::Tunnel,
        info: rosetun_core::ExitInfo {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            country: Some("JP".to_owned()),
        },
    };
    state.subscriptions.expanded.insert(sub_main_id.clone());
    state
        .subscriptions
        .favorites
        .insert((sub_main_id.clone(), frankfurt.id.clone()));
    state
        .subscriptions
        .favorites
        .insert((sub_main_id.clone(), tokyo.id.clone()));
    state
        .subscriptions
        .favorites
        .insert((sub_proxy_id.clone(), proxy_node.id.clone()));

    for (sub_id, node_id, ms) in [
        (&sub_main_id, &tokyo.id, 48_u64),
        (&sub_main_id, &frankfurt.id, 36_u64),
        (&sub_main_id, &amsterdam.id, 41_u64),
        (&sub_main_id, &singapore.id, 92_u64),
        (&sub_main_id, &new_york.id, 118_u64),
        (&sub_proxy_id, &proxy_node.id, 112_u64),
    ] {
        state.subscriptions.pings.insert(
            (sub_id.clone(), node_id.clone()),
            PingResult::Works(Duration::from_millis(ms)),
        );
    }

    state.status = Status {
        state: ConnectionState::Connected,
        node: Some(tokyo.id.clone()),
        since_unix: Some(now.saturating_sub(2_538)),
        xray: true,
        traffic: Traffic {
            down_bps: 3_420_000,
            up_bps: 640_000,
            direct_down_bps: 185_000,
            direct_up_bps: 42_000,
            down_total: 1_840_000_000,
            up_total: 312_000_000,
            direct_down_total: 245_000_000,
            direct_up_total: 38_000_000,
        },
        ..Status::default()
    };

    state.tunnel_delay = TunnelDelay::Done(TunnelDelays {
        proxy: ProbeOutcome::Works { millis: 48 },
        exits: vec![
            ExitDelay {
                exit: exit_de_id,
                outcome: ExitOutcome::Probed(ProbeOutcome::Works { millis: 36 }),
            },
            ExitDelay {
                exit: exit_sg_id,
                outcome: ExitOutcome::Probed(ProbeOutcome::Works { millis: 112 }),
            },
        ],
    });
    state.config.interface.delay_mode = DelayMode::Repeated;

    // 60 seconds of smooth traffic samples for the chart.
    let mut history = VecDeque::with_capacity(60);
    for i in 0..60_u64 {
        let wave = ((i as f64 * 0.28).sin() * 0.5 + 0.5) * 3_800_000.0;
        let down = (1_100_000.0 + wave) as u64;
        let up = (220_000.0 + wave * 0.18) as u64;
        history.push_back((down, up));
    }
    state.traffic.traffic_history = history;
    state.traffic.samples_taken = 60;
    state.traffic.connections.received = true;
    let now_ms = now.saturating_mul(1_000);
    state.traffic.connections.active = vec![
        LiveConnection {
            id: "c1".to_owned(),
            start_unix_ms: now_ms.saturating_sub(45_000),
            end_unix_ms: None,
            process: Some("firefox.exe".to_owned()),
            host: "video.example.com".to_owned(),
            ip: Some("192.0.2.50".to_owned()),
            port: 443,
            network: ConnectionNetwork::Udp,
            route: ConnectionRoute::Proxy,
            download: 84_500_000,
            upload: 2_100_000,
        },
        LiveConnection {
            id: "c2".to_owned(),
            start_unix_ms: now_ms.saturating_sub(120_000),
            end_unix_ms: None,
            process: Some("code.exe".to_owned()),
            host: "git.example.com".to_owned(),
            ip: Some("192.0.2.51".to_owned()),
            port: 443,
            network: ConnectionNetwork::Tcp,
            route: ConnectionRoute::Exit(ExitId::new("germany")),
            download: 12_400_000,
            upload: 3_800_000,
        },
        LiveConnection {
            id: "c3".to_owned(),
            start_unix_ms: now_ms.saturating_sub(30_000),
            end_unix_ms: None,
            process: Some("firefox.exe".to_owned()),
            host: "api.example.com".to_owned(),
            ip: Some("203.0.113.15".to_owned()),
            port: 443,
            network: ConnectionNetwork::Tcp,
            route: ConnectionRoute::Proxy,
            download: 4_200_000,
            upload: 540_000,
        },
        LiveConnection {
            id: "c4".to_owned(),
            start_unix_ms: now_ms.saturating_sub(210_000),
            end_unix_ms: None,
            process: Some("qbittorrent.exe".to_owned()),
            host: "peer.example.com".to_owned(),
            ip: Some("198.51.100.44".to_owned()),
            port: 51413,
            network: ConnectionNetwork::Udp,
            route: ConnectionRoute::Direct,
            download: 142_000_000,
            upload: 18_400_000,
        },
    ];

    state
}
