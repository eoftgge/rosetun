use std::net::IpAddr;

use rosetun_config::{
    AccentPreset, ConnectionMode, DelayMode, DnsSettings, InterfaceSettings, LanguageSetting,
    QuitAction, Settings, TlsFragment, XrayUse,
};
use url::Host;

use crate::{Store, StoreError};

pub const INTERFACE_SCALES: [u16; 6] = [80, 90, 100, 110, 125, 150];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsPreset {
    Cloudflare,
    Google,
    Quad9,
}

impl DnsPreset {
    pub const ALL: [Self; 3] = [Self::Cloudflare, Self::Google, Self::Quad9];

    pub fn settings(self) -> DnsSettings {
        let (server, server_name) = match self {
            Self::Cloudflare => ("1.1.1.1", "cloudflare-dns.com"),
            Self::Google => ("8.8.8.8", "dns.google"),
            Self::Quad9 => ("9.9.9.9", "dns.quad9.net"),
        };
        DnsSettings {
            server: server.parse().expect("preset IP address"),
            server_name: server_name.to_owned(),
            port: None,
            path: None,
        }
    }

    /// The preset these settings are, if any.
    pub fn matching(dns: &DnsSettings) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|preset| preset.settings() == *dns)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("unsupported interface scale")]
    UnsupportedScale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingChange {
    Xray(XrayUse),
    TlsFragment(TlsFragment),
    CloseToTray(bool),
    ReduceMotion(bool),
    ShowCountryFlags(bool),
    ConnectOnStart(bool),
    StartupReminderHidden(bool),
    Notifications(bool),
    AutoReconnect(bool),
    AllowLan(bool),
    ConnectionMode(ConnectionMode),
    LocalProxyPort(u16),
    ShareOnLan(bool),
    /// "Private networks behind the router"; counts only with `AllowLan`.
    PrivateNetworks(bool),
    AutoUpdateSubscriptions(bool),
    AutoUpdateLists(bool),
    ListAutoUpdateHours(u32),
    SubscriptionsViaVpn(bool),
    CheckUpdates(bool),
    QuitAction(QuitAction),
    DelayMode(DelayMode),
    DelayUrl(Option<String>),
}

pub fn change_setting(store: &Store, change: SettingChange) -> Result<(), SettingsError> {
    store.modify(|config| {
        match change {
            SettingChange::Xray(setting) => config.settings.xray = setting,
            SettingChange::TlsFragment(fragment) => config.settings.tls_fragment = fragment,
            SettingChange::CloseToTray(enabled) => config.interface.close_to_tray = enabled,
            SettingChange::ReduceMotion(enabled) => config.interface.reduce_motion = enabled,
            SettingChange::ShowCountryFlags(enabled) => {
                config.interface.show_country_flags = enabled;
            }
            SettingChange::ConnectOnStart(enabled) => config.interface.connect_on_start = enabled,
            SettingChange::StartupReminderHidden(hidden) => {
                config.interface.startup_reminder_hidden = hidden;
            }
            SettingChange::Notifications(enabled) => config.interface.notifications = enabled,
            SettingChange::AutoReconnect(enabled) => config.settings.auto_reconnect = enabled,
            SettingChange::AllowLan(enabled) => config.settings.allow_lan = enabled,
            SettingChange::ConnectionMode(mode) => config.settings.connection_mode = mode,
            SettingChange::LocalProxyPort(port) => config.settings.local_proxy.port = port,
            SettingChange::ShareOnLan(enabled) => {
                config.settings.local_proxy.share_on_lan = enabled;
            }
            SettingChange::PrivateNetworks(enabled) => config.settings.private_networks = enabled,
            SettingChange::AutoUpdateSubscriptions(enabled) => {
                config.interface.auto_update_subscriptions = enabled;
            }
            SettingChange::AutoUpdateLists(enabled) => {
                config.interface.auto_update_lists = enabled;
            }
            SettingChange::ListAutoUpdateHours(hours) => {
                config.interface.list_auto_update_hours = hours.clamp(
                    rosetun_config::LIST_AUTO_UPDATE_HOURS_MIN,
                    rosetun_config::LIST_AUTO_UPDATE_HOURS_MAX,
                );
            }
            SettingChange::SubscriptionsViaVpn(enabled) => {
                config.interface.subscriptions_via_vpn = enabled;
            }
            SettingChange::CheckUpdates(enabled) => config.interface.check_updates = enabled,
            SettingChange::QuitAction(action) => config.interface.quit_action = action,
            SettingChange::DelayMode(mode) => config.interface.delay_mode = mode,
            SettingChange::DelayUrl(url) => config.interface.delay_url = url,
        }
        Ok(())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsInputError {
    #[error("enter the resolver's IP address, such as 1.1.1.1")]
    InvalidServer,
    #[error("enter the resolver's TLS name, such as cloudflare-dns.com")]
    InvalidServerName,
    #[error("the port must be a number from 1 to 65535")]
    InvalidPort,
    #[error("the path must start with /")]
    InvalidPath,
}

pub fn parse_local_proxy_port(text: &str) -> Option<u16> {
    text.trim()
        .parse()
        .ok()
        .filter(|port| rosetun_config::LocalProxySettings::port_is_valid(*port))
}

pub fn parse_dns_input(
    server: &str,
    server_name: &str,
    port: &str,
    path: &str,
) -> Result<DnsSettings, DnsInputError> {
    let server = server
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| DnsInputError::InvalidServer)?;
    let Ok(Host::Domain(server_name)) = Host::parse(server_name.trim()) else {
        return Err(DnsInputError::InvalidServerName);
    };
    let port = match port.trim() {
        "" => None,
        value => Some(
            value
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or(DnsInputError::InvalidPort)?,
        ),
    };
    let path = match path.trim() {
        "" => None,
        value if value.starts_with('/') && !value.chars().any(char::is_whitespace) => {
            Some(value.to_owned())
        }
        _ => return Err(DnsInputError::InvalidPath),
    };
    Ok(DnsSettings {
        server,
        server_name,
        port,
        path,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FragmentInputError {
    #[error("enter tlshello or packet numbers from 1 to 100, such as 1-3")]
    InvalidPackets,
    #[error("the piece length is from 1 to 1500 bytes, such as 50-100")]
    InvalidLength,
    #[error("the pause is from 1 to 1000 ms, such as 10-20")]
    InvalidInterval,
}

/// Builds the settings from the three text fields, keeping the switch as it is.
pub fn parse_fragment_input(
    enabled: bool,
    packets: &str,
    length: &str,
    interval: &str,
) -> Result<TlsFragment, FragmentInputError> {
    Ok(TlsFragment {
        enabled,
        packets: TlsFragment::parse_packets(packets)
            .map_err(|_| FragmentInputError::InvalidPackets)?,
        length: TlsFragment::parse_length(length).map_err(|_| FragmentInputError::InvalidLength)?,
        interval: TlsFragment::parse_interval(interval)
            .map_err(|_| FragmentInputError::InvalidInterval)?,
    })
}

pub fn set_interface_scale(store: &Store, percent: u16) -> Result<(), SettingsError> {
    store.modify(|config| {
        if !INTERFACE_SCALES.contains(&percent) {
            return Err(SettingsError::UnsupportedScale);
        }
        config.interface.scale_percent = percent;
        Ok(())
    })
}

pub fn skip_version(store: &Store, version: Option<String>) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.interface.skipped_version = version;
        Ok(())
    })
}

/// Saves the time of a successful check and the version it found (`None`
/// when there is nothing newer).
pub fn record_update_check(
    store: &Store,
    at: u64,
    newest_release: Option<String>,
) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.interface.last_update_check = Some(at);
        config.interface.newest_release = newest_release;
        Ok(())
    })
}

pub fn record_update_announced(store: &Store, version: String) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.interface.announced_update = Some(version);
        Ok(())
    })
}

pub fn set_language(store: &Store, language: LanguageSetting) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.interface.language = language;
        Ok(())
    })
}

pub fn set_accent(store: &Store, accent: AccentPreset) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.interface.accent = accent;
        Ok(())
    })
}

pub fn set_dns(store: &Store, dns: DnsSettings) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.settings.dns = dns;
        Ok(())
    })
}

/// Puts the settings screen back to defaults: `settings` and `interface`.
/// Subscriptions, rule sets, the active selections and the window placement stay.
pub fn reset_settings(store: &Store) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.settings = Settings::default();
        config.interface = InterfaceSettings::default();
        Ok(())
    })
}

/// Turns the verbose log on for a day from `now_unix`, or off.
pub fn set_verbose_log(store: &Store, on: bool, now_unix: u64) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.settings.verbose_log_until =
            on.then_some(now_unix.saturating_add(Settings::VERBOSE_LOG_SECONDS));
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rosetun_config::{AppConfig, CONFIG_VERSION, DnsSettings, LogLevel};

    use super::*;

    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    struct TestFile(PathBuf);

    impl TestFile {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "rosetun-settings-{}-{}.json",
                std::process::id(),
                NEXT_PATH.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn default_and_custom_dns_input() {
        let default = DnsSettings::default();
        assert_eq!(
            parse_dns_input(" 1.1.1.1 ", " cloudflare-dns.com ", "", "").unwrap(),
            default
        );
        let custom =
            parse_dns_input("1.1.1.1", " Cloudflare-DNS.com ", " 8443 ", " /dns-query ").unwrap();
        assert_eq!(custom.server.to_string(), "1.1.1.1");
        assert_eq!(custom.server_name, "cloudflare-dns.com");
        assert_eq!(custom.port, Some(8443));
        assert_eq!(custom.path.as_deref(), Some("/dns-query"));
        assert_eq!(
            parse_dns_input("2001:4860:4860::8888", "dns.google", "", "")
                .unwrap()
                .server
                .to_string(),
            "2001:4860:4860::8888"
        );
    }

    #[test]
    fn invalid_dns_fields_report_their_error() {
        assert_eq!(
            parse_dns_input("dns.google", "dns.google", "", ""),
            Err(DnsInputError::InvalidServer)
        );
        for name in ["1.1.1.1", "not a domain"] {
            assert_eq!(
                parse_dns_input("1.1.1.1", name, "", ""),
                Err(DnsInputError::InvalidServerName)
            );
        }
        for port in ["0", "70000", "abc"] {
            assert_eq!(
                parse_dns_input("1.1.1.1", "dns.google", port, ""),
                Err(DnsInputError::InvalidPort)
            );
        }
        for path in ["dns-query", "/a b"] {
            assert_eq!(
                parse_dns_input("1.1.1.1", "dns.google", "", path),
                Err(DnsInputError::InvalidPath)
            );
        }
    }

    #[test]
    fn dns_presets_match_only_their_exact_settings() {
        assert_eq!(DnsPreset::Cloudflare.settings(), DnsSettings::default());
        for preset in DnsPreset::ALL {
            assert_eq!(DnsPreset::matching(&preset.settings()), Some(preset));
            let mut custom = preset.settings();
            custom.port = Some(443);
            assert_eq!(DnsPreset::matching(&custom), None);
        }
        let custom = parse_dns_input("1.0.0.1", "cloudflare-dns.com", "", "").unwrap();
        assert_eq!(DnsPreset::matching(&custom), None);
    }

    #[test]
    fn fragment_input_is_parsed_field_by_field() {
        let fragment = parse_fragment_input(true, " TlsHello ", " 100-200 ", "10").unwrap();
        assert!(fragment.enabled);
        assert_eq!(fragment.packets.to_string(), "tlshello");
        assert_eq!(fragment.length.to_string(), "100-200");
        assert_eq!(fragment.interval.to_string(), "10-10");
        assert!(
            !parse_fragment_input(false, "1-3", "1", "1")
                .unwrap()
                .enabled
        );

        for (packets, length, interval, error) in [
            ("", "50-100", "10-20", FragmentInputError::InvalidPackets),
            (
                "1-101",
                "50-100",
                "10-20",
                FragmentInputError::InvalidPackets,
            ),
            ("3-1", "50-100", "10-20", FragmentInputError::InvalidPackets),
            ("1-3", "0-100", "10-20", FragmentInputError::InvalidLength),
            ("1-3", "1-1501", "10-20", FragmentInputError::InvalidLength),
            ("1-3", "abc", "10-20", FragmentInputError::InvalidLength),
            (
                "1-3",
                "50-100",
                "1-1001",
                FragmentInputError::InvalidInterval,
            ),
            ("1-3", "50-100", "", FragmentInputError::InvalidInterval),
        ] {
            assert_eq!(
                parse_fragment_input(true, packets, length, interval),
                Err(error),
                "{packets:?} {length:?} {interval:?}"
            );
        }
    }

    #[test]
    fn changing_fragmentation_keeps_the_rest_of_the_settings() {
        let file = TestFile::new();
        let store = Store::at(&file.0);
        let fragment = TlsFragment {
            enabled: true,
            ..TlsFragment::default()
        };
        change_setting(
            &store,
            SettingChange::ConnectionMode(ConnectionMode::SystemProxy),
        )
        .unwrap();
        change_setting(&store, SettingChange::LocalProxyPort(20808)).unwrap();
        change_setting(&store, SettingChange::ShareOnLan(true)).unwrap();
        let config = store.load().unwrap();
        assert_eq!(config.settings.connection_mode, ConnectionMode::SystemProxy);
        assert_eq!(config.settings.local_proxy.port, 20808);
        assert!(config.settings.local_proxy.share_on_lan);

        change_setting(&store, SettingChange::TlsFragment(fragment)).unwrap();
        let config = store.load().unwrap();
        assert_eq!(config.settings.tls_fragment, fragment);
        assert_eq!(config.settings.xray, XrayUse::Auto);
        reset_settings(&store).unwrap();
        assert!(!store.load().unwrap().settings.tls_fragment.enabled);
    }

    #[test]
    fn reset_restores_settings_but_keeps_subscriptions_rules_and_selections() {
        let file = TestFile::new();
        let store = Store::at(&file.0);
        let mut before: AppConfig = serde_json::from_str(
            r#"{
                "subscriptions": [{
                    "id": "sub", "name": "Provider", "url": "https://example.com/sub",
                    "nodes": [{
                        "id": "node", "name": "Server", "server": "example.com",
                        "port": 443, "outbound": {"vless": {"uuid": "11111111-1111-1111-1111-111111111111"}}
                    }]
                }],
                "rule_sets": [{
                    "id": "rules", "name": "My rules",
                    "rules": [{
                        "id": "rule", "matcher": {"domain": {"exact": "example.com"}},
                        "target": "proxy"
                    }]
                }],
                "active": {"subscription": "sub", "node": "node"},
                "active_rule_set": "rules"
            }"#,
        )
        .unwrap();
        before.version = CONFIG_VERSION;
        before.settings.dns = DnsPreset::Google.settings();
        before.settings.kill_switch = true;
        before.settings.auto_reconnect = false;
        before.settings.verbose_log_until = Some(42);
        before.interface.scale_percent = 125;
        before.interface.language = LanguageSetting::Russian;
        before.interface.close_to_tray = false;
        store
            .modify::<_, StoreError>(|config| {
                *config = before.clone();
                Ok(())
            })
            .unwrap();

        reset_settings(&store).unwrap();
        let after = store.load().unwrap();
        assert_eq!(after.settings, Settings::default());
        assert_eq!(after.interface, InterfaceSettings::default());
        assert_eq!(after.subscriptions, before.subscriptions);
        assert_eq!(after.rule_sets, before.rule_sets);
        assert_eq!(after.active, before.active);
        assert_eq!(after.active_rule_set, before.active_rule_set);
        assert_eq!(after.version, before.version);
    }

    #[test]
    fn setting_operations_change_only_the_selected_field() {
        let file = TestFile::new();
        let store = Store::at(&file.0);
        let mut expected = AppConfig::default();
        expected.settings.kill_switch = true;
        expected.settings.dns.path = Some("/original".to_owned());
        expected.settings.log_level = LogLevel::Trace;
        store
            .modify::<_, StoreError>(|config| {
                *config = expected.clone();
                Ok(())
            })
            .unwrap();

        set_interface_scale(&store, 125).unwrap();
        expected.interface.scale_percent = 125;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::CloseToTray(false)).unwrap();
        expected.interface.close_to_tray = false;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::ReduceMotion(true)).unwrap();
        expected.interface.reduce_motion = true;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::ConnectOnStart(true)).unwrap();
        expected.interface.connect_on_start = true;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::StartupReminderHidden(true)).unwrap();
        expected.interface.startup_reminder_hidden = true;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::Notifications(false)).unwrap();
        expected.interface.notifications = false;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::AutoUpdateSubscriptions(false)).unwrap();
        expected.interface.auto_update_subscriptions = false;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::CheckUpdates(false)).unwrap();
        expected.interface.check_updates = false;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::QuitAction(QuitAction::KeepConnected)).unwrap();
        expected.interface.quit_action = QuitAction::KeepConnected;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::DelayMode(DelayMode::Full)).unwrap();
        expected.interface.delay_mode = DelayMode::Full;
        assert_eq!(store.load().unwrap(), expected);

        skip_version(&store, Some("0.1.0-alpha.3".into())).unwrap();
        expected.interface.skipped_version = Some("0.1.0-alpha.3".into());
        assert_eq!(store.load().unwrap(), expected);
        skip_version(&store, None).unwrap();
        expected.interface.skipped_version = None;
        assert_eq!(store.load().unwrap(), expected);

        record_update_check(&store, 123_456, Some("0.1.0".into())).unwrap();
        expected.interface.last_update_check = Some(123_456);
        expected.interface.newest_release = Some("0.1.0".into());
        assert_eq!(store.load().unwrap(), expected);
        record_update_check(&store, 123_457, None).unwrap();
        expected.interface.last_update_check = Some(123_457);
        expected.interface.newest_release = None;
        assert_eq!(store.load().unwrap(), expected);
        record_update_announced(&store, "0.1.0".into()).unwrap();
        expected.interface.announced_update = Some("0.1.0".into());
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::AutoReconnect(false)).unwrap();
        expected.settings.auto_reconnect = false;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::AllowLan(true)).unwrap();
        expected.settings.allow_lan = true;
        assert_eq!(store.load().unwrap(), expected);

        change_setting(&store, SettingChange::PrivateNetworks(true)).unwrap();
        expected.settings.private_networks = true;
        assert_eq!(store.load().unwrap(), expected);

        set_language(&store, LanguageSetting::Russian).unwrap();
        expected.interface.language = LanguageSetting::Russian;
        assert_eq!(store.load().unwrap(), expected);

        set_accent(&store, AccentPreset::TokyoNight).unwrap();
        expected.interface.accent = AccentPreset::TokyoNight;
        assert_eq!(store.load().unwrap(), expected);

        let dns = parse_dns_input("1.1.1.1", "cloudflare-dns.com", "443", "/dns-query").unwrap();
        set_dns(&store, dns.clone()).unwrap();
        expected.settings.dns = dns;
        assert_eq!(store.load().unwrap(), expected);

        set_verbose_log(&store, true, 100).unwrap();
        expected.settings.verbose_log_until = Some(100 + Settings::VERBOSE_LOG_SECONDS);
        assert_eq!(store.load().unwrap(), expected);

        set_verbose_log(&store, false, 101).unwrap();
        expected.settings.verbose_log_until = None;
        assert_eq!(store.load().unwrap(), expected);
    }

    #[test]
    fn unsupported_scale_preserves_existing_file_bytes() {
        let file = TestFile::new();
        let store = Store::at(&file.0);
        fs::write(&file.0, b"{\"settings\": {\"kill_switch\": true}}\n").unwrap();
        let before = fs::read(&file.0).unwrap();
        assert!(matches!(
            set_interface_scale(&store, 95),
            Err(SettingsError::UnsupportedScale)
        ));
        assert_eq!(fs::read(&file.0).unwrap(), before);
    }
}
