//! `rosetun settings`: every saved setting the CLI knows, by one key each.

use rosetun_config::{AppConfig, ConnectionMode, DelayMode, DnsSettings, TlsFragment, XrayUse};
use rosetun_core::{
    DnsPreset, LanAccess, SettingChange, change_setting, parse_dns_input, parse_fragment_input,
    parse_local_proxy_port, terminal_text,
};
use serde_json::{Value, json};

use crate::args::{Key, SettingsCommand};
use crate::policy;
use crate::service::{load, open_store, require_confirmation, try_connect};

pub(crate) const VALUES_HELP: &str = "\
Values:
  mode                         tun, proxy
  lan                          off, on, private
  dns                          cloudflare, google, quad9 or <ip> <tls-name> [port [path]]
  xray                         auto, off, always
  tls-fragment                 on, off or <packets> <length> <interval>, such as tlshello 50-100 10-20
  proxy.port                   1024-65535
  delay-mode                   full, repeated
  delay-url                    an https:// address or default
  the others                   on, off";

pub(crate) fn run(command: SettingsCommand) -> Result<(), String> {
    match command {
        SettingsCommand::Show { key, json } => show(key, json),
        SettingsCommand::Set { key, value, yes } => {
            let value: Vec<_> = value.iter().map(String::as_str).collect();
            set(key, &value, yes)
        }
        SettingsCommand::Reset { yes } => reset(yes),
        SettingsCommand::Path => print_config(),
    }
}

fn keys(key: Option<Key>) -> Vec<Key> {
    key.map_or_else(
        || <Key as clap::ValueEnum>::value_variants().to_vec(),
        |key| vec![key],
    )
}

fn show(key: Option<Key>, json: bool) -> Result<(), String> {
    let (_, config) = load()?;
    if json {
        let values: serde_json::Map<_, _> = keys(key)
            .into_iter()
            .map(|key| (key.name(), value(&config, key)))
            .collect();
        println!("{}", Value::Object(values));
        return Ok(());
    }
    for key in keys(key) {
        println!("{}: {}", key.name(), text(&value(&config, key)));
    }
    Ok(())
}

fn text(value: &Value) -> String {
    match value {
        Value::Bool(enabled) => on_off(*enabled).to_owned(),
        Value::String(value) => terminal_text(value),
        Value::Null => "default".to_owned(),
        // DNS: a custom DoH path can identify the account.
        Value::Object(dns) => format!(
            "{} ({}), port {}, {} path",
            terminal_text(dns["name"].as_str().unwrap_or_default()),
            dns["server"].as_str().unwrap_or_default(),
            dns["port"],
            if dns["custom_path"] == Value::Bool(true) {
                "custom"
            } else {
                "default"
            }
        ),
        other => other.to_string(),
    }
}

fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

fn value(config: &AppConfig, key: Key) -> Value {
    let settings = &config.settings;
    let interface = &config.interface;
    match key {
        Key::Mode => json!(match settings.connection_mode {
            ConnectionMode::Tun => "tun",
            ConnectionMode::SystemProxy => "proxy",
        }),
        Key::KillSwitch => json!(settings.kill_switch),
        Key::Lan => {
            json!(LanAccess::new(settings.allow_lan, settings.private_networks).as_str())
        }
        Key::Dns => json!({
            "name": settings.dns.server_name,
            "server": settings.dns.server.to_string(),
            "port": settings.dns.port.unwrap_or(443),
            "custom_path": settings.dns.path.is_some(),
        }),
        Key::Xray => json!(match settings.xray {
            XrayUse::Auto => "auto",
            XrayUse::Off => "off",
            XrayUse::Always => "always",
        }),
        Key::TlsFragment => {
            let fragment = &settings.tls_fragment;
            json!(format!(
                "{} ({} {} {})",
                on_off(fragment.enabled),
                fragment.packets,
                fragment.length,
                fragment.interval
            ))
        }
        Key::ProxyPort => json!(settings.local_proxy.port),
        Key::ProxyShare => json!(settings.local_proxy.share_on_lan),
        Key::AutoReconnect => json!(settings.auto_reconnect),
        Key::SubscriptionsViaVpn => json!(interface.subscriptions_via_vpn),
        Key::AutoUpdateSubscriptions => json!(interface.auto_update_subscriptions),
        Key::AutoUpdateLists => json!(interface.auto_update_lists),
        Key::DelayMode => json!(interface.delay_mode.as_str()),
        Key::DelayUrl => json!(interface.delay_url),
    }
}

/// What a value asks for, checked before the configuration is touched.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    Setting(SettingChange),
    Lan(LanAccess),
    KillSwitch(bool),
    Dns(DnsSettings),
}

fn parse(key: Key, value: &[&str], fragment: TlsFragment) -> Result<Change, String> {
    let expected = |values: &str| format!("{} takes {values}", key.name());
    let toggle = || match value {
        ["on"] => Ok(true),
        ["off"] => Ok(false),
        _ => Err(expected("on or off")),
    };
    Ok(Change::Setting(match key {
        Key::Mode => SettingChange::ConnectionMode(match value {
            ["tun"] => ConnectionMode::Tun,
            ["proxy"] => ConnectionMode::SystemProxy,
            _ => return Err(expected("tun or proxy")),
        }),
        Key::KillSwitch => return toggle().map(Change::KillSwitch),
        Key::Lan => {
            return LanAccess::ALL
                .into_iter()
                .find(|access| *value == [access.as_str()])
                .map(Change::Lan)
                .ok_or_else(|| expected("off, on or private"));
        }
        Key::Dns => {
            return match value {
                ["cloudflare"] => Ok(DnsPreset::Cloudflare.settings()),
                ["google"] => Ok(DnsPreset::Google.settings()),
                ["quad9"] => Ok(DnsPreset::Quad9.settings()),
                [server, name, extra @ ..] if extra.len() <= 2 => parse_dns_input(
                    server,
                    name,
                    extra.first().copied().unwrap_or_default(),
                    extra.get(1).copied().unwrap_or_default(),
                )
                .map_err(|error| error.to_string()),
                _ => Err(expected(
                    "cloudflare, google, quad9 or <ip> <tls-name> [port [path]]",
                )),
            }
            .map(Change::Dns);
        }
        Key::Xray => SettingChange::Xray(match value {
            ["auto"] => XrayUse::Auto,
            ["off"] => XrayUse::Off,
            ["always"] => XrayUse::Always,
            _ => return Err(expected("auto, off or always")),
        }),
        Key::TlsFragment => SettingChange::TlsFragment(match value {
            ["on"] => TlsFragment {
                enabled: true,
                ..fragment
            },
            ["off"] => TlsFragment {
                enabled: false,
                ..fragment
            },
            [packets, length, interval] => {
                parse_fragment_input(fragment.enabled, packets, length, interval)
                    .map_err(|error| error.to_string())?
            }
            _ => return Err(expected("on, off or <packets> <length> <interval>")),
        }),
        Key::ProxyPort => SettingChange::LocalProxyPort(match value {
            [port] => {
                parse_local_proxy_port(port).ok_or_else(|| expected("a port from 1024 to 65535"))?
            }
            _ => return Err(expected("a port from 1024 to 65535")),
        }),
        Key::ProxyShare => SettingChange::ShareOnLan(toggle()?),
        Key::AutoReconnect => SettingChange::AutoReconnect(toggle()?),
        Key::SubscriptionsViaVpn => SettingChange::SubscriptionsViaVpn(toggle()?),
        Key::AutoUpdateSubscriptions => SettingChange::AutoUpdateSubscriptions(toggle()?),
        Key::AutoUpdateLists => SettingChange::AutoUpdateLists(toggle()?),
        Key::DelayMode => SettingChange::DelayMode(match value {
            [mode] => mode
                .parse::<DelayMode>()
                .map_err(|_| expected("full or repeated"))?,
            _ => return Err(expected("full or repeated")),
        }),
        Key::DelayUrl => SettingChange::DelayUrl(match value {
            ["default"] => None,
            [url] => rosetun_config::validate_delay_url(url)?,
            _ => return Err(expected("an https:// address or default")),
        }),
    }))
}

fn set(key: Key, value: &[&str], yes: bool) -> Result<(), String> {
    let (store, config) = load()?;
    let change = match parse(key, value, config.settings.tls_fragment)? {
        Change::KillSwitch(enabled) => return policy::set_kill_switch(enabled, None, yes),
        Change::Lan(access) => return policy::change_lan(access),
        Change::Dns(dns) => {
            rosetun_core::set_dns(&store, dns).map_err(|error| error.to_string())?;
            println!("saved");
            return Ok(());
        }
        Change::Setting(change) => change,
    };
    match &change {
        SettingChange::ConnectionMode(mode) => {
            let temporary = try_connect()
                .and_then(|mut client| client.temporary_rules().ok())
                .unwrap_or_default();
            rosetun_core::check_connection_mode(&config, &temporary, *mode)
                .map_err(|error| error.to_string())?;
            if *mode == ConnectionMode::SystemProxy {
                eprintln!(
                    "Only applications using the proxy are tunneled. With the kill switch or Lockdown, other applications may lose network access."
                );
            }
        }
        SettingChange::TlsFragment(_) => {
            rosetun_core::check_tls_fragment(&config.settings)
                .map_err(|error| error.to_string())?;
        }
        _ => {}
    }
    change_setting(&store, change).map_err(|error| error.to_string())?;
    println!("saved");
    Ok(())
}

fn reset(yes: bool) -> Result<(), String> {
    let status = try_connect()
        .map(|mut client| client.status())
        .transpose()
        .map_err(|error| error.to_string())?;
    rosetun_core::check_settings_reset(status.as_ref().map(|status| &status.state))
        .map_err(|error| error.to_string())?;
    require_confirmation("Put all settings back to defaults?", yes)?;
    rosetun_core::reset_settings(&open_store()?).map_err(|error| error.to_string())?;
    println!("settings reset");
    Ok(())
}

fn print_config() -> Result<(), String> {
    let current_store = open_store()?;
    let path = current_store.path();
    println!("configuration path: {}", path.display());

    match std::fs::metadata(path) {
        Ok(_) => println!("file exists: yes"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("file exists: no");
        }
        Err(error) => {
            println!("file exists: unknown");
            return Err(format!("could not inspect {}: {error}", path.display()));
        }
    }

    let config = match current_store.load() {
        Ok(config) => config,
        Err(error) => {
            println!("validation: failed");
            println!("active node: unavailable");
            println!("active rule set: unavailable");

            return Err(error.to_string());
        }
    };

    println!("validation: passed");
    println!(
        "local network: {}",
        if config.settings.allow_lan {
            "on"
        } else {
            "off"
        }
    );

    match config.active_node() {
        Some((subscription, node)) => {
            println!(
                "active subscription: {}",
                terminal_text(subscription.id.as_str())
            );
            println!("active node id: {}", terminal_text(node.id.as_str()));
            println!("active node name: {}", terminal_text(&node.name));
        }
        None => println!("active node: none"),
    }

    match config.active_rules() {
        Some(rule_set) => {
            println!(
                "active rule set id: {}",
                terminal_text(rule_set.id.as_str())
            );
            println!("active rule set name: {}", terminal_text(&rule_set.name));
        }
        None => println!("active rule set: none (connect uses Default, proxy)"),
    }

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(key: Key, value: &[&str]) -> Result<Change, String> {
        parse(key, value, TlsFragment::default())
    }

    /// A new setting must be given a key here, or be named as the app's own.
    fn key_of(change: &SettingChange) -> Option<Key> {
        Some(match change {
            SettingChange::Xray(_) => Key::Xray,
            SettingChange::TlsFragment(_) => Key::TlsFragment,
            SettingChange::AutoReconnect(_) => Key::AutoReconnect,
            SettingChange::AllowLan(_) | SettingChange::PrivateNetworks(_) => Key::Lan,
            SettingChange::ConnectionMode(_) => Key::Mode,
            SettingChange::LocalProxyPort(_) => Key::ProxyPort,
            SettingChange::ShareOnLan(_) => Key::ProxyShare,
            SettingChange::AutoUpdateSubscriptions(_) => Key::AutoUpdateSubscriptions,
            SettingChange::AutoUpdateLists(_) => Key::AutoUpdateLists,
            SettingChange::SubscriptionsViaVpn(_) => Key::SubscriptionsViaVpn,
            SettingChange::DelayMode(_) => Key::DelayMode,
            SettingChange::DelayUrl(_) => Key::DelayUrl,
            // The window, the tray, notifications and the app's own updates.
            SettingChange::CloseToTray(_)
            | SettingChange::ReduceMotion(_)
            | SettingChange::ShowCountryFlags(_)
            | SettingChange::ConnectOnStart(_)
            | SettingChange::StartupReminderHidden(_)
            | SettingChange::Notifications(_)
            | SettingChange::ListAutoUpdateHours(_)
            | SettingChange::CheckUpdates(_)
            | SettingChange::QuitAction(_) => return None,
        })
    }

    #[test]
    fn every_key_changes_the_setting_it_names() {
        for (key, value) in [
            (Key::Mode, &["proxy"][..]),
            (Key::Xray, &["always"]),
            (Key::TlsFragment, &["tlshello", "50-100", "10-20"]),
            (Key::ProxyPort, &["10808"]),
            (Key::ProxyShare, &["on"]),
            (Key::AutoReconnect, &["off"]),
            (Key::SubscriptionsViaVpn, &["on"]),
            (Key::AutoUpdateSubscriptions, &["on"]),
            (Key::AutoUpdateLists, &["on"]),
            (Key::DelayMode, &["full"]),
            (Key::DelayUrl, &["https://example.com/"]),
        ] {
            let Ok(Change::Setting(change)) = parsed(key, value) else {
                panic!("{key:?} refused {value:?}");
            };
            assert_eq!(key_of(&change), Some(key));
        }
        assert_eq!(
            parsed(Key::Lan, &["private"]),
            Ok(Change::Lan(LanAccess::Private))
        );
        assert_eq!(
            parsed(Key::KillSwitch, &["on"]),
            Ok(Change::KillSwitch(true))
        );
    }

    #[test]
    fn values_are_checked_before_saving() {
        for (key, value) in [
            (Key::Mode, &["vpn"][..]),
            (Key::Lan, &["yes"]),
            (Key::ProxyPort, &["0"]),
            (Key::ProxyPort, &["1023"]),
            (Key::ProxyPort, &["65536"]),
            (Key::ProxyShare, &["yes"]),
            (Key::Xray, &["unknown"]),
            (Key::AutoReconnect, &["on", "on"]),
            (Key::Dns, &["invalid", "example.com"]),
            (Key::Dns, &["unknown"]),
            (Key::DelayMode, &["instant"]),
            (Key::DelayUrl, &["http://example.com/"]),
            (Key::TlsFragment, &["0", "50-100", "10-20"]),
        ] {
            assert!(parsed(key, value).is_err(), "{key:?} accepted {value:?}");
        }
    }

    #[test]
    fn a_custom_dns_path_stays_private() {
        let value_of = ["192.0.2.1", "example.com", "443", "/secret"];
        let Ok(Change::Dns(dns)) = parsed(Key::Dns, &value_of) else {
            panic!("the resolver was refused");
        };
        let mut config = AppConfig::default();
        config.settings.dns = dns;
        let value = value(&config, Key::Dns);
        assert_eq!(
            text(&value),
            "example.com (192.0.2.1), port 443, custom path"
        );
        assert!(!value.to_string().contains("secret"));
    }
}
