use rosetun_config::{ConnectionMode, DelayMode, DnsSettings, Settings, XrayUse};
use rosetun_core::{DnsPreset, SettingChange, Store, change_setting, terminal_text};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Show,
    Dns,
    SetDns(DnsSettings),
    KillSwitch(bool),
    Change(SettingChange),
}

pub(crate) fn parse(args: &[&str]) -> Result<Command, String> {
    let toggle = |value: &str| match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("expected on or off".to_owned()),
    };
    let change = match args {
        ["settings", "show"] => return Ok(Command::Show),
        ["settings", "set", "auto-reconnect", value] => SettingChange::AutoReconnect(toggle(value)?),
        ["settings", "set", "subscriptions-via-vpn", value] => SettingChange::SubscriptionsViaVpn(toggle(value)?),
        ["settings", "set", "delay-mode", value] => SettingChange::DelayMode(
            value.parse::<DelayMode>().map_err(|_| "delay-mode takes full or repeated")?
        ),
        ["settings", ..] => return Err("use settings show or settings set <auto-reconnect|subscriptions-via-vpn|delay-mode> <value>".to_owned()),
        ["kill-switch", value] => return Ok(Command::KillSwitch(toggle(value)?)),
        ["kill-switch", ..] => return Err("kill-switch requires on or off".to_owned()),
        ["mode", "tun"] => SettingChange::ConnectionMode(ConnectionMode::Tun),
        ["mode", "proxy"] => SettingChange::ConnectionMode(ConnectionMode::SystemProxy),
        ["mode", ..] => return Err("mode requires tun or proxy".to_owned()),
        ["proxy", "port", value] => {
            let port = rosetun_core::parse_local_proxy_port(value)
                .ok_or("proxy port requires a number from 1024 to 65535")?;
            SettingChange::LocalProxyPort(port)
        }
        ["proxy", "share", value] => SettingChange::ShareOnLan(toggle(value)?),
        ["proxy", ..] => return Err("use proxy port <port> or proxy share <on|off>".to_owned()),
        ["dns", "show"] => return Ok(Command::Dns),
        ["dns", "set", name] => {
            let preset = match *name {
                "cloudflare" => DnsPreset::Cloudflare,
                "google" => DnsPreset::Google,
                "quad9" => DnsPreset::Quad9,
                _ => return Err("unknown DNS preset".to_owned()),
            };
            return Ok(Command::SetDns(preset.settings()));
        }
        ["dns", "set", ip, name, extra @ ..] if extra.len() <= 2 => {
            let port = extra.first().copied().unwrap_or_default();
            let path = extra.get(1).copied().unwrap_or_default();
            return rosetun_core::parse_dns_input(ip, name, port, path)
                .map(Command::SetDns).map_err(|error| error.to_string());
        }
        _ => return Err("use dns show or dns set <preset|ip tls-name [port [path]]>".to_owned()),
    };
    Ok(Command::Change(change))
}

pub(crate) fn run(command: Command) -> Result<(), String> {
    let store = Store::open_default().map_err(|error| error.to_string())?;
    match command {
        Command::Show | Command::Dns => {
            let config = store.load().map_err(|error| error.to_string())?;
            let settings = &config.settings;
            if command == Command::Show {
                println!("saved settings");
                println!("mode: {}", mode(settings.connection_mode));
                println!("kill-switch: {}", on_off(settings.kill_switch));
                println!(
                    "lan: {}",
                    lan(settings.allow_lan, settings.private_networks)
                );
                println!("proxy port: {}", settings.local_proxy.port);
                println!("proxy share: {}", on_off(settings.local_proxy.share_on_lan));
                println!("auto-reconnect: {}", on_off(settings.auto_reconnect));
                println!(
                    "subscriptions-via-vpn: {}",
                    on_off(config.interface.subscriptions_via_vpn)
                );
                println!(
                    "delay-mode: {}",
                    match config.interface.delay_mode {
                        DelayMode::Full => "full",
                        DelayMode::Repeated => "repeated",
                    }
                );
                println!(
                    "xray: {}",
                    match settings.xray {
                        XrayUse::Auto => "auto",
                        XrayUse::Off => "off",
                        XrayUse::Always => "always",
                    }
                );
            }
            println!("{}", dns_summary(settings));
            return Ok(());
        }
        Command::SetDns(dns) => {
            rosetun_core::set_dns(&store, dns).map_err(|error| error.to_string())?;
        }
        Command::KillSwitch(enabled) => {
            rosetun_core::set_kill_switch(&store, enabled).map_err(|error| error.to_string())?;
        }
        Command::Change(change) => {
            if matches!(
                change,
                SettingChange::ConnectionMode(ConnectionMode::SystemProxy)
            ) {
                eprintln!(
                    "Only applications using the proxy are tunneled. With the kill switch or Lockdown, other applications may lose network access."
                );
            }
            change_setting(&store, change).map_err(|error| error.to_string())?;
        }
    }
    println!("saved");
    Ok(())
}

pub(crate) fn mode(mode: ConnectionMode) -> &'static str {
    match mode {
        ConnectionMode::Tun => "tun",
        ConnectionMode::SystemProxy => "proxy",
    }
}

pub(crate) fn lan(enabled: bool, private: bool) -> &'static str {
    match (enabled, private) {
        (false, _) => "off",
        (true, true) => "private",
        (true, false) => "on",
    }
}

fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

fn dns_summary(settings: &Settings) -> String {
    let dns = &settings.dns;
    // A custom DoH path can identify the account.
    format!(
        "dns: {} ({}), port {}, {} path",
        terminal_text(&dns.server_name),
        dns.server,
        dns.port.unwrap_or(443),
        if dns.path.is_some() {
            "custom"
        } else {
            "default"
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_before_saving() {
        assert_eq!(
            parse(&["mode", "proxy"]),
            Ok(Command::Change(SettingChange::ConnectionMode(
                ConnectionMode::SystemProxy
            )))
        );
        assert_eq!(
            parse(&["settings", "set", "auto-reconnect", "off"]),
            Ok(Command::Change(SettingChange::AutoReconnect(false)))
        );
        assert_eq!(parse(&["kill-switch", "on"]), Ok(Command::KillSwitch(true)));
        for value in ["0", "1023", "65536", "abc"] {
            assert!(parse(&["proxy", "port", value]).is_err());
        }
        assert_eq!(
            parse(&["proxy", "port", "10808"]),
            Ok(Command::Change(SettingChange::LocalProxyPort(10808)))
        );
        assert!(parse(&["settings", "set", "unknown", "on"]).is_err());
        assert!(parse(&["proxy", "share", "yes"]).is_err());
        assert!(parse(&["dns", "set", "invalid", "example.com"]).is_err());
    }

    #[test]
    fn custom_dns_path_stays_private() {
        let Command::SetDns(dns) =
            parse(&["dns", "set", "192.0.2.1", "example.com", "443", "/secret"]).unwrap()
        else {
            panic!()
        };
        let summary = dns_summary(&Settings {
            dns,
            ..Settings::default()
        });
        assert!(summary.contains("example.com"));
        assert!(!summary.contains("secret"));
    }
}
