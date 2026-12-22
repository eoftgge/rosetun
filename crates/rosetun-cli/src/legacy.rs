//! Spellings of releases up to 0.10, kept for scripts and habits. Each is
//! rewritten to today's command before parsing, so it is documented nowhere
//! else and cannot behave differently.

use std::ffi::OsString;

pub(crate) fn canonical(arguments: Vec<OsString>) -> Vec<OsString> {
    let words: Vec<&str> = arguments
        .iter()
        .map(|argument| argument.to_str().unwrap_or_default())
        .collect();
    let Some((taken, command)) = rewrite(&words) else {
        return arguments;
    };
    command
        .iter()
        .map(OsString::from)
        .chain(arguments.into_iter().skip(taken))
        .collect()
}

/// How many leading words go, and what takes their place.
fn rewrite(words: &[&str]) -> Option<(usize, &'static [&'static str])> {
    let is_path = |word: &str| !word.starts_with('-');
    Some(match words {
        ["--json"] => (0, &["status"]),
        ["connect", path] if is_path(path) => (1, &["connect", "--request"]),
        ["apply", path] if is_path(path) => (1, &["apply", "--request"]),
        ["probe"] => (1, &["node", "check"]),
        ["probe", path] if is_path(path) => (1, &["node", "check", "--request"]),
        ["temporary", ..] => (1, &["rule", "temporary", "list", "--plain"]),
        ["connections", "close", ..] => (2, &["connection", "close"]),
        ["connections", ..] => (1, &["connection", "list"]),
        ["select", ..] => (1, &["node", "select"]),
        ["nodes", ..] => (1, &["node", "list"]),
        ["exits", ..] => (1, &["exit", "list"]),
        ["rules", ..] => (1, &["rule"]),
        ["config", ..] => (1, &["settings", "path"]),
        ["mode", ..] => (1, &["settings", "set", "mode"]),
        ["xray", ..] => (1, &["settings", "set", "xray"]),
        ["lan", ..] => (1, &["settings", "set", "lan"]),
        ["proxy", "port", ..] => (2, &["settings", "set", "proxy.port"]),
        ["proxy", "share", ..] => (2, &["settings", "set", "proxy.share"]),
        ["dns", "show", ..] => (2, &["settings", "show", "dns"]),
        ["dns", "set", ..] => (2, &["settings", "set", "dns"]),
        ["lockdown", "virtual-networks", ..] => (2, &["policy", "virtual-networks"]),
        ["lockdown", "server-ports", ..] => (2, &["policy", "server-ports"]),
        // Alone they were errors; today's commands would turn protection on.
        ["lockdown", _, ..] => (1, &["policy", "lockdown"]),
        ["kill-switch", _, ..] => (1, &["policy", "kill-switch"]),
        ["reset-firewall", ..] => (1, &["policy", "reset"]),
        ["open-network", ..] => (1, &["policy", "open"]),
        ["shutdown", ..] => (1, &["stop"]),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earlier_spellings_become_todays_commands() {
        for (earlier, today) in [
            ("--json", "status --json"),
            ("connect a.json", "connect --request a.json"),
            ("apply a.json", "apply --request a.json"),
            ("probe", "node check"),
            ("probe a.json", "node check --request a.json"),
            ("temporary", "rule temporary list --plain"),
            ("connections", "connection list"),
            ("connections close 1", "connection close 1"),
            ("select s n", "node select s n"),
            ("nodes s", "node list s"),
            ("exits", "exit list"),
            ("rules test example.com", "rule test example.com"),
            ("config", "settings path"),
            ("mode proxy", "settings set mode proxy"),
            ("xray auto", "settings set xray auto"),
            ("lan private", "settings set lan private"),
            ("proxy port 10808", "settings set proxy.port 10808"),
            ("proxy share on", "settings set proxy.share on"),
            ("dns show", "settings show dns"),
            ("dns set quad9", "settings set dns quad9"),
            ("kill-switch on", "policy kill-switch on"),
            ("lockdown off", "policy lockdown off"),
            (
                "lockdown on --lan private --no-save",
                "policy lockdown on --lan private --no-save",
            ),
            ("lockdown virtual-networks on", "policy virtual-networks on"),
            ("lockdown server-ports 25565", "policy server-ports 25565"),
            ("reset-firewall", "policy reset"),
            ("open-network", "policy open"),
            ("shutdown", "stop"),
        ] {
            let split = |line: &str| line.split(' ').map(OsString::from).collect::<Vec<_>>();
            assert_eq!(canonical(split(earlier)), split(today), "{earlier}");
            assert_eq!(canonical(split(today)), split(today), "{today}");
        }
    }

    #[test]
    fn a_bare_protection_word_is_not_taken_for_turning_it_on() {
        for word in ["lockdown", "kill-switch"] {
            assert_eq!(canonical(vec![word.into()]), [word]);
        }
    }
}
