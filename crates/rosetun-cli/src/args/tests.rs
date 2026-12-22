use std::ffi::OsString;

use clap::CommandFactory;

use super::*;
use crate::usage::{self, Stop};

fn parse(line: &[&str]) -> Result<Command, String> {
    match usage::parse(line.iter().map(OsString::from)) {
        Ok(cli) => Ok(cli.command.unwrap_or(Command::Status { json: false })),
        Err(Stop::Text(text) | Stop::Error(text)) => Err(text),
    }
}

fn accepts(line: &str) -> bool {
    parse(&line.split(' ').collect::<Vec<_>>()).is_ok()
}

#[test]
fn the_command_tree_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn every_command_of_the_tree_is_parsed() {
    for line in [
        "status",
        "status --json",
        "connect",
        "connect --request a.json",
        "apply",
        "apply --request a.json",
        "disconnect",
        "reconnect",
        "reconnect --current",
        "delay",
        "delay --mode full",
        "connection list",
        "connection close 0d5c1f2e",
        "sub list",
        "sub add https://sub.example.com/token --no-hwid --user-agent Client/1 --name Example",
        "sub import - --name Example",
        "sub update",
        "sub update 1",
        "sub remove 1",
        "sub rename 1 Example",
        "sub via 1 2 node",
        "sub via 1 --none",
        "node list",
        "node list 1",
        "node select 1 node",
        "node check",
        "node check 1 node",
        "node check --request a.json",
        "rule list --set 1",
        "rule add domain:example.com --to direct",
        "rule add port:tcp:443 --to exit:1 --set 2 --priority high",
        "rule remove 1",
        "rule enable 1 --set 2",
        "rule disable 1",
        "rule move 1 3",
        "rule test example.com",
        "rule import --replace --yes -",
        "rule export",
        "rule export --selected-ids 1,2 --with-list-urls -",
        "rule temporary list",
        "rule temporary add ip:192.0.2.1 --to block",
        "rule temporary remove t1",
        "rule temporary keep t1",
        "ruleset list",
        "ruleset select 1",
        "ruleset select --none",
        "ruleset create Work",
        "ruleset rename 1 Home",
        "ruleset remove 1 --yes",
        "ruleset default 1 direct",
        "list list",
        "list add https://lists.example.com/a.srs --name Ads",
        "list update",
        "list update 1 --file a.srs",
        "list rename 1 Ads",
        "list remove 1",
        "exit list",
        "exit add --country nl",
        "exit add --node 1 node --fallback DE --name Work --via 2",
        "exit change 1 --country DE",
        "exit change 1 --no-via",
        "exit rename 1 Work",
        "exit remove 1 --yes",
        "settings show",
        "settings show dns --json",
        "settings set proxy.port 10808",
        "settings set dns 192.0.2.1 example.com 443 /path",
        "settings reset --yes",
        "settings path",
        "policy lockdown",
        "policy lockdown off",
        "policy lockdown on --lan private --no-save",
        "policy lockdown --lan private --no-save",
        "policy kill-switch",
        "policy kill-switch off",
        "policy virtual-networks on",
        "policy server-ports 25565,8080",
        "policy server-ports off",
        "policy open",
        "policy reset",
        "stop",
        "completions bash",
    ] {
        assert!(accepts(line), "refused: {line}");
    }
    assert!(matches!(parse(&[]), Ok(Command::Status { json: false })));
}

/// The VM stands and the installer still use these, also against 0.10.
#[test]
fn commands_of_the_stands_are_parsed() {
    for line in [
        "connect request.json",
        "apply request.json",
        "temporary",
        "connections",
        "probe",
        "shutdown",
        "open-network",
        "reset-firewall",
        "lockdown on",
        "lockdown off",
        "lockdown on --lan on",
        "lockdown on --lan off",
        "lockdown on --lan private",
        "lockdown virtual-networks on",
        "lockdown virtual-networks off",
    ] {
        assert!(accepts(line), "refused: {line}");
    }
}

#[test]
fn wrong_arguments_are_refused() {
    for line in [
        "unknown",
        "status extra",
        "connect a b",
        "apply a b",
        "probe a b",
        "delay extra",
        "delay --mode instant",
        "delay --mode",
        "reconnect extra",
        "disconnect extra",
        "connections extra",
        "connection close",
        "connection close a b",
        "exits extra",
        "temporary extra",
        "config extra",
        "shutdown extra",
        "open-network extra",
        "reset-firewall now",
        "select 1",
        "select 1 node extra",
        "nodes 1 2",
        "nodes --unknown",
        "sub",
        "sub unknown",
        "sub add",
        "sub add --no-hwid",
        "sub add https://example.com/token --unknown",
        "sub add https://example.com/token --name",
        "sub add https://example.com/token --name --no-hwid",
        "sub add https://example.com/token --no-hwid --no-hwid",
        "sub add https://example.com/token --name A --name B",
        "sub update 1 2",
        "sub list extra",
        "sub remove",
        "sub via 1",
        "sub via 1 2",
        "sub via 1 2 node --none",
        "node check 1",
        "node check 1 node --request a.json",
        "rule add domain:example.com",
        "rule add example.com --to direct",
        "rule add domain:example.com --to vpn",
        "rule move 1 0",
        "rule import",
        "rule export --yes",
        "rule export a b",
        "rule export --selected-ids --with-list-urls",
        "rule export --selected-ids 1,,2",
        "ruleset select",
        "ruleset select 1 --none",
        "ruleset default 1 block",
        "list add https://lists.example.com/a.srs",
        "list update --file a.srs",
        "exit add",
        "exit add --country NL --node 1 node",
        "exit add --country XX",
        "exit add --country NL --fallback DE",
        "exit change 1",
        "exit change 1 --via 2 --no-via",
        "settings set mode",
        "settings set unknown on",
        "policy",
        "policy lockdown on now",
        "policy lockdown on --no-save",
        "policy server-ports 0",
        "policy virtual-networks",
        "policy virtual-networks yes",
        "lockdown",
        "kill-switch",
        "lockdown on --lan on --other",
    ] {
        assert!(!accepts(line), "accepted: {line}");
    }
    for empty in [
        &["sub", "add", ""][..],
        &["sub", "add", "https://example.com/token", "--name", ""],
        &["node", "list", ""],
    ] {
        assert!(parse(empty).is_err(), "accepted {empty:?}");
    }
}

/// The app runs these elevated and reads only the exit code, so a change of
/// their meaning would go unnoticed there.
#[test]
fn the_commands_of_the_app_keep_their_meaning() {
    for (word, expected) in [
        ("off", LanArg::Off),
        ("on", LanArg::On),
        ("private", LanArg::Private),
    ] {
        assert!(matches!(
            parse(&["policy", "lockdown", "on", "--lan", word, "--no-save"]),
            Ok(Command::Policy(PolicyCommand::Lockdown {
                state: Toggle::On,
                lan: Some(lan),
                no_save: true,
            })) if lan == expected
        ));
    }
    assert!(matches!(
        parse(&["policy", "lockdown", "off"]),
        Ok(Command::Policy(PolicyCommand::Lockdown {
            state: Toggle::Off,
            lan: None,
            no_save: false,
        }))
    ));
    assert!(matches!(
        parse(&["policy", "server-ports", "25565,8080"]),
        Ok(Command::Policy(PolicyCommand::ServerPorts { ports })) if ports.0 == [8080, 25565]
    ));
    assert!(matches!(
        parse(&["policy", "server-ports", "off"]),
        Ok(Command::Policy(PolicyCommand::ServerPorts { ports })) if ports.0.is_empty()
    ));
}

#[test]
fn only_add_and_update_go_to_the_network() {
    for (line, network) in [
        (&["sub", "add", "https://example.com/token"][..], true),
        (&["sub", "update"], true),
        (&["sub", "list"], false),
        (&["sub", "remove", "1"], false),
    ] {
        let Ok(Command::Sub(command)) = parse(line) else {
            panic!("refused {line:?}");
        };
        assert_eq!(command.uses_network(), network);
    }
}

#[test]
fn errors_do_not_repeat_what_was_typed() {
    let secret = "https://sub.example.com/private-token?key=query-secret";
    let option = format!("--name={secret}");
    let flag = format!("--{secret}");
    for line in [
        &[secret][..],
        &["sub", secret],
        &["sub", "add", secret, secret],
        &["sub", "add", secret, &option, &option],
        &["sub", "add", secret, &flag],
        &["sub", "list", secret],
        &["sub", "update", "1", secret],
        &["sub", "via", "1", secret],
        &["node", "check", secret],
        &["delay", "--mode", secret],
        &["rule", "add", secret, "--to", "direct"],
        &["rule", "add", "domain:example.com", "--to", secret],
        &["rule", "move", "1", secret],
        &["exit", "add", "--country", secret],
        &["settings", "show", secret],
        &["settings", "set", secret, "on"],
        &["policy", "lockdown", secret],
        &["policy", "server-ports", secret],
        &["completions", secret],
    ] {
        let Err(error) = parse(line) else {
            panic!("accepted {line:?}");
        };
        for part in ["private-token", "query-secret", "sub.example.com"] {
            assert!(!error.contains(part), "{line:?}: {error}");
        }
    }
}

#[test]
fn errors_name_the_known_part_and_the_usage() {
    let error = |line: &[&str]| parse(line).err().unwrap();
    let command = error(&["disconect"]);
    assert!(
        command.contains("did you mean") && command.contains("disconnect"),
        "{command}"
    );
    assert!(error(&["exit"]).contains("rename"));
    let mode = error(&["delay", "--mode", "instant"]);
    assert!(
        mode.contains("--mode") && mode.contains("full, repeated"),
        "{mode}"
    );
    let missing = error(&["rule", "add", "domain:example.com"]);
    assert!(
        missing.contains("--to") && missing.contains("Usage:"),
        "{missing}"
    );
}
