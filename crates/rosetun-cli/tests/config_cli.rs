//! Commands that change the saved configuration, run as a user runs them.
//! The service of this computer is kept out: its Lockdown or session would
//! change the answers.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Account(PathBuf);

impl Account {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rosetun-config-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    fn run(&self, line: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rosetun"))
            .args(line.split(' '))
            .env("ROSETUN_CONFIG", self.0.join("config.json"))
            .env("ROSETUN_HELPER_ENDPOINT", self.0.join("no-service"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn ok(&self, line: &str) -> String {
        let output = self.run(line);
        assert!(
            output.status.success(),
            "{line}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn refused(&self, line: &str) -> String {
        let output = self.run(line);
        assert_eq!(output.status.code(), Some(1), "{line}");
        String::from_utf8(output.stderr).unwrap()
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rules_are_edited_in_the_active_set() {
    let account = Account::new();
    assert!(
        account
            .refused("rule add domain:example.com --to direct")
            .contains("no rule set is active")
    );
    assert_eq!(account.ok("ruleset create Work"), "rule set created: 1\n");
    account.ok("rule add domain:example.com --to direct");
    account.ok("rule add ip:192.0.2.0/24 --to block");
    assert!(
        account
            .refused("rule add domain:example.com --to proxy")
            .contains("already in the set")
    );
    account.ok("rule disable 1");
    account.ok("rule move 1 1");
    account.ok("ruleset default 1 direct");
    assert_eq!(
        account.ok("rule list"),
        "POS\tID\tSTATE\tCONDITION\tTO\tPRIORITY\n\
         1\t1\toff\t*.example.com\tdirect\tnormal\n\
         2\t2\ton\tip:192.0.2.0/24\tblock\tnormal\n\
         -\t-\ton\tdefault\tdirect\tnormal\n"
    );
    account.ok("rule remove 1 --set 1");
    assert!(account.refused("rule remove 1").contains("does not exist"));

    // Nobody answers the question, so the set stays.
    account.refused("ruleset remove 1");
    assert!(account.ok("ruleset list").contains("* 1\tWork\t1\tdirect"));
    account.ok("ruleset remove 1 --yes");
    assert!(!account.ok("ruleset list").contains("Work"));
}

#[test]
fn a_removed_exit_leaves_its_rules_blocking() {
    let account = Account::new();
    account.ok("ruleset create Work");
    assert_eq!(account.ok("exit add --country nl"), "exit added: 1\n");
    assert_eq!(
        account.ok("exit add --country NL"),
        "exit already there: 1\n"
    );
    account.ok("exit change 1 --country DE");
    account.ok("exit rename 1 Office");
    assert!(account.ok("exit list").contains("1\tOffice\tcountry DE"));
    account.ok("rule add domain:example.com --to exit:1");
    account.refused("exit remove 1");
    account.ok("exit remove 1 --yes");
    assert!(account.ok("rule list").contains("*.example.com\tblock"));
    assert!(
        account
            .refused("rule add domain:example.org --to exit:1")
            .contains("exit does not exist")
    );
}

#[test]
fn lists_are_kept_while_a_rule_uses_them() {
    let account = Account::new();
    account.ok("ruleset create Work");
    let file = account.0.join("ads.txt");
    std::fs::write(&file, "example.com\n").unwrap();
    let file = file.to_str().unwrap();
    assert!(!file.contains(' '), "the test splits arguments at spaces");
    assert_eq!(
        account.ok(&format!("list add {file} --name Ads")),
        "list added: 1\n"
    );
    account.ok("rule add list:1 --to block");
    assert!(account.refused("list remove 1").contains("used by"));
    account.ok("rule remove 1");
    account.ok(&format!("list update 1 --file {file}"));
    account.ok("list rename 1 Trackers");
    assert!(account.ok("list list").contains("1\tTrackers\ttext"));
    account.ok("list remove 1");
}

#[test]
fn settings_are_shown_as_they_are_set() {
    let account = Account::new();
    for (key, value) in [
        ("xray", "always"),
        ("proxy.port", "20808"),
        ("auto-reconnect", "off"),
        ("delay-mode", "full"),
        ("delay-url", "https://example.com/"),
        ("auto-update.lists", "off"),
    ] {
        account.ok(&format!("settings set {key} {value}"));
        assert_eq!(
            account.ok(&format!("settings show {key}")),
            format!("{key}: {value}\n")
        );
    }
    account.ok("settings set tls-fragment tlshello 50-100 10-20");
    account.ok("settings set xray off");
    assert!(
        account
            .refused("settings set tls-fragment on")
            .contains("needs Xray")
    );
    let all: serde_json::Value = serde_json::from_str(&account.ok("settings show --json")).unwrap();
    assert_eq!(all["proxy.port"], 20808);
    assert_eq!(all["auto-reconnect"], false);
    assert_eq!(all["dns"]["name"], "cloudflare-dns.com");
}

#[test]
fn proxy_mode_waits_until_rules_by_program_are_off() {
    let account = Account::new();
    account.ok("ruleset create Work");
    account.ok("rule add process:app.exe --to direct");
    assert!(
        account
            .refused("settings set mode proxy")
            .contains("rules by program")
    );
    assert_eq!(account.ok("settings show mode"), "mode: tun\n");
    account.ok("rule disable 1");
    account.ok("settings set mode proxy");
}

#[test]
fn help_and_version_go_to_standard_output() {
    let account = Account::new();
    assert!(account.ok("--version").starts_with("rosetun "));
    assert!(account.ok("--help").contains("Usage: rosetun"));
    assert!(account.ok("rule add --help").contains("list:<list-id>"));
    assert!(account.ok("completions bash").contains("rosetun"));
}
