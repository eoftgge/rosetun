use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;
use crate::cgroup::CgroupPath;

#[derive(Debug, Default)]
struct FakeNft {
    unusable: Option<String>,
    /// The table as `nft list table` prints it.
    table: Mutex<Option<String>>,
    applied: Mutex<Vec<String>>,
    fail_next: Mutex<bool>,
}

impl FakeNft {
    /// What a crashed session of `scope` left.
    fn left(scope: ProtectionScope) -> Arc<Self> {
        let nft = Arc::new(Self::default());
        let script = nftables::replace(&Rules {
            lan: None,
            scope,
            allow_lan: false,
            engines: Some(&leaves().engines),
            proxy_helper: None,
            hold: None,
            tunnel: None,
            lockdown: None,
        });
        *nft.table.lock().unwrap() = Some(script[nftables::remove().len()..].to_owned());
        nft
    }

    fn applied(&self) -> Vec<String> {
        self.applied.lock().unwrap().clone()
    }

    fn has_table(&self) -> bool {
        self.table.lock().unwrap().is_some()
    }
}

impl Nft for FakeNft {
    fn check(&self) -> Result<(), String> {
        self.unusable.clone().map_or(Ok(()), Err)
    }

    fn apply(&self, script: &str) -> Result<(), RoutingError> {
        if std::mem::take(&mut *self.fail_next.lock().unwrap()) {
            return Err(RoutingError::Route("nft failed".to_owned()));
        }
        self.applied.lock().unwrap().push(script.to_owned());
        *self.table.lock().unwrap() = script
            .find("table inet rosetun {")
            .map(|start| script[start..].to_owned());
        Ok(())
    }

    fn list_table(&self) -> Result<Option<String>, RoutingError> {
        Ok(self.table.lock().unwrap().clone())
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A folder standing in for the system: `cgroup` is the cgroup v2
/// mount, `lib` the service's state folder, `wants` the boot target's
/// links.
struct Mount(PathBuf);

impl Mount {
    /// A cgroup v2 mount with the unit's leaves, or without the leaves.
    fn new(with_leaves: bool) -> Self {
        let mount = Self(std::env::temp_dir().join(format!(
            "rosetun-cgroup-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        std::fs::create_dir_all(mount.cgroup()).unwrap();
        std::fs::create_dir_all(mount.0.join("lib")).unwrap();
        std::fs::create_dir_all(mount.0.join("wants")).unwrap();
        std::fs::write(
            mount.cgroup().join("cgroup.controllers"),
            "cpu memory pids\n",
        )
        .unwrap();
        if with_leaves {
            std::fs::create_dir_all(leaves().engines.under(&mount.cgroup())).unwrap();
            std::fs::create_dir_all(leaves().helper.under(&mount.cgroup())).unwrap();
        }
        mount
    }

    fn cgroup(&self) -> PathBuf {
        self.0.join("cgroup")
    }

    fn record(&self) -> PathBuf {
        self.0.join("lib").join("lockdown")
    }

    fn paths(&self) -> Paths {
        Paths {
            mount: self.cgroup(),
            record: self.record(),
            upgrade_stop: self.0.join("upgrade-stop"),
            wants: vec![self.0.join("wants")],
        }
    }

    /// What `systemctl enable rosetun-lockdown` leaves.
    fn enable_unit(&self) {
        std::fs::write(self.0.join("wants").join(LOCKDOWN_UNIT), "[Unit]\n").unwrap();
    }

    /// A scope as `systemd-run --user --scope --unit=…` makes it.
    fn scope(&self, uid: u32, scope: &str) -> PathBuf {
        let path = self.cgroup().join(format!(
            "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{scope}"
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn leaves() -> Leaves {
    Leaves::of(&CgroupPath::parse("/system.slice/rosetun-helper.service").unwrap()).unwrap()
}

fn backend(nft: &Arc<FakeNft>, mount: &Mount) -> NftBackend {
    NftBackend::with(
        Arc::clone(nft) as Arc<dyn Nft>,
        Ok(leaves()),
        mount.paths(),
        Arc::new(|uid| uid == 1000),
    )
}

fn plan(scope: ProtectionScope) -> RoutingPlan {
    RoutingPlan {
        proxy_application: None,
        scope,
        allow_lan: false,
        lan: Default::default(),
        lockdown: false,
        shared_proxy: None,
    }
}

#[test]
fn protection_is_offered_only_when_every_condition_holds() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let ready = backend(&nft, &mount);
    assert!(ready.capabilities().kill_switch);
    assert!(!ready.capabilities().lockdown);
    assert_eq!(ready.unavailable_reason(), None);

    let outside = NftBackend::with(
        Arc::clone(&nft) as Arc<dyn Nft>,
        Err(NOT_THE_SERVICE.to_owned()),
        mount.paths(),
        Arc::new(|_| true),
    );
    assert!(!outside.capabilities().kill_switch);
    assert!(
        outside
            .unavailable_reason()
            .unwrap()
            .contains("rosetun-helper.service")
    );

    let bare = Mount::new(false);
    let no_leaves = backend(&nft, &bare);
    assert!(
        no_leaves
            .unavailable_reason()
            .unwrap()
            .contains("engines' cgroup")
    );

    let no_v2 = Mount::new(true);
    std::fs::remove_file(no_v2.cgroup().join("cgroup.controllers")).unwrap();
    assert!(
        backend(&nft, &no_v2)
            .unavailable_reason()
            .unwrap()
            .contains("cgroup v2")
    );

    let foreign = Arc::new(FakeNft {
        unusable: Some("/usr/sbin/nft is not a regular file owned by root alone".to_owned()),
        ..FakeNft::default()
    });
    assert!(!backend(&foreign, &mount).capabilities().kill_switch);
}

#[test]
fn without_the_units_leaves_nothing_is_installed() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut outside = NftBackend::with(
        Arc::clone(&nft) as Arc<dyn Nft>,
        Err(NOT_THE_SERVICE.to_owned()),
        mount.paths(),
        Arc::new(|_| true),
    );
    for scope in [ProtectionScope::AllTraffic, ProtectionScope::DnsOnly] {
        assert!(matches!(
            outside.begin_protection(&plan(scope), &[]),
            Err(RoutingError::Unavailable(_))
        ));
    }
    assert!(nft.applied().is_empty());
}

#[test]
fn a_session_installs_phase_one_and_removes_the_table_on_teardown() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    assert!(nft.applied()[0].contains("policy drop;"));
    assert!(
        backend
            .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
            .is_err()
    );
    guard.revert().unwrap();
    assert_eq!(nft.applied().last().unwrap(), &nftables::remove());
    assert!(!nft.has_table());
}

#[test]
fn a_reconnect_changes_the_rules_in_one_transaction() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let mut guard = backend
        .begin_protection(&plan(ProtectionScope::DnsOnly), &[])
        .unwrap();
    let before = nft.applied().len();
    guard
        .prepare_reconnect(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    let applied = nft.applied();
    assert_eq!(applied.len(), before + 1, "exactly one transaction");
    let script = applied.last().unwrap();
    // Replace in place: never a bare removal, which would open the network.
    assert!(script.starts_with(&nftables::remove()));
    assert!(script.contains("policy drop;"));
    assert!(!script.contains("oif \"rosetun"));
    assert!(nft.has_table());
}

#[test]
fn a_failed_reconnect_keeps_the_rules_it_had() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let mut guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    *nft.fail_next.lock().unwrap() = true;
    assert!(
        guard
            .prepare_reconnect(&plan(ProtectionScope::DnsOnly), &[])
            .is_err()
    );
    assert!(nft.applied().last().unwrap().contains("policy drop;"));
}

#[test]
fn a_tunnel_that_is_not_there_is_not_authorized() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let mut guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    let before = nft.applied().len();
    let missing = TunnelInterface {
        alias: "rosetun-none".to_owned(),
        ipv4: Ipv4Addr::new(192, 0, 2, 1),
    };
    assert!(
        guard
            .authorize_tunnel(&missing)
            .unwrap_err()
            .is_tunnel_not_ready()
    );
    let unsafe_name = TunnelInterface {
        alias: "tun\"0".to_owned(),
        ipv4: Ipv4Addr::new(192, 0, 2, 1),
    };
    assert!(matches!(
        guard.authorize_tunnel(&unsafe_name),
        Err(RoutingError::Tun { .. })
    ));
    assert_eq!(nft.applied().len(), before);
}

#[test]
fn an_existing_interface_is_authorized_once() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let mut guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    // Loopback stands in for the TUN: it exists, is up and has its address.
    let lo = TunnelInterface {
        alias: "lo".to_owned(),
        ipv4: Ipv4Addr::LOCALHOST,
    };
    guard.authorize_tunnel(&lo).unwrap();
    let count = nft.applied().len();
    assert!(
        nft.applied()
            .last()
            .unwrap()
            .contains("\t\toif \"lo\" accept\n\t\toif \"lo\" accept")
    );
    guard.authorize_tunnel(&lo).unwrap();
    assert_eq!(nft.applied().len(), count);
}

#[test]
fn a_kill_switch_table_found_at_start_is_the_hold_after_a_crash() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    let status = backend.lockdown_status().unwrap();
    assert!(status.enabled && status.upgrade_hold);
    // The service "repairs" it: the hold's own rules replace the leftovers.
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    let script = nft.applied().last().unwrap().clone();
    assert_eq!(script, hold_rules(Some(&leaves())));
    assert!(script.contains("/helper\" meta l4proto { tcp, udp } th dport 53 accept"));
}

#[test]
fn a_dns_lock_found_at_start_is_removed_and_the_network_stays_open() {
    let nft = FakeNft::left(ProtectionScope::DnsOnly);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    let status = backend.lockdown_status().unwrap();
    assert!(!status.enabled && !status.upgrade_hold);
    assert_eq!(nft.applied(), [nftables::remove()]);
    assert!(!nft.has_table());
    // Asked again, there is nothing left to find.
    assert!(!backend.lockdown_status().unwrap().enabled);
    assert_eq!(nft.applied().len(), 1);
}

#[test]
fn an_unrecognised_table_found_at_start_is_held() {
    let nft = Arc::new(FakeNft::default());
    *nft.table.lock().unwrap() = Some(
        "table inet rosetun {\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n\t}\n}\n"
            .to_owned(),
    );
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    let status = backend.lockdown_status().unwrap();
    assert!(status.enabled && status.upgrade_hold);
    assert!(nft.applied().is_empty());
    assert!(nft.has_table());
}

#[test]
fn a_clean_start_has_no_hold_and_nothing_to_lift() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    assert!(!backend.lockdown_status().unwrap().enabled);
    assert!(!backend.disable_lockdown().unwrap());
    assert!(backend.permit_in_lockdown(&[]).is_err());
    backend.release_on_stop().unwrap();
    assert!(nft.applied().is_empty());
}

fn apps(gui: bool, cli: bool) -> LockdownApps {
    LockdownApps {
        gui: gui.then(|| PathBuf::from("/usr/lib/rosetun/rosetun-gui")),
        cli: cli.then(|| PathBuf::from("/usr/lib/rosetun/rosetun")),
        service: None,
    }
}

fn lan() -> crate::lan::LanAccess {
    crate::lan::LanAccess::default()
}

const GUI_PERMIT: &str = "\"user.slice/user-1000.slice/user@1000.service/app.slice/rosetun-gui.scope\" meta l4proto tcp accept";

#[test]
fn lockdown_is_offered_only_with_the_boot_unit_enabled() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    assert!(!backend.capabilities().lockdown);
    mount.enable_unit();
    assert_eq!(
        backend.capabilities(),
        ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        }
    );
    let bare = Mount::new(false);
    bare.enable_unit();
    assert!(!super::tests::backend(&nft, &bare).capabilities().lockdown);
}

#[test]
fn lockdown_writes_its_record_and_its_rules_and_survives_a_normal_stop() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    let status = backend
        .enable_lockdown(Some(&lan()), &LockdownApps::default())
        .unwrap();
    assert!(status.enabled && status.allow_lan && !status.upgrade_hold);
    assert_eq!(
        state::read(&mount.record()),
        Stored::Saved(Saved {
            allow_lan: true,
            private_networks: false
        })
    );
    let script = nft.applied().last().unwrap().clone();
    assert!(script.contains("hook input"));
    assert!(script.contains("/helper\" meta l4proto { tcp, udp } th dport 53 accept"));
    assert!(script.contains("/engines\" accept"));
    assert!(!script.contains("ct direction reply"));
    backend.release_on_stop().unwrap();
    assert!(nft.has_table());
    assert!(mount.record().exists());
}

#[test]
fn turning_lockdown_off_removes_the_record_and_the_table() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    assert!(backend.disable_lockdown().unwrap());
    assert!(!mount.record().exists());
    assert!(!nft.has_table());
    assert!(!backend.disable_lockdown().unwrap());
}

#[test]
fn a_failed_table_write_leaves_neither_record_nor_rules() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    *nft.fail_next.lock().unwrap() = true;
    assert!(
        backend
            .enable_lockdown(None, &LockdownApps::default())
            .is_err()
    );
    assert!(!mount.record().exists());
    assert!(!backend.lockdown_status().unwrap().enabled);
}

#[test]
fn a_failed_removal_keeps_the_record_with_the_rules() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend
        .enable_lockdown(Some(&lan()), &LockdownApps::default())
        .unwrap();
    *nft.fail_next.lock().unwrap() = true;
    assert!(backend.disable_lockdown().is_err());
    assert!(matches!(state::read(&mount.record()), Stored::Saved(saved) if saved.allow_lan));
    assert!(backend.lockdown_status().unwrap().enabled);
}

#[test]
fn the_record_found_at_start_is_lockdown_not_the_hold() {
    // A crash under Lockdown left a session's table behind.
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    state::write(
        &mount.record(),
        Saved {
            allow_lan: true,
            private_networks: true,
        },
    )
    .unwrap();
    let backend = backend(&nft, &mount);
    let status = backend.lockdown_status().unwrap();
    assert!(status.enabled && !status.upgrade_hold);
    assert!(status.allow_lan && status.private_networks);
    assert!(nft.applied().is_empty());
    // The service writes Lockdown's rules for the leaves of this start.
    backend
        .enable_lockdown(Some(&lan()), &apps(true, true))
        .unwrap();
    assert!(nft.applied().last().unwrap().contains("hook input"));
}

#[test]
fn a_corrupt_record_at_start_is_lockdown_without_the_local_network() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    state::write(&mount.record(), Saved::default()).unwrap();
    std::fs::write(mount.record(), "rosetun lockdown 9\n").unwrap();
    let backend = backend(&nft, &mount);
    let status = backend.lockdown_status().unwrap();
    assert!(status.enabled && !status.allow_lan && !status.upgrade_hold);
    // Turning it on again repairs the record.
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    assert_eq!(
        state::read(&mount.record()),
        Stored::Saved(Saved::default())
    );
}

#[test]
fn the_programs_scopes_are_permitted_only_without_a_session() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    mount.scope(1000, GUI_SCOPE);
    // Not in group rosetun.
    mount.scope(1001, GUI_SCOPE);
    let mut backend = backend(&nft, &mount);
    backend.enable_lockdown(None, &apps(true, false)).unwrap();
    let script = nft.applied().last().unwrap().clone();
    assert!(script.contains(GUI_PERMIT), "{script}");
    assert!(!script.contains("user-1001"));

    let mut locked = plan(ProtectionScope::AllTraffic);
    locked.lockdown = true;
    let guard = backend.begin_protection(&locked, &[]).unwrap();
    let session = nft.applied().last().unwrap().clone();
    assert!(!session.contains("rosetun-gui.scope"));
    assert!(session.contains("hook input"));
    // Teardown keeps them away until the service gives them back.
    guard.revert().unwrap();
    assert!(!nft.applied().last().unwrap().contains("rosetun-gui.scope"));
    assert!(nft.applied().last().unwrap().contains("hook input"));
    backend.enable_lockdown(None, &apps(true, false)).unwrap();
    assert!(nft.applied().last().unwrap().contains(GUI_PERMIT));
}

#[test]
fn a_scope_that_appears_or_is_made_again_is_permitted_on_refresh() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend.enable_lockdown(None, &apps(true, true)).unwrap();
    assert!(!nft.applied().last().unwrap().contains("scope"));
    let count = nft.applied().len();
    backend.refresh_lockdown_programs().unwrap();
    assert_eq!(nft.applied().len(), count, "nothing changed");

    let scope = mount.scope(1000, GUI_SCOPE);
    backend.refresh_lockdown_programs().unwrap();
    assert!(nft.applied().last().unwrap().contains(GUI_PERMIT));
    let count = nft.applied().len();

    let keep = mount.0.join("old-scope");
    std::fs::rename(&scope, &keep).unwrap();
    std::fs::create_dir(&scope).unwrap();
    backend.refresh_lockdown_programs().unwrap();
    assert_eq!(nft.applied().len(), count + 1, "a new cgroup ID");
}

#[test]
fn a_lockdown_turned_on_during_the_hold_becomes_the_users_when_it_ends() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    assert!(backend.lockdown_status().unwrap().upgrade_hold);
    let status = backend
        .enable_lockdown(Some(&lan()), &LockdownApps::default())
        .unwrap();
    assert!(status.upgrade_hold);
    assert!(!mount.record().exists());
    assert_eq!(nft.applied().last().unwrap(), &hold_rules(Some(&leaves())));
    backend.end_upgrade_hold().unwrap();
    let status = backend.lockdown_status().unwrap();
    assert!(status.enabled && status.allow_lan && !status.upgrade_hold);
    assert!(matches!(state::read(&mount.record()), Stored::Saved(saved) if saved.allow_lan));
    assert!(nft.applied().last().unwrap().contains("hook input"));
}

#[test]
fn server_checks_need_no_permit_of_their_own_under_lockdown() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    let count = nft.applied().len();
    drop(backend.permit_in_lockdown(&[]).unwrap());
    assert_eq!(nft.applied().len(), count);
}

#[test]
fn at_boot_without_a_record_nothing_is_written() {
    let mount = Mount::new(false);
    let nft = FakeNft {
        unusable: Some("no nft".to_owned()),
        ..FakeNft::default()
    };
    assert_eq!(
        restore_from(&nft, &mount.record()).unwrap(),
        BootRestore::Off
    );
    assert!(nft.applied().is_empty());
}

#[test]
fn at_boot_the_record_closes_the_network_before_the_service_starts() {
    let mount = Mount::new(false);
    let saved = Saved {
        allow_lan: true,
        private_networks: false,
    };
    state::write(&mount.record(), saved).unwrap();
    let nft = FakeNft::default();
    assert_eq!(
        restore_from(&nft, &mount.record()).unwrap(),
        BootRestore::On { allow_lan: true }
    );
    assert_eq!(nft.applied(), [boot_rules(saved)]);
    // Started again with the service's table in place: it stays.
    assert_eq!(
        restore_from(&nft, &mount.record()).unwrap(),
        BootRestore::AlreadyInPlace
    );
    assert_eq!(nft.applied().len(), 1);
}

#[test]
fn at_boot_a_corrupt_record_closes_the_network_without_the_local_network() {
    let mount = Mount::new(false);
    state::write(&mount.record(), Saved::default()).unwrap();
    std::fs::write(mount.record(), "allow_lan=yes\n").unwrap();
    let nft = FakeNft::default();
    assert!(matches!(
        restore_from(&nft, &mount.record()),
        Ok(BootRestore::Corrupt { .. })
    ));
    assert_eq!(nft.applied(), [boot_rules(Saved::default())]);
}

#[test]
fn at_boot_a_record_without_nft_is_an_error_not_an_open_network_silently() {
    let mount = Mount::new(false);
    state::write(&mount.record(), Saved::default()).unwrap();
    let nft = FakeNft {
        unusable: Some("no nft".to_owned()),
        ..FakeNft::default()
    };
    assert!(matches!(
        restore_from(&nft, &mount.record()),
        Err(RoutingError::Unavailable(_))
    ));
}

#[test]
fn the_boot_set_names_no_cgroup() {
    let text = boot_rules(Saved {
        allow_lan: true,
        private_networks: true,
    });
    assert!(!text.contains("cgroupv2"));
    assert!(text.contains("ip saddr { 10.0.0.0/8"));
    // Without that option no network is known yet, so none is opened.
    let own = boot_rules(Saved {
        allow_lan: true,
        private_networks: false,
    });
    assert!(!own.contains("ip saddr {"));
    assert!(!own.contains("iifname"));
}

#[test]
fn opening_the_network_removes_the_hold() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    assert!(backend.disable_lockdown().unwrap());
    assert_eq!(nft.applied().last().unwrap(), &nftables::remove());
    assert!(!backend.lockdown_status().unwrap().enabled);
}

#[test]
fn a_table_found_at_start_is_a_crash_unless_the_last_stop_was_for_an_upgrade() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    backend(&nft, &mount).keep_protection_on_stop();

    let after_upgrade = backend(&nft, &mount).lockdown_status().unwrap();
    assert!(after_upgrade.upgrade_hold);
    assert!(!after_upgrade.hold_after_crash);

    // The word is used up: the next start without it is a crash.
    let after_crash = backend(&nft, &mount).lockdown_status().unwrap();
    assert!(after_crash.upgrade_hold);
    assert!(after_crash.hold_after_crash);
}

fn connected_backend(nft: &Arc<FakeNft>, mount: &Mount) -> (NftBackend, RoutingGuard) {
    let mut backend = backend(nft, mount);
    backend.lockdown_status().unwrap();
    let guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    (backend, guard)
}

#[test]
fn a_table_as_it_was_written_is_left_alone() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    let writes = nft.applied().len();
    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
    assert_eq!(nft.applied().len(), writes);
}

#[test]
fn a_flushed_table_is_put_back_in_one_transaction() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    let written = nft.applied().last().unwrap().clone();
    *nft.table.lock().unwrap() = None;

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Restored
    );
    assert_eq!(nft.applied().last().unwrap(), &written);
    assert!(nft.has_table());
    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
}

#[test]
fn a_changed_rule_is_put_back() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    let writes = nft.applied().len();
    let changed = nft
        .table
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .replace("policy drop", "policy accept");
    *nft.table.lock().unwrap() = Some(changed);

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Restored
    );
    assert_eq!(nft.applied().len(), writes + 1);
    assert!(
        nft.table
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .contains("policy drop")
    );
}

#[test]
fn only_a_change_of_layout_is_no_change() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    let writes = nft.applied().len();
    let spaced = nft
        .table
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .replace('\n', "\n\n  ");
    *nft.table.lock().unwrap() = Some(spaced);

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
    assert_eq!(nft.applied().len(), writes);
}

#[test]
fn lockdown_without_a_session_is_put_back_too() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    mount.enable_unit();
    let backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    *nft.table.lock().unwrap() = None;

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Restored
    );
    assert!(nft.has_table());
}

#[test]
fn the_holds_own_rules_are_not_taken_for_another_programs_change() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    assert!(backend.lockdown_status().unwrap().upgrade_hold);
    // What the service does at start, and what the next check then looks at.
    backend
        .enable_lockdown(None, &LockdownApps::default())
        .unwrap();
    let writes = nft.applied().len();

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
    assert_eq!(nft.applied().len(), writes);
}

#[test]
fn the_hold_is_put_back_too() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    assert!(backend.lockdown_status().unwrap().upgrade_hold);
    *nft.table.lock().unwrap() = None;

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Restored
    );
    assert_eq!(nft.applied().last().unwrap(), &hold_rules(Some(&leaves())));
}

#[test]
fn nothing_is_checked_when_no_table_is_expected() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    // A table of this name is not this service's without a state that calls for one.
    *nft.table.lock().unwrap() = Some("table inet rosetun {\n}\n".to_owned());

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
    assert!(nft.applied().is_empty());
}

#[test]
fn a_stop_for_an_upgrade_is_not_restored_over() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    backend.keep_protection_on_stop();
    let writes = nft.applied().len();
    *nft.table.lock().unwrap() = None;

    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Intact
    );
    assert_eq!(nft.applied().len(), writes);
}

#[test]
fn a_failed_write_keeps_saying_so_and_tries_again() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let (backend, _guard) = connected_backend(&nft, &mount);
    *nft.table.lock().unwrap() = None;
    *nft.fail_next.lock().unwrap() = true;

    assert!(backend.verify_protection().is_err());
    assert_eq!(
        backend.verify_protection().unwrap(),
        ProtectionCheck::Restored
    );
}

#[test]
fn a_normal_stop_removes_the_hold() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    backend.release_on_stop().unwrap();
    assert!(!nft.has_table());
}

#[test]
fn a_stop_for_an_upgrade_leaves_a_kill_switch_for_the_new_version_as_the_hold() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut old = backend(&nft, &mount);
    let mut guard = old
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    let written = nft.applied().len();

    old.keep_protection_on_stop();
    guard.revert_in_place().unwrap();
    old.release_on_stop().unwrap();
    assert_eq!(nft.applied().len(), written, "not one rule changes");
    assert!(nft.has_table());

    let new = backend(&nft, &mount);
    assert!(new.lockdown_status().unwrap().upgrade_hold);
    assert!(nft.has_table());
}

#[test]
fn a_stop_for_an_upgrade_keeps_the_hold_a_normal_stop_would_lift() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    backend.keep_protection_on_stop();
    backend.release_on_stop().unwrap();
    assert!(nft.has_table());
}

#[test]
fn a_failed_connect_during_the_hold_puts_the_hold_back() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    let guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    guard.revert().unwrap();
    assert_eq!(nft.applied().last().unwrap(), &hold_rules(Some(&leaves())));
    assert!(nft.has_table());
}

#[test]
fn a_connect_lifts_the_hold_without_removing_its_own_table() {
    let nft = FakeNft::left(ProtectionScope::AllTraffic);
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    backend.lockdown_status().unwrap();
    let guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    let count = nft.applied().len();
    // Connected: the service lifts the hold; the session's table stays.
    assert!(backend.disable_lockdown().unwrap());
    assert_eq!(nft.applied().len(), count);
    assert!(backend.permit_in_lockdown(&[]).is_err());
    // A later disconnect removes the table for good.
    guard.revert().unwrap();
    assert_eq!(nft.applied().last().unwrap(), &nftables::remove());
}

#[test]
fn teardown_runs_once() {
    let nft = Arc::new(FakeNft::default());
    let mount = Mount::new(true);
    let mut backend = backend(&nft, &mount);
    let mut guard = backend
        .begin_protection(&plan(ProtectionScope::AllTraffic), &[])
        .unwrap();
    guard.revert_in_place().unwrap();
    let count = nft.applied().len();
    guard.revert_in_place().unwrap();
    drop(guard);
    assert_eq!(nft.applied().len(), count);
}
