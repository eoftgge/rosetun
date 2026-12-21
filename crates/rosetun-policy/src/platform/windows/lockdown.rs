//! Lockdown: a persistent provider, sublayer and filters that BFE restores at
//! every start, so the machine stays blocked outside the tunnel while
//! disconnected, after a service crash and across reboots. Written in a
//! standard (non-dynamic) session. Validate persistent filter behavior on a
//! Windows guest; unit tests cannot qualify it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_IN_USE, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND,
    HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_FILTER_ENUM_OVERLAPPING, FWP_UINT8, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_FILTER_FLAG_BOOTTIME, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER_FLAG_PERSISTENT,
    FWPM_PROVIDER0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetByKey0,
    FwpmFreeMemory0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmProviderGetByKey0,
    FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegFlushKey, RegOpenKeyExW,
};
use windows_sys::core::GUID;

use super::filters::{self, FilterConditions, Placement};
use super::policy::{
    AddressFamily, BOOTSTRAP_ALLOW_WEIGHT, Condition, DNS_PROTOCOLS, LanRule, Rule, lan_rules,
    probe_authorization,
};
use super::session::{
    Engine, SUBLAYER_KEY as SESSION_SUBLAYER_KEY, display_data, empty_blob, wfp_error, wide,
};
use crate::lan::{InterfaceId, LanAccess, LanSegment, SegmentNetwork};
use crate::upgrade_hold::SessionFilter;
use crate::{
    LockdownApps, LockdownStatus, ProtectionSession, RoutingError, RoutingGuard, RoutingPlan,
    TunnelInterface,
};

// Never change, reuse or reorder any of these keys: removal finds objects
// only by them, so a changed key orphans the objects of every older version
// and leaves a machine offline that `reset-firewall` can no longer open.
pub(super) const PROVIDER_KEY: GUID = GUID::from_u128(0xf12dbedd_f3c7_4a72_b0f8_20559c88b112);
pub(super) const SUBLAYER_KEY: GUID = GUID::from_u128(0xf829a64d_c373_4d92_9d66_e1c680f3794f);
/// Marks Lockdown's objects as an upgrade's hold (see `upgrade_hold`): a
/// persistent provider without objects of its own, written and removed in
/// the same transactions as the set.
pub(super) const HOLD_PROVIDER_KEY: GUID = GUID::from_u128(0x496d09fa_1d9a_451b_871f_35ba72197795);
/// Dynamic provider of a server check's permits while no session runs. It
/// differs from the session's provider so a connect can start meanwhile.
const PROBE_PROVIDER_KEY: GUID = GUID::from_u128(0x8c9a1588_cf36_44b8_80d8_987a6b81b4d2);

/// Filter keys, `[IPv4, IPv6]` where there are two. Never change (see above).
mod keys {
    pub(super) const OUTBOUND_BLOCK: [u128; 2] = [
        0x57bf2a6e_57db_4d99_bed7_ecbd2c63aa75,
        0x668e013a_80b2_494e_adc8_a467e79029af,
    ];
    pub(super) const OUTBOUND_LOOPBACK: [u128; 2] = [
        0x2cc83766_42c1_4055_a233_465a1c5e4d63,
        0xa6af7d22_44d1_4318_8d63_dc1c9ca8a2e8,
    ];
    pub(super) const OUTBOUND_DHCP: u128 = 0x98419911_30f0_4f71_9178_263b40bc7f6e;
    /// Retired in 0.4: the GUI and CLI permits to any protocol. Still removed
    /// wherever Lockdown's filters are, since older versions left them.
    pub(super) const OUTBOUND_GUI: [u128; 2] = [
        0x77c4c790_4f77_451d_aa96_f5e28daa304e,
        0x299d3b28_6573_4642_a6c5_fe03b92c693b,
    ];
    pub(super) const OUTBOUND_CLI: [u128; 2] = [
        0x729b156a_c411_4f01_b7d9_a789c94e992b,
        0x9c72b60d_eece_47de_8f81_e48c081cee74,
    ];
    /// Retired in 0.4: the GUI and CLI TCP permits to 443 and 80 only,
    /// `[IPv4, IPv6]`, each `[443, 80]`. Still removed wherever Lockdown's
    /// filters are, since earlier 0.4 builds left them.
    pub(super) const OUTBOUND_GUI_WEB: [[u128; 2]; 2] = [
        [
            0x09743848_d967_4e6c_a308_f69f1463a391,
            0xbdabfc6a_2126_4919_bb2f_f12afcd493f7,
        ],
        [
            0xfe0fe381_3ea1_4c95_8295_ec71eb1f4468,
            0x1b5c9178_7e70_4378_82c1_598da15df2c2,
        ],
    ];
    pub(super) const OUTBOUND_CLI_WEB: [[u128; 2]; 2] = [
        [
            0x05b9da42_ea8e_4b28_a2b8_2404db01e0d1,
            0xe1d62bb1_9461_4a6e_9661_a361ee2360bf,
        ],
        [
            0xbc5492bb_a4b2_4e58_b3fa_94ed74688b68,
            0x742c7479_7054_40bf_a1ad_bf32bed8ddbf,
        ],
    ];
    /// TCP permits to any port, so a subscription on a panel's own port
    /// updates too.
    pub(super) const OUTBOUND_GUI_TCP: [u128; 2] = [
        0x1a7c5337_f1e6_48d0_a225_c7cfb3f9329b,
        0xad309994_3cf8_4cdd_a3c8_97ea35e83040,
    ];
    pub(super) const OUTBOUND_CLI_TCP: [u128; 2] = [
        0xe0222624_bc2f_43a6_8058_b939a77ddd4b,
        0x51b45927_c200_4b1d_b8fa_2ca8f5304e4f,
    ];
    /// DNS permits, `[IPv4, IPv6]`, each `[UDP, TCP]`.
    pub(super) const OUTBOUND_SERVICE_DNS: [[u128; 2]; 2] = [
        [
            0xcb0f8c4b_4967_4626_a493_a4e32369e6f5,
            0xeb0b437f_3395_4d20_83dd_040fdc9d5b20,
        ],
        [
            0x7c41059f_3c0d_40e5_9eda_7a04fb6f8c6d,
            0x9bb140bf_4073_4561_a128_d84f0e75ee13,
        ],
    ];
    pub(super) const OUTBOUND_GUI_DNS: [[u128; 2]; 2] = [
        [
            0xfba98c1b_e4b7_4861_b8d0_4257efdccb93,
            0xeea65519_d105_4ea7_b4dc_20e2e22b0c8e,
        ],
        [
            0x208cc620_16cc_4de1_ac55_7711bb1ef316,
            0x2c602b3d_4afc_4ef5_8330_37bfc8d18beb,
        ],
    ];
    pub(super) const OUTBOUND_CLI_DNS: [[u128; 2]; 2] = [
        [
            0x982cc554_9f41_4c9a_833f_87cc5149725f,
            0x85ef3077_f8fd_4e3b_b45f_a7ce7341f61a,
        ],
        [
            0xa0f1fdcf_267e_4792_bda1_bda1941c3b8a,
            0xd49b219d_aa46_480f_8f7e_d82f5df6cf78,
        ],
    ];
    /// In `LAN_SUBNETS` order.
    pub(super) const OUTBOUND_LAN: [u128; 6] = [
        0xce01436a_65d3_48e9_b921_e0a167b05f7b,
        0xdc72799c_c0bb_4068_87db_3b04037961f4,
        0xabad3e85_a43b_4d75_a5f9_261afca8d5dc,
        0x0909cb67_1355_4a27_ba93_ba4de5678c24,
        0x77da88c0_e160_4215_8d80_49135a047831,
        0xec518ce9_fc48_435d_b221_cb731a893e5e,
    ];
    /// In `LAN_SUBNETS` order, each `[UDP, TCP]`.
    pub(super) const OUTBOUND_LAN_DNS: [[u128; 2]; 6] = [
        [
            0x6073a92a_eb1d_43f8_95bd_cb138920ed18,
            0x6d85981d_ea17_4c74_a6fd_1f29c60530e6,
        ],
        [
            0xb2396f2c_2b64_433a_a69f_4d02b146f58b,
            0x5d886491_58fd_4015_8aec_b8e93d8b66dc,
        ],
        [
            0x5a82207d_d0a7_42b6_86b7_c0519c3ef571,
            0x4cce9c55_839c_4d28_8329_e8cd8110a85d,
        ],
        [
            0x6765ed5f_454f_4fc6_87ac_1640c30fb0f9,
            0xee90d8fe_4dc3_4337_9e66_c94dca5d00c0,
        ],
        [
            0xb2908520_c215_490b_b1f0_b5fa6a8cefe6,
            0x3ab4b83f_449f_4e2f_8004_6208909e736f,
        ],
        [
            0xeaab3271_4e50_4024_a3a6_a12a45542143,
            0xec631e05_769a_4750_a792_f33d717af829,
        ],
    ];
    pub(super) const INBOUND_BLOCK: [u128; 2] = [
        0xe599db5e_6aeb_4e4d_aa51_4314f1b3076c,
        0x0d6d0a7a_edc3_4448_8eeb_57c74f618c28,
    ];
    pub(super) const INBOUND_LOOPBACK: [u128; 2] = [
        0x5fbf3e7e_f240_4566_a817_70ee259b2794,
        0x79e5b858_882f_49d9_b3dd_74bb5239a3c6,
    ];
    pub(super) const INBOUND_DHCP: u128 = 0xaaf3942d_0eca_446c_8131_4f0a2bb7db3d;
    /// In `LAN_SUBNETS` order.
    pub(super) const INBOUND_LAN: [u128; 6] = [
        0x8c3d1cef_313a_4d95_a85f_e578f4a6fb6f,
        0xc2825618_f3ef_4696_bd7d_a4f5c08fccf1,
        0x8ade9b6f_d16f_49c0_b7a1_07effd15fad2,
        0xde7b8457_0712_4e86_98a7_dd8123a6dc70,
        0x1779ba71_90ce_4ffe_9dca_20108c515181,
        0x5c5bb398_f517_4ee8_85dc_546e9cbbd560,
    ];
    pub(super) const BOOT_OUTBOUND_BLOCK: [u128; 2] = [
        0x34460ec9_457c_4a3c_a4aa_dbd9d28b9e7b,
        0xaff70035_4ea1_4fba_a91d_74c8dc8c1b6f,
    ];
    pub(super) const BOOT_INBOUND_BLOCK: [u128; 2] = [
        0x3f99ad34_34b5_4488_b2ff_01cdc8bf9540,
        0x6ccbd042_fd3c_4520_9d12_9bc3cff8cbdb,
    ];
    pub(super) const BOOT_OUTBOUND_LOOPBACK: [u128; 2] = [
        0x54029c64_ea4e_487c_a1b6_20835afc9186,
        0x121c3714_3279_4f00_a9a0_b0cbd8de7cdf,
    ];
    pub(super) const BOOT_INBOUND_LOOPBACK: [u128; 2] = [
        0x7fd48055_3030_4845_a78e_113e407e19cc,
        0xc00791c1_1a03_4970_96f7_d19627034c96,
    ];
    pub(super) const BOOT_OUTBOUND_DHCP: u128 = 0x50a0a8df_637a_47c8_9977_016e672f3b31;
    pub(super) const BOOT_INBOUND_DHCP: u128 = 0xa51f4fec_b63a_4ec4_8ba5_d369e8689711;

    // Bases of derived keys: the slot goes into the low 16 bits, which are
    // zero here (see `slot`). Never change a base or how a slot is chosen.
    /// The connected networks, `[IPv4, IPv6]`, by slot.
    pub(super) const OUTBOUND_SEGMENT: [u128; 2] = [
        0xf6a5849d_943f_4d77_917c_8811e9a70000,
        0x83ae30b4_7152_48eb_bfc1_af4eaf920000,
    ];
    pub(super) const INBOUND_SEGMENT: [u128; 2] = [
        0x173432a9_7cd0_46be_866a_00d876b30000,
        0x8f2a324b_da1c_46ea_9ea1_d53d39c60000,
    ];
    /// `[IPv4, IPv6]`, each `[UDP, TCP]`, by slot.
    pub(super) const SEGMENT_DNS: [[u128; 2]; 2] = [
        [
            0xe0c60783_f6c3_40b8_81da_4c40e66e0000,
            0xb0b2fb9c_01f3_464b_966b_431df2900000,
        ],
        [
            0x5b0ac452_d13c_4acc_85b5_1bddbf980000,
            0x29fb7dea_0a3f_4671_8483_8249bf430000,
        ],
    ];
    /// The link-local networks, by their index in `LINK_LOCAL_V4` followed
    /// by `LINK_LOCAL_V6`.
    pub(super) const OUTBOUND_LINK_LOCAL: u128 = 0x727f1248_9d3d_4f79_bc82_3647dcea0000;
    pub(super) const INBOUND_LINK_LOCAL: u128 = 0x458e56e4_6f9d_4ce7_8ee4_c935932b0000;
    /// `[UDP, TCP]`, by the same index.
    pub(super) const LINK_LOCAL_DNS: [u128; 2] = [
        0x1d5a9791_d76b_49be_9cd3_c770a0490000,
        0xb39669ef_d99a_4a89_b6ed_aa9e84210000,
    ];
}

/// How many connected networks of one family Lockdown keeps keys for. A
/// computer is rarely on more than two or three; past this many the rest
/// stay closed under Lockdown.
pub(super) const SEGMENT_SLOTS: usize = 8;

const fn slot(base: u128, index: usize) -> u128 {
    base | index as u128
}

/// Free on a clean Windows 11, whose nearest built-in sublayer below sits at
/// 0xC000. BFE moves a sublayer off a taken weight, so the stored weight is
/// read back and logged; nothing depends on its exact value.
const REQUESTED_SUBLAYER_WEIGHT: u16 = 0xD000;
/// Below every filter the session adds to the Lockdown sublayer.
const BLOCK_WEIGHT: u8 = 0;
/// Rosetun's own DNS queries while no tunnel is up. Above the private-DNS
/// block (3), so the router's resolver answers them with "Local network" on,
/// and apart from the tunnel permit (4).
const RESOLVER_WEIGHT: u8 = 5;
const TCP: u8 = 6;
const FAMILIES: [AddressFamily; 2] = [AddressFamily::Ipv4, AddressFamily::Ipv6];

/// What a filter belongs to, for `LockdownStatus::complete` and for
/// `withdraw_programs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Base,
    /// Present whenever "Local network" is on, whatever the network: the DNS
    /// blocks of the link-local networks.
    Lan,
    /// "Local network" filters that follow the network the computer is on.
    LanNetwork,
    /// The service's DNS permit.
    App,
    /// The GUI's and the CLI's permits, which exist only while no session
    /// runs: the session's block sits below them in the same sublayer.
    Program,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LockdownFilter {
    pub(super) key: u128,
    pub(super) name: &'static str,
    pub(super) rule: Rule,
    /// Boot-time filters hold from the TCP/IP driver's start until BFE has
    /// loaded the persistent ones; they cannot also be persistent.
    pub(super) boottime: bool,
    pub(super) part: Part,
}

impl LockdownFilter {
    fn placement(&self) -> Placement {
        Placement {
            provider: PROVIDER_KEY,
            sublayer: SUBLAYER_KEY,
            key: Some(GUID::from_u128(self.key)),
            flags: if self.boottime {
                FWPM_FILTER_FLAG_BOOTTIME
            } else {
                FWPM_FILTER_FLAG_PERSISTENT
            },
            name: self.name,
        }
    }
}

/// The filters Lockdown keeps for these settings; `lan` with "Local
/// network" on.
pub(super) fn filter_set(lan: Option<&LanAccess>, apps: &LockdownApps) -> Vec<LockdownFilter> {
    let filter = |key, name, rule, boottime, part| LockdownFilter {
        key,
        name,
        rule,
        boottime,
        part,
    };
    let block = |family| Rule::block(family, Vec::new(), BLOCK_WEIGHT);
    let loopback = |family| Rule::allow(family, vec![Condition::Loopback], BOOTSTRAP_ALLOW_WEIGHT);
    let dhcp = || {
        Rule::allow(
            AddressFamily::Ipv4,
            vec![Condition::DhcpV4],
            BOOTSTRAP_ALLOW_WEIGHT,
        )
    };

    let mut set = Vec::new();
    for (index, family) in FAMILIES.into_iter().enumerate() {
        set.extend([
            filter(
                keys::OUTBOUND_BLOCK[index],
                "Rosetun Lockdown: block outbound",
                block(family),
                false,
                Part::Base,
            ),
            filter(
                keys::OUTBOUND_LOOPBACK[index],
                "Rosetun Lockdown: permit loopback",
                loopback(family),
                false,
                Part::Base,
            ),
            filter(
                keys::INBOUND_BLOCK[index],
                "Rosetun Lockdown: block inbound",
                block(family).inbound(),
                false,
                Part::Base,
            ),
            filter(
                keys::INBOUND_LOOPBACK[index],
                "Rosetun Lockdown: permit loopback inbound",
                loopback(family).inbound(),
                false,
                Part::Base,
            ),
            filter(
                keys::BOOT_OUTBOUND_BLOCK[index],
                "Rosetun Lockdown at boot: block outbound",
                block(family),
                true,
                Part::Base,
            ),
            filter(
                keys::BOOT_INBOUND_BLOCK[index],
                "Rosetun Lockdown at boot: block inbound",
                block(family).inbound(),
                true,
                Part::Base,
            ),
            filter(
                keys::BOOT_OUTBOUND_LOOPBACK[index],
                "Rosetun Lockdown at boot: permit loopback",
                loopback(family),
                true,
                Part::Base,
            ),
            filter(
                keys::BOOT_INBOUND_LOOPBACK[index],
                "Rosetun Lockdown at boot: permit loopback inbound",
                loopback(family).inbound(),
                true,
                Part::Base,
            ),
        ]);
        for (keys, name, path) in [
            (
                keys::OUTBOUND_GUI_TCP,
                "Rosetun Lockdown: permit Rosetun's TCP connections",
                &apps.gui,
            ),
            (
                keys::OUTBOUND_CLI_TCP,
                "Rosetun Lockdown: permit the Rosetun CLI's TCP connections",
                &apps.cli,
            ),
        ] {
            if let Some(path) = path {
                set.push(filter(
                    keys[index],
                    name,
                    Rule::allow(
                        family,
                        vec![
                            Condition::Application(path.clone()),
                            Condition::Protocol(TCP),
                        ],
                        BOOTSTRAP_ALLOW_WEIGHT,
                    ),
                    false,
                    Part::Program,
                ));
            }
        }
        for (keys, name, path, part) in [
            (
                keys::OUTBOUND_SERVICE_DNS,
                "Rosetun Lockdown: permit the Rosetun service's DNS queries",
                &apps.service,
                Part::App,
            ),
            (
                keys::OUTBOUND_GUI_DNS,
                "Rosetun Lockdown: permit Rosetun's DNS queries",
                &apps.gui,
                Part::Program,
            ),
            (
                keys::OUTBOUND_CLI_DNS,
                "Rosetun Lockdown: permit the Rosetun CLI's DNS queries",
                &apps.cli,
                Part::Program,
            ),
        ] {
            if let Some(path) = path {
                for (key, protocol) in keys[index].into_iter().zip(DNS_PROTOCOLS) {
                    let mut conditions = vec![Condition::Application(path.clone())];
                    if part == Part::App {
                        conditions.push(Condition::ServiceAccount);
                    }
                    conditions.extend([Condition::Protocol(protocol), Condition::RemotePort(53)]);
                    set.push(filter(
                        key,
                        name,
                        Rule::allow(family, conditions, RESOLVER_WEIGHT),
                        false,
                        part,
                    ));
                }
            }
        }
    }

    // Without DHCP every boot under Lockdown lost the lease (Lockdown probe).
    // IPv6 has no DHCPv6 or neighbor discovery permit: all of it is blocked.
    set.extend([
        filter(
            keys::OUTBOUND_DHCP,
            "Rosetun Lockdown: permit DHCP",
            dhcp(),
            false,
            Part::Base,
        ),
        filter(
            keys::INBOUND_DHCP,
            "Rosetun Lockdown: permit DHCP replies",
            dhcp().inbound(),
            false,
            Part::Base,
        ),
        filter(
            keys::BOOT_OUTBOUND_DHCP,
            "Rosetun Lockdown at boot: permit DHCP",
            dhcp(),
            true,
            Part::Base,
        ),
        filter(
            keys::BOOT_INBOUND_DHCP,
            "Rosetun Lockdown at boot: permit DHCP replies",
            dhcp().inbound(),
            true,
            Part::Base,
        ),
    ]);

    if let Some(lan) = lan {
        set.extend(lan_filters(lan));
    }
    set
}

/// Lockdown's form of `lan_rules`: each rule under its fixed key, permits
/// also inbound. IPv6 link-local multicast is left out: it depends on the
/// tunnel of a session, and Lockdown outlives sessions.
fn lan_filters(lan: &LanAccess) -> Vec<LockdownFilter> {
    let lan = LanAccess {
        ipv6_multicast: false,
        ..lan.clone()
    };
    let link_local = |prefix| {
        rosetun_config::LINK_LOCAL_V4
            .into_iter()
            .chain(rosetun_config::LINK_LOCAL_V6)
            .position(|candidate| candidate == prefix)
            .expect("link-local rules come from the link-local lists")
    };
    let family_of = |prefix: rosetun_config::IpPrefix| usize::from(!prefix.is_ipv4());
    let mut filters = Vec::new();
    let mut push = |key, name, rule, part| {
        filters.push(LockdownFilter {
            key,
            name,
            rule,
            boottime: false,
            part,
        });
    };
    // Each connected network takes the next slot of its family in the
    // segment's order; its DNS blocks follow its permit and share the slot.
    let mut used = [0_usize; 2];
    let mut current = None;
    for (what, rule) in lan_rules(&lan) {
        match what {
            LanRule::Segment(prefix) => {
                let family = family_of(prefix);
                let index = used[family];
                used[family] += 1;
                current = (index < SEGMENT_SLOTS).then_some(index);
                let Some(index) = current else {
                    continue;
                };
                push(
                    slot(keys::INBOUND_SEGMENT[family], index),
                    "Rosetun Lockdown: permit the local network inbound",
                    rule.clone().inbound(),
                    Part::LanNetwork,
                );
                push(
                    slot(keys::OUTBOUND_SEGMENT[family], index),
                    "Rosetun Lockdown: permit the local network",
                    rule,
                    Part::LanNetwork,
                );
            }
            LanRule::SegmentDns(prefix, protocol) => {
                if let Some(index) = current {
                    push(
                        slot(keys::SEGMENT_DNS[family_of(prefix)][protocol], index),
                        "Rosetun Lockdown: block DNS to the local network",
                        rule,
                        Part::LanNetwork,
                    );
                }
            }
            LanRule::LinkLocal(prefix) => {
                let index = link_local(prefix);
                push(
                    slot(keys::INBOUND_LINK_LOCAL, index),
                    "Rosetun Lockdown: permit link-local traffic inbound",
                    rule.clone().inbound(),
                    Part::LanNetwork,
                );
                push(
                    slot(keys::OUTBOUND_LINK_LOCAL, index),
                    "Rosetun Lockdown: permit link-local traffic",
                    rule,
                    Part::LanNetwork,
                );
            }
            LanRule::LinkLocalDns(prefix, protocol) => push(
                slot(keys::LINK_LOCAL_DNS[protocol], link_local(prefix)),
                "Rosetun Lockdown: block DNS to link-local networks",
                rule,
                Part::Lan,
            ),
            LanRule::Private(index) => {
                push(
                    keys::INBOUND_LAN[index],
                    "Rosetun Lockdown: permit private networks inbound",
                    rule.clone().inbound(),
                    Part::LanNetwork,
                );
                push(
                    keys::OUTBOUND_LAN[index],
                    "Rosetun Lockdown: permit private networks",
                    rule,
                    Part::LanNetwork,
                );
            }
            // The session's own LAN set has the same block; without it the
            // router's DNS would answer outside the tunnel while disconnected.
            LanRule::PrivateDns(index, protocol) => push(
                keys::OUTBOUND_LAN_DNS[index][protocol],
                "Rosetun Lockdown: block DNS to private networks",
                rule,
                Part::LanNetwork,
            ),
        }
    }
    if used.iter().any(|&count| count > SEGMENT_SLOTS) {
        tracing::warn!(
            ipv4 = used[0],
            ipv6 = used[1],
            slots = SEGMENT_SLOTS,
            "more connected networks than Lockdown keeps; the rest stay closed"
        );
    }
    filters
}

/// A "Local network" that takes every slot, so `every_filter` holds every
/// key a set can use.
fn every_lan() -> LanAccess {
    let mut networks = Vec::new();
    for index in 0..SEGMENT_SLOTS {
        let index = u8::try_from(index).expect("few slots");
        for (address, length) in [
            (std::net::IpAddr::from([10, index, 0, 0]), 24),
            (
                std::net::IpAddr::from([0xfd00, u16::from(index), 0, 0, 0, 0, 0, 0]),
                64,
            ),
        ] {
            networks.push(SegmentNetwork {
                prefix: rosetun_config::IpPrefix::new(address, length).expect("valid prefix"),
                interface: InterfaceId(1),
            });
        }
    }
    LanAccess {
        segment: LanSegment::from_parts(networks, vec![InterfaceId(1)]),
        private_networks: true,
        ipv6_multicast: true,
        servers: Vec::new(),
    }
}

/// Every filter any version of the set can hold, for removal.
pub(super) fn every_filter() -> Vec<LockdownFilter> {
    let mut all = filter_set(
        Some(&every_lan()),
        &LockdownApps {
            gui: Some(PathBuf::new()),
            cli: Some(PathBuf::new()),
            service: Some(PathBuf::new()),
        },
    );
    for (index, family) in FAMILIES.into_iter().enumerate() {
        let retired = |key, conditions| LockdownFilter {
            key,
            name: "Rosetun Lockdown: retired program permit",
            rule: Rule::allow(family, conditions, BOOTSTRAP_ALLOW_WEIGHT),
            boottime: false,
            part: Part::Program,
        };
        for key in [keys::OUTBOUND_GUI[index], keys::OUTBOUND_CLI[index]] {
            all.push(retired(key, vec![Condition::Application(PathBuf::new())]));
        }
        for keys in [keys::OUTBOUND_GUI_WEB[index], keys::OUTBOUND_CLI_WEB[index]] {
            for (key, port) in keys.into_iter().zip([443, 80]) {
                all.push(retired(
                    key,
                    vec![
                        Condition::Application(PathBuf::new()),
                        Condition::Protocol(TCP),
                        Condition::RemotePort(port),
                    ],
                ));
            }
        }
    }
    all
}

/// Removes the GUI's and the CLI's permits (TCP to any port, DNS, and every
/// retired form an older version left) inside the caller's transaction, when
/// the session's filters go into the Lockdown sublayer: its block sits below
/// them there. The service puts them back once the session's filters are gone
/// (`enable` with the programs).
pub(super) fn withdraw_programs(engine: &Engine) -> Result<(), RoutingError> {
    for key in program_keys() {
        delete_filter(engine, key)?;
    }
    Ok(())
}

fn program_keys() -> Vec<u128> {
    every_filter()
        .into_iter()
        .filter(|filter| filter.part == Part::Program)
        .map(|filter| filter.key)
        .collect()
}

pub(in crate::platform) fn status() -> Result<LockdownStatus, RoutingError> {
    read_status(&Engine::standard()?)
}

fn read_status(engine: &Engine) -> Result<LockdownStatus, RoutingError> {
    let enabled = provider_exists(engine, &PROVIDER_KEY)?;
    let upgrade_hold = enabled && provider_exists(engine, &HOLD_PROVIDER_KEY)?;
    let sublayer_weight = sublayer_weight(engine)?;
    let mut base_complete = true;
    let (mut lan_present, mut lan_total) = (0, 0);
    for filter in every_filter() {
        match filter.part {
            Part::Base => base_complete &= filter_exists(engine, filter.key)?,
            Part::Lan => {
                lan_total += 1;
                lan_present += usize::from(filter_exists(engine, filter.key)?);
            }
            Part::LanNetwork | Part::App | Part::Program => {}
        }
    }
    // The private ranges' permits are older than the segment: alone they are
    // the "Local network" of an earlier version, which now means the segment.
    let mut private = false;
    for key in keys::OUTBOUND_LAN {
        private |= filter_exists(engine, key)?;
    }
    Ok(LockdownStatus {
        enabled,
        complete: enabled
            && sublayer_weight.is_some()
            && base_complete
            && (lan_present == 0 || lan_present == lan_total),
        allow_lan: lan_present > 0 || private,
        private_networks: lan_present > 0 && private,
        sublayer_weight,
        upgrade_hold,
        hold_after_crash: false,
    })
}

/// Creates the persistent Lockdown provider and sublayer without adding any
/// blocking filters yet, so a live protection session can move its permits
/// into the Lockdown sublayer before the persistent block is committed.
pub(in crate::platform) fn prepare_sublayer() -> Result<(), RoutingError> {
    let engine = Engine::standard()?;
    let transaction = engine.transaction()?;
    if !provider_exists(&engine, &PROVIDER_KEY)? {
        add_provider(&engine)?;
    }
    if sublayer_weight(&engine)?.is_none() {
        add_sublayer(&engine)?;
    }
    transaction.commit()
}

pub(in crate::platform) fn enable(
    lan: Option<&LanAccess>,
    apps: &LockdownApps,
) -> Result<LockdownStatus, RoutingError> {
    write_set(lan, apps, false)
}

/// The same set as `enable`, marked as an upgrade's hold.
pub(in crate::platform) fn hold(
    lan: Option<&LanAccess>,
    apps: &LockdownApps,
) -> Result<LockdownStatus, RoutingError> {
    write_set(lan, apps, true)
}

/// Removes the hold's marker only; Lockdown's objects stay.
pub(in crate::platform) fn end_hold() -> Result<(), RoutingError> {
    let engine = Engine::standard()?;
    let transaction = engine.transaction()?;
    // SAFETY: the engine is open and the key is a constant.
    let status = unsafe { FwpmProviderDeleteByKey0(engine.handle(), &HOLD_PROVIDER_KEY) };
    found(
        status,
        FWP_E_PROVIDER_NOT_FOUND,
        "removing the upgrade hold's marker",
    )?;
    transaction.commit()?;
    flush();
    Ok(())
}

/// Writes the set; `hold` adds the hold's marker, otherwise an existing
/// marker is left as it is.
fn write_set(
    lan: Option<&LanAccess>,
    apps: &LockdownApps,
    hold: bool,
) -> Result<LockdownStatus, RoutingError> {
    let wanted = filter_set(lan, apps);
    let wanted_keys = wanted
        .iter()
        .map(|filter| filter.key)
        .collect::<HashSet<_>>();
    let engine = Engine::standard()?;
    let transaction = engine.transaction()?;

    if !provider_exists(&engine, &PROVIDER_KEY)? {
        add_provider(&engine)?;
    }
    if hold && !provider_exists(&engine, &HOLD_PROVIDER_KEY)? {
        add_hold_marker(&engine)?;
    }
    if sublayer_weight(&engine)?.is_none() {
        add_sublayer(&engine)?;
    }
    for filter in every_filter() {
        if !wanted_keys.contains(&filter.key) {
            delete_filter(&engine, filter.key)?;
        }
    }
    let mut replaced = 0_usize;
    for filter in &wanted {
        // A filter from an older version (a permit without the service's
        // account) or for a program that moved is replaced under its key.
        // Any error aborts the transaction and leaves the old one: closed is
        // better than open.
        match stored_conditions_match(&engine, filter)? {
            Some(true) => continue,
            Some(false) => {
                delete_filter(&engine, filter.key)?;
                replaced += 1;
            }
            None => {}
        }
        filters::add_rule(&engine, &filter.rule, &filter.placement())?;
    }

    transaction.commit()?;
    if replaced > 0 {
        tracing::info!(
            replaced,
            "Lockdown filters replaced with their current form"
        );
    }
    flush();
    read_status(&engine)
}

pub(in crate::platform) fn disable() -> Result<bool, RoutingError> {
    let engine = Engine::standard()?;
    let transaction = engine.transaction()?;
    let mut removed = false;

    for index in 0..GUEST_SLOTS * 4 {
        removed |= delete_filter(&engine, slot(GUEST_BLOCK, index))?;
    }
    // Filters first: a sublayer or provider still referenced cannot go.
    for filter in every_filter() {
        removed |= delete_filter(&engine, filter.key)?;
    }
    let status = unsafe { FwpmSubLayerDeleteByKey0(engine.handle(), &SUBLAYER_KEY) };
    if status as i32 == FWP_E_IN_USE {
        return Err(wfp_error(
            status,
            "removing the Lockdown sublayer while a Rosetun session still has filters in it",
        ));
    }
    removed |= found(
        status,
        FWP_E_SUBLAYER_NOT_FOUND,
        "removing the Lockdown sublayer",
    )?;
    let status = unsafe { FwpmProviderDeleteByKey0(engine.handle(), &PROVIDER_KEY) };
    removed |= found(
        status,
        FWP_E_PROVIDER_NOT_FOUND,
        "removing the Lockdown provider",
    )?;
    // Whatever turns Lockdown off ends the hold with it.
    // SAFETY: the engine is open and the key is a constant.
    let status = unsafe { FwpmProviderDeleteByKey0(engine.handle(), &HOLD_PROVIDER_KEY) };
    removed |= found(
        status,
        FWP_E_PROVIDER_NOT_FOUND,
        "removing the upgrade hold's marker",
    )?;

    transaction.commit()?;
    flush();
    Ok(removed)
}

/// Permits programs in the Lockdown sublayer from a dynamic session of their
/// own, for server checks while no protection session is running.
pub(in crate::platform) fn permit_programs(
    binaries: &[&Path],
) -> Result<RoutingGuard, RoutingError> {
    let engine = Engine::dynamic()?;
    let transaction = engine.transaction()?;
    let name = wide("Rosetun Lockdown server check");
    let provider = FWPM_PROVIDER0 {
        providerKey: PROBE_PROVIDER_KEY,
        displayData: display_data(&name, &name),
        flags: 0,
        providerData: empty_blob(),
        serviceName: ptr::null_mut(),
    };
    let status = unsafe { FwpmProviderAdd0(engine.handle(), &provider, ptr::null_mut()) };
    if status != 0 {
        return Err(wfp_error(
            status,
            "adding the Lockdown server check provider",
        ));
    }
    for binary in binaries {
        for rule in probe_authorization(binary) {
            filters::add_rule(&engine, &rule, &LockdownPermit::PLACEMENT)?;
        }
    }
    transaction.commit()?;
    Ok(RoutingGuard::from_session(LockdownPermit {
        engine: Some(engine),
        extra: None,
    }))
}

// Keep the deny rules until Lockdown itself is removed. A guest may keep
// its lease across disconnects, crashes, upgrades and adapter changes.
const GUEST_BLOCK: u128 = 0xe64dcd2b_a89d_46cd_92e5_7066cd239000;
const GUEST_SLOTS: usize = 32;

fn guest_adapter(adapter: &crate::lan::Adapter) -> bool {
    adapter.up && !adapter.hardware && !adapter.has_gateway && adapter.if_type == 6
        && adapter.interface.0 != 0
        && adapter.description.contains("Hyper-V")
        && matches!(adapter.alias.as_str(), "vEthernet (Default Switch)" | "vEthernet (WSL)" | "vEthernet (WSL (Hyper-V firewall))" | "vEthernet (DockerNAT)" | "vEthernet (nat)")
        && adapter.addresses.iter().any(|(ip, prefix)| matches!(ip, std::net::IpAddr::V4(ip) if ip.is_private() && (8..=30).contains(prefix)))
}

fn guest_block(index: usize, interface: u64) -> LockdownFilter {
    let mut rule = Rule::block(
        FAMILIES[index % 2],
        vec![Condition::LocalInterface(interface)],
        BLOCK_WEIGHT,
    );
    rule.layer = super::policy::Layer::Forward;
    LockdownFilter {
        key: slot(GUEST_BLOCK, index),
        name: "Rosetun Lockdown: block forwarding from a virtual network",
        rule,
        boottime: index % 4 >= 2,
        part: Part::Base,
    }
}

fn guard_guest(engine: &Engine, interface: u64) -> Result<(), RoutingError> {
    for base in (0..GUEST_SLOTS * 4).step_by(4) {
        if stored_conditions_match(engine, &guest_block(base, interface))? == Some(false) {
            continue;
        }
        for index in base..base + 4 {
            let filter = guest_block(index, interface);
            delete_filter(engine, filter.key)?;
            filters::add_rule(engine, &filter.rule, &filter.placement())?;
        }
        return Ok(());
    }
    Err(RoutingError::Unavailable(
        "no free Lockdown virtual network slots".into(),
    ))
}

pub(super) fn guest_rules(interface: u64, tunnel: u64) -> Vec<Rule> {
    let allow = |conditions| Rule::allow(AddressFamily::Ipv4, conditions, BOOTSTRAP_ALLOW_WEIGHT);
    let dhcp = allow(vec![
        Condition::LocalInterface(interface),
        Condition::Protocol(17),
        Condition::LocalPort(67),
        Condition::RemotePort(68),
    ]);
    let mut forward = allow(vec![
        Condition::LocalInterface(interface),
        Condition::ForwardInterface(tunnel),
    ]);
    forward.layer = super::policy::Layer::Forward;
    let mut rules = vec![forward, dhcp.clone().inbound(), dhcp];
    for protocol in DNS_PROTOCOLS {
        rules.push(
            allow(vec![
                Condition::LocalInterface(interface),
                Condition::Protocol(protocol),
                Condition::LocalPort(53),
            ])
            .inbound(),
        );
    }
    rules
}

pub(in crate::platform) fn permit_virtual_networks(
    tunnel: &TunnelInterface,
) -> Result<RoutingGuard, RoutingError> {
    let tunnel = super::tunnel::resolve_luid(tunnel)?.value();
    let guests: Vec<_> = super::segment::adapters()?
        .iter()
        .filter(|a| guest_adapter(a) && a.interface.0 != tunnel)
        .map(|a| a.interface.0)
        .collect();
    if guests.is_empty() {
        return Err(RoutingError::Unavailable(
            "no active supported Hyper-V NAT adapter".into(),
        ));
    }

    // Dynamic sessions cannot own persistent filters. Commit all blocks
    // before opening DHCP, DNS or the path to the validated tunnel.
    let persistent = Engine::standard()?;
    let transaction = persistent.transaction()?;
    for &interface in &guests {
        guard_guest(&persistent, interface)?;
    }
    transaction.commit()?;
    flush();

    let engine = Engine::dynamic()?;
    let transaction = engine.transaction()?;
    let placement = Placement {
        provider: PROVIDER_KEY,
        sublayer: SUBLAYER_KEY,
        key: None,
        flags: 0,
        name: "Rosetun Lockdown: virtual network through the tunnel",
    };
    for interface in guests {
        for rule in guest_rules(interface, tunnel) {
            filters::add_rule(&engine, &rule, &placement)?;
        }
    }
    transaction.commit()?;
    Ok(RoutingGuard::from_session(LockdownPermit {
        engine: Some(engine),
        extra: None,
    }))
}

pub(in crate::platform) fn permit_server_ports(
    ports: &[u16],
) -> Result<RoutingGuard, RoutingError> {
    let engine = Engine::dynamic()?;
    let transaction = engine.transaction()?;
    let placement = Placement {
        provider: PROVIDER_KEY,
        sublayer: SUBLAYER_KEY,
        key: None,
        flags: 0,
        name: "Rosetun Lockdown: temporary inbound TCP server",
    };
    for &port in ports {
        filters::add_rule(&engine, &super::policy::server_port_rule(port), &placement)?;
    }
    transaction.commit()?;
    Ok(RoutingGuard::from_session(LockdownPermit {
        engine: Some(engine),
        extra: None,
    }))
}

/// Dynamic permits disappear with the handle.
#[derive(Debug)]
struct LockdownPermit {
    engine: Option<Engine>,
    /// A program permitted later (Xray), with its filter IDs.
    extra: Option<(PathBuf, Vec<u64>)>,
}

impl LockdownPermit {
    const PLACEMENT: Placement = Placement {
        provider: PROBE_PROVIDER_KEY,
        sublayer: SUBLAYER_KEY,
        key: None,
        flags: 0,
        name: "Rosetun Lockdown: server check",
    };

    fn engine(&self) -> Result<&Engine, RoutingError> {
        self.engine
            .as_ref()
            .ok_or_else(|| RoutingError::Route("the server check permit is gone".to_owned()))
    }
}

/// As for `WfpProtectionSession`: the handle moves with the guard, never shared.
unsafe impl Send for LockdownPermit {}

impl ProtectionSession for LockdownPermit {
    fn prepare_reconnect(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }

    fn authorize_tunnel(&mut self, _tunnel: &TunnelInterface) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }

    fn permit_probe_binary(&mut self, binary: &Path) -> Result<(), RoutingError> {
        if self.extra.is_some() {
            return Err(RoutingError::Route(
                "another probe application is authorized".into(),
            ));
        }
        let engine = self.engine()?;
        let transaction = engine.transaction()?;
        let ids = probe_authorization(binary)
            .iter()
            .map(|rule| filters::add_rule(engine, rule, &Self::PLACEMENT))
            .collect::<Result<Vec<_>, _>>()?;
        transaction.commit()?;
        self.extra = Some((binary.to_owned(), ids));
        Ok(())
    }

    fn remove_probe_binary(&mut self, binary: &Path) -> Result<(), RoutingError> {
        let Some((_, ids)) = self.extra.as_ref().filter(|(path, _)| path == binary) else {
            return Ok(());
        };
        let engine = self.engine()?;
        let transaction = engine.transaction()?;
        for &id in ids {
            filters::delete_rule(engine, id)?;
        }
        transaction.commit()?;
        self.extra = None;
        Ok(())
    }

    fn set_lockdown(&mut self, _lockdown: bool) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }

    fn teardown(&mut self) -> Result<(), RoutingError> {
        self.engine.take();
        self.extra = None;
        Ok(())
    }
}

fn add_provider(engine: &Engine) -> Result<(), RoutingError> {
    let name = wide("Rosetun Lockdown");
    let description = wide("Keeps the computer offline outside the Rosetun tunnel");
    // No service name: BFE then loads the objects at every start, whatever
    // the start type of any service.
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER_KEY,
        displayData: display_data(&name, &description),
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        providerData: empty_blob(),
        serviceName: ptr::null_mut(),
    };
    let status = unsafe { FwpmProviderAdd0(engine.handle(), &provider, ptr::null_mut()) };
    if status != 0 {
        return Err(wfp_error(status, "adding the Lockdown provider"));
    }
    Ok(())
}

fn add_sublayer(engine: &Engine) -> Result<(), RoutingError> {
    let name = wide("Rosetun Lockdown");
    let description = wide("Rosetun Lockdown block and the session's permits above it");
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_KEY,
        displayData: display_data(&name, &description),
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: (&PROVIDER_KEY as *const GUID).cast_mut(),
        providerData: empty_blob(),
        weight: REQUESTED_SUBLAYER_WEIGHT,
    };
    let status = unsafe { FwpmSubLayerAdd0(engine.handle(), &sublayer, ptr::null_mut()) };
    if status != 0 {
        return Err(wfp_error(status, "adding the Lockdown sublayer"));
    }
    Ok(())
}

fn add_hold_marker(engine: &Engine) -> Result<(), RoutingError> {
    let name = wide("Rosetun upgrade hold");
    let description =
        wide("Lockdown holds the network closed until Rosetun connects after an upgrade");
    let provider = FWPM_PROVIDER0 {
        providerKey: HOLD_PROVIDER_KEY,
        displayData: display_data(&name, &description),
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        providerData: empty_blob(),
        serviceName: ptr::null_mut(),
    };
    // SAFETY: the engine is open and the provider's strings outlive the call.
    let status = unsafe { FwpmProviderAdd0(engine.handle(), &provider, ptr::null_mut()) };
    if status != 0 {
        return Err(wfp_error(status, "adding the upgrade hold's marker"));
    }
    Ok(())
}

fn provider_exists(engine: &Engine, key: &GUID) -> Result<bool, RoutingError> {
    let mut provider: *mut FWPM_PROVIDER0 = ptr::null_mut();
    // SAFETY: on success BFE allocates the result, freed at once.
    let status = unsafe { FwpmProviderGetByKey0(engine.handle(), key, &mut provider) };
    let present = found(
        status,
        FWP_E_PROVIDER_NOT_FOUND,
        "reading the Lockdown provider",
    )?;
    free(provider);
    Ok(present)
}

fn sublayer_weight(engine: &Engine) -> Result<Option<u16>, RoutingError> {
    let mut sublayer: *mut FWPM_SUBLAYER0 = ptr::null_mut();
    // SAFETY: as in `provider_exists`; the weight is copied out before the free.
    let status = unsafe { FwpmSubLayerGetByKey0(engine.handle(), &SUBLAYER_KEY, &mut sublayer) };
    if !found(
        status,
        FWP_E_SUBLAYER_NOT_FOUND,
        "reading the Lockdown sublayer",
    )? {
        return Ok(None);
    }
    let weight = unsafe { (*sublayer).weight };
    free(sublayer);
    Ok(Some(weight))
}

fn filter_exists(engine: &Engine, key: u128) -> Result<bool, RoutingError> {
    let key = GUID::from_u128(key);
    let mut filter: *mut FWPM_FILTER0 = ptr::null_mut();
    // SAFETY: as in `provider_exists`.
    let status = unsafe { FwpmFilterGetByKey0(engine.handle(), &key, &mut filter) };
    let present = found(status, FWP_E_FILTER_NOT_FOUND, "reading a Lockdown filter")?;
    free(filter);
    Ok(present)
}

/// Whether the stored filter under `filter.key` has the conditions `filter`
/// wants now; `None` when there is no such filter.
fn stored_conditions_match(
    engine: &Engine,
    filter: &LockdownFilter,
) -> Result<Option<bool>, RoutingError> {
    let wanted = FilterConditions::build(&filter.rule)?;
    let key = GUID::from_u128(filter.key);
    let mut stored: *mut FWPM_FILTER0 = ptr::null_mut();
    // SAFETY: on success BFE allocates the filter with its conditions and
    // their values in one block, read here and freed below.
    let status = unsafe { FwpmFilterGetByKey0(engine.handle(), &key, &mut stored) };
    if !found(status, FWP_E_FILTER_NOT_FOUND, "reading a Lockdown filter")? {
        return Ok(None);
    }
    // SAFETY: `stored` is the live result above; its condition array holds
    // `numFilterConditions` entries whose values stay valid until the free.
    let same = unsafe {
        let stored = &*stored;
        let conditions = if stored.filterCondition.is_null() {
            &[][..]
        } else {
            std::slice::from_raw_parts(stored.filterCondition, stored.numFilterConditions as usize)
        };
        wanted.same_as(conditions)
    };
    free(stored);
    Ok(Some(same))
}

/// Deletes a filter by key; `Ok(false)` when it was not there.
fn delete_filter(engine: &Engine, key: u128) -> Result<bool, RoutingError> {
    let key = GUID::from_u128(key);
    let status = unsafe { FwpmFilterDeleteByKey0(engine.handle(), &key) };
    found(status, FWP_E_FILTER_NOT_FOUND, "removing a Lockdown filter")
}

/// The filters of the Rosetun sublayer at both outbound connect layers: the
/// running session's, whichever version of the service added them.
pub(in crate::platform) fn session_filters() -> Result<Vec<SessionFilter>, RoutingError> {
    let engine = Engine::standard()?;
    let mut found = Vec::new();
    for layer in [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    ] {
        found.extend(layer_filters(&engine, layer)?);
    }
    Ok(found)
}

fn layer_filters(engine: &Engine, layer: GUID) -> Result<Vec<SessionFilter>, RoutingError> {
    // Without conditions every filter of the layer overlaps the template.
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        layerKey: layer,
        enumType: FWP_FILTER_ENUM_OVERLAPPING,
        actionMask: u32::MAX,
        ..Default::default()
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: the engine and the template are live for the call; the enum
    // handle is destroyed below on every path.
    let status = unsafe { FwpmFilterCreateEnumHandle0(engine.handle(), &template, &mut handle) };
    if status != 0 {
        return Err(wfp_error(status, "listing the Rosetun session's filters"));
    }
    let result = read_filters(engine, handle);
    // SAFETY: the handle came from FwpmFilterCreateEnumHandle0 on this engine.
    unsafe { FwpmFilterDestroyEnumHandle0(engine.handle(), handle) };
    result
}

fn read_filters(engine: &Engine, handle: HANDLE) -> Result<Vec<SessionFilter>, RoutingError> {
    const PAGE: u32 = 256;
    let mut found = Vec::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
        let mut returned = 0_u32;
        // SAFETY: the engine and the enum handle are live; on success BFE
        // allocates an array of `returned` filter pointers, freed below.
        let status =
            unsafe { FwpmFilterEnum0(engine.handle(), handle, PAGE, &mut entries, &mut returned) };
        if status != 0 {
            return Err(wfp_error(status, "listing the Rosetun session's filters"));
        }
        if !entries.is_null() {
            // SAFETY: BFE returned `returned` valid filter pointers, all read
            // here before the array is freed.
            let filters = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &filter in filters {
                // SAFETY: each entry points to a filter inside the same block.
                let filter = unsafe { &*filter };
                if !same_guid(&filter.subLayerKey, &SESSION_SUBLAYER_KEY) {
                    continue;
                }
                let weight = if filter.weight.r#type == FWP_UINT8 {
                    // SAFETY: the union holds `uint8` when the type says so.
                    Some(unsafe { filter.weight.Anonymous.uint8 })
                } else {
                    None
                };
                found.push(SessionFilter {
                    block: filter.action.r#type == FWP_ACTION_BLOCK,
                    conditions: filter.numFilterConditions,
                    weight,
                });
            }
            free(entries);
        }
        if returned < PAGE {
            return Ok(found);
        }
    }
}

/// `GUID` has no `PartialEq` in windows-sys.
fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// `Ok(true)` when the object was there, `Ok(false)` for `not_found`.
fn found(status: u32, not_found: i32, context: &'static str) -> Result<bool, RoutingError> {
    match status {
        0 => Ok(true),
        _ if status as i32 == not_found => Ok(false),
        _ => Err(wfp_error(status, context)),
    }
}

fn free<T>(mut object: *mut T) {
    if !object.is_null() {
        // SAFETY: `object` came from a successful Fwpm*GetByKey0 call and is
        // not used afterwards.
        unsafe { FwpmFreeMemory0((&raw mut object).cast()) };
    }
}

/// BFE keeps persistent policy under
/// `HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy` and leaves
/// writing it to the registry's lazy flush: a power cut even 60 s after a
/// change lost it (Lockdown probe). Flushing the SYSTEM hive writes it at once.
/// A failure only warns: the change itself is in place.
fn flush() {
    let path = wide("SYSTEM");
    let mut key = ptr::null_mut();
    // SAFETY: `path` is NUL-terminated and outlives the call; the key is
    // closed below.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
    if status != 0 {
        tracing::warn!(
            code = status,
            "could not open the SYSTEM hive to flush Lockdown; a power cut soon may undo the change"
        );
        return;
    }
    // SAFETY: the key is open; RegFlushKey only reads the handle.
    let status = unsafe { RegFlushKey(key) };
    // SAFETY: the key came from RegOpenKeyExW and is closed once.
    unsafe { RegCloseKey(key) };
    if status != 0 {
        tracing::warn!(
            code = status,
            "could not flush Lockdown to disk; a power cut soon may undo the change"
        );
    } else {
        tracing::debug!("Lockdown change flushed to disk");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::PathBuf;

    use windows_sys::core::GUID;

    use super::{
        BLOCK_WEIGHT, LockdownFilter, Part, RESOLVER_WEIGHT, SEGMENT_SLOTS, every_filter,
        filter_set, slot,
    };
    use crate::lan::{InterfaceId, LanAccess, LanSegment, MAX_SERVERS_PER_NETWORK, SegmentNetwork};
    use crate::platform::windows::policy::{
        self, Action, AddressFamily, BOOTSTRAP_ALLOW_WEIGHT, BootstrapPolicy, Condition, Layer,
        PRIVATE_DNS_BLOCK_WEIGHT, Rule, TUNNEL_WEIGHT,
        tests::{Process, decide_at, decide_for},
    };
    use crate::{LockdownApps, ProtectionScope, RoutingPlan};

    fn apps() -> LockdownApps {
        LockdownApps {
            gui: Some(PathBuf::from(r"C:\Program Files\Rosetun\rosetun-gui.exe")),
            cli: Some(PathBuf::from(r"C:\Program Files\Rosetun\rosetun.exe")),
            service: Some(PathBuf::from(
                r"C:\Program Files\Rosetun\rosetun-helper-privileged.exe",
            )),
        }
    }

    fn persistent(set: &[LockdownFilter]) -> Vec<&Rule> {
        set.iter()
            .filter(|filter| !filter.boottime)
            .map(|filter| &filter.rule)
            .collect()
    }

    #[test]
    fn guest_networks_only_accept_known_internal_switches() {
        let mut adapter = crate::lan::Adapter {
            interface: InterfaceId(9),
            alias: "vEthernet (Default Switch)".into(),
            description: "Hyper-V Virtual Ethernet Adapter #2".into(),
            if_type: 6,
            up: true,
            hardware: false,
            has_gateway: false,
            addresses: vec![([172, 20, 0, 1].into(), 20)],
        };
        assert!(super::guest_adapter(&adapter));
        adapter.alias = "vEthernet (External)".into();
        assert!(!super::guest_adapter(&adapter));
        adapter.alias = "vEthernet (WSL (Hyper-V firewall))".into();
        assert!(super::guest_adapter(&adapter));
        adapter.has_gateway = true;
        assert!(!super::guest_adapter(&adapter));
        adapter.has_gateway = false;
        adapter.hardware = true;
        assert!(!super::guest_adapter(&adapter));
        adapter.hardware = false;
        adapter.addresses.clear();
        assert!(!super::guest_adapter(&adapter));
    }

    #[test]
    fn guest_forwarding_is_denied_except_to_the_validated_tunnel() {
        let mut keys = every_filter()
            .into_iter()
            .map(|f| f.key)
            .collect::<HashSet<_>>();
        for i in 0..super::GUEST_SLOTS * 4 {
            let filter = super::guest_block(i, 7);
            assert!(keys.insert(filter.key));
            assert_eq!(filter.boottime, i % 4 >= 2);
            assert_eq!(
                filter.rule.family,
                [AddressFamily::Ipv4, AddressFamily::Ipv6][i % 2]
            );
            assert_eq!(filter.rule.layer, Layer::Forward);
            assert_eq!(filter.rule.action, Action::Block);
            assert_eq!(filter.rule.conditions, [Condition::LocalInterface(7)]);
            super::FilterConditions::build(&filter.rule).unwrap();
        }
        let rules = super::guest_rules(7, 11);
        assert_eq!(rules.len(), 5);
        for rule in &rules {
            super::FilterConditions::build(rule).unwrap();
            assert_eq!(rule.family, AddressFamily::Ipv4);
            assert_eq!(rule.action, Action::Allow);
            assert!(!rule.hard);
            assert_eq!(rule.conditions[0], Condition::LocalInterface(7));
            match rule.layer {
                Layer::Forward => {
                    assert_eq!(rule.conditions[1..], [Condition::ForwardInterface(11)]);
                    assert!(rule.weight > BLOCK_WEIGHT);
                }
                Layer::RecvAccept if rule.conditions.contains(&Condition::LocalPort(53)) => {
                    assert!(matches!(rule.conditions[1], Condition::Protocol(6 | 17)));
                }
                _ => assert_eq!(
                    rule.conditions[1..],
                    [
                        Condition::Protocol(17),
                        Condition::LocalPort(67),
                        Condition::RemotePort(68)
                    ]
                ),
            }
        }
    }

    #[test]
    fn every_filter_has_its_own_key_distinct_from_the_objects() {
        let all = every_filter();
        let keys = all.iter().map(|filter| filter.key).collect::<HashSet<_>>();
        assert_eq!(keys.len(), all.len());
        assert_eq!(all.len(), 156);
        for object in [
            super::PROVIDER_KEY,
            super::SUBLAYER_KEY,
            super::PROBE_PROVIDER_KEY,
        ] {
            let object = (object.data1, object.data2, object.data3, object.data4);
            assert!(all.iter().all(|filter| {
                let key = GUID::from_u128(filter.key);
                (key.data1, key.data2, key.data3, key.data4) != object
            }));
        }
        // Keys depend on the role only, never on the settings.
        for filter in filter_set(None, &LockdownApps::default()) {
            assert!(all.contains(&filter));
        }
    }

    #[test]
    fn base_set_blocks_both_directions_and_permits_only_loopback_and_dhcp() {
        let set = filter_set(None, &LockdownApps::default());
        assert!(set.iter().all(|filter| filter.part == Part::Base));
        assert_eq!(set.len(), 20);
        for boottime in [false, true] {
            for layer in [Layer::Connect, Layer::RecvAccept] {
                let rules = set
                    .iter()
                    .filter(|filter| filter.boottime == boottime && filter.rule.layer == layer)
                    .map(|filter| &filter.rule)
                    .collect::<Vec<_>>();
                assert_eq!(rules.len(), 5);
                for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
                    assert!(rules.iter().any(|rule| rule.family == family
                        && rule.action == Action::Block
                        && rule.conditions.is_empty()
                        && rule.weight == BLOCK_WEIGHT));
                    assert!(rules.iter().any(|rule| rule.family == family
                        && rule.action == Action::Allow
                        && rule.conditions == [Condition::Loopback]));
                }
                assert!(rules.iter().any(|rule| rule.family == AddressFamily::Ipv4
                    && rule.conditions == [Condition::DhcpV4]));
                assert!(
                    rules
                        .iter()
                        .filter(|rule| rule.action == Action::Allow)
                        .all(|rule| rule.weight > BLOCK_WEIGHT)
                );
            }
        }
    }

    #[test]
    fn programs_are_permitted_outbound_only_and_never_at_boot() {
        let set = filter_set(None, &apps());
        let programs = set
            .iter()
            .filter(|filter| matches!(filter.part, Part::App | Part::Program))
            .collect::<Vec<_>>();
        assert_eq!(programs.len(), 16);
        for filter in programs {
            assert!(!filter.boottime);
            assert_eq!(filter.rule.layer, Layer::Connect);
            assert_eq!(filter.rule.action, Action::Allow);
            assert!(matches!(
                filter.rule.conditions.first(),
                Some(Condition::Application(_))
            ));
        }
        let only_cli = filter_set(
            None,
            &LockdownApps {
                gui: None,
                ..apps()
            },
        );
        // The CLI's two TCP and four DNS permits, the service's four.
        assert_eq!(
            only_cli
                .iter()
                .filter(|filter| matches!(filter.part, Part::App | Part::Program))
                .count(),
            10
        );
    }

    #[test]
    fn the_gui_and_the_cli_reach_tcp_on_any_port_under_new_keys() {
        let set = filter_set(None, &apps());
        let tcp = set
            .iter()
            .filter(|filter| filter.part == Part::Program && filter.rule.weight != RESOLVER_WEIGHT)
            .collect::<Vec<_>>();
        assert_eq!(tcp.len(), 4);
        let retired = [
            super::keys::OUTBOUND_GUI.as_slice(),
            &super::keys::OUTBOUND_CLI,
            &super::keys::OUTBOUND_GUI_WEB.concat(),
            &super::keys::OUTBOUND_CLI_WEB.concat(),
        ]
        .concat();
        for filter in &tcp {
            assert!(!retired.contains(&filter.key));
            assert_eq!(filter.rule.weight, BOOTSTRAP_ALLOW_WEIGHT);
            assert!(matches!(
                filter.rule.conditions.as_slice(),
                [Condition::Application(_), Condition::Protocol(6)]
            ));
        }
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert_eq!(
                tcp.iter()
                    .filter(|filter| filter.rule.family == family)
                    .count(),
                2
            );
        }

        let rules = persistent(&set);
        let apps = apps();
        let gui = Some(Process {
            path: apps.gui.as_deref().expect("installed"),
            service_account: false,
        });
        let other = Some(Process {
            path: std::path::Path::new(r"C:\Windows\System32\curl.exe"),
            service_account: false,
        });
        let decide = |process, protocol, port| {
            decide_for(
                process,
                Layer::Connect,
                &rules,
                [203, 0, 113, 7],
                protocol,
                port,
                0,
            )
        };
        assert_eq!(decide(gui, 6, 443), Action::Allow);
        assert_eq!(decide(gui, 6, 80), Action::Allow);
        assert_eq!(decide(gui, 6, 2096), Action::Allow);
        assert_eq!(decide(gui, 17, 443), Action::Block);
        assert_eq!(decide(other, 6, 2096), Action::Block);
    }

    #[test]
    fn removal_and_withdrawal_cover_the_retired_permits_but_not_the_service() {
        let all = every_filter();
        let retired = [
            super::keys::OUTBOUND_GUI.as_slice(),
            &super::keys::OUTBOUND_CLI,
            &super::keys::OUTBOUND_GUI_WEB.concat(),
            &super::keys::OUTBOUND_CLI_WEB.concat(),
        ]
        .concat();
        assert_eq!(retired.len(), 4 + 8);
        for key in retired {
            assert!(all.iter().any(|filter| filter.key == key));
            assert!(super::program_keys().contains(&key));
        }
        let withdrawn = super::program_keys();
        assert_eq!(withdrawn.len(), 4 + 8 + 4 + 8);
        for key in super::keys::OUTBOUND_SERVICE_DNS.concat() {
            assert!(!withdrawn.contains(&key));
        }
        for key in [
            super::keys::OUTBOUND_GUI_TCP.to_vec(),
            super::keys::OUTBOUND_CLI_TCP.to_vec(),
            super::keys::OUTBOUND_GUI_DNS.concat(),
            super::keys::OUTBOUND_CLI_DNS.concat(),
        ]
        .concat()
        {
            assert!(withdrawn.contains(&key));
        }
    }

    #[test]
    fn without_the_program_permits_the_session_blocks_the_gui_outside_the_tunnel() {
        let plan = RoutingPlan {
            proxy_application: None,
            scope: ProtectionScope::AllTraffic,
            allow_lan: true,
            lan: Default::default(),
            lockdown: true,
            shared_proxy: None,
        };
        let session =
            BootstrapPolicy::from_plan(&plan, &[std::path::Path::new(r"C:\sing-box.exe")]);
        let tunnel = policy::tunnel_authorization(123, true);
        let apps = apps();
        let gui = Some(Process {
            path: apps.gui.as_deref().expect("installed"),
            service_account: false,
        });
        let service = Some(Process {
            path: apps.service.as_deref().expect("installed"),
            service_account: true,
        });
        let set = filter_set(Some(&lan(false)), &apps);
        let withdrawn = set
            .iter()
            .filter(|filter| !super::program_keys().contains(&filter.key))
            .cloned()
            .collect::<Vec<_>>();
        let decide = |set: &[LockdownFilter], process, port, luid| {
            let rules = persistent(set)
                .into_iter()
                .chain(&session.rules)
                .chain(&tunnel)
                .collect::<Vec<_>>();
            decide_for(
                process,
                Layer::Connect,
                &rules,
                [203, 0, 113, 7],
                6,
                port,
                luid,
            )
        };
        // With the permits the GUI would pass the session's block.
        assert_eq!(decide(&set, gui, 443, 999), Action::Allow);
        assert_eq!(decide(&withdrawn, gui, 443, 999), Action::Block);
        assert_eq!(decide(&withdrawn, gui, 53, 999), Action::Block);
        assert_eq!(decide(&withdrawn, gui, 443, 123), Action::Allow);
        // The service keeps its resolver.
        let rules = persistent(&withdrawn)
            .into_iter()
            .chain(&session.rules)
            .collect::<Vec<_>>();
        assert_eq!(
            decide_for(service, Layer::Connect, &rules, [192, 168, 3, 1], 17, 53, 0),
            Action::Allow
        );
    }

    #[test]
    fn rosetun_resolves_through_the_local_network_but_nothing_else_does() {
        fn process(path: &Option<PathBuf>, service_account: bool) -> Option<Process<'_>> {
            Some(Process {
                path: path.as_deref().expect("every program is installed"),
                service_account,
            })
        }
        const { assert!(RESOLVER_WEIGHT > PRIVATE_DNS_BLOCK_WEIGHT && RESOLVER_WEIGHT != TUNNEL_WEIGHT) };
        let apps = apps();
        let service = process(&apps.service, true);
        let service_by_user = process(&apps.service, false);
        let gui = process(&apps.gui, false);
        let other = Some(Process {
            path: std::path::Path::new(r"C:\Windows\System32\svchost.exe"),
            service_account: true,
        });
        for allow_lan in [false, true] {
            let set = filter_set(allow_lan.then(|| lan(false)).as_ref(), &apps);
            let rules = persistent(&set);
            let decide = |application, destination, protocol, port| {
                decide_for(
                    application,
                    Layer::Connect,
                    &rules,
                    destination,
                    protocol,
                    port,
                    0,
                )
            };
            for protocol in [17, 6] {
                for destination in [[192, 168, 3, 1], [203, 0, 113, 53]] {
                    assert_eq!(decide(service, destination, protocol, 53), Action::Allow);
                    assert_eq!(decide(gui, destination, protocol, 53), Action::Allow);
                    assert_eq!(decide(other, destination, protocol, 53), Action::Block);
                    assert_eq!(
                        decide(service_by_user, destination, protocol, 53),
                        Action::Block
                    );
                }
            }
            // The service gets DNS only; the GUI also gets TCP.
            assert_eq!(decide(service, [203, 0, 113, 7], 6, 443), Action::Block);
            assert_eq!(decide(gui, [203, 0, 113, 7], 6, 443), Action::Allow);
            assert_eq!(decide(gui, [203, 0, 113, 7], 17, 443), Action::Block);
        }
        assert!(
            filter_set(Some(&lan(true)), &apps)
                .iter()
                .filter(|filter| filter.rule.weight == RESOLVER_WEIGHT)
                .all(|filter| matches!(filter.part, Part::App | Part::Program)
                    && !filter.boottime
                    && filter.rule.action == Action::Allow
                    && filter.rule.conditions.contains(&Condition::RemotePort(53)))
        );
    }

    /// The segment 192.0.2.0/24 on adapter 7.
    fn lan(private_networks: bool) -> LanAccess {
        LanAccess {
            segment: LanSegment::from_parts(
                vec![SegmentNetwork {
                    prefix: rosetun_config::IpPrefix::new("192.0.2.0".parse().unwrap(), 24)
                        .unwrap(),
                    interface: InterfaceId(7),
                }],
                vec![InterfaceId(7)],
            ),
            private_networks,
            ipv6_multicast: true,
            servers: Vec::new(),
        }
    }

    #[test]
    fn lan_set_permits_the_segment_both_ways_on_its_adapter_but_blocks_its_dns() {
        let set = filter_set(Some(&lan(false)), &LockdownApps::default());
        assert!(
            set.iter()
                .filter(|filter| matches!(filter.part, Part::Lan | Part::LanNetwork))
                .all(|filter| !filter.boottime)
        );
        // The link-local DNS blocks: four IPv4 networks and fe80::/10.
        assert_eq!(
            set.iter().filter(|filter| filter.part == Part::Lan).count(),
            10
        );
        let rules = persistent(&set);
        for layer in [Layer::Connect, Layer::RecvAccept] {
            for (destination, protocol, port, luid, action) in [
                ([192, 0, 2, 10], 6, 8080, 7, Action::Allow),
                ([192, 0, 2, 10], 6, 8080, 8, Action::Block),
                ([224, 0, 0, 251], 17, 5353, 7, Action::Allow),
                ([239, 255, 255, 250], 17, 1900, 7, Action::Allow),
                ([255, 255, 255, 255], 17, 9, 7, Action::Allow),
                ([239, 1, 2, 3], 17, 1900, 7, Action::Block),
                ([192, 168, 3, 1], 6, 80, 7, Action::Block),
                ([203, 0, 113, 7], 6, 443, 7, Action::Block),
            ] {
                assert_eq!(
                    decide_at(layer, &rules, destination, protocol, port, luid),
                    action,
                    "{destination:?} on {luid}"
                );
            }
        }
        for protocol in [17, 6] {
            assert_eq!(
                decide_at(Layer::Connect, &rules, [192, 0, 2, 1], protocol, 53, 7),
                Action::Block
            );
        }
        let multicast_v6 = rosetun_config::LINK_LOCAL_V6[1];
        assert!(
            set.iter().all(|filter| !filter
                .rule
                .conditions
                .contains(&Condition::RemoteSubnet(multicast_v6.into()))),
            "IPv6 link-local multicast depends on a session's tunnel"
        );

        let private = filter_set(Some(&lan(true)), &LockdownApps::default());
        let private = persistent(&private);
        for layer in [Layer::Connect, Layer::RecvAccept] {
            assert_eq!(
                decide_at(layer, &private, [192, 168, 3, 1], 6, 80, 8),
                Action::Allow
            );
        }
        assert_eq!(
            decide_at(Layer::Connect, &private, [192, 168, 3, 1], 17, 53, 8),
            Action::Block
        );

        let closed = filter_set(None, &LockdownApps::default());
        let rules = persistent(&closed);
        for layer in [Layer::Connect, Layer::RecvAccept] {
            assert_eq!(
                decide_at(layer, &rules, [192, 0, 2, 10], 6, 80, 7),
                Action::Block
            );
        }
    }

    #[test]
    fn the_segment_takes_slots_in_order_and_keys_never_collide() {
        let networks = (0..SEGMENT_SLOTS + 2)
            .map(|index| SegmentNetwork {
                prefix: rosetun_config::IpPrefix::new(
                    std::net::IpAddr::from([198, 51, 100, u8::try_from(index * 16).unwrap()]),
                    28,
                )
                .unwrap(),
                interface: InterfaceId(7),
            })
            .collect();
        let lan = LanAccess {
            segment: LanSegment::from_parts(networks, vec![InterfaceId(7)]),
            private_networks: false,
            ipv6_multicast: false,
            servers: Vec::new(),
        };
        let set = filter_set(Some(&lan), &LockdownApps::default());
        let keys = set.iter().map(|filter| filter.key).collect::<HashSet<_>>();
        assert_eq!(keys.len(), set.len());
        let every = every_filter()
            .into_iter()
            .map(|filter| filter.key)
            .collect::<HashSet<_>>();
        assert!(keys.is_subset(&every));
        for index in 0..SEGMENT_SLOTS {
            assert!(keys.contains(&slot(super::keys::OUTBOUND_SEGMENT[0], index)));
            assert!(keys.contains(&slot(super::keys::SEGMENT_DNS[0][1], index)));
        }
        assert!(!keys.contains(&slot(super::keys::OUTBOUND_SEGMENT[0], SEGMENT_SLOTS)));
    }

    fn keys_of(lan: &LanAccess) -> Vec<u128> {
        let mut keys: Vec<u128> = filter_set(Some(lan), &LockdownApps::default())
            .iter()
            .map(|filter| filter.key)
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn leaving_out_servers_changes_conditions_under_the_same_keys() {
        let plain = lan(false);
        let servers: Vec<std::net::IpAddr> = (1..=u8::try_from(MAX_SERVERS_PER_NETWORK).unwrap())
            .map(|host| std::net::IpAddr::from([192, 0, 2, host * 10]))
            .collect();
        let mut around = lan(false);
        around.segment = around.segment.leaving_out(&servers);
        assert_eq!(around.segment.left_out().len(), MAX_SERVERS_PER_NETWORK);
        assert_eq!(keys_of(&around), keys_of(&plain));

        let every = every_filter()
            .into_iter()
            .map(|filter| filter.key)
            .collect::<HashSet<_>>();
        assert!(keys_of(&around).iter().all(|key| every.contains(key)));

        let permit = |access: &LanAccess| {
            filter_set(Some(access), &LockdownApps::default())
                .into_iter()
                .find(|filter| filter.key == slot(super::keys::OUTBOUND_SEGMENT[0], 0))
                .unwrap()
        };
        assert_ne!(permit(&around).rule, permit(&plain).rule);
    }

    #[test]
    fn lockdown_opens_the_segment_both_ways_without_the_server() {
        let mut around = lan(false);
        around.segment = around.segment.leaving_out(&["192.0.2.1".parse().unwrap()]);
        let set = filter_set(Some(&around), &LockdownApps::default());
        let rules = persistent(&set);
        for layer in [Layer::Connect, Layer::RecvAccept] {
            for (destination, action) in [
                ([192, 0, 2, 0], Action::Allow),
                ([192, 0, 2, 1], Action::Block),
                ([192, 0, 2, 2], Action::Allow),
                ([192, 0, 2, 255], Action::Allow),
            ] {
                assert_eq!(
                    decide_at(layer, &rules, destination, 6, 8080, 7),
                    action,
                    "{destination:?}"
                );
            }
        }
        for protocol in [17, 6] {
            assert_eq!(
                decide_at(Layer::Connect, &rules, [192, 0, 2, 10], protocol, 53, 7),
                Action::Block
            );
        }
    }

    #[test]
    fn session_rules_in_the_lockdown_sublayer_open_the_tunnel_only() {
        let plan = RoutingPlan {
            proxy_application: None,
            scope: ProtectionScope::AllTraffic,
            allow_lan: true,
            lan: Default::default(),
            lockdown: true,
            shared_proxy: None,
        };
        let session =
            BootstrapPolicy::from_plan(&plan, &[std::path::Path::new(r"C:\sing-box.exe")]);
        let tunnel = policy::tunnel_authorization(123, true);
        let set = filter_set(Some(&lan(false)), &LockdownApps::default());
        let rules = persistent(&set)
            .into_iter()
            .chain(&session.rules)
            .chain(&tunnel)
            .collect::<Vec<_>>();

        // The tunnel's own DNS address sits in 172.16/12; its permit must
        // outrank the persistent private DNS block too.
        for layer in [Layer::Connect, Layer::RecvAccept] {
            assert_eq!(
                decide_at(layer, &rules, [172, 19, 0, 2], 17, 53, 123),
                Action::Allow
            );
            assert_eq!(
                decide_at(layer, &rules, [203, 0, 113, 7], 6, 443, 999),
                Action::Block
            );
        }
        assert_eq!(
            decide_at(Layer::Connect, &rules, [172, 19, 0, 2], 17, 53, 999),
            Action::Block
        );
        let lockdown_block = set
            .iter()
            .find(|filter| filter.rule.conditions.is_empty())
            .expect("block-all");
        assert!(
            session
                .rules
                .iter()
                .chain(&tunnel)
                .all(|rule| rule.weight > lockdown_block.rule.weight)
        );
        assert!(
            set.iter()
                .filter(|filter| filter.rule.action == Action::Allow)
                .all(|filter| filter.rule.weight == BOOTSTRAP_ALLOW_WEIGHT)
        );
        // Rosetun's resolver permits outrank the private DNS block for its
        // own programs only: anything else still cannot reach the tunnel's
        // DNS address outside the tunnel.
        let with_apps = filter_set(Some(&lan(false)), &apps());
        let rules = persistent(&with_apps)
            .into_iter()
            .chain(&session.rules)
            .chain(&tunnel)
            .collect::<Vec<_>>();
        assert_eq!(
            decide_at(Layer::Connect, &rules, [172, 19, 0, 2], 17, 53, 999),
            Action::Block
        );
    }
}
