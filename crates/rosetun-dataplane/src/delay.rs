//! Accounts of the loopback entry that times requests and carries
//! subscription fetches; [`crate::proxy::EntryServer`] serves it.

use std::net::{SocketAddr, TcpListener};

/// Account and outbound tag of the session's main node.
pub const PROXY_TAG: &str = "proxy";
/// A separate credential for client subscription requests through the main node.
pub const SUBSCRIPTION_PROXY_USER: &str = "subscription";

/// A loopback SOCKS5 entry the data plane offers for timing a request through one
/// outbound on a connection that stays open. Each outbound has an account of
/// its own, so a client that holds one account reaches that outbound only.
#[derive(Clone, PartialEq, Eq)]
pub struct DelayInbound {
    pub address: SocketAddr,
    pub accounts: Vec<DelayAccount>,
}

/// The account for one outbound: the user name is its tag.
#[derive(Clone, PartialEq, Eq)]
pub struct DelayAccount {
    pub tag: String,
    pub password: String,
}

impl DelayInbound {
    /// A free loopback port and a random password per tag.
    pub fn local(tags: impl IntoIterator<Item = String>) -> std::io::Result<Self> {
        let address = free_loopback_address()?;
        let accounts = tags
            .into_iter()
            .map(|tag| {
                Ok(DelayAccount {
                    tag,
                    password: random_secret()?,
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(Self { address, accounts })
    }

    /// The account that reaches the outbound tagged `tag`.
    pub fn account(&self, tag: &str) -> Option<&DelayAccount> {
        self.accounts.iter().find(|account| account.tag == tag)
    }
}

impl std::fmt::Debug for DelayInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelayInbound")
            .field("address", &self.address)
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

impl std::fmt::Debug for DelayAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelayAccount")
            .field("tag", &self.tag)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A free port on 127.0.0.1. Another process may claim it before the data
/// plane starts listening.
fn free_loopback_address() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    drop(listener);
    Ok(address)
}

/// 256 random bits as 64 hexadecimal digits.
fn random_secret() -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| std::io::Error::other(error.to_string()))?;
    let hex = b"0123456789abcdef";
    let mut secret = String::with_capacity(64);
    for byte in bytes {
        secret.push(char::from(hex[usize::from(byte >> 4)]));
        secret.push(char::from(hex[usize::from(byte & 0x0f)]));
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_delay_account_has_a_password_of_its_own() {
        let inbound = DelayInbound::local([
            PROXY_TAG.to_owned(),
            "exit-0".to_owned(),
            "exit-1".to_owned(),
        ])
        .unwrap();
        assert!(inbound.address.ip().is_loopback());
        let mut passwords: Vec<_> = inbound
            .accounts
            .iter()
            .map(|account| account.password.as_str())
            .collect();
        assert!(passwords.iter().all(|password| password.len() == 64));
        passwords.sort_unstable();
        passwords.dedup();
        assert_eq!(passwords.len(), 3);
    }

    #[test]
    fn a_target_reaches_the_account_of_its_own_outbound() {
        let inbound = DelayInbound::local([PROXY_TAG.to_owned(), "exit-1".to_owned()]).unwrap();
        let main = inbound.account(PROXY_TAG).unwrap();
        assert_eq!(main.tag, PROXY_TAG);
        let exit = inbound.account("exit-1").unwrap();
        assert_eq!(exit.tag, "exit-1");
        assert_ne!(main.password, exit.password);
        assert!(inbound.account("exit-0").is_none());
    }

    #[test]
    fn the_delay_passwords_stay_out_of_debug_output() {
        let inbound = DelayInbound::local([PROXY_TAG.to_owned()]).unwrap();
        let shown = format!("{inbound:?} {:?}", inbound.accounts[0]);
        assert!(!shown.contains(&inbound.accounts[0].password));
        assert!(shown.contains("<redacted>"));
    }
}
