//! Where a face is allowed to listen.
//!
//! Binding a listener is the moment a capability surface becomes reachable, so
//! the decision is a value that can be tested on its own rather than a line
//! inside a bind call. The default is the ruling's: loopback and the private
//! ranges, nothing else. A public address has to be named explicitly.
//!
//! The wildcard address is refused by default even though it is "just"
//! `0.0.0.0`: it listens on every interface the host has, public ones included,
//! which is the thing this policy exists to prevent.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Why a bind request was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BindRefusal {
    /// The address is neither loopback, private nor link-local, and the policy
    /// does not name it.
    PublicAddress(IpAddr),
}

impl std::fmt::Display for BindRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicAddress(address) => write!(
                formatter,
                "{address} is not a loopback or private address; name it in the policy to listen there"
            ),
        }
    }
}

impl std::error::Error for BindRefusal {}

/// Which addresses a face may bind.
///
/// `lan_only()` is the default the ruling asks for. `allow` adds one address at
/// a time — there is no "trust everything" switch, so an explicit decision is
/// always a specific address.
#[derive(Clone, Default, Debug)]
pub struct BindPolicy {
    allowed: Vec<IpAddr>,
}

impl BindPolicy {
    /// Loopback and the private ranges only.
    #[must_use]
    pub fn lan_only() -> Self {
        Self::default()
    }

    /// Permit one more address, whatever range it is in.
    #[must_use]
    pub fn allow(mut self, address: IpAddr) -> Self {
        self.allowed.push(address);
        self
    }

    /// May the face bind `requested`?
    ///
    /// # Errors
    /// [`BindRefusal::PublicAddress`] when the address is not local scope and
    /// the policy does not name it.
    pub fn resolve(&self, requested: SocketAddr) -> Result<SocketAddr, BindRefusal> {
        let address = requested.ip();
        // The wildcard is refused even when it is named: it is the one address that
        // listens on every interface, so allowing it would be the "trust everything"
        // switch this policy exists to not have. A v4-mapped wildcard counts: bound
        // as `::ffff:0.0.0.0` it listens on every v4 interface just the same.
        if is_unspecified(address) {
            return Err(BindRefusal::PublicAddress(address));
        }
        if self.allowed.contains(&address) || is_local_scope(address) {
            return Ok(requested);
        }
        Err(BindRefusal::PublicAddress(address))
    }
}

/// Is this the wildcard, including its v4-mapped spelling?
fn is_unspecified(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
    }
}

/// Is `address` reachable only from this host or its own network?
///
/// Loopback, RFC 1918, IPv4 link-local, IPv6 unique-local and IPv6 link-local.
/// The wildcard is deliberately **not** local scope: it spans every interface.
fn is_local_scope(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => is_local_v6(v6),
    }
}

fn is_local_v4(address: Ipv4Addr) -> bool {
    address.is_loopback() || address.is_private() || address.is_link_local()
}

fn is_local_v6(address: Ipv6Addr) -> bool {
    // A v4-mapped address is the same interface as the v4 address it carries: a
    // socket bound to `::ffff:127.0.0.1` is reachable from loopback, so refusing it
    // while allowing `127.0.0.1` would be an arbitrary line.
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_local_v4(mapped);
    }
    address.is_loopback() || is_unique_local(address) || is_link_local_v6(address)
}

/// `fc00::/7` — the IPv6 counterpart of RFC 1918.
fn is_unique_local(address: Ipv6Addr) -> bool {
    address.octets()[0] & 0xfe == 0xfc
}

/// `fe80::/10`.
fn is_link_local_v6(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[0] == 0xfe && octets[1] & 0xc0 == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(text: &str) -> SocketAddr {
        text.parse().expect("test address")
    }

    /// 回环与私有段默认放行——这是裁决要的默认值。
    #[test]
    fn loopback_and_private_ranges_bind_by_default() {
        let policy = BindPolicy::lan_only();
        for address in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "10.1.2.3:8080",
            "172.16.5.9:8080",
            "192.168.1.10:8080",
            "169.254.1.1:8080",
            "[fd00::1]:8080",
            "[fe80::1]:8080",
        ] {
            assert_eq!(
                policy.resolve(socket(address)),
                Ok(socket(address)),
                "{address}"
            );
        }
    }

    /// 公网地址默认拒绝，并且点名说清为什么。
    #[test]
    fn a_public_address_is_refused_and_named() {
        let policy = BindPolicy::lan_only();
        let error = policy.resolve(socket("8.8.8.8:53")).expect_err("public");
        assert_eq!(
            error,
            BindRefusal::PublicAddress("8.8.8.8".parse().unwrap())
        );
        assert!(error.to_string().contains("8.8.8.8"), "{error}");
    }

    /// 通配地址默认拒绝：它监听所有接口，包含公网的那一个。
    #[test]
    fn the_wildcard_is_refused_by_default() {
        let policy = BindPolicy::lan_only();
        assert!(policy.resolve(socket("0.0.0.0:8080")).is_err());
        assert!(policy.resolve(socket("[::]:8080")).is_err());
    }

    /// v4-mapped 的回环就是回环：`::ffff:127.0.0.1` 与 `127.0.0.1` 是同一块接口。
    #[test]
    fn a_v4_mapped_loopback_is_local_scope() {
        let policy = BindPolicy::lan_only();
        assert!(policy.resolve(socket("[::ffff:127.0.0.1]:8080")).is_ok());
        assert!(policy.resolve(socket("[::ffff:10.0.0.5]:8080")).is_ok());
    }

    /// 通配地址即使被点名也拒绝——它是唯一一个监听所有接口的地址，放行它就等于
    /// 给了「全部信任」开关。
    #[test]
    fn the_wildcard_is_refused_even_when_named() {
        let policy = BindPolicy::lan_only().allow("0.0.0.0".parse().unwrap());
        assert!(policy.resolve(socket("0.0.0.0:8080")).is_err());
        let policy = BindPolicy::lan_only().allow("::".parse().unwrap());
        assert!(policy.resolve(socket("[::]:8080")).is_err());
    }

    /// v4-mapped 的通配也是通配：`::ffff:0.0.0.0` 绑上去监听的是所有 v4 接口。
    #[test]
    fn a_v4_mapped_wildcard_is_refused_even_when_named() {
        let policy = BindPolicy::lan_only().allow("::ffff:0.0.0.0".parse().unwrap());
        assert!(policy.resolve(socket("[::ffff:0.0.0.0]:8080")).is_err());
    }
    /// 显式准许是逐地址的：放行一个公网地址不会连带放行别的。
    #[test]
    fn an_explicit_allow_covers_only_that_address() {
        let policy = BindPolicy::lan_only().allow("8.8.8.8".parse().unwrap());
        assert!(policy.resolve(socket("8.8.8.8:8080")).is_ok());
        assert!(policy.resolve(socket("1.1.1.1:8080")).is_err());
    }
}
