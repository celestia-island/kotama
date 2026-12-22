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

use kirino_config::{ConfigError, ConfigStore, KeySpec, Schema};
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

/// The environment variable naming this face's configuration file.
///
/// This is the family's A-class boot root shape (`KOTAMA_CONFIG=/etc/kotama/kotama.toml`):
/// one explicit file is the entry point for a deployment's parameters, not a
/// variable per knob.
pub const CONFIG_FILE: &str = "KOTAMA_CONFIG";

/// The one key this face declares: which public addresses it may bind, comma
/// separated. Absent means loopback and the private ranges only.
pub const ALLOWED_KEY: &str = "face.bind.allowed";

/// The key schema this face owns.
///
/// A file carrying any other key fails to load. That is the family's rule and it
/// is load-bearing here: a name mistyped in the file would otherwise leave a
/// public address silently refused, and the refusal would look like the policy
/// working.
#[must_use]
pub fn schema() -> Schema {
    Schema::new(vec![KeySpec::plain(ALLOWED_KEY)])
}

/// Why a policy could not be read from the configuration.
#[derive(Debug)]
pub enum PolicyConfigError {
    /// The file could not be parsed, decrypted, or it named a key this face does
    /// not declare.
    Config(ConfigError),
    /// A value of [`ALLOWED_KEY`] is not an IP address.
    Address(String),
    /// The path exists and is not a regular file: a directory, a fifo, a device.
    /// Falling back to the default here would be the failure this face is trying
    /// to avoid - a policy that looks like it worked.
    NotAFile(std::path::PathBuf),
    /// The path could not even be inspected.
    Stat(std::path::PathBuf, std::io::Error),
}

impl std::fmt::Display for PolicyConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(formatter, "the configuration file: {error}"),
            Self::Address(value) => {
                write!(formatter, "{ALLOWED_KEY}: {value:?} is not an IP address")
            }
            Self::NotAFile(path) => {
                write!(formatter, "{} is not a regular file", path.display())
            }
            Self::Stat(path, error) => {
                write!(formatter, "cannot inspect {}: {error}", path.display())
            }
        }
    }
}

impl std::error::Error for PolicyConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Stat(_, error) => Some(error),
            Self::Address(_) | Self::NotAFile(_) => None,
        }
    }
}

/// The policy a deployment asked for, read from the file [`CONFIG_FILE`] names.
///
/// Unset names no file and the default stands. There is deliberately no
/// environment variable for the addresses themselves: one variable per knob is
/// the shape the family config facility exists to replace, and a deployment that
/// needs a public address should say so in a file that can be reviewed.
///
/// # Errors
/// [`PolicyConfigError`] when the file is there and wrong.
pub fn from_config() -> Result<BindPolicy, PolicyConfigError> {
    from_named(std::env::var_os(CONFIG_FILE).map(std::path::PathBuf::from))
}

/// The branch [`from_config`] takes once the environment has been read.
///
/// Split out so both branches are testable without a test mutating the process
/// environment, which would race every other test in the binary.
///
/// # Errors
/// [`PolicyConfigError`] when the named file is there and wrong.
fn from_named(named: Option<std::path::PathBuf>) -> Result<BindPolicy, PolicyConfigError> {
    match named {
        Some(path) => from_file(path),
        None => Ok(BindPolicy::lan_only()),
    }
}

/// The same, from a file named explicitly.
///
/// A file that is not there is the default: the family rule is that absence
/// continues to the fallback, and this face's fallback is the ruling's default.
/// A path that is there but is not a regular file is an error instead - a
/// directory named where a config belongs would otherwise leave the policy at
/// its default while the operator believed it had been read.
///
/// # Errors
/// [`PolicyConfigError`] when the file is there and wrong, or is not a file.
pub fn from_file(path: impl Into<std::path::PathBuf>) -> Result<BindPolicy, PolicyConfigError> {
    let path = path.into();
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(PolicyConfigError::NotAFile(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BindPolicy::lan_only());
        }
        Err(error) => return Err(PolicyConfigError::Stat(path, error)),
    }
    let store = ConfigStore::builder()
        .schema(schema())
        .file(path)
        .load()
        .map_err(PolicyConfigError::Config)?;
    from_store(&store)
}

/// Read the addresses out of an already-resolved store.
///
/// A value that is not a string at all - a TOML array, an integer - reads as the
/// key being absent and the policy stays at its default. That is kirino's typing
/// rule, not a choice made here, and it is pinned by a test so that a change to
/// it is visible rather than silent.
///
/// # Errors
/// [`PolicyConfigError::Address`] for a value that is not an IP address.
pub fn from_store(store: &ConfigStore) -> Result<BindPolicy, PolicyConfigError> {
    let Some(value) = store.plain(ALLOWED_KEY) else {
        return Ok(BindPolicy::lan_only());
    };
    let mut policy = BindPolicy::lan_only();
    for piece in value.split(',') {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let address: IpAddr = piece
            .parse()
            .map_err(|_| PolicyConfigError::Address(piece.to_string()))?;
        policy = policy.allow(address);
    }
    Ok(policy)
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

    /// A file with one named address: that address binds, and a different public
    /// one does not.
    ///
    /// mutate: config-ignored (reading the file but answering from the default).
    #[test]
    fn a_named_address_binds_and_another_public_one_still_does_not() {
        let file = scratch("face.bind.allowed = \"203.0.113.7\"\n");
        let policy = from_file(file.path()).expect("reads");
        assert!(
            policy.resolve(socket("203.0.113.7:8080")).is_ok(),
            "the address the file names"
        );
        assert!(
            policy.resolve(socket("198.51.100.9:8080")).is_err(),
            "and not one it does not"
        );
        // The default is still there: naming a public address does not replace
        // the private ranges, it adds to them.
        assert!(policy.resolve(socket("127.0.0.1:8080")).is_ok());
        assert!(policy.resolve(socket("10.0.0.5:8080")).is_ok());
    }

    /// Several addresses, comma separated, all of them allowed.
    #[test]
    fn several_addresses_are_read_in_one_value() {
        let file = scratch("face.bind.allowed = \"203.0.113.7, 198.51.100.9\"\n");
        let policy = from_file(file.path()).expect("reads");
        for address in ["203.0.113.7:1", "198.51.100.9:1"] {
            assert!(policy.resolve(socket(address)).is_ok(), "{address}");
        }
    }

    /// A file that is not there is the default, not an error: absence is the
    /// common case and the ruling's default.
    #[test]
    fn no_file_leaves_the_default_standing() {
        let missing =
            std::env::temp_dir().join(format!("kotama-absent-{}-{}.toml", std::process::id(), 0));
        let _ = std::fs::remove_file(&missing);
        let policy = from_file(missing).expect("absence is the default");
        assert!(policy.resolve(socket("127.0.0.1:1")).is_ok());
        assert!(policy.resolve(socket("203.0.113.7:1")).is_err());
    }

    /// The family's negative control: a key this face does not declare fails the
    /// load instead of being skipped. A typo here would otherwise leave a public
    /// address refused while looking like the policy working.
    ///
    /// mutate: unknown-key-tolerated (skipping it makes the typo silent).
    #[test]
    fn an_undeclared_key_fails_the_load() {
        let file = scratch("face.bind.allowd = \"203.0.113.7\"\n");
        let error = from_file(file.path()).expect_err("a typo is not a skip");
        assert!(
            matches!(
                error,
                PolicyConfigError::Config(ConfigError::UnknownKey { ref key, .. })
                    if key == "face.bind.allowd"
            ),
            "the offending key is named: {error:?}"
        );
    }

    /// A value that is not an address is an error, not a silently narrower policy.
    #[test]
    fn a_value_that_is_not_an_address_fails() {
        let file = scratch("face.bind.allowed = \"not-an-address\"\n");
        let error = from_file(file.path()).expect_err("no address");
        assert!(
            matches!(error, PolicyConfigError::Address(ref value) if value == "not-an-address"),
            "{error:?}"
        );
        assert!(
            error.to_string().contains("is not an IP address"),
            "{error}"
        );
    }

    /// The wildcard is refused even when the file names it: the one address that
    /// listens everywhere is the switch this policy exists to not have.
    #[test]
    fn naming_the_wildcard_does_not_allow_it() {
        let file = scratch("face.bind.allowed = \"0.0.0.0\"\n");
        let policy = from_file(file.path()).expect("reads");
        assert!(policy.resolve(socket("0.0.0.0:8080")).is_err());
    }

    /// The policy a deployment asked for by naming no file at all, and by naming
    /// one that is there: the two branches `from_config` chooses between, without
    /// a test touching the process environment.
    ///
    /// mutate: from-config-forgets-the-name (dropping the name lands on the
    /// default, and the named address is silently refused).
    #[test]
    fn the_named_branch_and_the_unnamed_branch_differ() {
        let unnamed = from_named(None).expect("no name is the default");
        assert!(unnamed.resolve(socket("203.0.113.7:1")).is_err());

        let file = scratch("face.bind.allowed = \"203.0.113.7\"\n");
        let named = from_named(Some(file.path().to_path_buf())).expect("reads");
        assert!(named.resolve(socket("203.0.113.7:1")).is_ok());
    }

    /// A path that exists and is not a regular file is an error. Falling back to
    /// the default here would leave the operator with a policy that looks read
    /// and is not.
    ///
    /// mutate: any-path-counts-as-missing (a directory then reads as the default).
    #[test]
    fn a_directory_where_a_configuration_belongs_is_an_error() {
        let dir = std::env::temp_dir().join(format!("kotama-policy-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("make the directory");
        let error = from_file(&dir).expect_err("a directory is not a file");
        assert!(matches!(error, PolicyConfigError::NotAFile(_)), "{error:?}");
        assert!(
            error.to_string().contains("is not a regular file"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// This face declares exactly one key, and it is the one the file has to
    /// spell. Declaring a second would quietly widen what the file may carry.
    #[test]
    fn the_schema_declares_one_key() {
        let schema = schema();
        assert_eq!(schema.keys().len(), 1, "one key, not a bag of them");
        assert_eq!(schema.keys()[0].path(), ALLOWED_KEY);
    }

    /// A TOML array or integer reads as the key being absent, and the policy
    /// stays at its default. That is kirino typing, not a rule chosen here; this
    /// pins it so a change upstream shows up as a red test rather than a policy
    /// that silently narrowed.
    #[test]
    fn a_value_that_is_not_a_string_reads_as_absent() {
        for body in [
            "face.bind.allowed = [\"203.0.113.7\"]\n",
            "face.bind.allowed = 7\n",
        ] {
            let file = scratch(body);
            let policy = from_file(file.path()).expect("typing is not an error here");
            assert!(
                policy.resolve(socket("203.0.113.7:1")).is_err(),
                "a non-string value names nothing: {body:?}"
            );
        }
    }

    /// Empty pieces between commas are skipped rather than rejected: a trailing
    /// comma is a typo, not a request for the empty address.
    #[test]
    fn empty_fragments_are_skipped() {
        let file = scratch("face.bind.allowed = \"203.0.113.7,,\"\n");
        let policy = from_file(file.path()).expect("reads");
        assert!(policy.resolve(socket("203.0.113.7:1")).is_ok());
    }
    /// A scratch file that removes itself.
    struct Scratch {
        path: std::path::PathBuf,
    }

    impl Scratch {
        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn scratch(contents: &str) -> Scratch {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "kotama-policy-{}-{}.toml",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, contents).expect("write the scratch config");
        Scratch { path }
    }
}
