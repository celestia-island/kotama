//! The deployment parameters this service reads from its one explicit file.
//!
//! Two knobs live there. `face.bind.allowed` is where a face is allowed to listen:
//! binding a listener is the moment a capability surface becomes reachable, so the
//! decision is a value that can be tested on its own rather than a line inside a
//! bind call. The default is the ruling's: loopback and the private ranges, nothing
//! else. A public address has to be named explicitly. The wildcard address is
//! refused by default even though it is "just" `0.0.0.0`: it listens on every interface
//! the host has, public ones included, which is the thing this policy exists to
//! prevent.
//!
//! `registry.parse_cache.bytes` is the parse cache's total byte cap (the compiled
//! default is `kotama_registry::PARSE_CACHE_BYTES`). Both live in the same file so a
//! deployment states its parameters in one place; the schema refuses any key it does
//! not declare.

use kirino_config::{ConfigError, ConfigStore, ConfigStoreBuilder, KeySpec, Kind, Schema};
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

/// Which public addresses this face may bind, comma separated. Absent means
/// loopback and the private ranges only.
pub const ALLOWED_KEY: &str = "face.bind.allowed";

/// 解析缓存的总字节上限（按各会话 `LoadedModule::data` 之和计）：十进制字节数，或带
/// `KiB` / `MiB` / `GiB` 后缀（1024 进制）。缺省 =
/// `kotama_registry::PARSE_CACHE_BYTES`。
///
/// 值要写成 **TOML 字符串**：kirino 的 typing 把非字符串（例如裸整数）读作键缺席，
/// 这与 `face.bind.allowed` 是同一套，已有测试钉着。
pub const PARSE_CACHE_KEY: &str = "registry.parse_cache.bytes";

/// The key schema this service owns.
///
/// A file carrying any other key fails to load. That is the family's rule and it
/// is load-bearing here: a name mistyped in the file would otherwise leave a
/// public address silently refused, and the refusal would look like the policy
/// working.
#[must_use]
pub fn schema() -> Schema {
    Schema::new(vec![
        KeySpec::plain(ALLOWED_KEY),
        KeySpec::plain(PARSE_CACHE_KEY),
    ])
}

/// Why a deployment parameter could not be read from the configuration.
#[derive(Debug)]
pub enum PolicyConfigError {
    /// The file could not be read, parsed, decrypted, or it named a key this face
    /// does not declare.
    Config(ConfigError),
    /// A value of [`ALLOWED_KEY`] is not an IP address.
    Address(String),
    /// [`PARSE_CACHE_KEY`] is not a byte count (a decimal number, or a
    /// `KiB` / `MiB` / `GiB` suffix).
    ParseCacheBytes(String),
    /// The store passed in does not declare `key`, or declares it as a secret.
    /// Either way there is no plain value to read, and answering with the default
    /// would turn a mistyped schema into a parameter that looks read.
    Declared {
        /// Which declared key the schema got wrong.
        key: &'static str,
        /// The kind the store declared, or `None` when it declared nothing.
        found: Option<Kind>,
    },
}

impl std::fmt::Display for PolicyConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(formatter, "the configuration file: {error}"),
            Self::Address(value) => {
                write!(formatter, "{ALLOWED_KEY}: {value:?} is not an IP address")
            }
            Self::ParseCacheBytes(value) => write!(
                formatter,
                "{PARSE_CACHE_KEY}: {value:?} is not a byte count (a decimal number, or a KiB/MiB/GiB suffix)"
            ),
            Self::Declared {
                key,
                found: Some(kind),
            } => write!(formatter, "{key} is declared as {kind:?}; it has to be plain"),
            Self::Declared { key, found: None } => {
                write!(formatter, "the schema does not declare {key}")
            }
        }
    }
}

impl std::error::Error for PolicyConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Address(_) | Self::ParseCacheBytes(_) | Self::Declared { .. } => None,
        }
    }
}

/// The bind policy from a file named explicitly (a caller that knows the path, or
/// a test that cannot set the process environment without racing the rest of the
/// binary). Every key the schema declares is validated - this cannot accept a file
/// `service_config_from_file` refuses.
///
/// # Errors
/// `PolicyConfigError` when the file exists and is wrong.
pub fn from_file(path: impl Into<std::path::PathBuf>) -> Result<BindPolicy, PolicyConfigError> {
    load(ConfigStore::builder().schema(schema()).file(path))
}

/// Resolve a builder into a store, with the one rule the facility leaves to its
/// caller: a file that is not there continues to the fallback (`None`).
fn store_or_none(builder: ConfigStoreBuilder) -> Result<Option<ConfigStore>, PolicyConfigError> {
    match builder.load() {
        Ok(store) => Ok(Some(store)),
        Err(ConfigError::Read { ref source, .. }) if src_kind_is_not_found(source) => Ok(None),
        Err(error) => Err(PolicyConfigError::Config(error)),
    }
}

/// Resolve a builder into a policy: no file is the default, a bad one is an error.
fn load(builder: ConfigStoreBuilder) -> Result<BindPolicy, PolicyConfigError> {
    match store_or_none(builder)? {
        Some(store) => from_store(&store),
        None => Ok(BindPolicy::lan_only()),
    }
}

/// Whether a read failure is the one the family rule calls an absence.
fn src_kind_is_not_found(source: &std::io::Error) -> bool {
    source.kind() == std::io::ErrorKind::NotFound
}
/// Read the addresses out of an already-resolved store.
///
/// A value that is not a string at all - a TOML array, an integer - reads as the
/// key being absent and the policy stays at its default. That is kirino typing,
/// not a choice made here, and it is pinned by a test so a change to it is
/// visible rather than silent.
///
/// Every other key in the schema is validated too, so an entry point that only
/// returns the bind policy cannot accept a file `service_config_from_store` refuses.
///
/// # Errors
/// [`PolicyConfigError::Declared`] when the store does not offer a key as a
/// plain value, [`PolicyConfigError::Address`] for a value that is not an IP
/// address, and [`PolicyConfigError::ParseCacheBytes`] for a bad cache cap.
pub fn from_store(store: &ConfigStore) -> Result<BindPolicy, PolicyConfigError> {
    let bind = read_bind(store)?;
    parse_cache_bytes_from_store(store)?;
    Ok(bind)
}

/// 只读绑定策略的半边；它自己也会被 `from_store` 包一层校验另一个键。
fn read_bind(store: &ConfigStore) -> Result<BindPolicy, PolicyConfigError> {
    let Some(value) = plain_value(store, ALLOWED_KEY)? else {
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

/// A declared plain key's value, or `None` when the file does not set it.
///
/// The schema check is the reason this helper exists instead of a bare `store.plain`:
/// a store that declares the key as a secret (or not at all) has no plain value to
/// read, and answering with the default would make a mistyped schema look read.
///
/// # Errors
/// [`PolicyConfigError::Declared`] when the key is not declared plain.
fn plain_value(
    store: &ConfigStore,
    key: &'static str,
) -> Result<Option<String>, PolicyConfigError> {
    match store.schema().get(key) {
        Some(spec) if spec.kind() == Kind::Plain => {}
        Some(spec) => {
            return Err(PolicyConfigError::Declared {
                key,
                found: Some(spec.kind()),
            })
        }
        None => return Err(PolicyConfigError::Declared { key, found: None }),
    }
    Ok(store.plain(key))
}

/// The parameters this service reads from its one configuration file.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Where the HTTP face may listen (`face.bind.allowed`).
    pub bind: BindPolicy,
    /// The parse cache's total byte cap (`registry.parse_cache.bytes`); the compiled
    /// default is `kotama_registry::PARSE_CACHE_BYTES`.
    pub parse_cache_bytes: usize,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            bind: BindPolicy::lan_only(),
            parse_cache_bytes: kotama_registry::PARSE_CACHE_BYTES,
        }
    }
}

/// The whole deployment parameter set, from `CONFIG_FILE` (`KOTAMA_CONFIG`).
///
/// The path is for kirino to find: `CONFIG_FILE` names it, `file_from_env` reads
/// it, and what an unset or non-UTF-8 value means belongs to the facility, not to
/// this module. A file that is not there is the default (the family rule). A file
/// that is there and wrong - syntax, an unknown key, a value that is not an address
/// or not a byte count - is an error: the service must not start on silence.
///
/// # Errors
/// [`PolicyConfigError`] when the named file exists and is wrong.
pub fn service_config_from_config() -> Result<ServiceConfig, PolicyConfigError> {
    service_config_from_builder(
        ConfigStore::builder()
            .schema(schema())
            .file_from_env(CONFIG_FILE),
    )
}

/// The same, from a file named explicitly rather than through the environment.
///
/// This exists for callers that already know the path - and for the tests, which
/// cannot set the process environment without racing every other test in the
/// binary. The discovery above is not duplicated here; both paths end in the same
/// builder and the same store.
///
/// # Errors
/// [`PolicyConfigError`] when the file exists and is wrong.
pub fn service_config_from_file(
    path: impl Into<std::path::PathBuf>,
) -> Result<ServiceConfig, PolicyConfigError> {
    service_config_from_builder(ConfigStore::builder().schema(schema()).file(path))
}

fn service_config_from_builder(
    builder: ConfigStoreBuilder,
) -> Result<ServiceConfig, PolicyConfigError> {
    match store_or_none(builder)? {
        Some(store) => service_config_from_store(&store),
        None => Ok(ServiceConfig::default()),
    }
}

/// Read both parameters out of an already-resolved store.
///
/// # Errors
/// [`PolicyConfigError::Declared`] when the store does not offer a key as a plain
/// value, [`PolicyConfigError::Address`] for a value of `face.bind.allowed` that is
/// not an IP address, and [`PolicyConfigError::ParseCacheBytes`] for a value of
/// `registry.parse_cache.bytes` that is not a byte count.
pub fn service_config_from_store(store: &ConfigStore) -> Result<ServiceConfig, PolicyConfigError> {
    Ok(ServiceConfig {
        bind: read_bind(store)?,
        parse_cache_bytes: parse_cache_bytes_from_store(store)?,
    })
}

/// Read the parse cache's cap; absent = `kotama_registry::PARSE_CACHE_BYTES`.
///
/// # Errors
/// [`PolicyConfigError::Declared`] / [`PolicyConfigError::ParseCacheBytes`] as above.
pub fn parse_cache_bytes_from_store(store: &ConfigStore) -> Result<usize, PolicyConfigError> {
    let Some(raw) = plain_value(store, PARSE_CACHE_KEY)? else {
        return Ok(kotama_registry::PARSE_CACHE_BYTES);
    };
    parse_byte_count(&raw).ok_or(PolicyConfigError::ParseCacheBytes(raw))
}

/// `268435456` or `256MiB` - a decimal byte count with an optional binary suffix
/// (`KiB` / `MiB` / `GiB`, 1024-based).
fn parse_byte_count(text: &str) -> Option<usize> {
    let text = text.trim();
    let (digits, scale) = if let Some(head) = text.strip_suffix("GiB") {
        (head, 1024usize * 1024 * 1024)
    } else if let Some(head) = text.strip_suffix("MiB") {
        (head, 1024usize * 1024)
    } else if let Some(head) = text.strip_suffix("KiB") {
        (head, 1024usize)
    } else {
        (text, 1usize)
    };
    let digits = digits.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()?.checked_mul(scale)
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

    /// The service declares exactly the two keys the file has to spell: the bind
    /// list and the parse-cache cap. Declaring a third would quietly widen what
    /// the file may carry.
    #[test]
    fn the_schema_declares_the_two_keys() {
        let schema = schema();
        assert_eq!(schema.keys().len(), 2, "two keys, not a bag of them");
        let paths: Vec<&str> = schema.keys().iter().map(|spec| spec.path()).collect();
        assert_eq!(paths, vec![ALLOWED_KEY, PARSE_CACHE_KEY]);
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
    /// No file at all is the default: the ruling asks for loopback and the
    /// private ranges, and a deployment that names nothing gets exactly that.
    #[test]
    fn no_file_at_all_leaves_the_default_standing() {
        let store = ConfigStore::builder()
            .schema(schema())
            .load()
            .expect("no file is a store with nothing in it");
        let policy = from_store(&store).expect("the default");
        assert!(policy.resolve(socket("127.0.0.1:1")).is_ok());
        assert!(policy.resolve(socket("203.0.113.7:1")).is_err());
    }

    /// A path that cannot be read is an error, not a fallback. A
    /// directory named where a configuration belongs is the shape to catch: the
    /// policy would stay at its default while the operator believed it was read.
    ///
    /// mutate: any-path-counts-as-missing (the directory then reads as default).
    #[test]
    fn a_directory_where_a_configuration_belongs_is_an_error() {
        let dir = std::env::temp_dir().join(format!("kotama-policy-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("make the directory");
        let error = from_file(&dir).expect_err("a directory is not a configuration");
        assert!(matches!(error, PolicyConfigError::Config(_)), "{error:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A named file that is not there continues to the fallback - the family rule.
    /// For this face the fallback is the ruling default.
    #[test]
    fn a_named_file_that_is_absent_lands_on_the_default() {
        let missing = std::env::temp_dir().join(format!("kotama-absent-{}", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let policy = from_file(missing).expect("absence is the fallback");
        assert!(policy.resolve(socket("127.0.0.1:1")).is_ok());
        assert!(policy.resolve(socket("203.0.113.7:1")).is_err());
    }

    /// A symlink that points nowhere is a file that is not there, so it continues
    /// to the fallback like any other absence.
    #[cfg(unix)]
    #[test]
    fn a_broken_symlink_reads_as_absent() {
        let path = std::env::temp_dir().join(format!("kotama-policy-link-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::os::unix::fs::symlink("/tmp/kotama-not-here-at-all", &path).expect("make the link");
        let policy = from_file(&path).expect("a link to nothing names nothing");
        assert!(policy.resolve(socket("203.0.113.7:1")).is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// A store that declares the key as a secret has no plain value to read.
    /// Answering with the default would turn a mistyped schema into a policy that
    /// looks read, which is the failure this module exists to prevent.
    #[test]
    fn a_store_that_declares_the_key_as_secret_is_refused() {
        let store = ConfigStore::builder()
            .schema(Schema::new(vec![KeySpec::secret(ALLOWED_KEY)]))
            .load()
            .expect("a store with no file");
        let error = from_store(&store).expect_err("a secret is not a plain value");
        assert!(
            matches!(
                error,
                PolicyConfigError::Declared {
                    key: ALLOWED_KEY,
                    found: Some(Kind::Secret),
                }
            ),
            "{error:?}"
        );
        assert!(error.to_string().contains("has to be plain"), "{error}");
    }

    /// A store that does not declare the key at all is refused for the same
    /// reason: there is nothing to read, and the default is not the answer.
    #[test]
    fn a_store_without_the_key_is_refused() {
        let store = ConfigStore::builder()
            .schema(Schema::new(vec![KeySpec::plain("other.key")]))
            .load()
            .expect("a store with no file");
        let error = from_store(&store).expect_err("nothing to read");
        assert!(
            matches!(
                error,
                PolicyConfigError::Declared {
                    key: ALLOWED_KEY,
                    found: None
                }
            ),
            "{error:?}"
        );
    }

    /// An empty configuration is the default, not an error: a path that reads as
    /// nothing names nothing. `/dev/null` is the shape that shows it.
    #[test]
    fn an_empty_file_is_an_empty_configuration() {
        let policy = from_file("/dev/null").expect("empty reads as empty");
        assert!(policy.resolve(socket("127.0.0.1:1")).is_ok());
        assert!(policy.resolve(socket("203.0.113.7:1")).is_err());
    }

    /// The variable a deployment sets is named here; a rename would silently
    /// orphan every deployment that still sets the old one.
    #[test]
    fn the_variable_is_named_as_documented() {
        assert_eq!(CONFIG_FILE, "KOTAMA_CONFIG");
    }

    /// 上限的缺省：文件没写 = 编译期默认。
    #[test]
    fn no_parse_cache_key_keeps_the_compiled_cap() {
        let file = scratch(r#"face.bind.allowed = "127.0.0.1""#);
        let config = service_config_from_file(file.path()).expect("reads");
        assert_eq!(config.parse_cache_bytes, kotama_registry::PARSE_CACHE_BYTES);
        assert!(config.bind.resolve(socket("127.0.0.1:1")).is_ok());
    }

    /// 文件的值能覆盖上限；数字与带 1024 进制后缀两种写法都行。
    #[test]
    fn a_parse_cache_cap_is_read_in_bytes() {
        for (text, expected) in [
            ("1048576", 1048576usize),
            ("0", 0),
            ("256MiB", 256 * 1024 * 1024),
            ("2GiB", 2 * 1024 * 1024 * 1024),
            ("3KiB", 3 * 1024),
            ("  1GiB  ", 1024 * 1024 * 1024),
        ] {
            let file = scratch(&format!(r#"registry.parse_cache.bytes = "{text}""#));
            let config = service_config_from_file(file.path()).expect("reads");
            assert_eq!(config.parse_cache_bytes, expected, "{text}");
        }
    }

    /// 一个不像字节数的值让启动失败并点名键；default 不是答案。
    #[test]
    fn a_value_that_is_not_a_byte_count_is_an_error() {
        for text in [
            "lots",
            "1.5GiB",
            "MiB",
            "",
            "12MiB3",
            "12MB",
            "1gib",
            "+1",
            "18446744073709551615GiB",
        ] {
            let file = scratch(&format!(r#"registry.parse_cache.bytes = "{text}""#));
            let error = service_config_from_file(file.path()).expect_err("no byte count");
            assert!(
                matches!(error, PolicyConfigError::ParseCacheBytes(ref value) if value == text),
                "{text}: {error:?}"
            );
            let message = error.to_string();
            assert!(message.contains("registry.parse_cache.bytes"), "{message}");
            assert!(message.contains("is not a byte count"), "{message}");
        }
    }

    /// 两个键同时出现：各自生效。
    #[test]
    fn both_keys_are_read_from_one_file() {
        let file = scratch(
            r#"face.bind.allowed = "203.0.113.7"
registry.parse_cache.bytes = "1MiB""#,
        );
        let config = service_config_from_file(file.path()).expect("reads");
        assert!(config.bind.resolve(socket("203.0.113.7:1")).is_ok());
        assert_eq!(config.parse_cache_bytes, 1024 * 1024);
    }

    /// kirino 的 typing 对第二个键同样成立：非字符串（整数）读作缺席 → 默认，不是错。
    #[test]
    fn a_parse_cache_value_that_is_not_a_string_reads_as_absent() {
        let file = scratch(r#"registry.parse_cache.bytes = 1048576"#);
        let config = service_config_from_file(file.path()).expect("typing is not an error here");
        assert_eq!(config.parse_cache_bytes, kotama_registry::PARSE_CACHE_BYTES);
    }

    /// 无文件 = 全部默认。
    #[test]
    fn no_file_at_all_is_the_default_config() {
        let missing =
            std::env::temp_dir().join(format!("kotama-absent-config-{}", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        let config = service_config_from_file(missing).expect("absence is the default");
        assert_eq!(config.parse_cache_bytes, kotama_registry::PARSE_CACHE_BYTES);
        assert!(config.bind.resolve(socket("127.0.0.1:1")).is_ok());
        assert!(config.bind.resolve(socket("203.0.113.7:1")).is_err());
    }

    /// 第二个键被声明成 secret 时，报错点名的是它自己的名字。
    #[test]
    fn a_bad_schema_for_the_parse_cache_key_names_that_key() {
        let store = ConfigStore::builder()
            .schema(Schema::new(vec![
                KeySpec::plain(ALLOWED_KEY),
                KeySpec::secret(PARSE_CACHE_KEY),
            ]))
            .load()
            .expect("a store with no file");
        let error = service_config_from_store(&store).expect_err("a secret is not plain");
        assert!(
            matches!(
                error,
                PolicyConfigError::Declared {
                    key: PARSE_CACHE_KEY,
                    found: Some(Kind::Secret)
                }
            ),
            "{error:?}"
        );
        assert!(error.to_string().contains(PARSE_CACHE_KEY), "{error}");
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
