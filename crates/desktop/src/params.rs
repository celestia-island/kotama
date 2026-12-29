//! Turning `invoke` arguments into a [`PageRequest`] — the only logic in the
//! shell, kept free of Tauri so it can be tested without a webview.

use kotama_cfg::{parse_address, PageRequest, DEFAULT_PAGE_SIZE};

/// The `cfg` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct CfgArgs {
    /// Path of the binary to read.
    pub path: String,
    /// Function RVA: `0x`-prefixed hex or decimal. Absent = the entry point.
    pub function: Option<String>,
    /// Page cursor, same spelling as `function`. Absent = the first page.
    pub cursor: Option<String>,
    /// Blocks per page. Absent = the default; `0` is a typo, not a request.
    pub page_size: Option<usize>,
}

/// Why the arguments did not make a request. The text is what `invoke` rejects
/// with, so it says what to fix.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ArgError {
    /// The path is empty.
    EmptyPath,
    /// `function` or `cursor` is neither `0x` hex nor decimal.
    Address {
        /// Which field.
        field: &'static str,
        /// What was sent.
        value: String,
    },
    /// `page_size` was `0`.
    ZeroPageSize,
    /// The `hex` command was sent without `rva`: a window with no start is
    /// not a request.
    MissingRva,
    /// `scan_start` / `scan_next` was given a pid that is not a positive number.
    BadPid(String),
    /// `scan_start` was given a kind outside `u32 | i32 | u64 | f32 | bytes`.
    BadScanKind(String),
    /// `scan_start` was given a value that does not parse for its kind.
    BadScanValue {
        /// The scan kind whose value failed.
        kind: String,
        /// What was sent.
        value: String,
        /// What that kind wants.
        expected: &'static str,
    },
    /// `scan_next` was given a kind outside its four predicates.
    BadNarrowKind(String),
    /// `scan_next` was given `times` outside `1..=16`.
    BadTimes(u32),
    /// `scan_next` was sent an empty `scan_id`.
    EmptyScanId,
}

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPath => write!(f, "a path is required"),
            Self::Address { field, value } => {
                write!(
                    f,
                    "{field} wants an address (0x1040 or 4160), got {value:?}"
                )
            }
            Self::ZeroPageSize => write!(f, "page_size wants a positive number"),
            Self::MissingRva => write!(f, "hex needs an rva"),
            Self::BadPid(value) => write!(f, "pid wants a positive process id, got {value:?}"),
            Self::BadScanKind(kind) => {
                write!(
                    f,
                    "scan kind wants u32, i32, u64, f32 or bytes, got {kind:?}"
                )
            }
            Self::BadScanValue {
                kind,
                value,
                expected,
            } => write!(f, "{kind} value wants {expected}, got {value:?}"),
            Self::BadNarrowKind(kind) => write!(
                f,
                "scan_next kind wants unchanged, changed, increased or decreased, got {kind:?}"
            ),
            Self::BadTimes(times) => write!(f, "times wants 1..=16, got {times}"),
            Self::EmptyScanId => write!(f, "scan_id is required"),
        }
    }
}

impl std::error::Error for ArgError {}

/// Build the request. Absent fields take the CLI's defaults, so the shell and
/// `kotama cfg` page the same way.
///
/// # Errors
/// See [`ArgError`].
pub fn request_from(args: &CfgArgs) -> Result<PageRequest, ArgError> {
    // mutate: M5
    if args.path.is_empty() {
        return Err(ArgError::EmptyPath);
    }
    let address = |field: &'static str, value: &Option<String>| -> Result<Option<u64>, ArgError> {
        value.as_deref().map_or(Ok(None), |text| {
            // mutate: M2 (addresses passed through unparsed)
            parse_address(text)
                .map(Some)
                .ok_or_else(|| ArgError::Address {
                    // mutate: M4 (a bad address is not named)
                    field,
                    value: text.to_string(),
                })
        })
    };
    let function = address("function", &args.function)?;
    let cursor = address("cursor", &args.cursor)?;
    // mutate: M1
    let page_size = args.page_size.unwrap_or(DEFAULT_PAGE_SIZE);
    // mutate: M3
    if page_size == 0 {
        return Err(ArgError::ZeroPageSize);
    }
    Ok(PageRequest {
        function,
        page_size,
        // mutate: M7 (the cursor is dropped)
        cursor,
    })
}

/// The `functions` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct FunctionsArgs {
    /// Path of the binary to read.
    pub path: String,
}

/// Check the `functions` arguments: a path is required and nothing else is
/// interpreted (the table takes no options).
///
/// # Errors
/// [`ArgError::EmptyPath`] when `path` is empty.
pub fn functions_path(args: &FunctionsArgs) -> Result<&str, ArgError> {
    // mutate: M9 (an empty path is not refused)
    if args.path.is_empty() {
        return Err(ArgError::EmptyPath);
    }
    Ok(&args.path)
}

/// The `pseudo` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct PseudoArgs {
    /// Path of the binary to read.
    pub path: String,
    /// Function RVA: `0x`-prefixed hex or decimal. Absent = the first discovered.
    pub function: Option<String>,
}

/// Build the `pseudo` arguments: a non-empty path and an optional address
/// parsed the way `cfg` parses `function`.
///
/// # Errors
/// [`ArgError::EmptyPath`] when `path` is empty; [`ArgError::Address`] with
/// `field = "function"` when the address is neither `0x` hex nor decimal.
pub fn pseudo_request(args: &PseudoArgs) -> Result<(&str, Option<u64>), ArgError> {
    // mutate: M10 (an empty path is not refused)
    if args.path.is_empty() {
        return Err(ArgError::EmptyPath);
    }
    let function = args.function.as_deref().map_or(Ok(None), |text| {
        // mutate: M11 (the address is passed through unparsed)
        parse_address(text)
            .map(Some)
            .ok_or_else(|| ArgError::Address {
                field: "function",
                value: text.to_string(),
            })
    })?;
    Ok((&args.path, function))
}

/// The `hex` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct HexArgs {
    /// Path of the binary to read.
    pub path: String,
    /// Window start: `0x`-prefixed hex or decimal. Required by the command.
    pub rva: Option<String>,
    /// Bytes to read. Absent = the CLI's default (256).
    pub len: Option<usize>,
}

/// Build the `hex` arguments: a non-empty path, a parsed start and the CLI's
/// length rule. `len` is left to `kotama_cfg::hex_window` to range-check (the
/// error text stays in one place); `rva` is required here because a window
/// with no start is not a request.
///
/// # Errors
/// [`ArgError::EmptyPath`]; [`ArgError::MissingRva`] when `rva` is absent;
/// [`ArgError::Address`] with `field = "rva"` when it is not an address.
pub fn hex_request(args: &HexArgs) -> Result<(&str, u64, usize), ArgError> {
    // mutate: M13 (an empty path is not refused)
    if args.path.is_empty() {
        return Err(ArgError::EmptyPath);
    }
    // mutate: M16 (a hex request without a start reads from zero)
    let Some(text) = args.rva.as_deref() else {
        return Err(ArgError::MissingRva);
    };
    // mutate: M14 (the start is passed through unparsed)
    let rva = parse_address(text).ok_or_else(|| ArgError::Address {
        field: "rva",
        value: text.to_string(),
    })?;
    // mutate: M15 (the hex default length is not the CLI constant)
    Ok((
        &args.path,
        rva,
        args.len.unwrap_or(kotama_cfg::HEX_DEFAULT_LEN),
    ))
}

/// The `scan_start` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct ScanStartArgs {
    /// Target pid, as typed in the shell.
    pub pid: String,
    /// Scan value kind (`u32 | i32 | u64 | f32 | bytes`).
    pub kind: String,
    /// The value to look for, as typed in the shell.
    pub value: String,
}

/// The validated `scan_start` arguments: a pid and the JSON `value` the server
/// tool's schema accepts for the kind.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScanStartRequest {
    pub(crate) pid: i32,
    pub(crate) kind: String,
    pub(crate) value: serde_json::Value,
}

/// Parse an unsigned integer written as decimal or `0x` hex.
fn parse_unsigned(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u64::from_str_radix(hex, 16).ok()
        }
        Some(_) => None,
        None if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok(),
        None => None,
    }
}

/// Parse a signed integer written as decimal or `0x` hex (sign allowed before 0x).
fn parse_signed(text: &str) -> Option<i64> {
    if let Some(rest) = text.strip_prefix('-') {
        let magnitude = parse_unsigned(rest)?;
        i64::try_from(magnitude).ok().and_then(i64::checked_neg)
    } else {
        i64::try_from(parse_unsigned(text)?).ok()
    }
}

/// Build `scan_start` arguments from the shell's text fields. The value is
/// converted to the JSON type the server's `scan_start` schema requires: a
/// number for `u32` / `i32` / `f32`, a string for `u64` / `bytes`.
///
/// # Errors
/// [`ArgError::BadPid`], [`ArgError::BadScanKind`], or [`ArgError::BadScanValue`].
pub(crate) fn scan_start_request(args: &ScanStartArgs) -> Result<ScanStartRequest, ArgError> {
    let pid_text = args.pid.trim();
    let pid = pid_text
        .parse::<i32>()
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| ArgError::BadPid(args.pid.clone()))?;
    let kind = args.kind.trim();
    let text = args.value.trim();
    let bad = |expected: &'static str| ArgError::BadScanValue {
        kind: kind.to_string(),
        value: args.value.clone(),
        expected,
    };
    let value = match kind {
        "u32" => {
            let n = parse_unsigned(text)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| bad("decimal or 0x hex in 0..=4294967295"))?;
            serde_json::Value::from(n)
        }
        "i32" => {
            let n = parse_signed(text)
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| bad("decimal or 0x hex in -2147483648..=2147483647"))?;
            serde_json::Value::from(n)
        }
        "u64" => {
            parse_unsigned(text)
                .ok_or_else(|| bad("decimal or 0x hex in 0..=18446744073709551615"))?;
            serde_json::Value::String(text.to_string())
        }
        "f32" => {
            let n = text
                .parse::<f64>()
                .ok()
                .filter(|n| (*n as f32).is_finite())
                .ok_or_else(|| bad("a finite number"))?;
            serde_json::Number::from_f64(n)
                .map(serde_json::Value::Number)
                .ok_or_else(|| bad("a finite number"))?
        }
        "bytes" => {
            if text.is_empty() {
                return Err(bad("a hex string"));
            }
            serde_json::Value::String(text.to_string())
        }
        _ => return Err(ArgError::BadScanKind(args.kind.clone())),
    };
    Ok(ScanStartRequest {
        pid,
        kind: kind.to_string(),
        value,
    })
}

/// The `scan_next` command's arguments as the frontend sends them.
#[derive(Clone, Debug, Default, serde::Deserialize)]
pub struct ScanNextArgs {
    /// The scan id returned by `scan_start`.
    pub scan_id: String,
    /// Narrowing predicate (`unchanged | changed | increased | decreased`).
    pub kind: String,
    /// Repeats; absent = once.
    pub times: Option<u32>,
}

/// The validated `scan_next` arguments.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScanNextRequest {
    pub(crate) scan_id: String,
    pub(crate) kind: String,
    pub(crate) times: Option<u32>,
}

/// Build `scan_next` arguments: a non-empty scan id, one of the four
/// predicates, and `times` in `1..=16` when present.
///
/// # Errors
/// [`ArgError::EmptyScanId`], [`ArgError::BadNarrowKind`], or [`ArgError::BadTimes`].
pub(crate) fn scan_next_request(args: &ScanNextArgs) -> Result<ScanNextRequest, ArgError> {
    let scan_id = args.scan_id.trim();
    if scan_id.is_empty() {
        return Err(ArgError::EmptyScanId);
    }
    let kind = args.kind.trim();
    if !matches!(kind, "unchanged" | "changed" | "increased" | "decreased") {
        return Err(ArgError::BadNarrowKind(args.kind.clone()));
    }
    if let Some(times) = args.times {
        if !(1..=16).contains(&times) {
            return Err(ArgError::BadTimes(times));
        }
    }
    Ok(ScanNextRequest {
        scan_id: scan_id.to_string(),
        kind: kind.to_string(),
        times: args.times,
    })
}
