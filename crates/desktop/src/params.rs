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
