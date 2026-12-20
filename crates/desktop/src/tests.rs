//! The shell's own logic is argument handling; the projection is the CLI's and
//! is tested there. These pin that `invoke`'s flat arguments become the same
//! request `kotama cfg` would build, and that the wiring reaches the CLI.

use crate::params::{request_from, ArgError, CfgArgs};
use kotama_cli::cfg::{cfg_document, PageRequest, DEFAULT_PAGE_SIZE};

fn args(path: &str) -> CfgArgs {
    CfgArgs {
        path: path.to_string(),
        ..CfgArgs::default()
    }
}

/// mutate: defaults-not-the-cli-s (a shell that pages differently from the CLI
/// shows the view one page and the terminal another).
#[test]
fn absent_fields_take_the_cli_defaults() {
    let request = request_from(&args("/bin/ls")).unwrap();
    assert_eq!(
        request,
        PageRequest {
            function: None,
            page_size: DEFAULT_PAGE_SIZE,
            cursor: None,
        }
    );
}

/// mutate: address-not-parsed (passing the raw string through would make the
/// pipeline read a function at a nonsense address).
#[test]
fn addresses_accept_both_spellings() {
    let hex = request_from(&CfgArgs {
        function: Some("0x1040".into()),
        ..args("/bin/ls")
    })
    .unwrap();
    let dec = request_from(&CfgArgs {
        function: Some("4160".into()),
        ..args("/bin/ls")
    })
    .unwrap();
    assert_eq!(hex.function, Some(0x1040));
    assert_eq!(dec.function, Some(0x1040));
}

/// mutate: zero-page-allowed (a zero page is a typo; letting it through yields
/// an empty document that looks like a function with no blocks).
#[test]
fn a_zero_page_size_is_refused() {
    assert_eq!(
        request_from(&CfgArgs {
            page_size: Some(0),
            ..args("/bin/ls")
        }),
        Err(ArgError::ZeroPageSize)
    );
}

/// mutate: bad-address-passed (an unparseable address must be rejected here,
/// not downstream where it would read as "function not found").
#[test]
fn a_bad_address_names_the_field() {
    let err = request_from(&CfgArgs {
        function: Some("bc50".into()),
        ..args("/bin/ls")
    })
    .unwrap_err();
    assert_eq!(
        err,
        ArgError::Address {
            field: "function",
            value: "bc50".into()
        }
    );
    assert_eq!(
        err.to_string(),
        "function wants an address (0x1040 or 4160), got \"bc50\""
    );
}

#[test]
fn an_empty_path_is_refused() {
    assert_eq!(request_from(&args("")), Err(ArgError::EmptyPath));
}

/// The wiring: the same request through the shell's path gives the same
/// document the CLI's own function gives — they are the same function.
#[test]
fn the_shell_projects_what_the_cli_projects() {
    let request = request_from(&args("/usr/bin/gzip")).unwrap();
    let direct = cfg_document("/usr/bin/gzip", &request).unwrap();
    assert_eq!(direct.schema, "kotama.cfg/1");
    assert!(!direct.nodes.is_empty());
    let through = crate::cfg_for(&args("/usr/bin/gzip")).unwrap();
    assert_eq!(
        serde_json::to_string(&direct).unwrap(),
        serde_json::to_string(&through).unwrap()
    );
}

/// A failure from the CLI arrives as its own text, so the frontend shows what
/// `kotama cfg` would have printed.
#[test]
fn cli_failures_keep_their_text() {
    let err = match crate::cfg_for(&args("/nonexistent/path")) {
        Err(err) => err,
        Ok(_) => panic!("a missing path must not project"),
    };
    assert!(err.starts_with("cannot read /nonexistent/path"), "{err}");
}
