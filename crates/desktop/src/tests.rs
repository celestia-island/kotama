//! The shell's own logic is argument handling; the projection is the CLI's and
//! is tested there. These pin that `invoke`'s flat arguments become the same
//! request `kotama cfg` would build, and that the wiring reaches the CLI.

use crate::params::{
    functions_path, hex_request, pseudo_request, request_from, scan_next_request,
    scan_start_request, ArgError, CfgArgs, FunctionsArgs, HexArgs, PseudoArgs, ScanNextArgs,
    ScanStartArgs,
};
use kotama_cfg::{load_module, project, PageRequest, DEFAULT_PAGE_SIZE};

/// The URL the mock webview is actually served from: `tauri://localhost`
/// on Linux/macOS, `http://tauri.localhost` on Windows (Tauri serves its
/// custom protocol over http there). The invoke ACL treats only this origin
/// as local, so a hard-coded `tauri://localhost` makes every command look
/// like remote content and the invoke is refused with "Plugin not found"
/// before it reaches the handler.
fn local_url(webview: &tauri::WebviewWindow<tauri::test::MockRuntime>) -> tauri::Url {
    webview.url().expect("the mock webview has a URL")
}

/// A real binary the pipeline can read; `None` where the bench has none, so
/// the test skips instead of panicking (the `cfg_cli` lane does the same via
/// its `fixture()` helper).
fn host_sample() -> Option<&'static str> {
    ["/usr/bin/gzip", "/bin/gzip", "/bin/cat"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
}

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
    let Some(sample) = host_sample() else {
        return;
    };
    let request = request_from(&args(sample)).unwrap();
    let (module, _diagnostics) = load_module(sample).unwrap();
    let direct = project(&module, &request).unwrap();
    assert_eq!(direct.schema, "kotama.cfg/1");
    assert!(!direct.nodes.is_empty());
    let through = crate::cfg_for(&args(sample)).unwrap();
    assert_eq!(
        serde_json::to_string(&direct).unwrap(),
        serde_json::to_string(&through).unwrap()
    );
}

/// A failure from the CLI arrives as its own text, so the frontend shows what
/// `kotama cfg` would have printed.
#[test]
fn cli_failures_keep_their_text() {
    let err = match crate::cfg_for(&args("/nonexistent/path/kotama-232")) {
        Err(err) => err,
        Ok(_) => panic!("a missing path must not project"),
    };
    assert!(
        err.starts_with("cannot read /nonexistent/path/kotama-232"),
        "{err}"
    );
}

/// mutate: cursor-dropped (a shell that loses the cursor always shows page one).
#[test]
fn a_cursor_reaches_the_request() {
    let request = request_from(&CfgArgs {
        cursor: Some("0x5000".into()),
        page_size: Some(3),
        ..args("/bin/ls")
    })
    .unwrap();
    assert_eq!(request.cursor, Some(0x5000));
    assert_eq!(request.page_size, 3);
}

/// mutate: arg-errors-defaulted (`.ok().unwrap_or_default()` would turn a bad
/// address into the entry point's first page — a wrong document, not an error).
#[test]
fn a_bad_address_through_cfg_for_is_an_error_not_a_default() {
    let err = match crate::cfg_for(&CfgArgs {
        function: Some("bc50".into()),
        ..args("/bin/ls")
    }) {
        Err(err) => err,
        Ok(_) => panic!("a bad address must not project"),
    };
    assert_eq!(
        err,
        "function wants an address (0x1040 or 4160), got \"bc50\""
    );
}

/// The registration line and the wire keys: driving `invoke` through Tauri's
/// mock runtime must reach `cfg_command` and honour a snake_case `page_size`.
/// An empty `generate_handler![]` fails here, and so does camelCase — not in a
/// webview someone has to open by hand.
#[test]
fn invoke_reaches_the_cfg_command() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let Some(sample) = host_sample() else {
        return;
    };
    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = InvokeRequest {
        cmd: "cfg".into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(serde_json::json!({ "path": sample, "page_size": 1 })),
    };
    let body = get_ipc_response(&webview, request).expect("cfg should resolve");
    let tauri::ipc::InvokeResponseBody::Json(text) = body else {
        panic!("cfg should answer JSON");
    };
    let json: serde_json::Value = serde_json::from_str(&text).expect("cfg answers valid JSON");
    assert_eq!(json["schema"], "kotama.cfg/1", "{json}");
    // `page_size` arrived as `page_size` — a camelCase wire would have left it
    // at the default. Prove the knob moves: one node now, and the default page
    // for the same function has more than one.
    let nodes = json["nodes"].as_array().expect("nodes is an array");
    assert_eq!(
        nodes.len(),
        1,
        "page_size was not honoured: {} nodes",
        nodes.len()
    );
    let (module, _) = load_module(sample).unwrap();
    let default_page = project(&module, &PageRequest::default()).unwrap();
    assert!(
        default_page.nodes.len() > 1,
        "the sample's first function is too small to tell pages apart"
    );
}

/// A missing function is reported the CLI's way — count included — through
/// the shell too.
#[test]
fn a_missing_function_keeps_the_cli_text() {
    let Some(sample) = host_sample() else {
        return;
    };
    let err = match crate::cfg_for(&CfgArgs {
        function: Some("0xdeadbeef".into()),
        ..args(sample)
    }) {
        Err(err) => err,
        Ok(_) => panic!("a missing function must not project"),
    };
    assert!(
        err.starts_with("no function at 0xdeadbeef (") && err.ends_with(" discovered)"),
        "{err}"
    );
}

/// The window's capability is a list someone can trim without any compile
/// error — `cargo build` is green with `allow-minimize` deleted. This pins
/// it: the file must grant the main window exactly what the view drives — the
/// read-only `core:window:default` set (which already includes
/// `internal-toggle-maximize`, what a double-click on the drag region invokes,
/// and the queries hikari's resize poll asks) plus the three title-bar controls
/// the view calls by name. No `core:default`: that one grant would pull in nine
/// plugins' defaults (path, app, image, menu, tray, webview, …). No event
/// grants: with `withGlobalTauri` off, hikari reads the window through the IPC
/// fallback and polls rather than subscribing.
///
/// mutate: cap-trimmed (a permission removed) / cap-widened (one added).
#[test]
fn the_capability_grants_exactly_what_the_view_drives() {
    let capability: serde_json::Value =
        serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
    assert_eq!(capability["windows"], serde_json::json!(["main"]));
    let mut granted: Vec<&str> = capability["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    granted.sort_unstable();
    let mut expected = [
        "core:window:allow-close",
        "core:window:allow-minimize",
        "core:window:allow-start-dragging",
        "core:window:allow-toggle-maximize",
        "core:window:default",
    ];
    expected.sort_unstable();
    assert_eq!(
        granted, expected,
        "the capability drifted from the view's needs"
    );
}

/// The shell's `functions` path gives the CLI's own document: the two are the
/// same projection over the same module.
///
/// mutate: functions-not-the-cli (a shell that reads a different table) —
/// the serialisation equality catches it.
#[test]
fn functions_for_is_the_cli_projection() {
    let Some(sample) = host_sample() else {
        return;
    };
    let (module, _diagnostics) = load_module(sample).unwrap();
    let direct = kotama_cfg::functions(&module);
    let through = crate::functions_for(&FunctionsArgs {
        path: sample.to_string(),
    })
    .unwrap();
    assert_eq!(through.schema, "kotama.functions/1");
    assert_eq!(through.count, through.functions.len());
    assert_eq!(
        serde_json::to_string(&direct).unwrap(),
        serde_json::to_string(&through).unwrap()
    );
}

/// mutate: functions-empty-path-allowed — the empty path equality catches it.
#[test]
fn functions_refuses_an_empty_path() {
    assert_eq!(
        functions_path(&FunctionsArgs::default()),
        Err(ArgError::EmptyPath)
    );
    assert_eq!(
        functions_path(&FunctionsArgs {
            path: "/bin/ls".into()
        }),
        Ok("/bin/ls")
    );
}

/// A failure from the CLI arrives as its own text for `functions` too.
#[test]
fn functions_failures_keep_their_text() {
    let err = match crate::functions_for(&FunctionsArgs {
        path: "/nonexistent/path/kotama-280".into(),
    }) {
        Err(err) => err,
        Ok(_) => panic!("a missing path must not project"),
    };
    assert!(
        err.starts_with("cannot read /nonexistent/path/kotama-280"),
        "{err}"
    );
}

/// The `functions` command is on the wire under its own name: driving `invoke`
/// through the registered handler answers a `kotama.functions/1` document.
///
/// mutate: functions-command-unregistered (the handler list loses it) — the
/// invoke test catches it.
#[test]
fn invoke_reaches_the_functions_command() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let Some(sample) = host_sample() else {
        return;
    };
    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = InvokeRequest {
        cmd: "functions".into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(serde_json::json!({ "path": sample })),
    };
    let body = get_ipc_response(&webview, request).expect("functions should resolve");
    let tauri::ipc::InvokeResponseBody::Json(text) = body else {
        panic!("functions should answer JSON");
    };
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(json["schema"], "kotama.functions/1", "{json}");
    let rows = json["functions"].as_array().expect("functions array");
    assert!(!rows.is_empty(), "the sample has functions: {json}");
    assert_eq!(json["count"].as_u64(), Some(rows.len() as u64));
}

/// The shell's `pseudo` path gives the CLI's own document: same projection.
///
/// mutate: pseudo-not-the-cli (a shell that reads a different text).
#[test]
fn pseudo_for_is_the_cli_projection() {
    let Some(sample) = host_sample() else {
        return;
    };
    let (module, _diagnostics) = load_module(sample).unwrap();
    let direct = kotama_cfg::pseudo(&module, None).unwrap();
    let through = crate::pseudo_for(&PseudoArgs {
        path: sample.to_string(),
        function: None,
    })
    .unwrap();
    assert_eq!(through.schema, "kotama.pseudo/1");
    assert!(!through.text.is_empty());
    assert_eq!(
        serde_json::to_string(&direct).unwrap(),
        serde_json::to_string(&through).unwrap()
    );
}

/// `--function` selects: a second discovered function's rva picks that row and
/// its uri.
///
/// mutate: pseudo-function-ignored (always the first function).
#[test]
fn pseudo_for_selects_the_named_function() {
    let Some(sample) = host_sample() else {
        return;
    };
    let (module, _diagnostics) = load_module(sample).unwrap();
    let table = kotama_cfg::functions(&module);
    let Some(second) = table.functions.get(1) else {
        return;
    };
    let through = crate::pseudo_for(&PseudoArgs {
        path: sample.to_string(),
        function: Some(second.rva.clone()),
    })
    .unwrap();
    assert_eq!(through.function.rva, second.rva);
    assert_eq!(through.function.name, second.name);
    assert!(
        through.uri.ends_with(second.rva.trim_start_matches("0x")),
        "uri {} vs rva {}",
        through.uri,
        second.rva
    );
}

/// mutate: pseudo-empty-path-allowed / pseudo-bad-address-passed
#[test]
fn pseudo_refuses_an_empty_path_and_a_bad_address() {
    assert_eq!(
        pseudo_request(&PseudoArgs::default()),
        Err(ArgError::EmptyPath)
    );
    assert_eq!(
        pseudo_request(&PseudoArgs {
            path: "/bin/ls".into(),
            function: Some("0x1040".into())
        }),
        Ok(("/bin/ls", Some(0x1040)))
    );
    let err = pseudo_request(&PseudoArgs {
        path: "/bin/ls".into(),
        function: Some("nonsense".into()),
    })
    .unwrap_err();
    assert_eq!(
        err,
        ArgError::Address {
            field: "function",
            value: "nonsense".into()
        }
    );
}

/// A missing function keeps the shared CfgError text; a missing path keeps the
/// loader's text.
#[test]
fn pseudo_failures_keep_their_text() {
    let Some(sample) = host_sample() else {
        return;
    };
    let err = match crate::pseudo_for(&PseudoArgs {
        path: sample.to_string(),
        function: Some("0xdeadbeef".into()),
    }) {
        Err(err) => err,
        Ok(_) => panic!("a function that does not exist must not project"),
    };
    assert!(err.contains("no function at 0xdeadbeef"), "{err}");
    let err = match crate::pseudo_for(&PseudoArgs {
        path: "/nonexistent/path/kotama-282".into(),
        function: None,
    }) {
        Err(err) => err,
        Ok(_) => panic!("a missing path must not project"),
    };
    assert!(
        err.starts_with("cannot read /nonexistent/path/kotama-282"),
        "{err}"
    );
}

/// The `pseudo` command is on the wire under its own name: driving `invoke`
/// through the registered handler answers a `kotama.pseudo/1` document.
///
/// mutate: pseudo-command-unregistered (the handler list loses it).
#[test]
fn invoke_reaches_the_pseudo_command() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let Some(sample) = host_sample() else {
        return;
    };
    // Pick a real second function so the wire's `function` key is proven to
    // arrive: the answer must name it, not the first function.
    let (module, _diagnostics) = load_module(sample).unwrap();
    let table = kotama_cfg::functions(&module);
    let Some(second) = table.functions.get(1) else {
        return;
    };
    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = InvokeRequest {
        cmd: "pseudo".into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(serde_json::json!({ "path": sample, "function": second.rva })),
    };
    let body = get_ipc_response(&webview, request).expect("pseudo should resolve");
    let tauri::ipc::InvokeResponseBody::Json(text) = body else {
        panic!("pseudo should answer JSON");
    };
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(json["schema"], "kotama.pseudo/1", "{json}");
    assert_eq!(
        json["function"]["rva"],
        second.rva.as_str(),
        "the wire's `function` key reached the projection: {json}"
    );
    assert!(json["text"].as_str().is_some_and(|text| !text.is_empty()));
    assert!(
        json["uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("kotama://")),
        "{json}"
    );
}

/// The shell's `hex` path gives the CLI's own document: same projection.
///
/// mutate: hex-not-the-cli (a shell that reads different bytes).
#[test]
fn hex_for_is_the_cli_projection() {
    let Some(sample) = host_sample() else {
        return;
    };
    let (module, _diagnostics) = load_module(sample).unwrap();
    let direct = kotama_cfg::hex_window(&module, 0x1000, 64).unwrap();
    let through = crate::hex_for(&HexArgs {
        path: sample.to_string(),
        rva: Some("0x1000".into()),
        len: Some(64),
    })
    .unwrap();
    assert_eq!(through.schema, "kotama.hex/1");
    assert_eq!(
        serde_json::to_string(&direct).unwrap(),
        serde_json::to_string(&through).unwrap()
    );
}

/// `rva` is required, `len` defaults to the CLI's 256, and a bad start names
/// its field.
///
/// mutate: hex-rva-optional (a missing start reads from 0),
/// mutate: hex-len-default-dropped (no default) - the equalities catch them.
#[test]
fn hex_request_needs_a_start_and_defaults_the_length() {
    assert_eq!(
        hex_request(&HexArgs {
            path: "/bin/ls".into(),
            ..HexArgs::default()
        }),
        Err(ArgError::MissingRva)
    );
    assert_eq!(
        hex_request(&HexArgs {
            path: "/bin/ls".into(),
            rva: Some("0x1000".into()),
            len: None,
        }),
        Ok(("/bin/ls", 0x1000, 256))
    );
    let err = hex_request(&HexArgs {
        path: "/bin/ls".into(),
        rva: Some("nonsense".into()),
        len: None,
    })
    .unwrap_err();
    assert_eq!(
        err,
        ArgError::Address {
            field: "rva",
            value: "nonsense".into()
        }
    );
    assert_eq!(hex_request(&HexArgs::default()), Err(ArgError::EmptyPath));
}

/// The projection's own length rule reaches the caller in its words.
#[test]
fn hex_for_keeps_the_projection_errors() {
    let Some(sample) = host_sample() else {
        return;
    };
    let err = match crate::hex_for(&HexArgs {
        path: sample.to_string(),
        rva: Some("0x1000".into()),
        len: Some(0),
    }) {
        Err(err) => err,
        Ok(_) => panic!("a zero length must not project"),
    };
    assert!(err.contains("len wants a positive number"), "{err}");
    let err = match crate::hex_for(&HexArgs {
        path: "/nonexistent/path/kotama-285".into(),
        rva: Some("0x1000".into()),
        len: None,
    }) {
        Err(err) => err,
        Ok(_) => panic!("a missing path must not project"),
    };
    assert!(
        err.starts_with("cannot read /nonexistent/path/kotama-285"),
        "{err}"
    );
}

/// The `hex` command is on the wire under its own name with `rva` and `len`
/// arriving: the answer's `rva`/`len` are the request's.
///
/// mutate: hex-command-unregistered (the handler list loses it),
/// mutate: hex-wire-drops-len (len never reaches the projection).
#[test]
fn invoke_reaches_the_hex_command() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let Some(sample) = host_sample() else {
        return;
    };
    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = InvokeRequest {
        cmd: "hex".into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(serde_json::json!({ "path": sample, "rva": "0x1000", "len": 16 })),
    };
    let body = get_ipc_response(&webview, request).expect("hex should resolve");
    let tauri::ipc::InvokeResponseBody::Json(text) = body else {
        panic!("hex should answer JSON");
    };
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(json["schema"], "kotama.hex/1", "{json}");
    assert_eq!(json["rva"], "0x1000", "{json}");
    assert_eq!(
        json["len"], 16,
        "the wire's len reached the projection: {json}"
    );
    assert_eq!(
        json["bytes"].as_str().map(str::len),
        Some(32),
        "two hex chars per byte: {json}"
    );
}

/// The `server_health` command is on the wire under its own name: the handler
/// runs and reaches the server link. Without the sibling binary built the link
/// answers its spawn error; if the binary is present it answers a health object.
/// Either way the error is the link's, never Tauri's "command not found".
///
/// mutate: server-health-command-unregistered (the handler list loses it) — the
/// invoke test catches it.
#[test]
fn invoke_reaches_the_server_health_command() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = InvokeRequest {
        cmd: "server_health".into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(serde_json::json!({})),
    };
    match get_ipc_response(&webview, request) {
        Ok(body) => {
            let tauri::ipc::InvokeResponseBody::Json(text) = body else {
                panic!("server_health should answer JSON");
            };
            let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
            assert!(json.get("sessions").is_some(), "{json}");
        }
        Err(error) => {
            let text = error.to_string();
            assert!(
                text.contains("kotama-server") || text.contains("spawn"),
                "server_health is registered and reached the link: {text}"
            );
        }
    }
}

#[test]
fn scan_start_maps_each_kind_to_its_wire_value() {
    let parse = |kind: &str, value: &str| {
        scan_start_request(&ScanStartArgs {
            pid: " 42 ".to_string(),
            kind: kind.to_string(),
            value: value.to_string(),
        })
        .expect("parses")
    };
    assert_eq!(parse("u32", "0x10").pid, 42);
    assert_eq!(parse("u32", "0x10").value, serde_json::json!(16));
    assert_eq!(parse("u32", "7").value, serde_json::json!(7));
    assert_eq!(parse("i32", "-24").value, serde_json::json!(-24));
    assert_eq!(
        parse("u64", "0xffffffffffffffff").value,
        serde_json::json!("0xffffffffffffffff")
    );
    assert_eq!(parse("f32", "1.5").value, serde_json::json!(1.5));
    assert_eq!(parse("bytes", "0a0b").value, serde_json::json!("0a0b"));
}

#[test]
fn scan_start_refuses_bad_pid_kind_and_values() {
    let request = |pid: &str, kind: &str, value: &str| {
        scan_start_request(&ScanStartArgs {
            pid: pid.to_string(),
            kind: kind.to_string(),
            value: value.to_string(),
        })
    };
    for pid in ["", "0", "-1", "abc"] {
        assert!(
            matches!(request(pid, "u32", "1"), Err(ArgError::BadPid(_))),
            "pid {pid:?} is refused"
        );
    }
    assert!(matches!(
        request("42", "i64", "1"),
        Err(ArgError::BadScanKind(_))
    ));
    for (kind, value) in [
        ("u32", "4294967296"),
        ("i32", "-2147483649"),
        ("u64", "0x"),
        ("u64", "0X10"),
        ("f32", "inf"),
        ("bytes", ""),
    ] {
        assert!(
            matches!(
                request("42", kind, value),
                Err(ArgError::BadScanValue { .. })
            ),
            "{kind} {value:?} is refused"
        );
    }
}

#[test]
fn scan_next_parses_and_refuses() {
    let request = |scan_id: &str, kind: &str, times: Option<u32>| {
        scan_next_request(&ScanNextArgs {
            scan_id: scan_id.to_string(),
            kind: kind.to_string(),
            times,
        })
    };
    let parsed = request(" scan-1 ", "changed", Some(3)).expect("parses");
    assert_eq!(parsed.scan_id, "scan-1");
    assert_eq!(parsed.kind, "changed");
    assert_eq!(parsed.times, Some(3));
    assert_eq!(
        request("scan-1", "unchanged", None).expect("parses").times,
        None
    );
    assert!(matches!(
        request(" ", "changed", None),
        Err(ArgError::EmptyScanId)
    ));
    assert!(matches!(
        request("scan-1", "same", None),
        Err(ArgError::BadNarrowKind(_))
    ));
    for times in [0, 17] {
        assert!(
            matches!(
                request("scan-1", "changed", Some(times)),
                Err(ArgError::BadTimes(_))
            ),
            "times {times} is refused"
        );
    }
}

/// The `scan_start` and `scan_next` commands are on the wire under their own
/// names and reach argument validation before touching the server.
#[test]
fn invoke_reaches_the_scan_commands() {
    use tauri::ipc::InvokeBody;
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    let app = crate::register(mock_builder())
        .build(mock_context(noop_assets()))
        .expect("mock app should build");
    let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("mock webview should build");
    let request = |cmd: &str, body: serde_json::Value| InvokeRequest {
        cmd: cmd.into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
        url: local_url(&webview),
        headers: Default::default(),
        body: InvokeBody::Json(body),
    };
    let start_error = get_ipc_response(
        &webview,
        request(
            "scan_start",
            serde_json::json!({ "pid": "0", "kind": "u32", "value": "1" }),
        ),
    )
    .expect_err("pid 0 is refused before the server");
    assert!(
        start_error.to_string().contains("pid wants"),
        "scan_start is registered: {start_error}"
    );
    let next_error = get_ipc_response(
        &webview,
        request(
            "scan_next",
            serde_json::json!({ "scan_id": "", "kind": "changed" }),
        ),
    )
    .expect_err("an empty scan_id is refused before the server");
    assert!(
        next_error.to_string().contains("scan_id is required"),
        "scan_next is registered: {next_error}"
    );
}
