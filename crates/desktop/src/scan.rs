//! The scan flow over the server link: ensure the target's read-only session,
//! call `scan_start` / `scan_next`, and dress the tool result as `kotama.scan/1`.
//!
//! The server is the only one that opens the target process or holds the scan;
//! this module never sees a session handle. A pid session is `s<pid>`; a status
//! call first reuses an existing one, and an `unknown session` refusal is what
//! asks `session_open` to make it. The desktop keeps no session table of its own.

use kotama_contract::ScanJson;
use serde_json::{json, Value};

use crate::params::{ScanNextRequest, ScanStartRequest};
use crate::server::ServerHost;

/// The one tool surface the scan flow needs; a mock stands in for the server in tests.
pub(crate) trait ToolRunner {
    fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String>;
}

impl ToolRunner for ServerHost {
    fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        ServerHost::call_tool(self, name, arguments)
    }
}

/// Make sure the pid has a read-only session; returns its id (`s<pid>`).
fn ensure_session<R: ToolRunner>(runner: &R, pid: i32) -> Result<String, String> {
    let session_id = format!("s{pid}");
    match runner.call_tool("session_status", json!({ "session_id": session_id })) {
        Ok(_) => Ok(session_id),
        Err(error) if error.contains("unknown session") => match runner.call_tool(
            "session_open",
            json!({ "kind": "pid", "target": pid.to_string() }),
        ) {
            Ok(_) => Ok(session_id),
            Err(error) if error.contains("already registered") => Ok(session_id),
            Err(error) => Err(format!("session_open: {error}")),
        },
        Err(error) => Err(format!("session_status: {error}")),
    }
}

/// `scan_start`: open the session if needed, call the tool, return `kotama.scan/1`.
pub(crate) fn start<R: ToolRunner>(
    runner: &R,
    request: &ScanStartRequest,
) -> Result<ScanJson, String> {
    let session_id = ensure_session(runner, request.pid)?;
    let raw = runner.call_tool(
        "scan_start",
        json!({
            "session_id": session_id,
            "kind": request.kind,
            "value": request.value,
        }),
    )?;
    parse_scan(raw)
}

/// `scan_next`: narrow the scan id returned by `scan_start`.
pub(crate) fn next<R: ToolRunner>(
    runner: &R,
    request: &ScanNextRequest,
) -> Result<ScanJson, String> {
    let mut arguments = json!({
        "scan_id": request.scan_id,
        "kind": request.kind,
    });
    if let Some(times) = request.times {
        arguments["times"] = json!(times);
    }
    let raw = runner.call_tool("scan_next", arguments)?;
    parse_scan(raw)
}

#[derive(serde::Deserialize)]
struct RawScan {
    scan_id: String,
    hits: Vec<String>,
    count: usize,
    truncated: bool,
    unreadable_pages: usize,
}

fn parse_scan(raw: Value) -> Result<ScanJson, String> {
    let raw: RawScan =
        serde_json::from_value(raw).map_err(|error| format!("scan result: {error}"))?;
    Ok(ScanJson {
        schema: "kotama.scan/1",
        scan_id: raw.scan_id,
        hits: raw.hits,
        count: raw.count,
        truncated: raw.truncated,
        unreadable_pages: raw.unreadable_pages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    struct Mock {
        calls: RefCell<Vec<(String, Value)>>,
        replies: RefCell<VecDeque<Result<Value, String>>>,
    }

    impl Mock {
        fn new(replies: Vec<Result<Value, String>>) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                replies: RefCell::new(replies.into()),
            }
        }

        fn calls(&self) -> Vec<(String, Value)> {
            self.calls.borrow().clone()
        }
    }

    impl ToolRunner for Mock {
        fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
            self.calls.borrow_mut().push((name.to_string(), arguments));
            self.replies
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err("unexpected tool call".to_string()))
        }
    }

    fn raw_scan() -> Value {
        json!({
            "scan_id": "scan-1",
            "hits": ["0x10", "0x20"],
            "count": 2,
            "truncated": false,
            "unreadable_pages": 1
        })
    }

    fn start_request() -> ScanStartRequest {
        ScanStartRequest {
            pid: 42,
            kind: "u32".to_string(),
            value: json!(7),
        }
    }

    #[test]
    fn start_opens_a_known_absent_session_then_scans() {
        let mock = Mock::new(vec![
            Err("unknown session \"s42\"".to_string()),
            Ok(json!({ "session_id": "s42" })),
            Ok(raw_scan()),
        ]);
        let scan = start(&mock, &start_request()).expect("scan starts");
        assert_eq!(scan.schema, "kotama.scan/1");
        assert_eq!(scan.scan_id, "scan-1");
        assert_eq!(scan.hits, vec!["0x10", "0x20"]);
        assert_eq!(scan.count, 2);
        assert!(!scan.truncated);
        assert_eq!(scan.unreadable_pages, 1);
        let calls = mock.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].0, "session_status");
        assert_eq!(calls[0].1, json!({ "session_id": "s42" }));
        assert_eq!(calls[1].0, "session_open");
        assert_eq!(calls[1].1, json!({ "kind": "pid", "target": "42" }));
        assert_eq!(calls[2].0, "scan_start");
        assert_eq!(
            calls[2].1,
            json!({ "session_id": "s42", "kind": "u32", "value": 7 })
        );
    }

    #[test]
    fn start_reuses_an_existing_session() {
        let mock = Mock::new(vec![Ok(json!({ "session_id": "s42" })), Ok(raw_scan())]);
        let scan = start(&mock, &start_request()).expect("scan starts");
        assert_eq!(scan.scan_id, "scan-1");
        let calls = mock.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "session_status");
        assert_eq!(calls[1].0, "scan_start");
    }

    #[test]
    fn an_already_registered_session_is_reused_after_a_race() {
        let mock = Mock::new(vec![
            Err("unknown session \"s42\"".to_string()),
            Err("session id \"s42\" is already registered".to_string()),
            Ok(raw_scan()),
        ]);
        assert!(start(&mock, &start_request()).is_ok());
        assert_eq!(mock.calls().len(), 3);
    }

    #[test]
    fn a_foreign_status_or_open_error_is_reported() {
        let mock = Mock::new(vec![Err("session locked".to_string())]);
        let error = start(&mock, &start_request())
            .err()
            .expect("not a missing session");
        assert!(error.contains("session_status"), "{error}");
        assert_eq!(mock.calls().len(), 1);

        let mock = Mock::new(vec![
            Err("unknown session \"s42\"".to_string()),
            Err("cannot open pid".to_string()),
        ]);
        let error = start(&mock, &start_request()).err().expect("open failed");
        assert!(error.contains("session_open"), "{error}");
        assert_eq!(mock.calls().len(), 2);
    }

    #[test]
    fn next_sends_times_only_when_present() {
        let mock = Mock::new(vec![Ok(raw_scan()), Ok(raw_scan())]);
        let with_times = next(
            &mock,
            &ScanNextRequest {
                scan_id: "scan-1".to_string(),
                kind: "changed".to_string(),
                times: Some(3),
            },
        )
        .expect("next answers");
        assert_eq!(with_times.scan_id, "scan-1");
        let without = next(
            &mock,
            &ScanNextRequest {
                scan_id: "scan-1".to_string(),
                kind: "unchanged".to_string(),
                times: None,
            },
        )
        .expect("next answers");
        assert_eq!(without.schema, "kotama.scan/1");
        let calls = mock.calls();
        assert_eq!(
            calls[0].1,
            json!({ "scan_id": "scan-1", "kind": "changed", "times": 3 })
        );
        assert_eq!(
            calls[1].1,
            json!({ "scan_id": "scan-1", "kind": "unchanged" })
        );
    }

    #[test]
    fn a_malformed_tool_result_is_an_error() {
        let mock = Mock::new(vec![
            Ok(json!({ "session_id": "s42" })),
            Ok(json!({ "scan_id": "x" })),
        ]);
        let error = start(&mock, &start_request())
            .err()
            .expect("missing fields");
        assert!(error.contains("scan result"), "{error}");
    }

    #[test]
    fn start_forwards_string_values_unchanged() {
        let mock = Mock::new(vec![Ok(json!({ "session_id": "s7" })), Ok(raw_scan())]);
        let request = ScanStartRequest {
            pid: 7,
            kind: "u64".to_string(),
            value: json!("0xffffffffffffffff"),
        };
        start(&mock, &request).expect("u64 scan starts");
        assert_eq!(
            mock.calls()[1].1,
            json!({
                "session_id": "s7",
                "kind": "u64",
                "value": "0xffffffffffffffff",
            })
        );
        let mock = Mock::new(vec![Ok(json!({ "session_id": "s7" })), Ok(raw_scan())]);
        let request = ScanStartRequest {
            pid: 7,
            kind: "bytes".to_string(),
            value: json!("0a0b"),
        };
        start(&mock, &request).expect("bytes scan starts");
        assert_eq!(
            mock.calls()[1].1,
            json!({ "session_id": "s7", "kind": "bytes", "value": "0a0b" })
        );
    }
}
