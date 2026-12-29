//! 变速读组时钟安装器（Linux x86_64）：只读侦察目标的时间 API，经载荷解析
//! `speed_clock` 的 C ABI 钩子体，写钩子或重定向懒绑定 GOT 槽，再用
//! [`wire::scale_clock`] 设置共享缩放因子。
//!
//! 本模块不改变传输路线：own-launch、任意 pid 注入与常驻通道的调用方都复用
//! [`install_clock_speed`] / [`remove_clock_speed`]。
//!
//! 装钩策略来自 [`time_probe`] 的快照：
//! - 已解析到实现（`libc` / `vdso` / 主映像自身实现 / `other`）→ 按入口装 `E9`
//!   跳转（远跳经 relay），trampoline 由载荷 `alloc-exec` 分配；
//! - `plt-stub`（懒绑定尚未首次调用，GOT 槽指向 PLT 桩）→ 把 GOT 槽改指向钩子体，
//!   卸载时写回原值（PLT 桩）；
//! - `unmapped` 等不能装的目标拒绝，不静默跳过。
//!
//! 先装完所有钩子再发 `ScaleClock`，任何一步失败都回滚已写的钩子；已分配的
//! trampoline 页随载荷生命周期，失败回滚不回收。

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::{Read, Write};

use kotama_proto::{Capability, Handshake};
use kotama_scan::install::{plan, Install};

use crate::control::Session;
use crate::time_probe::{time_probe, TimeApi};
use crate::wire;
use crate::HostError;

/// 读组时钟 API 与载荷里 C ABI 钩子体名的对应表。
///
/// 顺序只影响 [`time_probe`] 的请求名列表；它按名字排序返回，安装/卸载也按该
/// 顺序进行。
pub const CLOCK_HOOK_APIS: &[(&str, &str)] = &[
    ("clock_gettime", "scale-clock-gettime"),
    ("gettimeofday", "scale-gettimeofday"),
    ("time", "scale-time"),
];

/// 一处时钟钩子的去向。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockHookTarget {
    /// 实现入口被跳转覆盖。
    Entry {
        /// 实现入口的目标进程绝对地址。
        entry: u64,
        /// 载荷分配的 trampoline 地址。
        trampoline: u64,
    },
    /// 懒绑定 GOT 槽被改指向钩子体。
    GotSlot {
        /// GOT 槽的目标进程绝对地址。
        slot: u64,
        /// 改前槽里的值（PLT 桩地址）。
        previous: u64,
    },
}

/// 已安装的一处时钟钩子摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledClockHook {
    /// API 名（`clock_gettime` / `gettimeofday` / `time`）。
    pub api: String,
    /// 解析出的钩子体入口地址。
    pub body: u64,
    /// 钩子装在哪里、怎么装的。
    pub target: ClockHookTarget,
}

/// [`install_clock_speed`] 的产物：已装钩子的摘要与回滚所需的私有信息。
///
/// 传给 [`remove_clock_speed`] 写回原字节；丢弃句柄不会自动卸载，目标里的钩子
/// 仍在。载荷里的 factor 状态不因卸载归零（钩子已不在，时钟读不再经过它）。
#[derive(Debug)]
pub struct InstalledClockHooks {
    hooks: Vec<InstalledClockHook>,
    restores: Vec<Restore>,
    factor: f64,
}

impl InstalledClockHooks {
    /// 已安装的钩子摘要，顺序与安装顺序一致（`time_probe` 的名字序）。
    #[must_use]
    pub fn hooks(&self) -> &[InstalledClockHook] {
        &self.hooks
    }

    /// 本次设置的缩放因子。
    #[must_use]
    pub fn factor(&self) -> f64 {
        self.factor
    }
}

#[derive(Debug)]
enum Restore {
    Entry(Install),
    GotSlot { slot: u64, original: [u8; 8] },
}

fn hook_body_for(api: &str) -> Option<&'static str> {
    CLOCK_HOOK_APIS
        .iter()
        .find_map(|(name, body)| (*name == api).then_some(*body))
}

/// 把目标进程的读组时钟按 `factor` 缩放。
///
/// `session` 必须是 [`Session::with_write`] 授出的写会话（安装要写目标内存）；
/// `stream`/`handshake` 是与目标内载荷的连接，握手须声明 `Hook`、`InstallHook`
///（以及需要装入口钩子时的 `AllocExec`）。
///
/// 先向载荷解析全部钩子体，再规划/分配（入口钩子），写入，最后设置缩放因子；任何
/// 失败都会把已经写入的钩子写回原样（回滚失败会与原始错误一起报出），此时不会
/// 返回 [`InstalledClockHooks`]。成功时目标的所有已解析时间入口（或懒绑定 GOT 槽）
/// 都指向载荷的钩子体。
///
/// 本函数不是幂等的：同一目标上重复调用会把上一次写入的跳转/槽值当作普通目标；
/// 调用方应先 [`remove_clock_speed`]，再重新安装（只想改 factor 时直接发
/// [`wire::scale_clock`] 即可）。
///
/// # Errors
/// 因子非正/非有限；握手未声明 `Hook`；会话未授予写权限；目标没有导入这三个
/// 可钩 API；GOT 槽未映射；载荷解析不到钩子体或分配失败；入口字节无法装跳转；
/// 写目标内存失败。
pub fn install_clock_speed<S>(
    stream: &mut S,
    handshake: &Handshake,
    session: &Session,
    factor: f64,
) -> Result<InstalledClockHooks, HostError>
where
    S: Read + Write,
{
    if !factor.is_finite() || factor <= 0.0 {
        return Err(HostError::Proc(format!(
            "scale-clock factor must be positive and finite, got {factor}"
        )));
    }
    if !handshake.supports(Capability::Hook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability hook in the handshake; refusing to install clock hooks it cannot support",
        ));
    }
    if !session.write_allowed() {
        return Err(HostError::CapabilityDenied(
            "clock-speed installation requires a write session (with_write); read-only sessions never write",
        ));
    }
    let names: Vec<&str> = CLOCK_HOOK_APIS.iter().map(|(name, _)| *name).collect();
    let probe = time_probe(session.process(), &names)?;
    if probe.apis.is_empty() {
        return Err(HostError::Proc(format!(
            "target imports none of the hookable clock APIs: {}",
            names.join(", ")
        )));
    }
    // Resolve every body before touching the target or allocating: a payload that
    // lacks one hook body leaves the target untouched.
    let mut resolved: Vec<(&TimeApi, u64)> = Vec::with_capacity(probe.apis.len());
    for api in &probe.apis {
        let Some(body_name) = hook_body_for(&api.name) else {
            return Err(HostError::Proc(format!(
                "no hook body configured for clock API {}",
                api.name
            )));
        };
        if api.where_ == "unmapped" || api.value == 0 {
            return Err(HostError::Proc(format!(
                "clock API {} has no mapped implementation (GOT slot {:#x} value {:#x})",
                api.name, api.got_slot, api.value
            )));
        }
        let body = wire::resolve_hook_body(stream, handshake, body_name)?;
        if body == 0 {
            return Err(HostError::Proc(format!(
                "payload resolved an empty hook body for {}",
                api.name
            )));
        }
        resolved.push((api, body));
    }
    let mut direct_entries: Vec<(u64, &str)> = Vec::new();
    for (api, _) in &resolved {
        if api.where_ == "plt-stub" {
            continue;
        }
        if let Some((_, other)) = direct_entries.iter().find(|(entry, _)| *entry == api.value) {
            return Err(HostError::Proc(format!(
                "clock APIs {other} and {} resolve to the same entry {:#x}; refusing conflicting hooks",
                api.name, api.value
            )));
        }
        direct_entries.push((api.value, api.name.as_str()));
    }
    let mut prepared: Vec<(InstalledClockHook, Restore)> = Vec::with_capacity(resolved.len());
    for (api, body) in resolved {
        if api.where_ == "plt-stub" {
            let info = InstalledClockHook {
                api: api.name.clone(),
                body,
                target: ClockHookTarget::GotSlot {
                    slot: api.got_slot,
                    previous: api.value,
                },
            };
            let restore = Restore::GotSlot {
                slot: api.got_slot,
                original: api.value.to_le_bytes(),
            };
            prepared.push((info, restore));
            continue;
        }
        let entry = api.value;
        let code = session
            .process()
            .read_absolute(entry, 16)
            .map_err(|error| {
                HostError::Proc(format!(
                    "read clock entry {} at {entry:#x}: {error}",
                    api.name
                ))
            })?;
        // Validate the prefix before allocating a trampoline; the real plan below
        // then only has to account for the payload's actual trampoline address.
        plan(&code, &[], entry, body, entry).map_err(|error| {
            HostError::Proc(format!(
                "cannot hook clock entry {} at {entry:#x}: {error}",
                api.name
            ))
        })?;
        let trampoline = wire::alloc_exec(stream, handshake, 64, entry)?;
        let install = plan(&code, &[], entry, body, trampoline).map_err(|error| {
            HostError::Proc(format!(
                "cannot hook clock entry {} at {entry:#x} with trampoline {trampoline:#x}: {error}",
                api.name
            ))
        })?;
        let info = InstalledClockHook {
            api: api.name.clone(),
            body,
            target: ClockHookTarget::Entry { entry, trampoline },
        };
        prepared.push((info, Restore::Entry(install)));
    }
    let mut hooks = Vec::with_capacity(prepared.len());
    let mut restores = Vec::with_capacity(prepared.len());
    for (info, restore) in prepared {
        let result = match &restore {
            Restore::Entry(install) => session.install_hook(install),
            Restore::GotSlot { slot, .. } => session.write_bytes(*slot, &info.body.to_le_bytes()),
        };
        if let Err(error) = result {
            let rollback = restore_all(session, &restores);
            return Err(with_rollback(
                &format!("install clock hook for {}", info.api),
                error,
                rollback,
            ));
        }
        hooks.push(info);
        restores.push(restore);
    }
    if let Err(error) = wire::scale_clock(stream, handshake, factor) {
        let rollback = restore_all(session, &restores);
        return Err(with_rollback("scale clock", error, rollback));
    }
    Ok(InstalledClockHooks {
        hooks,
        restores,
        factor,
    })
}

/// 卸载 [`install_clock_speed`] 装上的全部钩子，按安装的逆序写回原字节。
///
/// 每一处都会尝试恢复；若多处失败，返回第一处错误（其余错误只在目标里留下未恢复
/// 的钩子，调用方可用同一句柄重试）。不回收 trampoline 页，也不重置载荷里的
/// factor。
///
/// # Errors
/// 任一写回失败。
pub fn remove_clock_speed(
    session: &Session,
    installed: &InstalledClockHooks,
) -> Result<(), HostError> {
    restore_all(session, &installed.restores)
}

fn restore_all(session: &Session, restores: &[Restore]) -> Result<(), HostError> {
    let mut first_error = None;
    for restore in restores.iter().rev() {
        let result = match restore {
            Restore::Entry(install) => session.uninstall_hook(install),
            Restore::GotSlot { slot, original } => session.write_bytes(*slot, original),
        };
        if let Err(error) = result {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn with_rollback(context: &str, error: HostError, rollback: Result<(), HostError>) -> HostError {
    match rollback {
        Ok(()) => error,
        Err(rollback_error) => HostError::Proc(format!(
            "{context}: {error}; rolling back installed hooks failed: {rollback_error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};
    use std::time::{Duration, Instant};

    use kotama_proto::{Capability, Frame, Handshake, Request, Response, PROTO_VERSION};

    use super::*;
    use crate::exports;
    use crate::TargetProcess;

    /// 一个按脚本回包并记下宿主发出的请求的流。
    struct Script {
        responses: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Script {
        fn new(responses: &[Response]) -> Self {
            let mut bytes = Vec::new();
            for response in responses {
                let frame = kotama_proto::encode(&Frame::Response(response.clone()))
                    .expect("response encodes");
                let length = u32::try_from(frame.len()).expect("small response");
                bytes.extend_from_slice(&length.to_le_bytes());
                bytes.extend_from_slice(&frame);
            }
            Self {
                responses: Cursor::new(bytes),
                written: Vec::new(),
            }
        }

        fn requests(&self) -> Vec<Request> {
            let mut requests = Vec::new();
            let mut rest = self.written.as_slice();
            while !rest.is_empty() {
                assert!(rest.len() >= 4, "request has no length prefix");
                let length = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                let frame = &rest[4..4 + length];
                match kotama_proto::decode(frame).expect("request decodes") {
                    Frame::Request(request) => requests.push(request),
                    Frame::Response(_) => panic!("the host wrote a response frame"),
                }
                rest = &rest[4 + length..];
            }
            requests
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.responses.read(buf)
        }
    }

    fn handshake() -> Handshake {
        Handshake {
            proto_version: PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: vec![
                Capability::ListModules,
                Capability::ReadMemory,
                Capability::InstallHook,
                Capability::AllocExec,
                Capability::Hook,
            ],
        }
    }

    fn request_body_names(requests: &[Request]) -> Vec<&str> {
        requests
            .iter()
            .take(CLOCK_HOOK_APIS.len())
            .map(|request| match request {
                Request::InstallHook { body } => body.as_str(),
                other => panic!("expected a hook-body request, got {other:?}"),
            })
            .collect()
    }

    #[test]
    fn an_invalid_factor_is_refused_before_touching_the_target_or_payload() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);
        for factor in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            let mut stream = Script::new(&[]);
            let error = install_clock_speed(&mut stream, &handshake(), &session, factor)
                .expect_err("an invalid factor is refused");
            assert!(
                error.to_string().contains("must be positive and finite"),
                "{factor}: {error}"
            );
            assert!(
                stream.written.is_empty(),
                "nothing is sent for factor {factor}"
            );
        }
    }

    #[test]
    fn a_payload_without_hook_or_a_read_only_session_is_refused_before_any_request() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);

        let mut without_hook = handshake();
        without_hook
            .capabilities
            .retain(|capability| *capability != Capability::Hook);
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &without_hook, &session, 2.0)
            .expect_err("a payload without Hook is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("capability hook"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");

        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("a read-only session is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("write session"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    /// 懒绑定目标：三只 API 的槽都指向 PLT 桩，安装器不分配 trampoline、直接改写
    /// GOT 槽指向钩子体，最后才发 `ScaleClock`；卸载把原 PLT 值写回。
    #[test]
    fn lazy_clock_imports_are_redirected_through_their_got_slots_and_restored() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3, "all three clock imports are reported");
        for api in &probe.apis {
            assert_eq!(
                api.where_, "plt-stub",
                "{} should be an unresolved PLT stub: {api:?}",
                api.name
            );
        }
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 2.5)
            .expect("install the lazy clock hooks");
        assert_eq!(installed.factor(), 2.5);
        assert_eq!(installed.hooks().len(), 3);
        for api in &probe.apis {
            let hook = installed
                .hooks()
                .iter()
                .find(|hook| hook.api == api.name)
                .unwrap_or_else(|| panic!("{} is reported installed", api.name));
            assert_eq!(hook.body, body);
            assert_eq!(
                hook.target,
                ClockHookTarget::GotSlot {
                    slot: api.got_slot,
                    previous: api.value,
                }
            );
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the redirected slot");
            assert_eq!(
                slot,
                body.to_le_bytes(),
                "{} slot points at the body",
                api.name
            );
        }
        let requests = stream.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            request_body_names(&requests),
            vec!["scale-clock-gettime", "scale-gettimeofday", "scale-time"]
        );
        assert!(!requests
            .iter()
            .any(|r| matches!(r, Request::AllocExec { .. })));
        assert_eq!(
            requests[3],
            Request::ScaleClock {
                factor_bits: 2.5f64.to_bits(),
            }
        );
        remove_clock_speed(&session, &installed).expect("remove the lazy clock hooks");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the restored slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} slot restored", api.name);
        }
    }

    /// 已解析到共享库实现的目标：三只入口都通过 `alloc-exec` 分配的 trampoline
    /// 装 `E9` 跳转；回读入口/跳板，卸载后 16 字节入口完全恢复。
    #[test]
    fn resolved_clock_entries_get_trampolines_to_the_payload_bodies_and_restore() {
        let Some(spawned) = crate::test_support::Spawned::fake_clock() else {
            eprintln!("skip: no cc to build the fake clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open fake clock target");
        let deadline = Instant::now() + Duration::from_secs(5);
        let probe = loop {
            let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
                .expect("probe fake clock target");
            let settled =
                probe.apis.len() == 3 && probe.apis.iter().all(|api| api.where_ != "plt-stub");
            if settled {
                break probe;
            }
            assert!(
                Instant::now() < deadline,
                "clock imports never resolved: {probe:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        for api in &probe.apis {
            assert_eq!(
                api.where_, "other",
                "{} belongs to libfakeclock: {api:?}",
                api.name
            );
        }
        let body = exports::remote_symbol(&process, "libfakeclock.so!kotama_hook_body")
            .expect("resolve the hook body")
            .into_iter()
            .next()
            .expect("libfakeclock exports the hook body")
            .address;
        let block = exports::remote_symbol(&process, "libfakeclock.so!kotama_trampoline_block")
            .expect("resolve the trampoline block")
            .into_iter()
            .next()
            .expect("libfakeclock exports the trampoline block")
            .address;
        let original: Vec<Vec<u8>> = probe
            .apis
            .iter()
            .map(|api| {
                process
                    .read_absolute(api.value, 16)
                    .expect("read the original entry")
            })
            .collect();
        let mut responses: Vec<Response> = (0..probe.apis.len())
            .map(|_| Response::HookBody { entry: body })
            .collect();
        responses.extend((0..probe.apis.len()).map(|index| Response::ExecMemory {
            address: block + (index as u64) * 128,
        }));
        responses.push(Response::ClockScaled);
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 4.0)
            .expect("install the clock entry hooks");
        assert_eq!(installed.factor(), 4.0);
        assert_eq!(installed.hooks().len(), 3);
        for (index, api) in probe.apis.iter().enumerate() {
            let trampoline = block + (index as u64) * 128;
            let hook = installed
                .hooks()
                .iter()
                .find(|hook| hook.api == api.name)
                .unwrap_or_else(|| panic!("{} is reported installed", api.name));
            assert_eq!(
                hook.target,
                ClockHookTarget::Entry {
                    entry: api.value,
                    trampoline,
                }
            );
            let jump = session
                .process()
                .read_absolute(api.value, 5)
                .expect("read the installed jump");
            assert_eq!(jump[0], 0xe9, "{} entry holds jmp: {jump:?}", api.name);
            let displacement = i32::from_le_bytes([jump[1], jump[2], jump[3], jump[4]]);
            let lands_at = api
                .value
                .wrapping_add(5)
                .wrapping_add(displacement as i64 as u64);
            assert_eq!(lands_at, body, "a near hook jumps straight to the body");
            let trampoline_bytes = session
                .process()
                .read_absolute(trampoline, 16)
                .expect("read the trampoline");
            assert!(
                trampoline_bytes.iter().any(|byte| *byte != 0),
                "{} trampoline received bytes",
                api.name
            );
        }
        let requests = stream.requests();
        assert_eq!(
            request_body_names(&requests),
            vec!["scale-clock-gettime", "scale-gettimeofday", "scale-time"]
        );
        assert_eq!(
            requests.len(),
            3 + 3 + 1,
            "three bodies, three allocations, one ScaleClock"
        );
        assert!(requests[3..6]
            .iter()
            .all(|request| matches!(request, Request::AllocExec { .. })));
        assert_eq!(
            requests[6],
            Request::ScaleClock {
                factor_bits: 4.0f64.to_bits(),
            }
        );
        remove_clock_speed(&session, &installed).expect("remove the clock entry hooks");
        for (api, expected) in probe.apis.iter().zip(original.iter()) {
            let restored = session
                .process()
                .read_absolute(api.value, 16)
                .expect("read the restored entry");
            assert_eq!(&restored, expected, "{} entry restored", api.name);
        }
    }

    /// 钩子装上后 `ScaleClock` 被载荷拒绝：安装器必须把已写的 GOT 槽全部写回
    /// 原来的 PLT 桩值，并且不返回句柄。
    #[test]
    fn a_refused_scale_clock_rolls_back_the_redirected_slots() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        for api in &probe.apis {
            assert_eq!(api.where_, "plt-stub", "{} is lazy: {api:?}", api.name);
        }
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let mut responses: Vec<Response> =
            (0..3).map(|_| Response::HookBody { entry: body }).collect();
        responses.push(Response::Error {
            code: -32008,
            message: "scale-clock factor rejected".into(),
        });
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("the payload refuses the factor");
        assert!(
            error.to_string().contains("-32008")
                && error.to_string().contains("scale-clock factor rejected"),
            "{error}"
        );
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the rolled-back slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} rolled back", api.name);
        }
        let requests = stream.requests();
        assert_eq!(requests.len(), 4);
        assert!(matches!(requests.last(), Some(Request::ScaleClock { .. })));
    }

    /// 真载荷端到端：own-launch 拉起一个先用 `usleep` 停住、随后循环打印三只
    /// 时钟的目标；安装器经协议解析三个钩子体并重定向懒绑定 GOT 槽，随后目标
    /// 的输出应体现 factor 5 的缩放。只由 `KOTAMA_LIVE_E2E=1` +
    /// `KOTAMA_PAYLOAD_SO=<libkotama_payload.so>` 开启。
    #[test]
    fn live_e2e_a_preloaded_targets_clock_scales_through_the_installed_hooks() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live speed e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        let payload = std::fs::canonicalize(&payload).expect("payload path");
        let dir = std::env::temp_dir().join(format!(
            "kotama-speed-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir(&dir).expect("make e2e dir");
        struct DirGuard(std::path::PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _dir_guard = DirGuard(dir.clone());
        let source = dir.join("scaled.c");
        let binary = dir.join("scaled");
        std::fs::write(
            &source,
            concat!(
                "#include <stdio.h>\n#include <time.h>\n#include <sys/time.h>\n#include <unistd.h>\n",
                "int main(void) {\n",
                "  usleep(2000000);\n",
                "  for (int i = 0; i < 80; i++) {\n",
                "    struct timespec ts;\n",
                "    struct timeval tv;\n",
                "    clock_gettime(CLOCK_MONOTONIC, &ts);\n",
                "    gettimeofday(&tv, 0);\n",
                "    time_t t = time(0);\n",
                "    printf(\"%lld %lld %ld\\n\", (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec, (long long)tv.tv_sec * 1000000LL + tv.tv_usec, (long)t);\n",
                "    fflush(stdout);\n",
                "    usleep(50000);\n",
                "  }\n",
                "  return 0;\n",
                "}\n",
            ),
        )
        .expect("write e2e target source");
        if crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            eprintln!("skip: no cc to build the speed e2e target");
            return;
        }
        let command = vec![binary.to_string_lossy().into_owned()];
        let mut launched =
            crate::launch::launch_piped(payload.to_str().expect("utf-8 payload path"), &command)
                .expect("launch the scaled target with the payload");
        let handshake = crate::wire::handshake(&mut launched.stream).expect("payload handshake");
        assert!(
            handshake.capabilities.contains(&Capability::Hook),
            "the payload declares Hook: {:?}",
            handshake.capabilities
        );
        let pid = i32::try_from(launched.child.id()).expect("pid fits i32");
        let process = TargetProcess::open(pid).expect("open the scaled target");
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut launched.stream, &handshake, &session, 5.0)
            .expect("install the speed hooks");
        assert_eq!(
            installed.hooks().len(),
            3,
            "all three clock APIs are hooked"
        );
        let stdout = launched.stdout.take().expect("piped stdout");
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        for _ in 0..3 {
            line.clear();
            let read =
                std::io::BufRead::read_line(&mut reader, &mut line).expect("read a scaled line");
            assert_ne!(read, 0, "target exited before producing a line");
        }
        line.clear();
        assert!(
            std::io::BufRead::read_line(&mut reader, &mut line).expect("read first scaled line")
                > 0,
            "target exited before the measured lines"
        );
        let parse = |line: &str| -> (u128, u128) {
            let mut fields = line.split_whitespace();
            let mono = fields
                .next()
                .expect("mono field")
                .parse::<u128>()
                .expect("mono parses");
            let real = fields
                .next()
                .expect("real field")
                .parse::<u128>()
                .expect("real parses");
            (mono, real)
        };
        let (first_mono, first_real) = parse(&line);
        let started = Instant::now();
        let mut last_line = String::new();
        for _ in 0..4 {
            last_line.clear();
            let read = std::io::BufRead::read_line(&mut reader, &mut last_line)
                .expect("read a later scaled line");
            assert_ne!(read, 0, "target exited while measuring");
        }
        let wall = started.elapsed().as_nanos();
        let (last_mono, last_real) = parse(&last_line);
        let virtual_mono = last_mono - first_mono;
        let virtual_real_ns = (last_real - first_real) * 1000;
        assert!(
            virtual_mono > wall * 3,
            "monotonic advances five times faster: virtual={virtual_mono}ns wall={wall}ns"
        );
        assert!(
            virtual_real_ns > wall * 3,
            "realtime advances five times faster: virtual={virtual_real_ns}ns wall={wall}ns"
        );
    }
}
