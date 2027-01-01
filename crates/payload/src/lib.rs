//! 进程内载荷（own-launch 注入的 agent）。
//!
//! 平台注册（装载点只做登记，初始化延到自建线程——仓内 AGENTS 的 loader-lock 纪律）：
//! - Linux（`.init_array` + 裸 `pthread_create` + unix socket 回连）→ [`linux_agent`]
//! - Windows（`DllMain` + `CreateThread` + **TCP 回环**连接宿主）→ [`windows_agent`]
//!
//! 传输之上的协议层是**同一份**：msgpack 帧（[`kotama_proto`]），`serve` 循环 + `dispatch`
//! 只认 `Read + Write`，不认平台。windows 侧选 TCP 回环而非命名管道，是因为它能在
//! wine 下被 Linux 宿主原生接入验证（wine 如实映射 winsock 到宿主 TCP）——命名管道
//! 的 wine 实现宿主侧无入口，纯原生 Windows 再评估。
//!
//! P2/P3 口径只实现**只读**方法：`Hello` / `ListModules` / `ReadMemory`；`WriteMemory`
//! 显式回「未随门禁开放」，与宿主 capability 门禁成对。Windows 载荷另加**加法**能力
//! `StackSnapshot`（`RtlCaptureStackBackTrace` 自抓服务线程栈，只回 module+RVA，符号化
//! 留给宿主）；Linux 载荷不声明该能力，宿主因此不会发。

#![allow(unsafe_code)] // 平台原语与 C ABI 边界；逐调用 SAFETY 注。

use std::io::Read;
use std::io::Write;

use kotama_proto::Frame;
use kotama_proto::Handshake;
use kotama_proto::Request;
use kotama_proto::Response;

pub mod hook_guard;
pub mod speed_clock;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed_epoll;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed_itimer;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed_poll;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed_posixtimer;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed_sem;
pub mod speed_wait;

use hook_guard::{HookBody, HookEntry, HookSlot};

/// Doubles the tick and stores it through the slot: the Rust-signature hook body this
/// payload declares. It is here so the install lane has a real row to resolve, and so a
/// host that installs it sees a target whose output changes — the smallest honest proof
/// that a declared body is reachable code, not a table of names. The C ABI speed-clock
/// bodies live in [`speed_clock`] and resolve through the same `InstallHook` request.
fn double_the_tick(slot: HookSlot) -> u64 {
    let doubled = u64::from(slot.tick) * 2;
    // SAFETY: the slot is the target's own return-value home, valid for the call.
    unsafe { *slot.out = doubled };
    doubled
}

/// The Rust-signature hook bodies this payload can hand a host. A `static` of
/// `const`-constructible rows: nothing here allocates, registers, or runs at load — the
/// table exists as data in the image, which is what lets a hook body be addressable
/// before any service thread starts. The C ABI speed bodies are resolved after this
/// table by `speed_clock::lookup`.
static HOOK_TABLE: [HookEntry<u64>; 1] = [HookEntry {
    name: "double-the-tick",
    body: HookBody::new(double_the_tick as fn(HookSlot) -> u64),
}];

#[cfg(target_os = "linux")]
pub mod linux_agent;
#[cfg(target_os = "windows")]
pub mod windows_agent;

/// 服务循环：收帧 → 应答 → 直到宿主断开（传输无关）。
pub(crate) fn serve<S>(mut stream: S)
where
    S: Read + Write,
{
    loop {
        let Some(frame) = recv_frame(&mut stream) else {
            return;
        };
        let Frame::Request(request) = frame else {
            return; // 载荷不收应答。
        };
        let response = dispatch(request);
        if send_frame(&mut stream, &Frame::Response(response)).is_err() {
            return;
        }
    }
}

/// 请求分发（只读方法集；传输无关）。
pub(crate) fn dispatch(request: Request) -> Response {
    match request {
        Request::Hello(their) => {
            if their.proto_version != kotama_proto::PROTO_VERSION {
                return Response::Error {
                    code: -32001,
                    message: format!(
                        "proto version mismatch: host {} vs payload {}",
                        their.proto_version,
                        kotama_proto::PROTO_VERSION
                    ),
                };
            }
            Response::HelloAck(Handshake {
                proto_version: kotama_proto::PROTO_VERSION,
                abi_version: kotama::ABI_VERSION,
                capabilities: capabilities(),
            })
        }
        Request::ListModules => match list_modules() {
            Ok(modules) => Response::Modules(modules),
            Err(message) => Response::Error {
                code: -32002,
                message,
            },
        },
        Request::ReadMemory { address, length } => match read_self(address, length) {
            Ok(bytes) => Response::Memory(bytes),
            Err(message) => Response::Error {
                code: -32003,
                message,
            },
        },
        Request::WriteMemory { .. } => Response::Error {
            code: -32004,
            message: "payload write lane ships with the host capability gate (P4)".into(),
        },
        // Allocate executable memory next to `near` for a trampoline. The payload
        // is the only one that can do this: the host has no remote mmap, and the
        // payload's own segments are not writable. The jump itself is still the
        // host's to install, through its own capability gate.
        Request::AllocExec { size, near } => match alloc_exec(size, near) {
            Ok(address) => Response::ExecMemory { address },
            Err(message) => Response::Error {
                code: -32007,
                message,
            },
        },
        // Resolve a declared hook body to its entry address. The payload does not write
        // the target here: the host installs the jump through its own capability gate.
        Request::InstallHook { body } => {
            let entry = HookEntry::find(&HOOK_TABLE, &body)
                .map(|entry| entry.body.entry_address())
                .or_else(|| speed_clock::lookup(&body));
            match entry {
                Some(entry_address) => Response::HookBody {
                    entry: entry_address,
                },
                None => Response::Error {
                    code: -32006,
                    message: format!("no hook body named {body:?} in this payload"),
                },
            }
        }
        Request::ScaleClock { factor_bits } => match speed_clock::configure(factor_bits) {
            Ok(()) => Response::ClockScaled,
            Err(message) => Response::Error {
                code: -32008,
                message,
            },
        },
        Request::StackSnapshot { max_frames } => match stack_snapshot(max_frames) {
            Ok(stacks) => Response::Stacks(stacks),
            Err(message) => Response::Error {
                code: -32005,
                message,
            },
        },
        // The payload reports the process it runs in; the host matches that number
        // against the session before it binds a channel (and any write) to it.
        Request::Identify => Response::Identity {
            pid: std::process::id(),
        },
    }
}

/// 本载荷在握手里声明的能力集：只读基线 + 本平台的额外项 + 声明表挣来的钩子能力。
///
/// 两个平台差异只在 [`platform_extras`]——Windows 载荷额外声明 `StackSnapshot`（自抓服务线程栈），
/// Linux 载荷没有该实现、不声明。能力表必须诚实，宿主据 [`kotama_proto::Handshake::supports`]
/// 决定发不发；钩子体与平台无关，照常声明。
fn capabilities() -> Vec<kotama_proto::Capability> {
    declared_capabilities(platform_extras(), &HOOK_TABLE)
}

/// 本平台在只读基线之外额外声明的能力。
///
/// 平台差异只经这一个 `cfg` 函数进入能力表：分支的「参数」因此落在 `cfg` 块里，
/// 由编译期选择——在任何宿主上，错误的那个分支都**不可达**，而不是「可达但没人测」。
#[cfg(target_os = "windows")]
fn platform_extras() -> &'static [kotama_proto::Capability] {
    &[
        kotama_proto::Capability::StackSnapshot,
        kotama_proto::Capability::Identify,
    ]
}

/// 见 [`platform_extras`] 的平台说明：Linux 载荷没有自抓栈的实现，不声明。
#[cfg(target_os = "linux")]
fn platform_extras() -> &'static [kotama_proto::Capability] {
    #[cfg(target_arch = "x86_64")]
    {
        &[
            kotama_proto::Capability::AllocExec,
            kotama_proto::Capability::Hook,
            kotama_proto::Capability::Identify,
        ]
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        &[
            kotama_proto::Capability::AllocExec,
            kotama_proto::Capability::Identify,
        ]
    }
}

/// `mmap` 一块 `PROT_READ | PROT_WRITE | PROT_EXEC` 内存，落在 `near` 的 rel32 范围内。
///
/// trampoline 要从目标函数跳过来再跳回去，超范围 `plan` 就报 `OutOfRange`。`mmap` 的
/// `addr` 只当建议：普通 `MAP_PRIVATE` 请求下内核会完全无视它，把页放到 rel32 之外
/// （本机实测距离随 `near` 而变，从 GiB 到 TiB 量级都有）。所以这里从 `near` 向外按页
/// 扫描，用 `MAP_FIXED_NOREPLACE` 找第一块空位——命中已映射区域时内核回 `EEXIST`，
/// **不覆盖任何东西**。
///
/// 扫描窗口是 `near` 两侧各 `MAX_PROBES − 1` 页（约 ±64 MiB），**小于** rel32 上限
/// （±2 GiB）：更远处的空位本实现不会去找。逐页探测把窗口限制在这个量级，病态布局
/// 因此快速失败而不是扫两个 GiB。
///
/// 前提：4 KiB 页、64 位指针、Linux 4.17+（`MAP_FIXED_NOREPLACE`）。没有回收原语——
/// 每次调用占一页，生命周期与进程同长。
///
/// # Errors
/// `size` 不在 1..=4096，或窗口内没有空位（`mmap` 的其它 errno 原样上报）。
#[cfg(target_os = "linux")]
fn alloc_exec(size: u32, near: u64) -> Result<u64, String> {
    let length = page_round(size)?;
    // The hard bound is rel32; the scan itself only walks ±(MAX_PROBES − 1) pages of it.
    const WINDOW: u64 = 0x8000_0000 - 0x1000;
    const MAX_PROBES: u64 = 0x4000;
    let base = near & !0xfffu64;
    let mut last: Option<String> = None;
    for step in 0..MAX_PROBES {
        let offset = step * 0x1000;
        // mutate: M13 (the allocator ignores the near hint)
        for candidate in [base.wrapping_add(offset), base.wrapping_sub(offset)] {
            let distance = candidate.abs_diff(near);
            if distance > WINDOW || candidate < 0x1000 {
                continue;
            }
            // SAFETY: `MAP_FIXED_NOREPLACE` never overwrites; `candidate` is page-aligned
            // and non-null; `length` is a validated page multiple.
            let address = unsafe {
                libc::mmap(
                    candidate as *mut libc::c_void,
                    length,
                    libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if address != libc::MAP_FAILED {
                return Ok(address as u64);
            }
            let error = std::io::Error::last_os_error();
            // These three mean "this page is not available, try the next one":
            // `EEXIST` when something is already mapped there, `ENOMEM` when the
            // candidate walked off the end of the address space (the upward branch
            // does that when `near` sits near the top), and `EPERM` when it fell into
            // the hole below `mmap_min_addr` (the downward branch does that near the
            // bottom). Any of them treated as fatal stops the scan before the other
            // direction runs.
            match error.raw_os_error() {
                // mutate: M15 (only EEXIST keeps the scan going)
                Some(libc::EEXIST) | Some(libc::ENOMEM) | Some(libc::EPERM) => {
                    last = Some(format!("{candidate:#x}: {error}"));
                }
                _ => return Err(format!("mmap near {near:#x}: {error}")),
            }
        }
    }
    Err(format!(
        "no free page within {MAX_PROBES} pages of {near:#x} (last: {})",
        last.as_deref().unwrap_or("nothing tried")
    ))
}

/// 校验并把请求归一成一页。
///
/// 一条 trampoline 只有几十字节，所以 `size` 只用于把关：`1` 与 `4096` 都映射一整页，
/// 更小的页粒度在这台架上不存在，更大的请求是调用方错误（4 GiB 请求不该变成
/// 4 GiB 映射）。
///
/// mutate: M14 (an oversized request is not refused).
#[cfg(target_os = "linux")]
fn page_round(size: u32) -> Result<usize, String> {
    if size == 0 || size > 0x1000 {
        return Err(format!("AllocExec size {size} is outside 1..=4096"));
    }
    Ok(0x1000)
}

/// 非 Linux 台架：这块内存由宿主端的 `alloc_remote` 提供（Windows 已实现），载荷不分配。
#[cfg(not(target_os = "linux"))]
fn alloc_exec(_size: u32, _near: u64) -> Result<u64, String> {
    Err("the payload allocates executable memory on Linux only".into())
}

/// A payload's capability set as a pure function of its platform's extras and its table.
///
/// There is one arm and it calls this with [`platform_extras`]; the platform difference
/// lives in that `cfg` function and nowhere else. What a Linux host cannot observe is
/// an edit to the *Windows* extras — that arm is not compiled here — and the Windows
/// bench's one assertion covers it; everything else is observable from either host.
fn declared_capabilities<R>(
    platform_extras: &[kotama_proto::Capability],
    table: &[HookEntry<R>],
) -> Vec<kotama_proto::Capability> {
    let mut capabilities = kotama_proto::READ_ONLY_CAPABILITIES.to_vec();
    capabilities.extend_from_slice(platform_extras);
    capabilities.extend(hook_capabilities(table));
    capabilities
}

/// A table declares `InstallHook` if and only if it has a row: an empty table has
/// nothing to install, so it promises nothing. The rule takes the table so both halves
/// can be tested — `HOOK_TABLE` has a row, and a rule read only from it could never
/// show what an empty one does.
fn hook_capabilities<R>(table: &[HookEntry<R>]) -> Vec<kotama_proto::Capability> {
    if table.is_empty() {
        Vec::new()
    } else {
        vec![kotama_proto::Capability::InstallHook]
    }
}

#[cfg(target_os = "windows")]
fn stack_snapshot(max_frames: u32) -> Result<Vec<kotama_proto::ThreadStack>, String> {
    windows_agent::capture_thread_stack(max_frames)
}

/// 没有自抓能力的平台如实拒绝（而不是假装成功）。
#[cfg(target_os = "linux")]
fn stack_snapshot(_max_frames: u32) -> Result<Vec<kotama_proto::ThreadStack>, String> {
    Err("stack snapshot is a windows payload capability; this payload does not declare it".into())
}

/// 单帧上限；peer 给的 u32 不能触发无界分配（与宿主侧一致）。
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// 单次 ReadMemory 上限；请求长度本身来自 peer，不能直接用于分配。
const MAX_READ_LEN: u32 = 64 * 1024 * 1024;

/// 传输帧（4 字节 LE 长度前缀 + msgpack；与宿主侧共用语义）。
pub(crate) fn send_frame<S>(stream: &mut S, frame: &Frame) -> Result<(), std::io::Error>
where
    S: Write,
{
    let bytes = kotama_proto::encode(frame).map_err(|e| std::io::Error::other(e.to_string()))?;
    if bytes.len() > MAX_FRAME_LEN {
        return Err(std::io::Error::other("frame too large"));
    }
    stream.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stream.write_all(&bytes)
}

pub(crate) fn recv_frame<S>(stream: &mut S) -> Option<Frame>
where
    S: Read,
{
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).ok()?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_FRAME_LEN {
        return None;
    }
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes).ok()?;
    kotama_proto::decode(&bytes).ok()
}

// ---- 平台内存/模块原语 ----

#[cfg(target_os = "linux")]
fn list_modules() -> Result<Vec<kotama_proto::ModuleInfo>, String> {
    let maps = std::fs::read_to_string("/proc/self/maps").map_err(|e| e.to_string())?;
    let mut elf: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
    for line in maps.lines() {
        let mut parts = line.splitn(2, ' ');
        let Some(range) = parts.next() else { continue };
        let Some((Some(start), Some(end))) = range.split_once('-').map(|(s, e)| {
            (
                u64::from_str_radix(s, 16).ok(),
                u64::from_str_radix(e, 16).ok(),
            )
        }) else {
            continue;
        };
        let rest = parts.next().unwrap_or_default();
        let mut fields = rest.split_whitespace();
        let perms = fields.next().unwrap_or_default();
        let _offset = fields.next();
        let path = fields.nth(2).unwrap_or("");
        if path.is_empty() || !perms.as_bytes().contains(&b'x') {
            continue;
        }
        let slot = elf.entry(path.to_string()).or_insert((start, end));
        slot.0 = slot.0.min(start);
        slot.1 = slot.1.max(end);
    }
    Ok(elf
        .into_iter()
        .map(|(path, (base, end))| kotama_proto::ModuleInfo {
            base,
            size: end.saturating_sub(base),
            kind: kotama_proto::ModuleKind::Elf,
            path,
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn read_self(address: u64, length: u32) -> Result<Vec<u8>, String> {
    if length > MAX_READ_LEN {
        return Err(format!("read length {length} exceeds limit {MAX_READ_LEN}"));
    }
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::open("/proc/self/mem").map_err(|e| e.to_string())?;
    let mut buffer = vec![0u8; length as usize];
    file.read_exact_at(&mut buffer, address)
        .map_err(|e| e.to_string())?;
    Ok(buffer)
}

#[cfg(target_os = "windows")]
fn list_modules() -> Result<Vec<kotama_proto::ModuleInfo>, String> {
    // windows v1：主映像一条（GetModuleHandleW(NULL)）——枚举整表需要 PEB/toolhelp，
    // 随 windows 轮次补齐；能力上报保持诚实（见 dispatch 注释与 manifest）。
    // SAFETY: 空指针 = 主映像句柄；返回值判零。
    let module =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) };
    let base = module as u64;
    if base == 0 {
        return Err("GetModuleHandleW(NULL) failed".into());
    }
    Ok(vec![kotama_proto::ModuleInfo {
        base,
        size: 0,
        kind: if running_under_wine() {
            kotama_proto::ModuleKind::WinePe
        } else {
            kotama_proto::ModuleKind::NativePe
        },
        path: String::new(),
    }])
}

#[cfg(target_os = "windows")]
fn running_under_wine() -> bool {
    // wine 在 ntdll 暴露 wine_get_version；原生 Windows 没有该导出。这里只用于
    // 如实标记模块容器，不参与检测规避或能力开关。
    let ntdll_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
    // SAFETY: 两个名称均为 NUL 结尾；句柄只在成功时传给 GetProcAddress。
    unsafe {
        let ntdll =
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(ntdll_name.as_ptr());
        !ntdll.is_null()
            && windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                ntdll,
                c"wine_get_version".as_ptr().cast(),
            )
            .is_some()
    }
}

#[cfg(target_os = "windows")]
fn read_self(address: u64, length: u32) -> Result<Vec<u8>, String> {
    if length > MAX_READ_LEN {
        return Err(format!("read length {length} exceeds limit {MAX_READ_LEN}"));
    }
    // SAFETY: ReadProcessMemory 读自身句柄、目标缓冲长度匹配；返回值判定覆盖。
    unsafe {
        let current = windows_sys::Win32::System::Threading::GetCurrentProcess();
        let mut buffer = vec![0u8; length as usize];
        let mut read = 0usize;
        let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            current,
            address as *const core::ffi::c_void,
            buffer.as_mut_ptr().cast(),
            length as usize,
            &mut read,
        );
        if ok == 0 || read != length as usize {
            return Err(format!("ReadProcessMemory at {address:#x} failed"));
        }
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The install lane, end to end on this side of the wire: a host names a body,
    /// the payload answers with an address, and that address is the body.
    ///
    /// mutate: dispatch-returns-zero (answering `entry: 0` keeps every type happy and
    /// sends the host to the null page).
    #[test]
    fn a_named_hook_body_resolves_to_its_entry() {
        let Response::HookBody { entry } = dispatch(Request::InstallHook {
            body: "double-the-tick".into(),
        }) else {
            panic!("a declared body must resolve, not error");
        };
        assert_ne!(entry, 0);
        assert_eq!(entry, HOOK_TABLE[0].body.entry_address());
        assert!(capabilities().contains(&kotama_proto::Capability::InstallHook));

        // And it is the body, not merely a number: called through the address as the
        // target would call it, it doubles the tick into the slot.
        // SAFETY: `entry` is `HOOK_TABLE[0].body.entry_address()`, produced from the
        // `fn(HookSlot) -> u64` the table holds, and the function is static.
        let body = unsafe { std::mem::transmute::<u64, fn(HookSlot) -> u64>(entry) };
        let mut out = 0u64;
        assert_eq!(
            body(HookSlot {
                out: &mut out,
                tick: 21
            }),
            42
        );
        assert_eq!(out, 42);
    }

    /// A body this payload does not declare is an error naming the request — never a
    /// fallback row, never silence.
    #[test]
    fn an_unknown_hook_body_is_refused_by_name() {
        // The empty name too: it is the one an exact-match resolver can quietly answer
        // with its first row while looking exact on every other probe.
        let empty = dispatch(Request::InstallHook {
            body: String::new(),
        });
        let text = format!("{empty:?}");
        assert!(text.contains("-32006"), "an empty name is refused: {text}");
        let reply = dispatch(Request::InstallHook {
            body: "format-the-disk".into(),
        });
        let text = format!("{reply:?}");
        assert!(text.contains("-32006"), "{text}");
        assert!(
            text.contains("format-the-disk"),
            "the error names what was asked: {text}"
        );
    }

    /// The capability follows the table in both directions. A table with a row
    /// declares `InstallHook`; a table with none declares nothing, so a host never
    /// sends the request to a payload that cannot answer it. The second half is the one
    /// that matters, and the one a rule read only from `HOOK_TABLE` could not show: a
    /// mutant that declared the capability unconditionally stayed green until this
    /// test asserted on an empty table by name.
    ///
    /// mutate: capability-declared-whatever-the-table (dropping the `is_empty` branch
    /// fails `an empty table declares nothing`).
    #[test]
    fn the_capability_follows_the_table_in_both_directions() {
        let empty: [HookEntry<u64>; 0] = [];
        assert!(
            hook_capabilities(&empty).is_empty(),
            "an empty table declares nothing"
        );
        assert!(HookEntry::find(&empty, "double-the-tick").is_none());
        assert_eq!(
            hook_capabilities(&HOOK_TABLE),
            vec![kotama_proto::Capability::InstallHook],
            "a table with a row declares the capability"
        );
    }

    /// The speed-clock bodies resolve through the same hook request and the Hook
    /// capability is declared; an invalid scale factor is refused without touching state.
    #[test]
    fn the_speed_hook_bodies_resolve_and_scale_clock_is_gated() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            for name in ["scale-clock-gettime", "scale-gettimeofday", "scale-time"] {
                match dispatch(Request::InstallHook { body: name.into() }) {
                    Response::HookBody { entry } => assert_ne!(entry, 0, "{name}"),
                    other => panic!("{name}: {other:?}"),
                }
            }
            assert!(capabilities().contains(&kotama_proto::Capability::Hook));
            match dispatch(Request::ScaleClock { factor_bits: 0 }) {
                Response::Error { code, message } => {
                    assert_eq!(code, -32008);
                    assert!(message.contains("positive and finite"), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            assert!(!capabilities().contains(&kotama_proto::Capability::Hook));
            match dispatch(Request::ScaleClock { factor_bits: 0 }) {
                Response::Error { code, .. } => assert_eq!(code, -32008),
                other => panic!("{other:?}"),
            }
        }
    }

    /// What a payload declares, as a pure function of its extras and its table — and
    /// the arm this host compiles is exactly that.
    ///
    /// A cap-round mutant deleted the Windows arm's hook line and every test on this
    /// Linux host stayed green: the arm was `cfg`-compiled away here. The arms hold one
    /// call now and their difference lives in `platform_extras`, a `cfg` function — so
    /// there is no line inside an arm to delete, and a host that edits the *other*
    /// platform's extras cannot compile that edit into the arm it tests. What remains
    /// unobservable here is only the Windows extras themselves; that is the one thing
    /// the Windows bench has to confirm, and it is one assertion there.
    ///
    /// mutate: windows-extras-lost (the Windows shape loses `StackSnapshot` and the
    /// shape assertion fails); mutate: hook-line-dropped (both shapes lose `InstallHook`).
    #[test]
    fn both_platforms_declare_the_hook_capability() {
        // The shape for each platform's extras, from the one function. Linux's extra
        // is AllocExec (the payload mmaps trampoline memory; the host has no remote
        // mmap); Windows's is StackSnapshot (its trampolines come from the host's
        // `alloc_remote`).
        let linux_extras: &[kotama_proto::Capability] =
            if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                &[
                    kotama_proto::Capability::AllocExec,
                    kotama_proto::Capability::Hook,
                    kotama_proto::Capability::Identify,
                ]
            } else {
                &[
                    kotama_proto::Capability::AllocExec,
                    kotama_proto::Capability::Identify,
                ]
            };
        let linux = declared_capabilities(linux_extras, &HOOK_TABLE);
        let windows = declared_capabilities(
            &[
                kotama_proto::Capability::StackSnapshot,
                kotama_proto::Capability::Identify,
            ],
            &HOOK_TABLE,
        );
        for (name, set) in [("linux", &linux), ("windows", &windows)] {
            assert!(
                set.contains(&kotama_proto::Capability::InstallHook),
                "{name} must declare install-hook"
            );
            assert!(set.contains(&kotama_proto::Capability::ListModules));
        }
        assert!(windows.contains(&kotama_proto::Capability::StackSnapshot));
        assert!(!linux.contains(&kotama_proto::Capability::StackSnapshot));
        // And in order: read-only baseline, then the platform's extras, then the hook.
        // Nothing else pinned it — a reversed set passed every `contains` — and a host
        // reading the handshake top to bottom should see the baseline first.
        let mut expected_linux = vec![
            kotama_proto::Capability::ListModules,
            kotama_proto::Capability::ReadMemory,
            kotama_proto::Capability::AllocExec,
        ];
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            expected_linux.push(kotama_proto::Capability::Hook);
        }
        expected_linux.push(kotama_proto::Capability::Identify);
        expected_linux.push(kotama_proto::Capability::InstallHook);
        assert_eq!(linux, expected_linux);
        // The platform's own extra, and only its own.
        assert!(linux.contains(&kotama_proto::Capability::AllocExec));
        assert!(!windows.contains(&kotama_proto::Capability::AllocExec));
        assert_eq!(
            windows,
            [
                kotama_proto::Capability::ListModules,
                kotama_proto::Capability::ReadMemory,
                kotama_proto::Capability::StackSnapshot,
                kotama_proto::Capability::Identify,
                kotama_proto::Capability::InstallHook,
            ]
        );
        // And the arm this host compiles agrees with the function, with this host's
        // extras — whatever those are.
        assert_eq!(
            capabilities(),
            declared_capabilities(platform_extras(), &HOOK_TABLE)
        );
        assert!(capabilities().contains(&kotama_proto::Capability::InstallHook));
        // Comparing the arm to the function fed with the same extras is a tautology for
        // the extras themselves, so this host's extras are pinned by name as well.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(
            platform_extras(),
            &[
                kotama_proto::Capability::AllocExec,
                kotama_proto::Capability::Hook,
                kotama_proto::Capability::Identify,
            ],
            "the Linux x86_64 payload declares AllocExec, Hook for the speed-clock bodies and Identify"
        );
        #[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
        assert_eq!(
            platform_extras(),
            &[
                kotama_proto::Capability::AllocExec,
                kotama_proto::Capability::Identify,
            ],
            "non-x86_64 Linux has no speed-clock bodies, so only AllocExec plus Identify"
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            platform_extras(),
            &[
                kotama_proto::Capability::StackSnapshot,
                kotama_proto::Capability::Identify,
            ],
            "the Windows payload declares StackSnapshot and Identify on top"
        );
        // An empty table declares no hook on either platform.
        let empty: [HookEntry<u64>; 0] = [];
        assert!(!declared_capabilities(
            &[
                kotama_proto::Capability::StackSnapshot,
                kotama_proto::Capability::Identify,
            ],
            &empty,
        )
        .contains(&kotama_proto::Capability::InstallHook));
    }

    /// Install is not a read-only capability: it is declared only because this payload
    /// has a body to install. The read-only baseline stays what it was.
    #[test]
    fn install_hook_is_not_in_the_read_only_baseline() {
        assert!(
            !kotama_proto::READ_ONLY_CAPABILITIES.contains(&kotama_proto::Capability::InstallHook)
        );
    }

    /// `AllocExec` 给出的内存必须在 `near` 的 rel32 范围内（±2 GiB），否则 trampoline
    /// 跳不回目标函数；且它要真能执行——写一条 `ret` 进去并调用它。
    ///
    /// mutate: M13 (the allocator ignores the near hint).
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_lands_within_rel32_and_is_executable() {
        // This test's own code is a fine stand-in for a target function.
        let near = alloc_exec as *const () as u64;
        let Response::ExecMemory { address } = dispatch(Request::AllocExec { size: 16, near })
        else {
            panic!("AllocExec must succeed on Linux");
        };
        let distance = address.abs_diff(near);
        assert!(
            distance < 0x8000_0000,
            "trampoline memory must be within rel32 of the target: {distance:#x}"
        );
        // Executable: write `c3` (ret) and call it through a function pointer.
        // SAFETY: the page is PROT_READ|PROT_WRITE|PROT_EXEC and freshly ours.
        unsafe {
            std::ptr::write(address as *mut u8, 0xc3);
            let ret: extern "C" fn() = std::mem::transmute(address as usize);
            ret();
        }
    }

    /// 超过一页的请求是调用方的错误（一条 trampoline 只有几十字节），点名拒绝，
    /// 不是去映射 4 GiB。
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_refuses_an_oversized_request() {
        let response = dispatch(Request::AllocExec {
            size: u32::MAX,
            near: 0,
        });
        let Response::Error { code, message } = response else {
            panic!("a 4 GiB request must be refused, not mapped");
        };
        assert_eq!(code, -32007);
        // Naming the size is the point: "no free page" would report the same error
        // code after a scan, and a caller could not tell a bad request from a full
        // address space.
        assert!(
            message.contains("size"),
            "the refusal must name the size: {message}"
        );
    }

    /// `near` 贴近地址空间顶端时，向上探测会撞 `ENOMEM`（实测最顶页回 12）；那不该
    /// 终止扫描——向下还有一整片空间。把 `ENOMEM` 当致命会让这类目标永远拿不到页。
    ///
    /// mutate: M15 only EEXIST keeps the scan going.
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_keeps_scanning_when_the_upward_probe_leaves_the_address_space() {
        let near = 0x7fff_ffff_f000u64;
        let Response::ExecMemory { address } = dispatch(Request::AllocExec { size: 64, near })
        else {
            panic!("a target near the top of the address space must still get a page");
        };
        assert!(address.abs_diff(near) < 0x8000_0000, "{address:#x}");
        assert!(
            address < near,
            "the page must come from below: {address:#x}"
        );
    }

    /// `near` 落到 `mmap_min_addr` 以下（默认 64 KiB）：向下探测会撞 `EPERM`，向上
    /// 还有空间。把 `EPERM` 当致命会让低地址目标拿不到页。
    ///
    /// mutate: M15 (only EEXIST keeps the scan going).
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_keeps_scanning_when_the_downward_probe_hits_the_minimum_address() {
        let near = 0x8000u64; // below mmap_min_addr: every downward probe is EPERM
        let Response::ExecMemory { address } = dispatch(Request::AllocExec { size: 64, near })
        else {
            panic!("a target below mmap_min_addr must still get a page above it");
        };
        assert!(
            address > near,
            "the page must come from above: {address:#x}"
        );
        assert!(address.abs_diff(near) < 0x8000_0000);
    }

    /// 已经占住的页不能选：`near` 正好落在我们刚拿到的那一页上时，答案必须是**另一页**。
    ///（向下探测本身由 `alloc_exec_keeps_scanning_when_the_upward_probe_leaves_the_address_space`
    /// 钉住——那条要求答案落在 `near` 下方。）
    ///
    /// mutate: M13 (the allocator ignores the near hint).
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_never_returns_a_page_it_already_took() {
        let Response::ExecMemory { address: taken } =
            dispatch(Request::AllocExec { size: 64, near: 0 })
        else {
            panic!("first allocation");
        };
        // Ask again *at* the page we just took: it is occupied, so the answer has to
        // be some other page. (That the scan then walks *down* is pinned by
        // `alloc_exec_keeps_scanning_when_the_upward_probe_leaves_the_address_space`.)
        let Response::ExecMemory { address } = dispatch(Request::AllocExec {
            size: 64,
            near: taken,
        }) else {
            panic!("second allocation");
        };
        assert_ne!(address, taken, "the taken page must not come back");
        assert!(address.abs_diff(taken) < 0x8000_0000);
    }

    /// `size` 的上下界都钉住：一整页可以，零与超过一页拒绝。
    ///
    /// mutate: M14 (an oversized request is not refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn alloc_exec_accepts_one_page_and_refuses_zero() {
        assert!(matches!(
            dispatch(Request::AllocExec {
                size: 4096,
                near: 0
            }),
            Response::ExecMemory { .. }
        ));
        assert!(matches!(
            dispatch(Request::AllocExec { size: 0, near: 0 }),
            Response::Error { code: -32007, .. }
        ));
    }
}
