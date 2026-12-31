//! 活体会话的 wire 协议：msgpack 帧 + 握手 + 能力位图。
//!
//! 四种调用形态（CLI 会话 / 库 / 服务面 / 远程节点）共用这一套帧——不存在
//! 「CLI 一套、RPC 一套、远程又一套」（设计案 §3 地基三）。
//!
//! 版本与兼容：**加法**变更（`Request` / `Response` 加变体、`Capability` 加值）**不**递增
//! `PROTO_VERSION`——能力表就是它的兼容机制：载荷只声明自己能应答的，宿主只发对端声明过的
//! （[`Handshake::supports`]）。变体在线上按**名字**编码（不是序号），所以加法与既有变体的
//! 位置无关：旧端认不出名字就报错，不会把别的请求读成新变体。新宿主要问旧载荷时仍靠
//! 能力表避免发错方法——真发过去，C agent 回错误、Rust 载荷会断连，两种都不算「乱执行」。
//! `PROTO_VERSION` 只在**结构不兼容**时递增（字段改名/改型、帧格式变、语义反转），握手不匹配一律拒绝。
//! 两者不能混：C agent 与各语言载荷各自硬编码这个数字，递增一次就拒连所有未同步的载荷。
//!
//! 帧格式：裸 msgpack 编码的 [`Frame`]；长度前缀帧（4 字节 LE）在传输层（管道 /
//! socket）包一层，本 crate 只管单帧编解码。

use serde::Deserialize;
use serde::Serialize;

mod session;
mod transport;
pub use session::{Grant, SessionRef, TargetError, TargetRef};
pub use transport::{payload_socket_fallback, payload_socket_file, payload_socket_path};

/// 协议版本（只在**结构不兼容**变更时递增；加法变体靠能力表兼容，见 crate 文档。握手不匹配 = 拒绝，无回退）。
pub const PROTO_VERSION: u16 = 3;

/// 一个会话端点声明的能力。写类能力（写内存 / 冻结 / 注入）在 P3 随门禁引入，
/// 这里先占只读集合，让握手形状稳定下来。
///
/// 线上名字与 [`Capability::as_str`] 是同一套（kebab-case）；每个变体同时接受它出货时的
/// PascalCase 拼写（`#[serde(alias)]`）——Windows C agent 硬编码的是那一个，握手里
/// 发的 `"ListModules"` 必须仍然解得开。两种拼写都认，新代码用 kebab。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// 枚举目标进程里的模块。
    #[serde(alias = "ListModules")]
    ListModules,
    /// 读目标进程内存。
    #[serde(alias = "ReadMemory")]
    ReadMemory,
    /// 写目标进程内存（P3 起入表；默认不授）。
    #[serde(alias = "WriteMemory")]
    WriteMemory,
    /// 冻结一个值（P3 起入表；默认不授）。
    #[serde(alias = "Freeze")]
    Freeze,
    /// 自抓当前线程的栈帧（载荷内 `RtlCaptureStackBackTrace`；加法能力，默认只授 Windows 载荷）。
    #[serde(alias = "StackSnapshot")]
    StackSnapshot,
    /// 提供一个已声明的钩子体的入口地址（载荷内的 Rust 函数；载荷不写目标内存，
    /// 跳转仍由宿主经 capability 门禁安装）。只在载荷带着非空声明表时声明。
    #[serde(alias = "InstallHook")]
    InstallHook,
    /// 把载荷注入目标进程（宿主端能力；默认不授）。与 [`Capability::InstallHook`]
    /// 不是一件事：`InstallHook` 是**载荷**声明「我有一个钩子体入口」，`Inject` 是
    /// **会话**被授权「可以把载荷送进目标」。前者是给什么，后者是准做什么。
    ///
    /// 宿主侧唯一的授权入口是 `kotama-host` 的 `with_injection`——它**只在 Windows
    /// 上存在**（`#[cfg(target_os = "windows")]`），且它打开的句柄同时带写与分配
    /// 权限：今天授予 `Inject` 的会话在 host 层也能写、能冻结、能装 hook。`Grant`
    /// 把能力分项记，host 的门禁按句柄记，两者**不是**一一对应——接服务面时要以
    /// 注册表为准，不能从「有 `Inject`」推出「只有 `Inject`」。缺了这一项，注入就是
    /// 一门账外能力：只看 `Grant` 判授权的服务面会把它漏掉。
    ///
    /// `Inject` **不会出现在 [`Handshake`]** 里：载荷不声明它（载荷声明的是自己能
    /// 应答什么），宿主的 Hello 也只发只读集。所以 `handshake.supports(Inject)` 恒为
    /// false，判据只有 [`Grant::has`]。
    #[serde(alias = "Inject")]
    Inject,
    /// 在目标进程里分配一块靠近给定地址的可执行内存（载荷内 `mmap`；
    /// 跳转仍由宿主经 capability 门禁安装）。trampoline 需要住在目标函数
    /// 的 rel32 范围内，而载荷 `.so` 自己的段不可写。
    #[serde(alias = "AllocExec")]
    AllocExec,
    /// 停住目标线程来观察它（PTRACE_ATTACH / Windows 的挂起线程）：栈帧抓取只读，
    /// INT3 计数还要把一个字节换成 `0xCC` 再换回——净效果是只读，但目标的线程会停。所以它**不在**
    /// [`READ_ONLY_CAPABILITIES`] 里：只读会话能读目标，但不能让它停下（2026-12-23
    /// 裁决 A）。要 `live_stacks` / `live_trace` 就显式授予这一项。
    #[serde(alias = "Trace")]
    Trace,
    /// 安装时钟/API 钩子（变速读组）：写类能力，默认不注册；载荷在提供 C ABI 变速体时
    /// 在握手里声明它，宿主还要在授予里带上它才会调用。
    #[serde(alias = "Hook")]
    Hook,
    /// 回答「你是谁」：载荷在 [`Request::Identify`] 下报告自己的进程号（加法能力）。
    /// 宿主在把手上的载荷流与一个目标会话绑定之前问一次，对不上就拒绝——流与目标
    /// 错配时写内存会写进别的进程。旧载荷不声明它，宿主因此不发这个请求。
    #[serde(alias = "Identify")]
    Identify,
}

impl Capability {
    /// 全部能力的声明顺序表。
    ///
    /// 加变体时这张表也跟着加——按 `as_str` 解析能力名的面（如 `kotama-server`）靠它
    /// 与枚举同步，而不是各自维护一份名单。
    pub const ALL: &'static [Capability] = &[
        Self::ListModules,
        Self::ReadMemory,
        Self::WriteMemory,
        Self::Freeze,
        Self::StackSnapshot,
        Self::InstallHook,
        Self::Inject,
        Self::AllocExec,
        Self::Trace,
        Self::Hook,
        Self::Identify,
    ];
}

impl Capability {
    /// manifest / CLI 共用的稳定短名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ListModules => "list-modules",
            Self::ReadMemory => "read-memory",
            Self::WriteMemory => "write-memory",
            Self::Freeze => "freeze",
            Self::StackSnapshot => "stack-snapshot",
            Self::InstallHook => "install-hook",
            Self::AllocExec => "alloc-exec",
            // mutate: M2 (inject named as install-hook)
            Self::Inject => "inject",
            Self::Trace => "trace",
            Self::Hook => "hook",
            Self::Identify => "identify",
        }
    }
}

/// 当前载荷与 manifest 共同声明的只读能力集；写 / 冻结 / 注入必须走显式门禁，不在此列。
// mutate: M1 (inject in read-only)
pub const READ_ONLY_CAPABILITIES: &[Capability] =
    &[Capability::ListModules, Capability::ReadMemory];

/// 握手载荷。
///
/// [`Handshake::supports`] 是宿主侧唯一的「能不能发」判据：能力没声明就不发，
/// 避免把旧载荷（C agent）推给不认识的方法。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct Handshake {
    /// 对端协议版本。
    pub proto_version: u16,
    /// 对端链接的载荷 ABI（恒等 [`kotama::ABI_VERSION`]）。
    pub abi_version: u16,
    /// 对端能力集合。
    pub capabilities: Vec<Capability>,
}

impl Handshake {
    /// 能力是否已声明（宿主据此决定「发不发」，而不是先发后猜）。
    #[must_use]
    pub fn supports(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// 载荷内自抓的一帧栈（载荷视角）。
///
/// 模块以**加载基址**标识而不是路径：载荷侧 `GetModuleHandleExW(FROM_ADDRESS)`
/// 只能拿到基址，宿主再用自己的 Toolhelp 模块表把基址映射回路径。确定性比较用
/// `module_base + module_rva`，`address` 只作诊断。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct StackFrame {
    /// 帧的绝对地址（载荷视角的 VA）。
    pub address: u64,
    /// 帧所属模块的加载基址；0 = 不属于任何已知模块。
    pub module_base: u64,
    /// 模块内偏移（`address - module_base`；`module_base` 为 0 时也是 0）。
    pub module_rva: u64,
    /// 符号名（空串 = 未符号化；载荷内不初始化 dbghelp，符号化留给宿主）。
    pub symbol: String,
    /// 符号内偏移（未符号化时为 0）。
    pub displacement: u64,
}

/// 一个线程的自抓栈（帧序 = 由内向外）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct ThreadStack {
    /// 线程 ID（载荷视角的 `GetCurrentThreadId`）。
    pub thread_id: u32,
    /// 帧列表，由内向外；空 = 抓取失败或线程无帧。
    pub frames: Vec<StackFrame>,
}

/// 一个模块条目（活体）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct ModuleInfo {
    /// 映像在目标进程里的绝对基址。
    pub base: u64,
    /// 映像大小（字节）。
    pub size: u64,
    /// 模块种类。
    pub kind: ModuleKind,
    /// 来源路径（ELF 的映射文件；wine PE 可能为空；原生 PE 为 Win32 全路径）。
    pub path: String,
}

/// 模块种类。
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum ModuleKind {
    /// Linux ELF 映像。
    Elf,
    /// wine 宿主内的 PE 映像（wine 进程就是 Linux 进程，`/proc/<pid>/mem` 直读）。
    WinePe,
    /// 原生 Windows 进程内的 PE 映像（Toolhelp / Win32 活体车道）。
    NativePe,
}

/// 宿主 → 目标侧的请求。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum Request {
    /// 握手（必须是第一帧）。
    Hello(Handshake),
    /// 枚举模块。
    ListModules,
    /// 读一段内存。
    ReadMemory {
        /// 目标进程绝对地址。
        address: u64,
        /// 长度（单帧上限 1 MiB，超出由宿主分片）。
        length: u32,
    },
    /// 写一段内存（需 `WriteMemory` 能力）。
    WriteMemory {
        /// 目标进程绝对地址。
        address: u64,
        /// 内容。
        bytes: Vec<u8>,
    },
    /// 自抓当前（服务）线程的栈（需 `StackSnapshot` 能力）。
    ///
    /// 载荷只抓**它自己**的服务线程：进程内没有「抓别的线程」的授权语义，也不做
    /// `SuspendThread`（那会干扰目标）。没有该能力的载荷（例如 C agent）回
    /// `Response::Error`，宿主不应发送。
    StackSnapshot {
        /// 最多抓取的帧数（载荷按自身实现上限夹取；0 视为默认）。
        max_frames: u32,
    },
    /// 解析一个已声明的钩子体：返回它在载荷内的入口地址（需 `InstallHook` 能力）。
    ///
    /// 载荷只回答「这段钩子代码在哪」，**不**写目标内存：把跳转写进入口仍由宿主的
    /// `Session::install_hook` 完成，与写内存走同一道 capability 门禁。
    InstallHook {
        /// 声明表里的钩子体名。
        body: String,
    },
    /// 在目标进程里分配一块靠近 `near` 的可执行内存（需 `AllocExec` 能力）。
    ///
    /// 一条 trampoline 只有几十字节：`size` 只用于把关，1 与 4096 都映射一整页；
    /// 更小或更大是调用方的错。载荷不回收这些页——生命周期与进程同长。
    AllocExec {
        /// 字节数。只用于把关：1..=4096 都映射一整页，更大是调用方的错。
        size: u32,
        /// 选址提示：想靠近的目标地址。
        near: u64,
    },
    /// 配置载荷里的单一变速率（读组时钟）：`factor_bits` 是 IEEE-754 f64 的位模式。
    /// 载荷同时用单调钟与实时钟取锚点，hook 体按单一变速率换算；需要 `Hook` 能力。
    ScaleClock {
        /// IEEE-754 f64 的位模式（例如 2.0f64.to_bits()）。
        factor_bits: u64,
    },
    /// 问对端它是谁（需 [`Capability::Identify`] 能力）：载荷回答自己的进程号。
    /// 加法变体，不递增 `PROTO_VERSION`——旧载荷不声明该能力，宿主据握手不发。
    Identify,
}

/// 目标侧 → 宿主的应答。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum Response {
    /// 握手确认（回己方版本与能力）。
    HelloAck(Handshake),
    /// 模块列表。
    Modules(Vec<ModuleInfo>),
    /// 内存内容（与请求等长；失败走 [`Response::Error`]）。
    Memory(Vec<u8>),
    /// 写确认（回写长度）。
    Wrote(u32),
    /// 自抓栈快照（每项一个线程，线程按 ID 升序；未声明能力的载荷回 `Error`）。
    Stacks(Vec<ThreadStack>),
    /// 一个已声明的钩子体的入口地址（载荷内绝对地址），及它被调用时会经过的分发器。
    HookBody {
        /// 钩子体在目标进程里的入口地址。
        entry: u64,
    },
    /// 错误。
    Error {
        /// 机器可读错误码（负数）。
        code: i32,
        /// 人读消息。
        message: String,
    },
    /// 分配出的可执行内存（目标进程绝对地址）。分配失败走 [`Response::Error`]。
    ExecMemory {
        /// 基址。
        address: u64,
    },
    /// 变速率已设置（载荷已取锚点）。
    ClockScaled,
    /// 对端身份：载荷所运行的进程号（与它的目标进程相同）。
    Identity {
        /// 载荷自己的进程号。
        pid: u32,
    },
}

/// 单帧：请求或应答。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub enum Frame {
    /// 请求方向。
    Request(Request),
    /// 应答方向。
    Response(Response),
}

/// 编码一帧（msgpack）。
///
/// # Errors
/// 序列化失败（理论不可达——所有类型都是平凡数据）。
pub fn encode(frame: &Frame) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(frame)
}

/// 解码一帧（msgpack）。
///
/// # Errors
/// 字节不是合法帧。
pub fn decode(bytes: &[u8]) -> Result<Frame, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame() -> Frame {
        Frame::Request(Request::Hello(Handshake {
            proto_version: PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: READ_ONLY_CAPABILITIES.to_vec(),
        }))
    }

    #[test]
    fn frame_roundtrip() {
        let bytes = encode(&sample_frame()).unwrap();
        assert_eq!(decode(&bytes).unwrap(), sample_frame());
    }

    /// Both new variants survive the wire with their payload intact. A `#[serde(skip)]`
    /// on either field leaves every suite green unless a test decodes what it encoded:
    /// the request's name would arrive empty and every lookup would fail, and the
    /// reply's address would arrive as zero and the host would jump to the null page.
    ///
    /// mutate: install-hook-body-skipped-on-the-wire (the name arrives empty and the
    /// equality fails); mutate: hook-body-entry-skipped-on-the-wire (likewise).
    #[test]
    fn the_hook_variants_round_trip_with_their_payload() {
        let asked = Frame::Request(Request::InstallHook {
            body: "double-the-tick".into(),
        });
        let bytes = encode(&asked).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), asked);
        let answered = Frame::Response(Response::HookBody { entry: 0x7f00_1000 });
        let bytes = encode(&answered).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), answered);
    }

    /// 变体在线上是**名字**，不是序号：`Request` / `InstallHook` / `Error` 都以字符串出现。
    /// 加法变体因此与位置无关——旧端解码时按名字找，认不出就报错，不会把别的请求
    /// 读成新变体。这条钉住的是「加法安全」的前提，而不是某个枚举的顺序。
    #[test]
    fn the_wire_names_variants_rather_than_numbering_them() {
        let bytes =
            encode(&Frame::Request(Request::InstallHook { body: "x".into() })).expect("encodes");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("Request") && text.contains("InstallHook"),
            "a variant travels by name: {text:?}"
        );
        let bytes = encode(&Frame::Response(Response::Error {
            code: -1,
            message: "m".into(),
        }))
        .expect("encodes");
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("Response") && text.contains("Error"),
            "a variant travels by name: {text:?}"
        );
    }
    /// `AllocExec` / `ExecMemory` 也要原样过线：请求的两个字段与回包的地址都不能被
    /// `#[serde(skip)]` 吞掉，否则宿主要么按 `near=0` 分配（远离目标）、要么拿到 0
    /// 当地址。
    ///
    /// mutate: alloc-exec-near-skipped-on-the-wire; mutate: alloc-exec-size-skipped-on-the-wire;
    /// mutate: exec-memory-address-skipped-on-the-wire.
    #[test]
    fn the_alloc_exec_variants_round_trip_with_their_payload() {
        let asked = Frame::Request(Request::AllocExec {
            size: 64,
            near: 0x7f00_1000,
        });
        let bytes = encode(&asked).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), asked);
        let answered = Frame::Response(Response::ExecMemory {
            address: 0x7f00_2000,
        });
        let bytes = encode(&answered).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), answered);
    }
    /// `ScaleClock` / `ClockScaled` 也要原样过线：factor_bits 的 u64 位模式不能被
    /// 截断/改型（线上名字编码下类型漂移不可见）。
    #[test]
    fn the_scale_clock_variants_round_trip_with_their_payload() {
        let asked = Frame::Request(Request::ScaleClock {
            factor_bits: 2.0f64.to_bits(),
        });
        let bytes = encode(&asked).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), asked);
        let answered = Frame::Response(Response::ClockScaled);
        let bytes = encode(&answered).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), answered);
    }

    /// 已出货的 Windows C agent 在握手里硬编码 PascalCase 能力名；它的真实字节
    /// （msgpack：`81 a8 "Response" 81 a8 "HelloAck" 93 03 01 92 ab "ListModules" aa "ReadMemory"`）
    /// 必须仍然解得开。这条 fixture 是手抄的字节，不是用当前编码器现造的——
    /// 自产自销的往返对线上名漂移全瞎。
    ///
    /// mutate: M12 (the shipped PascalCase spelling is no longer accepted).
    #[test]
    fn the_shipped_c_agent_handshake_still_decodes() {
        let shipped = [
            0x81, 0xa8, b'R', b'e', b's', b'p', b'o', b'n', b's', b'e', // fixmap1 "Response"
            0x81, 0xa8, b'H', b'e', b'l', b'l', b'o', b'A', b'c', b'k', // fixmap1 "HelloAck"
            0x93, 0x03, 0x01, // fixarray3, proto 3, abi 1
            0x92, // fixarray2
            0xab, b'L', b'i', b's', b't', b'M', b'o', b'd', b'u', b'l', b'e', b's', // str11
            0xaa, b'R', b'e', b'a', b'd', b'M', b'e', b'm', b'o', b'r', b'y', // str10
        ];
        let frame = decode(&shipped).expect("the shipped C agent's handshake decodes");
        let Frame::Response(Response::HelloAck(handshake)) = frame else {
            panic!("expected HelloAck, got {frame:?}");
        };
        assert_eq!(handshake.proto_version, PROTO_VERSION);
        assert!(handshake.supports(Capability::ListModules));
        assert!(handshake.supports(Capability::ReadMemory));
        assert!(!handshake.supports(Capability::WriteMemory));
    }
    /// The version is for incompatible changes, not for additive ones: `InstallHook`
    /// was added as a variant and a capability without a bump, and this pins that it
    /// stayed so. A C agent hard-codes this number, so a bump for an addition would
    /// refuse every payload that has not been re-released.
    ///
    /// mutate: version-bumped-for-an-addition (the handshake with a version-3 payload
    /// would refuse, and this test would be the first to say so).
    #[test]
    fn an_additive_variant_does_not_bump_the_version() {
        assert_eq!(
            PROTO_VERSION, 3,
            "the version every shipped C agent hard-codes"
        );
    }

    #[test]
    fn read_only_capability_names_are_stable() {
        let names: Vec<&str> = READ_ONLY_CAPABILITIES
            .iter()
            .map(|capability| capability.as_str())
            .collect();
        assert_eq!(names, ["list-modules", "read-memory"]);
        assert_eq!(Capability::WriteMemory.as_str(), "write-memory");
        assert_eq!(Capability::Freeze.as_str(), "freeze");
        assert_eq!(Capability::StackSnapshot.as_str(), "stack-snapshot");
        assert_eq!(Capability::Inject.as_str(), "inject");
        // The wire name a C agent or a host may be asked for by string; it is not in the
        // read-only set, but it is on the wire and must not drift.
        assert_eq!(Capability::InstallHook.as_str(), "install-hook");
        assert_eq!(Capability::AllocExec.as_str(), "alloc-exec");
        assert_eq!(Capability::Hook.as_str(), "hook");
        assert_eq!(Capability::Identify.as_str(), "identify");
        // Not read-only: stopping the target's threads is its own grant (2026-12-23).
        assert_eq!(Capability::Trace.as_str(), "trace");
    }

    /// 写内存 / 冻结 / 注入三项是红线要求「默认关闭」的能力，一个都不能在只读集里。
    /// 既有测试已钉住 `WriteMemory` / `Freeze` 不在（名字测试会红），这里补的是把它们
    /// 作为**一组**断言：以后再加写类能力，往这个列表里添一行就行，不必再靠别的
    /// 测试间接覆盖。
    ///
    /// mutate: inject-in-read-only (putting `Inject` into `READ_ONLY_CAPABILITIES`
    /// hands every fresh session the right to inject).
    #[test]
    fn write_capabilities_stay_out_of_the_read_only_set() {
        for capability in [
            Capability::WriteMemory,
            Capability::Freeze,
            Capability::Inject,
            Capability::Trace,
            Capability::Hook,
        ] {
            assert!(
                !READ_ONLY_CAPABILITIES.contains(&capability),
                "{} must not be granted by default",
                capability.as_str()
            );
        }
    }

    /// `Inject` 与 `InstallHook` 是两件事：前者是会话被准做什么，后者是载荷能给出什么。
    /// 两个名字不能互相替代——把 `Inject` 的短名写成 `install-hook` 会让握手把「可注入」
    /// 读成「有钩子体」，门禁就错了位。（名字测试已经钉住了 `inject` 这个短名本身；
    /// 这条把「不等于 `install-hook`」单独写出来，是让红线在代码里可读，不是补洞。）
    ///
    /// mutate: inject-named-as-install-hook (`Inject` borrowing `InstallHook`'s name
    /// collapses the two and makes the red line unreadable on the wire).
    #[test]
    fn inject_and_install_hook_are_two_different_names() {
        assert_ne!(
            Capability::Inject.as_str(),
            Capability::InstallHook.as_str()
        );
        assert_ne!(Capability::Inject, Capability::InstallHook);
    }

    #[test]
    fn native_pe_module_roundtrip() {
        let frame = Frame::Response(Response::Modules(vec![ModuleInfo {
            base: 0x140000000,
            size: 0x9000,
            kind: ModuleKind::NativePe,
            path: r"C:\fixtures\spin.exe".into(),
        }]));
        let bytes = encode(&frame).unwrap();
        assert_eq!(decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn stack_snapshot_roundtrip() {
        let request = Frame::Request(Request::StackSnapshot { max_frames: 32 });
        assert_eq!(decode(&encode(&request).unwrap()).unwrap(), request);
        let response = Frame::Response(Response::Stacks(vec![ThreadStack {
            thread_id: 4242,
            frames: vec![
                StackFrame {
                    address: 0x7ff6_1234_5678,
                    module_base: 0x7ff6_1234_0000,
                    module_rva: 0x5678,
                    symbol: String::new(),
                    displacement: 0,
                },
                StackFrame {
                    address: 0x0000_7ffb_0000_1000,
                    module_base: 0,
                    module_rva: 0,
                    symbol: String::new(),
                    displacement: 0,
                },
            ],
        }]));
        assert_eq!(decode(&encode(&response).unwrap()).unwrap(), response);
    }

    #[test]
    fn handshake_supports_reports_declared_capabilities_only() {
        let handshake = Handshake {
            proto_version: PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: vec![Capability::ListModules, Capability::StackSnapshot],
        };
        assert!(handshake.supports(Capability::ListModules));
        assert!(handshake.supports(Capability::StackSnapshot));
        assert!(!handshake.supports(Capability::ReadMemory));
        assert!(!handshake.supports(Capability::WriteMemory));
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"not msgpack frame").is_err());
    }

    #[test]
    fn memory_request_roundtrip() {
        let frame = Frame::Request(Request::ReadMemory {
            address: 0x140001000,
            length: 4096,
        });
        let bytes = encode(&frame).unwrap();
        assert_eq!(decode(&bytes).unwrap(), frame);
    }

    /// `ALL` 与枚举互相钉住：左边逐个点名每个变体（少写一个编译失败），右边断言
    /// 它在表里——删掉表里的一项，这里红，而不是让面上的能力悄悄变成 unknown。
    #[test]
    fn the_all_table_lists_every_variant_exactly_once() {
        let every = [
            Capability::ListModules,
            Capability::ReadMemory,
            Capability::WriteMemory,
            Capability::Freeze,
            Capability::StackSnapshot,
            Capability::InstallHook,
            Capability::Inject,
            Capability::AllocExec,
            Capability::Trace,
            Capability::Hook,
            Capability::Identify,
        ];
        for capability in every {
            assert!(
                Capability::ALL.contains(&capability),
                "{capability:?} is missing from ALL"
            );
        }
        assert_eq!(Capability::ALL.len(), every.len(), "no extra entries");
        let mut names: Vec<&str> = Capability::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Capability::ALL.len(), "no duplicate entries");
    }

    /// 线上名字就是 serde 名：`Grant` 过一遍 JSON 再读回来不变，且每个名字都能被
    /// `as_str` 认回。
    ///
    /// 钉住 `rename_all`：去掉它 serde 名就与线上名分家。
    #[test]
    fn capability_serde_names_are_the_wire_names() {
        for capability in Capability::ALL {
            // The wire bytes are the quoted short name: rmp str is a one-byte prefix
            // then the name, so the name must appear as a suffix.
            let bytes = rmp_serde::to_vec(capability).expect("encodes");
            assert!(
                bytes.ends_with(capability.as_str().as_bytes()),
                "{}",
                String::from_utf8_lossy(&bytes)
            );
            let back: Capability = rmp_serde::from_slice(&bytes).expect("decodes");
            assert_eq!(back, *capability);
        }
        let grant = Grant::read_only().with(Capability::Freeze);
        // Each variant also keeps its PascalCase alias on the wire (older peers name
        // it so); dropping `alias = "Trace"` makes this decode fail.
        let alias = rmp_serde::to_vec("Trace").expect("encodes a str");
        let from_alias: Capability =
            rmp_serde::from_slice(&alias).expect("the PascalCase alias decodes");
        assert_eq!(from_alias, Capability::Trace);
        let back: Grant = rmp_serde::from_slice(&rmp_serde::to_vec(&grant).unwrap()).unwrap();
        assert_eq!(back, grant);
    }
}
