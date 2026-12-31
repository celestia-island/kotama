//! 活体会话宿主：Linux `/proc` 与原生 Windows Win32 共用一份会话 facade。
//!
//! 两条平台车道都只替换进程、模块与内存区域原语：
//! - Linux 读 `/proc/<pid>/mem`、解析 maps，并把 wine 宿主 PE 当一等公民；
//! - Windows 用 `OpenProcess` / `ReadProcessMemory` / Toolhelp / `VirtualQueryEx`，
//!   原生 PE 以 `ModuleKind::NativePe` 诚实上报；
//! - [`ProcessImage`] 在两侧都把整个映像**缓存成一份字节**（上限 64 MiB），因此
//!   `AddressSpace::read` 是纯切片借用，scan/discover/decomp 跑同一条静态管线。
//!
//! 地址约定：RVA = 进程绝对地址 − 映像基址，与静态侧（文件映像归一）同口径——
//! 内容寻址身份因此跨静态/活体成立。写内存、冻结与远程注入仍由
//! `control::Session` 的 capability 门禁显式开放；外部栈回溯见 [`stack`]（Windows：Toolhelp 线程 + StackWalk64 + dbghelp 符号；
//! Linux：`/proc/<pid>/task` + ptrace + rbp 帧指针链），它只做短暂挂起、**不是**冻结机制。
//!
//! Windows 原生车道的传输有两种：命名管道（默认，见 [`pipe`]）与回环 TCP（保留给
//! wine）。两者与 Linux 的 unix socket 共用 [`wire`] 的帧编解码与只读巡检步骤。

pub mod control;
pub mod exports;
#[cfg(target_os = "windows")]
pub mod inject;
#[cfg(target_os = "linux")]
pub mod inject_linux;
#[cfg(target_os = "linux")]
pub mod launch;
/// A loaded ELF image's snapshot. The type is platform-independent (plain
/// data plus the `AddressSpace` it reads from); building one needs the Linux
/// maps view, and every constructor here is gated on it.
pub mod live_elf;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub mod patch;
#[cfg(target_os = "windows")]
pub mod pipe;
pub mod pointer;
#[cfg(target_os = "linux")]
pub mod remote;
pub mod scanner;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod speed;
#[cfg(target_os = "windows")]
pub mod stack;
#[cfg(target_os = "linux")]
pub mod stack_linux;
#[cfg(target_os = "linux")]
pub use stack_linux as stack;
pub mod stack_types;
#[cfg(target_os = "linux")]
pub mod time_census;
#[cfg(target_os = "linux")]
pub mod time_probe;
#[cfg(target_os = "linux")]
pub mod trace;
#[cfg(target_os = "linux")]
pub mod uds;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
pub mod vdso;
#[cfg(target_os = "windows")]
mod windows;
pub mod wire;

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;

pub use kotama::AddressSpace;
pub use kotama::Evidence;
pub use kotama::FunctionEntry;
use kotama::ModuleId;
use kotama::Perms;
use kotama::Segment;
use kotama_image::Arch;
use kotama_image::Container;
use kotama_image::SectionInfo;
use kotama_image::SymbolInfo;
#[cfg(target_os = "linux")]
use kotama_proto::ModuleInfo;
#[cfg(target_os = "linux")]
use kotama_proto::ModuleKind;

/// 缓存整个映像的上限（超出报错——超大映像的分片读取随 P2 后续轮引入）。
pub const MAX_IMAGE_CACHE: u64 = 64 * 1024 * 1024;

/// 宿主侧错误。
#[derive(Debug)]
pub enum HostError {
    /// 进程不存在 / 无权访问。
    Process(String),
    /// `/proc/<pid>/maps` 或 `mem` 读失败。
    Proc(String),
    /// Win32 API 调用失败。
    Win32(String),
    /// PE 头解析失败。
    PeParse(String),
    /// 远程注入前置校验失败或远程线程未按预期完成。
    Inject(String),
    /// 写操作未获授权（capability 门禁；负对照钉的就是它）。
    CapabilityDenied(&'static str),
    /// 能力在本平台没有实现可走——不是未授权：授权了也没有（如非 Windows 上的远程分配）。
    Unsupported(&'static str),
    /// 外部栈回溯失败（线程枚举 / 挂起恢复 / StackWalk64 / dbghelp 符号会话）。
    Stack(String),
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process(msg) => write!(f, "process: {msg}"),
            Self::Proc(msg) => write!(f, "proc: {msg}"),
            Self::Win32(msg) => write!(f, "win32: {msg}"),
            Self::PeParse(msg) => write!(f, "pe parse: {msg}"),
            Self::Inject(msg) => write!(f, "inject: {msg}"),
            Self::CapabilityDenied(msg) => write!(f, "capability denied: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::Stack(msg) => write!(f, "stack: {msg}"),
        }
    }
}

impl std::error::Error for HostError {}

/// [`TargetProcess::read_module`] 的失败。
#[derive(Debug)]
pub enum ReadModuleError {
    /// 没有 `module_id` 对应的映像。
    UnknownModule,
    /// `rva + len` 越过映像。
    OutOfRange,
    /// 模块表或内存读失败（OS 的话）。
    Host(HostError),
}

/// 一个活体模块的 ELF 事实：从程序头与 PT_DYNAMIC 读出的那部分——节头表在文件
/// 末尾的 non-LOAD 区、内存里不存在，所以这里**没有**节级名字；段是 PT_LOAD。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleFacts {
    /// 容器（ELF32 / ELF64）。
    pub container: Container,
    /// 指令集架构。
    pub arch: Arch,
    /// 入口 RVA（无入口为 `None`）。
    pub entry_rva: Option<u64>,
    /// PT_LOAD 合成的节视图（名 `LOAD`，与 [`LiveElf::sections`] 同一份）。
    pub sections: Vec<SectionInfo>,
    /// `DT_NEEDED` 列出的库名（`dynamic_info` 按程序头读，不经节表）。
    pub needed: Vec<String>,
    /// 符号级导入的名字（GOT 形重定位 GLOB_DAT / JUMP_SLOT 所指的 dynsym 条目，
    /// 同样按程序头读）。不带库名：GOT 槽不记它来自哪个库。
    pub imports: Vec<String>,
}

impl std::fmt::Display for ReadModuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownModule => f.write_str("no module has that id"),
            Self::OutOfRange => f.write_str("rva + len leaves the module"),
            Self::Host(error) => write!(f, "read failed: {error}"),
        }
    }
}

/// 一个已打开的目标进程（只读句柄）。
pub struct TargetProcess {
    pid: i32,
    /// 区分 PID 复用的启动令牌：Linux 取 `/proc/<pid>/stat` 第 22 字段（starttime，
    /// 自 boot 起的 clock ticks），Windows 取 `GetProcessTimes` 的 creation time。
    /// 两者都是 OS 给的、PID 复用后必变的值；这里是 `kotama-proto` 里
    /// `TargetRef.boot_token` 的**唯一生产者**。
    boot_token: String,
    #[cfg(target_os = "linux")]
    mem: File,
    /// 这**同一进程**的 maps 文件描述符，在 `open` 时一并打开。
    ///
    /// 模块表必须来自它、而不是按 pid 再查一次路径：目标退出、pid 被复用后，
    /// 路径查询会描述**新进程**，而经 `mem` 的请求仍描述旧进程——一张表里两半
    /// 来自不同进程。描述符绑的是 task，不是 pid 字符串，所以死掉的目标在这里
    /// 报错（`ESRCH`），而不是替别人回答。
    #[cfg(target_os = "linux")]
    maps: File,
    /// 主映像的句柄，在 `open` 时一并抓。
    ///
    /// 两处按 pid 读 `/proc/<pid>/exe` 的地方改走它：目标退出、pid 被复用后，
    /// 路径读描述的是新进程的可执行文件。描述符绑的是文件本身，所以它连目标死掉
    /// 之后都还指着**原来那个 image**（探针：`/proc/self/fd/N` 的 link 与头字节死后不变）。
    ///
    /// 可选：内核线程没有 image（读它是 ENOENT/EACCES），读者本来就对「读不到」有降级路径。
    #[cfg(target_os = "linux")]
    exe: Option<File>,
    /// 指纹缓存：`(path, base, dev:inode)` → `module_id`。
    ///
    /// 算一个指纹要读整个映像（`module_id()` 哈希各可执行段）。实测 python 19 个
    /// 模块约 21 MB、debug 近 1 秒；`live_modules` 每次调用都重算就是每次都付这个钱
    /// （seam 实测 774 模块 71.6 秒）。按 (path, base, inode) 做键：换文件（新 inode）
    /// 与换基址（新 base）都是新键。
    ///
    /// **同一个 inode 的原地改写不触发失效**：`O_TRUNC` 写回同一路径、或运行期改
    /// 目标内存（write/hook 车道）都还是同一个键。这类要显式刷新（将来写路径自己清）。
    #[cfg(target_os = "linux")]
    fingerprints: std::sync::Mutex<std::collections::HashMap<(String, u64, String), String>>,
    #[cfg(target_os = "windows")]
    handle: std::os::windows::io::OwnedHandle,
}

/// Linux：读 `/proc/<pid>/stat`，取 starttime（第 22 字段，自 boot 起的 clock ticks）。
/// 解析细节（按字节、最后一个 `)`、字段下标）见 [`parse_start_time`]。
#[cfg(target_os = "linux")]
fn linux_start_time(pid: i32) -> Result<String, HostError> {
    let stat = std::fs::read(format!("/proc/{pid}/stat"))
        .map_err(|e| HostError::Process(format!("pid {pid} stat: {e}")))?;
    // mutate: M1 (token empty) / M5 (token constant) / M6 (stat read from self)
    parse_start_time(&stat)
        .ok_or_else(|| HostError::Process(format!("pid {pid} stat: no starttime")))
}

/// 从一行 `/proc/<pid>/stat` 的**字节**里取出 starttime（第 22 字段）。
///
/// 按字节而不是按 `&str`：comm 是任意字节串（文件名、`prctl(PR_SET_NAME)` 都可能
/// 含非 UTF-8），`read_to_string` 会让整个 `open()` 对这类进程失败——那是回退，
/// 此前它们是能打开的。第二个字段（comm）还可能含空格与括号，所以从**最后一个**
/// `)` 之后再切。`)` 之后依次是 state ppid pgrp session tty_nr tpgid flags
/// minflt cminflt majflt cmajflt utime stime cutime cstime priority nice
/// num_threads itrealvalue starttime —— 即第 20 个 token（下标 19），全是 ASCII。
///
/// 单独成函数是为了能被直接测到：拿真进程测只能证明「能解析」，
/// 不能证明「comm 带空格 / 带非 UTF-8 字节时也解析对」。
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn parse_start_time(stat: &[u8]) -> Option<String> {
    // mutate: M3 (comm closed at the first paren) / M7 (parse failure as empty token)
    let close = stat.iter().rposition(|byte| *byte == b')')?;
    let after_comm = std::str::from_utf8(&stat[close + 1..]).ok()?;
    // mutate: M4 (starttime off by one)
    Some(after_comm.split_whitespace().nth(19)?.to_string())
}
/// Read a /proc file whole through positional reads, so that concurrent callers
/// on one descriptor do not share an offset.
#[cfg(target_os = "linux")]
fn read_whole_at(file: &File) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut offset = 0_u64;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file.read_at(&mut buffer, offset)?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&buffer[..read]);
        offset += read as u64;
    }
    // Strict, like the read_to_string this replaced: a maps file with a non-UTF-8
    // byte is an error, not a repaired string.
    String::from_utf8(out).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// 分离失败的形状——**按构造无地址**：恢复断点的文案带绝对地址（随 `HostError` 丢弃，不上线），
/// 离开 `detach` 的只有「哪一半失败」和 OS 的错误种类。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DetachError {
    /// 恢复某个断点的原字节失败（目标可能仍带 `0xCC`）。
    pub restore_failed: bool,
    /// `PTRACE_DETACH` 本身被拒（目标可能仍停着）。
    pub detach_refused: bool,
    /// OS 错误种类（无地址）。
    pub os: Option<std::io::ErrorKind>,
}

impl std::fmt::Display for DetachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        if self.restore_failed {
            f.write_str("a breakpoint byte could not be restored")?;
            first = false;
        }
        if self.detach_refused {
            if !first {
                f.write_str("; ")?;
            }
            f.write_str("PTRACE_DETACH was refused")?;
        }
        if let Some(kind) = self.os {
            write!(f, " ({kind:?})")?;
        }
        Ok(())
    }
}

impl std::error::Error for DetachError {}

/// 一次 INT3 命中的统计（断点地址 + 次数）。纯数据，跨平台可命名——registry 的
/// `trace` 门与面的桩都要能说出它的类型。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HitReport {
    /// 断点地址（绝对；面换成 rva 再上线）。
    pub address: u64,
    /// 命中次数。
    pub hits: u64,
}

/// trace 路口的错误。分离失败时把已收集的命中带回——丢了它们就是
/// 把 trace 看见的东西藏起来。
#[derive(Debug)]
pub enum TraceError {
    /// uri 解不出（同 `read_module`）。
    Resolve(ReadModuleError),
    /// 多线程目标——车道只附加主线程。带线程数。
    Refused(usize),
    /// rva 不在可执行段里：断点是一个写进目标的字节，只落在代码上。
    NotCode,
    /// `PTRACE_ATTACH` 或写断点失败。
    Attach(HostError),
    /// 跑的过程中失败。
    Run(HostError),
    /// 跑完了但没能把目标停住——断点字节可能仍带 `0xCC`（文案无地址，可上线）。
    Stuck(String),
    /// 跑完了、命中在手，但分离失败。命中随错误带回；`error` 按构造无地址
    /// （恢复断点的文案带绝对地址，随 `HostError` 丢弃、不上线）。
    Detach {
        /// 跑期间收集到的命中。
        hits: Box<[HitReport]>,
        /// 分离的失败形状。
        error: DetachError,
    },
    /// 数不出线程（`/proc/<pid>/task` 读不到）。
    Host(HostError),
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(f, "trace: {error}"),
            Self::Refused(threads) => write!(
                f,
                "trace attaches the main thread only; this target has {threads} threads"
            ),
            Self::NotCode => f.write_str("trace sets a breakpoint in executable code only"),
            Self::Attach(error) => write!(f, "trace: attach or breakpoint failed: {error}"),
            Self::Run(error) => write!(f, "trace: run failed: {error}"),
            Self::Stuck(reason) => write!(f, "trace: {reason}"),
            Self::Detach { hits, error } => write!(
                f,
                "trace: detach failed after {} hit(s): {error}",
                hits.iter().map(|hit| hit.hits).sum::<u64>()
            ),
            Self::Host(error) => write!(f, "trace: {error}"),
        }
    }
}

impl std::error::Error for TraceError {}

/// How far past the entry `hook_plan` assumes its trampoline: within rel32
/// reach, and nothing is allocated (the position is hypothetical).
pub const HOOK_PLAN_TRAMPOLINE_OFFSET: u64 = 0x1_0000;

/// A hook plan: the bytes a jump at the entry would overwrite, the jump, and
/// the trampoline at a hypothetical address near the entry. **Read-only** -
/// nothing is written; it answers whether a hook could be placed. When the
/// hook is out of rel32 reach the trampoline ends in its absolute address, and
/// `trampoline` is left empty: the base is not the wire's to know (#258).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HookPlan {
    /// 32 (x86) or 64 (x86-64).
    pub bitness: u32,
    /// How many bytes at the entry the jump overwrites.
    pub overwrite: usize,
    /// The bytes at the entry the jump would overwrite.
    pub original: Vec<u8>,
    /// The jump over the entry (`E9 rel32`).
    pub jump: Vec<u8>,
    /// The trampoline for the hypothetical address `entry + trampoline_offset`;
    /// **empty when `via_relay`** (a relay ends in the hook's absolute address,
    /// which is not the wire's to know).
    pub trampoline: Vec<u8>,
    /// True when the hook is out of rel32 reach and the trampoline carries a
    /// relay (`jmp [rip+0]` + absolute target) the entry jump falls into.
    pub via_relay: bool,
    /// Where the hypothetical trampoline was placed, relative to the entry.
    pub trampoline_offset: u64,
}

/// Why a hook could not be planned.
#[derive(Debug)]
pub enum HookPlanError {
    /// The entry or hook module cannot be resolved (unknown module / out of
    /// range / a host read failure with OS wording).
    Resolve(ReadModuleError),
    /// The architecture has no x86 decoder (bitness 0).
    Unsupported,
    /// The entry RVA is not inside an executable segment.
    NotCode,
    /// The entry cannot take the jump (prefix / stranded entry / RIP-relative /
    /// out of rel32 reach at 32 bits). All offsets in the message are relative.
    Refused(kotama_scan::install::InstallError),
}

impl std::fmt::Display for HookPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(f, "hook plan: {error}"),
            Self::Unsupported => f.write_str("no decoder for this architecture"),
            Self::NotCode => f.write_str("the target is not in executable code"),
            Self::Refused(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for HookPlanError {}

/// Why an evidence origin could not be given.
#[derive(Debug)]
pub enum EvidenceOriginError {
    /// The module cannot be resolved or read.
    Resolve(ReadModuleError),
    /// The scan's own answer: unsupported architecture, unknown rule, not
    /// answered here, or nothing points at the address.
    Origin(kotama_scan::origin::OriginError),
}

impl std::fmt::Display for EvidenceOriginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(error) => write!(f, "evidence origin: {error}"),
            Self::Origin(error) => write!(f, "evidence origin: {error}"),
        }
    }
}

impl std::error::Error for EvidenceOriginError {}

/// The evidence-origin types the scan crate defines, reachable through the host
/// so a face that only links the host can name them.
pub use kotama_image::LoadedModule;

/// A file's module id from its bytes - for a caller that holds the file open
/// already, so nothing is read by path twice.
#[must_use]
pub fn module_id_of(bytes: &[u8]) -> Option<String> {
    kotama_image::LoadedModule::parse(bytes)
        .ok()
        .map(|module| module.module_id().to_hex())
}
pub use kotama_scan::origin::{EvidenceOrigin, OriginError, OriginKind};

/// A file's function table: `discover` on the parsed file - the static twin of
/// [`TargetProcess::module_functions`], which runs `discover_with` on a live
/// image. Same pipeline, same evidence rules; the file has a symbol table and
/// the live image does not, so rows here can carry names. No process involved,
/// so this runs on every platform.
///
/// # Errors
/// The file cannot be read, or is not an image this crate parses.
pub fn file_functions(path: &str) -> Result<Vec<FunctionEntry>, FileReadError> {
    let bytes = std::fs::read(path).map_err(|error| FileReadError::Read {
        path: path.to_owned(),
        error,
    })?;
    functions_of(&bytes)
}

/// A file's function table from its bytes - the kernel of `file_functions`
/// for a caller that holds the file open already. No process involved, so
/// this runs on every platform.
///
/// # Errors
/// The bytes are not an image this crate parses.
pub fn functions_of(bytes: &[u8]) -> Result<Vec<FunctionEntry>, FileReadError> {
    let module =
        kotama_image::LoadedModule::parse(bytes).map_err(|error| FileReadError::Parse {
            path: String::new(),
            error,
        })?;
    // mutate: M122 (a file's function table is discovered without its symbols)
    Ok(kotama_scan::discover(&module))
}

/// Why a file's function table could not be produced.
#[derive(Debug)]
pub enum FileReadError {
    /// The file could not be read.
    Read {
        /// The path that was being read.
        path: String,
        /// What the OS said.
        error: std::io::Error,
    },
    /// The file is not an image this crate parses.
    Parse {
        /// The path that was being parsed.
        path: String,
        /// What the parser said.
        error: kotama_image::ImageError,
    },
}

impl std::fmt::Display for FileReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read { path, error } => write!(f, "read {path}: {error}"),
            Self::Parse { path, error } => write!(f, "parse {path}: {error}"),
        }
    }
}

impl std::error::Error for FileReadError {}

/// A file's evidence for one rule at one rva, on a module the caller parsed:
/// `origin` on that module, the static twin of [`TargetProcess::evidence_origin`].
/// The caller's module carries whatever tables it loaded - the companion PDB
/// included - so a row `discover` marks `pdb` has a `pdb` site here.
///
/// # Errors
/// The rule is not one discovery uses; the target is not a place the rule can
/// speak about.
pub fn file_evidence_of(
    module: &kotama_image::LoadedModule,
    rva: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, FileEvidenceError> {
    kotama_scan::origin::origin(module, rva, rule).map_err(FileEvidenceError::Origin)
}

/// A file's evidence for one rule at one rva, read from disk: the same as
/// [`file_evidence_of`] on a module parsed here without a companion PDB.
/// Kept for callers that have only a path; the server reads the module once
/// with [`kotama_cfg::load_module`] (which picks the PDB up) and calls the other.
///
/// # Errors
/// The file cannot be read or parsed; the rule is not one discovery uses; the
/// target is not a place the rule can speak about.
pub fn file_evidence(
    path: &str,
    rva: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, FileEvidenceError> {
    let bytes = std::fs::read(path).map_err(|error| FileReadError::Read {
        path: path.to_owned(),
        error,
    })?;
    evidence_of(&bytes, rva, rule)
}

/// A file's evidence for one rule at one rva, from its bytes - the kernel of
/// `file_evidence` for a caller that holds the file open already.
///
/// # Errors
/// The bytes are not an image this crate parses; the rule is not one discovery
/// uses; the target is not a place the rule can speak about.
pub fn evidence_of(
    bytes: &[u8],
    rva: u64,
    rule: Evidence,
) -> Result<Vec<EvidenceOrigin>, FileEvidenceError> {
    let module =
        kotama_image::LoadedModule::parse(bytes).map_err(|error| FileReadError::Parse {
            path: String::new(),
            error,
        })?;
    kotama_scan::origin::origin(&module, rva, rule).map_err(FileEvidenceError::Origin)
}

/// Why a file's evidence could not be produced.
#[derive(Debug)]
pub enum FileEvidenceError {
    /// The file could not be read or parsed.
    Read(FileReadError),
    /// The rule or the target is not answerable: not a rule discovery uses, or
    /// a shape that is not a place.
    Origin(kotama_scan::origin::OriginError),
}

impl std::fmt::Display for FileEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => write!(f, "{error}"),
            Self::Origin(error) => write!(f, "{error}"),
        }
    }
}

impl From<FileReadError> for FileEvidenceError {
    fn from(error: FileReadError) -> Self {
        Self::Read(error)
    }
}

impl std::error::Error for FileEvidenceError {}

impl TargetProcess {
    /// 打开目标进程的内存读取通道。
    ///
    /// # Errors
    /// 进程不存在或无权（Yama 口径：同 uid 且（祖先后代或 `ptrace_scope=0`））。
    #[cfg(target_os = "linux")]
    pub fn open(pid: i32) -> Result<Self, HostError> {
        // The token exists to say *which* process this handle belongs to, so it
        // has to be read across the same pid. Reading the stat line once before
        // opening `/proc/<pid>/mem` and once after pins that: both lookups go
        // through `pid` independently, and a process that died and had its pid
        // reused in between would give two different starttimes. The value is
        // constant for a live process, so an honest target never trips this.
        // This branch is a race guard: the interleaving it describes cannot be
        // produced deterministically in a test, so it is covered by argument
        // rather than by a case (recorded as such in the PR).
        let before = linux_start_time(pid)?;
        let mem = File::open(format!("/proc/{pid}/mem"))
            .map_err(|e| HostError::Process(format!("pid {pid}: {e}")))?;
        let maps = File::open(format!("/proc/{pid}/maps"))
            .map_err(|e| HostError::Process(format!("pid {pid} maps: {e}")))?;
        // Optional on purpose: a kernel thread has no image to name, and both
        // readers already degrade when there is none.
        let exe = File::open(format!("/proc/{pid}/exe")).ok();
        let boot_token = linux_start_time(pid)?;
        if before != boot_token {
            return Err(HostError::Process(format!(
                "pid {pid} was recycled while opening ({before} -> {boot_token})"
            )));
        }
        Ok(Self {
            pid,
            boot_token,
            mem,
            maps,
            exe,
            fingerprints: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    /// 目标 PID。
    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    /// 这**同一进程**的内存描述符，只读；供同 crate 的写路径在同一 task 上
    /// 再开一个可写描述符（见 `control.rs` 的 `with_write`）。不对外：别的 crate
    /// 只能经 `Arc<Session>` 共享句柄，不能自己再开。
    #[cfg(target_os = "linux")]
    pub(crate) const fn mem(&self) -> &File {
        &self.mem
    }

    /// 区分 PID 复用的启动令牌（见字段文档）。`kotama-proto` 的 `TargetRef::new`
    /// 要的非空令牌就从这里来。
    #[must_use]
    pub fn boot_token(&self) -> &str {
        // mutate: M2 (token per read)
        &self.boot_token
    }

    /// 读一段进程内存（绝对地址）。
    ///
    /// # Errors
    /// 地址未映射或跨入未映射页。
    #[cfg(target_os = "linux")]
    pub fn read_absolute(&self, address: u64, length: usize) -> Result<Vec<u8>, HostError> {
        let mut buffer = vec![0u8; length];
        self.mem
            .read_exact_at(&mut buffer, address)
            .map_err(|e| HostError::Proc(format!("read {address:#x}+{length}: {e}")))?;
        Ok(buffer)
    }

    /// 这**同一进程**的 maps 文本，从 handle 持有的描述符位置读。
    ///
    /// 仓库里六处各自按 pid 重读 `/proc/<pid>/maps`（exports、live_elf、pointer、
    /// scanner 两处、time_probe），目标退出、pid 复用后描述的就是新进程。它们都走这里。
    ///
    /// `read_at` 而不是 seek-then-read：handle 是共享的，共享偏移是竞态；位置读不碰
    /// 偏移，产生空/短表的撕裂消失。它**不**让字节跨读者一致（procfs 自带 seq_file
    /// 游标），表稳是因为解析侧按基址去重。目标 reap 后位置读每次都报 `ESRCH`，
    /// 顺序读会在 seq_file 耗尽后答空。
    ///
    /// # Errors
    /// 描述符读不出（目标已 reap 时是 `ESRCH`）。
    #[cfg(target_os = "linux")]
    pub(crate) fn maps_text(&self) -> Result<String, HostError> {
        read_whole_at(&self.maps).map_err(|e| HostError::Proc(format!("maps: {e}")))
    }

    /// 每个模块的活体内容指纹：`(path, hex)`。
    ///
    /// 指纹来自**活体映像**（`LiveElf::module_id` 读段内容），不是磁盘上的文件：
    /// 模块被删、被换掉之后仍能算，算的是内存里跑的那个。
    ///
    /// 算不出的模块（没有 ELF 头、读不到）**不出现**在这张表里——`live_modules`
    /// 的表来自另一条门（`ListModules`），两者不必等长。
    ///
    /// # Errors
    /// 模块表读不出。
    #[cfg(target_os = "linux")]
    pub fn module_fingerprints(&self) -> Result<Vec<(String, String)>, HostError> {
        let table = self.modules()?;
        let inodes = map_inodes(&self.maps_text()?);
        let mut out = Vec::new();
        let mut cache = self
            .fingerprints
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for module in table {
            if module.path.is_empty() || module.path.starts_with('[') {
                continue;
            }
            let key = (
                module.path.clone(),
                module.base,
                inodes.get(&module.path).cloned().unwrap_or_default(),
            );
            if let Some(id) = cache.get(&key) {
                out.push((module.path, id.clone()));
                continue;
            }
            // The full path, not the name: two images can share a basename
            // (a library mapped twice under different directories), and the
            // name-only lookup would give both whichever it met first.
            let Ok(image) =
                crate::live_elf::live_elf_preferring(self, &module.path, Some(&module.path))
            else {
                continue;
            };
            if image.path != module.path {
                continue;
            }
            let id = image.module_id().to_hex();
            cache.insert(key, id.clone());
            out.push((module.path, id));
        }
        Ok(out)
    }
    /// 把 `module_id` + RVA 解成绝对地址，并核对 rva + len 在映像跨度内。
    ///
    /// [`read_module`](Self::read_module) 与 `Session::write_module`（`control.rs`，经本函数）共用：
    /// 两条路对「同一个 uri 指哪儿」必须是同一个答案。`trace_module` 用 `live_image` 算同一答案
    /// （`image.base + rva`、`end > span`）——两处必须同口径。
    ///
    /// # Errors
    /// 同 [`read_module`](Self::read_module)。
    #[cfg(target_os = "linux")]
    fn resolve_module(
        &self,
        module_id: &str,
        rva: u64,
        len: usize,
    ) -> Result<u64, ReadModuleError> {
        // Find the module by its id through the fingerprint cache first: that is
        // one lookup per module, and only the hit pays for a LiveElf. Without
        // this every call rebuilt every image - a few hundred milliseconds on a
        // twenty-module process, seconds on a big one.
        let fingerprints = self.module_fingerprints().map_err(ReadModuleError::Host)?;
        let Some(path) = fingerprints
            .iter()
            .find(|(_, id)| id == module_id)
            .map(|(path, _)| path.as_str())
        else {
            return Err(ReadModuleError::UnknownModule);
        };
        let image = crate::live_elf::live_elf_preferring(self, path, Some(path))
            .map_err(|_| ReadModuleError::UnknownModule)?;
        if image.path != path || image.module_id().to_hex() != module_id {
            return Err(ReadModuleError::UnknownModule);
        }
        let span = image.segments().last().map_or(0, |s| s.rva + s.size);
        let end = rva
            .checked_add(len as u64)
            .ok_or(ReadModuleError::OutOfRange)?;
        if end > span {
            return Err(ReadModuleError::OutOfRange);
        }
        Ok(image.base + rva)
    }
    /// 按 `module_id` 定位一个活体 ELF 映像：指纹反查 → `LiveElf`，读时复核
    /// `path` 与指纹（替换的模块按名拒）。
    ///
    /// # Errors
    /// 没有 `module_id` 对应的映像。
    #[cfg(target_os = "linux")]
    pub fn live_image(&self, module_id: &str) -> Result<crate::live_elf::LiveElf, ReadModuleError> {
        let fingerprints = self.module_fingerprints().map_err(ReadModuleError::Host)?;
        let Some(path) = fingerprints
            .iter()
            .find(|(_, id)| id == module_id)
            .map(|(path, _)| path.as_str())
        else {
            return Err(ReadModuleError::UnknownModule);
        };
        let image = crate::live_elf::live_elf_preferring(self, path, Some(path))
            .map_err(|_| ReadModuleError::UnknownModule)?;
        if image.path != path || image.module_id().to_hex() != module_id {
            return Err(ReadModuleError::UnknownModule);
        }
        Ok(image)
    }

    /// 一个活体模块的函数表：`discover_with` 跑在活体映像上——节表取 PT_LOAD 合成的
    /// `LOAD` 条目，符号表为空（活体无 symtab），所以证据来自入口点 / 调用目标 /
    /// 指向可执行段的指针 / 序言目标——不依赖符号的来源（`.pdata` 是 PE 专属，
    /// 活体 ELF 到不了）。与 CLI `live analyze` 同一条管线。
    ///
    /// # Errors
    /// 没有 `module_id` 对应的映像；读失败。
    #[cfg(target_os = "linux")]
    pub fn module_functions(&self, module_id: &str) -> Result<Vec<FunctionEntry>, ReadModuleError> {
        let image = self.live_image(module_id)?;
        // mutate: M52 (the table is not discovered on the live image)
        Ok(kotama_scan::discover_with(
            kotama_scan::ScanView {
                container: image.container,
                arch: image.arch,
                image_base: image.base,
                entry_rva: image.entry_rva,
                sections: image.sections(),
                symbols: &[],
                dynamic_symbols: &[],
                debug_functions: &[],
                eh_frame_functions: &[],
            },
            &image,
        ))
    }

    /// 一个活体模块的 ELF 事实（见 [`ModuleFacts`]）：容器 / 架构 / 入口 / 段 /
    /// `DT_NEEDED`。节级名字不可得（节头表不映射）；导入是库名级——符号级要
    /// dynsym 经节表，活体没有。
    ///
    /// # Errors
    /// 没有 `module_id` 对应的映像；读失败。
    #[cfg(target_os = "linux")]
    pub fn module_facts(&self, module_id: &str) -> Result<ModuleFacts, ReadModuleError> {
        let image = self.live_image(module_id)?;
        let (bytes, bias) = image.file_image(self).map_err(ReadModuleError::Host)?;
        // mutate: M40 (the libraries are not reported)
        let info = kotama_image::dynamic_info(&bytes, bias).map_err(|error| {
            ReadModuleError::Host(HostError::Proc(format!("dynamic section: {error}")))
        })?;
        Ok(ModuleFacts {
            container: image.container,
            arch: image.arch,
            entry_rva: image.entry_rva,
            sections: image.sections().to_vec(),
            needed: info.needed,
            // mutate: M41 (the symbol-level imports are not reported)
            // The parser reports only undefined dynsym entries, sorted and
            // de-duplicated: a GOT slot for a symbol the image defines is not
            // an import, and on a shared library most GOT slots are its own.
            imports: info.imports,
        })
    }

    /// Where one rule pointed at `rva` in a live module: the live twin of
    /// [`kotama_scan::origin`], on the image read now. Table rules answer
    /// `NotFound` on a live image (it has no symbol tables); the reference
    /// rules - `call`, `pointer`, `immediate` - are answered from discovery's own
    /// site maps, read from the image now.
    ///
    /// # Errors
    /// `Resolve` when the module cannot be read; `NotAnswered` for a rule whose
    /// origin is a shape or a data directory the view does not carry; `NotFound`
    /// when the rule has nothing pointing at `rva` here.
    #[cfg(target_os = "linux")]
    pub fn evidence_origin(
        &self,
        module_id: &str,
        rva: u64,
        rule: Evidence,
    ) -> Result<Vec<kotama_scan::origin::EvidenceOrigin>, EvidenceOriginError> {
        let image = self
            .live_image(module_id)
            .map_err(EvidenceOriginError::Resolve)?;
        kotama_scan::origin::origin_with(
            &kotama_scan::ScanView {
                container: image.container,
                arch: image.arch,
                image_base: image.base,
                entry_rva: image.entry_rva,
                sections: image.sections(),
                symbols: &[],
                dynamic_symbols: &[],
                debug_functions: &[],
                eh_frame_functions: &[],
            },
            &image,
            rva,
            rule,
        )
        .map_err(EvidenceOriginError::Origin)
    }

    /// 非 Linux 平台没有这条读取路径。
    ///
    /// # Errors
    /// 恒 `EvidenceOriginError::Resolve(ReadModuleError::Host(HostError::Unsupported(..)))`。
    #[cfg(not(target_os = "linux"))]
    pub fn evidence_origin(
        &self,
        _module_id: &str,
        _rva: u64,
        _rule: Evidence,
    ) -> Result<Vec<kotama_scan::origin::EvidenceOrigin>, EvidenceOriginError> {
        Err(EvidenceOriginError::Resolve(crate::ReadModuleError::Host(
            HostError::Unsupported("evidence origins come from the Linux maps view"),
        )))
    }

    /// 在 `uri`（`kotama://<module_id>/<rva>`）指的地址下一个 INT3 断点，跑
    /// `duration`，返回命中数；到时卸下断点、分离。
    ///
    /// 这是侵入式观察：目标被 `PTRACE_ATTACH` 停住、一个字节被
    /// 换成 `0xCC`、跑、再换回来——目标内存改了一瞬，线程也停了。
    /// 门是 `Capability::Trace`（2026-12-23 裁决；catalog 已这样声明），不在只读集里。
    /// registry 的 `trace` 门以 `Trace` 判（#296 接线，M100 钉），面经它到这里。
    /// **断点只落在可执行段**（下面的 `NotCode` 守卫）。
    ///
    /// **只附加主线程**：`PTRACE_ATTACH` 不带 `PTRACE_O_TRACECLONE`，别的线程
    /// 照常跑；worker 线程执行到断点会收到 SIGTRAP 而无人接——目标被杀，
    /// 这里仍会报 `Ok`。所以多线程目标在 attach 之前就按名拒掉，直到这条
    /// 车道学会跟 clone。守卫只看检查那一刻：检查与 attach 之间、以及 run
    /// 期间新建的线程不在守卫内。
    ///
    /// # Errors
    /// 地址解不出（同 [`read_module`](Self::read_module)：未知模块 / 越界）；多线程目标
    /// （`TraceError::Refused`）；rva 不在可执行段（`TraceError::NotCode`）；附加或写断点
    /// 失败；跑的过程中失败（`TraceError::Run`）；目标停不下来（`TraceError::Stuck`）；
    /// 分离失败——此时命中随错误带回（`TraceError::Detach`），不丢。
    #[cfg(target_os = "linux")]
    pub fn trace_module(
        &self,
        module_id: &str,
        rva: u64,
        duration: std::time::Duration,
    ) -> Result<Vec<HitReport>, TraceError> {
        // One image read serves both the address and the permission check: the
        // fingerprint (sha256 of the code) is the expensive half of it.
        let image = self.live_image(module_id).map_err(TraceError::Resolve)?;
        let span = image
            .segments()
            .last()
            .map_or(0, |segment| segment.rva + segment.size);
        let Some(end) = rva.checked_add(1) else {
            return Err(TraceError::Resolve(ReadModuleError::OutOfRange));
        };
        if end > span {
            return Err(TraceError::Resolve(ReadModuleError::OutOfRange));
        }
        // Only the main thread is held: PTRACE_ATTACH does not follow clones,
        // so a worker that reaches the breakpoint takes a real SIGTRAP and the
        // process dies while this would answer Ok. A multi-threaded target is
        // refused by name until the lane follows clones. This guard comes first:
        // it is about the target, not the address, and holds whatever rva was asked.
        let threads = crate::trace::thread_count(self.pid).map_err(TraceError::Host)?;
        if threads > 1 {
            return Err(TraceError::Refused(threads));
        }
        // The breakpoint is a byte written into the target: it goes into
        // executable code only. POKE carries FOLL_FORCE, so an rva that lands
        // in a data page would be patched with 0xCC for the whole run and
        // restored after - not read-only for those bytes. Refused by name.
        // mutate: M103 (a data page takes the breakpoint)
        if !image
            .segments()
            .iter()
            .any(|segment| segment.contains(rva, 1) && segment.perms.execute)
        {
            return Err(TraceError::NotCode);
        }
        let address = image.base + rva;
        let mut trace =
            crate::trace::TraceSession::attach(self.pid).map_err(|error| match error {
                crate::trace::AttachError::MultiThreaded(threads) => TraceError::Refused(threads),
                crate::trace::AttachError::Host(error) => TraceError::Attach(error),
            })?;
        // Breakpoint on the resolved byte. A failure here leaves the target
        // stopped, so detach before answering.
        if let Err(error) = trace.set_breakpoint(address) {
            let _ = trace.detach();
            return Err(TraceError::Attach(error));
        }
        let result = trace.run(duration);
        // Detach whatever happened: a target left stopped is not something the
        // caller could notice, let alone recover from.
        let detached = trace.detach();
        match (result, detached) {
            (Ok(hits), Ok(())) => Ok(hits),
            (Ok(hits), Err(error)) => Err(TraceError::Detach {
                hits: hits.into_boxed_slice(),
                error,
            }),
            (Err(crate::trace::RunError::Stuck(reason)), _) => Err(TraceError::Stuck(reason)),
            (Err(crate::trace::RunError::Host(error)), _) => Err(TraceError::Run(error)),
        }
    }

    /// Plan a hook: a jump from `entry_module`+`entry_rva` to `hook_module`+
    /// `hook_rva`, with the trampoline assumed at `entry + HOOK_PLAN_TRAMPOLINE_OFFSET`.
    /// **Read-only** - nothing is written; it answers whether the entry can
    /// take the jump.
    ///
    /// The plan comes from `kotama_scan::install::plan_for` on the bytes at the
    /// entry and the known function entries of the entry's module; an entry
    /// inside the overwritten range strands and is refused. At 32 bits a hook
    /// out of rel32 reach is refused; at 64 the trampoline carries a relay and
    /// `via_relay` says so.
    ///
    /// # Errors
    /// `Resolve` when either module cannot be resolved or its bytes read;
    /// `Unsupported` for an architecture with no x86 decoder; `NotCode` when
    /// the entry or the hook target is not executable (answered as infeasible
    /// by the registry); `Refused` when the entry cannot take the jump (offsets
    /// in the message are relative). A relay plan (`via_relay`) carries no
    /// trampoline bytes.
    #[cfg(target_os = "linux")]
    pub fn plan_hook(
        &self,
        entry_module: &str,
        entry_rva: u64,
        hook_module: &str,
        hook_rva: u64,
    ) -> Result<crate::HookPlan, crate::HookPlanError> {
        use crate::HookPlanError;
        let entry_image = self
            .live_image(entry_module)
            .map_err(HookPlanError::Resolve)?;
        // The same module for both is the common case (hooking one function
        // of a module from another of it): one image read, not two.
        let hook_image_own = if entry_module == hook_module {
            None
        } else {
            Some(
                self.live_image(hook_module)
                    .map_err(HookPlanError::Resolve)?,
            )
        };
        let hook_image = hook_image_own.as_ref().unwrap_or(&entry_image);
        let bitness = entry_image.arch.bitness();
        if bitness == 0 {
            return Err(HookPlanError::Unsupported);
        }
        // Both addresses are checked the same way, and in the same order: in
        // the image first, then in executable code. The hook target is code
        // too - a jump into data is not a hook, and an rva past the image
        // would otherwise add to an address that is nowhere.
        let in_code = |image: &crate::live_elf::LiveElf, rva: u64| -> Result<(), HookPlanError> {
            use kotama::AddressSpace as _;
            let span = image
                .segments()
                .last()
                .map_or(0, |segment| segment.rva + segment.size);
            if rva >= span {
                return Err(HookPlanError::Resolve(crate::ReadModuleError::OutOfRange));
            }
            if !image
                .segments()
                .iter()
                .any(|segment| segment.contains(rva, 1) && segment.perms.execute)
            {
                return Err(HookPlanError::NotCode);
            }
            Ok(())
        };
        in_code(&entry_image, entry_rva)?;
        in_code(hook_image, hook_rva)?;
        // The functions table is read once: it bounds the window and names
        // the entries a jump must not strand.
        let functions = self
            .module_functions(entry_module)
            .map_err(HookPlanError::Resolve)?;
        // Up to 16 bytes from the entry - a 5-byte `E9 rel32` prefix covers at
        // most a 15-byte instruction ahead of it - and never past the function
        // when its length is known: the prefix must not read into the next one.
        let span = entry_image
            .segments()
            .last()
            .map_or(0, |segment| segment.rva + segment.size);
        // The function the entry sits in - at its start, or partway through
        // (an entry discovered inside another one): its end bounds the window.
        let function_end = functions
            .iter()
            .find(|function| {
                function.rva <= entry_rva
                    && entry_rva < function.rva.saturating_add(function.size.max(1))
            })
            .map(|function| function.rva.saturating_add(function.size.max(1)));
        let window = span
            .saturating_sub(entry_rva)
            .min(16)
            .min(function_end.map_or(u64::MAX, |end| end.saturating_sub(entry_rva).max(1)));
        // `window` is at most 16, so the conversion cannot fail; the clamp is
        // here so the bound is stated where the window is cut.
        let len = usize::try_from(window).unwrap_or(16);
        let code = self
            .read_module(entry_module, entry_rva, len)
            .map_err(HookPlanError::Resolve)?;
        // Other known function entries of that module, relative to this entry.
        // A function before the entry would subtract below zero; the prefix
        // check only needs the ones after it, so they are left out here.
        let entries: Vec<u64> = functions
            .iter()
            .filter(|function| function.rva > entry_rva)
            .map(|function| function.rva - entry_rva)
            .collect();
        let entry = entry_image.base + entry_rva;
        let hook = hook_image
            .base
            .checked_add(hook_rva)
            .ok_or(HookPlanError::Resolve(crate::ReadModuleError::OutOfRange))?;
        let trampoline = entry.wrapping_add(crate::HOOK_PLAN_TRAMPOLINE_OFFSET);
        let install =
            kotama_scan::install::plan_for(&code, &entries, bitness, entry, hook, trampoline)
                .map_err(HookPlanError::Refused)?;
        let via_relay = kotama_scan::install::jump_bytes(entry, hook).is_err();
        // The relay carries the hook's absolute address (8 bytes after `jmp
        // [rip+0]`), and the base is not the wire's to know (#258): a relay
        // plan answers its shape and withholds the trampoline bytes.
        let trampoline = if via_relay {
            Vec::new()
        } else {
            install.trampoline.bytes
        };
        Ok(crate::HookPlan {
            bitness,
            overwrite: install.original.len(),
            original: install.original,
            jump: install.jump.bytes,
            trampoline,
            via_relay,
            trampoline_offset: crate::HOOK_PLAN_TRAMPOLINE_OFFSET,
        })
    }

    /// 以 `module_id` 定位、以 RVA 读**此刻**的目标内存。
    ///
    /// `module_id` 反查到映像（指纹就是从它算出来的）。RVA 0 是 ELF 头——
    /// **不是** [`modules`](Self::modules) 的 `base`：那个是可执行段的最小起始，
    /// 比 ELF 头晚一个页面；拿它当基址，`rva=0` 会读到别的字节。边界按映像的
    /// PT_LOAD 跨度算，但字节是从目标**现在**的内存读的，不是 `LiveElf` 构造时
    /// 的快照。
    ///
    /// # Errors
    /// 没有 `module_id` 对应的映像；`rva + len` 越过映像；读失败。
    #[cfg(target_os = "linux")]
    pub fn read_module(
        &self,
        module_id: &str,
        rva: u64,
        len: usize,
    ) -> Result<Vec<u8>, ReadModuleError> {
        let address = self.resolve_module(module_id, rva, len)?;
        self.read_absolute(address, len)
            .map_err(ReadModuleError::Host)
    }
    /// 一个映像的 PT_LOAD 跨度（RVA 0 起算，含 `.bss` 零尾）。
    ///
    /// 给测试和调用方一个与 [`read_module`](Self::read_module) 同一口径的上界：
    /// `ModuleInfo.size` 是可执行段的跨度、从它的起点量，与这里不是一回事。
    ///
    /// # Errors
    /// 映像读不出。
    #[cfg(target_os = "linux")]
    pub fn image_span(&self, path: &str) -> Result<u64, HostError> {
        crate::live_elf::live_elf_preferring(self, path, Some(path))
            .map(|image| {
                use kotama::AddressSpace as _;
                image.segments().last().map_or(0, |s| s.rva + s.size)
            })
            .map_err(|_| HostError::Proc(format!("no image at {path}")))
    }
    /// 主映像的路径，**目标打开时的**那一个。
    ///
    /// 经 `read_link("/proc/self/fd/N")` 取：它解析的是打开的文件本身，不是 pid。
    /// 目标死去或 exec 之后，按 pid 读会描述新进程；这个不会。
    ///
    /// # Errors
    /// 没有主映像，或链接不可读。
    #[cfg(target_os = "linux")]
    pub(crate) fn exe_path(&self) -> Result<std::path::PathBuf, HostError> {
        use std::os::unix::io::AsRawFd as _;
        let file = self
            .exe
            .as_ref()
            .ok_or_else(|| HostError::Proc("exe: the target has no main image".to_string()))?;
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|e| HostError::Proc(format!("exe link: {e}")))
    }

    /// 主映像开头 `len` 字节。
    ///
    /// 同 [`exe_path`]：读的是打开的文件，不是 pid。
    ///
    /// # Errors
    /// 没有主映像，或读不满 `len` 字节。
    #[cfg(target_os = "linux")]
    pub(crate) fn exe_header(&self, len: usize) -> Result<Vec<u8>, HostError> {
        let file = self
            .exe
            .as_ref()
            .ok_or_else(|| HostError::Proc("exe: the target has no main image".to_string()))?;
        let mut header = vec![0u8; len];
        file.read_exact_at(&mut header, 0)
            .map_err(|e| HostError::Proc(format!("exe header: {e}")))?;
        Ok(header)
    }

    /// 枚举目标进程里的模块（ELF 映像 + wine 宿主 PE 映像）。
    ///
    /// # Errors
    /// maps 读取或解析失败。
    #[cfg(target_os = "linux")]
    pub fn modules(&self) -> Result<Vec<ModuleInfo>, HostError> {
        let maps = self.maps_text()?;
        let modules = parse_modules(&maps, |address, length| self.read_absolute(address, length));
        // No modules from a target is not an empty table. After an exec the old
        // address space is gone while the descriptor still opens; every header
        // read underneath the table fails, and what is left parses to nothing.
        // A zombie reads empty the same way. Answering with no modules would be
        // the same silent lie as answering about another process.
        if modules.is_empty() {
            return Err(HostError::Proc(
                "maps: the target has no address space left to read (executed away, or a zombie)"
                    .to_string(),
            ));
        }
        Ok(modules)
    }

    /// 取第一个（或指定基址的）wine PE 模块的活体映像（整像缓存）。
    ///
    /// # Errors
    /// 无 PE 模块、头解析失败或映像超过 [`MAX_IMAGE_CACHE`]。
    #[cfg(target_os = "linux")]
    pub fn wine_pe(&self, base_hint: Option<u64>) -> Result<ProcessImage<'_>, HostError> {
        let modules = self.modules()?;
        let module = match base_hint {
            Some(base) => modules
                .iter()
                .find(|m| m.kind == ModuleKind::WinePe && m.base == base)
                .ok_or_else(|| HostError::PeParse(format!("no wine PE at {base:#x}")))?,
            None => modules
                .iter()
                .filter(|m| m.kind == ModuleKind::WinePe)
                // 主映像优先：wine 内建 DLL（ntdll/kernel32 一族）在 wine 安装目录下，
                // 主 exe 的映射路径不在。第一个 MZ 映像往往是内建 DLL（e2e 实抓）。
                .find(|m| !m.path.is_empty() && !is_wine_builtin(&m.path))
                .or_else(|| modules.iter().find(|m| m.kind == ModuleKind::WinePe))
                .ok_or_else(|| HostError::PeParse("no wine PE module found".into()))?,
        };
        ProcessImage::from_pe_on_disk(self, module.base, Some(&module.path))
    }

    /// 取当前平台的 PE 活体映像（Linux 上即 wine PE）。
    ///
    /// # Errors
    /// 与 [`Self::wine_pe`] 相同。
    #[cfg(target_os = "linux")]
    pub fn pe_image(&self, base_hint: Option<u64>) -> Result<ProcessImage<'_>, HostError> {
        self.wine_pe(base_hint)
    }
}

/// 一条 `/proc/<pid>/maps` 映射。
#[derive(Clone, Debug)]
pub struct MapEntry {
    /// 起始绝对地址。
    pub start: u64,
    /// 结束（不含）。
    pub end: u64,
    /// 读权限。
    pub readable: bool,
    /// 写权限。
    pub writable: bool,
    /// 执行权限。
    pub executable: bool,
    /// 文件映射偏移。
    pub offset: u64,
    /// 映射路径（匿名映射为空）。
    pub path: String,
}

/// 从 maps 文本里取每个路径的 `dev:inode`。
///
/// 缓存指纹要用它：同址重载（dlclose 后同路径新文件 dlopen，glibc 复用 vaddr）
/// 在本进程的 path 与 base 上看起来一模一样，只有 inode 变了。
#[cfg(target_os = "linux")]
fn map_inodes(text: &str) -> std::collections::HashMap<String, String> {
    let mut out: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        // start-end perms offset dev inode path…
        let _range = fields.next();
        let _perms = fields.next();
        let _offset = fields.next();
        let (Some(dev), Some(inode)) = (fields.next(), fields.next()) else {
            continue;
        };
        // The same rule parse_maps uses: the first token is the path. A path with
        // a space in it is truncated there too, and both must agree or the
        // lookup misses and the cache goes back to an empty inode.
        let path = fields.next().unwrap_or_default();
        if path.is_empty() {
            continue;
        }
        out.entry(path.to_string())
            .or_insert_with(|| format!("{dev}:{inode}"));
    }
    out
}
/// 解析 `/proc/<pid>/maps` 文本。
#[must_use]
pub fn parse_maps(text: &str) -> Vec<MapEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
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
        let offset = fields
            .next()
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .unwrap_or(0);
        let path = fields.nth(2).unwrap_or("").to_string();
        let bytes = perms.as_bytes();
        out.push(MapEntry {
            start,
            end,
            readable: bytes.first() == Some(&b'r'),
            writable: bytes.get(1) == Some(&b'w'),
            executable: bytes.get(2) == Some(&b'x'),
            offset,
            path,
        });
    }
    out
}

/// maps 里 `[vdso]` 映射的并集区间 `(start, end)`；没有 `[vdso]` 就是 `None`。
///
/// `time_probe` / `time_census` / `vdso` 三处同一口径：vDSO 可能被拆成多条映射，取并集。
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn vdso_range(entries: &[MapEntry]) -> Option<(u64, u64)> {
    entries
        .iter()
        .filter(|entry| entry.path == "[vdso]")
        .map(|entry| (entry.start, entry.end))
        .reduce(|acc, next| (acc.0.min(next.0), acc.1.max(next.1)))
}

/// 从 maps + 现场探测枚举模块。`read` 是内存读取回调（探测 `MZ` 头用）。
#[cfg(target_os = "linux")]
fn parse_modules(
    maps_text: &str,
    read: impl Fn(u64, usize) -> Result<Vec<u8>, HostError>,
) -> Vec<ModuleInfo> {
    let entries = parse_maps(maps_text);
    let mut out: Vec<ModuleInfo> = Vec::new();

    // 1) ELF：按路径分组（可执行映射为准），基址 = 最小起始。
    let mut elf: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
    for entry in &entries {
        if entry.path.is_empty() || !entry.executable {
            continue;
        }
        let slot = elf
            .entry(entry.path.clone())
            .or_insert((entry.start, entry.end));
        slot.0 = slot.0.min(entry.start);
        slot.1 = slot.1.max(entry.end);
    }
    for (path, (base, end)) in elf {
        out.push(ModuleInfo {
            base,
            size: end.saturating_sub(base),
            kind: ModuleKind::Elf,
            path,
        });
    }

    // 2) wine PE：每个可读映射的起始页探 `MZ`，现场解析 PE 头拿 SizeOfImage。
    let mut seen: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for entry in &entries {
        if !entry.readable || entry.offset != 0 || !seen.insert(entry.start) {
            continue;
        }
        let Ok(header) = read(entry.start, 0x400) else {
            continue;
        };
        let Some(pe) = PeImageHeader::parse(&header) else {
            continue;
        };
        out.push(ModuleInfo {
            base: entry.start,
            size: u64::from(pe.size_of_image),
            kind: ModuleKind::WinePe,
            // 主映像与内建 DLL 都可能文件映射；靠路径区分（e2e / CLI 按名选主映像）。
            path: entry.path.clone(),
        });
    }
    out.sort_by_key(|m| (m.base, m.path.clone()));
    out
}

/// wine 内建 DLL 的路径特征（Debian 布局与通用 /usr/lib/wine 布局都命中）。
#[cfg(target_os = "linux")]
fn is_wine_builtin(path: &str) -> bool {
    path.contains("/wine/")
        || path.contains("\\wine\\")
        || path.ends_with(".dll")
        || path.ends_with(".DLL")
}

/// 活体 PE 头（现场解析的最小集合）。
#[derive(Clone, Copy, Debug)]
pub struct PeImageHeader {
    /// `SizeOfImage`。
    pub size_of_image: u32,
    /// `AddressOfEntryPoint`（RVA）。
    pub entry_rva: u32,
}

impl PeImageHeader {
    /// 从映像基址处的头字节解析（读到节表即可，0x400 通常够）。
    ///
    /// 返回 `None` = 这不是 PE（探测语义，不是错误）。
    #[must_use]
    pub fn parse(header: &[u8]) -> Option<Self> {
        let read_u32 = |offset: usize| -> Option<u32> {
            header
                .get(offset..offset + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        if header.first() != Some(&b'M') || header.get(1) != Some(&b'Z') {
            return None;
        }
        let lfanew = read_u32(0x3c)? as usize;
        if header.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
            return None;
        }
        let optional = lfanew + 4 + 20;
        let size_of_image = read_u32(optional + 56)?;
        let entry_rva = read_u32(optional + 16)?;
        (size_of_image > 0 && size_of_image < 0x1000_0000).then_some(Self {
            size_of_image,
            entry_rva,
        })
    }
}

/// 活体进程里的一个 PE 映像：整像缓存 + RVA 寻址的 [`AddressSpace`]。
pub struct ProcessImage<'a> {
    /// 来源进程（诊断用；读取都走缓存映像）。
    pub process: &'a TargetProcess,
    /// 映像绝对基址。
    pub base: u64,
    /// `SizeOfImage`。
    pub size: u64,
    /// 入口 RVA。
    pub entry_rva: Option<u64>,
    /// 由 COFF Machine 与可选头魔数决定的容器（PE32 / PE32+）。
    pub container: Container,
    /// 同上的架构（x86 / x86-64）：活体发现必须按它解码，不能假定与宿主同位宽。
    pub arch: Arch,
    /// 现场解析的节表（PE 节头）。
    pub sections: Vec<SectionInfo>,
    /// 由节表导出的段表（`AddressSpace::segments` 的返回来源）。
    segments: Vec<Segment>,
    /// 整像缓存（RVA 寻址：`image[rva..rva+len]`）。
    image: Vec<u8>,
}

/// 磁盘 PE 文件头里的链接期 ImageBase（PE32 读 u32，PE32+ 读 u64）。
fn link_time_image_base(path: &str) -> Option<u64> {
    use std::io::Read as _;
    let mut header = [0u8; 0x400];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    let lfanew = u32::from_le_bytes(header.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if header.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let optional = lfanew + 24;
    match u16::from_le_bytes(header.get(optional..optional + 2)?.try_into().ok()?) {
        0x10B => Some(u64::from(u32::from_le_bytes(
            header.get(optional + 28..optional + 32)?.try_into().ok()?,
        ))),
        0x20B => Some(u64::from_le_bytes(
            header.get(optional + 24..optional + 32)?.try_into().ok()?,
        )),
        _ => None,
    }
}

impl<'a> ProcessImage<'a> {
    /// 兼容旧名的 wine PE 入口；实现与 [`Self::from_pe`] 完全相同。
    ///
    /// # Errors
    /// 与 [`Self::from_pe`] 相同。
    #[cfg(target_os = "linux")]
    pub fn from_wine_pe(process: &'a TargetProcess, base: u64) -> Result<Self, HostError> {
        Self::from_pe(process, base)
    }

    /// 现场解析并缓存一个 PE 模块（读取整个 `SizeOfImage`）。
    ///
    /// # Errors
    /// 头读取 / 解析失败，或映像超过 [`MAX_IMAGE_CACHE`]。
    pub fn from_pe(process: &'a TargetProcess, base: u64) -> Result<Self, HostError> {
        Self::from_pe_on_disk(process, base, None)
    }

    /// 同 [`Self::from_pe`]；给出模块文件路径时，把缓存映像头里的 ImageBase 恢复成磁盘
    /// 文件头里的链接期值。
    ///
    /// 加载器会把活体头里的 ImageBase 改写成实际基址，而 `.eh_frame` / DWARF 这类静态引用
    /// 不会被重定位、仍按链接期基址书写。恢复这一个字段后，静态管线里「首选基址回退」在活体
    /// 上同样成立；实际基址仍由 `base` 与 `ScanView::image_base` 提供，不受影响。
    ///
    /// # Errors
    /// 与 [`Self::from_pe`] 相同；文件读不到时保持头里的值，不报错。
    pub fn from_pe_on_disk(
        process: &'a TargetProcess,
        base: u64,
        path: Option<&str>,
    ) -> Result<Self, HostError> {
        let header = process
            .read_absolute(base, 0x400)
            .map_err(|e| HostError::PeParse(format!("{base:#x}: {e}")))?;
        let pe = PeImageHeader::parse(&header)
            .ok_or_else(|| HostError::PeParse(format!("no PE header at {base:#x}")))?;
        let lfanew =
            u32::from_le_bytes([header[0x3c], header[0x3d], header[0x3e], header[0x3f]]) as usize;
        let num_sections = u16::from_le_bytes([header[lfanew + 6], header[lfanew + 7]]) as usize;
        let optional_size = u16::from_le_bytes([header[lfanew + 20], header[lfanew + 21]]) as usize;
        let table = lfanew + 4 + 20 + optional_size;

        let mut sections = Vec::with_capacity(num_sections);
        for index in 0..num_sections {
            let Some(raw) = header.get(table + index * 40..table + index * 40 + 40) else {
                break;
            };
            let name = raw
                .iter()
                .take(8)
                .take_while(|b| **b != 0)
                .copied()
                .collect::<Vec<u8>>();
            let name = String::from_utf8_lossy(&name).into_owned();
            let virtual_size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let rva = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            let characteristics = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
            if virtual_size == 0 || rva == 0 {
                continue;
            }
            sections.push(SectionInfo {
                rva: u64::from(rva),
                size: u64::from(virtual_size),
                name,
                executable: characteristics & 0x2000_0000 != 0,
            });
        }
        sections.sort_by_key(|s| (s.rva, s.name.clone()));

        let machine = u16::from_le_bytes([header[lfanew + 4], header[lfanew + 5]]);
        let optional_magic = u16::from_le_bytes([header[lfanew + 24], header[lfanew + 25]]);
        let (container, arch) = match (machine, optional_magic) {
            (0x014C, 0x10B) => (Container::Pe32, Arch::X86),
            (0x8664, 0x20B) => (Container::Pe64, Arch::X86_64),
            (machine, optional_magic) => {
                return Err(HostError::PeParse(format!(
                    "unsupported PE machine {machine:#x} / optional header magic {optional_magic:#x} at {base:#x}"
                )));
            }
        };

        let size = u64::from(pe.size_of_image);
        if size > MAX_IMAGE_CACHE {
            return Err(HostError::PeParse(format!(
                "image {size:#x} exceeds cache cap {MAX_IMAGE_CACHE:#x}"
            )));
        }
        let mut image = process
            .read_absolute(base, usize::try_from(size).unwrap_or(usize::MAX))
            .map_err(|e| HostError::Proc(format!("image read at {base:#x}: {e}")))?;
        if let Some(link_time) = path.and_then(link_time_image_base) {
            let optional = lfanew + 24;
            let (offset, width) = if container == Container::Pe32 {
                (optional + 28, 4)
            } else {
                (optional + 24, 8)
            };
            if let Some(slot) = image.get_mut(offset..offset + width) {
                slot.copy_from_slice(&link_time.to_le_bytes()[..width]);
            }
        }

        let segments = sections
            .iter()
            .map(|s| Segment {
                rva: s.rva,
                size: s.size,
                perms: Perms {
                    read: true,
                    write: false,
                    execute: s.executable,
                },
            })
            .collect();

        Ok(Self {
            process,
            base,
            size,
            entry_rva: (pe.entry_rva != 0).then(|| u64::from(pe.entry_rva)),
            container,
            arch,
            sections,
            segments,
            image,
        })
    }

    /// 活体内容寻址指纹：与静态侧同一配方（identity v1，经
    /// [`kotama_image::module_id_from_sections`]）。
    ///
    /// 静态 = 文件映像（执行节按虚拟尺寸零填充），活体 = 进程内存直接读——
    /// 两侧应产出**同一个** [`ModuleId`]，这是「身份跨静态/动态成立」的验收断言。
    #[must_use]
    pub fn module_id(&self) -> ModuleId {
        let sections: Vec<(String, u64, u64, Vec<u8>)> = self
            .sections
            .iter()
            .filter(|s| s.executable)
            .map(|s| {
                (
                    s.name.clone(),
                    s.rva,
                    s.size,
                    self.read(s.rva, usize::try_from(s.size).unwrap_or(usize::MAX))
                        .unwrap_or(&[])
                        .to_vec(),
                )
            })
            .collect();
        kotama_image::module_id_from_sections(&sections)
    }

    /// 供 scan 用的视图字段：活体 PE 无符号表 / 调试信息（那是静态侧的强项），
    /// 函数发现靠 `.pdata` / 入口 / call 目标。
    #[must_use]
    pub fn empty_symbols(&self) -> &[SymbolInfo] {
        &[]
    }
}

impl AddressSpace for ProcessImage<'_> {
    fn segments(&self) -> &[Segment] {
        &self.segments
    }

    fn read(&self, rva: u64, length: usize) -> Option<&[u8]> {
        let start = usize::try_from(rva).ok()?;
        let end = start.checked_add(length)?;
        self.image.get(start..end)
    }
}

/// Test support shared by the modules that compile a target on the spot.
///
/// Every such test used to ask the same question the same wrong way: "did `cc`
/// succeed, or is there no `cc`?" - one `bool` for two different answers. A
/// compiler that is present and fails was reported as a skip, so a broken fixture
/// lane read as a green run. The question is split here: no compiler is `None`
/// and the test skips; a compiler that fails is a panic with its stderr.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod test_support {
    /// 一个表已经 **稳定** 的靶子。
    ///
    /// `Command::spawn` 返回时子进程常常还没 exec；`/proc/<pid>/exe` 指向约定程序时
    /// exec 发生了，但**载入器还没装完**——libc 要再过不到一毫秒才进 maps（seam
    /// 实测空闲与负载各 10 次，0.4–0.9 ms）。取在窗口里的参考表会少一行，而稍后
    /// 的读不少，于是并发/连续比较红——整套并行时才稳定暴露（空闲 1/32、负载
    /// 3/20）。所以这里等到 **连续两次模块表相等** 才返回：测试关心的是表，就以表
    /// 自己为准。
    #[cfg(target_os = "linux")]
    pub(crate) fn spawned_after_exec(program: &str) -> (std::process::Child, i32) {
        spawned_after_exec_with(program, &[])
    }

    /// 同 [`spawned_after_exec`]，但给子进程环境变量（如 `LD_PRELOAD`）。
    pub(crate) fn spawned_after_exec_with(
        program: &str,
        env: &[(&str, &str)],
    ) -> (std::process::Child, i32) {
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", &format!("exec {program} 30")])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        for (key, value) in env {
            command.env(key, value);
        }
        let child = command.spawn().expect("spawn a target");
        let pid = i32::try_from(child.id()).expect("pid fits");
        let exe = format!("/proc/{pid}/exe");
        let wanted = program.rsplit('/').next().unwrap_or(program);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !std::fs::read_link(&exe)
            .ok()
            .and_then(|path| path.file_name().map(|name| name == wanted))
            .unwrap_or(false)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "{program} never showed up as the target image"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Now the loader. exe naming the program is not the image being mapped:
        // the first read can still find no table and refuse it. A refused or
        // changing read is "not settled yet"; only two reads in a row that agree
        // are.
        let target = crate::TargetProcess::open(pid).expect("open the settled target");
        let mut previous = None;
        loop {
            let current = target.modules().ok();
            if let (Some(before), Some(now)) = (&previous, &current) {
                if before == now {
                    break;
                }
            }
            previous = current;
            assert!(
                std::time::Instant::now() < deadline,
                "the module table never settled: {previous:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        drop(target);
        (child, pid)
    }

    /// A child process a test can open as a target, reaped on drop.
    ///
    /// Three modules kept a private copy of this; it lives here now. The spawn
    /// waits a moment so the child has mapped its libraries before the test reads
    /// them - not a guarantee, but the same one every copy made.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) struct Spawned {
        pub child: std::process::Child,
        /// The probe's directory, removed on drop so a pid reused later does not
        /// meet a stale directory of the same name.
        probe_dir: Option<std::path::PathBuf>,
    }

    impl Drop for Spawned {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(dir) = self.probe_dir.take() {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    impl Spawned {
        /// Spawn `program` with `args`, with no stdio, and give it a moment.
        pub(crate) fn new(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Self {
            let child = std::process::Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn the target");
            std::thread::sleep(std::time::Duration::from_millis(300));
            Self {
                child,
                probe_dir: None,
            }
        }

        /// The pid, as a target takes it.
        pub(crate) fn pid(&self) -> i32 {
            i32::try_from(self.child.id()).expect("pid fits i32")
        }

        /// A process that calls `nanosleep` in a loop, built here.
        ///
        /// The time-API tests need a target that imports `nanosleep` - that is
        /// what puts libc's clock entries in its maps. `/bin/sleep` was the sample,
        /// which made every one of those tests a claim about the system's binary.
        /// This one is built from four lines of C, so the import is the test's own.
        /// `None` when there is no `cc`; the test skips by name.
        pub(crate) fn nanosleeper() -> Option<Self> {
            let path = nanosleeper_path()?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }

        /// 导入 `clock_gettime` / `gettimeofday` / `time`，但先阻塞（`while (!go) pause()`，
        /// 不导入任何可缩放 API）再调用——
        /// 侦察看到的是懒绑定 PLT 桩。
        #[cfg(target_arch = "x86_64")]
        pub(crate) fn lazy_clock() -> Option<Self> {
            let path = clock_probe_path(false)?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }

        /// 链接到本地 `libfakeclock.so`，启动即调用三只时钟 API 然后 pause 阻塞——侦察看到的是
        /// 已解析到共享库实现（`other`）的入口，供安装器验证已解析槽的 GOT 改写。
        #[cfg(target_arch = "x86_64")]
        pub(crate) fn fake_clock() -> Option<Self> {
            let path = clock_probe_path(true)?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }

        /// 链接到本地 `libclockuser.so`（一个调 `clock_gettime` / `nanosleep` 的函数）但从不调用它、
        /// 只 `pause` 阻塞——主映像不导入任何时间 API，库自己的槽是懒绑定 PLT 桩。多模块普查
        /// 用它验证库那一行被看见、主映像不列。
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        pub(crate) fn clock_user() -> Option<Self> {
            let path = clock_user_path()?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }

        /// 把一个非 ELF 的垃圾文件 `mmap(PROT_EXEC)` 后 `pause`——模块表把它列为 ELF 模块、
        /// 活体 ELF 却读不出。多模块普查用它验证「读不出 ELF 的模块进 `skipped`、不静默吞」。
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        pub(crate) fn junk_exec() -> Option<Self> {
            let path = junk_exec_path()?;
            let junk = path.parent().map(std::path::Path::to_path_buf);
            // The mapped file sits next to the binary (junk_exec_path writes it
            // there) so the same probe_dir cleans both up.
            let junk_file = path.with_file_name("junk.bin");
            let junk_arg = junk_file.to_string_lossy().into_owned();
            let mut spawned = Self::new(&path, &[junk_arg.as_str()]);
            spawned.probe_dir = junk;
            Some(spawned)
        }

        /// 把一个 `volatile` 标志与一段 `MAP_SHARED` 只读映射的地址依次打到 stdout 前两行、然后轮询
        /// 标志：停全线程把标志写成 1，靶子放开后自己退出 7；只读共享映射读得出、写不进，
        /// 供「后一处写失败回滚前一处」使用。stdout 由调用方接管道读地址。
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        pub(crate) fn patch_flag_path() -> Option<std::path::PathBuf> {
            patch_probe_path("patch-flag", b"#include <stdio.h>\n#include <unistd.h>\n#include <sys/mman.h>\n#include <fcntl.h>\nvolatile int kotama_flag = 0;\nint main(void) { printf(\"%lx\\n\", (unsigned long)(void *)&kotama_flag); int fd = open(\"/dev/zero\", O_RDONLY); void *ro = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0); printf(\"%lx\\n\", (unsigned long)ro); fflush(stdout); while (!kotama_flag) usleep(1000); return 7; }\n")
        }

        /// 一个只自旋的靶子：把自旋函数的地址打到 stdout 第一行然后永不停歇地空转——
        /// 停住时 `rip` 就在循环里，供「线程正在被写字节里执行」的拒绝路径使用。
        #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
        pub(crate) fn patch_spin_path() -> Option<std::path::PathBuf> {
            patch_probe_path("patch-spin", b"#include <stdio.h>\nvoid kotama_spin(void) { for (;;) {} }\nint main(void) { printf(\"%lx\\n\", (unsigned long)(void *)&kotama_spin); fflush(stdout); kotama_spin(); return 0; }\n")
        }

        /// 一个只忙等、不导入任何时间 API 的目标：安装器对它应按名拒绝。
        #[cfg(target_arch = "x86_64")]
        pub(crate) fn busy_loop() -> Option<Self> {
            let path = busy_loop_path()?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }

        /// 一个静态链接的 32 位 x86 循环进程（`as --32` + `ld -m elf_i386`），
        /// 让安装器的目标位数门可以被真实进程端到端验证。
        #[cfg(target_arch = "x86_64")]
        pub(crate) fn i386_loop() -> Option<Self> {
            let path = i386_loop_path()?;
            let mut spawned = Self::new(&path, &[]);
            spawned.probe_dir = path.parent().map(std::path::Path::to_path_buf);
            Some(spawned)
        }
    }

    /// Build the nanosleep probe and return its path; `None` when there is no `cc`.
    ///
    /// Only a missing compiler is a skip. A directory that cannot be made or a
    /// source that cannot be written is a failure and panics: folding it into
    /// the skip would print "no cc" on a machine that has one, and the test
    /// would pass for a reason that is not true. The directory stays: a caller
    /// that spawns the file itself needs it there, and a spawned one keeps its
    /// mapping after the directory goes.
    pub(crate) fn nanosleeper_path() -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-nanosleeper-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // `create_dir`, not `create_dir_all`: a stale directory of the same name
        // must surface as an error, not be reused - it could hold someone else's
        // binary. The name carries the pid and a counter, so a collision is a
        // finding.
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the probe directory {}: {error}", dir.display()));
        let source = dir.join("nanosleeper.c");
        let binary = dir.join("nanosleeper");
        std::fs::write(
            &source,
            b"#include <time.h>\nint main(void){struct timespec t={30,0};for(;;)nanosleep(&t,0);return 0;}\n",
        )
        .unwrap_or_else(|error| panic!("write the probe source {}: {error}", source.display()));
        // No `cc`: take the directory back out, so a skip leaves nothing behind
        // for a later pid to meet. Anything else that goes wrong inside `cc` is
        // a panic, and a panicking test's directory is the least of it.
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// 编译一个时间 API 探针。`fake` 为真时另编 `libfakeclock.so` 并让主程序
    /// 链接它（调用会解析到那个库）；否则主程序只导入 glibc 的三只 API，且在
    /// 调用之前阻塞（懒绑定）。
    ///
    /// 只在无 `cc` 时返回 `None`；编译失败由 `cc` panic。目录留给调用方，
    /// [`Spawned`] 的 `probe_dir` 负责在 drop 时删掉。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn clock_probe_path(fake: bool) -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-clock-probe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the clock probe dir {}: {error}", dir.display()));
        let source = dir.join("clock_probe.c");
        let binary = dir.join("clock_probe");
        let target_source: &[u8] = if fake {
            b"#include <time.h>\n#include <sys/time.h>\n#include <unistd.h>\nvolatile long sink;\nint main(void) { struct timespec ts; struct timeval tv; clock_gettime(CLOCK_MONOTONIC, &ts); gettimeofday(&tv, 0); sink = ts.tv_sec; sink = tv.tv_sec; sink = time(0); for(;;)pause(); return 0; }\n"
        } else {
            b"#include <time.h>\n#include <sys/time.h>\n#include <unistd.h>\nvolatile long sink; volatile int go;\nint main(void) { while (!go) pause(); struct timespec ts; struct timeval tv; clock_gettime(CLOCK_MONOTONIC, &ts); gettimeofday(&tv, 0); sink = ts.tv_sec + tv.tv_sec + time(0); return 0; }\n"
        };
        std::fs::write(&source, target_source).unwrap_or_else(|error| {
            panic!("write the clock probe source {}: {error}", source.display())
        });
        if !fake {
            if cc(&[
                std::ffi::OsStr::new("-O0"),
                std::ffi::OsStr::new("-o"),
                binary.as_os_str(),
                source.as_os_str(),
            ])
            .is_none()
            {
                let _ = std::fs::remove_dir_all(&dir);
                return None;
            }
            return Some(binary);
        }
        let library_source = dir.join("fakeclock.c");
        let library = dir.join("libfakeclock.so");
        std::fs::write(
            &library_source,
            b"#include <time.h>\n#include <sys/time.h>\nvoid kotama_hook_body(void) {}\nint clock_gettime(clockid_t id, struct timespec *ts) { (void)id; ts->tv_sec = 11; ts->tv_nsec = 0; return 0; }\nint gettimeofday(struct timeval *tv, void *tz) { (void)tz; tv->tv_sec = 22; tv->tv_usec = 0; return 0; }\ntime_t time(time_t *out) { time_t t = 33; if (out) *out = t; return t; }\n",
        )
        .unwrap_or_else(|error| {
            panic!(
                "write the fake clock library source {}: {error}",
                library_source.display()
            )
        });
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-shared"),
            std::ffi::OsStr::new("-fPIC"),
            std::ffi::OsStr::new("-o"),
            library.as_os_str(),
            library_source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        let link_dir = format!("-L{}", dir.display());
        let rpath = format!("-Wl,-rpath,{}", dir.display());
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
            std::ffi::OsStr::new(&link_dir),
            std::ffi::OsStr::new(&rpath),
            std::ffi::OsStr::new("-Wl,--no-as-needed"),
            std::ffi::OsStr::new("-lfakeclock"),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// 编 `libclockuser.so` 与一个链接它却不调用它的主程序；只在无 `cc` 时返回 `None`。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn clock_user_path() -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-clock-user-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the clock user dir {}: {error}", dir.display()));
        let library_source = dir.join("clockuser.c");
        let library = dir.join("libclockuser.so");
        std::fs::write(
            &library_source,
            b"#include <time.h>\nstruct timespec kotama_tick = {0, 5000000};\nvoid kotama_use_clock(struct timespec *out) { clock_gettime(CLOCK_MONOTONIC, out); nanosleep(&kotama_tick, 0); }\n",
        )
        .unwrap_or_else(|error| {
            panic!(
                "write the clock user library source {}: {error}",
                library_source.display()
            )
        });
        // Lazy PLT binding is what leaves the library's clock slots unresolved;
        // it is the toolchain default here, and -z lazy says so instead of
        // relying on it (the main program's flag does not decide the library's).
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-shared"),
            std::ffi::OsStr::new("-fPIC"),
            std::ffi::OsStr::new("-Wl,-z,lazy"),
            std::ffi::OsStr::new("-o"),
            library.as_os_str(),
            library_source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        let source = dir.join("clock_user.c");
        let binary = dir.join("clock_user");
        std::fs::write(
            &source,
            b"#include <unistd.h>\nstruct timespec;\nvoid kotama_use_clock(struct timespec *);\nint main(void) { for (;;) pause(); return 0; }\n",
        )
        .unwrap_or_else(|error| {
            panic!("write the clock user source {}: {error}", source.display())
        });
        let link_dir = format!("-L{}", dir.display());
        let rpath = format!("-Wl,-rpath,{}", dir.display());
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
            std::ffi::OsStr::new(&link_dir),
            std::ffi::OsStr::new(&rpath),
            std::ffi::OsStr::new("-Wl,--no-as-needed"),
            std::ffi::OsStr::new("-Wl,-z,lazy"),
            std::ffi::OsStr::new("-lclockuser"),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// 编一个把垃圾文件 `mmap(PROT_EXEC)` 的主程序（垃圾文件与它同目录、由 `probe_dir` 清理）；
    /// 只在无 `cc` 时返回 `None`。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn junk_exec_path() -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-junk-exec-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the junk exec dir {}: {error}", dir.display()));
        let source = dir.join("junk_exec.c");
        let binary = dir.join("junk_exec");
        let junk_file = dir.join("junk.bin");
        std::fs::write(&junk_file, [0x5au8; 4096])
            .unwrap_or_else(|error| panic!("write the junk file {}: {error}", junk_file.display()));
        std::fs::write(
            &source,
            b"#include <fcntl.h>\n#include <sys/mman.h>\n#include <unistd.h>\nint main(int argc, char **argv) { if (argc < 2) return 1; int fd = open(argv[1], O_RDWR); if (fd < 0) return 2; void *p = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0); if (p == MAP_FAILED) return 3; for (;;) pause(); return 0; }\n",
        )
        .unwrap_or_else(|error| {
            panic!("write the junk exec source {}: {error}", source.display())
        });
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// 编一个静态 32 位循环进程。缺 `as` 或 `ld` 时返回 `None`（按名跳过）；
    /// 工具存在但失败则 panic。目录留给 [`Spawned`] 的 `probe_dir` 清理。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn i386_loop_path() -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-i386-loop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the i386 probe dir {}: {error}", dir.display()));
        let source = dir.join("i386_loop.s");
        let object = dir.join("i386_loop.o");
        let binary = dir.join("i386_loop");
        std::fs::write(
            &source,
            b".global _start\n_start:\n  movl $29, %eax\n  int $0x80\n  jmp _start\n",
        )
        .unwrap_or_else(|error| {
            panic!("write the i386 probe source {}: {error}", source.display())
        });
        if run_tool(
            "as",
            &[
                std::ffi::OsStr::new("--32"),
                std::ffi::OsStr::new("-o"),
                object.as_os_str(),
                source.as_os_str(),
            ],
        )
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        if run_tool(
            "ld",
            &[
                std::ffi::OsStr::new("-m"),
                std::ffi::OsStr::new("elf_i386"),
                std::ffi::OsStr::new("-N"),
                std::ffi::OsStr::new("-o"),
                binary.as_os_str(),
                object.as_os_str(),
            ],
        )
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// 跑一个外部构建工具；缺失（`NotFound`）返回 `None`，失败 panic。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn run_tool(program: &str, args: &[&std::ffi::OsStr]) -> Option<()> {
        match std::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => Some(()),
            Ok(out) => panic!(
                "{program} failed to build a test fixture: {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => panic!("{program} could not be run: {err}"),
        }
    }

    /// 编一个把地址打到 stdout 的停写探针（`patch_flag_path` / `patch_spin_path` 共用）；
    /// 只在无 `cc` 时返回 `None`，其它失败 panic。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn patch_probe_path(name: &str, source_bytes: &[u8]) -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-{}-{}-{}",
            name,
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the {name} dir {}: {error}", dir.display()));
        let source = dir.join(format!("{name}.c"));
        let binary = dir.join(name);
        std::fs::write(&source, source_bytes).unwrap_or_else(|error| {
            panic!("write the {name} source {}: {error}", source.display())
        });
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        // The directory stays until the caller has spawned the binary (it is
        // mapped once exec'd); the caller removes it after reading the line.
        Some(binary)
    }

    /// 编一个忙等目标（`for(;;){}`）：无 `cc` 时返回 `None`。
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    fn busy_loop_path() -> Option<std::path::PathBuf> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-busy-loop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the busy-loop dir {}: {error}", dir.display()));
        let source = dir.join("busy_loop.c");
        let binary = dir.join("busy_loop");
        std::fs::write(
            &source,
            b"int main(void){for(;;){}return 0;}
",
        )
        .unwrap_or_else(|error| panic!("write the busy-loop source {}: {error}", source.display()));
        if cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(binary)
    }

    /// Dropping the handle reaps the child: nothing is left looping. A test
    /// that drops without reaping does not fail - it leaves the probe looping
    /// past the run - so the reap is pinned here rather than assumed.
    ///
    /// mutate: M52 (Drop does not reap).
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_a_spawned_child_reaps_it() {
        let Some(child) = Spawned::nanosleeper() else {
            eprintln!("skip: no cc to build the nanosleeper probe");
            return;
        };
        let pid = child.pid();
        let proc_entry = format!("/proc/{pid}");
        assert!(std::path::Path::new(&proc_entry).exists(), "{pid} live");
        let probe_dir = child
            .probe_dir
            .clone()
            .expect("the handle owns a directory");
        assert!(probe_dir.is_dir(), "{} left in place", probe_dir.display());
        drop(child);
        // The directory goes with the child: a pid reused later must not meet it.
        assert!(
            !probe_dir.exists(),
            "{} outlived the handle",
            probe_dir.display()
        );
        // Reaped: gone from /proc, not merely signalled.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::path::Path::new(&proc_entry).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "{pid} still in /proc after drop"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Run `cc` with `args`; `None` when there is no `cc` to run.
    ///
    /// "No `cc`" is whatever the OS reports as `NotFound` - which includes a `cc`
    /// whose interpreter line names a missing program, since `execve` cannot tell
    /// those apart either. Everything else that goes wrong is a panic.
    ///
    /// # Panics
    /// When `cc` runs and fails (its stderr is in the message), or cannot be run
    /// for a reason other than being absent. A fixture that does not compile is a
    /// finding, not a skip.
    pub(crate) fn cc(args: &[&std::ffi::OsStr]) -> Option<()> {
        match std::process::Command::new("cc")
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => Some(()),
            Ok(out) => panic!(
                "cc failed to build a test fixture ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => panic!("cc could not be run: {err}"),
        }
    }
}

#[cfg(test)]
mod tests {

    /// 两线程靶：主线程与一个 worker 都在睡。`Spawned` 在任何退出路径上
    /// kill + wait，`TwoThread` 的 drop 删目录——断言红了也不留靶子。
    #[cfg(target_os = "linux")]
    struct TwoThread {
        spawned: crate::test_support::Spawned,
        dir: std::path::PathBuf,
        pid: i32,
    }

    #[cfg(target_os = "linux")]
    impl Drop for TwoThread {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// 编一个两线程靶并起起来；无 `cc` 时返回 `None`（调用方打 skip 行）。
    #[cfg(target_os = "linux")]
    fn two_thread_target() -> Option<TwoThread> {
        // Unique per call: two tests share this fixture and run in parallel,
        // and a shared directory meant they fought over the same binary (cc
        // writing it while the other test's child was executing it).
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-mt-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // `create_dir`, not `create_dir_all`: a stale directory of the same name
        // must surface as an error, not be reused.
        std::fs::create_dir(&dir).expect("make the two-thread fixture directory");
        let source = dir.join("mt.c");
        let binary = dir.join("mt");
        std::fs::write(
            &source,
            r#"#include <pthread.h>
#include <unistd.h>
static void *spin(void *p) { (void)p; for (;;) usleep(1000); return 0; }
int main(void) { pthread_t t; pthread_create(&t, 0, spin, 0); for (;;) usleep(1000); }
"#,
        )
        .expect("write source");
        if crate::test_support::cc(&[
            "-O0".as_ref(),
            "-pthread".as_ref(),
            "-o".as_ref(),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skip: no cc to build the two-thread fixture");
            return None;
        }
        let spawned = crate::test_support::Spawned::new(&binary, &[]);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let pid = i32::try_from(spawned.child.id()).expect("pid fits");
        Some(TwoThread { spawned, dir, pid })
    }

    /// 断点是一个写进目标的字节：只落在可执行段。数据页上的 rva 按名拒
    /// （`NotCode`），而不是把 `0xCC` 写进数据里跑完再恢复。
    ///
    /// mutate: no-code-guard (a data page takes the breakpoint).
    #[cfg(target_os = "linux")]
    #[test]
    fn trace_module_refuses_a_data_page_by_name() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let process = TargetProcess::open(pid).expect("open the child");
        let id = process
            .module_fingerprints()
            .expect("fingerprints")
            .into_iter()
            .find(|(p, _)| p.ends_with("sleep"))
            .expect("sleep is mapped")
            .1;
        // rva 0 is the ELF header: mapped, readable, not executable.
        let refused = process
            .trace_module(&id, 0, std::time::Duration::from_millis(50))
            .expect_err("a data page is refused");
        assert!(matches!(refused, TraceError::NotCode), "{refused}");
        // The target was never attached: it is still running and exits normally.
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 多线程目标按名拒掉，而不是让 worker 撞上断点把进程杀掉还报 Ok。
    ///
    /// mutate: no-guard (attaching a two-thread target kills it with SIGTRAP).
    #[cfg(target_os = "linux")]
    #[test]
    fn trace_module_refuses_a_multi_threaded_target_by_name() {
        let Some(mut target) = two_thread_target() else {
            return;
        };
        let pid = target.pid;
        let process = TargetProcess::open(pid).expect("open the child");
        let id = process
            .module_fingerprints()
            .expect("fingerprints")
            .into_iter()
            .find(|(p, _)| p.ends_with("mt"))
            .expect("the target is mapped")
            .1;
        let refused = process
            .trace_module(&id, 0, std::time::Duration::from_millis(100))
            .expect_err("two threads are refused");
        assert!(
            matches!(refused, TraceError::Refused(2)),
            "the refusal carries the thread count: {refused}"
        );
        // Refused: no tracer holds the target and it is still running. This
        // holds the end state, not the order - a guard moved after attach
        // would also read TracerPid 0 here, since the session's drop detaches
        // before the refusal is answered. The order is read off the code.
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
        let tracer = status
            .lines()
            .find(|line| line.starts_with("TracerPid:"))
            .expect("TracerPid line");
        assert_eq!(tracer.trim(), "TracerPid:\t0", "nothing attached: {tracer}");
        assert!(
            target.spawned.child.try_wait().expect("wait").is_none(),
            "a refused trace must leave the target running"
        );
    }

    /// 门在 `attach` 里：任何调用方（CLI `live trace` 直调它）对多线程目标
    /// 都拿到同一个拒绝，而不是只护住 MCP 那条路。
    ///
    /// mutate: guard-only-in-trace_module (attach accepts a two-thread target).
    #[cfg(target_os = "linux")]
    #[test]
    fn attach_refuses_a_multi_threaded_target_by_name() {
        let Some(mut target) = two_thread_target() else {
            return;
        };
        let pid = target.pid;
        let refused = match crate::trace::TraceSession::attach(pid) {
            Ok(_) => panic!("two threads are refused"),
            Err(error) => error,
        };
        let text = refused.to_string();
        assert!(
            text.contains("has 2 threads"),
            "the refusal names the thread count: {text}"
        );
        // Nothing was attached: TracerPid stays 0 and the target still runs.
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
        let tracer = status
            .lines()
            .find(|line| line.starts_with("TracerPid:"))
            .expect("TracerPid line");
        assert_eq!(tracer.trim(), "TracerPid:\t0", "nothing attached: {tracer}");
        assert!(
            target.spawned.child.try_wait().expect("wait").is_none(),
            "a refused attach must leave the target running"
        );
    }

    /// uri → 绝对地址 → INT3 → 命中 → 分离：和 trace 自己的 e2e 同一个夹具，
    /// 但断点地址来自 `module_id` + RVA（`tick` 的符号），不是 /proc/maps 手算。
    /// 需要 `KOTAMA_LIVE_E2E=1` 和 `fixtures/generated/x86_64-linux-gnu/-O0/spin`。
    ///
    /// mutate: wrong-base (resolving through ModuleInfo.base misses the header page).
    #[cfg(target_os = "linux")]
    #[test]
    fn trace_module_resolves_the_uri_and_counts_ticks() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-linux-gnu/-O0/spin");
        if !fixture.exists() {
            panic!("fixture missing: build fixtures/generated/x86_64-linux-gnu/-O0/spin");
        }
        let fixture = fixture.canonicalize().expect("canonicalize fixture");
        let data = std::fs::read(&fixture).unwrap();
        let module = kotama_image::LoadedModule::parse(&data).unwrap();
        let tick = kotama_scan::discover(&module)
            .into_iter()
            .find(|f| f.name.as_deref() == Some("tick"))
            .expect("tick symbol present at -O0");
        let mut child = std::process::Command::new(&fixture)
            .arg("20")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn spin");
        let pid = i32::try_from(child.id()).expect("pid fits");
        std::thread::sleep(std::time::Duration::from_millis(700));

        let process = TargetProcess::open(pid).expect("open the child");
        let rows = process.module_fingerprints().expect("fingerprints");
        let (path, id) = rows
            .iter()
            .find(|(p, _)| p.ends_with("spin"))
            .expect("spin is mapped")
            .clone();
        // tick's RVA counts from the ELF header: the file's symtab value minus
        // its link-time image base, which for this fixture is the first LOAD.
        let hits = process
            .trace_module(&id, tick.rva, std::time::Duration::from_secs(2))
            .expect("trace runs");
        let total: u64 = hits.iter().map(|hit| hit.hits).sum();
        assert!(
            total >= 10,
            "tick runs 10x/s, traced 2s: {hits:?} (path {path})"
        );
        // Detached: the target runs to its natural exit.
        let status = child.wait().expect("wait");
        assert!(status.success(), "target died or misbehaved: {status}");
    }

    /// 缓存命中也要对：同一 handle 连调两次结果相等，并且与现算一致。
    ///
    /// mutate: cache-returns-anything (serving a constant on a hit passes the
    /// single-call tests).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_fingerprint_pass_agrees_with_the_first() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let process = TargetProcess::open(pid).expect("open the child");
        let first = process.module_fingerprints().expect("first");
        let second = process.module_fingerprints().expect("second");
        assert_eq!(first, second, "a cached id is the id it cached");
        for (path, id) in &first {
            let fresh = crate::live_elf::live_elf_preferring(&process, path, Some(path))
                .expect("recompute")
                .module_id()
                .to_hex();
            assert_eq!(
                *id, fresh,
                "what the cache served is what the image is: {path}"
            );
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 指纹是**内容**的指纹，不是形状：某个模块的 id 必须等于对同一 path
    /// 现算的 `live_elf(...).module_id().to_hex()`，且两个不同的镜像 id 不同。
    ///
    /// mutate: constant-fingerprint (pushing a constant 64-char id passes shape
    /// checks only).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_fingerprints_are_the_images_own_ids() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let process = TargetProcess::open(pid).expect("open the child");
        let rows = process
            .module_fingerprints()
            .expect("a live target has fingerprints");
        assert!(rows.len() > 1, "several images carry ids: {rows:?}");
        let (path, id) = rows
            .iter()
            .find(|(path, _)| path.contains("sleep"))
            .expect("the main image is there");
        let expected = crate::live_elf::live_elf(&process, path)
            .expect("the image reads")
            .module_id()
            .to_hex();
        assert_eq!(*id, expected, "the id is that image's own fingerprint");
        let mut ids: Vec<&str> = rows.iter().map(|(_, id)| id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), rows.len(), "distinct images have distinct ids");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 主映像也绑在 handle 上：目标 reap 之后，两条读者仍指向**打开时**那个
    /// image。按 pid 读会 ENOENT（或描述新进程）。
    ///
    /// mutate: exe-by-path (reopening /proc/<pid>/exe reports ENOENT here).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_exe_image_is_bound_to_the_handle_not_to_the_pid() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = TargetProcess::open(pid).expect("open the child");
        let live = target.exe_path().expect("a live target has an image");
        assert!(live.to_string_lossy().contains("sleep"), "{live:?}");
        let header = target
            .exe_header(5)
            .expect("a live target has an ELF header");
        assert_eq!(header, b"\x7fELF\x02");
        let _ = child.kill();
        let _ = child.wait();
        // The file outlives the task: both reads still answer for the image that
        // was opened, not for the pid.
        assert_eq!(
            target.exe_path().expect("the image outlives the task"),
            live,
            "the same image, not whatever the pid names now"
        );
        assert_eq!(
            target.exe_header(5).expect("the header outlives the task"),
            b"\x7fELF\x02"
        );
    }

    /// 非 UTF-8 的 maps 是错误，不是被修好的字符串：旧 read_to_string 报错，
    /// 本片换实现后仍然是错误。直接喂 read_whole_at 一个临时文件。
    ///
    /// mutate: lossy-maps (from_utf8_lossy keeps the bytes and returns Ok).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_non_utf8_maps_is_an_error() {
        use std::io::Write as _;
        let path = std::env::temp_dir().join(format!("kotama-maps-{}", std::process::id()));
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(b"7f00-7f10 r--p 00000000 00:00 0 /tmp/\xff\xfe\n")
            .expect("write");
        drop(file);
        let file = std::fs::File::open(&path).expect("reopen");
        let error = read_whole_at(&file).expect_err("invalid utf8 is an error");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
        let _ = std::fs::remove_file(&path);
    }
    use super::*;

    /// 模块表来自 handle 持有的 maps 描述符，不是按 pid 再查一次路径。
    ///
    /// 判别证据是**两种失败味道不同**：描述符绑 task，目标死后读到的是
    /// `ESRCH`（No such process）；按路径查会得到 `ENOENT`（No such file）。
    /// 前一种说明这张表不可能在 pid 复用后替别人回答。
    ///
    /// mutate: maps-by-path (reading /proc/<pid>/maps again reports ENOENT here).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_module_table_is_bound_to_the_handle_not_to_the_pid() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = TargetProcess::open(pid).expect("open the child");
        assert!(!target
            .modules()
            .expect("a live target has modules")
            .is_empty());
        let _ = child.kill();
        let _ = child.wait();
        // The handle still exists; the process does not.
        let error = target.modules().expect_err("a dead target has no table");
        let message = error.to_string();
        assert!(
            message.contains("(os error 3)"),
            "the descriptor fails as ESRCH, which a path read would not: {message}"
        );
        assert!(
            !message.contains("(os error 2)"),
            "a path lookup leaked through with ENOENT: {message}"
        );
    }

    /// maps_text 也是从描述符读的：reap 之后读得到 ESRCH，而按 pid 重读会得到
    /// ENOENT。五处调用方（exports / live_elf / pointer / scanner / time_probe）
    /// 都走它，所以这一条钉的是它们共用的那条路。
    ///
    /// mutate: maps-by-path (a caller reopening /proc/<pid>/maps reports ENOENT).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_maps_text_is_bound_to_the_handle_not_to_the_pid() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = TargetProcess::open(pid).expect("open the child");
        assert!(
            target
                .maps_text()
                .expect("a live target has maps")
                .contains("/bin/sleep")
                || target
                    .maps_text()
                    .expect("a live target has maps")
                    .contains("/usr/bin/sleep")
        );
        let _ = child.kill();
        let _ = child.wait();
        let error = target.maps_text().expect_err("a dead target has no maps");
        let message = error.to_string();
        assert!(
            message.contains("(os error 3)"),
            "the descriptor fails as ESRCH, which a path read would not: {message}"
        );
        assert!(
            !message.contains("(os error 2)"),
            "a path lookup leaked through with ENOENT: {message}"
        );
    }

    /// 同一 handle 上的并发读取：registry 经 Arc<Session> 把同一会话交给面的每个
    /// 调用方，共享游标的 seek+read 会互相撕裂（实测 20% 返回空/短表）。位置读不碰
    /// 游标，那种撕裂消失；procfs 自己的 seq_file 游标仍会让文本交错，表稳是因为
    /// parse_modules 按基址去重——所以这条比较的是表，不是文本。
    ///
    /// mutate: shared-cursor (seek-then-read on one descriptor tears under load).
    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_module_reads_on_one_handle_agree() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = TargetProcess::open(pid).expect("open the child");
        let expected = std::sync::Arc::new(target.modules().expect("a reference table"));
        assert!(expected.len() > 1, "a real target maps several images");
        let shared = std::sync::Arc::new(target);
        let mut handles = Vec::new();
        for _ in 0..6 {
            let shared = std::sync::Arc::clone(&shared);
            let expected = std::sync::Arc::clone(&expected);
            handles.push(std::thread::spawn(move || {
                for _ in 0..400 {
                    let table = shared.modules().expect("every read succeeds");
                    assert_eq!(table, *expected, "no torn table");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("no panic");
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 连续两次调用给同一张表：位置读每次都从头开始，不依赖上次读到的位置。
    ///
    /// mutate: no-rewind (a shared offset leaves the second call with nothing).
    #[cfg(target_os = "linux")]
    #[test]
    fn two_consecutive_module_reads_agree() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = TargetProcess::open(pid).expect("open the child");
        let first = target.modules().expect("first");
        let second = target.modules().expect("second");
        assert_eq!(first, second, "the whole table, not just its length");
        assert!(
            second.len() > 1,
            "the second read is not empty: {}",
            second.len()
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    /// 目标 exec 之后，同一描述符读到的地址空间已经不是打开时那个：mm 换了，maps
    /// 读出来是空的。这不是「没有模块」，是「这张表描述的东西没了」——必须报错，
    /// 不能答一张空表（seam 实测：read_absolute 报错而旧写法 modules() 返回 Ok(空)）。
    ///
    /// mutate: empty-is-a-table (answering Ok(vec![]) when maps reads empty).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_target_that_executed_away_has_no_module_table() {
        use std::io::BufRead as _;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "echo ready; read line; exec /bin/sleep 30"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a target that will exec");
        let pid = i32::try_from(child.id()).expect("pid fits");
        // The shell has already exec'd once, into itself; the handle binds to
        // that address space rather than to a fork copy about to vanish.
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("read the ready line");
        assert_eq!(line.trim(), "ready");
        let target = TargetProcess::open(pid).expect("open the shell");
        assert!(target.modules().expect("the shell has a table").len() > 1);
        // Tell it to exec; the descriptor now belongs to an address space that is gone.
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(
                b"go
",
            )
            .expect("tell it to exec");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match target.modules() {
                Err(error) => {
                    let message = error.to_string();
                    assert!(
                        message.contains("no address space"),
                        "the empty maps is named as such: {message}"
                    );
                    break;
                }
                Ok(table) if std::time::Instant::now() < deadline => {
                    assert!(
                        table.len() > 1,
                        "a live shell has rows, an exec'd one has none"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Ok(table) => panic!("exec never happened; still {} rows", table.len()),
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn fixture(rel: &str) -> Option<std::path::PathBuf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated")
            .join(rel);
        if path.exists() {
            Some(path)
        } else if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
            panic!(
                "required fixture missing: {}; run tools/build_fixtures.py",
                path.display()
            );
        } else {
            None
        }
    }

    /// 两种头宽都读得到：PE32+（x64 夹具）取 u64，PE32（x86 夹具）取 u32。对照值是
    /// `kotama-image` 对同一文件的完整解析——两个独立的读者必须给出同一个 ImageBase。
    #[test]
    fn link_time_image_base_reads_both_header_widths() {
        for rel in [
            "x86_64-windows-gnu/-O2/spin.exe",
            "x86-windows-gnu/-O2/spin.exe",
        ] {
            let Some(path) = fixture(rel) else {
                eprintln!("skip: {rel} not built");
                continue;
            };
            let parsed = kotama_image::LoadedModule::parse(&std::fs::read(&path).unwrap()).unwrap();
            let base = link_time_image_base(path.to_str().expect("utf-8 path"));
            assert_eq!(base, Some(parsed.image_base), "{rel}");
        }
    }

    /// 一个最小的 PE32+ 头：`e_lfanew = 0x80`，签名 `PE\0\0`，可选头魔数 `0x20B`，
    /// ImageBase `0x1_4000_0000` 落在可选头 +24——有效字段全在前 0x100 字节之内。
    /// `patch` 负责把它弄坏。
    fn minimal_pe_header(patch: impl FnOnce(&mut [u8; 0x400])) -> [u8; 0x400] {
        const LFANEW: usize = 0x80;
        const OPTIONAL: usize = LFANEW + 24;
        let mut header = [0u8; 0x400];
        header[..2].copy_from_slice(b"MZ");
        header[0x3C..0x40].copy_from_slice(&(LFANEW as u32).to_le_bytes());
        header[LFANEW..LFANEW + 4].copy_from_slice(b"PE\0\0");
        header[OPTIONAL..OPTIONAL + 2].copy_from_slice(&0x20B_u16.to_le_bytes());
        header[OPTIONAL + 24..OPTIONAL + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes());
        patch(&mut header);
        header
    }

    fn write_sample(dir: &std::path::Path, name: &str, bytes: &[u8]) -> String {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().expect("utf-8 path").to_owned()
    }

    /// 读不出基址的输入，一条分支一个样本。正对照在先：没弄坏的最小头读得出
    /// `0x1_4000_0000`，否则后面的 `None` 什么也证明不了。样本是临时目录里手写的头，
    /// 任何宿主上都成立；最后再拿仓里的 `Cargo.lock` 当一个真实的非 PE 文件。
    #[test]
    fn link_time_image_base_rejects_what_is_not_a_pe() {
        assert_eq!(
            link_time_image_base("definitely-not-a-file.dll"),
            None,
            "no such file"
        );

        let dir = std::env::temp_dir().join(format!("kotama-image-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 可选头紧跟在 0x80 的签名再过 24 字节。
        const OPTIONAL: usize = 0x80 + 24;
        let intact = write_sample(&dir, "intact.bin", &minimal_pe_header(|_| {}));
        assert_eq!(
            link_time_image_base(&intact),
            Some(0x1_4000_0000),
            "the intact sample reads as a PE32+"
        );

        // 截断的合法头：有效字段都在，只是文件不足 0x400 字节。把短文件当读满的读者
        // 会读出基址——全零的短文件做不到这一点，它本来就不是 PE。
        let short = write_sample(&dir, "short.bin", &minimal_pe_header(|_| {})[..0x100]);
        for (what, path) in [
            (
                "signature is not PE",
                write_sample(
                    &dir,
                    "no-signature.bin",
                    &minimal_pe_header(|h| {
                        h[0x80..0x84].copy_from_slice(b"XX\0\0");
                    }),
                ),
            ),
            (
                "optional header magic is unknown",
                write_sample(
                    &dir,
                    "unknown-magic.bin",
                    &minimal_pe_header(|h| {
                        h[OPTIONAL..OPTIONAL + 2].copy_from_slice(&0x1234_u16.to_le_bytes());
                    }),
                ),
            ),
            (
                "signature offset runs past the header",
                write_sample(
                    &dir,
                    "far-lfanew.bin",
                    &minimal_pe_header(|h| {
                        h[0x3C..0x40].copy_from_slice(&0x3FE_u32.to_le_bytes());
                    }),
                ),
            ),
            ("file is shorter than a header", short),
        ] {
            assert_eq!(link_time_image_base(&path), None, "{what}");
        }
        let _ = std::fs::remove_dir_all(&dir);

        let lock = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
        assert_eq!(
            link_time_image_base(lock.to_str().expect("utf-8 path")),
            None
        );
    }

    /// 运行中的测试二进制自己就是 PE，且 ImageBase 按 64K 对齐。这个样本只在 Windows
    /// 宿主上成立；别的宿主上跑的是上面两条夹具测试。
    #[cfg(windows)]
    #[test]
    fn link_time_image_base_reads_the_running_binary() {
        let exe = std::env::current_exe().expect("current exe");
        let base =
            link_time_image_base(exe.to_str().expect("utf-8 path")).expect("test binary is a PE");
        assert!(
            base.is_multiple_of(0x1_0000),
            "ImageBase must be 64K aligned: {base:#x}"
        );
    }

    /// 宿主进程自己的主模块是一张 PE 映像，按 x64 解码——只有 Windows 宿主如此。
    /// Linux 上对应的活体检查是 `live_e2e_wine_pe_identity`（wine 拉起的 PE）。
    #[cfg(windows)]
    #[test]
    fn live_image_reports_host_arch() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let module = process
            .modules()
            .expect("self modules")
            .into_iter()
            .find(|module| module.path.to_ascii_lowercase().ends_with(".exe"))
            .expect("self main module");
        let image = process.pe_image(Some(module.base)).expect("self image");
        assert_eq!(image.container, Container::Pe64);
        assert_eq!(image.arch, Arch::X86_64);
    }

    #[test]
    fn parses_maps_lines() {
        let text = "7f0a00000000-7f0a00010000 r-xp 00000000 08:01 1234 /usr/lib/libc.so\n\
                    7f0a00010000-7f0a00011000 rw-p 00000000 00:00 0\n";
        let entries = parse_maps(text);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].executable && entries[0].path.contains("libc"));
        assert!(entries[1].writable && entries[1].path.is_empty());
    }

    #[test]
    fn pe_header_probe_rejects_non_pe() {
        assert!(PeImageHeader::parse(b"ELF\x00garbage").is_none());
        assert!(PeImageHeader::parse(&[0u8; 0x400]).is_none());
    }

    #[test]
    fn pe_header_probe_accepts_synthetic_pe() {
        let mut header = [0u8; 0x400];
        header[0] = b'M';
        header[1] = b'Z';
        let lfanew = 0x80usize;
        header[0x3c..0x40].copy_from_slice(&u32::to_le_bytes(lfanew as u32));
        header[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
        let optional = lfanew + 4 + 20;
        header[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        header[optional + 16..optional + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
        header[optional + 56..optional + 60].copy_from_slice(&0x2_0000_u32.to_le_bytes());
        let pe = PeImageHeader::parse(&header).unwrap();
        assert_eq!(pe.entry_rva, 0x1000);
        assert_eq!(pe.size_of_image, 0x2_0000);
    }

    /// 环境门控的活体 e2e（宿主机跑：`KOTAMA_LIVE_E2E=1` + wine + 夹具在位）。
    ///
    /// 流程：wine 拉起 spin.exe → 等心跳 → /proc 探测 PE 模块 → 活体 ModuleId ==
    /// 静态文件 ModuleId（内容寻址身份跨静态/活体的验收断言）→ discover 出函数表。
    #[test]
    #[cfg(target_os = "linux")]
    fn live_e2e_wine_pe_identity() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-windows-gnu/-O2/spin.exe");
        if !fixture.exists() {
            panic!("fixture missing: run tools/build_fixtures.py first");
        }
        let wine = "/usr/lib/wine/wine64";

        let mut child = std::process::Command::new(wine)
            .arg(&fixture)
            .arg("20")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn wine");
        let pid = child.id() as i32;

        // 等待 PE 映像映射完成（循环探测，最多 15s）。
        let target = loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let Ok(process) = TargetProcess::open(pid) else {
                continue;
            };
            if let Ok(modules) = process.modules() {
                if modules.iter().any(|m| m.kind == ModuleKind::WinePe) {
                    break process;
                }
            }
            drop(process);
        };

        // 显式选主映像（maps 里第一个 MZ 是 wine 内建 DLL——首轮 e2e 实抓的坑）。
        let modules = target.modules().expect("modules");
        let main = modules
            .iter()
            .find(|m| m.kind == ModuleKind::WinePe && m.path.ends_with("spin.exe"))
            .expect("spin.exe image module");
        let image = target.wine_pe(Some(main.base)).expect("wine pe image");
        let live_id = image.module_id();
        let static_id = kotama_image::LoadedModule::parse(&std::fs::read(&fixture).unwrap())
            .unwrap()
            .module_id();
        assert_eq!(
            live_id, static_id,
            "content-addressed identity must survive static→live"
        );

        // 同一条发现管线跑活体：pdata 证据的函数必须在场。
        let functions = kotama_scan::discover_with(
            kotama_scan::ScanView {
                container: kotama_image::Container::Pe64,
                arch: kotama_image::Arch::X86_64,
                image_base: 0,
                entry_rva: image.entry_rva,
                sections: &image.sections,
                symbols: image.empty_symbols(),
                dynamic_symbols: image.empty_symbols(),
                debug_functions: image.empty_symbols(),
                eh_frame_functions: image.empty_symbols(),
            },
            &image,
        );
        assert!(
            functions
                .iter()
                .any(|f| f.evidence.contains(&kotama_scan::Evidence::Pdata)),
            "live discovery should find pdata-backed functions"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    /// P3 活体 e2e：CE 等价闭环（diff 定位 → 冻结 → 目标自己的打印被钉住）。
    ///
    /// 验收链：快照 diff 在 PE 映像范围内找到自增的 `hot_counter` → `Session::with_write`
    /// 冻结它 → spin.exe **自己打印**的计数停在冻结值上（外部可观测的行为改变）。
    /// 同时钉门禁负对照的活体形态：只读会话 freeze 必须被拒。
    #[test]
    #[cfg(target_os = "linux")]
    fn live_e2e_scan_freeze_pins_target_output() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live e2e");
            return;
        }
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-windows-gnu/-O2/spin.exe");
        if !fixture.exists() {
            panic!("fixture missing: run tools/build_fixtures.py first");
        }
        use std::io::BufRead;
        use std::sync::Mutex;

        let mut child = std::process::Command::new("/usr/lib/wine/wine64")
            .arg(&fixture)
            .arg("30")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn wine");
        let pid = child.id() as i32;
        let stdout = child.stdout.take().expect("stdout");
        let lines = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = std::sync::Arc::clone(&lines);
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout)
                    .lines()
                    .map_while(Result::ok)
                {
                    lines.lock().expect("lines lock").push(line);
                }
            })
        };

        // 1) 等 PE 映像。
        let target = loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let Ok(process) = TargetProcess::open(pid) else {
                continue;
            };
            if let Ok(modules) = process.modules() {
                if modules
                    .iter()
                    .any(|m| m.kind == ModuleKind::WinePe && m.path.ends_with("spin.exe"))
                {
                    break process;
                }
            }
            drop(process);
        };
        let modules = target.modules().expect("modules");
        let main = modules
            .iter()
            .find(|m| m.kind == ModuleKind::WinePe && m.path.ends_with("spin.exe"))
            .expect("spin image");

        // 2) 门禁负对照（活体形态）：只读会话必须拒绝冻结。
        {
            let Ok(read_only) = TargetProcess::open(pid) else {
                panic!("reopen");
            };
            let session = control::Session::read_only(read_only);
            assert!(matches!(
                session.freeze(main.base, control_freeze_value(), 20),
                Err(HostError::CapabilityDenied(_))
            ));
        }

        // 3) diff 定位 hot_counter：映像范围内、值小幅度增长的字。
        let before = scanner::Snapshot::capture(&target).expect("snapshot A");
        std::thread::sleep(std::time::Duration::from_millis(1600));
        let after = scanner::Snapshot::capture(&target).expect("snapshot B");
        let image_end = main.base + main.size;
        let candidates: Vec<scanner::Change> = scanner::diff(&before, &after)
            .into_iter()
            .filter(|change| change.address >= main.base && change.address < image_end)
            .filter(|change| change.new > change.old && change.new - change.old < 64)
            .collect();
        assert!(
            !candidates.is_empty(),
            "hot_counter word not found in image range"
        );
        let counter_address = candidates[0].address;

        // 4) 读当前值并冻结。
        let current = target
            .read_absolute(counter_address, 4)
            .expect("read counter");
        let frozen = u32::from_le_bytes([current[0], current[1], current[2], current[3]]);
        let write_session = control::Session::with_write(target).expect("with_write");
        let handle = write_session
            .freeze(counter_address, scanner::Value::U32(frozen), 20)
            .expect("freeze");

        // 5) 目标自己的输出被钉住。
        //
        // 断言性质取「**有界**」而非「恒等」：冻结重写 20ms vs 目标 tick 100ms，最多漏
        // 一个 tick 的增量（i&3 ≤ 3）进打印值——CE 同款竞态。不冻结时 hot_counter 单调
        // 无界增长（每秒 ≈ +10），所以「冻结后所有打印 ≤ frozen + 8」就是钉住的充分证据。
        let before_freeze_count = lines.lock().expect("lines lock").len();
        std::thread::sleep(std::time::Duration::from_millis(4000));
        let all_lines = lines.lock().expect("lines lock").clone();
        drop(handle);
        let _ = child.kill();
        let _ = child.wait();
        let _ = sink.join();
        let printed: Vec<u32> = all_lines
            .iter()
            .filter_map(|line| line.strip_prefix("spin: ").and_then(|v| v.parse().ok()))
            .collect();
        let after_freeze: Vec<u32> = printed[before_freeze_count.min(printed.len())..].to_vec();
        assert!(
            after_freeze.len() >= 3,
            "not enough post-freeze lines: {printed:?}"
        );
        assert!(
            after_freeze.iter().all(|value| *value <= frozen + 8),
            "output not pinned: after_freeze={after_freeze:?} frozen={frozen} all={printed:?}"
        );
        // 冻结前确实在涨（对照组，避免「本来就平」的假阳性）。
        assert!(
            printed.len() >= 2 && printed[1] > printed[0],
            "pre-freeze growth missing: {printed:?}"
        );
    }

    /// 负对照用的冻结值（不真正落到写——门禁应先拒）。
    #[cfg(target_os = "linux")]
    fn control_freeze_value() -> scanner::Value {
        scanner::Value::U32(0x7f7f_7f7f)
    }
    /// A file's function table carries the file's symbol names: `discover` on the
    /// parsed file, not `discover_with` with the tables blanked. The test
    /// binary is an ELF with a symbol table on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_files_function_table_is_discovered_with_its_symbols() {
        let exe = std::env::current_exe().expect("this binary");
        let path = exe.to_str().expect("utf-8");
        let functions = super::file_functions(path).expect("the binary parses");
        assert!(
            functions.iter().any(|entry| entry.name.is_some()),
            "the file has names"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod vdso_range_tests {
    /// `vdso_range` 对 maps 条目取 `[vdso]` 的并集区间；没有就是 `None`。
    #[test]
    fn vdso_range_unions_mappings_and_answers_none_without_vdso() {
        let entry = |start: u64, end: u64, path: &str| crate::MapEntry {
            start,
            end,
            readable: true,
            writable: false,
            executable: false,
            offset: 0,
            path: path.to_string(),
        };
        assert_eq!(crate::vdso_range(&[]), None);
        assert_eq!(
            crate::vdso_range(&[entry(0x1000, 0x2000, "/bin/prog")]),
            None
        );
        assert_eq!(
            crate::vdso_range(&[
                entry(0x3000, 0x4000, "[vdso]"),
                entry(0x1000, 0x2000, "[vdso]"),
                entry(0x5000, 0x6000, "/bin/prog"),
            ]),
            Some((0x1000, 0x4000))
        );
    }
}
