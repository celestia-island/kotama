//! The session registry: who may do what, and what was decided.
//!
//! `kotama-host` opens a target and hands back a `Session` that holds the
//! process handle. `kotama-proto` describes a session as a `SessionRef` that
//! can cross a process boundary. Between them there has to be one place that
//! says **this id is allowed to do that** — and it cannot be the `SessionRef`:
//! a reference read from a wire is a claim, not a grant (#224/#226). This crate
//! is that place.
//!
//! Three things live here and nowhere else:
//!
//! - the **handles** — `Arc<Session>`, kept so a later call can act on them;
//! - the **grants** — what each session was given when it was registered;
//! - the **audit** — every decision, allowed or refused, with what was asked.
//!
//! The grant is fixed at registration. Changing it is a new registration, which
//! is deliberate: a grant that could be edited in place would make the audit
//! unable to say what a session was allowed at the moment it acted.
//!
//! Nothing here touches the network. The JSON-RPC face and the HTTP face go on
//! top; they hand ids and capabilities in, and get decisions and handles out.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kotama_host::control::Session;
use kotama_proto::{Capability, Grant, SessionRef, TargetRef};
use serde::{Deserialize, Serialize};

/// A registered session: the handle to act with, and the reference to hand out.
#[derive(Clone)]
pub struct Registered {
    /// The live session. Every operation on it takes `&self`, so it is shared
    /// rather than split; no caller needs `&mut` to write or freeze.
    ///
    /// **The registry does not serialise writes to the target.** `Session`'s
    /// write path is not re-entrant (on Windows it flips page protection,
    /// writes, and restores — two writers on one page can leave it RWX). A
    /// caller that shares this handle across tasks serialises those calls
    /// itself; the registry's lock covers its own bookkeeping only.
    pub session: Arc<Session>,
    /// What may be said about it outside the registry — no handle inside.
    pub reference: SessionRef,
}

/// A file session's serialisable reference: an id, the path, the grant.
///
/// A file has no pid and no boot token, so it is not a [`SessionRef`] - that
/// one is minted from a live handle. This is what the face and a client hold
/// for a file: where it is and what may be done with it. No handle anywhere.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct FileRef {
    /// The session id, minted by the registry.
    pub id: String,
    /// The path the session was opened on, resolved - symlinks followed, dots
    /// folded. Re-resolved on every read through the read door.
    pub path: String,
    /// Always the read-only set today: a file session cannot be opened for
    /// writing - patching a file on disk is a different act than patching a
    /// process, and gets its own door.
    pub grant: Grant,
}

/// The file a file session reads, opened by the door and held open for the
/// length of one question. The path is what the session names; the handle is
/// what is read - so nothing that happens to the path after the door's
/// judgement can change what a tool reads. Opened without following a final
/// symlink, on platforms that have the flag.
pub struct FileReader {
    file: std::fs::File,
    path: String,
}

impl FileReader {
    /// The path the file was opened on, resolved.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The whole file, from the handle the door opened. The door has judged
    /// the file's length against its bound; the read is of that same file.
    ///
    /// The bound is applied again while reading: a file that grew past it
    /// between the judgement and this read is `TooLarge`, not a prefix
    /// answered as if it were the file.
    ///
    /// # Errors
    /// The OS's read error, folded so the message names the path; `TooLarge`
    /// when the bytes read pass the bound.
    pub fn read(&self) -> Result<Vec<u8>, FileReadError> {
        use std::io::Read;
        let mut bytes = Vec::new();
        // One byte past the bound is enough to tell it went over - and it is
        // what stops a file without an end from being read forever.
        // mutate: M131 (the read has no bound at all, so it answers the whole grown file)
        // mutate: M130 (the read is cut at the bound itself, so the byte that tells is never read)
        // mutate: M127 (the file is read back from its path, not from the handle)
        (&self.file)
            .take(MAX_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| {
                FileReadError::Read(kotama_host::FileReadError::Read {
                    path: self.path.clone(),
                    error,
                })
            })?;
        // mutate: M132 (the read's bound is exclusive: a file of exactly the bound is refused)
        // mutate: M129 (a read that went past the bound answers a prefix as the file)
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(FileReadError::TooLarge {
                size: bytes.len() as u64,
                max: MAX_FILE_BYTES,
            });
        }
        Ok(bytes)
    }
}

/// What the read door hands out: the session's reference, and the file
/// opened the way the door judges it.
pub struct FileOpen {
    /// The session's reference - the data a face may echo.
    pub reference: FileRef,
    /// The file, held open.
    pub reader: FileReader,
    /// The companion PDB, opened the way the image was - when one stands
    /// beside it and passes the same judgement. `None` when there is none,
    /// or when it fails the judgement: a companion only adds evidence, so its
    /// absence is not a refusal of the image.
    pub pdb: Option<FileReader>,
}

impl std::fmt::Debug for FileReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileReader")
            .field("path", &self.path)
            .finish()
    }
}

impl std::fmt::Debug for FileOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileOpen")
            .field("reference", &self.reference)
            .field("reader", &self.reader)
            .finish()
    }
}

/// One file session in the registry's `files` table.
struct FileRegistered {
    reference: FileRef,
    /// What the file's module id was when last read, keyed by the file's size
    /// and mtime at that moment - both from the one stat the question costs.
    /// The fingerprint is of the executable sections, read from the whole
    /// file: a file whose size or mtime moved is read again; one whose neither
    /// did is answered from here without reading. `None` is cached too - a
    /// file that did not parse is not parsed again until it changes. The
    /// trade: a file rewritten in place within the stat's resolution keeps its
    /// old answer. The tools refuse a stale id by name, but the parse cache
    /// beside this field (`loaded`) answers the same stamp too - so a same-stamp
    /// rewrite answers the old module, which carries the file's bytes: old
    /// content, not just a lagging label. The exit is a new length or mtime,
    /// `close`, or a restart.
    module_id: Option<FileModuleId>,
    /// The module parsed from the file, with the stamps it was parsed at. A
    /// file session's five facts tools ask for the image, not for a page of it:
    /// reading and parsing a 178 MiB image per call was 5 s of every call.
    /// Keyed like the id above (size + mtime of the handle), with the companion
    /// PDB's stamp added - a PDB that changed moves the names the module carries.
    loaded: Option<FileLoaded>,
}

/// A file's parsed module as last loaded, with what it was loaded at.
struct FileLoaded {
    /// The image's stamp when it was parsed.
    stamp: FileStamp,
    /// The companion PDB's stamp, when one stood beside it.
    pdb: Option<FileStamp>,
    module: Arc<kotama_host::LoadedModule>,
}

/// A file's module id as last computed, with what it was computed at.
struct FileModuleId {
    len: u64,
    mtime: Option<std::time::SystemTime>,
    id: Option<String>,
}

/// What a question keys the cache on: one stat of the handle the door opened
/// (never the path, which could name a different file by now).
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime: Option<std::time::SystemTime>,
}

impl FileStamp {
    fn of_handle(reader: &FileReader) -> std::io::Result<Self> {
        let meta = reader.file.metadata()?;
        Ok(Self {
            len: meta.len(),
            mtime: meta.modified().ok(),
        })
    }
}

/// Why a file session's evidence could not be produced.
#[derive(Debug)]
pub enum FileEvidenceError {
    /// The session is unknown or its grant does not name `ReadMemory`.
    Denied(String),
    /// The file could not be read or parsed.
    /// The file could not be read or parsed.
    Read(FileReadError),
    /// The rule is not one discovery uses, or the target is not a place it
    /// can speak about - refused by name, never an empty table.
    Refused {
        /// Why, in the rule's own words - never an address.
        reason: String,
    },
}

impl std::fmt::Display for FileEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(id) => write!(f, "denied ({id})"),
            Self::Read(error) => write!(f, "{error}"),
            Self::Refused { reason } => write!(f, "refused: {reason}"),
        }
    }
}

impl From<FileReadError> for FileEvidenceError {
    fn from(error: FileReadError) -> Self {
        Self::Read(error)
    }
}

impl std::error::Error for FileEvidenceError {}

/// Why a file session's function table could not be produced.
#[derive(Debug)]
pub enum FileReadError {
    /// The session is unknown or its grant does not name `ReadMemory`.
    Denied(String),
    /// The file could not be read or is not an image.
    Read(kotama_host::FileReadError),
    /// The file could be read but is not an image the parser takes.
    Unparsable(String),
    /// The bytes read passed the bound the door reads under: the file grew
    /// after the door judged it, and a prefix is not the file.
    TooLarge {
        /// How many bytes the read returned.
        size: u64,
        /// How many it may return.
        max: u64,
    },
}

impl std::fmt::Display for FileReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(id) => write!(f, "denied ({id})"),
            Self::Read(error) => write!(f, "the read failed: {error}"),
            Self::Unparsable(reason) => write!(f, "not an image: {reason}"),
            Self::TooLarge { size, max } => {
                write!(
                    f,
                    "the read went over the bound: {size} bytes, at most {max}"
                )
            }
        }
    }
}

impl std::error::Error for FileReadError {}

/// Why a file session could not be opened.
#[derive(Debug)]
pub enum FileOpenError {
    /// The path is not a regular file that can be read.
    NotFile(std::io::Error),
    /// The path is under `/proc`: process memory and environment are regular
    /// files there, and reading them belongs to a live session with a grant and
    /// an audit trail, not to the file door.
    Proc,
    /// The file is larger than the bound the file door reads under.
    TooLarge {
        /// How big the file is.
        size: u64,
        /// How big it may be.
        max: u64,
    },
    /// The id is already registered - as a live session or a file one.
    Register(RegisterError),
}

impl std::fmt::Display for FileOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFile(error) => write!(f, "open file: {error}"),
            Self::Proc => write!(
                f,
                "open file: /proc is served by pid sessions, not file sessions"
            ),
            Self::TooLarge { size, max } => {
                write!(
                    f,
                    "open file: {size} bytes is over the {max} this door reads"
                )
            }
            Self::Register(error) => write!(f, "register: {error}"),
        }
    }
}

impl std::error::Error for FileOpenError {}

/// What a decision was.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Verdict {
    /// The session's grant names the capability.
    Allowed,
    /// The session exists but its grant does not name the capability.
    Refused,
    /// No session by that id.
    Unknown,
}

/// One line of the audit: who asked for what, and what was said.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Decision {
    /// The session the caller named.
    pub session: String,
    /// The capability the caller wanted.
    pub capability: Capability,
    /// What the registry said.
    pub verdict: Verdict,
}

/// Why a session could not be opened from a pid.
#[derive(Debug)]
pub enum OpenError {
    /// The process could not be opened.
    Host(kotama_host::HostError),
    /// The id is already registered.
    Register(RegisterError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host(error) => write!(f, "open process: {error}"),
            Self::Register(error) => write!(f, "register: {error}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            Self::Register(error) => Some(error),
        }
    }
}

/// Why a session could not be registered.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RegisterError {
    /// The id is already in use. Ids are minted by the caller; a collision is
    /// the caller's bug, and silently replacing would orphan the old handle.
    DuplicateId(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateId(id) => write!(f, "session id {id:?} is already registered"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// Why a resident speed channel could not be bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpeedError {
    /// The session is unknown, or its grant does not name `Hook`. Audited.
    Denied(Verdict),
}

impl std::fmt::Display for SpeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(Verdict::Unknown) => write!(f, "no session by that id"),
            Self::Denied(_) => write!(f, "the session's grant does not name Hook"),
        }
    }
}

impl std::error::Error for SpeedError {}

/// Why a module table could not be produced.
#[derive(Debug)]
pub enum TableError {
    /// The grant does not name `ListModules`, or no session by that id exists.
    ///
    /// The first half is unreachable today: every `Grant` is built from
    /// `read_only()`, which always names `ListModules`, and a payload cannot
    /// remove it. `Denied(Verdict::Refused)` is kept because the decision
    /// being asked for already answers it - dropping the arm would make this
    /// the one place in the registry that assumes a capability is always
    /// present.
    Denied(Verdict),
    /// The session's handle could not read the target's maps.
    Host(kotama_host::HostError),
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(Verdict::Unknown) => write!(f, "no session by that id"),
            Self::Denied(_) => write!(f, "the session's grant does not name ListModules"),
            Self::Host(error) => write!(f, "read the module table: {error}"),
        }
    }
}

impl std::error::Error for TableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Denied(_) => None,
            Self::Host(error) => Some(error),
        }
    }
}

/// [`Registry::read_memory`] 的失败。
#[derive(Debug)]
pub enum ReadError {
    /// 会话未知，或它的 grant 没有 `ReadMemory`。
    Denied(Verdict),
    /// `module_id` 不是这个目标映射的任何一个。
    UnknownModule,
    /// `rva + len` 越过模块边界。
    OutOfRange,
    /// 读本身失败（OS 的话）。
    Host(kotama_host::HostError),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(verdict) => write!(f, "denied ({verdict:?})"),
            Self::UnknownModule => f.write_str("no module has that id"),
            Self::OutOfRange => f.write_str("rva + len leaves the module"),
            Self::Host(error) => write!(f, "read failed: {error}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            _ => None,
        }
    }
}

/// [`Registry::scan_start`] 的失败。
#[derive(Debug)]
pub enum ScanError {
    /// 会话未知，或它的 grant 没有 `ReadMemory`。
    Denied(Verdict),
    /// 没有这个 `scan_id`（或它属于的会话已经关闭）。
    UnknownScan,
    /// 这个会话里没有基线：`scan_start` 还没跑过，或同 id 的会话已重注册（基线属于新会话，旧 handle 取不到）。
    NoBaseline,
    /// 区域枚举失败。
    Host(kotama_host::HostError),
    /// 按名拒，且文案里**没有任何地址**——面可以原样放行。`Trace` 门用它：
    /// 多线程目标（车道只附加主线程）、detach 失败（目标可能仍停着，命中数在手）、
    /// 未知模块、越界。与 `Host` 分开是因为 `Host` 的 OS 文案可能带绝对地址，
    /// 面只能折成一句。
    Refused {
        /// 不含地址的原因（会进线上文案）。
        reason: String,
    },
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(verdict) => write!(f, "denied ({verdict:?})"),
            Self::UnknownScan => f.write_str("no scan has that id"),
            Self::NoBaseline => f.write_str("no snapshot baseline in this session"),
            Self::Host(error) => write!(f, "scan failed: {error}"),
            Self::Refused { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            Self::Denied(_) | Self::UnknownScan | Self::NoBaseline | Self::Refused { .. } => None,
        }
    }
}

/// 一次首扫的结果。
#[derive(Clone, Debug)]
pub struct ScanOutcome {
    /// 这次扫描的 id；`scan_next` 要它。
    pub scan_id: String,
    /// 命中集（升序）。
    pub hits: Vec<kotama_host::scanner::ScanHit>,
    /// 撞上命中上限——候选集被上限截断。
    pub truncated: bool,
    /// 读不进来的页数（合并区里的洞）：候选集在这几页上不完整，与 `truncated` 分开记。
    pub unreadable_pages: usize,
}

/// 指针扫描选项的别名（host 的 `pointer::PointerScanOptions`）：`ptr_scan_with` 与
/// 面（MCP `ptr_scan` 的可选 `max_slots` / `max_visits`）都按它填。
pub use kotama_host::pointer::PointerScanOptions;
/// 扫描谓词的别名（host 的 `scanner::Predicate`）。
pub use kotama_host::scanner::Predicate as ScanPredicate;
pub use kotama_host::EvidenceOrigin;

/// 把「模块路径 + rva」变成 `kotama://` uri 所需的两份表。
///
/// `ptr_scan` 的锚与 `stack` 的帧同一规则：模块有**指纹**（活体内容 id）才有 uri
/// 的名字；rva 落在映像 **PT_LOAD 跨度**内才给 uri（page-tail 的 rva `live_read`
/// 会拒，给了也是死链）。没有指纹读取器的平台（Windows）两份表都空——扫/抓照跑，
/// uri 全 null。`module_mappings_with` 把模块尾按页对齐，所以尾页里的锚 rva
/// 会越过跨度——`image_span` 是末段的 `rva + size`，不取整。
struct UriTables {
    fingerprints: HashMap<String, String>,
    spans: HashMap<String, u64>,
}

impl UriTables {
    /// 读指纹表，并对 `paths` 里每个非空路径量一次跨度。
    ///
    /// # Errors
    /// 指纹读失败（`Unsupported` 除外——那是「本平台没有读取器」，不是错）。
    fn build(handle: &Session, paths: impl Iterator<Item = String>) -> Result<Self, ScanError> {
        let fingerprints: HashMap<String, String> = match handle.module_fingerprints() {
            Ok(rows) => rows.into_iter().collect(),
            Err(kotama_host::HostError::Unsupported(_)) => HashMap::new(),
            Err(error) => return Err(ScanError::Host(error)),
        };
        let spans: HashMap<String, u64> = paths
            .filter(|path| !path.is_empty())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .filter_map(|path| handle.image_span(&path).ok().map(|span| (path, span)))
            .collect();
        Ok(Self {
            fingerprints,
            spans,
        })
    }

    /// 该路径 + rva 的 uri；没有指纹、或 rva 越过跨度，就是 `None`。
    fn uri_of(&self, path: &str, rva: u64) -> Option<String> {
        chain_uri(
            self.fingerprints.get(path),
            self.spans.get(path).copied(),
            rva,
        )
    }
}

/// 一条链的 uri：模块指纹 + 落在映像跨度内的 rva。缺任一则没有 uri。
///
/// `rva < span` 与 `read_module` 的 `end > span` 是同一把尺的两端。
fn chain_uri(id: Option<&String>, span: Option<u64>, rva: u64) -> Option<String> {
    match (id, span) {
        (Some(id), Some(span)) if rva < span => Some(format!("kotama://{id}/{rva:x}")),
        _ => None,
    }
}

/// 一帧栈的稳定身份：`uri` 是 `kotama://<module_id>/<rva>`（与 `ptr_scan` 的锚同一规则：
/// 模块有指纹且 rva 落在映像跨度内才有），`module` 是路径、`rva` 从映像 RVA 0 起算。
#[derive(Clone, Debug)]
pub struct StackFrameIdentity {
    /// `kotama://<module_id>/<rva hex>`；模块无指纹 / page-tail / Windows 上为 `None`。
    pub uri: Option<String>,
    /// 帧所属模块路径；空 = 不在任何已知模块里。
    pub module: String,
    /// 模块内偏移（从映像 RVA 0 起算，与 `live_read` 同尺）。
    pub rva: u64,
    /// 符号名（Linux 上恒 `None`）。
    pub symbol: Option<String>,
    /// 符号内偏移。
    pub displacement: u64,
}

/// 一个线程的栈。
#[derive(Clone, Debug)]
pub struct ThreadFrames {
    /// 线程 id。
    pub thread_id: u32,
    /// 捕获点是否落在主映像内。
    pub in_image: bool,
    /// 帧，由内向外。
    pub frames: Vec<StackFrameIdentity>,
}

/// 一次栈回溯的结果——**不带绝对地址**（rip 不上线：`rip - frames[0].rva` 就是模块基址，
/// 那是 #258 从 `live_modules` 上拿掉的那类值）。
#[derive(Clone, Debug)]
pub struct StackOutcome {
    /// 线程栈，按 tid 升序。
    pub threads: Vec<ThreadFrames>,
    /// 没抓到的线程数。
    pub skipped: u32,
}

/// 一次 INT3 断点计数的结果：命中按 rva 报（**不带绝对地址**，#258）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TraceOutcome {
    /// 断点所在的模块内容指纹。
    pub module_id: String,
    /// 断点 RVA（请求的那个——host 只会在这一个地址上命中）。
    pub rva: u64,
    /// 命中次数。
    pub hits: u64,
    /// 目标线程被停住的毫秒数（请求的 `duration`）。
    pub duration_ms: u64,
}

/// 一次钩子规划的结果：**只读**（不写目标）。`feasible=false` 时只有 `reason`
///（相对偏移，无绝对地址）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HookPlanOutcome {
    /// 能不能放。
    pub feasible: bool,
    /// 放不了的原因；能放时为 `None`。
    pub reason: Option<String>,
    /// 32 或 64（放不了时为 0）。
    pub bitness: u32,
    /// 入口会被跳转覆盖的字节数。
    pub overwrite: usize,
    /// 入口将被覆盖的原字节。
    pub original: Vec<u8>,
    /// 入口上的跳转字节（`E9 rel32`）。
    pub jump: Vec<u8>,
    /// trampoline 字节（假定在入口 + `trampoline_offset`）。**`via_relay` 时为空**：
    /// relay 末尾是钩子体的绝对地址，基址不上线（#258）——只答形状，不给字节。
    pub trampoline: Vec<u8>,
    /// 钩子超出 rel32 可达、trampoline 带 relay（此时 `trampoline` 为空）。
    pub via_relay: bool,
    /// 假定的 trampoline 偏移（相对入口）。
    pub trampoline_offset: u64,
}

/// One host trace failure as the registry's answer: every refusal that carries
/// **no address** is `Refused` (the face passes it through); only the OS's own
/// wording, which may hold one, is `Host`.
#[cfg(target_os = "linux")]
fn trace_error(error: kotama_host::TraceError) -> ScanError {
    match error {
        kotama_host::TraceError::Resolve(kotama_host::ReadModuleError::UnknownModule) => {
            ScanError::Refused {
                reason: "no module has that id".to_string(),
            }
        }
        kotama_host::TraceError::Resolve(kotama_host::ReadModuleError::OutOfRange) => {
            ScanError::Refused {
                reason: "rva leaves the module".to_string(),
            }
        }
        kotama_host::TraceError::Resolve(kotama_host::ReadModuleError::Host(error))
        | kotama_host::TraceError::Attach(error)
        | kotama_host::TraceError::Run(error)
        | kotama_host::TraceError::Host(error) => ScanError::Host(error),
        kotama_host::TraceError::Refused(threads) => ScanError::Refused {
            reason: format!(
                "trace attaches the main thread only; this target has {threads} threads"
            ),
        },
        kotama_host::TraceError::NotCode => ScanError::Refused {
            reason: "trace sets a breakpoint in executable code only".to_string(),
        },
        // The target would not be put into a stop: its breakpoint bytes may
        // still be 0xCC. Address-free by construction.
        kotama_host::TraceError::Stuck(reason) => ScanError::Refused { reason },
        // A failed detach after hits were counted: the hits ride inside the
        // error and are not answered as a result - a target left stopped is a
        // failure whatever was seen. One breakpoint, so the count is the sum,
        // not the number of reports.
        kotama_host::TraceError::Detach { hits, error } => ScanError::Refused {
            reason: format!(
                "detach failed after {} hit(s); the target may still be stopped: {error}",
                // mutate: M104 (a detach count is the number of reports, not the sum)
                hits.iter().map(|hit| hit.hits).sum::<u64>()
            ),
        },
    }
}

/// An answer that says no: feasible false, a reason in relative offsets, no bytes.
fn infeasible(reason: String) -> HookPlanOutcome {
    HookPlanOutcome {
        feasible: false,
        reason: Some(reason),
        bitness: 0,
        overwrite: 0,
        original: Vec::new(),
        jump: Vec::new(),
        trampoline: Vec::new(),
        via_relay: false,
        trampoline_offset: kotama_host::HOOK_PLAN_TRAMPOLINE_OFFSET,
    }
}

/// The hook-plan failures that are errors rather than answers: a module that
/// cannot be resolved, an rva outside it, an architecture with no decoder.
/// (`Refused` and `NotCode` are answers and never reach here.)
fn hook_plan_error(error: kotama_host::HookPlanError) -> ScanError {
    match error {
        kotama_host::HookPlanError::Resolve(kotama_host::ReadModuleError::UnknownModule) => {
            ScanError::Refused {
                reason: "no module has that id".to_string(),
            }
        }
        kotama_host::HookPlanError::Resolve(kotama_host::ReadModuleError::OutOfRange) => {
            ScanError::Refused {
                reason: "rva leaves the module".to_string(),
            }
        }
        kotama_host::HookPlanError::Resolve(kotama_host::ReadModuleError::Host(error)) => {
            ScanError::Host(error)
        }
        kotama_host::HookPlanError::Unsupported => ScanError::Refused {
            reason: "no decoder for this architecture".to_string(),
        },
        kotama_host::HookPlanError::NotCode | kotama_host::HookPlanError::Refused(_) => {
            unreachable!("answered as infeasible before this point")
        }
    }
}

/// 一条稳定身份的指针链：锚是 `kotama://<module_id>/<rva>`，不是裸指针。
#[derive(Clone, Debug)]
pub struct PtrChain {
    /// `kotama://<module_id>/<rva hex>`；锚模块没有指纹时为 `None`。
    pub uri: Option<String>,
    /// 锚所在模块的路径。
    pub module: String,
    /// 锚在模块内的 RVA。
    pub rva: u64,
    /// 偏移序列（相对），语义同 host 的 PointerChain。
    pub offsets: Vec<u64>,
}

/// 一次指针扫描的结果。
#[derive(Clone, Debug)]
pub struct PtrScanOutcome {
    /// 找到的链（已排序）。
    pub chains: Vec<PtrChain>,
    /// 候选集不完整：三种原因任一种（`slots_truncated` / `visits_truncated` /
    /// `unreadable_pages > 0`）——host `truncated` 的或。**`max_chains` 截断不在其中**——
    /// host 只回前 `max_chains` 条链（默认 256），不标记。
    pub truncated: bool,
    /// 索引撞了 `max_slots`（host 的槽预算）。
    pub slots_truncated: bool,
    /// 反推撞了 `max_visits`（host 的展开预算）。
    pub visits_truncated: bool,
    /// 读失败被跳过的页数（host 的 `unreadable_pages`）。
    pub unreadable_pages: usize,
}
/// `snapshot_diff` 的结果：对基线发生变化的 8 字节字，与表是否被截断。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SnapshotDiffOutcome {
    /// 基线与现在之间值变化了的 8 字节字（按地址升序）。
    pub changes: Vec<kotama_host::scanner::Change>,
    /// 答案是否不完整：变化表撞了 host 的报告上限；某一侧的快照跳过了区（太大 / 一页都读不进来）或有读不进来的页；或**基线里**有段没被完整地比过（现在被 munmap 了、被裁短了）——那截字节未知。只在**新**一侧出现的段不算（那是新分配的内存，本表从不报它）。
    pub capped: bool,
}
/// 扫描值的类型别名（host 的 `scanner::Value`）。
pub type ScanValue = kotama_host::scanner::Value;

/// 一份写计划：写什么、写到哪、写之前是什么，以及为什么它可能危险。
///
/// 它是 `write_plan` 的**返回值**——计划本身不改目标；`write_apply` 拿着
/// `plan_id` 回来才落笔。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WritePlan {
    /// 计划编号，`write_apply` 用它取回这一份。
    pub plan_id: String,
    /// 模块内容指纹。
    pub module_id: String,
    /// 目标 RVA（agent 只持 RVA；基址不上线）。
    pub rva: u64,
    /// 计划覆写的字节数。
    pub length: usize,
    /// 计划生成那一刻的旧字节。
    pub old: Vec<u8>,
    /// 要写的新字节。
    pub new: Vec<u8>,
    /// 风险短名（open enum）：`unchanged` / `executable-load` / `crosses-load`。
    pub risks: Vec<&'static str>,
    /// 计划还有多少秒可应用。
    pub expires_in_seconds: u64,
}

/// 一次 `write_apply` 的结果：写了多少字节、写在哪。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WriteApplied {
    /// 被应用的计划的编号。
    pub plan_id: String,
    /// 模块内容指纹。
    pub module_id: String,
    /// 目标 RVA。
    pub rva: u64,
    /// 写入并回读核对的字节数。
    pub length: usize,
}

/// 写组两道门答什么。
#[derive(Debug)]
pub enum PlanError {
    /// 会话未知，或它的 grant 没有这个门的能力（`write_plan` 要 `ReadMemory`，
    /// `write_apply` 要 `WriteMemory`）。
    Denied(Verdict),
    /// `module_id` 不是这个目标映射的任何一个。
    UnknownModule,
    /// `rva + len` 越过模块边界。
    OutOfRange,
    /// 空写入：没有字节可写。
    Empty,
    /// 一次写得太多。
    TooLarge {
        /// 请求的字节数。
        len: usize,
        /// 上限。
        max: usize,
    },
    /// 没有这个 `plan_id`（或它的会话已关闭 / 已用掉）。
    UnknownPlan,
    /// 计划过期了：`write_apply` 只认 `PLAN_TTL_SECONDS` 以内的计划。
    Expired,
    /// 旧字节与计划生成时的不一致——目标在这中间变了，计划不再是对的那一份。
    Stale,
    /// 写进去了但回读不是新字节。
    VerifyFailed,
    /// 读或写本身失败（OS 的话；未授权的写也在这里，见 [`kotama_host::HostError::CapabilityDenied`]）。
    Host(kotama_host::HostError),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(verdict) => write!(f, "denied ({verdict:?})"),
            Self::UnknownModule => f.write_str("no module has that id"),
            Self::OutOfRange => f.write_str("rva + len leaves the module"),
            Self::Empty => f.write_str("the plan has no bytes"),
            Self::TooLarge { len, max } => {
                write!(f, "a plan of {len} bytes is over the {max}-byte ceiling")
            }
            Self::UnknownPlan => f.write_str("no plan has that id"),
            Self::Expired => f.write_str("the plan has expired"),
            Self::Stale => {
                f.write_str("the bytes at that rva are not the ones the plan was made on")
            }
            Self::VerifyFailed => f.write_str("the read-back after the write is not the new bytes"),
            Self::Host(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Host(error) => Some(error),
            _ => None,
        }
    }
}

/// The largest file a file session reads, 256 MiB. The whole file is read into
/// memory by every tool that answers for the session, so this is the ceiling
/// on one request's memory. Four times the live door's bound: a test binary
/// or a large library on disk is a legitimate target, an unbounded stream is not.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// 写计划 / 应用最多覆盖的字节数。公开：面在解析 `bytes_hex` 时就按它拒，不必把 8192 个
/// hex 字符先解成字节再被注册表拒掉。
pub const MAX_PLAN_BYTES: usize = 4096;
/// 一份计划活多久（秒）。
const PLAN_TTL_SECONDS: u64 = 600;
/// 同时活着的计划数上限——像扫描会话一样有界，最旧的被挤掉。
const MAX_PLANS: usize = 16;

/// host 的读错映射成计划错。
fn plan_read_error(error: kotama_host::ReadModuleError) -> PlanError {
    match error {
        kotama_host::ReadModuleError::UnknownModule => PlanError::UnknownModule,
        kotama_host::ReadModuleError::OutOfRange => PlanError::OutOfRange,
        kotama_host::ReadModuleError::Host(error) => PlanError::Host(error),
    }
}

/// 解析缓存的总字节上限（按各会话 `LoadedModule::data` 之和计）。
///
/// `session_close` 今天不可用（面层按待裁拒绝），打开着的文件会话只增不减：每个
/// 常驻 1× 文件大小（上限 `MAX_FILE_BYTES` = 256 MiB），十来个会话就能把内存吃光。
/// 超过上限时**最久没被用到的会话先失忆**（它的下一次查询重新读、重新解析）。
///
/// 这是**默认值**：部署可经 `Registry::with_parse_cache_cap` 换（`kotama serve` 读
/// `KOTAMA_CONFIG` 的 `registry.parse_cache.bytes`）。
pub const PARSE_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// The registry.
///
/// One lock for sessions and audit together: a decision is made and recorded
/// in the same critical section, so the audit's order is the order decisions
/// happened in. Two locks had no ordering between them — a thread could have
/// its decision recorded after a later one's.
pub struct Registry {
    state: Mutex<State>,
    /// 解析缓存的上限；默认 [`PARSE_CACHE_BYTES`]（测试把它调小来验淘汰）。
    parse_cache_cap: usize,
    /// `scan_next` 的读-算-写串行化：版本重试不是给高并发用的，排队比抢着重试好。
    scan_guard: Mutex<()>,
}

struct State {
    sessions: HashMap<String, Registered>,
    /// 文件会话：键是会话 id。与 `sessions` 分表——`Registered` 绑活体句柄，
    /// 文件没有句柄；两本账共用同一把锁和同一本审计。
    files: HashMap<String, FileRegistered>,
    audit: Vec<Decision>,
    /// 扫描会话：键是 `scan_id`（`scan_next` 只拿得到它）。
    scans: HashMap<String, StoredScan>,
    /// 下一个 `scan_id` 的号。
    next_scan_id: u64,
    /// 每个会话一份隐式基线：`scan_start` 那一刻的可写区快照；`snapshot_diff` 拿它对现在。
    baselines: HashMap<String, StoredBaseline>,
    /// 写计划：键是 `plan_id`（`write_apply` 只拿得到它）。
    plans: HashMap<String, StoredPlan>,
    /// 下一个 `plan_id` 的号。
    next_plan_id: u64,
    /// 解析缓存的 LRU 序（最旧在前）与每项的字节数——`(会话 id, 字节)`。
    parse_cache_lru: Vec<(String, usize)>,
}

impl State {
    /// 记下一次解析（写回时用）并守住全局上限：最久没被用到的会话先失忆。
    ///
    /// 单个就超过上限的那份不记——别为它把别人的全清掉。
    fn remember_parse(&mut self, id: &str, loaded: FileLoaded, cap: usize) {
        let size = loaded.module.data.len();
        self.forget_parse(id);
        if size > cap {
            // Too big to keep: no account, and any older parse of this session goes too -
            // otherwise it would sit outside the books.
            if let Some(entry) = self.files.get_mut(id) {
                entry.loaded = None;
            }
            return;
        }
        self.parse_cache_lru.push((id.to_owned(), size));
        let mut total: usize = self.parse_cache_lru.iter().map(|(_, n)| n).sum();
        while total > cap {
            let Some((victim, n)) = self.parse_cache_lru.first().cloned() else {
                break;
            };
            self.parse_cache_lru.remove(0);
            total -= n;
            if let Some(entry) = self.files.get_mut(&victim) {
                // The victim forgets its parse; its next query reads and parses again.
                entry.loaded = None;
            }
        }
        if let Some(entry) = self.files.get_mut(id) {
            entry.loaded = Some(loaded);
        }
    }

    /// 把 `id` 移到 LRU 的最新端（缓存命中时）。
    fn touch_parse(&mut self, id: &str) {
        if let Some(pos) = self.parse_cache_lru.iter().position(|(seen, _)| seen == id) {
            let item = self.parse_cache_lru.remove(pos);
            self.parse_cache_lru.push(item);
        }
    }

    /// 忘掉 `id` 的解析账（关闭会话 / 重新记入前清旧账）。
    fn forget_parse(&mut self, id: &str) {
        self.parse_cache_lru.retain(|(seen, _)| seen != id);
    }
}

/// 存在注册表里的一个扫描会话，连同它属于哪个 session。
struct StoredScan {
    session_id: String,
    /// 注册的 `Session` 的身份——用来认出「同一个会话」与「同 id 的新会话」。
    session_arc: usize,
    /// 版本：并发写回时谁先谁后靠它，读-改-写不会丢更新。
    version: u64,
    session: kotama_host::scanner::ScanSession,
}

/// 存在注册表里的一份写计划：写到哪、写什么、写之前是什么，以及它属于哪个会话。
struct StoredPlan {
    /// 计划属于哪个会话——强引用，所以会话关掉、同 id 重注册后这份计划不再被认。
    session: Arc<Session>,
    /// 会话的 id（`write_apply` 按它对 grant 判定与审计）。
    session_id: String,
    /// 模块内容指纹。
    module_id: String,
    /// 目标 RVA。
    rva: u64,
    /// 计划生成那一刻的旧字节（`write_apply` 拿它对一遍：目标变了就拒）。
    old: Vec<u8>,
    /// 要写的新字节。
    new: Vec<u8>,
    /// 生成时刻（过期从它算）。
    created: std::time::Instant,
}

/// 一个会话的隐式基线：`scan_start` 那一刻抓的可写区快照。
struct StoredBaseline {
    /// 基线属于哪个会话——强引用，所以同 id 的后来会话不会借到它（地址也不会复用）。
    session: Arc<Session>,
    /// 整份可写区快照；`snapshot_diff` 在锁外拿它和新抓的比。
    snapshot: Arc<kotama_host::scanner::Snapshot>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

/// Is this path under `/proc`, by its components as written? The root followed
/// by a `proc` normal component - nothing more.
fn under_proc(path: &std::path::Path) -> bool {
    let mut components = path.components().peekable();
    matches!(components.next(), Some(std::path::Component::RootDir))
        && matches!(components.peek(), Some(std::path::Component::Normal(s)) if s.to_str() == Some("proc"))
}

/// Resolve a path again and judge it again: a file session holds a path, not a
/// handle, and between the open and a read anything on disk may stand where the
/// file stood - a symlink into /proc, a file grown past the bound. Every read
/// goes through here, so every read sees what the open saw.
///
/// # Errors
/// As [`open_file`](Registry::open_file): a path under /proc, not a regular
/// file, or over the bound - plus a relative or unresolvable path.
fn recheck(path: &str) -> Result<(std::path::PathBuf, std::fs::File), FileOpenError> {
    let path = std::path::Path::new(path);
    if path.is_relative() {
        return Err(FileOpenError::NotFile(std::io::Error::other(
            "a relative path; give the file's absolute path",
        )));
    }
    // mutate: M120 (/proc is opened as a file session)
    // Judged as written and again resolved: a /proc entry that does not exist is
    // still refused as /proc, and dots and symlinks into /proc are caught too.
    if under_proc(path) {
        return Err(FileOpenError::Proc);
    }
    let resolved = std::fs::canonicalize(path).map_err(FileOpenError::NotFile)?;
    if under_proc(&resolved) {
        return Err(FileOpenError::Proc);
    }
    // mutate: M115 (an unreadable path is registered as a file session)
    // Stat before opening: `File::open` on a FIFO with no writer blocks, and
    // this runs on the face's line loop - one such request would hang the
    // whole stdio face. A FIFO is not a regular file and is refused by name
    // without ever being opened.
    let meta = std::fs::metadata(&resolved).map_err(FileOpenError::NotFile)?;
    if !meta.is_file() {
        return Err(FileOpenError::NotFile(std::io::Error::other(
            "not a regular file",
        )));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(FileOpenError::TooLarge {
            size: meta.len(),
            max: MAX_FILE_BYTES,
        });
    }
    // Opened without following a final symlink (where the flag exists), and
    // judged again on the handle: between the stat above and this open the
    // path could have changed, and the handle - not the path - is what every
    // tool then reads.
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NONBLOCK` as well: a FIFO swapped in between the stat and this
        // open must not block it - the handle's own metadata refuses the FIFO
        // a line later, and the face's line loop stays alive.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(&resolved).map_err(FileOpenError::NotFile)?;
    let meta = file.metadata().map_err(FileOpenError::NotFile)?;
    if !meta.is_file() {
        return Err(FileOpenError::NotFile(std::io::Error::other(
            "not a regular file",
        )));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(FileOpenError::TooLarge {
            size: meta.len(),
            max: MAX_FILE_BYTES,
        });
    }
    Ok((resolved, file))
}

/// The companion PDB beside an opened image, opened under the same rules:
/// the two candidate paths are judged without following a symlink, opened
/// without following one and without blocking, and judged again on the
/// handle. A candidate that is missing, is not a regular file, or is over
/// the bound yields `None` - the companion only adds evidence, and the
/// image was already admitted on its own.
fn companion_pdb(image: &std::path::Path) -> Option<FileReader> {
    let image = image.to_str()?;
    for candidate in kotama_cfg::companion_pdb_candidates(image) {
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        // mutate: M128 (the companion PDB is opened with a final symlink followed)
        let Ok(handle) = options.open(&candidate) else {
            continue;
        };
        let Ok(meta) = handle.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let path = candidate.to_str()?.to_owned();
        return Some(FileReader { file: handle, path });
    }
    None
}

impl Registry {
    /// An empty registry with the default parse-cache cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_parse_cache_cap(PARSE_CACHE_BYTES)
    }

    /// An empty registry whose parse cache is capped at `cap` bytes (the sum of the
    /// sessions' `LoadedModule::data`).
    ///
    /// The cap is a deployment parameter (`kotama serve` reads it from
    /// `KOTAMA_CONFIG`), so it is set once here rather than changed while the
    /// registry is in use. `0` caches no parse at all; the compiled default is
    /// [`PARSE_CACHE_BYTES`].
    #[must_use]
    pub fn with_parse_cache_cap(cap: usize) -> Self {
        Self {
            scan_guard: Mutex::new(()),
            parse_cache_cap: cap,
            state: Mutex::new(State {
                sessions: HashMap::new(),
                files: HashMap::new(),
                audit: Vec::new(),
                scans: HashMap::new(),
                next_scan_id: 0,
                baselines: HashMap::new(),
                plans: HashMap::new(),
                next_plan_id: 0,
                parse_cache_lru: Vec::new(),
            }),
        }
    }

    /// The parse-cache byte cap this registry was built with.
    #[must_use]
    pub fn parse_cache_cap(&self) -> usize {
        self.parse_cache_cap
    }

    /// Open a live process by pid as a read-only session, registered under `id`.
    ///
    /// This is the read-only way a face opens a target (`open_write` is the
    /// other): the registry owns the
    /// session's lifetime from the first moment, and the grant is built here
    /// rather than taken from the caller - a face cannot hand in a wider one.
    /// Opening the process is `kotama-host`'s to do, and the registry is the
    /// crate that depends on it; the faces do not.
    ///
    /// # Errors
    /// `HostError` if the process cannot be opened; `RegisterError` if `id`
    /// is taken.
    pub fn open_read_only(&self, id: impl Into<String>, pid: i32) -> Result<SessionRef, OpenError> {
        let process = kotama_host::TargetProcess::open(pid).map_err(OpenError::Host)?;
        let session = crate::Session::read_only(process);
        self.register(id, session, Grant::read_only())
            .map_err(OpenError::Register)
    }

    /// Open a live process by pid **for writing**: [`open_read_only`](Self::open_read_only)
    /// plus `WriteMemory` in the grant and a writable handle.
    ///
    /// This is what the face's `session_open(write: true)` asks for. The grant
    /// is still built here from a fixed shape - the caller asks for a write
    /// session, it does not hand in a capability list. `session_id` stays a
    /// self-reported string like any other: the trust model is the same as the
    /// read-only door (whoever can reach the face is the local agent).
    ///
    /// # Errors
    /// As [`open_read_only`](Self::open_read_only), plus a host error when the
    /// writable handle cannot be opened.
    pub fn open_write(&self, id: impl Into<String>, pid: i32) -> Result<SessionRef, OpenError> {
        let process = kotama_host::TargetProcess::open(pid).map_err(OpenError::Host)?;
        let session = crate::Session::with_write(process).map_err(OpenError::Host)?;
        // mutate: M106 (a write session is granted no WriteMemory)
        self.register(
            id,
            session,
            Grant::read_only().with(Capability::WriteMemory),
        )
        .map_err(OpenError::Register)
    }

    /// Open a live process for **hook control**: [`open_write`](Self::open_write)
    /// plus `Hook` in the grant. This is the D0 door (2026-12-30 ruling): a
    /// resident speed channel rescales through `Capability::Hook`, decided and
    /// audited here like every other capability, so no face is opened for it.
    /// The grant is still a fixed shape the caller asks for by name.
    ///
    /// # Errors
    /// As [`open_write`](Self::open_write).
    pub fn open_hook(&self, id: impl Into<String>, pid: i32) -> Result<SessionRef, OpenError> {
        let process = kotama_host::TargetProcess::open(pid).map_err(OpenError::Host)?;
        let session = crate::Session::with_write(process).map_err(OpenError::Host)?;
        self.register(
            id,
            session,
            Grant::read_only()
                .with(Capability::WriteMemory)
                .with(Capability::Hook),
        )
        .map_err(OpenError::Register)
    }

    /// The `Hook` door for a resident speed channel: the decision is audited
    /// here like every capability, and only an allowed one hands the session
    /// handle out. The caller then builds the channel with
    /// [`kotama_host::speed::SpeedChannel::adopt`], which checks that the payload
    /// identifies itself as the session's own target. A session without `Hook`
    /// never gets as far as the stream.
    ///
    /// # Errors
    /// [`SpeedError::Denied`] when the session is unknown or lacks `Hook` (the
    /// refusal is audited).
    pub fn authorize_speed(&self, id: &str) -> Result<Arc<Session>, SpeedError> {
        // mutate: M170 (the handle is handed out without an allowed Hook decision)
        let (verdict, handle) = self.authorize_handle(id, Capability::Hook);
        handle.ok_or(SpeedError::Denied(verdict))
    }

    /// Open a **file** session: `path` on disk, read-only, no process handle.
    ///
    /// The catalog's `session_open kind: file` lands here. The path must be a
    /// regular file that can be opened for reading - checked now, so a path
    /// that is a directory, missing or unreadable is refused by name rather
    /// than at the first tool call. The id must be free in **both** tables: a
    /// live session and a file one never share an id. The grant is the
    /// read-only set; the `write` flag is refused at the face that asks (patching a file on disk
    /// is a different act than patching a process, and gets its own door).
    ///
    /// # Errors
    /// [`FileOpenError::Proc`] for a path under /proc, as written or resolved;
    /// [`FileOpenError::NotFile`] for a relative or unresolvable path, a missing file,
    /// or anything but a regular file; [`FileOpenError::TooLarge`] over
    /// [`MAX_FILE_BYTES`]; [`FileOpenError::Register`] when the id is taken.
    pub fn open_file(
        &self,
        id: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<FileRef, FileOpenError> {
        let id = id.into();
        let path = path.into();
        // Judged as written and again resolved - see `recheck`. The checks live there so
        // that a read re-judges exactly what the open judged.
        // The open is judged by `recheck`, which opens the file itself: the
        // handle is kept, and the fingerprint is read from it, so the file the
        // session's id was computed from is the file the door judged.
        let (resolved, judged) = recheck(&path)?;
        let path = resolved
            .to_str()
            .ok_or_else(|| FileOpenError::NotFile(std::io::Error::other("not a utf-8 path")))?
            .to_owned();
        let reader = FileReader { file: judged, path };
        // The session holds the resolved path: every later read goes where the
        // checks above went, not where a symlink points tomorrow.
        let reference = FileRef {
            id: id.clone(),
            path: resolved
                .to_str()
                .ok_or_else(|| FileOpenError::NotFile(std::io::Error::other("not a utf-8 path")))?
                .to_owned(),
            grant: Grant::read_only(),
        };
        // The fingerprint is read once here, while the file is open and its
        // size known, so the face's `module_id` does not read the file again on
        // every status call. Read before the lock is taken: a whole-file read
        // under the registry's lock would hold every other session's question
        // for as long as the read takes.
        // The same path opened again with the same stamp is the same file:
        // answered as the duplicate it is, without reading it again. Only a
        // stamp that moved - or an entry that has no cached answer yet - is
        // read, and the read is before the lock for the reason above.
        let stamp = FileStamp::of_handle(&reader).ok();
        let unchanged = stamp.as_ref().is_some_and(|stamp| {
            self.lock().files.get(&id).is_some_and(|entry| {
                entry.reference.path == reference.path
                    && entry.module_id.as_ref().is_some_and(|cached| {
                        cached.len == stamp.len && cached.mtime == stamp.mtime
                    })
            })
        });
        if unchanged {
            return Err(FileOpenError::Register(RegisterError::DuplicateId(id)));
        }
        // An id a live session holds is refused before the read, not after it:
        // the answer would be the same, and the whole file need not be read to
        // reach it.
        if self.lock().sessions.contains_key(&id) {
            return Err(FileOpenError::Register(RegisterError::DuplicateId(id)));
        }
        // Read once, from the handle: the same bytes the door judged, whatever
        // the path holds by now.
        let module_id = stamp.map(|stamp| {
            let bytes = reader.read().ok();
            FileModuleId {
                len: stamp.len,
                mtime: stamp.mtime,
                id: bytes.as_deref().and_then(kotama_host::module_id_of),
            }
        });
        let mut state = self.lock();
        // mutate: M116 (a file session may take a live session's id)
        if let Some(entry) = state.files.get_mut(&id) {
            // The stamp moved since the entry was written, or the entry had no
            // answer: the read just made refreshes it - unless the id was
            // taken by a different path, which keeps its own.
            if entry.reference.path == reference.path {
                entry.module_id = module_id;
            }
            return Err(FileOpenError::Register(RegisterError::DuplicateId(id)));
        }
        if state.sessions.contains_key(&id) {
            return Err(FileOpenError::Register(RegisterError::DuplicateId(id)));
        }
        state.files.insert(
            id,
            FileRegistered {
                reference: reference.clone(),
                module_id,
                loaded: None,
            },
        );
        Ok(reference)
    }

    /// The module id a file session answers under - the fingerprint of its
    /// executable sections, read from the whole file - through the read door,
    /// and from the cache while the file's size and mtime hold. The file is
    /// read whole once per stamp, outside the lock; a status call on an
    /// unchanged file costs a stat, not a read.
    ///
    /// # Errors
    /// As [`file_read_door`](Self::file_read_door): `Denied` for an unknown session or a
    /// grant without `ReadMemory`, `Read` when the door's re-judge refuses (a
    /// FIFO, a symlink into /proc, a file grown past the bound),
    /// [`TooLarge`](FileReadError::TooLarge) when the file grows past the bound
    /// after that judgement and the read refuses it. `None` when
    /// the file does not parse as an image.
    pub fn file_module_id(&self, id: &str) -> Result<Option<String>, FileReadError> {
        // mutate: M125 (the module id is read without the door)
        let file = self.file_read_door(id)?;
        // Stamped on the handle the door opened: the stamp and the read below
        // are of one file, whatever happens at the path in between.
        let stamp = FileStamp::of_handle(&file.reader).map_err(|error| {
            FileReadError::Read(kotama_host::FileReadError::Read {
                path: file.reader.path().to_owned(),
                error,
            })
        })?;
        let cached = {
            let state = self.lock();
            state
                .files
                .get(id)
                .and_then(|entry| entry.module_id.as_ref())
                // mutate: M126 (the module id cache ignores the file size)
                .filter(|cached| cached.len == stamp.len && cached.mtime == stamp.mtime)
                .map(|cached| cached.id.clone())
        };
        if let Some(cached) = cached {
            return Ok(cached);
        }
        // The read is outside the lock, for the same reason as in `open_file`;
        // the lock is taken again only to write the answer back - and only if
        // the entry still names the path that was read.
        let fresh = kotama_host::module_id_of(&file.reader.read()?);
        {
            // The lock is held only for the write-back, in its own scope: the
            // guard cannot be forgotten here, and the read above is outside it.
            let mut state = self.lock();
            if let Some(entry) = state.files.get_mut(id) {
                if entry.reference.path == file.reader.path() {
                    entry.module_id = Some(FileModuleId {
                        len: stamp.len,
                        mtime: stamp.mtime,
                        id: fresh.clone(),
                    });
                }
            }
        }
        Ok(fresh)
    }

    /// A file session's parsed module, loaded **once per stamp**.
    ///
    /// The door runs first (the same authorization and re-judge as every other
    /// file question), then the handle is stamped: an unchanged file answers the
    /// module parsed before and nothing is read; a file whose size or mtime moved
    /// is read and parsed again, and the answer replaces the cached one. The
    /// companion PDB is part of the key - a PDB that changed moves the names the
    /// module carries.
    ///
    /// Read and parse happen **outside** the registry's lock, and the cache is
    /// written back only while the entry still names the path that was read (an
    /// id closed and reopened elsewhere keeps its own answer). The stamp is taken
    /// before the bytes and checked after them: a parse of a file that moved while
    /// it was read is answered but not kept.
    ///
    /// The kept module holds the file's own bytes (`LoadedModule::data`), so an open
    /// file session keeps one file's size in memory - up to [`MAX_FILE_BYTES`]. There
    /// is no cross-session sharing, but the total (counted over that `data`) is capped
    /// at the registry's parse-cache cap (`PARSE_CACHE_BYTES` unless a deployment set
    /// it from `KOTAMA_CONFIG`'s `registry.parse_cache.bytes`): over the cap the least
    /// recently used session forgets its parse and reads again on its next query. A
    /// single parse larger than the cap is not kept at all. `close` releases the
    /// session's share.
    ///
    /// # Errors
    /// As [`file_read_door`](Self::file_read_door), plus
    /// [`Unparsable`](FileReadError::Unparsable) when the bytes are not an image.
    pub fn file_module(
        &self,
        id: &str,
    ) -> Result<(FileRef, Arc<kotama_host::LoadedModule>), FileReadError> {
        let file = self.file_read_door(id)?;
        let stamp = self.stamp_of(&file)?;
        let module = self.load_module(id, &file, stamp, None)?;
        Ok((file.reference, module))
    }

    /// [`file_module`](Self::file_module) together with the bytes it was parsed
    /// from - for the one tool that also needs them (the overview's dynamic
    /// facts). One door, one read, the parse from the cache when it holds.
    ///
    /// # Errors
    /// As [`file_module`](Self::file_module).
    pub fn file_module_with_bytes(
        &self,
        id: &str,
    ) -> Result<(FileRef, Vec<u8>, Arc<kotama_host::LoadedModule>), FileReadError> {
        let file = self.file_read_door(id)?;
        // The stamp is taken **before** the bytes: a parse is worth remembering only
        // if the file did not move while it was read.
        let stamp = self.stamp_of(&file)?;
        let bytes = file.reader.read()?;
        // The parse reads these same bytes: a reader is a handle, and reading it
        // twice would answer the empty rest of the file rather than the file.
        let module = self.load_module(id, &file, stamp, Some(&bytes))?;
        Ok((file.reference, bytes, module))
    }

    /// One stat of the handle the door opened - never of the path, which could
    /// name a different file by now.
    fn stamp_of(&self, file: &FileOpen) -> Result<FileStamp, FileReadError> {
        FileStamp::of_handle(&file.reader).map_err(|error| {
            FileReadError::Read(kotama_host::FileReadError::Read {
                path: file.reader.path().to_owned(),
                error,
            })
        })
    }

    /// The parsed module for a file the door already opened: from the cache
    /// while the stamps hold, otherwise parsed from `bytes` (or read here when
    /// the caller has not read them) and written back - but only if the file did
    /// not move while it was read, or the entry would remember a parse of bytes
    /// nobody asked about.
    fn load_module(
        &self,
        id: &str,
        file: &FileOpen,
        stamp: FileStamp,
        bytes: Option<&[u8]>,
    ) -> Result<Arc<kotama_host::LoadedModule>, FileReadError> {
        // A companion that cannot be stamped counts as absent: it only adds
        // evidence, and its own read failure is folded away below, as before.
        let pdb = file
            .pdb
            .as_ref()
            .and_then(|reader| FileStamp::of_handle(reader).ok());
        let cached = {
            let mut state = self.lock();
            let hit = state
                .files
                .get(id)
                .and_then(|entry| entry.loaded.as_ref())
                // mutate: M152 (parse on every call); M153/M154/M156 (the key's parts)
                .filter(|cached| cached.stamp == stamp && cached.pdb == pdb)
                .map(|cached| cached.module.clone());
            if hit.is_some() {
                state.touch_parse(id);
            }
            hit
        };
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let read;
        let bytes = match bytes {
            Some(bytes) => bytes,
            None => {
                read = file.reader.read()?;
                read.as_slice()
            }
        };
        let pdb_bytes = file.pdb.as_ref().and_then(|reader| {
            reader
                .read()
                .ok()
                .map(|bytes| (reader.path().to_owned(), bytes))
        });
        // The file must still be the file those bytes came from: a writer that landed
        // between the read and here would leave the entry remembering a parse of bytes
        // nobody asked about, forever.
        let settled = FileStamp::of_handle(&file.reader).ok() == Some(stamp);
        let (module, _diagnostics) = kotama_cfg::load_module_from(
            bytes,
            pdb_bytes
                .as_ref()
                .map(|(path, bytes)| (path.as_str(), bytes.as_slice())),
            &file.reference.path,
        )
        .map_err(FileReadError::Unparsable)?;
        let module = Arc::new(module);
        if !settled {
            return Ok(module);
        }
        {
            // The lock is held only for the write-back, and only while the
            // entry still names the path that was read; the LRU cap may evict
            // other sessions' parses here (never this one).
            let mut state = self.lock();
            let names_the_path = state
                .files
                .get(id)
                .is_some_and(|entry| entry.reference.path == file.reader.path());
            if names_the_path {
                state.remember_parse(
                    id,
                    FileLoaded {
                        stamp,
                        pdb,
                        module: module.clone(),
                    },
                    self.parse_cache_cap,
                );
            }
        }
        Ok(module)
    }

    /// The file session's reference, if `id` is one.
    #[must_use]
    pub fn file_reference(&self, id: &str) -> Option<FileRef> {
        self.lock().files.get(id).map(|file| file.reference.clone())
    }

    /// The file session's read door: the `ReadMemory` verdict on the file table,
    /// audited, and - only with an allowed one - the reference to read through.
    /// Every file-side tool goes through here, so every file read is a recorded
    /// decision, as every live read is through [`authorize_handle`](Self::authorize_handle).
    ///
    /// # Errors
    /// `Denied` when the session is unknown or its grant lacks `ReadMemory`;
    /// `Read` when the re-judge refuses what stands at the path now (not a regular
    /// file, under /proc, over the bound, unresolvable).
    pub fn file_read_door(&self, id: &str) -> Result<FileOpen, FileReadError> {
        if self.authorize_file(id, Capability::ReadMemory) != Verdict::Allowed {
            return Err(FileReadError::Denied(id.to_owned()));
        }
        let mut file = self
            .file_reference(id)
            .ok_or_else(|| FileReadError::Denied(id.to_owned()))?;
        // Re-judged on every read: the session holds a path, and what stands
        // at it now is what gets read. The reference's path follows the
        // resolution, so a symlink swapped in after the open is not followed.
        let (resolved, handle) = recheck(&file.path).map_err(|error| {
            FileReadError::Read(kotama_host::FileReadError::Read {
                path: file.path.clone(),
                error: std::io::Error::other(error.to_string()),
            })
        })?;
        let path = resolved
            .to_str()
            .ok_or_else(|| {
                FileReadError::Read(kotama_host::FileReadError::Read {
                    path: file.path.clone(),
                    error: std::io::Error::other("not a utf-8 path"),
                })
            })?
            .to_owned();
        file.path = path.clone();
        let pdb = companion_pdb(&resolved);
        Ok(FileOpen {
            reference: file,
            reader: FileReader { file: handle, path },
            pdb,
        })
    }

    /// A file session's function table: through the read door, then `discover` on the
    /// file - the static twin of [`module_functions`](Self::module_functions).
    ///
    /// # Errors
    /// `Denied` for an unknown session or a grant without `ReadMemory`;
    /// `Read` when the file cannot be read or is not an image; `TooLarge` when
    /// the read passes the bound.
    pub fn file_module_functions(
        &self,
        id: &str,
    ) -> Result<Vec<kotama_host::FunctionEntry>, FileReadError> {
        let file = self.file_read_door(id)?;
        let bytes = file.reader.read()?;
        kotama_host::functions_of(&bytes).map_err(FileReadError::Read)
    }

    /// A file session's evidence for one rule at one rva, answered on a
    /// module the caller loaded - the same module `func_list` read, companion PDB
    /// included, so a row the table marks `pdb` has a `pdb` site here. The
    /// gate is the read door's (audited, path re-judged); the rule is named as
    /// everywhere.
    ///
    /// # Errors
    /// `Read` when the door refuses; `Refused` for a rule discovery does not
    /// use, or a target no site of the rule points at.
    pub fn file_evidence_of(
        &self,
        id: &str,
        module: &kotama_host::LoadedModule,
        rva: u64,
        rule: &str,
    ) -> Result<Vec<kotama_host::EvidenceOrigin>, FileEvidenceError> {
        self.file_read_door(id).map_err(FileEvidenceError::Read)?;
        let Some(rule) = kotama_host::Evidence::from_short(rule) else {
            return Err(FileEvidenceError::Refused {
                reason: "not a rule discovery uses".to_owned(),
            });
        };
        match kotama_host::file_evidence_of(module, rva, rule) {
            Ok(origins) => Ok(origins),
            Err(kotama_host::FileEvidenceError::Read(error)) => Err(FileEvidenceError::Refused {
                reason: error.to_string(),
            }),
            Err(kotama_host::FileEvidenceError::Origin(error)) => Err(FileEvidenceError::Refused {
                reason: error.to_string(),
            }),
        }
    }

    /// A file session's evidence for one rule at one rva: the file-side twin of
    /// [`evidence_get`](Self::evidence_get). Gate `ReadMemory` on the file door;
    /// the rule is named the same way, and an unanswerable one is `Refused`.
    /// Reads the file off disk without its companion PDB; [`file_evidence_of`](Self::file_evidence_of)
    /// takes the module the table was read from.
    ///
    /// # Errors
    /// `Read` when the door refuses or the read fails - a read past the bound
    /// arrives as `Read(FileReadError::TooLarge)`; `Refused` for a rule
    /// discovery does not use, a target no site of the rule points at, or a
    /// file that does not parse.
    pub fn file_evidence_get(
        &self,
        id: &str,
        rva: u64,
        rule: &str,
    ) -> Result<Vec<kotama_host::EvidenceOrigin>, FileEvidenceError> {
        let file = self.file_read_door(id).map_err(FileEvidenceError::Read)?;
        let Some(rule) = kotama_host::Evidence::from_short(rule) else {
            return Err(FileEvidenceError::Refused {
                reason: "not a rule discovery uses".to_owned(),
            });
        };
        let bytes = file.reader.read().map_err(FileEvidenceError::Read)?;
        match kotama_host::evidence_of(&bytes, rva, rule) {
            Ok(origins) => Ok(origins),
            Err(kotama_host::FileEvidenceError::Read(error)) => Err(FileEvidenceError::Refused {
                reason: error.to_string(),
            }),
            Err(kotama_host::FileEvidenceError::Origin(error)) => Err(FileEvidenceError::Refused {
                reason: error.to_string(),
            }),
        }
    }

    /// Is this file session allowed that capability? Audited like every
    /// decision, in the same critical section, in the same book.
    ///
    /// The id space is shared with live sessions, so a live id asked here is
    /// `Unknown` to this door - and a file id asked of [`authorize`](Self::authorize)
    /// is `Unknown` there. Each door only knows its own table.
    pub fn authorize_file(&self, id: &str, capability: Capability) -> Verdict {
        let mut state = self.lock();
        // mutate: M117 (authorize_file answers from anything but the registered grant)
        let verdict = match state.files.get(id) {
            Some(file) if file.reference.grant.has(capability) => Verdict::Allowed,
            Some(_) => Verdict::Refused,
            None => Verdict::Unknown,
        };
        state.audit.push(Decision {
            session: id.to_string(),
            capability,
            verdict,
        });
        verdict
    }

    /// Register a live session under `id` with the grant it is given.
    ///
    /// The `SessionRef` it hands back is minted here, from the handle's own
    /// pid and boot token — the caller does not get to describe the target.
    ///
    /// # Errors
    /// [`RegisterError::DuplicateId`] if `id` is already registered.
    pub fn register(
        &self,
        id: impl Into<String>,
        session: Session,
        grant: Grant,
    ) -> Result<SessionRef, RegisterError> {
        let id = id.into();
        let session = Arc::new(session);
        // mutate: M5 (reference built from the caller's description)
        let target = TargetRef::new(
            session.process().pid(),
            session.process().boot_token().to_string(),
        )
        .expect("a live process always yields a non-empty boot token");
        let reference = SessionRef {
            id: id.clone(),
            target,
            grant,
        };
        let mut state = self.lock();
        // mutate: M3 (a duplicate id replaces)
        // The id space is shared with file sessions: a live session may not take a
        // file session's id any more than the other way round.
        if state.sessions.contains_key(&id) || state.files.contains_key(&id) {
            return Err(RegisterError::DuplicateId(id));
        }
        state.sessions.insert(
            id,
            Registered {
                session,
                reference: reference.clone(),
            },
        );
        Ok(reference)
    }

    /// Is this session allowed that capability?
    ///
    /// Every call is audited, allowed or not — a refused request is exactly
    /// what an audit is for. The answer is this call's own verdict, taken
    /// from the same critical section that recorded it; it is never looked up
    /// afterwards, where another call's decision could be mistaken for it.
    pub fn authorize(&self, id: &str, capability: Capability) -> Verdict {
        self.authorize_handle(id, capability).0
    }

    /// Decide, record, and — if allowed — hand back the handle to act with,
    /// all in one critical section.
    ///
    /// The verdict is always this call's own, and the handle comes only with
    /// an allowed one. There is no gap between "allowed" and "act" in which
    /// the session could be closed or re-registered, and no other way to get
    /// a handle out of this registry.
    pub fn authorize_handle(
        &self,
        id: &str,
        capability: Capability,
    ) -> (Verdict, Option<Arc<Session>>) {
        let mut state = self.lock();
        let verdict = match state.sessions.get(id) {
            // mutate: M1 (authorize answers from anything but the registered grant)
            Some(registered) if registered.reference.grant.has(capability) => Verdict::Allowed,
            Some(_) => Verdict::Refused,
            // mutate: M4 (unknown session reported as refused)
            None => Verdict::Unknown,
        };
        // mutate: M2 (audit skips refusals)
        state.audit.push(Decision {
            session: id.to_string(),
            capability,
            verdict,
        });
        let handle = if verdict == Verdict::Allowed {
            state
                .sessions
                .get(id)
                .map(|registered| Arc::clone(&registered.session))
        } else {
            // mutate: M7 (handle handed out without an allowed decision)
            None
        };
        (verdict, handle)
    }

    /// The target's module table, for a session whose grant names \`ListModules\`.
    ///
    /// This is the registry's own \`authorize_handle\` doing the deciding, so the
    /// call leaves an audit entry like every other decision, and the handle is
    /// only ever in scope on an allowed one. The face does not link the host;
    /// this is why the operation lives here rather than there.
    ///
    /// # Errors
    /// \`TableError::Denied\` when the session is unknown or its grant does not
    /// name \`ListModules\`; \`TableError::Host\` when the maps cannot be read.
    pub fn module_table(&self, id: &str) -> Result<Vec<kotama_proto::ModuleInfo>, TableError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ListModules);
        let handle = handle.ok_or(TableError::Denied(verdict))?;
        handle.modules().map_err(TableError::Host)
    }

    /// 每个模块的活体内容指纹：`(path, module_id)`。
    ///
    /// 门是 `ReadMemory`，不是 `ListModules`：算一个指纹要读模块内存（段的字节），
    /// 所以它比列模块强。`live_modules` 只在这个门开着的会话上才带 id。
    ///
    /// # Errors
    /// `TableError::Denied` when the session is unknown or its grant does not
    /// name `ReadMemory`; `TableError::Host` when the module table cannot be read.
    pub fn module_fingerprints(&self, id: &str) -> Result<Vec<(String, String)>, TableError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(TableError::Denied(verdict))?;
        handle.module_fingerprints().map_err(TableError::Host)
    }
    /// 读一段目标内存，以 `module_id` + RVA 定位。
    ///
    /// 门是 `ReadMemory`。地址由 host 解（base 不出门）：`module_id` 反查到映像，
    /// `rva` 从 ELF 头起算。
    ///
    /// # Errors
    /// `ReadError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ReadError::UnknownModule` when `module_id` is not one this target maps;
    /// `ReadError::OutOfRange` when `rva + len` leaves the module; `ReadError::Host`
    /// when the read itself fails.
    pub fn read_memory(
        &self,
        id: &str,
        module_id: &str,
        rva: u64,
        len: usize,
    ) -> Result<Vec<u8>, ReadError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle
            .read_module(module_id, rva, len)
            .map_err(|error| match error {
                kotama_host::ReadModuleError::UnknownModule => ReadError::UnknownModule,
                kotama_host::ReadModuleError::OutOfRange => ReadError::OutOfRange,
                kotama_host::ReadModuleError::Host(error) => ReadError::Host(error),
            })
    }
    /// 一个活体模块的 ELF 事实（容器 / 架构 / 入口 / 段 / `DT_NEEDED` 库名），
    /// 按 `module_id` 反查——从程序头与动态段读，不经节头表。
    ///
    /// 门是 `ReadMemory`，与 [`read_memory`](Self::read_memory) 同一道门：算指纹
    /// 本来就要读段的字节，读事实不比它强。
    ///
    /// # Errors
    /// `ReadError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ReadError::UnknownModule` when `module_id` is not one this target maps;
    /// `ReadError::Host` when the read itself fails.
    pub fn module_facts(
        &self,
        id: &str,
        module_id: &str,
    ) -> Result<kotama_host::ModuleFacts, ReadError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle.module_facts(module_id).map_err(|error| match error {
            kotama_host::ReadModuleError::UnknownModule => ReadError::UnknownModule,
            kotama_host::ReadModuleError::OutOfRange => ReadError::OutOfRange,
            kotama_host::ReadModuleError::Host(error) => ReadError::Host(error),
        })
    }

    /// 一个活体模块的函数表（`discover_with` 在活体映像上的条目），按 `module_id` 反查。
    ///
    /// 门是 `ReadMemory`，与 [`read_memory`](Self::read_memory) 同一道门：发现要读
    /// 执行节的字节，读函数表不比它强。
    ///
    /// # Errors
    /// `ReadError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ReadError::UnknownModule` when `module_id` is not one this target maps;
    /// `ReadError::Host` when the read itself fails.
    pub fn module_functions(
        &self,
        id: &str,
        module_id: &str,
    ) -> Result<Vec<kotama_host::FunctionEntry>, ReadError> {
        // mutate: M53 (the function-table door answers on ListModules)
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle
            .module_functions(module_id)
            .map_err(|error| match error {
                kotama_host::ReadModuleError::UnknownModule => ReadError::UnknownModule,
                kotama_host::ReadModuleError::OutOfRange => ReadError::OutOfRange,
                kotama_host::ReadModuleError::Host(error) => ReadError::Host(error),
            })
    }

    /// 一个活体 ELF 映像的快照，按 `module_id` 反查——自带字节、不含句柄，消费方
    /// 拿它建 CFG / 伪 C（`kotama_cfg::live_project`）。门是 `ReadMemory`：快照就是
    /// 读出来的内存。
    ///
    /// # Errors
    /// `ReadError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ReadError::UnknownModule` when `module_id` is not one this target maps;
    /// `ReadError::Host` when the read itself fails.
    pub fn live_image(
        &self,
        id: &str,
        module_id: &str,
    ) -> Result<kotama_host::live_elf::LiveElf, ReadError> {
        // mutate: M70 (the live-image door answers on ListModules)
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle.live_image(module_id).map_err(|error| match error {
            kotama_host::ReadModuleError::UnknownModule => ReadError::UnknownModule,
            kotama_host::ReadModuleError::OutOfRange => ReadError::OutOfRange,
            kotama_host::ReadModuleError::Host(error) => ReadError::Host(error),
        })
    }

    /// A module's PT_LOAD span, for a session whose grant names `ReadMemory`.
    ///
    /// Same door and same ruler as [`read_memory`](Self::read_memory).
    ///
    /// # Errors
    /// `ReadError::Denied`, `ReadError::Host`.
    pub fn image_span(&self, id: &str, path: &str) -> Result<u64, ReadError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ReadError::Denied(verdict))?;
        handle.image_span(path).map_err(ReadError::Host)
    }

    /// 首扫：在可写区域里找精确值，返回命中。
    ///
    /// 门是 `ReadMemory`。扫描会话存在这里、键是它的 `scan_id`（`scan_next` 只
    /// 拿得到它）；连同它所属的 `session_id`。上限 8 个，最旧的被挤掉。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Host` when the regions cannot be enumerated.
    pub fn scan_start(&self, id: &str, value: &ScanValue) -> Result<ScanOutcome, ScanError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let session = handle.first_scan(value).map_err(ScanError::Host)?;
        let outcome = ScanOutcome {
            scan_id: String::new(),
            hits: session.hits.clone(),
            truncated: session.truncated,
            unreadable_pages: session.unreadable_pages,
        };
        // The scan lives in the registry, keyed by a scan id: scan_next takes
        // no session id, so the id has to carry its own lookup. The session id
        // rides along for the grant check.
        // 隐式基线：`scan_start` 这一刻的可写区快照，`snapshot_diff` 对现在比。
        // 一个会话一份：再跑一次 `scan_start` 就换成那一刻。
        let baseline =
            kotama_host::scanner::Snapshot::capture(handle.process()).map_err(ScanError::Host)?;
        let arc_id = std::sync::Arc::as_ptr(&handle) as usize;
        let mut state = self.lock();
        // The scan ran outside the lock: the session must still be the one
        // that granted it - not closed, not replaced by a re-registration.
        match state.sessions.get(id) {
            Some(registered) if std::sync::Arc::ptr_eq(&registered.session, &handle) => {}
            _ => return Err(ScanError::Denied(Verdict::Unknown)),
        }
        // mutate: M10 (a later scan_start keeps the old baseline)
        state.baselines.insert(
            id.to_string(),
            StoredBaseline {
                session: Arc::clone(&handle),
                snapshot: Arc::new(baseline),
            },
        );
        // Bounded: an unbounded map of scans is a slow leak with no release
        // channel on the wire. The oldest is dropped to make room.
        const MAX_SCANS: usize = 8;
        while state.scans.len() >= MAX_SCANS {
            let Some(oldest) = state
                .scans
                .keys()
                .min_by_key(|key| {
                    key.strip_prefix("scan-")
                        .and_then(|n| n.parse::<u64>().ok())
                })
                .cloned()
            else {
                break;
            };
            state.scans.remove(&oldest);
        }
        let scan_id = format!("scan-{}", state.next_scan_id);
        state.next_scan_id += 1;
        state.scans.insert(
            scan_id.clone(),
            StoredScan {
                session_id: id.to_string(),
                session_arc: arc_id,
                version: 0,
                session,
            },
        );
        Ok(ScanOutcome { scan_id, ..outcome })
    }

    /// 续扫：按谓词筛上一轮命中，`times` 次（立即重复，无停顿——等待由调用方决定）。
    ///
    /// 门是 `ReadMemory`，按扫描会话所属的 `session_id` 查 grant —— `scan_next`
    /// 只拿得到 `scan_id`，所以扫描会话随身带着它的 session。
    ///
    /// # Errors
    /// `ScanError::UnknownScan` when `scan_id` names nothing; `ScanError::Denied`
    /// when the owning session is gone or lacks `ReadMemory`.
    pub fn scan_next(
        &self,
        scan_id: &str,
        predicate: &kotama_host::scanner::Predicate,
        times: u32,
    ) -> Result<ScanOutcome, ScanError> {
        // Serialise the read-compute-write. The version check below still covers
        // a close or an eviction landing mid-scan; with the guard, concurrent
        // scan_next calls queue instead of burning the retry budget and
        // reporting a live scan as unknown.
        let _scanning = self
            .scan_guard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rounds = times.max(1);
        // Read-compute-write is not atomic across the lock; a version tells
        // whether somebody else moved the scan in the meantime. When they did,
        // run it again on what they left - the loss would be a hit the caller
        // asked for and did not see.
        for _attempt in 0..8 {
            let (session_id, session_arc, version, mut session) = {
                let state = self.lock();
                let Some(stored) = state.scans.get(scan_id) else {
                    return Err(ScanError::UnknownScan);
                };
                (
                    stored.session_id.clone(),
                    stored.session_arc,
                    stored.version,
                    stored.session.clone(),
                )
            };
            let (verdict, handle) = self.authorize_handle(&session_id, Capability::ReadMemory);
            let handle = handle.ok_or(ScanError::Denied(verdict))?;
            // The session that granted the scan must still be the registered
            // one: a close and a re-registration under the same id is not it.
            if std::sync::Arc::as_ptr(&handle) as usize != session_arc {
                return Err(ScanError::UnknownScan);
            }
            for _ in 0..rounds {
                session = handle.next_scan(&session, predicate);
            }
            let outcome = ScanOutcome {
                scan_id: scan_id.to_string(),
                hits: session.hits.clone(),
                truncated: session.truncated,
                unreadable_pages: session.unreadable_pages,
            };
            let mut state = self.lock();
            let Some(stored) = state.scans.get_mut(scan_id) else {
                return Err(ScanError::UnknownScan);
            };
            if stored.version == version && stored.session_arc == session_arc {
                stored.session = session;
                stored.version += 1;
                return Ok(outcome);
            }
        }
        Err(ScanError::UnknownScan)
    }
    /// 线程栈回溯：门是 `Trace`（要停住目标线程，不是读它——只读会话不持有）。
    /// 每帧是稳定身份（`uri` + `module` + `rva`），
    /// 与 `ptr_scan` 的锚同一规则；**不回绝对地址**。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `Trace`;
    /// `ScanError::Host` when the capture or the fingerprint read fails.
    pub fn stack(&self, id: &str) -> Result<StackOutcome, ScanError> {
        // Stopping the target's threads is not reading it: the gate is
        // `Trace`, which no read-only session holds (2026-12-23).
        // mutate: M8 (stack gated on ReadMemory: a read-only session may stop the target)
        let (verdict, handle) = self.authorize_handle(id, Capability::Trace);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let report = handle.stack().map_err(ScanError::Host)?;
        let tables = UriTables::build(
            &handle,
            report
                .threads
                .iter()
                .flat_map(|thread| thread.frames.iter())
                .map(|frame| frame.module_path.clone()),
        )?;
        let threads = report
            .threads
            .iter()
            .map(|thread| ThreadFrames {
                thread_id: thread.thread_id,
                in_image: thread.rip_in_image,
                frames: thread
                    .frames
                    .iter()
                    .map(|frame| StackFrameIdentity {
                        uri: tables.uri_of(&frame.module_path, frame.rva),
                        module: frame.module_path.clone(),
                        rva: frame.rva,
                        symbol: frame.symbol.clone(),
                        displacement: frame.displacement,
                    })
                    .collect(),
            })
            .collect();
        Ok(StackOutcome {
            threads,
            skipped: report.skipped_threads,
        })
    }

    /// 指针扫描：从 `target` 反推稳定身份链（`kotama://<module_id>/<rva>` + 偏移）。
    ///
    /// 门是 `ReadMemory`。`depth` 是链的最大层数（面限 1..=7）。
    ///
    /// 结果带截断的原因位：`slots_truncated` / `visits_truncated` /
    /// `unreadable_pages`，`truncated` 是它们的或。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Host` when the regions cannot be enumerated or the fingerprint
    /// read fails.
    pub fn ptr_scan(
        &self,
        id: &str,
        target: u64,
        depth: usize,
    ) -> Result<PtrScanOutcome, ScanError> {
        self.ptr_scan_with(id, target, depth, &PointerScanOptions::default())
    }

    /// [`ptr_scan`](Self::ptr_scan) with the scan's own options: `depth` still sets
    /// `max_depth`, the rest (`max_slots`, `max_visits`, `chunk_bytes`, ...) come
    /// from the caller.
    ///
    /// The door and the answer are the same as `ptr_scan`'s; this exists for callers
    /// that know their own budgets (a live process can hold more slots than the
    /// default `max_slots` allows, and the scan then truncates - a test that wants to
    /// rule that out asks with a budget it knows is enough). Note that on Linux a
    /// live scan can still report `truncated` because kernel pages cannot be read:
    /// the budget rules out the slot/visit caps, not the `truncated` flag itself.
    /// The cause bits say which one it was: `slots_truncated` / `visits_truncated` /
    /// `unreadable_pages`.
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Host` when the regions cannot be enumerated or the fingerprint
    /// read fails.
    pub fn ptr_scan_with(
        &self,
        id: &str,
        target: u64,
        depth: usize,
        options: &PointerScanOptions,
    ) -> Result<PtrScanOutcome, ScanError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let scan = handle
            .pointer_scan_with(target, depth, options)
            .map_err(ScanError::Host)?;
        // A module without a fingerprint keeps its path and has no uri; a
        // platform without a fingerprint reader (Windows) is the same. A plain
        // failure to read is an error, not a table of null uris.
        let tables = UriTables::build(
            &handle,
            scan.chains
                .iter()
                .map(|chain| chain.anchor.module_path.clone()),
        )?;
        let chains = scan
            .chains
            .iter()
            .map(|chain| {
                let rva = chain.anchor.module_offset;
                let uri = tables.uri_of(&chain.anchor.module_path, rva);
                PtrChain {
                    uri,
                    module: chain.anchor.module_path.clone(),
                    rva,
                    offsets: chain.offsets.clone(),
                }
            })
            .collect();
        Ok(PtrScanOutcome {
            chains,
            truncated: scan.truncated,
            slots_truncated: scan.slots_truncated,
            visits_truncated: scan.visits_truncated,
            unreadable_pages: scan.unreadable_pages,
        })
    }
    /// 两次可写区快照的 8 字节字差异：会话的隐式基线（`scan_start` 时抓的）对现在。
    ///
    /// 门是 `ReadMemory`。一个会话只有一份基线：每次 `scan_start` 把它换成那一刻。
    /// 基线绑定会话身份——同 id 重注册的会话拿不到旧的；且先于 `now` 取出，
    /// 所以 `old` 不会比 `new` 更新。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::NoBaseline` when no scan has run in this session yet;
    /// `ScanError::Host` when the regions cannot be enumerated.
    pub fn snapshot_diff(&self, id: &str) -> Result<SnapshotDiffOutcome, ScanError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        // The baseline belongs to this very session — held strongly, so an id
        // reused by a later session cannot lend it; and looked up before the
        // capture, so the baseline is never newer than the `now` it is diffed
        // against.
        let baseline = {
            let state = self.lock();
            match state.baselines.get(id) {
                Some(stored) if Arc::ptr_eq(&stored.session, &handle) => {
                    Arc::clone(&stored.snapshot)
                }
                _ => return Err(ScanError::NoBaseline),
            }
        };
        // Capture and diff off the lock: both read the target's regions.
        let now =
            kotama_host::scanner::Snapshot::capture(handle.process()).map_err(ScanError::Host)?;
        // mutate: M9 (the diff compares the baseline with itself: no change ever shows)
        let (changes, capped) = kotama_host::scanner::diff_capped(&baseline, &now);
        Ok(SnapshotDiffOutcome { changes, capped })
    }
    /// 算一份写计划：读出现有字节、给出新字节与风险，**不写**任何东西。
    ///
    /// 门是 `ReadMemory`：计划是一份读数（谁都能读这些字节）。真正落笔的是另一道门
    /// ——`write_apply` 要 `WriteMemory`，而且要旧字节还和计划里一样、计划没过期。
    ///
    /// 计划存在注册表里，按 `plan-<n>` 编号，最多同时 `MAX_PLANS` 份。
    ///
    /// # Errors
    /// `PlanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `PlanError::Empty` when `bytes` is empty; `PlanError::TooLarge` over
    /// `MAX_PLAN_BYTES`; `PlanError::UnknownModule` / `OutOfRange` / `Host` from
    /// the read.
    pub fn write_plan(
        &self,
        id: &str,
        module_id: &str,
        rva: u64,
        bytes: &[u8],
    ) -> Result<WritePlan, PlanError> {
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(PlanError::Denied(verdict))?;
        if bytes.is_empty() {
            return Err(PlanError::Empty);
        }
        if bytes.len() > MAX_PLAN_BYTES {
            return Err(PlanError::TooLarge {
                len: bytes.len(),
                max: MAX_PLAN_BYTES,
            });
        }
        // mutate: M90 (the plan is made on nothing: the old bytes are read as empty)
        let old = handle
            .read_module(module_id, rva, bytes.len())
            .map_err(plan_read_error)?;
        // What the range touches decides the risks: a load that is executable,
        // or more than one load. The facts come from the same module.
        let facts = handle.module_facts(module_id).map_err(plan_read_error)?;
        let end = rva.saturating_add(bytes.len() as u64);
        let mut loads = 0usize;
        let mut executable = false;
        for section in &facts.sections {
            let section_end = section.rva.saturating_add(section.size);
            if rva < section_end && end > section.rva {
                loads += 1;
                executable |= section.executable;
            }
        }
        let mut risks: Vec<&'static str> = Vec::new();
        if executable {
            risks.push("executable-load");
        }
        if loads > 1 {
            risks.push("crosses-load");
        }
        if old == bytes {
            risks.push("unchanged");
        }
        let mut state = self.lock();
        // The grant was checked above; the session must still be registered as
        // the same handle, or a closed-and-re-registered id would collect a plan
        // that was made for the old one.
        match state.sessions.get(id) {
            Some(registered) if Arc::ptr_eq(&registered.session, &handle) => {}
            _ => return Err(PlanError::Denied(Verdict::Unknown)),
        }
        while state.plans.len() >= MAX_PLANS {
            let Some(oldest) = state
                .plans
                .keys()
                .min_by_key(|key| {
                    key.strip_prefix("plan-")
                        .and_then(|n| n.parse::<u64>().ok())
                })
                .cloned()
            else {
                break;
            };
            state.plans.remove(&oldest);
        }
        let plan_id = format!("plan-{}", state.next_plan_id);
        state.next_plan_id += 1;
        state.plans.insert(
            plan_id.clone(),
            StoredPlan {
                session: Arc::clone(&handle),
                session_id: id.to_string(),
                module_id: module_id.to_string(),
                rva,
                old: old.clone(),
                new: bytes.to_vec(),
                created: std::time::Instant::now(),
            },
        );
        Ok(WritePlan {
            plan_id,
            module_id: module_id.to_string(),
            rva,
            length: bytes.len(),
            old,
            new: bytes.to_vec(),
            risks,
            expires_in_seconds: PLAN_TTL_SECONDS,
        })
    }

    /// 应用一份计划：门是 `WriteMemory`，而且旧字节还和计划里一样、计划没过期。
    ///
    /// 写进去之后回读核对——「写了」不是结论，读回来是新字节才算。计划用一次就
    /// 作废（成功的 `write_apply` 会把它从表里删掉）。
    ///
    /// **The write is not atomic.** `write_all_at` against `/proc/pid/mem` may
    /// land page by page: a `Host` failure can leave part of the range written,
    /// and nothing here rolls it back. `VerifyFailed` is the other case - the
    /// write completed and the read-back is not the new bytes.
    ///
    /// # Errors
    /// `PlanError::UnknownPlan` when the plan is gone, its session is closed, or
    /// the named session is not the one that made it; `PlanError::Denied` when
    /// the session is unknown or lacks `WriteMemory`; `PlanError::Expired`;
    /// `PlanError::UnknownModule` / `OutOfRange` from the reads; `PlanError::Stale`
    /// when the bytes changed since the plan; `PlanError::Host` when a read or the
    /// write itself fails (a read-only handle's `CapabilityDenied` is here too,
    /// and the write may have left a partial range); `PlanError::VerifyFailed`
    /// when the read-back is not the new bytes.
    ///
    /// A plan is deleted when it is applied or when it is found expired; a plan
    /// that went `Stale` or `VerifyFailed` stays until it expires or is evicted.
    pub fn write_apply(&self, session_id: &str, plan_id: &str) -> Result<WriteApplied, PlanError> {
        let (session_id, module_id, rva, old, new, created, plan_session) = {
            let state = self.lock();
            let Some(plan) = state.plans.get(plan_id) else {
                return Err(PlanError::UnknownPlan);
            };
            // The caller names the session the plan was made under, and a plan
            // asked for under another session is answered as unknown. This is
            // not authentication - the session id is caller-supplied on this
            // face - it just keeps a plan from being spent under someone else's
            // name. A write grant *can* be opened on the wire now
            // (`session_open(write: true)`, round 106) and the session id is still
            // a self-reported string - the trust model is the same as the read-only
            // door: whoever can reach the face is the local agent.
            // mutate: M93 (a plan is applied under any session that asks for it)
            if plan.session_id != session_id {
                return Err(PlanError::UnknownPlan);
            }
            (
                plan.session_id.clone(),
                plan.module_id.clone(),
                plan.rva,
                plan.old.clone(),
                plan.new.clone(),
                plan.created,
                Arc::clone(&plan.session),
            )
        };
        // mutate: M91 (write_apply asks for ReadMemory, not WriteMemory)
        let (verdict, handle) = self.authorize_handle(&session_id, Capability::WriteMemory);
        let handle = handle.ok_or(PlanError::Denied(verdict))?;
        // The plan belongs to the session that made it: a closed-and-re-registered
        // id has a different handle and does not inherit the plan.
        if !Arc::ptr_eq(&handle, &plan_session) {
            return Err(PlanError::UnknownPlan);
        }
        if created.elapsed().as_secs() >= PLAN_TTL_SECONDS {
            self.lock().plans.remove(plan_id);
            return Err(PlanError::Expired);
        }
        let current = handle
            .read_module(&module_id, rva, old.len())
            .map_err(plan_read_error)?;
        if current != old {
            return Err(PlanError::Stale);
        }
        handle
            .write_module(&module_id, rva, &new)
            .map_err(plan_read_error)?;
        let readback = handle
            .read_module(&module_id, rva, new.len())
            .map_err(plan_read_error)?;
        if readback != new {
            return Err(PlanError::VerifyFailed);
        }
        self.lock().plans.remove(plan_id);
        Ok(WriteApplied {
            plan_id: plan_id.to_string(),
            module_id,
            rva,
            length: new.len(),
        })
    }
    /// 在一个活体函数入口下 INT3 断点、跑 `duration_ms`、数命中、分离。门是 `Trace`
    /// （与 [`stack`](Self::stack) 同：停目标线程不是读它）。**只附加主线程**：多线程
    /// 目标按名拒。host 回的 `HitReport.address` 是绝对地址；门**不转发它**，只回请求的
    /// rva（一个断点，命中都在那里）——基址不上线。按名拒走 `ScanError::Refused`（文案无
    /// 地址，面直通）；只有 OS 的读 / 附加 / 跑失败走 `Host`（面折叠）。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `Trace`;
    /// `ScanError::Refused` for an address-free refusal (multi-threaded target, a
    /// data page, an unknown module, a detach failure with its hit count, or a
    /// target that could not be stopped); `ScanError::Host` for an attach,
    /// breakpoint or run failure whose OS wording may carry an address.
    #[cfg(target_os = "linux")]
    pub fn trace(
        &self,
        id: &str,
        module_id: &str,
        rva: u64,
        duration: std::time::Duration,
    ) -> Result<TraceOutcome, ScanError> {
        // mutate: M100 (trace gated on ReadMemory: a read-only session may stop the target)
        let (verdict, handle) = self.authorize_handle(id, Capability::Trace);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let reports = handle
            // mutate: M102 (a multi-threaded target is answered as zero hits)
            .trace_module(module_id, rva, duration)
            .map_err(trace_error)?;
        // The host reports the breakpoint's absolute address; the wire gets the
        // rva it was asked for. One breakpoint, so every hit is at that address.
        let hits = reports.iter().map(|report| report.hits).sum();
        Ok(TraceOutcome {
            module_id: module_id.to_string(),
            rva,
            hits,
            duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// 规划一个钩子（只读，不写目标）：入口 `entry_module`+`entry_rva` 跳到
    /// `hook_module`+`hook_rva`，trampoline 假定在入口 + `HOOK_PLAN_TRAMPOLINE_OFFSET`。
    /// 门 `ReadMemory`（规划只读内存）。不能放是**答案**不是错误：`feasible=false` +
    /// `reason`（相对偏移）——两个 rva 都查「在映像内」与「在可执行段」，同序；
    /// 模块解析不到 / rva 越界才是 `ScanError::Refused`。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Refused` for an unknown module / an out-of-range rva / an
    /// architecture without an x86 decoder; `ScanError::Host` for an OS read failure.
    pub fn hook_plan(
        &self,
        id: &str,
        entry_module: &str,
        entry_rva: u64,
        hook_module: &str,
        hook_rva: u64,
    ) -> Result<HookPlanOutcome, ScanError> {
        // mutate: M107 (hook_plan asks WriteMemory: a read-only session may not even plan)
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        match handle.plan_hook(entry_module, entry_rva, hook_module, hook_rva) {
            Ok(plan) => Ok(HookPlanOutcome {
                feasible: true,
                reason: None,
                bitness: plan.bitness,
                overwrite: plan.overwrite,
                original: plan.original,
                jump: plan.jump,
                trampoline: plan.trampoline,
                via_relay: plan.via_relay,
                trampoline_offset: plan.trampoline_offset,
            }),
            // A jump that cannot be placed is an answer: feasible false with the
            // reason (offsets only). A target that is not code is the same answer.
            Err(kotama_host::HookPlanError::Refused(error)) => Ok(infeasible(error.to_string())),
            // mutate: M108 (an entry that is not code is answered as feasible)
            Err(kotama_host::HookPlanError::NotCode) => Ok(infeasible(
                "the target is not in executable code".to_string(),
            )),
            Err(error) => Err(hook_plan_error(error)),
        }
    }

    /// 一条证据从哪来：`rva` 上的函数被 `rule` 指到的**来源**（哪条 call 指令 /
    /// 哪个指针槽 / 哪条立即数指令）。门 `ReadMemory`（要读执行节的字节）。按规则
    /// 答不出来是 `ScanError::Refused`（`NotAnswered`：prologue / 数据目录类规则；
    /// `NotFound`：没有来源指向它），不是空表。
    ///
    /// # Errors
    /// `ScanError::Denied` when the session is unknown or lacks `ReadMemory`;
    /// `ScanError::Refused` when the rule has no origin here or nothing points
    /// at the address (unknown module / out of range included); `ScanError::Host`
    /// for an OS read failure.
    pub fn evidence_get(
        &self,
        id: &str,
        module_id: &str,
        rva: u64,
        rule: &str,
    ) -> Result<Vec<kotama_host::EvidenceOrigin>, ScanError> {
        // mutate: M110 (evidence_get asks WriteMemory: a read-only session may not check a conclusion)
        let (verdict, handle) = self.authorize_handle(id, Capability::ReadMemory);
        let handle = handle.ok_or(ScanError::Denied(verdict))?;
        let Some(rule) = kotama_host::Evidence::from_short(rule) else {
            return Err(ScanError::Refused {
                reason: "not a rule discovery uses".to_string(),
            });
        };
        handle
            .evidence_origin(module_id, rva, rule)
            .map_err(|error| match error {
                kotama_host::EvidenceOriginError::Resolve(
                    kotama_host::ReadModuleError::UnknownModule,
                ) => ScanError::Refused {
                    reason: "no module has that id".to_string(),
                },
                kotama_host::EvidenceOriginError::Resolve(
                    kotama_host::ReadModuleError::OutOfRange,
                ) => ScanError::Refused {
                    reason: "rva leaves the module".to_string(),
                },
                kotama_host::EvidenceOriginError::Resolve(kotama_host::ReadModuleError::Host(
                    error,
                )) => ScanError::Host(error),
                kotama_host::EvidenceOriginError::Origin(error) => ScanError::Refused {
                    reason: error.to_string(),
                },
            })
    }

    /// 非 Linux 平台没有 INT3 车道（host 恒 `Unsupported`）。
    ///
    /// # Errors
    /// 恒 `ScanError::Host(Unsupported)`。
    #[cfg(not(target_os = "linux"))]
    pub fn trace(
        &self,
        id: &str,
        _module_id: &str,
        _rva: u64,
        _duration: std::time::Duration,
    ) -> Result<TraceOutcome, ScanError> {
        let (verdict, _handle) = self.authorize_handle(id, Capability::Trace);
        // The decision is still audited; a granted session on a platform with
        // no ptrace lane is answered Unsupported, not silently empty.
        if _handle.is_none() {
            return Err(ScanError::Denied(verdict));
        }
        Err(ScanError::Host(kotama_host::HostError::Unsupported(
            "INT3 tracing comes from the Linux ptrace lane",
        )))
    }
    /// The reference for a session, if it is registered.
    #[must_use]
    pub fn reference(&self, id: &str) -> Option<SessionRef> {
        self.lock().sessions.get(id).map(|r| r.reference.clone())
    }

    /// How many sessions are registered, live and file alike.
    #[must_use]
    pub fn len(&self) -> usize {
        let state = self.lock();
        state.sessions.len() + state.files.len()
    }

    /// True when nothing is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The audit, in the order decisions were made.
    #[must_use]
    pub fn audit(&self) -> Vec<Decision> {
        self.lock().audit.clone()
    }

    /// Drop a session. Its handle goes with it; the audit stays — a closed
    /// session's history is still history.
    pub fn close(&self, id: &str) -> bool {
        // mutate: M6 (close keeps the handle)
        let mut state = self.lock();
        state.scans.retain(|_, scan| scan.session_id != id);
        state.plans.retain(|_, plan| plan.session_id != id);
        // mutate: M11 (close keeps the baseline: a whole snapshot leaked)
        state.baselines.remove(id);
        // mutate: M118 (close keeps the file session)
        let file = state.files.remove(id).is_some();
        if file {
            state.forget_parse(id);
        }
        state.sessions.remove(id).is_some() || file
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests;
