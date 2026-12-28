//! P3 写车道与冻结：**capability 门禁 + host 侧冻结线程**。
//!
//! 门禁语义（设计案 §1 裁决 4 的落地形态）：
//! - [`Session::read_only`] = 默认：一切写操作（写内存 / 冻结）返回
//!   [`HostError::CapabilityDenied`]——负对照测试钉住，不是「文档约定」而是构造保证；
//! - [`Session::with_write`] 显式授权：`/proc/self/fd/N` 在同一 task 上以读写模式重开（这一步本身就会
//!   因权限失败——PTRACE_MODE_ATTACH 不满足时直接建不出写句柄）。
//!
//! 冻结 = host 侧高频重写线程（P3 形态；P4 的进程内冻结随载荷车道接管）。注意冻结线程
//! Drop 即停、写失败（目标退出）即退——不留僵尸线程。
//!
//! Windows 另有**远程注入**能力：它同样默认关闭，且不随 with_write 一起打开——
//! 唯一授权入口是 with_injection；未授权会话调用 inject 时，在任何
//! VirtualAllocEx / CreateRemoteThread 之前就返回 CapabilityDenied。

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd as _;
#[cfg(target_os = "windows")]
use std::os::windows::io::OwnedHandle;
#[cfg(target_os = "windows")]
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::scanner::Value;
use crate::HostError;
use crate::TargetProcess;

#[cfg(target_os = "linux")]
type Writer = File;
#[cfg(target_os = "windows")]
type Writer = OwnedHandle;

/// 带能力门禁的会话。
pub struct Session {
    process: TargetProcess,
    /// `Some` = 写能力已授予（读写模式句柄）。
    writer: Option<Writer>,
    /// Windows：远程注入能力是否已显式授予。with_write 只给写内存，不隐含注入。
    #[cfg(target_os = "windows")]
    injection: bool,
}

impl Session {
    /// 只读会话（默认态）。
    #[must_use]
    pub fn read_only(process: TargetProcess) -> Self {
        Self {
            process,
            writer: None,
            #[cfg(target_os = "windows")]
            injection: false,
        }
    }

    /// 显式授予写能力的会话：Linux 在**同一 task** 上再开一个可写的 `mem`，
    /// Windows 另开带 `PROCESS_VM_WRITE|PROCESS_VM_OPERATION` 的进程句柄。
    ///
    /// Linux 侧经 `/proc/self/fd/N` 重开而不是按 pid：按 pid 重开在目标退出、
    /// pid 被复用之后会把**写落到另一个进程**，而读仍走旧 task——比模块表
    /// 串进程更坏。经 `/proc/self/fd/N` 重开的描述符绑的是同一 task（目标死后
    /// 重开报 `ESRCH` 而非 `ENOENT`——那是 reap 之后；已持有的写句柄对死目标是 0 字节短写），
    /// 僵尸与 exec 过的目标由下面的表检查拒绝。
    ///
    /// # Errors
    /// 重开失败 = 权限不满足（或进程已消失）；目标没有地址空间可读（僵尸、exec 过）。
    pub fn with_write(process: TargetProcess) -> Result<Self, HostError> {
        #[cfg(target_os = "linux")]
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{}", process.mem().as_raw_fd()))
            .map_err(|e| HostError::Process(format!("open mem rw pid {}: {e}", process.pid())))?;
        // A zombie still has a /proc entry, and a reopen through the held
        // descriptor *succeeds* on it; a write through that writer is a zero-byte
        // short write that lands nowhere. A target that exec'd is the other half:
        // the reopen follows the new mm while the reads stay on the old one. Both
        // have an empty table, so the table is asked once and modules() refuses
        // it - the same rule at both doors.
        #[cfg(target_os = "linux")]
        process.modules()?;
        #[cfg(target_os = "windows")]
        let writer = crate::windows::open_writer(process.pid())?;
        Ok(Self {
            process,
            writer: Some(writer),
            #[cfg(target_os = "windows")]
            injection: false,
        })
    }

    /// 显式授予远程注入能力的会话（Windows 原生车道）。
    ///
    /// 这是**唯一**的注入授权入口：with_write 只给写内存，不给远程线程；CLI / 服务面
    /// 将来必须用一个显式开关才能走到这里。
    ///
    /// # Errors
    /// 打开带 PROCESS_CREATE_THREAD 的进程句柄失败（权限不足 / 进程已退出）。
    #[cfg(target_os = "windows")]
    pub fn with_injection(process: TargetProcess) -> Result<Self, HostError> {
        let writer = crate::windows::open_injector(process.pid())?;
        Ok(Self {
            process,
            writer: Some(writer),
            injection: true,
        })
    }

    /// 注入能力是否已显式授予。
    #[cfg(target_os = "windows")]
    #[must_use]
    pub const fn injection_allowed(&self) -> bool {
        self.injection
    }

    /// 把一个 DLL 远程注入目标进程（LoadLibraryW 远程线程；x64→x64）。
    ///
    /// # Errors
    /// 未授权（[HostError::CapabilityDenied]，负对照钉的就是它）或注入失败
    /// （见 crate::inject::inject_dll 的校验与超时语义）。
    #[cfg(target_os = "windows")]
    pub fn inject(
        &self,
        dll: &Path,
        timeout: Duration,
    ) -> Result<crate::inject::InjectionReport, HostError> {
        if !self.injection {
            return Err(HostError::CapabilityDenied(
                "remote injection requires an explicitly granted session (with_injection); read-only and write sessions never inject",
            ));
        }
        let writer = self.writer.as_ref().ok_or(HostError::CapabilityDenied(
            "unreachable: with_injection always carries an injection handle",
        ))?;
        crate::inject::inject_dll(&self.process, writer, dll, timeout)
    }

    /// 内部进程句柄（扫描 / 快照走只读通道）。
    #[must_use]
    pub const fn process(&self) -> &TargetProcess {
        &self.process
    }

    /// 写能力是否已授予。
    #[must_use]
    pub const fn write_allowed(&self) -> bool {
        self.writer.is_some()
    }

    /// 续扫：按谓词筛上一轮命中并刷新历史值。
    ///
    /// 同 [`first_scan`](Self::first_scan)：读，经这个 handle，决定权在 registry。
    #[must_use]
    pub fn next_scan(
        &self,
        session: &crate::scanner::ScanSession,
        predicate: &crate::scanner::Predicate,
    ) -> crate::scanner::ScanSession {
        crate::scanner::next_scan(&self.process, session, predicate)
    }
    /// 指针扫描：从目标地址反推稳定的身份链（锚 + 偏移）。
    ///
    /// 同 [`modules`](Self::modules)：读，决定权在 registry。`depth` 是链的最大层数。
    ///
    /// # Errors
    /// 区域枚举失败。
    pub fn pointer_scan(
        &self,
        target: u64,
        depth: usize,
    ) -> Result<crate::pointer::PointerScan, HostError> {
        self.pointer_scan_with(
            target,
            depth,
            &crate::pointer::PointerScanOptions::default(),
        )
    }

    /// 指针扫描（带预算等参数）：`depth` 写进 `options.max_depth`，其余（`max_slots` /
    /// `max_visits` / `chunk_bytes` …）按调用方给的走。
    ///
    /// mutate: M161 (pointer_scan_with does not put the depth argument into max_depth).
    ///
    /// 存在是为了让调用方能用自己知道的预算（例如测试要保证进程槽数不撞默认 `max_slots`
    /// 而偶然截断）。注意：Linux 活体扫描里 `truncated` 仍可能因读不到内核页而为 true——
    /// 预算换的是「不因槽数/访问数截断」，不是「`truncated == false`」。约束与门禁同
    /// [`pointer_scan`](Self::pointer_scan)。
    ///
    /// # Errors
    /// 区域枚举失败。
    pub fn pointer_scan_with(
        &self,
        target: u64,
        depth: usize,
        options: &crate::pointer::PointerScanOptions,
    ) -> Result<crate::pointer::PointerScan, HostError> {
        let options = crate::pointer::PointerScanOptions {
            max_depth: depth,
            ..options.clone()
        };
        crate::pointer::pointer_scan(&self.process, target, &options)
    }
    /// The target's module table.
    ///
    /// A read, like any other through this handle: the session's grant is what
    /// decides whether it is allowed, and that decision is the registry's. This
    /// exists so the registry can offer the operation without handing the
    /// process out.
    ///
    /// # Errors
    /// The maps could not be read.
    pub fn modules(&self) -> Result<Vec<kotama_proto::ModuleInfo>, HostError> {
        self.process.modules()
    }

    /// 首扫：在可写区域里找精确值，返回扫描会话（含命中与保险丝标记）。
    ///
    /// 同 [`modules`](Self::modules)：读，决定权在 registry。
    /// 扫描会话本体由它返回，registry 存的是 `scan_id` 对应的一份。
    ///
    /// # Errors
    /// 区域枚举失败。
    pub fn first_scan(
        &self,
        value: &crate::scanner::Value,
    ) -> Result<crate::scanner::ScanSession, HostError> {
        crate::scanner::first_scan(&self.process, value)
    }

    /// 线程栈回溯：每线程一条栈，帧带 module + RVA。
    ///
    /// 短暂停住目标的线程（ptrace attach）——**不是**冻结机制。
    ///
    /// # Errors
    /// 线程表 / 模块表枚举失败、找不到主映像，或一条线程都抓不到。
    pub fn stack(&self) -> Result<crate::stack_types::StackReport, HostError> {
        crate::stack::capture_all_threads(&self.process, crate::stack_types::DEFAULT_MAX_FRAMES)
    }
    /// 以 `module_id` 定位、以 RVA 读目标内存，经这个 handle。
    ///
    /// 同 [`modules`](Self::modules)：读，决定权在 registry。base 在这里解，面拿不到。
    ///
    /// # Errors
    /// 见 [`ReadModuleError`](crate::ReadModuleError)。
    #[cfg(target_os = "linux")]
    pub fn read_module(
        &self,
        module_id: &str,
        rva: u64,
        len: usize,
    ) -> Result<Vec<u8>, crate::ReadModuleError> {
        self.process.read_module(module_id, rva, len)
    }

    /// 同 [`read_module`](Self::read_module) 口径的映像跨度，经这个 handle。
    ///
    /// # Errors
    /// 映像读不出。
    #[cfg(target_os = "linux")]
    pub fn image_span(&self, path: &str) -> Result<u64, HostError> {
        self.process.image_span(path)
    }

    /// 非 Linux 没有这条读取路径。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn image_span(&self, _path: &str) -> Result<u64, HostError> {
        Err(HostError::Unsupported(
            "image spans come from the Linux maps view",
        ))
    }
    /// 一个活体 ELF 映像的快照（见 `TargetProcess::live_image`），经这个 handle——
    /// 同 `read_module`(Self::read_module) 的门。快照自带字节、不含句柄。
    ///
    /// # Errors
    /// 见 `ReadModuleError`(crate::ReadModuleError)。
    #[cfg(target_os = "linux")]
    pub fn live_image(
        &self,
        module_id: &str,
    ) -> Result<crate::live_elf::LiveElf, crate::ReadModuleError> {
        self.process.live_image(module_id)
    }

    /// 非 Linux 平台没有这条读取路径。
    ///
    /// # Errors
    /// 恒 `HostError::Unsupported`。
    #[cfg(not(target_os = "linux"))]
    pub fn live_image(
        &self,
        _module_id: &str,
    ) -> Result<crate::live_elf::LiveElf, crate::ReadModuleError> {
        Err(crate::ReadModuleError::Host(HostError::Unsupported(
            "live images come from the Linux maps view",
        )))
    }

    /// Where one rule pointed at `rva` in a live module (see
    /// `TargetProcess::evidence_origin`), through this handle. Linux only.
    ///
    /// # Errors
    /// As [`EvidenceOriginError`](crate::EvidenceOriginError).
    #[cfg(target_os = "linux")]
    pub fn evidence_origin(
        &self,
        module_id: &str,
        rva: u64,
        rule: kotama::Evidence,
    ) -> Result<Vec<kotama_scan::origin::EvidenceOrigin>, crate::EvidenceOriginError> {
        self.process.evidence_origin(module_id, rva, rule)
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
        _rule: kotama::Evidence,
    ) -> Result<Vec<kotama_scan::origin::EvidenceOrigin>, crate::EvidenceOriginError> {
        Err(crate::EvidenceOriginError::Resolve(
            crate::ReadModuleError::Host(HostError::Unsupported(
                "evidence origins come from the Linux maps view",
            )),
        ))
    }

    /// 在一个活体函数入口下 INT3 断点、跑 `duration`、数命中、分离（见
    /// `TargetProcess::trace_module`），经这个 handle。**只附加主线程**：多线程
    /// 目标按名拒（`TraceError::Refused`），因为 PTRACE_ATTACH 不跟 clone——
    /// 工作线程撞上断点会拿到真 SIGTRAP、目标死在这里却答 Ok。命中的 `address`
    /// 是绝对地址，**面必须换成 rva 再上线**（#258）。
    ///
    /// # Errors
    /// 见 `TraceError`(crate::TraceError)。
    #[cfg(target_os = "linux")]
    pub fn trace_module(
        &self,
        module_id: &str,
        rva: u64,
        duration: std::time::Duration,
    ) -> Result<Vec<crate::HitReport>, crate::TraceError> {
        self.process.trace_module(module_id, rva, duration)
    }

    /// 非 Linux 平台没有这条 trace 路径。
    ///
    /// # Errors
    /// 恒 `TraceError::Resolve(ReadModuleError::Host(HostError::Unsupported(..)))`。
    #[cfg(not(target_os = "linux"))]
    pub fn trace_module(
        &self,
        _module_id: &str,
        _rva: u64,
        _duration: std::time::Duration,
    ) -> Result<Vec<crate::HitReport>, crate::TraceError> {
        Err(crate::TraceError::Resolve(crate::ReadModuleError::Host(
            HostError::Unsupported("INT3 tracing comes from the Linux ptrace lane"),
        )))
    }
    /// Plan a hook (see `TargetProcess::plan_hook`),经这个 handle。Linux 转发；
    /// 非 Linux 恒 `Unsupported`。
    ///
    /// # Errors
    /// 见 [`HookPlanError`](crate::HookPlanError)。
    #[cfg(target_os = "linux")]
    pub fn plan_hook(
        &self,
        entry_module: &str,
        entry_rva: u64,
        hook_module: &str,
        hook_rva: u64,
    ) -> Result<crate::HookPlan, crate::HookPlanError> {
        self.process
            .plan_hook(entry_module, entry_rva, hook_module, hook_rva)
    }

    /// 非 Linux 平台没有这条规划路径。
    ///
    /// # Errors
    /// 恒 `HookPlanError::Resolve(ReadModuleError::Host(HostError::Unsupported(..)))`。
    #[cfg(not(target_os = "linux"))]
    pub fn plan_hook(
        &self,
        _entry_module: &str,
        _entry_rva: u64,
        _hook_module: &str,
        _hook_rva: u64,
    ) -> Result<crate::HookPlan, crate::HookPlanError> {
        Err(crate::HookPlanError::Resolve(crate::ReadModuleError::Host(
            HostError::Unsupported("hook planning comes from the Linux maps view"),
        )))
    }

    /// 一个活体模块的 ELF 事实，经这个 handle（同 [`read_module`](Self::read_module) 的门）。
    ///
    /// # Errors
    /// 见 [`ReadModuleError`](crate::ReadModuleError)。
    #[cfg(target_os = "linux")]
    pub fn module_facts(
        &self,
        module_id: &str,
    ) -> Result<crate::ModuleFacts, crate::ReadModuleError> {
        self.process.module_facts(module_id)
    }

    /// 非 Linux 平台没有这条读取路径。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn module_facts(
        &self,
        _module_id: &str,
    ) -> Result<crate::ModuleFacts, crate::ReadModuleError> {
        Err(crate::ReadModuleError::Host(HostError::Unsupported(
            "module facts come from the Linux maps view",
        )))
    }

    /// 一个活体模块的函数表，经这个 handle（同 [`read_module`](Self::read_module) 的门）。
    ///
    /// # Errors
    /// 见 [`ReadModuleError`](crate::ReadModuleError)。
    #[cfg(target_os = "linux")]
    pub fn module_functions(
        &self,
        module_id: &str,
    ) -> Result<Vec<kotama::FunctionEntry>, crate::ReadModuleError> {
        self.process.module_functions(module_id)
    }

    /// 非 Linux 平台没有这条读取路径。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn module_functions(
        &self,
        _module_id: &str,
    ) -> Result<Vec<kotama::FunctionEntry>, crate::ReadModuleError> {
        Err(crate::ReadModuleError::Host(HostError::Unsupported(
            "module functions come from the Linux maps view",
        )))
    }

    /// 非 Linux 平台没有这条读取路径。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn read_module(
        &self,
        _module_id: &str,
        _rva: u64,
        _len: usize,
    ) -> Result<Vec<u8>, crate::ReadModuleError> {
        Err(crate::ReadModuleError::Host(HostError::Unsupported(
            "module reads come from the Linux maps view",
        )))
    }

    /// 写一段模块内内存：按 `module_id` 反查映像、`rva` 从基址起算——基址不上线，
    /// 调用方只持 `module_id` 与 `rva`。`write_bytes` 要的是绝对地址，那是宿主才解
    /// 的东西；这是 `write_apply` 那道门。
    ///
    /// # Errors
    /// 未知模块（[`crate::ReadModuleError::UnknownModule`]）、越界
    /// （[`crate::ReadModuleError::OutOfRange`]）、未授权
    /// （`HostError::CapabilityDenied`，只读会话没有写描述符）或写入失败。
    #[cfg(target_os = "linux")]
    pub fn write_module(
        &self,
        module_id: &str,
        rva: u64,
        bytes: &[u8],
    ) -> Result<(), crate::ReadModuleError> {
        let address = self.process.resolve_module(module_id, rva, bytes.len())?;
        self.write_bytes(address, bytes)
            .map_err(crate::ReadModuleError::Host)
    }

    /// 非 Linux 平台没有这条写入路径。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn write_module(
        &self,
        _module_id: &str,
        _rva: u64,
        _bytes: &[u8],
    ) -> Result<(), crate::ReadModuleError> {
        Err(crate::ReadModuleError::Host(HostError::Unsupported(
            "module writes come from the Linux maps view",
        )))
    }

    /// 每个模块的活体内容指纹：`(path, module_id)`。
    ///
    /// 同 [`modules`](Self::modules)：读，经这个 handle，决定权在 registry。
    ///
    /// # Errors
    /// 模块表读不出。
    #[cfg(target_os = "linux")]
    pub fn module_fingerprints(&self) -> Result<Vec<(String, String)>, HostError> {
        self.process.module_fingerprints()
    }

    /// 非 Linux 平台没有这条读取路径（模块表来自另一条路）。
    ///
    /// # Errors
    /// 恒 [`HostError::Unsupported`]。
    #[cfg(not(target_os = "linux"))]
    pub fn module_fingerprints(&self) -> Result<Vec<(String, String)>, HostError> {
        Err(HostError::Unsupported(
            "module fingerprints come from the Linux maps view",
        ))
    }

    /// 在目标进程里分配一块可执行内存，返回基址。
    ///
    /// `near` 是选址提示：rel32 只能跳 ±2 GB，trampoline 必须住在目标函数旁边。
    /// 内核不保证 honoring 提示；调用方用返回的基址算距离。
    ///
    /// 只在 Windows 实现；Linux 的等价物（远程 mmap）不在本方法内。方法在两个平台上
    /// 都存在：非 Windows 返回 [`HostError::Unsupported`]，调用方不必自己加 `cfg`。
    ///
    /// # Errors
    /// 未授权（[`HostError::CapabilityDenied`]）、非 Windows
    /// （[`HostError::Unsupported`]）、或分配失败。
    pub fn alloc_remote(&self, size: usize, near: Option<u64>) -> Result<u64, HostError> {
        #[cfg(target_os = "windows")]
        {
            let writer = self.writer.as_ref().ok_or(HostError::CapabilityDenied(
                "alloc requires an explicitly granted session (with_write)",
            ))?;
            crate::windows::alloc_remote(writer, size, near)
        }
        #[cfg(not(target_os = "windows"))]
        {
            // 这两个参数属于 Windows 车道；这里没有实现会读它们。
            let _ = (size, near);
            Err(HostError::Unsupported(
                "alloc_remote has an implementation on Windows only",
            ))
        }
    }

    /// 写一段内存。    ///
    /// # Errors
    /// 未授权（[`HostError::CapabilityDenied`]，负对照钉的就是它）或写入失败。
    pub fn write_bytes(&self, address: u64, bytes: &[u8]) -> Result<(), HostError> {
        let writer = self
            .writer
            .as_ref()
            .ok_or(HostError::CapabilityDenied("write requires an explicitly granted session (with_write); read-only sessions never write"))?;
        write_at(writer, address, bytes)
    }

    /// 安装一个钩子：先写 trampoline，再写入口的跳转。
    ///
    /// 顺序是契约的一半。一个线程在两次写之间进入函数时，必须落进**完整的**
    /// trampoline（它跳回 `entry + overwrite`），而不是半个跳转。trampoline 先落地
    /// 就保证了这一点：在跳转写入之前，入口仍是原指令，走原路。
    ///
    /// [`Install`](kotama_scan::install::Install) 由 `kotama_scan::install::plan` 从字节算出，
    /// 不在这里重算：这个方法只负责写，不负责判断入口能不能放跳转。
    ///
    /// # Errors
    /// 未授权（[`HostError::CapabilityDenied`]）或任一写入失败。trampoline 写入成功
    /// 而跳转写入失败时，trampoline 留在目标里（无害：没人跳进去），错误原样返回。
    pub fn install_hook(&self, install: &kotama_scan::install::Install) -> Result<(), HostError> {
        self.write_bytes(install.trampoline.address, &install.trampoline.bytes)?;
        self.write_bytes(install.jump.address, &install.jump.bytes)
    }

    /// 卸载一个钩子：把原始字节写回入口。trampoline 不回收。
    ///
    /// # Errors
    /// 未授权或写入失败。
    pub fn uninstall_hook(&self, install: &kotama_scan::install::Install) -> Result<(), HostError> {
        self.write_bytes(install.jump.address, &install.original)
    }

    /// 冻结一个值：后台线程按 `interval_ms` 周期重写。    ///
    /// 返回 [`FreezeHandle`]；丢弃即停止冻结。目标进程退出时线程自行结束。
    ///
    /// # Errors
    /// 未授权或首次写入失败。
    pub fn freeze(
        &self,
        address: u64,
        value: Value,
        interval_ms: u64,
    ) -> Result<FreezeHandle, HostError> {
        // 先同步写一次：把「未授权」和「地址不可写」在启动线程前暴露出来。
        let initial = encode_value(&value);
        self.write_bytes(address, &initial)?;

        let writer = clone_writer(
            self.writer
                .as_ref()
                .ok_or(HostError::CapabilityDenied("unreachable: checked above"))?,
            self.process.pid(),
        )?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let interval = Duration::from_millis(interval_ms.max(1));
            while !stop_flag.load(Ordering::Relaxed) {
                std::thread::sleep(interval);
                if write_at(&writer, address, &initial).is_err() {
                    break; // 目标退出 / 权限消失：安静收工。
                }
            }
        });
        Ok(FreezeHandle {
            stop,
            join: Some(join),
        })
    }
}

/// 冻结句柄：Drop 即停。
pub struct FreezeHandle {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FreezeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn write_at(writer: &Writer, address: u64, bytes: &[u8]) -> Result<(), HostError> {
    writer
        .write_all_at(bytes, address)
        .map_err(|e| HostError::Proc(format!("write {address:#x}+{}: {e}", bytes.len())))
}

#[cfg(target_os = "windows")]
fn write_at(writer: &Writer, address: u64, bytes: &[u8]) -> Result<(), HostError> {
    crate::windows::write_memory(writer, address, bytes)
}

#[cfg(target_os = "linux")]
fn clone_writer(writer: &Writer, _pid: i32) -> Result<Writer, HostError> {
    writer
        .try_clone()
        .map_err(|e| HostError::Proc(format!("clone mem handle: {e}")))
}

#[cfg(target_os = "windows")]
fn clone_writer(_writer: &Writer, pid: i32) -> Result<Writer, HostError> {
    // OwnedHandle 没有 try_clone；为冻结线程独立 OpenProcess，生命周期互不借用。
    crate::windows::open_writer(pid)
}

/// 值 → 字节（写入用）。
fn encode_value(value: &Value) -> Vec<u8> {
    match value {
        Value::U32(v) => v.to_le_bytes().to_vec(),
        Value::I32(v) => v.to_le_bytes().to_vec(),
        Value::U64(v) => v.to_le_bytes().to_vec(),
        Value::F32(v) => v.to_le_bytes().to_vec(),
        Value::Bytes(bytes) => bytes.clone(),
    }
}

#[cfg(test)]
mod tests {

    /// 写句柄绑的是会话打开时的那个 task。目标死后往它写必须报 `ESRCH`（No such
    /// process），而不是按 pid 重开落到另一个进程——按 pid 重开的那一版在 pid 复用后
    /// 会把写**落到别人身上**，比模块表串进程更坏。
    ///
    /// 判别与 `modules()` 相同：描述符读死 task 得 `ESRCH`，路径查得 `ENOENT`。
    ///
    /// mutate: writer-by-path (reopening /proc/<pid>/mem reports ENOENT here).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_writer_is_bound_to_the_handle_not_to_the_pid() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a target");
        let pid = i32::try_from(child.id()).expect("pid fits");
        let target = crate::TargetProcess::open(pid).expect("open the child");
        // A live target accepts the writer: the reopen is a real one, not a stub.
        drop(Session::with_write(target).expect("a live target grants a writer"));
        let target = crate::TargetProcess::open(pid).expect("open the child again");
        let _ = child.kill();
        let _ = child.wait();
        // Reopening through the held descriptor reaches the task that is gone and
        // reports that: ESRCH. A path lookup would report ENOENT - and, worse, on
        // a reused pid it would open somebody else's memory for writing.
        let error = match Session::with_write(target) {
            Err(error) => error,
            Ok(_) => panic!("a dead target grants no writer"),
        };
        let message = error.to_string();
        assert!(
            message.contains("(os error 3)"),
            "the descriptor fails as ESRCH, which a path reopen would not: {message}"
        );
        assert!(
            !message.contains("(os error 2)"),
            "a path lookup leaked through with ENOENT: {message}"
        );
    }

    /// A zombie is not a target. It still has a /proc entry, and the reopen through
    /// the held descriptor succeeds on it - a write then reports success and lands
    /// nowhere. A writer must not be granted to a process with no address space,
    /// whether or not the write would go anywhere.
    ///
    /// mutate: zombie-gets-a-writer (skipping the table check hands a dead target
    /// a writer that reports success).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_zombie_grants_no_writer() {
        // The session must be bound to the target that will die, not to a fork
        // copy that has not exec'd yet (posix_spawn shares the parent's mm):
        // the helper waits for the exec and for the table to settle.
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let target = crate::TargetProcess::open(pid).expect("open the child");
        let _ = child.kill();
        // Not reaped. Wait for the state to read 'Z': kill() returns before the
        // kernel has torn the address space down, and a with_write in that gap
        // sees a live table and grants (review measured one run in a hundred).
        let stat = format!("/proc/{pid}/stat");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let state = std::fs::read_to_string(&stat).ok().and_then(|text| {
                text.rsplit(')')
                    .next()
                    .and_then(|after| after.trim().chars().next())
            });
            if state == Some('Z') {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "never became a zombie: {state:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let error = match Session::with_write(target) {
            Err(error) => error,
            Ok(_) => {
                // A grant here contradicts the table check: at Z the maps read
                // empty and modules() refuses. Say what was seen, so a recurrence
                // names its state instead of leaving a bare panic (review saw
                // four in twenty-two and could not reproduce them).
                let state = std::fs::read_to_string(&stat).ok().and_then(|text| {
                    text.rsplit(')')
                        .next()
                        .map(str::trim_start)
                        .map(str::to_string)
                });
                let table = crate::TargetProcess::open(pid).and_then(|fresh| fresh.modules());
                panic!("a zombie grants no writer: state now {state:?}; table {table:?}");
            }
        };
        let message = error.to_string();
        assert!(
            message.contains("no address space"),
            "the empty table is what refuses it: {message}"
        );
        let _ = child.wait();
    }
    use super::*;

    /// 门禁负对照（P3 验收判据）：只读会话**必须**拒绝写，且错误类型可判。
    #[test]
    fn read_only_session_refuses_writes() {
        let Ok(process) = TargetProcess::open(std::process::id() as i32) else {
            eprintln!("skip: cannot open self");
            return;
        };
        let session = Session::read_only(process);
        assert!(matches!(
            session.write_bytes(0x1000, &[1u8]),
            Err(HostError::CapabilityDenied(_))
        ));
        assert!(!session.write_allowed());
    }

    /// 非 Windows 上 `alloc_remote` 没有实现可走。这与「未授权」可判地不同：授权了
    /// 也没有，所以必须是 `Unsupported`，不能是 `CapabilityDenied`（那会提示去授权）。
    ///
    /// mutate: alloc-remote-pretends (returning `Ok(0)` here satisfies every type and
    /// hands the caller an address nobody reserved).
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn alloc_remote_is_unsupported_off_windows() {
        let Ok(process) = TargetProcess::open(std::process::id() as i32) else {
            eprintln!("skip: cannot open self");
            return;
        };
        let session = Session::read_only(process);
        assert!(
            matches!(
                session.alloc_remote(0x2000, None),
                Err(HostError::Unsupported(_))
            ),
            "off Windows the call must report an unsupported lane, not an address"
        );
    }
}
