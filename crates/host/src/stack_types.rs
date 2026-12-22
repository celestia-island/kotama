//! 外部栈回溯的结果形状——Windows（`stack`）与 Linux（`stack_linux`）共用。
//!
//! 两边的抓法不同（`StackWalk64` vs 走 rbp 帧指针链），但「一帧是什么」得是
//! 同一个东西：确定性比较用 `module_base + rva`，`address` 只作诊断。

/// 默认最多回溯的帧数（超过就截断，保证单次 capture 有界）。
pub const DEFAULT_MAX_FRAMES: usize = 64;

/// 一帧外部栈：模块 + RVA + 符号 + 符号内偏移。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StackFrame {
    /// 帧的绝对地址（诊断用；确定性比较请用 `module_base + rva`）。
    pub address: u64,
    /// 帧所属模块的路径（Windows 的 Toolhelp 全路径 / Linux maps 里的映射文件）；
    /// 空 = 不在任何已知模块内。
    pub module_path: String,
    /// 模块基址。Windows = 映像基址（PE 头所在页）；Linux = RVA 0 的绝对地址
    /// （ELF 头所在页，与 `live_read` / `kotama://` 的 rva 同一把尺）。
    /// 0 = 未知模块。
    pub module_base: u64,
    /// 模块内偏移（`address - module_base`；未知模块为 0）。
    pub rva: u64,
    /// 符号名；`None` = 无符号信息。
    pub symbol: Option<String>,
    /// 符号内偏移（无符号时为 0）。
    pub displacement: u64,
}

/// 一个线程的栈：线程标识 + 捕获点 + 帧列表（由内向外）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadStack {
    /// 线程 ID（Windows 的 `th32ThreadID` / Linux 的 tid）。
    pub thread_id: u32,
    /// 捕获点的指令指针。
    pub rip: u64,
    /// 捕获点是否落在主映像内（即该线程此刻在跑目标自己的代码）。
    pub rip_in_image: bool,
    /// 帧列表，由内向外；空 = 展开失败（已计入 [`StackReport::skipped_threads`]）。
    pub frames: Vec<StackFrame>,
}

/// 一次外部栈回溯的结果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StackReport {
    /// 目标 PID。
    pub pid: i32,
    /// 做主映像判定的映像基址（Windows = PE 基址；Linux = RVA 0 的绝对地址）。
    pub image_base: u64,
    /// 主映像大小（字节）。
    pub image_size: u64,
    /// 主映像路径。
    pub image_path: String,
    /// 线程栈，**按 tid 升序**。
    pub threads: Vec<ThreadStack>,
    /// 打开 / 挂起 / 取上下文 / 展开失败的线程数（这些线程不出现在 `threads` 里）。
    pub skipped_threads: u32,
}
