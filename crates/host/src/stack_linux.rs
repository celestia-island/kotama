//! Linux 外部栈回溯：`/proc/<pid>/task` 枚举线程 → 逐线程 `PTRACE_ATTACH` →
//! `PTRACE_GETREGS` 拿 rip / rbp → 读目标内存走 rbp 帧指针链 → 每帧映射到
//! 模块 + RVA。
//!
//! 口径与 Windows 的 [`crate::stack`] 同形（类型见 [`crate::stack_types`]）：
//! - `module_base` = 该模块 **RVA 0** 的绝对地址（ELF 头那一页），与 `live_read`
//!   / `kotama://` 的 rva 同一把尺——**不是** `ModuleInfo.base`（那是可执行
//!   段起点，晚 ELF 头一页）。
//! - 线程按 tid 升序；每线程的帧按栈序（由内向外），至多 `max_frames` 帧。
//! - 帧的稳定字段是 `module_path + rva`（`address` 只作诊断）。
//!
//! 局限（明说）：
//! - **不符号化**：`symbol` 恒为 `None`、`displacement` 恒 0。Linux 上没有
//!   dbghelp 的等价物；`.symtab` 不在可读的内存里（节头表通常不映射），
//!   活体只剩 `.dynsym`，而已知函数表靠 `kotama_scan::discover` 从文件镜像
//!   拿——活体内存里没有它。帧的稳定身份是 `module + rva`。
//! - 只走**帧指针链**（`[rbp]` = 上一帧 rbp，`[rbp+8]` = 返回地址）。`-O2`
//!   之类省略帧指针的映像会**少帧也可能出假帧**（rbp 被当通用寄存器时链会
//!   走到别处）；链上只校验 rbp 非零 / 8 对齐 / 严格递增，不校验返回地址
//!   是否可执行、是否属于已知模块——不在模块里的帧是「未知模块」，不会
//!   被当成别的模块。不读 `.eh_frame` 做 CFI 展开。
//! - `PTRACE_ATTACH` **不能附加自己的线程组**：对自身进程调用会一条线程都抓不到
//!   并返回错误（与 Windows 侧「跳过当前线程、抓其余」不同）。
//! - 逐线程 attach 会短暂停住每一条线程；别的线程照跑，所以快照不是同一瞬间的
//!   一致切面（与 Windows 的 SuspendThread 相同性质）。

#![allow(unsafe_code)] // ptrace 是 C ABI

use std::collections::BTreeMap;

use kotama_proto::ModuleInfo;

pub use crate::stack_types::{StackFrame, StackReport, ThreadStack, DEFAULT_MAX_FRAMES};
use crate::{HostError, TargetProcess};

/// 回溯目标进程的**全部**线程，每线程一栈。
///
/// # Errors
/// 线程表 / 模块表枚举失败、找不到主映像、线程表为空，或一条线程都抓不到
pub fn capture_all_threads(
    process: &TargetProcess,
    max_frames: usize,
) -> Result<StackReport, HostError> {
    let max_frames = max_frames.max(1);
    let pid = process.pid();
    let main = crate::live_elf::live_main_elf(process)?;
    let image_base = main.base;
    let image_size = main
        .segments_table()
        .last()
        .map_or(0, |segment| segment.rva.saturating_add(segment.size));
    let image_path = main.path.clone();
    let image_end = image_base.saturating_add(image_size);
    let modules = process.modules()?;

    let tids = thread_ids(pid)?;
    if tids.is_empty() {
        return Err(HostError::Stack(format!(
            "pid {pid} has no enumerable threads (process already exited?)"
        )));
    }

    let mut bases = BaseCache::default();
    let mut threads = Vec::new();
    let mut skipped = 0u32;
    for tid in tids {
        match capture_thread(
            process, tid, &modules, &mut bases, max_frames, image_base, image_end,
        ) {
            Some(stack) => threads.push(stack),
            None => skipped += 1,
        }
    }
    if threads.is_empty() {
        return Err(HostError::Stack(format!(
            "pid {pid}: no thread could be captured ({skipped} skipped)"
        )));
    }
    Ok(StackReport {
        pid,
        image_base,
        image_size,
        image_path,
        threads,
        skipped_threads: skipped,
    })
}

/// `/proc/<pid>/task` 的 tid 列表，升序。
fn thread_ids(pid: i32) -> Result<Vec<i32>, HostError> {
    let entries = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map_err(|error| HostError::Proc(format!("pid {pid} task list: {error}")))?;
    let mut tids: Vec<i32> = Vec::new();
    for entry in entries.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<i32>() {
            tids.push(tid);
        }
    }
    tids.sort_unstable();
    Ok(tids)
}

/// 附加一条线程，抓它的栈，然后分离；任何一步失败都返回 `None`（计入 skipped）。
fn capture_thread(
    process: &TargetProcess,
    tid: i32,
    modules: &[ModuleInfo],
    bases: &mut BaseCache,
    max_frames: usize,
    image_base: u64,
    image_end: u64,
) -> Option<ThreadStack> {
    if unsafe { libc::ptrace(libc::PTRACE_ATTACH, tid, 0, 0) } == -1 {
        return None;
    }
    // 不管抓没抓成，这条线程必须放开——停着不放的目标不是调用方看得见的。
    let captured = capture_stopped(
        process, tid, modules, bases, max_frames, image_base, image_end,
    );
    unsafe {
        let _ = libc::ptrace(libc::PTRACE_DETACH, tid, 0, 0);
    }
    captured
}

/// 线程已被 `PTRACE_ATTACH`：等它停、读寄存器、走帧链。
fn capture_stopped(
    process: &TargetProcess,
    tid: i32,
    modules: &[ModuleInfo],
    bases: &mut BaseCache,
    max_frames: usize,
    image_base: u64,
    image_end: u64,
) -> Option<ThreadStack> {
    // waitpid 会被信号打断（EINTR）: 那不是「线程没停」，重试就是。
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(tid, &mut status, 0) };
        if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if rc == -1 || !libc::WIFSTOPPED(status) {
            return None;
        }
        break;
    }
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0, &mut regs) } == -1 {
        return None;
    }
    let rip = regs.rip;
    let addresses = walk_frame_pointers(process, rip, regs.rbp, max_frames);
    let frames = addresses
        .into_iter()
        .map(|address| frame_for(process, address, modules, bases))
        .collect();
    Some(ThreadStack {
        thread_id: u32::try_from(tid).ok()?,
        rip,
        rip_in_image: rip >= image_base && rip < image_end,
        frames,
    })
}

/// 从 `rip` / `rbp` 走帧指针链：`[rbp]` 是上一帧的 rbp，`[rbp + 8]` 是返回地址。
///
/// 栈向低地址长，所以链上的 rbp 必须严格递增（`next <= fp` 就是走坏了或环）。
fn walk_frame_pointers(process: &TargetProcess, rip: u64, rbp: u64, max_frames: usize) -> Vec<u64> {
    let mut addresses = vec![rip];
    let mut frame_pointer = rbp;
    while addresses.len() < max_frames {
        if frame_pointer == 0 || !frame_pointer.is_multiple_of(8) {
            break;
        }
        let Ok(bytes) = process.read_absolute(frame_pointer, 16) else {
            break;
        };
        let next = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        let return_address = u64::from_le_bytes(bytes[8..].try_into().expect("8 bytes"));
        if return_address == 0 {
            break;
        }
        addresses.push(return_address);
        if next <= frame_pointer {
            break;
        }
        frame_pointer = next;
    }
    addresses
}

/// 一帧地址 → 模块 + RVA。
fn frame_for(
    process: &TargetProcess,
    address: u64,
    modules: &[ModuleInfo],
    bases: &mut BaseCache,
) -> StackFrame {
    let Some(module) = modules
        .iter()
        .find(|module| address >= module.base && address < module.base.saturating_add(module.size))
    else {
        return StackFrame {
            address,
            ..StackFrame::default()
        };
    };
    // The RVA 0 base has to come from the live ELF. ModuleInfo.base is the
    // executable segment's start - a page later - and a frame measured from it
    // is not a kotama:// rva. When the image cannot be pinned down (not an ELF,
    // a second copy under the same name, a failed read) the frame is an unknown
    // module rather than a wrong one.
    let Some((base, span)) = bases.image_of(process, &module.path) else {
        return StackFrame {
            address,
            ..StackFrame::default()
        };
    };
    if address < base || address >= base.saturating_add(span) {
        return StackFrame {
            address,
            ..StackFrame::default()
        };
    }
    StackFrame {
        address,
        module_path: module.path.clone(),
        module_base: base,
        rva: address - base,
        symbol: None,
        displacement: 0,
    }
}

/// 每个模块 RVA 0 的绝对地址（`LiveElf.base`）的缓存。
///
/// `ModuleInfo.base` 是可执行段起点，比 ELF 头晚一页；RVA 必须从
/// `LiveElf.base` 量，才能与 `live_read` / `kotama://` 对齐。
#[derive(Default)]
struct BaseCache {
    by_path: BTreeMap<String, Option<(u64, u64)>>,
}

impl BaseCache {
    /// `(RVA 0 的绝对地址, PT_LOAD 总跨度)`；解析不出就是 `None`。
    fn image_of(&mut self, process: &TargetProcess, path: &str) -> Option<(u64, u64)> {
        *self
            .by_path
            .entry(path.to_string())
            .or_insert_with(|| live_image(process, path))
    }
}

fn live_image(process: &TargetProcess, path: &str) -> Option<(u64, u64)> {
    let file_name = std::path::Path::new(path).file_name()?.to_str()?;
    let name = file_name.strip_suffix(" (deleted)").unwrap_or(file_name);
    // Prefer the exact path: two images with the same file name in different
    // directories are both loaded, and a name-only match can return the other one.
    let image = crate::live_elf::live_elf_preferring(process, name, Some(path)).ok()?;
    if image.path != path {
        return None;
    }
    let span = image
        .segments_table()
        .last()
        .map_or(0, |segment| segment.rva.saturating_add(segment.size));
    Some((image.base, span))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 夹具：一份 C 源编成二进制，放在自己的唯一目录里；drop 时删目录。
    struct Fixture {
        dir: std::path::PathBuf,
        binary: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn build_fixture(source: &str) -> Option<Fixture> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-stack-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).expect("make the stack fixture directory");
        let source_path = dir.join("stacker.c");
        let binary = dir.join("stacker");
        std::fs::write(&source_path, source).expect("write the stack fixture source");
        if crate::test_support::cc(&[
            "-O0".as_ref(),
            "-pthread".as_ref(),
            "-o".as_ref(),
            binary.as_os_str(),
            source_path.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skip: no cc to build the stack fixture");
            return None;
        }
        Some(Fixture { dir, binary })
    }

    /// 起夹具、让它跑进忙循环、打开目标。`Spawned` 在 drop 时 kill+wait。
    fn start(fixture: &Fixture) -> (crate::test_support::Spawned, i32, TargetProcess) {
        let spawned = crate::test_support::Spawned::new(&fixture.binary, &[]);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let pid = i32::try_from(spawned.child.id()).expect("pid fits");
        let process = TargetProcess::open(pid).expect("open the child");
        (spawned, pid, process)
    }

    /// on-disk 的 symtab 里的函数条目（活体内存里没有 .symtab）。
    fn functions_of(fixture: &Fixture) -> Vec<kotama::FunctionEntry> {
        let bytes = std::fs::read(&fixture.binary).expect("read the fixture");
        let module = kotama_image::LoadedModule::parse(&bytes).expect("parse the fixture");
        kotama_scan::discover(&module)
    }

    fn named(functions: &[kotama::FunctionEntry], name: &str) -> kotama::FunctionEntry {
        functions
            .iter()
            .find(|function| function.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no function named {name} in the fixture"))
            .clone()
    }

    /// 抓自己的 C 夹具：`leaf → middle → main` 的帧链按栈序出现；帧的
    /// `module_base` 是 RVA 0（`LiveElf.base`），`rva` 落在 `leaf` / `middle`
    /// 的区间里（函数区间来自 on-disk 的 symtab——活体内存里没有 .symtab）。
    ///
    /// mutate: no-frame-walk (only the rip frame), rva-from-module-info-base.
    #[test]
    fn a_running_target_shows_its_frames() {
        let Some(fixture) = build_fixture(
            r#"volatile unsigned long kotama_spin = 0;
__attribute__((noinline)) void leaf(void) { for (;;) { kotama_spin++; } }
__attribute__((noinline)) void middle(void) { leaf(); }
int main(void) { middle(); return 0; }
"#,
        ) else {
            return;
        };
        let functions = functions_of(&fixture);
        let leaf = named(&functions, "leaf");
        let middle = named(&functions, "middle");
        let (_spawned, pid, process) = start(&fixture);
        let report = capture_all_threads(&process, 16).expect("capture stacks");
        assert_eq!(report.pid, pid);
        assert_eq!(report.threads.len(), 1, "one thread: {report:?}");
        let thread = &report.threads[0];
        assert_eq!(
            thread.rip, thread.frames[0].address,
            "the first frame is rip"
        );
        assert!(thread.rip_in_image, "the busy loop runs in the image");

        // module_base is RVA 0 (LiveElf.base), not ModuleInfo.base.
        let image = crate::live_elf::live_elf(&process, "stacker").expect("live image");
        assert_eq!(report.image_base, image.base);
        let in_image: Vec<&StackFrame> = thread
            .frames
            .iter()
            .filter(|frame| frame.module_path.ends_with("stacker"))
            .collect();
        assert!(!in_image.is_empty(), "frames: {:?}", thread.frames);
        for frame in &in_image {
            assert_eq!(frame.module_base, image.base, "module_base is RVA 0");
            assert_eq!(frame.rva, frame.address - image.base);
        }
        let inside = |range: &kotama::FunctionEntry| -> Option<usize> {
            thread
                .frames
                .iter()
                .position(|frame| frame.rva >= range.rva && frame.rva < range.rva + range.size)
        };
        let leaf_index = inside(&leaf).unwrap_or_else(|| {
            panic!(
                "no frame inside leaf (rva {:#x}..): {:?}",
                leaf.rva, thread.frames
            )
        });
        let middle_index = inside(&middle).unwrap_or_else(|| {
            panic!(
                "no frame inside middle (rva {:#x}..): {:?}",
                middle.rva, thread.frames
            )
        });
        assert!(leaf_index < middle_index, "leaf is the inner frame");
    }

    /// 两线程靶：两条线程都抓到、tid 升序、skipped 0；一条的帧在 `work` 里，
    /// 另一条在 `main` 里。
    ///
    /// mutate: first-thread-only (attach only one tid).
    #[test]
    fn both_threads_are_captured() {
        let Some(fixture) = build_fixture(
            r#"#include <pthread.h>
volatile unsigned long kotama_a = 0;
volatile unsigned long kotama_b = 0;
__attribute__((noinline)) void work(void) { for (;;) { kotama_b++; } }
static void *runner(void *p) { (void)p; work(); return 0; }
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, runner, 0);
    for (;;) { kotama_a++; }
}
"#,
        ) else {
            return;
        };
        let functions = functions_of(&fixture);
        let work = named(&functions, "work");
        let main = named(&functions, "main");
        let (_spawned, pid, process) = start(&fixture);
        let report = capture_all_threads(&process, 16).expect("capture stacks");
        assert_eq!(report.pid, pid);
        assert_eq!(report.threads.len(), 2, "two threads: {report:?}");
        assert_eq!(report.skipped_threads, 0);
        let ids: Vec<u32> = report
            .threads
            .iter()
            .map(|thread| thread.thread_id)
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted, "threads are ordered by tid");
        let in_range = |thread: &ThreadStack, entry: &kotama::FunctionEntry| -> bool {
            thread.frames.iter().any(|frame| {
                frame.module_path.ends_with("stacker")
                    && frame.rva >= entry.rva
                    && frame.rva < entry.rva + entry.size
            })
        };
        let work_thread = report
            .threads
            .iter()
            .position(|thread| in_range(thread, &work));
        let main_thread = report
            .threads
            .iter()
            .position(|thread| in_range(thread, &main));
        assert!(work_thread.is_some(), "a thread is in work: {report:?}");
        assert!(main_thread.is_some(), "a thread is in main: {report:?}");
        assert_ne!(
            work_thread, main_thread,
            "the two frames are on two threads"
        );
    }

    /// 模块路径解析不出活体 ELF（这儿是一个不存在的文件）→ 该帧是**未知模块**：
    /// `module_path` 空、`module_base` 0、`rva` 0；不拿 `ModuleInfo.base` 凑。
    ///
    /// mutate: unknown-is-fallback (ModuleInfo.base becomes module_base).
    #[test]
    fn a_frame_in_an_unresolvable_module_is_unknown() {
        let Some(fixture) = build_fixture(
            r#"volatile unsigned long kotama_spin = 0;
int main(void) { for (;;) { kotama_spin++; } }
"#,
        ) else {
            return;
        };
        let (_spawned, _pid, process) = start(&fixture);
        let modules = vec![kotama_proto::ModuleInfo {
            base: 0x1000_0000,
            size: 0x1000,
            kind: kotama_proto::ModuleKind::Elf,
            path: "/nonexistent/kotama-missing.so".to_string(),
        }];
        let mut cache = BaseCache::default();
        let frame = frame_for(&process, 0x1000_0100, &modules, &mut cache);
        assert_eq!(frame.address, 0x1000_0100);
        assert!(frame.module_path.is_empty(), "unknown module: {frame:?}");
        assert_eq!(frame.module_base, 0, "unknown module: {frame:?}");
        assert_eq!(frame.rva, 0, "unknown module: {frame:?}");
        assert!(frame.symbol.is_none());
    }
}
