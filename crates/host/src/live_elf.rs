//! 活体 ELF 映像的 [`AddressSpace`]：从目标进程内存读 ELF 头、程序头表与 PT_LOAD，
//! 按「最低 `p_vaddr` = RVA 0」归一成 RVA 寻址的字节空间。
//!
//! 为什么不读磁盘文件：目标进程可以删掉或替换那个文件（maps 里会显示 `(deleted)`），
//! 而且映像本身可以被 `mprotect` 改权限、被写入。这里读的是目标进程**当下映射**的字节，
//! 因此与 `image::LoadedModule` 对同一文件算出的 RVA 同口径（`rva = vaddr - min p_vaddr`），
//! 静态管线与活体管线共用同一套发现算法。
//!
//! 只支持小端 ELF32/ELF64 的 PT_LOAD 布局；大端与其它容器返回 [`HostError::Unsupported`]。

use crate::{HostError, TargetProcess};
use kotama::{AddressSpace, ModuleId, Perms, Segment};
use kotama_image::{Arch, Container, SectionInfo};

/// 活体 ELF 映像的缓冲上限：超过就不建。
///
/// 一个真实可执行映像的 PT_LOAD 覆盖通常不到几 MiB；巨大的 `.bss`（例如大型静态数组）
/// 会让 `p_memsz` 到几百 MiB 甚至 GiB，把它整个搬进内存没有意义——扫描器读不到的部分
/// 本来也不需要零填充。
pub const MAX_LIVE_ELF_BYTES: u64 = 64 * 1024 * 1024;

/// 程序头表读取上限（与指针扫描同一取值）：真实 ELF 的 phdr 表只有几百字节。
const MAX_PHDR_BYTES: u64 = 1024 * 1024;

/// 目标进程里一个活体 ELF 映像的 RVA 寻址视图。
#[derive(Debug)]
pub struct LiveElf {
    /// 模块路径（目标视角，用于报告）。
    pub path: String,
    /// RVA 0 在目标进程里的绝对地址（= load bias + 最低 `p_vaddr`）。
    pub base: u64,
    /// 容器（ELF32 / ELF64）。
    pub container: Container,
    /// 指令集架构。
    pub arch: Arch,
    /// 入口 RVA（`e_entry` 减去最低 `p_vaddr`；无入口为 `None`）。
    pub entry_rva: Option<u64>,
    /// 由 PT_LOAD 导出的段表（`p_memsz` 为长度，权限来自 `p_flags`）。
    segments: Vec<Segment>,
    /// 与 `segments` 同范围的节视图（供 `ScanView` 判定可执行范围）。
    sections: Vec<SectionInfo>,
    /// RVA 寻址的字节缓冲：文件背书部分读自目标内存，`.bss` 部分保持零。
    image: Vec<u8>,
}

impl LiveElf {
    /// 段表（按 RVA 升序）。
    #[must_use]
    pub fn segments_table(&self) -> &[Segment] {
        &self.segments
    }

    /// 节视图（按 RVA 升序；每段一条，名字为 `LOAD`）。
    #[must_use]
    pub fn sections(&self) -> &[SectionInfo] {
        &self.sections
    }

    /// 这个活体映像的模块指纹。
    #[must_use]
    pub fn module_id(&self) -> ModuleId {
        let executable: Vec<(String, u64, u64, Vec<u8>)> = self
            .sections
            .iter()
            .filter(|section| section.executable)
            .map(|section| {
                let bytes = self
                    .read(
                        section.rva,
                        usize::try_from(section.size).unwrap_or(usize::MAX),
                    )
                    .unwrap_or(&[])
                    .to_vec();
                (section.name.clone(), section.rva, section.size, bytes)
            })
            .collect();
        kotama_image::module_id_from_sections(&executable)
    }
}

impl AddressSpace for LiveElf {
    fn segments(&self) -> &[Segment] {
        &self.segments
    }

    fn read(&self, rva: u64, len: usize) -> Option<&[u8]> {
        // 跨越空洞或段外的读一律拒绝：把洞也返回零会让解码器把未映射页当代码。
        if len > 0
            && !self
                .segments
                .iter()
                .any(|segment| segment.contains(rva, len))
        {
            return None;
        }
        let start = usize::try_from(rva).ok()?;
        self.image.get(start..start.checked_add(len)?)
    }
}

/// 一条 PT_LOAD 的原始字段。
#[derive(Clone, Copy)]
struct Load {
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
}

/// 在目标进程里定位 `module`（按文件名、大小写不敏感）并建它的活体 ELF 视图。
///
/// # Errors
/// 进程缺该模块、该模块的映射不是可解释的 ELF 布局、程序头表或段读取失败、
/// 或映像超过 [`MAX_LIVE_ELF_BYTES`]。
pub fn live_elf(process: &TargetProcess, module: &str) -> Result<LiveElf, HostError> {
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid()))
        .map_err(|error| HostError::Proc(format!("maps: {error}")))?;
    // 一定要经映像表（不是 `modules()`）：后者给 ELF 的基址是最低可执行映射，
    // 既不是 ELF 头所在也不是 load bias。
    let image = crate::pointer::module_mappings_from_maps(&maps)
        .into_iter()
        .find(|image| crate::exports::same_module_name(&image.path, module))
        .ok_or_else(|| {
            HostError::Inject(format!(
                "target pid {} has no ELF image named {module}",
                process.pid()
            ))
        })?;
    parse_live(process, &image.path, image.base)
}

/// 同 [`live_elf`]，但取进程主映像（`/proc/<pid>/exe`）。
///
/// # Errors
/// 读不到主映像路径，或与 [`live_elf`] 相同。
pub fn live_main_elf(process: &TargetProcess) -> Result<LiveElf, HostError> {
    let exe = std::fs::read_link(format!("/proc/{}/exe", process.pid()))
        .map_err(|error| HostError::Proc(format!("exe link: {error}")))?;
    let name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| HostError::Proc(format!("exe path has no file name: {}", exe.display())))?;
    live_elf(process, name)
}

/// 从 `base`（该映像最低映射地址）读 ELF 头与程序头表，按 PT_LOAD 建立缓冲。
fn parse_live(process: &TargetProcess, path: &str, base: u64) -> Result<LiveElf, HostError> {
    let header = process.read_absolute(base, 64)?;
    if header.get(..4) != Some(b"\x7fELF") {
        return Err(HostError::Inject(format!(
            "{path} at {base:#x} in pid {} is not an ELF image (no ELF magic at its lowest mapping)",
            process.pid()
        )));
    }
    let class = header[4];
    let data = header[5];
    if data != 1 {
        return Err(HostError::Inject(format!(
            "{path} in pid {} is a big-endian ELF, which this view does not decode",
            process.pid()
        )));
    }
    let (container, arch, entry, phoff, phentsize, phnum) = match class {
        1 => (
            Container::Elf32,
            arch_from_machine(u16_at(&header, 0x12)),
            u64::from(u32_at(&header, 0x18)),
            u64::from(u32_at(&header, 0x1c)),
            u16_at(&header, 0x2a),
            u16_at(&header, 0x2c),
        ),
        2 => (
            Container::Elf64,
            arch_from_machine(u16_at(&header, 0x12)),
            u64_at(&header, 0x18),
            u64_at(&header, 0x20),
            u16_at(&header, 0x36),
            u16_at(&header, 0x38),
        ),
        other => {
            return Err(HostError::Inject(format!(
                "{path} in pid {} has unsupported ELF class {other}",
                process.pid()
            )))
        }
    };
    let table_len = u64::from(phentsize) * u64::from(phnum);
    if table_len == 0 || table_len > MAX_PHDR_BYTES {
        return Err(HostError::Inject(format!(
            "{path} in pid {} has a {table_len}-byte program header table",
            process.pid()
        )));
    }
    let table = process.read_absolute(base + phoff, usize::try_from(table_len).unwrap())?;
    let mut loads = Vec::new();
    for index in 0..u64::from(phnum) {
        let at = usize::try_from(index * u64::from(phentsize)).unwrap();
        let kind = u32_at(&table, at);
        if kind != 1 {
            continue;
        }
        let load = if class == 1 {
            Load {
                vaddr: u64::from(u32_at(&table, at + 0x8)),
                filesz: u64::from(u32_at(&table, at + 0x10)),
                memsz: u64::from(u32_at(&table, at + 0x14)),
                flags: u32_at(&table, at + 0x18),
            }
        } else {
            Load {
                vaddr: u64_at(&table, at + 0x10),
                filesz: u64_at(&table, at + 0x20),
                memsz: u64_at(&table, at + 0x28),
                flags: u32_at(&table, at + 0x4),
            }
        };
        loads.push(load);
    }
    if loads.is_empty() {
        return Err(HostError::Inject(format!(
            "{path} in pid {} has no PT_LOAD segments",
            process.pid()
        )));
    }
    loads.sort_by_key(|load| load.vaddr);
    let lowest = loads[0].vaddr;
    // 映像的 `base` 是最低**页**映射；RVA 0 定义在最低 `p_vaddr`（与 `loaded` 同口径）。
    let load_bias = base
        .checked_sub(lowest & !0xfff)
        .ok_or_else(|| HostError::Proc(format!("image base {base:#x} below its lowest page")))?;
    let total = loads
        .iter()
        .map(|load| load.vaddr - lowest + load.memsz)
        .max()
        .unwrap_or(0);
    if total > MAX_LIVE_ELF_BYTES {
        return Err(HostError::Inject(format!(
            "{path} in pid {} spans {total} bytes of PT_LOAD, above the {MAX_LIVE_ELF_BYTES}-byte live cap",
            process.pid()
        )));
    }
    let mut buffer = vec![0u8; usize::try_from(total).unwrap()];
    let mut segments = Vec::new();
    let mut sections = Vec::new();
    for load in &loads {
        let rva = load.vaddr - lowest;
        let size = load.memsz;
        if size == 0 {
            continue;
        }
        segments.push(Segment {
            rva,
            size,
            perms: Perms {
                read: true,
                write: load.flags & 2 != 0,
                execute: load.flags & 1 != 0,
            },
        });
        sections.push(SectionInfo {
            name: "LOAD".to_string(),
            rva,
            size,
            executable: load.flags & 1 != 0,
        });
        // 文件背书部分读自目标；`.bss`（memsz - filesz）保持零，与加载器给匿名页清零一致。
        let backed = load.filesz.min(load.memsz);
        if backed > 0 {
            let start = usize::try_from(rva).unwrap();
            let end = start + usize::try_from(backed).unwrap();
            let bytes = process.read_absolute(load_bias + load.vaddr, end - start)?;
            buffer[start..end].copy_from_slice(&bytes);
        }
    }
    let entry_rva = (entry >= lowest).then(|| entry - lowest);
    Ok(LiveElf {
        path: path.to_string(),
        base: load_bias + lowest,
        container,
        arch,
        entry_rva,
        segments,
        sections,
        image: buffer,
    })
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    bytes
        .get(offset..offset + 2)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .get(offset..offset + 8)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// ELF `e_machine` 到架构：只认 `kotama_image` 已命名的那些，其余归 `Other("unknown")`。
fn arch_from_machine(machine: u16) -> Arch {
    match machine {
        62 => Arch::X86_64,
        3 => Arch::X86,
        183 => Arch::Other("aarch64"),
        40 => Arch::Other("arm"),
        243 => Arch::Other("riscv64"),
        258 => Arch::Other("loongarch64"),
        _ => Arch::Other("unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个会一直跑的子进程，Drop 时杀掉并回收；stdio 接 null 免得继承捕获管道。
    #[cfg(target_os = "linux")]
    struct Spawned(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for Spawned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    impl Spawned {
        fn new(program: &std::path::Path, args: &[&str]) -> Self {
            let child = std::process::Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn the target");
            std::thread::sleep(std::time::Duration::from_millis(300));
            Self(child)
        }

        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }

    /// 本进程的 libc：段区间落在 maps 的可执行区间内，读出的字节与
    /// `/proc/self/mem` 同址读取逐字节相同。
    ///
    /// mutate: M1 (the RVA is not rebased on the lowest p_vaddr) /
    /// M4 (the file-backed bytes are not read).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_libc_matches_the_process_memory() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = live_elf(&process, "libc.so.6").expect("libc is mapped");
        assert!(image.base > 0);
        assert_eq!(image.container, Container::Elf64);
        assert_eq!(image.arch, Arch::X86_64, "this host is x86-64");
        let exec = image
            .segments_table()
            .iter()
            .find(|segment| segment.perms.execute)
            .expect("libc has an executable segment");
        assert!(exec.size > 0);
        // 段内前 16 字节：从活体视图与从绝对地址读到的必须一致。
        let from_view = image.read(exec.rva, 16).expect("exec segment readable");
        let absolute = image.base + exec.rva;
        let direct = process.read_absolute(absolute, 16).expect("read target");
        assert_eq!(from_view, direct.as_slice());
    }

    /// 跨越段间空洞的读被拒绝（不是零填充）。
    ///
    /// mutate: M2 (a read may cross a hole between segments).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_across_a_gap_is_refused() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = live_elf(&process, "libc.so.6").expect("libc is mapped");
        let mut ranges: Vec<(u64, u64)> = image
            .segments_table()
            .iter()
            .map(|segment| (segment.rva, segment.rva + segment.size))
            .collect();
        ranges.sort_unstable();
        let gap = ranges.windows(2).find(|pair| pair[0].1 < pair[1].0);
        let Some(gap) = gap else {
            eprintln!("skip: libc's PT_LOADs are contiguous on this build");
            return;
        };
        let (end, next) = (gap[0].1, gap[1].0);
        assert!(
            image.read(end, 1).is_none(),
            "a read at a hole must be refused, not zero-filled"
        );
        assert!(image.read(next, 1).is_some());
    }

    /// 段外读被拒绝；零长度读在段内是空切片。
    ///
    /// mutate: M5 (the segment bound is not enforced).
    #[cfg(target_os = "linux")]
    #[test]
    fn reads_outside_the_segments_are_refused() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = live_elf(&process, "libc.so.6").expect("libc is mapped");
        assert!(image.read(u64::MAX - 8, 4).is_none());
        let exec = image
            .segments_table()
            .iter()
            .find(|segment| segment.perms.execute)
            .expect("exec segment");
        assert_eq!(image.read(exec.rva, 0), Some(&[][..]));
    }

    /// 缺模块是带名字的错误。
    ///
    /// mutate: M3 (a missing module is silently accepted).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_module_is_an_error() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let error = live_elf(&process, "kotama-no-such.so").expect_err("no such module");
        assert!(
            error.to_string().contains("no ELF image named"),
            "the message must name the missing module: {error}"
        );
    }

    /// ET_EXEC 目标：RVA 从 0 起（最低 p_vaddr 是链接地址），入口落在段内且是真的代码。
    ///
    /// mutate: M6 (the entry RVA keeps the link address).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_et_exec_image_is_rebased_to_zero() {
        let dir = std::env::temp_dir().join(format!("kotama-live-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("probe");
        std::fs::write(
            &source,
            b"#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let built = std::process::Command::new("cc")
            .args(["-no-pie", "-O0", "-o"])
            .arg(&binary)
            .arg(&source)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .is_some_and(|out| out.status.success());
        if !built {
            eprintln!("skip: no cc to build an ET_EXEC probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let child = Spawned::new(&binary, &[]);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let image = live_main_elf(&process).expect("the probe is an ELF");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(image.segments_table()[0].rva, 0);
        let entry = image.entry_rva.expect("an executable has an entry");
        let bytes = image.read(entry, 4).expect("entry is inside a segment");
        assert_eq!(bytes.len(), 4);
        assert!(
            bytes.iter().any(|byte| *byte != 0),
            "the entry must hold real code, got {bytes:?}"
        );
    }

    /// 主映像解析：`/proc/<pid>/exe` 的文件名即要解析的模块名。
    ///
    /// mutate: M7 (the main module is taken from modules() base).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_main_image_is_the_exe() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = live_main_elf(&process).expect("self main image");
        let exe = std::fs::read_link(format!("/proc/{}/exe", process.pid())).unwrap();
        let expected = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            crate::exports::same_module_name(&image.path, &expected),
            "{} vs {expected}",
            image.path
        );
    }
}
