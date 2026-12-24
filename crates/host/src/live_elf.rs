//! 活体 ELF 映像的 [`AddressSpace`]：从目标进程内存读 ELF 头、程序头表与 PT_LOAD，
//! 按「最低 `p_vaddr` = RVA 0」归一成 RVA 寻址的字节空间。
//!
//! 为什么不读磁盘文件：目标进程可以删掉或替换那个文件（maps 里路径带 ` (deleted)` 等
//! 后缀），而且映像可以被 `mprotect` 改权限。读到的是**打开时那一刻**的目标内存快照：
//! 加载器已经做过的重定位（`.got`/`.data.rel.ro`）在里面，程序之后自己写的数据不在；
//! `.bss` 因为是快照里没有文件背书的部分，保持零。RVA 与 `image::LoadedModule` 对同一
//! 文件算出的同口径（`rva = vaddr - min p_vaddr`），静态管线与活体管线共用同一套发现算法。
//!
//! 只支持小端 ELF32/ELF64 的 PT_LOAD 布局；其它情形一律返回 [`HostError::Inject`]，
//! 文案点名模块、pid 与原因。

#[cfg(target_os = "linux")]
use crate::{HostError, TargetProcess};
#[cfg(target_os = "linux")]
use kotama::Perms;
use kotama::{AddressSpace, ModuleId, Segment};
use kotama_image::{Arch, Container, SectionInfo};

/// 活体 ELF 映像的缓冲上限：超过就不建。
///
/// 一个真实可执行映像的 PT_LOAD 覆盖通常不到几 MiB；巨大的 `.bss`（例如大型静态数组）
/// 会让 `p_memsz` 到几百 MiB 甚至 GiB，把它整个搬进内存没有意义——扫描器读不到的部分
/// 本来也不需要零填充。
pub const MAX_LIVE_ELF_BYTES: u64 = 64 * 1024 * 1024;

/// 程序头表读取上限（与指针扫描同一取值）：真实 ELF 的 phdr 表只有几百字节。
#[cfg(target_os = "linux")]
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
    /// 每条 PT_LOAD 的**文件背书**区间 `(rva, filesz)`：覆盖判定只看这些，
    /// `.bss` 尾是匿名页、不在任何带路径的映射里。
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    backed: Vec<(u64, u64)>,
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

    /// 按**文件布局**重组一份可喂给 `object`/`LoadedModule::parse` 的镜像：每条 PT_LOAD 的
    /// 文件背书部分从目标内存读出、放回它的 `p_offset`，段间空洞保持零。全程不读磁盘——
    /// 运行中被 unlink 或替换的映像因此仍给出**装载时那份**重定位表，而不是替换后的垃圾。
    ///
    /// 返回 `(镜像字节, load bias)`：loader 把 `PT_DYNAMIC` 里的指针重定位成
    /// `load bias + vaddr`，解析器要减回去。`load bias = base − (最低 p_vaddr & !0xfff)`，
    /// 与 `LiveElf::base` 只在最低 `p_vaddr` 落在首页时相等。
    ///
    /// # Errors
    /// 读目标内存失败，或映像头部不可解析。
    #[cfg(target_os = "linux")]
    pub fn file_image(&self, process: &TargetProcess) -> Result<(Vec<u8>, u64), HostError> {
        let header = process.read_absolute(self.base, 64)?;
        let class = header[4];
        let (phoff, phentsize, phnum) = if class == 1 {
            (
                u64::from(u32::from_le_bytes(header[0x1c..0x20].try_into().unwrap())),
                u16::from_le_bytes([header[0x2a], header[0x2b]]),
                u16::from_le_bytes([header[0x2c], header[0x2d]]),
            )
        } else {
            (
                u64::from_le_bytes(header[0x20..0x28].try_into().unwrap()),
                u16::from_le_bytes([header[0x36], header[0x37]]),
                u16::from_le_bytes([header[0x38], header[0x39]]),
            )
        };
        let table = process.read_absolute(
            self.base + phoff,
            usize::try_from(u64::from(phentsize) * u64::from(phnum)).unwrap_or(usize::MAX),
        )?;
        let mut loads: Vec<(u64, u64, u64)> = Vec::new(); // (vaddr, offset, filesz)
        for index in 0..u64::from(phnum) {
            let at = usize::try_from(index * u64::from(phentsize)).unwrap();
            if u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) != 1 {
                continue;
            }
            let (vaddr, offset, filesz) = if class == 1 {
                (
                    u64::from(u32::from_le_bytes(
                        table[at + 0x8..at + 0xc].try_into().unwrap(),
                    )),
                    u64::from(u32::from_le_bytes(
                        table[at + 0x4..at + 0x8].try_into().unwrap(),
                    )),
                    u64::from(u32::from_le_bytes(
                        table[at + 0x10..at + 0x14].try_into().unwrap(),
                    )),
                )
            } else {
                (
                    u64::from_le_bytes(table[at + 0x10..at + 0x18].try_into().unwrap()),
                    u64::from_le_bytes(table[at + 0x8..at + 0x10].try_into().unwrap()),
                    u64::from_le_bytes(table[at + 0x20..at + 0x28].try_into().unwrap()),
                )
            };
            loads.push((vaddr, offset, filesz));
        }
        let lowest_vaddr = loads.iter().map(|(vaddr, _, _)| *vaddr).min().unwrap_or(0);
        let bias = self.base.saturating_sub(lowest_vaddr & !0xfff);
        let total = loads
            .iter()
            .map(|(_, offset, filesz)| offset + filesz)
            .max()
            .unwrap_or(0);
        let mut image = vec![0u8; usize::try_from(total).unwrap_or(usize::MAX)];
        for (vaddr, offset, filesz) in &loads {
            let start = usize::try_from(*offset).unwrap();
            let end = start + usize::try_from(*filesz).unwrap();
            if end > image.len() {
                continue;
            }
            let bytes = process.read_absolute(bias + vaddr, end - start)?;
            image[start..end].copy_from_slice(&bytes);
        }
        // Zero the section-header fields: the live process never maps the section
        // headers (they sit at the file's tail, outside every PT_LOAD), and a
        // parser that trusts `e_shoff` would read zeros and refuse the image. With
        // them cleared, `object` reads only the program headers — which is all the
        // dynamic relocations need.
        if image.len() >= 0x40 {
            if class == 1 {
                // ELF32: e_shoff at 0x20 (u32), e_shentsize/e_shnum/e_shstrndx at 0x2e..0x34.
                image[0x20..0x24].fill(0);
                image[0x2e..0x34].fill(0);
            } else {
                // ELF64: e_shoff at 0x28, the three counts at 0x3a..0x40.
                image[0x28..0x30].fill(0);
                image[0x3a..0x40].fill(0);
            }
        }
        Ok((image, bias))
    }

    /// 这个活体映像的模块指纹。
    ///
    /// 配方与静态侧相同（`module_id_from_sections`），但**输入不同**：活体没有节头表，
    /// 这里喂的是 PT_LOAD 合成的 `LOAD` 条目（含 `.bss` 的零尾）；静态侧喂的是真实节
    /// （按虚拟尺寸零填充）。所以同一 ELF 的活体 id 与静态 id **不相等**——这是视图
    /// 粒度差异，不是身份判据失效。PE 的活体/静态一致（`ProcessImage`）不受影响。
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
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
pub fn live_elf(process: &TargetProcess, module: &str) -> Result<LiveElf, HostError> {
    live_elf_preferring(process, module, None)
}

/// 同 [`live_elf`]，但当 `prefer` 给出时优先选路径与它完全相同的分组。
#[cfg(target_os = "linux")]
pub(crate) fn live_elf_preferring(
    process: &TargetProcess,
    module: &str,
    prefer: Option<&str>,
) -> Result<LiveElf, HostError> {
    let maps = process.maps_text()?;
    let entries = crate::parse_maps(&maps);
    // Group the matching mappings by their path **as maps writes it** — which ends
    // in ` (deleted)` when the file is gone — and keep each group's lowest start.
    // That page holds the ELF header even for a deleted image (the first PT_LOAD
    // starts there), and nothing here `stat`s the path: a module whose file was
    // removed or replaced is still analysable, which is the whole point of reading
    // memory instead of disk.
    // Group by (path, load bias): a private re-map of the same file shares the path
    // but not the bias, and merging the two would take the copy's low address as
    // the image base. `start - offset` is the bias for a file mapping.
    // Candidates are the mapping starts that carry an ELF header, not clusters of
    // `start - offset`: a segment's `p_vaddr` and `p_offset` may differ by far more
    // than a page (max-page-size builds put them megabytes apart), so that
    // arithmetic cannot identify an image. The magic can.
    let mut candidates: Vec<(String, u64)> = Vec::new();
    for entry in &entries {
        if entry.path.is_empty() || entry.path.starts_with('[') || !entry.readable {
            continue;
        }
        if !module_name_matches(&entry.path, module) {
            continue;
        }
        if candidates
            .iter()
            .any(|(path, start)| path == &entry.path && *start == entry.start)
        {
            continue;
        }
        let magic = process.read_absolute(entry.start, 4).unwrap_or_default();
        if magic == b"\x7fELF" {
            candidates.push((entry.path.clone(), entry.start));
        }
    }
    if candidates.is_empty() {
        return Err(HostError::Inject(format!(
            "target pid {} has no image named {module}",
            process.pid()
        )));
    }
    // The preferred path first, then the highest base. The coverage check below is
    // what rejects a copy; this order only decides which acceptable candidate wins
    // when several survive it (a faithful copy at a high address is the disclosed
    // boundary, and `live_main_elf` names the exe path to avoid exactly that).
    candidates.sort_by_key(|(path, start)| candidate_order(path, *start, prefer));
    let mut last_error = None;
    for (path, lowest) in candidates {
        // Members are every mapping of that path: a segment's file offset may sit
        // arbitrarily far from its vaddr, so filtering by bias would drop real
        // segments.
        let members: Vec<&crate::MapEntry> =
            entries.iter().filter(|entry| entry.path == path).collect();
        match parse_live(process, &path, lowest) {
            Ok(image) if image_is_covered(&image, &members, &entries) => return Ok(image),
            Ok(image) => {
                last_error = Some(HostError::Inject(format!(
                    "the mappings for {path} in pid {} do not cover its PT_LOADs",
                    process.pid()
                )));
                let _ = image;
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        HostError::Inject(format!(
            "no ELF image named {module} in pid {}",
            process.pid()
        ))
    }))
}

/// 候选的排序键：exe 完整路径优先（`prefer`），其余按基址从高到低。
///
/// 纯函数，因此「同名不同目录、副本地址更高」这类形状可以直接单测。
#[cfg(target_os = "linux")]
fn candidate_order(path: &str, start: u64, prefer: Option<&str>) -> (bool, std::cmp::Reverse<u64>) {
    let preferred = prefer.is_some_and(|prefer| prefer == path);
    (!preferred, std::cmp::Reverse(start))
}

/// `path` 是否就是 `module`。
///
/// 不需要处理 ` (deleted)`：`parse_maps` 按空白切分取第二列，带空格的路径后缀在那里
/// 已经被截断。要剥后缀的是 `/proc/<pid>/exe` 的 readlink 结果（见 `live_main_elf`）。
#[cfg(target_os = "linux")]
fn module_name_matches(path: &str, module: &str) -> bool {
    crate::exports::same_module_name(path, module)
}

/// 每条段的整段区间是否都被同路径映射的**并集**覆盖（挑真实映像用）。
///
/// 逐段求并集而不是只查起点：一条段可能横跨多个 mapping（代码段被拆着映射，
/// 或数据段与相邻匿名页相接），只看起点会让「只覆盖了头一页」的副本通过。
#[cfg(target_os = "linux")]
fn image_is_covered(
    image: &LiveElf,
    members: &[&crate::MapEntry],
    maps: &[crate::MapEntry],
) -> bool {
    let mut ranges: Vec<(u64, u64)> = members
        .iter()
        .map(|entry| (entry.start, entry.end))
        .collect();
    ranges.sort_unstable();
    let backed_ok = image.backed.iter().all(|(rva, filesz)| {
        let start = image.base + rva;
        let end = start.saturating_add((*filesz).max(1));
        covers(&ranges, start, end)
    });
    // A loaded image maps its code executable. A whole-file private copy made with
    // PROT_READ parses as an ELF and covers every file-backed byte, but its code
    // segment has no executable mapping — that is what tells the two apart.
    let exec_ok = image
        .segments
        .iter()
        .filter(|segment| segment.perms.execute)
        .all(|segment| {
            let start = image.base + segment.rva;
            let end = start.saturating_add(segment.size.max(1));
            members
                .iter()
                .any(|entry| entry.executable && entry.start <= start && entry.end >= end)
        });
    // A whole-file `PROT_READ|PROT_EXEC` copy makes its data segment executable and
    // leaves it unwritable, while a loaded image honours each segment's protection:
    // a `PF_W` segment has some writable mapping (RELRO only splits it, the tail
    // stays writable) and a non-executable segment never sits in an executable
    // mapping.
    let perm_ok = image.segments.iter().all(|segment| {
        let start = image.base + segment.rva;
        let end = start.saturating_add(segment.size.max(1));
        let overlapping: Vec<&&crate::MapEntry> = members
            .iter()
            .filter(|entry| entry.start < end && entry.end > start)
            .collect();
        if overlapping.is_empty() {
            return false;
        }
        // A non-executable segment must never sit in an executable mapping: the
        // loader maps code r-x and data rw- (RELRO only splits the data segment),
        // whereas a whole-file PROT_READ|PROT_EXEC copy makes data executable too.
        let no_wrong_exec = overlapping
            .iter()
            .all(|entry| !entry.executable || segment.perms.execute);
        no_wrong_exec
    });
    // RELRO splits a PF_W segment into r-- and a writable part that may sit
    // outside the segment range, and the .bss tail is anonymous — so the
    // writable requirement is checked once for the whole image: a loaded image
    // with any writable segment has a writable mapping somewhere, a private
    // copy that maps its data read-only has none.
    // A writable mapping must overlap one of the PF_W segments. Checking every
    // PF_W segment is too strict (a fully RELRO-protected one is read-only at
    // rest, its writable part living in the next segment); checking the whole
    // image span is too loose (an anonymous writable page in a gap between
    // segments would satisfy it).
    let write_ranges: Vec<(u64, u64)> = image
        .segments
        .iter()
        .filter(|segment| segment.perms.write)
        .map(|segment| {
            let start = image.base + segment.rva;
            (start, start.saturating_add(segment.size.max(1)))
        })
        .collect();
    let write_honoured = write_ranges.is_empty()
        || maps.iter().any(|entry| {
            entry.writable
                && write_ranges
                    .iter()
                    .any(|(start, end)| entry.start < *end && entry.end > *start)
        });
    backed_ok && exec_ok && perm_ok && write_honoured
}

/// 区间 `[start, end)` 是否被若干映射的**并集**覆盖（输入需已按起点排序）。
///
/// 纯函数，因此「跨两个 mapping 的段」「中间有洞」这两种形状可以直接单测——真实进程
/// 里造不出一个只覆盖半条段的同名副本。
#[cfg(target_os = "linux")]
fn covers(ranges: &[(u64, u64)], start: u64, end: u64) -> bool {
    let mut covered_to = start;
    for (member_start, member_end) in ranges {
        if *member_start > covered_to {
            break;
        }
        covered_to = covered_to.max(*member_end);
        if covered_to >= end {
            return true;
        }
    }
    covered_to >= end
}

/// 同 [`live_elf`]，但取进程主映像（`/proc/<pid>/exe`）。
///
/// # Errors
/// 读不到主映像路径，或与 [`live_elf`] 相同。
#[cfg(target_os = "linux")]
pub fn live_main_elf(process: &TargetProcess) -> Result<LiveElf, HostError> {
    let exe = process.exe_path()?;
    let raw = exe.to_string_lossy().into_owned();
    // /proc/<pid>/exe keeps the " (deleted)" marker for an unlinked image; strip it so
    // the name matching is the same one maps uses.
    let raw = raw.strip_suffix(" (deleted)").unwrap_or(&raw).to_string();
    let path = std::path::PathBuf::from(&raw);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| HostError::Proc(format!("exe path has no file name: {}", exe.display())))?
        .to_string();
    // Prefer the mapping whose path is exactly this exe: a second file with the same
    // basename can be mapped at a lower address, and basename matching alone would
    // hand back that copy.
    live_elf_preferring(process, &name, Some(&raw))
}

/// 从 `base`（该映像最低映射地址）读 ELF 头与程序头表，按 PT_LOAD 建立缓冲。
#[cfg(target_os = "linux")]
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
    let Some(table_len) = phdr_table_len(phentsize, phnum) else {
        return Err(HostError::Inject(format!(
            "{path} in pid {} has an empty or oversized program header table ({phentsize} bytes x {phnum} entries, cap {MAX_PHDR_BYTES})",
            process.pid()
        )));
    };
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
    let mut backed_ranges: Vec<(u64, u64)> = Vec::new();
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
            backed_ranges.push((rva, backed));
        }
        if backed > 0 {
            let start = usize::try_from(rva).unwrap();
            let end = start + usize::try_from(backed).unwrap();
            let bytes = process.read_absolute(load_bias + load.vaddr, end - start)?;
            buffer[start..end].copy_from_slice(&bytes);
        }
    }
    // `e_entry == 0` means the image declares no entry point (a shared object
    // typically does); reporting rva 0 would invent a function at the image base.
    let entry_rva = (entry != 0 && entry >= lowest).then(|| entry - lowest);
    Ok(LiveElf {
        path: path.to_string(),
        base: load_bias + lowest,
        container,
        arch,
        entry_rva,
        segments,
        sections,
        backed: backed_ranges,
        image: buffer,
    })
}

/// 程序头表的总字节数：0 与超过 MAX_PHDR_BYTES 都返回 None。
///
/// 纯函数，因此上限本身可被单测钉住——真实进程里造不出一个畸形表来触发它。
#[cfg(target_os = "linux")]
fn phdr_table_len(phentsize: u16, phnum: u16) -> Option<u64> {
    let len = u64::from(phentsize) * u64::from(phnum);
    (len != 0 && len <= MAX_PHDR_BYTES).then_some(len)
}

#[cfg(target_os = "linux")]
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    bytes
        .get(offset..offset + 2)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

#[cfg(target_os = "linux")]
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

#[cfg(target_os = "linux")]
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .get(offset..offset + 8)
        .and_then(|raw| raw.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// ELF `e_machine` 到架构：只认 `kotama_image` 已命名的那些，其余归 `Other("unknown")`。
#[cfg(target_os = "linux")]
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

#[cfg(all(test, target_os = "linux"))]
mod tests {

    /// A module's facts come off its live image: the loads as sections, the
    /// architecture and entry from the header, and the libraries from the
    /// dynamic section - read through the program headers, since the process
    /// never maps the section table the file has.
    ///
    /// mutate: M40 (the libraries are not reported) - the empty `needed` is
    /// what catches it.
    #[test]
    fn a_live_modules_facts_come_off_its_loads_and_dynamic_section() {
        let process =
            crate::TargetProcess::open(i32::try_from(std::process::id()).expect("pid fits"))
                .expect("open self");
        let image = live_main_elf(&process).expect("self main image");
        let facts = process
            .module_facts(&image.module_id().to_hex())
            .expect("the facts");
        assert_eq!(facts.container, image.container);
        assert_eq!(facts.arch, image.arch);
        assert_eq!(facts.entry_rva, image.entry_rva);
        assert_eq!(facts.sections, image.sections());
        assert!(
            facts.sections.iter().any(|section| section.executable),
            "one of the loads is executable"
        );
        assert!(
            !facts.needed.is_empty(),
            "a dynamically linked test binary names its libraries"
        );
        assert!(
            !facts.imports.is_empty(),
            "and the symbols it imports through its GOT"
        );
        assert!(matches!(
            process.module_facts(&"0".repeat(64)),
            Err(crate::ReadModuleError::UnknownModule)
        ));
    }

    /// The same for an image whose executable load sits at the image base
    /// (RX-first layouts, the X11 helper libraries among them). Built here with
    /// `cc -z noseparate-code` rather than picked off the system, so the test
    /// depends on no machine package set; without `cc` it skips by name. The
    /// child is waited for like every other spawned target: the loader must have
    /// mapped the preload before the maps are read (a bare spawn races it).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_exec_first_image_gives_its_facts_too() {
        let dir = std::env::temp_dir().join(format!("kotama-rx-first-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("make the probe directory");
        let source = dir.join("rx.c");
        let library = dir.join("libkorx.so");
        std::fs::write(&source, b"int korx_probe(void){return 7;}\n").expect("write the source");
        let compiled = crate::test_support::cc(&[
            "-shared".as_ref(),
            "-fPIC".as_ref(),
            "-Wl,-z,noseparate-code".as_ref(),
            "-o".as_ref(),
            library.as_os_str(),
            source.as_os_str(),
        ]);
        if compiled.is_none() {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("skip: no cc to build an RX-first probe");
            return;
        }
        let (mut child, pid) = crate::test_support::spawned_after_exec_with(
            "/bin/sleep",
            &[("LD_PRELOAD", library.to_str().expect("a UTF-8 temp path"))],
        );
        let result = std::panic::catch_unwind(|| {
            let process = crate::TargetProcess::open(pid).expect("open the child");
            let image = live_elf(&process, "libkorx.so").expect("the preloaded library is mapped");
            assert!(
                image
                    .sections()
                    .first()
                    .is_some_and(|s| s.executable && s.rva == 0),
                "this library executable load is at the base: {:?}",
                image.sections()
            );
            let facts = process
                .module_facts(&image.module_id().to_hex())
                .expect("the facts");
            assert!(
                facts
                    .sections
                    .first()
                    .is_some_and(|s| s.executable && s.rva == 0),
                "the executable load at RVA 0 is the first section"
            );
        });
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    /// A module's function table comes off its live image through the same
    /// discovery the CLI's `live analyze` runs: rows in rva order, with the
    /// evidence the bytes alone give (no symbol table is mapped). An unknown id
    /// is refused by name.
    ///
    /// mutate: M52 (the table is not discovered on the live image) - an empty
    /// table on the test binary is what catches it.
    #[test]
    fn a_live_modules_function_table_is_discovered_off_its_loads() {
        let process =
            crate::TargetProcess::open(i32::try_from(std::process::id()).expect("pid fits"))
                .expect("open self");
        let image = live_main_elf(&process).expect("self main image");
        let functions = process
            .module_functions(&image.module_id().to_hex())
            .expect("the table");
        assert!(!functions.is_empty(), "the test binary has functions");
        assert!(
            functions.windows(2).all(|pair| pair[0].rva < pair[1].rva),
            "rows are in rva order"
        );
        assert!(
            functions
                .iter()
                .any(|f| f.evidence.contains(&kotama_scan::Evidence::Entry)),
            "the entry point is one of them: {:?}",
            functions
                .iter()
                .map(|f| (&f.evidence, f.rva))
                .take(8)
                .collect::<Vec<_>>()
        );
        assert!(
            functions.iter().any(|f| {
                !f.evidence.contains(&kotama_scan::Evidence::Entry) && !f.evidence.is_empty()
            }),
            "the loads give more than the entry point: {:?}",
            functions
                .iter()
                .map(|f| &f.evidence)
                .take(8)
                .collect::<Vec<_>>()
        );
        assert!(matches!(
            process.module_functions(&"0".repeat(64)),
            Err(crate::ReadModuleError::UnknownModule)
        ));
    }
    /// live_elf 的 maps 也来自 handle 的描述符：reap 之后读得到 ESRCH，按 pid 重读
    /// 会得到 ENOENT。这条钉的是调用点，不只是 maps_text 本身。
    ///
    /// mutate: maps-by-path (reopening /proc/<pid>/maps reports ENOENT here).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_live_elf_maps_are_bound_to_the_handle() {
        let (mut child, pid) = crate::test_support::spawned_after_exec("/bin/sleep");
        let process = crate::TargetProcess::open(pid).expect("open the child");
        // A live target resolves the module by the name maps writes.
        assert!(live_elf(&process, "sleep").is_ok() || live_elf(&process, "bin/sleep").is_ok());
        let _ = child.kill();
        let _ = child.wait();
        let error = live_elf(&process, "sleep").expect_err("a dead target has no image");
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
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::test_support::Spawned;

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
    /// mutate: M3 (every mapping is accepted regardless of its name).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_module_is_an_error() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let error = live_elf(&process, "kotama-no-such.so").expect_err("no such module");
        assert!(
            error.to_string().contains("no image named"),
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
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-no-pie"),
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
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
    /// mutate: M7 (the main image is taken from another module).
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

    /// 程序头表长度上限：空表、单entry边界、超过 1 MiB 都按 `None` 拒绝。
    ///
    /// mutate: M12 (the phdr table cap is dropped).
    #[test]
    fn the_program_header_table_cap_is_enforced() {
        assert_eq!(phdr_table_len(56, 4), Some(224));
        assert_eq!(phdr_table_len(32, 1), Some(32));
        assert_eq!(phdr_table_len(0, 10), None, "an empty table is refused");
        assert_eq!(phdr_table_len(56, 0), None, "zero entries is refused");
        assert_eq!(
            phdr_table_len(56, 0xFFFF),
            None,
            "3.6 MB exceeds the 1 MiB cap"
        );
        // Exactly at the cap is accepted; one chunk past it is not.
        assert_eq!(phdr_table_len(256, 4096), Some(1_048_576));
        assert_eq!(phdr_table_len(256, 4097), None);
    }

    /// `p_flags` 到 `Perms` 的位映射：可执行段不可写、可写段不可执行。
    ///
    /// mutate: M13 (the write and execute bits are swapped).
    #[cfg(target_os = "linux")]
    #[test]
    fn segment_permissions_come_from_p_flags() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = live_elf(&process, "libc.so.6").expect("libc is mapped");
        assert!(
            image
                .segments_table()
                .iter()
                .any(|segment| segment.perms.execute && !segment.perms.write),
            "libc has a read+execute segment: {:?}",
            image.segments_table()
        );
        assert!(
            image
                .segments_table()
                .iter()
                .any(|segment| segment.perms.write && !segment.perms.execute),
            "libc has a read+write segment: {:?}",
            image.segments_table()
        );
        // 非对称断言：入口所在段必须可执行且不可写——把 write/execute 两位整体互换
        // 会让「libc 有 R+X 段、也有 R+W 段」这两条对称断言同时成立，只有这一条能咬住。
        let entry = image.entry_rva.expect("libc has an entry point");
        let entry_segment = image
            .segments_table()
            .iter()
            .find(|segment| segment.rva <= entry && entry < segment.rva + segment.size)
            .expect("the entry lies in a segment");
        assert!(
            entry_segment.perms.execute && !entry_segment.perms.write,
            "the entry segment is executable and not writable: {:?}",
            entry_segment.perms
        );
        // 段表与节视图的可执行位必须一致（ScanView 用的就是节视图）。
        for (segment, section) in image.segments_table().iter().zip(image.sections()) {
            assert_eq!(section.rva, segment.rva);
            assert_eq!(section.size, segment.size);
            assert_eq!(section.executable, segment.perms.execute);
        }
    }

    /// 文件背书部分读自目标、`.bss` 保持零：ET_EXEC 靶子带一个未初始化的静态数组，
    /// 末段的 `.bss` 尾必须全零，而整段读出的字节与 `/proc/<pid>/mem` 同址读取一致。
    ///
    /// 不与磁盘字节比较：重定位区（`.got`/`.data.rel.ro`/`.init_array`）在磁盘上是零，
    /// 加载后是已重定位的指针——活体视图读的是内存，这正是它存在的理由。
    ///
    /// mutate: M14 (the buffer is not zeroed where .bss begins).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_bss_tail_is_zero_and_the_segment_matches_memory() {
        let dir = std::env::temp_dir().join(format!("kotama-live-bss-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("probe");
        std::fs::write(
            &source,
            // Reads .bss without writing it: the view is a load-time snapshot, so a",
            // probe that wrote its own data would legitimately differ from memory."
            b"#include <unistd.h>\nstatic unsigned char big[262144];\nint main(void){for(;;)pause();return big[1];}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-no-pie"),
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the bss probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let loads = crate::pointer::elf_loads_from_path(binary.to_str().unwrap())
            .expect("the probe has PT_LOADs");
        let lowest = loads.segments[0].0;
        let child = Spawned::new(&binary, &[]);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let image = live_main_elf(&process).expect("probe is an ELF");
        let _ = std::fs::remove_dir_all(&dir);
        let mut saw_bss = false;
        for &(vaddr, _offset, filesz, memsz, _flags) in &loads.segments {
            let rva = vaddr - lowest;
            let filesz = usize::try_from(filesz).unwrap();
            let memsz = usize::try_from(memsz).unwrap();
            let whole = memsz;
            if whole > 0 {
                let from_view = image.read(rva, whole).expect("segment readable");
                let direct = process
                    .read_absolute(image.base + rva, whole)
                    .expect("read the target");
                if from_view != direct.as_slice() {
                    let at = from_view
                        .iter()
                        .zip(direct.iter())
                        .position(|(a, b)| a != b)
                        .unwrap_or(0);
                    panic!("rva {rva:#x} vaddr {vaddr:#x} filesz {filesz} memsz {memsz} first_diff {at:#x} view {:?} direct {:?}", &from_view[at.saturating_sub(4)..(at + 8).min(from_view.len())], &direct[at.saturating_sub(4)..(at + 8).min(direct.len())]);
                }
            }
            if memsz > filesz {
                saw_bss = true;
                let tail = image
                    .read(rva + filesz as u64, memsz - filesz)
                    .expect(".bss tail readable");
                assert!(
                    tail.iter().all(|byte| *byte == 0),
                    ".bss tail above filesz must be zero, found a non-zero byte"
                );
            }
        }
        assert!(saw_bss, "the probe's last PT_LOAD must carry a .bss tail");
    }

    /// `p_memsz` 跨度超过 64 MiB 的映像按名拒绝（不整份搬进内存）。
    ///
    /// mutate: M15 (the 64 MiB live cap is dropped).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_image_above_the_live_cap_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!("kotama-live-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("probe");
        // 100 MiB of .bss: no file bytes, but 100 MiB of p_memsz on the last LOAD.
        std::fs::write(
            &source,
            b"#include <unistd.h>\nstatic unsigned char huge[104857600];\nint main(void){huge[0]=1;for(;;)pause();return huge[1];}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-no-pie"),
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the oversized probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let name = binary.to_string_lossy().into_owned();
        let child = Spawned::new(&binary, &[]);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let error = live_elf(&process, &name).expect_err("100 MiB of PT_LOAD exceeds the cap");
        let _ = std::fs::remove_dir_all(&dir);
        let text = error.to_string();
        assert!(
            text.contains("above the") && text.contains("live cap"),
            "the error must name the cap: {text}"
        );
    }

    /// 被删掉的可执行文件仍可分析：maps 里它的路径带 ` (deleted)`，视图从内存读，
    /// 全程不 `stat` 那个路径。
    ///
    /// mutate: M16 (a deleted image is dropped for lacking a file).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_deleted_image_is_still_analysable() {
        let dir = std::env::temp_dir().join(format!("kotama-live-gone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("live-gone");
        std::fs::write(
            &source,
            b"#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the deleted-image probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let child = Spawned::new(&binary, &[]);
        // The file is gone now; only the mapping remains.
        std::fs::remove_file(&binary).expect("unlink the running image");
        let _ = std::fs::remove_dir_all(&dir);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let image = live_main_elf(&process).expect("a deleted image is still an image");
        // Whether the kernel appends " (deleted)" to the maps path varies; what
        // matters is that resolution never needed the file and that it is gone.
        let on_disk = image.path.strip_suffix(" (deleted)").unwrap_or(&image.path);
        assert!(
            !std::path::Path::new(on_disk).exists(),
            "the probe file must be gone: {on_disk}"
        );
        let entry = image.entry_rva.expect("an executable has an entry");
        let bytes = image.read(entry, 4).expect("entry readable from memory");
        assert!(bytes.iter().any(|byte| *byte != 0), "{bytes:?}");
    }

    /// 同一路径的只读私有 mmap 副本不能冒充真实映像：探针把自己的文件整份私有映射到
    /// 高于 loader 基址的固定地址（文件也补零到段跨度，保证副本能被解析），解析必须仍
    /// 选 loader 那个基址——只读副本的代码段没有可执行映射，覆盖守卫因此拒掉它。
    ///
    /// mutate: M20 (the executable-coverage half is skipped) /
    /// M23 (the coverage guard is bypassed for every candidate).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_private_copy_of_the_same_path_does_not_impersonate_the_image() {
        let dir = std::env::temp_dir().join(format!("kotama-live-copy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("live-copy");
        std::fs::write(
            &source,
            b"#include <fcntl.h>\n#include <sys/mman.h>\n#include <sys/stat.h>\n#include <stdlib.h>\n#include <unistd.h>\nint main(int argc,char**argv){int fd=open(\"/proc/self/exe\",O_RDONLY);struct stat st;fstat(fd,&st);unsigned long want=(argc>1)?strtoul(argv[1],0,0):(unsigned long)st.st_size;void*p=mmap((void*)0x700000000000ull,(size_t)want,PROT_READ,MAP_PRIVATE|MAP_FIXED_NOREPLACE,fd,0);(void)p;for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the private-copy probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        // Map enough of the file that every PT_LOAD file-backed range is inside' the copy:
        // otherwise the copy is rejected by a failed read before the coverage check
        // sees it, and this test would not exercise the guard at all.
        let loads = crate::pointer::elf_loads_from_path(binary.to_str().unwrap())
            .expect("the probe has PT_LOADs");
        let needed = loads
            .segments
            .iter()
            .map(|(vaddr, _offset, filesz, _memsz, _flags)| vaddr + filesz)
            .max()
            .unwrap_or(0)
            .div_ceil(0x1000)
            * 0x1000;
        // The mapping can only be read where the file has bytes: pad the file out
        // to the span the segments claim, or the copy is rejected by a failed read
        // and the coverage check is never consulted.
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&binary)
                .unwrap();
            file.set_len(needed).unwrap();
        }
        let wanted = needed.to_string();
        let child = Spawned::new(&binary, &[&wanted]);
        let _ = std::fs::remove_dir_all(&dir);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let image = live_main_elf(&process).expect("the real image resolves");
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())).unwrap();
        // The copy is a whole-file read-only mapping ABOVE the loader base, so
        // "highest candidate" alone would pick it; only the executable-coverage
        assert!(
            maps.contains("700000000000-"),
            "the probe is expected to hold the high copy: {maps}"
        );
        assert_ne!(
            image.base, 0x7000_0000_0000,
            "the read-only whole-file copy must not be taken as the image"
        );
        let real_line = maps
            .lines()
            .find(|line| line.contains("r-xp") && line.contains(&image.path))
            .expect("the real image has an executable mapping");
        let real_code = u64::from_str_radix(real_line[..12].trim(), 16).expect("hex address");
        assert!(
            image.base <= real_code && real_code < image.base + 0x100_0000,
            "base {:#x} must be the loader's, whose code sits at {real_code:#x}",
            image.base
        );
    }

    /// 共享库通常没有入口点（`e_entry == 0`）：视图必须报 `None`，不能在 RVA 0 造一个
    /// 幽灵函数。
    ///
    /// mutate: M18 (an absent entry becomes RVA 0).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_library_without_an_entry_reports_none() {
        // Build a shared object we control and dlopen it in a child: a library
        // picked from this host's module list could be absent (the test then skips)
        // or carry an entry point (libc does), and either way it would pin nothing.
        let dir = std::env::temp_dir().join(format!("kotama-live-dso-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("mark.c");
        let library = dir.join("libkotamark.so");
        let driver = dir.join("driver.c");
        let binary = dir.join("driver");
        std::fs::write(&source, b"int kotama_mark(void){return 7;}\n").unwrap();
        let mut dlopen_line =
            String::from("#include <dlfcn.h>\n#include <unistd.h>\nint main(void){dlopen(\"");
        dlopen_line.push_str(&library.to_string_lossy());
        dlopen_line.push_str("\",RTLD_NOW);for(;;)pause();return 0;}\n");
        std::fs::write(&driver, dlopen_line).unwrap();
        let first = crate::test_support::cc(&[
            std::ffi::OsStr::new("-shared"),
            std::ffi::OsStr::new("-fPIC"),
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            library.as_os_str(),
            source.as_os_str(),
        ]);
        if first.is_none() {
            eprintln!("skip: no cc to build the dlopen probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        // The compiler was there a moment ago; a driver that fails to link is a
        // failing fixture, not a skip.
        crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            driver.as_os_str(),
            std::ffi::OsStr::new("-ldl"),
        ])
        .expect("cc was present for the library");
        let child = Spawned::new(&binary, &[]);
        let _ = std::fs::remove_dir_all(&dir);
        let process = TargetProcess::open(child.pid()).expect("open the dlopen probe");
        let image = live_elf(&process, "libkotamark.so").expect("the shared object is mapped");
        assert_eq!(image.entry_rva, None, "a shared object declares no entry");
    }

    /// 覆盖判定本身：并集、跨洞、恰好到边界三种形状。
    ///
    /// mutate: M17 (the coverage guard accepts a partial copy).
    #[test]
    fn the_coverage_predicate_handles_gaps_and_touching_ranges() {
        // Two touching ranges cover the span.
        assert!(covers(&[(0, 10), (10, 20)], 0, 20));
        // A gap inside means not covered, however the pieces are arranged.
        assert!(!covers(&[(0, 10), (11, 20)], 0, 20));
        // An overlapping, out-of-order tail still counts once sorted input is given.
        assert!(covers(&[(0, 10), (5, 30)], 0, 25));
        // A range that starts after the span begins leaves the head uncovered.
        assert!(!covers(&[(1, 30)], 0, 20));
        // A shorter range in the middle must not lower the covered frontier, so the
        // later range that starts inside the union still closes the span.
        assert!(covers(&[(0, 25), (5, 10), (20, 40)], 0, 40));
        // Ending exactly at the boundary is covered; one byte short is not.
        assert!(covers(&[(0, 20)], 0, 20));
        assert!(!covers(&[(0, 19)], 0, 20));
    }

    /// 大页对齐（`-Wl,-z,max-page-size=0x200000`）的 ET_DYN：各段 `p_vaddr - p_offset` 相差
    /// 数兆字节，任何按 bias 分组的解析都会把它们拆散。按 ELF 魔数枚举候选后应正常解析。
    ///
    /// 没有变异钉魔数检查：去掉它只是多试几个读不通的候选，结果不变（等价变异）。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_max_page_size_image_is_still_found_by_its_elf_header() {
        let dir = std::env::temp_dir().join(format!("kotama-live-bigpage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("live-bigpage");
        std::fs::write(
            &source,
            b"#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-Wl,-z,max-page-size=0x200000"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the large-page probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let child = Spawned::new(&binary, &[]);
        let _ = std::fs::remove_dir_all(&dir);
        let process = TargetProcess::open(child.pid()).expect("open probe");
        let image = live_main_elf(&process).expect("a large-page image is still a live image");
        assert!(image.entry_rva.is_some(), "an executable has an entry");
        assert!(image
            .segments_table()
            .iter()
            .any(|segment| segment.perms.execute));
    }

    /// 覆盖守卫的合成用例：文件背书区间必须被并集盖满、可执行段必须落在**可执行**
    /// 映射里（整份文件 `r--p` 私有副本因此被拒）、且非可执行段不得落在可执行映射里
    /// （整份文件 `r-xp` 副本因此被拒）。
    ///
    /// mutate: M20 (the executable-coverage half is skipped) /
    /// M21 (a non-executable segment may sit in an executable mapping) /
    /// M22 (a read-only data copy is accepted).
    #[test]
    fn the_coverage_guard_requires_executable_code_mappings() {
        let image = LiveElf {
            path: "/image".to_string(),
            base: 0x1000,
            container: Container::Elf64,
            arch: Arch::X86_64,
            entry_rva: Some(0),
            segments: vec![
                Segment {
                    rva: 0,
                    size: 0x100,
                    perms: Perms {
                        read: true,
                        write: false,
                        execute: true,
                    },
                },
                Segment {
                    rva: 0x200,
                    size: 0x100,
                    perms: Perms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                },
            ],
            sections: Vec::new(),
            backed: vec![(0, 0x100), (0x200, 0x100)],
            image: Vec::new(),
        };
        let executable = crate::MapEntry {
            start: 0x1000,
            end: 0x1100,
            readable: true,
            writable: false,
            executable: true,
            offset: 0,
            path: "/image".to_string(),
        };
        let data = crate::MapEntry {
            start: 0x1200,
            end: 0x1300,
            readable: true,
            writable: true,
            executable: false,
            offset: 0x200,
            path: "/image".to_string(),
        };
        // Both mappings, code executable, data writable: a loaded image shape.
        let loaded = [executable.clone(), data.clone()];
        let loaded_refs: Vec<&crate::MapEntry> = loaded.iter().collect();
        assert!(image_is_covered(&image, &loaded_refs, &loaded));
        // Read-only data (a private split copy with the data segment r--): the PF_W
        // segment has no writable mapping. Rejected.
        let ro_data = crate::MapEntry {
            writable: false,
            ..data.clone()
        };
        let split = [executable.clone(), ro_data];
        let split_refs: Vec<&crate::MapEntry> = split.iter().collect();
        // The process maps always contain writable pages far from this image (stack,
        // heap); they must not satisfy the image's own PF_W requirement.
        let unrelated_stack = crate::MapEntry {
            start: 0x9000,
            end: 0xa000,
            readable: true,
            writable: true,
            executable: false,
            offset: 0,
            path: "[stack]".to_string(),
        };
        let split_with_stack = [
            executable.clone(),
            crate::MapEntry {
                writable: false,
                ..data.clone()
            },
            unrelated_stack,
        ];
        let split_refs2: Vec<&crate::MapEntry> = split_with_stack.iter().collect();
        assert!(!image_is_covered(&image, &split_refs, &split));
        assert!(!image_is_covered(&image, &split_refs2, &split_with_stack));
        // A writable anonymous page in the gap BETWEEN the two segments (0x1100-0x1200)
        // must not satisfy the writable requirement either: it lies inside the image
        // span but outside every PF_W segment.
        let gap_page = crate::MapEntry {
            start: 0x1100,
            end: 0x1200,
            readable: true,
            writable: true,
            executable: false,
            offset: 0,
            path: String::new(),
        };
        let split_with_gap = [
            executable.clone(),
            crate::MapEntry {
                writable: false,
                ..data.clone()
            },
            gap_page,
        ];
        let split_refs3: Vec<&crate::MapEntry> = split_with_gap.iter().collect();
        assert!(!image_is_covered(&image, &split_refs3, &split_with_gap));
        // A faithful copy (data mapped writable) is accepted: the disclosed boundary.
        let faithful = [executable.clone(), data.clone()];
        let faithful_refs: Vec<&crate::MapEntry> = faithful.iter().collect();
        assert!(image_is_covered(&image, &faithful_refs, &faithful));
        // The same shape mapped read-only (a whole-file PROT_READ copy): rejected.
        let read_only = crate::MapEntry {
            start: 0x1000,
            end: 0x1100,
            readable: true,
            writable: false,
            executable: false,
            offset: 0,
            path: "/image".to_string(),
        };
        let ro_copy = [read_only.clone(), data.clone()];
        let ro_copy_refs: Vec<&crate::MapEntry> = ro_copy.iter().collect();
        assert!(!image_is_covered(&image, &ro_copy_refs, &ro_copy));
        // A hole in the data segment: rejected even though the code is executable.
        let short = crate::MapEntry {
            start: 0x1200,
            end: 0x1250,
            readable: true,
            writable: true,
            executable: false,
            offset: 0x200,
            path: "/image".to_string(),
        };
        let holed = [executable.clone(), short];
        let holed_refs: Vec<&crate::MapEntry> = holed.iter().collect();
        assert!(!image_is_covered(&image, &holed_refs, &holed));
        // A whole-file PROT_READ|PROT_EXEC copy: data sits in an executable mapping.
        let exec_data = crate::MapEntry {
            start: 0x1200,
            end: 0x1300,
            readable: true,
            writable: false,
            executable: true,
            offset: 0x200,
            path: "/image".to_string(),
        };
        let exec_copy = [executable.clone(), exec_data];
        let exec_copy_refs: Vec<&crate::MapEntry> = exec_copy.iter().collect();
        assert!(!image_is_covered(&image, &exec_copy_refs, &exec_copy));
    }

    /// 候选顺序：exe 完整路径优先，否则基址高者先。同名不同目录、副本在更高地址时，
    /// 优先路径必须压过地址；没有优先路径时，高地址先试。
    ///
    /// mutate: M24 (the preferred path is not tried first) /
    /// M25 (candidates are tried lowest base first).
    #[test]
    fn candidate_order_prefers_the_exe_path_then_the_highest_base() {
        let exe = "/proc/42/exe";
        let copy = "/tmp/copy/exe";
        // Same basename, the copy sits higher: the exe path must still sort first.
        let a = candidate_order(copy, 0x7000_0000_0000, Some(exe));
        let b = candidate_order(exe, 0x5555_0000_0000, Some(exe));
        assert!(b < a, "the preferred path sorts first: {b:?} vs {a:?}");
        // Without a preference the higher base is tried first.
        let low = candidate_order(copy, 0x1000, None);
        let high = candidate_order(copy, 0x9000, None);
        assert!(high < low, "highest base first: {high:?} vs {low:?}");
    }
}
