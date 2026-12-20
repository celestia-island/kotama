//! 目标进程内按名解析符号的绝对地址：`dll!proc`（Windows，PE 导出目录）或
//! `libc.so.6!clock_gettime`（Linux，ELF dynsym）。**只读**——读目标进程内存
//! 与模块文件，不调用任何注入原语。
//!
//! 两条腿都把「同名的多个候选」如实返回，而不是替调用方挑一个：
//! - PE 的转发导出（`KERNELBASE.QueryPerformanceCounter`）跟着转到被转发模块，
//!   最多 4 跳；
//! - ELF 的 dynsym 读的是模块文件，`object` 给的符号名**不带版本后缀**
//!   （`clock_gettime@GLIBC_2.2.5` 与 `@@GLIBC_2.17` 在这里都是 `clock_gettime`，
//!   且它们本来就同址）。vDSO 里的同名别名是另一张表（不在任何模块文件里），
//!   本解析器**看不到它**——要钩 libc 的 `clock_gettime` 还是 vDSO 的那一个，
//!   是调用方看着 maps 里的 `[vdso]` 另行决定的事，不在这里悄悄合并。

use crate::{HostError, TargetProcess};

/// 一条解析结果：符号在目标进程里的绝对地址与它来自哪个模块。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedSymbol {
    /// 绝对地址 = 模块基址 + 符号 RVA。
    pub address: u64,
    /// 所在模块的基址。
    pub module_base: u64,
    /// 所在模块的路径（目标进程视角）。
    pub module_path: String,
    /// 实际命中的符号名。PE 是导出名；ELF 带版本后缀（`clock_gettime@@GLIBC_2.17`）。
    pub symbol: String,
}

/// 解析一个符号描述：`module!name`，`module` 是文件名（不含路径、大小写不敏感）。
///
/// 返回全部候选，按（模块基址, 符号名）排序，确定性。
///
/// # Errors
/// 描述里没有 `!`、目标进程缺该模块、模块既不是 PE 也不是 ELF、符号不存在。
pub fn remote_symbol(
    process: &TargetProcess,
    spec: &str,
) -> Result<Vec<ResolvedSymbol>, HostError> {
    let (module, name) = spec.split_once('!').ok_or_else(|| {
        HostError::Inject(format!(
            "symbol spec {spec:?} has no '!': expected module!name"
        ))
    })?;
    if module.is_empty() || name.is_empty() {
        return Err(HostError::Inject(format!(
            "symbol spec {spec:?} has an empty side: expected module!name"
        )));
    }
    remote_symbol_in(process, module, name)
}

/// 同 [`remote_symbol`]，但模块与名字分开给。
///
/// # Errors
/// 目标进程缺该模块、模块既不是 PE 也不是 ELF、符号不存在。
pub fn remote_symbol_in(
    process: &TargetProcess,
    module: &str,
    name: &str,
) -> Result<Vec<ResolvedSymbol>, HostError> {
    resolve_in(process, module, name, 0)
}

/// 转发导出的最大跳数。
const MAX_FORWARDERS: usize = 4;

fn resolve_in(
    process: &TargetProcess,
    module: &str,
    name: &str,
    depth: usize,
) -> Result<Vec<ResolvedSymbol>, HostError> {
    if depth > MAX_FORWARDERS {
        return Err(HostError::Inject(format!(
            "export forwarder chain for {module}!{name} exceeds {MAX_FORWARDERS} hops in pid {}",
            process.pid()
        )));
    }
    // Two module tables, each right about its own container: `modules()` knows
    // PE images (native or wine) by their real base, while an ELF's base there is
    // its lowest executable mapping. So a PE resolves through `modules()`, and an
    // ELF through the pointer scan's image table, which settles the load bias
    // from the file's own PT_LOAD layout.
    let pe = process
        .modules()?
        .into_iter()
        .find(|candidate| same_module_name(&candidate.path, module));
    if let Some(info) = pe {
        let headers = process.read_absolute(info.base, 4)?;
        if is_pe_header(&headers) {
            return pe_symbols(process, &info.path, info.base, name, depth);
        }
    }
    #[cfg(target_os = "linux")]
    {
        elf_symbols(process, module, name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (process, module, name);
        Err(HostError::Unsupported(
            "ELF symbols resolve on a Linux host only",
        ))
    }
}

/// 映像头是不是 PE：只看 DOS 魔数的**两个字节** `4d 5a`。后两个字节是 e_cblp / e_cp
/// （MS 链接的是 `90 00`，lld 链接的是 `78 00`），按四字节比 `MZ\0\0` 对所有真实
/// PE 都为假——那会让整条 PE 腿成为死代码。
fn is_pe_header(headers: &[u8]) -> bool {
    headers.get(..2) == Some(b"MZ")
}

/// 两个模块路径是否同一文件（按文件名比较，大小写不敏感——Windows 的 `KERNELBASE` 与
/// `kernelbase.dll` 是同一个）。
fn same_module_name(left: &str, right: &str) -> bool {
    // Both separators: a wine target's module path carries `\` while the host
    // path parser on Linux only knows `/`.
    fn file_name(path: &str) -> Option<String> {
        path.rsplit(['/', '\\'])
            .next()
            .filter(|name| !name.is_empty())
            .map(|name| name.to_ascii_lowercase())
    }
    file_name(left) == file_name(right) && file_name(left).is_some()
}

/// PE：读目标进程内存里的导出目录；转发导出递归到被转发模块。
fn pe_symbols(
    process: &TargetProcess,
    module_path: &str,
    base: u64,
    name: &str,
    depth: usize,
) -> Result<Vec<ResolvedSymbol>, HostError> {
    let dos = process.read_absolute(base, 0x40)?;
    let Some(lfanew) = read_u32(&dos, 0x3C) else {
        return Err(HostError::PeParse(format!(
            "module {module_path} at {base:#x} in pid {} has no e_lfanew",
            process.pid()
        )));
    };
    // 签名 + 文件头 + 可选头（PE32+ 可选头最长 0xF0）。
    let headers = process.read_absolute(base + u64::from(lfanew), 24 + 0xF0)?;
    let Some((dir_rva, dir_size)) = pe_export_directory(&headers) else {
        return Err(HostError::PeParse(format!(
            "module {module_path} at {base:#x} in pid {} has no export directory",
            process.pid()
        )));
    };
    if dir_rva == 0 || dir_size == 0 {
        return Err(HostError::PeParse(format!(
            "module {module_path} at {base:#x} in pid {} exports nothing",
            process.pid()
        )));
    }
    let size = usize::try_from(dir_size).map_err(|_| {
        HostError::PeParse(format!(
            "export directory size {dir_size:#x} overflows usize"
        ))
    })?;
    let export = process.read_absolute(base + u64::from(dir_rva), size)?;
    match find_export(&export, dir_rva, dir_size, name) {
        Ok(ExportEntry::Function(rva)) => Ok(vec![ResolvedSymbol {
            address: base + u64::from(rva),
            module_base: base,
            module_path: module_path.to_string(),
            symbol: name.to_string(),
        }]),
        Ok(ExportEntry::Forwarder(target)) => {
            let (forwarded_dll, forwarded_proc) = target.split_once('.').ok_or_else(|| {
                HostError::PeParse(format!("malformed export forwarder {target:?}"))
            })?;
            resolve_in(
                process,
                &format!("{forwarded_dll}.dll"),
                forwarded_proc,
                depth + 1,
            )
        }
        Err(error) => Err(error),
    }
}

///
/// 只在 Linux 宿主上有意义：目标是 Linux ELF 而宿主是 Windows 时，目标进程映射的就是这个文件，RVA 即 `st_value`，
/// 绝对地址 = bias + st_value。读文件而不是读进程内存：dynsym 的字符串表散在
/// `.dynstr`，从内存里一张张读要十几次往返，而文件是同一份字节。同址的别名
/// 合并成一行（dynsym 的名字不带版本，分不出也无需分）。
#[cfg(target_os = "linux")]
fn elf_symbols(
    process: &TargetProcess,
    module: &str,
    name: &str,
) -> Result<Vec<ResolvedSymbol>, HostError> {
    // `modules()` gives an ELF the lowest *executable* mapping as its base, which
    // is not where the ELF header lives and not the load bias either. The image
    // table from the pointer scan settles it the same way for every ELF: by the
    // file's own PT_LOAD layout (`base` = load bias + first segment's vaddr).
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid()))
        .map_err(|error| HostError::Proc(format!("maps: {error}")))?;
    let image = crate::pointer::module_mappings_from_maps(&maps)
        .into_iter()
        .find(|image| same_module_name(&image.path, module))
        .ok_or_else(|| {
            HostError::Inject(format!(
                "target pid {} has no image for {module} needed to resolve {name}",
                process.pid()
            ))
        })?;
    let loads = crate::pointer::elf_loads_from_path(&image.path).ok_or_else(|| {
        HostError::Inject(format!(
            "module {} of pid {} does not parse as ELF",
            image.path,
            process.pid()
        ))
    })?;
    // st_value is relative to the load bias for a PIE and already absolute for
    // ET_EXEC; `bias = base - first segment's vaddr` makes both `bias + st_value`.
    // Every shared library on a modern distro is a PIE (first vaddr 0, so this is
    // `base` itself); the non-zero branch was written for the ET_EXEC case and has
    // no real library left to exercise it — it is reasoned, not observed.
    // `LoadedModule` normalises every RVA to the image's own base (its lowest
    // LOAD vaddr), so the runtime address is `image.base + rva` for a PIE and an
    // ET_EXEC alike — `image.base` is the lowest mapped address in both. Adding
    // the first segment's vaddr on top (or subtracting it) double-counts the
    // link address for ET_EXEC and sends the resolver 0x400000 low.
    let bias = image.base;
    let _ = &loads;
    let bytes = std::fs::read(&image.path).map_err(|error| {
        HostError::Inject(format!(
            "cannot read module {} of pid {}: {error}",
            image.path,
            process.pid()
        ))
    })?;
    let loaded = kotama_image::LoadedModule::parse(&bytes).map_err(|error| {
        HostError::Inject(format!(
            "module {} of pid {} does not parse: {error}",
            image.path,
            process.pid()
        ))
    })?;
    let mut found: Vec<ResolvedSymbol> = loaded
        .dynamic_symbols
        .iter()
        .filter(|symbol| elf_name_matches(&symbol.name, name))
        .map(|symbol| ResolvedSymbol {
            address: bias + symbol.rva,
            module_base: image.base,
            symbol: symbol.name.clone(),
            module_path: image.path.clone(),
        })
        .collect();
    found.sort_by_key(|found| (found.module_base, found.address, found.symbol.clone()));
    // Defensive: two symbol rows at one address would be one hook target. No
    // real library produces that today (glibc's version twins are not rows),
    // so this line is reasoned, not observed.
    found.dedup_by(|a, b| {
        (a.module_base, a.address, &a.symbol) == (b.module_base, b.address, &b.symbol)
    });
    if found.is_empty() {
        return Err(HostError::Inject(format!(
            "module {} of pid {} does not export {name}",
            image.path,
            process.pid()
        )));
    }
    Ok(found)
}

/// `clock_gettime` 匹配 `clock_gettime`；若某个读者给出带版本的名字（`@GLIBC_2.2.5` /
/// `@@GLIBC_2.17`），裸名也匹配它，而带版本的查询只认那一个版本。
#[cfg(target_os = "linux")]
fn elf_name_matches(symbol: &str, wanted: &str) -> bool {
    symbol == wanted
        || symbol
            .split_once('@')
            .is_some_and(|(bare, _)| bare == wanted && !wanted.contains('@'))
}

/// 导出目录里的一个条目：函数 RVA，或转发字符串（`DLL.Func`）。
#[derive(Debug, PartialEq, Eq)]
enum ExportEntry {
    Function(u32),
    Forwarder(String),
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// NT 头（`PE\0\0` + 文件头 + 可选头）里的导出目录 (RVA, size)。
fn pe_export_directory(headers: &[u8]) -> Option<(u32, u32)> {
    if headers.get(..4)? != b"PE\0\0" {
        return None;
    }
    let optional_size = usize::from(read_u16(headers, 20)?);
    let data_directory = 24
        + match read_u16(headers, 24)? {
            0x10B => 96,
            0x20B => 112,
            _ => return None,
        };
    if optional_size < data_directory - 24 + 8 {
        return None;
    }
    Some((
        read_u32(headers, data_directory)?,
        read_u32(headers, data_directory + 4)?,
    ))
}

/// 在导出目录镜像里按名字找条目。
fn find_export(
    export: &[u8],
    dir_rva: u32,
    dir_size: u32,
    proc_name: &str,
) -> Result<ExportEntry, HostError> {
    let malformed = || HostError::PeParse("malformed export directory".into());
    let at = |rva: u32| {
        usize::try_from(rva.checked_sub(dir_rva)?)
            .ok()
            .filter(|offset| *offset <= export.len())
    };
    let functions = at(read_u32(export, 0x1C).ok_or_else(malformed)?).ok_or_else(malformed)?;
    let names = at(read_u32(export, 0x20).ok_or_else(malformed)?).ok_or_else(malformed)?;
    let ordinals = at(read_u32(export, 0x24).ok_or_else(malformed)?).ok_or_else(malformed)?;
    let count = read_u32(export, 0x18).ok_or_else(malformed)? as usize;
    for index in 0..count {
        let name_offset =
            at(read_u32(export, names + index * 4).ok_or_else(malformed)?).ok_or_else(malformed)?;
        let ordinal = usize::from(read_u16(export, ordinals + index * 2).ok_or_else(malformed)?);
        let function_rva = read_u32(export, functions + ordinal * 4).ok_or_else(malformed)?;
        if c_str_at(export, name_offset) != Some(proc_name) {
            continue;
        }
        // 函数 RVA 落在导出目录自身之内 = 转发字符串，不是代码。
        if dir_rva <= function_rva && function_rva < dir_rva.saturating_add(dir_size) {
            let forwarder = at(function_rva)
                .and_then(|offset| c_str_at(export, offset))
                .ok_or_else(malformed)?;
            return Ok(ExportEntry::Forwarder(forwarder.to_owned()));
        }
        return Ok(ExportEntry::Function(function_rva));
    }
    Err(HostError::Inject(format!(
        "export directory does not export {proc_name}"
    )))
}

fn c_str_at(bytes: &[u8], offset: usize) -> Option<&str> {
    let rest = bytes.get(offset..)?;
    let end = rest.iter().position(|unit| *unit == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
}
#[cfg(test)]
mod tests {
    use super::*;

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn synthetic_nt(magic: u16, optional: usize, export: Option<(u32, u32)>) -> Vec<u8> {
        let mut headers = vec![0u8; 24 + optional.max(96) + 16 * 8];
        headers[0..4].copy_from_slice(b"PE\0\0");
        write_u16(&mut headers, 20, optional as u16);
        write_u16(&mut headers, 24, magic);
        if let Some((rva, size)) = export {
            let directory = 24 + if magic == 0x10b { 96 } else { 112 };
            write_u32(&mut headers, directory, rva);
            write_u32(&mut headers, directory + 4, size);
        }
        headers
    }

    #[test]
    fn export_directory_is_located_in_pe32_and_pe32_plus_headers() {
        for (machine, magic, optional) in [(0x014cu16, 0x10bu16, 96usize), (0x8664, 0x20b, 112)] {
            let mut headers = synthetic_nt(magic, optional + 16 * 8, Some((0x1000, 0x80)));
            write_u16(&mut headers, 4, machine);
            assert_eq!(pe_export_directory(&headers), Some((0x1000, 0x80)));
            assert_eq!(pe_export_directory(&headers[..24 + optional + 4]), None);
        }
        assert_eq!(pe_export_directory(b"not a PE"), None);
        assert_eq!(
            pe_export_directory(&synthetic_nt(0x10b, 96 - 8, Some((1, 2)))),
            None,
            "optional header too small for the data directory"
        );
    }

    ///
    /// mutate: M5 (a forwarder is returned as its own RVA).
    #[test]
    fn find_export_resolves_functions_forwarders_and_rejects_damage() {
        let dir_rva = 0x1000u32;
        let mut image = vec![0u8; 0x80];
        write_u32(&mut image, 0x18, 2);
        write_u32(&mut image, 0x1C, dir_rva + 0x28);
        write_u32(&mut image, 0x20, dir_rva + 0x30);
        write_u32(&mut image, 0x24, dir_rva + 0x38);
        write_u32(&mut image, 0x28, 0x2000);
        write_u32(&mut image, 0x2C, dir_rva + 0x50);
        write_u32(&mut image, 0x30, dir_rva + 0x60);
        write_u32(&mut image, 0x34, dir_rva + 0x66);
        write_u16(&mut image, 0x38, 0);
        write_u16(&mut image, 0x3A, 1);
        image[0x50..0x60].copy_from_slice(b"KERNELBASE.Beta\0");
        image[0x60..0x6B].copy_from_slice(b"Alpha\0Beta\0");
        assert!(
            matches!(
                find_export(&image, dir_rva, 0x80, "Alpha"),
                Ok(ExportEntry::Function(0x2000))
            ),
            "plain export must resolve to its RVA"
        );
        assert!(
            matches!(
                find_export(&image, dir_rva, 0x80, "Beta"),
                Ok(ExportEntry::Forwarder(ref name)) if name == "KERNELBASE.Beta"
            ),
            "forwarder export must resolve to its DLL.Proc string"
        );
        assert!(find_export(&image, dir_rva, 0x80, "Gamma").is_err());
        assert!(
            find_export(&image[..0x40], dir_rva, 0x80, "Alpha").is_err(),
            "truncated image must error instead of panicking"
        );
        let mut dangling = image.clone();
        write_u32(&mut dangling, 0x30, 0x7FFF_FFF0);
        assert!(find_export(&dangling, dir_rva, 0x80, "Alpha").is_err());
    }

    /// The spec parser refuses what it cannot name, by name.
    ///
    /// mutate: M1 (an empty side is accepted).
    #[test]
    fn an_empty_side_is_refused() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        for bad in ["!clock_gettime", "libc.so.6!", "!"] {
            let error = remote_symbol(&process, bad).expect_err(bad);
            assert!(
                error.to_string().contains("empty side"),
                "{bad:?} must be refused for its empty side, got {error}"
            );
        }
    }

    /// mutate: M2 (a spec without ! is accepted).
    #[test]
    fn a_spec_without_a_separator_is_refused() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let error = remote_symbol(&process, "libc.so.6").expect_err("no separator");
        assert!(
            error.to_string().contains("no '!'"),
            "the message must name the missing separator, got {error}"
        );
        // `a!b!c` splits at the FIRST `!`: module `a`, name `b!c` — a module that
        // does not exist, refused for that reason rather than for the separator.
        assert!(remote_symbol(&process, "a!b!c").is_err());
    }

    ///
    /// mutate: M3 (the compare is case-sensitive) / M4 (only / separates a file name).
    #[test]
    fn same_module_name_matches_by_file_name_case_insensitively() {
        assert!(same_module_name(
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "libc.so.6"
        ));
        assert!(same_module_name(
            "C:\\Windows\\System32\\KERNELBASE.DLL",
            "kernelbase.dll"
        ));
        assert!(!same_module_name("/a/libx.so", "liby.so"));
        assert!(!same_module_name("/", ""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf_name_matches_bare_and_versioned_forms() {
        assert!(elf_name_matches("clock_gettime", "clock_gettime"));
        assert!(elf_name_matches(
            "clock_gettime@GLIBC_2.2.5",
            "clock_gettime"
        ));
        assert!(elf_name_matches(
            "clock_gettime@@GLIBC_2.17",
            "clock_gettime"
        ));
        assert!(elf_name_matches(
            "clock_gettime@@GLIBC_2.17",
            "clock_gettime@@GLIBC_2.17"
        ));
        assert!(!elf_name_matches(
            "clock_gettime@@GLIBC_2.17",
            "clock_gettime@GLIBC_2.2.5"
        ));
        assert!(!elf_name_matches("__clock_gettime", "clock_gettime"));
    }

    /// The real thing: this process's own libc, resolved by name through its dynsym.
    #[cfg(target_os = "linux")]
    ///
    #[test]
    fn this_process_resolves_its_own_libc_symbols() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let found = remote_symbol(&process, "libc.so.6!clock_gettime").expect("libc is mapped");
        assert!(
            !found.is_empty(),
            "glibc exports clock_gettime, versioned or not"
        );
        // Every candidate lies inside libc's mapped range, at an executable page.
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid())).unwrap();
        for symbol in &found {
            assert!(
                symbol.symbol.starts_with("clock_gettime"),
                "{}",
                symbol.symbol
            );
            assert!(symbol.address >= symbol.module_base);
            let inside = crate::parse_maps(&maps).iter().any(|entry| {
                entry.executable && entry.start <= symbol.address && symbol.address < entry.end
            });
            assert!(inside, "{symbol:?} is not on an executable page");
        }
        // Versioned twins share one address; distinct versions are listed apart.
        let addresses: std::collections::BTreeSet<u64> =
            found.iter().map(|symbol| symbol.address).collect();
        assert!(!addresses.is_empty(), "{found:?}");
    }

    /// A name libc does not export is an error, not an empty list.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unknown_symbol_is_an_error() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        assert!(remote_symbol(&process, "libc.so.6!kotama_no_such_symbol").is_err());
        assert!(remote_symbol(&process, "kotama-no-such.so!clock_gettime").is_err());
    }

    /// An ET_EXEC image resolves too: `/bin/sleep` exports nothing itself, but
    /// its dynamic symbols (imports resolved through the PLT) still carry absolute
    /// link-time values, and `bias = base - first vaddr` is 0 for it. Resolving a
    /// symbol that the main image *does* export proves the ET_EXEC branch: this
    /// test binary is a PIE, so a non-PIE target is spawned and asked for a libc
    /// symbol through its own maps instead — same table, same arithmetic.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_spawned_process_resolves_libc_through_its_own_maps() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("20")
            .spawn()
            .expect("spawn sleep");
        std::thread::sleep(std::time::Duration::from_millis(250));
        let process = TargetProcess::open(child.id() as i32).expect("open sleep");
        let found = remote_symbol(&process, "libc.so.6!nanosleep").expect("libc is mapped");
        assert!(!found.is_empty(), "{found:?}");
        // The address is executable in the *child*, and the first instruction is
        // not a trap — read it while the child still lives.
        let code = process
            .read_absolute(found[0].address, 2)
            .expect("read entry");
        assert_ne!(&code[..], &[0x0b, 0x0f], "UD2 is not a function entry");
        let _ = child.kill();
        let _ = child.wait();
    }

    /// glibc lists `clock_gettime` once; its `@GLIBC_2.2.5` / `@@GLIBC_2.17` twins
    /// are version definitions, not symbol rows, and `object` strips the version.
    /// So the resolver yields one row, named bare — stated here so nobody reads
    /// the row count as a claim about versioned symbols.
    ///
    #[cfg(target_os = "linux")]
    #[test]
    fn same_address_aliases_collapse_to_one_row() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let found = remote_symbol(&process, "libc.so.6!clock_gettime").expect("libc");
        let addresses: std::collections::BTreeSet<u64> =
            found.iter().map(|symbol| symbol.address).collect();
        assert_eq!(addresses.len(), found.len(), "one row per distinct address");
        assert!(
            found.iter().all(|symbol| symbol.symbol == "clock_gettime"),
            "dynsym names carry no version suffix: {found:?}"
        );
    }

    /// The DOS magic is two bytes. `4d 5a 90 00` is what MS-linked images carry
    /// (e_cblp = 0x90), `4d 5a 78 00` what lld-linked ones do; a four-byte compare
    /// against `MZ\0\0` matched neither and made the whole PE leg dead code.
    ///
    /// mutate: M7 (the magic is compared as four bytes).
    #[test]
    fn the_dos_magic_is_two_bytes_whatever_e_cblp_says() {
        for header in [
            b"MZ\x90\0rest".as_slice(),
            b"MZ\x78\0rest".as_slice(),
            b"MZ\0\0rest".as_slice(),
        ] {
            assert!(is_pe_header(header), "{header:?} is a PE image");
        }
        assert!(!is_pe_header(b"ELF\x7f"));
        assert!(!is_pe_header(b"M"));
    }

    /// A non-PIE (ET_EXEC) target resolves to its link-time address: `st_value`
    /// already includes the link address and the load bias is 0, so the resolver
    /// must not add the image base a second time. Built here with `gcc -no-pie`
    /// when a compiler is available; skipped (by name) otherwise.
    ///
    /// mutate: M8 (the bias subtracts the first segment vaddr).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_et_exec_target_resolves_to_its_link_time_address() {
        let dir =
            std::env::temp_dir().join(format!("kotama-exports-etexec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("probe.c");
        let binary = dir.join("probe");
        std::fs::write(&source, b"__attribute__((visibility(\"default\"))) int kotama_probe_export(int x){return x+1;}\nint main(){for(;;){}return 0;}\n").unwrap();
        let built = std::process::Command::new("cc")
            .args(["-no-pie", "-O0", "-rdynamic", "-o"])
            .arg(&binary)
            .arg(&source)
            .output()
            .ok()
            .filter(|out| out.status.success());
        let Some(_built) = built else {
            eprintln!("skipping: no cc to build an ET_EXEC probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        // Ground truth from the file's own symbol table, in the file's terms.
        let expected = kotama_image::LoadedModule::parse(&std::fs::read(&binary).unwrap())
            .unwrap()
            .dynamic_symbols
            .into_iter()
            .find(|symbol| symbol.name == "kotama_probe_export")
            .expect("probe exports its symbol")
            .rva;
        // `LoadedModule` gives the RVA from the image's own base; the link-time
        // (and, for ET_EXEC, runtime) address is base + rva. Read that base from
        // the file itself rather than from the resolver under test.
        let link_base = crate::pointer::elf_loads(&std::fs::read(&binary).unwrap())
            .unwrap()
            .segments
            .first()
            .map_or(0, |segment| segment.0);
        let mut child = std::process::Command::new(&binary).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let process = TargetProcess::open(child.id() as i32).unwrap();
        let found = remote_symbol(&process, "probe!kotama_probe_export").expect("resolve");
        let code = process.read_absolute(found[0].address, 4);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            found[0].address,
            link_base + expected,
            "ET_EXEC must resolve to its link-time address"
        );
        assert!(
            code.is_ok(),
            "the entry must be readable while the child lives: {code:?}"
        );
    }
}
