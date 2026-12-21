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
    /// 实际命中的符号名。PE 是导出名；ELF 是 dynsym 里的裸名——`object` 去掉了
    /// 版本后缀（`clock_gettime@GLIBC_2.2.5` 与 `@@GLIBC_2.17` 都以 `clock_gettime` 出现）。
    pub symbol: String,
    /// 这是不是一个 IFUNC 的 **resolver**。为真时 `address` 指向 glibc 用来挑选实现
    /// 的那段代码，不是会被调用的实现本身——要钩实现，得在目标进程里读 GOT 槽
    /// （loader 已把 resolver 的返回值写进去了）。glibc 的 `memcpy`/`strlen`/`time`/
    /// `gettimeofday` 都是这种。
    pub is_ifunc_resolver: bool,
}

/// 解析一个符号描述：`module!name`，`module` 是文件名（不含路径、大小写不敏感）。
///
/// 返回全部候选，按（模块基址, 地址, 符号名）排序，确定性。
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
    // Every module of that name, not the first one: a process may hold two
    // copies of one DLL (the same file `dlopen`ed from two paths, a second
    // namespace), and each is its own image with its own exports. A `find()` here
    // silently answered for whichever sorted first.
    let mut found: Vec<ResolvedSymbol> = Vec::new();
    let mut any_pe = false;
    let mut pe_errors: Vec<HostError> = Vec::new();
    for info in process
        .modules()?
        .into_iter()
        .filter(|candidate| same_module_name(&candidate.path, module))
    {
        let headers = process.read_absolute(info.base, 4)?;
        if is_pe_header(&headers) {
            any_pe = true;
            match pe_symbols(process, &info.path, info.base, name, depth) {
                Ok(rows) => found.extend(rows),
                Err(error) => pe_errors.push(error),
            }
        }
    }
    if any_pe {
        // Same order the doc promises for the ELF leg: by module base, then
        // address, then name — deterministic across `modules()` ordering.
        found.sort_by_key(|found| (found.module_base, found.address, found.symbol.clone()));
        return if found.is_empty() {
            Err(pe_errors.into_iter().next().unwrap_or_else(|| {
                HostError::Inject(format!("{module}!{name} resolved to nothing"))
            }))
        } else {
            Ok(found)
        };
    }
    #[cfg(target_os = "linux")]
    {
        elf_symbols(process, module, name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // A module that is there but is not a PE is an ELF, and this host does
        // not read ELF symbols; a module that is not there at all is simply
        // missing. The two deserve different messages.
        if process
            .modules()?
            .iter()
            .any(|candidate| same_module_name(&candidate.path, module))
        {
            Err(HostError::Unsupported(
                "ELF symbols resolve on a Linux host only",
            ))
        } else {
            Err(HostError::Inject(format!(
                "target pid {} lacks module {module} needed to resolve {name}",
                process.pid()
            )))
        }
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
pub(crate) fn same_module_name(left: &str, right: &str) -> bool {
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
    // A real export directory is a few KiB; the cap keeps a corrupt header from
    // asking for a multi-gigabyte read out of the target.
    const MAX_EXPORT_DIRECTORY: u32 = 16 * 1024 * 1024;
    if dir_size > MAX_EXPORT_DIRECTORY {
        return Err(HostError::PeParse(format!(
            "export directory size {dir_size:#x} in module {module_path} exceeds {MAX_EXPORT_DIRECTORY:#x}"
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
            is_ifunc_resolver: false,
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

/// ELF：读模块文件的 dynsym。只在 Linux 宿主上有意义（目标是 Linux ELF 而宿主是
/// Windows 时，本函数不编译）。绝对地址 = `image.base + rva`——`LoadedModule` 已把 RVA
/// 归一到映像基址。读文件而不是读进程内存：dynsym 的字符串表散在 `.dynstr`，从内存里
/// 一张张读要十几次往返，而文件是同一份字节。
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
    let images: Vec<crate::pointer::ModuleMapping> =
        crate::pointer::module_mappings_from_maps(&maps)
            .into_iter()
            .filter(|image| same_module_name(&image.path, module))
            .collect();
    if images.is_empty() {
        return Err(HostError::Inject(format!(
            "target pid {} has no image for {module} needed to resolve {name}",
            process.pid()
        )));
    }
    // Every image of that name, not the first one: two `dlopen`s of one file name
    // from different paths (or a second namespace) are two images with two export
    // sets, and the caller asked for the lot. Each distinct file is read and
    // parsed once, however many times it is mapped.
    let mut parsed: std::collections::BTreeMap<String, kotama_image::LoadedModule> =
        std::collections::BTreeMap::new();
    let mut found: Vec<ResolvedSymbol> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for image in &images {
        if !parsed.contains_key(&image.path) {
            match std::fs::read(&image.path) {
                Ok(bytes) => match kotama_image::LoadedModule::parse(&bytes) {
                    Ok(loaded) => {
                        parsed.insert(image.path.clone(), loaded);
                    }
                    Err(error) => errors.push(format!(
                        "module {} of pid {} does not parse: {error}",
                        image.path,
                        process.pid()
                    )),
                },
                Err(error) => errors.push(format!(
                    "cannot read module {} of pid {}: {error}",
                    image.path,
                    process.pid()
                )),
            }
        }
        let Some(loaded) = parsed.get(&image.path) else {
            continue;
        };
        // `LoadedModule` normalises every RVA to the image's own base, so the
        // runtime address is `image.base + rva` for a PIE and an ET_EXEC alike.
        // Subtracting the first segment's vaddr on top double-counts the link
        // address for ET_EXEC and answers 0x400000 low.
        let bias = image.base;
        found.extend(
            loaded
                .dynamic_symbols
                .iter()
                .map(|symbol| (symbol, false))
                .chain(loaded.dynamic_ifuncs.iter().map(|symbol| (symbol, true)))
                .filter(|(symbol, _)| elf_name_matches(&symbol.name, name))
                .map(|(symbol, is_ifunc_resolver)| ResolvedSymbol {
                    address: bias + symbol.rva,
                    module_base: image.base,
                    symbol: symbol.name.clone(),
                    module_path: image.path.clone(),
                    is_ifunc_resolver,
                }),
        );
    }
    found.sort_by_key(|found| (found.module_base, found.address, found.symbol.clone()));
    found.dedup_by(|a, b| {
        (a.module_base, a.address, &a.symbol) == (b.module_base, b.address, &b.symbol)
    });
    if found.is_empty() {
        let mut message = format!(
            "module {} of pid {} does not export {name}",
            images[0].path,
            process.pid()
        );
        for error in &errors {
            message.push_str("; ");
            message.push_str(error);
        }
        return Err(HostError::Inject(message));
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
        // An ordinal past NumberOfFunctions would index zero padding inside the
        // directory image and hand back a plausible-looking address.
        let function_count = read_u32(export, 0x14).ok_or_else(malformed)? as usize;
        if ordinal >= function_count {
            return Err(malformed());
        }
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

    /// 一个会一直跑的子进程， Drop 时杀掉并回收——断言早失败也不留孤儿。
    /// stdio 全部接到 null：它不继承测试进程的管道，免得 capture 驱动等到天荒地老。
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
        fn spawn(binary: &std::path::Path) -> Self {
            let child = std::process::Command::new(binary)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn the probe");
            std::thread::sleep(std::time::Duration::from_millis(300));
            Self(child)
        }

        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }

    /// 一个临时目录， Drop 时删掉。
    #[cfg(target_os = "linux")]
    struct Scratch(std::path::PathBuf);

    #[cfg(target_os = "linux")]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kotama-exports-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    /// 用 cc 编一个靶子；没有 cc 就返回 `None`（测试按名跳过），编不过则 panic。
    #[cfg(target_os = "linux")]
    fn compile(args: &[&str]) -> Option<()> {
        let borrowed: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
        crate::test_support::cc(&borrowed)
    }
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
        write_u32(&mut image, 0x14, 2); // NumberOfFunctions — an ordinal must stay under it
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
        // An ordinal past NumberOfFunctions indexes zero padding inside the
        // directory image; it must be refused, not resolved to 0.
        //
        // mutate: M8 (the ordinal bound is not checked).
        // 9 is far past the bound; 2 is exactly the bound (NumberOfFunctions is
        // 2, so the last valid ordinal is 1) — the check must be `>=`, not `>`.
        for bad in [9u16, 2] {
            let mut runaway = image.clone();
            write_u16(&mut runaway, 0x38, bad);
            assert!(
                find_export(&runaway, dir_rva, 0x80, "Alpha").is_err(),
                "ordinal {bad} must be refused (NumberOfFunctions is 2)"
            );
        }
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

    /// Another process's libc resolves through *its* maps, not this one's: a
    /// spawned `/bin/sleep` (itself a PIE, like its libc) is asked for `nanosleep`,
    /// and the entry is read back while the child lives. The ET_EXEC arithmetic has
    /// its own test with a real non-PIE target; this one pins the "not my maps" half.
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

    /// glibc's dynsym has two `clock_gettime` rows (`@GLIBC_2.2.5` and
    /// `@@GLIBC_2.17`), one address; `object` strips the version from the name, and
    /// `LoadedModule` dedups by (rva, name), so the resolver yields one bare row.
    /// Stated here so nobody reads the row count as a claim about versioned symbols.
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
    /// mutate: M6 (the magic is compared as four bytes).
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
    /// mutate: M7 (the bias subtracts the first segment vaddr).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_et_exec_target_resolves_to_its_link_time_address() {
        let scratch = Scratch::new("etexec");
        let source = scratch.path().join("probe.c");
        let binary = scratch.path().join("probe");
        std::fs::write(
            &source,
            b"#include <unistd.h>\n__attribute__((visibility(\"default\"))) int kotama_probe_export(int x){return x+1;}\nint main(){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let built = compile(&[
            "-no-pie",
            "-O0",
            "-rdynamic",
            "-o",
            binary.to_str().unwrap(),
            source.to_str().unwrap(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build an ET_EXEC probe");
            return;
        }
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
        let child = Spawned::spawn(&binary);
        let process = TargetProcess::open(child.pid()).unwrap();
        let found = remote_symbol(&process, "probe!kotama_probe_export").expect("resolve");
        let code = process.read_absolute(found[0].address, 4);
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

    /// Two live copies of one library name are two images with two export sets.
    /// A process that `dlopen`s the same file from two paths gets one row per copy —
    /// a `find()` answered for whichever sorted first and reported the other's
    /// exports as missing.
    ///
    /// mutate: M9 (only the first image of a name is resolved).
    #[cfg(target_os = "linux")]
    #[test]
    fn every_live_copy_of_a_library_is_resolved() {
        let scratch = Scratch::new("dup");
        let a = scratch.path().join("a");
        let z = scratch.path().join("z");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&z).unwrap();
        let source = scratch.path().join("dup.c");
        std::fs::write(
            &source,
            b"__attribute__((visibility(\"default\"))) int dup_shared(int x){return x;}\n",
        )
        .unwrap();
        let extra = scratch.path().join("dup_z.c");
        std::fs::write(
            &extra,
            b"__attribute__((visibility(\"default\"))) int dup_z_extra(void){return 7;}\n",
        )
        .unwrap();
        let (sa, sx) = (source.to_str().unwrap(), extra.to_str().unwrap());
        let lib_a = a.join("libdup.so");
        let lib_z = z.join("libdup.so");
        let first = compile(&["-shared", "-fPIC", "-O0", "-o", lib_a.to_str().unwrap(), sa]);
        if first.is_none() {
            eprintln!("skip: no cc to build the duplicate libraries");
            return;
        }
        // The compiler was there a moment ago; a second build that fails is a
        // failing fixture, not a skip.
        compile(&[
            "-shared",
            "-fPIC",
            "-O0",
            "-o",
            lib_z.to_str().unwrap(),
            sa,
            sx,
        ])
        .expect("cc was present for the first library");
        let main_c = scratch.path().join("main.c");
        std::fs::write(
            &main_c,
            b"#include <dlfcn.h>\n#include <unistd.h>\nint main(void){dlopen(\"LIB_A\", RTLD_NOW);dlopen(\"LIB_Z\", RTLD_NOW);for(;;)pause();return 0;}\n",
        )
        .unwrap();
        let main_src = std::fs::read_to_string(&main_c)
            .unwrap()
            .replace("LIB_A", &lib_a.to_string_lossy())
            .replace("LIB_Z", &lib_z.to_string_lossy());
        std::fs::write(&main_c, main_src).unwrap();
        let binary = scratch.path().join("main");
        // cc was present for the libraries; a link that fails now is a failing
        // fixture, not a skip.
        compile(&[
            "-O0",
            "-o",
            binary.to_str().unwrap(),
            main_c.to_str().unwrap(),
            "-ldl",
        ])
        .expect("cc was present for the libraries");
        let child = Spawned::spawn(&binary);
        let process = TargetProcess::open(child.pid()).unwrap();
        let shared = remote_symbol(&process, "libdup.so!dup_shared");
        let extra = remote_symbol(&process, "libdup.so!dup_z_extra");
        let shared = shared.expect("both copies export dup_shared");
        assert_eq!(shared.len(), 2, "one row per live copy: {shared:?}");
        assert_ne!(
            shared[0].module_base, shared[1].module_base,
            "the two copies are two images: {shared:?}"
        );
        let extra = extra.expect("the z copy exports dup_z_extra");
        assert_eq!(extra.len(), 1);
        assert!(extra[0].module_path.contains("/z/"), "{extra:?}");
    }

    /// An IFUNC resolves, and says so: `time`/`strlen` are `STT_GNU_IFUNC` in glibc,
    /// whose `st_value` is the resolver, not the implementation. Before this the
    /// resolver was dropped by `is_definition()` (which refuses IFUNC) and the name
    /// was reported as not exported — the very time APIs a speed hack hooks.
    ///
    /// mutate: M10 (IFUNC rows are left out).
    #[cfg(target_os = "linux")]
    #[test]
    fn an_ifunc_resolves_and_is_marked_as_a_resolver() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let time = remote_symbol(&process, "libc.so.6!time").expect("glibc exports time");
        assert!(
            time.iter().any(|row| row.is_ifunc_resolver),
            "time is an IFUNC: {time:?}"
        );
        let strlen = remote_symbol(&process, "libc.so.6!strlen").expect("glibc exports strlen");
        assert!(strlen.iter().all(|row| row.is_ifunc_resolver), "{strlen:?}");
        let clock = remote_symbol(&process, "libc.so.6!clock_gettime").expect("clock_gettime");
        assert!(
            clock.iter().all(|row| !row.is_ifunc_resolver),
            "clock_gettime is a plain function: {clock:?}"
        );
        // The IFUNC table must not have swallowed an UND row (section index None,
        // rva 0): every row is a real resolver address. The libc path comes from
        // the process's own module table — this test must not assume a distro's
        // layout — and the count is "some", not a pinned number, since it belongs
        // to whichever glibc is installed.
        let libc = process
            .modules()
            .expect("module table")
            .into_iter()
            .find(|module| same_module_name(&module.path, "libc.so.6"))
            .expect("this process maps libc");
        let loaded =
            kotama_image::LoadedModule::parse(&std::fs::read(&libc.path).unwrap()).unwrap();
        assert!(
            !loaded.dynamic_ifuncs.is_empty(),
            "glibc exports IFUNCs (time, strlen, memcpy among them)"
        );
        assert!(
            loaded.dynamic_ifuncs.iter().all(|row| row.rva != 0),
            "an UND row leaked into the IFUNC table"
        );
    }
}
