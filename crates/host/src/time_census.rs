//! 多模块 GOT 普查（Linux，只读）：目标进程里**每个 ELF 模块**（主映像与各共享库）
//! 对表列时间 API 的导入 GOT 槽——槽地址、此刻的值、值落在哪张映射。
//!
//! [`time_probe`] 只看主映像：库自己的调用经库自己的 PLT/GOT，主映像的槽改了它们
//! 看不见。这里把同一套槽读取与分类（[`crate::time_probe::classify`]、PLT 懒绑定桩、
//! 4 / 8 字节槽宽）逐模块跑一遍，给多模块下钩一张完整的槽位表。纯只读，不写任何字节。
//!
//! 口径：
//! - 模块来自 [`TargetProcess::modules`] 的 ELF 条目（有可执行映射的路径），按基址升序；
//!   同名不同目录的副本按完整路径取（[`crate::live_elf::live_elf_preferring`]）。
//! - 只列**至少有一个表内 API 槽**的模块；`[` 开头的伪映射（`[vdso]` / `[vvar]`，不是文件）显式
//!   跳过——vDSO 由 `vdso_range` / `vdso_symbols` 负责；其余读不出 ELF 的模块进 `skipped`，不静默吞掉。
//! - libc 指主映像 `DT_NEEDED` 点名的那一份（与 [`time_probe`] 同一判定）；IFUNC 是它的
//!   符号属性。
//! - 槽宽随容器（ELF32 4 字节 / ELF64 8 字节，`slot_width`）；懒绑定槽指向**本模块**的
//!   PLT 桩时报 `plt-stub`——对共享库，桩在库自己的可执行段里；桩识别是 x86_64 的
//!   字节型启发式（与 `time_probe` 同），其它架构的懒槽按 `classify` 的归属报。
//! - 「每个模块」以 `TargetProcess::modules` 为准：它按路径折叠，同一路径加载两份
//!   （新命名空间 `dlmopen`）只见一份——这是模块表的既有口径，不在本片改。

#![cfg(target_os = "linux")]

use crate::time_probe::{self, TimeApi};
use crate::{HostError, TargetProcess};

/// 一个模块的时间 API 槽位表。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModuleSlots {
    /// 模块路径（maps 写法）。
    pub path: String,
    /// 模块的 RVA 0 运行时地址（[`crate::live_elf::LiveElf::base`]，与 `time_probe` 的 `image_base` 同口径）。
    pub base: u64,
    /// 是否主映像。
    pub is_main: bool,
    /// 表内 API 的槽，按名字排序。
    pub slots: Vec<TimeApi>,
}

/// 一次多模块普查的报告。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeCensus {
    /// 被普查的进程。
    pub pid: i32,
    /// 主映像路径（maps 写法，与 `time_probe` 的 `main_image` 同口径）。
    pub main_image: String,
    /// 主映像基址（与 `time_probe` 的 `image_base` 同口径）。
    pub image_base: u64,
    /// `[vdso]` 是否在场及其地址范围（与 `time_probe` 同一归约）。
    pub vdso: Option<(u64, u64)>,
    /// 至少有一个表内 API 槽的模块，按基址升序。
    pub modules: Vec<ModuleSlots>,
    /// 读不出 ELF 的模块：`(路径, 原因)`——普查不替它们猜槽位，也不把它们算作「没导入」。
    /// `[` 开头的伪映射不在此列（按口径显式跳过）。
    pub skipped: Vec<(String, String)>,
}

/// 对目标进程做时间 API 的多模块 GOT 普查（只读）。
///
/// `apis` 给出要查的符号名；每个 ELF 模块里按 GOT 形重定位定位槽、读此刻的值、按
/// [`time_probe::classify`] 归类。模块顺序是 [`TargetProcess::modules`] 的（基址升序）。
///
/// # Errors
/// 读 maps / 主映像失败；主映像不是 ELF；任一**已列出**槽读取失败（目标在读表中退出时，
/// 一份空报告看起来会像「没导入」）。单个库读不出 ELF 不报错，进 `skipped`。
pub fn time_census(process: &TargetProcess, apis: &[&str]) -> Result<TimeCensus, HostError> {
    let maps = process.maps_text()?;
    let entries = crate::parse_maps(&maps);
    let vdso = crate::vdso_range(&entries);
    let main = crate::live_elf::live_main_elf(process)?;
    let (bytes, bias) = main.file_image(process)?;
    let main_info = kotama_image::dynamic_info(&bytes, bias)
        .map_err(|error| HostError::Inject(format!("{} does not parse: {error}", main.path)))?;
    // libc 与 IFUNC 的判定和 `time_probe` 同一份：按主映像的 DT_NEEDED 点名、读它的 dynsym。
    let libc_path: Option<String> = main_info
        .needed
        .iter()
        .filter(|library| library.starts_with("libc."))
        .find_map(|library| {
            entries
                .iter()
                .find(|entry| crate::exports::same_module_name(&entry.path, library))
                .map(|entry| entry.path.clone())
        });
    let mut ifunc_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(libc) = libc_path.as_deref() {
        let module = libc.rsplit('/').next().unwrap_or(libc);
        if let Ok(live) = crate::live_elf::live_elf(process, module) {
            if let Ok((bytes, bias)) = live.file_image(process) {
                if let Ok(info) = kotama_image::dynamic_info(&bytes, bias) {
                    ifunc_names = info.ifuncs.into_iter().collect();
                }
            }
        }
    }
    let mut modules = Vec::new();
    let mut skipped = Vec::new();
    // mutate: M1 (only the main image is surveyed).
    for module in process.modules()? {
        if module.kind != kotama_proto::ModuleKind::Elf || module.path.is_empty() {
            continue;
        }
        let name = module.path.rsplit('/').next().unwrap_or(&module.path);
        if module.path.starts_with('[') {
            continue;
        }
        // mutate: M6 (an unreadable module is dropped silently instead of being reported).
        let image = match crate::live_elf::live_elf_preferring(process, name, Some(&module.path)) {
            Ok(image) => image,
            Err(error) => {
                skipped.push((module.path.clone(), error.to_string()));
                continue;
            }
        };
        let (bytes, bias) = match image.file_image(process) {
            Ok(image) => image,
            Err(error) => {
                skipped.push((module.path.clone(), error.to_string()));
                continue;
            }
        };
        let info = match kotama_image::dynamic_info(&bytes, bias) {
            Ok(info) => info,
            Err(error) => {
                skipped.push((module.path.clone(), error.to_string()));
                continue;
            }
        };
        let is_main = image.path == main.path;
        let mut slots = Vec::new();
        for api in apis {
            // 与 `time_probe` 同一条：同名多处重定位时 GOT 槽是表序最后一个（JMPREL 在 RELA 之后）。
            let Some((_, rva)) = info
                .symbol_relocations
                .iter()
                .rev()
                .find(|(reloc, _)| reloc == api)
            else {
                continue;
            };
            // mutate: M4 (the slot is placed from the executable-segment base instead of the image base).
            let slot = image.base + rva;
            let width = time_probe::slot_width(image.container);
            let raw = process.read_absolute(slot, width).map_err(|error| {
                HostError::Proc(format!(
                    "cannot read the GOT slot of {api} at {slot:#x} in {} (pid {}): {error}",
                    image.path,
                    process.pid()
                ))
            })?;
            let value = time_probe::decode_slot(&raw);
            let (where_, region) =
                time_probe::classify(value, &entries, &main.path, libc_path.as_deref());
            // A lazy slot points at this module's own PLT tail: for the main image
            // `classify` says `main`, for a library it says `other` with the library's
            // path. Either way the region is the module itself.
            // mutate: M3 (a library's lazy PLT stub is not recognised).
            let where_ = if region == image.path
                && image.arch == kotama_image::Arch::X86_64
                && time_probe::is_lazy_plt_stub(process, value)
            {
                "plt-stub"
            } else {
                where_
            };
            slots.push(TimeApi {
                name: (*api).to_string(),
                got_slot: slot,
                value,
                where_,
                region,
                // mutate: M5 (IFUNC is never reported by the census).
                is_ifunc: ifunc_names.contains(*api),
            });
        }
        // mutate: M2 (modules without a slot are listed too).
        if slots.is_empty() {
            continue;
        }
        slots.sort_by(|a, b| a.name.cmp(&b.name));
        modules.push(ModuleSlots {
            path: image.path,
            base: image.base,
            is_main,
            slots,
        });
    }
    Ok(TimeCensus {
        pid: process.pid(),
        main_image: main.path,
        image_base: main.base,
        vdso,
        modules,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Spawned;

    fn which_python() -> Option<String> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("python3"))
                .find(|candidate| candidate.is_file())
                .map(|path| path.to_string_lossy().into_owned())
        })
    }

    /// 主映像那一行与 `time_probe` 的主映像表逐槽相同（名字、槽地址、分类——分类相同钉住
    /// 普查侧的 libc / IFUNC 判定与 `time_probe` 同源），每个槽的值非零且落在某张映射里；
    /// 报告的主映像路径与基址同 `time_probe`。「哪些模块被列」由下面两支夹具钉。
    ///
    /// mutate: M5 (IFUNC is never reported by the census).
    #[test]
    fn the_main_row_matches_the_probe_slot_for_slot() {
        let Some(python) = which_python() else {
            eprintln!("skip: no python to drive a multi-module target");
            return;
        };
        let child = Spawned::new(&python, &["-c", "import time; time.time(); time.sleep(60)"]);
        let process = TargetProcess::open(child.pid()).expect("open python");
        let apis = time_probe::DEFAULT_TIME_APIS;
        let probe = time_probe::time_probe(&process, apis).expect("probe");
        let census = time_census(&process, apis).expect("census");
        assert_eq!(census.pid, process.pid());
        assert_eq!(census.main_image, probe.main_image);
        assert_eq!(census.image_base, probe.image_base);
        assert_eq!(census.vdso, probe.vdso);
        let main = census
            .modules
            .iter()
            .find(|module| module.is_main)
            .expect("the main image is surveyed");
        assert_eq!(main.path, probe.main_image);
        assert_eq!(main.base, probe.image_base);
        fn rows(apis: &[TimeApi]) -> Vec<(&str, u64, &str)> {
            apis.iter()
                .map(|api| (api.name.as_str(), api.got_slot, api.where_))
                .collect()
        }
        assert_eq!(rows(&main.slots), rows(&probe.apis));
        assert!(
            main.slots.iter().any(|api| api.is_ifunc),
            "python's main image imports at least one IFUNC time API: {:?}",
            main.slots
        );
        assert!(census.skipped.is_empty(), "{:?}", census.skipped);
        for module in &census.modules {
            for api in &module.slots {
                assert_ne!(api.value, 0, "{api:?}");
                assert_ne!(api.where_, "unmapped", "{api:?}");
            }
        }
        let again = time_census(&process, apis).expect("census again");
        assert_eq!(census, again);
    }

    /// 一个把非 ELF 垃圾文件 `mmap(PROT_EXEC)` 的目标：模块表把它列为 ELF 模块、活体 ELF 读不出，
    /// 普查必须把它放进 `skipped`（带原因）、不静默吞；主映像没有表内 API 不列。
    ///
    /// mutate: M6 (an unreadable module is dropped silently instead of being reported).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn an_unreadable_module_is_reported_in_skipped() {
        let Some(child) = Spawned::junk_exec() else {
            eprintln!("skip: no cc to build the junk-exec target");
            return;
        };
        let process = TargetProcess::open(child.pid()).expect("open junk exec");
        let modules = process.modules().expect("modules");
        assert!(
            modules
                .iter()
                .any(|module| module.path.ends_with("junk.bin")
                    && module.kind == kotama_proto::ModuleKind::Elf),
            "the module table lists the junk mapping as an ELF module: {modules:?}"
        );
        let census = time_census(&process, time_probe::DEFAULT_TIME_APIS).expect("census");
        assert!(census.modules.is_empty(), "{:?}", census.modules);
        assert_eq!(census.skipped.len(), 1, "{:?}", census.skipped);
        let (path, reason) = &census.skipped[0];
        assert!(path.ends_with("junk.bin"), "{path}");
        assert!(!reason.is_empty(), "{reason}");
    }

    /// 一个只从共享库调用时钟 API 的目标：主映像不导入任何表内 API，库自己的 GOT 槽
    /// 是懒绑定桩（库还没被调用过）——普查必须在库那一行报出它们，主映像不列。
    /// 槽地址 = 库的活体基址 + 磁盘上同一文件的重定位 RVA。
    ///
    /// mutate: M1 (only the main image is surveyed) / M2 (modules without a slot are
    /// listed too) / M3 (a library's lazy PLT stub is not recognised) / M4 (the slot
    /// is placed from the executable-segment base instead of the image base).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_librarys_lazy_clock_slots_are_surveyed_where_the_main_image_has_none() {
        let Some(child) = Spawned::clock_user() else {
            eprintln!("skip: no cc to build the clock-using library");
            return;
        };
        let process = TargetProcess::open(child.pid()).expect("open clock user");
        let probe = time_probe::time_probe(&process, time_probe::DEFAULT_TIME_APIS).expect("probe");
        assert!(
            probe.apis.is_empty(),
            "the main image imports no time API: {:?}",
            probe.apis
        );
        let census = time_census(&process, time_probe::DEFAULT_TIME_APIS).expect("census");
        assert!(census.skipped.is_empty(), "{:?}", census.skipped);
        assert_eq!(
            census.modules.len(),
            1,
            "only the library has table slots: {:?}",
            census.modules
        );
        let library = &census.modules[0];
        assert!(!library.is_main);
        assert!(
            library.path.ends_with("libclockuser.so"),
            "{}",
            library.path
        );
        let names: Vec<&str> = library.slots.iter().map(|api| api.name.as_str()).collect();
        assert_eq!(names, vec!["clock_gettime", "nanosleep"]);
        for api in &library.slots {
            assert_eq!(api.where_, "plt-stub", "{api:?}");
            assert_eq!(api.region, library.path, "{api:?}");
        }
        // The slot address is the live base plus the on-disk relocation of the same
        // file the loader mapped. The base comes from the live image on its own,
        // not from the census, so a base that drifted with the slots cannot pass.
        let live = crate::live_elf::live_elf_preferring(
            &process,
            "libclockuser.so",
            Some(library.path.as_str()),
        )
        .expect("the library is a live image");
        assert_eq!(library.base, live.base);
        let on_disk = kotama_image::LoadedModule::parse(
            &std::fs::read(format!("/proc/{}/root{}", child.pid(), library.path))
                .expect("the library is on disk"),
        )
        .expect("the library parses");
        for api in &library.slots {
            let (_, rva) = on_disk
                .symbol_relocations
                .iter()
                .rev()
                .find(|(reloc, _)| reloc == &api.name)
                .expect("the on-disk relocation");
            assert_eq!(api.got_slot, live.base + rva, "{api:?}");
        }
    }
}
