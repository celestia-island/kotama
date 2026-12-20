//! 时间 API 的只读诊断：目标进程**主映像**导入了哪些时间函数、它们的 GOT 槽当前
//! 指向哪里（libc 实现 / vDSO 别名 / IFUNC resolver）、以及 `[vdso]` 是否在场。
//!
//! 这是变速（切片 ⑦c）的前置侦察，本身**只读**：不改任何字节、不装任何钩子。
//! 要钩哪个入口由调用方看着这张表决定——在这里替他挑一个等于把选择藏进工具。
//!
//! 为什么看 GOT 槽而不是 `dlsym`：动态链接器把每个导入的最终地址写进主映像的
//! GOT；`lazy binding` 下 JUMP_SLOT 在首次调用前仍指向 PLT 桩，调用后才填实。
//! 读活体槽因此得到的是「此刻真正会被调用的地址」，`dlsym` 给的只是符号表声明。

#![cfg(target_os = "linux")]

use crate::{HostError, TargetProcess};

/// 默认侦察的时间 API（glibc 名字；目标没导入的不会出现在结果里）。
pub const DEFAULT_TIME_APIS: &[&str] = &[
    "clock_gettime",
    "clock_nanosleep",
    "gettimeofday",
    "time",
    "nanosleep",
    "usleep",
    "select",
    "poll",
    "clock_getres",
];

/// 一个导入的时间 API 在目标进程里的现状。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeApi {
    /// 导入的符号名。
    pub name: String,
    /// 主映像里该导入的 GOT 槽（绝对地址）。
    pub got_slot: u64,
    /// 槽里此刻的值。
    pub value: u64,
    /// 值落在哪张映射里：`libc`、`vdso`、`plt-stub`（尚未解析的懒绑定）、`main`、`other`。
    pub where_: &'static str,
    /// 若落在某个命名映射里，给出那条映射的路径（`[vdso]` 这类名字也算）。
    pub region: String,
    /// `libc` 里该符号是否是 `STT_GNU_IFUNC`（值可能是 resolver 而非实现）。
    pub is_ifunc: bool,
}

/// 侦察报告。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeProbe {
    /// 被侦察的进程。
    pub pid: i32,
    /// 主映像路径（maps 写法，可能带 ` (deleted)`）。
    pub main_image: String,
    /// 主映像基址（最低 `p_vaddr` 的运行时地址）。
    pub image_base: u64,
    /// 目标是否映射了 `[vdso]`，以及它的地址范围。
    pub vdso: Option<(u64, u64)>,
    /// 每个导入的时间 API 一行，按名字排序。
    pub apis: Vec<TimeApi>,
}
use kotama_image::LoadedModule;

/// 对目标进程做时间 API 侦察（只读）。
///
/// 列出目标**主映像**导入的每个时间 API（`apis` 给出名字；缺省用 [`DEFAULT_TIME_APIS`]），
/// 它的 GOT 槽此刻指向哪里，以及 `[vdso]` 是否在场。
///
/// # Errors
/// 读 maps / 主映像 / 内存失败，或主映像不是 ELF。
pub fn time_probe(process: &TargetProcess, apis: &[&str]) -> Result<TimeProbe, HostError> {
    let image = crate::live_elf::live_main_elf(process)?;
    let bytes = std::fs::read(strip_deleted(&image.path))
        .map_err(|error| HostError::Proc(format!("cannot read {}: {error}", image.path)))?;
    let module = LoadedModule::parse(&bytes)
        .map_err(|error| HostError::Inject(format!("{} does not parse: {error}", image.path)))?;
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", process.pid()))
        .map_err(|error| HostError::Proc(format!("maps: {error}")))?;
    let entries = crate::parse_maps(&maps);
    let vdso = entries
        .iter()
        .filter(|entry| entry.path == "[vdso]")
        .map(|entry| (entry.start, entry.end))
        .reduce(|acc, next| (acc.0.min(next.0), acc.1.max(next.1)));
    // IFUNC is a property of the *library* that defines the symbol, not of the
    // importing image: the main image only names the import. Look the value's
    // own module up and ask its dynsym whether that name is an IFUNC there.
    let mut ifunc_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(libc) = entries
        .iter()
        .find(|entry| entry.path.contains("libc") && entry.readable)
    {
        if let Ok(bytes) = std::fs::read(&libc.path) {
            if let Ok(libc_module) = LoadedModule::parse(&bytes) {
                ifunc_names = libc_module
                    .dynamic_ifuncs
                    .iter()
                    .map(|symbol| symbol.name.clone())
                    .collect();
            }
        }
    }
    let mut found = Vec::new();
    for name in apis {
        let Some((_, rva)) = module
            .symbol_relocations
            .iter()
            .find(|(reloc, _)| reloc == name)
        else {
            continue;
        };
        let slot = image.base + rva;
        let Ok(raw) = process.read_absolute(slot, 8) else {
            continue;
        };
        let value = u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]));
        let (where_, region) = classify(value, &entries, image.base);
        found.push(TimeApi {
            name: (*name).to_string(),
            got_slot: slot,
            value,
            where_,
            region,
            is_ifunc: ifunc_names.contains(*name),
        });
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(TimeProbe {
        pid: process.pid(),
        main_image: image.path.clone(),
        image_base: image.base,
        vdso,
        apis: found,
    })
}

/// `/proc/<pid>/exe` 的 readlink 对已 unlink 的映像带 ` (deleted)`；磁盘文件名没有这一段。
fn strip_deleted(path: &str) -> &str {
    path.strip_suffix(" (deleted)").unwrap_or(path)
}

/// 值落在哪张映射里。
fn classify(value: u64, entries: &[crate::MapEntry], image_base: u64) -> (&'static str, String) {
    let Some(entry) = entries
        .iter()
        .find(|entry| entry.start <= value && value < entry.end)
    else {
        return ("unmapped", String::new());
    };
    if entry.path == "[vdso]" {
        return ("vdso", "[vdso]".to_string());
    }
    if entry.start <= image_base && image_base < entry.end {
        return ("main", entry.path.clone());
    }
    if entry.path.contains("libc") {
        return ("libc", entry.path.clone());
    }
    ("other", entry.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个会一直跑的子进程，Drop 时杀掉并回收；stdio 接 null。
    struct Spawned(std::process::Child);

    impl Drop for Spawned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    impl Spawned {
        fn new(program: &str, args: &[&str]) -> Self {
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

    /// `/bin/sleep` 只导入 `nanosleep`：它的 GOT 槽此刻指向 libc 的实现，不在 vDSO，
    /// 也不是 IFUNC；`[vdso]` 在场；没导入的 API 不出现在结果里。
    ///
    /// mutate: M2 (the GOT slot is not read) / M3 (unimported APIs are listed).
    #[test]
    fn a_sleep_process_resolves_nanosleep_into_libc() {
        let child = Spawned::new("/bin/sleep", &["20"]);
        let process = TargetProcess::open(child.pid()).expect("open sleep");
        let probe = time_probe(&process, DEFAULT_TIME_APIS).expect("probe");
        assert!(probe.main_image.ends_with("/sleep"), "{}", probe.main_image);
        assert!(probe.vdso.is_some(), "[vdso] is mapped on this kernel");
        let names: Vec<&str> = probe.apis.iter().map(|api| api.name.as_str()).collect();
        assert_eq!(names, vec!["nanosleep"], "sleep imports only nanosleep");
        let nanosleep = &probe.apis[0];
        assert_eq!(nanosleep.where_, "libc");
        assert!(nanosleep.region.ends_with("libc.so.6"));
        assert!(!nanosleep.is_ifunc, "nanosleep is an ordinary function");
        assert_ne!(nanosleep.value, 0);
        // The slot address is the one `readelf -r` names for this image, rebased.
        assert_eq!(nanosleep.got_slot, probe.image_base + 0xa098);
    }

    /// 一个用 `time`/`gettimeofday` 的目标：两者在 glibc 里都是 `STT_GNU_IFUNC`。
    /// 侦察必须把这一点说出来——值可能是 resolver，钩它不如钩实现。
    ///
    /// mutate: M4 (IFUNC is never reported).
    #[test]
    fn an_ifunc_time_api_is_marked() {
        let python = which("python3").or_else(|| which("python"));
        let Some(python) = python else {
            eprintln!("skip: no python to drive an IFUNC-using target");
            return;
        };
        let child = Spawned::new(&python, &["-c", "import time; time.time(); time.sleep(60)"]);
        let process = TargetProcess::open(child.pid()).expect("open python");
        let probe = time_probe(&process, DEFAULT_TIME_APIS).expect("probe");
        let marked: Vec<&str> = probe
            .apis
            .iter()
            .filter(|api| api.is_ifunc)
            .map(|api| api.name.as_str())
            .collect();
        assert!(
            !marked.is_empty(),
            "python calls at least one IFUNC time API: {:?}",
            probe.apis
        );
        for api in &probe.apis {
            eprintln!(
                "  {} -> {:#x} {} {} ifunc={}",
                api.name, api.value, api.where_, api.region, api.is_ifunc
            );
        }
    }

    /// 目标没导入的时间 API 不出现，而不是以 0 槽充数。
    ///
    /// mutate: M3 (unimported APIs are listed).
    #[test]
    fn only_imported_apis_are_reported() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let probe = time_probe(&process, DEFAULT_TIME_APIS).expect("probe");
        assert!(probe.apis.iter().all(|api| api.value != 0));
        let count = probe.apis.len();
        let empty = time_probe(&process, &[]).expect("probe");
        assert!(empty.apis.is_empty());
        let _ = count;
    }

    fn which(program: &str) -> Option<String> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(program))
                .find(|candidate| candidate.is_file())
                .map(|path| path.to_string_lossy().into_owned())
        })
    }

    /// Python 的 `time` 走 **vDSO**，不走 libc：侦察表把它如实说出来。这正是侦察
    /// 存在的理由——钩 libc 的 `time` 对这个进程根本不经过。
    ///
    /// mutate: M5 (vdso is never reported).
    #[test]
    fn a_vdso_backed_api_is_named_as_such() {
        let python = which("python3").or_else(|| which("python"));
        let Some(python) = python else {
            eprintln!("skip: no python to drive a vDSO-using target");
            return;
        };
        let child = Spawned::new(&python, &["-c", "import time; time.time(); time.sleep(60)"]);
        let process = TargetProcess::open(child.pid()).expect("open python");
        let probe = time_probe(&process, &["time"]).expect("probe");
        let time = probe
            .apis
            .iter()
            .find(|api| api.name == "time")
            .expect("python imports time");
        assert_eq!(time.where_, "vdso", "{time:?}");
        let (start, end) = probe.vdso.expect("[vdso] is mapped");
        assert!(
            start <= time.value && time.value < end,
            "the slot points inside [vdso]: {time:#x?} vs {start:#x}-{end:#x}"
        );
    }
}
