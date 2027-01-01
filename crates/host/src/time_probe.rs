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
    "sleep",
    "select",
    "pselect",
    "poll",
    "ppoll",
    "clock_getres",
    "epoll_wait",
    "epoll_pwait",
    "epoll_pwait2",
    "alarm",
    "setitimer",
    "getitimer",
    "sigtimedwait",
    "timer_create",
    "timer_settime",
    "timer_gettime",
    "timer_getoverrun",
    "timer_delete",
    "sem_timedwait",
    "sem_clockwait",
];

/// 一个导入的时间 API 在目标进程里的现状。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeApi {
    /// 导入的符号名。
    pub name: String,
    /// 该导入所在模块里的 GOT 槽（绝对地址）——`time_probe` 为主映像，
    /// `time_census` 为任一被普查的模块。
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

/// 对目标进程做时间 API 侦察（只读）。
///
/// 列出目标**主映像**导入的每个时间 API（`apis` 给出名字；缺省用 [`DEFAULT_TIME_APIS`]），
/// 它的 GOT 槽此刻指向哪里，以及 `[vdso]` 是否在场。
///
/// # Errors
/// 读 maps / 主映像 / 内存失败，或主映像不是 ELF。
pub fn time_probe(process: &TargetProcess, apis: &[&str]) -> Result<TimeProbe, HostError> {
    let image = crate::live_elf::live_main_elf(process)?;
    // The relocation table is read out of the live process, not off disk: a
    // running image whose file was unlinked or replaced must still report the
    // table it was loaded with, not whatever replaced it.
    let (bytes, bias) = image.file_image(process)?;
    let info = kotama_image::dynamic_info(&bytes, bias)
        .map_err(|error| HostError::Inject(format!("{} does not parse: {error}", image.path)))?;
    let maps = process.maps_text()?;
    let entries = crate::parse_maps(&maps);
    let vdso = crate::vdso_range(&entries);
    // Which mapped library is "libc" for this image: the one its DT_NEEDED names,
    // located in maps. Substring matching on a path would mistake an LD_PRELOAD
    // shim named `libcusttime.so` for it — and that shim exports nanosleep too.

    // Pick the libc dependency by name, not "first library that maps": libm is a
    // separate library with its own (different) IFUNC table.
    let libc_path: Option<String> = info
        .needed
        .iter()
        .filter(|library| library.starts_with("libc."))
        .find_map(|library| {
            entries
                .iter()
                .find(|entry| crate::exports::same_module_name(&entry.path, library))
                .map(|entry| entry.path.clone())
        });
    // IFUNC is a property of the *library* that defines the symbol, not of the
    // importing image: the main image only names the import. Read that library
    // out of the live process too — a replaced or unlinked libc would otherwise
    // turn every ifunc flag silently false.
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
    let mut found = Vec::new();
    for name in apis {
        // A name can appear in several relocations (a GLOB_DAT in .got and a data
        // relocation elsewhere); the GOT slot is the one the loader resolves, and
        // it is the last one in table order (JMPREL follows RELA).
        let Some((_, rva)) = info
            .symbol_relocations
            .iter()
            .rev()
            .find(|(reloc, _)| reloc == name)
        else {
            continue;
        };
        let slot = image.base + rva;
        let width = slot_width(image.container);
        let raw = process
            .read_absolute(slot, width)
            .map_err(|error| slot_unreadable(error, name, slot, process.pid()))?;
        let value = decode_slot(&raw);
        let (where_, region) = classify(value, &entries, &image.path, libc_path.as_deref());
        // A lazy binding slot still holds the address of the PLT tail (the
        // `push imm32; jmp plt0` that asks the loader to resolve it), which
        // lies in the main image. Recognise that tail so a caller can tell an
        // unresolved import from a symbol the executable really defines.
        let where_ = if where_ == "main"
            && image.arch == kotama_image::Arch::X86_64
            && is_lazy_plt_stub(process, value)
        {
            "plt-stub"
        } else {
            where_
        };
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

/// 读槽失败的错误：点名 API、槽位、pid——目标在读 maps 之后退出或收回访问时，
/// 一份空的报告看起来会像「没导入」。
///
/// 没有变异钉这条行为（理由见 `an_unreadable_slot_names_the_api_and_the_slot`）。
fn slot_unreadable(error: HostError, name: &str, slot: u64, pid: i32) -> HostError {
    HostError::Proc(format!(
        "cannot read the GOT slot of {name} at {slot:#x} in pid {pid}: {error}"
    ))
}

/// 一个 GOT 槽的字节宽度：ELF32 槽是 4 字节，其它（ELF64）是 8。
///
/// `time_probe` 与 `time_census` 同一份：按 8 读一个 4 字节槽会把相邻槽拼进值里。
///
/// mutate: M14 (the width is always 8 bytes).
pub(crate) fn slot_width(container: kotama_image::Container) -> usize {
    if container == kotama_image::Container::Elf32 {
        4
    } else {
        8
    }
}

/// 把 GOT 槽的原始字节解成地址：4 字节（ELF32）按低 32 位，8 字节整体读。
///
/// mutate: M9 (the slot is always read as 8 bytes).
pub(crate) fn decode_slot(raw: &[u8]) -> u64 {
    if raw.len() == 4 {
        u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    } else {
        u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
    }
}

/// A lazy PLT stub leaves the `push imm32; jmp rel32` sequence as its slot's
/// initial value: the PLT entry's first `jmp *slot` is before it (plain
/// x86-64) or `value` itself is the IBT entry starting with `endbr64` before
/// the push. The optional `bnd` and IBT prefixes are recognised.
///
/// This is an opcode-shape heuristic: it does not decode the `jmp rel32` target
/// and does not prove the entry is a PLT stub. A function in the module's own
/// image (the main image for `time_probe`, the library for `time_census`) that
/// happens to start with `push imm32; jmp rel32` would be classified as lazy.
fn lazy_plt_stub_bytes(bytes: &[u8]) -> bool {
    let mut index = 0;
    if bytes.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        index = 4;
    }
    if bytes.get(index) == Some(&0xf2) {
        index += 1;
    }
    bytes.len() >= index + 10
        && bytes.get(index) == Some(&0x68)
        && bytes.get(index + 5) == Some(&0xe9)
}

/// Read the bytes a lazy slot can point at and classify the PLT tail. A read
/// failure is "not a known lazy stub", never a panic; the caller keeps its
/// existing `where_` (a failed read cannot turn an `unmapped` target into one).
pub(crate) fn is_lazy_plt_stub(process: &TargetProcess, value: u64) -> bool {
    process
        .read_absolute(value, 16)
        .map(|bytes| lazy_plt_stub_bytes(&bytes))
        .unwrap_or(false)
}

/// 值落在哪张映射里。
///
/// `main_path` 是主映像的路径——它的**任何**映射都算 `main`（separate-code 下 PLT 桩在
/// 可执行段，不在载有映像基址的只读段）。`libc_path` 是主映像依赖的那份 libc 的路径，
/// 按路径而不是子串比对：`LD_PRELOAD` 一个叫 `libcusttime.so` 的库同样导出 `nanosleep`。
pub(crate) fn classify(
    value: u64,
    entries: &[crate::MapEntry],
    main_path: &str,
    libc_path: Option<&str>,
) -> (&'static str, String) {
    let Some(entry) = entries
        .iter()
        .find(|entry| entry.start <= value && value < entry.end)
    else {
        return ("unmapped", String::new());
    };
    if entry.path == "[vdso]" {
        return ("vdso", "[vdso]".to_string());
    }
    if entry.path == main_path {
        return ("main", entry.path.clone());
    }
    if libc_path == Some(entry.path.as_str()) {
        return ("libc", entry.path.clone());
    }
    ("other", entry.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::test_support::Spawned;

    /// 自编靶子只导入 `nanosleep`：它的 GOT 槽此刻指向 libc 的实现，不在 vDSO，
    /// 也不是 IFUNC；`[vdso]` 在场；没导入的 API 不出现在结果里。
    ///
    /// mutate: M2 (the GOT slot is not read) / M3 (unimported APIs are listed).
    #[test]
    fn a_nanosleeper_process_resolves_nanosleep_into_libc() {
        let Some(child) = Spawned::nanosleeper() else {
            eprintln!("skip: no cc to build the nanosleeper probe");
            return;
        };
        let process = TargetProcess::open(child.pid()).expect("open sleep");
        let probe = time_probe(&process, DEFAULT_TIME_APIS).expect("probe");
        assert!(
            probe.main_image.ends_with("/nanosleeper"),
            "{}",
            probe.main_image
        );
        assert!(probe.vdso.is_some(), "[vdso] is mapped on this kernel");
        let names: Vec<&str> = probe.apis.iter().map(|api| api.name.as_str()).collect();
        assert_eq!(names, vec!["nanosleep"], "the probe imports only nanosleep");
        let nanosleep = &probe.apis[0];
        assert_eq!(nanosleep.where_, "libc");
        assert!(nanosleep.region.ends_with("libc.so.6"));
        assert!(!nanosleep.is_ifunc, "nanosleep is an ordinary function");
        assert_ne!(nanosleep.value, 0);
        // The slot is the image's own relocation for nanosleep, rebased - not a
        // constant baked from any host's binary.
        let on_disk = kotama_image::LoadedModule::parse(
            &std::fs::read(format!("/proc/{}/exe", child.pid())).expect("the probe is on disk"),
        )
        .expect("the probe parses");
        let (_, rva) = on_disk
            .symbol_relocations
            .iter()
            .find(|(name, _)| name == "nanosleep")
            .expect("the probe imports nanosleep");
        assert_eq!(nanosleep.got_slot, probe.image_base + rva);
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

    /// 懒绑定槽指向 PLT 尾部的 `push imm32; jmp rel32`，不是实现入口；主映像里
    /// 自带的函数序言不能被误认成 PLT 桩。
    ///
    /// mutate: lazy-stub-not-recognised (the slot stays classified as main).
    #[test]
    fn a_lazy_plt_tail_is_recognised_and_a_function_prologue_is_not() {
        let plain = [0x68, 0, 0, 0, 0, 0xe9, 0xde, 0xff, 0xff, 0xff];
        assert!(lazy_plt_stub_bytes(&plain));
        let bnd = [0xf2, 0x68, 0, 0, 0, 0, 0xe9, 0xde, 0xff, 0xff, 0xff];
        assert!(lazy_plt_stub_bytes(&bnd));
        let ibt = [
            0xf3, 0x0f, 0x1e, 0xfa, 0x68, 0, 0, 0, 0, 0xe9, 0xde, 0xff, 0xff, 0xff, 0x66, 0x90,
        ];
        assert!(lazy_plt_stub_bytes(&ibt));
        let prologue = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10];
        assert!(!lazy_plt_stub_bytes(&prologue));
        let truncated = [0x68, 0, 0, 0, 0, 0xe9];
        assert!(!lazy_plt_stub_bytes(&truncated));
        let no_jump = [0x68, 0, 0, 0, 0, 0x90, 0, 0, 0, 0];
        assert!(
            !lazy_plt_stub_bytes(&no_jump),
            "push without a jmp is not a lazy stub"
        );
    }

    /// 真懒绑定目标：槽里的值指向 PLT 桩，不是主映像实现；侦察必须报 `plt-stub`
    ///（与 `speed` 的安装器使用同一分类）。
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_lazy_time_import_is_classified_as_its_plt_stub() {
        let Some(child) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(child.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3, "all three clock imports are reported");
        for api in &probe.apis {
            assert_eq!(
                api.where_, "plt-stub",
                "{} should be reported as its PLT stub: {api:?}",
                api.name
            );
        }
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

    /// 32 位目标的 GOT 槽是 4 字节：按 8 字节读会把相邻槽拼进来，得到一个不在任何
    /// 映射里的值。没有 `zig`/multilib 就按名跳过。
    ///
    /// mutate: M9 (the slot is always read as 8 bytes).
    #[test]
    fn a_32_bit_target_reads_a_four_byte_slot() {
        let zig = std::env::var_os("KOTAMA_ZIG")
            .map(std::path::PathBuf::from)
            .or_else(|| which("zig").map(std::path::PathBuf::from));
        let Some(zig) = zig else {
            eprintln!("skip: no zig to build a 32-bit target");
            return;
        };
        let dir = std::env::temp_dir().join(format!("kotama-tp32-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("clocker.c");
        let binary = dir.join("clocker32");
        std::fs::write(
            &source,
            b"#include <stdio.h>\n#include <time.h>\n#include <unistd.h>\nint main(void){struct timespec t;for(;;){clock_gettime(CLOCK_MONOTONIC,&t);nanosleep(&t,0);printf(\"%ld\\n\",(long)t.tv_sec);fflush(stdout);}}",
        )
        .unwrap();
        let built = std::process::Command::new(&zig)
            .args(["cc", "-target", "x86-linux-gnu", "-O0", "-o"])
            .arg(&binary)
            .arg(&source)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .is_some_and(|out| out.status.success());
        if !built {
            let _ = std::fs::remove_dir_all(&dir);
            if std::env::var_os("KOTAMA_ZIG").is_some() {
                panic!("KOTAMA_ZIG is set but the 32-bit probe did not build");
            }
            eprintln!("skip: no zig to build a 32-bit target");
            return;
        }
        let child = Spawned::new(binary.to_str().unwrap(), &[]);
        let process = TargetProcess::open(child.pid()).expect("open clocker32");
        let probe = time_probe(&process, &["clock_gettime", "nanosleep"]).expect("probe");
        let _ = std::fs::remove_dir_all(&dir);
        // Both imports must be reported: an i386 image's PLT table is REL, not
        // RELA, and a wrong entry size there reads zero entries — which looks
        // exactly like "imports nothing".
        let names: Vec<&str> = probe.apis.iter().map(|api| api.name.as_str()).collect();
        assert_eq!(names, vec!["clock_gettime", "nanosleep"], "{probe:?}");
        for api in &probe.apis {
            assert_ne!(
                api.where_, "unmapped",
                "a 4-byte slot must resolve into a real mapping: {api:?}"
            );
        }
    }

    /// 运行中被替换的映像仍报**它装载时**的重定位表，而不是替换后那份的：主映像
    /// 字节从目标内存重组，不读磁盘。
    ///
    /// mutate: M10 (the relocation table is read from disk).
    #[test]
    fn a_replaced_image_reports_the_table_it_was_loaded_with() {
        let dir = std::env::temp_dir().join(format!("kotama-tp-replaced-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("clocker.c");
        let binary = dir.join("clocker");
        std::fs::write(
            &source,
            b"#include <time.h>\n#include <unistd.h>\nint main(void){struct timespec t;for(;;){clock_gettime(CLOCK_MONOTONIC,&t);pause();}return 0;}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the replaced-image probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let child = Spawned::new(binary.to_str().unwrap(), &[]);
        let process = TargetProcess::open(child.pid()).expect("open clocker");
        // Replace the file with one that does not import clock_gettime at all.
        let other = dir.join("other");
        std::fs::write(
            dir.join("other.c"),
            b"#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        )
        .unwrap();
        // The compiler was there for the first build; a second that fails is a
        // failing fixture, not a skip.
        crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            other.as_os_str(),
            dir.join("other.c").as_os_str(),
        ])
        .expect("cc was present for the replaced-image probe");
        std::fs::rename(&other, &binary).expect("rename over the running image");
        let probe = time_probe(&process, &["clock_gettime"]).expect("probe");
        let _ = std::fs::remove_dir_all(&dir);
        let clock = probe
            .apis
            .first()
            .expect("the loaded image imported clock_gettime");
        assert_ne!(clock.where_, "unmapped", "{clock:?}");
        assert_ne!(clock.value, 0);
    }

    /// 目标在读 maps 之后、读槽之前退出：报错，而不是一份看起来像「没导入」的空表。
    ///
    /// 没有变异钉这条：把读失败改回静默跳过后，死进程在 `live_main_elf` 就先报错，
    /// 测试照样红——等价变异。
    #[test]
    fn a_target_that_exits_mid_probe_is_an_error() {
        // Open the handle while it lives, then let it die: the probe starts from
        // the handle and must fail when the maps/slot are gone.
        let Some(child) = Spawned::nanosleeper() else {
            eprintln!("skip: no cc to build the nanosleeper probe");
            return;
        };
        let process = TargetProcess::open(child.pid()).expect("open");
        let mut child = child;
        let _ = child.child.kill();
        let _ = child.child.wait();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let outcome = time_probe(&process, &["nanosleep"]);
        assert!(
            outcome.is_err(),
            "a dead target must not produce a report: {outcome:?}"
        );
    }
    /// 槽宽随容器：ELF32 槽 4 字节、ELF64 槽 8 字节。
    ///
    /// mutate: M14 (the width is always 8 bytes).
    #[test]
    fn the_slot_width_follows_the_container() {
        assert_eq!(slot_width(kotama_image::Container::Elf32), 4);
        assert_eq!(slot_width(kotama_image::Container::Elf64), 8);
    }

    /// 4 字节槽只取低 32 位：按 8 字节读会把相邻槽拼进来。
    ///
    /// mutate: M9 (the slot is always read as 8 bytes).
    #[test]
    fn a_four_byte_slot_decodes_its_own_32_bits() {
        assert_eq!(decode_slot(&[0x10, 0x27, 0x00, 0x00]), 0x2710);
        assert_eq!(
            decode_slot(&[0x10, 0x27, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f]),
            0x7fffffff00002710
        );
    }

    /// `classify` 按路径归属：主映像自身的任何映射（含可执行段里的 PLT 桩）是 `main`；
    /// libc 只认主映像依赖的那一份，`libcusttime.so` 这类同名前缀的库不算。
    ///
    /// mutate: M12 (main is only the mapping carrying the base) /
    /// M13 (libc is a substring match on the path).
    #[test]
    fn classify_owns_the_main_image_and_names_libc_by_path() {
        let entry = |start: u64, end: u64, path: &str| crate::MapEntry {
            start,
            end,
            readable: true,
            writable: false,
            executable: false,
            offset: 0,
            path: path.to_string(),
        };
        let entries = vec![
            entry(0x1000, 0x2000, "/bin/prog"),
            entry(0x2000, 0x3000, "/bin/prog"), // executable segment
            entry(0x9000, 0xa000, "/lib/libc.so.6"),
            entry(0xb000, 0xc000, "/lib/libcusttime.so"),
        ];
        let libc = Some("/lib/libc.so.6");
        assert_eq!(classify(0x2500, &entries, "/bin/prog", libc).0, "main");
        assert_eq!(classify(0x9500, &entries, "/bin/prog", libc).0, "libc");
        let (where_, region) = classify(0xb500, &entries, "/bin/prog", libc);
        assert_eq!((where_, region.as_str()), ("other", "/lib/libcusttime.so"));
    }

    /// 读槽失败的错误点名 API 与槽位。
    ///
    /// **没有变异钉这条行为**：`/proc/<pid>/mem` 读不受目标页保护约束（`PROT_NONE`
    /// 也能读），活体上造不出「进程活着、槽读不到」的样本；把 `map_err` 改回
    /// `let Ok(raw) = … else { continue; }` 可编译且现有测试不红——如实记为缺口。
    #[test]
    fn an_unreadable_slot_names_the_api_and_the_slot() {
        let error = slot_unreadable(HostError::Proc("io error".into()), "nanosleep", 0x1234, 42);
        let text = error.to_string();
        assert!(
            text.contains("nanosleep") && text.contains("0x1234") && text.contains("42"),
            "{text}"
        );
    }

    /// 目标 `munmap` 掉自己 GOT 槽所在的页：`/proc/<pid>/mem` 对它读是 EIO（与
    /// `PROT_NONE` 不同，那个照读）。读失败必须报错——静默的空报告看起来像
    /// 「没导入」。这一页同时载着 `.dynamic` 的尾部，所以实际失败的是 `file_image`；
    /// 两条读路径共用同一判据，任一失败都不该产出报告。**没有变异钉这条**：把槽读取
    /// 的 `map_err(…)?` 换成可编译的 `let Ok(raw) = … else { continue; };`，现有测试
    /// 照过（这一页被 munmap 后先失败的是 `file_image`，不是槽读取那行）。
    #[test]
    fn an_unmapped_slot_page_is_an_error_not_a_skip() {
        let dir = std::env::temp_dir().join(format!("kotama-tp-unmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("clocker.c");
        let binary = dir.join("clocker");
        std::fs::write(
            &source,
            b"#include <sys/mman.h>\n#include <time.h>\n#include <unistd.h>\nint main(void){struct timespec t;munmap((void*)0x404000,0x1000);for(;;){}return 0;}\n",
        )
        .unwrap();
        let built = crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-no-pie"),
            std::ffi::OsStr::new("-o"),
            (binary).as_os_str(),
            (source).as_os_str(),
        ]);
        if built.is_none() {
            eprintln!("skip: no cc to build the unmap probe");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        let child = Spawned::new(binary.to_str().unwrap(), &[]);
        let process = TargetProcess::open(child.pid()).expect("open clocker");
        let outcome = time_probe(&process, &["clock_gettime"]);
        let _ = std::fs::remove_dir_all(&dir);
        let error = outcome.expect_err("the slot page is unmapped");
        assert!(error.to_string().contains("Input/output error"), "{error}");
    }
}
