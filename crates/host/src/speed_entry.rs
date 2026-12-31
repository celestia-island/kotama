//! Implementation-level clock entry hooks (Linux x86_64, K4 slice 4): replace the
//! entry of the vDSO and libc time functions with replacement jumps to payload
//! bodies, using the stopped-target writer from crate::patch.
//!
//! The GOT installer in crate::speed only redirects the main image's import slots;
//! other DSOs, libc-internal direct calls and the vDSO-resolved IFUNC targets keep
//! calling their own implementations. This module patches the implementation
//! entries themselves:
//!
//! - vDSO entries (__vdso_clock_gettime, __vdso_gettimeofday, __vdso_time,
//!   __vdso_clock_getres) with bodies that speak the vDSO ABI: 0 or a negative
//!   errno in the return for the three int-returning ones, time_t for
//!   __vdso_time (-1 when the clock cannot be read); errno is never touched;
//! - libc exported entries (clock_gettime, nanosleep, usleep, sleep,
//!   clock_nanosleep, clock_getres) with the existing libc-ABI bodies (-1 and
//!   errno on failure, clock_nanosleep returns the errno value).
//!
//! The libc IFUNC symbols time and gettimeofday are deliberately not patched:
//! their dynsym address is a resolver, not the implementation. Their resolved
//! implementations live in the vDSO and are covered by the vDSO entries.
//!
//! Every entry is planned with kotama_scan::install::plan_replace, then all writes
//! (relays first, then the entry jumps) go through crate::patch::patch_stopped in
//! one stopped-target pass; ScaleClock is sent only after the writes landed, and
//! a refused ScaleClock rolls the entry jumps back through the same writer (relay
//! pages stay mapped). In the real layout the payload library sits in the mmap
//! area while [vdso] sits near the stack, several hundred GiB apart, so the vDSO
//! entries always go through a relay page from the payload's AllocExec request;
//! the libc entries are usually within rel32 of the payload. Removal plans the
//! reverse writes through the same stopped writer and checks pid and boot token
//! first.

#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

use kotama_image::{Arch, Container};
use kotama_proto::{Capability, Handshake};
use kotama_scan::install::{jump_bytes, plan_replace, InstallError, ReplaceInstall};

use crate::control::Session;
use crate::exports;
use crate::live_elf::live_main_elf;
use crate::patch::{patch_stopped, PatchWrite};
use crate::wire;
use crate::HostError;

/// vDSO entry symbol and the payload body that replaces it. The body speaks the
/// vDSO ABI (0 or a negative errno, time_t for __vdso_time; errno untouched), not
/// the libc ABI.
pub const VDSO_HOOKS: &[(&str, &str)] = &[
    ("__vdso_clock_gettime", "scale-vdso-clock-gettime"),
    ("__vdso_gettimeofday", "scale-vdso-gettimeofday"),
    ("__vdso_time", "scale-vdso-time"),
    ("__vdso_clock_getres", "scale-vdso-clock-getres"),
];

/// libc exported function name and the payload body that replaces it. time and
/// gettimeofday are IFUNC resolvers in glibc and are left to the vDSO entries.
pub const LIBC_HOOKS: &[(&str, &str)] = &[
    ("clock_gettime", "scale-clock-gettime"),
    ("nanosleep", "scale-nanosleep"),
    ("usleep", "scale-usleep"),
    ("sleep", "scale-sleep"),
    ("clock_nanosleep", "scale-clock-nanosleep"),
    ("clock_getres", "scale-clock-getres"),
];

/// Which implementation entries an install covers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryScope {
    /// Only the four vDSO entries.
    Vdso,
    /// Only the six libc exported entries.
    Libc,
    /// Both the vDSO and the libc entries.
    Both,
}

/// One installed entry hook, in install order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledEntryHook {
    /// Function symbol that was replaced (for example __vdso_time or usleep).
    pub api: String,
    /// Absolute entry address in the target.
    pub entry: u64,
    /// Resolved payload hook body entry.
    pub body: u64,
    /// Relay page when the body was out of rel32 reach, else absent.
    pub relay: Option<u64>,
    /// The bytes the entry held before the install (the overwrite prefix).
    pub previous: Vec<u8>,
    /// Module path, or vdso for the vDSO entries.
    pub module: String,
}

/// Product of install_clock_speed_entries: installed hooks and what removal needs.
///
/// Dropping this value does not restore the entries; call
/// remove_clock_speed_entries with the same session.
#[must_use = "dropping leaves installed clock entry hooks in the target; call remove_clock_speed_entries"]
#[derive(Debug)]
pub struct InstalledEntryHooks {
    hooks: Vec<InstalledEntryHook>,
    restores: Vec<EntryRestore>,
    factor: f64,
    pid: i32,
    boot_token: String,
}

impl InstalledEntryHooks {
    /// Installed entry hooks, in install order.
    #[must_use]
    pub fn hooks(&self) -> &[InstalledEntryHook] {
        &self.hooks
    }

    /// The factor sent with the install.
    #[must_use]
    pub fn factor(&self) -> f64 {
        self.factor
    }

    /// The target pid the hooks belong to.
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.pid
    }
}

#[derive(Debug)]
struct EntryRestore {
    address: u64,
    installed: Vec<u8>,
    original: Vec<u8>,
}

struct EntryTarget {
    api: String,
    body_name: &'static str,
    entry: u64,
    module: String,
    vdso: bool,
}

struct Resolution {
    targets: Vec<EntryTarget>,
    vdso_entries: Vec<u64>,
    libc_entries: Vec<u64>,
}

fn check_target_elf(arch: Arch, container: Container, path: &str) -> Result<(), HostError> {
    // mutate: M5 (the container check is dropped) / M14 (the architecture check is dropped)
    if arch == Arch::X86_64 && container == Container::Elf64 {
        Ok(())
    } else {
        Err(HostError::Proc(format!(
            "clock-speed entry hooks need a 64-bit x86_64 ELF target, got {arch:?} {container:?} ({path})"
        )))
    }
}

fn plan_entry(
    code: &[u8],
    entries: &[u64],
    entry: u64,
    hook: u64,
    mut allocate: impl FnMut(u64) -> Result<u64, HostError>,
) -> Result<ReplaceInstall, HostError> {
    let relative: Vec<u64> = entries
        .iter()
        .copied()
        .filter(|&other| other > entry)
        .map(|other| other - entry)
        .collect();
    let plan_error = |error: InstallError| {
        HostError::Inject(format!(
            "planning the entry hook at {entry:#x} to {hook:#x}: {error}"
        ))
    };
    // Near or far is decided on the body itself rather than probed with a plan
    // against address zero: an entry in the low 2 GiB would otherwise plan a
    // relay at zero and be refused for that instead of getting a real page.
    let relay_page = match jump_bytes(entry, hook) {
        Ok(_) => 0,
        Err(InstallError::OutOfRange) => {
            // The prefix is validated before the payload is asked for a page: a
            // refused entry must not leave a relay page behind (AllocExec has no
            // unmap). Any address within rel32 plans the same prefix.
            if let Err(error) =
                plan_replace(code, &relative, entry, hook, entry.wrapping_add(0x1000))
            {
                return Err(plan_error(error));
            }
            // mutate: M9 (a far hook gets no relay page and is refused for a zero relay)
            let relay_page = allocate(entry)?;
            if relay_page == 0 {
                return Err(HostError::Inject(format!(
                    "allocating a relay page near {entry:#x} returned zero"
                )));
            }
            relay_page
        }
        Err(error) => return Err(plan_error(error)),
    };
    plan_replace(code, &relative, entry, hook, relay_page).map_err(plan_error)
}

/// Whether `entry` already jumps to `body`, directly or through one of this
/// installer's relays (`jmp [rip+0]` followed by the absolute body). A jump to
/// anything else is not ours and is not refused; `read` supplies the bytes at the
/// jump's landing address (an unreadable landing is not ours either).
fn entry_jumps_to_body(
    entry: u64,
    code: &[u8],
    body: u64,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>, HostError>,
) -> Result<bool, HostError> {
    let Some(first) = code.first() else {
        return Ok(false);
    };
    if *first != 0xE9 || code.len() < 5 {
        return Ok(false);
    }
    let displacement = i32::from_le_bytes(code[1..5].try_into().expect("four bytes")) as i64;
    let landed = i128::from(entry) + 5 + i128::from(displacement);
    if landed == i128::from(body) {
        return Ok(true);
    }
    let Ok(landed) = u64::try_from(landed) else {
        return Ok(false);
    };
    let Ok(relay) = read(landed, 14) else {
        return Ok(false);
    };
    Ok(relay.len() == 14
        && relay[..6] == [0xff, 0x25, 0, 0, 0, 0]
        && u64::from_le_bytes(relay[6..14].try_into().expect("eight bytes")) == body)
}

fn resolve_entry_targets(
    process: &crate::TargetProcess,
    scope: EntryScope,
) -> Result<Resolution, HostError> {
    let mut resolution = Resolution {
        targets: Vec::new(),
        vdso_entries: Vec::new(),
        libc_entries: Vec::new(),
    };
    // mutate: M6 (the Vdso scope selects no vDSO entries)
    let want_vdso = matches!(scope, EntryScope::Vdso | EntryScope::Both);
    if want_vdso {
        let image = crate::vdso::vdso_symbols(process)?.ok_or_else(|| {
            HostError::Proc(format!(
                "target pid {} has no vDSO mapping; refusing implementation entry hooks",
                process.pid()
            ))
        })?;
        resolution.vdso_entries = image
            .symbols
            .iter()
            .filter(|symbol| symbol.is_function)
            .map(|symbol| symbol.address)
            .collect();
        resolution.vdso_entries.sort_unstable();
        resolution.vdso_entries.dedup();
        for (api, body_name) in VDSO_HOOKS {
            let mut addresses: Vec<u64> = image
                .symbols
                .iter()
                .filter(|symbol| symbol.is_function && symbol.name == *api)
                .map(|symbol| symbol.address)
                .collect();
            addresses.sort_unstable();
            addresses.dedup();
            let Some(entry) = addresses.first().copied() else {
                return Err(HostError::Proc(format!(
                    "vDSO of pid {} does not export {api} as a function",
                    process.pid()
                )));
            };
            if addresses.len() != 1 {
                return Err(HostError::Proc(format!(
                    "vDSO of pid {} exports {api} at {} addresses; refusing an ambiguous entry",
                    process.pid(),
                    addresses.len()
                )));
            }
            resolution.targets.push(EntryTarget {
                api: (*api).to_string(),
                body_name,
                entry,
                module: "vdso".to_string(),
                vdso: true,
            });
        }
    }
    // mutate: M7 (the Libc scope selects no libc entries)
    let want_libc = matches!(scope, EntryScope::Libc | EntryScope::Both);
    if want_libc {
        let main = live_main_elf(process)?;
        let (bytes, bias) = main.file_image(process)?;
        let info = kotama_image::dynamic_info(&bytes, bias).map_err(|error| {
            HostError::Inject(format!(
                "main image {} of pid {} does not parse: {error}",
                main.path,
                process.pid()
            ))
        })?;
        let libc_name = info
            .needed
            .iter()
            .find(|library| library.starts_with("libc."))
            .cloned()
            .ok_or_else(|| {
                HostError::Proc(format!(
                    "target pid {} has no libc. in the main image's DT_NEEDED; implementation entry hooks need a glibc-dynamic target",
                    process.pid()
                ))
            })?;
        let mut libc_base: Option<u64> = None;
        let mut libc_path: Option<String> = None;
        let mut libc_entries: Vec<u64> = Vec::new();
        for (api, body_name) in LIBC_HOOKS {
            let resolved = resolve_libc_entry(process, &libc_name, api)?;
            let candidate = &resolved;
            match (libc_base, libc_path.as_deref()) {
                (None, None) => {
                    libc_base = Some(candidate.module_base);
                    libc_path = Some(candidate.module_path.clone());
                    libc_entries = libc_function_entries(candidate)?;
                }
                (Some(base), Some(path))
                    if base == candidate.module_base && path == candidate.module_path => {}
                _ => {
                    return Err(HostError::Proc(format!(
                        "libc symbols in pid {} resolve into more than one mapped libc image; refusing an ambiguous implementation hook",
                        process.pid()
                    )));
                }
            }
            resolution.targets.push(EntryTarget {
                api: (*api).to_string(),
                body_name,
                entry: candidate.address,
                module: candidate.module_path.clone(),
                vdso: false,
            });
        }
        resolution.libc_entries = libc_entries;
    }
    Ok(resolution)
}

/// One libc export as an entry-hook target: exactly one candidate, and not an
/// IFUNC resolver — its dynsym address selects the implementation at load time,
/// so patching it would patch the selector, never the implementation the target
/// calls (glibc's `time` and `gettimeofday` are of this kind; their resolved
/// implementations are the vDSO entries).
fn resolve_libc_entry(
    process: &crate::TargetProcess,
    libc_name: &str,
    api: &str,
) -> Result<exports::ResolvedSymbol, HostError> {
    let candidates = exports::remote_symbol_in(process, libc_name, api)?;
    if candidates.len() != 1 {
        return Err(HostError::Proc(format!(
            "libc symbol {api} in pid {} has {} candidate exports; refusing an ambiguous implementation hook",
            process.pid(),
            candidates.len()
        )));
    }
    let candidate = &candidates[0];
    // mutate: M15 (an IFUNC resolver is patched as if it were the implementation)
    if candidate.is_ifunc_resolver {
        return Err(HostError::Proc(format!(
            "libc symbol {api} in pid {} is an IFUNC resolver, not a resolved implementation; refusing to patch the resolver",
            process.pid()
        )));
    }
    Ok(candidate.clone())
}

fn libc_function_entries(candidate: &exports::ResolvedSymbol) -> Result<Vec<u64>, HostError> {
    let bytes = std::fs::read(&candidate.module_path).map_err(|error| {
        HostError::Inject(format!(
            "cannot read libc image {} for entry planning: {error}",
            candidate.module_path
        ))
    })?;
    let module = kotama_image::LoadedModule::parse(&bytes).map_err(|error| {
        HostError::Inject(format!(
            "libc image {} does not parse for entry planning: {error}",
            candidate.module_path
        ))
    })?;
    let base = candidate.module_base;
    let mut entries: Vec<u64> = Vec::new();
    for symbols in [
        &module.symbols,
        &module.dynamic_symbols,
        &module.dynamic_ifuncs,
        &module.debug_functions,
        &module.eh_frame_functions,
    ] {
        for symbol in symbols {
            if symbol.rva != 0 {
                entries.push(base.saturating_add(symbol.rva));
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    Ok(entries)
}

/// Install implementation-level clock entry hooks for factor at the selected scope.
///
/// The payload handshake must declare Hook and InstallHook; session must be a
/// write session; the target must be a 64-bit x86_64 ELF. The libc entries are
/// resolved from the libc named in the main image's DT_NEEDED list; the vDSO
/// entries from the target's in-memory vDSO symbols. All bodies are resolved
/// before any target write; every entry is planned with kotama_scan::install::
/// plan_replace (a far body allocates a relay page through AllocExec) and all
/// writes go through patch_stopped in one stopped pass. ScaleClock is sent only
/// after the writes landed; if ScaleClock fails the entry jumps are rolled back
/// through patch_stopped (relay pages stay mapped) and the scale error is
/// reported.
///
/// # Errors
/// Factor is not positive and finite; handshake lacks Hook or InstallHook; the
/// session has no write capability; the target is not a 64-bit x86_64 ELF; the
/// target lacks a vDSO, libc, or one of the expected symbols; a symbol is
/// ambiguous or an IFUNC resolver; the payload resolves an empty body; planning
/// refuses an entry (bad prefix, stranded entry, out-of-rel32 relay); the stopped
/// write is refused or fails; ScaleClock fails (rollback errors are included).
/// Installation is not idempotent: an entry already jumping to the resolved body,
/// directly or through one of this installer's relays, is refused; remove the
/// installed hooks before reinstalling. An entry hooked by a different payload is
/// overwritten like any other code (its previous bytes are recorded), so remove
/// that install first as well.
pub fn install_clock_speed_entries<S>(
    stream: &mut S,
    handshake: &Handshake,
    session: &Session,
    factor: f64,
    scope: EntryScope,
) -> Result<InstalledEntryHooks, HostError>
where
    S: std::io::Read + std::io::Write,
{
    // mutate: M1 (an invalid factor is not refused before touching the target)
    if !factor.is_finite() || factor <= 0.0 {
        return Err(HostError::Proc(format!(
            "scale-clock factor must be positive and finite, got {factor}"
        )));
    }
    // mutate: M2 (a payload without Hook is not refused before any request)
    if !handshake.supports(Capability::Hook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability hook in the handshake; refusing to install clock entry hooks it cannot support",
        ));
    }
    // mutate: M3 (a payload without InstallHook is not refused before any request)
    if !handshake.supports(Capability::InstallHook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability install-hook in the handshake; refusing to resolve hook bodies it cannot serve",
        ));
    }
    // mutate: M4 (a read-only session is not refused before touching the target)
    if !session.write_allowed() {
        return Err(HostError::CapabilityDenied(
            "clock-speed entry hooks require a write session (with_write); read-only sessions never write",
        ));
    }
    let process = session.process();
    let main = live_main_elf(process)?;
    check_target_elf(main.arch, main.container, &main.path)?;
    let resolution = resolve_entry_targets(process, scope)?;
    let mut resolved: Vec<(EntryTarget, u64)> = Vec::with_capacity(resolution.targets.len());
    for target in &resolution.targets {
        let body = wire::resolve_hook_body(stream, handshake, target.body_name)?;
        // mutate: M8 (a zero hook body is accepted instead of refused)
        if body == 0 {
            return Err(HostError::Proc(format!(
                "payload resolved an empty hook body for {}",
                target.api
            )));
        }
        resolved.push((
            EntryTarget {
                api: target.api.clone(),
                body_name: target.body_name,
                entry: target.entry,
                module: target.module.clone(),
                vdso: target.vdso,
            },
            body,
        ));
    }
    // The reinstall guard runs over every entry before any planning: an entry
    // that already jumps to its body (directly or through a relay) means the
    // hooks are still installed, and refusing first leaves no freshly
    // allocated relay page behind.
    let mut codes: Vec<Vec<u8>> = Vec::with_capacity(resolved.len());
    for (target, body) in &resolved {
        let body = *body;
        let code = process.read_absolute(target.entry, 16).map_err(|error| {
            HostError::Proc(format!(
                "read the entry of {} at {:#x}: {error}",
                target.api, target.entry
            ))
        })?;
        // mutate: M13 (an entry already jumping to its hook body is patched again)
        if entry_jumps_to_body(target.entry, &code, body, |at, len| {
            process.read_absolute(at, len)
        })? {
            return Err(HostError::Proc(format!(
                "clock entry {} at {:#x} already jumps to its hook body (directly or through its relay); remove the installed entry hooks before reinstalling",
                target.api, target.entry
            )));
        }
        codes.push(code);
    }
    let mut writes: Vec<PatchWrite> = Vec::new();
    let mut hooks: Vec<InstalledEntryHook> = Vec::new();
    let mut restores: Vec<EntryRestore> = Vec::new();
    for ((target, body), code) in resolved.into_iter().zip(codes) {
        let entries = if target.vdso {
            &resolution.vdso_entries
        } else {
            &resolution.libc_entries
        };
        let plan = plan_entry(&code, entries, target.entry, body, |near| {
            wire::alloc_exec(stream, handshake, 64, near)
        })?;
        let relay = plan.relay.as_ref().map(|relay| relay.address);
        if let Some(relay_write) = &plan.relay {
            if relay_write.address == 0 {
                return Err(HostError::Inject(format!(
                    "relay for {} has address zero",
                    target.api
                )));
            }
            writes.push(PatchWrite {
                address: relay_write.address,
                bytes: relay_write.bytes.clone(),
                expect: Some(vec![0u8; relay_write.bytes.len()]),
            });
        }
        let previous = plan.original.clone();
        let jump_bytes = plan.jump.bytes.clone();
        if previous.len() != jump_bytes.len() {
            return Err(HostError::Inject(format!(
                "planned jump for {} is {} bytes over a {}-byte prefix",
                target.api,
                jump_bytes.len(),
                previous.len()
            )));
        }
        writes.push(PatchWrite {
            address: plan.jump.address,
            bytes: jump_bytes.clone(),
            expect: Some(previous.clone()),
        });
        restores.push(EntryRestore {
            address: plan.jump.address,
            installed: jump_bytes,
            original: previous.clone(),
        });
        hooks.push(InstalledEntryHook {
            api: target.api,
            entry: target.entry,
            body,
            relay,
            previous,
            module: target.module,
        });
    }
    let pid = process.pid();
    let boot_token = process.boot_token().to_owned();
    patch_stopped(session, &writes)?;
    if let Err(error) = wire::scale_clock(stream, handshake, factor) {
        // mutate: M12 (a failed ScaleClock leaves the entry hooks installed)
        let rollback_writes: Vec<PatchWrite> = restores
            .iter()
            .rev()
            .map(|restore| PatchWrite {
                address: restore.address,
                bytes: restore.original.clone(),
                expect: Some(restore.installed.clone()),
            })
            .collect();
        return match patch_stopped(session, &rollback_writes) {
            Ok(_) => Err(error),
            Err(rollback_error) => Err(HostError::Proc(format!(
                "scale clock: {error}; rolling back the entry hooks failed: {rollback_error}"
            ))),
        };
    }
    Ok(InstalledEntryHooks {
        hooks,
        restores,
        factor,
        pid,
        boot_token,
    })
}

/// Remove the implementation entry hooks installed by install_clock_speed_entries.
///
/// The session must belong to the installed target (pid and boot token); every
/// restore goes through patch_stopped in reverse install order. Relay pages stay
/// mapped (AllocExec has no unmap) and are left untouched.
///
/// # Errors
/// The session belongs to another target; patch_stopped refuses or fails (the
/// entries are left as they were before this call when it refuses).
pub fn remove_clock_speed_entries(
    session: &Session,
    installed: &InstalledEntryHooks,
) -> Result<(), HostError> {
    let pid = session.process().pid();
    let boot_token = session.process().boot_token();
    // mutate: M10 (the pid check is dropped) / M11 (the boot token check is dropped)
    if installed.pid != pid || installed.boot_token != boot_token {
        let detail = if installed.pid != pid {
            format!("pid {} != pid {pid}", installed.pid)
        } else {
            "boot token mismatch".to_string()
        };
        return Err(HostError::Proc(format!(
            "installed clock entry hooks do not belong to this session ({detail}); refusing to restore them in another target"
        )));
    }
    let writes: Vec<PatchWrite> = installed
        .restores
        .iter()
        .rev()
        .map(|restore| PatchWrite {
            address: restore.address,
            bytes: restore.original.clone(),
            expect: Some(restore.installed.clone()),
        })
        .collect();
    patch_stopped(session, &writes).map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use kotama_proto::{Frame, Handshake, Request, Response, PROTO_VERSION};

    use super::*;
    use crate::exports;
    use crate::TargetProcess;

    type RequestObserver = Box<dyn FnMut(&Request)>;

    struct Script {
        responses: Cursor<Vec<u8>>,
        written: Vec<u8>,
        parsed_len: usize,
        on_request: Option<RequestObserver>,
    }

    impl Script {
        fn new(responses: &[Response]) -> Self {
            let mut bytes = Vec::new();
            for response in responses {
                let frame = kotama_proto::encode(&Frame::Response(response.clone()))
                    .expect("response encodes");
                let length = u32::try_from(frame.len()).expect("small response");
                bytes.extend_from_slice(&length.to_le_bytes());
                bytes.extend_from_slice(&frame);
            }
            Self {
                responses: Cursor::new(bytes),
                written: Vec::new(),
                parsed_len: 0,
                on_request: None,
            }
        }

        fn with_observer(mut self, observer: impl FnMut(&Request) + 'static) -> Self {
            self.on_request = Some(Box::new(observer));
            self
        }

        fn drain_requests(&mut self) {
            loop {
                let rest = &self.written[self.parsed_len..];
                if rest.len() < 4 {
                    return;
                }
                let length = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                if rest.len() < 4 + length {
                    return;
                }
                let frame = &rest[4..4 + length];
                let decoded = kotama_proto::decode(frame).expect("request decodes");
                self.parsed_len += 4 + length;
                if let Frame::Request(request) = decoded {
                    if let Some(observer) = self.on_request.as_mut() {
                        observer(&request);
                    }
                }
            }
        }

        fn requests(&self) -> Vec<Request> {
            let mut requests = Vec::new();
            let mut rest = self.written.as_slice();
            while !rest.is_empty() {
                assert!(rest.len() >= 4, "request has no length prefix");
                let length = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                let frame = &rest[4..4 + length];
                match kotama_proto::decode(frame).expect("request decodes") {
                    Frame::Request(request) => requests.push(request),
                    Frame::Response(_) => panic!("the host wrote a response frame"),
                }
                rest = &rest[4 + length..];
            }
            requests
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            self.drain_requests();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.responses.read(buf)
        }
    }

    fn handshake_ok() -> Handshake {
        Handshake {
            proto_version: PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: vec![
                Capability::ListModules,
                Capability::ReadMemory,
                Capability::InstallHook,
                Capability::AllocExec,
                Capability::Hook,
            ],
        }
    }

    fn request_body_names(requests: &[Request]) -> Vec<&str> {
        requests
            .iter()
            .take_while(|request| matches!(request, Request::InstallHook { .. }))
            .map(|request| match request {
                Request::InstallHook { body } => body.as_str(),
                other => panic!("expected a hook-body request, got {other:?}"),
            })
            .collect()
    }

    fn libc_entry(process: &TargetProcess, name: &str) -> u64 {
        let spec = format!("libc.so.6!{name}");
        let mut found = exports::remote_symbol(process, &spec).expect("resolve libc symbol");
        assert_eq!(found.len(), 1, "one libc export for {name}");
        found.remove(0).address
    }

    fn vdso_image(process: &TargetProcess) -> crate::vdso::VdsoImage {
        crate::vdso::vdso_symbols(process)
            .expect("read vdso symbols")
            .expect("vdso present")
    }

    fn vdso_entry(image: &crate::vdso::VdsoImage, name: &str) -> u64 {
        let mut addresses: Vec<u64> = image
            .symbols
            .iter()
            .filter(|symbol| symbol.is_function && symbol.name == name)
            .map(|symbol| symbol.address)
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        assert_eq!(addresses.len(), 1, "one vDSO entry for {name}");
        addresses[0]
    }

    fn landed_at(entry: u64, displacement: i64) -> i128 {
        i128::from(entry) + 5 + i128::from(displacement)
    }

    fn assert_entry_jumps(process: &TargetProcess, entry: u64, target: u64, prefix: usize) {
        let code = process
            .read_absolute(entry, prefix)
            .expect("read patched entry");
        assert_eq!(code[0], 0xE9, "the entry starts with a rel32 jump");
        let displacement = i32::from_le_bytes(code[1..5].try_into().expect("four bytes")) as i64;
        assert_eq!(
            landed_at(entry, displacement),
            i128::from(target),
            "the jump lands on {target:#x}"
        );
    }

    struct Fixture {
        spawned: crate::test_support::Spawned,
        session: Session,
        image: crate::vdso::VdsoImage,
    }

    impl Fixture {
        fn new() -> Option<Self> {
            let spawned = crate::test_support::Spawned::lazy_clock()?;
            let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
            let image = vdso_image(&process);
            let session = Session::with_write(process).expect("with_write");
            Some(Self {
                spawned,
                session,
                image,
            })
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.spawned.child.kill();
            let _ = self.spawned.child.wait();
        }
    }

    fn responses(count: usize, body: u64) -> Vec<Response> {
        (0..count)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect()
    }

    #[test]
    fn vdso_scope_patches_the_four_vdso_entries_and_removes_them() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = fixture.image.base + 0x10;
        let entries: Vec<u64> = VDSO_HOOKS
            .iter()
            .map(|(api, _)| vdso_entry(&fixture.image, api))
            .collect();
        let before: Vec<Vec<u8>> = entries
            .iter()
            .map(|entry| process.read_absolute(*entry, 8).expect("read entry"))
            .collect();
        let mut stream = Script::new(&responses(VDSO_HOOKS.len(), body));
        let installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            3.0,
            EntryScope::Vdso,
        )
        .expect("install the vDSO entries");
        assert_eq!(installed.factor(), 3.0);
        assert_eq!(installed.hooks().len(), 4);
        for (index, hook) in installed.hooks().iter().enumerate() {
            assert_eq!(hook.api, VDSO_HOOKS[index].0);
            assert_eq!(hook.entry, entries[index]);
            assert_eq!(hook.body, body);
            assert!(hook.relay.is_none());
            assert_eq!(
                hook.previous.as_slice(),
                &before[index][..hook.previous.len()]
            );
            assert_entry_jumps(process, hook.entry, body, hook.previous.len());
            let patched = process
                .read_absolute(hook.entry, hook.previous.len())
                .expect("read patched entry");
            assert!(
                patched[5..].iter().all(|byte| *byte == 0x90),
                "the rest of the overwritten prefix is NOP padding"
            );
        }
        assert_eq!(
            request_body_names(&stream.requests()),
            VDSO_HOOKS.iter().map(|(_, body)| *body).collect::<Vec<_>>()
        );
        assert_eq!(
            stream.requests().last(),
            Some(&Request::ScaleClock {
                factor_bits: 3.0f64.to_bits(),
            })
        );
        remove_clock_speed_entries(&fixture.session, &installed).expect("remove the vDSO entries");
        for (index, entry) in entries.iter().enumerate() {
            let restored = process
                .read_absolute(*entry, before[index].len())
                .expect("read restored entry");
            assert_eq!(restored, before[index], "entry {entry:#x} restored");
        }
        assert!(TargetProcess::open(fixture.spawned.pid()).is_ok());
    }

    #[test]
    fn libc_scope_patches_only_the_libc_entries_and_removes_them() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = libc_entry(process, "getpid");
        let entries: Vec<u64> = LIBC_HOOKS
            .iter()
            .map(|(api, _)| libc_entry(process, api))
            .collect();
        let before: Vec<Vec<u8>> = entries
            .iter()
            .map(|entry| process.read_absolute(*entry, 8).expect("read entry"))
            .collect();
        let vdso_time = vdso_entry(&fixture.image, "__vdso_time");
        let vdso_before = process
            .read_absolute(vdso_time, 8)
            .expect("read vdso_time before");
        let mut stream = Script::new(&responses(LIBC_HOOKS.len(), body));
        let installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Libc,
        )
        .expect("install the libc entries");
        assert_eq!(installed.hooks().len(), 6);
        for (index, hook) in installed.hooks().iter().enumerate() {
            assert_eq!(hook.api, LIBC_HOOKS[index].0);
            assert_eq!(hook.entry, entries[index]);
            assert_eq!(hook.body, body);
            assert!(hook.relay.is_none());
            assert_eq!(
                hook.previous.as_slice(),
                &before[index][..hook.previous.len()]
            );
            assert_entry_jumps(process, hook.entry, body, hook.previous.len());
        }
        assert_eq!(
            process
                .read_absolute(vdso_time, 8)
                .expect("read vdso_time after install"),
            vdso_before,
            "the libc scope does not touch the vDSO entries"
        );
        assert_eq!(
            request_body_names(&stream.requests()),
            LIBC_HOOKS.iter().map(|(_, body)| *body).collect::<Vec<_>>()
        );
        remove_clock_speed_entries(&fixture.session, &installed).expect("remove the libc entries");
        for (index, entry) in entries.iter().enumerate() {
            let restored = process
                .read_absolute(*entry, before[index].len())
                .expect("read restored entry");
            assert_eq!(restored, before[index], "entry {entry:#x} restored");
        }
    }

    #[test]
    fn both_scopes_patch_ten_entries_after_all_plans_and_scale_last() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let vdso_body = fixture.image.base + 0x10;
        let libc_body = libc_entry(process, "getpid");
        let pid = fixture.spawned.pid();
        let vdso_time = vdso_entry(&fixture.image, "__vdso_time");
        let libc_clock = libc_entry(process, "clock_gettime");
        let all: Vec<Response> = VDSO_HOOKS
            .iter()
            .map(|_| Response::HookBody { entry: vdso_body })
            .chain(
                LIBC_HOOKS
                    .iter()
                    .map(|_| Response::HookBody { entry: libc_body }),
            )
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&all).with_observer(move |request| {
            if matches!(request, Request::ScaleClock { .. }) {
                let target = TargetProcess::open(pid).expect("open the target during ScaleClock");
                let vdso = target.read_absolute(vdso_time, 1).expect("read vdso entry");
                let libc = target
                    .read_absolute(libc_clock, 1)
                    .expect("read libc entry");
                assert_eq!(
                    vdso[0], 0xE9,
                    "vDSO entry already patched before ScaleClock"
                );
                assert_eq!(
                    libc[0], 0xE9,
                    "libc entry already patched before ScaleClock"
                );
            }
        });
        let installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            5.0,
            EntryScope::Both,
        )
        .expect("install both scopes");
        assert_eq!(installed.hooks().len(), 10);
        for (index, (api, _)) in VDSO_HOOKS.iter().enumerate() {
            assert_eq!(installed.hooks()[index].api, *api);
            assert_eq!(installed.hooks()[index].body, vdso_body);
        }
        for (index, (api, _)) in LIBC_HOOKS.iter().enumerate() {
            let hook = &installed.hooks()[VDSO_HOOKS.len() + index];
            assert_eq!(hook.api, *api);
            assert_eq!(hook.body, libc_body);
        }
        let requests = stream.requests();
        assert_eq!(
            request_body_names(&requests),
            VDSO_HOOKS
                .iter()
                .map(|(_, body)| *body)
                .chain(LIBC_HOOKS.iter().map(|(_, body)| *body))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            requests.last(),
            Some(&Request::ScaleClock {
                factor_bits: 5.0f64.to_bits(),
            })
        );
        remove_clock_speed_entries(&fixture.session, &installed).expect("remove both scopes");
    }

    #[test]
    fn only_64_bit_x86_64_elf_targets_are_supported() {
        assert!(check_target_elf(Arch::X86_64, Container::Elf64, "t").is_ok());
        for (arch, container) in [
            (Arch::X86, Container::Elf32),
            (Arch::X86, Container::Elf64),
            (Arch::X86_64, Container::Elf32),
            (Arch::Other("aarch64"), Container::Elf64),
            (Arch::X86_64, Container::Pe64),
        ] {
            let error = check_target_elf(arch, container, "t")
                .expect_err("a non-64-bit-x86_64-ELF target is refused");
            assert!(
                error.to_string().contains("64-bit x86_64 ELF"),
                "{arch:?} {container:?}: {error}"
            );
        }
    }

    #[test]
    fn a_32_bit_target_is_refused_before_any_request() {
        let Some(spawned) = crate::test_support::Spawned::i386_loop() else {
            eprintln!("skip: no as/ld to build the i386 probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open the i386 target");
        let session = Session::with_write(process).expect("with_write");
        let mut stream = Script::new(&[]);
        let error = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &session,
            2.0,
            EntryScope::Both,
        )
        .expect_err("a 32-bit target is refused before any request");
        assert!(error.to_string().contains("64-bit x86_64 ELF"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    #[test]
    fn invalid_factor_and_missing_capabilities_are_refused_before_any_request() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);
        for factor in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            let mut stream = Script::new(&[]);
            let error = install_clock_speed_entries(
                &mut stream,
                &handshake_ok(),
                &session,
                factor,
                EntryScope::Both,
            )
            .expect_err("an invalid factor is refused");
            assert!(
                error.to_string().contains("must be positive and finite"),
                "{factor}: {error}"
            );
            assert!(
                stream.written.is_empty(),
                "nothing is sent for factor {factor}"
            );
        }
        let mut without_hook = handshake_ok();
        without_hook
            .capabilities
            .retain(|capability| *capability != Capability::Hook);
        let mut stream = Script::new(&[]);
        let error = install_clock_speed_entries(
            &mut stream,
            &without_hook,
            &session,
            2.0,
            EntryScope::Both,
        )
        .expect_err("a payload without Hook is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("capability hook"), "{error}");
        assert!(stream.written.is_empty());

        let mut without_install = handshake_ok();
        without_install
            .capabilities
            .retain(|capability| *capability != Capability::InstallHook);
        let mut stream = Script::new(&[]);
        let error = install_clock_speed_entries(
            &mut stream,
            &without_install,
            &session,
            2.0,
            EntryScope::Both,
        )
        .expect_err("a payload without InstallHook is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(
            error.to_string().contains("capability install-hook"),
            "{error}"
        );
        assert!(stream.written.is_empty());

        let mut stream = Script::new(&[]);
        let error = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &session,
            2.0,
            EntryScope::Both,
        )
        .expect_err("a read-only session is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("write session"), "{error}");
        assert!(stream.written.is_empty());
    }

    #[test]
    fn an_empty_hook_body_is_refused_before_any_entry_is_patched() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let entry = vdso_entry(&fixture.image, "__vdso_time");
        let before = process.read_absolute(entry, 16).expect("read entry");
        let mut stream = Script::new(&[Response::HookBody { entry: 0 }]);
        let error = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Vdso,
        )
        .expect_err("an empty hook body is refused");
        assert!(error.to_string().contains("empty hook body"), "{error}");
        assert_eq!(
            process
                .read_absolute(entry, 16)
                .expect("read entry after refusal"),
            before
        );
        assert_eq!(stream.requests().len(), 1);
    }

    #[test]
    fn a_failed_scale_clock_rolls_back_the_entry_hooks() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = fixture.image.base + 0x10;
        let entry = vdso_entry(&fixture.image, "__vdso_time");
        let before = process.read_absolute(entry, 16).expect("read entry");
        let all: Vec<Response> = (0..VDSO_HOOKS.len())
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::Error {
                code: -1,
                message: "scale refused".into(),
            }))
            .collect();
        let mut stream = Script::new(&all);
        let error = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Vdso,
        )
        .expect_err("the scale request is refused");
        assert!(error.to_string().contains("scale refused"), "{error}");
        assert_eq!(
            process
                .read_absolute(entry, 16)
                .expect("read rolled back entry"),
            before,
            "the entry is restored after ScaleClock fails"
        );
    }

    #[test]
    fn remove_refuses_a_foreign_pid_and_a_foreign_boot_token() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = fixture.image.base + 0x10;
        let entry = vdso_entry(&fixture.image, "__vdso_time");
        let before = process.read_absolute(entry, 16).expect("read entry");
        let mut stream = Script::new(&responses(VDSO_HOOKS.len(), body));
        let mut installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Vdso,
        )
        .expect("install the vDSO entries");
        let real_pid = installed.pid;
        installed.pid = real_pid + 1;
        let error = remove_clock_speed_entries(&fixture.session, &installed)
            .expect_err("a foreign pid is refused");
        assert!(error.to_string().contains("pid"), "{error}");
        assert_eq!(
            process.read_absolute(entry, 16).expect("read entry")[0],
            0xE9,
            "the entry stays hooked after a foreign-pid refusal"
        );
        installed.pid = real_pid;
        let real_token = installed.boot_token.clone();
        installed.boot_token.push_str("-other");
        let error = remove_clock_speed_entries(&fixture.session, &installed)
            .expect_err("a foreign boot token is refused");
        assert!(error.to_string().contains("boot token"), "{error}");
        assert_eq!(
            process.read_absolute(entry, 16).expect("read entry")[0],
            0xE9,
            "the entry stays hooked after a foreign-token refusal"
        );
        installed.boot_token = real_token;
        remove_clock_speed_entries(&fixture.session, &installed)
            .expect("remove after restoring the identity");
        assert_eq!(
            process
                .read_absolute(entry, 16)
                .expect("read restored entry"),
            before
        );
    }

    #[test]
    fn the_reinstall_probe_reads_a_relay_and_tolerates_an_unreadable_landing() {
        let entry = 0x7f00_0000_0000u64;
        // 256 MiB away: within rel32, so the direct jump encodes.
        let body = entry + 0x1000_0000;
        let relay_at = entry + 0x1000;
        let other_relay_at = relay_at + 0x40;
        let mut relay = [0u8; 14];
        relay[..6].copy_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
        relay[6..].copy_from_slice(&body.to_le_bytes());
        let mut other_relay = relay;
        other_relay[6..].copy_from_slice(&(body + 0x100).to_le_bytes());
        let memory = std::collections::BTreeMap::from([
            (relay_at, relay.to_vec()),
            (other_relay_at, other_relay.to_vec()),
        ]);
        let read = |at: u64, len: usize| {
            memory
                .get(&at)
                .map(|bytes| bytes[..len].to_vec())
                .ok_or_else(|| HostError::Proc("unmapped".into()))
        };
        let direct = jump_bytes(entry, body).expect("a direct jump");
        let via_relay = jump_bytes(entry, relay_at).expect("a jump to the relay");
        let to_other = jump_bytes(entry, other_relay_at).expect("a jump to another relay");
        let to_nowhere = jump_bytes(entry, relay_at + 0x2000).expect("a jump to unmapped memory");
        assert!(entry_jumps_to_body(entry, &direct, body, read).expect("probe"));
        assert!(
            entry_jumps_to_body(entry, &via_relay, body, read).expect("probe"),
            "the entry jumps to a relay that names the body"
        );
        assert!(
            !entry_jumps_to_body(entry, &via_relay, body + 1, read).expect("probe"),
            "the relay names another body"
        );
        assert!(
            !entry_jumps_to_body(entry, &to_other, body, read).expect("probe"),
            "another relay is not ours"
        );
        assert!(
            !entry_jumps_to_body(entry, &to_nowhere, body, read).expect("probe"),
            "an unreadable landing is not ours"
        );
        assert!(!entry_jumps_to_body(entry, &[0x55, 0x48, 0x89, 0xe5], body, read).expect("probe"));
        assert!(!entry_jumps_to_body(entry, &[], body, read).expect("probe"));
    }

    /// A real target whose entry was hooked through a relay by an earlier
    /// install of this installer: reinstalling is refused before any write,
    /// and the earlier hook is left exactly as it was.
    #[test]
    fn reinstalling_over_an_entry_hooked_through_a_relay_is_refused() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = fixture.image.base + 0x10;
        let entry = vdso_entry(&fixture.image, "__vdso_time");
        let original = process.read_absolute(entry, 8).expect("read the entry");
        // The relay slot: the zero padding at the tail of the vDSO mapping
        // (its data ends well before the page boundary), verified zero so
        // nothing live is overwritten; within rel32 of every vDSO entry.
        let slot = fixture.image.end - 0x40;
        if !process
            .read_absolute(slot, 14)
            .is_ok_and(|bytes| bytes.iter().all(|byte| *byte == 0))
        {
            eprintln!("skip: the vDSO mapping has no zero padding at its tail");
            return;
        }
        let mut relay = [0u8; 14];
        relay[..6].copy_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
        relay[6..].copy_from_slice(&body.to_le_bytes());
        fixture
            .session
            .write_bytes(slot, &relay)
            .expect("write the relay");
        let jump = jump_bytes(entry, slot).expect("a jump to the relay");
        fixture
            .session
            .write_bytes(entry, &jump)
            .expect("hook the entry through the relay");
        let mut stream = Script::new(&responses(VDSO_HOOKS.len(), body));
        let error = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Vdso,
        )
        .expect_err("an entry hooked through this installer's relay is refused");
        assert!(error.to_string().contains("already jumps"), "{error}");
        assert!(
            !stream
                .requests()
                .iter()
                .any(|request| matches!(request, Request::ScaleClock { .. })),
            "no ScaleClock is sent when the reinstall is refused"
        );
        assert_eq!(
            process.read_absolute(entry, 5).expect("read the entry"),
            jump.to_vec(),
            "the earlier hook is left in place"
        );
        assert_eq!(
            process.read_absolute(slot, 14).expect("read the relay"),
            relay.to_vec(),
            "the earlier relay is left in place"
        );
        fixture
            .session
            .write_bytes(entry, &original[..5])
            .expect("restore the entry");
        fixture
            .session
            .write_bytes(slot, &[0u8; 14])
            .expect("clear the relay");
    }

    #[test]
    fn an_ifunc_resolver_is_refused_as_an_entry() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let found = exports::remote_symbol_in(&process, "libc.so.6", "time").expect("resolve time");
        if !found.iter().any(|symbol| symbol.is_ifunc_resolver) {
            eprintln!("skip: this libc exports time as a plain function");
            return;
        }
        let error = resolve_libc_entry(&process, "libc.so.6", "time")
            .expect_err("an IFUNC resolver is not an entry");
        assert!(error.to_string().contains("IFUNC resolver"), "{error}");
        let plain = resolve_libc_entry(&process, "libc.so.6", "nanosleep")
            .expect("nanosleep is a plain function");
        assert!(!plain.is_ifunc_resolver);
    }

    #[test]
    fn a_far_hook_is_planned_through_a_relay_page() {
        let entry = 0x7f00_0000_0000u64;
        let code = [0x55u8, 0x48, 0x89, 0xe5, 0x90, 0x90, 0x90, 0x90];
        let hook = entry + 0x2_0000_0000u64;
        let mut asked = Vec::new();
        let plan = plan_entry(&code, &[entry, entry + 8], entry, hook, |near| {
            asked.push(near);
            Ok(entry + 0x1000)
        })
        .expect("a far hook gets a relay");
        assert_eq!(asked, vec![entry]);
        let relay = plan.relay.expect("relay write");
        assert_eq!(relay.address, entry + 0x1000);
        assert_eq!(&relay.bytes[..6], &[0xff, 0x25, 0, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes(relay.bytes[6..14].try_into().expect("eight bytes")),
            hook
        );
        assert_eq!(plan.jump.bytes[0], 0xE9);
        let displacement =
            i32::from_le_bytes(plan.jump.bytes[1..5].try_into().expect("four bytes")) as i64;
        assert_eq!(landed_at(entry, displacement), i128::from(relay.address));
        let near = plan_entry(&code, &[entry], entry, entry + 0x1000, |_| {
            panic!("a near hook must not allocate a relay")
        })
        .expect("a near hook needs no relay");
        assert!(near.relay.is_none());
        // A far hook whose entry cannot take the jump is refused before the
        // payload is asked for a page: no relay page is left behind.
        let undecodable = [0x06u8; 16];
        let mut asked = 0;
        let error = plan_entry(&undecodable, &[], entry, hook, |_| {
            asked += 1;
            Ok(entry + 0x1000)
        })
        .expect_err("an undecodable entry is refused");
        assert!(
            error.to_string().contains("planning the entry hook"),
            "{error}"
        );
        assert_eq!(asked, 0, "no relay page is requested for a refused entry");
    }

    /// Reinstalling the Both scope over an earlier Libc-only install is refused
    /// at the first hooked entry, before any of the unhooked vDSO entries asks
    /// the payload for a relay page.
    #[test]
    fn reinstalling_both_over_a_libc_install_is_refused_before_any_allocation() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = libc_entry(process, "getpid");
        let vdso_time = vdso_entry(&fixture.image, "__vdso_time");
        let vdso_before = process.read_absolute(vdso_time, 8).expect("read vdso_time");
        let mut stream = Script::new(&responses(LIBC_HOOKS.len(), body));
        let installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Libc,
        )
        .expect("install the libc entries");
        assert!(installed.hooks().iter().all(|hook| hook.relay.is_none()));
        let count = VDSO_HOOKS.len() + LIBC_HOOKS.len();
        let mut again = Script::new(&responses(count, body));
        let error = install_clock_speed_entries(
            &mut again,
            &handshake_ok(),
            &fixture.session,
            3.0,
            EntryScope::Both,
        )
        .expect_err("reinstalling over the libc install is refused");
        assert!(error.to_string().contains("already jumps"), "{error}");
        let requests = again.requests();
        assert_eq!(request_body_names(&requests).len(), count);
        assert!(
            !requests
                .iter()
                .any(|request| matches!(request, Request::AllocExec { .. })),
            "no relay page is requested before the reinstall is refused: {requests:?}"
        );
        assert_eq!(
            process.read_absolute(vdso_time, 8).expect("read vdso_time"),
            vdso_before,
            "the vDSO entry is untouched"
        );
        remove_clock_speed_entries(&fixture.session, &installed).expect("remove the libc install");
    }

    struct ProbeDir(std::path::PathBuf);

    impl Drop for ProbeDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn compile_probe() -> Option<(ProbeDir, std::path::PathBuf)> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kotama-entry-probe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir)
            .unwrap_or_else(|error| panic!("make the entry probe dir {}: {error}", dir.display()));
        let source = dir.join("entry_probe.c");
        let binary = dir.join("entry_probe");
        std::fs::write(
            &source,
            r#"#include <stdio.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
volatile long sink;
static void sample(void) {
  struct timespec ts;
  struct timeval tv;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  gettimeofday(&tv, 0);
  time_t t = time(0);
  sink += (long)t;
  printf("%lld %lld %ld\n", (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec,
         (long long)tv.tv_sec * 1000000LL + tv.tv_usec, (long)t);
  fflush(stdout);
}
int main(int argc, char **argv) {
  printf("ready\n");
  fflush(stdout);
  usleep(300000);
  for (int i = 0; i < 20; i++) {
    sample();
    usleep(20000);
  }
  if (argc > 1) {
    printf("phase2\n");
    fflush(stdout);
    usleep(300000);
    for (int i = 0; i < 20; i++) {
      sample();
      usleep(20000);
    }
  }
  return 0;
}
"#,
        )
        .expect("write entry probe source");
        if crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some((ProbeDir(dir), binary))
    }

    #[derive(Clone, Copy)]
    struct Sample {
        mono: i128,
        real: i128,
        secs: i64,
    }

    struct ActiveProbe {
        _dir: ProbeDir,
        launched: crate::launch::Launched,
        reader: std::io::BufReader<std::process::ChildStdout>,
        handshake: Handshake,
        session: Session,
    }

    fn payload_path() -> Option<String> {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the entry-hook live e2e");
            return None;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return None;
        };
        Some(
            std::fs::canonicalize(&payload)
                .expect("payload path")
                .to_string_lossy()
                .into_owned(),
        )
    }

    fn start_probe(phase2: bool) -> Option<ActiveProbe> {
        let payload = payload_path()?;
        let (dir, binary) = compile_probe()?;
        let mut command = vec![binary.to_string_lossy().into_owned()];
        if phase2 {
            command.push("phase2".to_owned());
        }
        let mut launched =
            crate::launch::launch_piped(&payload, &command).expect("launch the entry probe");
        let handshake = crate::wire::handshake(&mut launched.stream).expect("payload handshake");
        assert!(handshake.capabilities.contains(&Capability::InstallHook));
        assert!(handshake.capabilities.contains(&Capability::Hook));
        let stdout = launched.stdout.take().expect("piped stdout");
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        assert!(
            std::io::BufRead::read_line(&mut reader, &mut line).expect("read ready") > 0,
            "probe exited before ready"
        );
        assert_eq!(line.trim(), "ready");
        let pid = i32::try_from(launched.child.id()).expect("pid fits i32");
        let process = TargetProcess::open(pid).expect("open the probe");
        let session = Session::with_write(process).expect("with_write");
        Some(ActiveProbe {
            _dir: dir,
            launched,
            reader,
            handshake,
            session,
        })
    }

    fn read_sample(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> Sample {
        let mut line = String::new();
        let read = std::io::BufRead::read_line(reader, &mut line).expect("read a sample line");
        assert_ne!(read, 0, "the probe exited before a sample line");
        let mut fields = line.split_whitespace();
        let mono = fields
            .next()
            .expect("mono field")
            .parse::<i128>()
            .expect("mono parses");
        let real = fields
            .next()
            .expect("real field")
            .parse::<i128>()
            .expect("real parses");
        let secs = fields
            .next()
            .expect("time field")
            .parse::<i64>()
            .expect("time parses");
        assert!(fields.next().is_none(), "exactly three fields: {line}");
        Sample { mono, real, secs }
    }

    fn read_window(reader: &mut std::io::BufReader<std::process::ChildStdout>) -> (Sample, Sample) {
        let first = read_sample(reader);
        let mut last = first;
        for _ in 1..20 {
            last = read_sample(reader);
        }
        (first, last)
    }

    fn sample_token(probe: &mut ActiveProbe) -> String {
        let mut line = String::new();
        let read = std::io::BufRead::read_line(&mut probe.reader, &mut line)
            .expect("read the phase-two marker");
        assert_ne!(read, 0, "the probe exited before the phase-two marker");
        line.trim().to_owned()
    }

    fn assert_time_matches_gettimeofday(sample: Sample, label: &str) {
        assert!(
            (sample.secs as i128 - sample.real / 1_000_000).abs() <= 1,
            "{label}: time() agrees with gettimeofday on the second: {}s vs {}us",
            sample.secs,
            sample.real
        );
    }

    #[test]
    fn live_e2e_vdso_scope_scales_time_and_clock_gettime_then_removal_restores_them() {
        let Some(mut probe) = start_probe(true) else {
            return;
        };
        let installed = install_clock_speed_entries(
            &mut probe.launched.stream,
            &probe.handshake,
            &probe.session,
            10.0,
            EntryScope::Vdso,
        )
        .expect("install the vDSO entries");
        assert_eq!(installed.hooks().len(), 4);
        for hook in installed.hooks() {
            assert!(hook.api.starts_with("__vdso_"), "{}", hook.api);
        }
        let (first, last) = read_window(&mut probe.reader);
        let virtual_ns = last.mono - first.mono;
        let realtime_ns = (last.real - first.real) * 1000;
        assert!(
            (2_000_000_000..8_000_000_000).contains(&virtual_ns),
            "vDSO clock_gettime is scaled 10x over 19 real 20 ms sleeps: {virtual_ns}ns"
        );
        assert!(
            (virtual_ns - realtime_ns).abs() < 800_000_000,
            "vDSO gettimeofday agrees with clock_gettime: {realtime_ns}ns vs {virtual_ns}ns"
        );
        assert_time_matches_gettimeofday(first, "vDSO first");
        assert_time_matches_gettimeofday(last, "vDSO last");
        assert_eq!(sample_token(&mut probe), "phase2");
        remove_clock_speed_entries(&probe.session, &installed).expect("remove the vDSO entries");
        let (first, last) = read_window(&mut probe.reader);
        let virtual_ns = last.mono - first.mono;
        assert!(
            (100_000_000..1_200_000_000).contains(&virtual_ns),
            "after removal the clocks are unscaled again: {virtual_ns}ns"
        );
        assert_time_matches_gettimeofday(first, "vDSO phase2 first");
        assert_time_matches_gettimeofday(last, "vDSO phase2 last");
    }

    #[test]
    fn live_e2e_libc_scope_scales_clock_gettime_and_the_wait_entries() {
        let Some(mut probe) = start_probe(false) else {
            return;
        };
        let installed = install_clock_speed_entries(
            &mut probe.launched.stream,
            &probe.handshake,
            &probe.session,
            10.0,
            EntryScope::Libc,
        )
        .expect("install the libc entries");
        assert_eq!(installed.hooks().len(), 6);
        for hook in installed.hooks() {
            assert!(!hook.api.starts_with("__vdso_"), "{}", hook.api);
        }
        let (first, last) = read_window(&mut probe.reader);
        let virtual_ns = last.mono - first.mono;
        assert!(
            (150_000_000..1_500_000_000).contains(&virtual_ns),
            "libc clock_gettime and usleep are both scaled 10x: {virtual_ns}ns"
        );
    }

    #[test]
    fn live_e2e_both_scopes_scale_all_entries_together() {
        let Some(mut probe) = start_probe(false) else {
            return;
        };
        let installed = install_clock_speed_entries(
            &mut probe.launched.stream,
            &probe.handshake,
            &probe.session,
            10.0,
            EntryScope::Both,
        )
        .expect("install both scopes");
        assert_eq!(installed.hooks().len(), 10);
        let (first, last) = read_window(&mut probe.reader);
        let virtual_ns = last.mono - first.mono;
        let realtime_ns = (last.real - first.real) * 1000;
        assert!(
            (150_000_000..1_500_000_000).contains(&virtual_ns),
            "both scopes scale clock_gettime and the wait entries: {virtual_ns}ns"
        );
        assert!(
            (virtual_ns - realtime_ns).abs() < 400_000_000,
            "the realtime clock agrees with the monotonic clock: {realtime_ns}ns vs {virtual_ns}ns"
        );
        assert_time_matches_gettimeofday(first, "both first");
        assert_time_matches_gettimeofday(last, "both last");
    }

    #[test]
    fn reinstalling_while_the_entries_are_active_is_refused() {
        let Some(fixture) = Fixture::new() else {
            eprintln!("skip: no cc to build the lazy clock target");
            return;
        };
        let process = fixture.session.process();
        let body = fixture.image.base + 0x10;
        let mut stream = Script::new(&responses(VDSO_HOOKS.len(), body));
        let installed = install_clock_speed_entries(
            &mut stream,
            &handshake_ok(),
            &fixture.session,
            2.0,
            EntryScope::Vdso,
        )
        .expect("install the vDSO entries");
        let mut again = Script::new(&responses(VDSO_HOOKS.len(), body));
        let error = install_clock_speed_entries(
            &mut again,
            &handshake_ok(),
            &fixture.session,
            3.0,
            EntryScope::Vdso,
        )
        .expect_err("an already hooked entry is refused");
        assert!(error.to_string().contains("already jumps"), "{error}");
        assert_eq!(
            again.requests().len(),
            VDSO_HOOKS.len(),
            "no ScaleClock is sent when the reinstall is refused"
        );
        let entry = vdso_entry(&fixture.image, "__vdso_time");
        assert_eq!(
            process.read_absolute(entry, 1).expect("read entry")[0],
            0xE9,
            "the first install stays in place"
        );
        remove_clock_speed_entries(&fixture.session, &installed)
            .expect("remove the first installation");
    }
}
