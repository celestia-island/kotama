//! 变速安装器（Linux x86_64）：只读侦察目标主映像导入了哪些时间 API，
//! 经载荷解析 `speed_clock` / `speed_wait` / `speed_poll` / `speed_epoll` / `speed_itimer` / `speed_posixtimer` / `speed_sem` 的 C ABI 钩子体，把主映像的导入 GOT 槽改指向钩子
//! 体，再用 [`wire::scale_clock`] 设置共享缩放因子。
//!
//! 本模块不改变传输路线：own-launch、任意 pid 注入与常驻通道的调用方都复用
//! [`install_clock_speed`] / [`remove_clock_speed`]。
//!
//! 装钩策略只走**主映像的 GOT 槽**，不钩函数入口实现：
//! - 槽当前指向 PLT 懒绑定桩（`where_ == "plt-stub"`）或已解析的实现（`libc` /
//!   `vdso` / 主映像自身实现 / `other`）都一样——把槽的 8 字节值写成载荷钩子体
//!   地址，卸载时写回安装前读到的原 8 字节。
//! - 这样不依赖实现入口首指令可重定位（libc / vDSO 的时间实现常常以
//!   RIP-relative 指令开头，入口 trampoline 装不上去），也不分配 trampoline。
//! - **覆盖范围只有主映像自己的 GOT 槽**：其它共享库各自的 GOT/PLT，以及 libc
//!   内部不走主映像 GOT 的直达调用，不在本片覆盖内。
//!
//! 先解析全部钩子体、刷新槽原值，再写槽，最后发 `ScaleClock`；任何一步失败都回滚
//! 已写的槽（回滚失败会与原始错误一起报出）。

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::{Read, Write};
use std::sync::Mutex;

use kotama_image::{Arch, Container};
use kotama_proto::{Capability, Handshake};

use crate::control::Session;
use crate::live_elf::live_main_elf;
use crate::time_probe::{time_probe, TimeApi};
use crate::wire;
use crate::HostError;

/// 可缩放的时间 API 与载荷里 C ABI 钩子体名的对应表：读组三只时钟 + 等待组
/// `nanosleep` / `usleep` / `sleep` / `clock_nanosleep` / `clock_getres` + 多路复用组 `poll` / `ppoll` /
/// `select` / `pselect` + epoll 组 `epoll_wait` / `epoll_pwait` / `epoll_pwait2` + 辅助定时器组 `alarm` / `setitimer` / `getitimer` / `sigtimedwait` + POSIX 定时器组 `timer_create` / `timer_settime` / `timer_gettime` / `timer_getoverrun` / `timer_delete` + 信号量 deadline 组 `sem_timedwait` / `sem_clockwait`（2026-12-31，K5 S2-B1/B2 + S4-C1/C2/C3——超时按 `请求 / factor` 缩放、不设 1ms 下限），共享载荷里的同一份缩放状态——等待按 `请求 / factor`
/// 真实耗时，所以程序「睡 50ms 再读自己的时钟」看到的仍是 50ms，只是墙钟走了
/// `50ms / factor`。只导入 `nanosleep` 的目标（如 `sleep`）由此可被缩放。
///
/// 顺序只影响 [`time_probe`] 的请求名列表；它按名字排序返回，安装按该顺序、
/// 卸载按逆序进行。条件变量族（`pthread_cond_timedwait` 等）不钩、保持未缩放。
pub const SPEED_HOOK_APIS: &[(&str, &str)] = &[
    ("clock_gettime", "scale-clock-gettime"),
    ("gettimeofday", "scale-gettimeofday"),
    ("time", "scale-time"),
    ("nanosleep", "scale-nanosleep"),
    // mutate: M9 (the table drops the wait group's usleep row).
    ("usleep", "scale-usleep"),
    ("sleep", "scale-sleep"),
    ("clock_nanosleep", "scale-clock-nanosleep"),
    ("clock_getres", "scale-clock-getres"),
    // mutate: M11 (the table drops the multiplex group's poll row).
    ("poll", "scale-poll"),
    ("ppoll", "scale-ppoll"),
    ("select", "scale-select"),
    ("pselect", "scale-pselect"),
    // mutate: M12 (the table drops the epoll group's epoll_wait row).
    ("epoll_wait", "scale-epoll-wait"),
    ("epoll_pwait", "scale-epoll-pwait"),
    ("epoll_pwait2", "scale-epoll-pwait2"),
    // mutate: M13 (the table drops the itimer group's alarm row).
    ("alarm", "scale-alarm"),
    ("setitimer", "scale-setitimer"),
    ("getitimer", "scale-getitimer"),
    ("sigtimedwait", "scale-sigtimedwait"),
    // mutate: M14 (the table drops the POSIX timer group's first row).
    ("timer_create", "scale-timer-create"),
    ("timer_settime", "scale-timer-settime"),
    ("timer_gettime", "scale-timer-gettime"),
    ("timer_getoverrun", "scale-timer-getoverrun"),
    ("timer_delete", "scale-timer-delete"),
    // mutate: M15 (the table drops the semaphore group's sem_timedwait row).
    ("sem_timedwait", "scale-sem-timedwait"),
    ("sem_clockwait", "scale-sem-clockwait"),
];

/// 已安装的一处时间 API 钩子摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledClockHook {
    /// API 名（读组 `clock_gettime` / `gettimeofday` / `time`，等待组 `nanosleep` /
    /// `usleep` / `sleep` / `clock_nanosleep` / `clock_getres`，多路复用组 `poll` / `ppoll` /
    /// `select` / `pselect`，epoll 组 `epoll_wait` / `epoll_pwait` / `epoll_pwait2`，辅助定时器组
    /// `alarm` / `setitimer` / `getitimer` / `sigtimedwait`，POSIX 定时器组 `timer_create` / `timer_settime` /
    /// `timer_gettime` / `timer_getoverrun` / `timer_delete`，信号量 deadline 组 `sem_timedwait` / `sem_clockwait`）。
    pub api: String,
    /// 解析出的钩子体入口地址。
    pub body: u64,
    /// 被改写的主映像 GOT 槽绝对地址。
    pub slot: u64,
    /// 改写前槽里的 8 字节值（PLT 桩或已解析实现地址）。
    pub previous: u64,
}

/// [`install_clock_speed`] 的产物：已装钩子的摘要与回滚所需的私有信息。
///
/// 传给 [`remove_clock_speed`] 写回原字节；丢弃句柄**不会**自动卸载，目标里的
/// 钩子仍在。载荷里的 factor 状态不因卸载归零（钩子已不在，主映像的调用不再
/// 经过它）。
#[must_use = "dropping leaves installed clock hooks in the target; call remove_clock_speed"]
#[derive(Debug)]
pub struct InstalledClockHooks {
    hooks: Vec<InstalledClockHook>,
    restores: Vec<Restore>,
    factor: f64,
    pid: i32,
    boot_token: String,
}

impl InstalledClockHooks {
    /// 已安装的钩子摘要，顺序与安装顺序一致（`time_probe` 的名字序）。
    #[must_use]
    pub fn hooks(&self) -> &[InstalledClockHook] {
        &self.hooks
    }

    /// 本次设置的缩放因子。
    #[must_use]
    pub fn factor(&self) -> f64 {
        self.factor
    }
}

#[derive(Debug)]
struct Restore {
    slot: u64,
    original: [u8; 8],
}

/// 一个常驻的变速通道：目标写会话、载荷帧流、握手与已装钩子放在一起，让目标
/// 跑着的时候还能改 factor（重发 [`wire::scale_clock`]）。
///
/// - **句柄**：持 registry 交出的 `Arc<Session>`（registry 是唯一开口处），所以通道
///   可以经注册表建、不另开进程。
/// - **绑定**：[`SpeedChannel::adopt`] 先经 `Request::Identify` 问载荷自己的 pid
///   （握手必须声明 [`Capability::Identify`]），与 `session` 的目标 pid 和已装钩子
///   记录的目标比对；对不上就拒绝——流与目标错配时写槽会写进别的进程。
/// - **串行**：所有对流的写都经通道内部的一把锁（方法取 `&self`），并发改 factor
///   不会把帧写坏；`Session` 的写路径不串行化，由持有者串行化。
/// - **自动失效**：`ScaleClock` 失败（目标退出 → 流 EOF / 断开）后通道标为 dead，
///   之后的调用直接报错、不再碰流；此时帧边界可能已错位，重连要新建通道。
/// - **不卸载**：丢弃通道不卸载钩子（与 [`InstalledClockHooks`] 同一契约）；
///   `hooks` 保留着是为后续的卸钩。
pub struct SpeedChannel<S> {
    session: std::sync::Arc<Session>,
    handshake: Handshake,
    hooks: InstalledClockHooks,
    inner: Mutex<ChannelInner<S>>,
}

struct ChannelInner<S> {
    stream: S,
    alive: bool,
    factor: f64,
    /// Every factor this channel put on the wire, in order: what a test reads
    /// back instead of the stream, which the channel owns.
    sent: Vec<u64>,
}

/// What a channel has put on the wire so far, for tests and for a status line.
#[derive(Clone, Debug, PartialEq)]
pub struct ChannelStatus {
    /// Whether the last write was answered.
    pub alive: bool,
    /// The factor in effect after the last successful write.
    pub factor: f64,
    /// The `ScaleClock` factor bits sent so far, oldest first (none from the install).
    pub sent_factors: Vec<f64>,
}

/// The channel's pid, factor and alive flag - never the stream, which has no
/// useful printed form and may not be `Debug` at all.
impl<S> std::fmt::Debug for SpeedChannel<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = self.status();
        f.debug_struct("SpeedChannel")
            .field("pid", &self.pid())
            .field("factor", &status.factor)
            .field("alive", &status.alive)
            .field("hooks", &self.hooks.hooks())
            .finish()
    }
}

impl<S> SpeedChannel<S> {
    /// 已装钩子的摘要（安装顺序）。
    #[must_use]
    pub fn hooks(&self) -> &[InstalledClockHook] {
        self.hooks.hooks()
    }

    /// 通道绑定的目标进程 pid。
    #[must_use]
    pub fn pid(&self) -> i32 {
        self.session.process().pid()
    }

    /// 通道是否仍可用（建立时为真；一次失败的改 factor 之后为假）。
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.inner.lock().map(|inner| inner.alive).unwrap_or(false)
    }

    /// 最近一次成功设置的因子。
    #[must_use]
    pub fn factor(&self) -> f64 {
        self.inner
            .lock()
            .map(|inner| inner.factor)
            .unwrap_or_else(|_| self.hooks.factor())
    }

    /// Alive flag, current factor and the factors sent so far, in one read.
    #[must_use]
    pub fn status(&self) -> ChannelStatus {
        self.inner
            .lock()
            .map(|inner| ChannelStatus {
                alive: inner.alive,
                factor: inner.factor,
                sent_factors: inner
                    .sent
                    .iter()
                    .map(|bits| f64::from_bits(*bits))
                    .collect(),
            })
            .unwrap_or_else(|poisoned| ChannelStatus {
                alive: false,
                factor: self.hooks.factor(),
                sent_factors: poisoned
                    .into_inner()
                    .sent
                    .iter()
                    .map(|bits| f64::from_bits(*bits))
                    .collect(),
            })
    }
}

impl<S: Read + Write> SpeedChannel<S> {
    /// 从已装钩子的组合接管一条通道。
    ///
    /// 载荷必须在握手声明 [`Capability::Identify`] 并回答与目标相同的 pid：这条绑定
    /// 拒绝「流接在别的目标上的载荷、session 却是这个目标」的错配。
    ///
    /// # Errors
    /// 握手未声明 `Identify`、`Identify` 请求失败、载荷报告的 pid 与目标 pid 不同，
    /// 或已装钩子的目标记录与 session 不一致。
    pub fn adopt(
        mut stream: S,
        handshake: Handshake,
        session: std::sync::Arc<Session>,
        hooks: InstalledClockHooks,
    ) -> Result<Self, HostError> {
        let pid = session.process().pid();
        let boot_token = session.process().boot_token();
        // mutate: M30 (hooks from another target are adopted) / M31 (the boot token is not compared)
        if hooks.pid != pid || hooks.boot_token != boot_token {
            return Err(HostError::Proc(format!(
                "installed clock hooks belong to pid {} / another boot token, not to this session's pid {pid}; refusing to adopt them",
                hooks.pid
            )));
        }
        let reported = wire::identify(&mut stream, &handshake)?;
        let expected = u32::try_from(pid).unwrap_or(u32::MAX);
        // mutate: M32 (a payload in another process is bound anyway)
        if reported != expected {
            return Err(HostError::Proc(format!(
                "payload identified itself as pid {reported}, but the session targets pid {pid}; refusing to bind the channel to a different process"
            )));
        }
        let factor = hooks.factor();
        Ok(Self {
            session,
            handshake,
            hooks,
            inner: Mutex::new(ChannelInner {
                stream,
                alive: true,
                factor,
                sent: Vec::new(),
            }),
        })
    }

    /// 运行期改 factor：重发 `ScaleClock`（载荷会重新取锚点，虚拟时钟跳回真实时钟）；
    /// 不改槽、不重装钩子。因子须为正有限，与安装时同一判据。
    ///
    /// 失败后通道标为 dead（帧边界可能错位）——再要改 factor 就重新装通道。
    ///
    /// # Errors
    /// 因子非正/非有限（不碰流，通道仍 alive）；通道已 dead；`ScaleClock` 失败。
    pub fn set_factor(&self, factor: f64) -> Result<(), HostError> {
        // mutate: M33 (an invalid factor goes on the wire)
        if !factor.is_finite() || factor <= 0.0 {
            return Err(HostError::Proc(format!(
                "scale-clock factor must be positive and finite, got {factor}"
            )));
        }
        // Serialisation is the Mutex itself: no compilable single-point mutant
        // removes it, so `concurrent_rescales_keep_the_frames_whole` is the
        // behavioural pin rather than a spec row.
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // mutate: M35 (a dead channel keeps writing)
        if !inner.alive {
            return Err(HostError::Proc(
                "the speed channel is dead: an earlier write failed and the stream may be out of frame; build a new channel".to_string(),
            ));
        }
        match wire::scale_clock(&mut inner.stream, &self.handshake, factor) {
            Ok(()) => {
                inner.factor = factor;
                inner.sent.push(factor.to_bits());
                Ok(())
            }
            Err(error) => {
                // mutate: M36 (a failed write leaves the channel alive)
                inner.alive = false;
                Err(error)
            }
        }
    }
}

fn hook_body_for(api: &str) -> Option<&'static str> {
    SPEED_HOOK_APIS
        .iter()
        .find_map(|(name, body)| (*name == api).then_some(*body))
}

fn check_target_elf(arch: Arch, container: Container, path: &str) -> Result<(), HostError> {
    // mutate: M1 (a non-ELF x86_64 target passes) / M2 (a 32-bit ELF64 target passes).
    if arch == Arch::X86_64 && container == Container::Elf64 {
        Ok(())
    } else {
        Err(HostError::Proc(format!(
            "clock-speed installation needs a 64-bit x86_64 ELF target, got {arch:?} {container:?} ({path})"
        )))
    }
}

/// 把目标主映像的时间 API（读组三只时钟 + 等待组 nanosleep/usleep/sleep/clock_nanosleep/clock_getres + 多路复用组 poll/ppoll/select/pselect + epoll 组 epoll_wait/epoll_pwait/epoll_pwait2 + 辅助定时器组 alarm/setitimer/getitimer/sigtimedwait + POSIX 定时器组 timer_create/timer_settime/timer_gettime/timer_getoverrun/timer_delete + 信号量 deadline 组 sem_timedwait/sem_clockwait）按 `factor` 缩放。
///
/// `session` 必须是 [`Session::with_write`] 授出的写会话（安装要写目标内存）；
/// `stream` 是与目标内载荷的连接，握手须声明 `Hook`（发 `ScaleClock`）与
/// `InstallHook`（解析钩子体）。`AllocExec` 不需要：本安装器不分配 trampoline。
///
/// 目标须是 64 位 x86_64 ELF 主映像；只改写**主映像**对表内 API 的导入 GOT 槽，
/// 不改共享库自己的槽或 libc/vDSO 实现入口（其它 DSO 与 libc 内部直达调用不在
/// 覆盖内）。`stream` 必须连接到 `session` 所属目标内的载荷（协议握手不携带 pid，
/// 本函数不校验流与目标的对应关系，调用方负责配对）。先解析全部钩子体并刷新每个
/// 槽的原值，再写槽，最后发 `ScaleClock`；失败会回滚已写槽（回滚失败会与原始错误
/// 一起报出），此时不返回 [`InstalledClockHooks`]。
///
/// 本函数不是幂等的：同一目标上重复调用会看到槽已指向**本次解析出的**钩子体并
/// 报错；不同载荷实例的 body 地址不会触发该检查（会覆盖槽并把旧 body 记为
/// previous）。调用方应先 [`remove_clock_speed`]，再重新安装（只想改 factor 时
/// 直接发 [`wire::scale_clock`] 即可）。`Session` 的写路径不串行化，调用方须保证
/// 安装/卸载期间没有并发写同一 `Session`。
///
/// # Errors
/// 因子非正/非有限；握手未声明 `Hook` 或 `InstallHook`；会话未授予写权限；目标
/// 不是 64 位 x86_64 ELF；目标没有导入表内任何可钩 API；GOT 槽未映射或重复；载荷
/// 解析不到钩子体；槽已指向本次解析出的钩子体；写目标内存失败。
pub fn install_clock_speed<S>(
    stream: &mut S,
    handshake: &Handshake,
    session: &Session,
    factor: f64,
) -> Result<InstalledClockHooks, HostError>
where
    S: Read + Write,
{
    if !factor.is_finite() || factor <= 0.0 {
        return Err(HostError::Proc(format!(
            "scale-clock factor must be positive and finite, got {factor}"
        )));
    }
    if !handshake.supports(Capability::Hook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability hook in the handshake; refusing to install clock hooks it cannot support",
        ));
    }
    if !session.write_allowed() {
        return Err(HostError::CapabilityDenied(
            "clock-speed installation requires a write session (with_write); read-only sessions never write",
        ));
    }
    let main = live_main_elf(session.process())?;
    check_target_elf(main.arch, main.container, &main.path)?;
    let names: Vec<&str> = SPEED_HOOK_APIS.iter().map(|(name, _)| *name).collect();
    let probe = time_probe(session.process(), &names)?;
    if probe.apis.is_empty() {
        return Err(HostError::Proc(format!(
            "target imports none of the hookable time APIs: {}",
            names.join(", ")
        )));
    }
    let mut slots: Vec<(u64, &str)> = Vec::new();
    for api in &probe.apis {
        if api.where_ == "unmapped" || api.got_slot == 0 {
            return Err(HostError::Proc(format!(
                "clock API {} has no mapped GOT slot (slot {:#x} value {:#x})",
                api.name, api.got_slot, api.value
            )));
        }
        if let Some((_, other)) = slots.iter().find(|(slot, _)| *slot == api.got_slot) {
            return Err(HostError::Proc(format!(
                "clock APIs {other} and {} share the GOT slot {:#x}; refusing conflicting hooks",
                api.name, api.got_slot
            )));
        }
        slots.push((api.got_slot, api.name.as_str()));
    }
    // Resolve every body before touching the target: a payload that lacks one hook
    // body leaves the target untouched.
    let mut resolved: Vec<(&TimeApi, u64)> = Vec::with_capacity(probe.apis.len());
    for api in &probe.apis {
        let Some(body_name) = hook_body_for(&api.name) else {
            return Err(HostError::Proc(format!(
                "no hook body configured for clock API {}",
                api.name
            )));
        };
        let body = wire::resolve_hook_body(stream, handshake, body_name)?;
        // mutate: M3 (an empty hook body is written into its slot instead of being refused).
        if body == 0 {
            return Err(HostError::Proc(format!(
                "payload resolved an empty hook body for {}",
                api.name
            )));
        }
        resolved.push((api, body));
    }
    // Read each slot's current 8 bytes right before planning the writes: the target
    // may have resolved a lazy slot since the probe, and restore must write back the
    // value that was actually replaced.
    let mut hooks: Vec<InstalledClockHook> = Vec::with_capacity(resolved.len());
    let mut restores: Vec<Restore> = Vec::with_capacity(resolved.len());
    for (api, body) in resolved {
        let slot = api.got_slot;
        let bytes = session.process().read_absolute(slot, 8).map_err(|error| {
            HostError::Proc(format!(
                "read clock GOT slot {} at {slot:#x}: {error}",
                api.name
            ))
        })?;
        let original: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
            HostError::Proc(format!(
                "short read of clock GOT slot {} at {slot:#x}: {} bytes",
                api.name,
                bytes.len()
            ))
        })?;
        let previous = u64::from_le_bytes(original);
        // mutate: M10 (an already-redirected slot is accepted and overwritten).
        if previous == body {
            return Err(HostError::Proc(format!(
                "clock API {} already points at its hook body at {slot:#x}; remove the installed hooks before reinstalling",
                api.name
            )));
        }
        hooks.push(InstalledClockHook {
            api: api.name.clone(),
            body,
            slot,
            previous,
        });
        restores.push(Restore { slot, original });
    }
    let pid = session.process().pid();
    let boot_token = session.process().boot_token().to_owned();
    let mut installed_hooks = Vec::with_capacity(hooks.len());
    let mut installed_restores = Vec::with_capacity(restores.len());
    // mutate: M4 (the factor is sent before the slots are written).
    for (info, restore) in hooks.into_iter().zip(restores) {
        if let Err(error) = session.write_bytes(info.slot, &info.body.to_le_bytes()) {
            let rollback = restore_all(session, &installed_restores);
            return Err(with_rollback(
                &format!("write clock GOT slot for {}", info.api),
                error,
                rollback,
            ));
        }
        installed_hooks.push(info);
        installed_restores.push(restore);
    }
    // mutate: M5 (a refused factor leaves the redirected slots in place).
    if let Err(error) = wire::scale_clock(stream, handshake, factor) {
        let rollback = restore_all(session, &installed_restores);
        return Err(with_rollback("scale clock", error, rollback));
    }
    Ok(InstalledClockHooks {
        hooks: installed_hooks,
        restores: installed_restores,
        factor,
        pid,
        boot_token,
    })
}

/// 卸载 [`install_clock_speed`] 装上的全部 GOT 槽，按安装的逆序写回原 8 字节。
///
/// 先核对 `session` 属于安装时那个进程（pid + boot token）：拿别的会话的句柄调用
/// 会直接报错，不把旧槽地址写进别的目标。每一处槽都会尝试恢复；若多处失败，返回
/// 第一处错误（调用方可用同一句柄重试）。不重置载荷里的 factor。
///
/// # Errors
/// 会话不是安装时的目标进程；任一写回失败。
pub fn remove_clock_speed(
    session: &Session,
    installed: &InstalledClockHooks,
) -> Result<(), HostError> {
    let pid = session.process().pid();
    let boot_token = session.process().boot_token();
    if !same_target(installed.pid, &installed.boot_token, pid, boot_token) {
        let detail = if installed.pid != pid {
            format!("pid {} != pid {pid}", installed.pid)
        } else {
            format!("boot token mismatch on pid {pid}")
        };
        return Err(HostError::Proc(format!(
            "installed clock hooks do not belong to this session ({detail}); refusing to write their addresses into another target"
        )));
    }
    restore_all(session, &installed.restores)
}

fn same_target(installed_pid: i32, installed_token: &str, pid: i32, boot_token: &str) -> bool {
    // mutate: M7 (the boot token is not checked) / M8 (the pid is not checked).
    installed_pid == pid && installed_token == boot_token
}

fn restore_all(session: &Session, restores: &[Restore]) -> Result<(), HostError> {
    let mut first_error = None;
    for restore in restores.iter().rev() {
        if let Err(error) = session.write_bytes(restore.slot, &restore.original) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn with_rollback(context: &str, error: HostError, rollback: Result<(), HostError>) -> HostError {
    match rollback {
        Ok(()) => error,
        // mutate: M6 (a failed rollback is swallowed; the original error is reported alone).
        Err(rollback_error) => HostError::Proc(format!(
            "{context}: {error}; rolling back installed hooks failed: {rollback_error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::{Cursor, Read, Write};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use kotama_proto::{Frame, Handshake, Request, Response, PROTO_VERSION};

    use super::*;
    use crate::exports;
    use crate::TargetProcess;

    type RequestObserver = Box<dyn FnMut(&Request)>;

    /// 一个按脚本回包并记下宿主发出的请求的流。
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
            if self.on_request.is_none() {
                return;
            }
            loop {
                let rest = &self.written[self.parsed_len..];
                if rest.len() < 4 {
                    break;
                }
                let length = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                if rest.len() < 4 + length {
                    break;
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

    fn handshake() -> Handshake {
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

    /// The table is the one source for both the probe's request names and the
    /// body each API maps to: a row lost here silently shrinks the coverage
    /// (every speed group, in the probe's name order).
    #[test]
    fn the_table_covers_every_speed_group_in_probe_order() {
        assert_eq!(
            SPEED_HOOK_APIS,
            [
                ("clock_gettime", "scale-clock-gettime"),
                ("gettimeofday", "scale-gettimeofday"),
                ("time", "scale-time"),
                ("nanosleep", "scale-nanosleep"),
                ("usleep", "scale-usleep"),
                ("sleep", "scale-sleep"),
                ("clock_nanosleep", "scale-clock-nanosleep"),
                ("clock_getres", "scale-clock-getres"),
                ("poll", "scale-poll"),
                ("ppoll", "scale-ppoll"),
                ("select", "scale-select"),
                ("pselect", "scale-pselect"),
                ("epoll_wait", "scale-epoll-wait"),
                ("epoll_pwait", "scale-epoll-pwait"),
                ("epoll_pwait2", "scale-epoll-pwait2"),
                ("alarm", "scale-alarm"),
                ("setitimer", "scale-setitimer"),
                ("getitimer", "scale-getitimer"),
                ("sigtimedwait", "scale-sigtimedwait"),
                ("timer_create", "scale-timer-create"),
                ("timer_settime", "scale-timer-settime"),
                ("timer_gettime", "scale-timer-gettime"),
                ("timer_getoverrun", "scale-timer-getoverrun"),
                ("timer_delete", "scale-timer-delete"),
                ("sem_timedwait", "scale-sem-timedwait"),
                ("sem_clockwait", "scale-sem-clockwait"),
            ]
        );
        // Every hookable name is in the probe's default list, so a target that
        // imports only one of them still shows up in a default diagnosis.
        for (api, _) in SPEED_HOOK_APIS {
            assert!(
                crate::time_probe::DEFAULT_TIME_APIS.contains(api),
                "{api} is missing from the probe's default list"
            );
        }
    }

    /// 架构门不能只测纯函数：真实 32 位 x86 目标必须在 `time_probe`/请求之前
    /// 被 `install_clock_speed` 拒绝。
    #[test]
    fn install_refuses_a_32_bit_target_before_any_request() {
        let Some(spawned) = crate::test_support::Spawned::i386_loop() else {
            eprintln!("skip: no as/ld to build the i386 probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open the i386 target");
        let session = Session::with_write(process).expect("with_write");
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("a 32-bit target is refused before any request");
        assert!(error.to_string().contains("64-bit x86_64 ELF"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    #[test]
    fn an_invalid_factor_is_refused_before_touching_the_target_or_payload() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);
        for factor in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            let mut stream = Script::new(&[]);
            let error = install_clock_speed(&mut stream, &handshake(), &session, factor)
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
    }

    #[test]
    fn a_payload_without_hook_or_a_read_only_session_is_refused_before_any_request() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);

        let mut without_hook = handshake();
        without_hook
            .capabilities
            .retain(|capability| *capability != Capability::Hook);
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &without_hook, &session, 2.0)
            .expect_err("a payload without Hook is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("capability hook"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");

        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("a read-only session is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert!(error.to_string().contains("write session"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    #[test]
    fn a_target_without_time_imports_is_refused_before_any_request() {
        let Some(spawned) = crate::test_support::Spawned::busy_loop() else {
            eprintln!("skip: no cc to build the busy-loop probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open the busy loop");
        let session = Session::with_write(process).expect("with_write");
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("a target with no hookable time imports is refused");
        assert!(
            error
                .to_string()
                .contains("imports none of the hookable time APIs"),
            "{error}"
        );
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    #[test]
    fn an_empty_hook_body_is_refused_before_any_slot_is_written() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        let mut stream = Script::new(&[Response::HookBody { entry: 0 }]);
        let session = Session::with_write(process).expect("with_write");
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("an empty hook body is refused");
        assert!(error.to_string().contains("empty hook body"), "{error}");
        assert_eq!(stream.requests().len(), 1, "stops at the empty body");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the untouched slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} untouched", api.name);
        }
    }

    #[test]
    fn an_unmapped_clock_slot_is_refused_before_any_request() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        let session = Session::with_write(process).expect("with_write");
        session
            .write_bytes(probe.apis[0].got_slot, &0u64.to_le_bytes())
            .expect("zero the first slot");
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("a zeroed clock slot is refused");
        assert!(error.to_string().contains("no mapped GOT slot"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
        session
            .write_bytes(probe.apis[0].got_slot, &probe.apis[0].value.to_le_bytes())
            .expect("restore the first slot");
        session
            .write_bytes(probe.apis[1].got_slot, &0xdead_beefu64.to_le_bytes())
            .expect("point the second slot at an unmapped value");
        let mut stream = Script::new(&[]);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("an unmapped nonzero slot is refused");
        assert!(error.to_string().contains("no mapped GOT slot"), "{error}");
        assert!(stream.written.is_empty(), "no request reaches the payload");
    }

    #[test]
    fn an_already_redirected_slot_is_refused_before_any_write() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let session = Session::with_write(process).expect("with_write");
        session
            .write_bytes(probe.apis[0].got_slot, &body.to_le_bytes())
            .expect("simulate a previous install");
        let responses: Vec<Response> = (0..3).map(|_| Response::HookBody { entry: body }).collect();
        let mut stream = Script::new(&responses);
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("an already redirected slot is refused");
        assert!(
            error
                .to_string()
                .contains("already points at its hook body"),
            "{error}"
        );
        assert_eq!(
            stream.requests().len(),
            3,
            "bodies are resolved before the check"
        );
        for api in probe.apis.iter().skip(1) {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the untouched slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} untouched", api.name);
        }
    }

    /// 只导入 `nanosleep` 的目标（`sleep` 的形状）：等待组让它可被缩放——
    /// 恰好一只钩子落在 `nanosleep` 槽，体名 `scale-nanosleep`，不分配 trampoline。
    #[test]
    fn a_nanosleep_only_target_gets_its_nanosleep_slot_redirected() {
        let Some(spawned) = crate::test_support::Spawned::nanosleeper() else {
            eprintln!("skip: no cc to build the nanosleeper probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open the nanosleeper");
        let probe = time_probe(
            &process,
            &[
                "clock_gettime",
                "gettimeofday",
                "time",
                "nanosleep",
                "usleep",
            ],
        )
        .expect("probe the nanosleeper");
        assert_eq!(probe.apis.len(), 1, "{:?}", probe.apis);
        assert_eq!(probe.apis[0].name, "nanosleep");
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let responses: Vec<Response> =
            vec![Response::HookBody { entry: body }, Response::ClockScaled];
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 3.0)
            .expect("install the nanosleep hook");
        assert_eq!(installed.hooks().len(), 1);
        assert_eq!(installed.hooks()[0].api, "nanosleep");
        assert_eq!(installed.hooks()[0].slot, probe.apis[0].got_slot);
        assert_eq!(installed.hooks()[0].previous, probe.apis[0].value);
        assert_eq!(
            request_body_names(&stream.requests()),
            vec!["scale-nanosleep"],
            "the wait-group body is resolved by its own name"
        );
        let slot = session
            .process()
            .read_absolute(probe.apis[0].got_slot, 8)
            .expect("read the redirected slot");
        assert_eq!(slot, body.to_le_bytes());
        remove_clock_speed(&session, &installed).expect("remove");
        let slot = session
            .process()
            .read_absolute(probe.apis[0].got_slot, 8)
            .expect("read the restored slot");
        assert_eq!(slot, probe.apis[0].value.to_le_bytes());
    }

    /// 懒绑定目标：三只 API 的槽都指向 PLT 桩，安装器把主映像 GOT 槽改写成钩子
    /// 体，最后才发 `ScaleClock`；卸载把原 PLT 值写回。
    #[test]
    fn lazy_clock_imports_are_redirected_through_their_got_slots_and_restored() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3, "all three clock imports are reported");
        for api in &probe.apis {
            assert_eq!(
                api.where_, "plt-stub",
                "{} should be an unresolved PLT stub: {api:?}",
                api.name
            );
        }
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 2.5)
            .expect("install the lazy clock hooks");
        assert_eq!(installed.factor(), 2.5);
        assert_eq!(installed.hooks().len(), 3);
        for api in &probe.apis {
            let hook = installed
                .hooks()
                .iter()
                .find(|hook| hook.api == api.name)
                .unwrap_or_else(|| panic!("{} is reported installed", api.name));
            assert_eq!(hook.body, body);
            assert_eq!(hook.slot, api.got_slot);
            assert_eq!(hook.previous, api.value);
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the redirected slot");
            assert_eq!(
                slot,
                body.to_le_bytes(),
                "{} slot points at the body",
                api.name
            );
        }
        let requests = stream.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            request_body_names(&requests),
            vec!["scale-clock-gettime", "scale-gettimeofday", "scale-time"]
        );
        assert!(!requests
            .iter()
            .any(|r| matches!(r, Request::AllocExec { .. })));
        assert_eq!(
            requests[3],
            Request::ScaleClock {
                factor_bits: 2.5f64.to_bits(),
            }
        );
        remove_clock_speed(&session, &installed).expect("remove the lazy clock hooks");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the restored slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} slot restored", api.name);
        }
    }

    /// 已解析到共享库实现的目标：`where_` 是 `other`，仍只改主映像 GOT 槽；不请求
    /// `AllocExec`，不碰共享库入口。
    #[test]
    fn resolved_clock_imports_are_redirected_through_their_got_slots_and_restored() {
        let Some(spawned) = crate::test_support::Spawned::fake_clock() else {
            eprintln!("skip: no cc to build the fake clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open fake clock target");
        let deadline = Instant::now() + Duration::from_secs(5);
        let probe = loop {
            let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
                .expect("probe fake clock target");
            let settled =
                probe.apis.len() == 3 && probe.apis.iter().all(|api| api.where_ != "plt-stub");
            if settled {
                break probe;
            }
            assert!(
                Instant::now() < deadline,
                "clock imports never resolved: {probe:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        for api in &probe.apis {
            assert_eq!(
                api.where_, "other",
                "{} belongs to libfakeclock: {api:?}",
                api.name
            );
        }
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let shared_entries: Vec<(u64, Vec<u8>)> = probe
            .apis
            .iter()
            .map(|api| {
                (
                    api.value,
                    process
                        .read_absolute(api.value, 16)
                        .expect("read the shared entry before install"),
                )
            })
            .collect();
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 4.0)
            .expect("install the resolved clock hooks");
        assert_eq!(installed.factor(), 4.0);
        assert_eq!(installed.hooks().len(), 3);
        for api in &probe.apis {
            let hook = installed
                .hooks()
                .iter()
                .find(|hook| hook.api == api.name)
                .unwrap_or_else(|| panic!("{} is reported installed", api.name));
            assert_eq!(hook.body, body);
            assert_eq!(hook.slot, api.got_slot);
            assert_eq!(hook.previous, api.value);
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the redirected slot");
            assert_eq!(
                slot,
                body.to_le_bytes(),
                "{} slot points at the body",
                api.name
            );
        }
        for (entry, original) in &shared_entries {
            let current = session
                .process()
                .read_absolute(*entry, 16)
                .expect("read the shared entry after install");
            assert_eq!(
                &current, original,
                "a shared library entry must not be touched"
            );
        }
        let requests = stream.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            request_body_names(&requests),
            vec!["scale-clock-gettime", "scale-gettimeofday", "scale-time"]
        );
        assert!(!requests
            .iter()
            .any(|r| matches!(r, Request::AllocExec { .. })));
        assert_eq!(
            requests[3],
            Request::ScaleClock {
                factor_bits: 4.0f64.to_bits(),
            }
        );
        remove_clock_speed(&session, &installed).expect("remove the resolved clock hooks");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the restored slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} slot restored", api.name);
        }
    }

    /// 钩子槽写上后 `ScaleClock` 被载荷拒绝：安装器必须把已写的 GOT 槽全部写回
    /// 原来的 PLT 桩值，并且不返回句柄。
    #[test]
    fn a_refused_scale_clock_rolls_back_the_redirected_slots() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        for api in &probe.apis {
            assert_eq!(api.where_, "plt-stub", "{} is lazy: {api:?}", api.name);
        }
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let mut responses: Vec<Response> =
            (0..3).map(|_| Response::HookBody { entry: body }).collect();
        responses.push(Response::Error {
            code: -32008,
            message: "scale-clock factor rejected".into(),
        });
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let error = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect_err("the payload refuses the factor");
        assert!(
            error.to_string().contains("-32008")
                && error.to_string().contains("scale-clock factor rejected"),
            "{error}"
        );
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the rolled-back slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} rolled back", api.name);
        }
        let requests = stream.requests();
        assert_eq!(requests.len(), 4);
        assert!(matches!(requests.last(), Some(Request::ScaleClock { .. })));
    }

    /// `ScaleClock` 必须在三个槽都写完以后才发出：观察者流在收到该请求的
    /// 那一刻用另一只进程句柄读槽，看到的是钩子体地址而不是原值。
    #[test]
    fn scale_clock_is_sent_only_after_all_slots_are_written() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let slots: Vec<u64> = probe.apis.iter().map(|api| api.got_slot).collect();
        let observer = Rc::new(RefCell::new(
            TargetProcess::open(spawned.pid()).expect("open the observation handle"),
        ));
        let observed = Rc::new(RefCell::new(Vec::new()));
        let observer_handle = Rc::clone(&observer);
        let observed_handle = Rc::clone(&observed);
        // A spare ClockScaled: a mutant that sends the factor before the slot
        // writes must fail on what the observer saw, not on a script that ran
        // dry at the second request.
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain([Response::ClockScaled, Response::ClockScaled])
            .collect();
        let mut stream = Script::new(&responses).with_observer(move |request| {
            if matches!(request, Request::ScaleClock { .. }) {
                let target = observer_handle.borrow();
                let all_written = slots.iter().all(|slot| {
                    target
                        .read_absolute(*slot, 8)
                        .expect("read a slot while ScaleClock is on the wire")
                        == body.to_le_bytes()
                });
                observed_handle.borrow_mut().push(all_written);
            }
        });
        let session = Session::with_write(process).expect("with_write");
        let installed =
            install_clock_speed(&mut stream, &handshake(), &session, 2.0).expect("install");
        assert_eq!(installed.hooks().len(), 3);
        remove_clock_speed(&session, &installed).expect("remove");
        assert_eq!(
            observed.borrow().as_slice(),
            &[true],
            "ScaleClock must be observed after the slot writes"
        );
    }

    #[test]
    fn with_rollback_reports_both_errors_and_keeps_the_original_when_clean() {
        let original = with_rollback(
            "scale clock",
            HostError::Proc("payload refused".into()),
            Err(HostError::Proc("slot write failed".into())),
        );
        let text = original.to_string();
        assert!(
            text.contains("payload refused")
                && text.contains("slot write failed")
                && text.contains("rolling back"),
            "{text}"
        );
        let kept = with_rollback(
            "scale clock",
            HostError::Proc("payload refused".into()),
            Ok(()),
        );
        assert_eq!(kept.to_string(), "proc: payload refused");
    }

    #[test]
    fn same_target_requires_both_the_pid_and_the_boot_token() {
        assert!(same_target(7, "token", 7, "token"));
        assert!(!same_target(7, "token", 8, "token"));
        assert!(!same_target(7, "token", 7, "other-token"));
    }

    #[test]
    fn remove_checks_the_pid_and_boot_token_sides_separately() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let session = Session::read_only(process);
        let pid = session.process().pid();
        let token = session.process().boot_token().to_owned();
        let base = || InstalledClockHooks {
            hooks: Vec::new(),
            restores: Vec::new(),
            factor: 1.0,
            pid,
            boot_token: token.clone(),
        };
        remove_clock_speed(&session, &base()).expect("matching identity with no restores");

        let mut wrong_token = base();
        wrong_token.boot_token.push_str("-changed");
        let error = remove_clock_speed(&session, &wrong_token).expect_err("token mismatch");
        assert!(error.to_string().contains("boot token mismatch"), "{error}");
        assert!(error.to_string().contains("do not belong"), "{error}");

        let wrong_pid = InstalledClockHooks {
            hooks: Vec::new(),
            restores: Vec::new(),
            factor: 1.0,
            pid: pid.wrapping_add(1),
            boot_token: token,
        };
        let error = remove_clock_speed(&session, &wrong_pid).expect_err("pid mismatch");
        assert!(error.to_string().contains("pid"), "{error}");
        assert!(error.to_string().contains("do not belong"), "{error}");
    }

    /// 侦察快照与写入之间槽被解析/改写：安装器在写前重读，`previous` 与回滚
    /// 都用新值，而不是 `time_probe` 的旧快照。
    #[test]
    fn the_slot_value_is_re_read_after_the_probe_before_overwriting() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        assert_eq!(probe.apis.len(), 3);
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let slot = probe.apis[0].got_slot;
        let fresh = 0x1234_5678u64;
        let mutator = Rc::new(RefCell::new(
            Session::with_write(TargetProcess::open(spawned.pid()).expect("open the mutator"))
                .expect("mutator with_write"),
        ));
        let mutated = Rc::new(Cell::new(false));
        let mutator_handle = Rc::clone(&mutator);
        let mutated_handle = Rc::clone(&mutated);
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&responses).with_observer(move |request| {
            if matches!(request, Request::InstallHook { .. }) && !mutated_handle.replace(true) {
                mutator_handle
                    .borrow()
                    .write_bytes(slot, &fresh.to_le_bytes())
                    .expect("rewrite the slot after the probe");
            }
        });
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect("install after the slot changed");
        let first = installed
            .hooks()
            .iter()
            .find(|hook| hook.api == probe.apis[0].name)
            .expect("the first API is hooked");
        assert_eq!(first.previous, fresh, "previous is the re-read slot value");
        remove_clock_speed(&session, &installed).expect("remove");
        let restored = session
            .process()
            .read_absolute(slot, 8)
            .expect("read the restored slot");
        assert_eq!(
            restored,
            fresh.to_le_bytes(),
            "restore writes the re-read value"
        );
        assert!(mutated.get());
    }

    #[test]
    fn remove_refuses_a_handle_from_another_session_and_leaves_the_target_alone() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
            .expect("probe lazy clock target");
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain(std::iter::once(Response::ClockScaled))
            .collect();
        let mut stream = Script::new(&responses);
        let session = Session::with_write(process).expect("with_write");
        let installed = install_clock_speed(&mut stream, &handshake(), &session, 2.0)
            .expect("install the clock hooks");
        let self_process =
            TargetProcess::open(std::process::id() as i32).expect("open the test process");
        let other = Session::read_only(self_process);
        let error = remove_clock_speed(&other, &installed)
            .expect_err("another session must not write these slot addresses");
        assert!(
            error.to_string().contains("do not belong to this session"),
            "{error}"
        );
        assert!(error.to_string().contains("pid"), "{error}");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the still-installed slot");
            assert_eq!(slot, body.to_le_bytes(), "{} slot unchanged", api.name);
        }
        remove_clock_speed(&session, &installed).expect("remove with the owning session");
        for api in &probe.apis {
            let slot = session
                .process()
                .read_absolute(api.got_slot, 8)
                .expect("read the restored slot");
            assert_eq!(slot, api.value.to_le_bytes(), "{} restored", api.name);
        }
    }

    /// 真载荷端到端：own-launch 拉起一个先 `usleep` 再循环（每轮睡 50ms、打印
    /// 三只时钟）的目标。一个回合是懒绑定（安装时三只时钟槽仍是 PLT 桩；`usleep`
    /// 已被开头的 2 秒睡调用解析），另一个回合目标先调用三只 API、打印 `ready`
    /// 再睡（安装时槽已解析到 libc/vDSO）。两组都装上后，四轮 50ms 的睡在程序自己
    /// 的时钟上仍是约 200ms（读组与等待组一致），而墙钟只走了约 20ms（factor 10）。
    /// 只由 `KOTAMA_LIVE_E2E=1` + `KOTAMA_PAYLOAD_SO` 开启。
    #[test]
    fn live_e2e_a_preloaded_targets_clock_scales_through_the_installed_hooks() {
        if std::env::var_os("KOTAMA_LIVE_E2E").is_none() {
            eprintln!("skip: set KOTAMA_LIVE_E2E=1 to run the live speed e2e");
            return;
        }
        let Ok(payload) = std::env::var("KOTAMA_PAYLOAD_SO") else {
            eprintln!("skip: set KOTAMA_PAYLOAD_SO=<libkotama_payload.so>");
            return;
        };
        let payload = std::fs::canonicalize(&payload).expect("payload path");
        let dir = std::env::temp_dir().join(format!(
            "kotama-speed-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir(&dir).expect("make e2e dir");
        struct DirGuard(std::path::PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _dir_guard = DirGuard(dir.clone());
        let source = dir.join("scaled.c");
        let binary = dir.join("scaled");
        std::fs::write(
            &source,
            concat!(
                "#include <stdio.h>\n#include <time.h>\n#include <sys/time.h>\n#include <unistd.h>\n",
                "volatile long sink;\n",
                "int main(int argc, char **argv) {\n",
                "  if (argc > 1) {\n",
                "    struct timespec ts;\n",
                "    struct timeval tv;\n",
                "    clock_gettime(CLOCK_MONOTONIC, &ts);\n",
                "    gettimeofday(&tv, 0);\n",
                "    sink = ts.tv_sec + tv.tv_sec + time(0);\n",
                "    printf(\"ready\\n\");\n",
                "    fflush(stdout);\n",
                "  }\n",
                "  usleep(2000000);\n",
                "  for (int i = 0; i < 80; i++) {\n",
                "    struct timespec ts;\n",
                "    struct timeval tv;\n",
                "    clock_gettime(CLOCK_MONOTONIC, &ts);\n",
                "    gettimeofday(&tv, 0);\n",
                "    time_t t = time(0);\n",
                "    printf(\"%lld %lld %ld\\n\", (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec, (long long)tv.tv_sec * 1000000LL + tv.tv_usec, (long)t);\n",
                "    fflush(stdout);\n",
                "    usleep(50000);\n",
                "  }\n",
                "  return 0;\n",
                "}\n",
            ),
        )
        .expect("write e2e target source");
        if crate::test_support::cc(&[
            std::ffi::OsStr::new("-O0"),
            std::ffi::OsStr::new("-o"),
            binary.as_os_str(),
            source.as_os_str(),
        ])
        .is_none()
        {
            eprintln!("skip: no cc to build the speed e2e target");
            return;
        }
        let binary_text = binary.to_string_lossy().into_owned();
        for warm in [false, true] {
            let command = if warm {
                vec![binary_text.clone(), "warm".to_owned()]
            } else {
                vec![binary_text.clone()]
            };
            let mut launched = crate::launch::launch_piped(
                payload.to_str().expect("utf-8 payload path"),
                &command,
            )
            .expect("launch the scaled target with the payload");
            let handshake =
                crate::wire::handshake(&mut launched.stream).expect("payload handshake");
            assert!(
                handshake.capabilities.contains(&Capability::Hook),
                "the payload declares Hook: {:?}",
                handshake.capabilities
            );
            let stdout = launched.stdout.take().expect("piped stdout");
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            if warm {
                let read = std::io::BufRead::read_line(&mut reader, &mut line)
                    .expect("read the ready line");
                assert_ne!(read, 0, "warm target exited before ready");
                assert_eq!(line.trim(), "ready");
            }
            let pid = i32::try_from(launched.child.id()).expect("pid fits i32");
            let process = TargetProcess::open(pid).expect("open the scaled target");
            let probe = time_probe(&process, &["clock_gettime", "gettimeofday", "time"])
                .expect("probe the scaled target");
            assert_eq!(probe.apis.len(), 3, "all three clock APIs are imported");
            for api in &probe.apis {
                if warm {
                    assert_ne!(
                        api.where_, "plt-stub",
                        "warm target's {} slot should be resolved: {api:?}",
                        api.name
                    );
                } else {
                    assert_eq!(
                        api.where_, "plt-stub",
                        "cold target's {} slot should be lazy: {api:?}",
                        api.name
                    );
                }
            }
            let session = Session::with_write(process).expect("with_write");
            let installed = install_clock_speed(&mut launched.stream, &handshake, &session, 10.0)
                .expect("install the speed hooks");
            assert_eq!(
                installed.hooks().len(),
                4,
                "three clock APIs and usleep are hooked"
            );
            for _ in 0..3 {
                line.clear();
                let read = std::io::BufRead::read_line(&mut reader, &mut line)
                    .expect("read a scaled line");
                assert_ne!(read, 0, "target exited before producing a line");
            }
            line.clear();
            assert!(
                std::io::BufRead::read_line(&mut reader, &mut line)
                    .expect("read the first scaled line")
                    > 0,
                "target exited before the measured lines"
            );
            let parse = |line: &str| -> (u128, u128, i64) {
                let mut fields = line.split_whitespace();
                let mono = fields
                    .next()
                    .expect("mono field")
                    .parse::<u128>()
                    .expect("mono parses");
                let real = fields
                    .next()
                    .expect("real field")
                    .parse::<u128>()
                    .expect("real parses");
                let secs = fields
                    .next()
                    .expect("time field")
                    .parse::<i64>()
                    .expect("time parses");
                assert!(fields.next().is_none(), "exactly three fields: {line}");
                (mono, real, secs)
            };
            let (first_mono, first_real, first_secs) = parse(&line);
            let mut last_line = String::new();
            let wall_started = std::time::Instant::now();
            for _ in 0..4 {
                last_line.clear();
                let read = std::io::BufRead::read_line(&mut reader, &mut last_line)
                    .expect("read a later scaled line");
                assert_ne!(read, 0, "target exited while measuring");
            }
            let wall = wall_started.elapsed();
            let (last_mono, last_real, last_secs) = parse(&last_line);
            let virtual_mono = last_mono - first_mono;
            let virtual_real_ns = (last_real - first_real) * 1000;
            // Four sleeps of 50 ms of virtual time: the program sees them as 200 ms.
            // The target's own overhead between sleeps is scaled too, so the band
            // is wide: four 50 ms waits read as 200 ms plus a little.
            assert!(
                (120_000_000..700_000_000).contains(&virtual_mono),
                "warm={warm}: four 50 ms waits read as about 200 ms: virtual={virtual_mono}ns"
            );
            assert!(
                (120_000_000..700_000_000).contains(&virtual_real_ns),
                "warm={warm}: realtime agrees with monotonic: virtual={virtual_real_ns}ns"
            );
            // `time()` shares the scaled state with `gettimeofday`: the target
            // samples the two back to back in one loop iteration, so they agree
            // on the second unless the boundary falls between the calls.
            for (real, secs) in [(first_real, first_secs), (last_real, last_secs)] {
                assert!(
                    (secs as i128 - (real / 1_000_000) as i128).abs() <= 1,
                    "warm={warm}: time() agrees with gettimeofday on the second: {secs}s vs {real}us"
                );
            }
            // ... while at most a quarter of that really passed.
            let wall_ns = wall.as_nanos();
            assert!(
                wall_ns * 4 < virtual_mono && wall < std::time::Duration::from_millis(250),
                "warm={warm}: factor 10 makes 200 ms of waits take about 20 ms of wall time: {wall:?}"
            );
        }
    }

    /// 一个声明 `Identify` 的握手：通道的绑定要问载荷它是谁。
    fn identifying_handshake() -> Handshake {
        let mut handshake = handshake();
        handshake.capabilities.push(Capability::Identify);
        handshake
    }

    /// 把 `lazy_clock` 目标装上钩子，再备一次 `Identify` 回答：通道的夹具。
    /// 回答里 `Identify` 在三个 `HookBody` 与一个 `ClockScaled` 之后——安装先于绑定。
    fn installed_with_identity(
        spawned: &crate::test_support::Spawned,
        reported_pid: u32,
    ) -> (
        std::sync::Arc<Session>,
        Handshake,
        Script,
        InstalledClockHooks,
    ) {
        let process = TargetProcess::open(spawned.pid()).expect("open lazy clock target");
        let body = exports::remote_symbol(&process, "libc.so.6!getpid")
            .expect("resolve getpid")
            .into_iter()
            .next()
            .expect("libc exports getpid")
            .address;
        let responses: Vec<Response> = (0..3)
            .map(|_| Response::HookBody { entry: body })
            .chain([
                Response::ClockScaled,
                Response::Identity { pid: reported_pid },
            ])
            .collect();
        let mut stream = Script::new(&responses);
        let session = std::sync::Arc::new(Session::with_write(process).expect("with_write"));
        let handshake = identifying_handshake();
        let installed = install_clock_speed(&mut stream, &handshake, &session, 2.0)
            .expect("install the lazy clock hooks");
        (session, handshake, stream, installed)
    }

    /// 通道的 `Identify` 绑定：载荷报的 pid 与会话目标一致才建得起来。
    #[test]
    fn a_channel_binds_only_to_the_process_the_payload_identifies_as() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        // Another process's number: the session targets the spawned process.
        let (session, handshake, stream, installed) =
            installed_with_identity(&spawned, pid.wrapping_add(1));
        let error = SpeedChannel::adopt(stream, handshake.clone(), session, installed)
            .expect_err("a payload in another process is refused");
        assert!(
            error.to_string().contains("refusing to bind the channel"),
            "{error}"
        );
        // The same process: the channel stands. A fresh target, because the
        // installer refuses to install over slots it already redirected.
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        let (session, handshake, stream, installed) = installed_with_identity(&spawned, pid);
        let channel = SpeedChannel::adopt(stream, handshake, session, installed).expect("adopts");
        assert_eq!(channel.pid(), spawned.pid());
        assert_eq!(channel.factor(), 2.0);
        assert!(channel.is_alive());
        assert_eq!(channel.hooks().len(), 3);
    }

    /// 通道拒绝接手别的会话装的钩子（pid 或 boot token 不同）。
    #[test]
    fn a_channel_refuses_hooks_installed_on_another_target() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        let (session, handshake, stream, installed) = installed_with_identity(&spawned, pid);
        // The host's own process is not the target the hooks went into.
        let other = TargetProcess::open(std::process::id() as i32).expect("open self");
        let other_session =
            std::sync::Arc::new(Session::with_write(other).expect("with_write self"));
        let error = SpeedChannel::adopt(stream, handshake, other_session, installed)
            .expect_err("hooks from another target are refused");
        assert!(
            error.to_string().contains("refusing to adopt them"),
            "{error}"
        );
        drop(session);
    }

    /// 运行期改 factor 只重发 `ScaleClock`，不动槽；因子非法时不碰流。
    #[test]
    fn a_live_channel_rescales_without_touching_the_slots() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        let (session, handshake, mut stream, installed) = installed_with_identity(&spawned, pid);
        // Two more rescales answer after the Identity the adopt will read.
        let extra = Script::new(&[Response::ClockScaled, Response::ClockScaled])
            .responses
            .into_inner();
        stream.responses.get_mut().extend_from_slice(&extra);
        let slots: Vec<(u64, Vec<u8>)> = installed
            .hooks()
            .iter()
            .map(|hook| {
                let value = session
                    .process()
                    .read_absolute(hook.slot, 8)
                    .expect("read slot");
                (hook.slot, value)
            })
            .collect();
        let channel = SpeedChannel::adopt(stream, handshake, session, installed).expect("adopts");
        // An invalid factor is refused before any byte goes out.
        let error = channel.set_factor(0.0).expect_err("zero is not a factor");
        assert!(error.to_string().contains("positive and finite"), "{error}");
        assert!(
            channel.status().sent_factors.is_empty(),
            "nothing sent for 0.0"
        );
        assert!(channel.is_alive());
        channel.set_factor(5.0).expect("rescale");
        assert_eq!(channel.factor(), 5.0);
        channel.set_factor(0.5).expect("rescale again");
        assert_eq!(channel.factor(), 0.5);
        assert_eq!(
            channel.status().sent_factors,
            vec![5.0, 0.5],
            "the two rescales, in order; the install's own ScaleClock predates the channel"
        );
        for (slot, value) in slots {
            let now = TargetProcess::open(spawned.pid())
                .expect("reopen the target")
                .read_absolute(slot, 8)
                .expect("read slot");
            assert_eq!(now, value, "slot {slot:#x} untouched by a rescale");
        }
    }

    /// 目标退出 / 流断开后通道标为 dead：之后再改 factor 直接报错，不碰流。
    #[test]
    fn a_dead_channel_refuses_further_rescales() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let mut spawned = spawned;
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        let (session, handshake, stream, installed) = installed_with_identity(&spawned, pid);
        let channel = SpeedChannel::adopt(stream, handshake, session, installed).expect("adopts");
        let _ = spawned.child.kill();
        let _ = spawned.child.wait();
        // The script is dry: the write goes out, the read hits EOF.
        let error = channel.set_factor(3.0).expect_err("no reply");
        assert!(error.to_string().contains("recv"), "{error}");
        assert!(!channel.is_alive());
        assert!(
            channel.status().sent_factors.is_empty(),
            "a failed write records no factor"
        );
        let error = channel
            .set_factor(4.0)
            .expect_err("dead channel answers nothing");
        assert!(error.to_string().contains("dead"), "{error}");
        assert!(
            channel.status().sent_factors.is_empty(),
            "a dead channel sends nothing"
        );
    }

    /// 并发改 factor 不会把帧写坏：每条 `ScaleClock` 都得到自己的 `ClockScaled`。
    #[test]
    fn concurrent_rescales_keep_the_frames_whole() {
        let Some(spawned) = crate::test_support::Spawned::lazy_clock() else {
            eprintln!("skip: no cc to build the lazy clock probe");
            return;
        };
        let pid = u32::try_from(spawned.pid()).expect("pid fits u32");
        // Install through the `Script`, then adopt over a `Duplex`: the channel
        // must be `Send` to be shared across scoped threads, and the script's
        // observer is an `Rc`. A bare `Cursor` would not do either - it writes
        // into the same buffer it reads from.
        let (session, handshake, _script, installed) = installed_with_identity(&spawned, pid);
        let mut replies = vec![Response::Identity { pid }];
        replies.extend(std::iter::repeat_n(Response::ClockScaled, 32));
        let stream = Duplex::framed(&replies);
        let channel = SpeedChannel::adopt(stream, handshake, session, installed).expect("adopts");
        std::thread::scope(|scope| {
            for index in 0..4u32 {
                let channel = &channel;
                scope.spawn(move || {
                    for step in 0..8u32 {
                        channel
                            .set_factor(1.0 + f64::from(index * 8 + step) * 0.25)
                            .expect("every rescale finds its own reply");
                    }
                });
            }
        });
        assert!(channel.is_alive());
        let status = channel.status();
        assert_eq!(
            status.sent_factors.len(),
            32,
            "32 rescales, every one answered"
        );
        let mut answered = status.sent_factors.clone();
        answered.sort_by(f64::total_cmp);
        let mut expected: Vec<f64> = (0..32u32).map(|i| 1.0 + f64::from(i) * 0.25).collect();
        expected.sort_by(f64::total_cmp);
        assert_eq!(answered, expected, "every factor went out exactly once");
    }

    /// The boot token is compared too: hooks recorded under the same pid but
    /// another boot token (the pid was reused) are refused before the stream
    /// is touched.
    ///
    /// mutate: M31 (the boot token is not compared)
    #[test]
    fn a_channel_refuses_hooks_recorded_under_another_boot_token() {
        let session = std::sync::Arc::new(
            Session::with_write(TargetProcess::open(std::process::id() as i32).expect("open self"))
                .expect("with_write self"),
        );
        let boot_token = session.process().boot_token().to_string();
        let hooks = InstalledClockHooks {
            hooks: Vec::new(),
            restores: Vec::new(),
            factor: 1.0,
            pid: std::process::id() as i32,
            boot_token: format!("{boot_token}-reused"),
        };
        let stream = Duplex::framed(&[Response::Identity {
            pid: std::process::id(),
        }]);
        let error = SpeedChannel::adopt(stream, identifying_handshake(), session, hooks)
            .expect_err("a reused pid's hooks are refused");
        assert!(
            error.to_string().contains("refusing to adopt them"),
            "{error}"
        );
    }

    /// A `Send` stream with pre-framed replies: reads come from the prepared
    /// buffer, writes go to a separate sink. `Script` cannot be shared across
    /// threads (its observer is an `Rc`), and a bare `Cursor` writes into the
    /// buffer it reads from.
    struct Duplex {
        replies: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Duplex {
        fn framed(responses: &[Response]) -> Self {
            let mut bytes = Vec::new();
            for response in responses {
                let frame = kotama_proto::encode(&Frame::Response(response.clone()))
                    .expect("response encodes");
                let length = u32::try_from(frame.len()).expect("small response");
                bytes.extend_from_slice(&length.to_le_bytes());
                bytes.extend_from_slice(&frame);
            }
            Self {
                replies: Cursor::new(bytes),
                written: Vec::new(),
            }
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.replies.read(buf)
        }
    }
}
