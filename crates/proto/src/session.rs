//! 会话与项目的可序列化模型。
//!
//! [`crate::Handshake`] 回答「对端能做什么」；这里回答「**这次**在跟谁做、
//! 被允许做到什么程度」。没有它，会话只是一把活体句柄：跨不了进程、存不进文件、
//! 上不了 UI——而 MCP 的 `session_id` 与桌面的项目页都需要一个能传来传去的对象。
//!
//! 三条边界：
//!
//! - **不持句柄**。这里是*引用*，不是*资源*：目标进程的句柄只在 `kotama-host` 里，
//!   本 crate 永不打开进程、不读内存。
//! - **能力不另造枚举**。[`Grant`] 直接装 [`Capability`]，不平行定义一套；
//!   写类能力（`WriteMemory` / `Freeze` / `InstallHook` / `Inject`）**默认不授**，由调用方
//!   显式加进 [`Grant`]。线上名字是 kebab 短名（`"list-modules"`，与 [`Capability::as_str`]
//!   同一套）；serde 同时接受出货时的 PascalCase 拼写（`"ListModules"`），那是
//!   Windows C agent 硬编码的一个。跨语言硬解时两种都认，新代码用 kebab。
//! - **目标身份由调用方给**。PID 会被复用，所以 [`TargetRef`] 带一个不透明的
//!   `boot_token`（Linux 的 starttime、Windows 的 creation time 都行）；本 crate 只承载，
//!   不负责取它。

use serde::{Deserialize, Serialize};

use crate::Capability;

/// 一个被分析目标的可序列化引用。
///
/// 只有 PID 不够：PID 会被复用，同一台机器上前后两个无关进程可能拿到同一个数字。
/// `boot_token` 把「哪一个」钉住——由打开目标的一方从 OS 取（Linux
/// `/proc/<pid>/stat` 第 22 字段、Windows `GetProcessTimes` 的 creation time），
/// 本 crate 不解释它，只保证它跟着引用走。
// mutate: M5 (target compared on PID alone)
#[derive(Clone, PartialEq, Eq, Serialize, Debug)]
pub struct TargetRef {
    pid: i32,
    boot_token: String,
}

impl TargetRef {
    /// 目标进程 ID。
    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }

    /// 区分 PID 复用的不透明令牌；由打开目标的一方填。
    #[must_use]
    pub fn boot_token(&self) -> &str {
        &self.boot_token
    }
}

/// `TargetRef` 也经 [`TargetRef::new`] 重建：一条带空令牌的载荷必须被拒，
/// 而不是解出一个与同 PID 的别的引用相等的对象。
// mutate: M8 (target taken as stored)
impl<'de> Deserialize<'de> for TargetRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            pid: i32,
            boot_token: String,
        }
        let raw = Raw::deserialize(deserializer)?;
        TargetRef::new(raw.pid, raw.boot_token).map_err(serde::de::Error::custom)
    }
}

impl TargetRef {
    /// 用 PID 与启动令牌构造。
    ///
    /// 令牌**不能为空**：空令牌会让同 PID 的两个引用相等，「防 PID 复用」静默失效。
    /// 取不到 starttime / creation time 时，调用方应当报错，而不是回退成空串。
    ///
    /// # Errors
    /// [`TargetError::EmptyBootToken`] 当 `boot_token` 为空。
    pub fn new(pid: i32, boot_token: String) -> Result<Self, TargetError> {
        // mutate: M7 (empty boot token accepted)
        if boot_token.is_empty() {
            return Err(TargetError::EmptyBootToken);
        }
        Ok(Self { pid, boot_token })
    }
}

/// 构造 [`TargetRef`] 的失败。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TargetError {
    /// 启动令牌为空——同 PID 的两个引用会因此相等。
    EmptyBootToken,
}

impl std::fmt::Display for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyBootToken => write!(f, "a target's boot token must not be empty"),
        }
    }
}

impl std::error::Error for TargetError {}

/// 一个会话里被授予的能力。
///
/// 恒含只读集（[`crate::READ_ONLY_CAPABILITIES`]）；写类能力只有显式加进来才在。
/// 顺序固定为 [`Capability`] 的声明序，所以序列化字节稳定、两份授予可直接比较。
///
/// 反序列化**也**走这条规矩：存下来的授予经 [`Grant::with`] 重建，所以一条手写的
/// 载荷解出来恒含只读集、恒有序、恒去重。**但它带进来的写能力会被保留**——载荷
/// 写了 `WriteMemory` 或 `Inject`，解出来就在。这个类型只保证形状，不保证出处：
/// 「这份授予是谁批准的」得由服务面拿自己的注册表核对，不能信任线上的 `Grant`。
#[derive(Clone, PartialEq, Eq, Serialize, Debug)]
pub struct Grant {
    capabilities: Vec<Capability>,
}

/// A grant is rebuilt through [`Grant::with`] on the way in, never taken as
/// stored, so a hand-written payload cannot leave out the read-only base or
/// smuggle in a duplicate. What it *can* do is name a write capability: a
/// payload that says `Inject` decodes to a grant holding `Inject`. The shape
/// is enforced here; who approved it is not — that is the reader's registry.
impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            capabilities: Vec<Capability>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mut grant = Self::read_only();
        for capability in raw.capabilities {
            grant = grant.with(capability);
        }
        Ok(grant)
    }
}

impl Grant {
    /// 只读授予：任何会话的起点。
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            // mutate: M1 (write granted by default) / M6 (read-only base dropped)
            capabilities: crate::READ_ONLY_CAPABILITIES.to_vec(),
        }
    }

    /// 显式追加一项能力；重复追加不产生重复项。
    #[must_use]
    pub fn with(mut self, capability: Capability) -> Self {
        // mutate: M2 (grant ignored) / M3 (grant duplicated)
        if !self.capabilities.contains(&capability) {
            self.capabilities.push(capability);
            // mutate: M4 (grant order unsorted)
            self.capabilities
                .sort_by_key(|capability| CapabilityIndex(*capability));
        }
        self
    }

    /// 这项能力在授予里吗。
    #[must_use]
    pub fn has(&self, capability: Capability) -> bool {
        self.capabilities.contains(&capability)
    }

    /// 授予的能力，按 [`Capability`] 声明序。
    #[must_use]
    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }
}

/// 按 [`Capability`] 的声明序排序用的键。
///
/// `Capability` 没有派生 `Ord`（它的变体会加，派生序会随声明位置漂）；
/// 这里把**枚举声明序**显式钉死（`as_str` 的短名表另是一件事，两者不必同序）。
/// `rank()` 的 `match` **刻意穷尽、不写 `_`**：
/// 给 `Capability` 加变体时它会编译失败，逼着这里补一行——加了 `_` 反而会静默漏掉。
#[derive(Clone, Copy)]
struct CapabilityIndex(Capability);

impl CapabilityIndex {
    const fn rank(self) -> u8 {
        match self.0 {
            Capability::ListModules => 0,
            Capability::ReadMemory => 1,
            Capability::WriteMemory => 2,
            Capability::Freeze => 3,
            Capability::StackSnapshot => 4,
            Capability::InstallHook => 5,
            // mutate: M9 (inject ranked with install-hook)
            Capability::Inject => 6,
            Capability::AllocExec => 7,
            Capability::Trace => 8,
            Capability::Hook => 9,
            Capability::Identify => 10,
        }
    }
}

impl PartialEq for CapabilityIndex {
    fn eq(&self, other: &Self) -> bool {
        self.rank() == other.rank()
    }
}

impl Eq for CapabilityIndex {}

impl PartialOrd for CapabilityIndex {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CapabilityIndex {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// 一个分析会话的可序列化引用：在跟谁做、被允许做到什么程度。
///
/// 这是 UI 与 MCP 唯一该持有的东西——一个 id、一个目标、一份授予。
/// 目标进程的句柄不在这里，在 `kotama-host`。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
pub struct SessionRef {
    /// 会话 ID，由会话注册表发；本 crate 只承载。
    pub id: String,
    /// 目标。
    pub target: TargetRef,
    /// 当前授予。恒含只读集；写类能力只有显式加进来才在。
    pub grant: Grant,
}

impl SessionRef {
    /// 一个只读会话。
    #[must_use]
    pub fn read_only(id: impl Into<String>, target: TargetRef) -> Self {
        Self {
            id: id.into(),
            target,
            grant: Grant::read_only(),
        }
    }

    /// 换一份授予。
    #[must_use]
    pub fn with_grant(mut self, grant: Grant) -> Self {
        self.grant = grant;
        self
    }
}

#[cfg(test)]
mod tests;
