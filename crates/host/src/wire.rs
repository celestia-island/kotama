//! 传输无关的帧编解码与只读会话巡检。
//!
//! 帧格式只有一种（`kotama-proto` 的 msgpack + 4 字节 LE 长度前缀），只读会话步骤也
//! 只有一套（Hello 握手 + ListModules / ReadMemory）。Linux own-launch 的 unix socket、
//! Windows 原生车道的命名管道与 wine 车道的 TCP 都只提供 `Read + Write`，复用本模块。

use std::io::Read;
use std::io::Write;

use kotama_proto::Capability;
use kotama_proto::Frame;
use kotama_proto::Handshake;
use kotama_proto::ModuleInfo;
use kotama_proto::Request;
use kotama_proto::Response;
use kotama_proto::ThreadStack;

use crate::HostError;

/// 一帧的最大长度；peer 给的 u32 不能直接触发无界分配。
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// 发送一帧：4 字节 LE 长度前缀 + msgpack 载荷。
///
/// # Errors
/// 帧编码失败（理论不可达）或流写入失败。
pub fn send_frame<S>(stream: &mut S, frame: &Frame) -> Result<(), HostError>
where
    S: Write,
{
    let bytes =
        kotama_proto::encode(frame).map_err(|error| HostError::Proc(format!("encode: {error}")))?;
    if bytes.len() > MAX_FRAME_LEN {
        return Err(HostError::Proc(format!(
            "frame too large: {} bytes (limit {MAX_FRAME_LEN})",
            bytes.len()
        )));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| HostError::Proc(format!("frame too large: {} bytes", bytes.len())))?;
    stream
        .write_all(&length.to_le_bytes())
        .map_err(|error| HostError::Proc(format!("send length: {error}")))?;
    stream
        .write_all(&bytes)
        .map_err(|error| HostError::Proc(format!("send frame: {error}")))
}

/// 接收一帧。
///
/// # Errors
/// 流提前结束、长度前缀读取失败或 msgpack 解码失败。
pub fn recv_frame<S>(stream: &mut S) -> Result<Frame, HostError>
where
    S: Read,
{
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| HostError::Proc(format!("recv length: {error}")))?;
    let length = u32::from_le_bytes(length);
    let length = usize::try_from(length)
        .map_err(|_| HostError::Proc(format!("frame length does not fit usize: {length}")))?;
    if length > MAX_FRAME_LEN {
        return Err(HostError::Proc(format!(
            "frame too large: {length} bytes (limit {MAX_FRAME_LEN})"
        )));
    }
    let mut bytes = vec![0u8; length];
    stream
        .read_exact(&mut bytes)
        .map_err(|error| HostError::Proc(format!("recv frame: {error}")))?;
    kotama_proto::decode(&bytes).map_err(|error| HostError::Proc(format!("decode: {error}")))
}

/// 发一个请求并等待一个应答。
///
/// # Errors
/// 发送失败、流关闭或对端回了一个请求帧。
pub fn request<S>(stream: &mut S, request: &Request) -> Result<Response, HostError>
where
    S: Read + Write,
{
    send_frame(stream, &Frame::Request(request.clone()))?;
    match recv_frame(stream)? {
        Frame::Response(response) => Ok(response),
        Frame::Request(_) => Err(HostError::Proc(
            "payload sent a request instead of a response".into(),
        )),
    }
}

/// 只读能力握手：发 Hello → 校验协议版本 → 返回载荷侧握手。
///
/// 版本不匹配 = 拒绝（无回退），与 `kotama_proto::PROTO_VERSION` 的契约一致。
///
/// # Errors
/// 请求失败、对端协议版本不同或对端显式拒绝握手。
pub fn handshake<S>(stream: &mut S) -> Result<Handshake, HostError>
where
    S: Read + Write,
{
    let reply = request(
        stream,
        &Request::Hello(Handshake {
            proto_version: kotama_proto::PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: kotama_proto::READ_ONLY_CAPABILITIES.to_vec(),
        }),
    )?;
    match reply {
        Response::HelloAck(theirs) => {
            if theirs.proto_version != kotama_proto::PROTO_VERSION {
                return Err(HostError::Proc(format!(
                    "payload proto {} != host proto {}",
                    theirs.proto_version,
                    kotama_proto::PROTO_VERSION
                )));
            }
            Ok(theirs)
        }
        Response::Error { code, message } => Err(HostError::Proc(format!(
            "handshake rejected: {code} {message}"
        ))),
        other => Err(HostError::Proc(format!(
            "unexpected handshake reply: {other:?}"
        ))),
    }
}

/// 枚举载荷所在进程的模块。
///
/// # Errors
/// 请求失败或对端返回错误。
pub fn list_modules<S>(stream: &mut S) -> Result<Vec<ModuleInfo>, HostError>
where
    S: Read + Write,
{
    match request(stream, &Request::ListModules)? {
        Response::Modules(modules) => Ok(modules),
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("list modules: {code} {message}")))
        }
        other => Err(HostError::Proc(format!(
            "unexpected list modules reply: {other:?}"
        ))),
    }
}

/// 经载荷读一段目标进程内存（载荷视角的绝对地址）。
///
/// # Errors
/// 请求失败或对端返回错误。
pub fn read_memory<S>(stream: &mut S, address: u64, length: u32) -> Result<Vec<u8>, HostError>
where
    S: Read + Write,
{
    match request(stream, &Request::ReadMemory { address, length })? {
        Response::Memory(bytes) => Ok(bytes),
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("read memory: {code} {message}")))
        }
        other => Err(HostError::Proc(format!(
            "unexpected read memory reply: {other:?}"
        ))),
    }
}

/// 让载荷自抓**它自己**服务线程的栈（`StackSnapshot` 能力）。
///
/// 能力门禁在宿主侧：载荷没在 `HelloAck` 里声明 `StackSnapshot` 就直接
/// [`HostError::CapabilityDenied`]，**不**把请求发给不认识它的旧载荷（C agent）。
/// 这一步也顺手钉住「加法能力靠握手声明」的语义：能力表是唯一判据。
///
/// 返回帧序由内向外，模块以加载基址标识（`module_base + module_rva`）；符号化是宿主
/// 的事（载荷内不初始化 dbghelp，免得和目标自己的符号处理器抢进程级状态）。
///
/// # Errors
/// 载荷未声明该能力、请求失败或对端返回错误。
pub fn stack_snapshot<S>(
    stream: &mut S,
    handshake: &Handshake,
    max_frames: u32,
) -> Result<Vec<ThreadStack>, HostError>
where
    S: Read + Write,
{
    if !handshake.supports(Capability::StackSnapshot) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability stack-snapshot in the handshake; refusing to send a request it cannot serve",
        ));
    }
    match request(stream, &Request::StackSnapshot { max_frames })? {
        Response::Stacks(stacks) => Ok(stacks),
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("stack snapshot: {code} {message}")))
        }
        other => Err(HostError::Proc(format!(
            "unexpected stack snapshot reply: {other:?}"
        ))),
    }
}

/// 向载荷解析一个已声明的钩子体：返回它在目标进程里的入口地址。
///
/// 与 [`stack_snapshot`] 同一条纪律：握手没声明 `install-hook` 就不发。拿到的地址是
/// 给 [`crate::control::Session`](crate::control::Session) 的 `install_hook` 用的——
/// **写跳转仍走宿主自己的 capability 门禁**，这一步只问「钩子代码在哪」。
///
/// # Errors
/// 载荷未声明该能力、请求失败、载荷回 `Error`（例如没有这个名字的钩子体）。
pub fn resolve_hook_body<S>(
    stream: &mut S,
    handshake: &Handshake,
    body: &str,
) -> Result<u64, HostError>
where
    S: Read + Write,
{
    if !handshake.supports(Capability::InstallHook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability install-hook in the handshake; refusing to send a request it cannot serve",
        ));
    }
    match request(stream, &Request::InstallHook { body: body.into() })? {
        Response::HookBody { entry } => Ok(entry),
        Response::Error { code, message } => Err(HostError::Proc(format!(
            "resolve hook body: {code} {message}"
        ))),
        other => Err(HostError::Proc(format!(
            "unexpected hook body reply: {other:?}"
        ))),
    }
}

/// Ask the payload for a page of executable memory within rel32 of `near`,
/// for a trampoline. The payload does the `mmap` (the host has no remote one);
/// the jump that lands in it is still the host's to install.
///
/// # Errors
/// The payload did not declare `alloc-exec`, or the allocation failed.
pub fn alloc_exec<S>(
    stream: &mut S,
    handshake: &Handshake,
    size: u32,
    near: u64,
) -> Result<u64, HostError>
where
    S: Read + Write,
{
    // mutate: M17 (sends without checking the handshake)
    if !handshake.supports(Capability::AllocExec) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability alloc-exec in the handshake; refusing to send a request it cannot answer",
        ));
    }
    // mutate: M18 (forwards a zero near hint)
    match request(stream, &Request::AllocExec { size, near })? {
        // mutate: M16 (the allocator answers zero whatever the payload said)
        Response::ExecMemory { address } => Ok(address),
        // mutate: M19 (swallows a payload error)
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("alloc exec: {code} {message}")))
        }
        // mutate: M20 (accepts any reply)
        other => Err(HostError::Proc(format!(
            "unexpected alloc exec reply: {other:?}"
        ))),
    }
}

/// 设置载荷的读组时钟缩放因子（`Request::ScaleClock`）。
///
/// 三个变速钩子体共享一份状态：载荷配置成功后返回 [`Response::ClockScaled`]。
/// 与其它写类请求同一条门禁：握手没声明 [`Capability::Hook`] 就不发。因子是否
/// 合法（正有限）由载荷判断；失败走 `Response::Error`，这里原样上报。
///
/// # Errors
/// 载荷未声明 `Hook`、请求失败、载荷回 `Error`（例如因子非正或非有限）或回包形状
/// 不是 [`Response::ClockScaled`]。
pub fn scale_clock<S>(stream: &mut S, handshake: &Handshake, factor: f64) -> Result<(), HostError>
where
    S: Read + Write,
{
    if !handshake.supports(Capability::Hook) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability hook in the handshake; refusing to send a request it cannot serve",
        ));
    }
    match request(
        stream,
        &Request::ScaleClock {
            factor_bits: factor.to_bits(),
        },
    )? {
        Response::ClockScaled => Ok(()),
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("scale clock: {code} {message}")))
        }
        other => Err(HostError::Proc(format!(
            "unexpected scale clock reply: {other:?}"
        ))),
    }
}
/// 问对端它是谁：载荷回答自己的进程号（[`Capability::Identify`] 能力）。
///
/// 与 [`stack_snapshot`] 同一条纪律：握手没声明 `identify` 就不发——旧载荷没有这个
/// 请求。宿主拿这个号与目标会话的 pid 比对（[`crate::speed::SpeedChannel::adopt`]），
/// 对不上就拒绝：把流与目标错配的通道接上会把槽地址写进另一个进程。
///
/// # Errors
/// 载荷未声明该能力、请求失败或回包不是 [`Response::Identity`]。
pub fn identify<S>(stream: &mut S, handshake: &Handshake) -> Result<u32, HostError>
where
    S: Read + Write,
{
    // mutate: M21 (sends identify without checking the handshake)
    if !handshake.supports(Capability::Identify) {
        return Err(HostError::CapabilityDenied(
            "payload did not declare capability identify in the handshake; refusing to send a request it cannot serve",
        ));
    }
    match request(stream, &Request::Identify)? {
        Response::Identity { pid } => Ok(pid),
        // mutate: M22 (an identify refusal is turned into pid 0)
        Response::Error { code, message } => {
            Err(HostError::Proc(format!("identify: {code} {message}")))
        }
        other => Err(HostError::Proc(format!(
            "unexpected identify reply: {other:?}"
        ))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A payload speaking the version every shipped C agent hard-codes. The host
    /// refuses a handshake whose version differs, so this is the number an addition to
    /// the protocol must not touch: a bump here would refuse every payload not
    /// re-released with it. Additions travel as capabilities instead.
    ///
    /// mutate: version-bumped-for-an-addition (the host's constant moves to 4 and this
    /// handshake is refused with `payload proto 3 != host proto 4`).
    #[test]
    fn a_shipped_agent_still_shakes_hands() {
        let mut stream = framed(Frame::Response(Response::HelloAck(Handshake {
            proto_version: 3,
            abi_version: kotama::ABI_VERSION,
            capabilities: vec![Capability::ListModules, Capability::ReadMemory],
        })));
        let theirs = handshake(&mut stream).expect("a version-3 payload is still spoken to");
        assert_eq!(theirs.proto_version, 3);
    }

    /// A stream whose writes go nowhere and whose reads come from a prepared reply:
    /// enough to test a request/response helper without a payload.
    struct Reply {
        replies: Cursor<Vec<u8>>,
        /// Bytes the helper wrote: what tells "did not send" from "sent and ignored".
        sent: usize,
    }

    impl Write for Reply {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for Reply {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.replies.read(buf)
        }
    }

    /// One framed reply, as a payload would send it.
    fn framed(frame: Frame) -> Reply {
        let bytes = kotama_proto::encode(&frame).expect("frame encodes");
        let length = u32::try_from(bytes.len()).expect("small").to_le_bytes();
        let mut stream = length.to_vec();
        stream.extend_from_slice(&bytes);
        Reply {
            replies: Cursor::new(stream),
            sent: 0,
        }
    }

    fn handshake_with(capabilities: &[Capability]) -> Handshake {
        Handshake {
            proto_version: kotama_proto::PROTO_VERSION,
            abi_version: kotama::ABI_VERSION,
            capabilities: capabilities.to_vec(),
        }
    }

    /// A stream that keeps what the helper wrote, so a test can decode the request and
    /// see the arguments it carried.
    struct Capturing {
        replies: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl std::io::Write for Capturing {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Capturing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.replies.read(buf)
        }
    }

    /// The helper forwards `size` and `near` verbatim: an allocator told the wrong
    /// address reserves a page the trampoline cannot jump from, and `plan` would then
    /// report `OutOfRange` for a reason that has nothing to do with the target.
    ///
    /// mutate: alloc-forwards-zero-near.
    #[test]
    fn alloc_exec_forwards_the_size_and_the_near_hint() {
        let declared = handshake_with(&[Capability::AllocExec]);
        let reply = kotama_proto::encode(&Frame::Response(Response::ExecMemory {
            address: 0x7f00_2000,
        }))
        .expect("encodes");
        let mut length = u32::try_from(reply.len())
            .expect("small")
            .to_le_bytes()
            .to_vec();
        length.extend_from_slice(&reply);
        let mut stream = Capturing {
            replies: std::io::Cursor::new(length),
            written: Vec::new(),
        };
        alloc_exec(&mut stream, &declared, 64, 0x7f00_1000).expect("allocates");
        // The request frame is a 4-byte little-endian length followed by msgpack.
        let (len, body) = stream.written.split_at(4);
        let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
        assert_eq!(body.len(), len, "the length prefix must match the body");
        assert_eq!(
            kotama_proto::decode(body).expect("decodes"),
            Frame::Request(Request::AllocExec {
                size: 64,
                near: 0x7f00_1000,
            })
        );
    }

    /// A payload that cannot allocate answers `Error`; the host must surface it, not
    /// turn it into an address.
    ///
    /// mutate: alloc-swallows-a-payload-error.
    #[test]
    fn alloc_exec_surfaces_a_payload_error() {
        let declared = handshake_with(&[Capability::AllocExec]);
        let mut stream = framed(Frame::Response(Response::Error {
            code: -32007,
            message: "no room".into(),
        }));
        let error = alloc_exec(&mut stream, &declared, 64, 0x7f00_1000)
            .expect_err("a payload refusal is an error, not an address");
        assert!(error.to_string().contains("no room"), "{error}");
    }

    /// A reply this helper did not ask for is an error too.
    ///
    /// mutate: alloc-accepts-any-reply.
    #[test]
    fn alloc_exec_refuses_an_unexpected_reply() {
        let declared = handshake_with(&[Capability::AllocExec]);
        let mut stream = framed(Frame::Response(Response::Memory(vec![0; 4])));
        let error = alloc_exec(&mut stream, &declared, 64, 0x7f00_1000)
            .expect_err("a memory reply is not an allocation");
        assert!(
            error.to_string().contains("unexpected alloc exec reply"),
            "{error}"
        );
    }
    /// `identify` answers the number the payload reported and nothing else.
    #[test]
    fn identify_answers_the_payload_pid() {
        let declared = handshake_with(&[Capability::Identify]);
        let mut stream = framed(Frame::Response(Response::Identity { pid: 4242 }));
        assert_eq!(identify(&mut stream, &declared).expect("pid"), 4242);
    }

    /// No capability in the handshake means the request is never sent.
    #[test]
    fn identify_requires_the_capability() {
        let absent = handshake_with(&[Capability::ListModules]);
        let mut stream = framed(Frame::Response(Response::Identity { pid: 1 }));
        let error = identify(&mut stream, &absent).expect_err("capability denied");
        assert!(error.to_string().contains("capability identify"), "{error}");
        assert_eq!(
            stream.sent, 0,
            "nothing goes on the wire without the capability"
        );
    }

    /// A payload error and an unexpected reply are errors, not pid zero.
    #[test]
    fn identify_surfaces_an_error_and_refuses_other_replies() {
        let declared = handshake_with(&[Capability::Identify]);
        let mut stream = framed(Frame::Response(Response::Error {
            code: -32001,
            message: "no identity".into(),
        }));
        let error = identify(&mut stream, &declared).expect_err("payload refusal");
        assert!(error.to_string().contains("no identity"), "{error}");
        let mut stream = framed(Frame::Response(Response::ClockScaled));
        let error = identify(&mut stream, &declared).expect_err("unexpected reply");
        assert!(
            error.to_string().contains("unexpected identify reply"),
            "{error}"
        );
    }
    /// A payload that declared `alloc-exec` answers with an address and the host hands
    /// it back untouched — `plan` will measure rel32 from it.
    ///
    /// mutate: alloc-drops-the-address (answering `0` sends the trampoline to the null page).
    #[test]
    fn a_declared_alloc_exec_resolves_to_the_address_the_payload_gave() {
        let declared = handshake_with(&[Capability::AllocExec]);
        let mut stream = framed(Frame::Response(Response::ExecMemory {
            address: 0x7f00_2000,
        }));
        assert!(
            alloc_exec(&mut stream, &declared, 64, 0x7f00_1000)
                .is_ok_and(|address| address == 0x7f00_2000),
            "the address must come back untouched"
        );
    }

    /// The host does not send `AllocExec` to a payload that did not declare it: an
    /// older payload would not know the request. Refused before any bytes are sent.
    #[test]
    fn alloc_exec_is_refused_without_the_capability() {
        let silent = handshake_with(&[]);
        let mut stream = framed(Frame::Response(Response::ExecMemory {
            address: 0x7f00_2000,
        }));
        let error = alloc_exec(&mut stream, &silent, 64, 0x7f00_1000)
            .expect_err("an undeclared capability is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert_eq!(
            stream.sent, 0,
            "nothing must be sent to a payload that cannot answer"
        );
    }
    /// A payload that declared the capability answers with an address, and the host
    /// hands that address back untouched — it is what `install_hook` will jump to.
    ///
    /// mutate: resolver-drops-the-address (answering `0` keeps the type happy and sends
    /// the install at the null page).
    #[test]
    fn a_declared_hook_body_resolves_to_the_address_the_payload_gave() {
        let declared = handshake_with(&[Capability::InstallHook]);
        let mut stream = framed(Frame::Response(Response::HookBody { entry: 0x7f00_1000 }));
        assert!(
            resolve_hook_body(&mut stream, &declared, "double-the-tick")
                .is_ok_and(|entry| entry == 0x7f00_1000),
            "the address must come back untouched"
        );
    }

    /// The host does not send `InstallHook` to a payload that did not declare it —
    /// the request never reaches the stream, which the stub's write counter can show.
    #[test]
    fn an_undeclared_capability_refuses_before_sending() {
        let silent = handshake_with(&[]);
        let mut stream = framed(Frame::Response(Response::HookBody { entry: 1 }));
        let error = resolve_hook_body(&mut stream, &silent, "double-the-tick")
            .expect_err("sent to a payload that cannot answer");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error:?}");
        // Not sent, and the stub can tell: a send writes a length prefix and a frame,
        // and `sent` counts both. A declared handshake, for contrast, does write.
        assert_eq!(stream.sent, 0, "the request must not reach the stream");
        assert_eq!(stream.replies.position(), 0, "nor read the reply");
        let mut talking = framed(Frame::Response(Response::HookBody { entry: 1 }));
        let declared = handshake_with(&[Capability::InstallHook]);
        resolve_hook_body(&mut talking, &declared, "double-the-tick").expect("sends");
        assert!(
            talking.sent > 4,
            "a real send is visible to the same counter"
        );
    }

    /// A payload error — an unknown name, say — comes back as a `Proc` error carrying
    /// the payload's code and message, not as an address of zero.
    #[test]
    fn a_payload_error_is_surfaced_not_swallowed() {
        let declared = handshake_with(&[Capability::InstallHook]);
        let mut stream = framed(Frame::Response(Response::Error {
            code: -32006,
            message: "no hook body named \"x\" in this payload".into(),
        }));
        let error =
            resolve_hook_body(&mut stream, &declared, "x").expect_err("an error is not an address");
        let text = error.to_string();
        assert!(
            text.contains("-32006") && text.contains("no hook body named"),
            "{text}"
        );
    }

    /// A reply of the wrong shape is refused by name: the resolver does not guess
    /// which number in an unrelated response might have been the address.
    #[test]
    fn an_unexpected_reply_shape_is_refused() {
        let declared = handshake_with(&[Capability::InstallHook]);
        let mut stream = framed(Frame::Response(Response::Wrote(42)));
        let error = resolve_hook_body(&mut stream, &declared, "double-the-tick")
            .expect_err("a write count is not an address");
        assert!(
            error.to_string().contains("unexpected hook body reply"),
            "{error}"
        );
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let length = u32::try_from(MAX_FRAME_LEN + 1).expect("limit fits u32");
        let mut cursor = Cursor::new(length.to_le_bytes().to_vec());
        let error = recv_frame(&mut cursor).expect_err("oversized frame accepted");
        assert!(error.to_string().contains("frame too large"), "{error}");
    }

    /// `ScaleClock` 必须把因子按位原样送出（`to_bits`，不是字符串或截断的整数），
    /// 并且只在载荷声明了 `Hook` 时发送；成功回包是 `ClockScaled`。
    ///
    /// mutate: scale-clock-requires-no-capability / scale-clock-drops-factor /
    /// scale-clock-swallows-error.
    #[test]
    fn scale_clock_sends_the_factor_bits_behind_the_hook_capability() {
        let declared = handshake_with(&[Capability::Hook]);
        let reply = kotama_proto::encode(&Frame::Response(Response::ClockScaled))
            .expect("response encodes");
        let mut bytes = u32::try_from(reply.len())
            .expect("small")
            .to_le_bytes()
            .to_vec();
        bytes.extend_from_slice(&reply);
        let mut stream = Capturing {
            replies: std::io::Cursor::new(bytes),
            written: Vec::new(),
        };
        scale_clock(&mut stream, &declared, 2.5).expect("the payload accepts the factor");
        let (len, body) = stream.written.split_at(4);
        let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
        assert_eq!(body.len(), len, "the length prefix must match the body");
        assert_eq!(
            kotama_proto::decode(body).expect("decodes"),
            Frame::Request(Request::ScaleClock {
                factor_bits: 2.5f64.to_bits(),
            })
        );

        let silent = handshake_with(&[]);
        let mut refused = framed(Frame::Response(Response::ClockScaled));
        let error = scale_clock(&mut refused, &silent, 2.5)
            .expect_err("an undeclared Hook capability is refused");
        assert!(matches!(error, HostError::CapabilityDenied(_)), "{error}");
        assert_eq!(refused.sent, 0, "nothing is sent without Hook");
    }

    /// 载荷拒绝非正/非有限因子时，错误码与消息要上报，回包形状不对也要拒绝。
    #[test]
    fn scale_clock_surfaces_a_payload_error_and_refuses_an_unexpected_reply() {
        let declared = handshake_with(&[Capability::Hook]);
        let mut stream = framed(Frame::Response(Response::Error {
            code: -32008,
            message: "scale-clock factor must be positive and finite, got 0".into(),
        }));
        let error = scale_clock(&mut stream, &declared, 0.0).expect_err("a refusal is an error");
        assert!(
            error.to_string().contains("-32008")
                && error.to_string().contains("must be positive and finite"),
            "{error}"
        );

        let mut stream = framed(Frame::Response(Response::Wrote(8)));
        let error = scale_clock(&mut stream, &declared, 2.0).expect_err("wrong reply shape");
        assert!(
            error.to_string().contains("unexpected scale clock reply"),
            "{error}"
        );
    }
}
