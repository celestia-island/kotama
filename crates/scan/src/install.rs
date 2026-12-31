//! Turn a patchable prefix into the bytes that install a hook.
//!
//! `patchable` says whether a function's entry can take a jump; this says what
//! the jump **is**, and what the trampoline that re-executes the overwritten
//! instructions looks like. Both are pure functions over bytes. Neither touches
//! a process: the install step in `host` consumes an [`Install`] and writes it
//! under the `WriteMemory` capability, and this module cannot.
//!
//! # x86 and x64: a relocated-prefix planner and a replacement planner
//!
//! Bitness 16 is refused by `plan_for`: the planner writes `E9 rel32`, which is a
//! three-byte `E9 rel16` there, so accepting it would produce a corrupt jump.
//!
//! A five-byte `E9 rel32` covers the entry; the trampoline holds the displaced
//! instructions followed by a jump back to `entry + overwrite`. When the hook is
//! farther than rel32 reaches from the entry - the usual case for a payload the
//! loader maps far from the executable - the page also ends in a relay, `jmp
//! [rip+0]` and the hook's absolute address, and the entry's jump lands there.
//! That is x64 only; at 32 bits a far hook is refused, since the relay's eight
//! address bytes would read as a `disp32` and a zero.
//! An instruction
//! that addresses memory relative to RIP — `mov rax, [rip+X]`, a call through
//! the GOT, any `lea` of a global — reads a different address once moved, so a
//! prefix containing one is `Unsupported`, not silently mis-executed. Most
//! function prologues are stack-relative and relocate fine; the ones that are
//! not are refused by name.
//!
//! `plan_replace` is the second shape: a replacement hook whose target is a
//! complete substitute rather than a wrapper that calls the original. The
//! displaced instructions are never re-executed, so nothing is relocated and a
//! RIP-relative prologue — the common shape at libc and vDSO entry points — is
//! accepted. The entry gets `E9 rel32` padded with `NOP`s to the end of the
//! overwritten instructions, and the relay (when the hook is out of rel32 reach)
//! is its own write rather than the tail of a trampoline.

use crate::patchable::{x86_prefix, Prefix, PrefixError};
use iced_x86::Decoder;
use iced_x86::DecoderOptions;

/// The jump instruction's length on x64: `E9 rel32`.
pub const JUMP_SIZE: usize = 5;

/// Why an install plan could not be built.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum InstallError {
    /// The prefix could not be evaluated; see [`PrefixError`].
    Prefix(PrefixError),
    /// An instruction in the overwritten range addresses memory relative to RIP
    /// and would read a different address from the trampoline.
    RipRelative {
        /// Offset of the instruction from the entry.
        at: u64,
    },
    /// Out of rel32 reach: the trampoline page (for [`plan`]) or the relay page
    /// (for [`plan_replace`]) from the entry, or - at 32 bits, where no relay is
    /// written - the hook from the entry. (A hook that far is routed through a
    /// relay at 64 bits; only the page itself has to be near.)
    OutOfRange,
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prefix(e) => write!(f, "{e}"),
            Self::RipRelative { at } => write!(
                f,
                "RIP-relative instruction at +{at:#x} cannot be relocated"
            ),
            Self::OutOfRange => f.write_str(
                "trampoline or relay page, or the hook at 32 bits, is farther than rel32 reaches",
            ),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<PrefixError> for InstallError {
    fn from(e: PrefixError) -> Self {
        Self::Prefix(e)
    }
}

/// Everything a replacement install writes: the relay first, when one is needed,
/// then the jump over the entry. The displaced instructions are discarded — they
/// are never executed again — so unlike [`Install`] there is no trampoline to
/// hold them and no jump back.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReplaceInstall {
    /// The relay when the hook is farther than rel32 reaches from the entry:
    /// `jmp [rip+0]` then the hook's absolute address. Present only when the
    /// entry jump lands on a relay.
    pub relay: Option<InstallWrite>,
    /// `E9 rel32` over the entry, followed by `NOP` bytes up to the end of the
    /// last overwritten instruction.
    pub jump: InstallWrite,
    /// What was overwritten, for an uninstall.
    pub original: Vec<u8>,
}

/// `jmp [rip+0]` followed by the absolute target: the entry jump lands on the
/// first byte, and rel32 then only has to reach the relay.
fn relay_bytes(target: u64) -> [u8; 14] {
    let mut relay = [0u8; 14];
    relay[..6].copy_from_slice(&[0xff, 0x25, 0x00, 0x00, 0x00, 0x00]);
    // mutate: M9 (the relay names address zero instead of its target).
    relay[6..].copy_from_slice(&target.to_le_bytes());
    relay
}

/// Encode `E9 rel32` from `from` to `to`.
///
/// # Errors
/// [`InstallError::OutOfRange`] when `to - (from + 5)` is outside i32.
pub fn jump_bytes(from: u64, to: u64) -> Result<[u8; JUMP_SIZE], InstallError> {
    // Signed arithmetic in i128 so a backwards jump (to < from) is a negative
    // displacement, not a checked_sub failure: the trampoline's return jump
    // always goes backwards.
    let displacement = i128::from(to) - i128::from(from) - JUMP_SIZE as i128;
    let displacement = i32::try_from(displacement).map_err(|_| InstallError::OutOfRange)?;
    let mut out = [0u8; JUMP_SIZE];
    out[0] = 0xE9;
    out[1..].copy_from_slice(&displacement.to_le_bytes());
    Ok(out)
}

/// One contiguous write the install step performs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InstallWrite {
    /// Absolute address in the target.
    pub address: u64,
    /// Bytes to write.
    pub bytes: Vec<u8>,
}

/// Everything the install step writes, in order: trampoline first, then the
/// jump, so a thread that enters the function mid-install lands in a complete
/// trampoline rather than in a half-written jump.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Install {
    /// The displaced instructions, then a jump back to the entry's tail, then -
    /// only when the hook is out of rel32 reach - the relay the entry jumps to.
    pub trampoline: InstallWrite,
    /// The `E9 rel32` over the entry.
    pub jump: InstallWrite,
    /// What was overwritten, for an uninstall.
    pub original: Vec<u8>,
}

/// Plan the two writes for hooking `entry` with a jump to `hook`, the
/// trampoline living at `trampoline`.
///
/// `code` is the function from its entry, `entries` the other known entries
/// relative to it (as for [`x86_prefix`]).
///
/// # Errors
/// [`InstallError::Prefix`] if the entry cannot take the jump;
/// [`InstallError::RipRelative`] if a displaced instruction cannot be moved;
/// [`InstallError::OutOfRange`] if the trampoline page does not fit in rel32 of
/// the entry (a hook that far goes through a relay and is not an error).
pub fn plan(
    code: &[u8],
    entries: &[u64],
    entry: u64,
    hook: u64,
    trampoline: u64,
) -> Result<Install, InstallError> {
    plan_for(code, entries, 64, entry, hook, trampoline)
}

/// Plan the same two writes for a target of the given bitness.
///
/// The entry jump is `E9 rel32` on x86 as it is on x64 - the same five bytes, the
/// same `rel32` reach - and the displaced prefix is *decoded* at the given bitness.
/// What does change with the bitness is the far hook: at 64 bits it is reached
/// through a relay on the trampoline page, at 32 bits it is refused. `plan` is this
/// function at 64.
///
/// # Errors
/// As [`plan`], except that at 32 bits a hook beyond `rel32` is
/// [`InstallError::OutOfRange`] too (no relay is written there);
/// [`InstallError::Prefix`] with [`PrefixError::Unsupported`] for any bitness other
/// than 32 or 64 - 16 is refused because the five-byte `E9 rel32` this planner
/// writes would be a three-byte `E9 rel16` there.
pub fn plan_for(
    code: &[u8],
    entries: &[u64],
    bitness: u32,
    entry: u64,
    hook: u64,
    trampoline: u64,
) -> Result<Install, InstallError> {
    // `E9 rel32` is five bytes at 32 and 64 bits and three (`E9 rel16`) at 16, so a
    // 16-bit target would get a corrupt jump from this planner. The prefix decoder
    // would take 16 happily; this is the gate that says the *planner* does not.
    // mutate: M6 (plan_for drops its bitness guard: a 16-bit target gets a five-byte jump).
    if !matches!(bitness, 32 | 64) {
        return Err(InstallError::Prefix(PrefixError::Unsupported));
    }
    let prefix: Prefix = x86_prefix(code, entries, bitness, JUMP_SIZE)?;
    // A prefix that takes the jump but strands another entry is not installable:
    // the jump would land that entry inside its own immediate.
    if !prefix.is_patchable() {
        return Err(InstallError::Prefix(PrefixError::Stranded(prefix.stranded)));
    }
    // mutate: M7 (the trampoline prefix scan decodes at 64 whatever the target).
    let mut decoder = Decoder::with_ip(
        bitness,
        &code[..prefix.overwrite],
        entry,
        DecoderOptions::NONE,
    );
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        if instruction.is_ip_rel_memory_operand() {
            return Err(InstallError::RipRelative {
                at: instruction.ip() - entry,
            });
        }
    }
    let back = jump_bytes(
        trampoline.wrapping_add(prefix.overwrite as u64),
        entry.wrapping_add(prefix.overwrite as u64),
    )?;
    let mut trampoline_bytes = code[..prefix.overwrite].to_vec();
    trampoline_bytes.extend_from_slice(&back);
    // The hook may be farther than rel32 reaches - a payload mapped by the loader
    // sits TiB away from the executable it was preloaded into. Then the entry's
    // jump lands on a relay appended to the trampoline page instead: `jmp [rip]`
    // followed by the hook's absolute address, which reaches anywhere.
    let jump = match jump_bytes(entry, hook) {
        Ok(jump) => jump,
        Err(InstallError::OutOfRange) if bitness == 64 => {
            // `jmp [rip+0]` reads its target from the instruction *after* it, so
            // the relay starts exactly where the next byte goes and the displacement
            // is zero. (A first version added 2 here and landed the entry jump in
            // the middle of the relay displacement; the unit test had pinned that
            // landing spot as the expected value.)
            let relay = trampoline.wrapping_add(trampoline_bytes.len() as u64);
            trampoline_bytes.extend_from_slice(&relay_bytes(hook));
            jump_bytes(entry, relay)?
        }
        // At 32 bits the relay would decode as `jmp dword ptr [0]` - the eight
        // address bytes read as a disp32 and a zero. Refused as before; a 32-bit
        // relay is a different encoding and is not written here.
        Err(error) => return Err(error),
    };
    Ok(Install {
        trampoline: InstallWrite {
            address: trampoline,
            bytes: trampoline_bytes,
        },
        jump: InstallWrite {
            address: entry,
            bytes: jump.to_vec(),
        },
        original: code[..prefix.overwrite].to_vec(),
    })
}

/// Plan a replacement hook: the whole instruction prefix at `entry` becomes a
/// jump to `hook`, and `NOP` bytes pad the five-byte jump through the end of the
/// last overwritten instruction.
///
/// No trampoline is built. The prefix's instructions are never re-executed, so
/// they are not relocated: a RIP-relative prologue plans here even though
/// [`plan`] refuses it. `entries` and the prefix checks are the same as
/// [`plan`]'s — the jump still replaces whole instructions and must not strand
/// another entry inside them. When `hook` is out of rel32 reach and the target
/// is 64-bit, the entry jumps to a relay at `relay_page`; `relay_page` is only
/// consulted then, and a near hook needs no relay.
///
/// # Errors
/// [`InstallError::Prefix`] if the entry cannot take the jump;
/// [`InstallError::OutOfRange`] if the relay page or, at 32 bits, the hook, is
/// out of rel32 reach.
pub fn plan_replace(
    code: &[u8],
    entries: &[u64],
    entry: u64,
    hook: u64,
    relay_page: u64,
) -> Result<ReplaceInstall, InstallError> {
    plan_replace_for(code, entries, 64, entry, hook, relay_page)
}

/// [`plan_replace`] at an explicit bitness: 32 and 64 write the same `E9 rel32`
/// and decode the prefix at the target's bitness; 16 is refused because the
/// jump would be `E9 rel16`. A far hook is relayed at 64 bits only, as in
/// [`plan_for`].
///
/// # Errors
/// As [`plan_replace`], with [`InstallError::Prefix`] carrying
/// [`PrefixError::Unsupported`] for any bitness other than 32 or 64.
pub fn plan_replace_for(
    code: &[u8],
    entries: &[u64],
    bitness: u32,
    entry: u64,
    hook: u64,
    relay_page: u64,
) -> Result<ReplaceInstall, InstallError> {
    // mutate: M10 (the replacement planner drops its bitness guard).
    if bitness != 32 && bitness != 64 {
        return Err(InstallError::Prefix(PrefixError::Unsupported));
    }
    let prefix: Prefix = x86_prefix(code, entries, bitness, JUMP_SIZE)?;
    // mutate: M12 (a replacement jump stranded over another entry is still planned).
    if !prefix.is_patchable() {
        let stranded = prefix.stranded;
        return Err(InstallError::Prefix(PrefixError::Stranded(stranded)));
    }
    let (relay, target) = match jump_bytes(entry, hook) {
        // mutate: M11 (a hook in rel32 reach is jumped to at the entry itself).
        Ok(_) => (None, hook),
        Err(InstallError::OutOfRange) if bitness == 64 => {
            let relay = InstallWrite {
                address: relay_page,
                bytes: relay_bytes(hook).to_vec(),
            };
            (Some(relay), relay_page)
        }
        Err(error) => return Err(error),
    };
    let jump = jump_bytes(entry, target)?;
    let mut bytes = jump.to_vec();
    debug_assert!(bytes.len() <= prefix.overwrite);
    // mutate: M8 (the jump is not padded to the whole overwritten instructions).
    bytes.resize(prefix.overwrite, 0x90);
    Ok(ReplaceInstall {
        relay,
        jump: InstallWrite {
            address: entry,
            bytes,
        },
        original: code[..prefix.overwrite].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The jump encodes E9 with a little-endian rel32 measured from the end
    /// of the instruction, and refuses a target rel32 cannot reach.
    ///
    /// mutate: rel-off-by-five (measuring from `from` instead of `from + 5`
    /// lands every jump five bytes past its target; the forward case asserts
    /// the exact bytes).
    #[test]
    fn a_jump_is_e9_plus_the_displacement_from_its_own_end() {
        // 0x2000 - (0x1000 + 5) = 0xFFB
        assert_eq!(
            jump_bytes(0x1000, 0x2000).unwrap(),
            [0xE9, 0xFB, 0x0F, 0x00, 0x00]
        );
        // 0x1000 - (0x2000 + 5) = -0x1005
        assert_eq!(
            jump_bytes(0x2000, 0x1000).unwrap(),
            [0xE9, 0xFB, 0xEF, 0xFF, 0xFF]
        );
        // Just in range, and just out.
        let far = 0x1000u64 + 0x7FFF_FFFFu64 + 5;
        assert!(jump_bytes(0x1000, far).is_ok());
        assert_eq!(jump_bytes(0x1000, far + 1), Err(InstallError::OutOfRange));
    }

    /// A stack-relative prologue plans: the trampoline holds the displaced
    /// bytes then a jump back to entry+overwrite, and the entry gets E9.
    ///
    /// mutate: no-return-jump (a trampoline without the trailing E9 re-executes
    /// the prologue and falls into the next function; the trampoline length
    /// never matches 8 + 5).
    #[test]
    fn a_stack_prologue_plans_two_writes() {
        // push rbp (1) ; mov rbp, rsp (3) ; sub rsp, 0x20 (4): overwrite 8.
        let code = [0x55u8, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x90];
        let install = plan(
            &code,
            &[],
            0x7FF6_0000_1000,
            0x7FF6_0000_8000,
            0x7FF6_0000_9000,
        )
        .unwrap();
        assert_eq!(install.original, code[..8]);
        assert_eq!(install.trampoline.address, 0x7FF6_0000_9000);
        assert_eq!(install.trampoline.bytes.len(), 8 + JUMP_SIZE);
        assert_eq!(&install.trampoline.bytes[..8], &code[..8]);
        let back = jump_bytes(0x7FF6_0000_9008, 0x7FF6_0000_1008).unwrap();
        assert_eq!(&install.trampoline.bytes[8..], &back);
        assert_eq!(install.jump.address, 0x7FF6_0000_1000);
        assert_eq!(
            install.jump.bytes,
            jump_bytes(0x7FF6_0000_1000, 0x7FF6_0000_8000)
                .unwrap()
                .to_vec()
        );
    }

    /// A hook farther than rel32 reaches is routed through a relay appended to
    /// the trampoline: `jmp [rip+0]` then the hook's absolute address. This is the
    /// common case, not an edge - a payload preloaded into a process is mapped
    /// TiB away from that process's executable, and without the relay every hook
    /// into one is unplanable.
    ///
    /// mutate: relay-dropped (returning the OutOfRange error instead of the relay
    /// leaves this test red on the unwrap).
    #[test]
    fn a_far_hook_is_reached_through_a_relay_on_the_trampoline_page() {
        let code = [0x55u8, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x90];
        let entry = 0x5572_7B6B_7159u64;
        let hook = 0x7FBF_EDCE_CCE0u64;
        let trampoline = 0x5572_7B6B_5000u64;
        assert!(
            hook.abs_diff(entry) > 0x8000_0000,
            "the fixture must be out of rel32 reach"
        );
        let install = plan(&code, &[], entry, hook, trampoline).expect("plans via a relay");
        // The trampoline page: displaced prefix, the way back, then the relay.
        let mut expected = code[..8].to_vec();
        expected.extend_from_slice(&jump_bytes(trampoline + 8, entry + 8).unwrap());
        expected.extend_from_slice(&[0xff, 0x25, 0x00, 0x00, 0x00, 0x00]);
        expected.extend_from_slice(&hook.to_le_bytes());
        assert_eq!(install.trampoline.bytes, expected);

        // Decode the entry jump rather than re-deriving where it should land: the
        // landing spot is read out of the bytes the target will actually execute.
        // A relay placed two bytes off would pass an assertion that recomputed the
        // same wrong address, and did.
        let jump = &install.jump.bytes;
        assert_eq!(jump[0], 0xE9, "the entry holds E9 rel32");
        let displacement = i32::from_le_bytes([jump[1], jump[2], jump[3], jump[4]]);
        let lands_at = entry
            .wrapping_add(5)
            .wrapping_add(displacement as i64 as u64);
        let offset = (lands_at - trampoline) as usize;
        let page = &install.trampoline.bytes[offset..];
        assert_eq!(
            &page[..6],
            &[0xff, 0x25, 0x00, 0x00, 0x00, 0x00],
            "the jump lands on jmp [rip+0], not inside it"
        );
        assert_eq!(
            &page[6..14],
            &hook.to_le_bytes(),
            "and rip+0 from there is the hook's address"
        );
        // The near case is untouched: no relay is appended when rel32 reaches.
        let near = plan(&code, &[], entry, entry + 0x1000, trampoline).unwrap();
        assert_eq!(near.trampoline.bytes.len(), 8 + JUMP_SIZE);
    }

    /// At 32 bits a far hook is still refused: the relay is written in its 64-bit
    /// form only, and that form decodes at 32 bits as `jmp dword ptr [0]`.
    ///
    /// mutate: relay-at-32 (dropping the bitness guard returns the x64 relay for a
    /// 32-bit target, which reads its target from address zero).
    #[test]
    fn a_far_hook_at_32_bits_is_refused_not_relayed() {
        let code = [0x55u8, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x90];
        let far = plan_for(&code, &[], 32, 0x1000, 0x7FBF_EDCE_CCE0, 0x9000);
        assert_eq!(far, Err(InstallError::OutOfRange));
        // Near hooks at 32 bits plan as before.
        plan_for(&code, &[], 32, 0x1000, 0x2000, 0x9000).expect("near 32-bit hook plans");
    }

    /// A RIP-relative instruction in the prefix is refused by offset, not
    /// moved: `mov rax, [rip+0x10]` (48 8B 05 10 00 00 00) is 7 bytes and
    /// covers the jump on its own.
    ///
    /// mutate: rip-not-checked (skipping the check plans a trampoline that
    /// reads the wrong address; the refusal assertion never passes).
    #[test]
    fn a_rip_relative_prefix_is_refused_not_moved() {
        let code = [0x48u8, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0x90];
        assert_eq!(
            plan(&code, &[], 0x1000, 0x8000, 0x9000),
            Err(InstallError::RipRelative { at: 0 })
        );
    }

    /// The bitness decides whether a prefix is RIP-relative, and one shape says so in
    /// one word: `48 8B 05 10 00 00 00` is `mov rax, [rip+0x10]` on x64 — refused,
    /// because moving it would change the address — and `dec eax` + `mov eax, [0x10]`
    /// on x86, which moves fine. Same bytes, two answers.
    ///
    /// Which decoder the test pins is the **RIP-relative scan**, not the prefix decode.
    /// Measured: hard-coding the prefix decode to 64 leaves this test green, because the
    /// prefix is then seven bytes and the 32-bit scan of those seven bytes finds no
    /// RIP-relative operand; hard-coding the scan to 64 fails it on the `expect`. The
    /// prefix decoder's bitness is not observed by this test — inputs where a 32-bit
    /// prefix ends at a different length than a 64-bit one exist (for example
    /// `A3 C2 5D D8 96 EB 4B 8F BE 4D`: overwrite 5 at 32 and 9 at 64), and the
    /// replacement planner's test asserts that split.
    ///
    /// The zero at the bottom is architectural, not a property of any seed matrix: a
    /// 32-bit decode has no RIP-relative addressing at all.
    ///
    /// mutate: plan-for-ignores-bitness (hard-coding 64 for the RIP-relative scan turns
    /// the 32-bit call into a `RipRelative` refusal, and the `expect` fails).
    #[test]
    fn the_bitness_decides_whether_a_prefix_is_rip_relative() {
        let code = [0x48u8, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0x90, 0xC3];
        assert_eq!(
            plan_for(&code, &[], 64, 0x1000, 0x8000, 0x9000),
            Err(InstallError::RipRelative { at: 0 }),
            "on x64 the prefix is RIP-relative and cannot be moved"
        );
        let x86 =
            plan_for(&code, &[], 32, 0x1000, 0x8000, 0x9000).expect("on x86 the same bytes move");
        assert_eq!(
            x86.trampoline.bytes[..x86.trampoline.bytes.len() - 5],
            code[..x86.trampoline.bytes.len() - 5],
            "the 32-bit reading is what got displaced"
        );
        assert_eq!(x86.jump.bytes[0], 0xE9, "the same rel32 jump as on x64");
        // 16 is a bitness the *decoder* takes but the planner cannot serve: `E9 rel32`
        // is `E9 rel16` there. Both are refused by name, before any decode.
        for refused in [8, 16] {
            assert_eq!(
                plan_for(&code, &[], refused, 0x1000, 0x8000, 0x9000),
                Err(InstallError::Prefix(PrefixError::Unsupported)),
                "bitness {refused} cannot take a five-byte jump"
            );
        }
    }

    /// The prefix's own verdicts pass through as `Prefix`: too short, stranded.
    #[test]
    fn prefix_failures_are_reported() {
        assert_eq!(
            plan(&[0xC3], &[], 0x1000, 0x8000, 0x9000),
            Err(InstallError::Prefix(PrefixError::TooShort))
        );
        // A call target at +3 inside a 5-byte overwrite strands.
        let code = [0x48u8, 0x89, 0x5C, 0x24, 0x08, 0x90];
        assert!(matches!(
            plan(&code, &[3], 0x1000, 0x8000, 0x9000),
            Err(InstallError::Prefix(_))
        ));
    }

    /// Every function the real fixture discovers and that takes a jump plans
    /// or is refused by name — never a panic, never a plan with a RIP-relative
    /// instruction inside.
    #[test]
    fn every_discovered_function_plans_or_is_refused_by_name() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-windows-gnu/-O2/spin.exe");
        let Ok(data) = std::fs::read(&path) else {
            eprintln!("skip: fixture not built");
            return;
        };
        let module = kotama_image::LoadedModule::parse(&data).unwrap();
        use kotama::AddressSpace as _;
        let space = module.address_space();
        let functions = crate::discover(&module);
        let (mut planned, mut refused) = (0, 0);
        for function in &functions {
            let end = function.rva.checked_add(function.size).unwrap();
            let Some(code) = space.read(function.rva, (end - function.rva) as usize) else {
                continue;
            };
            let entries: Vec<u64> = functions
                .iter()
                .filter(|o| o.rva > function.rva && o.rva < end)
                .map(|o| o.rva - function.rva)
                .collect();
            let entry = module.image_base + function.rva;
            match plan(code, &entries, entry, entry + 0x1000_0000, entry + 0x1000) {
                Ok(_) => planned += 1,
                Err(InstallError::Prefix(_)) | Err(InstallError::RipRelative { .. }) => {
                    refused += 1
                }
                Err(e) => panic!("{:?} @ {:#x}: {e}", function.name, function.rva),
            }
        }
        assert!(planned >= 3, "planned {planned}, refused {refused}");
    }

    /// A replacement hook may sit on a RIP-relative prologue: the instructions
    /// are replaced, never moved, so `mov rax, [rip+0x10]` is legal here even
    /// though `plan` refuses it. The jump is padded with NOPs to the end of the
    /// overwritten instructions.
    ///
    /// mutate: M8 (the jump is not padded to the whole overwritten instructions).
    #[test]
    fn a_replace_plan_accepts_a_rip_relative_prologue_and_pads_with_nops() {
        let code = [0x48u8, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0x90, 0xC3];
        let entry = 0x1000u64;
        let hook = 0x8000u64;
        assert_eq!(
            plan(&code, &[], entry, hook, 0x9000),
            Err(InstallError::RipRelative { at: 0 })
        );
        let replace = plan_replace(&code, &[], entry, hook, 0x9000).expect("a replacement plans");
        assert_eq!(replace.original, code[..7]);
        assert!(replace.relay.is_none(), "a near hook needs no relay");
        assert_eq!(replace.jump.address, entry);
        assert_eq!(replace.jump.bytes.len(), 7);
        assert_eq!(replace.jump.bytes[0], 0xE9);
        assert_eq!(replace.jump.bytes[5..], [0x90, 0x90]);
        let jump = &replace.jump.bytes;
        let displacement = i32::from_le_bytes([jump[1], jump[2], jump[3], jump[4]]);
        let lands_at = entry
            .wrapping_add(5)
            .wrapping_add(displacement as i64 as u64);
        assert_eq!(lands_at, hook);
        // A stack prologue that ends mid-jump gets three NOPs.
        let stack = [0x55u8, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x90];
        let padded = plan_replace(&stack, &[], entry, hook, 0x9000).expect("stack prologue");
        assert_eq!(padded.jump.bytes.len(), 8);
        assert_eq!(padded.jump.bytes[5..], [0x90, 0x90, 0x90]);
    }

    /// A far replacement hook goes through a relay at the relay page. The entry
    /// jump lands on the relay's `jmp [rip+0]`, whose embedded absolute address
    /// is the hook.
    ///
    /// mutate: M9 (the relay names address zero) / M11 (a near hook jumps to the
    /// entry itself).
    #[test]
    fn a_far_replace_hook_is_reached_through_its_relay() {
        let code = [0x48u8, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0xC3];
        let entry = 0x5572_7B6B_7159u64;
        let hook = 0x7FBF_EDCE_CCE0u64;
        let relay_page = 0x5572_7B6B_5000u64;
        assert!(hook.abs_diff(entry) > 0x8000_0000);
        let replace = plan_replace(&code, &[], entry, hook, relay_page).expect("via relay");
        let relay = replace.relay.expect("relay present");
        assert_eq!(relay.address, relay_page);
        assert_eq!(relay.bytes.len(), 14);
        assert_eq!(&relay.bytes[..6], &[0xff, 0x25, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&relay.bytes[6..], &hook.to_le_bytes());
        let jump = &replace.jump.bytes;
        assert_eq!(jump.len(), 7);
        assert_eq!(jump[0], 0xE9);
        let displacement = i32::from_le_bytes([jump[1], jump[2], jump[3], jump[4]]);
        let lands_at = entry
            .wrapping_add(5)
            .wrapping_add(displacement as i64 as u64);
        assert_eq!(lands_at, relay_page);
        // Near: no relay and the jump lands at the hook.
        let near = plan_replace(&code, &[], entry, entry + 0x1000, relay_page).unwrap();
        assert!(near.relay.is_none());
        let j = &near.jump.bytes;
        let disp = i32::from_le_bytes([j[1], j[2], j[3], j[4]]);
        assert_eq!(
            entry.wrapping_add(5).wrapping_add(disp as i64 as u64),
            entry + 0x1000
        );
    }

    /// The replacement planner keeps the prefix's refusals and the bitness
    /// contract: too short, a stranded entry, 16-bit, a far hook at 32 bits (no
    /// relay there), a prefix that covers different lengths at 32 and 64 bits, and
    /// a relay page out of rel32 reach at 64 bits. A near hook ignores a far relay
    /// page because it needs no relay.
    ///
    /// mutate: M10 (the replacement planner drops its bitness guard) / M12 (a
    /// replacement jump stranded over another entry is still planned).
    #[test]
    fn replace_plan_keeps_prefix_and_bitness_refusals() {
        assert_eq!(
            plan_replace(&[0xC3], &[], 0x1000, 0x8000, 0x9000),
            Err(InstallError::Prefix(PrefixError::TooShort))
        );
        let code = [0x48u8, 0x89, 0x5C, 0x24, 0x08, 0x90];
        assert_eq!(
            plan_replace(&code, &[3], 0x1000, 0x8000, 0x9000),
            Err(InstallError::Prefix(PrefixError::Stranded(vec![3])))
        );
        for refused in [8, 16] {
            assert_eq!(
                plan_replace_for(&code, &[], refused, 0x1000, 0x8000, 0x9000),
                Err(InstallError::Prefix(PrefixError::Unsupported)),
                "bitness {refused} cannot take a five-byte jump"
            );
        }
        let far = plan_replace_for(&code, &[], 32, 0x1000, 0x7FBF_EDCE_CCE0, 0x9000);
        assert_eq!(far, Err(InstallError::OutOfRange));
        plan_replace_for(&code, &[], 32, 0x1000, 0x2000, 0x9000).expect("near 32-bit replaces");
        let split = [0xA3u8, 0xC2, 0x5D, 0xD8, 0x96, 0xEB, 0x4B, 0x8F, 0xBE, 0x4D];
        let wide = plan_replace_for(&split, &[], 64, 0x1000, 0x2000, 0x9000).unwrap();
        assert_eq!(wide.jump.bytes.len(), 9);
        let narrow = plan_replace_for(&split, &[], 32, 0x1000, 0x2000, 0x9000).unwrap();
        assert_eq!(narrow.jump.bytes.len(), 5);
        let far_hook = 0x7FBF_EDCE_CCE0u64;
        let far_relay = 0x7FBF_EDCE_0000u64;
        assert_eq!(
            plan_replace(&code, &[], 0x1000, far_hook, far_relay),
            Err(InstallError::OutOfRange)
        );
        let near_out = plan_replace(&code, &[], 0x1000, 0x2000, far_relay).unwrap();
        assert!(near_out.relay.is_none());
        let j = &near_out.jump.bytes;
        let disp = i32::from_le_bytes([j[1], j[2], j[3], j[4]]);
        assert_eq!(
            0x1000u64.wrapping_add(5).wrapping_add(disp as i64 as u64),
            0x2000
        );
    }
}
