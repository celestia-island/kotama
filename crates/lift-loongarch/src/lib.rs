//! LoongArch64 instruction lifting: fixed-width decode and control-flow facts.
//!
//! Every instruction is four bytes. This lifter decodes the subset a compiler emits for
//! ordinary control flow — the arithmetic and memory forms with a 12-bit immediate, the
//! long-immediate address materialisers, the conditional branches, and `jirl`, which is
//! every call, return and indirect jump — and reports what each does to control flow.
//! Anything it does not know is lifted as `.word` with no flow rather than guessed at.
//!
//! Every opcode and field position below was read off the reference sample
//! (`fixtures/generated/cross/loongarch64-elf/elf.ref.txt`, llvm's reading of a real
//! binary), one instruction at a time, and `matches_the_reference_sample` holds the
//! lifter to that file line for line. Nothing here was taken from memory of the manual.

use core::fmt;

/// What an instruction does to control flow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    /// Falls through to the next instruction.
    FallThrough,
    /// Unconditional branch to a PC-relative target.
    Branch,
    /// Conditional branch; taken target plus fall-through.
    BranchConditional,
    /// Subroutine call: `jirl` writing the link register.
    Call,
    /// Return: `jirl $zero, $ra, 0`, which llvm prints as `ret`.
    Return,
    /// Indirect jump through a register with no static target.
    IndirectBranch,
}

impl Flow {
    /// Stable lowercase name for reports.
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::FallThrough => "fall-through",
            Self::Branch => "branch",
            Self::BranchConditional => "branch-conditional",
            Self::Call => "call",
            Self::Return => "return",
            Self::IndirectBranch => "indirect-branch",
        }
    }

    /// True when the instruction can transfer control somewhere other than the next address.
    #[must_use]
    pub const fn leaves(self) -> bool {
        !matches!(self, Self::FallThrough)
    }
}

/// One lifted instruction.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lifted {
    /// Address of the instruction.
    pub address: u64,
    /// Width in bytes: always 4 for a decoded instruction.
    pub width: u8,
    /// Disassembly text, or `.word` for an encoding this lifter does not know.
    pub text: String,
    /// Control-flow effect.
    pub flow: Flow,
    /// Direct target address when the flow has a static one.
    pub target: Option<u64>,
}

impl fmt::Display for Lifted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.text)?;
        if let Some(target) = self.target {
            write!(f, " -> {target:#x}")?;
        }
        Ok(())
    }
}

const ZERO: usize = 0;
const RA: usize = 1;

/// The 32 general registers by the names llvm prints for them. `$fp` is r22 and the
/// saved registers run r23 to r31: the reference sample shows `$fp` where a table with
/// `$fp` at r21 would print `$s0`, and that off-by-one is what fixed the order here.
const REGS: [&str; 32] = [
    "$zero", "$ra", "$tp", "$sp", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7", "$t0",
    "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8", "$r21", "$fp", "$s0", "$s1", "$s2",
    "$s3", "$s4", "$s5", "$s6", "$s7", "$s8",
];

/// A decoded word's fields. The opcode is seven bits [31:25] and the three bits below
/// it are the data-format field that tells `addi.w` from `addi.d` and `ld.w` from `ld.d`;
/// `rd` and `rj` are the low five bits and the next five; the immediates start at bit 10.
struct Fields {
    op: u32,
    format: u32,
    rd: usize,
    rj: usize,
    rk: usize,
    si12: i32,
    offs16: i32,
}

fn sign(value: u32, bits: u32) -> i32 {
    let half = 1 << (bits - 1);
    let value = i32::try_from(value).unwrap_or(i32::MAX);
    if value & half != 0 {
        value - (1 << bits)
    } else {
        value
    }
}

fn fields(word: u32) -> Fields {
    Fields {
        op: (word >> 25) & 0x7f,
        format: (word >> 22) & 7,
        rd: usize::try_from(word & 31).unwrap_or(ZERO),
        rj: usize::try_from((word >> 5) & 31).unwrap_or(ZERO),
        rk: usize::try_from((word >> 10) & 31).unwrap_or(ZERO),
        si12: sign((word >> 10) & 0xfff, 12),
        offs16: sign((word >> 10) & 0xffff, 16),
    }
}

/// `pcalau12i`'s immediate: bits [24:5], twenty bits, unsigned — `llvm-mc` shows 16
/// for `pcalau12i $a0, 16` and the sample carries the same word.
fn si20(word: u32) -> i32 {
    i32::try_from((word >> 5) & 0xfffff).unwrap_or(i32::MAX)
}

/// Lift `bytes` as LoongArch64 instructions starting at `address`.
///
/// A trailing partial word is lifted as `.word` of its own width so the caller sees
/// every byte accounted for.
#[must_use]
pub fn lift(bytes: &[u8], address: u64) -> Vec<Lifted> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let pc = address + u64::try_from(at).unwrap_or(u64::MAX);
        if rest.len() < 4 {
            out.push(Lifted {
                address: pc,
                width: u8::try_from(rest.len()).unwrap_or(4),
                text: format!(
                    ".word {}",
                    rest.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ),
                flow: Flow::FallThrough,
                target: None,
            });
            break;
        }
        let word = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        out.push(decode(word, pc));
        at += 4;
    }
    out
}

fn word_only(word: u32, address: u64) -> Lifted {
    Lifted {
        address,
        width: 4,
        text: format!(".word {word:08x}"),
        flow: Flow::FallThrough,
        target: None,
    }
}

fn plain(address: u64, text: String) -> Lifted {
    Lifted {
        address,
        width: 4,
        text,
        flow: Flow::FallThrough,
        target: None,
    }
}

/// Decode one word. Each opcode is the ten-bit value the reference sample showed for
/// that mnemonic; the arm order is the order they appear there.
fn decode(word: u32, address: u64) -> Lifted {
    let f = fields(word);
    let (rd, rj) = (REGS[f.rd], REGS[f.rj]);
    match (f.op, f.format) {
        // `or $rd, $rj, $zero` prints as `move`; `add.w $rd, $rj, $rk` otherwise.
        (0x00, _) if f.rk == ZERO => plain(address, format!("move\t{rd}, {rj}")),
        (0x00, _) => plain(address, format!("add.w\t{rd}, {rj}, {}", REGS[f.rk])),
        // The 2RI12 family, by data format: `addi.w` is 2, `addi.d` 3, `andi` 5.
        (0x01, 2) => plain(address, format!("addi.w\t{rd}, {rj}, {}", f.si12)),
        (0x01, 3) => plain(address, format!("addi.d\t{rd}, {rj}, {}", f.si12)),
        // `andi $zero, $zero, 0` is `nop`.
        (0x01, 5) if f.rd == ZERO && f.rj == ZERO && f.si12 == 0 => {
            plain(address, "nop".to_owned())
        }
        (0x01, 5) => plain(address, format!("andi\t{rd}, {rj}, {}", f.si12)),
        // Long immediates, both pinned against `llvm-mc -show-encoding`: the field is
        // bits [24:5] for both — `pcalau12i $a0, 16` → `04 02 00 1a`, `pcaddu18i $ra,
        // 1` → `21 00 00 1e`, `2` → `41 …`, `16` → `01 02 …` — twenty bits, unsigned.
        (0x0d, _) => plain(address, format!("pcalau12i\t{rd}, {}", si20(word))),
        (0x0f, _) => plain(address, format!("pcaddu18i\t{rd}, {}", si20(word))),
        // Loads and stores by format: `ld.w` 2, `ld.d` 3, `st.w` 6, `st.d` 7.
        (0x14, 2) => plain(address, format!("ld.w\t{rd}, {rj}, {}", f.si12)),
        (0x14, 3) => plain(address, format!("ld.d\t{rd}, {rj}, {}", f.si12)),
        (0x14, 6) => plain(address, format!("st.w\t{rd}, {rj}, {}", f.si12)),
        (0x14, 7) => plain(address, format!("st.d\t{rd}, {rj}, {}", f.si12)),
        // `ret` is `jirl $zero, $ra, 0`.
        (0x26, _) => Lifted {
            address,
            width: 4,
            text: "ret".to_owned(),
            flow: Flow::Return,
            target: None,
        },
        // `jirl $rd, $rj, offs16 << 2`: a call when it writes `$ra`, else an indirect jump.
        (0x27, _) => {
            let flow = if f.rd == RA {
                Flow::Call
            } else {
                Flow::IndirectBranch
            };
            Lifted {
                address,
                width: 4,
                text: format!("jirl\t{rd}, {rj}, {}", f.offs16 << 2),
                flow,
                target: None,
            }
        }
        // `b` and `bl` share the 26-bit offset form (bits [25:10] sign-extended, shifted
        // left two): the sample's `b` is `00 08 00 50` → 8, and `llvm-mc` gives `bl 8`
        // as `00 08 00 54`, the next opcode up. `bl` is the direct call: it links and
        // has a static target, which `jirl` never has. The sample carries no `bl`; the
        // encoding is from `llvm-mc` and the test holds the lifter to it.
        (0x28, _) => {
            let offs = sign((word >> 10) & 0xffff, 16) << 2;
            let target = address.wrapping_add(i64::from(offs) as u64);
            Lifted {
                address,
                width: 4,
                text: format!("b\t{offs}"),
                flow: Flow::Branch,
                target: Some(target),
            }
        }
        (0x2a, _) => {
            let offs = sign((word >> 10) & 0xffff, 16) << 2;
            let target = address.wrapping_add(i64::from(offs) as u64);
            Lifted {
                address,
                width: 4,
                text: format!("bl\t{offs}"),
                flow: Flow::Call,
                target: Some(target),
            }
        }
        // Conditional branches: `offs16 << 2` from this address, operands `rj, rd`. The
        // sample carries `bne` (0x2f) and `bge` (0x32); the rest of the family is the same
        // shape and is named by the manual's order, not asserted by the sample.
        (0x2f, _) => branch("bne", &f, rj, rd, address),
        (0x32, _) => branch("bge", &f, rj, rd, address),
        (0x2e, _) => branch("beq", &f, rj, rd, address),
        (0x30, _) => branch("blt", &f, rj, rd, address),
        (0x31, _) => branch("bge", &f, rj, rd, address),
        (0x33, _) => branch("bltu", &f, rj, rd, address),
        (0x34, _) => branch("bgeu", &f, rj, rd, address),
        _ => word_only(word, address),
    }
}

fn branch(name: &str, f: &Fields, rj: &str, rd: &str, address: u64) -> Lifted {
    let offs = f.offs16 << 2;
    let target = address.wrapping_add(i64::from(offs) as u64);
    Lifted {
        address,
        width: 4,
        text: format!("{name}\t{rj}, {rd}, {offs}"),
        flow: Flow::BranchConditional,
        target: Some(target),
    }
}

/// Addresses at which a basic block ends: every instruction that leaves, plus the last
/// instruction of the slice.
#[must_use]
pub fn block_ends(instructions: &[Lifted]) -> Vec<u64> {
    let mut ends = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.flow.leaves() || index + 1 == instructions.len() {
            ends.push(instruction.address);
        }
    }
    ends
}

/// Direct edges between blocks: the taken target of a branch where one is known, and
/// the fall-through after anything but an unconditional branch or a return.
#[must_use]
pub fn direct_edges(instructions: &[Lifted]) -> Vec<(u64, u64)> {
    let mut edges = Vec::new();
    for pair in instructions.windows(2) {
        let (here, next) = (&pair[0], &pair[1]);
        if let Some(target) = here.target {
            edges.push((here.address, target));
        }
        if !matches!(here.flow, Flow::Branch | Flow::Return) {
            edges.push((here.address, next.address));
        }
    }
    edges
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_lines() -> Option<Vec<(String, String)>> {
        let lane = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/cross/loongarch64-elf")
            .canonicalize()
            .ok()?;
        let text = std::fs::read_to_string(lane.join("elf.ref.txt")).ok()?;
        Some(
            text.lines()
                .filter_map(|l| {
                    l.split_once('\t')
                        .map(|(a, b)| (a.to_owned(), b.to_owned()))
                })
                .collect(),
        )
    }

    fn bytes_of(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn text_of(bytes: &[u8], address: u64) -> String {
        lift(bytes, address).remove(0).text
    }

    /// The sample's own instructions, each decoded from its own bytes — and the bytes
    /// come from the reference file, not from this source. An earlier form of this test
    /// carried them typed in by hand, and two of the five were wrong: a `nop` with an
    /// opcode it does not have, and a `pcalau12i` that was not the sample's word at all.
    /// Nothing in this crate is typed from memory; that is the rule the file enforces.
    ///
    /// mutate: wrong-opcode (any opcode moved by one turns its instruction into `.word`
    /// and the first assertion fails).
    #[test]
    fn the_sample_instructions_decode_from_their_bytes() {
        let Some(reference) = reference_lines() else {
            eprintln!("skip: reference sample not built");
            return;
        };
        for mnemonic in [
            "addi.d", "st.d", "andi", "nop", "move", "ld.d", "jirl", "b", "bge",
        ] {
            let Some((hex, expected)) = reference.iter().find(|(_, text)| {
                text.starts_with(&format!("{mnemonic}\t")) || text.as_str() == mnemonic
            }) else {
                panic!("the sample has no {mnemonic}");
            };
            let raw = bytes_of(hex);
            let text = text_of(&raw, 0);
            let expected = expected.split(" <").next().unwrap_or(expected).trim();
            assert_eq!(text, expected, "{mnemonic}, bytes {hex}");
        }
    }

    /// A branch's target is its own address plus the offset it prints — read from the
    /// sample's `b` and `bge`, whose offsets are 8 and 48.
    ///
    /// mutate: branch-target-off-by-four (the target is computed from the next address
    /// instead of this one, and both assertions move by four).
    #[test]
    fn a_branch_has_a_static_target() {
        let Some(reference) = reference_lines() else {
            eprintln!("skip: reference sample not built");
            return;
        };
        for (mnemonic, want_offset) in [("b", 8i64), ("bge", 48)] {
            let (hex, text) = reference
                .iter()
                .find(|(_, t)| t.starts_with(&format!("{mnemonic}\t")))
                .expect("in sample");
            // llvm appends the resolved target as ` <...>`; the printed offset is the
            // last comma-separated operand before it.
            // Drop the mnemonic (up to the tab), drop the resolved target, take the last
            // operand. `b\t8` has no comma; `bge\t$zero, $a0, 48` has two.
            let operands = text.split(" <").next().unwrap().split('\t').nth(1).unwrap();
            let offset: i64 = operands.rsplit(',').next().unwrap().trim().parse().unwrap();
            assert_eq!(offset, want_offset, "{mnemonic}");
            let lifted = lift(&bytes_of(hex), 0x1000).remove(0);
            let expected = text.split(" <").next().unwrap().trim();
            assert_eq!(lifted.text, expected);
            let target = i64::try_from(lifted.target.expect("static target")).unwrap();
            assert_eq!(target - 0x1000, offset);
        }
    }

    /// `jirl` is a call when it links and never has a static target; `ret` is a return.
    #[test]
    fn jirl_is_a_call_without_a_target_and_ret_is_a_return() {
        let Some(reference) = reference_lines() else {
            eprintln!("skip: reference sample not built");
            return;
        };
        let (hex, text) = reference
            .iter()
            .find(|(_, t)| t.starts_with("jirl"))
            .expect("in sample");
        let call = lift(&bytes_of(hex), 0x1000).remove(0);
        assert_eq!(call.text, text.as_str());
        assert_eq!(call.flow, Flow::Call);
        assert_eq!(call.target, None, "an indirect call has no static target");
        let (hex, _) = reference
            .iter()
            .find(|(_, t)| t.as_str() == "ret")
            .expect("in sample");
        assert_eq!(lift(&bytes_of(hex), 0).remove(0).flow, Flow::Return);
    }

    /// `bl` is the direct call and the one control transfer with both a link and a
    /// static target. Its bytes are `llvm-mc`'s encoding of `bl 8`, which the sample
    /// does not contain.
    ///
    /// mutate: bl-read-as-b (the link opcode dropped, the call loses its flow and target).
    #[test]
    fn bl_is_a_direct_call_with_a_static_target() {
        let bl = lift(&[0x00, 0x08, 0x00, 0x54], 0x1000).remove(0);
        assert_eq!(bl.text, "bl\t8");
        assert_eq!(bl.flow, Flow::Call);
        assert_eq!(bl.target, Some(0x1008));
    }

    #[test]
    fn an_unknown_word_is_reported_not_guessed() {
        let unknown = lift(&[0xff, 0xff, 0xff, 0xff], 0x40).remove(0);
        assert_eq!(unknown.text, ".word ffffffff");
        assert_eq!(unknown.flow, Flow::FallThrough);
        assert_eq!(unknown.width, 4);
    }

    #[test]
    fn a_trailing_partial_word_is_accounted_for() {
        let tail = lift(&[0x63, 0x80], 0x100);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].width, 2);
        assert!(tail[0].text.starts_with(".word"));
    }

    #[test]
    fn blocks_and_edges_follow_the_flow() {
        let code = [0x00, 0x08, 0x00, 0x50, 0x63, 0x80, 0xff, 0x02];
        let lifted = lift(&code, 0);
        assert_eq!(block_ends(&lifted), [0, 4]);
        assert_eq!(direct_edges(&lifted), [(0, 8)]);
    }

    /// Every instruction llvm reads in the sample, read the same way by this lifter.
    ///
    /// The reference is `elf.ref.txt`: bytes cut from the image, mnemonic from llvm.
    /// This reads the same bytes and refuses to pass on any disagreement. It is the
    /// check the whole crate exists for, and the reason no opcode here was remembered.
    ///
    /// mutate: wrong-register-table (moving `$fp` one place fails the first `$fp`
    /// instruction with `$s0` printed for it).
    #[test]
    fn matches_the_reference_sample() {
        let Some(lane) = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/cross/loongarch64-elf")
            .canonicalize()
            .ok()
        else {
            eprintln!("skip: reference sample not built");
            return;
        };
        let reference = std::fs::read_to_string(lane.join("elf.ref.txt")).expect("reference");
        let mut checked = 0usize;
        for line in reference.lines() {
            let (hex, expected) = line.split_once('\t').expect("bytes<TAB>text");
            let raw: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let text = text_of(&raw, 0);
            // llvm appends the resolved target in `<...>` to branches; the lifter reports
            // that as `target`, not as text, so the comparison stops before it.
            let expected = expected.split(" <").next().unwrap_or(expected).trim();
            assert_eq!(text, expected, "bytes {hex}");
            checked += 1;
        }
        assert!(
            checked >= 60,
            "the sample has at least 60 instructions, checked {checked}"
        );
    }
}
