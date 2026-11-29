//! The lifter against a wider oracle than the sample: 192 instructions assembled by
//! `llvm-mc` and read back by `llvm-objdump`, chosen to cover what one `-nostdlib`
//! sample cannot — negative branch offsets, every conditional branch, every operand
//! order of `jirl`, the ends of the register table, signed long immediates.
//!
//! The sample's reference (`elf.ref.txt`) passed with the lifter's first opcode table
//! while that table was wrong, because each branch appeared once, with the one offset
//! that hid the bug. This file exists so that cannot happen again.
//!
//! Regenerate with `tools/loongarch_oracle.py` (needs llvm-mc/llvm-objdump 19).

use kotama_lift_loongarch::{lift, Flow};

fn bytes_of(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn is_static_transfer(l: &kotama_lift_loongarch::Lifted) -> bool {
    matches!(l.flow, Flow::Branch | Flow::BranchConditional)
        || (l.flow == Flow::Call && l.target.is_some())
}

#[test]
fn every_instruction_in_the_wide_oracle_reads_as_llvm_prints_it() {
    let text = include_str!("llvm-oracle.ref.txt");
    let mut checked = 0usize;
    for line in text.lines() {
        let (hex, expected) = line.split_once('\t').expect("bytes<TAB>text");
        let lifted = lift(&bytes_of(hex), 0x1000).remove(0);
        let expected = expected.trim();
        let got = if is_static_transfer(&lifted) {
            let off: i64 = expected
                .rsplit(',')
                .next()
                .unwrap()
                .trim()
                .trim_start_matches("b\t")
                .trim_start_matches("bl\t")
                .parse()
                .unwrap();
            let want = format!("{expected} ->{:x}", (0x1000i64 + off) as u64);
            assert_eq!(
                format!("{} ->{:x}", lifted.text, lifted.target.unwrap()),
                want,
                "bytes {hex}"
            );
            want
        } else {
            assert_eq!(lifted.text, expected, "bytes {hex}");
            lifted.text.clone()
        };
        let _ = got;
        checked += 1;
    }
    assert!(checked >= 190, "checked {checked}");
}
