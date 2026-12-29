//! Mach-O `LC_FUNCTION_STARTS`: the loader's own list of function entry points.
//!
//! A Mach-O link stores every function start as ULEB128 deltas in a load command
//! rather than a section. It is the most direct function boundary source the
//! container has — more so than `__unwind_info`, which indexes only functions that
//! need unwind info — and once the symbol table loses its local symbols it is often
//! the only source that still names leaves.
//!
//! `object` has a `FunctionStartsIterator` but it is `pub(super)` and the
//! symbol-map builder that would consume it is still a TODO, so this reads the
//! load command directly, the same way `pe_export` reads the export directory.
//!
//! Note on fixtures: `zig cc` drives lld but leaves `LC_FUNCTION_STARTS` empty —
//! `datasize == 0`, for a dylib as much as an executable — so the zig-built Mach-O
//! fixtures exercise the empty case, and zig 0.17 no longer exposes `ld64.lld` as a
//! command. The populated case is `cross/macho-fstarts`, linked by a standalone
//! `ld64.lld` where one is on the machine; its tests check the command against the
//! symbol table of the same file, and its `fstarts-stripped` output is the shape
//! where this command knows more than the symbols do.

use crate::SymbolInfo;

/// `LC_FUNCTION_STARTS` load command ID.
const LC_FUNCTION_STARTS: u32 = 0x26;

/// Decode one ULEB128 value from `data` at `pos`; returns (value, new position).
fn uleb128(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(pos.checked_add(shift as usize / 7)?)?;
        let index = pos + (shift / 7) as usize;
        let _ = index;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((result, pos + (shift / 7) as usize + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Function start addresses from a Mach-O image, in image order, as link-time VM
/// addresses: the deltas accumulate from the Mach-O header, so the base they are
/// added to is the vmaddr of the segment that begins at file offset 0 (`__TEXT`,
/// or 0 when it loads at zero) — the same base `LoadedModule` reports. Subtracting
/// that base gives module coordinates.
///
/// Returns empty for a non-Mach-O image, a Mach-O without the command, or one
/// where the command is present but empty (the `zig cc` shape).
///
/// # Errors
/// Returns a message when the load commands or the ULEB128 stream are malformed;
/// a well-formed image never errors.
pub fn function_starts(data: &[u8]) -> Result<Vec<u64>, String> {
    // Not a parseable image is not this function's question: empty, like a Mach-O
    // without the command. A Mach-O that parses but has a malformed command is
    // an error, because that is a real defect in the input.
    let Ok(file) = object::File::parse(data) else {
        return Ok(Vec::new());
    };
    let is_macho = matches!(file, object::File::MachO32(_) | object::File::MachO64(_));
    if !is_macho {
        return Ok(Vec::new());
    }
    // Walk the load commands by hand: `object` exposes the segments and the
    // symbol tables but not the raw command list, and the data we need is one.
    let header_size = match file.format() {
        object::BinaryFormat::MachO => {
            let magic = u32::from_le_bytes(
                data.get(0..4)
                    .ok_or("short header")?
                    .try_into()
                    .map_err(|_| "slice length")?,
            );
            match magic {
                0xfeed_face | 0xcefa_edfe => 28,
                0xfeed_facf | 0xcffa_edfe => 32,
                _ => return Err(format!("unrecognised Mach-O magic {magic:#x}")),
            }
        }
        _ => return Ok(Vec::new()),
    };
    let little = matches!(
        u32::from_le_bytes(
            data.get(0..4)
                .ok_or("short header")?
                .try_into()
                .map_err(|_| "slice length")?
        ),
        0xfeed_face | 0xfeed_facf
    );
    let read_u32 = |at: usize| -> Result<u32, String> {
        let raw: [u8; 4] = data
            .get(at..at + 4)
            .ok_or_else(|| format!("load command truncated at {at:#x}"))?
            .try_into()
            .map_err(|_| "slice length")?;
        Ok(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    let ncmds = read_u32(16)? as usize;
    let mut offset = header_size;
    for _ in 0..ncmds {
        let cmd = read_u32(offset)?;
        let size = read_u32(offset + 4)? as usize;
        if size < 8 {
            return Err(format!(
                "load command size {size} at {offset:#x} is below the minimum"
            ));
        }
        if cmd == LC_FUNCTION_STARTS {
            let dataoff = read_u32(offset + 8)? as usize;
            let datasize = read_u32(offset + 12)? as usize;
            let bytes = data.get(dataoff..dataoff + datasize).ok_or_else(|| {
                format!("LC_FUNCTION_STARTS data out of range ({dataoff:#x}+{datasize})")
            })?;
            // The deltas accumulate from 0, and `object` reports a relative base of 0
            // for Mach-O, so that reading alone leaves every address header-relative.
            // The header sits at the start of the file, which loads at the vmaddr of
            // the segment that begins there (`__TEXT`) — the same rule `image_base`
            // uses, so the list and the module agree. Adding it keeps the list in
            // link-time VM addresses, which is what the caller subtracts its base from.
            let base = crate::macho_image_base(&file);
            let mut out = Vec::new();
            let mut address = 0u64;
            let mut pos = 0usize;
            while pos < bytes.len() {
                let (delta, next) =
                    uleb128(bytes, pos).ok_or("malformed ULEB128 in LC_FUNCTION_STARTS")?;
                pos = next;
                if delta == 0 {
                    break;
                }
                address = address
                    .checked_add(delta)
                    .ok_or("function start overflow")?;
                out.push(base.wrapping_add(address));
            }
            return Ok(out);
        }
        offset = offset
            .checked_add(size)
            .ok_or("load command offset overflow")?;
    }
    Ok(Vec::new())
}

/// Function starts as `SymbolInfo` in the module's own coordinates: the link-time
/// VM address minus `base`, so it lines up with every other `rva` the module
/// carries. No size (the list carries only entry points), no name.
pub fn function_start_symbols(data: &[u8], base: u64) -> Vec<SymbolInfo> {
    function_starts(data)
        .unwrap_or_default()
        .into_iter()
        .map(|address| SymbolInfo {
            rva: address.saturating_sub(base),
            size: 0,
            name: String::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::Object as _;
    use object::ObjectSymbol as _;

    /// A known ULEB128 stream: deltas 0x1000, 0x20, 0x40, terminator. The bytes
    /// are the standard encoding of those values; this pins the decoder, not a
    /// synthetic Mach-O.
    #[test]
    fn uleb128_decodes_the_standard_encodings() {
        // 0x1000 = 0b1_0000_0000_0000 -> 7-bit groups: 0x00, 0x20 -> 0x80 0x20
        // 0x20   -> 0x20 ; 0x40 -> 0x40 ; 0 -> 0x00
        let stream = [0x80u8, 0x20, 0x20, 0x40, 0x00];
        let (a, p1) = uleb128(&stream, 0).unwrap();
        assert_eq!(a, 0x1000);
        let (b, p2) = uleb128(&stream, p1).unwrap();
        assert_eq!(b, 0x20);
        let (c, p3) = uleb128(&stream, p2).unwrap();
        assert_eq!(c, 0x40);
        let (d, _) = uleb128(&stream, p3).unwrap();
        assert_eq!(d, 0);
    }

    /// Multi-byte and edge encodings: a 3-byte value, a 10-byte (64-bit max), and
    /// a truncated stream yields None rather than a wrong number.
    #[test]
    fn uleb128_handles_long_and_truncated_values() {
        // 0x3fff = 0b11_1111_1111_1111 -> 0xff 0x7f
        assert_eq!(uleb128(&[0xff, 0x7f], 0), Some((0x3fff, 2)));
        // u64::MAX: ten 7-bit groups, the last holding 1.
        let max = [0xffu8; 9]
            .iter()
            .copied()
            .chain([0x01])
            .collect::<Vec<_>>();
        assert_eq!(uleb128(&max, 0), Some((u64::MAX, 10)));
        // Continuation bit set but no following byte.
        assert_eq!(uleb128(&[0x80], 0), None);
        // Eleven groups would overflow the shift.
        let too_long = [0xffu8; 10];
        assert_eq!(uleb128(&too_long, 0), None);
    }

    /// `function_start_symbols` puts the starts in the module's coordinates by
    /// taking the base off. This is the one arithmetic step in the module and
    /// the fixture cannot exercise it (empty payload), so it is pinned on its own
    /// with a hand-written Mach-O header carrying a one-entry list.
    ///
    /// mutate: base-not-subtracted (passing 0 for `base` leaves the link-time
    /// address in `rva`, which is off by the image base on every real Mach-O).
    #[test]
    fn symbols_are_in_module_coordinates() {
        // A minimal 64-bit Mach-O: header + one LC_FUNCTION_STARTS whose payload
        // is a single delta of 0x1000 then a terminator. Built here because lld
        // emits an empty command and no system toolchain on this machine fills it.
        let mut image = vec![0u8; 0x40];
        image[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        image[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        image[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        image[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        image[20..24].copy_from_slice(&16u32.to_le_bytes()); // sizeofcmds
        image[28..32].copy_from_slice(&0u32.to_le_bytes()); // reserved
                                                            // LC_FUNCTION_STARTS { cmd, cmdsize, dataoff, datasize }
        image[32..36].copy_from_slice(&0x26u32.to_le_bytes());
        image[36..40].copy_from_slice(&16u32.to_le_bytes());
        image[40..44].copy_from_slice(&0x40u32.to_le_bytes()); // dataoff
        image[44..48].copy_from_slice(&3u32.to_le_bytes()); // datasize
                                                            // payload: 0x1000 as ULEB128 (0x80 0x20), then terminator 0x00
        image.extend_from_slice(&[0x80, 0x20, 0x00]);
        assert_eq!(function_starts(&image), Ok(vec![0x1000]));
        let symbols = function_start_symbols(&image, 0x1000);
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].rva, 0, "0x1000 - base 0x1000");
        let symbols = function_start_symbols(&image, 0);
        assert_eq!(symbols[0].rva, 0x1000, "base 0 keeps the link-time address");
    }

    /// The terminator ends the list: a delta of zero after a real entry stops
    /// decoding, and anything after it is not read. Pinned here because the
    /// fixture's empty payload never reaches the loop.
    #[test]
    fn a_zero_delta_terminates_the_list() {
        // Same header shape, payload: 0x40, 0x80 (terminator), then 0x7f which
        // must not be read.
        let mut image = vec![0u8; 0x40];
        image[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        image[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        image[12..16].copy_from_slice(&2u32.to_le_bytes());
        image[16..20].copy_from_slice(&1u32.to_le_bytes());
        image[20..24].copy_from_slice(&16u32.to_le_bytes());
        image[32..36].copy_from_slice(&0x26u32.to_le_bytes());
        image[36..40].copy_from_slice(&16u32.to_le_bytes());
        image[40..44].copy_from_slice(&0x40u32.to_le_bytes());
        image[44..48].copy_from_slice(&3u32.to_le_bytes());
        image.extend_from_slice(&[0x40, 0x00, 0x7f]);
        assert_eq!(function_starts(&image), Ok(vec![0x40]));
    }

    /// The cross-compiled Mach-O fixture carries the command with an empty payload
    /// (lld does not fill it for executables): empty list, no error.
    #[test]
    fn the_lld_executable_shape_is_empty_not_an_error() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/cross/aarch64-macho/macho");
        let Ok(data) = std::fs::read(&path) else {
            if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
                panic!(
                    "required fixture missing: {}; run tools/build_fixtures.py",
                    path.display()
                );
            }
            eprintln!("skip: Mach-O fixture not built");
            return;
        };
        assert_eq!(function_starts(&data), Ok(Vec::new()));
    }

    /// Non-Mach-O input is empty, not an error.
    #[test]
    fn non_macho_is_empty() {
        assert_eq!(function_starts(b"not a binary"), Ok(Vec::new()));
    }

    /// A container that parses but is not Mach-O: empty, not an error. The garbage
    /// above never reaches a parsed file, so this is the case a real ELF is for.
    #[test]
    fn a_parseable_non_macho_is_empty() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/x86_64-linux-gnu/-O2/loops");
        let Ok(bytes) = std::fs::read(&path) else {
            if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
                panic!(
                    "required fixture missing: {}; run tools/build_fixtures.py",
                    path.display()
                );
            }
            eprintln!("skip: fixture not built");
            return;
        };
        assert!(object::File::parse(&bytes[..]).is_ok(), "the ELF parses");
        assert_eq!(function_starts(&bytes), Ok(Vec::new()));
    }

    /// 车道目录在位 = 上次构建时独立的 `ld64.lld` 在位（`build_function_starts` 缺工具时
    /// 连目录一起清掉）。目录不在的机器上按名跳过。
    fn starts_lane() -> Option<std::path::PathBuf> {
        let lane = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/generated/cross/macho-fstarts");
        if !lane.is_dir() {
            eprintln!("skip: no standalone ld64.lld on this machine");
            return None;
        }
        Some(lane)
    }

    /// 链接器在位时样本必须在：目录在而它不在，是构建出了问题，`fixture` 的规矩照常。
    fn read_or_required(path: &std::path::Path) -> Option<Vec<u8>> {
        if let Ok(bytes) = std::fs::read(path) {
            return Some(bytes);
        }
        if std::env::var("KOTAMA_REQUIRE_FIXTURES").as_deref() == Ok("1") {
            panic!(
                "required fixture missing: {}; run tools/build_fixtures.py",
                path.display()
            );
        }
        eprintln!(
            "skip: {} not built",
            path.file_name().unwrap().to_string_lossy()
        );
        None
    }

    /// 真实链接器写出的 `LC_FUNCTION_STARTS`，对照同一文件的符号表：源码里的四个函数各是
    /// 一个符号，四个起点恰好是它们四个的地址。
    #[test]
    fn a_real_linkers_starts_are_exactly_the_functions() {
        let Some(lane) = starts_lane() else {
            return;
        };
        let bytes = read_or_required(&lane.join("fstarts")).unwrap();
        let file = object::File::parse(&bytes[..]).unwrap();
        let wanted = ["_add3", "_leaf", "_mul2", "_main"];
        let named: std::collections::BTreeSet<u64> = file
            .symbols()
            .filter(|symbol| symbol.name().is_ok_and(|name| wanted.contains(&name)))
            .map(|symbol| symbol.address())
            .collect();
        assert_eq!(
            named.len(),
            4,
            "each function of the source is a symbol: {named:#x?}"
        );
        let starts: std::collections::BTreeSet<u64> =
            function_starts(&bytes).unwrap().into_iter().collect();
        assert_eq!(starts, named, "starts and symbols are the same addresses");
    }

    /// A layout whose code segment is not the one the header loads in: `__TEXT` is
    /// `r--` at file offset 0 and a later `__TEXT_EXEC` is executable at 0x2000. Both
    /// halves of the rule matter here — the header segment is the one at file offset 0
    /// *and* executable — and a rule that keeps only the executable half takes the code
    /// segment's address and shifts every start by 0x2000.
    ///
    /// mutate: header-by-execute-only (dropping `offset == 0` yields `0x1_0000_2000`
    /// for the base and moves every start).
    #[test]
    fn the_base_is_the_header_segment_not_merely_an_executable_one() {
        let dir = std::env::temp_dir().join(format!("kotama-macho-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("split-text");
        std::fs::write(&path, split_text_image()).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let module = crate::LoadedModule::parse(&bytes).unwrap();
        assert_eq!(
            module.image_base, 0x1_0000_0000,
            "the header segment (`__TEXT`, r--) is the base"
        );
        assert_eq!(
            function_starts(&bytes).unwrap().first().copied(),
            Some(0x1_0000_03e0),
            "a start is header-relative, added to the header's address"
        );
        assert_eq!(
            module
                .macho_function_starts
                .iter()
                .map(|symbol| symbol.rva)
                .collect::<Vec<_>>(),
            vec![0x3e0],
            "and lands at its header offset once the base comes off"
        );
    }

    /// A 64-bit Mach-O with `__TEXT` (r--, file offset 0) and a later executable
    /// `__TEXT_EXEC`, one `LC_FUNCTION_STARTS` whose only delta is 0x3e0.
    fn split_text_image() -> Vec<u8> {
        const HEADER: usize = 32;
        const SEGMENT: usize = 72;
        const STARTS: usize = 16;
        let mut image = vec![0u8; HEADER + 2 * SEGMENT + STARTS + 4];
        image[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        image[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        image[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        image[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
        image[20..24].copy_from_slice(&((2 * SEGMENT + STARTS) as u32).to_le_bytes());
        let mut segment =
            |at: usize, name: &[u8], vmaddr: u64, fileoff: u64, size: u64, prot: i32| {
                image[at..at + 4].copy_from_slice(&0x19u32.to_le_bytes());
                image[at + 4..at + 8].copy_from_slice(&(SEGMENT as u32).to_le_bytes());
                image[at + 8..at + 8 + name.len()].copy_from_slice(name);
                image[at + 24..at + 32].copy_from_slice(&vmaddr.to_le_bytes());
                image[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
                image[at + 40..at + 48].copy_from_slice(&fileoff.to_le_bytes());
                image[at + 48..at + 56].copy_from_slice(&size.to_le_bytes());
                image[at + 56..at + 60].copy_from_slice(&prot.to_le_bytes());
                image[at + 60..at + 64].copy_from_slice(&prot.to_le_bytes());
            };
        segment(HEADER, b"__TEXT", 0x1_0000_0000, 0, 0x2000, 0x1);
        segment(
            HEADER + SEGMENT,
            b"__TEXT_EXEC",
            0x1_0000_2000,
            0x2000,
            0x2000,
            0x5,
        );
        // LC_FUNCTION_STARTS after both segments: one delta of 0x3e0, then the terminator.
        let at = HEADER + 2 * SEGMENT;
        let dataoff = at + STARTS;
        image[at..at + 4].copy_from_slice(&0x26u32.to_le_bytes());
        image[at + 4..at + 8].copy_from_slice(&(STARTS as u32).to_le_bytes());
        image[at + 8..at + 12].copy_from_slice(&(dataoff as u32).to_le_bytes());
        image[at + 12..at + 16].copy_from_slice(&4u32.to_le_bytes()); // datasize
                                                                      // 0x3e0 as ULEB128: low group 0x60 | 0x80, high group 0x07.
        image[dataoff] = 0xE0;
        image[dataoff + 1] = 0x07;
        image[dataoff + 2] = 0x00; // terminator
        image
    }

    /// A hardened executable: `__PAGEZERO` with vmsize 0x100000000 and no file bytes,
    /// exactly like GHC and ThreadSanitizer produce. A "file offset 0 and size > 0"
    /// rule hands the base to `__PAGEZERO` and collapses it to zero; execute permission
    /// is what tells the segment that carries the header from the one that reserves
    /// address space.
    ///
    /// mutate: pagezero-by-size (matching on size instead of execute permission puts the
    /// base at zero and every start at its header-relative value again).
    #[test]
    fn a_hardened_pagezero_does_not_become_the_base() {
        let Some(lane) = starts_lane() else {
            return;
        };
        let hardened = read_or_required(&lane.join("fstarts-hardened")).unwrap();
        let plain = read_or_required(&lane.join("fstarts")).unwrap();
        let module = crate::LoadedModule::parse(&hardened).unwrap();
        assert_ne!(
            module.image_base, 0,
            "__PAGEZERO is not the header's segment"
        );
        assert_eq!(
            module.image_base,
            crate::LoadedModule::parse(&plain).unwrap().image_base,
            "hardening address space does not move the header"
        );
        assert_eq!(
            function_starts(&hardened).unwrap(),
            function_starts(&plain).unwrap(),
            "nor does it move a single function start"
        );
        assert!(
            module
                .macho_function_starts
                .iter()
                .all(|symbol| symbol.rva > 0),
            "no entry collapses to zero"
        );
    }

    /// A dylib whose `__TEXT` sits at vmaddr 0: the base is the header segment's
    /// address, which is 0 here, not the lowest *non-zero* segment (`__DATA` at
    /// `0x2000`, which the earlier rule would have taken and shifted every address by).
    ///
    /// mutate: lowest-non-zero-base (taking the smallest non-zero segment puts the base
    /// at `0x2000` and every start at `0x23e0`-odd while the symbols stay at `0x3e0`).
    #[test]
    fn a_dylib_whose_text_is_at_zero_keeps_its_addresses() {
        let Some(lane) = starts_lane() else {
            return;
        };
        let bytes = read_or_required(&lane.join("libfstarts.dylib")).unwrap();
        let module = crate::LoadedModule::parse(&bytes).unwrap();
        assert_eq!(module.image_base, 0, "the header segment is at zero");
        let file = object::File::parse(&bytes[..]).unwrap();
        let wanted = ["_add3", "_leaf", "_mul2", "_main"];
        let symbols: std::collections::BTreeSet<u64> = file
            .symbols()
            .filter(|symbol| symbol.name().is_ok_and(|name| wanted.contains(&name)))
            .map(|symbol| symbol.address())
            .collect();
        assert_eq!(symbols.len(), 4, "the source has four functions");
        assert_eq!(
            function_starts(&bytes).unwrap(),
            symbols.iter().copied().collect::<Vec<_>>(),
            "link-time addresses, not shifted by a data segment"
        );
        assert_eq!(
            module
                .macho_function_starts
                .iter()
                .map(|symbol| symbol.rva)
                .collect::<Vec<_>>(),
            function_starts(&bytes).unwrap(),
            "with a zero base the module coordinates are the link-time addresses"
        );
    }

    /// 丢弃局部符号之后：符号表里再也没有 `leaf`，函数起始表里它还在，四个地址与 strip 之前
    /// 逐个相同，装载进模块后落在模块坐标里。这条命令比符号表多知道的那一点，就是它存在的理由。
    /// strip 样本另需 `llvm-strip`，不在位的机器按名跳过。
    #[test]
    fn a_discarded_local_leaf_stays_in_the_starts() {
        let Some(lane) = starts_lane() else {
            return;
        };
        let kept = read_or_required(&lane.join("fstarts")).unwrap();
        let Ok(stripped) = std::fs::read(lane.join("fstarts-stripped")) else {
            eprintln!("skip: no llvm-strip on this machine");
            return;
        };
        let before = function_starts(&kept).unwrap();
        assert_eq!(before.len(), 4);
        assert_eq!(
            function_starts(&stripped).unwrap(),
            before,
            "stripping symbols leaves the list alone"
        );

        let kept_file = object::File::parse(&kept[..]).unwrap();
        let leaf = kept_file
            .symbols()
            .find(|symbol| symbol.name() == Ok("_leaf"))
            .map(|symbol| symbol.address())
            .expect("`leaf` is a symbol before stripping");

        let file = object::File::parse(&stripped[..]).unwrap();
        let symbols: Vec<(&str, u64)> = file
            .symbols()
            .filter_map(|symbol| symbol.name().ok().map(|name| (name, symbol.address())))
            .collect();
        for survivor in ["_add3", "_mul2", "_main"] {
            assert!(
                symbols.iter().any(|(name, _)| *name == survivor),
                "{survivor} keeps its symbol"
            );
        }
        assert!(
            symbols.iter().all(|(name, _)| *name != "_leaf"),
            "the link's local symbol is gone"
        );
        let addressed: std::collections::BTreeSet<u64> =
            symbols.iter().map(|(_, address)| *address).collect();
        let unnamed: Vec<u64> = before
            .iter()
            .copied()
            .filter(|start| !addressed.contains(start))
            .collect();
        assert_eq!(
            unnamed,
            vec![leaf],
            "exactly one start has no symbol left, and it is `leaf`"
        );

        let module = crate::LoadedModule::parse(&stripped).unwrap();
        let rvas: Vec<u64> = module
            .macho_function_starts
            .iter()
            .map(|symbol| symbol.rva)
            .collect();
        let expected: Vec<u64> = before
            .iter()
            .map(|start| start - module.image_base)
            .collect();
        assert_eq!(rvas, expected, "in the module's coordinates");
    }
}
