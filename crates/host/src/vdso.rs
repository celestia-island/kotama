//! vDSO 的内存 dynsym 解析（Linux，只读）：把 `[vdso]` 映射读成字节，按 ELF
//! 程序头 + `PT_DYNAMIC` + dynsym 解出每个在节里定义的符号的运行时地址与大小。
//!
//! 为什么读内存而不是读 `/proc/self/vdso` 或磁盘：目标进程的 vDSO 是内核按进程映射
//! 的，没有可用的磁盘文件；动态段里的指针也不一定被重定位（x86_64 直接保留链接期
//! 的 vaddr）。这里只信目标内存里的字节与程序头，不依赖节表。
//!
//! 只支持 `PT_LOAD` + `PT_DYNAMIC` 的小端/大端 ELF32/ELF64；符号数取自
//! `DT_HASH` 的 `nchain`，没有 `DT_HASH` 时退到 `DT_GNU_HASH` 的链尾。`SHN_UNDEF`
//! 与 `SHN_ABS`/`SHN_COMMON` 等特殊节索引的符号不返回（它们不是映射里的函数）。

#![cfg(target_os = "linux")]

use crate::{HostError, TargetProcess};

/// `[vdso]` 映射合理上限：真实 vDSO 只有几页；超限说明 maps 形状不对，不替它分配。
const MAX_VDSO_BYTES: u64 = 4 * 1024 * 1024;

/// vDSO dynsym 里的一个已定义符号。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VdsoSymbol {
    /// 符号名（dynstr 里的原样字符串）。
    pub name: String,
    /// 符号的运行期地址（目标进程里的绝对地址）。
    pub address: u64,
    /// 符号大小（字节，`st_size`；未知为 0）。
    pub size: u64,
    /// 是否 `STT_FUNC`。
    pub is_function: bool,
}

/// 一次 `[vdso]` dynsym 解析的报告。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VdsoImage {
    /// `[vdso]` 映射的起始地址。
    pub base: u64,
    /// `[vdso]` 映射的结束地址（不含）。
    pub end: u64,
    /// 已定义符号，按名字 / 地址 / 大小排序。
    pub symbols: Vec<VdsoSymbol>,
}

/// 解析目标进程 `[vdso]` 的内存 dynsym（只读）。
///
/// `[vdso]` 不在目标里时返回 `Ok(None)`；读 maps / 内存失败或镜像不合法返回 `Err`。
///
/// # Errors
/// 读 maps 或内存失败；`[vdso]` 映射大小不合理；镜像不是 ELF、没有
/// `PT_DYNAMIC`、没有可据以定界的哈希表、字符串表或符号表越界。
pub fn vdso_symbols(process: &TargetProcess) -> Result<Option<VdsoImage>, HostError> {
    let maps = process.maps_text()?;
    let entries = crate::parse_maps(&maps);
    let range = entries
        .iter()
        .filter(|entry| entry.path == "[vdso]")
        .map(|entry| (entry.start, entry.end))
        .reduce(|acc, next| (acc.0.min(next.0), acc.1.max(next.1)));
    let Some((base, end)) = range else {
        return Ok(None);
    };
    let len = end.saturating_sub(base);
    if len == 0 || len > MAX_VDSO_BYTES {
        return Err(HostError::Inject(format!(
            "[vdso] mapping at {base:#x} in pid {} has implausible size {len}",
            process.pid()
        )));
    }
    let len = usize::try_from(len).map_err(|_| {
        HostError::Inject(format!("[vdso] mapping size {len} does not fit this host"))
    })?;
    let bytes = process.read_absolute(base, len)?;
    parse_image(&bytes, base)
        .map(|symbols| Some(VdsoImage { base, end, symbols }))
        .map_err(|reason| {
            HostError::Inject(format!(
                "[vdso] at {base:#x} in pid {}: {reason}",
                process.pid()
            ))
        })
}

/// 把映射内的虚拟地址（或已被 loader 加过基址的运行期地址）归一成 `data` 下标。
///
/// `data[i]` 对应运行时虚拟地址 `base + i`，即链接期 vaddr `lowest_vaddr + i`。
fn image_index(value: u64, base: u64, lowest_vaddr: u64, len: usize) -> Option<usize> {
    let vaddr = if value >= base && value < base.checked_add(len as u64)? {
        value - base + lowest_vaddr
    } else {
        value
    };
    let offset = vaddr.checked_sub(lowest_vaddr)?;
    let index = usize::try_from(offset).ok()?;
    (index < len).then_some(index)
}

/// 纯字节解析：返回已定义符号（运行时地址按 `base` 计算）。
fn parse_image(data: &[u8], base: u64) -> Result<Vec<VdsoSymbol>, String> {
    let malformed = |what: &str| format!("malformed vDSO: {what}");
    let header = data
        .get(..0x40)
        .ok_or_else(|| malformed("image shorter than an ELF header"))?;
    if &header[..4] != b"\x7fELF" {
        return Err(malformed("no ELF magic"));
    }
    let class = header[4];
    if class != 1 && class != 2 {
        return Err(malformed("ELF class is neither 32 nor 64"));
    }
    let little = match header[5] {
        1 => true,
        2 => false,
        _ => return Err(malformed("unknown ELF data encoding")),
    };
    let u16_at = |at: usize| -> Result<u16, String> {
        let raw = data
            .get(at..at + 2)
            .ok_or_else(|| malformed("16-bit field lies outside the image"))?;
        Ok(if little {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            u16::from_be_bytes([raw[0], raw[1]])
        })
    };
    let u32_at = |at: usize| -> Result<u32, String> {
        let raw = data
            .get(at..at + 4)
            .ok_or_else(|| malformed("32-bit field lies outside the image"))?;
        Ok(if little {
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        } else {
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
        })
    };
    let u64_at = |at: usize| -> Result<u64, String> {
        let raw = data
            .get(at..at + 8)
            .ok_or_else(|| malformed("64-bit field lies outside the image"))?;
        Ok(if little {
            u64::from_le_bytes(raw.try_into().unwrap())
        } else {
            u64::from_be_bytes(raw.try_into().unwrap())
        })
    };
    let (phoff, phentsize, phnum) = if class == 1 {
        (
            u64::from(u32_at(0x1c)?),
            usize::from(u16_at(0x2a)?),
            usize::from(u16_at(0x2c)?),
        )
    } else {
        (
            u64_at(0x20)?,
            usize::from(u16_at(0x36)?),
            usize::from(u16_at(0x38)?),
        )
    };
    if phnum > 0 && phentsize == 0 {
        return Err(malformed("program header entry size is zero"));
    }
    let phoff = usize::try_from(phoff).map_err(|_| malformed("program header offset overflows"))?;
    let mut lowest_vaddr: Option<u64> = None;
    let mut dynamic: Option<(u64, u64)> = None;
    for index in 0..phnum {
        let at = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .ok_or_else(|| malformed("program header table overflows"))?,
            )
            .ok_or_else(|| malformed("program header table overflows"))?;
        let kind = u32_at(at)?;
        let (vaddr, filesz) = if class == 1 {
            (u64::from(u32_at(at + 8)?), u64::from(u32_at(at + 0x10)?))
        } else {
            (u64_at(at + 0x10)?, u64_at(at + 0x20)?)
        };
        if kind == 1 {
            lowest_vaddr = Some(lowest_vaddr.map_or(vaddr, |low| low.min(vaddr)));
        } else if kind == 2 {
            dynamic = Some((vaddr, filesz));
        }
    }
    let lowest_vaddr = lowest_vaddr.ok_or_else(|| malformed("no PT_LOAD segment"))?;
    let (dynamic_vaddr, dynamic_size) =
        dynamic.ok_or_else(|| malformed("no PT_DYNAMIC segment"))?;
    let dynamic_at = image_index(dynamic_vaddr, base, lowest_vaddr, data.len())
        .ok_or_else(|| malformed("PT_DYNAMIC lies outside the image"))?;
    let dynamic_ent = if class == 1 { 8usize } else { 16usize };
    let dynamic_count = usize::try_from(dynamic_size)
        .map_err(|_| malformed("dynamic segment size overflows"))?
        / dynamic_ent;
    let mut tags: Vec<(u64, u64)> = Vec::new();
    for index in 0..dynamic_count {
        let at = dynamic_at
            .checked_add(index * dynamic_ent)
            .ok_or_else(|| malformed("dynamic segment overflows"))?;
        let (tag, value) = if class == 1 {
            (u64::from(u32_at(at)?), u64::from(u32_at(at + 4)?))
        } else {
            (u64_at(at)?, u64_at(at + 8)?)
        };
        if tag == 0 {
            break;
        }
        tags.push((tag, value));
    }
    let tag_value = |wanted: u64| {
        tags.iter()
            .find(|(tag, _)| *tag == wanted)
            .map(|(_, value)| *value)
    };
    let strtab = tag_value(5).ok_or_else(|| malformed("no DT_STRTAB"))?;
    let symtab = tag_value(6).ok_or_else(|| malformed("no DT_SYMTAB"))?;
    let strtab_at = image_index(strtab, base, lowest_vaddr, data.len())
        .ok_or_else(|| malformed("DT_STRTAB lies outside the image"))?;
    let symtab_at = image_index(symtab, base, lowest_vaddr, data.len())
        .ok_or_else(|| malformed("DT_SYMTAB lies outside the image"))?;
    let strsz = tag_value(0xa).map_or(data.len() - strtab_at, |size| {
        usize::try_from(size).unwrap_or(usize::MAX)
    });
    let strtab_end = strtab_at
        .checked_add(strsz)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| malformed("string table extends past the image"))?;
    let default_syment = if class == 1 { 16usize } else { 24usize };
    let syment = match tag_value(0xb) {
        None => default_syment,
        Some(size) => {
            let size = usize::try_from(size).map_err(|_| malformed("DT_SYMENT overflows"))?;
            if size < default_syment {
                return Err(malformed("DT_SYMENT is shorter than a symbol entry"));
            }
            size
        }
    };
    // mutate: M3 (the dynsym count ignores DT_HASH nchain).
    let count = if let Some(hash) = tag_value(4) {
        let hash_at = image_index(hash, base, lowest_vaddr, data.len())
            .ok_or_else(|| malformed("DT_HASH lies outside the image"))?;
        u32_at(hash_at + 4)? as usize
    } else if let Some(gnu) = tag_value(0x6fff_fef5) {
        let gnu_at = image_index(gnu, base, lowest_vaddr, data.len())
            .ok_or_else(|| malformed("DT_GNU_HASH lies outside the image"))?;
        let nbuckets = u32_at(gnu_at)? as usize;
        let symoffset = u32_at(gnu_at + 4)? as usize;
        let bloom_size = u32_at(gnu_at + 8)? as usize;
        let bloom_word = if class == 2 { 8usize } else { 4usize };
        let bucket_at = gnu_at
            .checked_add(16)
            .and_then(|at| at.checked_add(bloom_size.checked_mul(bloom_word)?))
            .ok_or_else(|| malformed("GNU hash bloom filter overflows"))?;
        let mut last_bucket = 0usize;
        for bucket in 0..nbuckets {
            let value = u32_at(bucket_at + bucket * 4)? as usize;
            last_bucket = last_bucket.max(value);
        }
        if last_bucket < symoffset {
            symoffset
        } else {
            let chains_at = bucket_at
                .checked_add(nbuckets * 4)
                .ok_or_else(|| malformed("GNU hash buckets overflow"))?;
            let mut symbol = last_bucket;
            loop {
                let chain = symbol - symoffset;
                let offset = chains_at
                    .checked_add(
                        chain
                            .checked_mul(4)
                            .ok_or_else(|| malformed("GNU hash chain overflows"))?,
                    )
                    .ok_or_else(|| malformed("GNU hash chain overflows"))?;
                if u32_at(offset)? & 1 != 0 {
                    break symbol + 1;
                }
                symbol = symbol
                    .checked_add(1)
                    .ok_or_else(|| malformed("GNU hash chain overflows"))?;
            }
        }
    } else {
        return Err(malformed(
            "no DT_HASH or DT_GNU_HASH to bound the symbol table",
        ));
    };
    let mut symbols = Vec::new();
    for index in 1..count {
        let at = symtab_at
            .checked_add(
                index
                    .checked_mul(syment)
                    .ok_or_else(|| malformed("symbol table overflows"))?,
            )
            .ok_or_else(|| malformed("symbol table overflows"))?;
        let name_offset = u32_at(at)? as usize;
        let info = *data
            .get(at + if class == 1 { 12 } else { 4 })
            .ok_or_else(|| malformed("symbol entry lies outside the image"))?;
        let shndx = u16_at(at + if class == 1 { 14 } else { 6 })?;
        let (value, size) = if class == 1 {
            (u64::from(u32_at(at + 4)?), u64::from(u32_at(at + 8)?))
        } else {
            (u64_at(at + 8)?, u64_at(at + 16)?)
        };
        // mutate: M4 (undefined and special-section symbols are returned too).
        if shndx == 0 || shndx >= 0xff00 {
            continue;
        }
        let name_start = strtab_at
            .checked_add(name_offset)
            .filter(|start| *start < strtab_end)
            .ok_or_else(|| malformed("symbol name lies outside the string table"))?;
        let rest = &data[name_start..strtab_end];
        let nul = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| malformed("unterminated symbol name"))?;
        if nul == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&rest[..nul]).into_owned();
        // mutate: M2 (the symbol value is used without subtracting the image's lowest vaddr).
        let offset = value
            .checked_sub(lowest_vaddr)
            .ok_or_else(|| malformed("symbol value lies below the image"))?;
        if offset >= data.len() as u64 {
            return Err(malformed("symbol lies outside the image"));
        }
        // mutate: M1 (the symbol address is not rebased into the process).
        let address = base
            .checked_add(offset)
            .ok_or_else(|| malformed("symbol address overflows"))?;
        // mutate: M6 (every defined symbol is reported as a function).
        let is_function = (info & 0xf) == 2;
        symbols.push(VdsoSymbol {
            name,
            address,
            size,
            is_function,
        });
    }
    // mutate: M5 (symbols are returned in descending name order).
    symbols.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.address.cmp(&b.address))
            .then(a.size.cmp(&b.size))
    });
    Ok(symbols)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(image: &mut [u8], at: usize, value: u16) {
        image[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(image: &mut [u8], at: usize, value: u32) {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(image: &mut [u8], at: usize, value: u64) {
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// 一张最小 ELF64 vDSO 镜像：没有节头，PT_LOAD vaddr 非 0；dynsym 含函数、
    /// 别名、未定义、ABS 与一个对象符号。`gnu_hash` 为真时用 DT_GNU_HASH 而不是
    /// DT_HASH 定界。
    fn synthetic_vdso(lowest_vaddr: u64, gnu_hash: bool) -> Vec<u8> {
        const DYN_OFF: usize = 0x100;
        const DYN_ENTRIES: usize = 6;
        const SYM_OFF: usize = 0x160;
        const SYM_COUNT: usize = 6;
        const STR_OFF: usize = SYM_OFF + SYM_COUNT * 24;
        let mut strings = vec![0u8];
        let mut add_name = |name: &str| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            offset
        };
        let clock_name = add_name("clock_gettime");
        let vdso_clock_name = add_name("__vdso_clock_gettime");
        let undef_name = add_name("undefined_fn");
        let abs_name = add_name("LINUX_2.6");
        let data_name = add_name("data_blob");
        let table_off = (STR_OFF + strings.len() + 3) & !3;
        let table_len = if gnu_hash {
            16 + 8 + 4 + 5 * 4
        } else {
            8 + 4 + SYM_COUNT * 4
        };
        let total = table_off + table_len;
        let mut image = vec![0u8; total];
        image[..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        put_u16(&mut image, 0x10, 3);
        put_u16(&mut image, 0x12, 62);
        put_u32(&mut image, 0x14, 1);
        put_u64(&mut image, 0x20, 0x40);
        put_u16(&mut image, 0x34, 0x40);
        put_u16(&mut image, 0x36, 56);
        put_u16(&mut image, 0x38, 2);
        let load = 0x40;
        put_u32(&mut image, load, 1);
        put_u32(&mut image, load + 4, 5);
        put_u64(&mut image, load + 16, lowest_vaddr);
        put_u64(&mut image, load + 32, total as u64);
        put_u64(&mut image, load + 40, total as u64);
        put_u64(&mut image, load + 48, 0x1000);
        let dyn_phdr = load + 56;
        put_u32(&mut image, dyn_phdr, 2);
        put_u32(&mut image, dyn_phdr + 4, 6);
        put_u64(&mut image, dyn_phdr + 8, DYN_OFF as u64);
        put_u64(&mut image, dyn_phdr + 16, lowest_vaddr + DYN_OFF as u64);
        put_u64(&mut image, dyn_phdr + 32, (DYN_ENTRIES * 16) as u64);
        put_u64(&mut image, dyn_phdr + 40, (DYN_ENTRIES * 16) as u64);
        let hash_tag = if gnu_hash { 0x6fff_fef5u64 } else { 4 };
        let tags = [
            (hash_tag, lowest_vaddr + table_off as u64),
            (5, lowest_vaddr + STR_OFF as u64),
            (6, lowest_vaddr + SYM_OFF as u64),
            (0xa, strings.len() as u64),
            (0xb, 24),
            (0, 0),
        ];
        for (index, (tag, value)) in tags.iter().enumerate() {
            let at = DYN_OFF + index * 16;
            put_u64(&mut image, at, *tag);
            put_u64(&mut image, at + 8, *value);
        }
        let mut add_symbol =
            |index: usize, name: u32, info: u8, shndx: u16, value: u64, size: u64| {
                let at = SYM_OFF + index * 24;
                put_u32(&mut image, at, name);
                image[at + 4] = info;
                put_u16(&mut image, at + 6, shndx);
                put_u64(&mut image, at + 8, value);
                put_u64(&mut image, at + 16, size);
            };
        add_symbol(1, clock_name, 0x12, 1, lowest_vaddr + 0x80, 16);
        add_symbol(2, vdso_clock_name, 0x12, 1, lowest_vaddr + 0x80, 16);
        add_symbol(3, undef_name, 0x12, 0, 0, 0);
        add_symbol(4, abs_name, 0x10, 0xfff1, 0, 0);
        add_symbol(5, data_name, 0x11, 1, lowest_vaddr + 0xc0, 8);
        image[STR_OFF..STR_OFF + strings.len()].copy_from_slice(&strings);
        if gnu_hash {
            put_u32(&mut image, table_off, 1);
            put_u32(&mut image, table_off + 4, 1);
            put_u32(&mut image, table_off + 8, 1);
            put_u32(&mut image, table_off + 12, 0);
            put_u32(&mut image, table_off + 16 + 8, 5);
            let chains = table_off + 16 + 8 + 4;
            put_u32(&mut image, chains + 4 * 4, 1);
        } else {
            put_u32(&mut image, table_off, 1);
            put_u32(&mut image, table_off + 4, SYM_COUNT as u32);
        }
        image
    }

    /// 解析按程序头 + PT_DYNAMIC 走（没有节头也能读）：符号数由 DT_HASH 的
    /// nchain（或 DT_GNU_HASH 的链尾）定界，SHN_UNDEF / SHN_ABS 不返回，地址按
    /// 最低 vaddr 与运行时 base 归一，结果按名字升序。
    ///
    /// mutate: M1 (address not rebased) / M2 (lowest vaddr not subtracted) /
    /// M3 (count ignores DT_HASH nchain) / M4 (special symbols returned) /
    /// M5 (symbols sorted descending) / M6 (all symbols reported as functions) /
    /// M7 (GNU hash chain tail off by one).
    #[test]
    fn a_vdso_image_parses_for_both_hash_tables() {
        let base = 0x7f00_1000_0000u64;
        let lowest = 0x4000u64;
        for gnu_hash in [false, true] {
            let image = synthetic_vdso(lowest, gnu_hash);
            let symbols = parse_image(&image, base).expect("parses");
            let names: Vec<&str> = symbols.iter().map(|symbol| symbol.name.as_str()).collect();
            assert_eq!(
                names,
                vec!["__vdso_clock_gettime", "clock_gettime", "data_blob"]
            );
            for (index, symbol) in symbols.iter().enumerate() {
                if index < 2 {
                    assert_eq!(symbol.address, base + 0x80, "{symbol:?}");
                    assert_eq!(symbol.size, 16);
                    assert!(symbol.is_function);
                } else {
                    assert_eq!(symbol.address, base + 0xc0);
                    assert_eq!(symbol.size, 8);
                    assert!(!symbol.is_function);
                }
            }
        }
    }

    /// 不是 ELF、截断、或没有 PT_DYNAMIC 的字节按名报错，不猜。
    #[test]
    fn a_malformed_vdso_is_refused() {
        assert!(parse_image(b"not an elf", 0x1000).is_err());
        let image = synthetic_vdso(0, false);
        assert!(parse_image(&image[..0x30], 0x1000).is_err());
        let mut no_dynamic = synthetic_vdso(0, false);
        put_u32(&mut no_dynamic, 0x40 + 56, 0);
        assert!(parse_image(&no_dynamic, 0x1000).is_err());
    }

    /// 运行中进程的 [vdso] 解析出四只时间函数，地址落在映射内、大小非零，
    /// 同一进程连读两次结果相同。
    #[test]
    fn the_running_vdso_exports_its_time_functions() {
        let process = TargetProcess::open(std::process::id() as i32).expect("open self");
        let image = vdso_symbols(&process)
            .expect("probe [vdso]")
            .expect("[vdso] is mapped");
        assert!(image.base < image.end);
        for name in [
            "__vdso_clock_gettime",
            "__vdso_gettimeofday",
            "__vdso_time",
            "__vdso_clock_getres",
        ] {
            let symbol = image
                .symbols
                .iter()
                .find(|symbol| symbol.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert!(symbol.is_function, "{name}: {symbol:?}");
            assert!(symbol.size > 0, "{name}: {symbol:?}");
            assert!(
                symbol.address >= image.base
                    && symbol.address.saturating_add(symbol.size) <= image.end,
                "{name}: {symbol:?} vs {:#x}-{:#x}",
                image.base,
                image.end
            );
        }
        let again = vdso_symbols(&process)
            .expect("probe again")
            .expect("[vdso] mapped");
        assert_eq!(image, again);
    }

    fn which_python() -> Option<String> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("python3"))
                .find(|candidate| candidate.is_file())
                .map(|path| path.to_string_lossy().into_owned())
        })
    }

    /// 目标 GOT 槽解析出的 vDSO 地址与解析出的符号地址逐位一致。
    #[test]
    fn a_resolved_vdso_time_slot_matches_the_parsed_symbol() {
        let Some(python) = which_python() else {
            eprintln!("skip: no python to drive a vDSO-using target");
            return;
        };
        let child = crate::test_support::Spawned::new(
            &python,
            &["-c", "import time; time.time(); time.sleep(60)"],
        );
        let process = TargetProcess::open(child.pid()).expect("open python");
        let probe = crate::time_probe::time_probe(&process, &["time"]).expect("probe");
        let time = probe
            .apis
            .iter()
            .find(|api| api.name == "time")
            .expect("python imports time");
        assert_eq!(time.where_, "vdso", "{time:?}");
        let image = vdso_symbols(&process)
            .expect("probe [vdso]")
            .expect("[vdso] is mapped");
        let symbol = image
            .symbols
            .iter()
            .find(|symbol| symbol.name == "__vdso_time")
            .expect("__vdso_time");
        assert_eq!(symbol.address, time.value);
    }
}
