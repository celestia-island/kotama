//! Three PE data directories kotama reads for facts, not for loading:
//! the TLS callbacks (index 9), the base-relocation blocks (index 5) and
//! the debug directory entries (index 6).
//!
//! Why these three: a TLS callback runs **before the entry point**, so a
//! program can initialise - or hide - things there that a scan starting at
//! `entry_rva` never sees; the relocation blocks say which absolute pointers
//! the loader will fix up, which is where a file's zeros stand for real
//! pointers; and the debug directory is more than the CodeView record the
//! PDB identity is read from - its other entries say what else the linker
//! left behind. The header structs and the relocation-block walk are the
//! `object` crate's; nothing here reads a field offset by hand.

use crate::{BackingRange, Container, DataDirectory};

/// The TLS directory of a PE image, when it has one.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeTls {
    /// Where the directory itself starts.
    pub directory: DataDirectory,
    /// The callbacks, as RVAs, in the order the loader calls them.
    /// A null-terminated VA list minus the image base.
    pub callbacks: Vec<u64>,
}

/// The base-relocation table of a PE image, summarised per block.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeRelocBlock {
    /// The page the block fixes up (an RVA, page-aligned).
    pub page_rva: u64,
    /// How many entries the block holds, padding entries (`type 0`) excluded.
    pub entries: usize,
}

/// The base-relocation directory of a PE image.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeRelocs {
    /// Where the directory itself starts.
    pub directory: DataDirectory,
    /// The blocks, in file order.
    pub blocks: Vec<PeRelocBlock>,
}

/// One entry of the debug directory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeDebugEntry {
    /// The `IMAGE_DEBUG_TYPE_*` kind, as its number - open, not an enum.
    pub kind: u32,
    /// The entry's own size of data, in bytes.
    pub size: u32,
    /// The entry's `TimeDateStamp` (a Unix time, or 0 when the linker left none).
    pub time_date_stamp: u32,
    /// The data's RVA (`address_of_raw_data`); 0 when only the file pointer is set.
    pub rva: u32,
}

/// The kinds the debug directory can name, as the PE spec numbers them.
pub mod debug_kind {
    /// Unknown, ignored by every consumer.
    pub const UNKNOWN: u32 = 0;
    /// COFF debug information (symbol table line numbers).
    pub const COFF: u32 = 1;
    /// CodeView - the PDB record kotama's PDB identity is read from.
    pub const CODEVIEW: u32 = 2;
    /// Frame pointer omission data.
    pub const FPO: u32 = 3;
    /// Misc. - the NB10/legacy record, or a trailing string.
    pub const MISC: u32 = 4;
    /// The link time in the executable's own format.
    pub const EXCEPTION: u32 = 5;
    /// A copy of the fix-up table.
    pub const FIXUP: u32 = 6;
    /// The OMAP-to-source mapping.
    pub const OMAP_TO_SRC: u32 = 7;
    /// The OMAP-from-source mapping.
    pub const OMAP_FROM_SRC: u32 = 8;
    /// Borland-specific data.
    pub const BORLAND: u32 = 9;
    /// Reserved; a tenth kind a later spec may name.
    pub const RESERVED_10: u32 = 10;
    /// Extended DLL characteristics (a `u16` of flags).
    pub const DLLCHARACTERISTICS: u32 = 20;
}

/// The TLS directory (index 9) and its callbacks.
pub(crate) fn tls(data: &[u8], backing: &[BackingRange], container: Container) -> Option<PeTls> {
    let directory = crate::pe_data_directory(data, container, 9)?;
    let is64 = matches!(container, Container::Pe64);
    let header_len = if is64 { 40 } else { 24 };
    let header = read_backed(data, backing, directory.rva, header_len)?;
    let image_base = crate::pe_image_base(data);
    // `address_of_call_backs` is a VA: at +24 (PE32+) or +12 (PE32).
    let callbacks_va = if is64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(header.get(24..32)?);
        u64::from_le_bytes(raw)
    } else {
        // mutate: M4 (the PE32 TLS header read with PE32+ offsets)
        u64::from(u32::from_le_bytes(header.get(12..16)?.try_into().ok()?))
    };
    // mutate: M5 (a null callback pointer is followed instead of respected)
    if callbacks_va == 0 {
        return Some(PeTls {
            directory,
            callbacks: Vec::new(),
        });
    }
    let callbacks_rva = callbacks_va.checked_sub(image_base)?;
    let pointer_len = if is64 { 8 } else { 4 };
    let mut callbacks = Vec::new();
    // A null-terminated list; stop at the null, or at a page that is not
    // backed - a list that runs past its section is not walked further.
    for index in 0u64..1024 {
        // mutate: M1 (a TLS callback slot read one slot off)
        let at = callbacks_rva.checked_add(index.checked_mul(pointer_len as u64)?)?;
        let Some(slot) = read_backed(data, backing, at, pointer_len) else {
            break;
        };
        let va = if is64 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(slot);
            u64::from_le_bytes(raw)
        } else {
            u64::from(u32::from_le_bytes(slot.try_into().ok()?))
        };
        if va == 0 {
            break;
        }
        callbacks.push(va.checked_sub(image_base)?);
    }
    Some(PeTls {
        directory,
        callbacks,
    })
}

/// The base-relocation table (index 5), one block per page.
pub(crate) fn relocs(
    data: &[u8],
    backing: &[BackingRange],
    container: Container,
) -> Option<PeRelocs> {
    let directory = crate::pe_data_directory(data, container, 5)?;
    let table = read_backed(
        data,
        backing,
        directory.rva,
        usize::try_from(directory.size).ok()?,
    )?;
    let mut blocks = Vec::new();
    let mut walk = object::read::pe::RelocationBlockIterator::new(table);
    while let Ok(Some(block)) = walk.next() {
        let page_rva = u64::from(block.virtual_address());
        // Type 0 is padding: it occupies a slot and fixes nothing. `object`
        // already skips the all-zero slot, so on every fixture today this
        // filter changes nothing (a mutant that drops it is equivalent on
        // them); a type-0 entry with a non-zero offset - which the PE spec
        // does not forbid - would come through the iterator, so it stays.
        let entries = block.filter(|reloc| reloc.typ.0 != 0).count();
        blocks.push(PeRelocBlock { page_rva, entries });
    }
    Some(PeRelocs { directory, blocks })
}

/// The debug directory (index 6), every entry - not only the CodeView one.
pub(crate) fn debug(
    data: &[u8],
    backing: &[BackingRange],
    container: Container,
) -> Option<Vec<PeDebugEntry>> {
    const ENTRY: u64 = 28;
    let directory = crate::pe_data_directory(data, container, 6)?;
    let mut entries = Vec::new();
    for index in 0..(directory.size / ENTRY) {
        let rva = directory.rva.checked_add(index.checked_mul(ENTRY)?)?;
        let Some(raw) = read_backed(data, backing, rva, ENTRY as usize) else {
            continue;
        };
        let (entry, _rest): (&object::pe::ImageDebugDirectory, &[u8]) =
            object::from_bytes(raw).ok()?;
        let le = object::LittleEndian;
        // mutate: M3 (the debug directory keeps only CodeView)
        entries.push(PeDebugEntry {
            kind: entry.typ.get(le).0,
            size: entry.size_of_data.get(le),
            time_date_stamp: entry.time_date_stamp.get(le),
            rva: entry.address_of_raw_data.get(le),
        });
    }
    Some(entries)
}

/// Read `[rva, rva + len)` out of the file bytes through a backing range.
fn read_backed<'a>(
    data: &'a [u8],
    backing: &[BackingRange],
    rva: u64,
    len: usize,
) -> Option<&'a [u8]> {
    let range = backing
        .iter()
        .find(|range| range.contains(rva, len as u64))?;
    let start = range.offset + usize::try_from(rva - range.rva).ok()?;
    data.get(start..start + len)
}
