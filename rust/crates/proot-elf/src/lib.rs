//! Minimal ELF parser used by the Rust Proot loader. Reads class, machine,
//! entry point, program headers, PT_INTERP, PT_DYNAMIC entries, PIE status and
//! the load bias needed by the relocation step.

use std::collections::BTreeMap;

const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;

/// Dynamic tags the loader recognises. Relocation-processing tags are used by
/// `proot-loader`; the rest are parsed and exposed but not acted on.
pub const DT_NULL: u64 = 0;
pub const DT_NEEDED: u64 = 1;
pub const DT_HASH: u64 = 4;
pub const DT_STRTAB: u64 = 5;
pub const DT_SYMTAB: u64 = 6;
pub const DT_RELA: u64 = 7;
pub const DT_RELASZ: u64 = 8;
pub const DT_RELAENT: u64 = 9;
pub const DT_STRSZ: u64 = 10;
pub const DT_SYMENT: u64 = 11;
pub const DT_REL: u64 = 17;
pub const DT_RELSZ: u64 = 18;
pub const DT_RELENT: u64 = 19;
pub const DT_PLTREL: u64 = 20;
pub const DT_PLTRELSZ: u64 = 2;
pub const DT_JMPREL: u64 = 23;
pub const DT_RPATH: u64 = 15;
pub const DT_RUNPATH: u64 = 29;
pub const DT_GNU_HASH: u64 = 0x6fff_eff5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    BadMagic,
    UnsupportedClass,
    UnsupportedEncoding,
    BadProgramHeader,
    /// PT_DYNAMIC or a relocation table is malformed.
    BadDynamic,
    /// Relocations were requested for an architecture other than AArch64.
    UnsupportedMachine,
    /// A relocation type that cannot be applied without symbol resolution.
    UnsupportedRelocation(u32),
    /// DT_JMPREL is present but cannot be read (no usable DT_PLTREL).
    UnsupportedPltRelocations,
    /// No DT_HASH/DT_GNU_HASH table is present, or the table cannot be read,
    /// so the number of dynamic symbols is unknown.
    UnsupportedHashFormat,
    /// A relocation needs a symbol that is not defined in the loaded set.
    /// Carries the symbol name.
    UnsupportedSymbol(String),
    /// A DT_NEEDED name was not found in any RPATH/RUNPATH entry or caller-supplied search directory.
    MissingNeeded(String),
    /// A DT_NEEDED name is already on the current load path (cycle).
    NeededCycle(String),
    /// The DT_NEEDED tree is deeper than the loader's limit. Carries the depth.
    NeededDepthLimit(usize),
    /// A dependency is not ET_DYN and therefore cannot be placed at a chosen
    /// guest base. Carries its ELF type.
    UnsupportedDependencyType(u16),
    /// Guest address arithmetic overflowed.
    Overflow,
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ElfError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicEntry {
    pub tag: u64,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class: u8,
    pub machine: u16,
    pub elf_type: u16,
    pub entry: u64,
    pub phoff: u64,
    pub phentsize: u16,
    pub phnum: u16,
    pub program_headers: Vec<ProgramHeader>,
    /// Entries of the first PT_DYNAMIC segment, up to DT_NULL.
    pub dynamic: Vec<DynamicEntry>,
}

impl ElfInfo {
    /// Returns the PT_INTERP byte range in the original file.
    pub fn interp_range(&self) -> Option<(u64, u64)> {
        self.program_headers
            .iter()
            .find(|header| header.kind == PT_INTERP)
            .map(|header| (header.offset, header.filesz))
    }

    pub fn is_pie(&self) -> bool {
        self.elf_type == ET_DYN
    }

    pub fn load_segments(&self) -> Vec<ProgramHeader> {
        self.program_headers
            .iter()
            .filter(|header| header.kind == PT_LOAD)
            .copied()
            .collect()
    }

    pub fn has_dynamic(&self) -> bool {
        self.program_headers.iter().any(|h| h.kind == PT_DYNAMIC)
    }

    /// Highest virtual address covered by a PT_LOAD segment.
    pub fn max_vaddr(&self) -> u64 {
        self.load_segments()
            .iter()
            .map(|h| h.vaddr.saturating_add(h.memsz))
            .max()
            .unwrap_or(0)
    }

    /// Lowest link-time virtual address of a PT_LOAD segment.
    pub fn min_vaddr(&self) -> Option<u64> {
        self.load_segments().iter().map(|h| h.vaddr).min()
    }

    /// Offset added to link-time virtual addresses when the image is injected
    /// at `base`. PT_LOAD vaddrs start at `min_vaddr()` and `load_segments`
    /// maps each one at `base + vaddr`, so every vaddr shifts by `base` for a
    /// PIE (ET_DYN); ET_EXEC images keep their link-time addresses.
    pub fn load_bias(&self, base: u64) -> u64 {
        if self.is_pie() { base } else { 0 }
    }

    pub fn dynamic_entries(&self) -> &[DynamicEntry] {
        &self.dynamic
    }

    /// Value of the first entry with `tag`, if present.
    pub fn dynamic_value(&self, tag: u64) -> Option<u64> {
        self.dynamic
            .iter()
            .find(|entry| entry.tag == tag)
            .map(|entry| entry.value)
    }

    /// String-table offsets of DT_NEEDED entries.
    pub fn needed(&self) -> impl Iterator<Item = u64> + '_ {
        self.dynamic
            .iter()
            .filter(|entry| entry.tag == DT_NEEDED)
            .map(|entry| entry.value)
    }
}

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Result<u16, ElfError> {
    let pair: [u8; 2] = bytes
        .get(offset..offset + 2)
        .ok_or(ElfError::TooShort)?
        .try_into()
        .map_err(|_| ElfError::TooShort)?;
    Ok(if little {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    })
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, ElfError> {
    let quad: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or(ElfError::TooShort)?
        .try_into()
        .map_err(|_| ElfError::TooShort)?;
    Ok(if little {
        u32::from_le_bytes(quad)
    } else {
        u32::from_be_bytes(quad)
    })
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Result<u64, ElfError> {
    let octet: [u8; 8] = bytes
        .get(offset..offset + 8)
        .ok_or(ElfError::TooShort)?
        .try_into()
        .map_err(|_| ElfError::TooShort)?;
    Ok(if little {
        u64::from_le_bytes(octet)
    } else {
        u64::from_be_bytes(octet)
    })
}

/// Reads the first PT_DYNAMIC segment. Elf32 entries are 8 bytes and Elf64
/// entries 16 bytes; DT_NULL terminates the table.
fn parse_dynamic(
    bytes: &[u8],
    class: u8,
    little: bool,
    headers: &[ProgramHeader],
) -> Result<Vec<DynamicEntry>, ElfError> {
    let Some(header) = headers.iter().find(|h| h.kind == PT_DYNAMIC) else {
        return Ok(Vec::new());
    };
    let stride = if class == 1 { 8usize } else { 16usize };
    if header.filesz % stride as u64 != 0 {
        return Err(ElfError::BadDynamic);
    }
    let start = usize::try_from(header.offset).map_err(|_| ElfError::BadDynamic)?;
    let count = usize::try_from(header.filesz / stride as u64).map_err(|_| ElfError::BadDynamic)?;
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let base = start
            .checked_add(index * stride)
            .ok_or(ElfError::BadDynamic)?;
        let (tag, value) = if class == 1 {
            (
                u64::from(read_u32(bytes, base, little)?),
                u64::from(read_u32(bytes, base + 4, little)?),
            )
        } else {
            (
                read_u64(bytes, base, little)?,
                read_u64(bytes, base + 8, little)?,
            )
        };
        if tag == DT_NULL {
            break;
        }
        entries.push(DynamicEntry { tag, value });
    }
    Ok(entries)
}

pub fn parse(bytes: &[u8]) -> Result<ElfInfo, ElfError> {
    if bytes.len() < 16 || !bytes.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return Err(ElfError::BadMagic);
    }
    let class = bytes[4];
    let little = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err(ElfError::UnsupportedEncoding),
    };
    let (elf_type, machine, entry, phoff, phentsize, phnum) = match class {
        1 => (
            read_u16(bytes, 16, little)?,
            read_u16(bytes, 18, little)?,
            u64::from(read_u32(bytes, 24, little)?),
            u64::from(read_u32(bytes, 28, little)?),
            read_u16(bytes, 42, little)?,
            read_u16(bytes, 44, little)?,
        ),
        2 => (
            read_u16(bytes, 16, little)?,
            read_u16(bytes, 18, little)?,
            read_u64(bytes, 24, little)?,
            read_u64(bytes, 32, little)?,
            read_u16(bytes, 54, little)?,
            read_u16(bytes, 56, little)?,
        ),
        _ => return Err(ElfError::UnsupportedClass),
    };

    let mut program_headers = Vec::with_capacity(phnum as usize);
    for index in 0..phnum as usize {
        let base = phoff as usize + index * phentsize as usize;
        let header = if class == 1 {
            // Elf32_Phdr: type, offset, vaddr, paddr, filesz, memsz, flags, align
            if read_u16(bytes, base, little)? == 0 {
                return Err(ElfError::BadProgramHeader);
            }
            ProgramHeader {
                kind: read_u32(bytes, base, little)?,
                offset: u64::from(read_u32(bytes, base + 4, little)?),
                vaddr: u64::from(read_u32(bytes, base + 8, little)?),
                filesz: u64::from(read_u32(bytes, base + 16, little)?),
                memsz: u64::from(read_u32(bytes, base + 20, little)?),
                flags: read_u32(bytes, base + 24, little)?,
            }
        } else {
            // Elf64_Phdr: type, flags, offset, vaddr, paddr, filesz, memsz, align
            let kind = read_u32(bytes, base, little)?;
            if kind == 0 {
                return Err(ElfError::BadProgramHeader);
            }
            ProgramHeader {
                kind,
                flags: read_u32(bytes, base + 4, little)?,
                offset: read_u64(bytes, base + 8, little)?,
                vaddr: read_u64(bytes, base + 16, little)?,
                filesz: read_u64(bytes, base + 32, little)?,
                memsz: read_u64(bytes, base + 40, little)?,
            }
        };
        program_headers.push(header);
    }

    let dynamic = parse_dynamic(bytes, class, little, &program_headers)?;

    Ok(ElfInfo {
        class,
        machine,
        elf_type,
        entry,
        phoff,
        phentsize,
        phnum,
        program_headers,
        dynamic,
    })
}

/// File offset of a link-time vaddr range inside a file-backed PT_LOAD.
pub fn vaddr_file_offset(
    image: &[u8],
    info: &ElfInfo,
    vaddr: u64,
    size: u64,
) -> Result<usize, ElfError> {
    for segment in info.load_segments() {
        let end = segment.vaddr.saturating_add(segment.filesz);
        if vaddr >= segment.vaddr && size <= end.saturating_sub(vaddr) {
            let start = segment
                .offset
                .checked_add(vaddr - segment.vaddr)
                .ok_or(ElfError::BadDynamic)?;
            let start = usize::try_from(start).map_err(|_| ElfError::BadDynamic)?;
            let length = usize::try_from(size).map_err(|_| ElfError::BadDynamic)?;
            if start
                .checked_add(length)
                .is_some_and(|end| end <= image.len())
            {
                return Ok(start);
            }
        }
    }
    Err(ElfError::BadDynamic)
}

/// One entry of `.dynsym`, with its link-time value if it is defined in a
/// normal section of the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicSymbol {
    pub name: String,
    pub value: Option<u64>,
}

/// Symbol table used by symbol-based relocations. Only symbols defined in the
/// image have values; undefined ones are kept by index so a relocation can
/// report their name instead of inventing an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicSymbols {
    symbols: Vec<DynamicSymbol>,
    defined_by_name: BTreeMap<String, u64>,
}

impl DynamicSymbols {
    /// Link-time value of a `.dynsym` index, if that symbol is defined here.
    pub fn value_at(&self, index: u32) -> Option<u64> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.symbols.get(index))
            .and_then(|symbol| symbol.value)
    }

    /// Name of a `.dynsym` index, including undefined symbols.
    pub fn name_at(&self, index: u32) -> Option<&str> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.symbols.get(index))
            .map(|symbol| symbol.name.as_str())
    }

    /// Name to link-time value for symbols defined in the image.
    pub fn defined_by_name(&self) -> &BTreeMap<String, u64> {
        &self.defined_by_name
    }
}

fn bad_hash<T>(_: T) -> ElfError {
    ElfError::UnsupportedHashFormat
}

/// Number of `.dynsym` entries according to DT_HASH (`nchain`) or DT_GNU_HASH
/// (highest bucket, then the end-of-chain bit). AArch64 dynamic tables are
/// little-endian.
fn symbol_count(image: &[u8], info: &ElfInfo) -> Result<usize, ElfError> {
    if let Some(vaddr) = info.dynamic_value(DT_HASH) {
        let at = vaddr_file_offset(image, info, vaddr, 8).map_err(bad_hash)?;
        let nchain = read_u32(
            image,
            at.checked_add(4).ok_or(ElfError::UnsupportedHashFormat)?,
            true,
        )
        .map_err(bad_hash)?;
        return usize::try_from(nchain).map_err(bad_hash);
    }
    if let Some(vaddr) = info.dynamic_value(DT_GNU_HASH) {
        return gnu_hash_symbol_count(image, info, vaddr);
    }
    Err(ElfError::UnsupportedHashFormat)
}

fn gnu_hash_symbol_count(image: &[u8], info: &ElfInfo, vaddr: u64) -> Result<usize, ElfError> {
    let overflow = || ElfError::UnsupportedHashFormat;
    let at = vaddr_file_offset(image, info, vaddr, 16).map_err(bad_hash)?;
    let nbuckets = read_u32(image, at, true).map_err(bad_hash)?;
    let symoffset = read_u32(image, at + 4, true).map_err(bad_hash)?;
    let bloom_size = read_u32(image, at + 8, true).map_err(bad_hash)?;

    let bloom_bytes = u64::from(bloom_size).checked_mul(8).ok_or_else(overflow)?;
    let buckets_vaddr = vaddr
        .checked_add(16)
        .and_then(|value| value.checked_add(bloom_bytes))
        .ok_or_else(overflow)?;
    let buckets_size = u64::from(nbuckets).checked_mul(4).ok_or_else(overflow)?;
    let buckets_at =
        vaddr_file_offset(image, info, buckets_vaddr, buckets_size).map_err(bad_hash)?;

    let mut last = 0u32;
    for index in 0..nbuckets as usize {
        let word_at = buckets_at
            .checked_add(index.checked_mul(4).ok_or_else(overflow)?)
            .ok_or_else(overflow)?;
        last = last.max(read_u32(image, word_at, true).map_err(bad_hash)?);
    }
    if last == 0 {
        return usize::try_from(symoffset).map_err(bad_hash);
    }
    if last < symoffset {
        return Err(overflow());
    }

    let chain_vaddr = buckets_vaddr
        .checked_add(buckets_size)
        .ok_or_else(overflow)?;
    let mut index = usize::try_from(last - symoffset).map_err(bad_hash)?;
    while index <= image.len() / 4 {
        let delta = u64::try_from(index)
            .map_err(bad_hash)?
            .checked_mul(4)
            .ok_or_else(overflow)?;
        let word_vaddr = chain_vaddr.checked_add(delta).ok_or_else(overflow)?;
        let word_at = vaddr_file_offset(image, info, word_vaddr, 4).map_err(bad_hash)?;
        if read_u32(image, word_at, true).map_err(bad_hash)? & 1 != 0 {
            return usize::try_from(symoffset)
                .map_err(bad_hash)?
                .checked_add(index)
                .and_then(|value| value.checked_add(1))
                .ok_or_else(overflow);
        }
        index += 1;
    }
    Err(overflow())
}

/// File range of DT_STRTAB, as declared by DT_STRSZ (or the rest of the file
/// when DT_STRSZ is absent).
fn string_table_range(image: &[u8], info: &ElfInfo) -> Result<(usize, usize), ElfError> {
    let strtab = info.dynamic_value(DT_STRTAB).ok_or(ElfError::BadDynamic)?;
    let strsz = info.dynamic_value(DT_STRSZ).unwrap_or(0);
    let start = vaddr_file_offset(image, info, strtab, strsz.max(1))?;
    let end = usize::try_from(strsz)
        .ok()
        .and_then(|size| start.checked_add(size))
        .unwrap_or(image.len());
    Ok((start, end))
}

fn string_at(image: &[u8], start: usize, end: usize, offset: u32) -> Result<String, ElfError> {
    let at = start
        .checked_add(usize::try_from(offset).map_err(|_| ElfError::BadDynamic)?)
        .ok_or(ElfError::BadDynamic)?;
    if at >= end || at >= image.len() {
        return Err(ElfError::BadDynamic);
    }
    let tail = &image[at..end.min(image.len())];
    let length = tail
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(tail.len());
    Ok(String::from_utf8_lossy(&tail[..length]).into_owned())
}

/// Reads `.dynsym`/`.dynstr` for an ELF64 AArch64 image. DT_SYMENT defaults to
/// 24; DT_STRSZ is optional. Symbol count comes from DT_HASH or DT_GNU_HASH,
/// which must be present and parseable for symbol-based relocation to work.
pub fn dynamic_symbols(image: &[u8], info: &ElfInfo) -> Result<DynamicSymbols, ElfError> {
    let symtab = info.dynamic_value(DT_SYMTAB).ok_or(ElfError::BadDynamic)?;
    let syment = info.dynamic_value(DT_SYMENT).unwrap_or(24);
    if syment < 24 {
        return Err(ElfError::BadDynamic);
    }
    let count = symbol_count(image, info)?;
    if count > image.len() / 24 {
        return Err(ElfError::BadDynamic);
    }
    let (strtab_at, str_end) = string_table_range(image, info)?;

    let mut symbols = Vec::with_capacity(count);
    let mut defined_by_name = BTreeMap::new();
    for index in 0..count {
        let offset = u64::try_from(index)
            .map_err(|_| ElfError::BadDynamic)?
            .checked_mul(syment)
            .and_then(|delta| symtab.checked_add(delta))
            .ok_or(ElfError::BadDynamic)?;
        let at = vaddr_file_offset(image, info, offset, 24)?;
        let st_name = read_u32(image, at, true)?;
        let st_shndx = read_u16(image, at + 6, true)?;
        let st_value = read_u64(image, at + 8, true)?;
        let name = string_at(image, strtab_at, str_end, st_name)?;
        // SHN_ABS/COMMON/XINDEX values are not image-relative, so biasing
        // them would invent an address; treat them like undefined symbols.
        let value = ((1..0xff00).contains(&st_shndx)).then_some(st_value);
        if let Some(value) = value {
            defined_by_name.insert(name.clone(), value);
        }
        symbols.push(DynamicSymbol { name, value });
    }
    Ok(DynamicSymbols {
        symbols,
        defined_by_name,
    })
}

/// Names referenced by DT_NEEDED, read from DT_STRTAB. Offsets that fall
/// outside the string table are an error, never a guessed name.
pub fn needed_names(image: &[u8], info: &ElfInfo) -> Result<Vec<String>, ElfError> {
    if info.needed().next().is_none() {
        return Ok(Vec::new());
    }
    let (strtab_at, str_end) = string_table_range(image, info)?;
    info.needed()
        .map(|offset| {
            let offset = u32::try_from(offset).map_err(|_| ElfError::BadDynamic)?;
            string_at(image, strtab_at, str_end, offset)
        })
        .collect()
}

/// Reads the first string referenced by a dynamic tag such as DT_RPATH or
/// DT_RUNPATH from DT_STRTAB. Returns `None` when the tag is absent; an offset
/// outside the string table is an error, never a guessed name.
pub fn dynamic_string(image: &[u8], info: &ElfInfo, tag: u64) -> Result<Option<String>, ElfError> {
    let Some(offset) = info.dynamic_value(tag) else {
        return Ok(None);
    };
    let (strtab_at, str_end) = string_table_range(image, info)?;
    let offset = u32::try_from(offset).map_err(|_| ElfError::BadDynamic)?;
    Ok(Some(string_at(image, strtab_at, str_end, offset)?))
}

/// Returns the PT_INTERP string from the original file bytes.
pub fn interpreter_string(bytes: &[u8], info: &ElfInfo) -> Option<String> {
    let (offset, length) = info.interp_range()?;
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    let raw = bytes.get(start..end)?;
    let trimmed = raw.split(|b| *b == 0).next()?;
    String::from_utf8(trimmed.to_vec()).ok()
}

/// Groups load segments by page-aligned virtual address, which is what the
/// loader maps when starting a tracee.
pub fn load_groups(info: &ElfInfo, page_size: u64) -> BTreeMap<u64, u64> {
    let mut groups: BTreeMap<u64, u64> = BTreeMap::new();
    for segment in info.load_segments() {
        let start = segment.vaddr / page_size * page_size;
        let end = (segment.vaddr + segment.memsz).div_ceil(page_size) * page_size;
        groups
            .entry(start)
            .and_modify(|v| *v = (*v).max(end))
            .or_insert(end);
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf64(machine: u16, elf_type: u16, entry: u64, headers: &[ProgramHeader]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64 + 56 * headers.len() + 11];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2; // ELF64
        bytes[5] = 1; // little endian
        bytes[6] = 1; // version
        bytes[16..18].copy_from_slice(&elf_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        bytes[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for (index, header) in headers.iter().enumerate() {
            let base = 64 + index * 56;
            bytes[base..base + 4].copy_from_slice(&header.kind.to_le_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&header.flags.to_le_bytes());
            bytes[base + 8..base + 16].copy_from_slice(&header.offset.to_le_bytes());
            bytes[base + 16..base + 24].copy_from_slice(&header.vaddr.to_le_bytes());
            bytes[base + 32..base + 40].copy_from_slice(&header.filesz.to_le_bytes());
            bytes[base + 40..base + 48].copy_from_slice(&header.memsz.to_le_bytes());
        }
        bytes[64 + 56 * headers.len()..][..11].copy_from_slice(b"/lib/ld.so\0");
        bytes
    }

    #[test]
    fn parses_elf64_aarch64_with_interpreter() {
        let headers = [
            ProgramHeader {
                kind: PT_INTERP,
                offset: 64 + 56 * 2,
                vaddr: 0,
                filesz: 11,
                memsz: 11,
                flags: 4,
            },
            ProgramHeader {
                kind: PT_LOAD,
                offset: 0,
                vaddr: 0x400000,
                filesz: 0x1000,
                memsz: 0x2000,
                flags: 5,
            },
        ];
        let bytes = elf64(183, ET_DYN, 0x401000, &headers);
        let info = parse(&bytes).expect("parse");
        assert_eq!(info.machine, 183);
        assert_eq!(info.entry, 0x401000);
        assert!(info.is_pie());
        assert_eq!(
            interpreter_string(&bytes, &info).as_deref(),
            Some("/lib/ld.so")
        );
        assert_eq!(info.max_vaddr(), 0x402000);
        assert_eq!(load_groups(&info, 0x1000).len(), 1);
    }

    #[test]
    fn parses_elf32_arm() {
        let mut bytes = vec![0u8; 52 + 32];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
        bytes[24..28].copy_from_slice(&0x8000u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&1u16.to_le_bytes());
        let base = 52;
        bytes[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[base + 4..base + 8].copy_from_slice(&0u32.to_le_bytes());
        bytes[base + 8..base + 12].copy_from_slice(&0x8000u32.to_le_bytes());
        bytes[base + 16..base + 20].copy_from_slice(&32u32.to_le_bytes());
        bytes[base + 20..base + 24].copy_from_slice(&32u32.to_le_bytes());
        let info = parse(&bytes).expect("parse");
        assert_eq!(info.class, 1);
        assert_eq!(info.entry, 0x8000);
        assert!(!info.is_pie());
        assert_eq!(info.load_segments().len(), 1);
    }

    #[test]
    fn rejects_bad_inputs() {
        assert_eq!(parse(b"not elf"), Err(ElfError::BadMagic));
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 9;
        bytes[5] = 1;
        assert_eq!(parse(&bytes), Err(ElfError::UnsupportedClass));
    }

    /// ELF64 AArch64 image with one PT_LOAD and one PT_DYNAMIC. The dynamic
    /// table starts at file offset 176 and its entries use link-time vaddrs.
    fn elf64_dynamic(entries: &[(u64, u64)], elf_type: u16) -> Vec<u8> {
        let dyn_offset = 64 + 2 * 56;
        let image_size = (dyn_offset + (entries.len() + 1) * 16) as u64;
        let mut bytes = vec![0u8; image_size as usize];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&elf_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        let load = 64;
        bytes[load..load + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[load + 8..load + 16].copy_from_slice(&0u64.to_le_bytes());
        bytes[load + 16..load + 24].copy_from_slice(&0x1_0000u64.to_le_bytes());
        bytes[load + 32..load + 40].copy_from_slice(&image_size.to_le_bytes());
        bytes[load + 40..load + 48].copy_from_slice(&image_size.to_le_bytes());
        let dynamic = load + 56;
        bytes[dynamic..dynamic + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        bytes[dynamic + 8..dynamic + 16].copy_from_slice(&(dyn_offset as u64).to_le_bytes());
        bytes[dynamic + 16..dynamic + 24]
            .copy_from_slice(&(0x1_0000 + dyn_offset as u64).to_le_bytes());
        bytes[dynamic + 32..dynamic + 40]
            .copy_from_slice(&((entries.len() as u64 + 1) * 16).to_le_bytes());
        for (index, (tag, value)) in entries.iter().enumerate() {
            let base = dyn_offset + index * 16;
            bytes[base..base + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[base + 8..base + 16].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn parses_dynamic_entries_and_load_bias() {
        let entries = [
            (DT_NEEDED, 1),
            (DT_HASH, 0x1_0100),
            (DT_STRTAB, 0x1_0200),
            (DT_SYMTAB, 0x1_0300),
            (DT_RELA, 0x1_0400),
            (DT_RELASZ, 72),
            (DT_RELAENT, 24),
            (DT_STRSZ, 32),
            (DT_SYMENT, 24),
            (DT_REL, 0x1_0500),
            (DT_RELSZ, 16),
            (DT_RELENT, 16),
            (DT_PLTREL, DT_RELA),
            (DT_JMPREL, 0),
            (DT_GNU_HASH, 0x1_0600),
        ];
        let info = parse(&elf64_dynamic(&entries, ET_DYN)).expect("parse pie");
        assert_eq!(info.dynamic_entries().len(), entries.len());
        assert_eq!(info.dynamic_value(DT_RELA), Some(0x1_0400));
        assert_eq!(info.dynamic_value(DT_RELASZ), Some(72));
        assert_eq!(info.dynamic_value(DT_RELAENT), Some(24));
        assert_eq!(info.dynamic_value(DT_REL), Some(0x1_0500));
        assert_eq!(info.dynamic_value(DT_RELSZ), Some(16));
        assert_eq!(info.dynamic_value(DT_RELENT), Some(16));
        assert_eq!(info.dynamic_value(DT_JMPREL), Some(0));
        assert_eq!(info.dynamic_value(DT_GNU_HASH), Some(0x1_0600));
        assert_eq!(info.needed().collect::<Vec<_>>(), vec![1]);
        assert_eq!(info.min_vaddr(), Some(0x1_0000));
        assert_eq!(info.load_bias(0x400_0000), 0x400_0000);

        let exec = parse(&elf64_dynamic(&entries, 2)).expect("parse exec");
        assert_eq!(exec.load_bias(0x400_0000), 0);
    }

    #[test]
    fn reads_needed_names_from_string_table() {
        let mut image = elf64_dynamic(
            &[
                (DT_NEEDED, 1),
                (DT_NEEDED, 9),
                (DT_STRTAB, 0x1_0600),
                (DT_STRSZ, 17),
            ],
            ET_DYN,
        );
        image.resize(0x800, 0);
        image[64 + 32..64 + 40].copy_from_slice(&0x800u64.to_le_bytes());
        image[64 + 40..64 + 48].copy_from_slice(&0x800u64.to_le_bytes());
        image[0x600..0x611].copy_from_slice(b"\0liba.so\0libb.so\0");

        let info = parse(&image).expect("parse");
        assert_eq!(
            needed_names(&image, &info).expect("names"),
            vec!["liba.so", "libb.so"]
        );

        let no_needed = elf64_dynamic(&[(DT_STRTAB, 0x1_0600)], ET_DYN);
        let info = parse(&no_needed).expect("parse");
        assert!(needed_names(&no_needed, &info).expect("names").is_empty());
    }

    #[test]
    fn reads_rpath_and_runpath_from_string_table() {
        let mut image = elf64_dynamic(
            &[
                (DT_RPATH, 1),
                (DT_RUNPATH, 8),
                (DT_STRTAB, 0x1_0600),
                (DT_STRSZ, 15),
            ],
            ET_DYN,
        );
        image.resize(0x800, 0);
        image[64 + 32..64 + 40].copy_from_slice(&0x800u64.to_le_bytes());
        image[64 + 40..64 + 48].copy_from_slice(&0x800u64.to_le_bytes());
        image[0x600..0x60f].copy_from_slice(b"\0/lib/a\0/lib/b\0");

        let info = parse(&image).expect("parse");
        assert_eq!(
            dynamic_string(&image, &info, DT_RPATH)
                .expect("rpath")
                .as_deref(),
            Some("/lib/a")
        );
        assert_eq!(
            dynamic_string(&image, &info, DT_RUNPATH)
                .expect("runpath")
                .as_deref(),
            Some("/lib/b")
        );
        assert_eq!(
            dynamic_string(&image, &info, DT_NEEDED).expect("absent"),
            None
        );
    }

    #[test]
    fn parses_elf32_dynamic_entries() {
        let mut bytes = vec![0u8; 52 + 2 * 32 + 3 * 8];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
        bytes[28..32].copy_from_slice(&52u32.to_le_bytes());
        bytes[42..44].copy_from_slice(&32u16.to_le_bytes());
        bytes[44..46].copy_from_slice(&2u16.to_le_bytes());
        let dynamic = 52 + 32;
        bytes[52..56].copy_from_slice(&PT_LOAD.to_le_bytes());
        bytes[52 + 8..52 + 12].copy_from_slice(&0u32.to_le_bytes());
        bytes[52 + 16..52 + 20].copy_from_slice(&0x8000u32.to_le_bytes());
        bytes[dynamic..dynamic + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        bytes[dynamic + 4..dynamic + 8].copy_from_slice(&116u32.to_le_bytes());
        bytes[dynamic + 8..dynamic + 12].copy_from_slice(&0x8000u32.to_le_bytes());
        bytes[dynamic + 16..dynamic + 20].copy_from_slice(&24u32.to_le_bytes());
        let table = 52 + 2 * 32;
        bytes[table..table + 4].copy_from_slice(&(DT_NEEDED as u32).to_le_bytes());
        bytes[table + 8..table + 12].copy_from_slice(&(DT_REL as u32).to_le_bytes());
        bytes[table + 12..table + 16].copy_from_slice(&0x8100u32.to_le_bytes());

        let info = parse(&bytes).expect("parse elf32 dynamic");
        assert_eq!(info.dynamic_entries().len(), 2);
        assert_eq!(info.dynamic_value(DT_REL), Some(0x8100));
    }

    #[test]
    fn rejects_dynamic_table_with_wrong_entry_size() {
        let mut bytes = elf64_dynamic(&[(DT_RELA, 0x1_0400)], ET_DYN);
        // Claim 17 bytes: not a multiple of the 16-byte Elf64_Dyn stride.
        let dynamic = 64 + 56;
        bytes[dynamic + 32..dynamic + 40].copy_from_slice(&17u64.to_le_bytes());
        assert_eq!(parse(&bytes), Err(ElfError::BadDynamic));
    }

    fn write_u32(image: &mut [u8], offset: usize, value: u32) {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Extends `elf64_dynamic` with `.dynsym`, `.dynstr` and one hash table.
    /// Symbol 0 stays the reserved null entry; the rest are `(name, st_shndx, value)`.
    fn elf64_symbolic(symbols: &[(&str, u16, u64)], hash: Option<u64>) -> Vec<u8> {
        let strsz = 1 + symbols
            .iter()
            .map(|(name, _, _)| name.len() as u64 + 1)
            .sum::<u64>();
        let hash_vaddr = if hash == Some(DT_GNU_HASH) {
            0x1_0780
        } else {
            0x1_0700
        };
        let mut entries = vec![
            (DT_SYMTAB, 0x1_0500),
            (DT_STRTAB, 0x1_0600),
            (DT_STRSZ, strsz),
            (DT_SYMENT, 24),
        ];
        if let Some(tag) = hash {
            entries.push((tag, hash_vaddr));
        }
        let mut image = elf64_dynamic(&entries, ET_DYN);
        image.resize(0x800, 0);
        image[64 + 32..64 + 40].copy_from_slice(&0x800u64.to_le_bytes());
        image[64 + 40..64 + 48].copy_from_slice(&0x800u64.to_le_bytes());

        image[0x600] = 0;
        let mut cursor = 0x601;
        let mut names = Vec::with_capacity(symbols.len());
        for (name, _, _) in symbols {
            names.push((cursor - 0x600) as u32);
            image[cursor..cursor + name.len() + 1]
                .copy_from_slice(&[name.as_bytes(), &[0]].concat());
            cursor += name.len() + 1;
        }
        for (index, (_, shndx, value)) in symbols.iter().enumerate() {
            let at = 0x500 + (index + 1) * 24;
            image[at..at + 4].copy_from_slice(&names[index].to_le_bytes());
            image[at + 6..at + 8].copy_from_slice(&shndx.to_le_bytes());
            image[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }
        match hash {
            Some(DT_HASH) => {
                write_u32(&mut image, 0x700, 1);
                write_u32(&mut image, 0x704, (symbols.len() + 1) as u32);
                write_u32(&mut image, 0x708, u32::from(!symbols.is_empty()));
            }
            Some(DT_GNU_HASH) => {
                write_u32(&mut image, 0x780, 1);
                write_u32(&mut image, 0x784, 1);
                write_u32(&mut image, 0x788, 1);
                write_u32(&mut image, 0x78c, 5);
                write_u32(&mut image, 0x798, u32::from(!symbols.is_empty()));
                for index in 0..symbols.len() {
                    write_u32(
                        &mut image,
                        0x79c + index * 4,
                        u32::from(index + 1 == symbols.len()),
                    );
                }
            }
            _ => {}
        }
        image
    }

    #[test]
    fn builds_defined_symbol_map_from_sysv_hash() {
        let image = elf64_symbolic(
            &[("local_fn", 1, 0x1_2340), ("external", 0, 0x9_9999)],
            Some(DT_HASH),
        );
        let info = parse(&image).expect("parse");
        let symbols = dynamic_symbols(&image, &info).expect("symbols");
        assert_eq!(symbols.value_at(1), Some(0x1_2340));
        assert_eq!(symbols.value_at(2), None);
        assert_eq!(symbols.name_at(2), Some("external"));
        assert_eq!(
            symbols.defined_by_name(),
            &BTreeMap::from([("local_fn".to_owned(), 0x1_2340)])
        );
    }

    #[test]
    fn builds_defined_symbol_map_from_gnu_hash() {
        let image = elf64_symbolic(&[("gnu_fn", 1, 0x4_5678)], Some(DT_GNU_HASH));
        let info = parse(&image).expect("parse");
        let symbols = dynamic_symbols(&image, &info).expect("symbols");
        assert_eq!(symbols.value_at(1), Some(0x4_5678));
        assert_eq!(symbols.defined_by_name().get("gnu_fn"), Some(&0x4_5678));
    }

    #[test]
    fn absolute_symbols_are_not_treated_as_image_relative() {
        let image = elf64_symbolic(&[("absolute", 0xfff1, 0x1234)], Some(DT_HASH));
        let info = parse(&image).expect("parse");
        let symbols = dynamic_symbols(&image, &info).expect("symbols");
        assert_eq!(symbols.value_at(1), None);
        assert!(symbols.defined_by_name().is_empty());
    }

    #[test]
    fn missing_hash_table_is_an_error() {
        let image = elf64_symbolic(&[("local_fn", 1, 0x1_2340)], None);
        let info = parse(&image).expect("parse");
        assert_eq!(
            dynamic_symbols(&image, &info),
            Err(ElfError::UnsupportedHashFormat)
        );
    }
}
