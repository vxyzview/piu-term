//! Loader data structures for starting a traced guest process. The stack
//! layout follows the Linux 64-bit ABI: argc, argv, envp, auxv, then strings.
//! `relocate` applies AArch64 RELATIVE, GLOB_DAT and JUMP_SLOT relocations to
//! an image injected at a guest base address. Symbol-based relocations are
//! resolved only against symbols defined in the image itself.
//!
//! `load_with_needed` additionally walks DT_NEEDED: it reads each object's
//! dependency names, finds them in that object's DT_RUNPATH/DT_RPATH entries
//! and then in caller-supplied host directories, places them at successive
//! guest bases and resolves symbols across the whole set (main image first).
//! Everything is still static: PLT entries are bound eagerly, no guest code is
//! run, and no host linker is involved.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proot_elf::{
    DT_GNU_HASH, DT_HASH, DT_JMPREL, DT_PLTREL, DT_PLTRELSZ, DT_REL, DT_RELA, DT_RELAENT,
    DT_RELASZ, DT_RELENT, DT_RELSZ, DT_RPATH, DT_RUNPATH, DynamicSymbols, ElfError,
};

pub const AT_NULL: u64 = 0;
pub const AT_ENTRY: u64 = 9;
pub const AT_PAGESZ: u64 = 6;

const EM_AARCH64: u16 = 183;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const RELA_ENTRY_SIZE: u64 = 24;
const REL_ENTRY_SIZE: u64 = 16;
/// Maximum DT_NEEDED recursion depth below the main image.
const MAX_NEEDED_DEPTH: usize = 16;
/// Guest page size used only to choose successive dependency base addresses;
/// the caller still owns the actual mappings.
const PLACEMENT_PAGE: u64 = 0x1000;

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Builds the initial guest stack image for `base` as the stack pointer.
pub fn build_stack(base: u64, argv: &[&str], envp: &[&str], auxv: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();

    // argc
    push_u64(&mut out, argv.len() as u64);

    // Reserve pointer slots: argv, NULL, envp, NULL, auxv pairs, AT_NULL pair.
    let argv_offset = out.len();
    for _ in 0..argv.len() {
        push_u64(&mut out, 0);
    }
    push_u64(&mut out, 0);
    let envp_offset = out.len();
    for _ in 0..envp.len() {
        push_u64(&mut out, 0);
    }
    push_u64(&mut out, 0);
    let auxv_offset = out.len();
    for _ in 0..auxv.len() {
        push_u64(&mut out, 0);
        push_u64(&mut out, 0);
    }
    push_u64(&mut out, AT_NULL);
    push_u64(&mut out, 0);

    // Strings at the end, NUL terminated; pointers are absolute guest addresses.
    for (index, value) in argv.iter().enumerate() {
        let address = base + out.len() as u64;
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        out[argv_offset + index * 8..argv_offset + index * 8 + 8]
            .copy_from_slice(&address.to_le_bytes());
    }
    for (index, value) in envp.iter().enumerate() {
        let address = base + out.len() as u64;
        out.extend_from_slice(value.as_bytes());
        out.push(0);
        out[envp_offset + index * 8..envp_offset + index * 8 + 8]
            .copy_from_slice(&address.to_le_bytes());
    }
    for (index, (tag, value)) in auxv.iter().enumerate() {
        let at = auxv_offset + index * 16;
        out[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    out
}

/// Flattens PT_LOAD segments into `(vaddr, bytes)` pairs ready for injection
/// into a tracee's address space at the guest base address.
pub fn load_segments(image: &[u8], base: u64) -> Vec<(u64, Vec<u8>)> {
    let info = match proot_elf::parse(image) {
        Ok(info) => info,
        Err(_) => return Vec::new(),
    };
    info.load_segments()
        .iter()
        .filter_map(|segment| {
            let start = usize::try_from(segment.offset).ok()?;
            let length = usize::try_from(segment.filesz).ok()?;
            let bytes = image.get(start..start + length)?.to_vec();
            Some((base + segment.vaddr, bytes))
        })
        .collect()
}

/// Index and intra-segment byte offset of a guest address, if it lies fully
/// inside one of the flattened segments.
fn segment_offset(
    segments: &[(u64, Vec<u8>)],
    address: u64,
    size: usize,
) -> Option<(usize, usize)> {
    segments
        .iter()
        .enumerate()
        .find_map(|(index, (start, bytes))| {
            let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
            (offset.checked_add(size)? <= bytes.len()).then_some((index, offset))
        })
}

/// Flattens PT_LOAD segments with all `relocate` patches applied in place,
/// ready for the guest-image writer to inject at `base`. Returns the same
/// `(guest address, bytes)` shape as `load_segments`, but the bytes are final.
///
/// Errors if a patch lands outside the file-backed bytes of any flattened
/// segment (e.g. a target in the zero-filled part past `p_filesz`). Symbol
/// resolution is limited to symbols defined in the image; DT_NEEDED loading
/// and lazy PLT binding remain unsupported, as in `relocate`.
pub fn relocated_segments(image: &[u8], base: u64) -> Result<Vec<(u64, Vec<u8>)>, ElfError> {
    apply_patches(image, base, relocate(image, base)?)
}

/// Writes precomputed `(guest address, bytes)` patches into flattened PT_LOAD
/// segments. Shared by `relocated_segments` and `load_with_needed`.
fn apply_patches(
    image: &[u8],
    base: u64,
    patches: Vec<(u64, Vec<u8>)>,
) -> Result<Vec<(u64, Vec<u8>)>, ElfError> {
    // relocate() ignores base for ET_EXEC, but load_segments() always adds it.
    let shift = base
        .checked_sub(proot_elf::parse(image)?.load_bias(base))
        .ok_or(ElfError::Overflow)?;
    let mut segments = load_segments(image, base);
    for (address, value) in patches {
        let address = address.checked_add(shift).ok_or(ElfError::Overflow)?;
        let Some((index, offset)) = segment_offset(&segments, address, value.len()) else {
            return Err(ElfError::BadDynamic);
        };
        segments[index].1[offset..offset + value.len()].copy_from_slice(&value);
    }
    Ok(segments)
}

fn read_word(image: &[u8], offset: usize) -> Result<u64, ElfError> {
    let end = offset.checked_add(8).ok_or(ElfError::BadDynamic)?;
    let word: [u8; 8] = image
        .get(offset..end)
        .ok_or(ElfError::BadDynamic)?
        .try_into()
        .map_err(|_| ElfError::BadDynamic)?;
    Ok(u64::from_le_bytes(word))
}

/// File offset of a link-time vaddr range inside a file-backed PT_LOAD.
fn file_offset(
    image: &[u8],
    info: &proot_elf::ElfInfo,
    vaddr: u64,
    size: u64,
) -> Result<usize, ElfError> {
    proot_elf::vaddr_file_offset(image, info, vaddr, size)
}

/// Whether a link-time vaddr range falls in mapped PT_LOAD memory (including
/// the zero-filled part past `filesz`).
fn in_load_memory(info: &proot_elf::ElfInfo, vaddr: u64, size: u64) -> bool {
    info.load_segments().iter().any(|segment| {
        vaddr >= segment.vaddr
            && size
                <= segment
                    .vaddr
                    .saturating_add(segment.memsz)
                    .saturating_sub(vaddr)
    })
}

struct RelocationState<'a> {
    image: &'a [u8],
    info: &'a proot_elf::ElfInfo,
    bias: u64,
    /// Parsed lazily: RELATIVE-only images do not need a hash table.
    symbols: Option<DynamicSymbols>,
    /// When present, symbol relocations resolve by name against this map of
    /// guest addresses. `None` keeps the original image-local behavior.
    global: Option<&'a BTreeMap<String, u64>>,
    patches: Vec<(u64, Vec<u8>)>,
}

fn apply_table(
    state: &mut RelocationState<'_>,
    table: u64,
    size: u64,
    stride: u64,
) -> Result<(), ElfError> {
    if stride == 0 || !size.is_multiple_of(stride) {
        return Err(ElfError::BadDynamic);
    }
    let start = file_offset(state.image, state.info, table, size)?;
    let step = usize::try_from(stride).map_err(|_| ElfError::BadDynamic)?;
    for index in 0..size / stride {
        let advance = usize::try_from(index)
            .map_err(|_| ElfError::BadDynamic)?
            .checked_mul(step)
            .ok_or(ElfError::BadDynamic)?;
        let entry = start.checked_add(advance).ok_or(ElfError::BadDynamic)?;
        let r_offset = read_word(state.image, entry)?;
        let r_info = read_word(
            state.image,
            entry.checked_add(8).ok_or(ElfError::BadDynamic)?,
        )?;
        let kind = (r_info & 0xffff_ffff) as u32;
        let sym_index = (r_info >> 32) as u32;
        if !in_load_memory(state.info, r_offset, 8) {
            return Err(ElfError::BadDynamic);
        }
        let value = match kind {
            R_AARCH64_RELATIVE => {
                if sym_index != 0 {
                    return Err(ElfError::BadDynamic);
                }
                let addend = if stride == RELA_ENTRY_SIZE {
                    read_word(
                        state.image,
                        entry.checked_add(16).ok_or(ElfError::BadDynamic)?,
                    )? as i64
                } else {
                    // REL keeps the addend in the word being relocated.
                    read_word(
                        state.image,
                        file_offset(state.image, state.info, r_offset, 8)?,
                    )? as i64
                };
                state.bias.wrapping_add(addend as u64)
            }
            R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                if state.symbols.is_none() {
                    state.symbols = Some(proot_elf::dynamic_symbols(state.image, state.info)?);
                }
                let Some(symbols) = state.symbols.as_ref() else {
                    return Err(ElfError::BadDynamic);
                };
                // shortcut: symbol relocations ignore REL/RELA addends; upgrade
                // if non-zero addends must be honoured.
                let name = symbols
                    .name_at(sym_index)
                    .filter(|name| !name.is_empty())
                    .map_or_else(|| format!("#{sym_index}"), str::to_owned);
                match state.global {
                    // Global values are already guest addresses (defining
                    // object's bias included).
                    Some(global) => *global
                        .get(name.as_str())
                        .ok_or(ElfError::UnsupportedSymbol(name))?,
                    None => {
                        let symbol_value = symbols
                            .value_at(sym_index)
                            .ok_or(ElfError::UnsupportedSymbol(name))?;
                        state
                            .bias
                            .checked_add(symbol_value)
                            .ok_or(ElfError::Overflow)?
                    }
                }
            }
            _ => return Err(ElfError::UnsupportedRelocation(kind)),
        };
        let target = state.bias.checked_add(r_offset).ok_or(ElfError::Overflow)?;
        state.patches.push((target, value.to_le_bytes().to_vec()));
    }
    Ok(())
}

/// Computes relocation patches for an ELF image injected at `base` (the bias
/// used by `load_segments`). Returns `(guest address, 8-byte value)` pairs to
/// write after the flattened PT_LOAD segments.
///
/// Supported in DT_RELA, DT_REL and DT_JMPREL:
/// - R_AARCH64_RELATIVE (1027), computed as `bias + addend`.
/// - R_AARCH64_GLOB_DAT (1025) and R_AARCH64_JUMP_SLOT (1026), computed as
///   `bias + symbol_value` for symbols defined in the image (`.dynsym` sized
///   by DT_HASH or DT_GNU_HASH). DT_JMPREL entries are bound eagerly, not
///   lazily, and addends are ignored for these two types.
///
/// Any other relocation type is an error, never silently skipped. A symbol
/// that is not defined in the image yields `UnsupportedSymbol`; DT_NEEDED
/// loading is not performed. DT_JMPREL without a usable DT_PLTREL is rejected.
/// Non-PIE (ET_EXEC) images need no bias and normally have no relocations.
pub fn relocate(image: &[u8], base: u64) -> Result<Vec<(u64, Vec<u8>)>, ElfError> {
    relocate_inner(image, base, None)
}

/// Same relocation pass as `relocate`, with an optional set-wide symbol map.
fn relocate_inner(
    image: &[u8],
    base: u64,
    global: Option<&BTreeMap<String, u64>>,
) -> Result<Vec<(u64, Vec<u8>)>, ElfError> {
    let info = proot_elf::parse(image)?;
    if info.class != 2 || info.machine != EM_AARCH64 {
        return Err(ElfError::UnsupportedMachine);
    }
    let mut state = RelocationState {
        image,
        info: &info,
        bias: info.load_bias(base),
        symbols: None,
        global,
        patches: Vec::new(),
    };
    if let Some(table) = info.dynamic_value(DT_RELA) {
        let size = info.dynamic_value(DT_RELASZ).ok_or(ElfError::BadDynamic)?;
        let stride = info.dynamic_value(DT_RELAENT).unwrap_or(RELA_ENTRY_SIZE);
        if stride != RELA_ENTRY_SIZE {
            return Err(ElfError::BadDynamic);
        }
        apply_table(&mut state, table, size, stride)?;
    }
    if let Some(table) = info.dynamic_value(DT_REL) {
        let size = info.dynamic_value(DT_RELSZ).ok_or(ElfError::BadDynamic)?;
        let stride = info.dynamic_value(DT_RELENT).unwrap_or(REL_ENTRY_SIZE);
        if stride != REL_ENTRY_SIZE {
            return Err(ElfError::BadDynamic);
        }
        apply_table(&mut state, table, size, stride)?;
    }
    if let Some(table) = info.dynamic_value(DT_JMPREL) {
        let size = info.dynamic_value(DT_PLTRELSZ).unwrap_or(0);
        let stride = match info.dynamic_value(DT_PLTREL) {
            Some(DT_RELA) => RELA_ENTRY_SIZE,
            Some(DT_REL) => REL_ENTRY_SIZE,
            _ => return Err(ElfError::UnsupportedPltRelocations),
        };
        apply_table(&mut state, table, size, stride)?;
    } else if info.dynamic_value(DT_PLTRELSZ).unwrap_or(0) != 0 {
        return Err(ElfError::UnsupportedPltRelocations);
    }
    Ok(state.patches)
}

/// One object of a DT_NEEDED load set: the guest base used for it and its
/// final, relocated file-backed PT_LOAD bytes. The first entry is the main
/// image, followed by dependencies in depth-first DT_NEEDED order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedObject {
    pub base: u64,
    pub segments: Vec<(u64, Vec<u8>)>,
}

/// A parsed object while the DT_NEEDED closure is collected.
struct LoadedImage {
    bytes: Vec<u8>,
    info: proot_elf::ElfInfo,
    base: u64,
    bias: u64,
    /// Directory of this object's file, used to expand `$ORIGIN`. Empty when
    /// the caller supplied no path for the main image.
    origin: PathBuf,
    /// RPATH directories inherited from ancestors, already expanded against
    /// the objects that declared them.
    inherited_rpath: Vec<PathBuf>,
}

/// First guest address after an object's mapped span, rounded up to the
/// placement page. Overflow is reported instead of wrapping into another object.
fn placement_end(base: u64, info: &proot_elf::ElfInfo) -> Result<u64, ElfError> {
    let end = base
        .checked_add(info.max_vaddr())
        .ok_or(ElfError::Overflow)?;
    end.div_ceil(PLACEMENT_PAGE)
        .checked_mul(PLACEMENT_PAGE)
        .ok_or(ElfError::Overflow)
}

/// First readable file for `name`, with the path it was found at (needed for
/// that object's own `$ORIGIN`).
fn find_needed(name: &str, dirs: &[&Path]) -> Option<(PathBuf, Vec<u8>)> {
    dirs.iter().find_map(|dir| {
        let found = dir.join(name);
        std::fs::read(&found).ok().map(|bytes| (found, bytes))
    })
}

/// Splits a DT_RPATH/DT_RUNPATH value on ':' and expands `$ORIGIN` (and its
/// braced form) against `origin`. Entries using `$ORIGIN` are skipped when the
/// origin is unknown, instead of turning into a relative path from the current
/// working directory; empty entries are ignored too.
fn search_entries(value: &str, origin: &Path) -> Vec<PathBuf> {
    value
        .split(':')
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let uses_origin = entry.contains("${ORIGIN}") || entry.contains("$ORIGIN");
            if uses_origin && origin.as_os_str().is_empty() {
                return None;
            }
            let origin = origin.to_string_lossy();
            let expanded = entry
                .replace("${ORIGIN}", &origin)
                .replace("$ORIGIN", &origin);
            Some(PathBuf::from(expanded))
        })
        .collect()
}

/// Depth-first DT_NEEDED walk. A name already on the current path is a cycle;
/// a name loaded elsewhere is shared and skipped.
///
/// Search order for each name: the requiring object's DT_RUNPATH directories,
/// otherwise its DT_RPATH directories followed by RPATH directories inherited
/// from ancestors; then `search_dirs` in caller order. DT_RUNPATH wins over
/// DT_RPATH in the same object, applies only to its direct dependencies and
/// masks inherited RPATHs; DT_RPATH applies to the whole subtree below its
/// object. Inherited entries are already expanded against the ancestor that
/// declared them.
fn collect_dependencies(
    index: usize,
    search_dirs: &[&Path],
    images: &mut Vec<LoadedImage>,
    seen: &mut BTreeSet<String>,
    path: &mut Vec<String>,
    next_base: &mut u64,
    depth: usize,
) -> Result<(), ElfError> {
    if depth > MAX_NEEDED_DEPTH {
        return Err(ElfError::NeededDepthLimit(depth));
    }
    let current = &images[index];
    let names = proot_elf::needed_names(&current.bytes, &current.info)?;
    let runpath = proot_elf::dynamic_string(&current.bytes, &current.info, DT_RUNPATH)?;
    let rpath = proot_elf::dynamic_string(&current.bytes, &current.info, DT_RPATH)?;
    let origin = current.origin.clone();
    let inherited_rpath = current.inherited_rpath.clone();
    let has_runpath = runpath.is_some();

    let (own_dirs, child_rpath) = match runpath {
        Some(value) => (search_entries(&value, &origin), Vec::new()),
        None => {
            let own = rpath
                .map(|value| search_entries(&value, &origin))
                .unwrap_or_default();
            let mut child = own.clone();
            child.extend_from_slice(&inherited_rpath);
            (own, child)
        }
    };
    let mut dirs: Vec<&Path> = own_dirs.iter().map(PathBuf::as_path).collect();
    if !has_runpath {
        dirs.extend(inherited_rpath.iter().map(PathBuf::as_path));
    }
    dirs.extend_from_slice(search_dirs);

    for name in names {
        if path.contains(&name) {
            return Err(ElfError::NeededCycle(name));
        }
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some((found, bytes)) = find_needed(&name, &dirs) else {
            return Err(ElfError::MissingNeeded(name.clone()));
        };
        let info = proot_elf::parse(&bytes)?;
        if !info.is_pie() {
            return Err(ElfError::UnsupportedDependencyType(info.elf_type));
        }
        if info.class != 2 || info.machine != EM_AARCH64 {
            return Err(ElfError::UnsupportedMachine);
        }
        let base = *next_base;
        *next_base = placement_end(base, &info)?;
        let bias = info.load_bias(base);
        let dep_origin = found.parent().unwrap_or(Path::new("")).to_path_buf();
        images.push(LoadedImage {
            bytes,
            info,
            base,
            bias,
            origin: dep_origin,
            inherited_rpath: child_rpath.clone(),
        });
        let child = images.len() - 1;
        path.push(name);
        collect_dependencies(child, search_dirs, images, seen, path, next_base, depth + 1)?;
        path.pop();
    }
    Ok(())
}

/// Exact-name map of defined symbols to guest addresses. The main image is
/// inserted first, so it wins over a dependency defining the same name.
fn global_symbols(images: &[LoadedImage]) -> Result<BTreeMap<String, u64>, ElfError> {
    let mut global = BTreeMap::new();
    for image in images {
        // Without a hash table there is no indexed .dynsym to contribute.
        if image.info.dynamic_value(DT_HASH).is_none()
            && image.info.dynamic_value(DT_GNU_HASH).is_none()
        {
            continue;
        }
        let symbols = proot_elf::dynamic_symbols(&image.bytes, &image.info)?;
        for (name, value) in symbols.defined_by_name() {
            let address = image.bias.checked_add(*value).ok_or(ElfError::Overflow)?;
            global.entry(name.clone()).or_insert(address);
        }
    }
    Ok(global)
}

/// Loads `image` at `base` plus its transitive DT_NEEDED closure, with no known
/// path for the main image. Equivalent to `load_with_needed_at(image,
/// Path::new(""), search_dirs, base)`: `$ORIGIN` entries cannot be resolved and
/// are skipped, while plain RPATH/RUNPATH directories and caller dirs still
/// apply. Use `load_with_needed_at` for real binaries.
pub fn load_with_needed(
    image: &[u8],
    search_dirs: &[&Path],
    base: u64,
) -> Result<Vec<LoadedObject>, ElfError> {
    load_with_needed_at(image, Path::new(""), search_dirs, base)
}

/// Loads `image` at `base` plus its transitive DT_NEEDED closure and returns
/// each object's guest base and final PT_LOAD bytes. The main image is first.
/// `image_path` is the file the image came from; its directory is used to
/// expand `$ORIGIN` in the main image's DT_RPATH/DT_RUNPATH. Dependencies get
/// the directory of the file they were found in as their own origin.
///
/// Supported:
/// - ELF64 AArch64 main image, at `base` (ET_EXEC keeps its link-time bias as
///   in `relocate`).
/// - Dependencies named by DT_NEEDED strings in DT_STRTAB. Per object,
///   DT_RUNPATH entries win over DT_RPATH and apply only to that object's
///   direct dependencies; otherwise its DT_RPATH entries are searched, then
///   RPATH entries inherited from ancestors (already expanded against their
///   declarers); finally `search_dirs` in caller order. Entries are split on
///   `:` and `$ORIGIN`/`${ORIGIN}` expands to the requiring object's directory.
///   The first readable file wins and a malformed first hit is an error.
/// - Dependencies must be ET_DYN ELF64 AArch64. Each is placed at the next
///   4 KiB-aligned guest address after the previous object's mapped span;
///   `base` is the main image's address only. The caller still owns the real
///   mappings and protections; zero-filled tails are not materialised.
/// - Recursion to depth 16. A dependency name already on the current path is
///   `NeededCycle`; a name seen elsewhere is loaded once and shared. A name
///   missing from all candidate dirs is `MissingNeeded`.
/// - GLOB_DAT and JUMP_SLOT resolve by exact symbol name against all loaded
///   objects (main first, then depth-first order); a definition's address is
///   its own object's bias plus st_value. RELATIVE uses the object's own bias.
///   Other relocation types are errors, PLT slots are bound eagerly (no lazy
///   binding) and symbol addends are ignored, as in `relocate`.
///
/// Not supported: ld.so.cache, system default library paths, SONAME aliasing,
/// `$LIB`/`$PLATFORM` tokens, symbol versioning (versioned names are looked up
/// verbatim), weak-symbol fallback rules, prelink addresses, lazy binding,
/// guest dynamic loader semantics, real guest execution, or any symbol name
/// absent from the loaded set (`UnsupportedSymbol`).
pub fn load_with_needed_at(
    image: &[u8],
    image_path: &Path,
    search_dirs: &[&Path],
    base: u64,
) -> Result<Vec<LoadedObject>, ElfError> {
    let info = proot_elf::parse(image)?;
    if info.class != 2 || info.machine != EM_AARCH64 {
        return Err(ElfError::UnsupportedMachine);
    }
    let bias = info.load_bias(base);
    let mut next_base = placement_end(base, &info)?;
    let origin = image_path.parent().unwrap_or(Path::new("")).to_path_buf();
    let mut images = vec![LoadedImage {
        bytes: image.to_vec(),
        info,
        base,
        bias,
        origin,
        inherited_rpath: Vec::new(),
    }];
    let mut seen = BTreeSet::from(["<main>".to_owned()]);
    let mut path = vec!["<main>".to_owned()];
    collect_dependencies(
        0,
        search_dirs,
        &mut images,
        &mut seen,
        &mut path,
        &mut next_base,
        0,
    )?;

    let global = global_symbols(&images)?;
    images
        .iter()
        .map(|image| {
            let patches = relocate_inner(&image.bytes, image.base, Some(&global))?;
            let segments = apply_patches(&image.bytes, image.base, patches)?;
            Ok(LoadedObject {
                base: image.base,
                segments,
            })
        })
        .collect()
}

/// AArch64 trampoline bytes for `exit` after the loader has finished:
/// `mov x0, #0; mov x8, #93 (exit); svc #0`. Kept as data in `.rs`, no `.S`.
pub const AARCH64_EXIT_TRAMPOLINE: &[u8] = &[
    0x00, 0x00, 0x80, 0xd2, // mov x0, #0
    0x5d, 0x0b, 0x80, 0xd2, // mov x8, #93
    0x01, 0x00, 0x00, 0xd4, // svc #0
];

#[cfg(test)]
mod tests {
    use super::*;
    use proot_elf::{DT_GNU_HASH, DT_HASH, DT_NEEDED, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn read_u64(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("aligned u64"))
    }

    #[test]
    fn stack_layout_has_argc_argv_envp_and_auxv() {
        let base = 0x7fff_0000;
        let stack = build_stack(
            base,
            &["sh", "-c", "echo hi"],
            &["HOME=/root"],
            &[(AT_PAGESZ, 4096), (AT_ENTRY, 0x400000)],
        );
        assert_eq!(read_u64(&stack, 0), 3); // argc
        assert_eq!(read_u64(&stack, 8 * 4), 0); // argv NULL
        assert_eq!(read_u64(&stack, 8 * 6), 0); // envp NULL

        let first_arg = read_u64(&stack, 8) - base;
        assert_eq!(&stack[first_arg as usize..first_arg as usize + 3], b"sh\0");
        let env = read_u64(&stack, 8 * 5) - base;
        assert_eq!(&stack[env as usize..env as usize + 10], b"HOME=/root");

        let auxv_start = 8 * 7;
        assert_eq!(read_u64(&stack, auxv_start), AT_PAGESZ);
        assert_eq!(read_u64(&stack, auxv_start + 8), 4096);
        assert_eq!(read_u64(&stack, auxv_start + 16), AT_ENTRY);
        assert_eq!(read_u64(&stack, auxv_start + 24), 0x400000);
        assert_eq!(read_u64(&stack, auxv_start + 32), AT_NULL);
    }

    #[test]
    fn flattens_load_segments_for_injection() {
        let mut image = vec![0u8; 64 + 56 + 16];
        image[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        image[4] = 2;
        image[5] = 1;
        image[16..18].copy_from_slice(&2u16.to_le_bytes());
        image[18..20].copy_from_slice(&183u16.to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes());
        image[54..56].copy_from_slice(&56u16.to_le_bytes());
        image[56..58].copy_from_slice(&1u16.to_le_bytes());
        let header = 64;
        image[header..header + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        image[header + 8..header + 16].copy_from_slice(&(120u64).to_le_bytes());
        image[header + 16..header + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        image[header + 32..header + 40].copy_from_slice(&16u64.to_le_bytes());
        image[header + 40..header + 48].copy_from_slice(&16u64.to_le_bytes());
        image[120..136].copy_from_slice(b"loader-payload-1");

        let segments = load_segments(&image, 0x400000);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, 0x401000);
        assert_eq!(segments[0].1, b"loader-payload-1");
    }

    #[test]
    fn aarch64_trampoline_is_three_instructions() {
        assert_eq!(AARCH64_EXIT_TRAMPOLINE.len(), 12);
        assert_eq!(&AARCH64_EXIT_TRAMPOLINE[8..12], &[0x01, 0x00, 0x00, 0xd4]);
    }

    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const R_RELATIVE: u64 = R_AARCH64_RELATIVE as u64;
    const R_GLOB_DAT: u64 = R_AARCH64_GLOB_DAT as u64;
    const R_JUMP_SLOT: u64 = R_AARCH64_JUMP_SLOT as u64;
    const LOAD_VADDR: u64 = 0x1_0000;
    const DYN_OFFSET: usize = 176;
    const RELA_OFFSET: usize = 0x200;
    const JMPREL_OFFSET: usize = 0x280;
    const REL_OFFSET: usize = 0x300;
    const TARGET_OFFSET: usize = 0x400;
    const SYMTAB_OFFSET: usize = 0x500;
    const STRTAB_OFFSET: usize = 0x600;
    const HASH_OFFSET: usize = 0x700;
    const GNU_HASH_OFFSET: usize = 0x780;
    const IMAGE_LEN: usize = 0x800;

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn base_image(elf_type: u16, machine: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; IMAGE_LEN];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16..18].copy_from_slice(&elf_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
        let load = 64;
        bytes[load..load + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[load + 8..load + 16].copy_from_slice(&0u64.to_le_bytes());
        bytes[load + 16..load + 24].copy_from_slice(&LOAD_VADDR.to_le_bytes());
        bytes[load + 32..load + 40].copy_from_slice(&(IMAGE_LEN as u64).to_le_bytes());
        bytes[load + 40..load + 48].copy_from_slice(&(IMAGE_LEN as u64).to_le_bytes());
        let dynamic = load + 56;
        bytes[dynamic..dynamic + 4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        bytes[dynamic + 8..dynamic + 16].copy_from_slice(&(DYN_OFFSET as u64).to_le_bytes());
        bytes[dynamic + 16..dynamic + 24]
            .copy_from_slice(&(LOAD_VADDR + DYN_OFFSET as u64).to_le_bytes());
        bytes
    }

    fn write_dynamic(bytes: &mut [u8], dynamic: &[(u64, u64)]) {
        let header = 64 + 56;
        bytes[header + 32..header + 40]
            .copy_from_slice(&(((dynamic.len() + 1) * 16) as u64).to_le_bytes());
        for (index, (tag, value)) in dynamic.iter().enumerate() {
            let at = DYN_OFFSET + index * 16;
            bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }
    }

    fn write_relas(bytes: &mut [u8], offset: usize, relas: &[(u64, u64, i64)]) {
        for (index, (r_offset, r_info, addend)) in relas.iter().enumerate() {
            let at = offset + index * 24;
            bytes[at..at + 8].copy_from_slice(&r_offset.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&r_info.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
        }
    }

    #[derive(Clone, Copy)]
    enum HashKind {
        SysV,
        Gnu,
        None,
    }

    /// Synthetic ELF64 with `.dynsym`, `.dynstr` and a hash table. `symbols`
    /// are `(name, defined, value)`; index 0 stays the reserved null symbol.
    fn symbolic_image(
        symbols: &[(&str, bool, u64)],
        hash: HashKind,
        dynamic: &[(u64, u64)],
        relas: &[(u64, u64, i64)],
        jmprel: &[(u64, u64, i64)],
    ) -> Vec<u8> {
        let mut bytes = base_image(ET_DYN, EM_AARCH64);

        let mut name_offsets = Vec::with_capacity(symbols.len());
        let mut cursor = 1usize; // leading NUL string
        for (name, _, _) in symbols {
            bytes[STRTAB_OFFSET + cursor..STRTAB_OFFSET + cursor + name.len() + 1]
                .copy_from_slice(&[name.as_bytes(), &[0]].concat());
            name_offsets.push(cursor as u32);
            cursor += name.len() + 1;
        }
        for (index, (_, defined, value)) in symbols.iter().enumerate() {
            let at = SYMTAB_OFFSET + (index + 1) * 24;
            write_u32(&mut bytes, at, name_offsets[index]);
            bytes[at + 4] = 0x12; // STB_GLOBAL | STT_FUNC
            bytes[at + 6..at + 8]
                .copy_from_slice(&((if *defined { 1 } else { 0 }) as u16).to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }

        let mut tags = Vec::new();
        match hash {
            HashKind::SysV => {
                write_u32(&mut bytes, HASH_OFFSET, 1); // nbucket
                write_u32(&mut bytes, HASH_OFFSET + 4, (symbols.len() + 1) as u32); // nchain
                write_u32(&mut bytes, HASH_OFFSET + 8, u32::from(!symbols.is_empty()));
                tags.push((DT_HASH, LOAD_VADDR + HASH_OFFSET as u64));
            }
            HashKind::Gnu => {
                write_u32(&mut bytes, GNU_HASH_OFFSET, 1); // nbuckets
                write_u32(&mut bytes, GNU_HASH_OFFSET + 4, 1); // symoffset
                write_u32(&mut bytes, GNU_HASH_OFFSET + 8, 1); // bloom_size
                write_u32(&mut bytes, GNU_HASH_OFFSET + 12, 5); // bloom_shift
                write_u32(
                    &mut bytes,
                    GNU_HASH_OFFSET + 24,
                    u32::from(!symbols.is_empty()),
                );
                for index in 0..symbols.len() {
                    let end_of_chain = index + 1 == symbols.len();
                    write_u32(
                        &mut bytes,
                        GNU_HASH_OFFSET + 28 + index * 4,
                        u32::from(end_of_chain),
                    );
                }
                tags.push((DT_GNU_HASH, LOAD_VADDR + GNU_HASH_OFFSET as u64));
            }
            HashKind::None => {}
        }
        tags.extend_from_slice(&[
            (DT_SYMTAB, LOAD_VADDR + SYMTAB_OFFSET as u64),
            (DT_STRTAB, LOAD_VADDR + STRTAB_OFFSET as u64),
            (DT_STRSZ, cursor as u64),
            (DT_SYMENT, 24),
        ]);
        tags.extend_from_slice(dynamic);
        write_dynamic(&mut bytes, &tags);
        write_relas(&mut bytes, RELA_OFFSET, relas);
        write_relas(&mut bytes, JMPREL_OFFSET, jmprel);
        bytes
    }

    /// Synthetic ELF64 with one PT_LOAD (link-time vaddr `LOAD_VADDR`) and one
    /// PT_DYNAMIC; relocation tables and the target word live at fixed offsets.
    fn synthetic_image(
        elf_type: u16,
        machine: u16,
        dynamic: &[(u64, u64)],
        relas: &[(u64, u64, i64)],
        rels: &[(u64, u64)],
        target_word: u64,
    ) -> Vec<u8> {
        let mut bytes = base_image(elf_type, machine);
        write_dynamic(&mut bytes, dynamic);

        for (index, (offset, info, addend)) in relas.iter().enumerate() {
            let at = RELA_OFFSET + index * 24;
            bytes[at..at + 8].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
            bytes[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
        }
        for (index, (offset, info)) in rels.iter().enumerate() {
            let at = REL_OFFSET + index * 16;
            bytes[at..at + 8].copy_from_slice(&offset.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
        }
        bytes[TARGET_OFFSET..TARGET_OFFSET + 8].copy_from_slice(&target_word.to_le_bytes());
        bytes
    }

    #[test]
    fn pie_relative_relocation_is_applied_with_load_bias() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let addend = LOAD_VADDR + 0x100;
        let dynamic = [
            (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
            (DT_RELASZ, 24),
            (DT_RELAENT, 24),
            (DT_SYMENT, 24),
        ];
        let image = synthetic_image(
            ET_DYN,
            EM_AARCH64,
            &dynamic,
            &[(target, R_RELATIVE, addend as i64)],
            &[],
            0,
        );

        let patches = relocate(&image, base).expect("pie relocation");
        assert_eq!(
            patches,
            vec![(base + target, (base + addend).to_le_bytes().to_vec())]
        );
        // The existing flattening API is unchanged.
        let segments = load_segments(&image, base);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, base + LOAD_VADDR);
        assert_eq!(segments[0].1.len(), IMAGE_LEN);
    }

    #[test]
    fn relocated_segments_contains_patches_at_target_offset() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let addend = LOAD_VADDR + 0x100;
        let image = synthetic_image(
            ET_DYN,
            EM_AARCH64,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, R_RELATIVE, addend as i64)],
            &[],
            0,
        );

        let segments = relocated_segments(&image, base).expect("relocated segments");
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, base + LOAD_VADDR);
        assert_eq!(
            &segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(base + addend).to_le_bytes()
        );
        // Bytes outside the patched word are untouched.
        assert_eq!(&segments[0].1[..4], &[0x7f, b'E', b'L', b'F']);
    }

    #[test]
    fn relocated_segments_rejects_unsupported_relocations() {
        let image = synthetic_image(
            ET_DYN,
            EM_AARCH64,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(LOAD_VADDR + TARGET_OFFSET as u64, 257, 0)],
            &[],
            0,
        );
        assert_eq!(
            relocated_segments(&image, 0x400_0000),
            Err(ElfError::UnsupportedRelocation(257))
        );
    }

    #[test]
    fn relocated_segments_uses_no_bias_for_non_pie() {
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let image = synthetic_image(
            ET_EXEC,
            EM_AARCH64,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, R_RELATIVE, 0x2_0000)],
            &[],
            0,
        );

        let segments = relocated_segments(&image, 0).expect("exec segments");
        assert_eq!(segments[0].0, LOAD_VADDR);
        assert_eq!(
            &segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &0x2_0000u64.to_le_bytes()
        );

        // load_segments() still adds `base`; patch placement follows it, while
        // the relocated value itself keeps its link-time address.
        let shifted = relocated_segments(&image, 0x400_0000).expect("shifted exec segments");
        assert_eq!(shifted[0].0, 0x400_0000 + LOAD_VADDR);
        assert_eq!(
            &shifted[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &0x2_0000u64.to_le_bytes()
        );
    }

    #[test]
    fn unsupported_relocation_type_is_an_error() {
        let dynamic = [
            (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
            (DT_RELASZ, 24),
            (DT_RELAENT, 24),
        ];
        let image = synthetic_image(
            ET_DYN,
            EM_AARCH64,
            &dynamic,
            &[(LOAD_VADDR + TARGET_OFFSET as u64, 257, 0)],
            &[],
            0,
        );
        assert_eq!(
            relocate(&image, 0x400_0000),
            Err(ElfError::UnsupportedRelocation(257))
        );
    }

    #[test]
    fn plt_relocations_are_rejected_explicitly() {
        let image = synthetic_image(ET_DYN, EM_AARCH64, &[(DT_PLTRELSZ, 24)], &[], &[], 0);
        assert_eq!(
            relocate(&image, 0x400_0000),
            Err(ElfError::UnsupportedPltRelocations)
        );
    }

    #[test]
    fn relative_relocation_via_rel_uses_in_place_addend() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let addend = LOAD_VADDR + 0x200;
        let dynamic = [
            (DT_REL, LOAD_VADDR + REL_OFFSET as u64),
            (DT_RELSZ, 16),
            (DT_RELENT, 16),
        ];
        let image = synthetic_image(
            ET_DYN,
            EM_AARCH64,
            &dynamic,
            &[],
            &[(target, R_RELATIVE)],
            addend,
        );
        assert_eq!(
            relocate(&image, base).expect("rel relocation"),
            vec![(base + target, (base + addend).to_le_bytes().to_vec())]
        );
    }

    #[test]
    fn non_pie_image_still_flattens_and_uses_no_bias() {
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let dynamic = [
            (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
            (DT_RELASZ, 24),
            (DT_RELAENT, 24),
        ];
        let image = synthetic_image(
            ET_EXEC,
            EM_AARCH64,
            &dynamic,
            &[(target, R_RELATIVE, 0x2_0000)],
            &[],
            0,
        );
        assert_eq!(
            relocate(&image, 0x400_0000).expect("exec relocation"),
            vec![(target, 0x2_0000u64.to_le_bytes().to_vec())]
        );
        let segments = load_segments(&image, 0);
        assert_eq!(segments[0].0, LOAD_VADDR);
        assert_eq!(
            &segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &0u64.to_le_bytes()
        );
    }

    #[test]
    fn non_aarch64_relocation_is_rejected() {
        let image = synthetic_image(ET_DYN, 40, &[], &[], &[], 0);
        assert_eq!(relocate(&image, 0), Err(ElfError::UnsupportedMachine));
    }

    #[test]
    fn glob_dat_resolves_a_symbol_defined_in_the_image() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let value = LOAD_VADDR + 0x1234;
        let image = symbolic_image(
            &[("defined_fn", true, value)],
            HashKind::SysV,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );

        let info = proot_elf::parse(&image).expect("parse");
        let symbols = proot_elf::dynamic_symbols(&image, &info).expect("symbols");
        assert_eq!(symbols.defined_by_name().get("defined_fn"), Some(&value));

        let expected = vec![(base + target, (base + value).to_le_bytes().to_vec())];
        assert_eq!(relocate(&image, base).expect("glob_dat"), expected);
        let segments = relocated_segments(&image, base).expect("segments");
        assert_eq!(
            &segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(base + value).to_le_bytes()
        );
    }

    #[test]
    fn jump_slot_resolves_a_symbol_from_dt_jmprel_eagerly() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let value = LOAD_VADDR + 0x4321;
        let image = symbolic_image(
            &[("plt_fn", true, value)],
            HashKind::SysV,
            &[
                (DT_JMPREL, LOAD_VADDR + JMPREL_OFFSET as u64),
                (DT_PLTRELSZ, 24),
                (DT_PLTREL, DT_RELA),
            ],
            &[],
            &[(target, (1 << 32) | R_JUMP_SLOT, 0)],
        );
        assert_eq!(
            relocate(&image, base).expect("jump_slot"),
            vec![(base + target, (base + value).to_le_bytes().to_vec())]
        );
        let segments = relocated_segments(&image, base).expect("segments");
        assert_eq!(
            &segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(base + value).to_le_bytes()
        );
    }

    #[test]
    fn undefined_symbol_is_rejected_without_an_invented_address() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let image = symbolic_image(
            &[("external", false, 0x1234)],
            HashKind::SysV,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );
        let error = ElfError::UnsupportedSymbol("external".to_owned());
        assert_eq!(relocate(&image, base), Err(error.clone()));
        assert_eq!(relocated_segments(&image, base), Err(error));
    }

    #[test]
    fn gnu_hash_sizes_dynsym_and_resolves_multiple_symbols() {
        let base = 0x400_0000;
        let first = (LOAD_VADDR + 0x100, "first");
        let second = (LOAD_VADDR + 0x200, "second");
        let image = symbolic_image(
            &[(second.1, true, second.0), (first.1, true, first.0)],
            HashKind::Gnu,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 48),
                (DT_RELAENT, 24),
            ],
            &[
                (LOAD_VADDR + TARGET_OFFSET as u64, (1 << 32) | R_GLOB_DAT, 0),
                (
                    LOAD_VADDR + TARGET_OFFSET as u64 + 8,
                    (2 << 32) | R_JUMP_SLOT,
                    0,
                ),
            ],
            &[],
        );
        assert_eq!(
            relocate(&image, base).expect("gnu hash relocations"),
            vec![
                (
                    base + LOAD_VADDR + TARGET_OFFSET as u64,
                    (base + second.0).to_le_bytes().to_vec()
                ),
                (
                    base + LOAD_VADDR + TARGET_OFFSET as u64 + 8,
                    (base + first.0).to_le_bytes().to_vec()
                ),
            ]
        );
    }

    #[test]
    fn missing_hash_table_is_an_explicit_error() {
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let image = symbolic_image(
            &[("defined_fn", true, LOAD_VADDR + 0x100)],
            HashKind::None,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );
        assert_eq!(
            relocate(&image, 0x400_0000),
            Err(ElfError::UnsupportedHashFormat)
        );
    }

    #[test]
    fn plt_table_without_pltrel_is_rejected() {
        let image = symbolic_image(
            &[],
            HashKind::SysV,
            &[(DT_JMPREL, LOAD_VADDR + JMPREL_OFFSET as u64)],
            &[],
            &[],
        );
        assert_eq!(
            relocate(&image, 0x400_0000),
            Err(ElfError::UnsupportedPltRelocations)
        );
    }

    #[test]
    fn relative_only_image_needs_no_hash_table() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let image = symbolic_image(
            &[("unused", false, 0)],
            HashKind::None,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, R_RELATIVE, (LOAD_VADDR + 0x50) as i64)],
            &[],
        );
        assert_eq!(
            relocate(&image, base).expect("relative only"),
            vec![(
                base + target,
                (base + LOAD_VADDR + 0x50).to_le_bytes().to_vec()
            )]
        );
    }

    /// Number of written dynamic entries; `write_dynamic` leaves a zero slot.
    fn dyn_entry_count(image: &[u8]) -> usize {
        (read_u64(image, 64 + 56 + 32) / 16) as usize - 1
    }

    fn dynamic_value(image: &[u8], tag: u64) -> Option<u64> {
        (0..dyn_entry_count(image)).find_map(|index| {
            let at = DYN_OFFSET + index * 16;
            (read_u64(image, at) == tag).then(|| read_u64(image, at + 8))
        })
    }

    fn set_dynamic_value(image: &mut [u8], tag: u64, value: u64) {
        if let Some(index) = (0..dyn_entry_count(image))
            .find(|&index| read_u64(image, DYN_OFFSET + index * 16) == tag)
        {
            let at = DYN_OFFSET + index * 16 + 8;
            image[at..at + 8].copy_from_slice(&value.to_le_bytes());
            return;
        }
        let at = DYN_OFFSET + dyn_entry_count(image) * 16;
        image[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        image[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        let header = 64 + 56;
        let filesz = read_u64(image, header + 32) + 16;
        image[header + 32..header + 40].copy_from_slice(&filesz.to_le_bytes());
    }

    /// Appends a string to .dynstr and points `tag` at it.
    fn add_dynamic_string(image: &mut [u8], tag: u64, value: &str) {
        let offset = dynamic_value(image, DT_STRSZ).expect("strsz") as usize;
        let at = STRTAB_OFFSET + offset;
        image[at..at + value.len() + 1].copy_from_slice(&[value.as_bytes(), &[0]].concat());
        set_dynamic_value(image, DT_STRSZ, (offset + value.len() + 1) as u64);
        set_dynamic_value(image, tag, offset as u64);
    }

    /// Appends a name to .dynstr and points a DT_NEEDED at it.
    fn add_needed(image: &mut [u8], name: &str) {
        add_dynamic_string(image, DT_NEEDED, name);
    }

    fn needed_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("proot-loader-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_object(dir: &Path, name: &str, image: &[u8]) {
        fs::write(dir.join(name), image).expect("write object");
    }

    #[test]
    fn needed_symbol_resolves_against_dependency_and_patches_main() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let dep_value = LOAD_VADDR + 0x1234;
        let dir = needed_dir("resolve");
        write_object(
            &dir,
            "libdep.so",
            &symbolic_image(
                &[("dep_fn", true, dep_value)],
                HashKind::SysV,
                &[],
                &[],
                &[],
            ),
        );

        let mut main = symbolic_image(
            &[("dep_fn", false, 0)],
            HashKind::SysV,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );
        add_needed(&mut main, "libdep.so");

        let objects = load_with_needed(&main, &[dir.as_path()], base).expect("load set");
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[0].base, base);
        assert_eq!(objects[1].segments.len(), 1);
        assert_eq!(objects[1].segments[0].0, objects[1].base + LOAD_VADDR);
        assert_eq!(&objects[1].segments[0].1[..4], &[0x7f, b'E', b'L', b'F']);
        assert_eq!(
            &objects[0].segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(objects[1].base + dep_value).to_le_bytes()
        );
        // The old API still reports the symbol as undefined for the same image.
        assert_eq!(
            relocate(&main, base),
            Err(ElfError::UnsupportedSymbol("dep_fn".to_owned()))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn main_symbol_definition_wins_over_dependency() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let main_value = LOAD_VADDR + 0x111;
        let dir = needed_dir("precedence");
        write_object(
            &dir,
            "libdep.so",
            &symbolic_image(
                &[("shared", true, LOAD_VADDR + 0x999)],
                HashKind::SysV,
                &[],
                &[],
                &[],
            ),
        );
        let mut main = symbolic_image(
            &[("shared", true, main_value)],
            HashKind::SysV,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );
        add_needed(&mut main, "libdep.so");

        let objects = load_with_needed(&main, &[dir.as_path()], base).expect("load set");
        assert_eq!(
            &objects[0].segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(base + main_value).to_le_bytes()
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dependency_relocation_resolves_against_main_symbol() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let main_value = LOAD_VADDR + 0x777;
        let dir = needed_dir("dep-reloc");
        write_object(
            &dir,
            "libdep.so",
            &symbolic_image(
                &[("main_fn", false, 0)],
                HashKind::SysV,
                &[
                    (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                    (DT_RELASZ, 24),
                    (DT_RELAENT, 24),
                ],
                &[(target, (1 << 32) | R_GLOB_DAT, 0)],
                &[],
            ),
        );
        let mut main = symbolic_image(
            &[("main_fn", true, main_value)],
            HashKind::SysV,
            &[],
            &[],
            &[],
        );
        add_needed(&mut main, "libdep.so");

        let objects = load_with_needed(&main, &[dir.as_path()], base).expect("load set");
        assert_eq!(objects.len(), 2);
        assert_eq!(
            &objects[1].segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(base + main_value).to_le_bytes()
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_needed_is_an_explicit_error() {
        let dir = needed_dir("missing");
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "absent.so");
        assert_eq!(
            load_with_needed(&main, &[dir.as_path()], 0x400_0000),
            Err(ElfError::MissingNeeded("absent.so".to_owned()))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn needed_cycle_is_an_error_not_a_hang() {
        let dir = needed_dir("cycle");
        let mut a = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut a, "libb.so");
        let mut b = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut b, "liba.so");
        write_object(&dir, "liba.so", &a);
        write_object(&dir, "libb.so", &b);
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "liba.so");
        assert_eq!(
            load_with_needed(&main, &[dir.as_path()], 0x400_0000),
            Err(ElfError::NeededCycle("liba.so".to_owned()))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn needed_depth_limit_is_enforced() {
        let dir = needed_dir("depth");
        for index in 0..=MAX_NEEDED_DEPTH {
            let mut object = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
            if index < MAX_NEEDED_DEPTH {
                add_needed(&mut object, &format!("lib{}.so", index + 1));
            }
            write_object(&dir, &format!("lib{index}.so"), &object);
        }
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "lib0.so");
        assert_eq!(
            load_with_needed(&main, &[dir.as_path()], 0x400_0000),
            Err(ElfError::NeededDepthLimit(MAX_NEEDED_DEPTH + 1))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn origin_expands_and_colon_entries_are_split() {
        assert_eq!(
            search_entries(
                "$ORIGIN/lib:${ORIGIN}/plugins:/opt/lib",
                Path::new("/guest/bin")
            ),
            vec![
                PathBuf::from("/guest/bin/lib"),
                PathBuf::from("/guest/bin/plugins"),
                PathBuf::from("/opt/lib")
            ]
        );
        // Without a known main-image path, an unresolvable $ORIGIN is skipped.
        assert!(search_entries("$ORIGIN/lib", Path::new("")).is_empty());
    }

    #[test]
    fn runpath_finds_dependency_in_origin_subdirectory() {
        let base = 0x400_0000;
        let dir = needed_dir("runpath");
        let bin = dir.join("bin");
        let lib = bin.join("lib");
        fs::create_dir_all(&lib).expect("lib dir");
        write_object(
            &lib,
            "libdep.so",
            &symbolic_image(&[], HashKind::SysV, &[], &[], &[]),
        );
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RUNPATH, "$ORIGIN/lib");
        let image_path = bin.join("program");
        write_object(&bin, "program", &main);
        let bytes = fs::read(&image_path).expect("main image");

        // No caller dirs: the dependency is found only through RUNPATH.
        let objects = load_with_needed_at(&bytes, &image_path, &[], base).expect("load set");
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[0].base, base);
        assert_eq!(objects[1].segments[0].0, objects[1].base + LOAD_VADDR);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dependency_rpath_finds_second_level_dependency() {
        let dir = needed_dir("rpath-chain");
        let bin = dir.join("bin");
        let lib = bin.join("lib");
        let deep = bin.join("deep");
        fs::create_dir_all(&lib).expect("lib dir");
        fs::create_dir_all(&deep).expect("deep dir");
        write_object(
            &deep,
            "libsecond.so",
            &symbolic_image(&[], HashKind::SysV, &[], &[], &[]),
        );
        let mut dep = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut dep, "libsecond.so");
        add_dynamic_string(&mut dep, DT_RPATH, "$ORIGIN/../deep");
        write_object(&lib, "libdep.so", &dep);

        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RUNPATH, "$ORIGIN/lib");
        let image_path = bin.join("program");
        write_object(&bin, "program", &main);
        let bytes = fs::read(&image_path).expect("main image");

        let objects = load_with_needed_at(&bytes, &image_path, &[], 0x400_0000).expect("load set");
        assert_eq!(objects.len(), 3);
        assert_eq!(objects[2].segments[0].0, objects[2].base + LOAD_VADDR);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_dependency_in_runpath_is_an_explicit_error() {
        let dir = needed_dir("runpath-missing");
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).expect("bin dir");
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RUNPATH, "$ORIGIN/nope");
        let image_path = bin.join("program");
        write_object(&bin, "program", &main);
        let bytes = fs::read(&image_path).expect("main image");

        assert_eq!(
            load_with_needed_at(&bytes, &image_path, &[], 0x400_0000),
            Err(ElfError::MissingNeeded("libdep.so".to_owned()))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn runpath_wins_over_rpath_in_the_same_object() {
        let base = 0x400_0000;
        let target = LOAD_VADDR + TARGET_OFFSET as u64;
        let dir = needed_dir("path-precedence");
        let good = dir.join("good");
        let decoy = dir.join("decoy");
        fs::create_dir_all(&good).expect("good dir");
        fs::create_dir_all(&decoy).expect("decoy dir");
        write_object(
            &decoy,
            "libdep.so",
            &symbolic_image(&[("which", true, 0x999)], HashKind::SysV, &[], &[], &[]),
        );
        write_object(
            &good,
            "libdep.so",
            &symbolic_image(&[("which", true, 0x111)], HashKind::SysV, &[], &[], &[]),
        );
        let mut main = symbolic_image(
            &[("which", false, 0)],
            HashKind::SysV,
            &[
                (DT_RELA, LOAD_VADDR + RELA_OFFSET as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ],
            &[(target, (1 << 32) | R_GLOB_DAT, 0)],
            &[],
        );
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RPATH, &decoy.to_string_lossy());
        add_dynamic_string(&mut main, DT_RUNPATH, &good.to_string_lossy());

        let objects = load_with_needed(&main, &[], base).expect("load set");
        assert_eq!(objects.len(), 2);
        assert_eq!(
            &objects[0].segments[0].1[TARGET_OFFSET..TARGET_OFFSET + 8],
            &(objects[1].base + 0x111).to_le_bytes()
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rpath_is_inherited_but_runpath_is_not() {
        let base = 0x400_0000;
        let dir = needed_dir("inheritance");
        let root = dir.join("root");
        fs::create_dir_all(&root).expect("root dir");
        write_object(
            &root,
            "libsecond.so",
            &symbolic_image(&[], HashKind::SysV, &[], &[], &[]),
        );
        let mut dep = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut dep, "libsecond.so");
        write_object(&root, "libdep.so", &dep);

        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RPATH, "$ORIGIN/root");
        let image_path = dir.join("program");
        write_object(&dir, "program", &main);
        let bytes = fs::read(&image_path).expect("main image");
        assert_eq!(
            load_with_needed_at(&bytes, &image_path, &[], base)
                .expect("inherited rpath")
                .len(),
            3
        );

        // A RUNPATH on the main image applies only to its direct dependency.
        let mut runpath_main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut runpath_main, "libdep.so");
        add_dynamic_string(&mut runpath_main, DT_RUNPATH, "$ORIGIN/root");
        let runpath_path = dir.join("runpath-program");
        write_object(&dir, "runpath-program", &runpath_main);
        let runpath_bytes = fs::read(&runpath_path).expect("runpath image");
        assert_eq!(
            load_with_needed_at(&runpath_bytes, &runpath_path, &[], base),
            Err(ElfError::MissingNeeded("libsecond.so".to_owned()))
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn legacy_entry_point_uses_caller_dirs_when_origin_is_unknown() {
        let base = 0x400_0000;
        let dir = needed_dir("legacy-origin");
        write_object(
            &dir,
            "libdep.so",
            &symbolic_image(&[], HashKind::SysV, &[], &[], &[]),
        );
        let mut main = symbolic_image(&[], HashKind::SysV, &[], &[], &[]);
        add_needed(&mut main, "libdep.so");
        add_dynamic_string(&mut main, DT_RUNPATH, "$ORIGIN/lib");

        let objects = load_with_needed(&main, &[dir.as_path()], base).expect("load set");
        assert_eq!(objects.len(), 2);
        fs::remove_dir_all(&dir).ok();
    }
}
