//! First host-verifiable end-to-end guest ELF execution path.
//!
//! A host process is spawned under `PTRACE_TRACEME` and used as a tracee
//! shell: guest PT_LOAD segments and a guest stack are mapped into its address
//! space with injected `mmap`, filled with `PTRACE_POKEDATA`, and the tracee's
//! PC/SP are redirected to the guest entry point. Execution then continues.
//!
//! Scope and limits:
//! - On 32-bit ARM hosts the public API is present but `run`, `prepare` and
//!   `execute` return an explicit `unsupported on 32-bit ARM` error; no guest
//!   loading or execution is attempted.
//! - Only same-architecture ELF64 guests are supported. [`ProotRuntime::run`]
//!   still rejects `PT_INTERP` guests: a real `ld.so` needs loader semantics
//!   this first-stage loader does not provide (see `prepare_interp`'s docs).
//!   The opt-in [`ProotRuntime::prepare_interp`] / [`ProotRuntime::run_interp`]
//!   path maps an ET_DYN main image plus a caller-supplied interpreter image and
//!   starts the tracee at the interpreter with the main image's PHDR auxv; it is
//!   host-verified with a synthetic interpreter, not a real dynamic loader.
//!   DT_NEEDED dependencies are loaded statically, with symbols resolved by the
//!   loader, when [`ProotRuntime::with_search_dirs`] supplies host directories;
//!   without one such a guest is rejected explicitly.
//! - `Tracee::inject_syscall` currently re-runs the original syscall once
//!   before the injected one and restores the original register set afterwards;
//!   injected syscalls are only used here for anonymous mappings whose
//!   duplication is harmless.
//! - On hosts that themselves run under an outer ptrace tool (such as the
//!   proot sandbox used for development), the outer tracer consumes the
//!   guest's `svc` exit syscall. In that environment the guest instructions
//!   execute but the process dies with SIGILL on the instruction following
//!   the syscall. `execute` reports this failure instead of claiming a guest
//!   exit code; the host tests assert exactly what is observable.
//!
//! [`interceptor::Interceptor`] adds a decision pipeline at syscall stops. It
//! reads numbers, translates paths, consults the ported extension decision
//! functions and writes back number rewrites and translated path arguments
//! (into a scratch page allocated inside the tracee). It does not execute
//! chained syscalls or fake a syscall result. The opt-in
//! [`Interceptor::apply_effects`](interceptor::Interceptor::apply_effects)
//! path applies a small set of stat-buffer-only effects through [`effects`].
//! The opt-in [`Interceptor::run_effects_cycle`](interceptor::Interceptor::run_effects_cycle)
//! carries the same ported effects to the **real** stat buffers of a traced
//! child: it notes the output pointer at a syscall-entry stop and patches the
//! buffer at the matching exit stop. Guest metadata, uid/gid rewrites, IPC,
//! chained syscalls and `/proc` emulation are still out of scope; the caller
//! supplies every field layout and ported input. See that module for details.
//!
//! [`chain::Chain`] is a separate, minimal facility for the one-to-many case:
//! it runs a caller-supplied list of host syscalls at consecutive syscall stops
//! and returns each raw result. [`chain::chain_stat_effect`] and
//! [`chain::chain_ipc_effect`] use it to run a real `newfstatat` or
//! `msgctl(IPC_STAT)` and apply the matching ported buffer effect. Neither
//! emulates guest metadata or IPC namespace state, guest IPC wake semantics or
//! extension decisions; every field layout and value is caller-supplied.

pub mod chain;
pub mod effects;
pub mod interceptor;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use proot_ptrace::{Tracee, WaitEvent};

/// Guest image state after its segments and stack have been injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestState {
    /// Address the tracee's PC is set to.
    pub entry: u64,
    /// Address the tracee's SP is set to (start of the guest stack image).
    pub sp: u64,
}

/// State of a prepared `PT_INTERP` guest: PC points at the interpreter while
/// the auxv describes the main image, as the ELF ABI requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterpGuestState {
    /// Interpreter entry point the tracee's PC is set to.
    pub entry: u64,
    /// Start of the built initial stack image.
    pub sp: u64,
    /// `AT_PHDR`: guest address of the main image's program headers.
    pub phdr: u64,
    /// `AT_ENTRY`: main image's guest entry point.
    pub main_entry: u64,
    /// Guest base the interpreter (and its own dependencies) were loaded at.
    pub interp_base: u64,
}

impl InterpGuestState {
    /// Register state in the form [`ProotRuntime::execute`] consumes.
    pub fn guest(&self) -> GuestState {
        GuestState {
            entry: self.entry,
            sp: self.sp,
        }
    }
}

// `Tracee::spawn` appends an empty argv entry, so `/bin/sleep` would reject
// its arguments; a shell with a compound command ignores it and stays alive.
const HOLDER: &str = "/bin/sh";
const HOLDER_ARGS: [&str; 2] = ["-c", "sleep 3600; :"];

/// Guest base for ET_DYN images: above mmap_min_addr and inside the address
/// range accepted by the host kernel (very high addresses fail with ENOMEM).
const PIE_BASE: u64 = 0x1000_0000;

const ET_DYN: u16 = 3;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

// Auxiliary vector tags from the Linux ELF ABI; proot-loader exposes AT_ENTRY
// and AT_PAGESZ only, and its write surface is outside this crate.
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;

const PROT_READ: u64 = libc::PROT_READ as u64;
const PROT_WRITE: u64 = libc::PROT_WRITE as u64;
const PROT_EXEC: u64 = libc::PROT_EXEC as u64;

// libc 0.2 exports MAP_FIXED_NOREPLACE only for `target_os = "linux"`/`"l4re"`,
// not Android. Alias libc where it exists so host behaviour is unchanged; on
// Android use the stable Linux mmap flag value.
#[cfg(all(not(target_arch = "arm"), target_os = "android"))]
const MAP_FIXED_NOREPLACE: libc::c_int = 0x100000;
#[cfg(all(not(target_arch = "arm"), not(target_os = "android")))]
const MAP_FIXED_NOREPLACE: libc::c_int = libc::MAP_FIXED_NOREPLACE;

// The x86_64-only register paths below also need NT_PRSTATUS; libc omits it on
// Android for every architecture (see the matching constant in proot-ptrace).
#[cfg(all(target_arch = "x86_64", target_os = "android"))]
const NT_PRSTATUS: libc::c_int = 1;
#[cfg(all(target_arch = "x86_64", not(target_os = "android")))]
const NT_PRSTATUS: libc::c_int = libc::NT_PRSTATUS;

/// Runs `program_path` as a guest ELF and returns its exit code.
pub struct ProotRuntime {
    search_dirs: Vec<PathBuf>,
}

impl Default for ProotRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ProotRuntime {
    pub fn new() -> Self {
        Self {
            search_dirs: Vec::new(),
        }
    }

    /// Adds host directories searched for DT_NEEDED dependencies. Without one,
    /// a guest that needs dependencies is rejected instead of half-loaded.
    pub fn with_search_dirs<I, P>(mut self, dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        self.search_dirs = dirs
            .into_iter()
            .map(|dir| dir.as_ref().to_path_buf())
            .collect();
        self
    }

    /// Spawns a tracee, loads the guest image, runs it and waits for its exit.
    #[cfg_attr(target_arch = "arm", allow(unreachable_code, unused_variables))]
    pub fn run(&self, program_path: &str) -> io::Result<i32> {
        #[cfg(target_arch = "arm")]
        return Err(io::Error::other("unsupported on 32-bit ARM"));
        let image = std::fs::read(program_path)?;
        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS)?;
        self.reach_exec_stop(&tracee)?;
        let state = self.prepare(&tracee, program_path, &image)?;
        self.execute(&tracee, &state)
    }

    /// Advances a freshly spawned tracee to the post-exec stop of the host
    /// helper, where its address space is stable and syscalls can be injected.
    pub fn reach_exec_stop(&self, tracee: &Tracee) -> io::Result<()> {
        tracee.set_options(libc::PTRACE_O_TRACEEXEC as libc::c_long)?;
        tracee.cont(None)?;
        match tracee.wait()? {
            // TRACEEXEC reports its event as SIGTRAP; no other trap is
            // expected between the spawn SIGSTOP and exec of the helper.
            WaitEvent::Stopped(libc::SIGTRAP) => Ok(()),
            WaitEvent::Exited(code) => Err(io::Error::other(format!(
                "helper exited before exec with code {code}"
            ))),
            WaitEvent::Signaled(signal) => Err(io::Error::other(format!(
                "helper died before exec with signal {signal}"
            ))),
            WaitEvent::Stopped(signal) => Err(io::Error::other(format!(
                "unexpected stop {signal} before exec"
            ))),
        }
    }

    /// Maps and fills the guest segments and stack, then sets PC/SP. The
    /// tracee must be stopped at a syscall stop (see `reach_exec_stop`).
    #[cfg_attr(target_arch = "arm", allow(unreachable_code, unused_variables))]
    pub fn prepare(
        &self,
        tracee: &Tracee,
        program_path: &str,
        image: &[u8],
    ) -> io::Result<GuestState> {
        #[cfg(target_arch = "arm")]
        return Err(io::Error::other("unsupported on 32-bit ARM"));
        let info = proot_elf::parse(image)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if info.machine != host_machine() || info.class != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest ELF architecture does not match the host",
            ));
        }
        if info.interp_range().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dynamic ELF interpreter is not supported by run(); use prepare_interp/run_interp with an explicitly supplied interpreter (real ld.so startup is not supported)",
            ));
        }

        let page = page_size()?;
        let base = if info.is_pie() { PIE_BASE } else { 0 };
        let entry = base
            .checked_add(info.entry)
            .ok_or_else(|| io::Error::other("guest entry overflow"))?;
        if entry == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest has no entry point",
            ));
        }

        let needed = proot_elf::needed_names(image, &info).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("guest DT_NEEDED is invalid: {error}"),
            )
        })?;
        if !needed.is_empty() && self.search_dirs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest has DT_NEEDED dependencies but no search path; use ProotRuntime::with_search_dirs",
            ));
        }

        // With a search path the loader walks DT_NEEDED and resolves symbols
        // across the whole set. Without one, a self-contained image takes the
        // original single-image relocation path.
        let objects = if self.search_dirs.is_empty() {
            let segments = proot_loader::relocated_segments(image, base).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("guest relocation failed: {error}"),
                )
            })?;
            vec![proot_loader::LoadedObject { base, segments }]
        } else {
            let dirs: Vec<&Path> = self.search_dirs.iter().map(|dir| dir.as_path()).collect();
            proot_loader::load_with_needed_at(
                image,
                std::path::Path::new(program_path),
                &dirs,
                base,
            )
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("guest dependency load failed: {error}"),
                )
            })?
        };
        if objects.is_empty() || objects[0].segments.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest ELF has no loadable file-backed segments",
            ));
        }
        let infos = if self.search_dirs.is_empty() {
            vec![info.clone()]
        } else {
            object_infos(image, &info, &self.search_dirs)?
        };
        if infos.len() != objects.len() {
            return Err(io::Error::other("guest dependency set changed during load"));
        }

        map_objects(tracee, &objects, &infos, page)?;

        // The stack image starts at `stack_base`; SP points at its first word
        // (argc), matching the Linux initial-stack layout.
        let stack_base = align_up(base.saturating_add(info.max_vaddr()), page)
            .and_then(|value| value.checked_add(page))
            .ok_or_else(|| io::Error::other("guest stack address overflow"))?;
        let stack = proot_loader::build_stack(
            stack_base,
            &[program_path],
            &[],
            &[
                (proot_loader::AT_PAGESZ, page),
                (proot_loader::AT_ENTRY, entry),
            ],
        );
        let stack_len = align_up(stack.len() as u64, page)
            .ok_or_else(|| io::Error::other("guest stack size overflow"))?;
        map_region(tracee, stack_base, stack_len, PROT_READ | PROT_WRITE)?;
        tracee.write_bytes(stack_base as usize, &stack)?;

        set_sp_pc(tracee, stack_base, entry)?;
        Ok(GuestState {
            entry,
            sp: stack_base,
        })
    }

    /// Spawns a tracee, loads an ET_DYN guest with `PT_INTERP` and its
    /// interpreter, starts at the interpreter and waits for its exit.
    ///
    /// `interpreter_path` is a **host** path to the interpreter image: no guest
    /// rootfs or `PT_INTERP` path translation is performed here. The synthetic
    /// host tests supply their own image; see `prepare_interp` for limits.
    #[cfg_attr(target_arch = "arm", allow(unreachable_code, unused_variables))]
    pub fn run_interp(&self, program_path: &str, interpreter_path: &Path) -> io::Result<i32> {
        #[cfg(target_arch = "arm")]
        return Err(io::Error::other("unsupported on 32-bit ARM"));
        let image = std::fs::read(program_path)?;
        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS)?;
        self.reach_exec_stop(&tracee)?;
        let state = self.prepare_interp(&tracee, program_path, &image, interpreter_path)?;
        self.execute(&tracee, &state.guest())
    }

    /// Maps an ET_DYN guest with `PT_INTERP` and a caller-supplied interpreter
    /// image, then sets PC to the interpreter entry and SP to a stack carrying
    /// the main image's `AT_PHDR`/`AT_PHENT`/`AT_PHNUM`/`AT_ENTRY` plus
    /// `AT_PAGESZ`/`AT_BASE`. The tracee must be stopped at a syscall stop (see
    /// `reach_exec_stop`); `execute` continues it.
    ///
    /// The main image and its DT_NEEDED closure are loaded with
    /// `proot_loader::load_with_needed_at`, so their relocations are resolved
    /// statically across that set. The interpreter is loaded the same way at a
    /// separate guest base after the main set. This is a **first-stage load**,
    /// not real `ld.so` startup:
    ///
    /// - A real dynamic loader would re-read the main PHDRs and redo
    ///   relocations with its own symbol search order; our static pass has
    ///   already bound them, and the interpreter cannot be told to skip that.
    /// - No `AT_RANDOM`, `AT_HWCAP`, `AT_SYSINFO_EHDR`, TLS, IFUNC, lazy PLT
    ///   binding or guest rootfs `PT_INTERP` path translation is provided.
    /// - If the interpreter itself has DT_NEEDED entries they are loaded a
    ///   second time at its own bases; shared library identity is not tracked.
    ///
    /// A synthetic interpreter whose entry is a plain exit trampoline is
    /// therefore the only fully host-verified case. Real `ld.so` guests stay
    /// rejected by [`ProotRuntime::run`] until those semantics exist.
    #[cfg_attr(target_arch = "arm", allow(unreachable_code, unused_variables))]
    pub fn prepare_interp(
        &self,
        tracee: &Tracee,
        program_path: &str,
        image: &[u8],
        interpreter_path: &Path,
    ) -> io::Result<InterpGuestState> {
        #[cfg(target_arch = "arm")]
        return Err(io::Error::other("unsupported on 32-bit ARM"));
        let info = proot_elf::parse(image)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if info.class != 2 || info.machine != host_machine() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest ELF architecture does not match the host",
            ));
        }
        if info.elf_type != ET_DYN || info.interp_range().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "prepare_interp needs an ET_DYN guest with PT_INTERP",
            ));
        }
        let page = page_size()?;
        let base = PIE_BASE;

        let needed = proot_elf::needed_names(image, &info).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("guest DT_NEEDED is invalid: {error}"),
            )
        })?;
        if !needed.is_empty() && self.search_dirs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest has DT_NEEDED dependencies but no search path; use ProotRuntime::with_search_dirs",
            ));
        }

        let interp_bytes = std::fs::read(interpreter_path)?;
        let interp_info = proot_elf::parse(&interp_bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if interp_info.class != 2 || interp_info.machine != host_machine() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interpreter ELF architecture does not match the host",
            ));
        }
        if interp_info.elf_type != ET_DYN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interpreter must be ET_DYN so it can be placed at a guest base",
            ));
        }

        let dirs: Vec<&Path> = self.search_dirs.iter().map(|dir| dir.as_path()).collect();
        let objects =
            proot_loader::load_with_needed_at(image, Path::new(program_path), &dirs, base)
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("guest dependency load failed: {error}"),
                    )
                })?;
        let infos = object_infos(image, &info, &self.search_dirs)?;
        if objects.is_empty() || objects[0].segments.is_empty() || infos.len() != objects.len() {
            return Err(io::Error::other("guest dependency set changed during load"));
        }
        let main_end = loaded_end(&objects, &infos)?;
        let interp_base = align_up(main_end, page)
            .and_then(|value| value.checked_add(page))
            .ok_or_else(|| io::Error::other("interpreter base overflow"))?;

        let interp_objects =
            proot_loader::load_with_needed_at(&interp_bytes, interpreter_path, &dirs, interp_base)
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("interpreter dependency load failed: {error}"),
                    )
                })?;
        let interp_infos = object_infos(&interp_bytes, &interp_info, &self.search_dirs)?;
        if interp_objects.is_empty()
            || interp_objects[0].segments.is_empty()
            || interp_infos.len() != interp_objects.len()
        {
            return Err(io::Error::other(
                "interpreter dependency set changed during load",
            ));
        }
        let interp_end = loaded_end(&interp_objects, &interp_infos)?;

        map_objects(tracee, &objects, &infos, page)?;
        map_objects(tracee, &interp_objects, &interp_infos, page)?;

        let phdr = phdr_address(&info, base)?;
        let main_entry = base
            .checked_add(info.entry)
            .ok_or_else(|| io::Error::other("guest entry overflow"))?;
        let entry = interp_base
            .checked_add(interp_info.entry)
            .ok_or_else(|| io::Error::other("interpreter entry overflow"))?;
        if entry == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "interpreter has no entry point",
            ));
        }

        let stack_base = align_up(interp_end, page)
            .and_then(|value| value.checked_add(page))
            .ok_or_else(|| io::Error::other("guest stack address overflow"))?;
        let stack = proot_loader::build_stack(
            stack_base,
            &[program_path],
            &[],
            &[
                (proot_loader::AT_PAGESZ, page),
                (AT_PHDR, phdr),
                (AT_PHENT, info.phentsize as u64),
                (AT_PHNUM, info.phnum as u64),
                (proot_loader::AT_ENTRY, main_entry),
                (AT_BASE, interp_base),
            ],
        );
        let stack_len = align_up(stack.len() as u64, page)
            .ok_or_else(|| io::Error::other("guest stack size overflow"))?;
        map_region(tracee, stack_base, stack_len, PROT_READ | PROT_WRITE)?;
        tracee.write_bytes(stack_base as usize, &stack)?;

        set_sp_pc(tracee, stack_base, entry)?;
        Ok(InterpGuestState {
            entry,
            sp: stack_base,
            phdr,
            main_entry,
            interp_base,
        })
    }

    /// Continues the prepared tracee and reports its exit code. A signal
    /// death is an error: it is not a guest exit code.
    #[cfg_attr(target_arch = "arm", allow(unreachable_code, unused_variables))]
    pub fn execute(&self, tracee: &Tracee, _state: &GuestState) -> io::Result<i32> {
        #[cfg(target_arch = "arm")]
        return Err(io::Error::other("unsupported on 32-bit ARM"));
        tracee.cont(None)?;
        for _ in 0..1000 {
            match tracee.wait()? {
                WaitEvent::Exited(code) => return Ok(code),
                WaitEvent::Signaled(signal) => {
                    return Err(io::Error::other(format!(
                        "guest terminated by signal {signal}"
                    )));
                }
                // Deliver ordinary signals; traps not caused by our injected
                // syscalls are resumed harmlessly.
                WaitEvent::Stopped(signal) => tracee.cont(Some(signal))?,
            }
        }
        Err(io::Error::other("guest did not exit"))
    }
}

/// Highest guest address covered by a loaded object set, used to place the
/// interpreter and stack above the main image without overlapping it.
fn loaded_end(
    objects: &[proot_loader::LoadedObject],
    infos: &[proot_elf::ElfInfo],
) -> io::Result<u64> {
    objects
        .iter()
        .zip(infos)
        .try_fold(0u64, |end, (object, info)| {
            object
                .base
                .checked_add(info.max_vaddr())
                .map(|value| end.max(value))
                .ok_or_else(|| io::Error::other("guest address overflow"))
        })
}

/// Guest address of the main image's program headers. `e_phoff` is a file
/// offset, so it is translated through the PT_LOAD that covers it instead of
/// being added to the base blindly.
fn phdr_address(info: &proot_elf::ElfInfo, base: u64) -> io::Result<u64> {
    let length = u64::from(info.phnum)
        .checked_mul(u64::from(info.phentsize))
        .ok_or_else(|| io::Error::other("program header table size overflow"))?;
    let segment = info
        .load_segments()
        .into_iter()
        .find(|segment| {
            info.phoff >= segment.offset
                && length <= segment.filesz.saturating_sub(info.phoff - segment.offset)
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "program headers are not inside a file-backed PT_LOAD",
            )
        })?;
    let vaddr = segment
        .vaddr
        .checked_add(info.phoff - segment.offset)
        .ok_or_else(|| io::Error::other("program header address overflow"))?;
    base.checked_add(vaddr)
        .ok_or_else(|| io::Error::other("program header address overflow"))
}

/// One anonymous mapping per page group, filled with POKEDATA and then
/// restricted to each object's final segment permissions.
fn map_objects(
    tracee: &Tracee,
    objects: &[proot_loader::LoadedObject],
    infos: &[proot_elf::ElfInfo],
    page: u64,
) -> io::Result<()> {
    for (object, obj_info) in objects.iter().zip(infos) {
        let mut group_flags: BTreeMap<u64, u32> = Default::default();
        for segment in obj_info.load_segments() {
            group_flags
                .entry(segment.vaddr.saturating_add(object.base) / page * page)
                .and_modify(|flags| *flags |= segment.flags)
                .or_insert(segment.flags);
        }
        let groups: Vec<(u64, u64)> = proot_elf::load_groups(obj_info, page)
            .into_iter()
            .map(|(start, end)| (start + object.base, end + object.base))
            .collect();
        for (start, end) in &groups {
            map_region(tracee, *start, end - start, PROT_READ | PROT_WRITE)?;
        }
        for (address, bytes) in &object.segments {
            let address = usize::try_from(*address)
                .map_err(|_| io::Error::other("guest address does not fit usize"))?;
            tracee.write_bytes(address, bytes)?;
        }
        for (start, end) in groups {
            let prot = group_flags
                .get(&start)
                .map(|flags| segment_prot(*flags))
                .unwrap_or(PROT_READ);
            protect_region(tracee, start, end - start, prot)?;
        }
    }
    Ok(())
}

fn host_machine() -> u16 {
    match std::env::consts::ARCH {
        "aarch64" => 183, // EM_AARCH64
        "x86_64" => 62,   // EM_X86_64
        _ => 0,
    }
}

/// Re-reads DT_NEEDED files in the loader's depth-first order so every loaded
/// object's ELF headers are available for mapping permissions. `LoadedObject`
/// carries bases and bytes but not the PT_LOAD flags this needs.
fn object_infos(
    image: &[u8],
    main: &proot_elf::ElfInfo,
    search_dirs: &[PathBuf],
) -> io::Result<Vec<proot_elf::ElfInfo>> {
    fn visit(
        bytes: &[u8],
        info: &proot_elf::ElfInfo,
        search_dirs: &[PathBuf],
        infos: &mut Vec<proot_elf::ElfInfo>,
        seen: &mut BTreeSet<String>,
        depth: usize,
    ) -> io::Result<()> {
        if depth > 16 {
            return Err(io::Error::other("guest DT_NEEDED depth limit exceeded"));
        }
        let names = proot_elf::needed_names(bytes, info)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        for name in names {
            if !seen.insert(name.clone()) {
                continue;
            }
            let bytes = search_dirs
                .iter()
                .find_map(|dir| std::fs::read(dir.join(&name)).ok())
                .ok_or_else(|| io::Error::other(format!("guest dependency {name} not found")))?;
            let dep = proot_elf::parse(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            infos.push(dep.clone());
            visit(&bytes, &dep, search_dirs, infos, seen, depth + 1)?;
        }
        Ok(())
    }

    let mut infos = vec![main.clone()];
    let mut seen = BTreeSet::new();
    visit(image, main, search_dirs, &mut infos, &mut seen, 0)?;
    Ok(infos)
}

fn page_size() -> io::Result<u64> {
    // SAFETY: sysconf has no preconditions; it returns -1 on failure.
    let value = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if value <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value as u64)
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    value
        .checked_add(alignment - 1)
        .map(|v| v / alignment * alignment)
}

fn segment_prot(flags: u32) -> u64 {
    let mut prot = 0;
    if flags & PF_R != 0 {
        prot |= PROT_READ;
    }
    if flags & PF_W != 0 {
        prot |= PROT_WRITE;
    }
    if flags & PF_X != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

fn syscall_result(value: u64, operation: &str) -> io::Result<u64> {
    if (value as i64) < 0 && (value as i64) >= -4095 {
        return Err(io::Error::from_raw_os_error((!value + 1) as i32));
    }
    if value == u64::MAX {
        return Err(io::Error::other(format!("{operation} failed")));
    }
    Ok(value)
}

/// Injects `mmap(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE)` in the
/// tracee. `MAP_FIXED_NOREPLACE` keeps unrelated inherited mappings intact.
#[cfg(not(target_arch = "arm"))]
fn map_region(tracee: &Tracee, address: u64, length: u64, prot: u64) -> io::Result<()> {
    let flags = libc::MAP_PRIVATE as u64 | libc::MAP_ANONYMOUS as u64 | MAP_FIXED_NOREPLACE as u64;
    let result = tracee.inject_syscall(
        libc::SYS_mmap as u64,
        &[address, length, prot, flags, u64::MAX, 0],
    )?;
    let mapped = syscall_result(result, "mmap")?;
    if mapped != address {
        return Err(io::Error::other(format!(
            "mmap returned {mapped:#x}, expected {address:#x}"
        )));
    }
    Ok(())
}

#[cfg(target_arch = "arm")]
fn map_region(_tracee: &Tracee, _address: u64, _length: u64, _prot: u64) -> io::Result<()> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

fn protect_region(tracee: &Tracee, address: u64, length: u64, prot: u64) -> io::Result<()> {
    let result =
        tracee.inject_syscall(libc::SYS_mprotect as u64, &[address, length, prot, 0, 0, 0])?;
    syscall_result(result, "mprotect")?;
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn set_sp_pc(tracee: &Tracee, sp: u64, pc: u64) -> io::Result<()> {
    // SAFETY invariant: the tracee is stopped under our ptrace ownership, so
    // `set_instruction_pointer` may write its NT_PRSTATUS register set.
    tracee.set_instruction_pointer(sp, pc)
}

#[cfg(target_arch = "x86_64")]
fn set_sp_pc(tracee: &Tracee, sp: u64, pc: u64) -> io::Result<()> {
    let mut registers: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: (&mut registers as *mut libc::user_regs_struct).cast(),
        iov_len: std::mem::size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: iovec points to a live register buffer; pid is our own tracee,
    // stopped under ptrace, so GETREGSET/SETREGSET are valid.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            tracee.pid(),
            NT_PRSTATUS as *mut libc::c_void,
            (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    registers.rsp = sp;
    registers.rip = pc;
    let mut put = libc::iovec {
        iov_base: (&registers as *const libc::user_regs_struct)
            .cast_mut()
            .cast::<libc::c_void>(),
        iov_len: std::mem::size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: iovec points to a fully initialized register buffer and the
    // tracee is stopped and owned by this tracer.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            tracee.pid(),
            NT_PRSTATUS as *mut libc::c_void,
            (&mut put as *mut libc::iovec).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_arch = "arm")]
fn set_sp_pc(_tracee: &Tracee, _sp: u64, _pc: u64) -> io::Result<()> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

#[cfg(all(test, target_arch = "aarch64"))]
fn sp_pc(tracee: &Tracee) -> io::Result<(u64, u64)> {
    // SAFETY invariant: stopped tracee owned by this tracer; see above.
    tracee.instruction_pointer()
}

#[cfg(all(test, target_arch = "x86_64"))]
#[expect(
    dead_code,
    reason = "used by host tests only on some architectures; kept for x86_64 parity"
)]
fn sp_pc(tracee: &Tracee) -> io::Result<(u64, u64)> {
    let mut registers: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: (&mut registers as *mut libc::user_regs_struct).cast(),
        iov_len: std::mem::size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: iovec points to a live register buffer; pid is our stopped tracee.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            tracee.pid(),
            NT_PRSTATUS as *mut libc::c_void,
            (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((registers.rsp, registers.rip))
}

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    // ptrace stop accounting is process-global; parallel tests steal each
    // other's stops, so every test in this crate must hold this lock.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use super::*;

    /// Builds a static ELF64 guest whose only PT_LOAD code executes the
    /// architecture's `exit(0)` trampoline supplied by proot-loader.
    #[cfg(target_arch = "aarch64")]
    fn static_exit_elf() -> Vec<u8> {
        let page = page_size().expect("page size") as usize;
        let base = 0x1000_0000u64;
        let code_offset = 0x78usize;
        let image_len = page as u64;
        let mut image = vec![0u8; page];
        image[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        image[4] = 2; // ELFCLASS64
        image[5] = 1; // ELFDATA2LSB
        image[6] = 1; // EV_CURRENT
        image[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        image[18..20].copy_from_slice(&host_machine().to_le_bytes());
        image[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        image[24..32].copy_from_slice(&(base + code_offset as u64).to_le_bytes());
        image[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        image[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        image[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        image[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let header = &mut image[64..120];
        header[..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        header[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        header[8..16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        header[16..24].copy_from_slice(&base.to_le_bytes());
        header[24..32].copy_from_slice(&base.to_le_bytes());
        header[32..40].copy_from_slice(&image_len.to_le_bytes());
        header[40..48].copy_from_slice(&image_len.to_le_bytes());
        header[48..56].copy_from_slice(&(page as u64).to_le_bytes());
        image[code_offset..code_offset + proot_loader::AARCH64_EXIT_TRAMPOLINE.len()]
            .copy_from_slice(proot_loader::AARCH64_EXIT_TRAMPOLINE);
        image
    }

    fn temp_dir() -> std::path::PathBuf {
        let preferred = "/data/user/0/com.piuterm.app/tmp/opencode";
        let path = std::path::Path::new(preferred);
        if path.is_dir() {
            path.to_path_buf()
        } else {
            std::env::temp_dir()
        }
    }

    fn write_guest(name: &str, image: &[u8]) -> std::path::PathBuf {
        let path = temp_dir().join(format!("proot-runtime-{}-{name}", std::process::id()));
        std::fs::write(&path, image).expect("write guest");
        path
    }

    #[cfg(target_arch = "aarch64")]
    fn prepare_static_guest(name: &str) -> (Tracee, Vec<u8>, std::path::PathBuf, GuestState) {
        let image = static_exit_elf();
        let path = write_guest(name, &image);
        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS).expect("spawn holder");
        let runtime = ProotRuntime::new();
        runtime.reach_exec_stop(&tracee).expect("exec stop");
        let state = runtime
            .prepare(&tracee, path.to_str().expect("utf8 path"), &image)
            .expect("prepare");
        (tracee, image, path, state)
    }

    /// Proves (a) mappings, (b) guest bytes, (c) SP/PC and (d) child reaping.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn prepared_guest_has_mappings_bytes_and_registers() {
        let _guard = crate::test_lock();
        use proot_loader::{AT_ENTRY, AT_PAGESZ};

        let (tracee, image, path, state) = prepare_static_guest("prepared");
        let info = proot_elf::parse(&image).expect("parse guest");
        let page = page_size().expect("page size");

        // (a) Injected mappings exist at the guest addresses.
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid())).expect("maps");
        for (start, end) in proot_elf::load_groups(&info, page) {
            assert!(
                maps.lines().any(|line| {
                    let range = line.split_whitespace().next().unwrap_or("");
                    let mut parts = range.split('-');
                    let lo = u64::from_str_radix(parts.next().unwrap_or(""), 16).unwrap_or(0);
                    let hi = u64::from_str_radix(parts.next().unwrap_or(""), 16).unwrap_or(0);
                    lo <= start && hi >= end
                }),
                "missing mapping for {start:#x}..{end:#x}"
            );
        }

        // (b) Segment bytes and the built stack are present in tracee memory.
        for (address, bytes) in proot_loader::load_segments(&image, 0) {
            assert_eq!(
                tracee
                    .read_bytes(address as usize, bytes.len())
                    .expect("read segment"),
                bytes
            );
        }
        assert_eq!(tracee.peek_word(state.sp as usize).expect("argc"), 1);
        // argc, argv[0], argv NULL, envp NULL, then the auxv pairs.
        let auxv = state.sp + 4 * 8;
        assert_eq!(
            tracee.peek_word(auxv as usize).expect("AT_PAGESZ"),
            AT_PAGESZ
        );
        assert_eq!(
            tracee.peek_word(auxv as usize + 16).expect("AT_ENTRY"),
            AT_ENTRY
        );

        // (c) PC/SP point at the guest entry and stack.
        assert_eq!(sp_pc(&tracee).expect("registers"), (state.sp, state.entry));

        // (d) The tracee is reaped after being continued. Under this host's
        // outer proot tracer the guest exits via SIGILL; a clean guest exit
        // is not observable here (see the module documentation).
        let runtime = ProotRuntime::new();
        let result = runtime.execute(&tracee, &state);
        assert!(result.is_err(), "unexpected clean guest exit: {result:?}");
        assert!(tracee.kill(0).is_err(), "tracee was not reaped");
        let _ = std::fs::remove_file(path);
    }

    /// The guest's first three instructions actually execute: the SIGILL stop
    /// is reported at `entry + 12`, after the trampoline's `svc`. The outer
    /// tracer cancels the exit syscall, so no guest exit code is claimed.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn guest_instructions_run_up_to_its_exit_syscall() {
        let _guard = crate::test_lock();
        let (tracee, _image, path, state) = prepare_static_guest("entry");
        tracee.cont(None).expect("continue");
        let event = tracee.wait().expect("guest stop");
        let expected = state.entry + proot_loader::AARCH64_EXIT_TRAMPOLINE.len() as u64;
        match event {
            WaitEvent::Stopped(libc::SIGILL) => {
                assert_eq!(sp_pc(&tracee).expect("registers").1, expected);
            }
            WaitEvent::Exited(code) => {
                // On an untraced host the guest would exit cleanly here.
                assert_eq!(code, 0);
            }
            other => panic!("unexpected guest event: {other:?}"),
        }
        let _ = tracee.kill(libc::SIGKILL);
        let _ = tracee.wait();
        let _ = std::fs::remove_file(path);
    }

    /// `run()` is callable end to end. On a host without an outer tracer the
    /// static guest exits 0; under the development sandbox its exit syscall is
    /// cancelled, so the error must name the signal rather than invent a code.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn run_reports_a_clean_exit_or_a_signal() {
        let _guard = crate::test_lock();
        let path = write_guest("run", &static_exit_elf());
        let result = ProotRuntime::new().run(path.to_str().expect("utf8 path"));
        match result {
            Ok(0) => {}
            Err(error) if error.to_string().contains("signal") => {}
            other => panic!("unexpected run result: {other:?}"),
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn run_rejects_non_elf_program() {
        let _guard = crate::test_lock();
        let path = write_guest("invalid", b"not an elf");
        assert!(
            ProotRuntime::new()
                .run(path.to_str().expect("utf8 path"))
                .is_err()
        );
        let _ = std::fs::remove_file(path);
    }

    /// Documents why `/bin/true` cannot be used as the first guest: it is a
    /// dynamically linked PIE and needs a dynamic linker/relocation pass.
    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn dynamic_bin_true_is_rejected_before_execution() {
        let _guard = crate::test_lock();
        if !std::path::Path::new("/bin/true").exists() {
            return;
        }
        let error = ProotRuntime::new()
            .run("/bin/true")
            .expect_err("dynamic guest");
        assert!(
            error
                .to_string()
                .contains("dynamic ELF interpreter is not supported by run()"),
            "unexpected error: {error}"
        );
    }

    // Layout of the synthetic ET_DYN images used by the DT_NEEDED tests. One
    // PT_LOAD maps file offset 0 at link-time vaddr SYNTH_LOAD_VADDR.
    #[cfg(target_arch = "aarch64")]
    const SYNTH_LOAD_VADDR: u64 = 0x1_0000;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_DYN: usize = 0x100;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_RELA: usize = 0x200;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_TARGET: usize = 0x280;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_SYMTAB: usize = 0x300;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_STRTAB: usize = 0x400;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_HASH: usize = 0x480;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_CODE: usize = 0x500;
    #[cfg(target_arch = "aarch64")]
    const SYNTH_LEN: usize = 0x600;
    #[cfg(target_arch = "aarch64")]
    const R_GLOB_DAT: u64 = 1025;

    #[cfg(target_arch = "aarch64")]
    fn synth_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Minimal ET_DYN ELF64 with one PT_LOAD, PT_DYNAMIC, a SysV hash and one
    /// dynamic symbol. `needed` appends a DT_NEEDED name; `relocate` adds a
    /// GLOB_DAT patch writing the symbol's resolved guest address to the target
    /// word.
    #[cfg(target_arch = "aarch64")]
    fn synthetic_dyn_elf(
        symbol: &str,
        defined: bool,
        value: u64,
        needed: Option<&str>,
        relocate: bool,
    ) -> Vec<u8> {
        use proot_elf::{
            DT_HASH, DT_NEEDED, DT_RELA, DT_RELAENT, DT_RELASZ, DT_STRSZ, DT_STRTAB, DT_SYMENT,
            DT_SYMTAB,
        };

        let mut bytes = vec![0u8; SYNTH_LEN];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // ELFDATA2LSB
        bytes[6] = 1; // EV_CURRENT
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        bytes[18..20].copy_from_slice(&host_machine().to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&(SYNTH_LOAD_VADDR + SYNTH_CODE as u64).to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PT_LOAD: R|X, file offset 0 at SYNTH_LOAD_VADDR.
        let load = 64;
        bytes[load..load + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[load + 4..load + 8].copy_from_slice(&5u32.to_le_bytes());
        bytes[load + 8..load + 16].copy_from_slice(&0u64.to_le_bytes());
        bytes[load + 16..load + 24].copy_from_slice(&SYNTH_LOAD_VADDR.to_le_bytes());
        bytes[load + 24..load + 32].copy_from_slice(&SYNTH_LOAD_VADDR.to_le_bytes());
        bytes[load + 32..load + 40].copy_from_slice(&(SYNTH_LEN as u64).to_le_bytes());
        bytes[load + 40..load + 48].copy_from_slice(&(SYNTH_LEN as u64).to_le_bytes());
        bytes[load + 48..load + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        // .dynstr: leading NUL, symbol name, optional dependency name.
        let mut cursor = 1usize;
        bytes[SYNTH_STRTAB + cursor..SYNTH_STRTAB + cursor + symbol.len() + 1]
            .copy_from_slice(&[symbol.as_bytes(), &[0]].concat());
        let name_offset = cursor as u32;
        cursor += symbol.len() + 1;
        let needed_offset = needed.map(|name| {
            let offset = cursor as u32;
            bytes[SYNTH_STRTAB + cursor..SYNTH_STRTAB + cursor + name.len() + 1]
                .copy_from_slice(&[name.as_bytes(), &[0]].concat());
            cursor += name.len() + 1;
            offset
        });

        // .dynsym: index 0 is the reserved null symbol.
        let at = SYNTH_SYMTAB + 24;
        bytes[at..at + 4].copy_from_slice(&name_offset.to_le_bytes());
        bytes[at + 4] = 0x12; // STB_GLOBAL | STT_FUNC
        bytes[at + 6..at + 8].copy_from_slice(&(if defined { 1u16 } else { 0u16 }).to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());

        // SysV hash: one bucket pointing at symbol index 1, two chain entries.
        synth_u32(&mut bytes, SYNTH_HASH, 1);
        synth_u32(&mut bytes, SYNTH_HASH + 4, 2);
        synth_u32(&mut bytes, SYNTH_HASH + 8, 1);

        let mut tags = vec![
            (DT_HASH, SYNTH_LOAD_VADDR + SYNTH_HASH as u64),
            (DT_SYMTAB, SYNTH_LOAD_VADDR + SYNTH_SYMTAB as u64),
            (DT_STRTAB, SYNTH_LOAD_VADDR + SYNTH_STRTAB as u64),
            (DT_STRSZ, cursor as u64),
            (DT_SYMENT, 24),
        ];
        if let Some(offset) = needed_offset {
            tags.push((DT_NEEDED, offset as u64));
        }
        if relocate {
            tags.extend_from_slice(&[
                (DT_RELA, SYNTH_LOAD_VADDR + SYNTH_RELA as u64),
                (DT_RELASZ, 24),
                (DT_RELAENT, 24),
            ]);
            bytes[SYNTH_RELA..SYNTH_RELA + 8]
                .copy_from_slice(&(SYNTH_LOAD_VADDR + SYNTH_TARGET as u64).to_le_bytes());
            bytes[SYNTH_RELA + 8..SYNTH_RELA + 16]
                .copy_from_slice(&((1u64 << 32) | R_GLOB_DAT).to_le_bytes());
        }

        // PT_DYNAMIC covering the tag array plus DT_NULL.
        let dyn_at = 64 + 56;
        bytes[dyn_at..dyn_at + 4].copy_from_slice(&2u32.to_le_bytes());
        bytes[dyn_at + 4..dyn_at + 8].copy_from_slice(&4u32.to_le_bytes());
        bytes[dyn_at + 8..dyn_at + 16].copy_from_slice(&(SYNTH_DYN as u64).to_le_bytes());
        bytes[dyn_at + 16..dyn_at + 24]
            .copy_from_slice(&(SYNTH_LOAD_VADDR + SYNTH_DYN as u64).to_le_bytes());
        bytes[dyn_at + 24..dyn_at + 32]
            .copy_from_slice(&(SYNTH_LOAD_VADDR + SYNTH_DYN as u64).to_le_bytes());
        let dyn_size = ((tags.len() + 1) * 16) as u64;
        bytes[dyn_at + 32..dyn_at + 40].copy_from_slice(&dyn_size.to_le_bytes());
        bytes[dyn_at + 40..dyn_at + 48].copy_from_slice(&dyn_size.to_le_bytes());
        bytes[dyn_at + 48..dyn_at + 56].copy_from_slice(&8u64.to_le_bytes());
        for (index, (tag, value)) in tags.iter().enumerate() {
            let at = SYNTH_DYN + index * 16;
            bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    /// Asserts a tracee mapping covers `[start, end)`.
    #[cfg(target_arch = "aarch64")]
    fn assert_mapping(tracee: &Tracee, start: u64, end: u64) {
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", tracee.pid())).expect("maps");
        assert!(
            maps.lines().any(|line| {
                let range = line.split_whitespace().next().unwrap_or("");
                let mut parts = range.split('-');
                let lo = u64::from_str_radix(parts.next().unwrap_or(""), 16).unwrap_or(0);
                let hi = u64::from_str_radix(parts.next().unwrap_or(""), 16).unwrap_or(0);
                lo <= start && hi >= end
            }),
            "missing mapping for {start:#x}..{end:#x}"
        );
    }

    /// Proves DT_NEEDED loading maps both objects, resolves the dependency's
    /// symbol into the main image and sets PC/SP to the main entry. It does
    /// not claim the guest runs: the outer sandbox tracer blocks its exit.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn needed_dependency_is_mapped_and_its_symbol_resolved() {
        let _guard = crate::test_lock();
        let dep_value = SYNTH_LOAD_VADDR + 0x100;
        let dir = temp_dir().join(format!("proot-runtime-needed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let dep = synthetic_dyn_elf("dep_fn", true, dep_value, None, false);
        std::fs::write(dir.join("libdep.so"), &dep).expect("write dependency");
        let main = synthetic_dyn_elf("dep_fn", false, 0, Some("libdep.so"), true);
        let main_path = dir.join("guest");
        std::fs::write(&main_path, &main).expect("write guest");

        let objects =
            proot_loader::load_with_needed(&main, &[dir.as_path()], PIE_BASE).expect("load set");
        assert_eq!(objects.len(), 2);
        let main_base = objects[0].base;
        let dep_base = objects[1].base;

        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS).expect("spawn holder");
        let runtime = ProotRuntime::new().with_search_dirs([dir.as_path()]);
        runtime.reach_exec_stop(&tracee).expect("exec stop");
        let state = runtime
            .prepare(&tracee, main_path.to_str().expect("utf8 path"), &main)
            .expect("prepare");

        // Both objects are mapped and their file-backed bytes are present.
        assert_mapping(
            &tracee,
            main_base + SYNTH_LOAD_VADDR,
            main_base + SYNTH_LOAD_VADDR + SYNTH_LEN as u64,
        );
        assert_mapping(
            &tracee,
            dep_base + SYNTH_LOAD_VADDR,
            dep_base + SYNTH_LOAD_VADDR + SYNTH_LEN as u64,
        );
        assert_eq!(
            tracee
                .read_bytes((dep_base + SYNTH_LOAD_VADDR) as usize, 4)
                .expect("dependency bytes"),
            b"\x7fELF"
        );
        // The main image's GLOB_DAT slot holds the dependency symbol's guest
        // address, i.e. the relocation was resolved across the whole set.
        assert_eq!(
            tracee
                .read_bytes(
                    (main_base + SYNTH_LOAD_VADDR + SYNTH_TARGET as u64) as usize,
                    8
                )
                .expect("relocated word"),
            (dep_base + dep_value).to_le_bytes()
        );

        assert_eq!(
            state.entry,
            main_base + proot_elf::parse(&main).expect("main").entry
        );
        assert_eq!(sp_pc(&tracee).expect("registers"), (state.sp, state.entry));

        let _ = tracee.kill(libc::SIGKILL);
        let _ = tracee.wait();
        std::fs::remove_dir_all(&dir).expect("remove temp dir");
    }

    /// A dynamic PIE with DT_NEEDED but no search path is rejected explicitly
    /// instead of reporting an image-local undefined symbol.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn needed_without_search_path_is_rejected_explicitly() {
        let _guard = crate::test_lock();
        let main = synthetic_dyn_elf("dep_fn", false, 0, Some("libdep.so"), true);
        let path = write_guest("no-search", &main);
        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS).expect("spawn holder");
        let runtime = ProotRuntime::new();
        runtime.reach_exec_stop(&tracee).expect("exec stop");
        let error = runtime
            .prepare(&tracee, path.to_str().expect("utf8 path"), &main)
            .expect_err("DT_NEEDED without a search path");
        assert!(
            error.to_string().contains("no search path"),
            "unexpected error: {error}"
        );
        let _ = tracee.kill(libc::SIGKILL);
        let _ = tracee.wait();
        let _ = std::fs::remove_file(path);
    }

    // PT_INTERP host tests. The "interpreter" is a synthetic ET_DYN image whose
    // entry is the three-instruction exit trampoline, so the mappings, register
    // handoff and auxv can be observed without claiming real ld.so behaviour.
    #[cfg(target_arch = "aarch64")]
    const SYNTH_INTERP_OFFSET: usize = 0x580;

    /// Adds a PT_INTERP header to the synthetic ET_DYN image. The path is a
    /// host path to the interpreter image supplied by the caller.
    #[cfg(target_arch = "aarch64")]
    fn synthetic_interp_main(interp_path: &str) -> Vec<u8> {
        let mut bytes = synthetic_dyn_elf("self_fn", true, SYNTH_LOAD_VADDR + 0x100, None, true);
        let path_len = interp_path.len() + 1;
        assert!(path_len <= SYNTH_LEN - SYNTH_INTERP_OFFSET);
        bytes[56..58].copy_from_slice(&3u16.to_le_bytes()); // three program headers
        let header = 64 + 2 * 56;
        bytes[header..header + 4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        bytes[header + 4..header + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        bytes[header + 8..header + 16].copy_from_slice(&(SYNTH_INTERP_OFFSET as u64).to_le_bytes());
        bytes[header + 24..header + 32].copy_from_slice(&(path_len as u64).to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&(path_len as u64).to_le_bytes());
        bytes[header + 48..header + 56].copy_from_slice(&8u64.to_le_bytes());
        bytes[SYNTH_INTERP_OFFSET..SYNTH_INTERP_OFFSET + path_len]
            .copy_from_slice(&[interp_path.as_bytes(), &[0]].concat());
        bytes
    }

    /// Synthetic ET_DYN interpreter: one PT_LOAD and an entry that immediately
    /// executes the AArch64 `exit(0)` trampoline.
    #[cfg(target_arch = "aarch64")]
    fn synthetic_interpreter() -> Vec<u8> {
        let mut bytes = vec![0u8; SYNTH_LEN];
        bytes[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        bytes[18..20].copy_from_slice(&host_machine().to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&(SYNTH_LOAD_VADDR + SYNTH_CODE as u64).to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        let load = 64;
        bytes[load..load + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[load + 4..load + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
        bytes[load + 16..load + 24].copy_from_slice(&SYNTH_LOAD_VADDR.to_le_bytes());
        bytes[load + 24..load + 32].copy_from_slice(&SYNTH_LOAD_VADDR.to_le_bytes());
        bytes[load + 32..load + 40].copy_from_slice(&(SYNTH_LEN as u64).to_le_bytes());
        bytes[load + 40..load + 48].copy_from_slice(&(SYNTH_LEN as u64).to_le_bytes());
        bytes[load + 48..load + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[SYNTH_CODE..SYNTH_CODE + proot_loader::AARCH64_EXIT_TRAMPOLINE.len()]
            .copy_from_slice(proot_loader::AARCH64_EXIT_TRAMPOLINE);
        bytes
    }

    #[cfg(target_arch = "aarch64")]
    fn write_interp_guest(name: &str) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
        let dir = temp_dir().join(format!(
            "proot-runtime-interp-{name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let interp_path = dir.join("synthetic-ld.so");
        std::fs::write(&interp_path, synthetic_interpreter()).expect("write interpreter");
        let main = synthetic_interp_main(interp_path.to_str().expect("utf8 path"));
        let main_path = dir.join("guest");
        std::fs::write(&main_path, &main).expect("write guest");
        (main_path, interp_path, main)
    }

    #[cfg(target_arch = "aarch64")]
    fn prepare_interp_guest(name: &str) -> (Tracee, std::path::PathBuf, InterpGuestState) {
        let (main_path, interp_path, main) = write_interp_guest(name);
        let tracee = Tracee::spawn(HOLDER, &HOLDER_ARGS).expect("spawn holder");
        let runtime = ProotRuntime::new();
        runtime.reach_exec_stop(&tracee).expect("exec stop");
        let state = runtime
            .prepare_interp(
                &tracee,
                main_path.to_str().expect("utf8 path"),
                &main,
                &interp_path,
            )
            .expect("prepare interp guest");
        (tracee, main_path, state)
    }

    /// Proves the first-stage PT_INTERP load: both images are mapped, the main
    /// image's relocations were applied by `load_with_needed_at`, PC is at the
    /// interpreter and the stack carries the main image's PHDR auxv.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn interp_guest_has_both_mappings_relocations_and_phdr_auxv() {
        let _guard = crate::test_lock();
        let (tracee, main_path, state) = prepare_interp_guest("prepared");
        let page = page_size().expect("page size");

        assert_mapping(
            &tracee,
            PIE_BASE + SYNTH_LOAD_VADDR,
            PIE_BASE + SYNTH_LOAD_VADDR + SYNTH_LEN as u64,
        );
        assert_mapping(
            &tracee,
            state.interp_base + SYNTH_LOAD_VADDR,
            state.interp_base + SYNTH_LOAD_VADDR + SYNTH_LEN as u64,
        );
        assert_eq!(
            tracee
                .read_bytes(
                    (state.interp_base + SYNTH_LOAD_VADDR + SYNTH_CODE as u64) as usize,
                    12
                )
                .expect("interpreter trampoline"),
            proot_loader::AARCH64_EXIT_TRAMPOLINE
        );
        let main_value = SYNTH_LOAD_VADDR + 0x100;
        assert_eq!(
            tracee
                .read_bytes(
                    (PIE_BASE + SYNTH_LOAD_VADDR + SYNTH_TARGET as u64) as usize,
                    8
                )
                .expect("relocated word"),
            (PIE_BASE + main_value).to_le_bytes()
        );

        let guest_bytes = std::fs::read(&main_path).expect("guest file");
        let info = proot_elf::parse(&guest_bytes).expect("main");
        assert_eq!(
            proot_elf::interpreter_string(&guest_bytes, &info),
            Some(
                main_path
                    .with_file_name("synthetic-ld.so")
                    .to_str()
                    .expect("utf8 path")
                    .to_owned()
            )
        );
        assert_eq!(state.phdr, PIE_BASE + SYNTH_LOAD_VADDR + info.phoff);
        assert_eq!(state.main_entry, PIE_BASE + info.entry);
        assert_eq!(
            tracee
                .read_bytes((PIE_BASE + SYNTH_LOAD_VADDR) as usize, 4)
                .expect("mapped ELF header"),
            b"\x7fELF"
        );
        // AT_PHDR points at the first program header (p_type = PT_LOAD).
        assert_eq!(
            tracee
                .read_bytes(state.phdr as usize, 4)
                .expect("mapped program headers"),
            1u32.to_le_bytes()
        );
        assert_eq!(
            state.entry,
            state.interp_base + SYNTH_LOAD_VADDR + SYNTH_CODE as u64
        );

        let auxv = |offset: u64| {
            tracee
                .peek_word((state.sp + offset) as usize)
                .expect("auxv word")
        };
        assert_eq!(auxv(0), 1); // argc
        for (offset, expected) in [
            (32, proot_loader::AT_PAGESZ),
            (40, page),
            (48, AT_PHDR),
            (56, state.phdr),
            (64, AT_PHENT),
            (72, u64::from(info.phentsize)),
            (80, AT_PHNUM),
            (88, u64::from(info.phnum)),
            (96, proot_loader::AT_ENTRY),
            (104, state.main_entry),
            (112, AT_BASE),
            (120, state.interp_base),
        ] {
            assert_eq!(auxv(offset), expected, "auxv word at offset {offset}");
        }
        assert_eq!(sp_pc(&tracee).expect("registers"), (state.sp, state.entry));

        let _ = tracee.kill(libc::SIGKILL);
        let _ = tracee.wait();
        std::fs::remove_dir_all(main_path.parent().expect("temp dir")).expect("remove temp dir");
    }

    /// The interpreter's instructions really start executing: the outer
    /// sandbox tracer cancels its `svc`, so the SIGILL stop is reported at
    /// `entry + 12`. No clean guest exit is claimed in that environment.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn interp_entry_instructions_execute() {
        let _guard = crate::test_lock();
        let (tracee, main_path, state) = prepare_interp_guest("entry");
        tracee.cont(None).expect("continue");
        match tracee.wait().expect("guest stop") {
            WaitEvent::Stopped(libc::SIGILL) => {
                assert_eq!(
                    sp_pc(&tracee).expect("registers").1,
                    state.entry + proot_loader::AARCH64_EXIT_TRAMPOLINE.len() as u64
                );
            }
            WaitEvent::Exited(0) => {}
            other => panic!("unexpected guest event: {other:?}"),
        }
        let _ = tracee.kill(libc::SIGKILL);
        let _ = tracee.wait();
        std::fs::remove_dir_all(main_path.parent().expect("temp dir")).expect("remove temp dir");
    }

    /// `run_interp` is callable end to end and reports only what is observable.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn run_interp_reports_a_clean_exit_or_a_signal() {
        let _guard = crate::test_lock();
        let (main_path, interp_path, _) = write_interp_guest("run");
        let result =
            ProotRuntime::new().run_interp(main_path.to_str().expect("utf8 path"), &interp_path);
        match result {
            Ok(0) => {}
            Err(error) if error.to_string().contains("signal") => {}
            other => panic!("unexpected run result: {other:?}"),
        }
        std::fs::remove_dir_all(main_path.parent().expect("temp dir")).expect("remove temp dir");
    }
}
