//! Decision pipeline at live ptrace syscall-entry stops, with limited
//! application back into the tracee.
//!
//! What is wired and applied:
//! - the number read with `Tracee::syscall_number` at a syscall-entry stop,
//!   mapped with `proot_syscall::decide` / `translate_number`;
//!   [`Interceptor::apply`] writes a `Rewrite` number back with
//!   `Tracee::set_syscall_number`;
//! - lexical guest-path canonicalization via `xyzterm_path::translate` and
//!   absolute-path resolution via `xyzterm_path::link_compat`. `apply` copies
//!   the translated `host` C strings into a scratch page **allocated inside the
//!   tracee** by `Interceptor::prepare_scratch` and points the corresponding
//!   argument register at them with `Tracee::set_syscall_args`. Every write is
//!   read back and checked before the register is changed. Without a prepared
//!   scratch page, path writes are skipped and only number rewrites are
//!   applied;
//! - decision records from `proot_fake_id0`, `proot_sysvipc`,
//!   `proot_extensions`, `proot_extensions_extra` and `link2symlink_compat`;
//! - the opt-in [`Interceptor::apply_effects`] path applies six
//!   **buffer-only** ported decisions (fake_id0 mode merge, link2symlink
//!   nlink, a `statx` triple, an access-mode word, fake_id0's faked uid/gid
//!   and a sysvipc key/id/mode/count patch) into buffers the caller placed in
//!   the scratch page. It is never called by [`Interceptor::apply`]
//!   or [`Self::run_decision_cycle`]. Field offsets and widths are always
//!   supplied by the caller; no kernel layout is assumed;
//! - the separate opt-in [`Interceptor::run_effects_cycle`] uses
//!   [`ExitEffectTracker`] to carry those ported effects to the **real** stat
//!   buffers (and, where a control-buffer argument exists, IPC buffers) of a
//!   traced child: it notes the output pointer at a syscall-entry stop and
//!   patches the buffer at the matching exit stop. Field layout and ported
//!   inputs still come from the caller via [`ExitEffectConfig`].
//!
//! What is deliberately NOT applied:
//! - `Intercept` does not cancel a syscall, chain a replacement, or fabricate a
//!   result register. It is a recorded observation only;
//! - no real guest uid/gid syscall interception (no guest metadata is read),
//!   no credential or capability changes, no real IPC object state, no
//!   multi-tracee wake comparison, no ashmem fd checks, no port
//!   switch/dispatch, no chained syscalls and no full `/proc` emulation. The
//!   opt-in identity and IPC patches only rewrite caller-described words from
//!   carried ported data; those extension records otherwise stay advisory;
//! - there is no real guest filesystem translation: no bindings, no symlink
//!   dereference through the guest rootfs, no `/proc` emulation;
//! - no seccomp/SIGSYS restart handling and no device verification on Android.
//!
//! A `Rewrite` number is written into the syscall register, but on aarch64 the
//! kernel latches the syscall number *before* the entry stop, so changing x8
//! alone does not change the syscall already in flight. Making that effective
//! requires rewinding PC over the `svc` instruction, which this module does not
//! do. The path-argument rewrites do take effect at an entry stop.

use std::cell::Cell;
use std::io;

use proot_ptrace::{Tracee, WaitEvent};
use proot_syscall::{Abi, Decision as AbiDecision};

use crate::effects;

/// `PATH_MAX` used by the path port.
pub const PATH_MAX: usize = xyzterm_path::translate::PATH_MAX;

/// The module that produced a decision record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionSource {
    SyscallAbi,
    PathTranslation,
    FakeId0,
    Sysvipc,
    Extensions,
    ExtensionsExtra,
    Link2Symlink,
}

impl DecisionSource {
    pub fn name(self) -> &'static str {
        match self {
            Self::SyscallAbi => "proot-syscall",
            Self::PathTranslation => "xyzterm-path",
            Self::FakeId0 => "proot-fake-id0",
            Self::Sysvipc => "proot-sysvipc",
            Self::Extensions => "proot-extensions",
            Self::ExtensionsExtra => "proot-extensions-extra",
            Self::Link2Symlink => "link2symlink-compat",
        }
    }
}

/// What a module asks the runtime to do. `Consulted` is informational: the
/// module's inputs were incomplete (no guest metadata, no chained syscalls),
/// so its computed value is recorded but not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Passthrough,
    Intercept,
    Rewrite(u32),
    Consulted,
}

/// Typed ported values carried by a consultation record so the opt-in effect
/// path uses the exact decision the pipeline made instead of re-deriving one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionData {
    /// `ra_fid0_statx` was consulted for this syscall.
    Statx { requested_mask: u32, updated: i32 },
    /// `ra_fid0_access_check` was consulted for this syscall.
    AccessMode { mode: i32, perms: i32, status: i32 },
    /// `ra_fid0_statx` carried a faked `(uid, gid)` for this syscall. The pure
    /// pipeline has no guest ids, so only a caller-supplied record carries it.
    Identity { uid: u32, gid: u32, updated: i32 },
    /// A ported sysvipc decision for this IPC syscall. Values are the port's
    /// outputs for the recorded register inputs against an empty object table;
    /// they are not real guest IPC state. `None` means the port produced no
    /// such value, which the effect skips rather than guessing.
    Ipc {
        key: Option<i32>,
        id: Option<i64>,
        mode: Option<u32>,
        count: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRecord {
    pub source: DecisionSource,
    pub syscall: Option<&'static str>,
    pub effect: Effect,
    pub detail: String,
    /// Ported inputs/results for effects. `None` for advisory-only records.
    pub data: Option<DecisionData>,
}

/// The pipeline outcome. `Intercept` and `Rewrite` come from the ABI layer;
/// extension consultations never override it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Passthrough,
    Intercept,
    Rewrite(u32),
}

/// A host-side path representation computed for one guest argument register.
/// [`Interceptor::apply`] copies `host` into the tracee's scratch page and
/// points this argument at it; `guest` and `canonical` stay host-side for
/// diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslatedPath {
    pub arg_index: usize,
    pub guest: Vec<u8>,
    /// Lexical, symlink-free canonicalization of the absolute guest path.
    pub canonical: Vec<u8>,
    /// Canonical path prefixed with the configured rootfs (host representation).
    pub host: Vec<u8>,
}

/// A ported extension effect that patches one integer field of a stat buffer.
/// Supplied by the caller: at syscall entry there is no guest metadata or stat
/// result to derive these from, so the pipeline leaves them advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatBufferEffect {
    /// fake_id0 mode merge against the buffer's current mode word.
    Mode {
        meta_mode: u32,
        field: effects::StatField,
    },
    /// link2symlink faked link count. `None` is rejected, not guessed.
    Nlink {
        nlink: Option<i32>,
        field: effects::StatField,
    },
    /// `statx` mask/mode/nlink patch. The requested mask and the port's
    /// `updated` result come from the recorded fake_id0 decision; the other
    /// values and every field layout come from the caller.
    Statx {
        ids: [u32; 6],
        meta_mode: u32,
        nlink: Option<i32>,
        reported_mask_bits: u32,
        fields: effects::StatxFields,
    },
    /// Access-mode word selected by the recorded fake_id0 access decision.
    AccessMode {
        allowed_mode: u32,
        denied_mode: u32,
        field: effects::StatField,
    },
    /// Faked uid/gid words from the recorded fake_id0 identity decision. The
    /// values come from the record, never from a guessed kernel layout.
    Identity { fields: effects::IdentityFields },
    /// Ported sysvipc key/id/mode/count words from the recorded IPC decision.
    /// Both the values and every field layout come from the caller, never from
    /// a guessed IPC struct layout or guest IPC object state.
    Ipc { fields: effects::IpcFields },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallDecision {
    pub number: u32,
    pub name: Option<&'static str>,
    pub outcome: Outcome,
    pub records: Vec<DecisionRecord>,
    pub paths: Vec<TranslatedPath>,
    /// Ported buffer-only effects for this syscall. Never populated by the
    /// pure pipeline; applied only through [`Interceptor::apply_effects`].
    pub stat_effects: Vec<StatBufferEffect>,
}

impl SyscallDecision {
    /// Translated path computed for argument `index`, if any.
    pub fn path_for_arg(&self, index: usize) -> Option<&TranslatedPath> {
        self.paths.iter().find(|path| path.arg_index == index)
    }
}

/// One path actually written into the tracee by [`Interceptor::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPath {
    pub arg_index: usize,
    /// Address of the C string inside the tracee's scratch page.
    pub address: u64,
    /// Exact bytes written, including the terminating NUL.
    pub bytes: Vec<u8>,
}

/// What [`Interceptor::run_decision_cycle`] observed and changed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CycleReport {
    pub decisions: usize,
    pub rewrites: usize,
    pub intercepts: usize,
    pub paths_written: usize,
    /// Paths exposed by a decision but not written (no scratch page prepared).
    pub paths_skipped: usize,
    /// Log of writes; the scratch page is reused, so only the last entry still
    /// resides at its address after the cycle finishes.
    pub applied_paths: Vec<AppliedPath>,
    /// The tracee exited instead of reaching another syscall stop.
    pub exited: bool,
}

/// Caller-supplied layout and ported inputs for effects applied at a real
/// syscall exit stop. Nothing here is inferred from the tracee: `None` fields
/// mean "do not patch", so no guest metadata or kernel layout is guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitEffectConfig {
    /// Location of `st_mode` / `stx_mode`, if the mode patch is wanted.
    pub mode: Option<effects::StatField>,
    /// Location of `st_nlink` / `stx_nlink`, if the link patch is wanted.
    pub nlink: Option<effects::StatField>,
    /// Location of `stx_mask`; required for the combined `statx` triple.
    pub statx_mask: Option<effects::StatField>,
    /// `meta_mode` from guest metadata for `ra_fid0_stat_mode`. `None` skips
    /// the fake_id0 mode patch rather than inventing metadata.
    pub meta_mode: Option<u32>,
    /// `STATX_NLINK` bit used only to decide whether the link2symlink port may
    /// report a link count for a `statx` call.
    pub statx_nlink_mask: u32,
    /// ids passed to `ra_fid0_statx`; zero ids claim no uid/gid rewrite.
    pub statx_ids: [u32; 6],
    /// Bits OR-ed into `stx_mask` when the statx port reports an update.
    pub statx_reported_mask_bits: u32,
    /// Location of `st_uid`/`stx_uid`, if the fake_id0 identity patch is wanted.
    pub identity_uid: Option<effects::StatField>,
    /// Location of `st_gid`/`stx_gid`, if the fake_id0 identity patch is wanted.
    pub identity_gid: Option<effects::StatField>,
    /// Caller-supplied layout for the sysvipc patch at an IPC control-buffer
    /// exit. `None` skips it rather than guessing a struct layout.
    pub ipc_fields: Option<effects::IpcFields>,
    /// Caller-supplied ported IPC values for the chained IPC buffer effect.
    /// `None` (or an empty decision) is rejected rather than inventing values.
    /// The ordinary exit tracker keeps taking its values from a recorded
    /// decision; only `chain_ipc_effect` reads this field.
    pub ipc_decision: Option<effects::IpcDecision>,
}

/// Argument indices holding the output struct and the path of a stat-family
/// syscall, keyed by the name `proot_syscall::name` returns from the ARM/ARM64
/// tables. The first element is the buffer argument (1 for stat/fstat, 2 for
/// fstatat, 4 for statx), the second the path argument when there is one.
pub fn stat_exit_args(name: Option<&'static str>) -> Option<(usize, Option<usize>)> {
    match name {
        Some("stat" | "lstat" | "stat64" | "lstat64") => Some((1, Some(0))),
        Some("fstat" | "fstat64") => Some((1, None)),
        Some("newfstatat" | "fstatat64") => Some((2, Some(1))),
        Some("statx") => Some((4, Some(1))),
        _ => None,
    }
}

/// Argument index holding the control struct written by an IPC syscall whose
/// name comes from `proot_syscall::name` (ARM/ARM64 tables). Only `msgctl` and
/// `shmctl` take a `struct msqid_ds`/`shmid_ds` pointer; `semctl`'s fourth
/// argument is a by-value union, so it is deliberately not treated as a
/// writable buffer.
pub fn ipc_exit_arg(name: Option<&'static str>) -> Option<usize> {
    match name {
        Some("msgctl" | "shmctl") => Some(2),
        _ => None,
    }
}

/// One real stat buffer patched at an exit stop. The effect functions read
/// every word back, so a logged entry is a verified tracee-memory write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitEffectApplication {
    pub syscall: &'static str,
    pub buffer_address: u64,
    pub path: Vec<u8>,
    pub mode: Option<u32>,
    pub nlink: Option<i32>,
    pub statx: bool,
    /// `(uid, gid)` written by the fake_id0 identity patch, if any.
    pub identity: Option<(u32, u32)>,
    /// IPC values written by the sysvipc patch, if any.
    pub ipc: Option<effects::IpcDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingExit {
    name: &'static str,
    buffer_address: u64,
    path: Vec<u8>,
    /// `(requested_mask, updated)` from the entry decision, for `statx` only.
    statx: Option<(u32, i32)>,
    /// `(uid, gid, updated)` carried by a fake_id0 identity decision at entry.
    identity: Option<(u32, u32, i32)>,
    /// Ported IPC decision carried by the entry record, for IPC syscalls.
    ipc: Option<effects::IpcDecision>,
}

/// Tracks one stat-family or IPC control-buffer syscall across its entry and
/// exit stops. A tracee has only one syscall in flight at a time, so a single
/// pending slot is enough and a stale entry is overwritten rather than applied
/// to the wrong exit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExitEffectTracker {
    pending: Option<PendingExit>,
}

impl ExitEffectTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// At a syscall-entry stop, remember the output buffer if this is a
    /// stat-family syscall. Returns whether an exit effect is now pending.
    /// Read the path before [`Interceptor::apply`] repoints the argument at
    /// the scratch page.
    pub fn note_entry(&mut self, tracee: &Tracee, decision: &SyscallDecision) -> io::Result<bool> {
        let Some(name) = decision.name else {
            return Ok(false);
        };
        let args = tracee.syscall_args()?;
        let (buffer_arg, path_arg, ipc) =
            match (stat_exit_args(Some(name)), ipc_exit_arg(Some(name))) {
                (Some((buffer, path)), _) => (buffer, path, None),
                (None, Some(buffer)) => {
                    let ipc = decision.records.iter().find_map(|rec| match rec.data {
                        Some(DecisionData::Ipc {
                            key,
                            id,
                            mode,
                            count,
                        }) if rec.source == DecisionSource::Sysvipc => Some(effects::IpcDecision {
                            key,
                            id,
                            mode,
                            count,
                        }),
                        _ => None,
                    });
                    if ipc.is_none_or(effects::IpcDecision::is_empty) {
                        return Ok(false);
                    }
                    (buffer, None, ipc)
                }
                (None, None) => return Ok(false),
            };
        let buffer_address = args[buffer_arg];
        if buffer_address == 0 {
            return Ok(false);
        }
        let path = path_arg
            .and_then(|index| read_cstring(tracee, args[index]).ok())
            .unwrap_or_default();
        let statx = if name == "statx" {
            decision.records.iter().find_map(|rec| match rec.data {
                Some(DecisionData::Statx {
                    requested_mask,
                    updated,
                }) if rec.source == DecisionSource::FakeId0 => Some((requested_mask, updated)),
                _ => None,
            })
        } else {
            None
        };
        let identity = decision.records.iter().find_map(|rec| match rec.data {
            Some(DecisionData::Identity { uid, gid, updated })
                if rec.source == DecisionSource::FakeId0 =>
            {
                Some((uid, gid, updated))
            }
            _ => None,
        });
        self.pending = Some(PendingExit {
            name,
            buffer_address,
            path,
            statx,
            identity,
            ipc,
        });
        Ok(true)
    }

    /// True while an entry has been recorded and its exit not yet consumed.
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// At the matching exit stop, patch the recorded buffer through the
    /// existing effect functions and clear the pending entry. Returns a log
    /// entry when at least one patch was applied; missing configuration or
    /// ported values skip the matching patch instead of guessing one.
    pub fn apply_at_exit(
        &mut self,
        tracee: &Tracee,
        config: Option<&ExitEffectConfig>,
    ) -> io::Result<Option<ExitEffectApplication>> {
        let Some(pending) = self.pending.take() else {
            return Ok(None);
        };
        let Some(config) = config else {
            return Ok(None);
        };
        if let Some(ipc) = pending.ipc {
            let Some(fields) = config.ipc_fields else {
                return Ok(None);
            };
            effects::apply_ipc_effect(tracee, pending.buffer_address, fields, ipc)?;
            return Ok(Some(ExitEffectApplication {
                syscall: pending.name,
                buffer_address: pending.buffer_address,
                path: pending.path,
                mode: None,
                nlink: None,
                statx: false,
                identity: None,
                ipc: Some(ipc),
            }));
        }
        if pending.name == "statx" {
            let (Some(mask), Some(meta_mode), Some((requested_mask, updated))) =
                (config.statx_mask, config.meta_mode, pending.statx)
            else {
                return Ok(None);
            };
            let mode = config
                .mode
                .ok_or_else(|| io::Error::other("statx mode field was not supplied"))?;
            let nlink_field = config
                .nlink
                .ok_or_else(|| io::Error::other("statx nlink field was not supplied"))?;
            let has_nlink = requested_mask & config.statx_nlink_mask != 0;
            let nlink = link2symlink_compat::extension::statx_nlink(&pending.path, has_nlink);
            if nlink.is_none() {
                // The port found no `.l2s.` counter: leave the buffer alone.
                return Ok(None);
            }
            effects::apply_statx_effect(
                tracee,
                pending.buffer_address,
                effects::StatxDecision {
                    requested_mask,
                    ids: config.statx_ids,
                    updated,
                    meta_mode,
                    nlink,
                    reported_mask_bits: config.statx_reported_mask_bits,
                    fields: effects::StatxFields {
                        mask,
                        mode,
                        nlink: nlink_field,
                    },
                },
            )?;
            let written_mode = read_field_word(tracee, pending.buffer_address, mode)? as u32;
            let mut application = ExitEffectApplication {
                syscall: pending.name,
                buffer_address: pending.buffer_address,
                path: pending.path,
                mode: Some(written_mode),
                nlink,
                statx: true,
                identity: None,
                ipc: None,
            };
            patch_identity_at_exit(
                tracee,
                pending.buffer_address,
                pending.identity,
                config,
                &mut application,
            )?;
            return Ok(Some(application));
        }

        let mut application = ExitEffectApplication {
            syscall: pending.name,
            buffer_address: pending.buffer_address,
            path: pending.path.clone(),
            mode: None,
            nlink: None,
            statx: false,
            identity: None,
            ipc: None,
        };
        let mut applied = false;
        if let Some(meta_mode) = config.meta_mode {
            let field = config
                .mode
                .ok_or_else(|| io::Error::other("stat mode field was not supplied"))?;
            effects::apply_stat_mode_effect(
                tracee,
                pending.buffer_address,
                effects::StatModeDecision { meta_mode, field },
            )?;
            application.mode = Some(read_field_word(tracee, pending.buffer_address, field)? as u32);
            applied = true;
        }
        if let Some(field) = config.nlink
            && let Some(nlink) = link2symlink_compat::extension::statx_nlink(&pending.path, true)
        {
            effects::apply_link2symlink_nlink(
                tracee,
                pending.buffer_address,
                effects::NlinkDecision {
                    nlink: Some(nlink),
                    field,
                },
            )?;
            application.nlink = Some(nlink);
            applied = true;
        }
        applied |= patch_identity_at_exit(
            tracee,
            pending.buffer_address,
            pending.identity,
            config,
            &mut application,
        )?;
        Ok(applied.then_some(application))
    }
}

/// Applies the opt-in fake_id0 identity patch to the pending buffer. Missing
/// offsets or missing carried identity data skip the patch rather than
/// guessing a value; the effect itself rejects incomplete decision data.
fn patch_identity_at_exit(
    tracee: &Tracee,
    buffer_address: u64,
    identity: Option<(u32, u32, i32)>,
    config: &ExitEffectConfig,
    application: &mut ExitEffectApplication,
) -> io::Result<bool> {
    let (Some(uid), Some(gid)) = (config.identity_uid, config.identity_gid) else {
        return Ok(false);
    };
    let Some((fake_uid, fake_gid, updated)) = identity else {
        return Ok(false);
    };
    effects::apply_identity_effect(
        tracee,
        buffer_address,
        effects::IdentityFields { uid, gid },
        effects::IdentityDecision {
            ids: Some((fake_uid, fake_gid)),
            updated: Some(updated),
        },
    )?;
    application.identity = Some((fake_uid, fake_gid));
    Ok(true)
}

/// What [`Interceptor::run_effects_cycle`] observed and changed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectsCycleReport {
    pub decisions: usize,
    /// Real stat-family syscalls seen at entry stops.
    pub stat_syscalls: usize,
    /// Real IPC control-buffer syscalls with a carried ported decision.
    pub ipc_syscalls: usize,
    /// Stat/IPC buffers patched at their matching exit stops.
    pub stat_effects_applied: usize,
    /// Effect failures; the cycle keeps running after them.
    pub errors: usize,
    pub error_messages: Vec<String>,
    pub applied: Vec<ExitEffectApplication>,
    /// The tracee exited instead of reaching another syscall stop.
    pub exited: bool,
}

/// A scratch page owned by the tracee, reserved for translated C strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scratch {
    /// Start of the page in the tracee's address space.
    pub address: u64,
    /// Number of bytes available for C strings.
    pub capacity: usize,
}

#[cfg(not(target_arch = "arm"))]
const SCRATCH_MARKER: &[u8] = b"prt-scr1";

/// Where [`Interceptor::apply_effects`] expects the caller's stat buffer to
/// start inside the scratch page: past the reuse marker, still word-aligned.
pub const STAT_BUFFER_OFFSET: usize = 16;

/// Runs the ported decision pipeline against a traced process.
pub struct Interceptor {
    guest: Abi,
    host: Abi,
    guest_cwd: Vec<u8>,
    rootfs: Vec<u8>,
    scratch: Cell<Option<Scratch>>,
    /// None preserves the default behaviour: no exit effects are applied.
    exit_effects: Option<ExitEffectConfig>,
}

impl Interceptor {
    pub fn new(guest: Abi, host: Abi) -> Self {
        Self {
            guest,
            host,
            guest_cwd: b"/".to_vec(),
            rootfs: b"/".to_vec(),
            scratch: Cell::new(None),
            exit_effects: None,
        }
    }

    /// Uses `Abi::host()` for both guest and host (no number translation).
    pub fn for_current_abi() -> io::Result<Self> {
        let host = Abi::host().ok_or_else(|| {
            io::Error::other("proot-syscall has no number table for this host ABI")
        })?;
        Ok(Self::new(host, host))
    }

    /// Sets the guest cwd used for relative paths and the rootfs prefix used
    /// for the host representation. Both are plain bytes, as the path ports
    /// operate on C strings.
    pub fn with_paths(mut self, guest_cwd: impl Into<Vec<u8>>, rootfs: impl Into<Vec<u8>>) -> Self {
        self.guest_cwd = guest_cwd.into();
        self.rootfs = rootfs.into();
        self
    }

    /// Enables the ported effects that [`Self::run_effects_cycle`] applies at
    /// real stat exit stops. Every field and input is supplied by the caller;
    /// without this builder no effect is applied.
    pub fn with_exit_effects(mut self, config: ExitEffectConfig) -> Self {
        self.exit_effects = Some(config);
        self
    }

    pub fn guest(&self) -> Abi {
        self.guest
    }

    pub fn host(&self) -> Abi {
        self.host
    }

    /// Advances to the next syscall stop with the existing ptrace helper,
    /// which applies the guest→host number rewrite. `None` means the tracee
    /// exited instead of stopping.
    pub fn step(&self, tracee: &Tracee) -> io::Result<Option<AbiDecision>> {
        tracee.intercept_syscall(self.guest, self.host)
    }

    /// Reserves an anonymous read/write page *in the tracee* for translated
    /// paths. Call while the tracee is stopped and not in the middle of an
    /// applied decision: `Tracee::inject_syscall` runs an `mmap` on its behalf.
    /// A previously reserved page is reused when its marker still reads back.
    #[cfg(not(target_arch = "arm"))]
    pub fn prepare_scratch(&self, tracee: &Tracee) -> io::Result<Scratch> {
        if let Some(scratch) = self.scratch.get()
            && tracee.read_bytes(scratch.address as usize, SCRATCH_MARKER.len())? == SCRATCH_MARKER
        {
            return Ok(scratch);
        }
        let capacity = PATH_MAX * 2;
        let flags = libc::MAP_PRIVATE as u64 | libc::MAP_ANONYMOUS as u64;
        let result = tracee.inject_syscall(
            libc::SYS_mmap as u64,
            &[
                0,
                capacity as u64,
                (libc::PROT_READ | libc::PROT_WRITE) as u64,
                flags,
                u64::MAX, // -1: ignored with MAP_ANONYMOUS
                0,
            ],
        )?;
        let address = super::syscall_result(result, "mmap scratch page")?;
        let scratch = Scratch { address, capacity };
        tracee.write_bytes(address as usize, SCRATCH_MARKER)?;
        if tracee.read_bytes(address as usize, SCRATCH_MARKER.len())? != SCRATCH_MARKER {
            return Err(io::Error::other("scratch marker did not round-trip"));
        }
        self.scratch.set(Some(scratch));
        Ok(scratch)
    }

    /// ARM32 keeps the API but cannot reserve a scratch page: Android's 32-bit
    /// `libc` has no `SYS_mmap` (only `mmap2`).
    #[cfg(target_arch = "arm")]
    pub fn prepare_scratch(&self, _tracee: &Tracee) -> io::Result<Scratch> {
        Err(io::Error::other("unsupported on 32-bit ARM"))
    }

    /// Applies `decision` to a tracee stopped at the syscall entry stop that
    /// produced it: writes the rewrite number, copies each translated path
    /// into the scratch page and updates its argument register.
    ///
    /// `Intercept` is intentionally a no-op: no syscall is chained, cancelled
    /// or faked. Path writes are skipped (without error) when no scratch page
    /// was prepared; see [`Self::prepare_scratch`].
    pub fn apply(&self, tracee: &Tracee, decision: &SyscallDecision) -> io::Result<()> {
        self.apply_inner(tracee, decision, None)
    }

    /// Applies the ported **buffer-only** effects carried by `decision` to a
    /// buffer the caller wrote into `scratch` at [`STAT_BUFFER_OFFSET`].
    /// Returns the number of effects applied.
    ///
    /// This path is explicit and opt-in: [`Self::apply`] and
    /// [`Self::run_decision_cycle`] never call it. Every field offset, width
    /// and buffer length comes from the caller; the crate never assumes a
    /// kernel struct layout. The `statx`, access-mode, identity and IPC
    /// variants take their ported inputs from the matching [`DecisionData`]
    /// record and return an explicit error when that record is missing or
    /// disagrees with the port. No register, in-flight syscall or result is
    /// changed, and no syscall is chained. The IPC variant writes only
    /// caller-described words; real guest IPC object state, ashmem, port
    /// dispatch and other extension records remain advisory.
    pub fn apply_effects(
        &self,
        tracee: &Tracee,
        decision: &SyscallDecision,
        scratch: Scratch,
    ) -> io::Result<usize> {
        let mut applied = 0;
        for effect in &decision.stat_effects {
            if scratch.address == 0 {
                return Err(io::Error::other("scratch address is null"));
            }
            for field in effect_fields(effect) {
                let end = STAT_BUFFER_OFFSET
                    .checked_add(field.buffer_len)
                    .ok_or_else(|| io::Error::other("stat buffer offset overflow"))?;
                if end > scratch.capacity {
                    return Err(io::Error::other(
                        "stat buffer does not fit in the scratch page",
                    ));
                }
            }
            let address = scratch
                .address
                .checked_add(STAT_BUFFER_OFFSET as u64)
                .ok_or_else(|| io::Error::other("stat buffer address overflow"))?;
            match effect {
                StatBufferEffect::Mode { meta_mode, field } => {
                    effects::apply_stat_mode_effect(
                        tracee,
                        address,
                        effects::StatModeDecision {
                            meta_mode: *meta_mode,
                            field: *field,
                        },
                    )?;
                }
                StatBufferEffect::Nlink { nlink, field } => {
                    effects::apply_link2symlink_nlink(
                        tracee,
                        address,
                        effects::NlinkDecision {
                            nlink: *nlink,
                            field: *field,
                        },
                    )?;
                }
                StatBufferEffect::Statx {
                    ids,
                    meta_mode,
                    nlink,
                    reported_mask_bits,
                    fields,
                } => {
                    let (requested_mask, updated) = decision
                        .records
                        .iter()
                        .find_map(|rec| match rec.data {
                            Some(DecisionData::Statx {
                                requested_mask,
                                updated,
                            }) if rec.source == DecisionSource::FakeId0 => {
                                Some((requested_mask, updated))
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            io::Error::other(
                                "no fake_id0 statx decision recorded; refusing to guess",
                            )
                        })?;
                    effects::apply_statx_effect(
                        tracee,
                        address,
                        effects::StatxDecision {
                            requested_mask,
                            ids: *ids,
                            updated,
                            meta_mode: *meta_mode,
                            nlink: *nlink,
                            reported_mask_bits: *reported_mask_bits,
                            fields: *fields,
                        },
                    )?;
                }
                StatBufferEffect::AccessMode {
                    allowed_mode,
                    denied_mode,
                    field,
                } => {
                    let (mode, perms, status) = decision
                        .records
                        .iter()
                        .find_map(|rec| match rec.data {
                            Some(DecisionData::AccessMode {
                                mode,
                                perms,
                                status,
                            }) if rec.source == DecisionSource::FakeId0 => {
                                Some((mode, perms, status))
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            io::Error::other(
                                "no fake_id0 access decision recorded; refusing to guess",
                            )
                        })?;
                    effects::apply_access_mode_effect(
                        tracee,
                        address,
                        effects::AccessModeDecision {
                            mode,
                            perms,
                            status,
                            allowed_mode: *allowed_mode,
                            denied_mode: *denied_mode,
                            field: *field,
                        },
                    )?;
                }
                StatBufferEffect::Identity { fields } => {
                    let (uid, gid, updated) = decision
                        .records
                        .iter()
                        .find_map(|rec| match rec.data {
                            Some(DecisionData::Identity { uid, gid, updated })
                                if rec.source == DecisionSource::FakeId0 =>
                            {
                                Some((uid, gid, updated))
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            io::Error::other(
                                "no fake_id0 identity decision recorded; refusing to guess",
                            )
                        })?;
                    effects::apply_identity_effect(
                        tracee,
                        address,
                        *fields,
                        effects::IdentityDecision {
                            ids: Some((uid, gid)),
                            updated: Some(updated),
                        },
                    )?;
                }
                StatBufferEffect::Ipc { fields } => {
                    let (key, id, mode, count) = decision
                        .records
                        .iter()
                        .find_map(|rec| match rec.data {
                            Some(DecisionData::Ipc {
                                key,
                                id,
                                mode,
                                count,
                            }) if rec.source == DecisionSource::Sysvipc => {
                                Some((key, id, mode, count))
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            io::Error::other("no sysvipc IPC decision recorded; refusing to guess")
                        })?;
                    effects::apply_ipc_effect(
                        tracee,
                        address,
                        *fields,
                        effects::IpcDecision {
                            key,
                            id,
                            mode,
                            count,
                        },
                    )?;
                }
            }
            applied += 1;
        }
        Ok(applied)
    }

    fn apply_inner(
        &self,
        tracee: &Tracee,
        decision: &SyscallDecision,
        mut applied: Option<&mut Vec<AppliedPath>>,
    ) -> io::Result<()> {
        if let Outcome::Rewrite(number) = decision.outcome {
            let number = u64::from(number);
            tracee.set_syscall_number(number)?;
            if tracee.syscall_number()? != number {
                return Err(io::Error::other("syscall number did not round-trip"));
            }
        }
        // Outcome::Intercept: nothing is chained and no result register is
        // faked. Outcome::Passthrough: no number change is needed.

        if decision.paths.is_empty() {
            return Ok(());
        }
        let Some(scratch) = self.scratch.get() else {
            return Ok(()); // number-only fallback; reported by run_decision_cycle
        };
        let mut cursor = 0usize;
        for path in &decision.paths {
            if path.arg_index >= 6 {
                return Err(io::Error::other("path argument index out of range"));
            }
            if path.host.contains(&0) {
                return Err(io::Error::other("translated path contains an interior NUL"));
            }
            let mut bytes = path.host.clone();
            bytes.push(0);
            let end = cursor
                .checked_add(bytes.len())
                .ok_or_else(|| io::Error::other("scratch offset overflow"))?;
            if end > scratch.capacity {
                return Err(io::Error::other(
                    "scratch page too small for translated paths",
                ));
            }
            let address = scratch.address + cursor as u64;
            tracee.write_bytes(address as usize, &bytes)?;
            if tracee.read_bytes(address as usize, bytes.len())? != bytes {
                return Err(io::Error::other("translated path did not round-trip"));
            }
            let mut args = tracee.syscall_args()?;
            args[path.arg_index] = address;
            tracee.set_syscall_args(&args)?;
            if let Some(list) = &mut applied {
                list.push(AppliedPath {
                    arg_index: path.arg_index,
                    address,
                    bytes,
                });
            }
            cursor = end;
        }
        Ok(())
    }

    /// Applies a real syscall-number rewrite using PC rewind.
    ///
    /// Unlike [`Self::apply`], this consumes several ptrace stops: the kernel
    /// latches the syscall number before the entry stop, so the trap
    /// instruction must be re-executed. It must not be combined with an
    /// in-flight [`Self::run_decision_cycle`].
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm"))]
    pub fn rewrite_current(
        &self,
        tracee: &Tracee,
        number: u32,
        args: &[u64; 6],
    ) -> io::Result<u64> {
        tracee.rewrite_current_syscall(u64::from(number), args)
    }

    /// Runs decision → apply → step over at most `limit` real syscalls on a
    /// tracee already stopped after `exec` (see `ProotRuntime::reach_exec_stop`).
    /// The caller owns the child and reaps it; this method never kills it.
    pub fn run_decision_cycle(&self, tracee: &Tracee, limit: usize) -> io::Result<CycleReport> {
        self.prepare_scratch(tracee)?;
        let mut report = CycleReport::default();
        for _ in 0..limit {
            if self.step(tracee)?.is_none() {
                report.exited = true;
                break;
            }
            // `intercept_syscall` may stop at an exit; decisions are for entries.
            if tracee.seek_syscall_entry().is_err() {
                report.exited = true;
                break;
            }
            let decision = self.decide_at_entry(tracee)?;
            report.decisions += 1;
            match decision.outcome {
                Outcome::Rewrite(_) => report.rewrites += 1,
                Outcome::Intercept => report.intercepts += 1,
                Outcome::Passthrough => {}
            }
            let before = report.applied_paths.len();
            self.apply_inner(tracee, &decision, Some(&mut report.applied_paths))?;
            let written = report.applied_paths.len() - before;
            report.paths_written += written;
            report.paths_skipped += decision.paths.len() - written;
        }
        Ok(report)
    }

    /// Opt-in variant of [`Self::run_decision_cycle`] that also patches the
    /// **real** stat and IPC control buffers of the tracee. For each iteration
    /// it decides and applies at a syscall-entry stop, notes the output pointer,
    /// advances to that syscall's exit stop, applies the configured ported
    /// effects there, then steps on to the next entry. Effect failures are
    /// counted and the cycle continues. The caller owns and reaps the child.
    ///
    /// This never chains a syscall, intercepts real guest uid/gid calls,
    /// changes credentials or capabilities, or emulates real IPC state or
    /// `/proc`. The opt-in patches only rewrite caller-described words from
    /// carried ported decisions; every touched field's layout comes from
    /// [`ExitEffectConfig`].
    pub fn run_effects_cycle(
        &self,
        tracee: &Tracee,
        limit: usize,
    ) -> io::Result<EffectsCycleReport> {
        self.prepare_scratch(tracee)?;
        let mut report = EffectsCycleReport::default();
        let first = match self.step(tracee) {
            Ok(first) => first,
            Err(error) if ptrace_gone(&error) => {
                report.exited = true;
                return Ok(report);
            }
            Err(error) => return Err(error),
        };
        if first.is_none() || tracee.seek_syscall_entry().is_err() {
            report.exited = true;
            return Ok(report);
        }
        let mut tracker = ExitEffectTracker::new();
        'cycle: for _ in 0..limit {
            let decision = match self.decide_at_entry(tracee) {
                Ok(decision) => decision,
                Err(error) if ptrace_gone(&error) => {
                    report.exited = true;
                    break 'cycle;
                }
                Err(error) => return Err(error),
            };
            report.decisions += 1;
            match tracker.note_entry(tracee, &decision) {
                Ok(true) if ipc_exit_arg(decision.name).is_some() => report.ipc_syscalls += 1,
                Ok(true) => report.stat_syscalls += 1,
                Ok(false) => {}
                Err(error) => note_cycle_error(&mut report, "note stat buffer", error),
            }
            if let Err(error) = self.apply_inner(tracee, &decision, None) {
                if ptrace_gone(&error) {
                    report.exited = true;
                    break 'cycle;
                }
                return Err(error);
            }

            // Step to this syscall's exit stop without another number rewrite.
            let exit_event = match tracee.syscall_step(None).and_then(|_| tracee.wait()) {
                Ok(event) => event,
                // EIO means the tracee is no longer available to ptrace.
                Err(error) if ptrace_gone(&error) => {
                    report.exited = true;
                    break 'cycle;
                }
                Err(error) => return Err(error),
            };
            match exit_event {
                WaitEvent::Stopped(signal) if signal == (libc::SIGTRAP | 0x80) => {
                    match tracker.apply_at_exit(tracee, self.exit_effects.as_ref()) {
                        Ok(Some(application)) => {
                            report.stat_effects_applied += 1;
                            report.applied.push(application);
                        }
                        Ok(None) => {}
                        Err(error) if ptrace_gone(&error) => {
                            report.exited = true;
                            break 'cycle;
                        }
                        Err(error) => note_cycle_error(&mut report, "apply exit effect", error),
                    }
                }
                // execve reports PTRACE_EVENT_EXEC instead of a syscall exit.
                WaitEvent::Stopped(libc::SIGTRAP) => {
                    let _ = tracker.apply_at_exit(tracee, None);
                }
                _ => {
                    report.exited = true;
                    break 'cycle;
                }
            }

            let next = match self.step(tracee) {
                Ok(next) => next,
                Err(error) if ptrace_gone(&error) => {
                    report.exited = true;
                    break 'cycle;
                }
                Err(error) => return Err(error),
            };
            if next.is_none() || tracee.seek_syscall_entry().is_err() {
                report.exited = true;
                break 'cycle;
            }
        }
        Ok(report)
    }

    /// Builds a decision at a syscall-entry stop without changing the tracee.
    pub fn decide_at_entry(&self, tracee: &Tracee) -> io::Result<SyscallDecision> {
        let number = u32::try_from(tracee.syscall_number()?).unwrap_or(u32::MAX);
        let args = tracee.syscall_args()?;
        let name = proot_syscall::name(self.guest, number);

        let mut collected = Vec::new();
        let mut unreadable = Vec::new();
        for &index in path_indices(name) {
            match read_cstring(tracee, args[index]) {
                Ok(bytes) => collected.push((index, bytes)),
                Err(error) => unreadable.push((index, error)),
            }
        }
        let borrowed: Vec<(usize, &[u8])> = collected
            .iter()
            .map(|(index, bytes)| (*index, bytes.as_slice()))
            .collect();
        let mut decision = self.decide_from(number, &args, &borrowed);
        for (index, error) in unreadable {
            decision.records.push(record(
                DecisionSource::PathTranslation,
                name,
                Effect::Consulted,
                format!("arg{index} unreadable: {error}"),
            ));
        }
        Ok(decision)
    }

    /// Pure pipeline entry point, also usable with synthetic register values.
    /// `guest_paths` carries `(argument index, guest C string)` pairs already
    /// read from the tracee by the caller.
    pub fn decide_from(
        &self,
        number: u32,
        args: &[u64; 6],
        guest_paths: &[(usize, &[u8])],
    ) -> SyscallDecision {
        let name = proot_syscall::name(self.guest, number);
        let mut records = Vec::new();
        let mut paths = Vec::new();

        let abi = proot_syscall::decide(self.guest, self.host, number);
        let mapped = proot_syscall::translate_number(self.guest, self.host, number);
        let effect = match abi {
            AbiDecision::Passthrough => Effect::Passthrough,
            AbiDecision::Intercept => Effect::Intercept,
            AbiDecision::Rewrite(rewritten) => Effect::Rewrite(rewritten),
        };
        records.push(record(
            DecisionSource::SyscallAbi,
            name,
            effect,
            format!("guest #{number} -> host {mapped:?} ({abi:?})"),
        ));

        for &(index, guest) in guest_paths {
            match self.translate_path(guest) {
                Ok(mut path) => {
                    path.arg_index = index;
                    records.push(record(
                        DecisionSource::PathTranslation,
                        name,
                        Effect::Consulted,
                        format!(
                            "arg{index} {:?} -> canonical {:?} -> host {:?}",
                            path.guest, path.canonical, path.host
                        ),
                    ));
                    paths.push(path);
                }
                Err(status) => records.push(record(
                    DecisionSource::PathTranslation,
                    name,
                    Effect::Consulted,
                    format!("arg{index} canonicalize returned {status}"),
                )),
            }
        }
        let host_path = paths.first().map(|path| path.host.as_slice());

        let skip = link2symlink_compat::extension::skips_translated_path(self.guest, number);
        records.push(record(
            DecisionSource::Link2Symlink,
            name,
            Effect::Consulted,
            format!("translated_path skip={skip} (extension not run)"),
        ));
        if matches!(name, Some("link" | "linkat"))
            && let Some(&(_, guest)) = guest_paths.first()
        {
            let flags = if name == Some("linkat") {
                args[3] as i32
            } else {
                0
            };
            let target = link2symlink_compat::shim::symlink_target(
                &self.guest_cwd,
                Some(guest),
                flags,
                None,
            );
            records.push(record(
                DecisionSource::Link2Symlink,
                name,
                Effect::Consulted,
                format!("shim symlink target {target:?} (not created)"),
            ));
        }

        self.consult_fake_id0(name, args, &mut records);
        self.consult_sysvipc(name, args, &mut records);
        self.consult_extensions(name, host_path, &mut records);
        self.consult_extensions_extra(name, number, args, &mut records);

        let mut outcome = Outcome::Passthrough;
        for rec in &records {
            match rec.effect {
                Effect::Intercept => outcome = Outcome::Intercept,
                Effect::Rewrite(rewritten) if outcome != Outcome::Intercept => {
                    outcome = Outcome::Rewrite(rewritten);
                }
                _ => {}
            }
        }
        SyscallDecision {
            number,
            name,
            outcome,
            records,
            paths,
            // No guest metadata or stat result at entry: effects stay advisory
            // until a caller supplies them for `apply_effects`.
            stat_effects: Vec::new(),
        }
    }

    fn translate_path(&self, guest: &[u8]) -> Result<TranslatedPath, i32> {
        let absolute = xyzterm_path::link_compat::resolve_to_absolute(&self.guest_cwd, guest, 0);
        let mut buffer = vec![0u8; PATH_MAX];
        let status = xyzterm_path::translate::canonicalize(Some(&absolute), 0, &mut buffer, 0);
        if status < 0 {
            return Err(status);
        }
        let end = buffer
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(PATH_MAX);
        let canonical = buffer[..end].to_vec();
        // Use the ported binding substitution for the guest→host half instead
        // of a plain prefix join. The root binding maps "/" onto rootfs.
        let root_binding = self.rootfs.clone();
        let bindings = xyzterm_path::binding::Bindings::new(
            &[(root_binding.as_slice(), b"/")],
            &[(root_binding.as_slice(), b"/")],
        );
        let mut host_buffer = vec![0u8; PATH_MAX];
        let status = xyzterm_path::binding::translate_path(
            &bindings,
            &mut host_buffer,
            -100, // AT_FDCWD
            guest,
            0,
            &self.guest_cwd,
        );
        if status < 0 {
            return Err(status);
        }
        let end = host_buffer
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(PATH_MAX);
        let host = host_buffer[..end].to_vec();
        Ok(TranslatedPath {
            arg_index: 0,
            guest: guest.to_vec(),
            canonical,
            host,
        })
    }

    fn consult_fake_id0(
        &self,
        name: Option<&'static str>,
        args: &[u64; 6],
        records: &mut Vec<DecisionRecord>,
    ) {
        match name {
            Some(
                "setuid" | "setgid" | "seteuid" | "setegid" | "setfsuid" | "setfsgid" | "setreuid"
                | "setregid" | "setresuid" | "setresgid",
            ) => {
                let id = args[0] as i32;
                let other = args[1] as i32;
                records.push(record(
                    DecisionSource::FakeId0,
                    name,
                    Effect::Consulted,
                    format!(
                        "dtoo({id})={} otod({id})={} dtoo(other)={} (ids not rewritten)",
                        proot_fake_id0::port::ra_fid0_dtoo(id),
                        proot_fake_id0::port::ra_fid0_otod(id),
                        proot_fake_id0::port::ra_fid0_dtoo(other)
                    ),
                ));
            }
            Some("access" | "faccessat" | "faccessat2") => {
                let mode_index = if name == Some("access") { 1 } else { 2 };
                let mode = args[mode_index] as i32;
                let perms = 0;
                let status = proot_fake_id0::port::ra_fid0_access_check(mode, perms);
                records.push(record_data(
                    DecisionSource::FakeId0,
                    name,
                    Effect::Consulted,
                    format!(
                        "access_check({:#o}, perms={perms})={status} (no guest metadata)",
                        args[mode_index]
                    ),
                    DecisionData::AccessMode {
                        mode,
                        perms,
                        status,
                    },
                ));
            }
            Some("open" | "openat" | "creat") => {
                let flags_index = if name == Some("open") { 1 } else { 2 };
                let status = proot_fake_id0::port::ra_fid0_open_check(args[flags_index] as i32, 0);
                records.push(record(
                    DecisionSource::FakeId0,
                    name,
                    Effect::Consulted,
                    format!(
                        "open_check({:#x}, perms=0)={status} (no guest metadata)",
                        args[flags_index]
                    ),
                ));
            }
            Some("statx") => {
                let requested_mask = args[3] as u32;
                let mut out = [0u8; 12];
                let updated =
                    proot_fake_id0::port::ra_fid0_statx(requested_mask, 0, 0, 0, 0, 0, 0, &mut out);
                records.push(record_data(
                    DecisionSource::FakeId0,
                    name,
                    Effect::Consulted,
                    format!(
                        "statx(mask={requested_mask:#x}, ids=0)={updated} (buffer not written)"
                    ),
                    DecisionData::Statx {
                        requested_mask,
                        updated,
                    },
                ));
            }
            Some("prctl") => {
                let status = proot_fake_id0::port::ra_fid0_prctl_keepcaps(
                    args[0] as i32,
                    0,
                    args[2] as u32,
                    0,
                );
                records.push(record(
                    DecisionSource::FakeId0,
                    name,
                    Effect::Consulted,
                    format!("prctl_keepcaps(op={}, result=0)={status}", args[0]),
                ));
            }
            _ => {}
        }
    }

    fn consult_sysvipc(
        &self,
        name: Option<&'static str>,
        args: &[u64; 6],
        records: &mut Vec<DecisionRecord>,
    ) {
        match name {
            Some("msgrcv") => {
                let mut state = [0u8; 8];
                let flags = args[4] as i64;
                let status =
                    proot_sysvipc::port::ra_msgrcv_flags(args[2] as i64, flags, &mut state);
                let matched = proot_sysvipc::port::ra_msg_match(0, args[3] as i64, flags);
                records.push(record(
                    DecisionSource::Sysvipc,
                    name,
                    Effect::Consulted,
                    format!(
                        "msgrcv_flags={status} msg_match(sender=0)={matched} (queue not touched)"
                    ),
                ));
            }
            Some("shmdt") => {
                let mut out = [0u8; 16];
                let status = proot_sysvipc::port::ra_shmdt(args[0] as i64, &[], &mut out);
                records.push(record(
                    DecisionSource::Sysvipc,
                    name,
                    Effect::Consulted,
                    format!(
                        "shmdt(addr={:#x}, mappings=[])={status} (no munmap chained)",
                        args[0]
                    ),
                ));
            }
            Some("msgget" | "semget" | "shmget") => {
                let key = args[0] as i32;
                // The harness object table is empty: these are the port's
                // decisions for the register inputs, not guest IPC objects.
                let mut objects = [0u8; 24];
                let (id, mode) = match name {
                    Some("msgget") => {
                        let id = proot_sysvipc::port::ra_msgget(
                            key as i64,
                            args[1] as i64,
                            &mut objects,
                        );
                        (id, None)
                    }
                    Some("semget") => {
                        let id = proot_sysvipc::port::ra_semget(
                            key as i64,
                            args[1] as i64,
                            args[2] as i64,
                            &mut objects,
                        );
                        (id, None)
                    }
                    _ => {
                        let id = proot_sysvipc::port::ra_shmget(
                            key as i64,
                            args[1] as i64,
                            args[2] as i64,
                            &mut objects,
                        );
                        // The port stores `shmflg & 0777` in the slot's mode word.
                        (id, Some((args[2] as i32 & 0o777) as u32))
                    }
                };
                records.push(record_data(
                    DecisionSource::Sysvipc,
                    name,
                    Effect::Consulted,
                    format!(
                        "get(key={key}) -> ported id {id} against an empty object table; no guest IPC state, buffer not written"
                    ),
                    DecisionData::Ipc {
                        key: Some(key),
                        id: (id >= 0).then_some(id),
                        mode,
                        count: None,
                    },
                ));
            }
            Some("msgsnd" | "msgctl" | "semop" | "semtimedop" | "semctl" | "shmctl" | "shmat") => {
                records.push(record(
                    DecisionSource::Sysvipc,
                    name,
                    Effect::Consulted,
                    "IPC object state unavailable; emulation and chained syscalls not applied",
                ));
            }
            _ => {}
        }
    }

    fn consult_extensions(
        &self,
        name: Option<&'static str>,
        host_path: Option<&[u8]>,
        records: &mut Vec<DecisionRecord>,
    ) {
        if matches!(name, Some("lstat" | "lstat64")) {
            let status = proot_extensions::port::ra_fs_corrected_size(host_path);
            records.push(record(
                DecisionSource::Extensions,
                name,
                Effect::Consulted,
                format!("fix_symlink_size corrected st_size={status} (exit result not written)"),
            ));
        } else if matches!(name, Some("getdents" | "getdents64")) {
            let basename = host_path
                .and_then(|path| {
                    path.iter()
                        .rposition(|&byte| byte == b'/')
                        .map(|at| &path[at + 1..])
                })
                .unwrap_or_default();
            let hidden = proot_extensions::port::ra_hf_hasprefix(
                Some(proot_extensions::port::HIDDEN_PREFIX),
                Some(basename),
            );
            records.push(record(
                DecisionSource::Extensions,
                name,
                Effect::Consulted,
                format!("hidden_files prefix match={hidden}; entry filtering deferred to exit"),
            ));
        }
    }

    fn consult_extensions_extra(
        &self,
        name: Option<&'static str>,
        number: u32,
        args: &[u64; 6],
        records: &mut Vec<DecisionRecord>,
    ) {
        match name {
            Some("memfd_create") => {
                let mut out = [0u8; 128];
                let status =
                    proot_extensions_extra::port::ra_ashmem_create(0, args[1] as i64, 0, &mut out);
                records.push(record(
                    DecisionSource::ExtensionsExtra,
                    name,
                    Effect::Consulted,
                    format!("memfd->ashmem rewrite status={status} (not applied)"),
                ));
            }
            Some("bind" | "connect" | "sendto") => {
                let mut regs = [0u8; 128];
                for (index, value) in std::iter::once(u64::from(number))
                    .chain(args.iter().copied())
                    .enumerate()
                {
                    let at = index * 8;
                    if at + 8 <= regs.len() {
                        regs[at..at + 8].copy_from_slice(&value.to_ne_bytes());
                    }
                }
                let mut out = vec![0u8; 512];
                let status = proot_extensions_extra::port::ra_port_dispatch(
                    i64::from(number),
                    0,
                    &regs,
                    &[],
                    &mut out,
                );
                records.push(record(
                    DecisionSource::ExtensionsExtra,
                    name,
                    Effect::Consulted,
                    format!("port dispatch status={status} (guest memory not read or written)"),
                ));
            }
            _ => {}
        }
    }
}

/// ptrace reports EIO once a stopped tracee is gone; that ends a cycle rather
/// than failing it.
fn ptrace_gone(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EIO)
}

fn note_cycle_error(report: &mut EffectsCycleReport, context: &str, error: io::Error) {
    report.errors += 1;
    report.error_messages.push(format!("{context}: {error}"));
}

fn record(
    source: DecisionSource,
    syscall: Option<&'static str>,
    effect: Effect,
    detail: impl Into<String>,
) -> DecisionRecord {
    DecisionRecord {
        source,
        syscall,
        effect,
        detail: detail.into(),
        data: None,
    }
}

fn record_data(
    source: DecisionSource,
    syscall: Option<&'static str>,
    effect: Effect,
    detail: impl Into<String>,
    data: DecisionData,
) -> DecisionRecord {
    let mut entry = record(source, syscall, effect, detail);
    entry.data = Some(data);
    entry
}

/// Every field an effect may write, so each is bounds-checked against the
/// caller's buffer before any write happens.
fn effect_fields(effect: &StatBufferEffect) -> Vec<effects::StatField> {
    match effect {
        StatBufferEffect::Mode { field, .. }
        | StatBufferEffect::Nlink { field, .. }
        | StatBufferEffect::AccessMode { field, .. } => vec![*field],
        StatBufferEffect::Statx { fields, .. } => vec![fields.mask, fields.mode, fields.nlink],
        StatBufferEffect::Identity { fields, .. } => vec![fields.uid, fields.gid],
        StatBufferEffect::Ipc { fields, .. } => [fields.key, fields.id, fields.mode, fields.count]
            .into_iter()
            .flatten()
            .collect(),
    }
}

/// Argument index holding the first path for a syscall, if it has one.
fn path_indices(name: Option<&'static str>) -> &'static [usize] {
    match name {
        Some(
            "open" | "stat" | "lstat" | "lstat64" | "access" | "creat" | "chdir" | "chmod"
            | "chown" | "unlink" | "mkdir" | "rmdir" | "readlink" | "symlink" | "link" | "rename"
            | "execve" | "truncate" | "utime" | "mknod" | "stat64" | "access2",
        ) => &[0],
        Some(
            "openat" | "faccessat" | "faccessat2" | "newfstatat" | "fstatat64" | "statx"
            | "readlinkat" | "unlinkat" | "mkdirat" | "linkat" | "symlinkat" | "renameat"
            | "renameat2" | "fchmodat" | "fchownat" | "utimensat" | "mknodat" | "execveat",
        ) => &[1],
        _ => &[],
    }
}

/// Reads an already-patched integer field so the report logs the word that is
/// actually in tracee memory, not a value reconstructed from the inputs.
fn read_field_word(tracee: &Tracee, buffer: u64, field: effects::StatField) -> io::Result<u64> {
    field.validate()?;
    let address = buffer
        .checked_add(field.offset as u64)
        .ok_or_else(|| io::Error::other("stat field address overflow"))?;
    let bytes = tracee.read_bytes(address as usize, field.width)?;
    match field.width {
        2 => Ok(u64::from(u16::from_ne_bytes(
            bytes[..2]
                .try_into()
                .map_err(|_| io::Error::other("short mode read"))?,
        ))),
        4 => Ok(u64::from(u32::from_ne_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| io::Error::other("short mode read"))?,
        ))),
        8 => Ok(u64::from_ne_bytes(
            bytes[..8]
                .try_into()
                .map_err(|_| io::Error::other("short mode read"))?,
        )),
        _ => Err(io::Error::other("unsupported stat field width")),
    }
}

fn read_cstring(tracee: &Tracee, address: u64) -> io::Result<Vec<u8>> {
    if address == 0 {
        return Ok(Vec::new());
    }
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    while offset < PATH_MAX as u64 {
        let at = address
            .checked_add(offset)
            .ok_or_else(|| io::Error::other("guest path address overflow"))?;
        for byte in tracee.peek_word(at as usize)?.to_ne_bytes() {
            if byte == 0 {
                return Ok(bytes);
            }
            bytes.push(byte);
            if bytes.len() == PATH_MAX {
                return Ok(bytes);
            }
        }
        offset += 8;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_args() -> [u64; 6] {
        [0; 6]
    }

    #[test]
    fn stat_exit_args_come_from_arm_and_arm64_tables() {
        let _guard = crate::test_lock();
        for abi in [Abi::Arm, Abi::Arm64] {
            for (name, expected) in [
                ("fstat", (1, None)),
                ("fstatat64", (2, Some(1))),
                ("statx", (4, Some(1))),
            ] {
                let number = proot_syscall::number(abi, name).expect(name);
                let resolved = proot_syscall::name(abi, number);
                assert_eq!(resolved, Some(name));
                assert_eq!(stat_exit_args(resolved), Some(expected));
            }
        }
        assert_eq!(stat_exit_args(Some("read")), None);
        assert_eq!(stat_exit_args(None), None);
    }

    #[test]
    fn abi_mapping_is_reported_with_its_source() {
        let _guard = crate::test_lock();
        let interceptor = Interceptor::new(Abi::Arm, Abi::Arm64);
        let read = interceptor.decide_from(3, &zero_args(), &[]);
        assert_eq!(read.name, Some("read"));
        assert_eq!(read.outcome, Outcome::Rewrite(63));
        assert_eq!(read.records[0].source, DecisionSource::SyscallAbi);
        assert_eq!(read.records[0].effect, Effect::Rewrite(63));

        let execve = interceptor.decide_from(11, &zero_args(), &[]);
        assert_eq!(execve.outcome, Outcome::Intercept);
        assert_eq!(execve.records[0].effect, Effect::Intercept);
    }

    #[test]
    fn paths_are_canonicalized_and_prefixed_but_not_applied() {
        let _guard = crate::test_lock();
        let interceptor = Interceptor::new(Abi::Arm64, Abi::Arm64).with_paths(b"/base", b"/rootfs");
        let mut args = zero_args();
        args[0] = 0x1000;
        args[1] = 0x2000;
        let decision = interceptor.decide_from(
            proot_syscall::number(Abi::Arm64, "openat").expect("openat"),
            &args,
            &[(1, b"../tmp//a")],
        );
        let path = decision.path_for_arg(1).expect("translated path");
        assert_eq!(path.canonical, b"/tmp/a");
        assert_eq!(path.host, b"/rootfs/tmp/a");
        // The pipeline only exposes the value; it never mutates arguments.
        assert_eq!(args[1], 0x2000);
        assert_eq!(decision.outcome, Outcome::Passthrough);
    }

    #[test]
    fn extension_records_name_the_module_that_produced_them() {
        let _guard = crate::test_lock();
        // Syscall number tables cover ARM/ARM64 only; skip on other hosts.
        let Ok(interceptor) = Interceptor::for_current_abi() else {
            return;
        };
        let mut args = zero_args();
        args[1] = 0x20;
        args[2] = 0;

        let openat = interceptor.decide_from(
            proot_syscall::number(interceptor.guest(), "openat").expect("openat"),
            &args,
            &[(1, b"/etc/hosts")],
        );
        let sources: Vec<_> = openat.records.iter().map(|rec| rec.source).collect();
        assert!(sources.contains(&DecisionSource::SyscallAbi));
        assert!(sources.contains(&DecisionSource::PathTranslation));
        assert!(sources.contains(&DecisionSource::Link2Symlink));
        assert!(sources.contains(&DecisionSource::FakeId0));
        assert!(
            openat
                .records
                .iter()
                .all(|rec| matches!(rec.effect, Effect::Passthrough | Effect::Consulted))
        );

        let memfd = interceptor.decide_from(
            proot_syscall::number(interceptor.guest(), "memfd_create").expect("memfd_create"),
            &args,
            &[],
        );
        assert!(
            memfd
                .records
                .iter()
                .any(|rec| rec.source == DecisionSource::ExtensionsExtra)
        );

        let msgrcv = interceptor.decide_from(
            proot_syscall::number(interceptor.guest(), "msgrcv").expect("msgrcv"),
            &args,
            &[],
        );
        assert!(
            msgrcv
                .records
                .iter()
                .any(|rec| rec.source == DecisionSource::Sysvipc)
        );

        // The port declares lstat/lstat64 coverage by PR_* name; those names
        // exist in the ARM table, not the ARM64 one.
        let arm = Interceptor::new(Abi::Arm, Abi::Arm64);
        let lstat = arm.decide_from(
            proot_syscall::number(Abi::Arm, "lstat").expect("lstat"),
            &args,
            &[(0, b"/bin/sh")],
        );
        assert!(
            lstat
                .records
                .iter()
                .any(|rec| rec.source == DecisionSource::Extensions)
        );
    }

    #[test]
    fn consulted_records_never_override_the_abi_outcome() {
        let _guard = crate::test_lock();
        let interceptor = Interceptor::new(Abi::Arm, Abi::Arm64);
        let decision = interceptor.decide_from(11, &zero_args(), &[(0, b"/bin/sleep")]);
        assert_eq!(decision.outcome, Outcome::Intercept);
        assert!(
            decision
                .records
                .iter()
                .filter(|rec| rec.source != DecisionSource::SyscallAbi)
                .all(|rec| rec.effect == Effect::Consulted)
        );
    }

    /// Drives the pipeline over a real `/bin/sleep 30` child. `Tracee::spawn`
    /// appends an empty argv entry, so a shell `exec`s sleep with clean argv;
    /// after the second exec the traced image really is `/bin/sleep`.
    #[test]
    fn decisions_are_produced_at_real_syscall_entry_stops() {
        let _guard = crate::test_lock();
        let Ok(interceptor) = Interceptor::for_current_abi() else {
            // No ARM/ARM64 syscall table for this host; number mapping is
            // undefined here, so there is no honest decision to assert.
            return;
        };
        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("first exec stop");

        let mut decisions = Vec::new();
        let mut exited = false;
        for _ in 0..300 {
            if interceptor.step(&tracee).expect("step").is_none() {
                exited = true;
                break;
            }
            // `intercept_syscall` may stop at an exit; only decide at entries.
            if tracee.seek_syscall_entry().is_err() {
                exited = true;
                break;
            }
            let decision = interceptor
                .decide_at_entry(&tracee)
                .expect("decision at entry stop");
            assert_eq!(decision.records[0].source, DecisionSource::SyscallAbi);
            decisions.push(decision);
            if decisions.len() >= 8 {
                let comm = std::fs::read_to_string(format!("/proc/{}/comm", tracee.pid()))
                    .unwrap_or_default();
                if comm.trim() == "sleep" {
                    break;
                }
            }
        }
        assert!(
            decisions.len() >= 8,
            "expected several syscall decisions, got {}",
            decisions.len()
        );

        let modules: Vec<_> = decisions
            .iter()
            .flat_map(|decision| decision.records.iter().map(|rec| rec.source.name()))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let names: Vec<_> = decisions
            .iter()
            .map(|decision| format!("{}:{:?}", decision.number, decision.outcome))
            .collect();
        let paths = decisions
            .iter()
            .flat_map(|decision| decision.paths.iter())
            .count();
        println!("syscall decisions: {}", names.join(", "));
        println!("modules consulted: {}", modules.join(", "));
        println!("translated paths exposed: {paths}");

        if !exited {
            let comm =
                std::fs::read_to_string(format!("/proc/{}/comm", tracee.pid())).unwrap_or_default();
            tracee.kill(libc::SIGKILL).expect("kill sleep");
            let _ = tracee.wait();
            assert_eq!(comm.trim(), "sleep", "traced image is not /bin/sleep");
        }
    }

    /// Spawns the shell/sleep child used by the live tests at its exec stop.
    fn live_child() -> io::Result<(Interceptor, Tracee)> {
        let interceptor = Interceptor::for_current_abi()?;
        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"])?;
        tracee.set_options(
            (libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long,
        )?;
        crate::ProotRuntime::new().reach_exec_stop(&tracee)?;
        Ok((interceptor, tracee))
    }

    /// Kills a still-running child and reaps it; a child whose exit was already
    /// consumed by a stop helper needs no second wait.
    fn reap(tracee: &Tracee) {
        if tracee.kill(0).is_ok() {
            tracee.kill(libc::SIGKILL).expect("kill child");
            for _ in 0..16 {
                match tracee.wait().expect("wait for child") {
                    proot_ptrace::WaitEvent::Exited(_) | proot_ptrace::WaitEvent::Signaled(_) => {
                        break;
                    }
                    // A stale syscall stop can still be pending after a kill;
                    // resume it so the kernel can deliver SIGKILL.
                    proot_ptrace::WaitEvent::Stopped(_) => {
                        // The child may have exited between wait and cont.
                        let _ = tracee.cont(Some(libc::SIGKILL));
                    }
                }
            }
        }
        assert!(tracee.kill(0).is_err(), "child was not reaped");
    }

    #[test]
    fn apply_writes_number_and_path_into_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let number = tracee.syscall_number().expect("syscall number") as u32;
        let before = tracee.syscall_args().expect("args");
        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let payload = b"/proot-runtime/scratch-check\0";
        let decision = SyscallDecision {
            number,
            name: proot_syscall::name(interceptor.guest(), number),
            // Same number: proves the register write without changing behaviour.
            outcome: Outcome::Rewrite(number),
            records: Vec::new(),
            paths: vec![TranslatedPath {
                arg_index: 0,
                guest: b"/x".to_vec(),
                canonical: b"/x".to_vec(),
                host: payload[..payload.len() - 1].to_vec(),
            }],
            stat_effects: Vec::new(),
        };
        interceptor.apply(&tracee, &decision).expect("apply");

        assert_eq!(
            tracee.syscall_number().expect("number readback"),
            u64::from(number)
        );
        assert_eq!(
            tracee.syscall_args().expect("args readback")[0],
            scratch.address
        );
        assert_eq!(
            tracee
                .read_bytes(scratch.address as usize, payload.len())
                .expect("path readback"),
            payload
        );
        // Without a prepared scratch page, paths are skipped, not guessed.
        let fallback = Interceptor::for_current_abi().expect("fallback interceptor");
        fallback
            .apply(&tracee, &decision)
            .expect("number-only fallback");
        assert_eq!(tracee.syscall_args().expect("args")[0], scratch.address);
        assert_ne!(before[0], scratch.address);

        reap(&tracee);
    }

    /// Applies fake_id0's mode merge to a synthetic stat buffer in the tracee.
    #[test]
    fn stat_mode_effect_patches_only_mode_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let mut buffer = vec![0xA5u8; 32];
        let original_mode: u32 = 0o100_644;
        buffer[24..28].copy_from_slice(&original_mode.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic stat buffer");

        let meta_mode = 0o600;
        let field = effects::StatField {
            offset: 24,
            width: 4,
            buffer_len: buffer.len(),
        };
        let decision = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: None,
            outcome: Outcome::Passthrough,
            records: Vec::new(),
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::Mode { meta_mode, field }],
        };
        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply effects"),
            1
        );

        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("stat buffer readback");
        let merged = proot_fake_id0::port::ra_fid0_stat_mode(meta_mode, original_mode);
        assert_ne!(merged, original_mode);
        assert_eq!(
            u32::from_ne_bytes(after[24..28].try_into().expect("mode bytes")),
            merged
        );
        assert_eq!(&after[..24], &buffer[..24], "bytes before st_mode changed");
        assert_eq!(&after[28..], &buffer[28..], "bytes after st_mode changed");

        // The default apply path is opt-out: it never touches a stat buffer.
        interceptor.apply(&tracee, &decision).expect("plain apply");
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after plain apply"),
            after
        );
        reap(&tracee);
    }

    /// Applies link2symlink's ported statx nlink decision to a synthetic stat
    /// buffer in the tracee.
    #[test]
    fn nlink_effect_patches_only_nlink_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let mut buffer = vec![0x5Au8; 32];
        buffer[16..20].copy_from_slice(&1u32.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic stat buffer");

        let field = effects::StatField {
            offset: 16,
            width: 4,
            buffer_len: buffer.len(),
        };
        // Ported decision: a `.l2s.` final path yields a faked link count.
        let nlink = link2symlink_compat::extension::statx_nlink(b"/tmp/.l2s.a0001.0002", true);
        assert_eq!(nlink, Some(2));
        let mut decision = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: None,
            outcome: Outcome::Passthrough,
            records: Vec::new(),
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::Nlink { nlink: None, field }],
        };
        // No ported value: explicit error, and the buffer is left untouched.
        assert!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after rejected effect"),
            buffer
        );

        decision.stat_effects = vec![StatBufferEffect::Nlink { nlink, field }];
        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply effects"),
            1
        );
        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("stat buffer readback");
        assert_eq!(
            u32::from_ne_bytes(after[16..20].try_into().expect("nlink bytes")),
            2
        );
        assert_eq!(&after[..16], &buffer[..16], "bytes before st_nlink changed");
        assert_eq!(&after[20..], &buffer[20..], "bytes after st_nlink changed");
        reap(&tracee);
    }

    /// Applies the caller-described `statx` triple to a synthetic buffer. The
    /// requested mask and `updated` flag come from a recorded fake_id0
    /// decision; nlink comes from the ported link2symlink decision.
    #[test]
    fn statx_effect_patches_only_mask_mode_and_nlink_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let fields = effects::StatxFields {
            mask: effects::StatField {
                offset: 0,
                width: 4,
                buffer_len: 64,
            },
            mode: effects::StatField {
                offset: 16,
                width: 2,
                buffer_len: 64,
            },
            nlink: effects::StatField {
                offset: 24,
                width: 4,
                buffer_len: 64,
            },
        };
        let original_mask = 0x2u32;
        let original_mode = 0o100_644u16;
        let original_nlink = 3u32;
        let mut buffer = vec![0xC3u8; 64];
        buffer[0..4].copy_from_slice(&original_mask.to_ne_bytes());
        buffer[16..18].copy_from_slice(&original_mode.to_ne_bytes());
        buffer[24..28].copy_from_slice(&original_nlink.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic statx buffer");

        let requested_mask = 0x8u32; // STATX_UID in the port's mask vocabulary
        let mut out = [0u8; 12];
        let updated =
            proot_fake_id0::port::ra_fid0_statx(requested_mask, 0, 0, 0, 0, 0, 0, &mut out);
        assert_eq!(updated, 1);
        let meta_mode = 0o600u32;
        let reported_mask_bits = 0x8u32;
        let nlink = link2symlink_compat::extension::statx_nlink(b"/tmp/.l2s.a0001.0007", true);
        assert_eq!(nlink, Some(7));
        let mut decision = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: None,
            outcome: Outcome::Passthrough,
            records: Vec::new(),
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::Statx {
                ids: [0; 6],
                meta_mode,
                nlink,
                reported_mask_bits,
                fields,
            }],
        };
        // No recorded statx decision: explicit error, no write.
        assert!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after rejected statx effect"),
            buffer
        );

        decision.records = vec![record_data(
            DecisionSource::FakeId0,
            None,
            Effect::Consulted,
            "synthetic statx decision",
            DecisionData::Statx {
                requested_mask,
                updated,
            },
        )];
        // An out-of-bounds caller layout is rejected before any field is written.
        let mut bad_layout = decision.clone();
        if let StatBufferEffect::Statx { fields, .. } = &mut bad_layout.stat_effects[0] {
            fields.nlink.buffer_len = 16;
        }
        assert!(
            interceptor
                .apply_effects(&tracee, &bad_layout, scratch)
                .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after rejected statx layout"),
            buffer
        );

        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply statx effect"),
            1
        );

        let mut expected = buffer.clone();
        expected[0..4].copy_from_slice(&(original_mask | reported_mask_bits).to_ne_bytes());
        let merged = proot_fake_id0::port::ra_fid0_stat_mode(meta_mode, original_mode as u32);
        expected[16..18].copy_from_slice(&(merged as u16).to_ne_bytes());
        expected[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("statx buffer readback"),
            expected
        );

        // The default path still ignores every opt-in effect.
        interceptor.apply(&tracee, &decision).expect("plain apply");
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after plain apply"),
            expected
        );
        reap(&tracee);
    }

    /// Applies fake_id0's access decision to a caller-described mode word.
    #[test]
    fn access_mode_effect_patches_only_mode_word_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let field = effects::StatField {
            offset: 20,
            width: 4,
            buffer_len: 32,
        };
        let mut buffer = vec![0x3Cu8; 32];
        buffer[20..24].copy_from_slice(&0o777u32.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic access buffer");

        let mode = 5i32; // R_OK | X_OK
        let perms = 0i32;
        let status = proot_fake_id0::port::ra_fid0_access_check(mode, perms);
        assert_eq!(status, -libc::EACCES);
        let allowed_mode = 0o755u32;
        let denied_mode = 0o444u32;
        let decision = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: None,
            outcome: Outcome::Passthrough,
            records: vec![record_data(
                DecisionSource::FakeId0,
                None,
                Effect::Consulted,
                "synthetic access decision",
                DecisionData::AccessMode {
                    mode,
                    perms,
                    status,
                },
            )],
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::AccessMode {
                allowed_mode,
                denied_mode,
                field,
            }],
        };
        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply access mode effect"),
            1
        );

        let mut expected = buffer.clone();
        expected[20..24].copy_from_slice(&denied_mode.to_ne_bytes());
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("access buffer readback"),
            expected
        );

        // A stale record that disagrees with the port is rejected, not guessed.
        let mut stale = decision.clone();
        stale.records[0].data = Some(DecisionData::AccessMode {
            mode,
            perms,
            status: 0,
        });
        assert!(interceptor.apply_effects(&tracee, &stale, scratch).is_err());
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after stale access decision"),
            expected
        );
        reap(&tracee);
    }

    /// Applies fake_id0's carried uid/gid to a synthetic stat buffer in the
    /// tracee. Only the two described fields may change; credentials are not
    /// touched and no syscall is chained.
    #[test]
    fn identity_effect_patches_only_uid_and_gid_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let mut buffer = vec![0x7Eu8; 32];
        buffer[8..12].copy_from_slice(&0u32.to_ne_bytes());
        buffer[12..16].copy_from_slice(&0u32.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic stat buffer");

        let fields = effects::IdentityFields {
            uid: effects::StatField {
                offset: 8,
                width: 4,
                buffer_len: buffer.len(),
            },
            gid: effects::StatField {
                offset: 12,
                width: 4,
                buffer_len: buffer.len(),
            },
        };
        let uid = 1234u32;
        let gid = 5678u32;
        let updated = 1i32;
        let no_identity = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: None,
            outcome: Outcome::Passthrough,
            records: Vec::new(),
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::Identity { fields }],
        };
        // No carried identity: explicit error, not a guessed zero id.
        assert!(
            interceptor
                .apply_effects(&tracee, &no_identity, scratch)
                .is_err()
        );
        assert!(
            effects::apply_identity_effect(
                &tracee,
                address,
                fields,
                effects::IdentityDecision {
                    ids: None,
                    updated: None,
                },
            )
            .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after rejected identity effect"),
            buffer
        );

        let decision = SyscallDecision {
            records: vec![record_data(
                DecisionSource::FakeId0,
                None,
                Effect::Consulted,
                "synthetic identity decision",
                DecisionData::Identity { uid, gid, updated },
            )],
            ..no_identity
        };
        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply identity effect"),
            1
        );

        let mut expected = buffer.clone();
        expected[8..12].copy_from_slice(&uid.to_ne_bytes());
        expected[12..16].copy_from_slice(&gid.to_ne_bytes());
        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("stat buffer readback");
        assert_eq!(after, expected);
        assert_eq!(&after[..8], &buffer[..8], "bytes before st_uid changed");
        assert_eq!(&after[16..], &buffer[16..], "bytes after st_gid changed");

        // The default apply path stays opt-out: no stat buffer is touched.
        interceptor.apply(&tracee, &decision).expect("plain apply");
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after plain apply"),
            expected
        );
        reap(&tracee);
    }

    /// Writes caller-described IPC fields into a synthetic buffer in a live
    /// tracee. Every field layout comes from the test; no IPC struct layout is
    /// embedded in the crate, and an empty decision is rejected without a write.
    #[test]
    fn ipc_effect_patches_only_caller_described_fields_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let config = effects::IpcFields {
            key: Some(effects::StatField {
                offset: 0,
                width: 4,
                buffer_len: 48,
            }),
            id: Some(effects::StatField {
                offset: 8,
                width: 8,
                buffer_len: 48,
            }),
            mode: Some(effects::StatField {
                offset: 16,
                width: 4,
                buffer_len: 48,
            }),
            count: Some(effects::StatField {
                offset: 24,
                width: 4,
                buffer_len: 48,
            }),
        };
        let mut buffer = vec![0xA5u8; 48];
        buffer[0..4].copy_from_slice(&0x5A5A_5A5Au32.to_ne_bytes());
        buffer[8..16].copy_from_slice(&0x5A5A_5A5A_5A5A_5A5Au64.to_ne_bytes());
        buffer[16..20].copy_from_slice(&0x5A5A_5A5Au32.to_ne_bytes());
        buffer[24..28].copy_from_slice(&0x5A5A_5A5Au32.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic IPC buffer");

        // No carried IPC data: explicit error, buffer left untouched.
        assert!(
            effects::apply_ipc_effect(&tracee, address, config, effects::IpcDecision::default(),)
                .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after rejected IPC effect"),
            buffer
        );

        let key = 0x1234i32;
        let id = 0x0102_0304_0506_0708i64;
        let mode = 0o644u32;
        let count = 3u64;
        effects::apply_ipc_effect(
            &tracee,
            address,
            config,
            effects::IpcDecision {
                key: Some(key),
                id: Some(id),
                mode: Some(mode),
                count: Some(count),
            },
        )
        .expect("apply IPC effect");

        let mut expected = buffer.clone();
        expected[0..4].copy_from_slice(&key.to_ne_bytes());
        expected[8..16].copy_from_slice(&id.to_ne_bytes());
        expected[16..20].copy_from_slice(&mode.to_ne_bytes());
        expected[24..28].copy_from_slice(&(count as u32).to_ne_bytes());
        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("IPC buffer readback");
        assert_eq!(after, expected);
        // Bytes outside the four described fields never changed.
        for at in [4..8, 20..24, 28..48] {
            assert!(
                after[at.clone()].iter().all(|&byte| byte == 0xA5),
                "bytes {at:?} outside the IPC fields changed"
            );
        }
        reap(&tracee);
    }

    /// The opt-in `apply_effects` path and the exit tracker both take their IPC
    /// values from a recorded ported decision. Only described fields change;
    /// the absent count is skipped rather than guessed, and the default `apply`
    /// path still ignores every opt-in effect.
    #[test]
    fn recorded_ipc_effect_patches_only_fields_in_a_live_tracee() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let config = effects::IpcFields {
            key: Some(effects::StatField {
                offset: 0,
                width: 4,
                buffer_len: 40,
            }),
            id: Some(effects::StatField {
                offset: 8,
                width: 8,
                buffer_len: 40,
            }),
            mode: Some(effects::StatField {
                offset: 16,
                width: 4,
                buffer_len: 40,
            }),
            count: Some(effects::StatField {
                offset: 24,
                width: 4,
                buffer_len: 40,
            }),
        };
        let mut buffer = vec![0x3Cu8; 40];
        buffer[0..4].copy_from_slice(&0u32.to_ne_bytes());
        buffer[8..16].copy_from_slice(&0u64.to_ne_bytes());
        buffer[16..20].copy_from_slice(&0u32.to_ne_bytes());
        buffer[24..28].copy_from_slice(&9u32.to_ne_bytes());
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic IPC buffer");

        let mut decision = SyscallDecision {
            number: tracee.syscall_number().expect("number") as u32,
            name: Some("shmget"),
            outcome: Outcome::Passthrough,
            records: Vec::new(),
            paths: Vec::new(),
            stat_effects: vec![StatBufferEffect::Ipc { fields: config }],
        };
        // Missing record: explicit error with no write.
        assert!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .is_err()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after missing IPC record"),
            buffer
        );

        // Ported shmget decision against an empty object table: id 1 and the
        // masked mode word. No real guest IPC state is consulted.
        let mut objects = [0u8; 24];
        let ported_id = proot_sysvipc::port::ra_shmget(42, 4096, 0o1000 | 0o600, &mut objects);
        assert_eq!(ported_id, 1);
        decision.records = vec![record_data(
            DecisionSource::Sysvipc,
            Some("shmget"),
            Effect::Consulted,
            "synthetic shmget decision",
            DecisionData::Ipc {
                key: Some(42),
                id: Some(ported_id),
                mode: Some(0o600),
                count: None, // port produced no count; must not be invented
            },
        )];
        assert_eq!(
            interceptor
                .apply_effects(&tracee, &decision, scratch)
                .expect("apply recorded IPC effect"),
            1
        );

        let mut expected = buffer.clone();
        expected[0..4].copy_from_slice(&42u32.to_ne_bytes());
        expected[8..16].copy_from_slice(&ported_id.to_ne_bytes());
        expected[16..20].copy_from_slice(&0o600u32.to_ne_bytes());
        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("IPC buffer readback");
        assert_eq!(after, expected);
        assert_eq!(&after[24..28], &buffer[24..28], "absent count was guessed");

        // The default apply path stays opt-out for IPC too.
        interceptor.apply(&tracee, &decision).expect("plain apply");
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after plain apply"),
            expected
        );

        // The tracker variant patches an IPC control buffer at its exit stop
        // when the caller supplies a layout. Only the count field is described.
        let tracker_address = address + 64;
        let tracker_buffer = vec![0x7Eu8; 32];
        tracee
            .write_bytes(tracker_address as usize, &tracker_buffer)
            .expect("synthetic IPC control buffer");
        let tracker_config = ExitEffectConfig {
            mode: None,
            nlink: None,
            statx_mask: None,
            meta_mode: None,
            statx_nlink_mask: 0,
            statx_ids: [0; 6],
            statx_reported_mask_bits: 0,
            identity_uid: None,
            identity_gid: None,
            ipc_fields: Some(effects::IpcFields {
                count: Some(effects::StatField {
                    offset: 0,
                    width: 4,
                    buffer_len: tracker_buffer.len(),
                }),
                ..Default::default()
            }),
            ipc_decision: None,
        };
        let ipc_decision = effects::IpcDecision {
            count: Some(11),
            ..Default::default()
        };
        let mut tracker = ExitEffectTracker {
            pending: Some(PendingExit {
                name: "shmctl",
                buffer_address: tracker_address,
                path: Vec::new(),
                statx: None,
                identity: None,
                ipc: Some(ipc_decision),
            }),
        };
        let application = tracker
            .apply_at_exit(&tracee, Some(&tracker_config))
            .expect("apply IPC exit effect")
            .expect("IPC application");
        assert_eq!(application.ipc, Some(ipc_decision));
        assert!(!tracker.has_pending());
        let mut expected_tracker = tracker_buffer.clone();
        expected_tracker[0..4].copy_from_slice(&11u32.to_ne_bytes());
        assert_eq!(
            tracee
                .read_bytes(tracker_address as usize, tracker_buffer.len())
                .expect("IPC control buffer readback"),
            expected_tracker
        );
        reap(&tracee);
    }

    /// The tracker's opt-in identity variant writes a carried fake_id0
    /// decision into a synthetic buffer at its exit stop, and skips when no
    /// caller-supplied offsets are present.
    #[test]
    fn identity_exit_effect_tracker_patches_a_synthetic_buffer() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        interceptor.step(&tracee).expect("step");
        tracee.seek_syscall_entry().expect("entry stop");

        let scratch = interceptor.prepare_scratch(&tracee).expect("scratch");
        let address = scratch.address + STAT_BUFFER_OFFSET as u64;
        let buffer = vec![0x5Cu8; 32];
        tracee
            .write_bytes(address as usize, &buffer)
            .expect("synthetic stat buffer");

        let config = ExitEffectConfig {
            mode: None,
            nlink: None,
            statx_mask: None,
            meta_mode: None,
            statx_nlink_mask: 0,
            statx_ids: [0; 6],
            statx_reported_mask_bits: 0,
            identity_uid: Some(effects::StatField {
                offset: 8,
                width: 4,
                buffer_len: buffer.len(),
            }),
            identity_gid: Some(effects::StatField {
                offset: 12,
                width: 4,
                buffer_len: buffer.len(),
            }),
            ipc_fields: None,
            ipc_decision: None,
        };
        let pending = || PendingExit {
            name: "stat",
            buffer_address: address,
            path: Vec::new(),
            statx: None,
            identity: Some((1234, 5678, 1)),
            ipc: None,
        };
        let mut tracker = ExitEffectTracker {
            pending: Some(pending()),
        };
        let application = tracker
            .apply_at_exit(&tracee, Some(&config))
            .expect("apply exit effect")
            .expect("identity application");
        assert!(!tracker.has_pending());
        assert_eq!(application.identity, Some((1234, 5678)));

        let mut expected = buffer.clone();
        expected[8..12].copy_from_slice(&1234u32.to_ne_bytes());
        expected[12..16].copy_from_slice(&5678u32.to_ne_bytes());
        let after = tracee
            .read_bytes(address as usize, buffer.len())
            .expect("stat buffer readback");
        assert_eq!(after, expected);

        // Without caller-supplied offsets the tracker skips, not guesses.
        let without = ExitEffectConfig {
            identity_uid: None,
            ..config
        };
        let mut tracker = ExitEffectTracker {
            pending: Some(pending()),
        };
        assert!(
            tracker
                .apply_at_exit(&tracee, Some(&without))
                .expect("skipped exit effect")
                .is_none()
        );
        assert_eq!(
            tracee
                .read_bytes(address as usize, buffer.len())
                .expect("readback after skipped exit effect"),
            expected
        );
        reap(&tracee);
    }

    /// The full cycle on `/bin/sh -c 'exec /bin/sleep 30'`: every decision is
    /// applied at its entry stop, memory is read back, and the child is reaped.
    #[test]
    fn decision_cycle_applies_paths_and_reaps_the_child() {
        let _guard = crate::test_lock();
        let Ok((interceptor, tracee)) = live_child() else {
            return; // no syscall table for this host ABI
        };
        let report = interceptor
            .run_decision_cycle(&tracee, 200)
            .expect("decision cycle");
        println!(
            "cycle: decisions={} rewrites={} intercepts={} paths_written={} paths_skipped={} exited={}",
            report.decisions,
            report.rewrites,
            report.intercepts,
            report.paths_written,
            report.paths_skipped,
            report.exited
        );
        assert!(report.decisions > 0, "no decisions observed");
        assert_eq!(report.paths_skipped, 0, "scratch was not prepared");
        assert!(
            report.rewrites + report.paths_written > 0,
            "no applied decision in the cycle"
        );
        assert!(
            report.paths_written > 0,
            "no translated path was written; number-only fallback was used"
        );
        // Each write is read back inside `apply`; the scratch page is reused
        // for the next syscall, so only the most recent string is still there.
        let applied = report.applied_paths.last().expect("applied path");
        assert_eq!(
            tracee
                .read_bytes(applied.address as usize, applied.bytes.len())
                .expect("applied path readback"),
            applied.bytes,
            "arg{} did not retain its translated bytes",
            applied.arg_index
        );
        reap(&tracee);
    }

    /// Real-exit stop test: the child stats a `.l2s.` file, so link2symlink's
    /// port produces a genuine nlink of 2 for that path. The tracker records
    /// the syscall's own output pointer at entry and patches it at exit.
    #[test]
    fn effects_cycle_patches_a_real_stat_buffer_and_reaps_the_child() {
        let _guard = crate::test_lock();
        let Ok(base) = Interceptor::for_current_abi() else {
            return; // no syscall table for this host ABI
        };
        let preferred = std::path::Path::new("/data/user/0/com.xyzterm.app/tmp/opencode");
        let dir = if preferred.is_dir() {
            preferred.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let path = dir.join(".l2s.a0001.0002");
        std::fs::write(&path, b"stat target\n").expect("write l2s target");
        let command = format!("test -f {}; sleep 30", path.display());
        // Host glibc `struct stat`: mode@16, nlink@20, 128 bytes. The layout
        // is supplied here by the caller; the crate embeds no struct layout.
        let interceptor = base.with_exit_effects(ExitEffectConfig {
            mode: Some(effects::StatField {
                offset: 16,
                width: 4,
                buffer_len: 128,
            }),
            nlink: Some(effects::StatField {
                offset: 20,
                width: 4,
                buffer_len: 128,
            }),
            statx_mask: None,
            // Caller-supplied guest metadata mode; the port keeps the file
            // type and special bits from the real stat result.
            meta_mode: Some(0o600),
            statx_nlink_mask: 0,
            statx_ids: [0; 6],
            statx_reported_mask_bits: 0,
            identity_uid: None,
            identity_gid: None,
            ipc_fields: None,
            ipc_decision: None,
        });
        let tracee = Tracee::spawn("/bin/sh", &["-c", &command]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("first exec stop");

        let report = interceptor
            .run_effects_cycle(&tracee, 400)
            .expect("effects cycle");
        println!(
            "effects cycle: decisions={} stats={} applied={} errors={} exited={}",
            report.decisions,
            report.stat_syscalls,
            report.stat_effects_applied,
            report.errors,
            report.exited
        );
        println!("effect errors: {:?}", report.error_messages);
        assert!(report.decisions > 0, "no decisions observed");
        assert!(report.stat_syscalls > 0, "no real stat syscall observed");
        assert_eq!(report.errors, 0, "unexpected effect errors");
        assert!(
            report.stat_effects_applied > 0,
            "no ported effect reached a real exit buffer"
        );
        let applied = report
            .applied
            .iter()
            .find(|entry| entry.path.as_slice() == path.to_str().expect("utf8 path").as_bytes())
            .expect("effect on the stat target");
        assert_eq!(applied.nlink, Some(2), "ported nlink was not written");
        let mode = applied.mode.expect("ported fake_id0 mode was not written");
        assert_eq!(mode & 0o777, 0o600, "meta_mode bits were not merged");
        assert_eq!(mode & 0o170_000, 0o100_000, "file type was not preserved");
        assert_ne!(applied.buffer_address, 0);
        // The effect functions already read the written word back while the
        // tracee was stopped. A second read after the cycle is only possible
        // while the child is still traceable; under this host's outer tracer
        // it can die during the cycle, so that check is conditional.
        if !report.exited {
            let word = tracee
                .read_bytes(applied.buffer_address as usize + 20, 4)
                .expect("nlink readback");
            assert_eq!(
                u32::from_ne_bytes(word[..4].try_into().expect("four nlink bytes")),
                2,
                "nlink did not remain in the tracee's stat buffer"
            );
        } else {
            println!("post-cycle memory readback skipped: tracee was already gone");
        }

        reap(&tracee);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn opt_in_rewrite_actually_changes_the_executed_syscall() {
        let _guard = crate::test_lock();
        let interceptor = Interceptor::for_current_abi().expect("interceptor");
        let tracee = Tracee::spawn("/bin/sleep", &["30"]).expect("spawn child");
        tracee.cont(None).expect("continue to first stop");
        let _ = tracee.wait().expect("initial stop");
        let expected = tracee.pid() as u64;
        let result = interceptor
            .rewrite_current(&tracee, libc::SYS_getpid as u32, &zero_args())
            .expect("rewrite");
        assert_eq!(result, expected, "rewritten getpid result");
        tracee.cont(Some(libc::SIGKILL)).expect("resume with kill");
        let _ = tracee.wait();
    }
}
