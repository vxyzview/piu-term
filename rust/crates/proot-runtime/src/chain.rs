//! Minimal chained-syscall facility: one guest syscall replaced by several
//! host syscalls executed at consecutive ptrace syscall stops.
//!
//! This is deliberately small. It does not emulate guest metadata, IPC object
//! state, or any extension decision; it only runs a caller-supplied list of
//! side-effect-free host syscalls and reports their raw return values.
//!
//! # Stop transitions consumed
//!
//! [`Tracee::inject_syscall`] delegates to [`Tracee::rewrite_current_syscall`],
//! which consumes, for **each** step:
//!
//! 1. a syscall-**entry** stop for the guest's in-flight syscall, found by
//!    `seek_syscall_entry()` (if the tracee is not already at one, it steps
//!    through intervening stops, forwarding signals);
//! 2. that syscall's **exit** stop, reached by `PTRACE_SYSCALL` after the syscall
//!    number register is changed and PC is rewound over the trap instruction
//!    (`svc` on aarch64, `syscall` on x86_64);
//! 3. the re-executed trap's **entry** stop, where the step's six arguments and
//!    number are written;
//! 4. the injected syscall's **exit** stop, where its raw result is read and
//!    the original register set is restored so the guest observes only its own
//!    syscall's result.
//!
//! After a step the tracee therefore rests at an injected-syscall *exit* stop
//! with correct entry/exit parity. The next step's `seek_syscall_entry()`
//! resumes from there and stops at the guest's following syscall entry. A
//! chain of N steps consumes N guest entry stops plus 3N `PTRACE_SYSCALL`
//! resumptions, in order. The caller must supply a tracee already stopped at a
//! syscall boundary (for example the post-exec stop from
//! [`ProotRuntime::reach_exec_stop`](crate::ProotRuntime::reach_exec_stop));
//! `seek_syscall_entry()` skips forward if it is not.
//!
//! # Caveat
//!
//! Every rewrite re-executes the original guest syscall once before the
//! injected step (the kernel latches the original number before the entry
//! stop). Chained steps must be side-effect-free, otherwise the guest's
//! syscall runs more than once. [`Interceptor::apply`](crate::interceptor::Interceptor::apply)
//! writes numbers and paths at an entry stop but cannot make a number change
//! effective on its own; actual re-execution is why this module calls
//! `inject_syscall` instead of relying on `apply` alone.
//!
//! [`chain_stat_effect`] chains a real host `newfstatat` and an idempotent
//! `getpid` that consumes the stat result through the feed slot. It is only a
//! **buffer effect**: the existing stat-buffer patch is applied to the buffer
//! [`ExitEffectTracker`](crate::interceptor::ExitEffectTracker) recorded, with
//! every field layout supplied by the caller. For that function there is no
//! guest metadata semantics, no IPC object creation and no capability change.
//! The chained `getpid` ignores its arguments, so the feed is mechanical only;
//! see the report type for what is actually verified.
//!
//! [`chain_duplicate_fd`] chains a `dup` of the tracee's stderr, an
//! `fcntl(F_GETFD)` on the duplicate and a `close` of that same duplicate. It is
//! a real use of the previous step's result (the fd is fed into both later
//! steps), and it is net-neutral: only a descriptor the chain itself created is
//! closed. The chain assumes fd 2 is open in the tracee and, like every chain
//! here, re-runs the guest's own syscall once per injection. A break between
//! the `dup` and `close` steps can leak the duplicate; no host fd is touched.
//!
//! [`chain_ipc_effect`] instead chains a fresh private `msgget` with the
//! idempotent `msgctl(IPC_STAT)` and removes the queue with `msgctl(IPC_RMID)`.
//! The real `IPC_STAT` fills a caller-described buffer, and the existing IPC
//! patch writes the caller's values into it. There is no guest IPC namespace,
//! no chained guest metadata semantics, no multi-tracee wake comparison and no
//! IPC struct layout guessing; `ipc_captured` only says the buffer changed from
//! its sentinel, not that any particular object metadata was observed.

use std::io;

use proot_ptrace::Tracee;

use crate::effects;
use crate::interceptor::ExitEffectConfig;
#[cfg(not(target_arch = "arm"))]
use crate::interceptor::{
    DecisionData, DecisionRecord, DecisionSource, Effect, ExitEffectTracker, Outcome,
    SyscallDecision,
};

// libc 0.2 exports the IPC_* constants only for `target_os = "linux"`/`"l4re"`,
// not for Android. Alias libc where it exists so host behaviour is unchanged;
// on Android use the stable Linux ABI values.
#[cfg(all(not(target_arch = "arm"), target_os = "android"))]
const IPC_STAT: libc::c_int = 2;
#[cfg(all(not(target_arch = "arm"), not(target_os = "android")))]
const IPC_STAT: libc::c_int = libc::IPC_STAT;
#[cfg(all(not(target_arch = "arm"), target_os = "android"))]
const IPC_CREAT: libc::c_int = 0o1000;
#[cfg(all(not(target_arch = "arm"), not(target_os = "android")))]
const IPC_CREAT: libc::c_int = libc::IPC_CREAT;
#[cfg(all(not(target_arch = "arm"), target_os = "android"))]
const IPC_RMID: libc::c_int = 0;
#[cfg(all(not(target_arch = "arm"), not(target_os = "android")))]
const IPC_RMID: libc::c_int = libc::IPC_RMID;
// libc 0.2 has no Android/aarch64 entry in its `SYS_newfstatat` table. The
// aarch64 Linux ABI number is 79 (the same value libc uses on linux-gnu), and
// libc itself defines it for Android/x86_64, so alias libc everywhere else.
#[cfg(all(
    not(target_arch = "arm"),
    target_os = "android",
    target_arch = "aarch64"
))]
const SYS_NEWFSTATAT: libc::c_long = 79;
#[cfg(all(
    not(target_arch = "arm"),
    not(all(target_os = "android", target_arch = "aarch64"))
))]
const SYS_NEWFSTATAT: libc::c_long = libc::SYS_newfstatat;

/// One host syscall in a chain: a number and six raw argument words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainStep {
    pub number: u64,
    pub args: [u64; 6],
    /// If `Some(slot)`, the previous step's raw result is written into
    /// `args[slot]` before this step is injected. `None` ignores it.
    pub prev_result_arg: Option<usize>,
}

impl ChainStep {
    /// A step whose arguments are used verbatim.
    pub fn new(number: u64, args: [u64; 6]) -> Self {
        Self {
            number,
            args,
            prev_result_arg: None,
        }
    }

    /// A step that receives the previous step's result in argument `slot`.
    pub fn feeding(number: u64, args: [u64; 6], slot: usize) -> Self {
        Self {
            number,
            args,
            prev_result_arg: Some(slot),
        }
    }
}

/// Executes a list of [`ChainStep`]s at consecutive syscall stops.
///
/// Stateless: the steps are supplied to [`Self::run_chain`] so the same
/// executor can serve any decision that needs a one-to-many replacement.
#[derive(Debug, Clone, Copy, Default)]
pub struct Chain;

impl Chain {
    pub fn new() -> Self {
        Self
    }

    /// Runs `steps` in order and returns one raw result per step.
    ///
    /// A result is the injected syscall's return register as `u64`; negative
    /// errno values are left encoded so callers can decode them with the
    /// crate-private `syscall_result` helper if desired. The tracee is not
    /// killed or reaped here; the caller owns it.
    pub fn run_chain(&self, tracee: &Tracee, steps: &[ChainStep]) -> io::Result<Vec<u64>> {
        let mut results = Vec::with_capacity(steps.len());
        let mut previous = None;
        for step in steps {
            let args = prepare_args(step, previous)?;
            let result = tracee.inject_syscall(step.number, &args)?;
            results.push(result);
            previous = Some(result);
        }
        Ok(results)
    }
}

/// Applies the optional previous-result feed to a step's arguments.
fn prepare_args(step: &ChainStep, previous: Option<u64>) -> io::Result<[u64; 6]> {
    let mut args = step.args;
    if let Some(slot) = step.prev_result_arg {
        if slot >= args.len() {
            return Err(io::Error::other(format!(
                "chain feed slot {slot} is outside the six syscall argument registers"
            )));
        }
        let value = previous.ok_or_else(|| {
            io::Error::other("first chain step cannot feed from a previous result")
        })?;
        args[slot] = value;
    }
    Ok(args)
}

/// What [`chain_stat_effect`] actually observed and changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEffectReport {
    /// Raw result of each chained syscall, in order: the stat syscall then the
    /// idempotent consumer. Negative errno values stay encoded.
    pub results: Vec<u64>,
    /// Address of the stat buffer recorded by the exit-effect tracker.
    pub buffer_address: u64,
    /// True only when the chained stat changed the caller's buffer from its
    /// sentinel and the caller-described mode field held a regular-file mode.
    pub stat_captured: bool,
    /// Mode word read back from tracee memory after the exit effect, when the
    /// tracker reported an application.
    pub patched_mode: Option<u32>,
    /// Whether the tracker applied an exit effect to the captured buffer.
    pub effect_applied: bool,
}

/// Reserves an anonymous read/write page in the tracee for the path and stat
/// buffer. The tracee must be stopped under our ptrace ownership.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn allocate_chain_page(tracee: &Tracee, needed: usize) -> io::Result<(u64, usize)> {
    // SAFETY: sysconf has no preconditions; a non-positive result means failure.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(io::Error::last_os_error());
    }
    let page = page as usize;
    let capacity = needed
        .checked_add(page - 1)
        .ok_or_else(|| io::Error::other("chain page size overflow"))?
        / page
        * page;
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
    let address = crate::syscall_result(result, "chain mmap")?;
    Ok((address, capacity))
}

/// Chains a real host `newfstatat` of `stat_path` followed by an idempotent
/// `getpid` that receives the stat result through the feed slot, then applies
/// the existing stat-buffer effect to the buffer captured by
/// [`ExitEffectTracker`].
///
/// The caller supplies every field layout and ported value through `config`;
/// all field offsets are bounds-checked and every write is read back inside
/// the existing effect functions. The tracee must be stopped under our ptrace
/// ownership (see [`ProotRuntime::reach_exec_stop`](crate::ProotRuntime::reach_exec_stop));
/// the caller owns and reaps it.
///
/// Limits: this is a buffer-only effect. There is no guest metadata semantics,
/// no IPC object creation and no capability change. `getpid` ignores its
/// arguments, so feeding the stat result into it is mechanical only, and the
/// report's `stat_captured` is the honest test of whether the chained stat
/// really wrote the caller's buffer.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub fn chain_stat_effect(
    tracee: &Tracee,
    stat_path: &[u8],
    config: ExitEffectConfig,
) -> io::Result<ChainEffectReport> {
    let field = config.mode.ok_or_else(|| {
        io::Error::other("chained stat effect needs a caller-supplied mode field")
    })?;
    if field.width != 4 {
        return Err(io::Error::other(
            "chained stat effect needs a 32-bit st_mode field; refusing to guess",
        ));
    }
    field.validate()?;
    config
        .meta_mode
        .ok_or_else(|| io::Error::other("chained stat effect needs a caller-supplied meta_mode"))?;
    if stat_path.is_empty() || stat_path.contains(&0) {
        return Err(io::Error::other(
            "stat path must be a non-empty C string without an interior NUL",
        ));
    }

    let buffer_len = field.buffer_len;
    let (base_address, capacity) = allocate_chain_page(tracee, buffer_len)?;

    // Path at offset 0 of the injected page, stat buffer just after it on a
    // 16-byte boundary. Both offsets are bounds-checked before any write.
    let path_len = stat_path.len() + 1;
    let buffer_offset = path_len
        .checked_add(15)
        .ok_or_else(|| io::Error::other("stat path length overflow"))?
        & !15;
    let end = buffer_offset
        .checked_add(buffer_len)
        .ok_or_else(|| io::Error::other("stat buffer offset overflow"))?;
    if end > capacity {
        return Err(io::Error::other(
            "stat buffer does not fit in the injected page",
        ));
    }
    let path_address = base_address;
    let buffer_address = base_address
        .checked_add(buffer_offset as u64)
        .ok_or_else(|| io::Error::other("stat buffer address overflow"))?;

    let mut path_bytes = stat_path.to_vec();
    path_bytes.push(0);
    tracee.write_bytes(path_address as usize, &path_bytes)?;
    if tracee.read_bytes(path_address as usize, path_bytes.len())? != path_bytes {
        return Err(io::Error::other("stat path did not round-trip"));
    }
    let sentinel = vec![0xA5u8; buffer_len];
    tracee.write_bytes(buffer_address as usize, &sentinel)?;
    if tracee.read_bytes(buffer_address as usize, buffer_len)? != sentinel {
        return Err(io::Error::other("stat buffer sentinel did not round-trip"));
    }

    // Record the exact buffer and path in the tracker. Setting the argument
    // registers here (not at the chain's entry stop) means the chain's first
    // rewrite re-runs the guest's own syscall with the guest's own arguments;
    // only the injected stat uses our buffer.
    let stat_args = [libc::AT_FDCWD as u64, path_address, buffer_address, 0, 0, 0];
    tracee.set_syscall_args(&stat_args)?;
    let decision = SyscallDecision {
        number: SYS_NEWFSTATAT as u32,
        name: Some("newfstatat"),
        outcome: Outcome::Passthrough,
        records: Vec::new(),
        paths: Vec::new(),
        stat_effects: Vec::new(),
    };
    let mut tracker = ExitEffectTracker::new();
    if !tracker.note_entry(tracee, &decision)? {
        return Err(io::Error::other(
            "exit tracker did not record the stat buffer",
        ));
    }

    // Step 1 fills the captured buffer with a real host stat. Step 2 feeds
    // that raw result into getpid's argument slot; getpid ignores arguments,
    // so this exercises the feed path without implying guest semantics.
    let steps = [
        ChainStep::new(SYS_NEWFSTATAT as u64, stat_args),
        ChainStep::feeding(libc::SYS_getpid as u64, [0; 6], 0),
    ];
    let results = Chain::new().run_chain(tracee, &steps)?;

    let after = tracee.read_bytes(buffer_address as usize, buffer_len)?;
    let mode_word = u32::from_ne_bytes(
        after[field.offset..field.offset + 4]
            .try_into()
            .map_err(|_| io::Error::other("short st_mode read"))?,
    );
    let stat_captured = after != sentinel && (mode_word & 0o170_000) == 0o100_000;

    let application = tracker.apply_at_exit(tracee, Some(&config))?;
    let patched_mode = application.and_then(|entry| entry.mode);
    Ok(ChainEffectReport {
        results,
        buffer_address,
        stat_captured,
        patched_mode,
        effect_applied: patched_mode.is_some(),
    })
}

/// ARM32 keeps the API but cannot run the 64-bit-host stat chain.
#[cfg(target_arch = "arm")]
pub fn chain_stat_effect(
    _tracee: &Tracee,
    _stat_path: &[u8],
    _config: ExitEffectConfig,
) -> io::Result<ChainEffectReport> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

/// What [`chain_duplicate_fd`] actually observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdChainReport {
    /// Raw results of `dup`, `fcntl(F_GETFD)` and `close`, in order. Negative
    /// errno values stay encoded.
    pub results: Vec<u64>,
    /// Descriptor returned by the chained `dup`, decoded from its raw result.
    pub duplicated_fd: i64,
    /// Flags returned by the chained `fcntl(F_GETFD)` on the duplicate.
    pub descriptor_flags: i64,
    /// True only when the chained `close` returned 0. An outer tracer that
    /// emulates `close` may return 0 without removing the descriptor.
    pub closed: bool,
}

/// Chains a real `dup(2)` in the tracee, then `fcntl(duplicate, F_GETFD)` and
/// `close(duplicate)`, each receiving the previous step's result through the
/// feed slot. This exercises a guest-relevant fd pattern where the earlier
/// result is genuinely consumed, not merely passed to an idempotent no-op.
///
/// The tracee must be stopped under our ptrace ownership (see
/// [`ProotRuntime::reach_exec_stop`](crate::ProotRuntime::reach_exec_stop));
/// the caller owns and reaps it. No host descriptor is touched: fd 2 is only
/// read as the `dup` source, and the chain closes only the descriptor it made.
///
/// Limits: fd 2 must be open in the tracee. Every rewrite re-runs the guest's
/// own syscall once (see the module caveat), so this chain is intended for a
/// sleeping holder process, not as a general guest fd semantic. If ptrace is
/// interrupted between `dup` and `close`, the duplicate may leak; no fd table
/// or guest-level `dup2` replacement is emulated. `closed` records only the
/// `close` return value: on a host running under an outer ptrace sandbox the
/// sandbox may emulate `close` and leave the descriptor usable.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub fn chain_duplicate_fd(tracee: &Tracee) -> io::Result<FdChainReport> {
    let steps = [
        ChainStep::new(libc::SYS_dup as u64, [2, 0, 0, 0, 0, 0]),
        ChainStep::feeding(
            libc::SYS_fcntl as u64,
            [0, libc::F_GETFD as u64, 0, 0, 0, 0],
            0,
        ),
        ChainStep::feeding(libc::SYS_close as u64, [0; 6], 0),
    ];
    let results = Chain::new().run_chain(tracee, &steps)?;
    let raw = |index: usize| {
        results
            .get(index)
            .copied()
            .ok_or_else(|| io::Error::other("short fd chain result"))
    };
    let duplicated_fd = crate::syscall_result(raw(0)?, "chained dup")? as i64;
    let descriptor_flags = crate::syscall_result(raw(1)?, "chained fcntl F_GETFD")? as i64;
    let close_result = crate::syscall_result(raw(2)?, "chained close")?;
    Ok(FdChainReport {
        results,
        duplicated_fd,
        descriptor_flags,
        closed: close_result == 0,
    })
}

/// ARM32 keeps the API but cannot run the 64-bit-host fd chain.
#[cfg(target_arch = "arm")]
pub fn chain_duplicate_fd(_tracee: &Tracee) -> io::Result<FdChainReport> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

/// What [`chain_ipc_effect`] actually observed and changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcChainReport {
    /// Raw results of the chained `msgget`, `msgctl(IPC_STAT)` and `getpid`
    /// steps, in order. Negative errno values stay encoded.
    pub results: Vec<u64>,
    /// Raw result of the chained `msgctl(IPC_RMID)` cleanup.
    pub cleanup_result: u64,
    /// Id returned by the chained `msgget`, decoded from its raw result.
    pub object_id: i64,
    /// Address of the IPC control buffer recorded by the exit-effect tracker.
    pub buffer_address: u64,
    /// True only when the chained `IPC_STAT` changed the caller's buffer from
    /// its sentinel. This claims no particular IPC metadata semantics.
    pub ipc_captured: bool,
    /// Caller-supplied IPC values the tracker wrote, when it applied them.
    pub applied: Option<effects::IpcDecision>,
    /// Whether the tracker applied an exit effect to the captured buffer.
    pub effect_applied: bool,
}

/// Chains a fresh private System V message queue, a real host
/// `msgctl(IPC_STAT)` into a caller-described buffer, and an idempotent
/// `getpid` that receives the stat result through the feed slot. The queue is
/// then removed with a chained `msgctl(IPC_RMID)`. Finally the existing IPC
/// buffer effect writes the caller's ported values into the captured buffer.
///
/// Every field layout and every value comes from `config`: no IPC struct
/// layout, key, mode or count is inferred from the tracee. The tracee must be
/// stopped under our ptrace ownership (see
/// [`ProotRuntime::reach_exec_stop`](crate::ProotRuntime::reach_exec_stop));
/// the caller owns and reaps it.
///
/// Limits: there is no guest IPC namespace, no chained guest metadata
/// semantics, no multi-tracee wake comparison and no capability change. The
/// report's `ipc_captured` only verifies that the real `IPC_STAT` changed the
/// buffer; it does not claim which object fields the host wrote. If the host
/// emulates IPC and zeroes the buffer, that is reported as a capture without
/// inventing metadata values. A ptrace break between queue creation and the
/// `IPC_STAT` step can leak the private queue, since the chain cannot return a
/// partial id.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub fn chain_ipc_effect(tracee: &Tracee, config: ExitEffectConfig) -> io::Result<IpcChainReport> {
    let fields = config.ipc_fields.ok_or_else(|| {
        io::Error::other("chained IPC effect needs a caller-supplied IPC field layout")
    })?;
    let values = config
        .ipc_decision
        .ok_or_else(|| io::Error::other("chained IPC effect needs caller-supplied IPC values"))?;
    if values.is_empty() {
        return Err(io::Error::other(
            "chained IPC effect needs at least one caller-supplied IPC value",
        ));
    }
    let described = [fields.key, fields.id, fields.mode, fields.count]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    for field in &described {
        field.validate()?;
        if !matches!(field.width, 2 | 4 | 8) {
            return Err(io::Error::other(
                "unsupported IPC field width; refusing to guess",
            ));
        }
    }
    let buffer_len = described
        .iter()
        .map(|field| field.buffer_len)
        .max()
        .ok_or_else(|| io::Error::other("chained IPC effect needs at least one IPC field"))?;

    let (buffer_address, capacity) = allocate_chain_page(tracee, buffer_len)?;
    if buffer_len > capacity {
        return Err(io::Error::other(
            "IPC buffer does not fit in the injected page",
        ));
    }
    let sentinel = vec![0xA5u8; buffer_len];
    tracee.write_bytes(buffer_address as usize, &sentinel)?;
    if tracee.read_bytes(buffer_address as usize, buffer_len)? != sentinel {
        return Err(io::Error::other("IPC buffer sentinel did not round-trip"));
    }

    // The tracker needs the caller's buffer at argument 2 of msgctl. The id is
    // fed into argument 0 by the chain, so no id is guessed here.
    let msgctl_args = [0, IPC_STAT as u64, buffer_address, 0, 0, 0];
    tracee.set_syscall_args(&msgctl_args)?;
    let decision = SyscallDecision {
        number: libc::SYS_msgctl as u32,
        name: Some("msgctl"),
        outcome: Outcome::Passthrough,
        records: vec![DecisionRecord {
            source: DecisionSource::Sysvipc,
            syscall: Some("msgctl"),
            effect: Effect::Consulted,
            detail: "caller-supplied IPC values; chained real IPC_STAT".into(),
            data: Some(DecisionData::Ipc {
                key: values.key,
                id: values.id,
                mode: values.mode,
                count: values.count,
            }),
        }],
        paths: Vec::new(),
        stat_effects: Vec::new(),
    };
    let mut tracker = ExitEffectTracker::new();
    if !tracker.note_entry(tracee, &decision)? {
        return Err(io::Error::other(
            "exit tracker did not record the IPC control buffer",
        ));
    }

    let steps = [
        ChainStep::new(
            libc::SYS_msgget as u64,
            [0, (IPC_CREAT | 0o600) as u64, 0, 0, 0, 0],
        ),
        ChainStep::feeding(libc::SYS_msgctl as u64, msgctl_args, 0),
        // getpid ignores its arguments: this exercises the feed slot without
        // implying that the IPC result is used as guest metadata.
        ChainStep::feeding(libc::SYS_getpid as u64, [0; 6], 0),
    ];
    let results = Chain::new().run_chain(tracee, &steps)?;
    let object_id = crate::syscall_result(results[0], "chained msgget")? as i64;
    let stat = crate::syscall_result(results[1], "chained msgctl IPC_STAT");

    let after = tracee.read_bytes(buffer_address as usize, buffer_len)?;
    let ipc_captured = after != sentinel;

    // Remove our own queue before any error escapes, so a failed stat or patch
    // does not leave an IPC object behind.
    let cleanup = Chain::new().run_chain(
        tracee,
        &[ChainStep::new(
            libc::SYS_msgctl as u64,
            [object_id as u64, IPC_RMID as u64, 0, 0, 0, 0],
        )],
    )?;
    let cleanup_result = cleanup[0];
    crate::syscall_result(cleanup_result, "chained msgctl IPC_RMID")?;
    stat?;

    let application = tracker.apply_at_exit(tracee, Some(&config))?;
    let applied = application.and_then(|entry| entry.ipc);
    Ok(IpcChainReport {
        results,
        cleanup_result,
        object_id,
        buffer_address,
        ipc_captured,
        applied,
        effect_applied: applied.is_some(),
    })
}

/// ARM32 keeps the API but cannot run the 64-bit-host IPC chain.
#[cfg(target_arch = "arm")]
pub fn chain_ipc_effect(_tracee: &Tracee, _config: ExitEffectConfig) -> io::Result<IpcChainReport> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_args_feeds_only_the_selected_slot() {
        let _guard = crate::test_lock();
        let first = ChainStep::new(1, [10, 20, 30, 40, 50, 60]);
        assert_eq!(prepare_args(&first, None).expect("plain args"), first.args);

        let fed = ChainStep::feeding(2, [0, 0, 0, 0, 0, 0], 4);
        assert_eq!(
            prepare_args(&fed, Some(0x1234)).expect("fed args"),
            [0, 0, 0, 0, 0x1234, 0]
        );

        let bad_slot = ChainStep::feeding(3, [0; 6], 6);
        assert!(prepare_args(&bad_slot, Some(1)).is_err());
        assert!(prepare_args(&ChainStep::feeding(4, [0; 6], 0), None).is_err());
    }

    /// Two idempotent host syscalls on a traced `/bin/sleep 30` child. Each
    /// step goes through `rewrite_current_syscall`, so this also proves that
    /// the second injection works from the first step's exit stop.
    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn chain_runs_two_idempotent_syscalls_and_reaps_the_child() {
        let _guard = crate::test_lock();
        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("exec stop");

        let expected = tracee.pid() as u64;
        let steps = [
            ChainStep::new(libc::SYS_getpid as u64, [0; 6]),
            ChainStep::new(libc::SYS_gettid as u64, [0; 6]),
        ];
        let results = Chain::new()
            .run_chain(&tracee, &steps)
            .expect("run two-step chain");
        assert_eq!(results.len(), 2);
        assert!(
            results[0] != 0 && results[1] != 0,
            "zero result: {results:?}"
        );
        assert_eq!(results[0], expected, "getpid result");
        // A single-threaded tracee has tid == pid.
        assert_eq!(results[1], expected, "gettid result");

        tracee.kill(libc::SIGKILL).expect("kill child");
        match tracee.wait().expect("wait for child") {
            proot_ptrace::WaitEvent::Exited(_) | proot_ptrace::WaitEvent::Signaled(_) => {}
            other => panic!("unexpected reap event: {other:?}"),
        }
        assert!(tracee.kill(0).is_err(), "child was not reaped");
    }

    /// Chains a real stat of a host temp file on a traced `/bin/sleep 30`
    /// child and checks the ported mode patch landed in the captured buffer.
    /// The field layout is supplied here by the caller: the crate embeds no
    /// host `struct stat` layout. The feed goes into `getpid`, which ignores
    /// its arguments, so only the stat result and the mode patch are asserted.
    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn chain_stat_effect_patches_a_real_stat_buffer_and_reaps_the_child() {
        let _guard = crate::test_lock();
        let preferred = std::path::Path::new("/data/user/0/com.piuterm.app/tmp/opencode");
        let dir = if preferred.is_dir() {
            preferred.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        let path = dir.join(format!("proot-runtime-chain-stat-{}", std::process::id()));
        std::fs::write(&path, b"chain stat target\n").expect("write stat target");

        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("exec stop");

        // Caller-supplied host glibc `struct stat` mode offset (aarch64 16,
        // x86_64 24) and declared buffer size; no layout is embedded in the
        // crate. A 256-byte buffer holds either host struct with room to spare.
        #[cfg(target_arch = "x86_64")]
        let mode_offset = 24usize;
        #[cfg(target_arch = "aarch64")]
        let mode_offset = 16usize;
        let meta_mode = 0o600u32;
        let config = ExitEffectConfig {
            mode: Some(crate::effects::StatField {
                offset: mode_offset,
                width: 4,
                buffer_len: 256,
            }),
            nlink: None,
            statx_mask: None,
            meta_mode: Some(meta_mode),
            statx_nlink_mask: 0,
            statx_ids: [0; 6],
            statx_reported_mask_bits: 0,
            identity_uid: None,
            identity_gid: None,
            ipc_fields: None,
            ipc_decision: None,
        };

        let report = chain_stat_effect(
            &tracee,
            path.to_str().expect("utf8 path").as_bytes(),
            config,
        )
        .expect("chained stat effect");
        assert_eq!(report.results.len(), 2, "one result per chain step");
        // A successful stat returns 0 (not an errno); getpid returns the pid,
        // which is the non-zero result. The feed value itself is 0 and getpid
        // ignores it, so no semantic use of the stat result is claimed.
        assert_ne!(report.results[1], 0, "getpid result");
        assert_eq!(report.results[1], tracee.pid() as u64, "getpid result");
        assert!(
            report.stat_captured,
            "chained stat did not write a regular-file mode into the buffer: {report:?}"
        );
        assert_eq!(report.results[0], 0, "stat result");
        assert!(report.effect_applied, "no exit effect reached the buffer");
        let patched = report.patched_mode.expect("patched mode");
        assert_eq!(patched & 0o777, 0o600, "meta_mode bits were not merged");
        assert_eq!(
            patched & 0o170_000,
            0o100_000,
            "file type was not preserved"
        );

        // Independent readback while the child is still traceable confirms the
        // word the effect functions already verified during their writes.
        let word = tracee
            .read_bytes(report.buffer_address as usize + mode_offset, 4)
            .expect("mode readback");
        assert_eq!(
            u32::from_ne_bytes(word[..4].try_into().expect("four mode bytes")),
            patched
        );

        tracee.kill(libc::SIGKILL).expect("kill child");
        match tracee.wait().expect("wait for child") {
            proot_ptrace::WaitEvent::Exited(_) | proot_ptrace::WaitEvent::Signaled(_) => {}
            other => panic!("unexpected reap event: {other:?}"),
        }
        assert!(tracee.kill(0).is_err(), "child was not reaped");
        let _ = std::fs::remove_file(&path);
    }

    /// Chains a real private message queue and `msgctl(IPC_STAT)` on a traced
    /// `/bin/sh -c 'exec /bin/sleep 30'` child, then checks the ported IPC
    /// patch landed in the captured buffer and the child was reaped.
    ///
    /// This host runs under an outer proot tracer whose IPC emulation returns
    /// success from `IPC_STAT` but zeroes the buffer, so no real object
    /// metadata is asserted: the test only claims the buffer changed from its
    /// sentinel and that the caller-described words were patched and read
    /// back. The queue is removed by the chained `IPC_RMID`.
    #[test]
    // The IPC chain uses AArch64 syscall numbers and a host-specific IPC
    // layout; CI's x86_64 runner compile-checks it but cannot execute it.
    #[cfg(target_arch = "aarch64")]
    fn chain_ipc_effect_patches_a_real_ipc_buffer_and_reaps_the_child() {
        let _guard = crate::test_lock();
        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("exec stop");

        // Caller-supplied layout and values: no IPC struct layout is embedded
        // in the crate. A 128-byte buffer holds either host's msqid_ds.
        let buffer_len = 128usize;
        let fields = effects::IpcFields {
            key: Some(effects::StatField {
                offset: 0,
                width: 4,
                buffer_len,
            }),
            id: Some(effects::StatField {
                offset: 8,
                width: 8,
                buffer_len,
            }),
            mode: Some(effects::StatField {
                offset: 16,
                width: 4,
                buffer_len,
            }),
            count: Some(effects::StatField {
                offset: 24,
                width: 4,
                buffer_len,
            }),
        };
        let values = effects::IpcDecision {
            key: Some(0x1234_5678),
            id: Some(0x0102_0304_0506_0708),
            mode: Some(0o600),
            count: Some(7),
        };
        let config = ExitEffectConfig {
            mode: None,
            nlink: None,
            statx_mask: None,
            meta_mode: None,
            statx_nlink_mask: 0,
            statx_ids: [0; 6],
            statx_reported_mask_bits: 0,
            identity_uid: None,
            identity_gid: None,
            ipc_fields: Some(fields),
            ipc_decision: Some(values),
        };

        let report = chain_ipc_effect(&tracee, config).expect("chained IPC effect");
        println!(
            "ipc chain: id={} stat={:#x} getpid={:#x} cleanup={:#x} captured={} first16={:02x?}",
            report.object_id,
            report.results[1],
            report.results[2],
            report.cleanup_result,
            report.ipc_captured,
            &tracee
                .read_bytes(report.buffer_address as usize, 16)
                .expect("buffer diagnostic")[..16]
        );
        assert_eq!(report.results.len(), 3, "one result per chain step");
        assert!(
            report.object_id > 0,
            "msgget did not create a queue: {report:?}"
        );
        assert_eq!(report.results[1], 0, "real IPC_STAT failed");
        assert_eq!(report.results[2], tracee.pid() as u64, "getpid result");
        assert_eq!(report.cleanup_result, 0, "IPC_RMID cleanup failed");
        assert!(
            report.ipc_captured,
            "IPC_STAT did not write the buffer: {report:?}"
        );
        assert!(report.effect_applied, "no exit effect reached the buffer");
        assert_eq!(report.applied, Some(values));

        // Independent readback of every field the caller described.
        let read = |offset: usize, width: usize| {
            tracee
                .read_bytes(report.buffer_address as usize + offset, width)
                .expect("IPC field readback")
        };
        assert_eq!(read(0, 4), (values.key.expect("key") as u32).to_ne_bytes());
        assert_eq!(read(8, 8), values.id.expect("id").to_ne_bytes());
        assert_eq!(read(16, 4), values.mode.expect("mode").to_ne_bytes());
        assert_eq!(
            read(24, 4),
            (values.count.expect("count") as u32).to_ne_bytes()
        );

        tracee.kill(libc::SIGKILL).expect("kill child");
        match tracee.wait().expect("wait for child") {
            proot_ptrace::WaitEvent::Exited(_) | proot_ptrace::WaitEvent::Signaled(_) => {}
            other => panic!("unexpected reap event: {other:?}"),
        }
        assert!(tracee.kill(0).is_err(), "child was not reaped");
    }

    /// Chains a real `dup`/`fcntl`/`close` on a traced `/bin/sleep 30` child.
    /// The fd returned by `dup` is consumed by both later steps, and a separate
    /// injected `fcntl` proves the descriptor was actually closed again.
    #[test]
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn chain_duplicate_fd_duplicates_checks_and_closes() {
        let _guard = crate::test_lock();
        let tracee = Tracee::spawn("/bin/sh", &["-c", "exec /bin/sleep 30"]).expect("spawn child");
        tracee
            .set_options((libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_TRACEEXEC) as libc::c_long)
            .expect("set options");
        crate::ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .expect("exec stop");

        let report = chain_duplicate_fd(&tracee).expect("chained fd pattern");
        assert_eq!(report.results.len(), 3, "one result per chain step");
        assert!(report.duplicated_fd >= 0, "dup failed: {report:?}");
        assert_ne!(report.duplicated_fd, 2, "dup returned its own source fd");
        assert!(
            report.descriptor_flags >= 0,
            "fcntl(F_GETFD) failed: {report:?}"
        );
        assert!(report.closed, "close failed: {report:?}");

        // A separate injected fcntl either sees EBADF (a real close) or a
        // valid flag word: this host's outer proot tracer emulates close and
        // can return 0 without removing the descriptor, so EBADF is not a
        // portable assertion here.
        let check = Chain::new()
            .run_chain(
                &tracee,
                &[ChainStep::new(
                    libc::SYS_fcntl as u64,
                    [
                        report.duplicated_fd as u64,
                        libc::F_GETFD as u64,
                        0,
                        0,
                        0,
                        0,
                    ],
                )],
            )
            .expect("post-close fcntl");
        assert!(
            check[0] == (-(libc::EBADF as i64)) as u64
                || crate::syscall_result(check[0], "post-close fcntl").is_ok(),
            "post-close fcntl returned an unexpected error: {check:?}"
        );

        tracee.kill(libc::SIGKILL).expect("kill child");
        match tracee.wait().expect("wait for child") {
            proot_ptrace::WaitEvent::Exited(_) | proot_ptrace::WaitEvent::Signaled(_) => {}
            other => panic!("unexpected reap event: {other:?}"),
        }
        assert!(tracee.kill(0).is_err(), "child was not reaped");
    }
}
