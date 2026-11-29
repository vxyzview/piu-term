//! Pure, host-testable part of PRoot's binding-aware path translation
//! (`path/binding.c`, `path/path.c`, `path/canon.c`).
//!
//! Ground truth: byte-identical `binding.c`, `path.c` and `canon.c` recorded in
//! `proot-binding-min` through plain-argument wrappers over a zeroed fake
//! `Tracee` holding two ordered binding lists.  `lstat` reports every component
//! as a directory and the `/proc` link hooks return "no emulated link", so
//! the pure translation core reads neither the host filesystem nor a live
//! tracee.
//!
//! Left out (tracee/filesystem-dependent, never faked): full `/proc` link
//! emulation (`readlink_proc`), tracee fd tables, guest-visible link targets,
//! glue creation, binding initialization (`new_binding`, `initialize_bindings`),
//! induced bindings and extension notifications.
//! `canonicalize_with_bindings` therefore uses the lexical core of
//! `translate::canonicalize`; it assumes a root binding covers every component
//! (as PRoot's initialized namespace always does).
//!
//! `proc_fd_path`, `proc_dir_path`, `proc_exe_path`, `translate_path_with_fd`
//! and `translate_proc_path` add a host-side slice: they read
//! `/proc/<pid>/fd/<n>`, `/proc/<pid>/root`, `/proc/<pid>/cwd` and
//! `/proc/<pid>/exe` of a *real* host process (also via `self`), with pids
//! mapped through [`PidMap`] (default: identity). Callers must populate
//! [`PidMap`] when a guest pid differs from the host pid that owns the link.
//!
//! [`proc_file_path`] and [`translate_proc_file`] extend that slice to file
//! *contents*: a fixed allow-list (`maps`, `status`, `cmdline`, `mounts`, `stat`,
//! `statm`, `limits`, `environ`) is read as bytes from `/proc/<host_pid>/<name>`.
//! The bytes come from the **host process**, not from the guest rootfs: these
//! paths are not created inside the guest filesystem and no binding substitution
//! pretends otherwise. [`translate_proc_path`] can only return a path, so for an
//! allow-listed file it writes the host proc path into its buffer and drops the
//! contents; callers that need the bytes call [`translate_proc_file`] directly.
//!
//! Limits: there is no guest pid namespace and no guest process contents — the
//! host kernel's view of the mapped host pid is all that is exposed. There are
//! no writes, no shell expansion, no `/proc/<pid>/task/*`, no fd-table
//! enumeration, and no arbitrary proc entries: every name outside the
//! allow-list (and every per-process path with further components) is rejected
//! with `-EINVAL` instead of being opened or guessed at.
//!
//! `canonicalize_with_host_symlinks` adds a *host-testable* slice of symlink
//! dereferencing: it calls `read_link` on the host representation of each
//! component under a supplied `rootfs` prefix.  It is not a tracee emulator:
//! absolute targets are reinterpreted as guest-absolute (so they stay inside
//! `rootfs`), no `/proc` translation is attempted, and every symlink is
//! followed (no `deref_final` switch).  Binding host prefixes are interpreted
//! relative to `rootfs`, so the root binding's host side should be `/`.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::ffi::c_int;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;

use crate::port::compare_paths2;
use crate::translate;

pub const PATH_MAX: usize = 4096;

const EQUAL: c_int = 0;
const PATH1_IS_PREFIX: c_int = 1;
const PATH2_IS_PREFIX: c_int = 2;
const NOT_COMPARABLE: c_int = 3;
const EPERM: c_int = -1;
const ENOENT: c_int = -2;
const EIO: c_int = -5;
const EBADF: c_int = -9;
const EACCES: c_int = -13;
const EINVAL: c_int = -22;
const ENOTDIR: c_int = -20;
const ENAMETOOLONG: c_int = -36;
const ELOOP: c_int = -40;
const AT_FDCWD: c_int = -100;

/// `Side` from `path/path.h`: which end of a binding a path is expressed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Guest,
    Host,
}

impl Side {
    /// `None` for `PENDING`, which the recording harness never uses.
    pub fn from_raw(value: c_int) -> Option<Self> {
        match value {
            0 => Some(Self::Guest),
            1 => Some(Self::Host),
            _ => None,
        }
    }
}

fn c_len(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

fn compare_paths(path1: &[u8], path2: &[u8]) -> c_int {
    compare_paths2(Some(path1), c_len(path1), Some(path2), c_len(path2))
}

/// A single `Binding` (`path/binding.h`): host and guest prefixes plus the
/// `need_substitution` flag computed by `insort_binding2()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub host: Vec<u8>,
    pub guest: Vec<u8>,
    pub need_substitution: bool,
}

impl Binding {
    pub fn new(host: &[u8], guest: &[u8]) -> Self {
        Self {
            host: host[..c_len(host)].to_vec(),
            guest: guest[..c_len(guest)].to_vec(),
            need_substitution: compare_paths(host, guest) != EQUAL,
        }
    }
}

/// Bindings in the two traversal orders PRoot builds with `insort_binding()`.
/// The same bindings appear in both lists; only their order differs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bindings {
    pub guest: Vec<Binding>,
    pub host: Vec<Binding>,
}

impl Bindings {
    /// `guest` and `host` are `(host_path, guest_path)` pairs in guest/host
    /// order respectively.  The root binding (`guest == "/"`) must be last in
    /// `guest`, as `get_root()` expects.
    pub fn new(guest: &[(&[u8], &[u8])], host: &[(&[u8], &[u8])]) -> Self {
        Self {
            guest: guest.iter().map(|(h, g)| Binding::new(h, g)).collect(),
            host: host.iter().map(|(h, g)| Binding::new(h, g)).collect(),
        }
    }

    fn root(&self) -> Option<&[u8]> {
        self.guest
            .last()
            .filter(|b| compare_paths(&b.guest, b"/") == EQUAL)
            .map(|b| b.host.as_slice())
    }
}

fn list(bindings: &Bindings, side: Side) -> &[Binding] {
    match side {
        Side::Guest => &bindings.guest,
        Side::Host => &bindings.host,
    }
}

/// `belongs_to_guestfs()` (`path/path.c:521`).
pub fn belongs_to_guestfs(bindings: &Bindings, host_path: &[u8]) -> bool {
    let Some(root) = bindings.root() else {
        return false;
    };
    matches!(compare_paths(root, host_path), EQUAL | PATH1_IS_PREFIX)
}

/// `get_binding()` (`path/binding.c:120`), including the host-side skip for
/// paths that belong to a non-"/" root, and first-match traversal order.
pub fn get_binding<'a>(bindings: &'a Bindings, side: Side, path: &[u8]) -> Option<&'a Binding> {
    for binding in list(bindings, side) {
        let reference = match side {
            Side::Guest => &binding.guest,
            Side::Host => &binding.host,
        };
        let comparison = compare_paths2(Some(reference), reference.len(), Some(path), path.len());
        if comparison != EQUAL && comparison != PATH1_IS_PREFIX {
            continue;
        }
        if side == Side::Host
            && bindings
                .root()
                .is_some_and(|root| compare_paths(root, b"/") != EQUAL)
            && belongs_to_guestfs(bindings, path)
        {
            continue;
        }
        return Some(binding);
    }
    None
}

/// `substitute_path_prefix()` (`path/path.c:679`), including the `"/"` special
/// cases and the `-ENAMETOOLONG` cutoff.  Returns the new length, or `-errno`.
pub fn substitute_path_prefix(
    path: &mut [u8],
    old_prefix_length: usize,
    new_prefix: &[u8],
    new_prefix_length: usize,
) -> c_int {
    let path_length = c_len(path);
    let limit = PATH_MAX.min(path.len());
    if old_prefix_length > path_length || new_prefix_length > c_len(new_prefix) {
        return ENAMETOOLONG;
    }

    if new_prefix_length == 1 {
        // "/foo" -> "/" must not become "//..."; path == "/" becomes "/".
        let new_length = path_length - old_prefix_length;
        if new_length != 0 {
            path.copy_within(old_prefix_length..path_length, 0);
        } else {
            path[0] = b'/';
        }
        let new_length = if new_length == 0 { 1 } else { new_length };
        if new_length >= limit {
            return ENAMETOOLONG;
        }
        path[new_length] = 0;
        new_length as c_int
    } else if old_prefix_length == 1 {
        // "/" -> "/foo" must insert a separator, not concatenate "/foobin".
        let mut new_length = new_prefix_length + path_length;
        if new_length >= limit {
            return ENAMETOOLONG;
        }
        if path_length > 1 {
            path.copy_within(..path_length, new_prefix_length);
        } else {
            // C resets new_length for path == "/" to avoid counting two roots.
            new_length = new_prefix_length;
        }
        path[..new_prefix_length].copy_from_slice(&new_prefix[..new_prefix_length]);
        path[new_length] = 0;
        new_length as c_int
    } else {
        let new_length = path_length - old_prefix_length + new_prefix_length;
        if new_length >= limit {
            return ENAMETOOLONG;
        }
        path.copy_within(old_prefix_length..path_length, new_prefix_length);
        path[..new_prefix_length].copy_from_slice(&new_prefix[..new_prefix_length]);
        path[new_length] = 0;
        new_length as c_int
    }
}

/// `substitute_binding()` (`path/binding.c:239`): `-ENOENT`, `0` (symmetric)
/// or `1` (substituted).  The C version ignores the prefix-substitution error,
/// and so does this port.
pub fn substitute_binding(bindings: &Bindings, side: Side, path: &mut [u8]) -> c_int {
    let Some(binding) = get_binding(bindings, side, path) else {
        return ENOENT;
    };
    if !binding.need_substitution {
        return 0;
    }
    let (reference, reverse) = match side {
        Side::Guest => (&binding.guest, &binding.host),
        Side::Host => (&binding.host, &binding.guest),
    };
    let _ = substitute_path_prefix(path, reference.len(), reverse, reverse.len());
    1
}

/// `detranslate_path()` (`path/path.c:402`) with `readlink_proc2()` stubbed to
/// "no emulated link": a `/proc` referrer keeps binding resolution but has no
/// sanity check, exactly as the original does when the hook returns 0.
pub fn detranslate_path(bindings: &Bindings, path: &mut [u8], referrer: Option<&[u8]>) -> c_int {
    if c_len(path) >= PATH_MAX.min(path.len()) && path.len() >= PATH_MAX {
        return ENAMETOOLONG;
    }
    if path.first() != Some(&b'/') {
        return 0;
    }

    let (mut sanity_check, mut follow_binding) = (true, true);
    if let Some(referrer) = referrer {
        sanity_check = false;
        follow_binding = false;
        if compare_paths(b"/proc", referrer) == PATH1_IS_PREFIX {
            follow_binding = true;
        } else if !belongs_to_guestfs(bindings, referrer) {
            let referree = get_binding(bindings, Side::Host, path);
            let binding_referrer = get_binding(bindings, Side::Host, referrer);
            if let (Some(referree), Some(binding_referrer)) = (referree, binding_referrer) {
                follow_binding = compare_paths(&referree.host, &binding_referrer.host) == EQUAL;
            }
        }
    }

    if follow_binding {
        match substitute_binding(bindings, Side::Host, path) {
            0 => return 0,
            1 => return c_len(path) as c_int + 1,
            _ => {}
        }
    }

    let Some(root) = bindings.root() else {
        // The C version asserts a root binding exists; never panic across FFI.
        return if sanity_check { EPERM } else { 0 };
    };
    let reject = if sanity_check { EPERM } else { 0 };
    match compare_paths(root, path) {
        PATH1_IS_PREFIX => {
            let prefix_length = if root.len() == 1 { 0 } else { root.len() };
            let new_length = c_len(path) - prefix_length;
            path.copy_within(prefix_length..prefix_length + new_length, 0);
            path[new_length] = 0;
            new_length as c_int + 1
        }
        EQUAL => {
            path[0] = b'/';
            path[1] = 0;
            2
        }
        PATH2_IS_PREFIX | NOT_COMPARABLE => reject,
        _ => reject,
    }
}

/// `canonicalize()` (`path/canon.c:199`) with a binding-aware namespace and
/// every component reported as an existing directory.  Symlinks and `/proc`
/// emulation are excluded; with a root binding, the lexical core is unchanged.
pub fn canonicalize_with_bindings(
    user_path: &[u8],
    deref_final: c_int,
    guest_path: &mut [u8],
    recursion_level: std::ffi::c_uint,
) -> c_int {
    translate::canonicalize(Some(user_path), deref_final, guest_path, recursion_level)
}

/// Resolve a guest path to a host path under `rootfs`, following real symlinks
/// found on the host with `read_link`.  Unlike `canonicalize_with_bindings`,
/// this touches the filesystem: it is meant for host-side tests and for
/// callers that own a host rootfs, not for emulating a live tracee.
///
/// - `user_path` is C-string-like (bytes after the first NUL are ignored); an
///   absolute path is used as-is, a relative one is joined onto `guest_cwd`
///   (which must be an absolute guest path, otherwise `-EINVAL`).
/// - Each component is mapped guest→host with `substitute_binding` and then
///   prefixed with `rootfs`.  Binding host prefixes are therefore *guest-root
///   relative* (use `/` for the root binding).
/// - Symlinks are followed left to right: a relative target is interpreted in
///   the symlink's parent directory and an absolute target as guest-absolute.
///   More than `max_links` dereferences returns `-ELOOP`, matching the C
///   `recursion_level > MAXSYMLINKS` check.
/// - `..` past guest root and any host path that would fall outside `rootfs`
///   return `-EPERM` instead of silently clamping.
/// - `PATH_MAX`/`NAME_MAX` overruns return `-ENAMETOOLONG`; missing targets
///   (including dangling symlinks) return `-ENOENT`.
///
/// Out of scope: `/proc/<pid>/fd`, tracee fd tables, guest-visible link
/// targets, and `deref_final` (all symlinks are followed).
pub fn canonicalize_with_host_symlinks(
    user_path: &[u8],
    guest_cwd: &[u8],
    rootfs: &[u8],
    bindings: &Bindings,
    max_links: std::ffi::c_uint,
) -> Result<Vec<u8>, c_int> {
    let user_path = &user_path[..c_len(user_path)];
    let guest_cwd = &guest_cwd[..c_len(guest_cwd)];
    let rootfs = &rootfs[..c_len(rootfs)];

    // Join the guest base and input the same way translate_path() does.
    let joined = if user_path.first() == Some(&b'/') {
        user_path.to_vec()
    } else {
        if guest_cwd.first() != Some(&b'/') {
            return Err(-22); // -EINVAL
        }
        let mut buf = vec![0u8; PATH_MAX];
        let status = translate::join_paths2(&mut buf, guest_cwd, user_path);
        if status < 0 {
            return Err(status);
        }
        buf[..c_len(&buf)].to_vec()
    };
    check_len(&joined)?;

    let mut pending = components(&joined)?;
    let mut resolved: Vec<Vec<u8>> = Vec::new();
    let mut followed = 0u32;

    while let Some(component) = pending.pop_front() {
        if component == b"." {
            continue;
        }
        if component == b".." {
            // Explicit escape rejection, intentionally stricter than the
            // lexical core's clamp-at-root behavior.
            if resolved.is_empty() {
                return Err(EPERM);
            }
            resolved.pop();
            continue;
        }

        resolved.push(component);
        let guest_path = join_guest(&resolved)?;
        let host_path = guest_to_host(bindings, rootfs, &guest_path)?;
        ensure_under_rootfs(rootfs, &host_path)?;

        let path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&host_path));
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| io_errno(&e))?;
        if metadata.file_type().is_symlink() {
            followed += 1;
            if followed > max_links {
                return Err(ELOOP);
            }
            let target = std::fs::read_link(&path).map_err(|e| io_errno(&e))?;
            let target = target.as_os_str().as_bytes();
            check_len(target)?;
            // Resolve the target from the symlink's parent, not from its own
            // location; an absolute target restarts at guest root.
            resolved.pop();
            if target.first() == Some(&b'/') {
                resolved.clear();
            }
            let target_components = components(target)?;
            for part in target_components.into_iter().rev() {
                pending.push_front(part);
            }
        } else if !pending.is_empty() && !metadata.is_dir() {
            return Err(ENOTDIR);
        }
    }

    let guest_path = join_guest(&resolved)?;
    let host_path = guest_to_host(bindings, rootfs, &guest_path)?;
    ensure_under_rootfs(rootfs, &host_path)?;
    Ok(host_path)
}

fn check_len(path: &[u8]) -> Result<(), c_int> {
    if path.len() >= PATH_MAX {
        Err(ENAMETOOLONG)
    } else {
        Ok(())
    }
}

fn components(path: &[u8]) -> Result<VecDeque<Vec<u8>>, c_int> {
    let mut result = VecDeque::new();
    let mut cursor = 0usize;
    while cursor < path.len() {
        while cursor < path.len() && path[cursor] == b'/' {
            cursor += 1;
        }
        let start = cursor;
        while cursor < path.len() && path[cursor] != b'/' {
            cursor += 1;
        }
        if cursor > start {
            if cursor - start >= translate::NAME_MAX {
                return Err(ENAMETOOLONG);
            }
            result.push_back(path[start..cursor].to_vec());
        }
    }
    Ok(result)
}

fn join_guest(components: &[Vec<u8>]) -> Result<Vec<u8>, c_int> {
    let mut path = vec![b'/'];
    for (index, component) in components.iter().enumerate() {
        if index > 0 {
            path.push(b'/');
        }
        path.extend_from_slice(component);
    }
    check_len(&path)?;
    Ok(path)
}

fn guest_to_host(bindings: &Bindings, rootfs: &[u8], guest_path: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut mapped = vec![0u8; PATH_MAX];
    mapped[..guest_path.len()].copy_from_slice(guest_path);
    // No binding matched (ENOENT) or a symmetric binding did nothing: identity.
    let _ = substitute_binding(bindings, Side::Guest, &mut mapped);
    let mapped = &mapped[..c_len(&mapped)];
    let root = rootfs.strip_suffix(b"/").unwrap_or(rootfs);
    let mut host = root.to_vec();
    if !mapped.is_empty() {
        if mapped.first() != Some(&b'/') {
            host.push(b'/');
        }
        host.extend_from_slice(mapped);
    }
    check_len(&host)?;
    Ok(host)
}

fn ensure_under_rootfs(rootfs: &[u8], host_path: &[u8]) -> Result<(), c_int> {
    let root = rootfs.strip_suffix(b"/").unwrap_or(rootfs);
    if root.is_empty() {
        return Ok(());
    }
    if host_path == root
        || (host_path.starts_with(root) && host_path.get(root.len()) == Some(&b'/'))
    {
        Ok(())
    } else {
        Err(EPERM)
    }
}

fn io_errno(error: &std::io::Error) -> c_int {
    match error.kind() {
        ErrorKind::NotFound => ENOENT,
        ErrorKind::PermissionDenied => EACCES,
        ErrorKind::NotADirectory => ENOTDIR,
        _ => EIO,
    }
}

/// `translate_path()` (`path/path.c:318`) with `AT_FDCWD`, an absolute `cwd`
/// and no symlinks: canonicalize in the guest namespace, then substitute the
/// guest prefix with its host counterpart.  Other `dir_fd` values need
/// `/proc/<pid>/fd` from a live tracee and are not supported here.
pub fn translate_path(
    bindings: &Bindings,
    result: &mut [u8],
    dir_fd: c_int,
    user_path: &[u8],
    deref_final: c_int,
    cwd: &[u8],
) -> c_int {
    if dir_fd != AT_FDCWD {
        return -20; // -ENOTDIR: no live /proc/<pid>/fd to read
    }
    let Some(&first) = user_path.first() else {
        return -22; // -EINVAL: the C version reads user_path[0]
    };
    let base: &[u8] = if first == b'/' { b"/" } else { cwd };
    // translate_path() leaves the base in the result buffer when canonicalize
    // fails; keep that partial state instead of returning an all-zero buffer.
    if base.len() >= PATH_MAX.min(result.len()) {
        return ENAMETOOLONG;
    }
    result.fill(0);
    result[..base.len()].copy_from_slice(base);

    let mut joined = vec![0u8; PATH_MAX];
    let status = translate::join_paths2(&mut joined, base, user_path);
    if status < 0 {
        return status;
    }

    let mut guest = vec![0u8; PATH_MAX];
    guest[0] = b'/';
    guest[1] = 0;
    let status = translate::canonicalize(Some(&joined), deref_final, &mut guest, 0);
    if status < 0 {
        return status;
    }

    let length = c_len(&guest);
    if length + 1 > result.len() {
        return ENAMETOOLONG;
    }
    result.fill(0);
    result[..=length].copy_from_slice(&guest[..=length]);
    let status = substitute_binding(bindings, Side::Guest, result);
    if status < 0 {
        return status;
    }
    0
}

/// Read the link target of `/proc/<pid>/fd/<dir_fd>` for a *host* process.
///
/// Host-side only: no tracee fd table is emulated and no guest pid is mapped to
/// a host pid. `pid` must be the process that actually owns the descriptor
/// (`std::process::id()` when translating a host fd).
///
/// Errors are returned as negative Linux errno values: `-ENOENT` when the pid
/// or fd link is absent (as for a closed descriptor), `-EBADF` if the kernel
/// reports a bad descriptor, `-EINVAL` for a negative fd, and `-EACCES`,
/// `-ENOTDIR` or `-EIO` for other read failures.
pub fn proc_fd_path(pid: u32, dir_fd: c_int) -> Result<Vec<u8>, c_int> {
    if dir_fd < 0 {
        return Err(EINVAL);
    }
    let path = format!("/proc/{pid}/fd/{dir_fd}");
    std::fs::read_link(path)
        .map(|target| target.as_os_str().as_bytes().to_vec())
        .map_err(proc_read_link_errno)
}

/// Which per-process directory link to read with [`proc_dir_path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcDirKind {
    /// `/proc/<pid>/root`: the process's root directory.
    Root,
    /// `/proc/<pid>/cwd`: the process's current working directory.
    Cwd,
}

/// Read the link target of `/proc/<pid>/root` or `/proc/<pid>/cwd` for a
/// *host* process.
///
/// Host-side only: there is no guest pid namespace, no tracee directory and no
/// mapping of guest pids here. `pid` must be the process whose root/cwd is
/// wanted (`std::process::id()` for the current process).
///
/// Errors are negative Linux errno values, with the same mapping as
/// [`proc_fd_path`]: `-ENOENT` when the pid or link is absent, `-EACCES`,
/// `-ENOTDIR` or `-EIO` for other read failures.
pub fn proc_dir_path(pid: u32, kind: ProcDirKind) -> Result<Vec<u8>, c_int> {
    let entry = match kind {
        ProcDirKind::Root => "root",
        ProcDirKind::Cwd => "cwd",
    };
    let path = format!("/proc/{pid}/{entry}");
    std::fs::read_link(path)
        .map(|target| target.as_os_str().as_bytes().to_vec())
        .map_err(proc_read_link_errno)
}

/// Read the link target of `/proc/<pid>/exe` for a *host* process.
///
/// Host-side only: there is no guest pid namespace and no mapping of guest
/// pids here. `pid` must be the process whose executable is wanted
/// (`std::process::id()` for the current process).
///
/// Errors are negative Linux errno values, with the same mapping as
/// [`proc_fd_path`] and [`proc_dir_path`]: `-ENOENT` when the pid or link is
/// absent, `-EACCES`, `-ENOTDIR` or `-EIO` for other read failures.
pub fn proc_exe_path(pid: u32) -> Result<Vec<u8>, c_int> {
    let path = format!("/proc/{pid}/exe");
    std::fs::read_link(path)
        .map(|target| target.as_os_str().as_bytes().to_vec())
        .map_err(proc_read_link_errno)
}

/// The complete set of per-process files whose *contents* may be read.
/// Fixed in code: callers cannot pass a name through to the filesystem.
const PROC_FILE_NAMES: &[&[u8]] = &[
    b"maps", b"status", b"cmdline", b"mounts", b"stat", b"statm", b"limits", b"environ",
];

fn is_proc_file_name(name: &[u8]) -> bool {
    PROC_FILE_NAMES.contains(&name)
}

/// Read the bytes of `/proc/<pid>/<name>` for a *host* process.
///
/// Host-side only: there is no guest pid namespace and no guest process. `pid`
/// is the host pid that owns the file (`std::process::id()` for `self`), and
/// `name` must be one of [`PROC_FILE_NAMES`]; every other name — including
/// paths with separators — is rejected with `-EINVAL` before any open occurs.
/// The returned bytes are the host kernel's view of that process, not guest
/// rootfs contents and not a link target.
///
/// Errors are negative Linux errno values from [`io_errno`]: `-ENOENT`,
/// `-EACCES`, `-ENOTDIR` or `-EIO`.
pub fn proc_file_path(pid: u32, name: &[u8]) -> Result<Vec<u8>, c_int> {
    if !is_proc_file_name(name) {
        return Err(EINVAL);
    }
    let mut path = format!("/proc/{pid}/").into_bytes();
    path.extend_from_slice(name);
    let path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&path));
    std::fs::read(path).map_err(|e| io_errno(&e))
}

fn proc_read_link_errno(error: std::io::Error) -> c_int {
    match error.raw_os_error() {
        // Linux errno values: ENOENT=2, EBADF=9, EINVAL=22, EACCES=13, ENOTDIR=20.
        Some(2) => ENOENT,
        Some(9) => EBADF,
        Some(22) => EINVAL,
        Some(13) => EACCES,
        Some(20) => ENOTDIR,
        _ => match error.kind() {
            ErrorKind::NotFound => ENOENT,
            ErrorKind::PermissionDenied => EACCES,
            _ => EIO,
        },
    }
}

/// Caller-populated, bidirectional guest↔host pid mapping.
///
/// This is a plain table, not kernel namespace emulation: the guest pid space
/// is whatever the caller says it is. [`PidMap::default`] is the identity
/// mapping (every pid maps to itself), which is the right behavior when the
/// "guest" is simply the current host process. Callers that translate a guest
/// `/proc/<pid>/fd/<n>` path must insert the guest pid with
/// [`PidMap::insert`], otherwise the guest pid is used as a host pid verbatim.
///
/// Out of scope: process namespaces and pid virtualization — the map only
/// selects which host process is read. It applies to the link forms
/// `/proc/<pid>/fd/<n>`, `/proc/<pid>/root`, `/proc/<pid>/cwd` and
/// `/proc/<pid>/exe` as well as to the allow-listed files handled by
/// [`translate_proc_file`]. No guest process contents, fd-table enumeration or
/// arbitrary proc entries are emulated.
#[derive(Clone, Debug, Default)]
pub struct PidMap {
    guest_to_host: HashMap<u32, u32>,
    host_to_guest: HashMap<u32, u32>,
}

impl PidMap {
    /// An empty (identity) mapping: no kernel namespace is emulated.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that guest pid `guest_pid` is backed by host pid `host_pid`.
    /// The reverse direction is recorded too, so [`PidMap::guest`] works.
    pub fn insert(&mut self, guest_pid: u32, host_pid: u32) {
        self.guest_to_host.insert(guest_pid, host_pid);
        self.host_to_guest.insert(host_pid, guest_pid);
    }

    /// Host pid for `guest_pid`; the pid itself when it was not inserted.
    pub fn host(&self, guest_pid: u32) -> u32 {
        self.guest_to_host
            .get(&guest_pid)
            .copied()
            .unwrap_or(guest_pid)
    }

    /// Guest pid for `host_pid`; the pid itself when it was not inserted.
    pub fn guest(&self, host_pid: u32) -> u32 {
        self.host_to_guest
            .get(&host_pid)
            .copied()
            .unwrap_or(host_pid)
    }
}

/// Translate a guest pid into the host pid that owns the fd table.
///
/// - `guest_pid`: the pid from the guest path. Callers resolve `self` to a
///   concrete pid (for host-side use, `std::process::id()`) before calling.
/// - `host_pid`: the current host process; it documents what `self` means when
///   no map overrides it. It is deliberately ignored without a map because the
///   default facility is identity (`guest == host`).
/// - `guest_to_host`: an optional caller-populated [`PidMap`]. When present it
///   is authoritative; unmapped pids remain unchanged (identity), so `self`
///   still resolves to the current process when the caller passes its pid.
///
/// There is no real tracee pid namespace here: this is a table lookup, not an
/// emulation of kernel pid translation.
pub fn guest_pid_to_host_pid(guest_pid: u32, host_pid: u32, guest_to_host: Option<&PidMap>) -> u32 {
    match guest_to_host {
        Some(map) => map.host(guest_pid),
        None => {
            let _ = host_pid;
            guest_pid
        }
    }
}

/// [`translate_path`] with the base directory resolved from a host fd rather
/// than a supplied cwd.
///
/// - For `dir_fd == AT_FDCWD` it delegates to `translate_path` with `/` as the
///   base, since no tracee cwd is available here.
/// - Otherwise [`proc_fd_path`] reads `/proc/<host_pid>/fd/<dir_fd>` and the
///   link target is used verbatim as the guest base: guest canonicalization and
///   guest→host binding substitution then work exactly as in `translate_path`.
///   An empty `user_path` (`AT_EMPTY_PATH`) resolves to the base itself; an
///   absolute one ignores the base, as with `openat(2)`. Both still resolve the
///   fd first. A target without a leading `/` (pipe, socket) gives `-ENOTDIR`.
/// - `host_pid` must identify the process that owns `dir_fd`; there is no guest
///   pid mapping, tracee fd table, or `/proc` link emulation.
pub fn translate_path_with_fd(
    bindings: &Bindings,
    result: &mut [u8],
    dir_fd: c_int,
    user_path: &[u8],
    deref_final: c_int,
    host_pid: u32,
) -> c_int {
    if dir_fd == AT_FDCWD {
        return translate_path(bindings, result, dir_fd, user_path, deref_final, b"/");
    }
    let base = match proc_fd_path(host_pid, dir_fd) {
        Ok(base) => base,
        Err(errno) => return errno,
    };
    // Like PRoot's readlink_proc_pid_fd(): pipes and sockets have no path.
    if base.first() != Some(&b'/') {
        return ENOTDIR;
    }
    if user_path.is_empty() {
        // AT_EMPTY_PATH: the fd target is the path itself. translate_path()
        // rejects an empty user_path, so pass the absolute base instead.
        translate_path(bindings, result, AT_FDCWD, &base, deref_final, b"/")
    } else {
        translate_path(bindings, result, AT_FDCWD, user_path, deref_final, &base)
    }
}

/// Split off the first `/`-delimited segment. A leading separator is consumed
/// by the caller; an empty trailing segment is returned as `b""`.
fn next_segment(path: &[u8]) -> Option<(&[u8], &[u8])> {
    if path.is_empty() {
        return None;
    }
    let end = path.iter().position(|&b| b == b'/').unwrap_or(path.len());
    let tail = if end < path.len() {
        &path[end + 1..]
    } else {
        &[]
    };
    Some((&path[..end], tail))
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u32)?;
    }
    Some(value)
}

/// Recognize exactly `/proc/<pid|self>/fd/<n>` (trailing slashes allowed).
fn parse_proc_fd_path(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let after_proc = path.strip_prefix(b"/proc/")?;
    let (pid, after_pid) = next_segment(after_proc)?;
    if pid.is_empty() {
        return None;
    }
    let after_fd = after_pid.strip_prefix(b"fd/")?;
    let (fd, tail) = next_segment(after_fd)?;
    if fd.is_empty() || !tail.iter().all(|&b| b == b'/') {
        return None;
    }
    Some((pid, fd))
}

/// Recognize exactly `/proc/<pid|self>/root` or `/proc/<pid|self>/cwd`
/// (trailing slashes allowed).
fn parse_proc_dir_path(path: &[u8]) -> Option<(&[u8], ProcDirKind)> {
    let after_proc = path.strip_prefix(b"/proc/")?;
    let (pid, after_pid) = next_segment(after_proc)?;
    if pid.is_empty() {
        return None;
    }
    let (entry, tail) = next_segment(after_pid)?;
    let kind = match entry {
        b"root" => ProcDirKind::Root,
        b"cwd" => ProcDirKind::Cwd,
        _ => return None,
    };
    if !tail.iter().all(|&b| b == b'/') {
        return None;
    }
    Some((pid, kind))
}

/// Recognize exactly `/proc/<pid|self>/exe` (trailing slashes allowed).
fn parse_proc_exe_path(path: &[u8]) -> Option<&[u8]> {
    let after_proc = path.strip_prefix(b"/proc/")?;
    let (pid, after_pid) = next_segment(after_proc)?;
    if pid.is_empty() {
        return None;
    }
    let (entry, tail) = next_segment(after_pid)?;
    if entry != b"exe" || !tail.iter().all(|&b| b == b'/') {
        return None;
    }
    Some(pid)
}

/// Recognize exactly `/proc/<pid|self>/<allow-listed name>` (trailing slashes
/// allowed). A named file with any further component is not a match.
fn parse_proc_file_path(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let after_proc = path.strip_prefix(b"/proc/")?;
    let (pid, after_pid) = next_segment(after_proc)?;
    if pid.is_empty() {
        return None;
    }
    let (name, tail) = next_segment(after_pid)?;
    if !is_proc_file_name(name) || !tail.iter().all(|&b| b == b'/') {
        return None;
    }
    Some((pid, name))
}

/// Resolve the pid token of a supported proc path to the host pid that owns
/// the link. `self` is the current process; a numeric guest pid is mapped
/// through [`PidMap`]. Malformed pids are an explicit `-EINVAL`.
fn parse_proc_pid(pid_token: &[u8], pid_map: &PidMap) -> Result<u32, c_int> {
    let guest_pid = if pid_token == b"self" {
        std::process::id()
    } else {
        parse_u32(pid_token).ok_or(EINVAL)?
    };
    Ok(guest_pid_to_host_pid(
        guest_pid,
        std::process::id(),
        Some(pid_map),
    ))
}

/// Convert a host proc link target into a guest path and reuse
/// [`translate_path`] for canonicalization and guest→host binding substitution.
fn translate_host_target(
    bindings: &Bindings,
    result: &mut [u8],
    target: &[u8],
    deref_final: c_int,
    cwd: &[u8],
) -> c_int {
    // Like PRoot's readlink_proc_pid_fd(): pipes and sockets have no path.
    if target.first() != Some(&b'/') {
        result.fill(0);
        return ENOTDIR;
    }
    // ENOENT means "no binding matched": the target is already in guest terms.
    let mut guest = vec![0u8; PATH_MAX];
    if target.len() >= guest.len() {
        result.fill(0);
        return ENAMETOOLONG;
    }
    guest[..target.len()].copy_from_slice(target);
    let status = substitute_binding(bindings, Side::Host, &mut guest);
    if status < 0 && status != ENOENT {
        result.fill(0);
        return status;
    }
    translate_path(bindings, result, AT_FDCWD, &guest, deref_final, cwd)
}

/// Whether `path` names a per-process proc entry (`/proc/<pid>/...` or
/// `/proc/self/...`). Such paths that are not one of the supported links are
/// rejected explicitly instead of being guessed at or passed to the generic
/// translator.
fn is_proc_pid_path(path: &[u8]) -> bool {
    let Some(after_proc) = path.strip_prefix(b"/proc/") else {
        return false;
    };
    let Some((pid, tail)) = next_segment(after_proc) else {
        return false;
    };
    if pid.is_empty() {
        return false;
    }
    if pid == b"self" || pid.iter().all(u8::is_ascii_digit) {
        return true;
    }
    // An attempted fd/root/cwd/exe path with a malformed pid.
    match next_segment(tail) {
        Some((segment, _)) => matches!(segment, b"fd" | b"root" | b"cwd" | b"exe"),
        None => false,
    }
}

/// Read an allow-listed per-process file for a guest proc path.
///
/// Accepts exactly `/proc/<pid|self>/<name>` (trailing slashes allowed) where
/// `name` is one of the eight entries in [`PROC_FILE_NAMES`]; anything else,
/// including a file name with further components, returns `-EINVAL`.
///
/// The pid token is resolved exactly as in [`translate_proc_path`]: `self` is
/// the current host process and a numeric guest pid is mapped via `pid_map`
/// (plain table lookup, no pid namespace). [`proc_file_path`] then reads the
/// bytes from the **host** `/proc/<host_pid>/<name>`.
///
/// Returns `(translated_path, contents)`. The path is the host proc file that
/// was actually read (`/proc/<host_pid>/<name>`); it is deliberately not a
/// guest rootfs path, and no binding substitution is applied, because these
/// files are not present in the guest filesystem. The contents are the host
/// kernel's view of that process, not a guest process's memory or files.
pub fn translate_proc_file(
    user_path: &[u8],
    pid_map: &PidMap,
) -> Result<(Vec<u8>, Vec<u8>), c_int> {
    let user_path = &user_path[..c_len(user_path)];
    let (pid_token, name) = parse_proc_file_path(user_path).ok_or(EINVAL)?;
    let host_pid = parse_proc_pid(pid_token, pid_map)?;
    let contents = proc_file_path(host_pid, name)?;
    let mut path = format!("/proc/{host_pid}/").into_bytes();
    path.extend_from_slice(name);
    Ok((path, contents))
}

/// Resolve a supported guest proc path to a host path; every other path is
/// delegated to [`translate_path`].
///
/// Supported forms (trailing slashes allowed): `/proc/<pid|self>/fd/<n>`,
/// `/proc/<pid|self>/root`, `/proc/<pid|self>/cwd` and `/proc/<pid|self>/exe`
/// as string links, plus the eight allow-listed per-process files
/// (`maps`, `status`, `cmdline`, `mounts`, `stat`, `statm`, `limits`, `environ`).
///
/// - The guest pid is mapped through `pid_map` via [`guest_pid_to_host_pid`].
///   `self` means the current host process (`std::process::id()`); an explicit
///   pid must have been inserted into the map to reach a different host pid.
///   This is a plain table lookup: there is no guest pid namespace.
/// - [`proc_fd_path`], [`proc_dir_path`] and [`proc_exe_path`] read the real
///   host link target. A non-file target (pipe, socket, ...) gives `-ENOTDIR`;
///   a missing pid, fd or directory gives `-ENOENT`/`-EBADF`/`-EACCES`.
/// - The host target is converted to a guest path with the reverse binding
///   ([`substitute_binding`], `Side::Host`) and then back to a host path with
///   [`translate_path`], so binding prefixes are applied as for any other
///   guest path.
/// - For an allow-listed file this function delegates to [`translate_proc_file`],
///   writes the returned **host** proc path into `result` and discards the
///   contents: the `&mut [u8]` signature cannot carry bytes. Callers needing
///   the contents call [`translate_proc_file`] directly. Nothing is created in
///   the guest rootfs and no binding substitution is applied to file paths.
/// - Every other per-process entry (`/proc/<pid>/mem`, `/proc/<pid>/secret`,
///   plain `/proc/<pid>/fd` (no enumeration), a file with extra components,
///   malformed pids or fd numbers, ...) returns `-EINVAL`. No pid namespaces,
///   guest process contents, writes, shell expansion, `/proc/<pid>/task/*`,
///   tracee fd tables or arbitrary proc entries are involved.
pub fn translate_proc_path(
    bindings: &Bindings,
    result: &mut [u8],
    user_path: &[u8],
    deref_final: c_int,
    cwd: &[u8],
    pid_map: &PidMap,
) -> c_int {
    let user_path = &user_path[..c_len(user_path)];

    if let Some((pid_token, fd_token)) = parse_proc_fd_path(user_path) {
        let host_pid = match parse_proc_pid(pid_token, pid_map) {
            Ok(pid) => pid,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        let fd = match parse_u32(fd_token).and_then(|n| c_int::try_from(n).ok()) {
            Some(fd) => fd,
            None => {
                result.fill(0);
                return EINVAL;
            }
        };
        let target = match proc_fd_path(host_pid, fd) {
            Ok(target) => target,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        return translate_host_target(bindings, result, &target, deref_final, cwd);
    }

    if let Some((pid_token, kind)) = parse_proc_dir_path(user_path) {
        let host_pid = match parse_proc_pid(pid_token, pid_map) {
            Ok(pid) => pid,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        let target = match proc_dir_path(host_pid, kind) {
            Ok(target) => target,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        return translate_host_target(bindings, result, &target, deref_final, cwd);
    }

    if let Some(pid_token) = parse_proc_exe_path(user_path) {
        let host_pid = match parse_proc_pid(pid_token, pid_map) {
            Ok(pid) => pid,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        let target = match proc_exe_path(host_pid) {
            Ok(target) => target,
            Err(errno) => {
                result.fill(0);
                return errno;
            }
        };
        return translate_host_target(bindings, result, &target, deref_final, cwd);
    }

    if parse_proc_file_path(user_path).is_some() {
        return match translate_proc_file(user_path, pid_map) {
            Ok((path, _contents)) => {
                if path.len() >= result.len() {
                    result.fill(0);
                    return ENAMETOOLONG;
                }
                result.fill(0);
                result[..path.len()].copy_from_slice(&path);
                0
            }
            Err(errno) => {
                result.fill(0);
                errno
            }
        };
    }

    if is_proc_pid_path(user_path) {
        result.fill(0);
        return EINVAL; // Explicitly unsupported per-process proc entry.
    }
    translate_path(bindings, result, AT_FDCWD, user_path, deref_final, cwd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    const GUEST: &[(&[u8], &[u8])] = &[(b"/src", b"/opt"), (b"/data", b"/mnt"), (b"/rootfs", b"/")];
    const HOST: &[(&[u8], &[u8])] = &[(b"/rootfs", b"/"), (b"/data", b"/mnt"), (b"/src", b"/opt")];

    fn bindings() -> Bindings {
        Bindings::new(GUEST, HOST)
    }

    // Guest and host paths are identical, so proc link targets survive
    // translation verbatim and can be compared with host observations.
    fn identity_bindings() -> Bindings {
        Bindings::new(&[(b"/", b"/")], &[(b"/", b"/")])
    }

    fn run<F: FnOnce(&mut [u8]) -> c_int>(seed: &[u8], f: F) -> (c_int, Vec<u8>) {
        let mut buf = vec![0u8; PATH_MAX];
        buf[..seed.len()].copy_from_slice(seed);
        let status = f(&mut buf);
        (status, buf[..c_len(&buf)].to_vec())
    }

    #[test]
    fn guest_path_maps_to_host_prefix() {
        let b = bindings();
        assert_eq!(
            run(b"/mnt/x", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/data/x".to_vec())
        );
        assert_eq!(
            run(b"/mnt", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/data".to_vec())
        );
        // The root binding wins only when no deeper guest binding matches.
        assert_eq!(
            run(b"/usr", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/rootfs/usr".to_vec())
        );
    }

    #[test]
    fn host_path_maps_back_and_prefix_boundaries_are_respected() {
        let b = bindings();
        assert_eq!(
            run(b"/data/x", |p| substitute_binding(&b, Side::Host, p)),
            (1, b"/mnt/x".to_vec())
        );
        assert_eq!(
            run(b"/src/x", |p| substitute_binding(&b, Side::Host, p)),
            (1, b"/opt/x".to_vec())
        );
        // "/rootfs/usr" belongs to the guest rootfs, so the host-side root
        // binding is skipped for it (get_binding's guestfs exclusion).
        assert_eq!(
            run(b"/rootfs/usr", |p| substitute_binding(&b, Side::Host, p)),
            (ENOENT, b"/rootfs/usr".to_vec())
        );
        assert_eq!(
            run(b"/mnt2/x", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/rootfs/mnt2/x".to_vec())
        );
    }

    #[test]
    fn symmetric_bindings_do_not_substitute() {
        let b = Bindings::new(
            &[(b"/same", b"/same"), (b"/rootfs", b"/")],
            &[(b"/rootfs", b"/"), (b"/same", b"/same")],
        );
        assert_eq!(
            run(b"/same/x", |p| substitute_binding(&b, Side::Guest, p)),
            (0, b"/same/x".to_vec())
        );
    }

    #[test]
    fn longest_prefix_and_trailing_slashes() {
        let b = bindings();
        assert_eq!(
            run(b"/mnt/x/", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/data/x/".to_vec())
        );
        assert_eq!(
            run(b"/mnt/", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/data/".to_vec())
        );
        assert_eq!(
            run(b"/opt/x", |p| substitute_binding(&b, Side::Guest, p)),
            (1, b"/src/x".to_vec())
        );
    }

    #[test]
    fn prefix_substitution_special_cases() {
        assert_eq!(
            run(b"/foo/bin", |p| substitute_path_prefix(p, 4, b"/", 1)),
            (4, b"/bin".to_vec())
        );
        assert_eq!(
            run(b"/", |p| substitute_path_prefix(p, 1, b"/", 1)),
            (1, b"/".to_vec())
        );
        assert_eq!(
            run(b"/bin", |p| substitute_path_prefix(p, 1, b"/foo", 4)),
            (8, b"/foo/bin".to_vec())
        );
        assert_eq!(
            run(b"/", |p| substitute_path_prefix(p, 1, b"/foo", 4)),
            (4, b"/foo".to_vec())
        );
    }

    #[test]
    fn prefix_substitution_reports_nametoolong() {
        let long = format!("/{}", "a".repeat(4095));
        let mut p = long.into_bytes();
        p.push(0);
        let new = format!("/{}", "b".repeat(200));
        assert_eq!(
            substitute_path_prefix(&mut p, 1, new.as_bytes(), new.len()),
            ENAMETOOLONG
        );
        assert_eq!(p[0], b'/');
    }

    #[test]
    fn detranslate_strips_root_or_binding_prefix() {
        let b = bindings();
        assert_eq!(
            run(b"/data/x", |p| detranslate_path(&b, p, None)),
            (7, b"/mnt/x".to_vec())
        );
        assert_eq!(
            run(b"/rootfs/usr", |p| detranslate_path(&b, p, None)),
            (5, b"/usr".to_vec())
        );
        assert_eq!(
            run(b"/rootfs", |p| detranslate_path(&b, p, None)),
            (2, b"/".to_vec())
        );
        assert_eq!(
            run(b"/outside", |p| detranslate_path(&b, p, None)),
            (EPERM, b"/outside".to_vec())
        );
    }

    #[test]
    fn proc_referrer_disables_the_sanity_check() {
        let b = bindings();
        assert_eq!(
            run(b"/outside", |p| detranslate_path(
                &b,
                p,
                Some(b"/proc/self")
            )),
            (0, b"/outside".to_vec())
        );
        assert_eq!(
            run(b"/data/x", |p| detranslate_path(
                &b,
                p,
                Some(b"/proc/self/cwd")
            )),
            (7, b"/mnt/x".to_vec())
        );
    }

    #[test]
    fn detranslate_rejects_unterminated_path() {
        let b = bindings();
        let mut p = vec![b'x'; PATH_MAX];
        assert_eq!(detranslate_path(&b, &mut p, None), ENAMETOOLONG);
    }

    #[test]
    fn translate_guest_to_host_and_back() {
        let b = bindings();
        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_path(&b, &mut out, AT_FDCWD, b"/mnt/x/", 0, b"/"),
            0
        );
        assert_eq!(&out[..c_len(&out)], b"/data/x/");
        assert_eq!(
            translate_path(&b, &mut out, AT_FDCWD, b"usr/bin", 0, b"/mnt"),
            0
        );
        assert_eq!(&out[..c_len(&out)], b"/data/usr/bin");
    }

    #[test]
    fn canonicalization_with_bindings_keeps_guest_finality() {
        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(canonicalize_with_bindings(b"/mnt/x/", 0, &mut out, 0), 0);
        assert_eq!(&out[..c_len(&out)], b"/mnt/x/");
        assert_eq!(canonicalize_with_bindings(b"/mnt/x", 0, &mut out, 21), -40);
    }

    struct TempRoot(std::path::PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "piuterm-path-{}-{}-{nanos}",
                tag,
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn bytes(&self) -> Vec<u8> {
            self.0.as_os_str().as_bytes().to_vec()
        }

        fn join(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn symlink_tree() -> TempRoot {
        use std::os::unix::fs::symlink;

        let root = TempRoot::new("symlinks");
        std::fs::write(root.join("regular.txt"), b"data").unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/inside.txt"), b"data").unwrap();
        symlink("regular.txt", root.join("link_rel.txt")).unwrap();
        symlink("/regular.txt", root.join("link_abs.txt")).unwrap();
        symlink("link_rel.txt", root.join("chain_a")).unwrap();
        symlink("chain_a", root.join("chain_b")).unwrap();
        symlink("../regular.txt", root.join("sub/up")).unwrap();
        symlink("missing.txt", root.join("dangling")).unwrap();
        symlink("loop_b", root.join("loop_a")).unwrap();
        symlink("loop_a", root.join("loop_b")).unwrap();
        symlink("../../../../etc/passwd", root.join("escape")).unwrap();
        root
    }

    // Guest "/data" maps to host "<rootfs>/sub"; the root binding is "/".
    fn host_bindings() -> Bindings {
        Bindings::new(
            &[(b"/sub", b"/data"), (b"/", b"/")],
            &[(b"/", b"/"), (b"/sub", b"/data")],
        )
    }

    #[test]
    fn host_symlinks_resolve_to_the_rootfs() {
        let root = symlink_tree();
        let bindings = host_bindings();
        let rootfs = root.bytes();
        let resolve = |guest: &[u8]| {
            canonicalize_with_host_symlinks(guest, b"/", &rootfs, &bindings, translate::MAXSYMLINKS)
        };

        let regular = root.join("regular.txt");
        let regular = regular.as_os_str().as_bytes();
        assert_eq!(resolve(b"/regular.txt").unwrap(), regular);
        assert_eq!(resolve(b"/link_rel.txt").unwrap(), regular);
        assert_eq!(resolve(b"/link_abs.txt").unwrap(), regular);
        assert_eq!(resolve(b"/chain_b").unwrap(), regular);
        assert_eq!(resolve(b"/sub/up").unwrap(), regular);
        assert_eq!(resolve(b"/sub/../regular.txt").unwrap(), regular);
        assert_eq!(resolve(b"link_rel.txt").unwrap(), regular);

        let inside = root.join("sub/inside.txt");
        assert_eq!(
            resolve(b"/data/inside.txt").unwrap(),
            inside.as_os_str().as_bytes()
        );
    }

    #[test]
    fn host_symlink_errors_and_limits() {
        let root = symlink_tree();
        let bindings = host_bindings();
        let rootfs = root.bytes();
        let resolve = |guest: &[u8]| {
            canonicalize_with_host_symlinks(guest, b"/", &rootfs, &bindings, translate::MAXSYMLINKS)
        };

        assert_eq!(resolve(b"/missing.txt"), Err(ENOENT));
        assert_eq!(resolve(b"/dangling"), Err(ENOENT));
        assert_eq!(resolve(b"/loop_a"), Err(ELOOP));
        assert_eq!(resolve(b"/../etc/passwd"), Err(EPERM));
        assert_eq!(resolve(b"/sub/../../etc"), Err(EPERM));
        assert_eq!(resolve(b"/escape"), Err(EPERM));

        // chain_b follows three links, so two is not enough.
        assert_eq!(
            canonicalize_with_host_symlinks(b"/chain_b", b"/", &rootfs, &bindings, 2),
            Err(ELOOP)
        );
        assert!(canonicalize_with_host_symlinks(b"/chain_b", b"/", &rootfs, &bindings, 3).is_ok());

        assert_eq!(
            canonicalize_with_host_symlinks(b"x", b"relative", &rootfs, &bindings, 1),
            Err(-22)
        );
        let long = format!("/{}", "a".repeat(translate::NAME_MAX));
        assert_eq!(resolve(long.as_bytes()), Err(ENAMETOOLONG));
    }

    #[test]
    fn proc_fd_path_reads_the_host_link_target() {
        let root = TempRoot::new("proc-fd");
        let file = root.join("opened.txt");
        let handle = std::fs::File::create(&file).unwrap();
        let target = proc_fd_path(std::process::id(), handle.as_raw_fd()).unwrap();
        assert!(
            target
                .windows(b"opened.txt".len())
                .any(|w| w == b"opened.txt"),
            "unexpected link target: {:?}",
            String::from_utf8_lossy(&target)
        );
    }

    #[test]
    fn proc_fd_path_reports_bad_descriptors_as_errno() {
        assert_eq!(proc_fd_path(std::process::id(), -1), Err(EINVAL));
        assert!(matches!(
            proc_fd_path(std::process::id(), 1_000_000),
            Err(ENOENT | EBADF)
        ));
    }

    #[test]
    fn translate_with_fd_resolves_empty_and_relative_paths_from_the_fd() {
        let root = TempRoot::new("proc-fd-translate");
        let file = root.join("base.txt");
        let handle = std::fs::File::create(&file).unwrap();
        let fd = handle.as_raw_fd();
        let b = bindings();
        let base = proc_fd_path(std::process::id(), fd).unwrap();

        let mut relative = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_path_with_fd(&b, &mut relative, fd, b"child", 0, std::process::id()),
            0
        );
        let mut expected = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_path(&b, &mut expected, AT_FDCWD, b"child", 0, &base),
            0
        );
        assert_eq!(relative, expected);
        assert!(
            relative
                .windows(b"base.txt".len())
                .any(|w| w == b"base.txt")
        );

        let mut empty = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_path_with_fd(&b, &mut empty, fd, b"", 0, std::process::id()),
            0
        );
        expected.fill(0);
        assert_eq!(
            translate_path(&b, &mut expected, AT_FDCWD, &base, 0, b"/"),
            0
        );
        assert_eq!(empty, expected);
        assert!(!empty[..c_len(&empty)].ends_with(b"/"));
        assert!(empty.windows(b"base.txt".len()).any(|w| w == b"base.txt"));

        // The original entry point still refuses any non-AT_FDCWD descriptor.
        assert_eq!(translate_path(&b, &mut empty, fd, b"x", 0, &base), ENOTDIR);
    }

    #[test]
    fn pid_map_is_bidirectional_and_identity_by_default() {
        let identity = PidMap::default();
        assert_eq!(identity.host(7), 7);
        assert_eq!(identity.guest(7), 7);

        let mut map = PidMap::new();
        map.insert(100, 200);
        assert_eq!(map.host(100), 200);
        assert_eq!(map.guest(200), 100);
        // Unmapped pids stay untouched in both directions.
        assert_eq!(map.host(999), 999);
        assert_eq!(map.guest(999), 999);
    }

    #[test]
    fn guest_pid_to_host_pid_uses_the_map_or_identity() {
        let mut map = PidMap::default();
        map.insert(10, 20);
        assert_eq!(guest_pid_to_host_pid(10, 1, Some(&map)), 20);
        assert_eq!(guest_pid_to_host_pid(11, 1, Some(&map)), 11);
        assert_eq!(guest_pid_to_host_pid(11, 1, None), 11);
    }

    #[test]
    fn translate_proc_fd_resolves_self_and_numeric_pid() {
        let root = TempRoot::new("proc-fd-path");
        let file = root.join("opened.txt");
        let handle = std::fs::File::create(&file).unwrap();
        let fd = handle.as_raw_fd();
        let b = bindings();
        let map = PidMap::default();
        let pid = std::process::id().to_string();

        let self_path = format!("/proc/self/fd/{fd}");
        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_proc_path(&b, &mut out, self_path.as_bytes(), 0, b"/", &map),
            0
        );
        assert!(
            out[..c_len(&out)]
                .windows(b"opened.txt".len())
                .any(|w| w == b"opened.txt"),
            "unexpected path: {:?}",
            String::from_utf8_lossy(&out[..c_len(&out)])
        );

        let pid_path = format!("/proc/{pid}/fd/{fd}");
        out.fill(0);
        assert_eq!(
            translate_proc_path(&b, &mut out, pid_path.as_bytes(), 0, b"/", &map),
            0
        );
        assert!(
            out[..c_len(&out)]
                .windows(b"opened.txt".len())
                .any(|w| w == b"opened.txt")
        );
    }

    #[test]
    fn translate_proc_fd_maps_guest_pid_to_host_pid() {
        const GUEST_PID: u32 = 4_242_424;
        let root = TempRoot::new("proc-fd-mapped");
        let file = root.join("mapped.txt");
        let handle = std::fs::File::create(&file).unwrap();
        let fd = handle.as_raw_fd();
        let b = bindings();
        let mut map = PidMap::default();
        map.insert(GUEST_PID, std::process::id());
        let path = format!("/proc/{GUEST_PID}/fd/{fd}");

        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_proc_path(&b, &mut out, path.as_bytes(), 0, b"/", &map),
            0
        );
        assert!(
            out[..c_len(&out)]
                .windows(b"mapped.txt".len())
                .any(|w| w == b"mapped.txt")
        );

        // Without the mapping the guest pid is used verbatim and no such pid
        // owns the descriptor: the lookup fails instead of guessing.
        let identity = PidMap::default();
        assert!(matches!(
            translate_proc_path(&b, &mut out, path.as_bytes(), 0, b"/", &identity),
            ENOENT | EBADF | EACCES
        ));
    }

    #[test]
    fn translate_proc_fd_reports_missing_and_invalid_entries() {
        let root = TempRoot::new("proc-fd-errors");
        let file = root.join("present.txt");
        let handle = std::fs::File::create(&file).unwrap();
        let fd = handle.as_raw_fd();
        let b = bindings();
        let map = PidMap::default();
        let mut out = vec![0u8; PATH_MAX];

        // A real pid, but a descriptor that is not open.
        assert!(matches!(
            translate_proc_path(
                &b,
                &mut out,
                format!("/proc/self/fd/{fd}", fd = fd + 1_000_000).as_bytes(),
                0,
                b"/",
                &map
            ),
            ENOENT | EBADF
        ));
        // A pid that cannot exist.
        assert!(matches!(
            translate_proc_path(&b, &mut out, b"/proc/4294967294/fd/0", 0, b"/", &map),
            ENOENT | EACCES
        ));

        // Malformed or unsupported proc entries are explicit errors.
        for path in [
            b"/proc/self/fd".as_slice(),
            b"/proc/self/fd/nope",
            b"/proc/self/fd/-1",
            b"/proc/abc/fd/3",
            b"/proc/self/mem",
            b"/proc/1/fd/3/extra",
        ] {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                EINVAL,
                "unexpected success for {:?}",
                String::from_utf8_lossy(path)
            );
        }
    }

    #[test]
    fn translate_proc_path_delegates_ordinary_paths() {
        let b = bindings();
        let map = PidMap::default();
        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_proc_path(&b, &mut out, b"/mnt/x/", 0, b"/", &map),
            0
        );
        assert_eq!(&out[..c_len(&out)], b"/data/x/");

        let mut expected = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_path(&b, &mut expected, AT_FDCWD, b"usr/bin", 0, b"/mnt"),
            0
        );
        out.fill(0);
        assert_eq!(
            translate_proc_path(&b, &mut out, b"usr/bin", 0, b"/mnt", &map),
            0
        );
        assert_eq!(out, expected);

        // A non-per-process proc file is just another guest path.
        assert_eq!(
            translate_proc_path(&b, &mut out, b"/proc/version", 0, b"/", &map),
            0
        );
        assert_eq!(&out[..c_len(&out)], b"/rootfs/proc/version");
    }

    #[test]
    fn proc_dir_path_reads_root_and_cwd_links() {
        let pid = std::process::id();
        let root = proc_dir_path(pid, ProcDirKind::Root).unwrap();
        assert!(
            root.starts_with(b"/"),
            "unexpected root: {:?}",
            String::from_utf8_lossy(&root)
        );

        let cwd = proc_dir_path(pid, ProcDirKind::Cwd).unwrap();
        let expected = std::env::current_dir().unwrap();
        assert_eq!(cwd, expected.as_os_str().as_bytes());

        // A pid that cannot exist propagates the read error.
        assert!(matches!(
            proc_dir_path(u32::MAX - 1, ProcDirKind::Cwd),
            Err(ENOENT | EACCES)
        ));
    }

    #[test]
    fn translate_proc_dir_resolves_self_and_numeric_pid() {
        let b = identity_bindings();
        let map = PidMap::default();
        let pid = std::process::id().to_string();
        let numeric_root = format!("/proc/{pid}/root");
        let numeric_cwd = format!("/proc/{pid}/cwd");
        let root = proc_dir_path(std::process::id(), ProcDirKind::Root).unwrap();
        let expected_cwd = std::env::current_dir().unwrap();
        let cwd = expected_cwd.as_os_str().as_bytes();
        let root_paths = [
            b"/proc/self/root".as_slice(),
            b"/proc/self/root/",
            numeric_root.as_bytes(),
        ];
        let cwd_paths = [
            b"/proc/self/cwd".as_slice(),
            b"/proc/self/cwd/",
            numeric_cwd.as_bytes(),
        ];

        let mut out = vec![0u8; PATH_MAX];
        for path in root_paths {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                0,
                "unexpected failure for {:?}",
                String::from_utf8_lossy(path)
            );
            assert_eq!(&out[..c_len(&out)], root.as_slice());
        }
        for path in cwd_paths {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                0,
                "unexpected failure for {:?}",
                String::from_utf8_lossy(path)
            );
            assert_eq!(&out[..c_len(&out)], cwd);
        }
    }

    #[test]
    fn translate_proc_dir_maps_guest_pid_to_host_pid() {
        const GUEST_PID: u32 = 4_242_425;
        let b = identity_bindings();
        let mut map = PidMap::default();
        map.insert(GUEST_PID, std::process::id());
        let expected_cwd = std::env::current_dir().unwrap();
        let cwd = expected_cwd.as_os_str().as_bytes();
        let cwd_path = format!("/proc/{GUEST_PID}/cwd");
        let root_path = format!("/proc/{GUEST_PID}/root");
        let root = proc_dir_path(std::process::id(), ProcDirKind::Root).unwrap();

        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_proc_path(&b, &mut out, cwd_path.as_bytes(), 0, b"/", &map),
            0
        );
        assert_eq!(&out[..c_len(&out)], cwd);
        assert_eq!(
            translate_proc_path(&b, &mut out, root_path.as_bytes(), 0, b"/", &map),
            0
        );
        assert_eq!(&out[..c_len(&out)], root.as_slice());

        // Without the mapping the guest pid is used verbatim and no such pid
        // owns the directory: the read failure propagates.
        let identity = PidMap::default();
        assert!(matches!(
            translate_proc_path(&b, &mut out, cwd_path.as_bytes(), 0, b"/", &identity),
            ENOENT | EACCES
        ));
    }

    #[test]
    fn translate_proc_dir_rejects_unsupported_and_malformed_entries() {
        let b = identity_bindings();
        let map = PidMap::default();
        let mut out = vec![0u8; PATH_MAX];
        for path in [
            b"/proc/self/mem".as_slice(),
            b"/proc/self/secret",
            b"/proc/self/cmdline/extra",
            b"/proc/self/fd",
            b"/proc/self/root/extra",
            b"/proc/self/cwd/extra",
            b"/proc/self/exe/extra",
            b"/proc/self/rootfd",
            b"/proc/abc/root",
            b"/proc/abc/cwd",
            b"/proc/abc/exe",
        ] {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                EINVAL,
                "unexpected success for {:?}",
                String::from_utf8_lossy(path)
            );
        }

        // A well-formed link for a pid that cannot exist is a read failure,
        // not an unsupported-entry error.
        assert!(matches!(
            translate_proc_path(&b, &mut out, b"/proc/4294967294/cwd", 0, b"/", &map),
            ENOENT | EACCES
        ));
    }

    #[test]
    fn proc_exe_path_reads_the_host_link_target() {
        let current = std::env::current_exe().unwrap();
        let name = current.file_name().unwrap().as_bytes();
        let target = proc_exe_path(std::process::id()).unwrap();
        assert!(
            target.windows(name.len()).any(|w| w == name),
            "unexpected exe target: {:?}",
            String::from_utf8_lossy(&target)
        );

        // A pid that cannot exist propagates the read error.
        assert!(matches!(proc_exe_path(u32::MAX - 1), Err(ENOENT | EACCES)));
    }

    #[test]
    fn translate_proc_exe_resolves_self_and_numeric_pid() {
        let b = identity_bindings();
        let map = PidMap::default();
        let current = std::env::current_exe().unwrap();
        let name = current.file_name().unwrap().as_bytes();
        let pid = std::process::id().to_string();
        let numeric = format!("/proc/{pid}/exe");
        let paths = [
            b"/proc/self/exe".as_slice(),
            b"/proc/self/exe/",
            numeric.as_bytes(),
        ];

        let mut out = vec![0u8; PATH_MAX];
        for path in paths {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                0,
                "unexpected failure for {:?}",
                String::from_utf8_lossy(path)
            );
            assert!(
                out[..c_len(&out)].windows(name.len()).any(|w| w == name),
                "unexpected path for {:?}: {:?}",
                String::from_utf8_lossy(path),
                String::from_utf8_lossy(&out[..c_len(&out)])
            );
        }
    }

    #[test]
    fn translate_proc_exe_maps_guest_pid_to_host_pid() {
        const GUEST_PID: u32 = 4_242_426;
        let b = identity_bindings();
        let mut map = PidMap::default();
        map.insert(GUEST_PID, std::process::id());
        let current = std::env::current_exe().unwrap();
        let name = current.file_name().unwrap().as_bytes();
        let path = format!("/proc/{GUEST_PID}/exe");

        let mut out = vec![0u8; PATH_MAX];
        assert_eq!(
            translate_proc_path(&b, &mut out, path.as_bytes(), 0, b"/", &map),
            0
        );
        assert!(
            out[..c_len(&out)].windows(name.len()).any(|w| w == name),
            "unexpected path: {:?}",
            String::from_utf8_lossy(&out[..c_len(&out)])
        );

        // Without the mapping the guest pid is used verbatim: no such process
        // owns that exe link, so the read failure propagates.
        let identity = PidMap::default();
        assert!(matches!(
            translate_proc_path(&b, &mut out, path.as_bytes(), 0, b"/", &identity),
            ENOENT | EACCES
        ));
    }

    #[test]
    fn translate_proc_exe_rejects_malformed_entries() {
        let b = identity_bindings();
        let map = PidMap::default();
        let mut out = vec![0u8; PATH_MAX];
        for path in [
            b"/proc/self/exe/x".as_slice(),
            b"/proc/self/exe//x".as_slice(),
            b"/proc/abc/exe".as_slice(),
            b"/proc/-1/exe".as_slice(),
        ] {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                EINVAL,
                "unexpected success for {:?}",
                String::from_utf8_lossy(path)
            );
        }
    }

    #[test]
    fn proc_file_path_reads_allow_listed_host_files() {
        let pid = std::process::id();

        let cmdline = proc_file_path(pid, b"cmdline").unwrap();
        assert!(!cmdline.is_empty(), "empty /proc/self/cmdline");

        let status = proc_file_path(pid, b"status").unwrap();
        let marker = format!("Pid:\t{pid}\n");
        assert!(
            status.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "missing own pid in status: {:?}",
            String::from_utf8_lossy(&status)
        );

        for name in [
            b"maps".as_slice(),
            b"status",
            b"cmdline",
            b"mounts",
            b"stat",
            b"statm",
            b"limits",
            b"environ",
        ] {
            assert!(
                proc_file_path(pid, name).is_ok(),
                "unreadable proc file: {:?}",
                String::from_utf8_lossy(name)
            );
        }

        // Nothing outside the fixed allow-list is ever opened.
        for name in [
            b"mem".as_slice(),
            b"secret",
            b"fd",
            b"root",
            b"",
            b"cmdline/extra",
        ] {
            assert_eq!(proc_file_path(pid, name), Err(EINVAL));
        }
    }

    #[test]
    fn translate_proc_file_returns_host_path_and_contents() {
        let pid = std::process::id();
        let map = PidMap::default();
        let marker = format!("Pid:\t{pid}\n");

        let (cmdline_path, cmdline) = translate_proc_file(b"/proc/self/cmdline", &map).unwrap();
        assert_eq!(
            cmdline_path.as_slice(),
            format!("/proc/{pid}/cmdline").as_bytes()
        );
        assert!(!cmdline.is_empty());

        let (status_path, status) = translate_proc_file(b"/proc/self/status", &map).unwrap();
        assert_eq!(
            status_path.as_slice(),
            format!("/proc/{pid}/status").as_bytes()
        );
        assert!(
            status.windows(marker.len()).any(|w| w == marker.as_bytes()),
            "missing own pid in status: {:?}",
            String::from_utf8_lossy(&status)
        );

        const GUEST_PID: u32 = 4_242_427;
        let mut mapped = PidMap::default();
        mapped.insert(GUEST_PID, pid);
        let guest_path = format!("/proc/{GUEST_PID}/status");
        let (mapped_path, mapped_status) =
            translate_proc_file(guest_path.as_bytes(), &mapped).unwrap();
        assert_eq!(
            mapped_path.as_slice(),
            format!("/proc/{pid}/status").as_bytes()
        );
        assert!(
            mapped_status
                .windows(marker.len())
                .any(|w| w == marker.as_bytes())
        );

        // Without the mapping the guest pid is used verbatim: no such process.
        assert!(matches!(
            translate_proc_file(guest_path.as_bytes(), &map),
            Err(ENOENT | EACCES)
        ));

        for path in [
            b"/proc/self/mem".as_slice(),
            b"/proc/self/secret",
            b"/proc/self/cmdline/extra",
            b"/proc/abc/status",
        ] {
            assert_eq!(
                translate_proc_file(path, &map),
                Err(EINVAL),
                "unexpected success for {:?}",
                String::from_utf8_lossy(path)
            );
        }
    }

    #[test]
    fn translate_proc_path_returns_host_path_for_allow_listed_files() {
        let b = identity_bindings();
        let map = PidMap::default();
        let pid = std::process::id();
        let mut out = vec![0u8; PATH_MAX];

        assert_eq!(
            translate_proc_path(&b, &mut out, b"/proc/self/cmdline", 0, b"/", &map),
            0
        );
        assert_eq!(
            &out[..c_len(&out)],
            format!("/proc/{pid}/cmdline").as_bytes()
        );

        const GUEST_PID: u32 = 4_242_428;
        let mut mapped = PidMap::default();
        mapped.insert(GUEST_PID, pid);
        let path = format!("/proc/{GUEST_PID}/status");
        assert_eq!(
            translate_proc_path(&b, &mut out, path.as_bytes(), 0, b"/", &mapped),
            0
        );
        assert_eq!(
            &out[..c_len(&out)],
            format!("/proc/{pid}/status").as_bytes()
        );

        for path in [b"/proc/self/mem".as_slice(), b"/proc/self/secret"] {
            assert_eq!(
                translate_proc_path(&b, &mut out, path, 0, b"/", &map),
                EINVAL,
                "unexpected success for {:?}",
                String::from_utf8_lossy(path)
            );
        }
    }
}
