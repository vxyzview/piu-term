//! Stat/IPC-buffer-only effects for ported extension decisions.
//!
//! Six ported decisions can honestly be applied at an entry stop: fake_id0's
//! `ra_fid0_stat_mode` merge, link2symlink's faked link count, a `statx`
//! triple (mask/mode/nlink), an access-mode word selected by
//! `ra_fid0_access_check`, fake_id0's faked uid/gid from `ra_fid0_statx` and
//! a sysvipc key/id/mode/count patch. Every patch lands in a buffer the caller
//! placed in the tracee's memory; nothing is chained, no result register is
//! fabricated and no guest metadata is read here.
//!
//! **No kernel structure layout is embedded in this crate.** The caller
//! supplies each field's byte offset, width and enclosing buffer length (see
//! [`StatField`], [`StatxFields`], [`IdentityFields`], [`IpcFields`]). Widths of 2, 4 and 8
//! bytes are supported; a narrower write truncates the ported value. This
//! module cannot tell which ABI the tracee uses and never guesses one.
//!
//! **Limits of the identity patch:** it rewrites only uid/gid words in a
//! caller-described stat buffer using identity data a decision carries. It
//! does not intercept real guest `setuid`/`setgid`/`stat` calls, change the
//! tracee's credentials or capabilities, or chain any syscall. With no
//! carried identity data it fails explicitly rather than inventing an id.
//!
//! **Limits of the IPC patch:** it writes only caller-described integer words
//! into a caller-owned buffer from values a ported sysvipc decision carries.
//! There is no real guest IPC object state, no chained syscall, no
//! multi-tracee wake comparison and no IPC struct layout guessing. An empty
//! decision fails explicitly rather than inventing a key, id, mode or count.
//!
//! Everything else stays advisory: guest metadata lookups, real IPC object
//! state, ashmem, port switch/dispatch, path filtering and chained syscalls are
//! still recorded as [`Consulted`](crate::interceptor::Effect::Consulted) records by
//! the interceptor. There is no guest filesystem, no IPC emulation and no
//! chained replacement behind this module.

use std::io;

use proot_ptrace::Tracee;

/// One integer field inside a stat buffer owned by the tracee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatField {
    /// Byte offset from the start of the stat buffer.
    pub offset: usize,
    /// Width in bytes (4 for `mode_t` and `stx_nlink`, 8 for x86_64 `st_nlink`).
    pub width: usize,
    /// Total size of the stat buffer; used to validate `offset + width`.
    pub buffer_len: usize,
}

impl StatField {
    /// Checks that the field lies wholly inside the declared buffer. Callers
    /// get an explicit error instead of a clipped or guessed write.
    pub fn validate(self) -> io::Result<()> {
        if self.buffer_len == 0 {
            return Err(io::Error::other("stat buffer length is zero"));
        }
        if self.width == 0 {
            return Err(io::Error::other("stat field width is zero"));
        }
        let end = self
            .offset
            .checked_add(self.width)
            .ok_or_else(|| io::Error::other("stat field offset overflow"))?;
        if end > self.buffer_len {
            return Err(io::Error::other(format!(
                "stat field [{}, {}) exceeds buffer of {} bytes",
                self.offset, end, self.buffer_len
            )));
        }
        Ok(())
    }
}

/// Resolves a caller-supplied field to an address in the tracee.
fn field_address(buffer_address: u64, field: StatField) -> io::Result<usize> {
    if buffer_address == 0 {
        return Err(io::Error::other("stat buffer address is null"));
    }
    field.validate()?;
    let address = buffer_address
        .checked_add(field.offset as u64)
        .ok_or_else(|| io::Error::other("stat field address overflow"))?;
    usize::try_from(address).map_err(|_| io::Error::other("stat field address does not fit usize"))
}

fn read_word(tracee: &Tracee, address: usize, field: StatField) -> io::Result<u64> {
    let bytes = tracee.read_bytes(address, field.width)?;
    match field.width {
        2 => Ok(u64::from(u16::from_ne_bytes(
            bytes[..2]
                .try_into()
                .map_err(|_| io::Error::other("short 16-bit stat field read"))?,
        ))),
        4 => Ok(u64::from(u32::from_ne_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| io::Error::other("short 32-bit stat field read"))?,
        ))),
        8 => Ok(u64::from_ne_bytes(bytes[..8].try_into().map_err(|_| {
            io::Error::other("short 64-bit stat field read")
        })?)),
        _ => Err(io::Error::other(
            "unsupported stat field width; refusing to guess",
        )),
    }
}

/// Writes one integer field and requires an exact read-back before returning.
fn write_word(tracee: &Tracee, address: usize, field: StatField, value: u64) -> io::Result<()> {
    let bytes: Vec<u8> = match field.width {
        2 => (value as u16).to_ne_bytes().to_vec(),
        4 => (value as u32).to_ne_bytes().to_vec(),
        8 => value.to_ne_bytes().to_vec(),
        _ => {
            return Err(io::Error::other(
                "unsupported stat field width; refusing to guess",
            ));
        }
    };
    tracee.write_bytes(address, &bytes)?;
    if tracee.read_bytes(address, bytes.len())?.as_slice() != bytes.as_slice() {
        return Err(io::Error::other("stat field did not round-trip"));
    }
    Ok(())
}

/// fake_id0's mode-merge decision for one stat buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatModeDecision {
    /// Mode from the guest metadata file (`meta_mode` of `ra_fid0_stat_mode`).
    pub meta_mode: u32,
    /// Location of `st_mode` in the tracee's stat buffer.
    pub field: StatField,
}

/// Applies `ra_fid0_stat_mode` to the mode word already in the tracee's stat
/// buffer. Only those four bytes are written; the rest of the buffer, the
/// registers and the in-flight syscall are untouched.
pub fn apply_stat_mode_effect(
    tracee: &Tracee,
    buffer_address: u64,
    decision: StatModeDecision,
) -> io::Result<()> {
    if buffer_address == 0 {
        return Err(io::Error::other("stat buffer address is null"));
    }
    if decision.field.width != 4 {
        return Err(io::Error::other(
            "st_mode is 32-bit on supported hosts; refusing to guess its width",
        ));
    }
    decision.field.validate()?;
    let address = buffer_address
        .checked_add(decision.field.offset as u64)
        .ok_or_else(|| io::Error::other("stat field address overflow"))?;

    let current = tracee.read_bytes(address as usize, 4)?;
    let st_mode = u32::from_ne_bytes(
        <[u8; 4]>::try_from(current.as_slice())
            .map_err(|_| io::Error::other("short st_mode read"))?,
    );
    let merged = proot_fake_id0::port::ra_fid0_stat_mode(decision.meta_mode, st_mode);
    let bytes = merged.to_ne_bytes();
    tracee.write_bytes(address as usize, &bytes)?;
    if tracee.read_bytes(address as usize, 4)?.as_slice() != bytes.as_slice() {
        return Err(io::Error::other("st_mode did not round-trip"));
    }
    Ok(())
}

/// link2symlink's faked link count for one stat buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlinkDecision {
    /// Result of `statx_nlink`/`nlink_from_final`. `None` means the port found
    /// no `.l2s.` counter, so writing a value would be guessing.
    pub nlink: Option<i32>,
    /// Location of `st_nlink`/`stx_nlink` in the tracee's stat buffer.
    pub field: StatField,
}

/// Writes the ported link2symlink link count into the tracee's stat buffer.
/// Only the field bytes are written; no syscall is chained and no result
/// register is faked.
pub fn apply_link2symlink_nlink(
    tracee: &Tracee,
    buffer_address: u64,
    decision: NlinkDecision,
) -> io::Result<()> {
    let nlink = decision
        .nlink
        .ok_or_else(|| io::Error::other("link2symlink produced no nlink; refusing to guess"))?;
    if nlink < 0 {
        return Err(io::Error::other(
            "link2symlink produced a negative nlink; refusing to write it",
        ));
    }
    if !matches!(decision.field.width, 2 | 4 | 8) {
        return Err(io::Error::other(
            "unsupported st_nlink field width; refusing to guess",
        ));
    }
    decision.field.validate()?;
    if buffer_address == 0 {
        return Err(io::Error::other("stat buffer address is null"));
    }
    let address = buffer_address
        .checked_add(decision.field.offset as u64)
        .ok_or_else(|| io::Error::other("stat field address overflow"))?;
    let bytes: Vec<u8> = match decision.field.width {
        2 => (nlink as u16).to_ne_bytes().to_vec(),
        4 => (nlink as u32).to_ne_bytes().to_vec(),
        8 => (nlink as u64).to_ne_bytes().to_vec(),
        _ => return Err(io::Error::other("unsupported st_nlink field width")),
    };
    tracee.write_bytes(address as usize, &bytes)?;
    if tracee.read_bytes(address as usize, bytes.len())?.as_slice() != bytes.as_slice() {
        return Err(io::Error::other("st_nlink did not round-trip"));
    }
    Ok(())
}

/// Caller-supplied offsets and widths of the three integer fields patched in
/// a `statx` buffer. This crate does not know the tracee's `struct statx`
/// layout; the caller must supply it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatxFields {
    pub mask: StatField,
    pub mode: StatField,
    pub nlink: StatField,
}

/// Ported decisions and caller-supplied replacement words for one `statx`
/// buffer. The interceptor takes `requested_mask` and `updated` from the
/// recorded fake_id0 consultation and rejects a decision that lacks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatxDecision {
    /// The `stx_mask` argument of the syscall (`mask` of `ra_fid0_statx`).
    pub requested_mask: u32,
    /// `ra_fid0_statx` inputs after the mask: `st_uid`, `st_gid`, `real_uid`,
    /// `real_gid`, `suid`, `sgid`.
    pub ids: [u32; 6],
    /// `ra_fid0_statx` result from the decision record; the port is recomputed
    /// and a mismatch is an error instead of a guess.
    pub updated: i32,
    /// Mode from the guest metadata file for `ra_fid0_stat_mode`.
    pub meta_mode: u32,
    /// Ported link2symlink `statx_nlink` result. `None` is rejected.
    pub nlink: Option<i32>,
    /// Bits OR-ed into the buffer's `stx_mask` when the port rewrote ids.
    /// Caller-supplied: this crate does not embed Linux `STATX_*` constants.
    pub reported_mask_bits: u32,
    /// Caller-supplied field layout of the buffer.
    pub fields: StatxFields,
}

/// Patches `stx_mask`, `stx_mode` and `stx_nlink` in a caller-supplied `statx`
/// buffer. Each field is validated, written through `Tracee::write_bytes` and
/// read back. No uid/gid field, register or in-flight syscall is touched, and
/// no guest metadata is read.
pub fn apply_statx_effect(
    tracee: &Tracee,
    buffer_address: u64,
    decision: StatxDecision,
) -> io::Result<()> {
    let mask_address = field_address(buffer_address, decision.fields.mask)?;
    let mode_address = field_address(buffer_address, decision.fields.mode)?;
    let nlink_address = field_address(buffer_address, decision.fields.nlink)?;

    let mut out = [0u8; 12];
    let [st_uid, st_gid, real_uid, real_gid, suid, sgid] = decision.ids;
    let updated = proot_fake_id0::port::ra_fid0_statx(
        decision.requested_mask,
        st_uid,
        st_gid,
        real_uid,
        real_gid,
        suid,
        sgid,
        &mut out,
    );
    if updated != decision.updated {
        return Err(io::Error::other(
            "recorded statx decision disagrees with the port; refusing to guess",
        ));
    }

    let current_mask = read_word(tracee, mask_address, decision.fields.mask)?;
    let reported = if updated != 0 {
        u64::from(decision.reported_mask_bits)
    } else {
        0
    };
    write_word(
        tracee,
        mask_address,
        decision.fields.mask,
        current_mask | reported,
    )?;

    let current_mode = read_word(tracee, mode_address, decision.fields.mode)?;
    let current_mode = u32::try_from(current_mode)
        .map_err(|_| io::Error::other("stx_mode does not fit 32 bits; refusing to guess"))?;
    let merged_mode = proot_fake_id0::port::ra_fid0_stat_mode(decision.meta_mode, current_mode);
    write_word(
        tracee,
        mode_address,
        decision.fields.mode,
        u64::from(merged_mode),
    )?;

    let nlink = decision
        .nlink
        .ok_or_else(|| io::Error::other("link2symlink produced no nlink; refusing to guess"))?;
    if nlink < 0 {
        return Err(io::Error::other(
            "link2symlink produced a negative nlink; refusing to write it",
        ));
    }
    write_word(tracee, nlink_address, decision.fields.nlink, nlink as u64)?;
    Ok(())
}

/// Caller-supplied replacement words and layout for an access-mode patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessModeDecision {
    /// Access mode (`R_OK`/`W_OK`/`X_OK` bits) from the decision record.
    pub mode: i32,
    /// Permissions passed to the port, from the decision record.
    pub perms: i32,
    /// Port result from the decision record; a mismatch is an error.
    pub status: i32,
    /// Word written when the port allows the access.
    pub allowed_mode: u32,
    /// Word written when the port denies the access.
    pub denied_mode: u32,
    /// Caller-supplied field layout of the mode word.
    pub field: StatField,
}

/// Patches one caller-supplied mode word according to fake_id0's access check.
/// The port is recomputed from the recorded inputs and must agree with the
/// recorded status; the chosen mode word is then written and read back. This
/// does not emulate `access(2)`, touch a register or chain a syscall.
pub fn apply_access_mode_effect(
    tracee: &Tracee,
    buffer_address: u64,
    decision: AccessModeDecision,
) -> io::Result<()> {
    let address = field_address(buffer_address, decision.field)?;
    let status = proot_fake_id0::port::ra_fid0_access_check(decision.mode, decision.perms);
    if status != decision.status {
        return Err(io::Error::other(
            "recorded access decision disagrees with the port; refusing to guess",
        ));
    }
    let mode = if status == 0 {
        decision.allowed_mode
    } else {
        decision.denied_mode
    };
    write_word(tracee, address, decision.field, u64::from(mode))
}

/// Caller-supplied layout of the uid and gid fields in a `stat`/`statx`
/// buffer. These may be `st_uid`/`st_gid` or `stx_uid`/`stx_gid`; the crate
/// embeds no kernel layout and never chooses one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityFields {
    pub uid: StatField,
    pub gid: StatField,
}

/// Identity result carried by a fake_id0 decision record. Every field is
/// optional: a decision that did not carry identity data must be rejected,
/// not filled in with a guessed uid/gid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityDecision {
    /// `(uid, gid)` from the first two output words of `ra_fid0_statx`.
    pub ids: Option<(u32, u32)>,
    /// `updated` result from the same `ra_fid0_statx` call.
    pub updated: Option<i32>,
}

/// Writes fake_id0's faked uid/gid into the tracee's stat buffer.
///
/// Only the two caller-described fields are written, each through
/// [`Tracee::write_bytes`] with an exact read-back. Bounds come from the
/// caller's [`StatField`]s; no kernel struct layout is assumed, no guest
/// metadata is read, no register or in-flight syscall is touched and no
/// syscall is chained. If `decision` carries no identity data the call fails
/// with an explicit error instead of guessing an id. Credentials and
/// capabilities are never changed: this is a stat-buffer patch only.
pub fn apply_identity_effect(
    tracee: &Tracee,
    buffer_address: u64,
    config: IdentityFields,
    decision: IdentityDecision,
) -> io::Result<()> {
    let ids = decision.ids.ok_or_else(|| {
        io::Error::other("fake_id0 decision carried no uid/gid; refusing to guess")
    })?;
    if decision.updated.is_none() {
        return Err(io::Error::other(
            "fake_id0 decision carried no statx update result; refusing to guess",
        ));
    }
    let uid_address = field_address(buffer_address, config.uid)?;
    let gid_address = field_address(buffer_address, config.gid)?;
    write_word(tracee, uid_address, config.uid, u64::from(ids.0))?;
    write_word(tracee, gid_address, config.gid, u64::from(ids.1))?;
    Ok(())
}

/// Caller-supplied layout of the integer fields in an IPC struct buffer owned
/// by the tracee. Every field is optional: only described fields are written.
/// No `ipc_perm`/`msqid_ds`/`shmid_ds` layout is embedded here, and none is
/// guessed; each offset, width and buffer length comes from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpcFields {
    pub key: Option<StatField>,
    pub id: Option<StatField>,
    pub mode: Option<StatField>,
    /// The IPC "nlink-equivalent": `shm_nattch`, `msg_qnum` or a semaphore
    /// value. The caller decides which one its field represents.
    pub count: Option<StatField>,
}

/// Values carried by a ported sysvipc decision. Every field is optional: a
/// decision that carried no IPC value must be rejected rather than filled in
/// with a guessed key, id, mode or count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpcDecision {
    pub key: Option<i32>,
    pub id: Option<i64>,
    pub mode: Option<u32>,
    pub count: Option<u64>,
}

impl IpcDecision {
    /// True when the decision carries no IPC value at all.
    pub fn is_empty(self) -> bool {
        self.key.is_none() && self.id.is_none() && self.mode.is_none() && self.count.is_none()
    }
}

/// Writes caller-described IPC fields into a buffer the tracee owns.
///
/// Every field is bounds-checked, written through [`Tracee::write_bytes`] and
/// read back. Values come only from `decision`; layout comes only from
/// `config`. This does not read or create guest IPC objects, intercept an IPC
/// syscall, compare wake state across tracees, touch a register or chain a
/// syscall. A decision with no IPC data is an explicit error, not a zero fill.
pub fn apply_ipc_effect(
    tracee: &Tracee,
    buffer_address: u64,
    config: IpcFields,
    decision: IpcDecision,
) -> io::Result<()> {
    if decision.is_empty() {
        return Err(io::Error::other(
            "sysvipc decision carried no IPC data; refusing to guess",
        ));
    }
    if buffer_address == 0 {
        return Err(io::Error::other("IPC buffer address is null"));
    }
    if let (Some(field), Some(key)) = (config.key, decision.key) {
        let address = field_address(buffer_address, field)?;
        write_word(tracee, address, field, key as u64)?;
    }
    if let (Some(field), Some(id)) = (config.id, decision.id) {
        let address = field_address(buffer_address, field)?;
        write_word(tracee, address, field, id as u64)?;
    }
    if let (Some(field), Some(mode)) = (config.mode, decision.mode) {
        let address = field_address(buffer_address, field)?;
        write_word(tracee, address, field, u64::from(mode))?;
    }
    if let (Some(field), Some(count)) = (config.count, decision.count) {
        let address = field_address(buffer_address, field)?;
        write_word(tracee, address, field, count)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_field_validation_rejects_bad_layouts() {
        let _guard = crate::test_lock();
        assert!(
            StatField {
                offset: 0,
                width: 4,
                buffer_len: 0
            }
            .validate()
            .is_err()
        );
        assert!(
            StatField {
                offset: 0,
                width: 0,
                buffer_len: 32
            }
            .validate()
            .is_err()
        );
        assert!(
            StatField {
                offset: usize::MAX,
                width: 4,
                buffer_len: 32
            }
            .validate()
            .is_err()
        );
        assert!(
            StatField {
                offset: 30,
                width: 4,
                buffer_len: 32
            }
            .validate()
            .is_err()
        );
        assert!(
            StatField {
                offset: 28,
                width: 4,
                buffer_len: 32
            }
            .validate()
            .is_ok()
        );
    }
}
