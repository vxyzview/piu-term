//! JNI front door for the PiuTerm Rust runtime.
//!
//! Only functions backed by working Rust implementations are exported here.
//! Session, PTY, Proot, backup and loader entry points move in from their own
//! units (see `rust/MAP.md`) and are added when those units pass their gates.

pub mod grid_registry;
pub mod proot_registry;
pub mod render_bridge;
pub mod session_manager;

use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

use jni::JNIEnv;
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jfloat, jint, jlong, jstring};
use piuterm_path::{link_compat, port};
use sha2::{Digest, Sha256};

static INITIALIZED: AtomicBool = AtomicBool::new(false);

fn jstring_value(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Option<String> {
    let java_str = env.get_string(value).ok()?;
    Some(String::from(java_str))
}

fn return_string(env: &mut JNIEnv<'_>, value: String) -> jstring {
    match env.new_string(value) {
        Ok(result) => result.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn throw_bad_argument(env: &mut JNIEnv<'_>, message: &str) {
    let _ = env.throw_new("java/lang/IllegalArgumentException", message);
}

/// Cap on encoded cell styles sent in one snapshot JSON payload. A grid with
/// more cells sends an empty `styles` array instead, so Kotlin keeps its
/// plain-text rendering path and the row-major style mapping stays aligned.
/// 65,536 cells covers grids up to 512x128; the payload stays around 1 MiB.
const MAX_SNAPSHOT_STYLES: usize = 65_536;

/// Cap on the `transcript` string in one session snapshot JSON payload. The
/// newest output wins: oldest scrollback rows are dropped until it fits.
const MAX_TRANSCRIPT_BYTES: usize = 64 * 1024;

fn bounded_transcript(scrollback: &[String], screen: &str) -> (String, usize) {
    let mut lines: Vec<&str> = scrollback.iter().map(String::as_str).collect();
    lines.extend(screen.split('\n'));
    let mut bytes: usize = lines.iter().map(|line| line.len() + 1).sum();
    let mut start = 0;
    while bytes > MAX_TRANSCRIPT_BYTES && start < lines.len() {
        bytes -= lines[start].len() + 1;
        start += 1;
    }
    let mut text = lines[start..].join("\n");
    if text.len() > MAX_TRANSCRIPT_BYTES {
        let mut end = MAX_TRANSCRIPT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    (text, scrollback.len() - start.min(scrollback.len()))
}

fn snapshot_json(snapshot: &terminal_engine::grid::Snapshot) -> String {
    snapshot_json_extras(snapshot, &[], 0, None, None)
}

/// Session snapshots add the bounded transcript, the number of scrollback rows
/// actually included, and the real cwd/exit status when the session has them.
fn snapshot_json_extras(
    snapshot: &terminal_engine::grid::Snapshot,
    scrollback: &[String],
    scrollback_skipped: usize,
    cwd: Option<&str>,
    exit_code: Option<i32>,
) -> String {
    let styles: Vec<i64> = if snapshot.styles.len() <= MAX_SNAPSHOT_STYLES {
        snapshot.styles.iter().map(|style| *style as i64).collect()
    } else {
        Vec::new()
    };
    let (transcript, scrollback_rows) = bounded_transcript(scrollback, &snapshot.screen);
    let scrollback_rows = scrollback_skipped + scrollback_rows;
    serde_json::json!({
        "row": snapshot.cursor_row,
        "col": snapshot.cursor_col,
        "title": snapshot.title,
        "screen": snapshot.screen,
        "styles": styles,
        "transcript": transcript,
        "scrollbackRows": scrollback_rows,
        "cwd": cwd,
        "exitCode": exit_code,
    })
    .to_string()
}

/// Normalizes the SHA-256 formats used by the project: colon-separated bytes
/// (`core/main/src/main/assets/hash`) and plain lowercase hex.
fn normalize_digest(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Streams the file through SHA-256; never loads a whole rootfs archive into memory.
fn sha256_file(path: &str) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_initialize(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    INITIALIZED.store(true, Ordering::SeqCst);
    jni::sys::JNI_TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_shutdown(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    INITIALIZED.store(false, Ordering::SeqCst);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_isReady(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    if INITIALIZED.load(Ordering::SeqCst) {
        jni::sys::JNI_TRUE
    } else {
        jni::sys::JNI_FALSE
    }
}

/// `Comparison` from `path/path.h`: 0 equal, 1 path1 prefix, 2 path2 prefix, 3 incomparable.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_comparePaths(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    left: JString<'_>,
    right: JString<'_>,
) -> jint {
    match (
        jstring_value(&mut env, &left),
        jstring_value(&mut env, &right),
    ) {
        (Some(a), Some(b)) => port::compare_paths(Some(a.as_bytes()), Some(b.as_bytes())),
        _ => {
            throw_bad_argument(&mut env, "comparePaths: null string");
            3
        }
    }
}

/// The C++ shim's absolute-path resolution, exposed for path handling in Kotlin
/// adapters. `flags` uses the Linux `AT_*` values.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_resolvePath(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    base: JString<'_>,
    path: JString<'_>,
    flags: jint,
) -> jstring {
    match (
        jstring_value(&mut env, &base),
        jstring_value(&mut env, &path),
    ) {
        (Some(base), Some(path)) => {
            let resolved =
                link_compat::resolve_to_absolute(base.as_bytes(), path.as_bytes(), flags);
            return_string(&mut env, String::from_utf8_lossy(&resolved).into_owned())
        }
        _ => {
            throw_bad_argument(&mut env, "resolvePath: null string");
            std::ptr::null_mut()
        }
    }
}

/// `.l2s.<name>.<counter:04}` — the real file backing a compatibility link.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_l2sFinalName(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    intermediate: JString<'_>,
    counter: jint,
) -> jstring {
    let Some(intermediate) = jstring_value(&mut env, &intermediate) else {
        throw_bad_argument(&mut env, "l2sFinalName: null name");
        return std::ptr::null_mut();
    };
    let Ok(name) = link_compat::final_name(intermediate.as_bytes(), counter.max(0) as u32) else {
        throw_bad_argument(&mut env, "l2sFinalName: counter out of range");
        return std::ptr::null_mut();
    };
    return_string(&mut env, String::from_utf8_lossy(&name).into_owned())
}

/// Verifies a build-time packaged rootfs archive against its expected SHA-256.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_verifyRootfs(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    archive: JString<'_>,
    expected: JString<'_>,
) -> jboolean {
    let (Some(archive), Some(expected)) = (
        jstring_value(&mut env, &archive),
        jstring_value(&mut env, &expected),
    ) else {
        throw_bad_argument(&mut env, "verifyRootfs: null argument");
        return jni::sys::JNI_FALSE;
    };
    match sha256_file(&archive) {
        Ok(actual) if normalize_digest(&actual) == normalize_digest(&expected) => {
            jni::sys::JNI_TRUE
        }
        Ok(_) | Err(_) => jni::sys::JNI_FALSE,
    }
}

/// Terminal key encoding from Termux v0.118.3 `KeyHandler.getCode`.
/// Returns `null` where the original returns Java `null`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_keyCode(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    key_code: jint,
    key_mode: jint,
    cursor_app: jboolean,
    keypad_application: jboolean,
) -> jstring {
    match terminal_engine::port::get_code(
        jlong::from(key_code),
        jlong::from(key_mode),
        cursor_app != 0,
        keypad_application != 0,
    ) {
        Ok(Some(value)) => return_string(&mut env, value),
        Ok(None) => std::ptr::null_mut(),
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_perceivedBrightness(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    color: jint,
) -> jint {
    terminal_engine::port::get_perceived_brightness_of_color(jlong::from(color)).unwrap_or(0)
        as jint
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_decodeForeColor(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    style: jlong,
) -> jint {
    terminal_engine::port::decode_fore_color(style).unwrap_or(0) as jint
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_decodeBackColor(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    style: jlong,
) -> jint {
    terminal_engine::port::decode_back_color(style).unwrap_or(0) as jint
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_decodeEffect(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    style: jlong,
) -> jint {
    terminal_engine::port::decode_effect(style).unwrap_or(0) as jint
}

/// Creates a Rust-owned terminal grid; Kotlin receives only an opaque handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_createTerminal(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    columns: jint,
    rows: jint,
) -> jlong {
    if columns <= 0 || rows <= 0 {
        return 0;
    }
    match grid_registry::registry().lock() {
        Ok(mut registry) => registry
            .create(columns as usize, rows as usize)
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// Appends a batch of child-process output bytes to a terminal grid.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_appendTerminal(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    data: jni::objects::JByteArray<'_>,
) -> jboolean {
    let Ok(bytes) = env.convert_byte_array(&data) else {
        return jni::sys::JNI_FALSE;
    };
    match grid_registry::registry().lock() {
        Ok(mut registry) => {
            if registry.append(handle, &bytes) {
                jni::sys::JNI_TRUE
            } else {
                jni::sys::JNI_FALSE
            }
        }
        Err(_) => jni::sys::JNI_FALSE,
    }
}

/// One batched read of cursor, title, visible screen and encoded cell styles as JSON.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_terminalSnapshot(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jstring {
    let snapshot = grid_registry::registry()
        .lock()
        .ok()
        .and_then(|registry| registry.snapshot(handle));
    let Some(snapshot) = snapshot else {
        return std::ptr::null_mut();
    };
    return_string(&mut env, snapshot_json(&snapshot))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_closeTerminal(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jboolean {
    match grid_registry::registry().lock() {
        Ok(mut registry) => {
            if registry.close(handle) {
                jni::sys::JNI_TRUE
            } else {
                jni::sys::JNI_FALSE
            }
        }
        Err(_) => jni::sys::JNI_FALSE,
    }
}

/// Creates a real shell session backed by a Rust PTY and terminal grid. When
/// [command] is non-empty the shell runs it with `-c`; [cwd] is applied before
/// the command by the child shell.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_createSessionWithCommand(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    shell: JString<'_>,
    command: JString<'_>,
    cwd: JString<'_>,
    columns: jint,
    rows: jint,
) -> jlong {
    let (Some(shell), Some(command), Some(cwd)) = (
        jstring_value(&mut env, &shell),
        jstring_value(&mut env, &command),
        jstring_value(&mut env, &cwd),
    ) else {
        throw_bad_argument(&mut env, "createSession: null argument");
        return 0;
    };
    if columns <= 0 || rows <= 0 {
        throw_bad_argument(&mut env, "createSession: columns and rows must be positive");
        return 0;
    }
    match session_manager::sessions().lock() {
        Ok(mut registry) => registry
            .create(&shell, &command, &cwd, columns as usize, rows as usize)
            .unwrap_or(0) as jlong,
        Err(_) => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_writeInput(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    data: jni::objects::JByteArray<'_>,
) -> jboolean {
    let Ok(bytes) = env.convert_byte_array(&data) else {
        return jni::sys::JNI_FALSE;
    };
    match session_manager::sessions().lock() {
        Ok(mut registry) => match registry.get_mut(handle as u64) {
            Some(session) => {
                if session.write_input(&bytes).is_ok() {
                    jni::sys::JNI_TRUE
                } else {
                    jni::sys::JNI_FALSE
                }
            }
            None => jni::sys::JNI_FALSE,
        },
        Err(_) => jni::sys::JNI_FALSE,
    }
}

/// Drains available child output and feeds it into the session's Rust grid.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_readOutput(
    env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jni::sys::jbyteArray {
    let bytes = session_manager::sessions()
        .lock()
        .ok()
        .and_then(|mut registry| registry.get_mut(handle as u64).and_then(|s| s.pump().ok()))
        .unwrap_or_default();
    match env.byte_array_from_slice(&bytes) {
        Ok(array) => array.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_resizeTerminal(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    columns: jint,
    rows: jint,
) -> jboolean {
    match session_manager::sessions().lock() {
        Ok(mut registry) => match registry.get_mut(handle as u64) {
            Some(session) => {
                if session.resize(columns as usize, rows as usize) {
                    jni::sys::JNI_TRUE
                } else {
                    jni::sys::JNI_FALSE
                }
            }
            None => jni::sys::JNI_FALSE,
        },
        Err(_) => jni::sys::JNI_FALSE,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_getSessionState(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jstring {
    let state = session_manager::sessions()
        .lock()
        .ok()
        .and_then(|registry| registry.get(handle as u64).map(|s| s.state().to_string()));
    match state {
        Some(state) => return_string(&mut env, state),
        None => std::ptr::null_mut(),
    }
}

/// One batched read of a live session's cursor, title, screen and cell styles.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_sessionSnapshot(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jstring {
    let data = session_manager::sessions()
        .lock()
        .ok()
        .and_then(|registry| {
            registry.get(handle as u64).map(|session| {
                let snapshot = session.snapshot();
                let budget = MAX_TRANSCRIPT_BYTES.saturating_sub(snapshot.screen.len());
                let (scrollback, skipped) = session.scrollback_bounded(budget);
                (
                    snapshot,
                    scrollback,
                    skipped,
                    session.cwd().map(str::to_string),
                    session.exit_code(),
                )
            })
        });
    let Some((snapshot, scrollback, skipped, cwd, exit_code)) = data else {
        return std::ptr::null_mut();
    };
    return_string(
        &mut env,
        snapshot_json_extras(&snapshot, &scrollback, skipped, cwd.as_deref(), exit_code),
    )
}

/// Alias for the required JNI API name; same batched JSON as `sessionSnapshot`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_getTerminalSnapshot(
    env: JNIEnv<'_>,
    class: JClass<'_>,
    handle: jlong,
) -> jstring {
    Java_com_piuterm_bridge_PiuTermNative_sessionSnapshot(env, class, handle)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_closeSession(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jboolean {
    match session_manager::sessions().lock() {
        Ok(mut registry) => {
            if registry.close(handle as u64) {
                jni::sys::JNI_TRUE
            } else {
                jni::sys::JNI_FALSE
            }
        }
        Err(_) => jni::sys::JNI_FALSE,
    }
}

/// Installs a packaged rootfs from its zip + TSV manifest into `destination`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_installRootfs(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    archive: JString<'_>,
    manifest_text: JString<'_>,
    destination: JString<'_>,
) -> jboolean {
    let (Some(archive), Some(manifest_text), Some(destination)) = (
        jstring_value(&mut env, &archive),
        jstring_value(&mut env, &manifest_text),
        jstring_value(&mut env, &destination),
    ) else {
        throw_bad_argument(&mut env, "installRootfs: null argument");
        return jni::sys::JNI_FALSE;
    };
    let manifest = match rootfs_manager::parse_manifest(&manifest_text) {
        Ok(manifest) => manifest,
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", error.to_string());
            return jni::sys::JNI_FALSE;
        }
    };
    match rootfs_manager::install(
        std::path::Path::new(&archive),
        &manifest,
        std::path::Path::new(&destination),
    ) {
        Ok(_) => jni::sys::JNI_TRUE,
        Err(error) => {
            let _ = env.throw_new("java/io/IOException", error.to_string());
            jni::sys::JNI_FALSE
        }
    }
}

/// True when every manifest entry is present with the recorded size.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_isRootfsInstalled(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    manifest_text: JString<'_>,
    destination: JString<'_>,
) -> jboolean {
    let (Some(manifest_text), Some(destination)) = (
        jstring_value(&mut env, &manifest_text),
        jstring_value(&mut env, &destination),
    ) else {
        throw_bad_argument(&mut env, "isRootfsInstalled: null argument");
        return jni::sys::JNI_FALSE;
    };
    match rootfs_manager::parse_manifest(&manifest_text) {
        Ok(manifest)
            if rootfs_manager::is_install_complete(
                std::path::Path::new(&destination),
                &manifest,
            ) =>
        {
            jni::sys::JNI_TRUE
        }
        Ok(_) | Err(_) => jni::sys::JNI_FALSE,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_createBackup(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    source: JString<'_>,
    destination: JString<'_>,
    passphrase: JString<'_>,
) -> jboolean {
    let (Some(source), Some(destination), Some(passphrase)) = (
        jstring_value(&mut env, &source),
        jstring_value(&mut env, &destination),
        jstring_value(&mut env, &passphrase),
    ) else {
        throw_bad_argument(&mut env, "createBackup: null argument");
        return jni::sys::JNI_FALSE;
    };
    match backup_engine::create_backup(
        std::path::Path::new(&source),
        std::path::Path::new(&destination),
        passphrase.as_bytes(),
    ) {
        Ok(()) => jni::sys::JNI_TRUE,
        Err(error) => {
            let _ = env.throw_new("java/io/IOException", error.to_string());
            jni::sys::JNI_FALSE
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_restoreBackup(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    archive: JString<'_>,
    destination: JString<'_>,
    passphrase: JString<'_>,
) -> jboolean {
    let (Some(archive), Some(destination), Some(passphrase)) = (
        jstring_value(&mut env, &archive),
        jstring_value(&mut env, &destination),
        jstring_value(&mut env, &passphrase),
    ) else {
        throw_bad_argument(&mut env, "restoreBackup: null argument");
        return jni::sys::JNI_FALSE;
    };
    match backup_engine::restore_backup(
        std::path::Path::new(&archive),
        std::path::Path::new(&destination),
        passphrase.as_bytes(),
    ) {
        Ok(()) => jni::sys::JNI_TRUE,
        Err(error) => {
            let _ = env.throw_new("java/io/IOException", error.to_string());
            jni::sys::JNI_FALSE
        }
    }
}

/// Starts a traced host process for the supplied shell command line and
/// returns an opaque handle (> 0), or 0 after throwing an exception.
///
/// This is NOT a migrated guest rootfs shell: no guest ELF image, syscall
/// interception, uid/gid rewrite or chroot is set up here. `searchDirsJoined`
/// is accepted for API compatibility but is not applied, and `columns`/`rows`
/// are only validated. The blocking spawn/wait happens once at start.
/// On 32-bit ARM the runtime's explicit unsupported error is thrown as
/// `java/io/IOException` instead of fabricating success.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_startProot(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    shell_or_program: JString<'_>,
    _search_dirs_joined: JString<'_>,
    columns: jint,
    rows: jint,
) -> jlong {
    let Some(shell_or_program) = jstring_value(&mut env, &shell_or_program) else {
        throw_bad_argument(&mut env, "startProot: null shell or program");
        return 0;
    };
    if columns <= 0 || rows <= 0 {
        throw_bad_argument(&mut env, "startProot: columns and rows must be positive");
        return 0;
    }
    let Ok(mut registry) = proot_registry::registry().lock() else {
        let _ = env.throw_new(
            "java/lang/IllegalStateException",
            "startProot: registry lock poisoned",
        );
        return 0;
    };
    match registry.start(&shell_or_program) {
        Ok(handle) => handle as jlong,
        Err(error) => {
            let _ = env.throw_new("java/io/IOException", error.to_string());
            0
        }
    }
}

/// Kills and reaps the traced child for `handle`. Returns false for an unknown
/// handle or a child that already exited. This is not a guest-shell shutdown;
/// see `startProot` for what the handle actually represents. The wait happens
/// once at stop.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_stopProot(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jboolean {
    match proot_registry::registry().lock() {
        Ok(mut registry) => {
            if registry.stop(handle as u64) {
                jni::sys::JNI_TRUE
            } else {
                jni::sys::JNI_FALSE
            }
        }
        Err(_) => jni::sys::JNI_FALSE,
    }
}

/// Services pending ptrace stops for a `startProot` handle and returns counts
/// (`stops`, `signals`, `exitCode`, `signaled`) as JSON. This uses nonblocking
/// waits and only services the traced child's ptrace stops; it does not read
/// or capture child stdout, run chained syscalls or execute a guest image.
/// Unknown handles throw `java/io/IOException` and return null.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_pumpProot(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    handle: jlong,
    max_stops: jint,
) -> jstring {
    let Ok(mut registry) = proot_registry::registry().lock() else {
        let _ = env.throw_new(
            "java/lang/IllegalStateException",
            "pumpProot: registry lock poisoned",
        );
        return std::ptr::null_mut();
    };
    match registry.pump(handle as u64, max_stops.max(0) as usize) {
        Ok(report) => return_string(
            &mut env,
            serde_json::json!({
                "stops": report.stops,
                "signals": report.forwarded_signals,
                "exitCode": report.exit_code,
                "signaled": report.signaled,
            })
            .to_string(),
        ),
        Err(error) => {
            let _ = env.throw_new("java/io/IOException", error.to_string());
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_exportSessions(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    let json = session_manager::sessions()
        .lock()
        .map(|registry| registry.export_json())
        .unwrap_or_else(|_| "[]".to_string());
    return_string(&mut env, json)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_bridge_PiuTermNative_importSessions(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    json: JString<'_>,
) -> jint {
    let Some(json) = jstring_value(&mut env, &json) else {
        return 0;
    };
    match session_manager::sessions().lock() {
        Ok(mut registry) => registry.import_json(&json) as jint,
        Err(_) => 0,
    }
}

// ---- Render surface JNI surface -------------------------------------------
//
// These entry points live in `com.piuterm.render.RenderNative` (the adapter in
// `app/src/main/java/com/piuterm/render`). They manage one active surface, its
// dedicated Rust render thread and the measured software frame path. No GPU
// backend is claimed: `getRenderBackend` reports the real `DeviceCaps` backend.

fn jbool(value: bool) -> jboolean {
    if value {
        jni::sys::JNI_TRUE
    } else {
        jni::sys::JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_createRenderSurface(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    surface: JObject<'_>,
) -> jboolean {
    match render_bridge::create_surface(&mut env, &surface) {
        Ok(()) => jni::sys::JNI_TRUE,
        Err(error) => {
            let _ = env.throw_new("java/lang/IllegalStateException", error);
            jni::sys::JNI_FALSE
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_destroyRenderSurface(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    jbool(render_bridge::destroy_surface())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_resizeRenderSurface(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    width: jint,
    height: jint,
    density: jfloat,
) -> jboolean {
    if width <= 0 || height <= 0 {
        return jni::sys::JNI_FALSE;
    }
    jbool(render_bridge::resize_surface(
        width as u32,
        height as u32,
        density,
    ))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_setRenderConfiguration(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    config: JString<'_>,
) -> jboolean {
    let Some(config) = jstring_value(&mut env, &config) else {
        throw_bad_argument(&mut env, "setRenderConfiguration: null config");
        return jni::sys::JNI_FALSE;
    };
    jbool(render_bridge::set_render_configuration(&config))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_getRenderBackend(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    render_bridge::get_backend()
        .map(|backend| return_string(&mut env, backend))
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_requestRender(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jboolean {
    jbool(render_bridge::request_render())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_getRenderStatistics(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
) -> jstring {
    render_bridge::get_statistics()
        .map(|stats| return_string(&mut env, stats))
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_setFontConfiguration(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    config: JString<'_>,
) -> jboolean {
    let Some(config) = jstring_value(&mut env, &config) else {
        throw_bad_argument(&mut env, "setFontConfiguration: null config");
        return jni::sys::JNI_FALSE;
    };
    jbool(render_bridge::set_font_configuration(&config))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_setTerminalTheme(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    config: JString<'_>,
) -> jboolean {
    let Some(config) = jstring_value(&mut env, &config) else {
        throw_bad_argument(&mut env, "setTerminalTheme: null config");
        return jni::sys::JNI_FALSE;
    };
    jbool(render_bridge::set_terminal_theme(&config))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_piuterm_render_RenderNative_onRenderLifecycleChanged(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    state: JString<'_>,
) -> jboolean {
    let Some(state) = jstring_value(&mut env, &state) else {
        throw_bad_argument(&mut env, "onRenderLifecycleChanged: null state");
        return jni::sys::JNI_FALSE;
    };
    jbool(render_bridge::on_lifecycle_changed(&state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_formats_match() {
        let plain = "aabbccdd";
        let colon = "AA:BB:CC:DD";
        assert_eq!(normalize_digest(plain), normalize_digest(colon));
    }

    #[test]
    fn digest_of_a_real_file() {
        let path = std::env::temp_dir().join("piuterm-sha256-test.txt");
        std::fs::write(&path, b"piuterm").expect("write test fixture");
        assert_eq!(
            sha256_file(path.to_str().expect("utf8 temp path")).expect("hash file"),
            "59d8c2c40fad204e15e50bfb992fc8987fb8788269805760d7e32279fbf7db30"
        );
        std::fs::remove_file(path).expect("remove test fixture");
    }

    #[test]
    fn snapshot_json_keeps_existing_keys_and_adds_styles() {
        let mut grid = terminal_engine::grid::TerminalGrid::new(2, 1);
        grid.append(b"\x1b[31mX");
        let value: serde_json::Value =
            serde_json::from_str(&snapshot_json(&grid.snapshot())).expect("snapshot json");
        assert_eq!(value["row"], 0);
        assert_eq!(value["col"], 1);
        assert!(value["title"].is_null());
        assert_eq!(value["screen"], "X");
        let styles = value["styles"].as_array().expect("styles array");
        assert_eq!(styles.len(), 2);
        assert_ne!(styles[0], styles[1]);
    }

    #[test]
    fn snapshot_json_drops_oversized_styles() {
        let snapshot = terminal_engine::grid::Snapshot {
            cursor_row: 0,
            cursor_col: 0,
            title: None,
            screen: String::new(),
            styles: vec![0; MAX_SNAPSHOT_STYLES + 1],
        };
        let value: serde_json::Value =
            serde_json::from_str(&snapshot_json(&snapshot)).expect("json");
        assert_eq!(value["styles"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn transcript_is_bounded_and_keeps_newest_lines() {
        let scrollback: Vec<String> = (0..8_000)
            .map(|index| format!("old-{index}-{}", "x".repeat(20)))
            .collect();
        let (text, rows) = bounded_transcript(&scrollback, "newest");
        assert!(text.len() <= MAX_TRANSCRIPT_BYTES);
        assert!(text.ends_with("newest"));
        assert!(!text.contains("old-0-"));
        assert!(rows < scrollback.len());
    }

    #[test]
    fn session_snapshot_json_publishes_scrollback_cwd_and_exit_code() {
        let snapshot = terminal_engine::grid::Snapshot {
            cursor_row: 0,
            cursor_col: 0,
            title: None,
            screen: "screen".to_string(),
            styles: Vec::new(),
        };
        let value: serde_json::Value = serde_json::from_str(&snapshot_json_extras(
            &snapshot,
            &["old".to_string()],
            0,
            Some("/data"),
            Some(7),
        ))
        .expect("json");
        assert_eq!(value["transcript"], "old\nscreen");
        assert_eq!(value["scrollbackRows"], 1);
        assert_eq!(value["cwd"], "/data");
        assert_eq!(value["exitCode"], 7);
    }
}
