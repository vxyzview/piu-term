//! Render surface bridge: lifecycle, a dedicated render thread and measured
//! software frames backed by `terminal-render-data`, `terminal-renderer`,
//! `terminal-font` and `terminal-gpu`.
//!
//! The state machine and framebuffer are real on every host. Native window
//! presentation uses the NDK `ANativeWindow` API and is compiled only for
//! Android targets; host builds keep a detached surface so the frame pipeline
//! can be tested without a JVM or a window. No accelerated backend is claimed:
//! `DeviceCaps::software()` is the only backend wired here.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use jni::JNIEnv;
use jni::objects::JObject;
use serde_json::Value;
use terminal_font::{FontKey, FontStyle, FontWeight};
use terminal_gpu::{
    Backend, DeviceCaps, GpuError, SoftwareExecutor, SoftwareFramebuffer, Surface, SurfaceEvent,
    SurfaceState,
};
use terminal_render_data::{Color, RenderSnapshot, Rgba, from_grid_snapshot};
use terminal_renderer::{
    Batch, DamageTracker, GridMetrics, RenderProfile, render_frame, resolve_color,
};

use crate::session_manager;

const CHANNEL_CAPACITY: usize = 8;
const DEFAULT_FONT_SIZE_SP: f32 = 14.0;
const DEFAULT_DENSITY: f32 = 2.0;
const DEFAULT_CURSOR: Rgba = Rgba::new(205, 205, 205, 255);

/// Serde carries JSON ints as `i64`; Android ARGB colors arrive as signed ints.
fn argb(value: i64) -> Rgba {
    let packed = value as u32;
    Rgba::new(
        (packed >> 16) as u8,
        (packed >> 8) as u8,
        packed as u8,
        (packed >> 24) as u8,
    )
}

fn json_string(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn json_f32(value: &Value, key: &str) -> Option<f32> {
    value.get(key).and_then(Value::as_f64).map(|v| v as f32)
}

fn micros(value: Duration) -> u128 {
    value.as_micros()
}

#[derive(Clone, Debug)]
struct RenderConfig {
    session_handle: u64,
}

#[derive(Clone, Debug)]
struct FontConfig {
    key: FontKey,
    density: f32,
}

impl FontConfig {
    fn metrics(&self) -> GridMetrics {
        let size = self.key.size_px.max(1) as f32 * self.density;
        GridMetrics {
            cell_width: (size * 0.6).max(1.0),
            cell_height: (size * 1.2).max(1.0),
            ..GridMetrics::default()
        }
    }

    fn grid(&self, width: u32, height: u32) -> (usize, usize) {
        let metrics = self.metrics();
        let columns = (width as f32 / metrics.cell_width).floor() as usize;
        let rows = (height as f32 / metrics.cell_height).floor() as usize;
        (columns.clamp(1, 512), rows.clamp(1, 256))
    }
}

#[derive(Clone, Copy, Debug)]
struct TerminalTheme {
    foreground: Rgba,
    background: Rgba,
    cursor: Rgba,
}

impl Default for TerminalTheme {
    fn default() -> Self {
        Self {
            foreground: resolve_color(Color::DefaultForeground),
            background: resolve_color(Color::DefaultBackground),
            cursor: DEFAULT_CURSOR,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RenderStats {
    frames_rendered: u64,
    frames_presented: u64,
    frames_skipped_inactive: u64,
    snapshots_dropped: u64,
    last_sequence: u64,
    last_profile: RenderProfile,
    last_execute: Duration,
    last_present: Duration,
    last_total: Duration,
    last_error: Option<String>,
}

struct SharedState {
    surface: Surface,
    config: RenderConfig,
    font: FontConfig,
    theme: TerminalTheme,
    stats: RenderStats,
    backend: Backend,
    next_sequence: u64,
    force_full: bool,
}

impl SharedState {
    fn new(width: u32, height: u32) -> Result<Self, GpuError> {
        let mut surface = Surface::new();
        surface.transition(SurfaceEvent::Configure { width, height })?;
        surface.transition(SurfaceEvent::Activate)?;
        let key = FontKey::new(
            "monospace",
            DEFAULT_FONT_SIZE_SP as u32,
            FontWeight::Normal,
            FontStyle::Normal,
        );
        let backend = DeviceCaps::software().backend;
        Ok(Self {
            surface,
            config: RenderConfig { session_handle: 0 },
            font: FontConfig {
                key,
                density: DEFAULT_DENSITY,
            },
            theme: TerminalTheme::default(),
            stats: RenderStats::default(),
            backend,
            next_sequence: 1,
            force_full: true,
        })
    }

    fn json(&self, window_attached: bool) -> String {
        let stats = &self.stats;
        serde_json::json!({
            "surfaceState": format!("{:?}", self.surface.state()),
            "backend": format!("{:?}", self.backend).to_lowercase(),
            "width": self.surface.size().0,
            "height": self.surface.size().1,
            "generation": self.surface.generation(),
            "fontId": self.font.key.id().0,
            "fontFamily": self.font.key.family,
            "density": self.font.density,
            "cellWidth": self.font.metrics().cell_width,
            "cellHeight": self.font.metrics().cell_height,
            "framesRendered": stats.frames_rendered,
            "framesPresented": stats.frames_presented,
            "framesSkippedInactive": stats.frames_skipped_inactive,
            "snapshotsDropped": stats.snapshots_dropped,
            "lastSequence": stats.last_sequence,
            "lastTotalUs": micros(stats.last_total),
            "lastDamageUs": micros(stats.last_profile.damage),
            "lastSceneUs": micros(stats.last_profile.scene),
            "lastBatchingUs": micros(stats.last_profile.batching),
            "lastProfileUs": micros(stats.last_profile.total),
            "lastExecuteUs": micros(stats.last_execute),
            "lastPresentUs": micros(stats.last_present),
            "nativeWindowAttached": window_attached,
            "lastError": stats.last_error,
        })
        .to_string()
    }
}

/// `ANativeWindow` is externally synchronised by `Mutex<NativeWindow>`; the raw
/// pointer is only ever dereferenced through NDK calls inside that lock.
#[cfg(target_os = "android")]
mod native_window {
    use std::ffi::c_void;
    use std::ptr;

    use jni::JNIEnv;
    use jni::objects::JObject;
    use jni::sys::{JNIEnv as RawJNIEnv, jobject};

    use super::SoftwareFramebuffer;

    const RGBA_8888: i32 = 1;

    #[repr(C)]
    struct NativeBuffer {
        width: i32,
        height: i32,
        stride: i32,
        format: i32,
        bits: *mut c_void,
        reserved: [u32; 6],
    }

    #[link(name = "android")]
    unsafe extern "C" {
        fn ANativeWindow_fromSurface(env: *mut RawJNIEnv, surface: jobject) -> *mut c_void;
        fn ANativeWindow_release(window: *mut c_void);
        fn ANativeWindow_getWidth(window: *const c_void) -> i32;
        fn ANativeWindow_getHeight(window: *const c_void) -> i32;
        fn ANativeWindow_setBuffersGeometry(
            window: *mut c_void,
            width: i32,
            height: i32,
            format: i32,
        ) -> i32;
        fn ANativeWindow_lock(
            window: *mut c_void,
            buffer: *mut NativeBuffer,
            dirty: *mut c_void,
        ) -> i32;
        fn ANativeWindow_unlockAndPost(window: *mut c_void) -> i32;
    }

    pub(super) struct NativeWindow {
        ptr: *mut c_void,
    }

    // SAFETY: all calls are made through the NDK with `Mutex<NativeWindow>`
    // held, so the pointer is never used concurrently.
    unsafe impl Send for NativeWindow {}

    impl NativeWindow {
        pub(super) fn from_surface(env: &mut JNIEnv<'_>, surface: &JObject<'_>) -> Option<Self> {
            // `JNIEnv::get_raw()` is the JNIEnv* used by native methods; its
            // pointee shape differs by jni-sys version, hence no cast here.
            let ptr = unsafe { ANativeWindow_fromSurface(env.get_raw(), surface.as_raw()) };
            (!ptr.is_null()).then_some(Self { ptr })
        }

        /// Host-only test helper; it is never used to present a frame on Android.
        #[cfg(test)]
        pub(super) fn detached(_width: u32, _height: u32) -> Self {
            Self {
                ptr: ptr::null_mut(),
            }
        }

        pub(super) fn size(&self) -> (u32, u32) {
            let width = unsafe { ANativeWindow_getWidth(self.ptr) };
            let height = unsafe { ANativeWindow_getHeight(self.ptr) };
            (width.max(1) as u32, height.max(1) as u32)
        }

        pub(super) fn is_attached(&self) -> bool {
            !self.ptr.is_null()
        }

        pub(super) fn set_geometry(&self, width: u32, height: u32) -> Result<(), String> {
            let status = unsafe {
                ANativeWindow_setBuffersGeometry(self.ptr, width as i32, height as i32, RGBA_8888)
            };
            if status == 0 {
                Ok(())
            } else {
                Err(format!("ANativeWindow_setBuffersGeometry failed: {status}"))
            }
        }

        /// Copies the RGBA8 framebuffer into the locked window buffer row by
        /// row so a non-zero stride is handled correctly.
        pub(super) fn present(&self, framebuffer: &SoftwareFramebuffer) -> Result<(), String> {
            let mut buffer = std::mem::MaybeUninit::<NativeBuffer>::uninit();
            let status =
                unsafe { ANativeWindow_lock(self.ptr, buffer.as_mut_ptr(), ptr::null_mut()) };
            if status != 0 {
                return Err(format!("ANativeWindow_lock failed: {status}"));
            }
            let buffer = unsafe { buffer.assume_init() };
            let width = framebuffer.width().min(buffer.width.max(0) as u32);
            let height = framebuffer.height().min(buffer.height.max(0) as u32);
            let result = if buffer.format != RGBA_8888 {
                Err(format!("unexpected window format: {}", buffer.format))
            } else if buffer.bits.is_null() || buffer.stride < 0 {
                Err("window returned no writable buffer".to_string())
            } else {
                let bytes = width as usize * 4;
                let source = framebuffer.as_rgba();
                for row in 0..height as usize {
                    let source_row = &source[row * framebuffer.width() as usize * 4..][..bytes];
                    // SAFETY: bits + row*stride is a writable RGBA row of at
                    // least `bytes` bytes while the window is locked.
                    unsafe {
                        let destination = buffer.bits.add(row * buffer.stride as usize * 4);
                        ptr::copy_nonoverlapping(
                            source_row.as_ptr(),
                            destination.cast::<u8>(),
                            bytes,
                        );
                    }
                }
                Ok(())
            };
            let status = unsafe { ANativeWindow_unlockAndPost(self.ptr) };
            if status != 0 {
                return Err(format!("ANativeWindow_unlockAndPost failed: {status}"));
            }
            result
        }
    }

    impl Drop for NativeWindow {
        fn drop(&mut self) {
            unsafe { ANativeWindow_release(self.ptr) };
        }
    }
}

#[cfg(not(target_os = "android"))]
mod native_window {
    use jni::JNIEnv;
    use jni::objects::JObject;

    use super::SoftwareFramebuffer;

    /// Placeholder with the same API so the frame pipeline stays testable
    /// off-device. It never pretends to present a frame.
    pub(super) struct NativeWindow {
        width: u32,
        height: u32,
    }

    impl NativeWindow {
        pub(super) fn from_surface(_env: &mut JNIEnv<'_>, _surface: &JObject<'_>) -> Option<Self> {
            None
        }

        #[cfg(test)]
        pub(super) fn detached(width: u32, height: u32) -> Self {
            Self { width, height }
        }

        pub(super) fn size(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        pub(super) fn is_attached(&self) -> bool {
            false
        }

        pub(super) fn set_geometry(&mut self, width: u32, height: u32) -> Result<(), String> {
            self.width = width;
            self.height = height;
            Ok(())
        }

        pub(super) fn present(&self, _framebuffer: &SoftwareFramebuffer) -> Result<(), String> {
            Err("no native window on this build".to_string())
        }
    }
}

use native_window::NativeWindow;

#[derive(Debug)]
enum RenderCommand {
    Snapshot(RenderSnapshot),
    Resize { width: u32, height: u32 },
    Shutdown,
}

struct SurfaceRuntime {
    shared: Arc<Mutex<SharedState>>,
    window: Arc<Mutex<NativeWindow>>,
    sender: mpsc::SyncSender<RenderCommand>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE: OnceLock<Mutex<Option<Arc<SurfaceRuntime>>>> = OnceLock::new();

fn active() -> &'static Mutex<Option<Arc<SurfaceRuntime>>> {
    ACTIVE.get_or_init(|| Mutex::new(None))
}

fn active_runtime() -> Option<Arc<SurfaceRuntime>> {
    active().lock().expect("surface registry lock").clone()
}

/// The renderer has no theme input, so neutral colors resolved from default
/// foreground/background (and the fixed cursor color) are remapped here before
/// the software executor draws them. Palette colors are left untouched.
fn apply_theme(batch: &mut Batch, theme: &TerminalTheme) {
    let default_foreground = resolve_color(Color::DefaultForeground);
    let default_background = resolve_color(Color::DefaultBackground);
    for instance in &mut batch.instances {
        instance.color = if instance.color == default_foreground {
            theme.foreground
        } else if instance.color == default_background {
            theme.background
        } else if instance.color == DEFAULT_CURSOR {
            theme.cursor
        } else {
            instance.color
        };
    }
}

struct FrameResult {
    profile: RenderProfile,
    execute: Duration,
    present: Duration,
    total: Duration,
    presented: bool,
    error: Option<String>,
}

/// One complete frame on the render thread. Kept separate so tests can assert
/// on real framebuffer pixels and measured durations without a window.
fn produce_frame(
    snapshot: &RenderSnapshot,
    shared: &Arc<Mutex<SharedState>>,
    tracker: &mut DamageTracker,
    executor: &mut SoftwareExecutor,
    window: &Mutex<NativeWindow>,
) -> FrameResult {
    let start = Instant::now();
    let (metrics, theme, force_full, active_frame) = {
        let mut state = shared.lock().expect("render state lock");
        let values = (
            state.font.metrics(),
            state.theme,
            state.force_full,
            state.surface.begin_frame().is_ok(),
        );
        state.force_full = false;
        values
    };
    if !active_frame {
        return FrameResult {
            profile: RenderProfile::default(),
            execute: Duration::ZERO,
            present: Duration::ZERO,
            total: start.elapsed(),
            presented: false,
            error: None,
        };
    }
    if force_full {
        for row in 0..snapshot.rows {
            tracker.mark_row(row);
        }
    }

    let frame = render_frame(tracker, snapshot, &metrics);
    let mut batch = frame.batch;
    apply_theme(&mut batch, &theme);

    let execute_start = Instant::now();
    let execute_error = executor
        .execute(&batch)
        .err()
        .map(|error| error.to_string());
    let execute = execute_start.elapsed();

    let present_start = Instant::now();
    let present_result = window
        .lock()
        .expect("window lock")
        .present(executor.framebuffer());
    let present = present_start.elapsed();
    let presented = execute_error.is_none() && present_result.is_ok();

    FrameResult {
        profile: frame.profile,
        execute,
        present,
        total: start.elapsed(),
        presented,
        error: execute_error.or_else(|| present_result.err()),
    }
}

fn render_loop(
    shared: Arc<Mutex<SharedState>>,
    window: Arc<Mutex<NativeWindow>>,
    receiver: mpsc::Receiver<RenderCommand>,
) {
    let mut tracker = DamageTracker::new(1, 1);
    let mut executor: Option<SoftwareExecutor> = None;
    while let Ok(command) = receiver.recv() {
        match command {
            RenderCommand::Shutdown => break,
            RenderCommand::Resize { width, height } => {
                let background = shared.lock().expect("render state lock").theme.background;
                let mut next = SoftwareExecutor::new(width, height);
                next.framebuffer_mut().clear(background);
                executor = Some(next);
                tracker = DamageTracker::new(1, 1);
            }
            RenderCommand::Snapshot(snapshot) => {
                if executor.is_none() {
                    let (width, height) = {
                        let state = shared.lock().expect("render state lock");
                        state.surface.size()
                    };
                    let mut next = SoftwareExecutor::new(width, height);
                    let background = shared.lock().expect("render state lock").theme.background;
                    next.framebuffer_mut().clear(background);
                    executor = Some(next);
                }
                let executor = executor.as_mut().expect("executor initialized");
                let result = produce_frame(&snapshot, &shared, &mut tracker, executor, &window);
                let mut state = shared.lock().expect("render state lock");
                state.stats.last_total = result.total;
                state.stats.last_execute = result.execute;
                state.stats.last_present = result.present;
                state.stats.last_profile = result.profile;
                state.stats.last_sequence = snapshot.sequence;
                state.stats.last_error = result.error;
                if state.surface.state() == SurfaceState::Active {
                    state.stats.frames_rendered += 1;
                    if result.presented {
                        state.stats.frames_presented += 1;
                    }
                } else {
                    state.stats.frames_skipped_inactive += 1;
                }
            }
        }
    }
}

fn spawn_surface(
    width: u32,
    height: u32,
    window: NativeWindow,
) -> Result<SurfaceRuntime, GpuError> {
    let shared = Arc::new(Mutex::new(SharedState::new(width, height)?));
    let window = Arc::new(Mutex::new(window));
    let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
    let thread_shared = Arc::clone(&shared);
    let thread_window = Arc::clone(&window);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let thread = std::thread::Builder::new()
        .name(format!("piuterm-render-{id}"))
        .spawn(move || render_loop(thread_shared, thread_window, receiver))
        .expect("spawn render thread");
    Ok(SurfaceRuntime {
        shared,
        window,
        sender,
        thread: Mutex::new(Some(thread)),
    })
}

fn detach_surface(runtime: Arc<SurfaceRuntime>) -> bool {
    let _ = runtime.sender.send(RenderCommand::Shutdown);
    if let Some(thread) = runtime.thread.lock().expect("thread lock").take() {
        let _ = thread.join();
    }
    true
}

fn record_error(runtime: &SurfaceRuntime, message: String) {
    if let Ok(mut state) = runtime.shared.lock() {
        state.stats.last_error = Some(message);
    }
}

/// Acquires the Android window and starts the render thread. One surface is
/// active at a time, matching the app's single terminal screen.
pub fn create_surface(env: &mut JNIEnv<'_>, surface: &JObject<'_>) -> Result<(), String> {
    let mut registry = active().lock().expect("surface registry lock");
    if registry.is_some() {
        return Err("a render surface is already active".to_string());
    }
    let window = NativeWindow::from_surface(env, surface)
        .ok_or_else(|| "ANativeWindow_fromSurface returned null".to_string())?;
    let (width, height) = window.size();
    let runtime = spawn_surface(width, height, window).map_err(|error| error.to_string())?;
    *registry = Some(Arc::new(runtime));
    Ok(())
}

/// Host-only entry point used by unit tests; no JVM or window is involved.
#[cfg(test)]
fn create_detached_surface(width: u32, height: u32) {
    let mut registry = active().lock().expect("surface registry lock");
    assert!(registry.is_none(), "a surface is already active");
    let runtime = spawn_surface(width, height, NativeWindow::detached(width, height))
        .expect("create detached surface");
    *registry = Some(Arc::new(runtime));
}

pub fn destroy_surface() -> bool {
    let runtime = active().lock().expect("surface registry lock").take();
    runtime.map(detach_surface).unwrap_or(false)
}

pub fn resize_surface(width: u32, height: u32, density: f32) -> bool {
    if width == 0 || height == 0 || !density.is_finite() || density <= 0.0 {
        return false;
    }
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let (columns, rows, session_handle) = {
        let mut state = runtime.shared.lock().expect("render state lock");
        if state
            .surface
            .transition(SurfaceEvent::Configure { width, height })
            .is_err()
            || state.surface.transition(SurfaceEvent::Activate).is_err()
        {
            record_error(&runtime, "invalid resize transition".to_string());
            return false;
        }
        state.font.density = density;
        let grid = state.font.grid(width, height);
        (grid.0, grid.1, state.config.session_handle)
    };
    if let Err(error) = runtime
        .window
        .lock()
        .expect("window lock")
        .set_geometry(width, height)
    {
        record_error(&runtime, error);
        return false;
    }
    if session_handle != 0 {
        let mut sessions = session_manager::sessions()
            .lock()
            .expect("session registry lock");
        if let Some(session) = sessions.get_mut(session_handle) {
            session.resize(columns, rows);
        }
    }
    if runtime
        .sender
        .send(RenderCommand::Resize { width, height })
        .is_err()
    {
        record_error(&runtime, "render thread stopped".to_string());
        return false;
    }
    true
}

pub fn set_render_configuration(json: &str) -> bool {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let Some(session_handle) = value
        .get("sessionHandle")
        .and_then(Value::as_u64)
        .filter(|handle| *handle != 0)
    else {
        return false;
    };
    {
        let sessions = session_manager::sessions()
            .lock()
            .expect("session registry lock");
        if sessions.get(session_handle).is_none() {
            return false;
        }
    }
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let mut state = runtime.shared.lock().expect("render state lock");
    state.config.session_handle = session_handle;
    state.force_full = true;
    true
}

pub fn set_font_configuration(json: &str) -> bool {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let family = json_string(&value, "family").unwrap_or_else(|| "monospace".to_string());
    let Some(size_sp) = json_f32(&value, "sizeSp") else {
        return false;
    };
    if !size_sp.is_finite() || size_sp <= 0.0 || size_sp > 256.0 || family.is_empty() {
        return false;
    }
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let mut state = runtime.shared.lock().expect("render state lock");
    state.font.key = FontKey::new(
        family,
        size_sp as u32,
        FontWeight::Normal,
        FontStyle::Normal,
    );
    state.force_full = true;
    true
}

pub fn set_terminal_theme(json: &str) -> bool {
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let field = |key: &str| value.get(key).and_then(Value::as_i64);
    let (Some(foreground), Some(background), Some(cursor)) =
        (field("foreground"), field("background"), field("cursor"))
    else {
        return false;
    };
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let mut state = runtime.shared.lock().expect("render state lock");
    state.theme = TerminalTheme {
        foreground: argb(foreground),
        background: argb(background),
        cursor: argb(cursor),
    };
    state.force_full = true;
    true
}

pub fn get_backend() -> Option<String> {
    let runtime = active_runtime()?;
    let state = runtime.shared.lock().expect("render state lock");
    Some(format!("{:?}", state.backend).to_lowercase())
}

pub fn get_statistics() -> Option<String> {
    let runtime = active_runtime()?;
    let state = runtime.shared.lock().expect("render state lock");
    let attached = runtime.window.lock().expect("window lock").is_attached();
    Some(state.json(attached))
}

fn enqueue(
    sender: &mpsc::SyncSender<RenderCommand>,
    shared: &Arc<Mutex<SharedState>>,
    snapshot: RenderSnapshot,
) -> bool {
    match sender.try_send(RenderCommand::Snapshot(snapshot)) {
        Ok(()) => true,
        Err(mpsc::TrySendError::Full(_)) => {
            if let Ok(mut state) = shared.lock() {
                state.stats.snapshots_dropped += 1;
            }
            false
        }
        Err(mpsc::TrySendError::Disconnected(_)) => false,
    }
}

/// Pumps the attached session, converts its grid snapshot into a render
/// snapshot and hands it to the render thread. The channel is bounded: a full
/// queue drops this frame rather than blocking the caller.
pub fn request_render() -> bool {
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let (handle, sequence) = {
        let mut state = runtime.shared.lock().expect("render state lock");
        let sequence = state.next_sequence;
        state.next_sequence += 1;
        (state.config.session_handle, sequence)
    };
    if handle == 0 {
        record_error(
            &runtime,
            "no session attached to render surface".to_string(),
        );
        return false;
    }
    let snapshot = {
        let mut sessions = session_manager::sessions()
            .lock()
            .expect("session registry lock");
        let Some(session) = sessions.get_mut(handle) else {
            record_error(
                &runtime,
                "no session attached to render surface".to_string(),
            );
            return false;
        };
        let _ = session.pump();
        from_grid_snapshot(&session.snapshot(), sequence)
    };
    enqueue(&runtime.sender, &runtime.shared, snapshot)
}

/// Maps Android lifecycle strings to the GPU surface state machine. Repeated
/// states are idempotent so duplicate callbacks do not report false errors.
pub fn on_lifecycle_changed(state: &str) -> bool {
    let Some(runtime) = active_runtime() else {
        return false;
    };
    let event = match state {
        "resumed" | "active" | "start" => Some(SurfaceEvent::Activate),
        "paused" | "stopped" | "suspend" | "suspended" => Some(SurfaceEvent::Suspend),
        "destroyed" => Some(SurfaceEvent::Destroy),
        _ => None,
    };
    let Some(event) = event else {
        record_error(&runtime, format!("unknown lifecycle state: {state}"));
        return false;
    };
    let mut surface_state = runtime.shared.lock().expect("render state lock");
    let current = surface_state.surface.state();
    let desired = match event {
        SurfaceEvent::Activate => SurfaceState::Active,
        SurfaceEvent::Suspend => SurfaceState::Suspended,
        SurfaceEvent::Destroy => SurfaceState::Destroyed,
        SurfaceEvent::Configure { .. } => unreachable!("lifecycle never configures"),
    };
    if current == desired {
        return true;
    }
    match surface_state.surface.transition(event) {
        Ok(()) => true,
        Err(error) => {
            surface_state.stats.last_error = Some(error.to_string());
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;
    use std::time::Duration as StdDuration;
    use terminal_render_data::{Cell, Damage as SnapshotDamage, NORMAL_STYLE};

    static TEST_SURFACE: Mutex<()> = Mutex::new(());

    fn current() -> Arc<SurfaceRuntime> {
        active_runtime().expect("active surface")
    }

    fn snapshot(text: &str) -> RenderSnapshot {
        let cells: Vec<Cell> = text
            .chars()
            .chain(std::iter::repeat_n(
                ' ',
                4usize.saturating_sub(text.chars().count()),
            ))
            .take(4)
            .map(|ch| Cell::new(ch, NORMAL_STYLE))
            .collect();
        RenderSnapshot::new(4, 1, cells)
            .with_sequence(1)
            .with_damage(SnapshotDamage::all(1))
    }

    fn wait_for_frame(runtime: &SurfaceRuntime) {
        let deadline = Instant::now() + StdDuration::from_secs(5);
        while Instant::now() < deadline {
            let rendered = runtime.shared.lock().expect("lock").stats.frames_rendered;
            if rendered > 0 {
                return;
            }
            sleep(StdDuration::from_millis(5));
        }
        panic!("render thread produced no frame");
    }

    #[test]
    fn lifecycle_state_machine_rejects_invalid_transitions() {
        let _guard = TEST_SURFACE.lock().expect("test lock");
        create_detached_surface(320, 240);
        let runtime = active()
            .lock()
            .expect("registry")
            .as_ref()
            .unwrap()
            .shared
            .clone();
        {
            let state = runtime.lock().expect("state");
            assert_eq!(state.surface.state(), SurfaceState::Active);
            assert!(state.surface.begin_frame().is_ok());
        }
        assert!(!on_lifecycle_changed("bogus"));
        assert!(on_lifecycle_changed("paused"));
        {
            let state = runtime.lock().expect("state");
            assert_eq!(state.surface.state(), SurfaceState::Suspended);
            assert!(state.surface.begin_frame().is_err());
        }
        assert!(on_lifecycle_changed("paused"));
        assert!(on_lifecycle_changed("resumed"));
        {
            let state = runtime.lock().expect("state");
            assert_eq!(state.surface.state(), SurfaceState::Active);
        }
        assert!(destroy_surface());
    }

    #[test]
    fn render_thread_produces_measured_frames_and_reports_stats() {
        let _guard = TEST_SURFACE.lock().expect("test lock");
        create_detached_surface(320, 240);
        let runtime = current();
        runtime.shared.lock().expect("state").force_full = true;
        assert!(enqueue(&runtime.sender, &runtime.shared, snapshot("AB")));
        wait_for_frame(&runtime);
        let stats: Value = serde_json::from_str(&get_statistics().expect("stats")).expect("json");
        assert_eq!(stats["framesRendered"], 1);
        assert_eq!(stats["lastSequence"], 1);
        assert!(stats["lastTotalUs"].as_u64().unwrap() > 0);
        assert!(stats["lastExecuteUs"].as_u64().unwrap() > 0);
        assert!(stats["lastProfileUs"].as_u64().unwrap() > 0);
        assert_eq!(stats["backend"], "software");
        assert_eq!(stats["nativeWindowAttached"], false);
        assert_eq!(stats["framesPresented"], 0);
        assert!(
            stats["lastError"]
                .as_str()
                .unwrap()
                .contains("no native window")
        );
        assert!(destroy_surface());
    }

    #[test]
    fn produce_frame_draws_real_pixels_with_real_timings() {
        let state = SharedState::new(40, 12).expect("state");
        let state = Arc::new(Mutex::new(state));
        let window = Mutex::new(NativeWindow::detached(40, 12));
        let mut tracker = DamageTracker::new(4, 1);
        let mut executor = SoftwareExecutor::new(40, 12);
        executor
            .framebuffer_mut()
            .clear(TerminalTheme::default().background);
        let result = produce_frame(&snapshot("A"), &state, &mut tracker, &mut executor, &window);
        assert!(result.profile.total >= result.profile.damage);
        assert!(result.total >= result.profile.total);
        assert!(result.execute > Duration::ZERO);
        let buffer = executor.framebuffer();
        let background = TerminalTheme::default().background;
        assert_eq!(buffer.as_rgba().len(), 40 * 12 * 4);
        let painted = (0..40)
            .flat_map(|x| (0..12).map(move |y| (x, y)))
            .filter(|(x, y)| buffer.pixel(*x, *y) != Some(background))
            .count();
        assert!(painted > 0, "glyph pixels must be drawn");
    }

    #[test]
    fn bounded_channel_drops_frames_instead_of_blocking() {
        let state = Arc::new(Mutex::new(SharedState::new(80, 24).expect("state")));
        let (sender, _receiver) = mpsc::sync_channel(1);
        assert!(enqueue(&sender, &state, snapshot("x")));
        assert!(!enqueue(&sender, &state, snapshot("y")));
        assert_eq!(state.lock().expect("state").stats.snapshots_dropped, 1);
    }

    #[test]
    fn resize_reconfigures_surface_and_session_grid() {
        let _guard = TEST_SURFACE.lock().expect("test lock");
        create_detached_surface(100, 50);
        let handle = session_manager::sessions()
            .lock()
            .expect("sessions")
            .create("/bin/sh", "", "", 80, 24)
            .expect("session");
        assert!(set_render_configuration(
            &serde_json::json!({ "sessionHandle": handle, "fontSizeSp": 14.0 }).to_string()
        ));
        assert!(resize_surface(600, 400, 2.0));
        {
            let runtime = current();
            let state = runtime.shared.lock().expect("state");
            assert_eq!(state.surface.size(), (600, 400));
            assert_eq!(state.surface.state(), SurfaceState::Active);
            assert_eq!(state.surface.generation(), 2);
            assert_eq!(state.font.density, 2.0);
            assert_eq!(state.backend, Backend::Software);
        }
        assert!(!resize_surface(0, 400, 2.0));
        assert!(
            session_manager::sessions()
                .lock()
                .expect("sessions")
                .close(handle)
        );
        assert!(destroy_surface());
    }

    #[test]
    fn theme_and_font_configuration_are_validated_and_applied() {
        let _guard = TEST_SURFACE.lock().expect("test lock");
        create_detached_surface(100, 50);
        assert!(!set_terminal_theme("{\"foreground\":1}"));
        assert!(!set_font_configuration("{\"sizeSp\":-1}"));
        assert!(set_font_configuration(
            "{\"family\":\"mono\",\"sizeSp\":16}"
        ));
        assert!(set_terminal_theme(
            &serde_json::json!({
                "foreground": -1,
                "background": -16777216,
                "cursor": -65536
            })
            .to_string()
        ));
        {
            let runtime = current();
            let state = runtime.shared.lock().expect("state");
            assert_eq!(state.font.key.family, "mono");
            assert_eq!(state.font.key.size_px, 16);
            assert_eq!(state.theme.foreground, Rgba::new(255, 255, 255, 255));
            assert_eq!(state.theme.background, Rgba::new(0, 0, 0, 255));
            assert!(state.force_full);
        }
        assert!(destroy_surface());
    }

    #[test]
    fn request_render_drops_without_a_session_but_reports_the_error() {
        let _guard = TEST_SURFACE.lock().expect("test lock");
        create_detached_surface(80, 24);
        assert!(!request_render());
        let runtime = current();
        assert!(
            runtime
                .shared
                .lock()
                .expect("state")
                .stats
                .last_error
                .as_deref()
                .unwrap()
                .contains("no session")
        );
        assert!(destroy_surface());
    }
}
