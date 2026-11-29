//! Opaque handles for traced child processes started at the JNI boundary.
//!
//! A handle owns one child spawned by [`proot_ptrace::Tracee`] at the host
//! shell's post-exec stop, then continued. This is deliberately *not* a
//! migrated guest rootfs shell — no guest ELF image, syscall interception,
//! uid/gid rewrite or chroot is set up here. Of the runtime API only
//! [`proot_runtime::ProotRuntime::reach_exec_stop`] is used; guest load/execute
//! paths are never called from start or stop (on 32-bit ARM those paths return
//! an explicit error, and `start` reports the same unsupported status).
//!
//! Spawn/wait happens once per `start`; callers should not invoke it on a
//! latency-critical UI frame. After `start`, [`ProotRegistry::pump`] services
//! pending ptrace signal/syscall stops without blocking; `stop` resumes and
//! reaps any pending stop while killing the child. There is no PTY or stdout
//! capture, no chained syscall execution and no guest execution semantics here.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, OnceLock};

use proot_ptrace::{Tracee, WaitEvent};
use proot_runtime::ProotRuntime;

/// Shell that runs the supplied command line under ptrace.
const SHELL: &str = if cfg!(target_os = "android") {
    "/system/bin/sh"
} else {
    "/bin/sh"
};

/// Nonblocking liveness probe. [`Tracee::wait`] is blocking, so this is the one
/// wait the registry performs itself; the resulting classification still uses
/// the crate's [`WaitEvent`].
fn try_wait(tracee: &Tracee) -> io::Result<Option<WaitEvent>> {
    let mut status = 0;
    let result = loop {
        // SAFETY: pid is our own child; status is a valid out parameter.
        let result = unsafe { libc::waitpid(tracee.pid(), &mut status, libc::WNOHANG) };
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break result;
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result == 0 {
        return Ok(None);
    }
    if libc::WIFSTOPPED(status) {
        Ok(Some(WaitEvent::Stopped(libc::WSTOPSIG(status))))
    } else if libc::WIFEXITED(status) {
        Ok(Some(WaitEvent::Exited(libc::WEXITSTATUS(status))))
    } else if libc::WIFSIGNALED(status) {
        Ok(Some(WaitEvent::Signaled(libc::WTERMSIG(status))))
    } else {
        Err(io::Error::other("unknown wait status"))
    }
}

/// Kills and reaps a tracee known to be stopped, or kills a running one. An
/// already-reaped event is left alone.
fn reap(tracee: &Tracee, first: Option<WaitEvent>) {
    match first {
        Some(WaitEvent::Stopped(_)) => {
            let _ = tracee.cont(Some(libc::SIGKILL));
        }
        Some(WaitEvent::Exited(_) | WaitEvent::Signaled(_)) => return,
        None => {
            let _ = tracee.kill(libc::SIGKILL);
        }
    }
    for _ in 0..100 {
        match tracee.wait() {
            Ok(WaitEvent::Stopped(_)) => {
                let _ = tracee.cont(None);
            }
            _ => break,
        }
    }
}

struct TracedChild {
    tracee: Tracee,
    /// Pump reaped the terminal wait status, so `stop` has nothing left to reap.
    finished: bool,
}

impl TracedChild {
    fn spawn(program: &str) -> io::Result<Self> {
        let tracee = Tracee::spawn(SHELL, &["-c", program])?;
        // Only reaches the helper's post-exec stop: no guest image is loaded.
        let started = ProotRuntime::new()
            .reach_exec_stop(&tracee)
            .and_then(|()| tracee.cont(None));
        if let Err(error) = started {
            if let Ok(Some(event)) = try_wait(&tracee) {
                reap(&tracee, Some(event));
            }
            return Err(error);
        }
        Ok(Self {
            tracee,
            finished: false,
        })
    }
}

/// One bounded pass of ptrace stop servicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PumpReport {
    /// Ptrace stops observed and continued in this pass.
    pub stops: usize,
    /// Stops forwarded to the child as a real signal.
    pub forwarded_signals: usize,
    /// Normal exit code, present only after a `WaitEvent::Exited`.
    pub exit_code: Option<i32>,
    /// Terminating signal, present only after a `WaitEvent::Signaled`.
    pub signaled: Option<i32>,
}

#[derive(Default)]
pub struct ProotRegistry {
    next_handle: u64,
    children: HashMap<u64, TracedChild>,
}

impl ProotRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts `SHELL -c program` under ptrace and returns its handle. The only
    /// blocking wait here is the post-exec stop.
    pub fn start(&mut self, program: &str) -> io::Result<u64> {
        require_runtime_support()?;
        let child = TracedChild::spawn(program)?;
        let handle = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| io::Error::other("proot handle space exhausted"))?;
        self.next_handle = handle;
        self.children.insert(handle, child);
        Ok(handle)
    }

    /// Services at most `max_stops` pending ptrace stops for `handle` using
    /// nonblocking waits: SIGTRAP (including syscall stops) is continued
    /// silently, other signals are forwarded with `cont(Some(sig))`, and an
    /// exit or signal termination ends the pass. Returns an error for an
    /// unknown handle. This does not read child stdout.
    pub fn pump(&mut self, handle: u64, max_stops: usize) -> io::Result<PumpReport> {
        let Some(child) = self.children.get_mut(&handle) else {
            return Err(io::Error::other("unknown proot handle"));
        };
        let mut report = PumpReport::default();
        if child.finished {
            return Ok(report);
        }
        for _ in 0..max_stops {
            match try_wait(&child.tracee)? {
                None => break,
                Some(WaitEvent::Stopped(signal)) => {
                    report.stops += 1;
                    if signal == libc::SIGTRAP || signal == libc::SIGTRAP | 0x80 {
                        child.tracee.cont(None)?;
                    } else {
                        child.tracee.cont(Some(signal))?;
                        report.forwarded_signals += 1;
                    }
                }
                Some(WaitEvent::Exited(code)) => {
                    report.exit_code = Some(code);
                    child.finished = true;
                    break;
                }
                Some(WaitEvent::Signaled(signal)) => {
                    report.signaled = Some(signal);
                    child.finished = true;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Kills and reaps the traced child. Returns false for an unknown handle
    /// or a child that had already exited before this call.
    pub fn stop(&mut self, handle: u64) -> bool {
        let Some(child) = self.children.remove(&handle) else {
            return false;
        };
        if child.finished {
            return false;
        }
        let event = try_wait(&child.tracee).ok().flatten();
        if matches!(event, Some(WaitEvent::Exited(_) | WaitEvent::Signaled(_))) {
            return false; // already exited; this wait reaped it
        }
        reap(&child.tracee, event);
        true
    }
}

/// Surfaces the runtime's explicit unsupported error on 32-bit ARM instead of
/// reporting a fabricated successful start.
#[cfg(target_arch = "arm")]
fn require_runtime_support() -> io::Result<()> {
    Err(io::Error::other("unsupported on 32-bit ARM"))
}

#[cfg(not(target_arch = "arm"))]
fn require_runtime_support() -> io::Result<()> {
    Ok(())
}

static REGISTRY: OnceLock<Mutex<ProotRegistry>> = OnceLock::new();

pub fn registry() -> &'static Mutex<ProotRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(ProotRegistry::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::MutexGuard;
    use std::time::Duration;

    /// Pumps until the child terminates, with a bounded wall-clock fallback so
    /// a broken ptrace path cannot hang the test binary.
    fn pump_to_exit(registry: &mut ProotRegistry, handle: u64) -> PumpReport {
        for _ in 0..500 {
            let report = registry.pump(handle, 64).expect("pump");
            if report.exit_code.is_some() || report.signaled.is_some() {
                return report;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("child did not terminate within the pump budget");
    }

    fn test_lock() -> MutexGuard<'static, ()> {
        // ptrace stop accounting is process-global; parallel tests steal each
        // other's stops, so every traced test here holds this lock.
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    #[test]
    fn traced_child_is_started_and_reaped() {
        let _guard = test_lock();
        let mut registry = ProotRegistry::new();
        let handle = registry.start("exec /bin/sleep 30").expect("start");
        assert!(handle > 0);
        let pid = registry.children.get(&handle).expect("child").tracee.pid();
        assert!(registry.stop(handle), "child was running");
        let mut status = 0;
        // SAFETY: pid was our child; after stop, no wait status may remain.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert!(!registry.stop(handle), "handle is consumed by stop");
    }

    #[test]
    fn bad_handle_reports_not_running() {
        let _guard = test_lock();
        let mut registry = ProotRegistry::new();
        assert!(!registry.stop(999));
    }

    #[test]
    fn pump_drives_traced_child_to_exit() {
        let _guard = test_lock();
        let mut registry = ProotRegistry::new();
        let handle = registry.start("exit 7").expect("start");
        let report = pump_to_exit(&mut registry, handle);
        assert_eq!(report.exit_code, Some(7));
        assert_eq!(report.signaled, None);
    }

    #[test]
    fn pump_unknown_handle_errors() {
        let _guard = test_lock();
        let mut registry = ProotRegistry::new();
        assert!(registry.pump(999, 8).is_err());
        assert!(registry.pump(999, 0).is_err());
    }

    #[test]
    fn stop_after_pumped_exit_is_safe() {
        let _guard = test_lock();
        let mut registry = ProotRegistry::new();
        let handle = registry.start("exit 3").expect("start");
        assert_eq!(pump_to_exit(&mut registry, handle).exit_code, Some(3));
        assert!(!registry.stop(handle), "child was already reaped by pump");
        assert!(!registry.stop(handle), "handle is consumed by stop");
    }
}
