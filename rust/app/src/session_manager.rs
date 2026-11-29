//! Rust-owned terminal sessions: one PTY + one grid per session. Kotlin holds
//! only opaque handles and drives output reads, so no JNI call blocks the UI.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, OnceLock};

use terminal_engine::grid::TerminalGrid;
use terminal_pty::Pty;

pub struct Session {
    pty: Pty,
    grid: TerminalGrid,
    name: String,
    shell: String,
    command: Option<String>,
    cwd: Option<String>,
    child_pid: Option<libc::pid_t>,
    exit_code: Option<i32>,
    columns: usize,
    rows: usize,
    state: &'static str,
}

/// POSIX single-quote so a path cannot break out of the generated shell line.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// The `-c` script for a requested command/cwd; `None` keeps the plain
/// interactive shell. With a cwd but no command the shell is re-executed in
/// that directory, so the session stays interactive.
fn session_script(shell: &str, command: &str, cwd: &str) -> Option<String> {
    if cwd.is_empty() {
        return if command.is_empty() {
            None
        } else {
            Some(command.to_string())
        };
    }
    let cd = format!("cd -- {}", shell_quote(cwd));
    if command.is_empty() {
        Some(format!("{cd} && exec {}", shell_quote(shell)))
    } else {
        Some(format!("{cd} && {command}"))
    }
}

impl Session {
    pub fn new(
        name: &str,
        shell: &str,
        command: &str,
        cwd: &str,
        columns: usize,
        rows: usize,
    ) -> io::Result<Self> {
        let mut pty = Pty::open(columns as u16, rows as u16)?;
        pty.set_nonblocking(true)?;
        let script = session_script(shell, command, cwd);
        let args: Vec<&str> = match script.as_deref() {
            Some(script) => vec!["-c", script],
            None => Vec::new(),
        };
        let child_pid = pty.spawn(shell, &args)?;
        Ok(Self {
            pty,
            grid: TerminalGrid::new(columns, rows),
            name: name.to_string(),
            shell: shell.to_string(),
            command: if command.is_empty() {
                None
            } else {
                Some(command.to_string())
            },
            cwd: if cwd.is_empty() {
                None
            } else {
                Some(cwd.to_string())
            },
            child_pid: Some(child_pid),
            exit_code: None,
            columns,
            rows,
            state: "running",
        })
    }

    /// Peeks at the child's status without reaping it; `Pty` still owns reaping.
    fn peek_exit_code(&self) -> Option<i32> {
        let pid = self.child_pid?;
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid writes one siginfo_t and WNOWAIT leaves the child for
        // Pty to reap; the accessors read the resulting SIGCHLD union fields.
        let (child, code, status) = unsafe {
            if libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) != 0
            {
                return None;
            }
            (info.si_pid(), info.si_code, info.si_status())
        };
        if child == 0 {
            return None;
        }
        Some(if code == libc::CLD_EXITED {
            status
        } else {
            128 + status
        })
    }

    fn mark_exited(&mut self) {
        self.state = "exited";
        if self.exit_code.is_none() {
            self.exit_code = self.peek_exit_code();
        }
    }

    pub fn write_input(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.pty.write_all(bytes)
    }

    /// Drains everything currently available, feeding it into the terminal grid.
    pub fn pump(&mut self) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let available = match self.pty.try_read(&mut buffer) {
                Ok(value) => value,
                // On Linux a PTY master reports EIO once the last slave fd is
                // closed; treat it the same as EOF (0) for portability.
                Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                    self.mark_exited();
                    break;
                }
                Err(error) => return Err(error),
            };
            match available {
                Some(0) => {
                    self.mark_exited();
                    break;
                }
                Some(count) => {
                    output.extend_from_slice(&buffer[..count]);
                    self.grid.append(&buffer[..count]);
                }
                None => break,
            }
        }
        Ok(output)
    }

    pub fn resize(&mut self, columns: usize, rows: usize) -> bool {
        if columns == 0 || rows == 0 {
            return false;
        }
        if self.pty.resize(columns as u16, rows as u16).is_err() {
            return false;
        }
        self.grid.resize(columns, rows);
        true
    }

    pub fn state(&self) -> &'static str {
        self.state
    }

    pub fn snapshot(&self) -> terminal_engine::grid::Snapshot {
        self.grid.snapshot()
    }

    /// Scrolled-off rows, oldest first, with trailing blanks trimmed.
    pub fn scrollback(&self) -> Vec<String> {
        self.grid
            .scrollback_lines()
            .iter()
            .map(|row| row.iter().collect::<String>().trim_end().to_string())
            .collect()
    }

    /// Newest scrollback rows fitting in [cap] bytes, oldest first, plus the
    /// number of older rows skipped. Keeps snapshot polling off a full copy of
    /// a large transcript.
    pub fn scrollback_bounded(&self, cap: usize) -> (Vec<String>, usize) {
        let lines = self.grid.scrollback_lines();
        let mut bytes = 0usize;
        let mut start = lines.len();
        for (index, row) in lines.iter().enumerate().rev() {
            let row_bytes: usize = row.iter().map(|ch| ch.len_utf8()).sum();
            if bytes.saturating_add(row_bytes + 1) > cap {
                break;
            }
            bytes += row_bytes + 1;
            start = index;
        }
        (
            lines[start..]
                .iter()
                .map(|row| row.iter().collect::<String>().trim_end().to_string())
                .collect(),
            start,
        )
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    pub fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }
}

#[derive(Default)]
pub struct SessionRegistry {
    next_handle: u64,
    sessions: HashMap<u64, Session>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(
        &mut self,
        shell: &str,
        command: &str,
        cwd: &str,
        columns: usize,
        rows: usize,
    ) -> io::Result<u64> {
        self.create_named(shell, shell, command, cwd, columns, rows)
    }

    pub fn create_named(
        &mut self,
        name: &str,
        shell: &str,
        command: &str,
        cwd: &str,
        columns: usize,
        rows: usize,
    ) -> io::Result<u64> {
        let session = Session::new(name, shell, command, cwd, columns, rows)?;
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .ok_or_else(|| io::Error::other("session handle space exhausted"))?;
        let handle = self.next_handle;
        self.sessions.insert(handle, session);
        Ok(handle)
    }

    pub fn get_mut(&mut self, handle: u64) -> Option<&mut Session> {
        self.sessions.get_mut(&handle)
    }

    pub fn get(&self, handle: u64) -> Option<&Session> {
        self.sessions.get(&handle)
    }

    pub fn close(&mut self, handle: u64) -> bool {
        self.sessions.remove(&handle).is_some()
    }

    /// Stable metadata for persistence; live PTY state is not serializable.
    pub fn export_json(&self) -> String {
        let entries: Vec<serde_json::Value> = self
            .sessions
            .values()
            .map(|session| {
                serde_json::json!({
                    "name": session.name,
                    "shell": session.shell,
                    "command": session.command,
                    "cwd": session.cwd,
                    "columns": session.columns,
                    "rows": session.rows,
                })
            })
            .collect();
        serde_json::Value::Array(entries).to_string()
    }

    /// Recreates sessions from exported metadata; returns how many started.
    pub fn import_json(&mut self, text: &str) -> usize {
        let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(text) else {
            return 0;
        };
        let mut started = 0;
        for entry in entries {
            let Some(name) = entry.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(shell) = entry.get("shell").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(columns) = entry.get("columns").and_then(|v| v.as_u64()) else {
                continue;
            };
            let Some(rows) = entry.get("rows").and_then(|v| v.as_u64()) else {
                continue;
            };
            let command = entry.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let cwd = entry.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
            if self
                .create_named(name, shell, command, cwd, columns as usize, rows as usize)
                .is_ok()
            {
                started += 1;
            }
        }
        started
    }
}

static SESSIONS: OnceLock<Mutex<SessionRegistry>> = OnceLock::new();

pub fn sessions() -> &'static Mutex<SessionRegistry> {
    SESSIONS.get_or_init(|| Mutex::new(SessionRegistry::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn pump_until(handle: u64, needle: &str) -> Vec<u8> {
        let mut registry = sessions().lock().expect("lock");
        let session = registry.get_mut(handle).expect("session");
        pump_until_session(session, needle)
    }

    fn pump_until_session(session: &mut Session, needle: &str) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut output = Vec::new();
        while Instant::now() < deadline {
            output.extend(session.pump().expect("pump"));
            if String::from_utf8_lossy(&output).contains(needle) {
                return output;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        output
    }

    #[test]
    fn shell_output_and_input_flow_through_a_session() {
        let handle = sessions()
            .lock()
            .expect("lock")
            .create("/bin/sh", "", "", 80, 24)
            .expect("create");
        {
            let mut registry = sessions().lock().expect("lock");
            registry
                .get_mut(handle)
                .expect("session")
                .write_input(b"printf hi-piuterm\n")
                .expect("write");
        }
        let output = pump_until(handle, "hi-piuterm");
        assert!(
            String::from_utf8_lossy(&output).contains("hi-piuterm"),
            "output: {output:?}"
        );
        let mut registry = sessions().lock().expect("lock");
        let session = registry.get_mut(handle).expect("session");
        assert!(session.snapshot().screen.contains("hi-piuterm"));
        assert!(session.resize(132, 43));
        assert!(session.snapshot().cursor_row < 43);
        assert!(session.snapshot().screen.contains("hi-piuterm"));
        assert!(registry.close(handle));
    }

    #[test]
    fn sessions_roundtrip_through_json() {
        let mut registry = SessionRegistry::new();
        let handle = registry
            .create_named("main", "/bin/sh", "pwd", "/tmp", 80, 24)
            .expect("create");
        let json = registry.export_json();
        assert!(json.contains("\"name\":\"main\""));
        assert!(json.contains("\"command\":\"pwd\""));
        assert!(json.contains("\"cwd\":\"/tmp\""));
        assert!(registry.close(handle));
        assert_eq!(registry.import_json(&json), 1);
        assert!(registry.export_json().contains("\"shell\":\"/bin/sh\""));
        let _ = registry.close(1);
    }

    #[test]
    fn command_runs_in_the_requested_cwd() {
        let dir = std::env::temp_dir().join("piuterm-session-command-cwd");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cwd = dir.to_str().expect("utf8 path");
        let mut session = Session::new("test", "/bin/sh", "pwd", cwd, 80, 24).expect("session");
        let output = pump_until_session(&mut session, cwd);
        assert!(
            String::from_utf8_lossy(&output).contains(cwd),
            "output: {output:?}"
        );
        assert_eq!(session.cwd(), Some(cwd));
        std::fs::remove_dir(dir).expect("rmdir");
    }

    #[test]
    fn scrollback_and_exit_status_are_real_session_state() {
        let mut session = Session::new(
            "test",
            "/bin/sh",
            "printf 'one\\r\\ntwo\\r\\nthree'; exit 7",
            "",
            10,
            2,
        )
        .expect("session");
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.state() != "exited" && Instant::now() < deadline {
            session.pump().expect("pump");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(session.state(), "exited");
        assert_eq!(session.exit_code(), Some(7));
        assert_eq!(session.cwd(), None);
        assert_eq!(session.scrollback(), vec!["one"]);
        assert!(session.snapshot().screen.contains("three"));
    }

    #[test]
    fn bounded_scrollback_keeps_the_newest_rows() {
        let mut session = Session::new(
            "test",
            "/bin/sh",
            "printf 'aaaa\\r\\nbbbb\\r\\ncccc\\r\\ndddd'",
            "",
            6,
            2,
        )
        .expect("session");
        let deadline = Instant::now() + Duration::from_secs(5);
        while session.state() != "exited" && Instant::now() < deadline {
            session.pump().expect("pump");
            std::thread::sleep(Duration::from_millis(10));
        }
        let all = session.scrollback();
        assert_eq!(all, vec!["aaaa", "bbbb"]);
        let (rows, skipped) = session.scrollback_bounded(11);
        assert_eq!(rows, vec!["bbbb"]);
        assert_eq!(skipped + rows.len(), all.len());
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn missing_handle_is_reported() {
        let mut registry = SessionRegistry::new();
        assert!(registry.get_mut(999).is_none());
        assert!(!registry.close(999));
    }
}
