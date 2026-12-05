use crate::error::{Result, RtError};
use crate::model::{RunSession, SessionStatus};
use crate::util::{has_shell_meta, now_rfc3339, split_command};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub type ChunkFn = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct RunRequest<'a> {
    pub project_id: &'a str,
    pub root: &'a Path,
    pub command: &'a str,
    pub timeout_secs: u64,
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_chunk: Option<ChunkFn>,
    pub use_docker: bool,
    pub docker_image: &'a str,
    pub docker_network: bool,
    pub allow_host: bool,
    pub allow_shell: bool,
}

pub fn command_block_reason(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    let blocked = [
        "format c:",
        "format d:",
        "diskpart",
        "bcdedit",
        "shutdown /s",
        "shutdown -s",
        "shutdown /r",
        "rm -rf /",
        "rm -rf /*",
        "del /s /q c:",
        "rd /s /q c:",
        "reg delete hklm",
        "cipher /w",
        "takeown /f c:",
        "vssadmin delete shadows",
        "wevtutil cl",
        "netsh advfirewall set",
        "> /dev/sda",
        "mkfs.",
        "dd if=",
    ];
    for b in blocked {
        if lower.contains(b) {
            return Some(format!("command contains a blocked destructive pattern: `{b}`"));
        }
    }
    None
}

pub fn docker_available() -> bool {
    Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run_profile(req: RunRequest<'_>) -> Result<RunSession> {
    let started_at = now_rfc3339();
    let started = Instant::now();
    let id = uuid::Uuid::new_v4().to_string();
    let mut notes: Vec<String> = Vec::new();

    if req.command.trim().is_empty() {
        return Err(RtError::InvalidInput("execution command is empty".into()));
    }
    if let Some(reason) = command_block_reason(req.command) {
        return Err(RtError::Security(reason));
    }
    if !req.allow_shell && has_shell_meta(req.command) {
        return Err(RtError::Security(
            "the command contains shell operators (|, &, ;, >, <, $, backticks). ROOTTRACE refuses to invoke a shell implicitly. Use a single command or explicitly enable shell mode in project settings."
                .into(),
        ));
    }

    let isolation = if req.use_docker {
        if !docker_available() {
            return Err(RtError::ToolUnavailable(
                "Docker was requested but is not available. Install Docker Desktop or disable the Docker option; ROOTTRACE will not silently fall back to an unrestricted host process."
                    .into(),
            ));
        }
        if !req.docker_network {
            notes.push("Docker network disabled (--network none).".into());
        } else {
            notes.push("Docker network explicitly enabled by the user.".into());
        }
        format!(
            "Docker container ({}) with {} network",
            req.docker_image,
            if req.docker_network { "enabled" } else { "disabled" }
        )
    } else {
        if !req.allow_host {
            return Err(RtError::Security(
                "host execution is disabled. Enable explicit host execution approval in Settings/Project settings, or use Docker."
                    .into(),
            ));
        }
        notes.push("Host process execution: NOT isolated. Resource limits are limited to a timeout; filesystem and network are not sandboxed.".into());
        "host process (not sandboxed)".into()
    };

    let program: String;
    let args: Vec<String>;
    if req.use_docker {
        program = "docker".into();
        let mut a = vec!["run".to_string(), "--rm".into()];
        if !req.docker_network {
            a.push("--network".into());
            a.push("none".into());
        }
        a.push("--memory".into());
        a.push("512m".into());
        a.push("--cpus".into());
        a.push("1".into());
        a.push("-v".into());
        a.push(format!("{}:/workspace", req.root.display()));
        a.push("-w".into());
        a.push("/workspace".into());
        a.push(req.docker_image.to_string());
        a.push("sh".into());
        a.push("-lc".into());
        let _ = split_command(req.command);
        a.push(req.command.to_string());
        args = a;
    } else {
        let mut parts = split_command(req.command);
        if parts.is_empty() {
            return Err(RtError::InvalidInput("could not parse command".into()));
        }
        let raw_program = parts.remove(0);
        args = parts;
        let lower = raw_program.to_ascii_lowercase();
        let needs_cmd = cfg!(windows)
            && (lower.ends_with(".cmd")
                || lower.ends_with(".bat")
                || matches!(
                    lower.as_str(),
                    "npm" | "npx" | "pnpm" | "yarn" | "tsc" | "eslint" | "vitest" | "jest"
                        | "vite" | "next" | "node-gyp"
                ));
        if needs_cmd {
            let mut wrapped = vec!["/C".to_string(), raw_program];
            wrapped.extend(args);
            program = "cmd".into();
            args = wrapped;
            notes.push("Windows command shim invoked through cmd.exe /C (no user shell expansion beyond the shim).".into());
        } else {
            program = raw_program;
        }
    }

    let root = req
        .root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath("execution directory does not exist".into()))?;
    if !root.is_dir() {
        return Err(RtError::InvalidPath("execution root is not a directory".into()));
    }

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(&root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("ROOTTRACE", "1")
        .env("CI", "1");

    if !req.docker_network {
        // Best-effort environment hint; real network isolation is only claimed
        // for Docker --network none.
        cmd.env("NO_PROXY", "*");
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(RunSession {
                id,
                project_id: req.project_id.to_string(),
                command: req.command.to_string(),
                status: SessionStatus::Error,
                exit_code: None,
                duration_ms: started.elapsed().as_millis() as u64,
                stdout: String::new(),
                stderr: format!("failed to start process: {e}"),
                started_at,
                ended_at: Some(now_rfc3339()),
                timed_out: false,
                cancelled: false,
                isolation,
                notes,
            });
        }
    };

    let stdout_buf = Arc::new(Mutex::new(String::new()));
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let mut readers = Vec::new();
    if let Some(out) = child.stdout.take() {
        readers.push(spawn_reader(
            out,
            "stdout",
            stdout_buf.clone(),
            req.on_chunk.clone(),
        ));
    }
    if let Some(err) = child.stderr.take() {
        readers.push(spawn_reader(
            err,
            "stderr",
            stderr_buf.clone(),
            req.on_chunk.clone(),
        ));
    }

    let deadline = started + Duration::from_secs(req.timeout_secs.max(1));
    let mut timed_out = false;
    let mut cancelled = false;
    let exit_status;
    loop {
        if req
            .cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            cancelled = true;
            let _ = child.kill();
            exit_status = child.wait().ok();
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {}
            Err(e) => {
                notes.push(format!("process wait error: {e}"));
                let _ = child.kill();
                exit_status = child.wait().ok();
                break;
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            exit_status = child.wait().ok();
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    for r in readers {
        let _ = r.join();
    }

    let stdout = stdout_buf.lock().map(|s| s.clone()).unwrap_or_default();
    let stderr = stderr_buf.lock().map(|s| s.clone()).unwrap_or_default();
    let exit_code = exit_status.and_then(|s| s.code());
    let status = if timed_out {
        SessionStatus::TimedOut
    } else if cancelled {
        SessionStatus::Cancelled
    } else if exit_status.map(|s| s.success()).unwrap_or(false) {
        SessionStatus::Passed
    } else {
        SessionStatus::Failed
    };
    if timed_out {
        notes.push(format!(
            "Process exceeded the {} second timeout and was terminated.",
            req.timeout_secs
        ));
    }
    if cancelled {
        notes.push("Process was cancelled by the user and terminated.".into());
    }
    if stdout.len() >= 2_000_000 || stderr.len() >= 2_000_000 {
        notes.push("Output was capped at 2 MB per stream.".into());
    }

    Ok(RunSession {
        id,
        project_id: req.project_id.to_string(),
        command: req.command.to_string(),
        status,
        exit_code,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout,
        stderr,
        started_at,
        ended_at: Some(now_rfc3339()),
        timed_out,
        cancelled,
        isolation,
        notes,
    })
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    stream: &'static str,
    buf: Arc<Mutex<String>>,
    on_chunk: Option<ChunkFn>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&chunk[..n]).to_string();
                    if let Ok(mut s) = buf.lock() {
                        let remaining = 2_000_000usize.saturating_sub(s.len());
                        if remaining > 0 {
                            s.push_str(&text.chars().take(remaining).collect::<String>());
                        }
                    }
                    if let Some(cb) = &on_chunk {
                        cb(stream, &text);
                    }
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn blocks_destructive_commands() {
        assert!(command_block_reason("rm -rf /").is_some());
        assert!(command_block_reason("npm test").is_none());
    }

    #[test]
    fn rejects_shell_operators_by_default() {
        let req = RunRequest {
            project_id: "p",
            root: &PathBuf::from("."),
            command: "echo hi && echo bye",
            timeout_secs: 2,
            cancel: None,
            on_chunk: None,
            use_docker: false,
            docker_image: "",
            docker_network: false,
            allow_host: true,
            allow_shell: false,
        };
        assert!(run_profile(req).is_err());
    }
}
