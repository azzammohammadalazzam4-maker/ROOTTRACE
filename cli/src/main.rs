//! ROOTTRACE command-line entry point.
//!
//! The analysis core lives in `core/` and is compiled to WebAssembly
//! (`wasm32-wasip1`, feature `portable`). The CLI surface — argument parsing,
//! storage, reporting and repair orchestration — is implemented once in
//! `bin/roottrace.mjs` so that identical behaviour is available from the
//! flash-drive build, `npx roottrace`, and this native binary.
//!
//! Rather than maintaining a second, divergent implementation of every
//! subcommand, this binary is a thin launcher: it locates a Node.js runtime
//! (the bundled `runtime/node.exe` in portable mode, otherwise `node` from
//! `PATH`), hands the process over to `bin/roottrace.mjs`, and forwards the
//! exit code. No argument rewriting happens here, so `roottrace diagnose --json`
//! behaves identically whichever entry point is used.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

/// Candidate location for the bundled Node runtime, relative to a root.
fn bundled_runtime(root: &Path) -> PathBuf {
    if cfg!(windows) {
        root.join("runtime").join("node.exe")
    } else {
        root.join("runtime").join("node")
    }
}

/// Walk up from the executable looking for the project root, i.e. the first
/// directory that contains both `bin/roottrace.mjs` and `package.json`.
fn find_root() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(exe) = env::current_exe() {
        let mut dir = exe.parent().map(Path::to_path_buf);
        while let Some(current) = dir {
            candidates.push(current.clone());
            dir = current.parent().map(Path::to_path_buf);
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd);
    }

    candidates.into_iter().find(|dir| {
        dir.join("bin").join("roottrace.mjs").is_file() && dir.join("package.json").is_file()
    })
}

fn main() {
    let root = match find_root() {
        Some(root) => root,
        None => {
            eprintln!("roottrace: could not locate the ROOTTRACE installation.");
            eprintln!("Run this binary from inside the ROOTTRACE folder, or use roottrace.cmd.");
            exit(2);
        }
    };

    let script = root.join("bin").join("roottrace.mjs");
    let bundled = bundled_runtime(&root);

    let mut command = if bundled.is_file() {
        Command::new(&bundled)
    } else {
        // Fall back to a Node.js on PATH. The server refuses to start on
        // anything older than 22.5 because `node:sqlite` is required, so the
        // `--disable-warning` flag below is always supported (Node 21.3+).
        Command::new(if cfg!(windows) { "node.exe" } else { "node" })
    };

    // `node:sqlite` and `node:wasi` both print an ExperimentalWarning banner on
    // every launch. They are the only supported way to reach SQLite and WASI
    // without native addons, so the banner is noise for anyone running the CLI.
    // Only that one warning class is muted; deprecations and resource-leak
    // warnings still surface.
    command
        .arg("--disable-warning=ExperimentalWarning")
        .arg(&script)
        .args(env::args().skip(1));

    // Portable installs keep their database and artifacts beside the binaries.
    if bundled.is_file() {
        command.env("ROOTTRACE_HOME", root.join("data"));
    }

    match command.status() {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("roottrace: failed to start the analysis runtime: {error}");
            eprintln!("Install Node.js 22.5 or newer, or restore runtime/node.exe.");
            exit(127);
        }
    }
}
