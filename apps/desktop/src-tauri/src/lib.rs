//! ROOTTRACE desktop shell.
//!
//! The Tauri window loads the pre-built local web UI and starts the bundled
//! Node server as a child process. The server owns all analysis and storage;
//! the shell only supervises its lifetime.

use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;

use tauri::Manager;

struct ServerProcess(Mutex<Option<Child>>);

fn app_root(app: &tauri::AppHandle) -> PathBuf {
    let resource = app.path().resource_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()));

    if let Some(dir) = resource {
        if dir.join("server").join("index.mjs").exists() {
            return dir;
        }
    }
    if let Some(dir) = exe_dir {
        if dir.join("server").join("index.mjs").exists() {
            return dir;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(ServerProcess(Mutex::new(None)))
        .setup(|app| {
            let handle = app.handle().clone();
            let root = app_root(&handle);
            let node = if cfg!(windows) {
                root.join("runtime").join("node.exe")
            } else {
                root.join("runtime").join("node")
            };
            let data_dir = handle
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| root.join("data"));
            let _ = std::fs::create_dir_all(&data_dir);

            if node.exists() && root.join("server").join("index.mjs").exists() {
                if let Ok(child) = Command::new(&node)
                    .arg(root.join("server").join("index.mjs"))
                    .arg("--port")
                    .arg("4319")
                    .env("ROOTTRACE_HOME", &data_dir)
                    .current_dir(&root)
                    .spawn()
                {
                    if let Some(state) = handle.try_state::<ServerProcess>() {
                        if let Ok(mut guard) = state.0.lock() {
                            *guard = Some(child);
                        }
                    }
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building ROOTTRACE");

    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<ServerProcess>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Some(mut child) = guard.take() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            }
        }
    });
}
