//! ROOTTRACE core: local-first software diagnostics.
//!
//! Every engine in this crate operates on real filesystem data. Source text is
//! treated as untrusted data, never as instructions. Nothing is uploaded.
//!
//! The `native` feature adds SQLite persistence, process execution and local
//! HTTP support. With `--no-default-features --features portable` the pure
//! analysis engines compile to WASI, which lets the desktop shell use the same
//! Rust scanners without an unsigned native executable.

pub mod analysis;
pub mod error;
pub mod graph;
pub mod history;
pub mod lang;
pub mod logs;
pub mod model;
pub mod parser;
pub mod rcca;
pub mod repair;
pub mod scanner;
pub mod tracing;
pub mod util;

#[cfg(feature = "native")]
pub mod local_ai;
#[cfg(feature = "native")]
pub mod reports;
#[cfg(feature = "native")]
pub mod runtime;
#[cfg(feature = "native")]
pub mod security;
#[cfg(feature = "native")]
pub mod storage;
#[cfg(feature = "native")]
pub mod verify;

pub use error::{Result, RtError};
pub use model::*;

/// Product version, surfaced by the CLI and the desktop About panel.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PRODUCT: &str = "ROOTTRACE";
