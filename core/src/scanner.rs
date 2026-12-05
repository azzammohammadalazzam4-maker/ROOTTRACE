use crate::analysis;
use crate::error::{Result, RtError};
use crate::graph;
use crate::history;
use crate::lang::{self, ManifestInfo, ProjectMetadata};
use crate::model::*;
use crate::parser;
#[cfg(feature = "native")]
use crate::rcca;
#[cfg(feature = "native")]
use crate::storage::Storage;
use crate::util::{
    is_binary, is_config_name, is_manifest_name, is_secret_filename, is_source_extension,
    is_test_path, normalize_rel, now_rfc3339, sha256_hex,
};
use ignore::WalkBuilder;
#[cfg(feature = "native")]
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub type ProgressFn = Arc<dyn Fn(ScanProgress) + Send + Sync>;

#[derive(Clone)]
struct WalkItem {
    abs: PathBuf,
    rel: String,
    size: u64,
    mtime_ms: i64,
    name: String,
    ext: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ContentFile {
    pub path: String,
    pub content: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_secret: bool,
}

pub struct ScanArtifacts {
    pub files: Vec<FileEntry>,
    pub facts: HashMap<String, FileFacts>,
    pub meta: ProjectMetadata,
    pub stats: ScanStats,
}

const DEFAULT_EXCLUDES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
    "coverage",
    ".nyc_output",
    "bin",
    "obj",
    ".gradle",
    ".turbo",
    ".cache",
    "vendor",
];

const ASSET_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "avif", "svg", "mp3", "mp4", "wav",
    "ogg", "webm", "mov", "avi", "woff", "woff2", "ttf", "otf", "eot", "zip", "7z", "rar",
    "gz", "tar", "bz2", "xz", "exe", "dll", "so", "dylib", "a", "lib", "class", "jar", "wasm",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "db", "sqlite", "sqlite3", "bin",
    "dat", "pak", "node", "o", "obj", "pdb",
];

const LOCKFILES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile.lock",
    "go.sum",
    "composer.lock",
];

fn should_exclude(rel: &str, excludes: &[String]) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    for ex in excludes {
        let ex = ex.trim().trim_matches('/');
        if ex.is_empty() {
            continue;
        }
        if ex.contains('*') {
            let name = parts.last().copied().unwrap_or("");
            if glob_like(ex, name) || glob_like(ex, rel) {
                return true;
            }
            continue;
        }
        if ex.contains('/') {
            if rel == ex || rel.starts_with(&format!("{ex}/")) {
                return true;
            }
            continue;
        }
        if parts.iter().any(|p| p.eq_ignore_ascii_case(ex)) {
            return true;
        }
    }
    false
}

fn glob_like(pattern: &str, value: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

fn classify(name: &str, ext: &str, rel: &str, language: &str) -> FileKind {
    if is_secret_filename(name) {
        return FileKind::Secret;
    }
    if is_test_path(rel) && lang::is_code_language(language) {
        return FileKind::Test;
    }
    if is_manifest_name(name) {
        return FileKind::Manifest;
    }
    if is_config_name(name) {
        return FileKind::Config;
    }
    if lang::is_code_language(language) {
        return FileKind::Source;
    }
    if matches!(ext, "md" | "markdown" | "txt" | "rst" | "adoc" | "html" | "htm") {
        return FileKind::Documentation;
    }
    if ASSET_EXTS.contains(&ext) {
        return FileKind::Asset;
    }
    FileKind::Unknown
}

fn is_lockfile(name: &str) -> bool {
    LOCKFILES.contains(&name)
}

pub fn scan_files(
    root: &Path,
    project_id: &str,
    options: &ScanOptions,
    existing: &HashMap<String, FileFacts>,
    progress: Option<ProgressFn>,
) -> Result<ScanArtifacts> {
    let root = root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath(format!("project directory not found: {}", root.display())))?;
    if !root.is_dir() {
        return Err(RtError::InvalidPath(format!(
            "not a directory: {}",
            root.display()
        )));
    }
    let started = Instant::now();
    let mut stats = ScanStats::default();
    let mut warnings: Vec<String> = Vec::new();

    let mut excludes: Vec<String> = DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect();
    for e in &options.extra_exclusions {
        let e = e.trim();
        if !e.is_empty() {
            excludes.push(e.to_string());
        }
    }
    excludes.sort();
    excludes.dedup();
    let excludes_arc = Arc::new(excludes);
    let root_arc = Arc::new(root.clone());

    let mut builder = WalkBuilder::new(&root);
    builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .require_git(false)
        .parents(true)
        .ignore(true)
        .threads(1)
        .add_custom_ignore_filename(".roottraceignore");
    builder.filter_entry({
        let excludes = excludes_arc.clone();
        let root = root_arc.clone();
        move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(root.as_path())
                .map(normalize_rel)
                .unwrap_or_else(|_| normalize_rel(path));
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && should_exclude(&rel, &excludes)
            {
                return false;
            }
            if should_exclude(&rel, &excludes) {
                return false;
            }
            true
        }
    });

    let mut items: Vec<WalkItem> = Vec::new();
    for result in builder.build() {
        match result {
            Ok(entry) => {
                if entry.depth() == 0 {
                    continue;
                }
                let ft = match entry.file_type() {
                    Some(t) => t,
                    None => continue,
                };
                if !ft.is_file() {
                    continue;
                }
                let path = entry.path();
                let rel = path
                    .strip_prefix(&root)
                    .map(normalize_rel)
                    .unwrap_or_else(|_| normalize_rel(path));
                if rel.is_empty() || should_exclude(&rel, &excludes_arc) {
                    stats.files_excluded += 1;
                    continue;
                }
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => {
                        stats.files_seen += 1;
                        continue;
                    }
                };
                let size = meta.len();
                let mtime_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                stats.files_seen += 1;
                items.push(WalkItem {
                    abs: path.to_path_buf(),
                    rel,
                    size,
                    mtime_ms,
                    name,
                    ext,
                });
            }
            Err(err) => {
                if warnings.len() < 50 {
                    warnings.push(format!("directory walk warning: {err}"));
                }
            }
        }
    }

    let total = items.len() as u64;
    let done = AtomicU64::new(0);
    let workers = if options.workers > 0 {
        options.workers
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get().min(8).max(1))
            .unwrap_or(4)
    };
    let max_bytes = options.max_file_size_kb.saturating_mul(1024);
    let existing_arc = Arc::new(existing.clone());
    let progress_arc = progress.clone();
    let skipped_large = AtomicU64::new(0);
    let skipped_binary = AtomicU64::new(0);
    let skipped_secret = AtomicU64::new(0);
    let reused_count = AtomicU64::new(0);

    let process_item = |item: &WalkItem| -> (FileEntry, Option<FileFacts>, Vec<String>) {
                let mut local_warnings = Vec::new();
                let language = lang::detect_language(&item.name, &item.ext).to_string();
                let mut kind = classify(&item.name, &item.ext, &item.rel, &language);
                let is_test = is_test_path(&item.rel);
                let is_secret = kind == FileKind::Secret;
                let is_lock = is_lockfile(&item.name);
                let mut entry = FileEntry {
                    path: item.rel.clone(),
                    language: language.clone(),
                    size: item.size,
                    lines: 0,
                    hash: String::new(),
                    mtime_ms: item.mtime_ms,
                    kind,
                    is_test,
                    is_secret,
                    is_ignored: false,
                };

                if is_secret {
                    skipped_secret.fetch_add(1, Ordering::Relaxed);
                    done.fetch_add(1, Ordering::Relaxed);
                    if let Some(cb) = &progress_arc {
                        let d = done.load(Ordering::Relaxed);
                        if d % 25 == 0 || d == total {
                            cb(ScanProgress {
                                stage: "scan".into(),
                                done: d,
                                total,
                                message: item.rel.clone(),
                            });
                        }
                    }
                    return (entry, None, local_warnings);
                }

                if item.size > max_bytes {
                    skipped_large.fetch_add(1, Ordering::Relaxed);
                    kind = if matches!(kind, FileKind::Secret) {
                        FileKind::Secret
                    } else {
                        FileKind::Unknown
                    };
                    entry.kind = kind;
                    done.fetch_add(1, Ordering::Relaxed);
                    if let Some(cb) = &progress_arc {
                        let d = done.load(Ordering::Relaxed);
                        if d % 25 == 0 || d == total {
                            cb(ScanProgress {
                                stage: "scan".into(),
                                done: d,
                                total,
                                message: item.rel.clone(),
                            });
                        }
                    }
                    return (entry, None, local_warnings);
                }

                if ASSET_EXTS.contains(&item.ext.as_str()) {
                    entry.kind = FileKind::Asset;
                    done.fetch_add(1, Ordering::Relaxed);
                    if let Some(cb) = &progress_arc {
                        let d = done.load(Ordering::Relaxed);
                        if d % 25 == 0 || d == total {
                            cb(ScanProgress {
                                stage: "scan".into(),
                                done: d,
                                total,
                                message: item.rel.clone(),
                            });
                        }
                    }
                    return (entry, None, local_warnings);
                }

                // Incremental reuse: if size and mtime are unchanged, reuse the
                // extracted facts without reading the file again.
                if let Some(prev) = existing_arc.get(&item.rel) {
                    if prev.mtime_ms == item.mtime_ms
                        && prev.size == item.size
                        && !prev.hash.is_empty()
                    {
                        entry = FileEntry {
                            path: item.rel.clone(),
                            language: prev.language.clone(),
                            size: prev.size,
                            lines: prev.lines,
                            hash: prev.hash.clone(),
                            mtime_ms: prev.mtime_ms,
                            kind,
                            is_test,
                            is_secret: false,
                            is_ignored: false,
                        };
                        reused_count.fetch_add(1, Ordering::Relaxed);
                        done.fetch_add(1, Ordering::Relaxed);
                        if let Some(cb) = &progress_arc {
                            let d = done.load(Ordering::Relaxed);
                            if d % 25 == 0 || d == total {
                                cb(ScanProgress {
                                    stage: "scan".into(),
                                    done: d,
                                    total,
                                    message: format!("{} (cached)", item.rel),
                                });
                            }
                        }
                        return (entry, Some(prev.clone()), local_warnings);
                    }
                }

                let bytes = match std::fs::read(&item.abs) {
                    Ok(b) => b,
                    Err(e) => {
                        local_warnings.push(format!("cannot read {}: {e}", item.rel));
                        done.fetch_add(1, Ordering::Relaxed);
                        return (entry, None, local_warnings);
                    }
                };
                if is_binary(&bytes) {
                    skipped_binary.fetch_add(1, Ordering::Relaxed);
                    entry.kind = FileKind::Asset;
                    done.fetch_add(1, Ordering::Relaxed);
                    if let Some(cb) = &progress_arc {
                        let d = done.load(Ordering::Relaxed);
                        if d % 25 == 0 || d == total {
                            cb(ScanProgress {
                                stage: "scan".into(),
                                done: d,
                                total,
                                message: item.rel.clone(),
                            });
                        }
                    }
                    return (entry, None, local_warnings);
                }
                let content = String::from_utf8_lossy(&bytes);
                let hash = if options.compute_hashes {
                    sha256_hex(&bytes)
                } else {
                    format!("{}-{}", item.size, item.mtime_ms)
                };
                entry.hash = hash.clone();
                entry.lines = content.lines().count() as u64;

                let parse_language = if matches!(
                    entry.kind,
                    FileKind::Manifest | FileKind::Config | FileKind::Source | FileKind::Test
                ) {
                    language.clone()
                } else {
                    "Unknown".to_string()
                };
                let facts = if is_lock {
                    None
                } else if lang::is_code_language(&language)
                    || matches!(entry.kind, FileKind::Manifest | FileKind::Config)
                {
                    Some(parser::parse_file(
                        project_id,
                        &item.rel,
                        &parse_language,
                        &content,
                        &hash,
                        item.mtime_ms,
                        item.size,
                    ))
                } else {
                    None
                };

                done.fetch_add(1, Ordering::Relaxed);
                if let Some(cb) = &progress_arc {
                    let d = done.load(Ordering::Relaxed);
                    if d % 25 == 0 || d == total {
                        cb(ScanProgress {
                            stage: "scan".into(),
                            done: d,
                            total,
                            message: item.rel.clone(),
                        });
                    }
                }
                (entry, facts, local_warnings)
    };

    #[cfg(feature = "native")]
    let results: Vec<(FileEntry, Option<FileFacts>, Vec<String>)> = {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|e| RtError::Other(format!("could not create scan worker pool: {e}")))?;
        pool.install(|| items.par_iter().map(process_item).collect())
    };
    #[cfg(not(feature = "native"))]
    let results: Vec<(FileEntry, Option<FileFacts>, Vec<String>)> =
        items.iter().map(process_item).collect();

    let mut files = Vec::with_capacity(results.len());
    let mut facts = HashMap::new();
    for (entry, fact, warns) in results {
        files.push(entry.clone());
        if let Some(f) = fact {
            facts.insert(entry.path.clone(), f);
        }
        warnings.extend(warns);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    stats.files_skipped_binary = skipped_binary.load(Ordering::Relaxed);
    stats.files_skipped_large = skipped_large.load(Ordering::Relaxed);
    stats.files_skipped_secret = skipped_secret.load(Ordering::Relaxed);
    stats.files_reused = reused_count.load(Ordering::Relaxed);

    stats.files_indexed = files.len() as u64;
    stats.parse_ms = started.elapsed().as_millis() as u64;
    if warnings.len() > 100 {
        warnings.truncate(100);
    }
    let meta = parse_manifests(&root, &files, &mut warnings);
    stats.warnings = warnings;

    Ok(ScanArtifacts {
        files,
        facts,
        meta,
        stats,
    })
}

/// Analyze file contents supplied by the caller. Used by the portable WASI
/// build where the host shell owns filesystem walking but the Rust core still
/// performs language detection, parsing, graph construction and analysis.
pub fn scan_contents(
    project_id: &str,
    root: &Path,
    supplied: Vec<ContentFile>,
    options: &ScanOptions,
) -> Result<ScanArtifacts> {
    let started = Instant::now();
    let mut stats = ScanStats::default();
    let mut warnings: Vec<String> = Vec::new();
    let max_bytes = options.max_file_size_kb.saturating_mul(1024);
    let mut files: Vec<FileEntry> = Vec::new();
    let mut facts: HashMap<String, FileFacts> = HashMap::new();
    let mut manifest_contents: HashMap<String, String> = HashMap::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    stats.files_seen = supplied.len() as u64;
    for item in supplied {
        let path = item.path.trim_start_matches('/').replace('\\', "/");
        if path.is_empty() || path.contains("..") || !seen_paths.insert(path.clone()) {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let language = lang::detect_language(&name, &ext).to_string();
        let mut kind = classify(&name, &ext, &path, &language);
        let is_secret = item.is_secret || kind == FileKind::Secret;
        if is_secret {
            kind = FileKind::Secret;
        }
        let is_test = is_test_path(&path);
        let mut entry = FileEntry {
            path: path.clone(),
            language: language.clone(),
            size: item.size,
            lines: item.content.lines().count() as u64,
            hash: String::new(),
            mtime_ms: item.mtime_ms,
            kind,
            is_test,
            is_secret,
            is_ignored: false,
        };
        if is_secret {
            stats.files_skipped_secret += 1;
            files.push(entry);
            continue;
        }
        if item.size > max_bytes {
            stats.files_skipped_large += 1;
            entry.kind = FileKind::Unknown;
            files.push(entry);
            continue;
        }
        if matches!(kind, FileKind::Asset) {
            files.push(entry);
            continue;
        }
        if crate::util::is_binary(item.content.as_bytes()) {
            stats.files_skipped_binary += 1;
            entry.kind = FileKind::Asset;
            files.push(entry);
            continue;
        }
        let hash = if options.compute_hashes {
            sha256_hex(item.content.as_bytes())
        } else {
            format!("{}-{}", item.size, item.mtime_ms)
        };
        entry.hash = hash.clone();
        if matches!(
            entry.kind,
            FileKind::Manifest | FileKind::Config | FileKind::Source | FileKind::Test
        ) && item.content.len() <= 1_000_000
        {
            manifest_contents.insert(path.clone(), item.content.clone());
        }
        let is_lock = is_lockfile(&name);
        if !is_lock
            && (lang::is_code_language(&language)
                || matches!(entry.kind, FileKind::Manifest | FileKind::Config))
        {
            let parse_language = if matches!(
                entry.kind,
                FileKind::Manifest | FileKind::Config | FileKind::Source | FileKind::Test
            ) {
                language.clone()
            } else {
                "Unknown".to_string()
            };
            let f = parser::parse_file(
                project_id,
                &path,
                &parse_language,
                &item.content,
                &hash,
                item.mtime_ms,
                item.size,
            );
            facts.insert(path.clone(), f);
        }
        files.push(entry);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let meta = parse_manifests_from_contents(&files, &manifest_contents, &mut warnings);
    stats.files_indexed = files.len() as u64;
    stats.parse_ms = started.elapsed().as_millis() as u64;
    if warnings.len() > 100 {
        warnings.truncate(100);
    }
    stats.warnings = warnings;
    stats.memory_note = if root.as_os_str().is_empty() {
        "Content scan: source text was supplied by the host and released after parsing.".into()
    } else {
        format!(
            "Content scan under {}. Source text was released after parsing.",
            root.display()
        )
    };
    Ok(ScanArtifacts {
        files,
        facts,
        meta,
        stats,
    })
}

fn add_manifest(
    meta: &mut ProjectMetadata,
    seen: &mut BTreeSet<(String, String)>,
    rel_path: &str,
    dir: &str,
    info: ManifestInfo,
    deps: Vec<(String, String, String)>,
) {
    if !seen.insert((dir.to_string(), info.kind.clone())) {
        return;
    }
    for (dep, _, eco) in &deps {
        match eco.as_str() {
            "npm" => {
                meta.js_deps.insert(dep.clone());
            }
            "pip" => {
                meta.py_deps.insert(dep.to_ascii_lowercase());
            }
            "cargo" => {
                meta.rust_deps.insert(dep.clone());
            }
            "go" => {
                meta.go_deps.insert(dep.clone());
            }
            "maven" | "gradle" => {
                meta.java_deps.insert(dep.clone());
            }
            "nuget" => {
                meta.dotnet_deps.insert(dep.clone());
            }
            _ => {}
        }
    }
    if let Some(pkg) = &info.package_name {
        meta.package_dirs.push((dir.to_string(), pkg.clone()));
    }
    let mut info = info;
    info.rel_path = rel_path.to_string();
    info.dir = dir.to_string();
    info.dependencies = deps;
    meta.manifests.push(info);
}

fn parse_manifests(root: &Path, files: &[FileEntry], warnings: &mut Vec<String>) -> ProjectMetadata {
    parse_manifests_with(files, warnings, |f| {
        if f.size > 1_000_000 || f.is_secret || matches!(f.kind, FileKind::Asset | FileKind::Secret) {
            return None;
        }
        let path = root.join(f.path.replace('/', std::path::MAIN_SEPARATOR_STR));
        std::fs::read_to_string(&path).ok()
    })
}

pub fn parse_manifests_from_contents(
    files: &[FileEntry],
    contents: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> ProjectMetadata {
    parse_manifests_with(files, warnings, |f| {
        if f.size > 1_000_000 || f.is_secret || matches!(f.kind, FileKind::Asset | FileKind::Secret) {
            return None;
        }
        contents.get(&f.path).cloned()
    })
}

fn parse_manifests_with<F>(
    files: &[FileEntry],
    warnings: &mut Vec<String>,
    read_file: F,
) -> ProjectMetadata
where
    F: Fn(&FileEntry) -> Option<String>,
{
    let mut meta = ProjectMetadata::default();
    let file_names: BTreeSet<String> = files
        .iter()
        .map(|f| f.path.rsplit('/').next().unwrap_or("").to_string())
        .collect();
    let mut seen_manifests: BTreeSet<(String, String)> = BTreeSet::new();

    for f in files {
        let name = f.path.rsplit('/').next().unwrap_or("");
        let dir = f.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("").to_string();
        let read = || -> Option<String> { read_file(f) };

        match name {
            "package.json" => {
                if let Some(text) = read() {
                    match lang::parse_package_json(&text) {
                        Ok(info) => {
                            let deps = info.dependencies.clone();
                            add_manifest(&mut meta, &mut seen_manifests, &f.path, &dir, info, deps);
                        }
                        Err(e) => {
                            let (line, col) = json_error_location(&text, &e);
                            meta.invalid_configs.push((f.path.clone(), "package.json".into(), line, col, e));
                        }
                    }
                }
            }
            "tsconfig.json" | "jsconfig.json" => {
                if let Some(text) = read() {
                    let stripped = strip_jsonc(&text);
                    if serde_json::from_str::<serde_json::Value>(&stripped).is_err() {
                        meta.invalid_configs.push((
                            f.path.clone(),
                            name.to_string(),
                            1,
                            1,
                            "JSON/JSONC parse failed".into(),
                        ));
                    }
                }
            }
            "pyproject.toml" => {
                if let Some(text) = read() {
                    match lang::parse_pyproject(&text) {
                        Ok(info) => {
                            let deps = info.dependencies.clone();
                            add_manifest(&mut meta, &mut seen_manifests, &f.path, &dir, info, deps);
                        }
                        Err(e) => {
                            meta.invalid_configs.push((f.path.clone(), "pyproject.toml".into(), 1, 1, e));
                        }
                    }
                }
            }
            "requirements.txt" => {
                if let Some(text) = read() {
                    let deps = lang::parse_requirements(&text);
                    add_manifest(
                        &mut meta,
                        &mut seen_manifests,
                        &f.path,
                        &dir,
                        ManifestInfo {
                            kind: "requirements.txt".into(),
                            ..Default::default()
                        },
                        deps,
                    );
                }
            }
            "Cargo.toml" => {
                if let Some(text) = read() {
                    match lang::parse_cargo(&text) {
                        Ok(info) => {
                            let deps = info.dependencies.clone();
                            add_manifest(&mut meta, &mut seen_manifests, &f.path, &dir, info, deps);
                        }
                        Err(e) => {
                            meta.invalid_configs.push((f.path.clone(), "Cargo.toml".into(), 1, 1, e));
                        }
                    }
                }
            }
            "go.mod" => {
                if let Some(text) = read() {
                    let (module, deps) = lang::parse_go_mod(&text);
                    meta.go_module = module.clone();
                    add_manifest(
                        &mut meta,
                        &mut seen_manifests,
                        &f.path,
                        &dir,
                        ManifestInfo {
                            kind: "go.mod".into(),
                            package_name: module,
                            ..Default::default()
                        },
                        deps,
                    );
                }
            }
            "pom.xml" => {
                if let Some(text) = read() {
                    let deps = lang::parse_pom(&text);
                    add_manifest(
                        &mut meta,
                        &mut seen_manifests,
                        &f.path,
                        &dir,
                        ManifestInfo {
                            kind: "pom.xml".into(),
                            ..Default::default()
                        },
                        deps,
                    );
                }
            }
            "docker-compose.yml" | "docker-compose.yaml" => {
                if let Some(text) = read() {
                    if let Err(e) = serde_yaml::from_str::<serde_yaml::Value>(&text) {
                        let (line, col) = e
                            .location()
                            .map(|l| (l.line() as u32, l.column() as u32))
                            .unwrap_or((1, 1));
                        meta.invalid_configs.push((
                            f.path.clone(),
                            "docker-compose".into(),
                            line,
                            col,
                            e.to_string(),
                        ));
                    }
                }
            }
            n if n.ends_with(".csproj") || n.ends_with(".fsproj") => {
                if let Some(text) = read() {
                    let deps = lang::parse_csproj(&text);
                    add_manifest(
                        &mut meta,
                        &mut seen_manifests,
                        &f.path,
                        &dir,
                        ManifestInfo {
                            kind: name.to_string(),
                            package_name: None,
                            ..Default::default()
                        },
                        deps,
                    );
                }
            }
            "build.gradle" | "build.gradle.kts" => {
                if let Some(text) = read() {
                    let mut deps = Vec::new();
                    for line in text.lines() {
                        if let Some(idx) = line.find("implementation") {
                            let rest = &line[idx + 14..];
                            if let Some(first) = rest.split(['\'', '"']).nth(1) {
                                let parts: Vec<&str> = first.split(':').collect();
                                if parts.len() >= 2 {
                                    deps.push((
                                        parts[0].to_string(),
                                        parts.get(2).unwrap_or(&"*").to_string(),
                                        "gradle".into(),
                                    ));
                                }
                            }
                        }
                    }
                    add_manifest(
                        &mut meta,
                        &mut seen_manifests,
                        &f.path,
                        &dir,
                        ManifestInfo {
                            kind: name.to_string(),
                            ..Default::default()
                        },
                        deps,
                    );
                }
            }
            _ => {}
        }
    }

    meta.frameworks = lang::detect_frameworks(&meta, &file_names);
    meta.package_managers = lang::detect_package_managers(&file_names, &meta);
    let all_paths: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();
    meta.entry_points = lang::guess_entry_points(&all_paths, &meta);
    if meta.entry_points.is_empty() {
        // Package scripts may declare a start command.
        for m in &meta.manifests {
            if let Some(start) = m.scripts.get("start") {
                if let Some(path) = start.split_whitespace().last() {
                    if all_paths.contains(path) && path.ends_with(".js") {
                        meta.entry_points.push(path.to_string());
                    }
                }
            }
        }
    }
    let _ = warnings;
    meta
}

fn json_error_location(text: &str, err: &str) -> (u32, u32) {
    let _ = text;
    let mut line = 1;
    let mut col = 1;
    if let Some(pos) = err.find("line ") {
        let rest = &err[pos + 5..];
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = num.parse() {
            line = v;
        }
    }
    if let Some(pos) = err.find("column ") {
        let rest = &err[pos + 7..];
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = num.parse() {
            col = v;
        }
    }
    (line, col)
}

/// Strips // and /* */ comments plus trailing commas so tsconfig.json, which
/// is JSONC rather than strict JSON, is not reported as broken.
fn strip_jsonc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        out.push(c);
        i += 1;
    }
    // Remove trailing commas before } or ] outside strings.
    let mut cleaned = String::with_capacity(out.len());
    let chars: Vec<char> = out.chars().collect();
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in chars.iter().enumerate() {
        if in_string {
            cleaned.push(*c);
            if escaped {
                escaped = false;
            } else if *c == '\\' {
                escaped = true;
            } else if *c == '"' {
                in_string = false;
            }
            continue;
        }
        if *c == '"' {
            in_string = true;
            cleaned.push(*c);
            continue;
        }
        if *c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                continue;
            }
        }
        cleaned.push(*c);
    }
    cleaned
}

pub fn inventory(files: &[FileEntry]) -> (Vec<LanguageStat>, u64) {
    let mut map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut total = 0u64;
    for f in files {
        total += f.size;
        if matches!(f.kind, FileKind::Asset | FileKind::Secret) {
            continue;
        }
        let e = map.entry(f.language.clone()).or_insert((0, 0));
        e.0 += 1;
        e.1 += f.size;
    }
    let mut out: Vec<LanguageStat> = map
        .into_iter()
        .map(|(language, (files, bytes))| LanguageStat {
            language,
            files,
            bytes,
        })
        .collect();
    out.sort_by(|a, b| b.files.cmp(&a.files));
    (out, total)
}

pub fn prepare_project(root: &Path, settings: ProjectSettings) -> Result<Project> {
    let root = root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath(format!("project directory not found: {}", root.display())))?;
    if !root.is_dir() {
        return Err(RtError::InvalidPath("path is not a directory".into()));
    }
    let name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project")
        .to_string();
    Ok(Project {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        path: root.to_string_lossy().to_string(),
        created_at: now_rfc3339(),
        last_scan_at: None,
        status: "new".into(),
        file_count: 0,
        total_bytes: 0,
        languages: Vec::new(),
        frameworks: Vec::new(),
        package_managers: Vec::new(),
        entry_points: Vec::new(),
        health: None,
        settings,
    })
}

#[cfg(feature = "native")]
#[allow(clippy::too_many_arguments)]
pub fn scan_and_store(
    storage: &Storage,
    root: &Path,
    options: &ScanOptions,
    progress: Option<ProgressFn>,
    git_limit: u32,
) -> Result<ScanResult> {
    let started = Instant::now();
    let root = root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath(format!("project directory not found: {}", root.display())))?;
    let path_string = root.to_string_lossy().to_string();
    let existing_project = storage.get_project_by_path(&path_string)?;
    let project_id = existing_project
        .as_ref()
        .map(|p| p.id.clone())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let settings = existing_project
        .as_ref()
        .map(|p| p.settings.clone())
        .unwrap_or_default();
    let created_at = existing_project
        .as_ref()
        .map(|p| p.created_at.clone())
        .unwrap_or_else(|| now_rfc3339());

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "scan".into(),
            done: 0,
            total: 0,
            message: "Walking project files".into(),
        });
    }
    let existing_facts = storage.load_facts(&project_id)?;
    let mut artifacts = scan_files(&root, &project_id, options, &existing_facts, progress.clone())?;

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "graph".into(),
            done: 0,
            total: 0,
            message: "Building dependency graph".into(),
        });
    }
    let graph_started = Instant::now();
    let build = graph::build_graph(&project_id, &artifacts.files, &artifacts.facts, &artifacts.meta);
    artifacts.stats.graph_ms = graph_started.elapsed().as_millis() as u64;

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "analysis".into(),
            done: 0,
            total: 0,
            message: "Running static analysis".into(),
        });
    }
    let analysis_started = Instant::now();
    let analysis_out = analysis::analyze(
        &project_id,
        &artifacts.files,
        &artifacts.facts,
        &build.graph,
        &build.unresolved,
        &artifacts.meta,
        &artifacts.stats.warnings,
    );
    artifacts.stats.analysis_ms = analysis_started.elapsed().as_millis() as u64;

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "history".into(),
            done: 0,
            total: 0,
            message: "Reading local Git history".into(),
        });
    }
    let commits = match history::git_history(&root, git_limit) {
        Ok(c) => c,
        Err(e) => {
            artifacts
                .stats
                .warnings
                .push(format!("git history unavailable: {e}"));
            Vec::new()
        }
    };
    storage.replace_commits(&project_id, &commits)?;

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "rcca".into(),
            done: 0,
            total: 0,
            message: "Correlating evidence (RCCA)".into(),
        });
    }
    let sessions = storage.list_sessions(&project_id, 30).unwrap_or_default();
    let logs = storage.load_logs(&project_id, 300).unwrap_or_default();
    let spans = storage.load_spans(&project_id).unwrap_or_default();
    let rcca_result = rcca::analyze_project(
        &project_id,
        &root,
        &analysis_out.findings,
        &build.graph,
        &sessions,
        &commits,
        &logs,
        &spans,
        &artifacts.meta,
    );

    let (languages, total_bytes) = inventory(&artifacts.files);
    let last_scan_at = now_rfc3339();
    let project = Project {
        id: project_id.clone(),
        name: root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string(),
        path: path_string,
        created_at,
        last_scan_at: Some(last_scan_at.clone()),
        status: "scanned".into(),
        file_count: artifacts.files.len() as u64,
        total_bytes,
        languages,
        frameworks: artifacts.meta.frameworks.clone(),
        package_managers: artifacts.meta.package_managers.clone(),
        entry_points: artifacts.meta.entry_points.clone(),
        health: analysis_out.health.clone(),
        settings,
    };

    artifacts.stats.total_ms = started.elapsed().as_millis() as u64;
    artifacts.stats.memory_note =
        "Extraction is streaming; source text is dropped after parsing. Memory scales with the number of files and extracted facts, not total code size.".into();

    let severity_counts = {
        let mut c = [0usize; 5];
        for f in &analysis_out.findings {
            match f.severity {
                Severity::Critical => c[0] += 1,
                Severity::High => c[1] += 1,
                Severity::Medium => c[2] += 1,
                Severity::Low => c[3] += 1,
                Severity::Info => c[4] += 1,
            }
        }
        format!(
            "{} critical, {} high, {} medium, {} low, {} info",
            c[0], c[1], c[2], c[3], c[4]
        )
    };
    let scan_record = ScanRecord {
        id: uuid::Uuid::new_v4().to_string(),
        project_id: project_id.clone(),
        started_at: now_rfc3339(),
        finished_at: last_scan_at,
        duration_ms: artifacts.stats.total_ms,
        file_count: project.file_count,
        finding_count: analysis_out.findings.len() as u64,
        status: "completed".into(),
        summary: format!(
            "{} files, {} findings ({severity_counts}), {} graph nodes, {} edges",
            project.file_count,
            analysis_out.findings.len(),
            build.graph.stats.nodes,
            build.graph.stats.edges
        ),
    };
    storage.save_scan(
        &project,
        &scan_record,
        &artifacts.files,
        &artifacts.facts,
        &analysis_out.findings,
        &build.graph,
        &rcca_result,
    )?;
    storage.add_audit(
        "scan.completed",
        &format!(
            "{} files, {} findings, {} ms",
            project.file_count,
            analysis_out.findings.len(),
            artifacts.stats.total_ms
        ),
        Some(&project_id),
    )?;

    if let Some(cb) = &progress {
        cb(ScanProgress {
            stage: "done".into(),
            done: artifacts.files.len() as u64,
            total: artifacts.files.len() as u64,
            message: "Scan complete".into(),
        });
    }

    Ok(ScanResult {
        project,
        files: artifacts.files,
        findings: analysis_out.findings,
        graph: build.graph,
        stats: artifacts.stats,
        rcca: rcca_result,
        history: commits,
    })
}
