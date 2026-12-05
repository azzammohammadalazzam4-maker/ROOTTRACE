use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const SUPPORTED_LANGUAGES: &[&str] = &[
    "JavaScript",
    "TypeScript",
    "Python",
    "Rust",
    "Java",
    "C#",
    "Go",
];

#[derive(Debug, Clone, Default)]
pub struct ManifestInfo {
    pub rel_path: String,
    pub dir: String,
    pub kind: String,
    pub package_name: Option<String>,
    /// (dependency, declared range, ecosystem)
    pub dependencies: Vec<(String, String, String)>,
    pub scripts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectMetadata {
    pub manifests: Vec<ManifestInfo>,
    pub js_deps: BTreeSet<String>,
    pub py_deps: BTreeSet<String>,
    pub rust_deps: BTreeSet<String>,
    pub go_deps: BTreeSet<String>,
    pub java_deps: BTreeSet<String>,
    pub dotnet_deps: BTreeSet<String>,
    pub frameworks: Vec<String>,
    pub package_managers: Vec<String>,
    pub entry_points: Vec<String>,
    pub package_dirs: Vec<(String, String)>,
    pub go_module: Option<String>,
    pub warnings: Vec<String>,
    pub invalid_configs: Vec<(String, String, u32, u32, String)>,
}

static DEP_SPLIT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?P<name>@?[A-Za-z0-9][A-Za-z0-9._/-]*)\s*(?P<range>[<>=~^!*\w.\- +|]*)$")
        .expect("dep regex")
});
static REQ_NAME: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~]=?.*)?$")
        .expect("req regex")
});
static POM_ARTIFACT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)<dependency>.*?<artifactId>([^<]+)</artifactId>.*?<version>([^<]*)</version>.*?</dependency>")
        .expect("pom regex")
});
static CSPROJ_REF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]*)")?"#)
        .expect("csproj regex")
});
static GO_REQUIRE_BLOCK: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?s)require\s*\((.*?)\)").expect("go require block"));
static GO_REQUIRE_LINE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*([A-Za-z0-9._/\-]+)\s+v[^\s]+").expect("go require line"));
static GO_MODULE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*module\s+(\S+)").expect("go module"));

pub fn detect_language(name: &str, ext: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    match ext {
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "ts" | "tsx" | "mts" | "cts" => "TypeScript",
        "py" | "pyi" => "Python",
        "rs" => "Rust",
        "java" => "Java",
        "cs" => "C#",
        "go" => "Go",
        "rb" => "Ruby",
        "php" => "PHP",
        "c" | "h" => "C",
        "cpp" | "cc" | "cxx" | "hpp" | "hh" => "C++",
        "swift" => "Swift",
        "kt" | "kts" => "Kotlin",
        "scala" => "Scala",
        "lua" => "Lua",
        "dart" => "Dart",
        "vue" => "Vue",
        "svelte" => "Svelte",
        "html" | "htm" => "HTML",
        "css" | "scss" | "sass" | "less" => "CSS",
        "json" => "JSON",
        "toml" => "TOML",
        "yaml" | "yml" => "YAML",
        "xml" => "XML",
        "md" | "markdown" => "Markdown",
        "sh" | "bash" | "ps1" | "bat" | "cmd" => "Shell",
        "sql" => "SQL",
        "dockerfile" => "Dockerfile",
        _ => {
            if lower == "dockerfile" {
                "Dockerfile"
            } else if lower.starts_with("docker-compose") {
                "YAML"
            } else if lower == "makefile" {
                "Makefile"
            } else {
                "Unknown"
            }
        }
    }
}

pub fn language_for_path(rel: &str) -> &'static str {
    let p = Path::new(rel);
    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
    detect_language(name, ext)
}

pub fn is_code_language(lang: &str) -> bool {
    matches!(
        lang,
        "JavaScript"
            | "TypeScript"
            | "Python"
            | "Rust"
            | "Java"
            | "C#"
            | "Go"
            | "Ruby"
            | "PHP"
            | "C"
            | "C++"
            | "Swift"
            | "Kotlin"
            | "Scala"
            | "Lua"
            | "Dart"
            | "Vue"
            | "Svelte"
    )
}

pub fn parse_package_json(text: &str) -> Result<ManifestInfo, String> {
    let v: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| format!("invalid JSON at line {}, column {}: {}", e.line(), e.column(), e))?;
    let mut info = ManifestInfo {
        kind: "package.json".into(),
        package_name: v.get("name").and_then(|x| x.as_str()).map(str::to_string),
        ..Default::default()
    };
    for key in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"] {
        if let Some(map) = v.get(key).and_then(|x| x.as_object()) {
            for (name, range) in map {
                info.dependencies.push((
                    name.clone(),
                    range.as_str().unwrap_or("*").to_string(),
                    "npm".into(),
                ));
            }
        }
    }
    if let Some(scripts) = v.get("scripts").and_then(|x| x.as_object()) {
        for (k, val) in scripts {
            info.scripts
                .insert(k.clone(), val.as_str().unwrap_or("").to_string());
        }
    }
    Ok(info)
}

pub fn parse_requirements(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some(caps) = REQ_NAME.captures(line) {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            if !name.is_empty() {
                let range = line[name.len()..].trim().to_string();
                out.push((name.to_ascii_lowercase(), range, "pip".into()));
            }
        }
    }
    out
}

pub fn parse_pyproject(text: &str) -> Result<ManifestInfo, String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut info = ManifestInfo {
        kind: "pyproject.toml".into(),
        package_name: v
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(str::to_string),
        ..Default::default()
    };
    if let Some(arr) = v
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        for dep in arr {
            if let Some(s) = dep.as_str() {
                if let Some(caps) = REQ_NAME.captures(s) {
                    let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    if !name.is_empty() {
                        info.dependencies.push((
                            name.to_ascii_lowercase(),
                            s[name.len()..].trim().to_string(),
                            "pip".into(),
                        ));
                    }
                }
            }
        }
    }
    if let Some(poetry) = v.get("tool").and_then(|t| t.get("poetry")) {
        if info.package_name.is_none() {
            info.package_name = poetry.get("name").and_then(|n| n.as_str()).map(str::to_string);
        }
        if let Some(deps) = poetry.get("dependencies").and_then(|d| d.as_table()) {
            for (name, range) in deps {
                if name == "python" {
                    continue;
                }
                let r = match range {
                    toml::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                info.dependencies.push((name.to_ascii_lowercase(), r, "pip".into()));
            }
        }
    }
    Ok(info)
}

pub fn parse_cargo(text: &str) -> Result<ManifestInfo, String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut info = ManifestInfo {
        kind: "Cargo.toml".into(),
        package_name: v
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(str::to_string),
        ..Default::default()
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = v.get(section).and_then(|d| d.as_table()) {
            for (name, spec) in table {
                let range = match spec {
                    toml::Value::String(s) => s.clone(),
                    other => other
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("*")
                        .to_string(),
                };
                info.dependencies.push((name.clone(), range, "cargo".into()));
            }
        }
    }
    Ok(info)
}

pub fn parse_go_mod(text: &str) -> (Option<String>, Vec<(String, String, String)>) {
    let module = GO_MODULE
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string());
    let mut deps = Vec::new();
    let mut push_line = |line: &str| {
        if let Some(caps) = GO_REQUIRE_LINE.captures(line) {
            let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let range = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            if !name.is_empty() && !name.starts_with("//") {
                deps.push((name.to_string(), range, "go".into()));
            }
        }
    };
    if let Some(block) = GO_REQUIRE_BLOCK.captures(text) {
        for line in block.get(1).map(|m| m.as_str()).unwrap_or("").lines() {
            push_line(line);
        }
    }
    for line in text.lines() {
        if line.trim_start().starts_with("require ") {
            push_line(line);
        }
    }
    (module, deps)
}

pub fn parse_pom(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for caps in POM_ARTIFACT.captures_iter(text) {
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let range = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if !name.is_empty() {
            out.push((name.to_string(), range.to_string(), "maven".into()));
        }
    }
    out
}

pub fn parse_csproj(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for caps in CSPROJ_REF.captures_iter(text) {
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let range = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if !name.is_empty() {
            out.push((name.to_string(), range.to_string(), "nuget".into()));
        }
    }
    out
}

pub fn detect_frameworks(meta: &ProjectMetadata, file_names: &BTreeSet<String>) -> Vec<String> {
    let mut fw: BTreeSet<String> = BTreeSet::new();
    let js: Vec<String> = meta.js_deps.iter().cloned().collect();
    let py: Vec<String> = meta.py_deps.iter().cloned().collect();
    let rs: Vec<String> = meta.rust_deps.iter().cloned().collect();
    let go: Vec<String> = meta.go_deps.iter().cloned().collect();
    let java: Vec<String> = meta.java_deps.iter().cloned().collect();
    let dotnet: Vec<String> = meta.dotnet_deps.iter().cloned().collect();

    let has = |list: &[String], name: &str| list.iter().any(|d| d.eq_ignore_ascii_case(name));
    let any = |list: &[String], names: &[&str]| names.iter().any(|n| has(list, n));

    if any(&js, &["next"]) {
        fw.insert("Next.js".into());
    }
    if any(&js, &["react", "react-dom"]) {
        fw.insert("React".into());
    }
    if any(&js, &["vue"]) {
        fw.insert("Vue".into());
    }
    if any(&js, &["@angular/core"]) {
        fw.insert("Angular".into());
    }
    if any(&js, &["svelte"]) {
        fw.insert("Svelte".into());
    }
    if any(&js, &["express"]) {
        fw.insert("Express".into());
    }
    if any(&js, &["@nestjs/core"]) {
        fw.insert("NestJS".into());
    }
    if any(&js, &["@tauri-apps/api"]) || file_names.contains("tauri.conf.json") {
        fw.insert("Tauri".into());
    }
    if any(&js, &["vite"]) {
        fw.insert("Vite".into());
    }
    if any(&js, &["electron"]) {
        fw.insert("Electron".into());
    }
    if any(&py, &["django"]) {
        fw.insert("Django".into());
    }
    if any(&py, &["flask"]) {
        fw.insert("Flask".into());
    }
    if any(&py, &["fastapi"]) {
        fw.insert("FastAPI".into());
    }
    if any(&rs, &["axum"]) {
        fw.insert("Axum".into());
    }
    if any(&rs, &["actix-web"]) {
        fw.insert("Actix Web".into());
    }
    if any(&rs, &["tauri"]) {
        fw.insert("Tauri".into());
    }
    if any(&go, &["github.com/gin-gonic/gin"]) {
        fw.insert("Gin".into());
    }
    if any(&go, &["github.com/labstack/echo/v4"]) {
        fw.insert("Echo".into());
    }
    if any(&go, &["github.com/gofiber/fiber/v2"]) {
        fw.insert("Fiber".into());
    }
    if any(&java, &["spring-boot-starter", "spring-webmvc", "spring-web"]) {
        fw.insert("Spring".into());
    }
    if any(&dotnet, &["Microsoft.AspNetCore"]) || file_names.contains("Program.cs") {
        fw.insert("ASP.NET".into());
    }
    if file_names.contains("Dockerfile") || file_names.contains("docker-compose.yml") {
        fw.insert("Docker".into());
    }
    fw.into_iter().collect()
}

pub fn detect_package_managers(file_names: &BTreeSet<String>, meta: &ProjectMetadata) -> Vec<String> {
    let mut pm: BTreeSet<String> = BTreeSet::new();
    if file_names.contains("package-lock.json") {
        pm.insert("npm".into());
    }
    if file_names.contains("pnpm-lock.yaml") {
        pm.insert("pnpm".into());
    }
    if file_names.contains("yarn.lock") {
        pm.insert("Yarn".into());
    }
    if file_names.contains("package.json") && pm.is_empty() {
        pm.insert("npm".into());
    }
    if file_names.contains("requirements.txt") || file_names.contains("pyproject.toml") {
        pm.insert(if file_names.contains("poetry.lock") {
            "Poetry".into()
        } else if file_names.contains("uv.lock") {
            "uv".into()
        } else {
            "pip".into()
        });
    }
    if file_names.contains("Cargo.toml") {
        pm.insert("Cargo".into());
    }
    if file_names.contains("pom.xml") {
        pm.insert("Maven".into());
    }
    if file_names.contains("build.gradle") || file_names.contains("build.gradle.kts") {
        pm.insert("Gradle".into());
    }
    if file_names.iter().any(|f| f.ends_with(".csproj")) {
        pm.insert("NuGet".into());
    }
    if file_names.contains("go.mod") {
        pm.insert("Go modules".into());
    }
    if file_names.contains("composer.json") {
        pm.insert("Composer".into());
    }
    if file_names.contains("Gemfile") {
        pm.insert("Bundler".into());
    }
    let _ = meta;
    pm.into_iter().collect()
}

pub fn guess_entry_points(files: &BTreeSet<String>, meta: &ProjectMetadata) -> Vec<String> {
    let mut out = BTreeSet::new();
    for m in &meta.manifests {
        if m.kind == "package.json" {
            if let Some(start) = m.scripts.get("start") {
                if start.contains("main") {
                    // no path extracted from script text; convention below
                }
            }
        }
    }
    let candidates = [
        "src/main.rs",
        "src/lib.rs",
        "main.rs",
        "main.go",
        "cmd/main.go",
        "Program.cs",
        "src/Program.cs",
        "Main.java",
        "src/Main.java",
        "app.py",
        "main.py",
        "manage.py",
        "wsgi.py",
        "asgi.py",
        "src/main.py",
        "src/index.ts",
        "src/index.tsx",
        "src/main.ts",
        "src/main.tsx",
        "src/App.tsx",
        "index.js",
        "index.ts",
        "server.js",
        "server.ts",
        "app.js",
        "app.ts",
        "src/app.ts",
        "src/server.ts",
    ];
    for c in candidates {
        if files.contains(c) {
            out.insert(c.to_string());
        }
    }
    out.into_iter().collect()
}

pub fn is_js_builtin(spec: &str) -> bool {
    const BUILTINS: &[&str] = &[
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    ];
    let s = spec.strip_prefix("node:").unwrap_or(spec);
    BUILTINS.contains(&s)
}

pub fn is_python_stdlib(name: &str) -> bool {
    const STDLIB: &[&str] = &[
        "__future__", "_thread", "abc", "aifc", "argparse", "array", "ast", "asynchat",
        "asyncio", "atexit", "audioop", "base64", "bdb", "binascii", "bisect", "builtins",
        "bz2", "calendar", "cgi", "cgitb", "chunk", "cmath", "cmd", "code", "codecs",
        "codeop", "collections", "colorsys", "compileall", "concurrent", "configparser",
        "contextlib", "contextvars", "copy", "copyreg", "cProfile", "crypt", "csv", "ctypes",
        "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib", "dis", "distutils",
        "doctest", "email", "encodings", "ensurepip", "enum", "errno", "faulthandler", "fcntl",
        "filecmp", "fileinput", "fnmatch", "fractions", "ftplib", "functools", "gc", "getopt",
        "getpass", "gettext", "glob", "graphlib", "grp", "gzip", "hashlib", "heapq", "hmac",
        "html", "http", "idlelib", "imaplib", "imghdr", "imp", "importlib", "inspect", "io",
        "ipaddress", "itertools", "json", "keyword", "lib2to3", "linecache", "locale",
        "logging", "lzma", "mailbox", "mailcap", "marshal", "math", "mimetypes", "mmap",
        "modulefinder", "msilib", "msvcrt", "multiprocessing", "netrc", "nis", "nntplib",
        "numbers", "operator", "optparse", "os", "ossaudiodev", "pathlib", "pdb", "pickle",
        "pickletools", "pipes", "pkgutil", "platform", "plistlib", "poplib", "posix", "pprint",
        "profile", "pstats", "pty", "pwd", "py_compile", "pyclbr", "pydoc", "queue", "quopri",
        "random", "re", "readline", "reprlib", "resource", "rlcompleter", "runpy", "sched",
        "secrets", "select", "selectors", "shelve", "shlex", "shutil", "signal", "site",
        "smtpd", "smtplib", "sndhdr", "socket", "socketserver", "spwd", "sqlite3", "ssl",
        "stat", "statistics", "string", "stringprep", "struct", "subprocess", "sunau",
        "symtable", "sys", "sysconfig", "syslog", "tabnanny", "tarfile", "telnetlib",
        "tempfile", "termios", "test", "textwrap", "threading", "time", "timeit", "tkinter",
        "token", "tokenize", "tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle",
        "turtledemo", "types", "typing", "unicodedata", "unittest", "urllib", "uu", "uuid",
        "venv", "warnings", "wave", "weakref", "webbrowser", "winreg", "winsound", "wsgiref",
        "xdrlib", "xml", "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib", "zoneinfo",
    ];
    STDLIB.contains(&name)
}

pub fn is_rust_builtin(first: &str) -> bool {
    matches!(first, "std" | "core" | "alloc" | "crate" | "self" | "super" | "proc_macro")
}

pub fn is_go_stdlib(first: &str) -> bool {
    const STDLIB: &[&str] = &[
        "archive", "bufio", "builtin", "bytes", "cmp", "compress", "container", "context",
        "crypto", "database", "debug", "embed", "encoding", "errors", "expvar", "flag",
        "fmt", "go", "hash", "html", "image", "index", "io", "log", "maps", "math", "mime",
        "net", "os", "path", "plugin", "reflect", "regexp", "runtime", "slices", "sort",
        "strconv", "strings", "sync", "syscall", "testing", "text", "time", "unicode",
        "unique", "unsafe", "weak",
    ];
    STDLIB.contains(&first)
}

/// Extracts dependency name from a bare JS specifier (`@scope/pkg/sub` -> `@scope/pkg`).
pub fn js_package_name(spec: &str) -> String {
    let clean = spec.trim_start_matches("node:");
    if clean.starts_with('@') {
        let parts: Vec<&str> = clean.split('/').collect();
        if parts.len() >= 2 {
            return format!("{}/{}", parts[0], parts[1]);
        }
    }
    clean.split('/').next().unwrap_or(clean).to_string()
}

pub fn go_package_root(spec: &str, module: Option<&str>) -> String {
    if let Some(m) = module {
        if spec == m || spec.starts_with(&format!("{m}/")) {
            return m.to_string();
        }
    }
    spec.split('/').take(3).collect::<Vec<_>>().join("/")
}
