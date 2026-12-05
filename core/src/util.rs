use crate::error::{Result, RtError};
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

pub fn now() -> DateTime<Utc> {
    Utc::now()
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// Deterministic identifier derived from stable inputs. Used for findings,
/// graph nodes and edges so that repeated scans refer to the same entity.
pub fn rt_id(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..12])
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn normalize_rel(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            Component::ParentDir => Some("..".to_string()),
            Component::CurDir => None,
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn truncate(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

pub fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").trim().to_string()
}

pub fn is_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(8192)];
    if probe.contains(&0u8) {
        return true;
    }
    let suspicious = probe
        .iter()
        .filter(|b| !b.is_ascii() && **b < 0x80)
        .count();
    suspicious * 100 / probe.len().max(1) > 30
}

pub fn is_secret_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let exact = [
        ".env",
        ".env.local",
        ".env.production",
        ".env.development",
        ".npmrc",
        ".pypirc",
        "credentials",
        "credentials.json",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "keystore.jks",
        ".htpasswd",
        ".netrc",
    ];
    if exact.contains(&lower.as_str()) {
        return true;
    }
    if lower.starts_with(".env.") && lower != ".env.example" && lower != ".env.sample" {
        return true;
    }
    matches!(
        lower.rsplit('.').next().unwrap_or(""),
        "pem" | "key" | "pfx" | "p12" | "jks" | "keystore" | "der" | "ppk"
    ) || lower.ends_with(".key.json")
        || lower.contains("service-account")
        || lower.starts_with("secret")
}

pub fn is_test_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/spec/")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.go")
        || lower.ends_with("_test.rs")
        || lower.contains("/test_")
}

pub fn is_source_extension(ext: &str) -> bool {
    matches!(
        ext,
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "py" | "rs" | "java"
            | "cs" | "go" | "rb" | "php" | "c" | "h" | "cpp" | "cc" | "hpp" | "swift" | "kt"
            | "kts" | "scala" | "lua" | "dart" | "ex" | "exs" | "vue" | "svelte"
    )
}

pub fn is_manifest_name(name: &str) -> bool {
    matches!(
        name,
        "package.json"
            | "tsconfig.json"
            | "jsconfig.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "Cargo.toml"
            | "Cargo.lock"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "go.mod"
            | "go.sum"
            | "composer.json"
            | "Gemfile"
            | "Dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "Makefile"
            | "CMakeLists.txt"
    ) || name.ends_with(".csproj")
        || name.ends_with(".sln")
        || name.ends_with(".fsproj")
        || name == "package-lock.json"
        || name == "yarn.lock"
        || name == "pnpm-lock.yaml"
        || name == "poetry.lock"
        || name == "Pipfile"
        || name == "Pipfile.lock"
}

pub fn is_config_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_manifest_name(name)
        || matches!(
            lower.as_str(),
            ".roottraceignore"
                | ".gitignore"
                | ".gitattributes"
                | ".editorconfig"
                | "ruff.toml"
                | ".ruff.toml"
                | "mypy.ini"
                | ".eslintrc"
                | ".eslintrc.json"
                | ".eslintrc.js"
                | ".prettierrc"
                | "jest.config.js"
                | "vitest.config.ts"
                | "vite.config.ts"
                | "vite.config.js"
                | "next.config.js"
                | "next.config.mjs"
                | "nuxt.config.ts"
                | "angular.json"
                | "tauri.conf.json"
                | "settings.gradle.kts"
                | "application.properties"
                | "application.yml"
                | "application.yaml"
                | "web.config"
                | "appsettings.json"
                | "appsettings.Development.json"
        )
        || lower.ends_with(".config.js")
        || lower.ends_with(".config.ts")
        || lower.ends_with(".config.mjs")
        || lower.ends_with(".toml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".ini")
        || lower.ends_with(".properties")
        || lower.ends_with(".env")
        || lower == ".env"
}

static SECRET_ASSIGN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)((?:api[_-]?key|apikey|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[:=]\s*["']?)([^\s"',;]{6,})"#,
    )
    .expect("secret regex")
});
static BEARER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.]{12,}").expect("bearer regex"));
static URL_CREDS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+)(?::[^/\s@]*)?@").expect("url creds regex")
});

/// Removes credentials from text before it is stored in findings, reports,
/// logs or sent to an optional local AI model.
pub fn redact_text(input: &str) -> String {
    let step1 = SECRET_ASSIGN.replace_all(input, "${1}[REDACTED]");
    let step2 = BEARER.replace_all(&step1, "${1}[REDACTED]");
    URL_CREDS
        .replace_all(&step2, "${1}[REDACTED]@")
        .to_string()
}

pub fn redact_url(input: &str) -> String {
    URL_CREDS.replace_all(input, "${1}[REDACTED]@").to_string()
}

pub fn looks_like_secret_value(value: &str) -> bool {
    let v = value.trim().trim_matches('"').trim_matches('\'');
    if v.len() < 6 {
        return false;
    }
    let lower = v.to_ascii_lowercase();
    if lower.contains("example") || lower.contains("changeme") || lower.contains("your_") {
        return false;
    }
    if lower.starts_with("${") || lower.starts_with("process.env") || lower.starts_with("os.environ")
    {
        return false;
    }
    let has_alpha = v.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let has_symbol = v.chars().any(|c| !c.is_ascii_alphanumeric());
    (v.len() >= 20 && has_alpha && (has_digit || has_symbol))
        || (v.len() >= 12
            && has_alpha
            && has_digit
            && v.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Canonicalizes `candidate` and guarantees it stays inside `root`.
pub fn secure_join(root: &Path, candidate: &Path) -> Result<PathBuf> {
    let root_canon = root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath(format!("cannot resolve project root: {}", root.display())))?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root_canon.join(candidate)
    };
    let canon = joined
        .canonicalize()
        .map_err(|_| RtError::InvalidPath(format!("path does not exist: {}", joined.display())))?;
    if !canon.starts_with(&root_canon) {
        return Err(RtError::Security(format!(
            "path escapes project root: {}",
            candidate.display()
        )));
    }
    Ok(canon)
}

pub fn normalize_rel_secure(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RtError::Security(format!("unsafe relative path: {rel}")))
            }
            _ => {}
        }
    }
    Ok(p.to_path_buf())
}

/// Simple, dependency-free command tokenizer. Quotes are honoured; shell
/// operators are rejected by callers unless the user explicitly allows a shell.
pub fn split_command(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.trim().chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if c.is_whitespace() {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn has_shell_meta(command: &str) -> bool {
    command.chars().any(|c| matches!(c, '|' | '&' | ';' | '<' | '>' | '`' | '$' | '\n' | '\r'))
}

pub fn fmt_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{:.1} min", ms as f64 / 60_000.0)
    }
}

pub fn human_bytes(bytes: u64) -> String {
    let b = bytes as f64;
    if b < 1024.0 {
        format!("{bytes} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_removes_secret_values() {
        let input = r#"const api_key = "abcdef1234567890";"#;
        let out = redact_text(input);
        assert!(!out.contains("abcdef1234567890"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn url_credentials_are_redacted() {
        let out = redact_url("postgres://admin:supersecret@localhost/db");
        assert!(!out.contains("supersecret"));
        assert!(out.contains("[REDACTED]@"));
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(normalize_rel_secure("../../etc/passwd").is_err());
        assert!(normalize_rel_secure("src/main.rs").is_ok());
    }

    #[test]
    fn command_splitting() {
        assert_eq!(
            split_command("npm run \"build --prod\""),
            vec!["npm", "run", "build --prod"]
        );
    }
}
