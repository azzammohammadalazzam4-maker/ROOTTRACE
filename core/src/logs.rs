//! Log ingestion and grouping.
//!
//! Supports JSON-lines, logfmt-ish key/value logs, common plain-text log lines
//! and continuation stack traces. Parsing is intentionally conservative: when
//! a field cannot be identified it is preserved in `raw` instead of being
//! invented.

use crate::error::{Result, RtError};
use crate::model::{LogEvent, LogGroup, LogSummary, Severity};
#[cfg(feature = "native")]
use crate::storage::Storage;
use crate::util::{first_line, now_rfc3339, redact_text, rt_id, truncate};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

static PLAIN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?x)
        ^\s*
        (?:\[(?P<ts1>[^\]]{8,40})\]|(?P<ts2>\d{4}-\d{2}-\d{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?(?:Z|[+-][0-9:]{2,5})?))?
        \s*[|\- ]?\s*
        (?:\[(?P<lv1>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL|SEVERE)\]|(?P<lv2>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL|SEVERE))\b
        \s*[:\-|]?\s*
        (?P<msg>.*)$"#,
    )
    .expect("plain log regex")
});

static SYSLOG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$",
    )
    .expect("syslog regex")
});

static KV_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)=(?:"(?P<qval>[^"]*)"|(?P<val>[^\s]+))"#)
        .expect("kv regex")
});

static UUID_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("uuid")
});
static LONGHEX_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[0-9a-fA-F]{16,}\b").expect("hex"));
static NUM_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d+(?:\.\d+)?\b").expect("num"));
static IP_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b").expect("ip"));
static STACK_LINE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*(?:at\s+|File\s+"|Caused by:|Traceback\b|\.{3}\s+\d+\s+more)"#)
        .expect("stack")
});

pub fn severity_from_level(level: &str) -> Severity {
    match level.trim().to_ascii_lowercase().as_str() {
        "fatal" | "critical" | "crit" | "panic" | "severe" => Severity::Critical,
        "error" | "err" => Severity::High,
        "warn" | "warning" => Severity::Medium,
        "info" | "notice" => Severity::Low,
        _ => Severity::Info,
    }
}

fn value_str(value: &Value, keys: &[&str]) -> Option<String> {
    let obj = value.as_object()?;
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(s) = v.as_str() {
                return Some(s.to_string());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
            if let Some(n) = v.as_f64() {
                return Some(n.to_string());
            }
            if let Some(b) = v.as_bool() {
                return Some(b.to_string());
            }
            if let Some(s) = v
                .get("stringValue")
                .and_then(|inner| inner.as_str())
                .or_else(|| v.get("value").and_then(|inner| inner.as_str()))
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn first_line_of_json(value: &Value) -> LogEvent {
    let raw = serde_json::to_string(value).unwrap_or_default();
    let level_text = value_str(
        value,
        &["level", "severity", "severityText", "lvl", "log.level", "levelname"],
    )
    .unwrap_or_else(|| "info".into());
    let level = severity_from_level(&level_text);
    let message = value_str(
        value,
        &["message", "msg", "event", "log", "text", "description", "body"],
    )
    .unwrap_or_else(|| first_line(&raw));
    let timestamp = value_str(
        value,
        &[
            "timestamp",
            "time",
            "ts",
            "@timestamp",
            "datetime",
            "date",
            "timeUnixNano",
            "observedTimeUnixNano",
        ],
    );
    let trace_id = value_str(
        value,
        &[
            "trace_id",
            "traceId",
            "trace",
            "trace_id_hex",
            "logging.googleapis.com/trace",
        ],
    );
    let request_id = value_str(
        value,
        &["request_id", "requestId", "req_id", "correlation_id", "correlationId"],
    );
    let service = value_str(
        value,
        &["service", "service_name", "serviceName", "logger", "name", "resource"],
    );
    let stack = value_str(
        value,
        &["stack", "stacktrace", "stack_trace", "traceback", "exception"],
    );
    let file_ref = value_str(value, &["file", "file_path", "filename", "source"]);
    let line_ref = value_str(value, &["line", "line_number", "lineNumber"])
        .and_then(|v| v.parse::<u32>().ok());

    LogEvent {
        id: rt_id(&["log", &raw, &now_rfc3339()]),
        project_id: String::new(),
        timestamp,
        level,
        message: truncate(&redact_text(&message), 2000),
        source: "json".into(),
        trace_id,
        request_id,
        service,
        file_ref,
        line_ref,
        stack: stack.map(|s| truncate(&redact_text(&s), 8000)),
        raw: truncate(&redact_text(&raw), 4000),
    }
}

fn parse_kv(line: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for cap in KV_RE.captures_iter(line) {
        let key = cap.name("key").map(|m| m.as_str()).unwrap_or("");
        let val = cap
            .name("qval")
            .or_else(|| cap.name("val"))
            .map(|m| m.as_str())
            .unwrap_or("");
        if !key.is_empty() {
            map.insert(key.to_ascii_lowercase(), val.to_string());
        }
    }
    map
}

fn parse_plain(line: &str) -> Option<LogEvent> {
    if let Some(cap) = PLAIN_RE.captures(line) {
        let timestamp = cap
            .name("ts1")
            .or_else(|| cap.name("ts2"))
            .map(|m| m.as_str().trim().to_string());
        let level_text = cap
            .name("lv1")
            .or_else(|| cap.name("lv2"))
            .map(|m| m.as_str())
            .unwrap_or("info");
        let message = cap.name("msg").map(|m| m.as_str()).unwrap_or("").trim();
        return Some(LogEvent {
            id: String::new(),
            project_id: String::new(),
            timestamp,
            level: severity_from_level(level_text),
            message: truncate(&redact_text(message), 2000),
            source: "text".into(),
            trace_id: None,
            request_id: None,
            service: None,
            file_ref: None,
            line_ref: None,
            stack: None,
            raw: truncate(&redact_text(line), 4000),
        });
    }
    if let Some(cap) = SYSLOG_RE.captures(line) {
        return Some(LogEvent {
            id: String::new(),
            project_id: String::new(),
            timestamp: cap.name("ts").map(|m| m.as_str().to_string()),
            level: Severity::Low,
            message: truncate(
                &redact_text(cap.name("msg").map(|m| m.as_str()).unwrap_or("")),
                2000,
            ),
            source: format!(
                "syslog:{}",
                cap.name("app").map(|m| m.as_str()).unwrap_or("unknown")
            ),
            trace_id: None,
            request_id: None,
            service: cap.name("app").map(|m| m.as_str().to_string()),
            file_ref: None,
            line_ref: None,
            stack: None,
            raw: truncate(&redact_text(line), 4000),
        });
    }
    let kv = parse_kv(line);
    if !kv.is_empty() {
        let level_text = kv
            .get("level")
            .or_else(|| kv.get("severity"))
            .or_else(|| kv.get("lvl"))
            .cloned()
            .unwrap_or_else(|| "info".into());
        let message = kv
            .get("msg")
            .or_else(|| kv.get("message"))
            .cloned()
            .unwrap_or_else(|| line.to_string());
        return Some(LogEvent {
            id: String::new(),
            project_id: String::new(),
            timestamp: kv
                .get("ts")
                .or_else(|| kv.get("time"))
                .or_else(|| kv.get("timestamp"))
                .cloned(),
            level: severity_from_level(&level_text),
            message: truncate(&redact_text(&message), 2000),
            source: "logfmt".into(),
            trace_id: kv.get("trace_id").or_else(|| kv.get("trace")).cloned(),
            request_id: kv
                .get("request_id")
                .or_else(|| kv.get("requestid"))
                .cloned(),
            service: kv.get("service").cloned(),
            file_ref: kv.get("file").cloned(),
            line_ref: kv.get("line").and_then(|v| v.parse::<u32>().ok()),
            stack: kv.get("stack").cloned(),
            raw: truncate(&redact_text(line), 4000),
        });
    }
    None
}

/// Parse log text. The project id is attached to every event.
pub fn ingest_text(project_id: &str, source: &str, text: &str) -> Vec<LogEvent> {
    let mut events: Vec<LogEvent> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            if let Some(last) = events.last_mut() {
                if last.stack.is_some() {
                    if let Some(stack) = last.stack.as_mut() {
                        stack.push('\n');
                    }
                }
            }
            continue;
        }
        if STACK_LINE_RE.is_match(line) {
            if let Some(last) = events.last_mut() {
                let stack = last.stack.get_or_insert_with(String::new);
                if !stack.is_empty() {
                    stack.push('\n');
                }
                stack.push_str(&redact_text(line));
                let raw = &mut last.raw;
                if raw.len() < 4000 {
                    raw.push('\n');
                    raw.push_str(&redact_text(line));
                }
                continue;
            }
        }
        let trimmed = line.trim();
        let parsed = if trimmed.starts_with('{') {
            serde_json::from_str::<Value>(trimmed)
                .ok()
                .map(|v| first_line_of_json(&v))
        } else {
            None
        };
        let mut event = match parsed.or_else(|| parse_plain(line)) {
            Some(e) => e,
            None => LogEvent {
                id: String::new(),
                project_id: String::new(),
                timestamp: None,
                level: Severity::Low,
                message: truncate(&redact_text(trimmed), 2000),
                source: "text".into(),
                trace_id: None,
                request_id: None,
                service: None,
                file_ref: None,
                line_ref: None,
                stack: None,
                raw: truncate(&redact_text(line), 4000),
            },
        };
        event.project_id = project_id.to_string();
        event.source = format!("{source}:{}", event.source);
        if event.id.is_empty() {
            event.id = rt_id(&[
                project_id,
                source,
                &idx.to_string(),
                &event.message,
                event.timestamp.as_deref().unwrap_or(""),
            ]);
        }
        events.push(event);
        if events.len() >= 200_000 {
            break;
        }
    }
    events
}

/// Read a log file with a size limit and ingest it.
#[cfg(feature = "native")]
pub fn ingest_file(
    storage: &Storage,
    project_id: &str,
    path: &Path,
    max_bytes: u64,
) -> Result<LogSummary> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| RtError::InvalidPath(format!("{}: {e}", path.display())))?;
    if metadata.len() > max_bytes {
        return Err(RtError::InvalidInput(format!(
            "log file is {} bytes; limit is {} bytes",
            metadata.len(),
            max_bytes
        )));
    }
    let bytes = std::fs::read(path)?;
    if crate::util::is_binary(&bytes) {
        return Err(RtError::InvalidInput(
            "log file looks binary; refusing to parse it as text".into(),
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    let source = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("log")
        .to_string();
    let events = ingest_text(project_id, &source, &text);
    storage.insert_logs(&events)?;
    Ok(summarize(project_id, &events))
}

/// Group events by a normalized fingerprint. The fingerprint masks volatile
/// values (ids, numbers, addresses) so that repeated failures group together.
pub fn summarize(project_id: &str, events: &[LogEvent]) -> LogSummary {
    let mut groups: BTreeMap<String, LogGroup> = BTreeMap::new();
    let mut levels: BTreeMap<String, u64> = BTreeMap::new();
    let mut traces: BTreeSet<String> = BTreeSet::new();
    for e in events {
        *levels.entry(e.level.as_str().to_string()).or_insert(0) += 1;
        if let Some(t) = &e.trace_id {
            if !t.is_empty() {
                traces.insert(t.clone());
            }
        }
        let fingerprint = fingerprint(&e.message);
        let g = groups.entry(fingerprint.clone()).or_insert_with(|| LogGroup {
            fingerprint: fingerprint.clone(),
            level: e.level,
            count: 0,
            message: e.message.clone(),
            first_seen: e.timestamp.clone(),
            last_seen: e.timestamp.clone(),
            trace_ids: Vec::new(),
            sample_stack: None,
        });
        g.count += 1;
        if e.level < g.level {
            g.level = e.level;
        }
        if g.first_seen.is_none() || e.timestamp.is_some() && e.timestamp < g.first_seen {
            g.first_seen = e.timestamp.clone();
        }
        if e.timestamp.is_some() && (g.last_seen.is_none() || e.timestamp > g.last_seen) {
            g.last_seen = e.timestamp.clone();
        }
        if let Some(t) = &e.trace_id {
            if !g.trace_ids.contains(t) && g.trace_ids.len() < 20 {
                g.trace_ids.push(t.clone());
            }
        }
        if g.sample_stack.is_none() && e.stack.is_some() {
            g.sample_stack = e.stack.clone();
        }
    }
    let mut groups: Vec<LogGroup> = groups.into_values().collect();
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.message.cmp(&b.message)));
    let mut notes = vec![
        "Grouping is based on a normalized message fingerprint; values such as ids and numbers are masked. It is not a semantic event schema.".into(),
    ];
    if events.len() >= 200_000 {
        notes.push("Ingestion stopped at the 200,000 event safety limit for this file.".into());
    }
    LogSummary {
        events_ingested: events.len() as u64,
        groups,
        levels: levels.into_iter().collect(),
        trace_count: traces.len() as u64,
        notes,
    }
}

pub fn fingerprint(message: &str) -> String {
    let mut s = message.to_string();
    s = UUID_RE.replace_all(&s, "<uuid>").to_string();
    s = IP_RE.replace_all(&s, "<ip>").to_string();
    s = LONGHEX_RE.replace_all(&s, "<hex>").to_string();
    s = NUM_RE.replace_all(&s, "<n>").to_string();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    rt_id(&["log-fingerprint", &s.to_ascii_lowercase()])
}

#[cfg(feature = "native")]
pub fn list_project_logs(storage: &Storage, project_id: &str, limit: usize) -> Result<Vec<LogEvent>> {
    storage.load_logs(project_id, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_lines() {
        let text = r#"{"level":"error","msg":"boom 42","trace_id":"abc","service":"api","time":"2025-01-01T00:00:00Z"}
{"level":"info","message":"ok"}
"#;
        let events = ingest_text("p", "app.log", text);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level, Severity::High);
        assert_eq!(events[0].service.as_deref(), Some("api"));
        assert_eq!(events[1].level, Severity::Low);
    }

    #[test]
    fn parses_plain_and_stack() {
        let text = "2025-02-03T04:05:06Z ERROR payment failed\n    at charge (src/pay.ts:10:2)\n";
        let events = ingest_text("p", "app.log", text);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, Severity::High);
        assert!(events[0].stack.as_deref().unwrap_or("").contains("src/pay.ts"));
    }

    #[test]
    fn groups_volatile_values() {
        let a = fingerprint("request 123 failed for user 550e8400-e29b-41d4-a716-446655440000");
        let b = fingerprint("request 999 failed for user 00000000-0000-0000-0000-000000000000");
        assert_eq!(a, b);
    }
}
