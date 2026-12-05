//! Trace ingestion for local OpenTelemetry, Jaeger and Chrome trace exports.
//!
//! Input files are treated as data. Only known fields are interpreted; unknown
//! attributes are preserved as JSON on the span.

use crate::error::{Result, RtError};
use crate::model::{ServiceEdge, Span, TraceSummary};
#[cfg(feature = "native")]
use crate::storage::Storage;
use crate::util::truncate;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn as_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().map(|v| v as i64))
        .or_else(|| value.as_str().and_then(|s| s.parse::<i64>().ok()))
        .or_else(|| value.as_f64().map(|v| v as i64))
}

fn as_f64(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_i64().map(|v| v as f64))
        .or_else(|| value.as_str().and_then(|s| s.parse::<f64>().ok()))
}

fn str_of(value: &Value, keys: &[&str]) -> Option<String> {
    let obj = value.as_object()?;
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(s) = v.as_str() {
                return Some(s.to_string());
            }
            if let Some(n) = v.as_i64() {
                return Some(n.to_string());
            }
        }
    }
    None
}

fn attr_map(value: Option<&Value>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    if let Some(Value::Array(items)) = value {
        for item in items {
            let key = item.get("key").and_then(|v| v.as_str());
            if let Some(key) = key {
                let val = item
                    .get("value")
                    .map(|v| {
                        v.get("stringValue")
                            .or_else(|| v.get("intValue"))
                            .or_else(|| v.get("doubleValue"))
                            .or_else(|| v.get("boolValue"))
                            .cloned()
                            .unwrap_or_else(|| v.clone())
                    })
                    .unwrap_or(Value::Null);
                out.insert(key.to_string(), val);
            }
        }
    } else if let Some(Value::Object(map)) = value {
        for (k, v) in map {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn resource_service(resource_spans: &Value) -> String {
    resource_spans
        .get("resource")
        .and_then(|r| r.get("attributes"))
        .and_then(|v| {
            attr_map(Some(v))
                .get("service.name")
                .and_then(|v| v.as_str().map(str::to_string))
        })
        .unwrap_or_else(|| "unknown".into())
}

fn normalize_time_ns(value: i64) -> i64 {
    // Heuristics for the common timestamp units. OTLP is nanoseconds; some
    // exporters emit microseconds or milliseconds despite the field name.
    let abs = value.unsigned_abs();
    if abs >= 100_000_000_000_000_000 {
        value
    } else if abs >= 100_000_000_000_000 {
        value.saturating_mul(1_000)
    } else if abs >= 100_000_000_000 {
        value.saturating_mul(1_000_000)
    } else {
        value.saturating_mul(1_000_000_000)
    }
}

fn parse_otlp(doc: &Value, out: &mut Vec<Span>) {
    let Some(resources) = doc.get("resourceSpans").and_then(|v| v.as_array()) else {
        return;
    };
    for rs in resources {
        let service = resource_service(rs);
        let scopes = rs
            .get("scopeSpans")
            .or_else(|| rs.get("instrumentationLibrarySpans"))
            .and_then(|v| v.as_array());
        if let Some(scopes) = scopes {
            for scope in scopes {
                if let Some(spans) = scope.get("spans").and_then(|v| v.as_array()) {
                    for s in spans {
                        let trace_id = str_of(s, &["traceId", "trace_id"]).unwrap_or_default();
                        let span_id = str_of(s, &["spanId", "span_id"]).unwrap_or_default();
                        if trace_id.is_empty() || span_id.is_empty() {
                            continue;
                        }
                        let start = as_i64(s.get("startTimeUnixNano").unwrap_or(&Value::Null))
                            .map(normalize_time_ns)
                            .unwrap_or(0);
                        let end = as_i64(s.get("endTimeUnixNano").unwrap_or(&Value::Null))
                            .map(normalize_time_ns)
                            .unwrap_or(start);
                        let status = s
                            .get("status")
                            .and_then(|st| st.get("code"))
                            .and_then(|c| {
                                c.as_i64().or_else(|| c.as_str().map(|s| match s {
                                    "STATUS_CODE_ERROR" | "ERROR" | "2" => 2,
                                    "STATUS_CODE_OK" | "OK" | "1" => 1,
                                    _ => 0,
                                }))
                            })
                            .unwrap_or(0);
                        let status_text = match status {
                            2 => "error",
                            1 => "ok",
                            _ => "unset",
                        };
                        out.push(Span {
                            trace_id,
                            span_id,
                            parent_span_id: str_of(s, &["parentSpanId", "parent_span_id"])
                                .filter(|v| !v.is_empty()),
                            service: str_of(s, &["serviceName"])
                                .unwrap_or_else(|| service.clone()),
                            name: str_of(s, &["name", "operationName"])
                                .unwrap_or_else(|| "span".into()),
                            start_ns: start,
                            end_ns: end,
                            duration_ms: ((end.saturating_sub(start)) as f64) / 1_000_000.0,
                            status: status_text.into(),
                            attrs: s.get("attributes").cloned().unwrap_or(Value::Null),
                        });
                    }
                }
            }
        }
    }
}

fn parse_jaeger(doc: &Value, out: &mut Vec<Span>) {
    let Some(data) = doc.get("data").and_then(|v| v.as_array()) else {
        return;
    };
    for trace in data {
        let Some(spans) = trace.get("spans").and_then(|v| v.as_array()) else {
            continue;
        };
        for s in spans {
            let trace_id = str_of(s, &["traceID", "traceId"]).unwrap_or_default();
            let span_id = str_of(s, &["spanID", "spanId"]).unwrap_or_default();
            if trace_id.is_empty() || span_id.is_empty() {
                continue;
            }
            let start_us = as_i64(s.get("startTime").unwrap_or(&Value::Null)).unwrap_or(0);
            let duration_us = as_i64(s.get("duration").unwrap_or(&Value::Null)).unwrap_or(0);
            let start_ns = start_us.saturating_mul(1_000);
            let end_ns = start_ns.saturating_add(duration_us.saturating_mul(1_000));
            let service = s
                .get("process")
                .and_then(|p| p.get("serviceName"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let tags = s.get("tags").cloned().unwrap_or(Value::Null);
            let mut status = "unset".to_string();
            if let Value::Array(tags) = &tags {
                for tag in tags {
                    if tag.get("key").and_then(|v| v.as_str()) == Some("error") {
                        let is_err = tag
                            .get("value")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if is_err {
                            status = "error".into();
                        }
                    }
                }
            }
            out.push(Span {
                trace_id,
                span_id,
                parent_span_id: str_of(s, &["parentSpanID", "parentSpanId"])
                    .filter(|v| !v.is_empty()),
                service: truncate(service, 200),
                name: str_of(s, &["operationName", "name"]).unwrap_or_else(|| "span".into()),
                start_ns,
                end_ns,
                duration_ms: duration_us as f64 / 1000.0,
                status,
                attrs: tags,
            });
        }
    }
}

fn parse_chrome(doc: &Value, out: &mut Vec<Span>) {
    let Some(events) = doc.get("traceEvents").and_then(|v| v.as_array()) else {
        return;
    };
    let mut synthetic = 0u64;
    for e in events {
        if e.get("ph").and_then(|v| v.as_str()) != Some("X") {
            continue;
        }
        let ts = as_i64(e.get("ts").unwrap_or(&Value::Null)).unwrap_or(0);
        let dur = as_i64(e.get("dur").unwrap_or(&Value::Null)).unwrap_or(0);
        if ts == 0 || dur == 0 {
            continue;
        }
        synthetic += 1;
        let pid = e.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
        let tid = e.get("tid").and_then(|v| v.as_i64()).unwrap_or(0);
        let start_ns = ts.saturating_mul(1_000);
        let end_ns = start_ns.saturating_add(dur.saturating_mul(1_000));
        out.push(Span {
            trace_id: format!("chrome-{pid}"),
            span_id: format!("chrome-{synthetic}"),
            parent_span_id: None,
            service: format!("pid-{pid}"),
            name: str_of(e, &["name", "cat"]).unwrap_or_else(|| "event".into()),
            start_ns,
            end_ns,
            duration_ms: dur as f64 / 1000.0,
            status: "unset".into(),
            attrs: serde_json::json!({"pid": pid, "tid": tid, "cat": e.get("cat")}),
        });
    }
}

fn parse_generic(doc: &Value, out: &mut Vec<Span>) {
    let array = if let Some(a) = doc.as_array() {
        a.clone()
    } else if let Some(a) = doc.get("spans").and_then(|v| v.as_array()) {
        a.clone()
    } else {
        return;
    };
    for s in &array {
        let trace_id = str_of(s, &["traceId", "trace_id", "traceID"]).unwrap_or_default();
        let span_id = str_of(s, &["spanId", "span_id", "spanID", "id"]).unwrap_or_default();
        if trace_id.is_empty() || span_id.is_empty() {
            continue;
        }
        let start = as_i64(
            s.get("startTimeUnixNano")
                .or_else(|| s.get("start_ns"))
                .or_else(|| s.get("startTime"))
                .unwrap_or(&Value::Null),
        )
        .map(normalize_time_ns)
        .unwrap_or(0);
        let end = as_i64(
            s.get("endTimeUnixNano")
                .or_else(|| s.get("end_ns"))
                .or_else(|| s.get("endTime"))
                .unwrap_or(&Value::Null),
        )
        .map(normalize_time_ns)
        .unwrap_or(start);
        out.push(Span {
            trace_id,
            span_id,
            parent_span_id: str_of(s, &["parentSpanId", "parent_span_id", "parentSpanID"])
                .filter(|v| !v.is_empty()),
            service: str_of(s, &["service", "serviceName", "service_name"])
                .unwrap_or_else(|| "unknown".into()),
            name: str_of(s, &["name", "operationName", "operation"]).unwrap_or_else(|| "span".into()),
            start_ns: start,
            end_ns: end,
            duration_ms: ((end.saturating_sub(start)) as f64) / 1_000_000.0,
            status: str_of(s, &["status", "statusCode"]).unwrap_or_else(|| "unset".into()),
            attrs: s.get("attributes").cloned().unwrap_or(Value::Null),
        });
    }
}

pub fn parse_trace_json(text: &str) -> Result<Vec<Span>> {
    let doc: Value = serde_json::from_str(text)?;
    let mut spans = Vec::new();
    parse_otlp(&doc, &mut spans);
    if spans.is_empty() {
        parse_jaeger(&doc, &mut spans);
    }
    if spans.is_empty() {
        parse_chrome(&doc, &mut spans);
    }
    if spans.is_empty() {
        parse_generic(&doc, &mut spans);
    }
    // The same file may contain a generic array; avoid duplicate spans.
    let mut seen = BTreeSet::new();
    spans.retain(|s| seen.insert((s.trace_id.clone(), s.span_id.clone())));
    Ok(spans)
}

pub fn summarize(spans: &[Span], slow_threshold_ms: f64) -> TraceSummary {
    let mut traces = BTreeSet::new();
    let mut failed = 0u64;
    let mut slow = Vec::new();
    let mut by_trace: BTreeMap<String, Vec<&Span>> = BTreeMap::new();
    for s in spans {
        traces.insert(s.trace_id.clone());
        if s.status.eq_ignore_ascii_case("error")
            || s.status.eq_ignore_ascii_case("failed")
            || s.status.eq_ignore_ascii_case("2")
        {
            failed += 1;
        }
        if s.duration_ms >= slow_threshold_ms {
            slow.push(s.clone());
        }
        by_trace.entry(s.trace_id.clone()).or_default().push(s);
    }
    slow.sort_by(|a, b| {
        b.duration_ms
            .partial_cmp(&a.duration_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    slow.truncate(50);

    let mut edges: BTreeMap<(String, String), ServiceEdge> = BTreeMap::new();
    for spans in by_trace.values() {
        let map: BTreeMap<&str, &Span> = spans
            .iter()
            .map(|s| (s.span_id.as_str(), *s))
            .collect();
        for s in spans {
            if let Some(parent_id) = &s.parent_span_id {
                if let Some(parent) = map.get(parent_id.as_str()) {
                    if parent.service != s.service {
                        let e = edges
                            .entry((parent.service.clone(), s.service.clone()))
                            .or_insert_with(|| ServiceEdge {
                                from: parent.service.clone(),
                                to: s.service.clone(),
                                calls: 0,
                                errors: 0,
                            });
                        e.calls += 1;
                        if s.status.eq_ignore_ascii_case("error") {
                            e.errors += 1;
                        }
                    }
                }
            }
        }
    }
    let mut service_map: Vec<ServiceEdge> = edges.into_values().collect();
    service_map.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.from.cmp(&b.from)));

    let mut notes = vec![
        format!(
            "Slow-span threshold: {:.0} ms. Duration comes from the trace timestamps; clock skew between services is not corrected.",
            slow_threshold_ms
        ),
        "Service edges are inferred from parent/child span relationships in the same trace.".into(),
    ];
    if spans.is_empty() {
        notes.push(
            "No spans were recognized. Supported shapes: OTLP JSON (resourceSpans), Jaeger JSON, Chrome traceEvents, or an array of span objects."
                .into(),
        );
    }

    TraceSummary {
        spans: spans.len() as u64,
        traces: traces.len() as u64,
        failed_spans: failed,
        slow_spans: slow,
        service_map,
        notes,
    }
}

#[cfg(feature = "native")]
pub fn ingest_file(
    storage: &Storage,
    project_id: &str,
    path: &Path,
    max_bytes: u64,
) -> Result<TraceSummary> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| RtError::InvalidPath(format!("{}: {e}", path.display())))?;
    if metadata.len() > max_bytes {
        return Err(RtError::InvalidInput(format!(
            "trace file is {} bytes; limit is {} bytes",
            metadata.len(),
            max_bytes
        )));
    }
    let text = std::fs::read_to_string(path)?;
    let spans = parse_trace_json(&text)?;
    storage.insert_spans_for(project_id, &spans)?;
    Ok(summarize(&spans, 100.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_otlp() {
        let text = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"api"}}]},"scopeSpans":[{"spans":[{"traceId":"t1","spanId":"s1","parentSpanId":"","name":"GET /x","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000150000000","status":{"code":2}}]}]}]}"#;
        let spans = parse_trace_json(text).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].service, "api");
        assert_eq!(spans[0].status, "error");
        assert!((spans[0].duration_ms - 150.0).abs() < 1.0);
    }

    #[test]
    fn parses_chrome() {
        let text = r#"{"traceEvents":[{"ph":"X","name":"task","ts":1000000,"dur":5000,"pid":1,"tid":2}]}"#;
        let spans = parse_trace_json(text).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].duration_ms, 5.0);
    }

    #[test]
    fn infers_service_edges() {
        let spans = vec![
            Span {
                trace_id: "t".into(),
                span_id: "a".into(),
                parent_span_id: None,
                service: "web".into(),
                name: "root".into(),
                start_ns: 0,
                end_ns: 10_000_000,
                duration_ms: 10.0,
                status: "ok".into(),
                attrs: Value::Null,
            },
            Span {
                trace_id: "t".into(),
                span_id: "b".into(),
                parent_span_id: Some("a".into()),
                service: "db".into(),
                name: "query".into(),
                start_ns: 0,
                end_ns: 5_000_000,
                duration_ms: 5.0,
                status: "error".into(),
                attrs: Value::Null,
            },
        ];
        let summary = summarize(&spans, 100.0);
        assert_eq!(summary.service_map.len(), 1);
        assert_eq!(summary.service_map[0].errors, 1);
        assert_eq!(summary.failed_spans, 1);
    }
}
