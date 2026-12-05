//! Optional local LLM integration (Ollama-compatible HTTP API).
//!
//! This is disabled by default and only accepts loopback endpoints. No remote
//! provider, API key, telemetry or automatic code execution is involved. The
//! rest of ROOTTRACE works fully without this module.

use crate::error::{Result, RtError};
use crate::model::{AiSettings, AiSuggestion, AiTestResult};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

struct Endpoint {
    host: String,
    port: u16,
    path: String,
}

fn parse_endpoint(base_url: &str, api_path: &str) -> Result<Endpoint> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        RtError::InvalidInput(
            "the local AI endpoint must use http:// on the loopback interface; TLS/remote endpoints are not supported"
                .into(),
        )
    })?;
    let (authority, base_path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']').ok_or_else(|| {
            RtError::InvalidInput("invalid IPv6 endpoint authority".into())
        })?;
        let host = &stripped[..end];
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(80);
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
            (h.to_string(), p.parse::<u16>().unwrap_or(80))
        } else {
            (authority.to_string(), 80)
        }
    } else {
        (authority.to_string(), 80)
    };
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !loopback {
        return Err(RtError::Security(format!(
            "local AI endpoint `{host}` is not loopback. ROOTTRACE only talks to a local model on 127.0.0.1, localhost or ::1."
        )));
    }
    let mut path = String::new();
    path.push_str(base_path.trim_end_matches('/'));
    path.push_str(api_path);
    if path.is_empty() {
        path.push('/');
    }
    Ok(Endpoint { host, port, path })
}

fn http_request(
    method: &str,
    settings: &AiSettings,
    api_path: &str,
    body: Option<&Value>,
) -> Result<(u16, String)> {
    if !settings.enabled {
        return Err(RtError::InvalidInput(
            "local AI is disabled in settings".into(),
        ));
    }
    let endpoint = parse_endpoint(&settings.base_url, api_path)?;
    let timeout = Duration::from_secs(settings.timeout_secs.clamp(2, 600));
    let addrs: Vec<_> = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| RtError::Other(format!("could not resolve local AI endpoint: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(RtError::Other("local AI endpoint resolved to no addresses".into()));
    }
    let mut stream = TcpStream::connect_timeout(&addrs[0], Duration::from_secs(3))
        .map_err(|e| RtError::ToolUnavailable(format!("local AI endpoint is not reachable: {e}")))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let body_text = body.map(|b| b.to_string()).unwrap_or_default();
    let host_header = if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let request = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ROOTTRACE/{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint.path,
        crate::VERSION,
        body_text.as_bytes().len(),
        body_text
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let raw = String::from_utf8_lossy(&raw);
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .ok_or_else(|| RtError::Parse("invalid HTTP response from local AI endpoint".into()))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RtError::Parse("missing HTTP status from local AI endpoint".into()))?;
    let lower_head = head.to_ascii_lowercase();
    let body = if lower_head.contains("transfer-encoding: chunked") {
        decode_chunked(body)?
    } else {
        body.to_string()
    };
    Ok((status, body))
}

fn decode_chunked(input: &str) -> Result<String> {
    let mut out = String::new();
    let mut rest = input;
    loop {
        let Some(pos) = rest.find("\r\n") else { break };
        let size_line = &rest[..pos];
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| RtError::Parse("invalid chunked response".into()))?;
        rest = &rest[pos + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return Err(RtError::Parse("truncated chunked response".into()));
        }
        out.push_str(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with("\r\n") {
            rest = &rest[2..];
        }
    }
    Ok(out)
}

pub fn test_connection(settings: &AiSettings) -> AiTestResult {
    if !settings.enabled {
        return AiTestResult {
            ok: false,
            models: Vec::new(),
            detail: "Local AI is disabled in Settings. Enable it only if a local Ollama-compatible server is running."
                .into(),
        };
    }
    match http_request("GET", settings, "/api/tags", None) {
        Ok((status, body)) => {
            if status != 200 {
                return AiTestResult {
                    ok: false,
                    models: Vec::new(),
                    detail: format!(
                        "local endpoint returned HTTP {status}: {}",
                        crate::util::truncate(&body, 500)
                    ),
                };
            }
            match serde_json::from_str::<Value>(&body) {
                Ok(value) => {
                    let models = value
                        .get("models")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| {
                                    m.get("name")
                                        .and_then(|v| v.as_str())
                                        .map(str::to_string)
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    AiTestResult {
                        ok: true,
                        detail: if models.is_empty() {
                            "localhost endpoint responded but no models are installed.".into()
                        } else {
                            format!("localhost endpoint responded with {} model(s).", models.len())
                        },
                        models,
                    }
                }
                Err(e) => AiTestResult {
                    ok: false,
                    models: Vec::new(),
                    detail: format!("response was not valid JSON: {e}"),
                },
            }
        }
        Err(e) => AiTestResult {
            ok: false,
            models: Vec::new(),
            detail: e.to_string(),
        },
    }
}

/// Ask a local model for a diagnostic suggestion. The caller decides whether
/// to show the text; ROOTTRACE never applies an LLM answer as a repair.
pub fn suggest(settings: &AiSettings, prompt: &str) -> AiSuggestion {
    if !settings.enabled {
        return AiSuggestion {
            ok: false,
            text: String::new(),
            model: settings.model.clone(),
            note: "Local AI is disabled. Deterministic analysis is still available.".into(),
        };
    }
    if settings.allow_remote {
        return AiSuggestion {
            ok: false,
            text: String::new(),
            model: settings.model.clone(),
            note: "Remote AI is not supported. ROOTTRACE only permits a loopback endpoint.".into(),
        };
    }
    if prompt.trim().is_empty() {
        return AiSuggestion {
            ok: false,
            text: String::new(),
            model: settings.model.clone(),
            note: "The prompt is empty.".into(),
        };
    }
    let body = json!({
        "model": settings.model,
        "prompt": prompt,
        "stream": false,
        "options": {"temperature": 0.1}
    });
    match http_request("POST", settings, "/api/generate", Some(&body)) {
        Ok((status, text)) => {
            if status != 200 {
                return AiSuggestion {
                    ok: false,
                    text: String::new(),
                    model: settings.model.clone(),
                    note: format!(
                        "local endpoint returned HTTP {status}: {}",
                        crate::util::truncate(&text, 500)
                    ),
                };
            }
            match serde_json::from_str::<Value>(&text) {
                Ok(value) => {
                    let answer = value
                        .get("response")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    AiSuggestion {
                        ok: !answer.is_empty(),
                        text: answer,
                        model: settings.model.clone(),
                        note: "Generated by a local model. Treat it as a hypothesis, not verified evidence; ROOTTRACE did not execute or apply it."
                            .into(),
                    }
                }
                Err(e) => AiSuggestion {
                    ok: false,
                    text: String::new(),
                    model: settings.model.clone(),
                    note: format!("response was not valid JSON: {e}"),
                },
            }
        }
        Err(e) => AiSuggestion {
            ok: false,
            text: String::new(),
            model: settings.model.clone(),
            note: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_remote_endpoint() {
        let settings = AiSettings {
            enabled: true,
            base_url: "http://example.com:11434".into(),
            ..Default::default()
        };
        let result = test_connection(&settings);
        assert!(!result.ok);
        assert!(result.detail.contains("loopback"));
    }

    #[test]
    fn parses_loopback_endpoint() {
        let e = parse_endpoint("http://127.0.0.1:11434", "/api/tags").unwrap();
        assert_eq!(e.host, "127.0.0.1");
        assert_eq!(e.port, 11434);
        assert_eq!(e.path, "/api/tags");
    }
}
