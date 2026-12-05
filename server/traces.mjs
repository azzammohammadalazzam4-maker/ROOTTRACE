import fs from 'node:fs';
import { resolveInside, toPosix } from './util.mjs';

function attrValue(v) {
  if (v === null || v === undefined) return '';
  if (typeof v !== 'object') return v;
  if (v.stringValue !== undefined) return v.stringValue;
  if (v.boolValue !== undefined) return v.boolValue;
  if (v.intValue !== undefined) return Number(v.intValue);
  if (v.doubleValue !== undefined) return Number(v.doubleValue);
  if (Array.isArray(v.arrayValue?.values)) return v.arrayValue.values.map(attrValue);
  if (v.kvlistValue?.values) return Object.fromEntries(v.kvlistValue.values.map((kv) => [kv.key, attrValue(kv.value)]));
  if (typeof v.value === 'string') return v.value;
  return v;
}

function normalizeAttrs(attrs) {
  const out = {};
  if (!attrs) return out;
  if (Array.isArray(attrs)) {
    for (const a of attrs) if (a && a.key) out[a.key] = attrValue(a.value);
  } else if (typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) out[k] = attrValue(v);
  }
  return out;
}

function ns(value, fallbackMs) {
  if (value === undefined || value === null || value === '') {
    return fallbackMs === undefined ? 0 : Math.round(Number(fallbackMs) * 1e6);
  }
  const n = Number(value);
  if (!Number.isFinite(n)) return 0;
  // OTLP uses nanoseconds. Very small values are probably milliseconds.
  return n > 1e15 ? Math.round(n) : n > 1e12 ? Math.round(n * 1e6) : Math.round(n * 1e6);
}

function spanFromOtlp(raw, service) {
  const attrs = normalizeAttrs(raw.attributes);
  const start = ns(raw.startTimeUnixNano);
  let end = ns(raw.endTimeUnixNano);
  if (!end && raw.durationMs !== undefined) end = start + Math.round(Number(raw.durationMs) * 1e6);
  const code = raw.status?.code;
  const status = code === 2 || String(raw.status?.message || '').toLowerCase().includes('error')
    ? 'error' : code === 1 ? 'ok' : (raw.status?.code === undefined ? 'unset' : String(raw.status?.code));
  return {
    trace_id: String(raw.traceId || raw.trace_id || ''),
    span_id: String(raw.spanId || raw.span_id || ''),
    parent_span_id: raw.parentSpanId || raw.parent_span_id || null,
    service: String(service || attrs['service.name'] || raw.service || 'unknown'),
    name: String(raw.name || 'span'),
    start_ns: start,
    end_ns: end,
    duration_ms: Math.max(0, (end - start) / 1e6),
    status,
    attrs,
  };
}

function spanFromSimple(raw) {
  const attrs = normalizeAttrs(raw.attrs || raw.attributes);
  const start = ns(raw.start_ns ?? raw.startTimeUnixNano ?? raw.start, raw.start_ms);
  let end = ns(raw.end_ns ?? raw.endTimeUnixNano ?? raw.end, raw.end_ms);
  if (!end && raw.duration_ms !== undefined) end = start + Math.round(Number(raw.duration_ms) * 1e6);
  if (!end && raw.durationMs !== undefined) end = start + Math.round(Number(raw.durationMs) * 1e6);
  return {
    trace_id: String(raw.trace_id || raw.traceId || ''),
    span_id: String(raw.span_id || raw.spanId || ''),
    parent_span_id: raw.parent_span_id || raw.parentSpanId || null,
    service: String(raw.service || attrs['service.name'] || 'unknown'),
    name: String(raw.name || 'span'),
    start_ns: start,
    end_ns: end,
    duration_ms: Math.max(0, (end - start) / 1e6),
    status: String(raw.status || 'unset'),
    attrs,
  };
}

/** Parse OTLP JSON, a plain span array, or JSON-lines exported spans. */
export function parseTraceText(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return { spans: [], format: 'empty', warnings: ['empty trace input'] };
  let doc = null;
  try { doc = JSON.parse(trimmed); }
  catch {
    const spans = [];
    const warnings = [];
    for (const [i, line] of trimmed.split(/\r?\n/).entries()) {
      if (!line.trim()) continue;
      try {
        const obj = JSON.parse(line);
        spans.push(spanFromSimple(obj));
      } catch { warnings.push(`line ${i + 1} is not valid JSON`); }
    }
    return { spans: spans.filter((s) => s.trace_id && s.span_id), format: 'jsonl', warnings };
  }

  const spans = [];
  const warnings = [];
  if (Array.isArray(doc)) {
    for (const raw of doc) spans.push(spanFromSimple(raw));
    return { spans: spans.filter((s) => s.trace_id && s.span_id), format: 'array', warnings };
  }
  if (doc?.resourceSpans) {
    for (const rs of doc.resourceSpans) {
      const resourceAttrs = normalizeAttrs(rs.resource?.attributes);
      const service = resourceAttrs['service.name'] || 'unknown';
      for (const ss of rs.scopeSpans || rs.instrumentationLibrarySpans || []) {
        for (const raw of ss.spans || []) spans.push(spanFromOtlp(raw, service));
      }
    }
    return { spans: spans.filter((s) => s.trace_id && s.span_id), format: 'otlp-json', warnings };
  }
  if (Array.isArray(doc.spans)) {
    for (const raw of doc.spans) spans.push(spanFromSimple(raw));
    return { spans: spans.filter((s) => s.trace_id && s.span_id), format: 'spans-object', warnings };
  }
  warnings.push('unrecognized trace JSON: expected OTLP resourceSpans, an array of spans, or JSON lines');
  return { spans: [], format: 'unknown', warnings };
}

export function readTraceFile(projectRoot, relative) {
  const file = resolveInside(projectRoot, relative);
  const st = fs.statSync(file);
  if (!st.isFile()) throw Object.assign(new Error('not a file'), { status: 400 });
  if (st.size > 32 * 1024 * 1024) throw Object.assign(new Error('trace file is larger than the 32 MB limit'), { status: 400 });
  return { text: fs.readFileSync(file, 'utf8'), path: toPosix(relative) };
}

export function summarizeSpans(spans, slowThresholdMs = 200) {
  const byTrace = new Map();
  for (const s of spans) {
    let t = byTrace.get(s.trace_id);
    if (!t) {
      t = { trace_id: s.trace_id, spans: [], services: new Set(), errors: 0, start_ns: s.start_ns, end_ns: s.end_ns, root: null };
      byTrace.set(s.trace_id, t);
    }
    t.spans.push(s);
    t.services.add(s.service);
    if (String(s.status).toLowerCase() === 'error') t.errors++;
    t.start_ns = Math.min(t.start_ns, s.start_ns);
    t.end_ns = Math.max(t.end_ns, s.end_ns);
    if (!s.parent_span_id) t.root = s.name;
  }
  const traces = [...byTrace.values()].map((t) => {
    t.spans.sort((a, b) => a.start_ns - b.start_ns || b.duration_ms - a.duration_ms);
    return {
      trace_id: t.trace_id,
      span_count: t.spans.length,
      services: [...t.services].sort(),
      error_count: t.errors,
      root: t.root || t.spans[0]?.name || 'trace',
      start_ns: t.start_ns,
      end_ns: t.end_ns,
      duration_ms: Math.max(0, (t.end_ns - t.start_ns) / 1e6),
      spans: t.spans,
    };
  }).sort((a, b) => b.duration_ms - a.duration_ms);

  const spanIndex = new Map(spans.map((s) => [`${s.trace_id}/${s.span_id}`, s]));
  const edgeMap = new Map();
  for (const s of spans) {
    const parent = s.parent_span_id ? spanIndex.get(`${s.trace_id}/${s.parent_span_id}`) : null;
    if (parent && parent.service !== s.service) {
      const key = `${parent.service}\0${s.service}`;
      const e = edgeMap.get(key) || { from: parent.service, to: s.service, calls: 0, errors: 0 };
      e.calls++;
      if (String(s.status).toLowerCase() === 'error') e.errors++;
      edgeMap.set(key, e);
    }
  }
  const slowest = [...spans].sort((a, b) => b.duration_ms - a.duration_ms).slice(0, 20).map((s) => ({
    trace_id: s.trace_id, span_id: s.span_id, service: s.service, name: s.name,
    duration_ms: s.duration_ms, status: s.status,
  }));
  const services = [...new Set(spans.map((s) => s.service))].sort();

  return {
    trace_count: traces.length,
    span_count: spans.length,
    error_spans: spans.filter((s) => String(s.status).toLowerCase() === 'error').length,
    slow_spans: spans.filter((s) => s.duration_ms >= slowThresholdMs).length,
    slow_threshold_ms: slowThresholdMs,
    services,
    service_edges: [...edgeMap.values()].sort((a, b) => b.calls - a.calls),
    slowest,
    traces,
    notes: [
      'Durations are computed from real span start/end timestamps in the supplied trace data.',
      'Service edges are inferred only when a child span and its parent span belong to different services.',
    ],
  };
}
