import crypto from 'node:crypto';

const LEVELS = {
  fatal: 'critical', critical: 'critical', crit: 'critical', panic: 'critical', severe: 'critical',
  error: 'high', err: 'high', warn: 'medium', warning: 'medium',
  info: 'low', notice: 'low', debug: 'info', trace: 'info',
};
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const STACK = /^\s*(?:at\s+|File\s+"|Caused by:|Traceback\b|\.{3}\s+\d+\s+more)/;
const PLAIN = /^\s*(?:\[([^\]]{8,40})\]|(\d{4}-\d{2}-\d{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,]\d+)?(?:Z|[+-][0-9:]{2,5})?))?\s*[|\- ]?\s*(?:\[(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL|SEVERE)\]|(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL|CRITICAL|SEVERE))\b\s*[:\-|]?\s*(.*)$/i;
const SYSLOG = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$/;
const KV = /([A-Za-z_][A-Za-z0-9_.-]*)=(?:"([^"]*)"|([^\s]+))/g;

function id(...parts) {
  return crypto.createHash('sha256').update(parts.join('\0')).digest('hex').slice(0, 24);
}

function redact(text) {
  return String(text)
    .replace(/(password|passwd|pwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*["']?[^"'\s,}]+/gi, '$1=[REDACTED]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]')
    .replace(/\b(?:sk|pk|ghp|gho|github_pat|xox[baprs])_[A-Za-z0-9_-]{16,}\b/g, '[REDACTED TOKEN]');
}

function severity(level) {
  return LEVELS[String(level || '').trim().toLowerCase()] || 'info';
}

function jget(obj, keys) {
  for (const k of keys) {
    const v = obj?.[k];
    if (v !== undefined && v !== null && typeof v !== 'object') return String(v);
    if (v && typeof v === 'object') {
      if (typeof v.stringValue === 'string') return v.stringValue;
      if (typeof v.value === 'string') return v.value;
    }
  }
  return null;
}

function parseJson(line) {
  let v;
  try { v = JSON.parse(line); } catch { return null; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const levelText = jget(v, ['level','severity','severityText','lvl','log.level','levelname']) || 'info';
  const message = jget(v, ['message','msg','event','log','text','description','body']) || line.slice(0, 500);
  return {
    timestamp: jget(v, ['timestamp','time','ts','@timestamp','datetime','date','timeUnixNano','observedTimeUnixNano']),
    level: severity(levelText),
    message,
    source: 'json',
    trace_id: jget(v, ['trace_id','traceId','trace','logging.googleapis.com/trace']),
    request_id: jget(v, ['request_id','requestId','req_id','correlation_id','correlationId']),
    service: jget(v, ['service','service_name','serviceName','logger','name','resource']),
    file_ref: jget(v, ['file','file_path','filename','source']),
    line_ref: Number(jget(v, ['line','line_number','lineNumber'])) || null,
    stack: jget(v, ['stack','stacktrace','stack_trace','traceback','exception']),
  };
}

function parsePlain(line) {
  let m = PLAIN.exec(line);
  if (m) {
    return {
      timestamp: (m[1] || m[2] || null),
      level: severity(m[3] || m[4]),
      message: (m[5] || '').trim(),
      source: 'text',
    };
  }
  m = SYSLOG.exec(line);
  if (m) return { timestamp: m[1], level: 'low', message: m[5], source: `syslog:${m[3]}`, service: m[3] };
  const kv = {};
  for (const x of line.matchAll(KV)) kv[x[1].toLowerCase()] = x[2] ?? x[3] ?? '';
  if (Object.keys(kv).length) {
    return {
      timestamp: kv.ts || kv.time || kv.timestamp || null,
      level: severity(kv.level || kv.severity || kv.lvl || 'info'),
      message: kv.msg || kv.message || line,
      source: 'logfmt',
      trace_id: kv.trace_id || kv.trace || null,
      request_id: kv.request_id || kv.requestid || null,
      service: kv.service || null,
      file_ref: kv.file || null,
      line_ref: Number(kv.line) || null,
      stack: kv.stack || null,
    };
  }
  return null;
}

export function ingestText(projectId, source, text) {
  const events = [];
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length && events.length < 200000; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    if (STACK.test(line) && events.length) {
      const last = events[events.length - 1];
      last.stack = `${last.stack || ''}${last.stack ? '\n' : ''}${redact(line)}`;
      last.raw = `${last.raw}\n${redact(line)}`.slice(0, 4000);
      continue;
    }
    const parsed = parseJson(line.trim()) || parsePlain(line);
    const ev = {
      id: '', project_id: projectId, timestamp: null, level: 'info', message: '', source: 'text',
      trace_id: null, request_id: null, service: null, file_ref: null, line_ref: null, stack: null, raw: redact(line).slice(0, 4000),
      ...(parsed || {}),
    };
    ev.message = redact(ev.message || line.trim()).slice(0, 2000);
    ev.source = `${source}:${ev.source || 'text'}`;
    ev.id = id(projectId, source, String(i), ev.message, ev.timestamp || '');
    ev.stack = ev.stack ? redact(ev.stack).slice(0, 8000) : null;
    events.push(ev);
  }
  return events;
}

export function fingerprint(message) {
  const normalized = String(message)
    .replace(/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g, '<uuid>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '<ip>')
    .replace(/\b[0-9a-fA-F]{16,}\b/g, '<hex>')
    .replace(/\b\d+(?:\.\d+)?\b/g, '<n>')
    .replace(/\s+/g, ' ').trim().toLowerCase();
  return id('log-fingerprint', normalized);
}

export function summarize(projectId, events) {
  const groups = new Map();
  const levels = {};
  const traces = new Set();
  for (const e of events) {
    levels[e.level] = (levels[e.level] || 0) + 1;
    if (e.trace_id) traces.add(e.trace_id);
    const fp = fingerprint(e.message);
    let g = groups.get(fp);
    if (!g) {
      g = { fingerprint: fp, level: e.level, count: 0, message: e.message, first_seen: e.timestamp || null, last_seen: e.timestamp || null, trace_ids: [], sample_stack: null };
      groups.set(fp, g);
    }
    g.count++;
    if (SEV_ORDER[e.level] < SEV_ORDER[g.level]) g.level = e.level;
    if (e.timestamp && (!g.first_seen || e.timestamp < g.first_seen)) g.first_seen = e.timestamp;
    if (e.timestamp && (!g.last_seen || e.timestamp > g.last_seen)) g.last_seen = e.timestamp;
    if (e.trace_id && !g.trace_ids.includes(e.trace_id) && g.trace_ids.length < 20) g.trace_ids.push(e.trace_id);
    if (!g.sample_stack && e.stack) g.sample_stack = e.stack;
  }
  const out = [...groups.values()].sort((a, b) => b.count - a.count || a.message.localeCompare(b.message));
  return {
    events_ingested: events.length,
    groups: out,
    levels,
    trace_count: traces.size,
    notes: [
      'Grouping uses a normalized message fingerprint; ids, numbers and addresses are masked.',
      events.length >= 200000 ? 'Ingestion stopped at the 200,000 event safety limit.' : null,
    ].filter(Boolean),
  };
}
