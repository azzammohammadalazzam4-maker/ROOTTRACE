import { nowIso } from './util.mjs';

/**
 * Optional AI assistance. Disabled by default.
 *
 * Two providers are supported:
 *  - "ollama": Ollama's /api/tags and /api/generate endpoints.
 *  - "openai-compatible": OpenAI-compatible /models and /chat/completions.
 *
 * Loopback endpoints are allowed with no key. A non-loopback endpoint requires
 * BOTH an explicit "allow_remote" setting and a key entered by the user. The
 * key is stored only in the local database, is redacted from every response,
 * log and audit record, and is never used without an explicit UI action.
 */

export const AI_PROVIDERS = ['ollama', 'openai-compatible'];

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const SYSTEM_PROMPT = [
  'You are a code-diagnostics assistant. You receive analysis produced by a static analyzer.',
  'Do not invent files, lines or evidence. If the evidence is insufficient, say so explicitly.',
  'Answer concisely with: likely cause, evidence used, verification step, and a minimal safe fix.',
].join(' ');

export function isLoopback(base) {
  try {
    return LOOPBACK.has(new URL(base).hostname);
  } catch {
    return false;
  }
}

/** Removes credentials, query strings and fragments before an endpoint is shown or logged. */
export function safeEndpoint(base) {
  try {
    const u = new URL(String(base || ''));
    u.username = '';
    u.password = '';
    u.search = '';
    u.hash = '';
    return u.toString().replace(/\/$/, '');
  } catch {
    return String(base || '').replace(/(:\/\/)[^@/]*@/, '$1[REDACTED]@');
  }
}

export function normalizeAiSettings(raw = {}) {
  const provider = AI_PROVIDERS.includes(raw.provider) ? raw.provider : 'ollama';
  const fallback = provider === 'openai-compatible' ? 'http://127.0.0.1:11434/v1' : 'http://127.0.0.1:11434';
  const base = typeof raw.base_url === 'string' && raw.base_url.trim() ? raw.base_url.trim() : fallback;
  const timeout = Number(raw.timeout_secs);
  return {
    enabled: raw.enabled === true,
    provider,
    base_url: base,
    model: typeof raw.model === 'string' && raw.model.trim() ? raw.model.trim() : 'llama3.2',
    api_key: typeof raw.api_key === 'string' ? raw.api_key : '',
    allow_remote: raw.allow_remote === true,
    timeout_secs: Number.isFinite(timeout) ? Math.min(600, Math.max(5, Math.trunc(timeout))) : 120,
  };
}

/** Validates policy before any network call. The detail never contains the key. */
export function validateAi(raw) {
  const settings = normalizeAiSettings(raw);
  // `remote` describes the endpoint itself, not the policy outcome, so it is
  // computed before any early return. The UI needs it while AI is still
  // disabled to warn that enabling it would send analysis text off-machine.
  const remote = !isLoopback(settings.base_url);
  const base = {
    settings,
    provider: settings.provider,
    endpoint: safeEndpoint(settings.base_url),
    remote,
    remote_allowed: settings.allow_remote,
    key_set: settings.api_key.trim().length > 0,
  };
  if (!settings.enabled) {
    return { ...base, ok: false, status: 'disabled', detail: 'AI is disabled in Settings. All deterministic analysis still works.' };
  }
  let url;
  try {
    url = new URL(settings.base_url);
  } catch {
    return { ...base, ok: false, status: 'invalid_url', detail: 'The AI endpoint URL is not valid.' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ...base, ok: false, status: 'invalid_url', detail: 'The AI endpoint must use http:// or https://.' };
  }
  if (url.username || url.password) {
    return { ...base, ok: false, status: 'invalid_url', detail: 'Do not put credentials in the endpoint URL. Use the API key field instead.' };
  }
  const isRemote = !isLoopback(settings.base_url);
  if (isRemote && !settings.allow_remote) {
    return { ...base, ok: false, status: 'blocked', remote: true, detail: 'Remote AI is disabled. Enable it in Settings only if you accept that analysis text may leave this machine.' };
  }
  if (isRemote && !settings.api_key.trim()) {
    return { ...base, ok: false, status: 'missing_key', remote: true, detail: 'A remote AI endpoint requires your own API key. Add it in Settings.' };
  }
  return { ...base, ok: true, status: 'ready', remote: isRemote };
}

/** Strips credentials from text before it is sent to a model, stored or displayed. */
export function redactText(text, key = '') {
  let out = String(text ?? '');
  const secret = String(key || '').trim();
  if (secret.length >= 4) out = out.split(secret).join('[REDACTED]');
  // Bearer tokens first: they contain a space, so the key/value rule below
  // would otherwise only redact the word "Bearer" and leave the token exposed.
  out = out.replace(/(Bearer\s+)(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{6,}/gi, '$1[REDACTED]');
  // `key: value` / `key=value` assignments. A quoted value is consumed whole so
  // no dangling quote is left behind, and `Bearer` / an already-redacted marker
  // are skipped so this pass never re-mangles the line above.
  out = out.replace(
    /(api[_-]?key|secret|token|password|passwd|authorization|access[_-]?key)\s*[:=]\s*((?:"[^"]*"|'[^']*'|[^\s"'\],}]+))/gi,
    (match, name, value) => {
      const bare = String(value).replace(/^["']|["']$/g, '');
      if (/^Bearer$/i.test(bare) || bare === '[REDACTED]') return match;
      return `${name}: [REDACTED]`;
    },
  );
  return out;
}

function endpoint(base, path) {
  return `${String(base).replace(/\/+$/, '')}${path}`;
}

async function requestJson(baseUrl, path, { method = 'GET', body, token, timeoutSecs = 120 }) {
  const controller = new AbortController();
  const seconds = Math.max(1, Math.min(600, Number(timeoutSecs) || 120));
  const timer = setTimeout(() => controller.abort(), seconds * 1000);
  const headers = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  try {
    const res = await fetch(endpoint(baseUrl, path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      const error = new Error(`HTTP ${res.status}: ${text.slice(0, 300)}`);
      error.status = 502;
      throw error;
    }
    try {
      return JSON.parse(text);
    } catch {
      const error = new Error('AI endpoint returned invalid JSON');
      error.status = 502;
      throw error;
    }
  } catch (e) {
    if (e.name === 'AbortError') {
      const error = new Error(`AI endpoint timed out after ${seconds}s`);
      error.status = 504;
      throw error;
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

function modelsFrom(data, provider) {
  const list = provider === 'ollama' ? data?.models : data?.data;
  if (!Array.isArray(list)) return [];
  return list.map((m) => (provider === 'ollama' ? m?.name : m?.id)).filter((x) => typeof x === 'string' && x);
}

export async function testAi(store) {
  const v = validateAi(store.getSettings().ai);
  const summary = { provider: v.provider, endpoint: v.endpoint, remote: v.remote === true };
  if (!v.ok) return { ok: false, status: v.status, detail: v.detail, ...summary };
  const s = v.settings;
  const path = s.provider === 'ollama' ? '/api/tags' : '/models';
  try {
    const data = await requestJson(s.base_url, path, {
      token: s.api_key,
      timeoutSecs: Math.min(s.timeout_secs, 20),
    });
    const models = modelsFrom(data, s.provider);
    return {
      ok: true,
      status: 'connected',
      detail: `Reached ${v.endpoint}${v.remote ? ' (remote, explicit consent)' : ' (loopback)'}.`,
      models,
      ...summary,
    };
  } catch (e) {
    return {
      ok: false,
      status: 'error',
      detail: redactText(e.message, s.api_key),
      ...summary,
    };
  }
}

function promptFor(subject) {
  return JSON.stringify(subject, null, 2).slice(0, 12000);
}

export async function aiSuggest(store, subject) {
  const v = validateAi(store.getSettings().ai);
  if (!v.ok) {
    const status = v.status === 'blocked' || v.status === 'missing_key' ? 403 : 400;
    throw Object.assign(new Error(v.detail), { status });
  }
  const s = v.settings;
  const started = Date.now();
  const prompt = redactText(promptFor(subject), s.api_key);
  let text = '';
  try {
    if (s.provider === 'ollama') {
      const data = await requestJson(s.base_url, '/api/generate', {
        method: 'POST',
        token: s.api_key,
        timeoutSecs: s.timeout_secs,
        body: {
          model: s.model,
          prompt: `${SYSTEM_PROMPT}\n\n${prompt}`,
          stream: false,
          options: { temperature: 0.1 },
        },
      });
      text = data.response ?? '';
    } else {
      const data = await requestJson(s.base_url, '/chat/completions', {
        method: 'POST',
        token: s.api_key,
        timeoutSecs: s.timeout_secs,
        body: {
          model: s.model,
          messages: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: prompt },
          ],
          temperature: 0.1,
        },
      });
      text = data.choices?.[0]?.message?.content ?? '';
    }
  } catch (e) {
    throw Object.assign(new Error(redactText(e.message, s.api_key)), { status: e.status || 502 });
  }
  if (!String(text).trim()) {
    throw Object.assign(new Error('The AI endpoint returned an empty answer.'), { status: 502 });
  }
  if (v.remote) {
    store.audit(
      'ai.remote_suggest',
      `${s.provider} via ${safeEndpoint(s.base_url)} using model ${s.model}. Analysis text was sent only after explicit user action.`,
      null,
    );
  }
  return {
    ok: true,
    generated_at: nowIso(),
    model: s.model,
    provider: s.provider,
    endpoint: v.endpoint,
    remote: v.remote,
    duration_ms: Date.now() - started,
    text: redactText(text, s.api_key),
    note: v.remote
      ? 'Generated by a remote endpoint you configured. Treat it as an untrusted hypothesis, never as verified evidence. ROOTTRACE did not execute or apply it.'
      : 'Generated by a model on your machine or loopback. Treat it as a hypothesis, never as verified evidence. ROOTTRACE did not execute or apply it.',
  };
}
