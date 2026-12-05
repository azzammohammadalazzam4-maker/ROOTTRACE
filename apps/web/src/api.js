// Requests are always same-origin and therefore relative.
//
// The server that serves this bundle also serves `/api`, so hard-coding a port
// would break the moment someone starts ROOTTRACE on a different one. In dev,
// Vite proxies `/api` to the local server (see vite.config.js), so the same
// relative path works in both modes. VITE_API_BASE exists only for the unusual
// case of serving the UI from a separate host.
const BASE = import.meta.env?.VITE_API_BASE || '';

async function request(path, { method = 'GET', body, signal } = {}) {
  const res = await fetch(`${BASE}/api${path}`, {
    method,
    signal,
    headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
  if (!res.ok) {
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.details = data?.details;
    throw err;
  }
  return data;
}

const qs = (params) => {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') s.set(k, String(v));
  }
  const out = s.toString();
  return out ? `?${out}` : '';
};

export const api = {
  health: () => request('/health'),
  meta: () => request('/meta'),
  overview: () => request('/overview'),
  activity: (limit = 50) => request(`/activity${qs({ limit })}`),

  listProjects: () => request('/projects'),
  getProject: (id) => request(`/projects/${id}`),
  addProject: (payload) => request('/projects', { method: 'POST', body: payload }),
  patchProject: (id, payload) => request(`/projects/${id}`, { method: 'PATCH', body: payload }),
  deleteProject: (id) => request(`/projects/${id}`, { method: 'DELETE' }),
  scanProject: (id, payload = {}) => request(`/projects/${id}/scan`, { method: 'POST', body: payload }),

  files: (id, params) => request(`/projects/${id}/files${qs(params)}`),
  fileContent: (id, path) => request(`/projects/${id}/files/content${qs({ path })}`),
  findings: (id, params) => request(`/projects/${id}/findings${qs(params)}`),
  finding: (fid) => request(`/findings/${fid}`),
  graph: (id) => request(`/projects/${id}/graph`),
  impact: (id, node) => request(`/projects/${id}/graph/impact${qs({ node })}`),
  rcca: (id) => request(`/projects/${id}/rcca`),
  scans: (id, limit = 50) => request(`/projects/${id}/scans${qs({ limit })}`),
  sessions: (id) => request(`/projects/${id}/sessions`),
  runCommand: (id, payload) => request(`/projects/${id}/runs`, { method: 'POST', body: payload }),

  logs: (id, limit = 500) => request(`/projects/${id}/logs${qs({ limit })}`),
  ingestLogs: (id, payload) => request(`/projects/${id}/logs`, { method: 'POST', body: payload }),
  ingestLogFile: (id, payload) => request(`/projects/${id}/logs/file`, { method: 'POST', body: payload }),
  logSummary: (id) => request(`/projects/${id}/logs/summary`),
  clearLogs: (id) => request(`/projects/${id}/logs`, { method: 'DELETE' }),

  traces: (id) => request(`/projects/${id}/traces`),
  ingestTraces: (id, payload) => request(`/projects/${id}/traces`, { method: 'POST', body: payload }),
  clearTraces: (id) => request(`/projects/${id}/traces`, { method: 'DELETE' }),

  commits: (id) => request(`/projects/${id}/commits`),
  importCommits: (id) => request(`/projects/${id}/commits/import`, { method: 'POST', body: {} }),

  repairs: (id) => request(`/projects/${id}/repairs`),
  proposeRepair: (id, findingId) => request(`/projects/${id}/repairs`, { method: 'POST', body: { finding_id: findingId } }),
  getRepair: (rid) => request(`/repairs/${rid}`),
  verifyRepair: (rid, payload = {}) => request(`/repairs/${rid}/verify`, { method: 'POST', body: payload }),
  applyRepair: (rid, confirm) => request(`/repairs/${rid}/apply`, { method: 'POST', body: { confirm } }),
  rollbackRepair: (rid) => request(`/repairs/${rid}/rollback`, { method: 'POST', body: {} }),

  reports: (id) => request(`/projects/${id}/reports`),
  generateReports: (id, payload) => request(`/projects/${id}/reports`, { method: 'POST', body: payload }),
  deleteReport: (rid) => request(`/reports/${rid}`, { method: 'DELETE' }),
  reportUrl: (rid) => `/reports/${rid}/file`,

  settings: () => request('/settings'),
  saveSettings: (payload) => request('/settings', { method: 'PUT', body: payload }),
  security: (projectId) => request(`/security${qs({ project_id: projectId })}`),

  aiStatus: () => request('/ai/status'),
  testAi: () => request('/ai/test', { method: 'POST', body: {} }),
  aiSuggest: (subject) => request('/ai/suggest', { method: 'POST', body: { subject } }),

  listDir: (path) => request(`/fs/list${qs({ path })}`),
};

export { request };
