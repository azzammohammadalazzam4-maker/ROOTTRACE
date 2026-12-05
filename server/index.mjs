#!/usr/bin/env node
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Store, defaultDataDir } from './db.mjs';
import { handleApi, sendJson } from './api.mjs';
import { HttpError, VERSION } from './util.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const webDist = path.join(root, 'apps', 'web', 'dist');

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.ico': 'image/x-icon',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.map': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8',
};

// Clickjacking protection is only meaningful for the loopback build. A hosted
// copy is expected to be previewed inside the platform's panel, so framing must
// be allowed there or every request looks unreachable. Same-origin framing is
// still the floor: the app never allows an arbitrary third-party site to frame it.
function securityHeaders(res, hosted = false) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', hosted ? 'SAMEORIGIN' : 'DENY');
  res.setHeader('cross-origin-opener-policy', 'same-origin');
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('content-security-policy', [
    "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:",
    "font-src 'self' data:", "connect-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'",
    hosted ? "frame-ancestors 'self' https:" : "frame-ancestors 'none'",
  ].join('; '));
}

function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // CLI / non-browser clients
  try {
    const u = new URL(origin);
    if (['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname)) return true;
    // Same-origin is always fine: the browser states the page's origin and the
    // Host it dialled. Requiring them to match keeps a foreign site out (it
    // cannot forge Host for a request its own page makes) while still letting a
    // hosted copy of the app call its own API.
    const host = String(req.headers.host || '').toLowerCase();
    return Boolean(host) && u.host.toLowerCase() === host;
  } catch { return false; }
}

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/' || !path.extname(rel)) rel = '/index.html';
  const file = path.resolve(webDist, '.' + rel);
  if (!file.startsWith(webDist + path.sep) && file !== path.join(webDist, 'index.html')) {
    sendJson(res, 403, { error: 'forbidden' });
    return;
  }
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
    const index = path.join(webDist, 'index.html');
    if (fs.existsSync(index)) return sendFile(res, index, true);
    res.writeHead(503, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><body style="font:16px system-ui;background:#0b0f14;color:#dbe7f3;padding:40px">
      <h1>ROOTTRACE ${VERSION}</h1><p>The web UI has not been built yet.</p>
      <p>Run <code>npm --prefix apps/web install &amp;&amp; npm --prefix apps/web run build</code>, or download a release that includes the pre-built UI.</p>
      <p>The API is running at <code>/api/health</code>.</p></body></html>`);
    return;
  }
  return sendFile(res, file, false);
}

function sendFile(res, file, noCache) {
  const ext = path.extname(file).toLowerCase();
  const headers = {
    'content-type': MIME[ext] || 'application/octet-stream',
    'content-length': fs.statSync(file).size,
    'cache-control': noCache ? 'no-store' : 'public, max-age=31536000, immutable',
  };
  res.writeHead(200, headers);
  fs.createReadStream(file).pipe(res);
}

export async function createServer({ dataDir = defaultDataDir(), port = 4319, host = '127.0.0.1' } = {}) {
  // A wildcard/non-loopback bind means this copy is being hosted, which relaxes
  // the loopback-only framing rules. Everything else stays identical.
  const hosted = host !== '127.0.0.1' && host !== 'localhost' && host !== '::1';
  const store = new Store(path.join(dataDir, 'roottrace.db'));
  const server = http.createServer(async (req, res) => {
    securityHeaders(res, hosted);
    try {
      const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
      if (url.pathname.startsWith('/api/')) {
        if (req.method !== 'GET' && req.method !== 'HEAD' && !originAllowed(req)) {
          throw new HttpError(403, 'cross-origin request rejected; ROOTTRACE only accepts loopback clients');
        }
        await handleApi(req, res, { store, dataDir });
        return;
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        sendJson(res, 405, { error: 'method not allowed' });
        return;
      }
      serveStatic(req, res, url);
    } catch (error) {
      if (res.headersSent) { try { res.end(); } catch {} return; }
      const status = error.status || (error.code === 'ENOENT' ? 404 : 500);
      if (status >= 500) console.error(`[roottrace] ${req.method} ${req.url}:`, error);
      sendJson(res, status, {
        error: error.message || 'internal error',
        ...(error.details ? { details: error.details } : {}),
        ...(process.env.ROOTTRACE_DEBUG ? { stack: error.stack } : {}),
      });
    }
  });

  const listen = (p, remaining = 12, address = host) => new Promise((resolve, reject) => {
    const onError = (e) => {
      server.off('listening', onListening);
      if (e.code === 'EADDRINUSE' && remaining > 0) resolve(listen(p + 1, remaining - 1, address));
      else reject(e);
    };
    const onListening = () => { server.off('error', onError); resolve(server.address().port); };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen({ port: p, host: address, ipv6Only: false });
  });

  // A wildcard bind is what a hosting sandbox asks for. Binding "::" with
  // ipv6Only disabled accepts both families, which matters because a health
  // probe may resolve "localhost" to ::1 first and would otherwise see a closed
  // port on an IPv4-only bind. Falls back to plain IPv4 where IPv6 is absent.
  let actualPort;
  if (host === '0.0.0.0' || host === '::') {
    try {
      actualPort = await listen(port, 12, '::');
    } catch {
      actualPort = await listen(port, 12, '0.0.0.0');
    }
  } else {
    actualPort = await listen(port);
  }
  const displayHost = host === '0.0.0.0' || host === '::' ? '127.0.0.1' : host;
  const url = `http://${displayHost}:${actualPort}`;

  if (hosted) {
    // Hosted runs have no console the user can watch, so the process log is the
    // only place a failed health check can be explained. A self-probe also
    // proves the server can answer its own API, not just accept a connection.
    console.error(`[roottrace] listening on ${host}:${actualPort} (hosted build)`);
    setTimeout(() => {
      fetch(`http://127.0.0.1:${actualPort}/api/health`)
        .then((r) => r.text().then((body) => console.error(`[roottrace] self-probe ${r.status} ${body.slice(0, 80)}`)))
        .catch((e) => console.error(`[roottrace] self-probe failed: ${e.message}`));
    }, 250).unref?.();
  }
  return {
    server, store, url, port: actualPort, dataDir,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      try { store.close(); } catch {}
    },
  };
}

export async function startServer({ dataDir = defaultDataDir(), port = 4319, host = '127.0.0.1', quiet = false } = {}) {
  const app = await createServer({ dataDir, port, host });
  if (!quiet) {
    console.log('');
    console.log(`  ROOTTRACE ${VERSION}`);
    console.log(`  Local diagnostics server: ${app.url}`);
    console.log(`  Data directory: ${path.resolve(dataDir)}`);
    console.log(`  API health: ${app.url}/api/health`);
    console.log('  Press Ctrl+C to stop. No data leaves this machine.');
    console.log('');
  }
  const shutdown = async () => {
    console.log('\nStopping ROOTTRACE...');
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  return app;
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  const args = process.argv.slice(2);
  const get = (name, fallback) => {
    const i = args.indexOf(`--${name}`);
    return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
  };
  // A hosting sandbox injects PORT and expects the process to listen publicly.
  // Locally we stay on loopback unless the user asks otherwise, so a stray
  // network interface never exposes the API by accident.
  const envPort = process.env.PORT || process.env.ROOTTRACE_PORT;
  const port = Number(get('port', envPort || 4319));
  const host = get('host', process.env.ROOTTRACE_HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1'));
  startServer({
    dataDir: get('data', process.env.ROOTTRACE_HOME || defaultDataDir()),
    port,
    host,
  }).catch((e) => {
    console.error(`ROOTTRACE failed to start: ${e.message}`);
    process.exit(1);
  });
}
