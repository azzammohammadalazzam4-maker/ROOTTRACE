#!/usr/bin/env node
// A throwaway AI provider for local verification.
//
// Speaks both dialects ROOTTRACE supports so you can prove the key path works
// without spending money or installing Ollama:
//
//   node scripts/mock-ai-provider.mjs --port 8899 --key sk-test-123456
//
// Then point ROOTTRACE at it in Settings (Provider preset: Custom endpoint):
//   openai-compatible  http://127.0.0.1:8899/v1   key: sk-test-123456
// or:  ollama          http://127.0.0.1:8899      key: sk-test-123456
//
// It enforces the bearer token, so a wrong key fails exactly like a real API.

import http from 'node:http';

const args = process.argv.slice(2);
const get = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const port = Number(get('port', 8899));
const key = String(get('key', 'sk-test-123456'));
const model = String(get('model', 'mock-model'));

const REPLY = [
  'Likely cause: the rejection is not handled, so the process exits on the first failure.',
  'Evidence: the finding points at an awaited call with no try/catch in the same function.',
  'Verification: run the project test suite and reproduce the failing path once.',
  'Minimal fix: wrap the call in try/catch and log the error with its context.',
].join('\n');

const server = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    const send = (code, payload) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };

    if (req.headers.authorization !== `Bearer ${key}`) {
      console.log(`  ${req.method} ${req.url} -> 401 (bad or missing key)`);
      return send(401, { error: { message: 'Incorrect API key provided.' } });
    }

    console.log(`  ${req.method} ${req.url} -> 200`);
    if (req.url === '/v1/models') return send(200, { data: [{ id: model }, { id: `${model}-mini` }] });
    if (req.url === '/api/tags') return send(200, { models: [{ name: `${model}:latest` }] });
    if (req.url === '/v1/chat/completions') return send(200, { choices: [{ message: { content: REPLY } }] });
    if (req.url === '/api/generate') return send(200, { response: REPLY });
    return send(404, { error: { message: 'not found' } });
  });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`mock AI provider on http://127.0.0.1:${port}`);
  console.log(`  key:   ${key}`);
  console.log(`  model: ${model}`);
  console.log('  Ctrl+C to stop.');
});
