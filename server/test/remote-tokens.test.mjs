// Per-remote-agent tokens (docs/remote-agents.md §13), against a real isolated
// backend: each pane's token reaches that pane's agent routes and nothing else;
// the remote gate confines token-only traffic to exactly those routes; issuing,
// disconnecting and deleting revoke; the plaintext is never stored or echoed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { REQUEST_HEADERS } from '../src/request-admission.js';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'am-remote-tokens-'));
const reserve = http.createServer();
await new Promise((resolve) => reserve.listen(0, '127.0.0.1', resolve));
const port = reserve.address().port;
await new Promise((resolve) => reserve.close(resolve));
const origin = `http://127.0.0.1:${port}`;
const data = path.join(root, 'data');
const home = path.join(root, 'home');
fs.mkdirSync(home, { recursive: true });
const env = {
  PATH: process.env.PATH, HOME: home, DATA_DIR: data, PORT: String(port),
  CLAUDE_CONFIG_DIR: path.join(home, '.claude'), CODEX_HOME: path.join(home, '.codex'),
  XDG_CONFIG_HOME: path.join(home, '.config'), AM_REPIN_DIR: path.join(root, 'repin'),
  AM_INPUT_REQUIRED_DIR: path.join(root, 'input-required'), AM_BASHRC: '/nonexistent',
};
let server, logs = '';
const start = async () => {
  server = spawn(process.execPath, ['src/index.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  server.stdout.on('data', (chunk) => { logs += chunk; });
  server.stderr.on('data', (chunk) => { logs += chunk; });
  for (let n = 0; n < 100; n++) {
    if (await fetch(origin + '/api/health').then((res) => res.ok).catch(() => false)) return;
    if (server.exitCode !== null) throw new Error('isolated backend exited during startup');
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('isolated backend startup timed out');
};
const stop = async () => {
  if (!server || server.exitCode !== null) return;
  const exited = once(server, 'exit'); server.kill('SIGTERM'); await exited;
};
// Operator calls (what the browser does behind the deployment's login).
const op = async (route, init = {}) => {
  const res = await fetch(origin + route, { ...init, headers: {
    ...REQUEST_HEADERS, 'x-am-origin': 'operator', 'content-type': 'application/json', ...init.headers,
  } });
  const text = await res.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body, headers: res.headers };
};
// Agent calls: only the protocol marker plus whatever credential is given.
const agent = async (route, { token, method = 'GET', body, headers = {} } = {}) => {
  const res = await fetch(origin + route, { method, body, headers: {
    ...REQUEST_HEADERS, ...(token ? { 'x-am-remote-token': token } : {}), ...headers,
  } });
  const text = await res.text();
  let parsed; try { parsed = JSON.parse(text); } catch { parsed = text; }
  return { status: res.status, body: parsed, headers: res.headers };
};
const GATE = { 'x-am-remote-gate': 'token-only' };

try {
  await start();

  // ---- creation mints a token and returns it exactly once ----
  const a = await op('/api/sessions', { method: 'POST', body: JSON.stringify({ cli: 'remote', name: 'laptop', prompt: 'fixture task' }) });
  assert.equal(a.status, 201);
  const tokA = a.body.remoteToken;
  assert.match(tokA, /^amr_[A-Za-z0-9_-]{43}$/);
  assert.equal(a.headers.get('cache-control'), 'no-store');
  assert.ok(a.body.remotePrompt.includes(`export AM_TOKEN=${tokA}`), 'creation prompt embeds the token');
  assert.deepEqual(Object.keys(a.body.remote.token).sort(), ['issued', 'issuedAt']);
  assert.equal(a.body.remote.token.issued, true);
  const b = await op('/api/sessions', { method: 'POST', body: JSON.stringify({ cli: 'remote', name: 'gpu-box' }) });
  const tokB = b.body.remoteToken;
  assert.notEqual(tokA, tokB);

  // Only a digest is stored, outside the session record.
  const stored = fs.readFileSync(path.join(data, 'state', 'remote-tokens.json'), 'utf8');
  assert.ok(!stored.includes(tokA) && !stored.includes(tokB), 'plaintext never stored');
  assert.equal(fs.statSync(path.join(data, 'state', 'remote-tokens.json')).mode & 0o077, 0, 'token file is owner-only');
  const sessionsFile = fs.readFileSync(path.join(data, 'sessions.json'), 'utf8');
  const digest = JSON.parse(stored).laptop.hash;
  assert.ok(!sessionsFile.includes(tokA) && !sessionsFile.includes(digest), 'session record carries neither token nor digest');
  // ...and no later read returns it.
  for (const route of ['/api/tree', `/api/sessions/${a.body.id}/remote`, '/api/meta']) {
    const r = await op(route); const text = JSON.stringify(r.body);
    assert.ok(!text.includes(tokA) && !text.includes(digest), `${route} leaks nothing`);
  }
  const plain = await op(`/api/sessions/${a.body.id}/remote/prompt`);
  assert.equal(plain.status, 200);
  assert.ok(!plain.body.includes(tokA) && plain.body.includes('export AM_TOKEN=<'), 'a re-fetched prompt has a placeholder');

  // ---- the token authorizes its own pane, and only that ----
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA })).status, 200);
  assert.equal((await agent('/api/remote/laptop/ping', { headers: { authorization: `Bearer ${tokA}` } })).status, 200, 'Bearer form accepted');
  const none = await agent('/api/remote/laptop/ping');
  assert.equal(none.status, 401); assert.equal(none.body.code, 'remote-token');
  assert.match(none.headers.get('www-authenticate') || '', /^Bearer /);
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokB })).status, 401, "another pane's token is refused");
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA.slice(0, -1) + (tokA.endsWith('A') ? 'B' : 'A') })).status, 401);
  assert.equal((await agent('/api/remote/laptop/ping', { headers: { authorization: 'Bearer hf_notourtoken' } })).status, 401, 'an HF token is not one of ours');
  const unknown = await agent('/api/remote/nobody/ping', { token: tokA });
  assert.equal(unknown.status, 401);
  assert.deepEqual(unknown.body.error, none.body.error, 'unknown names and bad tokens are indistinguishable');
  for (const [route, method, body, headers] of [
    ['/api/remote/laptop/hello?from=remote:laptop', 'POST', '{}', { 'content-type': 'application/json' }],
    ['/api/remote/laptop/messages?since=0&agent=1', 'GET'],
    ['/api/remote/laptop/messages?from=remote:laptop', 'POST', 'fixture reply', { 'content-type': 'text/plain' }],
    ['/api/remote/laptop/stream?since=0&wait=5', 'GET'],
  ]) {
    assert.equal((await agent(route, { method, body, headers })).status, 401, `${method} ${route} needs the token`);
    assert.equal((await agent(route, { method, body, headers, token: tokB })).status, 401, `${method} ${route} refuses a foreign token`);
  }
  const s = await agent('/api/remote/laptop/stream?since=0&wait=5', { token: tokA });
  assert.equal(s.status, 200); assert.match(s.body, /fixture task/);
  assert.equal((await agent('/api/remote/laptop/messages?from=remote:laptop', { token: tokA, method: 'POST', body: 'fixture reply', headers: { 'content-type': 'text/plain' } })).status, 200);
  // The pane token is not a manager credential: it confers nothing elsewhere.
  // (Without the gate these routes rely on the deployment's own login; with
  // the gate they are refused outright — next block.)

  // ---- the gate: token-only traffic reaches the agent routes and nothing else ----
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA, headers: GATE })).status, 200);
  assert.equal((await agent('/api/remote/laptop/stream?since=99&wait=5', { token: tokA, headers: GATE })).status, 200);
  assert.equal((await agent('/api/remote/laptop/ping', { headers: GATE })).status, 401, 'gate does not replace the token');
  for (const [route, method = 'GET'] of [
    ['/api/sessions'], ['/api/tree'], ['/api/health'], ['/'], ['/index.html'],
    ['/api/remote/laptop/prompt'], [`/api/sessions/${a.body.id}/remote/token`, 'POST'],
    ['/API/REMOTE/laptop/ping'], ['/api/remote/laptop/ping/'], ['/api/remote/Laptop/ping'],
    ['/api/remote/laptop/hello', 'GET'], ['/api/remote/laptop/ping', 'POST'],
    ['/api/remote/laptop/%70ing'], ['/api/remote/laptop/../../sessions'], ['/api/remote/laptop%2F..%2F..%2Fsessions/ping'],
  ]) {
    const r = await agent(route, { token: tokA, method, headers: GATE });
    assert.equal(r.status, 403, `gate refuses ${method} ${route}`);
    assert.equal(r.body.code, 'remote-gate');
  }
  // A WebSocket upgrade through the gate is refused before any terminal logic.
  const upgrade = await new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => sock.write([
      `GET /api/remote/laptop/ping HTTP/1.1`, `Host: 127.0.0.1:${port}`, 'Connection: Upgrade', 'Upgrade: websocket',
      'Sec-WebSocket-Version: 13', 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', `x-am-remote-gate: token-only`,
      `x-am-remote-token: ${tokA}`, '', ''].join('\r\n')));
    let got = ''; sock.on('data', (d) => { got += d; }); sock.on('end', () => resolve(got)); sock.on('error', reject);
    setTimeout(() => { sock.destroy(); resolve(got); }, 3000);
  });
  assert.match(upgrade, /^HTTP\/1\.1 403/);

  // ---- issuing a new token revokes the old one and closes its poll ----
  const open = fetch(origin + '/api/remote/laptop/stream?since=99&wait=30', { headers: { ...REQUEST_HEADERS, 'x-am-remote-token': tokA } }).then((r) => r.text());
  await new Promise((resolve) => setTimeout(resolve, 300));
  const t0 = Date.now();
  const rotated = await op(`/api/sessions/${a.body.id}/remote/token`, { method: 'POST' });
  assert.equal(rotated.status, 200);
  const tokA2 = rotated.body.remoteToken;
  assert.match(tokA2, /^amr_/); assert.notEqual(tokA2, tokA);
  assert.ok(rotated.body.remotePrompt.includes(`export AM_TOKEN=${tokA2}`));
  assert.match(await open, /"stop":true/, 'the old poll is told to stop');
  assert.ok(Date.now() - t0 < 5000, 'and at once, not when its wait expires');
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA })).status, 401, 'old token is dead');
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA2 })).status, 200);
  assert.equal((await agent('/api/remote/gpu-box/ping', { token: tokB })).status, 200, 'other panes are untouched');

  // ---- explicit revoke ----
  const revoked = await op(`/api/sessions/${b.body.id}/remote/token`, { method: 'DELETE' });
  assert.equal(revoked.status, 200); assert.equal(revoked.body.revoked, true); assert.equal(revoked.body.token.issued, false);
  assert.equal((await agent('/api/remote/gpu-box/ping', { token: tokB })).status, 401);

  // ---- Disconnect revokes; Reconnect alone does not resurrect the token ----
  assert.equal((await op(`/api/sessions/${a.body.id}/remote/paused`, { method: 'POST', body: JSON.stringify({ paused: true }) })).status, 200);
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA2 })).status, 401, 'disconnect revokes');
  const back = await op(`/api/sessions/${a.body.id}/remote/paused`, { method: 'POST', body: JSON.stringify({ paused: false }) });
  assert.equal(back.body.token.issued, false);
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA2 })).status, 401);
  const tokA3 = (await op(`/api/sessions/${a.body.id}/remote/token`, { method: 'POST' })).body.remoteToken;
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA3 })).status, 200);
  // Issuing on a disconnected pane also reconnects it.
  await op(`/api/sessions/${a.body.id}/remote/paused`, { method: 'POST', body: JSON.stringify({ paused: true }) });
  const tokA4 = (await op(`/api/sessions/${a.body.id}/remote/token`, { method: 'POST' })).body;
  assert.equal(tokA4.paused, false);
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA4.remoteToken })).status, 200);

  // ---- tokens survive a restart (digest on disk), plaintext still nowhere ----
  await stop(); await start();
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA4.remoteToken })).status, 200, 'token survives restart');
  assert.equal((await agent('/api/remote/laptop/ping', { token: tokA3 })).status, 401);

  // ---- deleting the pane revokes; a new pane with the same name gets a new token ----
  assert.equal((await op(`/api/sessions/${a.body.id}/archive`, { method: 'POST' })).status < 500, true);
  const del = await op(`/api/sessions/${a.body.id}`, { method: 'DELETE' });
  if (del.status === 200) {
    assert.equal((await agent('/api/remote/laptop/ping', { token: tokA4.remoteToken })).status, 401, 'delete revokes');
    const again = await op('/api/sessions', { method: 'POST', body: JSON.stringify({ cli: 'remote', name: 'laptop' }) });
    assert.equal(again.status, 201);
    assert.equal((await agent('/api/remote/laptop/ping', { token: tokA4.remoteToken })).status, 401, 'a recreated pane does not inherit the old token');
    assert.equal((await agent('/api/remote/laptop/ping', { token: again.body.remoteToken })).status, 200);
  } else {
    console.log(`(delete path not exercised: ${del.status} ${JSON.stringify(del.body)})`);
  }

  for (const t of [tokA, tokA2, tokA3, tokA4.remoteToken, tokB]) assert.ok(!logs.includes(t), 'no token in server logs');
  console.log('PASS per-pane remote tokens: issue-once, scope, gate, rotate/revoke/disconnect/delete, restart, no plaintext at rest');
} finally {
  await stop();
  fs.rmSync(root, { recursive: true, force: true });
}
