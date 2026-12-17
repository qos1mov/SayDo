/**
 * End-to-end: real Redis + relay handlers + OAuth 2.1 + PKCE + a simulated phone + the official MCP client.
 * Run: npx tsc -p . && node --test dist/test/
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import http from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';

const REDIS_PORT = 6391;
process.env.REDIS_URL = `redis://127.0.0.1:${REDIS_PORT}`;

let redisProc: ChildProcess;
let server: http.Server;
let base = '';

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const rnd = (n = 32) => randomBytes(n).toString('base64url');

async function startRelay(): Promise<void> {
  const oauthHandler = (await import('../api/oauth.js')).default;
  const routes: Record<string, (req: any, res: any) => Promise<void> | void> = {
    '/api/mcp': (await import('../api/mcp.js')).default,
    '/mcp': (await import('../api/mcp.js')).default,
    '/api/device/register': (await import('../api/device/register.js')).default,
    '/api/device/poll': (await import('../api/device/poll.js')).default,
    '/api/device/result': (await import('../api/device/result.js')).default,
    '/api/oauth': oauthHandler,
  };
  const oauthRewrites: Record<string, string> = {
    '/.well-known/oauth-protected-resource': 'protected-resource',
    '/.well-known/oauth-authorization-server': 'authorization-server',
    '/api/oauth/register': 'register',
    '/oauth/authorize': 'authorize',
    '/api/oauth/authorize-approve': 'authorize-approve',
    '/api/oauth/token': 'token',
    '/api/oauth/revoke': 'revoke',
  };
  server = http.createServer(async (req: any, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const raw = Buffer.concat(chunks).toString('utf8');
    try { req.body = raw ? JSON.parse(raw) : undefined; } catch { req.body = raw; }
    const u = new URL(req.url, 'http://x');
    let path = u.pathname;
    if (oauthRewrites[path]) {
      u.searchParams.set('action', oauthRewrites[path]);
      path = '/api/oauth';
    }
    req.query = Object.fromEntries(u.searchParams);
    const h = routes[path];
    if (!h) { res.statusCode = 404; res.end(); return; }
    try { await h(req, res); } catch (e) { res.statusCode = 500; res.end(String(e)); }
  });
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function post(path: string, body: unknown, headers: Record<string, string> = {}) {
  const r = await fetch(base + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const text = await r.text();
  return { status: r.status, headers: r.headers, body: text ? JSON.parse(text) : null };
}

/** Completes full OAuth 2.1 + PKCE flow for a registered device and returns access_token + refresh_token. */
async function obtainOAuthTokens(creds: { deviceId?: string; deviceSecret?: string; legacyToken?: string }, clientName?: string) {
  const regPayload: Record<string, unknown> = { redirect_uris: ['http://127.0.0.1:9999/cb'] };
  if (clientName) regPayload.client_name = clientName;
  const reg = await post('/api/oauth/register', regPayload);
  assert.equal(reg.status, 201);
  const clientId = reg.body.client_id;

  const verifier = rnd(32);
  const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');

  const approve = await post('/api/oauth/authorize-approve', {
    clientId,
    redirectUri: 'http://127.0.0.1:9999/cb',
    codeChallenge: challenge,
    codeChallengeMethod: 'S256',
    state: 'st1',
    ...creds,
  });
  assert.equal(approve.status, 200);
  const code = new URL(approve.body.redirect_to).searchParams.get('code')!;
  assert.ok(code);

  const tok = await post('/api/oauth/token', {
    grant_type: 'authorization_code',
    code,
    redirect_uri: 'http://127.0.0.1:9999/cb',
    client_id: clientId,
    code_verifier: verifier,
  });
  assert.equal(tok.status, 200);
  return { clientId, accessToken: tok.body.access_token as string, refreshToken: tok.body.refresh_token as string };
}

/** Simulated phone: long-polls and answers commands with a handler. */
function phone(deviceId: string, secret: string, answer: (cmd: any) => any) {
  let stop = false;
  const auth = { 'x-device-id': deviceId, authorization: `Bearer ${secret}` };
  const loop = (async () => {
    while (!stop) {
      const r = await fetch(base + '/api/device/poll', {
        method: 'POST', headers: { 'content-type': 'application/json', ...auth },
        body: JSON.stringify({ status: { model: 'TestPhone' } }),
      });
      if (r.status === 200) {
        const { command } = await r.json();
        const result = await answer(command);
        await post('/api/device/result', { id: command.id, ...result }, auth);
      } else {
        await r.arrayBuffer();
        if (r.status !== 204) await new Promise((ok) => setTimeout(ok, 200));
      }
    }
  })();
  return { stop: async () => { stop = true; await loop.catch(() => {}); } };
}

async function mcpClient(url: string, headers?: Record<string, string>) {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StreamableHTTPClientTransport } = await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
  const client = new Client({ name: 'test', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers } }));
  return client;
}

before(async () => {
  redisProc = spawn('redis-server', ['--port', String(REDIS_PORT), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
  for (let i = 0; i < 50; i++) {
    try {
      const { createClient } = await import('redis');
      const c = createClient({ url: process.env.REDIS_URL });
      await c.connect(); await c.flushAll(); c.destroy();
      break;
    } catch { await new Promise((ok) => setTimeout(ok, 100)); }
  }
  await startRelay();
});

after(async () => {
  server?.close();
  (await import('../lib/store.js')).redis().then((c) => c.destroy()).catch(() => {});
  redisProc?.kill();
});

test('OAuth 2.1 + PKCE metadata, optional client_name DCR, refresh & revoke, legacy token rejected', async () => {
  const prm = await (await fetch(base + '/.well-known/oauth-protected-resource')).json();
  assert.equal(prm.resource, `${base}/api/mcp`);
  assert.deepEqual(prm.authorization_servers, [base]);

  const asm = await (await fetch(base + '/.well-known/oauth-authorization-server')).json();
  assert.equal(asm.issuer, base);
  assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);

  // DCR without client_name succeeds
  const dcr = await post('/api/oauth/register', { redirect_uris: ['http://127.0.0.1:9999/cb'] });
  assert.equal(dcr.status, 201);
  assert.ok(dcr.body.client_name);

  const deviceId = rnd(16), secret = rnd(), legacyToken = rnd();
  await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(legacyToken), name: 'OAuthPhone' });

  // Legacy token and URL token are rejected with 401 + resource_metadata
  const legacyRes = await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { authorization: `Bearer ${legacyToken}` });
  assert.equal(legacyRes.status, 401);
  assert.match(legacyRes.headers.get('www-authenticate') || '', /resource_metadata=/);

  const urlRes = await fetch(`${base}/mcp/${legacyToken}`);
  assert.equal(urlRes.status, 404);

  // Full OAuth 2.1 + PKCE flow
  const { clientId, accessToken, refreshToken } = await obtainOAuthTokens({ deviceId, deviceSecret: secret });
  const mcpOk = await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { authorization: `Bearer ${accessToken}` });
  assert.notEqual(mcpOk.status, 401);

  // Refresh token rotation
  const refreshed = await post('/api/oauth/token', {
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    client_id: clientId,
  });
  assert.equal(refreshed.status, 200);
  assert.ok(refreshed.body.access_token && refreshed.body.access_token !== accessToken);

  // Revoke new token
  const rev = await post('/api/oauth/revoke', { token: refreshed.body.access_token });
  assert.equal(rev.status, 200);
  const afterRev = await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { authorization: `Bearer ${refreshed.body.access_token}` });
  assert.equal(afterRev.status, 401);
});

test('full flow: register, OAuth 2.1 + PKCE, MCP tools, phone executes, results come back', async () => {
  const deviceId = rnd(16), secret = rnd(), token = rnd();
  const reg = await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(token), name: 'Test' });
  assert.equal(reg.status, 200);

  const { accessToken } = await obtainOAuthTokens({ deviceId, deviceSecret: secret }, 'Test MCP Client');

  const seen: any[] = [];
  const ph = phone(deviceId, secret, (cmd) => {
    seen.push(cmd);
    if (cmd.tool === 'tap') return { ok: true, content: [{ type: 'text', text: `tapped ${cmd.args.x},${cmd.args.y}` }] };
    if (cmd.tool === 'screenshot') return { ok: true, content: [{ type: 'image', data: 'AAAA', mimeType: 'image/jpeg' }] };
    return { ok: false, error: 'not implemented in test' };
  });
  await new Promise((ok) => setTimeout(ok, 300));

  const c = await mcpClient(base + '/api/mcp', { authorization: `Bearer ${accessToken}` });
  const tools = await c.listTools();
  assert.ok(tools.tools.some((t) => t.name === 'read_screen'));
  assert.ok(tools.tools.some((t) => t.name === 'run_macro'));

  const tap = await c.callTool({ name: 'tap', arguments: { x: 100, y: 200 } });
  assert.equal(tap.isError, undefined);
  assert.deepEqual(tap.content, [{ type: 'text', text: 'tapped 100,200' }]);

  const shot = await c.callTool({ name: 'screenshot', arguments: {} });
  assert.equal((shot.content as any[])[0].type, 'image');

  const bad = await c.callTool({ name: 'list_apps', arguments: {} });
  assert.equal(bad.isError, true);

  // Invalid arguments never reach the phone
  const before = seen.length;
  const inv = await c.callTool({ name: 'tap', arguments: { x: -5, y: 'a' } }).catch((e) => ({ isError: true, e }));
  assert.equal((inv as any).isError, true);
  assert.equal(seen.length, before);
  await c.close();

  await ph.stop();
});

test('wrong token is rejected', async () => {
  const r = await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { authorization: `Bearer ${rnd()}` });
  assert.equal(r.status, 401);
  const none = await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.equal(none.status, 401);
});

test('offline phone gives a clear error instead of hanging', async () => {
  const deviceId = rnd(16), secret = rnd(), token = rnd();
  await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(token), name: 'Off' });
  const { accessToken } = await obtainOAuthTokens({ deviceId, deviceSecret: secret });
  const c = await mcpClient(`${base}/api/mcp`, { authorization: `Bearer ${accessToken}` });
  const t0 = Date.now();
  const r = await c.callTool({ name: 'device_status', arguments: {} });
  assert.equal(r.isError, true);
  assert.match((r.content as any[])[0].text, /offline/);
  assert.ok(Date.now() - t0 < 2000);
  await c.close();
});

test('device secret protects re-registration and token rotation', async () => {
  const deviceId = rnd(16), secret = rnd(), t1 = rnd(), t2 = rnd();
  assert.equal((await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(t1) })).status, 200);
  assert.equal((await post('/api/device/register', { deviceId, deviceSecret: rnd(), clientTokenHash: sha(rnd()) })).status, 403);
  assert.equal((await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(t2) })).status, 200);
  assert.equal((await post('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { authorization: `Bearer ${t1}` })).status, 401);
});

test('poll and result require the device secret; a device cannot answer another device', async () => {
  const a = { id: rnd(16), secret: rnd() }, b = { id: rnd(16), secret: rnd() };
  await post('/api/device/register', { deviceId: a.id, deviceSecret: a.secret, clientTokenHash: sha(rnd()) });
  await post('/api/device/register', { deviceId: b.id, deviceSecret: b.secret, clientTokenHash: sha(rnd()) });
  const wrong = await post('/api/device/poll', {}, { 'x-device-id': a.id, authorization: `Bearer ${b.secret}` });
  assert.equal(wrong.status, 401);

  const { redis, keys } = await import('../lib/store.js');
  const r = await redis();
  const cmdId = '11111111-2222-3333-4444-555555555555';
  await r.set(keys.pending(cmdId), a.id, { EX: 30 });
  const spoof = await post('/api/device/result', { id: cmdId, ok: true, content: [] }, { 'x-device-id': b.id, authorization: `Bearer ${b.secret}` });
  assert.equal(spoof.status, 404);
  const real = await post('/api/device/result', { id: cmdId, ok: true, content: [] }, { 'x-device-id': a.id, authorization: `Bearer ${a.secret}` });
  assert.equal(real.status, 200);
});

test('phone that dies mid-command: MCP call times out instead of hanging forever', async () => {
  const { callDevice } = await import('../lib/call.js');
  const { redis, keys } = await import('../lib/store.js');
  const deviceId = rnd(16);
  const r = await redis();
  await r.set(keys.seen(deviceId), '{}', { EX: 30 });
  const t0 = Date.now();
  const res = await callDevice(deviceId, 'tap', { x: 1, y: 1 }, 2);
  assert.equal(res.isError, true);
  assert.match((res.content[0] as any).text, /did not answer/);
  assert.ok(Date.now() - t0 < 4000);
});

const mcpPing = { jsonrpc: '2.0', id: 1, method: 'tools/list' };

test('token guessing: repeated wrong tokens from one address get 429, other addresses are unaffected', async () => {
  const deviceId = rnd(16), secret = rnd(), token = rnd();
  const reg = await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(token) }, { 'x-real-ip': '198.51.100.1' });
  assert.equal(reg.status, 200);
  const { accessToken } = await obtainOAuthTokens({ deviceId, deviceSecret: secret });
  const attacker = { 'x-real-ip': '203.0.113.7' };
  for (let i = 0; i < 30; i++) {
    const r = await post('/api/mcp', mcpPing, { ...attacker, authorization: `Bearer ${rnd()}` });
    assert.equal(r.status, 401, `attempt ${i + 1}`);
  }
  assert.equal((await post('/api/mcp', mcpPing, { ...attacker, authorization: `Bearer ${rnd()}` })).status, 429);
  assert.equal((await post('/api/mcp', mcpPing, { ...attacker, authorization: `Bearer ${accessToken}` })).status, 429);
  assert.equal((await post('/api/device/poll', {}, { ...attacker, 'x-device-id': deviceId, authorization: `Bearer ${secret}` })).status, 429);
  const ok = await post('/api/mcp', mcpPing, { 'x-real-ip': '198.51.100.2', authorization: `Bearer ${accessToken}` });
  assert.notEqual(ok.status, 401);
  assert.notEqual(ok.status, 429);
});

test('browser requests (Origin header) are refused, clients without Origin are not', async () => {
  const deviceId = rnd(16), secret = rnd(), token = rnd();
  await post('/api/device/register', { deviceId, deviceSecret: secret, clientTokenHash: sha(token) }, { 'x-real-ip': '198.51.100.4' });
  const { accessToken } = await obtainOAuthTokens({ deviceId, deviceSecret: secret });
  const h = { 'x-real-ip': '198.51.100.4', authorization: `Bearer ${accessToken}` };
  assert.equal((await post('/api/mcp', mcpPing, { ...h, origin: 'https://evil.example' })).status, 403);
  assert.notEqual((await post('/api/mcp', mcpPing, h)).status, 403);
});
