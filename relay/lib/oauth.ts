import { createHash, randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { bearer, bodyObject, json, queryParam, safeEqualHex, sha256, DEVICE_ID_RE, type Req, type Res } from './http.js';
import { keys, redis } from './store.js';
import { allow, AUTH_FAIL_LIMIT, blocked, clientIp, recordFailure } from './ratelimit.js';

const CLIENT_TTL_SEC = 180 * 24 * 3600;
const CODE_TTL_SEC = 300;
const ACCESS_TTL_SEC = 3600;
const REFRESH_TTL_SEC = 90 * 24 * 3600;

export const oauthKeys = {
  client: (clientId: string) => `saydo:oauth:client:${clientId}`,
  code: (codeHash: string) => `saydo:oauth:code:${codeHash}`,
  access: (tokenHash: string) => `saydo:oauth:access:${tokenHash}`,
  refresh: (tokenHash: string) => `saydo:oauth:refresh:${tokenHash}`,
};

function escHtml(s: string): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function getOrigin(req: IncomingMessage): string {
  const protoHeader = req.headers['x-forwarded-proto'];
  const rawHost = (req.headers['x-forwarded-host'] || req.headers['host'] || 'localhost') as string;
  const host = String(rawHost).split(',')[0].trim();
  const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(host);
  const proto = typeof protoHeader === 'string' && protoHeader
    ? protoHeader.split(',')[0].trim()
    : (isLocal ? 'http' : 'https');
  return `${proto}://${host}`;
}

export function getProtectedResourceMetadataUrl(req: IncomingMessage): string {
  return `${getOrigin(req)}/.well-known/oauth-protected-resource`;
}

export function sendUnauthorized(res: Res, req: IncomingMessage, error = 'invalid_token', description?: string): void {
  const metaUrl = getProtectedResourceMetadataUrl(req);
  const parts = [`Bearer resource_metadata="${metaUrl}"`, `error="${error}"`];
  if (description) parts.push(`error_description="${description.replace(/"/g, '')}"`);
  res.setHeader('www-authenticate', parts.join(', '));
  json(res, 401, { error, error_description: description || 'OAuth 2.1 Bearer token required' });
}

function matchesRedirectUri(registeredUri: string, requestedUri: string): boolean {
  if (!registeredUri || !requestedUri) return false;
  if (registeredUri === requestedUri) return true;
  try {
    const a = new URL(registeredUri);
    const b = new URL(requestedUri);
    const isLoopback = (h: string) => h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
    if (a.protocol === 'http:' && b.protocol === 'http:' && isLoopback(a.hostname) && isLoopback(b.hostname)) {
      return a.pathname === b.pathname && a.search === b.search;
    }
  } catch {}
  return false;
}

async function resolveOAuthClient(
  r: Awaited<ReturnType<typeof redis>>,
  clientId: string,
  redirectUri = '',
): Promise<{ client_name: string; redirect_uris: string[]; token_endpoint_auth_method?: string; client_secret_hash?: string } | null> {
  if (!clientId) return null;
  const clientRaw = await r.get(oauthKeys.client(clientId));
  if (clientRaw) {
    const client = JSON.parse(clientRaw) as {
      client_name: string;
      redirect_uris: string[];
      token_endpoint_auth_method?: string;
      client_secret_hash?: string;
    };
    if (redirectUri && (!Array.isArray(client.redirect_uris) || !client.redirect_uris.some((u) => matchesRedirectUri(u, redirectUri)))) {
      return null;
    }
    return client;
  }
  if (clientId.startsWith('sdo_cid_')) return null;
  if (redirectUri && !isValidRedirectUri(redirectUri)) return null;
  let clientName = 'MCP Client';
  if (/^https:\/\//i.test(clientId)) {
    try { clientName = new URL(clientId).hostname || clientName; } catch {}
  } else {
    clientName = clientId.slice(0, 80);
  }
  return {
    client_name: clientName,
    redirect_uris: redirectUri ? [redirectUri] : [],
    token_endpoint_auth_method: 'none',
  };
}

function isValidRedirectUri(uri: string): boolean {
  try {
    const u = new URL(uri);
    if (u.hash) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]')) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function verifyPkceS256(verifier: string, challenge: string): boolean {
  if (!verifier || !challenge || verifier.length < 43 || verifier.length > 128) return false;
  const digest = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return safeEqualHex(digest, challenge);
}

export async function verifyOAuthAccessToken(req: Req): Promise<{ deviceId: string; clientId: string; tokenHash: string } | null> {
  const token = bearer(req);
  if (!token || !token.startsWith('sdo_at_')) return null;
  const tokenHash = sha256(token);
  const r = await redis();
  const raw = await r.get(oauthKeys.access(tokenHash));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as { deviceId?: string; clientId?: string };
    if (!parsed.deviceId || !parsed.clientId) return null;
    const exists = await r.exists(keys.device(parsed.deviceId));
    if (!exists) return null;
    return { deviceId: parsed.deviceId, clientId: parsed.clientId, tokenHash };
  } catch {
    return null;
  }
}

export function handleProtectedResourceMetadata(req: Req, res: Res): void {
  const origin = getOrigin(req);
  json(res, 200, {
    resource: `${origin}/api/mcp`,
    authorization_servers: [origin],
    scopes_supported: ['mcp'],
    bearer_methods_supported: ['header'],
  });
}

export function handleAuthorizationServerMetadata(req: Req, res: Res): void {
  const origin = getOrigin(req);
  json(res, 200, {
    issuer: origin,
    authorization_endpoint: `${origin}/oauth/authorize`,
    token_endpoint: `${origin}/api/oauth/token`,
    registration_endpoint: `${origin}/api/oauth/register`,
    revocation_endpoint: `${origin}/api/oauth/revoke`,
    scopes_supported: ['mcp'],
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
    code_challenge_methods_supported: ['S256'],
    client_id_metadata_document_supported: false,
  });
}

export async function handleRegister(req: Req, res: Res): Promise<void> {
  if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
  const ip = clientIp(req);
  if (!(await allow('oauth_reg', ip, 30, 3600))) {
    return json(res, 429, { error: 'too_many_requests' });
  }
  const b = bodyObject(req);
  const redirectUris = Array.isArray(b.redirect_uris) ? b.redirect_uris.map((u) => String(u)) : [];
  if (redirectUris.length === 0 || !redirectUris.every(isValidRedirectUri)) {
    return json(res, 400, { error: 'invalid_redirect_uri', error_description: 'redirect_uris must be valid https or localhost http URLs' });
  }
  const rawName = typeof b.client_name === 'string' ? b.client_name.trim() : '';
  let fallbackHost = '';
  try { fallbackHost = new URL(redirectUris[0]).hostname; } catch {}
  const clientName = (rawName || (fallbackHost ? `MCP Client (${fallbackHost})` : 'MCP Client')).slice(0, 120);
  const tokenEndpointAuthMethod = (b.token_endpoint_auth_method === 'client_secret_post' || b.token_endpoint_auth_method === 'client_secret_basic') ? b.token_endpoint_auth_method : 'none';
  const clientId = `sdo_cid_${randomBytes(16).toString('hex')}`;
  const clientSecret = tokenEndpointAuthMethod !== 'none' ? `sdo_cs_${randomBytes(24).toString('hex')}` : undefined;

  const r = await redis();
  await r.set(
    oauthKeys.client(clientId),
    JSON.stringify({
      client_id: clientId,
      client_secret_hash: clientSecret ? sha256(clientSecret) : undefined,
      client_name: clientName,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: tokenEndpointAuthMethod,
      created_at: Date.now(),
    }),
    { EX: CLIENT_TTL_SEC },
  );

  const resp: Record<string, unknown> = {
    client_id: clientId,
    client_name: clientName,
    redirect_uris: redirectUris,
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: tokenEndpointAuthMethod,
  };
  if (clientSecret) resp.client_secret = clientSecret;
  json(res, 201, resp);
}

export async function handleAuthorizeGet(req: Req, res: Res): Promise<void> {
  if (req.method !== 'GET') return json(res, 405, { error: 'method_not_allowed' });
  const clientId = queryParam(req, 'client_id') || '';
  const redirectUri = queryParam(req, 'redirect_uri') || '';
  const responseType = queryParam(req, 'response_type') || '';
  const codeChallenge = queryParam(req, 'code_challenge') || '';
  const codeChallengeMethod = queryParam(req, 'code_challenge_method') || '';
  const state = queryParam(req, 'state') || '';
  const scope = queryParam(req, 'scope') || 'mcp';

  if (responseType !== 'code') {
    res.statusCode = 400;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end('Unsupported response_type');
    return;
  }
  if (codeChallengeMethod !== 'S256' || !codeChallenge) {
    res.statusCode = 400;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end('PKCE S256 code_challenge is required');
    return;
  }
  const r = await redis();
  const client = await resolveOAuthClient(r, clientId, redirectUri);
  if (!client) {
    res.statusCode = 400;
    res.setHeader('content-type', 'text/plain; charset=utf-8');
    res.end('Invalid client_id or redirect_uri');
    return;
  }

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize ${escHtml(client.client_name)} — SayDo Relay</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#0b0f17;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
  .card{background:#111827;border:1px solid #1f2937;border-radius:16px;max-width:420px;width:100%;padding:24px;box-shadow:0 20px 40px rgba(0,0,0,.4)}
  h1{font-size:18px;margin:0 0 8px}
  p{font-size:13px;color:#9ca3af;line-height:1.5;margin:0 0 16px}
  label{display:block;font-size:12px;color:#d1d5db;margin:12px 0 4px}
  input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #374151;background:#0b0f17;color:#f9fafb;font-size:13px}
  button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
  button:disabled{opacity:.6}
  .err{color:#f87171;font-size:12px;margin-top:10px;min-height:16px}
  .divider{text-align:center;font-size:11px;color:#6b7280;margin:12px 0 4px}
</style>
</head>
<body>
<div class="card">
  <h1>Connect ${escHtml(client.client_name)}</h1>
  <p>Authorize OAuth 2.1 + PKCE access to control your SayDo Android device.</p>
  <form id="f">
    <label>Device ID + Device Secret</label>
    <input id="deviceId" placeholder="Device ID (16-64 chars)" autocomplete="off" />
    <input id="deviceSecret" type="password" placeholder="Device Secret" style="margin-top:8px" />
    <div class="divider">— OR Legacy Pairing Token —</div>
    <input id="legacyToken" type="password" placeholder="SayDo Client Pairing Token" />
    <button type="submit" id="btn">Approve Access</button>
    <div class="err" id="err"></div>
  </form>
</div>
<script>
const params = ${JSON.stringify({ clientId, redirectUri, codeChallenge, codeChallengeMethod, state, scope })};
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = document.getElementById('btn');
  const err = document.getElementById('err');
  err.textContent = '';
  btn.disabled = true;
  try {
    const r = await fetch('/api/oauth/authorize-approve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        ...params,
        deviceId: document.getElementById('deviceId').value.trim(),
        deviceSecret: document.getElementById('deviceSecret').value.trim(),
        legacyToken: document.getElementById('legacyToken').value.trim(),
      }),
    });
    const d = await r.json();
    if (!r.ok || !d.redirect_to) {
      err.textContent = d.error_description || d.error || 'Authorization failed';
      btn.disabled = false;
      return;
    }
    window.location.href = d.redirect_to;
  } catch (ex) {
    err.textContent = String(ex);
    btn.disabled = false;
  }
});
</script>
</body>
</html>`;
  res.statusCode = 200;
  res.setHeader('content-type', 'text/html; charset=utf-8');
  res.setHeader('cache-control', 'no-store');
  res.end(html);
}

export async function handleAuthorizeApprove(req: Req, res: Res): Promise<void> {
  if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
  const ip = clientIp(req);
  if (await blocked('authfail', ip, AUTH_FAIL_LIMIT)) {
    res.setHeader('retry-after', '600');
    return json(res, 429, { error: 'too_many_requests' });
  }

  const b = bodyObject(req);
  const clientId = String(b.clientId ?? b.client_id ?? '');
  const redirectUri = String(b.redirectUri ?? b.redirect_uri ?? '');
  const codeChallenge = String(b.codeChallenge ?? b.code_challenge ?? '');
  const codeChallengeMethod = String(b.codeChallengeMethod ?? b.code_challenge_method ?? '');
  const state = String(b.state ?? '');
  const scope = String(b.scope ?? 'mcp');

  if (!clientId || !redirectUri || codeChallengeMethod !== 'S256' || !codeChallenge) {
    return json(res, 400, { error: 'invalid_request', error_description: 'Missing OAuth PKCE parameters' });
  }

  const r = await redis();
  const client = await resolveOAuthClient(r, clientId, redirectUri);
  if (!client) return json(res, 400, { error: 'invalid_client', error_description: 'Invalid client_id or redirect_uri' });

  let resolvedDeviceId: string | null = null;
  const deviceId = String(b.deviceId ?? '');
  const deviceSecret = String(b.deviceSecret ?? '');
  const legacyToken = String(b.legacyToken ?? '');

  if (deviceId && deviceSecret && DEVICE_ID_RE.test(deviceId) && deviceSecret.length >= 32 && deviceSecret.length <= 200) {
    const storedSecret = await r.hGet(keys.device(deviceId), 'secret');
    if (storedSecret && safeEqualHex(storedSecret, sha256(deviceSecret))) {
      resolvedDeviceId = deviceId;
    }
  } else if (legacyToken && legacyToken.length >= 32 && legacyToken.length <= 200) {
    const devId = await r.get(keys.token(sha256(legacyToken)));
    if (devId && (await r.exists(keys.device(devId)))) {
      resolvedDeviceId = devId;
    }
  }

  if (!resolvedDeviceId) {
    await recordFailure(ip);
    return json(res, 401, { error: 'access_denied', error_description: 'Invalid device credentials' });
  }

  const code = `sdo_code_${randomBytes(24).toString('hex')}`;
  await r.set(
    oauthKeys.code(sha256(code)),
    JSON.stringify({
      clientId,
      redirectUri,
      codeChallenge,
      deviceId: resolvedDeviceId,
      scope,
    }),
    { EX: CODE_TTL_SEC },
  );

  const target = new URL(redirectUri);
  target.searchParams.set('code', code);
  if (state) target.searchParams.set('state', state);

  json(res, 200, { ok: true, redirect_to: target.toString() });
}

async function parseTokenBody(req: Req): Promise<Record<string, string>> {
  const b = bodyObject(req);
  if (Object.keys(b).length > 0) {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(b)) out[k] = String(v ?? '');
    return out;
  }
  let text = '';
  if (typeof req.body === 'string') {
    text = req.body;
  } else if (Buffer.isBuffer(req.body)) {
    text = req.body.toString('utf8');
  } else if (req.body === undefined || req.body === null) {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.from(c));
    text = Buffer.concat(chunks).toString('utf8');
  }
  if (!text.trim()) return {};
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(text).entries());
  }
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object') {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) out[k] = String(v ?? '');
      return out;
    }
  } catch {}
  if (text.includes('=')) {
    return Object.fromEntries(new URLSearchParams(text).entries());
  }
  return {};
}

function safeDecodeBasicComp(s: string): string {
  try {
    return decodeURIComponent(String(s).replace(/\+/g, ' '));
  } catch {
    return String(s);
  }
}

function parseBasicAuth(req: Req): { clientId: string; clientSecret: string } {
  const auth = String(req.headers['authorization'] || '');
  if (!auth.toLowerCase().startsWith('basic ')) return { clientId: '', clientSecret: '' };
  try {
    const decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    if (idx === -1) return { clientId: safeDecodeBasicComp(decoded), clientSecret: '' };
    return {
      clientId: safeDecodeBasicComp(decoded.slice(0, idx)),
      clientSecret: safeDecodeBasicComp(decoded.slice(idx + 1)),
    };
  } catch {
    return { clientId: '', clientSecret: '' };
  }
}

export async function handleToken(req: Req, res: Res): Promise<void> {
  if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
  const ip = clientIp(req);
  if (await blocked('authfail', ip, AUTH_FAIL_LIMIT)) {
    res.setHeader('retry-after', '600');
    return json(res, 429, { error: 'too_many_requests' });
  }

  const params = await parseTokenBody(req);
  const grantType = params.grant_type || '';
  const r = await redis();

  if (grantType === 'authorization_code') {
    const code = params.code || '';
    const redirectUri = params.redirect_uri || '';
    const basic = parseBasicAuth(req);
    const clientId = basic.clientId || params.client_id || '';
    const codeVerifier = params.code_verifier || '';

    if (!code || !redirectUri || !clientId || !codeVerifier) {
      return json(res, 400, { error: 'invalid_request', error_description: 'Missing code, redirect_uri, client_id, or code_verifier' });
    }

    const codeKey = oauthKeys.code(sha256(code));
    const codeRaw = await r.getDel(codeKey);
    if (!codeRaw) {
      await recordFailure(ip);
      return json(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired authorization code' });
    }

    const record = JSON.parse(codeRaw) as {
      clientId: string;
      redirectUri: string;
      codeChallenge: string;
      deviceId: string;
      scope: string;
    };

    if (record.clientId !== clientId || !matchesRedirectUri(record.redirectUri, redirectUri)) {
      await recordFailure(ip);
      return json(res, 400, { error: 'invalid_grant', error_description: 'Client or redirect_uri mismatch' });
    }

    if (!verifyPkceS256(codeVerifier, record.codeChallenge)) {
      await recordFailure(ip);
      return json(res, 400, { error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' });
    }

    const clientRaw = await r.get(oauthKeys.client(clientId));
    if (clientRaw) {
      const client = JSON.parse(clientRaw) as { token_endpoint_auth_method?: string; client_secret_hash?: string };
      if (client.token_endpoint_auth_method === 'client_secret_post' || client.token_endpoint_auth_method === 'client_secret_basic') {
        const cs = basic.clientSecret || params.client_secret || '';
        if (!cs || !client.client_secret_hash || !safeEqualHex(client.client_secret_hash, sha256(cs))) {
          await recordFailure(ip);
          return json(res, 401, { error: 'invalid_client' });
        }
      }
    }

    const accessToken = `sdo_at_${randomBytes(24).toString('hex')}`;
    const refreshToken = `sdo_rt_${randomBytes(24).toString('hex')}`;

    await r.multi()
      .set(oauthKeys.access(sha256(accessToken)), JSON.stringify({ deviceId: record.deviceId, clientId, scope: record.scope }), { EX: ACCESS_TTL_SEC })
      .set(oauthKeys.refresh(sha256(refreshToken)), JSON.stringify({ deviceId: record.deviceId, clientId, scope: record.scope }), { EX: REFRESH_TTL_SEC })
      .exec();

    return json(res, 200, {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ACCESS_TTL_SEC,
      refresh_token: refreshToken,
      scope: record.scope || 'mcp',
    });
  }

  if (grantType === 'refresh_token') {
    const refreshToken = params.refresh_token || '';
    const basic = parseBasicAuth(req);
    const clientId = basic.clientId || params.client_id || '';
    if (!refreshToken) {
      return json(res, 400, { error: 'invalid_request', error_description: 'Missing refresh_token' });
    }
    const rtKey = oauthKeys.refresh(sha256(refreshToken));
    const rtRaw = await r.getDel(rtKey);
    if (!rtRaw) {
      await recordFailure(ip);
      return json(res, 400, { error: 'invalid_grant', error_description: 'Invalid or expired refresh_token' });
    }
    const record = JSON.parse(rtRaw) as { deviceId: string; clientId: string; scope?: string };
    if (clientId && record.clientId !== clientId) {
      await recordFailure(ip);
      return json(res, 400, { error: 'invalid_grant', error_description: 'client_id mismatch' });
    }

    const nextAccess = `sdo_at_${randomBytes(24).toString('hex')}`;
    const nextRefresh = `sdo_rt_${randomBytes(24).toString('hex')}`;
    await r.multi()
      .set(oauthKeys.access(sha256(nextAccess)), JSON.stringify({ deviceId: record.deviceId, clientId: record.clientId, scope: record.scope || 'mcp' }), { EX: ACCESS_TTL_SEC })
      .set(oauthKeys.refresh(sha256(nextRefresh)), JSON.stringify({ deviceId: record.deviceId, clientId: record.clientId, scope: record.scope || 'mcp' }), { EX: REFRESH_TTL_SEC })
      .exec();

    return json(res, 200, {
      access_token: nextAccess,
      token_type: 'Bearer',
      expires_in: ACCESS_TTL_SEC,
      refresh_token: nextRefresh,
      scope: record.scope || 'mcp',
    });
  }

  return json(res, 400, { error: 'unsupported_grant_type' });
}

export async function handleRevoke(req: Req, res: Res): Promise<void> {
  if (req.method !== 'POST') return json(res, 405, { error: 'method_not_allowed' });
  const params = await parseTokenBody(req);
  const token = params.token || '';
  if (token) {
    const h = sha256(token);
    const r = await redis();
    await r.del([oauthKeys.access(h), oauthKeys.refresh(h)]);
  }
  json(res, 200, { ok: true });
}
