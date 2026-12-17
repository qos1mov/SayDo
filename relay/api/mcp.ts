import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { json, type Req, type Res } from '../lib/http.js';
import { keys, redis } from '../lib/store.js';
import { TOOLS } from '../lib/tools.js';
import { callDevice } from '../lib/call.js';
import { allow, AUTH_FAIL_LIMIT, blocked, clientIp, recordFailure } from '../lib/ratelimit.js';
import { sendUnauthorized, verifyOAuthAccessToken } from '../lib/oauth.js';

/** Requests per minute for one OAuth access token. */
const MCP_PER_TOKEN_MIN = 120;
/** Browser origins allowed to call the endpoint (comma separated). Requests without Origin (all MCP clients that are not web pages) are always fine. */
const ALLOWED_ORIGINS = (process.env.MCP_ALLOWED_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean);

/**
 * MCP endpoint (Streamable HTTP, stateless).
 *
 * Auth: 100% OAuth 2.1 + PKCE Bearer access token (`sdo_at_...`).
 * Legacy URL tokens (`/mcp/<token>`) and raw device pairing tokens are rejected.
 */
export default async function handler(req: Req, res: Res): Promise<void> {
  const origin = req.headers['origin'];
  if (typeof origin === 'string' && !ALLOWED_ORIGINS.includes(origin)) {
    return json(res, 403, { error: 'forbidden_origin' });
  }
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-methods', 'POST, OPTIONS');
  res.setHeader('access-control-allow-headers', 'Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id');
  res.setHeader('access-control-expose-headers', 'MCP-Protocol-Version, Mcp-Session-Id, WWW-Authenticate');

  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.end();
    return;
  }

  const ip = clientIp(req);
  if (await blocked('authfail', ip, AUTH_FAIL_LIMIT)) {
    res.setHeader('retry-after', '600');
    return json(res, 429, { error: 'too_many_requests' });
  }

  const auth = await verifyOAuthAccessToken(req);
  if (!auth) {
    await recordFailure(ip);
    return sendUnauthorized(res, req, 'invalid_token', 'Valid OAuth 2.1 access token required');
  }

  if (!(await allow('mcp', auth.tokenHash, MCP_PER_TOKEN_MIN, 60))) {
    res.setHeader('retry-after', '60');
    return json(res, 429, { error: 'too_many_requests' });
  }

  if (req.method !== 'POST') {
    res.setHeader('allow', 'POST');
    return json(res, 405, { jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed' }, id: null });
  }

  const r = await redis();
  const name = (await r.hGet(keys.device(auth.deviceId), 'name')) || 'Phone';
  const server = new McpServer(
    { name: 'saydo', version: '1.0.0' },
    {
      instructions:
        `Phone "${name}". Macro first:\n` +
        '1) For any goal call find_macro with it (score under 0.6: try one phrasing in another language).\n' +
        '2) Good match (0.6+): run_macro, report briefly. SENSITIVE macros need confirm=true, only after the user confirmed that exact action.\n' +
        '3) Otherwise drive the phone: act (several steps per call), read_screen with a query. read_notifications answers "what came to me". screenshot only if the tree is empty.\n' +
        '4) Never do anything with money, passwords or sending messages unless the user asked for exactly that and confirmed it.\n' +
        '5) After a manual sequence worked, offer to save it as a macro.',
    },
  );

  for (const t of TOOLS) {
    server.registerTool(
      t.name,
      {
        title: t.title,
        description: t.description,
        inputSchema: t.input,
        annotations: { readOnlyHint: t.readOnly === true, openWorldHint: false },
      },
      async (args: Record<string, unknown>) => callDevice(auth.deviceId, t.name, args ?? {}, t.timeoutSec),
    );
  }

  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on('close', () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}
