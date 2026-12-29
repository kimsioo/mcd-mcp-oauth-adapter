const express = require("express");
const crypto = require("node:crypto");
const { requestLog } = require("./request-log.cjs");

const app = express();
app.disable("x-powered-by");

const PORT = Number(process.env.PORT || 3000);
const MCD_MCP_URL = (process.env.MCD_MCP_URL || "https://mcp.mcd.cn").replace(/\/+$/, "");
const MCD_MCP_TOKEN = process.env.MCD_MCP_TOKEN || "";
const OWNER_PASSWORD = process.env.ADAPTER_OWNER_PASSWORD || "";
const BASE_URL = (process.env.PUBLIC_BASE_URL || "").replace(/\/+$/, "");
const ALLOW_ORDER_CREATION = String(process.env.ALLOW_ORDER_CREATION || "false").toLowerCase() === "true";
const ACCESS_TTL = Number(process.env.OAUTH_ACCESS_TOKEN_TTL_SECONDS || 900);
const REFRESH_TTL = Number(process.env.OAUTH_REFRESH_TOKEN_TTL_SECONDS || 2592000);
const CODE_TTL = Number(process.env.OAUTH_AUTHORIZATION_CODE_TTL_SECONDS || 300);
const ISSUER = BASE_URL || `http://localhost:${PORT}`;

const clients = new Map();
const authCodes = new Map();
const accessTokens = new Map();
const refreshTokens = new Map();

const ORDER_TOOL_RE = /(order|checkout|payment|pay|redeem|exchange|coupon.?redeem|积分|兑换|下单|支付|订单)/i;

function randomToken(prefix = "") {
  return prefix + crypto.randomBytes(32).toString("base64url");
}

function sha256Base64Url(value) {
  return crypto.createHash("sha256").update(value).digest("base64url");
}

function timingSafeEqualString(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function now() { return Date.now(); }

function publicBase(req) {
  return BASE_URL || `${req.protocol}://${req.get("host")}`;
}

function metadata(req) {
  const issuer = publicBase(req);
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    registration_endpoint: `${issuer}/register`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    scopes_supported: ["mcp"],
    authorization_response_iss_parameter_supported: true
  };
}

function protectedResourceMetadata(req) {
  const issuer = publicBase(req);
  return {
    resource: `${issuer}/mcp`,
    authorization_servers: [issuer],
    bearer_methods_supported: ["header"],
    scopes_supported: ["mcp"]
  };
}

function htmlEscape(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
  }[c]));
}

function cleanup() {
  const t = now();
  for (const [k, v] of authCodes) if (v.expiresAt <= t) authCodes.delete(k);
  for (const [k, v] of accessTokens) if (v.expiresAt <= t) accessTokens.delete(k);
  for (const [k, v] of refreshTokens) if (v.expiresAt <= t) refreshTokens.delete(k);
}
setInterval(cleanup, 60_000).unref();

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version, MCP-Session-Id, Last-Event-ID");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/healthz", (req, res) => {
  res.json({
    status: "ok",
    service: "mcd-chatgpt-oauth-adapter",
    oauth: OWNER_PASSWORD ? "ready" : "not-configured",
    upstream: "not-contacted",
    orderCreation: ALLOW_ORDER_CREATION ? "enabled" : "blocked"
  });
});

app.get("/.well-known/oauth-authorization-server", (req, res) => {
  res.json(metadata(req));
});

app.get("/.well-known/oauth-protected-resource", (req, res) => {
  res.json(protectedResourceMetadata(req));
});

app.get("/.well-known/oauth-protected-resource/mcp", (req, res) => {
  res.json(protectedResourceMetadata(req));
});

app.use("/register", express.json({ limit: "32kb" }));
app.post("/register", (req, res) => {
  const body = req.body || {};
  const clientId = randomToken("client_");
  const clientSecret = randomToken("secret_");
  clients.set(clientId, {
    clientId,
    clientSecret,
    redirectUris: Array.isArray(body.redirect_uris) ? body.redirect_uris : [],
    tokenEndpointAuthMethod: body.token_endpoint_auth_method || "none",
    createdAt: now()
  });
  res.status(201).json({
    client_id: clientId,
    client_secret: clientSecret,
    client_id_issued_at: Math.floor(now() / 1000),
    client_secret_expires_at: 0,
    redirect_uris: clients.get(clientId).redirectUris,
    response_types: ["code"],
    grant_types: ["authorization_code", "refresh_token"],
    token_endpoint_auth_method: body.token_endpoint_auth_method || "none"
  });
});

app.get("/authorize", (req, res) => {
  const {
    response_type, client_id, redirect_uri, state,
    code_challenge, code_challenge_method, scope
  } = req.query;

  if (response_type !== "code" || !client_id || !redirect_uri || !code_challenge ||
      code_challenge_method !== "S256") {
    return res.status(400).send("Invalid OAuth authorization request.");
  }
  const client = clients.get(client_id);
  if (!client) return res.status(400).send("Unknown client.");
  if (client.redirectUris.length && !client.redirectUris.includes(redirect_uri)) {
    return res.status(400).send("Invalid redirect_uri.");
  }

  const formAction = htmlEscape(`${publicBase(req)}/authorize`);
  res.setHeader("Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com; base-uri 'none'; frame-ancestors 'none'");
  res.type("html").send(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize McDonald's MCP</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;max-width:520px;margin:48px auto;padding:0 20px}
input{width:100%;box-sizing:border-box;padding:12px;margin:8px 0 18px;border:1px solid #bbb;border-radius:8px}
button{padding:12px 18px;border:0;border-radius:8px;background:#198754;color:#fff;font-size:16px}
small{color:#666}
</style></head><body>
<h1>Authorize McDonald's MCP</h1>
<p>This is your private adapter. Enter the adapter password you configured in Render.</p>
<form method="post" action="${formAction}">
<input type="hidden" name="client_id" value="${htmlEscape(client_id)}">
<input type="hidden" name="redirect_uri" value="${htmlEscape(redirect_uri)}">
<input type="hidden" name="state" value="${htmlEscape(state || "")}">
<input type="hidden" name="code_challenge" value="${htmlEscape(code_challenge)}">
<input type="hidden" name="code_challenge_method" value="S256">
<input type="hidden" name="scope" value="${htmlEscape(scope || "mcp")}">
<label>Adapter password</label>
<input type="password" name="password" autocomplete="current-password" required>
<button type="submit">Allow</button>
</form>
<small>Your McDonald's MCP Token is not entered here.</small>
</body></html>`);
});

app.use("/authorize", express.urlencoded({ extended: false, limit: "16kb" }));
app.post("/authorize", (req, res) => {
  const { client_id, redirect_uri, state, code_challenge, code_challenge_method, password, scope } = req.body || {};
  const client = clients.get(client_id);
  if (!client || !redirect_uri || !code_challenge || code_challenge_method !== "S256") {
    return res.status(400).send("Invalid authorization request.");
  }
  if (client.redirectUris.length && !client.redirectUris.includes(redirect_uri)) {
    return res.status(400).send("Invalid redirect_uri.");
  }
  if (!timingSafeEqualString(password, OWNER_PASSWORD)) {
    return res.status(401).send("Incorrect adapter password.");
  }

  const code = randomToken("code_");
  authCodes.set(code, {
    clientId: client_id,
    redirectUri: redirect_uri,
    codeChallenge: code_challenge,
    scope: scope || "mcp",
    expiresAt: now() + CODE_TTL * 1000,
    used: false
  });

  const u = new URL(redirect_uri);
  u.searchParams.set("code", code);
  if (state) u.searchParams.set("state", state);
  u.searchParams.set("iss", publicBase(req));
  requestLog(req, { status: 302, event: "authorize_success", redirect: u.origin + u.pathname });
  res.redirect(302, u.toString());
});

app.use("/token", express.urlencoded({ extended: false, limit: "16kb" }));
app.post("/token", (req, res) => {
  const { grant_type } = req.body || {};

  if (grant_type === "authorization_code") {
    const { code, client_id, client_secret, redirect_uri, code_verifier } = req.body;
    const entry = authCodes.get(code);
    if (!entry || entry.used || entry.expiresAt <= now()) {
      return res.status(400).json({ error: "invalid_grant" });
    }
    const client = clients.get(client_id);
    if (!client || entry.clientId !== client_id || entry.redirectUri !== redirect_uri) {
      return res.status(400).json({ error: "invalid_grant" });
    }
    if (client.clientSecret && client_secret && !timingSafeEqualString(client_secret, client.clientSecret)) {
      return res.status(401).json({ error: "invalid_client" });
    }
    if (!code_verifier || sha256Base64Url(code_verifier) !== entry.codeChallenge) {
      return res.status(400).json({ error: "invalid_grant", error_description: "PKCE verification failed" });
    }
    entry.used = true;
    const access = randomToken("mcd_access_");
    const refresh = randomToken("mcd_refresh_");
    accessTokens.set(access, { clientId: client_id, scope: entry.scope, expiresAt: now() + ACCESS_TTL * 1000 });
    refreshTokens.set(refresh, { clientId: client_id, scope: entry.scope, expiresAt: now() + REFRESH_TTL * 1000 });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    return res.json({
      access_token: access,
      token_type: "Bearer",
      expires_in: ACCESS_TTL,
      refresh_token: refresh,
      scope: entry.scope
    });
  }

  if (grant_type === "refresh_token") {
    const { refresh_token, client_id } = req.body;
    const entry = refreshTokens.get(refresh_token);
    if (!entry || entry.expiresAt <= now() || entry.clientId !== client_id) {
      return res.status(400).json({ error: "invalid_grant" });
    }
    const access = randomToken("mcd_access_");
    accessTokens.set(access, { clientId: client_id, scope: entry.scope, expiresAt: now() + ACCESS_TTL * 1000 });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    return res.json({
      access_token: access,
      token_type: "Bearer",
      expires_in: ACCESS_TTL,
      scope: entry.scope
    });
  }

  res.status(400).json({ error: "unsupported_grant_type" });
});

function getAccessToken(req) {
  const h = req.get("authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1] : null;
}

function requireAdapterToken(req, res) {
  const token = getAccessToken(req);
  const entry = token && accessTokens.get(token);
  if (!entry || entry.expiresAt <= now()) {
    const meta = `${publicBase(req)}/.well-known/oauth-protected-resource/mcp`;
    res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${meta}", scope="mcp"`);
    res.status(401).json({ error: "invalid_token" });
    return null;
  }
  return { token, entry };
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

async function proxyMcp(req, res) {
  const auth = requireAdapterToken(req, res);
  if (!auth) return;

  if (!MCD_MCP_TOKEN) {
    return res.status(500).json({ error: "upstream_not_configured" });
  }

  const body = await readBody(req);
  if (!ALLOW_ORDER_CREATION && body.length) {
    try {
      const text = body.toString("utf8");
      const rpc = JSON.parse(text);
      const calls = Array.isArray(rpc) ? rpc : [rpc];
      for (const msg of calls) {
        if (msg && msg.method === "tools/call" && ORDER_TOOL_RE.test(String(msg.params?.name || ""))) {
          return res.status(403).json({
            jsonrpc: "2.0",
            error: { code: -32001, message: "Order/payment/redeem tools are blocked by ALLOW_ORDER_CREATION=false." },
            id: msg.id ?? null
          });
        }
      }
    } catch {
      // Non-JSON or streaming payload: forward unchanged.
    }
  }

  const headers = {};
  for (const name of [
    "content-type", "accept", "mcp-protocol-version", "mcp-session-id",
    "last-event-id", "cache-control"
  ]) {
    const value = req.get(name);
    if (value) headers[name] = value;
  }
  headers.authorization = `Bearer ${MCD_MCP_TOKEN}`;

  try {
    const upstream = await fetch(MCD_MCP_URL, {
      method: req.method,
      headers,
      body: ["GET", "HEAD"].includes(req.method) ? undefined : body,
      redirect: "manual"
    });

    res.status(upstream.status);
    upstream.headers.forEach((value, key) => {
      if (!["content-length", "transfer-encoding", "connection"].includes(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });

    if (!upstream.body) return res.end();
    const reader = upstream.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      res.write(Buffer.from(value));
    }
    res.end();
  } catch (err) {
    console.error(JSON.stringify({ event: "upstream_error", name: err?.name, message: err?.message }));
    if (!res.headersSent) res.status(502).json({ error: "upstream_auth_failed_or_unreachable" });
    else res.end();
  }
}

app.all("/mcp", proxyMcp);

app.use((err, req, res, next) => {
  console.error(JSON.stringify({ event: "request_error", message: err?.message }));
  if (res.headersSent) return next(err);
  res.status(500).json({ error: "internal_error" });
});

app.listen(PORT, () => {
  console.log(JSON.stringify({
    event: "server_started",
    port: PORT,
    upstream: MCD_MCP_URL,
    orderCreation: ALLOW_ORDER_CREATION ? "enabled" : "blocked"
  }));
});
