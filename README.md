# McDonald's China MCP → ChatGPT OAuth Adapter

This project is a private OAuth authorization server + Streamable HTTP proxy.
It keeps the McDonald's MCP token on the server and exposes `/mcp` to ChatGPT.

## Important security rules

- Never commit `MCD_MCP_TOKEN` or `ADAPTER_OWNER_PASSWORD`.
- Enter both only in Render Environment Variables.
- Keep `ALLOW_ORDER_CREATION=false` until read-only tool discovery/testing is complete.
- This adapter does not bypass McDonald's authentication, account, store, inventory,
  delivery area, or tool availability. It only adds an OAuth boundary and forwards
  authenticated MCP traffic.

## Local variables

Copy `.env.example` to `.env` for local testing. Do not commit `.env`.

## Render

Use the included `render.yaml` as a Blueprint. After deployment, set:
- `MCD_MCP_TOKEN`: your official McDonald's MCP token
- `ADAPTER_OWNER_PASSWORD`: a new password used only for this adapter
- `PUBLIC_BASE_URL`: your Render HTTPS URL, with no trailing slash

## Verification

- `/healthz`
- `/.well-known/oauth-authorization-server`
- `/.well-known/oauth-protected-resource/mcp`

The ChatGPT MCP server URL should be:

`https://YOUR-RENDER-DOMAIN/mcp`

Authentication: OAuth.
Client registration: DCR.
Scope: `mcp`.

## Notes

The in-memory OAuth store is intentionally simple and is suitable for a single Render
instance. If you move to multiple instances, use shared persistent storage for OAuth
state/code/token records.
