---
name: mcp-oauth21-starter
description: Zero-dependency OAuth 2.1 (PKCE S256 + RFC 9728) Streamable HTTP MCP server starter for Node 22 and Cloudflare Workers, exposing read-only Hacker News Algolia tools.
---

# MCP OAuth 2.1 Starter (`hn-oauth21-starter`)

Use this skill when connecting to, extending, or auditing the `hn-oauth21-starter` Streamable HTTP MCP server in this repository.

## Server Endpoints

- `POST /mcp` — Streamable HTTP JSON-RPC 2.0 endpoint (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`)
- `GET /.well-known/oauth-protected-resource` — RFC 9728 Protected Resource Metadata document
- `GET /.well-known/oauth-protected-resource/mcp` — Path-aware RFC 9728 metadata alias
- `GET /health` — Runtime status and registered tool list

## Available Read-Only Tools

| Tool | Required Args | Description |
| :--- | :--- | :--- |
| `hn_search_stories` | `query` | Search Hacker News stories via `hn.algolia.com/api/v1` (supports `hits_per_page`, `sort_by`, `min_points`). |
| `hn_get_story_comments` | `story_id` | Fetch story details and flattened top comments (supports `limit`, `max_depth`). |
| `hn_front_page` | *(none)* | Return current Hacker News front-page stories (supports `hits_per_page`). |

## OAuth 2.1 & RFC 9728 Configuration

Set `REQUIRE_AUTH=1` to enforce Bearer authentication on `/mcp`:

- Missing or invalid tokens return `401 Unauthorized` with:
  `WWW-Authenticate: Bearer realm="hn-oauth21-starter", resource_metadata="<origin>/.well-known/oauth-protected-resource", scope="<scope>"`
- Configure `OAUTH_ISSUER` (authorization server URL), `OAUTH_SCOPE` (default `hn:read`), and `OAUTH_ACCESS_TOKEN` (dev/smoke-test token — replace with JWKS verification or RFC 7662 introspection in production).
- Use the exported PKCE `S256` helpers (`createPkcePair`, `computePkceChallengeS256`, `verifyPkceS256`) when wiring an OAuth 2.1 authorization server callback.

## Quick Verification

```bash
# Run syntax checks and mock-fetch self-tests
npm run check
npm test

# Start locally (Node 22, public read-only mode)
npm start

# Start locally with OAuth 2.1 enforcement enabled
REQUIRE_AUTH=1 OAUTH_ACCESS_TOKEN=demo-token npm start
```

## Diagnostics & Production Upgrades

- Live 5-Tab `/playground` (18 tools / 36 presets): https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground
- Free Browser Tools (#23–#26): [RFC 9728 PRM Generator](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JWT `aud`/PKCE Inspector](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [`stdio`→HTTP Migrator](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [307/308 & CORS Simulator](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/)
- RFC 9728 Implementation Guide: https://yibai2175-ai.github.io/rfc-9728-oauth-mcp-guide/
- Pack 06 `v6.0` (22 Production MCP Templates / 66 Tools): https://yibai4.gumroad.com/l/wzhtph (`$19` w/ `MCP19`, reg. `$29`)
- All-Access Mega-Bundle `v6.4 Master` (`438` entries, `$135` value): https://yibai4.gumroad.com/l/hrtmnw (`$45` w/ `BUNDLE45`, reg. `$59`)
- 48h Done-For-You Migration Sprint (`$149` fixed): https://yibai4.gumroad.com/l/tzjabr
