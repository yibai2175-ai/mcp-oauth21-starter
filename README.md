# mcp-oauth21-starter

[![CI](https://github.com/yibai2175-ai/mcp-oauth21-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-oauth21-starter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency OAuth 2.1 (PKCE `S256` + RFC 9728) Streamable HTTP MCP server starter for Node 22 & Cloudflare Workers.**

Ship a spec-compliant remote MCP server in under 5 minutes without Express, SDK bloat, or mystery middleware. Includes a **real, working, read-only Hacker News / Algolia JSON API server** (`hn_search_stories`, `hn_get_story_comments`, `hn_front_page`) ready for Claude Code, Cursor, Gemini, and ChatGPT MCP clients.

- **License:** MIT ([Yibai Studio / ActionBridge Labs](./LICENSE))
- **Runtime:** Zero npm dependencies — pure Node.js 22+ and Cloudflare Workers Web APIs
- **Live 5-Tab MCP Playground (`actionbridge-mcp-00073-9md` — Zero Key, `22` Tools / `44` Presets + 1-Click Markdown Audit Report):** [JSON-RPC](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Token Optimizer (`-49.7%`/`-65.3%`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tab=optimizer) · [Dogfood Self-Audit (`5,883` tok / `95/100 PASS` / `BURIED_NORMATIVE_CONSTRAINT`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) · [Config Builder](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tab=config) · [Header Auditor](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tab=headers) · [Sprint Workbench](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tab=sprint)
- **Glama & Sitemap:** [Glama MCP Connector](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) · `135` sitemap routes (`60/60` reciprocal `hreflang`)
- **Companion Probe (`57e4675`):** [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) — 10 core RFC 9728 / OAuth 2.1 checks + 3 advisory checks (`HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`, `SSRF_METADATA_TARGET`)
- **52-Server 2026 Compliance Benchmark (snapshot):** [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/)
- **Free Browser Tools (`30/30` EN/JP, incl. #23–#30):** [PRM Generator](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JWT `aud`/PKCE](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [`stdio`→HTTP](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [SSE→HTTP](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [Scopes](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [DCR/CIMD](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [Readiness Scorecard](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/)

---

## Visual Preview & Case Study

![RFC 9728 Protected Resource Metadata and 401 WWW-Authenticate for Streamable HTTP MCP](https://yibai2175-ai.github.io/assets/devto/fig_5333137.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## 52-Server 2026 MCP Benchmark Findings

Why start from a verified RFC 9728 + CORS template? On `2026-12-22` we ran a read-only probe across **52 live production remote MCP servers** (`40` OAuth RFC 9728 + `12` public endpoints) using [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe):

- **Overall pass rate:** **`228/379` applicable checks PASS (`60.2%`)** · only **`3/52` (`5.8%`)** pass a full **`7/7`** (`WorkOS`, `ActionBridge MCP`, `Firecrawl`).
- **`44/52` (`84.6%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` (`37/40` / `92.5%` among OAuth servers).
- **`30/52` (`57.7%`)** failing `POST /mcp/` trailing-slash safety (`26/40` / `65.0%` among OAuth servers).
- **`28/52` (`53.8%`)** failing `OPTIONS` CORS preflight.
- **`10/40` (`25.0%`)** failing RFC 9728 Protected Resource Metadata (`PRM`) or `401 WWW-Authenticate` challenge.
- Those top 3 gateway header/routing bugs (`44 + 30 + 28 = 102`) account for **`67.5%` of all `151` failures**.

| Resource | Link |
| :--- | :--- |
| **52-Server 2026 Compliance Benchmark Report** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) · [&#26085;&#26412;&#35486;](https://yibai2175-ai.github.io/jp/reports/mcp-2026-compliance-benchmark/) |
| **Live 5-Tab MCP Playground** (`actionbridge-mcp-00073-9md`, `22` tools / `44` presets, `5,883 tok / 95/100 PASS`, `BURIED_NORMATIVE_CONSTRAINT`) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) |
| **Glama MCP Connector** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **Free Browser Tools (`30/30` EN/JP, incl. #23–#30)** | [PRM Generator](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JWT/PKCE](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [`stdio`→HTTP](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [SSE→HTTP](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [Readiness Scorecard](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) |
| **Companion Probe CLI (`57e4675`, `--markdown` PR gate)** | [`yibai2175-ai/mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) (`HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`, `SSRF_METADATA_TARGET`) |
| **Pack 06 `v6.0` — 22 Production MCP Templates (66 Tools)** | [`$19` w/ `MCP19` (reg. `$29`)](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Mega-Bundle** | [`$45` w/ `BUNDLE45` (reg. `$59`)](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint** | [`$149` fixed](https://yibai4.gumroad.com/l/tzjabr) |

---

## Why This Starter Exists

Most remote MCP failures happen before a single tool runs: missing `/.well-known/oauth-protected-resource` metadata, bare `401` responses without `WWW-Authenticate: Bearer resource_metadata=...`, omitted `Mcp-Session-Id` expose headers, or broken PKCE `S256` verification.

This template gives you a clean, single-file implementation for **both** runtimes:

```text
mcp-oauth21-starter/
├── node-server/
│   ├── server.mjs          # Zero-dependency Node 22 Streamable HTTP /mcp server
│   └── package.json
├── cloudflare-worker/
│   ├── src/index.ts        # Zero-dependency Cloudflare Workers TypeScript server
│   ├── wrangler.toml
│   └── package.json
├── test/
│   └── selftest.mjs        # Mock-fetch suite (60 checks: JSON-RPC, RFC 9728, PKCE S256, 308, CORS allowlist & SSRF guard)
├── .mcp.json               # Example Cursor / Claude Code HTTP MCP config
├── SKILL.md                # Agent-ready skill instructions
├── package.json
└── LICENSE                 # MIT
```

---

## Quickstart

### 1. Run Locally on Node.js 22+

```bash
git clone https://github.com/yibai2175-ai/mcp-oauth21-starter.git
cd mcp-oauth21-starter

# Public read-only mode (great for testing tools immediately)
npm start
```

Server starts at `http://127.0.0.1:8787`:

- `POST /mcp` — Streamable HTTP MCP endpoint
- `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata
- `GET /.well-known/oauth-protected-resource/mcp` — Path-aware RFC 9728 alias
- `GET /health` — Status & tool inventory

### 2. Enable OAuth 2.1 Enforcement (`401 WWW-Authenticate`)

```bash
REQUIRE_AUTH=1 \
OAUTH_ISSUER="https://auth.your-domain.com" \
OAUTH_SCOPE="hn:read" \
OAUTH_ACCESS_TOKEN="replace-with-local-test-token" \
npm start
```

Probe the RFC 9728 challenge:

```bash
curl -i -X POST http://127.0.0.1:8787/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'
```

Response includes:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer realm="hn-oauth21-starter", resource_metadata="http://127.0.0.1:8787/.well-known/oauth-protected-resource", scope="hn:read"
```

> **Production note:** `OAUTH_ACCESS_TOKEN` is included for local smoke tests and CI. Pass a custom `verifyToken` callback (or wire JWKS JWT validation / RFC 7662 introspection) before exposing private data.

### 3. Deploy to Cloudflare Workers

```bash
cd cloudflare-worker
npx wrangler dev      # Local Workers runtime
npx wrangler deploy   # Edge deploy
```

To enforce auth in production:

```bash
npx wrangler secret put OAUTH_ACCESS_TOKEN
# Then set REQUIRE_AUTH = "1" and OAUTH_ISSUER in wrangler.toml
```

### 4. Connect Claude Code or Cursor

**Claude Code (`claude mcp add`):**

```bash
claude mcp add --transport http hn-oauth21-starter http://127.0.0.1:8787/mcp
```

**Cursor / `.mcp.json` (included at repo root):**

```json
{
  "mcpServers": {
    "hn-oauth21-starter": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp"
    }
  }
}
```

### 5. Run the Self-Test Suite

```bash
npm run check   # Syntax check Node (.mjs) and Worker (.ts via --experimental-strip-types)
npm test        # Offline mock-fetch suite (60/60 tests: MCP JSON-RPC, RFC 9728, 401, PKCE S256, 308, CORS allowlist & SSRF guard)
```

---

## Included Tools (Hacker News Public JSON API)

All three tools are strictly **read-only** (`readOnlyHint: true`, `destructiveHint: false`) and call [`https://hn.algolia.com/api/v1/search?query=mcp&hitsPerPage=1`](https://hn.algolia.com/api/v1/search?query=mcp&hitsPerPage=1) with zero API keys required.

| Tool | Required | Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `hn_search_stories` | `query` | `hits_per_page` (1-25), `sort_by` (`relevance` \| `date`), `min_points` | Search Hacker News stories with points, comments, author, and URLs. |
| `hn_get_story_comments` | `story_id` | `limit` (1-50), `max_depth` (1-5) | Fetch a story and flattened comment tree with stripped HTML and truncation. |
| `hn_front_page` | *(none)* | `hits_per_page` (1-30) | Retrieve current Hacker News front-page stories. |

---

## RFC 9728 & OAuth 2.1 Compliance Checklist

- [x] **Streamable HTTP `/mcp`** supporting `initialize`, `notifications/initialized` (`202 Accepted`), `ping`, `tools/list`, `tools/call`, and batch JSON-RPC arrays
- [x] **Trailing-slash `/mcp/` canonical redirect** returning `HTTP 308` with relative `Location: /mcp` (never downgrading `https://` to `http://` behind proxies)
- [x] **RFC 9728 Discovery** at `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`
- [x] **`authorization_servers`, `resource`, `scopes_supported`, `bearer_methods_supported: ["header"]`** included in metadata JSON
- [x] **RFC 9728 `401 WWW-Authenticate`** challenge returning `resource_metadata="..."` on missing tokens and `error="invalid_token"` on rejected tokens
- [x] **PKCE `S256` (RFC 7636)** helpers exported in both runtimes (`createPkcePair`, `computePkceChallengeS256`, `verifyPkceS256`) using Web Crypto SHA-256 and constant-time equality
- [x] **CORS preflight, browser Origin allowlist & exposed headers** (`Access-Control-Allow-Headers: Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID`; `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version`), optional `ALLOWED_ORIGINS` (e.g. `https://claude.ai,https://chatgpt.com`), open `*` by default so browser MCP clients are not blocked with `403`
- [x] **SSRF & OAuth URL guard (`classifyBlockedSsrfHost` & `validateOAuthConfigUrls`)** — exported in both Node 22 & Worker runtimes and enforced on `/.well-known/oauth-protected-resource` (plus Node CLI startup). Spares dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`) and public HTTPS; rejects IMDS `169.254/16` (incl. obfuscated decimal/hex/octal IPv4), cloud metadata hosts, RFC 1918, CGNAT `100.64/10`, dotted/hex IPv4-mapped IPv6, NAT64 `64:ff9b::/96`, IPv6 ULA `fc00::/7`, link-local `fe80::/10` + zone IDs, and unspecified `0.0.0.0`/`[::]` unless `ALLOW_PRIVATE_OAUTH_URLS=1` is set (non-`http(s)` schemes and credentialed `@` URLs are always rejected).
- [x] **Strict input bounds** (`hits_per_page`, `story_id`, `max_depth`) and `additionalProperties: false` JSON Schemas
- [x] **Unit-tested offline** against the official RFC 7636 Appendix B PKCE test vector and `mcp-rfc9728-probe` (`57e4675`) advisory checks (`HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`, `SSRF_METADATA_TARGET`)

Want to audit your own server? Probe it with [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) (`57e4675`) or test live in the [5-Tab MCP Playground (`actionbridge-mcp-00073-9md`, `22` tools / `44` presets + 1-click Markdown Audit Report)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground).

---

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `REQUIRE_AUTH` | `0` | Set to `1` (or `true`) to require `Authorization: Bearer <token>` on `/mcp`. |
| `OAUTH_ISSUER` | `https://auth.example.com` | Authorization Server URL published in `authorization_servers`. |
| `OAUTH_SCOPE` | `hn:read` | Space-delimited scopes advertised in metadata and `WWW-Authenticate`. |
| `OAUTH_ACCESS_TOKEN` | *(unset)* | Optional static Bearer token for local/CI testing when `REQUIRE_AUTH=1`. |
| `ALLOWED_ORIGINS` | `*` *(open)* | Optional comma-separated Origin allowlist (e.g. `https://claude.ai,https://chatgpt.com`); reflects exact origin with `Vary: Origin`, allows CLI requests with no `Origin` header, and blocks unlisted browser Origins with `403 {"error":"origin_not_allowed"}`. |
| `ALLOW_PRIVATE_OAUTH_URLS` | `0` | Set to `1` (or `true`) to opt in private/internal `MCP_RESOURCE_URL` or `OAUTH_ISSUER` hosts past `validateOAuthConfigUrls` SSRF checks (non-`http(s)` schemes and credentialed `@` URLs remain blocked). |
| `MCP_RESOURCE_URL` | `<origin>/mcp` | Override the canonical `resource` identifier in RFC 9728 metadata. |
| `PUBLIC_ORIGIN` | *(request origin)* | Override the public origin behind a reverse proxy. |
| `PORT` / `HOST` | `8787` / `127.0.0.1` | Node.js server listen port and bind address. |

---

## From Free Starter to Production SaaS Integrations

| Tier | What You Get | Price | Link |
| :--- | :--- | :--- | :--- |
| **This Repo (`mcp-oauth21-starter`)** | MIT Node 22 + Cloudflare Worker starter with live Hacker News API reader, RFC 9728 metadata, `401` gate & PKCE `S256` helpers | **Free (MIT)** | [You're here](https://github.com/yibai2175-ai/mcp-oauth21-starter) |
| **Free Starter Pack (`$0+`)** | Colab sampler + MCP audit starter kit + discount codes | **`$0+`** | [Download Free](https://yibai4.gumroad.com/l/adsbb) |
| **Pack 06 `v6.0` — 22 Production MCP Templates (66 Tools)** | Ready-to-deploy OAuth 2.1 templates (incl. **Stripe, Notion, GitHub, Shopify, Postgres, Slack, Linear, HubSpot** & more) with schemas, auth flows & verification suites | **`$19` w/ `MCP19`** *(reg. `$29`)* | [Get Pack 06 v6.0](https://yibai4.gumroad.com/l/wzhtph) |
| **48h Done-For-You Migration Sprint** | We migrate your Custom GPT / Gemini Gem / static-key OpenAPI tool to a live RFC 9728 OAuth 2.1 Streamable HTTP MCP server in 48 hours | **`$149` fixed** | [Book Sprint](https://yibai4.gumroad.com/l/tzjabr) |
| **All-Access Mega-Bundle** | Packs 01–06 (22 MCP Templates / 66 Tools + STEM Suites) | **`$45` w/ `BUNDLE45`** *(reg. `$59`)* | [Get All-Access Bundle](https://yibai4.gumroad.com/l/hrtmnw) |
| **30/30 EN/JP Browser Tools & Guides** | `60` localized pages, `135` sitemap routes (`60/60` reciprocal `hreflang`), incl. #23–#30 ([Readiness Scorecard](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/)) | **Free** | [EN `/tools/`](https://yibai2175-ai.github.io/tools/) · [&#26085;&#26412;&#35486;](https://yibai2175-ai.github.io/jp/tools/) |

---

## License

MIT — Copyright (c) 2026 **Yibai Studio / ActionBridge Labs**.
Questions or migration inquiries: `yibai2175@gmail.com`.
