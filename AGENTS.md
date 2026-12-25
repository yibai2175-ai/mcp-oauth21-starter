# AGENTS.md — mcp-oauth21-starter

Repository rules for AI coding agents working on this OAuth 2.1 Streamable HTTP MCP starter.

## 1. Architecture & Key Paths
- `node-server/server.mjs` & `node-server/package.json`: Zero-dependency Node.js 22 Streamable HTTP `/mcp` server (Hacker News Algolia tools), RFC 9728 PRM, PKCE `S256`, and OAuth SSRF guard.
- `cloudflare-worker/src/index.ts` & `cloudflare-worker/wrangler.toml`: Matching zero-dependency Cloudflare Workers TypeScript implementation.
- `test/selftest.mjs`: Offline unit and mock-fetch test suite covering both Node and Worker behavior.
- `.mcp.json`, `SKILL.md`, `package.json`, `.github/workflows/ci.yml`: Sample client config, portable skill definition, root scripts, and Node 22 CI.

## 2. Verification Commands
- Syntax check (Node 22 + Worker TS): `npm run check`
- Unit & mock-fetch tests: `npm test`
- Local Node server smoke: `npm start` (or `REQUIRE_AUTH=1 node node-server/server.mjs`)

## 3. Non-Negotiable Invariants
- **Zero npm dependencies & Node >=22**: Use only Node 22 standard library and standard Web APIs across `node-server/` and `cloudflare-worker/`; keep Node and Worker implementations in feature parity.
- **Protocol & security guarantees**: Preserve RFC 9728 `/.well-known/oauth-protected-resource`, `401 WWW-Authenticate`, PKCE `S256`, `Access-Control-Expose-Headers: Mcp-Session-Id`, trailing-slash handling, and OAuth config SSRF guards.
- **Deterministic offline tests**: `npm test` must pass without live external network calls.
- **Public OPSEC & pricing hygiene**: Never introduce retired monthly subscription wording, internal Drive IDs, private emails/drafts, local filesystem paths, secrets, or personal identifying info.
