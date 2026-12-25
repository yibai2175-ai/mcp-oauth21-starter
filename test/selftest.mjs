/**
 * Offline self-test suite for mcp-oauth21-starter (Node 22 + Cloudflare Worker).
 * Uses mock fetch (zero network calls) and verifies:
 * 1. Streamable HTTP /mcp: initialize, notifications/initialized (202), ping, tools/list, tools/call (all 3 HN tools)
 * 2. Error handling: batch requests, unknown tool (-32602), unknown method (-32601), invalid JSON (-32700), GET /mcp (405)
 * 3. RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource & /mcp alias)
 * 4. OAuth 2.1 401 WWW-Authenticate challenge when REQUIRE_AUTH=1 (missing token, invalid token, valid token)
 * 5. PKCE S256 (RFC 7636) including Appendix B official test vector, round-trip, and negative cases
 * 6. Wave 47 & Wave 67 probe/CORS hardening: trailing-slash 308 relative Location (/mcp), ALLOWED_ORIGINS allow/deny (403 origin_not_allowed + Vary: Origin + CLI no-Origin passthrough), Access-Control-Allow-Headers (Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID), and Access-Control-Expose-Headers (Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version)
 * 7. Wave 85 SSRF & OAuth URL validation parity: classifyBlockedSsrfHost, validateOAuthConfigUrls, ALLOW_PRIVATE_OAUTH_URLS=1 opt-in, and RFC 9728 metadata enforcement on both Node & Worker
 *
 * Run: node test/selftest.mjs
 */

import assert from "node:assert/strict";
import {
  createMcpServer,
  DEFAULT_ALLOWED_ORIGINS as nodeDefaultAllowedOrigins,
  parseAllowedOrigins as nodeParseAllowedOrigins,
  resolveCorsHeaders as nodeResolveCorsHeaders,
  createPkcePair as nodeCreatePkcePair,
  computePkceChallengeS256 as nodeComputePkce,
  verifyPkceS256 as nodeVerifyPkce,
  classifyBlockedSsrfHost as nodeClassifyBlockedSsrfHost,
  validateOAuthConfigUrls as nodeValidateOAuthConfigUrls,
} from "../node-server/server.mjs";
import {
  handleWorkerRequest,
  DEFAULT_ALLOWED_ORIGINS as workerDefaultAllowedOrigins,
  parseAllowedOrigins as workerParseAllowedOrigins,
  resolveCorsHeaders as workerResolveCorsHeaders,
  createPkcePair as workerCreatePkcePair,
  computePkceChallengeS256 as workerComputePkce,
  verifyPkceS256 as workerVerifyPkce,
  classifyBlockedSsrfHost as workerClassifyBlockedSsrfHost,
  validateOAuthConfigUrls as workerValidateOAuthConfigUrls,
} from "../cloudflare-worker/src/index.ts";

// Official RFC 7636 Appendix B test vector
const RFC7636_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC7636_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

function createMockHnFetch() {
  const calls = [];
  const fetchFn = async (url) => {
    const urlStr = String(url);
    calls.push(urlStr);

    if (urlStr.includes("/api/v1/items/424242")) {
      return new Response(
        JSON.stringify({
          id: 424242,
          title: "RFC 9728 OAuth Protected Resource Metadata",
          url: "https://datatracker.ietf.org/doc/html/rfc9728",
          author: "specfan",
          points: 215,
          created_at: "2026-12-01T10:00:00Z",
          children: [
            {
              id: 1001,
              author: "dev_alice",
              created_at: "2026-12-01T10:15:00Z",
              text: "<p>Clean spec &amp; pairs well with PKCE &#x27;S256&#x27;.</p>",
              children: [
                {
                  id: 1002,
                  author: "dev_bob",
                  created_at: "2026-12-01T10:30:00Z",
                  text: "Agreed, <b>WWW-Authenticate</b> discovery is huge.",
                  children: [],
                },
              ],
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (urlStr.includes("tags=front_page")) {
      return new Response(
        JSON.stringify({
          nbHits: 1,
          hits: [
            {
              objectID: "999001",
              title: "Show HN: Zero-dependency MCP OAuth 2.1 Starter",
              url: "https://github.com/yibai2175-ai/mcp-oauth21-starter",
              author: "actionbridge",
              points: 184,
              num_comments: 42,
              created_at: "2026-12-21T08:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (urlStr.includes("/api/v1/search")) {
      return new Response(
        JSON.stringify({
          nbHits: 2,
          hits: [
            {
              objectID: "424242",
              title: "RFC 9728 OAuth Protected Resource Metadata",
              url: "https://datatracker.ietf.org/doc/html/rfc9728",
              author: "specfan",
              points: 215,
              num_comments: 58,
              created_at: "2026-12-01T10:00:00Z",
            },
            {
              objectID: "424243",
              title: "Ask HN: Best pattern for Streamable HTTP MCP?",
              url: null,
              author: "builder",
              points: 77,
              num_comments: 31,
              created_at: "2026-12-10T14:20:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    return new Response("Not Found", { status: 404 });
  };

  return { fetchFn, calls };
}

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`PASS  ${name}`);
}

async function runPkceTests(label, createPair, computeChallenge, verifyChallenge) {
  await test(`${label}: PKCE S256 matches RFC 7636 Appendix B test vector`, async () => {
    const challenge = await computeChallenge(RFC7636_VERIFIER);
    assert.equal(challenge, RFC7636_CHALLENGE);
    assert.equal(await verifyChallenge(RFC7636_VERIFIER, RFC7636_CHALLENGE), true);
  });

  await test(`${label}: PKCE S256 generated pair verifies and rejects tampering`, async () => {
    const pair = await createPair(32);
    assert.equal(pair.codeChallengeMethod, "S256");
    assert.ok(pair.codeVerifier.length >= 43 && pair.codeVerifier.length <= 128);
    assert.equal(await verifyChallenge(pair.codeVerifier, pair.codeChallenge), true);
    assert.equal(await verifyChallenge(`${pair.codeVerifier}x`, pair.codeChallenge), false);
    assert.equal(await verifyChallenge(pair.codeVerifier, "wrong-challenge"), false);
    assert.equal(await verifyChallenge("too-short", pair.codeChallenge), false);
  });
}

const EXPECTED_ALLOW_HEADERS =
  "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID";
const EXPECTED_EXPOSE_HEADERS =
  "Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version";

async function runProtocolSuite(label, sendRequest, origin, getMockCalls, resolveCors) {
  await test(`${label}: GET /health reports ok and 3 HN tools`, async () => {
    const res = await sendRequest("GET", "/health");
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.deepEqual(body.tools, ["hn_search_stories", "hn_get_story_comments", "hn_front_page"]);
  });

  await test(`${label}: RFC 9728 metadata served on both well-known paths`, async () => {
    for (const path of [
      "/.well-known/oauth-protected-resource",
      "/.well-known/oauth-protected-resource/mcp",
    ]) {
      const res = await sendRequest("GET", path);
      assert.equal(res.status, 200, path);
      const meta = await res.json();
      assert.equal(meta.resource, `${origin}/mcp`);
      assert.deepEqual(meta.authorization_servers, ["https://auth.test.example"]);
      assert.deepEqual(meta.bearer_methods_supported, ["header"]);
      assert.deepEqual(meta.scopes_supported, ["hn:read"]);
    }
  });

  await test(`${label}: OPTIONS /mcp exposes WWW-Authenticate and Mcp-Session-Id via CORS`, async () => {
    const res = await sendRequest("OPTIONS", "/mcp", undefined, { Origin: "https://claude.ai" });
    assert.equal(res.status, 204);
    const expose = res.headers.get("access-control-expose-headers") || "";
    assert.match(expose, /WWW-Authenticate/i);
    assert.match(expose, /Mcp-Session-Id/i);
  });

  await test(`${label}: CORS Allow-Headers and Expose-Headers include Accept, Last-Event-ID, and MCP-Protocol-Version`, async () => {
    const optRes = await sendRequest("OPTIONS", "/mcp", undefined, { Origin: "https://claude.ai" });
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers.get("access-control-allow-headers"), EXPECTED_ALLOW_HEADERS);
    assert.equal(optRes.headers.get("access-control-expose-headers"), EXPECTED_EXPOSE_HEADERS);

    const postRes = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 96, method: "ping" },
      { Origin: "https://claude.ai" }
    );
    assert.equal(postRes.status, 200);
    assert.equal(postRes.headers.get("access-control-allow-headers"), EXPECTED_ALLOW_HEADERS);
    assert.equal(postRes.headers.get("access-control-expose-headers"), EXPECTED_EXPOSE_HEADERS);
  });

  await test(`${label}: ALLOWED_ORIGINS unset or '*' allows arbitrary Origin with wildcard ACAO`, async () => {
    for (const env of [{}, { ALLOWED_ORIGINS: "" }, { ALLOWED_ORIGINS: "   " }, { ALLOWED_ORIGINS: "*" }]) {
      const resolved = resolveCors("https://any.example.org", env);
      assert.equal(resolved.allowed, true);
      assert.equal(resolved.headers["Access-Control-Allow-Origin"], "*");
      assert.equal(resolved.headers["Access-Control-Allow-Headers"], EXPECTED_ALLOW_HEADERS);
      assert.equal(resolved.headers["Access-Control-Expose-Headers"], EXPECTED_EXPOSE_HEADERS);
    }

    const res = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 95, method: "ping" },
      { Origin: "https://random-browser.example" }
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("access-control-allow-origin"), "*");
  });

  await test(`${label}: HTTPS_DOWNGRADE_REDIRECT: PASS — /mcp/ returns 308 relative /mcp`, async () => {
    for (const trailingPath of ["/mcp/", "/mcp//"]) {
      const res = await sendRequest(
        "POST",
        trailingPath,
        { jsonrpc: "2.0", id: 99, method: "ping" },
        { "X-Forwarded-Proto": "http" }
      );
      assert.equal(res.status, 308, `${trailingPath} must return 308`);
      const location = res.headers.get("location") || "";
      assert.equal(location, "/mcp", `${trailingPath} must redirect to relative /mcp`);
      assert.equal(/^http:\/\//i.test(location), false, "must never downgrade to http://");
      const resolved = new URL(location, `https://mcp.example.com${trailingPath}`).toString();
      assert.equal(resolved, "https://mcp.example.com/mcp");
      const expose = res.headers.get("access-control-expose-headers") || "";
      assert.match(expose, /Mcp-Session-Id/i);
      assert.match(expose, /WWW-Authenticate/i);
    }
  });

  await test(`${label}: BROWSER_ORIGIN_BLOCKED: PASS — claude.ai and chatgpt.com allowed`, async () => {
    const noOriginRes = await sendRequest("POST", "/mcp", { jsonrpc: "2.0", id: 97, method: "ping" });
    assert.equal(noOriginRes.status, 200);
    for (const browserOrigin of ["https://claude.ai", "https://chatgpt.com"]) {
      const res = await sendRequest(
        "POST",
        "/mcp",
        { jsonrpc: "2.0", id: 98, method: "ping" },
        { Origin: browserOrigin }
      );
      assert.notEqual(res.status, 403, `${browserOrigin} must not be blocked with 403`);
      assert.equal(res.status, 200);
      const expose = res.headers.get("access-control-expose-headers") || "";
      assert.match(expose, /Mcp-Session-Id/i);
      assert.match(expose, /WWW-Authenticate/i);
    }
  });

  await test(`${label}: MCP initialize, notifications/initialized (202), ping`, async () => {
    const initRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "selftest", version: "1.0.0" } },
    });
    assert.equal(initRes.status, 200);
    const initBody = await initRes.json();
    assert.equal(initBody.result.protocolVersion, "2025-03-26");
    assert.equal(initBody.result.serverInfo.name, "hn-oauth21-starter");

    const notifRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    assert.equal(notifRes.status, 202);

    const pingRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 2,
      method: "ping",
    });
    assert.equal(pingRes.status, 200);
    assert.deepEqual((await pingRes.json()).result, {});
  });

  await test(`${label}: MCP tools/list returns all 3 read-only HN tools`, async () => {
    const res = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/list",
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    const names = body.result.tools.map((t) => t.name);
    assert.deepEqual(names, ["hn_search_stories", "hn_get_story_comments", "hn_front_page"]);
    assert.ok(body.result.tools.every((t) => t.annotations.readOnlyHint === true));
  });

  await test(`${label}: tools/call hn_search_stories, hn_get_story_comments, hn_front_page`, async () => {
    const beforeCalls = getMockCalls().length;

    const searchRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "hn_search_stories", arguments: { query: "rfc 9728", hits_per_page: 5, min_points: 50 } },
    });
    assert.equal(searchRes.status, 200);
    const searchData = (await searchRes.json()).result;
    assert.equal(searchData.isError, false);
    assert.equal(searchData.structuredContent.stories.length, 2);
    assert.equal(searchData.structuredContent.stories[1].url, "https://news.ycombinator.com/item?id=424243");

    const commentsRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "hn_get_story_comments", arguments: { story_id: 424242, limit: 10, max_depth: 3 } },
    });
    assert.equal(commentsRes.status, 200);
    const commentsData = (await commentsRes.json()).result;
    assert.equal(commentsData.isError, false);
    assert.equal(commentsData.structuredContent.comment_count_returned, 2);
    assert.equal(commentsData.structuredContent.comments[0].text, "Clean spec & pairs well with PKCE 'S256'.");
    assert.equal(commentsData.structuredContent.comments[1].depth, 2);

    const fpRes = await sendRequest("POST", "/mcp", {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "hn_front_page", arguments: { hits_per_page: 5 } },
    });
    assert.equal(fpRes.status, 200);
    const fpData = (await fpRes.json()).result;
    assert.equal(fpData.isError, false);
    assert.equal(fpData.structuredContent.stories[0].id, "999001");

    const newCalls = getMockCalls().slice(beforeCalls);
    assert.equal(newCalls.length, 3);
    assert.ok(newCalls[0].includes("numericFilters=points%3E%3D50"));
  });

  await test(`${label}: JSON-RPC errors, batch handling, and GET /mcp 405`, async () => {
    const unknownTool = await (
      await sendRequest("POST", "/mcp", {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "does_not_exist", arguments: {} },
      })
    ).json();
    assert.equal(unknownTool.error.code, -32602);

    const unknownMethod = await (
      await sendRequest("POST", "/mcp", { jsonrpc: "2.0", id: 8, method: "resources/list" })
    ).json();
    assert.equal(unknownMethod.error.code, -32601);

    const batchRes = await sendRequest("POST", "/mcp", [
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 9, method: "ping" },
    ]);
    assert.equal(batchRes.status, 200);
    const batchBody = await batchRes.json();
    assert.equal(batchBody.length, 1);
    assert.equal(batchBody[0].id, 9);

    const badJsonRes = await sendRequest("POST", "/mcp", "{not-json");
    assert.equal(badJsonRes.status, 400);
    assert.equal((await badJsonRes.json()).error.code, -32700);

    const getMcpRes = await sendRequest("GET", "/mcp");
    assert.equal(getMcpRes.status, 405);
  });
}

async function runAuthSuite(label, sendRequest, origin, validToken) {
  await test(`${label}: REQUIRE_AUTH=1 returns 401 WWW-Authenticate on missing token`, async () => {
    const res = await sendRequest("POST", "/mcp", { jsonrpc: "2.0", id: 10, method: "ping" });
    assert.equal(res.status, 401);
    const www = res.headers.get("www-authenticate") || "";
    assert.match(www, /^Bearer /);
    assert.ok(www.includes(`resource_metadata="${origin}/.well-known/oauth-protected-resource"`), www);
    assert.ok(www.includes('scope="hn:read"'), www);

    const getRes = await sendRequest("GET", "/mcp");
    assert.equal(getRes.status, 401);
  });

  await test(`${label}: REQUIRE_AUTH=1 returns 401 error=invalid_token on wrong token`, async () => {
    const res = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 11, method: "ping" },
      { Authorization: "Bearer wrong-token" }
    );
    assert.equal(res.status, 401);
    const www = res.headers.get("www-authenticate") || "";
    assert.ok(www.includes('error="invalid_token"'), www);
  });

  await test(`${label}: REQUIRE_AUTH=1 allows valid Bearer token & keeps metadata public`, async () => {
    const metaRes = await sendRequest("GET", "/.well-known/oauth-protected-resource");
    assert.equal(metaRes.status, 200);

    const res = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 12, method: "ping" },
      { Authorization: `Bearer ${validToken}` }
    );
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).result, {});
  });
}

async function runAllowlistSuite(label, sendRequest, defaultOrigins, parseOrigins, resolveCors) {
  await test(`${label}: DEFAULT_ALLOWED_ORIGINS includes claude.ai and chatgpt.com`, async () => {
    assert.ok(defaultOrigins.includes("https://claude.ai"));
    assert.ok(defaultOrigins.includes("https://chatgpt.com"));
  });

  await test(`${label}: ALLOWED_ORIGINS allows claude.ai/chatgpt.com and blocks unknown Origin with 403`, async () => {
    for (const browserOrigin of ["https://claude.ai", "https://chatgpt.com"]) {
      const optRes = await sendRequest("OPTIONS", "/mcp", undefined, { Origin: browserOrigin });
      assert.equal(optRes.status, 204, `OPTIONS ${browserOrigin}`);
      assert.equal(optRes.headers.get("access-control-allow-origin"), browserOrigin);
      assert.match(optRes.headers.get("vary") || "", /Origin/i);
      const optExpose = optRes.headers.get("access-control-expose-headers") || "";
      assert.match(optExpose, /Mcp-Session-Id/i);
      assert.match(optExpose, /WWW-Authenticate/i);

      const postRes = await sendRequest(
        "POST",
        "/mcp",
        { jsonrpc: "2.0", id: 101, method: "ping" },
        { Origin: browserOrigin }
      );
      assert.equal(postRes.status, 200, `POST ${browserOrigin}`);
      assert.equal(postRes.headers.get("access-control-allow-origin"), browserOrigin);
      assert.match(postRes.headers.get("vary") || "", /Origin/i);
    }

    const noOriginRes = await sendRequest("POST", "/mcp", { jsonrpc: "2.0", id: 102, method: "ping" });
    assert.equal(noOriginRes.status, 200);

    const blockedOpt = await sendRequest("OPTIONS", "/mcp", undefined, { Origin: "https://evil.example" });
    assert.equal(blockedOpt.status, 403);
    assert.equal(blockedOpt.headers.get("access-control-allow-origin"), null);

    const blockedPost = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 103, method: "ping" },
      { Origin: "https://evil.example" }
    );
    assert.equal(blockedPost.status, 403);
    assert.equal(blockedPost.headers.get("access-control-allow-origin"), null);

    const metaRes = await sendRequest("GET", "/.well-known/oauth-protected-resource");
    assert.equal(metaRes.status, 200);
  });

  await test(`${label}: ALLOWED_ORIGINS denies disallowed browser Origin with 403 origin_not_allowed and Vary: Origin`, async () => {
    const optRes = await sendRequest("OPTIONS", "/mcp", undefined, { Origin: "https://blocked.example" });
    assert.equal(optRes.status, 403);
    assert.match(optRes.headers.get("vary") || "", /Origin/i);
    assert.equal(optRes.headers.get("access-control-allow-origin"), null);
    assert.equal(optRes.headers.get("access-control-allow-headers"), EXPECTED_ALLOW_HEADERS);
    assert.equal(optRes.headers.get("access-control-expose-headers"), EXPECTED_EXPOSE_HEADERS);
    const optBody = await optRes.json();
    assert.equal(optBody.error, "origin_not_allowed");

    const postRes = await sendRequest(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: 104, method: "ping" },
      { Origin: "https://blocked.example" }
    );
    assert.equal(postRes.status, 403);
    assert.match(postRes.headers.get("vary") || "", /Origin/i);
    assert.equal(postRes.headers.get("access-control-allow-origin"), null);
    assert.equal(postRes.headers.get("access-control-allow-headers"), EXPECTED_ALLOW_HEADERS);
    assert.equal(postRes.headers.get("access-control-expose-headers"), EXPECTED_EXPOSE_HEADERS);
    const postBody = await postRes.json();
    assert.equal(postBody.error, "origin_not_allowed");
  });

  await test(`${label}: ALLOWED_ORIGINS allows CLI no-Origin passthrough with Vary: Origin and normalizes entries`, async () => {
    const cliRes = await sendRequest("POST", "/mcp", { jsonrpc: "2.0", id: 105, method: "ping" });
    assert.equal(cliRes.status, 200);
    assert.match(cliRes.headers.get("vary") || "", /Origin/i);
    assert.equal(cliRes.headers.get("access-control-allow-origin"), null);
    assert.equal(cliRes.headers.get("access-control-allow-headers"), EXPECTED_ALLOW_HEADERS);
    assert.equal(cliRes.headers.get("access-control-expose-headers"), EXPECTED_EXPOSE_HEADERS);

    assert.deepEqual(
      parseOrigins(" https://Claude.AI/ , https://chatgpt.com/ "),
      ["https://claude.ai", "https://chatgpt.com"]
    );
    const normalized = resolveCors("https://CLAUDE.AI/", {
      ALLOWED_ORIGINS: " https://claude.ai/ , https://chatgpt.com ",
    });
    assert.equal(normalized.allowed, true);
    assert.equal(normalized.headers["Access-Control-Allow-Origin"], "https://CLAUDE.AI/");
    assert.equal(normalized.headers.Vary, "Origin");
  });
}

async function runSsrfValidationSuite(label, classifyHost, validateUrls, sendWithEnv) {
  await test(`${label}: classifyBlockedSsrfHost blocks IMDS 169.254/16, obfuscated IPv4, and cloud metadata hosts`, async () => {
    assert.equal(classifyHost("169.254.169.254"), "imds-link-local");
    assert.equal(classifyHost("169.254.0.1"), "imds-link-local");
    assert.equal(classifyHost("http://169.254.169.254/latest/meta-data/"), "imds-link-local");
    assert.equal(classifyHost("2852039166"), "imds-link-local");
    assert.equal(classifyHost("0xa9fea9fe"), "imds-link-local");
    assert.equal(classifyHost("0251.0376.0251.0376"), "imds-link-local");
    assert.equal(classifyHost("metadata.google.internal"), "cloud-metadata-host");
    assert.equal(classifyHost("foo.metadata.google.internal"), "cloud-metadata-host");
    assert.equal(classifyHost("metadata.goog"), "cloud-metadata-host");
    assert.equal(classifyHost("instance-data"), "cloud-metadata-host");
    assert.equal(classifyHost("instance-data.ec2.internal"), "cloud-metadata-host");
  });

  await test(`${label}: classifyBlockedSsrfHost blocks RFC 1918 and CGNAT 100.64/10 while sparing adjacent public IPs`, async () => {
    assert.equal(classifyHost("10.0.0.1"), "rfc1918-private");
    assert.equal(classifyHost("10.1"), "rfc1918-private");
    assert.equal(classifyHost("172.16.0.1"), "rfc1918-private");
    assert.equal(classifyHost("172.31.255.254"), "rfc1918-private");
    assert.equal(classifyHost("192.168.1.1"), "rfc1918-private");
    assert.equal(classifyHost("100.64.0.1"), "cgnat-rfc6598");
    assert.equal(classifyHost("100.127.255.254"), "cgnat-rfc6598");
    assert.equal(classifyHost("172.15.255.254"), null);
    assert.equal(classifyHost("172.32.0.1"), null);
    assert.equal(classifyHost("100.63.255.254"), null);
    assert.equal(classifyHost("100.128.0.1"), null);
  });

  await test(`${label}: classifyBlockedSsrfHost blocks dotted and hex IPv4-mapped IPv6 incl. loopback bypass`, async () => {
    assert.equal(classifyHost("::ffff:169.254.169.254"), "ipv4-mapped-ipv6:imds-link-local");
    assert.equal(classifyHost("[::ffff:a9fe:a9fe]"), "ipv4-mapped-ipv6:imds-link-local");
    assert.equal(classifyHost("http://[::ffff:169.254.169.254]/"), "ipv4-mapped-ipv6:imds-link-local");
    assert.equal(classifyHost("::ffff:127.0.0.1"), "ipv4-mapped-ipv6:loopback-bypass");
    assert.equal(classifyHost("[::ffff:7f00:1]"), "ipv4-mapped-ipv6:loopback-bypass");
    assert.equal(classifyHost("::ffff:10.0.0.1"), "ipv4-mapped-ipv6:rfc1918-private");
    assert.equal(classifyHost("::ffff:100.64.0.1"), "ipv4-mapped-ipv6:cgnat-rfc6598");
    assert.equal(classifyHost("::ffff:1.1.1.1"), null);
    assert.equal(classifyHost("[::ffff:101:101]"), null);
  });

  await test(`${label}: classifyBlockedSsrfHost blocks RFC 6052 NAT64 64:ff9b::/96 private targets and spares public NAT64`, async () => {
    assert.equal(classifyHost("64:ff9b::169.254.169.254"), "nat64-rfc6052:imds-link-local");
    assert.equal(classifyHost("[64:ff9b::a9fe:a9fe]"), "nat64-rfc6052:imds-link-local");
    assert.equal(classifyHost("64:ff9b::127.0.0.1"), "nat64-rfc6052:loopback-bypass");
    assert.equal(classifyHost("[64:ff9b::7f00:1]"), "nat64-rfc6052:loopback-bypass");
    assert.equal(classifyHost("64:ff9b::10.0.0.1"), "nat64-rfc6052:rfc1918-private");
    assert.equal(classifyHost("64:ff9b::192.168.1.1"), "nat64-rfc6052:rfc1918-private");
    assert.equal(classifyHost("[64:ff9b::101:101]"), null);
  });

  await test(`${label}: classifyBlockedSsrfHost blocks IPv6 ULA, link-local (+ zone IDs), and unspecified 0.0.0.0/[::]`, async () => {
    assert.equal(classifyHost("fc00::1"), "ipv6-ula");
    assert.equal(classifyHost("fd00:ec2::254"), "ipv6-ula");
    assert.equal(classifyHost("fe80::1"), "ipv6-link-local");
    assert.equal(classifyHost("febf::1"), "ipv6-link-local");
    assert.equal(classifyHost("fe80::1%eth0"), "ipv6-link-local");
    assert.equal(classifyHost("http://[fe80::1%eth0]:8080/mcp"), "ipv6-link-local");
    assert.equal(classifyHost("http://[fe80::1%25eth0]/mcp"), "ipv6-link-local");
    assert.equal(classifyHost("fec0::1"), null);
    assert.equal(classifyHost("0.0.0.0"), "unspecified-ipv4");
    assert.equal(classifyHost("0.1.2.3"), "unspecified-ipv4");
    assert.equal(classifyHost("0"), "unspecified-ipv4");
    assert.equal(classifyHost("[::]"), "unspecified-ipv6");
    assert.equal(classifyHost("[0:0:0:0:0:0:0:0]"), "unspecified-ipv6");
  });

  await test(`${label}: classifyBlockedSsrfHost spares dev loopback and public HTTPS hosts`, async () => {
    for (const allowed of [
      "localhost",
      "dev.localhost",
      "http://localhost:8787/mcp",
      "127.0.0.1",
      "http://127.0.0.1:8787/mcp",
      "[::1]",
      "http://[::1]:8787/mcp",
      "https://auth.example.com",
      "https://api.stripe.com/v1",
      "1.1.1.1",
    ]) {
      assert.equal(classifyHost(allowed), null, `expected allowed for ${allowed}`);
    }
  });

  await test(`${label}: validateOAuthConfigUrls accepts dev loopback and public HTTPS URLs`, async () => {
    const res1 = validateUrls({
      resourceUrl: "https://mcp.example.com/mcp",
      issuerUrl: "https://auth.example.com",
    });
    assert.equal(res1.ok, true);
    assert.deepEqual(res1.errors, []);

    const res2 = validateUrls({
      resourceUrl: "http://127.0.0.1:8787/mcp",
      issuerUrl: "http://localhost:9000",
    });
    assert.equal(res2.ok, true);
    assert.deepEqual(res2.errors, []);

    const res3 = validateUrls({
      resourceUrl: "http://[::1]:8787/mcp",
      issuerUrl: "https://accounts.example.org/oauth",
    });
    assert.equal(res3.ok, true);
    assert.deepEqual(res3.errors, []);
  });

  await test(`${label}: validateOAuthConfigUrls rejects SSRF targets on resourceUrl and issuerUrl`, async () => {
    const res = validateUrls({
      resourceUrl: "http://169.254.169.254/latest/meta-data/",
      issuerUrl: "https://metadata.google.internal/computeMetadata/v1",
    });
    assert.equal(res.ok, false);
    assert.equal(res.errors.length, 2);
    assert.equal(res.errors[0].field, "resourceUrl");
    assert.equal(res.errors[0].reason, "imds-link-local");
    assert.equal(res.errors[1].field, "issuerUrl");
    assert.equal(res.errors[1].reason, "cloud-metadata-host");

    const zoneRes = validateUrls({
      resourceUrl: "http://[fe80::1%eth0]:8080/mcp",
      issuerUrl: "http://100.64.0.1/oauth",
    });
    assert.equal(zoneRes.ok, false);
    assert.equal(zoneRes.errors[0].reason, "ipv6-link-local");
    assert.equal(zoneRes.errors[1].reason, "cgnat-rfc6598");

    const nat64Res = validateUrls({
      resourceUrl: "http://[64:ff9b::127.0.0.1]/mcp",
      issuerUrl: "http://[::ffff:a9fe:a9fe]/",
    });
    assert.equal(nat64Res.ok, false);
    assert.equal(nat64Res.errors[0].reason, "nat64-rfc6052:loopback-bypass");
    assert.equal(nat64Res.errors[1].reason, "ipv4-mapped-ipv6:imds-link-local");
  });

  await test(`${label}: validateOAuthConfigUrls rejects credentialed @ URLs and non-http(s) schemes even with allowPrivate`, async () => {
    const credRes = validateUrls({
      resourceUrl: "https://claude.ai@169.254.169.254/mcp",
      issuerUrl: "https://user:pass@auth.example.com",
      allowPrivate: true,
    });
    assert.equal(credRes.ok, false);
    assert.equal(credRes.errors.length, 2);
    assert.equal(credRes.errors[0].reason, "credentialed-url");
    assert.equal(credRes.errors[1].reason, "credentialed-url");

    const schemeRes = validateUrls({
      resourceUrl: "file:///etc/passwd",
      issuerUrl: "javascript:alert(1)",
      allowPrivate: true,
    });
    assert.equal(schemeRes.ok, false);
    assert.equal(schemeRes.errors.length, 2);
    assert.equal(schemeRes.errors[0].reason, "invalid-scheme");
    assert.equal(schemeRes.errors[1].reason, "invalid-scheme");
  });

  await test(`${label}: ALLOW_PRIVATE_OAUTH_URLS=1 opt-in governs RFC 9728 metadata enforcement`, async () => {
    const optIn = validateUrls({
      resourceUrl: "http://10.0.0.5:8787/mcp",
      issuerUrl: "http://169.254.169.254/oauth",
      allowPrivate: true,
    });
    assert.equal(optIn.ok, true);
    assert.deepEqual(optIn.errors, []);

    const blockedRes = await sendWithEnv({
      OAUTH_ISSUER: "http://169.254.169.254",
      MCP_RESOURCE_URL: "http://10.0.0.5/mcp",
    });
    assert.equal(blockedRes.status, 500);
    const blockedBody = await blockedRes.json();
    assert.equal(blockedBody.error, "invalid_oauth_config");
    assert.equal(blockedBody.issues.length, 2);

    const allowedRes = await sendWithEnv({
      ALLOW_PRIVATE_OAUTH_URLS: "1",
      OAUTH_ISSUER: "http://10.0.0.10:8080",
      MCP_RESOURCE_URL: "http://10.0.0.5:8787/mcp",
    });
    assert.equal(allowedRes.status, 200);
    const allowedBody = await allowedRes.json();
    assert.equal(allowedBody.resource, "http://10.0.0.5:8787/mcp");
    assert.deepEqual(allowedBody.authorization_servers, ["http://10.0.0.10:8080"]);
  });
}

async function main() {
  // 1. PKCE S256 tests on both runtimes
  await runPkceTests("node", nodeCreatePkcePair, nodeComputePkce, nodeVerifyPkce);
  await runPkceTests("worker", workerCreatePkcePair, workerComputePkce, workerVerifyPkce);

  // 2. Node 22 HTTP server (open mode)
  const nodeMock = createMockHnFetch();
  const openServer = createMcpServer({
    env: {
      REQUIRE_AUTH: "0",
      OAUTH_ISSUER: "https://auth.test.example",
      OAUTH_SCOPE: "hn:read",
    },
    fetchFn: nodeMock.fetchFn,
  });
  await new Promise((resolve) => openServer.listen(0, "127.0.0.1", resolve));
  const openPort = openServer.address().port;
  const openOrigin = `http://127.0.0.1:${openPort}`;

  try {
    const sendNode = (method, path, body, headers = {}) =>
      fetch(`${openOrigin}${path}`, {
        method,
        redirect: "manual",
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
      });
    await runProtocolSuite("node", sendNode, openOrigin, () => nodeMock.calls, nodeResolveCorsHeaders);
  } finally {
    await new Promise((resolve) => openServer.close(resolve));
  }

  // 3. Node 22 HTTP server (REQUIRE_AUTH=1)
  const testToken = "selftest-oauth21-access-token";
  const authServer = createMcpServer({
    env: {
      REQUIRE_AUTH: "1",
      OAUTH_ISSUER: "https://auth.test.example",
      OAUTH_SCOPE: "hn:read",
      OAUTH_ACCESS_TOKEN: testToken,
    },
    fetchFn: nodeMock.fetchFn,
  });
  await new Promise((resolve) => authServer.listen(0, "127.0.0.1", resolve));
  const authOrigin = `http://127.0.0.1:${authServer.address().port}`;
  try {
    const sendNodeAuth = (method, path, body, headers = {}) =>
      fetch(`${authOrigin}${path}`, {
        method,
        redirect: "manual",
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    await runAuthSuite("node", sendNodeAuth, authOrigin, testToken);
  } finally {
    await new Promise((resolve) => authServer.close(resolve));
  }

  // 4. Node 22 HTTP server (explicit ALLOWED_ORIGINS allowlist)
  const allowlistServer = createMcpServer({
    env: {
      REQUIRE_AUTH: "0",
      ALLOWED_ORIGINS: "https://claude.ai,https://chatgpt.com",
    },
    fetchFn: nodeMock.fetchFn,
  });
  await new Promise((resolve) => allowlistServer.listen(0, "127.0.0.1", resolve));
  const allowlistOrigin = `http://127.0.0.1:${allowlistServer.address().port}`;
  try {
    const sendNodeAllowlist = (method, path, body, headers = {}) =>
      fetch(`${allowlistOrigin}${path}`, {
        method,
        redirect: "manual",
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    await runAllowlistSuite(
      "node",
      sendNodeAllowlist,
      nodeDefaultAllowedOrigins,
      nodeParseAllowedOrigins,
      nodeResolveCorsHeaders
    );
  } finally {
    await new Promise((resolve) => allowlistServer.close(resolve));
  }

  // 5. Cloudflare Worker handler (open mode)
  const workerMock = createMockHnFetch();
  const workerOrigin = "https://hn-mcp.example.workers.dev";
  const sendWorkerOpen = (method, path, body, headers = {}) =>
    handleWorkerRequest(
      new Request(`${workerOrigin}${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
      }),
      {
        REQUIRE_AUTH: "0",
        OAUTH_ISSUER: "https://auth.test.example",
        OAUTH_SCOPE: "hn:read",
      },
      { fetchFn: workerMock.fetchFn }
    );
  await runProtocolSuite("worker", sendWorkerOpen, workerOrigin, () => workerMock.calls, workerResolveCorsHeaders);

  // 6. Cloudflare Worker handler (REQUIRE_AUTH=1)
  const sendWorkerAuth = (method, path, body, headers = {}) =>
    handleWorkerRequest(
      new Request(`${workerOrigin}${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
      {
        REQUIRE_AUTH: "1",
        OAUTH_ISSUER: "https://auth.test.example",
        OAUTH_SCOPE: "hn:read",
        OAUTH_ACCESS_TOKEN: testToken,
      },
      { fetchFn: workerMock.fetchFn }
    );
  await runAuthSuite("worker", sendWorkerAuth, workerOrigin, testToken);

  // 7. Cloudflare Worker handler (explicit ALLOWED_ORIGINS allowlist)
  const sendWorkerAllowlist = (method, path, body, headers = {}) =>
    handleWorkerRequest(
      new Request(`${workerOrigin}${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...headers,
        },
        body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
      }),
      {
        REQUIRE_AUTH: "0",
        ALLOWED_ORIGINS: "https://claude.ai,https://chatgpt.com",
      },
      { fetchFn: workerMock.fetchFn }
    );
  await runAllowlistSuite(
    "worker",
    sendWorkerAllowlist,
    workerDefaultAllowedOrigins,
    workerParseAllowedOrigins,
    workerResolveCorsHeaders
  );

  // 8. Wave 85 SSRF & OAuth URL validation parity on both runtimes
  const sendNodeMetadataWithEnv = async (env) => {
    const srv = createMcpServer({ env, fetchFn: nodeMock.fetchFn });
    await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${srv.address().port}`;
    try {
      return await fetch(`${origin}/.well-known/oauth-protected-resource`);
    } finally {
      await new Promise((resolve) => srv.close(resolve));
    }
  };
  await runSsrfValidationSuite(
    "node",
    nodeClassifyBlockedSsrfHost,
    nodeValidateOAuthConfigUrls,
    sendNodeMetadataWithEnv
  );

  const sendWorkerMetadataWithEnv = (env) =>
    handleWorkerRequest(
      new Request(`${workerOrigin}/.well-known/oauth-protected-resource`, { method: "GET" }),
      env,
      { fetchFn: workerMock.fetchFn }
    );
  await runSsrfValidationSuite(
    "worker",
    workerClassifyBlockedSsrfHost,
    workerValidateOAuthConfigUrls,
    sendWorkerMetadataWithEnv
  );

  console.log(`\nALL ${passed} TESTS PASSED`);
}

main().catch((err) => {
  console.error("SELFTEST FAILED:", err);
  process.exit(1);
});
