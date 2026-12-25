/**
 * Zero-dependency Node.js 22 Streamable HTTP MCP Server Starter
 * Public read-only Hacker News / Algolia JSON API reader with:
 * - Streamable HTTP /mcp (initialize, notifications/initialized, ping, tools/list, tools/call)
 * - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
 * - Configurable OAuth 2.1 Bearer enforcement (REQUIRE_AUTH=1) + 401 WWW-Authenticate
 * - PKCE S256 (RFC 7636) code challenge generation and constant-time verifier helpers
 *
 * License: MIT (Copyright (c) 2026 Yibai Studio / ActionBridge Labs)
 */

import http from "node:http";
import { pathToFileURL } from "node:url";

export const SERVER_NAME = "hn-oauth21-starter";
export const SERVER_VERSION = "1.0.0";
export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const HN_API_BASE = "https://hn.algolia.com/api/v1";

const DEFAULT_TIMEOUT_MS = 8000;
const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export const TOOLS = [
  {
    name: "hn_search_stories",
    title: "Search Hacker News Stories",
    description:
      "Search Hacker News stories via the public Algolia JSON API. Returns title, URL, author, points, comment count, and story ID.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["query"],
      properties: {
        query: {
          type: "string",
          minLength: 1,
          maxLength: 200,
          description: "Search keywords (e.g. 'model context protocol' or 'oauth 2.1').",
        },
        hits_per_page: {
          type: "integer",
          minimum: 1,
          maximum: 25,
          default: 10,
          description: "Maximum number of stories to return (1-25).",
        },
        sort_by: {
          type: "string",
          enum: ["relevance", "date"],
          default: "relevance",
          description: "Sort by relevance (/search) or newest first (/search_by_date).",
        },
        min_points: {
          type: "integer",
          minimum: 0,
          description: "Optional minimum story points filter (e.g. 50).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "hn_get_story_comments",
    title: "Get Hacker News Story & Comments",
    description:
      "Fetch a Hacker News story and its flattened top comments by numeric story ID from the Algolia items API.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["story_id"],
      properties: {
        story_id: {
          type: "integer",
          minimum: 1,
          description: "Numeric Hacker News story objectID.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          default: 15,
          description: "Maximum number of flattened comments to return (1-50).",
        },
        max_depth: {
          type: "integer",
          minimum: 1,
          maximum: 5,
          default: 3,
          description: "Maximum reply nesting depth to traverse (1-5).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "hn_front_page",
    title: "Get Hacker News Front Page",
    description:
      "Retrieve the current Hacker News front-page stories from the public Algolia JSON API.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        hits_per_page: {
          type: "integer",
          minimum: 1,
          maximum: 30,
          default: 15,
          description: "Maximum number of front-page stories to return (1-30).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      openWorldHint: true,
    },
  },
];

// ---------------------------------------------------------------------------
// PKCE S256 (RFC 7636) Helpers — Web Crypto compatible
// ---------------------------------------------------------------------------

/**
 * Encode raw bytes to unpadded base64url (RFC 4648 Section 5).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Constant-time string equality check to prevent timing side channels.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function timingSafeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const encoder = new TextEncoder();
  const ab = encoder.encode(a);
  const bb = encoder.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Validate PKCE code_verifier format per RFC 7636 Section 4.1 (43-128 unreserved chars).
 * @param {string} codeVerifier
 * @returns {boolean}
 */
export function isValidCodeVerifier(codeVerifier) {
  return typeof codeVerifier === "string" && PKCE_VERIFIER_RE.test(codeVerifier);
}

/**
 * Compute RFC 7636 S256 code_challenge = BASE64URL(SHA256(ASCII(code_verifier))).
 * @param {string} codeVerifier
 * @returns {Promise<string>}
 */
export async function computePkceChallengeS256(codeVerifier) {
  if (!isValidCodeVerifier(codeVerifier)) {
    throw new Error("Invalid PKCE code_verifier: must be 43-128 chars from [A-Za-z0-9-._~].");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * Generate a cryptographically random PKCE S256 verifier/challenge pair.
 * @param {number} [byteLength=32]
 * @returns {Promise<{codeVerifier: string, codeChallenge: string, codeChallengeMethod: "S256"}>}
 */
export async function createPkcePair(byteLength = 32) {
  const safeLen = Math.max(32, Math.min(96, Math.trunc(byteLength)));
  const randomBytes = new Uint8Array(safeLen);
  crypto.getRandomValues(randomBytes);
  const codeVerifier = base64UrlEncode(randomBytes);
  const codeChallenge = await computePkceChallengeS256(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

/**
 * Verify a PKCE S256 code_verifier against the stored code_challenge using constant-time equality.
 * @param {string} codeVerifier
 * @param {string} expectedChallenge
 * @returns {Promise<boolean>}
 */
export async function verifyPkceS256(codeVerifier, expectedChallenge) {
  if (!isValidCodeVerifier(codeVerifier) || typeof expectedChallenge !== "string" || !expectedChallenge) {
    return false;
  }
  const derived = await computePkceChallengeS256(codeVerifier);
  return timingSafeEqualString(derived, expectedChallenge);
}

// ---------------------------------------------------------------------------
// SSRF & OAuth URL Validation Helpers (Canonical Parity w/ openapi-to-mcp-ts)
// ---------------------------------------------------------------------------

const CLOUD_METADATA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
]);

function parseDottedIpv4(value) {
  const m = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function parseIpv6Hextets(value) {
  const noZone = value.split("%")[0];
  if (!noZone || !noZone.includes(":")) return null;

  const doubleColonParts = noZone.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side, allowIpv4Tail) => {
    if (!side) return [];
    const tokens = side.split(":");
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes(".")) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null;
        const v4 = parseDottedIpv4(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
  }

  const all = parseSide(doubleColonParts[0], true);
  if (!all || all.length !== 8) return null;
  return all;
}

function classifyBlockedIpv4Octets(octets, { blockLoopback = false } = {}) {
  const [a, b] = octets;
  if (a === 0) return "unspecified-ipv4";
  if (blockLoopback && a === 127) return "loopback-bypass";
  if (a === 10) return "rfc1918-private";
  if (a === 172 && b >= 16 && b <= 31) return "rfc1918-private";
  if (a === 192 && b === 168) return "rfc1918-private";
  if (a === 169 && b === 254) return "imds-link-local";
  if (a === 100 && b >= 64 && b <= 127) return "cgnat-rfc6598";
  return null;
}

function extractRawAuthority(urlStr) {
  if (typeof urlStr !== "string") return null;
  const m = urlStr.trim().match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const hasAt = authority.includes("@");
  const hostPort = hasAt ? authority.slice(authority.lastIndexOf("@") + 1) : authority;
  let host;
  if (hostPort.startsWith("[")) {
    const endBracket = hostPort.indexOf("]");
    host = endBracket !== -1 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
  } else {
    host = hostPort.replace(/:\d+$/, "");
  }
  return { scheme, authority, hasAt, host };
}

function normalizeSsrfHostInput(hostOrUrl) {
  if (typeof hostOrUrl !== "string") return "";
  let raw = hostOrUrl.trim();
  if (!raw) return "";

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      const auth = extractRawAuthority(raw);
      raw = auth ? auth.host : "";
    }
    if (!raw) return "";
  } else if (!raw.startsWith("[") && /^[^:]+:\d+$/.test(raw)) {
    raw = raw.slice(0, raw.lastIndexOf(":"));
  }

  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  raw = raw.replace(/\.+$/, "").toLowerCase();

  // Keep IPv6 literals intact (URL() rejects zone IDs like fe80::1%eth0 / %25eth0).
  if (raw.includes(":")) {
    return raw;
  }

  // Normalize non-canonical IPv4 forms (decimal, hex, octal/leading-zero, shorthand like 10.1) via WHATWG URL.
  const isCanonicalIpv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(raw);
  if (!isCanonicalIpv4) {
    try {
      const normalized = new URL(`http://${raw}/`).hostname.toLowerCase().replace(/\.+$/, "");
      if (normalized) return normalized;
    } catch {
      // Keep raw value for explicit cloud metadata name checks.
    }
  }

  return raw;
}

/**
 * Classify a hostname or URL as a blocked non-loopback SSRF target.
 *
 * Returns a canonical reason string when blocked, or null when allowed.
 * Explicitly spares dev loopback (localhost, *.localhost, 127.0.0.1, [::1])
 * and public hosts (e.g. api.stripe.com, 100.63.255.254, [64:ff9b::101:101]).
 *
 * @param {string} hostOrUrl
 * @returns {string | null}
 */
export function classifyBlockedSsrfHost(hostOrUrl) {
  const host = normalizeSsrfHostInput(hostOrUrl);
  if (!host) return null;

  // Explicit dev loopback allowlist
  if (host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1") {
    return null;
  }

  // Cloud metadata hostnames
  if (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith(".metadata.google.internal") ||
    host.endsWith(".metadata.goog") ||
    host.endsWith(".instance-data")
  ) {
    return "cloud-metadata-host";
  }

  // IPv4 literal checks
  const v4 = parseDottedIpv4(host);
  if (v4) {
    return classifyBlockedIpv4Octets(v4, { blockLoopback: false });
  }

  // IPv6 literal checks (handles both Node 22 hex and dotted forms, plus zone IDs)
  const h = parseIpv6Hextets(host);
  if (h) {
    const isAllZero = h.every((part) => part === 0);
    if (isAllZero) return "unspecified-ipv6";

    const isLoopbackV6 =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 &&
      h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
    if (isLoopbackV6) return null;

    // IPv4-mapped IPv6 ::ffff:0:0/96
    const isIpv4Mapped =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 &&
      h[4] === 0 && h[5] === 0xffff;
    if (isIpv4Mapped) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      return reason ? `ipv4-mapped-ipv6:${reason}` : null;
    }

    // RFC 6052 well-known NAT64 prefix 64:ff9b::/96
    const isNat64 =
      h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 &&
      h[3] === 0 && h[4] === 0 && h[5] === 0;
    if (isNat64) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      return reason ? `nat64-rfc6052:${reason}` : null;
    }

    // IPv6 Unique Local Address fc00::/7
    if ((h[0] & 0xfe00) === 0xfc00) return "ipv6-ula";

    // IPv6 Link-Local fe80::/10
    if ((h[0] & 0xffc0) === 0xfe80) return "ipv6-link-local";
  }

  return null;
}

/**
 * Validate configured OAuth resourceUrl and issuerUrl values against SSRF, scheme, and credentialed URL hazards.
 * Dev loopback (localhost, *.localhost, 127.0.0.1, [::1]) and public HTTPS URLs are always allowed.
 * Set allowPrivate: true (or ALLOW_PRIVATE_OAUTH_URLS=1) to permit private/internal SSRF ranges;
 * non-http(s) schemes and credentialed (@) authorities remain unconditionally rejected.
 *
 * @param {{ resourceUrl?: string | null, issuerUrl?: string | null, allowPrivate?: boolean }} [input]
 * @returns {{ ok: boolean, allowPrivate: boolean, errors: Array<{ field: string, url: string, reason: string, message: string }> }}
 */
export function validateOAuthConfigUrls({ resourceUrl, issuerUrl, allowPrivate = false } = {}) {
  const errors = [];
  const allow = Boolean(allowPrivate);
  const targets = [
    { field: "resourceUrl", value: resourceUrl },
    { field: "issuerUrl", value: issuerUrl },
  ];

  for (const { field, value } of targets) {
    if (value === undefined || value === null || String(value).trim() === "") {
      continue;
    }
    const raw = String(value).trim();
    const auth = extractRawAuthority(raw);
    if (!auth || (auth.scheme !== "https" && auth.scheme !== "http")) {
      errors.push({
        field,
        url: raw,
        reason: "invalid-scheme",
        message: `Refusing unsafe ${field} URL scheme: ${raw}`,
      });
      continue;
    }
    if (auth.hasAt) {
      errors.push({
        field,
        url: raw,
        reason: "credentialed-url",
        message: `Refusing credentialed ${field} URL authority (@): ${raw}`,
      });
      continue;
    }
    if (!allow) {
      const ssrfReason = classifyBlockedSsrfHost(auth.host) || classifyBlockedSsrfHost(raw);
      if (ssrfReason) {
        errors.push({
          field,
          url: raw,
          reason: ssrfReason,
          message: `Refusing blocked SSRF host for ${field} (${ssrfReason}): ${raw}`,
        });
        continue;
      }
    }
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      errors.push({
        field,
        url: raw,
        reason: "invalid-url",
        message: `Invalid ${field} URL: ${raw}`,
      });
      continue;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      errors.push({
        field,
        url: raw,
        reason: "invalid-scheme",
        message: `Refusing unsafe ${field} URL scheme: ${parsed.protocol}`,
      });
      continue;
    }
    if (parsed.username || parsed.password) {
      errors.push({
        field,
        url: raw,
        reason: "credentialed-url",
        message: `Refusing credentialed ${field} URL: ${raw}`,
      });
      continue;
    }
    if (!allow) {
      const postParseReason = classifyBlockedSsrfHost(parsed.hostname);
      if (postParseReason) {
        errors.push({
          field,
          url: raw,
          reason: postParseReason,
          message: `Refusing blocked SSRF host for ${field} (${postParseReason}): ${raw}`,
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    allowPrivate: allow,
    errors,
  };
}

// ---------------------------------------------------------------------------
// RFC 9728 Metadata & OAuth 2.1 Bearer Enforcement
// ---------------------------------------------------------------------------

/**
 * Parse boolean-like env flags ("1", "true", "yes", "on").
 * @param {string | undefined} value
 * @returns {boolean}
 */
export function isTruthyEnv(value) {
  return /^(1|true|yes|on)$/i.test(String(value ?? "").trim());
}

/**
 * Build RFC 9728 Protected Resource Metadata document for this MCP server.
 * @param {string} origin
 * @param {Record<string, string | undefined>} env
 */
export function buildProtectedResourceMetadata(origin, env = process.env) {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const issuer = (env.OAUTH_ISSUER || "https://auth.example.com").replace(/\/+$/, "");
  const scope = (env.OAUTH_SCOPE || "hn:read").trim();
  const scopes = scope.split(/\s+/).filter(Boolean);
  const resource = (env.MCP_RESOURCE_URL || `${cleanOrigin}/mcp`).replace(/\/+$/, "");
  const resourceMetadataUrl = `${cleanOrigin}/.well-known/oauth-protected-resource`;

  const validation = validateOAuthConfigUrls({
    resourceUrl: resource,
    issuerUrl: issuer,
    allowPrivate: isTruthyEnv(env.ALLOW_PRIVATE_OAUTH_URLS),
  });
  if (!validation.ok) {
    const err = new Error(validation.errors.map((e) => e.message).join("; "));
    err.code = "INVALID_OAUTH_CONFIG";
    err.validation = validation;
    throw err;
  }

  return {
    resource,
    resource_name: "Hacker News Read-Only MCP Server (ActionBridge Labs Starter)",
    authorization_servers: [issuer],
    scopes_supported: scopes.length > 0 ? scopes : ["hn:read"],
    bearer_methods_supported: ["header"],
    resource_documentation: "https://github.com/yibai2175-ai/mcp-oauth21-starter",
    _links: {
      self: resourceMetadataUrl,
      rfc9728_guide: "https://yibai2175-ai.github.io/rfc-9728-oauth-mcp-guide/",
    },
  };
}

/**
 * Build an RFC 9728 / RFC 6750 WWW-Authenticate Bearer challenge header.
 * @param {string} origin
 * @param {Record<string, string | undefined>} env
 * @param {{ error?: string, description?: string }} [detail]
 * @returns {string}
 */
export function buildWwwAuthenticateHeader(origin, env = process.env, detail = {}) {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const metadataUrl = `${cleanOrigin}/.well-known/oauth-protected-resource`;
  const scope = (env.OAUTH_SCOPE || "hn:read").trim() || "hn:read";
  const parts = [
    `realm="${SERVER_NAME}"`,
    `resource_metadata="${metadataUrl}"`,
    `scope="${scope}"`,
  ];
  if (detail.error) {
    parts.push(`error="${detail.error}"`);
  }
  if (detail.description) {
    const safeDesc = detail.description.replace(/"/g, "'");
    parts.push(`error_description="${safeDesc}"`);
  }
  return `Bearer ${parts.join(", ")}`;
}

/**
 * Check Authorization header when REQUIRE_AUTH is enabled.
 * Production note: swap the static token check with JWKS/JWT verification or RFC 7662 introspection.
 * @param {string | null | undefined} authHeader
 * @param {string} origin
 * @param {Record<string, string | undefined>} env
 * @param {(token: string, env: Record<string, string | undefined>) => boolean | Promise<boolean>} [verifyToken]
 */
export async function checkBearerAuth(authHeader, origin, env = process.env, verifyToken) {
  if (!isTruthyEnv(env.REQUIRE_AUTH)) {
    return { ok: true };
  }

  const header = typeof authHeader === "string" ? authHeader.trim() : "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  if (!match || !match[1].trim()) {
    return {
      ok: false,
      status: 401,
      wwwAuthenticate: buildWwwAuthenticateHeader(origin, env),
      body: {
        error: "unauthorized",
        error_description: "OAuth 2.1 Bearer token required for /mcp.",
        resource_metadata: `${origin.replace(/\/+$/, "")}/.well-known/oauth-protected-resource`,
      },
    };
  }

  const token = match[1].trim();
  let valid = false;
  if (typeof verifyToken === "function") {
    valid = Boolean(await verifyToken(token, env));
  } else if (env.OAUTH_ACCESS_TOKEN) {
    valid = timingSafeEqualString(token, env.OAUTH_ACCESS_TOKEN);
  }

  if (!valid) {
    return {
      ok: false,
      status: 401,
      wwwAuthenticate: buildWwwAuthenticateHeader(origin, env, {
        error: "invalid_token",
        description: "Bearer token is invalid or expired.",
      }),
      body: {
        error: "invalid_token",
        error_description: "Bearer token is invalid or expired.",
        resource_metadata: `${origin.replace(/\/+$/, "")}/.well-known/oauth-protected-resource`,
      },
    };
  }

  return { ok: true, token };
}

// ---------------------------------------------------------------------------
// Hacker News / Algolia Public JSON API Client
// ---------------------------------------------------------------------------

function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

function stripHtml(html) {
  if (typeof html !== "string" || !html) return "";
  return html
    .replace(/<p\s*\/?>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&#x27;/gi, "'")
    .replace(/&#x2F;/gi, "/")
    .replace(/&quot;/gi, '"')
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function truncate(text, maxLen = 1000) {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}

function normalizeStoryHit(hit) {
  const objectID = String(hit?.objectID ?? "");
  return {
    id: objectID,
    title: hit?.title || hit?.story_title || "(untitled)",
    url: hit?.url || (objectID ? `https://news.ycombinator.com/item?id=${objectID}` : null),
    hn_url: objectID ? `https://news.ycombinator.com/item?id=${objectID}` : null,
    author: hit?.author ?? null,
    points: typeof hit?.points === "number" ? hit.points : 0,
    num_comments: typeof hit?.num_comments === "number" ? hit.num_comments : 0,
    created_at: hit?.created_at ?? null,
  };
}

async function fetchHnJson(url, fetchFn = globalThis.fetch) {
  const init = {
    method: "GET",
    headers: {
      Accept: "application/json",
      "User-Agent": `${SERVER_NAME}/${SERVER_VERSION}`,
    },
  };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    init.signal = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  }
  const res = await fetchFn(url, init);
  if (!res.ok) {
    throw new Error(`HN Algolia API returned HTTP ${res.status} for ${url}`);
  }
  return res.json();
}

function flattenComments(children, limit, maxDepth) {
  const out = [];
  const walk = (nodes, depth) => {
    if (!Array.isArray(nodes) || depth > maxDepth || out.length >= limit) return;
    for (const node of nodes) {
      if (out.length >= limit) break;
      if (node?.text) {
        out.push({
          id: String(node.id ?? ""),
          author: node.author ?? "[deleted]",
          depth,
          created_at: node.created_at ?? null,
          text: truncate(stripHtml(node.text), 1000),
        });
      }
      if (Array.isArray(node?.children) && node.children.length > 0) {
        walk(node.children, depth + 1);
      }
    }
  };
  walk(children, 1);
  return out;
}

/**
 * Execute one of the three Hacker News read-only MCP tools.
 * @param {string} name
 * @param {Record<string, unknown>} args
 * @param {typeof fetch} [fetchFn]
 */
export async function executeTool(name, args = {}, fetchFn = globalThis.fetch) {
  if (name === "hn_search_stories") {
    const query = typeof args.query === "string" ? args.query.trim() : "";
    if (!query) {
      throw new Error("Parameter 'query' must be a non-empty string.");
    }
    const hitsPerPage = clampInt(args.hits_per_page, 10, 1, 25);
    const endpoint = args.sort_by === "date" ? "search_by_date" : "search";
    const params = new URLSearchParams({
      query,
      tags: "story",
      hitsPerPage: String(hitsPerPage),
    });
    if (args.min_points !== undefined && args.min_points !== null) {
      const minPoints = clampInt(args.min_points, 0, 0, 100000);
      params.set("numericFilters", `points>=${minPoints}`);
    }
    const data = await fetchHnJson(`${HN_API_BASE}/${endpoint}?${params.toString()}`, fetchFn);
    const hits = Array.isArray(data?.hits) ? data.hits.map(normalizeStoryHit) : [];
    return {
      query,
      sort_by: args.sort_by === "date" ? "date" : "relevance",
      total_hits: typeof data?.nbHits === "number" ? data.nbHits : hits.length,
      stories: hits,
    };
  }

  if (name === "hn_get_story_comments") {
    const storyId = clampInt(args.story_id, 0, 1, Number.MAX_SAFE_INTEGER);
    if (storyId < 1) {
      throw new Error("Parameter 'story_id' must be a positive integer.");
    }
    const limit = clampInt(args.limit, 15, 1, 50);
    const maxDepth = clampInt(args.max_depth, 3, 1, 5);
    const data = await fetchHnJson(`${HN_API_BASE}/items/${encodeURIComponent(String(storyId))}`, fetchFn);
    const comments = flattenComments(data?.children ?? [], limit, maxDepth);
    return {
      story: {
        id: String(data?.id ?? storyId),
        title: data?.title ?? "(untitled)",
        url: data?.url || `https://news.ycombinator.com/item?id=${storyId}`,
        hn_url: `https://news.ycombinator.com/item?id=${storyId}`,
        author: data?.author ?? null,
        points: typeof data?.points === "number" ? data.points : 0,
        created_at: data?.created_at ?? null,
      },
      comment_count_returned: comments.length,
      comments,
    };
  }

  if (name === "hn_front_page") {
    const hitsPerPage = clampInt(args.hits_per_page, 15, 1, 30);
    const params = new URLSearchParams({
      tags: "front_page",
      hitsPerPage: String(hitsPerPage),
    });
    const data = await fetchHnJson(`${HN_API_BASE}/search?${params.toString()}`, fetchFn);
    const hits = Array.isArray(data?.hits) ? data.hits.map(normalizeStoryHit) : [];
    return {
      count: hits.length,
      stories: hits,
    };
  }

  const err = new Error(`Unknown tool: ${name}`);
  err.code = -32602;
  throw err;
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 / Streamable HTTP MCP Dispatcher
// ---------------------------------------------------------------------------

function rpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error: err };
}

/**
 * Handle a single JSON-RPC 2.0 message. Returns null for notifications.
 * @param {any} msg
 * @param {typeof fetch} [fetchFn]
 */
export async function handleRpcMessage(msg, fetchFn = globalThis.fetch) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcError(msg?.id ?? null, -32600, "Invalid JSON-RPC 2.0 Request");
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  const { id, method, params } = msg;

  // Notifications (e.g. notifications/initialized) do not receive a JSON-RPC response body.
  if (!hasId || method.startsWith("notifications/")) {
    return null;
  }

  if (method === "initialize") {
    return rpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {
        tools: { listChanged: false },
      },
      serverInfo: {
        name: SERVER_NAME,
        version: SERVER_VERSION,
      },
      instructions:
        "Read-only Hacker News tools powered by the public Algolia JSON API. Use hn_front_page, hn_search_stories, or hn_get_story_comments.",
    });
  }

  if (method === "ping") {
    return rpcResult(id, {});
  }

  if (method === "tools/list") {
    return rpcResult(id, { tools: TOOLS });
  }

  if (method === "tools/call") {
    const toolName = typeof params?.name === "string" ? params.name : "";
    const toolArgs = params?.arguments && typeof params.arguments === "object" ? params.arguments : {};
    const exists = TOOLS.some((t) => t.name === toolName);
    if (!exists) {
      return rpcError(id, -32602, `Unknown tool: ${toolName}`);
    }
    try {
      const payload = await executeTool(toolName, toolArgs, fetchFn);
      return rpcResult(id, {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload,
        isError: false,
      });
    } catch (err) {
      return rpcResult(id, {
        content: [{ type: "text", text: `Tool error: ${err instanceof Error ? err.message : String(err)}` }],
        isError: true,
      });
    }
  }

  return rpcError(id, -32601, `Method not found: ${method}`);
}

export const DEFAULT_ALLOWED_ORIGINS = Object.freeze([
  "https://claude.ai",
  "https://chatgpt.com",
]);

const BASE_CORS_HEADERS = Object.freeze({
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version",
});

/**
 * Parse comma-separated ALLOWED_ORIGINS env value into normalized origin strings.
 * Returns null when unset/empty (default open wildcard mode).
 * @param {string | undefined | null} rawValue
 * @returns {string[] | null}
 */
export function parseAllowedOrigins(rawValue) {
  if (rawValue === undefined || rawValue === null) return null;
  const trimmed = String(rawValue).trim();
  if (!trimmed) return null;
  const list = trimmed
    .split(",")
    .map((entry) => entry.trim().replace(/\/+$/, "").toLowerCase())
    .filter(Boolean);
  return list.length > 0 ? list : null;
}

/**
 * Resolve CORS headers for a request Origin against optional env.ALLOWED_ORIGINS.
 * Always exposes Mcp-Session-Id, WWW-Authenticate, and MCP-Protocol-Version.
 * @param {string | undefined | null} requestOrigin
 * @param {Record<string, string | undefined>} [env]
 */
export function resolveCorsHeaders(requestOrigin, env = {}) {
  const allowList = parseAllowedOrigins(env.ALLOWED_ORIGINS);
  if (!allowList || allowList.includes("*")) {
    return {
      allowed: true,
      headers: {
        "Access-Control-Allow-Origin": "*",
        ...BASE_CORS_HEADERS,
      },
    };
  }

  const trimmedOrigin = typeof requestOrigin === "string" ? requestOrigin.trim() : "";
  if (!trimmedOrigin) {
    return {
      allowed: true,
      headers: {
        Vary: "Origin",
        ...BASE_CORS_HEADERS,
      },
    };
  }

  const normalized = trimmedOrigin.replace(/\/+$/, "").toLowerCase();
  if (allowList.includes(normalized)) {
    return {
      allowed: true,
      headers: {
        "Access-Control-Allow-Origin": trimmedOrigin,
        Vary: "Origin",
        ...BASE_CORS_HEADERS,
      },
    };
  }

  return {
    allowed: false,
    headers: {
      Vary: "Origin",
      ...BASE_CORS_HEADERS,
    },
  };
}

function sendJson(res, status, payload, extraHeaders = {}, corsHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...corsHeaders,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function getRequestOrigin(req, env) {
  if (env.PUBLIC_ORIGIN) return env.PUBLIC_ORIGIN.replace(/\/+$/, "");
  const proto = String(req.headers["x-forwarded-proto"] || "http").split(",")[0].trim();
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "127.0.0.1:8787")
    .split(",")[0]
    .trim();
  return `${proto}://${host}`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : null);
      } catch {
        reject(Object.assign(new Error("Invalid JSON payload"), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

/**
 * Create the Node.js HTTP server instance.
 * Accepts optional { env, fetchFn, verifyToken } for easy testing and embedding.
 */
export function createMcpServer(options = {}) {
  const env = options.env || process.env;
  const fetchFn = options.fetchFn || globalThis.fetch;
  const verifyToken = options.verifyToken;

  return http.createServer(async (req, res) => {
    const origin = getRequestOrigin(req, env);
    const url = new URL(req.url || "/", origin);
    const method = (req.method || "GET").toUpperCase();
    const cors = resolveCorsHeaders(req.headers.origin, env);

    if (method === "OPTIONS") {
      if (!cors.allowed) {
        sendJson(
          res,
          403,
          {
            error: "origin_not_allowed",
            error_description: "Origin is not permitted by ALLOWED_ORIGINS.",
          },
          {},
          cors.headers
        );
        return;
      }
      res.writeHead(204, cors.headers);
      res.end();
      return;
    }

    if (
      method === "GET" &&
      (url.pathname === "/.well-known/oauth-protected-resource" ||
        url.pathname === "/.well-known/oauth-protected-resource/mcp")
    ) {
      try {
        const metadata = buildProtectedResourceMetadata(origin, env);
        sendJson(res, 200, metadata, { "Cache-Control": "public, max-age=300" }, cors.headers);
      } catch (err) {
        if (err && err.code === "INVALID_OAUTH_CONFIG") {
          sendJson(
            res,
            500,
            {
              error: "invalid_oauth_config",
              error_description: "OAuth resource or issuer URL failed SSRF validation.",
              issues: err.validation.errors,
            },
            {},
            cors.headers
          );
          return;
        }
        throw err;
      }
      return;
    }

    if (method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: SERVER_NAME,
          version: SERVER_VERSION,
          runtime: "node",
          require_auth: isTruthyEnv(env.REQUIRE_AUTH),
          tools: TOOLS.map((t) => t.name),
        },
        {},
        cors.headers
      );
      return;
    }

    // Canonical relative 308 redirect for trailing-slash /mcp/ — prevents HTTPS->HTTP downgrade behind proxies.
    if (/^\/mcp\/+$/.test(url.pathname)) {
      res.writeHead(308, {
        ...cors.headers,
        Location: "/mcp",
        "Cache-Control": "no-store",
      });
      res.end();
      return;
    }

    if (url.pathname === "/mcp") {
      if (!cors.allowed) {
        sendJson(
          res,
          403,
          {
            error: "origin_not_allowed",
            error_description: "Origin is not permitted by ALLOWED_ORIGINS.",
          },
          {},
          cors.headers
        );
        return;
      }

      const auth = await checkBearerAuth(req.headers.authorization, origin, env, verifyToken);
      if (!auth.ok) {
        sendJson(
          res,
          auth.status,
          auth.body,
          {
            "WWW-Authenticate": auth.wwwAuthenticate,
          },
          cors.headers
        );
        return;
      }

      if (method !== "POST") {
        sendJson(
          res,
          405,
          { error: "method_not_allowed", error_description: "Use HTTP POST with JSON-RPC 2.0 payload." },
          { Allow: "POST, OPTIONS" },
          cors.headers
        );
        return;
      }

      let payload;
      try {
        payload = await readJsonBody(req);
      } catch (err) {
        const status = err?.status || 400;
        sendJson(res, status, rpcError(null, status === 413 ? -32600 : -32700, err.message), {}, cors.headers);
        return;
      }

      if (Array.isArray(payload)) {
        if (payload.length === 0) {
          sendJson(res, 400, rpcError(null, -32600, "Empty batch request"), {}, cors.headers);
          return;
        }
        const results = (await Promise.all(payload.map((m) => handleRpcMessage(m, fetchFn)))).filter(
          (item) => item !== null
        );
        if (results.length === 0) {
          res.writeHead(202, cors.headers);
          res.end();
          return;
        }
        sendJson(res, 200, results, {}, cors.headers);
        return;
      }

      const result = await handleRpcMessage(payload, fetchFn);
      if (result === null) {
        res.writeHead(202, cors.headers);
        res.end();
        return;
      }
      sendJson(res, 200, result, {}, cors.headers);
      return;
    }

    sendJson(
      res,
      404,
      {
        error: "not_found",
        endpoints: [
          "POST /mcp",
          "GET /.well-known/oauth-protected-resource",
          "GET /.well-known/oauth-protected-resource/mcp",
          "GET /health",
        ],
      },
      {},
      cors.headers
    );
  });
}

const isMainModule =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainModule) {
  const startupValidation = validateOAuthConfigUrls({
    resourceUrl: process.env.MCP_RESOURCE_URL,
    issuerUrl: process.env.OAUTH_ISSUER,
    allowPrivate: isTruthyEnv(process.env.ALLOW_PRIVATE_OAUTH_URLS),
  });
  if (!startupValidation.ok) {
    console.error(`[${SERVER_NAME}] Refusing unsafe OAuth configuration:`);
    for (const issue of startupValidation.errors) {
      console.error(`  - ${issue.message}`);
    }
    console.error(
      "Set ALLOW_PRIVATE_OAUTH_URLS=1 only if you explicitly intend to advertise private/internal URLs."
    );
    process.exit(1);
  }
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || "127.0.0.1";
  const server = createMcpServer();
  server.listen(port, host, () => {
    const authMode = isTruthyEnv(process.env.REQUIRE_AUTH) ? "REQUIRED (OAuth 2.1 Bearer)" : "OPEN (read-only demo)";
    console.log(`[${SERVER_NAME} v${SERVER_VERSION}] listening on http://${host}:${port}`);
    console.log(`  MCP endpoint : http://${host}:${port}/mcp`);
    console.log(`  RFC 9728 meta: http://${host}:${port}/.well-known/oauth-protected-resource`);
    console.log(`  Auth mode    : ${authMode}`);
  });
}
