/**
 * Zero-dependency Cloudflare Workers Streamable HTTP MCP Server Starter
 * Public read-only Hacker News / Algolia JSON API reader with:
 * - Streamable HTTP /mcp (initialize, notifications/initialized, ping, tools/list, tools/call)
 * - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
 * - Configurable OAuth 2.1 Bearer enforcement (REQUIRE_AUTH=1) + 401 WWW-Authenticate
 * - PKCE S256 (RFC 7636) code challenge generation and constant-time verifier helpers
 *
 * License: MIT (Copyright (c) 2026 Yibai Studio / ActionBridge Labs)
 */

export const SERVER_NAME = "hn-oauth21-starter";
export const SERVER_VERSION = "1.0.0";
export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const HN_API_BASE = "https://hn.algolia.com/api/v1";

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export interface Env {
  REQUIRE_AUTH?: string;
  OAUTH_ISSUER?: string;
  OAUTH_SCOPE?: string;
  OAUTH_ACCESS_TOKEN?: string;
  MCP_RESOURCE_URL?: string;
  PUBLIC_ORIGIN?: string;
  ALLOWED_ORIGINS?: string;
  ALLOW_PRIVATE_OAUTH_URLS?: string;
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

export interface WorkerOptions {
  fetchFn?: typeof fetch;
  verifyToken?: (token: string, env: Env) => boolean | Promise<boolean>;
}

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
// PKCE S256 (RFC 7636) Helpers — Web Crypto native (Workers + Node 22)
// ---------------------------------------------------------------------------

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function timingSafeEqualString(a: string, b: string): boolean {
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

export function isValidCodeVerifier(codeVerifier: string): boolean {
  return typeof codeVerifier === "string" && PKCE_VERIFIER_RE.test(codeVerifier);
}

export async function computePkceChallengeS256(codeVerifier: string): Promise<string> {
  if (!isValidCodeVerifier(codeVerifier)) {
    throw new Error("Invalid PKCE code_verifier: must be 43-128 chars from [A-Za-z0-9-._~].");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function createPkcePair(byteLength = 32): Promise<PkcePair> {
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

export async function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string
): Promise<boolean> {
  if (!isValidCodeVerifier(codeVerifier) || typeof expectedChallenge !== "string" || !expectedChallenge) {
    return false;
  }
  const derived = await computePkceChallengeS256(codeVerifier);
  return timingSafeEqualString(derived, expectedChallenge);
}

// ---------------------------------------------------------------------------
// SSRF & OAuth URL Validation Helpers (Canonical Parity w/ openapi-to-mcp-ts)
// ---------------------------------------------------------------------------

export interface OAuthConfigUrlsInput {
  resourceUrl?: string | null;
  issuerUrl?: string | null;
  allowPrivate?: boolean;
}

export interface OAuthConfigValidationError {
  field: "resourceUrl" | "issuerUrl";
  url: string;
  reason: string;
  message: string;
}

export interface OAuthConfigValidationResult {
  ok: boolean;
  allowPrivate: boolean;
  errors: OAuthConfigValidationError[];
}

const CLOUD_METADATA_HOSTS = new Set<string>([
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
]);

function parseDottedIpv4(value: string): number[] | null {
  const m = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function parseIpv6Hextets(value: string): number[] | null {
  const noZone = value.split("%")[0];
  if (!noZone || !noZone.includes(":")) return null;

  const doubleColonParts = noZone.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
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
    return [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  const all = parseSide(doubleColonParts[0], true);
  if (!all || all.length !== 8) return null;
  return all;
}

function classifyBlockedIpv4Octets(
  octets: number[],
  { blockLoopback = false }: { blockLoopback?: boolean } = {}
): string | null {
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

function extractRawAuthority(
  urlStr: string
): { scheme: string; authority: string; hasAt: boolean; host: string } | null {
  if (typeof urlStr !== "string") return null;
  const m = urlStr.trim().match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const hasAt = authority.includes("@");
  const hostPort = hasAt ? authority.slice(authority.lastIndexOf("@") + 1) : authority;
  let host: string;
  if (hostPort.startsWith("[")) {
    const endBracket = hostPort.indexOf("]");
    host = endBracket !== -1 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
  } else {
    host = hostPort.replace(/:\d+$/, "");
  }
  return { scheme, authority, hasAt, host };
}

function normalizeSsrfHostInput(hostOrUrl: string): string {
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
 */
export function classifyBlockedSsrfHost(hostOrUrl: string): string | null {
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
 */
export function validateOAuthConfigUrls({
  resourceUrl,
  issuerUrl,
  allowPrivate = false,
}: OAuthConfigUrlsInput = {}): OAuthConfigValidationResult {
  const errors: OAuthConfigValidationError[] = [];
  const allow = Boolean(allowPrivate);
  const targets: Array<{ field: "resourceUrl" | "issuerUrl"; value: string | null | undefined }> = [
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
    let parsed: URL;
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

export function isTruthyEnv(value: string | undefined): boolean {
  return /^(1|true|yes|on)$/i.test(String(value ?? "").trim());
}

export function buildProtectedResourceMetadata(origin: string, env: Env): Record<string, unknown> {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const issuer = (env.OAUTH_ISSUER || "https://auth.example.com").replace(/\/+$/, "");
  const scope = (env.OAUTH_SCOPE || "hn:read").trim();
  const scopes = scope.split(/\s+/).filter(Boolean);
  const resource = (env.MCP_RESOURCE_URL || `${cleanOrigin}/mcp`).replace(/\/+$/, "");

  const validation = validateOAuthConfigUrls({
    resourceUrl: resource,
    issuerUrl: issuer,
    allowPrivate: isTruthyEnv(env.ALLOW_PRIVATE_OAUTH_URLS),
  });
  if (!validation.ok) {
    const err = new Error(validation.errors.map((e) => e.message).join("; ")) as Error & {
      code?: string;
      validation?: OAuthConfigValidationResult;
    };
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
      self: `${cleanOrigin}/.well-known/oauth-protected-resource`,
      rfc9728_guide: "https://yibai2175-ai.github.io/rfc-9728-oauth-mcp-guide/",
    },
  };
}

export function buildWwwAuthenticateHeader(
  origin: string,
  env: Env,
  detail: { error?: string; description?: string } = {}
): string {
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
    parts.push(`error_description="${detail.description.replace(/"/g, "'")}"`);
  }
  return `Bearer ${parts.join(", ")}`;
}

async function checkBearerAuth(
  request: Request,
  origin: string,
  env: Env,
  verifyToken?: (token: string, env: Env) => boolean | Promise<boolean>,
  corsHeaders?: Record<string, string>
): Promise<{ ok: true } | { ok: false; response: Response }> {
  if (!isTruthyEnv(env.REQUIRE_AUTH)) {
    return { ok: true };
  }

  const header = (request.headers.get("authorization") || "").trim();
  const match = header.match(/^Bearer\s+(.+)$/i);
  const metadataUrl = `${origin.replace(/\/+$/, "")}/.well-known/oauth-protected-resource`;

  if (!match || !match[1].trim()) {
    return {
      ok: false,
      response: jsonResponse(
        {
          error: "unauthorized",
          error_description: "OAuth 2.1 Bearer token required for /mcp.",
          resource_metadata: metadataUrl,
        },
        401,
        { "WWW-Authenticate": buildWwwAuthenticateHeader(origin, env) },
        corsHeaders
      ),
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
      response: jsonResponse(
        {
          error: "invalid_token",
          error_description: "Bearer token is invalid or expired.",
          resource_metadata: metadataUrl,
        },
        401,
        {
          "WWW-Authenticate": buildWwwAuthenticateHeader(origin, env, {
            error: "invalid_token",
            description: "Bearer token is invalid or expired.",
          }),
        },
        corsHeaders
      ),
    };
  }

  return { ok: true };
}

// ---------------------------------------------------------------------------
// Hacker News / Algolia Public JSON API Client
// ---------------------------------------------------------------------------

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

function stripHtml(html: unknown): string {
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

function truncate(text: string, maxLen = 1000): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 3)}...`;
}

function normalizeStoryHit(hit: Record<string, unknown>) {
  const objectID = String(hit?.objectID ?? "");
  return {
    id: objectID,
    title: typeof hit?.title === "string" ? hit.title : typeof hit?.story_title === "string" ? hit.story_title : "(untitled)",
    url: typeof hit?.url === "string" && hit.url ? hit.url : objectID ? `https://news.ycombinator.com/item?id=${objectID}` : null,
    hn_url: objectID ? `https://news.ycombinator.com/item?id=${objectID}` : null,
    author: typeof hit?.author === "string" ? hit.author : null,
    points: typeof hit?.points === "number" ? hit.points : 0,
    num_comments: typeof hit?.num_comments === "number" ? hit.num_comments : 0,
    created_at: typeof hit?.created_at === "string" ? hit.created_at : null,
  };
}

async function fetchHnJson(url: string, fetchFn: typeof fetch): Promise<Record<string, unknown>> {
  const res = await fetchFn(url, {
    method: "GET",
    headers: {
      Accept: "application/json",
      "User-Agent": `${SERVER_NAME}/${SERVER_VERSION}`,
    },
  });
  if (!res.ok) {
    throw new Error(`HN Algolia API returned HTTP ${res.status} for ${url}`);
  }
  return (await res.json()) as Record<string, unknown>;
}

interface CommentOut {
  id: string;
  author: string;
  depth: number;
  created_at: string | null;
  text: string;
}

function flattenComments(children: unknown, limit: number, maxDepth: number): CommentOut[] {
  const out: CommentOut[] = [];
  const walk = (nodes: unknown, depth: number) => {
    if (!Array.isArray(nodes) || depth > maxDepth || out.length >= limit) return;
    for (const rawNode of nodes) {
      if (out.length >= limit) break;
      const node = rawNode as Record<string, unknown>;
      if (typeof node?.text === "string" && node.text) {
        out.push({
          id: String(node.id ?? ""),
          author: typeof node.author === "string" ? node.author : "[deleted]",
          depth,
          created_at: typeof node.created_at === "string" ? node.created_at : null,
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

export async function executeTool(
  name: string,
  args: Record<string, unknown> = {},
  fetchFn: typeof fetch = globalThis.fetch
): Promise<Record<string, unknown>> {
  if (name === "hn_search_stories") {
    const query = typeof args.query === "string" ? args.query.trim() : "";
    if (!query) {
      throw new Error("Parameter 'query' must be a non-empty string.");
    }
    const hitsPerPage = clampInt(args.hits_per_page, 10, 1, 25);
    const sortBy = args.sort_by === "date" ? "date" : "relevance";
    const endpoint = sortBy === "date" ? "search_by_date" : "search";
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
    const rawHits = Array.isArray(data.hits) ? (data.hits as Record<string, unknown>[]) : [];
    const stories = rawHits.map(normalizeStoryHit);
    return {
      query,
      sort_by: sortBy,
      total_hits: typeof data.nbHits === "number" ? data.nbHits : stories.length,
      stories,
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
    const comments = flattenComments(data.children ?? [], limit, maxDepth);
    return {
      story: {
        id: String(data.id ?? storyId),
        title: typeof data.title === "string" ? data.title : "(untitled)",
        url: typeof data.url === "string" && data.url ? data.url : `https://news.ycombinator.com/item?id=${storyId}`,
        hn_url: `https://news.ycombinator.com/item?id=${storyId}`,
        author: typeof data.author === "string" ? data.author : null,
        points: typeof data.points === "number" ? data.points : 0,
        created_at: typeof data.created_at === "string" ? data.created_at : null,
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
    const rawHits = Array.isArray(data.hits) ? (data.hits as Record<string, unknown>[]) : [];
    const stories = rawHits.map(normalizeStoryHit);
    return {
      count: stories.length,
      stories,
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 / Streamable HTTP Worker Handler
// ---------------------------------------------------------------------------

function rpcResult(id: string | number | null, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown
): JsonRpcResponse {
  const err: { code: number; message: string; data?: unknown } = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id, error: err };
}

export async function handleRpcMessage(
  msg: unknown,
  fetchFn: typeof fetch = globalThis.fetch
): Promise<JsonRpcResponse | null> {
  if (!msg || typeof msg !== "object") {
    return rpcError(null, -32600, "Invalid JSON-RPC 2.0 Request");
  }
  const req = msg as Partial<JsonRpcRequest>;
  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return rpcError(req.id ?? null, -32600, "Invalid JSON-RPC 2.0 Request");
  }

  const hasId = Object.prototype.hasOwnProperty.call(req, "id") && req.id !== undefined;
  const id = req.id ?? null;

  if (!hasId || req.method.startsWith("notifications/")) {
    return null;
  }

  if (req.method === "initialize") {
    return rpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
      instructions:
        "Read-only Hacker News tools powered by the public Algolia JSON API. Use hn_front_page, hn_search_stories, or hn_get_story_comments.",
    });
  }

  if (req.method === "ping") {
    return rpcResult(id, {});
  }

  if (req.method === "tools/list") {
    return rpcResult(id, { tools: TOOLS });
  }

  if (req.method === "tools/call") {
    const params = req.params && typeof req.params === "object" ? req.params : {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    if (!TOOLS.some((t) => t.name === toolName)) {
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
        content: [
          {
            type: "text",
            text: `Tool error: ${err instanceof Error ? err.message : String(err)}`,
          },
        ],
        isError: true,
      });
    }
  }

  return rpcError(id, -32601, `Method not found: ${req.method}`);
}

export const DEFAULT_ALLOWED_ORIGINS = Object.freeze([
  "https://claude.ai",
  "https://chatgpt.com",
]);

const BASE_CORS_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version",
});

export function parseAllowedOrigins(rawValue: string | undefined | null): string[] | null {
  if (rawValue === undefined || rawValue === null) return null;
  const trimmed = String(rawValue).trim();
  if (!trimmed) return null;
  const list = trimmed
    .split(",")
    .map((entry) => entry.trim().replace(/\/+$/, "").toLowerCase())
    .filter(Boolean);
  return list.length > 0 ? list : null;
}

export function resolveCorsHeaders(
  requestOrigin: string | undefined | null,
  env: Env = {}
): { allowed: boolean; headers: Record<string, string> } {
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

function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
  corsHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

export async function handleWorkerRequest(
  request: Request,
  env: Env = {},
  options: WorkerOptions = {}
): Promise<Response> {
  const fetchFn = options.fetchFn || globalThis.fetch;
  const url = new URL(request.url);
  const origin = (env.PUBLIC_ORIGIN || url.origin).replace(/\/+$/, "");
  const method = request.method.toUpperCase();
  const cors = resolveCorsHeaders(request.headers.get("origin"), env);

  if (method === "OPTIONS") {
    if (!cors.allowed) {
      return jsonResponse(
        {
          error: "origin_not_allowed",
          error_description: "Origin is not permitted by ALLOWED_ORIGINS.",
        },
        403,
        {},
        cors.headers
      );
    }
    return new Response(null, { status: 204, headers: cors.headers });
  }

  if (
    method === "GET" &&
    (url.pathname === "/.well-known/oauth-protected-resource" ||
      url.pathname === "/.well-known/oauth-protected-resource/mcp")
  ) {
    try {
      const metadata = buildProtectedResourceMetadata(origin, env);
      return jsonResponse(metadata, 200, { "Cache-Control": "public, max-age=300" }, cors.headers);
    } catch (err) {
      const typedErr = err as Error & {
        code?: string;
        validation?: OAuthConfigValidationResult;
      };
      if (typedErr && typedErr.code === "INVALID_OAUTH_CONFIG") {
        return jsonResponse(
          {
            error: "invalid_oauth_config",
            error_description: "OAuth resource or issuer URL failed SSRF validation.",
            issues: typedErr.validation?.errors ?? [],
          },
          500,
          {},
          cors.headers
        );
      }
      throw err;
    }
  }

  if (method === "GET" && url.pathname === "/health") {
    return jsonResponse(
      {
        ok: true,
        service: SERVER_NAME,
        version: SERVER_VERSION,
        runtime: "cloudflare-worker",
        require_auth: isTruthyEnv(env.REQUIRE_AUTH),
        tools: TOOLS.map((t) => t.name),
      },
      200,
      {},
      cors.headers
    );
  }

  // Canonical relative 308 redirect for trailing-slash /mcp/ — prevents HTTPS->HTTP downgrade behind proxies.
  if (/^\/mcp\/+$/.test(url.pathname)) {
    return new Response(null, {
      status: 308,
      headers: {
        ...cors.headers,
        Location: "/mcp",
        "Cache-Control": "no-store",
      },
    });
  }

  if (url.pathname === "/mcp") {
    if (!cors.allowed) {
      return jsonResponse(
        {
          error: "origin_not_allowed",
          error_description: "Origin is not permitted by ALLOWED_ORIGINS.",
        },
        403,
        {},
        cors.headers
      );
    }

    const auth = await checkBearerAuth(request, origin, env, options.verifyToken, cors.headers);
    if (!auth.ok) {
      return auth.response;
    }

    if (method !== "POST") {
      return jsonResponse(
        { error: "method_not_allowed", error_description: "Use HTTP POST with JSON-RPC 2.0 payload." },
        405,
        { Allow: "POST, OPTIONS" },
        cors.headers
      );
    }

    let payload: unknown;
    try {
      payload = await request.json();
    } catch {
      return jsonResponse(rpcError(null, -32700, "Invalid JSON payload"), 400, {}, cors.headers);
    }

    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return jsonResponse(rpcError(null, -32600, "Empty batch request"), 400, {}, cors.headers);
      }
      const results = (await Promise.all(payload.map((m) => handleRpcMessage(m, fetchFn)))).filter(
        (item): item is JsonRpcResponse => item !== null
      );
      if (results.length === 0) {
        return new Response(null, { status: 202, headers: cors.headers });
      }
      return jsonResponse(results, 200, {}, cors.headers);
    }

    const result = await handleRpcMessage(payload, fetchFn);
    if (result === null) {
      return new Response(null, { status: 202, headers: cors.headers });
    }
    return jsonResponse(result, 200, {}, cors.headers);
  }

  return jsonResponse(
    {
      error: "not_found",
      endpoints: [
        "POST /mcp",
        "GET /.well-known/oauth-protected-resource",
        "GET /.well-known/oauth-protected-resource/mcp",
        "GET /health",
      ],
    },
    404,
    {},
    cors.headers
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleWorkerRequest(request, env);
  },
};
