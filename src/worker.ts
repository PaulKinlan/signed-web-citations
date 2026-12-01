import { computeCanonicalBlockDigests, signMessage } from "./rfc9421.ts";

interface SigningContext {
  kid: string;
  privateKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
}

const APP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const NO_CACHE_STATIC_PATHS = new Set([
  "/",
  "/index.html",
  "/styles.css",
  "/app.js",
]);

let signingCtxPromise: Promise<SigningContext> | null = null;

function getSigningContext(): Promise<SigningContext> {
  if (!signingCtxPromise) {
    signingCtxPromise = (async () => {
      const pair = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const publicKeyJwk = (await crypto.subtle.exportKey(
        "jwk",
        pair.publicKey,
      )) as JsonWebKey;
      const kid = "origin-p256-key-1";
      return {
        kid,
        privateKey: pair.privateKey,
        publicKeyJwk: { ...publicKeyJwk, kid, alg: "ES256", use: "sig" },
      };
    })();
  }
  return signingCtxPromise;
}

const ARTICLES: Record<
  string,
  {
    id: string;
    title: string;
    publisher: string;
    publishedAt: string;
    paragraphs: Array<{ id: string; text: string; textFragment: string }>;
  }
> = {
  hypermedia: {
    id: "hypermedia",
    title: "Four-Direction Hypermedia Beyond <a>",
    publisher: "https://aifoc.us/hypermedia/",
    publishedAt: "2025-08-18T00:00:00Z",
    paragraphs: [
      {
        id: "p1",
        text: "HTML standardized one link direction: clicking an anchor replaces the viewport via A -> B navigation.",
        textFragment: "https://aifoc.us/hypermedia/#:~:text=HTML%20standardized%20one%20link%20direction",
      },
      {
        id: "p2",
        text: "Verifiable text-fragment citations paired with RFC 9421 signatures prove that quoted excerpts match signed origin bytes.",
        textFragment: "https://aifoc.us/hypermedia/#:~:text=Text%20Fragments",
      },
    ],
  },
  sandbox: {
    id: "sandbox",
    title: "The Browser Execution Sandbox Boundary",
    publisher: "https://aifoc.us/the-browser-is-the-sandbox/",
    publishedAt: "2026-01-25T00:30:00Z",
    paragraphs: [
      {
        id: "p1",
        text: "Combining allow-scripts and allow-same-origin on a same-origin iframe permits embedded scripts to strip their own sandbox attribute.",
        textFragment: "https://aifoc.us/the-browser-is-the-sandbox/#:~:text=allow-scripts",
      },
      {
        id: "p2",
        text: "Effective isolation requires an opaque null origin paired with HTTP Content-Security-Policy default-src 'none' and connect-src 'none'.",
        textFragment: "https://aifoc.us/the-browser-is-the-sandbox/#:~:text=Content-Security-Policy",
      },
    ],
  },
  "web-islands": {
    id: "web-islands",
    title: "Composable Cross-Origin Web Islands",
    publisher: "https://aifoc.us/embedding/",
    publishedAt: "2025-05-28T10:59:06Z",
    paragraphs: [
      {
        id: "p1",
        text: "A <web-island> contract transmits allowlisted CSS custom properties and structured tool calls over MessageChannel without sharing DOM storage.",
        textFragment: "https://aifoc.us/embedding/#:~:text=composable",
      },
      {
        id: "p2",
        text: "Allowing publishers to retain signing authority preserves attribution and user checkout integrity inside composite shells.",
        textFragment: "https://aifoc.us/embedding/#:~:text=checkout",
      },
    ],
  },
};

function applySecurityHeaders(headers: Headers): void {
  headers.set("Content-Security-Policy", APP_CSP);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.delete("X-Frame-Options");
}

async function serveStaticAsset(request: Request, env: Env, pathname: string): Promise<Response> {
  const assetReq =
    pathname === "/"
      ? new Request(new URL("/index.html", request.url).toString(), { method: request.method })
      : request;
  const assetResponse = await env.ASSETS.fetch(assetReq);
  const headers = new Headers(assetResponse.headers);
  if (NO_CACHE_STATIC_PATHS.has(pathname) || pathname.startsWith("/lib/")) {
    headers.set("Cache-Control", "no-cache");
  }
  applySecurityHeaders(headers);
  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS" && (pathname.startsWith("/api/") || pathname.startsWith("/.well-known/"))) {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (pathname === "/.well-known/http-message-signatures-directory") {
      const ctx = await getSigningContext();
      const headers = new Headers(
        corsHeaders({
          "Content-Type": "application/http-message-signatures-directory+json; charset=utf-8",
        }),
      );
      applySecurityHeaders(headers);
      return new Response(JSON.stringify({ keys: [ctx.publicKeyJwk] }, null, 2), {
        status: 200,
        headers,
      });
    }

    if (pathname.startsWith("/api/articles/")) {
      const id = pathname.slice("/api/articles/".length).split("/")[0] || "";
      const article = ARTICLES[id];
      if (!article) {
        const headers = new Headers(corsHeaders({ "Content-Type": "application/json; charset=utf-8" }));
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "Unknown article id" }), {
          status: 404,
          headers,
        });
      }
      const rawBody = JSON.stringify(article, null, 2);
      const blockDigests = await computeCanonicalBlockDigests(article.paragraphs);
      return buildSignedJsonResponse("GET", pathname, rawBody, blockDigests);
    }

    if (pathname === "/api/sign-custom") {
      if (request.method !== "POST") {
        const headers = new Headers(corsHeaders({ "Content-Type": "application/json; charset=utf-8" }));
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "POST required" }), {
          status: 405,
          headers,
        });
      }
      const rawInput = await request.text();
      if (rawInput.length > 16384) {
        const headers = new Headers(corsHeaders({ "Content-Type": "application/json; charset=utf-8" }));
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "Payload exceeds 16 KiB limit" }), {
          status: 413,
          headers,
        });
      }
      let claim = rawInput;
      try {
        const parsed = JSON.parse(rawInput) as { claim?: unknown };
        if (parsed && typeof parsed.claim === "string") claim = parsed.claim;
      } catch {
        // Accept raw plaintext as claim if non-JSON
      }
      const cleanClaim = String(claim).slice(0, 1200);
      const doc = {
        id: "custom-claim",
        issuedAt: new Date().toISOString(),
        paragraphs: [
          {
            id: "c1",
            text: cleanClaim,
            textFragment: `#:~:text=${encodeURIComponent(cleanClaim.slice(0, 48))}`,
          },
        ],
        claim: cleanClaim,
      };
      const blockDigests = await computeCanonicalBlockDigests(doc.paragraphs);
      return buildSignedJsonResponse("POST", pathname, JSON.stringify(doc, null, 2), blockDigests);
    }

    return serveStaticAsset(request, env, pathname);
  },
};

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Expose-Headers":
      "Content-Digest, Signature-Input, Signature, X-Block-Digests, X-Signature-Key-Jwk, X-Key-Directory",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store",
    ...extra,
  };
}

async function buildSignedJsonResponse(
  method: string,
  path: string,
  rawBody: string,
  blockDigests?: string,
): Promise<Response> {
  const ctx = await getSigningContext();
  const extraSignedHeaders: Array<[string, string]> = blockDigests
    ? [["x-block-digests", blockDigests]]
    : [];
  const signed = await signMessage(
    ctx.privateKey,
    ctx.kid,
    method,
    path,
    rawBody,
    Math.floor(Date.now() / 1000),
    extraSignedHeaders,
  );

  const extraResponseHeaders: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Digest": signed.contentDigest,
    "Signature-Input": signed.signatureInput,
    Signature: signed.signature,
    "X-Signature-Key-Jwk": JSON.stringify(ctx.publicKeyJwk),
    "X-Key-Directory": "/.well-known/http-message-signatures-directory",
  };
  if (blockDigests) {
    extraResponseHeaders["X-Block-Digests"] = blockDigests;
  }

  const headers = new Headers(corsHeaders(extraResponseHeaders));
  applySecurityHeaders(headers);

  return new Response(rawBody, {
    status: 200,
    headers,
  });
}
