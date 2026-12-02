import {
  base64ToBytes,
  bytesToBase64,
  computeCanonicalBlockDigests,
  computeJwkThumbprint,
  signResponseMessage,
} from "./rfc9421.ts";

interface StoredKeyRow {
  [key: string]: SqlStorageValue;
  kid: string;
  private_jwk: string;
  public_jwk: string;
  created_at: number;
}

type DirectoryJwk = JsonWebKey & { kid?: string };

interface SigningKeyMaterial {
  kid: string;
  privateKey: CryptoKey;
  publicKeyJwk: DirectoryJwk;
}

interface ArticleParagraph {
  id: string;
  text: string;
  textFragment: string;
}

interface OriginArticle {
  id: string;
  title: string;
  publisher: string;
  publishedAt: string;
  paragraphs: ArticleParagraph[];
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

const SINGLETON_KEY_DO_NAME = "origin-ed25519-v1";

/**
 * Verbatim excerpts sourced directly from aifoc.us essays so every #:~:text= link
 * highlights real published prose on the origin blog.
 */
export const ARTICLES: Record<string, OriginArticle> = {
  hypermedia: {
    id: "hypermedia",
    title: "Hypermedia Was Always the Point",
    publisher: "https://aifoc.us/hypermedia/",
    publishedAt: "2025-08-18T00:00:00Z",
    paragraphs: [
      {
        id: "p1",
        text: "When the web was introduced, it had the concept of hyperlinks, but it wasn't until this past month that I realized its model is fundamentally different. Links are created by the author of a page using the static <a> tag. We, the readers, simply follow these pre-defined paths.",
        textFragment:
          "https://aifoc.us/hypermedia/#:~:text=Links%20are%20created%20by%20the%20author%20of%20a%20page",
      },
      {
        id: "p2",
        text: "It turns out that one of the latest changes in how we think about links, the concept behind Text Fragments, is very helpful for identifying pieces of content on a page and giving them a permanent identifier.",
        textFragment:
          "https://aifoc.us/hypermedia/#:~:text=giving%20them%20a%20permanent%20identifier",
      },
    ],
  },
  "a-link-is-all-you-need": {
    id: "a-link-is-all-you-need",
    title: "A Link Is All You Need",
    publisher: "https://aifoc.us/a-link-is-all-you-need/",
    publishedAt: "2025-05-17T19:59:06Z",
    paragraphs: [
      {
        id: "p1",
        text: "We coined the term SLICE (Secure, Linkable, Indexable, Composable, and Ephemeral) to describe its benefits, but at its purest essence the hyperlink is the thing that makes the web the web.",
        textFragment:
          "https://aifoc.us/a-link-is-all-you-need/#:~:text=at%20its%20purest%20essence%20the%20hyperlink",
      },
      {
        id: "p2",
        text: "Maybe we always just need to ask LLMs to include citations. Maybe we need to redefine what a link is. Maybe we need to rethink the capabilities of the platform. Maybe we need to create more incentives for putting content on the open web and linking to it directly.",
        textFragment:
          "https://aifoc.us/a-link-is-all-you-need/#:~:text=Maybe%20we%20need%20to%20redefine%20what%20a%20link%20is",
      },
    ],
  },
  "web-islands": {
    id: "web-islands",
    title: "Embedding Is the Web's Composability Superpower",
    publisher: "https://aifoc.us/embedding/",
    publishedAt: "2025-05-28T10:59:06Z",
    paragraphs: [
      {
        id: "p1",
        text: "After linking composability is one of the most critical features of the medium that is the web. It's the only platform that I know of that enables expression by integrating live content from nearly any other site or service directly into the UI.",
        textFragment:
          "https://aifoc.us/embedding/#:~:text=integrating%20live%20content%20from%20nearly%20any%20other%20site",
      },
      {
        id: "p2",
        text: "We should actively investigate hyper-embedding (also known as transclusions). That is, we need to go beyond just being able to embed a site in a page (iframe) or an API (fetch()), or just merely linking to something (<a>), but instead enable the seamless embedding of functionality that is useful and composable and secure.",
        textFragment:
          "https://aifoc.us/embedding/#:~:text=seamless%20embedding%20of%20functionality",
      },
    ],
  },
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderArticleHtml(article: OriginArticle): string {
  const paragraphHtml = article.paragraphs
    .map(
      (p) =>
        `    <p data-citation-block="${escapeHtml(p.id)}" data-text-fragment="${escapeHtml(p.textFragment)}">${escapeHtml(p.text)}</p>`,
    )
    .join("\n");

  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    `  <title>${escapeHtml(article.title)}</title>`,
    `  <link rel="canonical" href="${escapeHtml(article.publisher)}">`,
    "</head>",
    "<body>",
    `  <article data-article-id="${escapeHtml(article.id)}" data-publisher="${escapeHtml(article.publisher)}">`,
    "    <header>",
    `      <h1>${escapeHtml(article.title)}</h1>`,
    `      <time datetime="${escapeHtml(article.publishedAt)}">${escapeHtml(article.publishedAt)}</time>`,
    "    </header>",
    paragraphHtml,
    "    <footer>",
    `      <a href="${escapeHtml(article.publisher)}" rel="noopener noreferrer">Origin source</a>`,
    "    </footer>",
    "  </article>",
    "</body>",
    "</html>",
  ].join("\n");
}

/**
 * Durable Object storing a persistent Ed25519 signing keypair in SQLite storage.
 * All Worker isolates sign responses and serve /.well-known/http-message-signatures-directory
 * from this single persistent keypair so keys never drift across isolates.
 */
export class SigningKeyStore implements DurableObject {
  private readonly ctx: DurableObjectState;
  private cached: SigningKeyMaterial | null = null;
  private initPromise: Promise<SigningKeyMaterial> | null = null;

  constructor(ctx: DurableObjectState, _env: Env) {
    this.ctx = ctx;
  }

  private ensureSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS signing_keys (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        kid TEXT NOT NULL,
        private_jwk TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);
  }

  private async ensureKeypair(): Promise<SigningKeyMaterial> {
    if (this.cached) return this.cached;
    if (!this.initPromise) {
      this.initPromise = this.loadOrCreateKeypair();
    }
    try {
      const material = await this.initPromise;
      this.cached = material;
      return material;
    } catch (err) {
      this.initPromise = null;
      throw err;
    }
  }

  private async loadOrCreateKeypair(): Promise<SigningKeyMaterial> {
    this.ensureSchema();
    const existing = this.ctx.storage.sql
      .exec<StoredKeyRow>("SELECT kid, private_jwk, public_jwk, created_at FROM signing_keys WHERE id = 1")
      .toArray();

    if (existing.length > 0) {
      const row = existing[0];
      const privateJwk = JSON.parse(row.private_jwk) as JsonWebKey;
      const publicKeyJwk = JSON.parse(row.public_jwk) as JsonWebKey;
      const privateKey = await crypto.subtle.importKey(
        "jwk",
        privateJwk,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      return { kid: row.kid, privateKey, publicKeyJwk };
    }

    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rawPrivateJwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;
    const rawPublicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    const kid = await computeJwkThumbprint(rawPublicJwk);
    const publicKeyJwk: DirectoryJwk = {
      kty: "OKP",
      crv: "Ed25519",
      x: rawPublicJwk.x,
      kid,
      alg: "EdDSA",
      use: "sig",
    };

    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO signing_keys (id, kid, private_jwk, public_jwk, created_at)
       VALUES (1, ?, ?, ?, ?)`,
      kid,
      JSON.stringify(rawPrivateJwk),
      JSON.stringify(publicKeyJwk),
      now,
    );

    const persisted = this.ctx.storage.sql
      .exec<StoredKeyRow>("SELECT kid, private_jwk, public_jwk, created_at FROM signing_keys WHERE id = 1")
      .toArray()[0];
    const finalPrivateJwk = JSON.parse(persisted.private_jwk) as JsonWebKey;
    const finalPublicJwk = JSON.parse(persisted.public_jwk) as JsonWebKey;
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      finalPrivateJwk,
      { name: "Ed25519" },
      false,
      ["sign"],
    );
    return { kid: persisted.kid, privateKey, publicKeyJwk: finalPublicJwk };
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/public-jwk") {
      const material = await this.ensureKeypair();
      return Response.json({
        kid: material.kid,
        publicKeyJwk: material.publicKeyJwk,
      });
    }

    if (request.method === "POST" && url.pathname === "/sign") {
      const payload = (await request.json()) as { signatureBase?: unknown };
      if (typeof payload?.signatureBase !== "string" || payload.signatureBase.length === 0) {
        return Response.json({ error: "signatureBase string is required" }, { status: 400 });
      }
      const material = await this.ensureKeypair();
      const sigBuf = await crypto.subtle.sign(
        { name: "Ed25519" },
        material.privateKey,
        new TextEncoder().encode(payload.signatureBase),
      );
      return Response.json({
        kid: material.kid,
        publicKeyJwk: material.publicKeyJwk,
        signatureB64: bytesToBase64(new Uint8Array(sigBuf)),
      });
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }
}

function getKeyStoreStub(env: Env): DurableObjectStub {
  const id = env.SIGNING_KEY_STORE.idFromName(SINGLETON_KEY_DO_NAME);
  return env.SIGNING_KEY_STORE.get(id);
}

async function fetchPublicKeyFromStore(
  env: Env,
): Promise<{ kid: string; publicKeyJwk: JsonWebKey }> {
  const stub = getKeyStoreStub(env);
  const res = await stub.fetch("https://signing-key-store.internal/public-jwk");
  if (!res.ok) {
    throw new Error(`SigningKeyStore /public-jwk failed with HTTP ${res.status}`);
  }
  return (await res.json()) as { kid: string; publicKeyJwk: JsonWebKey };
}

async function signWithKeyStore(
  env: Env,
  params: {
    method: string;
    path: string;
    status?: number;
    bodyText: string;
    extraHeaders?: Array<[string, string]>;
    tag?: string;
  },
) {
  const stub = getKeyStoreStub(env);
  const { kid, publicKeyJwk } = await fetchPublicKeyFromStore(env);
  const signed = await signResponseMessage({
    signer: async (signatureBase: string) => {
      const res = await stub.fetch("https://signing-key-store.internal/sign", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ signatureBase }),
      });
      if (!res.ok) {
        throw new Error(`SigningKeyStore /sign failed with HTTP ${res.status}`);
      }
      const data = (await res.json()) as { signatureB64: string };
      return base64ToBytes(data.signatureB64);
    },
    keyId: kid,
    method: params.method,
    path: params.path,
    status: params.status ?? 200,
    bodyText: params.bodyText,
    created: Math.floor(Date.now() / 1000),
    extraHeaders: params.extraHeaders ?? [],
    alg: "ed25519",
    tag: params.tag,
  });
  return { kid, publicKeyJwk, signed };
}

function applySecurityHeaders(headers: Headers): void {
  headers.set("Content-Security-Policy", APP_CSP);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.delete("X-Frame-Options");
}

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "Access-Control-Expose-Headers":
      "Content-Digest, Signature-Input, Signature, X-Block-Digests, X-Key-Directory",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store",
    ...extra,
  };
}

/** Paths that serve the VeriQuote real-world app shell (public/app/index.html). */
const APP_SHELL_PATHS = new Set(["/app", "/app/", "/app/index.html"]);

/**
 * Fetches an asset, following same-origin asset redirects internally (e.g. trailing-slash
 * normalisation) so /app and /app/ both answer 200 instead of 30x.
 */
async function fetchAssetFollowingRedirects(env: Env, url: string, method: string): Promise<Response> {
  let target = url;
  for (let hop = 0; hop < 3; hop += 1) {
    const res = await env.ASSETS.fetch(new Request(target, { method, redirect: "manual" }));
    const location = res.headers.get("Location");
    if (res.status >= 300 && res.status < 400 && location) {
      const next = new URL(location, target);
      if (next.origin !== new URL(url).origin) return res;
      target = next.toString();
      continue;
    }
    return res;
  }
  return env.ASSETS.fetch(new Request(target, { method }));
}

async function serveStaticAsset(request: Request, env: Env, pathname: string): Promise<Response> {
  let assetResponse: Response;
  if (pathname === "/") {
    assetResponse = await env.ASSETS.fetch(
      new Request(new URL("/index.html", request.url).toString(), { method: request.method }),
    );
  } else if (APP_SHELL_PATHS.has(pathname)) {
    assetResponse = await fetchAssetFollowingRedirects(
      env,
      new URL("/app/index.html", request.url).toString(),
      request.method,
    );
  } else {
    assetResponse = await env.ASSETS.fetch(request);
  }
  const headers = new Headers(assetResponse.headers);
  if (
    NO_CACHE_STATIC_PATHS.has(pathname) ||
    pathname.startsWith("/lib/") ||
    pathname === "/app" ||
    pathname.startsWith("/app/")
  ) {
    headers.set("Cache-Control", "no-cache");
  }
  applySecurityHeaders(headers);
  return new Response(request.method === "HEAD" ? null : assetResponse.body, {
    status: assetResponse.status,
    headers,
  });
}

async function buildSignedHtmlResponse(
  env: Env,
  method: string,
  path: string,
  htmlBody: string,
  blockDigests: string,
): Promise<Response> {
  const { signed } = await signWithKeyStore(env, {
    method,
    path,
    status: 200,
    bodyText: htmlBody,
    extraHeaders: [["x-block-digests", blockDigests]],
  });

  const headers = new Headers(
    corsHeaders({
      "Content-Type": "text/html; charset=utf-8",
      "Content-Digest": signed.contentDigest,
      "X-Block-Digests": blockDigests,
      "Signature-Input": signed.signatureInput,
      Signature: signed.signature,
      "X-Key-Directory": "/.well-known/http-message-signatures-directory",
    }),
  );
  applySecurityHeaders(headers);

  return new Response(method === "HEAD" ? null : htmlBody, {
    status: 200,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (
      request.method === "OPTIONS" &&
      (pathname.startsWith("/api/") ||
        pathname.startsWith("/articles/") ||
        pathname.startsWith("/.well-known/"))
    ) {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (pathname === "/.well-known/http-message-signatures-directory") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        const headers = new Headers(
          corsHeaders({ "Content-Type": "application/json; charset=utf-8", Allow: "GET, HEAD" }),
        );
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "GET or HEAD required" }), {
          status: 405,
          headers,
        });
      }
      const { publicKeyJwk } = await fetchPublicKeyFromStore(env);
      const directoryBody = JSON.stringify({ keys: [publicKeyJwk] }, null, 2);
      const { signed } = await signWithKeyStore(env, {
        method: request.method,
        path: pathname,
        status: 200,
        bodyText: directoryBody,
        tag: "http-message-signatures-directory",
      });
      const headers = new Headers(
        corsHeaders({
          "Content-Type": "application/http-message-signatures-directory+json; charset=utf-8",
          "Content-Digest": signed.contentDigest,
          "Signature-Input": signed.signatureInput,
          Signature: signed.signature,
        }),
      );
      applySecurityHeaders(headers);
      return new Response(request.method === "HEAD" ? null : directoryBody, {
        status: 200,
        headers,
      });
    }

    if (pathname.startsWith("/api/articles/") || pathname.startsWith("/articles/")) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        const headers = new Headers(
          corsHeaders({ "Content-Type": "application/json; charset=utf-8", Allow: "GET, HEAD" }),
        );
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "GET or HEAD required" }), {
          status: 405,
          headers,
        });
      }
      const prefix = pathname.startsWith("/api/articles/") ? "/api/articles/" : "/articles/";
      const id = pathname.slice(prefix.length).split("/")[0] || "";
      const article = ARTICLES[id];
      if (!article) {
        const headers = new Headers(corsHeaders({ "Content-Type": "application/json; charset=utf-8" }));
        applySecurityHeaders(headers);
        return new Response(JSON.stringify({ error: "Unknown article id" }), {
          status: 404,
          headers,
        });
      }
      const htmlBody = renderArticleHtml(article);
      const blockDigests = await computeCanonicalBlockDigests(article.paragraphs);
      return buildSignedHtmlResponse(env, request.method, pathname, htmlBody, blockDigests);
    }

    if (pathname === "/api/sign-custom") {
      if (request.method !== "POST") {
        const headers = new Headers(
          corsHeaders({ "Content-Type": "application/json; charset=utf-8", Allow: "POST" }),
        );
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
      const cleanClaim = String(claim).trim().slice(0, 1200) || "Signed custom HTML block.";
      const customArticle: OriginArticle = {
        id: "custom-claim",
        title: "Custom Signed Excerpt",
        publisher: url.origin + "/api/sign-custom",
        publishedAt: new Date().toISOString(),
        paragraphs: [
          {
            id: "c1",
            text: cleanClaim,
            textFragment: `${url.origin}/#:~:text=${encodeURIComponent(cleanClaim.slice(0, 48))}`,
          },
        ],
      };
      const htmlBody = renderArticleHtml(customArticle);
      const blockDigests = await computeCanonicalBlockDigests(customArticle.paragraphs);
      return buildSignedHtmlResponse(env, "POST", pathname, htmlBody, blockDigests);
    }

    return serveStaticAsset(request, env, pathname);
  },
};
