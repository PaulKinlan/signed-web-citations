import test from "node:test";
import assert from "node:assert/strict";
import {
  base64ToBytes,
  bytesToBase64,
  computeCanonicalBlockDigests,
  computeContentDigest,
  computeJwkThumbprint,
  extractCanonicalBlocks,
  signMessage,
  verifyMessage,
} from "../src/rfc9421.ts";
import worker, { ARTICLES, SigningKeyStore, renderArticleHtml } from "../src/worker.ts";
import {
  diffWords,
  extractKeyIdFromSignatureInput,
  verifyCanonicalBlocks,
  verifySignedResponse,
} from "../public/lib/verifier.js";

/**
 * Minimal in-memory SQLite mock matching Cloudflare Durable Object SqlStorage
 * for SigningKeyStore's signing_keys table.
 */
function createMockSqlStorage() {
  /** @type {Map<number, { id: number, kid: string, private_jwk: string, public_jwk: string, created_at: number }>} */
  const rows = new Map();
  return {
    rows,
    exec(query, ...params) {
      const normalized = String(query).trim().toUpperCase();
      if (normalized.startsWith("CREATE TABLE")) {
        return { toArray: () => [] };
      }
      if (normalized.startsWith("SELECT")) {
        const row = rows.get(1);
        return { toArray: () => (row ? [{ ...row }] : []) };
      }
      if (normalized.startsWith("INSERT")) {
        if (!rows.has(1)) {
          rows.set(1, {
            id: 1,
            kid: String(params[0]),
            private_jwk: String(params[1]),
            public_jwk: String(params[2]),
            created_at: Number(params[3]),
          });
        }
        return { toArray: () => [] };
      }
      throw new Error(`Unsupported mock SQL query: ${query}`);
    },
  };
}

function createMockEnv(sharedSql = createMockSqlStorage()) {
  const storeInstance = new SigningKeyStore(
    /** @type {any} */ ({
      storage: { sql: sharedSql },
    }),
    /** @type {any} */ ({}),
  );

  const mockEnv = {
    SIGNING_KEY_STORE: {
      idFromName(name) {
        return { toString: () => name, name };
      },
      get() {
        return {
          fetch(input, init) {
            const req = input instanceof Request ? input : new Request(input, init);
            return storeInstance.fetch(req);
          },
        };
      },
    },
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/index.html") {
          return new Response("<!doctype html><html></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        if (u.pathname === "/styles.css") {
          return new Response("body{}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (
          u.pathname === "/app.js" ||
          u.pathname === "/lib/rfc9421.js" ||
          u.pathname === "/lib/verifier.js" ||
          u.pathname === "/lib/flow.js" ||
          u.pathname === "/lib/syntax-highlight.js"
        ) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not found", { status: 404 });
      },
    },
  };

  return { mockEnv, sharedSql };
}

test("RFC 9530 Content-Digest matches sha-256=:base64: format", async () => {
  const digest = await computeContentDigest("<p>hello world</p>");
  assert.match(digest, /^sha-256=:[A-Za-z0-9+/=]+:$/);
});

test("RFC 9421 Ed25519 signMessage + verifyMessage uses ;req qualifiers, verifies HTML DOM blocks, and rejects all 3 attacks", async () => {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const kid = await computeJwkThumbprint(pubJwk);
  const htmlBody = renderArticleHtml(ARTICLES.hypermedia);
  const blockDigests = await computeCanonicalBlockDigests(ARTICLES.hypermedia.paragraphs);

  const signed = await signMessage(
    pair.privateKey,
    kid,
    "GET",
    "/api/articles/hypermedia",
    htmlBody,
    1796136000,
    [["x-block-digests", blockDigests]],
  );

  // Verify RFC 9421 §2.2 / §2.4 response syntax with "@status", "@method";req, "@path";req
  assert.match(
    signed.signatureBase,
    /^"@status": 200\n"@method";req: GET\n"@path";req: \/api\/articles\/hypermedia\n"content-digest": sha-256=:.*\n"x-block-digests": p1=:/,
  );
  assert.match(signed.signatureInput, /alg="ed25519"/);

  // 1. Authentic verification passes both SHA-256 and Ed25519
  const ok = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    htmlBody,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
    { "x-block-digests": blockDigests },
    200,
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.digestMatches, true);
  assert.equal(ok.signatureMatches, true);

  // 2. Tamper 1 word inside p1 prose fails SHA-256 Content-Digest and canonical DOM block digest
  const tamperedHtml = htmlBody.replace("fundamentally", "superficially");
  const tampered = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    tamperedHtml,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
    { "x-block-digests": blockDigests },
    200,
  );
  assert.equal(tampered.valid, false);
  assert.equal(tampered.digestMatches, false);

  const tamperedBlocks = await verifyCanonicalBlocks(tamperedHtml, blockDigests);
  assert.equal(tamperedBlocks.allMatch, false);
  assert.equal(tamperedBlocks.blocks[0].matches, false);
  assert.equal(tamperedBlocks.blocks[1].matches, true);

  // 3. Real HTML CDN wrapper + script injection + whitespace minification breaks Content-Digest while DOM blocks survive
  const cdnHtml = htmlBody
    .replace("<body>", '<body><aside class="cdn-ad-banner">Edge Ad</aside>')
    .replace("</body>", '<script src="/cdn-analytics.js"></script></body>')
    .replace(/>\s+</g, "><")
    .trim();
  const cdnReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    status: 200,
    rawBodyText: cdnHtml,
    contentDigestHeader: signed.contentDigest,
    signatureInputHeader: signed.signatureInput,
    signatureHeader: signed.signature,
    extraHeaders: { "x-block-digests": blockDigests },
  });
  assert.equal(cdnReport.valid, false);
  assert.equal(cdnReport.digestMatches, false);
  assert.equal(cdnReport.signatureMatches, true);

  const cdnBlocks = await verifyCanonicalBlocks(cdnHtml, blockDigests);
  assert.equal(cdnBlocks.allMatch, true);
  assert.equal(cdnBlocks.blocks.length, 2);

  // 4. Attack: Rogue Key -> digestMatches === true, crypto.subtle.verify() === false
  const roguePair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const roguePubJwk = await crypto.subtle.exportKey("jwk", roguePair.publicKey);
  const rogueReport = await verifySignedResponse({
    publicKeyJwk: roguePubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    status: 200,
    rawBodyText: htmlBody,
    contentDigestHeader: signed.contentDigest,
    signatureInputHeader: signed.signatureInput,
    signatureHeader: signed.signature,
    extraHeaders: { "x-block-digests": blockDigests },
  });
  assert.equal(rogueReport.valid, false);
  assert.equal(rogueReport.digestMatches, true);
  assert.equal(rogueReport.signatureMatches, false);

  // 5. Attack: Bad Signature (1-byte flip) -> digestMatches === true, crypto.subtle.verify() === false
  const sigMatch = signed.signature.match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  assert.ok(sigMatch);
  const corruptedBytes = base64ToBytes(sigMatch[1]);
  corruptedBytes[0] ^= 0xff;
  const badSigHeader = `sig1=:${bytesToBase64(corruptedBytes)}:`;
  const badSigReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    status: 200,
    rawBodyText: htmlBody,
    contentDigestHeader: signed.contentDigest,
    signatureInputHeader: signed.signatureInput,
    signatureHeader: badSigHeader,
    extraHeaders: { "x-block-digests": blockDigests },
  });
  assert.equal(badSigReport.valid, false);
  assert.equal(badSigReport.digestMatches, true);
  assert.equal(badSigReport.signatureMatches, false);

  // 6. Attack: Wrong Path (@path;req replay) -> digestMatches === true, crypto.subtle.verify() === false
  const wrongPathReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/replayed-other",
    status: 200,
    rawBodyText: htmlBody,
    contentDigestHeader: signed.contentDigest,
    signatureInputHeader: signed.signatureInput,
    signatureHeader: signed.signature,
    extraHeaders: { "x-block-digests": blockDigests },
  });
  assert.equal(wrongPathReport.valid, false);
  assert.equal(wrongPathReport.digestMatches, true);
  assert.equal(wrongPathReport.signatureMatches, false);
});

test("diffWords isolates single-word insertions/replacements via LCS", () => {
  const ops = diffWords("one two three four", "one inserted two three four");
  const added = ops.filter((o) => o.type === "added");
  const removed = ops.filter((o) => o.type === "removed");
  assert.deepEqual(added, [{ type: "added", text: "inserted" }]);
  assert.deepEqual(removed, []);
});

test("SigningKeyStore DO persists Ed25519 key across isolate reloads and removes X-Signature-Key-Jwk", async () => {
  const sharedSql = createMockSqlStorage();
  const { mockEnv: isolateA } = createMockEnv(sharedSql);
  const { mockEnv: isolateB } = createMockEnv(sharedSql);

  // Isolate A serves the signed HTML article
  const articleRes = await worker.fetch(
    new Request("https://example.workers.dev/api/articles/hypermedia"),
    isolateA,
  );
  assert.equal(articleRes.status, 200);
  assert.match(articleRes.headers.get("Content-Type") ?? "", /^text\/html/);
  assert.equal(
    articleRes.headers.get("X-Signature-Key-Jwk"),
    null,
    "Insecure X-Signature-Key-Jwk header must not be emitted",
  );
  assert.equal(
    (articleRes.headers.get("Access-Control-Expose-Headers") ?? "").includes("X-Signature-Key-Jwk"),
    false,
    "CORS expose list must not advertise X-Signature-Key-Jwk",
  );

  // Isolate B (independent DO instance reading the same SQLite storage) serves /.well-known directory
  const dirRes = await worker.fetch(
    new Request("https://example.workers.dev/.well-known/http-message-signatures-directory"),
    isolateB,
  );
  assert.equal(dirRes.status, 200);
  assert.match(dirRes.headers.get("Signature-Input") ?? "", /tag="http-message-signatures-directory"/);

  const dirText = await dirRes.text();
  const dirJson = JSON.parse(dirText);
  const sigInput = articleRes.headers.get("Signature-Input") ?? "";
  const kid = extractKeyIdFromSignatureInput(sigInput);
  const pubJwk = dirJson.keys.find((k) => k.kid === kid);
  assert.ok(pubJwk, "Directory from Isolate B must match kid signed by Isolate A");
  assert.equal(pubJwk.kty, "OKP");
  assert.equal(pubJwk.crv, "Ed25519");
  assert.equal(pubJwk.kid, await computeJwkThumbprint(pubJwk));

  // Verify the directory's own signature
  const dirReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/.well-known/http-message-signatures-directory",
    status: 200,
    rawBodyText: dirText,
    contentDigestHeader: dirRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: dirRes.headers.get("Signature-Input") ?? "",
    signatureHeader: dirRes.headers.get("Signature") ?? "",
  });
  assert.equal(dirReport.valid, true);

  // Verify Isolate A's HTML article using Isolate B's directory JWK
  const htmlBody = await articleRes.text();
  const extracted = extractCanonicalBlocks(htmlBody);
  assert.equal(extracted.format, "html");
  assert.equal(extracted.blocks.length, 2);

  const report = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    status: 200,
    rawBodyText: htmlBody,
    contentDigestHeader: articleRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: sigInput,
    signatureHeader: articleRes.headers.get("Signature") ?? "",
    extraHeaders: { "x-block-digests": articleRes.headers.get("X-Block-Digests") ?? "" },
  });
  assert.equal(report.valid, true);
  assert.equal(report.signatureMatches, true);

  // Also verify /articles/:id HTML alias route
  const aliasRes = await worker.fetch(
    new Request("https://example.workers.dev/articles/a-link-is-all-you-need"),
    isolateB,
  );
  assert.equal(aliasRes.status, 200);
  const aliasBody = await aliasRes.text();
  const aliasReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/articles/a-link-is-all-you-need",
    status: 200,
    rawBodyText: aliasBody,
    contentDigestHeader: aliasRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: aliasRes.headers.get("Signature-Input") ?? "",
    signatureHeader: aliasRes.headers.get("Signature") ?? "",
    extraHeaders: { "x-block-digests": aliasRes.headers.get("X-Block-Digests") ?? "" },
  });
  assert.equal(aliasReport.valid, true);
});

test("Worker handles custom HTML signing, 404/405/413 errors, and static CSP/no-cache headers", async () => {
  const { mockEnv } = createMockEnv();

  for (const assetPath of [
    "/",
    "/index.html",
    "/styles.css",
    "/app.js",
    "/lib/rfc9421.js",
    "/lib/verifier.js",
    "/lib/flow.js",
    "/lib/syntax-highlight.js",
  ]) {
    const res = await worker.fetch(new Request(`https://example.workers.dev${assetPath}`), mockEnv);
    assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
    assert.equal(res.headers.get("Cache-Control"), "no-cache", `Expected no-cache on ${assetPath}`);
    assert.equal(res.headers.get("X-Frame-Options"), null, `Expected no X-Frame-Options on ${assetPath}`);
    const csp = res.headers.get("Content-Security-Policy") ?? "";
    assert.ok(
      csp.includes(
        "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
      ),
      `Expected frame-ancestors CSP on ${assetPath}`,
    );
  }

  // 404 unknown article
  const notFound = await worker.fetch(
    new Request("https://example.workers.dev/api/articles/does-not-exist"),
    mockEnv,
  );
  assert.equal(notFound.status, 404);

  // 405 wrong methods
  const wrongMethodSign = await worker.fetch(
    new Request("https://example.workers.dev/api/sign-custom", { method: "GET" }),
    mockEnv,
  );
  assert.equal(wrongMethodSign.status, 405);

  const wrongMethodArticle = await worker.fetch(
    new Request("https://example.workers.dev/api/articles/hypermedia", { method: "POST" }),
    mockEnv,
  );
  assert.equal(wrongMethodArticle.status, 405);

  // 413 oversized payload
  const tooLarge = await worker.fetch(
    new Request("https://example.workers.dev/api/sign-custom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "x".repeat(16385),
    }),
    mockEnv,
  );
  assert.equal(tooLarge.status, 413);

  // Valid custom HTML claim signing
  const dirRes = await worker.fetch(
    new Request("https://example.workers.dev/.well-known/http-message-signatures-directory"),
    mockEnv,
  );
  const { keys } = await dirRes.json();
  const pubJwk = keys[0];

  const customRes = await worker.fetch(
    new Request("https://example.workers.dev/api/sign-custom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claim: "Signed custom HTML excerpt" }),
    }),
    mockEnv,
  );
  assert.equal(customRes.status, 200);
  assert.match(customRes.headers.get("Content-Type") ?? "", /^text\/html/);
  assert.equal(customRes.headers.get("X-Signature-Key-Jwk"), null);
  assert.ok(customRes.headers.get("X-Block-Digests"));

  const customBody = await customRes.text();
  const customReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "POST",
    path: "/api/sign-custom",
    status: 200,
    rawBodyText: customBody,
    contentDigestHeader: customRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: customRes.headers.get("Signature-Input") ?? "",
    signatureHeader: customRes.headers.get("Signature") ?? "",
    extraHeaders: { "x-block-digests": customRes.headers.get("X-Block-Digests") ?? "" },
  });
  assert.equal(customReport.valid, true);
  const customBlocks = await verifyCanonicalBlocks(
    customBody,
    customRes.headers.get("X-Block-Digests") ?? "",
  );
  assert.equal(customBlocks.allMatch, true);
});
