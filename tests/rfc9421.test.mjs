import test from "node:test";
import assert from "node:assert/strict";
import {
  computeCanonicalBlockDigests,
  computeContentDigest,
  signMessage,
  verifyMessage,
} from "../src/rfc9421.ts";
import worker from "../src/worker.ts";
import {
  diffWords,
  extractKeyIdFromSignatureInput,
  verifyCanonicalBlocks,
  verifySignedResponse,
} from "../public/lib/verifier.js";

test("RFC 9530 Content-Digest matches sha-256=:base64: format", async () => {
  const digest = await computeContentDigest('{"hello":"world"}');
  assert.match(digest, /^sha-256=:[A-Za-z0-9+/=]+:$/);
});

test("RFC 9421 signMessage + verifyMessage verifies authentic body, canonical block digests, and rejects tamper", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const doc = {
    id: "hypermedia",
    paragraphs: [
      { id: "p1", text: "Origin bytes verified cleanly." },
      { id: "p2", text: "Canonical blocks survive CDN formatting." },
    ],
  };
  const body = JSON.stringify(doc, null, 2);
  const blockDigests = await computeCanonicalBlockDigests(doc.paragraphs);

  const signed = await signMessage(
    pair.privateKey,
    "test-kid",
    "GET",
    "/api/articles/hypermedia",
    body,
    1796136000,
    [["x-block-digests", blockDigests]],
  );
  assert.match(
    signed.signatureBase,
    /^"@method": GET\n"@path": \/api\/articles\/hypermedia\n"content-digest": sha-256=:.*\n"x-block-digests": p1=:/,
  );

  const ok = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    body,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
    { "x-block-digests": blockDigests },
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.digestMatches, true);
  assert.equal(ok.signatureMatches, true);

  // Confirm signal: 1-word tamper invalidates both whole-body digest and canonical block digest
  const tamperedBody = body.replace("Origin bytes", "Origin magic");
  const tampered = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    tamperedBody,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
    { "x-block-digests": blockDigests },
  );
  assert.equal(tampered.valid, false);
  assert.equal(tampered.digestMatches, false);

  const tamperedBlocks = await verifyCanonicalBlocks(tamperedBody, blockDigests);
  assert.equal(tamperedBlocks.allMatch, false);
  assert.equal(tamperedBlocks.blocks[0].matches, false);
  assert.equal(tamperedBlocks.blocks[1].matches, true);

  // Falsify signal: CDN wrapper + minification breaks whole-body Content-Digest while canonical blocks survive
  const cdnRewritten = JSON.stringify({ ...doc, _cdnWrapper: { slot: "ad-1" } });
  const rewrittenBodyReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    rawBodyText: cdnRewritten,
    contentDigestHeader: signed.contentDigest,
    signatureInputHeader: signed.signatureInput,
    signatureHeader: signed.signature,
    extraHeaders: { "x-block-digests": blockDigests },
  });
  assert.equal(rewrittenBodyReport.valid, false);
  assert.equal(rewrittenBodyReport.digestMatches, false);
  assert.equal(rewrittenBodyReport.signatureMatches, true);

  const rewrittenBlocks = await verifyCanonicalBlocks(cdnRewritten, blockDigests);
  assert.equal(rewrittenBlocks.allMatch, true);

  // Wrong path breaks ECDSA signature even if body digest matches
  const wrongPath = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/other",
    body,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
    { "x-block-digests": blockDigests },
  );
  assert.equal(wrongPath.valid, false);
  assert.equal(wrongPath.digestMatches, true);
  assert.equal(wrongPath.signatureMatches, false);
});

test("diffWords isolates single-word insertions/replacements via LCS", () => {
  const ops = diffWords("one two three four", "one inserted two three four");
  const added = ops.filter((o) => o.type === "added");
  const removed = ops.filter((o) => o.type === "removed");
  assert.deepEqual(added, [{ type: "added", text: "inserted" }]);
  assert.deepEqual(removed, []);
});

test("Worker serves /.well-known directory, signs articles & custom claims, and sets CSP + no-cache headers", async () => {
  const mockEnv = {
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
          u.pathname === "/lib/verifier.js" ||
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

  for (const assetPath of [
    "/",
    "/index.html",
    "/styles.css",
    "/app.js",
    "/lib/verifier.js",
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

  const [articleRes, dirRes] = await Promise.all([
    worker.fetch(new Request("https://example.workers.dev/api/articles/hypermedia"), mockEnv),
    worker.fetch(
      new Request("https://example.workers.dev/.well-known/http-message-signatures-directory"),
      mockEnv,
    ),
  ]);
  assert.equal(articleRes.status, 200);
  assert.equal(dirRes.status, 200);

  const dirJson = await dirRes.json();
  const sigInput = articleRes.headers.get("Signature-Input") ?? "";
  const kid = extractKeyIdFromSignatureInput(sigInput);
  const pubJwk = dirJson.keys.find((k) => k.kid === kid);
  assert.ok(pubJwk, "Expected directory key matching Signature-Input keyid");

  const body = await articleRes.text();
  const report = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "GET",
    path: "/api/articles/hypermedia",
    rawBodyText: body,
    contentDigestHeader: articleRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: sigInput,
    signatureHeader: articleRes.headers.get("Signature") ?? "",
    extraHeaders: { "x-block-digests": articleRes.headers.get("X-Block-Digests") ?? "" },
  });
  assert.equal(report.valid, true);

  const customRes = await worker.fetch(
    new Request("https://example.workers.dev/api/sign-custom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claim: "Signed custom excerpt" }),
    }),
    mockEnv,
  );
  assert.equal(customRes.status, 200);
  assert.ok(customRes.headers.get("X-Block-Digests"));
  const customBody = await customRes.text();
  const customReport = await verifySignedResponse({
    publicKeyJwk: pubJwk,
    method: "POST",
    path: "/api/sign-custom",
    rawBodyText: customBody,
    contentDigestHeader: customRes.headers.get("Content-Digest") ?? "",
    signatureInputHeader: customRes.headers.get("Signature-Input") ?? "",
    signatureHeader: customRes.headers.get("Signature") ?? "",
    extraHeaders: { "x-block-digests": customRes.headers.get("X-Block-Digests") ?? "" },
  });
  assert.equal(customReport.valid, true);
});
