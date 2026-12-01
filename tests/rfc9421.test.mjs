import test from "node:test";
import assert from "node:assert/strict";
import { computeContentDigest, signMessage, verifyMessage } from "../src/rfc9421.ts";

test("RFC 9530 Content-Digest matches sha-256=:base64: format", async () => {
  const digest = await computeContentDigest('{"hello":"world"}');
  assert.match(digest, /^sha-256=:[A-Za-z0-9+/=]+:$/);
});

test("RFC 9421 signMessage + verifyMessage succeeds for authentic body and rejects 1-byte body tamper", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const body = JSON.stringify({ id: "hypermedia", claim: "Origin bytes verified" });

  const signed = await signMessage(pair.privateKey, "test-kid", "GET", "/api/articles/hypermedia", body, 1796136000);
  assert.match(signed.signatureBase, /^"@method": GET\n"@path": \/api\/articles\/hypermedia\n"content-digest": sha-256=:/);

  const ok = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    body,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.digestMatches, true);
  assert.equal(ok.signatureMatches, true);

  const tampered = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/hypermedia",
    body.replace("Origin bytes", "Origin magic"),
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
  );
  assert.equal(tampered.valid, false);
  assert.equal(tampered.digestMatches, false);

  const wrongPath = await verifyMessage(
    pubJwk,
    "GET",
    "/api/articles/other",
    body,
    signed.contentDigest,
    signed.signatureInput,
    signed.signature,
  );
  assert.equal(wrongPath.valid, false);
  assert.equal(wrongPath.digestMatches, true);
  assert.equal(wrongPath.signatureMatches, false);
});
