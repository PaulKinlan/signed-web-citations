import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";
import { base64ToBytes, bytesToBase64, computeJwkThumbprint } from "../public/lib/verifier.js";
import {
  CITATIONS,
  VERDICT_BADGES,
  applyCdnWrapper,
  applyRogueEdit,
  citationVerdict,
  verifyCitation,
} from "../public/app/veriquote-core.js";
import { createMockEnv } from "./mock-env.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

async function loadSignedOrigin() {
  const { mockEnv } = createMockEnv();
  const dirRes = await worker.fetch(
    new Request("https://example.workers.dev/.well-known/http-message-signatures-directory"),
    mockEnv,
  );
  const directoryJwk = (await dirRes.json()).keys[0];
  /** @type {Map<string, { body: string, status: number, headers: { contentDigest: string, signatureInput: string, signature: string, blockDigests: string } }>} */
  const responses = new Map();
  for (const spec of CITATIONS) {
    const res = await worker.fetch(new Request(`https://example.workers.dev/api/articles/${spec.articleId}`), mockEnv);
    responses.set(spec.articleId, {
      body: await res.text(),
      status: res.status,
      headers: {
        contentDigest: res.headers.get("Content-Digest") || "",
        signatureInput: res.headers.get("Signature-Input") || "",
        signature: res.headers.get("Signature") || "",
        blockDigests: res.headers.get("X-Block-Digests") || "",
      },
    });
  }
  return { mockEnv, directoryJwk, responses };
}

test("VeriQuote: all 3 citations verify from origin with no simulation", async () => {
  const { directoryJwk, responses } = await loadSignedOrigin();
  for (const spec of CITATIONS) {
    const origin = responses.get(spec.articleId);
    assert.ok(origin);
    const r = await verifyCitation({ spec, simulate: false, originalBody: origin.body, headers: origin.headers, status: origin.status, directoryJwk });
    assert.equal(r.verdict, "verified", `[${spec.n}]`);
    assert.equal(r.signatureMatches, true);
    assert.equal(r.digestMatches, true);
    assert.ok(r.textFragment && r.textFragment.includes("#:~:text="), `[${spec.n}] has a text fragment`);
    assert.ok(r.quoteText.length > 20);
  }
  assert.equal(VERDICT_BADGES.verified.label, "Verified from Origin ✓");
});

test("VeriQuote: rogue aggregator edit flips [2] to Quote Altered with a word diff", async () => {
  const { directoryJwk, responses } = await loadSignedOrigin();
  const spec = CITATIONS[1];
  assert.equal(spec.simulation, "rogue-edit");
  const origin = responses.get(spec.articleId);
  assert.ok(origin);
  const r = await verifyCitation({ spec, simulate: true, originalBody: origin.body, headers: origin.headers, status: origin.status, directoryJwk });
  assert.equal(r.verdict, "altered");
  assert.equal(r.signatureMatches, true, "headers still verify; the body changed");
  assert.equal(r.digestMatches, false);
  assert.equal(r.blockMatches, false);
  assert.ok(r.diff.some((op) => op.type === "removed" && op.text === "fundamentally"));
  assert.ok(r.diff.some((op) => op.type === "added" && op.text === "barely"));
  assert.match(VERDICT_BADGES.altered.label, /^Quote Altered ✕ — View Word Diff$/);
});

test("VeriQuote: CDN ad wrapper keeps [3] as Quote Intact (CDN Wrapped)", async () => {
  const { directoryJwk, responses } = await loadSignedOrigin();
  const spec = CITATIONS[2];
  assert.equal(spec.simulation, "cdn-wrapper");
  const origin = responses.get(spec.articleId);
  assert.ok(origin);
  const wrapped = applyCdnWrapper(origin.body);
  assert.ok(wrapped.includes("cdn-ad-banner") && wrapped.includes("cdn-analytics.js"));
  const r = await verifyCitation({ spec, simulate: true, originalBody: origin.body, headers: origin.headers, status: origin.status, directoryJwk });
  assert.equal(r.verdict, "intact-wrapped");
  assert.equal(r.digestMatches, false);
  assert.equal(r.blockMatches, true);
  assert.equal(VERDICT_BADGES["intact-wrapped"].label, "Quote Intact (CDN Wrapped)");
});

test("VeriQuote: rogue key and corrupted signature are rejected", async () => {
  const { directoryJwk, responses } = await loadSignedOrigin();
  const spec = CITATIONS[0];
  const origin = responses.get(spec.articleId);
  assert.ok(origin);

  const rogue = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));
  const rogueJwk = /** @type {JsonWebKey} */ (await crypto.subtle.exportKey("jwk", rogue.publicKey));
  const rogueKid = await computeJwkThumbprint(rogueJwk);
  const rejectedKey = await verifyCitation({
    spec,
    simulate: false,
    originalBody: origin.body,
    headers: origin.headers,
    status: origin.status,
    directoryJwk: { ...rogueJwk, kid: rogueKid },
  });
  assert.equal(rejectedKey.verdict, "rejected-key");

  const sig = base64ToBytes(origin.headers.signature.match(/^sig1=:(.+):$/)?.[1] || "");
  sig[0] ^= 0xff;
  const rejectedSig = await verifyCitation({
    spec,
    simulate: false,
    originalBody: origin.body,
    headers: { ...origin.headers, signature: `sig1=:${bytesToBase64(sig)}:` },
    status: origin.status,
    directoryJwk,
  });
  assert.equal(rejectedSig.verdict, "rejected-signature");

  assert.equal(citationVerdict({ trustAnchorOk: true, signatureMatches: true, digestMatches: false, blockMatches: false }), "altered");
  assert.equal(applyRogueEdit("<p data-citation-block=\"p9\">nothing</p>", "p1"), "<p data-citation-block=\"p9\">nothing</p>");
});

test("Worker serves /app, /app/ and app assets with 200, strict CSP and no-cache", async () => {
  const { mockEnv } = await loadSignedOrigin();
  for (const p of ["/app", "/app/", "/app/index.html", "/app/veriquote.css", "/app/veriquote.js", "/app/veriquote-core.js"]) {
    const res = await worker.fetch(new Request(`https://example.workers.dev${p}`), mockEnv);
    assert.equal(res.status, 200, `Expected 200 for ${p}`);
    assert.equal(res.headers.get("Cache-Control"), "no-cache", `Expected no-cache on ${p}`);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.ok(csp.includes("script-src 'self'"), `Expected strict CSP on ${p}`);
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(res.headers.get("X-Frame-Options"), null);
  }
  const shell = await worker.fetch(new Request("https://example.workers.dev/app"), mockEnv);
  assert.match(await shell.text(), /VeriQuote/);

  const wrangler = fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8");
  assert.ok(wrangler.includes('"/app",') && wrangler.includes('"/app/*"'), "run_worker_first covers /app and /app/*");
});

test("VeriQuote markup and code hygiene", () => {
  const html = fs.readFileSync(path.join(root, "public/app/index.html"), "utf8");
  const css = fs.readFileSync(path.join(root, "public/app/veriquote.css"), "utf8");
  const explainer = fs.readFileSync(path.join(root, "public/index.html"), "utf8");

  assert.ok(html.includes("Why do hypermedia links outlast opaque app APIs?"));
  assert.ok(html.includes('id="toggle-rogue"') && html.includes("Simulate Rogue Aggregator Edit"));
  assert.ok(html.includes('id="toggle-cdn"') && html.includes("Simulate CDN Ad Wrapper"));
  assert.ok(html.includes('href="/">&larr; Protocol Explainer &amp; Flow Chart (/)'));
  for (const n of [1, 2, 3]) assert.ok(html.includes(`href="#cite-${n}"`), `inline marker [${n}]`);
  assert.ok(explainer.includes("Open Real-World App: VeriQuote (/app)"), "CTA on /");

  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "no on* handlers");
  assert.equal(/\sstyle\s*=/i.test(html), false, "no inline style");
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    assert.ok(/\bsrc\s*=/.test(m[1]));
    assert.equal(m[2].trim(), "");
  }
  for (const [tag] of html.matchAll(/<a\b[^>]*\btarget="_blank"[^>]*>/gi)) {
    assert.ok(/\brel="[^"]*noopener[^"]*noreferrer[^"]*"/i.test(tag), tag);
  }

  assert.ok(css.includes("color-scheme: light dark"));
  assert.equal(/overflow-wrap:\s*anywhere/.test(css), false);
  assert.equal(/word-break:\s*break-all/.test(css), false);

  const sinkRe =
    /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write|eval)\b|\bnew\s+Function\b|\bsrcdoc\b/;
  const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
  for (const rel of ["public/app/veriquote.js", "public/app/veriquote-core.js", "public/app/index.html"]) {
    const src = fs.readFileSync(path.join(root, rel), "utf8");
    if (rel.endsWith(".js")) assert.equal(sinkRe.test(src), false, `${rel} has an unsafe sink`);
    assert.equal(banned.test(src), false, `${rel} has banned wording`);
  }
});
