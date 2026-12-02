import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { detectLanguage, tokenizeCode } from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter & static HTML hygiene", () => {
  it("tokenizes JS snippets losslessly with expected token classes", () => {
    const sample = [
      "// Browser WebCrypto verifier",
      "const digest = await computeContentDigest(rawBody);",
      "const ok = a < b && count === 2;",
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"));
    assert.ok(types.has("kw"));
    assert.ok(types.has("fn"));
    assert.ok(types.has("num"));
  });

  it("tokenizes Ed25519 JWK JSON losslessly", () => {
    const sample = JSON.stringify(
      { kty: "OKP", crv: "Ed25519", kid: "thumbprint-1", alg: "EdDSA", use: "sig" },
      null,
      2,
    );
    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"kty"'));
    assert.ok(tokens.some((t) => t.type === "str" && t.value === '"Ed25519"'));
  });

  it("tokenizes RFC 9421 ;req HTTP headers and @signature-base losslessly", () => {
    const sample = [
      "GET /api/articles/hypermedia HTTP/2 200",
      "Content-Digest: sha-256=:YWJjZGVm:",
      'Signature-Input: sig1=("@status" "@method";req "@path";req "content-digest");created=1796136000;keyid="thumbprint-1";alg="ed25519"',
      "Signature: sig1=:MTIzNDU2:",
      '"@status": 200',
      '"@method";req: GET',
      '"@path";req: /api/articles/hypermedia',
      '"@signature-params": ("@status" "@method";req "@path";req "content-digest");created=1796136000',
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "Content-Digest"));
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === '"@method";req'));
    assert.ok(tokens.some((t) => t.type === "str" && t.value === "sha-256=:YWJjZGVm:"));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === "200"));
  });

  it("keeps client code and HTML free of unsafe sinks, inline scripts, SVG text, and missing rel attributes", () => {
    const files = [
      "public/lib/syntax-highlight.js",
      "public/lib/rfc9421.js",
      "public/lib/verifier.js",
      "public/lib/flow.js",
      "public/app.js",
    ];
    const jsSinkRe =
      /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write|eval)\b|\bnew\s+Function\b|\bsrcdoc\b/;

    for (const rel of files) {
      const src = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(jsSinkRe.test(src), false, `${rel} must not contain unsafe sinks`);
    }

    const htmlSrc = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/\son[a-z]+\s*=/i.test(htmlSrc), false, "index.html must not contain on* handlers");
    const scriptTags = [...htmlSrc.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    for (const match of scriptTags) {
      assert.ok(/\bsrc\s*=/.test(match[1]), "index.html scripts must use external src");
      assert.equal(match[2].trim(), "", "index.html must not contain inline scripts");
    }

    // Zero <text> inside <svg> (responsive @container HTML/CSS diagram only)
    const svgBlocks = [...htmlSrc.matchAll(/<svg\b[\s\S]*?<\/svg>/gi)];
    for (const [svg] of svgBlocks) {
      assert.equal(/<text\b/i.test(svg), false, "SVG diagrams must not contain <text> elements");
    }

    // All target="_blank" anchors must include rel="noopener noreferrer"
    const blankLinks = [...htmlSrc.matchAll(/<a\b[^>]*\btarget="_blank"[^>]*>/gi)];
    for (const [tag] of blankLinks) {
      assert.ok(
        /\brel="[^"]*noopener[^"]*noreferrer[^"]*"/i.test(tag),
        `External link missing rel="noopener noreferrer": ${tag}`,
      );
    }
  });
});
