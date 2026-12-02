/**
 * VeriQuote core: pure helpers shared by /app/veriquote.js and node:test.
 * No DOM access at module load, so it can be imported from tests.
 */
import {
  diffWords,
  extractCanonicalBlocks,
  extractKeyIdFromSignatureInput,
  verifyCanonicalBlocks,
  verifySignedResponse,
} from "../lib/verifier.js";

/**
 * @typedef {{
 *   n: number,
 *   articleId: string,
 *   blockId: string,
 *   sourceTitle: string,
 *   sourceUrl: string,
 *   simulation: "rogue-edit" | "cdn-wrapper" | null,
 * }} CitationSpec
 */

/**
 * @typedef {"verified" | "intact-wrapped" | "altered" | "rejected-key" | "rejected-signature"} CitationVerdict
 */

/**
 * @typedef {{
 *   verdict: CitationVerdict,
 *   quoteText: string,
 *   originalText: string,
 *   textFragment: string | null,
 *   signatureKeyId: string | null,
 *   directoryKid: string | null,
 *   signatureMatches: boolean,
 *   digestMatches: boolean,
 *   blockMatches: boolean,
 *   expectedDigest: string,
 *   contentDigest: string,
 *   diff: Array<{ type: "same" | "removed" | "added", text: string }>,
 * }} CitationResult
 */

/** The research brief's three inline citations. */
/** @type {CitationSpec[]} */
export const CITATIONS = [
  {
    n: 1,
    articleId: "a-link-is-all-you-need",
    blockId: "p1",
    sourceTitle: "A Link Is All You Need",
    sourceUrl: "https://aifoc.us/a-link-is-all-you-need/",
    simulation: null,
  },
  {
    n: 2,
    articleId: "hypermedia",
    blockId: "p1",
    sourceTitle: "Hypermedia Was Always the Point",
    sourceUrl: "https://aifoc.us/hypermedia/",
    simulation: "rogue-edit",
  },
  {
    n: 3,
    articleId: "web-islands",
    blockId: "p1",
    sourceTitle: "Embedding Is the Web's Composability Superpower",
    sourceUrl: "https://aifoc.us/embedding/",
    simulation: "cdn-wrapper",
  },
];

/**
 * Simulates an aggregator rewriting one word inside the cited paragraph.
 * @param {string} html
 * @param {string} blockId
 * @returns {string}
 */
export function applyRogueEdit(html, blockId) {
  const re = new RegExp(`(<p\\b[^>]*\\bdata-citation-block="${blockId}"[^>]*>)([\\s\\S]*?)(</p>)`, "i");
  return html.replace(re, (_full, open, inner, close) => {
    const swaps = [
      ["fundamentally", "barely"],
      ["purest", "weakest"],
      ["critical", "minor"],
    ];
    for (const [from, to] of swaps) {
      if (inner.includes(from)) return `${open}${inner.replace(from, to)}${close}`;
    }
    return `${open}${inner.replace(/\b(\w{5,})\b/, "rewritten")}${close}`;
  });
}

/**
 * Simulates a CDN injecting an ad wrapper + analytics script and minifying whitespace.
 * @param {string} html
 * @returns {string}
 */
export function applyCdnWrapper(html) {
  return html
    .replace(
      "<body>",
      '<body><aside class="cdn-ad-banner" data-injected-by="edge-optimizer">Sponsored: upgrade your edge plan</aside>',
    )
    .replace("</body>", '<script src="/cdn-analytics.js" defer></script></body>')
    .replace(/>\s+</g, "><")
    .trim();
}

/**
 * Per-quote verdict: trust anchor, then signature, then whole-body digest, then the cited block.
 * @param {{ trustAnchorOk: boolean, signatureMatches: boolean, digestMatches: boolean, blockMatches: boolean }} checks
 * @returns {CitationVerdict}
 */
export function citationVerdict(checks) {
  if (!checks.trustAnchorOk) return "rejected-key";
  if (!checks.signatureMatches) return "rejected-signature";
  if (checks.digestMatches) return "verified";
  return checks.blockMatches ? "intact-wrapped" : "altered";
}

/**
 * Verifies one cited paragraph from a signed origin response, optionally after a simulated change.
 * @param {{
 *   spec: CitationSpec,
 *   simulate: boolean,
 *   originalBody: string,
 *   headers: { contentDigest: string, signatureInput: string, signature: string, blockDigests: string },
 *   status: number,
 *   directoryJwk: (JsonWebKey & { kid?: string }) | null,
 * }} params
 * @returns {Promise<CitationResult>}
 */
export async function verifyCitation({ spec, simulate, originalBody, headers, status, directoryJwk }) {
  let body = originalBody;
  if (simulate && spec.simulation === "rogue-edit") body = applyRogueEdit(originalBody, spec.blockId);
  if (simulate && spec.simulation === "cdn-wrapper") body = applyCdnWrapper(originalBody);

  const signatureKeyId = extractKeyIdFromSignatureInput(headers.signatureInput);
  const directoryKid = directoryJwk?.kid || null;
  const trustAnchorOk = Boolean(directoryJwk && directoryKid && (!signatureKeyId || signatureKeyId === directoryKid));

  const original = extractCanonicalBlocks(originalBody).blocks.find((b) => b.id === spec.blockId);
  const received = extractCanonicalBlocks(body).blocks.find((b) => b.id === spec.blockId);
  const originalText = original?.text || "";
  const quoteText = received?.text || "";

  let signatureMatches = false;
  let digestMatches = false;
  let expectedDigest = "";
  let blockMatches = false;
  if (directoryJwk) {
    const [report, blockReport] = await Promise.all([
      verifySignedResponse({
        publicKeyJwk: directoryJwk,
        method: "GET",
        path: `/api/articles/${spec.articleId}`,
        status,
        rawBodyText: body,
        contentDigestHeader: headers.contentDigest,
        signatureInputHeader: headers.signatureInput,
        signatureHeader: headers.signature,
        extraHeaders: { "x-block-digests": headers.blockDigests },
      }),
      verifyCanonicalBlocks(body, headers.blockDigests),
    ]);
    signatureMatches = report.signatureMatches;
    digestMatches = report.digestMatches;
    expectedDigest = report.expectedDigest;
    blockMatches = Boolean(blockReport.blocks.find((b) => b.id === spec.blockId)?.matches);
  }

  const verdict = citationVerdict({ trustAnchorOk, signatureMatches, digestMatches, blockMatches });
  return {
    verdict,
    quoteText,
    originalText,
    textFragment: received?.textFragment || original?.textFragment || null,
    signatureKeyId,
    directoryKid,
    signatureMatches,
    digestMatches,
    blockMatches,
    expectedDigest,
    contentDigest: headers.contentDigest,
    diff: verdict === "altered" ? diffWords(originalText, quoteText) : [],
  };
}

/** @type {Record<CitationVerdict, { label: string, tone: "ok" | "wrapped" | "fail" }>} */
export const VERDICT_BADGES = {
  verified: { label: "Verified from Origin ✓", tone: "ok" },
  "intact-wrapped": { label: "Quote Intact (CDN Wrapped)", tone: "wrapped" },
  altered: { label: "Quote Altered ✕ — View Word Diff", tone: "fail" },
  "rejected-key": { label: "Unknown Key ✕ — Not in Publisher Directory", tone: "fail" },
  "rejected-signature": { label: "Signature Rejected ✕", tone: "fail" },
};
