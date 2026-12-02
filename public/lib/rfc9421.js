/**
 * Shared RFC 9421 (HTTP Message Signatures) + RFC 9530 (Digest Fields) +
 * canonical HTML DOM block digest implementation used by both the Worker
 * and the browser verifier.
 */

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

/**
 * @param {string} b64
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Computes an RFC 9530 SHA-256 Content-Digest structured field value.
 * @param {string} bodyText
 * @returns {Promise<string>}
 */
export async function computeContentDigest(bodyText) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyText));
  return `sha-256=:${bytesToBase64(new Uint8Array(digest))}:`;
}

/**
 * Computes an RFC 7638 JWK SHA-256 thumbprint (base64url) for OKP or EC keys.
 * @param {JsonWebKey} jwk
 * @returns {Promise<string>}
 */
export async function computeJwkThumbprint(jwk) {
  let canonical = "";
  if (jwk.kty === "OKP") {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  } else if (jwk.kty === "EC") {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  } else {
    throw new Error(`Unsupported JWK key type for RFC 7638 thumbprint: ${String(jwk.kty)}`);
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return bytesToBase64Url(new Uint8Array(digest));
}

/**
 * @param {string} text
 * @returns {string}
 */
export function normalizeCanonicalBlockText(text) {
  return String(text || "").replace(/\s+/g, " ").trim();
}

/** @type {Record<string, string>} */
const HTML_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  mdash: "\u2014",
  ndash: "\u2013",
  hellip: "\u2026",
  mldr: "\u2026",
  lsquo: "\u2018",
  rsquo: "\u2019",
  ldquo: "\u201c",
  rdquo: "\u201d",
};

/**
 * @param {string} input
 * @returns {string}
 */
export function decodeHtmlEntities(input) {
  return String(input || "").replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[A-Za-z]+);/g, (full, entity) => {
    if (entity.startsWith("#x") || entity.startsWith("#X")) {
      const code = Number.parseInt(entity.slice(2), 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : full;
    }
    if (entity.startsWith("#")) {
      const code = Number.parseInt(entity.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : full;
    }
    return HTML_ENTITIES[entity] ?? full;
  });
}

/**
 * Extracts canonical citation blocks marked with data-citation-block="..." from HTML.
 * Uses native DOMParser in browsers and a deterministic fallback parser in Workers/Node.
 * @param {string} htmlText
 * @returns {Array<{ id: string, text: string, textFragment: string | null }>}
 */
export function extractCanonicalBlocksFromHtml(htmlText) {
  const source = String(htmlText || "");
  if (typeof DOMParser !== "undefined") {
    const parser = new DOMParser();
    const doc = parser.parseFromString(source, "text/html");
    const nodes = doc.querySelectorAll("[data-citation-block]");
    /** @type {Array<{ id: string, text: string, textFragment: string | null }>} */
    const blocks = [];
    nodes.forEach((node) => {
      const id = node.getAttribute("data-citation-block") || "";
      if (!id) return;
      blocks.push({
        id,
        text: normalizeCanonicalBlockText(node.textContent || ""),
        textFragment: node.getAttribute("data-text-fragment"),
      });
    });
    return blocks;
  }

  /** @type {Array<{ id: string, text: string, textFragment: string | null }>} */
  const blocks = [];
  const blockTagRe =
    /<([a-z][a-z0-9-]*)\b([^>]*\bdata-citation-block\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*)>([\s\S]*?)<\/\1>/gi;
  let match;
  while ((match = blockTagRe.exec(source)) !== null) {
    const attrs = match[2] || "";
    const id = (match[3] || match[4] || "").trim();
    if (!id) continue;
    const fragMatch = attrs.match(/\bdata-text-fragment\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const textFragment = fragMatch ? decodeHtmlEntities(fragMatch[1] ?? fragMatch[2] ?? "") : null;
    const rawInner = (match[5] || "").replace(/<[^>]+>/g, "");
    const text = normalizeCanonicalBlockText(decodeHtmlEntities(rawInner));
    blocks.push({ id, text, textFragment });
  }
  return blocks;
}

/**
 * Extracts canonical citation blocks from either HTML ([data-citation-block]) or JSON (paragraphs).
 * @param {string} rawBodyText
 * @returns {{ format: "html" | "json" | "unknown", blocks: Array<{ id: string, text: string, textFragment: string | null }> }}
 */
export function extractCanonicalBlocks(rawBodyText) {
  const trimmed = String(rawBodyText || "").trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && Array.isArray(parsed.paragraphs)) {
        return {
          format: "json",
          blocks: parsed.paragraphs.map(
            /** @param {{ id?: unknown, text?: unknown, textFragment?: unknown }} p */ (p) => ({
              id: String(p?.id || ""),
              text: normalizeCanonicalBlockText(String(p?.text || "")),
              textFragment: typeof p?.textFragment === "string" ? p.textFragment : null,
            }),
          ),
        };
      }
    } catch {
      return { format: "unknown", blocks: [] };
    }
  }
  const htmlBlocks = extractCanonicalBlocksFromHtml(rawBodyText);
  if (htmlBlocks.length > 0 || trimmed.startsWith("<")) {
    return { format: "html", blocks: htmlBlocks };
  }
  return { format: "unknown", blocks: [] };
}

/**
 * @param {Array<{ id: string, text: string }>} blocks
 * @returns {Promise<string>}
 */
export async function computeCanonicalBlockDigests(blocks) {
  const entries = [];
  for (const block of blocks) {
    const canonical = normalizeCanonicalBlockText(block.text);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
    entries.push(`${block.id}=:${bytesToBase64(new Uint8Array(digest))}:`);
  }
  return entries.join(", ");
}

/**
 * @param {string} headerValue
 * @returns {Map<string, string>}
 */
export function parseBlockDigestsHeader(headerValue) {
  /** @type {Map<string, string>} */
  const map = new Map();
  const raw = String(headerValue || "").trim();
  if (!raw) return map;
  for (const part of raw.split(",")) {
    const m = part.trim().match(/^([A-Za-z0-9_-]+)=:([A-Za-z0-9+/=]+):$/);
    if (m) map.set(m[1], m[2]);
  }
  return map;
}

/**
 * Formats an RFC 9421 component identifier, preserving structured parameters like ;req.
 * Example: "@method;req" -> "\"@method\";req", "content-digest" -> "\"content-digest\""
 * @param {string} identifier
 * @returns {string}
 */
export function formatComponentIdentifier(identifier) {
  const trimmed = String(identifier || "").trim();
  if (trimmed.startsWith('"')) return trimmed;
  const semiIdx = trimmed.indexOf(";");
  if (semiIdx === -1) {
    return `"${trimmed.toLowerCase()}"`;
  }
  const name = trimmed.slice(0, semiIdx).toLowerCase();
  const params = trimmed.slice(semiIdx);
  return `"${name}"${params}`;
}

/**
 * @param {string[]} coveredComponents
 * @param {number} created
 * @param {string} keyId
 * @param {{ alg?: string, tag?: string }} [options]
 * @returns {string}
 */
export function buildSignatureParams(coveredComponents, created, keyId, options = {}) {
  const alg = options.alg ?? "ed25519";
  const list = coveredComponents.map(formatComponentIdentifier).join(" ");
  const tagPart = options.tag ? `;tag="${options.tag}"` : "";
  return `(${list});created=${created};keyid="${keyId}";alg="${alg}"${tagPart}`;
}

/**
 * @param {Array<[string, string]>} components
 * @param {string} signatureParamsValue
 * @returns {string}
 */
export function buildSignatureBase(components, signatureParamsValue) {
  const lines = components.map(([id, val]) => `${formatComponentIdentifier(id)}: ${val}`);
  lines.push(`"@signature-params": ${signatureParamsValue}`);
  return lines.join("\n");
}

/**
 * Parses covered component identifiers (including ;req parameters) from Signature-Input.
 * @param {string} signatureParamsValue
 * @returns {string[]}
 */
export function parseCoveredComponents(signatureParamsValue) {
  const coveredMatch = String(signatureParamsValue || "").match(/^\(([^)]*)\)/);
  if (!coveredMatch) {
    return ['"@status"', '"@method";req', '"@path";req', '"content-digest"'];
  }
  const itemRe = /"([^"]+)"((?:;[a-z0-9-]+(?:=(?:"[^"]*"|[A-Za-z0-9._-]+))?)*)/g;
  /** @type {string[]} */
  const identifiers = [];
  let match;
  while ((match = itemRe.exec(coveredMatch[1])) !== null) {
    identifiers.push(`"${match[1]}"${match[2] || ""}`);
  }
  return identifiers;
}

/**
 * @param {string} signatureInputHeader
 * @returns {string | null}
 */
export function extractKeyIdFromSignatureInput(signatureInputHeader) {
  const match = String(signatureInputHeader || "").match(/;keyid="([^"]+)"/);
  return match ? match[1] : null;
}

/**
 * @param {string} signatureInputHeader
 * @returns {string | null}
 */
export function extractAlgFromSignatureInput(signatureInputHeader) {
  const match = String(signatureInputHeader || "").match(/;alg="([^"]+)"/);
  return match ? match[1] : null;
}

/**
 * Signs an HTTP response message following RFC 9421 §2.2 / §2.4 with ;req qualifiers
 * on request-derived components ("@method";req, "@path";req) plus "@status".
 * Accepts either a WebCrypto CryptoKey or an async callback (for Durable Object signing).
 * @param {{
 *   signer: CryptoKey | ((signatureBase: string) => Promise<Uint8Array>),
 *   keyId: string,
 *   method: string,
 *   path: string,
 *   status?: number,
 *   bodyText: string,
 *   created?: number,
 *   extraHeaders?: Array<[string, string]>,
 *   alg?: string,
 *   tag?: string,
 * }} params
 * @returns {Promise<{
 *   contentDigest: string,
 *   signatureInput: string,
 *   signature: string,
 *   signatureBase: string,
 * }>}
 */
export async function signResponseMessage({
  signer,
  keyId,
  method,
  path,
  status = 200,
  bodyText,
  created = Math.floor(Date.now() / 1000),
  extraHeaders = [],
  alg = "ed25519",
  tag,
}) {
  const contentDigest = await computeContentDigest(bodyText);
  /** @type {Array<[string, string]>} */
  const components = [
    ["@status", String(status)],
    ["@method;req", method.toUpperCase()],
    ["@path;req", path],
    ["content-digest", contentDigest],
    ...extraHeaders.map(/** @param {[string, string]} pair */ ([k, v]) => /** @type {[string, string]} */ ([k.toLowerCase(), v])),
  ];
  const covered = components.map(([id]) => id);
  const sigParams = buildSignatureParams(covered, created, keyId, { alg, tag });
  const signatureBase = buildSignatureBase(components, sigParams);

  /** @type {Uint8Array} */
  let sigBytes;
  if (typeof signer === "function") {
    sigBytes = await signer(signatureBase);
  } else {
    const encoded = new TextEncoder().encode(signatureBase);
    const keyAlgName = signer.algorithm?.name || "";
    const sigBuf =
      keyAlgName === "ECDSA" || alg === "ecdsa-p256-sha256"
        ? await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signer, encoded)
        : await crypto.subtle.sign({ name: "Ed25519" }, signer, encoded);
    sigBytes = new Uint8Array(sigBuf);
  }

  return {
    contentDigest,
    signatureInput: `sig1=${sigParams}`,
    signature: `sig1=:${bytesToBase64(sigBytes)}:`,
    signatureBase,
  };
}

/**
 * Convenience wrapper matching the original signMessage positional arguments.
 * @param {CryptoKey | ((signatureBase: string) => Promise<Uint8Array>)} signer
 * @param {string} keyId
 * @param {string} method
 * @param {string} path
 * @param {string} bodyText
 * @param {number} [created]
 * @param {Array<[string, string]>} [extraHeaders]
 * @param {{ status?: number, alg?: string, tag?: string }} [options]
 */
export async function signMessage(
  signer,
  keyId,
  method,
  path,
  bodyText,
  created = Math.floor(Date.now() / 1000),
  extraHeaders = [],
  options = {},
) {
  const inferredAlg =
    options.alg ??
    (typeof signer !== "function" && signer.algorithm?.name === "ECDSA"
      ? "ecdsa-p256-sha256"
      : "ed25519");
  return signResponseMessage({
    signer,
    keyId,
    method,
    path,
    status: options.status ?? 200,
    bodyText,
    created,
    extraHeaders,
    alg: inferredAlg,
    tag: options.tag,
  });
}

/**
 * Imports a public JWK for WebCrypto signature verification (Ed25519 OKP or ECDSA P-256).
 * Strips auxiliary metadata fields (kid/use/alg) for strict cross-browser JWK import compatibility.
 * @param {JsonWebKey} publicKeyJwk
 * @returns {Promise<{ key: CryptoKey, verifyAlg: AlgorithmIdentifier | EcdsaParams, label: string }>}
 */
async function importVerifyKey(publicKeyJwk) {
  if (publicKeyJwk.kty === "OKP" && publicKeyJwk.crv === "Ed25519") {
    const cleanJwk = {
      kty: "OKP",
      crv: "Ed25519",
      x: publicKeyJwk.x,
      ext: true,
    };
    const key = await crypto.subtle.importKey("jwk", cleanJwk, { name: "Ed25519" }, false, [
      "verify",
    ]);
    return { key, verifyAlg: { name: "Ed25519" }, label: "Ed25519" };
  }
  if (publicKeyJwk.kty === "EC" && publicKeyJwk.crv === "P-256") {
    const cleanJwk = {
      kty: "EC",
      crv: "P-256",
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
      ext: true,
    };
    const key = await crypto.subtle.importKey(
      "jwk",
      cleanJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return { key, verifyAlg: { name: "ECDSA", hash: "SHA-256" }, label: "ECDSA P-256" };
  }
  throw new Error(`Unsupported JWK key type/curve: ${String(publicKeyJwk.kty)}/${String(publicKeyJwk.crv)}`);
}

/**
 * Verifies an RFC 9421 + RFC 9530 signed HTTP response using WebCrypto.
 * @param {{
 *   publicKeyJwk: JsonWebKey,
 *   method: string,
 *   path: string,
 *   status?: number,
 *   rawBodyText: string,
 *   contentDigestHeader: string,
 *   signatureInputHeader: string,
 *   signatureHeader: string,
 *   extraHeaders?: Record<string, string>,
 * }} params
 * @returns {Promise<{
 *   valid: boolean,
 *   digestMatches: boolean,
 *   signatureMatches: boolean,
 *   expectedDigest: string,
 *   signatureBase: string,
 *   algorithm: string,
 *   keyId: string | null,
 *   reason: string,
 * }>}
 */
export async function verifySignedResponse({
  publicKeyJwk,
  method,
  path,
  status = 200,
  rawBodyText,
  contentDigestHeader,
  signatureInputHeader,
  signatureHeader,
  extraHeaders = {},
}) {
  const expectedDigest = await computeContentDigest(rawBodyText);
  const digestMatches = expectedDigest === String(contentDigestHeader || "").trim();
  const keyId = extractKeyIdFromSignatureInput(signatureInputHeader);
  const algHeader = extractAlgFromSignatureInput(signatureInputHeader) || "ed25519";

  const sigParamsMatch = String(signatureInputHeader || "").match(/^sig1=(.+)$/);
  const sigBytesMatch = String(signatureHeader || "").trim().match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  if (!sigParamsMatch || !sigBytesMatch) {
    return {
      valid: false,
      digestMatches,
      signatureMatches: false,
      expectedDigest,
      signatureBase: "",
      algorithm: algHeader,
      keyId,
      reason: "Malformed Signature-Input or Signature structured field.",
    };
  }

  const signatureParamsValue = sigParamsMatch[1].trim();
  const coveredIdentifiers = parseCoveredComponents(signatureParamsValue);

  /** @type {Record<string, string>} */
  const headerLookup = {
    '"@status"': String(status),
    '"@method";req': String(method || "GET").toUpperCase(),
    '"@path";req': String(path || "/"),
    '"@method"': String(method || "GET").toUpperCase(),
    '"@path"': String(path || "/"),
    '"content-digest"': String(contentDigestHeader || "").trim(),
  };
  for (const [k, v] of Object.entries(extraHeaders || {})) {
    headerLookup[formatComponentIdentifier(k)] = String(v || "").trim();
  }

  /** @type {Array<[string, string]>} */
  const components = coveredIdentifiers.map((id) => [id, headerLookup[id] ?? ""]);
  const signatureBase = buildSignatureBase(components, signatureParamsValue);

  let signatureMatches = false;
  let algorithmLabel = algHeader;
  try {
    const imported = await importVerifyKey(publicKeyJwk);
    algorithmLabel = imported.label;
    const sigBytes = base64ToBytes(sigBytesMatch[1]);
    signatureMatches = await crypto.subtle.verify(
      imported.verifyAlg,
      imported.key,
      sigBytes,
      new TextEncoder().encode(signatureBase),
    );
  } catch {
    signatureMatches = false;
  }

  let reason = `Verified: SHA-256 Content-Digest and ${algorithmLabel} crypto.subtle.verify() both passed.`;
  if (!digestMatches && !signatureMatches) {
    reason = `Both checks failed: body differs from Content-Digest AND crypto.subtle.verify() returned false (${algorithmLabel}).`;
  } else if (!digestMatches) {
    reason = "Content-Digest mismatch: received body bytes differ from signed SHA-256 header (asymmetric signature over headers still verified).";
  } else if (!signatureMatches) {
    reason = `Asymmetric signature failed: crypto.subtle.verify() returned false (${algorithmLabel}) for Signature-Base.`;
  }

  return {
    valid: digestMatches && signatureMatches,
    digestMatches,
    signatureMatches,
    expectedDigest,
    signatureBase,
    algorithm: algorithmLabel,
    keyId,
    reason,
  };
}

/**
 * Positional compatibility wrapper around verifySignedResponse.
 * @param {JsonWebKey} publicKeyJwk
 * @param {string} method
 * @param {string} path
 * @param {string} bodyText
 * @param {string} contentDigestHeader
 * @param {string} signatureInputHeader
 * @param {string} signatureHeader
 * @param {Record<string, string>} [extraHeaders]
 * @param {number} [status]
 */
export async function verifyMessage(
  publicKeyJwk,
  method,
  path,
  bodyText,
  contentDigestHeader,
  signatureInputHeader,
  signatureHeader,
  extraHeaders = {},
  status = 200,
) {
  return verifySignedResponse({
    publicKeyJwk,
    method,
    path,
    status,
    rawBodyText: bodyText,
    contentDigestHeader,
    signatureInputHeader,
    signatureHeader,
    extraHeaders,
  });
}

/**
 * Verifies canonical DOM/paragraph block digests against X-Block-Digests.
 * @param {string} rawBodyText
 * @param {string} blockDigestsHeader
 * @returns {Promise<{
 *   available: boolean,
 *   allMatch: boolean,
 *   format: "html" | "json" | "unknown",
 *   blocks: Array<{ id: string, matches: boolean, expectedHash: string, actualHash: string | null, text: string | null, textFragment: string | null }>,
 *   reason: string,
 * }>}
 */
export async function verifyCanonicalBlocks(rawBodyText, blockDigestsHeader) {
  const expectedMap = parseBlockDigestsHeader(blockDigestsHeader);
  if (expectedMap.size === 0) {
    return {
      available: false,
      allMatch: false,
      format: "unknown",
      blocks: [],
      reason: "No X-Block-Digests header present.",
    };
  }

  const extracted = extractCanonicalBlocks(rawBodyText);
  if (extracted.blocks.length === 0) {
    return {
      available: true,
      allMatch: false,
      format: extracted.format,
      blocks: [],
      reason: "No canonical data-citation-block elements found in response body.",
    };
  }

  const byId = new Map(extracted.blocks.map((b) => [b.id, b]));
  /** @type {Array<{ id: string, matches: boolean, expectedHash: string, actualHash: string | null, text: string | null, textFragment: string | null }>} */
  const blocks = [];
  let allMatch = true;

  for (const [id, expectedHash] of expectedMap.entries()) {
    const found = byId.get(id);
    if (!found) {
      allMatch = false;
      blocks.push({
        id,
        matches: false,
        expectedHash,
        actualHash: null,
        text: null,
        textFragment: null,
      });
      continue;
    }
    const canonical = normalizeCanonicalBlockText(found.text);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
    const actualHash = bytesToBase64(new Uint8Array(digest));
    const matches = actualHash === expectedHash;
    if (!matches) allMatch = false;
    blocks.push({
      id,
      matches,
      expectedHash,
      actualHash,
      text: found.text,
      textFragment: found.textFragment,
    });
  }

  return {
    available: true,
    allMatch,
    format: extracted.format,
    blocks,
    reason: allMatch
      ? `All ${blocks.length} canonical DOM block digests match signed X-Block-Digests.`
      : "One or more canonical DOM blocks differ from signed X-Block-Digests.",
  };
}

/**
 * Produces word-level LCS diff tokens between two strings without mutating DOM markup directly.
 * @param {string} original
 * @param {string} modified
 * @returns {Array<{ type: "same" | "removed" | "added", text: string }>}
 */
export function diffWords(original, modified) {
  const a = String(original || "").trim().split(/\s+/).filter(Boolean);
  const b = String(modified || "").trim().split(/\s+/).filter(Boolean);
  const m = a.length;
  const n = b.length;

  if (m * n > 250000) {
    const max = Math.max(m, n);
    /** @type {Array<{ type: "same" | "removed" | "added", text: string }>} */
    const ops = [];
    for (let i = 0; i < max; i += 1) {
      if (a[i] === b[i]) {
        if (a[i]) ops.push({ type: "same", text: a[i] });
      } else {
        if (a[i]) ops.push({ type: "removed", text: a[i] });
        if (b[i]) ops.push({ type: "added", text: b[i] });
      }
    }
    return ops;
  }

  const dp = Array.from({ length: m + 1 }, () => new Uint32Array(n + 1));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      dp[i][j] =
        a[i] === b[j]
          ? dp[i + 1][j + 1] + 1
          : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  /** @type {Array<{ type: "same" | "removed" | "added", text: string }>} */
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ type: "same", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "removed", text: a[i] });
      i += 1;
    } else {
      ops.push({ type: "added", text: b[j] });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: "removed", text: a[i] });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: "added", text: b[j] });
    j += 1;
  }
  return ops;
}
