function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export async function computeContentDigest(bodyText) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyText));
  return `sha-256=:${bytesToBase64(new Uint8Array(digest))}:`;
}

export function normalizeCanonicalBlockText(text) {
  return String(text || "").replace(/\s+/g, " ").trim();
}

export function parseBlockDigestsHeader(headerValue) {
  const map = new Map();
  const raw = String(headerValue || "").trim();
  if (!raw) return map;
  for (const part of raw.split(",")) {
    const m = part.trim().match(/^([A-Za-z0-9_-]+)=:([A-Za-z0-9+/=]+):$/);
    if (m) map.set(m[1], m[2]);
  }
  return map;
}

export async function verifyCanonicalBlocks(rawBodyText, blockDigestsHeader) {
  const expectedMap = parseBlockDigestsHeader(blockDigestsHeader);
  if (expectedMap.size === 0) {
    return {
      available: false,
      allMatch: false,
      blocks: [],
      reason: "No X-Block-Digests header present.",
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBodyText);
  } catch {
    return {
      available: true,
      allMatch: false,
      blocks: [],
      reason: "Modified payload is not valid JSON; canonical blocks cannot be extracted.",
    };
  }

  const paragraphs = Array.isArray(parsed?.paragraphs) ? parsed.paragraphs : [];
  const byId = new Map(paragraphs.map((p) => [String(p?.id || ""), String(p?.text || "")]));
  const blocks = [];
  let allMatch = true;

  for (const [id, expectedHash] of expectedMap.entries()) {
    const text = byId.get(id);
    if (text === undefined) {
      allMatch = false;
      blocks.push({ id, matches: false, expectedHash, actualHash: null });
      continue;
    }
    const canonical = normalizeCanonicalBlockText(text);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
    const actualHash = bytesToBase64(new Uint8Array(digest));
    const matches = actualHash === expectedHash;
    if (!matches) allMatch = false;
    blocks.push({ id, matches, expectedHash, actualHash });
  }

  return {
    available: true,
    allMatch,
    blocks,
    reason: allMatch
      ? `All ${blocks.length} canonical paragraph block digests match signed origin spans.`
      : "One or more quoted paragraph blocks changed relative to signed X-Block-Digests.",
  };
}

export function buildSignatureBase(components, signatureParamsValue) {
  const lines = components.map(([name, val]) => `"${name}": ${val}`);
  lines.push(`"@signature-params": ${signatureParamsValue}`);
  return lines.join("\n");
}

export function extractKeyIdFromSignatureInput(signatureInputHeader) {
  const match = String(signatureInputHeader || "").match(/;keyid="([^"]+)"/);
  return match ? match[1] : null;
}

export async function verifySignedResponse({
  publicKeyJwk,
  method,
  path,
  rawBodyText,
  contentDigestHeader,
  signatureInputHeader,
  signatureHeader,
  extraHeaders = {},
}) {
  const expectedDigest = await computeContentDigest(rawBodyText);
  const digestMatches = expectedDigest === String(contentDigestHeader || "").trim();

  const sigParamsMatch = String(signatureInputHeader || "").match(/^sig1=(.+)$/);
  const sigBytesMatch = String(signatureHeader || "").trim().match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  if (!sigParamsMatch || !sigBytesMatch) {
    return {
      valid: false,
      digestMatches,
      signatureMatches: false,
      expectedDigest,
      signatureBase: "",
      reason: "Invalid Signature-Input or Signature header encoding.",
    };
  }

  const signatureParamsValue = sigParamsMatch[1].trim();
  const coveredMatch = signatureParamsValue.match(/^\(([^)]*)\)/);
  const coveredNames = coveredMatch
    ? [...coveredMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1])
    : ["@method", "@path", "content-digest"];

  const headerLookup = {
    "@method": String(method || "GET").toUpperCase(),
    "@path": String(path || "/"),
    "content-digest": String(contentDigestHeader || "").trim(),
  };
  for (const [k, v] of Object.entries(extraHeaders || {})) {
    headerLookup[k.toLowerCase()] = String(v || "").trim();
  }

  const components = coveredNames.map((name) => [name, headerLookup[name] ?? ""]);
  const signatureBase = buildSignatureBase(components, signatureParamsValue);

  let signatureMatches = false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const sigBytes = base64ToBytes(sigBytesMatch[1]);
    signatureMatches = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sigBytes,
      new TextEncoder().encode(signatureBase),
    );
  } catch {
    signatureMatches = false;
  }

  let reason = "Verified: bytes match SHA-256 Content-Digest and ECDSA P-256 Signature-Base.";
  if (!digestMatches && !signatureMatches) {
    reason = "Tamper detected: both Content-Digest SHA-256 and ECDSA signature mismatch.";
  } else if (!digestMatches) {
    reason = "Digest mismatch: body bytes differ from signed RFC 9530 Content-Digest header.";
  } else if (!signatureMatches) {
    reason = "Cryptographic verification failed over RFC 9421 Signature-Base.";
  }

  return {
    valid: digestMatches && signatureMatches,
    digestMatches,
    signatureMatches,
    expectedDigest,
    signatureBase,
    reason,
  };
}

/**
 * Produces word-level LCS diff tokens between two strings without mutating DOM markup directly.
 */
export function diffWords(original, modified) {
  const a = String(original || "").trim().split(/\s+/).filter(Boolean);
  const b = String(modified || "").trim().split(/\s+/).filter(Boolean);
  const m = a.length;
  const n = b.length;

  // Guard against quadratic memory on huge custom inputs.
  if (m * n > 250000) {
    const max = Math.max(m, n);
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
