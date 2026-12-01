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

export function buildSignatureBase(components, signatureParamsValue) {
  const lines = components.map(([name, val]) => `"${name}": ${val}`);
  lines.push(`"@signature-params": ${signatureParamsValue}`);
  return lines.join("\n");
}

export async function verifySignedResponse({
  publicKeyJwk,
  method,
  path,
  rawBodyText,
  contentDigestHeader,
  signatureInputHeader,
  signatureHeader,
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

  const signatureBase = buildSignatureBase(
    [
      ["@method", String(method || "GET").toUpperCase()],
      ["@path", String(path || "/")],
      ["content-digest", String(contentDigestHeader || "").trim()],
    ],
    sigParamsMatch[1].trim(),
  );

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
    reason = "Tamper detected: body bytes differ from signed Content-Digest header.";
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
 * Produces word-level diff tokens between two strings without mutating DOM markup directly.
 */
export function diffWords(original, modified) {
  const a = String(original || "").split(/\s+/);
  const b = String(modified || "").split(/\s+/);
  const max = Math.max(a.length, b.length);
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
