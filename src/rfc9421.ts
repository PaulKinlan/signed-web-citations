export interface SignedMessageHeaders {
  contentDigest: string;
  signatureInput: string;
  signature: string;
  signatureBase: string;
}

export interface VerificationReport {
  valid: boolean;
  digestMatches: boolean;
  signatureMatches: boolean;
  expectedDigest: string;
  signatureBase: string;
  reason: string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function computeContentDigest(bodyText: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(bodyText),
  );
  return `sha-256=:${bytesToBase64(new Uint8Array(digest))}:`;
}

export function normalizeCanonicalBlockText(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

export async function computeCanonicalBlockDigests(
  blocks: Array<{ id: string; text: string }>,
): Promise<string> {
  const entries: string[] = [];
  for (const block of blocks) {
    const canonical = normalizeCanonicalBlockText(block.text);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(canonical),
    );
    entries.push(`${block.id}=:${bytesToBase64(new Uint8Array(digest))}:`);
  }
  return entries.join(", ");
}

export function buildSignatureParams(
  coveredComponents: string[],
  created: number,
  keyId: string,
  alg = "ecdsa-p256-sha256",
): string {
  const list = coveredComponents.map((c) => `"${c}"`).join(" ");
  return `(${list});created=${created};keyid="${keyId}";alg="${alg}"`;
}

export function buildSignatureBase(
  components: Array<[string, string]>,
  signatureParamsValue: string,
): string {
  const lines = components.map(([name, val]) => `"${name}": ${val}`);
  lines.push(`"@signature-params": ${signatureParamsValue}`);
  return lines.join("\n");
}

export async function signMessage(
  privateKey: CryptoKey,
  keyId: string,
  method: string,
  path: string,
  bodyText: string,
  created = Math.floor(Date.now() / 1000),
  extraHeaders: Array<[string, string]> = [],
): Promise<SignedMessageHeaders> {
  const contentDigest = await computeContentDigest(bodyText);
  const components: Array<[string, string]> = [
    ["@method", method.toUpperCase()],
    ["@path", path],
    ["content-digest", contentDigest],
    ...extraHeaders.map(([k, v]): [string, string] => [k.toLowerCase(), v]),
  ];
  const covered = components.map(([name]) => name);
  const sigParams = buildSignatureParams(covered, created, keyId);
  const signatureBase = buildSignatureBase(components, sigParams);
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signatureBase),
  );
  return {
    contentDigest,
    signatureInput: `sig1=${sigParams}`,
    signature: `sig1=:${bytesToBase64(new Uint8Array(sigBuf))}:`,
    signatureBase,
  };
}

export async function verifyMessage(
  publicKeyJwk: JsonWebKey,
  method: string,
  path: string,
  bodyText: string,
  contentDigestHeader: string,
  signatureInputHeader: string,
  signatureHeader: string,
  extraHeaders: Record<string, string> = {},
): Promise<VerificationReport> {
  const expectedDigest = await computeContentDigest(bodyText);
  const digestMatches = expectedDigest === contentDigestHeader.trim();

  const sigParamsMatch = signatureInputHeader.match(/^sig1=(.+)$/);
  const sigBytesMatch = signatureHeader.trim().match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  if (!sigParamsMatch || !sigBytesMatch) {
    return {
      valid: false,
      digestMatches,
      signatureMatches: false,
      expectedDigest,
      signatureBase: "",
      reason: "Malformed Signature-Input or Signature structured field",
    };
  }

  const signatureParamsValue = sigParamsMatch[1].trim();
  const coveredMatch = signatureParamsValue.match(/^\(([^)]*)\)/);
  const coveredNames = coveredMatch
    ? [...coveredMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1])
    : ["@method", "@path", "content-digest"];

  const headerLookup: Record<string, string> = {
    "@method": method.toUpperCase(),
    "@path": path,
    "content-digest": contentDigestHeader.trim(),
  };
  for (const [k, v] of Object.entries(extraHeaders)) {
    headerLookup[k.toLowerCase()] = v.trim();
  }

  const components: Array<[string, string]> = coveredNames.map((name) => [
    name,
    headerLookup[name] ?? "",
  ]);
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
      sigBytes as Uint8Array<ArrayBuffer>,
      new TextEncoder().encode(signatureBase),
    );
  } catch {
    signatureMatches = false;
  }

  let reason = "RFC 9530 Content-Digest and RFC 9421 ECDSA P-256 Signature verified.";
  if (!digestMatches && !signatureMatches) {
    reason = "Tamper detected: both Content-Digest SHA-256 and ECDSA Signature failed.";
  } else if (!digestMatches) {
    reason = "Tamper detected: body bytes do not match Content-Digest SHA-256.";
  } else if (!signatureMatches) {
    reason = "Invalid signature: ECDSA verification over Signature-Base returned false.";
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
