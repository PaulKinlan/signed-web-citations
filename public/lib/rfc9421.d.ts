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
  algorithm: string;
  keyId: string | null;
  reason: string;
}

export interface CanonicalBlock {
  id: string;
  text: string;
  textFragment: string | null;
}

export interface BlockVerificationEntry {
  id: string;
  matches: boolean;
  expectedHash: string;
  actualHash: string | null;
  text: string | null;
  textFragment: string | null;
}

export interface BlockVerificationReport {
  available: boolean;
  allMatch: boolean;
  format: "html" | "json" | "unknown";
  blocks: BlockVerificationEntry[];
  reason: string;
}

export interface WordDiffOp {
  type: "same" | "removed" | "added";
  text: string;
}

export type SignerCallback = (signatureBase: string) => Promise<Uint8Array>;

export function bytesToBase64(bytes: Uint8Array): string;
export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer>;
export function bytesToBase64Url(bytes: Uint8Array): string;
export function computeContentDigest(bodyText: string): Promise<string>;
export function computeJwkThumbprint(jwk: JsonWebKey): Promise<string>;
export function normalizeCanonicalBlockText(text: string): string;
export function decodeHtmlEntities(input: string): string;
export function extractCanonicalBlocksFromHtml(htmlText: string): CanonicalBlock[];
export function extractCanonicalBlocks(rawBodyText: string): {
  format: "html" | "json" | "unknown";
  blocks: CanonicalBlock[];
};
export function computeCanonicalBlockDigests(
  blocks: Array<{ id: string; text: string }>,
): Promise<string>;
export function parseBlockDigestsHeader(headerValue: string): Map<string, string>;
export function formatComponentIdentifier(identifier: string): string;
export function buildSignatureParams(
  coveredComponents: string[],
  created: number,
  keyId: string,
  options?: { alg?: string; tag?: string },
): string;
export function buildSignatureBase(
  components: Array<[string, string]>,
  signatureParamsValue: string,
): string;
export function parseCoveredComponents(signatureParamsValue: string): string[];
export function extractKeyIdFromSignatureInput(signatureInputHeader: string): string | null;
export function extractAlgFromSignatureInput(signatureInputHeader: string): string | null;

export function signResponseMessage(params: {
  signer: CryptoKey | SignerCallback;
  keyId: string;
  method: string;
  path: string;
  status?: number;
  bodyText: string;
  created?: number;
  extraHeaders?: Array<[string, string]>;
  alg?: string;
  tag?: string;
}): Promise<SignedMessageHeaders>;

export function signMessage(
  signer: CryptoKey | SignerCallback,
  keyId: string,
  method: string,
  path: string,
  bodyText: string,
  created?: number,
  extraHeaders?: Array<[string, string]>,
  options?: { status?: number; alg?: string; tag?: string },
): Promise<SignedMessageHeaders>;

export function verifySignedResponse(params: {
  publicKeyJwk: JsonWebKey;
  method: string;
  path: string;
  status?: number;
  rawBodyText: string;
  contentDigestHeader: string;
  signatureInputHeader: string;
  signatureHeader: string;
  extraHeaders?: Record<string, string>;
}): Promise<VerificationReport>;

export function verifyMessage(
  publicKeyJwk: JsonWebKey,
  method: string,
  path: string,
  bodyText: string,
  contentDigestHeader: string,
  signatureInputHeader: string,
  signatureHeader: string,
  extraHeaders?: Record<string, string>,
  status?: number,
): Promise<VerificationReport>;

export function verifyCanonicalBlocks(
  rawBodyText: string,
  blockDigestsHeader: string,
): Promise<BlockVerificationReport>;

export function diffWords(original: string, modified: string): WordDiffOp[];
