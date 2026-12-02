/**
 * Browser verification entry point — re-exports the shared RFC 9421 / RFC 9530
 * module so client and Worker run the exact same parser and crypto logic.
 */
export {
  base64ToBytes,
  buildSignatureBase,
  buildSignatureParams,
  bytesToBase64,
  bytesToBase64Url,
  computeCanonicalBlockDigests,
  computeContentDigest,
  computeJwkThumbprint,
  decodeHtmlEntities,
  diffWords,
  extractAlgFromSignatureInput,
  extractCanonicalBlocks,
  extractCanonicalBlocksFromHtml,
  extractKeyIdFromSignatureInput,
  formatComponentIdentifier,
  normalizeCanonicalBlockText,
  parseBlockDigestsHeader,
  parseCoveredComponents,
  verifyCanonicalBlocks,
  verifyMessage,
  verifySignedResponse,
} from "./rfc9421.js";
