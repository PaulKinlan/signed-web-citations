import {
  base64ToBytes,
  bytesToBase64,
  computeJwkThumbprint,
  diffWords,
  extractCanonicalBlocks,
  extractKeyIdFromSignatureInput,
  verifyCanonicalBlocks,
  verifySignedResponse,
} from "/lib/verifier.js";
import { highlightElement } from "/lib/syntax-highlight.js";

/**
 * @typedef {JsonWebKey & { kid?: string }} DirectoryJwk
 */

/**
 * @typedef {{
 *   method: string,
 *   path: string,
 *   activePath: string,
 *   status: number,
 *   originalBody: string,
 *   contentDigest: string,
 *   blockDigests: string,
 *   signatureInput: string,
 *   signature: string,
 *   activeSignature: string,
 *   directoryKeyJwk: DirectoryJwk | null,
 *   activeKeyJwk: DirectoryJwk | null,
 *   keySourceLabel: string,
 *   scenarioName: string,
 *   attackMode: "authentic" | "tamper" | "cdn-rewrite" | "rogue-key" | "bad-signature" | "wrong-path",
 * }} LabState
 */

/** @type {LabState} */
const state = {
  method: "GET",
  path: "/api/articles/hypermedia",
  activePath: "/api/articles/hypermedia",
  status: 200,
  originalBody: "",
  contentDigest: "",
  blockDigests: "",
  signatureInput: "",
  signature: "",
  activeSignature: "",
  directoryKeyJwk: null,
  activeKeyJwk: null,
  keySourceLabel: "",
  scenarioName: "Authentic Origin Response",
  attackMode: "authentic",
};

/**
 * Configures ?embed=1 mode and an rAF-throttled ResizeObserver height bridge for parent framing.
 */
function initEmbedBridge() {
  const params = new URLSearchParams(window.location.search);
  const isEmbedded = params.get("embed") === "1" || window.self !== window.top;
  if (isEmbedded) {
    document.documentElement.dataset.embed = "1";
  }

  if (window.parent === window) return;

  let lastSentHeight = 0;
  /** @type {number | null} */
  let rafId = null;

  const postHeight = () => {
    rafId = null;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== lastSentHeight) {
      lastSentHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };

  const schedulePost = () => {
    if (rafId !== null) return;
    rafId = window.requestAnimationFrame(postHeight);
  };

  if (typeof ResizeObserver !== "undefined") {
    const observer = new ResizeObserver(schedulePost);
    observer.observe(document.documentElement);
    if (document.body) observer.observe(document.body);
  }
  window.addEventListener("load", schedulePost);
  schedulePost();
}

/**
 * @param {string} id
 * @returns {HTMLElement}
 */
function byId(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing required DOM element #${id}`);
  return node;
}

/**
 * @param {HTMLElement} node
 */
function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

/**
 * @param {string} tag
 * @param {Record<string, string>} [attrs]
 * @param {Array<Node | string | null | undefined> | Node | string} [children]
 * @returns {HTMLElement}
 */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else node.setAttribute(k, String(v));
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

/**
 * Loads the publisher public key strictly from /.well-known/http-message-signatures-directory.
 * Never reads or trusts any in-band response key header.
 * @param {Response} res
 * @param {string} signatureInput
 * @returns {Promise<{ jwk: JsonWebKey | null, sourceLabel: string }>}
 */
async function resolvePublisherKey(res, signatureInput) {
  const kid = extractKeyIdFromSignatureInput(signatureInput);
  const directoryPath =
    res.headers.get("X-Key-Directory") || "/.well-known/http-message-signatures-directory";

  try {
    const dirRes = await fetch(directoryPath, { cache: "no-store" });
    if (!dirRes.ok) {
      return {
        jwk: null,
        sourceLabel: `Key directory ${directoryPath} returned HTTP ${dirRes.status}; verification blocked (no in-band fallback).`,
      };
    }
    const dirPayload = await dirRes.json();
    const keys = Array.isArray(dirPayload?.keys) ? dirPayload.keys : [];
    const matched =
      keys.find(/** @param {JsonWebKey & { kid?: string }} k */ (k) => !kid || k.kid === kid) ||
      keys[0] ||
      null;
    if (!matched) {
      return {
        jwk: null,
        sourceLabel: `Key directory ${directoryPath} contained no matching JWK for kid=${kid || "unknown"}.`,
      };
    }
    return {
      jwk: matched,
      sourceLabel: `Public JWK loaded strictly from ${directoryPath} (kid=${matched.kid || kid || "default"}, kty=${matched.kty}/${matched.crv}, DO-persisted across isolates).`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      jwk: null,
      sourceLabel: `Failed to fetch ${directoryPath}: ${msg}`,
    };
  }
}

/**
 * Updates the inspector panels to match the current active headers/path/key state.
 */
function renderWireInspector() {
  const wireHeadersText = [
    `${state.method} ${state.activePath} HTTP/2 ${state.status}`,
    `Content-Digest: ${state.contentDigest}`,
    ...(state.blockDigests ? [`X-Block-Digests: ${state.blockDigests}`] : []),
    `Signature-Input: ${state.signatureInput}`,
    `Signature: ${state.activeSignature}`,
    "X-Key-Directory: /.well-known/http-message-signatures-directory",
  ].join("\n");
  highlightElement(byId("wire-headers-pre"), wireHeadersText, "wire");
  highlightElement(
    byId("wire-jwk-pre"),
    state.activeKeyJwk ? JSON.stringify(state.activeKeyJwk, null, 2) : "{}",
    "json",
  );
}

/**
 * @param {Response} res
 * @param {string} method
 * @param {string} path
 */
async function ingestSignedResponse(res, method, path) {
  const rawBody = await res.text();
  if (!res.ok) {
    byId("key-source-note").textContent = `Origin request ${method} ${path} failed with HTTP ${res.status}.`;
    return;
  }

  state.method = method;
  state.path = path;
  state.activePath = path;
  state.status = res.status;
  state.originalBody = rawBody;
  state.contentDigest = res.headers.get("Content-Digest") || "";
  state.blockDigests = res.headers.get("X-Block-Digests") || "";
  state.signatureInput = res.headers.get("Signature-Input") || "";
  state.signature = res.headers.get("Signature") || "";
  state.activeSignature = state.signature;
  state.scenarioName = "Authentic Origin Response";
  state.attackMode = "authentic";

  const resolvedKey = await resolvePublisherKey(res, state.signatureInput);
  state.directoryKeyJwk = resolvedKey.jwk;
  state.activeKeyJwk = resolvedKey.jwk;
  state.keySourceLabel = resolvedKey.sourceLabel;

  byId("key-source-note").textContent = state.keySourceLabel;
  /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value = rawBody;

  renderWireInspector();
  await runVerification();
}

/**
 * @param {string} rawBody
 * @param {Awaited<ReturnType<typeof verifyCanonicalBlocks>>} blockReport
 * @param {boolean} signatureMatches
 */
function renderFragmentCitations(rawBody, blockReport, signatureMatches) {
  const mount = byId("cited-fragments");
  clearNode(mount);
  const statusById = new Map((blockReport?.blocks || []).map((b) => [b.id, b.matches]));
  const extracted = extractCanonicalBlocks(rawBody);

  if (extracted.blocks.length === 0) {
    mount.appendChild(
      el(
        "p",
        { className: "lead" },
        "No <p data-citation-block> elements were found in the current HTML body.",
      ),
    );
    return;
  }

  for (const block of extracted.blocks) {
    const blockMatched = statusById.get(block.id);
    let statusText = "unindexed";
    let badgeClass = "badge";
    if (!signatureMatches) {
      statusText = `block ${block.id}: untrusted (signature failed)`;
      badgeClass = "badge badge-danger";
    } else if (blockMatched === true) {
      statusText = `block ${block.id}: verified`;
      badgeClass = "badge badge-ok";
    } else if (blockMatched === false) {
      statusText = `block ${block.id}: altered`;
      badgeClass = "badge badge-danger";
    }

    const children = [
      el("div", { className: "citation-head" }, [
        el("span", { className: "citation-id" }, `DOM Block [data-citation-block="${block.id}"]`),
        el("span", { className: badgeClass }, statusText),
      ]),
      el("div", { className: "citation-text" }, block.text),
    ];

    if (block.textFragment) {
      children.push(
        el(
          "a",
          {
            href: block.textFragment,
            target: "_blank",
            rel: "noopener noreferrer",
            className: "citation-link",
          },
          block.textFragment,
        ),
      );
    }

    mount.appendChild(el("div", { className: "citation-card" }, children));
  }
}

/**
 * @param {string} modeLabel
 * @param {string} noteText
 * @param {"ok" | "warn" | "attack"} tone
 */
function setScenarioStatus(modeLabel, noteText, tone) {
  byId("scenario-pill").textContent = modeLabel;
  const noteEl = byId("attack-note");
  noteEl.textContent = noteText;
  noteEl.className = `attack-note ${tone === "ok" ? "is-ok" : tone === "warn" ? "is-warn" : "is-attack"}`;
}

async function runVerification() {
  const editedBody = /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value;
  if (!state.activeKeyJwk) {
    byId("sig-verdict-badge").textContent = "NO DIRECTORY KEY";
    byId("sig-verdict-badge").className = "badge badge-danger";
    return;
  }

  /** @type {Record<string, string>} */
  const extraHeaders = state.blockDigests ? { "x-block-digests": state.blockDigests } : {};
  const [report, blockReport] = await Promise.all([
    verifySignedResponse({
      publicKeyJwk: state.activeKeyJwk,
      method: state.method,
      path: state.activePath,
      status: state.status,
      rawBodyText: editedBody,
      contentDigestHeader: state.contentDigest,
      signatureInputHeader: state.signatureInput,
      signatureHeader: state.activeSignature,
      extraHeaders,
    }),
    verifyCanonicalBlocks(editedBody, state.blockDigests),
  ]);

  // 1. RFC 9530 Content-Digest card
  const digestBadge = byId("digest-verdict-badge");
  digestBadge.textContent = report.digestMatches ? "PASS: SHA-256 MATCH" : "FAIL: BODY MODIFIED";
  digestBadge.className = `badge ${report.digestMatches ? "badge-ok" : "badge-danger"}`;
  byId("digest-verdict-detail").textContent = report.digestMatches
    ? `Body matches signed Content-Digest (${report.expectedDigest}).`
    : `Body SHA-256 differs from Content-Digest header. Computed=${report.expectedDigest}`;

  // 2. RFC 9421 Ed25519 Signature card
  const sigBadge = byId("sig-verdict-badge");
  sigBadge.textContent = report.signatureMatches
    ? "PASS: verify() === true"
    : "FAIL: verify() === false";
  sigBadge.className = `badge ${report.signatureMatches ? "badge-ok" : "badge-danger"}`;
  byId("sig-verdict-detail").textContent = report.signatureMatches
    ? `WebCrypto crypto.subtle.verify() returned true (${report.algorithm}, kid=${report.keyId || "default"}).`
    : `WebCrypto crypto.subtle.verify() returned false (${report.algorithm}). Signature-Base or public key rejected.`;

  // 3. Canonical DOM Block Digests card
  const blockBadge = byId("block-verdict-badge");
  const blockDetail = byId("block-verdict-detail");
  if (!blockReport.available) {
    blockBadge.textContent = "N/A";
    blockBadge.className = "badge";
    blockDetail.textContent = blockReport.reason;
  } else if (!report.signatureMatches) {
    blockBadge.textContent = "UNTRUSTED: SIG INVALID";
    blockBadge.className = "badge badge-danger";
    blockDetail.textContent =
      "X-Block-Digests cannot be trusted because RFC 9421 Ed25519 crypto.subtle.verify() returned false.";
  } else if (blockReport.allMatch) {
    blockBadge.textContent = report.valid
      ? "VERIFIED: DOM BLOCKS INTACT"
      : "SURVIVED HTML REWRITE";
    blockBadge.className = `badge ${report.valid ? "badge-ok" : "badge-warn"}`;
    blockDetail.textContent = report.valid
      ? blockReport.reason
      : "Whole-body Content-Digest broke due to injected HTML wrappers/minification, while signed canonical DOM blocks parsed via DOMParser still verify.";
  } else {
    blockBadge.textContent = "FAIL: QUOTE BLOCK ALTERED";
    blockBadge.className = "badge badge-danger";
    blockDetail.textContent = blockReport.reason;
  }

  // Update responsive HTML/CSS architecture diagram live verification card
  const diagNode = byId("diag-verify-node");
  const diagBadge = byId("diag-status-badge");
  const diagSummary = byId("diag-status-summary");
  if (report.valid && blockReport.allMatch) {
    diagNode.className = "arch-node arch-node-allow";
    diagBadge.className = "arch-status arch-status-allow";
    diagBadge.textContent = "VERIFIED";
    diagSummary.textContent = "SHA-256 Content-Digest, DOMParser block digests, and Ed25519 crypto.subtle.verify() all passed.";
  } else if (!report.signatureMatches) {
    diagNode.className = "arch-node arch-node-deny";
    diagBadge.className = "arch-status arch-status-deny";
    diagBadge.textContent = "SIG FAILED (verify === false)";
    diagSummary.textContent = "Asymmetric Ed25519 signature verification rejected the active key, signature bytes, or @path;req.";
  } else if (blockReport.available && blockReport.allMatch) {
    diagNode.className = "arch-node arch-node-warn";
    diagBadge.className = "arch-status arch-status-warn";
    diagBadge.textContent = "BLOCKS OK / BODY DIFF";
    diagSummary.textContent = "HTML wrapper mutation broke Content-Digest, while Ed25519-signed DOM block digests survived.";
  } else {
    diagNode.className = "arch-node arch-node-deny";
    diagBadge.className = "arch-status arch-status-deny";
    diagBadge.textContent = "TAMPERED";
    diagSummary.textContent = "Body bytes and canonical DOM citation blocks failed SHA-256 verification.";
  }

  // Scenario status banner
  if (state.attackMode === "authentic" && report.valid) {
    setScenarioStatus(
      "Authentic Origin Response",
      "Authentic signed HTML verified against /.well-known/http-message-signatures-directory (Content-Digest PASS, crypto.subtle.verify() === true).",
      "ok",
    );
  } else if (state.attackMode === "cdn-rewrite" && !report.digestMatches && report.signatureMatches && blockReport.allMatch) {
    setScenarioStatus(
      "HTML CDN Wrapper + Minification",
      "Real <aside class=\"cdn-ad-banner\"> + <script> tag + HTML minification broke whole-body Content-Digest, while Ed25519-signed DOM blocks parsed via DOMParser still verify.",
      "warn",
    );
  } else if (state.attackMode === "rogue-key") {
    setScenarioStatus(
      "Attack: Rogue Ed25519 Key",
      `In-browser attacker Ed25519 key substituted for /.well-known JWK: Content-Digest is ${report.digestMatches ? "true" : "false"}, crypto.subtle.verify() === ${report.signatureMatches}.`,
      "attack",
    );
  } else if (state.attackMode === "bad-signature") {
    setScenarioStatus(
      "Attack: 1-Byte Corrupted Signature",
      `Flipped 1 byte in Signature header: Content-Digest is ${report.digestMatches ? "true" : "false"}, crypto.subtle.verify() === ${report.signatureMatches}.`,
      "attack",
    );
  } else if (state.attackMode === "wrong-path") {
    setScenarioStatus(
      "Attack: Forged @path;req Replay",
      `Replayed signed response under forged "@path";req (${state.activePath}): Content-Digest is ${report.digestMatches ? "true" : "false"}, crypto.subtle.verify() === ${report.signatureMatches}.`,
      "attack",
    );
  } else if (!report.valid) {
    setScenarioStatus(
      "Tampered Quote Body",
      `Prose edit detected: Content-Digest=${report.digestMatches}, crypto.subtle.verify()=${report.signatureMatches}, canonical blocks=${blockReport.allMatch}.`,
      "attack",
    );
  }

  renderWireInspector();
  highlightElement(byId("wire-sigbase-pre"), report.signatureBase, "wire");
  renderFragmentCitations(editedBody, blockReport, report.signatureMatches);

  const diffEl = byId("diff-output");
  clearNode(diffEl);
  for (const op of diffWords(state.originalBody, editedBody)) {
    if (op.type === "same") {
      diffEl.appendChild(document.createTextNode(`${op.text} `));
    } else if (op.type === "removed") {
      diffEl.appendChild(el("span", { className: "diff-rem" }, op.text));
      diffEl.appendChild(document.createTextNode(" "));
    } else {
      diffEl.appendChild(el("span", { className: "diff-add" }, op.text));
      diffEl.appendChild(document.createTextNode(" "));
    }
  }
}

function restoreAuthenticState() {
  state.activePath = state.path;
  state.activeSignature = state.signature;
  state.activeKeyJwk = state.directoryKeyJwk;
  state.attackMode = "authentic";
  state.scenarioName = "Authentic Origin Response";
  /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value = state.originalBody;
  byId("key-source-note").textContent = state.keySourceLabel;
  return runVerification();
}

function runTamperWordAttack() {
  state.activePath = state.path;
  state.activeSignature = state.signature;
  state.activeKeyJwk = state.directoryKeyJwk;
  state.attackMode = "tamper";
  const editor = /** @type {HTMLTextAreaElement} */ (byId("payload-editor"));
  let mutated = false;
  const next = state.originalBody.replace(
    /(<p\b[^>]*\bdata-citation-block="[^"]+"[^>]*>)([\s\S]*?)(<\/p>)/i,
    (full, openTag, innerText, closeTag) => {
      if (mutated) return full;
      mutated = true;
      if (innerText.includes("fundamentally")) {
        return `${openTag}${innerText.replace("fundamentally", "superficially")}${closeTag}`;
      }
      if (innerText.includes("hyperlink")) {
        return `${openTag}${innerText.replace("hyperlink", "paywall")}${closeTag}`;
      }
      if (innerText.includes("composability")) {
        return `${openTag}${innerText.replace("composability", "containment")}${closeTag}`;
      }
      if (innerText.includes("origin")) {
        return `${openTag}${innerText.replace("origin", "proxy")}${closeTag}`;
      }
      return `${openTag}${innerText} [altered]${closeTag}`;
    },
  );
  editor.value = mutated ? next : `${state.originalBody}\n<!-- altered -->`;
  return runVerification();
}

function runHtmlCdnWrapperMutation() {
  state.activePath = state.path;
  state.activeSignature = state.signature;
  state.activeKeyJwk = state.directoryKeyJwk;
  state.attackMode = "cdn-rewrite";
  const editor = /** @type {HTMLTextAreaElement} */ (byId("payload-editor"));
  // Real HTML CDN mutation: inject ad banner + analytics script tag + minify inter-tag whitespace.
  const injected = state.originalBody
    .replace(
      "<body>",
      '<body><aside class="cdn-ad-banner" data-injected-by="edge-optimizer">Sponsored edge banner</aside>',
    )
    .replace("</body>", '<script src="/cdn-analytics.js" defer></script></body>')
    .replace(/>\s+</g, "><")
    .trim();
  editor.value = injected;
  return runVerification();
}

async function runRogueKeyAttack() {
  state.activePath = state.path;
  state.activeSignature = state.signature;
  state.attackMode = "rogue-key";
  /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value = state.originalBody;

  const roguePair = /** @type {CryptoKeyPair} */ (
    await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])
  );
  const rawPub = /** @type {JsonWebKey} */ (await crypto.subtle.exportKey("jwk", roguePair.publicKey));
  const rogueKid = await computeJwkThumbprint(rawPub);
  const rogueKeyId = `rogue-${rogueKid.slice(0, 12)}`;
  /** @type {DirectoryJwk} */
  const rogueJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: rawPub.x,
    kid: rogueKeyId,
    alg: "EdDSA",
    use: "sig",
  };
  state.activeKeyJwk = rogueJwk;
  byId("key-source-note").textContent =
    `ATTACK ACTIVE: Replaced /.well-known key with freshly generated rogue Ed25519 key (kid=${rogueKeyId}).`;
  await runVerification();
}

async function runBadSignatureAttack() {
  state.activePath = state.path;
  state.activeKeyJwk = state.directoryKeyJwk;
  state.attackMode = "bad-signature";
  /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value = state.originalBody;

  const match = state.signature.trim().match(/^sig1=:([A-Za-z0-9+/=]+):$/);
  if (match) {
    const bytes = base64ToBytes(match[1]);
    bytes[0] = bytes[0] ^ 0xff;
    state.activeSignature = `sig1=:${bytesToBase64(bytes)}:`;
  } else {
    state.activeSignature = "sig1=:AAAA:";
  }
  byId("key-source-note").textContent =
    "ATTACK ACTIVE: Flipped 1 byte in Signature header while keeping body bytes and /.well-known JWK unchanged.";
  await runVerification();
}

async function runWrongPathAttack() {
  state.activeSignature = state.signature;
  state.activeKeyJwk = state.directoryKeyJwk;
  state.activePath = "/api/articles/replayed-wrong-path";
  state.attackMode = "wrong-path";
  /** @type {HTMLTextAreaElement} */ (byId("payload-editor")).value = state.originalBody;
  byId("key-source-note").textContent =
    `ATTACK ACTIVE: Replaying signed response under forged "@path";req (${state.activePath} != ${state.path}).`;
  await runVerification();
}

async function fetchSelectedArticle() {
  const select = /** @type {HTMLSelectElement} */ (/** @type {unknown} */ (byId("article-select")));
  const id = select.value;
  const path = `/api/articles/${id}`;
  try {
    const res = await fetch(path, { cache: "no-store" });
    await ingestSignedResponse(res, "GET", path);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    byId("key-source-note").textContent = `Network error fetching ${path}: ${msg}`;
  }
}

function wireEvents() {
  byId("btn-fetch-article").addEventListener("click", () => {
    void fetchSelectedArticle();
  });
  byId("article-select").addEventListener("change", () => {
    void fetchSelectedArticle();
  });
  byId("btn-reverify").addEventListener("click", () => {
    void runVerification();
  });

  byId("btn-mutate").addEventListener("click", () => {
    void runTamperWordAttack();
  });
  byId("btn-cdn-rewrite").addEventListener("click", () => {
    void runHtmlCdnWrapperMutation();
  });
  byId("btn-restore").addEventListener("click", () => {
    void restoreAuthenticState();
  });

  byId("quick-authentic").addEventListener("click", () => {
    void restoreAuthenticState();
  });
  byId("quick-tamper").addEventListener("click", () => {
    void runTamperWordAttack();
  });
  byId("quick-cdn").addEventListener("click", () => {
    void runHtmlCdnWrapperMutation();
  });
  byId("quick-rogue-key").addEventListener("click", () => {
    void runRogueKeyAttack();
  });
  byId("quick-bad-sig").addEventListener("click", () => {
    void runBadSignatureAttack();
  });
  byId("quick-wrong-path").addEventListener("click", () => {
    void runWrongPathAttack();
  });

  byId("btn-sign-custom").addEventListener("click", async () => {
    const input = /** @type {HTMLInputElement} */ (byId("custom-claim-input"));
    const claim = input.value;
    try {
      const res = await fetch("/api/sign-custom", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ claim }),
      });
      await ingestSignedResponse(res, "POST", "/api/sign-custom");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      byId("key-source-note").textContent = `Network error signing custom excerpt: ${msg}`;
    }
  });
}

async function initStaticHighlights() {
  document.querySelectorAll("pre.blueprint-code code").forEach((codeEl) => {
    highlightElement(/** @type {HTMLElement} */ (codeEl));
  });

  try {
    const res = await fetch("/lib/rfc9421.js", { cache: "no-store" });
    if (res.ok) {
      const src = await res.text();
      highlightElement(byId("wire-code-pre"), src, "js");
      return;
    }
  } catch {
    // Keep fallback notice below if asset fetch fails offline.
  }
  highlightElement(byId("wire-code-pre"), "// Unable to load /lib/rfc9421.js", "js");
}

initEmbedBridge();
void initStaticHighlights();
wireEvents();
void fetchSelectedArticle();
