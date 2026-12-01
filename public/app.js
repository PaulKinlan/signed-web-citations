import {
  diffWords,
  extractKeyIdFromSignatureInput,
  verifyCanonicalBlocks,
  verifySignedResponse,
} from "/lib/verifier.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const state = {
  method: "GET",
  path: "/api/articles/hypermedia",
  originalBody: "",
  contentDigest: "",
  blockDigests: "",
  signatureInput: "",
  signature: "",
  publicKeyJwk: null,
  keySourceLabel: "",
};

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else node.setAttribute(k, String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

async function resolvePublisherKey(res, signatureInput) {
  const kid = extractKeyIdFromSignatureInput(signatureInput);
  const directoryPath =
    res.headers.get("X-Key-Directory") || "/.well-known/http-message-signatures-directory";
  const headerJwkRaw = res.headers.get("X-Signature-Key-Jwk");
  const headerJwk = headerJwkRaw ? JSON.parse(headerJwkRaw) : null;

  try {
    const dirRes = await fetch(directoryPath, { cache: "no-store" });
    if (dirRes.ok) {
      const dirPayload = await dirRes.json();
      const keys = Array.isArray(dirPayload?.keys) ? dirPayload.keys : [];
      const matched = keys.find((k) => !kid || k.kid === kid) || keys[0] || null;
      if (matched) {
        // In multi-isolate edge runtimes with ephemeral keys, detect if the directory hit a different isolate.
        if (headerJwk && (matched.x !== headerJwk.x || matched.y !== headerJwk.y)) {
          return {
            jwk: headerJwk,
            sourceLabel: `Key directory (${directoryPath}) returned a different isolate's ephemeral key; verifying against response X-Signature-Key-Jwk (kid=${kid || "unknown"}).`,
          };
        }
        return {
          jwk: matched,
          sourceLabel: `Public JWK loaded from ${directoryPath} (kid=${matched.kid || kid || "default"}, alg=${matched.alg || "ES256"}).`,
        };
      }
    }
  } catch {
    // Fall back to response JWK header if directory fetch fails.
  }

  return {
    jwk: headerJwk,
    sourceLabel: `Public JWK loaded from X-Signature-Key-Jwk fallback (kid=${kid || "default"}).`,
  };
}

async function ingestSignedResponse(res, method, path) {
  const rawBody = await res.text();
  state.method = method;
  state.path = path;
  state.originalBody = rawBody;
  state.contentDigest = res.headers.get("Content-Digest") || "";
  state.blockDigests = res.headers.get("X-Block-Digests") || "";
  state.signatureInput = res.headers.get("Signature-Input") || "";
  state.signature = res.headers.get("Signature") || "";

  const resolvedKey = await resolvePublisherKey(res, state.signatureInput);
  state.publicKeyJwk = resolvedKey.jwk;
  state.keySourceLabel = resolvedKey.sourceLabel;

  document.getElementById("key-source-note").textContent = state.keySourceLabel;
  document.getElementById("payload-editor").value = rawBody;

  const wireHeadersText = [
    `${method} ${path} HTTP/2 ${res.status}`,
    `Content-Digest: ${state.contentDigest}`,
    ...(state.blockDigests ? [`X-Block-Digests: ${state.blockDigests}`] : []),
    `Signature-Input: ${state.signatureInput}`,
    `Signature: ${state.signature}`,
    `X-Key-Directory: ${res.headers.get("X-Key-Directory") || ""}`,
  ].join("\n");
  highlightElement(document.getElementById("wire-headers-pre"), wireHeadersText, "wire");
  highlightElement(
    document.getElementById("wire-jwk-pre"),
    state.publicKeyJwk ? JSON.stringify(state.publicKeyJwk, null, 2) : "{}",
    "json",
  );

  await runVerification();
}

function renderFragmentCitations(rawBody, blockReport) {
  const mount = document.getElementById("cited-fragments");
  clearNode(mount);
  const statusById = new Map((blockReport?.blocks || []).map((b) => [b.id, b.matches]));

  try {
    const parsed = JSON.parse(rawBody);
    if (Array.isArray(parsed.paragraphs)) {
      for (const p of parsed.paragraphs) {
        const blockMatched = statusById.get(p.id);
        const statusText =
          blockMatched === undefined
            ? "unindexed"
            : blockMatched
              ? `block ${p.id}: verified`
              : `block ${p.id}: modified`;
        const badgeClass =
          blockMatched === false ? "badge badge-danger" : "badge badge-ok";
        mount.appendChild(
          el("div", { className: "citation-card" }, [
            el("div", { className: "citation-head" }, [
              el("span", { className: "citation-id" }, `Block #${p.id}`),
              el("span", { className: badgeClass }, statusText),
            ]),
            el("div", { className: "citation-text" }, p.text),
            el(
              "a",
              {
                href: p.textFragment,
                target: "_blank",
                rel: "noopener",
                className: "citation-link",
              },
              p.textFragment,
            ),
          ]),
        );
      }
    }
  } catch {
    mount.appendChild(
      el(
        "p",
        { className: "lead" },
        "Edited payload is no longer valid JSON; Text Fragment citation blocks could not be parsed.",
      ),
    );
  }
}

async function runVerification() {
  const editedBody = document.getElementById("payload-editor").value;
  if (!state.publicKeyJwk) return;

  const extraHeaders = state.blockDigests ? { "x-block-digests": state.blockDigests } : {};
  const [report, blockReport] = await Promise.all([
    verifySignedResponse({
      publicKeyJwk: state.publicKeyJwk,
      method: state.method,
      path: state.path,
      rawBodyText: editedBody,
      contentDigestHeader: state.contentDigest,
      signatureInputHeader: state.signatureInput,
      signatureHeader: state.signature,
      extraHeaders,
    }),
    verifyCanonicalBlocks(editedBody, state.blockDigests),
  ]);

  const badge = document.getElementById("verdict-badge");
  badge.textContent = report.valid ? "VERIFIED: ORIGIN AUTHENTIC" : "FAILED: BYTES CHANGED";
  badge.className = `badge ${report.valid ? "badge-ok" : "badge-danger"}`;
  document.getElementById("verdict-detail").textContent =
    `${report.reason} Computed=${report.expectedDigest}`;

  const blockBadge = document.getElementById("block-verdict-badge");
  const blockDetail = document.getElementById("block-verdict-detail");
  if (!blockReport.available) {
    blockBadge.textContent = "N/A";
    blockBadge.className = "badge";
    blockDetail.textContent = blockReport.reason;
  } else if (blockReport.allMatch && report.signatureMatches) {
    blockBadge.textContent = report.valid
      ? "VERIFIED: BLOCKS INTACT"
      : "SURVIVED REWRITE: BLOCKS INTACT";
    blockBadge.className = `badge ${report.valid ? "badge-ok" : "badge-warn"}`;
    blockDetail.textContent = report.valid
      ? blockReport.reason
      : "Whole-body Content-Digest broke due to formatting/wrapper edits, while signed canonical X-Block-Digests still match every quoted passage.";
  } else {
    blockBadge.textContent = "FAILED: QUOTE ALTERED";
    blockBadge.className = "badge badge-danger";
    blockDetail.textContent = blockReport.reason;
  }

  const diagBox = document.getElementById("diag-verify-box");
  const diagTxt = document.getElementById("diag-status-txt");
  if (report.valid) {
    diagBox.setAttribute("fill", "#dcfce7");
    diagBox.setAttribute("stroke", "#15803d");
    diagTxt.setAttribute("fill", "#15803d");
    diagTxt.textContent = "VERIFIED";
  } else if (blockReport.available && blockReport.allMatch && report.signatureMatches) {
    diagBox.setAttribute("fill", "#fef3c7");
    diagBox.setAttribute("stroke", "#b45309");
    diagTxt.setAttribute("fill", "#b45309");
    diagTxt.textContent = "BLOCKS OK / BODY DIFF";
  } else {
    diagBox.setAttribute("fill", "#fee2e2");
    diagBox.setAttribute("stroke", "#b91c1c");
    diagTxt.setAttribute("fill", "#b91c1c");
    diagTxt.textContent = "TAMPERED";
  }

  highlightElement(document.getElementById("wire-sigbase-pre"), report.signatureBase, "wire");
  renderFragmentCitations(editedBody, blockReport);

  const diffEl = document.getElementById("diff-output");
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

async function fetchSelectedArticle() {
  const id = document.getElementById("article-select").value;
  const path = `/api/articles/${id}`;
  const res = await fetch(path, { cache: "no-store" });
  await ingestSignedResponse(res, "GET", path);
}

function wireEvents() {
  document.getElementById("btn-fetch-article").addEventListener("click", fetchSelectedArticle);
  document.getElementById("btn-reverify").addEventListener("click", runVerification);

  document.getElementById("btn-mutate").addEventListener("click", () => {
    const editor = document.getElementById("payload-editor");
    if (editor.value.includes("one")) {
      editor.value = editor.value.replace("one", "zero");
    } else if (editor.value.includes("opaque")) {
      editor.value = editor.value.replace("opaque", "shared");
    } else if (editor.value.includes("origin")) {
      editor.value = editor.value.replace("origin", "proxy");
    } else {
      editor.value = `${editor.value} [altered]`;
    }
    runVerification();
  });

  document.getElementById("btn-cdn-rewrite").addEventListener("click", () => {
    const editor = document.getElementById("payload-editor");
    try {
      const parsed = JSON.parse(state.originalBody);
      parsed._cdnWrapper = {
        injectedBy: "edge-optimizer",
        adSlotId: "banner-top-01",
      };
      // Compact JSON serialization simulates CDN minification + wrapper injection without altering paragraph prose.
      editor.value = JSON.stringify(parsed);
    } catch {
      editor.value = `${state.originalBody}\n`;
    }
    runVerification();
  });

  document.getElementById("btn-restore").addEventListener("click", () => {
    document.getElementById("payload-editor").value = state.originalBody;
    runVerification();
  });

  document.getElementById("btn-sign-custom").addEventListener("click", async () => {
    const claim = document.getElementById("custom-claim-input").value;
    const res = await fetch("/api/sign-custom", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ claim }),
    });
    await ingestSignedResponse(res, "POST", "/api/sign-custom");
  });
}

function initStaticHighlights() {
  document.querySelectorAll("pre.blueprint-code code").forEach((codeEl) => {
    highlightElement(codeEl);
  });

  const verifierSnippet = [
    "// public/lib/verifier.js — executed in client browser",
    "const expectedDigest = await computeContentDigest(rawBody);",
    "const signatureBase = buildSignatureBase([",
    '  ["@method", method],',
    '  ["@path", path],',
    '  ["content-digest", contentDigestHeader],',
    '  ["x-block-digests", blockDigestsHeader],',
    "], sigParams);",
    "const valid = await crypto.subtle.verify(",
    '  { name: "ECDSA", hash: "SHA-256" },',
    "  publicKey,",
    "  sigBytes,",
    "  new TextEncoder().encode(signatureBase),",
    ");",
  ].join("\n");
  highlightElement(document.getElementById("wire-code-pre"), verifierSnippet, "js");
}

initStaticHighlights();
wireEvents();
fetchSelectedArticle();
