import { diffWords, verifySignedResponse } from "/lib/verifier.js";

const state = {
  method: "GET",
  path: "/api/articles/hypermedia",
  originalBody: "",
  contentDigest: "",
  signatureInput: "",
  signature: "",
  publicKeyJwk: null,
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

async function ingestSignedResponse(res, method, path) {
  const rawBody = await res.text();
  state.method = method;
  state.path = path;
  state.originalBody = rawBody;
  state.contentDigest = res.headers.get("Content-Digest") || "";
  state.signatureInput = res.headers.get("Signature-Input") || "";
  state.signature = res.headers.get("Signature") || "";
  const jwkHeader = res.headers.get("X-Signature-Key-Jwk");
  state.publicKeyJwk = jwkHeader ? JSON.parse(jwkHeader) : null;

  document.getElementById("payload-editor").value = rawBody;
  document.getElementById("wire-headers-pre").textContent = [
    `${method} ${path} HTTP/2 ${res.status}`,
    `Content-Digest: ${state.contentDigest}`,
    `Signature-Input: ${state.signatureInput}`,
    `Signature: ${state.signature}`,
    `X-Key-Directory: ${res.headers.get("X-Key-Directory") || ""}`,
  ].join("\n");

  renderFragmentCitations(rawBody);
  await runVerification();
}

function renderFragmentCitations(rawBody) {
  const mount = document.getElementById("cited-fragments");
  clearNode(mount);
  try {
    const parsed = JSON.parse(rawBody);
    if (Array.isArray(parsed.paragraphs)) {
      for (const p of parsed.paragraphs) {
        mount.appendChild(
          el("div", { style: "padding:8px 10px;border-left:3px solid var(--accent);margin-bottom:8px;background:var(--surface-subtle)" }, [
            el("div", { style: "font-size:0.88rem;margin-bottom:4px" }, p.text),
            el("a", { href: p.textFragment, target: "_blank", rel: "noopener", style: "font-size:0.78rem" }, p.textFragment),
          ]),
        );
      }
    }
  } catch {}
}

async function runVerification() {
  const editedBody = document.getElementById("payload-editor").value;
  if (!state.publicKeyJwk) return;

  const report = await verifySignedResponse({
    publicKeyJwk: state.publicKeyJwk,
    method: state.method,
    path: state.path,
    rawBodyText: editedBody,
    contentDigestHeader: state.contentDigest,
    signatureInputHeader: state.signatureInput,
    signatureHeader: state.signature,
  });

  const badge = document.getElementById("verdict-badge");
  badge.textContent = report.valid ? "VERIFIED: ORIGIN AUTHENTIC" : "FAILED: BYTES TAMPERED";
  badge.className = `badge ${report.valid ? "badge-ok" : "badge-danger"}`;
  document.getElementById("verdict-detail").textContent =
    `${report.reason} Computed digest=${report.expectedDigest}`;

  const diagBox = document.getElementById("diag-verify-box");
  const diagTxt = document.getElementById("diag-status-txt");
  diagBox.setAttribute("fill", report.valid ? "#dcfce7" : "#fee2e2");
  diagBox.setAttribute("stroke", report.valid ? "#15803d" : "#b91c1c");
  diagTxt.setAttribute("fill", report.valid ? "#15803d" : "#b91c1c");
  diagTxt.textContent = report.valid ? "VERIFIED" : "TAMPERED";

  document.getElementById("wire-sigbase-pre").textContent = report.signatureBase;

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

document.getElementById("btn-fetch-article").addEventListener("click", fetchSelectedArticle);
document.getElementById("btn-reverify").addEventListener("click", runVerification);

document.getElementById("btn-mutate").addEventListener("click", () => {
  const editor = document.getElementById("payload-editor");
  editor.value = editor.value.includes("one")
    ? editor.value.replace("one", "zero")
    : `${editor.value}\n// subtle injected alteration`;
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

document.getElementById("wire-code-pre").textContent = [
  "// public/lib/verifier.js — executed in client browser",
  "const digest = await crypto.subtle.digest('SHA-256', encode(rawBody));",
  "const signatureBase = [",
  "  `\"@method\": ${method}`,",
  "  `\"@path\": ${path}`,",
  "  `\"content-digest\": ${digestHeader}`,",
  "  `\"@signature-params\": ${sigParams}`",
  "].join('\\n');",
  "const valid = await crypto.subtle.verify(",
  "  { name: 'ECDSA', hash: 'SHA-256' }, publicKey, sigBytes, encode(signatureBase)",
  ");",
].join("\n");

fetchSelectedArticle();
