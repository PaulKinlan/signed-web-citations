import { CITATIONS, VERDICT_BADGES, verifyCitation } from "./veriquote-core.js";

/**
 * @typedef {{
 *   body: string,
 *   status: number,
 *   headers: { contentDigest: string, signatureInput: string, signature: string, blockDigests: string },
 * }} OriginResponse
 */

/**
 * @type {{
 *   directoryJwk: (JsonWebKey & { kid?: string }) | null,
 *   responses: Map<string, OriginResponse>,
 *   errors: Map<string, string>,
 *   results: Map<number, import("./veriquote-core.js").CitationResult>,
 *   openDiffs: Set<number>,
 *   openChecks: Set<number>,
 *   runId: number,
 * }}
 */
const app = {
  directoryJwk: null,
  responses: new Map(),
  errors: new Map(),
  results: new Map(),
  openDiffs: new Set(),
  openChecks: new Set(),
  runId: 0,
};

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
 * @param {string} tag
 * @param {Record<string, string>} [attrs]
 * @param {Array<Node | string | null | undefined> | Node | string} [children]
 * @returns {HTMLElement}
 */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") node.className = v;
    else node.setAttribute(k, v);
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

/**
 * @param {string} value
 * @param {number} [max]
 */
function shorten(value, max = 16) {
  if (!value) return "(none)";
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

/** @param {number} n */
function isSimulated(n) {
  const spec = CITATIONS.find((c) => c.n === n);
  if (!spec || !spec.simulation) return false;
  const toggleId = spec.simulation === "rogue-edit" ? "toggle-rogue" : "toggle-cdn";
  return /** @type {HTMLInputElement} */ (byId(toggleId)).checked;
}

async function loadDirectoryKey() {
  const pill = byId("key-pill");
  try {
    const res = await fetch("/.well-known/http-message-signatures-directory", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    const key = Array.isArray(payload?.keys) ? payload.keys[0] : null;
    app.directoryJwk = key || null;
    pill.textContent = key
      ? `Publisher key ${shorten(key.kid || "", 12)} · from /.well-known`
      : "No key in publisher directory";
    pill.className = key ? "vq-key-pill is-ok" : "vq-key-pill is-fail";
  } catch (err) {
    app.directoryJwk = null;
    pill.textContent = `Publisher key unavailable (${err instanceof Error ? err.message : String(err)})`;
    pill.className = "vq-key-pill is-fail";
  }
}

async function loadOriginResponses() {
  app.responses.clear();
  app.errors.clear();
  const ids = [...new Set(CITATIONS.map((c) => c.articleId))];
  await Promise.all(
    ids.map(async (id) => {
      try {
        const res = await fetch(`/api/articles/${id}`, { cache: "no-store" });
        const body = await res.text();
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        app.responses.set(id, {
          body,
          status: res.status,
          headers: {
            contentDigest: res.headers.get("Content-Digest") || "",
            signatureInput: res.headers.get("Signature-Input") || "",
            signature: res.headers.get("Signature") || "",
            blockDigests: res.headers.get("X-Block-Digests") || "",
          },
        });
      } catch (err) {
        app.errors.set(id, err instanceof Error ? err.message : String(err));
      }
    }),
  );
}

async function verifyAll() {
  const runId = ++app.runId;
  const entries = await Promise.all(
    CITATIONS.map(async (spec) => {
      const origin = app.responses.get(spec.articleId);
      if (!origin) return /** @type {const} */ ([spec.n, null]);
      const result = await verifyCitation({
        spec,
        simulate: isSimulated(spec.n),
        originalBody: origin.body,
        headers: origin.headers,
        status: origin.status,
        directoryJwk: app.directoryJwk,
      });
      return /** @type {const} */ ([spec.n, result]);
    }),
  );
  if (runId !== app.runId) return;
  app.results.clear();
  for (const [n, result] of entries) {
    if (result) app.results.set(n, result);
  }
  renderAll();
}

/**
 * @param {import("./veriquote-core.js").CitationResult} result
 * @returns {Array<[string, string]>}
 */
function replacementsFromDiff(result) {
  /** @type {Array<[string, string]>} */
  const pairs = [];
  const ops = result.diff;
  for (let i = 0; i < ops.length - 1; i += 1) {
    if (ops[i].type === "removed" && ops[i + 1].type === "added") {
      pairs.push([ops[i].text, ops[i + 1].text]);
    }
  }
  return pairs;
}

/**
 * @param {import("./veriquote-core.js").CitationResult | undefined} result
 * @param {string | undefined} error
 * @returns {{ label: string, tone: string }}
 */
function badgeFor(result, error) {
  if (error) return { label: "Origin Unreachable ✕", tone: "fail" };
  if (!result) return { label: "Verifying…", tone: "pending" };
  return VERDICT_BADGES[result.verdict];
}

function renderAll() {
  const list = byId("citation-list");
  while (list.firstChild) list.removeChild(list.firstChild);

  /** @type {Record<string, number>} */
  const counts = {};
  for (const spec of CITATIONS) {
    const result = app.results.get(spec.n);
    const error = app.errors.get(spec.articleId);
    const badge = badgeFor(result, error);
    const key = error ? "error" : result ? result.verdict : "pending";
    counts[key] = (counts[key] || 0) + 1;
    list.appendChild(renderCard(spec, result, error, badge));
    renderInline(spec.n, result, badge.tone);
  }
  renderSummary(counts);
}

/**
 * @param {import("./veriquote-core.js").CitationSpec} spec
 * @param {import("./veriquote-core.js").CitationResult | undefined} result
 * @param {string | undefined} error
 * @param {{ label: string, tone: string }} badge
 */
function renderCard(spec, result, error, badge) {
  const diffOpen = app.openDiffs.has(spec.n) && result?.verdict === "altered";
  const diffId = `diff-${spec.n}`;

  /** @type {HTMLElement} */
  let badgeEl;
  if (result?.verdict === "altered") {
    badgeEl = el(
      "button",
      {
        type: "button",
        className: `vq-badge is-${badge.tone}`,
        "aria-expanded": String(diffOpen),
        "aria-controls": diffId,
      },
      badge.label,
    );
    badgeEl.addEventListener("click", () => {
      if (app.openDiffs.has(spec.n)) app.openDiffs.delete(spec.n);
      else app.openDiffs.add(spec.n);
      renderAll();
    });
  } else {
    badgeEl = el("span", { className: `vq-badge is-${badge.tone}` }, badge.label);
  }

  const head = el("div", { className: "vq-card-head" }, [
    el("span", { className: "vq-card-num" }, `[${spec.n}]`),
    el("span", { className: "vq-card-source" }, [
      el("a", { href: spec.sourceUrl, target: "_blank", rel: "noopener noreferrer" }, spec.sourceTitle),
      el("span", { className: "vq-card-host" }, new URL(spec.sourceUrl).host),
    ]),
    badgeEl,
  ]);

  const quote = el(
    "blockquote",
    { className: "vq-quote", cite: spec.sourceUrl },
    error ? `Could not fetch /api/articles/${spec.articleId}: ${error}` : result ? result.quoteText : "Fetching signed paragraph…",
  );

  const children = [head, quote];

  if (result) {
    const actions = el("div", { className: "vq-card-actions" });
    if (result.textFragment) {
      actions.appendChild(
        el(
          "a",
          { className: "vq-jump", href: result.textFragment, target: "_blank", rel: "noopener noreferrer" },
          ["Jump to Source (", el("code", {}, "#:~:text="), ") ↗"],
        ),
      );
    }
    if (spec.simulation && isSimulated(spec.n)) {
      actions.appendChild(
        el(
          "span",
          { className: "vq-sim-note" },
          spec.simulation === "rogue-edit" ? "Simulated: aggregator rewrote one word" : "Simulated: CDN injected ad wrapper + script",
        ),
      );
    }
    children.push(actions);

    if (result.verdict === "altered") {
      const diffBox = el("div", { id: diffId, className: "vq-diff" });
      diffBox.hidden = !diffOpen;
      diffBox.appendChild(el("p", { className: "vq-diff-label" }, "Origin-signed paragraph vs. aggregator quote (struck-through green = origin word, red = aggregator replacement):"));
      const line = el("p", { className: "vq-diff-line" });
      for (const op of result.diff) {
        if (op.type === "same") line.appendChild(document.createTextNode(`${op.text} `));
        else {
          line.appendChild(el(op.type === "removed" ? "del" : "ins", { className: `vq-diff-${op.type}` }, op.text));
          line.appendChild(document.createTextNode(" "));
        }
      }
      diffBox.appendChild(line);
      children.push(diffBox);
    }

    const checks = el("dl", { className: "vq-checks-list" }, [
      el("dt", {}, "Publisher key (kid)"),
      el("dd", {}, el("code", {}, `${shorten(result.directoryKid || "", 20)} ${result.signatureKeyId === result.directoryKid ? "= Signature-Input keyid" : "≠ Signature-Input keyid"}`)),
      el("dt", {}, "Ed25519 signature"),
      el("dd", {}, el("code", {}, `crypto.subtle.verify() === ${result.signatureMatches}`)),
      el("dt", {}, "Whole-body Content-Digest"),
      el("dd", {}, el("code", {}, result.digestMatches ? "exact match" : `mismatch (computed ${shorten(result.expectedDigest, 22)})`)),
      el("dt", {}, `Paragraph digest (${spec.blockId})`),
      el("dd", {}, el("code", {}, result.blockMatches ? "matches X-Block-Digests" : "does not match X-Block-Digests")),
    ]);
    const details = /** @type {HTMLDetailsElement} */ (
      el("details", { className: "vq-checks" }, [el("summary", {}, "Verification details"), checks])
    );
    details.open = app.openChecks.has(spec.n);
    details.addEventListener("toggle", () => {
      if (details.open) app.openChecks.add(spec.n);
      else app.openChecks.delete(spec.n);
    });
    children.push(details);
  }

  return el("li", { id: `cite-${spec.n}`, className: `vq-card is-${badge.tone}` }, children);
}

/**
 * Updates inline quotes and [n] markers in the answer to mirror the citation verdict.
 * @param {number} n
 * @param {import("./veriquote-core.js").CitationResult | undefined} result
 * @param {string} tone
 */
function renderInline(n, result, tone) {
  const replacements = result && result.verdict === "altered" ? replacementsFromDiff(result) : [];
  const quotes = /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll(`[data-cite="${n}"]`));
  quotes.forEach((q) => {
    if (!q.dataset.original) q.dataset.original = q.textContent || "";
    let text = q.dataset.original;
    for (const [from, to] of replacements) text = text.replace(from, to);
    q.textContent = text;
    q.className = `vq-inline-quote is-${tone}`;
  });
  const markers = /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll(`[data-marker="${n}"]`));
  markers.forEach((m) => {
    m.className = `vq-marker is-${tone}`;
  });
}

/**
 * @param {Record<string, number>} counts
 */
function renderSummary(counts) {
  const parts = [];
  if (counts.verified) parts.push(`${counts.verified} verified from origin`);
  if (counts["intact-wrapped"]) parts.push(`${counts["intact-wrapped"]} intact under a CDN wrapper`);
  if (counts.altered) parts.push(`${counts.altered} altered`);
  if (counts["rejected-key"] || counts["rejected-signature"]) {
    parts.push(`${(counts["rejected-key"] || 0) + (counts["rejected-signature"] || 0)} rejected`);
  }
  if (counts.error) parts.push(`${counts.error} unreachable`);
  if (counts.pending) parts.push(`${counts.pending} verifying`);
  const summary = byId("summary-text");
  summary.textContent = `${CITATIONS.length} citations: ${parts.join(", ")}.`;
  const bar = summary.parentElement;
  if (bar) {
    const anyFail = Boolean(counts.altered || counts["rejected-key"] || counts["rejected-signature"] || counts.error);
    bar.className = `vq-summary-bar ${anyFail ? "is-fail" : counts["intact-wrapped"] ? "is-wrapped" : counts.pending ? "" : "is-ok"}`;
  }
}

async function refreshAll() {
  app.results.clear();
  renderAll();
  await Promise.all([loadDirectoryKey(), loadOriginResponses()]);
  await verifyAll();
}

function wireEvents() {
  for (const id of ["toggle-rogue", "toggle-cdn"]) {
    byId(id).addEventListener("change", () => {
      void verifyAll();
    });
  }
  byId("btn-reverify").addEventListener("click", () => {
    void refreshAll();
  });
}

wireEvents();
void refreshAll();
