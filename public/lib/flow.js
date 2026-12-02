/**
 * Pure decision logic for the end-to-end verification flow chart.
 *
 * The browser verifier runs three sequential gates:
 *   Gate 1  — trust anchor: the verifying key must be the publisher key from
 *             /.well-known/http-message-signatures-directory and match the
 *             Signature-Input keyid.
 *   Gate 2  — RFC 9421 Ed25519 signature over @status, @method;req, @path;req,
 *             content-digest and x-block-digests.
 *   Gate 3A — RFC 9530 whole-body Content-Digest. Exact match ends the run.
 *   Gate 3B — per-paragraph X-Block-Digests parsed via DOMParser (fallback).
 *
 * This module has no DOM access so it can run under node:test.
 */

/** @typedef {"idle" | "pass" | "warn" | "fail" | "skipped"} FlowTone */
/** @typedef {"none" | "tamper" | "cdn-rewrite" | "rogue-key" | "bad-signature" | "wrong-path" | "manual"} TransitModification */
/** @typedef {{ tone: FlowTone, pill: string }} FlowNodeState */

/**
 * @typedef {{
 *   loaded: boolean,
 *   transit: TransitModification,
 *   signatureKeyId: string | null,
 *   directoryKid: string | null,
 *   activeKid: string | null,
 *   signatureMatches: boolean,
 *   digestMatches: boolean,
 *   blocksAvailable: boolean,
 *   blocksAllMatch: boolean,
 * }} FlowInput
 */

/**
 * @typedef {{
 *   nodes: Record<string, FlowNodeState>,
 *   edges: Record<string, FlowTone>,
 *   outcome: string | null,
 *   decidingNode: string | null,
 * }} FlowPath
 */

/**
 * @typedef {{
 *   scenarioLabel: string,
 *   transit: TransitModification,
 *   method: string,
 *   signedPath: string,
 *   activePath: string,
 *   status: number,
 *   signatureKeyId: string | null,
 *   directoryKid: string | null,
 *   activeKid: string | null,
 *   keySourceLabel: string,
 *   coveredComponents: string[],
 *   contentDigestHeader: string,
 *   computedDigest: string,
 *   signature: string,
 *   originalSignature: string,
 *   bodyLength: number,
 *   originalBodyLength: number,
 *   blocksAvailable: boolean,
 *   blocks: Array<{ id: string, matches: boolean }>,
 *   textFragment: string | null,
 *   signatureMatches: boolean,
 *   digestMatches: boolean,
 * }} FlowSnapshot
 */

export const FLOW_NODE_IDS = [
  "origin",
  "transit",
  "gate1",
  "gate2",
  "gate3a",
  "gate3b",
  "out-rogue",
  "out-sig",
  "out-verified",
  "out-quote",
  "out-tampered",
];

export const FLOW_EDGE_IDS = [
  "e-origin-transit",
  "e-transit-gate1",
  "e-g1-no",
  "e-g1-yes",
  "e-g2-no",
  "e-g2-yes",
  "e-g3a-yes",
  "e-g3a-no",
  "e-g3b-yes",
  "e-g3b-no",
];

/** @type {Record<TransitModification, string>} */
export const TRANSIT_LABELS = {
  none: "None: bytes, headers, key and path forwarded unchanged",
  tamper: "(a) One word replaced inside a signed paragraph",
  "cdn-rewrite": "(b) CDN ad wrapper + script injected, whitespace minified",
  "rogue-key": "(c) Verifying key swapped for an attacker Ed25519 key",
  "bad-signature": "(d) One byte flipped in the Signature header",
  "wrong-path": "(e) Signed response replayed under a different URL path",
  manual: "Manual HTML edit in the payload editor",
};

/**
 * Gate 1: the verifying key must be the directory key and match Signature-Input keyid.
 * @param {Pick<FlowInput, "activeKid" | "directoryKid" | "signatureKeyId">} input
 */
export function passesTrustAnchor(input) {
  if (!input.activeKid || !input.directoryKid) return false;
  if (input.activeKid !== input.directoryKid) return false;
  return !input.signatureKeyId || input.signatureKeyId === input.activeKid;
}

/**
 * Computes which nodes and edges the verifier traversed, and their tones.
 * @param {FlowInput} input
 * @returns {FlowPath}
 */
export function computeFlowPath(input) {
  /** @type {Record<string, FlowNodeState>} */
  const nodes = {};
  /** @type {Record<string, FlowTone>} */
  const edges = {};
  const loaded = Boolean(input.loaded);

  for (const id of FLOW_NODE_IDS) {
    nodes[id] = loaded ? { tone: "skipped", pill: "SKIPPED" } : { tone: "idle", pill: "WAITING" };
  }
  for (const id of FLOW_EDGE_IDS) edges[id] = loaded ? "skipped" : "idle";
  if (!loaded) return { nodes, edges, outcome: null, decidingNode: null };

  nodes.origin = { tone: "pass", pill: "SIGNED" };
  edges["e-origin-transit"] = "pass";

  const altered = input.transit !== "none";
  nodes.transit = altered ? { tone: "warn", pill: "ALTERED" } : { tone: "pass", pill: "UNCHANGED" };
  edges["e-transit-gate1"] = altered ? "warn" : "pass";

  /** @param {string} outcome @param {FlowTone} tone @param {string} decidingNode */
  const finish = (outcome, tone, decidingNode) => {
    nodes[outcome] = { tone, pill: "RESULT" };
    return { nodes, edges, outcome, decidingNode };
  };

  // Gate 1 — trust anchor
  if (!passesTrustAnchor(input)) {
    nodes.gate1 = { tone: "fail", pill: "CAUGHT HERE" };
    edges["e-g1-no"] = "fail";
    return finish("out-rogue", "fail", "gate1");
  }
  nodes.gate1 = { tone: "pass", pill: "PASSED" };
  edges["e-g1-yes"] = "pass";

  // Gate 2 — Ed25519 signature with ;req binding
  if (!input.signatureMatches) {
    nodes.gate2 = { tone: "fail", pill: "CAUGHT HERE" };
    edges["e-g2-no"] = "fail";
    return finish("out-sig", "fail", "gate2");
  }
  nodes.gate2 = { tone: "pass", pill: "PASSED" };
  edges["e-g2-yes"] = "pass";

  // Gate 3A — whole-body Content-Digest
  if (input.digestMatches) {
    nodes.gate3a = { tone: "pass", pill: "PASSED" };
    edges["e-g3a-yes"] = "pass";
    return finish("out-verified", "pass", "gate3a");
  }
  nodes.gate3a = { tone: "warn", pill: "FALLBACK" };
  edges["e-g3a-no"] = "warn";

  // Gate 3B — per-paragraph block digests
  if (input.blocksAvailable && input.blocksAllMatch) {
    nodes.gate3b = { tone: "pass", pill: "PASSED" };
    edges["e-g3b-yes"] = "warn";
    return finish("out-quote", "warn", "gate3b");
  }
  nodes.gate3b = { tone: "fail", pill: "CAUGHT HERE" };
  edges["e-g3b-no"] = "fail";
  return finish("out-tampered", "fail", "gate3b");
}

/**
 * @param {string | null | undefined} value
 * @param {number} [max]
 */
export function shorten(value, max = 28) {
  const text = String(value || "");
  if (!text) return "(none)";
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

/** @type {Record<string, string>} */
export const FLOW_NODE_TITLES = {
  origin: "Stage 1 — Publisher origin (SigningKeyStore DO)",
  transit: "Stage 2 — Untrusted intermediary",
  gate1: "Gate 1 — Trust anchor (/.well-known lookup)",
  gate2: "Gate 2 — Origin signature (Ed25519 + ;req)",
  gate3a: "Gate 3A — Whole-body hash (Content-Digest)",
  gate3b: "Gate 3B — Paragraph block digests (X-Block-Digests)",
  "out-rogue": "Verdict — Rejected: rogue / unknown key",
  "out-sig": "Verdict — Rejected: corrupted signature or wrong URL path",
  "out-verified": "Verdict — Verified authentic (full page + quotes)",
  "out-quote": "Verdict — Quote intact (CDN wrapper tolerated)",
  "out-tampered": "Verdict — Tampered quote (word-level diff)",
};

/**
 * Builds the inspector readout for one node from the latest verification snapshot.
 * @param {string} nodeId
 * @param {FlowSnapshot | null} snap
 * @param {FlowPath} path
 * @returns {{ title: string, tone: FlowTone, pill: string, summary: string, rows: Array<[string, string]> }}
 */
export function describeFlowNode(nodeId, snap, path) {
  const title = FLOW_NODE_TITLES[nodeId] || nodeId;
  const state = path.nodes[nodeId] || { tone: "idle", pill: "WAITING" };
  if (!snap) {
    return {
      title,
      tone: state.tone,
      pill: state.pill,
      summary: "Waiting for a signed article and the publisher key from /.well-known/http-message-signatures-directory.",
      rows: [],
    };
  }

  const reached = state.tone !== "skipped" && state.tone !== "idle";
  const notReached = "Not reached on this run: an earlier gate decided the verdict. Values below are computed for reference.";
  const intact = snap.blocks.filter((b) => b.matches).map((b) => b.id);
  const failed = snap.blocks.filter((b) => !b.matches).map((b) => b.id);
  const sigAltered = snap.signature !== snap.originalSignature;
  const pathAltered = snap.activePath !== snap.signedPath;
  const kidMatch = passesTrustAnchor(snap);

  /** @type {Array<[string, string]>} */
  let rows = [];
  let summary = "";

  switch (nodeId) {
    case "origin":
      summary =
        "The Worker signs every response with the Ed25519 key persisted in the SigningKeyStore Durable Object. Only the public JWK is published.";
      rows = [
        ["Publisher kid (RFC 7638)", snap.directoryKid || "(none)"],
        ["Private key", "SigningKeyStore Durable Object SQLite (never leaves the origin)"],
        ["Public JWK", "/.well-known/http-message-signatures-directory"],
        ["Signed request", `${snap.method} ${snap.signedPath} → ${snap.status}`],
        ["Covered components", snap.coveredComponents.join(" ") || "(none)"],
        ["Content-Digest (signed)", shorten(snap.contentDigestHeader, 30)],
        [
          "X-Block-Digests (signed)",
          snap.blocks.length ? `${snap.blocks.length} paragraph digests: ${snap.blocks.map((b) => b.id).join(", ")}` : "(none)",
        ],
        ["Signature (origin)", shorten(snap.originalSignature, 30)],
      ];
      break;
    case "transit":
      summary =
        snap.transit === "none"
          ? "The intermediary forwarded the HTML, signature headers and quote link unchanged."
          : "The intermediary changed something between the origin and the reader. The gates below decide whether the change is caught.";
      rows = [
        ["Scenario", snap.scenarioLabel],
        ["In-transit change", TRANSIT_LABELS[snap.transit]],
        ["Body received", `${snap.bodyLength} chars (origin signed ${snap.originalBodyLength})`],
        ["Signature header", `${sigAltered ? "ALTERED" : "unchanged"}: ${shorten(snap.signature, 24)}`],
        ["Path presented", `${snap.activePath}${pathAltered ? " (replayed)" : ""}`],
        ["Verifying key kid", snap.activeKid || "(none)"],
        ["Quote link", snap.textFragment || "(none)"],
      ];
      break;
    case "gate1":
      summary = kidMatch
        ? "The verifying key is the publisher key from /.well-known and its kid matches Signature-Input."
        : "The verifying key is not the publisher key from /.well-known, so the response is rejected before any signature math.";
      rows = [
        ["Signature-Input keyid", snap.signatureKeyId || "(none)"],
        ["Directory kid", snap.directoryKid || "(none)"],
        ["Key used to verify", snap.activeKid || "(none)"],
        ["Matching kid found?", kidMatch ? "YES" : "NO"],
        ["Key source", snap.keySourceLabel || "(none)"],
      ];
      break;
    case "gate2":
      summary = snap.signatureMatches
        ? "crypto.subtle.verify(\"Ed25519\", …) returned true for the rebuilt @signature-base."
        : "crypto.subtle.verify(\"Ed25519\", …) returned false: the signature bytes or a bound component (such as @path;req) differ from what the origin signed.";
      rows = [
        ["Bound @method;req", snap.method],
        ["Bound @path;req", pathAltered ? `${snap.activePath} (origin signed ${snap.signedPath})` : snap.activePath],
        ["@status", String(snap.status)],
        ["Signature bytes", `${sigAltered ? "ALTERED" : "origin"}: ${shorten(snap.signature, 24)}`],
        ["crypto.subtle.verify()", String(snap.signatureMatches)],
      ];
      break;
    case "gate3a":
      summary = snap.digestMatches
        ? "SHA-256 of the received HTML bytes equals the signed Content-Digest. Full page and every quote are authentic."
        : "SHA-256 of the received HTML bytes differs from the signed Content-Digest, so the verifier falls back to per-paragraph digests.";
      rows = [
        ["Expected (signed header)", shorten(snap.contentDigestHeader, 30)],
        ["Computed from body", shorten(snap.computedDigest, 30)],
        ["Exact match?", snap.digestMatches ? "YES" : "NO"],
      ];
      break;
    case "gate3b":
      summary = !snap.blocksAvailable
        ? "No X-Block-Digests header is available for paragraph-level fallback."
        : failed.length === 0
          ? "Every signed <p data-citation-block> hashes to its signed digest. Page-level changes sit outside the quoted paragraphs."
          : "One or more signed paragraphs hash differently from their signed digest. See the word-level diff below.";
      rows = [
        ["Signed paragraph digests", String(snap.blocks.length)],
        ["Intact paragraph IDs", intact.length ? intact.join(", ") : "none"],
        ["Failed paragraph IDs", failed.length ? failed.join(", ") : "none"],
        ["Method", "DOMParser → <p data-citation-block> → normalized text → SHA-256"],
      ];
      break;
    default: {
      const decided = path.decidingNode ? FLOW_NODE_TITLES[path.decidingNode] : "(none)";
      summary = reached
        ? `This run ended here. Decided at ${decided}.`
        : "This verdict was not reached on the current run.";
      rows = [
        ["Current verdict", path.outcome ? FLOW_NODE_TITLES[path.outcome] : "(none)"],
        ["Decided at", decided],
        ["Scenario", snap.scenarioLabel],
      ];
    }
  }

  if (!reached && nodeId.startsWith("gate")) summary = `${notReached} ${summary}`;
  return { title, tone: state.tone, pill: state.pill, summary, rows };
}
