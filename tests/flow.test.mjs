import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  FLOW_EDGE_IDS,
  FLOW_NODE_IDS,
  computeFlowPath,
  describeFlowNode,
  passesTrustAnchor,
} from "../public/lib/flow.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const KID = "_Eqvke7umUuwYbpQhUffyHuvoqP5Tshqqp0aUH4MFbI";

/** @param {Partial<import("../public/lib/flow.js").FlowInput>} overrides */
function input(overrides = {}) {
  return {
    loaded: true,
    transit: "none",
    signatureKeyId: KID,
    directoryKid: KID,
    activeKid: KID,
    signatureMatches: true,
    digestMatches: true,
    blocksAvailable: true,
    blocksAllMatch: true,
    ...overrides,
  };
}

/** @param {import("../public/lib/flow.js").FlowPath} p */
function tones(p) {
  return Object.fromEntries(FLOW_NODE_IDS.map((id) => [id, p.nodes[id].tone]));
}

test("flow chart: idle before any signed response is loaded", () => {
  const p = computeFlowPath(input({ loaded: false }));
  assert.equal(p.outcome, null);
  assert.equal(p.decidingNode, null);
  for (const id of FLOW_NODE_IDS) assert.deepEqual(p.nodes[id], { tone: "idle", pill: "WAITING" });
  for (const id of FLOW_EDGE_IDS) assert.equal(p.edges[id], "idle");
});

test("flow chart: 1. authentic response passes gates 1, 2, 3A and skips 3B", () => {
  const p = computeFlowPath(input());
  assert.equal(p.outcome, "out-verified");
  assert.equal(p.decidingNode, "gate3a");
  const t = tones(p);
  assert.equal(t.transit, "pass");
  assert.equal(t.gate1, "pass");
  assert.equal(t.gate2, "pass");
  assert.equal(t.gate3a, "pass");
  assert.equal(t.gate3b, "skipped");
  assert.equal(p.nodes.gate3b.pill, "SKIPPED");
  assert.equal(t["out-verified"], "pass");
  assert.equal(p.edges["e-g3a-yes"], "pass");
  assert.equal(p.edges["e-g3a-no"], "skipped");
});

test("flow chart: 2. one-word tamper falls back at 3A and is caught at 3B", () => {
  const p = computeFlowPath(input({ transit: "tamper", digestMatches: false, blocksAllMatch: false }));
  assert.equal(p.outcome, "out-tampered");
  assert.equal(p.decidingNode, "gate3b");
  assert.equal(p.nodes.transit.pill, "ALTERED");
  assert.equal(p.nodes.gate3a.pill, "FALLBACK");
  assert.equal(p.nodes.gate3b.pill, "CAUGHT HERE");
  assert.equal(p.edges["e-g3b-no"], "fail");
});

test("flow chart: 3. CDN wrapper falls back at 3A and keeps quotes intact at 3B", () => {
  const p = computeFlowPath(input({ transit: "cdn-rewrite", digestMatches: false }));
  assert.equal(p.outcome, "out-quote");
  assert.equal(p.nodes.gate3a.tone, "warn");
  assert.equal(p.nodes.gate3b.pill, "PASSED");
  assert.equal(p.nodes["out-quote"].tone, "warn");
  assert.equal(p.edges["e-g3b-yes"], "warn");
});

test("flow chart: 4. rogue key is caught at gate 1 before signature math", () => {
  const p = computeFlowPath(
    input({ transit: "rogue-key", activeKid: "rogue-abc123", signatureMatches: false }),
  );
  assert.equal(p.outcome, "out-rogue");
  assert.equal(p.decidingNode, "gate1");
  assert.equal(p.nodes.gate1.pill, "CAUGHT HERE");
  for (const id of ["gate2", "gate3a", "gate3b"]) assert.equal(p.nodes[id].tone, "skipped");
  assert.equal(passesTrustAnchor({ activeKid: null, directoryKid: KID, signatureKeyId: KID }), false);
  assert.equal(passesTrustAnchor({ activeKid: KID, directoryKid: KID, signatureKeyId: "other" }), false);
});

test("flow chart: 5./6. corrupted signature and wrong path are caught at gate 2", () => {
  for (const transit of /** @type {const} */ (["bad-signature", "wrong-path"])) {
    const p = computeFlowPath(input({ transit, signatureMatches: false }));
    assert.equal(p.outcome, "out-sig", transit);
    assert.equal(p.decidingNode, "gate2", transit);
    assert.equal(p.nodes.gate1.tone, "pass");
    assert.equal(p.nodes.gate2.pill, "CAUGHT HERE");
    assert.equal(p.nodes.gate3a.tone, "skipped");
  }
});

test("flow chart: inspector readout exposes live kid, @path;req, digests, and paragraph IDs", () => {
  const snap = {
    scenarioLabel: "Attack: Forged @path;req Replay",
    transit: /** @type {const} */ ("wrong-path"),
    method: "GET",
    signedPath: "/api/articles/hypermedia",
    activePath: "/api/articles/replayed-wrong-path",
    status: 200,
    signatureKeyId: KID,
    directoryKid: KID,
    activeKid: KID,
    keySourceLabel: "directory",
    coveredComponents: ['"@status"', '"@path";req'],
    contentDigestHeader: "sha-256=:InGbNCpk/jtPLZh7jLMt1TBJlv42olOIF4CqTc19OiI=:",
    computedDigest: "sha-256=:InGbNCpk/jtPLZh7jLMt1TBJlv42olOIF4CqTc19OiI=:",
    signature: "sig1=:AAAA:",
    originalSignature: "sig1=:AAAA:",
    bodyLength: 10,
    originalBodyLength: 10,
    blocksAvailable: true,
    blocks: [
      { id: "p1", matches: true },
      { id: "p2", matches: false },
    ],
    textFragment: "/hypermedia/#:~:text=x",
    signatureMatches: false,
    digestMatches: true,
  };
  const p = computeFlowPath(input({ transit: "wrong-path", signatureMatches: false }));
  const g2 = describeFlowNode("gate2", snap, p);
  assert.equal(g2.pill, "CAUGHT HERE");
  const pathRow = g2.rows.find(([k]) => k === "Bound @path;req");
  assert.ok(pathRow && pathRow[1].includes("/api/articles/replayed-wrong-path"));
  assert.ok(pathRow && pathRow[1].includes("/api/articles/hypermedia"));

  const g1 = describeFlowNode("gate1", snap, p);
  assert.ok(g1.rows.some(([k, v]) => k === "Directory kid" && v === KID));

  const g3b = describeFlowNode("gate3b", snap, p);
  assert.ok(g3b.summary.startsWith("Not reached"));
  assert.ok(g3b.rows.some(([k, v]) => k === "Intact paragraph IDs" && v === "p1"));
  assert.ok(g3b.rows.some(([k, v]) => k === "Failed paragraph IDs" && v === "p2"));

  const g3a = describeFlowNode("gate3a", snap, p);
  assert.ok(g3a.rows.some(([k, v]) => k === "Computed from body" && v.startsWith("sha-256=:InGb")));
});

test("flow chart markup: one authoritative diagram at the top of #live-demo with every node and edge", () => {
  const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
  const anchor = html.indexOf('id="live-demo"');
  const flow = html.indexOf('<section id="flow-chart" class="panel flow-section" aria-labelledby="flow-title">');
  const workbench = html.indexOf('class="workspace-split"');
  assert.ok(anchor > 0 && flow > anchor && workbench > flow, "flow chart sits between #live-demo and the workbench");
  assert.equal(html.includes("diagram-card"), false, "old static architecture diagram removed");

  for (const id of FLOW_NODE_IDS) {
    assert.equal(html.split(`data-flow-node="${id}"`).length - 1, 1, `node ${id} rendered once`);
  }
  for (const id of FLOW_EDGE_IDS) {
    assert.equal(html.split(`data-flow-edge="${id}"`).length - 1, 1, `edge ${id} rendered once`);
  }
  for (const id of [
    "quick-authentic",
    "quick-tamper",
    "quick-cdn",
    "quick-rogue-key",
    "quick-bad-sig",
    "quick-wrong-path",
    "flow-inspector",
    "payload-editor",
    "diff-output",
    "btn-sign-custom",
    "wire-headers-pre",
    "developer-code",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `#${id} present`);
  }
  assert.ok(html.includes('class="glossary-panel"'));
  assert.equal(/\sstyle\s*=/i.test(html), false, "no inline style attributes");
});

test("flow chart CSS: container queries, light/dark, and no aggressive word breaking", () => {
  const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
  assert.ok(css.includes("container-type: inline-size"));
  assert.ok(css.includes("@container flow (min-width: 920px)"));
  assert.ok(css.includes("color-scheme: light dark"));
  assert.equal(/overflow-wrap:\s*anywhere/.test(css), false);
  assert.equal(/word-break:\s*break-all/.test(css), false);
});

test("public copy avoids anthropomorphic wording", () => {
  const banned = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
  for (const rel of ["public/index.html", "public/app.js", "public/lib/flow.js"]) {
    const src = fs.readFileSync(path.join(root, rel), "utf8");
    assert.equal(banned.test(src), false, `${rel} contains banned wording`);
  }
});
