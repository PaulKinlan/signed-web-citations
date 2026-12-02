# signed-web-citations

Standalone Cloudflare Worker demonstrating cryptographically verifiable web citations via RFC 9421 HTTP Message Signatures, RFC 9530 `Content-Digest`, `/.well-known/http-message-signatures-directory`, and in-browser WebCrypto (`crypto.subtle`) verification.

## Local Development & Verification

```bash
npm install
npm run types
npm run check
npm run dev
```

## Deploy & Cloudflare Workers Git Integration

```bash
npx wrangler deploy
```

In the Cloudflare dashboard: connect `PaulKinlan/signed-web-citations` (`main`) with deploy command `npx wrangler deploy`.

## Verification flow chart

The top of the page (`#flow-chart`) is a live decision tree driven by `public/lib/flow.js`:

1. **Stage 1 — Publisher origin:** `SigningKeyStore` Durable Object signs `@status`, `@method;req`, `@path;req`, `content-digest`, `x-block-digests` with a persistent Ed25519 key.
2. **Stage 2 — Untrusted intermediary:** forwards HTML + signature headers (tamper, CDN wrapper, rogue key, corrupted signature, wrong path).
3. **Stage 3 — Browser gates:** Gate 1 trust anchor (`/.well-known` kid match) → Gate 2 Ed25519 signature → Gate 3A whole-body `Content-Digest` → Gate 3B per-paragraph `X-Block-Digests` fallback.
4. **Stage 4 — Verdict:** verified, quote intact (wrapper tolerated), tampered quote, or rejected.

Every quick test, fetch, and manual HTML edit recomputes the path; selecting a node shows its live values in the inspector strip.
