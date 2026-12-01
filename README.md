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
