import { SigningKeyStore } from "../src/worker.ts";

/**
 * Minimal in-memory SQLite mock matching Cloudflare Durable Object SqlStorage
 * for SigningKeyStore's signing_keys table.
 */
export function createMockSqlStorage() {
  /** @type {Map<number, { id: number, kid: string, private_jwk: string, public_jwk: string, created_at: number }>} */
  const rows = new Map();
  return {
    rows,
    exec(query, ...params) {
      const normalized = String(query).trim().toUpperCase();
      if (normalized.startsWith("CREATE TABLE")) {
        return { toArray: () => [] };
      }
      if (normalized.startsWith("SELECT")) {
        const row = rows.get(1);
        return { toArray: () => (row ? [{ ...row }] : []) };
      }
      if (normalized.startsWith("INSERT")) {
        if (!rows.has(1)) {
          rows.set(1, {
            id: 1,
            kid: String(params[0]),
            private_jwk: String(params[1]),
            public_jwk: String(params[2]),
            created_at: Number(params[3]),
          });
        }
        return { toArray: () => [] };
      }
      throw new Error(`Unsupported mock SQL query: ${query}`);
    },
  };
}

export function createMockEnv(sharedSql = createMockSqlStorage()) {
  const storeInstance = new SigningKeyStore(
    /** @type {any} */ ({
      storage: { sql: sharedSql },
    }),
    /** @type {any} */ ({}),
  );

  const mockEnv = {
    SIGNING_KEY_STORE: {
      idFromName(name) {
        return { toString: () => name, name };
      },
      get() {
        return {
          fetch(input, init) {
            const req = input instanceof Request ? input : new Request(input, init);
            return storeInstance.fetch(req);
          },
        };
      },
    },
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/index.html") {
          return new Response("<!doctype html><html></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        if (u.pathname === "/styles.css") {
          return new Response("body{}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        // Mirrors Workers Assets auto-trailing-slash: /app/index.html redirects to /app/.
        if (u.pathname === "/app/index.html" || u.pathname === "/app") {
          return new Response(null, { status: 307, headers: { Location: "/app/" } });
        }
        if (u.pathname === "/app/") {
          return new Response("<!doctype html><html><title>VeriQuote</title></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        if (u.pathname === "/app/veriquote.css") {
          return new Response("body{}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (
          u.pathname === "/app/veriquote.js" ||
          u.pathname === "/app/veriquote-core.js" ||
          u.pathname === "/app.js" ||
          u.pathname === "/lib/rfc9421.js" ||
          u.pathname === "/lib/verifier.js" ||
          u.pathname === "/lib/flow.js" ||
          u.pathname === "/lib/syntax-highlight.js"
        ) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not found", { status: 404 });
      },
    },
  };

  return { mockEnv, sharedSql };
}

