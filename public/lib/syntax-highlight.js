const JS_KEYWORDS = new Set([
  "async",
  "await",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "default",
  "else",
  "export",
  "extends",
  "false",
  "for",
  "from",
  "function",
  "if",
  "import",
  "in",
  "let",
  "new",
  "null",
  "of",
  "return",
  "switch",
  "throw",
  "true",
  "try",
  "typeof",
  "undefined",
  "var",
  "while",
]);

/**
 * @param {Array<{ type: string, value: string }>} tokens
 * @param {string} type
 * @param {string} value
 */
function pushToken(tokens, type, value) {
  if (!value) return;
  const last = tokens[tokens.length - 1];
  if (last && last.type === type) {
    last.value += value;
  } else {
    tokens.push({ type, value });
  }
}

/**
 * @param {string} src
 * @param {number} start
 * @param {string} quoteChar
 */
function readQuoted(src, start, quoteChar) {
  let i = start + 1;
  while (i < src.length) {
    const ch = src[i];
    if (ch === "\\") {
      i += Math.min(2, src.length - i);
      continue;
    }
    if (ch === quoteChar) return i + 1;
    if (quoteChar !== "`" && ch === "\n") return i;
    i += 1;
  }
  return src.length;
}

/**
 * @param {string} src
 * @param {number} start
 */
function tryTokenizeHtmlTag(src, start) {
  if (src[start] !== "<") return null;
  let i = start + 1;
  const isClosing = src[i] === "/";
  if (isClosing) i += 1;

  if (i >= src.length || !/[A-Za-z]/.test(src[i])) return null;
  while (i < src.length && /[A-Za-z0-9-]/.test(src[i])) i += 1;
  if (start > 0 && /[A-Za-z0-9_$]/.test(src[start - 1])) return null;

  /** @type {Array<{ type: string, value: string }>} */
  const out = [{ type: "tag", value: src.slice(start, i) }];

  while (i < src.length) {
    const ch = src[i];
    if (ch === "\n" || ch === "\r") return null;
    if (ch === " " || ch === "\t") {
      const wsStart = i;
      while (i < src.length && (src[i] === " " || src[i] === "\t")) i += 1;
      out.push({ type: "plain", value: src.slice(wsStart, i) });
      continue;
    }
    if (ch === ">") {
      out.push({ type: "tag", value: ">" });
      return { end: i + 1, tokens: out };
    }
    if (ch === "/" && src[i + 1] === ">") {
      out.push({ type: "tag", value: "/>" });
      return { end: i + 2, tokens: out };
    }
    if (!isClosing && /[A-Za-z_:]/.test(ch)) {
      const attrStart = i;
      while (i < src.length && /[A-Za-z0-9_.:-]/.test(src[i])) i += 1;
      out.push({ type: "attr", value: src.slice(attrStart, i) });
      while (i < src.length && (src[i] === " " || src[i] === "\t")) {
        out.push({ type: "plain", value: src[i] });
        i += 1;
      }
      if (src[i] === "=") {
        out.push({ type: "plain", value: "=" });
        i += 1;
        while (i < src.length && (src[i] === " " || src[i] === "\t")) {
          out.push({ type: "plain", value: src[i] });
          i += 1;
        }
        const valCh = src[i];
        if (valCh === '"' || valCh === "'") {
          const endStr = readQuoted(src, i, valCh);
          out.push({ type: "str", value: src.slice(i, endStr) });
          i = endStr;
        } else {
          const valStart = i;
          while (i < src.length && /[A-Za-z0-9_.:/-]/.test(src[i])) i += 1;
          if (i === valStart) return null;
          out.push({ type: "str", value: src.slice(valStart, i) });
        }
      }
      continue;
    }
    return null;
  }
  return null;
}

/**
 * @param {string} src
 */
function tokenizeJsAndMarkup(src) {
  /** @type {Array<{ type: string, value: string }>} */
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    if (src.startsWith("<!--", i)) {
      const close = src.indexOf("-->", i + 4);
      const end = close === -1 ? src.length : close + 3;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }
    if (src[i] === "/" && src[i + 1] === "/") {
      const nl = src.indexOf("\n", i + 2);
      const end = nl === -1 ? src.length : nl;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }
    if (src[i] === "/" && src[i + 1] === "*") {
      const close = src.indexOf("*/", i + 2);
      const end = close === -1 ? src.length : close + 2;
      pushToken(tokens, "cm", src.slice(i, end));
      i = end;
      continue;
    }
    if (src[i] === '"' || src[i] === "'" || src[i] === "`") {
      const end = readQuoted(src, i, src[i]);
      pushToken(tokens, "str", src.slice(i, end));
      i = end;
      continue;
    }
    if (src[i] === "<") {
      const parsedTag = tryTokenizeHtmlTag(src, i);
      if (parsedTag) {
        for (const t of parsedTag.tokens) pushToken(tokens, t.type, t.value);
        i = parsedTag.end;
        continue;
      }
      pushToken(tokens, "plain", "<");
      i += 1;
      continue;
    }
    if (/[0-9]/.test(src[i]) && (i === 0 || !/[A-Za-z0-9_$]/.test(src[i - 1]))) {
      const numMatch = src.slice(i).match(/^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }
    if (/[A-Za-z_$]/.test(src[i])) {
      const idMatch = src.slice(i).match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
      if (idMatch) {
        const word = idMatch[0];
        const nextChar = src[i + word.length];
        if (JS_KEYWORDS.has(word)) pushToken(tokens, "kw", word);
        else if (nextChar === "(") pushToken(tokens, "fn", word);
        else pushToken(tokens, "plain", word);
        i += word.length;
        continue;
      }
    }
    pushToken(tokens, "plain", src[i]);
    i += 1;
  }

  return tokens;
}

/**
 * @param {string} src
 */
function tokenizeJson(src) {
  /** @type {Array<{ type: string, value: string }>} */
  const tokens = [];
  let i = 0;

  while (i < src.length) {
    if (src[i] === '"') {
      const end = readQuoted(src, i, '"');
      const raw = src.slice(i, end);
      let j = end;
      while (j < src.length && (src[j] === " " || src[j] === "\t")) j += 1;
      pushToken(tokens, src[j] === ":" ? "key" : "str", raw);
      i = end;
      continue;
    }
    if ((src[i] === "-" && /[0-9]/.test(src[i + 1] || "")) || /[0-9]/.test(src[i])) {
      const numMatch = src.slice(i).match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/);
      if (numMatch) {
        pushToken(tokens, "num", numMatch[0]);
        i += numMatch[0].length;
        continue;
      }
    }
    if (/[a-z]/.test(src[i]) && (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]))) {
      const kwMatch = src.slice(i).match(/^(?:true|false|null)\b/);
      if (kwMatch) {
        pushToken(tokens, "kw", kwMatch[0]);
        i += kwMatch[0].length;
        continue;
      }
    }
    pushToken(tokens, "plain", src[i]);
    i += 1;
  }
  return tokens;
}

const WIRE_INLINE_PATTERN =
  /(sha-256=:[A-Za-z0-9+/=]+:|sig1=:[A-Za-z0-9+/=]+:|"[^"]+"|\/(?:api|articles|\.well-known)[^\s"'<>]*|\b(?:GET|POST|HEAD|OPTIONS|HTTP\/2|HTTP\/1\.1)\b|\b(?:200|204|VERIFIED)\b|\b(?:400|403|404|405|413|500|FAILED|TAMPERED)\b|\b(?:created|keyid|alg|tag)=[^\s;)]+|;req\b)/g;

/**
 * @param {string} text
 */
function classifyWireToken(text) {
  if (text.startsWith("sha-256=:") || text.startsWith("sig1=:")) return "str";
  if (text.startsWith('"') && text.endsWith('"')) return "str";
  if (text.startsWith("/")) return "str";
  if (text === ";req") return "attr";
  if (text === "GET" || text === "POST" || text === "HEAD" || text === "OPTIONS") return "kw";
  if (text === "HTTP/2" || text === "HTTP/1.1") return "cm";
  if (text === "200" || text === "204" || text === "VERIFIED") return "ok";
  if (/^(?:created|keyid|alg|tag)=/.test(text)) return "attr";
  return "deny";
}

/**
 * @param {string} src
 */
function tokenizeWire(src) {
  /** @type {Array<{ type: string, value: string }>} */
  const tokens = [];
  const lines = src.split("\n");

  for (let idx = 0; idx < lines.length; idx += 1) {
    if (idx > 0) pushToken(tokens, "plain", "\n");
    const line = lines[idx];

    let cursor = 0;
    const sigBaseKey = line.match(/^("[@a-z0-9-]+"(?:;[a-z0-9-]+(?:="[^"]*")?)*)(:\s*)/);
    if (sigBaseKey) {
      pushToken(tokens, "hdr", sigBaseKey[1]);
      pushToken(tokens, "plain", sigBaseKey[2]);
      cursor = sigBaseKey[0].length;
    } else {
      const headerMatch = line.match(/^([A-Za-z0-9-]+)(:\s*)/);
      if (headerMatch) {
        pushToken(tokens, "hdr", headerMatch[1]);
        pushToken(tokens, "plain", headerMatch[2]);
        cursor = headerMatch[0].length;
      }
    }

    const rest = line.slice(cursor);
    WIRE_INLINE_PATTERN.lastIndex = 0;
    let last = 0;
    let match;
    while ((match = WIRE_INLINE_PATTERN.exec(rest)) !== null) {
      if (match.index > last) {
        pushToken(tokens, "plain", rest.slice(last, match.index));
      }
      pushToken(tokens, classifyWireToken(match[0]), match[0]);
      last = match.index + match[0].length;
    }
    if (last < rest.length) {
      pushToken(tokens, "plain", rest.slice(last));
    }
  }

  return tokens;
}

/**
 * @param {string} source
 * @returns {"js" | "json" | "wire" | "plain"}
 */
export function detectLanguage(source) {
  const src = String(source ?? "");
  const trimmed = src.trim();
  if (!trimmed) return "plain";

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      return "json";
    } catch {
      if (/^\{\s*(?:"[^"]+"\s*:|\})/.test(trimmed)) return "json";
    }
  }

  if (
    /^"@(?:status|method|path|signature-params)"(?:;req)?:/m.test(trimmed) ||
    /^(?:Content-Digest|Signature-Input|Signature|X-Block-Digests):/m.test(trimmed)
  ) {
    return "wire";
  }

  if (
    /(?:^|\n)\s*(?:export\s|import\s|const\s|let\s|async\s|function\s|await\s|\/\/|<!--|<[A-Za-z][A-Za-z0-9-]*[\s>])/.test(
      src
    )
  ) {
    return "js";
  }

  return "plain";
}

/**
 * @param {string} source
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 */
export function tokenizeCode(source, language = "auto") {
  const src = String(source ?? "");
  if (!src) return [];
  const lang = language === "auto" ? detectLanguage(src) : language;
  if (lang === "json") return tokenizeJson(src);
  if (lang === "wire") return tokenizeWire(src);
  if (lang === "js") return tokenizeJsAndMarkup(src);
  return [{ type: "plain", value: src }];
}

/**
 * @param {HTMLElement | null} codeEl
 * @param {string | null} [sourceText]
 * @param {"auto" | "js" | "json" | "wire" | "plain"} [language]
 */
export function highlightElement(codeEl, sourceText, language = "auto") {
  if (!codeEl) return;
  const text =
    sourceText === undefined || sourceText === null
      ? codeEl.textContent ?? ""
      : String(sourceText);
  const effectiveLang =
    language === "auto"
      ? /** @type {any} */ (codeEl.dataset?.lang || "auto")
      : language;
  const tokens = tokenizeCode(text, effectiveLang);
  const doc = codeEl.ownerDocument;
  const fragment = doc.createDocumentFragment();

  for (const token of tokens) {
    if (token.type === "plain") {
      fragment.appendChild(doc.createTextNode(token.value));
    } else {
      const span = doc.createElement("span");
      span.className = `hl-${token.type}`;
      span.textContent = token.value;
      fragment.appendChild(span);
    }
  }

  codeEl.replaceChildren(fragment);
  if (codeEl.dataset) {
    codeEl.dataset.highlighted = "true";
  }
}
