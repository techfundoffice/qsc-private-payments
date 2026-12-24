// QSC Web Wallet — standalone, isolated origin (wallet.quantumsolutioncoin.com).
// Serves ONLY the QSC browser wallet UI and its static assets. No explorer pages live on this origin,
// so a bug in explorer HTML/JS can never run with access to the wallet's encrypted localStorage.
// The wallet talks to same-origin /rpc/mainnet (as it does on the explorer); this Worker proxies that
// path to the public QSC mainnet RPC, so connect-src can stay 'self'.

const RPC_UPSTREAM = "https://rpc.quantumsolutioncoin.com/rpc/mainnet";
const EXPLORER = "https://quantumsolutioncoin.com";

// JSON-RPC methods the wallet actually calls (site/webwallet/app.js).
const RPC_METHODS = new Set([
  "qrl_chainId",
  "qrl_estimateGas",
  "qrl_getBalance",
  "qrl_getBlockByNumber",
  "qrl_getTransactionCount",
  "qrl_getTransactionReceipt",
  "qrl_maxPriorityFeePerGas",
  "qrl_sendRawTransaction",
]);

const CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "manifest-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ");

const SECURITY_HEADERS = {
  "Content-Security-Policy": CSP,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "X-Robots-Tag": "noindex",
};

function secure(res, extra = {}) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
  for (const [k, v] of Object.entries(extra)) h.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

function text(body, status, extra = {}) {
  return secure(new Response(body, { status, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" } }), extra);
}

function json(obj, status) {
  return secure(new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }));
}

const MIME = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  webmanifest: "application/manifest+json",
  png: "image/png",
  svg: "image/svg+xml",
  wasm: "application/wasm",
  json: "application/json",
};

const CF_BEACON_RE = /<script[^>]*static\.cloudflareinsights\.com\/beacon[^>]*>\s*<\/script>\s*/gi;

async function serveAsset(env, request, path) {
  const u = new URL(request.url);
  u.pathname = path;
  let res = await env.ASSETS.fetch(new Request(u.toString(), { method: request.method, headers: request.headers }));
  const isHtml = path.endsWith(".html");
  if (isHtml && res.status === 200) {
    // Cloudflare Web Analytics auto-injects a beacon script on the zone. The wallet uses no analytics,
    // so strip it here; otherwise the strict CSP blocks it and logs a console error.
    const html = (await res.text()).replace(CF_BEACON_RE, "");
    const h = new Headers(res.headers);
    h.delete("content-length");
    h.delete("etag");
    res = new Response(html, { status: res.status, statusText: res.statusText, headers: h });
  }
  const ext = path.split(".").pop();
  const extra = {
    "Cache-Control": (isHtml ? "no-cache" : path.endsWith("sw.js") ? "no-cache" : "public, max-age=300") + ", no-transform",
  };
  if (res.status === 200 && MIME[ext]) extra["Content-Type"] = MIME[ext];
  return secure(res, extra);
}

// The 6 MB ML-DSA signer (qsc-wallet.wasm) is stored gzip+base64 in KV (namespace qsc-wallet-assets),
// in chunks wasm.gz.b64.00..NN, and served decompressed with Content-Type application/wasm.
let wasmCache = null;
async function serveWasm(env) {
  if (!wasmCache) {
    let b64 = "";
    for (let i = 0; i < 64; i++) {
      const part = await env.WALLET_ASSETS.get("wasm.gz.b64." + String(i).padStart(2, "0"));
      if (part === null) break;
      b64 += part;
    }
    if (!b64) return text("Signer unavailable", 503);
    const gz = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    wasmCache = new Uint8Array(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
  }
  return secure(new Response(wasmCache, { status: 200, headers: { "Content-Type": "application/wasm", "Cache-Control": "public, max-age=300" } }));
}

async function proxyRpc(request) {
  if (request.method === "OPTIONS") return text("", 204, { Allow: "POST, OPTIONS" });
  if (request.method !== "POST") return text("Method Not Allowed", 405, { Allow: "POST, OPTIONS" });
  const len = Number(request.headers.get("content-length") || "0");
  if (len > 256 * 1024) return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request too large" } }, 413);
  const raw = await request.text();
  if (raw.length > 256 * 1024) return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request too large" } }, 413);
  let body;
  try { body = JSON.parse(raw); } catch { return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400); }
  const calls = Array.isArray(body) ? body : [body];
  if (!calls.length || calls.length > 20) return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } }, 400);
  for (const c of calls) {
    if (!c || typeof c !== "object" || typeof c.method !== "string" || !RPC_METHODS.has(c.method)) {
      return json({ jsonrpc: "2.0", id: c && c.id !== undefined ? c.id : null, error: { code: -32601, message: "Method not allowed on the wallet RPC proxy" } }, 403);
    }
  }
  const upstream = await fetch(RPC_UPSTREAM, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: raw,
  });
  const out = await upstream.text();
  return secure(new Response(out, { status: upstream.status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }));
}

const WALLET_PAGES = new Set(["/", "/index.html", "/webwallet", "/webwallet/", "/webwallet/index.html"]);

// Explorer / site pages that must never be served from the wallet origin: send visitors to the real site.
const EXPLORER_PREFIXES = ["/block", "/tx", "/address", "/stake", "/vault", "/private-payments", "/explorer", "/faucet", "/liquidity", "/docs", "/dashboard"];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/rpc/mainnet" || path === "/rpc/mainnet/") return proxyRpc(request);

    if (request.method !== "GET" && request.method !== "HEAD") return text("Method Not Allowed", 405, { Allow: "GET, HEAD" });

    if (path === "/webwallet/qsc-wallet.wasm") return serveWasm(env);

    if (WALLET_PAGES.has(path)) return serveAsset(env, request, "/webwallet/index.html");

    if (path === "/webwallet/manifest.webmanifest" || path.startsWith("/webwallet/")) {
      const res = await serveAsset(env, request, path);
      if (res.status !== 404) {
        if (path.endsWith(".webmanifest")) { const h = new Headers(res.headers); h.set("Content-Type", "application/manifest+json"); return new Response(res.body, { status: res.status, headers: h }); }
        return res;
      }
    }

    if (path === "/favicon.ico") return serveAsset(env, request, "/webwallet/icon-192.png");
    if (path === "/robots.txt") return text("User-agent: *\nDisallow: /\n", 200);
    if (path === "/healthz") return json({ ok: true, service: "qsc-wallet" }, 200);

    if (EXPLORER_PREFIXES.some((p) => path === p || path.startsWith(p + "/"))) {
      return secure(Response.redirect(EXPLORER + path + url.search, 302), { "Cache-Control": "no-store" });
    }

    return text("Not found on the QSC Wallet origin. Explorer pages live at " + EXPLORER + "/\n", 404);
  },
};
