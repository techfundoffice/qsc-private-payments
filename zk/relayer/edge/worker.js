
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type"
};

async function sha256Hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function authorized(req, env) {
  const auth = req.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) return false;
  const h = await sha256Hex(auth.slice(7).trim());
  return h === env.WS_TOKEN_SHA256;
}

export class ZkRelayerBridge {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.pending = new Map();
    this.rl = new Map();
    this.burst = new Map();   // per-IP short burst window (all public ops)
    this.ipAll = new Map();   // per-IP 1-minute window (all public ops)
    this.junk = new Map();    // per-IP 1-minute window of failed POST /withdraw requests
  }

  // Per-IP edge caps (audit item #9). Generous for real users; stops single-IP floods
  // before they reach the relayer daemon. Each IP is counted separately.
  hit(map, key, windowMs, limit, now) {
    const arr = (map.get(key) || []).filter(t => now - t < windowMs);
    if (arr.length >= limit) { map.set(key, arr); return true; }
    arr.push(now);
    map.set(key, arr);
    if (map.size > 20000) {
      for (const [k, v] of map) { if (!v.length || now - v[v.length - 1] > 60000) map.delete(k); }
    }
    return false;
  }

  junkBlocked(key, now) {
    const arr = (this.junk.get(key) || []).filter(t => now - t < 60000);
    this.junk.set(key, arr);
    return arr.length >= 20;
  }

  noteJunk(key, now) {
    const arr = (this.junk.get(key) || []).filter(t => now - t < 60000);
    arr.push(now);
    this.junk.set(key, arr);
  }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/ws") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      for (const old of this.state.getWebSockets("relayer")) {
        try { old.close(1000, "replaced"); } catch {}
      }
      this.state.acceptWebSocket(server, ["relayer"]);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === "/call") {
      const ws = this.state.getWebSockets("relayer")[0];
      if (!ws) return new Response(JSON.stringify({ ok: false, error: "relayer daemon offline" }), { status: 503, headers: { "content-type": "application/json" } });
      const { op, body, ip } = await req.json();
      const k = ip || "anon";
      const t0 = Date.now();
      const tooMany = (msg) => new Response(JSON.stringify(op === "rpc"
        ? { jsonrpc: "2.0", id: (body && body.id) ?? null, error: { code: -32005, message: msg } }
        : { ok: false, error: msg }), { status: 429, headers: { "content-type": "application/json", "retry-after": "10" } });
      if (this.hit(this.burst, k, 10000, 40, t0)) return tooMany("too many requests from this client (burst limit); retry shortly");
      if (this.hit(this.ipAll, k, 60000, 120, t0)) return tooMany("too many requests from this client; retry shortly");
      if (op === "withdraw" && this.junkBlocked(k, t0)) return tooMany("too many invalid withdrawal requests from this client; retry shortly");
      if (op === "withdraw") {
        const now = Date.now();
        const k = ip || "anon";
        const arr = (this.rl.get(k) || []).filter(t => now - t < 60000);
        if (arr.length >= 6) {
          return new Response(JSON.stringify({ ok: false, error: "rate limit exceeded (6/min per IP)" }), { status: 429, headers: { "content-type": "application/json" } });
        }
        arr.push(now);
        this.rl.set(k, arr);
      }
      const id = crypto.randomUUID();
      const p = new Promise((resolve, reject) => {
        const t = setTimeout(() => { this.pending.delete(id); reject(new Error("timeout")); }, 20000);
        this.pending.set(id, v => { clearTimeout(t); resolve(v); });
      });
      // Forward the end-client IP so the daemon can apply its own per-IP junk buckets.
      // Older daemon builds ignore the extra field.
      ws.send(JSON.stringify({ id, op, body, ip: k }));
      try {
        const res = await p;
        if (op === "withdraw" && (res.status || 200) === 400) this.noteJunk(k, Date.now());
        return new Response(JSON.stringify(res.body), { status: res.status || 200, headers: { "content-type": "application/json" } });
      } catch {
        return new Response(JSON.stringify({ ok: false, error: "relayer timeout" }), { status: 504, headers: { "content-type": "application/json" } });
      }
    }
    return new Response("not found", { status: 404 });
  }
  async webSocketMessage(ws, message) {
    if (typeof message !== "string") return;
    if (message === "ping") { try { ws.send("pong"); } catch {} return; }
    let m; try { m = JSON.parse(message); } catch { return; }
    const f = this.pending.get(m.id);
    if (f) { this.pending.delete(m.id); f(m); }
  }
  async webSocketClose(ws, code) { try { ws.close(code || 1000, "bye"); } catch {} }
  async webSocketError() {}
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    const url = new URL(req.url);
    const path = url.pathname;
    const stub = env.BRIDGE.get(env.BRIDGE.idFromName("main"));

    if (path === "/ws") {
      if (!(await authorized(req, env))) return new Response("forbidden", { status: 403 });
      if (req.headers.get("upgrade") !== "websocket") return new Response("websocket required", { status: 426 });
      return stub.fetch(req);
    }

    const ip = req.headers.get("cf-connecting-ip") || "unknown";
    if ((path === "/" || path === "/status") && req.method === "GET") {
      const r = await stub.fetch("https://do/call", { method: "POST", body: JSON.stringify({ op: "status", body: {}, ip }) });
      return new Response(await r.text(), { status: r.status, headers: Object.assign({ "content-type": "application/json", "cache-control": "no-store" }, CORS) });
    }
    const tooLarge = Number(req.headers.get("content-length") || "0") > 262144;
    if (path === "/withdraw" && req.method === "POST") {
      if (tooLarge) return new Response(JSON.stringify({ ok: false, error: "request too large (max 256 KiB)" }), { status: 413, headers: Object.assign({ "content-type": "application/json" }, CORS) });
      const txt = await req.text();
      if (txt.length > 262144) return new Response(JSON.stringify({ ok: false, error: "request too large (max 256 KiB)" }), { status: 413, headers: Object.assign({ "content-type": "application/json" }, CORS) });
      let body; try { body = JSON.parse(txt); } catch { return new Response(JSON.stringify({ ok: false, error: "invalid JSON" }), { status: 400, headers: Object.assign({ "content-type": "application/json" }, CORS) }); }
      const r = await stub.fetch("https://do/call", { method: "POST", body: JSON.stringify({ op: "withdraw", body, ip }) });
      return new Response(await r.text(), { status: r.status, headers: Object.assign({ "content-type": "application/json", "cache-control": "no-store" }, CORS) });
    }
    if (path === "/rpc" && req.method === "POST") {
      if (tooLarge) return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large (max 256 KiB)" } }), { status: 413, headers: Object.assign({ "content-type": "application/json" }, CORS) });
      const txt = await req.text();
      if (txt.length > 262144) return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "request too large (max 256 KiB)" } }), { status: 413, headers: Object.assign({ "content-type": "application/json" }, CORS) });
      let body; try { body = JSON.parse(txt); } catch { return new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }), { status: 400, headers: Object.assign({ "content-type": "application/json" }, CORS) }); }
      const r = await stub.fetch("https://do/call", { method: "POST", body: JSON.stringify({ op: "rpc", body, ip }) });
      return new Response(await r.text(), { status: r.status, headers: Object.assign({ "content-type": "application/json", "cache-control": "no-store" }, CORS) });
    }
    return new Response(JSON.stringify({ ok: false, error: "not found", endpoints: ["GET /status", "POST /withdraw", "POST /rpc"] }), { status: 404, headers: Object.assign({ "content-type": "application/json" }, CORS) });
  }
};
