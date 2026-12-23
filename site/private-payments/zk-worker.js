/* QSC Note Pool v2 — Web Worker for Poseidon2 + FRI-STARK prover (prover.wasm) */
importScripts('/private-payments/wasm_exec.js');

let readyPromise = null;
function ensureWasm() {
  if (!readyPromise) {
    readyPromise = (async () => {
      const go = new Go();
      const resp = await fetch('/private-payments/prover.wasm');
      if (!resp.ok) throw new Error('Failed to load prover.wasm (HTTP ' + resp.status + ')');
      const { instance } = WebAssembly.instantiateStreaming
        ? await WebAssembly.instantiateStreaming(resp, go.importObject)
        : await WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
      go.run(instance);
      // Wait one tick for Go main() to register global functions
      for (let i = 0; i < 50 && typeof self.qscZkProve !== 'function'; i++) {
        await new Promise((r) => setTimeout(r, 20));
      }
      if (typeof self.qscZkProve !== 'function') throw new Error('WASM prover did not initialize');
    })();
  }
  return readyPromise;
}

self.onmessage = async (ev) => {
  const { id, op, payload } = ev.data || {};
  try {
    await ensureWasm();
    if (op === 'init') {
      self.postMessage({ id, ok: true });
      return;
    }
    if (op === 'note') {
      const res = self.qscZkNote(payload.nullifierSecret, payload.secret);
      if (res.error) throw new Error(res.error);
      self.postMessage({ id, ok: true, result: res });
      return;
    }
    if (op === 'merkle') {
      const res = self.qscZkMerklePath(JSON.stringify(payload.leaves), payload.leafIndex);
      if (res.error) throw new Error(res.error);
      self.postMessage({ id, ok: true, result: res });
      return;
    }
    if (op === 'prove') {
      const t0 = Date.now();
      const res = self.qscZkProve(JSON.stringify(payload));
      const elapsedMs = Date.now() - t0;
      if (res.error) throw new Error(res.error);
      self.postMessage({ id, ok: true, result: { proofHex: res.proofHex, size: res.size, elapsedMs } });
      return;
    }
    throw new Error('Unknown worker op: ' + op);
  } catch (e) {
    self.postMessage({ id, ok: false, error: e && e.message ? e.message : String(e) });
  }
};
