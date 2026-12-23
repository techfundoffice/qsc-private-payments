const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

require(path.join(__dirname, 'wasm_exec.js'));

async function main() {
  const go = new Go();
  const wasmBytes = fs.readFileSync(path.join(__dirname, 'prover.wasm'));
  const inst = await WebAssembly.instantiate(wasmBytes, go.importObject);
  go.run(inst.instance);

  // Generate a random note + 20-level Merkle path using helper? Actually compute path via qscZkNote?
  // Wait: let's test a valid 0-leaf tree where all siblings are the empty tree zeros!
  // We'll pass a pre-generated valid witness JSON from Go or compute it right here.
  const reqJson = fs.readFileSync(path.join(__dirname, 'sample_req.json'), 'utf8');

  const t0 = Date.now();
  const res = global.qscZkProve(reqJson);
  const dt = Date.now() - t0;
  if (res.error) {
    console.error('WASM PROVE ERROR:', res.error);
    process.exit(1);
  }
  console.log('WASM prove time:', dt, 'ms | proof size:', res.size, 'bytes | self-verified OK');
  process.exit(0);
}
main().catch(e => { console.error(e); process.exit(1); });
