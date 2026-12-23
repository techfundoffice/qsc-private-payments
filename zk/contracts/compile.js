const m = require('/workspace/quantum-coin/pq-private-payments/hypjson-v0.3.1+commit.f8af5b22.js');
const fs = require('fs');
const path = require('path');
const compile = m.cwrap('hyperion_compile', 'string', ['string', 'number', 'number']);
const dir = __dirname;
const merged = { contracts: {} };
for (const f of ['QSCStarkVerifier.hyp', 'QSCNotePoolV2.hyp']) {
  const raw = compile(JSON.stringify({
    language: 'Hyperion',
    sources: { [f]: { content: fs.readFileSync(path.join(dir, f), 'utf8') } },
    settings: { optimizer: { enabled: true, runs: 200 }, outputSelection: { '*': { '*': ['abi', 'qrvm.bytecode.object', 'qrvm.deployedBytecode.object'] } } }
  }), 0, 0);
  const out = JSON.parse(raw);
  let bad = false;
  for (const e of out.errors || []) {
    if (e.severity === 'error') { console.error(e.formattedMessage || e.message); bad = true; }
  }
  if (bad) process.exit(1);
  Object.assign(merged.contracts, out.contracts);
  for (const [name, c] of Object.entries(out.contracts[f] || {})) {
    const rt = c.qrvm.deployedBytecode.object.length / 2;
    console.log(f, name, 'init:', c.qrvm.bytecode.object.length / 2, 'runtime:', rt, rt > 24576 ? 'EXCEEDS 24576!' : 'OK');
  }
}
fs.writeFileSync(path.join(dir, 'build.json'), JSON.stringify(merged, null, 1));
