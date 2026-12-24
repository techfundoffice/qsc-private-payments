const fs = require('fs');
const path = require('path');

// Portable Hyperion JSON compiler lookup.
// Override with HYPERION_JSON=/absolute/or/relative/path/to/hypjson-....js
const COMPILER_NAME = 'hypjson-v0.3.1+commit.f8af5b22.js';
function resolveCompiler() {
  const candidates = [];
  if (process.env.HYPERION_JSON) candidates.push(path.resolve(process.env.HYPERION_JSON));
  candidates.push(path.resolve(__dirname, COMPILER_NAME));
  candidates.push(path.resolve(__dirname, '..', COMPILER_NAME));
  candidates.push(path.resolve(__dirname, '..', '..', COMPILER_NAME));
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(
    'Hyperion compiler not found. Set HYPERION_JSON to ' + COMPILER_NAME +
    ' (Hyperion 0.3.1+commit.f8af5b22). Looked in: ' + candidates.join(', ')
  );
}

const m = require(resolveCompiler());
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
