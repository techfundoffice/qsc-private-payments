/* QSC post-quantum note pool page. Notes are created and read only in this browser.
   Network calls: same-origin /rpc/mainnet only. Signing happens in the QSC Wallet frame (?pool=1). */
'use strict';
(function () {
  const RPC = '/rpc/mainnet';
  const POOL = 'Q9c4aB04A060A56c3CE874f79422c0305dDd139Bc674eeE6ba459E5b04D7C64D061193cb1374435bb61457987531dC801E87612b1D5f3564eefC3523519f0FbD4';
  const DEPLOY_BLOCK = 120577;
  const DENOMS = [1n, 10n, 100n, 1000n];
  const LEVELS = 20;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const keccak = window.qscKeccak256;
  const te = new TextEncoder();

  // ---------- hex / words (QRL ABI words are 64 bytes) ----------
  const hexToBytes = (h) => { h = String(h).replace(/^0x/, ''); if (h.length % 2) h = '0' + h; return Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16)); };
  const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const cat = (...arrs) => { const n = arrs.reduce((a, b) => a + b.length, 0); const o = new Uint8Array(n); let p = 0; for (const a of arrs) { o.set(a, p); p += a.length; } return o; };
  const k256 = (...arrs) => bytesToHex(keccak(cat(...arrs)));
  const sel = (sig) => k256(te.encode(sig)).slice(0, 8);
  const word = (v) => BigInt(v).toString(16).padStart(128, '0');
  const b32word = (h) => { h = String(h).replace(/^0x/, '').toLowerCase(); if (!/^[0-9a-f]{64}$/.test(h)) throw new Error('bad bytes32'); return h + '0'.repeat(64); };
  const addrWord = (a) => { if (!isAddr(a)) throw new Error('bad address'); return a.slice(1).toLowerCase(); };
  const retB32 = (r) => '0x' + String(r).slice(2, 66).toLowerCase();
  const retUint = (r) => BigInt('0x' + String(r).slice(2, 130));
  const isAddr = (a) => /^Q[0-9a-fA-F]{128}$/.test(String(a || '').trim());
  const isB32 = (h) => /^[0-9a-fA-F]{64}$/.test(String(h || '').replace(/^0x/, ''));
  const fmtQsc = (wei) => { const b = BigInt(wei); const i = b / 10n ** 18n; const f = (b % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, ''); return f ? i + '.' + f : String(i); };
  const short = (h) => h.slice(0, 10) + '…' + h.slice(-6);
  const txLink = (h) => '<a class="mono" href="/?hub=1#explorer/tx/' + esc(h) + '">' + esc(short(h)) + '</a>';

  async function rpc(method, params) {
    const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params || [] }), cache: 'no-store' });
    const j = await r.json();
    if (j.error) { const e = new Error(j.error.message || 'RPC error'); e.data = j.error.data; throw e; }
    return j.result;
  }
  const call = (data) => rpc('qrl_call', [{ to: POOL, data }, 'latest']);

  // ---------- tree math (same as QSCNotePool) ----------
  const SEL = {
    currentRoot: sel('currentRoot(uint256)'), isKnownRoot: sel('isKnownRoot(uint256,bytes32)'), deposits: sel('deposits(uint256)'),
    withdrawals: sel('withdrawals(uint256)'), nextIndex: sel('nextIndex(uint256)'), commitments: sel('commitments(uint256,bytes32)'),
    nullifierSpent: sel('nullifierSpent(uint256,bytes32)'), deposit: sel('deposit(uint256,bytes32)'),
    withdraw: sel('withdraw(uint256,bytes32,bytes32,bytes32,address,uint32,bytes32[20])')
  };
  function zeros() { let z = '0x' + k256(te.encode('QSCNotePool empty leaf')); const out = []; for (let i = 0; i < LEVELS; i++) { out.push(z); z = '0x' + k256(hexToBytes(z), hexToBytes(z)); } return out; }
  const Z = zeros();
  const h2 = (l, r) => '0x' + k256(hexToBytes(l), hexToBytes(r));
  function commitment(ns, s, rec) { return '0x' + k256(hexToBytes(ns), hexToBytes(s), hexToBytes(rec.slice(1))); }
  function nullifierHash(ns) { return '0x' + k256(te.encode('nullifier'), hexToBytes(ns)); }
  function rootAndPath(leaves, idx) {
    let layer = leaves.slice();
    let cur = idx; const path = [];
    for (let l = 0; l < LEVELS; l++) {
      const sib = cur ^ 1;
      path.push(sib < layer.length ? layer[sib] : Z[l]);
      const next = [];
      for (let i = 0; i < layer.length; i += 2) next.push(h2(layer[i], i + 1 < layer.length ? layer[i + 1] : Z[l]));
      layer = next.length ? next : [h2(Z[l], Z[l])];
      cur = Math.floor(cur / 2);
    }
    return { root: layer[0], path };
  }

  const DEP_TOPIC = k256(te.encode('Deposit(uint256,bytes32,uint32,uint256)'));
  const WD_TOPIC = k256(te.encode('Withdrawal(uint256,address,bytes32)'));
  async function allLogs() {
    const head = parseInt(await rpc('eth_blockNumber', []), 16);
    let logs = [];
    for (let from = DEPLOY_BLOCK; from <= head; from += 2000) {
      const to = Math.min(head, from + 1999);
      const part = await rpc('eth_getLogs', [{ address: POOL, fromBlock: '0x' + from.toString(16), toBlock: '0x' + to.toString(16) }]);
      logs = logs.concat(part);
    }
    return logs;
  }
  function parseLogs(logs) {
    const deposits = [], withdrawals = [];
    for (const l of logs) {
      if (!l.topics || l.topics.length < 3 || l.removed) continue;
      const t0 = l.topics[0].slice(2, 66).toLowerCase();
      const pool = Number(BigInt(l.topics[1]));
      if (t0 === DEP_TOPIC) deposits.push({ pool, commitment: retB32(l.topics[2]), leafIndex: Number(BigInt('0x' + l.data.slice(2, 130))), block: parseInt(l.blockNumber, 16), tx: l.transactionHash });
      else if (t0 === WD_TOPIC) withdrawals.push({ pool, recipient: 'Q' + l.topics[2].slice(2).toLowerCase(), nullifierHash: retB32(l.data.slice(0, 130)), block: parseInt(l.blockNumber, 16), tx: l.transactionHash });
    }
    deposits.sort((a, b) => a.block - b.block);
    return { deposits, withdrawals };
  }
  function leavesFor(deposits, pool) {
    const leaves = [];
    for (const d of deposits) if (d.pool === pool) leaves[d.leafIndex] = d.commitment;
    for (let i = 0; i < leaves.length; i++) if (!leaves[i]) throw new Error('Deposit history is incomplete (missing leaf ' + i + '). Try again in a minute.');
    return leaves;
  }

  async function waitReceipt(hash, ms) {
    const end = Date.now() + (ms || 180000);
    while (Date.now() < end) {
      try { const r = await rpc('qrl_getTransactionReceipt', [hash]); if (r && r.blockNumber) return r; } catch (e) {}
      try { const r = await rpc('eth_getTransactionReceipt', [hash]); if (r && r.blockNumber) return r; } catch (e) {}
      await new Promise((r) => setTimeout(r, 2500));
    }
    return null;
  }

  // ---------- wallet frame ----------
  const frame = $('walletFrame');
  let wallet = { hasWallet: false, unlocked: false, address: null };
  const pending = new Map();
  let reqSeq = 0;
  window.addEventListener('message', (ev) => {
    if (ev.origin !== location.origin || ev.source !== frame.contentWindow) return;
    const m = ev.data;
    if (!m || m.qscWallet !== 1) return;
    if (m.type === 'state') { wallet = { hasWallet: !!m.hasWallet, unlocked: !!m.unlocked, address: m.address || null }; renderWallet(); return; }
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.type === 'sent') p.resolve(m.hash); else p.reject(new Error(m.error || 'Rejected in wallet'));
  });
  frame.addEventListener('load', () => { try { frame.contentWindow.postMessage({ qscWallet: 1, type: 'hello' }, location.origin); } catch (e) {} });
  function renderWallet() {
    const el = $('wstate');
    if (!wallet.hasWallet) el.textContent = 'Wallet: no wallet in this browser yet. Create or import one below.';
    else if (!wallet.unlocked) el.textContent = 'Wallet: locked (' + short(wallet.address || '') + '). Unlock it below to sign.';
    else el.textContent = 'Wallet: unlocked · ' + wallet.address;
    const r = $('depRecipient');
    if (wallet.address && !r.value.trim() && !r.dataset.touched) r.value = wallet.address;
  }
  $('depRecipient').addEventListener('input', (e) => { e.target.dataset.touched = '1'; });
  function requestSign(value, data) {
    return new Promise((resolve, reject) => {
      const id = 'pp' + (++reqSeq);
      pending.set(id, { resolve, reject });
      frame.contentWindow.postMessage({ qscWallet: 1, id, type: 'sign', to: POOL, value: String(value), data }, location.origin);
      frame.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  }
  function setStatus(id, kind, html) { const el = $(id); el.hidden = false; el.className = 'status ' + kind; el.innerHTML = html; }

  // ---------- stats + history ----------
  async function refreshStats() {
    try {
      const rows = [];
      for (let p = 0; p < 4; p++) {
        const [d, w, n] = await Promise.all([call('0x' + SEL.deposits + word(p)), call('0x' + SEL.withdrawals + word(p)), call('0x' + SEL.nextIndex + word(p))]);
        const dep = retUint(d), wd = retUint(w);
        rows.push('<tr><td>' + DENOMS[p] + ' QSC</td><td>' + dep + '</td><td>' + wd + '</td><td>' + (dep - wd) + '</td><td>' + fmtQsc((dep - wd) * DENOMS[p] * 10n ** 18n) + ' QSC</td></tr>');
      }
      const bal = await rpc('qrl_getBalance', [POOL, 'latest']);
      $('statsBody').innerHTML = rows.join('');
      $('statsNote').textContent = 'Contract balance: ' + fmtQsc(BigInt(bal)) + ' QSC. Read live from mainnet.';
      const { deposits, withdrawals } = parseLogs(await allLogs());
      const items = deposits.map((d) => ({ block: d.block, html: '<li>Deposit · ' + DENOMS[d.pool] + ' QSC · leaf ' + d.leafIndex + ' · block ' + d.block.toLocaleString('en-US') + ' · ' + txLink(d.tx) + '</li>' }))
        .concat(withdrawals.map((w) => ({ block: w.block, html: '<li>Withdrawal · ' + DENOMS[w.pool] + ' QSC · block ' + w.block.toLocaleString('en-US') + ' · ' + txLink(w.tx) + '</li>' })));
      items.sort((a, b) => b.block - a.block);
      $('history').innerHTML = items.length ? '<ul>' + items.map((i) => i.html).join('') + '</ul>' : 'No deposits yet.';
    } catch (e) { $('statsNote').textContent = 'Could not read mainnet: ' + e.message; }
  }

  // ---------- deposit ----------
  let note = null, downloaded = false, noteUrl = null;
  function noteText(n) {
    return JSON.stringify({ type: 'qsc-note-pool-note', version: 1, chainId: 7217, contract: POOL, pool: n.pool, denominationQSC: String(DENOMS[n.pool]), nullifierSecret: n.ns, secret: n.s, recipient: n.recipient, commitment: n.commitment,
      warning: 'Keep this note secret and safe. Anyone with it can withdraw, and if it is lost the deposit cannot be withdrawn.' }, null, 2);
  }
  $('btnNewNote').onclick = () => {
    const pool = parseInt($('depPool').value, 10);
    const rec = ($('depRecipient').value.trim() || wallet.address || '');
    if (!isAddr(rec)) { setStatus('depStatus', 'bad', 'Enter a valid recipient: Q followed by 128 hex characters (unlock your wallet to fill it in automatically).'); return; }
    const a = new Uint8Array(32), b = new Uint8Array(32);
    crypto.getRandomValues(a); crypto.getRandomValues(b);
    const ns = bytesToHex(a), s = bytesToHex(b);
    note = { pool, ns, s, recipient: 'Q' + rec.slice(1), commitment: commitment(ns, s, rec) };
    downloaded = false;
    $('noteBox').hidden = false;
    $('noteCommit').textContent = note.commitment;
    $('noteRec').textContent = note.recipient;
    const dl = $('btnDownload');
    dl.href = 'data:application/json;charset=utf-8,' + encodeURIComponent(noteText(note));
    dl.download = 'qsc-note-' + DENOMS[pool] + 'qsc-' + note.commitment.slice(2, 10) + '.json';
    $('chkSaved').checked = false; $('chkSaved').disabled = true;
    $('savedLbl').textContent = 'I downloaded the note and stored it safely. (Download it first.)';
    $('btnDeposit').disabled = true;
    setStatus('depStatus', 'info', 'Note created in your browser. Download it before you can deposit.');
  };
  $('depPool').onchange = () => { if (note) { note = null; $('noteBox').hidden = true; $('btnDeposit').disabled = true; setStatus('depStatus', 'info', 'Denomination changed. Create a new note.'); } };
  $('btnDownload').addEventListener('click', () => { downloaded = true; $('chkSaved').disabled = false; $('savedLbl').textContent = 'I downloaded the note and stored it safely.'; });
  $('btnCopyNote').onclick = async () => {
    if (!note) return;
    try { await navigator.clipboard.writeText(noteText(note)); downloaded = true; $('chkSaved').disabled = false; $('savedLbl').textContent = 'I copied the note and stored it safely.'; setStatus('depStatus', 'info', 'Note text copied. Save it somewhere safe and offline.'); }
    catch (e) { setStatus('depStatus', 'bad', 'Copy failed. Use Download note instead.'); }
  };
  $('chkSaved').onchange = () => { $('btnDeposit').disabled = !(note && downloaded && $('chkSaved').checked); };
  $('btnDeposit').onclick = async () => {
    if (!note || !downloaded || !$('chkSaved').checked) return;
    const n = note;
    $('btnDeposit').disabled = true;
    try {
      setStatus('depStatus', 'info', 'Approve the deposit in the wallet above.');
      const data = '0x' + SEL.deposit + word(n.pool) + b32word(n.commitment);
      const hash = await requestSign(DENOMS[n.pool] * 10n ** 18n, data);
      setStatus('depStatus', 'info', 'Deposit sent: ' + txLink(hash) + '. Waiting for it to be included…');
      const rc = await waitReceipt(hash);
      if (!rc) { setStatus('depStatus', 'info', 'Deposit sent: ' + txLink(hash) + '. Not confirmed yet; check the explorer.'); return; }
      if (BigInt(rc.status) !== 1n) { setStatus('depStatus', 'bad', 'Deposit failed on chain: ' + txLink(hash)); return; }
      setStatus('depStatus', 'ok', '<b>Deposit confirmed</b> in block ' + parseInt(rc.blockNumber, 16).toLocaleString('en-US') + ': ' + txLink(hash) + '. Keep your downloaded note: it is the only way to withdraw.');
      note = null; $('noteBox').hidden = true;
      refreshStats();
    } catch (e) { setStatus('depStatus', 'bad', 'Deposit not sent: ' + esc(e.message)); $('btnDeposit').disabled = false; }
  };

  // ---------- withdraw ----------
  let wd = null;
  function parseNote(text) {
    let o;
    try { o = JSON.parse(text); } catch (e) { throw new Error('This is not a valid note (not JSON).');
    }
    if (!o || typeof o !== 'object') throw new Error('This is not a valid note.');
    const ns = String(o.nullifierSecret || '').replace(/^0x/, '').toLowerCase();
    const s = String(o.secret || '').replace(/^0x/, '').toLowerCase();
    const rec = String(o.recipient || '').trim();
    const pool = Number(o.pool);
    if (!isB32(ns) || !isB32(s)) throw new Error('This note is missing its secrets or they are malformed.');
    if (!isAddr(rec)) throw new Error('This note has an invalid recipient address.');
    if (!(pool >= 0 && pool <= 3 && Number.isInteger(pool))) throw new Error('This note has an unknown denomination.');
    if (o.contract && String(o.contract).toLowerCase() !== POOL.toLowerCase()) throw new Error('This note belongs to a different contract.');
    const c = commitment(ns, s, rec);
    if (o.commitment && String(o.commitment).toLowerCase() !== c) throw new Error('This note is damaged: its commitment does not match its contents.');
    return { pool, ns, s, recipient: 'Q' + rec.slice(1), commitment: c };
  }
  $('wdFile').onchange = async (e) => { const f = e.target.files && e.target.files[0]; if (!f) return; if (f.size > 20000) { setStatus('wdStatus', 'bad', 'That file is too large to be a note.'); return; } $('wdText').value = await f.text(); $('btnCheckNote').click(); };
  $('btnCheckNote').onclick = async () => {
    wd = null; $('btnWithdraw').disabled = true;
    try {
      const n = parseNote($('wdText').value.trim());
      setStatus('wdStatus', 'info', 'Checking the note against mainnet…');
      const known = retUint(await call('0x' + SEL.commitments + word(n.pool) + b32word(n.commitment)));
      if (known === 0n) throw new Error('No deposit with this note was found in the ' + DENOMS[n.pool] + ' QSC pool.');
      const spent = retUint(await call('0x' + SEL.nullifierSpent + word(n.pool) + b32word(nullifierHash(n.ns))));
      if (spent !== 0n) throw new Error('This note has already been withdrawn. Each note can be withdrawn only once.');
      const { deposits } = parseLogs(await allLogs());
      const leaves = leavesFor(deposits, n.pool);
      const idx = leaves.findIndex((l) => l === n.commitment);
      if (idx < 0) throw new Error('The deposit for this note is not in the public deposit history yet. Try again in a minute.');
      const { root, path } = rootAndPath(leaves, idx);
      const okRoot = retUint(await call('0x' + SEL.isKnownRoot + word(n.pool) + b32word(root)));
      if (okRoot === 0n) throw new Error('The rebuilt Merkle root is not recognised by the contract.');
      wd = Object.assign({ idx, root, path }, n);
      $('btnWithdraw').disabled = false;
      setStatus('wdStatus', 'ok', 'Note is valid and unspent. Denomination ' + DENOMS[n.pool] + ' QSC, leaf ' + idx + '. Pays <span class="mono">' + esc(n.recipient) + '</span>. Press “Withdraw with wallet”.');
    } catch (e) { setStatus('wdStatus', 'bad', esc(e.message)); }
  };
  $('btnWithdraw').onclick = async () => {
    if (!wd) return;
    const n = wd; $('btnWithdraw').disabled = true;
    try {
      setStatus('wdStatus', 'info', 'Approve the withdrawal in the wallet above.');
      const data = '0x' + SEL.withdraw + word(n.pool) + b32word(n.root) + b32word(n.ns) + b32word(n.s) + addrWord(n.recipient) + word(n.idx) + n.path.map(b32word).join('');
      const hash = await requestSign(0n, data);
      setStatus('wdStatus', 'info', 'Withdrawal sent: ' + txLink(hash) + '. Waiting for it to be included…');
      const rc = await waitReceipt(hash);
      if (!rc) { setStatus('wdStatus', 'info', 'Withdrawal sent: ' + txLink(hash) + '. Not confirmed yet; check the explorer.'); return; }
      if (BigInt(rc.status) !== 1n) { setStatus('wdStatus', 'bad', 'Withdrawal failed on chain (for example, the note was already withdrawn): ' + txLink(hash)); return; }
      setStatus('wdStatus', 'ok', '<b>Withdrawal confirmed</b>: ' + DENOMS[n.pool] + ' QSC paid to <span class="mono">' + esc(n.recipient) + '</span> in block ' + parseInt(rc.blockNumber, 16).toLocaleString('en-US') + ': ' + txLink(hash) + '.');
      wd = null; refreshStats();
    } catch (e) { setStatus('wdStatus', 'bad', 'Withdrawal not sent: ' + esc(e.message)); $('btnWithdraw').disabled = !!wd ? false : true; }
  };

  refreshStats();
  setInterval(refreshStats, 60000);
  window.qscNotePoolUI = { selectors: SEL };
})();
