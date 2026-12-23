(() => {
  'use strict';
  const CHAIN_ID = 7217;
  const RPC = '/rpc/mainnet';
  const POOL_V1 = 'Q9c4aB04A060A56c3CE874f79422c0305dDd139Bc674eeE6ba459E5b04D7C64D061193cb1374435bb61457987531dC801E87612b1D5f3564eefC3523519f0FbD4';
  const POOL_V2 = 'Q49bc362E00302D8834631B138cD9941Ac419e888D8388A62f5384F88B5C349B2862D428E2c9b584adA3d784bCd560f16905006421361d1724891Ac39DD47E7BC';
  const V2_DEPLOY_BLOCK = 120778;
  const DEPOSIT_TOPIC0 = '0xe04992c72c2cf4717874138f0af52919630478631494968d8ee176d84cca27530000000000000000000000000000000000000000000000000000000000000000';
  const GOLDILOCKS_P = 0xffffffff00000001n;
  const DENOMS = [1n, 10n, 100n, 1000n];
  const SEL = {
    deposit: 'c9630cb0',
    withdrawV1: '81fce8fd',
    deposits: 'b02c43d0',
    withdrawals: '5cc07076',
    nextIndex: 'd094a9e3',
    currentRoot: '49427343',
    isKnownRoot: 'a6f51d4a',
    nullifierSpent: 'bb01a470'
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const hexOf = (u) => Array.from(u).map((b) => b.toString(16).padStart(2, '0')).join('');
  const unhex = (h) => { const s = String(h).replace(/^0x/i, ''); const o = new Uint8Array(s.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16); return o; };
  const isAddr = (s) => /^Q[0-9a-fA-F]{128}$/.test(String(s || '').trim());
  const isHex32 = (s) => /^0x[0-9a-fA-F]{64}$/.test(String(s || '').trim());
  const short = (s) => (s && s.length > 18 ? s.slice(0, 10) + '…' + s.slice(-6) : s || '');
  const word = (n) => BigInt(n).toString(16).padStart(128, '0');
  const b32Word = (hex32) => hex32.replace(/^0x/i, '').toLowerCase().padEnd(128, '0');
  const addrWord = (addr) => addr.slice(1).toLowerCase().padStart(128, '0');
  const fmtQsc = (wei) => { const w = BigInt(wei), whole = w / 10n ** 18n, frac = (w % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, ''); return frac ? whole + '.' + frac.slice(0, 4) : whole.toString(); };

  let mode = 'v2';

  async function rpc(method, params) {
    const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    if (!r.ok) throw new Error('RPC HTTP ' + r.status);
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || 'RPC error');
    return j.result;
  }
  async function rpcBatch(calls) {
    const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(calls.map((c, i) => ({ jsonrpc: '2.0', id: i + 1, method: c.method, params: c.params }))) });
    if (!r.ok) throw new Error('RPC HTTP ' + r.status);
    const arr = await r.json();
    if (!Array.isArray(arr)) throw new Error('Bad batch RPC response');
    return arr.map((j) => { if (j.error) throw new Error(j.error.message || 'RPC error'); return j.result; });
  }
  async function callPool(addr, data) { return rpc('qrl_call', [{ to: addr, data }, 'latest']); }
  function retUint(hex) { return hex && hex !== '0x' ? BigInt(hex) : 0n; }
  function retBool(hex) { return retUint(hex) !== 0n; }

  async function waitReceipt(hash) {
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try { const rc = await rpc('qrl_getTransactionReceipt', [hash]); if (rc) return rc; } catch (e) {}
    }
    return null;
  }

  function setStatus(id, kind, html) { const el = $(id); el.hidden = false; el.className = 'status ' + kind; el.innerHTML = html; }

  // ---------- Web Worker for WASM Poseidon2 + FRI-STARK prover ----------
  let zkWorker = null;
  let zkSeq = 0;
  const zkPending = new Map();
  function zkCall(op, payload) {
    if (!zkWorker) {
      zkWorker = new Worker('/private-payments/zk-worker.js');
      zkWorker.onmessage = (ev) => {
        const m = ev.data || {};
        const p = zkPending.get(m.id);
        if (!p) return;
        zkPending.delete(m.id);
        if (m.ok) p.resolve(m.result); else p.reject(new Error(m.error || 'Prover error'));
      };
      zkWorker.onerror = (ev) => {
        for (const [, p] of zkPending) p.reject(new Error(ev.message || 'Worker error'));
        zkPending.clear();
      };
    }
    return new Promise((resolve, reject) => {
      const id = ++zkSeq;
      zkPending.set(id, { resolve, reject });
      zkWorker.postMessage({ id, op, payload });
    });
  }

  // Generate 32-byte canonical Goldilocks digest (4 x uint64 < P)
  function randomGoldilocksDigestHex() {
    const out = new Uint8Array(32);
    const dv = new DataView(out.buffer);
    const tmp = new Uint8Array(8);
    const tdv = new DataView(tmp.buffer);
    for (let i = 0; i < 4; i++) {
      while (true) {
        crypto.getRandomValues(tmp);
        const v = tdv.getBigUint64(0, false);
        if (v < GOLDILOCKS_P) {
          dv.setBigUint64(i * 8, v, false);
          break;
        }
      }
    }
    return '0x' + hexOf(out);
  }

  // ---------- Wallet iframe bridge ----------
  const frame = $('walletFrame');
  let wallet = { hasWallet: false, unlocked: false, address: null };
  let reqSeq = 0;
  const pending = new Map();
  window.addEventListener('message', (ev) => {
    if (ev.origin !== location.origin || ev.source !== frame.contentWindow) return;
    const m = ev.data;
    if (!m || m.qscWallet !== 1) return;
    if (m.type === 'state') { wallet = m; renderWallet(); return; }
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    if (m.type === 'sent') p.resolve(m.hash); else p.reject(new Error(m.error || 'Rejected in wallet'));
  });
  frame.addEventListener('load', () => { try { frame.contentWindow.postMessage({ qscWallet: 1, type: 'hello' }, location.origin); } catch (e) {} });
  function renderWallet() {
    const el = $('wstate');
    if (!wallet.hasWallet) el.textContent = 'Wallet: no wallet in this browser yet. Create or import one below to deposit.';
    else if (!wallet.unlocked) el.textContent = 'Wallet: locked (' + short(wallet.address || '') + '). Unlock it below to sign deposits.';
    else el.textContent = 'Wallet: unlocked · ' + wallet.address;
    const r = $('depRecipient');
    if (r && wallet.address && !r.value.trim() && !r.dataset.touched) r.value = wallet.address;
  }
  $('depRecipient').addEventListener('input', (e) => { e.target.dataset.touched = '1'; });
  function requestSign(to, value, data) {
    return new Promise((resolve, reject) => {
      const id = 'pp' + (++reqSeq);
      pending.set(id, { resolve, reject });
      frame.contentWindow.postMessage({ qscWallet: 1, id, type: 'sign', to, value: String(value), data }, location.origin);
      frame.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  }

  // ---------- Mode switch ----------
  function setMode(m) {
    mode = m;
    $('tabV2').classList.toggle('active', m === 'v2');
    $('tabV1').classList.toggle('active', m === 'v1');
    $('tabV2').setAttribute('aria-selected', m === 'v2' ? 'true' : 'false');
    $('tabV1').setAttribute('aria-selected', m === 'v1' ? 'true' : 'false');
    $('bannerV2').hidden = m !== 'v2';
    $('bannerV1').hidden = m !== 'v1';
    $('paneV2').hidden = m !== 'v2';
    $('paneV1').hidden = m !== 'v1';
    $('statsVer').textContent = m === 'v2' ? 'v2 Private' : 'v1 Legacy';
    refreshStats();
  }
  $('tabV2').addEventListener('click', () => setMode('v2'));
  $('tabV1').addEventListener('click', () => setMode('v1'));

  // ---------- Stats ----------
  async function refreshStats() {
    const poolAddr = mode === 'v2' ? POOL_V2 : POOL_V1;
    try {
      const rows = [];
      for (let p = 0; p < 4; p++) {
        const [d, w] = await Promise.all([
          callPool(poolAddr, '0x' + SEL.deposits + word(p)),
          callPool(poolAddr, '0x' + SEL.withdrawals + word(p))
        ]);
        const dep = retUint(d), wd = retUint(w);
        rows.push('<tr><td>' + DENOMS[p] + ' QSC</td><td>' + dep + '</td><td>' + wd + '</td><td>' + (dep - wd) + '</td><td>' + fmtQsc((dep - wd) * DENOMS[p] * 10n ** 18n) + ' QSC</td></tr>');
      }
      $('statsBody').innerHTML = rows.join('');
      const bn = retUint(await rpc('qrl_blockNumber', []));
      $('statsNote').textContent = 'Live from QSC mainnet block #' + bn.toLocaleString() + ' (' + (mode === 'v2' ? 'Note Pool v2' : 'Note Pool v1') + ').';
    } catch (e) {
      $('statsBody').innerHTML = '<tr><td colspan="5">Could not load stats: ' + esc(e.message) + '</td></tr>';
    }
  }

  // ==================== V2 PRIVATE DEPOSIT ====================
  let curV2Note = null;
  $('btnV2NewNote').addEventListener('click', async () => {
    try {
      $('btnV2NewNote').disabled = true;
      setStatus('v2DepStatus', 'info', 'Loading WebAssembly prover & computing Poseidon2 commitment…');
      const pool = Number($('v2DepPool').value);
      const nullifierSecret = randomGoldilocksDigestHex();
      const secret = randomGoldilocksDigestHex();
      const hashes = await zkCall('note', { nullifierSecret, secret });
      curV2Note = {
        version: 2,
        chainId: CHAIN_ID,
        poolAddress: POOL_V2,
        pool,
        amountQsc: Number(DENOMS[pool]),
        nullifierSecret,
        secret,
        commitment: hashes.commitment,
        nullifierHash: hashes.nullifierHash,
        createdAt: new Date().toISOString()
      };
      $('v2NoteCommit').textContent = curV2Note.commitment;
      $('v2NoteNullHash').textContent = curV2Note.nullifierHash;
      $('v2NoteBox').hidden = false;
      $('chkV2Saved').checked = false;
      $('btnV2Deposit').disabled = true;
      $('v2DepStatus').hidden = true;
    } catch (e) {
      setStatus('v2DepStatus', 'bad', 'Could not create note: ' + esc(e.message));
    } finally {
      $('btnV2NewNote').disabled = false;
    }
  });
  $('btnV2Download').addEventListener('click', () => {
    if (!curV2Note) return;
    const blob = new Blob([JSON.stringify(curV2Note, null, 2) + '\n'], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'qsc-zk-note-v2-' + curV2Note.amountQsc + 'QSC-' + curV2Note.commitment.slice(2, 10) + '.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1500);
  });
  $('btnV2Copy').addEventListener('click', async () => {
    if (!curV2Note) return;
    try { await navigator.clipboard.writeText(JSON.stringify(curV2Note, null, 2)); setStatus('v2DepStatus', 'info', 'v2 note JSON copied to clipboard.'); }
    catch { setStatus('v2DepStatus', 'bad', 'Clipboard copy blocked; use Download instead.'); }
  });
  $('chkV2Saved').addEventListener('change', (e) => { $('btnV2Deposit').disabled = !e.target.checked || !curV2Note; });
  $('btnV2Deposit').addEventListener('click', async () => {
    if (!curV2Note) return;
    $('btnV2Deposit').disabled = true;
    setStatus('v2DepStatus', 'info', 'Waiting for confirmation in the QSC Wallet above…');
    try {
      const data = '0x' + SEL.deposit + word(curV2Note.pool) + b32Word(curV2Note.commitment);
      const val = DENOMS[curV2Note.pool] * 10n ** 18n;
      const hash = await requestSign(POOL_V2, val, data);
      setStatus('v2DepStatus', 'info', 'Deposit sent: <span class="mono">' + esc(hash) + '</span>. Waiting for block confirmation…');
      const rc = await waitReceipt(hash);
      if (rc && rc.status === '0x1') {
        const bn = Number(BigInt(rc.blockNumber));
        setStatus('v2DepStatus', 'ok', 'Private deposit confirmed in block #' + bn.toLocaleString() + '. Tx: <a class="mono" href="/?hub=1#explorer/tx/' + esc(hash) + '">' + esc(hash) + '</a>');
        refreshStats();
      } else {
        setStatus('v2DepStatus', 'bad', 'Deposit transaction reverted or did not confirm. Tx: <span class="mono">' + esc(hash) + '</span>');
      }
    } catch (e) {
      setStatus('v2DepStatus', 'bad', 'Deposit cancelled or failed: ' + esc(e.message));
    } finally {
      $('btnV2Deposit').disabled = !$('chkV2Saved').checked;
    }
  });

  // ==================== V2 PRIVATE WITHDRAWAL ====================
  let parsedV2Note = null;
  function parseV2NoteText(raw) {
    parsedV2Note = null;
    updateV2WithdrawBtn();
    const s = String(raw || '').trim();
    if (!s) { $('v2WdPreview').textContent = ''; return; }
    try {
      const n = JSON.parse(s);
      if (n.version !== 2) throw new Error('Expected v2 note (got version ' + n.version + ')');
      if (Number(n.chainId) !== CHAIN_ID) throw new Error('Note is for chain ' + n.chainId + ', not QSC mainnet 7217');
      if (![0, 1, 2, 3].includes(Number(n.pool))) throw new Error('Bad pool index');
      if (!isHex32(n.nullifierSecret) || !isHex32(n.secret)) throw new Error('Missing nullifierSecret or secret');
      parsedV2Note = n;
      $('v2WdPreview').textContent = 'Loaded v2 note: ' + DENOMS[n.pool] + ' QSC · commitment ' + short(n.commitment || '(will derive)');
      updateV2WithdrawBtn();
    } catch (e) {
      $('v2WdPreview').textContent = 'Invalid v2 note: ' + e.message;
    }
  }
  function updateV2WithdrawBtn() {
    $('btnV2Withdraw').disabled = !(parsedV2Note && isAddr($('v2WdRecipient').value.trim()));
  }
  $('v2WdText').addEventListener('input', (e) => parseV2NoteText(e.target.value));
  $('v2WdRecipient').addEventListener('input', updateV2WithdrawBtn);
  $('v2WdFile').addEventListener('change', async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const txt = await f.text();
    $('v2WdText').value = txt;
    parseV2NoteText(txt);
  });

  async function fetchV2PoolLeaves(pool) {
    const latest = Number(retUint(await rpc('qrl_blockNumber', [])));
    const poolTopic = '0x' + word(pool);
    const chunks = [];
    for (let from = V2_DEPLOY_BLOCK; from <= latest; from += 1999) {
      const to = Math.min(latest, from + 1998);
      chunks.push({ from, to });
    }
    const allLogs = [];
    for (let i = 0; i < chunks.length; i += 8) {
      const batch = chunks.slice(i, i + 8).map((c) => ({
        method: 'qrl_getLogs',
        params: [{
          address: POOL_V2,
          fromBlock: '0x' + c.from.toString(16),
          toBlock: '0x' + c.to.toString(16),
          topics: [DEPOSIT_TOPIC0, poolTopic]
        }]
      }));
      const resArr = await rpcBatch(batch);
      for (const logs of resArr) {
        if (Array.isArray(logs)) allLogs.push(...logs);
      }
    }
    // Sort by leafIndex (first 64-byte word of data)
    const leaves = [];
    for (const lg of allLogs) {
      if (!lg.topics || lg.topics.length < 3) continue;
      const cm = '0x' + lg.topics[2].slice(2, 66).toLowerCase();
      const idx = Number(BigInt('0x' + lg.data.slice(2, 130)));
      leaves[idx] = cm;
    }
    return leaves;
  }

  function encodeRelayRaw(pool, rootHex, nhHex, recipientAddr, fee, proofHex) {
    const magic = new TextEncoder().encode('QSCRELAY'); // 8B
    const rootB = unhex(rootHex); // 32B
    const nhB = unhex(nhHex); // 32B
    const recB = unhex(recipientAddr.slice(1)); // 64B
    const feeB = new Uint8Array(8);
    new DataView(feeB.buffer).setBigUint64(0, BigInt(fee), false);
    const proofB = unhex(proofHex);
    const out = new Uint8Array(8 + 1 + 32 + 32 + 64 + 8 + proofB.length);
    let o = 0;
    out.set(magic, o); o += 8;
    out[o++] = pool & 0xff;
    out.set(rootB, o); o += 32;
    out.set(nhB, o); o += 32;
    out.set(recB, o); o += 64;
    out.set(feeB, o); o += 8;
    out.set(proofB, o);
    return '0x' + hexOf(out);
  }

  $('btnV2Withdraw').addEventListener('click', async () => {
    if (!parsedV2Note) return;
    const recipient = $('v2WdRecipient').value.trim();
    if (!isAddr(recipient)) {
      setStatus('v2WdStatus', 'bad', 'Enter a valid 129-character QSC recipient address.');
      return;
    }
    $('btnV2Withdraw').disabled = true;
    let timer = null;
    try {
      const pool = Number(parsedV2Note.pool);
      setStatus('v2WdStatus', 'info', 'Step 1/4: Deriving commitment & nullifier in WebAssembly…');
      const hashes = await zkCall('note', { nullifierSecret: parsedV2Note.nullifierSecret, secret: parsedV2Note.secret });
      const cm = hashes.commitment.toLowerCase();
      const nh = hashes.nullifierHash.toLowerCase();

      // Check nullifier not already spent
      const spentHex = await callPool(POOL_V2, '0x' + SEL.nullifierSpent + word(pool) + b32Word(nh));
      if (retBool(spentHex)) {
        throw new Error('This note has already been withdrawn (nullifier already spent).');
      }

      setStatus('v2WdStatus', 'info', 'Step 2/4: Syncing on-chain deposits & building 20-level Poseidon2 Merkle path…');
      const leaves = await fetchV2PoolLeaves(pool);
      const leafIndex = leaves.indexOf(cm);
      if (leafIndex < 0) {
        throw new Error('Deposit commitment not found in Note Pool v2 on-chain events. Confirm the deposit mined first.');
      }
      const mp = await zkCall('merkle', { leaves, leafIndex });
      const knownHex = await callPool(POOL_V2, '0x' + SEL.isKnownRoot + word(pool) + b32Word(mp.root));
      if (!retBool(knownHex)) {
        throw new Error('Computed Merkle root is not in the on-chain root history.');
      }

      const t0 = Date.now();
      const updateTimer = () => {
        const s = ((Date.now() - t0) / 1000).toFixed(1);
        setStatus('v2WdStatus', 'info', 'Step 3/4: Generating post-quantum FRI-STARK proof in WebAssembly… (' + s + 's elapsed, leaf #' + leafIndex + ' of ' + leaves.length + ')');
      };
      updateTimer();
      timer = setInterval(updateTimer, 300);

      const proveRes = await zkCall('prove', {
        chainId: CHAIN_ID,
        poolAddress: POOL_V2,
        pool,
        root: mp.root,
        nullifierHash: nh,
        recipient,
        fee: 0,
        nullifierSecret: parsedV2Note.nullifierSecret,
        secret: parsedV2Note.secret,
        siblings: mp.siblings,
        pathBits: mp.pathBits
      });
      clearInterval(timer); timer = null;

      setStatus('v2WdStatus', 'info', 'Step 4/4: Proof ready (' + (proveRes.size / 1024).toFixed(1) + ' KB in ' + (proveRes.elapsedMs / 1000).toFixed(1) + 's). Submitting privately through the zero-fee relayer…');
      const relayHex = encodeRelayRaw(pool, mp.root, nh, recipient, 0, proveRes.proofHex);
      const txHash = await rpc('qrl_sendRawTransaction', [relayHex]);

      setStatus('v2WdStatus', 'info', 'Relayer broadcast tx: <span class="mono">' + esc(txHash) + '</span>. Waiting for block confirmation…');
      const rc = await waitReceipt(txHash);
      if (rc && rc.status === '0x1') {
        const bn = Number(BigInt(rc.blockNumber));
        setStatus('v2WdStatus', 'ok', 'Private withdrawal confirmed in block #' + bn.toLocaleString() + '! ' + DENOMS[pool] + ' QSC sent to <span class="mono">' + esc(short(recipient)) + '</span> (relayer paid gas). Tx: <a class="mono" href="/?hub=1#explorer/tx/' + esc(txHash) + '">' + esc(txHash) + '</a>');
        refreshStats();
      } else {
        setStatus('v2WdStatus', 'bad', 'Relayed withdrawal reverted or timed out. Tx: <span class="mono">' + esc(txHash) + '</span>');
      }
    } catch (e) {
      if (timer) clearInterval(timer);
      setStatus('v2WdStatus', 'bad', 'Private withdrawal failed: ' + esc(e.message));
    } finally {
      updateV2WithdrawBtn();
    }
  });

  // ==================== V1 LEGACY MODE (preserved) ====================
  const k256 = (u) => window.qscKeccak256(u);
  function v1Commit(pool, nullifier, secret, recipient) {
    const tag = new TextEncoder().encode('QSC-NOTE-V1');
    const p32 = new Uint8Array(32); p32[31] = pool & 0xff;
    const recB = unhex(recipient.slice(1));
    const buf = new Uint8Array(tag.length + 32 + 32 + 32 + 64);
    let o = 0; buf.set(tag, o); o += tag.length; buf.set(p32, o); o += 32; buf.set(nullifier, o); o += 32; buf.set(secret, o); o += 32; buf.set(recB, o);
    return '0x' + hexOf(k256(buf));
  }
  function v1NullHash(nullifier) {
    const tag = new TextEncoder().encode('QSC-NULL-V1');
    const buf = new Uint8Array(tag.length + 32);
    buf.set(tag, 0); buf.set(nullifier, tag.length);
    return '0x' + hexOf(k256(buf));
  }

  let curV1Note = null;
  $('btnNewNote').addEventListener('click', () => {
    const pool = Number($('depPool').value);
    const rec = $('depRecipient').value.trim();
    if (!isAddr(rec)) { setStatus('depStatus', 'bad', 'Enter a valid 129-character QSC recipient address.'); return; }
    const nullifier = new Uint8Array(32), secret = new Uint8Array(32);
    crypto.getRandomValues(nullifier); crypto.getRandomValues(secret);
    curV1Note = {
      version: 1, chainId: CHAIN_ID, poolAddress: POOL_V1, pool, amountQsc: Number(DENOMS[pool]),
      recipient: rec, nullifier: '0x' + hexOf(nullifier), secret: '0x' + hexOf(secret),
      commitment: v1Commit(pool, nullifier, secret, rec), nullifierHash: v1NullHash(nullifier),
      createdAt: new Date().toISOString()
    };
    $('noteCommit').textContent = curV1Note.commitment;
    $('noteRec').textContent = curV1Note.recipient;
    $('noteBox').hidden = false;
    $('chkSaved').checked = false;
    $('btnDeposit').disabled = true;
    $('depStatus').hidden = true;
  });
  $('btnDownload').addEventListener('click', () => {
    if (!curV1Note) return;
    const blob = new Blob([JSON.stringify(curV1Note, null, 2) + '\n'], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = 'qsc-note-v1-' + curV1Note.amountQsc + 'QSC-' + curV1Note.commitment.slice(2, 10) + '.json';
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1500);
  });
  $('btnCopy').addEventListener('click', async () => {
    if (!curV1Note) return;
    try { await navigator.clipboard.writeText(JSON.stringify(curV1Note, null, 2)); setStatus('depStatus', 'info', 'v1 note JSON copied.'); }
    catch { setStatus('depStatus', 'bad', 'Clipboard copy blocked.'); }
  });
  $('chkSaved').addEventListener('change', (e) => { $('btnDeposit').disabled = !e.target.checked || !curV1Note; });
  $('btnDeposit').addEventListener('click', async () => {
    if (!curV1Note) return;
    $('btnDeposit').disabled = true;
    setStatus('depStatus', 'info', 'Waiting for confirmation in the QSC Wallet above…');
    try {
      const data = '0x' + SEL.deposit + word(curV1Note.pool) + b32Word(curV1Note.commitment);
      const val = DENOMS[curV1Note.pool] * 10n ** 18n;
      const hash = await requestSign(POOL_V1, val, data);
      setStatus('depStatus', 'info', 'Sent: <span class="mono">' + esc(hash) + '</span>. Waiting for confirmation…');
      const rc = await waitReceipt(hash);
      if (rc && rc.status === '0x1') {
        setStatus('depStatus', 'ok', 'v1 deposit confirmed in block #' + Number(BigInt(rc.blockNumber)).toLocaleString() + '. Tx: <a class="mono" href="/?hub=1#explorer/tx/' + esc(hash) + '">' + esc(hash) + '</a>');
        refreshStats();
      } else {
        setStatus('depStatus', 'bad', 'v1 deposit reverted or did not confirm.');
      }
    } catch (e) { setStatus('depStatus', 'bad', 'Deposit failed: ' + esc(e.message)); }
    finally { $('btnDeposit').disabled = !$('chkSaved').checked; }
  });

  let parsedV1Note = null;
  function parseV1NoteText(raw) {
    parsedV1Note = null; $('btnWithdraw').disabled = true;
    const s = String(raw || '').trim();
    if (!s) { $('wdPreview').textContent = ''; return; }
    try {
      const n = JSON.parse(s);
      if (n.version !== 1 || Number(n.chainId) !== CHAIN_ID || ![0, 1, 2, 3].includes(Number(n.pool))) throw new Error('Bad v1 note fields');
      if (!isHex32(n.nullifier) || !isHex32(n.secret) || !isAddr(n.recipient)) throw new Error('Bad v1 secrets or recipient');
      parsedV1Note = n;
      $('wdPreview').textContent = 'Loaded v1 note: ' + DENOMS[n.pool] + ' QSC -> ' + short(n.recipient);
      $('btnWithdraw').disabled = false;
    } catch (e) { $('wdPreview').textContent = 'Invalid v1 note: ' + e.message; }
  }
  $('wdText').addEventListener('input', (e) => parseV1NoteText(e.target.value));
  $('wdFile').addEventListener('change', async (e) => { const f = e.target.files && e.target.files[0]; if (!f) return; const t = await f.text(); $('wdText').value = t; parseV1NoteText(t); });
  $('btnWithdraw').addEventListener('click', async () => {
    if (!parsedV1Note) return;
    $('btnWithdraw').disabled = true;
    setStatus('wdStatus', 'info', 'Building v1 Merkle proof…');
    try {
      const pool = Number(parsedV1Note.pool);
      const nullB = unhex(parsedV1Note.nullifier), secB = unhex(parsedV1Note.secret);
      const cm = v1Commit(pool, nullB, secB, parsedV1Note.recipient).toLowerCase();
      const latest = Number(retUint(await rpc('qrl_blockNumber', [])));
      const poolTopic = '0x' + word(pool);
      const allLogs = [];
      for (let from = 120500; from <= latest; from += 1999) {
        const logs = await rpc('qrl_getLogs', [{ address: POOL_V1, fromBlock: '0x' + from.toString(16), toBlock: '0x' + Math.min(latest, from + 1998).toString(16), topics: [DEPOSIT_TOPIC0, poolTopic] }]);
        if (Array.isArray(logs)) allLogs.push(...logs);
      }
      const leaves = [];
      for (const lg of allLogs) {
        if (!lg.topics || lg.topics.length < 3) continue;
        leaves[Number(BigInt('0x' + lg.data.slice(2, 130)))] = '0x' + lg.topics[2].slice(2, 66).toLowerCase();
      }
      const leafIdx = leaves.indexOf(cm);
      if (leafIdx < 0) throw new Error('v1 deposit commitment not found on chain.');
      const zeros = [new Uint8Array(32)];
      for (let i = 1; i < 20; i++) { const b = new Uint8Array(64); b.set(zeros[i - 1], 0); b.set(zeros[i - 1], 32); zeros.push(k256(b)); }
      let level = leaves.map((h) => h ? unhex(h) : zeros[0]);
      const sibs = [];
      let idx = leafIdx;
      for (let lvl = 0; lvl < 20; lvl++) {
        const sibIdx = idx ^ 1;
        sibs.push(sibIdx < level.length ? level[sibIdx] : zeros[lvl]);
        const next = [];
        for (let i = 0; i < Math.ceil(level.length / 2); i++) {
          const b = new Uint8Array(64);
          b.set(level[2 * i] || zeros[lvl], 0); b.set(level[2 * i + 1] || zeros[lvl], 32);
          next.push(k256(b));
        }
        level = next; idx >>= 1;
      }
      const rootHex = '0x' + hexOf(level[0]);
      let data = '0x' + SEL.withdrawV1 + word(pool) + b32Word(rootHex) + b32Word(parsedV1Note.nullifier) + b32Word(parsedV1Note.secret) + addrWord(parsedV1Note.recipient);
      for (let i = 0; i < 20; i++) data += b32Word('0x' + hexOf(sibs[i]));
      data += word(leafIdx);
      setStatus('wdStatus', 'info', 'Waiting for confirmation in QSC Wallet above…');
      const hash = await requestSign(POOL_V1, 0n, data);
      const rc = await waitReceipt(hash);
      if (rc && rc.status === '0x1') {
        setStatus('wdStatus', 'ok', 'v1 withdrawal confirmed in block #' + Number(BigInt(rc.blockNumber)).toLocaleString() + '. Tx: <a class="mono" href="/?hub=1#explorer/tx/' + esc(hash) + '">' + esc(hash) + '</a>');
        refreshStats();
      } else { setStatus('wdStatus', 'bad', 'v1 withdrawal reverted.'); }
    } catch (e) { setStatus('wdStatus', 'bad', 'v1 withdrawal failed: ' + esc(e.message)); }
    finally { $('btnWithdraw').disabled = !parsedV1Note; }
  });

  // Boot
  refreshStats();
})();
