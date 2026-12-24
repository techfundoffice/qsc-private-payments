/* QSC Wallet (PWA). All keys are created, encrypted and used only in this browser.
   Network calls: same-origin /rpc/mainnet only. No analytics, no third-party code. */
'use strict';
(function () {
  const RPC = '/rpc/mainnet';
  const CHAIN_ID = '7217';
  const STORE_KEY = 'qsc.wallet.v1';
  const PBKDF2_ITER = 600000;
  const AUTOLOCK_MS = 5 * 60 * 1000;
  const HIDDEN_LOCK_MS = 60 * 1000;
  const VAULT = 'Q196829ecF88453b4976861733f3E7a7C4F7181df8B33216a6223263Dc95d5C5d2Bb645273163eDd2e446417832ac55C28E9A78380447F075101Cd2263fBF36Eb';
  // ?home=1: shown inside the homepage #wallet section (same-origin iframe). Not a Vault connection, so no Vault banner.
  const HOME = new URLSearchParams(location.search).get('home') === '1';
  const POOLMODE = new URLSearchParams(location.search).get('pool') === '1';
  const EMBED = new URLSearchParams(location.search).get('connect') === '1' || POOLMODE || (window.parent !== window && !HOME);
  if (EMBED) document.body.classList.add('embed');
  if (HOME) document.body.classList.add('home');
  // Never keep query strings or fragments that could carry data.
  if (location.search && !EMBED) history.replaceState(null, '', location.pathname);

  const app = document.getElementById('app');
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const te = new TextEncoder();

  // ---------- state (memory only) ----------
  let seed = null;          // decrypted hex extended seed, memory only
  let address = null;
  let wasmReady = null;
  let lockTimer = null, hiddenAt = 0;
  let pendingReq = null;    // vault sign request waiting for confirm
  let tab = 'home';
  let hist = [];

  const isAddr = (a) => /^Q[0-9a-fA-F]{128}$/.test(String(a || '').trim());
  function parseQsc(s) {
    const t = String(s || '').trim();
    if (!/^\d+(\.\d{0,18})?$/.test(t)) throw new Error('Enter a valid amount, e.g. 0.01');
    const [i, f = ''] = t.split('.');
    return BigInt(i) * 10n ** 18n + BigInt(f.padEnd(18, '0'));
  }
  function fmtQsc(wei) {
    const b = BigInt(wei);
    const i = b / 10n ** 18n;
    const f = (b % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, '');
    return f ? i + '.' + f : String(i);
  }
  const short = (a) => a ? a.slice(0, 10) + '…' + a.slice(-8) : '';
  const b64 = (u8) => btoa(String.fromCharCode(...u8));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const hexToBytes = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
  const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

  async function rpc(method, params) {
    const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params || [] }), cache: 'no-store' });
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || 'RPC error');
    return j.result;
  }

  // ---------- storage / crypto ----------
  function loadStore() { try { const s = localStorage.getItem(STORE_KEY); return s ? JSON.parse(s) : null; } catch (e) { return null; } }
  function saveStore(o) { localStorage.setItem(STORE_KEY, JSON.stringify(o)); }

  async function deriveKey(password, salt, iter) {
    const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptSeed(seedHex, addr, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt, PBKDF2_ITER);
    const pt = hexToBytes(seedHex);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('qsc-wallet-v1|' + addr) }, key, pt));
    pt.fill(0);
    return { v: 1, kdf: 'PBKDF2-SHA256', iter: PBKDF2_ITER, cipher: 'AES-256-GCM', salt: b64(salt), iv: b64(iv), ct: b64(ct), address: addr };
  }
  async function decryptSeed(store, password) {
    const key = await deriveKey(password, unb64(store.salt), store.iter || PBKDF2_ITER);
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(store.iv), additionalData: te.encode('qsc-wallet-v1|' + store.address) }, key, unb64(store.ct)));
    const h = bytesToHex(pt);
    pt.fill(0);
    return h;
  }

  // ---------- WASM signer ----------
  function loadScript(src) { return new Promise((res, rej) => { const s = document.createElement('script'); s.src = src; s.onload = res; s.onerror = () => rej(new Error('Failed to load ' + src)); document.head.appendChild(s); }); }
  function loadWasm() {
    if (!wasmReady) wasmReady = (async () => {
      await loadScript('/webwallet/wasm_exec.js');
      const go = new window.Go();
      const resp = await fetch('/webwallet/qsc-wallet.wasm');
      const { instance } = WebAssembly.instantiateStreaming ? await WebAssembly.instantiateStreaming(resp, go.importObject) : await WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
      go.run(instance);
      return window.qscWallet;
    })();
    return wasmReady;
  }

  // ---------- lock ----------
  function touch() {
    if (!seed) return;
    clearTimeout(lockTimer);
    lockTimer = setTimeout(lock, AUTOLOCK_MS);
  }
  function lock() {
    if (seed) seed = null;
    clearTimeout(lockTimer);
    if (pendingReq) rejectPending('Wallet locked before approval');
    tab = 'home';
    render();
    notifyParent();
  }
  ['pointerdown', 'keydown', 'touchstart'].forEach((ev) => document.addEventListener(ev, touch, { passive: true }));
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) hiddenAt = Date.now();
    else if (hiddenAt && seed && Date.now() - hiddenAt > HIDDEN_LOCK_MS) lock();
  });
  window.addEventListener('pagehide', () => { seed = null; });

  // ---------- rendering helpers ----------
  function msg(id, cls, html) { const el = $(id); if (!el) return; el.className = 'msg show ' + cls; el.innerHTML = html; }
  function connectedBanner() {
    if (!EMBED) return '';
    return POOLMODE
      ? '<div class="banner small"><strong>Connected to the note pool page.</strong> Pool deposits and withdrawals will ask you to confirm here.</div>'
      : '<div class="banner small"><strong>Connected to the Vault page.</strong> Vault actions will ask you to confirm here.</div>';
  }
  function limitsBanner() {
    return '<div class="banner"><strong>Unaudited web wallet — small amounts only.</strong> This wallet is served as a web page, so whoever controls the site (or anyone who compromises it) could serve altered code that steals keys. Keys are encrypted on this device with your password and never sent anywhere, but a browser is not cold storage. No independent security audit has been done.</div>';
  }

  function render() {
    const store = loadStore();
    $('btnLock').hidden = !seed;
    if (!store) return renderWelcome();
    if (!seed) return renderUnlock(store);
    return renderMain();
  }

  function renderWelcome() {
    app.innerHTML = connectedBanner() + limitsBanner() +
      '<div class="card"><h1>QSC Wallet</h1><p class="muted">A post-quantum (ML-DSA-87) wallet for Quantum Solution Coin mainnet that runs in your phone or desktop browser. Install it from your browser menu ("Add to Home Screen").</p>' +
      '<div class="stack row"><button class="btn p block" id="btnCreate" type="button">Create a new wallet</button><button class="btn block" id="btnImport" type="button">Import from backup seed</button></div>' +
      '<p class="small muted" id="wasmNote">Loading signer…</p></div>';
    $('btnCreate').onclick = startCreate;
    $('btnImport').onclick = renderImport;
    loadWasm().then(() => { const n = $('wasmNote'); if (n) n.textContent = 'Signer ready. Keys are generated on this device.'; }).catch((e) => { const n = $('wasmNote'); if (n) n.textContent = 'Signer failed to load: ' + e.message; });
  }

  function pwFields(prefix) {
    return '<label for="' + prefix + 'Pw">Password (at least 10 characters)</label><input id="' + prefix + 'Pw" type="password" autocomplete="new-password">' +
      '<label for="' + prefix + 'Pw2">Repeat password</label><input id="' + prefix + 'Pw2" type="password" autocomplete="new-password">' +
      '<p class="small muted">This password encrypts your key on this device. It cannot be recovered; your backup seed is the only recovery.</p>';
  }
  function readPw(prefix) {
    const a = $(prefix + 'Pw').value, b = $(prefix + 'Pw2').value;
    if (a.length < 10) throw new Error('Use a password of at least 10 characters.');
    if (a !== b) throw new Error('The passwords do not match.');
    return a;
  }

  async function startCreate() {
    $('btnCreate').disabled = true;
    try {
      const W = await loadWasm();
      const w = W.newWallet();
      if (w.error) throw new Error(w.error);
      renderBackup(w);
    } catch (e) { alertMsg(e.message); $('btnCreate').disabled = false; }
  }
  function alertMsg(t) { const n = $('wasmNote'); if (n) n.textContent = t; }

  function renderBackup(w) {
    const words = w.mnemonic.trim().split(/\s+/);
    app.innerHTML = '<div class="card"><h2>Back up your wallet</h2><p class="small muted">Write these ' + words.length + ' words down in order and keep them offline. Anyone with these words can spend your QSC. They are shown only now.</p>' +
      '<div class="words" id="words">' + words.map((x, i) => '<span><b>' + (i + 1) + '</b>' + esc(x) + '</span>').join('') + '</div>' +
      '<p class="small">Address: <span class="mono addr" id="newAddr">' + esc(w.address) + '</span></p>' +
      '<label class="check"><input type="checkbox" id="bkOk"> <span>I have written down my backup words and understand they cannot be recovered if lost.</span></label>' +
      '<div class="row"><button class="btn p" id="btnBkNext" type="button" disabled>Continue</button><button class="btn" id="btnBkCancel" type="button">Cancel</button></div></div>';
    $('bkOk').onchange = () => { $('btnBkNext').disabled = !$('bkOk').checked; };
    $('btnBkCancel').onclick = () => { w = null; render(); };
    $('btnBkNext').onclick = () => renderBackupConfirm(w, words);
  }
  function renderBackupConfirm(w, words) {
    const idx = [];
    while (idx.length < 3) { const r = crypto.getRandomValues(new Uint32Array(1))[0] % words.length; if (!idx.includes(r)) idx.push(r); }
    idx.sort((a, b) => a - b);
    app.innerHTML = '<div class="card"><h2>Confirm your backup</h2><p class="small muted">Type the requested words from your backup to prove you saved it.</p>' +
      idx.map((i) => '<label for="cw' + i + '">Word #' + (i + 1) + '</label><input id="cw' + i + '" autocomplete="off" autocapitalize="none" spellcheck="false">').join('') +
      pwFields('cr') +
      '<div class="msg" id="crMsg"></div><div class="row"><button class="btn p" id="btnCrSave" type="button">Save wallet</button><button class="btn" id="btnCrBack" type="button">Back</button></div></div>';
    $('btnCrBack').onclick = () => renderBackup(w);
    $('btnCrSave').onclick = async () => {
      try {
        for (const i of idx) if ($('cw' + i).value.trim().toLowerCase() !== words[i].toLowerCase()) throw new Error('Word #' + (i + 1) + ' does not match your backup.');
        const pw = readPw('cr');
        $('btnCrSave').disabled = true;
        await finishSetup(w.extendedSeed, w.address, pw);
      } catch (e) { msg('crMsg', 'err', esc(e.message)); $('btnCrSave').disabled = false; }
    };
  }

  function renderImport() {
    app.innerHTML = '<div class="card"><h2>Import from backup seed</h2><label for="impSeed">Backup words (34 words) or hex extended seed</label><textarea id="impSeed" class="mono" autocomplete="off" autocapitalize="none" spellcheck="false"></textarea>' +
      pwFields('im') + '<div class="msg" id="imMsg"></div>' +
      '<div class="row"><button class="btn p" id="btnImSave" type="button">Import &amp; encrypt</button><button class="btn" id="btnImCancel" type="button">Cancel</button></div></div>';
    $('btnImCancel').onclick = render;
    $('btnImSave').onclick = async () => {
      try {
        const v = $('impSeed').value.trim();
        if (!v) throw new Error('Paste your backup words or hex seed.');
        const pw = readPw('im');
        $('btnImSave').disabled = true;
        const W = await loadWasm();
        const w = /\s/.test(v) ? W.fromMnemonic(v.replace(/\s+/g, ' ')) : W.fromSeed(v.replace(/^0x/i, ''));
        if (w.error) throw new Error('Could not read that seed: ' + w.error);
        $('impSeed').value = '';
        await finishSetup(w.extendedSeed, w.address, pw);
      } catch (e) { msg('imMsg', 'err', esc(e.message)); $('btnImSave').disabled = false; }
    };
  }

  async function finishSetup(seedHex, addr, pw) {
    const store = await encryptSeed(seedHex, addr, pw);
    saveStore(store);
    seed = seedHex; address = addr;
    touch();
    render();
    notifyParent();
  }

  function renderUnlock(store) {
    address = store.address;
    app.innerHTML = connectedBanner() + limitsBanner() + '<div class="card"><h2>Wallet locked</h2><p class="small">Address <span class="mono addr" id="lockedAddr">' + esc(store.address) + '</span></p>' +
      '<form id="unlockForm"><label for="unPw">Password</label><input id="unPw" type="password" autocomplete="current-password">' +
      '<div class="msg" id="unMsg"></div><div class="row"><button class="btn p" id="btnUnlock" type="submit">Unlock</button></div></form>' +
      '<p class="small muted">Forgot the password? <a href="#" id="lnkReset">Remove this wallet from this device</a> and import your backup seed.</p></div>' + pendingReqHtml();
    $('unlockForm').onsubmit = async (ev) => {
      ev.preventDefault();
      const pwEl = $('unPw'); const pw = pwEl.value; pwEl.value = '';
      $('btnUnlock').disabled = true;
      msg('unMsg', 'info', 'Unlocking… (checking password)');
      try {
        const s = await decryptSeed(store, pw);
        const W = await loadWasm();
        const w = W.fromSeed(s);
        if (w.error || w.address !== store.address) throw new Error('bad');
        seed = s; address = w.address;
        touch(); render(); notifyParent(); afterUnlockCheck();
      } catch (e) {
        msg('unMsg', 'err', 'Wrong password.');
        $('btnUnlock').disabled = false;
      }
    };
    $('lnkReset').onclick = (e) => { e.preventDefault(); if (confirm('Remove the encrypted wallet from this browser? You can only restore it with your backup seed.')) { localStorage.removeItem(STORE_KEY); seed = null; render(); notifyParent(); } };
    setTimeout(() => { const p = $('unPw'); if (p && !EMBED && !HOME) p.focus(); }, 50);
  }
  function pendingReqHtml() {
    if (!pendingReq) return '';
    return '<div class="req small">The ' + (POOLMODE ? 'note pool page' : 'Vault page') + ' is asking this wallet to sign a transaction. Unlock to review it.</div>';
  }

  function renderMain() {
    app.innerHTML = '<div class="tabs" role="tablist"><button class="btn" data-tab="home" type="button">Wallet</button><button class="btn" data-tab="receive" type="button">Receive</button><button class="btn" data-tab="send" type="button">Send</button><button class="btn" data-tab="settings" type="button">Settings</button></div><div id="tabBody"></div>';
    app.querySelectorAll('[data-tab]').forEach((b) => { b.onclick = () => { tab = b.dataset.tab; renderMain(); }; if (b.dataset.tab === tab) b.classList.add('on'); });
    const body = $('tabBody');
    if (tab === 'receive') return renderReceive(body);
    if (tab === 'send') return renderSend(body);
    if (tab === 'settings') return renderSettings(body);
    renderHome(body);
  }

  async function renderHome(body) {
    body.innerHTML = connectedBanner() +
      '<div class="card"><div class="small muted">Balance · QSC Mainnet (chain 7217)</div><div class="balance" id="bal">…<small> QSC</small></div>' +
      '<div class="small muted">Your address</div><div class="mono addr" id="myAddr">' + esc(address) + '</div>' +
      '<div class="row"><button class="btn sm" id="btnCopy" type="button">Copy address</button><button class="btn sm" id="btnRefresh" type="button">Refresh</button><a class="btn sm" href="https://quantumsolutioncoin.com/vault" rel="noopener">Open Vault</a></div></div>' +
      '<div class="card"><h3>Recent activity (this device)</h3>' + (hist.length ? '<ul class="hist">' + hist.map((h) => '<li>' + esc(h.label) + ' · <span class="mono">' + esc(h.hash) + '</span> · ' + esc(h.status) + '</li>').join('') + '</ul>' : '<p class="small muted">No transactions sent from this wallet in this session.</p>') + '</div>' +
      limitsBanner();
    $('btnCopy').onclick = () => copyText(address, $('btnCopy'));
    $('btnRefresh').onclick = () => refreshBalance();
    refreshBalance();
  }
  async function refreshBalance() {
    try { const b = await rpc('qrl_getBalance', [address, 'latest']); const el = $('bal'); if (el) el.innerHTML = esc(fmtQsc(BigInt(b))) + '<small> QSC</small>'; }
    catch (e) { const el = $('bal'); if (el) el.innerHTML = '<small>Balance unavailable: ' + esc(e.message) + '</small>'; }
  }
  async function copyText(t, btn) { try { await navigator.clipboard.writeText(t); if (btn) { const o = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => btn.textContent = o, 1200); } } catch (e) {} }

  function renderReceive(body) {
    let svg = '';
    try { const q = qrcode(0, 'M'); q.addData(address); q.make(); svg = q.createSvgTag({ cellSize: 4, margin: 2, scalable: true }); } catch (e) { svg = ''; }
    body.innerHTML = '<div class="card center"><h2>Receive QSC</h2>' + (svg ? '<div class="qr">' + svg + '</div>' : '') +
      '<div class="mono addr" id="rcvAddr">' + esc(address) + '</div><div class="row center"><button class="btn" id="btnCopy2" type="button">Copy address</button></div>' +
      '<p class="small muted">Only send Quantum Solution Coin on QSC Mainnet (chain 7217) to this address. It is not a Base/Ethereum address.</p></div>';
    $('btnCopy2').onclick = () => copyText(address, $('btnCopy2'));
  }

  function renderSend(body) {
    body.innerHTML = '<div class="card"><h2>Send QSC</h2><label for="toAddr">Recipient address (Q + 128 hex characters)</label><input id="toAddr" class="mono" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="Q…">' +
      '<label for="amt">Amount (QSC)</label><input id="amt" inputmode="decimal" autocomplete="off" placeholder="0.0">' +
      '<div class="msg" id="sendMsg"></div><div class="row"><button class="btn p" id="btnReview" type="button">Review</button></div></div>';
    $('btnReview').onclick = async () => {
      try {
        const to = $('toAddr').value.trim();
        if (!isAddr(to)) throw new Error('Recipient must be a QSC address: Q followed by 128 hex characters.');
        const value = parseQsc($('amt').value);
        if (value <= 0n) throw new Error('Amount must be greater than zero.');
        $('btnReview').disabled = true;
        msg('sendMsg', 'info', 'Estimating network fee…');
        const tx = await prepareTx({ to, value, data: '0x', gasHint: 21000 });
        $('btnReview').disabled = false;
        $('sendMsg').className = 'msg';
        confirmDialog({ title: 'Confirm send', rows: [['From', address], ['To', to], ['Amount', fmtQsc(value) + ' QSC'], ['Max network fee', fmtQsc(tx.maxFee) + ' QSC'], ['Network', 'QSC Mainnet · chain 7217']], warn: 'Check the recipient carefully. Sent transactions cannot be reversed.' },
          async () => { await broadcast(tx, 'Sent ' + fmtQsc(value) + ' QSC to ' + short(to)); }, null);
      } catch (e) { msg('sendMsg', 'err', esc(e.message)); const b = $('btnReview'); if (b) b.disabled = false; }
    };
  }

  function renderSettings(body) {
    body.innerHTML = '<div class="card"><h2>Settings</h2><label for="alInfo" class="small">Auto-lock</label><p class="small muted" id="alInfo">Locks after 5 minutes without activity, or 1 minute after the app is hidden. Locking clears the decrypted key from memory.</p>' +
      '<div class="row"><button class="btn" id="btnLock2" type="button">Lock now</button></div>' +
      '<h3 class="mt18">Show backup seed</h3><p class="small muted">Requires your password. Only do this somewhere private.</p><label for="rvPw">Password</label><input id="rvPw" type="password" autocomplete="current-password">' +
      '<div class="row"><button class="btn" id="btnReveal" type="button">Show backup words</button></div><div class="msg" id="rvMsg"></div><div id="rvOut"></div>' +
      '<h3 class="mt18">Remove wallet from this device</h3><div class="row"><button class="btn d" id="btnRemove" type="button">Remove wallet</button></div></div>' + limitsBanner();
    $('btnLock2').onclick = lock;
    $('btnReveal').onclick = async () => {
      const store = loadStore(); const pw = $('rvPw').value; $('rvPw').value = '';
      try { const s = await decryptSeed(store, pw); const W = await loadWasm(); const w = W.fromSeed(s); const words = w.mnemonic.trim().split(/\s+/);
        $('rvOut').innerHTML = '<div class="words">' + words.map((x, i) => '<span><b>' + (i + 1) + '</b>' + esc(x) + '</span>').join('') + '</div>';
        msg('rvMsg', 'info', 'Hide this when done. Lock the wallet to clear it.');
      } catch (e) { msg('rvMsg', 'err', 'Wrong password.'); }
    };
    $('btnRemove').onclick = () => { if (confirm('Remove the encrypted wallet from this browser? You can only restore it with your backup seed.')) { localStorage.removeItem(STORE_KEY); seed = null; render(); notifyParent(); } };
  }

  // ---------- transactions ----------
  async function prepareTx({ to, value, data, gasHint }) {
    const cid = await rpc('qrl_chainId', []);
    if (BigInt(cid) !== BigInt(CHAIN_ID)) throw new Error('RPC is not QSC mainnet (chain ' + CHAIN_ID + ').');
    const [nonceHex, tipHex, block, balHex] = await Promise.all([
      rpc('qrl_getTransactionCount', [address, 'pending']),
      rpc('qrl_maxPriorityFeePerGas', []).catch(() => '0x3b9aca00'),
      rpc('qrl_getBlockByNumber', ['latest', false]),
      rpc('qrl_getBalance', [address, 'latest'])
    ]);
    const bal = BigInt(balHex);
    if (bal < value) throw new Error('Insufficient balance: need ' + fmtQsc(value) + ' QSC plus network fee, have ' + fmtQsc(bal) + ' QSC.');
    let gas = gasHint;
    try { const g = await rpc('qrl_estimateGas', [{ from: address, to, value: '0x' + value.toString(16), data }]); gas = Math.max(gasHint, Number((BigInt(g) * 13n) / 10n)); } catch (e) {
      if (/insufficient funds/i.test(e.message || '')) throw new Error('Insufficient balance: need ' + fmtQsc(value) + ' QSC plus network fee, have ' + fmtQsc(bal) + ' QSC.');
      if (data && data !== '0x') throw new Error('The contract call would fail: ' + e.message);
    }
    const baseFee = BigInt(block.baseFeePerGas || '0x3b9aca00');
    const tip = BigInt(tipHex || '0x3b9aca00');
    const feeCap = baseFee * 2n + tip;
    const maxFee = feeCap * BigInt(gas);
    if (value + maxFee > bal) throw new Error('Insufficient balance: need ' + fmtQsc(value + maxFee) + ' QSC including fee, have ' + fmtQsc(bal) + ' QSC.');
    return { to, value, data, nonce: Number(BigInt(nonceHex)), tip, feeCap, gas, maxFee };
  }
  async function signAndSend(tx) {
    if (!seed) throw new Error('Wallet is locked.');
    const W = await loadWasm();
    const signed = W.signTransfer({ seed, chainId: CHAIN_ID, nonce: tx.nonce, tip: tx.tip.toString(), feeCap: tx.feeCap.toString(), gas: tx.gas, to: tx.to, value: tx.value.toString(), data: tx.data });
    if (signed.error) throw new Error(signed.error);
    const hash = await rpc('qrl_sendRawTransaction', [signed.raw]);
    return hash;
  }
  async function waitReceipt(hash) {
    for (let i = 0; i < 60; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try { const rc = await rpc('qrl_getTransactionReceipt', [hash]); if (rc) return rc; } catch (e) {}
    }
    return null;
  }
  async function broadcast(tx, label) {
    showResult('info', 'Signing and sending…');
    try {
      const hash = await signAndSend(tx);
      hist.unshift({ label, hash, status: 'pending' });
      showResult('info', 'Sent. Waiting for confirmation…<br><span class="mono" id="lastTx">' + esc(hash) + '</span>');
      const rc = await waitReceipt(hash);
      const st = rc ? (rc.status === '0x1' ? 'confirmed in block ' + Number(BigInt(rc.blockNumber)) : 'reverted') : 'still pending';
      hist[0].status = st;
      showResult(rc && rc.status === '0x1' ? 'ok' : 'err', esc(label) + ' — ' + esc(st) + '<br>Tx: <span class="mono" id="lastTx">' + esc(hash) + '</span>');
      return { hash, receipt: rc };
    } catch (e) { showResult('err', esc(e.message)); return { error: e.message }; }
  }
  function showResult(cls, html) {
    let el = $('txResult');
    if (!el) { tab = 'home'; renderMain(); el = document.createElement('div'); el.id = 'txResult'; el.className = 'msg'; const tb = $('tabBody'); tb.insertBefore(el, tb.firstChild); }
    el.className = 'msg show ' + cls; el.innerHTML = html;
  }

  // ---------- confirm dialog ----------
  let dlgOk = null, dlgCancel = null;
  function confirmDialog({ title, rows, warn, extraHtml, okLabel }, onOk, onCancel) {
    $('modalTitle').textContent = title;
    $('modalOk').textContent = okLabel || 'Confirm & sign';
    $('modalBody').innerHTML = '<div class="kv">' + rows.map(([k, v]) => '<div class="k">' + esc(k) + '</div><div class="mono addr">' + esc(v) + '</div>').join('') + '</div>' + (extraHtml || '') + (warn ? '<p class="small muted">' + esc(warn) + '</p>' : '') + '<div class="msg" id="dlgMsg"></div>';
    $('modal').hidden = false;
    dlgOk = onOk; dlgCancel = onCancel;
  }
  $('modalOk').onclick = async () => { const f = dlgOk; $('modal').hidden = true; dlgOk = dlgCancel = null; if (f) await f(); };
  $('modalCancel').onclick = () => { const f = dlgCancel; $('modal').hidden = true; dlgOk = dlgCancel = null; if (f) f(); };
  $('btnLock').onclick = lock;

  // ---------- Vault connection (same-origin postMessage) ----------
  function notifyParent() {
    if (window.parent === window) return;
    const store = loadStore();
    window.parent.postMessage({ qscWallet: 1, type: 'state', hasWallet: !!store, unlocked: !!seed, address: store ? store.address : null }, location.origin);
  }
  const VAULT_SELECTORS = {
    '8cba5fa2': 'Create vault', '9025f4d9': 'Deposit into vault', '44d3fc21': 'Request withdrawal from vault',
    '18fbcb09': 'Execute withdrawal from vault', 'ce2d43f8': 'Cancel pending withdrawal', '286597b7': 'Emergency sweep vault to safe address'
  };
  function describeVaultCall(data, value) {
    const d = String(data || '0x').toLowerCase();
    if (!/^0x[0-9a-f]*$/.test(d)) throw new Error('Bad call data');
    const sel = d.slice(2, 10);
    const name = VAULT_SELECTORS[sel];
    if (!name) throw new Error('Unsupported vault call');
    const word = (i) => d.slice(10 + i * 128, 10 + (i + 1) * 128);
    const rows = [['Action', name], ['Contract', 'Quantum-Safe Vault']];
    if (sel === '8cba5fa2') { rows.push(['Backup key', 'Q' + word(0)], ['Safe address', 'Q' + word(1)], ['Delay (seconds)', BigInt('0x' + word(2)).toString()], ['Initial deposit', fmtQsc(value) + ' QSC']); }
    else { rows.push(['Vault ID', '#' + BigInt('0x' + word(0)).toString()]);
      if (sel === '44d3fc21') rows.push(['Withdraw to', 'Q' + word(1)], ['Amount', fmtQsc(BigInt('0x' + word(2))) + ' QSC']);
      if (sel === '9025f4d9') rows.push(['Deposit', fmtQsc(value) + ' QSC']);
    }
    return rows;
  }
  // ---------- Note pool connection (?pool=1, same-origin postMessage) ----------
  // Narrow allowlist: only deposit(uint256,bytes32) and withdraw(...) on the QSCNotePool contract.
  const POOL = 'Q9c4aB04A060A56c3CE874f79422c0305dDd139Bc674eeE6ba459E5b04D7C64D061193cb1374435bb61457987531dC801E87612b1D5f3564eefC3523519f0FbD4';
  const POOL_V2 = 'Q49bc362E00302D8834631B138cD9941Ac419e888D8388A62f5384F88B5C349B2862D428E2c9b584adA3d784bCd560f16905006421361d1724891Ac39DD47E7BC';
  const POOL_DENOMS = [1n, 10n, 100n, 1000n].map((n) => n * 10n ** 18n);
  function describePoolCall(data, value, isV2) {
    const d = String(data || '0x').toLowerCase();
    if (!/^0x[0-9a-f]*$/.test(d)) throw new Error('Bad call data');
    const sel = d.slice(2, 10);
    const word = (i) => d.slice(10 + i * 128, 10 + (i + 1) * 128);
    const words = (d.length - 10) / 128;
    if (sel === 'c9630cb0') {
      if (words !== 2) throw new Error('Bad deposit call');
      const p = BigInt('0x' + word(0));
      if (p > 3n) throw new Error('Unknown pool');
      if (value !== POOL_DENOMS[Number(p)]) throw new Error('Deposit amount must be exactly ' + fmtQsc(POOL_DENOMS[Number(p)]) + ' QSC');
      const c = word(1);
      if (!/^0{64}$/.test(c.slice(64)) || /^0{64}$/.test(c.slice(0, 64))) throw new Error('Bad commitment');
      return { kind: 'deposit', rows: [['Action', isV2 ? 'Deposit into Note Pool v2 (private ZK)' : 'Deposit into Note Pool v1 (legacy, non-private)'], ['Contract', isV2 ? 'QSC Note Pool v2 (unaudited, FRI-STARK)' : 'QSC Note Pool v1 (unaudited)'], ['Amount', fmtQsc(value) + ' QSC'], ['Pool', fmtQsc(POOL_DENOMS[Number(p)]) + ' QSC denomination'], ['Note commitment', '0x' + c.slice(0, 64)]] };
    }
    if (sel === '81fce8fd') {
      if (words !== 26) throw new Error('Bad withdrawal call');
      if (value !== 0n) throw new Error('Withdrawals send no QSC from your wallet');
      const p = BigInt('0x' + word(0));
      if (p > 3n) throw new Error('Unknown pool');
      const rec = 'Q' + word(4);
      if (!isAddr(rec)) throw new Error('Bad recipient');
      return { kind: 'withdraw', rows: [['Action', 'Withdraw from the post-quantum note pool'], ['Contract', 'QSC Note Pool (unaudited)'], ['Pays out', fmtQsc(POOL_DENOMS[Number(p)]) + ' QSC'], ['Recipient (fixed at deposit)', rec], ['Privacy', 'Not private: the withdrawal reveals the note, so it can be linked to its deposit']] };
    }
    throw new Error('Unsupported note pool call');
  }
  window.addEventListener('message', async (ev) => {
    if (!POOLMODE) return;
    if (ev.origin !== location.origin || window.parent === window || ev.source !== window.parent) return;
    const m = ev.data;
    if (!m || m.qscWallet !== 1) return;
    if (m.type === 'hello') return notifyParent();
    if (m.type !== 'sign') return;
    const id = String(m.id || '');
    const reply = (o) => window.parent.postMessage(Object.assign({ qscWallet: 1, id }, o), location.origin);
    try {
      const toLow = String(m.to || '').toLowerCase();
      const isV2 = toLow === POOL_V2.toLowerCase();
      const isV1 = toLow === POOL.toLowerCase();
      if (!isV1 && !isV2) throw new Error('Only QSC Note Pool (v1 or v2) transactions can be requested by the note pool page.');
      const targetPool = isV2 ? POOL_V2 : POOL;
      const value = BigInt(m.value || '0');
      if (value < 0n) throw new Error('Bad value');
      const info = describePoolCall(m.data, value, isV2);
      if (isV2 && info.kind !== 'deposit') throw new Error('Note Pool v2 withdrawals are submitted privately through the relayer, not from your wallet.');
      if (pendingReq) rejectPending('Replaced by a newer request');
      pendingReq = { id, reply, pool: info, value, data: m.data, to: targetPool, isV2 };
      if (!seed) { render(); return; }
      await promptPoolReq();
    } catch (e) { reply({ type: 'error', error: e.message }); pendingReq = null; }
  });
  async function promptPoolReq() {
    const req = pendingReq;
    if (!req || !req.pool) return;
    try {
      const tx = await prepareTx({ to: req.to, value: req.value, data: req.data, gasHint: req.isV2 ? 1400000 : 60000 });
      const rows = req.pool.rows.concat([['From', address], ['Max network fee', fmtQsc(tx.maxFee) + ' QSC'], ['Network', 'QSC Mainnet · chain 7217']]);
      const warn = req.pool.kind === 'deposit'
        ? 'The note pool page asked your wallet to sign this deposit. Approve only if you started it and saved the note backup: without the note secrets the deposit cannot be withdrawn.'
        : 'The note pool page asked your wallet to sign this withdrawal. Check the recipient. This withdrawal is not private.';
      confirmDialog({ title: req.pool.kind === 'deposit' ? 'Note pool deposit' : 'Note pool withdrawal', rows, warn }, async () => {
        pendingReq = null;
        try { const hash = await signAndSend(tx); hist.unshift({ label: rows[0][1], hash, status: 'sent' }); req.reply({ type: 'sent', hash, from: address }); showResult('info', esc(rows[0][1]) + ' sent<br><span class="mono" id="lastTx">' + esc(hash) + '</span>'); }
        catch (e) { req.reply({ type: 'error', error: e.message }); }
      }, () => { pendingReq = null; req.reply({ type: 'rejected', error: 'Rejected in wallet' }); });
    } catch (e) { pendingReq = null; req.reply({ type: 'error', error: e.message }); }
  }

  window.addEventListener('message', async (ev) => {
    if (ev.origin !== location.origin || window.parent === window || ev.source !== window.parent) return;
    const m = ev.data;
    if (!m || m.qscWallet !== 1) return;
    if (POOLMODE) return;
    if (m.type === 'hello') return notifyParent();
    if (m.type !== 'sign') return;
    const id = String(m.id || '');
    const reply = (o) => window.parent.postMessage(Object.assign({ qscWallet: 1, id }, o), location.origin);
    try {
      if (String(m.to).toLowerCase() !== VAULT.toLowerCase()) throw new Error('Only Quantum-Safe Vault transactions can be requested by the Vault page.');
      const value = BigInt(m.value || '0');
      if (value < 0n) throw new Error('Bad value');
      const rows = describeVaultCall(m.data, value);
      if (pendingReq) rejectPending('Replaced by a newer request');
      pendingReq = { id, reply, rows, value, data: m.data };
      if (!seed) { render(); return; }
      await promptVaultReq(rows, value, m.data);
    } catch (e) { reply({ type: 'error', error: e.message }); pendingReq = null; }
  });
  function rejectPending(reason) { if (pendingReq) { pendingReq.reply({ type: 'rejected', error: reason }); pendingReq = null; } }
  async function promptVaultReq(rows, value, data) {
    const req = pendingReq;
    try {
      const tx = await prepareTx({ to: VAULT, value, data, gasHint: 60000 });
      rows = rows.concat([['From', address], ['Max network fee', fmtQsc(tx.maxFee) + ' QSC'], ['Network', 'QSC Mainnet · chain 7217']]);
      confirmDialog({ title: 'Vault request', rows, warn: 'The Vault page asked your wallet to sign this. Approve only if you started this action.' }, async () => {
        pendingReq = null;
        try { const hash = await signAndSend(tx); hist.unshift({ label: rows[0][1], hash, status: 'sent' }); req.reply({ type: 'sent', hash, from: address }); showResult('info', esc(rows[0][1]) + ' sent<br><span class="mono" id="lastTx">' + esc(hash) + '</span>'); }
        catch (e) { req.reply({ type: 'error', error: e.message }); }
      }, () => { pendingReq = null; req.reply({ type: 'rejected', error: 'Rejected in wallet' }); });
    } catch (e) { pendingReq = null; req.reply({ type: 'error', error: e.message }); }
  }
  // After unlocking with a pending request, show it.
  // hook: when unlocked and a pending request exists, prompt
  async function afterUnlockCheck() {
    if (seed && pendingReq && $('modal').hidden) {
      const req = pendingReq;
      // request details are re-derived from stored fields
      if (req.pool) await promptPoolReq();
      else if (req.rows) await promptVaultReq(req.rows, req.value, req.data);
    }
  }

  // service worker (offline shell)
  if ('serviceWorker' in navigator) window.addEventListener('load', () => { navigator.serviceWorker.register('/webwallet/sw.js', { scope: '/webwallet/' }).catch(() => {}); });

  // expose minimal state for automated tests (no secrets)
  window.qscWalletUI = { isUnlocked: () => !!seed, address: () => address, lock };

  render();
  notifyParent();
  afterUnlockCheck();
})();
