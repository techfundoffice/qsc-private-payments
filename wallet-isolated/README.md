# QSC Web Wallet — isolated origin (wallet.quantumsolutioncoin.com)

Standalone Cloudflare Worker `qsc-wallet` that serves **only** the QSC browser wallet on its own origin,
so a bug on an explorer page can never run with access to the wallet's encrypted browser storage
(security self-audit item #7). It is additive: the explorer Worker `quantum-solution-coin-explorer`
(quantumsolutioncoin.com and its workers.dev URL) is unchanged and still serves `/webwallet/` as before.

- Live: https://wallet.quantumsolutioncoin.com/ (also https://qsc-wallet.webmaster-bc8.workers.dev)
- Custom domain `wallet.quantumsolutioncoin.com` is attached to `qsc-wallet`.

## What it serves

| Path | Behaviour |
| --- | --- |
| `/`, `/index.html`, `/webwallet`, `/webwallet/`, `/webwallet/index.html` | Wallet UI (`public/webwallet/index.html`) |
| `/webwallet/*` | Wallet static assets (JS, CSS, icons, manifest, service worker) |
| `/webwallet/qsc-wallet.wasm` | ML-DSA-87 signer, stored gzip+base64 in KV namespace `qsc-wallet-assets` (chunks `wasm.gz.b64.00`..`04`) and served decompressed as `application/wasm` |
| `POST /rpc/mainnet` | Same-origin RPC proxy to `https://rpc.quantumsolutioncoin.com/rpc/mainnet`, limited to the 8 JSON-RPC methods the wallet calls |
| `/favicon.ico` | Wallet icon |
| `/block*`, `/tx*`, `/address*`, `/stake*`, `/vault*`, `/private-payments*`, `/explorer*`, `/faucet*`, `/liquidity*`, `/docs*`, `/dashboard*` | 302 to the same path on https://quantumsolutioncoin.com |
| anything else | 404 plain text |

## Security headers (every response)

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; connect-src 'self'; worker-src 'self'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Strict-Transport-Security: max-age=63072000; includeSubDomains
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

HTML responses also send `Cache-Control: no-cache, no-transform`. `no-transform` stops Cloudflare's edge
from injecting the Web Analytics beacon script, which the strict CSP would otherwise block with a console error.

## Differences from the explorer-hosted copy (site/webwallet/)

The wallet files are copied from the live explorer `/webwallet/` with only these changes:

- `index.html`: footer links (QSC home, Vault, Explorer) point to absolute `https://quantumsolutioncoin.com` URLs.
- `index.html`: the meta CSP drops `frame-ancestors` (browsers ignore it in `<meta>` and log an error); the response header enforces `frame-ancestors 'none'`.
- `app.js`: the "Open Vault" link points to `https://quantumsolutioncoin.com/vault`.

Key generation, import, PBKDF2 (600k) + AES-GCM encrypted storage, signing and RPC behaviour are unchanged.

Notes:

- Browser storage is per origin, so a wallet created on the explorer origin does not appear here. Restore it with the backup seed.
- The Vault and Note Pool pages embed the wallet with same-origin `postMessage` on the explorer origin; those embeds keep using the explorer-hosted `/webwallet/`.

## Deploy

```
npx wrangler deploy
```

The signer wasm is not in `public/`; a copy is kept at `qsc-wallet.wasm` for reference. To refresh it, gzip the file, base64 it, split the base64 into 700000-byte chunks and upload them to KV `qsc-wallet-assets` as `wasm.gz.b64.00`, `wasm.gz.b64.01`, ...

## Binary files

The repository's `.gitignore` excludes `*.png`, and the available push path only accepts text, so the two PNG icons
are committed base64-encoded under `binary-base64/`. The signer wasm is not committed; download it from the live wallet. Restore with:

```
base64 -d binary-base64/icon-192.png.b64 > public/webwallet/icon-192.png
base64 -d binary-base64/icon-512.png.b64 > public/webwallet/icon-512.png
curl -s https://wallet.quantumsolutioncoin.com/webwallet/qsc-wallet.wasm > qsc-wallet.wasm
```

sha256 of `qsc-wallet.wasm`: `fb521e28c4488cea35b8d49887d951ba2b875d7f018db695f4424cc43b11597b` (identical to the explorer's `/webwallet/qsc-wallet.wasm`).
