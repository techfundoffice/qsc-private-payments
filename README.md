# QSC Post-Quantum Note Pool

Smart contract, tests, CLI driver and browser frontend for the **Quantum Solution Coin (QSC)** post-quantum note pool on QSC mainnet (chain ID `7217` / `0x1c31`).

- **Live note pool page:** https://quantum-solution-coin-explorer.webmaster-bc8.workers.dev/private-payments
- **Homepage section:** https://quantum-solution-coin-explorer.webmaster-bc8.workers.dev/#private-payments
- **Mainnet contract (`QSCNotePool`):** `Q9c4aB04A060A56c3CE874f79422c0305dDd139Bc674eeE6ba459E5b04D7C64D061193cb1374435bb61457987531dC801E87612b1D5f3564eefC3523519f0FbD4`

## Honest Limits

- **Unaudited:** The contract, web frontend and browser wallet have **not** had an independent third-party security audit. Use small amounts only.
- **Withdrawals are NOT private yet:** The live contract implements the hash-based commitment, depth-20 Merkle tree and nullifier layer (using `keccak256`, with fixed denominations of **1, 10, 100 and 1,000 QSC** and no owner, admin, pause or sweep). Because there is no zero-knowledge proof verifier in this contract yet, a withdrawal reveals the note secrets on chain so anyone can link a withdrawal to its deposit.
- **Road to real privacy:** A post-quantum zero-knowledge proof version (v2) is in progress to make withdrawals unlinkable on chain. See Anthropic's research note [“Exploring post-quantum cryptography through Zcash”](https://github.com/anthropics/crypto-notes/blob/main/notes/000012-pq-zcash/README.md) for background on replacing elliptic-curve privacy with hash- and lattice-based primitives.

## Mainnet Transactions (Chain 7217)

| Action | Tx Hash | Block | Notes |
| --- | --- | --- | --- |
| Contract deploy | `0x9ee616055b3c9f0a5e49970d5055b006ab1614f24b5ec7fe7958944a2bdd08fd` | 120,577 | Live bytecode matches `contracts/build.json` |
| CLI test deposit (1 QSC) | `0xffb20b57dae3804d0f46643abfb8c73c90d6ccd98eebc5609b617fd3594d6e5b` | — | Leaf 0 |
| CLI test withdrawal (1 QSC) | `0x5b4f4f2007459d6a659596d916ee311f4828acd4122897984e1629f9098e1d67` | — | Status 1 |
| CLI rejected double withdrawal | `0xcdacfbe6062f61b2306c4ab51212f7352657ff78a8f2ce243f0af20fbc2edfcc` | — | Reverted on chain |
| Browser E2E throwaway funding (1.2 QSC) | `0xb65080a19baf398b853a37d8251adfc7c3cb921406351c81865511ecfa1a250f` | 120,662 | Status 1 |
| Browser E2E deposit (1 QSC) | `0xcff29a8a8bf2facb9ab230a68c07f70cef720896255dda997e328d0d73a26a16` | 120,663 | Leaf 1, signed in QSC Wallet iframe |
| Browser E2E withdrawal (1 QSC) | `0x15ccffcacf585d1555dc6db6516598825e2892ea7064bb3c4d2ef6bf67d532cc` | 120,664 | Status 1, signed in QSC Wallet iframe |

## Test Results

- **Contract QRVM tests (`tool/pool_test.go`):** 22/22 passed (denominations, Merkle root history, nullifier double-spend rejection, invalid proofs, reentrancy and attacker contract tests).
- **Live browser E2E (headless Chrome at 390px mobile and 1280px desktop):**
  - Low-balance wallet deposit cleanly rejected with an insufficient-balance error.
  - Funded throwaway wallet: 1 QSC deposit confirmed on mainnet, valid note withdrawal confirmed on mainnet, invalid/garbage notes and double withdrawal rejected with clear messages.
  - 0 console errors, 0 CSP violations, no horizontal overflow on `/private-payments` and `/#private-payments`.

## Repository Layout

- `contracts/` — Hyperion (`.hyp`) source for `QSCNotePool` and `PoolAttackers`, plus compiled `build.json`.
- `tool/` — Go QRVM test suite (`pool_test.go`).
- `deploy/` — Go CLI driver (`main.go`; pass `KEYFILE=/path/to/keystore` via environment variable; never commit keystores or notes).
- `site/private-payments/` — Static frontend (`index.html`, `app.css`, `app.js`, `keccak.js`).
- `site/webwallet/` — QSC Wallet frontend with `?pool=1` postMessage mode (`app.js`, `app.css`).
