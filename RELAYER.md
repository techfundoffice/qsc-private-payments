# Running a QSC private-payments relayer

This document explains how the Note Pool v2 relayer works, how anyone can run an
independent **community relayer**, and why a relayer cannot steal or redirect funds.

> Unaudited software. The contracts, STARK verifier, prover and relayer have not had an
> independent third-party security audit. Privacy also depends on the size of the anonymity
> set: with very few deposits and withdrawals, timing can still link them.

## What the relayer does

A private withdrawal pays out to a fresh recipient address that holds 0 QSC, so the
recipient cannot pay gas itself. Funding that fresh address from the depositor's wallet
would link the two on chain. Instead, a relayer submits
`QSCNotePoolV2.withdraw(pool, root, nullifierHash, recipient, fee, proof)` and pays the gas.

The relayer (`zk/relayer`) is a small Go daemon. For each request it:

1. Checks the payload schema and bounds (pool `0..3`, `fee == 0`, non-zero recipient,
   canonical Goldilocks digests, proof length between 18,352 and 65,000 bytes).
2. Runs cheap view calls: `isKnownRoot` and `nullifierSpent`.
3. Dry-runs the full on-chain STARK verification with `EstimateGas`. Invalid proofs are
   rejected here, before any gas is spent.
4. Signs and broadcasts the `withdraw` transaction from its own wallet.

It exposes `GET /status`, `POST /withdraw` (JSON), `POST /relay-raw` (the `QSCRELAY`
binary payload used by the RPC bridge) and `POST /rpc` (an allowlisted read-only JSON-RPC
proxy). By default it listens on `127.0.0.1:17650`.

The public endpoint `https://relayer.quantumsolutioncoin.com` is the Cloudflare Worker
`qsc-zk-relayer` (`zk/relayer/edge/`). The daemon keeps one **outbound** WebSocket to that
Worker, so the daemon host does not need any inbound port open.

## Why a relayer cannot steal funds

The withdrawal proof is a FRI-STARK proof whose Fiat-Shamir transcript absorbs the public
statement. As the contract states, the **recipient, pool denomination, root,
nullifierHash, chainId, pool address and fee** are bound into that transcript, and
`QSCNotePoolV2.withdraw` verifies the proof against exactly the values in the call:

```solidity
verifier.verifyProof(block.chainid, address(this), pool, root, nullifierHash, recipient, fee, proof)
```

Consequences for anyone running a relayer:

- **Cannot redirect the payout.** Changing `recipient` changes the transcript, so the proof
  no longer verifies and the transaction reverts. The payout always goes to the address the
  prover chose.
- **Cannot change the amount, pool, root or nullifier.** These are bound the same way.
- **Cannot replay on another chain or pool contract.** `chainId` and the pool address are bound.
- **Cannot charge a fee.** The contract requires `fee == 0`, and the fee is bound too.
- **Cannot double-spend.** The nullifier is marked spent on chain.
- **Cannot take pooled funds.** The pool has no owner, admin, pause or sweep.

What a relayer *can* do: refuse or delay a request, and observe the requester's IP address
and the recipient address (never the note secrets, which stay in the proof's private
witness). Because the proof protects the funds, users can safely send a withdrawal to any
relayer, including community relayers, and can submit to several relayers; only the first
one to land succeeds, the rest revert on the spent nullifier.

## Run your own community relayer

Requirements:

- Go (see `zk/relayer/go.mod`).
- A checkout of `go-qrl` next to this repository, because `zk/relayer/go.mod` replaces
  `github.com/theQRL/go-qrl` with `../../go-qrl`.
- Access to a QSC mainnet (chain ID 7217) JSON-RPC endpoint, ideally your own `gqrl` node.
- A dedicated relayer wallet keystore holding a small amount of QSC for gas. Never reuse a
  wallet that holds significant funds, and never commit keystores or passwords.

Build:

```bash
git clone https://github.com/techfundoffice/qsc-private-payments
cd qsc-private-payments/zk/relayer
go build -o qsc-zk-relayer .
```

Run (standalone, HTTP only):

```bash
export QSC_RPC_URL=http://127.0.0.1:17545          # your QSC mainnet RPC
export QSC_RELAYER_KEYFILE=/secure/path/relayer-keystore.json
export QSC_RELAYER_PASSFILE=/secure/path/relayer-keystore.pass
export QSC_RELAYER_LISTEN=127.0.0.1:17650          # keep local; put TLS/proxy in front
./qsc-zk-relayer
```

`QSC_POOL_V2` and `QSC_VERIFIER` default to the mainnet Note Pool v2 and STARK verifier
addresses and normally do not need to be set.

Optional: connect outbound to your own edge Worker (a copy of `zk/relayer/edge/worker.js`
deployed on your own Cloudflare account and hostname):

```bash
export QSC_RELAYER_WS_URL=wss://your-relayer-host.example/ws
export QSC_RELAYER_TOKEN_FILE=/secure/path/ws-token   # token whose SHA-256 is WS_TOKEN_SHA256
```

Then publish your endpoint so wallets and users can choose it. Clients submit either
`POST /withdraw` with JSON
`{"pool":0,"root":"0x..","nullifierHash":"0x..","recipient":"Q..","fee":0,"proof":"0x.."}`
or the raw `QSCRELAY` payload.

## Abuse protection (security self-audit item #9)

- **Proof before rate limit.** The valid-relay budget (12 verified withdrawals per minute
  globally, 4 per recipient) is charged only **after** the request passes every check,
  including the on-chain STARK verification dry-run. Junk or invalid proofs never consume it,
  so they cannot starve real private withdrawals.
- **Separate per-client-IP junk throttling.** Each client IP gets its own buckets: 30 failed
  or invalid withdrawal attempts per minute and 60 attempts per minute that reach the node.
  Requests relayed from loopback without a forwarded client IP (the local RPC bridge, which
  serves many users) are not put in a shared bucket.
- **HTTP timeouts and body caps.** `ReadHeaderTimeout` 5 s, `ReadTimeout` 30 s,
  `WriteTimeout` 60 s, `IdleTimeout` 60 s, headers at most 16 KiB. Bodies over the limit
  (256 KiB for `/withdraw` and `/rpc`, 160 KiB for `/relay-raw`) get HTTP 413.
- **Edge.** The `qsc-zk-relayer` Worker applies per-IP burst caps and the existing
  6 withdrawals/min per-IP limit, rejects oversized bodies, and forwards
  `CF-Connecting-IP` to the daemon in each WebSocket message (`ip` field) so the daemon can
  apply its per-IP junk buckets to public traffic.

Tests: `cd zk/relayer && go test ./...` (see `hardening_test.go`).
