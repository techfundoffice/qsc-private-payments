# Note Pool v2 compiled artifacts

`build.json` is the Hyperion JSON output for `QSCStarkVerifier.hyp` and `QSCNotePoolV2.hyp`.

`compile.js` no longer hardcodes `/workspace/quantum-coin/pq-private-payments/hypjson-v0.3.1+commit.f8af5b22.js`. It resolves the compiler from `HYPERION_JSON`, then from this directory, then from the parent directories.

Rebuild:

```sh
HYPERION_JSON=/path/to/hypjson-v0.3.1+commit.f8af5b22.js node compile.js
```

Compiler: Hyperion `0.3.1+commit.f8af5b22`, optimizer enabled, 200 runs.

A rebuild on 24 Dec 2026 reproduced `build.json` exactly (SHA-256 `d1d8344c42e83a8a717a1f9d3118b55964d5d743dd7828c35b93ce0c2d253b5a`).

Live comparison against `https://rpc.quantumsolutioncoin.com`:

| Contract | Runtime bytes | Result |
|---|---|---|
| QSCStarkVerifier | 18887 | Exact match. SHA-256 `5cb6fa2df2a9172629f2811d92a444376b442dfd538e8c603ec2a34e024170b7` |
| QSCNotePoolV2 | 8238 | Match except immutable ranges `[563, 627)` and `[2360, 2424)`. Live SHA-256 `a92abfe332575fc717fbc60fd40117d446049ecf57c7b4b1df6ba8b987b97cde`. Compiled SHA-256 `d0a38006a3c514a786cff8d2d83a4b5bb70ab6978d3b5c25bf90c28af450e5dc` |

The compiler binary itself is about 9 MB and is not committed here.
