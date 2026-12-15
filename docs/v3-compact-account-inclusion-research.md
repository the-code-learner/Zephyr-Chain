# Research: compact account inclusion for V3 Citizen wallets

Issue #250, #290, #302. The current ExperimentalAccountsRoot commits a complete snapshot and cannot authenticate a logarithmic inclusion path. This prototype introduces a **separate research commitment**, without changing existing genesis, header, execution, transaction, network or wallet verification rules. There is no automatic conversion or fallback and no newly active chain.

## Canonical construction

Reuse the existing bounded account snapshot validation (1–256 distinct ML-DSA-65 keys, total balance fits uint64). Sort lexicographically by full canonical key bytes. Width is the smallest power of two greater than or equal to count. SHA-256 domains are the literal strings in the Go file plus a zero delimiter. All integer fields are fixed-width big-endian.

- Actual leaf: leaf domain, network (32 B), sorted index (2 B), balance (8 B), nonce (8 B), full key (1952 B).
- Padding leaf: separate empty domain, network and index. No real leaf can be confused with padding.
- Interior: separate node domain, left and right digest in order.
- Final root: separate root domain, network, actual count (2 B), tree digest.

The inclusion verifier needs an **independently authenticated root of this exact scheme**, independent network and exact expected account key. Proof carries count, index, balance, nonce and bottom-up siblings. Index must be below actual count, depth exactly ceil(log2(count)); max eight siblings. No peer-supplied root is accepted as its own anchor, no classical key fallback, no inclusion from malformed/foreign paths, no partial balances. A verifier of a single leaf does not prove global sorting, supply, snapshot execution or independent authority; those remain the root issuer's responsibility. The builder validates the full snapshot. This is an inclusion-only prototype; unknown accounts return an error, not authenticated absence.

## Capacity budget, not throughput

At 256 accounts the raw fixed fields total 20 bytes and eight 32-byte siblings add 256 bytes: 276 bytes of proof fields, excluding separately supplied key, root, network, framing and encoding. The existing snapshot contains 256 × (1952+16) = 503808 bytes of account records before framing. This is a structural payload comparison, not a measured network packet or a claim of TPS. A dedicated free GitHub Actions workflow runs the local verification microbenchmark three times with allocation reporting. It is not a throughput or network test; inspect the actual CI log before reporting timing. Verification is logarithmic in snapshot size, full construction remains linear after sorting. No authenticated absence proof, binary codec, persistent tree, incremental update, shard witness, PQ authority signature, live network or protocol activation. A reviewed explicit header/state commitment migration with cross-version refusal and independently authenticated root is mandatory before production integration. This is not a second production V3, nor evidence of 1M TPS or mainnet authorization.
