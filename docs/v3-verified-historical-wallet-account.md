# Zephyr V3 — verified historical wallet account readback (research only)

P0 #290 / #302 / #298. The V3-only offline verifier can now query one exact ML-DSA-65 public account key at an independently pinned historical tip. It returns the account balance and last-used nonce from deterministic execution of the complete verified transfer chain, never from a remote node's claimed balance. Genesis threshold council, original roster, scheduled proposers, both phase QCs, H+1 transitions and exact final state/root pins must all pass. The internal execution result is reused, not re-executed by a second weaker verifier. No account data is returned before the full proposer/role checks pass. No signing, minting, transaction broadcast, peer networking or V2 fallback is added.

Example with independently authenticated local trust pins and untrusted public proof files (not a live wallet):

```bash
cd v3/pq-go127
go run ./cmd/zephyr-v3-verify \
  -trusted-pin genesis-pin.json -inventory genesis-inventory.json \
  -certificate genesis.zgc3 -trusted-tip operator-terminal.json \
  -executed-chain executed-blocks.json -account-key-b64 "$PUBLIC_MLDSA65_KEY_B64"
```

The optional `verified_account` object identifies the exact queried key by SHA-256 and reports `exists`. If present, `balance_atomic_units` and `nonce` are canonical decimal **strings**, preserving the full uint64 range in browser JavaScript, including zero. The nonce is last-used, not an authorization to sign or spend. If absent from the complete executed account snapshot, neither field is present. Absence is not a zero-valued existing account. Without the option, the previous report is unchanged. The full historical proof is required; this is not a compact Merkle account proof or live light client. A peer cannot substitute its own expected tip or genesis; the external operator must establish pin authenticity and freshness. A valid but stale independently supplied pin still yields only historical information, not current finality. Mainnet authorization and executed BFT finality remain false.

Tests use real disposable ML-DSA-65 keys, the existing two-height signed transfer fixture (100→91, 109→115, 118→121), last-used nonces 1/1/0, unknown key, wrong-length classical key, noncanonical key, empty proof and altered proposer signature after valid execution. CI runs Go1.27 race tests. This is a reusable V3 wallet/Citizen verifier primitive, not integration into the V2 browser app, and does not authorize either production chain.
