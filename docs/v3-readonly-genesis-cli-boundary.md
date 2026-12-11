# V3-only read-only threshold-genesis verifier

**Source-only Go 1.27.4 utility. Not a node. Not an activation mechanism.
Not a public-genesis key ceremony. Mainnet: NO-GO.**

The program `cmd/zephyr-v3-verify` provides the first **executable**
V3-only CLI preflight over the authentic FIPS204, `ZGM3/ZGC3`
threshold-signed genesis and explicitly independent local trust pins.

It has **no P-256/Ed25519 V2 fallback, transaction signer, private-key
loader, peer listener, genesis activator, wallet, faucet, network RPC,
mint, deposit or coin issuance path**. It cannot run two active chains.

## Optional ZEV3 genesis-pinned witness mode — still read-only

A fourth, separate, untrusted binary `ZEV3` file may be supplied for an
**experimental first-height equivocation check**:

```bash
/tmp/zephyr-v3-verify \\
  -trusted-pin /separately/authorized/v3-root-pin.json \\
  -inventory /untrusted/input/genesis-public-state.json \\
  -certificate /untrusted/input/genesis-council.zgc3 \\
  -equivocation-proof /untrusted/input/validator-contradiction.zev3 \\
  -equivocation-purpose precommit \\
  -equivocation-round 2
```

The CLI verifies independent H0 council and roster pins FIRST. It then
checks two real ML-DSA65 same-slot conflicting PROPOSAL/PREVOTE/PRECOMMIT
signatures under that **already authenticated genesis validator roster**.
The operator selects purpose and canonical decimal round separately;
the proof itself cannot supply trusted root, phase or expected round.
The evidence path must be a fourth regular non-symlink file distinct
from all three genesis files, with exact bounded canonical wire.

The only permitted height is **H1, the first height after genesis**.
This mode refuses H2 or a changed epoch: later roster rotations require
independently verified finalized ancestry and a separate trusted watcher
that is **not yet implemented**. It does NOT validate either signed
candidate's execution, establish full BFT finality, identify theft or
bad intent, authorize slashing, freeze assets, expose an RPC or approve
mainnet. On success it reports `equivocation_evidence_verified: true`,
`slashing_authorized: false`, and `mainnet_authorized: false`.
Every invalid pin, role, file alias, key, signature or round fails without
a success report. This is source-only operator evidence, not genuine
independent physical network observation. See the
[ZEV3 trust boundary](v3-pq-equivocation-evidence-boundary.md),
[#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298),
[#290](https://github.com/the-code-learner/Zephyr-Chain/issues/290)
and [#327](https://github.com/the-code-learner/Zephyr-Chain/issues/327).

## Development only

From the repository's **nested** `v3/pq-go127` Go module:

```bash
go version           # Requires Go 1.27 or newer; CI pins 1.27.4.
go build -o /tmp/zephyr-v3-verify ./cmd/zephyr-v3-verify
/tmp/zephyr-v3-verify \
  -trusted-pin /separately/authorized/v3-root-pin.json \
  -inventory /untrusted/input/genesis-public-state.json \
  -certificate /untrusted/input/genesis-council.zgc3
```

All three files are explicit mandatory arguments; **the trusted pin
must originate out of band**, independently of the untrusted proof
source. The tool rejects file aliases and pin paths that are symlinks
or group/world-writable. In-place tampering and rollback of a locally
stored pin, however, cannot be ruled out without separately attested
nonrollbackable custody. The tool never fetches trust roots from
untrusted HTTP or from the signed evidence being verified.

The trusted JSON pin fields are **exact lowercase 64-character hex**
strings, all nonzero:

```json
{
  "chain_id_hex": "<64 lowercase hex characters>",
  "network_hex": "<64 lowercase hex characters>",
  "manifest_commitment_hex": "<64 lowercase hex characters>",
  "authority_council_root_hex": "<64 lowercase hex characters>",
  "release_digest_hex": "<64 lowercase hex characters>",
  "protocol_policy_digest_hex": "<64 lowercase hex characters>"
}
```

The public genesis inventory is supplied *separately*, not as a pin,
and includes the complete accounts (balances/nonces), complete
validator membership/powers and independently authenticated council
public keys. Each key is a full 1952-byte FIPS204 ML-DSA-65 public key
encoded as strict padded standard Base64:

```json
{
  "authorities_b64": ["<ML-DSA-65 key>", "<key>", "<key>", "<key>"],
  "validators": [
    {"public_key_b64": "<ML-DSA-65 key>", "power": 1}
  ],
  "accounts": [
    {"public_key_b64": "<ML-DSA-65 key>", "balance": 100, "nonce": 0}
  ]
}
```

Placeholders are **not valid keys**. No actual chain, treasury or
release key is provided in this document. The certificate file is the
strict binary `ZGC3` (not a JSON envelope) with the signed `ZGM3`
manifest and canonical indexed signatures; it is capped at the
published cryptographic wire maximum.

The executable rejects missing fields, unknown fields, duplicates at
any JSON nesting level, malformed UTF-8/JSON, trailing JSON values,
wrong key lengths or crypto algorithms, wrong signer index, 2/4
underquorum, altered initial balances/nonces/powers, noncanonical
binary, forged signatures, mismatched exact external council/chain/
network/release/policy digest and oversized files. Max public inventory
size: **16 MiB**, pin JSON **4 KiB**, binary ZGC3 bounded by
`MaxExperimentalGenesisCertificateBytes`. The output is a minimal
structured JSON with verified genesis block/state/validator hashes and
`"mainnet_authorized": false`, even on **successful verification**.

## Current safety boundary

- This CLI's correct source-only cryptographic verification does not
  independently authenticate the pin's **origin**. A malicious
  installer choosing its own pin can also create a matching 3/4 proof.
- 3/4 different software public keys prove neither 3 separate real
  operators nor independent custody/threshold HSM.
- A release digest is an *asserted commitment*, not verified binary
  reproducibility or supply-chain attestation.
- No nonrollbackable global checkpoint floor, council rotation,
  V3 gossip/BFT, durable consensus WAL, cross-host quorum, VRF,
  PQ wallet, TLS server authentication or clean one-way V2 shutdown
  exists here.
- Any eventual mainnet activation must first prove **one V3-only
  active protocol**, revoke all V2 signers/state updates, demonstrate
  independently verified state-transition semantics and pass external
  security/custody review. See [#302](https://github.com/the-code-learner/Zephyr-Chain/issues/302),
  [#298](https://github.com/the-code-learner/Zephyr-Chain/issues/298)
  and [#42](https://github.com/the-code-learner/Zephyr-Chain/issues/42).

The CLI's genuine signed fixture uses test-only, ephemeral Go-generated
ML-DSA keys without writing ANY private keys to output files.
GitHub Actions Go 1.27.4 builds the binary and runs repeated
`-race` adversarial CLI tests. No CORTEX, shared Cloudflare,
Fly, DNS, production key or public asset mutation.
