# V3 original GitHub ML-DSA H1→H2 — independently pinned remote verification boundary

**14 December 2026 · P0 #290 / #327 / #298 / #42 · Mainnet NO-GO**

## The actual missing contract closed by this change

The original four GitHub Linux VM validators already produce real signed
H1 and H2 proposals, independently executed H1 wallet state, two H1/H2
three-of-four PREVOTE/PRECOMMIT QCs, and signed polka-digest witnesses.
The sixth GitHub runner previously checked these within the CI-specific
`zephyr-v3-runner-evidence` command, while the separately reusable
`pqwire.VerifyOriginalGHRunnerExecutedPhases` and Fly receiver covered
**H1 only**. A future remote Fly/other-provider peer cannot safely use a
GitHub coordinator's "H2 verified" Boolean or copied H1 hash as proof.

`pqwire.VerifyPinnedOriginalGHRunnerExecutedTwoHeight` now provides a
standalone, source-independent full **H0→H1→H2** verification precondition
for a future remote receiver. Its input bundle includes the original signed
H1 packet plus the original H2 proposer, all eight phase-vote signatures,
both H2 canonical indexed QCs and four H2 original-key witnesses.

The caller supplies separately authenticated, immutable:
- H0 parent checkpoint with network, epoch, original committee root and block hash;
- H0 exact account-state root;
- H1 expected **block hash AND executed account root**;
- H2 expected **block hash AND executed account root**;
- Exact original GitHub source commit SHA / Actions run ID / attempt.

It does **not** copy these trust values out of the peer bundle. It first
re-executes H1's signed wallet transfer and verifies all four original
signer identities, scheduled proposer and canonical H1 PREVOTE/PRECOMMIT
phase quorums. It then verifies H2 has exactly the H1 finalized parent,
same epoch, roster and same four originally boot-signed public keys;
reconstructs the full H1 post-execution account snapshot and compares
each account, balance and nonce with the H2 input; rejects unexpected
roster transitions and any H2 transfer (empty H2 is intentional);
checks the domain-separated **original scheduled H2 proposer signature**
and externally pinned H2 block commitment; cryptographically verifies
all four original H2 PREVOTEs and PRECOMMITs and independently rebuilds
canonical 3/4 indexed phase certificates; verifies four original H2
witness signatures over that exact H2 PREVOTE QC digest. A malformed,
replayed, cross-phase or wrong-roster certificate fails closed.

The command `exec-h2-finalize` run by the **sixth original GitHub
verifier VM** now invokes this separate library verifier before writing
any positive report. The Go1.27 race test
`TestExecutedLiveFourOriginalKeysReexecuteBeforeBlockPREVOTEAndConditionalPRECOMMIT`
checks the same independently verifiable proof, plus hostile H1 wallet
mutation, H2 state/parent/committee substitution, scheduled-proposer
forgery, wrong original voter, insufficient 2/4, PREVOTE-to-PRECOMMIT
reflection, changed witnesses, injected H2 transfers, and foreign H1/H2
independent trust pins.

## Reproduce from the exact reviewed source commit

```sh
cd v3/pq-go127
go test -race -count=2 ./cmd/zephyr-v3-runner-evidence -run '^TestExecutedLiveFourOriginalKeysReexecuteBeforeBlockPREVOTEAndConditionalPRECOMMIT$' -timeout=5m
go test -race -count=2 ./pqwire -run 'TestOriginalGHRunnerExecuted' -timeout=5m
```

The same `exec-h2-finalize` command is executed on real distinct GitHub
VM jobs by `.github/workflows/v3-gh-original-executed-conditional.yml`.
A successful six-runner workflow gives real independent *original
software signing jobs* and original signatures but not independent
operator/HSM-governed external trust.

## Not a deployed remote mainnet nor an activated Fly receiver

The production `zephyr-v3-gh-fly-direct -mode serve` path remains
**unchanged and disallows executed-block reception**. This patch supplies
a independently reusable cryptographic verifier that a future
external-pin-authorized Fly Go receiver may call, but does **not**
provision or operate a remote validator, establish genuinely independent
H0 genesis authorities, provide over-the-wire hybrid peer sessions for H2,
or prove 2/4 WAN partition/rejoin. The GH six-runner proof still uses
GitHub Actions artifacts rather than a live peer-to-peer consensus
transport. It cannot prove signing chronology or multi-round Byzantine
lock/unlock safety; H2 is empty-body state continuity, not a second
wallet transfer or TPS/mint evidence. Original runner `0600` seeds
and in-run markers do NOT constitute an HSM-backed global monotonic
nonrollbackable custody/journal. Test certificates and public HTTPS
WebPKI remain classical at exposed public hops.

**One future production protocol is V3 only.** Issues #327, #290,
#298, #284, #292, #42 remain OPEN and **MAINNET NO-GO**. No Fly Machine,
Cloudflare Worker, private shared broker, CORTEX, DNS, production key,
operator enrollment, wallet activation or V2 mainnet is changed.
