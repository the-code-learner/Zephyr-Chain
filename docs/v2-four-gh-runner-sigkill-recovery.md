# P0: four GH VM real V2 two-host SIGKILL and quorum recovery

This experimental **live** workflow extends the previously proven four distinct
GitHub runner VM V2 test. It is not a production blockchain, a Fly deployment,
independent physical operator custody, or an external security audit.

The workflow `.github/workflows/v2-four-gh-runner-sigkill-recovery.yml`
starts 4 distinct VM kernel boots with 4 separately generated P-256 signer
keys/journals, 1 per VM, and an unkeyed observer on the fourth VM.
It records and independently verifies real signed V2 QCs at heights **1 and 2**
with an externally verified quorum of at least **3 of 4** validators.

After four-way agreement, each VM publishes the next scheduled proposer from
its own real V2 local signer API; the four public receipts must yield **exactly
one** proposer. Exactly two DIFFERENT VM signers are `SIGKILL`ed, selected
deterministically from the three non-proposers. The proposer and one other
signer remain alive. Exact `/proc/PID/exe`, owner-created process command-line
and private directory checks prevent signaling unrelated processes.

After all four VM hosts independently confirm the two kills, the **actual
eligible live V2 proposer** MUST return HTTP 503 with insufficient signed QC
quorum (2/4). All surviving validators and the still-live unkeyed observer
must keep the same certified height-two header. Neither synthetic vote
negatives nor just killing the scheduled proposer satisfy this gate.

Each killed signer is restarted **on its original VM** with the same private
key, local signing journal, certified state and transport PeerID. Recovery
must report historical replay as NOT a new live signed QC, not misrepresent
a cold checkpoint as a fresh certificate. Every VM reauthenticates all
original peer IDs over temporary SSH-host-key-pinned libp2p Noise WSS links.

Only after all 4 rejoined receipts exist may a genuine height-three proposal
execute. All four VM-local controllers must independently certify the same
fresh signed height-three header. A separate fifth VM independently checks
20 source/run/host-pinned public lifecycle receipts, 4 distinct boot hashes,
3 original V2 signed QC snapshots with exact parent hashes, quorum and signed
votes, and rejection of forged 2/4 or mutated signatures. ONLY public artifacts
are uploaded; never private keys, journals, unredacted process logs or tokens.

**Not proven by this workflow:** true physical VM reboots (only signer process
SIGKILL), multi-provider 3/4 finality between Fly and GitHub, independent
operator administrators, durable external key custody or rollback-resistant
remote monotonic witness, multi-round Byzantine unlock, persistent mainnet,
or cross-provider partition/rejoin. All 4 validator VMs still run within one
GitHub-controlled organization. The historical two-provider GitHub–Fly V2
2-of-2 certificates remain separately authentic but cannot be conflated into
a four-provider proof.

No Cloudflare Worker deployment, Fly Machine, Kaggle, Modal or CORTEX
resource is changed by this addition. Mainnet #42 remains **NO-GO**.
