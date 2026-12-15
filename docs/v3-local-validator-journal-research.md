# Research: provider-independent local validator journal

P0 #290/#327/#302. Linux-only single-host ZSJ3 research implementation
with an explicit independently retained exact floor. No mandatory provider,
D1, network, external module or remote verifier. It deliberately does NOT
implement the global monotonic journal interface or claim to meet its
multi-host antirollback contract. One handle authorizes only one exact
revision; no automatic adoption of a newer record from disk. A handle is consumed before attempting any write, even an ambiguous failure, and cannot be reused after local bytes are restored in the same process. Trusted
operator provisions a new identity once, and must independently retain
the returned successor BEFORE publishing a vote or opening another handle.

Stable private lock inode with nonblocking flock, exact prior record,
existing conservative phase authorization and real pinned prevote QC,
strict canonical record, synced temp file, atomic rename, directory fsync
and exact readback BEFORE ML-DSA-65 signing. Holds local lock through
signature verification. Eight same-key conflicting intents across distinct
handles race for one revision; only one may release a vote. Test includes
later-round genuine prevote/precommit, separate OS process readback,
conflicting locked target refusal, wrong key and restored old bytes vs
independent newer floor, explicit provisioning only and symlink refusal.

**Limitations:** same trusted local filesystem, private directory and
parents; hostile same UID, lock replacement, raw key copies, power-loss
fault injection, whole-host rollback (including external floor), HSM
custody, independent high-water retention and cross-host fencing are not
solved. Failed acknowledgement may already have reserved an intent;
no automatic recovery or reset. The caller must protect the exact floor
and key separately. Only fixed network/epoch/height; authenticated height
advancement and live BFT unlock/round semantics remain open. No production
signer, automatic key enrollment, V2, provider writes or mainnet GO.
