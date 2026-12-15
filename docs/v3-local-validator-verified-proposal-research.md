# Research: proposal-verified local validator votes

Stacked on #461, P0 #290/#327. The original raw target signing APIs are
lab primitives, not an acceptable production validator admission path.
Add stricter local SignVerifiedPrevote and SignVerifiedPrecommit entry
points. Trusted operator supplies an independently retained proposal
anchor (exact opening ZSJ3 digest, genesis policy, parent checkpoint
and state root), not values extracted from a received proposal. Verify
complete bounded history through that parent (or certified genesis H0),
derive actual active roster and accounts, require validator membership,
exact child network/epoch/height/parent/roster, real scheduled ML-DSA-65
proposer and canonical header commitment, verify transfer root and
execute the proposed body to match the signed state root. Candidate is
uncommitted, so PREVOTE does not require the future QC. PRECOMMIT
requires the matching round/target and genuine prevote QC against the
derived active roster. No peer-supplied committee pin.

After validation, reuse the single-host exact-revision locked journal
path, which rechecks the opening record and persists before signing.
Extend the real H2→H3→H4 fixture: H3 uses these verified vote APIs;
negative cases include wrong journal/genesis/state pins, genuine
scheduled proposer signatures over wrong parent or false state root,
changed body, forged proposal/history, truncated history, stale anchor
and wrong/forged QC. No D1, network, provider or additional Go modules.

**Limitations:** the anchor is externally retained trusted configuration,
not a new parent field in ZSJ3. Its origin/freshness and atomic retention
with the floor must be supplied by a protected runtime. A caller that
changes both trusted parent and floor, holds a raw key, calls the older
raw hash lab APIs, or restores/clones the whole host is outside these
guarantees. Inputs must be immutable during verification/signing. No
terminal roster transition candidates, production BFT unlock/liveness,
protected key custody, provider-independent WAN or mainnet claim.
