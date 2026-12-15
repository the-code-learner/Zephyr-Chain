# Research: single-record anchored validator journal (ZSA3)

P0 #290/#327, stacked on #462. A distinct local Linux record stores
the complete canonical ZSJ3 journal, six genesis policy pin fields,
parent checkpoint, parent state root and an additional hash chain
in ONE file. The exact record is retained independently, and both
legacy and anchored formats refuse coexistence in the same directory.
No automatic migration, missing-file recovery, or raw hash signing
entry point on the new handle. Explicit provisioning of a fresh
identity checks the complete independently pinned parent proof.

The new handle verifies proposals against the parent IN the persisted
record (not a caller-selected anchor), verifies the precommit quorum,
holds the existing stable flock, persists and fsyncs the successor
before producing ML-DSA-65 evidence. On advancement it checks the
locked block, exact stored parent, full signed executed proof and
both QCs, then atomically writes the new parent/root and next-height
journal together. Both digest chains and the revision are preserved.
Tests use real H2 history and H3 execution, eight concurrent handles,
forged QC/parent, exact record codec, legacy refusal, wrong root,
H4 readback, altered validly rehashed parent and restored old bytes.

Research only: single trusted filesystem/host, no key sealing,
whole-host rollback protection, independent floor retention,
automatic conversion, terminal handover, live BFT or WAN finality.
Raw lab APIs remain separate and a holder of the raw private key
can bypass these checks. Caller-owned proof input must not be mutated
concurrently. No compulsory D1, cloud service or remote authority.
