# Research: pending roster activation is distinct from completed handover

P0 #290/#327. Existing strict historical V3 verifier requires H+1
new-roster evidence following every transition, including at the tip.
This protects wallet/readback semantics but cannot serve as the first
vote admission proof for the new committee. The new explicitly named
pending-activation verifier allows exactly one terminal handover with
no next block yet, after complete bounded genesis-to-parent execution,
scheduled proposer signatures, both OLD phase quorums, old-roster
transition approvals, exact independent tip/root pins and genesis
council role separation. Earlier handovers still need their next
block. The returned descriptor identifies the authorized next roster
and height, NOT a completed handover, finalized balance or permission
to sign. No account data is returned. Strict APIs always use the
unchanged strict mode; there is no public general bypass flag.
The bounded proof leaves room for the H+1 block.

Tests use the real signed H1/H2 transition fixture: H1 accepted only
as pending authorization, strict historical and wallet verification
refuse H1, H2 completes the old check, forged proposal/QCs/transfer,
insufficient old approvals, wrong activation/root/pin and genuine
council-role-alias transition refused. The local anchored validator
must still persist the authorized parent and enforce membership,
phase/height/epoch locks and key custody before voting at H+1.
No production BFT transition or unlock semantics are established.
No D1, cloud service, Fly deployment or mainnet authorization.
