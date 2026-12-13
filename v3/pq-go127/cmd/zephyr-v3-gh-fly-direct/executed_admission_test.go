package main

import (
	"crypto/mldsa"
	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
	"strings"
	"testing"
)

func TestV3GHFlySignedH1ExactTipAnchorAdmission(t *testing.T) {
	s := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	b, parent, start, root := testExecutedFlyOriginalH1(t, s)
	pk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tip := pqwire.ExperimentalCheckpoint{Network: parent.Network, Height: 1, ActiveEpoch: parent.ActiveEpoch,
		ActiveRosterRoot: parent.ActiveRosterRoot, BlockHash: b.Candidate.Proposal.Target}
	p, err := pqwire.SignExperimentalCheckpointAnchor(pk, pqwire.ExperimentalAnchorParent, parent, start)
	if err != nil {
		t.Fatal(err)
	}
	q, err := pqwire.SignExperimentalCheckpointAnchor(tk, pqwire.ExperimentalAnchorTip, tip, root)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := p.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	qc, err := q.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	pp := pqwire.ExperimentalAnchorPin{Role: pqwire.ExperimentalAnchorParent, Network: parent.Network,
		Height: 0, Commitment: pc, AuthorityPublicKey: pk.PublicKey().Bytes()}
	qp := pqwire.ExperimentalAnchorPin{Role: pqwire.ExperimentalAnchorTip, Network: parent.Network,
		Height: 1, Commitment: qc, AuthorityPublicKey: tk.PublicKey().Bytes()}
	admitted, err := admitSignedExecutedH1Anchors(s, p, q, pp, qp)
	if err != nil || !admitted.RequireExecutedProof || !admitted.RequireGHRunnerPolka ||
		admitted.ExecutedTipBlockHash != tip.BlockHash || admitted.ExecutedTipStateRoot != root {
		t.Fatalf("valid role-separated signed pin admission failed: %v", err)
	}
	if _, err := verifyOriginalExecutedBridgeProof(admitted, &b); err != nil {
		t.Fatalf("real original executed bridge rejected valid exact signed tip: %v", err)
	}
	badHash := admitted
	badHash.ExecutedTipBlockHash[0] ^= 1
	if _, err := verifyOriginalExecutedBridgeProof(badHash, &b); err == nil {
		t.Fatal("accepted signed H1 for unpinned block hash with same account state root")
	}
	for name, cfg := range map[string]struct {
		parent, tip pqwire.ExperimentalCheckpointAnchor
		pp, qp      pqwire.ExperimentalAnchorPin
	}{
		"valid":              {p, q, pp, qp},
		"wrong parent role":  {p, q, qp, qp},
		"wrong tip role":     {p, q, pp, pp},
		"swapped signatures": {q, p, pp, qp},
		"invalid tip signature": {p, func() pqwire.ExperimentalCheckpointAnchor {
			v := q
			v.Signature = append([]byte(nil), q.Signature...)
			v.Signature[0] ^= 1
			return v
		}(), pp, qp},
		"wrong tip commitment": {p, q, pp, func() pqwire.ExperimentalAnchorPin { v := qp; v.Commitment[0] ^= 1; return v }()},
		"wrong tip authority": {p, q, pp, func() pqwire.ExperimentalAnchorPin {
			v := qp
			v.AuthorityPublicKey = append([]byte(nil), pp.AuthorityPublicKey...)
			return v
		}()},
		"missing parent pin": {p, q, pqwire.ExperimentalAnchorPin{}, qp},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := admitSignedExecutedH1Anchors(s, cfg.parent, cfg.tip, cfg.pp, cfg.qp)
			if (err == nil) != (name == "valid") {
				t.Fatalf("bad admission decision %s: %v", name, err)
			}
		})
	}
	badRoster := tip
	badRoster.ActiveRosterRoot[0] ^= 1
	r, err := pqwire.SignExperimentalCheckpointAnchor(tk, pqwire.ExperimentalAnchorTip, badRoster, root)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := r.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	rp := qp
	rp.Commitment = rc
	if _, err := admitSignedExecutedH1Anchors(s, p, r, pp, rp); err == nil {
		t.Fatal("accepted new-roster signed H1 without valid H+1 committee handover")
	}
	if _, err := admitSignedExecutedH1Anchors(admitted, p, q, pp, qp); err == nil {
		t.Fatal("accepted overwriting already provisioned parent/tip pins")
	}
}
