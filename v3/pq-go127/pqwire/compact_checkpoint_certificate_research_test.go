package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

func TestV3OnlyCompactCheckpointThresholdCouncil(t *testing.T) {
	f := testV3OnlyChain(t)
	key := f.walletKeys[1].PublicKey().Bytes()
	d, proof, err := DerivePinnedExperimentalV3OnlyCompactAccount(
		f.genesis.cert, f.genesis.pin, f.genesis.council, f.rosterA,
		f.accounts, f.proposed, f.tip, f.tipStateRoot, key,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := d.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(k *mldsa.PrivateKey, index uint16, desc ExperimentalCompactCheckpoint, blocks []ExperimentalV3OnlyProposedBlock) (ExperimentalCompactCheckpointApproval, error) {
		return SignPinnedExperimentalCompactCheckpointApproval(
			k, index, f.genesis.cert, f.genesis.pin, f.genesis.council,
			f.rosterA, f.accounts, blocks, f.tip, f.tipStateRoot, desc,
		)
	}
	cert := ExperimentalCompactCheckpointCertificate{DescriptorCommitment: digest}
	for i := 0; i < 3; i++ {
		a, err := sign(f.genesis.authorities[i], uint16(i), d, f.proposed)
		if err != nil {
			t.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, a)
	}
	verify := func(c ExperimentalCompactCheckpointCertificate, desc ExperimentalCompactCheckpoint, path ExperimentalCompactAccountProof) (ExperimentalVerifiedAccount, error) {
		return VerifyPinnedExperimentalV3OnlyCertifiedCompactAccount(
			f.genesis.pin, f.tip, f.tipStateRoot, digest,
			f.genesis.council, desc, c, key, path,
		)
	}
	want := ExperimentalVerifiedAccount{Exists: true, Balance: 78, Nonce: 1}
	if got, err := verify(cert, d, proof); err != nil || got != want {
		t.Fatal("valid threshold compact checkpoint refused")
	}
	raw, err := cert.MarshalBinary()
	if err != nil || len(raw) != 39+3*(2+SignatureSize) {
		t.Fatal("unexpected threshold certificate wire size")
	}
	parsed, err := ParseExperimentalCompactCheckpointCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	round, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(raw, round) {
		t.Fatal("noncanonical certificate roundtrip")
	}
	if got, err := verify(parsed, d, proof); err != nil || got != want {
		t.Fatal("parsed threshold proof refused")
	}
	for _, edit := range []func(*ExperimentalCompactCheckpointCertificate){
		func(c *ExperimentalCompactCheckpointCertificate) { c.Approvals = c.Approvals[:2] },
		func(c *ExperimentalCompactCheckpointCertificate) { c.Approvals[1].Index = c.Approvals[0].Index },
		func(c *ExperimentalCompactCheckpointCertificate) { c.Approvals[2].Index = 4 },
		func(c *ExperimentalCompactCheckpointCertificate) { c.Approvals[1].Signature[0] ^= 1 },
		func(c *ExperimentalCompactCheckpointCertificate) { c.DescriptorCommitment[0] ^= 1 },
		func(c *ExperimentalCompactCheckpointCertificate) {
			c.Approvals[0], c.Approvals[1] = c.Approvals[1], c.Approvals[0]
		},
		func(c *ExperimentalCompactCheckpointCertificate) {
			c.Approvals[0].Signature = f.genesis.cert.Approvals[0].Signature
		},
	} {
		bad, err := ParseExperimentalCompactCheckpointCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		edit(&bad)
		if got, err := verify(bad, d, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
			t.Fatal("hostile certificate produced account state")
		}
	}
	// Every supplied signature is verified, even above the threshold.
	fourth, err := sign(f.genesis.authorities[3], 3, d, f.proposed)
	if err != nil {
		t.Fatal(err)
	}
	fourth.Signature[0] ^= 1
	extra := cert
	extra.Approvals = append(append([]ExperimentalCompactCheckpointApproval(nil), cert.Approvals...), fourth)
	if got, err := verify(extra, d, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
		t.Fatal("bad extra signature ignored")
	}
	badDesc := d
	badDesc.CompactRoot[0] ^= 1
	badPath := proof
	badPath.Nonce++
	if got, err := verify(cert, badDesc, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
		t.Fatal("descriptor substitution accepted")
	}
	if got, err := verify(cert, d, badPath); err == nil || got != (ExperimentalVerifiedAccount{}) {
		t.Fatal("valid certificate authorized wrong account path")
	}
	foreign := f.genesis.pin
	foreign.ProtocolPolicyDigest[0] ^= 1
	wrongTip := f.tip
	wrongTip.Height++
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		foreign, f.tip, f.tipStateRoot, digest, f.genesis.council, d, cert,
	); err == nil {
		t.Fatal("foreign policy accepted")
	}
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		f.genesis.pin, wrongTip, f.tipStateRoot, digest, f.genesis.council, d, cert,
	); err == nil {
		t.Fatal("stale descriptor accepted for different pinned height")
	}
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		f.genesis.pin, f.tip, f.tipStateRoot, [32]byte{}, f.genesis.council, d, cert,
	); err == nil {
		t.Fatal("certificate self-pinned")
	}
	council := append([][]byte(nil), f.genesis.council...)
	council[0], council[1] = council[1], council[0]
	if err := VerifyPinnedExperimentalCompactCheckpointCertificate(
		f.genesis.pin, f.tip, f.tipStateRoot, digest, council, d, cert,
	); err == nil {
		t.Fatal("foreign council ordering accepted")
	}
	forged := cloneV3OnlyProposed(f.proposed)
	forged[1].Proposal.Signature[0] ^= 1
	for _, tc := range []struct {
		key    *mldsa.PrivateKey
		index  uint16
		desc   ExperimentalCompactCheckpoint
		blocks []ExperimentalV3OnlyProposedBlock
	}{
		{nil, 0, d, f.proposed},
		{f.walletKeys[0], 0, d, f.proposed},
		{f.validatorA[0], 0, d, f.proposed},
		{f.genesis.authorities[0], 1, d, f.proposed},
		{f.genesis.authorities[0], 0, badDesc, f.proposed},
		{f.genesis.authorities[0], 0, d, forged},
	} {
		if approval, err := sign(tc.key, tc.index, tc.desc, tc.blocks); err == nil || len(approval.Signature) != 0 {
			t.Fatal("authority signed without full verified history and role")
		}
	}
	for _, bad := range [][]byte{
		nil,
		raw[:len(raw)-1],
		append(append([]byte(nil), raw...), 0),
		append([]byte("ZGC3"), raw[4:]...),
		append(append([]byte(nil), raw[:4]...), append([]byte{2}, raw[5:]...)...),
	} {
		if _, err := ParseExperimentalCompactCheckpointCertificate(bad); err == nil {
			t.Fatal("noncanonical certificate parsed")
		}
	}
}
