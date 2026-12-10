package pqwire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func testVoteCertificateFixture(t *testing.T) (VoteCertificate, [32]byte, [32]byte, [32]byte, []Validator, []Evidence) {
	t.Helper()
	network, target, roster, votes := testQuorumFixtures(t)
	root, err := RosterCommitment(network, 7, roster)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := BuildExperimentalVoteCertificate(network, 7, 10, 0, target, root, roster, votes[:5])
	if err != nil {
		t.Fatal(err)
	}
	return cert, network, target, root, roster, votes
}

func TestPQIndexedCertificateAuthenticatesFiveOfSevenAndRoundTrips(t *testing.T) {
	cert, network, target, root, roster, votes := testVoteCertificateFixture(t)
	raw, err := cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if want := certificateHeaderSize + 5*certificateEntrySize; len(raw) != want {
		t.Fatalf("canonical certificate bytes %d, want %d", len(raw), want)
	}
	if len(raw) >= 5*WireSize {
		t.Fatalf("indexed certificate was not smaller than five full key-bearing votes: %d >= %d", len(raw), 5*WireSize)
	}
	parsed, err := ParseVoteCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalVoteCertificate(parsed, network, 7, 10, 0, target, root, roster); err != nil {
		t.Fatal(err)
	}
	again, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("non-canonical round trip: %v", err)
	}

	// Vote arrival order and caller roster order must not affect wire bytes.
	reversedRoster := append([]Validator(nil), roster...)
	for i, j := 0, len(reversedRoster)-1; i < j; i, j = i+1, j-1 {
		reversedRoster[i], reversedRoster[j] = reversedRoster[j], reversedRoster[i]
	}
	reversedVotes := append([]Evidence(nil), votes[:5]...)
	for i, j := 0, len(reversedVotes)-1; i < j; i, j = i+1, j-1 {
		reversedVotes[i], reversedVotes[j] = reversedVotes[j], reversedVotes[i]
	}
	other, err := BuildExperimentalVoteCertificate(network, 7, 10, 0, target, root, reversedRoster, reversedVotes)
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := other.MarshalBinary()
	if err != nil || !bytes.Equal(ordered, raw) {
		t.Fatalf("input ordering changed canonical certificate: %v", err)
	}
}

func TestPQIndexedCertificateRejectsInsufficientPowerAndUntrustedRoot(t *testing.T) {
	_, network, target, root, roster, votes := testVoteCertificateFixture(t)
	if _, err := BuildExperimentalVoteCertificate(network, 7, 10, 0, target, root, roster, votes[:4]); !errors.Is(err, ErrQuorum) {
		t.Fatalf("4/7 illegally built certificate: %v", err)
	}
	wrongRoot := root
	wrongRoot[0] ^= 0x80
	if _, err := BuildExperimentalVoteCertificate(network, 7, 10, 0, target, wrongRoot, roster, votes[:5]); !errors.Is(err, ErrRoster) {
		t.Fatalf("incorrectly pinned root accepted: %v", err)
	}
	cert, err := BuildExperimentalVoteCertificate(network, 7, 10, 0, target, root, roster, votes[:5])
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPinnedExperimentalVoteCertificate(cert, network, 7, 10, 0, target, wrongRoot, roster); err == nil {
		t.Fatal("self-claimed root became a trusted authorization")
	}
	cert.RosterRoot = wrongRoot
	if err := VerifyPinnedExperimentalVoteCertificate(cert, network, 7, 10, 0, target, root, roster); err == nil {
		t.Fatal("tampered root accepted")
	}
}

func TestPQIndexedCertificateRejectsWrongSignatureSignerAndContext(t *testing.T) {
	cert, network, target, root, roster, _ := testVoteCertificateFixture(t)
	checkRejected := func(name string, edit func(*VoteCertificate)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			c := cert
			c.Signers = append([]IndexedVote(nil), cert.Signers...)
			edit(&c)
			if err := VerifyPinnedExperimentalVoteCertificate(c, network, 7, 10, 0, target, root, roster); err == nil {
				t.Fatal("forged certificate accepted")
			}
		})
	}
	checkRejected("different network", func(c *VoteCertificate) { c.Network[0] ^= 1 })
	checkRejected("different epoch", func(c *VoteCertificate) { c.Epoch++ })
	checkRejected("different height", func(c *VoteCertificate) { c.Height++ })
	checkRejected("different round", func(c *VoteCertificate) { c.Round++ })
	checkRejected("different target", func(c *VoteCertificate) { c.Target[0] ^= 1 })
	checkRejected("missing votes", func(c *VoteCertificate) { c.Signers = c.Signers[:4] })
	checkRejected("swap two real signatures", func(c *VoteCertificate) {
		c.Signers[0].Signature, c.Signers[1].Signature = c.Signers[1].Signature, c.Signers[0].Signature
	})
	checkRejected("alter signature", func(c *VoteCertificate) {
		c.Signers[0].Signature = append([]byte(nil), c.Signers[0].Signature...)
		c.Signers[0].Signature[0] ^= 1
	})
	checkRejected("unknown roster index", func(c *VoteCertificate) {
		c.Signers[len(c.Signers)-1].Index = uint16(len(roster))
	})
	checkRejected("duplicate index", func(c *VoteCertificate) {
		c.Signers[1].Index = c.Signers[0].Index
	})
	checkRejected("wrong caller expected height", func(c *VoteCertificate) {
		// Different expected height must be refused even with unchanged signed bytes.
		if err := VerifyPinnedExperimentalVoteCertificate(*c, network, 7, 11, 0, target, root, roster); err == nil {
			t.Fatal("expected height substitution accepted")
		}
		c.Height = 0
	})
}

func TestPQIndexedCertificateRejectsMalformedWireAndHugePayloads(t *testing.T) {
	cert, _, _, _, _, _ := testVoteCertificateFixture(t)
	raw, err := cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	alter := func(fn func([]byte)) []byte {
		c := append([]byte(nil), raw...)
		fn(c)
		return c
	}
	cases := map[string][]byte{
		"nil":                      nil,
		"one byte short":           raw[:len(raw)-1],
		"extra trailing byte":      append(append([]byte(nil), raw...), 0),
		"wrong wire magic":         alter(func(b []byte) { b[0] = 'X' }),
		"zero count":               alter(func(b []byte) { binary.BigEndian.PutUint16(b[124:126], 0) }),
		"max count exceeds length": alter(func(b []byte) { binary.BigEndian.PutUint16(b[124:126], uint16(MaxQuorumValidators)) }),
		"duplicate index": alter(func(b []byte) {
			copy(b[certificateHeaderSize+certificateEntrySize:certificateHeaderSize+certificateEntrySize+2], b[certificateHeaderSize:certificateHeaderSize+2])
		}),
		"reverse indices": alter(func(b []byte) {
			i, j := certificateHeaderSize, certificateHeaderSize+certificateEntrySize
			b[i], b[i+1], b[j], b[j+1] = b[j], b[j+1], b[i], b[i+1]
		}),
		"invalid roster index": alter(func(b []byte) {
			binary.BigEndian.PutUint16(b[certificateHeaderSize:certificateHeaderSize+2], uint16(MaxQuorumValidators))
		}),
		"zero height": alter(func(b []byte) { binary.BigEndian.PutUint64(b[44:52], 0) }),
		"zero root":   alter(func(b []byte) { clear(b[92:124]) }),
		"oversized":   make([]byte, MaxCertificateBytes+1),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseVoteCertificate(bad); !errors.Is(err, ErrCertificate) {
				t.Fatalf("malformed input accepted: %v", err)
			}
		})
	}
	cert.Signers[1] = cert.Signers[0]
	if _, err := cert.MarshalBinary(); !errors.Is(err, ErrCertificate) {
		t.Fatalf("noncanonical in-memory certificate serialized: %v", err)
	}
}

func FuzzV3IndexedCertificateWireCanonical(f *testing.F) {
	// Fuzzing is syntactic: a parsable envelope is not necessarily signed.
	// Cryptographic rejection is separately enforced by the hostile tests.
	f.Add([]byte("ZQC3"))
	f.Add(make([]byte, certificateHeaderSize))
	f.Fuzz(func(t *testing.T, raw []byte) {
		cert, err := ParseVoteCertificate(raw)
		if err != nil {
			return
		}
		encoded, err := cert.MarshalBinary()
		if err != nil || !bytes.Equal(raw, encoded) {
			t.Fatalf("parser accepted noncanonical certificate: %v", err)
		}
	})
}
