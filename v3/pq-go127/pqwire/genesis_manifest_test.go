package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"sort"
	"testing"
)

type testGenesisProof struct {
	manifest    ExperimentalGenesisManifest
	cert        ExperimentalGenesisCertificate
	pin         ExperimentalGenesisPin
	authorities []*mldsa.PrivateKey
	council     [][]byte
	validators  []Validator
	accounts    []ExperimentalAccount
	network     [32]byte
}

func testMakeGenesisFixture(t *testing.T) testGenesisProof {
	t.Helper()
	f := testGenesisProof{network: [32]byte{0x73, 0x11}}
	var err error
	f.authorities = make([]*mldsa.PrivateKey, 4)
	for i := range f.authorities {
		f.authorities[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(f.authorities, func(i, j int) bool {
		return bytes.Compare(f.authorities[i].PublicKey().Bytes(), f.authorities[j].PublicKey().Bytes()) < 0
	})
	for _, key := range f.authorities {
		f.council = append(f.council, key.PublicKey().Bytes())
	}
	for i := 0; i < 4; i++ {
		key, e := mldsa.GenerateKey(mldsa.MLDSA65())
		if e != nil {
			t.Fatal(e)
		}
		f.validators = append(f.validators, Validator{PublicKey: key.PublicKey().Bytes(), Power: 1})
	}
	for i := 0; i < 3; i++ {
		key, e := mldsa.GenerateKey(mldsa.MLDSA65())
		if e != nil {
			t.Fatal(e)
		}
		f.accounts = append(f.accounts, ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(), Balance: uint64(100 + i*10),
		})
	}
	f.manifest, err = NewExperimentalGenesisManifest(
		[32]byte{0x64, 0x83}, f.network, [32]byte{0x21, 0x51},
		[32]byte{0x94, 0x02}, f.accounts, f.validators, f.council,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := f.manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	f.pin = ExperimentalGenesisPin{
		ChainID: f.manifest.ChainID, Network: f.network,
		ManifestCommitment: digest, AuthorityCouncilRoot: f.manifest.AuthorityCouncilRoot,
		ReleaseDigest:        f.manifest.ReleaseDigest,
		ProtocolPolicyDigest: f.manifest.ProtocolPolicyDigest,
	}
	f.cert.Manifest = f.manifest
	for i := 0; i < 3; i++ {
		approval, e := SignExperimentalGenesisApproval(f.authorities[i], f.manifest, uint16(i))
		if e != nil {
			t.Fatal(e)
		}
		f.cert.Approvals = append(f.cert.Approvals, approval)
	}
	return f
}

func testCloneGenesisCert(src ExperimentalGenesisCertificate) ExperimentalGenesisCertificate {
	out := src
	out.Approvals = make([]ExperimentalGenesisApproval, len(src.Approvals))
	for i, a := range src.Approvals {
		out.Approvals[i] = ExperimentalGenesisApproval{
			Index: a.Index, Signature: append([]byte(nil), a.Signature...),
		}
	}
	return out
}

func TestV3ExperimentalThresholdGenesisThreeOfFourRealMLDSA(t *testing.T) {
	f := testMakeGenesisFixture(t)
	got, root, err := VerifyPinnedExperimentalGenesis(
		f.cert, f.pin, f.council, f.validators, f.accounts,
	)
	if err != nil {
		t.Fatalf("valid real FIPS204 3/4 signed genesis refused: %v", err)
	}
	if got.Height != 0 || got.ActiveEpoch != 0 || got.Network != f.network ||
		got.ActiveRosterRoot != f.manifest.ValidatorRoot ||
		got.BlockHash == ([32]byte{}) || root != f.manifest.AccountRoot {
		t.Fatalf("verified genesis checkpoint does not match signed/pinned manifest: %+v", got)
	}
	// The derived height-zero checkpoint is usable as a caller-held parent
	// only if the independent council and exact manifest pins are trusted.
	raw, err := f.manifest.MarshalBinary()
	if err != nil || len(raw) != ExperimentalGenesisManifestWireSize {
		t.Fatal(err)
	}
	round, err := ParseExperimentalGenesisManifest(raw)
	if err != nil || round != f.manifest {
		t.Fatalf("ZGM3 canonical mismatch: %v", err)
	}
	rawCert, err := f.cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseExperimentalGenesisCertificate(rawCert)
	if err != nil {
		t.Fatal(err)
	}
	rawAgain, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(rawCert, rawAgain) {
		t.Fatalf("ZGC3 noncanonical: %v", err)
	}
	if _, _, err := VerifyPinnedExperimentalGenesis(
		parsed, f.pin, f.council, f.validators, f.accounts,
	); err != nil {
		t.Fatalf("parsed signed authority certificate refused: %v", err)
	}
}

func TestV3GenesisPinnedAuthorityAndPolicyAdversarialRefusal(t *testing.T) {
	base := testMakeGenesisFixture(t)
	reject := func(name string, edit func(*testGenesisProof)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			f := base
			f.cert = testCloneGenesisCert(base.cert)
			f.council = append([][]byte(nil), base.council...)
			f.accounts = append([]ExperimentalAccount(nil), base.accounts...)
			f.validators = append([]Validator(nil), base.validators...)
			edit(&f)
			if _, _, err := VerifyPinnedExperimentalGenesis(
				f.cert, f.pin, f.council, f.validators, f.accounts,
			); !errors.Is(err, ErrExperimentalGenesis) {
				t.Fatalf("untrusted or undersigned genesis accepted: %v", err)
			}
		})
	}
	reject("two of four is insufficient", func(f *testGenesisProof) {
		f.cert.Approvals = f.cert.Approvals[:2]
	})
	reject("duplicate signer index", func(f *testGenesisProof) {
		f.cert.Approvals[1].Index = f.cert.Approvals[0].Index
	})
	reject("out of order signature indices", func(f *testGenesisProof) {
		f.cert.Approvals[0], f.cert.Approvals[1] = f.cert.Approvals[1], f.cert.Approvals[0]
	})
	reject("invalid authority index", func(f *testGenesisProof) {
		f.cert.Approvals[2].Index = 5
	})
	reject("genuine signature claimed at another authority index", func(f *testGenesisProof) {
		f.cert.Approvals[0].Index = 3
		SortExperimentalGenesisApprovals(f.cert.Approvals)
	})
	reject("tampered ML-DSA signature", func(f *testGenesisProof) {
		f.cert.Approvals[0].Signature[100] ^= 0x73
	})
	reject("P-256 sized classical signature", func(f *testGenesisProof) {
		f.cert.Approvals[0].Signature = make([]byte, 64)
	})
	reject("independent manifest digest pin tamper", func(f *testGenesisProof) {
		f.pin.ManifestCommitment[0] ^= 1
	})
	reject("independent council root pin tamper", func(f *testGenesisProof) {
		f.pin.AuthorityCouncilRoot[0] ^= 1
	})
	reject("independent network pin tamper", func(f *testGenesisProof) {
		f.pin.Network[0] ^= 1
	})
	reject("independent chain ID pin tamper", func(f *testGenesisProof) {
		f.pin.ChainID[0] ^= 1
	})
	reject("independent release digest pin tamper", func(f *testGenesisProof) {
		f.pin.ReleaseDigest[0] ^= 1
	})
	reject("independent protocol policy pin tamper", func(f *testGenesisProof) {
		f.pin.ProtocolPolicyDigest[0] ^= 1
	})
	reject("unsigned alternative genesis account root", func(f *testGenesisProof) {
		f.cert.Manifest.AccountRoot[0] ^= 1
	})
	reject("unsigned alternative roster", func(f *testGenesisProof) {
		f.cert.Manifest.ValidatorRoot[0] ^= 1
	})
	reject("validly signed but unpinned alternative source release", func(f *testGenesisProof) {
		f.cert.Manifest.ReleaseDigest[0] ^= 1
		for i := range f.cert.Approvals {
			a, err := SignExperimentalGenesisApproval(f.authorities[i], f.cert.Manifest, uint16(i))
			if err != nil {
				t.Fatal(err)
			}
			f.cert.Approvals[i] = a
		}
	})
	reject("changed committed initial balance", func(f *testGenesisProof) {
		f.accounts[0].Balance++
	})
	reject("changed initial validator power", func(f *testGenesisProof) {
		f.validators[0].Power++
	})
	reject("duplicate authority member", func(f *testGenesisProof) {
		f.council[1] = f.council[0]
	})
	reject("reversed authority roster", func(f *testGenesisProof) {
		f.council[0], f.council[3] = f.council[3], f.council[0]
	})
	reject("P-256 public council key", func(f *testGenesisProof) {
		f.council[0] = make([]byte, 65)
	})
	reject("surplus 17-person council", func(f *testGenesisProof) {
		f.council = append(f.council, make([][]byte, 13)...)
	})
	reject("oversized account allocation", func(f *testGenesisProof) {
		f.accounts = make([]ExperimentalAccount, MaxExperimentalAccounts+1)
	})
	reject("outsized old committee", func(f *testGenesisProof) {
		f.validators = make([]Validator, MaxQuorumValidators+1)
	})
}

func TestV3GenesisSeparateAuthorityFromWalletAndValidator(t *testing.T) {
	f := testMakeGenesisFixture(t)
	for _, tc := range []struct {
		name    string
		replace []byte
	}{
		{name: "genesis validator reused as authority", replace: f.validators[0].PublicKey},
		{name: "genesis account reused as authority", replace: f.accounts[0].PublicKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := append([][]byte(nil), f.council...)
			keys[0] = tc.replace
			sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
			m, err := NewExperimentalGenesisManifest(
				f.manifest.ChainID, f.network, f.manifest.ReleaseDigest,
				f.manifest.ProtocolPolicyDigest, f.accounts, f.validators, keys,
			)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := m.Commitment()
			if err != nil {
				t.Fatal(err)
			}
			pin := f.pin
			pin.AuthorityCouncilRoot, pin.ManifestCommitment = m.AuthorityCouncilRoot, digest
			// A fully correct pin and candidate manifest STILL must refuse
			// key role collision (no authorizations are performed yet).
			cert := ExperimentalGenesisCertificate{Manifest: m, Approvals: f.cert.Approvals}
			if _, _, err := VerifyPinnedExperimentalGenesis(
				cert, pin, keys, f.validators, f.accounts,
			); !errors.Is(err, ErrExperimentalGenesis) {
				t.Fatalf("validator/account signing key reused as independent authority: %v", err)
			}
		})
	}
}

func TestV3GenesisWireMalformedAndClassicalDowngrade(t *testing.T) {
	f := testMakeGenesisFixture(t)
	raw, err := f.cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reject := func(name string, raw []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, err := ParseExperimentalGenesisCertificate(raw); !errors.Is(err, ErrExperimentalGenesis) {
				t.Fatalf("accepted malformed or classical ZGC3: %v", err)
			}
		})
	}
	reject("truncated", raw[:len(raw)-1])
	reject("trailing bytes", append(append([]byte(nil), raw...), 0))
	wrong := append([]byte(nil), raw...)
	wrong[0] ^= 1
	reject("wrong magic", wrong)
	wrongSuite := append([]byte(nil), raw...)
	wrongSuite[4+4] = 2
	reject("unsupported ML-DSA suite downgrade", wrongSuite)
	wrongCount := append([]byte(nil), raw...)
	wrongCount[experimentalGenesisCertificateHeaderSize-1] = 0xff
	reject("inflated unsigned approval count", wrongCount)
	wrongIndex := append([]byte(nil), raw...)
	offset := experimentalGenesisCertificateHeaderSize
	wrongIndex[offset], wrongIndex[offset+1] = 0xff, 0xff
	reject("out-of-roster signer index", wrongIndex)
	dup := append([]byte(nil), raw...)
	indexSecond := experimentalGenesisCertificateHeaderSize + 2 + SignatureSize
	dup[indexSecond], dup[indexSecond+1] = 0, 0
	reject("duplicated authority index", dup)
	unknownManifest := append([]byte(nil), raw[4:4+ExperimentalGenesisManifestWireSize]...)
	unknownManifest[4] = 0
	if _, err := ParseExperimentalGenesisManifest(unknownManifest); !errors.Is(err, ErrExperimentalGenesis) {
		t.Fatal("unknown manifest suite accepted")
	}
}

func FuzzV3GenesisCouncilCanonicalWire(f *testing.F) {
	f.Add([]byte("ZGC3"))
	f.Add([]byte("ZGM3"))
	f.Add(make([]byte, experimentalGenesisCertificateHeaderSize))
	// The parser fuzz corpus includes a correctly shaped proof; all
	// signature/pin checks happen separately during verification.
	council := make([]*mldsa.PrivateKey, 4)
	for i := range council {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			f.Fatal(err)
		}
		council[i] = key
	}
	sort.Slice(council, func(i, j int) bool {
		return bytes.Compare(council[i].PublicKey().Bytes(), council[j].PublicKey().Bytes()) < 0
	})
	keys := make([][]byte, 4)
	for i := range council {
		keys[i] = council[i].PublicKey().Bytes()
	}
	root, err := ExperimentalGenesisCouncilRoot([32]byte{1}, keys)
	if err != nil {
		f.Fatal(err)
	}
	m := ExperimentalGenesisManifest{
		ChainID: [32]byte{2}, Network: [32]byte{1},
		AccountRoot: [32]byte{3}, ValidatorRoot: [32]byte{4},
		AuthorityCouncilRoot: root, ReleaseDigest: [32]byte{5},
		ProtocolPolicyDigest: [32]byte{6},
	}
	cert := ExperimentalGenesisCertificate{Manifest: m}
	for i := 0; i < 3; i++ {
		a, err := SignExperimentalGenesisApproval(council[i], m, uint16(i))
		if err != nil {
			f.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, a)
	}
	raw, err := cert.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		cert, err := ParseExperimentalGenesisCertificate(raw)
		if err != nil {
			if !errors.Is(err, ErrExperimentalGenesis) {
				t.Fatalf("unexpected ZGC3 parse error: %v", err)
			}
			return
		}
		again, err := cert.MarshalBinary()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("non-canonical ZGC3 accepted: %v", err)
		}
		second, err := ParseExperimentalGenesisCertificate(again)
		if err != nil || len(second.Approvals) != len(cert.Approvals) ||
			second.Manifest != cert.Manifest {
			t.Fatalf("ZGC3 round-trip changed signed commitment: %v", err)
		}
	})
}
