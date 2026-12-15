package pqwire

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"math"
	"math/bits"
	"testing"
)

func compactAccountFixture(t testing.TB, count int) ([32]byte, []ExperimentalAccount) {
	t.Helper()
	network := sha256.Sum256([]byte("compact-account-research-fixture"))
	accounts := make([]ExperimentalAccount, count)
	for i := range accounts {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		accounts[i] = ExperimentalAccount{
			PublicKey: key.PublicKey().Bytes(),
			Balance:   uint64(i),
			Nonce:     uint64(i * 2),
		}
	}
	return network, accounts
}

func TestV3OnlyCompactAccountProofCanonicalSizes(t *testing.T) {
	network, all := compactAccountFixture(t, MaxExperimentalAccounts)
	for _, count := range []int{1, 2, 3, 5, 127, 128, 129, MaxExperimentalAccounts} {
		accounts := all[:count]
		root, err := ExperimentalCompactAccountsRoot(network, accounts)
		if err != nil {
			t.Fatal(err)
		}
		linear, err := ExperimentalAccountsRoot(network, accounts)
		if err != nil || linear == root {
			t.Fatal("new commitment aliases existing state-root scheme")
		}
		reversed := append([]ExperimentalAccount(nil), accounts...)
		for i := 0; i < len(reversed)/2; i++ {
			j := len(reversed) - 1 - i
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		other, err := ExperimentalCompactAccountsRoot(network, reversed)
		if err != nil || other != root {
			t.Fatal("noncanonical snapshot order")
		}
		for _, index := range []int{0, count / 2, count - 1} {
			a := accounts[index]
			proof, err := BuildExperimentalCompactAccountProof(network, reversed, a.PublicKey)
			if err != nil || len(proof.Siblings) != bits.Len(uint(count-1)) || int(proof.Count) != count {
				t.Fatal("noncanonical proof depth or count")
			}
			got, err := VerifyPinnedExperimentalCompactAccountProof(network, root, a.PublicKey, proof)
			if err != nil || got != (ExperimentalVerifiedAccount{Exists: true, Balance: a.Balance, Nonce: a.Nonce}) {
				t.Fatal("valid pinned proof refused")
			}
			if got, err := VerifyPinnedExperimentalCompactAccountProof(network, linear, a.PublicKey, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
				t.Fatal("linear state root accepted as compact root")
			}
		}
	}
}

func TestV3OnlyCompactAccountProofRejectsTamperAndInvalidSnapshots(t *testing.T) {
	network, accounts := compactAccountFixture(t, 5)
	key := append([]byte(nil), accounts[0].PublicKey...)
	root, err := ExperimentalCompactAccountsRoot(network, accounts)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildExperimentalCompactAccountProof(network, accounts, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*ExperimentalCompactAccountProof){
		func(p *ExperimentalCompactAccountProof) { p.Balance++ },
		func(p *ExperimentalCompactAccountProof) { p.Nonce++ },
		func(p *ExperimentalCompactAccountProof) { p.Index = (p.Index + 1) % p.Count },
		func(p *ExperimentalCompactAccountProof) { p.Index = p.Count },
		func(p *ExperimentalCompactAccountProof) { p.Count++ },
		func(p *ExperimentalCompactAccountProof) { p.Count = 0 },
		func(p *ExperimentalCompactAccountProof) { p.Count = MaxExperimentalAccounts + 1 },
		func(p *ExperimentalCompactAccountProof) { p.Siblings[0][0] ^= 1 },
		func(p *ExperimentalCompactAccountProof) { p.Siblings = p.Siblings[:len(p.Siblings)-1] },
		func(p *ExperimentalCompactAccountProof) { p.Siblings = append(p.Siblings, [32]byte{}) },
		func(p *ExperimentalCompactAccountProof) {
			p.Siblings[0], p.Siblings[1] = p.Siblings[1], p.Siblings[0]
		},
	} {
		bad := proof
		bad.Siblings = append([][32]byte(nil), proof.Siblings...)
		edit(&bad)
		if got, err := VerifyPinnedExperimentalCompactAccountProof(network, root, key, bad); err == nil || got != (ExperimentalVerifiedAccount{}) {
			t.Fatal("tampered proof returned a balance")
		}
	}
	foreign := network
	foreign[0] ^= 1
	wrongRoot := root
	wrongRoot[0] ^= 1
	for _, tc := range []struct {
		network, root [32]byte
		key           []byte
	}{
		{foreign, root, key},
		{network, wrongRoot, key},
		{network, [32]byte{}, key},
		{network, root, accounts[1].PublicKey},
		{network, root, make([]byte, 65)},
	} {
		if got, err := VerifyPinnedExperimentalCompactAccountProof(tc.network, tc.root, tc.key, proof); err == nil || got != (ExperimentalVerifiedAccount{}) {
			t.Fatal("foreign pin or key returned a balance")
		}
	}
	_, unknown := compactAccountFixture(t, 1)
	if _, err := BuildExperimentalCompactAccountProof(network, accounts, unknown[0].PublicKey); err == nil {
		t.Fatal("unknown account incorrectly produced inclusion or absence proof")
	}
	overflow := append([]ExperimentalAccount(nil), accounts...)
	overflow[0].Balance = math.MaxUint64
	for _, invalid := range [][]ExperimentalAccount{
		nil,
		append(append([]ExperimentalAccount(nil), accounts...), accounts[0]),
		overflow,
		{{PublicKey: make([]byte, 65)}},
		make([]ExperimentalAccount, MaxExperimentalAccounts+1),
	} {
		if root, err := ExperimentalCompactAccountsRoot(network, invalid); err == nil || root != ([32]byte{}) {
			t.Fatal("invalid snapshot produced a root")
		}
		if _, err := BuildExperimentalCompactAccountProof(network, invalid, key); err == nil {
			t.Fatal("invalid snapshot produced a proof")
		}
	}
	if !bytes.Equal(accounts[0].PublicKey, key) {
		t.Fatal("builder reordered input")
	}
}

func BenchmarkV3CompactAccountProofVerify256(b *testing.B) {
	network, accounts := compactAccountFixture(b, MaxExperimentalAccounts)
	key := accounts[0].PublicKey
	root, err := ExperimentalCompactAccountsRoot(network, accounts)
	if err != nil {
		b.Fatal(err)
	}
	proof, err := BuildExperimentalCompactAccountProof(network, accounts, key)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyPinnedExperimentalCompactAccountProof(network, root, key, proof); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(20+32*len(proof.Siblings)), "path-B")
}
