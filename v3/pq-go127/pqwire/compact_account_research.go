package pqwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"sort"
)

// This separate research commitment does NOT replace the existing linear
// ExperimentalAccountsRoot, genesis pin, block header or execution rules.
// A wallet must independently authenticate a root of THIS exact scheme.
// In particular, a proof from a peer cannot establish its own trust anchor.
const (
	compactAccountLeafDomain  = "zephyr/v3/research/compact-account-leaf/1"
	compactAccountEmptyDomain = "zephyr/v3/research/compact-account-empty/1"
	compactAccountNodeDomain  = "zephyr/v3/research/compact-account-node/1"
	compactAccountRootDomain  = "zephyr/v3/research/compact-account-root/1"
)

// ExperimentalCompactAccountProof contains no public key: the verifier
// must receive the exact intended ML-DSA-65 key separately. Count and
// index bind the path to the canonical sorted, padded snapshot. This is
// an inclusion proof only, never evidence of account absence or freshness.
type ExperimentalCompactAccountProof struct {
	Count    uint16
	Index    uint16
	Balance  uint64
	Nonce    uint64
	Siblings [][32]byte
}

func compactAccountLeaf(network [32]byte, index uint16, account ExperimentalAccount) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactAccountLeafDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var frame [18]byte
	binary.BigEndian.PutUint16(frame[:2], index)
	binary.BigEndian.PutUint64(frame[2:10], account.Balance)
	binary.BigEndian.PutUint64(frame[10:], account.Nonce)
	h.Write(frame[:])
	h.Write(account.PublicKey)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func compactAccountEmpty(network [32]byte, index uint16) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactAccountEmptyDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var raw [2]byte
	binary.BigEndian.PutUint16(raw[:], index)
	h.Write(raw[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func compactAccountNode(left, right [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactAccountNodeDomain))
	h.Write([]byte{0})
	h.Write(left[:])
	h.Write(right[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func compactAccountRoot(network [32]byte, count uint16, treeRoot [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(compactAccountRootDomain))
	h.Write([]byte{0})
	h.Write(network[:])
	var raw [2]byte
	binary.BigEndian.PutUint16(raw[:], count)
	h.Write(raw[:])
	h.Write(treeRoot[:])
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// Reuse the current snapshot invariants (valid PQ keys, distinct accounts,
// total uint64 supply, bounded count); do not silently change economics.
// The caller owns the input during this call. No input slice is reordered.
func compactAccountTree(network [32]byte, accounts []ExperimentalAccount) ([]ExperimentalAccount, [][32]byte, error) {
	if _, err := ExperimentalAccountsRoot(network, accounts); err != nil {
		return nil, nil, err
	}
	ordered := append([]ExperimentalAccount(nil), accounts...)
	sort.Slice(ordered, func(i, j int) bool {
		return bytes.Compare(ordered[i].PublicKey, ordered[j].PublicKey) < 0
	})
	width := 1 << bits.Len(uint(len(ordered)-1))
	nodes := make([][32]byte, 2*width)
	for i := 0; i < width; i++ {
		if i < len(ordered) {
			nodes[width+i] = compactAccountLeaf(network, uint16(i), ordered[i])
		} else {
			nodes[width+i] = compactAccountEmpty(network, uint16(i))
		}
	}
	for i := width - 1; i > 0; i-- {
		nodes[i] = compactAccountNode(nodes[2*i], nodes[2*i+1])
	}
	return ordered, nodes, nil
}

// ExperimentalCompactAccountsRoot computes a NEW research-only commitment.
// It is NOT a valid substitute for an existing V3 header StateRoot.
func ExperimentalCompactAccountsRoot(network [32]byte, accounts []ExperimentalAccount) ([32]byte, error) {
	ordered, nodes, err := compactAccountTree(network, accounts)
	if err != nil {
		return [32]byte{}, err
	}
	return compactAccountRoot(network, uint16(len(ordered)), nodes[1]), nil
}

// BuildExperimentalCompactAccountProof creates an inclusion path for an
// existing account. An unknown account produces an error, NOT an absence
// proof. The result does not contain or authenticate its own expected root.
func BuildExperimentalCompactAccountProof(network [32]byte, accounts []ExperimentalAccount, key []byte) (ExperimentalCompactAccountProof, error) {
	if len(key) != PublicKeySize {
		return ExperimentalCompactAccountProof{}, ErrExperimentalExecution
	}
	ordered, nodes, err := compactAccountTree(network, accounts)
	if err != nil {
		return ExperimentalCompactAccountProof{}, err
	}
	index := sort.Search(len(ordered), func(i int) bool {
		return bytes.Compare(ordered[i].PublicKey, key) >= 0
	})
	if index == len(ordered) || !bytes.Equal(ordered[index].PublicKey, key) {
		return ExperimentalCompactAccountProof{}, ErrExperimentalExecution
	}
	proof := ExperimentalCompactAccountProof{
		Count:   uint16(len(ordered)),
		Index:   uint16(index),
		Balance: ordered[index].Balance,
		Nonce:   ordered[index].Nonce,
	}
	for pos := len(nodes)/2 + index; pos > 1; pos /= 2 {
		proof.Siblings = append(proof.Siblings, nodes[pos^1])
	}
	return proof, nil
}

// VerifyPinnedExperimentalCompactAccountProof reconstructs the distinct
// Merkle root from a single expected account key and a bounded path.
// The root must be independently authenticated under this scheme; this
// primitive does not establish consensus, freshness, globally canonical
// ordering or that the issuer actually executed the claimed snapshot.
func VerifyPinnedExperimentalCompactAccountProof(network, expectedRoot [32]byte, key []byte, proof ExperimentalCompactAccountProof) (ExperimentalVerifiedAccount, error) {
	fail := func() (ExperimentalVerifiedAccount, error) {
		return ExperimentalVerifiedAccount{}, ErrExperimentalExecution
	}
	if network == ([32]byte{}) || expectedRoot == ([32]byte{}) ||
		proof.Count == 0 || int(proof.Count) > MaxExperimentalAccounts ||
		proof.Index >= proof.Count || len(proof.Siblings) != bits.Len(uint(proof.Count-1)) {
		return fail()
	}
	account := ExperimentalAccount{PublicKey: key, Balance: proof.Balance, Nonce: proof.Nonce}
	if _, err := ExperimentalAccountsRoot(network, []ExperimentalAccount{account}); err != nil {
		return fail()
	}
	node := compactAccountLeaf(network, proof.Index, account)
	pos := int(proof.Index)
	for _, sibling := range proof.Siblings {
		if pos&1 == 0 {
			node = compactAccountNode(node, sibling)
		} else {
			node = compactAccountNode(sibling, node)
		}
		pos >>= 1
	}
	if compactAccountRoot(network, proof.Count, node) != expectedRoot {
		return fail()
	}
	return ExperimentalVerifiedAccount{Exists: true, Balance: proof.Balance, Nonce: proof.Nonce}, nil
}
