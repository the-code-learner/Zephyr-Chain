package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Public research export. The derived digest is NOT independently
// authenticated merely by printing it alongside the compact proof.
type compactAccountDocument struct {
	Protocol                      string   `json:"protocol"`
	DescriptorCommitment          string   `json:"descriptor_commitment_hex"`
	CompactRoot                   string   `json:"compact_root_hex"`
	LinearRoot                    string   `json:"existing_linear_root_hex"`
	Network                       string   `json:"network_hex"`
	ChainID                       string   `json:"chain_id_hex"`
	ManifestCommitment            string   `json:"manifest_commitment_hex"`
	AuthorityCouncilRoot          string   `json:"authority_council_root_hex"`
	ReleaseDigest                 string   `json:"release_digest_hex"`
	ProtocolPolicyDigest          string   `json:"protocol_policy_digest_hex"`
	TipBlockHash                  string   `json:"tip_block_hash_hex"`
	TipHeight                     string   `json:"tip_height"`
	TipActiveEpoch                string   `json:"tip_active_epoch"`
	TipRosterRoot                 string   `json:"tip_active_roster_root_hex"`
	AccountKeySHA256              string   `json:"account_key_sha256"`
	Count                         uint16   `json:"account_count"`
	Index                         uint16   `json:"account_index"`
	Balance                       string   `json:"balance_atomic_units"`
	Nonce                         string   `json:"nonce"`
	Siblings                      []string `json:"siblings_hex"`
	FullHistoryVerified           bool     `json:"full_history_verified"`
	CompactRootInSignedHeader     bool     `json:"compact_root_in_signed_header"`
	IndependentCompactPinVerified bool     `json:"independent_compact_pin_verified"`
	MainnetAuthorized             bool     `json:"mainnet_authorized"`
}

func compactAccountReport(d pqwire.ExperimentalCompactCheckpoint, p pqwire.ExperimentalCompactAccountProof, key []byte) (*compactAccountDocument, error) {
	digest, err := d.Commitment()
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(key)
	siblings := make([]string, len(p.Siblings))
	for i, node := range p.Siblings {
		siblings[i] = hex.EncodeToString(node[:])
	}
	return &compactAccountDocument{
		Protocol:             "zephyr/v3/research/derived-compact-checkpoint/1",
		DescriptorCommitment: hex.EncodeToString(digest[:]),
		CompactRoot:          hex.EncodeToString(d.CompactRoot[:]),
		LinearRoot:           hex.EncodeToString(d.LinearStateRoot[:]),
		Network:              hex.EncodeToString(d.GenesisPin.Network[:]),
		ChainID:              hex.EncodeToString(d.GenesisPin.ChainID[:]),
		ManifestCommitment:   hex.EncodeToString(d.GenesisPin.ManifestCommitment[:]),
		AuthorityCouncilRoot: hex.EncodeToString(d.GenesisPin.AuthorityCouncilRoot[:]),
		ReleaseDigest:        hex.EncodeToString(d.GenesisPin.ReleaseDigest[:]),
		ProtocolPolicyDigest: hex.EncodeToString(d.GenesisPin.ProtocolPolicyDigest[:]),
		TipBlockHash:         hex.EncodeToString(d.Tip.BlockHash[:]),
		TipHeight:            strconv.FormatUint(d.Tip.Height, 10),
		TipActiveEpoch:       strconv.FormatUint(d.Tip.ActiveEpoch, 10),
		TipRosterRoot:        hex.EncodeToString(d.Tip.ActiveRosterRoot[:]),
		AccountKeySHA256:     hex.EncodeToString(hash[:]),
		Count:                p.Count,
		Index:                p.Index,
		Balance:              strconv.FormatUint(p.Balance, 10),
		Nonce:                strconv.FormatUint(p.Nonce, 10),
		Siblings:             siblings,
		FullHistoryVerified:  true,
	}, nil
}
