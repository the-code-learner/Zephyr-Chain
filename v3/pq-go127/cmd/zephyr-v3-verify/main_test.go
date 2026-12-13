package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

type testCLIInput struct {
	pin         []byte
	inventory   []byte
	proof       []byte
	cert        pqwire.ExperimentalGenesisCertificate
	council     []*mldsa.PrivateKey
	validators  []*mldsa.PrivateKey
	accountKeys []*mldsa.PrivateKey
	roster      []pqwire.Validator
	ledger      []pqwire.ExperimentalAccount
	network     [32]byte
}

func testSignedV3CLIInput(t *testing.T) testCLIInput {
	t.Helper()
	var keys [4]*mldsa.PrivateKey
	for i := range keys {
		var err error
		keys[i], err = mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(keys[:], func(i, j int) bool {
		return bytes.Compare(keys[i].PublicKey().Bytes(), keys[j].PublicKey().Bytes()) < 0
	})
	network := [32]byte{0x19, 0x37}
	chainID := [32]byte{0x54, 0x11}
	release := [32]byte{0x71}
	policy := [32]byte{0x94}
	council := make([][]byte, 4)
	authorityList := make([]string, 4)
	for i, k := range keys {
		council[i] = k.PublicKey().Bytes()
		authorityList[i] = base64.StdEncoding.EncodeToString(council[i])
	}
	roster := make([]pqwire.Validator, 4)
	validatorKeys := make([]*mldsa.PrivateKey, 4)
	validatorList := make([]validatorDocument, 4)
	for i := range roster {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		validatorKeys[i] = key
		pk := key.PublicKey().Bytes()
		roster[i] = pqwire.Validator{PublicKey: pk, Power: uint64(i + 1)}
		validatorList[i] = validatorDocument{
			PublicKey: base64.StdEncoding.EncodeToString(pk),
			Power:     uint64(i + 1),
		}
	}
	accounts := make([]pqwire.ExperimentalAccount, 3)
	accountKeys := make([]*mldsa.PrivateKey, 3)
	accountList := make([]accountDocument, 3)
	for i := range accounts {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		pk := key.PublicKey().Bytes()
		accountKeys[i] = key
		accounts[i] = pqwire.ExperimentalAccount{
			PublicKey: pk, Balance: uint64(100 + i*9),
		}
		accountList[i] = accountDocument{
			PublicKey: base64.StdEncoding.EncodeToString(pk),
			Balance:   uint64(100 + i*9),
		}
	}
	manifest, err := pqwire.NewExperimentalGenesisManifest(
		chainID, network, release, policy, accounts, roster, council,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := manifest.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	cert := pqwire.ExperimentalGenesisCertificate{Manifest: manifest}
	for i := 0; i < 3; i++ {
		a, err := pqwire.SignExperimentalGenesisApproval(keys[i], manifest, uint16(i))
		if err != nil {
			t.Fatal(err)
		}
		cert.Approvals = append(cert.Approvals, a)
	}
	proofRaw, err := cert.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pin := pinDocument{
		ChainID:              hex.EncodeToString(chainID[:]),
		Network:              hex.EncodeToString(network[:]),
		ManifestCommitment:   hex.EncodeToString(digest[:]),
		AuthorityCouncilRoot: hex.EncodeToString(manifest.AuthorityCouncilRoot[:]),
		ReleaseDigest:        hex.EncodeToString(release[:]),
		ProtocolPolicyDigest: hex.EncodeToString(policy[:]),
	}
	pinRaw, err := json.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	inventoryRaw, err := json.Marshal(inventoryDocument{
		Authorities: authorityList,
		Validators:  validatorList,
		Accounts:    accountList,
	})
	if err != nil {
		t.Fatal(err)
	}
	return testCLIInput{
		pin: pinRaw, inventory: inventoryRaw, proof: proofRaw,
		cert: cert, council: keys[:], validators: validatorKeys,
		accountKeys: accountKeys, roster: roster, ledger: accounts, network: network,
	}
}

func testRunV3CLI(t *testing.T, pin, inventory, proof []byte) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	pinPath := filepath.Join(dir, "operator-trusted-pin.json")
	inventoryPath := filepath.Join(dir, "untrusted-genesis-state.json")
	proofPath := filepath.Join(dir, "untrusted-genesis.zgc3")
	for path, content := range map[string][]byte{
		pinPath: pin, inventoryPath: inventory, proofPath: proof,
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	result := run([]string{
		"-trusted-pin", pinPath, "-inventory", inventoryPath,
		"-certificate", proofPath,
	}, &stdout, &stderr)
	return result, stdout.String(), stderr.String()
}

func TestV3ReadOnlyCLIAuthenticatesRealMLDSAGenesisWithoutActivatingMainnet(t *testing.T) {
	f := testSignedV3CLIInput(t)
	code, stdout, stderr := testRunV3CLI(t, f.pin, f.inventory, f.proof)
	if code != 0 {
		t.Fatalf("genuine real FIPS204 3/4 council genesis refused: %s", stderr)
	}
	var report successDocument
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatal(err)
	}
	if report.GenesisHeight != 0 || report.MainnetAuthorized ||
		report.Protocol != "zephyr/v3/ML-DSA-65/experimental/verify-only" ||
		len(report.ChainID) != 64 || len(report.Network) != 64 ||
		len(report.GenesisBlockHash) != 64 ||
		len(report.ValidatorRoot) != 64 || len(report.AccountRoot) != 64 {
		t.Fatalf("unsupported activation or invalid offline proof report: %+v", report)
	}
	if strings.Contains(stdout, "private_key") {
		t.Fatal("verifier revealed key material")
	}
}

func TestV3ReadOnlyCLIFailClosedOnAuthorityForgeryAndV2Downgrade(t *testing.T) {
	f := testSignedV3CLIInput(t)
	reject := func(name string, pin, inventory, proof []byte) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			code, stdout, _ := testRunV3CLI(t, pin, inventory, proof)
			if code == 0 || stdout != "" {
				t.Fatalf("untrusted proof accepted or emitted verified output: code=%d output=%q", code, stdout)
			}
		})
	}
	pinChanged := func(edit func(*pinDocument)) []byte {
		t.Helper()
		var p pinDocument
		if err := json.Unmarshal(f.pin, &p); err != nil {
			t.Fatal(err)
		}
		edit(&p)
		out, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	inventoryChanged := func(edit func(*inventoryDocument)) []byte {
		t.Helper()
		var i inventoryDocument
		if err := json.Unmarshal(f.inventory, &i); err != nil {
			t.Fatal(err)
		}
		edit(&i)
		out, err := json.Marshal(i)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	reject("trusted chain ID tamper", pinChanged(func(p *pinDocument) {
		p.ChainID = strings.Repeat("0", 64)
	}), f.inventory, f.proof)
	reject("valid past cert but unexpected independent release digest", pinChanged(func(p *pinDocument) {
		p.ReleaseDigest = strings.Repeat("1", 64)
	}), f.inventory, f.proof)
	reject("correct signed manifest but wrong council pin", pinChanged(func(p *pinDocument) {
		p.AuthorityCouncilRoot = strings.Repeat("1", 64)
	}), f.inventory, f.proof)
	reject("trusted pin uppercase noncanonical hex", pinChanged(func(p *pinDocument) {
		p.Network = strings.Repeat("AA", 32)
	}), f.inventory, f.proof)
	reject("genesis initial account amount changed", f.pin,
		inventoryChanged(func(i *inventoryDocument) { i.Accounts[0].Balance++ }), f.proof)
	reject("genesis validator power changed", f.pin,
		inventoryChanged(func(i *inventoryDocument) { i.Validators[0].Power++ }), f.proof)
	reject("genesis council duplicate key", f.pin,
		inventoryChanged(func(i *inventoryDocument) { i.Authorities[1] = i.Authorities[0] }), f.proof)
	reject("classical P-256 sized validator", f.pin,
		inventoryChanged(func(i *inventoryDocument) {
			i.Validators[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 65))
		}), f.proof)
	reject("forged signature", f.pin, f.inventory, func() []byte {
		p := append([]byte(nil), f.proof...)
		p[len(p)-6] ^= 0x23
		return p
	}())
	reject("V2 generic ZQC3 cannot be parsed as signed V3 genesis", f.pin, f.inventory, []byte("ZQC3"))
	reject("underquorum 2/4 real council signatures", f.pin, f.inventory, func() []byte {
		cert := f.cert
		cert.Approvals = cert.Approvals[:2]
		raw, err := cert.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}())
	reject("unrecognized inventory field no V2 import", f.pin,
		append(append([]byte(nil), f.inventory[:len(f.inventory)-1]...),
			[]byte(`,"v2_state_import":true}`)...), f.proof)
	reject("duplicate top-level inventory field", f.pin,
		[]byte(strings.Replace(string(f.inventory), `"accounts":`, `"accounts":[],"accounts":`, 1)),
		f.proof)
	reject("duplicate nested account balance", f.pin,
		[]byte(strings.Replace(string(f.inventory), `"balance":`, `"balance":1000,"balance":`, 1)),
		f.proof)
	reject("trailing peer controlled JSON", f.pin,
		append(append([]byte(nil), f.inventory...), []byte(`{"accounts":[]}`)...), f.proof)
	reject("truncated ZGC3", f.pin, f.inventory, f.proof[:len(f.proof)-1])
	reject("extra ZGC3 bytes", f.pin, f.inventory,
		append(append([]byte(nil), f.proof...), 0))
	reject("oversized pin", bytes.Repeat([]byte("X"), maxTrustedPinBytes+1), f.inventory, f.proof)
	reject("missing council", f.pin,
		inventoryChanged(func(i *inventoryDocument) { i.Authorities = nil }), f.proof)
}

func TestV3ReadOnlyCLIRejectsAliasedOrWritableTrustedPinAndActivationFlags(t *testing.T) {
	f := testSignedV3CLIInput(t)
	dir := t.TempDir()
	trusted := filepath.Join(dir, "pin.json")
	inventory := filepath.Join(dir, "inventory.json")
	proof := filepath.Join(dir, "genesis.zgc3")
	for p, raw := range map[string][]byte{
		trusted: f.pin, inventory: f.inventory, proof: f.proof,
	} {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runCase := func(args []string) int {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code == 0 || stdout.Len() != 0 {
			t.Fatalf("unsafe V3-only CLI mode accepted: %s", stdout.String())
		}
		return code
	}
	arguments := []string{"-trusted-pin", trusted, "-inventory", inventory, "-certificate", proof}
	runCase(append(append([]string(nil), arguments...), "-activate-mainnet"))
	runCase([]string{"-trusted-pin", inventory, "-inventory", inventory, "-certificate", proof})
	if err := os.Chmod(trusted, 0o666); err != nil {
		t.Fatal(err)
	}
	runCase(arguments)
	if err := os.Chmod(trusted, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(dir, "linked-pin.json")
	if err := os.Symlink(trusted, symlink); err == nil {
		runCase([]string{"-trusted-pin", symlink, "-inventory", inventory, "-certificate", proof})
	}
}
