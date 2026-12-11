package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestV3ReadOnlyCLIZEV3RequiresIndependentRegularFilesAndCompletePinFlags(t *testing.T) {
	f := testSignedV3CLIInput(t)
	dir := t.TempDir()
	pin := filepath.Join(dir, "trusted.json")
	inventory := filepath.Join(dir, "roster.json")
	cert := filepath.Join(dir, "signed.zgc3")
	proof := filepath.Join(dir, "signed.zev3")
	for path, raw := range map[string][]byte{
		pin: f.pin, inventory: f.inventory, cert: f.proof, proof: []byte("ZEV3"),
	} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{
		"-trusted-pin", pin, "-inventory", inventory, "-certificate", cert,
	}
	reject := func(name string, args []string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := run(args, &out, &stderr); code == 0 || out.Len() != 0 {
				t.Fatalf("unsafe proof/file mode accepted: %d %q", code, out.String())
			}
		})
	}
	reject("unexpected purpose without ZEV3 proof", append(append([]string(nil), base...),
		"-equivocation-purpose", "prevote"))
	reject("unexpected round without ZEV3 proof", append(append([]string(nil), base...),
		"-equivocation-round", "0"))
	reject("incomplete ZEV3 flags", append(append([]string(nil), base...),
		"-equivocation-proof", proof))
	reject("certificate aliased as evidence", append(append([]string(nil), base...),
		"-equivocation-proof", cert, "-equivocation-purpose", "prevote",
		"-equivocation-round", "0"))
	reject("inventory aliased as evidence", append(append([]string(nil), base...),
		"-equivocation-proof", inventory, "-equivocation-purpose", "prevote",
		"-equivocation-round", "0"))
	link := filepath.Join(dir, "symlinked-evidence")
	if err := os.Symlink(proof, link); err == nil {
		reject("symlink evidence refused", append(append([]string(nil), base...),
			"-equivocation-proof", link, "-equivocation-purpose", "prevote",
			"-equivocation-round", "0"))
	}
}
