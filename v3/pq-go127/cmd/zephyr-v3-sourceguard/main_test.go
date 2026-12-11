package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name, src string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, name), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func checkCase(t *testing.T, src string, want string) {
	t.Helper()
	got, err := scan(fixture(t, "test.go", src))
	if err != nil {
		t.Fatal(err)
	}
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("safe source rejected: %v", got)
		}
	} else {
		seen := false
		for _, x := range got {
			if strings.Contains(x.reason, want) {
				seen = true
			}
		}
		if !seen {
			t.Fatalf("wanted %q, got %v", want, got)
		}
	}
}

func TestV3ASTRejectsAllClassicalImportsWithAliasesAndComments(t *testing.T) {
	cases := []string{
		"package pqwire\nimport \"crypto/ecdsa\"\n",
		"package pqwire\nimport ( aliased /*comment*/ `crypto/ed25519` )\n",
		"package pqwire\nimport _ \"crypto/elliptic\"\n",
		"package pqwire\nimport . \"crypto/rsa\"\n",
		"package pqwire\nimport (\n // unrelated comment\n secret /* comment */ \"crypto/ecdsa\"\n)\n",
	}
	for _, src := range cases {
		checkCase(t, src, "classical signing")
	}
}

func TestV3ASTRejectsP256AliasDotAndLegacyTLS(t *testing.T) {
	cases := []struct{ src, want string }{
		{"package x\nimport e \"crypto/ecdh\"\nfunc f(){_=e.P256()}\n", "P-256"},
		{"package x\nimport . \"crypto/ecdh\"\nfunc f(){_=P256()}\n", "P-256"},
		{"package x\nimport t \"crypto/tls\"\nvar _=t.VersionTLS12\n", "legacy TLS"},
		{"package x\nimport . \"crypto/tls\"\nvar _=VersionTLS11\n", "legacy TLS"},
		{"package x\nfunc f(){ c:=struct{InsecureSkipVerify bool}{InsecureSkipVerify:true};_=c }\n", "insecure TLS"},
		{"package x\nfunc f(){a.InsecureSkipVerify = true}\n", "insecure TLS"},
	}
	for _, tt := range cases {
		checkCase(t, tt.src, tt.want)
	}
}

func TestV3ASTAllowsMLDSAAndX25519AndSafeTLS(t *testing.T) {
	checkCase(t, "package x\nimport ( \"crypto/mldsa\"; e \"crypto/ecdh\"; t \"crypto/tls\" )\nfunc f(){_=mldsa.MLDSA65();_=e.X25519();_=t.VersionTLS13}\n", "")
	checkCase(t, "package x\n// import \"crypto/ecdsa\" and InsecureSkipVerify:true are COMMENTS\nconst example = `ecdsa.Sign and ecdh.P256()`\n", "")
}

func TestV3ASTRejectsClassicalOrUnapprovedTLSGroups(t *testing.T) {
	cases := []string{
		"package x\nimport t \"crypto/tls\"\nvar _=t.CurveP256\n",
		"package x\nimport (\n hybrid /* comment */ `crypto/tls`\n)\nvar _=hybrid.SecP256r1MLKEM768\n",
		"package x\nimport . \"crypto/tls\"\nvar _=CurveP384\n",
		"package x\nimport t \"crypto/tls\"\nvar _=t.X25519\n",
		"package x\nimport t \"crypto/tls\"\nvar _=t.MLKEM768\n",
		"package x\nimport t \"crypto/tls\"\nvar _=t.SecP384r1MLKEM1024\n",
	}
	for _, src := range cases {
		checkCase(t, src, "unapproved TLS key exchange group")
	}
	checkCase(t, "package x\nimport t \"crypto/tls\"\nvar _=t.X25519MLKEM768\n", "")
	checkCase(t, "package x\n// t.CurveP256 and t.SecP256r1MLKEM768 appear in a COMMENT\nconst example=`tls.X25519`\n", "")
}

// An explicit numeric or dynamic conversion to the tls.CurveID type
// can bypass a simple blacklist of the symbolic TLS group constants.
// The AST policy refuses the CONVERSION itself, not the type in a
// fixed source allowlist (e.g. []tls.CurveID{tls.X25519MLKEM768}).
func TestV3ASTRejectsTLSCurveIDNumericAndDynamicConversion(t *testing.T) {
	cases := []string{
		"package x\nimport t \"crypto/tls\"\nvar _=t.CurveID(23)\n",
		"package x\nimport hybrid `crypto/tls`\nconst c=hybrid.CurveID(0x001d)\n",
		"package x\nimport . \"crypto/tls\"\nvar _=CurveID(23)\n",
		"package x\nimport t \"crypto/tls\"\nfunc f(group uint16){_=t.CurveID(group)}\n",
	}
	for _, src := range cases {
		checkCase(t, src, "TLS CurveID conversion")
	}
	checkCase(t, "package x\nimport t \"crypto/tls\"\nvar approved=[]t.CurveID{t.X25519MLKEM768}\n", "")
	checkCase(t, "package x\n// t.CurveID(23) is just a COMMENT\nconst example=`tls.CurveID(0x001d)`\n", "")
}

func TestV3ASTInvalidGoAndMissingSourceFailClosed(t *testing.T) {
	checkCase(t, "package x\nfunc (\n", "invalid Go syntax")
	_, err := scan(t.TempDir())
	if err == nil {
		t.Fatal("empty V3 source permitted")
	}
}

func TestV3ASTSymlinkRefusedEvenIfSourceLooksSafe(t *testing.T) {
	root := fixture(t, "safe.go", "package x\n")
	if err := os.Symlink(filepath.Join(root, "safe.go"), filepath.Join(root, "other.go")); err != nil {
		t.Skip(err)
	}
	if _, err := scan(root); err == nil {
		t.Fatal("source symlink was followed or ignored")
	}
}

func TestV3ASTNonTestSourcePolicyAndTestFixturesIsolation(t *testing.T) {
	root := fixture(t, "safe.go", "package x\n")
	if err := os.WriteFile(filepath.Join(root, "unsafe_test.go"), []byte("package x\nimport \"crypto/ecdsa\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := scan(root)
	if err != nil || len(f) != 0 {
		t.Fatalf("test-only negative example blocked production: %v %v", f, err)
	}
}
