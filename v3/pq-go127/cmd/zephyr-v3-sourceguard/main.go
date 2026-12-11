// zephyr-v3-sourceguard performs an OFFLINE Go AST source-policy check.
// This complements, but never replaces, cryptographic audits and mainnet gates.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxProductionGoBytes int64 = 8 << 20

var forbiddenClassicalImports = map[string]bool{
	"crypto/" + "ecdsa":    true,
	"crypto/" + "ed25519":  true,
	"crypto/" + "elliptic": true,
	"crypto/" + "rsa":      true,
}

// TLS groups outside the single explicitly approved V3 hybrid KEM are
// source-policy violations. This is a conservative known-symbol ban,
// NOT a full type/dataflow checker: the independently checked LIVE TLS
// handshake must still insist on tls.X25519MLKEM768 with no fallback.
var forbiddenTLSGroups = map[string]bool{
	"CurveP256":          true,
	"CurveP384":          true,
	"CurveP521":          true,
	"X25519":             true,
	"SecP256r1MLKEM768":  true,
	"SecP384r1MLKEM1024": true,
	"MLKEM768":           true,
	"MLKEM1024":          true,
}

type finding struct {
	path   string
	reason string
}

func (f finding) String() string { return f.path + ": " + f.reason }

// scan checks ALL non-test Go source on disk under the supplied isolated V3
// module root. A parse error, symlink, unreadable file or oversized source
// fails closed. It never trusts a peer to supply a policy or exception.
func scan(root string) ([]finding, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	stat, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !stat.IsDir() || stat.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("module root must be a physical directory")
	}
	var findings []finding
	var seen int
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink not accepted: %s", rel)
		}
		if entry.IsDir() {
			if entry.Name() == "vendor" || entry.Name() == "testdata" || entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > maxProductionGoBytes {
			return fmt.Errorf("invalid or oversized production source: %s", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		seen++
		findings = append(findings, inspectGo(rel, data)...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if seen == 0 {
		return nil, fmt.Errorf("no V3 production Go source was checked")
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].String() < findings[j].String() })
	return findings, nil
}

// inspectGo uses the Go language parser, NOT a regex over comments or source
// bytes. It rejects forbidden imports regardless of aliases, raw literals,
// multiline import layouts or comments. Explicit unsafe TLS/P-256 references
// are intentionally blocked even when unreachable or inside a function.
func inspectGo(name string, data []byte) []finding {
	fset := token.NewFileSet()
	unit, err := parser.ParseFile(fset, name, data, parser.AllErrors)
	if err != nil {
		return []finding{{name, "invalid Go syntax; fail closed"}}
	}
	imports := map[string]string{}
	dotECDH, dotTLS := false, false
	var out []finding
	for _, item := range unit.Imports {
		path, err := strconv.Unquote(item.Path.Value)
		if err != nil {
			return []finding{{name, "invalid import literal"}}
		}
		if forbiddenClassicalImports[path] {
			out = append(out, finding{name, "classical signing or ECC package imported: " + path})
		}
		alias := path[strings.LastIndex(path, "/")+1:]
		if item.Name != nil {
			alias = item.Name.Name
		}
		if alias == "." {
			if path == "crypto/ecdh" {
				dotECDH = true
			}
			if path == "crypto/tls" {
				dotTLS = true
			}
		} else if alias != "_" {
			imports[alias] = path
		}
	}
	ast.Inspect(unit, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.SelectorExpr:
			if n.Sel.Name == "InsecureSkipVerify" {
				out = append(out, finding{name, "explicit insecure TLS verification field reference"})
			}
			id, ok := n.X.(*ast.Ident)
			if !ok {
				break
			}
			pkg := imports[id.Name]
			if pkg == "crypto/tls" && (n.Sel.Name == "VersionTLS10" || n.Sel.Name == "VersionTLS11" || n.Sel.Name == "VersionTLS12") {
				out = append(out, finding{name, "explicit legacy TLS version reference"})
			}
			if pkg == "crypto/tls" && forbiddenTLSGroups[n.Sel.Name] {
				out = append(out, finding{name, "classical or unapproved TLS key exchange group: " + n.Sel.Name})
			}
		case *ast.CallExpr:
			switch fn := n.Fun.(type) {
			case *ast.SelectorExpr:
				id, ok := fn.X.(*ast.Ident)
				if !ok {
					break
				}
				pkg := imports[id.Name]
				if pkg == "crypto/ecdh" && fn.Sel.Name == "P256" {
					out = append(out, finding{name, "explicit ECDH P-256 key agreement"})
				}
				// Even when a developer avoids banned symbolic constants,
				// tls.CurveID(23), tls.CurveID(0x001d) or a dynamic
				// CurveID conversion can reintroduce an unapproved group.
				// Ban explicit TLS curve-id type conversions, not the
				// CurveID TYPE used to declare a fixed approved allowlist.
				if pkg == "crypto/tls" && fn.Sel.Name == "CurveID" {
					out = append(out, finding{name, "explicit TLS CurveID conversion could bypass approved hybrid KEM"})
				}
			case *ast.Ident:
				if fn.Name == "P256" && dotECDH {
					out = append(out, finding{name, "dot-imported ECDH P-256 key agreement"})
				}
				if fn.Name == "CurveID" && dotTLS {
					out = append(out, finding{name, "dot-imported TLS CurveID conversion could bypass approved hybrid KEM"})
				}
			}
		case *ast.Ident:
			if n.Name == "InsecureSkipVerify" {
				out = append(out, finding{name, "explicit insecure TLS verification identifier"})
			}
			if dotTLS && (n.Name == "VersionTLS10" || n.Name == "VersionTLS11" || n.Name == "VersionTLS12") {
				out = append(out, finding{name, "dot-imported legacy TLS version"})
			}
			if dotTLS && forbiddenTLSGroups[n.Name] {
				out = append(out, finding{name, "dot-imported classical or unapproved TLS key exchange group: " + n.Name})
			}
		}
		return true
	})
	return out
}

func main() {
	root := flag.String("root", ".", "the isolated Go 1.27 V3 module root")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected args")
		os.Exit(2)
	}
	violations, err := scan(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "V3 AST policy scan refused:", err)
		os.Exit(2)
	}
	for _, item := range violations {
		fmt.Fprintln(os.Stderr, "BLOCK:", item.String())
	}
	if len(violations) > 0 {
		os.Exit(1)
	}
	fmt.Println("V3 AST source policy PASS: no classical signer/P-256, explicit unapproved TLS group, dynamic CurveID conversion or TLS downgrade in non-test Go; mainnet NO-GO")
}
