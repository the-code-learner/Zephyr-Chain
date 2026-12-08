package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testLabPrivateKeyFile(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "lab-validator.der")
	if err := os.WriteFile(path, der, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadLabPrivateKeyRejectsUnprotectedParentAndSymlinkPaths(t *testing.T) {
	valid := testLabPrivateKeyFile(t)
	if key, err := readLabPrivateKey(valid); err != nil || key == nil {
		t.Fatalf("private fixture refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		modify func(string) (string, error)
	}{
		{
			name: "world-readable private-key file",
			modify: func(path string) (string, error) {
				return path, os.Chmod(path, 0644)
			},
		},
		{
			name: "group-readable private-key parent",
			modify: func(path string) (string, error) {
				return path, os.Chmod(filepath.Dir(path), 0750)
			},
		},
		{
			name: "symlinked private-key file",
			modify: func(path string) (string, error) {
				other := path + ".real"
				if err := os.Rename(path, other); err != nil {
					return "", err
				}
				return path, os.Symlink(other, path)
			},
		},
		{
			name: "symlinked private-key parent",
			modify: func(path string) (string, error) {
				alias := filepath.Join(filepath.Dir(path), "dir-alias")
				if err := os.Symlink(filepath.Dir(path), alias); err != nil {
					return "", err
				}
				return filepath.Join(alias, filepath.Base(path)), nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := testLabPrivateKeyFile(t)
			candidate, err := tc.modify(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readLabPrivateKey(candidate); !errors.Is(err, errLabCommand) {
				t.Fatalf("unprotected private-key path accepted: %v", err)
			}
		})
	}
	if _, err := readLabPrivateKey("relative/lab-validator.der"); !errors.Is(err, errLabCommand) {
		t.Fatalf("relative private-key path accepted: %v", err)
	}
}
