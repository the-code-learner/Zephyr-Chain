package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

// Classical Ed25519 is used exclusively inside this _test.go fixture.
// V3 non-test sourceguard forbids any classical signing imports.
func fixturePEM(t *testing.T) (string, string, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(92), Subject: pkix.Name{CommonName: peerName},
		DNSNames: []string{peerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	return base64.StdEncoding.EncodeToString(certPEM), base64.StdEncoding.EncodeToString(keyPEM), certPEM
}

func TestV3GHFlyDirectStrictHybridConfigClassicalDowngradeAndPinnedTestCertificate(t *testing.T) {
	c, k, cert := fixturePEM(t)
	sv, err := serverConfig(c, k)
	if err != nil {
		t.Fatal(err)
	}
	client, err := clientConfig(cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, conf := range []*tls.Config{sv, client} {
		if conf.MinVersion != tls.VersionTLS13 || conf.MaxVersion != tls.VersionTLS13 ||
			len(conf.CurvePreferences) != 1 || conf.CurvePreferences[0] != tls.X25519MLKEM768 ||
			len(conf.NextProtos) != 1 || conf.NextProtos[0] != peerALPN || conf.ClientSessionCache != nil {
			t.Fatal("strict GH-to-Fly public TLS configuration would permit classical downgrade or session resumption")
		}
	}
	if client.ServerName != peerName || client.InsecureSkipVerify || len(client.RootCAs.Subjects()) != 1 {
		t.Fatal("GH direct Fly TLS is not independently trust-pinned to short-lived source certificate")
	}
	if _, err := serverConfig("bogus", k); err == nil {
		t.Fatal("untrusted public cert admitted")
	}
	if _, err := serverConfig(c, "bogus"); err == nil {
		t.Fatal("untrusted signer private key admitted")
	}
	if _, err := clientConfig([]byte("arbitrary remote key")); err == nil {
		t.Fatal("untrusted root admitted")
	}
	if !validFlyAddr.MatchString("zephyr-v3-fly-1234567-abcdef12.fly.dev:443") ||
		validFlyAddr.MatchString("zephyr-v2-mixed-123456.fly.dev:443") ||
		validFlyAddr.MatchString("zephyr-v3-fly-1234567-abcdef12.fly.dev:80") ||
		validFlyAddr.MatchString("attacker.example.com:443") {
		t.Fatal("untrusted peer destination could be dialed")
	}
}

func TestV3GHFlyDirectActualSeparateTLSExporterAndOriginalMLDSASignatureExchange(t *testing.T) {
	certB64, keyB64, certPEM := fixturePEM(t)
	serverCFG, err := serverConfig(certB64, keyB64)
	if err != nil {
		t.Fatal(err)
	}
	clientCFG, err := clientConfig(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverCFG)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	original := scope{SHA: strings.Repeat("a", 40), Run: "12345", Attempt: "1"}
	if !original.ok() {
		t.Fatal("original GH source improperly rejected")
	}
	ghKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	original.PinnedGHKeyHash = sha256.Sum256(ghKey.PublicKey().Bytes())
	result := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		conn, ok := raw.(*tls.Conn)
		if !ok {
			_ = raw.Close()
			result <- fmt.Errorf("non-TLS server")
			return
		}
		result <- serveOne(conn, original)
	}()
	client, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", listener.Addr().String(), clientCFG)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	exporter, err := hybrid(client, true)
	if err != nil || exporter == ([32]byte{}) {
		t.Fatal("no real negotiated hybrid KEM/exporter", err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	v, err := pqwire.SignExperimental(ghKey, pqwire.PurposePrevote, original.network(), 0, 1, 0,
		target("prevote", original, nonce, exporter, nil))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := v.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonEncode(client, message{SHA: original.SHA, Run: original.Run, Attempt: original.Attempt, Nonce: nonce, Prevote: wire}); err != nil {
		t.Fatal(err)
	}
	var received answer
	if err := read(client, &received); err != nil {
		t.Fatal("Fly original signer did not answer over direct TLS:", err)
	}
	if received.Nonce != nonce || received.PrevoteSHA != sha256.Sum256(wire) ||
		!received.RealHybrid || !received.NoCloudflare || !received.NoMainnet {
		t.Fatal("untrusted Fly response flags/replay")
	}
	flySignature, err := pqwire.ParseBinary(received.Witness)
	if err != nil || bytes.Equal(flySignature.PublicKey, ghKey.PublicKey().Bytes()) ||
		verify(flySignature, original, pqwire.PurposeWitness, target("witness", original, nonce, exporter, wire)) != nil {
		t.Fatal("independent Fly ML-DSA FIPS204 witness not bound to GH signature and real exporter")
	}
	if err := <-result; err != nil {
		t.Fatalf("Fly original server rejected genuine GH signed public PREVOTE: %v", err)
	}
	wrongExporter := exporter
	wrongExporter[0] ^= 1
	if verify(flySignature, original, pqwire.PurposeWitness, target("witness", original, nonce, wrongExporter, wire)) == nil {
		t.Fatal("rewritten TLS exporter accepted old signed Fly witness")
	}
	wrongNonce := nonce
	wrongNonce[0] ^= 1
	if verify(flySignature, original, pqwire.PurposeWitness, target("witness", original, wrongNonce, exporter, wire)) == nil {
		t.Fatal("source-pinned random one-time nonce replay accepted")
	}
}

func jsonEncode(conn *tls.Conn, v any) error {
	return json.NewEncoder(conn).Encode(v)
}

func TestV3GHFlyDirectRejectsWrongRunTamperedOriginalVoteAndUntrustedTLS(t *testing.T) {
	c, k, cert := fixturePEM(t)
	sc, err := serverConfig(c, k)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientConfig(cert)
	if err != nil {
		t.Fatal(err)
	}
	original := scope{SHA: strings.Repeat("a", 40), Run: "23456", Attempt: "1"}
	for _, bad := range []string{"wrong-source", "tampered-signature", "wrong-purpose", "unapproved-signer-key"} {
		t.Run(bad, func(t *testing.T) {
			admitted := original
			if bad == "unapproved-signer-key" {
				// A perfectly valid FIPS 204 signature is NOT authorization:
				// the original signed-OIDC enrolled GH key must match.
				expected, err := mldsa.GenerateKey(mldsa.MLDSA65())
				if err != nil {
					t.Fatal(err)
				}
				admitted.PinnedGHKeyHash = sha256.Sum256(expected.PublicKey().Bytes())
			}
			l, err := tls.Listen("tcp", "127.0.0.1:0", sc)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				raw, err := l.Accept()
				if err != nil {
					done <- err
					return
				}
				done <- serveOne(raw.(*tls.Conn), admitted)
			}()
			cli, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", l.Addr().String(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
			exporter, err := hybrid(cli, true)
			if err != nil {
				t.Fatal(err)
			}
			key, err := mldsa.GenerateKey(mldsa.MLDSA65())
			if err != nil {
				t.Fatal(err)
			}
			var nonce [32]byte
			_, _ = rand.Read(nonce[:])
			purpose := pqwire.PurposePrevote
			if bad == "wrong-purpose" {
				purpose = pqwire.PurposePrecommit
			}
			vote, err := pqwire.SignExperimental(key, purpose, original.network(), 0, 1, 0, target("prevote", original, nonce, exporter, nil))
			if err != nil {
				t.Fatal(err)
			}
			wire, err := vote.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if bad == "tampered-signature" {
				wire[len(wire)-10] ^= 1
			}
			source := original.SHA
			if bad == "wrong-source" {
				source = strings.Repeat("b", 40)
			}
			if err := jsonEncode(cli, message{SHA: source, Run: original.Run, Attempt: original.Attempt, Nonce: nonce, Prevote: wire}); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, rejected) {
				t.Fatalf("unsafe original vote accepted: %v", err)
			}
			_ = cli.Close()
			_ = l.Close()
		})
	}
	t.Run("classical-only TLS server refused", func(t *testing.T) {
		classical := sc.Clone()
		classical.CurvePreferences = []tls.CurveID{tls.X25519}
		l, err := tls.Listen("tcp", "127.0.0.1:0", classical)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			c, e := l.Accept()
			if e == nil {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}
			close(done)
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", l.Addr().String(), cfg)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Fatal("TLS downgrade to classical-only X25519 accepted")
		}
		_ = l.Close()
		<-done
	})
	t.Run("untrusted certificate refused before any vote", func(t *testing.T) {
		_, _, other := fixturePEM(t)
		impostor, err := clientConfig(other)
		if err != nil {
			t.Fatal(err)
		}
		l, err := tls.Listen("tcp", "127.0.0.1:0", sc)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			c, e := l.Accept()
			if e == nil {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}
			close(done)
		}()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", l.Addr().String(), impostor)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Fatal("unverified/self-published Fly TLS identity silently trusted")
		}
		_ = l.Close()
		<-done
	})
}

func TestV3GHFlyDirectFailClosedPublicCommandAndRunnerSource(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-mode=probe", "-sha=" + strings.Repeat("a", 40),
		"-run=12345", "-attempt=1", "-addr=untrusted.example:443", "-cert-file=/etc/passwd"}, &stdout, &stderr); code == 0 {
		t.Fatal("arbitrary destination or certificate source authorized")
	}
	if code := run([]string{"-mode=serve", "-sha=" + strings.Repeat("a", 40),
		"-run=12345", "-attempt=1"}, &stdout, &stderr); code == 0 {
		t.Fatal("public Fly service allowed without exact ephemeral test certificate deployment")
	}
}
