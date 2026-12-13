package main

// SOURCE-ONLY real TLS 1.3/X25519MLKEM768 channel exercise for a pinned
// 3/4 ML-DSA PREVOTE QC. Both OS processes are simulated in one GitHub
// runner; this is NOT a live four-validator WAN, PRECOMMIT or finality.
import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

type wanPolkaPacket struct {
	QC      []byte
	Receipt []byte
}

type wanNonce struct {
	Challenge [32]byte
}

type wanPolkaFixture struct {
	pin    pqwire.ExperimentalWANFourSignerPin
	keys   []*mldsa.PrivateKey
	qcWire []byte
}

func makeLocalWANPolkaFixture(t *testing.T) wanPolkaFixture {
	t.Helper()
	var f wanPolkaFixture
	f.pin.Network = sha256.Sum256([]byte("zephyr-v3-actual-hybrid-tls-polka-source-only"))
	f.pin.Epoch = 4
	f.pin.Height = 6
	f.pin.Round = 1
	f.pin.Target = sha256.Sum256([]byte("independently-pinned-fixture-executed-target"))
	for i := 0; i < pqwire.ExperimentalWANFourSignerCount; i++ {
		private, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, private)
		f.pin.Roster = append(f.pin.Roster, pqwire.Validator{
			PublicKey: private.PublicKey().Bytes(), Power: 1,
		})
	}
	f.pin.TransportSigner = f.keys[0].PublicKey().Bytes()
	root, err := pqwire.RosterCommitment(f.pin.Network, f.pin.Epoch, f.pin.Roster)
	if err != nil {
		t.Fatal(err)
	}
	f.pin.RosterRoot = root
	votes := make([]pqwire.Evidence, 0, 3)
	for i := 0; i < 3; i++ {
		vote, err := pqwire.SignExperimental(
			f.keys[i], pqwire.PurposePrevote, f.pin.Network,
			f.pin.Epoch, f.pin.Height, f.pin.Round, f.pin.Target,
		)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	qc, err := pqwire.BuildExperimentalPhaseCertificate(
		pqwire.PurposePrevote, f.pin.Network, f.pin.Epoch, f.pin.Height,
		f.pin.Round, f.pin.Target, f.pin.RosterRoot, f.pin.Roster, votes,
	)
	if err != nil {
		t.Fatal(err)
	}
	f.qcWire, err = qc.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// There is deliberately NO production server or code path here. Once real
// 4-validator WAN operators independently provision trusted genesis and
// signer keys, a real handler must use the exact same pinned verifier and a
// durable one-use challenge/fenced journal before any phase transition.
func TestV3WANPolkaActuallyTransmittedUnderInnerHybridTLS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mutation  string
		allow     bool
	}{
		{name: "authentic three-of-four and original channel-bound sender", allow: true},
		{name: "valid QC but original receipt signed by different enrolled member", mutation: "different-signer"},
		{name: "valid QC and signer but receipt bound to wrong inner exporter", mutation: "wrong-exporter"},
		{name: "valid QC and signer but receipt bound to previous challenge", mutation: "wrong-challenge"},
		{name: "original receipt but only two genuine PREVOTE votes", mutation: "two-of-four"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeLocalWANPolkaFixture(t)
			certB64, keyB64, certPEM := fixturePEM(t)
			serverCFG, err := serverConfig(certB64, keyB64)
			if err != nil {
				t.Fatal(err)
			}
			clientCFG, err := clientConfig(certPEM)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCFG)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			serverResult := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					serverResult <- err
					return
				}
				original := raw.(*tls.Conn)
				defer original.Close()
				_ = original.SetDeadline(time.Now().Add(10 * time.Second))
				if err := original.Handshake(); err != nil {
					serverResult <- err
					return
				}
				exporter, err := hybrid(original, false)
				if err != nil {
					serverResult <- err
					return
				}
				var challenge [32]byte
				if _, err := rand.Read(challenge[:]); err != nil {
					serverResult <- err
					return
				}
				if err := jsonEncode(original, wanNonce{Challenge: challenge}); err != nil {
					serverResult <- err
					return
				}
				var packet wanPolkaPacket
				if err := read(original, &packet); err != nil {
					serverResult <- err
					return
				}
				p := f.pin
				p.InnerExporter = exporter
				p.Challenge = challenge
				qcDigest, err := pqwire.VerifyPinnedExperimentalWANPrevoteReceipt(
					p, packet.QC, packet.Receipt,
				)
				if err == nil && qcDigest != sha256.Sum256(packet.QC) {
					err = errors.New("wrong original 3/4 QC certificate digest")
				}
				serverResult <- err
			}()
			client, err := tls.DialWithDialer(
				&net.Dialer{Timeout: 4 * time.Second}, "tcp", ln.Addr().String(), clientCFG,
			)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			exporter, err := hybrid(client, true)
			if err != nil {
				t.Fatal(err)
			}
			var received wanNonce
			if err := read(client, &received); err != nil ||
				received.Challenge == ([32]byte{}) {
				t.Fatal("original TLS server did not issue a fresh nonce", err)
			}
			p := f.pin
			p.InnerExporter = exporter
			p.Challenge = received.Challenge
			signingKey := f.keys[0]
			switch tc.mutation {
			case "different-signer":
				signingKey = f.keys[1] // genuine ML-DSA member but not sender
			case "wrong-exporter":
				p.InnerExporter = sha256.Sum256([]byte("Fly Proxy OUTER exporter"))
			case "wrong-challenge":
				p.Challenge = sha256.Sum256([]byte("old replayed challenge"))
			}
			qcBytes := f.qcWire
			if tc.mutation == "two-of-four" {
				qc, err := pqwire.ParseExperimentalPhaseCertificate(f.qcWire)
				if err != nil {
					t.Fatal(err)
				}
				qc.Signers = qc.Signers[:2]
				qcBytes, err = qc.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
			}
			// A malicious sender can produce a signature over the SHA256
			// bytes of its own unacceptable QC, but MUST NOT be able to
			// turn 2/4 into a valid original responder's acceptance.
			target, err := pqwire.ExperimentalWANPrevoteReceiptTarget(p, qcBytes)
			if tc.mutation == "two-of-four" {
				if err == nil {
					t.Fatal("sender unexpectedly obtained a valid 2/4 QC receipt target")
				}
				target = sha256.Sum256(qcBytes)
			} else if err != nil {
				t.Fatal(err)
			}
			signed, err := pqwire.SignExperimental(
				signingKey, pqwire.PurposeWitness, p.Network,
				p.Epoch, p.Height, 0, target,
			)
			if err != nil {
				t.Fatal(err)
			}
			witness, err := signed.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if err := jsonEncode(client, wanPolkaPacket{QC: qcBytes, Receipt: witness}); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-serverResult:
				if tc.allow && got != nil {
					t.Fatalf("genuine inner hybrid TLS polka rejected: %v", got)
				}
				if !tc.allow && got == nil {
					t.Fatal("invalid 3/4 polka, signer or TLS-bound witness admitted")
				}
			case <-time.After(12 * time.Second):
				t.Fatal("local original hybrid TLS peer verification stalled")
			}
			if tc.allow && bytes.Equal(f.pin.TransportSigner, f.keys[1].PublicKey().Bytes()) {
				t.Fatal("distinct authenticated signer identities collapsed")
			}
			if !tc.allow && tc.mutation == "different-signer" &&
				!bytes.Equal(signingKey.PublicKey().Bytes(), f.keys[1].PublicKey().Bytes()) {
				t.Fatal(fmt.Errorf("wrong test attacker key"))
			}
		})
	}
}
