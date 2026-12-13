package main

// Genuine two-handshake/one-TCP-connection source-only test. The first
// server stands in for Fly Proxy (a TLS-terminating edge), while the second
// independent TLS server stands in for Zephyr on the original Fly Machine.
// FIPS 204 signatures and the *inner* TLS exporter cross BOTH handshakes.
// This lab does not claim independent host provenance; the opt-in Fly
// workflow must separately prove that with real provider-backed execution.
import (
    "bytes"
    "crypto/ed25519"
    "crypto/mldsa"
    "crypto/rand"
    "crypto/sha256"
    "crypto/tls"
    "crypto/x509"
    "crypto/x509/pkix"
    "encoding/pem"
    "math/big"
    "net"
    "strings"
    "testing"
    "time"

    "github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

func testFlyEdgeTLSFixture(t *testing.T, domain string) (*tls.Config, *x509.CertPool) {
    t.Helper()
    pub, private, err := ed25519.GenerateKey(rand.Reader)
    if err != nil { t.Fatal(err) }
    template := &x509.Certificate{
        SerialNumber: big.NewInt(3355), Subject: pkix.Name{CommonName:domain},
        DNSNames: []string{domain}, NotBefore:time.Now().Add(-time.Hour),
        NotAfter:time.Now().Add(time.Hour), BasicConstraintsValid:true,
        IsCA:true, KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,
        ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
    }
    der,err:=x509.CreateCertificate(rand.Reader,template,template,pub,private)
    if err!=nil {t.Fatal(err)}
    cert,err:=x509.ParseCertificate(der)
    if err!=nil {t.Fatal(err)}
    roots:=x509.NewCertPool()
    roots.AddCert(cert)
    return &tls.Config{
        Certificates: []tls.Certificate{{Certificate:[][]byte{der},PrivateKey:private}},
        MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
        CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768},
    }, roots
}

func TestV3GHFlyNestedRealOuterAndInnerHybridTLSIndependentExportersAndMLDSA(t *testing.T) {
    outerHost:="zephyr-v3-fly-1234567-abcdef12.fly.dev"
    outerServer,outerRoots:=testFlyEdgeTLSFixture(t,outerHost)
    innerCertB64,innerKeyB64,innerCertPEM:=fixturePEM(t)
    innerServer,err:=serverConfig(innerCertB64,innerKeyB64)
    if err!=nil {t.Fatal(err)}
    innerClient,err:=clientConfig(innerCertPEM)
    if err!=nil {t.Fatal(err)}
    listener,err:=tls.Listen("tcp","127.0.0.1:0",outerServer)
    if err!=nil {t.Fatal(err)}
    defer listener.Close()
    original:=scope{SHA:strings.Repeat("a",40),Run:"12345",Attempt:"1"}
    result:=make(chan error,1)
    go func(){
        outside,err:=listener.Accept()
        if err!=nil {result<-err;return}
        edge:=outside.(*tls.Conn)
        defer edge.Close()
        if err:=edge.Handshake();err!=nil {result<-err;return}
        // No "http" handler or Fly Cloudflare relay here: edge forwards
        // opaque inner TLS records directly to the independently pinned VM.
        result<-serveOne(tls.Server(edge,innerServer),original)
    }()
    outerClient,err:=flyOuterTLSConfig(outerHost)
    if err!=nil {t.Fatal(err)}
    if outerClient.InsecureSkipVerify||outerClient.RootCAs!=nil||outerClient.MinVersion!=tls.VersionTLS13||
        outerClient.MaxVersion!=tls.VersionTLS13||outerClient.CurvePreferences[0]!=tls.X25519MLKEM768 {
        t.Fatal("original Fly Proxy TLS policy unsafe")
    }
    outerClient.RootCAs=outerRoots // only TEST fixture; production uses OS CA
    conn,err:=tls.DialWithDialer(&net.Dialer{Timeout:4*time.Second},
        "tcp",listener.Addr().String(),outerClient)
    if err!=nil {t.Fatal(err)}
    defer conn.Close()
    outerExport,err:=conn.ConnectionState().ExportKeyingMaterial("v3/test/outer",nil,32)
    if err!=nil {t.Fatal(err)}
    inside:=tls.Client(conn,innerClient)
    defer inside.Close()
    _=inside.SetDeadline(time.Now().Add(10*time.Second))
    if err:=inside.Handshake();err!=nil {t.Fatalf("inner handshake not end-to-end: %v",err)}
    export,err:=hybrid(inside,true)
    if err!=nil||export==([32]byte{})||bytes.Equal(export[:],outerExport) {
        t.Fatal("Fly edge TLS exporter was reused in original end-to-end V3 inner session",err)
    }
    ghKey,err:=mldsa.GenerateKey(mldsa.MLDSA65())
    if err!=nil {t.Fatal(err)}
    var nonce [32]byte
    if _,err:=rand.Read(nonce[:]);err!=nil {t.Fatal(err)}
    vote,err:=pqwire.SignExperimental(ghKey,pqwire.PurposePrevote,original.network(),
        0,1,0,target("prevote",original,nonce,export,nil))
    if err!=nil {t.Fatal(err)}
    wire,err:=vote.MarshalBinary()
    if err!=nil {t.Fatal(err)}
    if err:=jsonEncode(inside,message{SHA:original.SHA,Run:original.Run,Attempt:original.Attempt,
        Nonce:nonce,Prevote:wire});err!=nil {t.Fatal(err)}
    var answerFromFly answer
    if err:=read(inside,&answerFromFly);err!=nil {t.Fatal("no Fly signed response",err)}
    if answerFromFly.Nonce!=nonce||answerFromFly.PrevoteSHA!=sha256.Sum256(wire)||
        !answerFromFly.RealHybrid||!answerFromFly.NoCloudflare||!answerFromFly.NoMainnet {
        t.Fatal("response not original-run authenticated")
    }
    witness,err:=pqwire.ParseBinary(answerFromFly.Witness)
    if err!=nil||bytes.Equal(witness.PublicKey,ghKey.PublicKey().Bytes())||
        verify(witness,original,pqwire.PurposeWitness,
            target("witness",original,nonce,export,wire))!=nil {
        t.Fatal("real Fly ML-DSA witness not bound to GH signature and inner TLS exporter",err)
    }
    // A forged message signed for outer exporter instead of INNER MUST fail.
    var wrong [32]byte
    copy(wrong[:],outerExport)
    if verify(witness,original,pqwire.PurposeWitness,
        target("witness",original,nonce,wrong,wire))==nil {
        t.Fatal("outer Fly proxy can impersonate original Fly FIPS 204 inner signer")
    }
    if err:=<-result;err!=nil {t.Fatalf("inner original Fly signer rejected real signed GH vote: %v",err)}
    if _,err:=flyOuterTLSConfig("cortex-production.fly.dev");err==nil {
        t.Fatal("unapproved Fly Proxy hostname allowed")
    }
    if _,err:=flyOuterTLSConfig(outerHost+":443");err==nil {
        t.Fatal("double port or hostname parsing bypass")
    }
}

func TestV3GHFlyOuterTLSUnpinnedCertificateNeverReplacesInnerTrust(t *testing.T){
    host:="zephyr-v3-fly-1234567-abcdef12.fly.dev"
    goodServer,goodRoots:=testFlyEdgeTLSFixture(t,host)
    outerCFG,err:=flyOuterTLSConfig(host)
    if err!=nil {t.Fatal(err)}
    // Production verifies the system-trusted Fly edge leaf as a separate
    // (classical x509) role; no skip or classical-only key establishment.
    if outerCFG.InsecureSkipVerify||outerCFG.RootCAs!=nil||
        len(outerCFG.CurvePreferences)!=1||outerCFG.CurvePreferences[0]!=tls.X25519MLKEM768||
        outerCFG.ServerName!=host {
        t.Fatal("public Fly outer TLS unpinned or classical-only")
    }
    // Local experiment trust roots intentionally do NOT trust a second
    // unconfigured "Fly" edge. No inner FIPS 204 vote must be sent.
    wrongHost:="zephyr-v3-fly-1234567-abcdef12.fly.dev"
    _,badRoots:=testFlyEdgeTLSFixture(t,wrongHost)
    l,err:=tls.Listen("tcp","127.0.0.1:0",goodServer)
    if err!=nil {t.Fatal(err)}
    defer l.Close()
    done:=make(chan struct{})
    go func(){
        c,e:=l.Accept()
        if e==nil {_=c.(*tls.Conn).Handshake();_=c.Close()}
        close(done)
    }()
    hostile:=outerCFG.Clone()
    hostile.RootCAs=badRoots
    client,err:=tls.DialWithDialer(&net.Dialer{Timeout:4*time.Second},"tcp",l.Addr().String(),hostile)
    if client!=nil {_=client.Close()}
    if err==nil {t.Fatal("forged Fly Proxy x509 trusted")}
    _=l.Close();<-done
    if len(goodRoots.Subjects())!=1 {t.Fatal("invalid original edge fixture")}
    _=pem.EncodeToMemory // test-only fixture imports
}
