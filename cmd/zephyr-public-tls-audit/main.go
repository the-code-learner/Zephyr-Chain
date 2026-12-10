// Standalone READ-ONLY live TLS audit for the Zephyr-only workers.dev edge.
// No HTTP request, provider API token, signing key or Cloudflare setting used.
// TLS 1.3 and X25519MLKEM768 are mandatory in this single connection, so
// successful negotiation is affirmative evidence of a HYBRID handshake,
// not proof of post-quantum server authentication or origin-side TLS.
package main

import (
 "crypto/ecdsa"
 "crypto/tls"
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "os"
 "time"
)

const hostname = "zephyr-v2-mixed-oidc-gateway.partnerships-536.workers.dev"

type Certificate struct {
 Subject string `json:"subject"`
 Issuer string `json:"issuer"`
 PublicKeyType string `json:"publicKeyType"`
 PublicKeyCurve string `json:"publicKeyCurve,omitempty"`
 IsCA bool `json:"isCA"`
 IsP256 bool `json:"isP256"`
 NotAfter string `json:"notAfter"`
}

type Evidence struct {
 Host string `json:"host"`
 GoVersion string `json:"goVersion"`
 TLS13 bool `json:"tls13"`
 Cipher string `json:"cipher"`
 KeyAgreement string `json:"keyAgreement"`
 X25519MLKEM768Negotiated bool `json:"x25519mlkem768Negotiated"`
 SystemCAVerified bool `json:"systemCAVerified"`
 P256Leaf bool `json:"p256Leaf"`
 P256CA bool `json:"p256CA"`
 Chrome2027ChainEligible bool `json:"chrome2027ChainEligible"`
 PostQuantumTLSServerAuthenticationProven bool `json:"postQuantumTLSServerAuthenticationProven"`
 Scope string `json:"scope"`
 Chain []Certificate `json:"chain"`
}

func p256(cert *x509.Certificate) bool {
 key, ok := cert.PublicKey.(*ecdsa.PublicKey)
 return ok && key.Curve != nil && key.Curve.Params().Name == "P-256"
}

func certificateRecord(cert *x509.Certificate) Certificate {
 r:=Certificate{
  Subject:cert.Subject.CommonName,Issuer:cert.Issuer.CommonName,
  PublicKeyType:cert.PublicKeyAlgorithm.String(),
  IsCA:cert.IsCA,IsP256:p256(cert),
  NotAfter:cert.NotAfter.UTC().Format(time.RFC3339),
 }
 if key,ok:=cert.PublicKey.(*ecdsa.PublicKey);ok && key.Curve!=nil {
  r.PublicKeyCurve=key.Curve.Params().Name
 }
 return r
}

func inspect() (Evidence,error) {
 // This custom probe intentionally cannot silently downgrade its exchange.
 // The real application clients still need their own policy enforcement.
 cfg:=&tls.Config{
  ServerName:hostname,
  MinVersion:tls.VersionTLS13,
  MaxVersion:tls.VersionTLS13,
  CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768},
 }
 dialer:=&net.Dialer{Timeout:12*time.Second}
 conn,err:=tls.DialWithDialer(dialer,"tcp",net.JoinHostPort(hostname,"443"),cfg)
 if err!=nil {return Evidence{},fmt.Errorf("TLS 1.3 PQ hybrid, system trust or network unavailable: %w",err)}
 defer conn.Close()
 state:=conn.ConnectionState()
 if !state.HandshakeComplete || state.Version!=tls.VersionTLS13 ||
  state.CurveID!=tls.X25519MLKEM768 || len(state.VerifiedChains)==0 {
  return Evidence{},errors.New("TLS 1.3, hybrid key agreement or system CA verification missing")
 }
 now:=time.Now()
 results:=Evidence{
  Host:hostname, GoVersion:"go1.26.6 (GH workflow pin)",
  TLS13:true, Cipher:tls.CipherSuiteName(state.CipherSuite),
  KeyAgreement:state.CurveID.String(),
  X25519MLKEM768Negotiated:true,SystemCAVerified:true,
  Scope:"client-to-Cloudflare Workers edge only; not origin, not PQ authentication",
 }
 chain:=state.VerifiedChains[0]
 if len(chain)==0 {return Evidence{},errors.New("empty verified certificate chain")}
 for i,cert:=range chain {
  if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
   return Evidence{},errors.New("certificate out of validity window")
  }
  r:=certificateRecord(cert)
  results.Chain=append(results.Chain,r)
  if i==0 && r.IsP256 {results.P256Leaf=true}
  if r.IsCA && r.IsP256 {results.P256CA=true}
 }
 results.Chrome2027ChainEligible=!results.P256CA
 // Classical leaf+CA certificates cannot prove PQ server authentication.
 // Public WebPKI migration is separate from hybrid traffic confidentiality.
 results.PostQuantumTLSServerAuthenticationProven=false
 return results,nil
}

func main(){
 evidence,err:=inspect()
 if err!=nil{
  fmt.Fprintln(os.Stderr,"ZEPHYR_HTTPS_LIVE_AUDIT=UNVERIFIED; "+err.Error())
  os.Exit(2)
 }
 data,err:=json.MarshalIndent(evidence,"","  ")
 if err!=nil{fmt.Fprintln(os.Stderr,"JSON audit marshal failed");os.Exit(2)}
 fmt.Println(string(data))
 if evidence.P256CA{
  fmt.Fprintln(os.Stderr,
   "ZEPHYR_HTTPS_CHROME_2027_CA_P256=BLOCK; contact Cloudflare/CA for rotation")
  os.Exit(3)
 }
 if evidence.P256Leaf{
  fmt.Fprintln(os.Stderr,
   "ZEPHYR_HTTPS_LEAF_P256=WARNING; Google advises server-key migration")
 }
 fmt.Println("ZEPHYR_HTTPS_TLS13_X25519MLKEM768_AND_CA_CHAIN=PASS; AUTHENTICATION_POST_QUANTUM=NOT_PROVEN")
}
