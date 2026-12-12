// V3 research-only GH -> Fly original application TLS and FIPS204 peer proof.
// Fly Proxy is raw TCP pass-through; Cloudflare is NOT in the data path.
// Ephemeral GH-provisioned Ed25519 test TLS key is NOT PQ x509 nor custody.
package main

import (
 "bufio"
 "bytes"
 "context"
 "crypto/ed25519"
 "crypto/mldsa"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "math/big"
 "net"
 "os"
 "path/filepath"
 "regexp"
 "time"

 "github.com/zephyr-chain/zephyr-chain/v3/pq-go127/pqwire"
)

const peerName="zephyr-v3-fly-direct-research.invalid"
const peerALPN="zephyr-v3-gh-fly-direct-mldsa/1"
const peerExporter="EXPORTER-zephyr-v3-gh-fly-direct-mlkem768/1"
var rejected=errors.New("source-only GH-to-Fly direct hybrid TLS and ML-DSA peer verification rejected")
var validSHA=regexp.MustCompile("^[0-9a-f]{40}$")
var validRun=regexp.MustCompile("^[1-9][0-9]{0,17}$")
var validFlyAddr=regexp.MustCompile("^zephyr-v3-fly-[0-9]{1,10}-[0-9a-f]{8}\\.fly\\.dev:443$")

type scope struct{ SHA,Run,Attempt string }
func(s scope) ok()bool{return validSHA.MatchString(s.SHA)&&validRun.MatchString(s.Run)&&validRun.MatchString(s.Attempt)}
func(s scope) network()[32]byte{return sha256.Sum256([]byte("zephyr/v3/gh-fly-direct/network/1:"+s.SHA+":"+s.Run+":"+s.Attempt))}
func target(domain string,s scope,nonce,exporter [32]byte,prior []byte)[32]byte{
 h:=sha256.New();h.Write([]byte("zephyr/v3/gh-fly-direct/"+domain+"/1:"));h.Write([]byte(s.SHA));h.Write([]byte(s.Run));h.Write([]byte(s.Attempt));h.Write(nonce[:]);h.Write(exporter[:]);h.Write(prior)
 var out [32]byte;copy(out[:],h.Sum(nil));return out
}
type message struct{ SHA,Run,Attempt string; Nonce [32]byte; Prevote []byte; Production bool }
type answer struct{ SHA,Run,Attempt string; Nonce [32]byte; PrevoteSHA [32]byte; Witness []byte; RealHybrid,NoCloudflare,NoMainnet bool }
type report struct{
 Protocol,SourceSHA,RunID,RunAttempt string
 DirectGHFlyTCP,NegotiatedHybridTLS,PinnedGHProvisionedTestCertificate bool
 OriginalGHMLDSAPrevoteVerifiedByFly,OriginalFlyMLDSAWitnessVerifiedByGH bool
 TLSSessionExporterBound,FlyGeneratedIndependentEphemeralKey bool
 CloudflareDataRelayUsed,IndependentOperatorsVerified,ExecutedBFTFinalityVerified bool
 GloballyNonrollbackableSignerCustody,MainnetAuthorized bool
}
func certificate(seed [32]byte)(tls.Certificate,*x509.CertPool,error){
 private:=ed25519.NewKeyFromSeed(seed[:])
 c:=&x509.Certificate{SerialNumber:big.NewInt(137),Subject:pkix.Name{CommonName:peerName},DNSNames:[]string{peerName},
  NotBefore:time.Unix(1735689600,0),NotAfter:time.Unix(1893456000,0),
  KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},IsCA:true,BasicConstraintsValid:true}
 der,err:=x509.CreateCertificate(rand.Reader,c,c,private.Public(),private)
 if err!=nil{return tls.Certificate{},nil,err}
 leaf,err:=x509.ParseCertificate(der);if err!=nil{return tls.Certificate{},nil,err}
 roots:=x509.NewCertPool();roots.AddCert(leaf)
 return tls.Certificate{Certificate:[][]byte{der},PrivateKey:private,Leaf:leaf},roots,nil
}
func serverConfig(seed [32]byte)(*tls.Config,error){
 cert,_,err:=certificate(seed);if err!=nil{return nil,err}
 return &tls.Config{Certificates:[]tls.Certificate{cert},MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
  CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768},NextProtos:[]string{peerALPN}},nil
}
func clientConfig(seed [32]byte)(*tls.Config,error){
 _,roots,err:=certificate(seed);if err!=nil{return nil,err}
 return &tls.Config{RootCAs:roots,ServerName:peerName,MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,
  CurvePreferences:[]tls.CurveID{tls.X25519MLKEM768},NextProtos:[]string{peerALPN},
  VerifyConnection:func(cs tls.ConnectionState)error{if cs.Version!=tls.VersionTLS13||cs.CurveID!=tls.X25519MLKEM768||
   cs.NegotiatedProtocol!=peerALPN||cs.DidResume||len(cs.VerifiedChains)==0||len(cs.PeerCertificates)!=1{return rejected};return nil}},nil
}
func hybrid(conn *tls.Conn,client bool)([32]byte,error){
 cs:=conn.ConnectionState()
 if !cs.HandshakeComplete||cs.Version!=tls.VersionTLS13||cs.CurveID!=tls.X25519MLKEM768||
  cs.NegotiatedProtocol!=peerALPN||cs.DidResume||(client&&(len(cs.VerifiedChains)==0||len(cs.PeerCertificates)!=1)){return [32]byte{},rejected}
 raw,err:=cs.ExportKeyingMaterial(peerExporter,nil,32)
 if err!=nil||len(raw)!=32{return [32]byte{},rejected}
 var out [32]byte;copy(out[:],raw);return out,nil
}
func read(conn *tls.Conn,v any)error{
 line,err:=bufio.NewReader(io.LimitReader(conn,30001)).ReadBytes('\n')
 if err!=nil||len(line)>30000||len(line)<20{return rejected}
 d:=json.NewDecoder(bytes.NewReader(line));d.DisallowUnknownFields()
 if d.Decode(v)!=nil{return rejected}
 var extra any;if d.Decode(&extra)!=io.EOF{return rejected};return nil
}
func verify(v pqwire.Evidence,s scope,purpose pqwire.Purpose,expected [32]byte)error{
 if v.Purpose!=purpose||v.Network!=s.network()||v.Epoch!=0||v.Height!=1||v.Round!=0||
 v.Target!=expected||v.VerifyCryptographic(s.network(),0,purpose)!=nil{return rejected}
 return nil
}
func serveOne(conn *tls.Conn,s scope)error{
 defer conn.Close()
 _=conn.SetDeadline(time.Now().Add(14*time.Second))
 if conn.Handshake()!=nil{return rejected}
 exporter,err:=hybrid(conn,false);if err!=nil{return rejected}
 var msg message
 if read(conn,&msg)!=nil||msg.Production||msg.SHA!=s.SHA||msg.Run!=s.Run||msg.Attempt!=s.Attempt||
 msg.Nonce==([32]byte{})||len(msg.Prevote)!=pqwire.WireSize{return rejected}
 prevote,err:=pqwire.ParseBinary(msg.Prevote)
 if err!=nil||verify(prevote,s,pqwire.PurposePrevote,target("prevote",s,msg.Nonce,exporter,nil))!=nil{return rejected}
 flyKey,err:=mldsa.GenerateKey(mldsa.MLDSA65())
 if err!=nil||bytes.Equal(flyKey.PublicKey().Bytes(),prevote.PublicKey){return rejected}
 witness,err:=pqwire.SignExperimental(flyKey,pqwire.PurposeWitness,s.network(),0,1,0,
  target("witness",s,msg.Nonce,exporter,msg.Prevote))
 if err!=nil{return rejected}
 wire,err:=witness.MarshalBinary();if err!=nil{return rejected}
 response:=answer{SHA:s.SHA,Run:s.Run,Attempt:s.Attempt,Nonce:msg.Nonce,
  PrevoteSHA:sha256.Sum256(msg.Prevote),Witness:wire,RealHybrid:true,NoCloudflare:true,NoMainnet:true}
 if json.NewEncoder(conn).Encode(response)!=nil{return rejected}
 return nil
}
func runServer(s scope,seed [32]byte,bind string)error{
 if !s.ok()||seed==([32]byte{}){return rejected}
 cfg,err:=serverConfig(seed);if err!=nil{return rejected}
 base,err:=net.Listen("tcp",bind);if err!=nil{return rejected}
 defer base.Close()
 listener:=tls.NewListener(base,cfg);defer listener.Close()
 started:=time.Now()
 for i:=0;i<32&&time.Since(started)<6*time.Minute;i++{
  if tcp,ok:=base.(*net.TCPListener);ok{_ = tcp.SetDeadline(time.Now().Add(12*time.Second))}
  raw,err:=listener.Accept()
  if err!=nil{if n,ok:=err.(net.Error);ok&&n.Timeout(){continue};return rejected}
  conn,ok:=raw.(*tls.Conn);if !ok{_ = raw.Close();continue}
  if serveOne(conn,s)==nil{return nil}
 }
 return rejected
}
func probe(ctx context.Context,s scope,seed [32]byte,address string)(report,error){
 if !s.ok()||seed==([32]byte{})||!validFlyAddr.MatchString(address)||os.Getenv("GITHUB_ACTIONS")!="true"||
 os.Getenv("RUNNER_OS")!="Linux"||os.Getenv("GITHUB_REPOSITORY")!="the-code-learner/Zephyr-Chain"||
 os.Getenv("GITHUB_SHA")!=s.SHA||os.Getenv("GITHUB_RUN_ID")!=s.Run||os.Getenv("GITHUB_RUN_ATTEMPT")!=s.Attempt{return report{},rejected}
 cfg,err:=clientConfig(seed);if err!=nil{return report{},rejected}
 raw,err:=(&tls.Dialer{NetDialer:&net.Dialer{Timeout:7*time.Second},Config:cfg}).DialContext(ctx,"tcp",address)
 if err!=nil{return report{},rejected}
 conn,ok:=raw.(*tls.Conn);if !ok{_ = raw.Close();return report{},rejected}
 defer conn.Close();_ = conn.SetDeadline(time.Now().Add(14*time.Second))
 exporter,err:=hybrid(conn,true);if err!=nil{return report{},rejected}
 ghKey,err:=mldsa.GenerateKey(mldsa.MLDSA65());if err!=nil{return report{},rejected}
 var nonce [32]byte;if _,err:=rand.Read(nonce[:]);err!=nil||nonce==([32]byte{}){return report{},rejected}
 prevote,err:=pqwire.SignExperimental(ghKey,pqwire.PurposePrevote,s.network(),0,1,0,target("prevote",s,nonce,exporter,nil))
 if err!=nil{return report{},rejected}
 wire,err:=prevote.MarshalBinary();if err!=nil{return report{},rejected}
 if json.NewEncoder(conn).Encode(message{SHA:s.SHA,Run:s.Run,Attempt:s.Attempt,Nonce:nonce,Prevote:wire})!=nil{return report{},rejected}
 var ans answer
 if read(conn,&ans)!=nil||ans.SHA!=s.SHA||ans.Run!=s.Run||ans.Attempt!=s.Attempt||ans.Nonce!=nonce||
 ans.PrevoteSHA!=sha256.Sum256(wire)||!ans.RealHybrid||!ans.NoCloudflare||!ans.NoMainnet||
 len(ans.Witness)!=pqwire.WireSize{return report{},rejected}
 fly,err:=pqwire.ParseBinary(ans.Witness)
 if err!=nil||bytes.Equal(fly.PublicKey,ghKey.PublicKey().Bytes())||
 verify(fly,s,pqwire.PurposeWitness,target("witness",s,nonce,exporter,wire))!=nil{return report{},rejected}
 return report{Protocol:"zephyr/v3/direct-gh-fly/one-height-software-research",SourceSHA:s.SHA,RunID:s.Run,RunAttempt:s.Attempt,
 DirectGHFlyTCP:true,NegotiatedHybridTLS:true,PinnedGHProvisionedTestCertificate:true,
 OriginalGHMLDSAPrevoteVerifiedByFly:true,OriginalFlyMLDSAWitnessVerifiedByGH:true,
 TLSSessionExporterBound:true,FlyGeneratedIndependentEphemeralKey:true},nil
}
func run(args []string,stdout,stderr io.Writer)int{
 f:=flag.NewFlagSet("zephyr-v3-gh-fly-direct",flag.ContinueOnError);f.SetOutput(stderr)
 mode:=f.String("mode","","serve/probe");sha:=f.String("sha","","");rid:=f.String("run","","")
 attempt:=f.String("attempt","","");addr:=f.String("addr","","");seedFile:=f.String("seed-file","","");out:=f.String("out","","")
 if f.Parse(args)!=nil||f.NArg()!=0{return 2}
 s:=scope{SHA:*sha,Run:*rid,Attempt:*attempt};if !s.ok(){return 2}
 var seed [32]byte
 if *mode=="serve"{
  str:=os.Getenv("ZEPHYR_V3_DIRECT_BOOT_SEED_HEX");b,err:=hex.DecodeString(str)
  if err!=nil||len(b)!=32||hex.EncodeToString(b)!=str||os.Getenv("ZEPHYR_V3_DIRECT_SOURCE_SHA")!=s.SHA||
    os.Getenv("ZEPHYR_V3_DIRECT_RUN_ID")!=s.Run||os.Getenv("ZEPHYR_V3_DIRECT_ATTEMPT")!=s.Attempt||
    *addr!=""||*seedFile!=""||*out!=""{return 2}
  copy(seed[:],b)
  if runServer(s,seed,":8080")!=nil{fmt.Fprintln(stderr,"NO-GO: Fly direct source-only peer proof failed");return 1}
  fmt.Fprintln(stdout,"PASS: Fly directly authenticated GH ML-DSA PREVOTE over source-bound hybrid TLS (NO BFT FINALITY)");return 0
 }
 if *mode!="probe"||*out!=filepath.Join(os.Getenv("GITHUB_WORKSPACE"),"v3-gh-fly-direct-report.json")||
 *seedFile!=filepath.Join(os.Getenv("RUNNER_TEMP"),"zephyr-v3-gh-fly-direct-seed.txt"){return 2}
 stat,err:=os.Lstat(*seedFile)
 if err!=nil||!stat.Mode().IsRegular()||stat.Mode().Perm()!=0600||stat.Size()!=65{return 2}
 text,err:=os.ReadFile(*seedFile)
 if err!=nil||len(text)!=65||text[64]!='\n'{return 2}
 b,err:=hex.DecodeString(string(text[:64]));if err!=nil||hex.EncodeToString(b)!=string(text[:64]){return 2}
 copy(seed[:],b)
 var verified report
 for i:=0;i<18;i++{
  verified,err=probe(context.Background(),s,seed,*addr)
  if err==nil{break}
  time.Sleep(8*time.Second)
 }
 if err!=nil{fmt.Fprintln(stderr,"NO-GO: GH could not directly verify Fly raw TCP hybrid ML-DSA");return 1}
 data,err:=json.MarshalIndent(verified,"","  ");if err!=nil{return 1}
 file,err:=os.OpenFile(*out,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if err!=nil{return 1}
 defer file.Close()
 if _,err:=file.Write(append(data,'\n'));err!=nil||file.Sync()!=nil{return 1}
 fmt.Fprintln(stdout,"PASS: REAL GH-to-Fly DIRECT raw TCP TLS1.3/X25519MLKEM768 with original GH PREVOTE and independent Fly ML-DSA WITNESS. Cloudflare was administrative-only. MAINNET NO-GO.")
 return 0
}
func main(){os.Exit(run(os.Args[1:],os.Stdout,os.Stderr))}
