// Public-only runner verification of an externally delivered operator bundle.
// No network, seed, provider operation or authority derived from the bundle.
import {openSync,fstatSync,readSync,closeSync,constants,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {isIP} from 'node:net';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {proposeOriginalWANMaterial} from '../ci/cloudflare/zephyr-v3-wan-floor-runner-contract.mjs';

const refuse=()=>{throw Error('WAN_OPERATOR_BUNDLE_REFUSED');};
const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
function read(path,max){
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const s=fstatSync(fd);
  if(!s.isFile()||s.size<1||s.size>max)refuse();
  const raw=Buffer.alloc(s.size);let n=0;
  while(n<raw.length){const got=readSync(fd,raw,n,raw.length-n,null);if(!got)refuse();n+=got;}
  if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)refuse();
  const after=fstatSync(fd);
  if(after.size!==s.size||after.mtimeMs!==s.mtimeMs||after.ctimeMs!==s.ctimeMs)refuse();
  return raw;
 }finally{closeSync(fd);}
}
function json(raw){
 const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
 const encoded=Buffer.from(JSON.stringify(value));
 if(!raw.equals(encoded)&&!raw.equals(Buffer.concat([encoded,Buffer.from('\n')])))refuse();
 return value;
}
function b64(s,max,exact){
 if(typeof s!=='string'||s.length<1||s.length>max||! /^[A-Za-z0-9+/]+={0,2}$/.test(s))refuse();
 const raw=Buffer.from(s,'base64');
 if(raw.toString('base64')!==s||(exact!==undefined&&raw.length!==exact))refuse();
 return raw;
}
export async function verifyOperatorBundle({enroll,contextPath,materialPath,operatorPinPath,bundlePath,expectedDigest}){
 const context=json(read(contextPath,512)),material=json(read(materialPath,150000));
 const candidate=await proposeOriginalWANMaterial(context,material);
 if(candidate.materialDigest!==expectedDigest)refuse();
 // The operator fingerprint is an independent LOCAL input. A bundle may
 // not introduce or replace it, nor select its own run or material.
 const pin=read(operatorPinPath,32);
 if(pin.length!==32||pin.every(x=>x===0))refuse();
 const bundle=json(read(bundlePath,48000));
 if(!keys(bundle,'certificatePEMB64,materialDigest,proofB64,responderPublicB64,scope')||bundle.materialDigest!==expectedDigest)refuse();
 const s=bundle.scope;
 if(!keys(s,'Address,Nonce,RunAttempt,RunID,SourceSHA')||s.SourceSHA!==context.sourceSHA||
    s.RunID!==context.runID||s.RunAttempt!==context.runAttempt||s.Nonce!==context.nonce||
    typeof s.Address!=='string'||s.Address.length>53||! /^\[fdaa:[a-f0-9:]+\]:19473$/.test(s.Address)||
    isIP(s.Address.slice(1,-7))!==6)refuse();
 const scope={SourceSHA:s.SourceSHA,RunID:s.RunID,RunAttempt:s.RunAttempt,Nonce:s.Nonce,Address:s.Address};
 const responder=b64(bundle.responderPublicB64,2604,1952),cert=b64(bundle.certificatePEMB64,10000);
 const proof=b64(bundle.proofB64,32000);
 const dir=mkdtempSync(join(tmpdir(),'zephyr-wan-proof-'));
 try{
  const write=(name,raw)=>{const p=join(dir,name);writeFileSync(p,raw,{mode:0o600,flag:'wx'});return p;};
  const initial=write('initial.zar3',b64(material.initialB64,24000)),client=write('client.pub',b64(material.clientPublicB64,2604,1952));
  const scopeFile=write('scope.json',JSON.stringify(scope)),pinFile=write('operator.pin',pin);
  const peerFile=write('responder.pub',responder),certFile=write('cert.pem',cert),proofFile=write('proof.json',proof);
  const verified=execFileSync(enroll,['-operation','verify-wan-floor','-expected',initial,'-wan-scope',scopeFile,
    '-wan-operator-pin',pinFile,'-wan-client-public',client,'-wan-responder-public',peerFile,
    '-wan-certificate',certFile,'-wan-proof',proofFile],{timeout:15000,maxBuffer:2048,stdio:['ignore','pipe','ignore']});
  if(!verified.equals(Buffer.from(JSON.stringify(scope)+'\n')))refuse();
  return Object.freeze({scope,materialDigest:expectedDigest,operatorSignatureVerified:true,actualTunnelVerified:false,
    executedBFTFinalityVerified:false,mainnetAuthorized:false});
 }finally{rmSync(dir,{recursive:true,force:true});}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  if(process.argv.length!==8)refuse();
  const [enroll,contextPath,materialPath,operatorPinPath,bundlePath,expectedDigest]=process.argv.slice(2);
  console.log(JSON.stringify(await verifyOperatorBundle({enroll,contextPath,materialPath,operatorPinPath,bundlePath,expectedDigest})));
 }catch{console.error('NO-GO: public operator bundle verification refused');process.exitCode=1;}
}
