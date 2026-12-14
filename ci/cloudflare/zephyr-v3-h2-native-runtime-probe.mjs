// Deliberately isolated, temporary LAB-ONLY HTTP probe. No default
// export or route in the operational Worker. No secrets/bindings, OIDC,
// D1, Fly, network fetch, signing, or production trust enrollment.
// Only the fixed synthetic Go CI receipt scope is admitted. Pins derived
// from that LAB fixture MUST NOT be used as live authorization pins.
import {verifyH2GoAttestation} from './zephyr-v3-h2-attestation-verifier.mjs';

const PATH='/v3-native-fips204-lab';
const MAX_BYTES=16384;
const STAMP=1800000000;
const SHA='a'.repeat(40);
const KIND='ZEPHYR_V3_NATIVE_MLDSA65_LAB_ONLY';
function reply(status,fields){
  return Response.json({probe:KIND,...fields,fly_launch_authorized:false,
    mainnet_authorized:false},{status,headers:{'Cache-Control':'no-store'}});
}
async function boundedBody(request){
  if(!request.body)return null;
  const reader=request.body.getReader();
  const chunks=[];
  let size=0;
  try{
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      size+=value.byteLength;
      if(size>MAX_BYTES){
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  }finally{reader.releaseLock();}
  if(size===0)return null;
  const result=new Uint8Array(size);
  let offset=0;
  for(const chunk of chunks){result.set(chunk,offset);offset+=chunk.byteLength;}
  return result;
}
async function sha256(raw){
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',raw));
  return Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
}
export function createTemporaryH2RuntimeProbe(expiresAtUnix){
  if(!Number.isSafeInteger(expiresAtUnix)||expiresAtUnix<=0)
    throw Error('bounded temporary lab lifetime required');
  return async request=>{
    if(Math.floor(Date.now()/1000)>=expiresAtUnix)
      return reply(410,{pass:false});
    if(request.method!=='POST'||new URL(request.url).pathname!==PATH)
      return reply(404,{pass:false});
    if(request.headers.get('Content-Type')!=='application/json')
      return reply(415,{pass:false});
    try{
      const body=await boundedBody(request);
      if(!body)return reply(413,{pass:false});
      const a=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));
      const r=a?.receipt;
      if(!r||a.issuedUnix!==STAMP||r.sourceSHA!==SHA||r.deploymentSHA!==SHA||
        r.sourceRun!=='12345'||r.sourceAttempt!=='1'||
        r.deploymentRun!=='67890'||r.deploymentAttempt!=='1'||
        r.validFromUnix!==STAMP-3||r.validUntilUnix!==STAMP+600||
        typeof a.verifierPublicKeyB64!=='string'||a.verifierPublicKeyB64.length!==2604)
        return reply(400,{pass:false});
      const pub=Uint8Array.from(atob(a.verifierPublicKeyB64),c=>c.charCodeAt(0));
      const pin=await sha256(pub);
      // The pinned key is self-derived ONLY for this fixed synthetic,
      // non-authorizing laboratory capability check.
      const source={sourceSHA:SHA,sourceRun:'12345',sourceAttempt:'1',
        sourceRequesterSHA256:r.sourceRequesterSHA256,
        operatorAuthoritySHA256:r.operatorAuthoritySHA256};
      const identity={sha:SHA,run:'67890',attempt:'1'};
      const args=[pin,source,identity,r.deploymentRequesterSHA256,STAMP];
      const verified=await verifyH2GoAttestation(a,...args);
      if(!verified)return reply(400,{pass:false});
      const sig=Uint8Array.from(atob(a.signatureB64),c=>c.charCodeAt(0));
      sig[0]^=1;
      const altered={...a,signatureB64:btoa(String.fromCharCode(...sig))};
      const alteredRejected=(await verifyH2GoAttestation(altered,...args))===null;
      const payloadRejected=(await verifyH2GoAttestation({
        ...a,receipt:{...r,validUntilUnix:STAMP+599}
      },...args))===null;
      return reply(alteredRejected&&payloadRejected?200:500,{
        bodySHA256:await sha256(body),publicKeyBytes:pub.byteLength,
        signatureBytes:sig.byteLength,signatureVerified:true,alteredRejected,
        payloadRejected,pass:alteredRejected&&payloadRejected
      });
    }catch{return reply(400,{pass:false});}
  };
}
