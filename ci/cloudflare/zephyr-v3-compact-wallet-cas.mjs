// Research-only D1 high-water CAS. No public route, auto-provision,
// balance response, Fly permission or independently operated custody.
// The configured exact pair and verifier key MUST be supplied independently.
const DOMAIN='zephyr/v3/research/compact-wallet-remote-cas/1';
const RECORD_DOMAIN='zephyr/v3/research/compact-wallet-store-record/1';
const HEX=/^[0-9a-f]{64}$/;
const ZERO='0'.repeat(64);
const encoder=new TextEncoder();
const hash=async b=>hex(new Uint8Array(await crypto.subtle.digest('SHA-256',b)));
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,'0')).join('');
const bytes=h=>Uint8Array.from(h.match(/../g),v=>parseInt(v,16));
const join=(...parts)=>{const a=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let i=0;
  for(const p of parts){a.set(p,i);i+=p.length;}return a;};
const validHash=h=>typeof h==='string'&&HEX.test(h)&&h!==ZERO;
const safe=n=>Number.isSafeInteger(n)&&n>0;
function b64(v,n){
  if(typeof v!=='string'||v.length!==Math.ceil(n/3)*4)return null;
  try{const s=atob(v);return s.length===n&&btoa(s)===v?Uint8Array.from(s,c=>c.charCodeAt(0)):null;}
  catch{return null;}
}
export async function parseCompactWalletRecord(raw){
  if(typeof raw!=='string'||! /^[0-9a-f]{296}$/.test(raw)||!raw.startsWith('5a435733'))return null;
  const b=bytes(raw), view=new DataView(b.buffer),revision=Number(view.getBigUint64(36)),height=Number(view.getBigUint64(44));
  const identity=hex(b.slice(4,36)),descriptor=hex(b.slice(52,84)),previous=hex(b.slice(84,116)),digest=hex(b.slice(116));
  if(!validHash(identity)||!validHash(descriptor)||!validHash(digest)||!safe(revision)||!safe(height)||
    (revision===1)!==(previous===ZERO)||
    await hash(join(encoder.encode(RECORD_DOMAIN),Uint8Array.of(0),b.slice(0,116)))!==digest)return null;
  return Object.freeze({raw,identity,descriptor,previous,digest,revision,height});
}
export function compactWalletCASMessage(oldHex,nextHex,expiresUnix){
  const n=new Uint8Array(8);new DataView(n.buffer).setBigUint64(0,BigInt(expiresUnix));
  return join(encoder.encode(DOMAIN),Uint8Array.of(0),bytes(oldHex),bytes(nextHex),n);
}
// Conditional UPDATE is the sole write. Exact old bytes, revision,
// height and digest plus monotone height/revision and database time.
export const COMPACT_WALLET_CAS_SQL=`UPDATE zephyr_v3_compact_wallet_floor
SET record_hex=?, revision=CAST(? AS INTEGER), height=CAST(? AS INTEGER), digest=?
WHERE identity=? AND record_hex=? AND revision=CAST(? AS INTEGER)
AND height=CAST(? AS INTEGER) AND digest=?
AND CAST(? AS INTEGER)=revision+1 AND CAST(? AS INTEGER)>height
AND unixepoch()>=CAST(? AS INTEGER) AND unixepoch()<CAST(? AS INTEGER)`;
export const COMPACT_WALLET_READ_SQL=`SELECT identity,record_hex,revision,height,digest
FROM zephyr_v3_compact_wallet_floor WHERE identity=?`;
export async function createResearchOnlyCompactWalletCAS({db,expectedOldHex,expectedNextHex,verifierSHA256,clock=()=>Math.floor(Date.now()/1000)}){
  const old=await parseCompactWalletRecord(expectedOldHex),next=await parseCompactWalletRecord(expectedNextHex);
  if(!db||typeof db.prepare!=='function'||!validHash(verifierSHA256)||!old||!next||
    old.identity!==next.identity||next.revision!==old.revision+1||
    next.height<=old.height||next.previous!==old.digest||next.descriptor===old.descriptor)
    throw Error('unapproved compact wallet CAS configuration');
  const reject=()=>Object.freeze({accepted:false,mainnetAuthorized:false});
  return async function advance(input){
    try{
      if(!input||typeof input!=='object'||Array.isArray(input)||
        Object.keys(input).sort().join(',')!=='expiresUnix,nextHex,oldHex,protocol,signatureB64,verifierPublicKeyB64'||
        input.protocol!==DOMAIN||input.oldHex!==old.raw||input.nextHex!==next.raw)return reject();
      const expires=input.expiresUnix,pub=b64(input.verifierPublicKeyB64,1952),sig=b64(input.signatureB64,3309);
      const start=clock();
      if(!pub||!sig||!safe(expires)||!safe(start)||expires<=start||expires-start>300||
        await hash(pub)!==verifierSHA256)return reject();
      const key=await crypto.subtle.importKey('raw-public',pub,{name:'ML-DSA-65'},false,['verify']);
      if(!await crypto.subtle.verify({name:'ML-DSA-65'},key,sig,compactWalletCASMessage(old.raw,next.raw,expires)))return reject();
      const before=clock();
      if(!safe(before)||before<start||before>=expires)return reject();
      // Primary-only D1 session is a caller precondition; do not route
      // this readback to a stale replica. No public admission endpoint.
      const r=await db.prepare(COMPACT_WALLET_CAS_SQL).bind(next.raw,next.revision,next.height,next.digest,
        old.identity,old.raw,old.revision,old.height,old.digest,next.revision,next.height,before,expires).run();
      if(r?.success!==true||r?.meta?.changes!==1)return reject();
      const row=await db.prepare(COMPACT_WALLET_READ_SQL).bind(old.identity).first();
      const after=clock();
      if(!safe(after)||after<before||after>=expires||!row||
        row.identity!==next.identity||row.record_hex!==next.raw||row.revision!==next.revision||
        row.height!==next.height||row.digest!==next.digest)return reject();
      return Object.freeze({accepted:true,recordHex:next.raw,mainnetAuthorized:false});
    }catch{return reject();}
  };
}
