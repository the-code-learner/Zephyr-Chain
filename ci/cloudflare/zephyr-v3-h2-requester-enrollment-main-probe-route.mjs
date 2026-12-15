// Disposable protected-main identity laboratory, NOT a production route.
// No default export, Fly bindings, public challenge issuance or approval.
// The provider administrator must supply a fresh exact scope and a separate
// disposable database. Do not mount on the existing operational Worker.
import {createResearchOnlyBChallengeLedger,READ_SQL} from './zephyr-v3-h2-requester-enrollment-challenge.mjs';
const PREFIX='/v3-b-main-probe';
const HASH=/^[a-f0-9]{64}$/;
const unix=n=>Number.isSafeInteger(n)&&n>0;
const plain=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&
 (Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);
function reply(status,data){
 return Response.json({...data,probe:'ZEPHYR_V3_B_MAIN_PROBE_ONLY',
  trust_pin_approved:false,fly_launch_authorized:false,mainnet_authorized:false},
  {status,headers:{'Cache-Control':'no-store'}});
}
async function boundedBody(request){
 if(!request.body)return null;
 const reader=request.body.getReader(),chunks=[];
 let length=0;
 try{
  for(;;){const {done,value}=await reader.read();if(done)break;
   length+=value.byteLength;if(length>10000){await reader.cancel();return null;}
   chunks.push(value);
  }
 }finally{reader.releaseLock();}
 if(!length)return null;
 const raw=new Uint8Array(length);let off=0;
 for(const chunk of chunks){raw.set(chunk,off);off+=chunk.byteLength;}
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
}
export function createDisposableMainBRequesterProbe({db,expectedScope,expiresAtUnix,
 fetcher=fetch,clock=()=>Math.floor(Date.now()/1000)}={}){
 if(typeof clock!=='function'||!unix(expiresAtUnix)||!unix(clock())||
   expiresAtUnix<=clock()||expiresAtUnix-clock()>600)
  throw Error('bounded provider probe lifetime required');
 const scope=Object.freeze({...expectedScope});
 const ledger=createResearchOnlyBChallengeLedger({db,expectedScope:scope,fetcher,clock});
 const active=()=>{const n=clock();return unix(n)&&n<expiresAtUnix;};
 return async request=>{
  try{
   if(!active())return reply(410,{state:'EXPIRED'});
   const url=new URL(request.url);
   if(url.search)return reply(400,{state:'NO_GO'});
   if(request.method==='GET'&&url.pathname===PREFIX+'/challenge'){
    const row=await db.prepare(READ_SQL).bind(scope.sha,scope.run,scope.attempt).first();
    const n=clock();
    if(!active()||!plain(row)||row.sha!==scope.sha||row.run!==scope.run||
      row.attempt!==scope.attempt||!HASH.test(row.challenge||'')||
      row.challenge==='0'.repeat(64)||!unix(row.issued_unix)||!unix(row.expires_unix)||
      row.expires_unix-row.issued_unix!==300||n<row.issued_unix||n>=row.expires_unix)
     return reply(404,{state:'NO_CHALLENGE'});
    return reply(200,{state:'PROVIDER_CHALLENGE',scope,challenge:row.challenge});
   }
   if(request.method==='POST'&&url.pathname===PREFIX+'/consume'){
    if(request.headers.get('Content-Type')!=='application/json')return reply(415,{state:'NO_GO'});
    const authorization=request.headers.get('Authorization');
    if(!authorization||authorization.length>14032)return reply(400,{state:'NO_GO'});
    const proof=await boundedBody(request);
    if(!plain(proof)||!active())return reply(400,{state:'NO_GO'});
    const result=await ledger.consume({authorization,proof});
    if(!active())return reply(410,{state:'EXPIRED'});
    return reply(result.state==='CANDIDATE_RECORDED_NO_TRUST_APPROVAL'?200:409,result);
   }
   return reply(404,{state:'NO_GO'});
  }catch{return reply(400,{state:'NO_GO'});}
 };
}
