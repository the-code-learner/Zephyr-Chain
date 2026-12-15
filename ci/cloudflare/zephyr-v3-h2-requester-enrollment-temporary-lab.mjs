// Temporary non-authorizing laboratory ONLY. Dedicated disposable database.
// No broker bindings, secrets, production identity, or public issuance.
import {createResearchOnlyLabBChallengeLedger,READ_SQL}
 from './zephyr-v3-h2-requester-enrollment-challenge.mjs';
const PREFIX='/v3-b-lab';
function reply(status,data){
 return Response.json({probe:'ZEPHYR_V3_B_LAB_ONLY',...data,
 trust_pin_approved:false,fly_launch_authorized:false,mainnet_authorized:false},
 {status,headers:{'Cache-Control':'no-store'}});
}
async function readBody(request){
 if(!request.body)return null;
 const reader=request.body.getReader(),chunks=[];
 let length=0;
 try{
  for(;;){const {done,value}=await reader.read();if(done)break;
   length+=value.byteLength;if(length>10000){await reader.cancel();return null;}
   chunks.push(value);
  }
 }finally{reader.releaseLock();}
 if(length===0)return null;
 const bytes=new Uint8Array(length);let off=0;
 for(const chunk of chunks){bytes.set(chunk,off);off+=chunk.byteLength;}
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
export function createTemporaryBEnrollmentLab({db,scope,expiresAtUnix}){
 if(!Number.isSafeInteger(expiresAtUnix)||expiresAtUnix<=0)throw Error('missing deadline');
 const fixed=Object.freeze({...scope});
 return async request=>{
  if(Math.floor(Date.now()/1000)>=expiresAtUnix)return reply(410,{state:'EXPIRED'});
  try{
   const url=new URL(request.url);
   if(url.search)return reply(400,{state:'NO_GO'});
   if(request.method==='GET'&&url.pathname===PREFIX+'/challenge'){
    const row=await db.prepare(READ_SQL).bind(fixed.sha,fixed.run,fixed.attempt).first();
    if(!row||row.expires_unix<=Math.floor(Date.now()/1000))return reply(404,{state:'NO_CHALLENGE'});
    return reply(200,{state:'LAB_CHALLENGE',scope:fixed,challenge:row.challenge});
   }
   if(request.method==='POST'&&url.pathname===PREFIX+'/consume'){
    if(request.headers.get('Content-Type')!=='application/json')return reply(415,{state:'NO_GO'});
    const authorization=request.headers.get('Authorization');
    if(!authorization||authorization.length>14032)return reply(400,{state:'NO_GO'});
    const proof=await readBody(request);
    if(!proof)return reply(400,{state:'NO_GO'});
    let stage='LEDGER';
    const ledger=createResearchOnlyLabBChallengeLedger({db,expectedScope:fixed,diagnostic:s=>{stage=s;}});
    const result=await ledger.consume({authorization,proof});
    return reply(result.state==='LAB_CANDIDATE_RECORDED_NO_TRUST_APPROVAL'?200:409,{...result,diagnostic:stage});
   }
   return reply(404,{state:'NO_GO'});
  }catch{return reply(400,{state:'NO_GO'});}
 };
}
