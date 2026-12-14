// Temporary isolated diagnostic HTTP handler. This factory is never
// imported by the operational controller. It only accepts a provider-pinned
// lab run, with a pre-issued challenge in an isolated lab-prefixed D1 DB.
// No caller-selected scope, token logging, operator approval or Fly operation.
import {createResearchOnlyLabBChallengeLedger} from './zephyr-v3-h2-requester-enrollment-challenge.mjs';
function reply(status,fields){
 return Response.json({...fields,trust_pin_approved:false,fly_launch_authorized:false,
  mainnet_authorized:false},{status,headers:{'Cache-Control':'no-store'}});
}
async function boundedJSON(request){
 if(!request.body)return null;
 const reader=request.body.getReader(),chunks=[];
 let total=0;
 try{
  for(;;){
   const {done,value}=await reader.read();
   if(done)break;
   total+=value.byteLength;
   if(total>8192){await reader.cancel();return null;}
   chunks.push(value);
  }
 }finally{reader.releaseLock();}
 const raw=new Uint8Array(total);let offset=0;
 for(const chunk of chunks){raw.set(chunk,offset);offset+=chunk.length;}
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
}
export function createTemporaryBEnrollmentProbe({db,expectedScope,challenge,expiresAtUnix}){
 if(typeof challenge!=='string'||!/^[a-f0-9]{64}$/.test(challenge)||
   challenge==='0'.repeat(64)||!Number.isSafeInteger(expiresAtUnix)||expiresAtUnix<=0)
  throw Error('temporary provider challenge and expiration required');
 const scope=Object.freeze({...expectedScope});
 const ledger=createResearchOnlyLabBChallengeLedger({db,expectedScope:scope});
 return async request=>{
  if(Math.floor(Date.now()/1000)>=expiresAtUnix)return reply(410,{state:'LAB_EXPIRED'});
  const path=new URL(request.url).pathname;
  if(path==='/v3-b-lab/challenge'&&request.method==='GET')
   return reply(200,{state:'LAB_CHALLENGE',...scope,challenge});
  if(path!=='/v3-b-lab/consume'||request.method!=='POST')
   return reply(404,{state:'LAB_NOT_FOUND'});
  if(request.headers.get('Content-Type')!=='application/json')
   return reply(415,{state:'LAB_BAD_CONTENT_TYPE'});
  try{
   const proof=await boundedJSON(request);
   if(!proof||proof.challenge!==challenge)return reply(400,{state:'LAB_BAD_PROOF'});
   const result=await ledger.consume({authorization:request.headers.get('authorization'),proof});
   return reply(200,result);
  }catch{return reply(400,{state:'LAB_BAD_PROOF'});}
 };
}
