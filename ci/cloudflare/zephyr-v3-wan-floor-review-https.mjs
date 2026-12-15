// Fixed review-only HTTPS transport; no provider route or token logging.
import {exactPrivate6PNPlan} from './zephyr-v3-fly-6pn-private-contract.mjs';

const endpoint='https://zephyr-v3-fly-controller.partnerships-536.workers.dev/_zephyr/v3/fly/v1/wan-review';
const refuse=()=>{throw Error('WAN_REVIEW_TRANSPORT_REFUSED');};
async function readJSON(r,limit){
  if(r.redirected||r.headers.get('content-type')?.split(';')[0].trim()!=='application/json'||!r.body)refuse();
  const length=r.headers.get('content-length');
  if(length!==null&&(!/^[0-9]+$/.test(length)||Number(length)>limit))refuse();
  const reader=r.body.getReader(),chunks=[];let total=0;
  try{
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      total+=value.byteLength;
      if(total>limit)refuse();
      chunks.push(value);
    }
    const raw=new Uint8Array(total);let offset=0;
    for(const c of chunks){raw.set(c,offset);offset+=c.byteLength;}
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  }catch{try{await reader.cancel();}catch{}refuse();}
  finally{reader.releaseLock();}
}
export function createOriginalWANReviewTransport({context,env=process.env,checkoutSHA,fetcher=fetch}={}){
  const c=exactPrivate6PNPlan(context);
  if(c.sourceSHA==='0'.repeat(40)||checkoutSHA!==c.sourceSHA||
     env.GITHUB_ACTIONS!=='true'||env.RUNNER_ENVIRONMENT!=='github-hosted'||
     env.GITHUB_REPOSITORY!=='the-code-learner/Zephyr-Chain'||env.GITHUB_REF!=='refs/heads/main'||
     env.GITHUB_EVENT_NAME!=='workflow_dispatch'||
     env.GITHUB_WORKFLOW_REF!=='the-code-learner/Zephyr-Chain/.github/workflows/v3-fly-floor-wan.yml@refs/heads/main'||
     env.GITHUB_SHA!==c.sourceSHA||env.GITHUB_RUN_ID!==c.runID||env.GITHUB_RUN_ATTEMPT!==c.runAttempt||
     typeof fetcher!=='function')refuse();
  const requestToken=env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if(typeof requestToken!=='string'||requestToken.length<32||requestToken.length>16384||
     !/^[A-Za-z0-9._~+\/=-]+$/.test(requestToken))refuse();
  let issuer;
  try{issuer=new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);}catch{refuse();}
  if(issuer.protocol!=='https:'||!issuer.hostname.endsWith('.actions.githubusercontent.com')||
     issuer.username||issuer.password||issuer.port||issuer.hash||issuer.searchParams.has('audience'))refuse();
  issuer.searchParams.set('audience','zephyr-v3-fly-floor-peer-v1');
  return async function review(body,timeoutMs){
    if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).sort().join(',')!=='materialDigest,nonce,runAttempt,runID,sourceSHA'||
       !['sourceSHA','runID','runAttempt','nonce'].every(k=>body[k]===c[k])||
       typeof body.materialDigest!=='string'||! /^[a-f0-9]{64}$/.test(body.materialDigest)||
       !Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>10000)refuse();
    const signal=AbortSignal.timeout(timeoutMs);
    try{
      const oidc=await fetcher(issuer.href,{method:'GET',redirect:'error',signal,headers:{Authorization:'Bearer '+requestToken,Accept:'application/json'}});
      if(oidc.status!==200)refuse();
      const p=await readJSON(oidc,32768),token=p?.value;
      if(typeof token!=='string'||token.length<300||token.length>14000||
         !/^[A-Za-z0-9._-]+$/.test(token)||signal.aborted)refuse();
      const r=await fetcher(endpoint,{method:'POST',redirect:'error',signal,
        headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json'},
        body:JSON.stringify(body)});
      if(r.status!==200&&r.status!==409)refuse();
      const packet=await readJSON(r,16384);
      if(signal.aborted)refuse();
      return {status:r.status,packet};
    }catch{refuse();}
  };
}
